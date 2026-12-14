# kern/ontdekking/passief.py — ext55: de passieve ronde (taak 'ontdekking', elke V5_ONTDEK_INTERVAL_S). Geen enkel nieuw verzoek naar het
# netwerk of de firewall: een samenvoeging van wat het verslag al verzamelt, alleen-lezen geopend (een bron die ontbreekt, wordt
# overgeslagen en staat in de fout van de rondeles), daarna één transactie op werk.db.
#   intel.db      arp(ip, mac, intf, eerst, laatst) — de ARP-geschiedenis van v4 (elke 10 min); alleen privé-adressen of je eigen netten
#   verslag2.db   apparaat (ext21: naam, fabrikant, os, Proxmox-namen) en aliassen (jouw namen, op IP of MAC)
#   werk.db       net_client (Omada), net_apparaat (switches en AP's: model, firmware), host (inspecteur), de poortkaart (bedraad: welke
#                 switchpoort) en de SNMP-toestellen van de prestaties (sysName, fabrikant)
#   deze server   zijn eigen adressen (psutil) en zijn naam
#   PTR           een naam uit de DNS (kern/verrijk/rdns, met cache, V5_RDNS) voor hoogstens 20 actieve toestellen zonder naam — vóór
#                 de transactie (rdns schrijft zijn cache over een eigen verbinding)
# Sleutel: het MAC-adres (kleine letters, dubbele punten); zonder MAC het IP ('i…'). Krijgt een IP-rij later een MAC, dan gaat ze op in
# de MAC-rij (jouw rol, naam, keuze en notitie blijven). Elke waarde onthoudt haar bron (bronnen). Een naam die op een MAC- of IP-adres
# lijkt (Omada geeft een client zonder naam zijn MAC), wordt nooit bewaard.
import re
import sys
import time
import socket
import sqlite3
import secrets
import ipaddress

from .. import E, OPSLAG, werkdb
from ..werkdb import js, uit_js, nu
from . import rollen

PRIVE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
MAX_PTR = 20
WEG_S = 7 * 86400
ACTIEF_S = 86400
IP_HOUD_S = 3600                                  # meer adressen op één MAC: zo ver mag het bewaarde IP achterlopen op het nieuwste
WISSEL_D = 14                                     # een wisselend MAC-adres zonder jouw rol, naam, keuze of notitie: zo lang bewaard
OUD_NAAM_D = 60                                   # een naam die uit de inventaris verdween: zo lang onthouden (meta ont_oude_namen) …
OUD_NAAM_MAX = 2000                               # … en hoogstens zoveel (de nieuwste)
_MAC_RE = re.compile(r"^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$")
_VM = re.compile(r"\((?:VM|CT) \d+\)\s*$")
_ONZICHTBAAR = re.compile("[\x00-\x1f\x7f-\x9f؜​-‏ -‮⁠⁦-⁩﻿]")
# per veld: de bronnen in volgorde van voorrang
VOORRANG = {"naam": ("server", "apparaat", "omada", "netwerk", "snmp"), "hostname": ("inspecteur", "server", "dns"),
            "fabrikant": ("apparaat", "omada", "snmp"), "model": ("netwerk",), "firmware": ("netwerk",), "os": ("apparaat", "inspecteur"),
            "intf": ("arp", "apparaat")}
BRON_NAAM = {"apparaat": "OPNsense (apparaten)", "arp": "ARP-geschiedenis", "omada": "Omada-controller", "netwerk": "netwerkronde",
             "inspecteur": "inspecteur", "snmp": "SNMP (prestaties)", "dns": "DNS (PTR)", "server": "deze server"}


def log(*a):
    print("kern.ontdekking:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- normaliseren
def mac_norm(x):
    s = str(x or "").strip().lower().replace("-", ":")
    if re.fullmatch(r"[0-9a-f]{12}", s):
        s = ":".join(s[i:i + 2] for i in range(0, 12, 2))
    if not _MAC_RE.match(s) or s in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or int(s[:2], 16) & 1:
        return None
    return s


def wisselend(mac):
    """Lokaal beheerd (willekeurig) MAC-adres: tweede hexcijfer 2, 6, a of e."""
    return bool(mac) and mac[1] in "26ae"


def prive(ip):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return a.version == 4 and any(a in n for n in PRIVE)


def ip_norm(x, netten=()):
    """Een IPv4-adres dat bij het eigen netwerk hoort (RFC 1918 of een van je netten), anders None."""
    try:
        a = ipaddress.ip_address(str(x or "").strip())
    except ValueError:
        return None
    if a.version != 4 or a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return None
    if any(a in n for n in PRIVE) or any(n.get("_net") is not None and a.version == n["_net"].version and a in n["_net"] for n in netten):
        return str(a)
    return None


def _macachtig(s):
    try:
        from ..export.bouw import _MACACHTIG
    except Exception:
        _MACACHTIG = re.compile(r"(?i)^[0-9a-f]{2}(?:[-:.]?[0-9a-f]{2}){5}$")
    if _MACACHTIG.fullmatch(s):
        return True
    try:
        from ..export import anoniem as A
        return any(rx.fullmatch(s) for rx in (A._MAC, A._MAC_LOS, A._MAC_PUNT))
    except Exception:
        return False


def schone_naam(n, lengte=64):
    """Een naam zoals ze bewaard mag worden, of None: geen onzichtbare tekens, niet leeg, niet langer dan 'lengte', en nooit iets dat op
    een MAC- of IP-adres lijkt (dan is het geen naam maar een adres dat zo in de kaart, de monitors en de prompts zou belanden)."""
    s = _ONZICHTBAAR.sub("", str(n or "")).strip().strip(".")
    if not s or len(s) > lengte:
        return None
    if _macachtig(s):
        return None
    try:
        ipaddress.ip_address(s.strip("[]"))
        return None
    except ValueError:
        pass
    return s


def _url_ips(url):
    """De adressen van de host in een URL (een IP, of wat de naam oplost)."""
    try:
        from urllib.parse import urlsplit
        h = urlsplit(url or "").hostname
    except ValueError:
        return set()
    if not h:
        return set()
    try:
        return {str(ipaddress.ip_address(h))}
    except ValueError:
        pass
    try:
        return {x[4][0] for x in socket.getaddrinfo(h, None, socket.AF_INET)}
    except OSError:
        return set()


def firewall_ips():
    """De adressen van de firewall: topo_api['fw'] (inzicht.db, door v2/topo bijgehouden) en wat de host van OPN_URL oplost."""
    uit = set(_url_ips(E("OPN_URL")))
    try:
        from v2 import kern as k2
        c = k2.db()
        try:
            uit |= {str(x) for x in ((k2.mget(c, "topo_api") or {}).get("fw") or []) if x}
        finally:
            c.close()
    except Exception:
        pass
    return uit


def _ro(pad):
    if not pad or not __import__("os").path.exists(pad):
        raise FileNotFoundError(pad)
    c = sqlite3.connect(f"file:{pad}?mode=ro", uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=1")
    return c


def _intel_pad():
    try:
        from v4 import intel
        return intel.DB
    except Exception:
        return __import__("os").path.join(OPSLAG, "intel.db")


# ---------------------------------------------------------------- de bronnen
class Kandidaat:
    __slots__ = ("mac", "ip", "velden", "sig", "laatst", "eerst", "alias", "draadloos", "ap", "switch", "switch_poort", "vlan", "snmp",
                 "ssid", "ips", "aliassen", "alias_ok")

    def __init__(self, mac=None, ip=None):
        self.mac, self.ip, self.velden, self.sig = mac, ip, {}, {}
        self.laatst = self.eerst = self.alias = self.draadloos = self.ap = self.switch = self.switch_poort = self.vlan = self.snmp = None
        self.ssid = None
        self.ips = {}                                # ARP: elk adres van deze MAC met wanneer het laatst gezien werd
        self.aliassen = {}                           # de alias per adres van 'ips' (_rij houdt soms een ouder adres)
        self.alias_ok = True                         # False: de aliassen waren deze ronde niet te lezen (de bewaarde alias blijft)

    def zet(self, veld, waarde, bron):
        if waarde not in (None, ""):
            self.velden.setdefault(veld, {}).setdefault(bron, waarde)

    def gezien(self, laatst=None, eerst=None):
        if laatst:
            self.laatst = max(self.laatst or 0, int(laatst))
        if eerst:
            self.eerst = min(self.eerst or int(eerst), int(eerst))

    def kies(self, veld):
        w = self.velden.get(veld) or {}
        for b in VOORRANG.get(veld, ()):
            if b in w:
                return w[b], b
        return None, None


def bronnen(netten, fouten, t=None):
    """Alle bronnen samen: {sleutel: Kandidaat} (sleutel = MAC of 'ip:<ip>'). Elke bron die niet te lezen is, komt in 'fouten'."""
    t = t or nu()
    kand = {}

    def k(mac, ip):
        mac, ip = mac_norm(mac), ip_norm(ip, netten)
        if not mac and not ip:
            return None
        s = mac or "ip:" + ip
        x = kand.get(s)
        if x is None:
            x = kand[s] = Kandidaat(mac, ip)
        if ip and not x.ip:
            x.ip = ip
        return x

    # intel.db: de ARP-geschiedenis (per MAC het laatst geziene adres)
    try:
        c = _ro(_intel_pad())
        try:
            for r in c.execute("SELECT ip, mac, intf, eerst, laatst FROM arp WHERE laatst >= ? ORDER BY laatst", (t - 180 * 86400,)):
                ip = ip_norm(r["ip"], netten)
                if not ip:                               # een buur aan de WAN-kant (de modem van de provider): niet van jou
                    continue
                x = k(r["mac"], ip)
                if x is not None and x.mac:
                    if (r["laatst"] or 0) >= (x.laatst or 0):
                        x.ip = ip
                    x.ips[ip] = max(x.ips.get(ip) or 0, int(r["laatst"] or 0))
                    x.zet("intf", r["intf"], "arp")
                    x.gezien(r["laatst"], r["eerst"])
        finally:
            c.close()
    except (OSError, sqlite3.Error) as ex:
        fouten.append(f"intel.db (ARP): {type(ex).__name__}")
    # verslag2.db: apparaat + aliassen
    alias, alias_ok = {}, False
    try:
        from v2 import kern as k2
        c1 = k2.v1()
        try:
            try:
                for r in c1.execute("SELECT naam, waarde FROM aliassen WHERE naam IS NOT NULL AND waarde IS NOT NULL"):
                    alias.setdefault(str(r["waarde"]).strip().lower(), r["naam"])
                alias_ok = True
            except sqlite3.Error:
                pass
            for r in c1.execute("SELECT sleutel, mac, ip, naam, vendor, os, intf, eerst, laatst FROM apparaat"):
                mac = r["mac"] or (r["sleutel"] if mac_norm(r["sleutel"]) else None)
                x = k(mac, r["ip"])
                if x is None:
                    continue
                naam = str(r["naam"] or "")
                if _VM.search(naam):
                    x.sig["proxmox_vm"] = True
                x.zet("naam", schone_naam(naam), "apparaat")
                x.zet("fabrikant", schone_naam(r["vendor"], 80), "apparaat")
                x.zet("os", schone_naam(r["os"], 60), "apparaat")
                x.zet("intf", r["intf"], "apparaat")
                x.gezien(r["laatst"], r["eerst"])
        finally:
            c1.close()
    except Exception as ex:
        fouten.append(f"verslag2.db (apparaten): {type(ex).__name__}")
    # werk.db: Omada-clients, switches en AP's, de inspecteur, de SNMP-toestellen
    try:
        c = werkdb.verbind(schrijven=False)
        try:
            for r in c.execute("SELECT mac, naam, ip, draadloos, ssid, vlan, ap_mac, actief, eerst, laatst, fabrikant FROM net_client"):
                x = k(r["mac"], r["ip"])
                if x is None:
                    continue
                x.zet("naam", schone_naam(r["naam"]), "omada")
                x.zet("fabrikant", schone_naam(r["fabrikant"], 80), "omada")
                x.draadloos = bool(r["draadloos"])
                x.ap = ("ap:" + mac_norm(r["ap_mac"])) if r["draadloos"] and mac_norm(r["ap_mac"]) else x.ap
                x.ssid = r["ssid"] if r["draadloos"] else x.ssid
                if r["vlan"] is not None:
                    x.vlan = r["vlan"]
                x.gezien(r["laatst"], r["eerst"])
            for r in c.execute("SELECT id, soort, naam, host, model, firmware, mac, laatst_ok, ts FROM net_apparaat"):
                x = k(r["mac"], r["host"])
                if x is None:
                    continue
                x.sig["switch" if r["soort"] == "switch" else "ap"] = True
                x.zet("naam", schone_naam(r["naam"]), "netwerk")
                x.zet("model", schone_naam(r["model"], 80), "netwerk")
                x.zet("firmware", schone_naam(r["firmware"], 80), "netwerk")
                x.gezien(r["laatst_ok"])
            for r in c.execute("SELECT hostname, ip, mac, os, laatst_ok FROM host WHERE aan=1"):
                x = k(r["mac"], r["ip"])
                if x is None:
                    continue
                x.sig["inspecteur"] = True
                x.zet("hostname", schone_naam(r["hostname"], 120), "inspecteur")
                x.zet("os", schone_naam(r["os"], 60), "inspecteur")
                x.gezien(r["laatst_ok"])
            for r in c.execute("SELECT p.adres, p.naam, s.info, s.ok, s.ts FROM prs_toestel p LEFT JOIN prs_staat s ON s.toestel=p.id"
                               " WHERE p.bron='snmp' AND p.aan=1"):
                x = k(None, r["adres"])
                if x is None:
                    continue
                info = uit_js(r["info"], {}) or {}
                x.zet("naam", schone_naam(str(info.get("naam") or "").split(".")[0]) or schone_naam(r["naam"]), "snmp")
                fab = info.get("soort") if info.get("soort") not in (None, "snmp") else None
                x.snmp = {"engine": bool(info.get("engine")), "fabrikant": fab}      # nooit de engineID zelf
                x.zet("fabrikant", fab, "snmp")
                if r["ok"]:
                    x.gezien(r["ts"])
        finally:
            c.close()
    except sqlite3.Error as ex:
        fouten.append(f"werk.db: {type(ex).__name__}")
    # deze server
    try:
        import psutil
        naam = schone_naam(socket.gethostname().split(".")[0])
        for intf, adressen in psutil.net_if_addrs().items():
            mac = next((mac_norm(a.address) for a in adressen if a.family == psutil.AF_LINK), None)
            for a in adressen:
                if a.family == socket.AF_INET and ip_norm(a.address, netten):
                    x = k(mac, a.address)
                    x.sig["eigen"] = True
                    x.zet("naam", naam, "server")
                    x.zet("hostname", naam, "server")
                    x.zet("intf", intf, "server")
                    x.gezien(t)
    except Exception as ex:
        fouten.append(f"eigen adressen: {type(ex).__name__}")
    # IP-kandidaten opnemen in een MAC-kandidaat met hetzelfde adres
    per_ip = {}
    for x in kand.values():
        if x.mac and x.ip and (x.ip not in per_ip or (x.laatst or 0) >= (per_ip[x.ip].laatst or 0)):
            per_ip[x.ip] = x
    for s in [s for s, x in kand.items() if not x.mac]:
        x, doel = kand[s], per_ip.get(kand[s].ip)
        if doel is not None:
            for veld, w in x.velden.items():
                for b, v in w.items():
                    doel.zet(veld, v, b)
            doel.sig.update(x.sig)
            doel.gezien(x.laatst, x.eerst)
            doel.snmp = doel.snmp or x.snmp
            del kand[s]
    # alias, poortkaart, signalen die op het adres slaan
    fw, pve = firewall_ips(), _url_ips(E("PVE_URL"))
    kaart = {}
    try:
        from .. import netwerk
        for sw, poorten in (netwerk.poortkaart() or {}).items():
            for p, r in poorten.items():
                if r.get("rol") in ("toestel", "ap"):
                    for w in (mac_norm(r.get("mac")), r.get("ip")):
                        if w:
                            kaart[w] = (sw, p)
    except Exception as ex:
        fouten.append(f"poortkaart: {type(ex).__name__}")
    for x in kand.values():
        x.alias = schone_naam(alias.get(x.ip or "-") or alias.get(x.mac or "-"))
        x.aliassen = {i: schone_naam(alias.get(i) or alias.get(x.mac or "-")) for i in x.ips}
        x.alias_ok = alias_ok
        if x.ip in fw:
            x.sig["firewall"] = True
        if x.ip in pve:
            x.sig["pve"] = True
        plek = kaart.get(x.mac) or kaart.get(x.ip)
        if plek:
            x.switch, x.switch_poort = plek[0], str(plek[1])
    return kand


# ---------------------------------------------------------------- de ronde
def _ptr(kand, bestaand, netten):
    """PTR-namen voor actieve toestellen zonder naam (hoogstens MAX_PTR), vóór de transactie."""
    t = nu()
    oud = {}
    for r in bestaand.values():
        for w in (r.get("mac"), r.get("ip")):
            if w:
                oud[w] = r
    n = 0
    for x in kand.values():
        if n >= MAX_PTR:
            break
        r = oud.get(x.mac) or oud.get(x.ip) or {}
        heeft = x.alias or x.kies("naam")[0] or x.kies("hostname")[0] or r.get("naam_eigen") or r.get("naam") or r.get("hostname")
        if heeft or not x.ip or (x.laatst or 0) < t - ACTIEF_S:
            continue
        n += 1
        try:
            from ..verrijk import rdns
            x.zet("hostname", schone_naam(rdns.ptr(x.ip, timeout=1.5), 120), "dns")
        except Exception:
            pass
    return n


def _gebeurtenis(c, ts, toestel, soort, tekst):
    c.execute("INSERT INTO ont_gebeurtenis(ts, toestel, soort, tekst) VALUES(?,?,?,?)", (int(ts), toestel, soort, str(tekst)[:300]))


def _onthoud(c, t, namen):
    """De namen die uit ont_toestel verdwijnen (jouw naam gewijzigd of gewist, een vervangen naam of hostnaam, een rij die weggaat) in
    werk.db meta 'ont_oude_namen' ({naam: ts}, OUD_NAAM_D dagen, hoogstens OUD_NAAM_MAX, nieuwste eerst): oude detecties en prompts
    dragen ze nog, de export maskeert ze zo ook (export/bouw.netwerk_namen). In de transactie van de beller; die meta gaat nooit rauw mee."""
    namen = [str(n).strip() for n in namen if n and str(n).strip()]
    if not namen:
        return
    oud = werkdb.meta_lees(c, "ont_oude_namen", {})
    m, grens = {n: int(t) for n in namen}, int(t) - OUD_NAAM_D * 86400
    for n, ts in (oud.items() if isinstance(oud, dict) else ()):
        if n not in m and isinstance(ts, (int, float)) and ts >= grens:
            m[n] = ts
    werkdb.meta_zet(c, "ont_oude_namen", dict(sorted(m.items(), key=lambda x: -x[1])[:OUD_NAAM_MAX]))


def ronde(nu_ts=None, ctx=None):
    """Eén passieve ronde: de bronnen samenvoegen in ont_toestel, de rollen bijwerken, gebeurtenissen en één ont_scan-rij (passief).
    Geeft een samenvatting (alleen tellingen: die komt in taak.resultaat)."""
    t0 = time.time()
    t = int(nu_ts or nu())
    fouten = []
    try:
        from .. import netwerk
        netten = netwerk.netten()
    except Exception as ex:
        netten = []
        fouten.append(f"netten: {type(ex).__name__}")
    if ctx is not None:
        ctx.voortgang("bronnen lezen", 10)
    kand = bronnen(netten, fouten, t)
    c = werkdb.verbind()
    try:
        bestaand = {r["id"]: dict(r) for r in c.execute("SELECT * FROM ont_toestel")}
    finally:
        c.close()
    n_ptr = _ptr(kand, bestaand, netten)
    if ctx is not None:
        ctx.voortgang("samenvoegen", 50)
    from .. import netwerk as nw
    from . import vergeet_d
    vergeet_s = vergeet_d() * 86400
    tel = {"toestellen": 0, "nieuw": 0, "samengevoegd": 0, "ptr": n_ptr}
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            rijen = {r["id"]: dict(r) for r in c.execute("SELECT * FROM ont_toestel")}
            eerste = not rijen
            per_mac = {r["mac"]: tid for tid, r in rijen.items() if r.get("mac")}
            gezien, weg_namen = set(), []
            for x in kand.values():
                if x.mac:
                    tid = per_mac.get(x.mac) or "t" + nw.kort(c, x.mac)
                else:
                    # een IP zonder MAC: hoort het bij een toestel dat we al met MAC kennen (zelfde IP, laatst gezien)?
                    mac_rij = max((r for r in rijen.values() if r.get("mac") and r.get("ip") == x.ip), key=lambda r: r.get("laatst") or 0,
                                  default=None)
                    tid = mac_rij["id"] if mac_rij else "i" + nw.kort(c, "ip:" + x.ip)
                if tid in gezien:
                    continue
                gezien.add(tid)
                oud = rijen.get(tid)
                # wat opruimen meteen weer zou wissen, niet opnieuw aanmaken: de bronnen bewaren hun geschiedenis langer (ARP 180 d,
                # de apparaten van v1 voor altijd); een bestaande rij wordt gewoon bijgewerkt, een bron zonder tijdstip telt als nieuw
                if oud is None and x.laatst and x.laatst < t - (WISSEL_D * 86400 if wisselend(x.mac) else vergeet_s):
                    continue
                if x.mac and x.ip:                       # een IP-rij met hetzelfde adres gaat op in deze MAC-rij
                    for iid, ir in list(rijen.items()):
                        if iid.startswith("i") and ir.get("ip") == x.ip and iid != tid:
                            weg_namen += [ir.get(k) for k in ("naam", "naam_eigen", "hostname")]
                            oud = _neem_over(c, t, tid, oud, ir)
                            rijen.pop(iid, None)
                            tel["samengevoegd"] += 1
                rij = _rij(x, oud, netten, t)
                rij["id"] = tid
                weg_namen += [oud.get(k) for k in ("naam", "hostname") if oud and oud.get(k) != rij.get(k)]   # een vervangen naam
                if oud is None:
                    _voeg_toe(c, rij)
                    tel["nieuw"] += 1
                    if not eerste:
                        w = rollen.weergave(rij)
                        _gebeurtenis(c, t, tid, "toestel_nieuw", f"nieuw toestel: {w}" + (f" ({rij['ip']})" if rij.get("ip") and rij["ip"] != w else ""))
                else:
                    if oud.get("ip") and rij.get("ip") and oud["ip"] != rij["ip"]:
                        _gebeurtenis(c, t, tid, "ip_wissel", f"{rollen.weergave(rij)}: IP {oud['ip']} → {rij['ip']}")
                    _werk_bij(c, rij)
                rijen[tid] = dict(oud or {}, **rij)
                tel["toestellen"] += 1
            # rollen, actief, weg en terug — voor elke rij (ook die deze ronde niet gezien werden)
            diensten = {}
            for d in c.execute("SELECT toestel, poort FROM ont_dienst WHERE open=1 AND proto='tcp'"):
                diensten.setdefault(d["toestel"], set()).add(d["poort"])
            for tid, r in rijen.items():
                _rol_en_staat(c, t, tid, r, diensten.get(tid), nieuw=tid in gezien and tid not in bestaand, stil=eerste)
            if eerste and tel["nieuw"]:
                _gebeurtenis(c, t, None, "toestel_nieuw", f"eerste ronde: {tel['nieuw']} toestellen in de inventaris")
            _onthoud(c, t, weg_namen)
            actief = c.execute("SELECT COUNT(*) FROM ont_toestel WHERE actief=1").fetchone()[0]
            duur = int((time.time() - t0) * 1000)
            c.execute("INSERT INTO ont_scan(id, ts, net, soort, doelen, levend, nieuw, duur_ms, fout, door) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (f"p{t}-{secrets.token_hex(3)}", t, None, "passief", len(kand), actief, tel["nieuw"], duur,
                       "; ".join(fouten)[:300] or None, "werker"))
            werkdb.meta_zet(c, "ont_laatste", {"ts": t, "toestellen": tel["toestellen"], "actief": actief, "nieuw": tel["nieuw"], "duur_ms": duur,
                                               "fout": "; ".join(fouten)[:300] or None})
    finally:
        c.close()
    tel.update(actief=actief, fouten=fouten, duur_ms=duur)
    return tel


def _rij(x, oud, netten, t):
    """De kolommen die de ronde beheert (nooit rol_eigen, naam_eigen, bewaken, notitie, ts, door)."""
    oud = oud or {}
    bron = uit_js(oud.get("bronnen"), {}) or {}
    data = uit_js(oud.get("data"), {}) or {}
    rij = {"mac": x.mac or oud.get("mac"), "ip": x.ip or oud.get("ip")}
    # meer adressen op één MAC (een bridge met VLAN-adressen): het bewaarde IP blijft zolang de ARP-geschiedenis het nog ververst (hoogstens
    # IP_HOUD_S achter het nieuwste adres van deze MAC); anders wisselt het IP met elke ververste ARP-regel, en de rolmonitors met hun staat
    # mee. Een echt nieuw adres (DHCP) wint binnen het uur: de monitors pingen niet een dag lang het oude
    if oud.get("ip") in x.ips and rij["ip"] != oud["ip"] and x.ips[oud["ip"]] >= max(x.ips.values()) - IP_HOUD_S:
        rij["ip"] = oud["ip"]
    for veld in ("naam", "hostname", "fabrikant", "model", "firmware", "os", "intf"):
        w, b = x.kies(veld)
        if w is not None:
            rij[veld] = str(w)[:120]
            bron[veld] = BRON_NAAM.get(b, b)
        else:
            rij[veld] = oud.get(veld)
    from .. import netwerk as nw
    n = nw.net_van(rij["ip"], netten) if rij.get("ip") else None
    rij["net"] = (n or {}).get("cidr") or oud.get("net")
    rij["vlan"] = x.vlan if x.vlan is not None else ((n or {}).get("tag") if n else oud.get("vlan"))
    if n and n.get("rol"):
        data["vlan_rol"] = n["rol"]
    rij["wisselend"] = 1 if wisselend(rij["mac"]) else 0
    rij["draadloos"] = (1 if x.draadloos else 0) if x.draadloos is not None else oud.get("draadloos")
    rij["ap"] = x.ap or (oud.get("ap") if x.draadloos is None else None)
    rij["switch"], rij["switch_poort"] = (x.switch, x.switch_poort) if x.switch else (oud.get("switch"), oud.get("switch_poort"))
    rij["laatst"] = max(x.laatst or 0, oud.get("laatst") or 0) or None
    rij["eerst"] = min(v for v in (x.eerst, oud.get("eerst"), t) if v)
    sig = dict(data.get("sig") or {})
    sig.update({k: True for k, v in x.sig.items() if v})
    data["sig"] = sig
    a = x.aliassen.get(rij["ip"], x.alias)          # de alias van het IP dat de rij houdt
    if a:
        data["alias"] = a
    elif x.alias_ok:                             # een bron die niet te lezen was, wist geen alias (de oude blijft)
        data.pop("alias", None)
    if x.ssid:
        data["ssid"] = schone_naam(x.ssid, 64)
    rij["data"] = js(data)
    rij["bronnen"] = js(bron)
    rij["snmp"] = js(x.snmp) if x.snmp else oud.get("snmp")
    return rij


_KOL = ("mac", "ip", "vlan", "net", "intf", "naam", "hostname", "fabrikant", "model", "firmware", "os", "wisselend", "draadloos", "ap", "switch",
        "switch_poort", "eerst", "laatst", "bronnen", "snmp", "data")


def _voeg_toe(c, rij):
    k = ("id",) + _KOL
    c.execute(f"INSERT INTO ont_toestel({', '.join(k)}, actief) VALUES({', '.join('?' * len(k))}, 1)", tuple(rij.get(x) for x in k))


def _werk_bij(c, rij):
    c.execute(f"UPDATE ont_toestel SET {', '.join(x + '=?' for x in _KOL)} WHERE id=?", tuple(rij.get(x) for x in _KOL) + (rij["id"],))


def _neem_over(c, t, tid, oud, ir):
    """Een IP-rij gaat op in de MAC-rij 'tid': jouw rol, naam, keuze en notitie gaan mee (als de MAC-rij ze nog niet heeft), de diensten
    ook; de IP-rij verdwijnt (haar rolmonitors komen bij de volgende bewakingsronde terug onder het nieuwe id)."""
    eigen = {k: ir.get(k) for k in ("rol_eigen", "naam_eigen", "bewaken", "notitie") if ir.get(k) is not None}
    if oud is not None:
        eigen = {k: v for k, v in eigen.items() if oud.get(k) is None}
        if eigen:
            c.execute(f"UPDATE ont_toestel SET {', '.join(k + '=?' for k in eigen)} WHERE id=?", tuple(eigen.values()) + (tid,))
        oud = dict(oud, **eigen)
    else:
        nieuw = dict(ir, id=tid)
        k = [x for x in nieuw if x in ("id", "rol_eigen", "naam_eigen", "bewaken", "notitie", "eerst") and nieuw[x] is not None]
        c.execute(f"INSERT INTO ont_toestel({', '.join(k)}) VALUES({', '.join('?' * len(k))})", tuple(nieuw[x] for x in k))
        oud = {x: nieuw[x] for x in k}
    c.execute("INSERT OR IGNORE INTO ont_dienst(toestel, proto, poort, open, product, versie, eerst, laatst) SELECT ?, proto, poort, open,"
              " product, versie, eerst, laatst FROM ont_dienst WHERE toestel=?", (tid, ir["id"]))
    c.execute("DELETE FROM ont_dienst WHERE toestel=?", (ir["id"],))
    c.execute("DELETE FROM ont_toestel WHERE id=?", (ir["id"],))
    c.execute("UPDATE ont_gebeurtenis SET toestel=? WHERE toestel=?", (tid, ir["id"]))
    w = rollen.weergave(dict(ir, **eigen))
    _gebeurtenis(c, t, tid, "ip_wissel", w + (f" ({ir['ip']})" if ir.get("ip") and ir["ip"] != w else "")
                 + ": nu ook met een MAC-adres gekend, samengevoegd")
    return oud


def _rol_en_staat(c, t, tid, r, diensten, nieuw=False, stil=False):
    """Rol (met redenen), actief, weg en terug van één rij; schrijft alleen wat veranderde. 'stil' (de eerste ronde): geen gebeurtenissen
    'weg' voor wat de ARP-geschiedenis al lang niet meer zag."""
    r = dict(r)
    data = uit_js(r.get("data"), {}) or {}
    r["data"] = data
    rol, bron, zeker, redenen = rollen.bepaal(r, diensten or ())
    actief = 1 if (r.get("laatst") or 0) >= t - ACTIEF_S else 0
    upd = {}
    if (rol, bron, round(zeker, 3)) != (r.get("rol"), r.get("rol_bron"), round(r.get("rol_zeker") or 0.0, 3)) or \
            js(redenen) != (r.get("rol_redenen") or js([])):
        upd.update(rol=rol, rol_bron=bron, rol_zeker=zeker, rol_redenen=js(redenen))
        if not nieuw and rol != r.get("rol") and (rol or r.get("rol")):
            oud_l = rollen.ROLLEN.get(r.get("rol"), ("geen rol",))[0]
            nieuw_l = rollen.ROLLEN.get(rol, ("geen rol",))[0]
            _gebeurtenis(c, t, tid, "rol_wissel", f"{rollen.weergave(r)}: rol {oud_l} → {nieuw_l}")
    if actief != r.get("actief"):
        upd["actief"] = actief
    weg = bool(r.get("laatst")) and r["laatst"] < t - WEG_S
    if weg and not data.get("weg"):
        data["weg"] = t
        upd["data"] = js(data)
        if not stil:
            _gebeurtenis(c, t, tid, "weg", f"{rollen.weergave(r)} al 7 dagen niet meer gezien")
    elif not weg and actief and data.get("weg"):
        data.pop("weg", None)
        upd["data"] = js(data)
        w = rollen.weergave(r)
        _gebeurtenis(c, t, tid, "terug", f"{w} is terug" + (f" ({r['ip']})" if r.get("ip") and r["ip"] != w else ""))
    if upd:
        c.execute(f"UPDATE ont_toestel SET {', '.join(k + '=?' for k in upd)} WHERE id=?", tuple(upd.values()) + (tid,))
    return upd
