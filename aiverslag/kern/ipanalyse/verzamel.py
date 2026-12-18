# kern/ipanalyse/verzamel.py — ext57: de werkertaak 'aanmeldingen' (elke V5_AANM_INTERVAL_MIN). Leest per bron (BRONNEN) met een eigen
# cursor, telt de pogingen per uur en schrijft per bron in één transactie de tellingen (aanm) en de nieuwe cursor (aanm_bron).
# Alleen lezen naar de toestellen en de andere databanken; de enige schrijver in werk.db (aanm, aanm_bron). Besluiten §17.A/§17.B:
#   - cursor per bron, nooit terug; de bewaakte UPDATE (… WHERE cursor IS <oud>) en de upserts in dezelfde transactie (twee schrijvers);
#   - vertraging: tijdbronnen verwerken regels met ts ≤ nu − 150 s, syslogbestanden tot de grootte van de vorige ronde; wat later
#     komt, is alleen context (vooruitlezen voor sshd-verbindingen, OpenVPN-paren, TFA);
#   - eerste lezing tot V5_AANM_TERUG_D terug, altijd een cursor; grenzen (regels, namen, groepen) en een tijdslimiet per bron;
#   - één bron per machine (keuze in aanm_bron.data); fout = alleen '<bron>/<stap>: <soort>', tip = vaste tekst.
import os
import re
import json
import glob
import time
import shutil
import socket
import hashlib
import sqlite3
import subprocess
import urllib.parse
from datetime import datetime, timedelta, timezone

from .. import E, OPSLAG, vroeg, werkdb
from ..werkdb import js, uit_js
from . import regels as R
from . import BRONNEN, BRON_TIP, GEAUTHENTICEERD, bronnen_aan, terug_d, max_regels, syslog_mb, interval_s, bewaar_d, log  # noqa: F401

BRON_S = 60                       # tijdslimiet per bron (ontwerp §3)
RUST_S = 5                        # minder dan dit over in de taak: geen nieuwe bron meer (§17.A15)
MB = 1024 * 1024
CONTEXT_MB = 2                    # syslog: hoogstens zoveel bytes vooruitlezen na de snede
MAX_REGEL = 64 * 1024             # ext59 (direct=True): een halve regel boven deze lengte wordt overgeslagen tot de volgende \n
PAGINA = 5000                     # rijen per pagina van de POST-zoekroute van OPNsense
MAX_PAGINAS = 10
PVE_LIMIET = 5000
PVE_VENSTER_S = 6 * 3600
CONFIG_S = 3600                   # nvt uit de configuratie: hoogstens elk uur opnieuw nagaan
NAMEN_MAX = 50
HASH_MAX = 20000
INSPECTEUR_STANDAARD = "aiv-inspect"
JOURNALCTL = None                 # pad naar journalctl (None = zoeken in PATH); tests zetten een nep-journalctl
AUTHLOG = "/var/log/auth.log"
FOUT_TIP = {"opnsense": "De firewall-API antwoordde niet zoals verwacht; zie de status van de bronnen.",
            "proxmox": "De Proxmox-API antwoordde niet zoals verwacht (PVE_URL moet https://<host>:8006 zijn).",
            "syslog": "Een bestand in SYSLOG_DIR kon niet gelezen worden.", "server": "Het sshd-log van deze server kon niet gelezen worden."}
NTP_TIP = "De klok van een toestel wijkt meer dan een dag af: zet NTP aan op dat toestel."
TZ_TIP = "De tijd in het auditlog wijkt meer dan 30 min af van de server: de tijdzone van de firewall ≠ die van de server."
# 401 = de sleutel of het token zelf wordt geweigerd (ongeldig, verlopen, ingetrokken); 403 = er ontbreekt een recht (BRON_TIP).
PVE_TOKEN_TIP = "Proxmox weigert het token (401): maak een nieuw API-token en zet het in PVE_TOKEN."
OPN_SLEUTEL_TIP = "OPNsense weigert de API-sleutel (401): controleer OPN_KEY en OPN_SECRET, of maak een nieuwe sleutel."


class Recht(Exception):
    """403, EACCES of 'insufficient permissions': status 'recht' met de vaste tip."""


class TokenGeweigerd(Recht):
    """Proxmox antwoordt 401: het token wordt geweigerd. Status 'recht' met PVE_TOKEN_TIP (niet de tip over Sys.Syslog)."""


class Nvt(Exception):
    """Niet ingesteld (status 'nvt')."""


class Bezet(Exception):
    """De bewaakte UPDATE vond de oude cursor niet meer: een andere schrijver was sneller (alles teruggedraaid)."""


# ---------------------------------------------------------------- hulp
def zone():
    """De tijdzone van de server: TZ, anders /etc/localtime, anders UTC (zoneinfo; nooit time.mktime)."""
    from zoneinfo import ZoneInfo
    naam = E("TZ")
    if naam:
        try:
            return ZoneInfo(naam.lstrip(":"))
        except Exception:
            pass
    try:
        with open("/etc/localtime", "rb") as f:
            return ZoneInfo.from_file(f)
    except Exception:
        return timezone.utc


def eigen_adressen():
    """De adressen van deze server (alle interfaces, ook loopback): voor de eigen inspecteur (§17.A6) en de machinekeuze."""
    uit = {"127.0.0.1", "::1"}
    try:
        import psutil
        for adressen in psutil.net_if_addrs().values():
            for a in adressen:
                if a.family in (socket.AF_INET, socket.AF_INET6):
                    x = R.adres(a.address)
                    if x != R.ONBEKEND_VAN:
                        uit.add(x)
    except Exception:
        pass
    return uit


def lan_ip(eigen):
    """Het eigen LAN-adres (het eerste privé-IPv4 dat geen loopback is), anders None."""
    import ipaddress
    for a in sorted(eigen):
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_private and not ip.is_loopback and not ip.is_link_local:
            return a
    return None


def _host_van(url):
    try:
        return urllib.parse.urlsplit(url or "").hostname
    except ValueError:
        return None


def _kaal(naam):
    """Hostnaam zonder domein, kleine letters ('PVE1.lan' → 'pve1'); een IP-adres blijft heel."""
    s = str(naam or "").strip().lower()
    return s if R.is_ip(s) else s.split(".", 1)[0]


def _fout_tekst(bron, stap, ex):
    return f"{bron}/{stap}: {type(ex).__name__}"


# ---------------------------------------------------------------- de ronde
class Ronde:
    """Eén ronde over de bronnen: tijd, zone, grenzen, de eigen adressen, gekende namen, geheimen, het merkteken en de machinekeuze."""

    def __init__(self, c, nu=None, ctx=None, droog=False):
        from . import gekende_namen
        self.c, self.ctx, self.droog = c, ctx, droog
        self.nu = int(nu if nu is not None else werkdb.nu())
        self.tz = zone()
        self.terug_s = terug_d() * 86400
        self.max_regels = max_regels()
        self.eigen = eigen_adressen()
        self.lan_ip = lan_ip(self.eigen)
        self.stap = "begin"
        self.deadline = None
        self.status = {}
        for r in c.execute("SELECT * FROM aanm_bron"):
            self.status[r["id"]] = dict(r)
        self.ok_nu = set()                     # bronnen die in deze ronde ok werden
        self.vorige_ok = {b for b, x in self.status.items() if x.get("status") == "ok"}
        sc = uit_js((self.status.get("syslog") or {}).get("cursor"), {})
        self.telde = sc.get("telde") if isinstance(sc, dict) and isinstance(sc.get("telde"), dict) else {}   # §17.A5, zie gedekt()
        self.gekend = gekende_namen(c)
        self.inspecteurs = {INSPECTEUR_STANDAARD}
        try:
            self.inspecteurs |= {str(r[0]).strip() for r in c.execute("SELECT DISTINCT gebruiker FROM host WHERE gebruiker IS NOT NULL")
                                 if str(r[0] or "").strip()}
        except sqlite3.Error:
            pass
        try:
            from ..export.geheimen import geheime_waarden
            self.geheimen = frozenset(geheime_waarden())
        except Exception:
            self.geheimen = frozenset()
        from ..configuratie.geheim import Redactor
        self.red = Redactor(self._zout())
        self.namen_ip = self._namen_ip()
        self.fw_namen, self.fw_ip = self._firewall()

    def _zout(self):
        if not self.droog:
            from ..configuratie import geheim
            return geheim.zout(self.c)
        try:
            z = werkdb.meta_lees(self.c, "conf_zout")
            if isinstance(z, str) and re.fullmatch(r"[0-9a-f]{64}", z):
                return bytes.fromhex(z)
        except sqlite3.Error:
            pass
        return os.urandom(32)                  # droog zonder zout: merktekens alleen binnen deze proef stabiel

    def _namen_ip(self):
        """naam (zonder domein, klein) → IP, uit ont_toestel (naam_eigen, naam, hostname) en de apparaten van v1."""
        uit = {}
        try:
            for r in self.c.execute("SELECT ip, naam_eigen, naam, hostname FROM ont_toestel WHERE ip IS NOT NULL AND ip != '' ORDER BY laatst"):
                for n in (r["hostname"], r["naam"], r["naam_eigen"]):
                    if n:
                        uit[_kaal(n)] = r["ip"]
        except sqlite3.Error:
            pass
        try:
            c1 = _ro(_v1_pad())
            try:
                for r in c1.execute("SELECT ip, naam FROM apparaat WHERE ip IS NOT NULL AND ip != '' ORDER BY laatst"):
                    if r["naam"]:
                        uit.setdefault(_kaal(r["naam"]), r["ip"])
            finally:
                c1.close()
        except sqlite3.Error:
            pass
        return uit

    def _firewall(self):
        namen, ip = {"firewall"}, None
        h = _host_van(E("OPN_URL"))
        if h:
            if R.is_ip(h):
                ip = R.adres(h)
            else:
                namen.add(_kaal(h))
        try:
            for r in self.c.execute("SELECT ip, naam_eigen, naam, hostname FROM ont_toestel WHERE rol='firewall'"):
                for n in (r["hostname"], r["naam"], r["naam_eigen"]):
                    if n:
                        namen.add(_kaal(n))
                if r["ip"] and ip is None:
                    ip = R.adres(r["ip"])
        except sqlite3.Error:
            pass
        return namen, ip

    # -- tijd
    def begin_bron(self):
        self.deadline = time.time() + BRON_S
        if self.ctx is not None:
            self.deadline = min(self.deadline, time.time() + max(0.0, self.ctx.rest_s() - RUST_S))

    def tijd_op(self):
        return self.deadline is not None and time.time() >= self.deadline

    def rest(self, maximum):
        return max(1.0, min(maximum, (self.deadline or time.time() + maximum) - time.time()))

    def since(self):
        """Eerste lezing: tot V5_AANM_TERUG_D terug; met 0 alleen nieuw (nu − 150 s)."""
        return self.nu - (self.terug_s if self.terug_s > 0 else R.VERTRAGING_S)

    # -- één bron per machine (§17.A5)
    def ok(self, bron):
        """Deze of de vorige ronde ok (§17.A5)."""
        return bron in self.ok_nu or bron in self.vorige_ok

    def _proxmox_nodes(self):
        d = uit_js((self.status.get("proxmox") or {}).get("data"), {}) or {}
        return [n for n in (d.get("nodes") or []) if isinstance(n, dict)]

    @staticmethod
    def _norm(namen, ips):
        return {_kaal(n) for n in namen if n}, {R.adres(i) for i in ips if i} - {R.ONBEKEND_VAN}

    def is_firewall(self, namen, ips):
        namen, ips = self._norm(namen, ips)
        return bool(namen & self.fw_namen or (self.fw_ip and self.fw_ip in ips))

    def is_server(self, namen, ips):
        namen, ips = self._norm(namen, ips)
        return bool(namen & {_kaal(socket.gethostname()), "deze server"} or ips & (self.eigen - {"127.0.0.1", "::1"}))

    def is_node(self, n, namen, ips):
        namen, ips = self._norm(namen, ips)
        return bool(_kaal(n.get("naam")) in namen or (n.get("ip") and R.adres(n["ip"]) in ips))

    def eigenaar(self, namen, ips):
        """De geauthenticeerde bron die deze machine al leest (en ok is), of None. Voorrang: firewall > deze server > Proxmox-API. Bij de
        firewall beslist alleen het auditlog (opnsense): OpenVPN en het portaal lezen alleen hun eigen log, niet de webGUI- en
        sshd-regels; lees_syslog laat bij een ok openvpn alleen de openvpn-regels van het firewallbestand weg."""
        if self.is_firewall(namen, ips) and self.ok("opnsense"):
            return "opnsense"
        if self.is_server(namen, ips) and self.ok("server"):
            return "server"
        if bronnen_aan() and "proxmox" in bronnen_aan() and self.ok("proxmox"):
            for n in self._proxmox_nodes():
                if n.get("ok") and self.is_node(n, namen, ips):
                    return "proxmox"
        return None

    def gedekt(self, past, deel="rest"):
        """§17.A5: de tijdvakken (van, tot) waarin een syslogbestand van deze machine telde (lees_syslog bewaart ze in zijn cursor, 'telde').
        De geauthenticeerde bron slaat die regels over; anders tellen ze na haar herstel nog eens. past(namen, ips) → het bestand is van
        deze machine; deel 'ovpn' = de openvpn-regels van het bestand, 'rest' = de andere."""
        uit = []
        for x in self.telde.values():
            if isinstance(x, dict) and past(set(x.get("n") or []), {x["ip"]} if x.get("ip") else set()):
                uit += [(int(a[0]), int(a[1])) for a in x.get(deel) or [] if isinstance(a, list) and len(a) >= 2]
        return uit

    def doel_ip(self, naam):
        if R.is_ip(naam):
            return R.adres(naam)
        return self.namen_ip.get(_kaal(naam))


def _ro(pad):
    c = sqlite3.connect(f"file:{pad}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=1")
    return c


def _v1_pad():
    return vroeg("DB") or os.path.join(OPSLAG, "verslag2.db")


# ---------------------------------------------------------------- tijdcursor (API's, journal): {ts, hashes}, nooit terug
def _tijd_snede(r, recs, cur, ondergrens=None, grens=None):
    """recs: [{ts, h, …}] in willekeurige volgorde. Rijen met ts < cursor.ts weg (de API geeft één oudere rij extra), op cursor.ts
    ontdubbelen met de hashes; verwerk = ts ≤ grens (nu − 150), de rest is context. Hoogstens max_regels en de tijdslimiet.
    Geeft (rijen met 'verwerk', nieuwe cursordelen {ts, hashes[, h2]}, info {gelezen, verwerkt, afgekapt})."""
    c_ts = cur.get("ts")
    grens = r.nu - R.VERTRAGING_S if grens is None else grens
    hashes = set(cur.get("hashes") or [])
    h2 = cur.get("h2") or {}
    onder = c_ts if c_ts is not None else r.since()
    if ondergrens is not None:
        onder = min(onder, ondergrens)
    uit, info, hoogste, stop = [], {"gelezen": 0, "verwerkt": 0, "afgekapt": None}, c_ts, False
    for rec in sorted(recs, key=lambda x: x["ts"]):
        if rec["ts"] < onder:
            continue
        if (c_ts is not None and rec["ts"] == c_ts and rec["h"] in hashes) or rec["h"] in h2:
            continue
        info["gelezen"] += 1
        verwerk = rec["ts"] <= grens and not stop
        if verwerk and (info["verwerkt"] >= r.max_regels or r.tijd_op()):
            info["afgekapt"] = "regels" if info["verwerkt"] >= r.max_regels else "tijd"
            stop, verwerk = True, False
        if verwerk:
            info["verwerkt"] += 1
            hoogste = rec["ts"] if hoogste is None else max(hoogste, rec["ts"])
        rec["verwerk"] = verwerk
        uit.append(rec)
    nieuw_ts = max(x for x in (c_ts, hoogste, None if c_ts is not None else r.since()) if x is not None)
    nieuwe = {x["h"] for x in uit if x["verwerk"] and x["ts"] == nieuw_ts}
    deel = {"ts": nieuw_ts, "hashes": sorted(nieuwe | (hashes if nieuw_ts == c_ts else set()))[:HASH_MAX]}
    if R.wintertijd_overgang(nieuw_ts + 7200, r.tz, 14400) is not None:   # §17.A11: 2 u voor tot 2 u na de overgang naar wintertijd
        alle = {k: v for k, v in h2.items() if v >= nieuw_ts - 7200}
        alle.update({x["h"]: x["ts"] for x in uit if x["verwerk"] and x["ts"] >= nieuw_ts - 7200})
        deel["h2"] = dict(sorted(alle.items(), key=lambda kv: -kv[1])[:HASH_MAX])
    return uit, deel, info


def _terugblik(r, cur):
    """§17.A11: ligt de cursor < 2 u na een overgang naar wintertijd, dan een uur terug lezen (ontdubbelen met de 2-u-hashes)."""
    c_ts = cur.get("ts")
    if c_ts is None:
        return None
    return c_ts - 3600 if R.wintertijd_overgang(c_ts, r.tz) is not None else None


def _niet_gedekt(rijen, tijdvakken):
    """§17.A5: rijen in een tijdvak waarin een syslogbestand van dezelfde machine al telde, tellen niet nog eens (de cursor schoof er al
    overheen in _tijd_snede)."""
    if not tijdvakken:
        return rijen
    return [x for x in rijen if not any(a <= x["ts"] <= b for a, b in tijdvakken)]


# ---------------------------------------------------------------- OPNsense-logs (§17.A4)
def _opn():
    from ..bronnen import opnsense as o
    return o


def _opn_ingesteld():
    if not (E("OPN_URL") and E("OPN_KEY") and E("OPN_SECRET")):
        raise Nvt()


def _opn_regel_export(tekst, r, vorige):
    delen = tekst.split("\t")
    if len(delen) >= 4:
        ts_s, prog, regel = delen[0], delen[2], "\t".join(delen[3:])
    elif len(delen) == 3:
        ts_s, prog, regel = delen[0], delen[1], delen[2]
    else:
        return None
    ts = R.tijd(ts_s.strip(), r.nu, r.tz, vorige)
    if ts is None:
        return None
    p, pid = prog.strip(), None
    m = re.fullmatch(r"([^\[\]\s]{1,64})\[(\d{1,10})\]", p)
    if m:
        p, pid = m.group(1), int(m.group(2))
    return {"ts": ts, "prog": p, "pid": pid, "bericht": regel[:R.MAX_BERICHT], "h": R.regel_hash(ts, p, regel)}


def _opn_rij(x, r, vorige):
    ts = R.tijd(str(x.get("timestamp") or "").strip(), r.nu, r.tz, vorige)
    if ts is None:
        return None
    p = str(x.get("process_name") or "")
    try:
        pid = int(x.get("pid")) if str(x.get("pid") or "").isdigit() else None
    except (TypeError, ValueError):
        pid = None
    regel = str(x.get("line") or "")
    return {"ts": ts, "prog": p, "pid": pid, "bericht": regel[:R.MAX_BERICHT], "h": R.regel_hash(ts, p, regel)}


def opn_log(r, module, cur, data):
    """Een log van OPNsense lezen vanaf de cursor: de export-route (tekstregels, geen plafond), bij 404 de POST-zoekroute met paginering.
    Geeft (records, info)."""
    o = _opn()
    terug = _terugblik(r, cur)
    van = cur.get("ts") if cur.get("ts") is not None else r.since()
    if terug is not None:
        van = terug
    try:
        a = o.vraag(f"/api/diagnostics/log/core/{module}/export", params={"validFrom": int(van)}, ruw=True, timeout=r.rest(30))
        tekst = a.data.decode("utf-8", "replace") if isinstance(a.data, bytes) else str(a.data)
        recs, vorige = [], cur.get("ts")
        regels = [x for x in tekst.splitlines() if x.strip()]
        if len(regels) > 1:
            eerste = _opn_regel_export(regels[0], r, None)
            laatste = _opn_regel_export(regels[-1], r, None)
            if eerste and laatste and eerste["ts"] > laatste["ts"]:
                regels.reverse()                 # nieuwste eerst: chronologisch maken (fold rond de overgang)
        for x in regels:
            rec = _opn_regel_export(x, r, vorige)
            if rec is None:
                data["fouten"] = data.get("fouten", 0) + 1
                continue
            vorige = rec["ts"]
            recs.append(rec)
        return recs, {"route": "export", "ondergrens": terug}
    except o.NietGeinstalleerd as ex:
        if ex.http != 404:
            raise
    return _opn_zoek(r, module, cur, van, data), {"route": "zoek", "ondergrens": terug}


def _opn_zoek(r, module, cur, van, data):
    """De POST-zoekroute (nieuwste eerst): pagina 1; is ze vol zonder rij ouder dan de cursor, dan pagina 2…10 tot er een komt, met de
    overlap tussen pagina's ontdubbeld op positie. Lukt dat niet: data.afgekapt = {van, tot} en verder vanaf de nieuwste."""
    o = _opn()
    c_ts = van
    pagina, rijen, vorige_staart = 1, [], None
    while True:
        a = o.vraag(f"/api/diagnostics/log/core/{module}", methode="POST", timeout=r.rest(30),
                    body={"current": pagina, "rowCount": PAGINA, "searchPhrase": "", "validFrom": int(van)})
        stuk = [x for x in o.rijen(a.data)]
        sleutels = [(x.get("timestamp"), x.get("process_name"), x.get("pid"), x.get("line")) for x in stuk]
        if vorige_staart:
            overlap = 0
            for k in range(min(len(vorige_staart), len(sleutels)), 0, -1):
                if vorige_staart[-k:] == sleutels[:k]:
                    overlap = k
                    break
            stuk, sleutels = stuk[overlap:], sleutels[overlap:]
        recs = []
        for x in stuk:
            rec = _opn_rij(x, r, None)
            if rec is None:
                data["fouten"] = data.get("fouten", 0) + 1
                continue
            recs.append(rec)
        rijen += recs
        n_rijen = len(a.data.get("rows") or []) if isinstance(a.data, dict) else 0
        if n_rijen < PAGINA or any(x["ts"] < c_ts for x in recs):
            break
        if pagina >= MAX_PAGINAS or len(rijen) >= r.max_regels or r.tijd_op():
            data["afgekapt"] = {"van": int(c_ts), "tot": min((x["ts"] for x in rijen), default=int(c_ts))}
            break
        vorige_staart = sleutels[-50:]
        pagina += 1
    return rijen


def _opn_config(r, bron, data, paden):
    """nvt uit de configuratie (§17.A19): alleen als elk pad leesbaar is en geen rijen geeft; anders 'ingesteld'. Hoogstens elk uur."""
    oud = (uit_js((r.status.get(bron) or {}).get("data"), {}) or {}).get("config") or {}
    if isinstance(oud, dict) and oud.get("ts") and r.nu - int(oud["ts"]) < CONFIG_S:
        data["config"] = oud
        return bool(oud.get("ingesteld"))
    o = _opn()
    ingesteld = False
    for p, methode in paden:
        try:
            a = o.vraag(p, methode=methode, timeout=r.rest(15))
            d = a.data
            if o.rijen(d) or (isinstance(d, dict) and not ("rows" in d or "total" in d) and d):
                ingesteld = True
                break
        except Exception:
            ingesteld = True
            break
    data["config"] = {"ts": r.nu, "ingesteld": ingesteld}
    return ingesteld


def _items(recs, soort, doel, doel_ip, data):
    uit = []
    for rec in recs:
        try:
            rec["g"] = R.ontleed(rec.get("prog"), rec["bericht"], soort)
        except Exception:
            data["fouten"] = data.get("fouten", 0) + 1
            rec["g"] = None
        rec.setdefault("doel", doel)
        rec.setdefault("doel_ip", doel_ip)
        uit.append(rec)
    return uit


def lees_opnsense(r, cur, data):
    _opn_ingesteld()
    recs, info = opn_log(r, "audit", cur, data)
    rijen, deel, inf = _tijd_snede(r, recs, cur, ondergrens=info.get("ondergrens"))
    rijen = _niet_gedekt(rijen, r.gedekt(r.is_firewall))
    data.update(gelezen=inf["gelezen"], verwerkt=inf["verwerkt"], route=info["route"])
    if inf["afgekapt"]:
        data["afgekapt"] = inf["afgekapt"]
    nieuwste = max((x["ts"] for x in recs), default=None)
    if nieuwste is not None and nieuwste > r.nu + 1800:
        data["klok"] = {"verschil_s": int(nieuwste - r.nu)}
    return {"items": _items(rijen, "audit", "firewall", r.fw_ip, data), "cursor": deel}


def lees_openvpn(r, cur, data):
    _opn_ingesteld()
    if not _opn_config(r, "openvpn", data, [("/api/openvpn/instances/search", "GET"), ("/api/openvpn/export/providers", "GET")]):
        raise Nvt()
    recs, info = opn_log(r, "openvpn", cur, data)
    rijen, deel, inf = _tijd_snede(r, recs, cur, ondergrens=info.get("ondergrens"))
    rijen = _niet_gedekt(rijen, r.gedekt(r.is_firewall, "ovpn"))
    data.update(gelezen=inf["gelezen"], verwerkt=inf["verwerkt"], route=info["route"])
    if inf["afgekapt"]:
        data["afgekapt"] = inf["afgekapt"]
    items = _items(rijen, "openvpn", "firewall", r.fw_ip, data)
    peers = [x for x in items if x.get("g") is not None and x["g"].vorm == "ovpn_peer"]
    scripts = [x["ts"] for x in items if x.get("g") is not None and x["g"].vorm == "ovpn_script"]
    zonder = [x for x in peers if not any(abs(s - x["ts"]) <= R.OVPN_VENSTER_S for s in scripts)]
    if zonder:                                   # een Peer zonder scriptregel binnen ±10 s: het script staat soms alleen in het auditlog
        bekend = {(x["ts"], x["bericht"]) for x in items}
        items += [x for x in _ovpn_scripts_uit_audit(r, min(x["ts"] for x in zonder) - 15, data) if (x["ts"], x["bericht"]) not in bekend]
        items.sort(key=lambda x: x["ts"])
    return {"items": items, "cursor": deel}


def _ovpn_scripts_uit_audit(r, van, data):
    """De scriptregels (user_pass_verify, facility auth) staan soms alleen in het auditlog: als context (§17.A3), nooit zelf geteld."""
    try:
        recs, _ = opn_log(r, "audit", {"ts": int(van)}, {})
    except Exception:
        data["fouten"] = data.get("fouten", 0) + 1
        return []
    uit = []
    for rec in recs:
        e = R.ovpn_script(rec["bericht"])
        if e is not None and rec.get("prog", "").startswith("openvpn"):
            rec.update(g=e, verwerk=False, doel="firewall", doel_ip=r.fw_ip)
            uit.append(rec)
    return uit


def lees_portaal(r, cur, data):
    _opn_ingesteld()
    o = _opn()
    if not _opn_config(r, "portaal", data, [("/api/captiveportal/settings/search_zones", "GET")]):
        raise Nvt()
    try:
        recs, info = opn_log(r, "portalauth", cur, data)
    except (o.NietGeinstalleerd, o.GeenRecht):
        return _portaal_sessies(r, cur, data)
    if not recs and not cur.get("log_gezien"):
        try:
            return _portaal_sessies(r, cur, data)
        except Exception:
            pass
    rijen, deel, inf = _tijd_snede(r, recs, cur, ondergrens=info.get("ondergrens"))
    deel["log_gezien"] = bool(cur.get("log_gezien") or recs)
    data.update(gelezen=inf["gelezen"], verwerkt=inf["verwerkt"], route=info["route"])
    if inf["afgekapt"]:
        data["afgekapt"] = inf["afgekapt"]
    return {"items": _items(rijen, "portaal", "firewall", r.fw_ip, data), "cursor": deel}


def _portaal_sessies(r, cur, data):
    """Terugval (§17.A9): de sessies van het portaal; elke nieuwe sessie (behalve aanmelden via ip/mac) = één ok."""
    o = _opn()
    a = o.vraag("/api/captiveportal/session/search", timeout=r.rest(20))
    gezien = set(cur.get("sessies") or [])
    pogingen, nieuw = [], []
    for x in o.rijen(a.data):
        if str(x.get("authenticated_via") or "") in ("---ip---", "---mac---"):
            continue
        sid = hashlib.sha1(str(x.get("sessionId") or x.get("sessionid") or "").encode()).hexdigest()[:12]
        nieuw.append(sid)
        if sid in gezien:
            continue
        try:
            ts = int(float(x.get("startTime") or 0))
        except (TypeError, ValueError):
            ts = 0
        if ts < (cur.get("ts") or r.since()):
            continue
        pogingen.append(R.Poging(ts, R.adres(x.get("ipAddress")), str(x.get("userName") or ""), "gastportaal", "wachtwoord", "ok", "firewall",
                                 r.fw_ip, "", 1))
    data.update(gelezen=len(nieuw), route="sessies")
    return {"items": [], "pogingen": pogingen, "cursor": {"ts": max([cur.get("ts") or r.since()] + [p.ts for p in pogingen]),
                                                         "sessies": nieuw[-2000:], "route": "sessies"}}


def lees_wireguard(r, cur, data):
    """§17.A10: 'actief per uur': een nieuwe handshake (via latest-handshake-age, niet de klok van de firewall) geeft één ok-rij per
    (uur van de handshake, peer, endpoint-IP); latere peilingen in hetzelfde uur en een andere poort tellen niet. De eerste ronde zet
    alleen de stand."""
    _opn_ingesteld()
    if not _opn_config(r, "wireguard", data, [("/api/wireguard/server/search_server", "GET")]):
        raise Nvt()
    o = _opn()
    a = o.vraag("/api/wireguard/service/show", methode="POST", timeout=r.rest(20),
                body={"current": 1, "rowCount": -1, "searchPhrase": "", "type": ["peer"]})
    peers = dict(cur.get("peers") or {})
    eerste = not cur
    pogingen, gelezen = [], 0
    for x in o.rijen(a.data):
        if str(x.get("type") or "peer") != "peer":
            continue
        gelezen += 1
        naam = str(x.get("name") or x.get("peer") or "")[:64]
        pid = hashlib.sha1(str(x.get("public-key") or (naam + "|" + str(x.get("if") or ""))).encode()).hexdigest()[:12]
        hs = _handshake(x, r.nu)
        if hs is None:
            continue
        ip = R.adres(x.get("endpoint"))
        oud = peers.get(pid)
        if eerste:
            peers[pid] = {"hs": hs, "ip": ip, "uur": hs // 3600 * 3600}
            continue
        if oud is not None and hs <= int(oud.get("hs") or 0) + 30:
            continue                                          # dezelfde handshake (de leeftijd schommelt)
        if oud is None and hs < (cur.get("ts") or r.nu) - 30:
            peers[pid] = {"hs": hs, "ip": ip, "uur": hs // 3600 * 3600}
            continue                                          # nieuwe peer: alleen een handshake sinds de vorige peiling telt
        uur = hs // 3600 * 3600
        if oud is None or uur != oud.get("uur") or ip != oud.get("ip"):
            pogingen.append(R.Poging(hs, ip, naam, "wireguard", "sleutel", "ok", "firewall", r.fw_ip, "", 1))
        peers[pid] = {"hs": hs, "ip": ip, "uur": uur}
    data.update(gelezen=gelezen, eerste=eerste or None)
    return {"items": [], "pogingen": pogingen, "cursor": {"ts": r.nu, "peers": peers}, "max": True}


def _handshake(x, nu):
    age = x.get("latest-handshake-age")
    try:
        if age not in (None, "") and float(age) >= 0:
            return int(nu - float(age))
    except (TypeError, ValueError):
        pass
    try:
        lh = int(float(x.get("latest-handshake") or 0))
    except (TypeError, ValueError):
        return None
    return lh if lh > 0 else None


# ---------------------------------------------------------------- bestanden met een bytecursor (§17.A13)
_GECOMPRIMEERD = (".gz", ".bz2", ".xz", ".zst", ".lz4", ".zip")


def _vinger(pad, n=256):
    """sha1 van de eerste n bytes (n = min(256, grootte) bij het bewaren: een groeiend klein bestand houdt zo dezelfde afdruk)."""
    with open(pad, "rb") as f:
        return hashlib.sha1(f.read(n)).hexdigest()[:16]


def _geroteerd(pad, fc):
    """Het geroteerde bestand met het oude inode (of dezelfde vingerafdruk): <pad>.1, <pad>-*, <basis>-* (niet gecomprimeerd)."""
    basis = pad[:-4] if pad.endswith(".log") else pad
    kand = [pad + ".1", pad + ".0"] + sorted(glob.glob(glob.escape(pad) + "-*")) + sorted(glob.glob(glob.escape(basis) + "-*"))
    for k in kand:
        if k.endswith(_GECOMPRIMEERD) or not os.path.isfile(k):
            continue
        try:
            st = os.stat(k)
            if st.st_ino == fc.get("ino") or (fc.get("vinger") and _vinger(k, int(fc.get("vlen") or 256)) == fc.get("vinger")):
                return k
        except OSError:
            continue
    return None


def _lees_stuk(pad, start, verwerk_tot, eind, regels_uit, r, info, tijdgrens=None, sinds=None, houd=None, max_regel=None,
               overslaan=False):
    """Leest [start, eind) van een bestand in hele regels (in blokken van 4 MB). verwerk = de regel eindigt ≤ verwerk_tot (en, bij een
    eerste lezing, ts ≤ tijdgrens), binnen max_regels en de tijdslimiet; daarna is alles context, hoogstens CONTEXT_MB na de snede (wat
    verder ligt, wordt niet gelezen). Een regel met ts < sinds (de ondergrens van de eerste lezing) telt niet en wordt niet bewaard; de
    offset schuift er wel overheen. houd(rec) → False: de regel niet bewaren (ze telt wel voor max_regels). Een laatste regel zonder \\n
    wacht. Geeft (offset na de laatste verwerkte regel, afgekapt door max_regels of de tijd, hoogste verwerkte ts).
    max_regel (ext59, direct=True): een halve regel die langer wordt, wordt niet bewaard maar overgeslagen tot de volgende \n (geteld in
    info['te_lang']); de offset schuift er ook zonder \n overheen, zodat het geheugen begrensd blijft en de cursor niet blijft hangen.
    overslaan: [start, eerste \n] is het einde van zo'n regel; info['_overslaan'] zegt of het einde nog niet gelezen is."""
    off = nieuw_off = start
    stop = gekapt = False
    hoogste = None
    vorige = info.get("vorige_ts")
    grens_ctx = max(verwerk_tot, start) + CONTEXT_MB * MB
    with open(pad, "rb") as f:
        f.seek(start)
        pos, buf = start, b""
        while pos < eind and off < grens_ctx:
            blok = f.read(min(4 * MB, eind - pos))
            if not blok:
                break
            pos += len(blok)
            stukken = (buf + blok).split(b"\n")
            buf = stukken.pop()
            for ruw in stukken:
                einde = off + len(ruw) + 1
                kandidaat = einde <= verwerk_tot and not stop
                if overslaan:                              # het einde van een te lange regel: niet lezen, wel voorbij schuiven
                    overslaan = False
                    if kandidaat:
                        nieuw_off = einde
                    off = einde
                    if off >= grens_ctx:
                        break
                    continue
                try:
                    rec = R.syslog_regel(ruw.decode("utf-8", "replace"), r.nu, r.tz, vorige)
                except Exception:
                    rec = None
                    info["fouten"] = info.get("fouten", 0) + 1
                if rec is not None:
                    if rec["ts"] is None:                  # geen leesbare tijd: telt in data.fouten, de tijd van de vorige regel
                        info["fouten"] = info.get("fouten", 0) + 1
                        rec["ts"] = vorige
                    if rec["ts"] is not None:
                        vorige = rec["ts"]
                        oud = sinds is not None and rec["ts"] < sinds
                        if kandidaat and r.tijd_op():
                            info["afgekapt"] = "tijd"
                            stop, kandidaat, gekapt = True, False, True
                        elif kandidaat and not oud and tijdgrens is not None and rec["ts"] > tijdgrens:
                            stop, kandidaat = True, False
                        elif kandidaat and not oud and info.get("verwerkt", 0) >= r.max_regels:
                            info["afgekapt"] = "regels"
                            stop, kandidaat, gekapt = True, False, True
                        if stop:
                            grens_ctx = min(grens_ctx, nieuw_off + CONTEXT_MB * MB)
                        if not oud:
                            rec["verwerk"] = kandidaat
                            if kandidaat:
                                info["verwerkt"] = info.get("verwerkt", 0) + 1
                                hoogste = rec["ts"] if hoogste is None else max(hoogste, rec["ts"])
                            if houd is None or houd(rec):
                                regels_uit.append(rec)
                if kandidaat:
                    nieuw_off = einde
                off = einde
                if off >= grens_ctx:
                    break
            if max_regel and len(buf) > max_regel and off < grens_ctx:
                if not overslaan:
                    info["te_lang"] = info.get("te_lang", 0) + 1
                overslaan = True
                off += len(buf)
                buf = b""
                if off <= verwerk_tot and not stop:
                    nieuw_off = off
    info["vorige_ts"] = vorige
    info["_overslaan"] = overslaan and nieuw_off == off
    return nieuw_off, gekapt, hoogste


def _bestandcursor(st, vinger, vlen, off, info, oud, sinds, gekapt, hoogste):
    """{off, ino, vinger, vlen, grootte, ts, vts[, sinds][, achter]}: ts = de tijd van de laatst gelezen regel (fold), vts = de hoogste
    verwerkte ts, sinds = de ondergrens van de eerste lezing zolang er nog geen regel ≥ sinds verwerkt is, achter = deze ronde werd het
    bestand afgekapt (de volgende ronde verwerkt nog achterstand: geen klok), lang = de cursor staat midden in een te lange regel (ext59).
    """
    vts = max((x for x in ((oud or {}).get("vts"), hoogste) if x is not None), default=None)
    fc = {"off": off, "ino": st.st_ino, "vinger": vinger, "vlen": vlen, "grootte": st.st_size, "ts": info.get("vorige_ts"), "vts": vts}
    if sinds is not None and hoogste is None:
        fc["sinds"] = sinds
    if gekapt:
        fc["achter"] = True
    if info.pop("_overslaan", False):
        fc["lang"] = True
    return fc


def lees_bestand(r, pad, fc, info, sinds=None, houd=None, direct=False):
    """Eén logbestand met een bytecursor (zie _bestandcursor): nieuwe bytes, rotatie (inode), copytruncate (vingerafdruk of kleiner dan
    off), eerste lezing vanaf max(0, grootte − V5_AANM_SYSLOG_MB) met de ondergrens sinds (standaard nu − V5_AANM_TERUG_D) in de cursor tot
    een regel ≥ sinds verwerkt is. houd: zie _lees_stuk. Geeft (regels, nieuwe cursor).
    direct=True (ext59, de syslogregels van de meldwachter): verwerken tot de huidige grootte, zonder de vertraging van één ronde (§13)
    en zonder de tijdgrens nu − 150 s bij een eerste lezing; een halve laatste regel wacht nog altijd, tot ze langer is dan MAX_REGEL
    (dan wordt ze overgeslagen, zie _lees_stuk). Standaard ongewijzigd."""
    lang = MAX_REGEL if direct else None
    info.pop("_overslaan", None)
    st = os.stat(pad)
    vlen = min(256, st.st_size)
    vinger = _vinger(pad, vlen) if vlen else None
    regels = []
    info["vorige_ts"] = (fc or {}).get("ts")
    if not fc:
        sinds = r.since() if sinds is None else sinds
        start = max(0, st.st_size - syslog_mb() * MB)
        if start:
            with open(pad, "rb") as f:
                f.seek(start)
                stuk = f.read(64 * 1024)
            i = stuk.find(b"\n")
            start = start + i + 1 if i >= 0 else st.st_size
        off, gekapt, hoogste = _lees_stuk(pad, start, st.st_size, st.st_size, regels, r, info,
                                          tijdgrens=None if direct else r.nu - R.VERTRAGING_S, sinds=sinds, houd=houd, max_regel=lang)
        return regels, _bestandcursor(st, vinger, vlen, off, info, None, sinds, gekapt, hoogste)
    sinds = fc.get("sinds")
    off, grootte = int(fc.get("off") or 0), int(fc.get("grootte") or 0)
    oud_vlen = int(fc.get("vlen") or (256 if off >= 256 else 0))
    anders = bool(fc.get("vinger") and oud_vlen and _vinger(pad, oud_vlen) != fc.get("vinger"))
    nieuw_bestand = st.st_ino != fc.get("ino") or st.st_size < off or anders
    gekapt, hoogste = False, None
    if nieuw_bestand:
        oud = _geroteerd(pad, fc)
        if oud is not None:                                # het oude bestand afmaken vanaf off (alles verwerken: het groeit niet meer)
            try:
                ost = os.stat(oud)
                _, gekapt, hoogste = _lees_stuk(oud, min(off, ost.st_size), ost.st_size, ost.st_size, regels, r, info, sinds=sinds, houd=houd,
                                                max_regel=lang, overslaan=bool(lang and fc.get("lang")))
                info.pop("_overslaan", None)
            except OSError:
                info["fouten"] = info.get("fouten", 0) + 1
        info["geroteerd"] = info.get("geroteerd", 0) + 1
        off, grootte = 0, 0
    tot = st.st_size if direct else max(off, min(grootte, st.st_size))
    nieuw_off, g2, h2 = _lees_stuk(pad, off, tot, st.st_size, regels, r, info, sinds=sinds, houd=houd, max_regel=lang,
                                   overslaan=bool(lang and fc.get("lang") and not nieuw_bestand))
    hoogste = max((x for x in (hoogste, h2) if x is not None), default=None)
    return regels, _bestandcursor(st, vinger, vlen, nieuw_off, info, fc, sinds, gekapt or g2, hoogste)


def _telde_bij(lijst, tijdvak, telt, sinds_ts):
    """De tijdvakken [van, tot, open] waarin een syslogbestand voor één deel telde (§17.A5). telt: het bestand telde deze ronde; tijdvak:
    (van, tot) van de verwerkte regels of None. Een open tijdvak (de vorige ronde telde ook) groeit; anders begint een nieuw. Een tijdvak
    met tot < sinds_ts valt weg; hoogstens 20."""
    lijst = [list(x) for x in lijst if isinstance(x, list) and len(x) == 3 and x[1] >= sinds_ts]
    if not telt:
        if lijst:
            lijst[-1][2] = 0
    elif tijdvak is not None:
        if lijst and lijst[-1][2]:
            lijst[-1][0], lijst[-1][1] = min(lijst[-1][0], tijdvak[0]), max(lijst[-1][1], tijdvak[1])
        else:
            lijst.append([tijdvak[0], tijdvak[1], 1])
    return lijst[-20:]


def _deel(rec):
    """Het deel van een syslogregel voor de eigenaar (§17.A5): de regels van openvpn leest de bron openvpn, de rest het auditlog."""
    return "ovpn" if (rec.get("prog") or "").startswith("openvpn") else "rest"


def _delen(r, namen, ips):
    """(rest telt, ovpn telt, eigenaar) voor het syslogbestand van een machine. Een machine met een geauthenticeerde bron die ok is,
    telt niet. Bij de firewall per deel: de rest telt als het auditlog (opnsense) niet ok is, de openvpn-regels als de bron openvpn
    niet ok is."""
    eig = r.eigenaar(namen, ips)
    if r.is_firewall(namen, ips):
        return eig is None, not r.ok("openvpn"), eig
    return eig is None, eig is None, eig


def lees_syslog(r, cur, data):
    """Elk *.log in SYSLOG_DIR (ontwerp §4.4): alleen nieuwe bytes, eigen cursor per bestand. Een bestand van een machine waarvan de
    geauthenticeerde bron ok is, telt niet (de cursor schuift wel mee); bij de firewall per deel (_delen).
    Per bestand en deel bewaart de cursor de tijdvakken waarin het telde ('telde'): de geauthenticeerde bron slaat die na haar herstel
    over (gedekt). Alleen regels met een herkende vorm worden bewaard; is max_regels of de tijd op, dan wordt geen bestand meer gelezen.
    Rijen uit syslog zijn niet geauthenticeerd."""
    d = E("SYSLOG_DIR", "/var/log/remote") or "/var/log/remote"
    if not os.path.isdir(d):
        raise Nvt()
    try:
        namen = sorted(os.listdir(d))
    except PermissionError:
        raise Recht()
    bestanden = dict(cur.get("bestanden") or {})
    telde = {k: v for k, v in (cur.get("telde") or {}).items() if isinstance(v, dict)}
    keuze, items, info = {}, [], {"fouten": 0}
    klok = gelezen = 0
    sinds_ts = r.nu - bewaar_d() * 86400

    def sluit(naam, delen=("rest", "ovpn")):
        tl = telde.get(naam)
        if tl:
            for deel in delen:
                tl[deel] = _telde_bij(tl.get(deel) or [], None, False, sinds_ts)

    for naam in namen:
        if not naam.endswith(".log"):
            continue
        pad = os.path.join(d, naam)
        if not os.path.isfile(pad):
            continue
        doel = naam[:-4]
        dip = r.doel_ip(doel)
        ips = {dip} if dip else set()
        if r.tijd_op() or info.get("verwerkt", 0) >= r.max_regels:   # niets meer te verwerken: dit bestand de volgende ronde (achterstand)
            if bestanden.get(naam):
                bestanden[naam] = dict(bestanden[naam], achter=True)
            # de keuze blijft gelden (ook de namen uit het HOSTNAME-veld van vorige rondes): anders telt de inspecteur deze machine
            # nu, en de volgende ronde het bestand dezelfde aanmeldingen nog eens
            rest, ovpn, eig = _delen(r, {doel} | set((telde.get(naam) or {}).get("n") or []), ips)
            keuze[doel] = "telt" if rest else eig
            continue
        oud = bestanden.get(naam) or {}
        rest, ovpn, eig = _delen(r, {doel}, ips)
        pf = {"klok": {}, "host": None, "tijdvak": {}, "gelezen": 0}

        def houd(rec, pf=pf, eerste=not oud, achter=bool(oud.get("achter"))):
            pf["gelezen"] += 1
            if pf["host"] is None and rec.get("host"):
                pf["host"] = rec["host"]
            if rec["verwerk"]:
                deel = _deel(rec)
                # klok: > 1 d in de toekomst, of > 1 d oud bij nieuwe bytes (niet in de eerste lezing en niet bij achterstand)
                if rec["ts"] - r.nu > 86400 or (not eerste and not achter and r.nu - rec["ts"] > 86400):
                    pf["klok"][deel] = pf["klok"].get(deel, 0) + 1
                tv = pf["tijdvak"].setdefault(deel, [rec["ts"], rec["ts"]])
                tv[0], tv[1] = min(tv[0], rec["ts"]), max(tv[1], rec["ts"])
            try:
                rec["g"] = R.ontleed(rec.get("prog"), rec["bericht"], "syslog")
            except Exception:
                info["fouten"] += 1
                rec["g"] = None
            return rec["g"] is not None

        try:
            if not rest and not ovpn:
                st = os.stat(pad)
                vlen = min(256, st.st_size)
                bestanden[naam] = {"off": st.st_size, "ino": st.st_ino, "vinger": _vinger(pad, vlen) if vlen else None, "vlen": vlen,
                                   "grootte": st.st_size, "ts": oud.get("ts"), "vts": oud.get("vts")}
                keuze[doel] = eig
                sluit(naam)
                continue
            regels, fc = lees_bestand(r, pad, oud or None, info, houd=houd)
        except PermissionError:
            info["recht"] = info.get("recht", 0) + 1
            continue
        except OSError:
            info["fouten"] += 1
            continue
        host = pf["host"]
        if host and _kaal(host) != _kaal(doel):                     # ook het HOSTNAME-veld van de regels (§17.A5)
            rest2, ovpn2, eig2 = _delen(r, {host}, set())
            rest, ovpn, eig = rest and rest2, ovpn and ovpn2, eig or eig2
        bestanden[naam] = fc
        if not rest and not ovpn:
            keuze[doel] = eig
            sluit(naam)
            continue
        keuze[doel] = "telt" if rest else eig
        telt = {"rest": rest, "ovpn": ovpn}
        for rec in regels:
            if telt[_deel(rec)]:
                rec.update(doel=doel, doel_ip=dip, h=None)
                items.append(rec)
        klok += sum(n for deel, n in pf["klok"].items() if telt[deel])
        gelezen += pf["gelezen"]
        tl = telde.setdefault(naam, {})
        tl.update(n=sorted({doel, host} - {None}), ip=dip)
        for deel in ("rest", "ovpn"):
            tl[deel] = _telde_bij(tl.get(deel) or [], pf["tijdvak"].get(deel) if telt[deel] else None, telt[deel], sinds_ts)
    if info.get("recht") and not items and not any(k == "telt" for k in keuze.values()):
        raise Recht()
    bekend = {n for n in namen if n.endswith(".log")}
    bestanden = {k: v for k, v in bestanden.items() if k in bekend}
    telde = {k: v for k, v in telde.items() if k in bekend and (v.get("rest") or v.get("ovpn"))}
    data.update(gelezen=gelezen, verwerkt=info.get("verwerkt", 0), keuze=keuze, fouten=info.get("fouten", 0),
                bestanden=len(bekend))
    if info.get("afgekapt"):
        data["afgekapt"] = info["afgekapt"]
    if klok:
        data["klok"] = klok
    items.sort(key=lambda x: x["ts"])
    cursor = {"bestanden": bestanden}
    if telde:
        cursor["telde"] = telde
    return {"items": items, "cursor": cursor}


# ---------------------------------------------------------------- deze server (journal of auth.log)
def _journalctl():
    return JOURNALCTL or shutil.which("journalctl")


_RECHT_TEKST = ("insufficient permissions", "not seeing messages from other users", "permission denied")


def lees_server(r, cur, data):
    """Het sshd-log van deze server: het journal, en alleen als journalctl ontbreekt of geen recht heeft auth.log (§17.A19). Een
    time-out of een andere fout van journalctl wordt status 'fout' en de cursor blijft: een tijdelijke wissel naar auth.log zou
    dezelfde aanmeldingen opnieuw tellen. Bij een echte wissel begint de andere modus bij de cursor van de vorige, niet bij TERUG_D."""
    jc = _journalctl()
    modus = cur.get("modus")
    if jc and os.path.exists(jc):
        try:
            if modus == "journal":
                jcur = cur
            else:                                       # bestand → journal: vanaf de hoogste verwerkte ts van auth.log
                vts = (cur.get("bestand") or {}).get("vts") if modus == "bestand" else None
                jcur = {"ts": int(vts)} if vts is not None else {}
            return _lees_journal(r, jc, jcur, data)
        except (Recht, FileNotFoundError, PermissionError):
            if not os.path.exists(AUTHLOG):
                raise
    if not os.path.exists(AUTHLOG):
        raise Nvt()
    info = {"fouten": 0}
    if modus == "bestand":
        fc, sinds = cur.get("bestand"), None
    else:                                               # journal → bestand: de eerste lezing vanaf de journalcursor
        fc, sinds = None, (cur.get("ts") if modus == "journal" else None)
    try:
        regels, fc = lees_bestand(r, AUTHLOG, fc, info, sinds=sinds, houd=lambda rec: (rec.get("prog") or "") in R.SSH_PROGS)
    except PermissionError:
        raise Recht()
    items = []
    for rec in _niet_gedekt(regels, r.gedekt(r.is_server)):
        rec.update(doel="deze server", doel_ip=r.lan_ip, g=R.ontleed(rec["prog"], rec["bericht"], "ssh"))
        items.append(rec)
    data.update(gelezen=len(items), verwerkt=info.get("verwerkt", 0), modus="bestand", fouten=info["fouten"])
    if info.get("afgekapt"):
        data["afgekapt"] = info["afgekapt"]
    return {"items": items, "cursor": {"modus": "bestand", "bestand": fc}}


def _bericht(x):
    m = x.get("MESSAGE")
    if isinstance(m, list):
        try:
            return bytes(int(b) & 0xFF for b in m).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return ""
    return str(m or "")


def _lees_journal(r, jc, cur, data):
    van = cur.get("ts") if cur.get("ts") is not None else r.since()
    terug = _terugblik(r, cur)
    if terug is not None:
        van = terug
    p = subprocess.run([jc, "_COMM=sshd", "_COMM=sshd-session", "--since", f"@{int(van)}", "-o", "json", "--no-pager",
                        "--output-fields=MESSAGE,_PID,SYSLOG_IDENTIFIER,_COMM,__REALTIME_TIMESTAMP"],
                       capture_output=True, text=True, timeout=r.rest(30), env=dict(os.environ, SYSTEMD_COLORS="0", LC_ALL="C"))
    fout = (p.stderr or "").lower()
    recs = []
    for regel in (p.stdout or "").splitlines():
        if not regel.startswith("{"):
            fout += " " + regel.lower()
            continue
        try:
            x = json.loads(regel)
            ts = int(x.get("__REALTIME_TIMESTAMP")) // 1000000
        except (ValueError, TypeError):
            data["fouten"] = data.get("fouten", 0) + 1
            continue
        prog = str(x.get("SYSLOG_IDENTIFIER") or x.get("_COMM") or "")
        pid = int(x["_PID"]) if str(x.get("_PID") or "").isdigit() else None
        tekst = _bericht(x)[:R.MAX_BERICHT]
        recs.append({"ts": ts, "prog": prog, "pid": pid, "bericht": tekst, "h": R.regel_hash(ts, prog, pid, tekst)})
    if not recs and any(t in fout for t in _RECHT_TEKST):
        raise Recht()
    if p.returncode != 0 and not recs:
        raise ValueError("journalctl")
    rijen, deel, inf = _tijd_snede(r, recs, cur, ondergrens=terug)
    deel["modus"] = "journal"
    items = []
    for rec in _niet_gedekt(rijen, r.gedekt(r.is_server)):
        rec.update(doel="deze server", doel_ip=r.lan_ip, g=R.ontleed(rec["prog"] if rec["prog"] in R.SSH_PROGS else "sshd", rec["bericht"], "ssh"))
        items.append(rec)
    data.update(gelezen=inf["gelezen"], verwerkt=inf["verwerkt"], modus="journal")
    if inf["afgekapt"]:
        data["afgekapt"] = inf["afgekapt"]
    return {"items": items, "cursor": deel}


# ---------------------------------------------------------------- Proxmox (§17.A7)
def _pve_pin(r):
    from ..netwerk import omada
    if E("V5_PVE_PIN"):
        return omada.norm_fp(E("V5_PVE_PIN")) or "ongeldig"
    try:
        rij = r.c.execute("SELECT data FROM prs_teller WHERE toestel='auto:pve'").fetchone()
        d = uit_js(rij["data"], {}) if rij else {}
        return omada.norm_fp((d or {}).get("pin")) if isinstance(d, dict) else None
    except sqlite3.Error:
        return None


class _Pve:
    """GET op de Proxmox-API met PVE_TOKEN, alleen over https; de vingerafdruk van het certificaat wordt gecontroleerd als ze bekend is
    (V5_PVE_PIN of de pin die 📈 Prestaties onthield)."""

    def __init__(self, r):
        from ..netwerk import omada
        self.r = r
        url, self.token = (E("PVE_URL", "") or "").strip().rstrip("/"), E("PVE_TOKEN", "") or ""
        if not (url and self.token):
            raise Nvt()
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or not u.hostname or not re.fullmatch(r"[\x21-\x7e]{1,512}", self.token):
            raise ValueError("PVE_URL/PVE_TOKEN")
        self.host, self.poort, self.pad = u.hostname, u.port or 443, (u.path or "").rstrip("/")
        self.pin = _pve_pin(r)
        if self.pin == "ongeldig":
            raise ValueError("V5_PVE_PIN")
        self._omada = omada

    def get(self, pad, params=None):
        import ssl
        from ..prestaties.bronnen import _pve_context
        pin = self.pin

        def controle(fp):
            if pin and fp != pin:
                raise ssl.SSLError("vingerafdruk anders")

        q = ("?" + urllib.parse.urlencode(params)) if params else ""
        c = self._omada._PinVerbinding(self.host, self.poort, context=_pve_context(), timeout=self.r.rest(20), controle=controle)
        try:
            c.request("GET", self.pad + "/api2/json" + pad + q, headers={"Authorization": f"PVEAPIToken={self.token}", "Accept": "application/json"})
            resp = c.getresponse()
            body = resp.read(32 * MB)
        finally:
            c.close()
        if resp.status == 401:
            raise TokenGeweigerd()
        if resp.status == 403:
            raise Recht()
        if resp.status >= 400:
            raise ValueError(f"HTTP {resp.status}")
        return (json.loads(body.decode("utf-8", "replace")) or {}).get("data")


def _pve_zone(t):
    """De zone van een node uit /nodes/<n>/time: ZoneInfo(timezone) als die klopt met localtime − time, anders die vaste offset."""
    try:
        offset = int(t.get("localtime")) - int(t.get("time"))
    except (TypeError, ValueError):
        offset = 0
    try:
        from zoneinfo import ZoneInfo
        tz = ZoneInfo(str(t.get("timezone") or ""))
        if abs(datetime.fromtimestamp(int(t.get("time")), tz).utcoffset().total_seconds() - offset) <= 60:
            return tz
    except Exception:
        pass
    return timezone(timedelta(seconds=max(-86400 + 1, min(86400 - 1, offset))))


def _pve_dubbel(ts, tz):
    """De lokale tijd van ts bestaat twee keer (het dubbele uur bij de overgang naar wintertijd)."""
    d = datetime.fromtimestamp(ts, tz).replace(tzinfo=None)
    return d.replace(tzinfo=tz, fold=0).timestamp() != d.replace(tzinfo=tz, fold=1).timestamp()


def lees_proxmox(r, cur, data):
    api = _Pve(r)
    nodes = []
    try:
        for x in api.get("/cluster/status") or []:
            if isinstance(x, dict) and x.get("type") == "node":
                nodes.append({"naam": str(x.get("name") or ""), "ip": R.adres(x.get("ip")) if x.get("ip") else None,
                              "online": bool(x.get("online", 1))})
    except Recht:
        raise
    except Exception:
        nodes = []
    if not nodes:
        for x in api.get("/nodes") or []:
            if isinstance(x, dict) and x.get("node"):
                nodes.append({"naam": str(x["node"]), "ip": None, "online": x.get("status", "online") == "online"})
    per_node = dict(cur.get("nodes") or {})
    items, stand = [], []
    info = {"gelezen": 0, "verwerkt": 0}
    for n in nodes:
        naam = re.sub(r"[^A-Za-z0-9._-]", "", n["naam"])[:64]
        if not naam or not n["online"] or r.tijd_op():
            stand.append({"naam": naam, "ip": n["ip"], "ok": False})
            continue
        tz = _pve_zone(api.get(f"/nodes/{naam}/time") or {})
        nc = dict(per_node.get(naam) or {})
        since = nc.get("ts") if nc.get("ts") is not None else r.since()
        until = min(since + PVE_VENSTER_S, r.nu)
        # since/until zijn lokale tijd van de node (zonder zone): valt er een in het dubbele uur van de overgang naar wintertijd, dan
        # vragen we een uur vroeger (since) of later (until), tot de tijd eenduidig is; de rest ontdubbelt _tijd_snede (§17.A11)
        van, tot = since, until
        while _pve_dubbel(van, tz):
            van -= 3600
        while _pve_dubbel(tot, tz):
            tot += 3600
        lokaal = lambda ts: datetime.fromtimestamp(ts, tz).strftime("%Y-%m-%d %H:%M:%S")
        rij = api.get(f"/nodes/{naam}/syslog", {"since": lokaal(van), "until": lokaal(tot), "limit": PVE_LIMIET}) or []
        vol = len(rij) >= PVE_LIMIET
        recs, vorige = [], None
        for x in rij:
            if not isinstance(x, dict):
                continue
            tekst = str(x.get("t") or "")
            try:                                        # per regel met de zone van de node en de fold (de oudste eerst)
                rec = R.syslog_regel(tekst, r.nu, tz, vorige)
            except Exception:
                rec = None
            if rec is None or rec["ts"] is None:
                continue
            vorige = rec["ts"]
            rec["h"] = R.regel_hash(rec["ts"], tekst)
            recs.append(rec)
        grens = min(r.nu, until) - R.VERTRAGING_S
        if vol and recs:
            grens = min(grens, max(x["ts"] for x in recs) - 1)
        rijen, deel, inf = _tijd_snede(r, recs, nc, grens=grens)
        if not vol and not inf["afgekapt"] and grens > deel["ts"]:
            deel = {"ts": grens, "hashes": []}          # niets meer tot de snede: het venster schuift op (anders blijft het staan)
        per_node[naam] = deel
        rijen = _niet_gedekt(rijen, r.gedekt(lambda namen, ips, n=n: r.is_node(n, namen, ips)))
        info["gelezen"] += inf["gelezen"]
        info["verwerkt"] += inf["verwerkt"]
        if inf["afgekapt"]:
            data["afgekapt"] = inf["afgekapt"]
        for rec in rijen:
            rec.update(doel=naam, doel_ip=n["ip"], g=R.ontleed(rec.get("prog"), rec["bericht"], "syslog"))
            items.append(rec)
        stand.append({"naam": naam, "ip": n["ip"], "ok": True, "achter": vol or until < r.nu or None})
    data.update(gelezen=info["gelezen"], verwerkt=info["verwerkt"], nodes=stand,
                achter=any(x.get("achter") for x in stand) or None)
    items.sort(key=lambda x: x["ts"])
    return {"items": items, "cursor": {"nodes": per_node}}


# ---------------------------------------------------------------- inspecteur (`last`, §17.A12)
def lees_inspecteur(r, cur, data):
    c = r.c
    try:
        hosts = {x["id"]: dict(x) for x in c.execute("SELECT id, hostname, ip, gebruiker FROM host")}
    except sqlite3.Error:
        hosts = {}
    if cur.get("id") is None:
        rij = c.execute("SELECT MAX(id) FROM inspectie_log WHERE commando='linux.last' AND ts < ?", (r.since(),)).fetchone()
        cur = {"id": (rij[0] or 0) if rij else 0, "hosts": {}}
    per_host = dict(cur.get("hosts") or {})
    hoogste = int(cur.get("id") or 0)
    pogingen, keuze, afgekapt = [], {}, []
    rijen = c.execute("SELECT id, host, ts, args, uitvoer FROM inspectie_log WHERE commando='linux.last' AND ok=1 AND id > ? ORDER BY id LIMIT 500",
                      (hoogste,)).fetchall()
    for x in rijen:
        if r.tijd_op():
            data["afgekapt"] = "tijd"
            break
        hoogste = max(hoogste, x["id"])
        p = hosts.get(x["host"]) or {"hostname": x["host"], "ip": None}
        doel = str(p.get("hostname") or x["host"] or "?")[:64]
        eig = r.eigenaar({doel}, {p.get("ip")} if p.get("ip") else set()) or _syslog_eigenaar(r, doel, p.get("ip"))
        if eig:
            keuze[doel] = eig
            continue
        keuze[doel] = "telt"
        eerste = x["host"] not in per_host      # niet t is None: na een inspectie zonder logins heeft de host wel staat (t = None)
        hc = dict(per_host.get(x["host"]) or {})
        sleutels, t = set(hc.get("k") or []), hc.get("t")
        logins = []
        regels = [z for z in str(x["uitvoer"] or "").splitlines() if z.strip() and not z.lstrip().startswith(("wtmp", "wtmpdb"))]
        for z in regels:
            try:
                l = R.last_regel(z, x["ts"] or r.nu, r.tz)
            except Exception:
                data["fouten"] = data.get("fouten", 0) + 1
                continue
            if l is not None:
                l["regel"] = z
                logins.append(l)
        m = re.search(r"(\d+)\s*$", str(x["args"] or ""))
        n_max = int(m.group(1)) if m else 30
        if logins and len(regels) >= n_max and t is not None and min(l["ts"] for l in logins) > t:
            afgekapt.append(doel)
        for l in logins:
            if l["sleutel"] in sleutels or (t is not None and l["ts"] < t - 7 * 86400):
                continue
            sleutels.add(l["sleutel"])
            if eerste and l["ts"] < r.since():
                continue                       # een host zonder staat: zijn eerste lezing tot V5_AANM_TERUG_D terug (de sleutel blijft)
            pogingen.append(R.Poging(l["ts"], l["van"], l["gebruiker"], l["dienst"], "", "ok", doel, p.get("ip"), l["regel"], 1))
        nieuw_t = max([t or 0] + [l["ts"] for l in logins]) or None
        houd = {s for s in sleutels if nieuw_t is None or int(s.rsplit("|", 1)[1]) * 60 >= nieuw_t - 8 * 86400}
        per_host[x["host"]] = {"t": nieuw_t, "k": sorted(houd)[-500:]}
    data.update(gelezen=len(rijen), keuze=keuze)
    if afgekapt:
        data["afgekapt"] = "n"
        data["afgekapt_hosts"] = afgekapt[:20]
        data["tip"] = "De uitvoer van 'last' was vol: verhoog N van linux.last in het profiel van de host."
    return {"items": [], "pogingen": pogingen, "cursor": {"id": hoogste, "hosts": per_host}}


def _syslog_eigenaar(r, doel, ip):
    """Een host met een eigen syslogbestand dat telt (de syslogbron aan en ok): dan levert de inspecteur geen `last`-rijen."""
    if "syslog" not in bronnen_aan() or not r.ok("syslog"):
        return None
    d = uit_js((r.status.get("syslog") or {}).get("data"), {}) or {}
    for naam, k in (d.get("keuze") or {}).items():
        if k == "telt" and (_kaal(naam) == _kaal(doel) or (ip and r.doel_ip(naam) == R.adres(ip))):
            return "syslog"
    return None


# ---------------------------------------------------------------- het koppelen van de app (verslag2 schrijflog)
def lees_app(r, cur, data):
    try:
        c1 = _ro(_v1_pad())
    except sqlite3.Error:
        raise Nvt()
    try:
        try:
            c1.execute("SELECT 1 FROM schrijflog LIMIT 1")
        except sqlite3.Error:
            data["gelezen"] = 0
            return {"items": [], "pogingen": [], "cursor": {"id": cur.get("id")}}   # nog geen schrijflog: de eerste lezing komt later
        if cur.get("id") is None:
            rij = c1.execute("SELECT MAX(id) FROM schrijflog WHERE ts < ?", (r.since(),)).fetchone()
            cur = {"id": (rij[0] or 0) if rij else 0}
        rijen = c1.execute("SELECT id, ts, status, ip FROM schrijflog WHERE id > ? AND pad='/api/app/pair' ORDER BY id LIMIT ?",
                           (int(cur["id"]), r.max_regels)).fetchall()
        hoogste = int(cur["id"])
        if rijen:
            hoogste = max(hoogste, rijen[-1]["id"])
        if len(rijen) < r.max_regels:
            hoogste = max(hoogste, (c1.execute("SELECT MAX(id) FROM schrijflog").fetchone()[0] or 0))
        else:
            data["afgekapt"] = "regels"
    finally:
        c1.close()
    pogingen = []
    for x in rijen:
        res = "ok" if x["status"] == 200 else "mislukt" if x["status"] in (400, 401, 403) else None
        if res is None:
            continue
        pogingen.append(R.Poging(int(x["ts"] or r.nu), R.adres(x["ip"]), "", "app", "", res, "deze server", r.lan_ip,
                                 f"POST /api/app/pair {x['status']}", 1))
    data["gelezen"] = len(rijen)
    return {"items": [], "pogingen": pogingen, "cursor": {"id": hoogste}}


LEZERS = {"opnsense": lees_opnsense, "openvpn": lees_openvpn, "portaal": lees_portaal, "wireguard": lees_wireguard, "server": lees_server,
          "proxmox": lees_proxmox, "syslog": lees_syslog, "inspecteur": lees_inspecteur, "app": lees_app}


# ---------------------------------------------------------------- van pogingen naar rijen (§17.B1, B2, A14)
def rijen(r, bron, pogingen, data, n_actief=1):
    """Pogingen → {(uur, bron, van, gebruiker, doel, dienst, methode, resultaat): {n, eerst, laatst, doel_ip, voorbeeld}} na het beleid voor
    gebruikersnamen en de groepsgrens per bron (max(2000, 20000 / aantal actieve bronnen))."""
    uit = {}
    grens = max(2000, 20000 // max(1, n_actief))
    for p in pogingen:
        van = p.van if p.van else R.ONBEKEND_VAN
        naam, verd = R.gebruiker_veilig(p.gebruiker, p.resultaat, r.geheimen, r.gekend, R.publiek(van), bron, p.doel, van, r.red, p.dienst)
        if verd:
            data["verdacht"] = data.get("verdacht", 0) + 1
        dienst = p.dienst
        if dienst == "ssh" and p.gebruiker in r.inspecteurs and van in r.eigen:
            dienst = "inspecteur"                                   # §17.A6: de eigen inspecteur, standaard verborgen
        merk = (lambda w, _d=p.doel, _v=van: r.red.merk("aanm", f"{bron}/{_d}/{_v}", w))
        vb = R.voorbeeld_veilig(p.regel or "", p.gebruiker, naam, p.resultaat, r.geheimen, merk, p.onbegrensd) if p.regel else ""
        uur = int(p.ts) // 3600 * 3600
        k = (uur, bron, van, naam, str(p.doel or "?")[:64], dienst, p.methode or "", p.resultaat)
        if k not in uit and len(uit) >= grens:
            data["meer_adressen"] = data.get("meer_adressen", 0) + p.n
            k = (uur, bron, R.MEER_ADRESSEN, R.MEER_NAMEN, k[4], dienst, "", p.resultaat)
            vb = ""
        x = uit.get(k)
        if x is None:
            uit[k] = {"n": p.n, "eerst": int(p.ts), "laatst": int(p.ts), "doel_ip": p.doel_ip, "voorbeeld": vb}
        else:
            x["n"] += p.n
            x["eerst"] = min(x["eerst"], int(p.ts))
            if int(p.ts) >= x["laatst"]:
                x["voorbeeld"] = vb
            x["laatst"] = max(x["laatst"], int(p.ts))
            x["doel_ip"] = x["doel_ip"] or p.doel_ip
    return uit


def _namengrens(c, rij, data):
    """§17.A14: hoogstens 50 namen per (uur, bron, van, doel, dienst, resultaat), de namen die al in aanm staan meegeteld; een bestaande
    naam telt altijd in zijn eigen rij."""
    per = {}
    for k in rij:
        if k[3] not in ("", R.MEER_NAMEN):
            per.setdefault((k[0], k[1], k[2], k[4], k[5], k[7]), []).append(k)
    uit = dict(rij)
    for (uur, bron, van, doel, dienst, res), sleutels in per.items():
        namen = {k[3] for k in sleutels}
        bestaand = {x[0] for x in c.execute("SELECT DISTINCT gebruiker FROM aanm WHERE uur=? AND bron=? AND van=? AND doel=? AND dienst=? AND"
                                            " resultaat=?", (uur, bron, van, doel, dienst, res))} - {"", R.MEER_NAMEN}
        nieuw = [n for n in dict.fromkeys(k[3] for k in sleutels) if n not in bestaand]
        ruimte = max(0, NAMEN_MAX - len(bestaand))
        if len(namen - bestaand) <= ruimte:
            continue
        te_veel = set(nieuw[ruimte:])
        for k in sleutels:
            if k[3] in te_veel:
                x = uit.pop(k)
                k2 = (k[0], k[1], k[2], R.MEER_NAMEN, k[4], k[5], k[6], k[7])
                data["meer_namen"] = data.get("meer_namen", 0) + x["n"]
                y = uit.get(k2)
                if y is None:
                    uit[k2] = dict(x, voorbeeld="")
                else:
                    y["n"] += x["n"]
                    y["eerst"], y["laatst"] = min(y["eerst"], x["eerst"]), max(y["laatst"], x["laatst"])
    return uit


_UPSERT = ("INSERT INTO aanm(uur, bron, van, gebruiker, doel, dienst, methode, resultaat, n, eerst, laatst, doel_ip, voorbeeld) "
           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(uur, bron, van, gebruiker, doel, dienst, methode, resultaat) DO UPDATE SET ")
UPSERT_SOM = _UPSERT + ("n=n+excluded.n, eerst=MIN(eerst, excluded.eerst), laatst=MAX(laatst, excluded.laatst), "
                        "doel_ip=COALESCE(excluded.doel_ip, doel_ip), voorbeeld=COALESCE(excluded.voorbeeld, voorbeeld)")
UPSERT_MAX = _UPSERT + ("n=MAX(n, excluded.n), eerst=MIN(eerst, excluded.eerst), laatst=MAX(laatst, excluded.laatst), "
                        "doel_ip=COALESCE(excluded.doel_ip, doel_ip), voorbeeld=COALESCE(excluded.voorbeeld, voorbeeld)")


def schrijf(c, bron, oud_cursor, cursor, rij, verlengingen, data, ts, maximum=False):
    """Eén transactie: de bewaakte cursor (UPDATE … WHERE cursor IS <oud>), de namengrens, de upserts en de verlengingen. Een andere
    schrijver die sneller was → Bezet (alles teruggedraaid)."""
    with werkdb.transactie(c):
        c.execute("INSERT OR IGNORE INTO aanm_bron(id) VALUES(?)", (bron,))
        cur = c.execute("UPDATE aanm_bron SET cursor=?, ts=?, laatst_ok=?, status='ok', fout=NULL, tip=?, data=? WHERE id=? AND cursor IS ?",
                        (js(cursor), ts, ts, data.get("tip") or None, js(data), bron, oud_cursor))
        if cur.rowcount != 1:
            raise Bezet()
        rij = _namengrens(c, rij, data)
        c.execute("UPDATE aanm_bron SET data=? WHERE id=?", (js(data), bron))
        c.executemany(UPSERT_MAX if maximum else UPSERT_SOM,
                      [k + (x["n"], x["eerst"], x["laatst"], x["doel_ip"], x["voorbeeld"]) for k, x in rij.items()])
        for k, laatst in verlengingen.items():
            c.execute("UPDATE aanm SET laatst=MAX(laatst, ?) WHERE uur=? AND bron=? AND van=? AND gebruiker=? AND doel=? AND dienst=? AND "
                      "methode=? AND resultaat=?", (laatst,) + k)
    return len(rij)


def zet_status(c, bron, status, ts, fout=None, tip=None, data=None):
    """De stand van een bron die niet ok was (fout, recht, nvt, uit): de cursor blijft."""
    with werkdb.transactie(c):
        c.execute("INSERT INTO aanm_bron(id, ts, status, fout, tip, data) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET ts=excluded.ts, "
                  "status=excluded.status, fout=excluded.fout, tip=excluded.tip, data=excluded.data", (bron, ts, status, fout, tip, js(data or {})))


# ---------------------------------------------------------------- één bron
def bereken(r, bron, n_actief=1):
    """Leest en telt één bron (schrijft niets). Geeft {bron, status, fout, tip, data, oud, cursor, rijen, verlengingen, maximum}."""
    oud_rij = r.status.get(bron) or {}
    oud = oud_rij.get("cursor")
    cur = uit_js(oud, {}) or {}
    data = {"laatst_gedaan": r.nu, "fouten": 0}
    uit = {"bron": bron, "oud": oud, "data": data, "status": "ok", "fout": None, "tip": None}
    t0 = time.time()
    r.begin_bron()
    r.stap = "lezen"
    try:
        lz = LEZERS[bron](r, cur if isinstance(cur, dict) else {}, data)
        r.stap = "tellen"
        items = lz.get("items") or []
        comb = R.combineer(items, (cur or {}).get("staat") if isinstance(cur, dict) else None, r.nu)
        pogingen = list(lz.get("pogingen") or []) + comb["pogingen"]
        for k in ("onbekend", "zonder_aanmelding"):
            if comb["tel"][k]:
                data[k] = data.get(k, 0) + comb["tel"][k]
        cursor = dict(lz["cursor"])
        if items:
            cursor["staat"] = comb["staat"]
        elif isinstance(cur, dict) and cur.get("staat"):
            cursor["staat"] = cur["staat"]
        rij = rijen(r, bron, pogingen, data, n_actief)
        verl = {}
        for p in comb["verlengingen"]:
            k = rijen(r, bron, [p._replace(n=1)], {}, n_actief)
            for kk, x in k.items():
                verl[kk[:8]] = max(verl.get(kk[:8], 0), x["laatst"])
        data.update(nieuw=sum(p.n for p in pogingen), groepen=len(rij))
        if data.get("klok") and bron == "syslog":
            data["tip"] = NTP_TIP
        uit.update(cursor=cursor, rijen=rij, verlengingen=verl, maximum=bool(lz.get("max")))
    except TokenGeweigerd:
        uit.update(status="recht", tip=PVE_TOKEN_TIP, fout=f"{bron}/{r.stap}: token geweigerd")
    except Recht:
        uit.update(status="recht", tip=BRON_TIP.get(bron) or None, fout=f"{bron}/{r.stap}: geen recht")
    except Nvt:
        uit.update(status="nvt")
    except Exception as ex:
        if _is_recht(ex):
            tip = OPN_SLEUTEL_TIP if getattr(ex, "http", None) == 401 else BRON_TIP.get(bron) or None
            uit.update(status="recht", tip=tip, fout=_fout_tekst(bron, r.stap, ex))
        else:
            log(bron, r.stap, type(ex).__name__)
            uit.update(status="fout", fout=_fout_tekst(bron, r.stap, ex), tip=FOUT_TIP.get(bron) or None)
    data["ms"] = int((time.time() - t0) * 1000)
    if uit["status"] != "ok":
        data = {k: data[k] for k in ("laatst_gedaan", "ms", "config", "nodes") if k in data}
        if bron == "proxmox" and "nodes" not in data:     # de laatst gekende nodes: de gratie van één ronde (§17.A5) geldt ook hier
            vorige = (uit_js(oud_rij.get("data"), {}) or {}).get("nodes")
            if isinstance(vorige, list):
                data["nodes"] = vorige
        uit["data"] = data
    elif r.tijd_op() and not data.get("afgekapt"):
        data["afgekapt"] = "tijd"
    return uit


def _is_recht(ex):
    try:
        from ..bronnen import opnsense as o
        if isinstance(ex, o.GeenRecht):
            return True
    except Exception:
        pass
    return isinstance(ex, PermissionError)


def bewaar(r, uitk):
    """Schrijft de uitkomst van bereken(): ok → schrijf() (bewaakt), anders zet_status(). Geeft het aantal groepen, of None (bezet)."""
    bron = uitk["bron"]
    if uitk["status"] != "ok":
        zet_status(r.c, bron, uitk["status"], r.nu, uitk["fout"], uitk["tip"], uitk["data"])
        return 0
    try:
        n = schrijf(r.c, bron, uitk["oud"], uitk["cursor"], uitk["rijen"], uitk["verlengingen"], uitk["data"], r.nu, uitk["maximum"])
    except Bezet:
        uitk["status"] = "bezet"
        return None
    r.ok_nu.add(bron)
    return n


def volgorde(r, bronnen):
    """§17.A15: de bron die het langst niet aan de beurt kwam eerst."""
    def sleutel(b):
        d = uit_js((r.status.get(b) or {}).get("data"), {}) or {}
        return (int(d.get("laatst_gedaan") or 0), BRONNEN.index(b))
    return sorted(bronnen, key=sleutel)


def ronde(c, nu=None, ctx=None, droog=False, alleen=None):
    """Eén ronde over alle bronnen. Geeft {bron: uitkomst} (zonder rijen, behalve droog). Met droog=True wordt niets geschreven."""
    r = Ronde(c, nu, ctx, droog)
    aan_ = bronnen_aan()
    uit = {}
    for b in BRONNEN:
        if b not in aan_ and (alleen is None or b in alleen):
            uit[b] = {"bron": b, "status": "uit", "data": {}}
            if not droog:
                zet_status(c, b, "uit", r.nu, data={"laatst_gedaan": r.nu})
    actief = [b for b in aan_ if alleen is None or b in alleen]
    for b in volgorde(r, actief):
        if ctx is not None and ctx.rest_s() < RUST_S:
            uit[b] = {"bron": b, "status": "overgeslagen", "data": {}}
            continue
        u = bereken(r, b, len(actief))
        if not droog:
            try:
                bewaar(r, u)
            except sqlite3.Error as ex:                  # werk.db weigert (bv. bezet na de timeout): deze bron niet, de rest wel
                log(b, "schrijven", type(ex).__name__)
                u.update(status="fout", fout=_fout_tekst(b, "schrijven", ex), tip=None,
                         data={k: (u.get("data") or {}).get(k) for k in ("laatst_gedaan", "ms") if k in (u.get("data") or {})})
                try:
                    zet_status(c, b, "fout", r.nu, u["fout"], None, u["data"])
                except sqlite3.Error:
                    pass
        elif u["status"] == "ok":
            r.ok_nu.add(b)
        if u["status"] != "bezet":              # de volgende bronnen van deze ronde zien de nodes en de keuze van deze
            r.status[b] = dict(r.status.get(b) or {}, status=u["status"], data=js(u.get("data") or {}))
            if b == "syslog" and u["status"] == "ok":       # en de tijdvakken waarin een syslogbestand telde (gedekt)
                t = (u.get("cursor") or {}).get("telde")
                r.telde = t if isinstance(t, dict) else {}
        uit[b] = u
    return uit


def taak(taak_, ctx=None):
    """De werkertaak 'aanmeldingen'. Het resultaat noemt alleen tellingen (geen namen, adressen of regels)."""
    from . import actief
    if not actief():
        return {"overgeslagen": "V5_AANM=0"}
    c = werkdb.verbind()
    stap = "ronde"
    try:
        u = ronde(c, ctx=ctx)
        stap = "samenvatting"
        tel = {}
        for x in u.values():
            tel[x["status"]] = tel.get(x["status"], 0) + 1
        return {"bronnen": tel, "nieuw": sum(int((x.get("data") or {}).get("nieuw") or 0) for x in u.values()),
                "groepen": sum(int((x.get("data") or {}).get("groepen") or 0) for x in u.values())}
    except Exception as ex:
        log("taak", stap, type(ex).__name__)
        raise RuntimeError(f"aanmeldingen: {type(ex).__name__} in {stap}") from None
    finally:
        c.close()
