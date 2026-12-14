# kern/bewaking — ext53: actieve bewaking, zoals in een netwerkmonitor (WhatsUp Gold, Uptime Kuma): is elk toestel en elke dienst
# bereikbaar, hoe snel antwoordt het, en hoeveel van de tijd was het er (beschikbaarheid)? Alleen lezen (ping, TCP, één GET, één
# DNS-vraag, één TLS-handdruk; zie controles.py). Draait in de werker (elke V5_BEWAKING_INTERVAL_S, standaard 5 min), nooit op de GPU.
#   monitors      jouw monitors (paneel 🟢 Bewaking) + automatische voor wat het verslag al kent: de firewall (ping, webinterface, TLS,
#                 DNS), internet, de switches, de Omada-controller en zijn AP's, Proxmox, de hosts van de inspecteur en Ollama, en
#                 (ext55) de rolmonitors van de ontdekking: server, NAS, camera … uit de inventaris (kern/ontdekking)
#   afhankelijk   elke monitor heeft een ouder (zelf gekozen, of automatisch: de ping van hetzelfde toestel → de switch uit jouw
#                 poortkaart → de firewall). Ligt de ouder plat, dan is het kind 'onbereikbaar' en niet 'neer': één melding, geen storm
#   onderhoud     per monitor of voor alles, tot een tijdstip: geen meldingen, telt niet mee in de beschikbaarheid
#   beschikbaar   per uur samengevat (mon_uur, 400 dagen) → 24 u, 7 en 30 dagen en het rapport per maand, met een doel (V5_BEWAKING_SLA)
#   meldingen     neer, terug op (met de duur) en één herinnering als het lang duurt — naar ntfy, Telegram en webhook (zoals ext7),
#                 gebundeld per ronde en begrensd per uur; detecties (familie 'bewaking') gaan naar het bewijsmodel
# Instellen (/etc/aiverslag.env): V5_BEWAKING=1 (hoofdschakelaar), V5_BEWAKING_AUTO=1 (automatische monitors), de rest in het register.
import os
import re
import sys
import time
import fcntl
import secrets
import threading
import ipaddress
from urllib.parse import urlsplit, parse_qsl

from .. import E, EI, EF, aan, werkdb
from ..werkdb import js, uit_js, nu
from . import controles

VERSIE = "54.0"
SOORTEN = controles.SOORTEN
STATEN = {"op": "op", "waarschuwing": "waarschuwing", "neer": "neer", "onbereikbaar": "onbereikbaar (ouder ligt plat)",
          "onderhoud": "onderhoud", "onbekend": "nog niet gecontroleerd", "uit": "uit"}
SLECHT = ("neer", "onbereikbaar")
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.?$")
ID_RE = re.compile(r"^(auto|m):[A-Za-z0-9._:-]{1,80}$")
DNS_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "PTR", "SOA")
_GEHEIM = {"token", "auth", "key", "apikey", "xapikey", "pass", "passwd", "password", "pwd", "secret", "sig", "signature", "sid", "session",
           "sessionid", "wachtwoord", "sleutel", "credential", "credentials", "authorization", "passhash", "passphrase"}
_GEHEIM_ACHTER = ("token", "secret", "password", "apikey", "secretkey", "accesskey", "privatekey", "authkey", "licensekey", "signature",
                  "credential", "sessid", "sessionid", "passhash")


def _geheime_sleutel(k, v=""):
    """Is deze queryparameter een geheim (token=, api_key=, X-Api-Key=, authToken=, X-Amz-Signature=, PHPSESSID= …)? sid=<getal> is
    een stream-id (SHOUTcast), geen sessie."""
    k = re.sub(r"[^a-z0-9]", "", str(k).lower())
    if k == "sid" and str(v).isdigit():
        return False
    return k in _GEHEIM or k.endswith(_GEHEIM_ACHTER)
VELDEN = ("naam", "soort", "doel", "poort", "vraag", "verwacht", "bevat", "interval_s", "ouder", "groep", "aan", "traag_ms", "cert_dagen",
          "tls_controle", "notitie", "verlies_pct", "jitter_ms")
AUTO_VELDEN = ("aan", "interval_s", "ouder", "traag_ms", "cert_dagen", "groep", "notitie", "verlies_pct", "jitter_ms")
VENSTER = 4                                       # ext54: verlies en jitter over de laatste 4 rondes (een glijdend venster)


def log(*a):
    print("kern.bewaking:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen
def actief():
    return aan("V5_BEWAKING", True)


def interval():
    return max(60, EI("V5_BEWAKING_INTERVAL_S", 300))


def timeout():
    return min(30.0, max(0.5, EF("V5_BEWAKING_TIMEOUT_S", 3.0)))


def neer_n():
    return max(1, min(10, EI("V5_BEWAKING_NEER_N", 2)))


def sla():
    return min(100.0, max(0.0, EF("V5_BEWAKING_SLA", 99.5)))


def cert_dagen_std():
    return max(1, EI("CERT_WARN_DAYS", 30))


def ping_n():
    """ext54: echo's per ping (verlies en jitter); 1 = zoals in ext53."""
    return max(1, min(10, EI("V5_BEWAKING_PING_N", 3)))


def verlies_std():
    """Algemene grens voor pakketverlies (%) van een ping-monitor zonder eigen grens; 0 = uit."""
    return max(0, min(100, EI("V5_BEWAKING_VERLIES_PCT", 0)))


def jitter_std():
    return max(0, min(10000, EI("V5_BEWAKING_JITTER_MS", 0)))


# ---------------------------------------------------------------- validatie
def _host_ok(x):
    x = str(x or "").strip()
    if not x or "%" in x:
        return False
    try:
        ipaddress.ip_address(x.strip("[]"))
        return True
    except ValueError:
        return bool(HOST_RE.match(x))


def host_van(m):
    """Het toestel achter een monitor: de host van de URL (http) of het doel zelf."""
    d = str(m.get("doel") or "")
    if m.get("soort") == "http":
        try:
            return (urlsplit(d).hostname or "").lower()
        except ValueError:
            return ""
    return d.strip("[]").lower()


def _getal(v, naam, laag, hoog, leeg=None):
    if v in (None, ""):
        return leeg
    try:
        g = int(float(v))
    except (TypeError, ValueError, OverflowError):            # ook 'inf' en 1e400: een 400, geen 500
        raise ValueError(f"{naam}: geen getal")
    if not laag <= g <= hoog:
        raise ValueError(f"{naam}: tussen {laag} en {hoog}")
    return g


def schoon(b, oud=None):
    """Een monitor uit het paneel of de API: gecontroleerd en genormaliseerd. Werpt ValueError met een leesbare reden."""
    m = dict(oud or {})
    for k in VELDEN:
        if k in (b or {}):
            m[k] = b[k]
    soort = str(m.get("soort") or "").strip().lower()
    if soort not in SOORTEN:
        raise ValueError(f"soort: kies uit {', '.join(SOORTEN)}")
    m["soort"] = soort
    doel = str(m.get("doel") or "").strip()
    if soort == "http":
        try:
            u = urlsplit(doel)
        except ValueError:
            raise ValueError("doel: geen geldige URL")
        if u.scheme not in ("http", "https") or not u.hostname or not _host_ok(u.hostname) or u.username or u.password:
            raise ValueError("doel: een http(s)-URL zonder gebruiker of wachtwoord, bv. https://192.168.1.1/")
        # in de query ook a=1;token=… (oude scheiding); in het fragment alleen echte sleutel=waarde (geen route zoals #!/auth)
        paren = parse_qsl(u.query.replace(";", "&"), keep_blank_values=True) + parse_qsl((u.fragment or "").split("?", 1)[-1].replace(";", "&"))
        geheim = [k for k, v in paren if _geheime_sleutel(k, v)]
        if geheim:
            # de monitors zijn leesbaar in het paneel (ook in de zone 'lezen' van buitenaf) en staan in het logboek: geen sleutels
            raise ValueError(f"doel: geen token, sleutel of wachtwoord in de URL ({', '.join(geheim[:3])})")
    elif not _host_ok(doel):
        raise ValueError("doel: een IP-adres of een hostnaam (zonder http://, zonder poort)")
    m["doel"] = doel[:300]
    m["poort"] = _getal(m.get("poort"), "poort", 1, 65535) if soort in ("tcp", "tls") else None   # http: de poort staat in de URL
    if soort == "tcp" and not m["poort"]:
        raise ValueError("poort: verplicht voor een TCP-monitor")
    if soort == "tls":
        m["poort"] = m["poort"] or 443
    if soort == "dns":
        v = str(m.get("vraag") or "").strip()
        if not _host_ok(v):
            raise ValueError("vraag: de naam die de DNS-server moet oplossen, bv. one.one.one.one")
        m["vraag"] = v[:253]
    else:
        v = str(m.get("vraag") or "").strip()
        m["vraag"] = v[:253] if v and soort == "tls" and _host_ok(v) else None
    vw = str(m.get("verwacht") or "").strip()
    if soort == "http" and vw and not re.fullmatch(r"[0-9x, ;-]{1,60}", vw.lower()):
        raise ValueError("verwacht: statuscodes zoals 200-399 of 200,401")
    if soort == "dns" and vw:
        try:
            vw = str(ipaddress.ip_address(vw))
        except ValueError:
            raise ValueError("verwacht: een IP-adres dat in het DNS-antwoord moet staan")
    m["verwacht"] = (vw[:60] or None) if soort in ("http", "dns") else None
    bevat = str(m.get("bevat") or "")
    m["bevat"] = bevat[:120] if bevat.strip() and soort in ("http", "tcp") else None
    m["interval_s"] = _getal(m.get("interval_s"), "interval_s", 60, 86400)
    m["traag_ms"] = _getal(m.get("traag_ms"), "traag_ms", 1, 60000)
    m["cert_dagen"] = _getal(m.get("cert_dagen"), "cert_dagen", 1, 365) if soort == "tls" else None
    m["verlies_pct"] = _getal(m.get("verlies_pct"), "verlies_pct", 0, 100) if soort == "ping" else None   # 0 = uit, leeg = algemeen
    m["jitter_ms"] = _getal(m.get("jitter_ms"), "jitter_ms", 0, 10000) if soort == "ping" else None
    o = str(m.get("ouder") or "").strip()
    if o and o != "-" and not ID_RE.match(o):
        raise ValueError("ouder: een andere monitor, '-' (geen) of leeg (automatisch)")
    m["ouder"] = o or None
    m["groep"] = str(m.get("groep") or "").strip()[:40] or None
    m["notitie"] = str(m.get("notitie") or "").strip()[:200] or None
    naam = str(m.get("naam") or "").strip()
    m["naam"] = (naam or f"{SOORTEN[soort]} {host_van(m)}")[:60]
    m["aan"] = 0 if m.get("aan") in (0, False, "0") else 1
    m["tls_controle"] = 1 if soort == "http" and m.get("tls_controle") in (1, True, "1") else 0
    return m


# ---------------------------------------------------------------- automatische monitors
def _url_host(u):
    try:
        s = urlsplit(u or "")
        return s.hostname, s.port, s.scheme
    except ValueError:
        return None, None, None


def _slug(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(s or ""))[:50].strip("-") or "x"


def automatisch(_tellers=None):
    """De monitors die het verslag zelf voorstelt, uit wat al ingesteld is. [{id, naam, soort, doel, …, groep}]. ext55: daarna het blok
    rolmonitors van de ontdekking (auto:rol-*), na de afgekapte lijst: Ollama valt nooit weg; '_tellers' (dict) krijgt de tellers van dat
    blok (gemaakt, niet gemaakt) voor meta ont_mon."""
    uit = []

    def voeg(id_, **m):
        uit.append(dict({"id": "auto:" + id_, "bron": "auto", "aan": 1}, **m))

    fw, fwp, fws = _url_host(E("OPN_URL"))
    if fw:
        voeg("fw-ping", naam="Firewall (OPNsense)", soort="ping", doel=fw, groep="kern", ouder="-")
        voeg("fw-web", naam="OPNsense-webinterface", soort="http", doel=E("OPN_URL").rstrip("/") + "/", groep="kern", verwacht="200-499")
        if fws == "https":
            voeg("fw-tls", naam="Certificaat OPNsense", soort="tls", doel=fw, poort=fwp or 443, groep="certificaten")
        voeg("fw-dns", naam="DNS via de firewall", soort="dns", doel=fw, vraag=E("V5_BEWAKING_DNS_NAAM", "one.one.one.one"), groep="kern")
    E("V5_BEWAKING_INTERNET")                          # (laadt de bijsturing) leeg, 0 of - = geen internetmonitor; niet ingesteld = 1.1.1.1
    ruw = os.environ.get("V5_BEWAKING_INTERNET")
    ruw = "1.1.1.1" if ruw is None else ("" if ruw.strip().lower() in ("0", "-", "uit", "nee") else ruw)
    for i, adr in enumerate([x.strip() for x in ruw.split(",") if x.strip()][:3]):
        if _host_ok(adr):
            voeg(f"internet-{_slug(adr)}", naam=f"Internet ({adr})", soort="ping", doel=adr, groep="internet",
                 ouder="auto:fw-ping" if fw else "-")
    try:
        from .. import netwerk
        for sw in netwerk.switches():
            if sw.get("host"):
                voeg(f"sw-{_slug(sw['naam'])}", naam=f"Switch {sw['naam']}", soort="ping", doel=sw["host"], groep="netwerk")
        om = netwerk.omada_cfg()
        if om.get("url") and om.get("host"):
            voeg("omada-web", naam="Omada-controller", soort="http", doel=om["url"] + "/", groep="netwerk", verwacht="200-499")
            _, op_, _ = _url_host(om["url"])
            voeg("omada-tls", naam="Certificaat Omada-controller", soort="tls", doel=om["host"], poort=op_ or 443, groep="certificaten")
        c = werkdb.verbind(schrijven=False)
        try:
            for r in c.execute("SELECT id, naam, host, soort FROM net_apparaat WHERE soort='ap' AND host IS NOT NULL"):
                if _host_ok(r["host"]):
                    voeg(f"ap-{_slug(r['id'])}", naam=f"AP {r['naam'] or r['host']}", soort="ping", doel=r["host"], groep="netwerk")
        finally:
            c.close()
    except Exception as ex:
        log("automatisch (netwerk):", repr(ex))
    ph, pp, ps = _url_host(E("PVE_URL"))
    if ph:
        voeg("pve-ping", naam="Proxmox", soort="ping", doel=ph, groep="servers")
        voeg("pve-web", naam="Proxmox-API", soort="tcp", doel=ph, poort=pp or 8006, groep="servers")
        if ps == "https":
            voeg("pve-tls", naam="Certificaat Proxmox", soort="tls", doel=ph, poort=pp or 8006, groep="certificaten")
    try:
        c = werkdb.verbind(schrijven=False)
        try:
            for r in c.execute("SELECT id, hostname, ip, poort FROM host WHERE aan=1 AND ip IS NOT NULL"):
                if _host_ok(r["ip"]):
                    nm = r["hostname"] or r["ip"]
                    voeg(f"host-{_slug(r['id'])}", naam=f"{nm}", soort="ping", doel=r["ip"], groep="servers")
                    voeg(f"host-{_slug(r['id'])}-ssh", naam=f"{nm} SSH", soort="tcp", doel=r["ip"], poort=r["poort"] or 22, bevat="SSH-",
                         groep="servers")
        finally:
            c.close()
    except Exception as ex:
        log("automatisch (inspecteur):", repr(ex))
    oh, op2, _ = _url_host(E("OLLAMA", "http://127.0.0.1:11434"))
    if oh:
        voeg("ollama", naam="Ollama (AI-model)", soort="http", doel=(E("OLLAMA", "http://127.0.0.1:11434") or "").rstrip("/") + "/api/version",
             groep="kern", ouder="-" if oh in ("127.0.0.1", "localhost", "::1") else None)
    uit = uit[:EI("V5_BEWAKING_MAX", 100)]
    return uit + _rolmonitors(uit, _tellers)


def _rolmonitors(bestaand, tellers=None):
    """ext55: de monitors volgens de rol van de toestellen uit de inventaris (kern/ontdekking). FAIL CLOSED: lukt dat blok niet (databank,
    fout in de code), dan komen de bestaande auto:rol-*-rijen ongewijzigd terug, zodat sync_auto niets wist; nooit een halve lijst. Lukt
    ook dat lezen niet, dan werpt het (sync_auto loopt in een transactie: die rolt terug)."""
    try:
        from .. import ontdekking
        lijst, tel = ontdekking.monitors(bestaand)
        if tellers is not None:
            tellers.update(tel or {})
        return list(lijst)
    except Exception as ex:
        log("automatisch (rollen): de bestaande rolmonitors blijven:", repr(ex))
    c = werkdb.verbind(schrijven=False)
    try:
        rijen = [dict(r) for r in c.execute("SELECT id, naam, soort, doel, poort, vraag, verwacht, bevat, groep, interval_s, ouder_auto"
                                            " FROM mon_monitor WHERE bron='auto' AND id LIKE 'auto:rol-%'")]
    finally:
        c.close()
    uit = []
    for r in rijen:
        m = {k: r[k] for k in ("naam", "soort", "doel", "poort", "vraag", "verwacht", "bevat", "groep", "interval_s") if r.get(k) is not None}
        uit.append(dict(m, id=r["id"], bron="auto", aan=1, ouder=r.get("ouder_auto")))
    return uit


def sync_auto(c, nu_ts=None):
    """De automatische monitors bijwerken in mon_monitor: nieuwe erbij, gewijzigde bijwerken (jouw aan/uit, interval, traag_ms,
    groep en notitie blijven), verdwenen bronnen weg. Geeft (nieuw, weg)."""
    if not aan("V5_BEWAKING_AUTO", True):
        c.execute("DELETE FROM mon_staat WHERE monitor IN (SELECT id FROM mon_monitor WHERE bron='auto')")
        c.execute("UPDATE mon_monitor SET ouder=NULL, ouder_eigen=0 WHERE bron!='auto' AND ouder IN (SELECT id FROM mon_monitor WHERE bron='auto')")
        weg = c.execute("DELETE FROM mon_monitor WHERE bron='auto'").rowcount
        return 0, weg
    t = nu_ts or nu()
    tellers = {}
    voorstel = {m["id"]: m for m in automatisch(_tellers=tellers)}
    if tellers:                                       # ext55: op deze verbinding, in de transactie van de ronde (nooit een tweede schrijver)
        werkdb.meta_zet(c, "ont_mon", tellers)
    bestaand = {r["id"]: dict(r) for r in c.execute("SELECT * FROM mon_monitor WHERE bron='auto'")}
    nieuw = 0
    for mid, m in voorstel.items():
        try:
            m2 = schoon(m)
        except ValueError as ex:
            log(f"automatische monitor {mid} overgeslagen:", ex)
            continue
        oud = bestaand.get(mid)
        if oud is None:
            # ext55: ook het interval van het voorstel (IoT: 600 s) — alleen bij het aanmaken; daarna is het van jou (AUTO_VELDEN)
            c.execute("INSERT INTO mon_monitor(id, naam, soort, doel, poort, vraag, verwacht, bevat, ouder, ouder_auto, groep, interval_s, aan,"
                      " bron, ts, door) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,1,'auto',?,'automatisch')",
                      (mid, m2["naam"], m2["soort"], m2["doel"], m2["poort"], m2["vraag"], m2["verwacht"], m2["bevat"], m2["ouder"],
                       m2["ouder"], m2["groep"], m2["interval_s"], t))
            nieuw += 1
        elif any(oud.get(k) != m2.get(k) for k in ("naam", "soort", "doel", "poort", "vraag", "verwacht", "bevat")) or \
                (oud.get("ouder_auto") != m2["ouder"]):
            c.execute("UPDATE mon_monitor SET naam=?, soort=?, doel=?, poort=?, vraag=?, verwacht=?, bevat=?, ouder_auto=?,"
                      " ouder=CASE WHEN ouder_eigen=1 THEN ouder ELSE ? END WHERE id=?",
                      (m2["naam"], m2["soort"], m2["doel"], m2["poort"], m2["vraag"], m2["verwacht"], m2["bevat"], m2["ouder"],
                       m2["ouder"], mid))
    weg = 0
    for mid in set(bestaand) - set(voorstel):
        c.execute("DELETE FROM mon_monitor WHERE id=?", (mid,))
        c.execute("DELETE FROM mon_staat WHERE monitor=?", (mid,))
        c.execute("UPDATE mon_monitor SET ouder=NULL, ouder_eigen=0 WHERE ouder=?", (mid,))     # zoals monitor_wis: geen ouder die niet bestaat
        weg += 1
    return nieuw, weg


# ---------------------------------------------------------------- monitors lezen en schrijven
def monitors(c=None, alle=True):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        q = "SELECT * FROM mon_monitor" + ("" if alle else " WHERE aan=1") + " ORDER BY COALESCE(groep,'~'), naam"
        return [dict(r) for r in c.execute(q)]
    finally:
        if eigen:
            c.close()


def monitor_zet(b, door="web"):
    """Nieuwe monitor (zonder id) of een bestaande bijwerken. Van een automatische monitor mag je alleen aan/uit, interval, ouder,
    de grenzen (traag_ms, cert_dagen, verlies_pct, jitter_ms), groep en notitie wijzigen."""
    b = dict(b or {})
    mid = str(b.get("id") or "").strip()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            oud = dict(c.execute("SELECT * FROM mon_monitor WHERE id=?", (mid,)).fetchone() or {}) if mid else {}
            if mid and not oud:
                raise ValueError("onbekende monitor")
            if oud.get("bron") == "auto":
                b = {k: v for k, v in b.items() if k in AUTO_VELDEN}
            m = schoon(b, oud)
            if "ouder" not in b and m["ouder"] and m["ouder"] != "-" and \
                    not c.execute("SELECT 1 FROM mon_monitor WHERE id=?", (m["ouder"],)).fetchone():
                m["ouder"] = None                      # de bewaarde ouder bestaat niet meer: een andere wijziging niet daarom weigeren
            if m["ouder"] and m["ouder"] != "-":
                if m["ouder"] == mid or not c.execute("SELECT 1 FROM mon_monitor WHERE id=?", (m["ouder"],)).fetchone():
                    raise ValueError("ouder: onbekende monitor")
                if mid and _lus(c, mid, m["ouder"]):
                    raise ValueError("ouder: dat maakt een kring (de ouder hangt zelf van deze monitor af)")
            if not mid:
                # ext55: alleen je eigen monitors tellen (de automatische en de rolmonitors hebben hun eigen grens)
                if c.execute("SELECT COUNT(*) FROM mon_monitor WHERE bron='jij'").fetchone()[0] >= EI("V5_BEWAKING_MAX", 100) + 40:
                    raise ValueError("te veel monitors (V5_BEWAKING_MAX)")
                mid = "m:" + secrets.token_hex(5)
                c.execute("INSERT INTO mon_monitor(id, bron, ts, door) VALUES(?, 'jij', ?, ?)", (mid, nu(), door))
            eigen_ouder = 1 if "ouder" in b else (oud.get("ouder_eigen") or 0)
            c.execute("UPDATE mon_monitor SET naam=?, soort=?, doel=?, poort=?, vraag=?, verwacht=?, bevat=?, interval_s=?, ouder=?, groep=?,"
                      " aan=?, traag_ms=?, cert_dagen=?, tls_controle=?, notitie=?, ouder_eigen=?, ts=?, door=?, verlies_pct=?, jitter_ms=?"
                      " WHERE id=?",
                      (m["naam"], m["soort"], m["doel"], m["poort"], m["vraag"], m["verwacht"], m["bevat"], m["interval_s"], m["ouder"],
                       m["groep"], m["aan"], m["traag_ms"], m["cert_dagen"], m["tls_controle"], m["notitie"], eigen_ouder, nu(), door,
                       m["verlies_pct"], m["jitter_ms"], mid))
            if not m["aan"]:
                c.execute("UPDATE mon_staat SET staat='uit', sinds=? WHERE monitor=? AND staat!='uit'", (nu(), mid))
            werkdb.beslis_log(c, "bewaking", mid, "monitor bewaard" if oud else "monitor toegevoegd", data={"door": door, "naam": m["naam"]})
        return dict(c.execute("SELECT * FROM mon_monitor WHERE id=?", (mid,)).fetchone())
    finally:
        c.close()


def _lus(c, mid, ouder):
    gezien, o = {mid}, ouder
    while o and o != "-":
        if o in gezien:
            return True
        gezien.add(o)
        r = c.execute("SELECT ouder FROM mon_monitor WHERE id=?", (o,)).fetchone()
        o = r[0] if r else None
    return False


def monitor_wis(mid, door="web"):
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            r = c.execute("SELECT bron, naam FROM mon_monitor WHERE id=?", (mid,)).fetchone()
            if not r:
                raise ValueError("onbekende monitor")
            if r["bron"] == "auto":
                raise ValueError("een automatische monitor kun je niet wissen, wel uitzetten (of V5_BEWAKING_AUTO=0)")
            c.execute("DELETE FROM mon_monitor WHERE id=?", (mid,))
            c.execute("DELETE FROM mon_staat WHERE monitor=?", (mid,))
            c.execute("UPDATE mon_monitor SET ouder=NULL, ouder_eigen=0 WHERE ouder=?", (mid,))
            werkdb.beslis_log(c, "bewaking", mid, "monitor gewist", data={"door": door, "naam": r["naam"]})
        return True
    finally:
        c.close()


# ---------------------------------------------------------------- ext63: al lang plat, opnieuw testen, uit dienst
def lang_u():
    """Een monitor die langer dan zoveel uur plat ligt, is geen nieuws meer: de meldkern sluit zijn melding stil ('langdurig') en hij
    staat in de lijst 'al lang plat' (Bewaking) tot hij terug op is, uitgezet of uit dienst genomen wordt. 0 = uit."""
    return max(0, min(720, EI("V5_BEWAKING_LANG_U", 24)))


def lang_plat(c=None, nu_ts=None):
    """De monitors die aan staan en langer dan lang_u() plat liggen: [{id, naam, groep, doel, bron, soort, sinds, dagen, fout, toestel,
    actie}], langst eerst. actie = wat 'uit dienst' doet: wissen (eigen monitor), inventaris (rolmonitor: het toestel gaat uit de
    inventaris-bewaking) of uitzetten (automatische monitor uit de instellingen)."""
    lang = lang_u() * 3600
    if not lang:
        return []
    t = int(nu_ts or nu())
    eigen = c is None
    c = c or werkdb.verbind(timeout=5, schrijven=False)
    try:
        rijen = [dict(r) for r in c.execute(
            "SELECT m.id, m.naam, m.groep, m.doel, m.bron, m.soort, s.sinds, s.fout, s.reden FROM mon_monitor m JOIN mon_staat s"
            " ON s.monitor=m.id WHERE m.aan=1 AND s.staat='neer' AND s.sinds IS NOT NULL AND s.sinds<? ORDER BY s.sinds", (t - lang,))]
    finally:
        if eigen:
            c.close()
    uit = []
    for r in rijen:
        tid = _rol_toestel(r["id"])
        uit.append({"id": r["id"], "naam": r["naam"] or r["id"], "groep": r["groep"], "doel": r["doel"], "bron": r["bron"], "soort": r["soort"],
                    "sinds": r["sinds"], "dagen": round((t - int(r["sinds"])) / 86400, 1), "fout": str(r["fout"] or r["reden"] or "")[:200],
                    "toestel": tid, "actie": "wissen" if r["bron"] != "auto" else "inventaris" if tid else "uitzetten"})
    return uit


def _rol_toestel(mid):
    """auto:rol-<toestel>-<kind> → toestel-id (de toestel-id kan zelf een '-' bevatten; kind niet)."""
    mid = str(mid or "")
    if not mid.startswith("auto:rol-"):
        return None
    rest = mid[len("auto:rol-"):]
    return rest.rsplit("-", 1)[0] if "-" in rest else None


def hertest(ids):
    """Test de gekozen monitors nu één keer (parallel, niets bewaard): [{id, naam, ok, ms, fout}]. Voor 'al lang plat': wat echt weg is,
    kun je daarna in één keer uit dienst nemen."""
    ids = [str(x) for x in (ids or []) if str(x).strip()][:200]
    if not ids:
        raise ValueError("geen monitors gekozen")
    c = werkdb.verbind(schrijven=False)
    try:
        q = ",".join("?" * len(ids))
        ms = [dict(r) for r in c.execute(f"SELECT * FROM mon_monitor WHERE id IN ({q})", ids)]
    finally:
        c.close()
    from concurrent.futures import ThreadPoolExecutor
    def een(m):
        try:
            u = controleer(m)
            return {"id": m["id"], "naam": m.get("naam") or m["id"], "ok": bool(u.ok), "ms": u.ms, "fout": u.fout}
        except Exception as ex:
            return {"id": m["id"], "naam": m.get("naam") or m["id"], "ok": False, "ms": None, "fout": type(ex).__name__}
    with ThreadPoolExecutor(max_workers=max(1, min(16, len(ms)))) as ex:
        uit = list(ex.map(een, ms))
    return {"resultaten": uit, "ok_n": sum(1 for x in uit if x["ok"]), "neer_n": sum(1 for x in uit if not x["ok"])}


def uit_dienst(ids, door="web"):
    """Neemt toestellen die weg zijn (gedecommissioneerd) uit de bewaking, in één transactie per soort monitor:
    eigen monitor → gewist; rolmonitor (auto:rol-<toestel>-…) → het toestel krijgt bewaken=0 en actief=0 in de inventaris en al zijn
    rolmonitors gaan meteen weg (sync_auto maakt ze niet opnieuw); andere automatische monitor (uit OPN_URL, PVE_URL, de inspecteur, …)
    → uitgezet (die komen uit je instellingen: daar weghalen om ze helemaal kwijt te zijn). Open meldingen sluiten stil.
    Geeft {gewist, inventaris, uitgezet, onbekend}."""
    ids = [str(x) for x in (ids or []) if str(x).strip()][:200]
    if not ids:
        raise ValueError("geen monitors gekozen")
    res = {"gewist": [], "inventaris": [], "uitgezet": [], "onbekend": []}
    t = nu()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            toestellen = set()
            for mid in ids:
                r = c.execute("SELECT id, bron, naam FROM mon_monitor WHERE id=?", (mid,)).fetchone()
                if not r:
                    res["onbekend"].append(mid)
                    continue
                tid = _rol_toestel(mid)
                if r["bron"] != "auto":
                    c.execute("DELETE FROM mon_monitor WHERE id=?", (mid,))
                    c.execute("DELETE FROM mon_staat WHERE monitor=?", (mid,))
                    c.execute("UPDATE mon_monitor SET ouder=NULL, ouder_eigen=0 WHERE ouder=?", (mid,))
                    res["gewist"].append(r["naam"] or mid)
                elif tid:
                    toestellen.add(tid)
                else:
                    c.execute("UPDATE mon_monitor SET aan=0, ts=?, door=? WHERE id=?", (t, door, mid))
                    c.execute("UPDATE mon_staat SET staat='uit', sinds=? WHERE monitor=? AND staat!='uit'", (t, mid))
                    res["uitgezet"].append(r["naam"] or mid)
            for tid in sorted(toestellen):
                try:
                    c.execute("UPDATE ont_toestel SET bewaken=0, actief=0, ts=?, door=? WHERE id=?", (t, door, tid))
                except Exception as ex:
                    log("uit dienst (inventaris):", type(ex).__name__)
                rol = [x[0] for x in c.execute("SELECT id FROM mon_monitor WHERE id LIKE ? ESCAPE '\\'",
                                               ("auto:rol-" + tid.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "-%",))
                       if _rol_toestel(x[0]) == tid]
                for mid in rol:
                    c.execute("DELETE FROM mon_monitor WHERE id=?", (mid,))
                    c.execute("DELETE FROM mon_staat WHERE monitor=?", (mid,))
                    c.execute("UPDATE mon_monitor SET ouder=NULL, ouder_eigen=0 WHERE ouder=?", (mid,))
                res["inventaris"].append(tid)
            werkdb.beslis_log(c, "bewaking", "uit-dienst", "uit dienst genomen", data={"door": door, **{k: v[:50] for k, v in res.items()}})
    finally:
        c.close()
    return res


# ---------------------------------------------------------------- onderhoud
def onderhoud_alles():
    c = werkdb.verbind(schrijven=False)
    try:
        o = werkdb.meta_lees(c, "bw_onderhoud") or {}
    finally:
        c.close()
    return o if (o.get("tot") or 0) > nu() else None


def zet_onderhoud(minuten, monitor=None, reden=None, door="web"):
    """Onderhoud voor één monitor of (zonder monitor) voor alles: geen meldingen en niet in de beschikbaarheid. 0 = opheffen."""
    minuten = int(minuten)
    if not 0 <= minuten <= 14 * 24 * 60:
        raise ValueError("onderhoud: 0 (opheffen) tot 20160 minuten (14 dagen)")
    tot = nu() + minuten * 60 if minuten else None
    reden = (reden or "").strip()[:200] or None
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            if monitor:
                if not c.execute("UPDATE mon_monitor SET onderhoud_tot=?, onderhoud_reden=? WHERE id=?", (tot, reden, monitor)).rowcount:
                    raise ValueError("onbekende monitor")
            else:
                werkdb.meta_zet(c, "bw_onderhoud", {"tot": tot, "reden": reden, "door": door, "ts": nu()} if tot else {})
            werkdb.beslis_log(c, "bewaking", monitor or "alles", f"onderhoud {minuten} min" if minuten else "onderhoud opgeheven",
                              reden=reden, data={"door": door})
            _gebeurtenis(c, nu(), monitor, "onderhoud", ("onderhoud tot " + time.strftime("%d/%m %H:%M", time.localtime(tot)) if tot else
                                                         "onderhoud opgeheven") + (f" ({reden})" if reden else ""), "info")
        return {"monitor": monitor, "tot": tot, "reden": reden}
    finally:
        c.close()


# ---------------------------------------------------------------- de ronde
def _gebeurtenis(c, ts, monitor, soort, tekst, ernst="info", data=None):
    gid = f"{monitor or 'alles'}:{soort}:{ts}:{secrets.token_hex(3)}"
    c.execute("INSERT OR IGNORE INTO mon_gebeurtenis(id, ts, monitor, soort, ernst, tekst, data) VALUES(?,?,?,?,?,?,?)",
              (gid, int(ts), monitor, soort, ernst, str(tekst)[:400], js(data) if data is not None else None))


def _args(m):
    a = {"doel": m["doel"], "poort": m.get("poort"), "verwacht": m.get("verwacht"), "bevat": m.get("bevat"),
         "tls_controle": bool(m.get("tls_controle"))}
    if m["soort"] == "ping":
        a["n"] = ping_n()
    if m["soort"] == "dns":
        a["naam"] = m.get("vraag")
    elif m["soort"] == "tls" and m.get("vraag"):
        a["naam"] = m["vraag"]
    return a


def _timeout_voor(m):
    return timeout() * (2 if m["soort"] in ("http", "tls") else 1)


def controleer(m):
    """Eén controle van een monitor (dict), zonder iets te bewaren, met een harde grens op de duur. Geeft controles.Uitslag."""
    return controles.voer_uit_grens(m["soort"], timeout=_timeout_voor(m), **_args(m))


def _parallel(beurt, n):
    """controleer() voor elke monitor, met hoogstens n daemon-threads tegelijk. Elke controle heeft al een harde grens; de beurt als
    geheel ook (vangnet): wat dan nog geen uitslag heeft, telt als time-out. Geen ThreadPoolExecutor: die wacht bij het afsluiten op
    elke thread, ook op een die hangt."""
    uit, rij, slot = {}, list(reversed(beurt)), threading.Lock()

    def werk():
        while True:
            with slot:
                if not rij:
                    return
                m = rij.pop()
            try:
                u = controleer(m)
            except Exception as ex:                    # bv. geen nieuwe thread meer: deze monitor faalt, de werkthread gaat door
                u = controles.Uitslag(False, None, f"{type(ex).__name__}: {controles._kort(ex)}", None)
            with slot:
                uit[m["id"]] = u

    n = max(1, min(n, len(beurt)))
    draden = [threading.Thread(target=werk, name="bewaking-ronde", daemon=True) for _ in range(n)]
    for d in draden:
        d.start()
    langst = max(controles.grens_voor(_timeout_voor(m)) for m in beurt)
    eind = time.monotonic() + langst * (-(-len(beurt) // n)) + 10
    for d in draden:
        d.join(max(0.0, eind - time.monotonic()))
    with slot:
        rij.clear()
        klaar = dict(uit)
    for m in beurt:
        if m["id"] not in klaar:
            klaar[m["id"]] = controles.Uitslag(False, None, "time-out: de ronde liep te lang", None)
    return klaar


def ouders(ms, kaart=None):
    """{monitor-id: effectieve ouder of None}: zelf gekozen → automatisch (ping van hetzelfde toestel → switch uit de poortkaart →
    de firewall). '-' = bewust geen ouder."""
    per_id = {m["id"]: m for m in ms}
    ping_van = {}
    for m in ms:
        if m["soort"] == "ping" and m.get("aan"):
            ping_van.setdefault(host_van(m), m["id"])
    fw = "auto:fw-ping" if "auto:fw-ping" in per_id else None
    sw_van = {}                                        # ip van een toestel uit de poortkaart → ping-monitor van die switch
    for sid, poorten in (kaart or {}).items():
        sw = "auto:sw-" + _slug(sid.split(":", 1)[-1])
        if sw in per_id:
            for r in poorten.values():
                if r.get("ip") and r.get("rol") != "uplink":
                    sw_van[str(r["ip"]).lower()] = sw
    uit = {}
    for m in ms:
        o = m.get("ouder")
        if o == "-":
            uit[m["id"]] = None
            continue
        if o and o in per_id and o != m["id"]:
            uit[m["id"]] = o
            continue
        h = host_van(m)
        kand = ping_van.get(h)
        if kand and kand != m["id"]:
            uit[m["id"]] = kand
        elif h in sw_van and sw_van[h] != m["id"]:
            uit[m["id"]] = sw_van[h]
        elif fw and m["id"] != fw and per_id.get(fw, {}).get("aan") and host_van(per_id[fw]) != h:
            uit[m["id"]] = fw
        else:
            uit[m["id"]] = None
    # een kring (A hangt van B af, B automatisch van A) zou alles erin stil zetten: eerst een automatische schakel eruit, dan een eigen
    for alleen_auto in (True, False):
        for mid in list(uit):
            if (not alleen_auto or per_id[mid].get("ouder") not in per_id) and _in_kring(uit, mid):
                uit[mid] = None
    return uit


def _in_kring(ouder, mid):
    gezien, o = {mid}, ouder.get(mid)
    while o:
        if o == mid:
            return True
        if o in gezien:
            return False
        gezien.add(o)
        o = ouder.get(o)
    return False


def _poortkaart():
    try:
        from .. import netwerk
        return netwerk.poortkaart()
    except Exception:
        return {}


def ronde(nu_ts=None, forceer=False, alleen=None):
    """Eén ronde: de monitors die aan de beurt zijn controleren (parallel), staat en overgangen bepalen met de afhankelijkheden,
    bewaren, en meldingen sturen. Geeft een samenvatting."""
    t = int(nu_ts or nu())
    if not actief():
        return {"overgeslagen": "V5_BEWAKING=0"}
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            nieuw, weg = sync_auto(c, t)
        ms = monitors(c)
        staat = {r["monitor"]: dict(r) for r in c.execute("SELECT * FROM mon_staat")}
        alles_onderhoud = (werkdb.meta_lees(c, "bw_onderhoud") or {})
    finally:
        c.close()
    alles_onderhoud = alles_onderhoud if (alles_onderhoud.get("tot") or 0) > t else None
    std = interval()
    beurt = []
    for m in ms:
        if not m["aan"] or (alleen and m["id"] not in alleen):
            continue
        vorig = (staat.get(m["id"]) or {}).get("ts") or 0
        if forceer or alleen or t - vorig >= max(std, m.get("interval_s") or std) - 45:
            beurt.append(m)
    uitslag = _parallel(beurt, max(1, min(32, EI("V5_BEWAKING_PARALLEL", 16)))) if beurt else {}
    per_id = {m["id"]: m for m in ms}
    ouder = ouders(ms, _poortkaart())
    ruw_slecht = {}                                    # na deze ronde: ligt de monitor zelf plat (los van zijn ouder)?
    for m in ms:
        s = staat.get(m["id"]) or {}
        u = uitslag.get(m["id"])
        if u is not None:
            fn = 0 if u.ok else (s.get("fouten_na_elkaar") or 0) + 1
            # net terug na een storing: de kinderen (AP's na een switch, internet na de firewall) starten trager op → één ronde respijt
            ruw_slecht[m["id"]] = fn >= neer_n() or (u.ok and s.get("staat") in SLECHT)
        else:
            ruw_slecht[m["id"]] = s.get("staat") in SLECHT

    def ouder_plat(mid):
        gezien, o = {mid}, ouder.get(mid)
        while o and o not in gezien and len(gezien) < 12 and o in per_id:
            if per_id[o].get("aan") and ruw_slecht.get(o):   # een uitgezette ouder meet niets: dan telt zijn eigen ouder
                return o
            gezien.add(o)
            o = ouder.get(o)
        return None

    meldingen, samen = [], {"gecontroleerd": len(beurt), "auto_nieuw": nieuw, "auto_weg": weg, "neer": [], "terug": [], "ts": t}
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            for mid, u in uitslag.items():
                m = per_id[mid]
                s = staat.get(mid) or {}
                data = uit_js(s.get("data"), {}) or {}
                fn = 0 if u.ok else (s.get("fouten_na_elkaar") or 0) + 1
                okn = (s.get("oks_na_elkaar") or 0) + 1 if u.ok else 0
                traag = bool(u.ok and m.get("traag_ms") and u.ms is not None and u.ms > m["traag_ms"])
                data["traag_n"] = (data.get("traag_n") or 0) + 1 if traag else 0
                vorige_w = data.get("waarschuwing")
                kwal = _kwaliteit(m, u, data)                  # ext54: verlies en jitter over de laatste rondes (alleen ICMP)
                cert_tot = (u.data or {}).get("cert_tot") or (s.get("cert_tot") if m["soort"] == "tls" else None)
                onderhoud = bool(alles_onderhoud or (m.get("onderhoud_tot") or 0) > t)
                vorige = s.get("staat") or "onbekend"
                reden = None
                data["waarschuwing"] = None
                if onderhoud:
                    nieuwe = "onderhoud"
                elif u.ok:
                    nieuwe, reden = "op", None
                    if data["traag_n"] >= 2:
                        nieuwe, reden, data["waarschuwing"] = "waarschuwing", f"traag: {u.ms:.0f} ms (grens {m['traag_ms']} ms)", "traag"
                    if kwal.get("jitter_w"):
                        nieuwe, reden, data["waarschuwing"] = "waarschuwing", kwal["jitter_w"], "jitter"
                    if kwal.get("verlies_w"):
                        nieuwe, reden, data["waarschuwing"] = "waarschuwing", kwal["verlies_w"], "verlies"
                    if m["soort"] == "tls" and cert_tot and cert_tot - t < (m.get("cert_dagen") or cert_dagen_std()) * 86400:
                        nieuwe, reden = "waarschuwing", "certificaat verloopt op " + time.strftime("%d/%m/%Y", time.localtime(cert_tot))
                        data["waarschuwing"] = "cert"
                elif fn >= neer_n():
                    po = ouder_plat(mid)
                    nieuwe = "onbereikbaar" if po else "neer"
                    reden = (f"achter {per_id[po]['naam']}" if po else u.fout)
                else:
                    nieuwe = vorige if vorige not in ("onbekend", "onderhoud", "uit") else "onbekend"
                    reden = f"1e fout, bevestigen ({u.fout})" if fn == 1 else u.fout
                    if nieuwe == "waarschuwing":           # nog niet bevestigd: dezelfde soort (verlies blijft bw_kwaliteit) en geen nieuwe gebeurtenis
                        data["waarschuwing"] = vorige_w
                # neer ↔ onbereikbaar is dezelfde storing: het begin en 'gemeld' (het tijdstip waarop de melding echt verstuurd werd) blijven
                zelfde = nieuwe == vorige or (nieuwe in SLECHT and vorige in SLECHT)
                sinds = s.get("sinds") if zelfde and s.get("sinds") else t
                gemeld = s.get("gemeld") if zelfde else None
                if not zelfde:
                    data.pop("herinnerd", None)
                if nieuwe != vorige:
                    if nieuwe == "neer":
                        _gebeurtenis(c, t, mid, "neer", f"{m['naam']} ligt plat: {u.fout}", "hoog", {"fout": u.fout, "na": fn})
                        samen["neer"].append(mid)
                    elif nieuwe == "onbereikbaar":
                        _gebeurtenis(c, t, mid, "onbereikbaar", f"{m['naam']} onbereikbaar ({reden})", "info", {"fout": u.fout})
                    elif vorige in SLECHT and nieuwe in ("op", "waarschuwing"):
                        duur = t - (s.get("sinds") or t)
                        _gebeurtenis(c, t, mid, "terug", f"{m['naam']} is terug na {_duur(duur)}", "info", {"duur_s": duur, "was": vorige})
                        samen["terug"].append(mid)
                        if s.get("gemeld"):                    # alleen als de storing zelf gemeld werd
                            meldingen.append(("terug", m, None, duur))
                        if nieuwe == "waarschuwing":
                            _gebeurtenis(c, t, mid, "waarschuwing", f"{m['naam']}: {reden}", "midden", {"ms": u.ms})
                    elif nieuwe == "waarschuwing":
                        _gebeurtenis(c, t, mid, "waarschuwing", f"{m['naam']}: {reden}", "midden", {"ms": u.ms})
                    elif vorige == "waarschuwing" and nieuwe == "op":
                        _gebeurtenis(c, t, mid, "ok", f"{m['naam']}: weer normaal", "info")
                elif nieuwe == "waarschuwing" and data.get("waarschuwing") != vorige_w and vorige_w:   # traag → verlies …: een nieuwe reden
                    _gebeurtenis(c, t, mid, "waarschuwing", f"{m['naam']}: {reden}", "midden", {"ms": u.ms, "was": vorige_w})
                if nieuwe == "neer" and not gemeld:            # nog niet verstuurd (nieuw, of vorige keer begrensd of mislukt): (opnieuw) melden
                    meldingen.append(("neer", m, u.fout, None))
                herinner = EI("V5_BEWAKING_HERINNER_MIN", 60)
                if nieuwe == "neer" and gemeld and herinner > 0 and not data.get("herinnerd") and t - (sinds or t) >= herinner * 60:
                    data["herinnerd"] = t
                    meldingen.append(("nog", m, u.fout, t - sinds))
                if m["soort"] == "ping" and not kwal.get("icmp"):   # ext54: een TCP-proef meet geen echo's: geen oude cijfers laten staan
                    for k in ("verzonden", "ontvangen", "verlies", "jitter"):
                        data.pop(k, None)
                data.update({k: v for k, v in (u.data or {}).items() if k in ("code", "methode", "rcode", "adressen", "cn", "uitgever", "zelf", "banner",
                                                                              "verzonden", "ontvangen", "verlies", "jitter")})
                c.execute("INSERT INTO mon_staat(monitor, staat, sinds, ts, ok, ms, fout, reden, fouten_na_elkaar, oks_na_elkaar, cert_tot, gemeld, data)"
                          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(monitor) DO UPDATE SET staat=excluded.staat, sinds=excluded.sinds,"
                          " ts=excluded.ts, ok=excluded.ok, ms=excluded.ms, fout=excluded.fout, reden=excluded.reden,"
                          " fouten_na_elkaar=excluded.fouten_na_elkaar, oks_na_elkaar=excluded.oks_na_elkaar, cert_tot=excluded.cert_tot,"
                          " gemeld=excluded.gemeld, data=excluded.data",
                          (mid, nieuwe, sinds, t, 1 if u.ok else 0, u.ms, u.fout, reden, fn, okn, cert_tot, gemeld, js(data)))
                kd = (u.data or {}) if kwal.get("icmp") else {}
                c.execute("INSERT INTO mon_meting(ts, monitor, ok, ms, fout, verlies, jitter) VALUES(?,?,?,?,?,?,?)",
                          (t, mid, 1 if u.ok else 0, u.ms, (u.fout or None), kd.get("verlies"), kd.get("jitter")))
                # beschikbaarheid: onderhoud en 'onbereikbaar achter de ouder' tellen niet mee
                buiten = 1 if nieuwe in ("onderhoud", "onbereikbaar") or (not u.ok and ouder_plat(mid)) else 0
                uur = t - t % 3600
                # ext54: de responstijd telt alleen voor geslaagde controles (een geweigerde TCP of een foute HTTP-code is geen latentie);
                # min/max van een ping komen uit de echo's; verzonden/ontvangen/jitter alleen voor een ICMP-ping die antwoordde, buiten
                # onderhoud (een plat toestel is uitval, geen pakketverlies)
                goed_ms = u.ms if (u.ok and u.ms is not None) else None
                mn = kd.get("min", goed_ms) if goed_ms is not None else None
                mx = kd.get("max", goed_ms) if goed_ms is not None else None
                tel = bool(kd and u.ok and not buiten)
                c.execute("INSERT INTO mon_uur(monitor, uur, n, ok, buiten, ms_som, ms_n, ms_max, ms_min, verzonden, ontvangen, jitter_som, jitter_n)"
                          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
                          " ON CONFLICT(monitor, uur) DO UPDATE SET n=n+excluded.n, ok=ok+excluded.ok, buiten=buiten+excluded.buiten,"
                          " ms_som=ms_som+excluded.ms_som, ms_n=ms_n+excluded.ms_n,"
                          " ms_max=CASE WHEN excluded.ms_max IS NULL THEN ms_max WHEN ms_max IS NULL THEN excluded.ms_max"
                          " ELSE MAX(ms_max, excluded.ms_max) END,"
                          " ms_min=CASE WHEN excluded.ms_min IS NULL THEN ms_min WHEN ms_min IS NULL THEN excluded.ms_min"
                          " ELSE MIN(ms_min, excluded.ms_min) END,"
                          " verzonden=COALESCE(verzonden,0)+COALESCE(excluded.verzonden,0), ontvangen=COALESCE(ontvangen,0)+COALESCE(excluded.ontvangen,0),"
                          " jitter_som=COALESCE(jitter_som,0)+COALESCE(excluded.jitter_som,0), jitter_n=COALESCE(jitter_n,0)+COALESCE(excluded.jitter_n,0)",
                          (mid, uur, 0 if buiten else 1, 1 if (u.ok and not buiten) else 0, buiten, goed_ms or 0.0, 1 if goed_ms is not None else 0,
                           mx, mn, kd.get("verzonden") if tel else None, kd.get("ontvangen") if tel else None,
                           kd.get("jitter") if tel and kd.get("jitter") is not None else None,
                           1 if tel and kd.get("jitter") is not None else None))
            for m in ms:                                # uitgezet: staat 'uit'
                if not m["aan"] and (staat.get(m["id"]) or {}).get("staat") not in (None, "uit"):
                    c.execute("UPDATE mon_staat SET staat='uit', sinds=? WHERE monitor=?", (t, m["id"]))
            werkdb.meta_zet(c, "bw_laatste", {"ts": t, "gecontroleerd": len(beurt), "neer": len(samen["neer"])})
    finally:
        c.close()
    if meldingen:
        try:
            samen["gemeld"] = meld(meldingen, t)
        except Exception as ex:
            samen["meld_fout"] = f"{type(ex).__name__}: {ex}"[:200]
        neer = [m["id"] for soort, m, *_ in meldingen if soort == "neer"]
        if neer and (samen.get("gemeld") or {}).get("verstuurd"):
            c = werkdb.verbind()
            try:
                with werkdb.transactie(c):
                    c.executemany("UPDATE mon_staat SET gemeld=? WHERE monitor=? AND staat='neer' AND gemeld IS NULL", [(t, x) for x in neer])
            finally:
                c.close()
    return samen


def _kwaliteit(m, u, data):
    """ext54: verlies en jitter van een ping-monitor over de laatste VENSTER rondes (glijdend venster in data['venster'], alleen
    rondes met een ICMP-antwoord). Met 3 echo's per ronde zegt één ronde weinig (0, 33, 67 of 100 %); over 4 rondes zijn het 12
    echo's. Geeft {icmp, verlies, jitter, verlies_w, jitter_w} (de _w-velden: de reden van een waarschuwing, of None)."""
    kd = u.data or {}
    icmp = m.get("soort") == "ping" and kd.get("methode") == "icmp" and bool(kd.get("verzonden"))
    uit = {"icmp": icmp}
    if m.get("soort") != "ping":
        data.pop("venster", None)
        data.pop("kwaliteit", None)
        return uit
    v = [x for x in (data.get("venster") or []) if isinstance(x, list) and len(x) == 3]
    if icmp and u.ok:
        v = (v + [[int(kd["verzonden"]), int(kd.get("ontvangen") or 0), kd.get("jitter")]])[-VENSTER:]
    elif not icmp:
        v = []                                        # TCP-proef: geen echo's, dus geen verlies of jitter
    data["venster"] = v
    vz, ont = sum(x[0] for x in v), sum(x[1] for x in v)
    jit = [x[2] for x in v if x[2] is not None]
    verlies = round(100.0 * (vz - ont) / vz, 1) if vz else None
    jitter = round(sum(jit) / len(jit), 1) if jit else None
    data["kwaliteit"] = {"verlies": verlies, "jitter": jitter, "rondes": len(v)} if v else None
    uit.update(verlies=verlies, jitter=jitter)
    vg = m.get("verlies_pct") if m.get("verlies_pct") is not None else verlies_std()
    jg = m.get("jitter_ms") if m.get("jitter_ms") is not None else jitter_std()
    if vg and verlies is not None and len(v) >= 2 and verlies >= vg:
        uit["verlies_w"] = f"pakketverlies: {verlies:.0f} % (grens {vg} %, laatste {len(v)} rondes)"
    if jg and jitter is not None and len(jit) >= 2 and jitter >= jg:
        uit["jitter_w"] = f"jitter: {jitter:.0f} ms (grens {jg} ms, laatste {len(jit)} rondes)"
    return uit


def _duur(s):
    s = int(s or 0)
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{round(s / 60)} min"
    if s < 172800:
        return f"{s / 3600:.1f} u".replace(".", ",")
    return f"{s / 86400:.1f} dagen".replace(".", ",")


# ---------------------------------------------------------------- meldingen (zelfde kanalen als ext7: ntfy, Telegram, webhook)
def kanalen_eigen():
    """De eigen kanalen van de bewaking (ntfy, Telegram, webhook)."""
    return [k for k, ok in (("ntfy", E("NTFY_URL")), ("telegram", E("TG_TOKEN") and E("TG_CHAT")), ("webhook", E("WEBHOOK_URL"))) if ok]


# ext59: wie kanalen() vraagt (de module van de oproeper onder kern) → voor welke bron; de configuratie en de AI-wachter mogen niet
# veranderen, dus leidt kanalen() hun bron zelf af
BELLER_BRON = {"configuratie": "configuratie", "aiwachter": "ai", "prestaties": "prestaties"}


def _beller_bron(diepte=2):
    """De bron van de module die kanalen() aanriep (BELLER_BRON), of None voor elke andere oproeper."""
    try:
        delen = str(sys._getframe(diepte).f_globals.get("__name__") or "").split(".")
    except Exception:
        return None
    if "kern" in delen and delen.index("kern") + 1 < len(delen):
        return BELLER_BRON.get(delen[delen.index("kern") + 1])
    return None


def kanalen(bron=None):
    """De eigen kanalen, plus 'meldbeleid' (als laatste) zolang de meldkern deze berichtbron (configuratie, ai) overneemt (ext59): die
    vragen eerst kanalen() en zouden _stuur anders nooit aanroepen als het beleid alleen app, webpush of e-mail gebruikt. bron None:
    afgeleid uit de oproeper (BELLER_BRON), zodat de configuratie geen kanaal ziet als alleen ai overgenomen wordt (anders zou ze niet
    meer stil volgen en later in één keer losbarsten) en de prestaties nooit; een andere oproeper: een van beide berichtbronnen.
    Zonder actief beleid is dit precies kanalen_eigen() (standaard stil)."""
    k = kanalen_eigen()
    try:
        if bron is None:
            bron = _beller_bron()
        from .. import meldbeleid as _mb
        if _mb.neemt_berichten_over(bron):
            k.append("meldbeleid")
    except Exception:
        pass
    return k


MELD_GRENS_S = 20.0


def _post(url, grens=None, **kw):
    """requests.post met een harde grens op het geheel: de time-out geldt per leesbeurt, en een kanaal dat traag antwoordt mag de
    ronde (die het slot heeft) niet vasthouden. Het antwoord zelf wordt niet gelezen (stream). Geeft r.ok, of werpt."""
    import requests
    uit = []

    def doe():
        try:
            with requests.post(url, timeout=10, stream=True, **kw) as r:
                uit.append(r.ok)
        except Exception as ex:
            uit.append(ex)

    th = threading.Thread(target=doe, name="bewaking-melding", daemon=True)
    th.start()
    th.join(MELD_GRENS_S if grens is None else grens)
    if not uit:
        raise TimeoutError("geen antwoord binnen de grens")
    if isinstance(uit[0], Exception):
        raise uit[0]
    return uit[0]


def _geen_vermelding(s):
    """Slack (<!channel>, <!here>) en Mattermost (@channel, @here, @all): een naam of de banner van een toestel pingt niet het hele kanaal."""
    s = re.sub(r"(?i)<!(channel|here|everyone)", "<!\u200b\\1", s)
    return re.sub(r"(?i)@(channel|here|all|everyone)\b", "@\u200b\\1", s)


def _stuur(titel, tekst, prio, link="#bewaking", filter=True):
    """Naar elk ingesteld kanaal; een kanaal dat faalt, houdt de andere niet tegen. Geeft True als minstens één lukte. 'link': waar een
    klik op het ntfy-bericht heen gaat (de prestaties sturen ook langs hier, met '#prestaties'). ext62: eerst de meldfilter (belangrijk
    meteen, dubbel niet, de rest in een samenvatting); filter=False voor de samenvatting zelf. Een bericht dat wacht, telt als verstuurd
    (het staat in werk.db en gaat mee met de samenvatting)."""
    try:                                               # ext59: neemt een actief meldingsbeleid deze bron over, dan meldt de meldkern
        from .. import meldbeleid as _mb
        if _mb.neemt_over(link, titel, tekst, prio):
            return True
    except Exception:
        pass
    mf_id = None
    if filter:
        try:
            from .. import meldfilter as _mf
            b = _mf.besluit(_mf.bron_van(link), titel, tekst, prio)
            if b["lot"] != "direct":
                log(f"meldfilter: {b['lot']} ({b['ernst']}): {str(titel)[:80]}")
                return True
            prio, mf_id = b["prio"], b.get("id")
        except Exception as ex:
            log("meldfilter:", type(ex).__name__)
    ok = False
    u = E("NTFY_URL", "")
    if u:
        try:
            base, topic = u.rstrip("/").rsplit("/", 1)
            body = {"topic": topic, "title": titel, "message": tekst[:3800], "priority": prio,
                    "tags": ["red_circle"] if prio >= 4 else ["green_circle"]}
            if E("WEB_URL"):
                body["click"] = E("WEB_URL").rstrip("/") + "/" + ("#" + str(link or "bewaking").lstrip("#/"))
            h = {"Authorization": "Bearer " + E("NTFY_TOKEN")} if E("NTFY_TOKEN") else {}
            ok |= _post(base, json=body, headers=h)
        except Exception as ex:
            log("ntfy:", type(ex).__name__)
    if E("TG_TOKEN") and E("TG_CHAT"):
        try:
            ok |= _post(f"https://api.telegram.org/bot{E('TG_TOKEN')}/sendMessage",
                        json={"chat_id": E("TG_CHAT"), "text": f"{titel}\n\n{tekst}"[:4000]})
        except Exception as ex:
            log("telegram:", type(ex).__name__)               # nooit de URL loggen: daar zit het token in
    if E("WEBHOOK_URL"):
        try:
            # Discord: geen @everyone of @here uit een monitornaam (allowed_mentions); Slack, Mattermost en de rest lezen 'text'
            ok |= _post(E("WEBHOOK_URL"), json={"content": f"**{titel}**\n{tekst}"[:1900], "allowed_mentions": {"parse": []},
                                                "text": _geen_vermelding(f"{titel}\n{tekst}"), "title": _geen_vermelding(titel),
                                                "message": _geen_vermelding(tekst)})
        except Exception as ex:
            log("webhook:", type(ex).__name__)
    if mf_id:
        try:
            from .. import meldfilter as _mf
            _mf.resultaat(mf_id, ok)
        except Exception:
            pass
    return ok


def meld(meldingen, t=None):
    """Bundelt de overgangen van één ronde tot één bericht; hoogstens V5_BEWAKING_MELD_UUR berichten per uur."""
    if not aan("V5_BEWAKING_MELD", True) or not kanalen_eigen():
        return {"verstuurd": False, "reden": "uit" if not aan("V5_BEWAKING_MELD", True) else "geen kanaal (NTFY_URL, TG_TOKEN/TG_CHAT, WEBHOOK_URL)"}
    t = t or nu()
    c = werkdb.verbind()
    try:
        recent = [x for x in (werkdb.meta_lees(c, "bw_meld_log") or []) if x > t - 3600]
        if len(recent) >= max(1, EI("V5_BEWAKING_MELD_UUR", 6)):
            return {"verstuurd": False, "reden": "maximum per uur bereikt"}
        neer = [m for s, m, *_ in meldingen if s == "neer"]
        regels = []
        for s, m, fout, duur in meldingen:
            if s == "neer":
                regels.append(f"🔴 {m['naam']} ({host_van(m)}): {fout}")
            elif s == "nog":
                regels.append(f"🟠 {m['naam']} ligt nog altijd plat (al {_duur(duur)})")
            else:
                regels.append(f"🟢 {m['naam']} is terug na {_duur(duur)}")
        if neer:
            titel = f"🔴 Bewaking: {neer[0]['naam']} ligt plat" if len(neer) == 1 else f"🔴 Bewaking: {len(neer)} monitors liggen plat"
        elif any(s == "nog" for s, *_ in meldingen):
            titel = "🟠 Bewaking: nog altijd plat"
        else:
            titel = "🟢 Bewaking: terug op"
        ok = _stuur(titel, "\n".join(regels[:20]), 4 if neer or any(s == "nog" for s, *_ in meldingen) else 3)
        recent.append(t)
        with werkdb.transactie(c):
            werkdb.meta_zet(c, "bw_meld_log", recent)
            _gebeurtenis(c, t, None, "melding", titel + (" (verstuurd)" if ok else " (versturen mislukt)"), "info", {"regels": regels[:20]})
        return {"verstuurd": ok, "titel": titel}
    finally:
        c.close()


# ---------------------------------------------------------------- beschikbaarheid en overzicht
def beschikbaarheid(c, mid, vanaf, tot=None):
    """(percentage of None, n, ok, uitval_s, gem_ms, max_ms) over [vanaf, tot)."""
    tot = tot or nu() + 3600
    r = c.execute("SELECT SUM(n), SUM(ok), SUM(ms_som), SUM(ms_n), MAX(ms_max) FROM mon_uur WHERE monitor=? AND uur>=? AND uur<?",
                  (mid, vanaf - vanaf % 3600, tot)).fetchone()
    n, ok, ms_som, ms_n, ms_max = (r[0] or 0), (r[1] or 0), (r[2] or 0.0), (r[3] or 0), r[4]
    m = c.execute("SELECT interval_s FROM mon_monitor WHERE id=?", (mid,)).fetchone()
    stap = max(interval(), (m[0] if m and m[0] else 0) or 0)
    return ((round(100.0 * ok / n, 3) if n else None), n, ok, (n - ok) * stap, (round(ms_som / ms_n, 1) if ms_n else None),
            (round(ms_max, 1) if ms_max else None))


def _kwal_rij(m, s):
    """ext54: verlies (%) en jitter (ms) van een ping-monitor over het glijdende venster van de laatste rondes (mon_staat.data), met
    zijn effectieve grenzen (0 = uit); None voor de andere soorten of zolang er geen ICMP-ronde is."""
    if m.get("soort") != "ping":
        return None
    k = (uit_js(s.get("data"), {}) or {}).get("kwaliteit")
    if not isinstance(k, dict):
        return None
    return {"verlies": k.get("verlies"), "jitter": k.get("jitter"), "rondes": k.get("rondes"),
            "verlies_grens": m["verlies_pct"] if m.get("verlies_pct") is not None else verlies_std(),
            "jitter_grens": m["jitter_ms"] if m.get("jitter_ms") is not None else jitter_std()}


def overzicht(n_geb=150):
    t = nu()
    c = werkdb.verbind()
    try:
        ms = monitors(c)
        staat = {r["monitor"]: dict(r) for r in c.execute("SELECT * FROM mon_staat")}
        ouder = ouders(ms, _poortkaart())
        rij = []
        for m in ms:
            s = staat.get(m["id"]) or {}
            b24 = beschikbaarheid(c, m["id"], t - 86400)
            b7 = beschikbaarheid(c, m["id"], t - 7 * 86400)
            b30 = beschikbaarheid(c, m["id"], t - 30 * 86400)
            spark = [round(r[0], 1) if r[0] is not None else None for r in
                     c.execute("SELECT ms FROM mon_meting WHERE monitor=? AND ts>=? ORDER BY ts", (m["id"], t - 86400))][-96:]
            onderh = (m.get("onderhoud_tot") or 0) > t
            rij.append(dict(m, staat=("uit" if not m["aan"] else s.get("staat") or "onbekend"), sinds=s.get("sinds"), laatst=s.get("ts"),
                            ms=s.get("ms"), fout=s.get("fout"), reden=s.get("reden"), cert_tot=s.get("cert_tot"),
                            fouten_na_elkaar=s.get("fouten_na_elkaar"), info=uit_js(s.get("data"), {}),
                            ouder_effectief=ouder.get(m["id"]), host=host_van(m), onderhoud=onderh,
                            b24=b24[0], b7=b7[0], b30=b30[0], uitval7_s=b7[3], gem_ms7=b7[4], spark=spark,
                            kwaliteit=_kwal_rij(m, s)))
        geb = [dict(r, data=uit_js(r["data"])) for r in c.execute("SELECT * FROM mon_gebeurtenis ORDER BY ts DESC LIMIT ?", (n_geb,))]
        laatste = werkdb.meta_lees(c, "bw_laatste") or {}
        oh = werkdb.meta_lees(c, "bw_onderhoud") or {}
    finally:
        c.close()
    tel = {}
    for r in rij:
        tel[r["staat"]] = tel.get(r["staat"], 0) + 1
    actief_ = [r for r in rij if r["aan"] and r["b7"] is not None]
    return {"actief": actief(), "versie": VERSIE, "monitors": rij, "gebeurtenissen": geb, "tellingen": tel, "laatste": laatste,
            "onderhoud": oh if (oh.get("tot") or 0) > t else None, "interval_s": interval(), "neer_n": neer_n(), "sla": sla(),
            "kanalen": kanalen_eigen(), "melden": aan("V5_BEWAKING_MELD", True), "auto": aan("V5_BEWAKING_AUTO", True),
            "soorten": SOORTEN, "staten": STATEN, "dns_types": DNS_TYPES,
            "gemiddeld7": (round(sum(r["b7"] for r in actief_) / len(actief_), 3) if actief_ else None)}


def monitor_detail(mid, uren=24):
    t = nu()
    uren = max(1, min(24 * 31, int(uren)))
    c = werkdb.verbind()
    try:
        r = c.execute("SELECT * FROM mon_monitor WHERE id=?", (mid,)).fetchone()
        if not r:
            raise ValueError("onbekende monitor")
        m = dict(r)
        s = dict(c.execute("SELECT * FROM mon_staat WHERE monitor=?", (mid,)).fetchone() or {})
        metingen = [dict(x) for x in c.execute("SELECT ts, ok, ms, fout, verlies, jitter FROM mon_meting WHERE monitor=? AND ts>=? ORDER BY ts",
                                               (mid, t - uren * 3600))][-2000:]
        per_uur = [dict(x) for x in c.execute("SELECT uur, n, ok, buiten, ms_som, ms_n, ms_max, ms_min, verzonden, ontvangen, jitter_som, jitter_n"
                                              " FROM mon_uur WHERE monitor=? AND uur>=? ORDER BY uur", (mid, t - 30 * 86400))]
        geb = [dict(x, data=uit_js(x["data"])) for x in c.execute("SELECT * FROM mon_gebeurtenis WHERE monitor=? ORDER BY ts DESC LIMIT 100", (mid,))]
        b = {k: beschikbaarheid(c, mid, t - d * 86400)[0] for k, d in (("b24", 1), ("b7", 7), ("b30", 30))}
    finally:
        c.close()
    s["data"] = uit_js(s.get("data"), {})
    return {"monitor": m, "staat": s, "metingen": metingen, "per_uur": per_uur, "gebeurtenissen": geb, **b}


def rapport(dagen=30, tot=None):
    """Beschikbaarheidsrapport (SLA) per monitor over de laatste `dagen` (of tot een tijdstip), met de uitval per dag."""
    dagen = max(1, min(400, int(dagen)))
    t = int(tot or nu())
    vanaf = t - dagen * 86400
    c = werkdb.verbind()
    try:
        ms = monitors(c)
        rij = []
        for m in ms:
            p, n, ok, uitval, gem, mx = beschikbaarheid(c, m["id"], vanaf, t)
            if not n and not m["aan"]:
                continue
            per_dag = {}
            for r in c.execute("SELECT uur, n, ok FROM mon_uur WHERE monitor=? AND uur>=? AND uur<?", (m["id"], vanaf - vanaf % 3600, t)):
                d = time.strftime("%Y-%m-%d", time.localtime(r["uur"]))
                a = per_dag.setdefault(d, [0, 0])
                a[0] += r["n"] or 0
                a[1] += r["ok"] or 0
            storingen = c.execute("SELECT COUNT(*) FROM mon_gebeurtenis WHERE monitor=? AND soort='neer' AND ts>=? AND ts<?",
                                  (m["id"], vanaf, t)).fetchone()[0]
            rij.append({"id": m["id"], "naam": m["naam"], "soort": m["soort"], "groep": m["groep"], "host": host_van(m), "aan": m["aan"],
                        "beschikbaarheid": p, "metingen": n, "uitval_s": uitval, "gem_ms": gem, "max_ms": mx, "storingen": storingen,
                        "sla_ok": None if p is None else p >= sla(),
                        "per_dag": [{"dag": d, "pct": round(100.0 * v[1] / v[0], 2) if v[0] else None} for d, v in sorted(per_dag.items())]})
    finally:
        c.close()
    gemeten = [r for r in rij if r["beschikbaarheid"] is not None]
    return {"dagen": dagen, "vanaf": vanaf, "tot": t, "sla": sla(), "monitors": rij,
            "onder_sla": sum(1 for r in gemeten if not r["sla_ok"]),
            "gemiddeld": round(sum(r["beschikbaarheid"] for r in gemeten) / len(gemeten), 3) if gemeten else None}


def test_nu(b):
    """Een monitor (nieuw of bestaand) één keer controleren voor het paneel, zonder iets te bewaren."""
    b = dict(b or {})
    if b.get("id") and not b.get("soort"):
        c = werkdb.verbind(schrijven=False)
        try:
            r = c.execute("SELECT * FROM mon_monitor WHERE id=?", (b["id"],)).fetchone()
        finally:
            c.close()
        if not r:
            raise ValueError("onbekende monitor")
        m = dict(r)
    else:
        m = schoon(b)
    u = controleer(m)
    return {"ok": u.ok, "ms": u.ms, "fout": u.fout, "data": u.data}


# ---------------------------------------------------------------- de analist en de werker
def voor_analist(waarde):
    """Voor het gereedschap 'bewaking' van de AI-analist: de monitors van een toestel (IP of naam) met staat en beschikbaarheid, of
    'status': alles wat niet 'op' is en de laatste overgangen. Alleen eigen metingen (feiten), geen oordeel."""
    o = overzicht(n_geb=40)
    w = str(waarde or "").strip().lower()
    if w in ("", "status", "alles"):
        rij = [r for r in o["monitors"] if r["aan"] and r["staat"] != "op"]
        geb = o["gebeurtenissen"][:10]
    else:
        rij = [r for r in o["monitors"] if r["host"] == w or w in r["naam"].lower()]
        ids = {r["id"] for r in rij}
        geb = [g for g in o["gebeurtenissen"] if g.get("monitor") in ids][:10]
    pct = lambda x: "?" if x is None else f"{x:.2f} %".replace(".", ",")
    feiten = []
    for r in rij[:15]:
        feiten.append({"tekst": f"monitor {r['naam']} ({r['soort']} {r['host']}): {STATEN.get(r['staat'], r['staat'])}"
                                + (f" sinds {time.strftime('%d/%m %H:%M', time.localtime(r['sinds']))}" if r.get("sinds") else "")
                                + (f", {r['ms']:.0f} ms" if r.get("ms") is not None else "") + (f", fout: {r['fout']}" if r.get("fout") else "")
                                + f"; beschikbaar 24 u {pct(r['b24'])}, 7 d {pct(r['b7'])}", "ts": r.get("laatst")})
    for g in geb:
        feiten.append({"tekst": f"bewaking {g['soort']}: {g['tekst']}", "ts": g["ts"]})
    if not rij and w not in ("", "status", "alles"):
        feiten.insert(0, {"tekst": f"{w}: geen monitor voor dit toestel"})
    t = o["tellingen"]
    return {"samenvatting": (f"{sum(t.values())} monitors: " + ", ".join(f"{v} {k}" for k, v in sorted(t.items())))[:300], "feiten": feiten[:20]}


_RONDE = threading.Lock()


def _ronde_slot(wacht_s=0):
    """Eén ronde tegelijk, ook tussen processen (de taak in de werker en de ronde naast een lange taak): flock. Een gewone ronde wacht
    niet (de andere doet het werk); 'Nu controleren' wacht tot de lopende ronde klaar is."""
    tot = time.time() + wacht_s
    while True:
        if _RONDE.acquire(blocking=False):
            f = None
            try:
                from .. import run as krun
                f = open(os.path.join(krun.data_map(), "bewaking.lock"), "w")
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return f
            except OSError:                             # BlockingIOError: een ander proces heeft het slot
                if f is not None:
                    f.close()
                _RONDE.release()
        if time.time() >= tot:
            return None
        time.sleep(1)


def _ronde_vrij(f):
    try:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()
    finally:
        _RONDE.release()


def _taak(taak, ctx):
    a = taak.get("args") or {}
    slot = _ronde_slot(120 if a.get("forceer") else 0)
    if slot is None:
        return {"overgeslagen": "er loopt al een ronde"}
    try:
        if ctx is not None:
            ctx.voortgang("monitors controleren", 10)
        r = ronde(forceer=bool(a.get("forceer")), alleen=set(a["alleen"]) if a.get("alleen") else None)
    finally:
        _ronde_vrij(slot)
    if ctx is not None:
        ctx.voortgang("detecties", 85)
    if r.get("neer") or r.get("terug") or a.get("forceer"):
        try:
            from . import detect
            r["detecties"] = detect.na_ronde()
        except Exception as ex:
            r["detecties"] = {"fout": f"{type(ex).__name__}: {ex}"[:200]}
    return r


def _aan_de_beurt(nu_ts):
    c = werkdb.verbind(schrijven=False)
    try:
        laatste = werkdb.meta_lees(c, "bw_laatste", {}) or {}
    except Exception:
        laatste = {}
    finally:
        c.close()
    return nu_ts - (laatste.get("ts") or 0) >= interval() - 45


def werk_naast(nu_ts):
    """Voor de werker, elke 30 s naast een lange taak (een export, de analist): de bewaking mag niet 20 min stilvallen omdat de wachtrij
    bezet is. Alleen als er een ronde aan de beurt is; netwerkwachten, geen GPU."""
    if not actief() or not _aan_de_beurt(nu_ts):
        return None
    return _taak({"args": {}}, None)


def nu_controleren(door="web", alleen=None):
    from .. import wachtrij
    args = {"forceer": True}
    if alleen:
        args["alleen"] = [str(x) for x in alleen][:50]
    r = wachtrij.voeg_toe("bewaking", args, prio=5, sleutel="bewaking:nu", bron=door, max_s=240, max_pogingen=1)
    r["werker"] = wachtrij.start()
    return r


def werk_handlers():
    return {"bewaking": _taak}


def werk_plan(nu_ts):
    if not actief() or not _aan_de_beurt(nu_ts):        # niets aan de beurt: de sleutel van dit blok vrijhouden voor de volgende start
        return []
    from .. import wachtrij
    blok = int(nu_ts // interval())
    r = wachtrij.voeg_toe("bewaking", {}, sleutel=f"bewaking:{blok}", prio=4, bron="timer", max_s=240, eenmalig=True, max_pogingen=1)
    return ["bewaking"] if r["nieuw"] else []


def opruimen(nu_ts):
    c = werkdb.verbind()
    try:
        d = EI("V5_BEWAKING_METING_D", 14)
        m = c.execute("DELETE FROM mon_meting WHERE ts < ?", (nu_ts - d * 86400,)).rowcount if d > 0 else 0
        u = c.execute("DELETE FROM mon_uur WHERE uur < ?", (nu_ts - 400 * 86400,)).rowcount
        g = c.execute("DELETE FROM mon_gebeurtenis WHERE ts < ?", (nu_ts - 365 * 86400,)).rowcount
        w = c.execute("DELETE FROM mon_uur WHERE monitor NOT IN (SELECT id FROM mon_monitor) AND uur < ?", (nu_ts - 30 * 86400,)).rowcount
        c.execute("DELETE FROM mon_staat WHERE monitor NOT IN (SELECT id FROM mon_monitor)")
        return {"metingen": m, "uren": u + w, "gebeurtenissen": g}
    finally:
        c.close()
