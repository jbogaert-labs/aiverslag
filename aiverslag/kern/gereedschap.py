# kern/gereedschap.py — het gereedschap van de AI-analist (ext43). Alleen lezen: eigen databanken (read-only geopend, met tijd- en
# rijgrenzen), de OPNsense-bronadapters, verrijkingen; één uitzondering: `pcap` vraagt een opname AAN (PCAP_APPROVAL_MODE beslist).
# De allowlist wordt hier afgedwongen: een naam die niet in GEREEDSCHAP staat, onbekende of ongeldige argumenten → ToolFout; de AI
# kiest alleen uit een enum. Elk resultaat: {ok, samenvatting, feiten [{tekst, ts}], data, bewijs [voorstel]} — bewijs komt alleen
# uit deterministische parsers van échte nieuwe waarnemingen (netflow-volume, VPN-endpoint op een lijst, …), nooit uit AI-tekst.
import re, json, time, sqlite3, hashlib, ipaddress
from . import ip_strikt
from collections import namedtuple

from . import E, EI, aan  # noqa: F401

Tool = namedtuple("Tool", "naam uitleg args fn api actief bron")
GEREEDSCHAP = {}
MAX_FEITEN = 15
MAX_AI_TEKENS = 1200
DOM_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
INC_RE = re.compile(r"^inc-[0-9a-f]{6,40}$")
SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)


class ToolFout(ValueError):
    pass


def tool(naam, uitleg, args=None, api=0, actief=False, bron=None):
    def deco(fn):
        GEREEDSCHAP[naam] = Tool(naam, uitleg, args or {}, fn, api, actief, bron or naam)
        return fn
    return deco


# ---------------------------------------------------------------- argumenten
def _arg(naam, spec, waarde):
    soort = spec[0]
    if waarde in (None, ""):
        if len(spec) > 1 and spec[1]:
            raise ToolFout(f"argument {naam} ontbreekt")
        return spec[4] if soort == "int" and len(spec) > 4 else None
    if soort in ("ip", "ip_priv", "ip_pub"):
        try:
            a = ipaddress.ip_address(ip_strikt(waarde))
        except ValueError:
            raise ToolFout(f"{naam}: ongeldig IP-adres")
        if soort == "ip_priv" and a.is_global:
            raise ToolFout(f"{naam}: moet een eigen (privé) adres zijn")
        if soort == "ip_pub" and not a.is_global:
            raise ToolFout(f"{naam}: moet een publiek adres zijn")
        return str(a)
    if soort == "int":
        try:
            v = int(float(waarde))
        except (TypeError, ValueError, OverflowError):     # ext52: ook 'inf' en 1e999 (vroeger een fout die de hele run stopte)
            raise ToolFout(f"{naam}: moet een getal zijn")
        lo, hi = spec[2], spec[3]
        if not lo <= v <= hi:
            raise ToolFout(f"{naam}: moet tussen {lo} en {hi} liggen")
        return v
    if soort == "keuze":
        v = str(waarde).strip().lower()
        if v not in spec[2]:
            raise ToolFout(f"{naam}: kies uit {', '.join(spec[2])}")
        return v
    if soort == "dom":
        v = str(waarde).strip().lower().rstrip(".")
        if not DOM_RE.match(v):
            raise ToolFout(f"{naam}: ongeldig domein")
        return v
    if soort == "incident":
        v = str(waarde).strip()
        if not INC_RE.match(v):
            raise ToolFout(f"{naam}: ongeldige incident-id")
        return v
    if soort == "waarde":
        v = str(waarde).strip()
        try:
            return ip_strikt(v)
        except ValueError:
            pass
        if CVE_RE.match(v):
            return v.upper()
        if SHA1_RE.match(v):
            return v.lower()
        v2 = v.lower().rstrip(".")
        if DOM_RE.match(v2):
            return v2
        raise ToolFout(f"{naam}: geef een IP, domein, CVE of SHA1")
    if soort == "mac":
        v = str(waarde).strip().lower().replace("-", ":")
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", v):
            raise ToolFout(f"{naam}: ongeldig MAC-adres")
        return v
    if soort == "tekst":
        v = re.sub(r"[\x00-\x1f\x7f]+", " ", str(waarde)).strip()
        mx = spec[2] if len(spec) > 2 else 200
        if len(v) > mx:
            raise ToolFout(f"{naam}: te lang (max {mx})")
        if len(spec) > 3 and spec[3] and len(v) < spec[3]:
            raise ToolFout(f"{naam}: te kort (min {spec[3]})")
        return v
    if soort == "bewaakt":                                  # ext53: een eigen adres, de naam van een monitor of 'status'
        v = re.sub(r"\s+", " ", str(waarde)).strip().lower()
        try:
            a = ipaddress.ip_address(ip_strikt(v))
        except ValueError:
            if v != "status" and not re.fullmatch(r"[a-z0-9][a-z0-9 ._()-]{1,59}", v):
                raise ToolFout(f"{naam}: een eigen IP-adres, de naam van een monitor of 'status'")
            return v
        if a.is_global:
            raise ToolFout(f"{naam}: alleen eigen (privé) adressen, een naam of 'status'")
        return str(a)
    if soort == "toestel":                                  # ext54: de naam of id van een toestel in de prestaties, of 'alles'
        v = re.sub(r"\s+", " ", str(waarde)).strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9 ._():-]{0,59}", v):
            raise ToolFout(f"{naam}: de naam of id van een toestel (bv. nas-noord, auto:pve) of 'alles'")
        return v
    if soort == "inventaris":                               # ext55: een naam, IP of rol uit de inventaris, of 'alles'
        v = re.sub(r"\s+", " ", str(waarde)).strip().lower()
        from .ontdekking import passief
        if passief._macachtig(v):                           # de inventaris zoekt niet op MAC (en de waarde komt terug in het feit)
            raise ToolFout(f"{naam}: geen MAC-adres; zoek op naam, IP-adres of rol")
        if not re.fullmatch(r"[a-z0-9][a-z0-9 ._()-]{0,59}", v):
            raise ToolFout(f"{naam}: een naam, IP-adres of rol (bv. nas-noord, 192.168.1.20, camera) of 'alles'")
        return v
    if soort == "zoek":
        v = str(waarde).strip().lower()
        if not re.fullmatch(r"[a-z0-9.\-_]{2,60}", v):
            raise ToolFout(f"{naam}: alleen letters, cijfers, punt, streep (2–60)")
        return v
    raise ToolFout(f"{naam}: onbekend argumenttype")


def valideer(naam, args):
    t = GEREEDSCHAP.get(naam)
    if t is None:
        raise ToolFout(f"onbekend gereedschap '{str(naam)[:40]}' (niet in de allowlist)")
    if not toegestaan(naam):
        raise ToolFout(f"gereedschap '{naam}' staat uit (V5_ANALIST_TOOLS / V5_ACTIEF_EXTERN)")
    args = dict(args or {})
    vreemd = [k for k in args if k not in t.args]
    if vreemd:
        raise ToolFout(f"onbekend argument {vreemd[0][:30]} voor {naam}")
    return t, {k: _arg(k, spec, args.get(k)) for k, spec in t.args.items()}


def toegestaan(naam):
    lijst = [x.strip() for x in (E("V5_ANALIST_TOOLS") or "").split(",") if x.strip()]
    if lijst and naam not in lijst:
        return False
    uit = {x.strip() for x in (E("V5_ANALIST_TOOLS_UIT") or "").split(",") if x.strip()}
    return naam not in uit


def catalogus():
    return [{"naam": t.naam, "uitleg": t.uitleg, "args": {k: v[0] + ("" if (len(v) > 1 and v[1]) else "?") for k, v in t.args.items()},
             "api": t.api, "actief": t.actief, "aan": toegestaan(t.naam)} for t in GEREEDSCHAP.values()]


# ---------------------------------------------------------------- uitvoeren
def voer_uit(naam, args=None, ctx=None):
    """Valideert en voert één tool uit binnen het lopende budget. Geeft altijd een dict (ok False bij een fout)."""
    from . import budget, meet
    t0 = time.time()
    try:
        t, a = valideer(naam, args)
    except ToolFout as ex:
        return {"ok": False, "tool": str(naam)[:40], "args": args, "fout": str(ex), "feiten": [], "samenvatting": f"geweigerd: {ex}", "ms": 0,
                "geweigerd": True}
    b = budget.huidig()
    if b is not None and t.api and not b.mag_api(t.api):
        return {"ok": False, "tool": naam, "args": a, "fout": "API-budget op", "feiten": [], "samenvatting": "API-budget op", "ms": 0}
    api0 = b.api if b is not None else 0
    try:
        res = t.fn(_ctx=ctx or {}, **a) or {}
        ok = res.get("ok", True) is not False
    except ToolFout as ex:
        res, ok = {"fout": str(ex), "samenvatting": f"fout: {ex}"}, False
    except Exception as ex:
        res, ok = {"fout": f"{type(ex).__name__}: {ex}"[:300], "samenvatting": f"fout: {type(ex).__name__}"}, False
    s = time.time() - t0
    try:
        meet.noteer("tool", naam, s, fout=not ok)
    except Exception:
        pass
    feiten = []
    for f in (res.get("feiten") or [])[:MAX_FEITEN]:
        if isinstance(f, str):
            f = {"tekst": f}
        tekst = re.sub(r"\s+", " ", str(f.get("tekst") or "")).strip()[:300]
        if tekst:
            feiten.append({"tekst": tekst, "ts": int(f["ts"]) if f.get("ts") else None})
    uit = {"ok": ok, "tool": naam, "args": a, "samenvatting": str(res.get("samenvatting") or "")[:400], "feiten": feiten,
           "data": res.get("data"), "bewijs": res.get("bewijs") or [], "fout": res.get("fout"), "ms": int(s * 1000),
           "api": (b.api - api0) if b is not None else None, "bron": t.bron}
    uit["hash"] = hashlib.sha256(json.dumps({"s": uit["samenvatting"], "f": feiten}, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
    return uit


def voor_ai(res, stap):
    """Tekst voor de prompt (≤ 1 200 tekens): samenvatting + feiten met hun id Tn.k, tijdstip en bron."""
    from .bewering import iso
    regels = [f"[{res['tool']}] {'OK' if res.get('ok') else 'FOUT'}: {res.get('samenvatting') or res.get('fout') or ''}"]
    for k, f in enumerate(res.get("feiten") or [], 1):
        regels.append(f"[T{stap}.{k}] ({iso(f['ts']) or 'tijd van de aanroep'}; bron {res.get('bron')}) {f['tekst']}")
    t = "\n".join(regels)
    return t if len(t) <= MAX_AI_TEKENS else t[:MAX_AI_TEKENS - 1] + "…"


# ---------------------------------------------------------------- hulp
def _ro(pad):
    c = sqlite3.connect(f"file:{pad}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=1")
    return c


def _inz():
    from v2 import kern as k2
    return _ro(k2.DB)


def _v1():
    from v2 import kern as k2
    return _ro(k2.DB1)


def _nu():
    from v2 import kern as k2
    return k2.nu()


def _mb(b):
    try:
        return f"{float(b or 0) / 1048576:.1f} MB"
    except (TypeError, ValueError):
        return "?"


def _tabel(c, naam):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (naam,)).fetchone())


def _adapter(naam, **args):
    from . import bronnen
    a = bronnen.adapter(naam)
    if a is None:
        raise ToolFout(f"bron {naam} niet beschikbaar")
    r = a.uitvoeren(**args)
    if not r.get("ok"):
        return {"ok": False, "fout": r.get("fout"), "samenvatting": r.get("samenvatting"), "feiten": [], "data": {"tip": r.get("tip")}}
    return r


A = {"ip": ("ip", True), "ip_priv": ("ip_priv", True), "ip_pub": ("ip_pub", True)}


# ---------------------------------------------------------------- eigen gegevens
@tool("incident", "het incident: claim, toestel, fasen, signalen en bewijs (met E-id's)", {"id": ("incident", True)})
def t_incident(id, _ctx=None):
    from v3 import incident
    c = _inz()
    try:
        inc = incident.lees(c, id)
    finally:
        c.close()
    if not inc:
        raise ToolFout("onbekend incident")
    feiten = [{"tekst": f"incident {id}: {inc['titel']} — claim {inc['claim']}, ernst {inc['ernst']:g}, vertrouwen {inc['vertrouwen']:g}, "
                        f"prio {inc['prio']:g}, graad {inc['graad']}, status {inc['status']}", "ts": inc.get("laatst")}]
    for s in (inc.get("signalen") or [])[:8]:
        feiten.append({"tekst": f"signaal {s.get('soort')}: {s.get('titel')}", "ts": s.get("ts")})
    for b in (inc.get("bewijs") or [])[:6]:
        feiten.append({"tekst": f"{b.get('id')} {b.get('teken')} {b.get('fam')} ({b.get('w')}): {b.get('tekst')}", "ts": b.get("ts") or inc.get("laatst")})
    return {"samenvatting": f"{inc['titel']} (claim {inc['claim']}, prio {inc['prio']:g}, {len(inc.get('signalen') or [])} signalen)",
            "feiten": feiten, "data": {"ent": inc["ent"], "claim": inc["claim"], "fasen": inc["fasen"]}}


@tool("toestel", "wat bekend is over een eigen toestel: naam, fabrikant, OS, eerst/laatst gezien, risicoscore", {"ip": A["ip_priv"]})
def t_toestel(ip, _ctx=None):
    from v2 import kern as k2
    c1, c = _v1(), _inz()
    try:
        r = c1.execute("SELECT naam, vendor, os, soort, mac, eerst, laatst FROM apparaat WHERE ip=? ORDER BY laatst DESC LIMIT 1", (ip,)).fetchone()
        ri = c.execute("SELECT score, rang, gedrag_tekst, ts FROM risico WHERE dev=?", (ip,)).fetchone() if _tabel(c, "risico") else None
        lb = c.execute("SELECT label, ts FROM label WHERE sleutel=?", (f"dev:{ip}",)).fetchone() if _tabel(c, "label") else None
    finally:
        c1.close()
        c.close()
    feiten = []
    if r:
        feiten.append({"tekst": f"toestel {ip}: {r['naam'] or '?'} ({r['vendor'] or 'fabrikant onbekend'}{', ' + r['os'] if r['os'] else ''}), "
                                f"MAC {r['mac']}, eerst gezien {k2.dag(r['eerst'] or 0)}", "ts": r["laatst"]})
    if ri:
        feiten.append({"tekst": f"risicoscore {ip}: {ri['score']:.0f} (rang {ri['rang']}){'; ' + ri['gedrag_tekst'] if ri['gedrag_tekst'] else ''}", "ts": ri["ts"]})
    if lb:
        feiten.append({"tekst": f"jouw label voor {ip}: {lb['label']}", "ts": lb["ts"]})
    return {"samenvatting": (f"{ip} = {r['naam'] or '?'} ({r['vendor'] or '?'})" if r else f"{ip}: niet in de toestellenlijst"), "feiten": feiten,
            "data": dict(r) if r else None}


@tool("contact", "met wie een eigen toestel verbinding had (bestemming, poort, volume, land, AS, app)", {"ip": A["ip_priv"], "uren": ("int", False, 1, 168, 24)})
def t_contact(ip, uren=24, _ctx=None):
    c = _inz()
    try:
        rows = [dict(r) for r in c.execute("SELECT ip, poort, proto, richting, n, up, down, land, asn, app, eerst, laatst FROM contact WHERE dev=? AND laatst>=?"
                                           " ORDER BY (up + down) DESC LIMIT 30", (ip, _nu() - uren * 3600))]
    finally:
        c.close()
    feiten = [{"tekst": f"{ip} → {r['ip']}:{r['poort']} {r['proto']} {r['n']}× ↑{_mb(r['up'])} ↓{_mb(r['down'])} {r['land'] or ''} AS{r['asn'] or '?'} {r['app'] or ''}",
               "ts": r["laatst"]} for r in rows]
    return {"samenvatting": f"{len(rows)} bestemmingen van {ip} in {uren} u" + (f", grootste {rows[0]['ip']} ({_mb(rows[0]['up'] + rows[0]['down'])})" if rows else ""),
            "feiten": feiten, "data": rows}


@tool("fwlog", "firewall-log van/naar een adres (pass/block per uur)", {"ip": A["ip"], "uren": ("int", False, 1, 336, 24)})
def t_fwlog(ip, uren=24, _ctx=None):
    c = _inz()
    try:
        rows = [dict(r) for r in c.execute("SELECT src, dst, dport, proto, actie, richting, intf, SUM(n) AS n, MIN(eerst) AS eerst, MAX(laatst) AS laatst FROM fw_log"
                                           " WHERE (src=? OR dst=?) AND uur>=? GROUP BY src, dst, dport, proto, actie ORDER BY n DESC LIMIT 30",
                                           (ip, ip, _nu() - uren * 3600))]
    finally:
        c.close()
    feiten = [{"tekst": f"{r['actie']} {r['proto']} {r['src']} → {r['dst']}:{r['dport']} {r['n']}× ({r['richting'] or ''} {r['intf'] or ''})", "ts": r["laatst"]} for r in rows]
    geblokt = sum(r["n"] or 0 for r in rows if r["actie"] == "block")
    return {"samenvatting": f"fw-log {ip} ({uren} u): {len(rows)} combinaties, {geblokt} geblokkeerde pakketten", "feiten": feiten, "data": rows}


@tool("dnslog", "DNS-vragen van een eigen toestel (optioneel gefilterd op een zoekterm)", {"ip": A["ip_priv"], "uren": ("int", False, 1, 72, 24), "zoek": ("zoek", False)})
def t_dnslog(ip, uren=24, zoek=None, _ctx=None):
    c = _inz()
    try:
        q = "SELECT dom, COUNT(*) AS n, SUM(rcode='NXDOMAIN') AS nx, SUM(blok) AS blok, MAX(ts) AS laatst FROM dns_q WHERE dev=? AND ts>=?"
        par = [ip, _nu() - uren * 3600]
        if zoek:
            q += " AND dom LIKE ?"
            par.append(f"%{zoek}%")
        rows = [dict(r) for r in c.execute(q + " GROUP BY dom ORDER BY n DESC LIMIT 30", par)]
    finally:
        c.close()
    feiten = [{"tekst": f"{ip} vroeg {r['dom']} {r['n']}×" + (f", {r['nx']} NXDOMAIN" if r["nx"] else "") + (f", {r['blok']} geblokkeerd" if r["blok"] else ""),
               "ts": r["laatst"]} for r in rows]
    return {"samenvatting": f"{len(rows)} domeinen van {ip} in {uren} u" + (f" (filter '{zoek}')" if zoek else ""), "feiten": feiten, "data": rows}


@tool("zenarmor", "Zenarmor-verkeer van een eigen toestel (app, host, categorie, geblokkeerd)", {"ip": A["ip_priv"], "uren": ("int", False, 1, 168, 24)})
def t_zenarmor(ip, uren=24, _ctx=None):
    c = _inz()
    try:
        rows = [dict(r) for r in c.execute("SELECT dst, poort, app, host, cat, blok, dreiging, n, bytes, laatst FROM zen_rec WHERE dev=? AND laatst>=?"
                                           " ORDER BY dreiging DESC, bytes DESC LIMIT 30", (ip, _nu() - uren * 3600))] if _tabel(c, "zen_rec") else []
    finally:
        c.close()
    feiten = [{"tekst": f"Zenarmor {ip} → {r['host'] or r['dst']}:{r['poort']} app {r['app'] or '?'} cat {r['cat'] or '?'}"
                        + (" GEBLOKKEERD" if r["blok"] else "") + (" DREIGING" if r["dreiging"] else ""), "ts": r["laatst"]} for r in rows]
    return {"samenvatting": f"Zenarmor: {len(rows)} regels voor {ip}, {sum(1 for r in rows if r['dreiging'])} met dreiging", "feiten": feiten, "data": rows}


@tool("maltrail", "Maltrail-gebeurtenissen van/naar een adres", {"ip": A["ip"], "uren": ("int", False, 1, 720, 72)})
def t_maltrail(ip, uren=72, _ctx=None):
    c = _inz()
    try:
        rows = [dict(r) for r in c.execute("SELECT src, dst, dport, proto, ttype, trail, info, n, laatst FROM mt_event WHERE (src=? OR dst=?) AND laatst>=?"
                                           " ORDER BY laatst DESC LIMIT 25", (ip, ip, _nu() - uren * 3600))] if _tabel(c, "mt_event") else []
    finally:
        c.close()
    feiten = [{"tekst": f"Maltrail {r['src']} → {r['dst']}:{r['dport']} trail {r['trail']} ({r['info'] or r['ttype']}) {r['n']}×", "ts": r["laatst"]} for r in rows]
    return {"samenvatting": f"Maltrail: {len(rows)} gebeurtenis(sen) voor {ip}", "feiten": feiten, "data": rows}


@tool("crowdsec", "CrowdSec-alerts en -beslissingen over een adres", {"ip": A["ip"]})
def t_crowdsec(ip, _ctx=None):
    c = _inz()
    try:
        al = [dict(r) for r in c.execute("SELECT ts, scenario, n, beslissing, eigen FROM cs_alert WHERE ip=? ORDER BY ts DESC LIMIT 15", (ip,))] if _tabel(c, "cs_alert") else []
        bs = [dict(r) for r in c.execute("SELECT scenario, type, duur, tot, ts, origin FROM cs_besluit WHERE ip=? ORDER BY ts DESC LIMIT 10", (ip,))] if _tabel(c, "cs_besluit") else []
    finally:
        c.close()
    feiten = [{"tekst": f"CrowdSec-alert {r['scenario']} over {ip} ({r['n']}×){' — eigen ban' if r['eigen'] else ''}", "ts": r["ts"]} for r in al]
    feiten += [{"tekst": f"CrowdSec-beslissing {r['type']} {r['duur'] or ''} voor {ip} ({r['origin']}, {r['scenario']})", "ts": r["ts"]} for r in bs]
    return {"samenvatting": f"CrowdSec: {len(al)} alert(s), {len(bs)} beslissing(en) voor {ip}", "feiten": feiten, "data": {"alerts": al, "besluiten": bs}}


@tool("detecties", "detecties (DGA, tunnel, beacon, scans, …) over een adres", {"ip": A["ip"], "dagen": ("int", False, 1, 30, 7)})
def t_detecties(ip, dagen=7, _ctx=None):
    c = _inz()
    try:
        rows = [dict(r) for r in c.execute("SELECT sleutel, soort, dev, doel, ernst, vertrouwen, titel, laatst, status FROM detectie WHERE (dev=? OR doel=?) AND laatst>=?"
                                           " ORDER BY laatst DESC LIMIT 25", (ip, ip, _nu() - dagen * 86400))]
    finally:
        c.close()
    feiten = [{"tekst": f"detectie {r['soort']}: {r['titel']} (ernst {r['ernst']:g}, vertrouwen {r['vertrouwen']:g}, {r['status']})", "ts": r["laatst"]} for r in rows]
    return {"samenvatting": f"{len(rows)} detectie(s) voor {ip} in {dagen} d", "feiten": feiten, "data": rows}


@tool("intel", "dreigingsfeeds: staat een IP, domein, CVE of certificaat-SHA1 op een lijst?", {"waarde": ("waarde", True)})
def t_intel(waarde, _ctx=None):
    from v4 import intel
    if CVE_RE.match(waarde):
        x = (intel.cves([waarde]) or {}).get(waarde.upper())
        return {"samenvatting": f"{waarde}: {intel.cve_label(x) or 'niet in KEV/Exploit-DB, geen EPSS'}", "feiten": [{"tekst": f"{waarde}: {intel.cve_label(x) or 'geen gegevens'}"}],
                "data": x}
    if SHA1_RE.match(waarde):
        t = intel.certificaat(waarde)
    else:
        try:
            ipaddress.ip_address(waarde)
            t = intel.ip(waarde)
        except ValueError:
            t = intel.domein(waarde)
    feiten = [{"tekst": f"{waarde} staat op {x['label']} ({x.get('cat_label') or x.get('cat')})", "ts": x.get("eerst")} for x in t[:10]]
    return {"samenvatting": f"{waarde}: " + (", ".join(sorted({x['label'] for x in t})[:4]) if t else "op geen enkele dreigingslijst"),
            "feiten": feiten or [{"tekst": f"{waarde} staat op geen enkele dreigingslijst"}], "data": t[:20]}


@tool("geo", "land, ASN en netwerkeigenaar van een IP (offline)", {"ip": A["ip"]})
def t_geo(ip, _ctx=None):
    from .verrijk import asn_geo
    i = asn_geo.info(ip)
    return {"samenvatting": asn_geo.tekst(i), "feiten": [{"tekst": asn_geo.tekst(i)}], "data": i}


@tool("cti", "CrowdSec CTI (alleen de cache, geen betaalde opzoeking)", {"ip": A["ip_pub"]})
def t_cti(ip, _ctx=None):
    c1 = _v1()
    try:
        r = c1.execute("SELECT data, ts FROM cti WHERE ip=?", (ip,)).fetchone() if _tabel(c1, "cti") else None
    except sqlite3.Error:
        r = None
    finally:
        c1.close()
    if not r or not r["data"]:
        return {"samenvatting": f"{ip}: niet in de CTI-cache", "feiten": [{"tekst": f"{ip}: geen CTI-gegevens in de cache"}]}
    try:
        d = json.loads(r["data"])
    except ValueError:
        d = {}
    rep = (d.get("reputation") if isinstance(d, dict) else None) or "?"
    beh = [b.get("label") or b.get("name") for b in (d.get("behaviors") or []) if isinstance(b, dict)][:5] if isinstance(d, dict) else []
    t = f"CTI {ip}: reputatie {rep}" + (f", gedrag {', '.join(map(str, beh))}" if beh else "")
    return {"samenvatting": t, "feiten": [{"tekst": t, "ts": r["ts"] if "ts" in r.keys() else None}], "data": {"reputatie": rep, "gedrag": beh}}


# ---------------------------------------------------------------- live OPNsense (adapters)
@tool("states", "de huidige firewall-states (verbindingen) van een adres — live", {"ip": A["ip"]}, api=1, bron="states")
def t_states(ip, _ctx=None):
    return _adapter("states", ip=ip)


@tool("insight", "Insight/netflow: top-bestemmingen en volumes van een eigen toestel — live", {"ip": A["ip_priv"], "uren": ("int", False, 1, 24, 24)}, api=2, bron="insight")
def t_insight(ip, uren=24, _ctx=None):
    r = _adapter("insight", ip=ip, uren=uren)
    if not r.get("ok", True):
        return r
    grens = EI("V5_EXFIL_MB", 200) * 1048576
    bewijs = []
    try:
        from .verrijk import asn_geo
        for row in ((r.get("data") or {}).get("rijen") or [])[:10]:
            dst, tot = row.get("dst_addr"), float(row.get("total") or 0)
            if tot < grens or not dst:
                continue
            g = asn_geo.info(dst)
            if not g.get("publiek") or g.get("cdn") or g.get("groot_as"):
                continue
            bewijs.append({"ent_soort": "dev", "ent": ip, "claims": ["exfiltratie"],
                           "stuk": {"fam": "netflow", "teken": "+", "w": 1.2, "ts": int(float(row.get("last_seen") or 0)) or None,
                                    "tekst": f"{ip} stuurde {_mb(tot)} naar {dst} in {uren} u (Insight/netflow)", "ref": f"netflow:{ip}>{dst}"}})
    except Exception:
        pass
    r["bewijs"] = bewijs
    return r


@tool("unbound", "Unbound DNS: blokkeerlijst, querystatistiek, DoT-forwarders — live", {}, api=4, bron="unbound")
def t_unbound(_ctx=None):
    return _adapter("unbound")


@tool("vpn", "VPN-sessies (WireGuard, OpenVPN, IPsec) met endpoint en verkeer — live", {"soort": ("keuze", False, ("alle", "wireguard", "openvpn", "ipsec"))},
      api=3, bron="vpn")
def t_vpn(soort=None, _ctx=None):
    soorten = ["wireguard", "openvpn", "ipsec"] if soort in (None, "alle") else [soort]
    feiten, data, delen, bewijs = [], {}, [], []
    eps = []
    for s in soorten:
        r = _adapter(s)
        data[s] = r.get("data")
        delen.append(r.get("samenvatting") or s)
        feiten += r.get("feiten") or []
        d = r.get("data") or {}
        for p in (d.get("peers") or []):
            eps.append((s, str(p.get("endpoint") or "").rsplit(":", 1)[0].strip("[]"), p.get("name")))
        for x in (d.get("sessies") or []):
            eps.append((s, str(x.get("real_address") or "").rsplit(":", 1)[0].strip("[]"), x.get("common_name") or x.get("username")))
        for x in (d.get("tunnels") or []):
            eps.append((s, str(x.get("remote-addrs") or "").split(",")[0].strip(), x.get("phase1desc") or x.get("name")))
    try:
        from v4 import intel
        for s, ip, wie in eps:
            try:
                if not ipaddress.ip_address(ip).is_global:
                    continue
            except ValueError:
                continue
            t = intel.ip(ip)
            if t:
                tekst = f"VPN-sessie ({s}, {wie or '?'}) vanaf {ip}, dat op {t[0]['label']} staat"
                feiten.append({"tekst": tekst})
                bewijs.append({"ent_soort": "ip", "ent": ip, "claims": ["inbraak", "dreiging"],
                               "stuk": {"fam": "vpn", "teken": "+", "w": 1.5, "ts": None, "tekst": tekst, "ref": f"vpn:{s}:{ip}"}})
    except Exception:
        pass
    return {"samenvatting": "; ".join(delen), "feiten": feiten, "data": data, "bewijs": bewijs}


@tool("ipv6", "IPv6: NDP-tabel en DHCPv6-leases (filter op IP of MAC) — live", {"ip": ("ip", False), "mac": ("mac", False)}, api=2, bron="ipv6")
def t_ipv6(ip=None, mac=None, _ctx=None):
    return _adapter("ipv6", ip=ip, mac=mac)


@tool("pf", "pf: drukste states (met ip: van die host), anders de statetabel en limieten — live", {"ip": ("ip", False)}, api=2, bron="pf")
def t_pf(ip=None, _ctx=None):
    return _adapter("pftop", ip=ip) if ip else _adapter("pfstat")


@tool("routes", "routetabel en gatewaystatus — live", {}, api=2, bron="routes")
def t_routes(_ctx=None):
    return _adapter("routes")


@tool("carp", "CARP/VIP-status — live", {}, api=1, bron="carp")
def t_carp(_ctx=None):
    return _adapter("carp")


@tool("systeem", "swap en mbuf van de firewall — live", {}, api=2, bron="systeem")
def t_systeem(_ctx=None):
    a, b = _adapter("swap"), _adapter("mbuf")
    return {"ok": a.get("ok", True) or b.get("ok", True), "samenvatting": f"{a.get('samenvatting')}; {b.get('samenvatting')}",
            "feiten": (a.get("feiten") or []) + (b.get("feiten") or []), "data": {"swap": a.get("data"), "mbuf": b.get("data")}}


@tool("audit", "gebruikers (shell, 2FA, API-sleutels) en het auditlog van de firewall — live", {"uren": ("int", False, 1, 720, 24)}, api=3, bron="audit")
def t_audit(uren=24, _ctx=None):
    return _adapter("auth", uren=uren)


@tool("proxy", "reverse proxy's (HAProxy, nginx, Caddy): status, fouten, bans, gepubliceerde domeinen — live",
      {"soort": ("keuze", False, ("alle", "haproxy", "nginx", "caddy"))}, api=3, bron="proxy")
def t_proxy(soort=None, _ctx=None):
    soorten = ["haproxy", "nginx", "caddy"] if soort in (None, "alle") else [soort]
    delen, feiten, data = [], [], {}
    for s in soorten:
        r = _adapter(s)
        delen.append(r.get("samenvatting") or s)
        feiten += r.get("feiten") or []
        data[s] = r.get("data")
    return {"samenvatting": "; ".join(delen), "feiten": feiten, "data": data}


@tool("acme", "ACME-certificaten: status en vernieuwing — live", {}, api=1, bron="acme")
def t_acme(_ctx=None):
    return _adapter("acme")


@tool("syslog", "externe syslog-bestemmingen — live", {}, api=1, bron="syslog")
def t_syslog(_ctx=None):
    return _adapter("syslog")


# ---------------------------------------------------------------- verrijking
@tool("rdns", "reverse DNS (PTR) van een IP", {"ip": A["ip"]}, bron="rdns")
def t_rdns(ip, _ctx=None):
    from .verrijk import rdns
    n = rdns.ptr(ip)
    t = f"PTR van {ip}: {n}" if n else f"{ip} heeft geen PTR-record"
    return {"samenvatting": t, "feiten": [{"tekst": t}], "data": {"ptr": n}}


@tool("doh", "DNS-omzeiling door een eigen toestel (DoH, DoT, rechtstreekse DNS)", {"ip": A["ip_priv"], "uren": ("int", False, 1, 168, 24)}, bron="doh")
def t_doh(ip, uren=24, _ctx=None):
    from .verrijk import doh
    d = doh.detecteer(ip, uren)
    feiten = [{"tekst": f"{ip} → DoH {s} ({n}×)"} for s, n in d["doh"].items()] + [{"tekst": f"{ip} → DoT {s} ({n}×)"} for s, n in d["dot"].items()] + \
             [{"tekst": f"{ip} → rechtstreekse DNS {s} ({n}×)"} for s, n in d["extern_dns"].items()]
    return {"samenvatting": f"{ip}: {len(d['doh'])} DoH-, {len(d['dot'])} DoT-, {len(d['extern_dns'])} externe DNS-bestemming(en) in {uren} u",
            "feiten": feiten or [{"tekst": f"{ip}: geen DNS-omzeiling gezien in {uren} u"}], "data": d}


@tool("tls", "TLS-vingerafdrukken (JA3/SNI) van een adres uit de packet captures", {"ip": A["ip"]}, bron="tls")
def t_tls(ip, _ctx=None):
    from . import werkdb
    from .verrijk import tls as vtls
    c = _ro(werkdb.pad())
    try:
        rows = c.execute("SELECT id, analyse FROM pcap WHERE status='analysed' ORDER BY ts DESC LIMIT 30").fetchall()
    finally:
        c.close()
    feiten, gezien = [], set()
    for r in rows:
        a = werkdb.uit_js(r["analyse"], {}) or {}
        for t in a.get("tls") or []:
            if ip not in (t.get("src"), t.get("dst")) or (t.get("ja3_md5"), t.get("sni")) in gezien:
                continue
            gezien.add((t.get("ja3_md5"), t.get("sni")))
            b = vtls.beoordeel(t)
            feiten.append({"tekst": f"TLS {t['src']} → {t['dst']}:{t.get('dport')} SNI {t.get('sni') or '(geen)'} {t.get('versie') or ''} JA3 {t.get('ja3_md5')}"
                                    + (" — KWAADAARDIGE JA3" if b.get("bekend_slecht") else "") + (" — oude TLS" if b.get("oude_tls") else ""), "ts": t.get("ts")})
    return {"samenvatting": f"{len(feiten)} TLS-vingerafdruk(ken) voor {ip} in de opnames" if feiten else f"geen opnames met TLS voor {ip} (vraag een capture aan)",
            "feiten": feiten}


@tool("risico", "risicoscore 0–100 van een publiek IP (lijsten, CTI-cache, CrowdSec, Maltrail, optioneel AbuseIPDB/GreyNoise)", {"ip": A["ip"]}, bron="risico")
def t_risico(ip, _ctx=None):
    from .verrijk import risico
    r = risico.score(ip)
    return {"samenvatting": f"risico {ip}: {r['score']}/100 ({r['niveau']})",
            "feiten": [{"tekst": f"risico {ip}: {x['bron']} {x['punten']:+d} — {x['reden']}"} for x in r["onderdelen"]] or [{"tekst": f"risico {ip}: 0/100"}], "data": r}


@tool("banner", "servicebanner van een dienst op het eigen netwerk/eigen WAN (actief contact)", {"ip": A["ip"], "poort": ("int", True, 1, 65535)}, actief=True, bron="banner")
def t_banner(ip, poort, _ctx=None):
    from .verrijk import banner
    r = banner.grijp(ip, poort)
    if not r.get("ok"):
        return {"ok": False, "fout": r.get("fout"), "samenvatting": f"banner {ip}:{poort}: {r.get('fout')}", "feiten": []}
    t = f"dienst {ip}:{poort}: {r.get('banner') or '(geen banner)'}" + (f" — {r['product']} {r.get('versie') or ''}" if r.get("product") else "")
    return {"samenvatting": t, "feiten": [{"tekst": t}], "data": r}


@tool("pcap", "packet capture AANVRAGEN (≤ 30 s, ≤ 2 MB; volgt PCAP_APPROVAL_MODE: auto, confirm of disabled)",
      {"host": A["ip"], "poort": ("int", False, 1, 65535), "proto": ("keuze", False, ("any", "tcp", "udp", "icmp")), "reden": ("tekst", True, 300, 8)},
      api=6, bron="pcap")
def t_pcap(host, poort=None, proto=None, reden="", _ctx=None):
    from . import pcap
    ctx = _ctx or {}
    r = pcap.aanvragen(host, poort, proto, reden=reden, aanvrager="analist", run=ctx.get("run"), incident=ctx.get("incident"), dev=ctx.get("dev"),
                       plannen=False)
    if r["status"] == "approved" and r.get("nieuw") and ctx.get("pcap_nu", True):
        u = pcap.uitvoeren(r["id"], ctx.get("werkctx"), nazorg=False)
        r = pcap.rij(r["id"]) or r
        a = r.get("analyse") or {}
        feiten = [{"tekst": f["tekst"], "ts": f.get("ts")} for f in (a.get("feiten") or [])[:12]]
        return {"ok": r.get("status") == "analysed", "samenvatting": f"capture {r['id']}: {r['status']} — {a.get('samenvatting') or u.get('fout') or ''}",
                "feiten": feiten, "data": {"id": r["id"], "status": r["status"], "bewijs": a.get("bewijs"), "pcap_feiten": a.get("feiten")}}
    if r["status"] == "approved":
        pcap.plan_uitvoering(r["id"])
    return {"samenvatting": f"capture {r['id']}: {r['status']}" + (" (wacht op jouw goedkeuring)" if r["status"] == "queued" else "")
            + (f" — {r.get('fout')}" if r.get("fout") else ""), "feiten": [{"tekst": f"capture-aanvraag {r['id']} voor {host}: {r['status']}"}],
            "data": {"id": r["id"], "status": r["status"]}}


@tool("netwerk", "fysieke laag (fase 5): waar zit een toestel (AP, SSID, signaal of switchpoort uit de poortkaart) — of 'status': "
      "switches, AP's en de laatste gebeurtenissen (link weg, PoE, rogue AP)", {"waarde": ("tekst", True, 40, 2)}, bron="netwerk")
def t_netwerk(waarde, _ctx=None):
    try:
        from . import netwerk
    except ImportError:
        raise ToolFout("de netwerkmodule (ext45) is niet geïnstalleerd")
    w = str(waarde).strip().lower()
    if w != "status":
        try:
            w = ip_strikt(w)
        except ValueError:
            if not re.fullmatch(r"([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", w):
                raise ToolFout("waarde: een eigen IP-adres, een MAC-adres of 'status'")
        else:
            if ipaddress.ip_address(w).is_global:
                raise ToolFout("waarde: alleen eigen (privé) adressen")
    if not netwerk.actief():
        return {"samenvatting": "geen switch of Omada-controller ingesteld", "feiten": []}
    return netwerk.voor_analist(w)


@tool("bewaking", "bewaking (ext53): staat, antwoordtijd en beschikbaarheid (24 u, 7 d) van de monitors van een eigen toestel (IP of naam) "
      "— of 'status': alles wat neer, onbereikbaar of traag is en de laatste overgangen", {"waarde": ("bewaakt", True)}, bron="bewaking")
def t_bewaking(waarde, _ctx=None):
    try:
        from . import bewaking
    except ImportError:
        raise ToolFout("de bewaking (ext53) is niet geïnstalleerd")
    if not bewaking.actief():
        return {"samenvatting": "de bewaking staat uit (V5_BEWAKING=0)", "feiten": []}
    return bewaking.voor_analist(waarde)


@tool("prestaties", "prestaties (ext54): staat, cpu, geheugen, schijf, drukste poorten en actieve drempels van één toestel (naam of id, "
      "bv. nas-noord of auto:pve) — of 'alles': elk toestel, de drukste poorten, poorten met fouten en de laatste gebeurtenissen",
      {"waarde": ("toestel", False)}, bron="prestaties")
def t_prestaties(waarde=None, _ctx=None):
    try:
        from . import prestaties
    except ImportError:
        raise ToolFout("de prestaties (ext54) zijn niet geïnstalleerd")
    if not prestaties.actief():
        return {"samenvatting": "de prestaties staan uit (V5_PRESTATIES=0)", "feiten": []}
    return prestaties.voor_analist(waarde or "alles")


@tool("inventaris", "inventaris (ext55): de toestellen op je netwerk met hun rol (en zekerheid), IP, VLAN, fabrikant, model, open "
      "diensten en de staat van hun monitors — één naam, IP of rol (bv. camera), of 'alles': de actieve toestellen (hoogstens 25)",
      {"waarde": ("inventaris", False)}, bron="ontdekking")
def t_inventaris(waarde=None, _ctx=None):
    try:
        from . import ontdekking
    except ImportError:
        raise ToolFout("de ontdekking (ext55) is niet geïnstalleerd")
    if not ontdekking.actief():
        return {"samenvatting": "de ontdekking staat uit (V5_ONTDEK=0)", "feiten": []}
    return ontdekking.voor_analist(waarde or "alles")


@tool("configuratie", "configuratiebeheer (ext56): hoeveel versies van de firewall, de switches en Omada, wanneer en door wie de laatste "
      "wijziging (alleen sectienamen) en welke regels geschonden zijn — nooit waarden of verschilregels",
      {"soort": ("keuze", False, ("alle", "opnsense", "switch", "omada"))}, bron="configuratie")
def t_configuratie(soort=None, _ctx=None):
    try:
        from . import configuratie
    except ImportError:
        raise ToolFout("het configuratiebeheer (ext56) is niet geïnstalleerd")
    try:
        return configuratie.voor_analist(soort or "alle")
    except ValueError as ex:
        raise ToolFout(str(ex))


@tool("inspecteer", "hostinspectie (fase 4): vaste, gevalideerde commando's op een geregistreerde host via SSH; baselineverschillen",
      {"host": ("tekst", True, 60, 1)}, bron="inspecteur")
def t_inspecteer(host, _ctx=None):
    try:
        from . import inspecteur
    except ImportError:
        raise ToolFout("de inspecteur (ext44) is niet geïnstalleerd")
    ctx = _ctx or {}
    return inspecteur.voor_analist(host, run=ctx.get("run"), incident=ctx.get("incident"), werkctx=ctx.get("werkctx"))
