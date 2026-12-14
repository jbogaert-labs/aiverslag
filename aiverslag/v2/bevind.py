# v2/bevind.py — geheugen van v1-bevindingen: per item per dag (180 dagen) + meetwaarden uit de itemtitels.
#  v1 vergeet items na 24 u (STALE_H) of bij 'Clear all'; hier blijven ze bewaard voor risico, trends en het incidentgeheugen.
#  Elke v1-run telt één keer (herkend aan last_seen), ook al kijken we elke 10 minuten.
import re, time

from . import kern

SKIP_RISICO = ("risico:",)
_RE = {
    "schijf": re.compile(r"schijf (\S+) (\d+(?:[.,]\d+)?)%"),
    "geheugen": re.compile(r"geheugen (\d+(?:[.,]\d+)?)%"),
    "temp": re.compile(r"temperatuur (\d+(?:[.,]\d+)?) ?°?C"),
    "uptime": re.compile(r"^Uptime (?:(\d+)d)?\s*(?:(\d+)u)?.*?CPU idle (\d+(?:[.,]\d+)?)%"),
    "load": re.compile(r"Load (\d+(?:[.,]\d+)?), (\d+(?:[.,]\d+)?), (\d+(?:[.,]\d+)?)"),
    "pf": re.compile(r"^pf-tabellen: (\d+) van (\d+)"),
    "cs": re.compile(r"^CrowdSec-blocklist: (\d+) actieve beslissingen"),
    "csalerts": re.compile(r"^CrowdSec: (\d+) lokale alerts"),
    "dreiging": re.compile(r"^Dreigingslijsten: (\d+) indicatoren"),
    "dns": re.compile(r"^DNS: (\d+) queries, (\d+(?:[.,]\d+)?)% geblokkeerd"),
    "unbound": re.compile(r"^Unbound: (\d+) queries sinds vorige run, (\d+)% uit cache"),
    "servfail": re.compile(r"SERVFAIL (\d+(?:[.,]\d+)?)%"),
    "recursie": re.compile(r"recursietijd (\d+(?:[.,]\d+)?) ms"),
    "zen": re.compile(r"^Zenarmor-events \(\d+u\): (\d+) verbindingen, (\d+) geblokkeerd"),
    "syslog": re.compile(r"^Syslog: (\d+) nieuwe regels"),
    "apparaten": re.compile(r"^Apparaten: (\d+) gekend"),
    "pve": re.compile(r"^Proxmox: (\d+) node\(s\), (\d+)/(\d+)"),
    "pvenode": re.compile(r"([\w.-]+): CPU (\d+(?:[.,]\d+)?)%, mem (\d+(?:[.,]\d+)?)%"),
    "ntp": re.compile(r"^NTP: (\d+) van (\d+) peers"),
    "offset": re.compile(r"Offset ([+-]?\d+(?:[.,]\d+)?) ms"),
    "zfs": re.compile(r"^ZFS-snapshots: (\d+)"),
    "zfsnieuw": re.compile(r"Nieuwste: (\d\d)/(\d\d)(?: (\d\d):(\d\d))?"),
    "scans": re.compile(r"^Externe scans: (\d+) IP's / (\d+) netwerken \((\d+) pakketten\)"),
    "ruis": re.compile(r"^Achtergrondruis op (\S+): (\d+) bronnen"),
    "gast": re.compile(r"^Gastportaal: (\d+) sessie"),
    "diensten": re.compile(r"^Services: (\d+) van (\d+) actief"),
    "wijz": re.compile(r"^Firewall-wijzigingen: (\d+) de voorbije"),
    "ifverkeer": re.compile(r"(\w[\w.]*): in (\d+(?:[.,]\d+)?) / uit (\d+(?:[.,]\d+)?) Mbit/s"),
}


def _f(x):
    try:
        return float(str(x).replace(",", "."))
    except (TypeError, ValueError):
        return None


def metingen_uit(titel, uitleg, ts):
    """Meetwaarden die in de tekst van een v1-item staan -> [(metriek, waarde)]."""
    t, u, out = titel or "", uitleg or "", []
    R = _RE
    if t.startswith("Systeemoverzicht"):
        for mnt, pct in R["schijf"].findall(u):
            out.append((f"fw.schijf:{mnt}", _f(pct)))
        m = R["geheugen"].search(u)
        if m:
            out.append(("fw.geheugen", _f(m.group(1))))
        m = R["temp"].search(u)
        if m:
            out.append(("fw.temp", _f(m.group(1))))
    m = R["uptime"].search(t)
    if m:
        out.append(("fw.uptime_u", (int(m.group(1) or 0) * 24) + int(m.group(2) or 0)))
        out.append(("fw.cpu_idle", _f(m.group(3))))
        m2 = R["load"].search(u)
        if m2:
            out.append(("fw.load1", _f(m2.group(1))))
            out.append(("fw.load15", _f(m2.group(3))))
    m = R["pf"].search(t)
    if m and int(m.group(2)) > 0:
        out.append(("fw.pf_pct", round(100.0 * int(m.group(1)) / int(m.group(2)), 3)))
        out.append(("fw.pf_entries", int(m.group(1))))
    for k, met in (("cs", "cs.beslissingen"), ("csalerts", "cs.alerts24"), ("dreiging", "dreiging.indicatoren"),
                   ("syslog", "syslog.regels"), ("apparaten", "apparaten.gekend"), ("gast", "gast.sessies"),
                   ("zfs", "fw.zfs_snaps"), ("wijz", "fw.wijzigingen7d")):
        m = R[k].search(t)
        if m:
            out.append((met, int(m.group(1))))
    m = R["dns"].search(t)
    if m:
        out.append(("dns.geblokkeerd_pct", _f(m.group(2))))
    m = R["unbound"].search(t)
    if m:
        out.append(("unbound.queries", int(m.group(1))))
        out.append(("unbound.cache_pct", int(m.group(2))))
        m2 = R["servfail"].search(u)
        if m2:
            out.append(("unbound.servfail_pct", _f(m2.group(1))))
        m2 = R["recursie"].search(u)
        if m2:
            out.append(("unbound.recursie_ms", _f(m2.group(1))))
    m = R["zen"].search(t)
    if m:
        out.append(("zen.verbindingen", int(m.group(1))))
        out.append(("zen.geblokkeerd", int(m.group(2))))
    m = R["pve"].search(t)
    if m:
        out.append(("pve.gasten_actief", int(m.group(2))))
        for node, cpu, mem in R["pvenode"].findall(u):
            if _f(mem):
                out.append((f"pve.mem:{node}", _f(mem)))
                out.append((f"pve.cpu:{node}", _f(cpu)))
    m = R["ntp"].search(t)
    if m:
        out.append(("ntp.peers", int(m.group(1))))
        m2 = R["offset"].search(u)
        if m2 and _f(m2.group(1)) is not None:
            out.append(("ntp.offset_ms", abs(_f(m2.group(1)))))
    if t.startswith("ZFS-snapshots"):
        m2 = R["zfsnieuw"].search(u)
        if m2:
            lt = time.localtime(ts)
            try:
                jaar = lt.tm_year
                dt = time.mktime((jaar, int(m2.group(2)), int(m2.group(1)), int(m2.group(3) or 0), int(m2.group(4) or 0), 0, 0, 0, -1))
                if dt > ts + 86400:
                    dt = time.mktime((jaar - 1, int(m2.group(2)), int(m2.group(1)), int(m2.group(3) or 0), int(m2.group(4) or 0), 0, 0, 0, -1))
                out.append(("fw.zfs_leeftijd_d", round(max(0.0, (ts - dt) / 86400.0), 2)))
            except (ValueError, OverflowError):
                pass
    m = R["scans"].search(t)
    if m:
        out.append(("wan.scan_ips", int(m.group(1))))
        out.append(("wan.scan_pakketten", int(m.group(3))))
    m = R["ruis"].search(t)
    if m:
        out.append(("wan.ruis_bronnen", int(m.group(2))))
    m = R["diensten"].search(t)
    if m:
        out.append(("fw.diensten_uit", int(m.group(2)) - int(m.group(1))))
    if t.startswith("Verkeer per interface"):
        for iface, i, o in R["ifverkeer"].findall(u):
            out.append((f"net.in:{iface}", _f(i)))
            out.append((f"net.uit:{iface}", _f(o)))
    return [(k, v) for k, v in out if v is not None]


def snapshot(c, c1):
    """Neemt de huidige v1-items over in bev/bev_item en haalt meetwaarden uit hun tekst."""
    if c1 is None:
        return {"items": 0}
    items = kern.v1_items(c1, alleen_open=True)
    nieuw_runs, metingen = 0, 0
    runs = {}
    eerste_keer = not kern.mget(c, "bev_seed")
    for it in items:
        key, cat = str(it.get("key") or ""), it["cat"]
        ls = int(it.get("last_seen") or 0)
        if not key or not ls:
            continue
        d = kern.dag(ls)
        titel = kern.clip(it.get("titel"), 200)
        sev = kern.sev_num(it.get("severity"))
        ev = int(it.get("events") or 0)
        actie = int(it.get("actie_nodig") or 0)
        r = c.execute("SELECT ls FROM bev WHERE dag=? AND cat=? AND key=?", (d, cat, key)).fetchone()
        if r is None:
            c.execute("INSERT INTO bev(dag, cat, key, sev, ev, runs, titel, actie, ls) VALUES(?,?,?,?,?,1,?,?,?)",
                      (d, cat, key, sev, ev, titel, actie, ls))
            nieuw_runs += 1
        elif r[0] != ls:
            c.execute("UPDATE bev SET sev=MAX(sev, ?), ev=ev+?, runs=runs+1, titel=?, actie=MAX(actie, ?), ls=? WHERE dag=? AND cat=? AND key=?",
                      (sev, ev, titel, actie, ls, d, cat, key))
            nieuw_runs += 1
        else:
            continue
        runs.setdefault(ls, []).append(key)
        fs = int(it.get("first_seen") or ls)
        if eerste_keer and kern.dag(fs) != d:
            # opstart: één ruwe historische rij op de dag van 'first_seen' (rest van total_events)
            rest = max(0, int(it.get("total_events") or 0) - ev)
            c.execute("INSERT OR IGNORE INTO bev(dag, cat, key, sev, ev, runs, titel, actie, ls) VALUES(?,?,?,?,?,0,?,?,?)",
                      (kern.dag(fs), cat, key, sev, rest, titel, actie, fs))
        devs = kern.interne_ips(key) or kern.interne_ips(titel)
        c.execute("""INSERT INTO bev_item(cat, key, eerst, laatst, dagen, max_sev, titel, devs, laatste_dag) VALUES(?,?,?,?,1,?,?,?,?)
                     ON CONFLICT(cat, key) DO UPDATE SET eerst=MIN(eerst, excluded.eerst), laatst=MAX(laatst, excluded.laatst),
                       dagen=dagen+(CASE WHEN laatste_dag=excluded.laatste_dag THEN 0 ELSE 1 END), max_sev=MAX(max_sev, excluded.max_sev),
                       titel=excluded.titel, devs=excluded.devs, laatste_dag=excluded.laatste_dag""",
                  (cat, key, min(fs, ls), ls, sev, titel, kern.jd(devs[:6]), d))
        for m, v in metingen_uit(it.get("titel"), it.get("uitleg"), ls):
            kern.meting(c, m, v, ls)
            metingen += 1
    if eerste_keer:
        kern.mset(c, "bev_seed", kern.nu())
    try:                                   # v3: welke items samen in een run zaten (voor de geleerde verbanden)
        from v3 import verbanden
        verbanden.noteer(c, runs)
    except ImportError:
        pass
    except Exception as ex:
        kern.log("v3 verbanden:", repr(ex))
    c.commit()
    return {"items": len(items), "nieuw": nieuw_runs, "metingen": metingen}


def geschiedenis(c, key, dagen=180):
    """Dagen waarop een item gezien werd (voor 'dit patroon keert terug')."""
    d0 = kern.dag_plus(kern.dag(), -dagen)
    return [dict(r) for r in c.execute("SELECT dag, sev, ev, runs, titel FROM bev WHERE key=? AND dag>=? ORDER BY dag", (key, d0))]


def terugkerend(c, dagen=90, min_dagen=3):
    """Items die op meerdere, niet-aaneengesloten dagen terugkwamen (patroon keert periodiek terug)."""
    d0 = kern.dag_plus(kern.dag(), -dagen)
    rows = c.execute("SELECT cat, key, GROUP_CONCAT(dag) AS dagen, MAX(sev) AS sev, MAX(titel) AS titel FROM bev WHERE dag>=? "
                     "GROUP BY cat, key HAVING COUNT(*)>=?", (d0, min_dagen)).fetchall()
    out = []
    for r in rows:
        ds = sorted((r["dagen"] or "").split(","))
        reeksen, vorige = 0, None
        for x in ds:
            if vorige is None or kern.dag_plus(vorige, 1) != x:
                reeksen += 1
            vorige = x
        if reeksen >= 2:
            out.append({"cat": r["cat"], "key": r["key"], "titel": r["titel"], "sev": r["sev"], "dagen": ds[-8:], "keren": reeksen})
    out.sort(key=lambda x: (-x["sev"], -x["keren"]))
    return out
