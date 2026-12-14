# v2/trend.py — 🔮 vooruitblik: "wat gaat binnenkort mis?"
#  Per metriek de dagmediaan van de laatste 21 dagen, robuuste helling (Theil–Sen) en een trendtoets (Mann–Kendall).
#  Alleen bij een statistisch duidelijke trend (p < 0,05, ≥ 5 dagen) wordt een datum voorspeld. Ook herstarts van de firewall.
import os, time, shutil
from collections import defaultdict

from . import kern

# prefix: (label, eenheid, grens, richting 'op'/'neer', soort 'grens'/'groei'/'info')
CATALOGUS = [
    ("fw.schijf:", "Firewall-schijf {x}", "%", 90, "op", "grens"),
    ("fw.geheugen", "Firewall-geheugen", "%", 95, "op", "grens"),
    ("fw.pf_pct", "pf-tabellen (gebruik)", "%", 80, "op", "grens"),
    ("fw.temp", "Firewall-temperatuur", "°C", 85, "op", "grens"),
    ("fw.cpu_idle", "Firewall CPU vrij", "%", 5, "neer", "grens"),
    ("fw.load15", "Firewall-belasting (15 min)", "", None, "op", "groei"),
    ("fw.zfs_leeftijd_d", "Leeftijd nieuwste ZFS-snapshot", "dagen", 7, "op", "nu"),
    ("pve.mem:", "Proxmox {x}: geheugen", "%", 95, "op", "grens"),
    ("lokaal.schijf_pct", "Schijf AI-server", "%", 90, "op", "grens"),
    ("lokaal.db_mb", "Databanken AI-verslag", "MB", None, "op", "groei"),
    ("v1.run_s", "Duur van een AI-run", "s", 900, "op", "grens"),
    ("v1.ai_s", "AI-tijd per run", "s", None, "op", "groei"),
    ("cs.beslissingen", "CrowdSec-beslissingen", "", None, "op", "groei"),
    ("fw.pf_entries", "pf-tabellen (items)", "", None, "op", "groei"),
    ("dreiging.indicatoren", "Dreigingslijst-indicatoren", "", None, "op", "info"),
    ("stroom.states", "Actieve verbindingen (states)", "", None, "op", "groei"),
    ("syslog.regels", "Syslogregels per run", "", None, "op", "groei"),
    ("wan.scan_pakketten", "Scans van buitenaf (pakketten/run)", "", None, "op", "groei"),
    ("unbound.servfail_pct", "DNS-fouten (SERVFAIL)", "%", 5, "op", "grens"),
    ("unbound.recursie_ms", "DNS-recursietijd", "ms", 400, "op", "grens"),
    ("ntp.offset_ms", "NTP-afwijking", "ms", 100, "op", "grens"),
    ("dns.geblokkeerd_pct", "DNS geblokkeerd", "%", None, "op", "info"),
    ("zen.geblokkeerd", "Zenarmor geblokkeerd (6 u)", "", None, "op", "info"),
    ("apparaten.gekend", "Gekende apparaten", "", None, "op", "info"),
    ("fw.uptime_u", "Uptime firewall", "u", None, "op", "info"),
]


def _cat(m):
    for pre, label, eenheid, grens, richting, soort in CATALOGUS:
        if m == pre or (pre.endswith(":") and m.startswith(pre)):
            x = m[len(pre):] if pre.endswith(":") else ""
            return {"label": label.format(x=x), "eenheid": eenheid, "grens": grens, "richting": richting, "soort": soort}
    return None


def lokaal_meten(c):
    """Eigen metingen op de AI-server: schijf en grootte van de databanken."""
    try:
        du = shutil.disk_usage(kern.BASE)
        kern.meting(c, "lokaal.schijf_pct", round(100.0 * du.used / du.total, 2))
    except OSError:
        pass
    mb = 0.0
    for p in (kern.DB, kern.DB + "-wal", kern.DB1, kern.DB1 + "-wal"):
        try:
            mb += os.path.getsize(p) / 1e6
        except OSError:
            pass
    kern.meting(c, "lokaal.db_mb", round(mb, 2))


def herstarts(c):
    """Herstart van de firewall = uptime die daalt. Legt een gebeurtenis vast."""
    rows = c.execute("SELECT ts, v FROM meting WHERE m='fw.uptime_u' AND ts>=? ORDER BY ts", (kern.nu() - 35 * 86400,)).fetchall()
    out = []
    for a, b in zip(rows, rows[1:]):
        if b["v"] + 1 < a["v"]:
            t = int(b["ts"] - b["v"] * 3600)
            kern.gebeurtenis(c, "herstart", f"fw|{kern.dag(t)}|{kern.uur(t)}", f"Firewall herstart rond {kern.tijdstip(t)}", {"ts": t}, t)
            out.append(t)
    try:
        with open("/proc/uptime") as f:
            boot = int(time.time() - float(f.read().split()[0]))
        oud = kern.mget(c, "lokaal_boot")
        if oud and abs(oud - boot) > 300 and boot > oud:
            kern.gebeurtenis(c, "herstart", f"lokaal|{kern.dag(boot)}|{kern.uur(boot)}", f"AI-server herstart rond {kern.tijdstip(boot)}",
                             {"ts": boot}, boot)
        kern.mset(c, "lokaal_boot", boot)
    except (OSError, ValueError):
        pass
    return out


def _dagreeks(c, m, dagen):
    t0 = kern.nu() - dagen * 86400
    per = defaultdict(list)
    laatste = None
    for r in c.execute("SELECT ts, v FROM meting WHERE m=? AND ts>=? ORDER BY ts", (m, t0)):
        per[kern.dag(r["ts"])].append(r["v"])
        laatste = (r["ts"], r["v"])
    return sorted((d, kern.mediaan(v)) for d, v in per.items()), laatste


def analyse(c, m, dagen=21):
    """Analyse van één metriek. 'tekst' = kort (naast het label), 'zin' = volledige zin (voor lijsten en het dagoverzicht)."""
    cat = _cat(m)
    if not cat:
        return None
    reeks, laatste = _dagreeks(c, m, max(dagen, 30))
    if not laatste:
        return None
    ts = kern.nu()
    vandaag_start = kern.dagstart(kern.dag(ts))
    out = {"m": m, **cat, "laatste": laatste[1], "laatste_ts": laatste[0], "reeks": [[d, round(v, 3)] for d, v in reeks],
           "helling": None, "p": None, "eta_dagen": None, "eta_datum": None, "waarschuwing": False, "tekst": "", "zin": "", "groei_pct": None}
    recent = [(d, v) for d, v in reeks if d >= kern.dag_plus(kern.dag(ts), -dagen)]
    g, v, e = cat["grens"], laatste[1], cat["eenheid"]
    vt = f"{kern.getal(round(v, 1))} {e}".strip()

    def zet(tekst, waarschuwing=None):
        out["tekst"] = tekst
        out["zin"] = f"{cat['label']}: {tekst}"
        if waarschuwing is not None:
            out["waarschuwing"] = waarschuwing

    if cat["soort"] == "nu":
        if g is not None and v >= g:
            zet(f"{vt} (grens {g} {e})".strip(), True)
        else:
            zet(vt)
        return out
    if g is not None and ((cat["richting"] == "op" and v >= g) or (cat["richting"] == "neer" and v <= g)):
        zet(f"staat nu al op {vt} (grens {g} {e})", True)
    if len(recent) < 5:
        if not out["tekst"]:
            zet(f"nog te weinig dagen ({len(recent)}/5) voor een voorspelling")
        return out
    xs = [(kern.dagstart(d) - vandaag_start) / 86400.0 for d, _ in recent]
    ys = [y for _, y in recent]
    b, a = kern.theil_sen(xs, ys)
    s, z, p = kern.mann_kendall(ys)
    out.update(helling=b, p=round(p, 4))
    med = kern.mediaan(ys) or 0
    if b is not None and med:
        out["groei_pct"] = round(100.0 * b / abs(med), 2)
    duidelijk = b is not None and p < 0.05 and b != 0
    if g is not None and duidelijk and not out["waarschuwing"]:
        if cat["richting"] == "op" and b > 0:
            eta = (g - v) / b
        elif cat["richting"] == "neer" and b < 0:
            eta = (v - g) / -b
        else:
            eta = None
        if eta is not None and eta >= 0:
            out["eta_dagen"] = round(eta, 1)
            out["eta_datum"] = kern.dag(ts + int(eta * 86400))
            if eta <= kern.EI("INZ_VOORSPEL_DAGEN", 60):
                zet(f"{vt} → {g} {e} rond {kern.tijdstip(ts + int(eta * 86400)).split(' ')[0]} (binnen ~{max(1, round(eta))} dagen, "
                    f"{'+' if b > 0 else ''}{kern.getal(round(b, 2), 2)} {e}/dag)", eta <= 30)
    if not out["tekst"] and duidelijk and out["groei_pct"] is not None and abs(out["groei_pct"]) >= 1:
        weken = _weken_stijgend(c, m) if b > 0 else 0
        zet(f"{'stijgt' if b > 0 else 'daalt'} gemiddeld {kern.getal(abs(out['groei_pct']), 1)} % per dag" + (f", al {weken} weken op rij" if weken >= 2 else ""))
    if not out["tekst"]:
        zet("stabiel" if not duidelijk else f"lichte trend ({kern.getal(round(b, 3), 3)} {e}/dag)")
    return out


def _weken_stijgend(c, m):
    ts = kern.nu()
    weken = []
    for w in range(6):
        t1 = ts - w * 7 * 86400
        r = [x["v"] for x in c.execute("SELECT v FROM meting WHERE m=? AND ts>? AND ts<=?", (m, t1 - 7 * 86400, t1))]
        weken.append(kern.mediaan(r) if r else None)
    n = 0
    for nieuw, oud in zip(weken, weken[1:]):
        if nieuw is None or oud is None or nieuw <= oud:
            break
        n += 1
    return n


def bereken(c):
    lokaal_meten(c)
    herstarts(c)
    ms = [r[0] for r in c.execute("SELECT DISTINCT m FROM meting WHERE ts>=?", (kern.nu() - 35 * 86400,))]
    res = [a for a in (analyse(c, m) for m in ms) if a]
    res.sort(key=lambda a: (not a["waarschuwing"], a["eta_dagen"] if a["eta_dagen"] is not None else 1e9, a["soort"] == "info", a["label"]))
    kern.mset(c, "trend_laatst", {"ts": kern.nu(), "items": res})
    c.commit()
    return res
