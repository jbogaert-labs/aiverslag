# v2/gedrag.py — gedragsverandering per toestel: "dit apparaat gedraagt zich 400 % anders dan normaal".
#  Robuust: mediaan + MAD per uur van de dag (±1 uur) over 14 dagen; leerperiode 4 dagen. Alleen stijgingen tellen
#  (een toestel dat uit staat is geen veiligheidsprobleem). Download telt niet mee in de score (streaming/updates).
import json, math
from collections import defaultdict

from . import kern

# naam: (kolom, soort, label, eenheid, minimale spreiding, minimale waarde om mee te tellen, telt mee in score)
M = {
    "flows": ("flows", "gem", "verbindingen", "per meting", 10, 25, True),
    "ext": ("ext", "gem", "externe adressen", "per meting", 5, 15, True),
    "dns": ("dns", "gem", "DNS-opvragingen", "per meting", 5, 15, True),
    "dns_ext": ("dns_ext", "gem", "DNS buiten je firewall om", "per meting", 2, 4, True),
    "lan": ("lan", "gem", "interne doelen in andere VLAN's", "per meting", 1.5, 3, True),
    "landen": ("landen", "gem", "landen", "per meting", 1.5, 4, True),
    "inkomend": ("inkomend", "gem", "inkomende verbindingen", "per meting", 3, 10, True),
    "up": ("up", "som", "upload", "per uur", 20e6, 80e6, True),
    "down": ("down", "som", "download", "per uur", 300e6, 2e9, False),
}
KOLOMMEN = "dag, uur, n, flows, ext, dns, dns_ext, lan, landen, p2p, inkomend, up, down"


def _waarde(r, m):
    kol, soort = M[m][0], M[m][1]
    n = max(1, r["n"] or 1)
    if soort == "som":
        return (r[kol] or 0) * (60.0 / max(1, kern.EI("INZ_INTERVAL", 10))) / n
    return (r[kol] or 0) / n


def _fmt(m, v):
    if M[m][1] == "som":
        return kern.fmt_bytes(v)
    return kern.getal(round(v, 1))


def _score(z):
    return round(10.0 * (1.0 - math.exp(-max(0.0, z - 2.0) / 5.0)), 1)


def beoordeel(rijen, nu_dag, nu_uur, leer_dagen=4):
    """rijen = dev_uur-rijen van één toestel (nieuwste laatst). Geeft het oordeel voor de laatste 2 uur."""
    if not rijen:
        return {"score": 0.0, "status": "geen data", "dagen": 0, "afwijkingen": []}
    dagen = sorted({r["dag"] for r in rijen})
    hist_dagen = [d for d in dagen if d < nu_dag]
    recent = [r for r in rijen if (r["dag"] == nu_dag and r["uur"] >= nu_uur - 1) or
              (nu_uur == 0 and r["dag"] == kern.dag_plus(nu_dag, -1) and r["uur"] == 23)]
    if len(hist_dagen) < leer_dagen:
        return {"score": 0.0, "status": "leert", "dagen": len(hist_dagen), "nodig": leer_dagen, "afwijkingen": []}
    if not recent:
        return {"score": 0.0, "status": "stil", "dagen": len(hist_dagen), "afwijkingen": []}
    recent_keys = {(r["dag"], r["uur"]) for r in recent}
    basis = [r for r in rijen if (r["dag"], r["uur"]) not in recent_keys and r["dag"] >= kern.dag_plus(nu_dag, -14)]
    afw = []
    for m, (kol, soort, label, eenheid, vloer, minimum, telt) in M.items():
        best = None
        for r in recent:
            h = r["uur"]
            buren = {(h - 1) % 24, h, (h + 1) % 24}
            xs = [_waarde(b, m) for b in basis if b["uur"] in buren]
            if len(xs) < 6:
                xs = [_waarde(b, m) for b in basis if b["dag"] >= kern.dag_plus(nu_dag, -7)]
            if len(xs) < 6:
                continue
            med = kern.mediaan(xs)
            spreiding = max(1.4826 * (kern.mad(xs, med) or 0.0), vloer, 0.25 * med)
            x = _waarde(r, m)
            z = (x - med) / spreiding
            if best is None or z > best[0]:
                best = (z, x, med, r["uur"])
        if best and best[0] >= 3.0 and best[1] >= minimum:
            z, x, med, h = best
            factor = x / med if med > 0 else None
            afw.append({"m": m, "label": label, "eenheid": eenheid, "nu": x, "normaal": med, "z": round(min(z, 99), 1),
                        "factor": round(factor, 1) if factor else None, "uur": h, "telt": telt,
                        "tekst": f"{label}: {_fmt(m, x)} {eenheid} (normaal {_fmt(m, med)}" +
                                 (f", ×{kern.getal(round(factor, 1))})" if factor and factor >= 1.5 else ")")})
    afw.sort(key=lambda a: -a["z"])
    zmax = max([a["z"] for a in afw if a["telt"]] or [0.0])
    return {"score": _score(zmax), "status": "ok", "dagen": len(hist_dagen), "afwijkingen": afw[:5]}


def _recent_nieuw(c, ts, dev=None):
    """Nieuwigheden van de laatste 3 uur per toestel (nieuw land, nieuw intern doel, interne scan)."""
    out = defaultdict(list)
    for r in c.execute("SELECT soort, tekst, data FROM gebeurtenis WHERE ts>=? AND soort IN ('dev_land_nieuw','paar_nieuw','scan_intern') "
                       "ORDER BY ts", (ts - 3 * 3600,)):
        try:
            dd = json.loads(r["data"] or "{}")
        except Exception:
            dd = {}
        d = dd.get("dev") or dd.get("src")
        if d and (dev is None or d == dev):
            out[d].append(r["tekst"])
    return out


def _afronden(o, nieuw):
    if nieuw:
        o["nieuw"] = nieuw[:3]
        if o["status"] == "ok":
            o["score"] = min(10.0, round(o["score"] + 1.5 * len(nieuw[:3]), 1))
    o["tekst"] = "; ".join(a["tekst"] for a in o["afwijkingen"][:3]) or \
        ("leert nog" if o["status"] == "leert" else "; ".join(o.get("nieuw", [])[:1]) or "normaal")
    return o


def bereken(c):
    """Oordeel voor alle toestellen met recente metingen. Geeft {dev: oordeel} terug."""
    ts = kern.nu()
    nu_dag, nu_uur = kern.dag(ts), kern.uur(ts)
    per = defaultdict(list)
    for r in c.execute(f"SELECT dev, {KOLOMMEN} FROM dev_uur WHERE dag>=? ORDER BY dev, dag, uur", (kern.dag_plus(nu_dag, -15),)):
        per[r["dev"]].append(r)
    leer = kern.EI("INZ_GEDRAG_LEER_DAGEN", 4)
    nieuw = _recent_nieuw(c, ts)
    return {dev: _afronden(beoordeel(rijen, nu_dag, nu_uur, leer), nieuw.get(dev, [])) for dev, rijen in per.items()}


def voor_toestel(c, dev):
    """Zelfde oordeel als bereken(), voor één toestel (detailweergave)."""
    ts = kern.nu()
    nu_dag, nu_uur = kern.dag(ts), kern.uur(ts)
    rijen = c.execute(f"SELECT {KOLOMMEN} FROM dev_uur WHERE dev=? AND dag>=? ORDER BY dag, uur", (dev, kern.dag_plus(nu_dag, -15))).fetchall()
    o = beoordeel(rijen, nu_dag, nu_uur, kern.EI("INZ_GEDRAG_LEER_DAGEN", 4))
    return _afronden(o, _recent_nieuw(c, ts, dev).get(dev, []))


def reeks(c, dev, uren=48):
    """Uurreeks voor de grafiek van één toestel: [{t, flows, dns, ext, up, down, ...}]."""
    ts = kern.nu()
    d0 = kern.dag(ts - uren * 3600)
    rows = c.execute(f"SELECT {KOLOMMEN} FROM dev_uur WHERE dev=? AND dag>=? ORDER BY dag, uur", (dev, d0)).fetchall()
    out = []
    for r in rows:
        t = kern.dagstart(r["dag"]) + r["uur"] * 3600
        if t < ts - uren * 3600:
            continue
        out.append({"t": t, **{m: round(_waarde(r, m), 1) for m in M}, "p2p": round((r["p2p"] or 0) / max(1, r["n"]), 1)})
    return out


def normaal_profiel(c, dev):
    """Mediaan per metriek over 14 dagen (voor de detailweergave)."""
    d0 = kern.dag_plus(kern.dag(), -14)
    rows = c.execute(f"SELECT {KOLOMMEN} FROM dev_uur WHERE dev=? AND dag>=? AND dag<?", (dev, d0, kern.dag())).fetchall()
    if not rows:
        return {}
    return {m: {"mediaan": kern.mediaan([_waarde(r, m) for r in rows]), "label": M[m][2], "eenheid": M[m][3],
                "tekst": _fmt(m, kern.mediaan([_waarde(r, m) for r in rows]) or 0)} for m in M}
