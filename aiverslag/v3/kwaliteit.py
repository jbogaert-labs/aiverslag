# v3/kwaliteit.py — ⚖️ AI-controle: hoe goed was het oordeel van de AI, gemeten aan het bewijs en aan jouw labels?
#  - per claimsoort: hoeveel items, gemiddeld vertrouwen, hoeveel keer de AI hoger zat dan het bewijs toeliet
#  - "hoog" van de AI zonder bewijs (vertrouwen ≤ 3) — precies de wilde conclusies die v3 tegenhoudt
#  - jouw labels (🧠 Normaal/✕ in het verslag, ✓ terecht / ✗ vals alarm in Inzicht) tegenover wat v3 besliste
#  - verloop per dag (verlaagd/verhoogd) uit oordeel_log
import json
from collections import defaultdict, Counter

from v2 import kern
from . import bewijs

SEV = ("laag", "midden", "hoog")


def _v1_labels(c1):
    """key -> 'normaal' (🧠), 'weg' (✕) of 'ok' (✓) uit verslag2.db."""
    out = {}
    if c1 is None:
        return out
    for tabel, lbl in (("deleted", "weg"), ("approved", "ok")):
        try:
            for r in c1.execute(f"SELECT key FROM {tabel}"):
                out[r[0]] = lbl
        except Exception:
            pass
    try:
        cols = [x[1] for x in c1.execute("PRAGMA table_info(normaal)")]
        for r in c1.execute("SELECT * FROM normaal"):
            d = dict(zip(cols, tuple(r)))
            if d.get("sleutel"):
                out[d["sleutel"]] = "normaal"
    except Exception:
        pass
    return out


def stats(c, c1=None, dagen=30):
    rows = [dict(r) for r in c.execute("SELECT * FROM oordeel")]
    for r in rows:
        r["bewijs"] = json.loads(r["bewijs"] or "[]")
    per_claim = defaultdict(lambda: {"n": 0, "v": 0.0, "verlaagd": 0, "verhoogd": 0, "hoog_ai": 0, "hoog_zonder_bewijs": 0})
    graad = Counter()
    for r in rows:
        if r["claim"] == "ruis":
            continue
        x = per_claim[r["claim"]]
        x["n"] += 1
        x["v"] += r["vertrouwen"] or 0
        a, b = SEV.index(r["sev_ai"] or "laag"), SEV.index(r["sev_nieuw"] or "laag")
        x["verlaagd"] += b < a
        x["verhoogd"] += b > a
        x["hoog_ai"] += r["sev_ai"] == "hoog"
        x["hoog_zonder_bewijs"] += r["sev_ai"] == "hoog" and (r["vertrouwen"] or 0) <= 3
        graad[r["graad"]] += 1
    claims = []
    for k, x in per_claim.items():
        claims.append({"claim": k, "label": bewijs.CLAIMS.get(k, (k,))[0], "n": x["n"], "gem_vertrouwen": round(x["v"] / max(1, x["n"]), 1),
                       "verlaagd": x["verlaagd"], "verhoogd": x["verhoogd"], "hoog_ai": x["hoog_ai"], "hoog_zonder_bewijs": x["hoog_zonder_bewijs"]})
    claims.sort(key=lambda x: (-x["hoog_zonder_bewijs"], -x["verlaagd"], -x["n"]))
    t0 = kern.nu() - dagen * 86400
    reeks = defaultdict(lambda: {"verlaagd": 0, "verhoogd": 0})
    for r in c.execute("SELECT ts, sev_ai, sev_nieuw FROM oordeel_log WHERE ts>=?", (t0,)):
        a, b = SEV.index(r["sev_ai"] or "laag"), SEV.index(r["sev_nieuw"] or "laag")
        if b != a:
            reeks[kern.dag(r["ts"])]["verlaagd" if b < a else "verhoogd"] += 1
    labels = _v1_labels(c1)
    v3lab = {r["sleutel"][5:]: r["label"] for r in c.execute("SELECT sleutel, label FROM label WHERE sleutel LIKE 'item:%'")}
    eens, oneens, voorbeelden = 0, 0, []
    for r in c.execute("SELECT key, sev_ai, sev_nieuw, vertrouwen FROM oordeel_log WHERE ts>=? GROUP BY key", (t0,)):
        lbl = v3lab.get(r["key"]) or labels.get(r["key"])
        if not lbl:
            continue
        onschuldig = lbl in ("normaal", "vals", "weg")
        v3_laag = SEV.index(r["sev_nieuw"] or "laag") < SEV.index(r["sev_ai"] or "laag") or (r["vertrouwen"] or 0) <= 3
        if onschuldig == v3_laag:
            eens += 1
        else:
            oneens += 1
            voorbeelden.append({"key": r["key"], "label": lbl, "sev_ai": r["sev_ai"], "sev_nieuw": r["sev_nieuw"]})
    hoog_ai = sum(x["hoog_ai"] for x in claims)
    zonder = sum(x["hoog_zonder_bewijs"] for x in claims)
    punten = [{"ernst": r["ernst"], "vertrouwen": r["vertrouwen"], "titel": r["titel"], "sev": r["sev_nieuw"], "sev_ai": r["sev_ai"], "key": r["key"],
               "claim": r["claim"]} for r in rows if r["claim"] != "ruis"]
    conf = Counter()
    for r in c.execute("SELECT soort, status FROM conflict WHERE ts>=?", (t0,)):
        conf[(r["soort"], r["status"])] += 1
    return {"claims": claims, "graad": dict(graad), "hoog_ai": hoog_ai, "hoog_zonder_bewijs": zonder,
            "verlaagd_nu": sum(x["verlaagd"] for x in claims), "verhoogd_nu": sum(x["verhoogd"] for x in claims),
            "reeks": [{"dag": d, **v} for d, v in sorted(reeks.items())], "labels": {"eens": eens, "oneens": oneens, "voorbeelden": voorbeelden[:8]},
            "punten": punten, "conflicten": [{"soort": s, "status": st, "n": n} for (s, st), n in conf.items()],
            "run": kern.mget(c, "v3_run"), "timer": kern.mget(c, "v3_timer")}
