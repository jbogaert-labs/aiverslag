# v3/verbanden.py — 🧠 geleerde verbanden: welke meldingen komen telkens SAMEN voor, en welke komt dan EERST?
#  Uit de geschiedenis van de v1-runs (welke items open stonden per run, 30 dagen). Een verband "A → B" (A komt meestal
#  eerst en B zelden zonder A) wordt door de root-cause-engine gebruikt als extra oorzaak-gevolg-pijl, naast de vaste kennis.
import math
from collections import defaultdict

from v2 import kern


def noteer(c, runs):
    """runs: {run_ts: [keys]} — welke items in die v1-run gezien werden."""
    for ts, keys in (runs or {}).items():
        c.executemany("INSERT OR IGNORE INTO run_item(run, key) VALUES(?,?)", [(int(ts), k) for k in keys if k])


def _episodes(runs_sorted, aanwezig):
    """Begintijden van aaneengesloten reeksen runs waarin het item aanwezig was."""
    starts, vorige_in = [], False
    for r in runs_sorted:
        nu_in = r in aanwezig
        if nu_in and not vorige_in:
            starts.append(r)
        vorige_in = nu_in
    return starts


def bereken(c, dagen=30, min_samen=4):
    t0 = kern.nu() - dagen * 86400
    rows = c.execute("SELECT run, key FROM run_item WHERE run>=?", (t0,)).fetchall()
    if not rows:
        return {"paren": 0}
    per_key = defaultdict(set)
    runs = set()
    for r in rows:
        if r["key"].startswith(("ov:", "risico:")):
            continue
        per_key[r["key"]].add(r["run"])
        runs.add(r["run"])
    N = len(runs)
    if N < 6:
        return {"paren": 0, "runs": N}
    runs_sorted = sorted(runs)
    idx = {r: i for i, r in enumerate(runs_sorted)}
    keys = [k for k, s in per_key.items() if 3 <= len(s) <= 0.97 * N]
    titels = {r["key"]: r["titel"] for r in c.execute("SELECT key, titel FROM bev_item")}
    # alleen werking/storingen: een toevallig samenvallen met een beveiligingsmelding is geen oorzaak-gevolg
    veilig = {r["key"] for r in c.execute("SELECT key FROM bev_item WHERE cat IN ('crowdsec','dreiging','zenarmor','onderzoek','firewall','gedrag','apparaten','domein')")}
    keys = [k for k in keys if k not in veilig]
    eps = {k: _episodes(runs_sorted, per_key[k]) for k in keys}
    nieuw = []
    for i, a in enumerate(keys):
        A = per_key[a]
        for b in keys[i + 1:]:
            B = per_key[b]
            samen = len(A & B)
            if samen < min_samen:
                continue
            lift = samen * N / (len(A) * len(B))
            pba, pab = samen / len(A), samen / len(B)
            if lift < 2 or max(pba, pab) < 0.5:
                continue
            for x, y, X, Y in ((a, b, A, B), (b, a, B, A)):
                st = eps[y]
                if not st:
                    continue
                voor = 0.0
                for s in st:
                    j = idx[s]
                    prev = runs_sorted[j - 1] if j > 0 else None
                    if prev is not None and prev in X:
                        voor += 1.0          # x was er al toen y begon
                    elif s in X:
                        voor += 0.5          # tegelijk begonnen
                frac = voor / len(st)
                nieuw.append((x, y, samen, len(X), len(Y), round(lift, 2), round(frac, 2), kern.clip(titels.get(x, x), 120), kern.clip(titels.get(y, y), 120)))
    c.execute("DELETE FROM verband")
    ts = kern.nu()
    c.executemany("INSERT OR REPLACE INTO verband(a, b, samen, na, nb, lift, voor, ts, ta, tb) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  [(x, y, s, na, nb, l, f, ts, ta, tb) for x, y, s, na, nb, l, f, ta, tb in nieuw])
    c.commit()
    return {"paren": len(nieuw) // 2, "runs": N, "items": len(keys)}


def voor_paren(c, keys):
    """Geleerde pijlen A → B tussen de gegeven items (A komt meestal eerst)."""
    keys = list(keys)
    if len(keys) < 2:
        return []
    q = ",".join("?" * len(keys))
    return [dict(r) for r in c.execute(f"SELECT * FROM verband WHERE a IN ({q}) AND b IN ({q}) AND voor>=0.6 AND samen>=3 ORDER BY lift DESC",
                                       (*keys, *keys))]


def lijst(c, n=30):
    """Sterkste verbanden voor de UI (één richting per paar: de richting met de hoogste 'voor')."""
    best = {}
    for r in c.execute("SELECT * FROM verband ORDER BY lift DESC"):
        k = tuple(sorted((r["a"], r["b"])))
        if k not in best or r["voor"] > best[k]["voor"]:
            best[k] = dict(r)
    out = sorted(best.values(), key=lambda r: (-r["samen"] * r["lift"]))[:n]
    for r in out:
        r["sterkte"] = round(min(1.0, math.log10(1 + r["samen"]) * r["lift"] / 4), 2)
    return out
