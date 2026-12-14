# kern/watals.py — "wat als" (ext42): pure functies die het bewijsmodel van v3 met ANDERE parameters (REL, priors, DET_FAM,
# drempels) opnieuw rekenen op het bewaarde bewijs — voor de impact in de diffviewer van een bijsturing en voor de rol van elk
# bewijsstuk in bewijsmodel.jsonl. Alleen lezen; dezelfde wiskunde als v3.bewijs.vertrouwen (deltamethode: basis en scenario
# op dezelfde bewaarde lijst, zodat een ingekorte lijst (compact) het verschil niet vertekent).
import json, math, copy
from collections import defaultdict, Counter


def _bewijs():
    from v3 import bewijs
    return bewijs


def feit(b):
    r = b.get("ref")
    return r if r else (b.get("tekst") or "")[:120]


def params_nu():
    """De parameters zoals ze nu actief zijn (inclusief een bijsturing die al toegepast werd)."""
    bw = _bewijs()
    from kern import E
    dr = {k: float(E(k, d)) for k, d in (("V3_HOOG_PRIO", 5.6), ("V3_MIDDEN_PRIO", 2.5), ("V3_SIGNAAL_PRIO", 2.0),
                                          ("V3_INCIDENT_PRIO", 3.0), ("V3_INCIDENT_VERTROUWEN", 4.0), ("V3_TOEGANG_PRIO", 4.5))}
    return {"rel": copy.deepcopy(bw.REL), "claims": copy.deepcopy(bw.CLAIMS), "det_fam": copy.deepcopy(bw.DET_FAM), "drempels": dr}


def params_met(params, wijzigingen):
    """Kopie van params met wijzigingen {"REL.<grp>.<fam>": w, "PRIOR.<claim>": p, "DET_FAM.<soort>": w, "<DREMPEL>": v}."""
    p = copy.deepcopy(params)
    for k, v in (wijzigingen or {}).items():
        delen = k.split(".")
        if delen[0] == "REL" and len(delen) == 3:
            p["rel"].setdefault(delen[1], {})[delen[2]] = float(v)
        elif delen[0] == "PRIOR" and len(delen) == 2 and delen[1] in p["claims"]:
            lbl, e, _, grp = p["claims"][delen[1]]
            p["claims"][delen[1]] = (lbl, e, float(v), grp)
        elif delen[0] == "DET_FAM" and len(delen) == 2:
            fam = (p["det_fam"].get(delen[1]) or ("pf", 1.0))[0]
            p["det_fam"][delen[1]] = (fam, float(v))
        else:
            p["drempels"][k] = float(v)
    return p


def _groep(claim, claims):
    c = claims.get(claim) or claims.get("ruis")
    return c[3], c[2]


def V(claim, B, rel, claims):
    """Vertrouwen 0..10 met de gegeven REL en CLAIMS (= v3.bewijs.vertrouwen met parameters)."""
    grp, prior = _groep(claim, claims)
    dreiging = {"dreiging", "intern", "extern"}
    tot = prior
    for teken, sgn in (("+", 1.0), ("-", -1.0), ("0", -1.0)):
        if teken == "0" and grp not in dreiging:
            continue
        per = defaultdict(dict)
        for b in B or []:
            if b.get("teken") == teken:
                w = float(b.get("w") or 0) * rel.get(grp, {}).get(b.get("fam"), 1.0)
                k = feit(b)
                if w > per[b.get("fam")].get(k, -1.0):
                    per[b.get("fam")][k] = w
        for d in per.values():
            ws = sorted(d.values(), reverse=True)
            tot += sgn * (ws[0] + 0.25 * sum(ws[1:3]))
    return round(10.0 / (1.0 + math.exp(-tot)), 1)


def bijdragen(claim, B, rel, claims):
    """Per bewijsstuk (zelfde volgorde): {w_eff, rel, rol} met rol vol | 25% | genegeerd | telt_niet."""
    grp, _ = _groep(claim, claims)
    dreiging = {"dreiging", "intern", "extern"}
    uit = [None] * len(B or [])
    for teken in ("+", "-", "0", "i"):
        if teken == "i" or (teken == "0" and grp not in dreiging):
            for i, b in enumerate(B or []):
                if b.get("teken") == teken:
                    r = rel.get(grp, {}).get(b.get("fam"), 1.0)
                    uit[i] = {"rel": r, "w_eff": 0.0, "rol": "telt_niet"}
            continue
        per = defaultdict(dict)                     # fam → feit → (w, index)
        for i, b in enumerate(B or []):
            if b.get("teken") != teken:
                continue
            r = rel.get(grp, {}).get(b.get("fam"), 1.0)
            w = float(b.get("w") or 0) * r
            k = feit(b)
            vorig = per[b.get("fam")].get(k)
            if vorig is None or w > vorig[0]:
                if vorig is not None:
                    uit[vorig[1]] = {"rel": rel.get(grp, {}).get(B[vorig[1]].get("fam"), 1.0), "w_eff": 0.0, "rol": "genegeerd"}
                per[b.get("fam")][k] = (w, i)
            else:
                uit[i] = {"rel": r, "w_eff": 0.0, "rol": "genegeerd"}
        for fam, d in per.items():
            rang = sorted(d.values(), key=lambda x: -x[0])
            for pos, (w, i) in enumerate(rang):
                r = rel.get(grp, {}).get(fam, 1.0)
                if pos == 0:
                    uit[i] = {"rel": r, "w_eff": round(w, 3), "rol": "vol"}
                elif pos <= 2:
                    uit[i] = {"rel": r, "w_eff": round(0.25 * w, 3), "rol": "25%"}
                else:
                    uit[i] = {"rel": r, "w_eff": 0.0, "rol": "genegeerd"}
    return [u or {"rel": 1.0, "w_eff": 0.0, "rol": "telt_niet"} for u in uit]


def band(e, v, dr):
    p = (e or 0) * (v or 0) / 10.0
    if p >= dr["V3_HOOG_PRIO"] and (e or 0) >= 7:
        return "hoog"
    if p >= dr["V3_MIDDEN_PRIO"] or ((e or 0) >= 8 and (v or 0) >= 4):
        return "midden"
    return "laag"


def pband(p, dr):
    return "hoog" if p >= dr["V3_HOOG_PRIO"] else "midden" if p >= dr["V3_MIDDEN_PRIO"] else "laag"


def opgenomen(signalen, sleutel, dr):
    """Zou dit incident volgens de opnamedrempels bestaan? (zie v3/incident.bereken)."""
    if not signalen:
        return False
    max_p = max((s.get("ernst") or 0) * (s.get(sleutel) or 0) / 10.0 for s in signalen)
    max_v = max((s.get(sleutel) or 0) for s in signalen)
    fasen = {s.get("fase") for s in signalen if s.get("fase")}
    if fasen == {"toegang"} and max_p < dr["V3_TOEGANG_PRIO"]:
        return False
    return (max_p >= dr["V3_INCIDENT_PRIO"] and max_v >= dr["V3_INCIDENT_VERTROUWEN"]) or (len(fasen) >= 2 and max_v >= 3.0)


def _json(x, d):
    if isinstance(x, (list, dict)):
        return x
    try:
        return json.loads(x) if x else d
    except (TypeError, ValueError):
        return d


def _labels(c):
    uit = {}
    try:
        for r in c.execute("SELECT sleutel, label FROM label"):
            uit[r[0]] = r[1]
    except Exception:
        pass
    return uit


def scenario(c, oud, nieuw, dagen=30, nu=None, max_voorbeelden=20):
    """Impact van nieuw t.o.v. oud op oordelen, incidenten en detecties (deltamethode op het bewaarde bewijs)."""
    import time
    nu = nu or int(time.time())
    lbl = _labels(c)
    T = {"oordeel": Counter(), "incident": Counter(), "detectie": Counter()}
    vb = []
    n = Counter()
    for o in c.execute("SELECT key, claim, ernst, vertrouwen, bewijs FROM oordeel"):
        B = _json(o["bewijs"], [])
        v0, v1 = V(o["claim"], B, oud["rel"], oud["claims"]), V(o["claim"], B, nieuw["rel"], nieuw["claims"])
        b0, b1 = band(o["ernst"], v0, oud["drempels"]), band(o["ernst"], v1, nieuw["drempels"])
        n["oordeel"] += 1
        if b0 != b1 or abs(v1 - v0) >= 0.5:
            label = lbl.get("item:" + o["key"]) or "-"
            T["oordeel"][f"{b0}→{b1}|{label}"] += 1
            if len(vb) < max_voorbeelden:
                vb.append({"soort": "oordeel", "id": o["key"], "claim": o["claim"], "v": [v0, v1], "band": [b0, b1], "label": label})
    for i in c.execute("SELECT id, claim, ernst, bewijs, signalen, label FROM incident WHERE laatst >= ?", (nu - dagen * 86400,)):
        B, sig = _json(i["bewijs"], []), _json(i["signalen"], [])
        for s in sig:
            if s.get("bron") in ("v1", "detectie") and s.get("soort") in nieuw["claims"] and isinstance(s.get("bewijs"), list):
                s["v_oud"] = V(s.get("soort"), s["bewijs"], oud["rel"], oud["claims"])
                s["v_nieuw"] = V(s.get("soort"), s["bewijs"], nieuw["rel"], nieuw["claims"])
            else:
                s["v_oud"] = s["v_nieuw"] = s.get("vertrouwen") or 0
        in0, in1 = opgenomen(sig, "v_oud", oud["drempels"]), opgenomen(sig, "v_nieuw", nieuw["drempels"])
        v0, v1 = V(i["claim"], B, oud["rel"], oud["claims"]), V(i["claim"], B, nieuw["rel"], nieuw["claims"])
        p0, p1 = (i["ernst"] or 0) * v0 / 10, (i["ernst"] or 0) * v1 / 10
        b0, b1 = pband(p0, oud["drempels"]), pband(p1, nieuw["drempels"])
        n["incident"] += 1
        label = i["label"] or lbl.get("incident:" + i["id"]) or "-"
        if in0 != in1 or b0 != b1:
            T["incident"][f"{'in' if in0 else 'uit'}→{'in' if in1 else 'uit'}|{b0}→{b1}|{label}"] += 1
            if len(vb) < max_voorbeelden:
                vb.append({"soort": "incident", "id": i["id"], "claim": i["claim"], "prio": [round(p0, 1), round(p1, 1)],
                           "opgenomen": [in0, in1], "label": label})
    try:
        from v3 import patroon
        claim_van = patroon.CLAIM
    except Exception:
        claim_van = {}
    for d in c.execute("SELECT sleutel, soort, ernst, bewijs, status FROM detectie WHERE laatst >= ?", (nu - dagen * 86400,)):
        claim = claim_van.get(d["soort"], "ruis")
        B = _json(d["bewijs"], [])
        v0, v1 = V(claim, B, oud["rel"], oud["claims"]), V(claim, B, nieuw["rel"], nieuw["claims"])
        p0, p1 = (d["ernst"] or 0) * v0 / 10, (d["ernst"] or 0) * v1 / 10
        sd0, sd1 = p0 >= 0.75 * oud["drempels"]["V3_SIGNAAL_PRIO"], p1 >= 0.75 * nieuw["drempels"]["V3_SIGNAAL_PRIO"]
        n["detectie"] += 1
        if sd0 != sd1 or abs(v1 - v0) >= 0.5:
            label = "normaal" if d["status"] == "normaal" else "-"
            T["detectie"][f"{'signaal' if sd0 else 'geen'}→{'signaal' if sd1 else 'geen'}|{label}"] += 1
            if len(vb) < max_voorbeelden:
                vb.append({"soort": "detectie", "id": d["sleutel"], "claim": claim, "v": [v0, v1], "label": label})
    return {"bekeken": dict(n), "veranderd": {k: dict(v) for k, v in T.items()},
            "n_veranderd": {k: sum(v.values()) for k, v in T.items()}, "voorbeelden": vb}


def kennis_impact(patroon, c, c1, ernst_max="", dagen=7, nu=None):
    """Hoeveel items/oordelen van de laatste dagen deze kennisregel raakt, en hoeveel ervan in ernst begrensd zouden worden."""
    import re, time
    nu = nu or int(time.time())
    rx = re.compile(patroon, re.I)
    raak, begrensd, vb = 0, 0, []
    rang = {"laag": 1, "midden": 2, "hoog": 3}
    for o in c.execute("SELECT key, titel, sev_nieuw, sev_ai FROM oordeel WHERE ts >= ?", (nu - dagen * 86400,)):
        tekst = f"{o['key']} {o['titel']}"
        if rx.search(tekst):
            raak += 1
            sev = o["sev_nieuw"] or o["sev_ai"] or "laag"
            if ernst_max and rang.get(sev, 1) > rang.get(ernst_max, 3):
                begrensd += 1
            if len(vb) < 10:
                vb.append({"key": o["key"], "titel": (o["titel"] or "")[:100], "ernst": sev})
    return {"oordelen_geraakt": raak, "begrensd": begrensd, "voorbeelden": vb}


def normaal_impact(regel, c1, dagen=7, nu=None):
    """Items (v1) die door deze normaal-regel laag of verborgen zouden worden."""
    import time, re
    nu = nu or int(time.time())
    if c1 is None:
        return {"items": 0, "voorbeelden": []}
    n, vb = 0, []
    tabellen = [r[0] for r in c1.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'f\\_%' ESCAPE '\\'")]
    bereik, sleutel, soort, ent = regel.get("bereik"), regel.get("sleutel"), regel.get("soort"), regel.get("ent")
    for t in tabellen:
        try:
            rijen = c1.execute(f'SELECT key, titel, severity, uitleg FROM "{t}" WHERE last_seen >= ?', (nu - dagen * 86400,)).fetchall()
        except Exception:
            continue
        for r in rijen:
            k = r["key"] or ""
            if bereik == "item":
                hit = k == sleutel
            else:
                hit = bool(soort) and (k == soort or k.startswith(soort + ":"))
                if bereik == "apparaat":
                    hit = hit and bool(ent) and bool(re.search(r"(?<![\d.])" + re.escape(ent) + r"(?![\d.])", f"{k} {r['titel']} {r['uitleg']}"))
            if hit:
                n += 1
                if len(vb) < 10:
                    vb.append({"cat": t[2:], "key": k, "titel": (r["titel"] or "")[:100], "ernst": r["severity"]})
    return {"items": n, "voorbeelden": vb}


def fragment_impact(rol, tekst, wc=None, dagen=7):
    """Extra tekens/tokens per oproep × aantal oproepen van die rol per dag (promptlog)."""
    from kern import werkdb
    eigen = wc is None
    wc = wc or werkdb.verbind(timeout=5)
    try:
        since = werkdb.nu() - dagen * 86400
        n = wc.execute("SELECT COUNT(*) FROM promptlog WHERE rol=? AND ts>=?", (rol, since)).fetchone()[0]
    finally:
        if eigen:
            wc.close()
    per_dag = n / max(1, dagen)
    tok = round(len(tekst or "") / 3.6)
    return {"rol": rol, "tekens": len(tekst or ""), "tokens_per_oproep": tok, "oproepen_per_dag": round(per_dag, 1),
            "tokens_per_dag": round(tok * per_dag)}


def poortwachter_impact(regel, c1):
    """Replay over de laatste poortwachterbeslissingen (meta pw_hist): hoeveel meldingen deze regel zou dempen."""
    from kern import bijsturing
    if c1 is None:
        return {"beslissingen": 0, "gedempt": 0}
    try:
        r = c1.execute("SELECT v FROM meta WHERE k='pw_hist'").fetchone()
        hist = json.loads(r[0]) if r and r[0] else []
    except Exception:
        hist = []
    n, gedempt, vb = 0, 0, []
    for h in hist if isinstance(hist, list) else []:
        for k in (h.get("kandidaten") or []) if isinstance(h, dict) else []:
            n += 1
            if bijsturing.regel_raakt(regel, k if isinstance(k, dict) else {"key": str(k)}):
                gedempt += 1
                if len(vb) < 10:
                    vb.append(k if isinstance(k, dict) else {"key": str(k)})
    return {"beslissingen": len(hist) if isinstance(hist, list) else 0, "kandidaten": n, "gedempt": gedempt, "voorbeelden": vb}
