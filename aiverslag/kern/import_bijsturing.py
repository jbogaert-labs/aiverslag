# kern/import_bijsturing.py — import van een bijsturing (ext42): bijsturing.json → gevalideerde wijzigingen (met reason,
# expected_improvement en confidence) → voorstel met per wijziging oud / nieuw / verschil / impact → goedkeuren of weigeren per
# wijziging → toepassen als nieuwe versie vNNN (config_versions/) → terugdraaien naar elke eerdere versie (ook v000).
#   python -m kern.import_bijsturing bijsturing.json            voorstel maken (niets toegepast)
#   python -m kern.import_bijsturing bijsturing.json --toepassen --ja    alles wat geldig is meteen toepassen
#   python -m kern.import_bijsturing --lijst | --terug vNNN
import os, re, sys, json, copy, time, hashlib, ipaddress, difflib

from . import E, EI, bijsturing as bs  # noqa: F401

SECTIES = ("knowledge_rules", "normal_rules", "weights", "thresholds", "prompt_fragments", "gatekeeper_rules")
SOORT = {"knowledge_rules": "kennisregel", "normal_rules": "normaal", "weights": "gewicht", "thresholds": "drempel",
         "prompt_fragments": "promptfragment", "gatekeeper_rules": "poortwachter"}
NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")
try:                                                   # de parser van re zelf (Python ≥ 3.11), anders de oude naam
    import re._parser as _sp
    import re._constants as _sc
except ImportError:                                    # pragma: no cover
    import sre_parse as _sp
    import sre_constants as _sc
MAX_ONBEGRENSD = 2
_HERHAAL = tuple(x for x in (_sc.MAX_REPEAT, _sc.MIN_REPEAT, getattr(_sc, "POSSESSIVE_REPEAT", None)) if x is not None)
_ATOOM = (_sc.LITERAL, _sc.NOT_LITERAL, _sc.ANY, _sc.IN, _sc.CATEGORY)


def regex_risico(patroon):
    """Waarom een geïmporteerde regex onveilig is (catastrofale backtracking legt de webdienst stil: re houdt de GIL vast), of None.
    Alleen een veilige deelverzameling mag: een kwantor enkel op één teken, klasse of punt (nooit op een groep), hoogstens
    MAX_ONBEGRENSD onbegrensde kwantoren (* + {n,} of meer dan 50), geen terugverwijzingen en geen lookarounds. Zo blijft het
    slechtste geval polynomiaal van lage graad op de korte teksten waarop kennisregels lopen."""
    try:
        boom = _sp.parse(patroon)
    except Exception as ex:
        return f"geen geldige regex: {ex}"
    teller = [0]

    def loop(sub):
        for op, av in sub:
            if op in _HERHAAL:
                lo, hi, binnen = av
                items = list(binnen)
                if not (len(items) == 1 and items[0][0] in _ATOOM):
                    return "kwantor op een groep (risico op ReDoS)"
                if hi == _sc.MAXREPEAT or hi > 50:
                    teller[0] += 1
                    if teller[0] > MAX_ONBEGRENSD:
                        return f"meer dan {MAX_ONBEGRENSD} onbegrensde kwantoren (risico op ReDoS)"
            elif op == _sc.SUBPATTERN:
                r = loop(av[-1])
                if r:
                    return r
            elif op == _sc.BRANCH:
                for alt in av[1]:
                    r = loop(alt)
                    if r:
                        return r
            elif op in (_sc.GROUPREF, getattr(_sc, "GROUPREF_EXISTS", _sc.GROUPREF)):
                return "terugverwijzing niet toegestaan"
            elif op in (_sc.ASSERT, _sc.ASSERT_NOT):
                return "lookahead/lookbehind niet toegestaan"
            elif op == getattr(_sc, "ATOMIC_GROUP", None):
                r = loop(av)
                if r:
                    return r
        return None
    return loop(boom)


def _w():
    from . import werkdb
    return werkdb


# ---------------------------------------------------------------- validatie
def _meta(x, fouten):
    if not isinstance(x, dict):
        fouten.append("geen object met reason/expected_improvement/confidence")
        return {}
    r, e, c = x.get("reason"), x.get("expected_improvement"), x.get("confidence")
    if not isinstance(r, str) or len(r.strip()) < 10:
        fouten.append("reason ontbreekt of is te kort (≥ 10 tekens)")
    if not isinstance(e, str) or len(e.strip()) < 10:
        fouten.append("expected_improvement ontbreekt of is te kort (≥ 10 tekens)")
    try:
        c = float(c)
        if not 0.0 <= c <= 1.0:
            fouten.append("confidence moet tussen 0 en 1 liggen")
    except (TypeError, ValueError):
        fouten.append("confidence ontbreekt of is geen getal")
        c = None
    return {"reason": (r or "")[:1000] if isinstance(r, str) else "", "expected_improvement": (e or "")[:1000] if isinstance(e, str) else "",
            "confidence": c}


def _anon():
    try:
        from .export import map_pad
        from .export.anoniem import laad
        if os.path.exists(map_pad()):
            return laad(map_pad())
    except Exception:
        pass
    return None


def _terug(anon, x, fouten, veld):
    """Pseudoniemen terugvertalen; een onbekend pseudoniem is een fout."""
    if anon is None or not isinstance(x, str):
        return x
    onb = anon.onbekende_pseudoniemen(x)
    if onb:
        fouten.append(f"{veld}: onbekend pseudoniem {', '.join(onb[:3])}")
    return anon.terug(x)


def _ip_of_net(s):
    try:
        ipaddress.ip_network(s, strict=False)
        return "%" not in str(s)
    except ValueError:
        return False


def _te_breed(s):
    n = ipaddress.ip_network(s, strict=False)
    return n.prefixlen < (16 if n.version == 4 else 48)


def _kennis(r, anon):
    fouten = []
    m = _meta(r, fouten)
    rid = str(r.get("id") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9-]{1,40}", rid):
        fouten.append("id moet [a-z0-9-]{1,40} zijn")
    try:
        from v2 import kennis
        ingebouwd = {x.get("id") for x in getattr(kennis, "REGELS", []) if isinstance(x, dict)}
    except Exception:
        ingebouwd = set()
    if rid in ingebouwd:
        if set(r) - {"id", "aan", "reason", "expected_improvement", "confidence"}:
            fouten.append("een ingebouwde regel kan alleen aan of uit")
        if not isinstance(r.get("aan"), bool):
            fouten.append("aan moet true of false zijn")
        return {"sleutel": rid, "nieuw": {"id": rid, "aan": bool(r.get("aan")), "ingebouwd": True}}, m, fouten
    if not rid.startswith("bs-"):
        rid = ("bs-" + rid)[:40]
    patroon = _terug(anon, str(r.get("patroon") or ""), fouten, "patroon")
    if not patroon or len(patroon) > 300:
        fouten.append("patroon ontbreekt of is langer dan 300 tekens")
    else:
        try:
            re.compile(patroon, re.I)
        except re.error as ex:
            fouten.append(f"patroon is geen geldige regex: {ex}")
        else:
            risico = regex_risico(patroon)
            if risico:
                fouten.append(f"patroon: {risico}")
    nieuw = {"id": rid, "patroon": patroon, "titel": str(r.get("titel") or "")[:80], "uitleg": _terug(anon, str(r.get("uitleg") or ""), fouten, "uitleg")[:600],
             "actie": str(r.get("actie") or "")[:300], "ernst_max": str(r.get("ernst_max") or ""), "richting": str(r.get("richting") or "")[:10]}
    if not nieuw["titel"]:
        fouten.append("titel ontbreekt")
    if nieuw["ernst_max"] not in ("", "laag", "midden", "hoog"):
        fouten.append("ernst_max moet leeg, laag, midden of hoog zijn")
    return {"sleutel": rid, "nieuw": nieuw}, m, fouten


def _normaal(r, anon):
    fouten = []
    m = _meta(r, fouten)
    bereik = r.get("bereik")
    if bereik not in ("item", "apparaat", "soort"):
        fouten.append("bereik moet item, apparaat of soort zijn")
    actie = r.get("actie") or "laag"
    if actie not in ("laag", "verberg"):
        fouten.append("actie moet laag of verberg zijn")
    sleutel = _terug(anon, str(r.get("sleutel") or ""), fouten, "sleutel")
    soort = _terug(anon, str(r.get("soort") or ""), fouten, "soort")
    ent = _terug(anon, str(r.get("ent") or ""), fouten, "ent")
    if any(x and x.startswith(tuple(p.rstrip(":") for p in bs.ALTIJD_SLEUTELS)) for x in (sleutel, soort)):
        fouten.append("antivirusvondsten (av:found) en hypothesen (hyp:) mogen nooit als normaal verborgen worden")
    if bereik == "item" and not sleutel:
        fouten.append("bereik item vraagt een sleutel")
    if bereik in ("apparaat", "soort") and not re.fullmatch(r"[a-z0-9_]+:[a-z0-9_.-]+", soort or ""):
        fouten.append("soort moet de vorm 'prefix:naam' hebben (bv. jacht:beacon)")
    if bereik == "apparaat":
        try:
            ipaddress.ip_address(ent)
        except ValueError:
            fouten.append("ent moet een IP-adres zijn (of een pseudoniem dat naar een IP terugvertaalt)")
    nieuw = {"bereik": bereik, "cat": str(r.get("cat") or "")[:30], "soort": soort if bereik != "item" else "", "ent": ent if bereik == "apparaat" else "",
             "sleutel": sleutel if bereik == "item" else "", "titel": _terug(anon, str(r.get("titel") or ""), fouten, "titel")[:120] or "bijsturing",
             "actie": actie}
    return {"sleutel": bs._nsleutel(nieuw), "nieuw": nieuw}, m, fouten


def _gewicht(k, v, anon):
    fouten = []
    m = _meta(v, fouten)
    waarde = v.get("value", v.get("waarde")) if isinstance(v, dict) else v
    delen = str(k).split(".")
    try:
        from v3 import bewijs as bw
        fams, groepen, claims, soorten = set(bw.FAM), {x[3] for x in bw.CLAIMS.values()}, set(bw.CLAIMS), set(bw.DET_FAM)
    except Exception:
        fams = groepen = claims = soorten = set()
    soort = delen[0]
    if soort == "REL" and len(delen) == 3:
        if delen[1] not in groepen:
            fouten.append(f"onbekende groep {delen[1]}")
        if delen[2] not in fams:
            fouten.append(f"onbekende familie {delen[2]}")
    elif soort == "DET_FAM" and len(delen) == 2:
        if delen[1] not in soorten:
            fouten.append(f"onbekende detectiesoort {delen[1]}")
    elif soort == "PRIOR" and len(delen) == 2:
        if delen[1] not in claims:
            fouten.append(f"onbekende claim {delen[1]}")
    else:
        fouten.append("sleutel moet REL.<groep>.<fam>, DET_FAM.<soort> of PRIOR.<claim> zijn")
        soort = None
    if waarde is not None:
        try:
            waarde = float(waarde)
            lo, hi = bs.GEWICHT_GRENZEN.get(soort, (-1e9, 1e9))
            if not lo <= waarde <= hi:
                fouten.append(f"waarde buiten [{lo}, {hi}]")
        except (TypeError, ValueError):
            fouten.append("waarde is geen getal")
    return {"sleutel": str(k), "nieuw": waarde}, m, fouten


def _drempel(k, v, anon):
    fouten = []
    m = _meta(v, fouten)
    waarde = v.get("value", v.get("waarde")) if isinstance(v, dict) else v
    if k not in bs.DREMPELS:
        fouten.append(f"{k} staat niet op de lijst van bij te sturen drempels")
    elif waarde is not None:
        t, lo, hi = bs.DREMPELS[k]
        try:
            waarde = t(float(waarde)) if t is int else float(waarde)
            if t is int and float(v.get("value", v.get("waarde")) if isinstance(v, dict) else v) != waarde:
                fouten.append("waarde moet een geheel getal zijn")
            if not lo <= waarde <= hi:
                fouten.append(f"waarde buiten [{lo}, {hi}]")
        except (TypeError, ValueError):
            fouten.append("waarde is geen getal")
    return {"sleutel": str(k), "nieuw": waarde}, m, fouten


def _fragment(r, anon):
    fouten = []
    m = _meta(r, fouten)
    rol = r.get("rol")
    if rol not in bs.ROLLEN:
        fouten.append(f"rol moet een van {', '.join(bs.ROLLEN)} zijn")
    tekst = _terug(anon, str(r.get("tekst") or ""), fouten, "tekst")
    mx = EI("V5_FRAGMENT_MAX_TEKENS", 600)
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", tekst):
        fouten.append("tekst bevat stuurtekens")
    if len(tekst) > mx:
        fouten.append(f"tekst is langer dan {mx} tekens")
    return {"sleutel": str(rol), "nieuw": tekst.strip() or None}, m, fouten


def _poortwachter(r, anon):
    fouten = []
    m = _meta(r, fouten)
    rid = str(r.get("id") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9-]{1,40}", rid):
        fouten.append("id moet [a-z0-9-]{1,40} zijn")
    w = r.get("wanneer") or {}
    if not isinstance(w, dict) or not w or set(w) - {"regel", "key_prefix", "ip", "titel_bevat"}:
        fouten.append("wanneer: alleen regel, key_prefix, ip en titel_bevat, en minstens één")
        w = {}
    schoon = {}
    for k in ("regel", "key_prefix", "ip"):
        if k in w:
            lst = w[k] if isinstance(w[k], list) else [w[k]]
            lst = [_terug(anon, str(x), fouten, f"wanneer.{k}").strip() for x in lst][:10]
            if not lst or any(not x for x in lst):
                fouten.append(f"wanneer.{k}: een lege lijst of een lege waarde zou alles dempen")
            if k == "regel" and any(x in bs.NOOIT_REGELS for x in lst):
                fouten.append("regels voor virus en valstrik zijn niet toegestaan")
            if k == "key_prefix" and any(x.startswith(bs.ALTIJD_SLEUTELS) or len(x) < 3 for x in lst):
                fouten.append("key_prefix: minstens 3 tekens; av:found en hyp: zijn niet toegestaan")
            if k == "ip":
                if not all(_ip_of_net(x) for x in lst):
                    fouten.append("ip moet IP's of CIDR's bevatten")
                elif any(_te_breed(x) for x in lst):
                    fouten.append("ip: een netwerk breder dan /16 (IPv4) of /48 (IPv6) is niet toegestaan")
            schoon[k] = lst
    if "titel_bevat" in w:
        schoon["titel_bevat"] = _terug(anon, str(w["titel_bevat"]), fouten, "titel_bevat").strip()[:80]
        if len(schoon["titel_bevat"]) < 3:
            fouten.append("wanneer.titel_bevat: minstens 3 tekens (anders raakt de regel alles)")
    actie = str(r.get("actie") or "")
    mm = bs.PW_ACTIES.match(actie)
    if not mm:
        fouten.append("actie moet niet_melden, score_max:<0-9> of wacht_min:<10-1440> zijn (alleen dempen)")
    elif actie.startswith("wacht_min:") and not 10 <= int(mm.group(2)) <= 1440:
        fouten.append("wacht_min moet tussen 10 en 1440 liggen")
    verloopt = str(r.get("verloopt") or "")
    try:
        t = time.mktime(time.strptime(verloopt, "%Y-%m-%d"))
        if t < time.time() - 86400 or t > time.time() + 366 * 86400:
            fouten.append("verloopt moet binnen een jaar liggen en niet voorbij zijn")
    except ValueError:
        fouten.append("verloopt (JJJJ-MM-DD) ontbreekt")
    return {"sleutel": rid, "nieuw": {"id": rid, "wanneer": schoon, "actie": actie, "verloopt": verloopt}}, m, fouten


def lees(bron):
    """Tekst of dict → {'export', 'wijzigingen': [...], 'fouten': [...]} (wijzigingen met status open of ongeldig)."""
    if isinstance(bron, (bytes, bytearray)):
        bron = bron.decode("utf-8", "replace")
    if isinstance(bron, str):
        if len(bron.encode("utf-8")) > EI("V5_IMPORT_MAX_KB", 1024) * 1024:
            raise ValueError("bestand te groot")
        try:
            data = json.loads(bron)
        except ValueError as ex:
            raise ValueError(f"geen geldige JSON: {ex}")
    else:
        data = bron
    if not isinstance(data, dict):
        raise ValueError("bijsturing.json moet een object zijn")
    onbekend = set(data) - set(SECTIES) - {"export", "versie_basis", "opmerking", "$schema"}
    if onbekend:
        raise ValueError(f"onbekende sleutel(s): {', '.join(sorted(onbekend))}")
    anon = _anon()
    uit, volgnr = [], 0
    for sectie in SECTIES:
        x = data.get(sectie)
        if x is None:
            continue
        if sectie in ("weights", "thresholds"):
            if not isinstance(x, dict):
                raise ValueError(f"{sectie} moet een object zijn")
            items = list(x.items())
        else:
            if not isinstance(x, list):
                raise ValueError(f"{sectie} moet een lijst zijn")
            items = list(x)
        for it in items:
            volgnr += 1
            try:
                if sectie == "knowledge_rules":
                    w, m, f = _kennis(it if isinstance(it, dict) else {}, anon)
                elif sectie == "normal_rules":
                    w, m, f = _normaal(it if isinstance(it, dict) else {}, anon)
                elif sectie == "weights":
                    w, m, f = _gewicht(it[0], it[1], anon)
                elif sectie == "thresholds":
                    w, m, f = _drempel(it[0], it[1], anon)
                elif sectie == "prompt_fragments":
                    w, m, f = _fragment(it if isinstance(it, dict) else {}, anon)
                else:
                    w, m, f = _poortwachter(it if isinstance(it, dict) else {}, anon)
            except Exception as ex:
                w, m, f = {"sleutel": "?", "nieuw": None}, {}, [f"{type(ex).__name__}: {ex}"]
            uit.append({"volgnr": volgnr, "soort": SOORT[sectie], "sectie": sectie, "sleutel": w["sleutel"], "nieuw": w["nieuw"], **m,
                        "status": "ongeldig" if f else "open", "fout": "; ".join(f) if f else None})
    gevonden = {}
    for x in uit:
        k = (x["soort"], x["sleutel"])
        if k in gevonden:
            x["status"], x["fout"] = "ongeldig", "dubbel: dezelfde wijziging staat er al eerder in"
        gevonden[k] = True
    return {"export": data.get("export"), "wijzigingen": uit, "fouten": [x for x in uit if x["status"] == "ongeldig"]}


# ---------------------------------------------------------------- oud, verschil, impact
def oud_van(w, ov=None):
    ov = ov if ov is not None else bs.actief()
    s, k = w["soort"], w["sleutel"]
    if s == "drempel":
        return bs.drempel_nu(k)
    if s == "gewicht":
        try:
            from v3 import bewijs as bw
            d = k.split(".")
            if d[0] == "REL":
                return bw.REL.get(d[1], {}).get(d[2], 1.0)
            if d[0] == "DET_FAM":
                return (bw.DET_FAM.get(d[1]) or (None, None))[1]
            if d[0] == "PRIOR":
                return (bw.CLAIMS.get(d[1]) or (None, None, None))[2]
        except Exception:
            return None
    if s == "promptfragment":
        return (ov.get("fragmenten") or {}).get(k)
    if s == "poortwachter":
        return next((r for r in (ov.get("poortwachter") or []) if r.get("id") == k), None)
    if s == "kennisregel":
        if (w.get("nieuw") or {}).get("ingebouwd"):
            try:
                from v2 import kern as k2
                c = k2.db()
                try:
                    r = c.execute("SELECT aan FROM kennis_stat WHERE id=?", (k,)).fetchone()
                finally:
                    c.close()
                return {"id": k, "aan": bool(r[0]) if r else True, "ingebouwd": True}
            except Exception:
                return None
        return (ov.get("kennis") or {}).get(k) or _kennis_rij(k)
    if s == "normaal":
        return next((r for r in (ov.get("normaal") or []) if bs._nsleutel(r) == k), None)
    return None


def _kennis_rij(rid):
    try:
        from v2 import kern as k2
        c = k2.db()
        try:
            r = c.execute("SELECT id, patroon, titel, uitleg, actie, ernst_max, richting FROM kennis WHERE id=?", (rid,)).fetchone()
            return dict(r) if r else None
        finally:
            c.close()
    except Exception:
        return None


def verschil(oud, nieuw):
    if isinstance(oud, (int, float)) and isinstance(nieuw, (int, float)) or (oud is None and isinstance(nieuw, (int, float))):
        try:
            o = float(oud) if oud is not None else None
            return {"soort": "getal", "oud": o, "nieuw": float(nieuw), "delta": None if o is None else round(float(nieuw) - o, 4)}
        except (TypeError, ValueError):
            pass
    try:
        if isinstance(oud, str) and not isinstance(nieuw, (dict, list)):
            o, n = oud, nieuw if isinstance(nieuw, str) else json.dumps(nieuw, ensure_ascii=False)
        else:
            o = json.dumps(oud, ensure_ascii=False, indent=1, sort_keys=True) if oud is not None else ""
            n = json.dumps(nieuw, ensure_ascii=False, indent=1, sort_keys=True) if nieuw is not None else ""
    except Exception:
        o, n = str(oud), str(nieuw)
    regels = list(difflib.unified_diff((o or "").splitlines(), (n or "").splitlines(), "oud", "nieuw", lineterm="", n=2))[2:]
    return {"soort": "tekst", "regels": regels[:200]}


def impact(w, c=None, c1=None):
    """Impact van één wijziging (pure wat-als-berekening; raakt niets aan)."""
    from . import watals
    s = w["soort"]
    try:
        if s in ("drempel", "gewicht"):
            if c is None:
                return None
            oud = watals.params_nu()
            nieuw = watals.params_met(oud, {w["sleutel"]: w["nieuw"]}) if w["nieuw"] is not None else oud
            return watals.scenario(c, oud, nieuw, dagen=30)
        if s == "kennisregel" and not (w["nieuw"] or {}).get("ingebouwd") and c is not None:
            return watals.kennis_impact(w["nieuw"]["patroon"], c, c1, ernst_max=w["nieuw"].get("ernst_max") or "")
        if s == "normaal":
            return watals.normaal_impact(w["nieuw"], c1)
        if s == "promptfragment":
            return watals.fragment_impact(w["sleutel"], w["nieuw"] or "")
        if s == "poortwachter":
            return watals.poortwachter_impact(w["nieuw"], c1)
    except Exception as ex:
        return {"fout": f"{type(ex).__name__}: {ex}"[:200]}
    return None


def _verbindingen():
    try:
        from v2 import kern as k2
        c = k2.db()
        try:
            c1 = k2.v1()
        except Exception:
            c1 = None
        return c, c1
    except Exception:
        return None, None


# ---------------------------------------------------------------- voorstellen
def voorstel_maak(data, naam="bijsturing.json", door=None):
    ruw = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
    r = lees(data)
    w = _w()
    c, c1 = _verbindingen()
    try:
        for x in r["wijzigingen"]:
            x["oud"] = oud_van(x)
            x["verschil"] = verschil(x["oud"], x["nieuw"])
            x["impact"] = impact(x, c, c1) if x["status"] == "open" else None
    finally:
        for cc in (c, c1):
            try:
                cc and cc.close()
            except Exception:
                pass
    wc = w.verbind()
    try:
        with w.transactie(wc):
            n = wc.execute("SELECT COUNT(*) FROM bijsturing").fetchone()[0] + 1
            vid = f"b-{n:03d}"
            while wc.execute("SELECT 1 FROM bijsturing WHERE id=?", (vid,)).fetchone():
                n += 1
                vid = f"b-{n:03d}"
            sha = hashlib.sha256(ruw.encode("utf-8")).hexdigest()
            samen = {"n": len(r["wijzigingen"]), "ongeldig": len(r["fouten"]), "export": r.get("export"),
                     "per_soort": {s: sum(1 for x in r["wijzigingen"] if x["soort"] == s) for s in SOORT.values()}}
            wc.execute("INSERT INTO bijsturing(id, ts, naam, sha256, status, door, samenvatting, ruw) VALUES(?,?,?,?,?,?,?,?)",
                       (vid, w.nu(), (naam or "bijsturing.json")[:120], sha, "open", door, w.js(samen), ruw[:1_000_000]))
            for x in r["wijzigingen"]:
                wc.execute("INSERT INTO wijziging(id, voorstel, volgnr, soort, sleutel, oud, nieuw, reason, expected_improvement, confidence, impact,"
                           " status, fout) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (f"{vid}.{x['volgnr']}", vid, x["volgnr"], x["soort"], x["sleutel"], w.js(x["oud"]), w.js(x["nieuw"]), x.get("reason"),
                            x.get("expected_improvement"), x.get("confidence"), w.js({"verschil": x["verschil"], "impact": x["impact"]}),
                            x["status"], x.get("fout")))
            w.beslis_log(wc, "bijsturing", vid, "import", ip=door, data=samen)
    finally:
        wc.close()
    return {"ok": True, "id": vid, "n": len(r["wijzigingen"]), "ongeldig": len(r["fouten"]),
            "fouten": [{"volgnr": x["volgnr"], "soort": x["soort"], "sleutel": x["sleutel"], "fout": x["fout"]} for x in r["fouten"]]}


def _wijzigingen(wc, vid):
    w = _w()
    uit = []
    for r in wc.execute("SELECT * FROM wijziging WHERE voorstel=? ORDER BY volgnr", (vid,)):
        d = dict(r)
        d["oud"], d["nieuw"] = w.uit_js(d["oud"]), w.uit_js(d["nieuw"])
        imp = w.uit_js(d.pop("impact"), {}) or {}
        d["verschil"], d["impact"] = imp.get("verschil"), imp.get("impact")
        uit.append(d)
    return uit


def beslis(vid, besluiten, door=None, reden=None):
    w = _w()
    wc = w.verbind()
    try:
        with w.transactie(wc):
            r = wc.execute("SELECT status FROM bijsturing WHERE id=?", (vid,)).fetchone()
            if not r:
                raise ValueError("voorstel niet gevonden")
            if r["status"] not in ("open", "deels"):
                raise ValueError(f"voorstel is al {r['status']}")
            n = 0
            for wid, b in (besluiten or {}).items():
                if b not in ("goedgekeurd", "geweigerd", "open"):
                    raise ValueError("besluit moet goedgekeurd, geweigerd of open zijn")
                n += wc.execute("UPDATE wijziging SET status=?, ts_beslist=?, door=? WHERE id=? AND voorstel=? AND status IN ('open','goedgekeurd','geweigerd')",
                                (b, w.nu(), door, wid, vid)).rowcount
                w.beslis_log(wc, "wijziging", wid, b, ip=door, reden=reden)
        return {"ok": True, "n": n}
    finally:
        wc.close()


def nieuwe_overlay(huidig, wijzigingen):
    """De overlay na het toepassen van (goedgekeurde) wijzigingen op de huidige overlay."""
    ov = copy.deepcopy(huidig or {})
    for k in ("versie", "ts", "_vorige_kennis_aan"):
        ov.pop(k, None)
    for x in wijzigingen:
        s, k, n = x["soort"], x["sleutel"], x["nieuw"]
        if s == "drempel":
            d = ov.setdefault("drempels", {})
            d.pop(k, None) if n is None else d.__setitem__(k, n)
        elif s == "gewicht":
            soort, *rest = k.split(".")
            g = ov.setdefault("gewichten", {}).setdefault(soort, {})
            if soort == "REL":
                (g.setdefault(rest[0], {}).pop(rest[1], None) if n is None else g.setdefault(rest[0], {}).__setitem__(rest[1], n))
            else:
                g.pop(rest[0], None) if n is None else g.__setitem__(rest[0], n)
        elif s == "promptfragment":
            f = ov.setdefault("fragmenten", {})
            f.pop(k, None) if not n else f.__setitem__(k, n)
        elif s == "poortwachter":
            pw = [r for r in (ov.get("poortwachter") or []) if r.get("id") != k]
            if n:
                pw.append(n)
            ov["poortwachter"] = pw
        elif s == "kennisregel":
            if (n or {}).get("ingebouwd"):
                orig = ov.setdefault("kennis_aan_orig", {})
                if k not in orig:
                    oud = x.get("oud") or {}
                    orig[k] = bool(oud.get("aan", True))
                ov.setdefault("kennis_aan", {})[k] = bool(n.get("aan"))
            else:
                ov.setdefault("kennis", {})[k] = {kk: vv for kk, vv in (n or {}).items() if kk != "id"}
        elif s == "normaal":
            nm = [r for r in (ov.get("normaal") or []) if bs._nsleutel(r) != k]
            nm.append(n)
            ov["normaal"] = nm
    return ov


def toepassen(vid, door=None, reden=None):
    w = _w()
    wc = w.verbind()
    try:
        r = wc.execute("SELECT * FROM bijsturing WHERE id=?", (vid,)).fetchone()
        if not r:
            raise ValueError("voorstel niet gevonden")
        if r["status"] not in ("open", "deels"):
            raise ValueError(f"voorstel is al {r['status']}")
        alle = _wijzigingen(wc, vid)
    finally:
        wc.close()
    gk = [x for x in alle if x["status"] == "goedgekeurd"]
    if not gk:
        raise ValueError("geen goedgekeurde wijzigingen")
    v = bs.volgende_versie()
    ov = nieuwe_overlay(bs.actief(vers=True), gk)
    doc = {"voorstel": vid, "wijzigingen": [{k: x.get(k) for k in ("id", "soort", "sleutel", "oud", "nieuw", "reason", "expected_improvement",
                                                                     "confidence")} for x in gk]}
    res = bs.activeer(ov, v, "import", door=door, reden=reden, voorstel=vid, basis=bs.versie() or "v000", bijsturing_doc=doc, n=len(gk))
    wc = w.verbind()
    try:
        with w.transactie(wc):
            for x in gk:
                wc.execute("UPDATE wijziging SET status='toegepast', versie=? WHERE id=?", (v, x["id"]))
            rest = sum(1 for x in alle if x["status"] in ("open",))
            wc.execute("UPDATE bijsturing SET status=?, versie=? WHERE id=?", ("deels" if rest else "toegepast", v, vid))
            w.beslis_log(wc, "bijsturing", vid, "toegepast", ip=door, reden=reden, data={"versie": v, "n": len(gk)})
    finally:
        wc.close()
    return {"ok": True, "versie": v, "n": len(gk), "db": res.get("db")}


def terugdraaien(doel, door=None, reden=None):
    if not re.fullmatch(r"v\d{3,}", doel or ""):
        raise ValueError("ongeldige versie")
    huidig = bs.versie() or "v000"
    res = bs.terug_naar(doel, door=door, reden=reden)
    w = _w()
    wc = w.verbind()
    try:
        with w.transactie(wc):
            na = [m["versie"] for m in bs.versies() if bs._vnr(m.get("versie")) > bs._vnr(doel) and m.get("versie") != res["versie"]]
            for v in na:
                wc.execute("UPDATE wijziging SET status='teruggedraaid' WHERE versie=? AND status='toegepast'", (v,))
            w.beslis_log(wc, "bijsturing", doel, "terugdraaien", ip=door, reden=reden, data={"van": huidig, "nieuw": res["versie"]})
    finally:
        wc.close()
    return {"ok": True, "versie": res["versie"], "terug_naar": doel}


# ---------------------------------------------------------------- web (via ext42 → v2/web.registreer)
def _ip(req):
    try:
        from . import web
        return web.bron_ip(req)
    except Exception:
        try:
            return req.client.host
        except Exception:
            return None


def web_lijst(req, body):
    w = _w()
    wc = w.verbind()
    try:
        vs = []
        for r in wc.execute("SELECT id, ts, naam, status, door, versie, samenvatting FROM bijsturing ORDER BY ts DESC LIMIT 50"):
            d = dict(r)
            d["samenvatting"] = w.uit_js(d["samenvatting"], {})
            d["open"] = wc.execute("SELECT COUNT(*) FROM wijziging WHERE voorstel=? AND status='open'", (d["id"],)).fetchone()[0]
            vs.append(d)
        log = [dict(r) for r in wc.execute("SELECT ts, soort, sleutel, actie, ip, reden FROM beslislog WHERE soort IN ('bijsturing','wijziging')"
                                            " ORDER BY ts DESC LIMIT 100")]
    finally:
        wc.close()
    return {"voorstellen": vs, "actief": web_bijsturing(req, body), "versies": bs.versies(), "geschiedenis": log}


def web_voorstel(req, body):
    vid = req.query_params.get("id") or ""
    if not vid:
        return {}
    if not re.fullmatch(r"b-\d{3,}", vid):
        raise ValueError("ongeldig voorstel-id")
    w = _w()
    wc = w.verbind()
    try:
        r = wc.execute("SELECT id, ts, naam, status, door, versie, samenvatting FROM bijsturing WHERE id=?", (vid,)).fetchone()
        if not r:
            raise ValueError("voorstel niet gevonden")
        d = dict(r)
        d["samenvatting"] = w.uit_js(d["samenvatting"], {})
        return {"voorstel": d, "wijzigingen": _wijzigingen(wc, vid)}
    finally:
        wc.close()


def web_import(req, body):
    bron = body.get("bijsturing")
    if bron is None:
        bron = body.get("tekst")
    if bron is None or bron == "":
        raise ValueError("geef bijsturing (object) of tekst (JSON)")
    return voorstel_maak(bron, naam=str(body.get("naam") or "bijsturing.json"), door=_ip(req))


def web_beslis(req, body):
    vid = str(body.get("id") or "")
    if not re.fullmatch(r"b-\d{3,}", vid):
        raise ValueError("ongeldig voorstel-id")
    b = body.get("besluiten")
    if not isinstance(b, dict) or not b:
        raise ValueError("besluiten ontbreken")
    return beslis(vid, b, door=_ip(req), reden=str(body.get("reden") or "")[:500])


def web_toepassen(req, body):
    vid = str(body.get("id") or "")
    if not re.fullmatch(r"b-\d{3,}", vid):
        raise ValueError("ongeldig voorstel-id")
    return toepassen(vid, door=_ip(req), reden=str(body.get("reden") or "")[:500])


def web_terug(req, body):
    return terugdraaien(str(body.get("versie") or ""), door=_ip(req), reden=str(body.get("reden") or "")[:500])


def web_bijsturing(req, body):
    ov = bs.actief()
    return {"versie": ov.get("versie") or "v000", "ts": ov.get("ts"), "drempels": ov.get("drempels") or {}, "gewichten": ov.get("gewichten") or {},
            "fragmenten": {k: len(v or "") for k, v in (ov.get("fragmenten") or {}).items()}, "poortwachter": len(ov.get("poortwachter") or []),
            "kennis": len(ov.get("kennis") or {}) + len(ov.get("kennis_aan") or {}), "normaal": len(ov.get("normaal") or []),
            "n": sum(len(ov.get(k) or {}) for k in ("drempels", "fragmenten", "kennis", "kennis_aan", "normaal", "poortwachter"))
                 + sum(len(v) if isinstance(v, dict) else 0 for v in (ov.get("gewichten") or {}).values())}


# ---------------------------------------------------------------- CLI
def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        from v2 import kern as k2
        k2.env_laden()
    except Exception:
        pass
    if "--lijst" in argv:
        print(json.dumps({"actief": bs.versie() or "v000", "versies": bs.versies()}, ensure_ascii=False, indent=1))
        return 0
    if "--terug" in argv:
        v = argv[argv.index("--terug") + 1]
        print(json.dumps(terugdraaien(v, door="cli", reden="cli"), ensure_ascii=False))
        return 0
    bestanden = [a for a in argv if not a.startswith("--")]
    if not bestanden:
        print("gebruik: python -m kern.import_bijsturing BESTAND [--toepassen --ja] | --lijst | --terug vNNN", file=sys.stderr)
        return 1
    with open(bestanden[0], encoding="utf-8") as f:
        tekst = f.read()
    r = voorstel_maak(tekst, naam=os.path.basename(bestanden[0]), door="cli")
    print(json.dumps(r, ensure_ascii=False, indent=1))
    if "--toepassen" in argv:
        if "--ja" not in argv:
            print("voeg --ja toe om echt toe te passen", file=sys.stderr)
            return 1
        w = _w()
        wc = w.verbind()
        try:
            ids = [x["id"] for x in wc.execute("SELECT id FROM wijziging WHERE voorstel=? AND status='open'", (r["id"],))]
        finally:
            wc.close()
        if ids:
            beslis(r["id"], {i: "goedgekeurd" for i in ids}, door="cli", reden="cli --toepassen")
            print(json.dumps(toepassen(r["id"], door="cli", reden="cli --toepassen"), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
