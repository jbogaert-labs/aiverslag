# kern/bijsturing.py — de geversioneerde bijsturingslaag (ext42). Eén bron van waarheid: AIV_DATA/bijsturing/actief.json
# (de actieve overlay) met een onveranderlijke kopie per versie in AIV_DATA/config_versions/vNNN/ (v000 = geen bijsturing).
# Wat een overlay bijstuurt:
#   drempels    → os.environ (kern.E/v2.kern.E lezen ze per oproep; importconstanten bij de volgende processtart)
#   gewichten   → v3.bewijs: REL[groep][fam], DET_FAM[soort] (gewicht), CLAIMS[claim] (prior) — vanaf de originelen
#   fragmenten  → v2/aikoppel._extra: een kort promptfragment per rol, achteraan de prompt
#   poortwachter→ ext34: gestructureerde regels die alleen DEMPEN (niet melden, maximumscore, wachten)
#   kennis      → inzicht.db kennis/kennis_stat (beheerde regels met id 'bs-…', ingebouwde aan/uit met de oude stand)
#   normaal     → verslag2.db normaal (beheerde regels met reden '[bijsturing vNNN] …')
# Een versie activeren = overlay schrijven + de beheerde kennis-/normaalregels in de databanken gelijk zetten (verzoenen):
# dat maakt terugdraaien naar elke eerdere versie (ook v000) exact en herhaalbaar.
import os, re, sys, json, time, copy, ipaddress, threading

from . import OPSLAG, E, vroeg  # noqa: F401

DREMPELS = {
    "V3_HOOG_PRIO": (float, 4.0, 8.0), "V3_MIDDEN_PRIO": (float, 1.5, 4.5), "V3_SIGNAAL_PRIO": (float, 1.0, 4.0),
    "V3_INCIDENT_PRIO": (float, 2.0, 6.0), "V3_INCIDENT_VERTROUWEN": (float, 2.0, 7.0), "V3_TOEGANG_PRIO": (float, 3.0, 7.0),
    "V3_VERHAAL_PRIO": (float, 2.0, 8.0), "V3_DGA_GRENS": (float, 0.40, 0.90), "V3_DGA_MIN": (int, 3, 20), "V3_NX_MIN": (int, 10, 200),
    "V3_TUNNEL_UNIEK": (int, 50, 1000), "V3_SCAN_UIT": (int, 10, 200), "V3_EXFIL_MB": (int, 10, 1000), "V4_EPSS_GRENS": (float, 0.05, 0.90),
    "V4_SPOOF_MIN": (int, 2, 20), "V4_ARP_FLAP": (int, 2, 10), "V4_KEV_DAGEN": (int, 7, 120), "V4_LEK_DAGEN": (int, 30, 365),
    "MELD_MIN_SCORE": (int, 7, 10), "MELD_MAX_DAG": (int, 0, 3), "MELD_DEDUP_DAGEN": (int, 1, 30), "MELD_HERBEKIJK_U": (int, 1, 48),
    "TRIAGE_SUPPRESS_H": (int, 1, 72), "V5_ANALIST_PRIO": (float, 2.0, 8.0),
}
# standaardwaarden zoals de code ze gebruikt als de optie niet gezet is (voor de diff 'oud → nieuw' en de wat-als-berekening)
STANDAARD = {
    "V3_HOOG_PRIO": 5.6, "V3_MIDDEN_PRIO": 2.5, "V3_SIGNAAL_PRIO": 2.0, "V3_INCIDENT_PRIO": 3.0, "V3_INCIDENT_VERTROUWEN": 4.0,
    "V3_TOEGANG_PRIO": 4.5, "V3_VERHAAL_PRIO": 4.0, "V3_DGA_GRENS": 0.62, "V3_DGA_MIN": 6, "V3_NX_MIN": 25, "V3_TUNNEL_UNIEK": 150,
    "V3_SCAN_UIT": 40, "V3_EXFIL_MB": 50, "V4_EPSS_GRENS": 0.3, "V4_SPOOF_MIN": 5, "V4_ARP_FLAP": 3, "V4_KEV_DAGEN": 30, "V4_LEK_DAGEN": 120,
    "MELD_MIN_SCORE": 8, "MELD_MAX_DAG": 1, "MELD_DEDUP_DAGEN": 7, "MELD_HERBEKIJK_U": 12, "TRIAGE_SUPPRESS_H": 24, "V5_ANALIST_PRIO": 6.0,
}


def drempel_nu(k):
    """De huidige waarde van een bij te sturen drempel als getal (env/overlay, anders de standaard van de code)."""
    t = DREMPELS.get(k, (float,))[0]
    v = E(k, None)
    try:
        return t(float(v)) if v not in (None, "") else STANDAARD.get(k)
    except (TypeError, ValueError):
        return STANDAARD.get(k)


ROLLEN = ("samenvatting", "onderzoek", "chat", "jacht", "triage", "categorie", "poortwachter", "v3", "analist")
GEWICHT_GRENZEN = {"REL": (0.0, 1.5), "DET_FAM": (0.0, 4.0), "PRIOR": (-4.0, 3.0)}
ALTIJD_SLEUTELS = ("av:found", "hyp:")
NOOIT_REGELS = ("virus", "valstrik")
PW_ACTIES = re.compile(r"^(niet_melden|score_max:[0-9]|wacht_min:(\d{2,4}))$")

_CACHE = {"mtime": None, "data": {}, "t": 0.0}
_LOCK = threading.RLock()


def map_():
    p = os.path.join(OPSLAG, "bijsturing")
    os.makedirs(p, exist_ok=True)
    return p


def versies_map():
    p = os.path.join(OPSLAG, "config_versions")
    os.makedirs(p, mode=0o750, exist_ok=True)
    return p


def actief_pad():
    return os.path.join(OPSLAG, "bijsturing", "actief.json")


def actief(vers=False):
    """De actieve overlay (dict), gecachet op mtime (hoogstens 1×/s gecontroleerd)."""
    nu = time.time()
    with _LOCK:
        if not vers and nu - _CACHE["t"] < 1.0:
            return _CACHE["data"]
        _CACHE["t"] = nu
        try:
            m = os.stat(actief_pad()).st_mtime
        except OSError:
            _CACHE.update(mtime=None, data={})
            return {}
        if m != _CACHE["mtime"]:
            try:
                with open(actief_pad(), encoding="utf-8") as f:
                    _CACHE["data"] = json.load(f) or {}
            except (OSError, ValueError):
                _CACHE["data"] = {}
            _CACHE["mtime"] = m
        return _CACHE["data"]


def versie():
    return (actief() or {}).get("versie")


def whitelist():
    try:
        from v3 import bewijs as bw
        fams, groepen, claims, soorten = sorted(bw.FAM), sorted({v[3] for v in bw.CLAIMS.values()}), sorted(bw.CLAIMS), sorted(bw.DET_FAM)
    except Exception:
        fams = groepen = claims = soorten = []
    return {"drempels": {k: {"type": t.__name__, "min": a, "max": b} for k, (t, a, b) in DREMPELS.items()}, "rollen": list(ROLLEN),
            "gewichten": {"REL.<groep>.<fam>": GEWICHT_GRENZEN["REL"], "DET_FAM.<soort>": GEWICHT_GRENZEN["DET_FAM"],
                          "PRIOR.<claim>": GEWICHT_GRENZEN["PRIOR"]},
            "groepen": groepen, "families": fams, "claims": claims, "detectiesoorten": soorten,
            "poortwachter_acties": ["niet_melden", "score_max:<0-9>", "wacht_min:<10-1440>"]}


# ---------------------------------------------------------------- overlay schrijven
def schrijf_overlay(overlay):
    p = actief_pad()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    tmp = p + f".tmp{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(overlay, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, p)
    with _LOCK:
        _CACHE.update(mtime=None, t=0.0)
    try:
        from . import _bijsturing_env
        _bijsturing_env(forceer=True)
    except Exception:
        pass
    pas_bewijs_toe()


# ---------------------------------------------------------------- bewijsgewichten
def pas_bewijs_toe(mod=None):
    """Zet REL/DET_FAM/CLAIMS-priors van v3.bewijs op origineel + overlay. Idempotent; alleen als de versie wijzigde."""
    mod = mod or sys.modules.get("v3.bewijs")
    if mod is None:
        return False
    ov = actief()
    sleutel = (ov.get("versie"), json.dumps(ov.get("gewichten") or {}, sort_keys=True))
    if getattr(mod, "_AIV_BS", None) == sleutel:
        return False
    if not hasattr(mod, "_AIV_ORIG"):
        mod._AIV_ORIG = {"REL": copy.deepcopy(mod.REL), "DET_FAM": copy.deepcopy(mod.DET_FAM), "CLAIMS": copy.deepcopy(mod.CLAIMS)}
    o = mod._AIV_ORIG
    rel, det, claims = copy.deepcopy(o["REL"]), copy.deepcopy(o["DET_FAM"]), copy.deepcopy(o["CLAIMS"])
    g = ov.get("gewichten") or {}
    for grp, d in (g.get("REL") or {}).items():
        for fam, w in (d or {}).items():
            rel.setdefault(grp, {})[fam] = float(w)
    for soort, w in (g.get("DET_FAM") or {}).items():
        fam = (det.get(soort) or ("pf", 1.0))[0]
        det[soort] = (fam, float(w))
    for claim, p in (g.get("PRIOR") or {}).items():
        if claim in claims:
            lbl, e, _, grp = claims[claim]
            claims[claim] = (lbl, e, float(p), grp)
    mod.REL.clear()
    mod.REL.update(rel)
    mod.DET_FAM.clear()
    mod.DET_FAM.update(det)
    mod.CLAIMS.clear()
    mod.CLAIMS.update(claims)
    mod._AIV_BS = sleutel
    return True


# ---------------------------------------------------------------- promptfragmenten
def fragment(rol):
    if not rol:
        return ""
    ov = actief()
    t = ((ov.get("fragmenten") or {}).get(rol) or "").strip()
    if not t:
        return ""
    try:
        mx = int(float(E("V5_FRAGMENT_MAX_TEKENS", 600) or 600))
    except ValueError:
        mx = 600
    return f"\n\nBIJSTURING {ov.get('versie') or ''} (beheerder, rol {rol}):\n{t[:mx]}\n"


# ---------------------------------------------------------------- poortwachter
def poortwachter_regels(nu=None):
    nu = nu or time.time()
    uit = []
    for r in (actief().get("poortwachter") or []):
        try:
            if time.mktime(time.strptime(r.get("verloopt") or "1970-01-01", "%Y-%m-%d")) + 86400 < nu:
                continue
        except ValueError:
            continue
        uit.append(r)
    return uit


def _ips(t):
    return re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", t or "")


def _voorwaarden(wanneer):
    """Alleen echte voorwaarden: niet-lege lijsten zonder lege waarden, tekst van ≥ 3 tekens, netwerken niet breder dan /16 of /48."""
    uit = {}
    for k, v in (wanneer or {}).items() if isinstance(wanneer, dict) else ():
        if isinstance(v, list):
            v = [str(x).strip() for x in v if str(x).strip()]
            if k == "ip":
                goed = []
                for n in v:
                    try:
                        net = ipaddress.ip_network(n, strict=False)
                    except ValueError:
                        continue
                    if net.prefixlen >= (16 if net.version == 4 else 48):
                        goed.append(n)
                v = goed
            if v:
                uit[k] = v
        elif isinstance(v, str) and len(v.strip()) >= 3:
            uit[k] = v.strip()
    return uit


def regel_raakt(regel, x):
    """Raakt poortwachterregel `regel` kandidaat x ({regel, key, titel, uitleg})? Alle opgegeven voorwaarden moeten kloppen."""
    w = _voorwaarden(regel.get("wanneer"))
    key, rid = str(x.get("key") or ""), str(x.get("regel") or "")
    if key.startswith(ALTIJD_SLEUTELS) or rid in NOOIT_REGELS:
        return False
    if not w:
        return False                                   # zonder één echte voorwaarde dempt een regel nooit (ook niet als de overlay geknoeid is)
    if w.get("regel") and rid not in w["regel"]:
        return False
    if w.get("key_prefix") and not any(key.startswith(p) for p in w["key_prefix"]):
        return False
    if w.get("titel_bevat") and str(w["titel_bevat"]).lower() not in str(x.get("titel") or "").lower():
        return False
    if w.get("ip"):
        netten = []
        for n in w["ip"]:
            try:
                netten.append(ipaddress.ip_network(n, strict=False))
            except ValueError:
                pass
        ips = _ips(f"{key} {x.get('titel') or ''} {x.get('uitleg') or ''}")
        if not any(ipaddress.ip_address(i) in n for i in ips for n in netten if _geldig(i)):
            return False
    return True


def _geldig(i):
    try:
        ipaddress.ip_address(i)
        return True
    except ValueError:
        return False


def _tel_hit(rid):
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=3)
        try:
            with werkdb.transactie(c):
                h = werkdb.meta_lees(c, "pw_regel_hits", {}) or {}
                h[rid] = h.get(rid, 0) + 1
                werkdb.meta_zet(c, "pw_regel_hits", h)
        finally:
            c.close()
    except Exception:
        pass


def installeer_poortwachter(ext34):
    """Omwikkelt ext34.prefilter (niet_melden, wacht_min) en ext34.poortwachter_ai (score_max). Idempotent."""
    if getattr(ext34, "_aiv_bijsturing", False):
        return False
    orig_pf, orig_ai = ext34.prefilter, ext34.poortwachter_ai

    def prefilter(c, cands):
        keep, drop = orig_pf(c, cands)
        regels = poortwachter_regels()
        if not regels:
            return keep, drop
        nu, houden = time.time(), []
        for x in keep:
            reden = None
            for r in regels:
                if not regel_raakt(r, x):
                    continue
                a = r.get("actie") or ""
                if a == "niet_melden":
                    reden = f"bijsturing:{r.get('id')} (niet melden)"
                elif a.startswith("wacht_min:"):
                    fs = ext34.first_seen(c, x.get("cat"), x.get("key")) or nu
                    if nu - fs < int(a.split(":")[1]) * 60:
                        reden = f"nog geen {a.split(':')[1]} min (bijsturing:{r.get('id')})"
                if reden:
                    _tel_hit(r.get("id"))
                    break
            if reden:
                drop.append((x, reden))
            else:
                houden.append(x)
        return houden, drop

    def poortwachter_ai(c, cands):
        v = orig_ai(c, cands)
        regels = [r for r in poortwachter_regels() if str(r.get("actie") or "").startswith("score_max:")]
        if not regels or not isinstance(v, dict):
            return v
        plafond = []
        for x in cands[:8]:
            caps = [int(r["actie"].split(":")[1]) for r in regels if regel_raakt(r, x)]
            if not caps:
                return v                                  # één kandidaat zonder regel: niets dempen
            plafond.append(max(caps))
        cap = max(plafond) if plafond else None
        if cap is not None and int(v.get("score") or 0) > cap:
            v = dict(v, score=cap, reden=f"{v.get('reden') or ''} (bijsturing: maximaal {cap})"[:200])
            for r in regels:
                _tel_hit(r.get("id"))
        return v
    ext34.prefilter, ext34.poortwachter_ai = prefilter, poortwachter_ai
    ext34._aiv_bijsturing = True
    return True


# ---------------------------------------------------------------- versies
def _vnr(v):
    m = re.fullmatch(r"v(\d{3,})", v or "")
    return int(m.group(1)) if m else -1


def versies():
    """Alle versies (nieuwste eerst) met meta."""
    uit = []
    for n in os.listdir(versies_map()):
        if _vnr(n) < 0:
            continue
        try:
            with open(os.path.join(versies_map(), n, "meta.json"), encoding="utf-8") as f:
                m = json.load(f)
        except (OSError, ValueError):
            m = {"versie": n}
        uit.append(m)
    act = versie() or "v000"
    for m in uit:
        m["actief"] = m.get("versie") == act
    return sorted(uit, key=lambda m: -_vnr(m.get("versie")))


def volgende_versie():
    n = max([_vnr(m.get("versie")) for m in versies()] + [0])
    return f"v{n + 1:03d}"


def overlay_van(v):
    if v in (None, "", "v000"):
        return {}
    p = os.path.join(versies_map(), v, "overlay.json")
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def _schrijf_versie(v, meta, bijsturing, overlay, db):
    d = os.path.join(versies_map(), v)
    os.makedirs(d, mode=0o750)
    for naam, inhoud in (("meta.json", meta), ("bijsturing.json", bijsturing), ("overlay.json", overlay), ("db.json", db)):
        p = os.path.join(d, naam)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(inhoud, f, ensure_ascii=False, indent=1, sort_keys=True)


# ---------------------------------------------------------------- databanken gelijk zetten (kennis, normaal)
def _kennis_db():
    from v2 import kern as k2
    return k2.db()


def _v1_rw():
    import sqlite3
    from v2 import kern as k2
    if not os.path.exists(k2.DB1):
        return None
    c = sqlite3.connect(k2.DB1, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=30000")
    return c


NORMAAL_TAG = "[bijsturing "


def verzoen(overlay, versie_naam):
    """Zet de beheerde kennis- en normaalregels gelijk aan de overlay. Geeft {'kennis': {...}, 'normaal': {...}}."""
    uit = {"kennis": {"gezet": [], "weg": [], "aan": {}}, "normaal": {"toegevoegd": [], "weg": []}}
    kennis = overlay.get("kennis") or {}
    aan = overlay.get("kennis_aan") or {}
    orig = overlay.get("kennis_aan_orig") or {}
    c = _kennis_db()
    try:
        bestaand = {r["id"] for r in c.execute("SELECT id FROM kennis WHERE id LIKE 'bs-%'")}
        for rid in sorted(bestaand - set(kennis)):
            c.execute("DELETE FROM kennis WHERE id=?", (rid,))
            c.execute("DELETE FROM kennis_stat WHERE id=?", (rid,))
            uit["kennis"]["weg"].append(rid)
        ts = int(time.time())
        for rid, r in sorted(kennis.items()):
            c.execute("INSERT OR REPLACE INTO kennis(id, patroon, titel, uitleg, actie, ernst_max, richting, ts) VALUES(?,?,?,?,?,?,?,?)",
                      (rid, r.get("patroon"), r.get("titel"), r.get("uitleg", ""), r.get("actie", ""), r.get("ernst_max", ""), r.get("richting", ""), ts))
            c.execute("INSERT OR IGNORE INTO kennis_stat(id, aan) VALUES(?, 1)", (rid,))
            uit["kennis"]["gezet"].append(rid)
        # ingebouwde regels: beheerde aan/uit, anders terug naar de oorspronkelijke stand
        beheerd = set(aan) | set(orig)
        vorig = overlay.get("_vorige_kennis_aan") or {}
        for rid in sorted(beheerd | set(vorig)):
            if rid in aan:
                w = 1 if aan[rid] else 0
            elif rid in orig:
                w = 1 if orig[rid] else 0
            elif rid in vorig:                            # niet meer beheerd: terug naar de oorspronkelijke stand
                w = 1 if vorig[rid] else 0
            else:
                continue
            c.execute("INSERT INTO kennis_stat(id, aan) VALUES(?, ?) ON CONFLICT(id) DO UPDATE SET aan=excluded.aan", (rid, w))
            uit["kennis"]["aan"][rid] = w
        c.commit()
    finally:
        c.close()
    c1 = _v1_rw()
    if c1 is not None:
        try:
            c1.execute("CREATE TABLE IF NOT EXISTS normaal(id INTEGER PRIMARY KEY, ts INTEGER, cat TEXT, bereik TEXT, soort TEXT, ent TEXT, "
                       "sleutel TEXT, titel TEXT, reden TEXT, actie TEXT, hits INTEGER DEFAULT 0, last_hit INTEGER)")
            vrij = tuple(p.rstrip(":") for p in ALTIJD_SLEUTELS)
            gewenst = {_nsleutel(r): r for r in (overlay.get("normaal") or [])
                       if not str(r.get("sleutel") or "").startswith(vrij) and not str(r.get("soort") or "").startswith(vrij)}
            aanwezig = {}
            for r in c1.execute("SELECT * FROM normaal WHERE reden LIKE ?", (NORMAAL_TAG + "%",)):
                aanwezig.setdefault(_nsleutel(dict(r)), []).append(r["id"])
            for k, ids in aanwezig.items():
                houden = ids[:1] if k in gewenst else []
                for i in ids:
                    if i not in houden:
                        c1.execute("DELETE FROM normaal WHERE id=?", (i,))
                        uit["normaal"]["weg"].append(i)
            for k, r in gewenst.items():
                if k in aanwezig:
                    continue
                cur = c1.execute("INSERT INTO normaal(ts, cat, bereik, soort, ent, sleutel, titel, reden, actie) VALUES(?,?,?,?,?,?,?,?,?)",
                                 (int(time.time()), r.get("cat") or "", r.get("bereik"), r.get("soort") or "", r.get("ent") or "",
                                  r.get("sleutel") or "", r.get("titel") or "", f"{NORMAAL_TAG}{versie_naam}] {r.get('titel') or ''}"[:300],
                                  r.get("actie") or "laag"))
                uit["normaal"]["toegevoegd"].append(cur.lastrowid)
            c1.commit()
        finally:
            c1.close()
    return uit


def _nsleutel(r):
    return "|".join(str(r.get(k) or "") for k in ("bereik", "soort", "ent", "sleutel", "actie"))


def activeer(overlay, v, soort, door=None, reden=None, voorstel=None, basis=None, bijsturing_doc=None, n=0):
    """Schrijft versie v (map + werk.db), zet de databanken gelijk en maakt de overlay actief. Alles of niets."""
    vorige = copy.deepcopy(actief(vers=True))
    overlay = dict(overlay, versie=v, ts=int(time.time()))
    overlay["_vorige_kennis_aan"] = {**(vorige.get("kennis_aan") or {}), **(vorige.get("kennis_aan_orig") or {})}
    try:
        db = verzoen(overlay, v)
    except Exception:
        try:
            verzoen(vorige, vorige.get("versie") or "v000")
        except Exception:
            pass
        raise
    meta = {"versie": v, "ts": overlay["ts"], "soort": soort, "voorstel": voorstel, "basis": basis, "door": door, "reden": reden, "n": n}
    try:
        _schrijf_versie(v, meta, bijsturing_doc or {}, overlay, db)
        schrijf_overlay(overlay)
    except Exception:
        try:
            verzoen(vorige, vorige.get("versie") or "v000")
            schrijf_overlay(vorige) if vorige else _wis_overlay()
        except Exception:
            pass
        raise
    try:
        from . import werkdb
        c = werkdb.verbind()
        try:
            with werkdb.transactie(c):
                c.execute("UPDATE versie SET actief=0")
                c.execute("INSERT OR REPLACE INTO versie(versie, ts, soort, voorstel, basis, n, door, reden, actief) VALUES(?,?,?,?,?,?,?,?,1)",
                          (v, overlay["ts"], soort, voorstel, basis, n, door, reden))
        finally:
            c.close()
    except Exception:
        pass
    return {"versie": v, "db": db}


def _wis_overlay():
    try:
        os.remove(actief_pad())
    except OSError:
        pass
    with _LOCK:
        _CACHE.update(mtime=None, t=0.0, data={})
    try:
        from . import _bijsturing_env
        _bijsturing_env(forceer=True)
    except Exception:
        pass
    pas_bewijs_toe()


def terug_naar(doel, door=None, reden=None):
    """Maakt de stand van versie `doel` (v000 = geen bijsturing) actief als NIEUWE versie (soort terugdraaien)."""
    if doel != "v000" and not os.path.isdir(os.path.join(versies_map(), doel)):
        raise ValueError(f"versie {doel} bestaat niet")
    ov = copy.deepcopy(overlay_van(doel))
    for k in ("versie", "ts", "_vorige_kennis_aan"):
        ov.pop(k, None)
    v = volgende_versie()
    return activeer(ov, v, "terugdraaien", door=door, reden=reden, basis=doel, bijsturing_doc={"terug_naar": doel})
