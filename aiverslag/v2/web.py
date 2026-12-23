# v2/web.py — API voor 🔭 Inzicht (+ het script van het venster). Wordt ingehaakt via ext37.routes(app, guard).
#  - Beveiliging: dezelfde 'guard' als de andere extensies. Hoe guard gebruikt wordt (aanroep, Depends of decorator)
#    wordt afgeleid uit de broncode van de bestaande extensies; bij twijfel: aanroepen met het request.
#  - Schrijfacties (POST) vereisen bovendien de kop 'X-Inzicht: 1' (bescherming tegen CSRF vanaf andere sites).
#  - Alles is alleen-lezen t.o.v. v1; enkel inzicht.db wordt beschreven.
import os, re, sys, json, math, time, inspect, subprocess, shutil

from . import kern, topo as topomod, risico, gedrag, bloot, trend, digest, score, kennis, bevind, geo, stroom, aikoppel, feeds, context  # noqa: F401

UI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui.js")
GUARD_INFO = {"modus": "?", "bron": ""}


def _fastapi_params(guard):
    """Heeft guard parameters met FastAPI-standaardwaarden (Header/Cookie/Query/Depends)? Dan alleen als Depends bruikbaar."""
    try:
        from fastapi import params as fp
        soorten = tuple(c for c in (getattr(fp, n, None) for n in ("Param", "Body", "Form", "File", "Depends", "Security")) if isinstance(c, type))
        for p in inspect.signature(guard).parameters.values():
            if soorten and isinstance(p.default, soorten):
                return True
            if any(isinstance(m, soorten) for m in getattr(p.annotation, "__metadata__", ()) or ()):
                return True
    except Exception:
        return False
    return False


def _modus(guard):
    if guard is None:
        return "geen", "geen guard meegegeven"
    if _fastapi_params(guard):
        return "depends", "guard heeft FastAPI-parameters (Header/Cookie/Depends)"
    src = ""
    for n in ("ext35", "ext34", "ext33", "ext32", "ext31", "ext30", "ext29", "ext28", "ext27", "ext25", "ext24", "ext22", "ext21",
              "ext20", "ext19", "ext18", "ext17", "ext9", "ext8", "ext7", "ext6"):
        m = sys.modules.get(n)
        if m is None or not hasattr(m, "routes"):
            continue
        try:
            src += inspect.getsource(m.routes) + "\n"
        except (OSError, TypeError):
            continue
        if len(src) > 60000:
            break
    if src:
        if re.search(r"Depends\(\s*guard\s*\)", src):
            return "depends", "Depends(guard) in bestaande extensies"
        if re.search(r"^\s*@guard\b", src, re.M):
            return "decorator", "@guard in bestaande extensies"
        if re.search(r"\bguard\s*\(\s*\w+", src):
            return "call", "guard(request) in bestaande extensies"
    try:
        ps = list(inspect.signature(guard).parameters.values())
        if ps and ps[0].name in ("fn", "f", "func", "endpoint", "handler", "view"):
            return "decorator", "parameternaam"
    except (TypeError, ValueError):
        pass
    return "call", "standaard"


def _schoon(x):
    if isinstance(x, float):
        return None if (math.isnan(x) or math.isinf(x)) else round(x, 4)
    if isinstance(x, dict):
        return {str(k): _schoon(v) for k, v in x.items()}
    if isinstance(x, (list, tuple, set)):
        return [_schoon(v) for v in x]
    return x


def _q(req, k, d=None):
    v = req.query_params.get(k)
    return d if v in (None, "") else v


def _ip(req, body=None):
    ip = (body or {}).get("ip") if body else None
    ip = ip or _q(req, "ip", "")
    if not kern.is_ip(ip):
        raise ValueError("ongeldig IP-adres")
    return ip


def _status(c, c1=None):
    st = kern.mget(c, "taak_laatst") or {}
    r = c.execute("SELECT ts, states, totaal, flows, duur_ms, fout FROM steekproef ORDER BY ts DESC LIMIT 1").fetchone()
    ok = c.execute("SELECT ts FROM steekproef WHERE fout IS NULL ORDER BY ts DESC LIMIT 1").fetchone()
    eerste = kern.mget(c, "eerste_meting")
    meetdagen = round((kern.nu() - eerste) / 86400.0, 1) if eerste else 0
    return {"versie": kern.APPVERSIE, "taak": st, "meting": dict(r) if r else None, "laatste_goede_meting": ok[0] if ok else None,
            "eerste_meting": eerste, "meetdagen": meetdagen, "lerend": bool(eerste) and kern.nu() < stroom.leren_tot(c),
            "leer_dagen": kern.EI("INZ_LEER_DAGEN", 7), "geo": geo.status(), "guard": GUARD_INFO, "ai_web": aikoppel.stats(),
            "ai_run": kern.mget(c, "ai_laatste_run"), "feeds": feeds.aantal(), "nu": kern.nu(), "interval_min": stroom.interval_min()}


# ---------------------------------------------------------------- GET
def overzicht(req, body):
    with kern.verbindingen() as (c, c1):
        t = topomod.voor_web(c, c1)
        top = [x for x in risico.lijst(c, c1, t) if x["score"] >= 1][:5]
        v = digest.maak(c, c1, live=True)
        vt = [dict({k: x[k] for k in x if k != "reeks"}) for x in (kern.mget(c, "trend_laatst") or {}).get("items", [])
              if x.get("waarschuwing") or (x.get("eta_dagen") is not None and x["eta_dagen"] <= 60)][:6]
        b = kern.mget(c, "bloot_laatst") or {}
        return {"score": score.laatste(c), "top": top, "vandaag": {k: v[k] for k in ("samenvatting", "van", "tot")} |
                {"tellers": [{k: t_[k] for k in ("k", "label", "n", "ernst", "gem", "afwijkend")} for t_ in v["tellers"]]},
                "vooruitblik": vt, "bloot": {"items": len(b.get("items", [])), "vlaggen": sum(len(i.get("vlaggen", [])) for i in b.get("items", [])),
                                               "wijzigingen": b.get("wijzigingen", [])[:5], "wan": b.get("wan", [])},
                "terugkerend": bevind.terugkerend(c)[:5], "status": _status(c, c1)}


def toestellen(req, body):
    with kern.verbindingen() as (c, c1):
        t = topomod.voor_web(c, c1)
        lijst = risico.lijst(c, c1, t)
        p2p = stroom.p2p_toestellen(c)
        actief = {r[0] for r in c.execute("SELECT DISTINCT dev FROM dev_uur WHERE dag>=?", (kern.dag_plus(kern.dag(), -1),))}
        for x in lijst:
            x["p2p"] = x["p2p"] or x["ip"] in p2p
            x["actief"] = x["ip"] in actief
        return {"toestellen": lijst, "status": _status(c)}


def toestel(req, body):
    ip = _ip(req)
    with kern.verbindingen() as (c, c1):
        t = topomod.voor_web(c, c1)
        app = kern.apparaten(c1)
        r = c.execute("SELECT * FROM risico WHERE dev=?", (ip,)).fetchone()
        g = gedrag.voor_toestel(c, ip)
        patroon = re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?![\d])")
        bev = [dict(x) for x in c.execute("SELECT dag, cat, key, sev, ev, titel FROM bev WHERE dag>=? AND (key LIKE ? OR titel LIKE ?) "
                                          "ORDER BY dag DESC", (kern.dag_plus(kern.dag(), -30), f"%{ip}%", f"%{ip}%"))
               if patroon.search(x["key"] or "") or patroon.search(x["titel"] or "")]
        landen = [dict(x) | {"naam": geo.naam(x["land"]), "vlag": geo.vlag(x["land"])}
                  for x in c.execute("SELECT land, eerst, laatst, flows, dagen FROM dev_land WHERE dev=? ORDER BY flows DESC LIMIT 25", (ip,))]
        paren = [dict(x) | {"src_naam": kern.kortnaam(x["src"], app), "dst_naam": kern.kortnaam(x["dst"], app)}
                 for x in c.execute("SELECT * FROM paar WHERE src=? OR dst=? ORDER BY laatst DESC LIMIT 40", (ip, ip))]
        d = app.get(ip, {})
        return {"ip": ip, "naam": kern.kortnaam(ip, app), "info": d, "vlan": t.netnaam(ip),
                "risico": {"score": r["score"], "rang": r["rang"], "niveau": risico.niveau(r["score"]), "delen": json.loads(r["delen"] or "[]")} if r else None,
                "gedrag": g, "normaal": gedrag.normaal_profiel(c, ip), "reeks": gedrag.reeks(c, ip, 48), "risico_reeks": risico.reeks(c, ip, 30),
                "landen": landen, "asn": [dict(x) for x in c.execute("SELECT asn, naam, flows, eerst, laatst FROM dev_asn WHERE dev=? ORDER BY flows DESC LIMIT 15", (ip,))],
                "paren": paren, "dreiging": [dict(x) for x in c.execute("SELECT * FROM dreiging_contact WHERE dev=? ORDER BY laatst DESC LIMIT 20", (ip,))],
                "dns": [dict(x) for x in c.execute("SELECT server, soort, eerst, laatst, n FROM dns_ext WHERE dev=? ORDER BY n DESC", (ip,))],
                "bevindingen": bev[:60], "p2p": ip in stroom.p2p_toestellen(c),
                "gebeurtenissen": [dict(x) for x in c.execute("SELECT ts, soort, tekst FROM gebeurtenis WHERE data LIKE ? ORDER BY ts DESC LIMIT 20", (f'%"{ip}"%',))]}


def vandaag(req, body):
    with kern.verbindingen() as (c, c1):
        d = _q(req, "dag")
        if d:
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
                raise ValueError("ongeldige dag")
            res = digest.lees(c, d) or {"dag": d, "tellers": [], "samenvatting": "geen overzicht voor die dag"}
        else:
            res = digest.maak(c, c1, live=True)
        res["dagen"] = digest.dagen(c)
        return res


def landen(req, body):
    n = max(1, min(400, int(_q(req, "dagen", "7"))))
    met_p2p = _q(req, "p2p", "0") == "1"
    with kern.verbindingen() as (c, c1):
        app = kern.apparaten(c1)
        d0 = kern.dag_plus(kern.dag(), -(n - 1))
        out = {}
        p2p_aandeel = c.execute("SELECT SUM(CASE WHEN richting='uit_p2p' THEN flows ELSE 0 END)*1.0/MAX(1, SUM(flows)) FROM land_dag "
                                "WHERE dag>=? AND richting IN ('uit','uit_p2p')", (d0,)).fetchone()[0] or 0.0
        for richting, filt in (("uit", ("uit", "uit_p2p") if met_p2p else ("uit",)), ("in", ("in",))):
            rows = [dict(r) for r in c.execute("SELECT land, SUM(flows) AS flows, SUM(bytes) AS bytes, MAX(ips) AS ips FROM land_dag "
                                               f"WHERE dag>=? AND richting IN ({','.join('?' * len(filt))}) GROUP BY land ORDER BY flows DESC",
                                               (d0, *filt))]
            tot = sum(r["flows"] for r in rows) or 1
            totb = sum(r["bytes"] or 0 for r in rows) or 1
            out[richting] = [r | {"pct": round(100.0 * r["flows"] / tot, 2), "pct_bytes": round(100.0 * (r["bytes"] or 0) / totb, 2),
                                  "naam": geo.naam(r["land"]), "vlag": geo.vlag(r["land"])} for r in rows[:40]]
        nieuw = [dict(r) for r in c.execute("SELECT ts, soort, tekst, data FROM gebeurtenis WHERE soort IN ('land_nieuw','dev_land_nieuw') "
                                            "AND ts>=? ORDER BY ts DESC LIMIT 40", (kern.nu() - 30 * 86400,))]
        for x in nieuw:
            dd = json.loads(x.pop("data") or "{}")
            x["land"], x["vlag"] = dd.get("land"), geo.vlag(dd.get("land"))
        eerst = [dict(r) | {"naam": geo.naam(r["land"]), "vlag": geo.vlag(r["land"])}
                 for r in c.execute("SELECT land, eerst, laatst, flows FROM land_eerst ORDER BY eerst DESC LIMIT 15")]
        per_dev = {}
        for r in c.execute("SELECT dev, COUNT(*) AS n FROM dev_land WHERE laatst>=? GROUP BY dev ORDER BY n DESC LIMIT 12", (kern.nu() - n * 86400,)):
            per_dev[kern.kortnaam(r["dev"], app)] = r["n"]
        return {"dagen": n, "met_p2p": met_p2p, "p2p_aandeel": round(100.0 * p2p_aandeel, 1), "uit": out["uit"], "in": out["in"], "nieuw": nieuw, "recent_eerst": eerst, "landen_per_toestel": per_dev,
                "geo": geo.status(), "lerend": kern.nu() < stroom.leren_tot(c), "p2p": [kern.kortnaam(x, app) for x in stroom.p2p_toestellen(c)]}


def lateraal(req, body):
    with kern.verbindingen() as (c, c1):
        app = kern.apparaten(c1)
        rows = []
        for r in c.execute("SELECT * FROM paar ORDER BY CASE status WHEN 'nieuw' THEN 0 WHEN 'ok' THEN 2 ELSE 1 END, laatst DESC LIMIT 300"):
            x = dict(r)
            x["src_naam"], x["dst_naam"] = kern.kortnaam(x["src"], app), kern.kortnaam(x["dst"], app)
            x["gewicht"] = risico.POORT_GEWICHT.get(x["poort"], 1.0)
            rows.append(x)
        scans = [dict(r) for r in c.execute("SELECT ts, tekst FROM gebeurtenis WHERE soort='scan_intern' AND ts>=? ORDER BY ts DESC LIMIT 20",
                                            (kern.nu() - 30 * 86400,))]
        dns = [dict(r) | {"naam": kern.kortnaam(r["dev"], app)} for r in
               c.execute("SELECT dev, server, soort, SUM(n) AS n, MAX(laatst) AS laatst FROM dns_ext WHERE laatst>=? GROUP BY dev, server, soort "
                         "ORDER BY n DESC LIMIT 40", (kern.nu() - 7 * 86400,))]
        return {"paren": rows, "scans": scans, "dns": dns, "leren_tot": stroom.leren_tot(c), "lerend": kern.nu() < stroom.leren_tot(c)}


def blootstelling(req, body):
    with kern.verbindingen() as (c, c1):
        b = kern.mget(c, "bloot_laatst") or {}
        b["historiek"] = bloot.historiek(c)
        return b


def vooruitblik(req, body):
    with kern.verbindingen() as (c, c1):
        tr = kern.mget(c, "trend_laatst") or {"items": []}
        herst = [dict(r) for r in c.execute("SELECT ts, tekst FROM gebeurtenis WHERE soort='herstart' ORDER BY ts DESC LIMIT 15")]
        runs = [{"ts": r["ts"], "v": r["v"]} for r in c.execute("SELECT ts, v FROM meting WHERE m='v1.run_s' ORDER BY ts DESC LIMIT 48")][::-1]
        return {"items": tr.get("items", []), "ts": tr.get("ts"), "herstarts": herst, "runs": runs, "ai_run": kern.mget(c, "ai_laatste_run")}


def kennisbank(req, body):
    with kern.verbindingen() as (c, c1):
        return {"regels": [{k: v for k, v in r.items() if k != "_re"} for r in kennis.alle(c)], "eigen": kennis.eigen_lijst(c),
                "voorstellen": kennis.voorstellen(c, c1), "toepassing": kennis.toepassing(c, c1)[:60],
                "ai_web": aikoppel.stats(), "ai_run": kern.mget(c, "ai_laatste_run"),
                "terugkerend": bevind.terugkerend(c)[:20]}


def voorbeeld(req, body):
    """Wat de AI extra krijgt bij een gegeven tekst (vakkennis + gemeten context), zonder iets te tellen."""
    t = (_q(req, "tekst", "") or "")[:4000]
    context.vergeet_cache()
    return {"kennis": kennis.blok(t, tel=False), "context": context.blok(t)}


def kort(req, body):
    """Compact voor de app (widget/tegel) en de Zelftest."""
    with kern.verbindingen() as (c, c1):
        app = kern.apparaten(c1)
        sc = score.laatste(c) or {}
        top = c.execute("SELECT dev, score FROM risico ORDER BY rang LIMIT 1").fetchone()
        v = digest.maak(c, c1, live=True)
        uit = {"score": sc.get("score"), "gisteren": sc.get("gisteren"), "minpunten": [m["titel"] for m in sc.get("minpunten", [])[:3]],
               "top": {"ip": top["dev"], "naam": kern.kortnaam(top["dev"], app), "score": top["score"], "niveau": risico.niveau(top["score"])} if top else None,
               "vandaag": v["samenvatting"], "ts": kern.nu(), "laatste_meting": (_status(c) or {}).get("laatste_goede_meting"), "versie": kern.APPVERSIE}
        try:                               # v3: top-incidenten en oorzaken (voor een widget/tegel in de app)
            from v3 import web as w3
            uit.update(w3.kort_extra(c, c1))
        except ImportError:
            pass
        except Exception as ex:
            uit["v3_fout"] = repr(ex)[:120]
        return uit


def status(req, body):
    with kern.verbindingen() as (c, c1):
        s = _status(c, c1)
        t = topomod.voor_web(c, c1)
        s["topologie"] = t.info()
        s["tabellen"] = {n: c.execute(f"SELECT COUNT(*) FROM {n}").fetchone()[0] for n in
                         ("dev_uur", "land_dag", "paar", "bev", "meting", "gebeurtenis", "risico", "dreiging_contact", "in_bron")}
        return s


# ---------------------------------------------------------------- POST
def p_regel(req, body):
    with kern.verbindingen() as (c, c1):
        return {"ok": True, "id": kennis.regel_bewaar(c, body or {})}


def p_regel_aan(req, body):
    with kern.verbindingen() as (c, c1):
        kennis.regel_aan(c, str((body or {}).get("id") or ""), bool((body or {}).get("aan")))
        return {"ok": True}


def p_regel_weg(req, body):
    with kern.verbindingen() as (c, c1):
        kennis.regel_weg(c, str((body or {}).get("id") or ""))
        return {"ok": True}


def p_eigen(req, body):
    b = body or {}
    with kern.verbindingen() as (c, c1):
        return {"ok": True, "waarde": kennis.eigen_bewaar(c, b.get("waarde"), b.get("label"), b.get("soort") or "eigen")}


def p_eigen_weg(req, body):
    with kern.verbindingen() as (c, c1):
        kennis.eigen_weg(c, int((body or {}).get("id") or 0))
        return {"ok": True}


def p_paar_ok(req, body):
    b = body or {}
    if not (kern.is_ip(b.get("src", "")) and kern.is_ip(b.get("dst", ""))):
        raise ValueError("ongeldig paar")
    status_ = "ok" if b.get("ok", True) else "nieuw"
    with kern.verbindingen() as (c, c1):
        n = c.execute("UPDATE paar SET status=? WHERE src=? AND dst=? AND poort=? AND proto=?",
                      (status_, b["src"], b["dst"], int(b.get("poort") or 0), str(b.get("proto") or "tcp"))).rowcount
        c.commit()
        return {"ok": bool(n)}


def p_nu(req, body):
    with kern.verbindingen() as (c, c1):
        laatst = kern.mget(c, "nu_ts") or 0
        if kern.nu() - laatst < 60:
            return {"ok": False, "melding": "Er werd net al een meting gestart."}
        kern.mset(c, "nu_ts", kern.nu())
        c.commit()
    try:                                  # ext40: via kern.run (vlagbestand als de dienst als 'aiverslag' draait, anders systemctl)
        from kern import run as krun
        gestart = krun.start_inzicht()
    except ImportError:
        gestart = False
    if gestart:
        pass
    elif shutil.which("systemctl") and os.path.exists("/etc/systemd/system/aiverslag-inzicht.service") and os.geteuid() == 0:
        subprocess.Popen(["systemctl", "start", "--no-block", "aiverslag-inzicht.service"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        subprocess.Popen([sys.executable, "-m", "v2.taak"], cwd=kern.BASE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
    return {"ok": True, "melding": "Meting gestart; ververs over een halve minuut."}


GET = {"overzicht": overzicht, "toestellen": toestellen, "toestel": toestel, "vandaag": vandaag, "landen": landen, "lateraal": lateraal,
       "blootstelling": blootstelling, "vooruitblik": vooruitblik, "kennis": kennisbank, "kort": kort, "status": status, "voorbeeld": voorbeeld}
POST = {"kennis/regel": p_regel, "kennis/aan": p_regel_aan, "kennis/weg": p_regel_weg, "eigen": p_eigen, "eigen/weg": p_eigen_weg,
        "lateraal/ok": p_paar_ok, "nu": p_nu}


def ui_pad():
    """Het venster: v3/ui.js als v3 (ext38) geïnstalleerd is, anders v2/ui.js."""
    v3 = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "v3", "ui.js")
    return v3 if os.path.exists(v3) else UI


def registreer(app, guard, get, post):
    """Registreert API-routes onder /api/inzicht/ met dezelfde beveiliging (guard) als de andere extensies."""
    from fastapi import Request, Depends
    from fastapi.responses import Response
    from starlette.concurrency import run_in_threadpool
    from starlette.exceptions import HTTPException as StarletteHTTPException

    kern.env_laden()
    modus, bron = _modus(guard)
    GUARD_INFO.update(modus=modus, bron=bron)
    deps = [Depends(guard)] if modus == "depends" else None
    gelogd = {}

    def antwoord(x, code=200):
        return Response(json.dumps(_schoon(x), ensure_ascii=False, separators=(",", ":"), default=str), status_code=code,
                        media_type="application/json", headers={"Cache-Control": "no-store"})

    def log_weigering(request, status, detail):
        sleutel = (status, str(detail)[:60])
        if time.time() - gelogd.get(sleutel, 0) < 300:
            return
        gelogd[sleutel] = time.time()
        kern.log(f"guard weigert {request.url.path}: {status} {str(detail)[:120]!r}; koppen: {sorted(request.headers.keys())}")

    async def controle(request):
        if modus != "call" or guard is None:
            return None
        try:
            r = guard(request)
            if inspect.isawaitable(r):
                r = await r
        except StarletteHTTPException as ex:
            log_weigering(request, ex.status_code, ex.detail)
            raise
        if r is False:
            log_weigering(request, 403, "guard gaf False")
            return antwoord({"fout": "geen toegang (guard)"}, 403)
        if isinstance(r, Response):
            if r.status_code >= 400:
                log_weigering(request, r.status_code, "guard gaf een antwoord terug")
            return r
        return None

    def maak(fn, methode):
        async def handler(request: Request):
            weiger = await controle(request)
            if weiger is not None:
                return weiger
            body = None
            if methode == "POST":
                if request.headers.get("x-inzicht") != "1":
                    return antwoord({"fout": "kop X-Inzicht ontbreekt"}, 403)
                try:
                    body = await request.json()
                except Exception:
                    body = {}
                if not isinstance(body, dict):
                    body = {}
            try:
                return antwoord(await run_in_threadpool(fn, request, body))
            except ValueError as ex:
                return antwoord({"fout": str(ex)}, 400)
            except Exception as ex:
                kern.log("web", fn.__name__, repr(ex))
                try:                                        # ext66: ook in 🐞 Crashrapporten
                    from kern import crash
                    crash.noteer("web", ex, plek=f"{request.method} {request.url.path}")
                except Exception:
                    pass
                return antwoord({"fout": "interne fout (zie Crashrapporten)"}, 500)
        handler.__name__ = "inzicht_" + fn.__name__
        if modus == "decorator":
            handler = guard(handler)
        return handler

    for naam, fn in get.items():
        app.add_api_route(f"/api/inzicht/{naam}", maak(fn, "GET"), methods=["GET"], dependencies=deps, include_in_schema=False)
        # zelfde gegevens via POST: de browser stuurt dan een Origin-kop mee (voor een guard die daarop controleert)
        app.add_api_route(f"/api/inzicht/q/{naam}", maak(fn, "POST"), methods=["POST"], dependencies=deps, include_in_schema=False)
    for naam, fn in post.items():
        app.add_api_route(f"/api/inzicht/{naam}", maak(fn, "POST"), methods=["POST"], dependencies=deps, include_in_schema=False)
    return antwoord


def routes(app, guard):
    from fastapi import Request
    from fastapi.responses import Response

    antwoord = registreer(app, guard, GET, POST)

    async def script(request: Request):
        pad = ui_pad()
        try:
            st = os.stat(pad)
            etag = f'"{int(st.st_mtime)}-{st.st_size}"'
            if request.headers.get("if-none-match") == etag:
                return Response(status_code=304, headers={"ETag": etag})
            with open(pad, "rb") as f:
                return Response(f.read(), media_type="application/javascript; charset=utf-8",
                                headers={"Cache-Control": "no-cache", "ETag": etag})
        except OSError:
            return Response("/* inzicht: ui.js ontbreekt */", media_type="application/javascript", status_code=404)
    app.add_api_route("/inzicht.js", script, methods=["GET"], include_in_schema=False)

    async def ping(request: Request):
        """Zonder guard: bestaat de koppeling? (geen gegevens, alleen versie en guard-modus)"""
        return antwoord({"ok": True, "versie": kern.APPVERSIE, "guard": GUARD_INFO.get("modus"),
                         "v3": ui_pad() != UI})
    app.add_api_route("/api/inzicht/ping", ping, methods=["GET"], include_in_schema=False)
