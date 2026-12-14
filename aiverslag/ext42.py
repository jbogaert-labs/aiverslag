# ext42 — AI-verslag V5 fase 3: exportmodus en bijsturing, plus het gedeelde fundament van V5 (werk.db, takenwachtrij,
# werker, prestatiemetingen, AI-oproeplog). Inhaken: onderaan collect.py `ext42.install(...)` en onderaan app.py
# `ext42.routes(app, guard)`. Niets hier verandert een oordeel: export leest, de bijsturing wordt pas actief na goedkeuring.
import os, re, sys, json, time, threading

ROUTES = {"export": "kern.export.web:lijst", "export/status": "kern.export.web:status", "voorstellen": "kern.import_bijsturing:web_lijst",
          "voorstel": "kern.import_bijsturing:web_voorstel", "bijsturing": "kern.import_bijsturing:web_bijsturing", "werk": "ext42:werk"}
POSTS = {"export/maak": "kern.export.web:p_maak", "export/weg": "kern.export.web:p_weg", "export/uitzondering": "kern.export.web:p_uitzondering",
         "voorstellen/import": "kern.import_bijsturing:web_import", "voorstellen/beslis": "kern.import_bijsturing:web_beslis",
         "voorstellen/toepassen": "kern.import_bijsturing:web_toepassen", "voorstellen/terug": "kern.import_bijsturing:web_terug"}
_ST = {"web": False}


def log(*a):
    print("ext42:", *a, file=sys.stderr, flush=True)


def _fn(spec):
    import importlib
    mod, naam = spec.split(":")
    return getattr(importlib.import_module(mod), naam)


# ---------------------------------------------------------------- collect-proces (uurrun)
def install(C):
    if getattr(C, "_ext42", False):
        return
    C._ext42 = True
    try:
        from kern import meet, promptlog, hooks
        meet.instrumenteer("run")
        promptlog.registreer()
        hooks.op_run_einde(_run_einde)
    except Exception as ex:
        log("metingen:", repr(ex))
    try:                                              # ext47: zoals aan() (0/nee/uit/false/off = uit), niet alleen "0"
        from kern import aan as _aan
        rol_triage = _aan("V5_ROL_TRIAGE", True)
    except Exception:
        rol_triage = str(os.environ.get("V5_ROL_TRIAGE", "1")).strip().lower() not in ("0", "nee", "no", "false", "uit", "off")
    if rol_triage:
        _rol_triage()
    try:
        from kern import bijsturing
        bijsturing.pas_bewijs_toe()
        e34 = sys.modules.get("ext34")
        if e34 is not None:
            bijsturing.installeer_poortwachter(e34)
    except Exception as ex:
        log("bijsturing:", repr(ex))


def _run_einde(info):
    """Na de uurrun: totaalduur en fasen (meta tijden) als prestaties, en flush."""
    from kern import meet
    try:
        meet.noteer("run", "totaal", float(info.get("duur_s") or 0), fout=not info.get("ok"), bron="run")
        import collect as C
        c = C.db()
        try:
            t = json.loads(C.getmeta(c, "tijden") or "{}")
        finally:
            c.close()
        for fase, s in (t.get("fasen") or {}).items():
            meet.noteer("fase", str(fase)[:80], float(s or 0), bron="run")
    except Exception:
        pass
    meet.flush("run")


def _rol_triage():
    """Triage krijgt de rol 'triage' (niet 'samenvatting'): juiste context, promptlog en promptfragment."""
    try:
        import triage
        from kern import hooks
        from v3 import gateway
    except Exception:
        return False
    if getattr(triage.run, "_ext42", False):
        return False
    orig = triage.run

    def run(*a, **k):
        with gateway.als("triage"), hooks.als("triage"):
            return orig(*a, **k)
    run._ext42, run.__wrapped__ = True, orig
    triage.run = run
    return True


# ---------------------------------------------------------------- webdienst
def werk(req, body):
    from kern import wachtrij, werkdb
    c = werkdb.verbind()
    try:
        s = wachtrij.samenvatting(c)
        s["taken"] = [dict(r) for r in c.execute("SELECT id, soort, status, prio, aangemaakt, gestart, klaar, pogingen, fout, voortgang"
                                                 " FROM taak ORDER BY id DESC LIMIT 20")]
        for t in s["taken"]:
            t["voortgang"] = werkdb.uit_js(t.get("voortgang"))
        return s
    finally:
        c.close()


def routes(app, guard):
    if getattr(app.state, "aiv_ext42", False):
        return
    app.state.aiv_ext42 = True
    try:
        from kern import meet, promptlog
        meet.instrumenteer("web")
        promptlog.registreer()
        meet.flush_thread("web")
    except Exception as ex:
        log("metingen:", repr(ex))
    _middleware(app)
    from v2 import web as w2
    get, post = {}, {}
    for naam, spec in ROUTES.items():
        try:
            get[naam] = _fn(spec) if not spec.startswith("ext42:") else globals()[spec.split(":")[1]]
        except Exception as ex:
            log(f"route {naam} niet beschikbaar:", repr(ex))
    for naam, spec in POSTS.items():
        try:
            post[naam] = _fn(spec)
        except Exception as ex:
            log(f"route {naam} niet beschikbaar:", repr(ex))
    w2.registreer(app, guard, get, post)
    _download(app, guard)
    _controle(app)
    koppel_sse()
    try:
        from kern import bijsturing
        bijsturing.pas_bewijs_toe()
    except Exception:
        pass


def _middleware(app):
    from starlette.middleware.base import BaseHTTPMiddleware

    async def meet_web(request, call_next):
        t0 = time.perf_counter()
        fout = True
        try:
            r = await call_next(request)
            fout = r.status_code >= 500
            return r
        finally:
            try:
                from kern import meet
                route = request.scope.get("route")
                pad = getattr(route, "path", None) or ("/api/?" if request.url.path.startswith("/api/") else "/statisch")
                if not pad.startswith("/api/events"):
                    meet.noteer("web", f"{request.method} {pad}"[:160], time.perf_counter() - t0, fout=fout, bron="web")
            except Exception:
                pass
    try:
        app.add_middleware(BaseHTTPMiddleware, dispatch=meet_web)
    except Exception as ex:
        log("middleware:", repr(ex))


def _download(app, guard):
    from fastapi import Request, HTTPException
    from fastapi.responses import FileResponse

    @app.get("/api/export/{eid}/zip", include_in_schema=False)
    def export_zip(eid: str, r: Request):
        guard(r)
        from kern.export import web as ew, ID_RE
        if not ID_RE.fullmatch(eid or ""):
            raise HTTPException(404, "export niet gevonden")
        from kern import aan, web as kw
        if aan("V5_EXPORT_ALLEEN_LAN", False):          # ext47: zoals de GUI het leest (ook ja/aan/true), niet alleen "1"
            # dicht tenzij de herkomst zeker het eigen netwerk is (ext57: kern.web.zeker_lan, dezelfde regel als de CSV van
            # IP-analyse): via de Cloudflare-tunnel telt Cf-Connecting-IP alleen als de verbinding zelf van de server of het LAN
            # komt; een lokale proxy/tunnel (127.0.0.1), WEB_WAN_IPS of een onleesbare herkomst wordt geweigerd
            if not kw.zeker_lan(r):
                raise HTTPException(403, "download alleen vanaf het eigen netwerk (V5_EXPORT_ALLEEN_LAN=1)")
        p = ew.download_pad(eid)
        if not p:
            raise HTTPException(404, "export niet gevonden")
        ew.log_download(eid, ew._ip(r), r.headers.get("user-agent"))
        return FileResponse(p, media_type="application/zip", filename=os.path.basename(p), headers={"Cache-Control": "no-store"})


def _controle(app):
    """/api/inzicht/controle krijgt het veld 'bijsturing' (additief) — de actieve versie zichtbaar in AI-controle."""
    try:
        from v3 import kwaliteit
    except Exception:
        return
    if getattr(kwaliteit.stats, "_ext42", False):
        return
    orig = kwaliteit.stats

    def stats(*a, **k):
        r = orig(*a, **k)
        try:
            from kern import import_bijsturing as ib
            if isinstance(r, dict):
                r["bijsturing"] = ib.web_bijsturing(None, None)
        except Exception:
            pass
        return r
    stats._ext42, stats.__wrapped__ = True, orig
    kwaliteit.stats = stats


# ---------------------------------------------------------------- SSE: werk (toestand) en werk_klaar (ring)
TITELS = {"export": "Export", "analist": "AI-analist", "pcap": "Packet capture", "bronnen": "Bronnen", "onderhoud": "Onderhoud",
          "inspectie": "Inspectie", "prestaties": "Prestaties", "ontdekking": "Ontdekking", "ontdekking_scan": "Netwerkscan",
          "configuratie": "Configuratie ophalen", "aanmeldingen": "Aanmeldingen verzamelen",
          "meldbeleid": "Meldingsbeleid (escalatie)"}
STIL_FEED = ("onderhoud", "prestaties",          # ext54: een ronde om de 5 min is geen gebeurtenis voor de feed (werk_klaar blijft)
             "ontdekking", "ontdekking_scan",    # ext55: de ontdekking om de 15 min ook niet (🗺️ Kaart en 🖥️ Toestellen luisteren naar werk_klaar)
             "configuratie",                     # ext56: het configuratiebeheer elk uur ook niet (🗂️ Configuratie luistert naar werk_klaar)
             "aanmeldingen",                     # ext57: de aanmeldingen om de 10 min ook niet (🔎 IP-analyse luistert naar werk_klaar)
             "meldbeleid")                       # ext59: de val-terugtik van de escalatie elke minuut ook niet (🚦 Meldingsbeleid luistert naar werk_klaar)
BRON = {"export": "export", "analist": "analist", "pcap": "capture", "inspectie": "inspecteur"}


class WerkBron:
    def __init__(self):
        self.max = None
        self.pmax = None
        self.t = 0.0

    def poll(self):
        if time.time() - self.t < 2:
            return []
        self.t = time.time()
        from kern import werkdb, wachtrij
        c = werkdb.verbind(timeout=2)
        try:
            mx = c.execute("SELECT COALESCE(MAX(gewijzigd), 0) FROM taak").fetchone()[0]
            try:
                pmx = c.execute("SELECT COALESCE(MAX(gewijzigd), 0), SUM(status='queued') FROM pcap").fetchone()
            except Exception:
                pmx = (0, 0)
            if mx == self.max and pmx[0] == self.pmax:
                return []
            uit = []
            s = wachtrij.samenvatting(c)
            s["capture_wacht"] = int(pmx[1] or 0)
            uit.append(("werk", s, None, True))
            if self.max is not None:
                for r in c.execute("SELECT id, soort, status, resultaat, fout FROM taak WHERE gewijzigd > ? AND status IN ('klaar','fout','verlopen')"
                                   " ORDER BY id LIMIT 20", (self.max,)):
                    titel = TITELS.get(r["soort"], r["soort"])
                    res = werkdb.uit_js(r["resultaat"], {}) or {}
                    link = {"export": "#export/geschiedenis", "analist": "#analist/runs", "pcap": "#analist/capture",
                            "inspectie": "#inspecteur/inspecties", "prestaties": "#prestaties", "ontdekking": "#kaart",
                            "ontdekking_scan": "#kaart", "configuratie": "#configuratie",
                            "aanmeldingen": "#ipanalyse/aanmeldingen", "meldbeleid": "#meldbeleid"}.get(r["soort"], "#systeem")
                    ok = r["status"] == "klaar" and res.get("status") not in ("geblokkeerd", "fout")
                    tekst = f"{titel}: {'klaar' if ok else (res.get('status') or r['status'])}"
                    if r["soort"] == "export" and res.get("bytes"):
                        tekst += f" ({round(res['bytes'] / 1048576, 1)} MB)"
                    data = {"id": r["id"], "soort": r["soort"], "status": r["status"], "titel": tekst, "link": link}
                    uit.append(("werk_klaar", data, f"werk:{r['id']}:{r['status']}"))
                    if r["soort"] not in STIL_FEED:
                        uit.append(("gebeurtenis", {"ts": int(time.time()), "bron": BRON.get(r["soort"], "taak"), "ernst": "ok" if ok else "midden",
                                                    "tekst": tekst, "link": link}, f"werkgeb:{r['id']}:{r['status']}"))
            self.max, self.pmax = mx, pmx[0]
            return uit
        finally:
            c.close()


def koppel_sse():
    try:
        import ext41
    except Exception:
        return False
    h = ext41.hub()
    if getattr(h, "_ext42", False):
        return False
    oud = h.poll
    wb = WerkBron()

    def poll():
        uit = list(oud() or [])
        try:
            uit += wb.poll()
        except Exception as ex:
            try:
                h.bronnen.cur["fout:werk"] = repr(ex)[:200]
            except Exception:
                pass
        return uit
    h.poll, h._ext42, h.werkbron = poll, True, wb
    return True
