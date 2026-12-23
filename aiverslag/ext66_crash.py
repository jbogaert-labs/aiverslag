# ext66 — 🐞 Crashrapporten en 🔄 Updates (Inzicht 66.0): de API van kern/crash.py.
#  GET  /api/inzicht/crash             de bijgehouden fouten, aan/uit, systeeminfo en de repo voor een bugmelding
#  GET  /api/inzicht/crash/rapport     ?ids=a,b: het rapport (Markdown) om te downloaden of bij een GitHub-issue te voegen
#  POST /api/inzicht/crash/instelling  {"aan": true|false}
#  POST /api/inzicht/crash/wis         de lijst leegmaken
#  POST /api/inzicht/crash/js          een fout uit de browser (GUI V2 stuurt window.onerror en unhandledrejection)
# De webdienst noteert ook zelf: elke 500 van een /api/inzicht-route (v2/web.py), elke andere onopgevangen fout in een route
# (exception-handler hieronder) en wat buiten een verzoek misloopt (sys/threading.excepthook). De werker noteert mislukte taken.
# Van buitenaf zonder de gekoppelde app: niet (kern/web.WAN_ZONDER_APP_NIET; stacktraces tonen paden en interne namen).
# Inhaken: onderaan app.py `import ext66_crash; ext66_crash.routes(app, guard)`.
import sys

VERSIE = "66.0"


def log(*a):
    print("ext66:", *a, file=sys.stderr, flush=True)


def g_lijst(req, body):
    from kern import crash
    return crash.lijst()


def g_rapport(req, body):
    from kern import crash
    ids = (body or {}).get("ids") if body else None
    if ids is None:
        try:
            ids = req.query_params.get("ids")
        except Exception:
            ids = None
    if isinstance(ids, str):
        ids = [x for x in ids.split(",") if x]
    return {"rapport": crash.rapport(ids or None)}


def p_instelling(req, body):
    from kern import crash
    if not isinstance(body, dict) or "aan" not in body:
        raise ValueError("verwacht {\"aan\": true|false}")
    return crash.zet_aan(bool(body["aan"]))


def p_wis(req, body):
    from kern import crash
    return crash.wis()


def p_js(req, body):
    from kern import crash
    try:
        herkomst = (req.headers.get("user-agent") or "")[:80]
    except Exception:
        herkomst = ""
    return crash.noteer_js(body, herkomst)


def routes(app, guard):
    if getattr(app.state, "aiv_ext66_crash", False):
        return
    app.state.aiv_ext66_crash = True
    from v2 import web as w2
    from kern import crash, web as kweb
    w2.registreer(app, guard, {"crash": g_lijst, "crash/rapport": g_rapport},
                  {"crash/instelling": p_instelling, "crash/wis": p_wis, "crash/js": p_js})
    crash.installeer_hooks("web")
    try:
        from fastapi import Request
        from fastapi.responses import JSONResponse

        async def onopgevangen(request: Request, ex: Exception):
            crash.noteer("web", ex, plek=f"{request.method} {request.url.path}")
            # 1.8.4 (AV-15): niets van de uitzondering naar de bezoeker; de details staan in ⚙️ Systeem › Crashrapporten
            return JSONResponse({"fout": "interne fout (zie Crashrapporten)"}, status_code=500, headers=kweb.headers(request))
        app.add_exception_handler(Exception, onopgevangen)
    except Exception as ex:
        log("exception-handler niet geïnstalleerd:", repr(ex))
