# ext64 — ℹ️ Over & updates (Inzicht 64.0): versie, licentie, broncode, Buy Me a Coffee en zelf bijwerken (kern/over.py).
#  GET  /api/inzicht/over              versie, beheerwijze (zelf/ClusterForge), laatste controle, stand van een update
#  POST /api/inzicht/over/controleer   nu bij GitHub kijken of er een nieuwere vrijgave is
#  GET  /api/inzicht/over/log?van=N  live logboek van de lopende of laatste zelfupdate (AIV_DATA/update/zelfupdate.log), vanaf byte N
#  POST /api/inzicht/over/bijwerken    zelf bijwerken (geblokkeerd onder ClusterForge: het antwoord geeft de stappen daar)
# Van buitenaf zonder de gekoppelde app: bijwerken niet (kern/web.WAN_ZONDER_APP_NIET).
# Inhaken: onderaan app.py `import ext64_over; ext64_over.routes(app, guard)`.
import sys

VERSIE = "64.0"
MANIFEST = ".ext64-manifest.json"


def log(*a):
    print("ext64:", *a, file=sys.stderr, flush=True)


def _door(req):
    try:
        from kern.export import web as ew
        return ew._ip(req) or "web"
    except Exception:
        return "web"


def g_over(req, body):
    from kern import over
    return over.info()


def g_log(req, body):
    from kern import over
    van = (body or {}).get("van") if body else None
    if van is None:
        try:
            van = req.query_params.get("van")
        except Exception:
            van = 0
    return over.livelog(van)


def p_controleer(req, body):
    from kern import over
    return over.controleer()


def p_bijwerken(req, body):
    from kern import over
    r = over.vraag_update(_door(req))
    log("update gevraagd" if r.get("ok") else "update geblokkeerd", r.get("aanvraag", {}).get("versie", ""))
    return r


def routes(app, guard):
    if getattr(app.state, "aiv_ext64_over", False):
        return
    app.state.aiv_ext64_over = True
    from v2 import web as w2
    w2.registreer(app, guard, {"over": g_over, "over/log": g_log}, {"over/controleer": p_controleer, "over/bijwerken": p_bijwerken})
