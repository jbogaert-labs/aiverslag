# ext46 — AI-verslag V5 fase 6: Android — de bestaande meldingen behouden en sneller maken. Server-kant (de app zelf: app/src):
#   GET  /api/events?soort=alarm,niveau   (ext41-route) alleen alarm/niveau, uit de lichte hub van kern/mobiel.py
#   GET  /api/app/events                  zelfde stroom onder /api/app/ (achter forward-auth-proxies; app 1.2 vanaf 14/12/2026)
#   POST /api/app/actie        {token} of {gezien: id}: een knop uit de melding (eenmalige code van ext25; 🔓 Vrijgeven als vervolg)
#   GET  /api/app/start        niveau, score, open 'hoog', laatste alarmen — voor de widget en de offline-weergave
#   GET  /api/app/alarm?id=N   één alarm met zijn knoppen (voor een alarm dat via de 15-minutenpeiling binnenkwam)
#   POST /api/app/testalarm    testalarm met een 🧪-knop die niets wijzigt
# Alles hier vraagt een geldig app-token (Authorization: Bearer, door ext33 herkend als x-av-app) én de gewone guard (een browser
# met het app-cookie moet dus ook same-origin zijn). De webpush van ext17 en /api/app/meldingen blijven ongewijzigd.
# Inhaken: onderaan app.py `import ext46; ext46.routes(app, guard)` (na ext33 en ext41).
import sys


def log(*a):
    print("ext46:", *a, file=sys.stderr, flush=True)


def routes(app, guard):
    if getattr(app.state, "aiv_ext46", False):
        return
    app.state.aiv_ext46 = True
    from fastapi import Request, HTTPException
    from starlette.concurrency import run_in_threadpool
    from kern import mobiel

    mobiel.installeer_doe()

    def app_id(r):
        a = r.headers.get("x-av-app")
        if not a:
            raise HTTPException(401, "geen geldige app-sleutel")
        guard(r)
        return a

    def herkomst(r):
        try:
            from kern import web as kweb
            return kweb.bron_ip(r), (r.headers.get("user-agent") or "")[:200]
        except Exception:
            return None, None

    @app.post("/api/app/actie", include_in_schema=False)
    async def actie(r: Request):
        a = app_id(r)
        try:
            body = await r.json()
        except Exception:
            body = {}
        if not isinstance(body, dict):
            raise HTTPException(400, "JSON-object verwacht")
        ip, ua = herkomst(r)
        try:
            return await run_in_threadpool(mobiel.actie, body, a, ip, ua)
        except ValueError as ex:
            raise HTTPException(400, str(ex)[:200])

    @app.get("/api/app/events", include_in_schema=False)
    async def app_events(r: Request):
        """Dezelfde lichte SSE-stroom als /api/events?soort=alarm,niveau, maar onder /api/app/: reverse proxies met forward-auth
        (Authentik via NPM) laten /api/app/* al door, /api/events niet (Waydroid-test 14/12/2026: 302 naar de outpost)."""
        from fastapi.responses import StreamingResponse
        a = app_id(r)
        laatste = r.headers.get("last-event-id") or r.query_params.get("laatste") or None
        soorten = mobiel.soorten(r.query_params.get("soort") or "alarm,niveau")
        if not soorten or not soorten <= mobiel.LICHT:
            soorten = set(mobiel.LICHT)
        return StreamingResponse(mobiel.hub().stroom(r, laatste, soorten, lambda: mobiel.app_token_geldig(a)),
                                 media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no", "Connection": "keep-alive"})

    @app.get("/api/app/start", include_in_schema=False)
    async def start(r: Request):
        app_id(r)
        return await run_in_threadpool(mobiel.start)

    @app.get("/api/app/alarm", include_in_schema=False)
    async def alarm(r: Request, id: int = 0):
        app_id(r)
        d = await run_in_threadpool(mobiel.alarm, id)
        if not d:
            raise HTTPException(404, "onbekend alarm")
        return d

    @app.post("/api/app/testalarm", include_in_schema=False)
    async def testalarm(r: Request):
        a = app_id(r)
        ip, ua = herkomst(r)
        return await run_in_threadpool(mobiel.testalarm, a, ip, ua)

    return True
