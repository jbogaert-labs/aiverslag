# ext67 — 🎨 eigen uiterlijk (kern/uiterlijk.py): accentkleur, achtergrond en logo.
#  GET  /api/inzicht/uiterlijk                wat er ingesteld is
#  POST /api/inzicht/uiterlijk/zet            wijzigen: {accent, achtergrond_aan, dekking, logo, achtergrond}, alleen wat meekomt
#  GET  /api/inzicht/uiterlijk/stijl.css      de stijl na die van het thema (leeg zonder keuze)
#  GET  /api/inzicht/uiterlijk/{logo|achtergrond}
# Inhaken: onderaan app.py `import ext67_uiterlijk; ext67_uiterlijk.routes(app, guard)`.


def g_info(req, body):
    from kern import uiterlijk
    return uiterlijk.info()


def p_zet(req, body):
    from kern import uiterlijk
    return uiterlijk.zet(body)


def routes(app, guard):
    if getattr(app.state, "aiv_ext67_uiterlijk", False):
        return
    app.state.aiv_ext67_uiterlijk = True
    from fastapi import Request
    from fastapi.responses import Response
    from kern import uiterlijk
    from v2 import web as w2
    w2.registreer(app, guard, {"uiterlijk": g_info}, {"uiterlijk/zet": p_zet})

    @app.get("/api/inzicht/uiterlijk/stijl.css", include_in_schema=False)
    def stijl(request: Request):
        guard(request)
        return Response(uiterlijk.stijl(), media_type="text/css; charset=utf-8", headers={"Cache-Control": "no-store"})

    def beeld(naam):
        b = uiterlijk.beeld(naam)
        if not b:
            return Response(status_code=404)
        # het adres bevat de versie van het beeld (?v=…)
        return Response(b[0], media_type=b[1], headers={"Cache-Control": "private, max-age=31536000, immutable", "X-Content-Type-Options": "nosniff"})

    # vaste adressen: de bestandsnaam komt nooit uit het verzoek
    @app.get("/api/inzicht/uiterlijk/logo", include_in_schema=False)
    def logo(request: Request):
        guard(request)
        return beeld("logo")

    @app.get("/api/inzicht/uiterlijk/achtergrond", include_in_schema=False)
    def achtergrond(request: Request):
        guard(request)
        return beeld("achtergrond")
