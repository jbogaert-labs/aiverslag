# ext62 — 🔔 Rustige meldingen (Inzicht 62.0): de API van de meldfilter (kern/meldfilter.py).
#  GET  /api/inzicht/meldfilter        ?uren=24&n=100: de berichten van de laatste uren, belangrijkste bovenaan, met wat er mee
#                                      gebeurde (meteen verstuurd, dubbel, in de samenvatting, in het stormbericht, na de stille uren),
#                                      de tellers en wanneer de volgende samenvatting komt
#  POST /api/inzicht/q/meldfilter      de spiegel (X-Requested-With + X-Inzicht)
# Van buitenaf zonder de gekoppelde app: niet (kern/web.WAN_ZONDER_APP_NIET): de titels noemen toestellen en adressen.
# Inhaken: onderaan app.py `import ext62_meldfilter; ext62_meldfilter.routes(app, guard)`.
import sys

VERSIE = "62.0"
MANIFEST = ".ext62-manifest.json"


def log(*a):
    print("ext62:", *a, file=sys.stderr, flush=True)


def _getal(req, body, k, d):
    v = None
    if isinstance(body, dict):
        v = body.get(k)
    if v in (None, ""):
        try:
            v = req.query_params.get(k)
        except Exception:
            v = None
    try:
        return int(v) if v not in (None, "") else d
    except (TypeError, ValueError):
        raise ValueError(f"{k}: geen getal") from None


def g_overzicht(req, body):
    from kern import meldfilter
    uren, n = _getal(req, body, "uren", 24), _getal(req, body, "n", 100)
    try:
        return meldfilter.overzicht(uren=uren, n=n)
    except ValueError:
        raise
    except Exception as ex:
        log("overzicht", type(ex).__name__)
        raise RuntimeError(f"meldfilter: {type(ex).__name__}") from None


def routes(app, guard):
    if getattr(app.state, "aiv_ext62_meldfilter", False):
        return
    app.state.aiv_ext62_meldfilter = True
    from v2 import web as w2
    w2.registreer(app, guard, {"meldfilter": g_overzicht}, {})
