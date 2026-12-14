# ext47 — AI-verslag V5, doorlopend spoor (afronding): het instellingenoverzicht en het Stappenplan met de live stand.
#   GET  /api/inzicht/instellingen        alle instellingen van /etc/aiverslag.env: type, standaard, uitleg, de waarde die geldt en
#                                         waar ze vandaan komt, en de controle (fouten, waarschuwingen, onbekende sleutels).
#                                         ALLEEN LEZEN, en geen enkele geheime waarde (zie kern/instellingen.py).
#   GET  /api/inzicht/stappenplan         per fase: gebouwd, op de server (manifest), en wat nog open staat (live gemeten)
#   POST /api/inzicht/stappenplan/vink    {id, aan}: een punt dat alleen jij kunt nagaan afvinken (in de schrijflog en het beslislog)
# Inhaken: onderaan app.py `import ext47; ext47.routes(app, guard)`.
import sys

ROUTES = {"instellingen": "g_instellingen", "stappenplan": "g_stappenplan"}
POSTS = {"stappenplan/vink": "p_vink"}


def log(*a):
    print("ext47:", *a, file=sys.stderr, flush=True)


def _ip(req):
    try:
        from kern import web as kweb
        return kweb.bron_ip(req)
    except Exception:
        return None


def _ua(req):
    try:
        return (req.headers.get("user-agent") or "")[:200]
    except Exception:
        return None


def g_instellingen(req, body):
    from kern import instellingen
    intern = (req.query_params.get("intern") or "1") != "0"
    return instellingen.overzicht(intern=intern)


def g_stappenplan(req, body):
    from kern import stappenplan
    return stappenplan.stand()


def p_vink(req, body):
    from kern import stappenplan
    pid = str((body or {}).get("id") or "")[:40]
    aan = (body or {}).get("aan", True)
    if not isinstance(aan, bool):
        raise ValueError("aan moet true of false zijn")
    return stappenplan.vink(pid, aan, _ip(req), _ua(req))


def routes(app, guard):
    if getattr(app.state, "aiv_ext47", False):
        return
    app.state.aiv_ext47 = True
    from kern import instellingen
    instellingen.DIENST["aan"] = True                    # in de webdienst: "gewijzigd sinds de start" = herstart nodig
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
