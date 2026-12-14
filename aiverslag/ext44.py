# ext44 — AI-verslag V5 fase 4: de inspecteur. Hostprofielen (Linux, Proxmox, Windows), SSH met een ForceCommand-wrapper en
# gepinde hostsleutel, vaste gevalideerde commando's, sha256 en auditlog per commando, baselinevergelijking (nieuwe dienst, taak,
# gebruiker, poort, proces → automatisch gemarkeerd) en extern bewijs (familie 'host') voor het bewijsmodel. Alleen lezen.
# Inhaken: onderaan app.py `ext44.routes(app, guard)`.
import sys

ROUTES = {"inspecteur": "g_overzicht", "inspecteur/host": "g_host", "inspecteur/inspectie": "g_inspectie", "inspecteur/verschillen": "g_verschillen",
          "inspecteur/sessies": "g_sessies", "inspecteur/wrapper": "g_wrapper"}
POSTS = {"inspecteur/host/bewaar": "p_bewaar", "inspecteur/host/weg": "p_weg", "inspecteur/koppel": "p_koppel", "inspecteur/bevestig": "p_bevestig",
         "inspecteur/test": "p_test", "inspecteur/start": "p_start", "inspecteur/baseline/wis": "p_baseline_wis", "inspecteur/sleutel": "p_sleutel"}


def log(*a):
    print("ext44:", *a, file=sys.stderr, flush=True)


def _q(req, k, d=None):
    try:
        return req.query_params.get(k) or d
    except Exception:
        return d


def _ip(req):
    try:
        from kern.export import web as ew
        return ew._ip(req)
    except Exception:
        return None


def _ua(req):
    try:
        return (req.headers.get("user-agent") or "")[:200]
    except Exception:
        return None


def _log(soort, sleutel, actie, req, **k):
    from kern import werkdb
    c = werkdb.verbind()
    try:
        werkdb.beslis_log(c, soort, sleutel, actie, ip=_ip(req), ua=_ua(req), **k)
    finally:
        c.close()


# ---------------------------------------------------------------- GET
def g_overzicht(req, body):
    from kern import inspecteur
    return inspecteur.overzicht()


def g_host(req, body):
    from kern import inspecteur
    from kern.inspecteur import profielen, baseline, wrapper, transport
    p = profielen.lees(_q(req, "id"))
    if not p:
        return {}
    s = transport.sleutel(maak=False)
    return dict(p, baseline=baseline.tellingen(p["id"]), inspecties=inspecteur.inspecties(20, host=p["id"]),
                installatie=wrapper.installatie(p["os"], s.get("publiek")))


def g_inspectie(req, body):
    from kern import inspecteur
    iid = _q(req, "id")
    return (inspecteur.inspectie(iid) or {}) if iid else {}


def g_verschillen(req, body):
    from kern import inspecteur
    try:
        dagen = max(1, min(365, int(_q(req, "dagen", 30))))
    except ValueError:
        dagen = 30
    return {"verschillen": inspecteur.verschillen(dagen)}


def g_sessies(req, body):
    from kern import inspecteur
    return {"sessies": inspecteur.sessies(200)}


def g_wrapper(req, body):
    from kern.inspecteur import wrapper, transport
    os_ = _q(req, "os", "linux")
    if os_ not in ("linux", "proxmox", "windows"):
        raise ValueError("os moet linux, proxmox of windows zijn")
    s = transport.sleutel(maak=False)
    return {"os": os_, "naam": "aiv-inspect.ps1" if os_ == "windows" else "aiv-inspect", "inhoud": wrapper.windows() if os_ == "windows" else wrapper.linux(),
            "installatie": wrapper.installatie(os_, s.get("publiek")), "versie": wrapper.VERSIE}


# ---------------------------------------------------------------- POST
def p_bewaar(req, body):
    from kern.inspecteur import profielen
    p = profielen.bewaar(body or {})
    return {"ok": True, "host": p}


def p_weg(req, body):
    from kern.inspecteur import profielen
    hid = str((body or {}).get("id") or "")
    if not profielen.weg(hid):
        raise ValueError("onbekende host")
    _log("host", hid, "verwijderd via web", req)
    return {"ok": True}


def p_koppel(req, body):
    from kern.inspecteur import profielen
    return dict(profielen.koppel(str((body or {}).get("id") or "")), ok=True)


def p_bevestig(req, body):
    from kern.inspecteur import profielen
    b = body or {}
    p = profielen.bevestig(str(b.get("id") or ""), b.get("vingerafdruk"), door=_ip(req) or "gebruiker")
    return {"ok": True, "host": p}


def p_test(req, body):
    from kern import inspecteur
    return inspecteur.test(str((body or {}).get("id") or ""))


def p_start(req, body):
    from kern import inspecteur
    b = body or {}
    host = b.get("id") or b.get("ip") or b.get("host")
    if not host:
        raise ValueError("geef een host (id of ip)")
    cmds = b.get("commando")
    if cmds is not None and not isinstance(cmds, list):
        raise ValueError("commando moet een lijst zijn")
    inc = str(b.get("incident"))[:60] if b.get("incident") else None
    return inspecteur.start(str(host), cmds, trigger="playbook" if inc else "knop", door=_ip(req) or "gebruiker", incident=inc, ip=_ip(req), ua=_ua(req))


def p_baseline_wis(req, body):
    from kern.inspecteur import baseline, profielen
    hid = str((body or {}).get("id") or "")
    if not profielen.lees(hid):
        raise ValueError("onbekende host")
    n = baseline.wis(hid)
    _log("host", hid, "baseline gewist", req, data={"n": n})
    return {"ok": True, "gewist": n}


def p_sleutel(req, body):
    from kern.inspecteur import transport
    s = transport.sleutel(maak=True)
    _log("inspecteur", "sleutel", "sleutel aangemaakt/getoond", req, data={"vingerafdruk": s.get("vingerafdruk")})
    return {"ok": True, "publiek": s.get("publiek"), "vingerafdruk": s.get("vingerafdruk")}


# ---------------------------------------------------------------- inhaken
def routes(app, guard):
    if getattr(app.state, "aiv_ext44", False):
        return
    app.state.aiv_ext44 = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
