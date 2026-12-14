# ext53 — WhatsUp Gold fase 1: bewaking (🔭 Inzicht 53.0). Actieve monitors (ping, TCP-poort, HTTP(S), DNS, TLS-certificaat) voor
# elk toestel en elke dienst, met afhankelijkheden (ouder plat → 'onbereikbaar', geen alarmstorm), onderhoud, beschikbaarheid per
# uur (24 u, 7 en 30 dagen, rapport met een doel) en meldingen bij neer en terug. Automatische monitors voor wat het verslag al kent
# (firewall, internet, switches, Omada en AP's, Proxmox, de hosts van de inspecteur, Ollama). Code: kern/bewaking/; paneel 🟢 Bewaking.
# Inhaken: onderaan app.py `import ext53; ext53.routes(app, guard)`.
import os
import sys

VERSIE = "53.0"
MANIFEST = ".ext53-manifest.json"
ROUTES = {"bewaking": "g_overzicht", "bewaking/monitor": "g_monitor", "bewaking/rapport": "g_rapport",
          "bewaking/langplat": "g_langplat"}                                   # ext63
POSTS = {"bewaking/monitor": "p_monitor", "bewaking/wis": "p_wis", "bewaking/onderhoud": "p_onderhoud", "bewaking/nu": "p_nu",
         "bewaking/test": "p_test", "bewaking/hertest": "p_hertest", "bewaking/uitdienst": "p_uitdienst"}   # ext63: al lang plat


def log(*a):
    print("ext53:", *a, file=sys.stderr, flush=True)


def _q(req, k, d=None):
    try:
        return req.query_params.get(k) or d
    except Exception:
        return d


def _door(req):
    try:
        from kern.export import web as ew
        return ew._ip(req) or "web"
    except Exception:
        return "web"


def _int(v, d, laag, hoog):
    try:
        return max(laag, min(hoog, int(v)))
    except (TypeError, ValueError):
        return d


# ---------------------------------------------------------------- GET
def g_overzicht(req, body):
    from kern import bewaking
    return bewaking.overzicht()


def g_monitor(req, body):
    from kern import bewaking
    mid = _q(req, "id")
    if not mid:
        raise ValueError("geef id")
    return bewaking.monitor_detail(mid, _int(_q(req, "uren"), 24, 1, 744))


def g_rapport(req, body):
    from kern import bewaking
    return bewaking.rapport(_int(_q(req, "dagen"), 30, 1, 400))


def g_langplat(req, body):
    """ext63: de monitors die al langer dan V5_BEWAKING_LANG_U plat liggen (toestellen die weg zijn of een proef die niet past)."""
    from kern import bewaking
    return {"lang_u": bewaking.lang_u(), "monitors": bewaking.lang_plat()}


# ---------------------------------------------------------------- POST
def p_hertest(req, body):
    from kern import bewaking
    ids = (body or {}).get("ids")
    return dict(bewaking.hertest(ids if isinstance(ids, list) else []), ok=True)


def p_uitdienst(req, body):
    from kern import bewaking
    ids = (body or {}).get("ids")
    return dict(bewaking.uit_dienst(ids if isinstance(ids, list) else [], _door(req)), ok=True)


def p_monitor(req, body):
    from kern import bewaking
    return {"ok": True, "monitor": bewaking.monitor_zet(body or {}, _door(req))}


def p_wis(req, body):
    from kern import bewaking
    return {"ok": bewaking.monitor_wis(str((body or {}).get("id") or ""), _door(req))}


def p_onderhoud(req, body):
    from kern import bewaking
    b = body or {}
    return {"ok": True, "onderhoud": bewaking.zet_onderhoud(b.get("minuten", 60), b.get("monitor") or None, b.get("reden"), _door(req))}


def p_nu(req, body):
    from kern import bewaking
    if not bewaking.actief():
        raise ValueError("de bewaking staat uit (V5_BEWAKING=0 in /etc/aiverslag.env)")
    ids = (body or {}).get("ids")
    return dict(bewaking.nu_controleren(_door(req), ids if isinstance(ids, list) else None), ok=True)


def p_test(req, body):
    from kern import bewaking
    return bewaking.test_nu(body or {})


# ---------------------------------------------------------------- zelftest
def t_bewaking():
    from kern import bewaking, werkdb
    if not bewaking.actief():
        return "ok", "uit (V5_BEWAKING=0)", ""
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    c = werkdb.verbind(timeout=5, schrijven=False)
    try:
        n = c.execute("SELECT COUNT(*) FROM mon_monitor WHERE aan=1").fetchone()[0]
        staten = dict(c.execute("SELECT s.staat, COUNT(*) FROM mon_staat s JOIN mon_monitor m ON m.id=s.monitor WHERE m.aan=1"
                                " GROUP BY s.staat").fetchall())
        laatste = werkdb.meta_lees(c, "bw_laatste", {}) or {}
    except Exception as ex:
        return "ok", f"nog geen monitors ({type(ex).__name__})", ""
    finally:
        c.close()
    if not n:
        return "ok", "nog geen monitors (de eerste ronde van de werker maakt de automatische aan)", ""
    oud = werkdb.nu() - (laatste.get("ts") or 0)
    txt = f"{n} monitors: " + ", ".join(f"{v} {k}" for k, v in sorted(staten.items()))
    if oud > 3 * bewaking.interval() + 300:
        return "let op", txt + f" — laatste ronde {oud // 60} min geleden (draait de werker?)", ""
    if staten.get("neer"):
        return "let op", txt, ""
    return "ok", txt, ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext53", False):
        return
    app.state.aiv_ext53 = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
    try:
        import ext19
        naam = "Bewaking (ext53)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("Netwerk", naam, t_bewaking))
    except Exception as ex:
        log("zelftest:", repr(ex))
