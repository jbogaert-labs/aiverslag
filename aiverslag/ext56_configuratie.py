# ext56 — WhatsUp Gold fase 4: configuratiebeheer (🔭 Inzicht 56.0). Versies van de firewallconfiguratie (config.xml van OPNsense),
# van de Easy Smart-switches en van de Omada-controller, het verschil tussen twee versies (met de AI-uitleg van 📜 Wijzigingen ernaast)
# en regels ('geen telnet vanaf WAN', 'SSH alleen op het beheer-VLAN', jouw eigen 'moet/mag niet bevatten'). Alleen lezen en bewaren,
# nooit terugzetten: geen enkele route schrijft iets naar een toestel. Geheimen worden al bij het lezen merktekens («geheim·xxxx»).
# Code: kern/configuratie/ (redactie, canonieke vorm, regels, bronnen, detecties); paneel 🗂️ Configuratie.
# Van buitenaf (zonder de gekoppelde app): niet eens lezen — de versies tonen namen, adressen en de opbouw van het netwerk; de
# beveiligingslaag weigert /api/inzicht/configuratie* (kern/web.WAN_ZONDER_APP_NIET), net als /api/wijzigingen en de runs van de
# analist. Leest zelf geen instellingen: alles via kern.configuratie.
# Inhaken: onderaan app.py `import ext56_configuratie; ext56_configuratie.routes(app, guard)`.
# ext57: hernoemd van ext56.py. Een ander programma (ClusterForge) zet op de server zelf een eigen ext56.py neer, met de regel
# `import ext56; ext56.routes(app, guard)` in app.py en dezelfde vlag app.state.aiv_ext56. Daarom heet deze module anders en heeft ze
# een eigen vlag; die koppeling blijft staan en wordt nog geladen (kern/installatie.py bewaart haar regel). Zie CHANGELOG-ext57.md.
import os
import sys
import time

VERSIE = "56.0"
MANIFEST = ".ext56-manifest.json"
ROUTES = {"configuratie": "g_configuratie", "configuratie/versies": "g_versies", "configuratie/versie": "g_versie",
          "configuratie/verschil": "g_verschil", "configuratie/regels": "g_regels"}
POSTS = {"configuratie/regels": "p_regels", "configuratie/nu": "p_nu", "configuratie/behoud": "p_behoud"}


def log(*a):
    print("ext56:", *a, file=sys.stderr, flush=True)


def _q(req, k, body=None, d=None):
    """Een parameter uit de query (GET) of de body (de POST-spiegel /api/inzicht/q/…)."""
    if isinstance(body, dict) and body.get(k) not in (None, ""):
        return body.get(k)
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


def _werkdb():
    """werk.db bestaat en is gemigreerd (migratie 8: conf_*) vóór kern.configuratie leest — ook als dit de eerste vraag van de
    webdienst is."""
    from kern import werkdb
    werkdb.verbind(timeout=5).close()


def _api(fn, *a, **k):
    """Een API-functie van kern.configuratie: ValueError blijft (400 met een leesbare tekst, zonder gegevens); elke andere fout wordt
    alleen haar soort (500): de tekst van een uitzondering kan een stuk configuratie bevatten (ontwerp §0.3)."""
    try:
        return fn(*a, **k)
    except ValueError:
        raise
    except Exception as ex:
        log(fn.__name__, type(ex).__name__)
        raise RuntimeError(f"configuratie: {type(ex).__name__}") from None


# ---------------------------------------------------------------- GET
def g_configuratie(req, body):
    from kern import configuratie as K
    _werkdb()
    return _api(K.overzicht)


def g_versies(req, body):
    from kern import configuratie as K
    bron, n = _q(req, "bron", body), _q(req, "n", body)
    _werkdb()
    return _api(K.versies, bron, 100 if n in (None, "") else n)


def g_versie(req, body):
    from kern import configuratie as K
    vid = _q(req, "id", body)
    if vid in (None, ""):
        raise ValueError("id: een versienummer")
    _werkdb()
    return _api(K.versie, vid)


def g_verschil(req, body):
    from kern import configuratie as K
    _werkdb()
    return _api(K.verschil, b=_q(req, "b", body), a=_q(req, "a", body), bron=_q(req, "bron", body))


def g_regels(req, body):
    from kern import configuratie as K
    _werkdb()
    return _api(K.regels)


# ---------------------------------------------------------------- POST
def p_regels(req, body):
    """{"aan": {id: bool}} | {"eigen": {soort, titel, patroon, moet, ernst}} | {"eigen_weg": id}; daarna een herberekening."""
    from kern import configuratie as K
    _werkdb()
    return _api(K.regels_zet, dict(body or {}), door=_door(req))


def p_nu(req, body):
    """'Nu ophalen': config.xml en (zonder pauze) een netwerkleesbeurt met de extra pagina's; hoogstens één keer per 2 min."""
    from kern import configuratie as K
    _werkdb()
    return _api(K.nu, _door(req))


def p_behoud(req, body):
    from kern import configuratie as K
    _werkdb()
    return _api(K.behoud, dict(body or {}), door=_door(req))


# ---------------------------------------------------------------- zelftest
def _uur(ts):
    return time.strftime("%H:%M", time.localtime(ts)) if ts else "?"


def _let_op(rijen):
    """De rijen van het Stappenplan die 'let op' staan, kort als tekst."""
    return "; ".join(f"{r.get('tekst')}: {r.get('detail') or ''}".rstrip(": ") for r in rijen if r.get("stand") == "let_op")


def t_configuratie():
    from kern import configuratie as K, werkdb
    if not K.actief():
        return "ok", "uit (V5_CONFIG=0)", ""
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    try:
        _werkdb()
        o = K.overzicht()
    except Exception as ex:
        return "ok", f"nog geen configuratieversies ({type(ex).__name__})", ""
    br = o.get("bronnen") or []
    met = [b for b in br if b.get("versies")]
    lr = o.get("laatste_run") or {}
    if not met and not lr.get("ts"):
        return "ok", f"nog geen ronde (de werker haalt config.xml elke {K.interval_min()} min; switch en Omada bij een netwerkleesbeurt)", ""
    rg = o.get("regels") or {}
    txt = (f"{len(met)} van {len(br)} bronnen met versies ({sum(b.get('versies') or 0 for b in br)} versies), "
           f"{rg.get('geschonden', 0)} geschonden regel(s) · laatste ronde {_uur(lr.get('ts'))}")
    oud = werkdb.nu() - int(lr.get("ts") or 0)
    if lr.get("ts") and oud > 3 * K.interval_s() + 600:
        return "let op", txt + f" — laatste ronde {oud // 60} min geleden (draait de werker?)", "Zie Taakbeheer en Stappenplan › fase W."
    try:
        slecht = _let_op(K.stappen())
    except Exception as ex:
        slecht = f"Stappenplan niet leesbaar ({type(ex).__name__})"
    if slecht:
        return "let op", (txt + " — " + slecht)[:300], "Zie Stappenplan › fase W en 🗂️ Configuratie."
    return "ok", txt, ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext56_configuratie", False):
        return
    app.state.aiv_ext56_configuratie = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
    try:
        import ext19
        naam = "Configuratiebeheer (ext56)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("Netwerk", naam, t_configuratie))
    except Exception as ex:
        log("zelftest:", repr(ex))
