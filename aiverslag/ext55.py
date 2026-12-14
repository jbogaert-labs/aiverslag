# ext55 — WhatsUp Gold fase 3: ontdekking, rollen en kaart; AI-wachter (🔭 Inzicht 55.0). Welke toestellen staan er op je netwerk, wat
# zijn ze (router, switch, AP, server, NAS, camera …) en waar hangen ze, met de staat van hun monitors op een kaart; en antwoordt het
# AI-model nog (een kapotte GPU maakt de uurrun niet meer traag: de run gaat verder zonder AI en meldt het één keer)?
# Code: kern/ontdekking/ (inventaris, rollen, kaart) en kern/aiwachter.py; paneel 🗺️ Kaart en de kaart AI-wachter in 📊 Taakbeheer.
# Van buitenaf (zonder de gekoppelde app): lezen mag; de drie schrijfacties weigert de beveiligingslaag (kern/web.wan_besluit), zoals bij
# ext53 en ext54. Leest zelf geen instellingen: alles via kern.ontdekking en kern.aiwachter.
# Inhaken: onderaan app.py `import ext55; ext55.routes(app, guard)`.
import os
import sys
import time

VERSIE = "55.0"
MANIFEST = ".ext55-manifest.json"
ROUTES = {"ontdekking": "g_ontdekking", "ontdekking/toestel": "g_toestel", "kaart": "g_kaart", "aiwachter": "g_aiwachter"}
POSTS = {"ontdekking/toestel": "p_toestel", "ontdekking/scan": "p_scan", "aiwachter/proef": "p_proef"}


def log(*a):
    print("ext55:", *a, file=sys.stderr, flush=True)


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


def _id(req=None, body=None):
    """Het toestel-id uit de query (GET) of de body (POST); zonder id een leesbare fout (400)."""
    tid = (body or {}).get("id") if body is not None else _q(req, "id")
    tid = str(tid or "").strip()
    if not tid:
        raise ValueError("geef id")
    return tid


def _werkdb():
    """werk.db bestaat en is gemigreerd (migratie 7: ont_*) vóór de ontdekking alleen-lezend opent — ook als dit de eerste vraag van de
    webdienst is."""
    from kern import werkdb
    werkdb.verbind(timeout=5).close()


# ---------------------------------------------------------------- GET
def g_ontdekking(req, body):
    from kern import ontdekking
    _werkdb()
    return ontdekking.overzicht()


def g_toestel(req, body):
    from kern import ontdekking
    tid = _id(req)
    _werkdb()
    try:
        return ontdekking.toestel_detail(tid)
    except KeyError:
        raise ValueError("onbekend toestel")


def g_kaart(req, body):
    from kern import ontdekking
    alleen = _q(req, "alleen")
    if alleen not in (None, "staat"):
        raise ValueError("alleen: 'staat' of niets")
    _werkdb()
    return ontdekking.kaart(alleen_staat=alleen == "staat")


def g_aiwachter(req, body):
    from kern import aiwachter
    return aiwachter.overzicht()


# ---------------------------------------------------------------- POST
def p_toestel(req, body):
    from kern import ontdekking
    b = dict(body or {})
    tid = _id(body=b)
    b.pop("id", None)
    if not b:
        raise ValueError("niets te bewaren (rol, naam, bewaken of notitie)")
    _werkdb()
    try:
        t = ontdekking.toestel_zet(tid, b, _door(req))
    except KeyError:
        raise ValueError("onbekend toestel")
    return {"ok": True, "toestel": t, "melding": t.get("melding") or ""}


def p_scan(req, body):
    from kern import ontdekking
    net = str((body or {}).get("net") or "").strip() or None
    _werkdb()
    return dict(ontdekking.scan_nu(net, _door(req)), ok=True)


def p_proef(req, body):
    from kern import aiwachter
    return dict(aiwachter.proef_nu(_door(req)), ok=True)


# ---------------------------------------------------------------- zelftest
def _uur(ts):
    return time.strftime("%H:%M", time.localtime(ts)) if ts else "?"


def _let_op(rijen):
    """De rijen van het Stappenplan die 'let op' staan, kort als tekst."""
    return "; ".join(f"{r.get('tekst')}: {r.get('detail') or ''}".rstrip(": ") for r in rijen if r.get("stand") == "let_op")


def t_ontdekking():
    from kern import ontdekking, werkdb
    if not ontdekking.actief():
        return "ok", "uit (V5_ONTDEK=0)", ""
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    try:
        _werkdb()
        o = ontdekking.overzicht()
    except Exception as ex:
        return "ok", f"nog geen inventaris ({type(ex).__name__})", ""
    t, st = o.get("tellers") or {}, o.get("stand") or {}
    if not st.get("laatste_ronde"):
        return "ok", "nog geen ronde (de werker voegt elke 15 min samen wat het netwerk al weet: ARP, DHCP, Omada, inspecteur, SNMP)", ""
    txt = (f"{t.get('toestellen', 0)} toestellen ({t.get('actief', 0)} actief, {t.get('zonder_rol', 0)} zonder rol), "
           f"{t.get('monitors', 0)} rolmonitors · laatste ronde {_uur(st['laatste_ronde'])}")
    try:
        slecht = _let_op(ontdekking.stappen())
    except Exception as ex:
        slecht = f"Stappenplan niet leesbaar ({type(ex).__name__})"
    if slecht:
        return "let op", (txt + " — " + slecht)[:300], "Zie Stappenplan › fase U en 🗺️ Kaart."
    return "ok", txt, ""


def t_aiwachter():
    from kern import aiwachter, werkdb
    if not aiwachter.aan_():
        return "ok", "uit (AI_WACHTER=0): elke AI-oproep wacht tot zijn eigen tijdslimiet", ""
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    o = aiwachter.overzicht()
    if o.get("staat") == "open":
        return ("let op", f"AI uit sinds {_uur(o.get('sinds'))} ({aiwachter.label(o.get('soort'))}): {o.get('reden') or ''}"[:300],
                o.get("advies") or "")
    p = o.get("proef") or {}
    if not p:
        txt = "nog geen proef: de volgende uurrun proeft"
    elif p.get("ok") and not p.get("bezig"):
        tps = f"{p['tps']:.0f} tok/s" if isinstance(p.get("tps"), (int, float)) else "? tok/s"
        vram = f"VRAM {p['vram_pct']:.0f} %" if isinstance(p.get("vram_pct"), (int, float)) else "VRAM ?"
        txt = f"laatste proef {_uur(p.get('ts'))}: {tps}, {vram}"
    else:
        txt = f"laatste proef {_uur(p.get('ts'))} onbeslist; het model staat niet uit"
    try:
        slecht = _let_op(aiwachter.stappen())
    except Exception as ex:
        slecht = f"Stappenplan niet leesbaar ({type(ex).__name__})"
    if slecht:
        return "let op", (txt + " — " + slecht)[:300], "Zie Stappenplan › fase V en Taakbeheer › AI-wachter."
    return "ok", txt, ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext55", False):
        return
    app.state.aiv_ext55 = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
    try:
        import ext19
        for groep, naam, fn in (("Netwerk", "Ontdekking (ext55)", t_ontdekking), ("AI", "AI-wachter (ext55)", t_aiwachter)):
            if not any(n == naam for _, n, _ in ext19.CHECKS):
                ext19.CHECKS.append((groep, naam, fn))
    except Exception as ex:
        log("zelftest:", repr(ex))
