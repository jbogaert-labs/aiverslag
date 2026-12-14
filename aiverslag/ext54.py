# ext54 — WhatsUp Gold fase 2: prestaties (🔭 Inzicht 54.0). Hoe druk is elk toestel (cpu, geheugen, schijf, GPU), hoeveel verkeer en
# hoeveel fouten gaan er over elke poort, en hoe gaat het met wat erachter zit (VM's en containers op Proxmox, de gateways van de
# firewall, de radio's van de AP's)? Automatisch voor deze server, de firewall, Proxmox en de Omada-AP's, plus je SNMP-toestellen
# (V5_SNMP_TOESTELLEN, v2c of v3). Top 10, drempels met hysterese, live poortverkeer. Code: kern/prestaties/; paneel 📈 Prestaties.
# Inhaken: onderaan app.py `import ext54; ext54.routes(app, guard)`.
import os
import sys

VERSIE = "54.0"
MANIFEST = ".ext54-manifest.json"
ROUTES = {"prestaties": "g_overzicht", "prestaties/toestel": "g_toestel", "prestaties/top": "g_top", "prestaties/live": "g_live"}
POSTS = {"prestaties/toestel": "p_toestel", "prestaties/nu": "p_nu", "prestaties/koppel": "p_koppel"}
WAN_UREN = 168                                     # van buitenaf hoogstens een week aan reeksen (de rest is zwaar en zelden nodig)


def log(*a):
    print("ext54:", *a, file=sys.stderr, flush=True)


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


def _id(req=None, body=None):
    """Het toestel-id uit de query (GET) of de body (POST); zonder id een leesbare fout (400)."""
    tid = (body or {}).get("id") if body is not None else _q(req, "id")
    tid = str(tid or "").strip()
    if not tid:
        raise ValueError("geef id")
    return tid


def _wan(req):
    """Van buitenaf zonder de gekoppelde app: dan geen nieuwe lezing (live) en geen lange reeksen. Bij twijfel: buiten. De app in de
    WebView heeft het av_app-cookie (dat blijft staan); een Bearer-kop herschrijft ext32 vóór de handler, die ziet hier alleen wie de
    buitenste middleware in de scope noteerde (aiv_app_token) — anders telt zo'n verzoek als buiten zonder app (strenger, nooit ruimer)."""
    try:
        from kern import web as kw
        if not kw.is_wan(req):
            return False
        return (req.scope.get("aiv_app_token") or kw.app_token(req)) is None
    except Exception as ex:
        log("wan:", repr(ex))
        return True


# ---------------------------------------------------------------- GET
def g_overzicht(req, body):
    from kern import prestaties
    return prestaties.overzicht()


def g_toestel(req, body):
    from kern import prestaties
    tid = _id(req)
    ruw = _q(req, "uren", "24")
    try:
        uren = int(ruw)
    except (TypeError, ValueError):
        raise ValueError("uren: 1 tot 744")
    return prestaties.toestel_detail(tid, max(1, min(WAN_UREN if _wan(req) else 744, uren)))


def g_top(req, body):
    from kern import prestaties
    soort = _q(req, "soort")
    if not soort:
        raise ValueError("geef soort (poort, poort_pct, fouten, cpu, mem, schijf, latentie, verlies of jitter)")
    uren = _q(req, "uren", "0")
    rij = prestaties.top(soort, uren, _int(_q(req, "n"), 10, 1, 100))        # werpt ValueError bij een onbekende soort of uren
    return {"soort": soort, "uren": int(uren), "eenheid": prestaties.TOP_SOORTEN.get(soort), "rijen": rij}


def g_live(req, body):
    from kern import prestaties
    return prestaties.live(_id(req), wan=_wan(req))


# ---------------------------------------------------------------- POST
def p_toestel(req, body):
    from kern import prestaties
    b = body or {}
    _id(body=b)
    return {"ok": True, "toestel": prestaties.toestel_zet(b, _door(req))}


def p_nu(req, body):
    from kern import prestaties
    if not prestaties.actief():
        raise ValueError("de prestaties staan uit (V5_PRESTATIES=0 in /etc/aiverslag.env)")
    return dict(prestaties.nu_lezen(_door(req)), ok=True)


def p_koppel(req, body):
    from kern import prestaties
    return dict(prestaties.koppel(_id(body=body or {}), _door(req)), ok=True)


# ---------------------------------------------------------------- zelftest
def t_prestaties():
    from kern import prestaties, werkdb
    if not prestaties.actief():
        return "ok", "uit (V5_PRESTATIES=0)", ""
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    c = werkdb.verbind(timeout=5, schrijven=False)
    try:
        lijst = [x for x in prestaties.toestellen(c) if x.get("aan") and x.get("ingesteld")]
        staat = dict(c.execute("SELECT toestel, staat FROM prs_staat").fetchall())
        laatste = werkdb.meta_lees(c, "prs_laatste", {}) or {}
    except Exception as ex:
        return "ok", f"nog geen toestellen ({type(ex).__name__})", ""
    finally:
        c.close()
    if not laatste.get("ts"):
        return "ok", "nog geen ronde (de werker leest elke " + str(round(prestaties.interval() / 60)) + " min deze server, de firewall, " \
               "Proxmox, de AP's en je SNMP-toestellen)", ""
    tel = {}
    for x in lijst:
        s = staat.get(x["id"]) or "onbekend"
        tel[s] = tel.get(s, 0) + 1
    oud = werkdb.nu() - int(laatste.get("ts") or 0)
    txt = (f"{len(lijst)} toestellen: " + ", ".join(f"{v} {k}" for k, v in sorted(tel.items()))) if lijst else "geen toestel aan"
    txt += f" · laatste ronde {laatste.get('ok', 0)} ok, {laatste.get('fout', 0)} fout"
    if laatste.get("onvolledig"):
        txt += f", {laatste['onvolledig']} onvolledig"
    if oud > 3 * prestaties.interval() + 300:
        return "let op", txt + f" — {oud // 60} min geleden (draait de werker?)", ""
    if tel.get("fout"):
        return "let op", txt, ""
    return "ok", txt, ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext54", False):
        return
    app.state.aiv_ext54 = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
    try:
        import ext19
        naam = "Prestaties (ext54)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("Netwerk", naam, t_prestaties))
    except Exception as ex:
        log("zelftest:", repr(ex))
