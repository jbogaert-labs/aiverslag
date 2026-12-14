# ext45 — AI-verslag V5 fase 5: switch/AP. De EAP650 via de Omada Open API (controller in Docker), de TL-SG116E en straks de
# TL-SG1016PE via hun webinterface (Easy Smart: inloggen, lezen, meteen uitloggen). Poortkaart (jouw koppeling poort → toestel),
# detecties uit de fysieke laag (familie 'netwerk') en de plek van een toestel in de toestelkaart. Alleen lezen; schrijven naar
# Omada (client blokkeren) alleen met V5_OMADA_SCHRIJF=1, jouw bevestiging en een regel in het beslislog. Code: kern/netwerk/.
# Inhaken: onderaan app.py `import ext45; ext45.routes(app, guard)`.
import sys

ROUTES = {"netwerk": "g_overzicht", "netwerk/poort": "g_poort", "netwerk/plek": "g_plek", "netwerk/clients": "g_clients",
          "netwerk/instellingen": "g_instellingen"}
POSTS = {"netwerk/poortkaart": "p_poortkaart", "netwerk/nu": "p_nu", "netwerk/pauze": "p_pauze", "netwerk/breaker": "p_breaker",
         "netwerk/pin": "p_pin", "netwerk/kabeltest": "p_kabeltest", "netwerk/rogue": "p_rogue", "netwerk/omada/blokkeer": "p_blokkeer"}


def log(*a):
    print("ext45:", *a, file=sys.stderr, flush=True)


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


# ---------------------------------------------------------------- GET
def g_overzicht(req, body):
    from kern import netwerk
    return netwerk.overzicht()


def g_poort(req, body):
    from kern import netwerk
    sw, p = _q(req, "switch"), _q(req, "poort")
    if not sw or not p or not str(p).isdigit():
        raise ValueError("geef switch en poort")
    try:
        uren = max(1, min(168, int(_q(req, "uren", 24))))
    except ValueError:
        uren = 24
    return netwerk.poort_detail(sw, int(p), uren)


def g_plek(req, body):
    from kern import netwerk
    ip, mac, k = _q(req, "ip"), _q(req, "mac"), _q(req, "k")
    if ip:
        from kern import ip_strikt
        ip = ip_strikt(ip)
    if not (ip or mac or k):
        raise ValueError("geef ip, mac of k (sleutel)")
    if not netwerk.actief():
        return {"actief": False}
    return dict(netwerk.plek(ip=ip, mac=(mac or "").lower() or None, sleutel=k), actief=True)


def g_clients(req, body):
    from kern import netwerk
    return {"clients": netwerk.clients(ssid=_q(req, "ssid"), ap=_q(req, "ap"), actief_=_q(req, "alle") != "1")}


def g_instellingen(req, body):
    from kern import netwerk
    from kern.export.geheimen import zonder_inlog
    om = netwerk.omada_cfg()
    om["url"] = zonder_inlog(om["url"])          # nooit 'gebruiker:wachtwoord@' naar de browser
    return {"switches": [{k: v for k, v in s.items() if k != "wachtwoord"} | {"wachtwoord_ingesteld": bool(s.get("wachtwoord"))}
                         for s in netwerk.switches()], "omada": om, "interval_s": netwerk.interval(), "pauze": netwerk.pauze(),
            "rollen": netwerk.ROLLEN, "versie": netwerk.VERSIE}


# ---------------------------------------------------------------- POST
def p_poortkaart(req, body):
    from kern import netwerk
    b = body or {}
    door = _ip(req) or "web"
    if b.get("wis"):
        return {"ok": netwerk.poortkaart_wis(str(b.get("switch") or ""), int(b.get("poort") or 0), door)}
    return {"ok": True, "kaart": netwerk.poortkaart_zet(str(b.get("switch") or ""), b.get("poort"), str(b.get("rol") or "toestel"),
                                                       b.get("toestel") or None, b.get("naam"), b.get("notitie"), door)}


def p_nu(req, body):
    from kern import netwerk
    if not netwerk.actief():
        raise ValueError("niets ingesteld: V5_SWITCHES en/of V5_OMADA_URL in /etc/aiverslag.env")
    return dict(netwerk.nu_lezen(_ip(req) or "web"), ok=True)


def p_pauze(req, body):
    from kern import netwerk
    b = body or {}
    return {"ok": True, "pauze": netwerk.zet_pauze(b.get("minuten", 60), _ip(req) or "web", b.get("reden"))}


def p_breaker(req, body):
    from kern import netwerk
    return {"ok": netwerk.breaker_wis(str((body or {}).get("switch") or ""), _ip(req) or "web")}


def p_pin(req, body):
    from kern import netwerk
    b = body or {}
    if b.get("wis"):
        netwerk.omada_pin_wis(_ip(req) or "web")
        return {"ok": True}
    stand = netwerk._meta("net_omada_stand", {}) or {}
    fp = str(b.get("vingerafdruk") or "")
    from kern.netwerk.omada import norm_fp
    if not norm_fp(fp) or norm_fp(fp) not in {norm_fp(stand.get("fp_nieuw")), norm_fp(stand.get("fp"))}:
        raise ValueError("die vingerafdruk heeft de controller niet getoond: vernieuw eerst (Nu lezen) en kopieer ze uit het paneel")
    return {"ok": True, "pin": netwerk.omada_pin_zet(fp, "bevestigd", _ip(req) or "web")}


def p_kabeltest(req, body):
    from kern import netwerk
    b = body or {}
    if b.get("bevestig") is not True:
        raise ValueError("een kabeltest kan de link op die poort even onderbreken: bevestig met \"bevestig\": true")
    return dict(netwerk.kabeltest_start(str(b.get("switch") or ""), b.get("poort"), _ip(req) or "web"), ok=True)


def p_rogue(req, body):
    from kern import netwerk
    b = body or {}
    return {"ok": netwerk.rogue_bekend(str(b.get("bssid") or ""), bool(b.get("bekend", True)), _ip(req) or "web")}


def p_blokkeer(req, body):
    from kern import netwerk
    b = body or {}
    return netwerk.omada_blokkeer(str(b.get("mac") or ""), bool(b.get("blokkeren", True)), b.get("bevestiging"), _ip(req) or "web",
                                  ip=_ip(req), ua=_ua(req))


# ---------------------------------------------------------------- inhaken
def routes(app, guard):
    if getattr(app.state, "aiv_ext45", False):
        return
    app.state.aiv_ext45 = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
