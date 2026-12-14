# ext40: 🧱 Fundament — AI-verslag V5 fase 0 (interne naam; in de GUI heet alles gewoon 🔭 Inzicht). Code in kern/.
#  - Beveiliging zonder login en zonder netwerkbeperking: hostnaamcontrole tegen DNS-rebinding, elke schrijfactie same-origin + de
#    kop X-Requested-With: aiverslag (de pagina stuurt die mee via /aiv-kop.js, de Android-app via haar app-sleutel), GET same-origin
#    toegestaan, security-headers (CSP, X-Frame-Options, nosniff, Referrer-Policy …) en een schrijflog met bron-IP en user-agent
#    (GET /api/schrijflog). Actietokens staan niet meer in /api/acties/recent voor andere sites; CORS voor localhost is weg.
#  - Eén AI-pad: samenvatting, onderzoek en chat gaan nu via llm.llm (kern.hooks): ze krijgen eindelijk de kennis, de context, de
#    v3-gateway en de v4-feiten; tijdslimiet 300 s (LLM_TIMEOUT), done_reason-controle, geen modelontladingen meer na elke run.
#  - Run en 10-minutentaak: 'running' als tijdstip met verval, SIGTERM-afhandeling, /api/run via systemd, API-cache met TTL 30 s,
#    deadline in de 10-minutentaak, timer overschrijft de run-oordelen niet meer (zie kern/ en v2/v3/v4).
#  Instellen (/etc/aiverslag.env, optioneel): WEB_HOSTS= · WEB_CSRF_KOP=1 · WEB_CSP= · WEB_SCHRIJFLOG=1 · LLM_TIMEOUT=300 ·
#    API_CACHE_S=30 · RUN_VERVAL_MIN=60 · ANALYSE_BATCH=10 · L_MAX_TEKENS=1200 · INZ_DEADLINE_S=600
# Laden:  onderaan collect.py (na ext39): import ext40; ext40.install(sys.modules[__name__])
#         onderaan app.py (na ext39):     import ext40; ext40.routes(app, guard)
import sys

C = None
VERSIE = "40.0"
SW_KOP = "headers: {'Content-Type': 'application/json'}"
SW_KOP_NIEUW = "headers: {'Content-Type': 'application/json', 'X-Requested-With': 'aiverslag'}"


def install(mod):
    global C
    if C is not None:
        return
    C = mod
    try:
        from kern import hooks  # noqa: F401  (één AI-pad; fouten zichtbaar in de journal)
    except Exception as ex:
        print("ext40 install:", repr(ex), file=sys.stderr)


def sw_kop():
    """De service worker (ext17, met de knoppen van ext25) stuurt X-Requested-With mee bij zijn POSTs."""
    try:
        import ext17
        if SW_KOP in ext17.SW:
            ext17.SW = ext17.SW.replace(SW_KOP, SW_KOP_NIEUW)
            return True
    except Exception as ex:
        print("ext40 service worker:", repr(ex), file=sys.stderr)
    return False


def t_beveiliging():
    from kern import web
    st = web.status()
    if not st["actief"]:
        return "fout", "kern.web is niet geïnstalleerd: oude Origin-controle actief", "journalctl -u aiverslag-web.service -n 50 | grep -i kern"
    delen = [("hostcontrole aan" if st["hostcontrole"] else "hostcontrole UIT (WEB_HOSTS=*)"),
             ("X-Requested-With verplicht" if st["kop_verplicht"] else "X-Requested-With NIET verplicht (WEB_CSRF_KOP=0)"),
             ("schrijflog aan" if st["schrijflog"] else "schrijflog uit")]
    w = sum(st["geweigerd"].values())
    tekst = ", ".join(delen) + (f"; {w} verzoek(en) geweigerd sinds de start" if w else "") + (f"; namen: {', '.join(st['hosts'][:8])}" if st["hosts"] else "")
    if st["log_fout"]:
        return "let op", tekst + f"; schrijflog: {st['log_fout']}", "Kijk of verslag2.db beschrijfbaar is."
    return ("ok" if st["hostcontrole"] and st["kop_verplicht"] and st["schrijflog"] else "let op"), tekst, ""


def t_ai_pad():
    """Kreeg de samenvatting in de laatste run de gecontroleerde Inzicht-context? (v3-gateway, bewaard in inzicht.db › v3_run)"""
    try:
        from v2 import kern as k2
        with k2.verbindingen() as (c, c1):
            per = ((k2.mget(c, "v3_run") or {}).get("gateway") or {}).get("per_rol") or {}
    except Exception:
        per = {}
    if not per:
        return "niet ingesteld", "nog geen run met de nieuwe koppeling (volgt bij de volgende uurlijkse analyse)", ""
    sam = per.get("samenvatting", 0)
    tekst = "gecontroleerde context per rol: " + ", ".join(f"{k} {v}" for k, v in sorted(per.items()))
    return ("ok" if sam else "let op"), tekst, ("" if sam else "De samenvatting kreeg nog geen Inzicht-context: kijk na de volgende run opnieuw.")


def routes(app, guard):
    import collect
    install(collect)
    try:
        from kern import web
        web.installeer(app, VERSIE)
    except Exception as ex:
        print("ext40: kern.web niet geïnstalleerd (oude beveiliging blijft):", repr(ex), file=sys.stderr, flush=True)
    sw_kop()
    try:
        import ext19
        for groep, naam, fn in (("Beveiliging", "Webbeveiliging (ext40)", t_beveiliging), ("AI", "Eén AI-pad (ext40)", t_ai_pad)):
            if not any(n == naam for _, n, _ in ext19.CHECKS):
                ext19.CHECKS.append((groep, naam, fn))
    except Exception as ex:
        print("ext40 zelftest:", repr(ex), file=sys.stderr)
