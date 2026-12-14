# ext48 — na V5: toegang van buitenaf, AI-pijplijn, labelsprint (🔭 Inzicht 48.0).
#  - kern/web.py: een verzoek van buitenaf (Cloudflare-kop of publiek adres) mag lezen; schrijven alleen met de gekoppelde app
#    (WEB_WAN=lezen, standaard · app · open). Koppelcodes maken nooit van buitenaf; opnames, exports en actiecodes niet zonder app
#    (sinds ext56 ook de configuratieversies, 📜 Wijzigingen en de runs van de analist met hun bewijs: kern/web.WAN_ZONDER_APP_NIET).
#    X-Real-IP telt alleen als het verzoek van de server zelf komt (nginx/tunnel). GET /api/app/tokens met guard.
#  - kern/aijson.py: het dossier van onderzoek en jacht is geldige JSON met het nieuwste resultaat eerst (vroeger afgekapt: nieuwe
#    toolresultaten vielen weg), JSON-herstel vóór een tweede poging (die nu met temperatuur 0), back-off na twee onbruikbare
#    antwoorden (HUNT_MISLUKT_S); geen Suricata meer in de vooraf opgehaalde bronnen (bewust uit).
#  - LLM_CTX standaard 12288 (geen herladen bij wisselende num_ctx); ANALYSE_BATCH_KLEIN (5) voor het kleine model; de gateway (v3)
#    en de dreigingsfeiten (v4) halen hun IP's alleen uit de data van de prompt; de snelheidstest van de zelftest houdt het model warm.
#  - GUI V2: 🎯 Labelsprint (#labels); Stappenplan: fase "na V5" met de stand van WEB_WAN en de GitHub-timer.
# Dit bestand: twee zelftestcontroles. Inhaken: onderaan app.py `import ext48; ext48.routes(app, guard)`.
import sys, json

VERSIE = "48.0"


def log(*a):
    print("ext48:", *a, file=sys.stderr, flush=True)


def t_wan():
    from kern import web
    m = web.wan_modus()
    if m == "open":
        return "let op", "WEB_WAN=open: iedereen die de publieke naam bereikt, kan alle knoppen gebruiken", \
               "Zet WEB_WAN=lezen in /etc/aiverslag.env (standaard): van buitenaf lezen, schrijven alleen met de gekoppelde app."
    tel = web._S["geweigerd"].get("van buitenaf", 0)
    return "ok", f"WEB_WAN={m}: van buitenaf " + ("alles alleen met de app" if m == "app" else "lezen, schrijven alleen met de app") + \
           (f"; {tel} verzoek(en) van buitenaf geweigerd sinds de start" if tel else ""), ""


def t_ai_mislukt():
    import collect
    c = collect.db()
    try:
        d = json.loads(collect.getmeta(c, "jacht_mislukt") or "{}")
    except Exception:
        d = {}
    finally:
        c.close()
    if not d:
        return "ok", "geen jachtaanwijzingen met onbruikbare AI-antwoorden", ""
    n = sum(1 for v in d.values() if isinstance(v, dict) and v.get("n", 0) >= 2)
    return ("let op" if n >= 3 else "ok"), f"{len(d)} aanwijzing(en) met een onbruikbaar AI-antwoord in 7 dagen, {n} herhaaldelijk (wachten tot HUNT_MISLUKT_S)", \
           ("Kijk in de log van aiverslag-run naar 'jacht modelfout'." if n >= 3 else "")


def routes(app, guard):
    if getattr(app.state, "aiv_ext48", False):
        return
    app.state.aiv_ext48 = True
    try:
        import ext19
        for groep, naam, fn in (("Beveiliging", "Toegang van buitenaf (ext48)", t_wan), ("AI", "Onbruikbare AI-antwoorden (ext48)", t_ai_mislukt)):
            if not any(n == naam for _, n, _ in ext19.CHECKS):
                ext19.CHECKS.append((groep, naam, fn))
    except Exception as ex:
        log("zelftest:", repr(ex))
