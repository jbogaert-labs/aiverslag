# ext49 — na V5: onderhoud en bewaking (🔭 Inzicht 49.0).
#  - hunt.py: een open hypothese waarvan de feiten niet wezenlijk veranderden (getallen op grootteorde, poorten volledig), gaat pas na
#    HUNT_ONVERANDERD_S (6 u) opnieuw naar het model i.p.v. elk uur; telt als "ongewijzigd" in hunt_stats.
#  - ext32: een app-token dat APP_TOKEN_DAGEN (90) niet gebruikt werd, werkt niet meer (ook de open alarmstroom stopt); de lijst
#    toont wanneer elk token vervalt.
#  - kern/hersteltest.py: na de uurrun, één keer per BACKUP_TEST_DAGEN (7), de nieuwste back-up terugLEZEN (ontsleutelen, uitpakken in
#    een tijdelijke map, herstel.sh, integrity_check van elke databank). Er wordt niets teruggezet.
#  - kern/stappenplan.py: de GitHub-synchronisatie toont ook wanneer de laatste momentopname lukte ("let op" na 2 dagen); nieuwe fase
#    O · na V5 met de hersteltest en de app-tokens.
# Dit bestand: de zelftestcontroles en het haakpunt na de run.
# Inhaken: onderaan app.py `import ext49; ext49.routes(app, guard)` en onderaan collect.py `import ext49; ext49.install(sys.modules[__name__])`.
import sys, json, time

VERSIE = "49.0"


def log(*a):
    print("ext49:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- collect-proces (uurrun)
def install(C):
    if getattr(C, "_ext49", False):
        return
    C._ext49 = True
    try:
        from kern import hooks
        hooks.op_run_einde(_run_einde)
    except Exception as ex:
        log("haakpunt:", repr(ex))


def _run_einde(info):
    """Na de uurrun: de wekelijkse hersteltest van de back-up (alleen als hij aan de beurt is)."""
    try:
        import collect as C
        from kern import hersteltest
        c = C.db()
        try:
            hersteltest.misschien(c, C.getmeta, C.setmeta)
        finally:
            c.close()
    except Exception as ex:
        log("hersteltest:", repr(ex))


# ---------------------------------------------------------------- zelftest
def t_hersteltest():
    import collect
    from kern import hersteltest
    if not hersteltest.dagen():
        return "let op", "uit (BACKUP_TEST_DAGEN=0): niemand controleert of de back-up terug te zetten is", "Zet BACKUP_TEST_DAGEN=7 in /etc/aiverslag.env."
    c = collect.db()
    try:
        r = hersteltest.laatste(c, collect.getmeta)
    finally:
        c.close()
    if not r:
        return "let op", "nog niet getoetst (gebeurt na de eerstvolgende uurrun als er een back-up is)", ""
    wanneer = time.strftime("%d/%m %H:%M", time.localtime(r.get("ts") or 0))
    if not r.get("ok"):
        return "fout", f"hersteltest van {wanneer} mislukt ({r.get('bestand') or '?'}): " + "; ".join(r.get("fouten") or ["?"])[:250], \
               "Maak een nieuwe back-up (💾 Back-up → Nu maken) en kijk in de log van aiverslag-run naar 'kern.hersteltest'."
    oud = time.time() - (r.get("ts") or 0) > (hersteltest.dagen() + 2) * 86400
    return ("let op" if oud else "ok"), f"{wanneer}: {r.get('bestand')} terug te lezen, {r.get('databanken')} databank(en) in orde ({r.get('duur_s')} s)" + \
        (" — langer geleden dan gepland" if oud else ""), ""


def t_tokens():
    import collect, ext32
    c = collect.db()
    try:
        ext32.db_app(c)
        rijen = [dict(r) for r in c.execute("SELECT naam, ts, laatst FROM app_tokens")]
    finally:
        c.close()
    d = ext32.token_dagen()
    if not rijen:
        return "ok", "geen gekoppelde app", ""
    if not d:
        return "let op", f"{len(rijen)} app-token(s) die nooit verlopen (APP_TOKEN_DAGEN=0)", "Zet APP_TOKEN_DAGEN=90: een verloren gsm verliest dan vanzelf zijn schrijfrecht van buitenaf."
    nu = time.time()
    weg = [r["naam"] for r in rijen if ext32.verlopen(max(r["laatst"] or 0, r["ts"] or 0), nu)]
    bijna = [r["naam"] for r in rijen if r["naam"] not in weg and max(r["laatst"] or 0, r["ts"] or 0) + d * 86400 - nu < 14 * 86400]
    if weg:
        return "let op", f"{len(weg)} verlopen app-token(s) (> {d:g} dagen niet gebruikt): " + ", ".join(weg[:4]), \
               "Ontkoppel ze in 🔔 Meldingen › App, of koppel het toestel opnieuw met de QR-code."
    return "ok", f"{len(rijen)} app-token(s), vervallen na {d:g} dagen zonder gebruik" + (f"; binnen 14 dagen: {', '.join(bijna[:4])}" if bijna else ""), ""


def t_sync():
    from kern import stappenplan
    st = stappenplan.github_sync_stand()
    if st["timer"] is None:
        return "let op", "stand onbekend (systemctl niet bruikbaar)", ""
    if st["timer"] != "enabled":
        return "let op", f"timer {st['timer'] or 'niet gevonden'}: geen nachtelijke momentopname naar GitHub", "sudo bash /opt/aiverslag/github_sync.sh --timer"
    return ("let op" if st["oud"] else "ok"), "timer aan; " + st["tekst"], ("sudo bash /opt/aiverslag/github_sync.sh --status" if st["oud"] else "")


def routes(app, guard):
    if getattr(app.state, "aiv_ext49", False):
        return
    app.state.aiv_ext49 = True
    try:
        import ext19
        for groep, naam, fn in (("Opslag", "Hersteltest back-up (ext49)", t_hersteltest), ("Beveiliging", "App-tokens (ext49)", t_tokens),
                                ("Opslag", "GitHub-synchronisatie (ext49)", t_sync)):
            if not any(n == naam for _, n, _ in ext19.CHECKS):
                ext19.CHECKS.append((groep, naam, fn))
    except Exception as ex:
        log("zelftest:", repr(ex))
