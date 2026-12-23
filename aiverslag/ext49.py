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
import sys, time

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
        return "nog niet gebeurd", "nog niet getoetst (gebeurt na de eerstvolgende uurrun als er een back-up is)", ""
    wanneer = time.strftime("%d/%m %H:%M", time.localtime(r.get("ts") or 0))
    if not r.get("ok"):
        return "fout", f"hersteltest van {wanneer} mislukt ({r.get('bestand') or '?'}): " + "; ".join(r.get("fouten") or ["?"])[:250], \
               "Maak een nieuwe back-up (💾 Back-up → Nu maken) en kijk in de log van aiverslag-run naar 'kern.hersteltest'."
    oud = time.time() - (r.get("ts") or 0) > (hersteltest.dagen() + 2) * 86400
    return ("let op" if oud else "ok"), f"{wanneer}: {r.get('bestand')} terug te lezen, {r.get('databanken')} databank(en) in orde ({r.get('duur_s')} s)" + \
        (" — langer geleden dan gepland" if oud else ""), ""


def t_onderhoud():
    """Het nachtelijke onderhoud van inzicht.db (opkuis en kopie): blijft het uit, dan groeit de databank en wordt elke ronde trager."""
    from v2 import kern, taak
    c = kern.db()
    try:
        s = taak.onderhoud_leeftijd(c)
    finally:
        c.close()
    from kern import db as kdb
    if kdb.NIEUWER:
        return "let op", "databank gemaakt door een nieuwere versie van LabSentry: " + ", ".join(kdb.NIEUWER), \
               "Dat kan na het terugdraaien van een update. Werkt er iets niet, installeer dan de nieuwere versie opnieuw."
    if s is None:
        return "nog niet gebeurd", "nog geen metingen", ""
    if s > 2 * 86400:
        return "let op", f"nachtelijk onderhoud van inzicht.db al {s / 86400:.0f} dagen niet gelukt: oude gegevens worden niet opgeruimd", \
               "Kijk in de log: journalctl -u aiverslag-inzicht.service --since -26h"
    return "ok", f"laatste nachtelijk onderhoud {s / 3600:.0f} uur geleden", ""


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


def routes(app, guard):
    if getattr(app.state, "aiv_ext49", False):
        return
    app.state.aiv_ext49 = True
    try:
        import ext19
        for groep, naam, fn in (("Opslag", "Hersteltest back-up", t_hersteltest), ("Opslag", "Onderhoud databank", t_onderhoud),
                                ("Beveiliging", "App-tokens", t_tokens)):
            if not any(n == naam for _, n, _ in ext19.CHECKS):
                ext19.CHECKS.append((groep, naam, fn))
    except Exception as ex:
        log("zelftest:", repr(ex))
