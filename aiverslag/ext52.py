# ext52 — na V5: naspeeltests van een echte run en de eerste kern-consolidatie (🔭 Inzicht 52.0).
#  - v5bouw/test/test_fase12.py speelt de export van 18/10/2026 na (zonder echte namen of adressen, gemaakt met
#    v5bouw/naspel_maak.py): de v3-keten (oordelen, incidenten), de opruiming van triage, het lezen van elk AI-antwoord van
#    toen en elke stap van de AI-analist tegen het gereedschap van nu. Zo valt een wijziging die het gedrag op echte gegevens
#    verandert meteen op in CI.
#  - de analist herhaalde zich: 276 van de 444 AI-keuzes waren een stap die al gedaan was, en na één herhaling volgde 9 op 10
#    keer nog een. kern/analist.py geeft de AI nu de lijst van wat al gedaan is als tool(argumenten), zegt het haar na een
#    herhaling en stopt de AI-stappen na V5_ANALIST_DUBBEL_MAX herhalingen na elkaar. Een verkeerde argumentnaam (ip1, host_ip,
#    duur …) gaat naar het juiste argument, met dezelfde validatie. 'waarom' is één korte zin (31 stappen waren afgekapt).
#  - consolidatiestap 7.1: STATE_PREFIX (collect.py), KEEP (triage.py) en DIRECT (ext.py) staan op één plaats, niet meer verspreid
#    over 21 ext-modules die er elk iets aan toevoegden. De inhoud is dezelfde; test_fase12 vergelijkt ze met die van ext51.
# Dit bestand: de zelftestcontrole. Inhaken: onderaan app.py `import ext52; ext52.routes(app, guard)`.
import os, sys

VERSIE = "52.0"
MANIFEST = ".ext52-manifest.json"


def log(*a):
    print("ext52:", *a, file=sys.stderr, flush=True)


def sinds(dagen=7, basis=None):
    """Begin van het venster: 7 dagen terug, of later als ext52 er nog niet zo lang op staat (de stappen van vóór ext52 tellen niet)."""
    from kern import BASE, werkdb
    grens = werkdb.nu() - dagen * 86400
    try:
        return max(grens, int(os.path.getmtime(os.path.join(basis or BASE, MANIFEST))))
    except OSError:
        return grens


def herhalingen(c, vanaf):
    """Uit analist_actie (werk.db): (AI-keuzes, herhalingen, keer gestopt om herhalingen, geweigerde stappen) sinds `vanaf`."""
    keuzes = herh = gestopt = geweigerd = 0
    for soort, fout, samenv in c.execute("SELECT soort, fout, samenvatting FROM analist_actie WHERE ts>=? AND soort IN ('ai_keuze','ai_stap')",
                                         (vanaf,)):
        s = str(samenv or "")
        if soort == "ai_keuze":
            keuzes += 1
        elif fout == "dubbel":
            herh += 1
        elif s.startswith("gestopt: de AI koos"):
            gestopt += 1
        elif s.startswith("geweigerd"):
            geweigerd += 1
    return keuzes, herh, gestopt, geweigerd


def t_analist():
    from kern import werkdb
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    c = werkdb.verbind(timeout=5, schrijven=False)
    try:
        n, h, st, gw = herhalingen(c, sinds())
    except Exception as ex:
        return "ok", f"nog geen analist-stappen ({type(ex).__name__})", ""
    finally:
        c.close()
    if not n:
        return "ok", "nog geen AI-keuzes van de analist sinds ext52", ""
    deel = h / n
    txt = f"{n} AI-keuzes: {h} herhalingen ({deel:.0%}), {st} keer gestopt, {gw} geweigerd"
    if n >= 20 and deel > 0.25:
        return "let op", txt + " — meer dan 1 op 4 is een stap die al gedaan was (vóór ext52: 62 %)", ""
    return "ok", txt, ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext52", False):
        return
    app.state.aiv_ext52 = True
    try:
        import ext19
        naam = "Analist zonder herhalingen (ext52)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("AI", naam, t_analist))
    except Exception as ex:
        log("zelftest:", repr(ex))
