# ext51 — na V5: lessen uit de eerste export (🔭 Inzicht 51.0). De export van 18/10/2026 (7 dagen) toonde:
#  - de ernst van een item sprong heen en weer: 318 wissels over 272 items, 25 items wisselden 4 keer of meer (soms elke run).
#    Oorzaak: v3 las als invoer de ernst die het vorige run zelf had teruggeschreven, en de conflictcontrole vergeleek items op die
#    teruggeschreven ernst. 207 van de 318 wissels gebeurden zo. v3/oordeel.py houdt nu de basis-ernst vast (V3_STABIEL) en
#    verandert een uitkomst die net op de grens ligt pas na een duidelijk verschil (V3_HYSTERESE, in prioriteitspunten).
#  - de tweede mening (ext50) vroeg elk item twee keer: qwen3 met denken én een JSON-schema gaf een leeg antwoord. kern/verdieping.py
#    denkt nu zonder schema en leest de JSON uit het antwoord; lukt dat drie keer niet, dan 7 dagen zonder denken.
#  - de run bleef op ±3,5 min, ook met werkfactor 2: de jacht had weinig nieuwe aanwijzingen. De rondgang (kern/verdieping.py) vult
#    de tijd tot het doel met een tweede mening over oudere open zware bevindingen; een item zakt daardoor hoogstens één keer.
# Dit bestand: de zelftestcontrole. Inhaken: onderaan app.py `import ext51; ext51.routes(app, guard)`.
import sys, time

VERSIE = "51.0"


def log(*a):
    print("ext51:", *a, file=sys.stderr, flush=True)


def springers(c, uren=24, drempel=3):
    """Wissels van de ernst in oordeel_log (inzicht.db) in de laatste `uren`: (wissels, items met ≥ drempel wissels)."""
    grens = int(time.time()) - uren * 3600
    per = {}
    for r in c.execute("SELECT key, sev_nieuw FROM oordeel_log WHERE ts>=? ORDER BY ts", (grens,)):
        per.setdefault(r[0], []).append(r[1])
    wissels = {k: sum(1 for a, b in zip(v, v[1:]) if a != b) for k, v in per.items()}
    return sum(wissels.values()), sorted((k for k, n in wissels.items() if n >= drempel), key=lambda k: -wissels[k])


def t_stabiel():
    from v2 import kern
    if not kern.aan("V3_STABIEL", True):
        return "let op", "stabiele ernst uit (V3_STABIEL=0): de ernst kan elke run wisselen", ""
    c = kern.db()
    try:
        n, sp = springers(c)
    except Exception as ex:
        return "ok", f"stabiele ernst aan; nog geen oordeel_log ({type(ex).__name__})", ""
    finally:
        c.close()
    txt = f"stabiele ernst aan (hysterese {kern.EF('V3_HYSTERESE', 0.8):g}); laatste 24 u: {n} wissels van de ernst"
    if sp:
        return "let op", txt + f", {len(sp)} items wisselden 3 keer of meer (bv. {sp[0]})", ""
    return "ok", txt + ", geen item wisselde 3 keer of meer", ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext51", False):
        return
    app.state.aiv_ext51 = True
    try:
        import ext19
        naam = "Stabiele ernst (ext51)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("AI", naam, t_stabiel))
    except Exception as ex:
        log("zelftest:", repr(ex))
