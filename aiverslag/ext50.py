# ext50 — na V5: verdieping (🔭 Inzicht 50.0). Na de snellere GPU duurt de uurrun ±6 min; de vrijgekomen tijd gaat naar meer en
# dieper AI-werk, binnen een doel van RUN_TARGET_MIN (12 min) en een plafond van RUN_MAX_MIN (15 min).
#  - kern/runtijd.py: de klok van de run. Jacht, verkenning en onderzoek beginnen niets meer na het plafond (min. reserve).
#  - werkfactor i.p.v. alleen een rem (ext7 ADAPT): na een korte run groeien jachtaanwijzingen, opvolging, verkenning, het aantal
#    onderzoeken en hun tijdsbudget mee (tot RUN_GROEI_MAX, standaard 2×), na een lange krimpen ze (tot 0,25×).
#  - investigate.py: INV_MAX telt alleen de onderzoeken van open items (de jacht at die plaatsen vroeger op).
#  - kern/verdieping.py: met de tijd die tot het doel overblijft een tweede mening op elk nieuw zwaar oordeel en een verbandanalyse
#    over alle open zware bevindingen.
# Dit bestand: de klok en werkfactor rond collect.run, en de zelftestcontrole.
# Inhaken: onderaan app.py `import ext50; ext50.routes(app, guard)` en onderaan collect.py `import ext50; ext50.install(sys.modules[__name__])`.
import sys, json, time

VERSIE = "50.0"


def log(*a):
    print("ext50:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- werkfactor
def niveau(f):
    """De oude remtrap (0–3) voor wat die nog toont: 0 = geen rem."""
    return 0 if f >= 0.95 else 1 if f >= 0.6 else 2 if f >= 0.33 else 3


def factor_toepassen(f):
    import ext7, hunt, investigate as I
    if not ext7.BASE:
        ext7.adapt_apply(0)                                  # legt de basiswaarden (uit /etc/aiverslag.env) vast
    B = ext7.BASE
    B.setdefault("INV_MAX", I.INV_MAX)
    B.setdefault("INV_BUDGET_S", I.INV_BUDGET_S)
    hunt.EXPL_N = min(6, max(1, round(B["EXPL_N"] * f)))
    hunt.HUNT_LEADS = max(2, round(B["HUNT_LEADS"] * f))
    hunt.HUNT_FOLLOW = max(2, round(B["HUNT_FOLLOW"] * f))
    hunt.HUNT_BUDGET = max(300, int(B["HUNT_BUDGET"] * f))
    I.INV_MAX = max(1, round(B["INV_MAX"] * f))
    I.INV_BUDGET_S = max(300, int(B["INV_BUDGET_S"] * f))
    try:                                                     # meer tijd: de verkenning vaker (nooit minder vaak dan ingesteld)
        import ext12
        B.setdefault("EXPLORE_EVERY", ext12.EXPLORE_EVERY)
        ext12.EXPLORE_EVERY = max(1, round(B["EXPLORE_EVERY"] / max(1.0, f)))
    except Exception:
        pass


def huidige_factor(C, c):
    import ext7
    if not ext7.ADAPT:
        return 1.0
    try:
        return float(C.getmeta(c, "werkfactor") or 1.0)
    except ValueError:
        return 1.0


def adapt(c, dur):
    """Vervangt ext7.adapt: dezelfde plek in de run, maar de factor kan ook boven 1 groeien."""
    import ext7
    from kern import runtijd
    C = ext7.C
    try:
        from kern import aiwachter
        if aiwachter.run_zonder_ai():                         # ext55: een run zonder AI is kort om de verkeerde reden
            f = huidige_factor(C, c)
            log(f"werkfactor ongewijzigd: run zonder AI (×{f:g})")
            factor_toepassen(f)
            return niveau(f)
    except ImportError:
        pass
    f = runtijd.werkfactor(huidige_factor(C, c), dur) if ext7.ADAPT else 1.0
    C.setmeta(c, "werkfactor", str(f))
    C.setmeta(c, "adapt_lvl", niveau(f))
    factor_toepassen(f)
    return niveau(f)


# ---------------------------------------------------------------- collect-proces (uurrun)
def install(C):
    if getattr(C, "_ext50", False):
        return
    C._ext50 = True
    try:
        import ext7
        from kern import runtijd
        ext7.TARGET_S = runtijd.doel_s()
        ext7.adapt = adapt
        import ext12                                         # AI-statistiek per fase: de verdieping apart (eerste treffer telt)
        for paar in (("tweede_mening", "tweede mening"), ("verbanden", "verbanden")):
            if paar not in ext12.PHASE:
                ext12.PHASE.insert(0, paar)
        c = C.db()
        try:
            factor_toepassen(huidige_factor(C, c))
        finally:
            c.close()
    except Exception as ex:
        log("werkfactor:", repr(ex))
    orun = C.run

    def run(*a, **k):
        from kern import runtijd
        runtijd.start()
        t0 = time.time()
        try:
            return orun(*a, **k)
        finally:
            try:                                             # ext55: meta ai_status (alleen als collect.run de proef deed)
                from kern import aiwachter
                aiwachter.run_einde(time.time() - t0)
            except Exception as ex:
                log("ai-wachter:", repr(ex))
            runtijd.stop()
            try:
                _tijden_aanvullen(C)
            except Exception as ex:
                log("tijden:", repr(ex))
    C.run = run


def _tijden_aanvullen(C):
    """De werkfactor en de verdieping bij de fasetijden (Systeem en Verslag tonen ze)."""
    c = C.db()
    try:
        tij = json.loads(C.getmeta(c, "tijden") or "{}")
        if not tij or time.time() - (tij.get("ts") or 0) > 600:
            return
        tij["werkfactor"] = huidige_factor(C, c)
        try:
            v = json.loads(C.getmeta(c, "verdieping_stats") or "{}")
        except ValueError:
            v = {}
        if v and v.get("ts", 0) >= tij["ts"] - 3600:
            tij["verdieping"] = {k: v.get(k) for k in ("bevestigd", "afgezwakt", "onzeker", "verbanden", "rondgang", "denken", "geen_tijd", "s")}
        import hunt, investigate as I
        tij.setdefault("jacht", {}).update({"opvolging": hunt.HUNT_FOLLOW, "onderzoek": I.INV_MAX})
        C.setmeta(c, "tijden", json.dumps(tij))
        c.commit()
    finally:
        c.close()


# ---------------------------------------------------------------- zelftest
def t_verdieping():
    import os, collect
    from kern import runtijd
    c = collect.db()
    try:
        f = huidige_factor(collect, c)
        try:
            v = json.loads(collect.getmeta(c, "verdieping_stats") or "{}")
        except ValueError:
            v = {}
    finally:
        c.close()
    doel = f"doel {runtijd.doel_s() / 60:g} min, plafond {runtijd.max_s() / 60:g} min" if runtijd.max_s() else f"doel {runtijd.doel_s() / 60:g} min, geen plafond"
    if os.environ.get("VERDIEPING", "1") != "1":
        return "let op", f"verdieping uit (VERDIEPING=0); werkfactor ×{f:g}, {doel}", ""
    if not v:
        return "ok", f"werkfactor ×{f:g}, {doel}; verdieping nog niet gelopen (na de eerstvolgende uurrun)", ""
    wanneer = time.strftime("%d/%m %H:%M", time.localtime(v.get("ts") or 0))
    txt = (f"werkfactor ×{f:g}, {doel}. Laatste run ({wanneer}): tweede mening {v.get('bevestigd', 0)} bevestigd, "
           f"{v.get('afgezwakt', 0)} afgezwakt, {v.get('onzeker', 0)} onzeker; verbanden: {v.get('verband') or v.get('verbanden', 0)}")
    if v.get("geen_tijd"):
        txt += "; geen tijd meer voor: " + ", ".join(v["geen_tijd"])
    return "ok", txt, ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext50", False):
        return
    app.state.aiv_ext50 = True
    try:
        import ext19
        naam = "Verdieping en werkfactor (ext50)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("AI", naam, t_verdieping))
    except Exception as ex:
        log("zelftest:", repr(ex))
