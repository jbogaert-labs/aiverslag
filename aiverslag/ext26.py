# ext26: ⚡ klein model voor eenvoudige taken
#  - eenvoudige AI-taken (categorie-analyse, triage, CTI-keuze, dagrapport, geheugen) gaan naar een klein model
#    (standaard qwen3.5:4b), de jacht, het onderzoek, de samenvatting en noodmeldingen blijven op het grote model
#  - geeft het kleine model geen geldige JSON terug, dan wordt dezelfde vraag automatisch opnieuw aan het grote model gesteld
#  - in de fasetijden/ai-stats zie je per fase welk model draaide; de zelftest controleert of het model er is
#  Instellen in /etc/aiverslag.env (optioneel):
#    MODEL_KLEIN=qwen3.5:4b          (leeg = uit)
#    MODEL_KLEIN_FASES=categorie-analyse,triage,cti-keuze,dagrapport,geheugen
#    MODEL_KLEIN_PLAKT=triage,cti-keuze,dagrapport,geheugen   (ext40: op het grote model blijven als dat al geladen is)
# Laden:  onderaan collect.py (na ext25): import ext26; ext26.install(sys.modules[__name__])
#         onderaan app.py (na ext25):     import ext26; ext26.routes(app, guard)
import os, sys, json, time, collections
from kern import getal_uit
import requests

E = os.environ.get
C = None
BIG = E("MODEL", "qwen3.5:9b")
SMALL = E("MODEL_KLEIN", "qwen3.5:4b").strip()
FASES = {x.strip() for x in E("MODEL_KLEIN_FASES", "categorie-analyse,triage,cti-keuze,dagrapport,geheugen").split(",") if x.strip()}
# ext40: korte fasen blijven op het grote model als DAT nu geladen is en het kleine niet (een modelwissel kost 10–16 s heen en
# evenveel terug; met OLLAMA_MAX_LOADED_MODELS=1 en 8 GB VRAM passen ze niet samen). Leeg = altijd wisselen zoals vroeger.
PLAKT = {x.strip() for x in E("MODEL_KLEIN_PLAKT", "triage,cti-keuze,dagrapport,geheugen").split(",") if x.strip()}
# ext48: de categorie-analyse stuurt sinds ext40 10 bevindingen per oproep; het kleine model faalt dan vaker (lange JSON, afgekapt) en
# de hele vraag gaat opnieuw naar het grote model (twee keer laden, twee keer schrijven). Draait de analyse op het kleine model, dan
# hoogstens ANALYSE_BATCH_KLEIN bevindingen per oproep (standaard 5, zoals vóór ext40). 0 = ANALYSE_BATCH volgen.
try:
    KLEIN_BATCH = max(0, getal_uit("ANALYSE_BATCH_KLEIN", 5))
except ValueError:
    KLEIN_BATCH = 5
OLL = E("OLLAMA", "http://127.0.0.1:11434")
STAT = collections.defaultdict(lambda: {"klein": 0, "groot": 0, "terug": 0, "geen_wissel": 0})
_OK = {"t": 0, "v": None}
_PS = {"t": 0, "v": set()}


def geladen():
    """Namen van de modellen die Ollama nu in het geheugen heeft (/api/ps, 5 s onthouden)."""
    if time.time() - _PS["t"] < 5:
        return _PS["v"]
    try:
        v = {m.get("name") or m.get("model") for m in (requests.get(OLL + "/api/ps", timeout=3).json().get("models") or [])}
    except Exception:
        v = set()
    _PS.update(t=time.time(), v=v)
    return v


def available():
    if not SMALL: return False
    if _OK["v"] is not None and time.time() - _OK["t"] < 600: return _OK["v"]
    try:
        tags = [m.get("name") for m in requests.get(OLL + "/api/tags", timeout=5).json().get("models", [])]
        v = SMALL in tags or (":" not in SMALL and any(t.split(":")[0] == SMALL for t in tags))
    except Exception: v = False
    _OK.update(t=time.time(), v=v)
    return v


def _wachter():
    """ext55: kern/aiwachter, of None (zonder kern)."""
    try:
        from kern import aiwachter
        return aiwachter
    except ImportError:
        return None


def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext12
    oan = getattr(C, "analyse", None)
    if oan is not None and KLEIN_BATCH and "categorie-analyse" in FASES:
        def analyse(cat, facts, existing):
            groot = getattr(C, "ANALYSE_BATCH", KLEIN_BATCH)
            if not (SMALL and groot > KLEIN_BATCH and available()):
                return oan(cat, facts, existing)
            C.ANALYSE_BATCH = KLEIN_BATCH
            try: return oan(cat, facts, existing)
            finally: C.ANALYSE_BATCH = groot
        C.analyse = analyse
    _post = requests.post
    def post(url, *a, **k):
        j = k.get("json")
        if not (SMALL and isinstance(j, dict) and ("/api/generate" in str(url) or "/api/chat" in str(url)) and j.get("model") == BIG):
            return _post(url, *a, **k)
        try: ph = ext12.phase()
        except Exception: ph = "overig"
        if ph not in FASES or not available():
            STAT[ph]["groot"] += 1
            return _post(url, *a, **k)
        if ph in PLAKT:
            g = geladen()
            if BIG in g and SMALL not in g:
                STAT[ph]["groot"] += 1; STAT[ph]["geen_wissel"] += 1
                return _post(url, *a, **k)
        j2 = dict(j, model=SMALL); k2 = dict(k, json=j2)
        r = _post(url, *a, **k2)
        bad = False
        try:
            body = r.json()
            if isinstance(body, dict) and body.get("error"):
                # ext55: een fout van Ollama zelf (bv. een CUDA-fout) is geen slecht antwoord: niet nog eens aan het grote model
                # vragen; llm.llm meldt ze aan de AI-wachter
                STAT[ph]["klein"] += 1
                return r
            if j.get("format"):
                txt = body.get("response") if "/api/generate" in str(url) else (body.get("message") or {}).get("content")
                json.loads(txt or "")
            if body.get("done_reason") == "length": bad = True
        except Exception: bad = True
        if bad:
            # ext55: geen tweede oproep als de AI-wachter het model intussen uitzette; in de uurrun ook voor de tweede oproep de
            # begrensde tijdslimiet (minder dan 15 s tot de harde grens → AIUit, die gaat gewoon door naar boven)
            aw = _wachter()
            if aw and aw.uit():
                print(f"klein model gaf geen bruikbaar antwoord in fase {ph}; geen tweede oproep: AI uit", file=sys.stderr)
                return r
            if aw and k.get("timeout"):
                k = dict(k, timeout=aw.begrens_timeout(k["timeout"]))
            STAT[ph]["terug"] += 1
            print(f"klein model gaf geen bruikbaar antwoord in fase {ph}, opnieuw met {BIG}", file=sys.stderr)
            return _post(url, *a, **k)
        STAT[ph]["klein"] += 1
        return r
    requests.post = post
    # na de run: statistiek in de log en in de fasetijden
    orun = C.run
    def run():
        STAT.clear()
        try: return orun()
        finally:
            if STAT:
                print("modelkeuze: " + json.dumps({k: dict(v) for k, v in STAT.items()}), file=sys.stderr, flush=True)
                try:
                    c = C.db()
                    try:
                        t = json.loads(C.getmeta(c, "tijden") or "{}")
                        t["modellen"] = {"klein": SMALL if available() else "", "groot": BIG, "per_fase": {k: dict(v) for k, v in STAT.items()}}
                        C.setmeta(c, "tijden", json.dumps(t)); c.commit()
                    finally: c.close()
                except Exception: pass
    C.run = run


def t_small():
    if not SMALL: return "niet ingesteld", "MODEL_KLEIN is leeg: alles draait op het grote model", ""
    if not available(): return "let op", f"{SMALL} is niet geïnstalleerd in Ollama: het grote model doet ook het kleine werk", f"ollama pull {SMALL}"
    try:
        c = C.db()
        try: m = (json.loads(C.getmeta(c, "tijden") or "{}").get("modellen") or {}).get("per_fase") or {}
        finally: c.close()
    except Exception: m = {}
    kl = sum(v.get("klein", 0) for v in m.values()); tr = sum(v.get("terug", 0) for v in m.values())
    st = "ok" if not kl or tr / max(1, kl + tr) < 0.3 else "let op"
    return st, f"{SMALL} voor {', '.join(sorted(FASES))}; vorige run {kl} calls klein, {tr} keer terug naar {BIG}", \
           ("Het kleine model faalt vaak: zet MODEL_KLEIN= leeg of kies een ander model." if st != "ok" else "")


def routes(app, guard):
    import collect
    install(collect)
    try:
        import ext19
        if not any(n == "Klein model" for _, n, _ in ext19.CHECKS): ext19.CHECKS.append(("AI", "Klein model", t_small))
    except Exception: pass
