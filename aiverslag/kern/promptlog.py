# kern/promptlog.py — AI-oproeplog (ext42): voor ELKE Ollama-oproep (via het haakpunt kern.hooks.oproep_klaar in llm.llm)
# een metriekrij in werk.db — proces, rol, fase, gevraagd en echt model, tokens, duren, done_reason, fout, bijsturingsversie —
# en voor een steekproef ook de volledige prompt en het antwoord (altijd bij een fout of afgekapt antwoord). Schrijven gebeurt
# ná de oproep en elke fout wordt ingeslikt: de AI-oproep zelf verandert nooit en wordt nooit trager dan één korte INSERT.
import os, sys, json, time, random, threading, contextvars

from . import E, EI, EF, aan, OPSLAG  # noqa: F401

RUN = contextvars.ContextVar("aiverslag_run_id", default=None)
_REG = {"ok": False}
_TEL = {}
_LOCK = threading.Lock()
_BS = {"mtime": None, "t": 0.0, "versie": None}


def bijsturing_versie():
    """Versie van de actieve bijsturing (AIV_DATA/bijsturing/actief.json), hoogstens elke 5 s opnieuw gelezen."""
    nu = time.time()
    if nu - _BS["t"] < 5:
        return _BS["versie"]
    _BS["t"] = nu
    p = os.path.join(OPSLAG, "bijsturing", "actief.json")
    try:
        m = os.stat(p).st_mtime
    except OSError:
        _BS.update(mtime=None, versie=None)
        return None
    if m != _BS["mtime"]:
        try:
            with open(p, encoding="utf-8") as f:
                _BS["versie"] = (json.load(f) or {}).get("versie")
        except Exception:
            _BS["versie"] = None
        _BS["mtime"] = m
    return _BS["versie"]


def _rol():
    try:
        from . import hooks
        r = hooks.huidige_rol()
        if r:
            return r
    except Exception:
        pass
    g = sys.modules.get("v3.gateway")
    if g is not None:
        try:
            return g.rol()
        except Exception:
            pass
    return "?"


def _fase():
    m = sys.modules.get("ext12")
    if m is not None and hasattr(m, "phase"):
        try:
            return m.phase()
        except Exception:
            return None
    return None


def _ms(ns):
    try:
        return int(int(ns) / 1e6)
    except (TypeError, ValueError):
        return None


def _steekproef(rol, fout, afgekapt):
    if fout or afgekapt:
        return True
    kans = EF("V5_PROMPTLOG_KANS", 0.2)
    if kans <= 0 or random.random() >= kans:
        return False
    dag = time.strftime("%Y-%m-%d")
    with _LOCK:
        k = (dag, rol)
        n = _TEL.get(k)
        if n is None:
            n = _telling_vandaag(dag, rol)
        if n >= EI("V5_PROMPTLOG_MAX_DAG_ROL", 30):
            _TEL[k] = n
            return False
        _TEL[k] = n + 1
    return True


def _telling_vandaag(dag, rol):
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=2)
        try:
            t0 = int(time.mktime(time.strptime(dag, "%Y-%m-%d")))
            return c.execute("SELECT COUNT(*) FROM promptlog WHERE ts>=? AND rol=? AND prompt IS NOT NULL", (t0, rol)).fetchone()[0]
        finally:
            c.close()
    except Exception:
        return 0


def luister(p, r, s, fout):
    """Luisteraar op kern.hooks.oproep_klaar. Nooit een uitzondering naar buiten."""
    if not aan("V5_PROMPTLOG", True):
        return
    try:
        from . import werkdb, meet
        r = r if isinstance(r, dict) else {}
        p = p if isinstance(p, dict) else {}
        rol = _rol()
        opties = p.get("options") or {}
        fmt = p.get("format")
        formaat = "tekst" if fmt is None else ("json" if fmt == "json" else "schema")
        afgekapt = r.get("done_reason") == "length"
        prompt, antwoord = p.get("prompt") or "", r.get("response") or ""
        tekst = _steekproef(rol, fout is not None, afgekapt)
        mx = EI("V5_PROMPTLOG_MAX_TEKENS", 20000)
        rij = (int(time.time()), meet.BRON, rol, _fase(), p.get("model"), r.get("model"), int(s * 1000), _ms(r.get("total_duration")),
               _ms(r.get("load_duration")), _ms(r.get("prompt_eval_duration")), _ms(r.get("eval_duration")), r.get("prompt_eval_count"),
               r.get("eval_count"), len(prompt), len(antwoord), opties.get("num_ctx"), opties.get("num_predict"), opties.get("temperature"),
               formaat, r.get("done_reason"), 0 if (fout is not None or afgekapt) else 1,
               (f"{type(fout).__name__}: {fout}"[:300] if fout is not None else None), bijsturing_versie(), RUN.get(),
               prompt[:mx] if tekst else None, antwoord[:mx] if tekst else None)
        c = werkdb.verbind(timeout=2)
        try:
            c.execute("INSERT INTO promptlog(ts, proces, rol, fase, model, model_echt, ms_wand, ms_totaal, ms_laden, ms_prompt, ms_gen,"
                      " tok_prompt, tok_gen, tekens_prompt, tekens_antwoord, num_ctx, num_predict, temp, formaat, done_reason, ok, fout,"
                      " bijsturing, run, prompt, antwoord) VALUES(" + ",".join("?" * 26) + ")", rij)
        finally:
            c.close()
        meet.noteer("ai", f"{rol}:{r.get('model') or p.get('model')}", s, fout=fout is not None)
    except Exception:
        pass


def registreer():
    """Eén keer per proces: de luisteraar op het haakpunt zetten."""
    if _REG["ok"]:
        return False
    try:
        from . import hooks
        hooks.op_oproep(luister)
        _REG["ok"] = True
        return True
    except Exception:
        return False


def stats(dagen=7, c=None):
    """Per rol en model: oproepen, fouten, tokens, duren (voor stats.json, performance.json en de GUI)."""
    from . import werkdb
    eigen = c is None
    c = c or werkdb.verbind(timeout=5)
    try:
        since = werkdb.nu() - int(dagen * 86400)
        uit = []
        for r in c.execute("SELECT rol, COALESCE(model_echt, model) model, COUNT(*) n, SUM(1-ok) fouten, SUM(tok_prompt) tp, SUM(tok_gen) tg,"
                           " AVG(ms_wand) ms, MAX(ms_wand) mx, AVG(ms_laden) laden, SUM(ms_gen) gen_ms, SUM(tekens_prompt) tekens,"
                           " SUM(CASE WHEN prompt IS NOT NULL THEN 1 ELSE 0 END) met_tekst FROM promptlog WHERE ts>=? GROUP BY rol, 2"
                           " ORDER BY n DESC", (since,)):
            n = r["n"] or 0
            uit.append({"rol": r["rol"], "model": r["model"], "n": n, "fouten": r["fouten"] or 0, "tok_prompt": r["tp"] or 0,
                        "tok_gen": r["tg"] or 0, "ms_gem": round(r["ms"] or 0), "ms_max": r["mx"] or 0, "laden_ms_gem": round(r["laden"] or 0),
                        "tok_per_s": round((r["tg"] or 0) / ((r["gen_ms"] or 0) / 1000), 1) if r["gen_ms"] else None,
                        "tekens_prompt": r["tekens"] or 0, "steekproef": r["met_tekst"] or 0})
        return uit
    finally:
        if eigen:
            c.close()


def percentielen(dagen=7, c=None):
    """Per rol/model p50/p95 van de wandkloktijd (ms) en gemiddelde tokens."""
    from . import werkdb
    eigen = c is None
    c = c or werkdb.verbind(timeout=5)
    try:
        since = werkdb.nu() - int(dagen * 86400)
        groepen = {}
        for r in c.execute("SELECT rol, COALESCE(model_echt, model) model, ms_wand, tok_prompt, tok_gen, ms_laden, ms_gen FROM promptlog"
                           " WHERE ts>=? ORDER BY id DESC LIMIT 20000", (since,)):
            groepen.setdefault((r["rol"], r["model"]), []).append(r)
        uit = []
        for (rol, model), rs in groepen.items():
            ms = sorted(x["ms_wand"] or 0 for x in rs)
            tg = sum(x["tok_gen"] or 0 for x in rs)
            gen = sum(x["ms_gen"] or 0 for x in rs)
            uit.append({"rol": rol, "model": model, "n": len(rs), "ms_p50": ms[len(ms) // 2], "ms_p95": ms[min(len(ms) - 1, int(.95 * (len(ms) - 1) + .5))],
                        "tok_prompt_gem": round(sum(x["tok_prompt"] or 0 for x in rs) / len(rs), 1), "tok_gen_gem": round(tg / len(rs), 1),
                        "tok_per_s": round(tg / (gen / 1000), 1) if gen else None,
                        "laden_ms_gem": round(sum(x["ms_laden"] or 0 for x in rs) / len(rs), 1)})
        return sorted(uit, key=lambda x: -x["n"])
    finally:
        if eigen:
            c.close()


def steekproef(n=50, dagen=7, c=None):
    """Tot n oproepen met volledige tekst, gelijk verdeeld over de rollen (nieuwste eerst)."""
    from . import werkdb
    if n <= 0:
        return []
    eigen = c is None
    c = c or werkdb.verbind(timeout=5)
    try:
        since = werkdb.nu() - int(dagen * 86400)
        per = {}
        for r in c.execute("SELECT * FROM promptlog WHERE ts>=? AND prompt IS NOT NULL ORDER BY id DESC LIMIT 5000", (since,)):
            per.setdefault(r["rol"] or "?", []).append(dict(r))
        uit, rollen = [], sorted(per, key=lambda k: -len(per[k]))
        i = 0
        while len(uit) < n and any(per.values()):
            rol = rollen[i % len(rollen)]
            if per[rol]:
                uit.append(per[rol].pop(0))
            i += 1
            if i > 100000:
                break
        return uit
    finally:
        if eigen:
            c.close()
