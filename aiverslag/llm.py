import os, time, requests
FAST = os.environ.get("MODEL", "qwen3.5:9b")
DEEP = os.environ.get("INV_MODEL") or FAST
OLLAMA = os.environ.get("OLLAMA", "http://127.0.0.1:11434")

# ext40: één AI-pad. Alle AI-oproepen (ook samenvatting, onderzoek en chat) lopen via llm.llm, dus via de ext12-statistiek en de
# v2/v3/v4-context (aikoppel + gateway). rol/timeout: zie kern/hooks.py — `rol` bepaalt welke gecontroleerde context v2/v3/v4
# achteraan de prompt zetten (aikoppel neemt die argumenten af vóór deze functie); timeout standaard LLM_TIMEOUT (300 s) i.p.v. 1500.

def _timeout(timeout=None):
    if timeout:
        return float(timeout)
    try:
        from kern import hooks
        return hooks.tijdslimiet()
    except Exception:
        try: return float(os.environ.get("LLM_TIMEOUT") or 300)
        except ValueError: return 300.0

def _wachter():
    """ext55: kern/aiwachter (None zonder kern: llm.py werkt dan zoals vroeger)."""
    try:
        from kern import aiwachter
        return aiwachter
    except ImportError:
        return None

def _taal(prompt):
    """ext65: de AI schrijft in de taal van de server (AIV_TAAL); zonder kern: de prompt zelf."""
    try:
        from kern import taal
        return taal.ai_prompt(prompt)
    except Exception:
        return prompt

def llm(model, prompt, schema=None, ctx=8192, predict=800, temp=0.3, think=False, keep="10m", rol=None, timeout=None):
    prompt = _taal(prompt)
    p = {"model": model, "prompt": prompt, "stream": False, "keep_alive": keep,
         "options": {"num_ctx": ctx, "num_predict": predict, "temperature": temp, "repeat_penalty": 1.1}}
    if schema is not False: p["format"] = schema or "json"
    if model.startswith("qwen3"): p["think"] = think
    # ext55: de AI-wachter. Staat het model uit, dan AIUit vóór de oproep (geen rij in de promptlog: die telt alleen echte
    # mislukkingen); in de uurrun wordt de tijdslimiet begrensd (AI_RUN_TIMEOUT_S en de harde grens van de run).
    aw, to = _wachter(), _timeout(timeout)
    if aw:
        try:
            aw.poort()
            to = aw.begrens_timeout(to)
        except aw.AIUit:
            raise
        except Exception:                              # een fout in de wachter zelf blokkeert de AI nooit
            pass
    t0, t1, r, fout = time.time(), None, None, None
    try:
        r = requests.post(OLLAMA + "/api/generate", json=p, timeout=to).json()
        if r.get("done_reason") == "length": raise ValueError("afgekapt: num_predict te laag")
        if "response" not in r: raise ValueError("Ollama gaf geen antwoord: " + str(r.get("error") or r)[:200])
        return r["response"]
    except BaseException as ex:
        fout, t1 = ex, time.time()
        if aw and isinstance(ex, Exception):           # nooit Afgebroken/SystemExit/KeyboardInterrupt (BaseException)
            try: aw.na_fout(ex, to)
            except Exception: pass
        raise
    finally:
        _klaar(p, r, (t1 or time.time()) - t0, fout)

def _klaar(p, r, s, fout):
    """ext42: haakpunt na elke oproep (promptlog, budget, metingen). Verandert niets aan prompt, antwoord of uitzondering."""
    try:
        from kern import hooks
        hooks.oproep_klaar(p, r if isinstance(r, dict) else None, s, fout)
    except BaseException:
        pass

def unload(model):
    """Vroeger na elke run: model uit het GPU-geheugen. Sinds ext40 niet meer (het model blijft LLM_KEEP warm voor chat en
    onderzoek; Ollama wisselt zelf als een ander model nodig is). LLM_UNLOAD=1 zet het oude gedrag terug."""
    if os.environ.get("LLM_UNLOAD", "0") != "1": return
    unload_nu(model)

def unload_nu(model):
    try: requests.post(OLLAMA + "/api/generate", json={"model": model, "keep_alive": 0}, timeout=60)
    except Exception: pass
