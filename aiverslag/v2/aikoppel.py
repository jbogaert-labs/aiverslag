# v2/aikoppel.py — koppeling met de bestaande AI-aanroep van v1 (llm.llm), zonder v1-code te wijzigen.
#  1) Vakkennis + eigen infrastructuur komen achteraan in elke prompt waarin een patroon voorkomt (prefix blijft gelijk,
#     dus de KV-cache van Ollama blijft bruikbaar).
#  2) Het model blijft geladen tussen de uurlijkse runs (LLM_KEEP, standaard 65m) -> geen 30 s laadtijd meer per run.
#     Een expliciete '0' (model nu vrijgeven) wordt nooit overschreven.
#  3) Meet per run: duur, AI-tijd, aantal oproepen, verrijkte prompts -> 🔭 Inzicht › Vooruitblik.
import re, sys, time, inspect, functools, threading

from . import kern, kennis, context

_S = {"aan": False, "calls": 0, "verrijkt": 0, "context": 0, "s": 0.0, "per_model": {}, "keep": None, "fout": "", "lock": threading.Lock()}


def _extra(prompt):
    """Vakkennis + gemeten context (v2) + gecontroleerde oordelen/oorzaken/incidenten per aanroeper (v3) voor achteraan de prompt."""
    k = kennis.blok(prompt) if kern.aan("KENNIS_IN_PROMPT", True) else ""
    try:
        x = context.blok(prompt)
    except Exception as ex:
        _S["fout"] = "context: " + repr(ex)[:180]
        x = ""
    v3 = ""
    try:
        from v3 import gateway
        v3 = gateway.extra(prompt)
    except ImportError:
        pass
    except Exception as ex:
        _S["fout"] = "v3: " + repr(ex)[:180]
    v4 = ""
    try:
        from v4 import ai as v4ai
        v4 = v4ai.blok(prompt)
    except ImportError:
        pass
    except Exception as ex:
        _S["fout"] = "v4: " + repr(ex)[:180]
    if k:
        _S["verrijkt"] += 1
    if x:
        _S["context"] += 1
    if v3:
        _S["v3"] = _S.get("v3", 0) + 1
    if v4:
        _S["v4"] = _S.get("v4", 0) + 1
    bs = ""
    try:                                   # ext42: promptfragment van de actieve bijsturing voor deze rol (vijfde laag)
        from kern import bijsturing as _bs
        from v3 import gateway as _gw
        bs = _bs.fragment(_gw.rol())
        if bs:
            _S["bijsturing"] = _S.get("bijsturing", 0) + 1
    except ImportError:
        pass
    except Exception as ex:
        _S["fout"] = "bijsturing: " + repr(ex)[:180]
    return k + x + v3 + v4 + bs
_DUUR = re.compile(r"(\d+(?:\.\d+)?)(ms|h|m|s|d)")


def duur_s(x):
    """'5m' -> 300, '1h30m' -> 5400, 300 -> 300, '-1' -> oneindig, '0' -> 0, None/'' -> None."""
    if x is None or x is inspect.Parameter.empty:
        return None
    if isinstance(x, bool):
        return None
    if isinstance(x, (int, float)):
        return float("inf") if x < 0 else float(x)
    s = str(x).strip().lower()
    if not s:
        return None
    if s.startswith("-"):
        return float("inf")
    try:
        return float(s)
    except ValueError:
        pass
    delen = _DUUR.findall(s)
    if not delen:
        return None
    return sum(float(n) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}[e] for n, e in delen)


def _parameters(f, diepte=6):
    """Echte parameters van llm.llm, ook als een andere extensie die al inwikkelde (via __wrapped__ of de closure)."""
    while f is not None and diepte > 0:
        try:
            ps = [p for p in inspect.signature(f, follow_wrapped=False).parameters.values()
                  if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)]
        except (TypeError, ValueError):
            ps = []
        if ps:
            return ps
        nxt = getattr(f, "__wrapped__", None)
        if nxt is None:
            for cel in getattr(f, "__closure__", None) or ():
                try:
                    v = cel.cell_contents
                except ValueError:
                    continue
                if callable(v) and getattr(v, "__module__", "") in ("llm", getattr(f, "__module__", "")) and v is not f:
                    nxt = v
                    break
        f, diepte = nxt, diepte - 1
    return None


def _ast_parameters(f):
    """Laatste redmiddel: de parameters van 'def llm(...)' uit de broncode van llm.py lezen."""
    try:
        import ast
        mod = sys.modules.get("llm")
        boom = ast.parse(inspect.getsource(mod))
    except Exception:
        return None, {}
    for knoop in ast.walk(boom):
        if isinstance(knoop, ast.FunctionDef) and knoop.name == "llm":
            args = knoop.args
            namen = [a.arg for a in args.posonlyargs + args.args] + [a.arg for a in args.kwonlyargs]
            defaults = {}
            pos = args.posonlyargs + args.args
            for a, dflt in zip(pos[len(pos) - len(args.defaults):], args.defaults):
                try:
                    defaults[a.arg] = ast.literal_eval(dflt)
                except Exception:
                    pass
            for a, dflt in zip(args.kwonlyargs, args.kw_defaults):
                if dflt is not None:
                    try:
                        defaults[a.arg] = ast.literal_eval(dflt)
                    except Exception:
                        pass
            return namen, defaults
    return None, {}


def installeer():
    """Wikkelt llm.llm één keer per proces. Geeft True als de koppeling actief is."""
    if _S["aan"]:
        return True
    try:
        import llm
    except Exception as ex:
        _S["fout"] = f"geen llm-module: {ex}"
        return False
    orig = getattr(llm, "llm", None)
    if orig is None:
        _S["fout"] = "llm.llm bestaat niet"
        return False
    if getattr(orig, "_inzicht", False):
        _S["aan"] = True
        return True
    params = _parameters(orig)
    if params:
        namen = [p.name for p in params]
        defaults = {p.name: p.default for p in params if p.default is not inspect.Parameter.empty}
        _S["signatuur"] = "inspect"
    else:
        namen, defaults = _ast_parameters(orig)
        namen = namen or []
        _S["signatuur"] = "broncode" if namen else "onbekend"
    p_idx = namen.index("prompt") if "prompt" in namen else 1
    p_naam = namen[p_idx] if p_idx < len(namen) else "prompt"
    k_naam = next((n for n in ("keep", "keep_alive", "keepalive") if n in namen), None)
    k_idx = namen.index(k_naam) if k_naam else None
    k_def = defaults.get(k_naam) if k_naam else None
    keep = kern.E("LLM_KEEP", "65m")
    keep_s = duur_s(keep) if str(keep).lower() not in ("0", "uit", "off", "nee") else None
    _S["keep"] = keep if keep_s else None

    @functools.wraps(orig)
    def llm_inzicht(*a, **k):
        rol_, tijd_ = k.pop("rol", None), k.pop("timeout", None)        # ext40: llm.llm(…, rol=…, timeout=…)
        if rol_ or tijd_:
            try:
                from kern import hooks
            except ImportError:
                hooks = None
            if hooks is not None:
                with hooks.als(rol_, tijd_):
                    return llm_inzicht(*a, **k)
        t0 = time.time()
        model = a[0] if a else k.get(namen[0] if namen else "model", "?")
        try:
            if p_idx is not None and len(a) > p_idx and isinstance(a[p_idx], str):
                extra = _extra(a[p_idx])
                if extra:
                    a = a[:p_idx] + (a[p_idx] + extra,) + a[p_idx + 1:]
            elif isinstance(k.get(p_naam), str):
                extra = _extra(k[p_naam])
                if extra:
                    k[p_naam] = k[p_naam] + extra
            if keep_s and not k_naam:
                for kn in ("keep", "keep_alive"):
                    if kn in k:
                        huidig = duur_s(k[kn])
                        if huidig is None or 0 < huidig < keep_s:
                            k[kn] = keep
            elif keep_s and k_naam:
                if len(a) > k_idx:
                    huidig = duur_s(a[k_idx])
                    if huidig is None or 0 < huidig < keep_s:
                        a = a[:k_idx] + (keep,) + a[k_idx + 1:]
                else:
                    huidig = duur_s(k.get(k_naam, k_def))
                    if huidig is None or 0 < huidig < keep_s:
                        k[k_naam] = keep
        except Exception as ex:
            _S["fout"] = repr(ex)[:200]
        try:
            return orig(*a, **k)
        finally:
            dt = time.time() - t0
            with _S["lock"]:
                _S["calls"] += 1
                _S["s"] += dt
                pm = _S["per_model"].setdefault(str(model), [0, 0.0])
                pm[0] += 1
                pm[1] += dt

    llm_inzicht._inzicht = True
    llm.llm = llm_inzicht
    _S["aan"] = True
    return True


def installeer_run(C):
    """Meet elke v1-run (duur, AI-tijd, oproepen, verrijkte prompts) en bewaart dat in inzicht.db."""
    orun = getattr(C, "run", None)
    if orun is None or getattr(orun, "_inzicht", False):
        return

    @functools.wraps(orun)
    def run(*a, **k):
        t0 = time.time()
        s0 = (_S["calls"], _S["s"], _S["verrijkt"], _S["context"], _S.get("v3", 0))
        try:
            return orun(*a, **k)
        finally:
            try:
                c = kern.db()
                try:
                    ts = kern.nu()
                    d = {"ts": ts, "run_s": round(time.time() - t0, 1), "ai_s": round(_S["s"] - s0[1], 1), "ai_calls": _S["calls"] - s0[0],
                         "kennis_prompts": _S["verrijkt"] - s0[2], "context_prompts": _S["context"] - s0[3], "v3_prompts": _S.get("v3", 0) - s0[4],
                         "keep": _S["keep"],
                         "per_model": {m: [n, round(s, 1)] for m, (n, s) in _S["per_model"].items()}}
                    kern.meting(c, "v1.run_s", d["run_s"], ts)
                    if d["ai_calls"]:
                        kern.meting(c, "v1.ai_s", d["ai_s"], ts)
                        kern.meting(c, "v1.ai_calls", d["ai_calls"], ts)
                        kern.meting(c, "v1.kennis_prompts", d["kennis_prompts"], ts)
                    kern.mset(c, "ai_laatste_run", d)
                    c.commit()
                finally:
                    c.close()
                kennis.flush()
            except Exception as ex:
                print("inzicht: run-meting:", repr(ex), file=sys.stderr)

    run._inzicht = True
    C.run = run


def stats():
    return {"actief": _S["aan"], "signatuur": _S.get("signatuur", ""), "oproepen": _S["calls"], "verrijkt": _S["verrijkt"], "context": _S["context"],
            "v3": _S.get("v3", 0), "v4": _S.get("v4", 0), "ai_s": round(_S["s"], 1), "keep": _S["keep"],
            "fout": _S["fout"], "per_model": {m: [n, round(s, 1)] for m, (n, s) in _S["per_model"].items()}}
