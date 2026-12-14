# kern/hooks.py — de expliciete haakpunten van fase 0, in plaats van stack-inspectie en monkeypatching:
#  llm(...)        één chokepoint voor elke AI-oproep: zet de ROL (wie roept: samenvatting, onderzoek, chat, jacht …) en de
#                  tijdslimiet en roept llm.llm aan — dus ook via de ext12-statistiek, de v2/v3/v4-context (aikoppel + gateway) en
#                  de done_reason-controle. `with als("samenvatting"):` doet hetzelfde voor code die llm.llm zelf aanroept.
#  feiten(cat, f)  de ruwe feiten van elke verzamelaar (C.COLL) — luisteraars: v3 (oordelen in de run) …
#  run_einde(info) na elke run, ook na een fout of SIGTERM — luisteraars: v3 (verhalen), statistiek …
#  De webkant (guard-dependency die same-origin GET toelaat) staat in kern/web.py.
import os, sys, time, threading, contextlib, contextvars

ROL = contextvars.ContextVar("aiverslag_rol", default=None)
TIMEOUT = contextvars.ContextVar("aiverslag_llm_timeout", default=None)
_LUISTER = {"feiten": [], "run_einde": [], "oproep_klaar": []}
_S = {"per_rol": {}, "s_per_rol": {}, "fout": {}, "lock": threading.Lock()}


@contextlib.contextmanager
def als(rol=None, timeout=None):
    """Elke AI-oproep binnen dit blok telt als oproep van `rol` en krijgt deze tijdslimiet (seconden)."""
    t1 = ROL.set(rol) if rol else None
    t2 = TIMEOUT.set(float(timeout)) if timeout else None
    try:
        yield
    finally:
        if t2 is not None:
            TIMEOUT.reset(t2)
        if t1 is not None:
            ROL.reset(t1)


def huidige_rol():
    return ROL.get()


def tijdslimiet(standaard=300.0):
    """Tijdslimiet voor één AI-oproep: die van het lopende als()-blok, anders LLM_TIMEOUT (standaard 300 s)."""
    t = TIMEOUT.get()
    if t:
        return float(t)
    try:
        return float(os.environ.get("LLM_TIMEOUT") or standaard)
    except ValueError:
        return float(standaard)


def llm(model, prompt, schema=None, ctx=8192, predict=800, temp=0.3, think=False, keep="10m", rol=None, timeout=None):
    """Eén AI-oproep via llm.llm, met rol en tijdslimiet. Geeft de tekst van het model (of werpt, zoals llm.llm)."""
    import llm as _llm
    naam = rol or ROL.get() or "?"
    t0 = time.time()
    with als(rol, timeout):
        try:
            return _llm.llm(model, prompt, schema, ctx, predict, temp, think, keep)
        except Exception as ex:
            with _S["lock"]:
                _S["fout"][naam] = f"{type(ex).__name__}: {ex}"[:200]
            raise
        finally:
            with _S["lock"]:
                _S["per_rol"][naam] = _S["per_rol"].get(naam, 0) + 1
                _S["s_per_rol"][naam] = round(_S["s_per_rol"].get(naam, 0.0) + time.time() - t0, 1)


def stats():
    with _S["lock"]:
        return {"per_rol": dict(_S["per_rol"]), "s_per_rol": dict(_S["s_per_rol"]), "fout": dict(_S["fout"]),
                "luisteraars": {k: [f"{getattr(f, '__module__', '?')}.{getattr(f, '__name__', '?')}" for f in v] for k, v in _LUISTER.items()}}


# ---------------------------------------------------------------- luisteraars
def op(naam, fn):
    """Registreert fn als luisteraar voor haakpunt `naam` (één keer, ook als install() twee keer loopt)."""
    lijst = _LUISTER.setdefault(naam, [])
    sleutel = (getattr(fn, "__module__", None), getattr(fn, "__qualname__", None))
    if not any((getattr(f, "__module__", None), getattr(f, "__qualname__", None)) == sleutel for f in lijst):
        lijst.append(fn)
    return fn


def roep(naam, *a, **k):
    """Roept alle luisteraars aan; een fout in één luisteraar stopt de rest (en de run) nooit."""
    for fn in list(_LUISTER.get(naam, ())):
        try:
            fn(*a, **k)
        except Exception as ex:
            print(f"kern.hooks {naam}: {getattr(fn, '__module__', '?')}.{getattr(fn, '__name__', '?')}: {ex!r}", file=sys.stderr, flush=True)


def op_feiten(fn):
    return op("feiten", fn)


def op_run_einde(fn):
    return op("run_einde", fn)


def feiten(cat, uitvoer):
    """Na elke verzamelaar (collect.run): de bevindingen (dicts met key/titel/feiten …) van categorie `cat`."""
    roep("feiten", cat, uitvoer)


def run_einde(info):
    """Na elke run: {'ok': bool, 'duur_s': float, 'fout': str, 'afgebroken': bool, 'ts': int}."""
    roep("run_einde", info)


def op_oproep(fn):
    """ext42: luisteraar na elke AI-oproep (promptlog, budget, metingen): fn(payload, antwoord, s, fout)."""
    return op("oproep_klaar", fn)


def oproep_klaar(payload, antwoord, s, fout):
    """ext42: na elke Ollama-oproep van llm.llm (ook bij een fout of time-out): de payload (prompt, model, options), het
    ruwe antwoord (dict met response, tokens en duren, of None), de wandkloktijd in seconden en de uitzondering (of None).
    Luisteraars mogen niets veranderen; hun fouten blijven binnen roep()."""
    if _LUISTER.get("oproep_klaar"):
        roep("oproep_klaar", payload, antwoord, s, fout)
