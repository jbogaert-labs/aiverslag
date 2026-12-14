# kern/aiwachter.py — ext55: de AI-wachter. Sinds de GPU op 18/10 uitviel ("CUDA error: unspecified launch failure"), wachtte elke
# AI-oproep van de uurrun 300 s op een model dat nooit antwoordde: runs van 31–46 min, of afgebroken na 3000 s. De AI-wachter merkt
# dat in seconden, laat de run zonder AI verder werken, meldt het één keer en herstelt zichzelf als de GPU terug is.
#  voorcontrole()     de proef: /api/version, een kleine generate op het grote model (met de echte num_ctx en keep_alive, dus warmt
#                     ze het model ook op) en /api/ps (staat het model in het GPU-geheugen?). Snelheid en VRAM, niet alleen 'leeft hij'.
#  poort()            vóór elke oproep in llm.llm: AIUit als het model uit is. Een verlopen 'open' (ouder dan AI_BREKER_TTL_S) proeft
#                     eerst opnieuw — één proces tegelijk (proef_slot in werk.db).
#  begrens_timeout()  in de uurrun: geen oproep langer dan AI_RUN_TIMEOUT_S en geen enkele voorbij de harde grens van de run
#                     (begin + RUN_MAX_MIN + RUN_NALOOP_S). Buiten de run: ongewijzigd.
#  na_fout()          na een mislukte oproep: een CUDA-fout zet het model meteen uit voor alle processen; een geheugentekort, een
#                     gestopte runner, een time-out of een onbereikbare Ollama eerst na een bevestigende proef (één trage oproep is geen
#                     storing; een gezonde proef van minder dan een minuut geleden ook niet; een oproep die de harde grens van de
#                     run afkapte evenmin: daarna geeft begrens_timeout() AIUit('tijd_op')).
#  run_begin/einde()  de uurrun proeft altijd bij de start (dus hoogstens een uur 'open' zonder nieuwe proef) en schrijft daarna
#                     meta ai_status (met AI of zonder, wat er overgeslagen werd).
#  overzicht(), stappen(), proef_nu()   voor de webdienst (GET/POST /api/inzicht/aiwachter) en het Stappenplan (fase V).
# Gedeelde staat: werk.db meta ai_breker (dicht/open, de laatste proef, de laatste geslaagde proef), ai_melding (één melding, één
# herinnering, één 'terug') en ai_status (de laatste uurrun). Een werk.db die niet te lezen is, telt als 'dicht': de AI wordt nooit
# geblokkeerd omdat de databank er niet is. De procesgebonden staat (_S) staat achter een threading.Lock — nooit contextvars (die
# bereiken threads niet) en nooit in collect/ext* (collect wordt in de run twee keer geladen). Proeven en meldingen lopen nooit in een
# transactie of onder het slot: een transactie leest, wijzigt en schrijft alleen de meta-rijen.
# AI_WACHTER=0: alles gaat door zoals vroeger (geen proef, geen meldingen); begrens_timeout() blijft gelden (een aparte veiligheid).
import os, sys, json, time, atexit, threading

from . import E, EI, EF, aan

VERSIE = "55.0"
SOORTEN = {"cuda": "CUDA-fout op de GPU", "timeout": "geen antwoord binnen de tijd", "onbereikbaar": "Ollama onbereikbaar",
           "cpu": "het model draait op de CPU", "traag": "het model is te traag", "fout": "Ollama gaf een fout",
           "tijd_op": "geen tijd meer in de uurrun"}
# merken van een kapotte GPU in de fouttekst van Ollama; CUDA_METEEN zet het model meteen uit, de andere komen ook voor als één
# model niet laadt (bv. bij een wissel klein ↔ groot) en vragen eerst een bevestigende proef — ook 'CUDA error: out of memory'
# (CUDA_EERST_PROEF gaat voor 'CUDA error'; een kort geheugentekort op een gezonde kaart is geen storing)
CUDA_MEERKEN = ("CUDA", "cuda", "unspecified launch failure", "runner process has terminated", "no compatible GPUs", "out of memory",
                "cudaMalloc")
CUDA_METEEN = ("CUDA error", "unspecified launch failure", "no compatible GPUs")
CUDA_EERST_PROEF = ("out of memory", "cudaMalloc")
# 'Nu proeven' (proef_nu) antwoordt binnen de 60 s van nginx (proxy_read_timeout op :8089), ook als het model hangt. Slechtste geval:
# /api/version 3 s + 5 s wachten + 3 s, de generate WEB_PROEF_S, /api/ps 3 s = 44 s, plus de werk.db-schrijfacties (gewoonlijk < 1 s)
WEB_PROEF_S = 30
PROEF_PROMPT = "Schrijf de getallen 1 tot en met 12, gescheiden door spaties."
ADVIES_GPU = ("Op de Proxmox-host: `nvidia-smi` (ziet hij de kaart?) en `dmesg -T | grep -iE 'xid|nvrm'`; herstart de host als de kaart "
              "weg is. Daarna in de container `nvidia-smi` en `systemctl restart ollama`. De volgende uurrun proeft opnieuw (of Taakbeheer › "
              "AI-wachter › Nu proeven).")
ADVIES_OLLAMA = "Ollama antwoordt niet: `systemctl status ollama` en `journalctl -u ollama -n 50` in de container."
CACHE_S = 3.0

_S = {"run": {"open": None, "ooit": False, "t0": None, "begonnen": False, "soort": None, "reden": None, "overgeslagen": {}},
      "cache": (0.0, None), "proef_ts": 0.0, "proef_ok": None, "gelogd": set()}
_LOCK = threading.Lock()
_MELDINGEN = []


class AIUit(RuntimeError):
    """Het AI-model mag nu niet gebruikt worden. Geen ValueError: ext12.llm_retry vangt alleen ValueError ('afgekapt')."""

    def __init__(self, soort, reden=""):
        self.soort, self.reden = str(soort or "fout"), str(reden or SOORTEN.get(soort, "") or "")
        super().__init__(f"AI uit ({self.soort}): {self.reden}")


def log(*a):
    print("ai-wachter:", *a, file=sys.stderr, flush=True)


def _log_eens(sleutel, *a):
    with _LOCK:
        if sleutel in _S["gelogd"]:
            return
        _S["gelogd"].add(sleutel)
    log(*a)


# ---------------------------------------------------------------- instellingen
def aan_():
    return aan("AI_WACHTER", True)


def ttl_s():
    return max(1, EI("AI_BREKER_TTL_S", 900))


def proef_s():
    return max(1, EI("AI_PROBE_S", 60))


def min_tps():
    return max(0.0, EF("AI_MIN_TPS", 8.0))


def min_vram_pct():
    return min(100, max(0, EI("AI_MIN_VRAM_PCT", 90)))


def run_timeout_s():
    return max(0, EI("AI_RUN_TIMEOUT_S", 180))


def herinner_s():
    u = EI("AI_MELD_HERINNER_U", 12)
    return max(1, u) * 3600 if u > 0 else 0


def _ctx():
    n = EI("LLM_CTX", 12288)
    return n if n > 0 else 8192


def _ollama():
    try:
        import llm
        return llm.OLLAMA.rstrip("/"), llm.FAST
    except Exception:                                        # zonder llm.py (alleen in losse proeven): het adres uit de omgeving
        return (E("OLLAMA", "http://127.0.0.1:11434") or "").rstrip("/"), "?"


def _bron():
    try:
        from . import meet
        if meet.BRON and meet.BRON != "?":
            return meet.BRON
    except Exception:
        pass
    return "run" if _in_run() else "proces"


def _in_run():
    try:
        from . import runtijd
        return runtijd.begin() is not None
    except Exception:
        return False


# ---------------------------------------------------------------- kleine hulpjes
def _als_dict(x):
    return x if isinstance(x, dict) else {}


def _uur(ts):
    return time.strftime("%H:%M", time.localtime(ts)) if ts else "?"


def _dag_uur(ts):
    return time.strftime("%d/%m %H:%M", time.localtime(ts)) if ts else "?"


def _komma(x, n=1):
    return f"{x:.{n}f}".replace(".", ",")


def _duur(s):
    s = max(0, int(s or 0))
    u, m = divmod(s // 60, 60)
    return f"{u} u {m} min" if u else f"{m} min"


def label(soort):
    return SOORTEN.get(soort or "", soort or "?")


def advies(soort):
    if not soort:
        return None
    return ADVIES_OLLAMA if soort == "onbereikbaar" else ADVIES_GPU


def _proef_kort(r):
    if not isinstance(r, dict):
        return None
    return {"ok": bool(r.get("ok")), "soort": r.get("soort"), "tps": r.get("tps"), "vram_pct": r.get("vram_pct"), "ms": r.get("ms"),
            "ts": r.get("ts"), "model": r.get("model"), "fout": None if r.get("ok") else (r.get("reden") or None), "bezig": bool(r.get("bezig")),
            "waarschuwing": r.get("waarschuwing")}


def _proef_tekst(r):
    r = _als_dict(r)
    tps = f"{r['tps']:.0f} tok/s" if isinstance(r.get("tps"), (int, float)) else "? tok/s"
    vram = f"VRAM {r['vram_pct']:.0f} %" if isinstance(r.get("vram_pct"), (int, float)) else "VRAM ?"
    return f"{tps}, {vram}"


# ---------------------------------------------------------------- de gedeelde staat lezen (3 s onthouden)
def _wis_cache():
    with _LOCK:
        _S["cache"] = (0.0, None)


def _gedeeld(vers=False):
    """{"breker": meta ai_breker, "status": meta ai_status} uit werk.db. Een leesfout = dicht (één keer per proces gelogd)."""
    nu = time.time()
    with _LOCK:
        t, v = _S["cache"]
    if not vers and v is not None and nu - t < CACHE_S:
        return v
    v = {"breker": {}, "status": {}}
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=2, schrijven=False)
        try:
            v["breker"] = _als_dict(werkdb.meta_lees(c, "ai_breker", {}))
            v["status"] = _als_dict(werkdb.meta_lees(c, "ai_status", {}))
        finally:
            c.close()
    except Exception as ex:
        _log_eens("lezen", f"werk.db niet leesbaar ({type(ex).__name__}): de AI-wachter rekent op 'dicht'")
    with _LOCK:
        _S["cache"] = (nu, v)
    return v


def _merk_run(soort, reden):
    """In de uurrun: dit proces zag 'AI uit' (lokaal of gedeeld), dus deze run had (deels) geen AI."""
    with _LOCK:
        run = _S["run"]
        if run.get("begonnen"):
            run["ooit"] = True
            if not run.get("soort"):
                run["soort"], run["reden"] = soort, reden


def _beslissing():
    """(soort, reden) als het model nu uit is in dit proces, 'verlopen' als de gedeelde staat open maar te oud is, anders None."""
    with _LOCK:
        lok = _S["run"].get("open")
    if lok:
        return lok["soort"], lok["reden"]
    b = _gedeeld()["breker"]
    if b.get("staat") != "open":
        return None
    soort, reden = b.get("soort") or "fout", b.get("reden") or label(b.get("soort"))
    if time.time() - float(b.get("ts") or 0) < ttl_s():
        _merk_run(soort, reden)
        return soort, reden
    return "verlopen"


def uit():
    """De reden waarom AI nu niet gebruikt mag worden in dit proces, anders None. ~0 ms (de meta wordt 3 s onthouden). Een verlopen
    'open' geeft None: de volgende oproep proeft dan eerst (poort())."""
    if not aan_():
        return None
    b = _beslissing()
    if b is None or b == "verlopen":
        return None
    return b[1] or label(b[0])


def huidig():
    """{"soort", "reden", "sinds"} van de huidige 'AI uit' (lokaal in de run, anders gedeeld; ook als die verlopen is), of None."""
    with _LOCK:
        lok = _S["run"].get("open")
    if lok:
        return dict(lok)
    b = _gedeeld()["breker"]
    if b.get("staat") == "open":
        return {"soort": b.get("soort"), "reden": b.get("reden"), "sinds": b.get("sinds")}
    return None


def werp_als_uit():
    """Werpt AIUit als het model nu uit is (zonder proef): voor lussen die na een mislukte stap moeten stoppen."""
    if not aan_():
        return
    b = _beslissing()
    if b and b != "verlopen":
        raise AIUit(*b)


def is_uit(ex):
    return isinstance(ex, AIUit)


def transportfout(ex):
    """Time-out of verbinding weg (requests): een tweede poging met een andere temperatuur verdubbelt dan alleen het wachten."""
    try:
        import requests
        return isinstance(ex, requests.exceptions.RequestException)
    except ImportError:
        return False


def overgeslagen(fase, n=1):
    """Een plek die zonder AI iets oversloeg, telt dat hier (komt in meta ai_status van de run)."""
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 1
    if n <= 0:
        return
    with _LOCK:
        o = _S["run"].setdefault("overgeslagen", {})
        o[str(fase)] = o.get(str(fase), 0) + n


def onbeoordeeld(cat, sleutels):
    """collect.analyse: deze sleutels kregen geen AI-beoordeling (AI uit midden in de categorie); collect.run neemt ze op in de
    achterstand. Hier en niet in collect: collect wordt in de run twee keer geladen."""
    with _LOCK:
        o = _S["run"].setdefault("onbeoordeeld", {})
        lijst = o.setdefault(str(cat), [])
        lijst.extend(k for k in sleutels if k not in lijst)


def neem_onbeoordeeld(cat):
    """De sleutels die onbeoordeeld() voor deze categorie kreeg (en vergeet ze)."""
    with _LOCK:
        return list((_S["run"].get("onbeoordeeld") or {}).pop(str(cat), None) or [])


# ---------------------------------------------------------------- de proef
def classify(ex):
    """'cuda' | 'timeout' | 'onbereikbaar' | None."""
    try:
        import requests
        if isinstance(ex, requests.exceptions.Timeout):
            return "timeout"
        if isinstance(ex, requests.exceptions.ConnectionError):
            return "onbereikbaar"
    except ImportError:
        pass
    if isinstance(ex, (AIUit, json.JSONDecodeError)) or not isinstance(ex, Exception):
        return None
    t = str(ex)
    if "afgekapt" in t:
        return None
    return "cuda" if any(m in t for m in CUDA_MEERKEN) else None


def _vram_pct(sessie, base, model):
    try:
        ps = sessie.get(base + "/api/ps", timeout=3).json()
    except Exception:
        return None
    for m in (ps or {}).get("models") or []:
        if model in (m.get("name"), m.get("model")):
            try:
                size, sv = float(m.get("size") or 0), float(m.get("size_vram") or 0)
            except (TypeError, ValueError):
                return None
            return round(100.0 * sv / size, 1) if size > 0 else None
    return None


def voorcontrole(timeout=None):
    """De proef (zie bovenaan). Gooit nooit en verandert de gedeelde staat niet. Geeft {"ok", "soort", "reden", "tps", "vram_pct",
    "ms", "ts", "model", "bezig", "waarschuwing"}. Een eigen requests.Session: ext12/ext26 omwikkelen requests.post, en de proef mag
    nooit naar het kleine model of een tweede poging omgeleid worden. Nooit nvidia-smi (dat kan na een GPU-fout blijven hangen)."""
    t0 = time.time()
    base, model = _ollama()
    grens = float(timeout) if timeout else float(proef_s())
    uit = {"ok": False, "soort": None, "reden": "", "tps": None, "vram_pct": None, "ms": None, "ts": int(t0), "model": model,
           "bezig": False, "waarschuwing": None}
    p = {"model": model, "prompt": PROEF_PROMPT, "stream": False, "keep_alive": E("LLM_KEEP", "65m"),
         "options": {"num_ctx": _ctx(), "num_predict": 8, "temperature": 0}}
    if str(model).startswith("qwen3"):
        p["think"] = False
    antwoord, fout = None, None
    try:
        import requests
        s = requests.Session()
        try:
            # 1. leeft Ollama? (elk HTTP-antwoord telt; Ollama herstart met RestartSec=3, dus één tweede poging na 5 s)
            bereikbaar, laatste = False, None
            for poging in (0, 1):
                try:
                    s.get(base + "/api/version", timeout=3)
                    bereikbaar = True
                    break
                except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as ex:
                    laatste = ex
                    if poging == 0:
                        time.sleep(5)
            if not bereikbaar:
                fout = laatste
                uit.update(soort="onbereikbaar", reden=f"Ollama antwoordt niet op {base} ({type(laatste).__name__})"[:200])
                return uit
            # 2. een kleine vraag aan het grote model, met de num_ctx van de echte oproepen (een andere herlaadt het model)
            hangt = False
            try:
                rr = s.post(base + "/api/generate", json=p, timeout=grens)
                try:
                    antwoord = rr.json()
                except ValueError:
                    antwoord = {"error": f"HTTP {rr.status_code} zonder JSON"}
                if not isinstance(antwoord, dict):
                    antwoord = {"error": "onverwacht antwoord"}
            except requests.exceptions.Timeout as ex:
                hangt, fout = True, ex
            except requests.exceptions.ConnectionError as ex:
                fout = ex
                uit.update(soort="onbereikbaar", reden=f"Ollama verbrak de verbinding tijdens de proef ({type(ex).__name__})"[:200])
                return uit
            # 3. staat het model in het GPU-geheugen?
            uit["vram_pct"] = _vram_pct(s, base, model)
        finally:
            s.close()
        vram, mv = uit["vram_pct"], min_vram_pct()
        if hangt:
            uit.update(soort="timeout", reden=f"de proef kreeg geen antwoord binnen {grens:g} s")
            if vram is not None and vram >= mv:
                uit["bezig"] = True                          # onbeslist: misschien wacht de proef achter een andere oproep
                uit["reden"] += f" (het model staat wel voor {vram:.0f} % in het GPU-geheugen: misschien wacht de proef achter een andere oproep)"
            return uit
        err = antwoord.get("error")
        if err:
            err = str(err)
            fout = ValueError("Ollama gaf geen antwoord: " + err[:200])
            if any(m in err for m in CUDA_MEERKEN):
                uit.update(soort="cuda", reden=("Ollama gaf een CUDA-fout: " + err)[:200])
            else:
                uit.update(soort="fout", reden=("Ollama gaf een fout: " + err)[:200])
            return uit
        if "response" not in antwoord:
            uit.update(soort="fout", reden="Ollama gaf een onverwacht antwoord (geen 'response')")
            return uit
        ec, ed = antwoord.get("eval_count") or 0, antwoord.get("eval_duration") or 0
        try:
            if ec >= 2 and ed > 0:
                uit["tps"] = round(ec / (ed / 1e9), 1)
            netto = (float(antwoord.get("total_duration") or 0) - float(antwoord.get("load_duration") or 0)) / 1e9
        except (TypeError, ValueError, ZeroDivisionError):
            netto = 0.0
        tps, mt = uit["tps"], min_tps()
        if tps is None and netto > 20:
            uit.update(soort="traag", reden=f"de proef duurde {netto:.0f} s voor een paar woorden")
        elif tps is not None and mt > 0 and tps < mt:
            op_cpu = vram is not None and vram < mv
            uit.update(soort="cpu" if op_cpu else "traag",
                       reden=(f"{_komma(tps)} tok/s (minstens {mt:g} nodig)" + (f"; het model staat maar voor {vram:.0f} % in het GPU-geheugen"
                                                                                  if op_cpu else "")))
        else:
            uit["ok"] = True
            if vram is not None and vram < mv:
                uit["waarschuwing"] = f"model deels op de CPU (VRAM {vram:.0f} %)"
        return uit
    except Exception as ex:                                  # nooit een uitzondering naar buiten
        fout = fout or ex
        uit.update(ok=False, soort=uit["soort"] or "fout", reden=uit["reden"] or f"proef mislukt: {type(ex).__name__}: {ex}"[:200])
        return uit
    finally:
        uit["ms"] = int((time.time() - t0) * 1000)
        _promptlog(p, antwoord, time.time() - t0, fout)


def _promptlog(p, antwoord, s, fout):
    """De proef in de AI-oproeplog (rol 'voorcontrole'). done_reason 'length' is voor de proef normaal (8 tokens): geen afgekapte oproep."""
    try:
        from . import hooks
        a = dict(antwoord) if isinstance(antwoord, dict) else None
        if a and a.get("done_reason") == "length":
            a["done_reason"] = "length:proef"
        with hooks.als("voorcontrole"):
            hooks.oproep_klaar(p, a, s, fout)
    except Exception:
        pass


# ---------------------------------------------------------------- de gedeelde staat schrijven
def _neem_slot(forceer=False):
    """Mag dit proces nu proeven? CAS in één transactie op ai_breker.proef_slot (ouder dan AI_PROBE_S + 15 s → nu). forceer: de uurrun
    en 'Nu proeven' proeven altijd, maar zetten het slot zodat andere processen intussen niet ook proeven."""
    nu = time.time()
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=5)
        try:
            with werkdb.transactie(c):
                b = _als_dict(werkdb.meta_lees(c, "ai_breker", {}))
                if not forceer and nu - float(b.get("proef_slot") or 0) < proef_s() + 15:
                    return False
                b["proef_slot"] = nu
                werkdb.meta_zet(c, "ai_breker", b)
            return True
        finally:
            c.close()
    except Exception as ex:
        _log_eens("slot", f"proefslot niet te zetten ({type(ex).__name__}): er wordt zonder slot geproefd")
        return True


def _schrijf(staat, soort=None, reden=None, bron=None, proef=None):
    """Eén transactie op werk.db: de proef bewaren en (staat 'open' of 'dicht') de gedeelde staat zetten, met een regel in beslislog en
    de reservering van een melding. Geeft de te versturen melding of None; versturen gebeurt daarna, buiten de transactie."""
    from . import werkdb
    nu = int(time.time())
    melding = None
    try:
        c = werkdb.verbind(timeout=10)
    except Exception as ex:
        log("werk.db niet te openen:", repr(ex)[:200])
        return None
    try:
        with werkdb.transactie(c):
            b = _als_dict(werkdb.meta_lees(c, "ai_breker", {}))
            was_open = b.get("staat") == "open"
            if proef is not None:
                b["proef"] = _proef_kort(proef)
                if proef.get("ok") and not proef.get("bezig"):
                    b["laatste_ok"] = {k: proef.get(k) for k in ("ts", "tps", "vram_pct", "ms")}
                b["proef_slot"] = 0
            if staat == "open":
                if soort in (None, "fout") and was_open:          # een onbesliste proef verandert de reden van een open staat niet
                    soort, reden = b.get("soort") or soort, b.get("reden") or reden
                soort = soort or "fout"
                b.update(staat="open", soort=soort, reden=(reden or label(soort))[:300], sinds=(b.get("sinds") if was_open and b.get("sinds") else nu),
                         ts=nu, bron=bron or _bron())
                if not was_open:
                    werkdb.beslis_log(c, "ai-wachter", "ai_breker", f"AI uit ({soort})", reden=b["reden"], data={"bron": b["bron"], "proef": b.get("proef")})
                melding = _reserveer(c, b, nu, "open")
            elif staat == "dicht":
                if was_open:
                    werkdb.beslis_log(c, "ai-wachter", "ai_breker", "AI terug", reden=f"uit sinds {_dag_uur(b.get('sinds'))} ({b.get('soort')})",
                                      data={"bron": bron or _bron(), "proef": b.get("proef")})
                    melding = _reserveer(c, b, nu, "dicht", proef)
                b.update(staat="dicht", soort=None, reden=None, sinds=None, ts=nu, bron=bron or _bron())
            werkdb.meta_zet(c, "ai_breker", b)
    except Exception as ex:
        log("gedeelde staat niet bewaard:", repr(ex)[:200])
        melding = None
    finally:
        c.close()
    _wis_cache()
    return melding


def _reserveer(c, b, nu, gebeurtenis, proef=None):
    """Meta ai_melding in dezelfde transactie: één melding per storing ('sinds'), één herinnering na AI_MELD_HERINNER_U, één 'terug'.
    Twee processen kunnen tegelijk beslissen: wie de reservering schrijft, verstuurt."""
    from . import werkdb
    m = _als_dict(werkdb.meta_lees(c, "ai_melding", {}))
    if gebeurtenis == "open":
        sinds = b.get("sinds")
        if m.get("staat") != "open" or m.get("sinds") != sinds:
            werkdb.meta_zet(c, "ai_melding", {"staat": "open", "sinds": sinds, "gemeld_ts": nu, "herinnerd_ts": None})
            tekst = (f"Sinds {_uur(sinds)} ({label(b.get('soort'))}): {b.get('reden')}. De uurrun loopt zonder AI: de feiten worden verzameld "
                     f"en volgens de regels ingeschaald, de AI-beoordeling volgt als het model terug is. {advies(b.get('soort'))}")
            return {"soort": "open", "titel": "🔴 AI-model niet beschikbaar", "tekst": tekst, "prio": 4}
        h = herinner_s()
        if h and m.get("gemeld_ts") and not m.get("herinnerd_ts") and nu - float(m["gemeld_ts"]) >= h:
            m["herinnerd_ts"] = nu
            werkdb.meta_zet(c, "ai_melding", m)
            return {"soort": "herinnering", "titel": f"⏰ AI-model nog altijd niet beschikbaar (sinds {_dag_uur(sinds)})",
                    "tekst": f"{label(b.get('soort'))}: {b.get('reden')}. {advies(b.get('soort'))}", "prio": 4}
        return None
    if m.get("staat") != "open":
        return None
    werkdb.meta_zet(c, "ai_melding", {"staat": "dicht", "sinds": None, "gemeld_ts": m.get("gemeld_ts"), "herinnerd_ts": None, "terug_ts": nu})
    pr = _als_dict(proef)
    tps = f"{pr['tps']:.0f} tok/s" if isinstance(pr.get("tps"), (int, float)) else "? tok/s"
    vram = f"VRAM {pr['vram_pct']:.0f} %" if isinstance(pr.get("vram_pct"), (int, float)) else "VRAM ?"
    return {"soort": "terug", "titel": f"🟢 AI-model terug na {_duur(nu - float(m.get('sinds') or b.get('sinds') or nu))} ({tps}, {vram})",
            "tekst": "De proef lukte: de volgende uurrun draait weer met AI en beoordeelt wat zonder AI bleef liggen.", "prio": 3}


def _verstuur(m, wacht=False):
    """Een gereserveerde melding via de kanalen van de bewaking (ntfy, Telegram, webhook), link #stappenplan. AI_MELD=0 of geen kanaal:
    niets (de staat blijft bewaard). wacht=False: in een daemonthread (niemand wacht op de kanalen); bij het afsluiten van het proces
    wordt hij nog even afgewacht."""
    if not m:
        return
    if not aan("AI_MELD", True):
        log(f"melding niet verstuurd (AI_MELD=0): {m['titel']}")
        return

    def doe():
        try:
            from . import bewaking
            if bewaking.kanalen():
                ok = bewaking._stuur(m["titel"], m["tekst"], m["prio"], link="#stappenplan")
                log(("melding verstuurd: " if ok else "melding versturen mislukt: ") + m["titel"])
            else:
                log(f"geen bewakingskanaal voor: {m['titel']}")
        except Exception as ex:
            log("melding:", repr(ex)[:200])
        _webpush(m)
    if wacht:
        doe()
        return
    th = threading.Thread(target=doe, name="ai-wachter-melding", daemon=True)
    th.start()
    with _LOCK:
        _MELDINGEN[:] = [t for t in _MELDINGEN if t.is_alive()] + [th]


def _webpush(m):
    """ext60 (B8): dezelfde melding ook als pushmelding naar de toestellen die in 🔔 Meldingen ingeschreven zijn (de GPU-storing van
    22/11 zag je anders alleen als je zelf keek: er was geen ntfy/Telegram/webhook). AI_MELD_PUSH=0 = niet."""
    if not aan("AI_MELD_PUSH", True):
        return
    try:
        import ext17
        if ext17.C is None:                    # buiten de uurrun (webdienst, werker) is ext17 nog niet geïnstalleerd
            import collect
            ext17.C = collect
        n, err = ext17.send({"title": m["titel"], "body": m["tekst"], "url": "/#stappenplan", "tag": "ai-" + str(m.get("soort") or "melding"),
                             "level": "belangrijk", "ts": int(time.time())})
        log(f"pushmelding naar {n} toestel(len)" + (f" ({err})" if err else "") + ": " + m["titel"])
    except Exception as ex:
        log("pushmelding:", repr(ex)[:200])


@atexit.register
def _afsluiten():
    eind = time.time() + 30
    for th in list(_MELDINGEN):
        th.join(max(0.0, eind - time.time()))


def _lokaal_open(soort, reden):
    """Alleen in de uurrun: geen AI meer voor de rest van deze run (ook zonder gedeelde staat). De webdienst ziet het via ai_status."""
    if not _in_run():
        return
    nu = int(time.time())
    with _LOCK:
        run = _S["run"]
        if run.get("open"):
            return
        run["open"] = {"soort": soort, "reden": reden, "sinds": nu}
        begonnen, t0 = run.get("begonnen"), run.get("t0")
        if begonnen:
            run["ooit"] = True
            if not run.get("soort"):
                run["soort"], run["reden"] = soort, reden
    log(f"AI uit voor de rest van deze run ({soort}): {reden}")
    if begonnen:
        _zet_status({"ok": False, "bezig": True, "soort": soort, "reden": reden, "run_ts": int(t0 or nu), "sinds": nu, "ts": nu})


def _zet_status(st):
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=10)
        try:
            with werkdb.transactie(c):
                werkdb.meta_zet(c, "ai_status", st)
        finally:
            c.close()
    except Exception as ex:
        log("ai_status niet bewaard:", repr(ex)[:200])
    _wis_cache()


def _onbeslist(r):
    return bool(r.get("bezig")) or r.get("soort") == "fout"


def _meteen_uit(tekst):
    """Een CUDA-fout die het model meteen uitzet (zonder bevestigende proef): 'unspecified launch failure', 'no compatible GPUs' en
    elke andere 'CUDA error' — behalve een geheugentekort ('out of memory', 'cudaMalloc'): dat vraagt eerst een proef."""
    if "unspecified launch failure" in tekst or "no compatible GPUs" in tekst:
        return True
    return any(m in tekst for m in CUDA_METEEN) and not any(m in tekst for m in CUDA_EERST_PROEF)


def _onthoud_proef(r):
    """De uitkomst van de laatste bevestigende proef van dit proces (True = gezond: ok en niet bezig) voor na_fout."""
    with _LOCK:
        _S["proef_ok"] = bool(r.get("ok") and not r.get("bezig"))


# ---------------------------------------------------------------- de poort in llm.llm
def poort():
    """Vóór elke AI-oproep (llm.llm): AIUit als het model uit is. Een verlopen 'open' proeft eerst (één proces tegelijk)."""
    if not aan_():
        return
    b = _beslissing()
    if b is None:
        return
    if b != "verlopen":
        raise AIUit(*b)
    g = _gedeeld(vers=True)["breker"]
    soort, reden = g.get("soort") or "fout", g.get("reden") or ""
    if g.get("staat") != "open":
        return
    grens = _proef_grens()
    if grens is None or not _neem_slot():                    # geen tijd meer in de run, of een ander proces proeft al
        raise AIUit(soort, reden)
    with _LOCK:
        _S["proef_ts"], _S["proef_ok"] = time.time(), None
    r = voorcontrole(timeout=grens)
    _onthoud_proef(r)
    if r.get("ok") and not r.get("bezig"):
        _verstuur(_schrijf("dicht", bron=_bron(), proef=r))
        log(f"voorcontrole ok na een verlopen 'uit' ({_proef_tekst(r)}): AI weer aan")
        return
    _verstuur(_schrijf("open", r.get("soort"), r.get("reden"), bron=_bron(), proef=r))
    _merk_run(soort, reden)
    raise AIUit(r.get("soort") if r.get("soort") not in (None, "fout") else soort, r.get("reden") or reden)


def _proef_grens():
    """De tijdslimiet van een proef: AI_PROBE_S, in de uurrun ook nooit voorbij de harde grens (min. 6 s marge). None = geen tijd."""
    t = float(proef_s())
    if _in_run():
        from . import runtijd
        rest = runtijd.harde_grens() - time.time() - 6
        if rest < 10:
            return None
        t = min(t, rest)
    return t


def begrens_timeout(t):
    """In de uurrun: min(t, AI_RUN_TIMEOUT_S, tijd tot de harde grens); minder dan 15 s over → AIUit('tijd_op') (nooit gedeeld). Buiten
    een run: t ongewijzigd. Geldt ook met AI_WACHTER=0."""
    from . import runtijd
    if runtijd.begin() is None:
        return t
    rest = runtijd.harde_grens() - time.time()
    if rest < 15:
        raise AIUit("tijd_op", f"nog {max(0, int(rest))} s tot de harde grens van de uurrun")
    t = float(t)
    rt = run_timeout_s()
    if rt > 0:
        t = min(t, float(rt))
    return min(t, rest)


def na_fout(ex, timeout_s=None):
    """Na een mislukte oproep in llm.llm (alleen Exception, nooit AIUit, 'afgekapt' of een JSON-fout). Gooit nooit."""
    try:
        if not aan_() or not isinstance(ex, Exception) or isinstance(ex, AIUit):
            return
        soort = classify(ex)
        if soort is None:
            return
        tekst = str(ex)
        if soort == "cuda":
            reden = ("Ollama gaf een CUDA-fout: " + tekst.split("Ollama gaf geen antwoord:", 1)[-1].strip())[:200]
            if _meteen_uit(tekst):
                log(f"CUDA-fout bij een oproep: {reden}")
                _verstuur(_schrijf("open", "cuda", reden, bron=_bron()))
                _lokaal_open("cuda", reden)
                return
        elif soort == "timeout":
            reden = f"een AI-oproep kreeg geen antwoord binnen {timeout_s:g} s" if timeout_s else "een AI-oproep kreeg geen antwoord"
            if timeout_s is None or float(timeout_s) < proef_s():
                return                                       # een korte tijdslimiet zegt niets over de GPU
            if _in_run():                                    # afgekapt door de harde grens van de uurrun (begrens_timeout): zegt niets
                from . import runtijd                        # over de GPU; elke volgende oproep krijgt dan AIUit('tijd_op')
                if runtijd.harde_grens() - time.time() < 5:
                    log(f"{reden}: afgekapt door de harde grens van de uurrun, geen storing")
                    return
        else:
            reden = f"Ollama onbereikbaar ({type(ex).__name__})"
        grens = _proef_grens()
        if grens is None:
            _lokaal_open(soort, reden)
            return
        # hoogstens één bevestigende proef per minuut in dit proces (de proef bij de start van de run telt niet: een oproep die
        # daarna mislukt, zegt iets nieuws). Was de proef van zonet gezond, dan mislukte alleen deze oproep (zoals vóór ext55);
        # mislukte ze, dan geen AI meer in deze run; loopt ze nog (None), dan beslist zij
        with _LOCK:
            recent = time.time() - _S["proef_ts"] < 60
            vorige = _S.get("proef_ok")
            if not recent:
                _S["proef_ts"], _S["proef_ok"] = time.time(), None
        if recent:
            if vorige is False:
                _lokaal_open(soort, reden)
            else:
                log(f"{reden}; " + ("de proef van zonet was gezond: geen storing" if vorige else "er loopt al een proef: die beslist"))
            return
        if not _neem_slot():                                 # een ander proces proeft al: zijn uitkomst komt in de gedeelde staat
            log(f"{reden}; een ander proces proeft al: dat beslist")
            return
        if soort == "onbereikbaar":
            time.sleep(5)
        r = voorcontrole(timeout=grens)
        _onthoud_proef(r)
        if r.get("ok") and not r.get("bezig"):
            log(f"{reden}, maar de proef lukte ({_proef_tekst(r)}): geen storing")
            _verstuur(_schrijf(None, proef=r))
            return
        if r.get("soort") == "fout":
            log(f"{reden}; de proef gaf een andere fout ({r.get('reden')}): geen storing")
            _verstuur(_schrijf(None, proef=r))
            return
        s2 = r.get("soort") or soort
        r2 = r.get("reden") or reden
        log(f"{reden}; ook de proef mislukte ({s2}: {r2}): AI uit voor alle processen")
        _verstuur(_schrijf("open", s2, r2, bron=_bron(), proef=r))
        _lokaal_open(s2, r2)
    except Exception as fout:
        try:
            log("na_fout:", repr(fout)[:200])
        except Exception:
            pass


# ---------------------------------------------------------------- de uurrun
def run_begin(C=None, c=None):
    """In collect.run, meteen na meta 'running': de toestand van deze run op nul, eenmalig de werkfactor herstellen, en (AI_WACHTER=1)
    de proef. Gooit nooit (de aanroeper vangt het toch)."""
    nu = time.time()
    with _LOCK:
        _S["run"] = {"open": None, "ooit": False, "t0": nu, "begonnen": True, "soort": None, "reden": None, "overgeslagen": {}}
    _werkfactor_herstel(C, c)
    if not aan_():
        return
    _neem_slot(forceer=True)
    r = voorcontrole(timeout=_proef_grens() or 10)
    g = _gedeeld(vers=True)["breker"]
    was_open = g.get("staat") == "open"
    if r.get("ok") and not r.get("bezig"):
        m = _schrijf("dicht" if was_open else None, bron="run", proef=r)
        log(f"voorcontrole ok ({_proef_tekst(r)}, {_komma((r.get('ms') or 0) / 1000)} s)" + (f"; {r['waarschuwing']}" if r.get("waarschuwing") else "")
            + ("; AI weer aan" if was_open else ""))
    elif _onbeslist(r):
        if was_open:
            m = _schrijf("open", r.get("soort"), r.get("reden"), bron="run", proef=r)
            g2 = _gedeeld(vers=True)["breker"]
            _lokaal_open(g2.get("soort") or "fout", g2.get("reden") or r.get("reden"))
            log(f"voorcontrole onbeslist ({r.get('reden')}); het model stond al uit: de run gaat verder zonder AI")
        else:
            m = _schrijf(None, proef=r)
            log(f"voorcontrole onbeslist ({r.get('reden')}); de run gaat verder met AI (de tijdslimiet per oproep beschermt de run)")
    else:
        m = _schrijf("open", r.get("soort"), r.get("reden"), bron="run", proef=r)
        _lokaal_open(r.get("soort") or "fout", r.get("reden") or "")
        log(f"AI uit ({r.get('soort')}): {r.get('reden')}; de run gaat verder zonder AI")
    _verstuur(m)                                             # in een daemonthread; het einde van het proces wacht er nog even op


def _werkfactor_herstel(C, c):
    """Eenmalig (collect-meta werkfactor_ext55): de werkfactor naar minstens 1 — na de storing stond hij op 0,25 (elke trage run zonder
    GPU kromp hem) en dat herstelt anders pas na 4–5 gezonde runs."""
    if C is None or c is None:
        return
    try:
        if C.getmeta(c, "werkfactor_ext55"):
            return
        try:
            f = float(C.getmeta(c, "werkfactor") or 1.0)
        except (TypeError, ValueError):
            f = 1.0
        nieuw = max(f, 1.0)
        C.setmeta(c, "werkfactor", str(nieuw))
        try:
            import ext50
            ext50.factor_toepassen(nieuw)
        except Exception as ex:
            log("werkfactor toepassen:", repr(ex)[:200])
        C.setmeta(c, "werkfactor_ext55", str(int(time.time())))
        if nieuw != f:
            log(f"werkfactor eenmalig hersteld: ×{f:g} → ×{nieuw:g}")
    except Exception as ex:
        log("werkfactor:", repr(ex)[:200])


def run_zonder_ai():
    """Had deze run (in dit proces) ergens geen AI: bij de start, of later?"""
    with _LOCK:
        return bool(_S["run"].get("ooit"))


def run_reden():
    """{"soort", "reden"} als deze run (ergens) zonder AI liep, anders None (voor tijden["zonder_ai"] in ext7)."""
    with _LOCK:
        run = _S["run"]
        if not run.get("ooit"):
            return None
        return {"soort": run.get("soort"), "reden": run.get("reden")}


def run_einde(duur_s=None):
    """In ext50.run (finally, vóór runtijd.stop()): meta ai_status voor de webdienst en het Stappenplan. Alleen als run_begin in dit
    proces liep (een tweede collect.py die het slot niet kreeg, raakt niets)."""
    with _LOCK:
        run = dict(_S["run"])
        _S["run"] = {"open": None, "ooit": False, "t0": None, "begonnen": False, "soort": None, "reden": None, "overgeslagen": {}}
    if not run.get("begonnen"):
        return
    nu = int(time.time())
    t0 = run.get("t0") or nu
    st = {"ok": not run.get("ooit"), "soort": run.get("soort"), "reden": run.get("reden"), "run_ts": int(t0),
          "duur_s": round(float(duur_s if duur_s is not None else nu - t0), 1), "overgeslagen": dict(run.get("overgeslagen") or {}), "ts": nu}
    _zet_status(st)
    if not st["ok"]:
        n = sum(st["overgeslagen"].values())
        log(f"run zonder AI ({st['soort']}): {n} AI-stap(pen) overgeslagen" + (f" ({', '.join(f'{k} {v}' for k, v in st['overgeslagen'].items())})"
                                                                              if n else ""))


# ---------------------------------------------------------------- webdienst
def _uurrun_bezig():
    try:
        from v2 import kern as k2
        from . import run as krun
        c1 = k2.v1()
        try:
            r = c1.execute("SELECT v FROM meta WHERE k='running'").fetchone()
        finally:
            c1.close()
        return bool(r and krun.bezig(r[0]))
    except Exception:
        return False


def proef_nu(door="web"):
    """POST /api/inzicht/aiwachter/proef: nu proeven en de uitkomst toepassen (open/dicht, meldingen), dan overzicht(). ValueError als
    de AI-wachter uit staat, de uurrun loopt of er al een proef loopt."""
    if not aan_():
        raise ValueError("de AI-wachter staat uit (AI_WACHTER=0)")
    if _uurrun_bezig():
        raise ValueError("de uurrun loopt; die proeft zelf bij de start")
    if not _neem_slot():
        raise ValueError("er loopt al een proef; probeer het over een minuut opnieuw")
    r = voorcontrole(timeout=min(proef_s(), WEB_PROEF_S))   # binnen de 60 s van nginx, ook als het model hangt (zie WEB_PROEF_S)
    was_open = _gedeeld(vers=True)["breker"].get("staat") == "open"
    door = str(door or "web")[:40]
    if r.get("ok") and not r.get("bezig"):
        m = _schrijf("dicht" if was_open else None, bron=door, proef=r)
    elif _onbeslist(r):
        m = _schrijf("open" if was_open else None, r.get("soort"), r.get("reden"), bron=door, proef=r)
    else:
        m = _schrijf("open", r.get("soort"), r.get("reden"), bron=door, proef=r)
    log(f"proef door {door}: " + (f"ok ({_proef_tekst(r)})" if r.get("ok") else f"{r.get('soort')}: {r.get('reden')}"))
    _verstuur(m)
    return overzicht()


def _fouten(c, sinds):
    q = ("SELECT COUNT(*) AS n, COALESCE(SUM(ok=0), 0) AS fout, COALESCE(SUM(ok=0 AND fout LIKE '%Timeout%'), 0) AS timeout FROM promptlog "
         "WHERE ts>=? AND COALESCE(rol, '')<>'voorcontrole'")
    r = c.execute(q, (sinds,)).fetchone()
    uit = {"n": int(r[0] or 0), "fout": int(r[1] or 0), "timeout": int(r[2] or 0), "laatste": None}
    l = c.execute("SELECT fout, done_reason, ts FROM promptlog WHERE ts>=? AND ok=0 AND COALESCE(rol, '')<>'voorcontrole' ORDER BY ts DESC, id DESC "
                  "LIMIT 1", (sinds,)).fetchone()
    if l:
        uit["laatste"] = {"fout": (l[0] or (f"done_reason {l[1]}" if l[1] else "?"))[:120], "ts": l[2]}
    return uit


def overzicht():
    """GET /api/inzicht/aiwachter."""
    g = _gedeeld(vers=True)
    b, st = g["breker"], g["status"]
    open_ = b.get("staat") == "open"
    fouten = {"u3": {"n": 0, "fout": 0, "timeout": 0, "laatste": None}, "u24": {"n": 0, "fout": 0, "timeout": 0, "laatste": None}}
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=5, schrijven=False)
        try:
            nu = int(time.time())
            fouten = {"u3": _fouten(c, nu - 3 * 3600), "u24": _fouten(c, nu - 86400)}
        finally:
            c.close()
    except Exception:
        pass
    return {"aan": aan_(), "versie": VERSIE, "staat": "open" if open_ else "dicht", "soort": b.get("soort") if open_ else None,
            "reden": b.get("reden") if open_ else None, "sinds": b.get("sinds") if open_ else None, "ts": b.get("ts"), "bron": b.get("bron"),
            "ttl_s": ttl_s(), "verlopen": bool(open_ and time.time() - float(b.get("ts") or 0) >= ttl_s()),
            "proef": b.get("proef") or None, "laatste_ok": b.get("laatste_ok") or None, "laatste_run": st or None, "fouten": fouten,
            "advies": advies(b.get("soort")) if open_ else None, "soorten": dict(SOORTEN)}


def sse():
    """Voor de SSE-stroom van de webdienst (ext41): {"uit": True, "soort", "reden", "sinds"} als het model uit is (gedeelde staat open,
    of de lopende run ging zonder AI verder: ai_status 'bezig'), anders None. Alleen de gedeelde staat, 3 s onthouden; blokkeert niet."""
    if not aan_():
        return None
    g = _gedeeld()
    b, st = g["breker"], g["status"]
    if b.get("staat") == "open":
        return {"uit": True, "soort": b.get("soort"), "reden": b.get("reden"), "sinds": b.get("sinds")}
    if st.get("bezig") and time.time() - float(st.get("ts") or 0) < 2 * 3600:
        return {"uit": True, "soort": st.get("soort"), "reden": st.get("reden"), "sinds": st.get("sinds")}
    return None


# ---------------------------------------------------------------- Stappenplan (fase V)
def _rij(id_, tekst, stand, detail=None, link="#stappenplan"):
    x = {"id": id_, "tekst": tekst, "stand": stand}
    if detail:
        x["detail"] = str(detail)[:300]
    if link:
        x["link"] = link
    return x


def _veilig(id_, tekst, fn):
    try:
        return fn(id_, tekst)
    except Exception as ex:
        return _rij(id_, tekst, "onbekend", f"kon niet nagaan: {type(ex).__name__}: {ex}"[:200])


def _v_breker(id_, tekst):
    if not aan_():
        return _rij(id_, tekst, "nvt", "uit (AI_WACHTER=0): elke AI-oproep wacht tot zijn eigen tijdslimiet")
    b = _gedeeld(vers=True)["breker"]
    if b.get("staat") == "open":
        return _rij(id_, tekst, "let_op", f"uit sinds {_uur(b.get('sinds'))}: {b.get('reden') or label(b.get('soort'))}. {advies(b.get('soort'))}")
    p = _als_dict(b.get("proef"))
    if not p:
        return _rij(id_, tekst, "open", "nog geen proef: de volgende uurrun proeft")
    if not p.get("ok"):
        return _rij(id_, tekst, "ok", f"laatste proef {_uur(p.get('ts'))} onbeslist ({p.get('fout') or p.get('soort')}); het model staat niet uit")
    return _rij(id_, tekst, "ok", f"laatste proef {_uur(p.get('ts'))}: {_proef_tekst(p)}" + (f" — {p['waarschuwing']}" if p.get("waarschuwing") else ""))


def _v_vram(id_, tekst):
    p = _als_dict(_gedeeld(vers=True)["breker"].get("proef"))
    if not p:
        return _rij(id_, tekst, "open", "nog geen proef: de volgende uurrun proeft")
    v = p.get("vram_pct")
    if not isinstance(v, (int, float)):
        return _rij(id_, tekst, "onbekend", f"de proef van {_uur(p.get('ts'))} zag het model niet in /api/ps")
    if v >= 98:
        return _rij(id_, tekst, "ok", f"VRAM {v:.0f} % bij de proef van {_uur(p.get('ts'))}")
    return _rij(id_, tekst, "let_op", f"maar {v:.0f} % in het GPU-geheugen bij de proef van {_uur(p.get('ts'))}: de rest draait op de CPU (veel "
                                       "trager). Kleinere context (LLM_CTX) of andere GPU-gebruikers stoppen; is de kaart weg: " + ADVIES_GPU)


def _v_fouten(id_, tekst):
    f = overzicht()["fouten"]["u3"]
    if not f["n"]:
        return _rij(id_, tekst, "ok", "geen AI-oproepen in de laatste 3 u")
    laatste = f.get("laatste") or {}
    detail = f"{f['fout']} van {f['n']} mislukt" + (f", laatste: {laatste.get('fout')} om {_uur(laatste.get('ts'))}" if laatste else "")
    slecht = f["timeout"] >= 3 or f["fout"] > 0.2 * f["n"]
    return _rij(id_, tekst, "let_op" if slecht else "ok", detail)


def _v_run(id_, tekst):
    st = _gedeeld(vers=True)["status"]
    if not st:
        return _rij(id_, tekst, "open", "nog geen uurrun met de AI-wachter")
    if st.get("bezig"):
        return _rij(id_, tekst, "let_op", f"de run van {_uur(st.get('run_ts'))} loopt zonder AI ({st.get('soort')}): {st.get('reden') or ''}")
    if st.get("ok"):
        return _rij(id_, tekst, "ok", f"run van {_uur(st.get('run_ts'))} met AI ({_komma((st.get('duur_s') or 0) / 60)} min)")
    o = _als_dict(st.get("overgeslagen"))
    return _rij(id_, tekst, "let_op", f"run van {_uur(st.get('run_ts'))} zonder AI ({st.get('soort')}): {st.get('reden') or ''}"
                + (f"; overgeslagen: {', '.join(f'{k} {v}' for k, v in o.items())}" if o else ""))


def _klok_grens_s():
    from . import runtijd
    return runtijd.max_s() + runtijd.naloop_s() if runtijd.max_s() else 0.0


def _v_klok(id_, tekst):
    grens = _klok_grens_s()
    if not grens:
        return _rij(id_, tekst, "nvt", "geen plafond (RUN_MAX_MIN=0)")
    try:
        from v2 import kern as k2
        c1 = k2.v1()
        try:
            r = c1.execute("SELECT v FROM meta WHERE k='tijden'").fetchone()
        finally:
            c1.close()
        tij = json.loads(r[0]) if r and r[0] else {}
    except Exception:
        tij = {}
    tot = (_als_dict(tij.get("fasen"))).get("totaal")
    if not isinstance(tot, (int, float)):
        return _rij(id_, tekst, "open", "nog geen fasetijden: na de eerstvolgende uurrun")
    zonder = " (zonder AI)" if tij.get("zonder_ai") else ""
    detail = f"laatste run {_komma(tot / 60)} min{zonder}, grens {grens / 60:g} min"
    return _rij(id_, tekst, "let_op" if tot > grens else "ok", detail)


def stappen():
    """De rijen van Stappenplan-fase V (Na V5: AI-wachter); elke rij staat los."""
    try:
        g = _klok_grens_s()
        klok = f"De uurrun blijft onder {g / 60:g} min" if g else "De uurrun blijft onder het plafond"
    except Exception:
        klok = "De uurrun blijft onder het plafond"
    return [_veilig("v_breker", "Het AI-model antwoordt (AI-wachter)", _v_breker),
            _veilig("v_vram", "Het model staat volledig in het GPU-geheugen", _v_vram),
            _veilig("v_fouten", "AI-oproepen lukken (laatste 3 u)", _v_fouten),
            _veilig("v_run", "De laatste uurrun had AI", _v_run),
            _veilig("v_klok", klok, _v_klok)]
