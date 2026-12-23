# kern/werker.py — de werker (ext42): werkt de takenwachtrij in werk.db af (export, analist, packet capture, bronnen,
# inspectie, netwerk (ext45: switch/AP lezen elke 5 min), meldbeleid (ext59: val-terug voor de escalatie als de meldwachter stilligt; zijn
# werk_plan zet de onderhoudsvensters vóór de bewakingsronde van dezelfde timertik), bewaking (ext53: monitors elke 5 min), prestaties (ext54: toestellen elke 5 min), configuratie (ext56: config.xml, regels), aanmeldingen (ext57: uit de logs, per uur en per IP, elke 10 min), onderhoud). Draait als oneshot `python -m kern.werker` (aiverslag-werker.service), gestart door de webdienst via
# een vlagbestand (aiverslag-werker-nu.path) en elke 5 min door een timer (vangnet). GPU-taken (de analist) nooit tijdens de
# uurrun en niet vlak voor de volgende run; de rest mag altijd. Eén werker tegelijk (flock), SIGTERM zet de taak terug.
# Naast een lange taak krijgt werk_naast() van een module elke 30 s een beurt in een eigen thread (ext53: de bewaking valt niet stil
# tijdens een export of de analist).
#   python -m kern.werker            de lus (tot de wachtrij leeg is of V5_WERKER_DEADLINE_S verstreken is)
#   python -m kern.werker --test     zelftest als JSON (installer)
#   python -m kern.werker --plan     alleen de planner (periodieke taken toevoegen)
#   python -m kern.werker --een ID   één taak uitvoeren
import os, sys, json, time, fcntl, importlib, threading, subprocess, traceback

from . import E, EI, aan
from . import db as kdb, werkdb, wachtrij, meet, run as krun

# ext59: kern.meldbeleid vóór kern.bewaking (ontwerp §5.3): plan() roept werk_plan in deze volgorde aan
MODULES = ("kern.export", "kern.analist", "kern.pcap", "kern.bronnen", "kern.inspecteur", "kern.netwerk", "kern.meldbeleid", "kern.bewaking",
           "kern.prestaties", "kern.ontdekking", "kern.configuratie", "kern.ipanalyse",
           "kern.meldfilter",                   # ext62: samenvatting, stormbericht en opruimen van de meldfilter
           "kern.over")                         # ext64: dagelijkse updatecontrole (alleen met AIV_UPDATE_AUTO=1)
HANDLERS = {}
_GELADEN = {"ok": False, "modules": {}, "fouten": {}}
_STOP = {"signaal": False}


def log(*a):
    print("kern.werker:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- handlers
def registreer(soort, fn):
    HANDLERS[soort] = fn


def laad_handlers(opnieuw=False):
    if _GELADEN["ok"] and not opnieuw:
        return HANDLERS
    HANDLERS["onderhoud"] = onderhoud
    for naam in MODULES:
        try:
            mod = importlib.import_module(naam)
        except ImportError as ex:
            if getattr(ex, "name", None) and not str(getattr(ex, "name", "")).startswith(naam):
                _GELADEN["fouten"][naam] = f"ImportError: {ex}"[:200]
            continue
        except Exception as ex:
            _GELADEN["fouten"][naam] = f"{type(ex).__name__}: {ex}"[:200]
            continue
        _GELADEN["modules"][naam] = mod
        fn = getattr(mod, "werk_handlers", None)
        if callable(fn):
            try:
                for soort, h in (fn() or {}).items():
                    HANDLERS[soort] = h
            except Exception as ex:
                _GELADEN["fouten"][naam] = f"{type(ex).__name__}: {ex}"[:200]
    _GELADEN["ok"] = True
    return HANDLERS


# ---------------------------------------------------------------- de uurrun respecteren
def _systemctl():
    return E("AIV_SYSTEMCTL", "systemctl")


def run_actief():
    """Reden waarom de uurrun (of haar AI-staart) nu bezig is, anders None."""
    t = os.environ.get("V5_TEST_RUN_ACTIEF")
    if t in ("0", "1"):
        return "uurrun actief (test)" if t == "1" else None
    if krun.systemd_actief() and krun.unit_bestaat("aiverslag-run.service"):
        try:
            r = subprocess.run([_systemctl(), "is-active", "aiverslag-run.service"], capture_output=True, text=True, timeout=5)
            if r.stdout.strip() in ("active", "activating", "deactivating", "reloading"):
                return "uurrun actief (systemd)"
        except Exception:
            pass
    try:
        from v2 import kern as k2
        c1 = k2.v1()
        try:
            r = c1.execute("SELECT v FROM meta WHERE k='running'").fetchone()
        finally:
            c1.close()
        if r and krun.bezig(r[0]):
            return "uurrun actief (meta running)"
    except Exception:
        pass
    try:
        with open(os.path.join(krun.data_map(), "run-voortgang.json"), encoding="utf-8") as f:
            v = json.load(f) or {}
        if v.get("fase") and v.get("fase") != "klaar" and time.time() - float(v.get("ts") or 0) < 3600:
            return f"uurrun actief (fase {v.get('fase')})"
    except Exception:
        pass
    return None


def volgende_run():
    """Epoch van de volgende uurrun (timer), anders het volgende hele uur."""
    t = os.environ.get("V5_TEST_VOLGENDE_RUN")
    if t:
        return float(t)
    if krun.systemd_actief():
        try:
            r = subprocess.run([_systemctl(), "show", "aiverslag-run.timer", "-p", "NextElapseUSecRealtime", "--value", "--timestamp=unix"],
                               capture_output=True, text=True, timeout=5)
            v = r.stdout.strip().lstrip("@")
            if v and v.replace(".", "").isdigit():
                return float(v)
        except Exception:
            pass
    nu = time.time()
    return nu - (nu % 3600) + 3600


def gpu_mag(verwacht_s=300):
    if run_actief():
        return False
    try:                                                     # ext55: het AI-model antwoordt niet (AI-wachter): geen AI-taak beginnen
        from . import aiwachter
        if aiwachter.uit():
            return False
    except ImportError:
        pass
    return volgende_run() - time.time() > verwacht_s + 300


# ---------------------------------------------------------------- context per taak
class WerkCtx:
    def __init__(self, taak, werker, deadline):
        self.taak, self.werker, self.deadline = taak, werker, deadline
        self._voortgang = taak.get("voortgang") or {}
        self.t0 = time.time()

    def voortgang(self, fase, pct=None, **extra):
        self._voortgang = {"fase": fase, "pct": pct, **extra}
        try:
            wachtrij.hartslag(self.taak["id"], self.werker, self._voortgang)
        except Exception:
            pass

    def stop_gevraagd(self):
        return _STOP["signaal"] or time.time() >= self.deadline

    def rest_s(self):
        return max(0.0, self.deadline - time.time())


def _hartslag(ctx, klaar_ev):
    while not klaar_ev.wait(30):
        try:
            wachtrij.hartslag(ctx.taak["id"], ctx.werker)
        except Exception:
            pass


def voer_uit(taak, werker, deadline):
    """Eén taak: handler zoeken, uitvoeren met hartslag, eindstatus zetten. Geeft de eindstatus."""
    fn = laad_handlers().get(taak["soort"])
    if fn is None:
        wachtrij.mislukt(taak["id"], werker, f"geen handler voor '{taak['soort']}' (fase niet geïnstalleerd?)", opnieuw=False)
        return "fout"
    try:
        from . import schijf                                  # ext60: geen pcap/export op een (bijna) volle schijf
        mag, reden = schijf.zwaar_mag(taak["soort"])
    except Exception:
        mag, reden = True, ""
    if not mag:
        log(f"taak {taak['id']} ({taak['soort']}) niet gestart: {reden}")
        wachtrij.mislukt(taak["id"], werker, reden, opnieuw=False)
        return "fout"
    ctx = WerkCtx(taak, werker, min(deadline, time.time() + max(30, int(taak.get("max_s") or 900))))
    klaar_ev = threading.Event()
    th = threading.Thread(target=_hartslag, args=(ctx, klaar_ev), daemon=True)
    th.start()
    t0 = time.time()
    try:
        from . import promptlog
        tok = promptlog.RUN.set(f"taak:{taak['id']}")
    except Exception:
        tok = None
    status = "fout"
    try:
        res = fn(taak, ctx)
        if isinstance(res, dict) and res.get("_terug"):
            wachtrij.terug(taak["id"], werker, res.get("reden") or "uitgesteld")
            status = "wacht"
        else:
            wachtrij.klaar(taak["id"], werker, res)
            status = "klaar"
    except SystemExit:
        wachtrij.terug(taak["id"], werker, "afgebroken (SIGTERM)")
        status = "wacht"
        raise
    except Exception as ex:
        log(f"taak {taak['id']} ({taak['soort']}) mislukt:", repr(ex))
        traceback.print_exc(limit=6, file=sys.stderr)
        try:                                                # ext66: ook in 🐞 Crashrapporten
            from . import crash
            crash.noteer("werker", ex, plek=str(taak.get("soort") or "")[:80])
        except Exception:
            pass
        status = wachtrij.mislukt(taak["id"], werker, f"{type(ex).__name__}: {ex}", opnieuw=not isinstance(ex, (ValueError, PermissionError)))
    finally:
        klaar_ev.set()
        if tok is not None:
            try:
                from . import promptlog
                promptlog.RUN.reset(tok)
            except Exception:
                pass
        meet.noteer("taak", taak["soort"], time.time() - t0, fout=status == "fout", bron="werker")
        if taak.get("gestart") and taak.get("aangemaakt"):
            meet.noteer("wacht", taak["soort"], max(0, taak["gestart"] - taak["aangemaakt"]), bron="werker")
        meet.flush("werker")
    return status


# ---------------------------------------------------------------- planner en onderhoud
def plan(nu=None):
    """Periodieke taken toevoegen (idempotent via de sleutel): onderhoud 1×/dag + wat de modules plannen (werk_plan)."""
    nu = nu or werkdb.nu()
    toegevoegd = []
    dag = time.strftime("%Y-%m-%d", time.localtime(nu))
    c = werkdb.verbind()
    try:
        laatst = werkdb.meta_lees(c, "onderhoud_dag")
    finally:
        c.close()
    if laatst != dag:
        r = wachtrij.voeg_toe("onderhoud", sleutel=f"onderhoud:{dag}", prio=9, bron="timer", max_s=600)
        if r["nieuw"]:
            toegevoegd.append("onderhoud")
    laad_handlers()
    for naam, mod in _GELADEN["modules"].items():
        fn = getattr(mod, "werk_plan", None)
        if callable(fn):
            try:
                toegevoegd += list(fn(nu) or [])
            except Exception as ex:
                log(f"plan {naam}:", repr(ex))
    return toegevoegd


def onderhoud(taak, ctx):
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            uit = {"werkdb": werkdb.opruimen(c)}
            werkdb.meta_zet(c, "onderhoud_dag", time.strftime("%Y-%m-%d"))
    finally:
        c.close()
    for naam, mod in _GELADEN["modules"].items():
        fn = getattr(mod, "opruimen", None)
        if callable(fn):
            try:
                uit[naam] = fn(werkdb.nu())
            except Exception as ex:
                uit[naam] = {"fout": f"{type(ex).__name__}: {ex}"[:200]}
    uit["krimp"] = _krimp()
    return uit


def _krimp():
    """Eén keer per maand verslag2.db en werk.db kleiner maken na een piek (inzicht.db en intel.db: v2/taak.py en v4/taak.py). Niet
    tijdens de analyse: die schrijft voortdurend in verslag2.db. Dan morgen."""
    maand = time.strftime("%Y-%m", time.localtime(werkdb.nu()))
    c = werkdb.verbind()
    try:
        if werkdb.meta_lees(c, "krimp_maand") == maand:
            return "deze maand al gebeurd"
        from v2 import kern as k2
        c1 = k2.v1()
        try:
            if krun.bezig(k2.v1meta(c1, "running")):
                return "uitgesteld: de analyse loopt"
        finally:
            c1.close()
        werkdb.meta_zet(c, "krimp_maand", maand)
    except Exception as ex:
        return f"{type(ex).__name__}: {ex}"[:200]
    finally:
        c.close()
    uit = {os.path.basename(p): kdb.krimp(p) for p in (k2.DB1, werkdb.pad())}
    log("krimpen:", uit)
    return uit


# ---------------------------------------------------------------- versie, slot, lus
def versie_ok():
    try:
        from v2 import kern as k2
        return float(str(k2.APPVERSIE).split()[0]) >= 42.0, k2.APPVERSIE
    except Exception as ex:
        return False, f"{type(ex).__name__}: {ex}"


def _slot():
    p = os.path.join(krun.data_map(), "werker.lock")
    f = open(p, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except BlockingIOError:
        f.close()
        return None


def lus(max_taken=None):
    """Taken afwerken tot de wachtrij leeg is (voor deze werker), de deadline verstrijkt of SIGTERM komt."""
    deadline = time.time() + EI("V5_WERKER_DEADLINE_S", 1500)
    werker = wachtrij.werker_id()
    gedaan = []
    wachtrij.herstel()
    try:
        from . import schijf
        schijf.controleer()                                  # ext60: schijfwachter (stand + één melding vanaf 85 %)
    except Exception as ex:
        log("schijf:", repr(ex))
    try:
        plan()
    except Exception as ex:
        log("plan:", repr(ex))
    laad_handlers()
    stop = threading.Event()
    naast = threading.Thread(target=_naast_lus, args=(stop,), name="werker-naast", daemon=True)
    naast.start()
    try:
        while time.time() < deadline and not _STOP["signaal"]:
            if max_taken is not None and len(gedaan) >= max_taken:
                break
            t = wachtrij.claim(werker, gpu_mag=gpu_mag(), soorten=sorted(HANDLERS))
            if t is None:
                break
            gedaan.append((t["id"], t["soort"], voer_uit(t, werker, deadline)))
    finally:
        stop.set()
        naast.join(timeout=45)          # een lopende ronde van de bewaking mag afmaken
    return gedaan


def _naast_lus(stop, elke_s=30):
    """ext53: modules met werk_naast(nu) (de bewaking) krijgen elke 30 s een beurt naast de lopende taak, zodat een lange export of
    een reeks analisten ze niet stillegt. Zonder GPU en zonder de wachtrij; een fout stopt alleen die beurt."""
    while not stop.wait(elke_s):
        for naam, mod in list(_GELADEN["modules"].items()):
            fn = getattr(mod, "werk_naast", None)
            if callable(fn) and not stop.is_set():
                try:
                    fn(werkdb.nu())
                except Exception as ex:
                    log(f"naast {naam}:", repr(ex))


def zelftest():
    uit = {"ok": True, "fouten": []}
    ok, v = versie_ok()
    uit["versie"] = v
    if not ok:
        uit["ok"] = False
        uit["fouten"].append(f"APPVERSIE {v} < 42")
    try:
        c = werkdb.verbind()
        try:
            uit["werkdb"] = {"pad": werkdb.pad(), "user_version": c.execute("PRAGMA user_version").fetchone()[0],
                             "tabellen": sorted(werkdb.tellingen(c))}
            with werkdb.transactie(c):
                werkdb.meta_zet(c, "zelftest", int(time.time()))
        finally:
            c.close()
    except Exception as ex:
        uit["ok"] = False
        uit["fouten"].append(f"werk.db: {type(ex).__name__}: {ex}"[:300])
    laad_handlers()
    uit["handlers"] = sorted(HANDLERS)
    uit["modules"] = sorted(_GELADEN["modules"])
    if _GELADEN["fouten"]:
        uit["module_fouten"] = _GELADEN["fouten"]
    try:
        p = os.path.join(krun.data_map(), ".werker-test")
        with open(p, "w") as f:
            f.write("ok")
        os.remove(p)
        uit["schrijven"] = True
    except OSError as ex:
        uit["ok"] = False
        uit["fouten"].append(f"inzicht.d niet schrijfbaar: {ex}")
    uit["run_actief"] = run_actief()
    return uit


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        from v2 import kern as k2
        k2.env_laden()
    except Exception:
        pass
    meet.instrumenteer("werker")
    try:
        from . import promptlog
        promptlog.registreer()
    except Exception:
        pass
    if "--test" in argv:
        r = zelftest()
        print(json.dumps(r, ensure_ascii=False))
        return 0 if r["ok"] else 1
    ok, v = versie_ok()
    if not ok:
        log(f"APPVERSIE {v}: werker niet actief (ext42 niet geïnstalleerd of teruggedraaid)")
        return 0
    if not aan("V5_WERKER", True):
        log("V5_WERKER=0: uit")
        return 0
    if "--plan" in argv:
        print(json.dumps({"toegevoegd": plan()}, ensure_ascii=False))
        return 0
    slot = _slot()
    if slot is None:
        log("er loopt al een werker; overgeslagen")
        return 0
    krun.sigterm_installeren()
    try:
        if "--een" in argv:
            i = argv.index("--een")
            tid = int(argv[i + 1])
            t = wachtrij.taak(tid)
            if not t:
                log(f"taak {tid} bestaat niet")
                return 1
            c = werkdb.verbind()
            try:
                with werkdb.transactie(c):
                    c.execute("UPDATE taak SET status='bezig', gestart=?, hartslag=?, werker=?, pogingen=pogingen+1, gewijzigd=? WHERE id=?",
                              (werkdb.nu(), werkdb.nu(), wachtrij.werker_id(), werkdb.stempel(), tid))
            finally:
                c.close()
            t = wachtrij.taak(tid)
            st = voer_uit(t, wachtrij.werker_id(), time.time() + EI("V5_WERKER_DEADLINE_S", 1500))
            print(json.dumps({"id": tid, "status": st}))
            return 0 if st == "klaar" else 1
        gedaan = lus()
        if gedaan:
            log(f"{len(gedaan)} taak/taken: " + ", ".join(f"{i}:{s}={st}" for i, s, st in gedaan))
        return 0
    except SystemExit:
        log("afgebroken (SIGTERM)")
        return 0
    finally:
        try:
            fcntl.flock(slot, fcntl.LOCK_UN)
            slot.close()
        except Exception:
            pass
        meet.flush("werker")


if __name__ == "__main__":
    sys.exit(main())
