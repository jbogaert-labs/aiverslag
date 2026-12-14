# v3/run.py — inhaken in de AI-run van v1 (collect.py), zonder v1-code te wijzigen:
#  1) de ruwe feiten per item onthouden (ext40: haakpunt kern.hooks 'feiten'; zonder haakpunten C.COLL inwikkelen zoals vroeger)
#  2) vóór investigate.summarize: oorzaken → oordelen → conflicten → AI-herbeoordeling → terugschrijven in verslag2.db →
#     incidenten; daarna krijgt de samenvatting (en de Poortwachter) de gecontroleerde context mee via de AI-gateway
#  3) einde van de run: korte AI-verhalen voor nieuwe/gewijzigde incidenten en een AI-uitleg voor (nieuw) geblokkeerde eigen toestellen
#     (beide gecontroleerd op verzonnen adressen) + statistiek
#  ext36 (bewijscontrole) wordt vervangen: zijn eigen AI-oproep gaat uit (V3_EXT36=1 om hem te behouden).
import sys, json, time, functools, traceback

from v2 import kern
from . import analyse as an, consistentie, gateway, incident

_S = {"aan": False, "feiten": {}, "gedaan": False, "res": None, "haken": False, "einde": None}


def _run_einde(info):
    """Haakpunt 'run_einde': alleen een run die écht liep (het slot had) komt hier; bij 'er loopt al een run' niet."""
    _S["einde"] = dict(info or {})


def _onthoud_feiten(cat, out):
    """Luisteraar op het haakpunt 'feiten' (kern.hooks): de ruwe feiten per v1-item, voor de oordelen vóór de samenvatting."""
    try:
        for f in out or []:
            if isinstance(f, dict) and f.get("key"):
                _S["feiten"][f["key"]] = kern.clip(f"{f.get('titel', '')}. {f.get('feiten') or ''}", 1200)
    except Exception:
        pass


def installeer(C):
    if _S["aan"]:
        return True
    try:
        from kern import hooks as khooks
    except ImportError:
        khooks = None
    coll = getattr(C, "COLL", None)
    if khooks is not None and getattr(C, "_hooks", None) is not None:
        khooks.op_feiten(_onthoud_feiten)         # ext40: collect.run meldt de feiten zelf; geen COLL-omwikkeling meer
        khooks.op_run_einde(_run_einde)
        _S["haken"] = True
    elif isinstance(coll, dict):                  # compatibiliteit: een collect.py zonder haakpunten (vóór ext40)
        for cat in list(coll):
            f0 = coll[cat]
            if getattr(f0, "_v3", False):
                continue

            def wrap(c, since, f0=f0, cat=cat):
                out = f0(c, since)
                _onthoud_feiten(cat, out)
                return out
            wrap._v3 = True
            coll[cat] = wrap
    try:
        import investigate as I
        osum = getattr(I, "summarize", None)
        if osum is not None and not getattr(osum, "_v3", False):
            @functools.wraps(osum)
            def summarize(*a, **k):
                voor_samenvatting(C)
                with gateway.als("samenvatting"):
                    return osum(*a, **k)
            summarize._v3 = True
            I.summarize = summarize
    except Exception as ex:
        print("v3: investigate.summarize niet ingehaakt:", repr(ex), file=sys.stderr)
    orun = getattr(C, "run", None)
    if orun is not None and not getattr(orun, "_v3", False):
        @functools.wraps(orun)
        def run(*a, **k):
            _S["feiten"].clear()
            _S["gedaan"] = False
            _S["einde"] = None
            gestopt = False
            try:
                return orun(*a, **k)
            except BaseException as ex:
                # ext40: SIGTERM (systemd-timeout/stop) of Ctrl+C → géén AI-verhalen meer in de afsluittijd
                gestopt = type(ex).__name__ == "Afgebroken" or isinstance(ex, KeyboardInterrupt)
                raise
            finally:
                # ext40: alleen als deze run écht liep (haakpunt run_einde); vroeger deed een tweede collect.py die meteen stopte
                # omdat er al een run liep tóch de hele analyse en de AI-verhalen, tegelijk met de echte run
                liep = _S["einde"] is not None or not _S["haken"]
                if not gestopt and liep and not (_S["einde"] or {}).get("afgebroken"):
                    na_run(C)
        run._v3 = True
        C.run = run
    e36 = sys.modules.get("ext36")
    if e36 is not None and not kern.aan("V3_EXT36", False) and hasattr(e36, "AAN"):
        e36.AAN = False
        print("v3: ext36 (bewijscontrole) vervangen door de v3-oordelen", file=sys.stderr)
    _S["aan"] = True
    return True


def _ai_uit():
    """ext55: is het AI-model uit (kern/aiwachter)? Dan geen herbeoordeling en geen verhalen (de rest van de analyse loopt wel)."""
    try:
        from kern import aiwachter
        return aiwachter.uit()
    except ImportError:
        return None


def _herbeoordeel(open_, per_key):
    if not kern.aan("V3_HERBEOORDEEL", True):
        return 0
    if _ai_uit():
        return 0
    sel = sorted(open_, key=lambda cf: -max([per_key[k]["ernst"] for k in cf["keys"] if k in per_key] or [0]))[:kern.EI("V3_HERBEOORDEEL_MAX", 4)]
    if not sel:
        return 0
    prompt = consistentie.prompt(sel, per_key)
    tekst, s = gateway.roep(prompt, consistentie.SCHEMA, predict=160 + 120 * len(sel), temp=0.1)
    n = consistentie.verwerk_antwoord(sel, per_key, tekst)
    print(f"v3: herbeoordeling van {len(sel)} conflict(en) in {s} s → {n} toegepast", file=sys.stderr, flush=True)
    return n


def voor_samenvatting(C):
    if _S["gedaan"]:
        return _S["res"]
    _S["gedaan"] = True
    t0 = time.time()
    res = None
    try:
        cv1 = C.db()
        try:
            with kern.verbindingen() as (c, c1):
                items = kern.v1_items(cv1)
                feiten = dict(_S["feiten"])
                res = an.analyse(c, c1, items, feiten, modus="run", cv1=cv1, herbeoordeel=_herbeoordeel)
                for k, f in list(feiten.items())[:400]:
                    c.execute("INSERT OR REPLACE INTO feit(key, ts, tekst) VALUES(?,?,?)", (k, kern.nu(), kern.clip(f, 600)))
                res["s_totaal"] = round(time.time() - t0, 1)
                res["ts"] = kern.nu()
                kern.mset(c, "v3_run", res)
                c.commit()
        finally:
            try:
                cv1.close()
            except Exception:
                pass
        print("v3: " + json.dumps(res, ensure_ascii=False), file=sys.stderr, flush=True)
    except Exception:
        print("v3: analyse vóór de samenvatting mislukt:", file=sys.stderr)
        traceback.print_exc(file=sys.stderr)
    _S["res"] = res
    return res


def na_run(C):
    try:
        if not _S["gedaan"]:
            voor_samenvatting(C)          # vangnet: samenvatting werd niet aangeroepen of niet ingehaakt
        if not kern.aan("V3_VERHAAL", True):
            return
        if _ai_uit():                     # ext55: geen verhalen of blokkade-uitleg zonder AI (volgende run met AI)
            print("v3: geen verhalen: AI uit", file=sys.stderr, flush=True)
            return
        n = 0
        with kern.verbindingen() as (c, c1):
            ids = [r[0] for r in c.execute("SELECT id FROM incident WHERE status='open' AND prio>=? ORDER BY prio DESC LIMIT 6",
                                           (kern.EF("V3_VERHAAL_PRIO", 4.0),))]
            for iid in ids:
                if n >= kern.EI("V3_VERHAAL_MAX", 2):
                    break
                inc = incident.lees(c, iid)
                sig = incident.verhaal_sig(inc)
                if inc.get("verhaal_sig") == sig:
                    continue
                try:
                    tekst, s = gateway.roep(incident.verhaal_prompt(inc), incident.SCHEMA_VERHAAL, predict=260, temp=0.2)
                    try:
                        v = json.loads(tekst).get("verhaal") if isinstance(tekst, str) else (tekst or {}).get("verhaal")
                    except Exception:
                        v = tekst if isinstance(tekst, str) else None
                    v = incident.verhaal_geldig(v, inc)
                    c.execute("UPDATE incident SET verhaal=?, verhaal_ts=?, verhaal_sig=? WHERE id=?",
                              (v, kern.nu() if v else None, sig, iid))
                    c.commit()
                    n += 1
                except Exception as ex:
                    print("v3: verhaal:", repr(ex), file=sys.stderr)
                    break
            nb = 0
            if kern.aan("V3_BLOK_VERHAAL", True):
                try:
                    from . import blokkade
                    nb = blokkade.verhalen(c, lambda p, sch, pr, t: gateway.roep(p, sch, predict=pr, temp=t),
                                           max_n=kern.EI("V3_BLOK_VERHAAL_MAX", 1))
                except Exception as ex:
                    print("v3: uitleg blokkade:", repr(ex), file=sys.stderr)
            r = kern.mget(c, "v3_run") or {}
            r["verhalen"] = n
            r["blok_verhalen"] = nb
            r["gateway"] = gateway.stats()
            kern.mset(c, "v3_run", r)
            c.commit()
    except Exception:
        traceback.print_exc(file=sys.stderr)
