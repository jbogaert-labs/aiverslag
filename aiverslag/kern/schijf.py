# kern/schijf.py — ext60: de schijfwachter. Op 21/11 13:15-13:19 liep de schijf vol en faalden de 10-minutentaak en de uurrun in
# alle modules tegelijk ('database or disk is full', 'disk I/O error'), zonder één duidelijke melding. Nu:
#  - stand()          bezetting van het bestandssysteem met de gegevens (AIV_DATA) en de grootste bestanden daar (databanken, pcap,
#                     exports), voor het Stappenplan (fase AA, rij aa_schijf);
#  - zwaar_mag(soort) de werker start geen packet capture en geen export meer vanaf SCHIJF_STOP_PCT (92 %);
#  - controleer()     één melding vanaf SCHIJF_WAARSCHUW_PCT (85 %) via de kanalen van de bewaking en als pushmelding, opnieuw
#                     hoogstens elke SCHIJF_MELD_U (12) uur zolang het zo blijft, en één melding "schijf weer in orde".
#  SCHIJF_WACHTER=0 zet alles uit.
import os, sys, time, shutil

from . import E, EI, aan, OPSLAG

ZWAAR = ("pcap", "export")


def log(*a):
    print("kern.schijf:", *a, file=sys.stderr, flush=True)


def aan_():
    return aan("SCHIJF_WACHTER", True)


def grenzen():
    w = max(50, min(99, EI("SCHIJF_WAARSCHUW_PCT", 85)))
    s = max(w, min(99, EI("SCHIJF_STOP_PCT", 92)))
    return w, s


def _map():
    return E("AIV_DATA") or OPSLAG


def grootste(m=None, n=6):
    """De n grootste bestanden onder de gegevensmap (tot 3 niveaus diep), als [(relatief pad, MB)]."""
    m = m or _map()
    uit = []
    try:
        basis_diepte = m.rstrip("/").count("/")
        for wortel, mappen, bestanden in os.walk(m):
            if wortel.count("/") - basis_diepte >= 3:
                mappen[:] = []
            mappen[:] = [d for d in mappen if d not in ("venv", ".git", "__pycache__", "node_modules")]
            for b in bestanden:
                p = os.path.join(wortel, b)
                try:
                    if not os.path.islink(p):
                        uit.append((os.path.relpath(p, m), os.path.getsize(p)))
                except OSError:
                    pass
    except OSError:
        pass
    uit.sort(key=lambda x: -x[1])
    return [(p, round(g / 1e6, 1)) for p, g in uit[:n]]


def stand(met_bestanden=True):
    m = _map()
    try:
        u = shutil.disk_usage(m)
    except OSError as ex:
        return {"ok": False, "fout": f"{type(ex).__name__}: {ex}"[:160], "map": m}
    pct = round(100.0 * u.used / u.total, 1) if u.total else 0.0
    w, s = grenzen()
    st = {"ok": True, "map": m, "pct": pct, "vrij_gb": round(u.free / 1e9, 1), "totaal_gb": round(u.total / 1e9, 1),
          "waarschuw_pct": w, "stop_pct": s, "niveau": "stop" if pct >= s else "waarschuw" if pct >= w else "ok"}
    if met_bestanden:
        st["grootste"] = grootste(m)
    return st


def zwaar_mag(soort, st=None):
    """(mag, reden): een packet capture of export niet starten als de schijf boven SCHIJF_STOP_PCT zit."""
    if soort not in ZWAAR or not aan_():
        return True, ""
    st = st or stand(met_bestanden=False)
    if st.get("ok") and st.get("niveau") == "stop":
        return False, f"schijf {st['pct']:.0f} % vol (grens {st['stop_pct']} %): geen {soort} tot er ruimte is"
    return True, ""


def _bericht(st):
    groot = ", ".join(f"{p} {mb:.0f} MB" for p, mb in (st.get("grootste") or [])[:4])
    return (f"{st['vrij_gb']:.1f} GB vrij van {st['totaal_gb']:.0f} GB ({st['pct']:.0f} % in gebruik) op {st['map']}. "
            + (f"Grootste bestanden: {groot}. " if groot else "")
            + ("Packet capture en export starten niet meer tot er ruimte is. " if st["niveau"] == "stop" else "")
            + "Ruim op: oude exports en pcap's (Taakbeheer), `journalctl --vacuum-time=14d`, en kijk wat er groeide.")


def controleer(nu=None, versturen=True):
    """Stand bewaren in werk.db (meta 'schijf') en zo nodig één melding. Geeft de stand."""
    if not aan_():
        return {"ok": True, "uit": True}
    nu = int(nu or time.time())
    st = stand()
    if not st.get("ok"):
        return st
    m = {}
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=10)
        try:
            m = werkdb.meta_lees(c, "schijf", {}) or {}
            m = m if isinstance(m, dict) else {}
            melding = None
            if st["niveau"] != "ok":
                laatst = float(m.get("gemeld_ts") or 0)
                if not m.get("open") or nu - laatst >= max(1, EI("SCHIJF_MELD_U", 12)) * 3600:
                    melding = {"titel": f"💾 Schijf van het AI-verslag {st['pct']:.0f} % vol", "tekst": _bericht(st),
                               "prio": 5 if st["niveau"] == "stop" else 4, "soort": "schijf"}
                    m.update(open=True, gemeld_ts=nu)
            elif m.get("open"):
                melding = {"titel": f"💾 Schijf weer in orde ({st['pct']:.0f} %)", "tekst": f"{st['vrij_gb']:.1f} GB vrij.", "prio": 2,
                           "soort": "schijf-ok"}
                m.update(open=False, terug_ts=nu)
            m.update(ts=nu, pct=st["pct"], niveau=st["niveau"], vrij_gb=st["vrij_gb"], grootste=st.get("grootste") or [])
            werkdb.meta_zet(c, "schijf", m)
            try:
                c.commit()
            except Exception:
                pass
        finally:
            c.close()
    except Exception as ex:
        log("stand bewaren:", repr(ex)[:200])       # bij een volle schijf kan net dit mislukken: de melding gaat toch
        melding = {"titel": f"💾 Schijf van het AI-verslag {st['pct']:.0f} % vol", "tekst": _bericht(st), "prio": 5,
                   "soort": "schijf"} if st["niveau"] != "ok" else None
    if melding and versturen:
        _stuur(melding)
    return st


def _stuur(m):
    try:
        from . import bewaking
        if bewaking.kanalen():
            bewaking._stuur(m["titel"], m["tekst"], m["prio"], link="#stappenplan")
    except Exception as ex:
        log("melding:", repr(ex)[:200])
    try:
        from . import aiwachter
        aiwachter._webpush(m)
    except Exception as ex:
        log("pushmelding:", repr(ex)[:200])
    log(m["titel"])
