# kern/hersteltest.py — ext49: bewijst dat de nachtelijke back-up (ext31) ook terug te zetten is, niet alleen dat hij bestaat.
#  toets(pad)   de back-up in een tijdelijke map: ontsleutelen (BACKUP_WACHTWOORD), het archief lezen, herstel.sh en alle databanken
#               van deze server aanwezig, en elke databank door PRAGMA integrity_check. Er wordt niets teruggezet en niets buiten de tijdelijke map
#               geschreven (geen extractall: elk lid wordt als stroom gelezen, dus een vreemd pad in het archief kan niets).
#  misschien()  na de uurrun: één keer per BACKUP_TEST_DAGEN (standaard 7; 0 = nooit) de nieuwste back-up toetsen; uitkomst in meta
#               'hersteltest' (zelftest en Stappenplan lezen die).
import os, sys, json, time, glob, shutil, sqlite3, tarfile, tempfile, subprocess

E = os.environ.get


def log(*a):
    print("kern.hersteltest:", *a, file=sys.stderr, flush=True)


def dagen():
    try:
        return max(0.0, float(E("BACKUP_TEST_DAGEN", "7")))
    except ValueError:
        return 7.0


def _map():
    return E("BACKUP_DIR", "/opt/aiverslag/backups")


def nieuwste(map_=None):
    lijst = sorted(glob.glob(os.path.join(map_ or _map(), "aiverslag-*.tar.gz*")), key=os.path.getmtime, reverse=True)
    return lijst[0] if lijst else None


def _hoofd_db():
    return os.path.abspath(E("DB", "/opt/aiverslag/verslag2.db")).lstrip("/")


def _verwacht():
    """De databanken die op deze server staan en dus in elke back-up horen, zoals hun namen in het archief."""
    from . import OPSLAG, werkdb
    p = [os.path.join(OPSLAG, "inzicht.db"), os.path.join(OPSLAG, "intel.db"), werkdb.pad()]
    return [os.path.abspath(x).lstrip("/") for x in p if os.path.isfile(x)]


def toets(pad=None, wachtwoord=None):
    """Geeft {"ok", "bestand", "ts", "duur_s", "bestanden", "databanken", "fouten", "versleuteld"}; gooit nooit."""
    t0 = time.time()
    pad = pad or nieuwste()
    uit = {"ok": False, "bestand": os.path.basename(pad) if pad else None, "ts": int(t0), "duur_s": 0, "bestanden": 0, "databanken": 0,
           "fouten": [], "versleuteld": bool(pad and pad.endswith(".enc"))}
    if not pad or not os.path.isfile(pad):
        uit["fouten"].append("geen back-up gevonden")
        return uit
    uit["back_up_ts"] = int(os.path.getmtime(pad))
    wachtwoord = E("BACKUP_WACHTWOORD", "") if wachtwoord is None else wachtwoord
    tmp = tempfile.mkdtemp(prefix="aiv-hersteltest-")
    try:
        arc = pad
        if pad.endswith(".enc"):
            if not wachtwoord:
                uit["fouten"].append("versleutelde back-up, maar BACKUP_WACHTWOORD is leeg: herstel.sh zou het wachtwoord vragen")
                return uit
            arc = os.path.join(tmp, "b.tar.gz")
            r = subprocess.run(["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-in", pad, "-out", arc, "-pass", "env:AIV_BK_PASS"],
                               env={**os.environ, "AIV_BK_PASS": wachtwoord}, capture_output=True, text=True, timeout=600)
            if r.returncode:
                uit["fouten"].append("ontsleutelen mislukt (verkeerd wachtwoord of beschadigd bestand): " + (r.stderr or "").strip()[:150])
                return uit
        hoofd = _hoofd_db()
        gezien_herstel = gezien_hoofd = False
        gezien = set()
        with tarfile.open(arc, "r:*") as t:
            for lid in t:
                if not lid.isfile():
                    continue
                uit["bestanden"] += 1
                naam = lid.name.lstrip("./")
                if naam == "herstel.sh":
                    gezien_herstel = True
                    tekst = t.extractfile(lid).read(200000).decode("utf-8", "replace")
                    if "cp -a" not in tekst or not tekst.startswith("#!/bin/bash"):
                        uit["fouten"].append("herstel.sh in de back-up is onvolledig")
                elif naam.endswith(".db"):
                    gezien.add(naam)
                    doel = os.path.join(tmp, "toets.db")
                    with t.extractfile(lid) as bron, open(doel, "wb") as f:
                        shutil.copyfileobj(bron, f, 1 << 20)
                    try:
                        c = sqlite3.connect(f"file:{doel}?mode=ro", uri=True)
                        try:
                            r = c.execute("PRAGMA integrity_check").fetchone()
                            n = c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
                        finally:
                            c.close()
                        if (r or [""])[0] != "ok":
                            uit["fouten"].append(f"{naam}: integrity_check {str(r[0] if r else '?')[:80]}")
                        elif naam == hoofd:
                            gezien_hoofd = n > 0
                            if not n:
                                uit["fouten"].append(f"{naam}: geen tabellen")
                        uit["databanken"] += 1
                    except sqlite3.Error as ex:
                        uit["fouten"].append(f"{naam}: geen geldige databank ({ex})"[:150])
                    finally:
                        os.remove(doel)
        if not gezien_herstel:
            uit["fouten"].append("herstel.sh ontbreekt in de back-up")
        if not gezien_hoofd and not any(f.startswith(hoofd + ":") for f in uit["fouten"]):
            uit["fouten"].append(f"de hoofddatabank ({hoofd}) ontbreekt in de back-up")
        weg = [os.path.basename(x) for x in _verwacht() if x not in gezien and x != hoofd]
        if weg:
            uit["fouten"].append("databanken die in de back-up ontbreken: " + ", ".join(weg))
        uit["ok"] = not uit["fouten"]
    except (tarfile.TarError, OSError, EOFError, subprocess.SubprocessError) as ex:
        uit["fouten"].append(f"archief niet leesbaar: {ex!r}"[:200])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        uit["duur_s"] = round(time.time() - t0, 1)
    return uit


def laatste(c, getmeta):
    try:
        return json.loads(getmeta(c, "hersteltest") or "{}") or {}
    except Exception:
        return {}


def misschien(c, getmeta, setmeta, nu=None):
    """Na de uurrun: de nieuwste back-up toetsen als de vorige toets ouder is dan BACKUP_TEST_DAGEN en er sindsdien een back-up kwam."""
    d = dagen()
    if not d:
        return None
    nu = nu or time.time()
    vorige = laatste(c, getmeta)
    if vorige and nu - (vorige.get("ts") or 0) < d * 86400:
        return None
    pad = nieuwste()
    if not pad:
        return None
    if vorige and vorige.get("ok") and int(os.path.getmtime(pad)) <= (vorige.get("back_up_ts") or 0):
        return None                                  # sinds de laatste geslaagde toets geen nieuwe back-up
    # ext55: niet aan het einde van een uurrun die al over haar plafond (RUN_MAX_MIN) ging, zoals de runs van 31–46 min zonder GPU;
    # de toets blijft dan aan de beurt voor een volgende run. Een gezonde run (10–15 min) toetst gewoon.
    from . import runtijd
    if runtijd.begin() is not None and runtijd.max_s() and runtijd.verstreken() > runtijd.max_s():
        log(f"hersteltest uitgesteld: de run duurde al {runtijd.verstreken() / 60:.0f} min")
        return None
    r = toets(pad)
    setmeta(c, "hersteltest", json.dumps(r))
    c.commit()
    log(("ok" if r["ok"] else "MISLUKT") + f": {r['bestand']} ({r['databanken']} databank(en), {r['duur_s']} s)" +
        ("" if r["ok"] else " — " + "; ".join(r["fouten"][:3])))
    return r
