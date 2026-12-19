# kern/crash.py — ext66 🐞 Crashrapporten: fouten die anders alleen in journalctl staan, lokaal bijhouden zodat je ze kan exporteren
# en als bug melden op GitHub. Niets verlaat de server vanzelf: exporteren en melden doe jij.
#  - noteer(bron, ex): een uitzondering (webdienst, werker, taken, de browser) met traceback, versie en plek. Dezelfde fout (soort +
#    laatste regel code) telt op in plaats van de lijst te vullen; hoogstens MAX verschillende fouten, de oudste valt weg.
#  - Geheimen eruit: elke waarde uit de omgeving waarvan de naam op een sleutel, geheim, token of wachtwoord lijkt, wordt *** voor
#    ze op schijf komt; ook Bearer-tokens en wachtwoorden in URL's.
#  - aan/uit: AIV_DATA/crash/instelling.json (in ⚙️ Systeem › 🐞 Crashrapporten), standaard aan. Uit = er wordt niets meer genoteerd.
#  - rapport(): platte tekst (Markdown) met systeeminfo en de fouten, om te downloaden en bij een GitHub-issue te voegen.
import fcntl
import json
import os
import platform
import re
import sys
import time
import traceback

from kern import OPSLAG

VERSIE = "66.0"
MAX = 200                       # verschillende fouten
MAX_TB = 8000                   # tekens traceback per fout
_GEHEIM_NAAM = re.compile(r"(KEY|SECRET|TOKEN|PASS|WACHTWOORD|PWD|CRED|AUTH|COOKIE|SESSION)", re.I)
_URL_PW = re.compile(r"(://[^/\s:@]+:)[^@\s/]+@")
_BEARER = re.compile(r"(?i)(bearer\s+|token[=:]\s*|apikey[=:]\s*|key[=:]\s*)[A-Za-z0-9._~+/=-]{8,}")


def _map():
    p = os.path.join(OPSLAG, "crash")
    os.makedirs(p, exist_ok=True)
    return p


def _pad(naam):
    return os.path.join(_map(), naam)


def aan():
    try:
        with open(_pad("instelling.json"), encoding="utf-8") as f:
            return bool(json.load(f).get("aan", True))
    except (OSError, ValueError):
        return True


def zet_aan(waarde):
    p = _pad("instelling.json")
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"aan": bool(waarde), "ts": int(time.time())}, f)
    os.replace(p + ".tmp", p)
    return {"ok": True, "aan": bool(waarde)}


def _geheimen():
    uit = []
    for k, v in os.environ.items():
        if v and len(v) >= 6 and _GEHEIM_NAAM.search(k):
            uit.append(v)
    return sorted(set(uit), key=len, reverse=True)


def schoon(tekst):
    s = str(tekst or "")
    for g in _geheimen():
        s = s.replace(g, "***")
    s = _URL_PW.sub(r"\1***@", s)
    return _BEARER.sub(r"\1***", s)


def _versie():
    try:
        from kern import over
        return over.RELEASE
    except Exception:
        return "?"


def _vingerafdruk(soort, tb):
    plek = ""
    for regel in reversed(str(tb).splitlines()):
        m = re.match(r'\s*File "([^"]+)", line (\d+)', regel)
        if m:
            plek = f"{os.path.basename(m.group(1))}:{m.group(2)}"
            break
    return f"{soort}@{plek}" if plek else f"{soort}@{str(tb).strip().splitlines()[-1][:80] if str(tb).strip() else ''}"


class _Slot:
    """Bestandsslot: de webdienst, de werkers en de taken schrijven naar hetzelfde bestand."""
    def __enter__(self):
        self.f = open(_pad(".slot"), "a")
        fcntl.flock(self.f, fcntl.LOCK_EX)
        return self

    def __exit__(self, *a):
        try:
            fcntl.flock(self.f, fcntl.LOCK_UN)
        finally:
            self.f.close()


def _lees():
    try:
        with open(_pad("crashes.json"), encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, list) else []
    except (OSError, ValueError):
        return []


def _schrijf(lijst):
    p = _pad("crashes.json")
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump(lijst, f, ensure_ascii=False)
    os.replace(p + ".tmp", p)


def noteer(bron, ex=None, tekst=None, soort=None, plek=None, tb=None):
    """Een fout bijhouden. Nooit een uitzondering naar de aanroeper: een kapotte crashreporter mag niets breken."""
    try:
        if not aan():
            return None
        if ex is not None:
            soort = soort or type(ex).__name__
            tekst = tekst or str(ex)
            if tb is None:
                tb = "".join(traceback.format_exception(type(ex), ex, ex.__traceback__))
        soort = str(soort or "Fout")[:80]
        tekst = schoon(tekst)[:500]
        tb = schoon(tb or "")[-MAX_TB:]
        vinger = _vingerafdruk(soort, tb or tekst)
        nu = int(time.time())
        with _Slot():
            lijst = _lees()
            for x in lijst:
                if x.get("id") == vinger and x.get("bron") == bron:
                    x.update(n=int(x.get("n") or 1) + 1, laatst=nu, tekst=tekst, tb=tb or x.get("tb", ""), versie=_versie(),
                             plek=str(plek or x.get("plek") or "")[:200])
                    break
            else:
                lijst.append({"id": vinger, "bron": str(bron)[:40], "soort": soort, "tekst": tekst, "tb": tb, "plek": str(plek or "")[:200],
                              "eerst": nu, "laatst": nu, "n": 1, "versie": _versie(), "pid": os.getpid()})
            lijst.sort(key=lambda x: -int(x.get("laatst") or 0))
            _schrijf(lijst[:MAX])
        return vinger
    except Exception:
        return None


def noteer_js(body, herkomst=""):
    """Een fout uit de browser (window.onerror / unhandledrejection van GUI V2)."""
    b = body if isinstance(body, dict) else {}
    tekst = str(b.get("bericht") or "")[:500]
    if not tekst:
        raise ValueError("bericht ontbreekt")
    stapel = str(b.get("stapel") or "")[:4000]
    plek = str(b.get("paneel") or "")[:60]
    bron = str(b.get("bron") or "")[:200]
    if bron:
        stapel = f"{bron}\n{stapel}" if stapel else bron
    if herkomst:
        plek = f"{plek} · {herkomst[:80]}" if plek else herkomst[:80]
    # de eerste regel van de stapel met een bestand:regel is de vingerafdruk (de JS-stapel heeft geen 'File "…", line n')
    m = re.search(r"([\w.-]+\.js):(\d+)", stapel)
    soort = str(b.get("soort") or "Error")[:60]
    tb = (f'File "{m.group(1)}", line {m.group(2)}\n' if m else "") + stapel
    return {"ok": True, "id": noteer("browser", soort=soort, tekst=tekst, tb=tb, plek=plek)}


def wis():
    with _Slot():
        _schrijf([])
    return {"ok": True}


def systeem():
    from kern import over
    try:
        beheer = over.beheer()
    except Exception:
        beheer = "?"
    os_naam = ""
    try:
        with open("/etc/os-release", encoding="utf-8") as f:
            os_naam = dict(re.findall(r'^(\w+)="?([^"\n]*)"?$', f.read(), re.M)).get("PRETTY_NAME", "")
    except OSError:
        pass
    return {"versie": _versie(), "python": platform.python_version(), "os": os_naam or platform.platform(terse=True),
            "machine": platform.machine(), "beheer": beheer}


def lijst():
    lst = _lees()
    return {"versie": VERSIE, "aan": aan(), "fouten": lst, "aantal": sum(int(x.get("n") or 1) for x in lst),
            "systeem": systeem(), "repo": _repo()}


def _repo():
    try:
        from kern import over
        return over.repo()
    except Exception:
        return "jbogaert-labs/aiverslag"


def rapport(ids=None):
    """Markdown om te downloaden en bij een GitHub-issue te voegen (gefilterd op ids, anders alles)."""
    s = systeem()
    lst = [x for x in _lees() if not ids or x.get("id") in ids]
    tijd = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(t or 0)))
    r = ["# AI-verslag crashrapport", "",
         f"- versie: {s['versie']}", f"- python: {s['python']}", f"- systeem: {s['os']} ({s['machine']})", f"- bijgewerkt door: {s['beheer']}",
         f"- gemaakt: {tijd(time.time())}", f"- fouten: {len(lst)}", "",
         "Geheimen (sleutels, tokens, wachtwoorden uit de omgeving) zijn vervangen door ***. Lees het toch even na voor je het deelt.", ""]
    for x in lst:
        r += [f"## {x.get('soort')}: {x.get('tekst')}", "",
              f"- bron: {x.get('bron')}" + (f" · {x.get('plek')}" if x.get("plek") else ""),
              f"- {x.get('n', 1)}× · eerst {tijd(x.get('eerst'))} · laatst {tijd(x.get('laatst'))} · versie {x.get('versie')}", "",
              "```", (x.get("tb") or "").rstrip(), "```", ""]
    return "\n".join(r)


def installeer_hooks(proces="web"):
    """sys.excepthook en threading.excepthook: wat niemand opving, komt ook hier (de oude hook blijft lopen)."""
    oud = sys.excepthook

    def hook(t, v, tb):
        if not issubclass(t, (KeyboardInterrupt, SystemExit)):
            noteer(proces, v, tb="".join(traceback.format_exception(t, v, tb)))
        oud(t, v, tb)
    sys.excepthook = hook
    try:
        import threading
        oud_t = threading.excepthook

        def thook(a):
            if a.exc_type and not issubclass(a.exc_type, (KeyboardInterrupt, SystemExit)):
                noteer(f"{proces}-thread", a.exc_value, plek=getattr(a.thread, "name", ""),
                       tb="".join(traceback.format_exception(a.exc_type, a.exc_value, a.exc_traceback)))
            oud_t(a)
        threading.excepthook = thook
    except Exception:
        pass
