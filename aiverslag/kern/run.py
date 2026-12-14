# kern/run.py — toestand van de uurlijkse AI-run (v1, collect.run) zonder vastlopers:
#  - meta 'running' bevat het starttijdstip (epoch) i.p.v. "1"; na RUN_VERVAL_MIN (60) minuten telt een achtergebleven waarde
#    niet meer als "bezig" (na SIGKILL/OOM bleef "1" vroeger staan en weigerde /api/investigate tot de volgende geslaagde run)
#  - SIGTERM (systemd-timeout, stop) wordt een gewone SystemExit: de finally-blokken zetten 'running' terug op 0
#  - het slot staat in inzicht.d/ (niet in /tmp, zodat PrivateTmp=yes kan) en /api/run start aiverslag-run.service via systemd
#    in plaats van collect.run in een thread van de webdienst (gedeelde globals, races met chat/onderzoek); draait de dienst als
#    gebruiker 'aiverslag', dan via een vlagbestand dat een path-unit bewaakt (geen root of polkit nodig)
import os, sys, time, fcntl, shutil, signal, threading, subprocess

from . import BASE, OPSLAG, E, EI, aan

SIGNALEN = {}


def bezig(waarde, nu=None, verval_s=None):
    """True als 'running' op een lopende run wijst: een recent starttijdstip (of "1" van code van vóór ext40)."""
    v = str(waarde if waarde is not None else "0").strip()
    if v in ("", "0", "None", "none", "false", "False"):
        return False
    if v == "1":
        return True
    try:
        ts = float(v)
    except ValueError:
        return False
    if ts < 1e9:                                     # geen tijdstip (bv. "2"): als "bezig" behandelen zoals vroeger
        return True
    grens = verval_s if verval_s is not None else EI("RUN_VERVAL_MIN", 60) * 60
    return (nu if nu is not None else time.time()) - ts < grens


def sinds(waarde):
    """Starttijdstip van de lopende run (epoch) of None."""
    try:
        ts = float(str(waarde or "0").strip())
        return int(ts) if ts > 1e9 else None
    except ValueError:
        return None


def data_map():
    """inzicht.d bij de gegevens (AIV_DATA; zonder: AIV_DIR) — schrijfbaar voor de dienstgebruiker."""
    d = os.path.join(E("AIV_DATA") or OPSLAG or E("AIV_DIR") or BASE, "inzicht.d")
    os.makedirs(d, exist_ok=True)
    return d


def slot_pad():
    return os.path.join(data_map(), "v1-run.lock")


def vlag_pad(naam):
    """Vlagbestand dat een systemd-path-unit bewaakt (aiverslag-<naam>-nu.path): zo start de webdienst een dienst zonder
    root-rechten of polkit (de dienst draait als gebruiker 'aiverslag')."""
    return os.path.join(data_map(), f"{naam}-nu")


def _via_vlag(naam):
    """Start aiverslag-<naam>.service via het vlagbestand als de path-unit bestaat. Geeft het resultaat of None."""
    if not unit_bestaat(f"aiverslag-{naam}-nu.path"):
        return None
    try:
        with open(vlag_pad(naam), "w") as f:
            f.write(str(int(time.time())))
        return {"ok": True, "via": "vlag"}
    except OSError as ex:
        return {"ok": False, "via": "vlag", "fout": f"{type(ex).__name__}: {ex}"[:200]}


def neem_slot():
    """Het run-slot (flock, niet-blokkerend). Geeft het open bestand (vasthouden tot het einde) of None als er al een run loopt."""
    f = open(slot_pad(), "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        return None
    return f


class Afgebroken(SystemExit):
    """SIGTERM/SIGINT tijdens een run (systemd-timeout, stop, Ctrl+C)."""


def sigterm_installeren():
    """In het hoofdproces van de run: SIGTERM → Afgebroken (SystemExit), zodat finally-blokken lopen. Elders (thread): niets."""
    if threading.current_thread() is not threading.main_thread():
        return False

    def h(signum, frame):
        SIGNALEN["laatste"] = signum
        raise Afgebroken(128 + signum)
    try:
        signal.signal(signal.SIGTERM, h)
    except (ValueError, OSError):
        return False
    return True


def systemd_actief():
    return bool(shutil.which(E("AIV_SYSTEMCTL", "systemctl"))) and os.path.isdir(E("AIV_SYSTEMD_RUN", "/run/systemd/system"))


def unit_bestaat(naam):
    for d in (E("AIV_SYSTEMD", "/etc/systemd/system"), "/lib/systemd/system", "/usr/lib/systemd/system"):
        if os.path.exists(os.path.join(d, naam)):
            return True
    return False


def start_run():
    """Start de uurlijkse analyse nu, als aparte dienst. Geeft {'ok', 'via', 'fout'}."""
    v = _via_vlag("run") if systemd_actief() else None
    if v is not None:
        return v
    if systemd_actief() and unit_bestaat("aiverslag-run.service"):
        try:
            r = subprocess.run([E("AIV_SYSTEMCTL", "systemctl"), "start", "--no-block", "aiverslag-run.service"],
                               capture_output=True, text=True, timeout=20)
        except Exception as ex:
            return {"ok": False, "via": "systemd", "fout": f"{type(ex).__name__}: {ex}"[:200]}
        if r.returncode == 0:
            return {"ok": True, "via": "systemd"}
        return {"ok": False, "via": "systemd", "fout": (r.stderr or r.stdout or f"code {r.returncode}").strip()[:200]}
    # geen systemd (ontwikkeling/test): een eigen proces, nooit een thread in de webdienst
    try:
        subprocess.Popen([sys.executable, os.path.join(E("AIV_DIR") or BASE, "collect.py")], cwd=E("AIV_DIR") or BASE,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        return {"ok": True, "via": "proces"}
    except Exception as ex:
        return {"ok": False, "via": "proces", "fout": f"{type(ex).__name__}: {ex}"[:200]}


def start_inzicht():
    """Start de 10-minutentaak nu (voor vlaggen zoals 'bronnen bijwerken'). Geeft True als dat via systemd lukte."""
    v = _via_vlag("inzicht") if systemd_actief() else None
    if v is not None:
        return bool(v.get("ok"))
    if systemd_actief() and unit_bestaat("aiverslag-inzicht.service"):
        try:
            return subprocess.run([E("AIV_SYSTEMCTL", "systemctl"), "start", "--no-block", "aiverslag-inzicht.service"],
                                  capture_output=True, timeout=20).returncode == 0
        except Exception:
            return False
    return False


def start_werker():
    """ext42: wekt de werker (takenwachtrij: export, analist, packet capture, inspectie). Vlagbestand + path-unit als de
    dienst als 'aiverslag' draait, anders systemctl --no-block, zonder systemd een eigen proces. Geeft {'ok', 'via', 'fout'}."""
    if not aan("V5_WERKER", True):                    # ext47: zoals de werker zelf het leest
        return {"ok": False, "via": "uit", "fout": "V5_WERKER=0"}
    v = _via_vlag("werker") if systemd_actief() else None
    if v is not None:
        return v
    if systemd_actief() and unit_bestaat("aiverslag-werker.service"):
        try:
            r = subprocess.run([E("AIV_SYSTEMCTL", "systemctl"), "start", "--no-block", "aiverslag-werker.service"],
                               capture_output=True, text=True, timeout=20)
        except Exception as ex:
            return {"ok": False, "via": "systemd", "fout": f"{type(ex).__name__}: {ex}"[:200]}
        if r.returncode == 0:
            return {"ok": True, "via": "systemd"}
        return {"ok": False, "via": "systemd", "fout": (r.stderr or r.stdout or f"code {r.returncode}").strip()[:200]}
    try:
        subprocess.Popen([sys.executable, "-m", "kern.werker"], cwd=E("AIV_DIR") or BASE, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return {"ok": True, "via": "proces"}
    except Exception as ex:
        return {"ok": False, "via": "proces", "fout": f"{type(ex).__name__}: {ex}"[:200]}
