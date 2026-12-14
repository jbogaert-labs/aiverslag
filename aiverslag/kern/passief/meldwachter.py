# kern/passief/meldwachter.py — ext59: de residente meldwachter (aiverslag-meldwachter.service, §10, besluiten 4, 36, 59). Eén proces,
# drie lussen in eigen threads, elk met een eigen werk.db-verbinding:
#   trap    select op de socket van aiverslag-trap.socket (fd 3, LISTEN_FDS/LISTEN_PID) of op V5_TRAP_POORT (≥ 1024, zelf gebonden);
#           elk datagram meteen, elke seconde het onderhoud (herstel op tijd, tellers)
#   syslog  elke V5_PAS_SYSLOG_S (10) s een syslogronde (slot passief-syslog.lock); zonder actief beleid elke 60 s
#   tik     elke V5_MB_TIK_S (30) s kern.meldbeleid.escalatie.tik(nu) (het slot meldbeleid.lock is van de meldkern); zonder actief
#           beleid elke 60 s
# Een fout in één lus logt één regel (soort, nooit inhoud) en wacht 10 s; de andere lussen lopen door. 'database or disk is full' of
# 'disk I/O error': exponentieel terugvallen tot 5 min (één logregel) en data.schijf in de hartslag (Stappenplan let_op).
# Hartslag: pas_bron('meldwachter') hoogstens elke 60 s (data.hart, pid, versie, start, lussen). SIGTERM: de lussen stoppen, een lopende
# ronde of tik krijgt ≤ 20 s. Zonder V5_MB, zonder V5_PAS_SYSLOG en zonder socket slaapt de dienst (alleen de hartslag).
import os
import time
import signal
import sqlite3
import threading

from .. import werkdb
from . import (log, bron_zet, bron_uit_sluiten, syslog_aan, syslog_s, trap_aan, trap_poort, TRAP_TIP, VERSIE)

HART_S = 60
TRAAG_S = 60                       # ritme van syslog en tik zonder actief beleid
FOUT_WACHT_S = 10
SCHIJF_MAX_S = 300
STOP_S = 20
SCHIJF = ("database or disk is full", "disk i/o error")


def _mb_actief():
    try:
        from .. import meldbeleid as MB
        return MB.actief()
    except Exception:
        return False


def _tik_s():
    try:
        from .. import meldbeleid as MB
        return MB.tik_s()
    except Exception:
        return 30


class Lus:
    """Eén lus: roept werk() aan in een ritme, vangt elke fout op (één logregel, 10 s wachten; schijf vol: terugvallen tot 5 min)."""

    def __init__(self, naam, werk, ritme, stop):
        self.naam, self.werk, self.ritme, self.stop = naam, werk, ritme, stop
        self.st = {"rondes": 0, "fouten": 0, "laatst_ok": None, "fout": None, "schijf": None}
        self.terugval = 0
        self.bezig = threading.Event()
        self.t = threading.Thread(target=self._loop, name=f"meldwachter-{naam}", daemon=True)

    def _loop(self):
        while not self.stop.is_set():
            wacht = self.ritme()
            self.bezig.set()
            try:
                self.werk()
                self.st["rondes"] += 1
                self.st["laatst_ok"], self.st["fout"], self.st["schijf"] = int(time.time()), None, None
                self.terugval = 0
            except Exception as ex:
                self.st["fouten"] += 1
                soort = type(ex).__name__
                tekst = str(ex).lower() if isinstance(ex, sqlite3.Error) else ""
                if any(x in tekst for x in SCHIJF):
                    self.terugval = min(SCHIJF_MAX_S, max(FOUT_WACHT_S, self.terugval * 2 or FOUT_WACHT_S))
                    if self.st["schijf"] is None:
                        log(f"lus {self.naam}: {soort} (schijf), terugvallen tot {SCHIJF_MAX_S} s")
                    self.st["schijf"] = "vol" if "full" in tekst else "io"
                    wacht = self.terugval
                else:
                    log(f"lus {self.naam}: {soort}")
                    wacht = FOUT_WACHT_S
                self.st["fout"] = soort
            finally:
                self.bezig.clear()
            self.stop.wait(wacht)


class Meldwachter:
    def __init__(self, sock=None, soort=None, poort=None):
        self.stop = threading.Event()
        self.start_ts = int(time.time())
        self.sock, self.soort, self.poort = sock, soort, poort
        self.ontvanger = None
        self.lussen = []
        self._beleid = (0.0, False)

    # -- het ritme
    def actief_beleid(self):
        """Is er een actief beleid? (hoogstens elke 60 s gelezen; zonder beleid draaien syslog en tik in het trage ritme.)"""
        t, w = self._beleid
        if time.monotonic() - t < 60 and t:
            return w
        w = False
        try:
            c = werkdb.verbind(schrijven=False)
            try:
                w = bool(c.execute("SELECT 1 FROM mb_beleid WHERE actief=1 LIMIT 1").fetchone())
            finally:
                c.close()
        except sqlite3.Error:
            pass
        self._beleid = (time.monotonic(), w)
        return w

    def ritme_syslog(self):
        return syslog_s() if self.actief_beleid() else max(TRAAG_S, syslog_s())

    def ritme_tik(self):
        return _tik_s() if self.actief_beleid() else max(TRAAG_S, _tik_s())

    # -- het werk
    def syslog(self):
        self.bron_uit()
        from . import syslog
        syslog.ronde(bron="meldwachter")        # ook bij V5_PAS_SYSLOG=0: sluit dan de open meldingen met 'bron uit' (besluit 60)

    def bron_uit(self):
        """V5_TRAP=0 en geen ontvanger in dit proces: open trapmeldingen uit pas_bron sluiten met 'bron uit' (besluit 60). Met V5_TRAP=1
        maar zonder socket is de bron niet bewust uit: dan niets. Met een ontvanger doet die het zelf (onderhoud)."""
        if self.ontvanger is None and not trap_aan():
            bron_uit_sluiten("trap", status="nvt", tip=TRAP_TIP)

    def tik(self):
        if not _mb_actief():
            return
        from ..meldbeleid import escalatie
        escalatie.tik(werkdb.nu())

    # -- de hartslag
    def hartslag(self, status="ok"):
        lussen = {x.naam: dict(x.st) for x in self.lussen}
        schijf = next((x.st["schijf"] for x in self.lussen if x.st["schijf"]), None)
        data = {"hart": werkdb.nu(), "pid": os.getpid(), "versie": VERSIE, "start": self.start_ts, "lussen": lussen,
                "trap": {"soort": self.soort, "poort": self.poort}, "beleid": self._beleid[1], "slaapt": self.slaapt()}
        if schijf:
            data["schijf"] = schijf
        try:
            c = werkdb.verbind()
            try:
                with werkdb.transactie(c):
                    bron_zet(c, "meldwachter", status, werkdb.nu(), werkdb.nu() if status == "ok" else None,
                             f"schijf: {schijf}" if schijf else None, None, None, data)
            finally:
                c.close()
            return True
        except sqlite3.Error as ex:
            log("hartslag:", type(ex).__name__)
            return False

    def slaapt(self):
        return not _mb_actief() and not syslog_aan() and self.sock is None

    # -- starten en stoppen
    def draai(self):
        if self.sock is not None:
            from .trap import Ontvanger
            self.ontvanger = Ontvanger(self.sock, self.soort, self.poort)
            t = threading.Thread(target=self._trap, name="meldwachter-trap", daemon=True)
            self.lussen.append(_Draad("trap", t, self.ontvanger))
        self.lussen += [Lus("syslog", self.syslog, self.ritme_syslog, self.stop), Lus("tik", self.tik, self.ritme_tik, self.stop)]
        for x in self.lussen:
            x.t.start()
        log(f"gestart (versie {VERSIE}, trap: {self.soort or 'geen'})")
        while not self.stop.is_set():
            self.hartslag()
            self.stop.wait(HART_S)
        self._stop()

    def _trap(self):
        while not self.stop.is_set():
            try:
                self.ontvanger.lus(self.stop)
                if not self.stop.is_set():          # de socket viel weg (select faalde): niet in een kringetje draaien
                    log("lus trap: socket niet bruikbaar")
            except Exception as ex:
                log("lus trap:", type(ex).__name__)
            self.stop.wait(FOUT_WACHT_S)

    def _stop(self):
        eind = time.monotonic() + STOP_S
        for x in self.lussen:
            x.t.join(max(0.1, eind - time.monotonic()))
        if self.ontvanger is not None:
            self.ontvanger.sluit()
        self.hartslag("uit")
        log("gestopt")

    def signaal(self, *_):
        self.stop.set()


class _Draad:
    """De trapthread in dezelfde vorm als een Lus (voor de hartslag)."""

    def __init__(self, naam, t, ontvanger):
        self.naam, self.t, self.o = naam, t, ontvanger

    @property
    def st(self):
        tt = self.o.t if self.o else {}
        schijf = getattr(self.o, "schijf", None)
        return {"ontvangen": tt.get("ontvangen", 0), "ok": tt.get("ok", 0), "laatst_ok": tt.get("laatste_trap"),
                "fout": "OperationalError" if schijf else None, "schijf": schijf, "niet_bewaard": tt.get("niet_bewaard", 0)}


def kies_socket():
    """(socket, soort, poort): de systemd-socket (soort 'systemd'), anders V5_TRAP_POORT (soort 'eigen'), anders (None, None, None).
    Zonder V5_TRAP=1 wordt geen eigen poort gebonden; een socket van systemd wordt wel aangenomen (de ontvanger telt dan 'uit')."""
    from . import trap
    s = trap.systemd_socket()
    if s is not None:
        try:
            poort = s.getsockname()[1]
        except OSError:
            poort = None
        return s, "systemd", poort
    p = trap_poort()
    if p and trap_aan():
        try:
            return trap.eigen_socket(p), "eigen", p
        except OSError as ex:
            log("eigen trappoort:", type(ex).__name__)
    return None, None, None


def main(argv=None):
    """python -m kern.passief meldwachter (ExecStart)."""
    sock, soort, poort = kies_socket()
    mw = Meldwachter(sock, soort, poort)
    signal.signal(signal.SIGTERM, mw.signaal)
    signal.signal(signal.SIGINT, mw.signaal)
    mw.draai()
    return 0
