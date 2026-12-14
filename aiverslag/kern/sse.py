# kern/sse.py — Server-Sent Events voor GUI V2 (ext41): één hub in de webdienst, één poller voor alle klanten.
#  Hub.publiceer(soort, data, sleutel=None, toestand=False) mag vanuit elke thread.
#   - toestand=True (state, run, busy, niveau): alleen de laatste waarde telt; een nieuwe klant krijgt ze meteen, een ongewijzigde
#     waarde wordt niet opnieuw verstuurd
#   - de rest (gebeurtenis, alarm, incident, blokkade, feed, chat) gaat in een ringbuffer met id "<epoch>-<n>": wie herverbindt met
#     Last-Event-ID krijgt wat hij miste (zelfde serverproces); na een herstart de laatste 30 met "herhaald": true — de GUI
#     ontdubbelt op de sleutel "k"
#  De poller (een functie die een lijst (soort, data, sleutel, toestand) teruggeeft) draait in een thread, alleen zolang er iemand
#  kijkt. Een trage klant (volle wachtrij) wordt losgelaten: de browser herverbindt vanzelf en haalt in via Last-Event-ID.
import json
import time
import asyncio
import threading
import weakref
import collections

_STOP = object()
# ext61: alle hubs, om hun stromen te sluiten bij SIGTERM. uvicorn wacht bij het afsluiten tot elke verbinding dicht is; de GUI en de
# Android-app houden /api/events altijd open, dus een herstart duurde tot systemd na 90 s SIGKILL stuurde.
_HUBS = weakref.WeakSet()
_SIGNAAL = {"aan": False}


def sluit_alle_hubs(*_):
    for h in list(_HUBS):
        try:
            h.sluit_alle()
        except Exception:
            pass


def bewaak_signaal():
    """Eén keer, vanuit de lus van de webdienst (hoofdthread): SIGTERM/SIGINT sluiten eerst alle stromen en gaan dan naar de vorige
    handler (die van uvicorn: netjes afsluiten). Was er geen eigen handler (SIG_DFL), dan daarna het standaardgedrag."""
    if _SIGNAAL["aan"] or threading.current_thread() is not threading.main_thread():
        return
    import os
    import signal
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            oud = signal.getsignal(sig)
            if getattr(oud, "_aiv_sse", False) or oud is None:
                continue

            def nieuw(s, f, _oud=oud):
                sluit_alle_hubs()
                if callable(_oud):
                    return _oud(s, f)
                if _oud == signal.SIG_DFL:
                    signal.signal(s, signal.SIG_DFL)
                    os.kill(os.getpid(), s)
            nieuw._aiv_sse = True
            signal.signal(sig, nieuw)
        except (ValueError, OSError, RuntimeError):
            pass
    _SIGNAAL["aan"] = True


class Hub:
    def __init__(self, poll=None, interval=2.0, ping_s=20.0, ring=400, wachtrij=600, naam="gui"):
        self.poll, self.interval, self.ping_s, self.max_q = poll, interval, ping_s, wachtrij
        self.naam = naam                                   # in 'hallo': de app herkent zo de lichte hub (ext46) van een oudere server
        self.epoch = format(int(time.time()), "x")
        self.n = 0
        self.ring = collections.deque(maxlen=ring)
        self.toestand = {}
        self.klanten = set()
        self.lus = None
        self.taak = None
        self.lock = threading.Lock()
        self.stats = {"klanten": 0, "klanten_max": 0, "verbindingen": 0, "verstuurd": 0, "losgelaten": 0, "poll_fout": "",
                      "poll_s": 0.0, "polls": 0, "sinds": int(time.time())}
        _HUBS.add(self)

    def sluit_alle(self):
        """Elke open stroom krijgt _STOP (de browser of app herverbindt vanzelf met Last-Event-ID). Mag vanuit een signaalhandler."""
        with self.lock:
            klanten = list(self.klanten)
            lus = self.lus
        if lus is None or not klanten:
            return 0

        def zet():
            for q in klanten:
                try:
                    while True:
                        q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                q.put_nowait(_STOP)
        try:
            lus.call_soon_threadsafe(zet)
        except RuntimeError:
            return 0
        return len(klanten)

    # ------------------------------------------------------------ publiceren
    def publiceer(self, soort, data, sleutel=None, toestand=False):
        with self.lock:
            if toestand:
                if self.toestand.get(soort) == data:
                    return False
                self.toestand[soort] = data
                ev = (None, soort, data)
            else:
                self.n += 1
                if sleutel is not None and isinstance(data, dict):
                    data = dict(data, k=sleutel)
                ev = (f"{self.epoch}-{self.n}", soort, data)
                self.ring.append(ev)
            klanten = list(self.klanten)
            lus = self.lus
        if lus is not None and klanten:
            try:
                lus.call_soon_threadsafe(self._zet_alle, klanten, ev)
            except RuntimeError:                  # de lus is gestopt (webdienst sluit af)
                pass
        return True

    def _zet_alle(self, klanten, ev):
        for q in klanten:
            if q.full():
                self.stats["losgelaten"] += 1
                try:
                    while True:
                        q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
                q.put_nowait(_STOP)               # stream sluiten: de browser herverbindt en haalt in
            else:
                q.put_nowait(ev)

    # ------------------------------------------------------------ stroom per klant
    @staticmethod
    def formaat(eid, soort, data):
        s = json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str)
        return (f"id: {eid}\n" if eid else "") + f"event: {soort}\ndata: {s}\n\n"

    @staticmethod
    def _past(ev, soorten):
        return soorten is None or ev is _STOP or ev[1] in soorten

    def _inhalen(self, laatste_id, ring):
        if laatste_id and "-" in laatste_id and laatste_id.split("-", 1)[0] == self.epoch:
            try:
                n0 = int(laatste_id.split("-", 1)[1])
            except ValueError:
                n0 = 0
            return [ev for ev in ring if int(ev[0].split("-", 1)[1]) > n0]
        return [(eid, s, dict(d, herhaald=True) if isinstance(d, dict) else d) for eid, s, d in ring[-30:]]

    async def stroom(self, request=None, laatste_id=None, soorten=None, geldig=None):
        """soorten (ext46): alleen deze gebeurtenissen (plus hallo en ping), bv. {'alarm'} voor de Android-app.
        geldig (ext46): wordt bij elke ping opnieuw gevraagd (bv. 'bestaat het app-token nog?'): False → de stroom stopt — een
        ingetrokken telefoon blijft anders alarmen (met verse eenmalige codes) ontvangen zolang de verbinding openblijft."""
        self.lus = asyncio.get_running_loop()
        bewaak_signaal()
        q = asyncio.Queue(maxsize=self.max_q)
        with self.lock:
            self.klanten.add(q)
            self.stats["klanten"] = len(self.klanten)
            self.stats["klanten_max"] = max(self.stats["klanten_max"], len(self.klanten))
            self.stats["verbindingen"] += 1
            toestand = dict(self.toestand)
            ring = list(self.ring)
        self._start_poller()
        try:
            yield "retry: 3000\n\n"
            yield self.formaat(None, "hallo", {"epoch": self.epoch, "ts": int(time.time()), "interval": self.interval, "hub": self.naam})
            for soort, data in toestand.items():
                if soorten is None or soort in soorten:
                    yield self.formaat(None, soort, data)
            for ev in self._inhalen(laatste_id, ring):
                if self._past(ev, soorten):
                    yield self.formaat(*ev)
            while True:
                try:
                    ev = await asyncio.wait_for(q.get(), timeout=self.ping_s)
                except asyncio.TimeoutError:
                    if request is not None and await request.is_disconnected():
                        break
                    if geldig is not None and not await asyncio.to_thread(geldig):
                        break
                    yield self.formaat(None, "ping", {"ts": int(time.time())})
                    continue
                if ev is _STOP:
                    break
                if not self._past(ev, soorten):
                    continue
                self.stats["verstuurd"] += 1
                yield self.formaat(*ev)
        finally:
            with self.lock:
                self.klanten.discard(q)
                self.stats["klanten"] = len(self.klanten)

    # ------------------------------------------------------------ poller
    def _start_poller(self):
        if self.poll is None or (self.taak is not None and not self.taak.done()):
            return
        self.taak = self.lus.create_task(self._poller())

    async def _poller(self):
        leeg_sinds = None
        while True:
            with self.lock:
                n = len(self.klanten)
            if n == 0:
                leeg_sinds = leeg_sinds or time.time()
                if time.time() - leeg_sinds > 60:     # niemand kijkt: stoppen; de volgende klant start hem opnieuw
                    return
            else:
                leeg_sinds = None
            t0 = time.time()
            try:
                for ev in await asyncio.to_thread(self.poll) or []:
                    self.publiceer(*ev)
                self.stats["poll_fout"] = ""
            except Exception as ex:                   # een bron die faalt, stopt de stroom niet
                self.stats["poll_fout"] = f"{type(ex).__name__}: {ex}"[:300]
            self.stats["poll_s"] = round(time.time() - t0, 3)
            self.stats["polls"] += 1
            await asyncio.sleep(self.interval)

    def status(self):
        with self.lock:
            return dict(self.stats, epoch=self.epoch, ring=len(self.ring), toestand=sorted(self.toestand), poller=bool(self.taak and not self.taak.done()))
