# kern/cache.py — de API-cache van v1 (collect._CACHE) met houdbaarheid.
#  Vroeger cachete collect.api() procesbreed zonder einde: in de webdienst toonden Taakbeheer › Firewall, Apparaten, VLAN-controle
#  en WAN na de eerste oproep bevroren gegevens (tot een chat of /api/run de cache leegmaakte).
#  TTLDict gedraagt zich als een gewone dict (alle extensies gebruiken `k in C._CACHE`, `C._CACHE[k]`, `= …`, `.clear()`),
#  maar `in`/`get` zien een waarde ouder dan `ttl` seconden niet meer. Tijdens een run zet collect.run ttl op None (geen verval:
#  binnen één run hoort elke fase dezelfde gegevens te zien) en daarna terug.
import time, threading


class TTLDict(dict):
    def __init__(self, ttl=30.0):
        super().__init__()
        self.ttl = ttl
        self._ts = {}
        self._lock = threading.Lock()

    def _vers(self, k):
        if self.ttl is None:
            return True
        t = self._ts.get(k)
        return t is not None and time.monotonic() - t < self.ttl

    def __setitem__(self, k, v):
        with self._lock:
            super().__setitem__(k, v)
            self._ts[k] = time.monotonic()

    def __contains__(self, k):
        if not dict.__contains__(self, k):
            return False
        if self._vers(k):
            return True
        with self._lock:                              # verlopen: weg, zodat de volgende oproep opnieuw ophaalt
            if dict.__contains__(self, k) and not self._vers(k):
                dict.pop(self, k, None)
                self._ts.pop(k, None)
        return False

    def get(self, k, d=None):
        return dict.__getitem__(self, k) if self.__contains__(k) else d

    def pop(self, k, *d):
        with self._lock:
            self._ts.pop(k, None)
            return super().pop(k, *d)

    def clear(self):
        with self._lock:
            super().clear()
            self._ts.clear()

    def setdefault(self, k, d=None):
        if self.__contains__(k):
            return dict.__getitem__(self, k)
        self[k] = d
        return d

    def update(self, *a, **k):
        for kk, v in dict(*a, **k).items():
            self[kk] = v

    def opruimen(self):
        """Verlopen sleutels weg (houdt het geheugen van de webdienst klein)."""
        if self.ttl is None:
            return 0
        with self._lock:
            oud = [k for k, t in self._ts.items() if time.monotonic() - t >= self.ttl]
            for k in oud:
                dict.pop(self, k, None)
                self._ts.pop(k, None)
        return len(oud)
