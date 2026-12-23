# kern/bronnen/opnsense.py — één dunne laag boven v2.opn.OPN voor de bronadapters van ext43.
#  - paden in snake_case (de ACL van OPNsense vergelijkt hoofdlettergevoelig met snake_case-patronen: een sleutel met beperkte
#    rechten krijgt 403 op getArp maar 200 op get_arp); een camelCase-alternatief alleen proberen bij een 404, nooit bij 403;
#  - getypeerde fouten: GeenRecht (401/403, met het recht en een tip), NietGeinstalleerd (404/"Endpoint not found" op alle
#    paden), Onbereikbaar (verbinding/time-out), RaarAntwoord (lege body, geen JSON);
#  - het werkende pad wordt per proces onthouden; hoogstens 2 gelijktijdige oproepen; tijd per oproep naar kern.meet;
#    elke oproep telt in het budget van een lopende analist-run (kern.budget).
import json, time, threading
from collections import namedtuple

Antwoord = namedtuple("Antwoord", "data pad http ms")
_SEM = threading.BoundedSemaphore(2)
_PAD = {}


class BronFout(Exception):
    soort = "antwoord"

    def __init__(self, tekst, http=None, pad=None, recht=None, tip=None):
        super().__init__(tekst)
        self.http, self.pad, self.recht, self.tip = http, pad, recht, tip


class GeenRecht(BronFout):
    soort = "recht"


class NietGeinstalleerd(BronFout):
    soort = "plugin"


class Onbereikbaar(BronFout):
    soort = "netwerk"


class RaarAntwoord(BronFout):
    soort = "antwoord"


def _client(sleutel, auth=None):
    from v2 import opn
    c = opn.maak(sleutel, auth)
    if c is None:
        raise Onbereikbaar("geen OPNsense-API ingesteld (OPN_URL / OPN_KEY / OPN_SECRET)")
    return c


def _tel_api():
    try:
        from .. import budget
        budget.tel_api(1)
    except Exception:
        pass


def _meet(pad, s, fout):
    try:
        from .. import meet
        meet.noteer("opnsense", pad[:120], s, fout=fout)
    except Exception:
        pass


def verzoek(methode, pad, body=None, params=None, timeout=None, sleutel="lezen", auth=None, stream=False):
    """Eén oproep met het ruwe antwoord (requests.Response, ook bij een foutcode); een verbindingsfout blijft een fout van requests.
    Voor de oudere onderdelen, die zelf de statuscode lezen en zelf hun gelijktijdigheid regelen; nieuwe code gebruikt vraag()."""
    cl = _client(sleutel, auth)
    t0, fout = time.perf_counter(), True
    try:
        r = cl.verzoek(methode, pad, body, params=params, timeout=timeout, stream=stream)
        fout = r.status_code >= 400
        return r
    finally:
        _meet(pad.split("?", 1)[0], time.perf_counter() - t0, fout)


def vraag(paden, methode="GET", body=None, params=None, timeout=None, ruw=False, sleutel="lezen", recht=None, tip=None):
    """Roept het eerste werkende pad aan. `paden`: een pad, of een lijst paden/paren (snake, camel). Geeft Antwoord."""
    if isinstance(paden, str):
        paden = [paden]
    kandidaten = []
    for p in paden:
        if isinstance(p, (list, tuple)):
            kandidaten.append(list(p))
        else:
            kandidaten.append([p])
    onthouden = _PAD.get(json.dumps(paden))
    if onthouden:                                          # het pad dat vorige keer werkte eerst (ook binnen een snake/camel-paar)
        kandidaten.sort(key=lambda k: 0 if onthouden in k else 1)
        kandidaten = [[onthouden] + [x for x in k if x != onthouden] if onthouden in k else k for k in kandidaten]
    cl = _client(sleutel)
    laatste = None
    for groep in kandidaten:
        for i, pad in enumerate(groep):
            if i > 0 and not (isinstance(laatste, NietGeinstalleerd) and laatste.http == 404):
                break                                      # camelCase alleen na een 404 op snake_case
            t0 = time.perf_counter()
            try:
                with _SEM:
                    _tel_api()
                    r = cl.verzoek(methode, pad, None if methode == "GET" else body if body is not None else {}, params=params,
                                   timeout=timeout)
            except Exception as ex:
                _meet(pad, time.perf_counter() - t0, True)
                raise Onbereikbaar(f"{type(ex).__name__}: {ex}"[:200], pad=pad)
            ms = int((time.perf_counter() - t0) * 1000)
            _meet(pad, ms / 1000, r.status_code >= 400)
            if r.status_code in (401, 403):
                raise GeenRecht(f"HTTP {r.status_code}: de API-sleutel mist een recht", http=r.status_code, pad=pad, recht=recht,
                                tip=tip or (f"Geef de leesgebruiker het recht '{recht}' (System › Access › Users)." if recht else None))
            if r.status_code == 404:
                laatste = NietGeinstalleerd(f"HTTP 404 op {pad}", http=404, pad=pad)
                continue
            if r.status_code >= 400:
                txt = (r.text or "")[:200]
                if "Endpoint not found" in txt:
                    laatste = NietGeinstalleerd(f"endpoint niet gevonden: {pad}", http=r.status_code, pad=pad)
                    continue
                raise RaarAntwoord(f"HTTP {r.status_code}: {txt}", http=r.status_code, pad=pad)
            if ruw:
                _PAD[json.dumps(paden)] = pad
                return Antwoord(r.content, pad, r.status_code, ms)
            if not r.content:
                raise RaarAntwoord("lege body (onbekende parameter of dienst draait niet?)", http=r.status_code, pad=pad)
            try:
                data = r.json()
            except ValueError:
                raise RaarAntwoord("antwoord is geen JSON", http=r.status_code, pad=pad)
            if isinstance(data, dict) and data.get("errorMessage"):
                if "not found" in str(data.get("errorMessage")).lower():
                    laatste = NietGeinstalleerd(str(data["errorMessage"])[:200], http=r.status_code, pad=pad)
                    continue
                raise RaarAntwoord(str(data["errorMessage"])[:200], http=r.status_code, pad=pad)
            _PAD[json.dumps(paden)] = pad
            return Antwoord(data, pad, r.status_code, ms)
    raise laatste or NietGeinstalleerd("geen enkel pad werkt")


def rijen(data):
    """De rijen uit een grid-antwoord ({rows: […]}), een lijst, of een dict van dicts."""
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for k in ("rows", "items", "data"):
            v = data.get(k)
            if isinstance(v, list):
                return [x for x in v if isinstance(x, dict)]
            if isinstance(v, dict) and v and all(isinstance(x, dict) for x in v.values()):
                return [dict(x, _sleutel=k2) for k2, x in v.items()]
    return []
