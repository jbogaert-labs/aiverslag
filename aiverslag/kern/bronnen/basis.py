# kern/bronnen/basis.py — het adaptermodel van ext43: elke bron is een Adapter met een naam, het OPNsense-recht, de plugin
# (als het een plugin is), een allowlist van velden (geheimen komen er nooit door) en opvragen(**args) → {ok, data, samenvatting,
# feiten}. De status per bron (ok, recht ontbreekt, plugin ontbreekt, netwerk, antwoord) staat in werk.db `bron`.
import time, json, ipaddress
from .. import ip_strikt

from . import opnsense as o

REGISTER = {}
GEHEIM = {"password", "scrambled_password", "otp_seed", "otp_uri", "privkey", "psk", "secret", "apikeys", "authorizedkeys",
          "prv", "tlsdnsapikey", "dns_api_key", "accountkey", "account_key", "token", "secret_key"}
_GEHEUGEN = {}


def registreer(cls):
    a = cls()
    REGISTER[a.naam] = a
    return cls


def schoon(x, velden=None, diepte=0):
    """Recursief: alleen toegestane velden (als velden gegeven is) en nooit een geheim veld."""
    if diepte > 8:
        return None
    if isinstance(x, dict):
        uit = {}
        for k, v in x.items():
            kl = str(k).lower()
            if kl in GEHEIM or kl.endswith(("_password", "_secret", "_token", "privkey")):
                continue
            if velden is not None and diepte == 0 and k not in velden:
                continue
            uit[k] = schoon(v, None, diepte + 1)
        return uit
    if isinstance(x, list):
        return [schoon(v, velden, diepte) for v in x[:2000]]
    return x


def ip_arg(x, verplicht=True):
    if x in (None, ""):
        if verplicht:
            raise ValueError("ip ontbreekt")
        return None
    try:
        return ip_strikt(x)
    except ValueError:
        raise ValueError(f"ongeldig IP-adres: {x!r}")


def uren_arg(x, d, mx):
    try:
        u = int(float(x if x not in (None, "") else d))
    except (TypeError, ValueError):
        raise ValueError("uren moet een getal zijn")
    if not 1 <= u <= mx:
        raise ValueError(f"uren moet tussen 1 en {mx} liggen")
    return u


def _bewaar_status(naam, st):
    _GEHEUGEN[naam] = st
    try:
        from .. import werkdb
        c = werkdb.verbind(timeout=3)
        try:
            vorig = c.execute("SELECT totaal, laatst_ok FROM bron WHERE naam=?", (naam,)).fetchone()
            totaal = (vorig["totaal"] if vorig else 0) + 1
            laatst_ok = st["ts"] if st.get("ok") else (vorig["laatst_ok"] if vorig else None)
            c.execute("INSERT OR REPLACE INTO bron(naam, ts, ok, nooit, soort_fout, fout, tip, recht, pad, http, ms, laatste, totaal, laatst_ok)"
                      " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (naam, st["ts"], 1 if st.get("ok") else 0, 1 if st.get("nooit") else 0, st.get("soort_fout"), st.get("fout"), st.get("tip"),
                       st.get("recht"), st.get("pad"), st.get("http"), st.get("ms"), json.dumps(st.get("laatste") or {}, ensure_ascii=False)[:2000],
                       totaal, laatst_ok))
        finally:
            c.close()
    except Exception:
        pass


def lees_status():
    try:
        from .. import werkdb
        c = werkdb.verbind(timeout=3)
        try:
            return {r["naam"]: dict(r) for r in c.execute("SELECT * FROM bron")}
        finally:
            c.close()
    except Exception:
        return dict(_GEHEUGEN)


class Adapter:
    naam = "?"
    titel = "?"
    uitleg = ""
    recht = None
    plugin = None
    probe = None                       # pad of [snake, camel] voor de statuscontrole
    methode = "GET"
    body = None

    def vraag(self, paden, methode="GET", body=None, params=None, ruw=False):
        return o.vraag(paden, methode=methode, body=body, params=params, ruw=ruw, recht=self.recht)

    def opvragen(self, **args):
        raise NotImplementedError

    def uitvoeren(self, **args):
        """opvragen met foutvangst en status: altijd {ok, data, samenvatting, feiten, fout?}."""
        t0 = time.time()
        try:
            r = self.opvragen(**args)
            r.setdefault("ok", True)
            r.setdefault("feiten", [])
            self._status(True, ms=int((time.time() - t0) * 1000), laatste={"samenvatting": (r.get("samenvatting") or "")[:200]})
            return r
        except ValueError:
            raise
        except o.BronFout as ex:
            self._status(False, ex=ex, ms=int((time.time() - t0) * 1000))
            return {"ok": False, "fout": str(ex), "soort_fout": ex.soort, "tip": ex.tip or self.tip(ex), "data": None,
                    "samenvatting": f"{self.titel}: {self.fouttekst(ex)}", "feiten": []}

    def tip(self, ex):
        if isinstance(ex, o.GeenRecht) and self.recht:
            return f"Geef de API-leesgebruiker het recht '{self.recht}' (System › Access › Users of Groups)."
        if isinstance(ex, o.NietGeinstalleerd) and self.plugin:
            return f"Plugin {self.plugin} is niet geïnstalleerd (System › Firmware › Plugins)."
        return None

    def fouttekst(self, ex):
        if isinstance(ex, o.GeenRecht):
            return f"recht ontbreekt ({self.recht or 'onbekend'})"
        if isinstance(ex, o.NietGeinstalleerd):
            return f"niet beschikbaar ({'plugin ' + self.plugin + ' ontbreekt' if self.plugin else 'endpoint ontbreekt'})"
        if isinstance(ex, o.Onbereikbaar):
            return "OPNsense niet bereikbaar"
        return f"onverwacht antwoord ({ex})"

    def _status(self, ok, ex=None, ms=None, laatste=None):
        st = {"ts": int(time.time()), "ok": ok, "ms": ms, "recht": self.recht, "laatste": laatste}
        if ex is not None:
            st.update(soort_fout=ex.soort, fout=str(ex)[:300], tip=ex.tip or self.tip(ex), pad=ex.pad, http=ex.http,
                      nooit=isinstance(ex, o.NietGeinstalleerd) and bool(self.plugin))
        _bewaar_status(self.naam, st)

    def status(self):
        if not self.probe:
            return {"naam": self.naam, "ok": None}
        t0 = time.time()
        try:
            a = self.vraag(self.probe, methode=self.methode, body=self.body)
            self._status(True, ms=a.ms)
            return {"naam": self.naam, "ok": True, "ms": a.ms, "pad": a.pad}
        except o.BronFout as ex:
            self._status(False, ex=ex, ms=int((time.time() - t0) * 1000))
            return {"naam": self.naam, "ok": False, "soort_fout": ex.soort, "fout": str(ex)[:200], "tip": ex.tip or self.tip(ex)}

    def info(self):
        return {"naam": self.naam, "titel": self.titel, "uitleg": self.uitleg, "recht": self.recht, "plugin": self.plugin}


def alle_status():
    st = lees_status()
    uit = []
    for naam, a in sorted(REGISTER.items()):
        s = st.get(naam) or {}
        uit.append({**a.info(), "ok": bool(s.get("ok")) if s else None, "ts": s.get("ts"), "soort_fout": s.get("soort_fout"), "fout": s.get("fout"),
                    "tip": s.get("tip"), "ms": s.get("ms"), "nooit": bool(s.get("nooit")), "laatst_ok": s.get("laatst_ok")})
    return uit


def probe_alle():
    uit = {}
    for naam, a in sorted(REGISTER.items()):
        try:
            uit[naam] = a.status()
        except Exception as ex:
            uit[naam] = {"naam": naam, "ok": False, "fout": f"{type(ex).__name__}: {ex}"[:200]}
    return {"ok": sum(1 for x in uit.values() if x.get("ok")), "fout": sum(1 for x in uit.values() if x.get("ok") is False), "bronnen": uit}
