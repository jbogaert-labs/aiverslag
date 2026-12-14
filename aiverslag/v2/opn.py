# v2/opn.py — kleine OPNsense-API-client voor Inzicht (states, NDP, interfaces …).
#  Leest met dezelfde sleutel als v1 (OPN_URL / OPN_KEY / OPN_SECRET uit /etc/aiverslag.env); schrijven en firmware: zie maak().
import os, time
import requests

from . import kern

try:
    import urllib3
    urllib3.disable_warnings()
except Exception:
    pass


class OPN:
    def __init__(self, url, key, secret, verify=False, timeout=30):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.s = requests.Session()
        self.s.auth = (key, secret)
        self.s.verify = verify
        self.s.headers["User-Agent"] = "aiverslag-inzicht/" + kern.APPVERSIE
        self.laatste_fout = ""

    def get(self, pad, params=None, timeout=None):
        r = self.s.get(self.url + pad, params=params, timeout=timeout or self.timeout)
        r.raise_for_status()
        return r.json()

    def post(self, pad, data=None, timeout=None):
        r = self.s.post(self.url + pad, json=data or {}, timeout=timeout or self.timeout)
        r.raise_for_status()
        return r.json()

    def states(self, limiet):
        """(rijen, totaal) uit de pf-statetabel. Rijen in het OPNsense-formaat (src_addr, dst_addr, nat_addr, bytes, ...)."""
        j = self.post("/api/diagnostics/firewall/query_states",
                      {"current": 1, "rowCount": int(limiet), "searchPhrase": "", "ruleid": ""}, timeout=max(self.timeout, 60))
        rows = j.get("rows") if isinstance(j, dict) else None
        if not isinstance(rows, list):
            raise ValueError("onverwacht antwoord van query_states")
        try:
            totaal = int(j.get("total") or len(rows))
        except (TypeError, ValueError):
            totaal = len(rows)
        return rows, totaal

    def ndp(self):
        j = self.get("/api/diagnostics/interface/get_ndp")
        rows = j if isinstance(j, list) else (j.get("rows") or j.get("ndp") or []) if isinstance(j, dict) else []
        return [r for r in rows if isinstance(r, dict)]

    def ifconfig(self):
        j = self.get("/api/diagnostics/interface/get_interface_config")
        return j if isinstance(j, dict) else {}

    def ifnamen(self):
        try:
            j = self.get("/api/diagnostics/interface/get_interface_names")
            return j if isinstance(j, dict) else {}
        except Exception:
            return {}


# ext40: drie OPNsense-API-gebruikers i.p.v. één sleutel met alles (elk met alleen de rechten die het nodig heeft):
#  lezen     OPN_KEY / OPN_SECRET            (dashboards, logs, diagnose — wat v1/v2/v3/v4 lezen)
#  schrijven OPN_KEY_RW / OPN_SECRET_RW      (Inzicht-knoppen: aliassen, regels, CrowdSec, Maltrail); v1 (Fix, quarantaine) gebruikt
#            OPN_WKEY / OPN_WSECRET en valt sinds ext40 terug op OPN_KEY_RW — zet beide op dezelfde schrijfsleutel
#  firmware  OPN_KEY_FW / OPN_SECRET_FW      (System: Firmware — versie, updates en 's nachts 'pkg audit')
#  Zonder aparte sleutel valt elk terug op de leessleutel, zoals vroeger (dan moet die alle rechten hebben).
SOORTEN = {"lezen": [("OPN_KEY", "OPN_SECRET")], "schrijven": [("OPN_KEY_RW", "OPN_SECRET_RW"), ("OPN_KEY", "OPN_SECRET")],
           "firmware": [("OPN_KEY_FW", "OPN_SECRET_FW"), ("OPN_KEY", "OPN_SECRET")]}


def sleutel(soort="lezen"):
    """(key, secret, naam van de env-sleutel) voor deze soort toegang, of (None, None, None)."""
    for k, s in SOORTEN.get(soort, SOORTEN["lezen"]):
        if kern.E(k) and kern.E(s):
            return kern.E(k), kern.E(s), k
    return None, None, None


def maak(soort="lezen"):
    url = kern.E("OPN_URL")
    key, secret, _ = sleutel(soort)
    if not (url and key and secret):
        return None
    v = kern.E("INZ_OPN_VERIFY", "0")
    verify = v if v not in ("0", "1") else v == "1"
    if isinstance(verify, str) and not os.path.exists(verify):
        verify = False
    return OPN(url, key, secret, verify=verify, timeout=kern.EI("INZ_API_TIMEOUT", 30))


def _int(x):
    try:
        return int(str(x).strip())
    except (TypeError, ValueError):
        return None


def _paar(x):
    if isinstance(x, (list, tuple)) and len(x) >= 2:
        return _int(x[0]) or 0, _int(x[1]) or 0
    if isinstance(x, str) and ":" in x:
        a, b = x.split(":", 1)
        return _int(a) or 0, _int(b) or 0
    return 0, 0


def _adres(a):
    if not a:
        return None
    a = str(a).strip().strip("[]").split("%")[0]
    return a or None


def norm(r):
    """Eén staterij -> tuple (proto, src, sport, dst, dport, nat, nport, bytes_heen, bytes_terug, id)."""
    proto = str(r.get("proto") or "").lower()
    b0, b1 = _paar(r.get("bytes"))
    sid = str(r.get("id") or "") + ":" + str(r.get("creatorid") or "")
    return (proto, _adres(r.get("src_addr")), _int(r.get("src_port")), _adres(r.get("dst_addr")), _int(r.get("dst_port")),
            _adres(r.get("nat_addr")), _int(r.get("nat_port")), b0, b1, sid if sid != ":" else None)
