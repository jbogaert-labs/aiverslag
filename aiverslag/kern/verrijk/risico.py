# kern/verrijk/risico.py — risicoscore 0–100 voor een (extern) IP uit wat er al lokaal is: dreigingsfeeds (intel.db),
# CrowdSec-CTI-cache (gratis), CrowdSec-alerts, Maltrail; optioneel AbuseIPDB (V5_ABUSEIPDB_KEY) en GreyNoise community
# (V5_GREYNOISE=1), elk met een dagbudget en een cache van 24 u. Groot AS/CDN trekt punten af. Nooit een betaalde CTI-opzoeking.
#   0–19 laag · 20–49 verdacht · 50–79 hoog · 80–100 kritiek
import json, ipaddress
from .. import ip_strikt

from . import cache_lees, cache_schrijf, budget_neem

CAT_PUNTEN = {"c2": 60, "malware": 50, "phishing": 35, "crimineel": 30, "gecompromitteerd": 25, "tor": 15}


def _niveau(s):
    return "kritiek" if s >= 80 else "hoog" if s >= 50 else "verdacht" if s >= 20 else "laag"


def score(ip, extern=True):
    from .. import E, EI, aan
    try:
        a = ipaddress.ip_address(ip_strikt(ip))
    except ValueError:
        raise ValueError(f"ongeldig IP-adres: {ip!r}")
    ip = str(a)
    delen = []
    if not a.is_global:
        return {"ip": ip, "score": 0, "niveau": "laag", "onderdelen": [{"bron": "adres", "punten": 0, "reden": "privé-adres"}], "publiek": False}
    try:
        from v4 import intel
        for t in intel.ip(ip) or []:
            p = CAT_PUNTEN.get(t.get("cat"), 15)
            delen.append({"bron": t.get("label") or t.get("bron"), "punten": p, "reden": f"op {t.get('label')} ({t.get('cat_label') or t.get('cat')})"})
    except Exception:
        pass
    try:
        from v2 import kern as k2
        c1 = k2.v1()
        try:
            r = c1.execute("SELECT data FROM cti WHERE ip=?", (ip,)).fetchone()
        finally:
            c1.close()
        if r and r[0]:
            d = json.loads(r[0])
            rep = ((d.get("reputation") or "") if isinstance(d, dict) else "").lower()
            p = {"malicious": 35, "suspicious": 15, "known": 5, "safe": -20, "benign": -20}.get(rep, 0)
            if p:
                delen.append({"bron": "CrowdSec CTI (cache)", "punten": p, "reden": f"reputatie {rep}"})
    except Exception:
        pass
    try:
        from v2 import kern as k2
        c = k2.db()
        try:
            n = c.execute("SELECT COUNT(*) FROM cs_alert WHERE ip=? AND eigen=0", (ip,)).fetchone()[0]
            mt = c.execute("SELECT COUNT(*) FROM mt_event WHERE src=? OR dst=?", (ip, ip)).fetchone()[0]
        finally:
            c.close()
        if n:
            delen.append({"bron": "CrowdSec-alerts", "punten": min(25, 8 + 4 * n), "reden": f"{n} alert(s) over dit IP"})
        if mt:
            delen.append({"bron": "Maltrail", "punten": min(20, 6 + 2 * mt), "reden": f"{mt} Maltrail-gebeurtenis(sen)"})
    except Exception:
        pass
    try:
        from . import asn_geo
        g = asn_geo.info(ip)
        if g.get("groot_as") or g.get("cdn"):
            delen.append({"bron": "netwerkeigenaar", "punten": -15, "reden": f"groot netwerk/CDN ({g.get('groot_as') or g.get('as_naam')})"})
    except Exception:
        pass
    if extern and E("V5_ABUSEIPDB_KEY"):
        d = _abuseipdb(ip, E("V5_ABUSEIPDB_KEY"), EI("V5_RISICO_BUDGET_DAG", 50))
        if d and d.get("abuseConfidenceScore") is not None:
            s = int(d["abuseConfidenceScore"])
            delen.append({"bron": "AbuseIPDB", "punten": round(s * 0.4), "reden": f"vertrouwen misbruik {s} %, {d.get('totalReports', 0)} meldingen"})
    if extern and aan("V5_GREYNOISE", False):
        d = _greynoise(ip, EI("V5_RISICO_BUDGET_DAG", 50))
        if d:
            if d.get("riot") or d.get("classification") == "benign":
                delen.append({"bron": "GreyNoise", "punten": -20, "reden": f"bekende goedaardige dienst ({d.get('name') or 'riot'})"})
            elif d.get("classification") == "malicious":
                delen.append({"bron": "GreyNoise", "punten": 20, "reden": "als kwaadaardige scanner gekend"})
            elif d.get("noise"):
                delen.append({"bron": "GreyNoise", "punten": 5, "reden": "internetscanner (ruis)"})
    s = max(0, min(100, sum(x["punten"] for x in delen)))
    return {"ip": ip, "score": s, "niveau": _niveau(s), "onderdelen": delen, "publiek": True}


def _abuseipdb(ip, sleutel, budget):
    from .. import E
    k = f"abuseipdb:{ip}"
    v, ok = cache_lees(k)
    if ok:
        return v
    if not budget_neem("abuseipdb", budget):
        return None
    try:
        import requests
        r = requests.get(E("V5_ABUSEIPDB_URL") or "https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                         headers={"Key": sleutel, "Accept": "application/json"}, timeout=10)
        d = (r.json() or {}).get("data") if r.status_code == 200 else None
    except Exception:
        d = None
    if d is not None:
        cache_schrijf(k, d, 24 * 3600)
    return d


def _greynoise(ip, budget):
    from .. import E
    k = f"greynoise:{ip}"
    v, ok = cache_lees(k)
    if ok:
        return v
    if not budget_neem("greynoise", budget):
        return None
    try:
        import requests
        r = requests.get((E("V5_GREYNOISE_URL") or "https://api.greynoise.io/v3/community/") + ip, timeout=10,
                         headers={"key": E("V5_GREYNOISE_KEY")} if E("V5_GREYNOISE_KEY") else {})
        d = r.json() if r.status_code in (200, 404) else None
    except Exception:
        d = None
    if d is not None:
        cache_schrijf(k, d, 24 * 3600)
    return d
