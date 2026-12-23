#!/usr/local/bin/python3
"""zenpush: stuurt nieuwe Zenarmor-events van de OPNsense-firewall naar LabSentry (/api/ingest/zen).
Draait OP DE FIREWALL, alleen standaard-Python (geen extra pakketten).

  python3 /root/zenpush.py --probe   toont welke Zenarmor-databronnen (SQLite of Elasticsearch) gevonden worden
  python3 /root/zenpush.py --test    stuurt 1 testbericht
  python3 /root/zenpush.py           stuurt de nieuwe events (via cron elke 5 min)

Instellingen in /usr/local/etc/zenpush.json:
  {"url": "http://192.168.1.X:8089/api/ingest/zen", "token": "<ZEN_TOKEN uit /etc/aiverslag.env>",
   "tables": "alert|conn|dns", "max": 300, "es": "http://127.0.0.1:9200", "es_ts": "start_time"}

Bij https: laat het certificaat van LabSentry controleren, anders kan iemand onderweg het token lezen. Een van de twee:
  "ca": "/usr/local/etc/labsentry-ca.crt"    de CA van LabSentry (op die server: /etc/ssl/aiverslag/ca.crt)
  "vingerafdruk": "AB:CD:..."                de SHA-256 van het certificaat zelf (--test toont hem); verandert als je het vernieuwt
Klopt het certificaat dan niet, dan wordt er niets verstuurd.
"""
import sys, json, glob, re, sqlite3, ssl, hashlib, http.client, urllib.parse, urllib.request

CFG = "/usr/local/etc/zenpush.json"
STATE = "/var/db/zenpush.state"
TS = ("start_time", "timestamp", "ts", "time", "end_time", "created", "@timestamp")
PATS = ("/usr/local/datastore/sqlite/**/*.sqlite", "/usr/local/datastore/sqlite/**/*.db", "/usr/local/datastore/**/*.sqlite",
        "/usr/local/zenarmor/**/*.sqlite", "/usr/local/sensei/**/*.sqlite", "/usr/local/zenarmor/**/*.db")

def load(p, d):
    try:
        with open(p) as f: return json.load(f)
    except Exception: return d

def _kaal(v):
    return re.sub(r"^sha-?256(\s+fingerprint)?\s*[:=]|[:\s]", "", str(v), flags=re.I).upper()

class _PinVerbinding(http.client.HTTPSConnection):
    """Vergelijkt het certificaat bij elke verbinding met de vingerafdruk, voor er iets verstuurd wordt."""
    vast = ""
    def connect(self):
        super().connect()
        fp = hashlib.sha256(self.sock.getpeercert(True)).hexdigest().upper()
        if fp != self.vast:
            self.close()
            raise ssl.SSLError(f"ander certificaat dan de vingerafdruk in {CFG} (aangeboden {fp})")

class _PinHandler(urllib.request.HTTPSHandler):
    def __init__(self, vast):
        super().__init__()
        self._klasse = type("PinVerbinding", (_PinVerbinding,), {"vast": vast})
    def https_open(self, req):
        return self.do_open(self._klasse, req, context=_context())

class _GeenOmleiding(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None      # het token gaat alleen naar het gecontroleerde adres

def _context(ca=None):
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl._create_unverified_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # nginx van LabSentry biedt niets ouder aan
    return ctx

def opener(c):
    """De verbinding met LabSentry volgens "ca" of "vingerafdruk"; zonder een van beide geen controle, zoals vroeger."""
    ca, vast, https = c.get("ca"), c.get("vingerafdruk"), c["url"].lower().startswith("https://")
    if (ca or vast) and not https: sys.exit(f'"ca" of "vingerafdruk" in {CFG} vraagt een url met https://')
    if vast:
        if not re.fullmatch(r"[0-9A-F]{64}", _kaal(vast)): sys.exit(f'"vingerafdruk" in {CFG} is geen SHA-256 (64 hextekens)')
        return urllib.request.build_opener(_PinHandler(_kaal(vast)), _GeenOmleiding())
    if ca: return urllib.request.build_opener(urllib.request.HTTPSHandler(context=_context(ca)), _GeenOmleiding())
    return urllib.request.build_opener(*([urllib.request.HTTPSHandler(context=_context())] if https else []))

def tip(c):
    """Na --test: hoe je de controle aanzet als dat nog niet gebeurd is."""
    if c.get("ca") or c.get("vingerafdruk"): return "Het certificaat van LabSentry is gecontroleerd."
    if not c["url"].lower().startswith("https://"): return "Let op: http://, het token gaat leesbaar over het netwerk. Gebruik https:// met \"ca\"."
    u = urllib.parse.urlsplit(c["url"])
    fp = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ssl.get_server_certificate((u.hostname, u.port or 443)))).hexdigest().upper()
    return f'Let op: het certificaat van LabSentry wordt niet gecontroleerd. Zet "ca" (zie bovenaan) of "vingerafdruk": "{fp}" in {CFG}.'

def post(c, src, rows):
    while True:
        data = json.dumps({"source": src, "rows": rows}, default=str).encode()
        if len(data) < 700000 or len(rows) <= 10: break
        rows = rows[: len(rows) // 2]
    req = urllib.request.Request(c["url"], data=data, method="POST",
                                 headers={"Content-Type": "application/json", "x-token": c["token"]})
    opener(c).open(req, timeout=20).read()
    return len(rows)

def sqlite_sources():
    for f in sorted({f for p in PATS for f in glob.glob(p, recursive=True)}):
        try: con = sqlite3.connect(f"file:{f}?mode=ro", uri=True, timeout=5)
        except Exception: continue
        try:
            for (t,) in con.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')").fetchall():
                cols = [r[1] for r in con.execute(f'PRAGMA table_info("{t}")')]
                yield f, con, t, cols
        except Exception as e: print("sqlite-fout", f, e)
        finally: con.close()

def es(c, path, body=None):
    req = urllib.request.Request(c.get("es", "http://127.0.0.1:9200") + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=10))

def main():
    probe = "--probe" in sys.argv
    c = load(CFG, None)
    if not c and not probe: sys.exit(f"Maak eerst {CFG} aan (zie de uitleg bovenaan dit script).")
    c = c or {}
    if "--test" in sys.argv:
        post(c, "test", [{"msg": "zenpush test", "action": "pass"}]); print("Testbericht verstuurd.\n" + tip(c)); return
    st = load(STATE, {}); rx = re.compile(c.get("tables", "alert|conn|threat|dns"), re.I); mx = int(c.get("max", 300)); sent = 0
    for f, con, t, cols in sqlite_sources():
        tc = next((x for x in TS if x in cols), None)
        if probe:
            try: n = con.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
            except Exception: n = "?"
            print(f"sqlite {f} :: {t} ({n} rijen) tijdkolom={tc} {'<- wordt verstuurd' if (tc and rx.search(t)) else ''}\n    kolommen: {cols[:20]}")
            continue
        if not tc or not rx.search(t): continue
        key = f"{f}:{t}"
        if key not in st:  # eerste keer: pas vanaf nu, niet de hele historiek
            st[key] = con.execute(f'SELECT MAX("{tc}") FROM "{t}"').fetchone()[0] or 0; continue
        cur = con.execute(f'SELECT * FROM "{t}" WHERE "{tc}" > ? ORDER BY "{tc}" LIMIT ?', (st[key], mx))
        names = [d[0] for d in cur.description]; rows = [dict(zip(names, r)) for r in cur.fetchall()]
        if rows:
            sent += post(c, t, rows); st[key] = rows[-1][tc]
    try: idx = [i["index"] for i in es(c, "/_cat/indices?format=json") if not i["index"].startswith(".")]
    except Exception: idx = []
    tsf = c.get("es_ts", "start_time")
    for i in idx:
        if probe: print(f"elasticsearch index {i} {'<- wordt verstuurd' if rx.search(i) else ''}"); continue
        if not rx.search(i): continue
        key = f"es:{i}"
        try:
            if key not in st:
                st[key] = (es(c, f"/{i}/_search", {"size": 0, "aggs": {"m": {"max": {"field": tsf}}}})["aggregations"]["m"]["value"]) or 0; continue
            hits = es(c, f"/{i}/_search", {"size": mx, "sort": [{tsf: "asc"}], "query": {"range": {tsf: {"gt": st[key]}}}})["hits"]["hits"]
        except Exception as e: print("es-fout", i, e); continue
        rows = [h.get("_source", {}) for h in hits]
        if rows:
            sent += post(c, i, rows); st[key] = rows[-1].get(tsf, st[key])
    if probe:
        if not idx: print("Geen Elasticsearch-indices gevonden op", c.get("es", "http://127.0.0.1:9200"))
        return
    with open(STATE, "w") as fh: json.dump(st, fh)
    print(f"{sent} events verstuurd")

if __name__ == "__main__":
    main()
