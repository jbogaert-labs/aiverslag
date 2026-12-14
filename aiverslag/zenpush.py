#!/usr/local/bin/python3
"""zenpush: stuurt nieuwe Zenarmor-events van de OPNsense-firewall naar het AI-verslag (/api/ingest/zen).
Draait OP DE FIREWALL, alleen standaard-Python (geen extra pakketten).

  python3 /root/zenpush.py --probe   toont welke Zenarmor-databronnen (SQLite of Elasticsearch) gevonden worden
  python3 /root/zenpush.py --test    stuurt 1 testbericht
  python3 /root/zenpush.py           stuurt de nieuwe events (via cron elke 5 min)

Instellingen in /usr/local/etc/zenpush.json:
  {"url": "http://192.168.1.X:8089/api/ingest/zen", "token": "<ZEN_TOKEN uit /etc/aiverslag.env>",
   "tables": "alert|conn|dns", "max": 300, "es": "http://127.0.0.1:9200", "es_ts": "start_time"}
"""
import os, sys, json, glob, re, sqlite3, ssl, urllib.request

CFG = "/usr/local/etc/zenpush.json"
STATE = "/var/db/zenpush.state"
TS = ("start_time", "timestamp", "ts", "time", "end_time", "created", "@timestamp")
PATS = ("/usr/local/datastore/sqlite/**/*.sqlite", "/usr/local/datastore/sqlite/**/*.db", "/usr/local/datastore/**/*.sqlite",
        "/usr/local/zenarmor/**/*.sqlite", "/usr/local/sensei/**/*.sqlite", "/usr/local/zenarmor/**/*.db")

def load(p, d):
    try:
        with open(p) as f: return json.load(f)
    except Exception: return d

def post(c, src, rows):
    while True:
        data = json.dumps({"source": src, "rows": rows}, default=str).encode()
        if len(data) < 700000 or len(rows) <= 10: break
        rows = rows[: len(rows) // 2]
    req = urllib.request.Request(c["url"], data=data, method="POST",
                                 headers={"Content-Type": "application/json", "x-token": c["token"]})
    ctx = ssl._create_unverified_context() if c["url"].startswith("https") else None
    urllib.request.urlopen(req, timeout=20, context=ctx).read()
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
        post(c, "test", [{"msg": "zenpush test", "action": "pass"}]); print("Testbericht verstuurd."); return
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
