# Zoekt welke Zenarmor-API-endpoints op deze OPNsense data teruggeven en schrijft ze (met --write) naar zen.json.
#   cd /opt/aiverslag && set -a && . /etc/aiverslag.env && set +a && venv/bin/python zenprobe.py [--write]
import os, sys, json, requests, urllib3
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
urllib3.disable_warnings()
B = os.environ["OPN_URL"].rstrip("/"); A = (os.environ["OPN_KEY"], os.environ["OPN_SECRET"])
ROWS = {"current": 1, "rowCount": 50, "searchPhrase": ""}
Z = "/api/zenarmor/"
CAND = ["query/activity", "query/index", "query/devices", "query/device_metadata", "query/deviceMetadata",
        "reports/index", "reports/view", "reports/view?report=threats", "reports/view?report=connections",
        "status/index", "status/service", "health/index", "widget/index",
        "configuration/health", "configuration/intrusionDetectionStatus", "configuration/deviceIdentification",
        "configuration/reportingData", "configuration/reporting_data"]

def rows_of(j):
    if isinstance(j, list): return [x for x in j if isinstance(x, dict)]
    if isinstance(j, dict):
        for k in ("rows", "data", "items", "result", "results", "hits"):
            v = j.get(k)
            if isinstance(v, list): return [x for x in v if isinstance(x, dict)]
            if isinstance(v, dict) and isinstance(v.get("hits"), list): return [x for x in v["hits"] if isinstance(x, dict)]
    return []

found = []
for p in CAND:
    hit = None
    for m, b in (("GET", None), ("POST", ROWS), ("POST", {})):
        try: r = requests.request(m, B + Z + p, json=b, auth=A, verify=_tlsv.opn(), timeout=20)
        except Exception as e: print("FOUT", m, p, str(e)[:60]); break
        if r.status_code != 200: continue
        try: j = r.json()
        except Exception: continue
        rows = rows_of(j)
        info = f"{len(rows)} rijen, velden {list(rows[0])[:12]}" if rows else (f"keys {list(j)[:10]}" if isinstance(j, dict) else type(j).__name__)
        print(200, m, p, "|", info)
        if rows: hit = (m, b, rows); break
    else:
        print("---", p)
    if hit:
        m, b, rows = hit
        kind = "devices" if "device" in p.lower() else "events"
        found.append({"name": p.split("?")[0].replace("/", "_"), "path": Z + p, "method": m, "body": b, "kind": kind})

print("\nBruikbaar:", json.dumps(found, indent=1))
if "--write" in sys.argv:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "zen.json")
    json.dump(found, open(path, "w"), indent=1); print("Geschreven naar", path)
else:
    print("Controleer de lijst (alleen echte events, geen instellingen) en draai opnieuw met --write.")
