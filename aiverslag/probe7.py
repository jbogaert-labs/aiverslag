import os, json, requests, urllib3, concurrent.futures as cf
urllib3.disable_warnings()
HERE = os.path.dirname(os.path.abspath(__file__))
B = os.environ["OPN_URL"].rstrip("/"); A = (os.environ["OPN_KEY"], os.environ["OPN_SECRET"])
ROWS = {"current": 1, "rowCount": 3, "searchPhrase": ""}
G = ["diagnostics/system/systemDisk", "diagnostics/system/systemResources", "diagnostics/system/systemTemperature", "diagnostics/system/systemInformation",
     "diagnostics/system/systemTime", "diagnostics/system/memory", "diagnostics/firewall/pfStatistics", "diagnostics/firewall/logFilters",
     "diagnostics/firewall/log?limit=3", "diagnostics/netflow/isEnabled", "diagnostics/netflow/cacheStats", "diagnostics/netflow/getconfig",
     "core/snapshots/isSupported", "core/backup/backups", "core/hasync_status/services", "firewall/alias_util/aliases", "firewall/filter_util/ruleStats",
     "firewall/migration/countRules", "interfaces/overview/interfacesInfo", "ntpd/service/meta", "ntpd/service/gps", "trafficshaper/service/statistics",
     "unbound/overview/totals", "unbound/overview/Rolling", "unbound/overview/isEnabled", "unbound/diagnostics/listinsecure", "unbound/diagnostics/listlocalzones",
     "unbound/diagnostics/listlocaldata", "ipsec/connections/isEnabled", "zenarmor/configuration/about", "zenarmor/configuration/intrusionDetectionStatus",
     "zenarmor/configuration/tmpSize", "zenarmor/configuration/tracefsSize", "zenarmor/configuration/dbRetireMaxDays", "zenarmor/configuration/tlsInspection",
     "zenarmor/configuration/deviceIdentification"]
P = [f"diagnostics/log/core/{m}" for m in ("system", "audit", "resolver", "filter", "routing", "dhcpd", "ntpd", "configd", "lighttpd", "portalauth", "pkg", "dnsmasq", "kea", "crowdsec")]
def shape(j):
    if isinstance(j, dict):
        if isinstance(j.get("rows"), list): return f"rows total={j.get('total', len(j['rows']))}"
        return f"keys={list(j)[:10]}"
    return f"lijst n={len(j)}" if isinstance(j, list) else type(j).__name__
def t(it):
    m, p = it
    try: r = requests.request(m, B + "/api/" + p, json=ROWS if m == "POST" else None, auth=A, verify=False, timeout=20)
    except Exception as e: return m, p, "FOUT", str(e)[:40]
    if r.status_code != 200: return m, p, str(r.status_code), ""
    try: j = r.json()
    except Exception: return m, p, "200", f"geen-JSON len={len(r.text)}"
    if isinstance(j, dict) and ("405" in j or j.get("errorMessage")): return m, p, "405", ""
    return m, p, "200", f"len={len(r.text)} {shape(j)}"
with cf.ThreadPoolExecutor(4) as ex: res = list(ex.map(t, [("GET", p) for p in G] + [("POST", p) for p in P]))
fn = os.path.join(HERE, "endpoints.txt")
have = {l.split(" | ")[0] for l in open(fn).read().splitlines()} if os.path.exists(fn) else set()
with open(fn, "a") as f:
    for m, p, st, info in res:
        if st == "200" and "/api/" + p not in have: f.write(f"/api/{p} | {m} {info}\n")
for m, p, st, info in res: print(st, m, p, info)
