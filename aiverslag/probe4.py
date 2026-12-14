import os, sys, requests, urllib3
urllib3.disable_warnings()
B = os.environ["OPN_URL"].rstrip("/"); A = (os.environ["OPN_KEY"], os.environ["OPN_SECRET"])
ROWS = {"current": 1, "rowCount": 5, "searchPhrase": ""}
Z = "/api/zenarmor/"
ZEN = [("GET", Z + p, None) for p in ("status", "status/service", "status/service-boot", "status/service_boot", "configuration/info", "configuration/hardware",
       "configuration/interfaces", "configuration/networks", "configuration/deployment", "configuration/devices", "configuration/mac_addresses",
       "configuration/db_path", "status/intrusion_detection_status", "health", "policy", "policy/application_database", "notification", "widget")]
ZEN += [("POST", Z + "query/activity", ROWS), ("POST", Z + "query/activity", {}), ("POST", Z + "reports/reporting_data", {}), ("POST", Z + "reports/reportingData", {}),
        ("GET", Z + "reports/reporting_data", None), ("GET", Z + "reports", None)]
SYS = [("GET", p, None) for p in ("/api/unbound/overview/isEnabled", "/api/unbound/diagnostics/stats", "/api/unbound/diagnostics/listblocklists",
       "/api/diagnostics/system/systemInformation", "/api/diagnostics/system/systemTime", "/api/diagnostics/system/systemMbuf",
       "/api/diagnostics/interface/getRoutes", "/api/diagnostics/interface/getVipStatus", "/api/diagnostics/networkinsight/getInterfaces",
       "/api/diagnostics/traffic/top/igc5,igc0", "/api/firewall/alias_util/list/AI_Blocklist", "/api/kea/service/status",
       "/api/interfaces/overview/interfacesInfo", "/api/diagnostics/firewall/stats", "/api/ids/service/status", "/api/crowdsec/alerts/get")]
SYS += [("POST", "/api/unbound/overview/searchQueries", ROWS)]
INV = [("POST", p, ROWS) for p in ("/api/firewall/filter/searchRule", "/api/firewall/d_nat/searchRule", "/api/firewall/source_nat/searchRule",
       "/api/firewall/alias/searchItem", "/api/auth/user/search", "/api/cron/settings/searchJobs", "/api/interfaces/vlan_settings/searchItem",
       "/api/kea/dhcpv4/searchReservation", "/api/trust/ca/search")]
G = {"zen": ZEN, "sys": SYS, "inv": INV}
for grp in (sys.argv[1:] or G):
    print("#####", grp)
    for m, p, b in G[grp]:
        try: r = requests.request(m, B + p, json=b, auth=A, verify=False, timeout=20)
        except Exception as e: print("FOUT", m, p, str(e)[:80]); continue
        t = r.text; info = ""
        try:
            j = r.json()
            if isinstance(j, dict) and isinstance(j.get("rows"), list): info = f"rows={j.get('total', len(j['rows']))} velden={list(j['rows'][0])[:14] if j['rows'] else '-'}"
            elif isinstance(j, dict): info = f"keys={list(j)[:12]}"
            elif isinstance(j, list): info = f"lijst={len(j)} velden={list(j[0])[:12] if j and isinstance(j[0], dict) else '-'}"
        except Exception: info = "geen JSON"
        snip = t[:220].replace("\n", " ") if (r.status_code != 200 or "zenarmor" in p) else ""
        print(r.status_code, m, p, f"len={len(t)}", info, "|", snip)
