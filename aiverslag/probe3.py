import os, requests, urllib3
urllib3.disable_warnings()
B = os.environ["OPN_URL"].rstrip("/"); A = (os.environ["OPN_KEY"], os.environ["OPN_SECRET"])
T = [("GET", "/api/crowdsec/hub/get"), ("GET", "/api/crowdsec/bouncers/get"), ("GET", "/api/crowdsec/machines/get"),
     ("GET", "/api/crowdsec/decisions/get"), ("GET", "/api/crowdsec/version/get"), ("GET", "/api/crowdsec/service/status"),
     ("GET", "/api/diagnostics/interface/getArp"), ("GET", "/api/diagnostics/interface/getNdp"),
     ("GET", "/api/diagnostics/traffic/interface"), ("GET", "/api/diagnostics/activity/getActivity"),
     ("GET", "/api/wireguard/service/show"), ("GET", "/api/openvpn/service/searchSessions"),
     ("GET", "/api/core/firmware/info"), ("GET", "/api/trust/cert/search"),
     ("GET", "/api/zenarmor/service/status"), ("GET", "/api/zenarmor/settings/get"),
     ("GET", "/api/sensei/service/status"), ("GET", "/api/sensei/status"), ("GET", "/api/sensei/settings/get"),
     ("GET", "/api/sensei/reports/get"), ("GET", "/api/sensei/policies/get")]
for m, p in T:
    try:
        r = requests.request(m, B + p, json={"current": 1, "rowCount": 3, "searchPhrase": ""} if m == "POST" else None, auth=A, verify=False, timeout=30)
        print(r.status_code, m, p, f"len={len(r.text)}", "|", r.text[:300].replace("\n", " "))
    except Exception as e: print("FOUT", m, p, e)
