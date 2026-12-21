import os, re, sys, json, requests, urllib3, concurrent.futures as cf
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
urllib3.disable_warnings()
B = os.environ["OPN_URL"].rstrip("/"); A = (os.environ["OPN_KEY"], os.environ["OPN_SECRET"])
ALLOW = {"get", "search", "status", "stats", "stat", "info", "show", "list", "overview", "query", "version", "health", "summary", "top", "dump", "sessions"}
DENY = {"set", "add", "del", "delete", "toggle", "start", "stop", "restart", "reload", "reconfigure", "flush", "kill", "apply", "import", "install",
        "upgrade", "update", "reboot", "halt", "revert", "save", "create", "remove", "reset", "rollback", "cancel", "move", "clear", "run", "exec",
        "execute", "reinstall", "configure", "poweroff", "download", "export", "backup", "restore", "cert", "key", "keys", "password", "secret",
        "token", "migrate", "repair", "erase", "license", "signin", "register", "support", "check", "test", "sync", "push", "pull", "wipe"}
ROWS = {"current": 1, "rowCount": 5, "searchPhrase": ""}
def toks(n): return [t.lower() for t in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", n)]
def shape(j):
    if isinstance(j, dict):
        if isinstance(j.get("rows"), list):
            r0 = j["rows"][0] if j["rows"] else None
            return f"rows total={j.get('total', len(j['rows']))} velden={list(r0)[:10] if isinstance(r0, dict) else '-'}"
        return f"dict keys={list(j)[:10]}"
    if isinstance(j, list): return f"lijst n={len(j)} velden={list(j[0])[:10] if j and isinstance(j[0], dict) else '-'}"
    return type(j).__name__
def test(path):
    for m, b in (("GET", None), ("POST", ROWS)):
        try: r = requests.request(m, B + path, json=b, auth=A, verify=_tlsv.opn(), timeout=20)
        except Exception as e: return path, "FOUT", str(e)[:50]
        if r.status_code != 200: return path, str(r.status_code), ""
        try: j = r.json()
        except Exception: return path, "200", f"{m} geen-JSON len={len(r.text)}"
        if isinstance(j, dict) and ("405" in j or j.get("errorMessage")): continue
        flag = " PREMIUM" if "premium" in json.dumps(j)[:300].lower() else ""
        return path, "200", f"{m} len={len(r.text)} {shape(j)}{flag}"
    return path, "405", ""
paths = []
for line in open(sys.argv[1] if len(sys.argv) > 1 else "ep_ctl.txt"):
    if ":" not in line: continue
    base, acts = line.split(":", 1)
    for a in acts.split():
        t = toks(a)
        if t and t[0] in ALLOW and not (set(t) & DENY): paths.append(f"/api/{base.strip()}/{a}")
paths = sorted(set(paths)); print(len(paths), "kandidaten", file=sys.stderr)
with cf.ThreadPoolExecutor(6) as ex: res = list(ex.map(test, paths))
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "endpoints.txt"), "w") as f:
    for p, st, info in res:
        if st == "200": f.write(f"{p} | {info}\n")
for p, st, info in res: print(st, p, info)
print(sum(1 for r in res if r[1] == "200"), "van", len(res), "geven 200", file=sys.stderr)
