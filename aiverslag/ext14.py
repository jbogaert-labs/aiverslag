# ext14: andere bronnen buiten OPNsense: Proxmox (API), Zabbix (API) en syslog van al je toestellen.
#  Elke bron is optioneel en staat pas aan als de instellingen in /etc/aiverslag.env staan:
#    PVE_URL=https://192.168.0.x:8006   PVE_TOKEN=aiverslag@pve!ai=xxxxxxxx-xxxx-...   (Proxmox API-token, rol PVEAuditor)
#    ZBX_URL=http://192.168.0.x/zabbix/api_jsonrpc.php   ZBX_TOKEN=...                (Zabbix API-token, alleen-lezen gebruiker)
#    SYSLOG_DIR=/var/log/remote   (rsyslog op deze server schrijft per toestel een bestand)
#  Resultaat: categorie 'Andere diensten', items die de AI analyseert, tools proxmox/zabbix/syslog voor chat en jacht.
# Laden:  onderaan collect.py (na ext13):  import ext14; ext14.install(sys.modules[__name__])
import os, re, sys, json, time, glob, hashlib, collections
from kern import getal_uit
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
import requests

E = os.environ.get
C = None
PVE_URL, PVE_TOKEN = E("PVE_URL", "").rstrip("/"), E("PVE_TOKEN", "")
ZBX_URL, ZBX_TOKEN = E("ZBX_URL", ""), E("ZBX_TOKEN", "")
SYSLOG_DIR = E("SYSLOG_DIR", "/var/log/remote")
SYSLOG_MAX = getal_uit("SYSLOG_MAX_BYTES", 20_000_000)
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")
BAD = re.compile(r"fail|error|denied|invalid user|refused|unauthori[sz]ed|attack|critical|panic|segfault|out of memory|oom-kill|i/o error|"
                 r"smart|degraded|corrupt|timeout|unreachable", re.I)
AUTH = re.compile(r"authentication failure|failed password|invalid user|login failed|auth.*fail|failed login", re.I)
NOISE = re.compile(E("SYSLOG_NOISE", r"systemd-resolved|NetworkManager.*dhcp|avahi|cron\[|CRON\[|pam_unix\(cron|rrdcached|pvestatd: status update time"), re.I)
Counter = collections.Counter


# ---------- Proxmox ----------
def pve(path):
    try:
        r = requests.get(f"{PVE_URL}/api2/json{path}", headers={"Authorization": f"PVEAPIToken={PVE_TOKEN}"}, verify=_tlsv.pve(), timeout=20)
        r.raise_for_status(); return r.json().get("data")
    except Exception as ex:
        C.ERRORS.append(f"proxmox {path}: {str(ex)[:60]}"); return None

def col_pve(c, since):
    if not (PVE_URL and PVE_TOKEN): return []
    out = []; res = pve("/cluster/resources") or []
    nodes = [r for r in res if r.get("type") == "node"]; vms = [r for r in res if r.get("type") in ("qemu", "lxc")]
    for n in nodes:
        nm = n.get("node")
        if n.get("status") != "online":
            out.append(C.F(f"pve:node:{nm}", "hoog", f"Proxmox-node {nm} is {n.get('status')}", "De node antwoordt niet in het cluster.", 1,
                           actie="Controleer of de host aanstaat en bereikbaar is."))
            continue
        cpu = (n.get("cpu") or 0) * 100; mem = (n.get("mem") or 0) / max(1, n.get("maxmem") or 1) * 100; dsk = (n.get("disk") or 0) / max(1, n.get("maxdisk") or 1) * 100
        if mem >= 90 or dsk >= 85 or cpu >= 90:
            out.append(C.F(f"pve:res:{nm}", "midden", f"Proxmox {nm}: CPU {cpu:.0f}%, geheugen {mem:.0f}%, schijf {dsk:.0f}%",
                           "Een van de resources zit bijna vol; VM's kunnen traag worden of crashen.", 1))
    try: prev = json.loads(C.getmeta(c, "pve_running") or "{}")
    except Exception: prev = {}
    cur = {f"{v.get('type')}/{v.get('vmid')}": v.get("name") for v in vms if v.get("status") == "running"}
    for k, nm in prev.items():
        if k not in cur and any(f"{v.get('type')}/{v.get('vmid')}" == k for v in vms):
            out.append(C.F(f"pve:stop:{k}", "midden", f"VM/container {nm} ({k}) draait niet meer", "Bij de vorige run draaide deze nog.", 1,
                           actie="Was dit bewust (onderhoud)? Zo niet: kijk in Proxmox > Tasks en de VM-console."))
    if vms: C.setmeta(c, "pve_running", json.dumps(cur))
    tasks = [t for t in (pve("/cluster/tasks") or []) if (t.get("starttime") or 0) >= since and str(t.get("status", "OK")) not in ("OK", "")]
    for t in tasks[:8]:
        out.append(C.F(f"pve:task:{t.get('upid', '')[-24:]}", "midden", f"Proxmox-taak mislukt: {t.get('type')} {t.get('id') or ''} op {t.get('node')}",
                       f"Status: {C.clip(t.get('status'), 150)}. Gebruiker {t.get('user')}.", 1))
    fails = Counter(); smp = {}
    for n in nodes:
        if n.get("status") != "online": continue     # ext52: een node die uit staat, geeft alleen een fout (595)
        for l in pve(f"/nodes/{n.get('node')}/syslog?limit=500") or []:
            t = str(l.get("t") or "")
            if AUTH.search(t):
                for ip in IPRE.findall(t) or ["?"]: fails[(n.get("node"), ip)] += 1; smp[(n.get("node"), ip)] = t[:160]
    for (nd, ip), k in fails.items():
        if k >= 3:
            out.append(C.F(f"pve:login:{nd}:{ip}", "hoog" if (k >= 10 or not C.priv(ip)) else "midden", f"{k} mislukte logins op Proxmox {nd} vanaf {ip}",
                           f"Voorbeeld: {smp[(nd, ip)]}", k, actie="Ben jij dit niet? Controleer wie {ip} is (🏷️ Aliassen / chat: apparaat).".replace("{ip}", ip)))
    run = sum(1 for v in vms if v.get("status") == "running")
    out.append(C.F("ov:proxmox", "laag", f"Proxmox: {len(nodes)} node(s), {run}/{len(vms)} VM's/containers actief",
                   " | ".join(f"{n.get('node')}: CPU {(n.get('cpu') or 0) * 100:.0f}%, mem {(n.get('mem') or 0) / max(1, n.get('maxmem') or 1) * 100:.0f}%" for n in nodes[:4])))
    return out

def f_proxmox(s, a, arg):
    if not (PVE_URL and PVE_TOKEN): return "Proxmox is niet gekoppeld (PVE_URL/PVE_TOKEN)."
    q = str(a.get("zoek") or arg or "").lower(); res = pve("/cluster/resources") or []
    rows = [r for r in res if r.get("type") in ("node", "qemu", "lxc") and (not q or q in json.dumps(r).lower())]
    return ("Proxmox: " + " | ".join(f"{r.get('type')} {r.get('name') or r.get('node')} ({r.get('vmid', '')}) {r.get('status')} op {r.get('node')}, "
                                     f"CPU {(r.get('cpu') or 0) * 100:.0f}%, mem {(r.get('mem') or 0) / 1e9:.1f}GB" for r in rows[:12]))[:900] if rows else "Niets gevonden in Proxmox."


# ---------- Zabbix ----------
ZSEV = {"0": "laag", "1": "laag", "2": "laag", "3": "midden", "4": "hoog", "5": "hoog"}
ZNAME = {"0": "niet geclassificeerd", "1": "info", "2": "waarschuwing", "3": "gemiddeld", "4": "hoog", "5": "ramp"}
def zbx(method, params):
    try:
        h = {"Content-Type": "application/json-rpc", "Authorization": f"Bearer {ZBX_TOKEN}"}
        body = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
        r = requests.post(ZBX_URL, json=body, headers=h, verify=_tlsv.zbx(), timeout=20).json()
        if "error" in r and "auth" not in body:
            body["auth"] = ZBX_TOKEN; r = requests.post(ZBX_URL, json=body, headers={"Content-Type": "application/json-rpc"}, verify=_tlsv.zbx(), timeout=20).json()
        if "error" in r: raise RuntimeError(str(r["error"].get("data") or r["error"])[:80])
        return r.get("result")
    except Exception as ex:
        C.ERRORS.append(f"zabbix {method}: {str(ex)[:60]}"); return None

def zbx_problems():
    pr = zbx("problem.get", {"output": ["eventid", "objectid", "name", "severity", "clock", "acknowledged"], "recent": False,
                             "sortfield": ["eventid"], "sortorder": "DESC", "limit": 60}) or []
    tids = list({p["objectid"] for p in pr})
    hosts = {}
    if tids:
        for t in zbx("trigger.get", {"triggerids": tids, "output": ["triggerid"], "selectHosts": ["name"]}) or []:
            hosts[t["triggerid"]] = ", ".join(h["name"] for h in t.get("hosts") or [])
    for p in pr: p["host"] = hosts.get(p["objectid"], "?")
    return pr

def col_zbx(c, since):
    if not (ZBX_URL and ZBX_TOKEN): return []
    pr = zbx_problems(); out = []
    for p in pr:
        if str(p.get("severity")) in ("0", "1"): continue
        out.append(C.F(f"zbx:{p['eventid']}", ZSEV.get(str(p.get("severity")), "midden"), f"Zabbix: {C.clip(p.get('name'), 80)} ({C.clip(p['host'], 30)})",
                       f"Ernst {ZNAME.get(str(p.get('severity')))}, sinds {time.strftime('%d/%m %H:%M', time.localtime(int(p.get('clock') or 0)))}"
                       f"{', bevestigd in Zabbix' if str(p.get('acknowledged')) == '1' else ''}.", 1))
    sv = Counter(ZNAME.get(str(p.get("severity"))) for p in pr)
    out.append(C.F("ov:zabbix", "laag", f"Zabbix: {len(pr)} open problemen", "Per ernst: " + (C.top(sv, 6) or "geen") + "."))
    return out

def f_zabbix(s, a, arg):
    if not (ZBX_URL and ZBX_TOKEN): return "Zabbix is niet gekoppeld (ZBX_URL/ZBX_TOKEN)."
    q = str(a.get("zoek") or arg or "").lower()
    pr = [p for p in zbx_problems() if not q or q in f"{p.get('name')} {p.get('host')}".lower()]
    return ("Zabbix-problemen: " + " | ".join(f"[{ZNAME.get(str(p.get('severity')))}] {p.get('host')}: {p.get('name')}" for p in pr[:12]))[:900] if pr else "Geen open Zabbix-problemen."


# ---------- syslog van andere toestellen ----------
def read_new(c, path):
    """Leest alleen wat er sinds de vorige run bijkwam (offset per bestand)."""
    try: offs = json.loads(C.getmeta(c, "syslog_off") or "{}")
    except Exception: offs = {}
    try: size = os.path.getsize(path)
    except OSError: return []
    off = offs.get(path, max(0, size - 200_000))
    if off > size: off = 0                                  # logrotate
    off = max(off, size - SYSLOG_MAX)
    with open(path, "rb") as f:
        f.seek(off); data = f.read(size - off)
    offs[path] = size; C.setmeta(c, "syslog_off", json.dumps(offs))
    return data.decode("utf-8", "replace").splitlines()

def col_syslog(c, since):
    files = sorted(glob.glob(os.path.join(SYSLOG_DIR, "*.log")))
    if not files: return []
    out, tot, hosts = [], 0, Counter()
    g = collections.defaultdict(lambda: [0, ""]); auth = Counter(); asmp = {}
    for p in files:
        host = os.path.basename(p)[:-4]
        for line in read_new(c, p):
            tot += 1; hosts[host] += 1
            if NOISE.search(line) or not BAD.search(line): continue
            msg = re.sub(r"^(\w{3}\s+\d+\s+[\d:]+|\d{4}-\d\d-\d\dT\S+)\s+\S+\s+", "", line)   # tijd + host eraf
            if AUTH.search(msg):
                for ip in IPRE.findall(msg) or ["?"]: auth[(host, ip)] += 1; asmp[(host, ip)] = msg[:160]
                continue
            norm = re.sub(r"\d+", "#", re.sub(IPRE, "IP", msg))[:110]
            k = (host, norm); g[k][0] += 1; g[k][1] = msg
    for (host, ip), n in auth.items():
        if n >= 3:
            out.append(C.F(f"sl:login:{host}:{ip}", "hoog" if (n >= 10 or (ip != "?" and not C.priv(ip))) else "midden",
                           f"{n} mislukte logins op {host} vanaf {ip}", f"Voorbeeld: {asmp[(host, ip)]}", n))
    for (host, norm), (n, smp) in sorted(g.items(), key=lambda kv: -kv[1][0])[:15]:
        out.append(C.F(f"sl:{host}:{hashlib.md5(norm.encode()).hexdigest()[:10]}", "laag" if n < 20 else "midden",
                       f"[{host}] {C.clip(norm, 80)}", f"{n}x. Voorbeeld: {C.clip(smp, 250)}", n))
    out.append(C.F("ov:syslog", "laag", f"Syslog: {tot} nieuwe regels van {len(hosts)} toestellen", C.top(hosts, 8) or "geen"))
    return out

def f_syslog(s, a, arg):
    files = sorted(glob.glob(os.path.join(SYSLOG_DIR, "*.log")))
    if not files: return f"Geen syslog-bestanden in {SYSLOG_DIR} (rsyslog-ontvanger niet ingesteld)."
    host = str(a.get("host") or "").lower(); q = str(a.get("zoek") or arg or "").lower()
    hits = []
    for p in files:
        if host and host not in os.path.basename(p).lower(): continue
        try:
            with open(p, "rb") as f:
                f.seek(max(0, os.path.getsize(p) - 400_000)); lines = f.read().decode("utf-8", "replace").splitlines()
        except OSError: continue
        hits += [f"{os.path.basename(p)[:-4]}: {l[:160]}" for l in lines if (not q or q in l.lower())][-6:]
    return (f"{len(hits)} regels: " + " | ".join(hits[-10:]))[:900] if hits else "Geen syslog-regels hiervoor."


def col_diensten(c, since):
    out = []
    for fn in (col_pve, col_zbx, col_syslog):
        try: out += fn(c, since)
        except Exception as ex: C.ERRORS.append(f"{fn.__name__}: {ex!r}"[:100]); print("ext14", fn.__name__, repr(ex), file=sys.stderr)
    return out


def install(mod):
    global C
    if C is not None: return
    C = mod
    import chat, triage, ext  # noqa: F401
    if not (PVE_URL or ZBX_URL or glob.glob(os.path.join(SYSLOG_DIR, "*.log"))):
        print("ext14: geen bronnen ingesteld (PVE_URL, ZBX_URL of syslog-bestanden)", file=sys.stderr)
    C.CATS["diensten"] = "Andere diensten (Proxmox, Zabbix, syslog)"
    C.COLL["diensten"] = C._wrap("diensten", col_diensten)
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    chat.FUNCS.update({"proxmox": f_proxmox, "zabbix": f_zabbix, "syslog": f_syslog})
    chat.HELP += ('proxmox {"zoek":"naam of vmid"}: status van Proxmox-nodes, VM\'s en containers\n'
                  'zabbix {"zoek":"host of probleem"}: open problemen in Zabbix (alle gemonitorde toestellen)\n'
                  'syslog {"host":"..","zoek":".."}: recente logregels van andere toestellen (Proxmox, NAS, ...)\n')
    try:
        import ext12
        ext12.HUNT_TOOLS.update({"syslog", "proxmox", "zabbix"})
    except Exception: pass
