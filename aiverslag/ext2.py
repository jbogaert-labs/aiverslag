# ext2: CrowdSec-blocklist via bouncer-key, audit, certificaten, uptime/CPU, verkeer, inventaris met diff
import os, re, sys, json, time, ipaddress, hashlib, statistics, collections
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
import requests

E = os.environ.get
C = None
X = None
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")
_BAN = {"ts": 0, "ips": {}, "nets": [], "org": {}}

def qapi(path, body=None):
    """Stille API-call: geen ERRORS-vervuiling bij 404/403."""
    k = "q:" + path + json.dumps(body, sort_keys=True)
    if k in C._CACHE: return C._CACHE[k]
    res = None
    try:
        if body is None: r = requests.get(C.BASE + path, auth=C.AUTH, verify=_tlsv.opn(), timeout=30)
        else: r = requests.post(C.BASE + path, json=body, auth=C.AUTH, verify=_tlsv.opn(), timeout=60)
        if r.status_code == 200: res = r.json()
    except Exception: res = None
    C._CACHE[k] = res
    return res

def safe(fn):
    def w(c, since):
        try: return fn(c, since)
        except Exception as ex:
            print("ext2", fn.__name__, repr(ex), file=sys.stderr); return []
    return w

# ---------- CrowdSec blocklist (bouncer-key) ----------
def ban_load():
    if time.time() - _BAN["ts"] < 900 and _BAN["ips"]: return True
    key, url = E("CS_KEY", ""), E("CS_URL", "").rstrip("/")
    if not (key and url): return False
    try:
        r = requests.get(url + "/v1/decisions/stream", params={"startup": "true"}, headers={"X-Api-Key": key}, timeout=90)
        r.raise_for_status(); j = r.json() or {}
    except Exception as ex:
        C.ERRORS.append(f"crowdsec decisions: {ex!r}"[:90]); return bool(_BAN["ips"])
    ips, nets, org = {}, [], collections.Counter()
    for d in j.get("new") or []:
        v = str(d.get("value", "")); o = d.get("origin") or "?"; org[o] += 1
        lab = C.clip(d.get("scenario") or o, 40)
        if "/" in v:
            try: nets.append((ipaddress.ip_network(v, strict=False), lab))
            except ValueError: pass
        else: ips[v] = lab
    _BAN.update(ts=time.time(), ips=ips, nets=nets, org=dict(org))
    return True

class Ban:
    def __bool__(self): return ban_load()
    def get(self, ip, d=None):
        if not ban_load(): return d
        if ip in _BAN["ips"]: return _BAN["ips"][ip]
        try: a = ipaddress.ip_address(ip)
        except ValueError: return d
        for n, lab in _BAN["nets"]:
            if a in n: return lab
        return d
    def __contains__(self, ip): return self.get(ip) is not None
BAN = Ban()

def ov_cs(oov):
    def f(c, since, facts):
        out = oov(c, since, facts)
        if ban_load():
            n = len(_BAN["ips"]) + len(_BAN["nets"])
            out.append(C.F("ov:cs_blocklist", "laag", f"CrowdSec-blocklist: {n} actieve beslissingen",
                           "Herkomst: " + C.top(collections.Counter(_BAN["org"]), 6) + ". Een IP hierop is door de community of een lijst als slecht gemeld."))
        return out
    return f

# ---------- audit ----------
def col_audit(c, since):
    seen, fails, oks, cfg = set(), collections.Counter(), collections.Counter(), []
    def grab(term):
        r = qapi("/api/diagnostics/log/core/audit", {"current": 1, "rowCount": 300, "searchPhrase": term})
        for x in C.rows_of(r):
            if not C.recent(x, since): continue
            line = str(x.get("line") or x.get("message") or "")
            k = (str(x.get("timestamp")), line)
            if k in seen: continue
            seen.add(k); yield line
    for term in ("login", "authenticat", "password"):
        for line in grab(term):
            ips = IPRE.findall(line); ip = ips[-1] if ips else "?"
            if re.search(r"fail|could not|invalid|denied|error|wrong", line, re.I): fails[ip] += 1
            elif re.search(r"success|accepted", line, re.I): oks[ip] += 1
    cfg = list(grab("changed configuration"))
    out = []; nf = sum(fails.values())
    if nf >= 3:
        ex_ = [i for i in fails if i != "?" and not C.priv(i)]
        out.append(C.F("aud:fail", "hoog" if ex_ or nf >= 10 else "midden", f"{nf} mislukte aanmeldpogingen op de firewall",
                       f"Bronnen: {C.top(fails, 5)}." + (" Extern adres betrokken." if ex_ else ""), nf,
                       actie="Controleer of dit eigen pogingen waren. Houd webGUI en SSH onbereikbaar vanaf WAN."))
    for ip, n in oks.items():
        if ip != "?" and not C.priv(ip):
            out.append(C.F(f"aud:ext:{ip}", "hoog", f"Geslaagde aanmelding vanaf extern IP {ip}", f"{n} geslaagde aanmelding(en) vanaf {ip}.", n,
                           actie="Controleer of dit jouw verbinding is (VPN/mobiel). Zo niet: wijzig direct de wachtwoorden."))
    if cfg:
        who = collections.Counter(); pth = collections.Counter()
        for l in cfg:
            m = re.search(r"user (\S+) changed configuration", l); who[m.group(1) if m else "?"] += 1
            p = re.search(r" in (/\S+)", l); pth[p.group(1)[:60] if p else "?"] += 1
        out.append(C.F("aud:cfg", "laag", f"Configuratie {len(cfg)}x gewijzigd", f"Door {C.top(who, 4)}; via {C.top(pth, 4)}.", len(cfg)))
    return out

# ---------- certificaten, uptime, CPU, verkeer ----------
def col_certs(c, since):
    out = []; now = time.time()
    for path in ("/api/trust/cert/search", "/api/trust/ca/search"):
        for x in C.rows_of(qapi(path)):
            try: days = (float(x.get("valid_to")) - now) / 86400
            except (TypeError, ValueError): continue
            if days >= 30: continue
            nm = C.clip(x.get("descr") or x.get("refid") or "?", 60)
            out.append(C.F("cert:" + str(x.get("refid") or nm), "hoog" if days < 7 else "midden",
                           f"Certificaat '{nm}' " + (f"verloopt over {days:.0f} dagen" if days >= 0 else f"is {-days:.0f} dagen verlopen"),
                           f"Geldig tot {time.strftime('%d/%m/%Y', time.localtime(float(x.get('valid_to'))))}.",
                           actie="Vernieuw het certificaat (System > Trust)."))
    return out

def col_uptime(c, since):
    a = qapi("/api/diagnostics/activity/getActivity")
    hdr = " ".join(str(x) for x in (a.get("headers") or [])) if isinstance(a, dict) else ""
    m = re.search(r"up (\d+)\+(\d+):(\d+):(\d+)", hdr)
    if not m: return []
    d, h, mi, s_ = map(int, m.groups()); now = int(time.time()); boot = now - (((d * 24 + h) * 60 + mi) * 60 + s_)
    prev = C.getmeta(c, "boot"); C.setmeta(c, "boot", boot); out = []
    if prev and abs(boot - int(float(prev))) > 300:
        out.append(C.F("up:reboot", "midden", f"Firewall is herstart (rond {time.strftime('%d/%m %H:%M', time.localtime(boot))})",
                       "Na een herstart starten sommige services vroeger dan Unbound en blijven gestopt.", 1,
                       actie="Kijk in de categorie Services of alles weer draait."))
    idle = re.search(r"([\d.]+)% idle", hdr); la = re.search(r"load averages:\s*([\d.]+),\s*([\d.]+),\s*([\d.]+)", hdr)
    if idle and float(idle.group(1)) < 10:
        out.append(C.F("cpu:hoog", "midden", f"Hoge CPU-belasting ({100 - float(idle.group(1)):.0f}%)", f"CPU idle {idle.group(1)}%, load {la.group(0) if la else '?'}."))
    out.append(C.F("ov:belasting", "laag", f"Uptime {d}d {h}u, CPU idle {idle.group(1) if idle else '?'}%",
                   f"Load {', '.join(la.groups()) if la else '?'} (1/5/15 min)."))
    return out

def col_traffic(c, since):
    r = qapi("/api/diagnostics/traffic/interface")
    ifs = r.get("interfaces") if isinstance(r, dict) else None
    if not isinstance(ifs, dict): return []
    now = time.time(); cur = {}
    for k, v in ifs.items():
        if not isinstance(v, dict): continue
        nm = str(v.get("device") or k)
        if re.match(r"(lo|pflog|pfsync|enc)\d*$", nm): continue
        rx = tx = 0.0
        for kk, val in v.items():
            lk = kk.lower()
            if "byte" not in lk: continue
            if "receiv" in lk or "input" in lk or lk.endswith(" in"): rx += C.num(val)
            elif "transmit" in lk or "sent" in lk or "output" in lk or lk.endswith(" out"): tx += C.num(val)
        if rx or tx: cur[nm] = [rx, tx]
    try: prev = json.loads(C.getmeta(c, "trafstat") or "null")
    except Exception: prev = None
    C.setmeta(c, "trafstat", json.dumps({"ts": now, "d": cur}))
    if not prev or now - prev["ts"] < 60: return []
    dt = now - prev["ts"]; rates = {}
    for nm, (rx, tx) in cur.items():
        p = prev["d"].get(nm)
        if not p or rx < p[0] or tx < p[1]: continue
        rates[nm] = ((rx - p[0]) * 8 / 1e6 / dt, (tx - p[1]) * 8 / 1e6 / dt)
    out = []
    for nm, (rx, tx) in rates.items():
        tot = rx + tx; mt = "traf:" + nm
        old = [x[0] for x in c.execute("SELECT value FROM stats WHERE metric=? ORDER BY ts DESC LIMIT 48", (mt,))]
        c.execute("INSERT INTO stats VALUES(?,?,?)", (mt, int(now), tot))
        if len(old) >= 6 and tot >= 20 and tot > 3 * max(statistics.median(old), 1):
            med = statistics.median(old)
            out.append(C.F(mt, "midden", f"Verkeerspiek op {nm}: {tot:.0f} Mbit/s (normaal ~{med:.0f})",
                           f"Gemiddeld {rx:.1f} Mbit/s in en {tx:.1f} Mbit/s uit sinds de vorige run, normaal ~{med:.0f} Mbit/s totaal.", int(tot)))
    top = sorted(rates.items(), key=lambda kv: -sum(kv[1]))[:4]
    if top: out.append(C.F("ov:verkeer", "laag", "Verkeer per interface (gemiddelde sinds vorige run)",
                           " | ".join(f"{n}: in {a:.1f} / uit {b:.1f} Mbit/s" for n, (a, b) in top)))
    c.commit(); return out

# ---------- inventaris met diff ----------
INV = [("Firewallregels", "midden", ["/api/firewall/filter/searchRule", "/api/firewall/filter/search_rule"]),
       ("Port forwards", "midden", ["/api/firewall/d_nat/searchRule"]),
       ("Outbound NAT", "laag", ["/api/firewall/source_nat/searchRule"]),
       ("Aliassen", "laag", ["/api/firewall/alias/searchItem"]),
       ("Gebruikers", "midden", ["/api/auth/user/search"]),
       ("Cron-taken", "laag", ["/api/cron/settings/searchJobs"]),
       ("VLANs", "laag", ["/api/interfaces/vlan_settings/searchItem"]),
       ("DHCP-reserveringen", "laag", ["/api/kea/dhcpv4/searchReservation"])]
LABK = ("description", "descr", "name", "username", "interface", "source_net", "destination_net", "destination_port", "action", "address", "ip_address", "tag", "command")
SIGK = LABK + ("enabled", "disabled", "direction", "ipprotocol", "protocol", "source_port", "gateway", "type", "content", "hw_address", "hostname", "parameters", "minutes", "hours", "scope")

def ident(x):
    for k in ("uuid", "id", "name", "refid", "descr", "address", "ip", "mac"):
        if x.get(k) not in (None, ""): return str(x[k])
    return hashlib.md5(json.dumps(x, sort_keys=True).encode()).hexdigest()[:10]
def label(x):
    p = [str(x[k]) for k in LABK if x.get(k) not in (None, "")]
    return C.clip(" ".join(p[:5]) or ident(x), 80)
def sig(x): return hashlib.md5("|".join(str(x.get(k, "")) for k in SIGK).encode()).hexdigest()[:8]

def inv_fetch(c, name, paths):
    ok = json.loads(C.getmeta(c, "inv_ok") or "{}")
    for p in ([ok[name]] if name in ok else []) + [q for q in paths if q != ok.get(name)]:
        for r in (qapi(p, {"current": 1, "rowCount": 2000, "searchPhrase": ""}), qapi(p + "?current=1&rowCount=2000")):
            if isinstance(r, list) or (isinstance(r, dict) and isinstance(r.get("rows"), list)):
                if ok.get(name) != p: ok[name] = p; C.setmeta(c, "inv_ok", json.dumps(ok))
                return C.rows_of(r)
    return None

def col_inv(c, since):
    out = []; now = int(time.time())
    for name, sev, paths in INV:
        rows = inv_fetch(c, name, paths)
        if rows is None: continue
        cur = {ident(x): [label(x), sig(x)] for x in rows}
        r = c.execute("SELECT data FROM inv_snap WHERE name=?", (name,)).fetchone()
        c.execute("INSERT OR REPLACE INTO inv_snap VALUES(?,?,?,?)", (name, now, len(cur), json.dumps(cur)))
        if not r: continue
        old = json.loads(r[0])
        add = [cur[i][0] for i in cur if i not in old]; rem = [old[i][0] for i in old if i not in cur]
        chg = [cur[i][0] for i in cur if i in old and cur[i][1] != old[i][1]]
        if not (add or rem or chg): continue
        f = " ".join(p for p in (("Nieuw: " + "; ".join(add[:6]) + ".") if add else "", ("Verdwenen: " + "; ".join(rem[:6]) + ".") if rem else "",
                                 ("Gewijzigd: " + "; ".join(chg[:6]) + ".") if chg else "") if p)
        out.append(C.F(f"inv:{hashlib.md5(name.encode()).hexdigest()[:6]}:{now // 60}", sev, f"Wijziging in {name}: +{len(add)} -{len(rem)} ~{len(chg)}", f, len(add) + len(rem) + len(chg),
                       actie="Controleer of je dit zelf deed (System > Configuration > History)." if sev == "midden" else None))
    c.commit(); return out

# ---------- tools ----------
def f_inv(s, a, arg):
    rows = s.c.execute("SELECT name, n, data FROM inv_snap ORDER BY name").fetchall()
    if not rows: return "Nog geen inventaris-snapshots (de eerste run legt alleen de baseline vast)."
    t = (arg or "").lower(); hit = [r for r in rows if t and t in r["name"].lower()]
    if hit:
        d = json.loads(hit[0]["data"])
        return (f"{hit[0]['name']}: {hit[0]['n']} items: " + " | ".join(v[0] for v in list(d.values())[:15]))[:900]
    return "Snapshots: " + ", ".join(f"{r['name']} ({r['n']})" for r in rows)

def f_api2(s, a, arg):
    p = str(a.get("pad") or a.get("path") or "").strip()
    if not re.fullmatch(r"/api/[A-Za-z0-9_./-]{3,120}", p) or ".." in p: return "Ongeldig pad (verwacht /api/...)."
    toks = {t.lower() for t in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", p)}
    if toks & X.DENYT: return "Geweigerd: lijkt een schrijvende actie."
    zen = p.startswith(("/api/zenarmor/reports/", "/api/zenarmor/query/", "/api/zenarmor/status"))
    if not (toks & X.ALLOWT or zen): return "Geweigerd: alleen lees-endpoints."
    body = a.get("body") if isinstance(a.get("body"), dict) and (zen or toks & {"search", "query"}) else None
    r = qapi(p, body)
    if r is None: return "Geen antwoord (404, 403 geen recht, of verkeerde methode/parameters)."
    rows = C.rows_of(r)
    if rows: return (f"{len(rows)} rijen; velden {list(rows[0])[:12]}; voorbeelden: " + " | ".join(C.clip(json.dumps(x, ensure_ascii=False), 150) for x in rows[:4]))[:900]
    return C.clip(json.dumps(r, ensure_ascii=False), 900)

# ---------- installatie ----------
def install(mod):
    global C, X
    if C is not None: return
    C = mod
    import ext as X_, investigate as I, chat, triage  # noqa: F401
    X = X_

    oraw = C._api_raw
    def raw(path, body=None):
        if path == "/api/crowdsec/service/status":
            for r in C.rows_of(oraw("/api/core/service/search")):
                if str(r.get("id") or r.get("name")) == "crowdsec":
                    return {"status": "running" if int(C.num(r.get("running"))) else "stopped"}
        return oraw(path, body)
    C._api_raw = raw

    odb = C.db
    def db():
        c = odb()
        if _schema_eenmaal("ext2"):          # ext40: één keer per proces i.p.v. bij elke verbinding
            c.execute("CREATE TABLE IF NOT EXISTS inv_snap(name TEXT PRIMARY KEY, ts INTEGER, n INTEGER, data TEXT)")
            c.commit()
        return c
    C.db = db

    X.cs_banned = lambda: BAN
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py

    osy = C.COLL["systeem"]
    ex = [safe(f) for f in (col_certs, col_uptime, col_traffic, col_inv)]
    C.COLL["systeem"] = lambda c, since: osy(c, since) + [f for g in ex for f in g(c, since)]
    olg = C.COLL["logs"]; ca = safe(col_audit)
    C.COLL["logs"] = lambda c, since: olg(c, since) + ca(c, since)
    C.OV["crowdsec"] = ov_cs(C.OV["crowdsec"])

    chat.FUNCS.update({"api": f_api2, "inv": f_inv}); chat.SQL_BASE.add("inv_snap")
    chat.HELP += ('\ninv {"zoek":"Firewallregels|Gebruikers|Aliassen|..."}: laatste snapshot van de configuratie-inventaris (wat staat er nu)\n'
                  'api {"pad":"/api/zenarmor/query/activity","body":{...}}: lezende call, met optionele JSON-body voor search/query/Zenarmor-endpoints\n')


def _schema_eenmaal(naam):
    """ext40: True de eerste keer per proces (en per databank) — de extra tabellen hoeven niet bij elke verbinding opnieuw."""
    try:
        import os
        from kern import db as _kdb               # (niet 'import collect': als collect.py __main__ is, laadt dat alles een tweede keer)
        return _kdb.eerste_keer(("schema", naam, os.path.abspath(os.environ.get("DB", "/opt/aiverslag/verslag2.db"))))
    except Exception:
        return True
