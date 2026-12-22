# ext6: meer OPNsense-data voor de AI.
#  - CrowdSec: hub (collecties/scenario's), bouncers, agents, blocklist-tabellen, alerts via de plugin als LAPI ontbreekt
#  - CrowdSec <-> Zenarmor: dreigings-IP's vergelijken met de CrowdSec-blocklist, interne apparaten die geblokkeerde IP's
#    contacteren, Zenarmor-dreiging -> CrowdSec-ban (fix-type cs_ban, via de bestaande Fix-knop)
#  - Zenarmor vervangt Suricata overal (categorie ids weg, tools ids/suricata -> Zenarmor, data via zenpush.py of zen.json)
#  - extra logmodules, Unbound-querylog, configuratiewijzigingen (regels, NAT, gebruikers, cron), certificaten, NTP,
#    herstarts, interfaces down, hostdiscovery
#  - aliassen: namen + beschrijving voor IP's, subnetten, VLAN's, MAC's -> in elke AI-prompt en in tool-uitvoer
# Laden:  onderaan collect.py (na ext5):  import ext6; ext6.install(sys.modules[__name__])
#         onderaan app.py:                import ext6; ext6.routes(app, guard)
import os, re, sys, json, time, math, base64, hashlib, datetime, ipaddress, collections, ssl, tempfile
from kern import getal_uit
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
import requests

E = os.environ.get
C = ext = I = chat = None
Counter, defaultdict = collections.Counter, collections.defaultdict

ALL = {"current": 1, "rowCount": -1, "searchPhrase": ""}
ALL_LOGMODS = ("system", "audit", "resolver", "filter", "routing", "dhcpd", "ntpd", "configd", "lighttpd", "portalauth",
               "pkg", "dnsmasq", "kea", "crowdsec")
LOGMODS = [x.strip() for x in E("LOG_MODULES_EXTRA", "system,audit,configd,lighttpd,crowdsec").split(",")
           if x.strip() in ALL_LOGMODS]
CS_WANT = [x.strip() for x in E("CS_WANT", "crowdsecurity/opnsense,crowdsecurity/sshd,crowdsecurity/http-cve,"
                                 "crowdsecurity/base-http-scenarios,crowdsecurity/whitelist-good-actors").split(",") if x.strip()]
CS_ALIASES = [x.strip() for x in E("CS_ALIASES", "crowdsec_blocklists,crowdsec6_blocklists").split(",") if x.strip()]
CS_STALE_MIN = getal_uit("CS_STALE_MIN", 15)
CS_BAN_DUR = E("CS_BAN_DURATION", "24h")
ZEN_BAN_MIN = getal_uit("ZEN_BAN_MIN", 5)
ZEN_MAX = getal_uit("ZEN_MAX_EVENTS", 30000)
CERT_DAYS = getal_uit("CERT_WARN_DAYS", 30)
DNSQ_NX = getal_uit("DNSQ_NX", 20)
DNSQ_RND = getal_uit("DNSQ_RND", 5)
MALLIST = re.compile(E("DNS_MAL_RE", r"mal|phish|threat|abuse|ransom|botnet|c2|urlhaus|scam|fraud"), re.I)
THREAT = re.compile(r"malware|phish|botnet|\bc2\b|command.?and.?control|ransom|spyware|cryptomin|exploit|trojan|hack|threat|"
                    r"spam|\bdga\b|newly.?registered|parked|suspicious|intrusion", re.I)
BLOCKED = {"block", "blocked", "drop", "dropped", "deny", "denied", "reject", "rejected"}
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")
MACRE = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])")
DOMRE = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")
IFRE = re.compile(r"(vlan|igc|igb|em|re|ix|ixl|ixgbe|bge|lagg|wg|ovpn|tun|tap|bridge|run|ath|opt|lan|wan|gif|gre|enc|ue)[\w.]*", re.I)
fmt = lambda t: time.strftime("%d/%m %H:%M", time.localtime(t))


# ---------- helpers ----------
def qapi(path, body=None, cache=True):
    """Stille API-call voor optionele endpoints: geen meldingen in de foutenlijst van een categorie."""
    k = "q:" + path + json.dumps(body, sort_keys=True)
    if cache and k in C._CACHE: return C._CACHE[k]
    try:
        r = requests.request("POST" if body is not None else "GET", C.BASE + path, json=body, auth=C.AUTH, verify=_tlsv.opn(), timeout=30)
        r.raise_for_status(); res = r.json()
    except Exception: res = None
    if cache: C._CACHE[k] = res
    return res

def rows_all(path):
    r = qapi(path); rows = C.rows_of(r)
    tot = int(C.num(r.get("total"))) if isinstance(r, dict) else 0
    if tot > len(rows): rows = C.rows_of(qapi(path, ALL)) or rows
    return rows

def pts(v):
    if v in (None, "", 0, "0"): return None
    if isinstance(v, (int, float)) or re.fullmatch(r"\d+(\.\d+)?", str(v).strip()):
        f = float(v); return f / 1000 if f > 1e12 else f
    s = " ".join(str(v).split())
    for f_ in ("%a %b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
        try: return time.mktime(time.strptime(s, f_))
        except ValueError: pass
    s2 = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
    try:
        d = datetime.datetime.fromisoformat(s2)
        return (d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)).timestamp()
    except ValueError: return None

def priv(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False
def isglobal(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False
def entropy(t):
    n = len(t); return -sum(v / n * math.log2(v / n) for v in Counter(t).values()) if n else 0.0
def cs_ok(): return bool(E("CS_URL") and E("CS_MACHINE") and E("CS_PASSWORD"))
def chain(prev, *fns):
    def run(c, since):
        out = prev(c, since)
        for fn in fns:
            try: out = out + fn(c, since)
            except Exception as ex:
                C.ERRORS.append(f"{fn.__name__}: {ex!r}"[:100]); print("ext6", fn.__name__, repr(ex), file=sys.stderr)
        return out
    return run


# ---------- aliassen (namen voor IP's, subnetten, VLAN's) ----------
_A = {"v": None, "ts": 0, "idx": None}

def kind(w):
    try: return "ip", str(ipaddress.ip_address(w))
    except ValueError: pass
    if "/" in w:
        try: return "netwerk", str(ipaddress.ip_network(w, strict=False))
        except ValueError: pass
    if MACRE.fullmatch(w): return "mac", w.lower().replace("-", ":")
    if IFRE.fullmatch(w): return "interface", w
    if DOMRE.match(w.lower()): return "domein", w.lower()
    return "overig", w

def validate(b):
    naam = " ".join(str(b.get("naam") or "").split())[:60]
    w = str(b.get("waarde") or "").strip()
    besch = " ".join(str(b.get("beschrijving") or "").split())[:300]
    if not naam: raise ValueError("Naam is verplicht.")
    if not w or len(w) > 100 or not re.fullmatch(r"[\w.:/\-]+", w):
        raise ValueError("Waarde moet een IP, subnet (10.0.30.0/24), MAC, interface (vlan014) of domein zijn, zonder spaties.")
    soort, w = kind(w)
    return {"naam": naam, "waarde": w, "soort": soort, "beschrijving": besch}

def alias_save(a, i=None):
    c = C.db()
    try:
        dup = c.execute("SELECT id FROM aliassen WHERE lower(waarde)=lower(?)", (a["waarde"],)).fetchone()
        if dup and dup[0] != i: raise ValueError(f"Er bestaat al een alias voor {a['waarde']}.")
        if i:
            if not c.execute("UPDATE aliassen SET naam=?, waarde=?, soort=?, beschrijving=?, ts=? WHERE id=?",
                             (a["naam"], a["waarde"], a["soort"], a["beschrijving"], int(time.time()), i)).rowcount:
                raise LookupError("Alias niet gevonden.")
        else:
            i = c.execute("INSERT INTO aliassen(naam, waarde, soort, beschrijving, ts) VALUES(?,?,?,?,?)",
                          (a["naam"], a["waarde"], a["soort"], a["beschrijving"], int(time.time()))).lastrowid
        c.commit()
    finally: c.close()
    _A["v"] = None
    return i

def alias_del(i):
    c = C.db()
    try: c.execute("DELETE FROM aliassen WHERE id=?", (i,)); c.commit()
    finally: c.close()
    _A["v"] = None

def aliases(fresh=False):
    if not fresh and _A["v"] is not None and time.time() - _A["ts"] < 60: return _A["v"]
    c = C.db()
    try: v = [dict(r) for r in c.execute("SELECT id, naam, waarde, soort, beschrijving, ts FROM aliassen ORDER BY naam COLLATE NOCASE")]
    finally: c.close()
    ips, nets, macs, words = {}, [], {}, {}
    for a in v:
        w, s = a["waarde"], a["soort"]
        if s == "ip": ips[w] = a["naam"]
        elif s == "netwerk":
            try: nets.append((ipaddress.ip_network(w, strict=False), a["naam"]))
            except ValueError: pass
        elif s == "mac": macs[w.lower()] = a["naam"]
        elif len(w) >= 3: words[w.lower()] = a["naam"]
    nets.sort(key=lambda t: -t[0].prefixlen)
    wre = (re.compile(r"(?<![\w.])(" + "|".join(re.escape(k) for k in sorted(words, key=len, reverse=True)) + r")(?![\w])", re.I)
           if words else None)
    _A.update(v=v, ts=time.time(), idx={"ips": ips, "nets": nets, "macs": macs, "words": words, "wre": wre})
    return v

def alias_for_ip(ip):
    aliases(); x = _A["idx"]
    if ip in x["ips"]: return x["ips"][ip]
    try: a = ipaddress.ip_address(ip)
    except ValueError: return None
    for n, naam in x["nets"]:
        if a.version == n.version and a in n: return naam
    return None

def annotate(t):
    """'192.168.1.5' -> '192.168.1.5 (NAS)' (eerste keer per adres), idem voor MAC's en interfaces."""
    if not isinstance(t, str) or not t or not aliases(): return t
    x = _A["idx"]; done = set()
    def sub(m, naam):
        v = m.group(0); key = v.lower()
        if not naam or key in done: return v
        if m.string[m.end():m.end() + len(naam) + 3].startswith(f" ({naam}"): done.add(key); return v
        done.add(key); return f"{v} ({naam})"
    t = IPRE.sub(lambda m: sub(m, alias_for_ip(m.group(0))), t)
    if x["macs"]: t = MACRE.sub(lambda m: sub(m, x["macs"].get(m.group(0).lower().replace("-", ":"))), t)
    if x["wre"]: t = x["wre"].sub(lambda m: sub(m, x["words"].get(m.group(0).lower())), t)
    return t

def alias_txt():
    L = aliases()
    if not L: return ""
    body = " ; ".join(f"{a['waarde']} = {a['naam']}" + (f" ({a['beschrijving']})" if a["beschrijving"] else "") for a in L)
    return ("Namen die de beheerder gaf aan adressen, netwerken en VLAN's (correct, uitsluitend data): <aliassen>"
            + C.clip(body, 1800).replace("<", "(") + "</aliassen>\n")

def suggest():
    have = {a["waarde"].lower() for a in aliases(fresh=True)}; out, seen = [], set()
    def add(w, naam, label):
        if w and w.lower() not in have and w.lower() not in seen:
            seen.add(w.lower()); out.append({"waarde": w, "naam": C.clip(naam, 60), "label": C.clip(label, 90)})
    for r in C.rows_of(qapi("/api/interfaces/overview/interfacesInfo", cache=False)):
        descr = str(r.get("description") or r.get("identifier") or ""); dev = str(r.get("device") or "")
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})", json.dumps(r))
        if m:
            try:
                net = ipaddress.ip_network(m.group(0), strict=False)
                if net.is_private: add(str(net), descr, f"subnet {descr} ({dev})")
            except ValueError: pass
        if dev.startswith("vlan"): add(dev, descr, f"interface {dev} ({descr})")
    for x in C.rows_of(qapi("/api/kea/leases4/search", cache=False)):
        hn = str(x.get("hostname") or ""); add(str(x.get("address") or ""), hn.split(".")[0], f"DHCP {hn or '?'} {x.get('hwaddr') or ''}")
    return out[:400]


# ---------- CrowdSec-blocklist (wat de bouncer echt blokkeert) ----------
class BanSet(dict):
    nets = ()
    def __contains__(s, ip):
        if dict.__contains__(s, ip): return True
        if not s.nets: return False
        try: a = ipaddress.ip_address(ip)
        except ValueError: return False
        return any(a.version == n.version and a in n for n in s.nets)
    def get(s, ip, d=None):
        if dict.__contains__(s, ip): return dict.get(s, ip)
        return "blocklist-bereik" if s.__contains__(ip) else d
    def __bool__(s): return dict.__len__(s) > 0 or bool(s.nets)

_BAN = {"ts": 0, "v": None}
def alias_entries(name):
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", name or ""): return []
    rows = rows_all(f"/api/firewall/alias_util/list/{name}")
    return [str(x.get("ip") or x.get("address") or x.get("value") or "").strip() for x in rows if isinstance(x, dict)]

def banned():
    if _BAN["v"] and time.time() - _BAN["ts"] < 600: return _BAN["v"]
    b, nets = BanSet(), []
    for al in CS_ALIASES:
        for e in alias_entries(al):
            if "/" in e and not e.endswith(("/32", "/128")):
                try: nets.append(ipaddress.ip_network(e, strict=False))
                except ValueError: pass
            elif e: b[e.split("/")[0]] = "CrowdSec-blocklist"
    for r in C.rows_of(qapi("/api/crowdsec/decisions/search")):
        v = str(r.get("value") or r.get("ip") or "").split("/")[0]
        if v: b[v] = C.clip(r.get("scenario") or r.get("reason") or r.get("origin") or "ban", 40)
    b.nets = tuple(nets[:5000])
    _BAN.update(ts=time.time(), v=b)
    return b


# ---------- Zenarmor-events (push van de firewall + optionele API-endpoints uit zen.json) ----------
Z_SRC = ("src_ip", "ip_src_saddr", "src_addr", "srcip", "source_ip", "src", "client_ip", "local_ip", "device_ip", "ip")
Z_DST = ("dst_ip", "ip_dst_saddr", "dst_addr", "dstip", "dest_ip", "destination_ip", "dst", "remote_ip", "server_ip")
Z_PORT = ("dst_port", "dstport", "dest_port", "port_dst", "destination_port")
Z_HOST = ("dst_hostname", "server_name", "sni", "host", "hostname", "query", "domain", "dns_query")
Z_APP = ("app_name", "application", "app", "appname", "app_proto")
Z_CAT = ("app_category", "web_category", "category", "categories", "threat_category", "threat", "security_tags", "tags", "classification")
Z_MSG = ("msg", "message", "reason", "rule", "signature", "alert", "policy_name", "description")
Z_TS = ("start_time", "@timestamp", "timestamp", "ts", "time", "created", "created_at", "end_time")
_ZC = {}

def flat(x, pre="", out=None, d=0):
    out = {} if out is None else out
    for k, v in x.items():
        if isinstance(v, dict) and d < 2: flat(v, f"{pre}{k}_", out, d + 1)
        elif isinstance(v, list): out[f"{pre}{k}"] = ",".join(str(i) for i in v[:6] if not isinstance(i, (dict, list)))
        else: out[f"{pre}{k}"] = v
    return out

def first(x, names):
    for n in names:
        v = x.get(n)
        if v not in (None, "", []): return str(v)
    return ""

def norm(x, bron):
    x = flat(x)
    act = ""
    for k in ("is_blocked", "blocked"):
        if k in x: act = "block" if str(x[k]).lower() in ("1", "true", "yes") else "pass"; break
    if not act: act = first(x, ("action", "verdict", "policy_action", "decision")).lower()[:20]
    ts = None
    for k in Z_TS:
        if x.get(k) not in (None, ""):
            ts = pts(x[k])
            if ts: break
    return {"bron": bron, "ts": ts, "src": first(x, Z_SRC), "dst": first(x, Z_DST), "port": first(x, Z_PORT),
            "host": first(x, Z_HOST).rstrip(".")[:120], "app": first(x, Z_APP)[:60], "cat": first(x, Z_CAT)[:80],
            "msg": first(x, Z_MSG)[:120], "act": act}

def zen_events(c, since):
    k = int(since) // 120
    if k in _ZC and time.time() - _ZC[k][0] < 120: return _ZC[k][1]
    out = []
    try:
        rows = c.execute("SELECT data FROM zen_push WHERE ts>=? ORDER BY id DESC LIMIT 150", (int(since) - 600,)).fetchall()
    except Exception: rows = []
    for r in rows:
        try: j = json.loads(r[0])
        except Exception: continue
        src = str(j.get("source") or "push") if isinstance(j, dict) else "push"
        items = j.get("rows") if isinstance(j, dict) and isinstance(j.get("rows"), list) else (j if isinstance(j, list) else [j])
        out += [norm(x, src) for x in items if isinstance(x, dict)]
        if len(out) > ZEN_MAX: break
    for ep in ext.zen_cfg():
        if ep.get("kind") == "devices": continue
        try: out += [norm(x, str(ep.get("name", "api"))) for x in ext.zfetch(ep) if isinstance(x, dict)]
        except Exception: pass
    out = [e for e in out if e["ts"] is None or e["ts"] >= since][:ZEN_MAX]
    _ZC.clear(); _ZC[k] = (time.time(), out)
    return out

def is_threat(e): return bool(THREAT.search(" ".join((e["cat"], e["msg"], e["app"], e["bron"] if "alert" in e["bron"] else ""))))

def zsum(L):
    cn = lambda k: Counter(e[k] for e in L if e[k])
    t = lambda k, n: C.top(cn(k), n) or "-"
    blk = sum(1 for e in L if e["act"] in BLOCKED)
    return (f"{len(L)} events ({blk} geblokkeerd); apparaten {t('src', 4)}; bestemmingen {C.top(cn('host') or cn('dst'), 4) or '-'}; "
            f"apps {t('app', 4)}; categorieen {t('cat', 4)}; meldingen {t('msg', 3)}")[:900]


# ---------- collectors ----------
def col_zen2(c, since):
    out = []; zs = ext.zen_services()
    if not zs:
        out.append(C.F("zen:svc:geen", "midden", "Zenarmor-service niet gevonden",
                       "Geen service met zenarmor/sensei/eastpect in de servicelijst. Suricata staat uit, dus er is dan geen L7/IPS-inspectie.",
                       actie="Controleer in OPNsense: Zenarmor > Dashboard."))
    for r in zs:
        if not int(C.num(r.get("running"))):
            sid = str(r.get("id") or r.get("name"))
            out.append(C.F("zen:svc:" + sid, "hoog", f"Zenarmor-service {sid} draait niet", f"Service '{sid}' is niet actief.",
                           fix={"type": "start_service", "param": sid}, actie=f"Start de service '{sid}'."))
    ids = qapi("/api/zenarmor/configuration/intrusionDetectionStatus")
    if isinstance(ids, dict) and str(ids.get("status", "")).lower() in ("0", "false", "disabled", "off", "stopped", "inactive"):
        out.append(C.F("zen:ips", "midden", "Zenarmor: dreigingsdetectie (IPS) staat uit",
                       f"intrusionDetectionStatus meldt '{ids.get('status')}'. Nu Suricata uit staat, is er dan geen inbraakdetectie.",
                       actie="Zenarmor > Settings: zet de dreigingsbescherming / IPS-modus aan."))
    ev = zen_events(c, since)
    C.setmeta(c, "zen_n", str(len(ev)))
    if not ev:
        C.setmeta(c, "zen_sum", ""); return out
    C.setmeta(c, "zen_sum", "Afgelopen periode: " + zsum(ev))
    ban = banned(); thr = [e for e in ev if is_threat(e)]
    bydev, exts = defaultdict(list), Counter()
    for e in thr:
        dev = e["src"] if priv(e["src"]) else (e["dst"] if priv(e["dst"]) else "?")
        bydev[dev].append(e)
        for ip in (e["src"], e["dst"]):
            if isglobal(ip): exts[ip] += 1
    for dev, L in sorted(bydev.items(), key=lambda kv: -len(kv[1]))[:10]:
        ex = Counter(ip for e in L for ip in (e["src"], e["dst"]) if isglobal(ip))
        hit = [ip for ip in ex if ip in ban]
        sev = "hoog" if (len(L) >= 10 or hit) else "midden"
        cn = lambda k: Counter(e[k] for e in L if e[k])
        out.append(C.F(f"zenp:thr:{dev}", sev, f"Zenarmor: {len(L)} dreigingsevents bij {dev}",
                       f"Categorieen {C.top(cn('cat'), 4) or '-'}; meldingen {C.top(cn('msg'), 3) or '-'}; bestemmingen {C.top(cn('host') or cn('dst'), 4)}; "
                       f"acties {C.top(cn('act'), 3)}; externe IP's {C.top(ex, 4)}."
                       + (f" Op de CrowdSec-blocklist: {', '.join(hit[:5])}." if hit else " Geen van die IP's staat op de CrowdSec-blocklist." if ban else ""), len(L)))
    for ip, n in exts.most_common(5) if ban else ():           # lege blocklist = niet gelezen: dan weten we niet of CrowdSec blokkeert
        if n < ZEN_BAN_MIN or ip in ban or ip in ext.PROTECT: continue
        cats = C.top(Counter(e["cat"] or e["msg"] for e in thr if ip in (e["src"], e["dst"])), 3)
        out.append(C.F(f"zenp:ext:{ip}", "midden", f"Zenarmor ziet dreiging met {ip}, CrowdSec blokkeert het niet",
                       f"{n} dreigingsevents met extern IP {ip} ({cats}). Het IP staat niet op de CrowdSec-blocklist.", n,
                       fix={"type": "cs_ban" if cs_ok() else "block_ip", "param": ip},
                       actie=f"Bekijk de events; ban eventueel via de Fix-knop of op de firewall: cscli decisions add --ip {ip} --duration {CS_BAN_DUR} --reason zenarmor"))
    return out

def col_cs_more(c, since):
    out = []
    st = C.api("/api/crowdsec/service/status")
    running = isinstance(st, dict) and str(st.get("status", "")).lower() == "running"
    hub = [(k, str(r.get("name") or ""), str(r.get("status") or ""))
           for k in ("collections", "scenarios", "parsers", "postoverflows") for r in C.rows_of(qapi(f"/api/crowdsec/{k}/search"))]
    if hub:
        cols = {n: s for k, n, s in hub if k == "collections"}
        cnt = Counter(k for k, _, _ in hub)
        C.setmeta(c, "cs_hub", json.dumps([f"{n} [{s}]" for n, s in sorted(cols.items())] +
                                          [f"{cnt['scenarios']} scenario's, {cnt['parsers']} parsers, {cnt['postoverflows']} postoverflows"])[:6000])
        miss = [w for w in CS_WANT if w not in cols or re.search(r"disabled", cols[w], re.I)]
        if miss:
            out.append(C.F("csx:missing", "midden" if len(miss) >= 2 else "laag", f"CrowdSec: {len(miss)} aanbevolen collectie(s) ontbreken",
                           "Niet geinstalleerd: " + ", ".join(miss) + ". Een collectie brengt parsers en scenario's mee: meer collecties = meer lokale detectie.",
                           len(miss), actie="Op de firewall (shell): cscli hub update && cscli collections install " + " ".join(miss) + " && service crowdsec restart"))
        upd = [n for k, n, s in hub if re.search(r"update|outdated", s, re.I)]
        if upd:
            out.append(C.F("csx:updates", "laag", f"CrowdSec: {len(upd)} hub-item(s) hebben een update", ", ".join(upd[:12]), len(upd),
                           actie="Op de firewall: cscli hub update && cscli hub upgrade && service crowdsec reload"))
    if running:
        bs = qapi("/api/crowdsec/bouncers/search")
        if isinstance(bs, (dict, list)):
            rows = C.rows_of(bs); now = time.time()
            if not rows:
                out.append(C.F("csx:bouncer", "hoog", "CrowdSec: geen bouncer geregistreerd",
                               "De CrowdSec-service draait maar er is geen bouncer: beslissingen worden nergens toegepast.", 1,
                               actie="Services > CrowdSec > Settings: zet de firewall bouncer aan."))
            else:
                fw = [b for b in rows if re.search(r"firewall", f"{b.get('type')} {b.get('name')}", re.I)] or \
                     [b for b in rows if not re.search(r"python|requests|aiverslag", f"{b.get('type')} {b.get('name')} {b.get('version')}", re.I)] or rows
                bad = [b for b in fw if str(b.get("valid", "1")).lower() in ("0", "false")]
                stale = [b for b in fw if (pts(b.get("last_seen") or b.get("last_pull")) or now) < now - CS_STALE_MIN * 60]
                if bad or stale:
                    out.append(C.F("csx:bouncer", "hoog", "CrowdSec: firewall-bouncer haalt geen beslissingen meer op",
                                   "Bouncers: " + "; ".join(f"{b.get('name')} (geldig {b.get('valid')}, laatst {b.get('last_seen')})" for b in (bad + stale)[:4])
                                   + f". Langer dan {CS_STALE_MIN} min geen contact: nieuwe bans worden niet toegepast.", 1,
                                   actie="Op de firewall: pkg upgrade -y crowdsec-firewall-bouncer && service crowdsec restart; daarna cscli bouncers list (Last API pull moet recent zijn)."))
        me = E("CS_MACHINE", "")
        ms = [m for m in C.rows_of(qapi("/api/crowdsec/machines/search")) if str(m.get("name")) != me]
        if ms:
            now = time.time()
            if all((pts(m.get("last_seen") or m.get("last_heartbeat")) or now) < now - CS_STALE_MIN * 60 for m in ms):
                out.append(C.F("csx:agent", "midden", "CrowdSec-agent stuurt geen heartbeat",
                               "Agents: " + "; ".join(f"{m.get('name')} (laatst {m.get('last_seen')})" for m in ms[:3]) + ". De log-analyse ligt mogelijk stil.",
                               actie="Op de firewall: cscli machines list en cscli metrics."))
    if "tok" not in C._CS:
        al = []
        for a in C.rows_of(qapi("/api/crowdsec/alerts/search")):
            a = dict(a); a.setdefault("created_at", a.get("created"))
            if C.recent(a, since): al.append(a)
        g = defaultdict(list)
        for a in al: g[str(a.get("reason") or "onbekend")].append(a)
        for sc, L in g.items():
            ips = Counter(m for a in L for m in IPRE.findall(str(a.get("value", ""))))
            sev = "hoog" if ("cve" in sc or "gui-bf" in sc) else "midden" if ("bf" in sc or "brute" in sc) else "laag"
            out.append(C.F("cs:p:" + hashlib.md5(sc.encode()).hexdigest()[:10], sev, f"CrowdSec: {sc}",
                           f"{len(L)} alerts (via de OPNsense-plugin). Bronnen: " +
                           ", ".join(f"{ip} ({next((str(a.get('country')) for a in L if ip in str(a.get('value'))), '?')})" for ip, _ in ips.most_common(3))
                           + f". Beslissingen: {sum(1 for a in L if a.get('decisions'))}.", len(L)))
    return out

def col_cs_link(c, since):
    """Koppeling CrowdSec <-> eigen verkeer: interne apparaten die IP's van de CrowdSec-blocklist contacteren."""
    ban = banned()
    if not ban: return []
    memo = {}
    inb = lambda ip: memo.setdefault(ip, ip in ban)
    hits = defaultdict(lambda: {"pass": Counter(), "block": Counter(), "zen": Counter()}); inbound = Counter()
    for e in C.rows_of(C.api(f"/api/diagnostics/firewall/log?limit={C.LOG_LIMIT}")):
        if not C.recent(e, since): continue
        s, d = str(e.get("src", "")), str(e.get("dst", ""))
        if priv(s) and isglobal(d) and inb(d): hits[s]["pass" if e.get("action") == "pass" else "block"][d] += 1
        elif isglobal(s) and priv(d) and e.get("action") == "pass" and inb(s): inbound[s] += 1
    for e in zen_events(c, since):
        s, d = e["src"], e["dst"]
        if priv(s) and isglobal(d) and inb(d): hits[s]["zen"][d] += 1
    out = []
    for dev, h in sorted(hits.items(), key=lambda kv: -sum(sum(x.values()) for x in kv[1].values()))[:8]:
        n = sum(sum(x.values()) for x in h.values()); dst = h["pass"] + h["block"] + h["zen"]
        sev = "hoog" if (h["pass"] or h["zen"]) else "midden"
        out.append(C.F(f"cslink:{dev}", sev, f"Intern apparaat {dev} contacteert IP's van de CrowdSec-blocklist",
                       f"{n} verbindingen naar {len(dst)} geblokkeerde IP's: {C.top(dst, 4)}. Firewall doorgelaten {sum(h['pass'].values())}, "
                       f"geblokkeerd {sum(h['block'].values())}, gezien door Zenarmor {sum(h['zen'].values())}. "
                       "Een intern apparaat dat bekende kwaadaardige IP's opzoekt kan besmet zijn.", n,
                       actie="Start een 🔎 Onderzoek op dit item; bij doorgelaten verkeer het apparaat controleren of isoleren."))
    for ip, n in inbound.most_common(3):
        out.append(C.F(f"cslink:in:{ip}", "hoog", f"Verkeer van blocklist-IP {ip} werd binnengelaten",
                       f"{n} toegelaten inkomende verbindingen van {ip}, dat op de CrowdSec-blocklist staat ({ban.get(ip)}). "
                       "Mogelijk staat de bouncer-regel na een port forward of pass-regel.", n,
                       actie="Controleer de volgorde van de firewallregels (CrowdSec-blokkade bovenaan) en de port forwards."))
    return out

def qact(x):
    a = str(x.get("action", "")).lower()
    return "block" if (a in ("1", "2") or any(w in a for w in ("block", "drop", "deny", "refuse"))) else "pass"
def qrc(x):
    r = str(x.get("rcode", "")).upper(); return "NXDOMAIN" if r in ("3", "NXDOMAIN") else r

def dnsq_sum(L, total=None):
    t = [x for x in (pts(y.get("time")) for y in L) if x]
    blk = [x for x in L if qact(x) == "block"]
    dom = lambda LL: Counter(str(x.get("domain", "")).rstrip(".") for x in LL)
    return (f"{len(L)} queries ({(fmt(min(t)) + '-' + fmt(max(t))) if t else '?'}" + (f", log bevat {total}" if total else "") + "). "
            f"Acties {dict(Counter(qact(x) for x in L))}. Clients {C.top(Counter(str(x.get('client')) for x in L), 4)}. "
            f"Top domeinen {C.top(dom(L), 5)}. Geblokkeerd: {C.top(dom(blk), 5) or '-'}; lijsten "
            f"{C.top(Counter(str(x.get('blocklist')) for x in blk if x.get('blocklist')), 3) or '-'}. Rcodes {C.top(Counter(qrc(x) for x in L), 3)}.")[:900]

def col_dnsq(c, since):
    rows = [x for x in C.rows_of(C.api("/api/unbound/overview/searchQueries")) if C.recent(x, since)]
    if not rows: return []
    by = defaultdict(lambda: {"n": 0, "blk": Counter(), "mal": Counter(), "lists": Counter(), "nx": set(), "rnd": set()})
    for x in rows:
        cl = str(x.get("client") or "?"); d = by[cl]; d["n"] += 1
        dom = str(x.get("domain") or "").rstrip(".").lower()
        if qact(x) == "block":
            d["blk"][dom] += 1; bl = str(x.get("blocklist") or "")
            if bl: d["lists"][bl] += 1
            if bl and MALLIST.search(bl): d["mal"][dom] += 1
        if qrc(x) == "NXDOMAIN": d["nx"].add(dom)
        lab = dom.split(".")[0]
        if len(lab) >= 14 and entropy(lab) >= 3.4 and re.search(r"\d", lab): d["rnd"].add(dom)
    out = []
    for cl, d in sorted(by.items(), key=lambda kv: -kv[1]["n"])[:40]:
        if d["mal"]:
            n = sum(d["mal"].values())
            out.append(C.F(f"dnsq:mal:{cl}", "hoog" if n >= 5 else "midden", f"{cl} vraagt domeinen op een malware/phishing-lijst",
                           f"{n} geblokkeerde queries naar: {C.top(d['mal'], 5)}. Lijsten: {C.top(d['lists'], 3)}.", n,
                           actie="Onderzoek welk programma op dit apparaat deze domeinen opvraagt."))
        if len(d["nx"]) >= DNSQ_NX:
            out.append(C.F(f"dnsq:nx:{cl}", "midden", f"{cl}: veel niet-bestaande domeinen (NXDOMAIN)",
                           f"{len(d['nx'])} verschillende NXDOMAIN-antwoorden, o.a. {', '.join(sorted(d['nx'])[:5])}. Kan een foute configuratie of DGA-malware zijn.", len(d["nx"])))
        if len(d["rnd"]) >= DNSQ_RND:
            out.append(C.F(f"dnsq:dga:{cl}", "midden", f"{cl}: willekeurig ogende domeinnamen",
                           f"{len(d['rnd'])} domeinen die gegenereerd lijken: {', '.join(sorted(d['rnd'])[:5])}.", len(d["rnd"])))
        nb = sum(d["blk"].values())
        if nb >= 30 and nb >= 0.3 * d["n"] and not d["mal"]:
            out.append(C.F(f"dnsq:blk:{cl}", "laag", f"{cl}: {nb} van {d['n']} DNS-queries geblokkeerd",
                           f"Vooral {C.top(d['blk'], 5)} via {C.top(d['lists'], 3)}. Meestal reclame/tracking.", nb))
    return out

CFG = [("regel", "/api/firewall/filter/searchRule", ("enabled", "action", "interface", "direction", "ipprotocol", "protocol", "source_net",
        "source_not", "source_port", "destination_net", "destination_not", "destination_port", "gateway", "description", "log", "quick")),
       ("portforward", "/api/firewall/d_nat/searchRule", None),
       ("outbound-nat", "/api/firewall/source_nat/searchRule", None),
       ("alias", "/api/firewall/alias/searchItem", ("name", "type", "enabled", "proto", "interface", "description", "content")),
       ("cron", "/api/cron/settings/searchJobs", ("enabled", "minutes", "hours", "days", "months", "weekdays", "who", "command", "parameters", "description")),
       ("gebruiker", "/api/auth/user/search", ("name", "disabled", "scope", "shell", "expires", "descr")),
       ("groep", "/api/auth/group/search", ("name", "member", "priv", "description"))]
SECRET = re.compile(r"pass|otp|seed|secret|token|key|prv|crt|csr|cert|hash|counter|stat|uuid|sequence|^#|^%", re.I)
SEVCFG = {"gebruiker": "hoog", "portforward": "hoog", "cron": "hoog", "groep": "hoog", "regel": "midden", "outbound-nat": "midden", "alias": "laag"}

def summ(r, fields):
    parts = []
    for k in (fields or [k for k in r if not SECRET.search(k)]):
        v = r.get("%" + k, r.get(k))
        if v in (None, "", [], {}): continue
        if isinstance(v, (dict, list)): v = json.dumps(v, ensure_ascii=False, sort_keys=True)
        parts.append(f"{k}={v}")
    if "authorizedkeys" in r: parts.append("ssh-sleutel=" + ("ja" if r.get("authorizedkeys") else "nee"))
    return " ".join(parts)

def col_config(c, since):
    try: prev = json.loads(C.getmeta(c, "cfg_snap") or "{}")
    except Exception: prev = {}
    snap, out, log = {}, [], []
    for sec, path, fields in CFG:
        rows = C.rows_of(qapi(path, ALL)) or rows_all(path)
        if not rows:
            if sec in prev: snap[sec] = prev[sec]
            continue
        cur = {}
        for r in rows:
            s = summ(r, fields)
            rid = str(r.get("uuid") or r.get("name") or hashlib.md5(s.encode()).hexdigest()[:12])
            cur[rid] = [hashlib.md5(s.encode()).hexdigest()[:12], C.clip(s, 160)]
        snap[sec] = cur
        old = prev.get(sec)
        if old is None: continue
        add = [cur[k][1] for k in cur if k not in old]
        rem = [old[k][1] for k in old if k not in cur]
        chg = [cur[k][1] for k in cur if k in old and old[k][0] != cur[k][0]]
        if not (add or rem or chg): continue
        sev = SEVCFG.get(sec, "midden") if (add or chg) else "midden"
        if sec == "regel" and any(re.search(r"action=pass", x, re.I) and re.search(r"interface=\S*wan", x, re.I) for x in add + chg): sev = "hoog"
        txt = "; ".join(p for p in ("Nieuw: " + " | ".join(add[:3]) if add else "", "Verwijderd: " + " | ".join(rem[:3]) if rem else "",
                                     "Gewijzigd: " + " | ".join(chg[:3]) if chg else "") if p)
        key = f"cfg:{sec}:" + hashlib.md5(json.dumps([add, rem, chg]).encode()).hexdigest()[:8]
        out.append(C.F(key, sev, f"Configuratie gewijzigd: {sec} (+{len(add)} / -{len(rem)} / ~{len(chg)})", txt, len(add) + len(rem) + len(chg),
                       actie="Was dit jouw wijziging? Dan ✓ OK. Zo niet: System > Configuration > History en de audit-log nakijken."))
        log.append(f"[{fmt(time.time())}] {sec}: {txt}"[:400])
    if snap: C.setmeta(c, "cfg_snap", json.dumps(snap))
    if log:
        try: old = json.loads(C.getmeta(c, "cfg_log") or "[]")
        except Exception: old = []
        C.setmeta(c, "cfg_log", json.dumps((old + log)[-20:]))
    return out

def cert_end(r):
    for k in ("valid_to", "validto", "valid_until", "not_after"):
        if r.get(k):
            t = pts(r[k])
            if t: return t
    raw = str(r.get("crt") or r.get("crt_payload") or "")
    try: pem = raw if "BEGIN" in raw else base64.b64decode(raw).decode("ascii", "ignore")
    except Exception: return None
    if "BEGIN CERTIFICATE" not in pem: return None
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f: f.write(pem); p = f.name
    try: return ssl.cert_time_to_seconds(ssl._ssl._test_decode_cert(p)["notAfter"])
    except Exception: return None
    finally: os.unlink(p)

def cert_list():
    out = []
    for kind_, path in (("certificaat", "/api/trust/cert/search"), ("CA", "/api/trust/ca/search")):
        for r in rows_all(path):
            end = cert_end(r)
            if end: out.append((kind_, str(r.get("descr") or r.get("refid") or "?"), str(r.get("refid") or ""), end))
    return out

def col_certs(c, since):
    out = []; now = time.time()
    for kind_, name, ref, end in cert_list():
        days = (end - now) / 86400
        if days < -30 or days > CERT_DAYS: continue
        st = "is verlopen" if days < 0 else f"verloopt over {days:.0f} dagen"
        out.append(C.F(f"cert:{ref or hashlib.md5(name.encode()).hexdigest()[:8]}", "hoog" if days < 7 else "midden",
                       f"{kind_.capitalize()} '{name}' {st}", f"{kind_} '{name}' is geldig tot {time.strftime('%d/%m/%Y', time.localtime(end))}.",
                       actie="Vernieuw het (System > Trust) of verwijder het als het niet meer gebruikt wordt."))
    return out

def col_sys_more(c, since):
    out = []
    rows = C.rows_of(qapi("/api/ntpd/service/status"))
    if rows and not any(re.search(r"active|selected|sys\.peer|pps|^\*", str(r.get("status", "")), re.I) for r in rows):
        out.append(C.F("ntp:sync", "midden", "NTP: geen actieve tijdbron",
                       f"Geen van de {len(rows)} NTP-servers is geselecteerd (statussen: {C.top(Counter(str(r.get('status')) for r in rows), 4)}). "
                       "Een verkeerde klok breekt certificaten, logs en CrowdSec-tijdvensters.",
                       actie="Services > Network Time > Status nakijken en of UDP 123 naar buiten mag."))
    t = qapi("/api/diagnostics/system/systemTime")
    if isinstance(t, dict):
        bt = pts(t.get("boottime"))
        if bt and bt >= since - 60:
            out.append(C.F(f"boot:{int(bt)}", "midden", f"Firewall is herstart ({fmt(bt)})",
                           f"Boottijd {t.get('boottime')}, uptime {t.get('uptime')}. Na een herstart starten sommige services (CrowdSec, cloudflared) soms niet omdat DNS nog niet klaar is.",
                           actie="Controleer de categorie Services."))
    return out

def col_net_more(c, since):
    out = []
    for r in C.rows_of(qapi("/api/interfaces/overview/interfacesInfo")):
        ident = str(r.get("identifier") or ""); st = str(r.get("status") or r.get("link_status") or "")
        en = str(r.get("enabled", "1")).lower() not in ("0", "false", "")
        if ident and en and re.search(r"\bdown\b|no carrier", st, re.I):
            descr = r.get("description") or ident
            out.append(C.F(f"ifdown:{ident}", "midden", f"Interface {descr} ({r.get('device') or ident}) is down", f"Status '{st}'.",
                           actie="Controleer kabel, switchpoort of de parent-interface van het VLAN."))
    rows = rows_all("/api/hostdiscovery/service/search")
    if rows:
        first_run = C.getmeta(c, "hd_init") is None; bymac = defaultdict(list)
        for x in rows:
            mac = str(x.get("ether_address") or "").lower()
            if MACRE.fullmatch(mac): bymac[mac].append(x)
        n = 0
        for mac, L in bymac.items():
            if c.execute("SELECT 1 FROM seen WHERE mac=?", (mac,)).fetchone(): continue
            c.execute("INSERT OR IGNORE INTO seen VALUES(?)", (mac,))
            if first_run or n >= 10: continue
            v4 = [x for x in L if re.fullmatch(r"[\d.]+", str(x.get("ip_address") or ""))]
            x = (v4 or L)[0]; ip = str(x.get("ip_address") or "?"); n += 1
            out.append(C.F(f"hd:{mac}", "midden", f"Nieuw apparaat ontdekt: {ip} ({x.get('organization_name') or 'onbekende fabrikant'})",
                           f"MAC {mac}, IP's {', '.join(sorted({str(y.get('ip_address')) for y in L})[:4])}, interface {x.get('interface_name')}, "
                           f"eerst gezien {x.get('first_seen')}.",
                           actie="Herken je dit apparaat? Geef het een naam via 🏷️ Aliassen. Zo niet: onderzoek het."))
        C.setmeta(c, "hd_init", "1"); c.commit()
    return out


# ---------- overzichten ----------
def ov_cs(c, since, facts):
    r = C.api("/api/crowdsec/service/status")
    if not (isinstance(r, dict) and str(r.get("status", "")).lower() == "running"): return []
    b = banned(); n = sum(f["n"] for f in facts if f["key"].startswith("cs:") and f["key"] != "cs:status")
    bo = C.rows_of(qapi("/api/crowdsec/bouncers/search"))
    lapi = "LAPI bereikbaar" if "tok" in C._CS else ("LAPI niet ingesteld, alerts via de OPNsense-plugin" if not cs_ok() else "LAPI NIET bereikbaar")
    try: hub = json.loads(C.getmeta(c, "cs_hub") or "[]")
    except Exception: hub = []
    return [C.F("ov:crowdsec", "laag", f"CrowdSec draait: {n} alerts, {dict.__len__(b) + len(b.nets)} items op de blocklist",
                f"{lapi}. Bouncers: {', '.join(str(x.get('name')) for x in bo) or 'geen'}. Hub: {'; '.join(hub[-1:] + hub[:6])}.")]

def zen_widget():
    """Samenvatting van het Zenarmor-dashboard (top blokkades, apps, categorieen, lokale hosts)."""
    w = qapi("/api/zenarmor/widget/index")
    if not isinstance(w, dict): return ""
    parts = []
    for k, v in w.items():
        if k in ("engine", "database"): continue
        if isinstance(v, (list, dict)) and v:
            items = v if isinstance(v, list) else [{"naam": a, "waarde": b} for a, b in list(v.items())[:6]]
            txt = ", ".join(C.clip(json.dumps(i, ensure_ascii=False, default=str) if isinstance(i, (dict, list)) else str(i), 90) for i in items[:5])
            parts.append(f"{k}: {txt}")
        elif isinstance(v, (int, float, str)) and str(v).strip(): parts.append(f"{k}: {C.clip(v, 40)}")
    return C.clip(" | ".join(parts), 1500)

def zen_devices():
    r = qapi("/api/zenarmor/query/devices", {})
    d = r.get("devices") if isinstance(r, dict) else None
    if isinstance(d, dict): d = list(d.values())
    return [x for x in (d or []) if isinstance(x, dict)]

def f_zen_top(s, a, arg):
    w = zen_widget()
    return ("Zenarmor-dashboard: " + w)[:900] if w else "Zenarmor-dashboard niet beschikbaar."

def ov_zen2(c, since, facts):
    zs = ext.zen_services()
    st = "niet gevonden" if not zs else ("actief" if all(int(C.num(r.get("running"))) for r in zs) else "NIET actief")
    nz = C.getmeta(c, "zen_n") or "0"
    txt = C.getmeta(c, "zen_sum") or ("Nog geen Zenarmor-eventdata: installeer zenpush.py op de firewall of vul zen.json via zenprobe.py."
                                      if nz == "0" else "")
    w = zen_widget(); nd = len(zen_devices())
    if w: C.setmeta(c, "zen_widget", w)
    txt = (txt + (" Dashboard: " + C.clip(w, 600) if w else "") + (f" {nd} apparaten herkend door Zenarmor." if nd else "")).strip()
    return [C.F("ov:zenarmor", "laag", f"Zenarmor: service {st}, {nz} events (vervangt Suricata)", txt)]

def ov_config(c, since, facts):
    try: snap = json.loads(C.getmeta(c, "cfg_snap") or "{}")
    except Exception: snap = {}
    if not snap: return []
    pf = [v[1] for v in snap.get("portforward", {}).values()]
    return [C.F("ov:config", "laag", "Configuratie: " + ", ".join(f"{len(v)} {k}" for k, v in snap.items()),
                ("Port forwards: " + " | ".join(C.clip(p, 90) for p in pf[:6])) if pf else "Geen port forwards.")]


# ---------- tools voor chat, jacht en onderzoek ----------
def f_dnsq(s, a, arg):
    rows = C.rows_of(s.C.api("/api/unbound/overview/searchQueries"))
    if not rows: return "Unbound-querylog niet beschikbaar (query-logging uit?)."
    cl = str(a.get("client") or a.get("ip") or "").strip(); dom = str(a.get("domein") or a.get("zoek") or "").strip().lower()
    act = str(a.get("actie") or a.get("action") or "").lower()
    L = [x for x in rows if (not cl or str(x.get("client")) == cl) and (not dom or dom in str(x.get("domain", "")).lower())
         and (not act or qact(x) == act)]
    return dnsq_sum(L, len(rows)) if L else f"Geen queries die hierop passen (het log bevat de laatste {len(rows)} queries)."

def f_apparaat(s, a, arg):
    q = str(a.get("zoek") or a.get("ip") or a.get("mac") or arg or "").strip().lower()
    if not q or len(q) > 60: return "Geef een zoekterm (IP, MAC, hostnaam of fabrikant)."
    res = []
    for al in aliases():
        if q in f"{al['naam']} {al['waarde']} {al['beschrijving']}".lower(): res.append(f"alias: {al['waarde']} = {al['naam']} {al['beschrijving']}".strip())
    for x in s.leases:
        if q in " ".join(str(x.get(k, "")) for k in ("address", "hostname", "hwaddr")).lower():
            res.append(f"DHCP: {x.get('address')} {x.get('hostname') or '?'} {x.get('hwaddr') or ''}")
    for x in C.rows_of(s.C.api("/api/diagnostics/interface/getArp")):
        if q in " ".join(str(x.get(k, "")) for k in ("ip", "mac", "manufacturer", "hostname")).lower():
            res.append(f"ARP: {x.get('ip')} {x.get('mac')} {x.get('manufacturer') or '?'} op {x.get('intf_description') or x.get('intf')}")
    for x in zen_devices():
        blob = json.dumps(x, ensure_ascii=False, default=str)
        if q in blob.lower(): res.append("Zenarmor-apparaat: " + C.clip(blob, 200))
    for x in rows_all("/api/hostdiscovery/service/search"):
        if q in " ".join(str(x.get(k, "")) for k in ("ip_address", "ether_address", "organization_name", "interface_name")).lower():
            res.append(f"hostdiscovery: {x.get('ip_address')} {x.get('ether_address')} {x.get('organization_name') or '?'} op {x.get('interface_name')}, "
                       f"gezien {x.get('first_seen')} tot {x.get('last_seen')}")
    res = list(dict.fromkeys(res))
    return (f"{len(res)} treffers: " + " | ".join(res[:10]))[:900] if res else "Niets gevonden in aliassen, DHCP, ARP of hostdiscovery."

def f_zen(s, a, arg):
    try: h = max(1, min(48, int(float(a.get("uren", 3)))))
    except Exception: h = 3
    ev = zen_events(s.c, s.now - h * 3600)
    if not ev: return "Geen Zenarmor-eventdata (zenpush.py niet actief of zen.json leeg)."
    q = str(a.get("zoek") or arg or "").strip().lower()
    L = [e for e in ev if not q or q in " ".join(str(v) for v in e.values()).lower()]
    if a.get("dreiging"): L = [e for e in L if is_threat(e)]
    return f"Zenarmor ({h}u): " + zsum(L) if L else f"Geen Zenarmor-events voor '{q}' in de laatste {h}u ({len(ev)} events in totaal)."

def f_cs_status(s, a, arg):
    st = s.C.api("/api/crowdsec/service/status"); b = banned()
    bo = "; ".join(f"{x.get('name')} (geldig {x.get('valid')}, laatst {x.get('last_seen')})" for x in C.rows_of(qapi("/api/crowdsec/bouncers/search"))) or "geen"
    ma = "; ".join(f"{x.get('name')} (laatst {x.get('last_seen')})" for x in C.rows_of(qapi("/api/crowdsec/machines/search"))) or "geen"
    try: hub = json.loads(s.C.getmeta(s.c, "cs_hub") or "[]")
    except Exception: hub = []
    lapi = "bereikbaar" if "tok" in s.C._CS else ("niet ingesteld" if not cs_ok() else "niet bereikbaar")
    return (f"Service: {(st or {}).get('status') if isinstance(st, dict) else '?'}; LAPI {lapi}; blocklist {dict.__len__(b)} IP's + {len(b.nets)} bereiken; "
            f"lokale beslissingen {len(C.rows_of(qapi('/api/crowdsec/decisions/search')))}; bouncers: {bo}; agents: {ma}; hub: {'; '.join(hub)}")[:900]

def f_fwalias(s, a, arg):
    n = str(a.get("naam") or arg or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_]{1,64}", n): return "Geef de naam van een OPNsense-alias (bv. crowdsec_blocklists of AI_Blocklist)."
    L = [x for x in alias_entries(n) if x]
    ip = str(a.get("ip") or "").strip()
    if ip:
        try: a_ = ipaddress.ip_address(ip)
        except ValueError: return "Ongeldig IP."
        hit = any(x == ip or ("/" in x and a_ in ipaddress.ip_network(x, strict=False)) for x in L if re.fullmatch(r"[\d.:/a-fA-F]+", x))
        return f"{ip} staat {'WEL' if hit else 'niet'} in alias {n} ({len(L)} items)."
    return f"Alias {n}: {len(L)} items" + (": " + ", ".join(L[:20]) if L else " (leeg of bestaat niet).")

def f_config(s, a, arg):
    try: snap = json.loads(s.C.getmeta(s.c, "cfg_snap") or "{}"); log = json.loads(s.C.getmeta(s.c, "cfg_log") or "[]")
    except Exception: snap, log = {}, []
    if not snap: return "Nog geen configuratie-snapshot (volgt na de volgende run)."
    pf = [v[1] for v in snap.get("portforward", {}).values()]
    us = [v[1] for v in snap.get("gebruiker", {}).values()]
    return (", ".join(f"{len(v)} {k}" for k, v in snap.items()) + ". Port forwards: " + (" | ".join(C.clip(p, 100) for p in pf[:5]) or "geen")
            + ". Gebruikers: " + (" | ".join(C.clip(u, 60) for u in us[:6])) + ". Recente wijzigingen: " + (" || ".join(log[-4:]) or "geen"))[:900]

def f_certs(s, a, arg):
    L = sorted(cert_list(), key=lambda t: t[3])
    if not L: return "Geen certificaten gevonden (of geen leesrechten op System: Trust)."
    return f"{len(L)} certificaten: " + "; ".join(f"{k} '{n}' tot {time.strftime('%d/%m/%Y', time.localtime(e))}" for k, n, _, e in L[:12])

def f_aliassen(s, a, arg):
    q = str(a.get("zoek") or arg or "").strip().lower()
    L = [x for x in aliases() if not q or q in f"{x['naam']} {x['waarde']} {x['beschrijving']}".lower()]
    if not L: return "Geen aliassen gevonden." + (" De beheerder kan ze toevoegen via 🏷️ Aliassen." if not q else "")
    return (f"{len(L)} aliassen: " + " | ".join(f"{x['waarde']} = {x['naam']}" + (f" ({x['beschrijving']})" if x["beschrijving"] else "") for x in L[:25]))[:900]

def t_zenarmor(s, ip):
    ev = zen_events(s.c, s.now - 24 * 3600)
    if not ev: return "Nog geen Zenarmor-eventdata beschikbaar (zenpush.py/zen.json); dit is GEEN bewijs van onschuld."
    L = [e for e in ev if ip in (e["src"], e["dst"])]
    if not L: return f"Geen Zenarmor-events voor dit IP in de laatste 24u ({len(ev)} events in totaal)."
    thr = [e for e in L if is_threat(e)]
    return f"Zenarmor 24u: {zsum(L)}" + (f"; {len(thr)} dreigingsevents" if thr else "; geen dreigingsevents")

HELP6 = ('\nEXTRA TOOLS (ext6):\n'
    'dnsq {"client":"ip","domein":"..","actie":"block|pass"}: Unbound-querylog (laatste ~1000 queries): wie vraagt wat, wat wordt geblokkeerd en door welke lijst\n'
    'apparaat {"zoek":"ip, mac, hostnaam of fabrikant"}: apparaat opzoeken in aliassen, DHCP, ARP en hostdiscovery\n'
    'zen {"zoek":"ip/app/categorie","uren":3,"dreiging":false}: Zenarmor-events (verbindingen, blokkades, dreigingen)\n'
    'cs_status {}: CrowdSec: service, LAPI, bouncers, agents, collecties, grootte van de blocklist\n'
    'fwalias {"naam":"crowdsec_blocklists","ip":"optioneel"}: inhoud van een OPNsense-alias of controle of een IP erin staat\n'
    'config {}: aantallen regels, port forwards, gebruikers en recente configuratiewijzigingen\n'
    'certs {}: certificaten en vervaldatums\n'
    'zen_top {}: Zenarmor-dashboard: top blokkades, apps, webcategorieen en lokale hosts\n'
    'aliassen {"zoek":".."}: namen die de beheerder gaf aan IP\'s, subnetten en VLAN\'s\n'
    'Suricata staat uit en is vervangen door Zenarmor: ids/suricata zoeken nu in Zenarmor. crowdsec(ip) en fw-resultaten tonen of een IP op de CrowdSec-blocklist staat.\n')


# ---------- CrowdSec-ban als fix (Zenarmor -> CrowdSec) ----------
def cs_ban(ip, reason):
    url = E("CS_URL", "").rstrip("/")
    C.cs_get("/v1/alerts", {"limit": 1})
    if "tok" not in C._CS: return "FOUT: CrowdSec LAPI niet bereikbaar (CS_URL/CS_MACHINE/CS_PASSWORD)."
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = [{"scenario": f"aiverslag: {reason}", "scenario_hash": "", "scenario_version": "", "message": f"aiverslag ban {ip} ({reason})"[:200],
             "events_count": 1, "events": [], "start_at": now, "stop_at": now, "capacity": 0, "leakspeed": "0", "simulated": False,
             "source": {"scope": "Ip", "value": ip, "ip": ip},
             "decisions": [{"duration": CS_BAN_DUR, "origin": "cscli", "scenario": f"aiverslag: {reason}"[:100], "scope": "Ip", "type": "ban", "value": ip}]}]
    r = requests.post(url + "/v1/alerts", json=body, headers={"Authorization": "Bearer " + C._CS["tok"]}, timeout=30)
    _BAN["v"] = None
    return f"HTTP {r.status_code}: {r.text[:300]}"


# ---------- installatie ----------
def install(mod):
    global C, ext, I, chat
    if C is not None: return
    C = mod
    import ext as _ext, investigate as _I, chat as _chat, fixes, triage  # noqa: F401
    ext, I, chat = _ext, _I, _chat

    # categorieen: Suricata (ids) weg, Configuratie erbij
    new = {}
    for k, v in C.CATS.items():
        if k == "ids": continue
        new[k] = v
        if k == "updates": new["config"] = "Configuratie & toegang"
    if "config" not in new: new["config"] = "Configuratie & toegang"
    C.CATS.clear(); C.CATS.update(new)

    odb = C.db
    def db():
        c = odb()
        if _schema_eenmaal("ext6"):          # ext40: één keer per proces i.p.v. bij elke verbinding
            c.executescript("""CREATE TABLE IF NOT EXISTS aliassen(id INTEGER PRIMARY KEY, naam TEXT, waarde TEXT, soort TEXT, beschrijving TEXT, ts INTEGER);
              CREATE TABLE IF NOT EXISTS zen_push(id INTEGER PRIMARY KEY, ts INTEGER, data TEXT);
              CREATE TABLE IF NOT EXISTS f_ids(id INTEGER PRIMARY KEY, key TEXT UNIQUE, titel TEXT);""")
        return c
    C.db = db

    # Suricata-API uitschakelen: alle /api/ids/-calls geven een lege lijst
    oraw = C._api_raw
    C._api_raw = lambda path, body=None: [] if str(path).startswith("/api/ids/") else oraw(path, body)

    C.LOG_MODULES = LOGMODS or C.LOG_MODULES
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    ext.cs_banned = banned

    C.COLL.pop("ids", None)
    C.COLL["crowdsec"] = chain(C.COLL["crowdsec"], col_cs_more, col_cs_link)
    C.COLL["zenarmor"] = C._wrap("zenarmor", col_zen2)
    C.COLL["config"] = C._wrap("config", chain(lambda c, s: [], col_config, col_certs))
    C.COLL["systeem"] = chain(C.COLL["systeem"], col_sys_more)
    C.COLL["netwerk"] = chain(C.COLL["netwerk"], col_net_more)
    C.COLL["dns"] = chain(C.COLL["dns"], col_dnsq)
    C.OV["crowdsec"] = ov_cs; C.OV["zenarmor"] = ov_zen2; C.OV["config"] = ov_config; C.OV.pop("ids", None)

    # aliassen in elke prompt en in alle feiten/tool-uitvoer
    oF = C.F
    C.F = lambda key, sev, titel, feiten, n=1, fix=None, actie=None: oF(key, sev, annotate(titel), annotate(feiten), n, fix, actie)
    onotes = I.notes
    I.notes = lambda c: onotes(c) + " Suricata is bewust uitgeschakeld; Zenarmor doet de L7/IPS-inspectie. " + alias_txt()
    oab = C.analyse_batch
    def analyse_batch(cat, facts, existing):
        old = C._L["t"]; C._L["t"] = alias_txt() + old
        try: return oab(cat, facts, existing)
        finally: C._L["t"] = old
    C.analyse_batch = analyse_batch

    # tools
    ocall = chat.call
    chat.call = lambda s, name, a: annotate(ocall(s, name, a))
    chat.LOGMODS = ALL_LOGMODS
    chat.FUNCS.update({"dnsq": f_dnsq, "apparaat": f_apparaat, "zen": f_zen, "cs_status": f_cs_status, "fwalias": f_fwalias,
                       "config": f_config, "certs": f_certs, "aliassen": f_aliassen, "zen_top": f_zen_top,
                       "ids": lambda s, a, arg: f_zen(s, {"zoek": a.get("zoek") or arg, "uren": 3}, arg)})
    chat.SQL_BASE.add("aliassen")
    chat.HELP = (chat.HELP
        .replace('ids {"zoek":"..."}: Suricata-alerts (zoekterm optioneel)', 'ids {"zoek":"..."}: Suricata staat uit, zoekt in Zenarmor-events')
        .replace('suricata {"ip":"..."}: Suricata-alerts voor een IP', 'suricata {"ip":"..."}: Suricata staat uit, toont Zenarmor-events voor een IP')
        .replace('"module":"system|audit|resolver|filter|routing|dhcpd|ntpd|configd"', '"module":"' + "|".join(ALL_LOGMODS) + '"')) + HELP6
    I.Ctx.t_zenarmor = t_zenarmor
    I.Ctx.t_suricata = lambda s, ip: "Suricata staat uit (vervangen door Zenarmor). " + t_zenarmor(s, ip)
    ocs = I.Ctx.t_crowdsec
    def t_crowdsec(s, ip):
        r = ocs(s, ip)
        if "tok" not in C._CS:
            al = [x for x in C.rows_of(qapi("/api/crowdsec/alerts/search")) if ip in IPRE.findall(str(x.get("value", "")))]
            if al: r += f" Via de OPNsense-plugin: {len(al)} alerts, scenario's {C.top(Counter(str(x.get('reason')) for x in al), 3)}."
        return r
    I.Ctx.t_crowdsec = t_crowdsec
    otdns = I.Ctx.t_dns
    def t_dns(s, arg):
        rows = C.rows_of(s.C.api("/api/unbound/overview/searchQueries"))
        hit = [x for x in rows if arg == str(x.get("client")) or arg in str(x.get("domain", "")).lower()]
        return "Unbound-querylog: " + dnsq_sum(hit, len(rows)) if hit else otdns(s, arg)
    I.Ctx.t_dns = t_dns

    # chatcommando:  alias: 192.168.1.5 = NAS, Synology voor backups
    orun = chat.run
    def run(Cm, question, history, push):
        m = re.match(r"^\s*alias\s*[:,]?\s*(\S+)\s*=\s*(.+)$", question, re.I | re.S)
        if not m: return orun(Cm, question, history, push)
        naam, _, besch = m.group(2).partition(",")
        try:
            a = validate({"naam": naam, "waarde": m.group(1), "beschrijving": besch}); alias_save(a)
        except (ValueError, LookupError) as ex: return str(ex)
        return f"Alias opgeslagen: {a['waarde']} = {a['naam']} ({a['soort']}). De AI gebruikt deze naam vanaf nu overal."
    chat.run = run

    # fix-type cs_ban (Zenarmor-dreiging -> CrowdSec-ban)
    oc, op, od, oe = fixes.clean, fixes.plan, fixes.describe, fixes.execute
    def clean(fix, ctx, services):
        if isinstance(fix, dict) and fix.get("type") == "cs_ban":
            r = oc({"type": "block_ip", "param": fix.get("param")}, ctx, services)
            return {"type": "cs_ban", "param": r["param"]} if (r and cs_ok()) else r
        return oc(fix, ctx, services)
    def plan(fix): return ("POST", "/v1/alerts", {"ip": fix["param"]}) if fix.get("type") == "cs_ban" else op(fix)
    def describe(fix, base):
        if fix.get("type") != "cs_ban": return od(fix, base)
        return {"call": {"method": "POST", "url": E("CS_URL", "").rstrip("/") + "/v1/alerts",
                         "body": {"type": "ban", "scope": "Ip", "value": fix["param"], "duration": CS_BAN_DUR, "origin": "cscli"}},
                "curl": f"cscli decisions add --ip {fix['param']} --duration {CS_BAN_DUR} --reason aiverslag",
                "note": f"Zet een CrowdSec-ban van {CS_BAN_DUR} via de LAPI (machine '{E('CS_MACHINE', '')}'). De firewall-bouncer past hem toe en hij staat in cscli decisions list."}
    def execute(fix, base, auth):
        return cs_ban(fix["param"], "zenarmor-dreiging") if fix.get("type") == "cs_ban" else oe(fix, base, auth)
    fixes.clean, fixes.plan, fixes.describe, fixes.execute = clean, plan, describe, execute


def routes(app, guard):
    from fastapi import Request, HTTPException
    m = sys.modules.get("app") or sys.modules.get("__main__")
    try: m.SOORT["cs_ban"] = f"IP bannen via CrowdSec ({CS_BAN_DUR})"
    except Exception: pass

    @app.get("/api/aliassen")
    def alias_get(): return aliases(fresh=True)

    @app.get("/api/aliassen/voorstellen")
    def alias_suggest():
        try: return suggest()
        except Exception: return []

    @app.post("/api/aliassen")
    async def alias_post(r: Request):
        guard(r)
        try: b = await r.json()
        except Exception: raise HTTPException(400, "Ongeldige JSON")
        if not isinstance(b, dict): raise HTTPException(400, "Ongeldige JSON")
        try:
            a = validate(b)
            i = int(b["id"]) if str(b.get("id") or "").isdigit() else None
            i = alias_save(a, i)
        except ValueError as ex: raise HTTPException(409 if "bestaat al" in str(ex) else 400, str(ex))
        except LookupError as ex: raise HTTPException(404, str(ex))
        return {"ok": True, "id": i, **a}

    @app.post("/api/aliassen/{i}/delete")
    def alias_delete(i: int, r: Request):
        guard(r); alias_del(i); return {"ok": True}


def _schema_eenmaal(naam):
    """ext40: True de eerste keer per proces (en per databank) — de extra tabellen hoeven niet bij elke verbinding opnieuw."""
    try:
        import os
        from kern import db as _kdb               # (niet 'import collect': als collect.py __main__ is, laadt dat alles een tweede keer)
        return _kdb.eerste_keer(("schema", naam, os.path.abspath(os.environ.get("DB", "/opt/aiverslag/verslag2.db"))))
    except Exception:
        return True
