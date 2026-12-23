# ext10: betere detectie van verdacht gedrag (regels zonder AI-kost; de AI onderzoekt wat ze vinden).
#  Detectors (elke run, op data die al opgehaald is: firewalllog, Unbound-querylog, Zenarmor, logs):
#   1. DNS-omzeiling: apparaat gebruikt DoH/DoT of externe DNS en ontwijkt zo je blocklist
#   2. laterale beweging: intern apparaat probeert veel andere interne apparaten / beheerpoorten, ook over VLAN's heen
#   3. DNS-tunnel: veel unieke, lange subdomeinen of TXT-queries naar een domein (data-uitlek of C2)
#   4. DNS-beaconing: domein dat met een vast ritme opgevraagd wordt (malware die 'naar huis belt')
#   5. nieuwe domeinen: een gekend apparaat vraagt plots veel domeinen die het nooit eerder vroeg
#   6. nachtactiviteit: een gekend apparaat is actief op een uur waarop het nooit actief was
#   7. mislukte logins: brute force op de firewall-GUI/SSH, vooral vanaf een intern apparaat
#   8. uitlek-volume: veel meer upload dan normaal (alleen als Zenarmor byte-tellers meestuurt)
#  Resultaat: items in de nieuwe categorie 'Gedrag & afwijkingen' en aanwijzingen voor de AI-jacht.
# Laden:  onderaan collect.py (na ext9):  import ext10; ext10.install(sys.modules[__name__])
import os, re, json, time, math, statistics, ipaddress, collections
from kern import getal_uit

E = os.environ.get
C = I = hunt = ext6 = None
Counter, defaultdict = collections.Counter, collections.defaultdict
LEADS = {"ts": 0, "v": []}

DOH = {x.strip() for x in E("DOH_IPS", "1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,208.67.222.222,208.67.220.220,"
       "94.140.14.14,94.140.15.15,45.90.28.0,45.90.30.0,185.228.168.168,76.76.2.0,76.76.10.0,194.242.2.2,86.54.11.1").split(",") if x.strip()}
OWN_DNS = {x.strip() for x in E("OWN_DNS", "").split(",") if x.strip()}
LAT_PORTS = {22, 23, 135, 139, 445, 3389, 5900, 5985, 5986, 2375, 6379, 9200}
LAT_MIN = getal_uit("LAT_MIN_DST", 10)
TUN_SUB = getal_uit("DNS_TUNNEL_SUBS", 30)
NEWDOM_MIN = getal_uit("NEWDOM_MIN", 25)
NIGHT_MIN = getal_uit("NIGHT_MIN_CONN", 30)
AUTH_MIN = getal_uit("AUTH_FAIL_MIN", 5)
LEARN_D = getal_uit("GEDRAG_LEER_DAGEN", 3)
COMMON_DOM = re.compile(E("BEACON_SKIP", r"(apple|icloud|google|gstatic|googleapis|microsoft|windows|msftncsi|msedge|azure|office|"
                          r"amazonaws|cloudflare|akamai|ntp|time|pool\.ntp|spotify|netflix|plex|whatsapp|facebook|fbcdn|"
                          r"ubuntu|debian|arpa|local|lan|home|in-addr|ip6|connectivity|samsung|xiaomi|tuya|meross|sonos|steam)"), re.I)
AUTHRE = re.compile(r"authentication (failure|error)|failed (login|password)|invalid user|login failed|auth.*fail|webgui.*fail", re.I)
SEVW = {"hoog": 3, "midden": 2, "laag": 1}


def priv(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False
def pub(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False
def net24(ip):
    try: return str(ipaddress.ip_network(f"{ip}/24", strict=False))
    except ValueError: return ip
def entropy(t):
    n = len(t); return -sum(v / n * math.log2(v / n) for v in Counter(t).values()) if n else 0.0
def base_dom(d):
    p = d.rstrip(".").lower().split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in ("co", "com", "net", "org", "ac", "gov", "be"): return ".".join(p[-3:])
    return ".".join(p[-2:])
def ts_of(e):
    for k in ("__timestamp__", "timestamp", "time"):
        v = e.get(k)
        if v is None: continue
        try: f = float(v); return f / 1000 if f > 1e12 else f
        except (TypeError, ValueError): pass
        try: return ext6.pts(v)
        except Exception: pass
    return None
def known_since(c, ip, kind):
    """Sinds wanneer leert ext10 dit soort gedrag van dit apparaat (voorkomt vals alarm de eerste dagen)."""
    r = c.execute("SELECT MIN(first_ts) FROM ent_seen WHERE ent=? AND kind=?", (ip, kind)).fetchone()
    return r[0] if r and r[0] else None
def seen(c, ip, kind, val, now):
    """True als (ip,kind,val) al gekend was; registreert het meteen."""
    r = c.execute("SELECT 1 FROM ent_seen WHERE ent=? AND kind=? AND val=?", (ip, kind, val)).fetchone()
    c.execute("INSERT INTO ent_seen VALUES(?,?,?,?,?) ON CONFLICT(ent,kind,val) DO UPDATE SET last_ts=excluded.last_ts", (ip, kind, val, now, now))
    return bool(r)
def lead(key, titel, ent, score, feiten, pre): return hunt.L(key, titel, ent, score, feiten, pre)


def detect(c, since):
    now = int(time.time()); facts, leads = [], []
    fw = [e for e in C.rows_of(C.api(f"/api/diagnostics/firewall/log?limit={C.LOG_LIMIT}")) if C.recent(e, since)]
    dq = [x for x in C.rows_of(C.api("/api/unbound/overview/searchQueries")) if C.recent(x, since)]
    ign = lambda ip: I.ignored(ip) or I.skipip(ip)

    # 1. DNS-omzeiling
    byp = defaultdict(Counter)
    for e in fw:
        s, d, p = str(e.get("src", "")), str(e.get("dst", "")), int(C.num(e.get("dstport")))
        if e.get("action") != "pass" or not priv(s) or ign(s) or not pub(d) or d in OWN_DNS: continue
        if p == 853: byp[s][f"DoT {d}"] += 1
        elif p == 53: byp[s][f"DNS {d}"] += 1
        elif p == 443 and d in DOH: byp[s][f"DoH {d}"] += 1
    for s, cn in byp.items():
        n = sum(cn.values())
        if n < 3: continue
        facts.append(C.F(f"gedrag:dnsbypass:{s}", "midden", f"{s} omzeilt je DNS (DoH/DoT/extern)",
                         f"{n} toegelaten verbindingen naar externe DNS-diensten: {C.top(cn, 4)}. Zo ontwijkt het apparaat Unbound en je blocklist; "
                         "dat doen browsers met 'secure DNS', sommige apps en malware.", n,
                         actie="Blokkeer uitgaand TCP/UDP 853 en externe poort 53 behalve voor de firewall, of zet DoH uit in de browser van dit apparaat."))
        leads.append(lead(f"jacht:dnsbypass:{s}", f"{s} omzeilt de lokale DNS", s, 50, f"Verbindingen naar externe DNS: {C.top(cn, 4)}.", hunt.pre_int(s)))

    # 2. laterale beweging
    lat3 = defaultdict(lambda: {"dst": set(), "nets": set(), "ports": Counter(), "pass": 0})
    for e in fw:
        s, d = str(e.get("src", "")), str(e.get("dst", ""))
        if not (priv(s) and priv(d)) or s == d or ign(s) or ign(d): continue
        p = int(C.num(e.get("dstport")))
        x = lat3[s, max(0, int((now - (C.tijd_van(e) or now)) // C.VENSTER_S))]      # per 3 uur: na een stilstand haalt een run tot 24 uur in
        if p in LAT_PORTS or net24(s) != net24(d):
            x["dst"].add(d); x["nets"].add(net24(d)); x["ports"][p] += 1; x["pass"] += e.get("action") == "pass"
    lat = {}
    for (s, _), x in lat3.items():
        if s not in lat or len(x["dst"]) > len(lat[s]["dst"]): lat[s] = x
    try:                                           # 12/2026: eigen beheertoestellen (V3_BEHEER, deze server) scannen bewust intern
        from v3 import beheer as _bh
        _B = _bh.Beheer(None)
    except Exception:
        _B = None
    for s, x in lat.items():
        if _B is not None and (_B.mag(s, "lateraal") or _B.mag(s, "scan_intern")): continue
        risky = sum(n for p, n in x["ports"].items() if p in LAT_PORTS)
        if len(x["dst"]) < LAT_MIN and not (risky >= 10 and len(x["dst"]) >= 3): continue
        sev = "hoog" if (risky >= 10 and len(x["dst"]) >= 5) or len(x["dst"]) >= 25 else "midden"
        facts.append(C.F(f"gedrag:lateraal:{s}", sev, f"{s} probeert {len(x['dst'])} andere interne apparaten",
                         f"Naar {len(x['dst'])} interne adressen in {len(x['nets'])} netwerken; poorten {C.top(x['ports'], 6)}; {x['pass']} toegelaten. "
                         "Een apparaat dat intern rondscant is een klassiek teken van besmetting (of een netwerkscanner/NAS-discovery).", len(x["dst"]),
                         actie="Herken je dit apparaat (scanner, NAS, Home Assistant)? Zo niet: isoleer het in een eigen VLAN en onderzoek het."))
        leads.append(lead(f"jacht:lateraal:{s}", f"Interne scan vanaf {s}", s, 75 if sev == "hoog" else 60,
                          f"{len(x['dst'])} interne doelen, poorten {C.top(x['ports'], 5)}.", hunt.pre_int(s)))

    # 3-5. DNS: tunnel, beaconing, nieuwe domeinen
    per = defaultdict(lambda: defaultdict(lambda: {"subs": set(), "txt": 0, "t": [], "len": 0, "n": 0}))
    for x in dq:
        cl = str(x.get("client") or ""); dom = str(x.get("domain") or "").rstrip(".").lower()
        if not cl or not dom or ign(cl): continue
        b = base_dom(dom); y = per[cl][b]; y["n"] += 1
        sub = dom[: -len(b)].rstrip(".")
        if sub: y["subs"].add(sub); y["len"] += len(sub)
        if str(x.get("type", "")).upper() in ("TXT", "16", "NULL", "10"): y["txt"] += 1
        t = ext6.pts(x.get("time"))
        if t: y["t"].append(t)
    for cl, doms in per.items():
        ks = known_since(c, cl, "dom"); veteran = ks and ks < now - LEARN_D * 86400
        newd = []
        for b, y in doms.items():
            avg = y["len"] / max(1, len(y["subs"]))
            if (len(y["subs"]) >= TUN_SUB and avg >= 20) or y["txt"] >= 20:
                rnd = sum(1 for s_ in y["subs"] if entropy(s_.split(".")[0]) >= 3.5)
                sev = "hoog" if rnd >= 10 or y["txt"] >= 50 else "midden"
                facts.append(C.F(f"gedrag:dnstunnel:{cl}:{b}", sev, f"{cl}: mogelijke DNS-tunnel naar {b}",
                                 f"{len(y['subs'])} unieke subdomeinen (gem. {avg:.0f} tekens, {rnd} willekeurig ogend), {y['txt']} TXT-queries, {y['n']} queries. "
                                 "Zo kan data via DNS naar buiten gesmokkeld worden. Sommige diensten (antivirus, CDN's) doen dit ook legitiem.", y["n"]))
                leads.append(lead(f"jacht:dnstunnel:{cl}:{b}", f"DNS-tunnel? {cl} -> {b}", cl, 70, f"{len(y['subs'])} unieke subdomeinen naar {b}.",
                                  hunt.pre_int(cl)[:3] + [("dnsq", {"client": cl, "domein": b})]))
            ts = sorted(y["t"])
            if len(ts) >= 8 and not COMMON_DOM.search(b):
                df = [q - p for p, q in zip(ts, ts[1:]) if q - p > 1]
                if len(df) >= 6:
                    m = statistics.mean(df)
                    if m >= 30 and statistics.pstdev(df) / m < 0.2:
                        leads.append(lead(f"jacht:dnsbeacon:{cl}:{b}", f"{cl} vraagt {b} met vast ritme (~{m:.0f}s)", cl, 55,
                                          f"{len(ts)} queries naar {b} om de ~{m:.0f} seconden. Vast ritme kan wijzen op malware die naar huis belt.",
                                          hunt.pre_int(cl)[:3] + [("dnsq", {"client": cl, "domein": b})]))
            if not seen(c, cl, "dom", b, now): newd.append(b)
        if veteran and len(newd) >= NEWDOM_MIN:
            leads.append(lead(f"jacht:nieuwdom:{cl}", f"{cl} vraagt {len(newd)} nieuwe domeinen", cl, 50,
                              f"Een gekend apparaat (sinds {time.strftime('%d/%m', time.localtime(ks))}) vroeg {len(newd)} domeinen die het nooit eerder vroeg, "
                              f"o.a. {', '.join(newd[:6])}.", hunt.pre_int(cl)[:3] + [("dnsq", {"client": cl})]))

    # 6. nachtactiviteit
    hrs = defaultdict(Counter)
    for e in fw:
        s = str(e.get("src", ""))
        if priv(s) and not ign(s) and pub(str(e.get("dst", ""))):
            t = ts_of(e)
            if t: hrs[s][time.localtime(t).tm_hour] += 1
    for s, cn in hrs.items():
        ks = known_since(c, s, "uur"); veteran = ks and ks < now - 7 * 86400
        for h, n in cn.items():
            new = not seen(c, s, "uur", str(h), now)
            if new and veteran and n >= NIGHT_MIN and (h < 6 or h >= 23):
                leads.append(lead(f"jacht:nacht:{s}:{h}", f"{s} actief om {h}u (nooit eerder)", s, 50,
                                  f"{n} uitgaande verbindingen om {h}u; dit apparaat was op dat uur nog nooit actief.", hunt.pre_int(s)))

    # 7. mislukte logins
    fails = defaultdict(lambda: {"n": 0, "smp": ""})
    for mod in ("audit", "lighttpd", "system"):
        rows = C.rows_of(C.api(f"/api/diagnostics/log/core/{mod}", {"current": 1, "rowCount": 500, "searchPhrase": ""}))
        for x in rows:
            if not C.recent(x, since): continue
            line = str(x.get("line") or x.get("message") or "")
            if not AUTHRE.search(line): continue
            for ip in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)", line):
                fails[ip]["n"] += 1; fails[ip]["smp"] = line[:160]
    for ip, f in fails.items():
        if f["n"] < AUTH_MIN: continue
        intern = priv(ip)
        facts.append(C.F(f"gedrag:login:{ip}", "hoog" if intern or f["n"] >= 20 else "midden",
                         f"{f['n']} mislukte logins op de firewall vanaf {ip}",
                         f"{'Intern apparaat' if intern else 'Extern adres'} {ip}. Voorbeeld: {f['smp']}", f["n"],
                         actie=("Ben jij dit niet (vergeten wachtwoord, oude app)? Dan probeert iets op je netwerk in te breken: onderzoek dit apparaat."
                                if intern else "De beheerinterface zou niet van buiten bereikbaar mogen zijn: controleer je WAN-regels en port forwards.")))
        if intern: leads.append(lead(f"jacht:login:{ip}", f"Brute force vanaf intern {ip}", ip, 80, f"{f['n']} mislukte logins.", hunt.pre_int(ip)))

    # 8. upload-volume via Zenarmor (als bytes meegestuurd worden)
    try: rows = c.execute("SELECT data FROM zen_push WHERE ts>=? ORDER BY id DESC LIMIT 150", (int(since),)).fetchall()
    except Exception: rows = []
    up = Counter()
    for r in rows:
        try: j = json.loads(r[0])
        except Exception: continue
        for x in (j.get("rows") if isinstance(j, dict) else None) or []:
            if not isinstance(x, dict): continue
            s = str(x.get("src_ip") or x.get("ip_src_saddr") or x.get("src") or "")
            if not priv(s): continue
            for k, v in x.items():
                if re.search(r"(src|orig|out|up|sent|tx).*bytes|bytes.*(out|sent|tx|up)", str(k), re.I):
                    try: up[s] += float(v)
                    except (TypeError, ValueError): pass
    hrs_ = max(0.5, (now - since) / 3600)
    for s, b in up.items():
        mb = b / 1e6 / hrs_; m = f"gedrag:up:{s}"
        prev = [r[0] for r in c.execute("SELECT value FROM stats WHERE metric=? ORDER BY ts DESC LIMIT 48", (m,))]
        c.execute("INSERT INTO stats VALUES(?,?,?)", (m, now, mb))
        if len(prev) >= 6:
            med = statistics.median(prev)
            if mb >= 200 and mb > 5 * max(med, 10):
                facts.append(C.F(f"gedrag:upload:{s}", "midden", f"{s} uploadt {mb:.0f} MB/u (normaal ~{med:.0f})",
                                 "Veel meer upload dan normaal kan een back-up of cloud-sync zijn, maar ook data die naar buiten gaat.", int(mb)))
                leads.append(lead(f"jacht:upload:{s}", f"Upload-piek {s}", s, 60, f"{mb:.0f} MB/u tegenover ~{med:.0f} normaal.", hunt.pre_int(s)))
    c.commit()
    LEADS.update(ts=now, v=leads)
    C.setmeta(c, "gedrag_stats", json.dumps({"feiten": len(facts), "aanwijzingen": len(leads)}))
    return facts


def install(mod):
    global C, I, hunt, ext6
    if C is not None: return
    C = mod
    import investigate as _I, hunt as _h, ext6 as _6, chat
    I, hunt, ext6 = _I, _h, _6
    new = {}
    for k, v in C.CATS.items():
        new[k] = v
        if k == "dns": new["gedrag"] = "Gedrag & afwijkingen"
    if "gedrag" not in new: new["gedrag"] = "Gedrag & afwijkingen"
    C.CATS.clear(); C.CATS.update(new)
    C.COLL["gedrag"] = C._wrap("gedrag", detect)
    import triage  # noqa: F401
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    # aanwijzingen voor de AI-jacht (de AI onderzoekt ze met tools en geeft een oordeel)
    ol = hunt.leads
    def leads(s, now):
        base = ol(s, now)
        extra = LEADS["v"] if now - LEADS["ts"] < 3 * 3600 else []
        have = {l["key"] for l in base}
        return base + [l for l in extra if l["key"] not in have]
    hunt.leads = leads
    chat.SQL_BASE.add("ent_seen")
    chat.HELP += ("Categorie 'gedrag' bevat afwijkingen: DNS-omzeiling (DoH/DoT), interne scans (lateraal), DNS-tunnels, "
                  "mislukte logins en upload-pieken. Bij zulke items: controleer met fw {src}, dnsq {client} en apparaat {zoek}.\n")
