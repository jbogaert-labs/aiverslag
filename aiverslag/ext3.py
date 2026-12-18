# ext3: DNS-querylog per apparaat, Zenarmor via status/widget, blootstelling, CrowdSec-top, endpoint-catalogus, veiligheidsfilter
import os, re, json, time, math, collections

HERE = os.path.dirname(os.path.abspath(__file__))
C = X = X2 = I = None
SENS = re.compile(r"^/api/(trust|auth|core/firmware|core/backup|openvpn/export)|password|secret|backup|apikey|private", re.I)
TAG = re.compile(r"<[^>]+>")
RISK = {22, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8006, 9200, 27017}

def txt(x): return TAG.sub("", str(x if x is not None else "")).strip()
def ent(t):
    n = len(t)
    return -sum(v / n * math.log2(v / n) for v in collections.Counter(t).values()) if n else 0.0

# ---------- DNS-querylog ----------
def dnsq_rows(n=5000):
    for k in (n, 1000):
        rows = C.rows_of(X2.qapi("/api/unbound/overview/searchQueries", {"current": 1, "rowCount": k, "searchPhrase": ""}))
        if rows: return rows
    return []

def is_blk(x):
    return bool(x.get("blocklist")) or bool(re.search(r"block|drop|refus", str(x.get("action", "")), re.I))

def col_dnsq(c, since):
    rows = [x for x in dnsq_rows() if C.recent(x, since)]
    if len(rows) < 20: return []
    per = collections.defaultdict(lambda: {"n": 0, "blk": 0, "nx": 0, "tun": 0, "dom": collections.Counter(), "bd": collections.Counter(), "dga": set()})
    for x in rows:
        cl = str(x.get("client") or "?"); dom = str(x.get("domain") or "").rstrip(".").lower()
        d = per[cl]; d["n"] += 1; d["dom"][dom] += 1
        if is_blk(x): d["blk"] += 1; d["bd"][dom] += 1
        if "NXDOMAIN" in str(x.get("rcode", "")).upper(): d["nx"] += 1
        if str(x.get("type", "")).upper() in ("TXT", "NULL", "ANY"): d["tun"] += 1
        lab = dom.split(".")[0]
        if len(lab) >= 14 and ent(lab) >= 3.4 and re.search(r"\d", lab): d["dga"].add(dom)
    out = []
    for cl, d in per.items():
        if C.skipip(cl): continue
        n = d["n"]
        if d["nx"] >= 50 and d["nx"] / n >= 0.4:
            out.append(C.F(f"dnsq:nx:{cl}", "midden" if d["nx"] >= 150 else "laag", f"{cl}: {d['nx']} van {n} DNS-opzoekingen mislukt (NXDOMAIN)",
                           f"Meest gevraagd: {C.top(d['dom'], 4)}. Veel NXDOMAIN wijst op kapotte software, een verkeerde zoeklijst of malware die domeinen genereert.", d["nx"]))
        if d["tun"] >= 30 and d["tun"] / n >= 0.2:
            out.append(C.F(f"dnsq:tun:{cl}", "midden", f"{cl}: mogelijke DNS-tunneling ({d['tun']} TXT/NULL/ANY-queries)",
                           f"{d['tun']} van {n} queries zijn TXT/NULL/ANY. Meest gevraagd: {C.top(d['dom'], 3)}.", d["tun"]))
        if len(d["dga"]) >= 3:
            out.append(C.F(f"dnsq:dga:{cl}", "midden", f"{cl}: {len(d['dga'])} willekeurig ogende domeinnamen",
                           "Voorbeelden: " + ", ".join(sorted(d["dga"])[:4]) + ".", len(d["dga"])))
        if d["blk"] >= 30:
            out.append(C.F(f"dnsq:blk:{cl}", "laag", f"{cl}: {d['blk']} DNS-queries geblokkeerd door de blocklist",
                           f"Top geblokkeerd: {C.top(d['bd'], 4)}.", d["blk"]))
    top = sorted(per.items(), key=lambda kv: -kv[1]["n"])[:5]
    out.append(C.F("ov:dnsclients", "laag", f"DNS-querylog: {len(rows)} queries van {len(per)} apparaten",
                   " | ".join(f"{cl}: {d['n']} q, {d['blk']} geblokkeerd" for cl, d in top)))
    return out

def t_dns(s, arg, old):
    rows = dnsq_rows(3000)
    if not rows: return old(s, arg)
    a = arg.lower(); ipq = I.isip(arg)
    hit = [x for x in rows if (str(x.get("client")) == arg if ipq else a in str(x.get("domain", "")).lower())]
    if not hit: return f"Geen DNS-queries voor {arg} in de laatste {len(rows)} regels van de Unbound-querylog (kort venster)."
    cn = lambda k: collections.Counter(str(x.get(k, "")) for x in hit)
    key = "domain" if ipq else "client"
    return (f"{len(hit)} DNS-queries ({'van' if ipq else 'naar'} {arg}), {sum(is_blk(x) for x in hit)} geblokkeerd. "
            f"Top {key}: {C.top(cn(key), 5)}. rcodes {dict(cn('rcode'))}; types {C.top(cn('type'), 3)}.")[:900]

# ---------- Zenarmor (status + widget) ----------
def pairs(v, n=4):
    if isinstance(v, dict) and "value" in v: v = v["value"]
    out = []
    if isinstance(v, str): return txt(v)[:100]
    if isinstance(v, dict):
        out = [(str(k), x) for k, x in v.items() if isinstance(x, (int, float, str)) and not isinstance(x, bool)]
    elif isinstance(v, list):
        for x in v:
            if isinstance(x, dict):
                lab = next((str(x[k]) for k in ("name", "key", "app", "domain", "ip", "host", "label", "category") if x.get(k) not in (None, "")), "")
                cnt = next((x[k] for k in ("count", "hits", "doc_count", "value", "total", "blocks", "sessions") if x.get(k) not in (None, "")), "")
                if lab: out.append((lab, cnt))
            elif isinstance(x, str): out.append((x, ""))
    return ", ".join(f"{txt(a)} ({txt(b)})" if b != "" else txt(a) for a, b in out[:n])

def zen_data():
    st = X2.qapi("/api/zenarmor/status"); wd = X2.qapi("/api/zenarmor/widget")
    return (st if isinstance(st, dict) else {}), (wd if isinstance(wd, dict) else {})

def col_zen2(c, since):
    st, wd = zen_data(); out = []
    for k, lab, sev in (("engine", "packet-engine", "hoog"), ("database", "database", "midden")):
        v = wd.get(k); t = txt(v.get("value") if isinstance(v, dict) else v)
        if t and not re.search(r"running", t, re.I):
            out.append(C.F(f"zen:engine:{k}", sev, f"Zenarmor {lab}: {t[:40]}", f"De Zenarmor-widget meldt '{t[:80]}' voor de {lab}.", 1,
                           actie="Controleer Zenarmor > Status in OPNsense en herstart de engine indien nodig."))
    for nd in st.get("nodes") or []:
        if isinstance(nd, dict) and nd.get("isHealthy") is False:
            nm = C.clip(nd.get("name"), 30).replace(" ", "_")
            out.append(C.F("zen:node:" + nm, "midden", f"Zenarmor-component '{C.clip(nd.get('name'), 40)}' is niet gezond", C.clip(json.dumps(nd, ensure_ascii=False), 300)))
    return out

def ov_zen2(c, since, facts):
    st, wd = zen_data(); zs = X.zen_services()
    svc = "niet gevonden" if not zs else ("actief" if all(int(C.num(r.get("running"))) for r in zs) else "NIET actief")
    if not st and not wd:
        return [C.F("ov:zenarmor", "laag", f"Zenarmor: service {svc}, API gaf geen data", "Controleer of de API-user het recht 'Zenarmor: Dashboard / Report access' heeft.")]
    bits = []
    for k, lab in (("topblocks", "top geblokkeerd"), ("topapps", "top apps"), ("topwebcategories", "top categorieen"), ("toplocalhost", "top apparaten")):
        p = pairs(wd[k]) if k in wd else ""
        if p: bits.append(f"{lab}: {p}")
    for k, lab in (("uniquelocalipaddress", "lokale IP's"), ("uniqueremoteipaddress", "externe IP's"), ("activeuses", "actieve gebruikers")):
        v = wd.get(k)
        if v is not None: bits.append(f"{lab}: {txt(v.get('value') if isinstance(v, dict) else v)[:30]}")
    e = wd.get("engine"); e = txt(e.get("value") if isinstance(e, dict) else e)
    return [C.F("ov:zenarmor", "laag", f"Zenarmor: service {svc}, engine {e or '?'}",
                " | ".join(bits) or "Widget gaf geen toplijsten. De event-API (query/activity) vraagt een betaalde licentie.")]

# ---------- blootstelling: port forwards ----------
def col_exposure(c, since):
    rows = C.rows_of(X2.qapi("/api/firewall/d_nat/searchRule", {"current": 1, "rowCount": 500, "searchPhrase": ""}))
    if not rows: return []
    g = lambda x, *ks: next((str(x[k]) for k in ks if x.get(k) not in (None, "")), "")
    act = [x for x in rows if g(x, "disabled") in ("", "0", "false") and g(x, "nordr") not in ("1", "true")]
    wan = [x for x in act if re.search(r"wan", g(x, "%interface", "interface"), re.I)]
    desc = lambda x: (f"{g(x, 'protocol', '%protocol') or '*'}/{g(x, 'destination.port') or '*'} -> "
                      f"{g(x, 'target', 'redirect_target_ip') or '?'}:{g(x, 'local-port', 'local_port', 'redirect_target_port') or '?'} ({C.clip(g(x, 'description', 'descr'), 30)})")
    out = []
    risky = [x for x in wan if any(int(p) in RISK for p in re.findall(r"\d+", g(x, "destination.port")))]
    if risky:
        out.append(C.F("exp:risky", "hoog", f"{len(risky)} port forward(s) van WAN naar een risicopoort", "; ".join(desc(x) for x in risky[:6]) + ".", len(risky),
                       actie="Controleer of dit bewust is. Gebruik liever VPN of een tunnel."))
    if wan:
        out.append(C.F("exp:wan", "laag", f"{len(wan)} actieve port forward(s) vanaf WAN", "; ".join(desc(x) for x in wan[:8]) +
                       ". Webdiensten lopen volgens het netwerkprofiel via Cloudflare-tunnels: controleer of dit bewust openstaat.", len(wan)))
    out.append(C.F("ov:blootstelling", "laag", f"NAT: {len(rows)} port-forward regels, {len(act)} actief, {len(wan)} vanaf WAN",
                   "Wijzigingen in deze regels worden apart gemeld via de inventaris."))
    return out

# ---------- tools ----------
def f_cs_top(s, a, arg):
    Cc = s.C
    try: d = max(1, min(30, int(float(a.get("dagen", 7)))))
    except Exception: d = 7
    rows = [x for x in Cc.rows_of(Cc.cs_get("/v1/alerts", {"since": f"{d * 24}h", "limit": 500})) if not x.get("simulated")]
    if not rows: return "Geen CrowdSec-alerts gevonden, of de LAPI is niet bereikbaar."
    src = lambda x: x.get("source") or {}
    sc = collections.Counter(x.get("scenario") or "?" for x in rows)
    cn = collections.Counter(src(x).get("cn") or "?" for x in rows)
    asn = collections.Counter(str(src(x).get("as_name") or "?")[:28] for x in rows)
    ips = {src(x).get("ip") or src(x).get("value") for x in rows}
    return (f"{len(rows)} alerts in {d} dagen van {len(ips)} unieke IP's. Scenario's {Cc.top(sc, 5)}; landen {Cc.top(cn, 5)}; AS {Cc.top(asn, 4)}.")[:900]

def f_ep(s, a, arg):
    try: L = open(os.path.join(HERE, "endpoints.txt")).read().splitlines()
    except Exception: return "Nog geen endpoint-catalogus (draai probe5.py)."
    t = (arg or "").lower(); hit = [l for l in L if not t or t in l.lower()]
    return (f"{len(hit)} endpoints: " + " || ".join(hit[:12]))[:900] if hit else "Geen endpoints met deze zoekterm."

# ---------- installatie ----------
def install(mod):
    global C, X, X2, I
    if C is not None: return
    C = mod
    import ext as X_, ext2 as X2_, investigate as I_, chat, triage  # noqa: F401
    X, X2, I = X_, X2_, I_

    ob = X2.ban_load; fail = {"t": 0}
    def ban_load():
        if not X2._BAN["ips"] and time.time() - fail["t"] < 300: return False
        ok = ob()
        if not ok: fail["t"] = time.time()
        return ok
    X2.ban_load = ban_load

    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py

    sf = X2.safe
    od = C.COLL["dns"]; C.COLL["dns"] = lambda c, since: od(c, since) + sf(col_dnsq)(c, since)
    oz = C.COLL["zenarmor"]; C.COLL["zenarmor"] = lambda c, since: oz(c, since) + sf(col_zen2)(c, since)
    on = C.COLL["netwerk"]; C.COLL["netwerk"] = lambda c, since: on(c, since) + sf(col_exposure)(c, since)
    C.OV["zenarmor"] = ov_zen2

    old = I.Ctx.t_dns; I.Ctx.t_dns = lambda s, arg: t_dns(s, arg, old)
    fa = chat.FUNCS["api"]
    chat.FUNCS.update({
        "api": lambda s, a, arg: "Geweigerd: gevoelig of te groot endpoint." if SENS.search(str(a.get("pad") or a.get("path") or "")) else fa(s, a, arg),
        "cs_top": f_cs_top, "endpoints": f_ep})
    chat.HELP += ('\ndns {"zoek":"ip of domein"} gebruikt nu de echte Unbound-querylog (client, domein, geblokkeerd, rcode, type). '
                  '"Geen queries" betekent dan echt geen queries in het venster, niet dat logging uit staat.\n'
                  'cs_top {"dagen":7}: CrowdSec-alerts van de laatste dagen per scenario, land en AS\n'
                  'endpoints {"zoek":"zenarmor"}: catalogus van geteste OPNsense-endpoints; gebruik daarna het api-tool\n'
                  'Zenarmor-events zijn via de API niet beschikbaar (licentie); alleen status en widget.\n')
