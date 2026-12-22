# Uitbreidingen: CrowdSec-extra, Zenarmor, samenvoegen, extra tools. Haakt in via collect.py (ext.install)
import os, re, sys, json, time, ipaddress, collections
from kern import getal_uit

E = os.environ.get
HERE = os.path.dirname(os.path.abspath(__file__))
PROTECT = {x.strip() for x in E("PROTECT_IPS", "").split(",") if x.strip()}
AGG_MIN = getal_uit("AGG_MIN", 3)
CS_WANT = [x for x in E("CS_WANT", "crowdsecurity/linux,crowdsecurity/sshd,crowdsecurity/base-http-scenarios,"
                        "crowdsecurity/http-cve,crowdsecurity/whitelist-good-actors").split(",") if x]
# ext52 (kern-consolidatie 7.1): items die hun uitleg uit de feiten krijgen (niet naar het model). Alle prefixen staan hier; vroeger
# voegden ext2–ext9, ext16, ext21, ext23–ext25, ext29, ext30 en ext32 ze toe bij het laden.
DIRECT = ("agg:", "csx:", "aud:", "cert:", "up:", "cpu:", "inv:", "traf:", "dnsq:", "zen:engine", "zen:node", "exp:", "hd:", "ntp:",
          "zs:", "tbl:", "ifdown:", "boot:", "zen:ips", "risico:", "cti:", "ov:zx", "zx:land", "zx:oldtls", "zx:nosni", "zx:inb",
          "zx:upload", "zx:ua", "pve:node", "pve:res", "pve:stop", "pve:task", "zbx:", "av:defs", "bak:", "ub:", "monit:", "dev:app",
          "dev:weg", "ov:apparaten", "ov:wan", "wan:poort", "wan:cve", "cfg:", "ov:wijz", "q:", "hp:", "ov:hp", "dom:", "ov:dom",
          "logq:")
DENYT = {"set", "add", "del", "delete", "toggle", "start", "stop", "restart", "reload", "reconfigure", "flush", "kill", "apply",
         "import", "install", "upgrade", "update", "reboot", "halt", "revert", "save", "create", "remove", "reset", "rollback",
         "cancel", "move", "clear", "run", "exec", "execute", "reinstall", "configure", "poweroff"}
ALLOWT = {"get", "search", "status", "show", "list", "info", "stats", "statistics", "overview", "top", "summary", "query", "log", "health", "version"}
F_IP = ("src_ip", "source_ip", "src", "ip", "client_ip", "host_ip", "local_ip")
F_DST = ("dst_ip", "dest_ip", "dst", "destination", "remote_ip")
F_ACT = ("action", "verdict", "policy_action", "status")
F_APP = ("app", "application", "app_name", "appname")
F_CAT = ("category", "web_category", "categories", "threat", "threat_type")
THREAT = re.compile(r"malware|phish|botnet|c2|command|ransom|spyware|crypto|threat|exploit|trojan|hack|spam", re.I)
C = None
_B = {"ts": 0, "d": {}}

def g(x, names):
    for n in names:
        v = x.get(n)
        if v not in (None, "", []): return str(v)
    return ""

# ---------- CrowdSec ----------
def cs_banned():
    if time.time() - _B["ts"] < 600 and _B["d"]: return _B["d"]
    r = None; d = {}  # idem
    for x in C.rows_of(r):
        for y in (x.get("decisions") if isinstance(x.get("decisions"), list) else [x]):
            if not isinstance(y, dict): continue
            v = y.get("value") or y.get("ip") or (y.get("source") or {}).get("ip")
            if v: d[str(v)] = C.clip(y.get("scenario") or y.get("origin") or y.get("type") or "ban", 40)
    if d: _B.update(ts=time.time(), d=d)
    return d

def walk(x, out):
    if isinstance(x, dict):
        if isinstance(x.get("name"), str): out.append((x["name"], str(x.get("status", ""))))
        for v in x.values(): walk(v, out)
    elif isinstance(x, list):
        for v in x: walk(v, out)

def col_cs_extra(c, since):
    out = []
    r = None  # endpoint bestaat niet in deze plugin
    if r:
        pairs = []; walk(r, pairs); has = any(s for _, s in pairs)
        inst = {n for n, s in pairs if (not has) or re.search(r"enabled|install|up-to-date", s, re.I)}
        C.setmeta(c, "cs_hub", json.dumps(sorted(inst))[:6000])
        miss = [w for w in CS_WANT if w not in inst]
        if inst and miss:
            out.append(C.F("csx:missing", "laag", f"CrowdSec: {len(miss)} aanbevolen collectie(s) niet geinstalleerd",
                           "Niet geinstalleerd: " + ", ".join(miss) + ". Meer scenario's = meer lokale detectie.", len(miss),
                           actie="Op de firewall (controleer eerst de naam op hub.crowdsec.net): cscli collections install " + " ".join(miss) + " && service crowdsec restart"))
    st = C.api("/api/crowdsec/service/status")
    running = isinstance(st, dict) and str(st.get("status", "")).lower() == "running"
    b = None  # idem
    ok_shape = isinstance(b, list) or (isinstance(b, dict) and any(isinstance(v, list) for v in b.values()))
    if running and ok_shape and not C.rows_of(b):
        out.append(C.F("csx:bouncer", "hoog", "CrowdSec: geen bouncer geregistreerd",
                       "De CrowdSec-service draait maar er is geen bouncer. Zonder bouncer wordt er niets geblokkeerd.", 1,
                       actie="Controleer in OPNsense: Services > CrowdSec > Overview (bouncers) en de firewall-bouncer-instelling."))
    return out

def t_crowdsec(s, ip):
    Cc = s.C
    raw = Cc.cs_get("/v1/alerts", {"ip": ip, "since": "720h", "limit": 50})
    lapi = "tok" in Cc._CS
    rows = [a for a in Cc.rows_of(raw) if str((a.get("source") or {}).get("ip") or (a.get("source") or {}).get("value")) == ip]
    bl = cs_banned(); ban = bl.get(ip)
    if rows:
        sc = collections.Counter(a.get("scenario") or "?" for a in rows)
        p1 = f"{len(rows)} lokale CrowdSec-alerts (30d) van dit IP: {Cc.top(sc, 4)}"
    elif lapi: p1 = "Geen lokale CrowdSec-alerts voor dit IP (30d)"
    else: p1 = "CrowdSec-LAPI niet bereikbaar: geen lokale alertinfo (dit is geen bewijs van onschuld)"
    p2 = f"staat op de CrowdSec-blocklist ({ban})" if ban else ("staat niet op de CrowdSec-blocklist" if bl else "blocklist niet beschikbaar")
    return f"{p1}; {p2}."

def f_cs_hub(s, a, arg):
    try: L = json.loads(s.C.getmeta(s.c, "cs_hub") or "[]")
    except Exception: L = []
    return (f"{len(L)} geinstalleerde CrowdSec-items: " + ", ".join(L)[:800]) if L else "Nog geen hub-gegevens (CrowdSec gestopt of hub-endpoint onbekend)."

# ---------- Zenarmor ----------
def zen_cfg():
    try: return json.load(open(os.path.join(HERE, "zen.json")))
    except Exception: return []

def zfetch(ep, ip=None):
    path = ep["path"].replace("{ip}", ip or "")
    post = str(ep.get("method", "GET")).upper() == "POST"
    body = json.loads(json.dumps(ep.get("body") or {}).replace("{ip}", ip or "")) if post else None
    return C.rows_of(C._api_raw(path, body))

def zsum(rows):
    cn = lambda L, f: collections.Counter(g(x, f) or "?" for x in L)
    return (f"{len(rows)} events; acties {C.top(cn(rows, F_ACT), 3)}; apps {C.top(cn(rows, F_APP), 3)}; "
            f"categorieen {C.top(cn(rows, F_CAT), 3)}")

def zen_services():
    rows = C.rows_of(C.api("/api/core/service/search"))
    return [r for r in rows if re.search(r"zenarmor|sensei|eastpect|senpai", " ".join(str(r.get(k, "")) for k in ("id", "name", "description")), re.I)]

def col_zen(c, since):
    out = []; zs = zen_services()
    if not zs:
        out.append(C.F("zen:svc:geen", "midden", "Zenarmor-service niet gevonden",
                       "Geen service met zenarmor/sensei/eastpect in de servicelijst. Suricata staat uit, dus er is mogelijk geen L7/IPS-inspectie.",
                       actie="Controleer in OPNsense: Zenarmor > Dashboard."))
    for r in zs:
        if not int(C.num(r.get("running"))):
            sid = str(r.get("id") or r.get("name"))
            out.append(C.F("zen:svc:" + sid, "hoog", f"Zenarmor-service {sid} draait niet", f"Service '{sid}' is niet actief.",
                           fix={"type": "start_service", "param": sid}, actie=f"Start de service '{sid}'."))
    ban = cs_banned()
    for ep in zen_cfg():
        try: rows = [x for x in zfetch(ep) if C.recent(x, since)]
        except Exception as ex:
            C.ERRORS.append(f"zen {ep.get('name')}: {ex!r}"[:90]); continue
        if not rows: continue
        name = ep.get("name", "zen"); cn = lambda L, f: collections.Counter(g(x, f) or "?" for x in L)
        blk = [x for x in rows if re.search(r"block|deny|drop|reject", g(x, F_ACT), re.I)]
        out.append(C.F(f"zen:{name}", "laag", f"Zenarmor {name}: {len(rows)} events, {len(blk)} geblokkeerd",
                       f"Bronnen {C.top(cn(rows, F_IP), 4)}; apps {C.top(cn(rows, F_APP), 4)}; categorieen {C.top(cn(rows, F_CAT), 4)}; acties {C.top(cn(rows, F_ACT), 3)}.", len(blk)))
        thr = [x for x in rows if THREAT.search(g(x, F_CAT) + " " + g(x, ("reason", "rule", "signature", "alert")))]
        if thr:
            ips = {g(x, F_IP) for x in thr} | {g(x, F_DST) for x in thr}
            hit = sorted(i for i in ips if i in ban)
            out.append(C.F(f"zen:threat:{name}", "hoog" if len(thr) >= 10 else "midden", f"Zenarmor: {len(thr)} dreigingsevents ({name})",
                           f"Apparaten {C.top(cn(thr, F_IP), 4)}; bestemmingen {C.top(cn(thr, F_DST), 4)}; categorieen {C.top(cn(thr, F_CAT), 4)}."
                           + (f" Op CrowdSec-blocklist: {', '.join(hit[:5])}." if hit else ""), len(thr)))
    return out

def ov_zen(c, since, facts):
    zs = zen_services(); n = len(zen_cfg())
    st = "niet gevonden" if not zs else ("actief" if all(int(C.num(r.get("running"))) for r in zs) else "NIET actief")
    return [C.F("ov:zenarmor", "laag", f"Zenarmor: service {st}, {n} endpoint(s) geconfigureerd",
                "Geen endpoints in zen.json: Zenarmor-data wordt nog niet uitgelezen." if not n else "Events worden per run samengevat.")]

def ov_ids(c, since, facts):
    return [C.F("ov:ids", "laag", "Suricata bewust uit (vervangen door Zenarmor)", "Inspectie loopt via Zenarmor, zie die categorie.")]

def t_zenarmor(s, ip):
    cfg = zen_cfg()
    if not cfg: return "Zenarmor-endpoints nog niet geconfigureerd (zen.json)."
    res = []
    for ep in cfg:
        try: rows = [x for x in zfetch(ep, ip) if ip in json.dumps(x)]
        except Exception: continue
        if rows: res.append(f"{ep.get('name')}: {zsum(rows)}")
    return " | ".join(res) or "Geen Zenarmor-events voor dit IP."

def t_suricata(s, ip): return "Suricata is bewust uitgeschakeld (vervangen door Zenarmor); geen alerts is hier GEEN bewijs van onschuld."

# ---------- ARP ----------
def col_arp(c, since):
    rows = C.rows_of(C.api("/api/diagnostics/interface/getArp")); out = []
    first = C.getmeta(c, "arp_init") is None
    for x in rows:
        mac, ip = x.get("mac"), x.get("ip")
        if not mac or not ip or C.skipip(ip): continue
        if c.execute("SELECT 1 FROM seen WHERE mac=?", (mac,)).fetchone(): continue
        c.execute("INSERT INTO seen VALUES(?)", (mac,))
        if not first:
            out.append(C.F(f"arp:{mac}", "midden", f"Nieuw apparaat op het netwerk: {ip} ({x.get('manufacturer') or 'onbekende fabrikant'})",
                           f"Nieuw MAC {mac} in de ARP-tabel: IP {ip}, interface {x.get('intf_description') or x.get('intf')}, hostnaam {x.get('hostname') or 'onbekend'}."))
    if rows: C.setmeta(c, "arp_init", "1")
    c.commit(); return out

def t_arp(s, ip):
    for x in s.C.rows_of(s.C.api("/api/diagnostics/interface/getArp")):
        if x.get("ip") == ip:
            return f"ARP: MAC {x.get('mac')}, fabrikant {x.get('manufacturer') or 'onbekend'}, interface {x.get('intf_description') or x.get('intf')}, hostnaam {x.get('hostname') or '-'}."
    return "IP niet in de ARP-tabel (apparaat uit, ander netwerk of IPv6)."

# ---------- samenvoegen van scans ----------
def agg_scans(facts):
    sc = [f for f in facts if f["key"].startswith(("scan:", "blk:"))]
    if len(sc) < AGG_MIN: return facts
    rest = [f for f in facts if f not in sc]
    ban = cs_banned(); grp = collections.defaultdict(list); ports = collections.Counter(); tot = nscan = nban = 0
    for f in sc:
        ip = f["key"].split(":", 1)[1]; scan = f["key"].startswith("scan:")
        try:
            a = ipaddress.ip_address(ip)
            net = str(ipaddress.ip_network((a, 24 if a.version == 4 else 48), strict=False))
            lab = net.rsplit(".", 1)[0] + ".x" if a.version == 4 else net
        except ValueError: lab = ip
        grp[lab].append((ip, f["n"], scan)); tot += f["n"]; nscan += scan; nban += ip in ban
        for m in re.findall(r"(?:tcp|udp|icmp)/\d*", f["feiten"]): ports[m] += 1
    lines = []
    for lab, L in sorted(grp.items(), key=lambda kv: -sum(n for _, n, _ in kv[1])):
        L.sort(key=lambda t: -t[1])
        lines.append(f"{lab} ({len(L)} IP, {sum(n for _, n, _ in L)}x): " +
                     ", ".join(f"{ip}{'*' if sc_ else ''}{' [CS]' if ip in ban else ''} {n}x" for ip, n, sc_ in L[:6]) + (f" +{len(L)-6}" if len(L) > 6 else ""))
    head = (f"{len(sc)} externe IP's in {len(grp)} netwerken, {tot} geblokkeerde pakketten. {nscan} met poortscan-gedrag (*), "
            f"{nban} op de CrowdSec-blocklist [CS]. Top poorten: {C.top(ports, 5)}.\n")
    sev = "hoog" if (tot >= 2000 or nscan >= 10) else "midden" if nscan else "laag"
    fact = dict(key="agg:scans", sev=sev, titel=C.clip(f"Externe scans: {len(sc)} IP's / {len(grp)} netwerken ({tot} pakketten)", 120),
                feiten=(head + "\n".join(lines))[:1800], n=tot, fix=None,
                actie="Al geblokkeerd. Alleen actie nodig als [CS]/Zenarmor een IP bevestigt of er een intern apparaat bij betrokken is." if sev == "hoog" else None)
    return rest + [fact]

# ---------- generieke lees-API tool ----------
def f_api(s, a, arg):
    p = str(a.get("pad") or a.get("path") or "").strip()
    if not re.fullmatch(r"/api/[A-Za-z0-9_./-]{3,120}", p) or ".." in p: return "Ongeldig pad (verwacht /api/...)."
    toks = {t.lower() for t in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", p)}
    if toks & DENYT: return "Geweigerd: lijkt een schrijvende actie."
    if not toks & ALLOWT: return "Geweigerd: alleen lees-endpoints (get/search/status/show/list/info/stats/overview/query)."
    r = s.C._api_raw(p)
    if r is None: return "Geen antwoord (endpoint bestaat niet, POST nodig of geen rechten)."
    rows = s.C.rows_of(r)
    if rows: return (f"{len(rows)} rijen; velden {list(rows[0])[:12]}; voorbeelden: " + " | ".join(s.C.clip(json.dumps(x, ensure_ascii=False), 150) for x in rows[:4]))[:900]
    return s.C.clip(json.dumps(r, ensure_ascii=False), 900)

# ---------- installatie ----------
def install(mod):
    global C
    if C is not None: return
    C = mod
    import investigate as I, chat, fixes
    new = {}
    for k, v in C.CATS.items():
        new[k] = v
        if k == "crowdsec": new["zenarmor"] = "Zenarmor (app/web/IPS)"
    C.CATS.clear(); C.CATS.update(new)

    odb = C.db
    def db():
        c = odb()
        if _schema_eenmaal("ext"):           # ext40: één keer per proces i.p.v. bij elke verbinding
            c.execute("CREATE TABLE IF NOT EXISTS triage_log(id INTEGER PRIMARY KEY, ts INTEGER, cat TEXT, key TEXT, titel TEXT, besluit TEXT, reden TEXT)")
            c.commit()
        return c
    C.db = db
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py

    ofw = C.COLL["firewall"]
    C.COLL["firewall"] = lambda c, since: agg_scans([f for f in ofw(c, since) if not (f["key"].startswith("intblk:") and C.skipip(f["key"][7:]))])
    ocs = C.COLL["crowdsec"]
    def cs(c, since):
        facts = ocs(c, since)
        for f in facts:
            if f["key"] == "cs:status" and not f.get("fix"):
                f["fix"] = {"type": "start_service", "param": "crowdsec"}
                f["actie"] = "Start de service 'crowdsec' (start eerst Unbound als die ook uit staat)."
        return facts + col_cs_extra(c, since)
    C.COLL["crowdsec"] = cs
    onw = C.COLL["netwerk"]; C.COLL["netwerk"] = lambda c, since: onw(c, since) + col_arp(c, since)
    C.COLL["zenarmor"] = C._wrap("zenarmor", col_zen); C.OV["zenarmor"] = ov_zen; C.OV["ids"] = ov_ids

    om = C.merge
    def merge(c, cat, facts, ai, now):
        for f in facts:
            if f["key"].startswith(DIRECT):
                ai[f["key"]] = {"severity": f["sev"], "uitleg": f["feiten"], "actie": f.get("actie") or "",
                                "actie_nodig": bool(f.get("actie")), "fix": None, "status": "open"}
        return om(c, cat, facts, ai, now)
    C.merge = merge
    osel = C.select_for_model
    C.select_for_model = lambda c, cat, mf: osel(c, cat, [f for f in mf if not f["key"].startswith(DIRECT)])

    oc = fixes.clean
    def clean(fix, ctx, services):
        r = oc(fix, ctx, services)
        return None if (r and r["type"] == "block_ip" and r["param"] in PROTECT) else r
    fixes.clean = clean

    I.Ctx.t_crowdsec = t_crowdsec; I.Ctx.t_zenarmor = t_zenarmor; I.Ctx.t_arp = t_arp; I.Ctx.t_suricata = t_suricata
    I.TOOLS = I.TOOLS + ("zenarmor", "arp")
    od = I.Ctx.dossier
    def dossier(s, it):
        if not it["key"].startswith("agg:"): return od(s, it)
        d = {}
        for ip in s.ips_in(it["uitleg"] or "", 4):
            for t in ("fw_ip", "history", "crowdsec", "rdns", "zenarmor"): d[f"{t}({ip})"] = s.tool(t, ip)
        return d
    I.Ctx.dossier = dossier

    chat.IPTOOLS = chat.IPTOOLS + ("zenarmor", "arp")
    chat.FUNCS.update({"api": f_api, "cs_hub": f_cs_hub}); chat.SQL_BASE.add("triage_log")
    chat.HELP += ('\nNIEUWE TOOLS:\n'
        'zenarmor {"ip":".."}: Zenarmor-events (apps, categorieen, acties) voor een IP\n'
        'arp {"ip":".."}: MAC en fabrikant van een IP uit de ARP-tabel (ook statische adressen zonder DHCP-lease)\n'
        'cs_hub {}: geinstalleerde CrowdSec-collecties en scenarios\n'
        'api {"pad":"/api/..."}: generieke LEZENDE OPNsense-call (alleen get/search/status/show/...), geeft een samenvatting\n'
        'crowdsec(ip) toont nu lokale alerts EN of het IP op de CrowdSec-blocklist staat. Suricata is bewust uit (vervangen door Zenarmor): '
        'geen Suricata-data is geen bewijs van onschuld.'
        + (f" Het IP {os.environ['WAN_IP'].split(',')[0].strip()} is het eigen WAN-IP: verkeer ernaartoe zijn inkomende scans."
           if os.environ.get('WAN_IP', '').strip() else '') + '\n')   # ext64: het eigen WAN-IP uit WAN_IP, niet vast in de code

    try:
        import hunt
        pi, pe = hunt.pre_int, hunt.pre_ext
        ns = lambda L: [x for x in L if x[0] != "suricata"]
        hunt.pre_int = lambda ip: ns(pi(ip)) + [("arp", {"ip": ip}), ("zenarmor", {"ip": ip})]
        hunt.pre_ext = lambda ip: ns(pe(ip)) + [("zenarmor", {"ip": ip})]
    except Exception as ex: print("ext: hunt-patch mislukt", repr(ex), file=sys.stderr)

    import triage
    osum = I.summarize
    def summarize(Cm, c, now):
        st = {}
        try: st = triage.run(Cm, c, now)
        except Exception as ex: Cm.ERRORS.append(f"triage: {ex!r}"[:100]); print("triage-fout:", repr(ex), file=sys.stderr)
        osum(Cm, c, now)
        if any(st.values()):
            Cm.setmeta(c, "samenvatting", (Cm.getmeta(c, "samenvatting") or "") +
                       f"\n🧹 Opgeruimd: {st['gewist']} gewist, {st['verlaagd']} verlaagd, {st['escalatie']} geescaleerd, {st['behouden']} na controle behouden (log: /api/triage).")
    I.summarize = summarize


def _schema_eenmaal(naam):
    """ext40: True de eerste keer per proces (en per databank) — de extra tabellen hoeven niet bij elke verbinding opnieuw."""
    try:
        import os
        from kern import db as _kdb               # (niet 'import collect': als collect.py __main__ is, laadt dat alles een tweede keer)
        return _kdb.eerste_keer(("schema", naam, os.path.abspath(os.environ.get("DB", "/opt/aiverslag/verslag2.db"))))
    except Exception:
        return True
