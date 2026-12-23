# ext23: 🌍 WAN van buitenaf (Shodan InternetDB) + gratis dreigingslijsten
#  Dreigingslijsten (lokaal bijgehouden, geen maandlimiet):
#    - abuse.ch Feodo Tracker: botnet-C2-servers (geen sleutel nodig)
#    - abuse.ch URLhaus: domeinen die malware verspreiden (hostfile)
#    - abuse.ch ThreatFox: IP's/domeinen van malware en C2 (alleen met gratis Auth-Key: ABUSECH_KEY in /etc/aiverslag.env)
#    - Spamhaus DROP: gekaapte netblokken
#    - Emerging Threats: gecompromitteerde IP's
#  Vergeleken met: actieve verbindingen + firewall-log (ook geblokkeerde pogingen), DNS-opzoekingen (Unbound) en
#  Zenarmor-bestemmingen per toestel. Contact met een C2-server = hoog (en noodmelding via ext17).
#  WAN: Shodan InternetDB (gratis, geen sleutel, niet-commercieel) toont welke poorten, kwetsbaarheden (CVE's) en tags
#  internet bij jouw WAN-IP ziet; vergeleken met je port-forwards en je eigen lijst 'verwachte poorten'.
#  Ook: staat je eigen WAN-IP op een van de lijsten?
#  Knop '🌍 WAN & dreiging', tool 'dreiging' in chat/jacht, en crowdsec(ip) toont nu ook de lijsten.
# Laden:  onderaan collect.py (na ext22): import ext23; ext23.install(sys.modules[__name__])
#         onderaan app.py (na ext22):     import ext23; ext23.routes(app, guard)
import os, re, sys, json, time, bisect, ipaddress, collections, threading
from kern import aan, komma_uit
import requests

E = os.environ.get
C = None
DIR = E("FEED_DIR", "/opt/aiverslag/feeds")
FEED_H = komma_uit("FEED_H", 6)
SHODAN_H = komma_uit("SHODAN_H", 12)
KEY = E("ABUSECH_KEY", "")
UA = {"User-Agent": "aiverslag/1.0 (thuisnetwerk)"}
RISKY = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL", 1883: "MQTT", 2375: "Docker-API",
         3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8006: "Proxmox", 8080: "HTTP-alt", 8443: "HTTPS-alt/beheer",
         9090: "beheer", 9200: "Elasticsearch", 10050: "Zabbix-agent", 27017: "MongoDB", 32400: "Plex"}
FEEDS = [
    {"id": "feodo", "naam": "abuse.ch Feodo Tracker (botnet-C2)", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json", "soort": "c2"},
    # 12/2026: de oude hostfile geeft 410 Gone; de export werkt alleen met de sleutel in het pad
    {"id": "urlhaus", "naam": "abuse.ch URLhaus (malware-domeinen)", "url": "https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv", "soort": "malware",
     "keyurl": True},
    {"id": "threatfox", "naam": "abuse.ch ThreatFox (IOC's, 7 dagen)", "url": "https://threatfox-api.abuse.ch/api/v1/", "soort": "mix", "key": True},
    {"id": "drop", "naam": "Spamhaus DROP (gekaapte netten)", "url": "https://www.spamhaus.org/drop/drop_v4.json", "soort": "slecht-net"},
    {"id": "et", "naam": "Emerging Threats (gecompromitteerde IP's)", "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "soort": "gecompromitteerd"},
]
IPRE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?!\d)(?!\.\w)")
_M = {"t": 0, "v": None}
_LK = threading.Lock()


def path(i): return os.path.join(DIR, i + ".json")


# ---------- downloaden ----------
def fetch(f):
    h = dict(UA)
    if f.get("keyurl"):
        if not KEY: return None, "uit: geen ABUSECH_KEY (gratis via auth.abuse.ch)"
        r = requests.get(f["url"].replace("{KEY}", KEY), headers=h, timeout=60)
    elif f.get("key"):
        if not KEY: return None, "geen ABUSECH_KEY (gratis via auth.abuse.ch)"
        h["Auth-Key"] = KEY
        r = requests.post(f["url"], json={"query": "get_iocs", "days": 7}, headers=h, timeout=60)
    else:
        if KEY and "abuse.ch" in f["url"]: h["Auth-Key"] = KEY
        r = requests.get(f["url"], headers=h, timeout=60)
    if r.status_code in (401, 403): return None, f"HTTP {r.status_code}: sleutel nodig of ongeldig (ABUSECH_KEY)"
    if r.status_code == 410: return None, "HTTP 410: deze bron bestaat niet meer op dit adres"
    if r.status_code >= 400: return None, f"HTTP {r.status_code}"
    ips, nets, doms = {}, [], {}
    if f["id"] == "feodo":
        for x in r.json():
            ip = x.get("ip_address")
            if ip: ips[ip] = f"{x.get('malware') or 'botnet'} C2 (poort {x.get('port')}, {x.get('status') or '?'})"
    elif f["id"] == "urlhaus":
        for l in r.text.splitlines():
            if l.startswith("#") or "://" not in l: continue
            m = re.search(r'"?\w+://([^/:"]+)', l)
            if m and not IPRE.fullmatch(m.group(1)) and '"offline"' not in l: doms[m.group(1).lower().rstrip(".")] = "verspreidt malware (URLhaus)"
    elif f["id"] == "threatfox":
        for x in (r.json().get("data") or []):
            ioc, t = str(x.get("ioc") or ""), str(x.get("ioc_type") or "")
            info = f"{x.get('malware_printable') or '?'} ({x.get('threat_type') or '?'}, {x.get('confidence_level') or '?'}%)"
            if t.startswith("ip"): ips[ioc.split(":")[0]] = info
            elif t == "domain": doms[ioc.lower()] = info
            elif t == "url":
                m = re.match(r"\w+://([^/:]+)", ioc)
                if m and not IPRE.fullmatch(m.group(1)): doms.setdefault(m.group(1).lower(), info)
    elif f["id"] == "drop":
        for l in r.text.splitlines():
            try: x = json.loads(l)
            except ValueError: continue
            if x.get("cidr"): nets.append([x["cidr"], f"Spamhaus DROP {x.get('sblid') or ''}".strip()])
    else:
        for l in r.text.splitlines():
            m = IPRE.match(l.strip())
            if m:
                if m.group(2): nets.append([f"{m.group(1)}/{m.group(2)}", f["naam"]])
                else: ips[m.group(1)] = f["naam"]
    return {"ts": int(time.time()), "ips": ips, "nets": nets, "doms": doms}, ""


def refresh(force=False):
    os.makedirs(DIR, exist_ok=True)
    st = status()
    for f in FEEDS:
        s = st.get(f["id"]) or {}
        if not force and s.get("ts", 0) > time.time() - FEED_H * 3600: continue
        try:
            d, err = fetch(f)
            if d:
                tmp = path(f["id"]) + ".tmp"; json.dump(d, open(tmp, "w")); os.replace(tmp, path(f["id"]))
                s = {"ts": d["ts"], "n": len(d["ips"]) + len(d["nets"]) + len(d["doms"]), "fout": ""}
            else: s = {**s, "fout": err, "geprobeerd": int(time.time())}
        except Exception as ex: s = {**s, "fout": (f"{ex!r}".replace(KEY, "{KEY}") if KEY else f"{ex!r}")[:120], "geprobeerd": int(time.time())}
        st[f["id"]] = s
    json.dump(st, open(os.path.join(DIR, "status.json"), "w"))
    _M["t"] = 0
    return st


def status():
    try: return json.load(open(os.path.join(DIR, "status.json")))
    except Exception: return {}


def lists():
    """Alles in het geheugen: ips {ip: [(bron, info)]}, netten (bisect), domeinen"""
    with _LK:
        mt = max([os.path.getmtime(path(f["id"])) for f in FEEDS if os.path.exists(path(f["id"]))] or [0])
        if _M["v"] is not None and _M["t"] >= mt: return _M["v"]
        ips, doms, rng = collections.defaultdict(list), collections.defaultdict(list), []
        for f in FEEDS:
            try: d = json.load(open(path(f["id"])))
            except Exception: continue
            for ip, info in d["ips"].items(): ips[ip].append((f["id"], info))
            for dom, info in d["doms"].items(): doms[dom].append((f["id"], info))
            for cidr, info in d["nets"]:
                try: n = ipaddress.ip_network(cidr, strict=False); rng.append((int(n.network_address), int(n.broadcast_address), f["id"], info))
                except ValueError: pass
        rng.sort(); starts = [r[0] for r in rng]
        _M.update(t=mt, v={"ips": ips, "doms": doms, "rng": rng, "starts": starts})
        return _M["v"]


def lookup_ip(ip, L=None):
    L = L or lists(); out = list(L["ips"].get(ip, []))
    try: a = int(ipaddress.ip_address(ip))
    except ValueError: return out
    i = bisect.bisect_right(L["starts"], a) - 1
    for j in range(i, max(-1, i - 4), -1):           # netten overlappen zelden: de laatste paar kandidaten volstaan
        s, e, src, info = L["rng"][j]
        if s <= a <= e: out.append((src, info)); break
    return out

def lookup_dom(dom, L=None):
    L = L or lists(); d = str(dom or "").lower().rstrip("."); out = []
    p = d.split(".")
    for k in range(len(p) - 1):
        hit = L["doms"].get(".".join(p[k:]))
        if hit: out += hit; break
    return out


C2_RE = re.compile(r"botnet|\bc2\b|\bc&c\b", re.I)          # ext52: niet meer elke 'cc' (Raccoon Stealer was zo een C2-server)
def is_c2(hits): return any(src == "feodo" or C2_RE.search(str(info or "")) for src, info in hits)
def htxt(hits): return "; ".join(f"{dict((f['id'], f['naam']) for f in FEEDS).get(s, s)}: {i}" for s, i in hits[:3])


# ---------- WAN via Shodan InternetDB ----------
def wan_ips():
    ips = [x.strip() for x in E("WAN_IP", "").split(",") if x.strip()]
    if not ips:
        for x in C.rows_of(C.api("/api/interfaces/overview/interfacesInfo") or []):
            if str(x.get("identifier")) != "wan": continue
            for ip, _ in IPRE.findall(json.dumps(x)):
                try:
                    if ipaddress.ip_address(ip).is_global: ips.append(ip); break
                except ValueError: pass
    return list(dict.fromkeys(ips))[:3]

def shodan(force=False, c=None):
    own = c is None; c = c or C.db()
    try:
        try: st = json.loads(C.getmeta(c, "wan_shodan") or "{}")
        except Exception: st = {}
        if not aan("INZ_SHODAN", True): return st                 # uit: je WAN-adres gaat nergens heen, ook niet met de knop
        if not force and st.get("ts", 0) > time.time() - SHODAN_H * 3600: return st
        res = {}
        for ip in wan_ips():
            try:
                r = requests.get(f"https://internetdb.shodan.io/{ip}", headers=UA, timeout=20)
                res[ip] = r.json() if r.status_code == 200 else ({"ports": [], "vulns": [], "tags": [], "hostnames": [], "cpes": [], "leeg": True} if r.status_code == 404 else {"fout": f"HTTP {r.status_code}"})
            except Exception as ex: res[ip] = {"fout": f"{ex!r}"[:100]}
        st = {"ts": int(time.time()), "ips": res}
        C.setmeta(c, "wan_shodan", json.dumps(st)); c.commit()
        return st
    finally:
        if own: c.close()

def forwards():
    out = {}
    for r in C.rows_of(C.api("/api/firewall/d_nat/searchRule", {"current": 1, "rowCount": 500, "searchPhrase": ""}) or []):
        if str(r.get("disabled", "0")) in ("1", "true"): continue
        for k in ("destination_port", "dstport", "destination.port", "local-port", "local_port"):
            for p in re.findall(r"\d+", str(r.get(k) or "")):
                out.setdefault(int(p), str(r.get("description") or r.get("descr") or "port-forward")[:50])
            if r.get(k): break
    return out


# ---------- verzamelen ----------
def col_dreiging(c, since):
    import hunt, ext22
    out, leads = [], []
    try: refresh()
    except Exception as ex: C.ERRORS.append(f"dreigingslijsten: {ex!r}"[:100])
    L = lists(); ntot = len(L["ips"]) + len(L["doms"]) + len(L["rng"])
    names = {}
    try:
        for r in c.execute("SELECT ip, naam FROM apparaat"): names[r[0]] = r[1]
    except Exception: pass
    lab = lambda ip: f"{ip} ({names[ip]})" if names.get(ip) else ip
    def priv(ip):                                         # ext52: '999.1.1.1' in het firewall-log liet de hele categorie vallen
        try: return bool(IPRE.fullmatch(ip)) and ipaddress.ip_address(ip).is_private
        except ValueError: return False
    seen = set()
    if ntot:
        # 1. verbindingen en firewall-log
        fl, _ = ext22.flows()
        blocked = collections.defaultdict(collections.Counter)
        for e in C.rows_of(C.api(f"/api/diagnostics/firewall/log?limit={min(C.LOG_LIMIT, 20000)}") or []):
            if str(e.get("action")) == "block" and C.recent(e, since):
                s, d = str(e.get("src") or ""), str(e.get("dst") or "")
                if priv(s) and not priv(d): blocked[s][d] += 1
        hits = collections.defaultdict(lambda: {"n": 0, "info": None, "vb": set()})
        inb = collections.defaultdict(lambda: {"n": 0, "info": None, "dst": set()})
        for src, dst, dport, proto, bron, regel in fl:
            if priv(src) and IPRE.fullmatch(dst) and not priv(dst):
                h = lookup_ip(dst, L)
                if h: x = hits[(src, dst)]; x["n"] += 1; x["info"] = h; x["vb"].add(f"{dst}:{dport}/{proto}")
            elif priv(dst) and IPRE.fullmatch(src) and not priv(src) and bron == "firewall-log":
                h = lookup_ip(src, L)
                if h: x = inb[src]; x["n"] += 1; x["info"] = h; x["dst"].add(f"{dst}:{dport}")
        for (src, dst), x in hits.items():
            c2 = is_c2(x["info"]); k = f"tl:{'c2' if c2 else 'mal'}:{src}:{dst}"; seen.add(src)
            out.append(C.F(k, "hoog" if c2 else "midden", f"{lab(src)} heeft contact met {dst}, dat op een dreigingslijst staat",
                           f"{htxt(x['info'])}. {x['n']} verbinding(en) toegelaten: {', '.join(sorted(x['vb'])[:4])}." +
                           (" Een botnet-C2-server: het toestel is waarschijnlijk besmet." if c2 else ""), x["n"],
                           fix={"type": "block_ip", "param": dst},
                           actie=f"Blokkeer {dst} (Fix-knop) en onderzoek {src}: scan het toestel, kijk welke software dit doet." + (" Isoleer het toestel." if c2 else "")))
            if c2: leads.append(hunt.L(f"jacht:c2:{src}:{dst}", f"Contact met C2-server {dst} vanaf {lab(src)}", src, 90, htxt(x["info"]),
                                       hunt.pre_int(src)[:3] + hunt.pre_ext(dst)[:2]))
        for src, cn in blocked.items():
            hl = [(d, lookup_ip(d, L)) for d in cn]; hl = [(d, h) for d, h in hl if h]
            if not hl: continue
            c2 = any(is_c2(h) for _, h in hl)
            out.append(C.F(f"tl:blok:{src}", "midden" if c2 else "laag", f"{lab(src)} probeerde {len(hl)} adres(sen) op een dreigingslijst te bereiken (geblokkeerd)",
                           "; ".join(f"{d} ({cn[d]}x): {htxt(h)}" for d, h in hl[:3]) + ". De firewall hield het tegen, maar waarom probeert dit toestel het?",
                           sum(cn[d] for d, _ in hl), actie="Onderzoek welke software op dit toestel dit doet." if c2 else None))
        for src, x in inb.items():
            out.append(C.F(f"tl:in:{src}", "midden", f"{src} (op een dreigingslijst) kwam binnen via een port-forward",
                           f"{htxt(x['info'])}. Toegelaten naar {', '.join(sorted(x['dst'])[:3])} ({x['n']}x).", x["n"],
                           fix={"type": "block_ip", "param": src}, actie="Blokkeer dit IP en beperk de port-forward (GeoIP, VPN)."))
        # 2. DNS-opzoekingen en Zenarmor-bestemmingen
        dnsh = collections.defaultdict(lambda: {"n": 0, "info": None, "cl": set()})
        for q in C.rows_of(C.api("/api/unbound/overview/searchQueries") or []):
            if not C.recent(q, since): continue
            dom = str(q.get("domain") or "").rstrip(".").lower(); cl = str(q.get("client") or "")
            h = lookup_dom(dom, L) if dom else []
            if h: x = dnsh[dom]; x["n"] += 1; x["info"] = h; x["cl"].add(cl); x["act"] = str(q.get("action") or q.get("rcode") or "")
        try:
            import ext5
            for ip, d in ext5.merged(max(1.0, (time.time() - since) / 3600 + 0.2))["dev"].items():
                for host, n in (d.get("hosts") or {}).items():
                    h = lookup_dom(host, L)
                    if h: x = dnsh[host.lower()]; x["n"] += n; x["info"] = h; x["cl"].add(ip)
        except Exception: pass
        BIG = re.compile(r"(^|\.)(google\.com|googleusercontent\.com|github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|dropbox(usercontent)?\.com|"
                         r"onedrive\.live\.com|1drv\.ms|sharepoint\.com|discord(app)?\.(com|net)|mediafire\.com|amazonaws\.com|cloudfront\.net|"
                         r"azureedge\.net|blob\.core\.windows\.net|firebasestorage\.googleapis\.com|cdn\.jsdelivr\.net|t\.me|telegram\.org|"
                         r"steamcommunity\.com|steampowered\.com)$", re.I)
        # ext52: alleen de grote platformen (BIG, verankerd) worden laag, ook bij een C2-treffer: dan staat er één kanaal of profiel
        # op de lijst (een dead drop op Telegram of Steam), niet het platform; de jacht kijkt het wel na. DGA_BENIGN zocht een stuk
        # tekst ('apple', 'cdn' …) en maakte zo ook apple-id-verify-login.top en cdn.<C2-domein> laag
        for dom, x in dnsh.items():
            c2 = is_c2(x["info"]); low = bool(BIG.search(dom))
            sev = "laag" if low else ("hoog" if c2 else "midden")
            cl = sorted(x["cl"])
            out.append(C.F(f"tl:dns:{cl[0] if cl else '?'}:{dom}", sev, f"{', '.join(lab(c_) for c_ in cl[:2])} zocht {dom} op (dreigingslijst)",
                           f"{htxt(x['info'])}. {x['n']}x opgevraagd" + (f", Unbound: {x.get('act')}" if x.get("act") else "") + "." +
                           (" Dit is een groot platform: waarschijnlijk staat er één kwaadaardige link op, het domein zelf is niet besmet." if low else ""),
                           x["n"], actie=None if low else "Zet dit domein in de Unbound-blocklist (Services > Unbound DNS > Blocklist) en kijk wat het toestel deed."))
            if c2 and cl: leads.append(hunt.L(f"jacht:c2dns:{cl[0]}:{dom}", f"DNS naar C2-domein {dom} vanaf {lab(cl[0])}", cl[0], 85, htxt(x["info"]), hunt.pre_int(cl[0])[:3]))
    # 3. WAN van buitenaf
    try:
        sh = shodan(c=c); fw = forwards()
        try: exp = set(json.loads(C.getmeta(c, "wan_verwacht") or "[]"))
        except Exception: exp = set()
        for ip, d in (sh.get("ips") or {}).items():
            if d.get("fout"): C.ERRORS.append(f"shodan {ip}: {d['fout']}"); continue
            own = lookup_ip(ip, L)
            if own: out.append(C.F(f"wan:lijst:{ip}", "midden", f"Je eigen WAN-IP {ip} staat op een dreigingslijst",
                                   f"{htxt(own)}. Meestal door een besmet toestel in je netwerk, of het adres had een slechte vorige eigenaar.", 1,
                                   actie="Controleer de 'tl:'-meldingen en je toestellen; vraag bij een vorige eigenaar je provider om een ander IP."))
            ports = [int(p) for p in d.get("ports") or []]
            for p in ports:
                if p in fw or p in exp: continue
                onb = getattr(fw, "onbekend", None)            # een regel met een onleesbare poortalias kan deze poort doorsturen
                out.append(C.F(f"wan:poort:{p}", "hoog" if p in RISKY and not onb else "midden", f"Poort {p}{' (' + RISKY[p] + ')' if p in RISKY else ''} is van buitenaf zichtbaar op {ip}",
                               f"Shodan zag poort {p} open op je WAN, maar er is geen port-forward voor en hij staat niet in je lijst 'verwachte poorten'. "
                               "Mogelijk luistert de firewall zelf (GUI, SSH, VPN) op WAN, of is dit oude Shodan-data (wekelijks ververst)."
                               + (f" Niet gecontroleerd: poortalias {', '.join(onb[:3])} in een port-forward was niet te lezen." if onb else ""), 1,
                               actie="Firewall > Rules > WAN nakijken; GUI/SSH nooit op WAN. Bewust open (VPN)? Zet de poort bij 'verwachte poorten' in 🌍 WAN & dreiging."))
            for cve in (d.get("vulns") or [])[:10]:
                out.append(C.F(f"wan:cve:{cve}", "hoog", f"Shodan ziet kwetsbaarheid {cve} op je WAN ({ip})",
                               f"Op basis van de softwareversies die je WAN toont (cpes: {', '.join((d.get('cpes') or [])[:3]) or '?'}). Poorten: {ports}.", 1,
                               actie=f"Zoek op welke dienst dit is (https://nvd.nist.gov/vuln/detail/{cve}) en update die, of sluit de port-forward."))
            bad = [t for t in d.get("tags") or [] if t in ("compromised", "malware", "c2", "botnet", "scanner", "tor", "proxy")]
            if bad: out.append(C.F(f"wan:tag:{ip}", "hoog" if set(bad) & {"compromised", "malware", "c2", "botnet"} else "midden",
                                   f"Shodan labelt je WAN-IP als: {', '.join(bad)}", f"Tags: {', '.join(d.get('tags') or [])}.", 1,
                                   actie="Zoek het toestel dat dit veroorzaakt (scanner/proxy/malware) via de 'tl:'- en Zenarmor-meldingen."))
            out.append(C.F(f"ov:wan:{ip}", "laag", f"WAN {ip} van buitenaf: " + (f"poorten {', '.join(map(str, ports))}" if ports else "geen open poorten gezien"),
                           f"Shodan InternetDB ({time.strftime('%d/%m %H:%M', time.localtime(sh.get('ts', 0)))}): hostnamen {', '.join((d.get('hostnames') or [])[:3]) or '-'}; "
                           f"tags {', '.join(d.get('tags') or []) or '-'}; CVE's {len(d.get('vulns') or [])}. Port-forwards: {', '.join(f'{p} ({n})' for p, n in list(fw.items())[:6]) or 'geen'}."))
    except Exception as ex: C.ERRORS.append(f"wan-check: {ex!r}"[:100])
    st = status()
    out.append(C.F("ov:dreiging", "laag", f"Dreigingslijsten: {ntot} indicatoren uit {sum(1 for f in FEEDS if (st.get(f['id']) or {}).get('n'))} lijsten",
                   "; ".join(f"{f['naam']}: " + (f"{st[f['id']].get('n', 0)} ({time.strftime('%d/%m %H:%M', time.localtime(st[f['id']]['ts']))})" if (st.get(f['id']) or {}).get('ts') else "niet geladen")
                             + (f" [{st[f['id']]['fout']}]" if (st.get(f['id']) or {}).get('fout') else "") for f in FEEDS)))
    _L["v"], _L["ts"] = leads[:3], int(time.time())
    return out

_L = {"v": [], "ts": 0}


def f_dreiging(s, a, arg):
    q = str(arg or "").strip().lower()
    if not q: return "Geef een IP of domein."
    h = lookup_ip(q) if IPRE.fullmatch(q) else lookup_dom(q)
    return (f"{q} staat op: {htxt(h)}" if h else f"{q} staat op geen enkele lokale dreigingslijst ({', '.join(f['id'] for f in FEEDS)}).")[:600]


def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext, hunt, triage, chat, investigate as I  # noqa: F401
    new = {}
    for k, v in C.CATS.items():
        new[k] = v
        if k == "crowdsec": new["dreiging"] = "Dreigingslijsten & WAN (abuse.ch, Shodan)"
    if "dreiging" not in new: new["dreiging"] = "Dreigingslijsten & WAN (abuse.ch, Shodan)"
    C.CATS.clear(); C.CATS.update(new)
    C.COLL["dreiging"] = C._wrap("dreiging", col_dreiging)
    try:
        import ext7; C.COLL["dreiging"] = ext7.timed("verzamelen dreiging", C.COLL["dreiging"])
    except Exception: pass
    try:
        import ext20; f0 = C.COLL["dreiging"]; C.COLL["dreiging"] = lambda c, s: ext20.apply_facts("dreiging", f0(c, s), c)
    except Exception: pass
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    ol = hunt.leads
    def leads(s, now):
        base = ol(s, now); have = {l["key"] for l in base}
        return base + [l for l in (_L["v"] if now - _L["ts"] < 3 * 3600 else []) if l["key"] not in have]
    hunt.leads = leads
    chat.FUNCS["dreiging"] = f_dreiging
    chat.HELP += 'dreiging {"zoek":"ip of domein"}: staat dit op een dreigingslijst (abuse.ch Feodo/URLhaus/ThreatFox, Spamhaus DROP, Emerging Threats)?\n'
    try:
        import ext12; ext12.HUNT_TOOLS.update({"dreiging"})
    except Exception: pass
    otc = I.Ctx.t_crowdsec
    def t_crowdsec(s, ip):
        r = otc(s, ip)
        try:
            h = lookup_ip(str(ip).strip())
            if h: r = f"{r} | Dreigingslijsten: {htxt(h)}"
        except Exception: pass
        return r
    I.Ctx.t_crowdsec = t_crowdsec
    try:   # noodmelding (ext17) bij contact met C2
        import ext17
        if not any(r[0] == "dreiging" for r in ext17.RULES):
            ext17.RULES.insert(1, ("dreiging", "Contact met een botnet-/malwareserver (dreigingslijsten)", "ramp", ("tl:c2", "tl:dns")))
            ext17.DEFAULT["rules"]["dreiging"] = True
    except Exception as ex: print("ext23 noodmelding:", repr(ex), file=sys.stderr)


# ---------- web ----------
def routes(app, guard):
    from fastapi import Depends, Request
    from kern.web import json_body
    from fastapi.responses import Response
    import collect
    install(collect)

    @app.get("/dreiging.js")
    def js(): return Response(DJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/dreiging")
    def get():
        c = collect.db()
        try:
            try: sh = json.loads(collect.getmeta(c, "wan_shodan") or "{}")
            except Exception: sh = {}
            try: exp = json.loads(collect.getmeta(c, "wan_verwacht") or "[]")
            except Exception: exp = []
            items = []
            try:
                for r in c.execute("SELECT key, severity, titel, last_seen FROM f_dreiging WHERE key NOT LIKE 'ov:%' ORDER BY last_seen DESC LIMIT 40"): items.append(dict(r))
            except Exception: pass
        finally: c.close()
        try: fw = forwards()
        except Exception: fw = {}
        for ip in ((sh or {}).get("ips") or {}).values():      # ook een open poort in een breed doorgestuurd bereik
            for p in ip.get("ports") or []:
                if int(p) in fw: fw.setdefault(int(p), fw.get(int(p)))
        st = status()
        return {"wan": sh, "verwacht": exp, "forwards": fw, "risky": RISKY, "sleutel": bool(KEY), "items": items,
                "feeds": [{"id": f["id"], "naam": f["naam"], **(st.get(f["id"]) or {})} for f in FEEDS], "shodan_aan": aan("INZ_SHODAN", True)}

    @app.post("/api/dreiging/verwacht")
    def verwacht(rq: Request, j: dict = Depends(json_body)):
        guard(rq)
        ps = sorted({int(p) for p in j.get("poorten") or [] if str(p).isdigit() and 0 < int(p) < 65536})
        c = collect.db()
        try: collect.setmeta(c, "wan_verwacht", json.dumps(ps)); c.commit(); return {"ok": True, "poorten": ps}
        finally: c.close()

    @app.post("/api/dreiging/ververs")
    def ververs(rq: Request):
        guard(rq)
        st = refresh(force=True); sh = shodan(force=True)
        return {"ok": True, "feeds": st, "wan": sh, "shodan_aan": aan("INZ_SHODAN", True)}

    @app.get("/api/dreiging/zoek")
    def zoek(q: str):
        q = q.strip().lower()[:200]
        h = lookup_ip(q) if IPRE.fullmatch(q) else lookup_dom(q)
        return {"q": q, "treffers": [{"bron": s, "info": i} for s, i in h]}


DJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const css=`#dov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:5vh 10px;background:rgba(0,0,0,.6);overflow:auto}#dov.on{display:flex}
#dov .card{width:100%;max-width:980px}.dgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:10px;margin:10px 0}
.dbox{border:1px solid rgba(255,255,255,.08);border-radius:10px;padding:12px 14px;background:rgba(255,255,255,.03);font-size:12.5px}
.dbox h3{margin:0 0 8px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted,#999);font-weight:400}
.dln{display:flex;justify-content:space-between;gap:10px;padding:4px 0;border-bottom:1px solid rgba(255,255,255,.04)}.dln span:last-child{color:var(--muted,#999);text-align:right}
.dport{display:inline-block;padding:3px 9px;margin:3px 4px 3px 0;border-radius:999px;border:1px solid rgba(255,255,255,.2);font-size:12px}
.dport.ok{border-color:rgba(143,214,164,.5);color:var(--ok,#8fd6a4)}.dport.bad{border-color:rgba(229,139,139,.6);color:var(--err,#e58b8b)}.dport.mid{border-color:rgba(230,181,107,.6);color:var(--mid,#e6b56b)}
#dov input{padding:8px 10px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:12.5px}
.dsev{font-size:10.5px;text-transform:uppercase;margin-right:6px}.dsev.hoog{color:var(--err,#e58b8b)}.dsev.midden{color:var(--mid,#e6b56b)}.dsev.laag{color:var(--muted,#999)}`;
document.head.append(el('style',{textContent:css}));
const OV=el('div',{id:'dov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const body=el('div'),msg=el('span',{style:'font-size:12.5px;color:var(--muted,#999)'});
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# wan-en-dreiging'})),
  el('div',{class:'body'},el('h1',{textContent:'🌍 WAN & dreigingslijsten',style:'font-size:20px'}),body,
    el('div',{class:'row',style:'margin:12px 0 0;align-items:center'},el('button',{class:'btn alt',textContent:'Nu verversen (lijsten + Shodan)',onclick:async()=>{msg.textContent='bezig… (tot 1 min)';const r=await post('/api/dreiging/ververs');msg.textContent=r.ok?'ververst ✓':'mislukt';load();}}),
      el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')}),msg))));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
async function load(){
  body.textContent='laden…';const j=await (await fetch('/api/dreiging',{cache:'no-store'})).json();body.textContent='';
  const g=el('div',{class:'dgrid'});const exp=new Set(j.verwacht),fw=j.forwards||{};
  for(const[ip,d]of Object.entries((j.wan||{}).ips||{})){
    const b=el('div',{class:'dbox'},el('h3',{textContent:'WAN '+ip+' volgens Shodan · '+t((j.wan||{}).ts)}));
    if(d.fout){b.append(el('div',{textContent:'fout: '+d.fout,style:'color:var(--err,#e58b8b)'}));g.append(b);continue;}
    const pw=el('div');for(const p of d.ports||[]){const s=String(p),ok=fw[s]||exp.has(p);pw.append(el('span',{class:'dport '+(ok?'ok':(j.risky[s]?'bad':'mid')),textContent:p+(j.risky[s]?' '+j.risky[s]:'')+(fw[s]?' → '+fw[s]:exp.has(p)?' (verwacht)':''),title:ok?'verklaard':'niet verklaard: geen port-forward en niet verwacht'}));}
    if(!(d.ports||[]).length)pw.append(el('span',{textContent:d.leeg?'Shodan ziet geen open poorten 👍':'geen poorten'}));
    b.append(pw,el('div',{class:'dln'},el('span',{textContent:'Kwetsbaarheden'}),el('span',{textContent:(d.vulns||[]).join(', ')||'geen',style:(d.vulns||[]).length?'color:var(--err,#e58b8b)':''})),
      el('div',{class:'dln'},el('span',{textContent:'Tags'}),el('span',{textContent:(d.tags||[]).join(', ')||'-'})),el('div',{class:'dln'},el('span',{textContent:'Hostnamen'}),el('span',{textContent:(d.hostnames||[]).slice(0,3).join(', ')||'-'})),
      el('div',{class:'dln'},el('span',{textContent:'Software (cpe)'}),el('span',{textContent:(d.cpes||[]).slice(0,3).join(', ')||'-'})));
    g.append(b);}
  if(!Object.keys((j.wan||{}).ips||{}).length)g.append(el('div',{class:'dbox'},el('h3',{textContent:'WAN'}),el('div',{textContent:'Nog niet gecontroleerd (gebeurt bij de volgende analyse of met "Nu verversen").'})));
  const inp=el('input',{type:'text',value:j.verwacht.join(', '),placeholder:'bv. 51820, 443',style:'width:100%;margin:6px 0'});
  g.append(el('div',{class:'dbox'},el('h3',{textContent:'Port-forwards en verwachte poorten'}),...(Object.entries(fw).length?Object.entries(fw).map(([p,n])=>el('div',{class:'dln'},el('span',{textContent:'poort '+p}),el('span',{textContent:n}))):[el('div',{class:'dln',textContent:'geen port-forwards gevonden'})]),
    el('div',{style:'margin-top:8px;color:var(--muted,#999)',textContent:'Bewust open zonder port-forward (VPN op de firewall, ...):'}),inp,
    el('button',{class:'btn alt',style:'padding:7px 12px;font-size:12px',textContent:'Opslaan',onclick:async()=>{const ps=inp.value.split(/[ ,;]+/).filter(Boolean);const r=await post('/api/dreiging/verwacht',{poorten:ps});msg.textContent=r.ok?'verwachte poorten opgeslagen ✓':'mislukt';load();}})));
  const fb=el('div',{class:'dbox'},el('h3',{textContent:'Dreigingslijsten'+(j.sleutel?'':' · zonder abuse.ch-sleutel')}));
  for(const f of j.feeds)fb.append(el('div',{class:'dln'},el('span',{textContent:f.naam}),el('span',{textContent:f.ts?(f.n+' · '+t(f.ts)):(f.fout||'nog niet geladen'),style:f.fout?'color:var(--mid,#e6b56b)':''})));
  if(!j.sleutel)fb.append(el('div',{style:'margin-top:8px;color:var(--muted,#999)',textContent:'ThreatFox (en mogelijk URLhaus) vragen een gratis Auth-Key: maak er een op auth.abuse.ch en zet ABUSECH_KEY=... in /etc/aiverslag.env.'}));
  const q=el('input',{type:'text',placeholder:'IP of domein opzoeken…',style:'width:100%;margin-top:8px'}),qr=el('div',{style:'margin-top:6px'});
  q.onkeydown=async e=>{if(e.key!=='Enter')return;const r=await (await fetch('/api/dreiging/zoek?q='+encodeURIComponent(q.value))).json();qr.textContent=r.treffers.length?r.treffers.map(x=>x.bron+': '+x.info).join(' · '):'staat op geen enkele lijst';};
  fb.append(q,qr);g.append(fb);
  const ib=el('div',{class:'dbox',style:'grid-column:1/-1'},el('h3',{textContent:'Recente treffers ('+j.items.length+')'}));
  if(!j.items.length)ib.append(el('div',{textContent:'Geen treffers. 👍'}));
  for(const x of j.items)ib.append(el('div',{class:'dln'},el('span',null,el('span',{class:'dsev '+x.severity,textContent:x.severity}),x.titel),el('span',{textContent:t(x.last_seen)})));
  g.append(ib);body.append(g);
}
const btn=el('button',{class:'btn alt',id:'bDreig',textContent:'🌍 WAN & dreiging',onclick:()=>{OV.classList.add('on');load();}});
const place=()=>{const a=$('bVlan')||$('bApp')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,1800);
})();
"""
