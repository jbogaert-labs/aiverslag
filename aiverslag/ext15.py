# ext15: meer uit de OPNsense-diensten zelf.
#  - logs van plugins (Squid, ClamAV, C-ICAP, Cloudflared, DNSCrypt, Maltrail, Kea, routing, ...): welke log-endpoints
#    bestaan wordt 1x per dag automatisch getest; daarna leest elke run de nieuwe regels
#      * Squid: per apparaat aantal requests, geweigerde requests (TCP_DENIED), top domeinen
#      * ClamAV/C-ICAP: gevonden virussen (FOUND) = hoog, freshclam-fouten
#      * overige: fout- en waarschuwingsregels gegroepeerd (zoals de gewone logs)
#  - ClamAV: leeftijd van de virusdefinities
#  - Monit: services/checks die falen
#  - Unbound: aandeel SERVFAIL, cache-hits en trage recursie (DNS-gezondheid)
#  - firewallregels: hits per regel (chattool 'regels'), WAN-regels die verkeer doorlaten
#  - configuratie-back-ups: waarschuwing als er al lang geen back-up is
#  Categorie 'OPNsense-diensten'. Tools: dienstlog, squid, regels.
# Laden:  onderaan collect.py (na ext14):  import ext15; ext15.install(sys.modules[__name__])
import os, re, sys, json, time, hashlib, collections

E = os.environ.get
C = ext2 = None
Counter, defaultdict = collections.Counter, collections.defaultdict
CAND = [x.strip() for x in E("LOG_CANDIDATES",
        "squid/access,squid/cache,clamav/clamd,clamav/freshclam,cicap/server,cicap/access,cloudflared/cloudflared,core/cloudflared,"
        "dnscryptproxy/main,dnscryptproxy/nx,maltrail/maltrail,maltrail/error,core/maltrail,core/kea,core/routing,core/portalauth,"
        "core/wireguard,core/ipsec,core/openvpn,monit/monit,core/monit,core/hostwatch,core/ntpd").split(",") if x.strip()]
BODY = {"current": 1, "rowCount": 500, "searchPhrase": ""}
BAD = re.compile(r"fail|error|denied|invalid|refused|unauthor|critical|panic|timeout|unreachable|disconnect|warn|found|expired|outdated", re.I)


def q(path, body=None): return ext2.qapi(path, body)

def sources(c):
    """Welke log-endpoints geven data? 1x per dag testen."""
    try: st = json.loads(C.getmeta(c, "logsrc") or "{}")
    except Exception: st = {}
    if st.get("ts", 0) > time.time() - 86400: return st.get("ok", [])
    ok = []
    for s_ in CAND:
        r = q(f"/api/diagnostics/log/{s_}", {"current": 1, "rowCount": 3, "searchPhrase": ""})
        if isinstance(r, dict) and isinstance(r.get("rows"), list) and (r.get("total") or r["rows"]): ok.append(s_)
    C.setmeta(c, "logsrc", json.dumps({"ts": int(time.time()), "ok": ok}))
    return ok

def rows(src, since):
    return [x for x in C.rows_of(q(f"/api/diagnostics/log/{src}", BODY)) if C.recent(x, since)]

def line(x): return str(x.get("line") or x.get("message") or "")

# Normale ruis van cloudflared: een UDP-sessie (QUIC/DNS via de tunnel) die na een tijd zonder verkeer sluit, of een verbinding die de
# client zelf afbreekt. Geen storing van de tunnel; die blijven zichtbaar via de gewone fout-/waarschuwingsregels (en v2/kennis.py).
RUIS = {"cloudflared": re.compile(r"datagram handler|no recent network activity|context canceled|stream \d+ canceled by remote|"
                                  r"session idle timeout|use of closed network connection", re.I)}


def ruis(src, l):
    for k, r in RUIS.items():
        if k in src and r.search(l):
            return True
    return False

def col_logs(c, since):
    out = []
    for src in sources(c):
        R = rows(src, since)
        if not R: continue
        if src.startswith("squid/access"):
            per = defaultdict(lambda: {"n": 0, "den": 0, "dom": Counter()})
            for x in R:
                p = line(x).split()
                if len(p) < 7: continue
                cl, code, url = p[2], p[3], p[6]
                d = per[cl]; d["n"] += 1; d["den"] += "DENIED" in code
                m = re.match(r"(?:\w+://)?([^/:]+)", url)
                if m: d["dom"][m.group(1)] += 1
            for cl, d in per.items():
                if d["den"] >= 20:
                    out.append(C.F(f"squid:denied:{cl}", "midden", f"Squid weigerde {d['den']} requests van {cl}",
                                   f"{d['den']} van {d['n']} requests geweigerd (TCP_DENIED). Top domeinen: {C.top(d['dom'], 4)}.", d["den"]))
            top = sorted(per.items(), key=lambda kv: -kv[1]["n"])[:5]
            out.append(C.F("ov:squid", "laag", f"Squid: {sum(d['n'] for d in per.values())} requests van {len(per)} apparaten",
                           " | ".join(f"{cl}: {d['n']} ({d['den']} geweigerd), top {C.top(d['dom'], 2)}" for cl, d in top)))
            continue
        if src.startswith(("clamav", "cicap")):
            for x in R:
                l = line(x)
                if re.search(r"\bFOUND\b", l):
                    out.append(C.F("av:found:" + hashlib.md5(l.encode()).hexdigest()[:10], "hoog", "Virusscanner vond iets: " + C.clip(l.split("FOUND")[0][-80:], 80),
                                   f"{src}: {C.clip(l, 300)}", 1, actie="Zoek uit welk apparaat dit bestand downloadde (IP in de regel) en scan dat apparaat."))
        g = defaultdict(lambda: [0, ""])
        for x in R:
            l = line(x); sv = str(x.get("severity", "")).lower()
            if not (sv in ("emergency", "alert", "critical", "error", "warning") or BAD.search(l)) or re.search(r"\bFOUND\b", l) or ruis(src, l): continue
            k = re.sub(r"\d+", "#", l)[:110]; g[k][0] += 1; g[k][1] = l
        for norm, (n, smp) in sorted(g.items(), key=lambda kv: -kv[1][0])[:6]:
            out.append(C.F(f"dl:{src}:{hashlib.md5(norm.encode()).hexdigest()[:10]}", "midden" if n >= 20 else "laag",
                           f"[{src}] {C.clip(norm, 80)}", f"{n}x. Voorbeeld: {C.clip(smp, 250)}", n))
    return out

def col_status(c, since):
    out = []
    # ClamAV-definities
    v = q("/api/clamav/service/version")
    vs = str((v or {}).get("version") if isinstance(v, dict) else v or "")
    m = re.search(r"/\d+/(\w{3} \w{3}\s+\d+ [\d:]+ \d{4})", vs)
    if m:
        try:
            age = (time.time() - time.mktime(time.strptime(" ".join(m.group(1).split()), "%a %b %d %H:%M:%S %Y"))) / 86400
            if age > 3:
                out.append(C.F("av:defs", "midden", f"ClamAV-virusdefinities zijn {age:.0f} dagen oud", f"Versie: {C.clip(vs, 120)}.", 1,
                               actie="Services > ClamAV: freshclam controleren (internet/DNS voor de firewall zelf)."))
        except ValueError: pass
    # Monit
    mo = q("/api/monit/status/get")
    txt = re.sub(r"<[^>]+>", "\n", str((mo or {}).get("status", "")) if isinstance(mo, dict) else "")
    cur = None
    for l in txt.splitlines():
        l = l.strip()
        h = re.match(r"(Process|File|Filesystem|System|Host|Program|Directory|Remote Host|Network)\s+'([^']+)'", l)
        if h: cur = f"{h.group(1)} {h.group(2)}"; continue
        if cur and re.match(r"status\s", l, re.I) and not re.search(r"\b(OK|Running|Accessible|Online|Status ok)\b", l, re.I):
            out.append(C.F(f"monit:{hashlib.md5(cur.encode()).hexdigest()[:8]}", "midden", f"Monit: {cur} — {C.clip(l[6:].strip(), 60)}",
                           "Monit meldt dat deze controle faalt.", 1)); cur = None
    # Unbound-gezondheid
    st = q("/api/unbound/diagnostics/stats")
    d = (st or {}).get("data") if isinstance(st, dict) else None
    flat = {}
    def fl(x, p=""):
        if isinstance(x, dict):
            for k, v2 in x.items(): fl(v2, f"{p}.{k}" if p else str(k))
        else: flat[p] = x
    fl(d or {})
    g = lambda pat: sum(C.num(v2) for k, v2 in flat.items() if re.fullmatch(pat, k))
    qs, sf, hits = g(r"total\.num\.queries"), g(r"num\.answer\.rcode\.SERVFAIL"), g(r"total\.num\.cachehits")
    rec = g(r"total\.recursion\.time\.avg")
    if qs:
        try: prev = json.loads(C.getmeta(c, "ub_stats") or "null")
        except Exception: prev = None
        C.setmeta(c, "ub_stats", json.dumps([qs, sf, hits]))
        if prev and qs > prev[0]:
            dq, dsf, dh = qs - prev[0], sf - prev[1], hits - prev[2]
            if dq >= 200 and dsf / dq >= 0.05:
                out.append(C.F("ub:servfail", "midden", f"DNS: {dsf / dq * 100:.0f}% van de queries mislukt (SERVFAIL)",
                               f"{int(dsf)} van {int(dq)} queries sinds de vorige run. Vaak een upstream/DNSSEC- of forwardprobleem.", int(dsf)))
            out.append(C.F("ov:unbound", "laag", f"Unbound: {int(dq)} queries sinds vorige run, {dh / max(1, dq) * 100:.0f}% uit cache",
                           f"SERVFAIL {dsf / max(1, dq) * 100:.1f}%, gemiddelde recursietijd {rec * 1000:.0f} ms."))
    # configuratie-back-ups
    pv = q("/api/core/backup/providers")
    ids = list((pv or {}).get("items", {}).keys()) if isinstance(pv, dict) and isinstance(pv.get("items"), dict) else ["this"]
    newest = 0
    for i in ids[:4]:
        for b in C.rows_of(q(f"/api/core/backup/backups/{i}")):
            t = b.get("time") or b.get("timestamp")
            try: newest = max(newest, float(t))
            except (TypeError, ValueError): pass
    if newest and time.time() - newest > 14 * 86400:
        out.append(C.F("bak:oud", "midden", f"Laatste configuratie-back-up is {(time.time() - newest) / 86400:.0f} dagen oud",
                       "Na een defect of foute wijziging is de configuratie dan moeilijk terug te zetten.", 1,
                       actie="System > Configuration > Backups: download een back-up of zet automatische back-up (Nextcloud/Google Drive) aan."))
    # firewallregels die vanaf WAN verkeer doorlaten
    rs = q("/api/firewall/filter_util/ruleStats"); stats = (rs or {}).get("stats", {}) if isinstance(rs, dict) else {}
    rules = C.rows_of(q("/api/firewall/filter/searchRule", {"current": 1, "rowCount": 2000, "searchPhrase": ""}))
    wanp = []
    for r in rules:
        s_ = stats.get(r.get("uuid")) or {}
        if str(r.get("action", "")).lower() == "pass" and re.search(r"wan", str(r.get("%interface") or r.get("interface")), re.I) and C.num(s_.get("packets")):
            wanp.append((int(C.num(s_.get("packets"))), C.clip(r.get("description") or r.get("uuid"), 50)))
    if wanp:
        wanp.sort(reverse=True)
        out.append(C.F("ov:wanregels", "laag", f"{len(wanp)} WAN-pass-regels met verkeer", " | ".join(f"{d}: {p} pakketten" for p, d in wanp[:6])))
    return out

def col_diensten(c, since):
    out = []
    for fn in (col_logs, col_status):
        try: out += fn(c, since)
        except Exception as ex: C.ERRORS.append(f"{fn.__name__}: {ex!r}"[:100]); print("ext15", fn.__name__, repr(ex), file=sys.stderr)
    return out


# ---------- tools ----------
def f_dienstlog(s, a, arg):
    c = s.c; ok = sources(c)
    src = str(a.get("bron") or "").strip(); zoek = str(a.get("zoek") or arg or "").strip()
    if src not in ok: return f"Beschikbare bronnen: {', '.join(ok) or 'geen'}. Geef bron en optioneel zoek."
    R = C.rows_of(q(f"/api/diagnostics/log/{src}", {"current": 1, "rowCount": 40, "searchPhrase": zoek}))
    return (f"{len(R)} regels uit {src}: " + " | ".join(f"{str(x.get('timestamp', ''))[5:16]} {C.clip(line(x), 150)}" for x in R[:10]))[:900] if R else "Geen regels."

def f_squid(s, a, arg):
    cl = str(a.get("client") or a.get("ip") or arg or "").strip()
    R = C.rows_of(q("/api/diagnostics/log/squid/access", {"current": 1, "rowCount": 500, "searchPhrase": cl}))
    if not R: return "Geen Squid-gegevens (proxy niet in gebruik of log leeg)."
    dom, codes = Counter(), Counter()
    for x in R:
        p = line(x).split()
        if len(p) >= 7:
            codes[p[3].split("/")[0]] += 1
            m = re.match(r"(?:\w+://)?([^/:]+)", p[6])
            if m: dom[m.group(1)] += 1
    return f"Squid ({len(R)} regels{' voor ' + cl if cl else ''}): codes {C.top(codes, 4)}; domeinen {C.top(dom, 6)}."

def f_regels(s, a, arg):
    rs = q("/api/firewall/filter_util/ruleStats"); stats = (rs or {}).get("stats", {}) if isinstance(rs, dict) else {}
    rules = C.rows_of(q("/api/firewall/filter/searchRule", {"current": 1, "rowCount": 2000, "searchPhrase": ""}))
    if not rules: return "Geen regels opgehaald."
    z = str(a.get("zoek") or arg or "").lower(); L = []
    for r in rules:
        d = f"{r.get('action')} {r.get('%interface') or r.get('interface')} {r.get('source_net')}->{r.get('destination_net')}:{r.get('destination_port') or '*'} {r.get('description') or ''}"
        if z and z not in d.lower(): continue
        s_ = stats.get(r.get("uuid")) or {}
        L.append((int(C.num(s_.get("packets"))), int(C.num(s_.get("evaluations"))), C.clip(d, 110), str(r.get("enabled", "1"))))
    L.sort(reverse=True)
    dead = sum(1 for p, e, _, en in L if en in ("1", "true") and not p)
    return (f"{len(L)} regels, {dead} actieve zonder treffers sinds de laatste herstart/reset. Meeste verkeer: " +
            " | ".join(f"{d} ({p} pakketten)" for p, e, d, en in L[:8]))[:900]


def install(mod):
    global C, ext2
    if C is not None: return
    C = mod
    import ext2 as _2, chat, triage  # noqa: F401
    ext2 = _2
    new = {}
    for k, v in C.CATS.items():
        new[k] = v
        if k == "logs": new["opndiensten"] = "OPNsense-diensten (proxy, antivirus, DNS, monit)"
    if "opndiensten" not in new: new["opndiensten"] = "OPNsense-diensten (proxy, antivirus, DNS, monit)"
    C.CATS.clear(); C.CATS.update(new)
    C.COLL["opndiensten"] = C._wrap("opndiensten", col_diensten)
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    chat.FUNCS.update({"dienstlog": f_dienstlog, "squid": f_squid, "regels": f_regels})
    chat.HELP += ('dienstlog {"bron":"squid/access|clamav/clamd|...","zoek":".."}: logs van OPNsense-plugins (zonder bron: lijst van bronnen)\n'
                  'squid {"client":"ip"}: webproxy-verkeer per apparaat (codes, domeinen)\n'
                  'regels {"zoek":".."}: firewallregels met aantal treffers (pakketten) per regel\n')
    try:
        import ext12; ext12.HUNT_TOOLS.update({"dienstlog", "squid"})
    except Exception: pass
