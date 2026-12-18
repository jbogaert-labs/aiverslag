# ext4: CrowdSec via plugin-API, hostdiscovery (nieuwe apparaten), namen, NTP, gastportaal, hostinfo-tool
import re, sys, json, time, datetime, collections

C = X = X2 = I = None
SEARCH_N = 2000

def ts(v):
    if v in (None, ""): return None
    try:
        f = float(v); return f / 1000 if f > 1e11 else f
    except (TypeError, ValueError): pass
    try: return datetime.datetime.fromisoformat(str(v).replace("Z", "+00:00").replace(" ", "T", 1)).timestamp()
    except Exception: return None

def qs(path, n=SEARCH_N):
    for r in (X2.qapi(f"{path}?current=1&rowCount={n}"), X2.qapi(path, {"current": 1, "rowCount": n, "searchPhrase": ""}), X2.qapi(path)):
        rows = C.rows_of(r)
        if rows: return rows
    return []

# ---------- CrowdSec via plugin-API ----------
def cs_alerts(): return qs("/api/crowdsec/alerts/search", 500)

def col_cs_alerts(c, since):
    rows = cs_alerts(); now = time.time()
    day = [x for x in rows if (ts(x.get("created")) or now) >= now - 86400]
    if not day: return []
    ips = collections.Counter(str(x.get("value") or "?") for x in day)
    sc = collections.Counter(str(x.get("reason") or "?") for x in day)
    cn = collections.Counter(str(x.get("country") or "?") for x in day)
    asn = collections.Counter(str(x.get("as") or "?")[:28] for x in day)
    ext = [i for i in ips if not C.priv(i) and not C.skipip(i)]
    intl = [i for i in ips if C.priv(i)]
    banned = sum(1 for x in day if x.get("decisions") not in (None, "", [], 0, "0"))
    hard = any(re.search(r"cve|gui-bf", s) for s in sc)
    sev = "hoog" if hard else "midden" if intl else "laag"
    f = (f"{len(day)} lokale alerts (24u) van {len(ext)} externe en {len(intl)} interne IP's; {banned} met ban-beslissing. "
         f"Scenario's: {C.top(sc, 5)}. Landen: {C.top(cn, 5)}. AS: {C.top(asn, 3)}. Top IP's: {C.top(ips, 5)}."
         + (f" Intern betrokken: {', '.join(intl[:4])}." if intl else ""))
    return [C.F("csx:alerts", sev, f"CrowdSec: {len(day)} lokale alerts in 24 uur", f, len(day),
                actie="Controleer het interne apparaat; het kan een false positive of een besmet apparaat zijn." if intl else None)]

def col_cs_health(c, since):
    out = []; now = time.time()
    for b in C.rows_of(X2.qapi("/api/crowdsec/bouncers/search")):
        t = ts(b.get("last_seen")); nm = C.clip(b.get("name"), 40)
        if t and now - t > 3600 and not nm.startswith("aiverslag"):
            out.append(C.F("csx:bstale:" + nm, "midden", f"CrowdSec-bouncer {nm}: laatste contact {(now - t) / 3600:.0f} uur geleden",
                           f"De bouncer meldt laatst om {time.strftime('%d/%m %H:%M', time.localtime(t))}. Kan een weergave-effect zijn; controleer of de pf-tabel nog gevuld is.", 1,
                           actie="Op de firewall: pfctl -s Tables | grep -i crowdsec, en cscli bouncers list."))
    names, cnt = [], {}
    for kind in ("collections", "scenarios", "parsers"):
        en = [str(x.get("name")) for x in qs(f"/api/crowdsec/{kind}/search", 500) if "enabled" in str(x.get("status", "")).lower()]
        cnt[kind] = len(en); names += en
    if names:
        C.setmeta(c, "cs_hub", json.dumps(sorted(names))[:6000])
        out.append(C.F("ov:cs_hub", "laag", f"CrowdSec-detectie: {cnt['collections']} collecties, {cnt['scenarios']} scenario's, {cnt['parsers']} parsers",
                       "Actieve onderdelen zijn opvraagbaar via het cs_hub-tool."))
    return out

def f_cs_al(s, a, arg):
    rows = cs_alerts()
    if not rows: return "Geen CrowdSec-alerts via de plugin-API."
    t = (arg or "").lower()
    hit = [x for x in rows if not t or t == str(x.get("value", "")).lower() or t in str(x.get("reason", "")).lower()]
    if not hit: return f"Geen lokale CrowdSec-alerts hiervoor (van {len(rows)} in de plugin-lijst)."
    cn = lambda k: collections.Counter(str(x.get(k) or "?") for x in hit)
    tt = [v for v in (ts(x.get("created")) for x in hit) if v]
    return (f"{len(hit)} alerts van {len(rows)}. Scenario's {C.top(cn('reason'), 4)}; landen {C.top(cn('country'), 3)}; "
            f"IP's {C.top(cn('value'), 4)}; laatste {I.fmt(max(tt)) if tt else '?'}.")[:900]

# ---------- nieuwe apparaten via hostdiscovery ----------
def col_hd(c, since):
    rows = qs("/api/hostdiscovery/service/search", 3000)
    if not rows: return [], False
    c.execute("CREATE TABLE IF NOT EXISTS hd_seen(mac TEXT PRIMARY KEY, ts INTEGER)")
    init = C.getmeta(c, "hd_init") is not None
    by = collections.defaultdict(list)
    for x in rows:
        mac = str(x.get("ether_address") or "").lower(); ip = str(x.get("ip_address") or "")
        if mac and ip and not C.skipip(ip): by[mac].append(x)
    new = []
    for mac, L in by.items():
        if c.execute("SELECT 1 FROM hd_seen WHERE mac=?", (mac,)).fetchone(): continue
        c.execute("INSERT INTO hd_seen VALUES(?,?)", (mac, int(time.time()))); new.append((mac, L))
    C.setmeta(c, "hd_init", "1"); c.commit()
    if not (init and new): return [], True
    rnd = lambda m: len(m) > 1 and m[1] in "26ae"
    lines = [f"{m} ({(L[0].get('organization_name') or 'onbekende fabrikant')[:30]}{', willekeurig MAC' if rnd(m) else ''}): "
             f"{', '.join(sorted({str(x.get('ip_address')) for x in L})[:3])} op {L[0].get('interface_name')}" for m, L in new[:8]]
    sev = "laag" if all(rnd(m) for m, _ in new) else "midden"
    return [C.F("hd:new", sev, f"{len(new)} nieuw(e) apparaat/apparaten ontdekt", "; ".join(lines) + (f" (+{len(new) - 8})" if len(new) > 8 else "") +
                ". Een willekeurig MAC is meestal een telefoon met privacy-adres.", len(new),
                actie="Controleer of je deze apparaten kent (Interfaces > Diagnostics > Host discovery).")], True

# ---------- NTP en gastportaal ----------
def col_ntp(c, since):
    rows = qs("/api/ntpd/service/status", 50)
    if not rows: return []
    ok = [r for r in rows if str(r.get("status", "")).strip() in ("*", "+", "o", "#") or "sys" in str(r.get("status", "")).lower()]
    out = [C.F("ov:ntp", "laag", f"NTP: {len(ok)} van {len(rows)} peers in gebruik",
               f"Offset {ok[0].get('offset')} ms, delay {ok[0].get('delay')}." if ok else "Geen peer geselecteerd.")]
    if not ok:
        out.append(C.F("ntp:sync", "midden", "Firewall-klok niet gesynchroniseerd met NTP",
                       f"{len(rows)} peers gevonden maar geen enkele is geselecteerd. Foute tijd breekt certificaten en logcorrelatie.", 1,
                       actie="Controleer Services > Network Time > Status."))
    return out

def col_gast(c, since):
    rows = qs("/api/captiveportal/session/search", 200)
    if not rows: return []
    tot = lambda x: C.num(x.get("bytes_in")) + C.num(x.get("bytes_out"))
    top = sorted(rows, key=lambda x: -tot(x))[:3]
    return [C.F("ov:gast", "laag", f"Gastportaal: {len(rows)} sessie(s)",
                " | ".join(f"{x.get('ipAddress')} {x.get('userName') or '?'} {tot(x) / 1e6:.0f} MB" for x in top))]

# ---------- namen en hostinfo ----------
def name_map():
    m = collections.defaultdict(set)
    for x in qs("/api/unbound/settings/searchHostOverride"):
        ip = str(x.get("server") or "")
        if ip and x.get("hostname"): m[ip].add(f"{x.get('hostname')}.{x.get('domain')}".strip("."))
    for x in qs("/api/dnsmasq/settings/searchHost"):
        ip = str(x.get("ip") or "")
        if ip and x.get("host"): m[ip].add(f"{x.get('host')}.{x.get('domain') or ''}".strip("."))
    return m

def f_hostinfo(s, a, arg):
    ip = str(arg or "").strip()
    if not I.isip(ip): return "IP verwacht."
    bits = []
    nm = sorted(name_map().get(ip, []))
    if nm: bits.append("DNS-namen: " + ", ".join(nm[:4]))
    for x in s.leases:
        if x.get("address") == ip: bits.append(f"lease: {x.get('hostname') or '?'}"); break
    hd = [x for x in qs("/api/hostdiscovery/service/search", 3000) if str(x.get("ip_address")) == ip]
    if hd:
        h = hd[0]; f0, l0 = ts(h.get("first_seen")), ts(h.get("last_seen"))
        bits.append(f"MAC {h.get('ether_address')}, fabrikant {h.get('organization_name') or 'onbekend'}, interface {h.get('interface_name')}, "
                    f"eerst gezien {I.fmt(f0) if f0 else '?'}, laatst {I.fmt(l0) if l0 else '?'}")
    bits.append(s.tool("arp", ip))
    return ("Apparaat " + ip + ": " + "; ".join(bits))[:900]

def f_gast(s, a, arg):
    rows = qs("/api/captiveportal/session/search", 200)
    if not rows: return "Geen gastsessies."
    return f"{len(rows)} sessies: " + " | ".join(f"{x.get('ipAddress')} {x.get('userName') or '?'} {x.get('macAddress')} in {C.num(x.get('bytes_in')) / 1e6:.0f}MB uit {C.num(x.get('bytes_out')) / 1e6:.0f}MB" for x in rows[:8])

# ---------- installatie ----------
def install(mod):
    global C, X, X2, I
    if C is not None: return
    C = mod
    import ext as X_, ext2 as X2_, investigate as I_, chat, triage, hunt  # noqa: F401
    X, X2, I = X_, X2_, I_
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    sf = X2.safe

    ocs = C.COLL["crowdsec"]
    C.COLL["crowdsec"] = lambda c, since: ocs(c, since) + sf(col_cs_alerts)(c, since) + sf(col_cs_health)(c, since)
    osy = C.COLL["systeem"]
    C.COLL["systeem"] = lambda c, since: osy(c, since) + sf(col_ntp)(c, since) + sf(col_gast)(c, since)
    onw = C.COLL["netwerk"]
    def netwerk(c, since):
        base = onw(c, since)
        try: hd, ok = col_hd(c, since)
        except Exception as ex:
            print("ext4 hd", repr(ex), file=sys.stderr); return base
        return ([f for f in base if not f["key"].startswith("arp:")] if ok else base) + hd
    C.COLL["netwerk"] = netwerk

    old = I.Ctx.t_crowdsec
    def t_cs(s, ip):
        r = old(s, ip)
        return r + " Via plugin-API: " + f_cs_al(s, {}, ip) if "niet bereikbaar" in r else r
    I.Ctx.t_crowdsec = t_cs

    od = I.Ctx.dossier
    def dossier(s, it):
        d = od(s, it)
        for ip in s.ips_in(" ".join([it["key"], it["titel"], it["uitleg"] or ""]), 2):
            if C.priv(ip): d[f"hostinfo({ip})"] = f_hostinfo(s, {}, ip)
        return d
    I.Ctx.dossier = dossier

    pi = hunt.pre_int
    hunt.pre_int = lambda ip: [x for x in pi(ip) if x[0] != "arp"] + [("hostinfo", {"ip": ip})]

    chat.FUNCS.update({"hostinfo": f_hostinfo, "cs_alerts": f_cs_al, "gast": f_gast})
    chat.HELP += ('\nhostinfo {"ip":".."}: naam (DNS-overrides), lease, MAC, fabrikant, eerst/laatst gezien en ARP van een intern IP\n'
                  'cs_alerts {"zoek":"ip of scenario"}: lokale CrowdSec-alerts via de plugin-API (werkt ook als de LAPI niet bereikbaar is)\n'
                  'gast {}: sessies op het gastnetwerk (captive portal)\n')
