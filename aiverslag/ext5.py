# ext5: lokale Zenarmor-events (push vanaf de firewall), tools zen/zen_top, pf-tabelgrootte, snapshots
import re, json, time, collections
from kern import komma_uit

C = X = X2 = I = E4 = None
ZS_H = komma_uit("ZS_H", 6)
_P = {"t": 0, "v": []}
_M = {}

def pushes(hours=None):
    if time.time() - _P["t"] > 60:
        c = C.db()
        try: rows = c.execute("SELECT ts,data FROM zen_push ORDER BY id DESC LIMIT 300").fetchall()
        except Exception: rows = []
        c.close(); v = []
        for r in rows:
            try: v.append((r[0], json.loads(r[1])))
            except Exception: pass
        _P.update(t=time.time(), v=v); _M.clear()
    lim = time.time() - (hours or ZS_H) * 3600
    return [x for x in _P["v"] if x[0] >= lim]

def addc(cn, pairs):
    for a, n in pairs or []: cn[a] += n

def merged(hours=None):
    ps = pushes(hours); k = (round(_P["t"]), hours)
    if k in _M: return _M[k]
    dev, al, tg, dns, tls, http = {}, {}, {}, {}, {}, {}
    for _, p in ps:
        for ip, d in (p.get("devices") or {}).items():
            m = dev.setdefault(ip, {"name": "", "vendor": "", "os": "", "cat": "", "n": 0, "blk": 0, "out": 0, "in": 0, "ndst": 0,
                                    **{k2: collections.Counter() for k2 in ("apps", "acat", "cty", "hosts", "tags")}})
            for k2 in ("name", "vendor", "os", "cat"):
                if d.get(k2): m[k2] = d[k2]
            for k2 in ("n", "blk", "out", "in"): m[k2] += d.get(k2, 0)
            m["ndst"] = max(m["ndst"], d.get("ndst", 0))
            for k2 in ("apps", "acat", "cty", "hosts", "tags"): addc(m[k2], d.get(k2))
        for a in p.get("alerts") or []:
            x = al.setdefault((a["sig"], a["src"], a["dst"], a["blk"]), dict(a, n=0)); x["n"] += a.get("n", 0)
        for a in p.get("tags") or []:
            x = tg.setdefault((a["tag"], a["src"], a["dst"], a["blk"]), dict(a, n=0)); x["n"] += a.get("n", 0)
        for ip, d in (p.get("dns") or {}).items():
            x = dns.setdefault(ip, {"n": 0, "blk": 0, "nx": 0, "bd": collections.Counter(), "thr": {}})
            for k2 in ("n", "blk", "nx"): x[k2] += d.get(k2, 0)
            addc(x["bd"], d.get("bd"))
            for dom, cat in d.get("thr") or []: x["thr"][dom] = cat
        for ip, d in (p.get("tls") or {}).items():
            x = tls.setdefault(ip, {"n": 0, "nja3": 0, "ja3": collections.Counter(), "sni": collections.Counter()})
            x["n"] += d.get("n", 0); x["nja3"] = max(x["nja3"], d.get("nja3", 0)); addc(x["ja3"], d.get("ja3")); addc(x["sni"], d.get("sni"))
        for ip, d in (p.get("http") or {}).items():
            x = http.setdefault(ip, {"n": 0, "blk": 0, "hosts": collections.Counter(), "ua": collections.Counter()})
            x["n"] += d.get("n", 0); x["blk"] += d.get("blk", 0); addc(x["hosts"], d.get("hosts")); addc(x["ua"], d.get("ua"))
    r = {"dev": dev, "al": list(al.values()), "tg": list(tg.values()), "dns": dns, "tls": tls, "http": http, "np": len(ps)}
    _M[k] = r; return r

def mb(x): return f"{x / 1e6:.0f}MB"

# ---------- collector ----------
def col_zs(c, since):
    now = time.time(); allp = pushes(48); out = []
    if allp:
        last = max(t for t, _ in allp)
        if now - last > 2700:
            out.append(C.F("zs:stale", "midden", f"Zenarmor-samenvatting al {(now - last) / 60:.0f} min niet ontvangen",
                           "De firewall pusht elke 10 minuten. Er komt niets meer binnen, dus Zenarmor-events ontbreken in de analyse.", 1,
                           actie="Op de firewall: cron-taak 'AI-verslag Zenarmor push' controleren en python3 /usr/local/sbin/zen_push.py uitvoeren."))
    ps = pushes(max(1.0, (now - since) / 3600 + 0.2))
    if not ps: return out
    m = merged(max(1.0, (now - since) / 3600 + 0.2))
    ban = X.cs_banned()
    POL = re.compile(r"web category|application category", re.I)
    al = [a for a in m["al"] if not POL.search(str(a.get("cat")))]; tot = sum(a["n"] for a in al); unb = [a for a in al if not a["blk"]]
    if tot:
        hi = [a for a in unb if str(a.get("sev")) in ("1", "critical", "high")]
        sev = "hoog" if hi else "midden" if unb else "laag"
        by = collections.Counter()
        for a in al: by[f"{a['sig']} ({'geblokkeerd' if a['blk'] else 'NIET geblokkeerd'})"] += a["n"]
        ips = collections.Counter()
        for a in unb: ips[a["src"]] += a["n"]
        cs = sorted(i for i in ips if i in ban)
        out.append(C.F("zs:alerts", sev, f"Zenarmor: {tot} alerts, {sum(a['n'] for a in unb)} niet geblokkeerd",
                       f"Top: {C.top(by, 5)}. Bronnen niet geblokkeerd: {C.top(ips, 5)}." + (f" Op CrowdSec-blocklist: {', '.join(cs[:5])}." if cs else ""), tot,
                       actie="Controleer de bronnen die niet geblokkeerd zijn." if unb else None))
        for a in [a for a in unb if C.priv(a["src"])][:5]:
            out.append(C.F(f"zs:dev:{a['src']}", "hoog" if a in hi else "midden",
                           f"Zenarmor-alert voor intern apparaat {a['src']} ({a.get('dev') or 'onbekend'})",
                           f"{a['sig']} naar {a['dst']}:{a['port']} ({a['n']}x, categorie {a.get('cat')}, bestemming {a.get('dc') or '?'}). Niet geblokkeerd.", a["n"],
                           actie="Onderzoek dit apparaat; bevestig of het verkeer verwacht is."))
    tg = m["tg"]
    if tg:
        unb_t = [t for t in tg if not t["blk"]]
        by = collections.Counter()
        for t in tg: by[f"{t['tag']}{'' if t['blk'] else ' (niet geblokkeerd)'}"] += t["n"]
        ex = "; ".join(f"{t['dev'] or t['src']} -> {t['host'] or t['dst']}" for t in tg[:4])
        out.append(C.F("zs:tags", "hoog" if sum(t["n"] for t in unb_t) >= 10 else "midden" if unb_t else "laag",
                       f"Zenarmor: {sum(t['n'] for t in tg)} verbindingen met beveiligingstag", f"Tags: {C.top(by, 5)}. Voorbeelden: {ex}.", sum(t["n"] for t in tg)))
    thr = [(ip, d) for ip, d in m["dns"].items() if d["thr"]]
    if thr:
        out.append(C.F("zs:dnsthreat", "midden", f"Zenarmor: {len(thr)} apparaat/apparaten vragen verdachte domeinen op",
                       "; ".join(f"{ip}: " + ", ".join(f"{a} ({b})" for a, b in list(d["thr"].items())[:3]) for ip, d in thr[:4]), len(thr),
                       actie="Controleer deze apparaten op malware of ongewenste software."))
    return out

def ov_zs(old):
    def f(c, since, facts):
        out = old(c, since, facts)
        m = merged(ZS_H)
        if not m["np"]:
            out.append(C.F("ov:zs", "laag", "Zenarmor-events (lokaal): nog geen samenvatting ontvangen", "Controleer de push vanaf de firewall (zen_push.py)."))
            return out
        dev = m["dev"]; n = sum(d["n"] for d in dev.values()); b = sum(d["blk"] for d in dev.values())
        top = sorted(dev.items(), key=lambda kv: -kv[1]["n"])[:5]
        out.append(C.F("ov:zs", "laag", f"Zenarmor-events ({ZS_H:.0f}u): {n} verbindingen, {b} geblokkeerd, {len(m['al'])} alert-groepen",
                       " | ".join(f"{ip} {d['name'] or d['vendor'] or '?'}: {d['n']} verb., {mb(d['out'])} uit" for ip, d in top)))
        return out
    return f

# ---------- extra collectors ----------
def col_tbl(c, since):
    r = X2.qapi("/api/firewall/alias/getTableSize")
    if not isinstance(r, dict): return []
    size, used = C.num(r.get("size")), C.num(r.get("used"))
    if size and used / size >= 0.8:
        return [C.F("tbl:full", "hoog" if used / size >= 0.95 else "midden", f"pf-tabellen zitten op {used / size * 100:.0f}% van de limiet",
                    f"{int(used)} van {int(size)} entries in gebruik. CrowdSec-blocklists en aliassen kunnen er niet meer bij als hij vol is.", 1,
                    actie="Verhoog de limiet bij Firewall > Settings > Advanced (Firewall Maximum Table Entries).")]
    return [C.F("ov:tbl", "laag", f"pf-tabellen: {int(used)} van {int(size)} entries", "Ruim voldoende marge.")] if size else []

def col_snap(c, since):
    # ext57: alleen dict-rijen; de API geeft soms een rij null mee en rows_of geeft r["rows"] ongefilterd door
    # (anders elke uurrun AttributeError: 'NoneType' object has no attribute 'get')
    rows = [x for x in C.rows_of(X2.qapi("/api/core/snapshots/search")) if isinstance(x, dict)]
    if not rows: return []
    t = [E4.ts(x.get("created")) for x in rows]; t = [x for x in t if x]
    return [C.F("ov:snap", "laag", f"ZFS-snapshots: {len(rows)}", f"Nieuwste: {I.fmt(max(t)) if t else '?'}.")]

# ---------- tools ----------
def dev_info(s, ip):
    ip = str(ip or "").strip()
    if not I.isip(ip): return "IP verwacht."
    m = merged(ZS_H)
    if not m["np"]: return "Geen Zenarmor-samenvattingen ontvangen (push vanaf de firewall ontbreekt)."
    d = m["dev"].get(ip); bits = []
    if d:
        bits.append(f"{d['name'] or '?'} ({d['vendor'] or '?'}, {d['os'] or '?'}, {d['cat'] or '?'}): {d['n']} verbindingen, {d['blk']} geblokkeerd, "
                    f"{mb(d['out'])} uit / {mb(d['in'])} in, {d['ndst']} peers")
        bits.append(f"apps {C.top(d['apps'], 4)}; categorieen {C.top(d['acat'], 3)}; landen {C.top(d['cty'], 4)}; hosts {C.top(d['hosts'], 4)}")
        if d["tags"]: bits.append(f"tags {C.top(d['tags'], 3)}")
    al = [a for a in m["al"] if ip in (a["src"], a["dst"])]
    if al: bits.append("alerts: " + "; ".join(f"{a['sig']} {a['n']}x {'geblokkeerd' if a['blk'] else 'NIET geblokkeerd'}" for a in al[:3]))
    dn = m["dns"].get(ip)
    if dn: bits.append(f"DNS {dn['n']} q, {dn['blk']} geblokkeerd, {dn['nx']} NXDOMAIN; top geblokkeerd {C.top(dn['bd'], 3)}" + (f"; verdacht {list(dn['thr'])[:3]}" if dn["thr"] else ""))
    t = m["tls"].get(ip)
    if t: bits.append(f"TLS {t['n']} handshakes, {t['nja3']} JA3; sni {C.top(t['sni'], 3)}")
    h = m["http"].get(ip)
    if h: bits.append(f"cleartext HTTP {h['n']}x; hosts {C.top(h['hosts'], 2)}; user-agents {C.top(h['ua'], 2)}")
    return (f"Zenarmor ({ZS_H:.0f}u): " + " | ".join(bits))[:900] if bits else f"Geen Zenarmor-events voor {ip} in de laatste {ZS_H:.0f} uur."

def f_zen(s, a, arg): return dev_info(s, arg)

def f_zen_top(s, a, arg):
    m = merged(ZS_H)
    if not m["np"]: return "Geen Zenarmor-samenvattingen ontvangen."
    d = m["dev"]; lab = lambda ip: f"{ip} {d[ip]['name'] or d[ip]['vendor'] or '?'}"
    byn = sorted(d, key=lambda i: -d[i]["n"])[:5]; byo = sorted(d, key=lambda i: -d[i]["out"])[:5]; byb = sorted(d, key=lambda i: -d[i]["blk"])[:5]
    return ("Meeste verbindingen: " + ", ".join(f"{lab(i)} ({d[i]['n']})" for i in byn) + ". Meeste uitgaand: " + ", ".join(f"{lab(i)} ({mb(d[i]['out'])})" for i in byo) +
            ". Meest geblokkeerd: " + ", ".join(f"{lab(i)} ({d[i]['blk']})" for i in byb) + ".")[:900]

# ---------- installatie ----------
def install(mod):
    global C, X, X2, I, E4
    if C is not None: return
    C = mod
    import ext as X_, ext2 as X2_, ext3, ext4 as E4_, investigate as I_, chat, triage  # noqa: F401
    X, X2, I, E4 = X_, X2_, I_, E4_
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    sf = X2.safe

    odb = C.db
    def db():
        c = odb()
        if _schema_eenmaal("ext5"):          # ext40: één keer per proces i.p.v. bij elke verbinding
            c.execute("CREATE TABLE IF NOT EXISTS zen_push(id INTEGER PRIMARY KEY, ts INTEGER, data TEXT)"); c.commit()
        return c
    C.db = db

    oz = C.COLL["zenarmor"]; C.COLL["zenarmor"] = lambda c, since: oz(c, since) + sf(col_zs)(c, since)
    C.OV["zenarmor"] = ov_zs(C.OV["zenarmor"])
    osy = C.COLL["systeem"]; C.COLL["systeem"] = lambda c, since: osy(c, since) + sf(col_tbl)(c, since) + sf(col_snap)(c, since)

    ext3.SENS = re.compile(ext3.SENS.pattern + r"|listlocal|dumpcache|dumpinfra|templates?|socketstat|hostdiscovery|firmware/info|backups", re.I)

    I.Ctx.t_zenarmor = dev_info
    oh = E4.f_hostinfo
    def hostinfo(s, a, arg):
        r = oh(s, a, arg); ip = str(arg or "").strip(); d = merged(48)["dev"].get(ip) if I.isip(ip) else None
        if d and (d["name"] or d["vendor"]): r += f" | Zenarmor herkent: {d['name'] or '?'} ({d['vendor'] or '?'}, {d['os'] or '?'}, {d['cat'] or '?'})"
        return r[:900]
    E4.f_hostinfo = hostinfo
    chat.FUNCS.update({"hostinfo": hostinfo, "zen": f_zen, "zen_top": f_zen_top})
    chat.IPTOOLS = chat.IPTOOLS + ()
    chat.HELP += ('\nzen {"ip":".."}: lokale Zenarmor-events voor een IP: apparaatnaam, vendor, OS, apps, categorieen, landen, alerts, DNS, TLS, HTTP\n'
                  'zen_top {}: apparaten met de meeste verbindingen, het meeste uitgaand verkeer en de meeste blokkades (Zenarmor)\n'
                  'zenarmor(ip) en hostinfo(ip) tonen nu ook wat Zenarmor van het apparaat weet. Zenarmor-data is lokaal binnengehaald en geen Suricata.\n')


def _schema_eenmaal(naam):
    """ext40: True de eerste keer per proces (en per databank) — de extra tabellen hoeven niet bij elke verbinding opnieuw."""
    try:
        import os
        from kern import db as _kdb               # (niet 'import collect': als collect.py __main__ is, laadt dat alles een tweede keer)
        return _kdb.eerste_keer(("schema", naam, os.path.abspath(os.environ.get("DB", "/opt/aiverslag/verslag2.db"))))
    except Exception:
        return True
