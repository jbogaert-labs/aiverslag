# ext35: 🧩 rijkere context voor Qwen — beter oordeel met dezelfde data
#  - Toestelprofiel: elk intern IP in een batch/onderzoek krijgt naam, gekend/nieuw, P2P-toestel, quarantaine,
#    eigen diensten en 'normaal'-regels mee, zodat Qwen weet WAT het toestel is voor het oordeelt
#  - Geschiedenis per item: hoe lang al gezien, vorige ernst, eerder door jou OK/vals alarm gemarkeerd
#    -> minder heen-en-weer springen van de ernst en geen herhaalde paniek over gekende zaken
#  - Compact: max ~900 tekens extra per batch, gecachet per 5 min
# Laden:  onderaan collect.py (na ext34): import ext35; ext35.install(sys.modules[__name__])
#         onderaan app.py (na ext34):     import ext35; ext35.routes(app, guard)
import re, sys, time, json, ipaddress

C = None
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")
_CACHE = {"t": 0, "v": None}


def priv(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False

def tables(c):
    if _CACHE["v"] is not None and time.time() - _CACHE["t"] < 300: return _CACHE["v"]
    v = {"naam": {}, "bekend": set(), "nieuw": set(), "q": set(), "p2p": set(), "normaal": [], "fb": {}}
    try:
        cols = [r[1] for r in c.execute("PRAGMA table_info(apparaat)")]
        for r in c.execute("SELECT * FROM apparaat"):
            d = dict(zip(cols, r)); ip = d.get("ip")
            if not ip: continue
            if d.get("naam"): v["naam"][ip] = str(d["naam"])[:40]
            if d.get("bekend"): v["bekend"].add(ip)
            fs = d.get("first_ts") or d.get("eerst") or 0
            if fs and float(fs) > time.time() - 7 * 86400: v["nieuw"].add(ip)
    except Exception: pass
    try: v["q"] = {r[0] for r in c.execute("SELECT ip FROM quarantaine WHERE actief=1")}
    except Exception: pass
    try:
        import ext32
        v["p2p"] = set(ext32.p2p_mem(c)) | set(ext32.P2P_DEVS)
    except Exception: pass
    try: v["normaal"] = [dict(zip([x[1] for x in c.execute("PRAGMA table_info(normaal)")], r)) for r in c.execute("SELECT * FROM normaal")][:200]
    except Exception: pass
    try:
        cols = [r[1] for r in c.execute("PRAGMA table_info(feedback)")]
        for r in c.execute("SELECT * FROM feedback ORDER BY rowid DESC LIMIT 300"):
            d = dict(zip(cols, r)); k = d.get("key") or d.get("item")
            if k and k not in v["fb"]: v["fb"][k] = str(d.get("oordeel") or d.get("soort") or d.get("actie") or d.get("type") or "feedback")[:20]
    except Exception: pass
    _CACHE.update(t=time.time(), v=v)
    return v

def alias(ip):
    try:
        import ext6
        a = ext6.alias_for_ip(ip)
        return a if isinstance(a, str) else (a.get("naam") if isinstance(a, dict) else "")
    except Exception: return ""

def profiel(c, ip):
    t = tables(c); p = []
    nm = t["naam"].get(ip) or alias(ip)
    if nm: p.append(nm)
    p.append("gekend" if ip in t["bekend"] else ("NIEUW deze week" if ip in t["nieuw"] else "nog niet als gekend gemarkeerd"))
    if ip in t["p2p"]: p.append("P2P/BitTorrent-toestel (blocklist-contacten zijn normaal)")
    if ip in t["q"]: p.append("staat in quarantaine")
    rules = [r for r in t["normaal"] if str(r.get("ent") or "") == ip]
    if rules: p.append(f"{len(rules)} 'normaal'-regel(s) van de beheerder: " + ", ".join(str(r.get("soort") or "")[:25] for r in rules[:3]))
    return f"{ip} = " + "; ".join(p)

def context(c, cat, facts):
    ips, out = [], []
    for f in facts:
        for ip in IPRE.findall(f"{f.get('key', '')} {f.get('titel', '')} {f.get('feiten', '')[:300]}"):
            if priv(ip) and ip not in ips: ips.append(ip)
    if ips: out.append("TOESTELPROFIELEN (gebruik dit bij je oordeel): " + " | ".join(profiel(c, ip) for ip in ips[:8]))
    hist = []
    t = tables(c)
    try:
        keys = [f.get("key") for f in facts if f.get("key")][:40]
        if keys:
            q = f"SELECT key, severity, first_seen, count, status FROM f_{cat} WHERE key IN ({','.join('?' * len(keys))})"
            for r in c.execute(q, keys):
                days = (time.time() - (r["first_seen"] or time.time())) / 86400
                fb = t["fb"].get(r["key"])
                if days >= 1 or fb or r["status"] != "open":
                    hist.append(f"{r['key'][:40]}: al {days:.0f} d gezien ({r['count']}x), vorige ernst {r['severity']}" + (f", beheerder: {fb}" if fb else "")
                                + (f", status {r['status']}" if r["status"] != "open" else ""))
    except Exception: pass
    if hist: out.append("GESCHIEDENIS (blijf consistent; verander de ernst alleen bij nieuwe feiten): " + " | ".join(hist[:12]))
    return C.clip("\n".join(out), 1400)


def install(mod):
    global C
    if C is not None: return
    C = mod
    oab = C.analyse_batch
    def analyse_batch(cat, facts, existing):
        extra = ""
        try:
            c = C.db()
            try: extra = context(c, cat, list(facts or []))
            finally: c.close()
        except Exception as ex: print("ext35 context:", repr(ex), file=sys.stderr)
        if not extra: return oab(cat, facts, existing)
        old = C._L["t"]; C._L["t"] = old + "\n" + extra
        try: return oab(cat, facts, existing)
        finally: C._L["t"] = old
    C.analyse_batch = analyse_batch
    try:
        import investigate as I
        od = I.Ctx.dossier
        def dossier(s, it):
            d = od(s, it)
            try:
                ips = [ip for ip in IPRE.findall(" ".join([it.get("key", ""), it.get("titel", ""), it.get("uitleg") or ""])) if priv(ip)]
                for ip in list(dict.fromkeys(ips))[:3]: d[f"toestelprofiel({ip})"] = profiel(s.c, ip)
            except Exception as ex: print("ext35 dossier:", repr(ex), file=sys.stderr)
            return d
        I.Ctx.dossier = dossier
    except Exception as ex: print("ext35 dossier-hook:", repr(ex), file=sys.stderr)


def routes(app, guard):
    import collect
    install(collect)
