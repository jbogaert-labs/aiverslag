# ext21: 🖥️ Apparatenoverzicht + normaal gedrag per toestel
#  - inventaris uit ARP, DHCP-leases (Kea) en Zenarmor: naam/alias, IP, MAC, interface/VLAN, fabrikant, OS/type, eerst/laatst gezien
#  - per toestel een uurprofiel (verbindingen en upload per uur, uit de Zenarmor-pushes) -> leert wat normaal is
#  - meldingen in de categorie 'Apparaten & normaal gedrag':
#      * actief op een uur waarop het toestel normaal nooit actief is (bv. tv om 3 u 's nachts)
#      * uitzonderlijk veel upload t.o.v. zijn eigen gewoonte
#      * nieuwe apps (na een leerperiode)
#      * bewaakte toestellen (NAS, camera, ...) die offline gaan
#    de AI-jacht krijgt de opvallendste als aanwijzing
#  - pagina 🖥️ Apparaten: sorteerbaar, filters (nieuw, onbekend, bewaakt, risico), detail met uurgrafiek, apps, landen,
#    open meldingen; naam geven (wordt een alias), 'bekend' markeren (keurt de 'nieuw apparaat'-melding goed), offline bewaken
# Laden:  onderaan collect.py (na ext20): import ext21; ext21.install(sys.modules[__name__])
#         onderaan app.py (na ext20):     import ext21; ext21.routes(app, guard)
import os, re, sys, json, time, datetime, ipaddress, statistics, collections
from kern import getal_uit, komma_uit

E = os.environ.get
C = None
LEARN_D = komma_uit("APP_LEER_DAGEN", 7)        # zoveel dagen profiel nodig voor 'ongewoon uur' / 'veel upload'
UUR_MIN = getal_uit("APP_UUR_MIN", 150)           # min. verbindingen in een uur om 'ongewoon actief' te melden
UP_MIN_MB = komma_uit("APP_UP_MIN_MB", 500)
BEWAAK_H = komma_uit("APP_BEWAAK_H", 2)
APP_MIN = getal_uit("APP_NIEUW_MIN", 5)
SQL = """CREATE TABLE IF NOT EXISTS apparaat(sleutel TEXT PRIMARY KEY, mac TEXT, ip TEXT, naam TEXT, vendor TEXT, os TEXT, soort TEXT,
    intf TEXT, eerst INTEGER, laatst INTEGER, bekend INTEGER DEFAULT 0, bewaken INTEGER DEFAULT 0, notitie TEXT);
  CREATE TABLE IF NOT EXISTS app_uur(sleutel TEXT, dag TEXT, uur INTEGER, conns INTEGER, uit INTEGER, PRIMARY KEY(sleutel, dag, uur));
  CREATE INDEX IF NOT EXISTS app_ip ON apparaat(ip);"""


def priv(ip):
    try: a = ipaddress.ip_address(ip); return a.is_private and not (a.is_loopback or a.is_link_local)
    except ValueError: return False

def mac_of(x): return str(x or "").lower().replace("-", ":")
def mb(b): return f"{b / 1e9:.1f} GB" if b >= 1e9 else f"{b / 1e6:.0f} MB"
def ensure(c): c.executescript(SQL); return c


def fw_ips():
    try:
        import ext22
        return {n["fw_ip"] for n in ext22.nets()}
    except Exception: return set()

def pve_names(c):
    """MAC -> naam van Proxmox-VM's/containers (1x per dag, als het token VM.Audit heeft)"""
    try: st = json.loads(C.getmeta(c, "pve_macs") or "{}")
    except Exception: st = {}
    if st.get("ts", 0) > time.time() - 86400: return st.get("m", {})
    m = {}
    try:
        import ext14
        if ext14.PVE_URL and ext14.PVE_TOKEN:
            for v in (ext14.pve("/cluster/resources") or []):
                if v.get("type") not in ("qemu", "lxc") or not v.get("node"): continue
                cfg = ext14.pve(f"/nodes/{v['node']}/{v['type']}/{v.get('vmid')}/config") or {}
                for k, val in cfg.items():
                    if re.match(r"net\d+$", str(k)):
                        for mac in re.findall(r"([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", str(val)):
                            m[mac.lower()] = f"{v.get('name') or v.get('vmid')} ({'VM' if v['type'] == 'qemu' else 'CT'} {v.get('vmid')})"
    except Exception as ex: print("ext21 proxmox-namen:", repr(ex), file=sys.stderr)
    C.setmeta(c, "pve_macs", json.dumps({"ts": int(time.time()), "m": m}))
    return m

def sources(c=None):
    """ARP + DHCP-leases van OPNsense: ip -> {mac, naam, vendor, intf}"""
    out = {}; own = fw_ips(); pv = pve_names(c) if c is not None else {}
    for x in C.rows_of(C.api("/api/diagnostics/interface/getArp") or []):
        ip = str(x.get("ip") or ""); mac = mac_of(x.get("mac"))
        if ip in own or x.get("permanent") in (True, "1", 1, "true") or str(x.get("type", "")).lower() == "permanent": continue
        if not priv(ip) or not mac or mac.startswith("ff:ff") or x.get("expired") in (True, "1", 1): continue
        out[ip] = {"mac": mac, "naam": pv.get(mac) or x.get("hostname") or "", "vendor": x.get("manufacturer") or "", "intf": x.get("intf_description") or x.get("intf") or ""}
    for x in C.rows_of(C.api("/api/kea/leases4/search") or []):
        ip = str(x.get("address") or x.get("ip") or ""); mac = mac_of(x.get("hwaddr") or x.get("mac"))
        if not priv(ip) or ip in own: continue
        # een lease blijft staan tot hij verloopt, ook van een toestel dat uit is: dan telt het tijdstip van de laatste verlenging
        try: verlengd = int(float(x.get("expire")) - float(x.get("valid_lifetime")))
        except (TypeError, ValueError): verlengd = 0
        d = out.setdefault(ip, {"mac": mac, "naam": "", "vendor": "", "intf": x.get("if_descr") or x.get("if") or "", "lease": verlengd})
        if not d["mac"] and mac: d["mac"] = mac
        if x.get("hostname") and not d["naam"]: d["naam"] = str(x["hostname"]).rstrip(".")
    return out


def _leeft(rs):
    """Welke van deze stille toestellen (rijen van apparaat) staan toch aan? Een toestel dat alleen binnen zijn eigen netwerk praat, komt niet
    langs de firewall: geen ARP, geen Zenarmor, en zijn lease vernieuwt het pas na uren. Dus eerst een ping; antwoordt het daar niet op, dan
    zet de ping het nog wel in de ARP-tabel van de firewall als het aan staat."""
    try: from kern.bewaking.controles import ping
    except ImportError: return set()
    leeft = {r["sleutel"] for r in rs if ping(r["ip"], timeout=1.5, n=2).ok}
    rest = [r for r in rs if r["sleutel"] not in leeft and r["mac"]]
    if rest:
        import ext6
        arp = {(str(x.get("ip") or ""), mac_of(x.get("mac"))) for x in C.rows_of(ext6.qapi("/api/diagnostics/interface/getArp", cache=False) or [])
               if x.get("expired") not in (True, "1", 1)}
        leeft |= {r["sleutel"] for r in rest if (r["ip"], r["mac"]) in arp}
    return leeft


def col_apparaten(c, since):
    import ext5, ext10, hunt
    ensure(c); now = int(time.time()); out = []
    src = sources(c)
    own = fw_ips()
    if own: c.execute(f"DELETE FROM apparaat WHERE ip IN ({','.join('?' * len(own))})", tuple(own))
    if C.getmeta(c, "pve_macs") and not C.getmeta(c, "pve_named"):        # eenmalig: Proxmox-namen invullen bij bestaande toestellen
        for mac, nmv in (json.loads(C.getmeta(c, "pve_macs") or "{}").get("m") or {}).items():
            c.execute("UPDATE apparaat SET naam=? WHERE mac=? AND (naam IS NULL OR naam='')", (nmv, mac))
        C.setmeta(c, "pve_named", "1")
    zen = ext5.merged(max(1.0, (now - since) / 3600 + 0.2))["dev"]
    t0 = float(C.getmeta(c, "app_t0") or 0) or now
    if not C.getmeta(c, "app_t0"): C.setmeta(c, "app_t0", now)
    # 1. inventaris bijwerken
    seen_ips = set(src) | {ip for ip, d in zen.items() if priv(ip) and d.get("n") and ip not in own}
    online = {ip for ip in seen_ips if not src.get(ip, {}).get("lease") or (zen.get(ip) or {}).get("n")}
    for ip in seen_ips:
        s, z = src.get(ip, {}), zen.get(ip) or {}
        mac = s.get("mac") or ""
        key = mac or f"ip:{ip}"
        if mac: c.execute("DELETE FROM apparaat WHERE sleutel=?", (f"ip:{ip}",))   # vroeger zonder MAC gezien
        r = c.execute("SELECT * FROM apparaat WHERE sleutel=?", (key,)).fetchone()
        vals = {"mac": mac, "ip": ip, "naam": s.get("naam") or z.get("name") or "", "vendor": s.get("vendor") or z.get("vendor") or "",
                "os": z.get("os") or "", "soort": z.get("cat") or "", "intf": s.get("intf") or ""}
        if r:
            upd = {k: v for k, v in vals.items() if v and (k == "ip" or not r[k] or k in ("intf",) or (k == "naam" and (" (VM " in v or " (CT " in v)))}
            upd["laatst"] = now if ip in online else max(r["laatst"] or 0, min(now, s["lease"]))
            c.execute(f"UPDATE apparaat SET {', '.join(k + '=?' for k in upd)} WHERE sleutel=?", (*upd.values(), key))
        else:
            c.execute("INSERT INTO apparaat(sleutel,mac,ip,naam,vendor,os,soort,intf,eerst,laatst) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (key, mac, ip, vals["naam"], vals["vendor"], vals["os"], vals["soort"], vals["intf"], now, now if ip in online else min(now, s["lease"])))
    keymap = {r["ip"]: r["sleutel"] for r in c.execute("SELECT ip, sleutel FROM apparaat")}
    # 2. uurprofiel uit de pushes die nog niet verwerkt zijn
    last_ts = float(C.getmeta(c, "app_push_ts") or 0); mx = last_ts
    run_hours, run_up = collections.defaultdict(lambda: collections.Counter()), collections.Counter()
    hrs_back = 50.0 if not last_ts else max(1.0, (now - min(last_ts, since)) / 3600 + 0.2)   # eerste keer: alle bewaarde pushes
    for ts, p in sorted(ext5.pushes(hrs_back), key=lambda x: x[0]):
        if ts <= last_ts: continue
        mx = max(mx, ts); lt = time.localtime(ts); dag, uur = time.strftime("%Y-%m-%d", lt), lt.tm_hour
        for ip, d in (p.get("devices") or {}).items():
            k = keymap.get(ip)
            if not k: continue
            n, up = int(d.get("n") or 0), int(d.get("out") or 0)
            c.execute("""INSERT INTO app_uur(sleutel,dag,uur,conns,uit) VALUES(?,?,?,?,?) ON CONFLICT(sleutel,dag,uur)
                         DO UPDATE SET conns=conns+excluded.conns, uit=uit+excluded.uit""", (k, dag, uur, n, up))
            run_hours[k][(dag, uur)] += n; run_up[k] += up
    if mx > last_ts: C.setmeta(c, "app_push_ts", mx)
    c.execute("DELETE FROM app_uur WHERE dag < ?", ((datetime.date.today() - datetime.timedelta(days=60)).isoformat(),))
    names = {r["sleutel"]: dict(r) for r in c.execute("SELECT * FROM apparaat")}
    lab = lambda k: (lambda r: f"{r['ip']} ({alias_of(c, r) or r['naam'] or r['vendor'] or r['mac'] or '?'})")(names[k]) if k in names else k
    leads = []
    d21 = (datetime.date.today() - datetime.timedelta(days=21)).isoformat()
    for k, hrs in run_hours.items():
        days = {r[0] for r in c.execute("SELECT DISTINCT dag FROM app_uur WHERE sleutel=? AND dag>=?", (k, d21))}
        if len(days) < LEARN_D: continue
        # 3a. ongewoon uur
        for (dag, uur), n in hrs.items():
            if n < UUR_MIN: continue
            act = c.execute("SELECT COUNT(*) FROM app_uur WHERE sleutel=? AND uur=? AND dag>=? AND dag<>? AND conns>=20", (k, uur, d21, dag)).fetchone()[0]
            if act / max(1, len(days) - 1) > 0.1: continue
            night = uur < 6
            out.append(C.F(f"dev:uur:{k}", "midden" if night else "laag", f"{lab(k)} is actief om {uur:02d}:00, normaal nooit op dat uur",
                           f"{n} verbindingen in dat uur ({dag}); de voorbije {len(days)} dagen was het toestel op dat uur hooguit {act}x actief. "
                           "Kan een update of back-up zijn, maar ook iemand of iets die het toestel gebruikt wanneer niemand kijkt.", n,
                           actie="Klopt dit (geplande taak, update)? Markeer het dan met 🧠 Normaal; zo niet: bekijk wat het toestel deed (🖥️ Apparaten)."))
            if night: leads.append(hunt.L(f"jacht:nacht:{k}", f"Ongewoon nachtelijk verkeer van {lab(k)} om {uur:02d}:00", names[k]["ip"], 60,
                                         f"{n} verbindingen om {uur:02d}:00 terwijl het toestel daar normaal stil is.", hunt.pre_int(names[k]["ip"])[:4]))
            break
        # 3b. uitzonderlijk veel upload
        up = run_up[k]
        if up >= UP_MIN_MB * 1e6:
            per_h = [r[0] for r in c.execute("SELECT uit FROM app_uur WHERE sleutel=? AND dag>=?", (k, d21))]
            med = statistics.median(per_h) if per_h else 0
            hours = max(1, len(hrs))
            if up > 10 * max(med * hours, 1e6):
                out.append(C.F(f"dev:data:{k}", "midden", f"{lab(k)} uploadde {mb(up)}, veel meer dan normaal",
                               f"Normaal ongeveer {mb(med)} per uur; nu {mb(up)} in {hours} uur. Back-up, cloud-sync of een datalek.", int(up / 1e6),
                               actie="Kijk in 🖥️ Apparaten naar de bestemmingen (en Zenarmor-extra's: grote uploads)."))
                leads.append(hunt.L(f"jacht:upload:{k}", f"Uitzonderlijke upload van {lab(k)}: {mb(up)}", names[k]["ip"], 65,
                                    f"{mb(up)} geüpload, normaal ~{mb(med)} per uur.", hunt.pre_int(names[k]["ip"])[:3] + [("zenx", {"ip": names[k]["ip"]})]))
    # 3c. nieuwe apps (Zenarmor), na leerperiode
    for ip, d in zen.items():
        k = keymap.get(ip)
        if not k or not d.get("apps"): continue
        ks = ext10.known_since(c, ip, "app")
        new = [a for a, n in d["apps"].most_common(8) if n >= APP_MIN and a and not ext10.seen(c, ip, "app", a, now)]
        if new and ks and ks < now - 3 * 86400:
            out.append(C.F(f"dev:app:{k}", "laag", f"{lab(k)} gebruikt nieuwe apps: {', '.join(new[:4])}",
                           f"Voor het eerst gezien door Zenarmor: {', '.join(new[:6])}. Meestal een nieuwe app of update.", len(new)))
    # 3d. bewaakte toestellen offline
    stil = [r for r in names.values() if r["bewaken"] and r["laatst"] and now - r["laatst"] > BEWAAK_H * 3600]
    # heeft een ander toestel dit adres intussen, dan zegt een antwoord niets over dit toestel
    leeft = _leeft([r for r in stil if not any(x["ip"] == r["ip"] and (x["laatst"] or 0) > r["laatst"] for x in names.values())]) if stil else set()
    c.executemany("UPDATE apparaat SET laatst=? WHERE sleutel=?", [(now, k) for k in leeft])
    for r in stil:
        k = r["sleutel"]
        if k not in leeft:
            out.append(C.F(f"dev:weg:{k}", "midden", f"{lab(k)} is al {(now - r['laatst']) / 3600:.0f} uur offline",
                           f"Laatst gezien {time.strftime('%d/%m %H:%M', time.localtime(r['laatst']))} op {r['intf'] or '?'}. Geen antwoord op een ping.", 1,
                           actie="Controleer stroom/netwerk van dit toestel."))
    _L["v"] = leads[:2]; _L["ts"] = now
    tot = len(names); new7 = sum(1 for r in names.values() if (r["eerst"] or 0) > now - 7 * 86400 and r["eerst"] > t0 + 3600)
    unk = sum(1 for r in names.values() if not r["bekend"])
    learning = max(0, LEARN_D - (now - t0) / 86400)
    out.append(C.F("ov:apparaten", "laag", f"Apparaten: {tot} gekend, {new7} nieuw deze week, {unk} nog niet als bekend gemarkeerd",
                   f"Online nu: {len(online)}." + (f" Leerperiode voor 'normaal gedrag': nog ~{learning:.0f} dag(en)." if learning > 0 else "")))
    c.commit()
    return out

_L = {"v": [], "ts": 0}

def alias_of(c, r):
    try:
        x = c.execute("SELECT naam FROM aliassen WHERE lower(waarde) IN (?, ?) LIMIT 1", (str(r["ip"]).lower(), str(r["mac"] or "-").lower())).fetchone()
        return x[0] if x else ""
    except Exception: return ""


def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext, triage, hunt, chat  # noqa: F401
    c = ensure(C.db()); c.close()
    new = {}
    for k, v in C.CATS.items():
        new[k] = v
        if k == "gedrag": new["apparaten"] = "Apparaten & normaal gedrag"
    if "apparaten" not in new: new["apparaten"] = "Apparaten & normaal gedrag"
    C.CATS.clear(); C.CATS.update(new)
    C.COLL["apparaten"] = C._wrap("apparaten", col_apparaten)
    try:
        import ext7; C.COLL["apparaten"] = ext7.timed("verzamelen apparaten", C.COLL["apparaten"])
    except Exception: pass
    try:
        import ext20; f0 = C.COLL["apparaten"]; C.COLL["apparaten"] = lambda c, s: ext20.apply_facts("apparaten", f0(c, s), c)
    except Exception: pass
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    ol = hunt.leads
    def leads(s, now):
        base = ol(s, now); have = {l["key"] for l in base}
        return base + [l for l in (_L["v"] if now - _L["ts"] < 3 * 3600 else []) if l["key"] not in have]
    hunt.leads = leads
    chat.FUNCS["toestel"] = f_toestel
    chat.HELP += 'toestel {"zoek":"ip, mac of naam"}: inventaris + normaal gedrag van een toestel (uurprofiel, eerst gezien, bekend/bewaakt)\n'
    try:
        import ext12; ext12.HUNT_TOOLS.update({"toestel"})
    except Exception: pass


def profile(c, key, days=14):
    d0 = (datetime.date.today() - datetime.timedelta(days=days)).isoformat(); today = datetime.date.today().isoformat()
    rows = c.execute("SELECT dag, uur, conns, uit FROM app_uur WHERE sleutel=? AND dag>=?", (key, d0)).fetchall()
    ndays = len({r["dag"] for r in rows if r["dag"] != today}) or 1
    avg, now_, up = [0.0] * 24, [0] * 24, [0] * 24
    for r in rows:
        if r["dag"] == today: now_[r["uur"]] += r["conns"]
        else: avg[r["uur"]] += r["conns"] / ndays; up[r["uur"]] += r["uit"] / ndays
    return {"gem": [round(x) for x in avg], "vandaag": now_, "uit_gem": [round(x) for x in up], "dagen": ndays}


def f_toestel(s, a, arg):
    q = str(arg or "").strip().lower()
    if not q: return "Geef een IP, MAC of naam."
    c = ensure(C.db())
    try:
        L = [dict(r) for r in c.execute("SELECT * FROM apparaat") if q in " ".join(str(v or "") for v in dict(r).values()).lower()]
        if not L: return "Geen toestel gevonden in de inventaris."
        out = []
        for r in L[:3]:
            p = profile(c, r["sleutel"]); act = [h for h, v in enumerate(p["gem"]) if v >= 20]
            out.append(f"{r['ip']} {alias_of(c, r) or r['naam'] or '?'} (MAC {r['mac'] or '?'}, {r['vendor'] or '?'}, {r['os'] or r['soort'] or '?'}, {r['intf'] or '?'}): "
                       f"eerst gezien {time.strftime('%d/%m/%Y', time.localtime(r['eerst']))}, laatst {time.strftime('%d/%m %H:%M', time.localtime(r['laatst']))}, "
                       f"{'bekend' if r['bekend'] else 'NIET als bekend gemarkeerd'}; normaal actief om {', '.join(f'{h}u' for h in act) or 'onbekend (te weinig data)'} "
                       f"over {p['dagen']} dagen; vandaag {sum(p['vandaag'])} verbindingen")
        return " | ".join(out)[:900]
    finally: c.close()


# ---------- web ----------
def routes(app, guard):
    from fastapi import Depends, Request, HTTPException
    from kern.web import json_body
    from fastapi.responses import Response
    import collect
    install(collect)

    @app.get("/apparaten.js")
    def js(): return Response(AJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/apparaten")
    def lijst():
        c = ensure(collect.db())
        try:
            now = time.time(); d1 = datetime.date.today().isoformat(); d0 = (datetime.date.today() - datetime.timedelta(days=1)).isoformat(); h = time.localtime().tm_hour
            act = collections.defaultdict(lambda: [0, 0])
            for r in c.execute("SELECT sleutel, dag, uur, conns, uit FROM app_uur WHERE dag>=?", (d0,)):
                if r["dag"] == d1 or r["uur"] > h: act[r["sleutel"]][0] += r["conns"]; act[r["sleutel"]][1] += r["uit"]
            try:
                import ext7; risk = {ip: v["s"] for ip, v in ext7.risk_scores(c).items()}
            except Exception: risk = {}
            nitems = collections.Counter()
            for cat in collect.CATS:
                try:
                    for r in c.execute(f"SELECT key, titel FROM f_{cat} WHERE key NOT LIKE 'ov:%'"):
                        for ip in set(re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)", f"{r[0]} {r[1]}")): nitems[ip] += 1
                except Exception: pass
            out = []
            for r in c.execute("SELECT * FROM apparaat"):
                r = dict(r); a = act.get(r["sleutel"], [0, 0])
                out.append({**r, "alias": alias_of(c, r), "conns24": a[0], "uit24": a[1], "risico": risk.get(r["ip"], 0), "items": nitems.get(r["ip"], 0),
                            "online": bool(r["laatst"] and now - r["laatst"] < 5400), "nieuw": bool(r["eerst"] and now - r["eerst"] < 7 * 86400)})
            t0 = float(collect.getmeta(c, "app_t0") or 0)
            return {"apparaten": out, "leer_dagen_over": max(0, round(LEARN_D - (now - t0) / 86400, 1)) if t0 else LEARN_D}
        finally: c.close()

    @app.get("/api/apparaat")
    def detail(k: str):
        import ext5
        c = ensure(collect.db())
        try:
            r = c.execute("SELECT * FROM apparaat WHERE sleutel=?", (k,)).fetchone()
            if not r: raise HTTPException(404)
            r = dict(r); ip = r["ip"]
            z = ext5.merged(48)["dev"].get(ip) or {}
            topc = lambda cn, n: [[a, b] for a, b in (cn.most_common(n) if hasattr(cn, "most_common") else [])]
            items = []
            for cat, label in collect.CATS.items():
                try:
                    for x in c.execute(f"SELECT key, severity, titel FROM f_{cat} WHERE key NOT LIKE 'ov:%' AND (key LIKE ? OR titel LIKE ?)", (f"%{ip}%", f"%{ip}%")).fetchall():
                        if not re.search(rf"(?<![\d.]){re.escape(ip)}(?!\d)(?!\.\w)", x["key"] + " " + x["titel"]): continue
                        items.append({"cat": label, "sev": x["severity"], "titel": x["titel"]})
                except Exception: pass
            try:
                import ext16; extra = ext16.dev_extra(ip)[9:]
            except Exception: extra = ""
            return {"toestel": {**r, "alias": alias_of(c, r)}, "profiel": profile(c, k),
                    "zen": {"n": z.get("n", 0), "blk": z.get("blk", 0), "uit": z.get("out", 0), "in": z.get("in", 0), "apps": topc(z.get("apps"), 8),
                            "landen": topc(z.get("cty"), 8), "hosts": topc(z.get("hosts"), 8), "cats": topc(z.get("acat"), 5)},
                    "extra": extra, "items": items[:30]}
        finally: c.close()

    @app.post("/api/apparaat")
    def wijzig(rq: Request, j: dict = Depends(json_body)):
        guard(rq); k = str(j.get("k") or "")
        c = ensure(collect.db())
        try:
            r = c.execute("SELECT * FROM apparaat WHERE sleutel=?", (k,)).fetchone()
            if not r: raise HTTPException(404)
            if "bekend" in j:
                c.execute("UPDATE apparaat SET bekend=? WHERE sleutel=?", (1 if j["bekend"] else 0, k))
                if j["bekend"] and r["mac"]:
                    for cat in ("netwerk", "systeem", "dns"):
                        try:
                            for x in c.execute(f"SELECT key, titel FROM f_{cat} WHERE key IN (?, ?)", (f"dhcp:{r['mac']}", f"arp:{r['mac']}")).fetchall():
                                c.execute("INSERT OR REPLACE INTO approved VALUES(?,?,?,?)", (cat, x["key"], x["titel"], int(time.time())))
                                c.execute(f"DELETE FROM f_{cat} WHERE key=?", (x["key"],))
                        except Exception: pass
            if "bewaken" in j: c.execute("UPDATE apparaat SET bewaken=? WHERE sleutel=?", (1 if j["bewaken"] else 0, k))
            if "notitie" in j: c.execute("UPDATE apparaat SET notitie=? WHERE sleutel=?", (str(j["notitie"])[:300], k))
            c.commit()
            if (j.get("naam") or "").strip():
                import ext6
                a = ext6.validate({"naam": j["naam"], "waarde": r["ip"],
                                   "beschrijving": j.get("notitie") or f"{r['vendor'] or ''} {r['os'] or ''}".strip()})
                ex = c.execute("SELECT id FROM aliassen WHERE lower(waarde)=lower(?)", (a["waarde"],)).fetchone()
                ext6.alias_save(a, ex[0] if ex else None)
            return {"ok": True}
        except ValueError as ex: raise HTTPException(400, str(ex))
        finally: c.close()


AJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id),LS={get:(k,d)=>{try{const v=localStorage.getItem(k);return v===null?d:v}catch(_){return d}},set:(k,v)=>{try{localStorage.setItem(k,v)}catch(_){}}};
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{day:'2-digit',month:'2-digit',year:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const mb=b=>!b?'-':b>=1e9?(b/1e9).toFixed(1)+' GB':(b/1e6).toFixed(b>=1e7?0:1)+' MB';
const css=`#aov2{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:4vh 10px;background:rgba(0,0,0,.6);overflow:auto}#aov2.on{display:flex}
#aov2 .card{width:100%;max-width:1200px}#aov2 .body{padding:18px 20px}
.atools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}
.atools input{flex:1;min-width:180px;padding:9px 12px;border-radius:10px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:13px}
.achip{padding:7px 12px;border-radius:999px;border:1px solid rgba(255,255,255,.14);background:rgba(255,255,255,.04);color:var(--text,#ddd);font:inherit;font-size:12px;cursor:pointer}
.achip.on{background:var(--btn,#7a7a7a);color:#fff;border-color:rgba(255,255,255,.4)}
.awrap{overflow:auto;max-height:46vh;border:1px solid rgba(255,255,255,.08);border-radius:10px}
#aov2 table{width:100%;border-collapse:collapse;font-size:12px;font-variant-numeric:tabular-nums}
#aov2 th{position:sticky;top:0;background:#1c1c1c;text-align:left;padding:7px 8px;cursor:pointer;user-select:none;white-space:nowrap;color:var(--muted,#999);font-weight:400;border-bottom:1px solid rgba(255,255,255,.1)}
#aov2 th.s{color:#fff}#aov2 th.n,#aov2 td.n{text-align:right}
#aov2 td{padding:6px 8px;border-bottom:1px solid rgba(255,255,255,.04);white-space:nowrap;max-width:260px;overflow:hidden;text-overflow:ellipsis}
#aov2 tbody tr{cursor:pointer}#aov2 tbody tr:hover td{background:rgba(255,255,255,.05)}#aov2 tr.sel td{background:rgba(255,255,255,.09)}
.atag{display:inline-block;font-size:10.5px;padding:1px 6px;border-radius:999px;border:1px solid rgba(255,255,255,.2);margin-left:5px;color:var(--muted,#999)}
.atag.n{border-color:var(--mid,#e6b56b);color:var(--mid,#e6b56b)}.atag.u{border-color:var(--err,#e58b8b);color:var(--err,#e58b8b)}.atag.b{border-color:var(--ok,#8fd6a4);color:var(--ok,#8fd6a4)}
.adot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:#555}.adot.on{background:var(--ok,#8fd6a4)}
.adet{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:10px;margin-top:12px}
.abox{border:1px solid rgba(255,255,255,.08);border-radius:10px;padding:10px 12px;background:rgba(255,255,255,.03);font-size:12.5px}
.abox h3{margin:0 0 6px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted,#999);font-weight:400}
.abox .r{display:flex;justify-content:space-between;gap:8px;padding:2px 0}.abox .r span:last-child{color:var(--muted,#999)}
.abox input[type=text]{width:100%;padding:8px 10px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:12.5px;margin:3px 0 8px}
.abox label{display:flex;gap:8px;align-items:center;margin:6px 0;cursor:pointer}.abox input[type=checkbox]{accent-color:#9b9b9b;width:16px;height:16px}
.asev{font-size:10.5px;text-transform:uppercase;margin-right:6px}.asev.hoog{color:var(--err,#e58b8b)}.asev.midden{color:var(--mid,#e6b56b)}.asev.laag{color:var(--muted,#999)}`;
document.head.append(el('style',{textContent:css}));
const COLS=[['naam','Naam'],['ip','IP'],['intf','Interface'],['vendor','Fabrikant'],['os','OS / type'],['eerst','Eerst gezien',1],['laatst','Laatst gezien',1],['conns24','Verb. 24u',1],['uit24','Upload 24u',1],['risico','Risico',1]];
let D=null,sortK=LS.get('a_sort','risico'),sortD=Number(LS.get('a_dir','-1')),q='',flt=LS.get('a_flt','alle'),sel=null;
const OV=el('div',{id:'aov2',role:'dialog','aria-modal':'true'});document.body.append(OV);
const info=el('span',{style:'font-size:12px;color:var(--muted,#999)'}),tbl=el('table'),det=el('div');
const search=el('input',{type:'text',placeholder:'zoek op naam, IP, MAC, fabrikant, interface…',oninput:()=>{q=search.value.toLowerCase();draw();}});
const chips=el('span',{style:'display:flex;gap:6px;flex-wrap:wrap'});
for(const[k,l]of[['alle','Alle'],['online','Online'],['nieuw','Nieuw (7 d)'],['onbekend','Niet bekend'],['bewaakt','Bewaakt'],['risico','Met meldingen']])
  chips.append(el('button',{class:'achip','data-f':k,textContent:l,onclick:()=>{flt=k;LS.set('a_flt',k);draw();}}));
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# apparaten'})),
  el('div',{class:'body'},el('h1',{textContent:'🖥️ Apparaten',style:'font-size:20px'}),el('div',{class:'atools'},search,chips,info),el('div',{class:'awrap'},tbl),det,
    el('div',{class:'row',style:'margin:14px 0 0'},el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')})))));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
const nm=a=>a.alias||a.naam||'';
function draw(){
  if(!D)return;for(const b of chips.children)b.classList.toggle('on',b.getAttribute('data-f')===flt);
  let L=D.apparaten.filter(a=>(!q||[a.alias,a.naam,a.ip,a.mac,a.vendor,a.os,a.soort,a.intf].join(' ').toLowerCase().includes(q))&&
    (flt==='alle'||(flt==='online'&&a.online)||(flt==='nieuw'&&a.nieuw)||(flt==='onbekend'&&!a.bekend)||(flt==='bewaakt'&&a.bewaken)||(flt==='risico'&&(a.risico>0||a.items>0))));
  const ipn=ip=>ip.split('.').reduce((s,x)=>s*256+(+x||0),0);
  L.sort((x,y)=>{let a=sortK==='naam'?nm(x).toLowerCase():x[sortK],b=sortK==='naam'?nm(y).toLowerCase():y[sortK];if(sortK==='ip'){a=ipn(x.ip);b=ipn(y.ip);}
    if(a==null||a==='')return 1;if(b==null||b==='')return -1;return(typeof a==='number'?a-b:String(a).localeCompare(String(b)))*sortD;});
  info.textContent=L.length+' van '+D.apparaten.length+' toestellen'+(D.leer_dagen_over>0?' · leerperiode normaal gedrag: nog '+D.leer_dagen_over+' d':'');
  tbl.textContent='';const tr=el('tr');
  for(const[k,l,n]of COLS)tr.append(el('th',{class:(n?'n ':'')+(k===sortK?'s':''),textContent:l+(k===sortK?(sortD<0?' ▼':' ▲'):''),onclick:()=>{if(sortK===k)sortD=-sortD;else{sortK=k;sortD=n?-1:1;}LS.set('a_sort',sortK);LS.set('a_dir',sortD);draw();}}));
  tbl.append(el('thead',null,tr));const tb=el('tbody');
  for(const a of L){const r=el('tr',{class:sel===a.sleutel?'sel':'',onclick:()=>{sel=a.sleutel;draw();detail(a.sleutel);}});
    const n0=el('td',null,el('span',{class:'adot'+(a.online?' on':''),title:a.online?'online':'offline'}),nm(a)||'(geen naam)');
    if(a.nieuw)n0.append(el('span',{class:'atag n',textContent:'nieuw'}));if(!a.bekend)n0.append(el('span',{class:'atag u',textContent:'onbekend'}));if(a.bewaken)n0.append(el('span',{class:'atag b',textContent:'bewaakt'}));
    r.append(n0,el('td',{textContent:a.ip}),el('td',{textContent:a.intf||''}),el('td',{textContent:a.vendor||''}),el('td',{textContent:[a.os,a.soort].filter(Boolean).join(' · ')}),
      el('td',{class:'n',textContent:t(a.eerst)}),el('td',{class:'n',textContent:t(a.laatst)}),el('td',{class:'n',textContent:a.conns24||''}),el('td',{class:'n',textContent:a.uit24?mb(a.uit24):''}),
      el('td',{class:'n',textContent:a.risico?(a.risico+(a.items?' ('+a.items+')':'')):(a.items?'('+a.items+')':''),style:a.risico>=15?'color:var(--err,#e58b8b)':a.risico>=5?'color:var(--mid,#e6b56b)':''}));
    tb.append(r);}
  tbl.append(tb);
}
function chart(p){
  const W=1100,H=110,bw=W/24,mx=Math.max(10,...p.gem,...p.vandaag);const ns='http://www.w3.org/2000/svg';
  const s=document.createElementNS(ns,'svg');s.setAttribute('viewBox',`0 0 ${W} ${H+16}`);s.style.cssText='width:100%;height:auto';
  const R=(x,y,w,h,f,o)=>{const r=document.createElementNS(ns,'rect');r.setAttribute('x',x);r.setAttribute('y',y);r.setAttribute('width',w);r.setAttribute('height',Math.max(0,h));r.setAttribute('fill',f);if(o)r.setAttribute('opacity',o);r.setAttribute('rx',1.5);return r;};
  const T=(x,y,txt)=>{const e=document.createElementNS(ns,'text');e.setAttribute('x',x);e.setAttribute('y',y);e.setAttribute('fill','#888');e.setAttribute('font-size','10');e.setAttribute('text-anchor','middle');e.textContent=txt;return e;};
  const now=new Date().getHours();
  for(let h=0;h<24;h++){const g=p.gem[h]/mx*H,v=p.vandaag[h]/mx*H,x=h*bw;
    s.append(R(x+1,H-g,bw-2,g,'#9b9b9b',.35));if(h<=now)s.append(R(x+bw*.3,H-v,bw*.4,v,p.vandaag[h]>3*Math.max(p.gem[h],5)?'#e58b8b':'#dddddd',.9));
    if(h%3===0)s.append(T(x+bw/2,H+12,h+'u'));}
  const wrap=el('div');wrap.append(s,el('div',{style:'font-size:11px;color:var(--muted,#999);margin-top:2px',textContent:`grijs = gemiddeld per uur (${p.dagen} d) · wit = vandaag · rood = veel meer dan normaal`}));return wrap;
}
const rows=(L,f)=>L&&L.length?L.map(x=>el('div',{class:'r'},el('span',{textContent:x[0]}),el('span',{textContent:f?f(x[1]):x[1]}))):[el('div',{class:'r',textContent:'-'})];
async function detail(k){
  det.textContent='laden…';const r=await fetch('/api/apparaat?k='+encodeURIComponent(k));if(!r.ok){det.textContent='niet gevonden';return;}
  const j=await r.json(),a=j.toestel,z=j.zen;det.textContent='';
  const naam=el('input',{type:'text',value:a.alias||'',placeholder:a.naam||'bv. Tv woonkamer'}),not=el('input',{type:'text',value:a.notitie||'',placeholder:'notitie / beschrijving (optioneel)'});
  const bek=el('input',{type:'checkbox',checked:!!a.bekend}),bew=el('input',{type:'checkbox',checked:!!a.bewaken}),msg=el('span',{style:'font-size:12px;color:var(--muted,#999)'});
  const save=async()=>{msg.textContent='opslaan…';const res=await post('/api/apparaat',{k,naam:naam.value,notitie:not.value,bekend:bek.checked,bewaken:bew.checked});const x=await res.json().catch(()=>({}));
    msg.textContent=res.ok?'opgeslagen ✓':(x.detail||'mislukt');if(res.ok){await load();}};
  det.append(el('div',{class:'adet'},
    el('div',{class:'abox'},el('h3',{textContent:'Toestel'}),...rows([['IP',a.ip],['MAC',a.mac||'?'],['Interface',a.intf||'?'],['Fabrikant',a.vendor||'?'],['OS / type',[a.os,a.soort].filter(Boolean).join(' · ')||'?'],
      ['DHCP-naam',a.naam||'-'],['Eerst gezien',t(a.eerst)],['Laatst gezien',t(a.laatst)]])),
    el('div',{class:'abox'},el('h3',{textContent:'Instellen'}),el('div',{textContent:'Naam (wordt een alias, ook voor de AI)',style:'font-size:11.5px;color:var(--muted,#999)'}),naam,not,
      el('label',null,bek,'Bekend toestel (keurt de melding "nieuw apparaat" goed)'),el('label',null,bew,'Waarschuw als het langer dan 2 u offline is'),
      el('div',{class:'row',style:'margin:8px 0 0;align-items:center'},el('button',{class:'btn',style:'padding:8px 14px;font-size:12.5px',textContent:'Opslaan',onclick:save}),msg)),
    el('div',{class:'abox',style:'grid-column:1/-1'},el('h3',{textContent:'Activiteit per uur (verbindingen)'}),chart(j.profiel)),
    el('div',{class:'abox'},el('h3',{textContent:'Zenarmor (48 u): '+(z.n||0)+' verb., '+mb(z.uit)+' uit'}),el('div',{textContent:'Apps',style:'color:var(--muted,#999);font-size:11px'}),...rows(z.apps),
      el('div',{textContent:'Landen',style:'color:var(--muted,#999);font-size:11px;margin-top:6px'}),...rows(z.landen)),
    el('div',{class:'abox'},el('h3',{textContent:'Bestemmingen'}),...rows(z.hosts),j.extra?el('div',{style:'margin-top:8px;color:var(--muted,#999)',textContent:j.extra}):null),
    el('div',{class:'abox'},el('h3',{textContent:'Open meldingen ('+j.items.length+')'}),...(j.items.length?j.items.map(x=>el('div',{class:'r'},el('span',null,el('span',{class:'asev '+x.sev,textContent:x.sev}),x.titel),el('span',{textContent:x.cat}))):[el('div',{textContent:'geen'})]))));
  det.scrollIntoView({behavior:'smooth',block:'nearest'});
}
async function load(){const r=await fetch('/api/apparaten',{cache:'no-store'});D=await r.json();draw();}
const btn=el('button',{class:'btn alt',id:'bApp',textContent:'🖥️ Apparaten',onclick:()=>{OV.classList.add('on');det.textContent='';sel=null;load();}});
const place=()=>{const a=$('bAlias')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,1500);
})();
"""
