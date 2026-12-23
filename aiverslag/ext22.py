# ext22: 🧱 VLAN-beleid - leg vast wat elk netwerk mag, het AI-verslag controleert het elke run
#  - netwerken/VLAN's worden automatisch uit OPNsense gehaald (interfaces met hun subnet)
#  - per netwerk: naam + rol (Vertrouwd, Servers, IoT, Gast, Camera's, Beheer) -> vult de regels in; daarna per cel aanpasbaar:
#    mag dit netwerk naar elk ander netwerk, naar internet en naar de beheerinterface van de firewall (GUI/SSH)?
#  - controle met 3 bronnen:
#      1. actieve verbindingen (pf-states) op dit moment
#      2. de firewall-log (toegelaten verkeer, als je regels loggen)
#      3. je firewallregels zelf: welke regel laat verboden verkeer door (bv. 'any'-regel zonder blokkeerregel ervoor)
#  - categorie 'VLAN-beleid' met concrete regel die je moet toevoegen; schendingen gaan naar de AI-jacht
#  - netwerknamen worden aliassen (de AI kent dan 'IoT = 10.0.30.0/24')
# Laden:  onderaan collect.py (na ext21): import ext22; ext22.install(sys.modules[__name__])
#         onderaan app.py (na ext21):     import ext22; ext22.routes(app, guard)
import os, re, sys, json, time, ipaddress, collections
from kern import getal_uit

E = os.environ.get
C = None
STATES_MAX = getal_uit("VLAN_STATES_MAX", 8000)
BEHEER_PORTS = {int(x) for x in E("VLAN_BEHEER_POORTEN", "22,80,443,8443,4443").split(",") if x.strip().isdigit()}
DIENST_PORTS = {53, 67, 68, 123, 853, 5353, 1900, 5351}        # DNS/DHCP/NTP/... naar de firewall zelf: altijd ok
SQL = """CREATE TABLE IF NOT EXISTS vlan_net(id TEXT PRIMARY KEY, naam TEXT, rol TEXT, notitie TEXT);
  CREATE TABLE IF NOT EXISTS vlan_beleid(van TEXT, naar TEXT, regel TEXT, PRIMARY KEY(van, naar));"""
ROLLEN = {"vertrouwd": "Vertrouwd (alles mag)", "servers": "Servers", "iot": "IoT / domotica", "gast": "Gasten", "camera": "Camera's",
          "beheer": "Beheer", "aangepast": "Aangepast"}
IPRE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})(?!\d)")


def ensure(c): c.executescript(SQL); return c


def preset(rol, van, ids):
    """Standaardregels voor een rol: {naar: 'ja'|'nee'|''}"""
    r = {}
    for n in ids + ["internet", "beheer"]:
        if n == van: continue
        if rol in ("vertrouwd", "beheer"): r[n] = "ja"
        elif rol == "servers": r[n] = "ja" if n == "internet" else ("nee" if n == "beheer" else "")
        elif rol in ("iot", "gast"): r[n] = "ja" if n == "internet" else "nee"
        elif rol == "camera": r[n] = "nee"
    return r


def nets():
    """Interfaces met een privé IPv4-subnet: [{id, descr, device, cidr, fw_ip}]"""
    out = []
    for x in C.rows_of(C.api("/api/interfaces/overview/interfacesInfo") or []):
        ident = str(x.get("identifier") or x.get("name") or "")
        if not ident or ident in ("lo0", "wan") or str(x.get("enabled", "1")) in ("0", "false"): continue
        txt = json.dumps({k: v for k, v in x.items() if k in ("addr4", "ipv4", "subnet4", "config", "ipaddr", "addr", "address")} or x)
        for ip, pl in IPRE.findall(txt):
            try:
                n = ipaddress.ip_network(f"{ip}/{pl}", strict=False)
                if not n.is_private or n.prefixlen < 8 or n.prefixlen > 30 or ip.startswith("127."): continue
                out.append({"id": ident, "descr": str(x.get("description") or ident), "device": str(x.get("device") or ""), "cidr": str(n), "fw_ip": ip})
                break
            except ValueError: continue
    seen, res = set(), []
    for n in out:
        if n["id"] in seen: continue
        seen.add(n["id"]); res.append(n)
    return sorted(res, key=lambda n: ipaddress.ip_network(n["cidr"]))


def load(c):
    ensure(c)
    meta = {r["id"]: dict(r) for r in c.execute("SELECT * FROM vlan_net")}
    bel = {(r["van"], r["naar"]): r["regel"] for r in c.execute("SELECT * FROM vlan_beleid")}
    return meta, bel


def naam(n, meta): return (meta.get(n["id"]) or {}).get("naam") or n["descr"]


def which(ip, NN):
    try: a = ipaddress.ip_address(ip)
    except ValueError: return None
    for n in NN:
        if a in n["_net"]: return n
    return None


def bare(x):
    x = str(x or "").strip().strip("[]")
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})(?:[:.](\d+))?$", x)
    return (m.group(1), int(m.group(2)) if m.group(2) else None) if m else (x, None)


def flows():
    """Actieve pf-states + toegelaten firewall-log: lijst (src, dst, dport, proto, bron, regel)"""
    out = []
    st = C.rows_of(C.api("/api/diagnostics/firewall/query_states", {"current": 1, "rowCount": STATES_MAX, "searchPhrase": ""}) or [])
    for s in st:
        src, sp = bare(s.get("src_addr") or s.get("src") or s.get("source"))
        dst, dp = bare(s.get("dst_addr") or s.get("dst") or s.get("destination"))
        dport = int(s.get("dst_port") or dp or 0) if str(s.get("dst_port") or dp or "0").isdigit() else 0
        out.append((src, dst, dport, str(s.get("proto") or "").lower(), "verbinding", str(s.get("descr") or s.get("label") or s.get("rule") or "")[:60]))
    for e in C.rows_of(C.api(f"/api/diagnostics/firewall/log?limit={min(getattr(C, 'LOG_LIMIT', 20000), 20000)}") or []):
        if str(e.get("action")) != "pass": continue
        dp = str(e.get("dstport") or "0")
        out.append((str(e.get("src") or ""), str(e.get("dst") or ""), int(dp) if dp.isdigit() else 0, str(e.get("protoname") or "").lower(),
                    "firewall-log", str(e.get("label") or "")[:60]))
    return out, len(st)


def rules_check(NN, meta, bel):
    """Statische controle van de firewallregels per (van, naar): de eerste passende regel beslist, of zonder 'quick' de laatste."""
    rules = C.rows_of(C.api("/api/firewall/filter/searchRule", {"current": 1, "rowCount": 3000, "searchPhrase": ""}) or [])
    if not rules: return [], 0
    aliases = {}
    for a in C.rows_of(C.api("/api/firewall/alias/searchItem", {"current": 1, "rowCount": 2000, "searchPhrase": ""}) or []):
        cont = str(a.get("content") or a.get("content_txt") or "")
        aliases[str(a.get("name"))] = [ipaddress.ip_network(x, strict=False) for x in re.findall(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", cont)]
    byid = {n["id"]: n for n in NN}
    def covers(field, neg, n):
        f = str(field or "any").strip().lower(); net = n["_net"]
        if f in ("any", "", "*"): hit = True
        elif f in byid: hit = byid[f]["_net"] == net
        elif f.endswith("ip") and f[:-2] in byid: hit = False
        elif f in ("(self)", "this firewall", "self"): hit = False
        else:
            try: hit = ipaddress.ip_network(field, strict=False).overlaps(net)
            except ValueError:
                al = aliases.get(str(field))
                hit = any(x.overlaps(net) for x in al) if al is not None else None   # onbekende alias: misschien
        return (not hit) if (neg and hit is not None) else hit
    out = []
    def seq(r):                                                # zwevende regels en groepen gaan voor de regels van één interface
        try: nr = float(r.get("sequence") or r.get("sort_order") or 0)
        except ValueError: nr = 0
        try: groep = float(r.get("prio_group") or 0)
        except ValueError: groep = 0
        intf = [x for x in str(r.get("interface") or "").split(",") if x]
        return groep or (200000 if len(intf) != 1 or str(r.get("floating")) in ("1", "true", "True") else 400000), nr
    def deel(r):
        """Het protocol en de poort waartoe de regel zich beperkt, of '' voor een regel die alles raakt."""
        proto, poort = str(r.get("protocol") or "").strip(), str(r.get("destination_port") or "").strip()
        if r.get("source_port") and str(r["source_port"]).lower() != "any": poort = poort or f"van {r['source_port']}"
        return " ".join(x for x in ("" if proto.lower() in ("any", "*") else proto, f"poort {poort}" if poort and poort.lower() != "any" else "") if x)
    for n in NN:
        mine = [r for r in rules if (not r.get("interface") or n["id"] in str(r["interface"]).split(",")) and str(r.get("enabled", "1")) in ("1", "true", "True")
                and str(r.get("direction") or "in").lower() in ("in", "")]
        mine.sort(key=seq)
        for t in NN:
            if t["id"] == n["id"] or bel.get((n["id"], t["id"])) != "nee": continue
            eerst = None                                       # de eerste pass-regel voor maar een deel van het verkeer
            los = None                                         # de pass-regel zonder 'quick' die geldt zolang geen latere regel past
            for r in mine:
                if str(r.get("ipprotocol") or "").lower() in ("inet6", "ipv6"): continue
                if covers(r.get("source_net"), str(r.get("source_not")) in ("1", "true"), n) is False: continue
                d = covers(r.get("destination_net"), str(r.get("destination_not")) in ("1", "true"), t)
                if d is False: continue
                dl, door = deel(r), str(r.get("action") or "").lower() == "pass"
                x = {"van": n["id"], "naar": t["id"], "regel": r.get("description") or r.get("uuid") or "?", "zeker": d is True,
                     "bron": r.get("source_net") or "any", "doel": r.get("destination_net") or "any", "deel": dl}
                if str(r.get("quick", "1")).lower() in ("0", "false"):       # beslist nog niets: elke latere regel die past, gaat voor
                    if not dl: los = x if door else None
                    elif door and not los: los = x
                    continue
                if dl:                                         # beslist alleen over die poort of dat protocol: verder zoeken
                    if door and not eerst: eerst = x
                    continue
                if door: eerst = x
                los = None
                break
            if los and (not eerst or not los["deel"]): eerst = los
            if eerst: out.append(eerst)
    return out, len(rules)


def check(c):
    meta, bel = load(c)
    NN = nets()
    for n in NN: n["_net"] = ipaddress.ip_network(n["cidr"])
    fw_ips = {n["fw_ip"] for n in NN}
    viol = collections.defaultdict(lambda: {"n": 0, "vb": collections.Counter(), "bron": set()})
    seen_pairs = collections.Counter(); fl, nst = flows()
    for src, dst, dport, proto, bron, regel in fl:
        a = which(src, NN)
        if not a: continue
        if dst in fw_ips:
            naar = "beheer" if dport in BEHEER_PORTS else None
            if not naar or dport in DIENST_PORTS: continue
        else:
            b = which(dst, NN)
            if b: naar = b["id"]
            else:
                try: naar = "internet" if ipaddress.ip_address(dst).is_global else None
                except ValueError: naar = None
        if not naar or naar == a["id"]: continue
        seen_pairs[(a["id"], naar)] += 1
        if bel.get((a["id"], naar)) == "nee":
            v = viol[(a["id"], naar)]; v["n"] += 1; v["vb"][f"{src} → {dst}:{dport}/{proto}" + (f" (regel: {regel})" if regel else "")] += 1; v["bron"].add(bron)
    rf, nrules = rules_check(NN, meta, bel)
    res = {"ts": int(time.time()), "nets": [{k: v for k, v in n.items() if k != "_net"} for n in NN], "states": nst, "flows": len(fl), "regels": nrules,
           "schendingen": [{"van": k[0], "naar": k[1], "n": v["n"], "vb": v["vb"].most_common(4), "bron": sorted(v["bron"])} for k, v in viol.items()],
           "regelfouten": rf, "paren": {f"{a}|{b}": n for (a, b), n in seen_pairs.items()}, "ingesteld": sum(1 for v in bel.values() if v)}
    C.setmeta(c, "vlan_check", json.dumps(res)); c.commit()
    return res


def label(id_, res, meta):
    if id_ == "internet": return "internet"
    if id_ == "beheer": return "de firewall-beheerinterface"
    n = next((x for x in res["nets"] if x["id"] == id_), None)
    return f"{naam(n, meta)} ({n['cidr']})" if n else id_


def col_vlan(c, since):
    import hunt, ext21  # noqa: F401
    meta, bel = load(c)
    res = check(c); out, leads = [], []
    if not res["ingesteld"]:
        return [C.F("ov:vlan", "laag", f"VLAN-beleid: {len(res['nets'])} netwerken gevonden, nog geen beleid ingesteld",
                    "Open 🧱 VLAN-beleid en geef per netwerk een rol (IoT, Gast, ...). Dan controleert het verslag elke run of dat beleid klopt.")]
    names = {}
    try:
        for r in c.execute("SELECT ip, naam FROM apparaat"): names[r[0]] = r[1]
    except Exception: pass
    nm = lambda s: re.sub(r"(\d{1,3}(?:\.\d{1,3}){3})", lambda m: f"{m.group(1)}" + (f" ({names[m.group(1)]})" if names.get(m.group(1)) else ""), s, count=1)
    for v in res["schendingen"]:
        a, b = v["van"], v["naar"]; A, B = label(a, res, meta), label(b, res, meta)
        sev = "midden" if b == "beheer" else "hoog"
        net_a = next((x for x in res["nets"] if x["id"] == a), {})
        doel = "This Firewall (poorten " + ",".join(map(str, sorted(BEHEER_PORTS))) + ")" if b == "beheer" else ("any (internet)" if b == "internet" else label(b, res, meta))
        out.append(C.F(f"vlan:{'beheer' if b == 'beheer' else 'internet' if b == 'internet' else 'schending'}:{a}:{b}", sev,
                       f"{A} bereikt {B}, terwijl dat volgens je beleid niet mag",
                       f"{v['n']} verbinding(en) gezien ({', '.join(v['bron'])}). Voorbeelden: " + "; ".join(nm(x) + (f" ({k}x)" if k > 1 else "") for x, k in v["vb"]) + ".", v["n"],
                       actie=f"Firewall > Rules > {net_a.get('descr', a)}: bovenaan een regel 'Block', bron {net_a.get('cidr', a)}, bestemming {doel}. "
                             "Of pas het beleid aan als dit toch mag."))
        if sev == "hoog" and v["vb"]:
            src = v["vb"][0][0].split(" ")[0]
            leads.append(hunt.L(f"jacht:vlan:{a}:{b}", f"VLAN-schending: {A} → {B}", src, 70, f"{v['n']} verbindingen die het beleid verbiedt, bv. {v['vb'][0][0]}.",
                                hunt.pre_int(src)[:3]))
    for r in res["regelfouten"]:
        if any(v["van"] == r["van"] and v["naar"] == r["naar"] for v in res["schendingen"]): continue
        A, B = label(r["van"], res, meta), label(r["naar"], res, meta)
        out.append(C.F(f"vlan:regel:{r['van']}:{r['naar']}", "midden" if r["zeker"] else "laag",
                       f"Firewallregel '{C.clip(r['regel'], 40)}' laat {A} naar {B} toe" + (f" ({r['deel']})" if r.get("deel") else ""),
                       f"Op de interface van {A} is de eerste regel die {('een deel van het verkeer (' + r['deel'] + ')') if r.get('deel') else 'verkeer'} naar {B} raakt een pass-regel (bron {r['bron']}, bestemming {r['doel']})"
                       + ("" if r["zeker"] else ", via een alias die ik niet kon uitlezen") + ". Er is nog geen verkeer gezien, maar het kan wel.", 1,
                       actie=f"Zet boven die regel een Block-regel naar {B}, of beperk de bestemming van de regel (bv. '!RFC1918'-alias i.p.v. any)."))
    pairs = res["paren"]
    ok_txt = ", ".join(f"{label(k.split('|')[0], res, meta).split(' (')[0]}→{label(k.split('|')[1], res, meta).split(' (')[0]} {n}x"
                       for k, n in sorted(pairs.items(), key=lambda kv: -kv[1])[:6])
    out.append(C.F("ov:vlan", "laag", f"VLAN-beleid: {len(res['schendingen'])} schending(en), {len(res['regelfouten'])} riskante regel(s)",
                   f"{len(res['nets'])} netwerken, {res['ingesteld']} beleidsregels, {res['states']} actieve verbindingen en {res['regels']} firewallregels gecontroleerd. "
                   f"Verkeer tussen netwerken: {ok_txt or 'geen'}."))
    _L["v"], _L["ts"] = leads[:2], int(time.time())
    return out

_L = {"v": [], "ts": 0}


def save_alias(nm, cidr):
    try:
        import ext6
        c = C.db()
        try: ex = c.execute("SELECT id FROM aliassen WHERE lower(waarde)=lower(?)", (cidr,)).fetchone()
        finally: c.close()
        ext6.alias_save(ext6.validate({"naam": nm, "waarde": cidr, "beschrijving": "VLAN/netwerk (VLAN-beleid)"}), ex[0] if ex else None)
    except Exception as ex: print("ext22 alias:", repr(ex), file=sys.stderr)


def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext, hunt, triage, chat  # noqa: F401
    c = ensure(C.db()); c.close()
    new = {}
    for k, v in C.CATS.items():
        new[k] = v
        if k == "apparaten": new["vlan"] = "VLAN-beleid"
    if "vlan" not in new: new["vlan"] = "VLAN-beleid"
    C.CATS.clear(); C.CATS.update(new)
    C.COLL["vlan"] = C._wrap("vlan", col_vlan)
    try:
        import ext7; C.COLL["vlan"] = ext7.timed("verzamelen vlan", C.COLL["vlan"])
    except Exception: pass
    try:
        import ext20; f0 = C.COLL["vlan"]; C.COLL["vlan"] = lambda c, s: ext20.apply_facts("vlan", f0(c, s), c)
    except Exception: pass
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    ol = hunt.leads
    def leads(s, now):
        base = ol(s, now); have = {l["key"] for l in base}
        return base + [l for l in (_L["v"] if now - _L["ts"] < 3 * 3600 else []) if l["key"] not in have]
    hunt.leads = leads
    def f_vlan(s, a, arg):
        cc = C.db()
        try:
            meta, bel = load(cc)
            try: res = json.loads(C.getmeta(cc, "vlan_check") or "{}")
            except Exception: res = {}
        finally: cc.close()
        if not res: return "Nog geen VLAN-controle uitgevoerd."
        nl = "; ".join(f"{naam(n, meta)}={n['cidr']} ({(meta.get(n['id']) or {}).get('rol') or 'geen rol'})" for n in res["nets"])
        rules = "; ".join(f"{label(k[0], res, meta).split(' (')[0]}→{label(k[1], res, meta).split(' (')[0]}: {'mag' if v == 'ja' else 'mag niet'}" for k, v in bel.items() if v)
        return (f"Netwerken: {nl}. Beleid: {rules or 'niet ingesteld'}. Schendingen bij laatste controle: {len(res.get('schendingen', []))}.")[:900]
    chat.FUNCS["vlan"] = f_vlan
    chat.HELP += 'vlan {}: netwerken/VLAN\'s, wat elk netwerk mag (beleid) en de schendingen van de laatste controle\n'


# ---------- web ----------
def routes(app, guard):
    from fastapi import Depends, Request
    from kern.web import json_body
    from fastapi.responses import Response
    import collect
    install(collect)

    @app.get("/vlan.js")
    def js(): return Response(VJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/vlan")
    def get():
        c = ensure(collect.db())
        try:
            meta, bel = load(c)
            try: last = json.loads(collect.getmeta(c, "vlan_check") or "{}")
            except Exception: last = {}
            NN = nets() or last.get("nets") or []
            return {"nets": [{**n, "naam": naam(n, meta), "rol": (meta.get(n["id"]) or {}).get("rol") or ""} for n in NN],
                    "beleid": {f"{a}|{b}": v for (a, b), v in bel.items()}, "laatste": last, "rollen": ROLLEN}
        finally: c.close()

    @app.post("/api/vlan")
    def save(rq: Request, j: dict = Depends(json_body)):
        guard(rq); c = ensure(collect.db())
        try:
            known = {n["id"]: n for n in nets()}
            for n in j.get("nets") or []:
                i = str(n.get("id") or "")
                if i not in known: continue
                nm = " ".join(str(n.get("naam") or "").split())[:40]; rol = n.get("rol") if n.get("rol") in ROLLEN else ""
                c.execute("INSERT INTO vlan_net(id,naam,rol) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET naam=excluded.naam, rol=excluded.rol", (i, nm, rol))
                if nm and nm != known[i]["descr"]: save_alias(nm, known[i]["cidr"])
            for k, v in (j.get("beleid") or {}).items():
                a, _, b = str(k).partition("|")
                if a not in known or (b not in known and b not in ("internet", "beheer")) or a == b: continue
                v = v if v in ("ja", "nee") else ""
                c.execute("INSERT INTO vlan_beleid(van,naar,regel) VALUES(?,?,?) ON CONFLICT(van,naar) DO UPDATE SET regel=excluded.regel", (a, b, v))
            c.commit(); return {"ok": True}
        finally: c.close()

    @app.post("/api/vlan/check")
    def nu(rq: Request):
        guard(rq); c = ensure(collect.db())
        try: return check(c)
        finally: c.close()


VJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const css=`#vov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:4vh 10px;background:rgba(0,0,0,.6);overflow:auto}#vov.on{display:flex}
#vov .card{width:100%;max-width:1240px}#vov .body{padding:18px 20px}.vwrap{overflow:auto;border:1px solid rgba(255,255,255,.08);border-radius:10px;margin:10px 0}
#vov table{border-collapse:collapse;font-size:12px}#vov th,#vov td{padding:6px 7px;border-bottom:1px solid rgba(255,255,255,.05);text-align:center;white-space:nowrap}
#vov th{color:var(--muted,#999);font-weight:400;background:#1c1c1c;position:sticky;top:0}#vov th.col{writing-mode:vertical-rl;transform:rotate(180deg);height:150px;vertical-align:bottom;max-width:34px}
#vov td.rh{text-align:left;position:sticky;left:0;background:#181818;z-index:1}#vov td.rh input{width:150px;padding:6px 8px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:12px}
#vov td.rh select{padding:6px 6px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:12px;margin-left:4px}
.vc{width:30px;height:26px;border-radius:7px;border:1px solid rgba(255,255,255,.12);background:rgba(255,255,255,.03);color:#777;font:inherit;font-size:13px;cursor:pointer}
.vc.ja{background:rgba(143,214,164,.15);border-color:rgba(143,214,164,.5);color:var(--ok,#8fd6a4)}.vc.nee{background:rgba(229,139,139,.12);border-color:rgba(229,139,139,.5);color:var(--err,#e58b8b)}
.vc.bad{box-shadow:0 0 0 2px var(--err,#e58b8b);animation:vp 1.2s infinite}@keyframes vp{50%{box-shadow:0 0 0 2px transparent}}
.vc.self{background:transparent;border:0;cursor:default;color:#444}.vsub{display:block;color:var(--muted,#999);font-size:10.5px}
.vres{margin-top:8px}.vres .ln{padding:7px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:12.5px}.vres .ln b{font-weight:400;color:#fff}
.vs{font-size:10.5px;text-transform:uppercase;margin-right:6px}.vs.h{color:var(--err,#e58b8b)}.vs.m{color:var(--mid,#e6b56b)}.vs.o{color:var(--ok,#8fd6a4)}
.vleg{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted,#999);align-items:center}`;
document.head.append(el('style',{textContent:css}));
let D=null,B={},N=[],dirty=false;
const OV=el('div',{id:'vov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const tbl=el('table'),res=el('div',{class:'vres'}),msg=el('span',{style:'font-size:12.5px;color:var(--muted,#999)'});
const save=async()=>{msg.textContent='opslaan…';const r=await post('/api/vlan',{nets:N.map(n=>({id:n.id,naam:n.naam,rol:n.rol})),beleid:B});msg.textContent=r.ok?'opgeslagen ✓ (wordt elke run gecontroleerd)':'opslaan mislukt';dirty=false;};
const check=async()=>{if(dirty)await save();msg.textContent='controleren… (verbindingen, firewall-log en regels)';const r=await post('/api/vlan/check');if(r.ok){D.laatste=await r.json();draw();msg.textContent='gecontroleerd om '+t(D.laatste.ts);}else msg.textContent='controle mislukt';};
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# vlan-beleid'})),
  el('div',{class:'body'},el('h1',{textContent:'🧱 VLAN-beleid',style:'font-size:20px'}),
    el('p',{style:'color:var(--muted,#999);font-size:12.5px;margin:6px 0',textContent:'Rij = van, kolom = naar. Klik een cel: – (niet controleren) → ✓ (mag) → ✕ (mag niet). Een rol vult de rij in. Rood knipperend = verboden verkeer gezien.'}),
    el('div',{class:'vleg'},el('span',null,el('button',{class:'vc ja',textContent:'✓',disabled:true}),' mag'),el('span',null,el('button',{class:'vc nee',textContent:'✕',disabled:true}),' mag niet'),
      el('span',null,el('button',{class:'vc',textContent:'–',disabled:true}),' niet gecontroleerd'),el('span',null,el('button',{class:'vc nee bad',textContent:'✕',disabled:true}),' schending gezien')),
    el('div',{class:'vwrap'},tbl),
    el('div',{class:'row',style:'margin:6px 0;align-items:center'},el('button',{class:'btn',textContent:'Opslaan',onclick:save}),el('button',{class:'btn alt',textContent:'Opslaan en nu controleren',onclick:check}),
      el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')}),msg),res)));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
const PRE=(rol,van)=>{const r={};for(const n of [...N.map(x=>x.id),'internet','beheer']){if(n===van)continue;
  if(rol==='vertrouwd'||rol==='beheer')r[n]='ja';else if(rol==='servers')r[n]=n==='internet'?'ja':(n==='beheer'?'nee':'');else if(rol==='iot'||rol==='gast')r[n]=n==='internet'?'ja':'nee';else if(rol==='camera')r[n]='nee';}return r;};
function draw(){
  const L=D.laatste||{},bad=new Set((L.schendingen||[]).map(v=>v.van+'|'+v.naar)),risky=new Set((L.regelfouten||[]).map(v=>v.van+'|'+v.naar)),pairs=L.paren||{};
  tbl.textContent='';const cols=[...N.map(n=>({id:n.id,l:n.naam,s:n.cidr})),{id:'internet',l:'🌐 Internet',s:''},{id:'beheer',l:'🔐 Firewall-beheer',s:'GUI/SSH'}];
  const hr=el('tr',null,el('th',{style:'text-align:left',textContent:'van ↓   naar →'}));for(const c of cols)hr.append(el('th',{class:'col',title:c.s,textContent:c.l}));tbl.append(el('thead',null,hr));
  const tb=el('tbody');
  for(const n of N){const tr=el('tr');
    const nm=el('input',{type:'text',value:n.naam,oninput:()=>{n.naam=nm.value;dirty=true;}});
    const rs=el('select',{onchange:()=>{n.rol=rs.value;if(rs.value&&rs.value!=='aangepast'){const p=PRE(rs.value,n.id);for(const k in p)B[n.id+'|'+k]=p[k];}dirty=true;draw();}},
      el('option',{value:'',textContent:'rol…'}),...Object.entries(D.rollen).map(([k,v])=>el('option',{value:k,textContent:v})));rs.value=n.rol||'';
    tr.append(el('td',{class:'rh'},nm,rs,el('span',{class:'vsub',textContent:n.cidr+' · '+n.descr})));
    for(const c of cols){const k=n.id+'|'+c.id;
      if(c.id===n.id){tr.append(el('td',null,el('button',{class:'vc self',textContent:'·',disabled:true})));continue;}
      const v=B[k]||'',b=el('button',{class:'vc '+v+(bad.has(k)?' bad':''),textContent:v==='ja'?'✓':v==='nee'?'✕':'–',
        title:(pairs[k]?pairs[k]+' verbinding(en) gezien bij laatste controle':'geen verkeer gezien')+(risky.has(k)?' · een firewallregel laat dit toe':''),
        onclick:()=>{B[k]=v===''?'ja':v==='ja'?'nee':'';if(n.rol)n.rol='aangepast';dirty=true;draw();}});
      if(risky.has(k)&&!bad.has(k))b.style.outline='1px dashed var(--mid,#e6b56b)';
      tr.append(el('td',null,b));}
    tb.append(tr);}
  tbl.append(tb);
  res.textContent='';if(!L.ts){res.append(el('div',{class:'ln',textContent:'Nog niet gecontroleerd.'}));return;}
  const lab=id=>id==='internet'?'internet':id==='beheer'?'firewall-beheer':(N.find(n=>n.id===id)||{naam:id}).naam;
  res.append(el('div',{class:'ln',textContent:`Laatste controle ${t(L.ts)}: ${L.states} actieve verbindingen, ${L.flows} stromen en ${L.regels} firewallregels bekeken.`}));
  for(const v of L.schendingen||[])res.append(el('div',{class:'ln'},el('span',{class:'vs h',textContent:'schending'}),el('b',{textContent:lab(v.van)+' → '+lab(v.naar)+': '+v.n+' verbinding(en)'}),
    el('div',{style:'color:var(--muted,#999);font-size:12px',textContent:v.vb.map(x=>x[0]+(x[1]>1?' ('+x[1]+'x)':'')).join(' · ')})));
  for(const r of L.regelfouten||[])res.append(el('div',{class:'ln'},el('span',{class:'vs m',textContent:'regel'}),el('b',{textContent:`'${r.regel}' laat ${lab(r.van)} → ${lab(r.naar)} toe`}),
    el('div',{style:'color:var(--muted,#999);font-size:12px',textContent:`bron ${r.bron}, bestemming ${r.doel}${r.zeker?'':' (alias niet uitgelezen)'}`})));
  if(!(L.schendingen||[]).length&&!(L.regelfouten||[]).length)res.append(el('div',{class:'ln'},el('span',{class:'vs o',textContent:'ok'}),'Geen schendingen en geen riskante regels gevonden voor wat je instelde.'));
}
async function open(){OV.classList.add('on');tbl.textContent='laden…';const r=await fetch('/api/vlan',{cache:'no-store'});D=await r.json();N=D.nets.map(n=>({...n}));B={...D.beleid};dirty=false;
  if(!N.length){tbl.textContent='Geen netwerken met een privé-subnet gevonden via de OPNsense-API.';return;}draw();msg.textContent=D.laatste&&D.laatste.ts?'laatste controle '+t(D.laatste.ts):'';}
const btn=el('button',{class:'btn alt',id:'bVlan',textContent:'🧱 VLAN-beleid',onclick:open});
const place=()=>{const a=$('bApp')||$('bAlias')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,1700);
})();
"""
