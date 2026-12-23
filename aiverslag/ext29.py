# ext29: 🪤 Valstrik (honeypot) per VLAN
#  - per netwerk krijgt de firewall één extra, ongebruikt lokaas-adres (IP-alias, bv. 10.0.30.253) buiten de DHCP-pool
#  - een zwevende regel bovenaan blokkeert en logt alles naar die adressen; geen enkel normaal toestel heeft daar iets te zoeken
#  - wie het lokaas aanraakt, scant het netwerk (worm, besmet toestel, iemand die rondsnuffelt): melding 'hoog' + noodmelding
#    + AI-jacht; welke poorten geprobeerd werden staat erbij. Uitzonderingen (bv. je eigen netwerkscanner) instelbaar.
#  - 'Instellen' kiest per VLAN zelf een vrij adres (niet in ARP/DHCP-leases/inventaris/DHCP-pool) en maakt alles aan via de API
# Laden:  onderaan collect.py (na ext27): import ext29; ext29.install(sys.modules[__name__])
#         onderaan app.py (na ext28):     import ext29; ext29.routes(app, guard)
import os, re, sys, json, time, ipaddress, collections

E = os.environ.get
C = None
ALIAS = E("HP_ALIAS", "AI_Valstrik")
DESC = "AI-verslag valstrik"
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")


def opn(m, path, body=None):
    import ext25
    return ext25.opn(m, path, body)

def rows(j): return (j.get("rows") or []) if isinstance(j, dict) else []

def vips():
    out = []
    for r in rows(opn("POST", "/api/interfaces/vip_settings/searchItem", {"current": 1, "rowCount": 200, "searchPhrase": ""})):
        ip = (IPRE.findall(json.dumps(r)) or [None])[0]
        out.append({"uuid": r.get("uuid"), "ip": ip, "interface": r.get("interface"), "descr": str(r.get("descr") or r.get("description") or "")})
    return out

def decoys(c=None):
    """lokaas-adressen uit de instellingen"""
    try:
        cc = c or C.db()
        try: return json.loads(C.getmeta(cc, "hp_ips") or "{}")
        finally:
            if c is None: cc.close()
    except Exception: return {}

def pools():
    out = []
    try:
        for s in rows(opn("POST", "/api/kea/dhcpv4/searchSubnet", {"current": 1, "rowCount": 200, "searchPhrase": ""})):
            for a, b in re.findall(r"(\d+\.\d+\.\d+\.\d+)\s*-\s*(\d+\.\d+\.\d+\.\d+)", json.dumps(s)):
                out.append((int(ipaddress.ip_address(a)), int(ipaddress.ip_address(b))))
    except Exception as ex: print("ext29 DHCP-pools:", repr(ex), file=sys.stderr)
    return out

def pick(net, used, pl):
    n = ipaddress.ip_network(net["cidr"])
    for last in list(range(253, 199, -1)) + list(range(99, 49, -1)):        # eerst hoog, anders net onder een typische .100-pool
        try: ip = n.network_address + last
        except Exception: continue
        if ip not in n or ip == n.broadcast_address: continue
        s = str(ip); v = int(ip)
        if s in used or any(a <= v <= b for a, b in pl): continue
        return s
    return None

def status():
    st = {"sleutel": False, "alias": False, "regel": False, "vips": [], "fout": ""}
    try:
        import ext25
        st["sleutel"] = bool(ext25.wauth())
        if not st["sleutel"]: st["fout"] = "Geen schrijf-key (OPN_WKEY/OPN_WSECRET)."; return st
        st["alias"] = any(a.get("name") == ALIAS for a in rows(opn("POST", "/api/firewall/alias/searchItem", {"current": 1, "rowCount": 50, "searchPhrase": ALIAS})))
        st["regel"] = any(str(r.get("description", "")).startswith(DESC) for r in rows(opn("POST", "/api/firewall/filter/searchRule", {"current": 1, "rowCount": 50, "searchPhrase": DESC})))
        st["vips"] = [v for v in vips() if v["descr"].startswith(DESC)]
    except Exception as ex: st["fout"] = str(ex)[:200]
    return st

def setup():
    import ext22, ext21
    done = []; st = status()
    if not st["sleutel"]: raise RuntimeError(st["fout"])
    NN = ext22.nets()
    used = set(ext21.sources().keys()) | {n["fw_ip"] for n in NN} | {v["ip"] for v in vips() if v["ip"]}
    c = C.db()
    try:
        for r in c.execute("SELECT ip FROM apparaat"): used.add(r[0])
    except Exception: pass
    pl = pools()
    have = {v["interface"]: v["ip"] for v in st["vips"]}
    ips = {}
    for n in NN:
        if n["id"] in have: ips[n["id"]] = have[n["id"]]; continue
        ip = pick(n, used, pl)
        if not ip: done.append(f"{n['descr']}: geen vrij adres gevonden"); continue
        body = {"vip": {"mode": "ipalias", "interface": n["id"], "subnet": ip, "subnet_bits": str(ipaddress.ip_network(n["cidr"]).prefixlen), "descr": f"{DESC} ({n['descr']})"}}
        try: opn("POST", "/api/interfaces/vip_settings/addItem", body)
        except Exception:
            body["vip"].pop("subnet"); body["vip"].pop("subnet_bits"); body["vip"]["network"] = f"{ip}/{ipaddress.ip_network(n['cidr']).prefixlen}"
            opn("POST", "/api/interfaces/vip_settings/addItem", body)
        ips[n["id"]] = ip; used.add(ip); done.append(f"{n['descr']}: lokaas {ip}")
    opn("POST", "/api/interfaces/vip_settings/reconfigure", {})
    content = "\n".join(sorted(ips.values()))
    if not st["alias"]:
        opn("POST", "/api/firewall/alias/addItem", {"alias": {"enabled": "1", "name": ALIAS, "type": "host", "content": content,
                                                              "description": "LabSentry: lokaas-adressen (valstrik)"}})
    else:
        for ip in ips.values():
            try: opn("POST", f"/api/firewall/alias_util/add/{ALIAS}", {"address": ip})
            except Exception: pass
    opn("POST", "/api/firewall/alias/reconfigure", {})
    if not st["regel"]:
        opn("POST", "/api/firewall/filter/addRule", {"rule": {"enabled": "1", "action": "block", "quick": "1", "log": "1", "interface": ",".join(n["id"] for n in NN),
                                                            "direction": "in", "ipprotocol": "inet", "protocol": "any", "source_net": "any", "destination_net": ALIAS,
                                                            "sequence": "0", "description": f"{DESC}: alles naar lokaas blokkeren en loggen"}})
        opn("POST", "/api/firewall/filter/apply", {}); done.append("zwevende block+log-regel aangemaakt")
    C.setmeta(c, "hp_ips", json.dumps(ips)); C.setmeta(c, "hp_sinds", int(time.time())); c.commit(); c.close()
    return done


# ---------- detectie ----------
def col_hp(c, since):
    import hunt, ext21  # noqa: F401
    ips = decoys(c)
    if not ips: return []
    rev = {v: k for k, v in ips.items()}
    try: skip = set(json.loads(C.getmeta(c, "hp_uitz") or "[]"))
    except Exception: skip = set()
    hits = collections.defaultdict(lambda: {"n": 0, "ports": collections.Counter(), "dst": set(), "proto": set()})
    for e in C.rows_of(C.api(f"/api/diagnostics/firewall/log?limit={min(C.LOG_LIMIT, 20000)}") or []):
        d = str(e.get("dst") or "")
        if d not in rev or not C.recent(e, since): continue
        s = str(e.get("src") or "")
        if s in skip or s in ips.values(): continue
        h = hits[s]; h["n"] += 1; h["ports"][str(e.get("dstport") or e.get("protoname") or "?")] += 1; h["dst"].add(d); h["proto"].add(str(e.get("protoname") or ""))
    names = {}
    try:
        for r in c.execute("SELECT ip, naam FROM apparaat"): names[r[0]] = r[1]
        for r in c.execute("SELECT waarde, naam FROM aliassen"): names[r[0]] = r[1]
    except Exception: pass
    out, leads = [], []
    for s, h in hits.items():
        lab = f"{s} ({names[s]})" if names.get(s) else s
        out.append(C.F(f"hp:{s}", "hoog", f"{lab} raakte de valstrik aan ({len(h['dst'])} lokaas-adres(sen), {h['n']}x)",
                       f"Poorten geprobeerd: {C.top(h['ports'], 8)} ({', '.join(sorted(p for p in h['proto'] if p))}). Lokaas: {', '.join(sorted(h['dst']))}. "
                       "Op die adressen draait niets; enkel een toestel dat het netwerk afscant komt daar terecht (worm, besmetting, of een netwerkscanner).", h["n"],
                       actie="Herken je dit als je eigen scanner (bv. Fing, nmap, Home Assistant, Zabbix-discovery)? Zet het dan bij de uitzonderingen in 🪤 Valstrik. "
                             "Zo niet: zet het toestel in 🚧 quarantaine en onderzoek het."))
        leads.append(hunt.L(f"jacht:hp:{s}", f"Valstrik geraakt door {lab}", s, 95, f"{h['n']} pogingen naar lokaas-adressen, poorten {C.top(h['ports'], 5)}.", hunt.pre_int(s)[:4]))
    _L["v"], _L["ts"] = leads[:3], int(time.time())
    out.append(C.F("ov:hp", "laag", f"Valstrik: {len(ips)} lokaas-adressen actief, {len(hits)} toestel(len) raakten ze aan",
                   "Lokaas: " + ", ".join(f"{k}={v}" for k, v in ips.items()) + (f". Uitzonderingen: {', '.join(sorted(skip))}" if skip else "")))
    return out

_L = {"v": [], "ts": 0}


def install(mod):
    global C
    if C is not None: return
    C = mod
    import hunt, triage, ext  # noqa: F401
    if "gedrag" in C.COLL:
        og = C.COLL["gedrag"]
        def gedrag(c, since):
            out = og(c, since)
            try: out += col_hp(c, since)
            except Exception as ex: C.ERRORS.append(f"valstrik: {ex!r}"[:100])
            return out
        C.COLL["gedrag"] = gedrag
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    ol = hunt.leads
    def leads(s, now):
        base = ol(s, now); have = {l["key"] for l in base}
        return base + [l for l in (_L["v"] if now - _L["ts"] < 3 * 3600 else []) if l["key"] not in have]
    hunt.leads = leads
    try:
        import ext17
        if not any(r[0] == "valstrik" for r in ext17.RULES):
            ext17.RULES.insert(0, ("valstrik", "Intern toestel raakt de valstrik aan (scan, worm)", "ramp", ("hp:",)))
            ext17.DEFAULT["rules"]["valstrik"] = True
    except Exception as ex: print("ext29 noodmelding:", repr(ex), file=sys.stderr)


def routes(app, guard):
    from fastapi import Depends, Request, HTTPException
    from kern.web import json_body
    from fastapi.responses import Response
    import collect
    install(collect)

    @app.get("/valstrik.js")
    def js(): return Response(HJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/valstrik")
    def get():
        c = collect.db()
        try:
            try: skip = json.loads(collect.getmeta(c, "hp_uitz") or "[]")
            except Exception: skip = []
            items = []
            try:
                for r in c.execute("SELECT titel, uitleg, last_seen FROM f_gedrag WHERE key LIKE 'hp:%' ORDER BY last_seen DESC LIMIT 30"): items.append(dict(r))
            except Exception: pass
            return {"status": status(), "lokaas": decoys(c), "uitzonderingen": skip, "items": items}
        finally: c.close()

    @app.post("/api/valstrik/instellen")
    def inst(rq: Request):
        guard(rq)
        try: return {"ok": True, "gedaan": setup()}
        except Exception as ex: raise HTTPException(400, str(ex)[:300])

    @app.post("/api/valstrik/uitzonderingen")
    def uitz(rq: Request, j: dict = Depends(json_body)):
        guard(rq)
        L = sorted({x.strip() for x in j.get("ips") or [] if IPRE.fullmatch(str(x).strip())})
        c = collect.db()
        try: collect.setmeta(c, "hp_uitz", json.dumps(L)); c.commit(); return {"ok": True, "ips": L}
        finally: c.close()


HJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const css=`#hov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:6vh 10px;background:rgba(0,0,0,.6);overflow:auto}#hov.on{display:flex}
#hov .card{width:100%;max-width:760px}.hln{display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:13px}
.hln small{display:block;color:var(--muted,#999);font-size:12px}.hok{color:var(--ok,#8fd6a4)}.hbad{color:var(--err,#e58b8b)}
.hlbl{color:var(--muted,#999);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase;margin:14px 0 4px}
#hov input{width:100%;padding:8px 10px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:12.5px}`;
document.head.append(el('style',{textContent:css}));
const OV=el('div',{id:'hov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const body=el('div'),msg=el('span',{style:'font-size:12.5px;color:var(--muted,#999)'});
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# valstrik'})),
  el('div',{class:'body'},el('h1',{textContent:'🪤 Valstrik',style:'font-size:20px'}),
    el('p',{style:'color:var(--muted,#999);font-size:12.5px',textContent:'Per netwerk een ongebruikt lokaas-adres op de firewall. Geen enkel normaal toestel komt daar; wie het aanraakt, scant je netwerk. Zeer weinig vals alarm, dus dit geeft een noodmelding.'}),
    body,el('div',{class:'row',style:'margin:14px 0 0;align-items:center'},el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')}),msg))));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
async function load(){
  body.textContent='laden…';const j=await (await fetch('/api/valstrik',{cache:'no-store'})).json();body.textContent='';const s=j.status;
  const lok=Object.entries(j.lokaas||{});const klaar=s.alias&&s.regel&&lok.length;
  body.append(el('div',{class:'hlbl',textContent:'Instelling in OPNsense'}),
    el('div',{class:'hln'},el('span',null,'Lokaas-adressen (IP-alias per VLAN)'),el('b',{class:s.vips.length?'hok':'hbad',textContent:s.vips.length?s.vips.length+' actief':'nog niet'})),
    el('div',{class:'hln'},el('span',null,'Alias + zwevende block/log-regel'),el('b',{class:s.alias&&s.regel?'hok':'hbad',textContent:s.alias&&s.regel?'actief':'nog niet'})));
  if(s.fout)body.append(el('div',{class:'hln hbad',textContent:s.fout}));
  for(const[k,v]of lok)body.append(el('div',{class:'hln'},el('span',null,k),el('b',{textContent:v})));
  if(s.sleutel)body.append(el('div',{class:'row',style:'margin:10px 0'},el('button',{class:klaar?'btn alt':'btn',textContent:klaar?'Opnieuw controleren / nieuwe VLAN\'s toevoegen':'Instellen in OPNsense',onclick:async()=>{
    msg.textContent='bezig… (kiest vrije adressen buiten de DHCP-pool)';const r=await post('/api/valstrik/instellen');const x=await r.json().catch(()=>({}));msg.textContent=r.ok?x.gedaan.join(' · '):(x.detail||'mislukt');load();}})));
  const inp=el('input',{type:'text',value:j.uitzonderingen.join(', '),placeholder:'bv. 192.168.1.10 (eigen scanner, Zabbix-discovery)'});
  body.append(el('div',{class:'hlbl',textContent:'Uitzonderingen (eigen scanners)'}),inp,el('button',{class:'btn alt',style:'margin-top:6px;padding:6px 12px;font-size:12px',textContent:'Opslaan',
    onclick:async()=>{const r=await post('/api/valstrik/uitzonderingen',{ips:inp.value.split(/[ ,;]+/).filter(Boolean)});msg.textContent=r.ok?'uitzonderingen opgeslagen ✓':'mislukt';}}));
  body.append(el('div',{class:'hlbl',textContent:'Wie raakte de valstrik aan'}));
  if(!j.items.length)body.append(el('div',{class:'hln',textContent:'Niemand. 👍'}));
  for(const x of j.items)body.append(el('div',{class:'hln'},el('span',null,x.titel,el('small',{textContent:x.uitleg})),el('span',{textContent:t(x.last_seen),style:'color:var(--muted,#999);white-space:nowrap'})));
}
const btn=el('button',{class:'btn alt',id:'bHp',textContent:'🪤 Valstrik',onclick:()=>{OV.classList.add('on');load();}});
const place=()=>{const a=$('bQuar')||$('bWijz')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,2100);
})();
"""
