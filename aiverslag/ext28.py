# ext28: 🔎 "Vraag aan je netwerk" + 🕒 tijdlijn per toestel/IP
#  - zoekbalk bovenaan het verslag:
#      * typ een IP, MAC, naam of alias -> meteen de tijdlijn van dat toestel (zonder AI, dus direct)
#      * typ een vraag in gewone taal ("wat deed de tv gisteravond?", "wie praatte met Rusland?") -> de AI zoekt het uit
#        met dezelfde tools als de chat; je ziet live welke bronnen ze raadpleegt; doorvragen kan
#  - tijdlijn: alles over één toestel chronologisch: eerst gezien, meldingen, onderzoeken/jacht, triage, noodmeldingen,
#    quarantaine, 'normaal'-regels, firewallwijzigingen waarin het IP voorkomt, eerste keer gezien (domeinen/apps/landen),
#    activiteit per dag (Zenarmor), recente geblokkeerde verbindingen en DNS-opzoekingen
#  - ook als knop 🕒 Tijdlijn bij elk toestel in 🖥️ Apparaten
# Laden:  onderaan app.py (na ext27): import ext28; ext28.routes(app, guard)
import os, re, sys, json, time, collections, ipaddress

IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")
MACRE = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.I)


def resolve(c, q):
    """zoekterm -> (ip, naam, mac) of None"""
    q = str(q or "").strip()
    if not q: return None
    ql = q.lower()
    try:
        if IPRE.fullmatch(q):
            r = c.execute("SELECT ip, naam, mac FROM apparaat WHERE ip=?", (q,)).fetchone()
            return (q, r["naam"] if r else "", r["mac"] if r else "")
        if MACRE.match(q):
            r = c.execute("SELECT ip, naam, mac FROM apparaat WHERE lower(mac)=?", (ql.replace("-", ":"),)).fetchone()
            return (r["ip"], r["naam"], r["mac"]) if r else None
        a = c.execute("SELECT waarde FROM aliassen WHERE lower(naam)=? AND waarde GLOB '[0-9]*.*.*.*'", (ql,)).fetchone()
        if a and IPRE.fullmatch(a[0]): return resolve(c, a[0])
        r = c.execute("SELECT ip, naam, mac FROM apparaat WHERE lower(naam)=? OR lower(sleutel)=?", (ql, ql)).fetchone()
        if r: return (r["ip"], r["naam"], r["mac"])
    except Exception: pass
    return None


def suggest(c, q, n=8):
    ql = str(q or "").strip().lower(); out = []
    if len(ql) < 2: return out
    try:
        al = {r[0]: r[1] for r in c.execute("SELECT waarde, naam FROM aliassen")}
        for r in c.execute("SELECT ip, naam, mac, vendor FROM apparaat"):
            nm = al.get(r["ip"]) or r["naam"] or ""
            if ql in " ".join(str(x or "") for x in (r["ip"], nm, r["mac"], r["vendor"])).lower():
                out.append({"ip": r["ip"], "naam": nm, "mac": r["mac"], "vendor": r["vendor"]})
            if len(out) >= n: break
    except Exception: pass
    return out


def has_ip(text, ip): return ip in IPRE.findall(str(text or ""))


def timeline(c, ip, naam="", mac=""):
    import collect
    ev = []
    add = lambda ts, bron, tekst, sev="", extra="": ts and ev.append({"ts": int(ts), "bron": bron, "tekst": str(tekst)[:300], "sev": sev, "extra": str(extra)[:600]})
    lk = f"%{ip}%"
    try:
        r = c.execute("SELECT * FROM apparaat WHERE ip=?", (ip,)).fetchone()
        if r:
            add(r["eerst"], "inventaris", f"Eerst gezien op het netwerk ({r['vendor'] or 'onbekende fabrikant'}, {r['intf'] or '?'})", "", f"MAC {r['mac'] or '?'}")
            mac = mac or r["mac"]
    except Exception: pass
    for cat, label in collect.CATS.items():
        try:
            for x in c.execute(f"SELECT key, severity, titel, uitleg, first_seen, last_seen, count FROM f_{cat} WHERE (key LIKE ? OR titel LIKE ? OR uitleg LIKE ?) AND key NOT LIKE 'ov:%'", (lk, lk, lk)):
                if not (has_ip(x["key"], ip) or has_ip(x["titel"], ip) or has_ip(x["uitleg"], ip)): continue
                add(x["first_seen"], label, f"Melding: {x['titel']}", x["severity"], x["uitleg"])
                if x["last_seen"] and x["last_seen"] - (x["first_seen"] or 0) > 3600:
                    add(x["last_seen"], label, f"Nog steeds: {x['titel']} ({x['count']} runs)", x["severity"])
        except Exception: pass
    q = [("SELECT created, last_checked, titel, status, severity, notes FROM hypotheses WHERE key LIKE ? OR titel LIKE ?", "jacht"),]
    try:
        for x in c.execute(q[0][0], (lk, lk)):
            if not has_ip(x["titel"], ip) and ip not in str(x["notes"]): continue
            add(x["created"], "AI-jacht", f"Onderzoek gestart: {x['titel']}", x["severity"])
            if x["last_checked"] and x["last_checked"] != x["created"]:
                add(x["last_checked"], "AI-jacht", f"Laatste oordeel ({x['status']}): {x['titel']}", x["severity"], (x["notes"] or "").strip().split("\n")[-1])
    except Exception: pass
    for sql, bron, f in (("SELECT ts, titel, besluit, reden FROM triage_log WHERE key LIKE ? OR titel LIKE ?", "triage", lambda x: (x["ts"], f"Triage: {x['besluit']} - {x['titel']}", "", x["reden"])),
                         ("SELECT ts, titel, tekst, status FROM push_log WHERE alarm=1 AND (titel LIKE ? OR tekst LIKE ?)", "noodmelding", lambda x: (x["ts"], f"🚨 {x['titel']}", "hoog", f"{x['tekst']} ({x['status']})")),
                         ("SELECT sinds, tot, reden, door, actief FROM quarantaine WHERE ip LIKE ? OR ip LIKE ?", "quarantaine", lambda x: (x["sinds"], f"🚧 In quarantaine ({x['reden'] or x['door']})" + (" - nog actief" if x["actief"] else ""), "midden", "")),
                         ("SELECT ts, soort, titel, reden FROM normaal WHERE ent LIKE ? OR sleutel LIKE ?", "geleerd", lambda x: (x["ts"], f"🧠 Als normaal gemarkeerd: {x['titel']}", "", x["reden"])),
                         ("SELECT ts, gebruiker, samenvatting, risico, diff FROM cfg_wijz WHERE diff LIKE ? OR samenvatting LIKE ?", "firewall-wijziging", lambda x: (x["ts"], f"📜 {x['gebruiker']}: {x['samenvatting'] or 'configuratie gewijzigd'}", x["risico"], ""))):
        try:
            for x in c.execute(sql, (lk, lk)):
                ts, tekst, sev, extra = f(x)
                if bron == "quarantaine" and x["tot"]: add(x["tot"], bron, "🚧 Quarantaine (gepland) einde", "")
                add(ts, bron, tekst, sev, extra)
        except Exception: pass
    try:
        firsts = collections.defaultdict(list)
        for x in c.execute("SELECT kind, val, first_ts FROM ent_seen WHERE ent=? ORDER BY first_ts DESC LIMIT 60", (ip,)):
            firsts[(time.strftime("%Y-%m-%d", time.localtime(x["first_ts"])), x["kind"])].append((x["first_ts"], x["val"]))
        KIND = {"dom": "domeinen", "app": "apps", "cty": "landen", "port": "poorten", "dst": "bestemmingen"}
        for (d, k), L in firsts.items():
            add(min(t for t, _ in L), "eerste keer", f"Voor het eerst {KIND.get(k, k)}: {', '.join(v for _, v in L[:6])}" + (f" (+{len(L) - 6})" if len(L) > 6 else ""))
    except Exception: pass
    try:
        k = c.execute("SELECT sleutel FROM apparaat WHERE ip=?", (ip,)).fetchone()
        if k:
            for x in c.execute("SELECT dag, SUM(conns) n, SUM(uit) u, MIN(uur) a, MAX(uur) b FROM app_uur WHERE sleutel=? GROUP BY dag ORDER BY dag DESC LIMIT 14", (k[0],)):
                ts = time.mktime(time.strptime(x["dag"] + " 23:59", "%Y-%m-%d %H:%M"))
                add(min(ts, time.time()), "activiteit", f"{x['n']} verbindingen, {x['u'] / 1e6:.0f} MB upload, actief van {x['a']}u tot {x['b']}u")
    except Exception: pass
    try:
        bl = collections.Counter(); first = {}
        for e in collect.rows_of(collect.api(f"/api/diagnostics/firewall/log?limit=5000") or []):
            if ip not in (e.get("src"), e.get("dst")) or e.get("action") != "block": continue
            t = collect.ts_of(e) if hasattr(collect, "ts_of") else None
            other = e.get("dst") if e.get("src") == ip else e.get("src")
            key = f"{'naar' if e.get('src') == ip else 'van'} {other}:{e.get('dstport', '')}"
            bl[key] += 1; first.setdefault(key, t)
        if bl:
            add(time.time() - 60, "firewall", f"Recent geblokkeerd: {', '.join(f'{k} ({n}x)' for k, n in bl.most_common(5))}", "")
    except Exception: pass
    try:
        dq = collections.Counter()
        for x in collect.rows_of(collect.api("/api/unbound/overview/searchQueries") or []):
            if str(x.get("client")) == ip: dq[str(x.get("domain") or "").rstrip(".")] += 1
        if dq: add(time.time() - 30, "DNS", f"Recente DNS-opzoekingen: {', '.join(f'{d} ({n})' for d, n in dq.most_common(8))}")
    except Exception: pass
    ev.sort(key=lambda e: -e["ts"])
    return ev[:300]


def routes(app, guard):
    from fastapi import HTTPException
    from fastapi.responses import Response
    import collect

    try:
        import ext21
        if "tlKnop" not in ext21.AJS:
            ext21.AJS = ext21.AJS.replace("det.scrollIntoView(", "if(window.tlKnop)window.tlKnop(a,det.querySelector('.adet'));det.scrollIntoView(", 1)
    except Exception as ex: print("ext28 apparaten-knop:", repr(ex), file=sys.stderr)

    @app.get("/vraag.js")
    def js(): return Response(VJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/tijdlijn")
    def tl(q: str):
        c = collect.db()
        try:
            r = resolve(c, q)
            if not r: raise HTTPException(404, "Geen toestel gevonden voor die zoekterm.")
            ip, naam, mac = r
            try:
                a = c.execute("SELECT naam FROM aliassen WHERE waarde=?", (ip,)).fetchone(); naam = (a[0] if a else "") or naam
            except Exception: pass
            return {"ip": ip, "naam": naam, "mac": mac, "events": timeline(c, ip, naam, mac)}
        finally: c.close()

    @app.get("/api/tijdlijn/zoek")
    def zoek(q: str):
        c = collect.db()
        try: return {"exact": bool(resolve(c, q)), "suggesties": suggest(c, q)}
        finally: c.close()


VJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const css=`.vq{position:relative;margin:4px 0 14px}.vq .in{display:flex;gap:8px}
.vq input{flex:1;min-width:0;padding:13px 16px;border-radius:12px;border:1px solid rgba(255,255,255,.18);background:rgba(0,0,0,.45);color:#fff;font:inherit;font-size:14px;outline:none}
.vq input:focus{border-color:rgba(255,255,255,.5)}
.vqs{position:absolute;left:0;right:0;top:50px;z-index:40;background:#141414;border:1px solid rgba(255,255,255,.18);border-radius:10px;overflow:hidden;display:none}
.vqs.on{display:block}.vqs div{padding:8px 14px;font-size:13px;cursor:pointer;display:flex;justify-content:space-between;gap:10px}.vqs div:hover,.vqs div.sel{background:rgba(255,255,255,.08)}
.vqs small{color:var(--muted,#999)}
.vqa{display:none;margin-top:10px;border:1px solid rgba(255,255,255,.1);border-radius:12px;padding:12px 14px;background:rgba(255,255,255,.03)}.vqa.on{display:block}
.vqa .q{color:#fff;font-size:13.5px;margin:10px 0 4px}.vqa .q:first-child{margin-top:0}.vqa .st{color:var(--muted,#999);font-size:12px;margin:2px 0}
.vqa .a{white-space:pre-wrap;font-size:13.5px;line-height:1.6;margin:6px 0 4px}
#tlov{position:fixed;inset:0;z-index:66;display:none;align-items:flex-start;justify-content:center;padding:5vh 10px;background:rgba(0,0,0,.6);overflow:auto}#tlov.on{display:flex}
#tlov .card{width:100%;max-width:880px}.tld{color:var(--muted,#999);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase;margin:16px 0 6px}
.tle{display:grid;grid-template-columns:52px 14px 1fr;gap:4px 10px;font-size:13px;padding:5px 0}
.tle .t{color:var(--muted,#999);font-variant-numeric:tabular-nums;font-size:12px;padding-top:1px}.tle .d{width:9px;height:9px;border-radius:50%;background:#666;margin-top:5px}
.tle .d.hoog{background:#d03b3b}.tle .d.midden{background:#fab219}.tle .b{color:var(--muted,#999);font-size:11px;text-transform:uppercase;letter-spacing:.05em;margin-right:6px}
.tle details summary{cursor:pointer;list-style:none}.tle details summary::-webkit-details-marker{display:none}.tle .x{color:var(--muted,#999);font-size:12.5px;margin-top:4px;white-space:pre-wrap}
.tlf{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}.tlf button{padding:5px 10px;border-radius:999px;border:1px solid rgba(255,255,255,.16);background:rgba(255,255,255,.04);color:var(--text,#ddd);font:inherit;font-size:12px;cursor:pointer}
.tlf button.on{background:var(--btn,#7a7a7a);color:#fff}`;
document.head.append(el('style',{textContent:css}));
/* ---- tijdlijn ---- */
const OV=el('div',{id:'tlov',role:'dialog','aria-modal':'true'});document.body.append(OV);
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
let TL=null,flt='';
async function tijdlijn(q){
  OV.textContent='';OV.classList.add('on');const body=el('div',null,'laden…');
  OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@aiverslag:~# tijdlijn '+q})),
    el('div',{class:'body'},body,el('div',{class:'row',style:'margin:14px 0 0'},el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')})))));
  const r=await fetch('/api/tijdlijn?q='+encodeURIComponent(q));const j=await r.json().catch(()=>({}));
  if(!r.ok){body.textContent=j.detail||'Niet gevonden.';return;}TL=j;flt='';draw(body);
}
function draw(body){
  const j=TL;body.textContent='';
  body.append(el('h1',{textContent:'🕒 '+(j.naam||j.ip),style:'font-size:20px'}),el('div',{style:'color:var(--muted,#999);font-size:12.5px',textContent:j.ip+(j.mac?' · '+j.mac:'')+' · '+j.events.length+' gebeurtenissen'}));
  const bronnen=[...new Set(j.events.map(e=>e.bron))];const f=el('div',{class:'tlf'});
  for(const b of ['',...bronnen])f.append(el('button',{class:flt===b?'on':'',textContent:b||'alles',onclick:()=>{flt=b;draw(body);}}));
  body.append(f);let day='';
  for(const e of j.events.filter(e=>!flt||e.bron===flt)){
    const d=new Date(e.ts*1000),dl=d.toLocaleDateString('nl-BE',{weekday:'long',day:'numeric',month:'long'});
    if(dl!==day){day=dl;body.append(el('div',{class:'tld',textContent:dl}));}
    const main=el('span',null,el('span',{class:'b',textContent:e.bron}),e.tekst);
    body.append(el('div',{class:'tle'},el('span',{class:'t',textContent:d.toLocaleTimeString('nl-BE',{hour:'2-digit',minute:'2-digit'})}),el('span',{class:'d '+(e.sev||'')}),
      e.extra?el('details',null,el('summary',null,main),el('div',{class:'x',textContent:e.extra})):main));}
  if(!j.events.length)body.append(el('p',{textContent:'Nog niets bekend over dit toestel.'}));
}
window.tijdlijn=tijdlijn;
window.tlKnop=(a,grid)=>{if(!grid||!a||!a.ip)return;grid.append(el('div',{class:'abox'},el('h3',{textContent:'🕒 Tijdlijn'}),el('div',{textContent:'Alles over dit toestel chronologisch.',style:'color:var(--muted,#999)'}),
  el('button',{class:'btn alt',style:'margin-top:8px;padding:7px 12px;font-size:12px',textContent:'Tijdlijn openen',onclick:()=>tijdlijn(a.ip)})));};
/* ---- vraagbalk ---- */
const inp=el('input',{type:'text',placeholder:'🔎 Vraag aan je netwerk ("wat deed de tv gisteravond?") of zoek een toestel (IP, naam, MAC)…',autocomplete:'off'});
const sug=el('div',{class:'vqs'}),ans=el('div',{class:'vqa'});let hist=[],sel=-1,items=[],timer=null;
const go=el('button',{class:'btn',textContent:'Vraag',onclick:()=>submit()});
const box=el('div',{class:'vq'},el('div',{class:'in'},inp,go),sug,ans);
const IP=/^(\d{1,3}\.){3}\d{1,3}$/,MAC=/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
inp.addEventListener('input',()=>{clearTimeout(timer);const v=inp.value.trim();if(v.length<2||v.includes(' ')&&v.split(' ').length>2){sug.classList.remove('on');return;}
  timer=setTimeout(async()=>{const j=await (await fetch('/api/tijdlijn/zoek?q='+encodeURIComponent(v))).json().catch(()=>({suggesties:[]}));items=j.suggesties||[];sel=-1;sug.textContent='';
    for(const[i,s]of items.entries())sug.append(el('div',{onclick:()=>{sug.classList.remove('on');inp.value='';tijdlijn(s.ip);}},el('span',{textContent:(s.naam||'(geen naam)')+' · '+s.ip}),el('small',{textContent:'🕒 tijdlijn · '+(s.vendor||s.mac||'')})));
    sug.classList.toggle('on',items.length>0);},250);});
inp.addEventListener('keydown',e=>{const L=[...sug.children];
  if(e.key==='ArrowDown'&&L.length){sel=Math.min(L.length-1,sel+1);L.forEach((x,i)=>x.classList.toggle('sel',i===sel));e.preventDefault();}
  else if(e.key==='ArrowUp'&&L.length){sel=Math.max(0,sel-1);L.forEach((x,i)=>x.classList.toggle('sel',i===sel));e.preventDefault();}
  else if(e.key==='Escape'){sug.classList.remove('on');}
  else if(e.key==='Enter'){e.preventDefault();clearTimeout(timer);if(sel>=0&&items[sel]){sug.classList.remove('on');inp.value='';tijdlijn(items[sel].ip);}else submit();}});
document.addEventListener('click',e=>{if(!box.contains(e.target))sug.classList.remove('on');});
async function submit(){
  clearTimeout(timer);const v=inp.value.trim();if(!v)return;sug.classList.remove('on');
  if(IP.test(v)||MAC.test(v)){inp.value='';return tijdlijn(v);}
  const z=await (await fetch('/api/tijdlijn/zoek?q='+encodeURIComponent(v))).json().catch(()=>({}));if(z.exact){inp.value='';return tijdlijn(v);}
  ans.classList.add('on');const q=el('div',{class:'q',textContent:'❯ '+v}),st=el('div'),a=el('div',{class:'a',textContent:'⏳ de AI zoekt het uit…'});ans.append(q,st,a);inp.value='';go.disabled=true;
  try{const r=await fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({question:v,history:hist})});const j=await r.json();if(!r.ok)throw new Error(j.detail||'mislukt');
    let n=0;for(;;){await new Promise(s=>setTimeout(s,1500));const p=await (await fetch('/api/chat/'+j.id)).json();
      while(n<p.steps.length){st.append(el('div',{class:'st',textContent:'· '+String(p.steps[n]).slice(0,160)}));n++;}
      if(p.done){a.textContent=p.error?('Fout: '+p.error):(p.answer||'(geen antwoord)');hist.push({role:'u',text:v},{role:'a',text:String(p.answer||'').slice(0,600)});hist=hist.slice(-6);break;}}
  }catch(e){a.textContent='Fout: '+e.message;}finally{go.disabled=false;}
  if(!ans.querySelector('.vqx'))ans.append(el('div',{class:'row vqx',style:'margin:8px 0 0'},el('button',{class:'btn alt',style:'padding:6px 12px;font-size:12px',textContent:'Wissen',onclick:()=>{ans.textContent='';ans.classList.remove('on');hist=[];}})));
  else ans.append(ans.querySelector('.vqx'));
}
const place=()=>{const f=$('q');const row=f&&f.closest('.row');if(row&&!box.isConnected)row.parentNode.insertBefore(box,row);else if(!box.isConnected){const c=$('cats');if(c)c.parentNode.insertBefore(box,c);}};
place();setTimeout(place,1500);
})();
"""
