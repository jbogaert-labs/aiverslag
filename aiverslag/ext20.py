# ext20: 🧠 "Vals alarm / dit is normaal" - het AI-verslag leert jouw netwerk kennen
#  - knop '🧠 Normaal' bij elk item: kies het bereik (alleen dit item / deze soort voor dit apparaat / deze soort overal),
#    geef een korte reden en kies 'verbergen' of 'ernst naar laag'
#  - de regel geldt meteen (bestaande items worden aangepast) en bij elke volgende run; ook de AI-jacht en de noodmeldingen
#    houden er rekening mee, en de reden gaat als les in het geheugen van het model
#  - knop '🧠 Geleerd': alle regels met hoe vaak ze iets tegenhielden, verwijderen kan; ook de items die je met ✓ OK
#    goedkeurde kun je hier terugzetten
#  - Proxmox: nodes die niet (op tijd) antwoorden worden 2 u overgeslagen (time-out 8 s i.p.v. 20 s)
# Laden:  onderaan collect.py (na ext17): import ext20; ext20.install(sys.modules[__name__])
#         onderaan app.py (na ext19):     import ext20; ext20.routes(app, guard)
import re, sys, time
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY

C = None
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")
SCHEMA_SQL = """CREATE TABLE IF NOT EXISTS normaal(id INTEGER PRIMARY KEY, ts INTEGER, cat TEXT, bereik TEXT, soort TEXT, ent TEXT,
    sleutel TEXT, titel TEXT, reden TEXT, actie TEXT, hits INTEGER DEFAULT 0, last_hit INTEGER)"""
_R = {"t": 0, "v": []}


def soort_of(key):
    p = str(key).split(":")
    return ":".join(p[:2]) if len(p) > 2 else str(key)

def ents_of(key, titel=""):
    out = []
    for ip in IPRE.findall(str(key)) + IPRE.findall(str(titel)):
        if ip not in out: out.append(ip)
    return out[:3]


def db():
    c = C.db(); c.execute(SCHEMA_SQL); c.commit(); return c

def rules(c=None):
    if time.time() - _R["t"] < 20: return _R["v"]
    own = c is None; c = c or db()
    try:
        c.execute(SCHEMA_SQL)
        _R["v"] = [dict(r) for r in c.execute("SELECT * FROM normaal ORDER BY id")]; _R["t"] = time.time()
    finally:
        if own: c.close()
    return _R["v"]

def match(r, cat, key, titel, extra=""):
    if r["bereik"] == "item": return key == r["sleutel"]
    word = r["soort"].split(":")[-1]
    if not (key == r["soort"] or key.startswith(r["soort"] + ":") or (word and key.startswith(f"jacht:{word}:"))): return False
    if r["bereik"] == "apparaat": return r["ent"] in IPRE.findall(f"{key} {titel} {extra}")
    return True

def raakt_hypothese(r, hkey):
    """Slaat deze regel op die hypothese van de AI-jacht? Hele adressen en hele sleuteldelen: 192.168.1.1 is 192.168.1.10 niet en 'in' staat niet
    in 'linkedin'."""
    if r["bereik"] == "item": return hkey == r["sleutel"]
    if r["bereik"] == "apparaat": return r["ent"] in IPRE.findall(hkey)
    return r["soort"].split(":")[-1] in hkey.split(":")

def find(rs, cat, key, titel, extra=""):
    for r in rs:
        if match(r, cat, key, titel, extra): return r
    return None


# ---------- collect-kant ----------
def apply_facts(cat, facts, c=None):
    rs = rules(c)
    if not rs: return facts
    out, hit = [], {}
    for f in facts:
        if f["key"].startswith("ov:"): out.append(f); continue
        r = find(rs, cat, f["key"], f.get("titel", ""), f.get("feiten", ""))
        if not r: out.append(f); continue
        hit[r["id"]] = hit.get(r["id"], 0) + 1
        if r["actie"] == "laag":
            out.append(dict(f, sev="laag", feiten=C.clip(f"[Door jou als normaal gemarkeerd: {r['reden'] or 'geen reden'}] " + f.get("feiten", ""), 500), actie=None, fix=None))
    if hit:
        cc = c or db()
        try:
            for i, n in hit.items(): cc.execute("UPDATE normaal SET hits=hits+?, last_hit=? WHERE id=?", (n, int(time.time()), i))
            cc.commit()
        finally:
            if c is None: cc.close()
    return out


def apply_db(c):
    """Na elke run: ook items die rechtstreeks in de database komen (AI-jacht, onderzoek) volgen de regels."""
    rs = rules(c)
    if not rs: return 0
    n = 0
    for cat in C.CATS:
        try: L = c.execute(f"SELECT id, key, titel, uitleg, severity FROM f_{cat} WHERE key NOT LIKE 'ov:%'").fetchall()
        except Exception: continue
        for x in L:
            r = find(rs, cat, x["key"], x["titel"], x["uitleg"] or "")
            if not r: continue
            if r["actie"] == "verberg":
                c.execute(f"DELETE FROM f_{cat} WHERE id=?", (x["id"],)); n += 1
            elif x["severity"] != "laag":
                c.execute(f"UPDATE f_{cat} SET severity='laag', actie_nodig=0 WHERE id=?", (x["id"],)); n += 1
    c.commit()
    return n


def pve_fix():
    """Proxmox: time-out 8 s, nodes/paden die niet antwoorden 2 u overslaan, 403 een dag."""
    try: import ext14
    except Exception: return
    import requests
    BAD = {}
    def pve(path):
        m = re.match(r"^/nodes/([^/?]+)/(\w+)", path)
        k = (m.group(1) + "/" + m.group(2)) if m else path.split("?")[0]
        if BAD.get(k, 0) > time.time(): return None
        try:
            r = _tlsv.request(_tlsv.pve(), "GET", f"{ext14.PVE_URL}/api2/json{path}", headers={"Authorization": f"PVEAPIToken={ext14.PVE_TOKEN}"}, timeout=8)
            if r.status_code == 403:
                BAD[k] = time.time() + 86400; C.ERRORS.append(f"proxmox: token mist rechten voor {k} (1x per dag gemeld)"); return None
            r.raise_for_status(); return r.json().get("data")
        except requests.exceptions.RequestException as ex:
            to = isinstance(ex, (requests.exceptions.Timeout, requests.exceptions.ConnectionError))
            BAD[k] = time.time() + (7200 if to else 1800)
            C.ERRORS.append(f"proxmox {k}: {'antwoordt niet, 2 u overgeslagen' if to else str(ex)[:60]}"); return None
    ext14.pve = pve


def install(mod):
    global C
    if C is not None: return
    C = mod
    for cat in list(C.COLL):
        f0 = C.COLL[cat]
        C.COLL[cat] = (lambda f0, cat: lambda c, since: apply_facts(cat, f0(c, since), c))(f0, cat)
    try:
        import hunt
        ol = hunt.leads
        def leads(s, now):
            rs = rules()
            if not rs: return ol(s, now)
            out = []
            for l in ol(s, now):
                txt = f"{l['key']} {l.get('titel', '')} {l.get('feiten', '')}"
                drop = False
                for r in rs:
                    if r["bereik"] == "item": continue
                    word = r["soort"].split(":")[-1]
                    if word and word in l["key"] and (r["bereik"] == "soort" or r["ent"] in IPRE.findall(txt)): drop = True; break
                if not drop: out.append(l)
            return out
        hunt.leads = leads
    except Exception as ex: print("ext20 jacht-filter:", repr(ex), file=sys.stderr)
    try:
        import ext7
        onn = ext7.notify_new
        def notify_new(c):
            try:
                n = apply_db(c)
                if n: print(f"ext20: {n} item(s) volgens je 'normaal'-regels aangepast", file=sys.stderr)
            except Exception as ex: print("ext20 regels:", repr(ex), file=sys.stderr)
            return onn(c)
        ext7.notify_new = notify_new
    except Exception as ex: print("ext20 na-run:", repr(ex), file=sys.stderr)
    pve_fix()


# ---------- web-kant ----------
def routes(app, guard):
    from fastapi import Depends, Request, HTTPException
    from kern.web import json_body
    from fastapi.responses import Response
    import collect
    install(collect)

    def row(c, cat, i):
        if cat not in collect.CATS: raise HTTPException(404)
        r = c.execute(f"SELECT * FROM f_{cat} WHERE id=?", (i,)).fetchone()
        if not r: raise HTTPException(404, "item bestaat niet meer (ververs de pagina)")
        return dict(r)

    @app.get("/normaal.js")
    def js(): return Response(NJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/normaal/opties/{cat}/{i}")
    def opties(cat: str, i: int):
        c = db()
        try:
            r = row(c, cat, i); key, titel = r["key"], r["titel"]; s = soort_of(key)
            opts = [{"bereik": "item", "label": "Alleen dit item", "uitleg": "Exact deze melding komt niet meer terug."}]
            if s != key:
                for ip in ents_of(key, titel):
                    n = sum(1 for x in c.execute(f"SELECT key, titel FROM f_{cat}") if (x[0] == s or x[0].startswith(s + ":")) and ip in IPRE.findall(f"{x[0]} {x[1]}"))
                    opts.append({"bereik": "apparaat", "ent": ip, "label": f"Alle '{s}'-meldingen over {ip}", "uitleg": f"Nu {n} item(s); ook toekomstige."})
                n = sum(1 for x in c.execute(f"SELECT key FROM f_{cat}") if x[0] == s or x[0].startswith(s + ":"))
                opts.append({"bereik": "soort", "label": f"Alle '{s}'-meldingen (elk apparaat)", "uitleg": f"Nu {n} item(s); ook toekomstige. Gebruik dit spaarzaam."})
            return {"titel": titel, "sleutel": key, "soort": s, "sev": r["severity"], "opties": opts}
        finally: c.close()

    # weg/{rid} vóór {cat}/{i}: anders vangt de algemene route /api/normaal/weg/12 op (cat='weg', i=12) en kan geen regel weg (ext41)
    @app.post("/api/normaal/weg/{rid}")
    def weg(rid: int, rq: Request):
        guard(rq); c = db()
        try:
            r = c.execute("SELECT * FROM normaal WHERE id=?", (rid,)).fetchone()
            if r:
                c.execute("DELETE FROM normaal WHERE id=?", (rid,))
                c.execute("DELETE FROM geheugen WHERE soort='normaal' AND tekst LIKE ?", ("%" + r["titel"][:60].replace("%", "") + "%",))
                c.commit(); _R["t"] = 0
            return {"ok": True}
        finally: c.close()

    @app.post("/api/normaal/{cat}/{i}")
    def maak(cat: str, i: int, rq: Request, j: dict = Depends(json_body)):
        guard(rq)
        bereik = j.get("bereik"); actie = j.get("actie") if j.get("actie") in ("verberg", "laag") else "verberg"
        reden = re.sub(r"\s+", " ", str(j.get("reden") or "")).strip()[:200]
        if bereik not in ("item", "apparaat", "soort"): raise HTTPException(400)
        c = db()
        try:
            r = row(c, cat, i); key, titel = r["key"], r["titel"]; s = soort_of(key)
            ent = str(j.get("ent") or "")
            if bereik == "apparaat" and ent not in ents_of(key, titel): raise HTTPException(400, "ongeldig apparaat")
            c.execute("INSERT INTO normaal(ts,cat,bereik,soort,ent,sleutel,titel,reden,actie,hits) VALUES(?,?,?,?,?,?,?,?,?,0)",
                      (int(time.time()), cat, bereik, s, ent, key, titel, reden, actie))
            rid = c.execute("SELECT last_insert_rowid()").fetchone()[0]
            # meteen toepassen op bestaande items (alle categorieën met dezelfde soort)
            rr = {"id": rid, "bereik": bereik, "soort": s, "ent": ent, "sleutel": key, "reden": reden, "actie": actie}
            n = 0
            for ct in collect.CATS:
                for x in c.execute(f"SELECT id, key, titel, uitleg FROM f_{ct}").fetchall():
                    if not match(rr, ct, x["key"], x["titel"], x["uitleg"] or ""): continue
                    n += 1
                    if actie == "verberg":
                        c.execute("INSERT OR REPLACE INTO approved VALUES(?,?,?,?)", (ct, x["key"], x["titel"], int(time.time())))
                        c.execute(f"DELETE FROM f_{ct} WHERE id=?", (x["id"],))
                    else:
                        c.execute(f"UPDATE f_{ct} SET severity='laag', actie_nodig=0 WHERE id=?", (x["id"],))
            c.executemany("UPDATE hypotheses SET status='afgewezen' WHERE key=?",
                          [(h[0],) for h in c.execute("SELECT key FROM hypotheses").fetchall() if raakt_hypothese(rr, h[0])])
            scope = {"item": "dit item", "apparaat": f"'{s}' over {ent}", "soort": f"alle '{s}'-meldingen"}[bereik]
            c.execute("INSERT INTO geheugen(ts, soort, tekst) VALUES(?,?,?)",
                      (int(time.time()), "normaal", C.clip(f"Beheerder: '{titel}' is normaal ({scope})" + (f": {reden}" if reden else "") +
                                                            (". Niet meer melden." if actie == "verberg" else ". Hooguit ernst laag."), 300)))
            c.execute("UPDATE normaal SET hits=? WHERE id=?", (n, rid))
            c.commit(); _R["t"] = 0
            return {"ok": True, "aangepast": n}
        finally: c.close()

    @app.get("/api/normaal")
    def lijst():
        c = db()
        try:
            rs = [dict(r) for r in c.execute("SELECT * FROM normaal ORDER BY id DESC")]
            ap = [dict(r) for r in c.execute("SELECT cat, key, titel, ts FROM approved ORDER BY ts DESC LIMIT 200")]
            return {"regels": rs, "goedgekeurd": ap, "cats": dict(collect.CATS)}
        finally: c.close()

    @app.post("/api/normaal/terug")
    def terug(rq: Request, j: dict = Depends(json_body)):
        guard(rq); c = db()
        try:
            c.execute("DELETE FROM approved WHERE cat=? AND key=?", (str(j.get("cat")), str(j.get("key")))); c.commit(); return {"ok": True}
        finally: c.close()


NJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const css=`#nov,#gov{position:fixed;inset:0;z-index:66;display:none;align-items:flex-start;justify-content:center;padding:6vh 12px;background:rgba(0,0,0,.6);overflow:auto}#nov.on,#gov.on{display:flex}
#nov .card{width:100%;max-width:640px}#gov .card{width:100%;max-width:860px}
.nopt{display:flex;gap:10px;align-items:flex-start;padding:9px 10px;border:1px solid rgba(255,255,255,.08);border-radius:10px;margin:6px 0;cursor:pointer;font-size:13px}
.nopt:has(input:checked){border-color:rgba(255,255,255,.45);background:rgba(255,255,255,.05)}.nopt small{display:block;color:var(--muted,#999);font-size:12px;margin-top:2px}
.nopt input{accent-color:#9b9b9b;margin-top:3px}
#nov input[type=text],#nov select{width:100%;padding:10px 12px;border-radius:10px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:13.5px;margin:4px 0 10px}
.nlbl{color:var(--muted,#999);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase;margin:14px 0 4px}
.gln{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:13px}
.gln small{display:block;color:var(--muted,#999);font-size:12px}`;
document.head.append(el('style',{textContent:css}));
const card=(title,...k)=>el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# '+title})),el('div',{class:'body'},...k));
const reload=()=>{try{if(typeof load==='function')load(true);}catch(_){}};

/* ---- dialoog 'dit is normaal' ---- */
const NO=el('div',{id:'nov',role:'dialog','aria-modal':'true'});document.body.append(NO);
NO.addEventListener('click',e=>{if(e.target===NO)NO.classList.remove('on');});
window.normaal=async(cat,it,node)=>{
  NO.textContent='';NO.classList.add('on');
  const box=el('div',null,el('p',{textContent:'laden…',style:'color:var(--muted,#999)'}));NO.append(card('normaal',el('h1',{textContent:'🧠 Dit is normaal',style:'font-size:20px'}),box));
  const r=await fetch(`/api/normaal/opties/${cat}/${it.id}`);const j=await r.json().catch(()=>({}));box.textContent='';
  if(!r.ok){box.append(el('p',{textContent:j.detail||'Mislukt',style:'color:var(--err,#e58b8b)'}));return;}
  let pick=0;
  const opts=j.opties.map((o,i)=>{const rb=el('input',{type:'radio',name:'nbereik',checked:i===0,onchange:()=>{pick=i;}});return el('label',{class:'nopt'},rb,el('span',null,o.label,el('small',{textContent:o.uitleg})));});
  const reden=el('input',{type:'text',maxLength:200,placeholder:'Waarom is dit normaal? bv. "eigen RustDesk-server", "printer met vaste DNS", "Plex-cluster"'});
  const actie=el('select',null,el('option',{value:'verberg',textContent:'Verbergen: niet meer tonen of melden'}),el('option',{value:'laag',textContent:'Wel tonen, maar altijd als laag en zonder actie'}));
  const msg=el('span',{style:'font-size:12.5px;color:var(--muted,#999)'});
  box.append(el('p',{style:'margin:6px 0 2px;font-size:13.5px;color:#fff',textContent:j.titel}),el('p',{style:'margin:0;font-size:11.5px;color:var(--muted,#999)',textContent:j.sleutel}),
    el('div',{class:'nlbl',textContent:'Voor wat geldt dit?'}),...opts,el('div',{class:'nlbl',textContent:'Reden (de AI leert hiervan)'}),reden,
    el('div',{class:'nlbl',textContent:'Wat moet er gebeuren?'}),actie,
    el('div',{class:'row',style:'margin:8px 0 0;align-items:center'},el('button',{class:'btn',textContent:'Opslaan',onclick:async()=>{
      const o=j.opties[pick];msg.textContent='opslaan…';
      const res=await post(`/api/normaal/${cat}/${it.id}`,{bereik:o.bereik,ent:o.ent||'',reden:reden.value,actie:actie.value});const k=await res.json().catch(()=>({}));
      if(!res.ok){msg.textContent=k.detail||'Mislukt';return;}
      msg.textContent=k.aangepast+' item(s) aangepast';if(node)node.style.cssText+='transition:opacity .4s;opacity:.25';setTimeout(()=>{NO.classList.remove('on');reload();},700);}}),
      el('button',{class:'btn alt',textContent:'Annuleren',onclick:()=>NO.classList.remove('on')}),msg));
  reden.focus();
};

/* ---- overzicht 'geleerd' ---- */
const GO=el('div',{id:'gov',role:'dialog','aria-modal':'true'});document.body.append(GO);
GO.addEventListener('click',e=>{if(e.target===GO)GO.classList.remove('on');});
const gbody=el('div');GO.append(card('geleerd',el('h1',{textContent:'🧠 Wat LabSentry geleerd heeft',style:'font-size:20px'}),
  el('p',{style:'color:var(--muted,#999);font-size:12.5px',textContent:'Regels die jij maakte met 🧠 Normaal, en items die je met ✓ OK goedkeurde. Verwijder een regel als iets toch weer gemeld moet worden.'}),
  gbody,el('div',{class:'row',style:'margin:16px 0 0'},el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>GO.classList.remove('on')}))));
async function geleerd(){
  gbody.textContent='laden…';const j=await (await fetch('/api/normaal',{cache:'no-store'})).json();gbody.textContent='';
  gbody.append(el('div',{class:'nlbl',textContent:'Regels ('+j.regels.length+')'}));
  if(!j.regels.length)gbody.append(el('div',{class:'gln',textContent:'Nog geen regels. Gebruik 🧠 Normaal bij een item.'}));
  const B={item:'dit item',apparaat:'soort + apparaat',soort:'soort overal'};
  for(const r of j.regels)gbody.append(el('div',{class:'gln'},el('span',null,(r.bereik==='item'?r.titel:`${r.soort}${r.ent?' · '+r.ent:''}`),
      el('small',{textContent:`${B[r.bereik]} · ${r.actie==='laag'?'ernst laag':'verbergen'} · ${r.hits} keer toegepast${r.last_hit?' (laatst '+t(r.last_hit)+')':''} · sinds ${t(r.ts)}${r.reden?' · “'+r.reden+'”':''}`})),
    el('button',{class:'btn alt',style:'padding:4px 10px;font-size:12px',textContent:'✕',title:'Regel verwijderen',onclick:async()=>{await post('/api/normaal/weg/'+r.id);geleerd();}})));
  gbody.append(el('div',{class:'nlbl',textContent:'Goedgekeurd met ✓ OK ('+j.goedgekeurd.length+')'}));
  if(!j.goedgekeurd.length)gbody.append(el('div',{class:'gln',textContent:'Geen.'}));
  for(const a of j.goedgekeurd)gbody.append(el('div',{class:'gln'},el('span',null,a.titel||a.key,el('small',{textContent:(j.cats[a.cat]||a.cat)+' · '+t(a.ts)+' · '+a.key})),
    el('button',{class:'btn alt',style:'padding:4px 10px;font-size:12px',textContent:'↺ terugzetten',title:'Weer laten melden',onclick:async()=>{await post('/api/normaal/terug',{cat:a.cat,key:a.key});geleerd();reload();}})));
}
const btn=el('button',{class:'btn alt',id:'bGeleerd',textContent:'🧠 Geleerd',onclick:()=>{GO.classList.add('on');geleerd();}});
const place=()=>{const a=$('bZelf')||$('bTaak')||$('bPush')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};
place();setTimeout(place,1700);
setTimeout(reload,60);   // items opnieuw tekenen zodat de 🧠-knop er meteen bij staat
})();
"""
