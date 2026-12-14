# ext33: 📲 Android-app (APK) — server-kant
#  - /api/app/meldingen?sinds=<ts>: noodmeldingen voor de app (alleen met een geldige app-sleutel)
#  - /aiverslag.apk + /api/app/apk: de app downloaden (gebouwd door android_build.sh op deze server)
#  - 📱 App-venster: knop "Android-app koppelen" -> QR met aiverslag://pair?server=..&code=..&ca=<vingerafdruk>
#    (de app haalt het CA-certificaat op, controleert de vingerafdruk uit de QR en koppelt zichzelf)
# Laden:  onderaan app.py (na ext32): import ext33; ext33.routes(app, guard)
import os, json, time

E = os.environ.get
APK_DIR = E("APK_DIR", "/opt/aiverslag/app")
APK = os.path.join(APK_DIR, "aiverslag.apk")


def apk_info():
    try:
        j = json.load(open(os.path.join(APK_DIR, "apk.json")))
        j["grootte"] = os.path.getsize(APK)
        return j
    except Exception: return {}


def routes(app, guard):
    from fastapi import Request, HTTPException
    from fastapi.responses import Response, FileResponse
    import collect, ext32
    ext32.install(collect)

    # app-sleutel herkennen VOOR ext32 de headers herschrijft (deze middleware is de buitenste)
    @app.middleware("http")
    async def app_tag(request, call_next):
        hs = [h for h in request.scope["headers"] if h[0] != b"x-av-app"]
        auth = request.headers.get("authorization", "")
        tok = auth[7:].strip() if auth.lower().startswith("bearer ") else request.cookies.get("av_app", "")
        tid = None
        if tok:
            try: tid = ext32.tok_ok(tok)
            except Exception: tid = None
        if tid: hs.append((b"x-av-app", str(tid).encode()))
        request.scope["headers"] = hs
        return await call_next(request)

    @app.get("/api/app/meldingen")
    def meldingen(rq: Request, sinds: int = 0):
        if not rq.headers.get("x-av-app"): raise HTTPException(401, "geen geldige app-sleutel")
        now = int(time.time()); out = []; hoog = 0
        c = collect.db()
        try:
            if sinds > 0:
                try:
                    for r in c.execute("SELECT id, ts, titel, tekst, status, alarm FROM push_log WHERE alarm IN (1,2) AND ts>? ORDER BY id LIMIT 20", (sinds,)):  # ext59: ook 2
                        out.append({"id": r["id"], "ts": r["ts"], "titel": r["titel"], "tekst": r["tekst"], "alarm": 1})
                except Exception: pass
            for cat in collect.CATS:
                try: hoog += c.execute(f"SELECT COUNT(*) FROM f_{cat} WHERE status='open' AND severity='hoog' AND key NOT LIKE 'ov:%'").fetchone()[0]
                except Exception: pass
            last = collect.getmeta(c, "last_ok")
        finally: c.close()
        return {"nu": now, "meldingen": out, "open_hoog": hoog, "laatste_run": last, "apk_versie": apk_info().get("code", 0)}

    @app.get("/api/app/apk")
    def apk(): return apk_info() or {"fout": "nog geen app gebouwd (bash /root/android_build.sh)"}

    @app.get("/aiverslag.apk")
    def apk_file():
        if not os.path.exists(APK): raise HTTPException(404, "nog geen app gebouwd")
        return FileResponse(APK, media_type="application/vnd.android.package-archive", filename="aiverslag.apk")

    # 🔔 Meldingen-venster: in de Android-app geen browser-push, wel de meldingen van de app zelf
    try:
        import ext17
        P = ext17.PUSHJS
        if "rApp(" not in P:
            for old, new in ((ANC1, PJ_APP + ANC1), (ANC2, ANC2 + PJ_SUB), (ANC3, PJ_RAPP + ANC3 + "  if(APP)return rApp(P);\n")):
                if old not in P: raise ValueError("anker niet gevonden: " + old[:30])
                P = P.replace(old, new, 1)
            ext17.PUSHJS = P
    except Exception as ex:
        import sys; print("ext33 push.js:", repr(ex), file=sys.stderr)

    # 📱 App-venster uitbreiden met de Android-app
    anchor = "  const lst=el('div');"
    if anchor in ext32.AJS and "andrBox" not in ext32.AJS:
        ext32.AJS = ext32.AJS.replace(anchor, ANDR + anchor, 1)


ANDR = r"""  {const ab=el('div',{id:'andrBox'});body.append(el('div',{class:'albl',textContent:'Android-app'}),ab);
   const ai=await (await fetch('/api/app/apk',{cache:'no-store'})).json().catch(()=>({}));
   ab.append(el('div',{class:'aln'},el('span',null,'App downloaden',el('small',{textContent:ai.code?('versie '+ai.naam+' ('+ai.code+') · '+(ai.grootte/1e6).toFixed(1)+' MB · gebouwd '+t(ai.ts)):'nog niet gebouwd: bash /root/android_build.sh op de server'})),
     ai.code?el('a',{href:'/aiverslag.apk',textContent:'aiverslag.apk'}):null));
   const qo=el('div');
   ab.append(el('div',{style:'font-size:12.5px;color:var(--muted,#999);margin-top:6px',textContent:'Installeer de APK op je telefoon (bronnen van buiten de Play Store toestaan), open hem en scan dan deze QR met de camera: de app vult de server in, haalt het certificaat op, controleert de vingerafdruk en koppelt zichzelf.'}),
     el('div',{class:'row',style:'gap:8px;margin-top:8px'},el('button',{class:'btn',textContent:'Android-app koppelen',onclick:async e=>{e.target.disabled=true;qo.textContent='';
       try{const r=await fetch('/api/app/tokens',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({naam:(naam.value||'Android-app')})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'mislukt');
         const uri='aiverslag://pair?server='+encodeURIComponent(d.server)+'&code='+encodeURIComponent(d.code)+(j.ca&&j.ca.sha256?'&ca='+encodeURIComponent(j.ca.sha256):'');
         const box=el('div',{style:'background:#fff;padding:10px;border-radius:10px;display:inline-block;margin-top:10px'});
         qo.append(box,el('div',{class:'aln'},el('span',null,'Of tik deze link op de telefoon',el('small',{textContent:'15 minuten geldig, 1x bruikbaar'})),el('a',{href:uri,textContent:'koppel de app'})),
           el('div',{class:'aln'},el('span',null,'Handmatig in de app'),el('code',{textContent:d.server+'  ·  '+d.code})));
         try{const Q=await qrLoad();new Q(box,{text:uri,width:240,height:240,correctLevel:Q.CorrectLevel.M});}catch(_){box.replaceWith(el('div',{style:'font-size:12.5px;color:var(--muted,#999)',textContent:'QR-bibliotheek niet geladen: gebruik de link of vul het handmatig in.'}));}
       }catch(err){qo.textContent=String(err.message||err);}e.target.disabled=false;setTimeout(load2,800);}})),qo);}
"""

ANC1 = "const ok=('serviceWorker' in navigator)"
ANC2 = "async function subscribe(){\n"
ANC3 = "async function rStatus(P){\n"
PJ_APP = "const APP=/AIverslagApp\\//.test(navigator.userAgent);\n"
PJ_SUB = "  if(APP)throw new Error('In de Android-app komen de meldingen van de app zelf; browser-push is hier niet nodig. Test: knop \"Testmelding op deze telefoon\".');\n"
PJ_RAPP = r"""async function rApp(P){
  const N=window.AiNative;let st={};try{st=N?JSON.parse(N.status()):{};}catch(_){}
  P.append(line('Meldingen via de Android-app',N?(st.meldingen?'actief':'uit: tik op Android-meldingsinstellingen'):'actief (update de app voor de knoppen hieronder)',N&&!st.meldingen?'per':'pgd'),
    line('Hoe','de app vraagt elke ~15 min nieuwe noodmeldingen op, ook als ze dicht is',''),
    line('Laatste contact met de server',st.laatst||'—',''),line('Dit toestel',st.naam||'—',''));
  P.append(el('div',{class:'row',style:'margin:14px 0'},
    el('button',{class:'btn',textContent:'Testmelding op deze telefoon',onclick:()=>{if(!N){alert('Tik op ⚙ rechtsonder → Testmelding.');return;}const r=JSON.parse(N.test());if(!r.ok)alert(r.fout);}}),
    el('button',{class:'btn alt',textContent:'Android-meldingsinstellingen',onclick:()=>{if(N)N.rechten();else alert('⚙ rechtsonder → Meldingsinstellingen.');}}),
    el('button',{class:'btn alt',textContent:'Test alarm via de server',onclick:()=>act(async()=>{await post('/api/push/testalarm');LS.set('p_heard','0');setTimeout(poll,300);if(N)setTimeout(()=>N.poll(),1500);})})));
  P.append(el('p',{class:'pmut',textContent:'Browser-push kan niet in een ingebouwde browser en is hier ook niet nodig: de app haalt de noodmeldingen zelf op. Je andere toestellen met browser-push beheer je op de pc.'}));
}
"""
