# ext25: 🚧 Quarantaine + knoppen in de noodmelding
#  - quarantaine: een toestel komt in de OPNsense-alias 'AI_Quarantaine'; twee zwevende regels bovenaan laten dan alleen nog
#    DNS en DHCP naar de firewall toe en blokkeren al de rest. Bestaande verbindingen worden afgebroken.
#    Duur: 1 u, 4 u, 24 u of tot je het opheft; daarna gaat het vanzelf weer vrij.
#    'Instellen' maakt de alias en de regels in één keer aan via de API (schrijf-key nodig).
#  - knoppen in de pushmelding (en in de alarm-popup): '🚧 Quarantaine 4 u' voor het interne toestel, '⛔ Blokkeer <ip>' voor
#    een externe server. Elke knop werkt met een eenmalige code die 24 u geldig is.
#  - in 🖥️ Apparaten: quarantaine per toestel; de AI weet welke toestellen in quarantaine zitten.
# Laden:  onderaan collect.py (na ext24): import ext25; ext25.install(sys.modules[__name__])
#         onderaan app.py (na ext24):     import ext25; ext25.routes(app, guard)
import os, re, sys, time, secrets, ipaddress, threading
from kern import komma_uit
from kern.bronnen import opnsense as _opn  # de ene OPNsense-client

E = os.environ.get
C = None
ALIAS = E("QUAR_ALIAS", "AI_Quarantaine")
QUAR_H = komma_uit("QUAR_H", 4)
DESC = "AI-verslag quarantaine"
SQL = """CREATE TABLE IF NOT EXISTS quarantaine(ip TEXT PRIMARY KEY, sinds INTEGER, tot INTEGER, reden TEXT, door TEXT, actief INTEGER DEFAULT 1);
  CREATE TABLE IF NOT EXISTS acties(token TEXT PRIMARY KEY, ts INTEGER, soort TEXT, ip TEXT, label TEXT, gebruikt INTEGER DEFAULT 0, resultaat TEXT);"""
IPRE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\w)")


def ensure(c): c.executescript(SQL); return c
def priv(ip):
    try: return ipaddress.ip_address(ip).is_private
    except ValueError: return False
def glob_(ip):
    try: return ipaddress.ip_address(ip).is_global
    except ValueError: return False


# ---------- OPNsense ----------
def wauth():
    k, s = E("OPN_WKEY", ""), E("OPN_WSECRET", "")
    if not (k and s): k, s = E("OPN_KEY_RW", ""), E("OPN_SECRET_RW", "")     # ext40: zelfde schrijfsleutel als Inzicht
    return (k, s) if k and s else None

def opn(m, path, body=None, t=30):
    a = wauth()
    if not a: raise RuntimeError("geen schrijf-key (OPN_WKEY/OPN_WSECRET in /etc/aiverslag.env)")
    r = _opn.verzoek(m, path, body if m != "GET" else None, auth=a, timeout=t)
    try: j = r.json()
    except ValueError: j = {"raw": r.text[:200]}
    if r.status_code >= 400: raise RuntimeError(f"{path}: HTTP {r.status_code} {str(j)[:120]}")
    return j

def rows(j): return j.get("rows") or [] if isinstance(j, dict) else []

def setup_status():
    st = {"sleutel": bool(wauth()), "alias": False, "regels": 0, "fout": ""}
    if not st["sleutel"]: st["fout"] = "Geen schrijf-key: zet OPN_WKEY en OPN_WSECRET in /etc/aiverslag.env."; return st
    try:
        st["alias"] = any(a.get("name") == ALIAS for a in rows(opn("POST", "/api/firewall/alias/searchItem", {"current": 1, "rowCount": 50, "searchPhrase": ALIAS})))
        st["regels"] = sum(1 for r in rows(opn("POST", "/api/firewall/filter/searchRule", {"current": 1, "rowCount": 50, "searchPhrase": DESC}))
                           if str(r.get("description", "")).startswith(DESC))
    except Exception as ex: st["fout"] = str(ex)[:200]
    return st

def setup():
    """Alias + 3 zwevende regels (DNS, DHCP toestaan; rest blokkeren) aanmaken."""
    done = []
    st = setup_status()
    if not st["sleutel"]: raise RuntimeError(st["fout"])
    if not st["alias"]:
        opn("POST", "/api/firewall/alias/addItem", {"alias": {"enabled": "1", "name": ALIAS, "type": "host", "content": "",
                                                              "description": "LabSentry: toestellen in quarantaine (alleen DNS/DHCP)"}})
        opn("POST", "/api/firewall/alias/reconfigure", {}); done.append(f"alias {ALIAS} aangemaakt")
    if st["regels"] < 3:
        import ext22
        ifs = ",".join(n["id"] for n in ext22.nets())
        if not ifs: raise RuntimeError("geen interne interfaces gevonden")
        base = {"enabled": "1", "quick": "1", "interface": ifs, "direction": "in", "ipprotocol": "inet", "source_net": ALIAS, "log": "1"}
        for seq, extra, d in (("1", {"action": "pass", "protocol": "TCP/UDP", "destination_net": "(self)", "destination_port": "53"}, "DNS toestaan"),
                              ("2", {"action": "pass", "protocol": "UDP", "destination_net": "any", "destination_port": "67"}, "DHCP toestaan"),
                              ("3", {"action": "block", "protocol": "any", "destination_net": "any"}, "al de rest blokkeren")):
            opn("POST", "/api/firewall/filter/addRule", {"rule": {**base, **extra, "sequence": seq, "description": f"{DESC}: {d}"}})
        opn("POST", "/api/firewall/filter/apply", {}); done.append(f"3 zwevende regels op {ifs} aangemaakt en toegepast")
    return done or ["alles stond al klaar"]


def kill_states(ip):
    for path, body in (("/api/diagnostics/firewall/kill_states", {"filter": ip}), ("/api/diagnostics/firewall/killStates", {"filter": ip})):
        try: opn("POST", path, body, t=20); return True
        except Exception: continue
    return False

def quarantaine(ip, uren, reden="", door="web"):
    if not priv(ip): raise ValueError("Alleen interne toestellen kunnen in quarantaine.")
    import collect
    st = setup_status()
    if not (st["alias"] and st["regels"] >= 3): raise RuntimeError("Quarantaine is nog niet ingesteld in OPNsense: klik eerst op 'Instellen'.")
    opn("POST", f"/api/firewall/alias_util/add/{ALIAS}", {"address": ip})
    k = kill_states(ip)
    now = int(time.time()); tot = now + int(float(uren) * 3600) if uren else 0
    c = ensure(collect.db())
    try:
        c.execute("INSERT OR REPLACE INTO quarantaine VALUES(?,?,?,?,?,1)", (ip, now, tot, str(reden)[:200], door)); c.commit()
    finally: c.close()
    return f"{ip} zit in quarantaine" + (f" tot {time.strftime('%d/%m %H:%M', time.localtime(tot))}" if tot else " tot je het opheft") + ("" if k else " (bestaande verbindingen lopen uit)")

def vrijgeven(ip, door="web"):
    import collect
    opn("POST", f"/api/firewall/alias_util/delete/{ALIAS}", {"address": ip})
    c = ensure(collect.db())
    try: c.execute("UPDATE quarantaine SET actief=0, door=? WHERE ip=?", (f"vrijgegeven ({door})", ip)); c.commit()
    finally: c.close()
    return f"{ip} is vrijgegeven"

def blokkeer(ip):
    import fixes, collect
    if not glob_(ip): raise ValueError("Alleen externe adressen kunnen geblokkeerd worden.")
    if _beschermd(ip): raise ValueError(f"{ip} staat in PROTECT_IPS (beschermd adres): niet geblokkeerd.")   # ext47
    a = wauth()
    if not a: raise RuntimeError("geen schrijf-key")
    res = fixes.execute({"type": "block_ip", "param": ip}, collect.BASE, a)
    if not res.startswith("HTTP 200"): raise RuntimeError(res[:150])
    return f"{ip} staat in {fixes.ALIAS} (geblokkeerd)"

def expire():
    import collect
    c = ensure(collect.db())
    try: L = [r[0] for r in c.execute("SELECT ip FROM quarantaine WHERE actief=1 AND tot>0 AND tot<?", (int(time.time()),))]
    finally: c.close()
    for ip in L:
        try: vrijgeven(ip, "tijd verlopen"); print(f"quarantaine {ip} verlopen en opgeheven", file=sys.stderr)
        except Exception as ex: print("quarantaine opheffen mislukt:", ip, repr(ex), file=sys.stderr)


# ---------- acties in de noodmelding ----------
_LAST = {"c": []}

def _beschermd(ip):
    """ext47: een adres uit PROTECT_IPS krijgt nooit een ⛔ Blokkeer-knop (de Fix-knop slaat ze ook over)."""
    try:
        from kern import mobiel
        return mobiel.beschermd(ip)
    except Exception:
        return ip in {x.strip() for x in E("PROTECT_IPS", "").replace(";", ",").split(",") if x.strip()}

def _beheer(ip):
    """12/2026: een beheertoestel (V3_BEHEER, deze server) krijgt nooit een 🚧 Quarantaine-knop in de noodmelding."""
    try:
        from v3 import beheer
        return beheer.Beheer(None).is_beheer(ip)
    except Exception:
        return None

def acties_voor(cands):
    """Max. 2 knoppen: quarantaine voor het eerste interne toestel, blokkeren voor het eerste externe adres."""
    import collect
    txt = " ".join(f"{x.get('key', '')} {x.get('titel', '')}" for x in cands)
    ips = list(dict.fromkeys(IPRE.findall(txt)))
    out = []; now = int(time.time())
    intern = next((i for i in ips if priv(i)), None)
    if intern and (_beheer(intern) or _beschermd(intern)): intern = None      # nooit een ander toestel in de plaats nemen
    extern = next((i for i in ips if glob_(i) and not _beschermd(i)), None)
    c = ensure(collect.db())
    try:
        for soort, ip, label in (("q", intern, f"🚧 Quarantaine {QUAR_H:g} u: {intern}"), ("b", extern, f"⛔ Blokkeer {extern}")):
            if not ip: continue
            tok = secrets.token_urlsafe(16)
            c.execute("INSERT INTO acties(token,ts,soort,ip,label) VALUES(?,?,?,?,?)", (tok, now, soort, ip, label))
            out.append({"token": tok, "titel": label})
        c.execute("DELETE FROM acties WHERE ts < ?", (now - 7 * 86400,)); c.commit()
    finally: c.close()
    return out[:2]

_DOE = threading.Lock()              # een knop werkt één keer, ook als twee toestellen er samen op drukken


def doe(token):
    with _DOE:
        return _doe(token)


def _doe(token):
    import collect
    c = ensure(collect.db())
    try:
        r = c.execute("SELECT * FROM acties WHERE token=?", (str(token)[:64],)).fetchone()
        if not r: return False, "onbekende of verlopen knop"
        if r["gebruikt"]: return True, r["resultaat"] or "al uitgevoerd"
        if r["ts"] < time.time() - 86400: return False, "deze knop is verlopen (ouder dan 24 u)"
    finally: c.close()
    try: res = quarantaine(r["ip"], QUAR_H, "via noodmelding", "noodmelding") if r["soort"] == "q" else blokkeer(r["ip"]); ok = True
    except Exception as ex: res, ok = f"mislukt: {ex}"[:200], False
    c = ensure(collect.db())
    try: c.execute("UPDATE acties SET gebruikt=?, resultaat=? WHERE token=?", (1 if ok else 0, res, r["token"])); c.commit()
    finally: c.close()
    return ok, res


SW_ACTIONS = r"""
self.addEventListener('notificationclick', e => {
  if (!e.action) return;
  e.stopImmediatePropagation(); e.notification.close();
  e.waitUntil(fetch('/api/actie', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({token: e.action})})
    .then(r => r.json()).catch(() => ({ok: false, tekst: 'server niet bereikbaar'}))
    .then(j => self.registration.showNotification((j.ok ? '✓ ' : '✕ ') + (j.tekst || ''), {tag: 'actie', icon: '/icon-192.png', body: 'LabSentry'})));
});
"""


def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext17, investigate as I
    c = ensure(C.db()); c.close()
    # service worker: knoppen tonen en afhandelen (vóór de gewone klik-handler)
    if "d.acties" not in ext17.SW:
        ext17.SW = ext17.SW.replace("timestamp: (d.ts || Date.now() / 1000) * 1000, data: {url: d.url || '/'}}));",
                                    "timestamp: (d.ts || Date.now() / 1000) * 1000, data: {url: d.url || '/'},\n"
                                    "    actions: (d.acties || []).slice(0, 2).map(a => ({action: a.token, title: a.titel}))}));")
        ext17.SW = ext17.SW.replace("self.addEventListener('notificationclick', e => {\n  e.notification.close();",
                                    SW_ACTIONS.strip() + "\nself.addEventListener('notificationclick', e => {\n  if (e.action) return;\n  e.notification.close();", 1)
    if "alarmActies" not in ext17.PUSHJS:
        ext17.PUSHJS = ext17.PUSHJS.replace("if(dev.pop())AL.classList.add('on');", "if(window.alarmActies)window.alarmActies(list,AL);if(dev.pop())AL.classList.add('on');", 1)
    try:
        import ext21
        if "qKnop" not in ext21.AJS:
            ext21.AJS = ext21.AJS.replace("det.scrollIntoView(", "if(window.qKnop)window.qKnop(a,det.querySelector('.adet'));det.scrollIntoView(", 1)
    except Exception as ex: print("ext25 apparaten-knop:", repr(ex), file=sys.stderr)
    oc = ext17.candidates
    def candidates(c, cf):
        r = oc(c, cf); _LAST["c"] = r; return r
    ext17.candidates = candidates
    osend = ext17.send
    def send(payload, only=None):
        if payload.get("level") not in ("test", None) and str(payload.get("tag", "")).startswith("ramp-") and _LAST["c"]:
            try: payload = {**payload, "acties": acties_voor(_LAST["c"])}
            except Exception as ex: print("ext25 acties:", repr(ex), file=sys.stderr)
        return osend(payload, only)
    ext17.send = send
    # AI weet wie in quarantaine zit
    on = I.notes
    def notes(c):
        try:
            L = [r[0] for r in c.execute("SELECT ip FROM quarantaine WHERE actief=1")]
            return on(c) + (f" In quarantaine (alleen DNS/DHCP, bewust door de beheerder): {', '.join(L)}." if L else "")
        except Exception: return on(c)
    I.notes = notes
    # verslag: item per toestel in quarantaine (verdwijnt bij vrijgeven) + verlopen opheffen
    if "apparaten" in C.COLL:
        oa = C.COLL["apparaten"]
        def app(c, since):
            out = oa(c, since)
            try: expire()
            except Exception as ex: print("ext25 verlopen:", repr(ex), file=sys.stderr)
            for r in ensure(c).execute("SELECT * FROM quarantaine WHERE actief=1"):
                out.append(C.F(f"q:{r['ip']}", "midden", f"{r['ip']} zit in quarantaine" + (f" tot {time.strftime('%d/%m %H:%M', time.localtime(r['tot']))}" if r["tot"] else ""),
                               f"Sinds {time.strftime('%d/%m %H:%M', time.localtime(r['sinds']))} ({r['door']}): {r['reden'] or 'geen reden'}. Het toestel krijgt alleen nog DNS en DHCP.", 1,
                               actie="Vrijgeven via 🚧 Quarantaine of 🖥️ Apparaten als het toestel weer veilig is."))
            return out
        C.COLL["apparaten"] = app
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    import ext  # noqa: F401


# ---------- web ----------
def routes(app, guard):
    from fastapi import Depends, Request, HTTPException
    from kern.web import json_body
    from fastapi.responses import Response
    import collect, base64
    install(collect)

    @app.get("/quarantaine.js")
    def js(): return Response(QJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/quarantaine")
    def lijst():
        c = ensure(collect.db())
        try:
            L = [dict(r) for r in c.execute("SELECT * FROM quarantaine ORDER BY actief DESC, sinds DESC LIMIT 50")]
            names = {}
            try:
                for r in c.execute("SELECT ip, naam FROM apparaat"): names[r[0]] = r[1]
            except Exception: pass
            for x in L: x["naam"] = names.get(x["ip"], "")
        finally: c.close()
        return {"status": setup_status(), "lijst": L, "standaard_uren": QUAR_H, "alias": ALIAS}

    @app.post("/api/quarantaine/instellen")
    def inst(rq: Request):
        guard(rq)
        try: return {"ok": True, "gedaan": setup()}
        except Exception as ex: raise HTTPException(400, str(ex)[:300])

    @app.post("/api/quarantaine")
    def zet(rq: Request, j: dict = Depends(json_body)):
        guard(rq)
        try:
            if j.get("vrij"): return {"ok": True, "tekst": vrijgeven(str(j.get("ip")), "web")}
            return {"ok": True, "tekst": quarantaine(str(j.get("ip") or "").strip(), float(j.get("uren") or 0), j.get("reden") or "", "web")}
        except Exception as ex: raise HTTPException(400, str(ex)[:300])

    @app.post("/api/actie")
    def actie(rq: Request, j: dict = Depends(json_body)):
        guard(rq)
        ok, txt = doe(j.get("token"))
        return {"ok": ok, "tekst": txt}

    @app.get("/api/acties/recent")
    def recent(rq: Request):
        # ext40: de eenmalige codes (token) alleen voor de eigen pagina (same-origin, de alarm-popup gebruikt ze); voor al de rest
        # alleen label en status — vroeger lekten ongebruikte codes naar iedereen die deze lijst opvroeg
        try: guard(rq); eigen = True
        except HTTPException: eigen = False
        c = ensure(collect.db())
        try: return [{**({"token": r["token"]} if eigen else {}), "ts": r["ts"], "label": r["label"], "gebruikt": r["gebruikt"], "resultaat": r["resultaat"]}
                     for r in c.execute("SELECT * FROM acties WHERE ts>? ORDER BY ts DESC", (int(time.time()) - 12 * 3600,))]
        finally: c.close()

    def loop():
        while True:
            time.sleep(60)
            try: expire()
            except Exception as ex: print("quarantaine-timer:", repr(ex), file=sys.stderr)
    threading.Thread(target=loop, daemon=True).start()

    # met WEB_USER/WEB_PASS: knoppen in de melding komen van de service worker zonder login; de eenmalige code is de beveiliging
    user, pw = E("WEB_USER", ""), E("WEB_PASS", "")
    if user and pw:
        want = ("Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()).encode()
        @app.middleware("http")
        async def open_actie(request, call_next):
            if request.url.path == "/api/actie" and request.method == "POST":
                request.scope["headers"] = [h for h in request.scope["headers"] if h[0] != b"authorization"] + [(b"authorization", want)]
            return await call_next(request)


QJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const post=(u,b)=>fetch(u,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b||{})});
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const css=`#qov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:6vh 10px;background:rgba(0,0,0,.6);overflow:auto}#qov.on{display:flex}
#qov .card{width:100%;max-width:760px}.qln{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:8px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:13px}
.qln small{display:block;color:var(--muted,#999);font-size:12px}.qok{color:var(--ok,#8fd6a4)}.qbad{color:var(--err,#e58b8b)}
#qov input,#qov select,.qbox select{padding:8px 10px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:12.5px}
.qbox{margin-top:10px;padding-top:8px;border-top:1px solid rgba(255,255,255,.08)}.qlbl{color:var(--muted,#999);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase;margin:14px 0 4px}`;
document.head.append(el('style',{textContent:css}));
const DUR=[['1','1 uur'],['4','4 uur'],['24','24 uur'],['0','tot ik het ophef']];
const durSel=()=>{const s=el('select',null,...DUR.map(([v,l])=>el('option',{value:v,textContent:l})));s.value='4';return s;};
async function zet(ip,uren,reden){const r=await post('/api/quarantaine',{ip,uren,reden});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.detail||'mislukt');return j.tekst;}
async function vrij(ip){const r=await post('/api/quarantaine',{ip,vrij:true});const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.detail||'mislukt');return j.tekst;}
/* ---- venster ---- */
const OV=el('div',{id:'qov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const body=el('div'),msg=el('span',{style:'font-size:12.5px;color:var(--muted,#999)'});
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# quarantaine'})),
  el('div',{class:'body'},el('h1',{textContent:'🚧 Quarantaine',style:'font-size:20px'}),
    el('p',{style:'color:var(--muted,#999);font-size:12.5px',textContent:'Een toestel in quarantaine krijgt alleen nog DNS en DHCP van de firewall; al de rest wordt geblokkeerd en lopende verbindingen worden afgebroken.'}),
    body,el('div',{class:'row',style:'margin:14px 0 0;align-items:center'},el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')}),msg))));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
async function load(){
  body.textContent='laden…';const j=await (await fetch('/api/quarantaine',{cache:'no-store'})).json();body.textContent='';const s=j.status;
  const klaar=s.sleutel&&s.alias&&s.regels>=3;
  body.append(el('div',{class:'qlbl',textContent:'Instelling in OPNsense'}),
    el('div',{class:'qln'},el('span',null,'Schrijf-key'),el('b',{class:s.sleutel?'qok':'qbad',textContent:s.sleutel?'aanwezig':'ontbreekt (OPN_WKEY/OPN_WSECRET)'})),
    el('div',{class:'qln'},el('span',null,'Alias '+j.alias),el('b',{class:s.alias?'qok':'qbad',textContent:s.alias?'bestaat':'nog niet'})),
    el('div',{class:'qln'},el('span',null,'Zwevende regels (DNS, DHCP, rest blokkeren)'),el('b',{class:s.regels>=3?'qok':'qbad',textContent:s.regels+' van 3'})));
  if(s.fout)body.append(el('div',{class:'qln qbad',textContent:s.fout}));
  if(!klaar&&s.sleutel)body.append(el('div',{class:'row',style:'margin:10px 0'},el('button',{class:'btn',textContent:'Instellen in OPNsense',onclick:async()=>{
    msg.textContent='bezig…';const r=await post('/api/quarantaine/instellen');const x=await r.json().catch(()=>({}));msg.textContent=r.ok?x.gedaan.join(' · '):(x.detail||'mislukt');load();}})));
  body.append(el('div',{class:'qlbl',textContent:'Toestellen'}));
  const act=j.lijst.filter(x=>x.actief);if(!act.length)body.append(el('div',{class:'qln',textContent:'Geen toestellen in quarantaine.'}));
  for(const x of act)body.append(el('div',{class:'qln'},el('span',null,(x.naam?x.naam+' · ':'')+x.ip,el('small',{textContent:'sinds '+t(x.sinds)+(x.tot?' · tot '+t(x.tot):' · tot opheffen')+' · '+(x.reden||x.door)})),
    el('button',{class:'btn alt',style:'padding:6px 12px;font-size:12px',textContent:'Vrijgeven',onclick:async()=>{try{msg.textContent=await vrij(x.ip);}catch(e){msg.textContent=e.message;}load();}})));
  if(klaar){const ip=el('input',{type:'text',placeholder:'192.168.x.y',style:'width:150px'}),rd=el('input',{type:'text',placeholder:'reden (optioneel)',style:'flex:1;min-width:120px'}),du=durSel();
    body.append(el('div',{class:'row',style:'margin:10px 0 0;gap:8px'},ip,du,rd,el('button',{class:'btn',textContent:'🚧 In quarantaine',onclick:async()=>{try{msg.textContent=await zet(ip.value.trim(),du.value,rd.value);}catch(e){msg.textContent=e.message;}load();}})));}
  const old=j.lijst.filter(x=>!x.actief).slice(0,10);if(old.length){body.append(el('div',{class:'qlbl',textContent:'Eerder'}));for(const x of old)body.append(el('div',{class:'qln'},el('span',null,(x.naam?x.naam+' · ':'')+x.ip,el('small',{textContent:t(x.sinds)+' · '+(x.door||'')}))));}
}
const btn=el('button',{class:'btn alt',id:'bQuar',textContent:'🚧 Quarantaine',onclick:()=>{OV.classList.add('on');load();}});
const place=()=>{const a=$('bWijz')||$('bDreig')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,2000);
/* ---- in 🖥️ Apparaten ---- */
window.qKnop=async(a,grid)=>{
  if(!grid||!a||!a.ip)return;let j;try{j=await (await fetch('/api/quarantaine',{cache:'no-store'})).json();}catch(_){return;}
  const box=el('div',{class:'abox'},el('h3',{textContent:'🚧 Quarantaine'}));const m=el('span',{style:'font-size:12px;color:var(--muted,#999)'});
  const cur=j.lijst.find(x=>x.ip===a.ip&&x.actief);
  if(!(j.status.sleutel&&j.status.alias&&j.status.regels>=3))box.append(el('div',{textContent:'Nog niet ingesteld: open 🚧 Quarantaine en klik op "Instellen".'}));
  else if(cur)box.append(el('div',{textContent:'In quarantaine sinds '+t(cur.sinds)+(cur.tot?' tot '+t(cur.tot):'')}),el('button',{class:'btn alt',style:'margin-top:8px;padding:7px 12px;font-size:12px',textContent:'Vrijgeven',onclick:async()=>{try{m.textContent=await vrij(a.ip);}catch(e){m.textContent=e.message;}}}),m);
  else{const du=durSel();box.append(el('div',{textContent:'Alleen nog DNS en DHCP; al de rest geblokkeerd.',style:'color:var(--muted,#999)'}),el('div',{class:'row',style:'margin:8px 0 0;gap:6px'},du,
    el('button',{class:'btn',style:'padding:7px 12px;font-size:12px',textContent:'🚧 In quarantaine',onclick:async()=>{if(!confirm(a.ip+' in quarantaine zetten?'))return;try{m.textContent=await zet(a.ip,du.value,'via Apparaten');}catch(e){m.textContent=e.message;}}})),m);}
  grid.append(box);
};
/* ---- knoppen in de alarm-popup ---- */
window.alarmActies=async(list,AL)=>{
  let L;try{L=await (await fetch('/api/acties/recent',{cache:'no-store'})).json();}catch(_){return;}
  const cards=AL.querySelectorAll('.pal');
  list.forEach((x,i)=>{const mine=L.filter(a=>Math.abs(a.ts-x.ts)<180);if(!mine.length||!cards[i])return;
    const row=el('div',{class:'row',style:'margin:8px 0 0;gap:6px'});
    for(const a of mine.slice(0,2))row.append(el('button',{class:'btn'+(a.gebruikt?' alt':''),style:'padding:6px 12px;font-size:12px',textContent:a.gebruikt?('✓ '+(a.resultaat||a.label)):a.label,disabled:!!a.gebruikt,
      onclick:async e=>{const b=e.target;b.disabled=true;const r=await post('/api/actie',{token:a.token});const k=await r.json().catch(()=>({}));b.textContent=(k.ok?'✓ ':'✕ ')+(k.tekst||'');}}));
    cards[i].append(row);});
};
})();
"""
