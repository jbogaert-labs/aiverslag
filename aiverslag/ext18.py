# ext18: 📊 Taakbeheer (zoals htop) in de webpagina
#  - de AI-server: CPU per kern, RAM/swap, GPU (nvidia-smi: belasting, VRAM, temperatuur, vermogen), geladen Ollama-modellen,
#    status van de aiverslag-diensten en alle processen (sorteerbaar op CPU, RAM, PID, naam, GPU-geheugen ...)
#  - Firewall: processen via de OPNsense-API (zoals 'top' op de firewall) + geheugen/CPU-overzicht
#  - alleen lezen: er kan niets gestopt of gewijzigd worden
# Vereist: venv/bin/pip install psutil
# Laden:  onderaan app.py (na ext17): import ext18; ext18.routes(app, guard)
import os, re, time, socket, threading, subprocess

E = os.environ.get
OLLAMA = E("OLLAMA", "http://127.0.0.1:11434")
_L = threading.Lock()
_C = {}


def cached(key, ttl, fn, ttl_leeg=None):
    """ttl_leeg: zo lang bewaren als fn niets vond (geen GPU, Ollama onbereikbaar), zodat niet elke ververs-ronde opnieuw wacht."""
    with _L:
        v = _C.get(key)
        if v and time.time() - v[0] < v[2]: return v[1]
    r = fn()
    leeg = not (r[0] if isinstance(r, tuple) else r)
    with _L: _C[key] = (time.time(), r, ttl_leeg if (leeg and ttl_leeg) else ttl)
    return r


def sh(cmd, t=3):
    try: return subprocess.run(cmd, capture_output=True, text=True, timeout=t).stdout
    except Exception: return ""


def gpu():
    out = []
    for l in sh(["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,power.limit,clocks.sm",
                 "--format=csv,noheader,nounits"]).strip().splitlines():
        p = [x.strip() for x in l.split(",")]
        if len(p) >= 8:
            f = lambda x: float(x) if re.match(r"^[\d.]+$", x) else None
            out.append({"naam": p[0], "util": f(p[1]), "mem_used": f(p[2]), "mem_total": f(p[3]), "temp": f(p[4]), "power": f(p[5]),
                        "power_max": f(p[6]), "clock": f(p[7])})
    procs = {}
    for l in sh(["nvidia-smi", "--query-compute-apps=pid,used_memory", "--format=csv,noheader,nounits"]).strip().splitlines():
        p = [x.strip() for x in l.split(",")]
        if len(p) == 2 and p[0].isdigit():
            try: procs[int(p[0])] = float(p[1])
            except ValueError: pass
    return out, procs


def ollama():
    try:
        import requests
        ms = requests.get(OLLAMA + "/api/ps", timeout=2).json().get("models") or []
        return [{"naam": m.get("name"), "grootte": m.get("size"), "vram": m.get("size_vram"), "tot": m.get("expires_at"),
                 "ctx": m.get("context_length")} for m in ms]
    except Exception: return []


def diensten():
    out = {}
    for d in ("aiverslag-run.service", "aiverslag-web.service", "aiverslag-run.timer", "aiverslag-inzicht.timer", "aiverslag-werker.timer", "ollama.service", "nginx.service"):
        out[d] = sh(["systemctl", "is-active", d], 2).strip() or "?"
    return out


def lokaal():
    import psutil
    from concurrent.futures import ThreadPoolExecutor
    # nvidia-smi (2x tot 3 s), Ollama (tot 2 s) en systemctl (7x) naast elkaar in plaats van na elkaar: Taakbeheer opende in 3-6 s
    with ThreadPoolExecutor(3) as ex:
        f_gpu = ex.submit(cached, "gpu", 2, gpu, 300)
        f_oll = ex.submit(cached, "ollama", 3, ollama, 30)
        f_dst = ex.submit(cached, "diensten", 5, diensten)
    g, gp = f_gpu.result()
    procs = []
    for p in psutil.process_iter(["pid", "ppid", "name", "username", "cpu_percent", "memory_percent", "memory_info", "status",
                                  "num_threads", "cmdline", "create_time", "nice"]):
        i = p.info
        try:
            rss = (i.get("memory_info").rss if i.get("memory_info") else 0) / 1048576
            cmd = " ".join(i.get("cmdline") or []) or f"[{i.get('name')}]"
            procs.append({"pid": i["pid"], "ppid": i.get("ppid"), "naam": i.get("name") or "?", "user": (i.get("username") or "?")[:16],
                          "cpu": round(i.get("cpu_percent") or 0.0, 1), "mem": round(i.get("memory_percent") or 0.0, 2), "rss": round(rss, 1),
                          "status": i.get("status"), "thr": i.get("num_threads"), "nice": i.get("nice"), "start": int(i.get("create_time") or 0),
                          "gpu": gp.get(i["pid"]), "cmd": re.sub(r"(?i)((?:token|key|pass(?:word)?|secret)[=:\s]+)\S+", r"\1***", cmd)[:240]})
        except Exception: continue
    vm, sw = psutil.virtual_memory(), psutil.swap_memory()
    try: temps = {k: max(x.current for x in v) for k, v in (psutil.sensors_temperatures() or {}).items() if v}
    except Exception: temps = {}
    return {"host": socket.gethostname(), "ts": int(time.time()), "kernen": psutil.cpu_count(),
            "cpu": psutil.cpu_percent(), "per": psutil.cpu_percent(percpu=True), "load": list(os.getloadavg()),
            "mem": {"total": vm.total, "used": vm.total - vm.available, "pct": vm.percent, "cache": getattr(vm, "cached", 0)},
            "swap": {"total": sw.total, "used": sw.used, "pct": sw.percent}, "uptime": int(time.time() - psutil.boot_time()),
            "temps": temps, "gpu": g, "ollama": f_oll.result(), "diensten": f_dst.result(), "procs": procs}


def mb(x):
    m = re.match(r"^([\d.]+)\s*([KMGT]?)", str(x or "").strip().upper())
    if not m: return None
    return round(float(m.group(1)) * {"": 1 / 1048576, "K": 1 / 1024, "M": 1, "G": 1024, "T": 1048576}[m.group(2)], 1)


def firewall():
    import collect
    a = collect.api("/api/diagnostics/activity/getActivity") or {}
    rows = a.get("details") or a.get("rows") or []
    procs = []
    for r in rows:
        g = {str(k).upper(): v for k, v in r.items()}
        try: cpu = float(str(g.get("WCPU") or g.get("CPU") or "0").rstrip("%") or 0)
        except ValueError: cpu = 0.0
        procs.append({"pid": int(g.get("PID") or 0) if str(g.get("PID") or "").isdigit() else g.get("PID"), "naam": str(g.get("COMMAND") or "?")[:60],
                      "user": str(g.get("USERNAME") or "?")[:16], "cpu": cpu, "rss": mb(g.get("RES")), "virt": mb(g.get("SIZE")),
                      "status": g.get("STATE"), "thr": g.get("THR"), "nice": g.get("NICE"), "tijd": g.get("TIME"), "kern": g.get("C"),
                      "cmd": str(g.get("COMMAND") or "")[:240]})
    head = a.get("headers") or []
    res = collect.api("/api/diagnostics/system/systemResources") or {}
    mem = res.get("memory") or {}
    return {"host": "firewall", "ts": int(time.time()), "kop": [str(h) for h in head][:8], "procs": procs,
            "mem": {"total": collect.num(mem.get("total")), "used": collect.num(mem.get("used"))}, "fout": "" if rows else "geen procesdata van de OPNsense-API"}


def routes(app, guard):
    from fastapi.responses import Response, JSONResponse

    @app.get("/taak.js")
    def taakjs(): return Response(TAAKJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/taak/lokaal")
    def api_lokaal():
        try: return cached("lokaal", 1.5, lokaal)
        except ImportError: return JSONResponse({"fout": "psutil ontbreekt: venv/bin/pip install psutil"}, 500)

    @app.get("/api/taak/firewall")
    def api_fw():
        try: return cached("fw", 4, firewall)
        except Exception as ex: return JSONResponse({"fout": f"{ex!r}"[:150]}, 500)


TAAKJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id),LS={get:(k,d)=>{try{const v=localStorage.getItem(k);return v===null?d:v}catch(_){return d}},set:(k,v)=>{try{localStorage.setItem(k,v)}catch(_){}}};
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const css=`#tov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:4vh 10px;background:rgba(0,0,0,.6);overflow:auto}#tov.on{display:flex}
#tov .card{width:100%;max-width:1180px}#tov .body{padding:18px 20px}
.tgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px;margin:8px 0 12px}
.tbox{border:1px solid rgba(255,255,255,.08);border-radius:10px;padding:10px 12px;background:rgba(255,255,255,.03);font-size:12.5px}
.tbox h3{margin:0 0 6px;font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted,#999);font-weight:400}
.tbar{height:8px;border-radius:4px;background:rgba(255,255,255,.08);overflow:hidden;margin:3px 0 6px}.tbar i{display:block;height:100%;background:#9b9b9b;transition:width .4s}
.tbar i.w{background:var(--mid,#e6b56b)}.tbar i.h{background:var(--err,#e58b8b)}
.tcores{display:grid;grid-template-columns:repeat(auto-fill,minmax(44px,1fr));gap:4px}.tcores div{font-size:10.5px;color:var(--muted,#999)}
.ttools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:4px 0 8px}
.ttools input{flex:1;min-width:160px;padding:9px 12px;border-radius:10px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:13px}
.ttools select{padding:9px 10px;border-radius:10px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:13px}
.twrap{overflow:auto;max-height:58vh;border:1px solid rgba(255,255,255,.08);border-radius:10px}
#tov table{width:100%;border-collapse:collapse;font-size:12px;font-variant-numeric:tabular-nums}
#tov th{position:sticky;top:0;background:#1c1c1c;text-align:left;padding:7px 8px;cursor:pointer;user-select:none;white-space:nowrap;color:var(--muted,#999);font-weight:400;border-bottom:1px solid rgba(255,255,255,.1)}
#tov th.s{color:#fff}#tov th.n,#tov td.n{text-align:right}
#tov td{padding:5px 8px;border-bottom:1px solid rgba(255,255,255,.04);white-space:nowrap}#tov td.c{max-width:520px;overflow:hidden;text-overflow:ellipsis;color:var(--muted,#999)}
#tov tr:hover td{background:rgba(255,255,255,.05)}#tov td.hot{color:var(--err,#e58b8b)}#tov td.warm{color:var(--mid,#e6b56b)}
.tdot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:#777}.tdot.ok{background:var(--ok,#8fd6a4)}.tdot.no{background:var(--err,#e58b8b)}`;
document.head.append(el('style',{textContent:css}));
const fmtB=b=>b==null?'-':b>=1073741824?(b/1073741824).toFixed(1)+' GB':(b/1048576).toFixed(0)+' MB';
const fmtM=m=>m==null?'-':m>=1024?(m/1024).toFixed(2)+' GB':m.toFixed(0)+' MB';
const up=s=>{const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return(d?d+'d ':'')+h+'u '+m+'m';};
const bar=(pct)=>el('div',{class:'tbar'},el('i',{class:pct>=90?'h':pct>=70?'w':'',style:'width:'+Math.min(100,Math.max(0,pct||0))+'%'}));
const box=(t,...k)=>el('div',{class:'tbox'},el('h3',{textContent:t}),...k);
const COLS={lokaal:[['pid','PID',1],['naam','Naam'],['user','Gebruiker'],['cpu','CPU %',1],['mem','RAM %',1],['rss','RAM',1],['gpu','GPU-geh.',1],['thr','Thr',1],['status','Status'],['cmd','Opdracht']],
  firewall:[['pid','PID',1],['naam','Naam'],['user','Gebruiker'],['cpu','CPU %',1],['rss','RAM',1],['virt','Virt.',1],['thr','Thr',1],['status','Status'],['tijd','Tijd']]};
let tab=LS.get('t_tab','lokaal'),sortK=LS.get('t_sort','cpu'),sortD=Number(LS.get('t_dir','-1')),q='',limit=Number(LS.get('t_lim','60')),timer=null,paused=false,data={};
const OV=el('div',{id:'tov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const head=el('div'),tbl=el('table'),info=el('span',{class:'pmut',style:'font-size:12px;color:var(--muted,#999)'});
const tabs=el('div',{class:'row',style:'margin:8px 0'});
for(const[k,l]of[['lokaal','🖥️ AI-server'],['firewall','🧱 Firewall']])tabs.append(el('button',{class:'btn alt',textContent:l,'data-t':k,onclick:()=>{tab=k;LS.set('t_tab',k);load();}}));
const filt=el('input',{type:'text',placeholder:'filter op naam, gebruiker of opdracht…',oninput:()=>{q=filt.value.toLowerCase();draw();}});
const lim=el('select',{onchange:()=>{limit=Number(lim.value);LS.set('t_lim',lim.value);draw();}},...[['30','30 rijen'],['60','60 rijen'],['150','150 rijen'],['100000','alle']].map(([v,t])=>el('option',{value:v,textContent:t})));lim.value=String(limit);
const quick=(l,k,d)=>el('button',{class:'btn alt',style:'padding:8px 12px;font-size:12px',textContent:l,onclick:()=>{sortK=k;sortD=d;LS.set('t_sort',k);LS.set('t_dir',d);draw();}});
const pz=el('button',{class:'btn alt',style:'padding:8px 12px;font-size:12px',textContent:'⏸ Pauze',onclick:()=>{paused=!paused;pz.textContent=paused?'▶ Verder':'⏸ Pauze';}});
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@aiverslag:~# htop'})),
  el('div',{class:'body'},el('h1',{textContent:'📊 Taakbeheer',style:'font-size:20px'}),tabs,head,
    el('div',{class:'ttools'},filt,quick('Meeste CPU','cpu',-1),quick('Meeste RAM','rss',-1),quick('Minste RAM','rss',1),quick('GPU','gpu',-1),lim,pz,info),
    el('div',{class:'twrap'},tbl),el('div',{class:'row',style:'margin:14px 0 0'},el('button',{class:'btn alt',textContent:'Sluiten',onclick:close})))));
OV.addEventListener('click',e=>{if(e.target===OV)close();});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&OV.classList.contains('on'))close();});
function close(){OV.classList.remove('on');clearInterval(timer);timer=null;}
function drawHead(d){
  head.textContent='';const g=el('div',{class:'tgrid'});
  if(tab==='lokaal'){
    const cores=el('div',{class:'tcores'},...(d.per||[]).map((p,i)=>el('div',null,'#'+i+' '+p.toFixed(0)+'%',bar(p))));
    g.append(box('CPU · '+d.kernen+' kernen',el('div',{textContent:d.cpu.toFixed(0)+'% · load '+d.load.map(x=>x.toFixed(2)).join(' ')}),bar(d.cpu),cores));
    g.append(box('Geheugen',el('div',{textContent:'RAM '+fmtB(d.mem.used)+' / '+fmtB(d.mem.total)+' ('+d.mem.pct.toFixed(0)+'%)'}),bar(d.mem.pct),
      el('div',{textContent:'Swap '+fmtB(d.swap.used)+' / '+fmtB(d.swap.total)}),bar(d.swap.pct),el('div',{textContent:'Uptime '+up(d.uptime)})));
    for(const x of d.gpu||[])g.append(box('GPU · '+x.naam,el('div',{textContent:'Belasting '+(x.util??'-')+'% · '+(x.temp??'-')+'°C · '+(x.power??'-')+'/'+(x.power_max??'-')+' W'}),bar(x.util),
      el('div',{textContent:'VRAM '+fmtM(x.mem_used)+' / '+fmtM(x.mem_total)}),bar(x.mem_total?x.mem_used/x.mem_total*100:0)));
    if(!(d.gpu||[]).length)g.append(box('GPU',el('div',{textContent:'nvidia-smi gaf geen gegevens'})));
    g.append(box('Ollama',...((d.ollama||[]).length?d.ollama.map(m=>el('div',{textContent:m.naam+' · '+fmtB(m.vram)+' in VRAM'+(m.grootte>m.vram?' ('+fmtB(m.grootte-m.vram)+' op CPU!)':'')+(m.ctx?' · ctx '+m.ctx:'')})):[el('div',{textContent:'geen model geladen'})])));
    g.append(box('Diensten',...Object.entries(d.diensten||{}).map(([k,v])=>el('div',null,el('span',{class:'tdot '+(v==='active'?'ok':v==='inactive'?'':'no')}),k.replace('.service','')+': '+v))));
  }else{
    g.append(box('Firewall',...(d.kop||[]).map(h=>el('div',{textContent:h,style:'white-space:pre-wrap'})),d.mem&&d.mem.total?el('div',{textContent:'RAM '+fmtB(d.mem.used*1)+' / '+fmtB(d.mem.total*1)}):null,d.fout?el('div',{textContent:d.fout,style:'color:var(--err,#e58b8b)'}):null));
  }
  head.append(g);
}
function draw(){
  const d=data[tab];if(!d)return;const cols=COLS[tab];
  for(const b of tabs.children)b.classList.toggle('on',b.getAttribute('data-t')===tab),b.style.background=b.getAttribute('data-t')===tab?'var(--btn,#7a7a7a)':'';
  let L=(d.procs||[]).filter(p=>!q||(p.naam+' '+p.user+' '+(p.cmd||'')).toLowerCase().includes(q));
  const num=cols.find(c=>c[0]===sortK);
  if(!num){sortK='cpu';}
  L.sort((a,b)=>{const x=a[sortK],y=b[sortK];if(x==null&&y==null)return 0;if(x==null)return 1;if(y==null)return -1;return (typeof x==='number'&&typeof y==='number'?x-y:String(x).localeCompare(String(y)))*sortD;});
  info.textContent=L.length+' processen · '+new Date(d.ts*1000).toLocaleTimeString('nl-BE');
  tbl.textContent='';const tr=el('tr');
  for(const[k,l,n]of cols)tr.append(el('th',{class:(n?'n ':'')+(k===sortK?'s':''),textContent:l+(k===sortK?(sortD<0?' ▼':' ▲'):''),title:'sorteren',onclick:()=>{if(sortK===k)sortD=-sortD;else{sortK=k;sortD=n?-1:1;}LS.set('t_sort',sortK);LS.set('t_dir',sortD);draw();}}));
  tbl.append(el('thead',null,tr));const tb=el('tbody');
  for(const p of L.slice(0,limit)){const r=el('tr');
    for(const[k,,n]of cols){let v=p[k];const td=el('td',{class:(n?'n':'')+(k==='cmd'?' c':'')});
      if(k==='rss'||k==='virt'||k==='gpu')v=v==null?'':fmtM(v);else if(k==='cpu')v=v.toFixed(1);else if(k==='mem')v=v.toFixed(1);else if(v==null)v='';
      if(k==='cpu'&&p.cpu>=80)td.classList.add('hot');else if(k==='cpu'&&p.cpu>=30)td.classList.add('warm');
      td.textContent=String(v);if(k==='cmd')td.title=p.cmd||'';r.append(td);}
    tb.append(r);}
  tbl.append(tb);
}
async function load(){
  if(paused&&data[tab])return draw();
  try{const r=await fetch('/api/taak/'+tab,{cache:'no-store'});const j=await r.json();if(!r.ok||j.fout&&!j.procs){head.textContent='';head.append(el('div',{class:'tbox',style:'color:var(--err,#e58b8b)',textContent:j.fout||('HTTP '+r.status)}));return;}
    data[tab]=j;drawHead(j);draw();}catch(e){info.textContent='fout: '+e.message;}
}
function open(){OV.classList.add('on');load();clearInterval(timer);timer=setInterval(()=>{if(!document.hidden)load();},tab==='firewall'?5000:2500);}
const btn=el('button',{class:'btn alt',id:'bTaak',textContent:'📊 Taakbeheer',onclick:open});
const a=$('bPush')||$('bCs');if(a)a.after(btn);else{btn.style.cssText='position:fixed;right:14px;top:60px;z-index:60';document.body.append(btn);}
if(!$('bPush'))setTimeout(()=>{const p=$('bPush');if(p&&btn.previousSibling!==p)p.after(btn);},1500);
})();
"""
