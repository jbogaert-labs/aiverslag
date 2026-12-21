# ext31: 💾 Back-up van het AI-verslag zelf
#  - elke nacht (BACKUP_UUR, standaard 3 u) een volledige back-up: code, webpagina, database (consistente kopie),
#    /etc/aiverslag.env, systemd-units, nginx-config + eigen CA/certificaat, VAPID-sleutel, firewallconfig-kopieën
#  - optioneel versleuteld (BACKUP_WACHTWOORD) met AES-256 (openssl), lokaal bewaard (BACKUP_HOUDEN, standaard 14)
#    en gekopieerd naar een NAS-map (BACKUP_KOPIE=/mnt/nas/aiverslag) en/of via scp (BACKUP_SCP=gebruiker@host:/pad)
#  - herstel.sh zit in elke back-up: alles terugzetten met één commando
#  - knop '💾 Back-up' (lijst, nu maken) + controle in de zelftest
# Laden:  onderaan collect.py (na ext30): import ext31; ext31.install(sys.modules[__name__])
#         onderaan app.py (na ext30):     import ext31; ext31.routes(app, guard)
import os, sys, json, time, glob, shutil, sqlite3, tarfile, tempfile, subprocess, threading

E = os.environ.get
C = None
DIR = E("BACKUP_DIR", "/opt/aiverslag/backups")
KEEP = int(E("BACKUP_HOUDEN", 14))
UUR = int(E("BACKUP_UUR", 3))
PASS = E("BACKUP_WACHTWOORD", "")
COPY = E("BACKUP_KOPIE", "")
SCP = E("BACKUP_SCP", "")
DB = E("DB", "/opt/aiverslag/verslag2.db")
APP = E("AIV_DIR", "/opt/aiverslag")
DATA = E("AIV_DATA") or APP            # ext40: gegevens los van de code (dienstgebruiker 'aiverslag')
EXTRA = ["/etc/aiverslag.env", "/etc/systemd/system/aiverslag-run.service", "/etc/systemd/system/aiverslag-run.timer",
         "/etc/systemd/system/aiverslag-web.service", "/etc/systemd/system/ollama.service.d", "/etc/nginx/sites-available/aiverslag", "/etc/ssl/aiverslag",
         # ext44 (V5): de werker
         "/etc/systemd/system/aiverslag-werker.service", "/etc/systemd/system/aiverslag-werker.timer", "/etc/systemd/system/aiverslag-werker-nu.path"]
_LOCK = threading.Lock()

HERSTEL = r"""#!/bin/bash
# Herstelt een AI-verslag-back-up:  bash herstel.sh /pad/aiverslag-JJJJMMDD-UUMM.tar.gz[.enc]
set -e
B="$1"; [ -f "$B" ] || { echo "gebruik: bash herstel.sh <back-upbestand>"; exit 1; }
T=$(mktemp -d)
if [[ "$B" == *.enc ]]; then openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in "$B" -out "$T/b.tar.gz"; B="$T/b.tar.gz"; fi
tar xzf "$B" -C "$T"
systemctl stop aiverslag-run.timer aiverslag-inzicht.timer aiverslag-werker.timer aiverslag-run.service aiverslag-inzicht.service aiverslag-werker.service aiverslag-web.service 2>/dev/null || true
mkdir -p /opt/aiverslag && cp /opt/aiverslag/verslag2.db /opt/aiverslag/verslag2.db.voor-herstel.$(date +%s) 2>/dev/null || true
cp -a "$T/opt/aiverslag/." /opt/aiverslag/
if [ -d "$T/var/lib/aiverslag" ]; then   # ext40: gegevens los van de code
  mkdir -p /var/lib/aiverslag && cp -a "$T/var/lib/aiverslag/." /var/lib/aiverslag/
  id aiverslag >/dev/null 2>&1 && chown -R aiverslag:aiverslag /var/lib/aiverslag
fi
for f in etc/aiverslag.env etc/systemd/system etc/nginx/sites-available/aiverslag etc/ssl/aiverslag; do [ -e "$T/$f" ] && cp -a "$T/$f" "/$(dirname $f)/"; done
[ -f /etc/ssl/aiverslag/server.key ] || echo "Let op: de TLS-sleutels zitten niet in deze back-up. Zet ze terug uit de aparte kopie (alleen root): tar xzf aiverslag-tls-<tijd>.tar.gz -C /  (in /opt/aiverslag/backups/tls/)"
[ -d /opt/aiverslag/venv ] || { python3 -m venv /opt/aiverslag/venv && /opt/aiverslag/venv/bin/pip install -q fastapi uvicorn requests pywebpush psutil dnspython; }
systemctl daemon-reload; systemctl start aiverslag-web.service aiverslag-run.timer aiverslag-inzicht.timer; [ -f /etc/systemd/system/aiverslag-werker.timer ] && systemctl start aiverslag-werker.timer aiverslag-werker-nu.path; systemctl reload nginx 2>/dev/null || true
rm -rf "$T"; echo "Hersteld. Controleer met de 🩺 Zelftest."
"""


def lijst():
    out = []
    for p in sorted(glob.glob(os.path.join(DIR, "aiverslag-*.tar.gz*")), reverse=True):
        out.append({"naam": os.path.basename(p), "grootte": os.path.getsize(p), "ts": int(os.path.getmtime(p)), "versleuteld": p.endswith(".enc")})
    return out


def maak():
    with _LOCK:
        os.makedirs(DIR, mode=0o700, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M"); tmp = tempfile.mkdtemp(prefix="aiv-bk-")
        try:
            dbcopy = os.path.join(tmp, "verslag2.db")
            src = sqlite3.connect(DB, timeout=60); dst = sqlite3.connect(dbcopy)
            with dst: src.backup(dst)
            src.close(); dst.close()
            with open(os.path.join(tmp, "herstel.sh"), "w") as f: f.write(HERSTEL)
            arc = os.path.join(DIR, f"aiverslag-{stamp}.tar.gz")
            overgeslagen = []
            with tarfile.open(arc, "w:gz") as t:
                def voeg(p, arcname=None):
                    try: t.add(p, arcname=arcname or p.lstrip("/"))
                    except (PermissionError, FileNotFoundError) as ex: overgeslagen.append(f"{p}: {type(ex).__name__}")
                gezien = set()
                for top in dict.fromkeys((APP, DATA)):          # ext40: code én gegevens (AIV_DATA)
                    for root, dirs, files in os.walk(top):
                        dirs[:] = [d for d in dirs if not any(s.strip("/") == d for s in ("venv", "backups", "feeds", "__pycache__", "backup", "pcap"))]
                        for fn in files:
                            p = os.path.join(root, fn)
                            if p in gezien or os.path.abspath(p) == os.path.abspath(DB) or fn.startswith("verslag2.db") or ".bak" in fn \
                                    or fn.endswith((".tmp", "-wal", "-shm", ".lock")) or (fn.endswith(".zip") and os.path.basename(root) == "export"):
                                continue
                            gezien.add(p)
                            if fn.endswith(".db"):                   # ext40: een consistente kopie i.p.v. het levende bestand
                                try:
                                    k = os.path.join(tmp, "db-" + str(len(gezien)) + ".db")
                                    s_ = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=60); d_ = sqlite3.connect(k)
                                    with d_: s_.backup(d_)
                                    s_.close(); d_.close()
                                    voeg(k, p.lstrip("/"))
                                    continue
                                except sqlite3.Error:
                                    pass
                            voeg(p)
                voeg(dbcopy, os.path.abspath(DB).lstrip("/")); voeg(os.path.join(tmp, "herstel.sh"), "herstel.sh")
                for p in EXTRA:                               # ext40: bestand per bestand (een onleesbare sleutel stopt de rest niet)
                    if os.path.isdir(p):
                        for root, dirs, files in os.walk(p):
                            for fn in sorted(files): voeg(os.path.join(root, fn))
                    elif os.path.exists(p): voeg(p)
            os.chmod(arc, 0o600)
            if PASS:
                enc = arc + ".enc"
                subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt", "-in", arc, "-out", enc, "-pass", "env:AIV_BK_PASS"],
                               check=True, env={**os.environ, "AIV_BK_PASS": PASS}, capture_output=True)
                os.remove(arc); arc = enc; os.chmod(arc, 0o600)
            shutil.copy(os.path.join(tmp, "herstel.sh"), os.path.join(DIR, "herstel.sh"))
        finally: shutil.rmtree(tmp, ignore_errors=True)
        for old in sorted(glob.glob(os.path.join(DIR, "aiverslag-*.tar.gz*")))[:-KEEP]: os.remove(old)
        res = {"bestand": arc, "grootte": os.path.getsize(arc), "kopie": "", "scp": "", "overgeslagen": overgeslagen[:20]}
        if COPY:
            try:
                os.makedirs(COPY, exist_ok=True); shutil.copy2(arc, COPY); shutil.copy2(os.path.join(DIR, "herstel.sh"), COPY)
                for old in sorted(glob.glob(os.path.join(COPY, "aiverslag-*.tar.gz*")))[:-KEEP]: os.remove(old)
                res["kopie"] = "ok"
            except Exception as ex: res["kopie"] = f"mislukt: {ex}"[:150]
        if SCP:
            try:
                r = subprocess.run(["scp", "-q", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", arc, os.path.join(DIR, "herstel.sh"), SCP], capture_output=True, text=True, timeout=600)
                res["scp"] = "ok" if r.returncode == 0 else f"mislukt: {r.stderr.strip()[:150]}"
            except Exception as ex: res["scp"] = f"mislukt: {ex}"[:150]
        return res


def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext7
    onn = ext7.notify_new
    def notify_new(c):
        try:
            lt = time.localtime(); last = float(C.getmeta(c, "backup_ts") or 0)
            if (lt.tm_hour >= UUR and time.strftime("%Y-%m-%d") != time.strftime("%Y-%m-%d", time.localtime(last))) or time.time() - last > 36 * 3600:
                r = maak(); C.setmeta(c, "backup_ts", int(time.time())); C.setmeta(c, "backup_laatste", json.dumps(r)); c.commit()
                print(f"back-up gemaakt: {r['bestand']} ({r['grootte'] / 1e6:.1f} MB)" + (f", kopie {r['kopie']}" if COPY else "") + (f", scp {r['scp']}" if SCP else ""), file=sys.stderr)
        except Exception as ex:
            print("back-up mislukt:", repr(ex), file=sys.stderr)
            try: C.setmeta(c, "backup_laatste", json.dumps({"fout": repr(ex)[:200], "ts": int(time.time())})); c.commit()
            except Exception: pass
        return onn(c)
    ext7.notify_new = notify_new


def routes(app, guard):
    from fastapi import Request, HTTPException
    from fastapi.responses import Response
    import collect
    install(collect)

    @app.get("/backup.js")
    def js(): return Response(BJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/backup")
    def get(rq: Request):
        guard(rq)                                 # 1.8.4 (AV-15): map, NAS-pad en scp-doel alleen voor deze webpagina
        c = collect.db()
        try:
            try: last = json.loads(collect.getmeta(c, "backup_laatste") or "{}")
            except Exception: last = {}
            return {"lijst": lijst(), "laatste": last, "map": DIR, "versleuteld": bool(PASS), "kopie": COPY, "scp": SCP, "houden": KEEP, "uur": UUR}
        finally: c.close()

    @app.post("/api/backup/nu")
    def nu(rq: Request):
        guard(rq)
        try:
            r = maak(); c = collect.db()
            try: collect.setmeta(c, "backup_ts", int(time.time())); collect.setmeta(c, "backup_laatste", json.dumps(r)); c.commit()
            finally: c.close()
            return {"ok": True, **r}
        except Exception as ex: raise HTTPException(500, repr(ex)[:300])

    try:
        import ext19
        def t_bk():
            L = lijst()
            if not L: return "fout", "nog geen enkele back-up", "Klik op 💾 Back-up → Nu maken."
            age = time.time() - L[0]["ts"]
            txt = f"laatste {time.strftime('%d/%m %H:%M', time.localtime(L[0]['ts']))} ({L[0]['grootte'] / 1e6:.1f} MB{', versleuteld' if L[0]['versleuteld'] else ''}), {len(L)} bewaard"
            txt += "; alleen lokaal (zelfde schijf!)" if not (COPY or SCP) else ""
            try:                                      # ext40: wat de dienstgebruiker niet kon lezen (bv. de TLS-sleutels)
                c = collect.db()
                try: ov = (json.loads(collect.getmeta(c, "backup_laatste") or "{}") or {}).get("overgeslagen") or []
                finally: c.close()
            except Exception: ov = []
            tls = {}
            for m in (E("AIV_STATUS_DIR") or "/var/log/aiverslag", DATA):     # 1.8.4: map van root; DATA = van vóór 1.8.4
                try: tls = json.load(open(os.path.join(m, "tls-backup.json"))); break
                except Exception: pass
            if ov and all(x.startswith("/etc/ssl/aiverslag/") for x in ov) and tls.get("ok") and time.time() - (tls.get("ts") or 0) < 8 * 86400:
                txt += "; TLS-sleutels apart bewaard door root (" + (tls.get("bestand") or "geen HTTPS") + ", alleen lokaal in backups/tls)"
                ov = []
            if ov:
                return "let op", txt + f"; {len(ov)} bestand(en) niet leesbaar voor de dienst: " + ", ".join(x.split(':')[0] for x in ov[:3]), \
                    "De TLS-sleutels bewaart aiverslag-tls-backup.timer (root) apart; staat die er niet, installeer dan de nieuwste versie of: systemctl start aiverslag-tls-backup.service"
            return ("ok" if age < 36 * 3600 and (COPY or SCP) else "let op"), txt, ("" if (COPY or SCP) else "Zet BACKUP_KOPIE (NAS-map) of BACKUP_SCP in /etc/aiverslag.env.")
        if not any(n == "Back-up" for _, n, _ in ext19.CHECKS): ext19.CHECKS.append(("Opslag", "Back-up", t_bk))
    except Exception: pass


BJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{weekday:'short',day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const css=`#bov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:6vh 10px;background:rgba(0,0,0,.6);overflow:auto}#bov.on{display:flex}
#bov .card{width:100%;max-width:720px}.bln{display:flex;justify-content:space-between;gap:10px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:13px}
.bln span:last-child{color:var(--muted,#999)}.blbl{color:var(--muted,#999);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase;margin:14px 0 4px}
#bov code{background:rgba(0,0,0,.4);padding:2px 6px;border-radius:6px;font-size:12px}`;
document.head.append(el('style',{textContent:css}));
const OV=el('div',{id:'bov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const body=el('div'),msg=el('span',{style:'font-size:12.5px;color:var(--muted,#999)'});
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@aiverslag:~# backup'})),
  el('div',{class:'body'},el('h1',{textContent:'💾 Back-up',style:'font-size:20px'}),body,
    el('div',{class:'row',style:'margin:14px 0 0;align-items:center'},el('button',{class:'btn',textContent:'Nu back-up maken',onclick:async e=>{e.target.disabled=true;msg.textContent='bezig…';
      const r=await fetch('/api/backup/nu',{method:'POST'});const j=await r.json().catch(()=>({}));msg.textContent=r.ok?('klaar: '+(j.grootte/1e6).toFixed(1)+' MB'+(j.kopie?' · NAS: '+j.kopie:'')+(j.scp?' · scp: '+j.scp:'')):(j.detail||'mislukt');e.target.disabled=false;load();}}),
      el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')}),msg))));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
async function load(){
  body.textContent='laden…';const j=await (await fetch('/api/backup',{cache:'no-store'})).json();body.textContent='';
  body.append(el('p',{style:'color:var(--muted,#999);font-size:12.5px',textContent:`Elke nacht om ${j.uur}:00: code, database, instellingen, certificaten en firewallconfig-kopieën. ${j.houden} back-ups bewaard in ${j.map}.`}),
    el('div',{class:'bln'},el('span',null,'Versleuteld'),el('span',{textContent:j.versleuteld?'ja (AES-256)':'nee: zet BACKUP_WACHTWOORD in /etc/aiverslag.env'})),
    el('div',{class:'bln'},el('span',null,'Kopie naar NAS-map'),el('span',{textContent:j.kopie||'niet ingesteld (BACKUP_KOPIE)'})),
    el('div',{class:'bln'},el('span',null,'Kopie via scp'),el('span',{textContent:j.scp||'niet ingesteld (BACKUP_SCP)'})));
  if(j.laatste&&j.laatste.fout)body.append(el('div',{class:'bln',style:'color:var(--err,#e58b8b)',textContent:'Laatste poging mislukt: '+j.laatste.fout}));
  body.append(el('div',{class:'blbl',textContent:'Back-ups ('+j.lijst.length+')'}));
  if(!j.lijst.length)body.append(el('div',{class:'bln',textContent:'Nog geen.'}));
  for(const b of j.lijst)body.append(el('div',{class:'bln'},el('span',{textContent:b.naam}),el('span',{textContent:t(b.ts)+' · '+(b.grootte/1e6).toFixed(1)+' MB'})));
  body.append(el('div',{class:'blbl',textContent:'Terugzetten'}),el('div',{style:'font-size:12.5px;color:var(--muted,#999)'},'Op de server: ',el('code',{textContent:'bash '+j.map+'/herstel.sh '+j.map+'/<bestand>'})));
}
const btn=el('button',{class:'btn alt',id:'bBk',textContent:'💾 Back-up',onclick:()=>{OV.classList.add('on');load();}});
const place=()=>{const a=$('bZelf')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,2200);
})();
"""
