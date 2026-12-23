# ext31: 💾 Back-up van het AI-verslag zelf
#  - elke nacht (BACKUP_UUR, standaard 3 u) een volledige back-up: code, webpagina, database (consistente kopie),
#    /etc/aiverslag.env, systemd-units, nginx-config + eigen CA/certificaat, VAPID-sleutel, firewallconfig-kopieën
#  - optioneel versleuteld (BACKUP_WACHTWOORD) met AES-256 (openssl), lokaal bewaard (BACKUP_HOUDEN, standaard 14)
#    en gekopieerd naar een NAS-map (BACKUP_KOPIE=/mnt/nas/aiverslag) en/of via scp (BACKUP_SCP=gebruiker@host:/pad)
#  - herstel.sh zit in elke back-up: alles terugzetten met één commando
#  - knop '💾 Back-up' (lijst, nu maken) + controle in de zelftest
# Laden:  onderaan collect.py (na ext30): import ext31; ext31.install(sys.modules[__name__])
#         onderaan app.py (na ext30):     import ext31; ext31.routes(app, guard)
import os, sys, json, time, glob, fcntl, shutil, errno, sqlite3, tarfile, tempfile, contextlib, subprocess, threading
from kern import getal_uit
from urllib.parse import quote

E = os.environ.get
C = None
DIR = E("BACKUP_DIR", "/opt/aiverslag/backups")
KEEP = max(1, getal_uit("BACKUP_HOUDEN", 14))       # 0 zou alles bewaren: minstens de laatste blijft, de rest gaat weg
UUR = getal_uit("BACKUP_UUR", 3)
PASS = E("BACKUP_WACHTWOORD", "")
COPY = E("BACKUP_KOPIE", "")
SCP = E("BACKUP_SCP", "")
DB = E("DB", "/opt/aiverslag/verslag2.db")
APP = E("AIV_DIR", "/opt/aiverslag")
DATA = E("AIV_DATA") or APP            # ext40: gegevens los van de code (dienstgebruiker 'aiverslag')
# alle eigen eenheden met hun aanpassingen (.d), en in *.wants welke er aan staan (de trap-socket zet de installer niet terug)
EENHEDEN = ("/etc/systemd/system/aiverslag-*", "/etc/systemd/system/*.wants/aiverslag-*")
EXTRA = ["/etc/aiverslag.env", "/etc/systemd/system/ollama.service.d", "/etc/nginx/sites-available/aiverslag", "/etc/ssl/aiverslag"]
_LOCK = threading.Lock()

# 1.8.6 (AV-11): het script staat als bestand bij de code (van root); elke back-up krijgt een kopie voor een lege machine
HERSTEL_PAD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "herstel.sh")


def _pakketten():
    """De geïnstalleerde pakketversies, voor een herstel op een lege machine."""
    from importlib import metadata
    return "".join(f"{n}=={v}\n" for n, v in sorted({(d.metadata["Name"], d.version) for d in metadata.distributions()
                                                       if d.metadata["Name"] and d.metadata["Name"].lower() not in ("pip", "setuptools", "wheel")}))


class KopieFout(RuntimeError):
    def __repr__(self): return str(self)             # de zelftest en het scherm tonen repr() van de fout


def _db_kopie(bron, doel, pogingen=3):
    """Een consistente kopie van een databank, ook terwijl andere processen schrijven. Nooit het levende bestand zelf: zonder zijn -wal
    kan dat verouderd of beschadigd zijn. Lukt het na enkele pogingen niet, dan een fout met de naam van de databank."""
    for n in range(pogingen):
        if n: time.sleep(2 * n)
        try:
            s = sqlite3.connect(f"file:{quote(bron)}?mode=ro", uri=True, timeout=60)
            try:
                d = sqlite3.connect(doel)
                try:
                    with d: s.backup(d)
                finally: d.close()
            finally: s.close()
            return
        except sqlite3.Error as ex:
            fout = ex
            if os.path.exists(doel): os.remove(doel)
            if not os.path.isfile(bron) or not isinstance(ex, sqlite3.OperationalError): break      # opnieuw proberen helpt niet
    raise KopieFout(f"databank {os.path.basename(bron)} niet gekopieerd: {fout}") from fout


def _eigen_db(p):
    """Een van de databanken van LabSentry zelf? Zonder die is een back-up niet volledig."""
    p = os.path.abspath(p)
    return p in [os.path.join(os.path.abspath(DATA), n) for n in ("inzicht.db", "intel.db", "werk.db")] + [_werkdb()]


def _werkdb():
    from kern import werkdb
    return os.path.abspath(werkdb.pad())


def lijst():
    out = []
    for p in sorted(glob.glob(os.path.join(DIR, "aiverslag-*.tar.gz*")), reverse=True):
        out.append({"naam": os.path.basename(p), "grootte": os.path.getsize(p), "ts": int(os.path.getmtime(p)), "versleuteld": p.endswith(".enc")})
    return out


@contextlib.contextmanager
def _slot():
    """Eén back-up tegelijk, ook tussen de webdienst ('Nu maken') en de analyse: de tweede wacht op de eerste. Het slot zit op de map zelf en
    verdwijnt met het proces. Geeft of het er is: sommige netwerkschijven kennen geen slot op een map."""
    os.makedirs(DIR, mode=0o700, exist_ok=True)
    with _LOCK:
        fd = os.open(DIR, os.O_RDONLY)
        try:
            try: fcntl.flock(fd, fcntl.LOCK_EX); vast = True
            except OSError: vast = False
            yield vast
        finally: os.close(fd)


def maak():
    with _slot() as vast:
        stamp = time.strftime("%Y%m%d-%H%M")
        for oud in glob.glob(os.path.join(DIR, ".bezig-*")):          # van een afgebroken back-up; zonder slot kan hij nog bezig zijn
            try: weg = vast or time.time() - os.path.getmtime(oud) > 6 * 3600
            except OSError: continue
            if weg: shutil.rmtree(oud, ignore_errors=True)
        tmp = tempfile.mkdtemp(prefix=".bezig-", dir=DIR)              # niet in /tmp: dat is vaak werkgeheugen (tmpfs)
        try:
            dbcopy = os.path.join(tmp, "verslag2.db")
            _db_kopie(DB, dbcopy)
            shutil.copyfile(HERSTEL_PAD, os.path.join(tmp, "herstel.sh"))
            with open(os.path.join(tmp, "pakketten.txt"), "w") as f: f.write(_pakketten())
            klaar = os.path.join(DIR, f"aiverslag-{stamp}.tar.gz"); arc = os.path.join(tmp, "archief.tar.gz")
            overgeslagen = []
            with tarfile.open(arc, "w:gz") as t:
                def voeg(p, arcname=None):
                    try: t.add(p, arcname=arcname or p.lstrip("/"))
                    except (PermissionError, FileNotFoundError) as ex: overgeslagen.append(f"{p}: {type(ex).__name__}")
                gezien = set()
                for top in dict.fromkeys((APP, DATA)):          # ext40: code én gegevens (AIV_DATA)
                    for root, dirs, files in os.walk(top):
                        dirs[:] = [d for d in dirs if not d.startswith(".bezig-") and not any(s.strip("/") == d for s in ("venv", "backups", "feeds", "__pycache__", "backup", "pcap"))]
                        for fn in files:
                            p = os.path.join(root, fn)
                            if p in gezien or os.path.abspath(p) == os.path.abspath(DB) or fn.startswith("verslag2.db") or ".bak" in fn \
                                    or fn.endswith((".tmp", "-wal", "-shm", ".lock")) or (fn.endswith(".zip") and os.path.basename(root) == "export"):
                                continue
                            gezien.add(p)
                            if fn.endswith(".db"):                   # ext40: een consistente kopie i.p.v. het levende bestand
                                k = os.path.join(tmp, "db-" + str(len(gezien)) + ".db")
                                try: _db_kopie(p, k)
                                except KopieFout as ex:
                                    if _eigen_db(p): raise       # de back-up is mislukt; de vorige blijft staan
                                    overgeslagen.append(f"{p}: {ex}"[:200])
                                    continue
                                voeg(k, p.lstrip("/")); os.remove(k)
                                continue
                            voeg(p)
                w = _werkdb()                                # WERK_DB buiten de gegevensmap
                if w not in map(os.path.abspath, gezien) and w != os.path.abspath(DB) and os.path.isfile(w):
                    k = os.path.join(tmp, "werk.db"); _db_kopie(w, k); voeg(k, w.lstrip("/")); os.remove(k)
                voeg(dbcopy, os.path.abspath(DB).lstrip("/")); voeg(os.path.join(tmp, "herstel.sh"), "herstel.sh"); voeg(os.path.join(tmp, "pakketten.txt"), "pakketten.txt")
                for p in EXTRA + sorted(x for g in EENHEDEN for x in glob.glob(g)):     # ext40: bestand per bestand (een onleesbare sleutel stopt de rest niet)
                    if os.path.isdir(p):
                        for root, dirs, files in os.walk(p):
                            for fn in sorted(files): voeg(os.path.join(root, fn))
                    elif os.path.lexists(p): voeg(p)
            os.chmod(arc, 0o600)
            if PASS:
                enc = arc + ".enc"
                subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-iter", "200000", "-salt", "-in", arc, "-out", enc, "-pass", "env:AIV_BK_PASS"],
                               check=True, env={**os.environ, "AIV_BK_PASS": PASS}, capture_output=True)
                os.remove(arc); arc = enc; klaar += ".enc"; os.chmod(arc, 0o600)
            os.replace(arc, klaar); arc = klaar       # pas nu telt hij als back-up
            shutil.copy(os.path.join(tmp, "herstel.sh"), os.path.join(DIR, "herstel.sh"))
        finally: shutil.rmtree(tmp, ignore_errors=True)
        for old in sorted(glob.glob(os.path.join(DIR, "aiverslag-*.tar.gz*")))[:-KEEP]: os.remove(old)
        res = {"bestand": arc, "grootte": os.path.getsize(arc), "kopie": "", "scp": "", "overgeslagen": overgeslagen[:20]}
        if COPY:
            try:
                os.makedirs(COPY, exist_ok=True)
                deel = os.path.join(COPY, ".deel-" + os.path.basename(arc))
                try: shutil.copy2(arc, deel); os.replace(deel, os.path.join(COPY, os.path.basename(arc)))
                finally:
                    if os.path.exists(deel): os.remove(deel)
                shutil.copy2(os.path.join(DIR, "herstel.sh"), COPY)
                for old in sorted(glob.glob(os.path.join(COPY, "aiverslag-*.tar.gz*")))[:-KEEP]: os.remove(old)
                res["kopie"] = "ok"
            except OSError as ex:
                res["kopie"] = f"mislukt: {ex}"[:150]
                if ex.errno == errno.EROFS: res["kopie_schrijfpad"] = True     # de sandbox van de dienst laat deze map (nog) niet toe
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
            return {"lijst": lijst(), "laatste": last, "map": DIR, "versleuteld": bool(PASS), "kopie": COPY, "scp": SCP, "houden": KEEP, "uur": UUR, "herstel": HERSTEL_PAD}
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
            if not L:
                c = collect.db()
                try: gelopen = float(collect.getmeta(c, "last_ok") or 0)
                finally: c.close()
                if not gelopen or ext19.nieuw():     # de back-up hoort bij de uurlijkse analyse, en die moet nog komen
                    return ext19.LATER, "nog geen back-up: de eerste komt bij de eerste analyse", ""
                return "fout", "nog geen enkele back-up", "Klik op 💾 Back-up → Nu maken."
            age = time.time() - L[0]["ts"]
            txt = f"laatste {time.strftime('%d/%m %H:%M', time.localtime(L[0]['ts']))} ({L[0]['grootte'] / 1e6:.1f} MB{', versleuteld' if L[0]['versleuteld'] else ''}), {len(L)} bewaard"
            txt += "; alleen lokaal (zelfde schijf!)" if not (COPY or SCP) else ""
            last = {}
            try:                                      # ext40: wat de dienstgebruiker niet kon lezen (bv. de TLS-sleutels)
                c = collect.db()
                try: last = json.loads(collect.getmeta(c, "backup_laatste") or "{}") or {}; ov = last.get("overgeslagen") or []
                finally: c.close()
            except Exception: ov = []
            if last.get("fout"):
                return "fout", txt + f". De laatste poging is mislukt: {last['fout']}", "journalctl -u aiverslag-run.service --since -26h | grep back-up"
            stuk = [f"{n}: {last[k]}" for k, n in (("kopie", "kopie"), ("scp", "scp")) if str(last.get(k) or "").startswith("mislukt")]
            if stuk and last.get("kopie_schrijfpad"):
                from kern.installatie import kopie_geweigerd
                nee = kopie_geweigerd(COPY)
                if nee:                              # 'schrijfpaden' slaat deze map over: een andere kiezen is de enige oplossing
                    return "fout", txt + ". De kopie naar een andere plek is mislukt (" + "; ".join(stuk) + ").", nee + " (bv. /mnt/nas/labsentry) in /etc/aiverslag.env."
            if stuk:
                return "fout", txt + ". De kopie naar een andere plek is mislukt (" + "; ".join(stuk) + ").", \
                    (f"De dienst mag niet schrijven in {COPY}. Draai: sudo {APP}/venv/bin/python -m kern.installatie schrijfpaden (in {APP}) en daarna: "
                     "sudo systemctl restart aiverslag-web" if last.get("kopie_schrijfpad") else
                     "Kijk na of de map of de server bereikbaar is en of de dienst er mag schrijven; daarna 💾 Back-up → Nu maken.")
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
            if (COPY or SCP) and not PASS:
                return "let op", txt + "; onversleuteld naar een andere plek gekopieerd", "Zet BACKUP_WACHTWOORD in /etc/aiverslag.env (en bewaar het apart): de back-up bevat je API-sleutels."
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
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# backup'})),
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
  body.append(el('div',{class:'blbl',textContent:'Terugzetten'}),el('div',{style:'font-size:12.5px;color:var(--muted,#999)'},'Op de server: ',el('code',{textContent:'bash '+j.herstel+' '+j.map+'/<bestand>'})));
}
const btn=el('button',{class:'btn alt',id:'bBk',textContent:'💾 Back-up',onclick:()=>{OV.classList.add('on');load();}});
const place=()=>{const a=$('bZelf')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,2200);
})();
"""
