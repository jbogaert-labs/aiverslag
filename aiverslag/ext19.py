# ext19: 🩺 Zelftest - controleert met 1 klik alle koppelingen en onderdelen van het AI-verslag
#  OPNsense (API, rechten per onderdeel, schrijf-key, gateways), CrowdSec (dienst, LAPI-sleutels, firewall-bouncer, blocklist),
#  Zenarmor (dienst, push vanaf de firewall, extra's), AI (Ollama, model in VRAM, GPU, optioneel snelheidstest),
#  analyse (timer, laatste run, duur, fouten per categorie), opslag (schijf, database), meldingen (push, certificaat),
#  CTI-budget en andere diensten (Proxmox, Zabbix, syslog).
#  Resultaat als lijst met ok / let op / fout / niet ingesteld + wat je moet doen. 'Kopieer als tekst' om door te sturen.
# Laden:  onderaan app.py (na ext18): import ext19; ext19.routes(app, guard)
import os, re, json, time, shutil, datetime, subprocess, threading, concurrent.futures as cf
from kern import getal_uit
from kern import tls as _tlsv
from kern.bronnen import opnsense as _opn  # de ene OPNsense-client
import requests

E = os.environ.get
OK, WARN, ERR, OFF = "ok", "let op", "fout", "niet ingesteld"
NVT, LATER = "niet van toepassing", "nog niet gebeurd"      # niet in gebruik op dit netwerk · komt vanzelf (een nieuwe installatie)
_CACHE = {"t": 0, "ai": None, "v": None}
_LOCK = threading.Lock()


def ago(ts):
    s = time.time() - float(ts)
    return f"{s / 60:.0f} min geleden" if s < 5400 else f"{s / 3600:.1f} u geleden" if s < 172800 else f"{s / 86400:.0f} dagen geleden"


def sh(cmd, t=5):
    try: return subprocess.run(cmd, capture_output=True, text=True, timeout=t).stdout.strip()
    except Exception: return ""


def opn(path, auth=None, t=8):
    return _opn.verzoek("GET", path, auth=auth, timeout=t)


def rows(j):
    if isinstance(j, list): return j
    if isinstance(j, dict):
        for k in ("rows", "items", "data", "details"):
            if isinstance(j.get(k), list): return j[k]
    return []


def ollama_lokaal():
    """Draait Ollama op deze machine (OLLAMA wijst naar localhost)?"""
    from urllib.parse import urlsplit
    h = (urlsplit(E("OLLAMA", "http://127.0.0.1:11434")).hostname or "").lower()
    return h in ("localhost", "::1") or h.startswith("127.")


def nieuw(uren=3):
    """Is dit een installatie van minder dan zoveel uur oud? Dan is 'nog nooit gebeurd' geen fout. De databank is het oudste bestand."""
    try: return time.time() - min(os.stat(p).st_ctime for p in ("/etc/aiverslag.env", os.path.dirname(os.path.abspath(__file__)))
                                  if os.path.exists(p)) < uren * 3600
    except (OSError, ValueError): return False


# ---------- OPNsense ----------
def t_opn():
    t0 = time.time(); r = opn("/api/core/firmware/status")
    ms = (time.time() - t0) * 1000
    if r.status_code == 401: return ERR, "API-sleutel geweigerd (401)", "Controleer OPN_KEY/OPN_SECRET in /etc/aiverslag.env."
    if r.status_code == 403: return WARN, f"bereikbaar ({ms:.0f} ms), maar geen recht op firmware-status", ""
    r.raise_for_status(); j = r.json()
    ver = j.get("product_version") or (j.get("product") or {}).get("product_version") or "?"
    upd = j.get("status_msg") or ""
    return (OK if ms < 3000 else WARN), f"OPNsense {ver}, antwoord in {ms:.0f} ms. {upd[:120]}", ""

RIGHTS = [("/api/diagnostics/firewall/log?limit=1", "Firewall-log", "Diagnostics: Firewall Log"),
          ("/api/unbound/overview/searchQueries", "DNS-querylog (Unbound)", "Reporting: Unbound DNS"),
          ("/api/kea/leases4/search", "DHCP-leases (Kea)", "Services: Kea DHCP"),
          ("/api/diagnostics/interface/getArp", "ARP-tabel", "Diagnostics: ARP Table"),
          ("/api/core/service/search", "Diensten", "Status: Services"),
          ("/api/routes/gateway/status", "Gateways", "Status: Gateways"),
          ("/api/diagnostics/activity/getActivity", "Processen (taakbeheer)", "Diagnostics: Activity"),
          ("/api/crowdsec/service/status", "CrowdSec-plugin", "Services: CrowdSec"),
          ("/api/firewall/alias/getTableSize", "pf-tabellen / aliassen", "Firewall: Alias: Edit"),
          ("/api/diagnostics/system/systemResources", "Systeembronnen", "Lobby: Dashboard / Diagnostics: System Activity")]

def t_rights():
    bad, okn = [], 0
    def one(x):
        try: return x, opn(x[0], t=10).status_code
        except Exception as ex: return x, "onbereikbaar" if "Connection" in repr(ex) else repr(ex)[:40]
    with cf.ThreadPoolExecutor(5) as ex:
        for (p, lab, priv), code in ex.map(one, RIGHTS):
            if code == 200: okn += 1
            elif code == 404 and "crowdsec" in p: pass            # de plugin is niet geïnstalleerd: geen ontbrekend recht
            else: bad.append(f"{lab}: {code} (recht '{priv}')")
    if not bad: return OK, f"alle {okn} gebruikte API-onderdelen bereikbaar", ""
    return (ERR if okn < len(RIGHTS) / 2 else WARN), "; ".join(bad), "System → Access → Users → API-gebruiker van LabSentry → Effective Privileges: de genoemde rechten toevoegen."

def t_wkey():
    k, s = E("OPN_WKEY", ""), E("OPN_WSECRET", "")
    if not (k and s): return OFF, "geen schrijf-key: Fix-knoppen (blokkeren, service starten) werken niet", "Optioneel: OPN_WKEY/OPN_WSECRET in /etc/aiverslag.env."
    r = opn("/api/core/firmware/status", auth=(k, s))
    return (OK, "schrijf-key geldig", "") if r.status_code in (200, 403) else (ERR, f"schrijf-key geweigerd (HTTP {r.status_code})", "Controleer OPN_WKEY/OPN_WSECRET.")

def t_gw():
    L = rows(opn("/api/routes/gateway/status").json())
    if not L: return WARN, "geen gateways gevonden", ""
    down = [f"{g.get('name')}: {g.get('status_translated') or g.get('status')}" for g in L if str(g.get("status", "")).lower() not in ("none", "online", "")]
    info = ", ".join((f"{g.get('name')} " + " ".join(str(g.get(k)) for k in ("delay", "loss") if g.get(k) and g.get(k) != "~")).strip()
                     + ("" if str(g.get("status", "")).lower() not in ("none", "online") else " online") for g in L)
    return (WARN if down else OK), ("Problemen: " + "; ".join(down) + ". " if down else "") + info, ""


# ---------- CrowdSec ----------
CS_WEG = (NVT, "de CrowdSec-plugin staat niet op de firewall", "")

def _cs_weg():
    return opn("/api/crowdsec/service/status").status_code == 404

def t_cs_svc():
    r = opn("/api/crowdsec/service/status")
    if r.status_code == 404: return CS_WEG
    j = r.json()
    st = str(j.get("status", "")).lower()
    return (OK, "CrowdSec-dienst draait", "") if st == "running" else (ERR, f"CrowdSec-dienst: {st or '?'}", "Services → CrowdSec → Overview, of op de firewall: service crowdsec start")

def t_cs_bouncer_key():
    url, key = E("CS_URL", "").rstrip("/"), E("CS_KEY", "")
    if not (url and key): return OFF, "CS_URL/CS_KEY niet ingesteld (blocklist-controle per IP werkt dan niet)", ""
    r = _tlsv.request(_tlsv.cs(True), "GET", url + "/v1/decisions", params={"ip": "127.0.0.1"}, headers={"X-Api-Key": key}, timeout=8)
    return (OK, f"bouncer-sleutel 'aiverslag-ro' geldig (LAPI {url})", "") if r.status_code == 200 else \
           (ERR, f"LAPI weigert de bouncer-sleutel (HTTP {r.status_code})", "Op de firewall: cscli bouncers add aiverslag-ro en de sleutel in CS_KEY zetten.")

def t_cs_machine():
    url, m, p = E("CS_URL", "").rstrip("/"), E("CS_MACHINE", ""), E("CS_PASSWORD", "")
    if not (url and m and p): return OFF, "CS_MACHINE/CS_PASSWORD niet ingesteld (alerts via LAPI)", ""
    r = _tlsv.request(_tlsv.cs(True), "POST", url + "/v1/watchers/login", json={"machine_id": m, "password": p}, timeout=8)
    return (OK, f"machine '{m}' kan inloggen", "") if r.status_code == 200 else \
           (ERR, f"machine-login geweigerd (HTTP {r.status_code})", "Op de firewall: cscli machines list; desnoods cscli machines add aiverslag --password ... opnieuw.")

def t_cs_bouncer():
    if _cs_weg(): return CS_WEG
    L = rows(opn("/api/crowdsec/bouncers/search").json()) or rows(opn("/api/crowdsec/bouncers/get").json())
    fw = [b for b in L if "firewall" in json.dumps(b).lower()]
    if not fw: return WARN, "geen firewall-bouncer gevonden in de lijst", "Services → CrowdSec → Settings: 'Enable firewall bouncer'."
    out, worst = [], OK
    for b in fw:
        last = next((v for k, v in b.items() if "pull" in str(k).lower() and v and not str(v).startswith("0001")), None) or \
               next((v for k, v in b.items() if re.search(r"updated|last|seen", str(k), re.I) and v and not str(v).startswith("0001")), None)
        if not last:
            try:
                import ext6; n = len(ext6.banned())
            except Exception: n = 0
            out.append(f"{b.get('name')}: tijd van laatste pull niet zichtbaar via de API, maar de pf-blocklist bevat {n} adressen"
                       + (" (bouncer vult de firewall dus)" if n > 1000 else ""))
            if n <= 1000: worst = max(worst, WARN, key=[OK, WARN, ERR].index)
            continue
        try:
            t = datetime.datetime.fromisoformat(str(last).replace("Z", "+00:00")).timestamp(); age = time.time() - t
            st = OK if age < 600 else WARN if age < 3600 else ERR
            out.append(f"{b.get('name')}: laatste pull {ago(t)}")
        except Exception: st = OK; out.append(f"{b.get('name')}: laatste pull {last}")
        worst = max(worst, st, key=[OK, WARN, ERR].index)
    return worst, "; ".join(out), ("De bouncer haalt geen beslissingen meer op: op de firewall service crowdsec_firewall restart (en pkg upgrade crowdsec-firewall-bouncer)." if worst != OK else "")

def t_cs_bl():
    if _cs_weg(): return CS_WEG
    import ext6
    b = ext6.banned(); n = len(b) + len(getattr(b, "nets", ()) or ())
    if n >= 1000: return OK, f"{n} adressen/netten op de CrowdSec-blocklist", ""
    return (WARN if n else ERR), f"slechts {n} adressen op de blocklist", "Controleer de pf-tabellen crowdsec_blocklists en de firewall-bouncer."


# ---------- Zenarmor ----------
def _zen_aan():   # ext61: ZEN_AAN=0 = Zenarmor niet in gebruik: geen storing omdat er nooit een push komt
    return str(E("ZEN_AAN", "1")).strip().lower() not in ("0", "nee", "no", "false", "uit", "off")

ZEN_WEG = (NVT, "Zenarmor staat niet op de firewall", "")

def _zen_diensten():
    return [s for s in rows(opn("/api/core/service/search").json()) if re.search(r"zenarmor|sensei|eastpect", json.dumps(s), re.I)]

def t_zen_svc():
    if not _zen_aan(): return OFF, "Zenarmor staat uit (ZEN_AAN=0): niet nagekeken", ""
    z = _zen_diensten()
    if not z: return ZEN_WEG
    down = [str(s.get("id") or s.get("name")) for s in z if not int(float(s.get("running") or 0))]
    return (ERR, "draait niet: " + ", ".join(down), "Zenarmor → Dashboard: engine starten.") if down else (OK, f"{len(z)} Zenarmor-dienst(en) actief", "")

def t_zen_push():
    if not _zen_aan(): return OFF, "Zenarmor staat uit (ZEN_AAN=0): niet nagekeken", ""
    import ext5
    ps = ext5.pushes(48)
    if not ps and not _zen_diensten(): return ZEN_WEG
    if not ps: return ERR, "nog nooit (of >48 u) een Zenarmor-push ontvangen", "Op de firewall: python3 /usr/local/sbin/zen_push.py en de cron-taak controleren."
    last = max(t for t, _ in ps); age = time.time() - last; p = max(ps, key=lambda x: x[0])[1]
    n = sum((p.get("meta") or {}).get("rows", {}).values()) if isinstance((p.get("meta") or {}).get("rows"), dict) else "?"
    st = OK if age < 1500 else WARN if age < 3600 else ERR
    return st, f"laatste push {ago(last)} ({n} rijen, {len(ps)} pushes in 48 u)", ("" if st == OK else "Cron-taak voor zen_push.py op de firewall controleren.")

def t_zen_x():
    if not _zen_aan(): return OFF, "Zenarmor staat uit (ZEN_AAN=0): niet nagekeken", ""
    import ext5
    ps = ext5.pushes(2)
    if not ps and not _zen_diensten(): return ZEN_WEG
    if not ps: return WARN, "geen recente push om te controleren", ""
    x = max(ps, key=lambda t: t[0])[1].get("x")
    if not isinstance(x, dict): return OFF, "push bevat nog geen extra's (zen_extra.py niet actief)", "Op de firewall: sh zen_extra_install.sh"
    if x.get("err"): return WARN, "fouten op de firewall: " + "; ".join(x["err"])[:200], ""
    return OK, f"extra's actief: {len(x.get('beacon') or [])} regelmatige verbindingen, {len(x.get('inb') or [])} inkomende diensten, {len(x.get('phish') or [])} phishing", ""


# ---------- AI ----------
OLL = E("OLLAMA", "http://127.0.0.1:11434"); MODEL = E("MODEL", "qwen3.5:9b")

def t_ollama():
    tags = [m.get("name") for m in requests.get(OLL + "/api/tags", timeout=5).json().get("models", [])]
    if MODEL not in tags and not any(t.split(":")[0] == MODEL.split(":")[0] for t in tags):
        return ERR, f"model {MODEL} niet gevonden (wel: {', '.join(tags[:5]) or 'geen'})", f"ollama pull {MODEL}"
    ps = requests.get(OLL + "/api/ps", timeout=5).json().get("models", [])
    if not ps: return OK, f"Ollama werkt, {MODEL} aanwezig (nu niet geladen)", ""
    m = ps[0]; size, vram = m.get("size") or 0, m.get("size_vram") or 0
    if size and vram < size * 0.98:
        return WARN, f"{m.get('name')} staat maar voor {vram / size * 100:.0f}% in VRAM ({(size - vram) / 1e9:.1f} GB op de CPU: veel trager)", \
               "Kleinere context (LLM_CTX), q8_0-KV-cache, of andere GPU-gebruikers stoppen."
    return OK, f"{m.get('name')} volledig in VRAM ({vram / 1e9:.1f} GB)", ""

GPU_HOST = "Op de Proxmox-host: nvidia-smi en dmesg -T | grep -iE 'xid|nvrm'; herstart de host als de kaart weg is, daarna systemctl restart ollama."

def t_gpu():
    # ext55: nvidia-smi kan na een GPU-fout blijven hangen (ook voorbij een subprocess-timeout): in een daemonthread, hoogstens 5 s;
    # "geen nvidia-smi" is iets anders dan "geen GPU", en "No devices were found" is een nette fout (vroeger een IndexError)
    if not ollama_lokaal():
        return NVT, "Ollama draait op een andere machine", ""
    if not shutil.which("nvidia-smi") and not os.path.exists("/proc/driver/nvidia"):
        return NVT, "geen NVIDIA-kaart gevonden: een lokaal model rekent dan op de processor of een andere kaart", ""
    if not shutil.which("nvidia-smi"):
        return ERR, "geen nvidia-smi gevonden (de NVIDIA-driver is niet geïnstalleerd of niet in het PATH)", "De NVIDIA-driver (met nvidia-smi) installeren."
    uit = {}
    def loop():
        try:
            r = subprocess.run(["nvidia-smi", "--query-gpu=name,memory.used,memory.total,temperature.gpu,utilization.gpu", "--format=csv,noheader,nounits"],
                               capture_output=True, text=True, timeout=10)
            uit["o"], uit["e"] = (r.stdout or "").strip(), (r.stderr or "").strip()
        except Exception as ex: uit["e"] = repr(ex)
    th = threading.Thread(target=loop, name="ext19-gpu", daemon=True); th.start(); th.join(5)
    if th.is_alive(): return ERR, "nvidia-smi antwoordt niet binnen 5 s (de GPU hangt?)", GPU_HOST
    o = uit.get("o") or ""
    if "No devices were found" in (o + " " + (uit.get("e") or "")):
        return ERR, "nvidia-smi: No devices were found (de container ziet geen GPU)", GPU_HOST
    if not o: return ERR, "nvidia-smi geeft niets terug (driver?)", "nvidia-smi handmatig testen; na een kernel-update de driver herinstalleren."
    p = [x.strip() for x in o.splitlines()[0].split(",")]
    if len(p) < 5: return ERR, f"nvidia-smi gaf onverwachte uitvoer: {o.splitlines()[0][:120]}", "nvidia-smi handmatig testen."
    t = float(p[3]) if p[3].replace(".", "").isdigit() else 0
    return (WARN if t >= 85 else OK), f"{p[0]}: {p[1]}/{p[2]} MiB, {p[3]} °C, {p[4]}% belast", ("GPU wordt heet: koeling/stof controleren." if t >= 85 else "")

def t_ai_speed():
    t0 = time.time()
    j = requests.post(OLL + "/api/generate", json={"model": MODEL, "prompt": "Antwoord met precies: ok", "stream": False, "think": False, "keep_alive": os.environ.get("LLM_KEEP", "65m"),   # ext48: het model niet na 1 min uit het geheugen
                                                     "options": {"num_predict": 24, "num_ctx": 2048}}, timeout=180).json()
    tot = time.time() - t0; ev, ed = j.get("eval_count") or 0, (j.get("eval_duration") or 1) / 1e9; ld = (j.get("load_duration") or 0) / 1e9
    tps = ev / ed if ed else 0
    return (OK if tps >= 12 else WARN), f"{tps:.1f} tokens/s genereren, model laden {ld:.1f} s, totaal {tot:.1f} s", ("Trager dan verwacht: staat het model deels op de CPU?" if tps < 12 else "")


# ---------- analyse ----------
def _units_tip(bad):
    """Wat te doen aan de stille diensten: starten, en Ollama installeren als het hier niet staat."""
    weg = "ollama.service" in bad and not shutil.which("ollama") and not shutil.which("ollama", path="/usr/local/bin:/usr/bin:/bin")
    aan = [u for u in bad if not (weg and u == "ollama.service")]
    tip = ["systemctl enable --now " + " ".join(aan)] if aan else []
    if weg: tip.append("Ollama staat niet op deze server: installeer het (https://ollama.com/download) of zet OLLAMA= op een andere server")
    return "; ".join(tip)

def t_units():
    if not shutil.which("systemctl"): return NVT, "geen systemd op deze machine", ""
    out, bad = [], []
    for u in ("aiverslag-run.timer", "aiverslag-web.service") + (("ollama.service",) if ollama_lokaal() else ()) + ("nginx.service",):
        s = sh(["systemctl", "is-active", u]) or "?"
        out.append(f"{u.split('.')[0]}: {s}")
        if s != "active" and not (u == "nginx.service" and s == "inactive"): bad.append(u)
    return (ERR if "aiverslag-run.timer" in bad else WARN if bad else OK), ", ".join(out), _units_tip(bad)

def t_lastrun():
    import collect
    c = collect.db()
    try:
        last = float(collect.getmeta(c, "last_ok") or 0); gat = [collect.getmeta(c, k) for k in ("log_gat", "log_vol")]
        try:
            from kern import run as krun; running = krun.bezig(collect.getmeta(c, "running"))    # ext40: tijdstip met verval
        except ImportError: running = collect.getmeta(c, "running") == "1"
        try: tij = json.loads(collect.getmeta(c, "tijden") or "{}")
        except Exception: tij = {}
    finally: c.close()
    if not last and not (E("OPN_KEY") and E("OPN_SECRET")): return OFF, "nog geen analyse: eerst OPNsense koppelen", ""
    if not last and (nieuw() or running): return LATER, "nog geen analyse: de eerste komt na het volgende volle uur, of start ze met 'Nu analyseren'", ""
    if not last: return ERR, "nog nooit een geslaagde analyse", "journalctl -u aiverslag-run.service -n 50"
    age = time.time() - last; dur = (tij.get("fasen") or {}).get("totaal")
    st = OK if age < 5400 else WARN if age < 3 * 3600 else ERR
    txt = f"laatste geslaagde analyse {ago(last)}" + (f", duurde {dur / 60:.1f} min" if dur else "") + (" · er loopt nu een analyse" if running else "")
    from kern import runtijd                                  # ext50: waarschuwen boven het plafond (RUN_MAX_MIN), niet 1,5x het doel
    if dur and dur > (runtijd.max_s() or runtijd.doel_s() * 1.5) + 60 and st == OK: st = WARN; txt += " (langer dan het plafond RUN_MAX_MIN)"
    gemist = ""
    for g, instelling in zip(gat, ("RUN_INHAAL_U", "LOG_LIMIT")):
        try: g = json.loads(g or "{}")
        except ValueError: g = {}
        if time.time() - (g.get("ts") or 0) < 86400:
            st = WARN if st == OK else st
            gemist += (" " if gemist else ". ") + f"Na een stilstand is {max(1, round((g['tot'] - g['van']) / 3600))} uur firewall-log niet beoordeeld ({instelling})."
    slow = tij.get("traagst") or []
    if slow: txt += ". Traagst: " + ", ".join(f"{k} {v}s" for k, v in slow)
    txt += gemist
    return st, txt, ("" if st == OK else "journalctl -u aiverslag-run.service --since -3h | grep -E 'fasetijden|Traceback|Error'")

def t_caterr():
    import collect
    c = collect.db()
    try: L = c.execute("SELECT * FROM status").fetchall()
    finally: c.close()
    errs = []; L = [r for r in L if dict(r).get("cat", list(dict(r).values())[0]) in collect.CATS]
    for r in L:
        d = dict(r); err = str(d.get("err") or d.get("fout") or list(d.values())[-1] or "")
        if err.strip(): errs.append(f"{d.get('cat') or list(d.values())[0]}: {err[:110]}")
    return (OK, f"geen fouten in {len(L)} categorieën bij de laatste run", "") if not errs else \
           (WARN, f"{len(errs)} categorie(ën) met fouten: " + " | ".join(errs[:6]), "Meestal een ontbrekend API-recht of een dienst die niet antwoordt; zie ook 'API-rechten'.")


# ---------- opslag ----------
def t_disk():
    u = shutil.disk_usage("/opt/aiverslag"); free = u.free / u.total * 100
    return (OK if free >= 10 else WARN if free >= 5 else ERR), f"{u.free / 1e9:.1f} GB vrij ({free:.0f}%)", ("Ruim logs/oude back-ups op (journalctl --vacuum-time=14d)." if free < 10 else "")

def t_db():
    import collect
    p = E("DB", "/opt/aiverslag/verslag2.db"); size = os.path.getsize(p) / 1e6 if os.path.exists(p) else 0
    wal = os.path.getsize(p + "-wal") / 1e6 if os.path.exists(p + "-wal") else 0
    c = collect.db()
    try: q = c.execute("PRAGMA quick_check").fetchone()[0]
    finally: c.close()
    return (OK if q == "ok" and size < 2000 else WARN if q == "ok" else ERR), f"database {size:.0f} MB (+{wal:.0f} MB WAL), integriteit: {q}", \
           ("" if q == "ok" else "Stop de diensten en maak een kopie; sqlite3 verslag2.db '.recover' > herstel.sql")


# ---------- meldingen ----------
def t_push():
    try: import pywebpush  # noqa
    except ImportError: return OFF, "pywebpush niet geïnstalleerd (alleen popup in de pagina)", "venv/bin/pip install pywebpush"
    import ext17, collect
    c = collect.db()
    try:
        ext17.ensure(c); subs = c.execute("SELECT naam, last_ok, fails FROM push_subs").fetchall(); lvl = ext17.cfg(c)["level"]
    finally: c.close()
    if not subs: return WARN, f"niveau '{lvl}', maar geen enkel toestel ingeschreven", "🔔 Meldingen → Status → Push aanzetten op dit toestel."
    bad = [s["naam"] for s in subs if (s["fails"] or 0) >= 3]
    return (WARN if bad or lvl == "uit" else OK), f"niveau '{lvl}', {len(subs)} toestel(len)" + (f"; problemen: {', '.join(bad)}" if bad else ""), ""

def t_cert():
    p = "/etc/ssl/aiverslag/server.crt"
    if not os.path.exists(p): return OFF, "geen eigen https-certificaat (https_setup.sh)", ""
    from cryptography import x509
    crt = x509.load_pem_x509_certificate(open(p, "rb").read())
    end = getattr(crt, "not_valid_after_utc", None) or crt.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    days = (end - datetime.datetime.now(datetime.timezone.utc)).days
    return (OK if days > 30 else WARN if days > 0 else ERR), f"servercertificaat geldig tot {end:%d/%m/%Y} ({days} dagen)", ("sudo systemctl start aiverslag-tls-backup.service (vernieuwt het certificaat met dezelfde CA en dezelfde namen)" if days <= 30 else "")

def t_notify_ext():
    ch = [n for n, ok in (("ntfy", E("NTFY_URL")), ("Telegram", E("TG_TOKEN") and E("TG_CHAT")), ("webhook", E("WEBHOOK_URL"))) if ok]
    return (OK, "ook via " + ", ".join(ch), "") if ch else (OFF, "geen ntfy/Telegram/webhook (enkel webpush)", "")

def t_cti():
    key = E("CS_CTI_KEY", "")
    if not key: return OFF, "geen CrowdSec CTI-sleutel", ""
    import collect
    m0 = datetime.datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0).timestamp()
    c = collect.db()
    try: n = c.execute("SELECT COUNT(*) FROM cti_log WHERE http IS NOT NULL AND ts>=?", (m0,)).fetchone()[0]
    except Exception: n = 0
    finally: c.close()
    mx = getal_uit("CTI_MONTH_MAX", 100)
    return (OK if n < mx * 0.9 else WARN), f"{n} van {mx} opzoekingen deze maand gebruikt", ""


# ---------- andere diensten ----------
def t_pve():
    url, tok = E("PVE_URL", "").rstrip("/"), E("PVE_TOKEN", "")
    if not (url and tok): return OFF, "Proxmox niet gekoppeld", ""
    h = {"Authorization": f"PVEAPIToken={tok}"}
    try: v = _tlsv.request(_tlsv.pve(), "GET", url + "/api2/json/version", headers=h, timeout=8)
    except requests.exceptions.Timeout: return ERR, f"{url} antwoordt niet binnen 8 s", "Is de Proxmox-host overbelast of klopt PVE_URL niet?"
    if v.status_code != 200: return ERR, f"Proxmox-API weigert (HTTP {v.status_code})", "PVE_TOKEN controleren."
    res = _tlsv.request(_tlsv.pve(), "GET", url + "/api2/json/cluster/resources", headers=h, timeout=8).json().get("data") or []
    nodes = [r for r in res if r.get("type") == "node"]; vms = [r for r in res if r.get("type") in ("qemu", "lxc")]
    on = [n for n in nodes if n.get("status") == "online"]
    slow = []
    def slc(n):
        try: return _tlsv.request(_tlsv.pve(), "GET", f"{url}/api2/json/nodes/{n}/syslog?limit=1", headers=h, timeout=6).status_code
        except requests.exceptions.Timeout: slow.append(n); return 0
        except Exception: return 0
    codes = [slc(n.get("node")) for n in on[:6]]
    sl = 403 if 403 in codes else 200
    probs = []
    if not vms: probs.append("ziet 0 VM's/containers (recht VM.Audit)")
    if sl == 403: probs.append("geen syslog-recht (Sys.Syslog)")
    off = [n.get("node") for n in nodes if n.get("status") != "online"]
    if off: probs.append("offline: " + ", ".join(off))
    if slow: probs.append("syslog antwoordt niet (time-out) op: " + ", ".join(slow) + " (wordt nu 2 u overgeslagen in de analyse)")
    txt = f"Proxmox {v.json().get('data', {}).get('version', '?')}: {len(on)}/{len(nodes)} nodes online, {len(vms)} VM's/containers"
    return (WARN if probs else OK), txt + ("; " + "; ".join(probs) if probs else ""), \
           ("Op Proxmox: pveum role add AIverslag --privs \"Sys.Audit,Sys.Syslog,VM.Audit,Datastore.Audit\" en pveum acl modify / --roles AIverslag --tokens '<token-id>'" if probs else "")

def t_zbx():
    url = E("ZBX_URL", "")
    if not url: return OFF, "Zabbix niet gekoppeld", ""
    j = _tlsv.request(_tlsv.zbx(), "POST", url, json={"jsonrpc": "2.0", "method": "apiinfo.version", "params": {}, "id": 1}, timeout=8).json()
    return (OK, f"Zabbix {j.get('result')}", "") if j.get("result") else (ERR, f"Zabbix antwoordt niet goed: {str(j)[:100]}", "")

def t_syslog():
    import glob
    d = E("SYSLOG_DIR", "/var/log/remote")
    fs = glob.glob(os.path.join(d, "*.log"))
    if not fs: return OFF, f"geen syslog-bestanden in {d}", ""
    new = max(os.path.getmtime(f) for f in fs); stale = [os.path.basename(f) for f in fs if time.time() - os.path.getmtime(f) > 86400]
    return (WARN if time.time() - new > 3600 or stale else OK), f"{len(fs)} toestellen, laatste regel {ago(new)}" + (f"; >24 u stil: {', '.join(stale[:5])}" if stale else ""), ""

# 1.8.4: webtoegang (AV-03/04/05/10) en de TLS-controle van de uitgaande API's (AV-08)
def t_web_toegang():
    from kern import web as kw
    login = kw.login_aan()
    modus = kw.wan_modus()
    onbekend = sorted((kw._S.get("onbekende_proxy") or {}))
    zonder = sorted((kw._S.get("proxy_zonder_klant") or {}))
    delen = [("met weblogin" if login else "zonder weblogin") + f", van buitenaf: {modus}"]
    if onbekend:
        delen.append("doorgestuurd door niet-aangegeven proxy: " + ", ".join(onbekend[:3]))
    if not login and modus == "open":
        return ERR, delen[0], "Zonder weblogin mag iedereen van buitenaf alles: zet WEB_USER/WEB_PASS of WEB_WAN=app."
    if onbekend:
        return WARN, "; ".join(delen), "Is dit je reverse proxy (NPM, Traefik)? Zet het adres in WEB_PROXY_IPS; anders telt al dat verkeer als buiten."
    if zonder:
        return WARN, delen[0] + "; proxy geeft de bezoeker niet door: " + ", ".join(zonder[:3]), \
            "Laat de proxy X-Forwarded-For meesturen, in elke location (docs/reverse-proxy.md); tot dan telt dat verkeer als buiten."
    if (E("WEB_PASS") or "") and len(E("WEB_PASS") or "") < 12:
        return WARN, delen[0] + "; WEB_PASS is korter dan 12 tekens", "Gebruik een lang willekeurig wachtwoord (de installer maakt er een van 24 tekens)."
    if not login and modus == "lezen":
        return WARN, delen[0], "Zonder weblogin kan iedereen van buitenaf het verslag lezen: zet WEB_USER/WEB_PASS of WEB_WAN=app."
    if (E("WEB_PROXY_IPS") or "").strip() and not (E("WEB_AUTHENTIK_GEHEIM") or "") and (E("WEB_AUTHENTIK", "1") != "0"):
        return WARN, delen[0] + "; Authentik-kop zonder proxygeheim", "Zet WEB_AUTHENTIK_GEHEIM en laat de proxy het meesturen (docs/reverse-proxy.md)."
    if not login:
        return WARN, delen[0], "Iedereen op je netwerk die deze server bereikt, kan LabSentry openen: zet WEB_USER en WEB_PASS in /etc/aiverslag.env en herstart aiverslag-web."
    return OK, delen[0], ""

def t_api_tls():
    adres = {"OPNsense": "OPN_URL", "Proxmox": "PVE_URL", "Zabbix": "ZBX_URL", "CrowdSec": "CS_URL", "Maltrail": "MALTRAIL_URL"}
    uit, tips, zet, st = [], [], [], OK
    for bron, naam, waarde, ok, uitleg in _tlsv.stand():
        url = E(adres[bron], "")
        if not url or (bron == "OPNsense" and not (E("OPN_KEY") and E("OPN_SECRET"))): continue
        if _tlsv.leesbaar(url):
            uit.append(f"{bron}: http, niet versleuteld")
            if bron == "OPNsense":
                st = ERR; tips.append("Zet OPN_URL op https://: nu gaan de API-sleutels leesbaar over het netwerk.")
            elif st == OK: st = WARN
            continue
        if not url.lower().startswith("https://"): continue            # http naar deze machine zelf
        fp = vertrouwd = None
        if waarde == "0" or _tlsv.pin(waarde):
            try: fp, vertrouwd = _tlsv.aangeboden(url, 4)
            except (OSError, ValueError): pass                          # niet bereikbaar: dat zeggen de andere controles
        if bron == "CrowdSec" and not E(naam): uitleg = "controle niet ingesteld (de analyse controleert, Inzicht niet)"
        if waarde != "0" and not ok:
            st = ERR; tips.append(f"De waarde van {naam} klopt niet: verbindingen falen.")
        elif waarde == "0":
            if st == OK: st = WARN
            zet.append(f"{naam}={'1' if vertrouwd else fp or 'sha256:…'}")
        elif fp and fp != waarde:
            st = ERR; uitleg = f"ander certificaat dan de vingerafdruk (nu {fp})"
            tips.append(f"Heb je het certificaat vernieuwd? Zet dan {naam}={fp}. Zo niet, zoek eerst uit wie er antwoordt.")
        uit.append(f"{bron}: {uitleg}")
    if zet: tips.append("Vergelijk de vingerafdruk met het certificaat op dat toestel (OPNsense: System › Trust › Certificates) en zet in "
                        "/etc/aiverslag.env: " + " ".join(zet))
    return (st, "; ".join(uit), " ".join(tips)) if uit else (OFF, "geen API's ingesteld", "")


def t_eigen_ca():
    """1.8.6 (AV-09): een CA van vóór 1.8.4 mag voor elke naam een certificaat maken; een nieuwe alleen voor de eigen namen."""
    pad = E("CA_FILE", "/etc/ssl/aiverslag/ca.crt")
    if not os.path.exists(pad): return OFF, "geen eigen CA op deze server", ""
    from cryptography import x509
    with open(pad, "rb") as f: ca = x509.load_pem_x509_certificate(f.read())
    tot = ca.not_valid_after_utc.strftime("%d/%m/%Y")
    try: ca.extensions.get_extension_for_class(x509.NameConstraints)
    except x509.ExtensionNotFound:
        return WARN, f"eigen CA zonder beperking op namen, geldig tot {tot}", \
            "Maak een nieuwe: verplaats /etc/ssl/aiverslag/ca.key en ca.crt naar een veilige plek, draai https_setup.sh opnieuw en installeer de nieuwe CA op je toestellen."
    return OK, f"eigen CA alleen geldig voor de eigen namen en privé-adressen, tot {tot}", ""


CHECKS = [("OPNsense", "API bereikbaar", t_opn), ("OPNsense", "API-rechten", t_rights), ("OPNsense", "Schrijf-key (Fix-knoppen)", t_wkey),
          ("OPNsense", "Gateways", t_gw),
          ("CrowdSec", "Dienst", t_cs_svc), ("CrowdSec", "LAPI bouncer-sleutel", t_cs_bouncer_key), ("CrowdSec", "LAPI machine-login", t_cs_machine),
          ("CrowdSec", "Firewall-bouncer", t_cs_bouncer), ("CrowdSec", "Blocklist", t_cs_bl),
          ("Zenarmor", "Dienst", t_zen_svc), ("Zenarmor", "Push vanaf de firewall", t_zen_push), ("Zenarmor", "Extra's (zen_extra.py)", t_zen_x),
          ("AI", "Ollama en model", t_ollama), ("AI", "GPU", t_gpu),
          ("Analyse", "Diensten en timer", t_units), ("Analyse", "Laatste run", t_lastrun), ("Analyse", "Fouten per categorie", t_caterr),
          ("Opslag", "Schijfruimte", t_disk), ("Opslag", "Database", t_db),
          ("Meldingen", "Pushmeldingen", t_push), ("Meldingen", "HTTPS-certificaat", t_cert), ("Meldingen", "Andere kanalen", t_notify_ext),
          ("Extra", "CrowdSec CTI", t_cti), ("Extra", "Proxmox", t_pve), ("Extra", "Zabbix", t_zbx), ("Extra", "Syslog van andere toestellen", t_syslog),
          ("Beveiliging", "Webtoegang", t_web_toegang), ("Beveiliging", "TLS-controle API's", t_api_tls),
          ("Beveiliging", "Eigen CA", t_eigen_ca)]


def run(ai=False):
    L = CHECKS + ([("AI", "Snelheidstest", t_ai_speed)] if ai else [])
    opn = bool(E("OPN_KEY") and E("OPN_SECRET"))
    def one(x):
        g, n, fn = x; t0 = time.time()
        if not opn and g in ("OPNsense", "CrowdSec", "Zenarmor"):   # zonder API-sleutel: meteen, niet wachten op het voorbeeldadres
            return {"groep": g, "naam": n, "status": OFF, "detail": "OPNsense niet ingesteld",
                    "tip": "Vul OPN_URL, OPN_KEY en OPN_SECRET in /etc/aiverslag.env in en herstart aiverslag-web.", "ms": 0}
        try: st, det, tip = fn()
        except requests.exceptions.SSLError as ex:                  # een SSLError is ook een ConnectionError: deze eerst
            st, det, tip = ERR, f"certificaat geweigerd: {ex}"[:220], "Is het certificaat van dat toestel vernieuwd? Zie 'TLS-controle API's' onderaan."
        except requests.exceptions.ConnectionError as ex:
            st, det, tip = ERR, "niet bereikbaar: " + (re.search(r"host='([^']+)', port=(\d+)", str(ex)) or re.search("(.*)", "?")).group(0)[:80], "Draait de dienst en klopt het adres in /etc/aiverslag.env?"
        except requests.exceptions.Timeout: st, det, tip = ERR, "geen antwoord binnen de tijd", ""
        except Exception as ex: st, det, tip = ERR, f"controle mislukt: {ex!r}"[:220], ""
        return {"groep": g, "naam": n, "status": st, "detail": det, "tip": tip, "ms": int((time.time() - t0) * 1000)}
    with cf.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(one, L))
    cnt = {s: sum(1 for r in res if r["status"] == s) for s in (OK, WARN, ERR, OFF, NVT, LATER)}
    return {"ts": int(time.time()), "aantal": cnt, "checks": res}


def routes(app, guard):
    from fastapi.responses import Response

    @app.get("/zelftest.js")
    def js(): return Response(ZJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    @app.get("/api/zelftest")
    def api(ai: int = 0):
        with _LOCK:
            if _CACHE["v"] and time.time() - _CACHE["t"] < 15 and _CACHE["ai"] == bool(ai): return _CACHE["v"]
        v = run(bool(ai))
        with _LOCK: _CACHE.update(t=time.time(), ai=bool(ai), v=v)
        return v


ZJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const css=`#zov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:5vh 12px;background:rgba(0,0,0,.6);overflow:auto}#zov.on{display:flex}
#zov .card{width:100%;max-width:880px}.zsum{display:flex;gap:14px;flex-wrap:wrap;margin:6px 0 10px;font-size:13px}
.zg{margin:14px 0 4px;color:var(--muted,#999);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase}
.zr{display:grid;grid-template-columns:18px 210px 1fr;gap:6px 10px;padding:8px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:13px;align-items:start}
.zr .d{color:var(--text,#ddd);word-break:break-word}.zr .tip{grid-column:3;color:var(--mid,#e6b56b);font-size:12px}
.zdot{width:10px;height:10px;border-radius:50%;margin-top:4px;background:#666}.zdot.ok{background:var(--ok,#8fd6a4)}.zdot.w{background:var(--mid,#e6b56b)}.zdot.e{background:var(--err,#e58b8b)}.zdot.o{background:#555;border:1px solid #888}
@media(max-width:640px){.zr{grid-template-columns:18px 1fr}.zr .d,.zr .tip{grid-column:2}}`;
document.head.append(el('style',{textContent:css}));
const DOT={'ok':'ok','let op':'w','fout':'e','niet ingesteld':'o'};
const OV=el('div',{id:'zov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const sum=el('div',{class:'zsum'}),list=el('div'),stat=el('span',{style:'font-size:12px;color:var(--muted,#999)'});
let last=null;
const run=async ai=>{stat.textContent=ai?'bezig, inclusief AI-snelheidstest (tot 1 min)…':'bezig…';list.style.opacity=.5;
  try{const r=await fetch('/api/zelftest?ai='+(ai?1:0),{cache:'no-store'});last=await r.json();draw();stat.textContent='klaar om '+new Date(last.ts*1000).toLocaleTimeString('nl-BE');}
  catch(e){stat.textContent='fout: '+e.message;}finally{list.style.opacity=1;}};
function draw(){
  sum.textContent='';const a=last.aantal;
  for(const[k,l]of[['ok','ok'],['let op','let op'],['fout','fout'],['niet ingesteld','niet ingesteld']])sum.append(el('span',null,el('span',{class:'zdot '+DOT[k],style:'display:inline-block;margin-right:6px'}),(a[k]||0)+' '+l));
  list.textContent='';let g='';
  const order={'fout':0,'let op':1,'ok':2,'niet ingesteld':3};
  const gi={};last.checks.forEach((c,i)=>{if(!(c.groep in gi))gi[c.groep]=i;});
  const L=[...last.checks].sort((x,y)=>gi[x.groep]-gi[y.groep]||order[x.status]-order[y.status]);
  for(const c of L){if(c.groep!==g){g=c.groep;list.append(el('div',{class:'zg',textContent:g}));}
    list.append(el('div',{class:'zr'},el('span',{class:'zdot '+(DOT[c.status]||''),title:c.status}),el('b',{textContent:c.naam,style:'font-weight:400;color:#fff'}),
      el('span',{class:'d',textContent:c.detail}),c.tip?el('span',{class:'tip',textContent:'→ '+c.tip}):null));}
}
const copy=()=>{if(!last)return;const t='Zelftest LabSentry '+new Date(last.ts*1000).toLocaleString('nl-BE')+'\n'+last.checks.map(c=>`[${c.status}] ${c.groep} / ${c.naam}: ${c.detail}${c.tip?' -> '+c.tip:''}`).join('\n');
  (navigator.clipboard?navigator.clipboard.writeText(t):Promise.reject()).then(()=>{stat.textContent='gekopieerd naar het klembord';},()=>{const ta=el('textarea',{value:t,style:'width:100%;height:200px'});list.prepend(ta);ta.select();});};
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# zelftest'})),
  el('div',{class:'body'},el('h1',{textContent:'🩺 Zelftest',style:'font-size:20px'}),
    el('p',{style:'color:var(--muted,#999);font-size:12.5px;margin:6px 0',textContent:'Controleert alle koppelingen en onderdelen van LabSentry. Problemen staan bovenaan elke groep met wat je moet doen.'}),
    sum,list,el('div',{class:'row',style:'margin:16px 0 0;align-items:center'},el('button',{class:'btn',textContent:'Opnieuw',onclick:()=>run(false)}),
      el('button',{class:'btn alt',textContent:'Met AI-snelheidstest',onclick:()=>run(true)}),el('button',{class:'btn alt',textContent:'Kopieer als tekst',onclick:copy}),
      el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')}),stat))));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
const btn=el('button',{class:'btn alt',id:'bZelf',textContent:'🩺 Zelftest',onclick:()=>{OV.classList.add('on');run(false);}});
const place=()=>{const a=$('bTaak')||$('bPush')||$('bCs');if(a)a.after(btn);else if(!btn.isConnected){btn.style.cssText='position:fixed;right:14px;top:106px;z-index:60';document.body.append(btn);}};
place();setTimeout(()=>{const a=$('bTaak');if(a&&btn.previousSibling!==a)a.after(btn);},1600);
})();
"""
