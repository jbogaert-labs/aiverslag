# ext32: ✨ optimalisatie over het hele project (laatste laag, laadt na ext31)
#
#  Minder ruis, betere patroonherkenning
#   - logregels met wisselende ID's/hex/nummers (configd "[tranco allow]", ...) worden 1 item i.p.v. 1 per ID;
#     de bijhorende "returned exit status"-regel wordt erin opgenomen
#   - losse SSH-loginfouten worden opgenomen in het samenvattende item "N mislukte aanmeldpogingen"
#   - "no active session, user not found" (verlopen GUI-sessie) = 1 item, laag, zonder AI
#   - syslog van andere toestellen: per toestel + proces gegroepeerd (1 oorzaak = 1 item, niet 4)
#   - correlatie "IP duikt op in meerdere bronnen" verdwijnt als er al een "Risico-apparaat"-item voor dat IP is
#   - P2P/BitTorrent-patroon: een toestel dat veel verschillende blocklist-IP's raakt zonder treffer op een
#     malware/C2-lijst krijgt hooguit 'midden' met uitleg
#   - eigen diensten: regelmatige verbindingen naar dezelfde poort als je eigen port-forward (bv. RustDesk 21115-21119)
#     = laag, geen jacht en geen CTI-opzoeking meer
#   - firewall-wijzigingen door het AI-verslag zelf (zenarmor reportingData) tellen niet mee; andere wijzigingen
#     door de API-gebruiker van het AI-verslag zijn 'laag'
#   - ernst-kalibratie in elke AI-prompt + controle achteraf: zegt de uitleg zelf "onschuldig", dan geen 'hoog'
#   - verouderde items (24 u niet meer gezien, hoog 72 u) verdwijnen automatisch uit het verslag
#  Fixes
#   - WAN-IP: het echte host-adres i.p.v. het netwerkadres (78.22.248.0) -> Shodan en CTI kloppen weer
#   - port-forwards: alleen echte WAN-forwards, niet de automatische captive-portal- of anti-lockout-regels
#  Sneller
#   - Ollama-snelheid per model gemeten (tokens/s, laadtijd, herladingen); is het kleine model niet echt sneller,
#     dan zet ext32 het automatisch uit (geen modelwissels meer = prompt-cache blijft warm)
#   - minder items = minder AI-werk per run
#  Klaar voor een Android-app
#   - 📱 App: toestel koppelen met een QR-code (eenmalige code, 15 min geldig) -> sleutel als cookie of Bearer-token
#   - /api/app/ping (zonder login): naam, versie, vingerafdruk van je CA; /api/app/pair voor een eigen app;
#     CORS voor app-origins (APP_ORIGINS)
#
#  Instellen in /etc/aiverslag.env (optioneel):
#    STALE_H=24  STALE_HOOG_H=72         na hoeveel uur een niet-meer-gezien item verdwijnt
#    OPN_API_USER=aiverslag               naam van de API-gebruiker(s) van het AI-verslag in OPNsense (prefix)
#    P2P_MIN=5                            vanaf zoveel verschillende blocklist-IP's = P2P-patroon
#    MODEL_KLEIN_FORCE=1                  klein model nooit automatisch uitzetten
#    APP_ORIGINS=   (leeg sinds ext40; vroeger capacitor://localhost,https://localhost,http://localhost)
# Laden:  onderaan collect.py (na ext31): import ext32; ext32.install(sys.modules[__name__])
#         onderaan app.py (na ext31):     import ext32; ext32.routes(app, guard)
import os, re, sys, json, time, hashlib, secrets, socket, collections, ipaddress
from kern import getal_uit, komma_uit
import html as _html
import requests

E = os.environ.get
C = None
VERSIE = "1.0"
STALE_H = komma_uit("STALE_H", 24)
STALE_HOOG_H = komma_uit("STALE_HOOG_H", 72)
OWN_USER = E("OPN_API_USER", "aiverslag").strip().lower() or "aiverslag"
P2P_MIN = getal_uit("P2P_MIN", 5)
P2P_DEVS = {x.strip() for x in E("P2P_DEVS", "").split(",") if x.strip()}

def p2p_mem(c):
    try: m = json.loads(C.getmeta(c, "p2p_dev") or "{}")
    except Exception: m = {}
    return {k: v for k, v in m.items() if v > time.time() - 30 * 86400}

def p2p_save(c, m):
    try: C.setmeta(c, "p2p_dev", json.dumps(m)); c.commit()
    except Exception: pass
KLEIN_FORCE = E("MODEL_KLEIN_FORCE", "") == "1"
SKIP_STABIEL = E("ANALYSE_SKIP_STABIEL", "1") == "1"
ORIGINS = {x.strip().rstrip("/") for x in E("APP_ORIGINS", "").split(",") if x.strip()}   # ext40: geen CORS met credentials voor localhost meer (de app gebruikt geen CORS)
CA_FILE = E("CA_FILE", "/etc/ssl/aiverslag/ca.crt")
COOKIE_DAGEN = 30                                 # 1.8.4 (AV-14): was 400; verlengd bij elk gebruik
_QR = {}


def _qr_js():
    if "js" not in _QR:
        p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "vendor", "qrcode.min.js")
        try:
            with open(p, "rb") as f: _QR["js"] = f.read()
        except OSError:
            _QR["js"] = b"/* qrcode.min.js ontbreekt */"
    return _QR["js"]
RANK = {"laag": 0, "midden": 1, "hoog": 2}
IP4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?!\d)(?!\.\w)")
COMMON = {20, 21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3389, 8080, 8443}

# per run (in het analyseproces)
FORCE = {}            # (cat, key) -> (ernst, 'set'|'cap', reden)
OWN_DST = {}          # extern IP -> naam van de eigen dienst
STAT = collections.Counter()
LLM = collections.defaultdict(lambda: collections.Counter())
_LAST_MODEL = {"m": None}
_OWN = {"t": 0, "v": None}


# ---------- normaliseren van logregels ----------
IDRE = re.compile(r"(?<![\w#])[0-9a-fA-F#]{1,12}(?:-[0-9a-fA-F#]{1,12}){3,}(?![\w#])")            # uuid-achtig (ook na # voor cijfers)
HEXRE = re.compile(r"(?<![\w#])(?=[0-9a-fA-F#]*[#0-9])(?=[0-9a-fA-F#]*[a-fA-F])[0-9a-fA-F#]{8,}(?![\w#])")
NUMRE = re.compile(r"\d+")

def norm(t):
    t = IDRE.sub("<id>", t or ""); t = HEXRE.sub("<id>", t)
    t = NUMRE.sub("#", t)
    return re.sub(r"\s+", " ", t).strip()

def gkey(t):
    return re.sub(r"[\W_]+$", "", norm(t)[:60])

def has_id(t): return bool(IDRE.search(t or "") or HEXRE.search(t or ""))

def prefix(key):
    return key.rsplit(":", 1)[0] if ":" in key else "log"

def md(s): return hashlib.md5(s.encode()).hexdigest()[:10]

def cnt(x): return 1 if x.get("n") is None else x["n"]

def maxsev(L): return max((f.get("sev") or "laag" for f in L), key=lambda s: RANK.get(s, 0))

SSHFAIL = re.compile(r"(authentication error|could not authenticate|failed authentication|failed password|invalid user|authentication failure)", re.I)
SSHAGG = re.compile(r"mislukte aanmeldpoging", re.I)
ACTNF = re.compile(r"configd\.py: action (\S+) not found for user (\S+)", re.I)
GUISESS = re.compile(r"no active session, user not found", re.I)
CFGERR = re.compile(r"configd\.py: message <id> \[([^\]]+)\] returned (\w+)", re.I)
CFGEXIT = re.compile(r"configd\.py: \[<id>\] returned exit status", re.I)


def tidy_logs(cat, facts):
    """Groepeert logregels die alleen verschillen in ID's/nummers, SSH-fouten en verlopen GUI-sessies."""
    out, groups, ssh, gui = [], collections.OrderedDict(), [], []
    for f in facts:
        k, t = f.get("key", ""), f.get("titel", "")
        if k.startswith("ov:"): out.append(f); continue
        if GUISESS.search(t): gui.append(f); continue
        m = ACTNF.search(t)
        if m:
            nk = f"logq:cron-actie:{m.group(1)[:40]}"
            out.append(dict(f, key=nk, sev="laag", actie=f"System > Settings > Cron: verwijder of herstel de taak die '{m.group(1)}' aanroept.",
                            titel=f"Cron-taak roept niet-bestaande actie '{m.group(1)}' aan ({cnt(f)}x)",
                            feiten=C.clip(f"configd meldt 'action {m.group(1)} not found for user {m.group(2)}'. Dat is een geplande taak (cron) of script dat een "
                                          "configd-actie oproept die niet (meer) bestaat, bv. na het verwijderen of hernoemen van een plugin/script. Geen aanval: "
                                          "'nobody' is de gebruiker waaronder cron/configd zulke acties uitvoert. " + (f.get("feiten") or ""), 500)))
            FORCE[(cat, nk)] = ("laag", "set", "cron-taak naar onbekende actie"); STAT["samengevoegd"] += 1
            continue
        if SSHFAIL.search(t) and re.search(r"ssh", t, re.I) and not SSHAGG.search(t): ssh.append(f); continue
        if has_id(t): groups.setdefault(gkey(t), []).append(f); continue
        out.append(f)
    # configd: "message <id> [actie] returned Error" + "[<id>] returned exit status" = 1 gebeurtenis
    acts = [g for g in groups if CFGERR.search(g)]
    exits = [g for g in groups if CFGEXIT.search(g)]
    if acts and exits:
        for g in exits: groups[acts[0]] += [dict(x, n=0) for x in groups.pop(g)]
    for g, L in groups.items():
        f0 = L[0]
        if len(L) == 1 and not CFGERR.search(g):
            out.append(f0); continue
        n = sum(cnt(x) for x in L) or 1
        m = CFGERR.search(norm(f0["titel"]))
        titel = (f"[configd] actie '{m.group(1)}' mislukt ({n}x)" if m else f"{C.clip(norm(f0['titel']), 100)} ({n}x)")
        feiten = C.clip(f"{n} meldingen van dezelfde soort, alleen ID's/nummers verschillen ({len(L)} logregels samengevoegd). "
                        f"Voorbeeld: {f0.get('feiten') or f0['titel']}", 500)
        out.append(dict(f0, key=f"{prefix(f0['key'])}:g{md(g)}", titel=titel, feiten=feiten, n=n, sev=maxsev(L)))
        STAT["samengevoegd"] += len(L) - 1
    if ssh:
        agg = next((i for i, f in enumerate(out) if SSHAGG.search(f.get("titel", ""))), None)
        voorbeeld = "; ".join(dict.fromkeys(C.clip(norm(f["titel"]), 90) for f in ssh))
        if agg is not None:
            a = out[agg]
            out[agg] = dict(a, feiten=C.clip(f"{a.get('feiten') or ''} Bijhorende logregels: {voorbeeld}", 600))
        else:
            n = sum(cnt(f) for f in ssh)
            out.append(dict(ssh[0], key=f"{prefix(ssh[0]['key'])}:sshfail", titel=f"SSH: {n} mislukte aanmeldingen op de firewall",
                            feiten=C.clip(f"Logregels: {voorbeeld}. Komen ze van buiten (WAN) dan is dit een aanval; van binnen meestal een tikfout of een script met een oud wachtwoord.", 600),
                            n=n, sev=maxsev(ssh)))
        STAT["samengevoegd"] += len(ssh) if agg is not None else len(ssh) - 1
    if gui:
        pages = sorted({m.group(1) for f in gui for m in [re.search(r'called "([^"]+)', f["titel"])] if m})
        k = "logq:gui-sessie"
        out.append(C.F(k, "laag", f"Webinterface: verlopen sessie ({sum(cnt(f) for f in gui)}x)",
                       f"Een browsertab met de OPNsense-GUI vroeg nog pagina's op nadat de sessie verlopen was ({', '.join(pages[:5]) or '?'}). "
                       "Normaal na uitloggen of een time-out; geen aanval.", sum(cnt(f) for f in gui)))
        FORCE[(cat, k)] = ("laag", "set", "verlopen GUI-sessie")
        STAT["samengevoegd"] += len(gui) - 1
    return out


FAMILIES = (("cluster (corosync/pmxcfs)", re.compile(r"corosync|pmxcfs|pve-cluster|votequorum|quorum|CS_ERR_", re.I)),
            ("opslag (zfs/storage)", re.compile(r"\bzfs\b|rpool|zpool|could not activate storage", re.I)))

def tidy_syslog(cat, facts):
    """Syslog: per toestel + proces 1 item met de varianten erin (bv. zfs-pool weg -> 3 vervolgfouten)."""
    out, groups = [], collections.OrderedDict()
    for f in facts:
        k = f.get("key", "")
        if not k.startswith("sl:") or k.startswith("sl:login:"): out.append(f); continue
        m = re.match(r"\[([^\]]+)\]\s+([A-Za-z][\w.\-/]*)(.*)", f.get("titel", ""))
        if not m: out.append(f); continue
        host, proc, rest = m.group(1), re.sub(r"\[.*$", "", m.group(2)), m.group(3)
        if proc == "kernel":
            s = re.match(r":?\s*([A-Za-z][\w\-]*)", rest); proc = "kernel/" + (s.group(1) if s else "?")
        for fam, rx in FAMILIES:
            if rx.search(f.get("titel", "")): proc = fam; break
        groups.setdefault((host, proc), []).append(f)
    for (host, proc), L in groups.items():
        if len(L) == 1: out.append(L[0]); continue
        L = sorted(L, key=lambda x: -cnt(x)); n = sum(cnt(x) for x in L)
        first = re.sub(r"^\[[^\]]+\]\s*", "", L[0]["titel"])
        out.append(dict(L[0], key=f"sl:{host}:p{md(proc)}", titel=C.clip(f"[{host}] {first} (+{len(L) - 1} verwant, {n}x)", 120),
                        feiten=C.clip(f"{len(L)} soorten meldingen van {proc} op {host}, waarschijnlijk dezelfde oorzaak: " +
                                      " | ".join(f"{cnt(x)}x " + re.sub(r"^\[[^\]]+\]\s*", "", x["titel"]) for x in L[:5]), 600),
                        n=n, sev=maxsev(L)))
        STAT["samengevoegd"] += len(L) - 1
    return out


# ---------- eigen diensten: WAN-IP en port-forwards ----------
def wan_ips():
    ips = [x.strip() for x in E("WAN_IP", "").split(",") if x.strip()]
    if ips: return ips
    try:
        rows = C.rows_of(C.api("/api/interfaces/overview/interfacesInfo") or [])
    except Exception: rows = []
    for x in rows:
        if str(x.get("identifier")) != "wan": continue
        cand = []
        a4 = x.get("addr4") or x.get("ipv4_address") or ""
        if isinstance(a4, str): cand += IP4.findall(a4)
        for y in x.get("ipv4") or []:
            if isinstance(y, dict) and y.get("ipaddr"): cand.append((str(y["ipaddr"]), str(y.get("subnetbits") or "")))
        if not cand:                                 # laatste redmiddel: alles behalve netwerk/gateway/broadcast-velden
            for k, v in x.items():
                if re.search(r"network|subnet|gateway|broadcast|route", str(k), re.I): continue
                cand += IP4.findall(json.dumps(v))
        for ip, bits in cand:
            try:
                a = ipaddress.ip_address(ip)
                if not a.is_global: continue
                if bits:
                    n = ipaddress.ip_network(f"{ip}/{bits}", strict=False)
                    if n.prefixlen < 31 and a in (n.network_address, n.broadcast_address): continue
                ips.append(ip)
            except ValueError: pass
    return list(dict.fromkeys(ips))[:3]

AUTO = re.compile(r"captive portal|anti-?lockout|redirect to|automatic|automatisch", re.I)

class Poorten(dict):
    """poort -> omschrijving. Een breed bereik staat er maar met zijn eerste poorten in; 'in' en get() kennen het hele bereik."""
    def __init__(s):
        super().__init__()
        s.bereiken, s.onbekend = [], []         # onbekend: poortaliassen waarvan de inhoud niet te lezen was
    def _bereik(s, p): return next((d for a, b, d in s.bereiken if isinstance(p, int) and a <= p <= b), None)
    def __contains__(s, p): return dict.__contains__(s, p) or s._bereik(p) is not None
    def get(s, p, d=None): return dict.get(s, p) or s._bereik(p) or d

def poort_bereiken(v, aliassen=None, diep=0):
    """'80', '10000-20000', '80,443', 'https' of een poortalias → ([(van, tot)], [wat niet te lezen was])."""
    uit, onbekend = [], []
    for x in re.split(r"[,\s]+", str(v or "").strip()):
        if not x or x.lower() == "any": continue
        m = re.fullmatch(r"(\d{1,5})(?:[-:](\d{1,5}))?", x)
        if m: uit.append((int(m[1]), int(m[2] or m[1]))); continue
        inhoud = (aliassen or {}).get(x)
        if inhoud and diep < 5:
            u, o = poort_bereiken(inhoud, aliassen, diep + 1); uit += u; onbekend += o; continue
        try: p = socket.getservbyname(x.lower()); uit.append((p, p))
        except OSError: onbekend.append(x)
    return uit, onbekend

def _poortaliassen():
    try: rows = C.rows_of(C.api("/api/firewall/alias/searchItem", {"current": 1, "rowCount": 2000, "searchPhrase": ""}) or [])
    except Exception: return {}
    return {str(a.get("name")): str(a.get("content") or "").replace("\n", ",") for a in rows
            if str(a.get("type") or "").lower().startswith("port") and str(a.get("enabled", "1")) not in ("0", "false")}

def forwards():
    out = Poorten(); aliassen = None
    try: rows = C.rows_of(C.api("/api/firewall/d_nat/searchRule", {"current": 1, "rowCount": 500, "searchPhrase": ""}) or [])
    except Exception: rows = []
    for r in rows:
        if str(r.get("disabled", "0")) in ("1", "true"): continue
        desc = str(r.get("description") or r.get("descr") or "")
        if AUTO.search(desc): continue
        itf = str(r.get("interface") or r.get("interfacenot") or "")
        if itf and "wan" not in itf.lower(): continue
        for k in ("destination_port", "dstport", "destination.port", "local-port", "local_port"):
            if not r.get(k): continue
            v = re.sub(r"\s*([-:])\s*", r"\1", str(r[k]))
            if aliassen is None and re.search(r"[A-Za-z_]", v): aliassen = _poortaliassen()
            ber, onb = poort_bereiken(v, aliassen)
            for lo, hi in ber:
                naam = desc[:50] or "port-forward"
                for p in range(lo, min(hi, lo + 50) + 1): out.setdefault(p, naam)
                if hi > lo + 50: out.bereiken.append((lo, hi, naam))
            out.onbekend += onb
            break
    return out

def own(refresh=False):
    if not refresh and _OWN["v"] and time.time() - _OWN["t"] < 3600: return _OWN["v"]
    try: w = wan_ips()
    except Exception: w = []
    try: f = forwards()
    except Exception: f = {}
    _OWN.update(t=time.time(), v={"wan": w, "fwd": f})
    try:
        import ext8
        if w: ext8.WAN.update(w)
    except Exception: pass
    return _OWN["v"]

def svc(d):
    return re.sub(r"\s*\d[\d\s\-:/]*(?:udp|tcp)?\s*$", "", d or "", flags=re.I).strip() or d

def own_port(port):
    try: p = int(port)
    except (TypeError, ValueError): return None
    if p in COMMON or p < 1024: return None
    d = own()["fwd"].get(p)
    return svc(d) if d else None

def ranges(ports):
    ps = sorted(ports); out = []
    for p in ps:
        if out and p == out[-1][1] + 1: out[-1][1] = p
        else: out.append([p, p])
    return ", ".join(f"{a}" if a == b else f"{a}-{b}" for a, b in out)

def own_txt():
    o = own(); by = collections.defaultdict(list)
    for p, d in o["fwd"].items():
        if p not in COMMON and p >= 1024: by[svc(d)].append(p)
    s = ""
    if o["wan"]: s += f"Eigen publiek WAN-IP: {', '.join(o['wan'])} (verkeer daarheen is je eigen netwerk). "
    if by: s += "Eigen diensten via port-forward: " + "; ".join(f"{d} {ranges(ps)}" for d, ps in list(by.items())[:6]) + \
                ". Interne toestellen die naar dezelfde poorten op een extern IP verbinden, gebruiken meestal dezelfde software als client (relay/ID-server), geen malware. "
    return s


# ---------- kalibratie voor de AI ----------
KAL = ("ERNST-KALIBRATIE: 'hoog' alleen bij (1) een bevestigde dreiging die doorgelaten werd (malware/C2-lijst, binnengelaten aanval, "
       "nieuwe beheerder, beveiliging uitgeschakeld) of (2) uitval van een dienst die het netwerk nu nodig heeft. Verkeer dat firewall, CrowdSec of "
       "Zenarmor al tegenhoudt is bescherming die werkt: hooguit 'midden'. Concludeer je zelf dat iets onschuldig of normaal is, dan is de ernst 'laag'. "
       "Dezelfde logregel met andere ID's, PID's of tijden is 1 gebeurtenis. Een toestel dat veel verschillende blocklist-IP's raakt zonder treffer op "
       "een malware/C2-lijst is meestal P2P/BitTorrent. Syslog van andere toestellen: 'hoog' alleen bij een beveiligingsincident of uitval van een "
       "kritieke dienst; hardware- of driverfouten van 1 toestel zijn 'midden'. In samenvattingen: hoogstens 3 prioriteiten, eerst doorgelaten dreiging, "
       "dan uitval; noem niets wat je zelf onschuldig vond. Interfacefouten/drops zijn geen aanval. Een Proxmox-node of cluster (corosync) "
       "die uitvalt is 'midden' en nooit 'urgent' voor de firewall. 'Wordt geblokkeerd' betekent dat de firewall het verkeer TEGENHIELD: "
       "schrijf dan nooit 'doorgelaten'. ")

def kal_txt():
    try: return KAL + own_txt()
    except Exception: return KAL


# ---------- na de run: ernst afdwingen, consistentie, dubbels, veroudering ----------
BEN = re.compile(r"\b(onschuldig\w*|geen (?:aanwijzing\w*|teken\w*|bewijs|bedreiging\w*|dreiging\w*|malware|functionele impact|actie nodig)|"
                 r"niet (?:kwaadaardig|verdacht|per se \w+)|normaal (?:gedrag|beheer|verkeer)|vals(?:e)? alarm|false positive|verwacht gedrag)\b", re.I)
NEG = re.compile(r"\bniet (?:zo |per se |echt )?onschuldig|\bgeen (?:normaal|onschuldig)", re.I)
THREAT = re.compile(r"\b(bevestigd\w*|besmet\w*|doorgelaten naar|c2-lijst|malwarelijst|feodo|threatfox|urlhaus|ransomware|exfiltrat\w*)\b", re.I)
NOEVID = re.compile(r"geen (enkele )?(logregels|data|bewijs|meldingen|query|verbinding)|kan niet worden bevestigd|onvoldoende (data|bewijs)|niet te bevestigen", re.I)
CAPS = (   # (sleutel-prefix, titel-regex, uitleg-regex, max ernst, reden)
    ("sl:", None, None, "midden", "syslog van een ander toestel, geen firewall- of beveiligingsprobleem"),
    ("pve:node", None, None, "midden", "een Proxmox-node, niet de firewall"),
    (None, re.compile(r"^Fouten/drops op interface", re.I), None, "midden", "interfacefouten wijzen op kabel/switch/belasting, niet op een aanval"),
    (None, re.compile(r"^Verkenning:", re.I), NOEVID, "laag", "verkenning vond geen bewijs"),
    ("cslink:", None, None, "midden", "bekend P2P/BitTorrent-toestel; de firewall blokkeert die peers"),
)

def hoog_ips(c):
    out = set()
    for cat in C.CATS:
        if cat == "onderzoek": continue
        try:
            for r in c.execute(f"SELECT key, titel FROM f_{cat} WHERE status='open' AND severity='hoog'"):
                out.update(ip for ip, _ in IP4.findall(f"{r['key']} {r['titel']}"))
        except Exception: pass
    return out

SKIPK = ("ov:", "risico:", "hp:", "tl:", "q:", "vlan:", "dom:", "wan:", "cfg:", "cert:")

def postrun(c):
    now = time.time(); st = collections.Counter(); voorbeeld = []
    cats = list(C.CATS)
    # 1. ernst afdwingen die bij het verzamelen al vaststond
    for (cat, key), (sev, mode, why) in list(FORCE.items()):
        try: r = c.execute(f"SELECT id, severity FROM f_{cat} WHERE key=?", (key,)).fetchone()
        except Exception: continue
        if not r: continue
        cur = r["severity"] or "laag"
        if (mode == "set" and cur != sev) or (mode == "cap" and RANK.get(cur, 0) > RANK[sev]):
            c.execute(f"UPDATE f_{cat} SET severity=?, actie_nodig=CASE WHEN ?='laag' THEN 0 ELSE actie_nodig END WHERE id=?", (sev, sev, r["id"]))
            st["geforceerd"] += 1; voorbeeld.append(f"{cur}→{sev}: {key} ({why})")
    # 2. eigen diensten: jacht/CTI over die bestemmingen opruimen
    for dst in OWN_DST:
        for t, q in (("f_onderzoek", "key LIKE ?"), ("hypotheses", "key LIKE ?")):
            try: st["eigen_dienst"] += c.execute(f"DELETE FROM {t} WHERE {q}", (f"jacht:beacon:%:{dst}",)).rowcount
            except Exception: pass
        try: st["eigen_dienst"] += c.execute("DELETE FROM f_onderzoek WHERE titel LIKE ? AND status='open'", (f"CrowdSec CTI: {dst} %",)).rowcount
        except Exception: pass
    # 3. consistentie: uitleg zegt onschuldig -> geen hoog
    for cat in cats:
        try: rows = c.execute(f"SELECT id, key, severity, actie_nodig, uitleg FROM f_{cat} WHERE status='open' AND severity IN ('hoog','midden')").fetchall()
        except Exception: continue
        for r in rows:
            k = r["key"] or ""
            if k.startswith(SKIPK) or (cat, k) in FORCE: continue
            u = r["uitleg"] or ""
            if not BEN.search(u) or NEG.search(u) or THREAT.search(u): continue
            new = "midden" if r["severity"] == "hoog" else ("laag" if not r["actie_nodig"] else None)
            if not new: continue
            c.execute(f"UPDATE f_{cat} SET severity=? WHERE id=?", (new, r["id"])); st["gekalibreerd"] += 1
            voorbeeld.append(f"{r['severity']}→{new}: {C.clip(u, 70)}")
    # 3b. vaste grenzen: wat nooit 'hoog' is
    for cat in cats:
        try: rows = c.execute(f"SELECT id, key, titel, severity, uitleg FROM f_{cat} WHERE status='open' AND severity IN ('hoog','midden')").fetchall()
        except Exception: continue
        for r in rows:
            k, t, u = r["key"] or "", r["titel"] or "", r["uitleg"] or ""
            for kp, tr, ur, mx, why in CAPS:
                if (kp and not k.startswith(kp)) or (tr and not tr.search(t)) or (ur and not ur.search(u)): continue
                if kp == "sl:" and k.startswith("sl:login:"): continue
                if kp == "cslink:" and (k.startswith("cslink:in:") or not (k[7:] in p2p_mem(c) or k[7:] in P2P_DEVS)): continue
                if RANK.get(r["severity"], 0) > RANK[mx]:
                    note = f" (Ernst begrensd tot {mx}: {why}.)"
                    c.execute(f"UPDATE f_{cat} SET severity=?, uitleg=? WHERE id=?", (mx, u if note in u else u + note, r["id"]))
                    st["begrensd"] += 1; voorbeeld.append(f"{r['severity']}→{mx}: {C.clip(t, 60)} ({why})")
                break
    # 4. correlatie-dubbels: 'duikt op in meerdere bronnen' naast 'Risico-apparaat' voor hetzelfde IP
    try:
        risk = {r["key"][7:] for r in c.execute("SELECT key FROM f_onderzoek WHERE key LIKE 'risico:%'")}; hi = hoog_ips(c)
        for r in c.execute("SELECT id, key, titel FROM f_onderzoek WHERE key LIKE 'corr:%' OR titel LIKE '% duikt op in meerdere bronnen%'").fetchall():
            ips = IP4.findall(f"{r['key']} {r['titel']}")
            if ips and (ips[0][0] in risk or ips[0][0] not in hi):
                c.execute("DELETE FROM f_onderzoek WHERE id=?", (r["id"],)); st["dubbel"] += 1
    except Exception: pass
    # 5. veroudering (niet voor categorieën die deze run een fout gaven)
    bad = set()
    try:
        for r in c.execute("SELECT * FROM status"):
            d = dict(r)
            if d.get("err"): bad.add(d.get("cat"))
    except Exception: pass
    for cat in cats:
        if cat in bad: continue
        try:
            from kern import db as _kdb        # ext40: hetzelfde bewaarbeleid als collect.prune (expires_at)
            st["verouderd"] += _kdb.verloop(c, f"f_{cat}", now)
        except Exception: pass
    c.commit()
    st.update({k: v for k, v in STAT.items()})
    info = {"ts": int(now), **st, "voorbeelden": voorbeeld[:12]}
    try:
        hist = json.loads(C.getmeta(c, "opt_hist") or "[]")
    except Exception: hist = []
    C.setmeta(c, "opt_stats", json.dumps(info)); C.setmeta(c, "opt_hist", json.dumps((hist + [[int(now), sum(v for k, v in st.items() if isinstance(v, int))]])[-60:]))
    c.commit()
    if any(st.values()): print("optimalisatie: " + json.dumps(dict(st)), file=sys.stderr, flush=True)


# ---------- Ollama: snelheid per model, klein model automatisch uit ----------
def llm_record(j):
    m = j.get("model") or "?"; s = LLM[m]
    s["calls"] += 1
    s["gen_tok"] += int(j.get("eval_count") or 0); s["gen_ms"] += int((j.get("eval_duration") or 0) / 1e6)
    s["prompt_tok"] += int(j.get("prompt_eval_count") or 0); s["prompt_ms"] += int((j.get("prompt_eval_duration") or 0) / 1e6)
    ld = (j.get("load_duration") or 0) / 1e6
    s["load_ms"] += int(ld)
    if ld > 1500:
        s["loads"] += 1
        if _LAST_MODEL["m"] == m: s["herladen_zelfde"] += 1      # zelfde model opnieuw geladen: wisselende num_ctx?
    _LAST_MODEL["m"] = m

def llm_persist(c):
    if not LLM: return
    try: tot = json.loads(C.getmeta(c, "llm_snelheid") or "{}")
    except Exception: tot = {}
    for m, s in LLM.items():
        t = tot.get(m) or {}
        for k, v in s.items(): t[k] = round(t.get(k, 0) * 0.8 + v, 1)       # recente runs wegen zwaarder
        t["laatste_run"] = dict(s); tot[m] = t
    C.setmeta(c, "llm_snelheid", json.dumps(tot))
    auto_small(c, tot)

def tps(t, a, b): return (t.get(a, 0) / (t.get(b, 0) / 1000)) if t.get(b) else 0

def auto_small(c, tot):
    try: import ext26
    except Exception: return
    if KLEIN_FORCE or not ext26.SMALL: return
    big, small = tot.get(ext26.BIG) or {}, tot.get(ext26.SMALL) or {}
    if big.get("calls", 0) < 6 or small.get("calls", 0) < 6: return
    g_b, g_s = tps(big, "gen_tok", "gen_ms"), tps(small, "gen_tok", "gen_ms")
    p_b, p_s = tps(big, "prompt_tok", "prompt_ms"), tps(small, "prompt_tok", "prompt_ms")
    if g_s >= 1.25 * g_b or p_s >= 1.5 * p_b: return
    why = (f"{ext26.SMALL} is niet sneller dan {ext26.BIG} op deze GPU (genereren {g_s:.0f} vs {g_b:.0f} tok/s, prompt lezen {p_s:.0f} vs {p_b:.0f} tok/s) "
           f"en elke modelwissel kost laadtijd en de prompt-cache. Klein model automatisch uitgezet.")
    C.setmeta(c, "klein_auto_uit", json.dumps({"ts": int(time.time()), "reden": why}))
    ext26.SMALL = ""
    print("ext32: " + why, file=sys.stderr)


# ---------- installatie ----------
def install(mod):
    global C
    if C is not None: return
    C = mod
    import investigate as I, ext as X  # noqa: F401

    # klein model eerder automatisch uitgezet?
    try:
        import ext26
        c = C.db()
        try:
            if C.getmeta(c, "klein_auto_uit") and not KLEIN_FORCE: ext26.SMALL = ""
        finally: c.close()
    except Exception: pass

    # WAN-IP en port-forwards in ext23 vervangen (ook gebruikt door ext30)
    try:
        import ext23
        ext23.wan_ips = wan_ips; ext23.forwards = forwards
        c = C.db()
        try:
            if not C.getmeta(c, "ext32_wanfix"):
                C.setmeta(c, "wan_shodan", "{}"); C.setmeta(c, "ext32_wanfix", "1"); c.commit()   # Shodan opnieuw met het juiste IP
        finally: c.close()
    except Exception as ex: print("ext32 wan:", repr(ex), file=sys.stderr)

    # verzamelen: ruis groeperen
    for cat in ("logs", "opndiensten"):
        if cat in C.COLL:
            f0 = C.COLL[cat]
            C.COLL[cat] = (lambda f0, cat: lambda c, since: tidy_logs(cat, f0(c, since)))(f0, cat)
    if "diensten" in C.COLL:
        f1 = C.COLL["diensten"]
        C.COLL["diensten"] = lambda c, since: tidy_syslog("diensten", f1(c, since))

    # eigen diensten bij regelmatige verbindingen
    if "zenarmor" in C.COLL:
        oz = C.COLL["zenarmor"]
        def zen(c, since):
            out = []
            for f in oz(c, since):
                k = f.get("key", "")
                if k.startswith("zx:beacon:"):
                    p = k.split(":")
                    nm = own_port(p[4]) if len(p) >= 5 else None
                    if nm:
                        OWN_DST[p[3]] = nm
                        f = dict(f, sev="laag", actie=None, titel=C.clip(re.sub(r"\s+—\s+[^—]*\?$", "", f["titel"]) + f" — {nm} (eigen dienst)", 120),
                                 feiten=C.clip(f"Poort {p[4]} is ook de poort van je eigen port-forward '{nm}': dit is vrijwel zeker de {nm}-client op dit "
                                               f"toestel die contact houdt met zijn server. " + (f.get("feiten") or ""), 500))
                        FORCE[("zenarmor", k)] = ("laag", "set", f"eigen dienst {nm}")
                out.append(f)
            return out
        C.COLL["zenarmor"] = zen

    # P2P-patroon bij CrowdSec-blocklist-contact
    if "crowdsec" in C.COLL:
        ocs = C.COLL["crowdsec"]
        def cs(c, since):
            out = []
            for f in ocs(c, since):
                k = f.get("key", "")
                if k.startswith("cslink:") and not k.startswith("cslink:in:"):
                    dev = k.split(":", 1)[1]
                    m = re.search(r"naar (\d+) geblokkeerde IP", f.get("feiten", ""))
                    n = int(m.group(1)) if m else 0
                    try: tl = c.execute("SELECT 1 FROM f_dreiging WHERE status='open' AND key LIKE 'tl:%' AND (key LIKE ? OR titel LIKE ?) LIMIT 1",
                                        (f"%{dev}%", f"%{dev}%")).fetchone()
                    except Exception: tl = None
                    mem = p2p_mem(c)
                    if n >= P2P_MIN and not tl:
                        mem[dev] = int(time.time()); p2p_save(c, mem)
                    if not tl and (n >= P2P_MIN or dev in mem or dev in P2P_DEVS):
                        n = max(n, 1)
                        f = dict(f, sev=min(f.get("sev") or "midden", "midden", key=lambda s: RANK.get(s, 1)), feiten=C.clip(f.get("feiten", "") + f" Patroon: P2P/BitTorrent-toestel ({n} blocklist-IP's nu, eerder al vaker), geen enkel op een malware/C2-lijst "
                                                                "(abuse.ch) -> past bij P2P/BitTorrent, waar peers constant wisselen.", 600))
                        FORCE[("crowdsec", k)] = ("midden", "cap", "P2P-patroon")
                out.append(f)
            return out
        C.COLL["crowdsec"] = cs

    # firewall-wijzigingen door het AI-verslag zelf
    if "wijz" in C.COLL:
        ow = C.COLL["wijz"]
        OWNRE = re.compile(r"^\S+ \S+ (" + re.escape(OWN_USER) + r"[\w.\-]*)@", re.I)
        NOISE = re.compile(r"/api/zenarmor/.*report|/(search|get|status|info)\w*\b", re.I)
        def wijz(c, since):
            out = []
            for f in ow(c, since):
                t = f.get("titel", "")
                if f.get("key", "").startswith("cfg:") and OWNRE.search(t):
                    if NOISE.search(t): STAT["eigen_wijziging"] += 1; continue
                    f = dict(f, sev="laag", actie=None, feiten=(f.get("feiten") or "") + " (Gedaan door LabSentry zelf, bv. quarantaine of valstrik.)")
                    FORCE[("wijz", f["key"])] = ("laag", "set", "wijziging door LabSentry")
                out.append(f)
            return out
        C.COLL["wijz"] = wijz

    # correlatie-dubbels al bij het samenvoegen tegenhouden
    om = C.merge
    def merge(c, cat, facts, *a, **k):
        if cat == "onderzoek" and facts:
            keep = []
            for f in facts:
                key = f.get("key", "")
                if key.startswith("corr:") or "duikt op in meerdere bronnen" in f.get("titel", ""):
                    ips = IP4.findall(f"{key} {f.get('titel', '')}")
                    try:
                        if ips and (c.execute("SELECT 1 FROM f_onderzoek WHERE key=?", ("risico:" + ips[0][0],)).fetchone()
                                    or ips[0][0] not in hoog_ips(c)):
                            STAT["dubbel"] += 1; continue
                    except Exception: pass
                keep.append(f)
            facts = keep
        return om(c, cat, facts, *a, **k)
    C.merge = merge

    # jacht: geen aanwijzingen over eigen diensten
    try:
        import hunt
        ol = hunt.leads
        def leads(s, now):
            out = []
            for l in ol(s, now):
                if l["key"].startswith("jacht:beacon:"):
                    m = re.search(r":(\d+) elke", l.get("titel", ""))
                    nm = own_port(m.group(1)) if m else None
                    dst = l["key"].split(":")[3] if l["key"].count(":") >= 3 else ""
                    if nm or dst in own()["wan"]:
                        OWN_DST[dst] = nm or "eigen WAN-IP"; STAT["eigen_dienst"] += 1; continue
                out.append(l)
            return out
        hunt.leads = leads
    except Exception as ex: print("ext32 jacht:", repr(ex), file=sys.stderr)

    # CTI: geen opzoekingen voor eigen diensten/WAN
    try:
        import ext8
        og = ext8.gate
        def gate(c, ip, *a, **k):
            if ip in OWN_DST: return False, f"bestemming van je eigen dienst ({OWN_DST[ip]})"
            if ip in own()["wan"]: return False, "eigen WAN-IP"
            return og(c, ip, *a, **k)
        ext8.gate = gate
    except Exception: pass
    try:
        import ext7
        ot = ext7.t_cti
        def t_cti(s, ip):
            if ip in OWN_DST: return f"{ip} is de server van je eigen dienst ({OWN_DST[ip]}): geen CTI nodig."
            return ot(s, ip)
        ext7.t_cti = t_cti; I.Ctx.t_cti = t_cti
    except Exception: pass

    # kalibratie in elke prompt
    onotes = I.notes
    def notes(c):
        base = onotes(c)
        return base if "ERNST-KALIBRATIE" in base else base + " " + kal_txt()
    I.notes = notes
    oab = C.analyse_batch
    def analyse_batch(cat, facts, existing):
        old = C._L["t"]
        if "ERNST-KALIBRATIE" not in old: C._L["t"] = kal_txt() + "\n" + old
        try: return oab(cat, facts, existing)
        finally: C._L["t"] = old
    C.analyse_batch = analyse_batch
    # stabiele 'laag'-items (zelfde titel, al uitgelegd) niet elke run opnieuw door het model laten beoordelen
    if SKIP_STABIEL:
        oab2 = C.analyse_batch
        def analyse_batch2(cat, facts, existing):
            facts = list(facts or [])
            try:
                c = C.db()
                try:
                    old = {r["key"]: r for r in c.execute(f"SELECT key, titel, severity, uitleg, last_seen FROM f_{cat}")}
                finally: c.close()
                keep, skip = [], []
                for f in facts:
                    o = old.get(f.get("key"))
                    stable = (o is not None and (f.get("sev") or "laag") == "laag" and o["severity"] == "laag" and (o["uitleg"] or "")
                              and o["titel"] == f.get("titel") and (o["last_seen"] or 0) > time.time() - 26 * 3600)
                    (skip if stable else keep).append(f)
                if skip and keep:
                    STAT["ai_overgeslagen"] += len(skip); facts = keep
                elif skip and not keep:                     # alles stabiel: 1 item laten beoordelen (zelfde antwoordvorm), de rest overslaan
                    STAT["ai_overgeslagen"] += len(skip) - 1; facts = skip[:1]
            except Exception as ex: print("ext32 stabiel-filter:", repr(ex), file=sys.stderr)
            return oab2(cat, facts, existing)
        C.analyse_batch = analyse_batch2
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py

    # Ollama-statistiek (buitenste laag)
    _post = requests.post
    def post(url, *a, **k):
        r = _post(url, *a, **k)
        try:
            if ("/api/generate" in str(url) or "/api/chat" in str(url)) and not k.get("stream"):
                j = r.json()
                if isinstance(j, dict) and "eval_count" in j: llm_record(j)
        except Exception: pass
        return r
    requests.post = post

    # run: per-run tellers leeg, na afloop bewaren
    orun = C.run
    def run():
        FORCE.clear(); STAT.clear(); LLM.clear(); OWN_DST.clear(); _LAST_MODEL["m"] = None; own(refresh=True)
        try: return orun()
        finally:
            try:
                c = C.db()
                try: llm_persist(c)
                finally: c.close()
            except Exception as ex: print("ext32 llm-stat:", repr(ex), file=sys.stderr)
    C.run = run

    # na de run (voor push/ext17 en de rest van de keten)
    try:
        import ext7
        onn = ext7.notify_new
        def notify_new(c):
            try: postrun(c)
            except Exception as ex: print("ext32 na-run:", repr(ex), file=sys.stderr)
            return onn(c)
        ext7.notify_new = notify_new
    except Exception as ex: print("ext32 na-run hook:", repr(ex), file=sys.stderr)


# ---------- app-koppeling ----------
def db_app(c):
    c.executescript("""CREATE TABLE IF NOT EXISTS app_tokens(id INTEGER PRIMARY KEY, naam TEXT, hash TEXT UNIQUE, ts INTEGER, laatst INTEGER, ip TEXT);
      CREATE TABLE IF NOT EXISTS app_pair(hash TEXT PRIMARY KEY, naam TEXT, exp INTEGER, used INTEGER DEFAULT 0);""")

H = lambda s: hashlib.sha256(s.encode()).hexdigest()
_TOK = {"t": 0, "map": {}}
_TOUCH = {}

def token_dagen():
    """ext49: een app-token dat zo lang niet gebruikt werd, werkt niet meer (APP_TOKEN_DAGEN, standaard 90; 0 = nooit)."""
    return max(0.0, komma_uit("APP_TOKEN_DAGEN", 90))

def verlopen(laatst, nu=None):
    d = token_dagen()
    return bool(d) and (laatst or 0) < (nu or time.time()) - d * 86400

def tok_ok(tok):
    if not tok or len(tok) < 20: return None
    h = H(tok)
    if h not in _TOK["map"] or time.time() - _TOK["t"] > 60:
        c = C.db()
        try:
            db_app(c)
            _TOK["map"] = {r["hash"]: (r["id"], max(r["laatst"] or 0, r["ts"] or 0)) for r in c.execute("SELECT id, hash, ts, laatst FROM app_tokens")}
            _TOK["t"] = time.time()
        finally: c.close()
    x = _TOK["map"].get(h)
    if x is None: return None
    i, laatst = x
    if verlopen(max(laatst, _TOUCH.get(i, 0))):     # ext49: te lang niet gebruikt -> opnieuw koppelen
        return None
    return i

def touch(i, ip):
    if time.time() - _TOUCH.get(i, 0) < 300: return
    _TOUCH[i] = time.time()
    c = C.db()
    try: c.execute("UPDATE app_tokens SET laatst=?, ip=? WHERE id=?", (int(time.time()), ip, i)); c.commit()
    finally: c.close()

def pair(code, ip):
    """Eenmalige code -> nieuwe sleutel. Geeft (token, naam) of (None, reden)."""
    c = C.db()
    try:
        db_app(c)
        # eerst claimen, dan pas een sleutel maken: twee verzoeken tegelijk met dezelfde code leveren er samen één op
        n = c.execute("UPDATE app_pair SET used=1 WHERE hash=? AND used=0 AND exp>=?", (H(code or ""), time.time())).rowcount
        if not n: return None, "code ongeldig of verlopen"
        r = c.execute("SELECT naam FROM app_pair WHERE hash=?", (H(code),)).fetchone()
        tok = secrets.token_urlsafe(32)
        c.execute("INSERT INTO app_tokens(naam,hash,ts,laatst,ip) VALUES(?,?,?,?,?)", (r["naam"], H(tok), int(time.time()), int(time.time()), ip))
        c.execute("DELETE FROM app_pair WHERE exp < ?", (time.time() - 86400,)); c.commit()
        _TOK["t"] = 0
        return tok, r["naam"]
    finally: c.close()

def ca_info():
    try:
        import base64
        pem = open(CA_FILE).read()
        der = base64.b64decode("".join(l for l in pem.splitlines() if l and not l.startswith("-----")))
        fp = hashlib.sha256(der).hexdigest().upper()
        return {"sha256": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)), "url": "/aiverslag-ca.crt"}
    except Exception: return {"sha256": None, "url": None}

def base_url(rq):
    proto = rq.headers.get("x-forwarded-proto") or rq.url.scheme
    return f"{proto}://{rq.headers.get('host') or rq.url.netloc}"


_KOPPEL_HTML = """<!doctype html><html lang="nl"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>LabSentry</title>
<body style="font-family:sans-serif;background:#111;color:#eee;padding:24px"><p id="m">LabSentry…</p>
<noscript>JavaScript is required / JavaScript is nodig.</noscript>
<script nonce="@@NONCE@@">
(async () => {
  const c = new URLSearchParams(location.hash.slice(1)).get('code') || new URLSearchParams(location.search).get('code') || '';
  history.replaceState(null, '', location.pathname);
  try {
    const r = await fetch('/app/login', {method: 'POST', credentials: 'same-origin', body: JSON.stringify({code: c}),
      headers: {'Content-Type': 'application/json', 'X-Requested-With': 'aiverslag'}});
    if (r.ok) { location.replace('/'); return; }
    const d = new DOMParser().parseFromString(await r.text(), 'text/html');
    document.getElementById('m').textContent = [...d.body.children].map(x => x.textContent).join(': ');
  } catch (e) { document.getElementById('m').textContent = String(e); }
})();
</script>"""


def routes(app, guard):
    from fastapi import Request, HTTPException
    from fastapi.responses import Response, JSONResponse
    from starlette.concurrency import run_in_threadpool
    import collect, base64
    install(collect)
    user, pw = E("WEB_USER", ""), E("WEB_PASS", "")
    want = ("Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()).encode() if (user and pw) else None

    def cors(resp, origin):
        if origin in ORIGINS:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
            resp.headers["Vary"] = "Origin"
        return resp

    def _app_cookie(resp, request, tok):
        resp.set_cookie("av_app", tok, max_age=COOKIE_DAGEN * 86400, httponly=True, samesite="lax",
                        secure=(request.headers.get("x-forwarded-proto") or request.url.scheme) == "https")

    @app.middleware("http")
    async def app_auth(request, call_next):
        path = request.url.path; origin = (request.headers.get("origin") or "").rstrip("/")
        try:                                          # 1.8.4 (AV-20): X-Real-IP telt alleen van de eigen nginx (kern.web)
            from kern import web as _kw
            ip = _kw.klant_ip(request) or "?"
        except Exception:
            ip = (request.client.host if request.client else "") or "?"
        if path == "/vendor/qrcode.min.js":           # 1.8.4 (AV-13): de QR-bibliotheek komt van deze server, niet van een CDN
            return Response(_qr_js(), media_type="application/javascript; charset=utf-8",
                            headers={"Cache-Control": "public, max-age=604800", "X-Content-Type-Options": "nosniff"})
        if request.method == "OPTIONS" and origin in ORIGINS:
            return cors(Response(status_code=204, headers={"Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                                                           "Access-Control-Allow-Headers": "Authorization, Content-Type", "Access-Control-Max-Age": "600"}), origin)
        if path == "/api/app/ping":
            return cors(JSONResponse({"app": "aiverslag", "naam": "LabSentry OPNsense", "versie": VERSIE, "ca": ca_info(),
                                      "login": "basic" if want else "geen", "koppelen": "/api/app/pair"}), origin)
        if path == "/api/app/pair" and request.method == "POST":
            try: code = str((await request.json()).get("code") or "")
            except Exception: code = ""
            tok, naam = await run_in_threadpool(pair, code, ip)
            if not tok: return cors(JSONResponse({"detail": naam}, status_code=403), origin)
            return cors(JSONResponse({"token": tok, "naam": naam, "type": "Bearer"}), origin)
        if path == "/app/login" and request.method in ("GET", "HEAD"):
            # 1.8.6 (AV-14): de code staat achter het # van de link en komt dus in geen enkel log; deze pagina wisselt hem met een POST in.
            # Een voorvertoning van de link (chat-app) verbruikt de code zo ook niet meer.
            nonce = secrets.token_urlsafe(16)
            return Response(_KOPPEL_HTML.replace("@@NONCE@@", nonce), media_type="text/html",
                            headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer",
                                     "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                                                                "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})
        if path == "/app/login":
            code = ""
            if request.method == "POST" and (request.headers.get("content-type") or "").startswith("application/json"):
                try: code = str((await request.json()).get("code") or "")
                except Exception: code = ""
            tok, naam = await run_in_threadpool(pair, code, ip)
            if not tok:
                try:                                          # in de taal van de telefoon (Accept-Language)
                    from kern import taal as _t
                    vt = lambda x: _t.voor(request, x)
                except Exception:
                    vt = lambda x: x
                taal_ = "en" if vt("Koppelen mislukt") != "Koppelen mislukt" else "nl"
                return Response(f"<!doctype html><html lang='{taal_}'><meta charset='utf-8'><meta name=viewport content='width=device-width'>"
                                "<body style='font-family:sans-serif;background:#111;color:#eee;padding:24px'>"
                                f"<h3>{_html.escape(vt('Koppelen mislukt'))}</h3><p>{_html.escape(vt(naam))}. "
                                f"{_html.escape(vt('Maak in LabSentry via 📱 App een nieuwe code.'))}</p>", media_type="text/html", status_code=403)
            r = JSONResponse({"ok": True})
            _app_cookie(r, request, tok)
            return r
        auth = request.headers.get("authorization", "")
        bearer = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
        tok = bearer or request.cookies.get("av_app", "")
        tid = await run_in_threadpool(tok_ok, tok) if tok else None
        if tid:
            hs = [h for h in request.scope["headers"] if h[0] not in (b"authorization",) + ((b"origin",) if bearer else ())]
            if want: hs.append((b"authorization", want))
            if bearer:                                                          # Bearer wordt nooit automatisch meegestuurd: geen CSRF-risico
                hs = [h for h in hs if h[0] not in (b"x-requested-with", b"sec-fetch-site")]
                hs += [(b"origin", base_url(request).encode()), (b"x-requested-with", b"aiverslag"), (b"sec-fetch-site", b"same-origin")]   # ext40
            request.scope["headers"] = hs
            try: await run_in_threadpool(touch, tid, ip)
            except Exception: pass
        resp = await call_next(request)
        if tid and not bearer and tok:                # 1.8.4 (AV-14): het cookie leeft 30 dagen en wordt bij gebruik verlengd
            try: _app_cookie(resp, request, tok)
            except Exception: pass
        return cors(resp, origin)

    @app.get("/api/app/info")
    def info(rq: Request):
        try: import pywebpush; push = True  # noqa: F401
        except Exception: push = False
        return {"app": "aiverslag", "versie": VERSIE, "server": base_url(rq), "ca": ca_info(), "webpush": push,
                "push_info": "/api/push/info", "push_subscribe": "/api/push/subscribe", "start": "/", "manifest": "/manifest.webmanifest",
                "runinfo": "/api/runinfo", "actie": "/api/actie"}

    @app.get("/api/app/tokens")
    def tokens(rq: Request):
        guard(rq)                                         # ext48: ook de lijst alleen voor de eigen webpagina (en nooit van buitenaf)
        c = collect.db()
        try:
            db_app(c)
            rijen = [dict(r) for r in c.execute("SELECT id, naam, ts, laatst, ip FROM app_tokens ORDER BY id DESC")]
            d = token_dagen()                             # ext49: wanneer een token vervalt als het niet meer gebruikt wordt
            for r in rijen:
                r["vervalt"] = int(max(r["laatst"] or 0, r["ts"] or 0) + d * 86400) if d else None
                r["verlopen"] = verlopen(max(r["laatst"] or 0, r["ts"] or 0))
            return {"tokens": rijen, "ca": ca_info(), "login": bool(want), "origins": sorted(ORIGINS), "token_dagen": d}
        finally: c.close()

    @app.post("/api/app/tokens")
    async def new_token(rq: Request):
        guard(rq)
        try: naam = str((await rq.json()).get("naam") or "").strip()[:40]
        except Exception: naam = ""
        naam = re.sub(r"[<>\"']", "", naam) or "telefoon"
        return await run_in_threadpool(nieuwe_code, rq, naam)

    def nieuwe_code(rq, naam):
        code = secrets.token_urlsafe(18)
        c = collect.db()
        try:
            db_app(c); c.execute("INSERT INTO app_pair(hash,naam,exp,used) VALUES(?,?,?,0)", (H(code), naam, int(time.time()) + 900)); c.commit()
        finally: c.close()
        b = base_url(rq)
        return {"code": code, "link": f"{b}/app/login#code={code}", "server": b, "geldig_s": 900, "naam": naam}

    @app.delete("/api/app/tokens/{i}")
    def del_token(i: int, rq: Request):
        guard(rq)
        c = collect.db()
        try: n = c.execute("DELETE FROM app_tokens WHERE id=?", (i,)).rowcount; c.commit()
        finally: c.close()
        _TOK["t"] = 0
        if not n: raise HTTPException(404)
        return {"ok": True}

    @app.get("/api/optimalisatie")
    def opt():
        c = collect.db()
        try:
            g = lambda k, d: json.loads(collect.getmeta(c, k) or d)
            return {"laatste": g("opt_stats", "{}"), "llm": g("llm_snelheid", "{}"), "klein_uit": g("klein_auto_uit", "{}"),
                    "eigen": own(), "stale_h": STALE_H, "stale_hoog_h": STALE_HOOG_H}
        finally: c.close()

    @app.get("/app.js")
    def js(): return Response(AJS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})

    # zelftest
    try:
        import ext19
        def t_opt():
            c = collect.db()
            try: s = json.loads(collect.getmeta(c, "opt_stats") or "{}")
            finally: c.close()
            if not s: return ext19.LATER, "nog geen analyse", ""
            return "ok", (f"vorige run: {s.get('samengevoegd', 0)} ruisregels samengevoegd, {s.get('gekalibreerd', 0)} ernst-correcties, "
                          f"{s.get('geforceerd', 0)} vaste ernst, {s.get('eigen_dienst', 0)} eigen-dienst-items, {s.get('dubbel', 0)} dubbels, "
                          f"{s.get('verouderd', 0)} verouderd, {s.get('begrensd', 0)} ernst begrensd, {s.get('ai_overgeslagen', 0)} stabiele items zonder AI"), ""
        def t_speed():
            c = collect.db()
            try:
                L = json.loads(collect.getmeta(c, "llm_snelheid") or "{}"); ku = json.loads(collect.getmeta(c, "klein_auto_uit") or "{}")
            finally: c.close()
            if not L: return ext19.LATER, "nog geen metingen", ""
            parts, herl = [], 0
            for m, t in L.items():
                lr = t.get("laatste_run") or {}
                herl += lr.get("herladen_zelfde", 0)
                parts.append(f"{m}: {tps(t, 'gen_tok', 'gen_ms'):.0f} tok/s schrijven, {tps(t, 'prompt_tok', 'prompt_ms'):.0f} tok/s lezen, "
                             f"{lr.get('calls', 0)} calls, {lr.get('loads', 0)}x geladen ({lr.get('load_ms', 0) / 1000:.0f}s)")
            fix = ""
            if herl >= 2: fix = (f"Het model werd {herl}x opnieuw geladen terwijl het al draaide (wisselende contextgrootte). "
                                 "Zet LLM_CTX=12288 in /etc/aiverslag.env: dan blijft het geladen en de prompt-cache warm.")
            return ("let op" if fix else "ok"), "; ".join(parts) + (" | " + ku["reden"] if ku.get("reden") else ""), fix
        def t_app():
            c = collect.db()
            try: db_app(c); n = c.execute("SELECT COUNT(*) FROM app_tokens").fetchone()[0]
            finally: c.close()
            ca = ca_info()
            return "ok", f"{n} gekoppelde toestel(len); CA {'gevonden' if ca['sha256'] else 'niet gevonden (' + CA_FILE + ')'}; login {'aan' if want else 'uit'}", \
                   ("" if want else "Voor gebruik buiten je LAN: zet WEB_USER en WEB_PASS in /etc/aiverslag.env.")
        for grp, nm, fn in (("Analyse", "Ruisfilter & opschoning", t_opt), ("AI", "Modelsnelheid", t_speed), ("Opslag", "App-koppeling", t_app)):
            if not any(n == nm for _, n, _ in ext19.CHECKS): ext19.CHECKS.append((grp, nm, fn))
    except Exception: pass


AJS = r"""(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,props,...kids)=>{const e=document.createElement(tag);if(props)for(const k in props){if(k==='class')e.className=props[k];else if(k==='style')e.style.cssText=props[k];else if(k.startsWith('on'))e[k]=props[k];else if(k in e)e[k]=props[k];else e.setAttribute(k,props[k]);}for(const x of kids)if(x!=null)e.append(x);return e;};
const t=ts=>ts?new Date(ts*1000).toLocaleString('nl-BE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'-';
const css=`#aov{position:fixed;inset:0;z-index:64;display:none;align-items:flex-start;justify-content:center;padding:6vh 10px;background:rgba(0,0,0,.6);overflow:auto}#aov.on{display:flex}
#aov .card{width:100%;max-width:720px}.aln{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid rgba(255,255,255,.06);font-size:13px}
.aln small{display:block;color:var(--muted,#999);font-size:12px}.albl{color:var(--muted,#999);font-size:11.5px;letter-spacing:.08em;text-transform:uppercase;margin:14px 0 4px}
#aov code{background:rgba(0,0,0,.4);padding:2px 6px;border-radius:6px;font-size:12px;word-break:break-all}#aov ol{margin:6px 0 0 18px;padding:0;font-size:12.5px;color:var(--muted,#bbb);line-height:1.6}
#aov input{padding:8px 10px;border-radius:8px;border:1px solid rgba(255,255,255,.14);background:rgba(0,0,0,.4);color:#fff;font:inherit;font-size:12.5px}
#aov a{color:#3987e5}#aqr{background:#fff;padding:10px;border-radius:10px;display:inline-block;margin-top:10px}#aqr img,#aqr canvas{display:block}`;
document.head.append(el('style',{textContent:css}));
const OV=el('div',{id:'aov',role:'dialog','aria-modal':'true'});document.body.append(OV);
const body=el('div');
OV.append(el('section',{class:'card'},el('div',{class:'bar'},el('i'),el('i'),el('i'),el('span',{textContent:'root@labsentry:~# app'})),
  el('div',{class:'body'},el('h1',{textContent:'📱 App',style:'font-size:20px'}),body,
    el('div',{class:'row',style:'margin:14px 0 0'},el('button',{class:'btn alt',textContent:'Sluiten',onclick:()=>OV.classList.remove('on')})))));
OV.addEventListener('click',e=>{if(e.target===OV)OV.classList.remove('on');});
let QRlib=null;
function qrLoad(){if(QRlib)return QRlib;QRlib=new Promise((ok,no)=>{const s=el('script',{src:'/vendor/qrcode.min.js'});s.onload=()=>ok(window.QRCode);s.onerror=no;document.head.append(s);});return QRlib;}
async function load(){
  body.textContent='laden…';
  const j=await (await fetch('/api/app/tokens',{cache:'no-store'})).json();body.textContent='';
  body.append(el('p',{style:'color:var(--muted,#999);font-size:12.5px',textContent:'Koppel je telefoon: daarna opent het verslag zonder login, kan je het als app op je startscherm zetten en krijg je pushmeldingen. Een latere eigen Android-app gebruikt dezelfde koppeling.'}));
  body.append(el('div',{class:'albl',textContent:'Stappen op Android'}),el('ol',null,
    el('li',null,'Installeer 1x het CA-certificaat: ',el('a',{href:'/aiverslag-ca.crt',textContent:'aiverslag-ca.crt'}),' → Instellingen › Beveiliging › Meer › Versleuteling › Certificaat installeren › CA-certificaat.'),
    el('li',{textContent:'Maak hieronder een koppelcode en scan de QR-code met de camera (15 minuten geldig, 1x bruikbaar).'}),
    el('li',{textContent:'Chrome opent het verslag ingelogd → menu ⋮ → "App installeren" (of "Toevoegen aan startscherm").'}),
    el('li',{textContent:'In de app: 🔔 Meldingen → inschakelen.'})));
  if(j.ca&&j.ca.sha256)body.append(el('div',{class:'aln'},el('span',null,'Vingerafdruk CA (SHA-256)',el('small',{textContent:'controleer dit bij het installeren of in een eigen app'})),el('code',{textContent:j.ca.sha256.slice(0,23)+'…'})));
  if(!j.login)body.append(el('div',{class:'aln',style:'color:var(--warn,#fab219)',textContent:'Let op: geen WEB_USER/WEB_PASS ingesteld. Op je LAN is dat ok; maak het verslag nooit zonder login bereikbaar van buitenaf.'}));
  const naam=el('input',{placeholder:'naam toestel, bv. Pixel 8',maxLength:40,style:'flex:1;min-width:160px'});
  const out=el('div');
  body.append(el('div',{class:'albl',textContent:'Nieuw toestel'}),el('div',{class:'row',style:'gap:8px;align-items:center;flex-wrap:wrap'},naam,
    el('button',{class:'btn',textContent:'Koppelcode maken',onclick:async e=>{e.target.disabled=true;out.textContent='';
      try{const r=await fetch('/api/app/tokens',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({naam:naam.value})});const d=await r.json();if(!r.ok)throw new Error(d.detail||'mislukt');
        const box=el('div',{id:'aqr'});out.append(box,el('div',{class:'aln'},el('span',null,'Link',el('small',{textContent:'of open deze link op het toestel'})),el('code',{textContent:d.link})),
          el('div',{class:'aln'},el('span',null,'Code voor een eigen app',el('small',{textContent:'POST /api/app/pair {"code":"…"} → token'})),el('code',{textContent:d.code})));
        try{const Q=await qrLoad();new Q(box,{text:d.link,width:220,height:220,correctLevel:Q.CorrectLevel.M});}catch(_){box.replaceWith(el('div',{style:'font-size:12.5px;color:var(--muted,#999)',textContent:'QR-bibliotheek niet geladen: gebruik de link.'}));}
      }catch(err){out.textContent=String(err.message||err);}e.target.disabled=false;setTimeout(load2,800);}})),out);
  const lst=el('div');body.append(el('div',{class:'albl',textContent:'Gekoppelde toestellen'}),lst);
  async function load2(){const k=await (await fetch('/api/app/tokens',{cache:'no-store'})).json();lst.textContent='';
    if(!k.tokens.length)lst.append(el('div',{class:'aln',textContent:'Nog geen.'}));
    for(const x of k.tokens)lst.append(el('div',{class:'aln'},el('span',null,x.naam,el('small',{textContent:'gekoppeld '+t(x.ts)+' · laatst '+t(x.laatst)+(x.ip?' · '+x.ip:'')})),
      el('button',{class:'btn alt',textContent:'Ontkoppelen',onclick:async()=>{if(!confirm('Toestel '+x.naam+' ontkoppelen?'))return;await fetch('/api/app/tokens/'+x.id,{method:'DELETE'});load2();}})));}
  load2();
}
const btn=el('button',{class:'btn alt',id:'bApp',textContent:'📱 App',onclick:()=>{OV.classList.add('on');load();}});
const place=()=>{const a=$('bBk')||$('bZelf')||$('bCs');if(a&&btn.previousSibling!==a)a.after(btn);};place();setTimeout(place,2500);
})();
"""
