# kern/web.py — beveiliging van de webdienst ZONDER login en ZONDER netwerkbeperking (bewuste keuze: het verslag blijft van overal
#  bereikbaar, ook via de publieke naam). Wat dit wél tegenhoudt: andere websites die jouw browser iets laten doen (CSRF) en
#  DNS-rebinding (een vreemde naam die naar dit IP wijst). Wat dit NIET tegenhoudt: iemand die de dienst zelf bereikt — daarom
#  wordt elke schrijfactie gelogd met bron-IP en user-agent, en blijft V3_ACTIES=0 de noodrem voor de firewallknoppen.
#   guard(r)        (doorgegeven aan alle extensies) · GET/HEAD: same-origin (Sec-Fetch-Site same-origin/none, of Origin/Referer
#                   van deze site) — de q/-POST-spiegels en de fetch-override van v3/ui.js zijn daardoor niet meer nodig ·
#                   andere methodes: same-origin (Sec-Fetch-Site of Origin == Host) én X-Requested-With: aiverslag
#   bewaak          dezelfde controle als FastAPI-dependency (Depends(bewaak)) voor nieuwe routes
#   installeer(app) hostnaamcontrole voor ALLE verzoeken (421 bij een onbekende naam; IP-adressen mogen altijd), security-headers,
#                   schrijflog (tabel schrijflog in verslag2.db) en de routes /aiv-kop.js, /api/schrijflog, /api/beveiliging
#  Instellen (/etc/aiverslag.env): WEB_HOSTS=naam1,naam2 (extra toegelaten hostnamen; * = geen hostcontrole) · WEB_CSRF_KOP=0
#  (X-Requested-With niet eisen) · WEB_CSP=… (eigen Content-Security-Policy; 0 = geen) · WEB_SCHRIJFLOG=0 (niet loggen)
#  ext48: WEB_WAN=lezen|app|open (van buitenaf: zie wan_besluit) · WEB_LAN_NETTEN=… (extra eigen netten) · WEB_WAN_IPS=… (adressen
#  die als buiten tellen, bv. een proxy op het LAN die publiek verkeer doorgeeft zonder Cloudflare-kop)
#  ext56: van buitenaf zonder app ook niet lezen: de configuratieversies (/api/inzicht/configuratie*), /api/wijzigingen en de runs van
#  de analist met hun bewijs (analist/run, analist/incident, analist/bewijs; WAN_ZONDER_APP_NIET)
#  ext57: van buitenaf zonder app ook niet lezen: 🔎 IP-analyse (/api/inzicht/ipanalyse*, ook de CSV: aanmeldingen met
#  gebruikersnamen, adressen en machines); zeker_lan(r) = het verzoek komt zeker van het eigen netwerk (de CSV van ext57 en de
#  download van exportpakketten in ext42 met V5_EXPORT_ALLEEN_LAN=1)
#  ext59: van buitenaf zonder app ook niet lezen: 🚦 Meldingsbeleid (/api/inzicht/meldbeleid*: syslogregels, trapinhoud, ontvangers) en
#  /api/push/info (het pushlog); /api/meldbeleid/knop (de knop '🔕 1 u stil' in een ntfy-bericht) is vrij en zonder kop: een eenmalige
#  code uit mb_code is de bescherming, en de ntfy-server of -app is geen pagina van deze site (geen same-origin, geen guard)
import os, re, sys, glob, time, base64, socket, sqlite3, ipaddress, threading
from urllib.parse import urlsplit

from . import BASE, E, EI, aan

KOP = "X-Requested-With"
KOP_WAARDE = "aiverslag"
ZONDER_KOP = {"/api/actie", "/api/meldbeleid/knop"}   # knoppen in een pushmelding (service worker) en in ntfy: een eenmalige code
HOST_VRIJ = {"/api/ingest/zen"}             # Zenarmor-push van de firewall: eigen geheim (X-Token)
LOG_NIET = ("/api/ingest/zen", "/api/inzicht/q/", "/api/app/ping")
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
       "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; media-src 'self' data: blob:; worker-src 'self'; "
       "manifest-src 'self'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'")
# de klassieke interface (V1) heeft inline scripts en onclick-attributen; alleen die pagina krijgt deze ruimere policy (1.8.6)
CSP_KLASSIEK = CSP.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'")
_S = {"actief": False, "hosts": None, "hosts_ts": 0.0, "geweigerd": {}, "gelogd": {}, "log_fout": "", "schema": False,
      "lock": threading.Lock(), "versie": "40.0"}


def _db_pad():
    return E("DB") or os.path.join(E("AIV_DIR") or BASE, "verslag2.db")


# ---------------------------------------------------------------- hostnamen (DNS-rebinding)
def _host_en_poort(netloc, schema="https"):
    h = (netloc or "").strip().lower()
    poort = ""
    if h.startswith("["):
        i = h.find("]")
        host, rest = (h[1:i], h[i + 1:]) if i > 0 else (h.strip("[]"), "")
        if rest.startswith(":"):
            poort = rest[1:]
    elif h.count(":") == 1:
        host, poort = h.split(":", 1)
    else:
        host = h
    return host.rstrip("."), poort or ("443" if schema == "https" else "80")


def is_ip(h):
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def _nginx_namen():
    namen = set()
    pad = E("AIV_NGINX", "/etc/nginx")
    for f in glob.glob(os.path.join(pad, "sites-enabled", "*")) + glob.glob(os.path.join(pad, "conf.d", "*.conf")):
        try:
            t = open(f, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if not re.search(r"8088|aiverslag", t):
            continue
        for m in re.finditer(r"^\s*server_name\s+([^;]+);", t, re.M):
            for n in m.group(1).split():
                n = n.strip().lower().rstrip(".")
                if n and n != "_" and not n.startswith("~"):
                    namen.add(n)
    return namen


def toegelaten_hosts(vers=False):
    """Toegelaten hostnamen (zonder poort), of None als de controle uit staat (WEB_HOSTS=*). IP-adressen mogen altijd."""
    w = (E("WEB_HOSTS") or "").strip()
    if w == "*":
        return None
    if not vers and _S["hosts"] is not None and time.time() - _S["hosts_ts"] < 300:
        return _S["hosts"]
    namen = {"localhost", "localhost.localdomain"}
    namen |= {x.strip().lower().rstrip(".") for x in w.split(",") if x.strip()}
    for f in (socket.gethostname, socket.getfqdn):
        try:
            n = f().strip().lower().rstrip(".")
            if n:
                namen.add(n)
                namen.add(n.split(".")[0])
        except Exception:
            pass
    try:
        namen |= _nginx_namen()
    except Exception:
        pass
    for k in ("WEB_URL", "PUBLIEK_URL", "AIV_URL"):
        u = E(k)
        if u:
            try:
                h = urlsplit(u if "://" in u else "http://" + u).hostname
                if h:
                    namen.add(h.lower().rstrip("."))
            except ValueError:
                pass
    _S["hosts"], _S["hosts_ts"] = namen, time.time()
    return namen


def host_ok(host):
    h, _ = _host_en_poort(host)
    if not h:
        return False
    if is_ip(h):
        return True                                  # een IP-adres kan geen andere website zijn: altijd toegelaten
    t = toegelaten_hosts()
    if t is None or h in t:
        return True
    return any((n.startswith("*.") and h.endswith(n[1:])) or (n.startswith(".") and (h.endswith(n) or h == n[1:])) for n in t)


# ---------------------------------------------------------------- same-origin
def _zelfde(url, host):
    try:
        u = urlsplit(url)
    except ValueError:
        return False
    if u.scheme not in ("http", "https") or not u.netloc:
        return False
    return _host_en_poort(u.netloc, u.scheme) == _host_en_poort(host, u.scheme)


def same_origin(r, get=False):
    """(ok, waarom). Browsers sturen Sec-Fetch-Site alleen naar https/localhost; op http (bv. :8089 op het LAN) telt Origin,
    en voor GET (waar een browser geen Origin meestuurt) de Referer van deze site."""
    host = r.headers.get("host") or ""
    sfs = (r.headers.get("sec-fetch-site") or "").strip().lower()
    if sfs:
        if sfs == "same-origin":
            return True, ""
        if get and sfs == "none":
            return True, ""                          # zelf ingetypt of bladwijzer
        return False, f"verzoek van een andere site (Sec-Fetch-Site: {sfs})"
    o = r.headers.get("origin")
    if o and o != "null":
        return (True, "") if _zelfde(o, host) else (False, "Origin hoort niet bij deze site")
    if o == "null":
        return False, "Origin: null"
    if get:
        ref = r.headers.get("referer")
        if ref and _zelfde(ref, host):
            return True, ""
    return False, "geen Origin of Sec-Fetch-Site (geen verzoek van deze webpagina)"


def kop_ok(r):
    return (r.headers.get("x-requested-with") or "").strip().lower() == KOP_WAARDE


def _weiger(r, code, waarom):
    sleutel = (code, waarom[:50], r.url.path)
    soort = waarom.split(" (")[0][:48]
    with _S["lock"]:
        _S["geweigerd"][soort] = _S["geweigerd"].get(soort, 0) + 1
        laatst = _S["gelogd"].get(sleutel, 0)
        if time.time() - laatst > 300:
            _S["gelogd"][sleutel] = time.time()
            if len(_S["gelogd"]) > 500:
                _S["gelogd"].clear()
            print(f"kern.web: {r.method} {r.url.path} geweigerd ({code}): {waarom} — host {r.headers.get('host')!r}, "
                  f"ip {bron_ip(r)}, ua {str(r.headers.get('user-agent') or '')[:60]!r}", file=sys.stderr, flush=True)
    from fastapi import HTTPException
    try:                                          # in de taal van de browser (cookie aiv_taal of Accept-Language)
        from . import taal
        waarom = taal.voor(r, waarom)
    except Exception:
        pass
    raise HTTPException(code, waarom)


def guard(r):
    """De controle die alle extensies als `guard(request)` aanroepen (zie bovenaan). Werpt HTTPException(403)."""
    methode = (r.method or "GET").upper()
    if not host_ok(r.headers.get("host") or ""):
        _weiger(r, 403, "onbekende hostnaam (zet hem in WEB_HOSTS)")
    get = methode in ("GET", "HEAD")
    ok, waarom = same_origin(r, get)
    if not ok:
        _weiger(r, 403, waarom)
    if not get and _S["actief"] and aan("WEB_CSRF_KOP", True) and r.url.path not in ZONDER_KOP and not kop_ok(r):
        _weiger(r, 403, "kop X-Requested-With ontbreekt (ververs de pagina)")


try:                                              # FastAPI-dependency voor nieuwe routes: Depends(bewaak)
    from starlette.exceptions import HTTPException as _HTTPException
    from starlette.requests import Request as _Request

    def bewaak(request: _Request):
        guard(request)
    async def json_body(request: _Request):
        """Dependency voor schrijfroutes: eerst de guard, dan de body als dict (geen geldig JSON-object = 400). Zo kan de route zelf een
        gewone functie zijn: FastAPI draait die in de threadpool, en een trage firewall of databank houdt de andere bezoekers niet op."""
        guard(request)
        try:
            j = await request.json()
        except ValueError:                        # ook UnicodeDecodeError
            j = None
        if not isinstance(j, dict):
            raise _HTTPException(400, "JSON-object verwacht")
        return j
except Exception:                                 # pragma: no cover — zonder Starlette (run-proces) is er geen webdienst
    def bewaak(request=None):
        guard(request)

    json_body = None


# ---------------------------------------------------------------- herkomst en schrijflog
def _client(r):
    try:
        return (r.client.host or "") if getattr(r, "client", None) else ""
    except Exception:
        return ""


def _loopback(ip):
    try:
        return ipaddress.ip_address((ip or "").strip("[]")).is_loopback
    except ValueError:
        return ip in ("localhost", "testclient")      # testclient = fastapi.testclient (tests, rooktest)


def bron_ip(r):
    """Het adres dat met deze server verbond: X-Real-IP (gezet door de eigen nginx) telt alleen als het verzoek van de server zelf
    komt (nginx, de Cloudflare-tunnel): wie de webdienst rechtstreeks bereikt, kan die kop zelf kiezen (ext48). uvicorn draait met
    --no-proxy-headers, dus _client() is de echte verbinding en niet wat X-Forwarded-For beweert (1.8.4)."""
    cl = _client(r)
    ip = ""
    if not cl or _loopback(cl):
        ip = (r.headers.get("x-real-ip") or "").strip()
    return (ip or cl)[:64]


def _ip(x):
    try:
        a = ipaddress.ip_address((x or "").strip().strip('"').strip("[]"))
    except ValueError:
        return None
    return a.ipv4_mapped if getattr(a, "ipv4_mapped", None) else a


def _keten(r):
    """De adressen die proxy's vóór de eigen nginx in X-Forwarded-For (of Forwarded: for=) zetten, oudste eerst. Het laatste item
    dat de eigen nginx zelf toevoegde ($proxy_add_x_forwarded_for = het adres van X-Real-IP) valt weg."""
    h = r.headers
    delen = [x.strip() for x in (h.get("x-forwarded-for") or "").split(",") if x.strip()]
    if not delen:
        for m in re.finditer(r'for="?\[?([0-9a-fA-F:.]+)', h.get("forwarded") or ""):
            delen.append(m.group(1))
    cl = _client(r)
    if (not cl or _loopback(cl)) and delen and (h.get("x-real-ip") or "").strip() == delen[-1]:
        delen = delen[:-1]
    return delen[-20:]


def is_proxy(ip):
    """1.8.4: een aangegeven proxy (WEB_PROXY_IPS: bv. Nginx Proxy Manager of Traefik op het LAN)."""
    return _in_netten(ip, "WEB_PROXY_IPS", "")


def _loop_keten(r):
    """(adres, rest): van de verbinding terug langs de aangegeven proxy's, en wat er dan nog in de keten staat. Een proxy op deze server
    zelf (loopback) die geen X-Real-IP zet, telt ook als aangegeven: alleen de server zelf kan zo verbinden."""
    ip = bron_ip(r)
    keten = _keten(r)
    if keten and _loopback(ip):
        ip = keten.pop()
    while keten and is_proxy(ip):
        ip = keten.pop()
    return ip[:64], keten


def klant_ip(r):
    """1.8.4 (AV-04): het adres van de bezoeker achter de aangegeven proxy's. Zolang het adres een aangegeven proxy is (WEB_PROXY_IPS),
    telt het adres dat die proxy in X-Forwarded-For meegaf; wat een niet-aangegeven adres meestuurt, telt nooit."""
    return _loop_keten(r)[0]


def _onthoud(naam, ip):
    """Voor de zelftest: welke adressen dit gaven en wanneer het laatst (hoogstens 50)."""
    with _S["lock"]:
        z = _S.setdefault(naam, {})
        if len(z) < 50 or ip in z:
            z[ip] = int(time.time())


def proxy_zonder_klant(r):
    """1.8.6: een aangegeven proxy die niet doorgeeft voor wie hij het verzoek doet: de bezoeker is dan onbekend. Het adres van de proxy
    zelf is nooit het adres van een bezoeker. Geeft dat adres terug, anders ''. Zo'n verzoek telt als buiten."""
    ip = klant_ip(r)
    if not is_proxy(ip):
        return ""
    _onthoud("proxy_zonder_klant", ip)
    return ip


def onbekende_proxy(r):
    """1.8.4 (AV-04): het verzoek komt van een privé-adres dat geen aangegeven proxy is maar wel doorstuurkoppen meegeeft (een proxy
    op het LAN die publiek verkeer doorgeeft). Geeft dat adres terug, anders ''. Zo'n verzoek telt als buiten."""
    ip, rest = _loop_keten(r)                                      # 1.8.6: ook een niet-aangegeven proxy vóór een aangegeven
    if not rest or not ip or _loopback(ip) or is_proxy(ip):
        return ""
    a = _ip(ip)
    if a is None or a.is_loopback or not any(a in n for n in _LAN if n.version == a.version):
        return ""
    _onthoud("onbekende_proxy", ip)
    return ip


# ---------------------------------------------------------------- zone: van buitenaf (wan) of van het eigen netwerk (lan) — ext48
#  Zonder login is de CSRF-controle geen toegangscontrole: wie de dienst rechtstreeks bereikt (bv. met curl via de publieke naam),
#  kan de koppen zelf meesturen. Daarom: een verzoek van buitenaf mag lezen, maar schrijven alleen met een geldig app-token
#  (Bearer of het av_app-cookie van de gekoppelde app). WEB_WAN kiest: lezen (standaard) · app (van buitenaf alles alleen met
#  app-token) · open (zoals vóór ext48). Van buitenaf = er hangt een Cloudflare-kop aan (die kan een bezoeker niet weghalen: de
#  tunnel zet hem altijd) zonder privé-adres erin (WARP thuis), of het adres van de bezoeker is publiek (port-forward). LAN, VLAN's, VPN (privé-adressen, ook
#  100.64.0.0/10) en de server zelf zijn het eigen netwerk; WEB_LAN_NETTEN voegt netten toe, WEB_WAN_IPS markeert adressen als buiten.
WAN_MODI = ("lezen", "app", "open")
WAN_NOOIT = ("/api/app/tokens",)                                   # koppelcodes maken en de lijst tokens: nooit van buitenaf
WAN_ZONDER_APP_NIET = ("/api/pcap/", "/api/export/", "/api/acties/recent", "/api/schrijflog", "/api/inzicht/pcap",
                       "/api/inzicht/export",                   # ook niet lezen zonder app-token (opnames, exports, actiecodes)
                       # ext56: de configuratieversies en hun verschil (namen, adressen, de opbouw van het netwerk; geheimen niet),
                       # de diffs van 📜 Wijzigingen (ext24) en een volledige run van de analist (zijn stappen en bewijs): per run,
                       # de laatste run van een incident en de lijst extern bewijs. Het overzicht /api/inzicht/analist (korte rijen)
                       # blijft leesbaar; de q/-spiegels zijn POST en dus al geweigerd zonder app
                       "/api/inzicht/configuratie", "/api/inzicht/q/configuratie", "/api/wijzigingen", "/api/inzicht/analist/run",
                       "/api/inzicht/analist/incident", "/api/inzicht/analist/bewijs",
                       # ext57: 🔎 IP-analyse (aanmeldingen met gebruikersnamen, verbindingen per adres, de CSV): voorvoegsel, dus
                       # ook /ipanalyse/aanmeldingen.csv en de POST-spiegels
                       "/api/inzicht/ipanalyse", "/api/inzicht/q/ipanalyse",
                       # ext59: 🚦 Meldingsbeleid (syslogregels met hun voorbeelden, trapinhoud, gemaskeerde ontvangers, de meldingen)
                       # en het pushlog van /api/push/info (besluit 32)
                       "/api/inzicht/meldbeleid", "/api/inzicht/q/meldbeleid", "/api/push/info",
                       # ext62: 🔔 de berichten van de meldfilter (titels met toestellen en adressen)
                       "/api/inzicht/meldfilter", "/api/inzicht/q/meldfilter",
                       # ext64: zelf bijwerken start een installer als root (via aiverslag-update.path)
                       "/api/inzicht/over/bijwerken",
                       # ext66: het live logboek van een zelfupdate (uitvoer van de installer) en de crashrapporten (stacktraces)
                       "/api/inzicht/over/log", "/api/inzicht/q/over/log", "/api/inzicht/crash", "/api/inzicht/q/crash",)
WAN_WEIGER_TEKST = "van buitenaf niet zonder de gekoppelde app (opnames, exports, actiecodes, configuratie en de analist; WEB_WAN)"
WAN_VRIJ = {"/api/app/pair", "/api/app/ping", "/app/login", "/api/actie", "/api/meldbeleid/knop", "/.well-known/security.txt"}   # eigen bescherming (eenmalige code)
_LAN = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                                                 "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128"))   # privé, CGNAT, link-local, loopback


def login_aan():
    return bool((E("WEB_USER") or "").strip() and (E("WEB_PASS") or ""))


def wan_modus():
    """1.8.4 (AV-03): zonder weblogin is de standaard 'app' (van buitenaf alleen met de gekoppelde app), met login 'lezen'."""
    standaard = "lezen" if login_aan() else "app"
    m = (E("WEB_WAN") or standaard).strip().lower()
    return m if m in WAN_MODI else standaard


def _netten(naam):
    uit = []
    for x in (E(naam) or "").replace(";", ",").split(","):
        x = x.strip()
        if x:
            try:
                uit.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                pass
    return uit


def _adres_wan(ip):
    """True = buiten, False = eigen netwerk, None = geen (leesbaar) adres."""
    try:
        a = ipaddress.ip_address((ip or "").strip().strip("[]"))
    except ValueError:
        return None
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    if any(a in n for n in _netten("WEB_WAN_IPS")):
        return True
    if any(a in n for n in _LAN if n.version == a.version):     # niet is_private: dat telt ook documentatie-adressen mee
        return False
    return not any(a in n for n in _netten("WEB_LAN_NETTEN"))


def is_wan(r):
    """True als het verzoek van buitenaf komt (zie hierboven)."""
    h = r.headers
    if onbekende_proxy(r):                                         # AV-04: doorgestuurd door een niet-aangegeven proxy = buiten
        return True
    if proxy_zonder_klant(r):                                      # de proxy geeft de bezoeker niet door: onbekend = buiten
        return True
    ip = klant_ip(r)
    w = _adres_wan(ip)
    if w is None:
        w = not _loopback(ip) and ip != ""                         # onleesbaar adres: voorzichtig = buiten (leeg = intern, bv. tests)
    cf = (h.get("cf-connecting-ip") or "").strip()
    if cf or (h.get("cf-ray") or "").strip():
        # via de tunnel: het adres dat Cloudflare meegeeft. Een privé-adres daarin (WARP vanaf het eigen netwerk) telt als thuis,
        # zoals V5_EXPORT_ALLEEN_LAN dat sinds ext47 doet — maar alleen als de verbinding zelf van de server of het LAN komt: wie de
        # dienst rechtstreeks van buitenaf bereikt, kan de kop zelf kiezen.
        return w or _adres_wan(cf) is not False
    return w


def zeker_lan(r):
    """ext57: True als het verzoek zeker van het eigen netwerk komt: niet van buitenaf (is_wan) en het effectieve adres
    (Cf-Connecting-IP als is_wan die kop al nakeek, anders bron_ip) is leesbaar, geen loopback en hoort bij het eigen netwerk
    (_adres_wan is False; WEB_WAN_IPS telt als buiten). Een lokale proxy of tunnel zonder echte herkomst (127.0.0.1) is dus niet
    zeker. Voor downloads met V5_EXPORT_ALLEEN_LAN=1 (de CSV van ext57, exportpakketten in ext42)."""
    try:
        if is_wan(r):
            return False
        adres = (r.headers.get("cf-connecting-ip") or "").strip() or klant_ip(r)
        a = ipaddress.ip_address((adres or "").strip().strip("[]"))
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return not a.is_loopback and _adres_wan(str(a)) is False


def app_token(r):
    """Het id van een geldig app-token (Bearer of av_app-cookie), of None. Werkt op de originele koppen: de middleware van
    installeer() is de buitenste (ext40 komt na ext32/ext33), dus vóór ext32 de Bearer-kop herschrijft."""
    a = r.headers.get("authorization") or ""
    tok = a[7:].strip() if a.lower().startswith("bearer ") else ""
    if not tok:
        try:
            tok = r.cookies.get("av_app", "") or ""
        except Exception:
            tok = ""
    if not tok:
        return None
    try:
        import ext32
        return ext32.tok_ok(tok)
    except Exception:
        return None


# ext61: toegang van buitenaf na Authentik. NPM (forward-auth naar Authentik) zet na een geslaagde login de kop
#  X-authentik-username. Die kop telt alleen (1) als het verzoek van een vertrouwde proxy komt (WEB_PROXY_IPS, standaard NPM
#  standaard geen (ext64: vroeger een vast adres); het adres is bron_ip, dus X-Real-IP van de eigen nginx), (2) niet op de paden die NPM zonder Authentik
#  doorlaat (app, actie, meldknop, apk/ca) en (3) niet samen met een app-sleutel of av_app-cookie: NPM laat die zonder Authentik
#  door, dus wie zelf een cookie en de kop verzint, komt er zo niet in. Elk ander verzoek: de kop wordt genegeerd.
#  1.8.4 (AV-05): met WEB_AUTHENTIK_GEHEIM moet de proxy ook een geheime kop (WEB_AUTHENTIK_GEHEIM_KOP, standaard
#  X-Aiverslag-Proxy-Secret) meesturen, alleen in de locatie die Authentik controleerde: een bezoeker kent die waarde niet. Elk
#  Cookie met 'av_app' erin (ook leeg) telt als app-cookie. Het NPM-voorbeeld staat in docs/reverse-proxy.md.
AUTHENTIK_ZONDER = ("/api/app/", "/app/", "/aiverslag.apk", "/ca.", "/ca/")      # /api/actie en de meldknop: WAN_VRIJ (exact)


def _in_netten(ip, naam, standaard=""):
    try:
        a = ipaddress.ip_address((ip or "").strip().strip("[]"))
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    netten = []
    waarde = os.environ[naam] if naam in os.environ else standaard        # leeg gezet = niemand (niet de standaard)
    for x in (waarde or "").replace(";", ",").split(","):
        x = x.strip()
        if x:
            try:
                netten.append(ipaddress.ip_network(x, strict=False))
            except ValueError:
                pass
    return any(a.version == n.version and a in n for n in netten)


def authentik_gebruiker(r):
    """De gebruikersnaam die Authentik (via NPM) meegaf, of None als de kop er niet is of niet vertrouwd mag worden (zie hierboven)."""
    if not aan("WEB_AUTHENTIK", True):
        return None
    try:
        kop = (E("WEB_AUTHENTIK_KOP") or "X-authentik-username").strip().lower()
        naam = (r.headers.get(kop) or "").strip()
    except Exception:
        return None
    if not naam or len(naam) > 150 or not re.fullmatch(r"[\w.@+\- ]+", naam):
        return None
    pad = r.url.path or ""
    if pad.startswith(AUTHENTIK_ZONDER) or pad in WAN_VRIJ:
        return None
    geheim = E("WEB_AUTHENTIK_GEHEIM") or ""
    a = (r.headers.get("authorization") or "").strip()
    # 1.9.1: een browser die de weblogin nog kent, stuurt die mee; met het proxygeheim is de Authentik-controle toch bewezen
    if (a and not (geheim and a.lower().startswith("basic "))) or "av_app" in (r.headers.get("cookie") or ""):
        return None
    if not is_proxy(bron_ip(r)):
        return None
    if geheim:
        import hmac
        kop = (E("WEB_AUTHENTIK_GEHEIM_KOP") or "X-Aiverslag-Proxy-Secret").strip().lower()
        if not hmac.compare_digest((r.headers.get(kop) or "").encode("utf-8", "replace"), geheim.encode("utf-8", "replace")):
            return None
    return naam


def _met_login(request):
    """1.9.1: verzoeken die de weblogin (ext7) niet opnieuw hoeven te doen, krijgen de verwachte kop:
    - na Authentik, alleen als de proxy dat met WEB_AUTHENTIK_GEHEIM bewijst (anders vroeg de browser een tweede keer om een login);
    - GET /api/inzicht/ping van deze server zelf, voor een monitor op de server (geeft alleen versie en stand, geen gegevens)."""
    if not login_aan():
        return
    r = request
    lokaal = (r.url.path == "/api/inzicht/ping" and r.method in ("GET", "HEAD") and _loopback(bron_ip(r))
              and not any(r.headers.get(k) for k in ("x-forwarded-for", "forwarded", "cf-connecting-ip", "authorization")))
    if not lokaal and not (E("WEB_AUTHENTIK_GEHEIM") and authentik_gebruiker(r) is not None):
        return
    kop = b"Basic " + base64.b64encode(f"{E('WEB_USER')}:{E('WEB_PASS')}".encode())
    r.scope["headers"] = [h for h in r.scope["headers"] if h[0] != b"authorization"] + [(b"authorization", kop)]


def wan_besluit(r):
    """(ok, waarom) voor een verzoek van buitenaf; (True, '') voor het eigen netwerk of met WEB_WAN=open."""
    modus = wan_modus()
    if modus == "open" or not is_wan(r):
        return True, ""
    pad, methode = r.url.path, (r.method or "GET").upper()
    if pad.startswith(WAN_NOOIT):
        return False, "van buitenaf geweigerd: app koppelen kan alleen vanaf het eigen netwerk"
    if pad in WAN_VRIJ or methode == "OPTIONS":
        return True, ""
    if app_token(r) is not None:
        return True, ""
    if authentik_gebruiker(r) is not None:                      # ext61: na Authentik (via NPM) zoals met de app
        return True, ""
    if modus == "app":
        return False, "van buitenaf alleen met de gekoppelde app (WEB_WAN=app)"
    if methode not in ("GET", "HEAD"):
        return False, "schrijfacties van buitenaf alleen met de gekoppelde app; thuis of via VPN werkt alles (WEB_WAN)"
    if pad.startswith(WAN_ZONDER_APP_NIET):
        return False, WAN_WEIGER_TEKST
    return True, ""


def wan_tip(r):
    """Bij een weigering: waarom een bezoeker van thuis hier toch als buiten telt (het adres zelf staat in de zelftest, niet in het antwoord)."""
    if onbekende_proxy(r):
        return "Dit verzoek kwam via een proxy die niet in WEB_PROXY_IPS staat (/etc/aiverslag.env): zet het adres van de proxy daar, dan telt het adres van de bezoeker."
    if proxy_zonder_klant(r):
        return "De proxy in WEB_PROXY_IPS geeft het adres van de bezoeker niet door: laat hem X-Forwarded-For meesturen."
    return ""


def herkomst(r):
    delen = []
    cf = (r.headers.get("cf-connecting-ip") or "").strip()
    if cf:
        delen.append(f"cloudflare {cf[:46]}")
    xff = (r.headers.get("x-forwarded-for") or "").split(",")[0].strip()
    if xff and xff != bron_ip(r) and xff != cf:
        delen.append(f"doorgestuurd voor {xff[:46]}")
    a = r.headers.get("authorization") or ""
    if a.lower().startswith("bearer "):
        delen.append("app-sleutel")
    elif a.lower().startswith("basic "):
        delen.append("basic-login")
    try:
        if r.cookies.get("av_app"):
            delen.append("app-cookie")
    except Exception:
        pass
    if "AIverslagApp" in (r.headers.get("user-agent") or ""):
        delen.append("Android-app")
    try:
        g = authentik_gebruiker(r)
        if g:
            delen.append(f"authentik {g[:40]}")
    except Exception:
        pass
    return ", ".join(delen)


SCHEMA = """CREATE TABLE IF NOT EXISTS schrijflog(id INTEGER PRIMARY KEY, ts INTEGER, methode TEXT, pad TEXT, status INTEGER, ip TEXT,
  herkomst TEXT, ua TEXT, duur_ms INTEGER);
CREATE INDEX IF NOT EXISTS schrijflog_ts ON schrijflog(ts);"""


def _verbinding():
    c = sqlite3.connect(_db_pad(), timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=10000")
    if not _S["schema"]:
        c.executescript(SCHEMA)
        _S["schema"] = True
    return c


def schrijf_log(x):
    try:
        c = _verbinding()
        try:
            c.execute("INSERT INTO schrijflog(ts, methode, pad, status, ip, herkomst, ua, duur_ms) VALUES(?,?,?,?,?,?,?,?)",
                      (int(time.time()), x["methode"], x["pad"][:200], x["status"], x["ip"], x["herkomst"][:200], x["ua"][:200], x["duur_ms"]))
            c.commit()
        finally:
            c.close()
        _S["log_fout"] = ""
    except Exception as ex:
        _S["log_fout"] = f"{type(ex).__name__}: {ex}"[:200]


def log_lijst(n=100, ip=None, pad=None):
    c = _verbinding()
    try:
        w, a = [], []
        if ip:
            w.append("ip=?")
            a.append(ip)
        if pad:
            w.append("pad LIKE ?")
            a.append(pad.replace("%", "") + "%")
        q = "SELECT * FROM schrijflog" + (" WHERE " + " AND ".join(w) if w else "") + " ORDER BY id DESC LIMIT ?"
        items = [dict(r) for r in c.execute(q, a + [max(1, min(1000, int(n)))])]
        tot = c.execute("SELECT COUNT(*) FROM schrijflog").fetchone()[0]
        return {"items": items, "totaal": tot}
    finally:
        c.close()


def headers(r=None):
    h = {"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
         "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()", "Cross-Origin-Resource-Policy": "same-origin"}
    if r is not None and ((r.headers.get("x-forwarded-proto") or r.url.scheme) == "https"):
        h["Cross-Origin-Opener-Policy"] = "same-origin"          # op http negeert de browser dit (met een consolefout)
    csp = E("WEB_CSP")
    if csp != "0":
        h["Content-Security-Policy"] = csp or CSP
    return h


def status():
    t = toegelaten_hosts()
    return {"actief": _S["actief"], "versie": _S["versie"], "hostcontrole": t is not None, "hosts": sorted(t) if t else [],
            "kop_verplicht": _S["actief"] and aan("WEB_CSRF_KOP", True), "kop": f"{KOP}: {KOP_WAARDE}", "zonder_kop": sorted(ZONDER_KOP),
            "schrijflog": aan("WEB_SCHRIJFLOG", True), "log_fout": _S["log_fout"], "geweigerd": dict(_S["geweigerd"]),
            "headers": sorted(headers()), "wan": {"modus": wan_modus(), "nooit": list(WAN_NOOIT), "zonder_app_niet": list(WAN_ZONDER_APP_NIET),
                                                  "lan_netten": [str(n) for n in _netten("WEB_LAN_NETTEN")],
                                                  "wan_ips": [str(n) for n in _netten("WEB_WAN_IPS")],
                                                  "proxy_ips": [str(n) for n in _netten("WEB_PROXY_IPS")],
                                                  "onbekende_proxy": sorted(_S.get("onbekende_proxy", {})),
                                                  "proxy_zonder_klant": sorted(_S.get("proxy_zonder_klant", {})),
                                                  "login": login_aan(), "authentik_geheim": bool(E("WEB_AUTHENTIK_GEHEIM"))}}


KOP_JS = r"""/* LabSentry (ext40): stuurt "X-Requested-With: aiverslag" mee met elke oproep naar deze server (bescherming tegen CSRF
   zonder login). Wordt als eerste script geladen, vóór alle andere, zodat ook scripts die fetch bewaren de kop meesturen. */
(() => {
  'use strict';
  if (window.__aivKop) return;
  window.__aivKop = true;
  const KOP = 'X-Requested-With', WAARDE = 'aiverslag';
  const eigen = (u) => { try { return new URL(u, location.href).origin === location.origin; } catch (e) { return false; } };
  const oFetch = window.fetch;
  if (typeof oFetch === 'function') {
    window.fetch = function (invoer, init) {
      try {
        const isReq = typeof Request !== 'undefined' && invoer instanceof Request;
        const url = typeof invoer === 'string' ? invoer : (invoer && invoer.url) || String(invoer);
        if (eigen(url)) {
          init = Object.assign({}, init || {});
          const h = new Headers(init.headers || (isReq ? invoer.headers : undefined));
          h.set(KOP, WAARDE);
          init.headers = h;
        }
      } catch (e) { /* de oproep zelf nooit breken */ }
      return oFetch.call(window, invoer, init);
    };
  }
  try {
    const X = XMLHttpRequest.prototype, oOpen = X.open, oSend = X.send;
    X.open = function (m, url) { try { this.__aivEigen = eigen(url); } catch (e) { /* */ } return oOpen.apply(this, arguments); };
    X.send = function () { try { if (this.__aivEigen) this.setRequestHeader(KOP, WAARDE); } catch (e) { /* */ } return oSend.apply(this, arguments); };
  } catch (e) { /* geen XHR */ }
})();
"""


# ---------------------------------------------------------------- installeren in de webapp
def installeer(app, versie=None):
    """Middleware (hostcontrole, security-headers, schrijflog) en routes. Na dit punt eist guard() de X-Requested-With-kop."""
    if getattr(app.state, "aiv_kern_web", False):
        return True
    from fastapi import Request
    from fastapi.responses import Response, JSONResponse, PlainTextResponse
    from starlette.concurrency import run_in_threadpool
    if versie:
        _S["versie"] = versie

    @app.get("/aiv-kop.js", include_in_schema=False)
    def kop_js():
        return Response(KOP_JS, media_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})

    @app.get("/api/schrijflog", include_in_schema=False)
    def schrijflog(r: Request):
        guard(r)
        try:
            n = int(r.query_params.get("n") or 100)
        except ValueError:
            n = 100
        ip = r.query_params.get("ip") or None
        if ip and not is_ip(ip):
            return JSONResponse({"fout": "ongeldig IP-adres"}, 400)
        return log_lijst(n, ip, r.query_params.get("pad") or None) | {"bewaar_dagen": EI("BEWAAR_SCHRIJFLOG_D", 365)}

    @app.get("/.well-known/security.txt", include_in_schema=False)
    def security_txt(r: Request):
        """RFC 9116. Contact: AIV_SECURITY_CONTACT (mailto:… of https://…), anders privé melden via de GitHub-repo van AIV_UPDATE_REPO."""
        try:
            from kern import over
            rp = over.repo()
        except Exception:
            rp = ""
        contact = (E("AIV_SECURITY_CONTACT") or "").strip()
        if not re.fullmatch(r"(mailto:[^\s@]+@[^\s@]+|https://[^\s]+)", contact):
            contact = f"https://github.com/{rp}/security/advisories/new" if rp else ""
        verloopt = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 180 * 86400))
        regels = ([f"Contact: {contact}"] if contact else []) + [f"Expires: {verloopt}", "Preferred-Languages: en, nl"]
        if rp:
            regels.append(f"Policy: https://github.com/{rp}/blob/main/SECURITY.md")
        return PlainTextResponse("\n".join(regels) + "\n", headers={"Cache-Control": "max-age=86400"})

    @app.get("/api/beveiliging", include_in_schema=False)
    def beveiliging(r: Request):
        guard(r)
        return status()

    async def noteer_schrijf(request, pad, status_code, t0=None):
        if request.method in ("GET", "HEAD", "OPTIONS") or not aan("WEB_SCHRIJFLOG", True) or pad.startswith(LOG_NIET):
            return
        x = {"methode": request.method, "pad": pad, "status": status_code, "ip": bron_ip(request), "herkomst": herkomst(request),
             "ua": str(request.headers.get("user-agent") or ""), "duur_ms": int((time.time() - t0) * 1000) if t0 else 0}
        try:
            await run_in_threadpool(schrijf_log, x)
        except Exception:
            pass

    @app.middleware("http")
    async def aiv_beveiliging(request, call_next):
        pad = request.url.path
        host = request.headers.get("host") or ""
        if pad not in HOST_VRIJ and not host_ok(host):
            with _S["lock"]:
                _S["geweigerd"]["onbekende hostnaam"] = _S["geweigerd"].get("onbekende hostnaam", 0) + 1
                if time.time() - _S["gelogd"].get(("host", host), 0) > 600:
                    _S["gelogd"][("host", host)] = time.time()
                    print(f"kern.web: hostnaam {host!r} niet toegelaten ({request.method} {pad}, ip {bron_ip(request)}); "
                          "voeg hem toe aan WEB_HOSTS in /etc/aiverslag.env als dit een eigen naam is", file=sys.stderr, flush=True)
            tekst = (f"Onbekende hostnaam '{host[:80]}'. Is dit een eigen naam van LabSentry, zet hem dan in WEB_HOSTS "
                     "in /etc/aiverslag.env (komma-gescheiden) en herstart aiverslag-web.")
            try:
                from . import taal
                tekst = taal.voor(request, tekst)          # in de taal van de browser (Accept-Language)
            except Exception:
                pass
            return PlainTextResponse(tekst, status_code=421, headers=headers(request))
        sfs = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if (sfs == "cross-site" and pad.startswith("/api/") and pad not in ZONDER_KOP and pad not in HOST_VRIJ
                and pad not in WAN_VRIJ and request.method in ("GET", "HEAD")
                and not (request.headers.get("authorization") or "").lower().startswith("bearer ")):   # app-sleutel: geen CSRF
            # AV-19: de oudere leesroutes hebben geen guard(); een andere site mag een ingelogde browser ze ook niet laten opvragen
            with _S["lock"]:
                _S["geweigerd"]["verzoek van een andere site"] = _S["geweigerd"].get("verzoek van een andere site", 0) + 1
            waarom = f"verzoek van een andere site (Sec-Fetch-Site: {sfs})"
            try:
                from . import taal
                waarom = taal.voor(request, waarom)
            except Exception:
                pass
            return JSONResponse({"detail": waarom}, status_code=403, headers=headers(request))
        ok, waarom = wan_besluit(request)
        if not ok:
            with _S["lock"]:
                soort = "van buitenaf"
                _S["geweigerd"][soort] = _S["geweigerd"].get(soort, 0) + 1
                if time.time() - _S["gelogd"].get(("wan", pad), 0) > 300:
                    _S["gelogd"][("wan", pad)] = time.time()
                    print(f"kern.web: {request.method} {pad} van buitenaf geweigerd (403, ip {bron_ip(request)}, "
                          f"{herkomst(request) or 'geen app'}); WEB_WAN={wan_modus()}", file=sys.stderr, flush=True)
            try:
                from . import taal
                tip = wan_tip(request)
                waarom = taal.voor(request, waarom) + (". " + taal.voor(request, tip) if tip else "")
            except Exception:
                pass
            resp = JSONResponse({"detail": waarom, "wan": True}, status_code=403, headers=headers(request))
            await noteer_schrijf(request, pad, 403)
            return resp
        _met_login(request)
        t0 = time.time()
        try:
            resp = await call_next(request)
        except Exception:                             # onopgevangen fout: het antwoord maakt ext66, maar de poging hoort ook in het schrijflog
            await noteer_schrijf(request, pad, 500, t0)
            raise
        try:
            for k, v in headers(request).items():
                if k not in resp.headers:
                    resp.headers[k] = v
        except Exception:
            pass
        await noteer_schrijf(request, pad, getattr(resp, "status_code", 0), t0)
        return resp

    app.state.aiv_kern_web = True
    _S["actief"] = True
    return True
