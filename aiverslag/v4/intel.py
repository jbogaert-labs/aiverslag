# v4/intel.py — 🛰️ dreigingsinformatie: bekende bronnen gesynchroniseerd in intel.db, met snelle opzoekingen.
#  - Feeds: CISA KEV, Exploit-DB, URLhaus, ThreatFox, Feodo Tracker, OpenPhish, Phishing Army, Spamhaus DROP,
#    Emerging Threats, Tor-exitnodes, SSLBL (ext40) en de datalekkencatalogus van Have I Been Pwned. EPSS wordt per CVE opgevraagd.
#  - ext40: rollende feeds (ThreatFox 30 d, OpenPhish 14 d) bouwen op i.p.v. bij elke sync alles te wissen (V4_BEWAAR_<NAAM>).
#  - Elke feed heeft een eigen interval, ETag/If-Modified-Since, een groottegrens en een status (ok, fout, aantal, nieuw).
#  - Een feed die faalt, laat de vorige gegevens staan en probeert het later opnieuw; niets hiervan blokkeert de rest.
#  - Opzoekingen (domein, IP, CVE, datalek) gebruiken een kleine cache en zijn veilig vanuit de web- en AI-processen.
#  Instellen (optioneel, /etc/aiverslag.env): V4_INTEL=1, V4_FEED_<NAAM>=0 (uitzetten), V4_URL_<NAAM>=… (andere bron),
#  ABUSECH_KEY=… (Auth-Key voor abuse.ch), V4_INTEL_MAX_MB=60.
import os, io, re, csv, json, time, zlib, sqlite3, threading, ipaddress
from urllib.parse import urlsplit

import requests

from kern.db import migreer as _migreer
from v2 import kern

DB = os.path.join(getattr(kern, "OPSLAG", kern.BASE), "intel.db")      # ext40: bij de gegevens (AIV_DATA)
UA = "LabSentry/40 (Inzicht; thuisnetwerk; +https://github.com/jbogaert-labs/labsentry)"

FEEDS = {
    "kev": {"url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "soort": "cve", "uur": 12,
            "label": "CISA KEV (actief misbruikte kwetsbaarheden)", "parser": "kev", "fam": "kev"},
    "exploitdb": {"url": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv", "soort": "cve", "uur": 168,
                  "label": "Exploit-DB (publieke exploits)", "parser": "exploitdb", "fam": "exploitdb", "max_mb": 90},
    # 12/2026: abuse.ch gaf 410 Gone op de oude downloads; de exports staan nu op <platform>-api.abuse.ch/v2/files/exports/<Auth-Key>/…
    # en werken alleen met een (gratis) sleutel van auth.abuse.ch. Zonder ABUSECH_KEY staan deze feeds uit ('vereist').
    "urlhaus": {"url": "https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv", "soort": "ioc", "cat": "malware", "uur": 6,
                "label": "URLhaus (malware-verspreiding)", "parser": "urlhaus_csv", "fam": "abusech", "sleutel": "ABUSECH_KEY", "vereist": True,
                "bewaar_d": 30},
    # ext40: 'recent' is een rollend venster van ±48 u; met bewaar_d bouwt intel.db 30 dagen op (vroeger: elke sync alles gewist)
    "threatfox": {"url": "https://threatfox-api.abuse.ch/v2/files/exports/{KEY}/recent.csv", "soort": "ioc", "cat": "c2", "uur": 6,
                  "label": "ThreatFox (C2- en malware-IOC's)", "parser": "threatfox", "fam": "abusech", "sleutel": "ABUSECH_KEY", "vereist": True,
                  "bewaar_d": 30},
    "feodo": {"url": "https://feodotracker.abuse.ch/downloads/ipblocklist.json", "soort": "ioc", "cat": "c2", "uur": 6,
              "label": "Feodo Tracker (botnet-C2)", "parser": "feodo", "fam": "abusech", "sleutel": "ABUSECH_KEY"},
    "openphish": {"url": "https://openphish.com/feed.txt", "soort": "ioc", "cat": "phishing", "uur": 6,
                  "label": "OpenPhish (phishing)", "parser": "urls", "fam": "phishlijst", "bewaar_d": 14},
    "phishingarmy": {"url": "https://phishing.army/download/phishing_army_blocklist.txt", "soort": "ioc", "cat": "phishing", "uur": 12,
                     "label": "Phishing Army (phishing)", "parser": "domeinen", "fam": "phishlijst"},
    "drop": {"url": "https://www.spamhaus.org/drop/drop_v4.json", "soort": "ioc", "cat": "crimineel", "uur": 24,
             "label": "Spamhaus DROP (gekaapte netwerken)", "parser": "drop", "fam": "spamhaus"},
    "et": {"url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "soort": "ioc", "cat": "gecompromitteerd", "uur": 24,
           "label": "Emerging Threats (gecompromitteerde hosts)", "parser": "ips", "fam": "et"},
    "tor": {"url": "https://check.torproject.org/torbulkexitlist", "soort": "ioc", "cat": "tor", "uur": 6,
            "label": "Tor-exitnodes", "parser": "ips", "fam": "tor"},
    "hibp": {"url": "https://haveibeenpwned.com/api/v3/breaches", "soort": "breach", "uur": 24,
             "label": "Have I Been Pwned (datalekken)", "parser": "hibp", "fam": "hibp"},
    # ext40: abuse.ch SSLBL — SHA1-vingerafdrukken van TLS-certificaten van malware-C2's (de SSLBL-IP-lijst is sinds 03/01/2025
    # leeg en wordt niet meer bijgehouden; de certificatenlijst wel). Opzoeken: intel.certificaat(sha1), 🔎 Opzoeken (40 hex-tekens).
    "sslbl": {"url": "https://sslbl.abuse.ch/blacklist/sslblacklist.csv", "soort": "ioc", "cat": "c2", "uur": 24,
              "label": "SSLBL (certificaten van malware-C2's)", "parser": "sslbl", "fam": "abusech", "sleutel": "ABUSECH_KEY"},
}
# ext40: hoe lang een IOC blijft staan nadat hij uit de feed verdween (dagen). Feeds zonder bewaartermijn zijn een volledige momentopname
# en worden bij elke sync vervangen. V4_BEWAAR_<NAAM>=dagen overschrijft (0 = vervangen zoals vroeger).
EPSS_URL = "https://api.first.org/data/v1/epss"
CAT_LABEL = {"phishing": "phishing", "malware": "malware-verspreiding", "c2": "command-and-control", "crimineel": "crimineel netwerk",
             "gecompromitteerd": "gecompromitteerde host", "tor": "Tor-exitnode"}

# Gedeelde platformen: een phishingpagina op docs.google.com zegt niets over wie docs.google.com gebruikt.
PLATFORM = {
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "goo.gl", "forms.gle", "g.co", "youtube.com", "youtu.be",
    "microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com", "sharepoint.com", "1drv.ms",
    "windows.net", "azureedge.net", "apple.com", "icloud.com", "amazon.com", "amazonaws.com", "cloudfront.net", "adobe.com",
    "dropbox.com", "dropboxusercontent.com", "box.com", "wetransfer.com", "we.tl", "linkedin.com", "facebook.com", "fb.me",
    "instagram.com", "whatsapp.com", "wa.me", "twitter.com", "x.com", "t.co", "t.me", "telegram.org", "telegra.ph", "discord.com",
    "discord.gg", "discordapp.com", "paypal.com", "cloudflare.com", "akamai.net", "akamaized.net", "github.com", "gitlab.com",
    "bit.ly", "tinyurl.com", "rebrand.ly", "cutt.ly", "is.gd", "ow.ly", "qrco.de", "linktr.ee", "ipfs.io", "dweb.link",
    "github.io", "githubusercontent.com", "gitlab.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "appspot.com",
    "vercel.app", "netlify.app", "herokuapp.com", "glitch.me", "r2.dev", "wixsite.com", "wix.com", "weebly.com", "webflow.io",
    "blogspot.com", "wordpress.com", "medium.com", "notion.site", "canva.site", "typeform.com", "jotform.com", "square.site",
    "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org", "sytes.net", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
    # dead drops en payload-hosting op legitieme diensten (een kwaadaardige URL daar zegt niets over wie de dienst gebruikt)
    "steamcommunity.com", "steampowered.com", "pastebin.com", "paste.ee", "rentry.co", "rentry.org", "hastebin.com", "ghostbin.com",
    "bitbucket.org", "sourceforge.net", "mediafire.com", "mega.nz", "mega.io", "gofile.io", "catbox.moe", "4shared.com", "transfer.sh",
    "file.io", "filebin.net", "pixeldrain.com", "anonfiles.com", "tumblr.com", "reddit.com", "vk.com", "ok.ru", "yandex.ru", "yandex.com",
    "imgur.com", "ibb.co", "imgbb.com", "postimg.cc", "archive.org", "twitch.tv", "chess.com", "telegram.me", "telegram.dog",
    "backblazeb2.com", "dropboxapi.com", "live.net", "office.net", "msn.com", "bing.com", "yahoo.com", "zoom.us", "slack.com",
    "notion.so", "airtable.com", "figma.com", "canva.com", "trello.com", "atlassian.net", "zendesk.com", "freshdesk.com",
    "t.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id", "v.gd", "lnkd.in", "buff.ly", "bit.do", "shorte.st",
    "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "onrender.com", "fly.dev", "railway.app", "replit.app", "repl.co",
    "surge.sh", "neocities.org", "000webhostapp.com", "digitaloceanspaces.com", "wasabisys.com", "myshopify.com", "webnode.page",
    "jimdosite.com", "strikingly.com", "carrd.co", "framer.app", "godaddysites.com",
    # ext60: publieke CDN's voor scripts en pakketten (cdn.jsdelivr.net/gh/<iemand>/… staat op URLhaus, niet jsdelivr zelf)
    "jsdelivr.net", "unpkg.com", "cdnjs.com", "statically.io", "fastly.net", "edgekey.net", "edgesuite.net", "akamaiedge.net",
}
# Platformen waar een subdomein wél van één klant is (evil.github.io is specifiek): het subdomein blijft, het platform zelf niet.
KLANT_SUB = {"github.io", "gitlab.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "appspot.com", "vercel.app",
             "netlify.app", "herokuapp.com", "glitch.me", "r2.dev", "wixsite.com", "weebly.com", "webflow.io", "blogspot.com",
             "square.site", "notion.site", "canva.site", "sharepoint.com", "duckdns.org", "ddns.net", "no-ip.org", "hopto.org",
             "zapto.org", "sytes.net", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "windows.net", "cloudfront.net", "amazonaws.com",
             "azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "onrender.com", "fly.dev", "railway.app", "replit.app", "repl.co",
             "surge.sh", "neocities.org", "000webhostapp.com", "digitaloceanspaces.com", "wasabisys.com", "myshopify.com", "webnode.page",
             "jimdosite.com", "strikingly.com", "carrd.co", "framer.app", "godaddysites.com", "atlassian.net", "zendesk.com", "freshdesk.com"}
# Netwerken van CDN's en grote front-ends: één IP bedient duizenden sites, dus een "C2-IP" daar zegt niets over een verbinding ernaartoe.
CDN_ASN = {13335, 209242, 20940, 16625, 16702, 18680, 18717, 21342, 21357, 21399, 23454, 23455, 33905, 34164, 35204, 35993, 35994, 43639,
           54113, 15169, 19551, 30148, 200325, 15133, 22822, 20446, 33438}
SLD = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.za", "co.jp", "com.br", "com.cn", "com.tr",
       "com.mx", "com.ar", "co.in", "co.kr", "com.tw", "com.hk", "com.sg", "com.ua", "com.pl", "co.il", "com.my", "com.vn"}
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
DOM_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,23}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS feed(naam TEXT PRIMARY KEY, url TEXT, ts INTEGER, ok INTEGER, fout TEXT, etag TEXT, lastmod TEXT,
  n INTEGER DEFAULT 0, nieuw INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0, duur_ms INTEGER DEFAULT 0, volgende INTEGER DEFAULT 0,
  gewijzigd INTEGER DEFAULT 0, pogingen INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS ioc(waarde TEXT, soort TEXT, bron TEXT, cat TEXT, eerst INTEGER, laatst INTEGER, extra TEXT,
  PRIMARY KEY(waarde, bron)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS net(start INTEGER, eind INTEGER, bron TEXT, cat TEXT, cidr TEXT, eerst INTEGER, extra TEXT,
  PRIMARY KEY(start, eind, bron)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS net_eind ON net(eind);
CREATE INDEX IF NOT EXISTS ioc_cat ON ioc(cat);
CREATE TABLE IF NOT EXISTS cve(id TEXT PRIMARY KEY, kev INTEGER DEFAULT 0, kev_datum TEXT, kev_due TEXT, ransomware INTEGER DEFAULT 0,
  vendor TEXT, product TEXT, naam TEXT, beschrijving TEXT, actie TEXT, exploit INTEGER DEFAULT 0, exploit_n INTEGER DEFAULT 0,
  epss REAL, epss_pct REAL, epss_ts INTEGER DEFAULT 0, ts INTEGER) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cve_kev ON cve(kev, kev_datum);
CREATE TABLE IF NOT EXISTS breach(naam TEXT PRIMARY KEY, titel TEXT, domein TEXT, datum TEXT, toegevoegd TEXT, aantal INTEGER,
  klassen TEXT, geverifieerd INTEGER, gevoelig INTEGER, spam INTEGER, ts INTEGER);
CREATE INDEX IF NOT EXISTS breach_domein ON breach(domein);
CREATE TABLE IF NOT EXISTS arp(ip TEXT, mac TEXT, intf TEXT, eerst INTEGER, laatst INTEGER, n INTEGER DEFAULT 1, PRIMARY KEY(ip, mac)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS gebeur(id TEXT PRIMARY KEY, ts INTEGER, soort TEXT, tekst TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS gebeur_ts ON gebeur(soort, ts);
CREATE TABLE IF NOT EXISTS lookalike(dom TEXT PRIMARY KEY, voor TEXT, techniek TEXT, eerst INTEGER, laatst INTEGER, a TEXT, mx TEXT, actief INTEGER);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""
_LOCK = threading.Lock()
_SCHEMA_OK = set()


# ---------------------------------------------------------------- databank
SCHEMAVERSIE = 1                       # iets toegevoegd aan SCHEMA? Verhoog dit, anders komt het niet in een bestaande databank


def db():
    try:                                   # ext42: getimede verbinding (kern.meet)
        from kern import meet as _meet
        _fac = _meet.factory()
    except Exception:
        _fac = sqlite3.Connection
    c = sqlite3.connect(DB, timeout=20, factory=_fac)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA busy_timeout=20000")
    if DB not in _SCHEMA_OK:
        c.execute("PRAGMA journal_mode=WAL")
        _migreer(c, "intel.db", SCHEMAVERSIE, SCHEMA)
        _SCHEMA_OK.add(DB)
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def mget(c, k, d=None):
    return kern.mget(c, k, d)


def mset(c, k, v):
    kern.mset(c, k, v)


def bestaat():
    return os.path.exists(DB)


def actief(naam):
    f = FEEDS.get(naam) or {}
    if f.get("vereist") and f.get("sleutel") and not kern.E(f["sleutel"]) and not kern.E("V4_URL_" + naam.upper()):
        return False                       # zonder sleutel geen download mogelijk: netjes uit in plaats van elke 6 u een fout
    return kern.aan("V4_INTEL", True) and kern.aan("V4_FEED_" + naam.upper(), True)


def _zonder_sleutel(tekst, naam=None):
    """Een sleutel in een URL-pad mag nooit in de databank, de logs of de UI belanden."""
    tekst = str(tekst or "")
    for k in {FEEDS[n].get("sleutel") for n in FEEDS if FEEDS[n].get("sleutel")}:
        w = kern.E(k)
        if w and len(w) >= 6:
            tekst = tekst.replace(w, "{KEY}")
    return tekst


def url_van(naam):
    """De URL zoals hij bewaard en getoond wordt: met {KEY} in plaats van de sleutel."""
    return kern.E("V4_URL_" + naam.upper()) or FEEDS[naam]["url"]


def _echte_url(naam):
    f = FEEDS[naam]
    return url_van(naam).replace("{KEY}", (kern.E(f["sleutel"]) or "") if f.get("sleutel") else "")


# ---------------------------------------------------------------- normaliseren
def norm_dom(d):
    d = str(d or "").strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    return d if DOM_RE.match(d) else ""


def apex(d):
    delen = d.split(".")
    if len(delen) >= 3 and ".".join(delen[-2:]) in SLD:
        return ".".join(delen[-3:])
    return ".".join(delen[-2:])


def gedeeld(d):
    """True als d een gedeeld platform is (of erop staat zonder eigen klant-subdomein): niet als IOC bewaren."""
    if not d:
        return True
    if d in PLATFORM:
        return True
    a = apex(d)
    if a in PLATFORM and a not in KLANT_SUB:
        return True
    for p in KLANT_SUB:
        if d == p:
            return True
    eerste = d.split(".")[0]
    if a in ("amazonaws.com", "wasabisys.com") and re.match(r"s3(?:[.-]|$)", eerste):
        return True                         # s3.amazonaws.com/<bucket>/…: path-style, gedeeld door iedereen
    if a == "digitaloceanspaces.com" and d.count(".") <= 2:
        return True
    if d.endswith(".core.windows.net") and d.count(".") <= 3:
        return True
    return False


def cdn(adres):
    """True als het IP bij een CDN/groot front-end hoort (Cloudflare, Akamai, Fastly, Google …): gedeeld door veel sites."""
    try:
        from v2 import geo
        a = geo.asn(adres)
    except Exception:
        return False
    try:
        return bool(a) and int(a[0]) in CDN_ASN
    except (TypeError, ValueError):
        return False


def host_van(url):
    url = str(url or "").strip()
    if not url:
        return ""
    if "://" not in url:
        url = "http://" + url
    try:
        h = urlsplit(url).hostname or ""
    except ValueError:
        return ""
    return h.strip(".").lower()


def kandidaten(dom):
    """dom en zijn ouders (zonder het publieke achtervoegsel zelf)."""
    delen = dom.split(".")
    out = [dom]
    for i in range(1, len(delen) - 1):
        k = ".".join(delen[i:])
        if k in SLD:
            break
        out.append(k)
    return out


def ip_int(ip):
    try:
        a = ipaddress.ip_address(ip)
        return int(a) if a.version == 4 else None
    except ValueError:
        return None


# ---------------------------------------------------------------- parsers
def _tekst(data):
    return data.decode("utf-8", "replace") if isinstance(data, bytes) else str(data)


def p_kev(data):
    j = json.loads(_tekst(data))
    out = {}
    for v in j.get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").upper()
        if not CVE_RE.fullmatch(cid):
            continue
        out[cid] = {"kev": 1, "kev_datum": v.get("dateAdded"), "kev_due": v.get("dueDate"),
                    "ransomware": 1 if str(v.get("knownRansomwareCampaignUse") or "").lower() == "known" else 0,
                    "vendor": kern.clip(v.get("vendorProject"), 80), "product": kern.clip(v.get("product"), 80),
                    "naam": kern.clip(v.get("vulnerabilityName"), 160), "beschrijving": kern.clip(v.get("shortDescription"), 500),
                    "actie": kern.clip(v.get("requiredAction"), 300)}
    if not out:
        raise ValueError("KEV: geen kwetsbaarheden in het antwoord")
    return out


def p_exploitdb(data):
    f = io.StringIO(_tekst(data))
    r = csv.DictReader(f)
    if not r.fieldnames or "codes" not in r.fieldnames:
        raise ValueError("Exploit-DB: kolom 'codes' ontbreekt")
    tel = {}
    for rij in r:
        for cid in CVE_RE.findall(rij.get("codes") or ""):
            cid = cid.upper()
            tel[cid] = tel.get(cid, 0) + 1
    if not tel:
        raise ValueError("Exploit-DB: geen CVE's gevonden")
    return {k: {"exploit": 1, "exploit_n": n} for k, n in tel.items()}


def _ioc_dom_of_ip(w, cat, extra=None, soort="domein"):
    w = str(w or "").strip().lower().strip("[]")
    if not w:
        return None
    if ip_int(w) is not None:
        a = ipaddress.ip_address(w)
        return (w, "ip", cat, extra) if a.is_global else None
    d = norm_dom(w)
    if soort == "host" and d.startswith("www."):
        d = d[4:]
    if not d or gedeeld(d):
        return None
    return (d, soort, cat, extra)


def _ioc_url(url, cat, extra=None):
    """IOC uit een URL. Zonder pad is de host zelf kwaadaardig ("domein"); met pad kan het een gehackte of legitieme site zijn
    met één slechte pagina ("host": telt alleen voor die host of, als het een eigen domein is, de subdomeinen ervan)."""
    url = str(url or "").strip()
    h = host_van(url)
    if not h:
        return None
    try:
        pad = urlsplit(url if "://" in url else "http://" + url).path or ""
    except ValueError:
        pad = ""
    zonder_pad = pad in ("", "/")
    return _ioc_dom_of_ip(h, cat, dict(extra or {}, url=kern.clip(url, 180)), "domein" if zonder_pad else "host")


def p_hosts(data, cat="malware"):
    out = []
    for regel in _tekst(data).splitlines():
        regel = regel.split("#", 1)[0].strip()
        if not regel:
            continue
        delen = regel.split()
        w = delen[1] if len(delen) >= 2 and delen[0] in ("127.0.0.1", "0.0.0.0", "::1") else delen[0]
        x = _ioc_dom_of_ip(w, cat)
        if x:
            out.append(x)
    return out


def p_domeinen(data, cat="phishing"):
    return p_hosts(data, cat)


def p_urls(data, cat="phishing"):
    out, gezien = [], set()
    for regel in _tekst(data).splitlines():
        regel = regel.strip()
        if not regel or regel.startswith("#"):
            continue
        x = _ioc_url(regel, cat)
        if not x or (x[0], x[1]) in gezien:
            continue
        gezien.add((x[0], x[1]))
        out.append(x)
    return out


def _csv_rijen(tekst):
    """abuse.ch-CSV: commentaar met '#', de kop staat soms als '# kolom, kolom' erboven. Geeft dicts."""
    import csv
    kop, regels = None, []
    for regel in tekst.splitlines():
        if regel.startswith("#"):
            x = regel.lstrip("#").strip()
            if x.count(",") >= 3 and ('"' in x or "_" in x):
                kop = [k.strip().strip('"') for k in next(csv.reader([x]))]
            continue
        if regel.strip():
            regels.append(regel)
    rijen = list(csv.reader(regels, skipinitialspace=True))
    if kop is None and rijen and any(k in ("url", "ioc_value", "ioc") for k in rijen[0]):
        kop, rijen = rijen[0], rijen[1:]
    if not kop:
        return []
    return [dict(zip(kop, r)) for r in rijen if len(r) >= 2]


def p_urlhaus_csv(data, cat="malware"):
    """URLhaus recent.csv: id, dateadded, url, url_status, last_online, threat, tags, urlhaus_link, reporter."""
    out, gezien = [], set()
    rijen = _csv_rijen(_tekst(data))
    if not rijen:
        return p_hosts(data, cat)                        # een hostfile (eigen spiegel via V4_URL_URLHAUS of het oude formaat)
    for x in rijen:
        if str(x.get("url_status") or "").lower() == "offline":
            continue
        y = _ioc_url(x.get("url"), cat, {"type": x.get("threat") or None})
        if y and (y[0], y[1]) not in gezien:
            gezien.add((y[0], y[1]))
            out.append(y)
    return out


def p_threatfox(data):
    tekst = _tekst(data)
    if not tekst.lstrip()[:1] in ("{", "["):
        rijen = _csv_rijen(tekst)                        # recent.csv van de v2-exports
        return _threatfox_rijen(rijen)
    j = json.loads(tekst)
    rijen = []
    if isinstance(j, dict):
        if isinstance(j.get("data"), list):
            rijen = j["data"]
        else:
            for v in j.values():
                if isinstance(v, list):
                    rijen.extend(x for x in v if isinstance(x, dict))
    elif isinstance(j, list):
        rijen = [x for x in j if isinstance(x, dict)]
    return _threatfox_rijen(rijen)


def _threatfox_rijen(rijen):
    out = []
    for x in rijen:
        w = x.get("ioc_value") or x.get("ioc") or ""
        t = str(x.get("ioc_type") or "").lower()
        cat = "c2" if str(x.get("threat_type") or "") == "botnet_cc" else "malware"
        extra = {"malware": kern.clip(x.get("malware_printable") or x.get("malware"), 60), "vertrouwen": x.get("confidence_level"),
                 "type": x.get("threat_type")}
        if t == "ip:port":
            w = str(w).rsplit(":", 1)[0]
        elif t == "url":
            y = _ioc_url(w, cat, extra)
            if y:
                out.append(y)
            continue
        elif t not in ("domain", "ip"):
            continue
        y = _ioc_dom_of_ip(w, cat, extra)
        if y:
            out.append(y)
    return out


def p_feodo(data):
    j = json.loads(_tekst(data))
    rijen = j if isinstance(j, list) else (j.get("data") or []) if isinstance(j, dict) else []
    out = []
    for x in rijen:
        if not isinstance(x, dict):
            continue
        y = _ioc_dom_of_ip(x.get("ip_address"), "c2", {"malware": x.get("malware"), "poort": x.get("port"), "status": x.get("status")})
        if y:
            out.append(y)
    return out


def p_ips(data, cat):
    out = []
    for regel in _tekst(data).splitlines():
        regel = regel.split("#", 1)[0].split(";", 1)[0].strip()
        if not regel:
            continue
        w = regel.split()[0]
        if "/" in w:
            out.append(("net", w, cat, None))
            continue
        y = _ioc_dom_of_ip(w, cat)
        if y and y[1] == "ip":
            out.append(y)
    return out


def p_drop(data):
    out = []
    for regel in _tekst(data).splitlines():
        regel = regel.strip()
        if not regel:
            continue
        if regel.startswith("{"):
            try:
                x = json.loads(regel)
            except ValueError:
                continue
            if x.get("cidr"):
                out.append(("net", x["cidr"], "crimineel", {"sbl": x.get("sblid")}))
        else:                                   # oud tekstformaat: "1.2.3.0/24 ; SBL123"
            w = regel.split(";", 1)[0].strip()
            if "/" in w:
                out.append(("net", w, "crimineel", None))
    return out


def p_hibp(data):
    j = json.loads(_tekst(data))
    if not isinstance(j, list):
        raise ValueError("HIBP: onverwacht antwoord")
    out = []
    for b in j:
        if not isinstance(b, dict) or not b.get("Name"):
            continue
        out.append({"naam": b["Name"], "titel": b.get("Title") or b["Name"], "domein": norm_dom(b.get("Domain") or ""),
                    "datum": b.get("BreachDate"), "toegevoegd": (b.get("AddedDate") or "")[:10], "aantal": int(b.get("PwnCount") or 0),
                    "klassen": json.dumps(b.get("DataClasses") or [], ensure_ascii=False), "geverifieerd": 1 if b.get("IsVerified") else 0,
                    "gevoelig": 1 if b.get("IsSensitive") else 0, "spam": 1 if b.get("IsSpamList") else 0})
    return out


SHA1_RE = re.compile(r"^[0-9a-f]{40}$")


def norm_sha1(x):
    """'33:33:0E:…' of '33330e82…' → 40 kleine hex-tekens, anders None."""
    w = re.sub(r"[\s:]", "", str(x or "")).lower()
    return w if SHA1_RE.match(w) else None


def p_sslbl(data):
    """abuse.ch SSLBL (CSV): Listingdate,SHA1,Listingreason — '# …' zijn commentaarregels."""
    out, gezien = [], set()
    for rij in csv.reader(io.StringIO(_tekst(data))):
        if not rij or rij[0].lstrip().startswith("#") or len(rij) < 2:
            continue
        sha = norm_sha1(rij[1])
        if not sha or sha in gezien:
            continue
        gezien.add(sha)
        reden = (rij[2] if len(rij) > 2 else "").strip()
        cat = "c2" if re.search(r"C&C|C2\b|botnet", reden, re.I) else "malware"
        out.append((sha, "sha1", cat, {"malware": kern.clip(re.sub(r"\s*C&C$", "", reden), 60), "reden": kern.clip(reden, 80),
                                       "datum": rij[0].strip()[:19]}))
    if not out:
        raise ValueError("SSLBL: geen vingerafdrukken gevonden")
    return out


PARSERS = {"kev": p_kev, "exploitdb": p_exploitdb, "hosts": p_hosts, "domeinen": p_domeinen, "urls": p_urls, "threatfox": p_threatfox, "urlhaus_csv": p_urlhaus_csv,
           "feodo": p_feodo, "drop": p_drop, "hibp": p_hibp, "ips": p_ips, "sslbl": p_sslbl}


# ---------------------------------------------------------------- opslaan
def _bewaar_ioc(c, naam, items, ts):
    eerst = {r[0]: r[1] for r in c.execute("SELECT waarde, eerst FROM ioc WHERE bron=?", (naam,))}
    eerst_net = {r[0]: r[1] for r in c.execute("SELECT cidr, eerst FROM net WHERE bron=?", (naam,))}
    rijen, netten, gezien, host_idx = [], [], set(), {}
    for x in items:
        if x[0] == "net":
            try:
                n = ipaddress.ip_network(x[1], strict=False)
            except ValueError:
                continue
            if n.version != 4 or n.prefixlen < 8:
                continue
            cidr = str(n)
            if cidr in gezien:
                continue
            gezien.add(cidr)
            netten.append((int(n.network_address), int(n.broadcast_address), naam, x[2], cidr, eerst_net.get(cidr, ts),
                           kern.jd(x[3]) if x[3] else None))
        else:
            w, soort, cat, extra = x
            if w in gezien:
                if soort == "domein" and w in host_idx:      # dezelfde waarde ook zonder pad: geldt voor heel het domein
                    i = host_idx.pop(w)
                    rijen[i] = (w, soort, naam, cat, rijen[i][4], ts, kern.jd(extra) if extra else None)
                continue
            gezien.add(w)
            if soort == "host":
                host_idx[w] = len(rijen)
            rijen.append((w, soort, naam, cat, eerst.get(w, ts), ts, kern.jd(extra) if extra else None))
    nieuw = sum(1 for r in rijen if r[0] not in eerst) + sum(1 for r in netten if r[4] not in eerst_net)
    dagen = bewaar_dagen(naam)
    c.execute("DELETE FROM net WHERE bron=?", (naam,))                   # netten: altijd een volledige momentopname
    c.executemany("INSERT OR REPLACE INTO net(start, eind, bron, cat, cidr, eerst, extra) VALUES(?,?,?,?,?,?,?)", netten)
    if dagen > 0:
        # ext40: rollende feeds (ThreatFox 'recent' ≈ 48 u, OpenPhish ≈ dagen): bijwerken en pas na `dagen` zonder vermelding weg
        c.executemany("""INSERT INTO ioc(waarde, soort, bron, cat, eerst, laatst, extra) VALUES(?,?,?,?,?,?,?)
                         ON CONFLICT(waarde, bron) DO UPDATE SET soort=CASE WHEN ioc.soort='domein' THEN 'domein' ELSE excluded.soort END,
                         cat=excluded.cat, laatst=excluded.laatst, extra=COALESCE(excluded.extra, ioc.extra)""", rijen)
        c.execute("DELETE FROM ioc WHERE bron=? AND laatst<?", (naam, ts - int(dagen * 86400)))
        n = c.execute("SELECT COUNT(*) FROM ioc WHERE bron=?", (naam,)).fetchone()[0]
    else:
        c.execute("DELETE FROM ioc WHERE bron=?", (naam,))
        c.executemany("INSERT OR REPLACE INTO ioc(waarde, soort, bron, cat, eerst, laatst, extra) VALUES(?,?,?,?,?,?,?)", rijen)
        n = len(rijen)
    return n + len(netten), (nieuw if eerst or eerst_net else 0)


def bewaar_dagen(naam):
    """Bewaartermijn van een feed in dagen (0 = elke sync vervangen)."""
    v = kern.E(f"V4_BEWAAR_{naam.upper()}")
    try:
        return max(0.0, float(v)) if v not in (None, "") else float(FEEDS.get(naam, {}).get("bewaar_d") or 0)
    except ValueError:
        return float(FEEDS.get(naam, {}).get("bewaar_d") or 0)


def _bewaar_cve(c, naam, rijen, ts):
    oud = {r[0] for r in c.execute("SELECT id FROM cve WHERE " + ("kev=1" if naam == "kev" else "exploit=1"))}
    if naam == "kev":
        c.execute("UPDATE cve SET kev=0 WHERE kev=1")
        for cid, v in rijen.items():
            c.execute("""INSERT INTO cve(id, kev, kev_datum, kev_due, ransomware, vendor, product, naam, beschrijving, actie, ts)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET kev=1, kev_datum=excluded.kev_datum,
                         kev_due=excluded.kev_due, ransomware=excluded.ransomware, vendor=excluded.vendor, product=excluded.product,
                         naam=excluded.naam, beschrijving=excluded.beschrijving, actie=excluded.actie, ts=excluded.ts""",
                      (cid, 1, v["kev_datum"], v["kev_due"], v["ransomware"], v["vendor"], v["product"], v["naam"], v["beschrijving"],
                       v["actie"], ts))
    else:
        c.execute("UPDATE cve SET exploit=0, exploit_n=0 WHERE exploit=1")
        c.executemany("""INSERT INTO cve(id, exploit, exploit_n, ts) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET exploit=1,
                         exploit_n=excluded.exploit_n""", [(k, 1, v["exploit_n"], ts) for k, v in rijen.items()])
    return len(rijen), (len(set(rijen) - oud) if oud else 0)


def _bewaar_breach(c, rijen, ts):
    oud = {r[0] for r in c.execute("SELECT naam FROM breach")}
    c.execute("DELETE FROM breach")
    c.executemany("""INSERT OR REPLACE INTO breach(naam, titel, domein, datum, toegevoegd, aantal, klassen, geverifieerd, gevoelig, spam, ts)
                     VALUES(:naam,:titel,:domein,:datum,:toegevoegd,:aantal,:klassen,:geverifieerd,:gevoelig,:spam,:ts)""",
                  [dict(r, ts=ts) for r in rijen])
    return len(rijen), (len({r["naam"] for r in rijen} - oud) if oud else 0)


# ---------------------------------------------------------------- synchroniseren
def _sessie():
    s = requests.Session()
    s.headers.update({"User-Agent": UA, "Accept-Encoding": "gzip"})
    return s


def _haal(s, naam, f, st):
    url = url_van(naam)
    kop = {}
    if st and st.get("url") == url and st.get("gewijzigd"):      # ext40: ook na een mislukte poging (vroeger: alles opnieuw)
        if st.get("etag"):
            kop["If-None-Match"] = st["etag"]
        if st.get("lastmod"):
            kop["If-Modified-Since"] = st["lastmod"]
    if f.get("sleutel") and kern.E(f["sleutel"]):
        kop["Auth-Key"] = kern.E(f["sleutel"])
    grens = int(f.get("max_mb") or kern.EI("V4_INTEL_MAX_MB", 60)) * 1024 * 1024
    r = s.get(_echte_url(naam), headers=kop, timeout=(15, kern.EI("V4_INTEL_TIMEOUT", 90)), stream=True)
    if r.status_code == 304:
        return 304, None, r.headers
    if r.status_code in (401, 403) and f.get("sleutel"):
        raise PermissionError(f"geweigerd ({r.status_code}): " + (f"sleutel {f['sleutel']} ongeldig of verlopen (auth.abuse.ch)" if kern.E(f["sleutel"])
                                                                   else f"zet {f['sleutel']} in /etc/aiverslag.env"))
    if r.status_code == 410:
        raise ValueError("410 Gone: deze bron bestaat niet meer op dit adres (V4_URL_" + naam.upper() + " of V4_FEED_" + naam.upper() + "=0)")
    if r.status_code >= 400:
        raise ValueError(f"HTTP {r.status_code}")      # zonder de URL (kan een sleutel bevatten)
    buf = io.BytesIO()
    t0, max_s = time.time(), kern.EI("V4_INTEL_FEED_MAX_S", 180)
    try:
        for stuk in r.iter_content(256 * 1024):
            buf.write(stuk)
            if buf.tell() > grens:
                raise ValueError(f"groter dan {grens // 1048576} MB: afgebroken")
            if time.time() - t0 > max_s:
                raise TimeoutError(f"download duurde langer dan {max_s} s: afgebroken")
    finally:
        r.close()
    data = buf.getvalue()
    if url.endswith(".gz") or data[:2] == b"\x1f\x8b":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        data = d.decompress(data, 4 * grens)
        if d.unconsumed_tail:
            raise ValueError(f"uitgepakt groter dan {4 * grens // 1048576} MB: afgebroken")
    return r.status_code, data, r.headers


def sync_feed(c, s, naam, ts=None):
    """Haalt één feed op en bewaart hem. Geeft de nieuwe status (dict)."""
    f = FEEDS[naam]
    ts = ts or kern.nu()
    r = c.execute("SELECT * FROM feed WHERE naam=?", (naam,)).fetchone()
    st = dict(r) if r else {}
    t0 = time.time()
    nieuw_st = {"naam": naam, "url": url_van(naam), "ts": ts, "etag": st.get("etag"), "lastmod": st.get("lastmod"), "n": st.get("n") or 0,
                "nieuw": 0, "bytes": st.get("bytes") or 0, "gewijzigd": st.get("gewijzigd") or 0, "pogingen": 0}
    try:
        code, data, kop = _haal(s, naam, f, st)
        if code == 304:
            nieuw_st.update(ok=1, fout=None)
            if f["soort"] == "ioc" and bewaar_dagen(naam) > 0:
                # ext40: ongewijzigd → wat in de laatste versie stond, staat er nog (laatst = nu); wat al vroeger verdween, verloopt
                with _LOCK:
                    c.execute("UPDATE ioc SET laatst=? WHERE bron=? AND laatst>=?", (ts, naam, st.get("gewijzigd") or ts))
                    c.execute("DELETE FROM ioc WHERE bron=? AND laatst<?", (naam, ts - int(bewaar_dagen(naam) * 86400)))
                    nieuw_st["n"] = c.execute("SELECT COUNT(*) FROM ioc WHERE bron=?", (naam,)).fetchone()[0] + \
                        c.execute("SELECT COUNT(*) FROM net WHERE bron=?", (naam,)).fetchone()[0]
                    c.commit()
        else:
            p = PARSERS[f["parser"]]
            items = p(data, f["cat"]) if f["parser"] in ("ips", "hosts", "domeinen", "urls", "urlhaus_csv") else p(data)
            with _LOCK:
                if f["soort"] == "ioc":
                    if not items:
                        raise ValueError("leeg antwoord: vorige gegevens blijven staan")
                    n, nieuw = _bewaar_ioc(c, naam, items, ts)
                elif f["soort"] == "cve":
                    n, nieuw = _bewaar_cve(c, naam, items, ts)
                else:
                    n, nieuw = _bewaar_breach(c, items, ts)
                c.commit()
            nieuw_st.update(ok=1, fout=None, n=n, nieuw=nieuw, bytes=len(data), gewijzigd=ts, etag=kop.get("ETag"),
                            lastmod=kop.get("Last-Modified"))
        nieuw_st["volgende"] = ts + int(f["uur"] * 3600 * float(kern.EF("V4_INTEL_FACTOR", 1.0)))
    except Exception as ex:
        c.rollback()
        pog = (st.get("pogingen") or 0) + 1
        nieuw_st.update(ok=0, fout=_zonder_sleutel(f"{type(ex).__name__}: {ex}")[:300], pogingen=pog,
                        volgende=ts + min(int(f["uur"] * 3600), 1800 * (2 ** min(pog, 4))))
        if st:
            nieuw_st.update(n=st.get("n") or 0, etag=st.get("etag"), lastmod=st.get("lastmod"))
    nieuw_st["duur_ms"] = int((time.time() - t0) * 1000)
    c.execute("""INSERT OR REPLACE INTO feed(naam, url, ts, ok, fout, etag, lastmod, n, nieuw, bytes, duur_ms, volgende, gewijzigd, pogingen)
                 VALUES(:naam,:url,:ts,:ok,:fout,:etag,:lastmod,:n,:nieuw,:bytes,:duur_ms,:volgende,:gewijzigd,:pogingen)""", nieuw_st)
    c.commit()
    vergeet()
    return nieuw_st


def sync(force=False, alleen=None, max_s=None):
    """Synchroniseert de feeds die aan de beurt zijn. Geeft {naam: status} van wat er gebeurde."""
    if not kern.aan("V4_INTEL", True):
        return {"uit": True}
    with kern.slot("v4sync") as vrij:
        if not vrij:
            return {"bezig": True}
        return _sync(force, alleen, max_s)


def _sync(force, alleen, max_s):
    ts = kern.nu()
    t0 = time.time()
    max_s = max_s or kern.EI("V4_INTEL_MAX_S", 240)
    res = {}
    c = db()
    s = _sessie()
    try:
        volgende = {r["naam"]: r["volgende"] or 0 for r in c.execute("SELECT naam, volgende FROM feed")}
        for naam in FEEDS:
            if alleen and naam not in alleen:
                continue
            if not actief(naam):
                continue
            if not force and volgende.get(naam, 0) > ts:
                continue
            if time.time() - t0 > max_s:
                res["_uitgesteld"] = res.get("_uitgesteld", 0) + 1
                continue
            st = sync_feed(c, s, naam, ts)
            res[naam] = {k: st.get(k) for k in ("ok", "fout", "n", "nieuw", "duur_ms")}
        if any(isinstance(v, dict) and v.get("ok") for v in res.values()):
            mset(c, "sync_laatst", {"ts": ts, "s": round(time.time() - t0, 1), "feeds": {k: v.get("ok") for k, v in res.items() if isinstance(v, dict)}})
            c.commit()
    finally:
        c.close()
        s.close()
    return res


# ---------------------------------------------------------------- EPSS (per CVE, op vraag)
def epss_bijwerken(ids, max_dagen=3):
    ids = sorted({str(i).upper() for i in ids if CVE_RE.fullmatch(str(i))})
    if not ids or not kern.aan("V4_EPSS", True):
        return 0
    c = db()
    try:
        grens = kern.nu() - max_dagen * 86400
        oud = {r[0]: r[1] for r in c.execute(f"SELECT id, epss_ts FROM cve WHERE id IN ({','.join('?' * len(ids))})", ids)}
        nodig = [i for i in ids if (oud.get(i) or 0) < grens][:200]
        n = 0
        s = _sessie()
        for i in range(0, len(nodig), 50):
            deel = nodig[i:i + 50]
            try:
                r = s.get(kern.E("V4_URL_EPSS") or EPSS_URL, params={"cve": ",".join(deel)}, timeout=(10, 30))
                r.raise_for_status()
                data = r.json().get("data") or []
            except Exception as ex:
                kern.log("v4 epss:", repr(ex)[:160])
                break
            gevonden = set()
            for x in data:
                cid = str(x.get("cve") or "").upper()
                try:
                    e, p = float(x.get("epss")), float(x.get("percentile"))
                except (TypeError, ValueError):
                    continue
                gevonden.add(cid)
                c.execute("""INSERT INTO cve(id, epss, epss_pct, epss_ts, ts) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                             epss=excluded.epss, epss_pct=excluded.epss_pct, epss_ts=excluded.epss_ts""", (cid, e, p, kern.nu(), kern.nu()))
                n += 1
            for cid in set(deel) - gevonden:          # geen EPSS (te nieuw of afgewezen): niet elke ronde opnieuw vragen
                c.execute("INSERT INTO cve(id, epss_ts, ts) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET epss_ts=excluded.epss_ts",
                          (cid, kern.nu(), kern.nu()))
            c.commit()
        s.close()
        vergeet()
        return n
    finally:
        c.close()


# ---------------------------------------------------------------- opzoeken (met cache)
_CACHE = {"ts": 0, "d": {}}


def vergeet():
    _CACHE["d"] = {}
    _CACHE["ts"] = time.time()


def _cache(sleutel, fn):
    if time.time() - _CACHE["ts"] > 600 or len(_CACHE["d"]) > 20000:
        vergeet()
    if sleutel not in _CACHE["d"]:
        try:
            _CACHE["d"][sleutel] = fn()
        except sqlite3.Error:
            _CACHE["d"][sleutel] = []
    return _CACHE["d"][sleutel]


def _ioc_rij(r, waarde):
    f = FEEDS.get(r["bron"], {})
    extra = json.loads(r["extra"]) if r["extra"] else {}
    return {"waarde": r["waarde"], "gezocht": waarde, "bron": r["bron"], "label": f.get("label", r["bron"]), "fam": f.get("fam", "lijst"),
            "cat": r["cat"], "cat_label": CAT_LABEL.get(r["cat"], r["cat"]), "eerst": r["eerst"], "extra": extra, "soort": r["soort"]}


def domein(dom):
    """IOC-treffers voor een domein (of een van zijn ouders)."""
    dom = norm_dom(dom)
    if not dom or not bestaat():
        return []

    def zoek():
        k = kandidaten(dom)
        kaal = dom[4:] if dom.startswith("www.") else dom
        h = sorted({kaal, apex(kaal)})
        c = db()
        try:
            rijen = c.execute(f"SELECT * FROM ioc WHERE (soort='domein' AND waarde IN ({','.join('?' * len(k))})) OR "
                              f"(soort='host' AND waarde IN ({','.join('?' * len(h))}))", k + h).fetchall()
            # ext60: een oude rij voor een gedeeld platform (van vóór het platform in PLATFORM stond) telt niet meer
            return [_ioc_rij(r, dom) for r in rijen if not gedeeld(r["waarde"]) and
                    (r["soort"] == "domein" or r["waarde"] == kaal or r["waarde"] == apex(r["waarde"]))]
        finally:
            c.close()
    return _cache(("d", dom), zoek)


def ip(adres):
    """IOC-treffers voor een publiek IPv4/IPv6-adres (exact of in een netwerk van een lijst)."""
    a = kern.ip_obj(adres)
    if a is None or not a.is_global or not bestaat():
        return []
    adres = str(a)

    def zoek():
        c = db()
        try:
            uit = [_ioc_rij(r, adres) for r in c.execute("SELECT * FROM ioc WHERE soort='ip' AND waarde=?", (adres,))]
            x = ip_int(adres)
            if x is not None:
                # ext40: start<=x AND eind>=x (index net_eind); vroeger 'start<=x ORDER BY start DESC LIMIT 64' — een groot blok
                # waarin 64+ kleinere netten lagen, werd zo gemist
                for r in c.execute("SELECT * FROM net WHERE start<=? AND eind>=?", (x, x)):
                    if r["eind"] >= x:
                        f = FEEDS.get(r["bron"], {})
                        uit.append({"waarde": r["cidr"], "gezocht": adres, "bron": r["bron"], "label": f.get("label", r["bron"]),
                                    "fam": f.get("fam", "lijst"), "cat": r["cat"], "cat_label": CAT_LABEL.get(r["cat"], r["cat"]),
                                    "eerst": r["eerst"], "extra": json.loads(r["extra"]) if r["extra"] else {}})
            return uit
        finally:
            c.close()
    return _cache(("i", adres), zoek)


def certificaat(sha1):
    """Treffers voor de SHA1-vingerafdruk van een TLS-certificaat (SSLBL)."""
    w = norm_sha1(sha1)
    if not w or not bestaat():
        return []

    def zoek():
        c = db()
        try:
            return [_ioc_rij(r, w) for r in c.execute("SELECT * FROM ioc WHERE soort='sha1' AND waarde=?", (w,))]
        finally:
            c.close()
    return _cache(("s", w), zoek)


def cves(ids):
    """{CVE: info} voor de gevraagde CVE's die we kennen (KEV, EPSS, exploit)."""
    ids = sorted({str(i).upper() for i in ids if CVE_RE.fullmatch(str(i))})
    if not ids or not bestaat():
        return {}
    c = db()
    try:
        return {r["id"]: dict(r) for r in c.execute(f"SELECT * FROM cve WHERE id IN ({','.join('?' * len(ids))})", ids)}
    finally:
        c.close()


def cve_label(x):
    """Korte uitleg van één CVE: KEV, ransomware, EPSS, publieke exploit."""
    if not x:
        return ""
    d = []
    if x.get("kev"):
        d.append("actief misbruikt (CISA KEV" + (f" sinds {x['kev_datum']}" if x.get("kev_datum") else "") + ")")
    if x.get("ransomware"):
        d.append("gebruikt door ransomware")
    if x.get("epss") is not None:
        d.append(f"EPSS {x['epss'] * 100:.1f} % kans op misbruik binnen 30 dagen")
    if x.get("exploit"):
        d.append("publieke exploit beschikbaar")
    return ", ".join(d)


def breaches_voor(domeinen):
    domeinen = sorted({norm_dom(d) for d in domeinen if norm_dom(d)})
    if not domeinen or not bestaat():
        return []
    c = db()
    try:
        uit = []
        for i in range(0, len(domeinen), 400):
            deel = domeinen[i:i + 400]
            uit += [dict(r) | {"klassen": json.loads(r["klassen"] or "[]")}
                    for r in c.execute(f"SELECT * FROM breach WHERE domein IN ({','.join('?' * len(deel))})", deel)]
        return uit
    finally:
        c.close()


# ---------------------------------------------------------------- status
def status():
    """Feeds met hun toestand, voor de UI en de zelftest."""
    nu_ = kern.nu()
    rijen = {}
    if bestaat():
        c = db()
        try:
            rijen = {r["naam"]: dict(r) for r in c.execute("SELECT * FROM feed")}
            tel_cat = {r[0]: r[1] for r in c.execute("SELECT cat, COUNT(*) FROM ioc GROUP BY cat")}
            for r in c.execute("SELECT cat, COUNT(*) FROM net GROUP BY cat"):
                tel_cat[r[0]] = tel_cat.get(r[0], 0) + r[1]
            kev = c.execute("SELECT COUNT(*) FROM cve WHERE kev=1").fetchone()[0]
            expl = c.execute("SELECT COUNT(*) FROM cve WHERE exploit=1").fetchone()[0]
            br = c.execute("SELECT COUNT(*) FROM breach").fetchone()[0]
            laatst = mget(c, "sync_laatst")
        finally:
            c.close()
    else:
        tel_cat, kev, expl, br, laatst = {}, 0, 0, 0, None
    feeds = []
    for naam, f in FEEDS.items():
        r = rijen.get(naam) or {}
        oud = bool(r.get("gewijzigd")) and nu_ - (r.get("gewijzigd") or 0) > 3 * f["uur"] * 3600 + 86400
        aan = actief(naam)
        feeds.append({"naam": naam, "label": f["label"], "aan": aan, "ok": bool(r.get("ok")), "fout": r.get("fout") if aan else None,
                      "ts": r.get("ts"), "gewijzigd": r.get("gewijzigd"), "n": r.get("n") or 0, "nieuw": r.get("nieuw") or 0,
                      "volgende": r.get("volgende"), "uur": f["uur"], "duur_ms": r.get("duur_ms"), "oud": oud,
                      "nooit": not r, "sleutel": f.get("sleutel") if f.get("sleutel") and not kern.E(f["sleutel"]) else None})
    aan = [f for f in feeds if f["aan"]]
    return {"feeds": feeds, "aan": len(aan), "ok": sum(1 for f in aan if f["ok"] and not f["oud"]),
            "fout": sum(1 for f in aan if not f["ok"] and not f["nooit"]), "nooit": sum(1 for f in aan if f["nooit"]),
            "tellers": {"cat": tel_cat, "kev": kev, "exploits": expl, "datalekken": br}, "laatst": laatst}
