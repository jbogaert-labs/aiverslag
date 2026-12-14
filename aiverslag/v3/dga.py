# v3/dga.py — herkent willekeurig gegenereerde domeinnamen (DGA, zoals botnets ze gebruiken om hun C2 te vinden).
#  Een letterpaar-model (bigrammen) van "normale" namen: een ingebouwde woordenlijst + de domeinen die in JOUW netwerk
#  al lang en door meerdere toestellen gebruikt worden (dagelijks bijgeleerd). Alleen het geregistreerde deel telt
#  ("xj3k2l9qp" in xj3k2l9qp.top), zodat CDN-subdomeinen (d3k2j1.cloudfront.net) geen vals alarm geven.
import math, json, re, time
from collections import Counter

from v2 import kern
from . import bewijs

ALFABET = "abcdefghijklmnopqrstuvwxyz0123456789-"
WOORDEN = """
google youtube facebook instagram whatsapp netflix amazon microsoft apple icloud windows update office outlook live skype teams
bing yahoo twitter linkedin reddit wikipedia github gitlab stackoverflow cloudflare akamai fastly spotify steam steampowered epicgames
valve playstation xbox nintendo twitch discord telegram signal zoom slack dropbox onedrive sharepoint adobe oracle java mozilla firefox
chrome android ubuntu debian fedora redhat docker kubernetes python node npm yarn pypi packagecloud registry ollama proxmox opnsense
pfsense netgate crowdsec zenarmor sunnyvale homeassistant home assistant tibber sonos philips hue ikea tradfri tplink tapo xiaomi mi
huawei samsung lg lgtvsdp lgappstv sony panasonic philips chromecast nest ring tuya shelly espressif tasmota synology qnap plex emby
jellyfin rustdesk teamviewer anydesk wireguard openvpn tailscale zerotier letsencrypt digicert sectigo globalsign godaddy namecheap
ovh hetzner digitalocean linode vultr scaleway telenet proximus orange base voo scarlet mobile vodafone kpn ziggo tmobile
news nieuws weather weer sport voetbal bank banking kbc belfius ing argenta bnp paribas fortis keytrade payconiq bancontact itsme
government belgium belgie vlaanderen gent antwerpen brussel leuven brugge mechelen hasselt standaard nieuwsblad hln demorgen tijd
vrt vtm npo bbc cnn nytimes guardian reuters bloomberg forbes medium substack wordpress blogger blogspot tumblr pinterest tiktok
snapchat quora imdb booking airbnb tripadvisor expedia ryanair brusselsairlines coolblue bol zalando vinted marktplaats tweakers
ebay aliexpress alibaba temu shein paypal stripe visa mastercard klarna wise revolut binance coinbase kraken bitcoin ethereum
store shop cloud mail email smtp imap pop calendar contacts photos drive docs sheets slides maps translate search news analytics
tag manager ads adservice doubleclick syndication metrics telemetry events data api apis service services server servers static
assets cdn media images img video videos stream streaming player content download downloads files storage backup sync push notify
notification login auth account accounts secure security safe browsing safebrowsing time ntp pool clock connectivity check captive
portal gateway router modem wifi network net web www app apps mobile client portal help support status health config settings
dev test staging prod production beta alpha edge origin global regional europe west east north south central
the and for with your you our from that this have more about home free best online world first great open play game games music
radio tv movie movies film series kids family travel food recipe health fitness learn school university college library book books
""".split()
INFRA = {"cloudfront.net", "akamaiedge.net", "akamai.net", "akamaized.net", "edgekey.net", "edgesuite.net", "googlevideo.com", "gvt1.com",
         "gvt2.com", "1e100.net", "amazonaws.com", "azureedge.net", "azurefd.net", "trafficmanager.net", "msedge.net", "windows.net",
         "cloudflare.net", "fastly.net", "fastlylb.net", "apple.com", "icloud.com", "mzstatic.com", "aaplimg.com", "fbcdn.net",
         "whatsapp.net", "cdninstagram.com", "nflxvideo.net", "nflxso.net", "nflximg.net", "steamcontent.com", "steamserver.net",
         "xboxlive.com", "playstation.net", "tiktokcdn.com", "ttvnw.net", "spotifycdn.com", "scdn.co", "doubleclick.net",
         "googlesyndication.com", "gstatic.com", "googleusercontent.com", "ytimg.com", "ggpht.com", "lgtvsdp.com", "lgappstv.com",
         "samsungcloudsolution.com", "tplinkcloud.com", "tuyaeu.com", "meethue.com", "sonos.com", "home-assistant.io", "opnsense.org",
         "debian.org", "ubuntu.com", "crowdsec.net", "cloudflare-dns.com", "googleapis.com", "microsoft.com", "office.com", "live.com",
         "akadns.net", "akamaihd.net", "cdn77.org", "b-cdn.net", "sentry.io", "datadoghq.com", "newrelic.com", "pki.goog", "digicert.com"}
_M = {"t": 0, "lp": None, "bron": ""}


def _paren(w):
    w = "^" + w + "$"
    return [w[i:i + 2] for i in range(len(w) - 1)]


def _model(extra=()):
    tel = Counter()
    for w in list(WOORDEN) + list(extra):
        w = re.sub(r"[^a-z0-9-]", "", w.lower())
        if len(w) >= 2:
            tel.update(_paren(w))
    eerste = Counter()
    for p, n in tel.items():
        eerste[p[0]] += n
    k = 0.4
    V = len(ALFABET) + 1
    lp = {}
    for a in "^" + ALFABET:
        tot = eerste.get(a, 0) + k * V
        for b in ALFABET + "$":
            lp[a + b] = math.log((tel.get(a + b, 0) + k) / tot)
    return lp


def model(c=None):
    """Het model (één keer per dag opnieuw opgebouwd met de geleerde domeinen van je eigen netwerk)."""
    if _M["lp"] is not None and time.time() - _M["t"] < 6 * 3600:
        return _M["lp"]
    extra = []
    if c is not None:
        try:
            for r in c.execute("SELECT basis FROM dns_dom WHERE (ndevs>=2 OR dagen>=5) AND nx=0 GROUP BY basis LIMIT 20000"):
                lbl = label(r[0])
                if lbl and not lbl.startswith("xn--"):
                    extra.append(lbl)
        except Exception:
            pass
    _M.update(t=time.time(), lp=_model(extra), bron=f"{len(WOORDEN)} woorden + {len(extra)} geleerde domeinen")
    return _M["lp"]


def label(dom):
    """Het geregistreerde label zonder topdomein: 'netflix' voor www.netflix.com, 'xj3k2' voor a.xj3k2.top."""
    b = bewijs.basis(dom or "")
    delen = b.split(".")
    if len(delen) < 2:
        return ""
    if b in bewijs._MULTI:
        return ""
    return delen[0] if len(delen) == 2 else delen[0]


def entropie(s):
    if not s:
        return 0.0
    n = Counter(s)
    L = len(s)
    return -sum(v / L * math.log2(v / L) for v in n.values())


def willekeur(dom, c=None):
    """0..1: hoe willekeurig het geregistreerde label oogt (≥ 0,65 = DGA-achtig)."""
    d = (dom or "").lower().rstrip(".")
    if not d or d.endswith(".arpa") or bewijs.basis(d) in INFRA:
        return 0.0
    lbl = label(d)
    if not lbl or lbl.startswith("xn--") or len(lbl) < 6:
        return 0.0
    lp = model(c)
    paren = _paren(re.sub(r"[^a-z0-9-]", "", lbl))
    gem = sum(lp.get(p, -4.5) for p in paren) / len(paren)
    z = min(1.0, max(0.0, (-gem - 2.55) / 0.9))
    h = min(1.0, max(0.0, (entropie(lbl) - 2.6) / 1.2))
    cijfers = sum(ch.isdigit() for ch in lbl) / len(lbl)
    wissel = sum(1 for a, b in zip(lbl, lbl[1:]) if a.isdigit() != b.isdigit()) / max(1, len(lbl) - 1)
    medeklinker = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", lbl)), default=0)
    s = 0.55 * z + 0.2 * h + 0.15 * min(1.0, 2.5 * cijfers * (0.5 + wissel)) + 0.1 * min(1.0, max(0.0, (medeklinker - 3) / 3))
    if len(lbl) < 9:
        s *= 0.8
    return round(min(1.0, s), 3)


def is_dga(dom, c=None, grens=None):
    return willekeur(dom, c) >= (grens if grens is not None else kern.EF("V3_DGA_GRENS", 0.62))


def uitleg():
    return {"bron": _M["bron"] or "ingebouwde woordenlijst", "grens": kern.EF("V3_DGA_GRENS", 0.62)}
