# v3/appid.py — 🧬 app-herkenning light (next-gen firewall): welke app/dienst zit achter een verbinding?
#  Volgorde: 1) Zenarmor wist het (app/host van dezelfde bestemming)  2) vaste poort van een gekende dienst (RustDesk,
#  BitTorrent, WireGuard, SSH, SMTP …)  3) web-poorten: de netwerkeigenaar (ASN: Netflix, Google, Microsoft, Apple …)
#  4) anders "HTTPS · <netwerkeigenaar>" of "<proto>/<poort>". Geen pakketinspectie: alleen wat de firewall al weet.
import json

from v2 import kern, geo

ASN_APP = {2906: "Netflix", 40027: "Netflix", 55095: "Netflix", 15169: "Google", 19527: "Google", 396982: "Google Cloud",
           36040: "YouTube", 43515: "YouTube", 32934: "Meta (Facebook/Instagram/WhatsApp)", 63293: "Meta (Facebook/Instagram/WhatsApp)",
           13335: "Cloudflare", 209242: "Cloudflare", 16509: "Amazon/AWS", 14618: "Amazon/AWS", 8075: "Microsoft", 8068: "Microsoft",
           8069: "Microsoft", 714: "Apple", 6185: "Apple", 20940: "Akamai (CDN)", 16625: "Akamai (CDN)", 12222: "Akamai (CDN)",
           32590: "Steam (Valve)", 46489: "Twitch", 36459: "GitHub", 54113: "Fastly (CDN)", 8403: "Spotify", 19679: "Dropbox",
           62041: "Telegram", 13414: "X (Twitter)", 15133: "Edgio (CDN)", 22822: "Edgio (CDN)", 60068: "CDN77", 24940: "Hetzner",
           16276: "OVH", 14061: "DigitalOcean", 63949: "Akamai/Linode", 20473: "Vultr", 6848: "Telenet", 5432: "Proximus",
           12392: "VOO", 57976: "Blizzard", 6507: "Riot Games"}
WEB = {80, 443, 8080, 8443}
POORT_APP = [((51413, 51413), "BitTorrent"), ((6881, 6889), "BitTorrent"), ((6969, 6969), "BitTorrent (tracker)"),
             ((21115, 21119), "RustDesk"), ((32400, 32400), "Plex"), ((1194, 1194), "OpenVPN"), ((51820, 51820), "WireGuard"),
             ((500, 500), "IPsec"), ((4500, 4500), "IPsec"), ((3478, 3481), "STUN/TURN (bellen, video)"), ((19302, 19309), "STUN (Google)"),
             ((5222, 5222), "XMPP/chat"), ((5223, 5223), "Apple Push"), ((5228, 5230), "Google Push (FCM)"), ((8883, 8883), "MQTT (IoT-cloud)"),
             ((1883, 1883), "MQTT (IoT-cloud)"), ((123, 123), "NTP (tijd)"), ((53, 53), "DNS"), ((853, 853), "DNS-over-TLS"),
             ((25, 25), "SMTP (mail versturen)"), ((465, 465), "SMTP (mail versturen)"), ((587, 587), "SMTP (mail versturen)"),
             ((993, 993), "Mail ophalen"), ((995, 995), "Mail ophalen"), ((143, 143), "Mail ophalen"), ((110, 110), "Mail ophalen"),
             ((22, 22), "SSH"), ((23, 23), "Telnet"), ((2323, 2323), "Telnet"), ((3389, 3389), "RDP"), ((5900, 5903), "VNC"),
             ((445, 445), "SMB"), ((137, 139), "NetBIOS"), ((1723, 1723), "PPTP"), ((6660, 6669), "IRC"), ((6697, 6697), "IRC"),
             ((9001, 9001), "Tor"), ((9030, 9030), "Tor"), ((9050, 9051), "Tor"), ((9150, 9150), "Tor"), ((27015, 27050), "Steam (spel)"),
             ((25565, 25565), "Minecraft"), ((5060, 5061), "SIP (telefonie)"), ((8009, 8009), "Chromecast"), ((7547, 7547), "TR-069 (modembeheer)"),
             ((10050, 10051), "Zabbix"), ((8006, 8006), "Proxmox"), ((9100, 9100), "Printer"), ((3306, 3306), "MySQL"),
             ((5432, 5432), "PostgreSQL"), ((6379, 6379), "Redis"), ((27017, 27017), "MongoDB"), ((11211, 11211), "memcached"),
             ((161, 162), "SNMP"), ((514, 514), "Syslog"), ((2049, 2049), "NFS"), ((3074, 3074), "Xbox Live"), ((1935, 1935), "RTMP (livestream)"),
             ((4070, 4070), "Spotify Connect"), ((9000, 9100), "Games/streaming")]
RISICO_APP = {"SSH", "Telnet", "RDP", "VNC", "SMB", "NetBIOS", "Tor", "IRC", "SMTP (mail versturen)", "BitTorrent", "PPTP",
              "TR-069 (modembeheer)", "MySQL", "PostgreSQL", "Redis", "MongoDB", "memcached"}


ALLEEN_TCP = {"Tor", "IRC", "Telnet", "SSH", "SMB", "PPTP", "MySQL", "PostgreSQL", "Redis", "MongoDB", "Plex"}


def poort_app(poort, proto="tcp"):
    if not poort:
        return None
    if poort == 443 and proto == "udp":
        return "QUIC (HTTP/3)"
    for (a, b), naam in POORT_APP:
        if a <= poort <= b:
            if naam in ALLEEN_TCP and proto and proto != "tcp":
                continue                      # bv. UDP 9001 is een spel, geen Tor
            return naam
    return None


def classificeer(ip, poort, proto="tcp", zen=None):
    """App-label voor een verbinding naar (ip, poort). zen = {'app':…, 'host':…} van Zenarmor (optioneel)."""
    if zen and zen.get("app") and zen["app"].lower() not in ("ssl", "tls", "http", "https", "generic tcp", "generic udp", "unknown"):
        return zen["app"][:40]
    pa = poort_app(poort, proto)
    if pa and (poort not in WEB or pa.startswith("QUIC")):
        if pa.startswith("QUIC"):
            a = geo.asn(ip)
            if a and a[0] in ASN_APP:
                return ASN_APP[a[0]]
        return pa
    a = geo.asn(ip)
    if a and a[0] in ASN_APP:
        return ASN_APP[a[0]]
    if zen and zen.get("host"):
        return "Web · " + ".".join(zen["host"].split(".")[-2:])
    if poort in WEB:
        return f"Web · {kern.clip(a[1], 26)}" if a else "Web (overig)"
    return f"{proto}/{poort}" if poort else proto


def profiel(c, dev, dagen=7):
    """Top-apps van een toestel met aandeel (flows en bytes) over de laatste dagen."""
    d0 = kern.dag_plus(kern.dag(), -(dagen - 1))
    rows = [dict(r) for r in c.execute("SELECT app, SUM(flows) AS flows, SUM(bytes) AS bytes FROM app_dag WHERE dev=? AND dag>=? "
                                       "GROUP BY app ORDER BY bytes DESC, flows DESC", (dev, d0))]
    tf = sum(r["flows"] or 0 for r in rows) or 1
    tb = sum(r["bytes"] or 0 for r in rows) or 1
    for r in rows:
        r["pct_flows"] = round(100.0 * (r["flows"] or 0) / tf, 1)
        r["pct_bytes"] = round(100.0 * (r["bytes"] or 0) / tb, 1)
        r["risico"] = r["app"] in RISICO_APP
    nieuw = [dict(r) for r in c.execute("SELECT app, eerst FROM app_eerst WHERE dev=? AND eerst>=? ORDER BY eerst DESC",
                                        (dev, kern.nu() - 14 * 86400))]
    return {"apps": rows[:15], "nieuw": nieuw[:10]}


def netwerk(c, dagen=7):
    """Apps over het hele netwerk: per app de toestellen en het verkeer."""
    d0 = kern.dag_plus(kern.dag(), -(dagen - 1))
    rows = [dict(r) for r in c.execute("SELECT app, COUNT(DISTINCT dev) AS toestellen, SUM(flows) AS flows, SUM(bytes) AS bytes FROM app_dag "
                                       "WHERE dag>=? GROUP BY app ORDER BY bytes DESC LIMIT 40", (d0,))]
    tb = sum(r["bytes"] or 0 for r in rows) or 1
    for r in rows:
        r["pct_bytes"] = round(100.0 * (r["bytes"] or 0) / tb, 1)
        r["risico"] = r["app"] in RISICO_APP
    return rows


def zen_index(c, dagen=2):
    """(dev, dst) -> {'app','host'} en dst -> {...} uit de Zenarmor-records, voor classificeer()."""
    idx = {}
    for r in c.execute("SELECT dev, dst, app, host FROM zen_rec WHERE laatst>=? AND dst<>''", (kern.nu() - dagen * 86400,)):
        if r["app"] or r["host"]:
            idx[(r["dev"], r["dst"])] = {"app": r["app"], "host": r["host"]}
            idx.setdefault((None, r["dst"]), {"app": r["app"], "host": r["host"]})
    return idx


def json_profiel(c, dev):
    return json.dumps(profiel(c, dev), ensure_ascii=False)
