# v2/feeds.py — dreigingslijsten die v1 (ext23) al ophaalt in feeds/*.json, als snelle IP-opzoektabel.
#  Het formaat van die bestanden maakt niet uit: alle IPv4-adressen en -netwerken worden eruit gehaald.
import os, re, glob, bisect, ipaddress

from . import kern

LABELS = {"feodo": "Feodo Tracker (botnet-C2)", "urlhaus": "URLhaus (malware)", "drop": "Spamhaus DROP", "et": "ET gecompromitteerd",
          "threatfox": "ThreatFox", "edrop": "Spamhaus EDROP", "cins": "CINS Army", "blocklist": "blocklist.de"}
ZWAAR = {"feodo", "threatfox", "urlhaus"}          # C2/malware: zwaarder dan 'slechte buurt' (DROP/ET)
NETRE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?!\d)(?!\.\w)")
_C = {"sleutel": None, "ips": {}, "nets": {}}


def _laad():
    paden = sorted(p for p in glob.glob(os.path.join(getattr(kern, "FEEDS", os.path.join(kern.BASE, "feeds")), "*.json")) if os.path.basename(p) != "status.json")
    sleutel = tuple((p, os.path.getmtime(p)) for p in paden)
    if sleutel == _C["sleutel"]:
        return
    ips, nets = {}, {}
    for p in paden:
        naam = os.path.basename(p)[:-5].lower()
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                tekst = f.read(30 * 1024 * 1024)
        except OSError:
            continue
        for ip, bits in NETRE.findall(tekst):
            try:
                if bits and int(bits) < 32:
                    n = ipaddress.ip_network(f"{ip}/{bits}", strict=False)
                    if n.prefixlen < 8:
                        continue
                    nets.setdefault(n.prefixlen, {}).setdefault(int(n.network_address), set()).add(naam)
                else:
                    a = ipaddress.ip_address(ip)
                    if a.is_global:
                        ips.setdefault(ip, set()).add(naam)
            except ValueError:
                continue
    _C.update({"sleutel": sleutel, "ips": ips, "nets": nets})


def zoek(ip):
    """Lijstnamen (korte sleutels) waarop dit IP staat, of []."""
    if not ip or ":" in ip:
        return []
    _laad()
    hit = set(_C["ips"].get(ip, ()))
    if _C["nets"]:
        try:
            x = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return sorted(hit)
        for plen, tabel in _C["nets"].items():
            masker = (0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF
            h = tabel.get(x & masker)
            if h:
                hit |= h
    return sorted(hit)


def label(namen):
    return ", ".join(LABELS.get(n, n) for n in namen)


def zwaar(namen):
    return any(n in ZWAAR for n in namen)


def aantal():
    _laad()
    return len(_C["ips"]) + sum(len(t) for t in _C["nets"].values())


# ---------------------------------------------------------------- domeinen (URLhaus/ThreatFox) voor de DNS-analyse (v3)
URLRE = re.compile(r"(?:https?|hxxps?)://\[?([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)\]?(?::\d+)?(?=[/\"'\s?#]|$)", re.I)
KAALRE = re.compile(r"[\"'\s,;]([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,24})[\"'\s,;]", re.I)
_D = {"sleutel": None, "doms": frozenset()}


def domeinen():
    """Domeinen van malware-verspreiding/IOC's uit urlhaus.json en threatfox.json (alleen domeinen, geen IP's)."""
    paden = sorted(p for p in glob.glob(os.path.join(getattr(kern, "FEEDS", os.path.join(kern.BASE, "feeds")), "*.json"))
                   if os.path.basename(p).lower().startswith(("urlhaus", "threatfox")))
    sleutel = tuple((p, os.path.getmtime(p)) for p in paden)
    if sleutel == _D["sleutel"]:
        return _D["doms"]
    doms = set()
    for p in paden:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                tekst = f.read(30 * 1024 * 1024)
        except OSError:
            continue
        for d in URLRE.findall(tekst) + KAALRE.findall(" " + tekst + " "):
            d = d.lower().strip(".")
            if "." not in d or NETRE.fullmatch(d) or d.endswith(("abuse.ch", ".json", ".exe", ".sh", ".bin", ".php", ".html")):
                continue
            doms.add(d)
    _D.update(sleutel=sleutel, doms=frozenset(doms))
    return _D["doms"]
