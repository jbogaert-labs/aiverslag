# v2/cfgxml.py — leest de OPNsense-configuratie (config.xml) die ext24 dagelijks bewaart in config_backups/.
#  Haalt eruit: interfaces/subnetten, port-forwards (oud <nat> en nieuwe MVC-varianten), WAN-pass-regels,
#  VPN-servers, aliassen, UPnP, Cloudflare-tunnel. Leest alleen; nooit schrijven.
import os, re, glob
import xml.etree.ElementTree as ET

from . import kern

PORTNAMEN = {
    "http": 80, "www": 80, "https": 443, "ssh": 22, "sftp": 22, "telnet": 23, "smtp": 25, "domain": 53, "dns": 53, "ntp": 123,
    "imap": 143, "imaps": 993, "pop3": 110, "pop3s": 995, "ldap": 389, "ldaps": 636, "rdp": 3389, "ms-wbt-server": 3389,
    "ftp": 21, "snmp": 161, "submission": 587, "smtps": 465, "openvpn": 1194, "isakmp": 500, "ipsec-nat-t": 4500,
    "mysql": 3306, "postgresql": 5432, "vnc": 5900, "ms-sql-s": 1433, "microsoft-ds": 445, "netbios-ssn": 139, "sip": 5060,
}
AAN_WAARDEN = ("1", "on", "yes", "true", "enabled")


def laatste():
    """Pad van de nieuwste config-kopie, of None."""
    p = kern.E("INZ_CONFIG")
    if p and os.path.exists(p):
        return p
    kandidaten = []
    mappen = {kern.E("CFG_BACKUP_DIR") or os.path.join(getattr(kern, "OPSLAG", kern.BASE), "config_backups"),
              os.path.join(kern.BASE, "config_backups")}            # ext40: ook bij de gegevens (AIV_DATA)
    for m in mappen:
        for patroon in ("*.xml", "*/*.xml"):
            kandidaten += glob.glob(os.path.join(m, patroon))
    kandidaten = [k for k in kandidaten if os.path.getsize(k) > 200]
    if not kandidaten:
        return None
    return max(kandidaten, key=os.path.getmtime)


def _t(el, pad, d=""):
    if el is None:
        return d
    x = el.find(pad)
    if x is None:
        return d
    return (x.text or "").strip()


def _uit(el):
    """Regel uitgeschakeld? (<disabled>1</disabled> of <enabled>0</enabled>)"""
    d = el.find("disabled")
    if d is not None and ((d.text or "1").strip().lower() in AAN_WAARDEN):
        return True
    e = el.find("enabled")
    if e is not None and (e.text or "").strip().lower() in ("0", "no", "off", "false"):
        return True
    return False


def _adres(el):
    """Bron/bestemming van een regel als korte tekst."""
    if el is None:
        return "any"
    if el.find("any") is not None:
        s = "any"
    else:
        s = _t(el, "network") or _t(el, "address") or "any"
    if el.find("not") is not None:
        s = "niet " + s
    return s


def _tokens(s, aliassen, diepte=0):
    """De adressen/netwerken achter een bron of bestemming (aliassen opgelost, 2 niveaus)."""
    s = (s or "").strip()
    if s.startswith("niet "):
        return None                                    # 'niet X' = bijna alles: niets uitsluiten
    if aliassen and s in aliassen and diepte < 2:
        inhoud = [x.strip() for x in re.split(r"[\s,]+", aliassen[s].get("content") or "") if x.strip()]
        uit = []
        for x in inhoud:
            sub = _tokens(x, aliassen, diepte + 1)
            if sub is None:
                return None
            uit += sub
        return uit or None
    return [s]


def _net_ip(x):
    return x.split("/")[0] if "/" in x else x


def _inkomend(richting, bron, bestemming, cfg):
    """Is een pass-regel op een WAN-interface echt inkomend verkeer van buiten? Nee bij richting 'out', bij een bron die alleen
    eigen/interne netten is (verkeer van binnen naar buiten via een zwevende regel), en bij een bestemming die alleen externe adressen
    of hostnamen zijn die niet van de firewall zelf zijn (bv. 1.1.1.1 of de debian-spiegels: dat is uitgaand verkeer)."""
    if (richting or "in").strip().lower() == "out":
        return False
    al, eigen_ifs = cfg.get("aliassen") or {}, set(cfg.get("interfaces") or {})
    wan_ifs = set(cfg.get("wan_ids") or ["wan"])
    eigen_ips = {(d.get("ipaddr") or "").lower() for d in (cfg.get("interfaces") or {}).values()} | {v["ip"] for v in cfg.get("vips") or []}
    b = _tokens(bron, al)
    if b and all((x.lower() in eigen_ifs and x.lower() not in wan_ifs) or
                 (x.lower().endswith("ip") and x.lower()[:-2] in eigen_ifs and x.lower()[:-2] not in wan_ifs) or
                 kern.privaat(_net_ip(x)) for x in b):
        return False
    d = _tokens(bestemming, al)
    if d and all(x.lower() not in ("any", "(self)", "self") and x.lower() not in eigen_ifs
                 and not (x.lower().endswith("ip") and x.lower()[:-2] in eigen_ifs)
                 and _net_ip(x).lower() not in eigen_ips
                 and (kern.publiek(_net_ip(x)) or (not kern.is_ip(_net_ip(x)) and "." in x)) for x in d):
        return False
    return True


def poort_tekst(s, aliassen=None):
    """'http' -> '80', '21115:21119' -> '21115-21119', alias -> inhoud ('8080,8443')."""
    s = (s or "").strip()
    if not s:
        return ""
    if aliassen and s in aliassen:
        inhoud = [x.strip() for x in re.split(r"[\s,]+", aliassen[s].get("content") or "") if x.strip()]
        return ",".join(poort_tekst(x) for x in inhoud[:20]) or s
    s = s.replace(":", "-")
    delen = []
    for x in s.split(","):
        x = x.strip()
        if x.lower() in PORTNAMEN:
            delen.append(str(PORTNAMEN[x.lower()]))
        else:
            delen.append(x)
    return ",".join(delen)


def poort_bereiken(s):
    """'80,443,21115-21119' -> [(80,80),(443,443),(21115,21119)]; onbekende delen worden genegeerd."""
    out = []
    for x in (s or "").split(","):
        x = x.strip()
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", x)
        if m:
            lo = int(m.group(1)); hi = int(m.group(2) or lo)
            out.append((min(lo, hi), max(lo, hi)))
    return out


def in_bereik(poort, s):
    try:
        p = int(poort)
    except (TypeError, ValueError):
        return False
    return any(lo <= p <= hi for lo, hi in poort_bereiken(s))


def _protos(p):
    p = (p or "any").lower()
    if p in ("tcp/udp", "tcp,udp"):
        return ["tcp", "udp"]
    return [p]


def lees(pad):
    """Leest config.xml; geeft een dict terug (lege lijsten als iets ontbreekt)."""
    boom = ET.parse(pad)
    root = boom.getroot()
    out = {"pad": pad, "ts": int(os.path.getmtime(pad)), "hostname": _t(root, "system/hostname"), "domain": _t(root, "system/domain"),
           "interfaces": {}, "vips": [], "forwards": [], "wanregels": [], "vpn": [], "aliassen": {}, "upnp": False,
           "cloudflared": False, "quarantaine_alias": False, "wan_ids": []}

    # aliassen (MVC en oud)
    for a in list(root.iterfind("OPNsense/Firewall/Alias/aliases/alias")) + list(root.iterfind("aliases/alias")):
        naam = _t(a, "name")
        if naam:
            out["aliassen"][naam] = {"type": _t(a, "type"), "content": _t(a, "content") or _t(a, "address"),
                                     "descr": _t(a, "description") or _t(a, "descr"), "aan": not _uit(a)}
    out["quarantaine_alias"] = any(n.lower() == "ai_quarantaine" for n in out["aliassen"])

    # interfaces
    ints = root.find("interfaces")
    if ints is not None:
        for i in ints:
            out["interfaces"][i.tag] = {"if": _t(i, "if"), "descr": _t(i, "descr") or i.tag.upper(), "ipaddr": _t(i, "ipaddr"),
                                        "subnet": _t(i, "subnet"), "ipaddrv6": _t(i, "ipaddrv6"), "subnetv6": _t(i, "subnetv6"),
                                        "aan": i.find("enable") is not None or i.tag in ("wan", "lan")}
    wan = set()
    for k, d in out["interfaces"].items():
        ip = (d["ipaddr"] or "").lower()
        if k == "wan" or ip in ("dhcp", "pppoe", "pptp", "l2tp") or (d["descr"] or "").lower().endswith("wan") or \
                (kern.is_ip(ip) and kern.publiek(ip)):
            wan.add(k)
    out["wan_ids"] = sorted(wan) or ["wan"]
    for v in root.iterfind("virtualip/vip"):
        ip = _t(v, "subnet")
        if kern.is_ip(ip):
            out["vips"].append({"ip": ip, "bits": _t(v, "subnet_bits"), "interface": _t(v, "interface"), "descr": _t(v, "descr")})

    def is_wan(ifs):
        return any(x.strip() in wan or x.strip() == "wan" for x in (ifs or "wan").split(","))

    # port-forwards: oude <nat><rule> + elke MVC-regel met target + local-port
    nat_regels = list(root.iterfind("nat/rule"))
    for el in root.iter("rule"):
        if el in nat_regels:
            continue
        if el.find("target") is not None and (el.find("local-port") is not None or el.find("local_port") is not None):
            nat_regels.append(el)
    for el in nat_regels:
        if _t(el, "nordr") in AAN_WAARDEN:
            continue
        doel = _t(el, "target")
        if not doel:
            continue
        dst = el.find("destination")
        bestemming = _adres(dst)
        poort = poort_tekst(_t(dst, "port") if dst is not None else "", out["aliassen"])
        lokaal = poort_tekst(_t(el, "local-port") or _t(el, "local_port"), out["aliassen"]) or poort
        if doel in out["aliassen"]:
            doel = (out["aliassen"][doel].get("content") or doel).split()[0] if out["aliassen"][doel].get("content") else doel
        for proto in _protos(_t(el, "protocol")):
            out["forwards"].append({"proto": proto, "poort": poort, "doel": doel, "doelpoort": lokaal,
                                    "beschrijving": _t(el, "descr") or _t(el, "description"), "interface": _t(el, "interface") or "wan",
                                    "bron": _adres(el.find("source")), "bestemming": bestemming, "uit": _uit(el),
                                    "wan": is_wan(_t(el, "interface")), "id": _t(el, "associated-rule-id") or el.get("uuid") or ""})

    # WAN-pass-regels naar de firewall zelf (geen NAT-gekoppelde regels)
    filt = list(root.iterfind("filter/rule")) + list(root.iterfind("OPNsense/Firewall/Filter/rules/rule"))
    for el in filt:
        soort = (_t(el, "type") or _t(el, "action") or "pass").lower()
        if soort != "pass" or _uit(el):
            continue
        ifs = (_t(el, "interface") or "").strip()
        if not is_wan(ifs):
            continue
        if _t(el, "associated-rule-id"):
            continue
        dst = el.find("destination")
        if not ifs:
            # zwevende regel zonder interface (= alle interfaces): alleen blootstelling als er ook een port-forward naar die bestemming
            # bestaat; anders is het intern verkeer (bv. any → ClusterForge:8080) en geen WAN-regel
            doelen = {_net_ip(x).lower() for x in (_tokens(_adres(dst) if dst is not None else (_t(el, "destination_net") or "any"),
                                                           out["aliassen"]) or [])}
            if not any((f.get("doel") or "").lower() in doelen for f in out["forwards"]):
                continue
        poort = poort_tekst(_t(dst, "port") if dst is not None else _t(el, "destination_port"), out["aliassen"])
        bestemming = _adres(dst) if dst is not None else (_t(el, "destination_net") or "any")
        bron = _adres(el.find("source")) if el.find("source") is not None else (_t(el, "source_net") or "any")
        if not _inkomend(_t(el, "direction"), bron, bestemming, out):
            continue                                   # uitgaand (bv. zwevende regel LAN → 1.1.1.1 of → debian-spiegels): geen blootstelling
        for proto in _protos(_t(el, "protocol")):
            out["wanregels"].append({"proto": proto, "poort": poort, "bestemming": bestemming, "bron": bron,
                                     "beschrijving": _t(el, "descr") or _t(el, "description"), "richting": _t(el, "direction") or "in"})

    # VPN
    for s in root.iterfind("OPNsense/wireguard/server/servers/server"):
        if _t(s, "enabled") in AAN_WAARDEN and _t(s, "port"):
            out["vpn"].append({"soort": "WireGuard", "proto": "udp", "poort": _t(s, "port"), "naam": _t(s, "name")})
    for s in root.iterfind("openvpn/openvpn-server"):
        if not _uit(s) and _t(s, "disable") not in AAN_WAARDEN:
            out["vpn"].append({"soort": "OpenVPN", "proto": "udp" if "udp" in _t(s, "protocol", "udp").lower() else "tcp",
                               "poort": _t(s, "local_port") or "1194", "naam": _t(s, "description")})
    for s in root.iterfind("OPNsense/OpenVPN/Instances/Instance"):
        if _t(s, "role") == "server" and _t(s, "enabled", "1") in AAN_WAARDEN:
            out["vpn"].append({"soort": "OpenVPN", "proto": "udp" if "udp" in _t(s, "proto", "udp").lower() else "tcp",
                               "poort": _t(s, "port") or "1194", "naam": _t(s, "description")})
    if any(not _uit(p) for p in root.iterfind("ipsec/phase1")) or \
            any(_t(p, "enabled", "1") in AAN_WAARDEN for p in root.iterfind("OPNsense/Swanctl/Connections/Connection")):
        out["vpn"].append({"soort": "IPsec", "proto": "udp", "poort": "500,4500", "naam": "IPsec"})

    # UPnP en Cloudflare-tunnel (plugins: plaats in de config verschilt per versie)
    for el in root.iter():
        tag = el.tag.lower() if isinstance(el.tag, str) else ""
        if "miniupnpd" in tag or tag == "upnp":
            for x in el.iter():
                if isinstance(x.tag, str) and x.tag.lower() in ("enable", "enabled") and (x.text or "").strip().lower() in AAN_WAARDEN:
                    out["upnp"] = True
        if "cloudflared" in tag:
            gevonden = False
            for x in el.iter():
                if isinstance(x.tag, str) and x.tag.lower() in ("enable", "enabled"):
                    gevonden = True
                    if (x.text or "").strip().lower() in AAN_WAARDEN:
                        out["cloudflared"] = True
            if not gevonden and len(el):
                out["cloudflared"] = True
    return out


def samenvatting(cfg):
    if not cfg:
        return "geen configuratie"
    return (f"{len(cfg['interfaces'])} interfaces, {sum(1 for f in cfg['forwards'] if f['wan'] and not f['uit'])} port-forwards vanaf WAN, "
            f"{len(cfg['wanregels'])} WAN-regels, {len(cfg['vpn'])} VPN")
