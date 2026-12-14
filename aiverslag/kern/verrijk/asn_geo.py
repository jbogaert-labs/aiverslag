# kern/verrijk/asn_geo.py — land, ASN en netwerkeigenaar van een IP (offline, v2.geo), plus CDN/groot-AS-markering.
import ipaddress
from .. import ip_strikt


def info(ip):
    uit = {"ip": ip, "publiek": False, "land": None, "land_naam": None, "vlag": None, "asn": None, "as_naam": None, "cdn": False, "groot_as": None}
    try:
        a = ipaddress.ip_address(ip_strikt(ip))
    except ValueError:
        raise ValueError(f"ongeldig IP-adres: {ip!r}")
    uit["ip"] = str(a)
    uit["publiek"] = a.is_global
    if not a.is_global:
        return uit
    try:
        from v2 import geo
        cc = geo.land(str(a))
        if cc:
            uit.update(land=cc, land_naam=geo.naam(cc), vlag=geo.vlag(cc))
        r = geo.asn(str(a))
        if r:
            uit["asn"], uit["as_naam"] = r[0], r[1]
    except Exception:
        pass
    try:
        from v4 import intel
        uit["cdn"] = bool(intel.cdn(str(a)))
    except Exception:
        pass
    try:
        from v3 import bewijs
        if uit["asn"] in bewijs.GROTE_AS:
            uit["groot_as"] = bewijs.GROTE_AS[uit["asn"]]
    except Exception:
        pass
    return uit


def tekst(i):
    if not i.get("publiek"):
        return f"{i['ip']} is een privé-adres"
    delen = [i["ip"]]
    if i.get("land"):
        delen.append(f"land {i.get('land_naam') or i['land']}")
    if i.get("asn"):
        delen.append(f"AS{i['asn']} {i.get('as_naam') or ''}".strip())
    if i.get("groot_as"):
        delen.append(f"groot netwerk ({i['groot_as']})")
    if i.get("cdn"):
        delen.append("CDN")
    return ", ".join(delen)
