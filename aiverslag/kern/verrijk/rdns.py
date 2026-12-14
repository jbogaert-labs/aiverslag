# kern/verrijk/rdns.py — reverse DNS (PTR) met cache (positief 24 u, negatief 6 u). Vraagt de eigen resolver (OWN_DNS) als die
# gezet is, anders de systeemresolver; time-out 3 s. V5_RDNS=0 zet het uit.
import ipaddress
from .. import ip_strikt

from . import cache_lees, cache_schrijf


def ptr(ip, timeout=3.0):
    from .. import aan, E
    if not aan("V5_RDNS", True):
        return None
    try:
        a = ipaddress.ip_address(ip_strikt(ip))
    except ValueError:
        raise ValueError(f"ongeldig IP-adres: {ip!r}")
    sleutel = f"rdns:{a}"
    v, gevonden = cache_lees(sleutel)
    if gevonden:
        return (v or {}).get("ptr")
    naam = None
    try:
        import dns.resolver, dns.reversename
        res = dns.resolver.Resolver(configure=not bool(E("OWN_DNS")))
        if E("OWN_DNS"):
            res.nameservers = [x.strip() for x in E("OWN_DNS").replace(";", ",").split(",") if x.strip()][:3]
            poort = E("V5_RDNS_POORT")
            if poort:
                res.port = int(poort)
        res.lifetime = res.timeout = float(timeout)
        ans = res.resolve(dns.reversename.from_address(str(a)), "PTR")
        namen = sorted(str(x).rstrip(".") for x in ans)
        naam = namen[0] if namen else None
    except Exception:
        naam = None
    cache_schrijf(sleutel, {"ptr": naam}, 24 * 3600 if naam else 6 * 3600)
    return naam
