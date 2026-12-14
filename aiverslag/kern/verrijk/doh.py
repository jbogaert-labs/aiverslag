# kern/verrijk/doh.py — DNS-omzeiling per toestel: DNS-over-HTTPS (443 naar een bekende DoH-resolver), DNS-over-TLS (853) en
# gewone DNS rechtstreeks naar buiten (53), langs de eigen resolver (OWN_DNS) om. Bronnen: inzicht.db dns_ext (states),
# fw_log (firewall-log) en contact (verbindingen), plus SNI uit een packet capture. Eén gedeelde lijst van DoH-resolvers.
import ipaddress, os

DOH_DOMEINEN = {"dns.google", "dns.google.com", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
                "1dot1dot1dot1.cloudflare-dns.com", "one.one.one.one", "security.cloudflare-dns.com", "family.cloudflare-dns.com",
                "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "doh.opendns.com", "doh.familyshield.opendns.com",
                "dns.nextdns.io", "doh.cleanbrowsing.org", "dns.adguard-dns.com", "dns.adguard.com", "unfiltered.adguard-dns.com",
                "doh.mullvad.net", "dns.mullvad.net", "adblock.dns.mullvad.net", "doh.libredns.gr", "doh.dns.sb", "dns.controld.com",
                "freedns.controld.com", "doh.xfinity.com", "dns.twnic.tw", "doh.applied-privacy.net", "use-application-dns.net",
                "doh-fi.blahdns.com", "doh.ffmuc.net", "dns.digitale-gesellschaft.ch", "dns.switch.ch", "doh.dnslify.com"}
DOH_IP4 = {"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
           "9.9.9.10", "149.112.112.10", "9.9.9.11", "149.112.112.11", "208.67.222.222", "208.67.220.220", "208.67.222.123",
           "208.67.220.123", "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "185.228.168.9", "185.228.169.9",
           "185.228.168.168", "194.242.2.2", "194.242.2.3", "194.242.2.4", "76.76.2.0", "76.76.10.0", "76.76.2.11", "116.202.176.26",
           "146.255.56.98", "185.222.222.222", "45.11.45.11", "193.110.81.0", "185.253.5.0"}
DOH_NET4 = [ipaddress.ip_network(n) for n in ("45.90.28.0/24", "45.90.30.0/24")]          # NextDNS (anycast-prefixen)
DOH_IP6 = {"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9",
           "2620:fe::10", "2620:fe::11", "2620:119:35::35", "2620:119:53::53", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",
           "2a07:e340::2", "2a07:e340::3"}


def is_doh_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    s = str(a)
    return s in DOH_IP4 or s in DOH_IP6 or (a.version == 4 and any(a in n for n in DOH_NET4))


def is_doh_dom(d):
    d = (d or "").lower().strip(".")
    return d in DOH_DOMEINEN or any(d.endswith("." + x) for x in DOH_DOMEINEN)


def eigen_dns():
    v = os.environ.get("OWN_DNS") or ""
    return {x.strip() for x in v.replace(";", ",").split(",") if x.strip()}


def detecteer(dev, uren=24, c=None, sni=None):
    """Omzeilingen voor toestel `dev` in de laatste `uren`. Geeft {dev, doh, dot, extern_dns, bewijs_voorstel}."""
    from v2 import kern as k2
    eigen = c is None
    c = c or k2.db()
    eig = eigen_dns()
    nu = k2.nu()
    van = nu - int(uren) * 3600
    doh, dot, ext = {}, {}, {}
    try:
        try:
            for r in c.execute("SELECT server, soort, n, laatst FROM dns_ext WHERE dev=? AND laatst>=?", (dev, van)):
                if r["server"] in eig:
                    continue
                doel = {"doh": doh, "dot": dot}.get(r["soort"], ext)
                doel[r["server"]] = doel.get(r["server"], 0) + (r["n"] or 1)
        except Exception:
            pass
        try:
            for r in c.execute("SELECT dst, dport, n FROM fw_log WHERE src=? AND uur>=? AND actie='pass' AND dport IN (53, 853, 443)", (dev, van - 3600)):
                if r["dst"] in eig:
                    continue
                if r["dport"] == 853:
                    dot[r["dst"]] = dot.get(r["dst"], 0) + (r["n"] or 1)
                elif r["dport"] == 53 and _publiek(r["dst"]):
                    ext[r["dst"]] = ext.get(r["dst"], 0) + (r["n"] or 1)
                elif r["dport"] == 443 and is_doh_ip(r["dst"]):
                    doh[r["dst"]] = doh.get(r["dst"], 0) + (r["n"] or 1)
        except Exception:
            pass
        try:
            for r in c.execute("SELECT ip, poort, n FROM contact WHERE dev=? AND laatst>=? AND poort IN (53, 853, 443)", (dev, van)):
                if r["ip"] in eig:
                    continue
                if r["poort"] == 443 and is_doh_ip(r["ip"]):
                    doh[r["ip"]] = doh.get(r["ip"], 0) + (r["n"] or 1)
                elif r["poort"] == 853:
                    dot[r["ip"]] = dot.get(r["ip"], 0) + (r["n"] or 1)
        except Exception:
            pass
    finally:
        if eigen:
            c.close()
    for s in sni or []:
        if is_doh_dom(s):
            doh[s] = doh.get(s, 0) + 1
    bewijs = []
    for server, n in sorted(doh.items(), key=lambda x: -x[1])[:5]:
        bewijs.append({"fam": "doh", "teken": "+", "w": 1.5, "tekst": f"{dev} gebruikt DNS-over-HTTPS via {server} ({n}×), langs de eigen resolver om",
                       "ref": f"doh:{dev}:{server}"})
    for server, n in sorted(dot.items(), key=lambda x: -x[1])[:3]:
        bewijs.append({"fam": "doh", "teken": "+", "w": 1.2, "tekst": f"{dev} gebruikt DNS-over-TLS (853) naar {server} ({n}×)", "ref": f"doh:{dev}:{server}"})
    for server, n in sorted(ext.items(), key=lambda x: -x[1])[:3]:
        bewijs.append({"fam": "doh", "teken": "+", "w": 0.8, "tekst": f"{dev} vraagt DNS rechtstreeks aan {server} ({n}×)", "ref": f"doh:{dev}:{server}"})
    return {"dev": dev, "uren": uren, "doh": doh, "dot": dot, "extern_dns": ext, "bewijs_voorstel": bewijs}


def _publiek(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False
