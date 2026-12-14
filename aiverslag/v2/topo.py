# v2/topo.py — netwerktopologie: welke subnetten/VLAN's er zijn, welke adressen van de firewall zelf zijn,
#  het WAN-adres, port-forwards, WAN-regels en VPN. Bronnen in volgorde: config.xml-kopie, OPNsense-API, v1-items, heuristiek.
import re, ipaddress

from . import kern, cfgxml

WANRE = re.compile(r"\bWAN (\d{1,3}(?:\.\d{1,3}){3})\b")
FWDRE = re.compile(r"(tcp/udp|tcp|udp)/([\w,-]+) -> (\d{1,3}(?:\.\d{1,3}){3}):([\w?,-]+) \(([^)]*)\)")
_WEB = {"ts": 0, "t": None}


class Topo:
    def __init__(self, d):
        self.d = d
        self.nets = []
        for cidr, iid, descr in d.get("subnets", []):
            try:
                self.nets.append((ipaddress.ip_network(cidr, strict=False), iid, descr))
            except ValueError:
                pass
        self.nets.sort(key=lambda x: -x[0].prefixlen)
        self.v6 = []
        for p in d.get("v6pref", []):
            try:
                self.v6.append(ipaddress.ip_network(p, strict=False))
            except ValueError:
                pass
        self.fw = set(d.get("fw", []))
        self.wan = set(d.get("wan", []))
        self.ndp = d.get("ndp", {})
        self.forwards = d.get("forwards", [])
        self.wanregels = d.get("wanregels", [])
        self.vpn = d.get("vpn", [])
        self._cache = {}

    def net(self, ip):
        """(cidr, id, naam) van het lokale subnet waarin ip valt, of None."""
        a = kern.ip_obj(ip)
        if a is None:
            return None
        for n, iid, descr in self.nets:
            if a.version == n.version and a in n:
                return str(n), iid, descr
        for n in self.v6:
            if a.version == 6 and a in n:
                return str(n), "v6", "IPv6"
        return None

    def netnaam(self, ip):
        n = self.net(ip)
        return n[2] if n else ("lokaal" if kern.privaat(ip) else "internet")

    def rol(self, ip):
        """'fw' (firewall zelf), 'wan' (eigen WAN-adres), 'lan' (intern toestel), 'ext' (internet) of 'skip'."""
        r = self._cache.get(ip)
        if r:
            return r
        a = kern.ip_obj(ip)
        if a is None or a.is_multicast or a.is_unspecified or a.is_loopback or (a.version == 4 and (a.is_reserved or a.is_link_local)) \
                or (a.version == 4 and not a.is_global and ip.endswith(".255")):
            r = "skip"
        elif ip in self.wan:
            r = "wan"
        elif ip in self.fw:
            r = "fw"
        elif a.version == 6 and a.is_link_local:
            r = "lan"
        elif not a.is_global:
            r = "lan"
        elif a.version == 6 and any(a in n for n in self.v6):
            r = "lan"
        else:
            r = "ext"
        if len(self._cache) < 200000:
            self._cache[ip] = r
        return r

    def info(self):
        d = self.d
        return {"bron": d.get("bron"), "config": d.get("cfg_pad") or "", "config_ts": d.get("cfg_ts") or 0,
                "subnetten": [{"net": n, "id": i, "naam": s} for n, i, s in d.get("subnets", [])],
                "wan": sorted(self.wan, key=lambda x: (":" in x, x)), "firewall": sorted(self.fw)[:40], "v6": d.get("v6pref", []),
                "forwards": len(self.forwards), "wanregels": len(self.wanregels), "vpn": len(self.vpn),
                "cloudflared": d.get("cloudflared"), "upnp": d.get("upnp"), "quarantaine_alias": d.get("quarantaine_alias")}


def _v1_wan_en_forwards(c1):
    wan, fwd = set(), []
    for it in kern.v1_items(c1):
        t = f"{it.get('titel') or ''} {it.get('uitleg') or ''}"
        for ip in WANRE.findall(t):
            if kern.publiek(ip):
                wan.add(ip)
        if "port forward" in (it.get("titel") or "").lower():
            for proto, poort, doel, dpoort, descr in FWDRE.findall(it.get("uitleg") or ""):
                for p in (["tcp", "udp"] if proto == "tcp/udp" else [proto]):
                    fwd.append({"proto": p, "poort": cfgxml.poort_tekst(poort), "doel": doel,
                                "doelpoort": cfgxml.poort_tekst(dpoort if dpoort != "?" else poort), "beschrijving": descr,
                                "bron": "any", "uit": False, "wan": True, "id": ""})
    return wan, fwd


def _api(c, opn):
    """Interface-adressen + NDP via de API (max. elke 30 min), bewaard in meta zodat de webdienst ze ook heeft."""
    oud = kern.mget(c, "topo_api") or {}
    if opn is None or kern.nu() - oud.get("ts", 0) < 1800:
        return oud
    nieuw = {"ts": kern.nu(), "subnets": [], "fw": [], "wan": [], "wan_if": [], "v6pref": [], "ndp": {}, "fout": ""}
    try:
        namen = opn.ifnamen()
        for dev, info in (opn.ifconfig() or {}).items():
            if not isinstance(info, dict):
                continue
            descr = namen.get(dev) or dev
            if re.search(r"\bwan\b|pppoe|internet", descr, re.I) and dev not in nieuw["wan_if"]:
                nieuw["wan_if"].append(dev)              # ext40: rol van de interface (WAN) voor de spoofingdetectie
            for fam in ("ipv4", "ipv6"):
                for a in info.get(fam) or []:
                    if not isinstance(a, dict):
                        continue
                    ip = str(a.get("ipaddr") or "").split("%")[0]
                    bits = a.get("subnetbits")
                    if not kern.is_ip(ip):
                        continue
                    nieuw["fw"].append(ip)
                    if kern.publiek(ip) and ("wan" in descr.lower() or fam == "ipv4"):
                        nieuw["wan"].append(ip)
                        if dev not in nieuw["wan_if"]:
                            nieuw["wan_if"].append(dev)
                    try:
                        n = ipaddress.ip_network(f"{ip}/{int(bits)}", strict=False)
                    except (TypeError, ValueError):
                        continue
                    if n.version == 4 and kern.privaat(ip) and n.prefixlen >= 8:
                        nieuw["subnets"].append([str(n), dev, descr])
                    elif n.version == 6 and n.network_address.is_global and 48 <= n.prefixlen <= 64 and "wan" not in descr.lower():
                        nieuw["v6pref"].append(str(n))
    except Exception as ex:
        nieuw["fout"] = f"interfaces: {type(ex).__name__}: {ex}"[:200]
    try:
        for r in opn.ndp():
            ip, mac = str(r.get("ip") or "").split("%")[0], str(r.get("mac") or "").lower()
            if kern.is_ip(ip) and mac and not ip.lower().startswith("fe80"):
                nieuw["ndp"][ip] = mac
    except Exception as ex:
        nieuw["fout"] += f" ndp: {type(ex).__name__}"[:100]
    if not nieuw["subnets"] and not nieuw["ndp"] and oud.get("subnets"):
        nieuw = dict(oud, ts=kern.nu(), fout=nieuw["fout"])
    kern.mset(c, "topo_api", nieuw)
    c.commit()
    return nieuw


def laad(c, c1=None, opn=None):
    """Bouwt de topologie. c = inzicht.db; c1 = verslag2.db (mag None zijn); opn = API-client (mag None zijn)."""
    d = {"subnets": [], "fw": [], "wan": [], "v6pref": [], "ndp": {}, "forwards": [], "wanregels": [], "vpn": [],
         "cloudflared": False, "upnp": False, "quarantaine_alias": False, "bron": "heuristiek", "cfg_pad": "", "cfg_ts": 0}
    pad = cfgxml.laatste()
    cfg = None
    if pad:
        sig = f"{pad}|{int(__import__('os').path.getmtime(pad))}"
        cache = kern.mget(c, "topo_cfg") or {}
        if cache.get("sig") == sig:
            cfg = cache.get("cfg")
        else:
            try:
                cfg = cfgxml.lees(pad)
                kern.mset(c, "topo_cfg", {"sig": sig, "cfg": cfg})
                c.commit()
            except Exception as ex:
                kern.log("config.xml niet leesbaar:", pad, repr(ex))
                cfg = None
    if cfg:
        d["bron"] = "config"
        d["cfg_pad"], d["cfg_ts"] = cfg.get("pad", ""), cfg.get("ts", 0)
        for iid, i in cfg["interfaces"].items():
            ip, bits = i.get("ipaddr") or "", i.get("subnet") or ""
            if kern.is_ip(ip):
                d["fw"].append(ip)
                if iid in cfg.get("wan_ids", []) and kern.publiek(ip):
                    d["wan"].append(ip)
                elif bits.isdigit():
                    try:
                        d["subnets"].append([str(ipaddress.ip_network(f"{ip}/{bits}", strict=False)), iid, i.get("descr") or iid])
                    except ValueError:
                        pass
        for v in cfg.get("vips", []):
            d["fw"].append(v["ip"])
        d["forwards"] = [f for f in cfg["forwards"] if f.get("wan") and not f.get("uit")]
        d["wanregels"] = cfg["wanregels"]
        d["vpn"] = cfg["vpn"]
        d["cloudflared"], d["upnp"], d["quarantaine_alias"] = cfg["cloudflared"], cfg["upnp"], cfg["quarantaine_alias"]
    api = _api(c, opn)
    if api:
        d["fw"] += api.get("fw", [])
        d["wan"] += [w for w in api.get("wan", []) if w not in d["wan"]]
        d["v6pref"] = sorted(set(api.get("v6pref", [])))
        d["ndp"] = api.get("ndp", {})
        if not d["subnets"] and api.get("subnets"):
            d["subnets"] = api["subnets"]
            d["bron"] = "api"
    v1wan, v1fwd = _v1_wan_en_forwards(c1)
    if not d["forwards"] and v1fwd:
        d["forwards"] = v1fwd
    d["wan"] += [w for w in v1wan if w not in d["wan"]]
    for w in (kern.mget(c, "wan_states") or {}).get("ips", []):
        if w not in d["wan"]:
            d["wan"].append(w)
    if kern.E("WAN_IP"):
        d["wan"] += [x.strip() for x in kern.E("WAN_IP").split(",") if kern.is_ip(x.strip())]
    if not d["subnets"]:
        # heuristiek: /24 rond elk bekend apparaat
        nets = {}
        for ip in kern.apparaten(c1):
            a = kern.ip_obj(ip)
            if a and a.version == 4 and kern.privaat(ip):
                n = ipaddress.ip_network(f"{ip}/24", strict=False)
                nets[str(n)] = [str(n), "net" + str(n.network_address).split(".")[2], f"net {n}"]
        d["subnets"] = sorted(nets.values())
    d["fw"] = sorted(set(d["fw"]))
    d["wan"] = sorted(set(d["wan"]), key=lambda x: (":" in x, x))
    return Topo(d)


def voor_web(c, c1):
    """Topologie voor de webdienst: zonder API-oproepen, 10 minuten in het geheugen."""
    if _WEB["t"] is None or kern.nu() - _WEB["ts"] > 600:
        _WEB["t"] = laad(c, c1, None)
        _WEB["ts"] = kern.nu()
    return _WEB["t"]
