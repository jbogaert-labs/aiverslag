# kern/bronnen/adapters.py — de 19 OPNsense-bronadapters van ext43 (alleen lezen, behalve de packet-capture-API die alleen
# kern.pcap gebruikt). Paden en velden volgens docs/analyse/opnsense-api.md (OPNsense 26.1/26.7).
import time, ipaddress

from .basis import Adapter, registreer, schoon, ip_arg, uren_arg
from . import opnsense as o


def _n(x):
    try:
        return float(x)
    except (TypeError, ValueError):
        return 0.0


def _mb(b):
    return f"{_n(b) / 1048576:.1f} MB"


def _feit(tekst, ts=None):
    return {"tekst": tekst[:300], "ts": ts or int(time.time())}


# ---------------------------------------------------------------- Insight / Netflow
@registreer
class Insight(Adapter):
    naam, titel, recht = "insight", "Insight / Netflow", "Diagnostics: Network Insight"
    uitleg = "verkeer per host: top-bestemmingen, poorten en volumes (lokale netflow-collectie)"
    probe = ["/api/diagnostics/networkinsight/get_interfaces", "/api/diagnostics/networkinsight/getInterfaces"]

    def opvragen(self, ip=None, uren=24, max_n=25, **_):
        ip = ip_arg(ip)
        uren = uren_arg(uren, 24, 24 * 31)
        tot = int(time.time())
        van = tot - uren * 3600
        try:
            ok = self.vraag(["/api/diagnostics/netflow/is_enabled", "/api/diagnostics/netflow/isEnabled"]).data
            lokaal = str((ok or {}).get("local")) == "1"
        except o.BronFout:
            lokaal = None
        pad = f"/api/diagnostics/networkinsight/top/FlowSourceAddrDetails/{van}/{tot}/dst_addr,service_port,protocol/octets/{int(max_n)}"
        a = self.vraag([pad], params={"filter_field": "src_addr", "filter_value": ip})
        rows = [r for r in (a.data if isinstance(a.data, list) else o.rijen(a.data)) if isinstance(r, dict) and r.get("dst_addr")]
        rows = sorted(rows, key=lambda r: -_n(r.get("total")))[: int(max_n)]
        feiten = [_feit(f"{ip} → {r.get('dst_addr')}:{r.get('service_port')} ({r.get('label') or r.get('protocol')}) {_mb(r.get('total'))}",
                        int(_n(r.get("last_seen"))) or None) for r in rows[:15]]
        sam = (f"Insight {uren} u voor {ip}: {len(rows)} bestemmingen" + (f", grootste {rows[0].get('dst_addr')} ({_mb(rows[0].get('total'))})"
                                                                            if rows else "") + ("" if lokaal is not False else " — LET OP: lokale netflow-collectie staat uit"))
        return {"data": {"ip": ip, "uren": uren, "lokaal": lokaal, "rijen": schoon(rows)}, "samenvatting": sam, "feiten": feiten}


# ---------------------------------------------------------------- Unbound
@registreer
class Unbound(Adapter):
    naam, titel, recht = "unbound", "Unbound DNS", "Status: DNS Overview"
    uitleg = "querystatistiek, blokkeerlijst, DNS-over-TLS-forwarders"
    probe = ["/api/unbound/overview/is_block_list_enabled", "/api/unbound/overview/isBlockListEnabled"]

    def opvragen(self, **_):
        uit, feiten = {}, []
        try:
            uit["blocklist"] = bool((self.vraag(self.probe).data or {}).get("enabled"))
        except o.BronFout:
            uit["blocklist"] = None
        try:
            t = self.vraag(["/api/unbound/overview/totals/10"]).data or {}
            uit["totalen"] = {k: t.get(k) for k in ("total", "passed", "blocklist_size", "resolved", "blocked", "local")}
            uit["top_blocked"] = list((t.get("top_blocked") or {}).keys())[:10]
        except o.BronFout as ex:
            uit["totalen_fout"] = str(ex)[:120]
        try:
            s = self.vraag(["/api/unbound/diagnostics/stats"]).data or {}
            num = ((s.get("data") or {}).get("total") or {}).get("num") or {}
            uit["stats"] = {k: num.get(k) for k in ("queries", "cachehits", "cachemiss", "recursivereplies") if k in num}
        except o.BronFout as ex:
            uit["stats_fout"] = str(ex)[:120]
        try:
            dot = o.rijen(self.vraag(["/api/unbound/settings/search_dot", "/api/unbound/settings/searchDot"]).data)
            uit["dot"] = [{k: r.get(k) for k in ("enabled", "server", "port", "domain", "verify")} for r in dot]
        except o.BronFout:
            uit["dot"] = None
        tot = (uit.get("totalen") or {}).get("total")
        sam = (f"Unbound: blokkeerlijst {'aan' if uit.get('blocklist') else 'uit' if uit.get('blocklist') is False else '?'}, "
               f"{tot if tot is not None else '?'} queries, DoT-forwarders: {len([d for d in (uit.get('dot') or []) if str(d.get('enabled')) == '1'])}")
        feiten.append(_feit(sam))
        return {"data": uit, "samenvatting": sam, "feiten": feiten}


# ---------------------------------------------------------------- VPN
@registreer
class WireGuard(Adapter):
    naam, titel, recht = "wireguard", "WireGuard", "VPN: WireGuard"
    uitleg = "peers met laatste handshake, endpoint en verkeer (nooit sleutels)"
    probe = ["/api/wireguard/general/get"]

    def opvragen(self, **_):
        a = self.vraag(["/api/wireguard/service/show"], methode="POST", body={"type": ["peer"], "current": 1, "rowCount": -1})
        rows = []
        for r in o.rijen(a.data):
            rows.append({k: r.get(k) for k in ("name", "if", "endpoint", "allowed-ips", "latest-handshake", "transfer-rx", "transfer-tx", "status",
                                                "peer-status", "ifname")})
        nu = time.time()
        feiten = []
        for r in rows[:20]:
            hs = _n(r.get("latest-handshake"))
            leeft = f"{int((nu - hs) / 60)} min geleden" if hs > 1e9 else "nooit"
            feiten.append(_feit(f"WireGuard-peer {r.get('name') or '?'} endpoint {r.get('endpoint') or '-'} handshake {leeft}, "
                                f"rx {_mb(r.get('transfer-rx'))} tx {_mb(r.get('transfer-tx'))}", int(hs) if hs > 1e9 else None))
        actief = sum(1 for r in rows if _n(r.get("latest-handshake")) > nu - 180)
        return {"data": {"peers": schoon(rows)}, "samenvatting": f"WireGuard: {len(rows)} peers, {actief} actief (handshake < 3 min)", "feiten": feiten}


@registreer
class OpenVPN(Adapter):
    naam, titel, recht = "openvpn", "OpenVPN", "Status: OpenVPN"
    uitleg = "verbonden sessies: gebruiker, extern adres, virtueel adres, verkeer"
    probe = ["/api/openvpn/service/search_sessions", "/api/openvpn/service/searchSessions"]

    def opvragen(self, **_):
        a = self.vraag(self.probe, methode="POST", body={"current": 1, "rowCount": -1})
        rows = [{k: r.get(k) for k in ("type", "description", "common_name", "username", "real_address", "virtual_address", "connected_since",
                                       "bytes_received", "bytes_sent", "status")} for r in o.rijen(a.data)]
        feiten = [_feit(f"OpenVPN {r.get('type')} {r.get('description') or ''}: {r.get('common_name') or r.get('username') or '?'} vanaf "
                        f"{r.get('real_address') or '?'} → {r.get('virtual_address') or '?'}") for r in rows[:20] if r.get("real_address")]
        return {"data": {"sessies": schoon(rows)}, "samenvatting": f"OpenVPN: {len(rows)} sessie(s)", "feiten": feiten}


@registreer
class IPsec(Adapter):
    naam, titel, recht = "ipsec", "IPsec", "Status: IPsec"
    uitleg = "fase-1-tunnels, status en remote-adressen"
    probe = ["/api/ipsec/service/status"]

    def opvragen(self, **_):
        a = self.vraag(["/api/ipsec/sessions/search_phase1", "/api/ipsec/sessions/searchPhase1"], methode="POST", body={"current": 1, "rowCount": -1})
        rows = [{k: r.get(k) for k in ("name", "phase1desc", "version", "local-addrs", "remote-addrs", "connected", "state", "install-time",
                                       "bytes-in", "bytes-out")} for r in o.rijen(a.data)]
        feiten = [_feit(f"IPsec {r.get('phase1desc') or r.get('name')}: remote {r.get('remote-addrs') or '?'} "
                        f"{'verbonden' if r.get('connected') in (True, 'true', 1, '1') else 'niet verbonden'}") for r in rows[:20]]
        return {"data": {"tunnels": schoon(rows)}, "samenvatting": f"IPsec: {len(rows)} tunnel(s), "
                f"{sum(1 for r in rows if r.get('connected') in (True, 'true', 1, '1'))} verbonden", "feiten": feiten}


# ---------------------------------------------------------------- IPv6
@registreer
class IPv6(Adapter):
    naam, titel, recht = "ipv6", "IPv6 (Kea leases6 + NDP)", "Status: DHCPv6 leases"
    uitleg = "DHCPv6-leases en de NDP-tabel (IPv6 ↔ MAC)"
    probe = ["/api/diagnostics/interface/get_ndp", "/api/diagnostics/interface/getNdp"]

    def opvragen(self, ip=None, mac=None, **_):
        feiten, uit = [], {}
        try:
            ndp = self.vraag(self.probe).data
            ndp = ndp if isinstance(ndp, list) else o.rijen(ndp)
        except o.BronFout as ex:
            ndp, uit["ndp_fout"] = [], str(ex)[:120]
        try:
            l6 = o.rijen(self.vraag(["/api/kea/leases6/search"], methode="POST", body={"current": 1, "rowCount": -1}).data)
        except o.BronFout as ex:
            l6, uit["leases6_fout"] = [], str(ex)[:120]
        mac = (mac or "").lower()
        if ip:
            ip = ip_arg(ip)
        filt = lambda r: (not ip or ip in (r.get("ip"), r.get("address"))) and (not mac or mac == str(r.get("mac") or r.get("hwaddr") or "").lower())
        uit["ndp"] = [{k: r.get(k) for k in ("ip", "mac", "intf", "manufacturer")} for r in ndp if filt(r)][:200]
        uit["leases6"] = [{k: r.get(k) for k in ("address", "hwaddr", "hostname", "subnet_id", "valid_lifetime", "expire")} for r in l6 if filt(r)][:200]
        for r in uit["ndp"][:20]:
            feiten.append(_feit(f"NDP: {r.get('ip')} ↔ {r.get('mac')} op {r.get('intf')}"))
        return {"data": uit, "samenvatting": f"IPv6: {len(uit['ndp'])} NDP-vermelding(en), {len(uit['leases6'])} lease(s)", "feiten": feiten}


# ---------------------------------------------------------------- pf
@registreer
class PfStat(Adapter):
    naam, titel, recht = "pfstat", "pf-statistiek", "Diagnostics: pfInfo"
    uitleg = "pf-tellers, statetabel en limieten"
    probe = ["/api/diagnostics/firewall/pf_states", "/api/diagnostics/firewall/pfStates"]

    def opvragen(self, **_):
        uit = {}
        try:
            st = self.vraag(self.probe).data or {}
            uit["states"] = {"current": st.get("current"), "limit": st.get("limit")}
        except o.BronFout as ex:
            uit["states_fout"] = str(ex)[:120]
        try:
            uit["info"] = schoon(self.vraag(["/api/diagnostics/firewall/pf_statistics/info"]).data)
        except o.BronFout as ex:
            uit["info_fout"] = str(ex)[:120]
        cur, lim = _n((uit.get("states") or {}).get("current")), _n((uit.get("states") or {}).get("limit"))
        pct = round(100 * cur / lim, 1) if lim else None
        sam = f"pf: {int(cur)} states van {int(lim) if lim else '?'}" + (f" ({pct} %)" if pct is not None else "")
        return {"data": uit, "samenvatting": sam, "feiten": [_feit(sam)]}


@registreer
class PfTop(Adapter):
    naam, titel, recht = "pftop", "pfTop", "Diagnostics: pfTop"
    uitleg = "de drukste states, gefilterd op een host"
    probe = None

    def opvragen(self, ip=None, max_n=25, **_):
        ip = ip_arg(ip, verplicht=False)
        a = self.vraag(["/api/diagnostics/firewall/query_pf_top", "/api/diagnostics/firewall/queryPfTop"], methode="POST",
                       body={"current": 1, "rowCount": int(max_n), "searchPhrase": ip or "", "ruleid": ""})
        rows = [{k: r.get(k) for k in ("proto", "dir", "src_addr", "src_port", "dst_addr", "dst_port", "state", "age", "expire", "pkts", "bytes",
                                       "avg", "rule", "label", "descr")} for r in o.rijen(a.data)][: int(max_n)]
        feiten = [_feit(f"state {r.get('proto')} {r.get('src_addr')}:{r.get('src_port')} → {r.get('dst_addr')}:{r.get('dst_port')} "
                        f"{r.get('state')} {_mb(r.get('bytes'))}") for r in rows[:15]]
        return {"data": {"rijen": rows}, "samenvatting": f"pfTop{' ' + ip if ip else ''}: {len(rows)} states", "feiten": feiten}


# ---------------------------------------------------------------- routes, CARP, systeem
@registreer
class Routes(Adapter):
    naam, titel, recht = "routes", "Routes en gateways", "Diagnostics: Routes"
    uitleg = "routetabel en gatewaystatus"
    probe = ["/api/routes/gateway/status"]

    def opvragen(self, **_):
        uit = {}
        try:
            gw = self.vraag(self.probe).data or {}
            items = gw.get("items")
            items = list(items.values()) if isinstance(items, dict) else (items or [])
            uit["gateways"] = [{k: g.get(k) for k in ("name", "address", "status", "status_translated", "loss", "delay", "stddev", "monitor")}
                               for g in items if isinstance(g, dict)]
        except o.BronFout as ex:
            uit["gateways_fout"] = str(ex)[:120]
        try:
            r = self.vraag(["/api/diagnostics/interface/get_routes", "/api/diagnostics/interface/getRoutes"]).data
            uit["routes"] = [{k: x.get(k) for k in ("proto", "destination", "gateway", "flags", "netif")} for x in (r if isinstance(r, list) else [])][:300]
        except o.BronFout as ex:
            uit["routes_fout"] = str(ex)[:120]
        neer = [g["name"] for g in uit.get("gateways") or [] if str(g.get("status") or "").lower() not in ("none", "online", "")]
        sam = f"{len(uit.get('gateways') or [])} gateway(s), {len(uit.get('routes') or [])} routes" + (f"; probleem: {', '.join(neer)}" if neer else "")
        feiten = [_feit(f"gateway {g.get('name')} status {g.get('status')} verlies {g.get('loss')} vertraging {g.get('delay')}") for g in uit.get("gateways") or []]
        return {"data": uit, "samenvatting": sam, "feiten": feiten}


@registreer
class Carp(Adapter):
    naam, titel, recht = "carp", "CARP / VIP", "Status: CARP"
    uitleg = "virtuele IP's en CARP-status (MASTER/BACKUP)"
    probe = ["/api/diagnostics/interface/get_vip_status", "/api/diagnostics/interface/getVipStatus"]

    def opvragen(self, **_):
        a = self.vraag(self.probe)
        rows = [{k: r.get(k) for k in ("interface", "vhid", "advbase", "advskew", "subnet", "status", "mode")} for r in o.rijen(a.data)]
        return {"data": {"vips": rows}, "samenvatting": f"CARP/VIP: {len(rows)} adres(sen)" + (
            f", status {', '.join(sorted({str(r.get('status')) for r in rows}))}" if rows else ""),
            "feiten": [_feit(f"VIP {r.get('subnet')} op {r.get('interface')}: {r.get('status')}") for r in rows[:20]]}


@registreer
class Swap(Adapter):
    naam, titel, recht = "swap", "Swap", "Diagnostics: System Activity"
    uitleg = "swapgebruik van de firewall"
    probe = ["/api/diagnostics/system/system_swap", "/api/diagnostics/system/systemSwap"]

    def opvragen(self, **_):
        a = self.vraag(self.probe)
        sw = (a.data or {}).get("swap") or []
        tot = sum(_n(x.get("total")) for x in sw)
        used = sum(_n(x.get("used")) for x in sw)
        pct = round(100 * used / tot, 1) if tot else 0.0
        sam = f"swap: {int(used / 1024)} van {int(tot / 1024)} MB ({pct} %)"
        return {"data": {"swap": sw, "pct": pct}, "samenvatting": sam, "feiten": [_feit(sam)]}


@registreer
class Mbuf(Adapter):
    naam, titel, recht = "mbuf", "Mbuf", "Diagnostics: System Activity"
    uitleg = "netwerkbuffers (mbuf-clusters) en weigeringen"
    probe = ["/api/diagnostics/system/system_mbuf", "/api/diagnostics/system/systemMbuf"]

    def opvragen(self, **_):
        a = self.vraag(self.probe)
        st = (a.data or {}).get("mbuf-statistics") or {}
        tot, mx = _n(st.get("cluster-total")), _n(st.get("cluster-max"))
        pct = round(100 * tot / mx, 1) if mx else None
        geweigerd = {k: st.get(k) for k in st if "denied" in str(k) or "delayed" in str(k)}
        sam = f"mbuf: {int(tot)} van {int(mx) if mx else '?'} clusters" + (f" ({pct} %)" if pct is not None else "")
        return {"data": {"mbuf": schoon(st), "pct": pct, "geweigerd": geweigerd}, "samenvatting": sam, "feiten": [_feit(sam)]}


# ---------------------------------------------------------------- audit
@registreer
class Auth(Adapter):
    naam, titel, recht = "auth", "Auth-audit", "System: User Manager"
    uitleg = "gebruikers (shell, 2FA, API-sleutels, uitgeschakeld) en het auditlog — zonder wachtwoorden, seeds of sleutels"
    probe = ["/api/auth/group/search"]

    def opvragen(self, uren=24, **_):
        uren = uren_arg(uren, 24, 24 * 30)
        uit, feiten = {}, []
        try:
            us = o.rijen(self.vraag(["/api/auth/user/search"], methode="POST", body={"current": 1, "rowCount": -1}).data)
            uit["gebruikers"] = [{"naam": u.get("name"), "uitgeschakeld": str(u.get("disabled")) in ("1", "true", "True"),
                                  "shell": u.get("shell") or "", "twee_fa": bool(u.get("otp_seed")),
                                  "api_sleutels": len([x for x in str(u.get("apikeys") or "").split("\n") if x.strip()]),
                                  "scope": u.get("scope"), "verloopt": u.get("expires")} for u in us]
        except o.BronFout as ex:
            uit["gebruikers_fout"] = str(ex)[:120]
        try:
            ks = o.rijen(self.vraag(["/api/auth/user/search_api_key", "/api/auth/user/searchApiKey"], methode="POST",
                                    body={"current": 1, "rowCount": -1}).data)
            uit["api_sleutels"] = sorted({k.get("username") for k in ks if k.get("username")})
        except o.BronFout:
            pass
        try:
            log = o.rijen(self.vraag(["/api/diagnostics/log/core/audit"], methode="POST",
                                     body={"current": 1, "rowCount": 200, "searchPhrase": "", "severity": ""}).data)
            uit["audit"] = [{k: r.get(k) for k in ("timestamp", "severity", "process_name", "line")} for r in log][:200]
        except o.BronFout as ex:
            uit["audit_fout"] = str(ex)[:120]
        for u in uit.get("gebruikers") or []:
            if u["shell"] and "nologin" not in u["shell"] and not u["uitgeschakeld"]:
                feiten.append(_feit(f"gebruiker {u['naam']} heeft shell {u['shell']}{' zonder 2FA' if not u['twee_fa'] else ''}"))
            if u["api_sleutels"]:
                feiten.append(_feit(f"gebruiker {u['naam']} heeft {u['api_sleutels']} API-sleutel(s)"))
        for r in (uit.get("audit") or [])[:30]:
            if any(w in str(r.get("line") or "").lower() for w in ("fail", "denied", "mislukt", "invalid", "added", "deleted", "changed")):
                feiten.append(_feit(f"audit: {str(r.get('line'))[:200]}"))
        sam = (f"auth: {len(uit.get('gebruikers') or [])} gebruiker(s), {sum(1 for u in uit.get('gebruikers') or [] if u['shell'] and 'nologin' not in u['shell'])} met shell, "
               f"{sum(1 for u in uit.get('gebruikers') or [] if not u['twee_fa'])} zonder 2FA; {len(uit.get('audit') or [])} auditregels")
        return {"data": uit, "samenvatting": sam, "feiten": feiten}


# ---------------------------------------------------------------- proxy's en certificaten
@registreer
class HAProxy(Adapter):
    naam, titel, recht, plugin = "haproxy", "HAProxy", "Services: HAProxy", "os-haproxy"
    uitleg = "status en per frontend/backend de sessies en fouten"
    probe = ["/api/haproxy/service/status"]

    def opvragen(self, **_):
        st = (self.vraag(self.probe).data or {}).get("status")
        try:
            cnt = self.vraag(["/api/haproxy/statistics/counters"]).data
            cnt = cnt if isinstance(cnt, list) else o.rijen(cnt)
        except o.BronFout:
            cnt = []
        rows = [{k: r.get(k) for k in ("pxname", "svname", "scur", "stot", "ereq", "econ", "eresp", "status", "check_status")} for r in cnt][:100]
        fout = [r for r in rows if _n(r.get("ereq")) + _n(r.get("econ")) + _n(r.get("eresp")) > 0 or str(r.get("status")).upper() == "DOWN"]
        return {"data": {"status": st, "tellers": rows}, "samenvatting": f"HAProxy {st}: {len(rows)} regels, {len(fout)} met fouten of DOWN",
                "feiten": [_feit(f"HAProxy {r.get('pxname')}/{r.get('svname')} status {r.get('status')} fouten "
                                 f"{int(_n(r.get('ereq')) + _n(r.get('econ')) + _n(r.get('eresp')))}") for r in fout[:15]]}


@registreer
class Nginx(Adapter):
    naam, titel, recht, plugin = "nginx", "nginx", "nginx", "os-nginx"
    uitleg = "status en automatische bans"
    probe = ["/api/nginx/service/status"]

    def opvragen(self, **_):
        st = (self.vraag(self.probe).data or {}).get("status")
        try:
            bans = o.rijen(self.vraag(["/api/nginx/bans/searchban", "/api/nginx/bans/search_ban"], methode="POST", body={"current": 1, "rowCount": 200}).data)
        except o.BronFout:
            bans = []
        bans = [{"ip": b.get("ip"), "time": b.get("time")} for b in bans][:200]
        return {"data": {"status": st, "bans": bans}, "samenvatting": f"nginx {st}: {len(bans)} ban(s)",
                "feiten": [_feit(f"nginx-ban {b['ip']}", int(_n(b.get('time'))) or None) for b in bans[:15]]}


@registreer
class Caddy(Adapter):
    naam, titel, recht, plugin = "caddy", "Caddy", "Services: Caddy", "os-caddy"
    uitleg = "status en gepubliceerde domeinen (zonder DNS-API-sleutels)"
    probe = ["/api/caddy/service/status"]

    def opvragen(self, **_):
        st = (self.vraag(self.probe).data or {}).get("status")
        try:
            d = o.rijen(self.vraag(["/api/caddy/reverse_proxy/search_reverse_proxy", "/api/caddy/ReverseProxy/searchReverseProxy"], methode="POST",
                                   body={"current": 1, "rowCount": -1}).data)
        except o.BronFout:
            d = []
        dom = [{"domein": r.get("FromDomain"), "poort": r.get("FromPort"), "aan": r.get("enabled"), "omschrijving": r.get("description")} for r in d]
        return {"data": {"status": st, "domeinen": dom}, "samenvatting": f"Caddy {st}: {len(dom)} domein(en) gepubliceerd",
                "feiten": [_feit(f"Caddy publiceert {x['domein']}:{x['poort'] or 443}") for x in dom[:20] if x.get("domein")]}


@registreer
class Acme(Adapter):
    naam, titel, recht, plugin = "acme", "ACME-certificaten", "Services: ACME Client", "os-acme-client"
    uitleg = "certificaten met vervaldatum en status (geen accountsleutels)"
    probe = ["/api/acmeclient/service/status"]

    def opvragen(self, **_):
        a = self.vraag(["/api/acmeclient/certificates/search"], methode="POST", body={"current": 1, "rowCount": -1})
        rows = []
        nu = time.time()
        for r in o.rijen(a.data):
            einde = _n(r.get("lastUpdate")) + _n(r.get("renewInterval")) * 86400 if r.get("lastUpdate") else None
            rows.append({"naam": r.get("name"), "aan": r.get("enabled"), "status": r.get("statusCode") or r.get("status"),
                         "laatst": r.get("lastUpdate"), "altnamen": r.get("altNames"), "vernieuwen_rond": int(einde) if einde else None})
        bijna = [x for x in rows if x.get("vernieuwen_rond") and x["vernieuwen_rond"] < nu + 7 * 86400]
        return {"data": {"certificaten": rows}, "samenvatting": f"ACME: {len(rows)} certificaat/certificaten, {len(bijna)} binnen 7 dagen te vernieuwen",
                "feiten": [_feit(f"certificaat {x['naam']} status {x['status']}") for x in rows[:20]]}


@registreer
class Syslog(Adapter):
    naam, titel, recht = "syslog", "Syslog-bestemmingen", "System: Settings: Logging"
    uitleg = "externe logbestemmingen (bewaking: een weggehaalde bestemming kan wijzen op het wissen van sporen)"
    probe = ["/api/syslog/settings/search_destinations", "/api/syslog/settings/searchDestinations"]

    def opvragen(self, **_):
        a = self.vraag(self.probe, methode="POST", body={"current": 1, "rowCount": -1})
        rows = [{k: r.get(k) for k in ("enabled", "transport", "hostname", "port", "program", "level", "description")} for r in o.rijen(a.data)]
        aan = [r for r in rows if str(r.get("enabled")) == "1"]
        return {"data": {"bestemmingen": rows}, "samenvatting": f"syslog: {len(rows)} bestemming(en), {len(aan)} aan",
                "feiten": [_feit(f"syslog-bestemming {r.get('hostname')}:{r.get('port')} ({r.get('transport')}) {'aan' if str(r.get('enabled')) == '1' else 'uit'}")
                           for r in rows[:20]]}


# ---------------------------------------------------------------- packet capture (alleen de API-laag; levenscyclus in kern.pcap)
@registreer
class PacketCapture(Adapter):
    naam, titel, recht = "pcap", "Packet capture", "Diagnostics: Packet Capture"
    uitleg = "opnames op vraag (≤ 30 s, ≤ 2 MB) — alleen via kern.pcap met goedkeuring"
    probe = ["/api/diagnostics/packet_capture/search_jobs", "/api/diagnostics/packet_capture/searchJobs"]

    def vraag(self, paden, methode="GET", body=None, params=None, ruw=False):
        # `set` weigert een sleutel met user-config-readonly: de opname loopt met de schrijfsleutel (OPN_KEY_RW, anders OPN_KEY)
        from .. import E
        return o.vraag(paden, methode=methode, body=body, params=params, ruw=ruw, recht=self.recht,
                       sleutel=(E("V5_PCAP_SLEUTEL") or "schrijven"))

    def opvragen(self, **_):
        a = self.vraag(self.probe)
        rows = [{k: r.get(k) for k in ("id", "status", "interface", "host", "port", "count", "description")} for r in o.rijen(a.data)]
        return {"data": {"jobs": rows}, "samenvatting": f"packet capture: {len(rows)} job(s) op de firewall", "feiten": []}

    def zet(self, settings):
        a = self.vraag(["/api/diagnostics/packet_capture/set"], methode="POST", body={"packetcapture": {"settings": settings}})
        d = a.data or {}
        if d.get("result") != "ok" or not d.get("uuid"):
            raise o.RaarAntwoord(f"capture weigert de instellingen: {str(d.get('validations') or d)[:200]}")
        return d["uuid"]

    def start(self, uuid):
        d = self.vraag([f"/api/diagnostics/packet_capture/start/{uuid}"], methode="POST", body={}).data or {}
        if d.get("status") != "ok":
            raise o.RaarAntwoord(f"capture start niet: {str(d)[:200]}")
        return d

    def jobs(self, uuid=None):
        a = self.vraag(["/api/diagnostics/packet_capture/search_jobs", "/api/diagnostics/packet_capture/searchJobs"], methode="POST",
                       body={"current": 1, "rowCount": -1, "searchPhrase": uuid or ""})
        return o.rijen(a.data)

    def stop(self, uuid):
        return self.vraag([f"/api/diagnostics/packet_capture/stop/{uuid}"], methode="POST", body={}).data

    def download(self, uuid):
        return self.vraag([f"/api/diagnostics/packet_capture/download/{uuid}"], ruw=True).data

    def verwijder(self, uuid):
        return self.vraag([f"/api/diagnostics/packet_capture/remove/{uuid}"], methode="POST", body={}).data


# ---------------------------------------------------------------- live states (bestaand endpoint, nieuwe toolvorm)
@registreer
class States(Adapter):
    naam, titel, recht = "states", "Firewall-states", "Diagnostics: Show States"
    uitleg = "de huidige verbindingen van een host"
    probe = None

    def opvragen(self, ip=None, max_n=60, **_):
        ip = ip_arg(ip)
        a = self.vraag(["/api/diagnostics/firewall/query_states", "/api/diagnostics/firewall/queryStates"], methode="POST",
                       body={"current": 1, "rowCount": int(max_n), "searchPhrase": ip, "ruleid": ""})
        rows = [{k: r.get(k) for k in ("proto", "direction", "src_addr", "src_port", "dst_addr", "dst_port", "state", "bytes", "packets", "age",
                                       "nat_addr", "descr", "label")} for r in o.rijen(a.data)][: int(max_n)]
        feiten = [_feit(f"state {r.get('proto')} {r.get('src_addr')}:{r.get('src_port')} → {r.get('dst_addr')}:{r.get('dst_port')} {r.get('state')}")
                  for r in rows[:20]]
        return {"data": {"rijen": rows}, "samenvatting": f"states van {ip}: {len(rows)}", "feiten": feiten}
