# kern/ontdekking/kaart.py — ext55: de kaart van het netwerk met de staat van elke monitor erop. Eén leesbeurt van werk.db (alleen lezen)
# en de netten van de firewall, 10 s in een cache (een nieuwe ronde van de ontdekking of de bewaking maakt die meteen ongeldig); nooit
# bewaking.overzicht() (dat rekent de beschikbaarheid per monitor uit).
#   knopen   fw → net (netwerk.netten()) → switch (beheeradres in dat net) → AP (poortkaart-rol 'ap' of de Omada-uplink) → toestellen
#            (draadloos aan hun AP, bedraad via de poortkaart aan hun switch, de rest aan hun net). Meer dan V5_KAART_GROEP_N losse
#            toestellen in één net worden groepen per rol; wisselende toestellen (willekeurig MAC) staan altijd samen in één groep. Een
#            groep draagt de ids van haar leden ('leden'): de GUI leest ze niet uit het groeps-id (een toestel zonder net hangt aan 'fw')
#   staat    de slechtste van de monitors van die knoop (gegroepeerd met bewaking.host_van: ook http-monitors), in de volgorde
#            neer > onbereikbaar > waarschuwing > onderhoud > onbekend > op > uit > geen
#   ids      nooit een MAC: 'fw', 'net:<cidr>', 'sw:<kort>', 'ap:<kort>' (HMAC met het zout van de installatie), het toestel-id, 'groep:…'
import hmac
import hashlib
import ipaddress
import secrets

from .. import EI, werkdb
from ..werkdb import uit_js, nu
from ..cache import TTLDict
from . import rollen, passief

ORDE = ("neer", "onbereikbaar", "waarschuwing", "onderhoud", "onbekend", "op", "uit", "geen")
ICOON = {"fw": "🧱", "net": "🌐", "switch": "🔀", "ap": "📶"}
_CACHE = TTLDict(10.0)
_NOODZOUT = secrets.token_hex(16)                 # zolang er nog geen zout in werk.db staat (vóór de eerste ronde): per proces


def groep_n():
    return max(5, min(500, EI("V5_KAART_GROEP_N", 25)))


def slechtste(staten):
    s = [x for x in staten if x in ORDE]
    return min(s, key=ORDE.index) if s else "geen"


def kort(c, waarde):
    """netwerk.kort() zonder te schrijven: het zout alleen lezen (de kaart draait in de webdienst, naast de schrijvers)."""
    z = werkdb.meta_lees(c, "net_zout")
    z = z if isinstance(z, str) and len(z) == 32 else _NOODZOUT
    return hmac.new(z.encode(), str(waarde or "").strip().lower().encode(), hashlib.sha256).hexdigest()[:12]


def monitor_staat(c):
    """{host: [staat, …]} van alle monitors (uit = 'uit', nog niet gecontroleerd = 'onbekend')."""
    from .. import bewaking as B
    per = {}
    for m in c.execute("SELECT m.id, m.soort, m.doel, m.aan, s.staat FROM mon_monitor m LEFT JOIN mon_staat s ON s.monitor=m.id"):
        st = "uit" if not m["aan"] else (m["staat"] or "onbekend")
        per.setdefault(B.host_van(dict(m)), []).append(st)
    return per


def wis():
    _CACHE.clear()


def _stand():
    """(laatste ronde van de ontdekking, laatste bewakingsronde): die lopen in de werker, een ander proces dan de webdienst. Een nieuwe
    ronde maakt de cache meteen ongeldig, zodat de GUI na 'werk_klaar' de nieuwe kaart krijgt en niet die van 10 s geleden."""
    try:
        c = rollen._lees()
        try:
            return tuple((werkdb.meta_lees(c, k, {}) or {}).get("ts") or 0 for k in ("ont_laatste", "bw_laatste"))
        finally:
            c.close()
    except Exception:
        return None


def kaart(alleen_staat=False):
    sleutel = "staat" if alleen_staat else "kaart"
    stand = _stand()
    x = _CACHE.get(sleutel)
    if x is not None and x[0] == stand:
        return x[1]
    k = _bouw()
    uit = {"ts": k["ts"], "staat": {n["id"]: n["staat"] for n in k["knopen"]}} if alleen_staat else k
    _CACHE[sleutel] = (stand, uit)
    return uit


def _bouw():
    t = nu()
    try:
        from .. import netwerk
        netten = netwerk.netten()
    except Exception:
        netten = []
    fw_ips = passief.firewall_ips()
    try:
        from urllib.parse import urlsplit
        from .. import E
        h = (urlsplit(E("OPN_URL") or "").hostname or "").lower()
        fw_hosts = set(fw_ips) | ({h} if h else set())
    except ValueError:
        fw_hosts = set(fw_ips)
    try:
        from .. import netwerk
        pkaart = netwerk.poortkaart() or {}
    except Exception:
        pkaart = {}
    c = rollen._lees()
    try:
        per_host = monitor_staat(c)
        app = [dict(r) for r in c.execute("SELECT id, soort, naam, host, mac, data FROM net_apparaat ORDER BY soort DESC, naam")]
        toestellen = [dict(r) for r in c.execute("SELECT id, ip, hostname, naam, naam_eigen, vlan, net, rol, wisselend, draadloos, ap, switch,"
                                                 " switch_poort, eerst, data FROM ont_toestel")]
        ids = {a["id"]: ("sw:" if a["soort"] == "switch" else "ap:") + kort(c, a["id"]) for a in app}
    finally:
        c.close()

    def staat_van(*hosts):
        st = [s for h in hosts if h for s in per_host.get(str(h).lower(), [])]
        return slechtste(st), len(st), sum(1 for s in st if s == "neer")

    knopen, lijnen = [], []

    def knoop(id_, soort, label, ouder, ip="", vlan="", rol="", icoon=None, hosts=(), **extra):
        st, n, neer = staat_van(*hosts) if hosts else ("geen", 0, 0)
        k = {"id": id_, "soort": soort, "rol": rol, "icoon": icoon or ICOON.get(soort, "❔"), "label": label or "—", "ip": ip or "",
             "vlan": vlan if vlan not in (None,) else "", "ouder": ouder, "staat": st, "monitors": n, "neer": neer, "nieuw": False,
             "wisselend": False}
        k.update(extra)
        knopen.append(k)
        return k

    knoop("fw", "fw", "Firewall", None, ip=sorted(fw_ips)[0] if fw_ips else "", rol="router", hosts=tuple(fw_hosts))
    net_id = {}
    for n in netten:
        if not n.get("cidr"):
            continue
        nid = "net:" + str(n["cidr"])
        if nid in net_id.values():
            continue
        net_id[n["cidr"]] = nid
        label = passief.schone_naam(n.get("naam"), 60) or str(n["cidr"])
        knoop(nid, "net", label, "fw", vlan=n.get("tag") if n.get("tag") is not None else "")
        lijnen.append({"van": "fw", "naar": nid, "soort": "net", "label": str(n["cidr"])})
    # een net dat de ronde bij een toestel noteerde maar dat (nog) niet in de topologie van de firewall staat: toch een knoop
    for r in toestellen:
        cidr = str(r.get("net") or "")
        if not cidr or cidr in net_id:
            continue
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        net_id[cidr] = "net:" + cidr
        knoop(net_id[cidr], "net", cidr, "fw", vlan=r["vlan"] if r.get("vlan") is not None else "")
        lijnen.append({"van": "fw", "naar": net_id[cidr], "soort": "net", "label": cidr})

    def net_van(ip):
        try:
            from .. import netwerk
            n = netwerk.net_van(ip, netten) if ip else None
        except Exception:
            n = None
        if n and n.get("cidr") in net_id:
            return net_id[n["cidr"]]
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            return None
        for cidr, nid in net_id.items():
            try:
                if a in ipaddress.ip_network(cidr, strict=False):
                    return nid
            except (ValueError, TypeError):
                continue
        return None

    infra_hosts = set(fw_ips)
    sw_mac = {}
    for a in app:
        if a["soort"] != "switch":
            continue
        nid = ids[a["id"]]
        ouder = net_van(a["host"]) or "fw"
        knoop(nid, "switch", passief.schone_naam(a["naam"], 60) or "Switch", ouder, ip=a["host"] or "", rol="switch", hosts=(a["host"],))
        lijnen.append({"van": ouder, "naar": nid, "soort": "uplink", "label": ""})
        infra_hosts.add(a["host"])
        if passief.mac_norm(a["mac"]):
            sw_mac[passief.mac_norm(a["mac"])] = nid
    for a in app:
        if a["soort"] == "switch":
            continue
        nid = ids[a["id"]]
        naam = passief.schone_naam(a["naam"], 60)
        ouder, soort, label = None, "uplink", ""
        for sw, poorten in pkaart.items():
            for p, r in poorten.items():
                if r.get("rol") == "ap" and sw in ids and ((a["host"] and r.get("ip") == a["host"]) or
                                                           (naam and str(r.get("naam") or "").strip().lower() == naam.lower())):
                    ouder, soort, label = ids[sw], "poort", f"poort {p}"
        if ouder is None:
            up = passief.mac_norm((uit_js(a.get("data"), {}) or {}).get("uplink"))
            ouder = sw_mac.get(up) if up else None
        ouder = ouder or net_van(a["host"]) or "fw"
        knoop(nid, "ap", naam or "Access point", ouder, ip=a["host"] or "", rol="ap", hosts=(a["host"],))
        lijnen.append({"van": ouder, "naar": nid, "soort": soort, "label": label})
        infra_hosts.add(a["host"])

    # de toestellen: aan hun AP, hun switch of hun net
    losse = {}
    for r in toestellen:
        if r.get("ip") and r["ip"] in infra_hosts:
            continue                                   # de firewall, een switch of een AP: die hebben al een knoop
        data = uit_js(r.get("data"), {}) or {}
        r["data"] = data
        st, n, neer = staat_van(r.get("ip"), r.get("hostname"))
        rij = {"id": r["id"], "soort": "toestel", "rol": r.get("rol") or "", "icoon": rollen.ROLLEN.get(r.get("rol"), ("", "❔"))[1],
               "label": rollen.weergave(r), "ip": r.get("ip") or "", "vlan": r["vlan"] if r.get("vlan") is not None else "", "ouder": None,
               "staat": st, "monitors": n, "neer": neer, "nieuw": (r.get("eerst") or 0) >= t - 7 * 86400, "wisselend": bool(r.get("wisselend")),
               "toestel": r["id"]}
        if r.get("draadloos") and r.get("ap") in ids:
            rij["ouder"] = ids[r["ap"]]
            lijnen.append({"van": rij["ouder"], "naar": r["id"], "soort": "draadloos", "label": passief.schone_naam(data.get("ssid"), 40) or ""})
            knopen.append(rij)
        elif r.get("switch") in ids:
            rij["ouder"] = ids[r["switch"]]
            lijnen.append({"van": rij["ouder"], "naar": r["id"], "soort": "poort",
                           "label": f"poort {r['switch_poort']}" if r.get("switch_poort") else ""})
            knopen.append(rij)
        else:
            nid = net_id.get(r.get("net")) or net_van(r.get("ip")) or "fw"
            rij["ouder"] = nid
            losse.setdefault(nid, []).append(rij)
    grens = groep_n()
    for nid, rijen in losse.items():
        wis_ = [x for x in rijen if x["wisselend"]]
        rest = [x for x in rijen if not x["wisselend"]]
        groepen = {}
        if wis_:
            groepen["wisselend"] = wis_
        if len(rest) > grens:
            for x in rest:
                groepen.setdefault(x["rol"] or "zonder", []).append(x)
            rest = []
        for x in rest:
            knopen.append(x)
            lijnen.append({"van": nid, "naar": x["id"], "soort": "net", "label": ""})
        basis = nid.split(":", 1)[1] if nid.startswith("net:") else nid
        for sleutel, leden in sorted(groepen.items()):
            gid = f"groep:{basis}:{sleutel}"
            per_rol = {}
            for x in leden:
                per_rol[x["rol"] or "zonder"] = per_rol.get(x["rol"] or "zonder", 0) + 1
            naam = "wisselende toestellen" if sleutel == "wisselend" else (rollen.ROLLEN.get(sleutel, ("zonder rol",))[0])
            vlan = next((k["vlan"] for k in knopen if k["id"] == nid), "")
            knopen.append({"id": gid, "soort": "groep", "rol": "" if sleutel in ("wisselend", "zonder") else sleutel,
                           "icoon": "🔀" if sleutel == "wisselend" else rollen.ROLLEN.get(sleutel, ("", "❔"))[1], "label": f"{len(leden)} × {naam}",
                           "ip": "", "vlan": vlan, "ouder": nid, "staat": slechtste(x["staat"] for x in leden),
                           "monitors": sum(x["monitors"] for x in leden), "neer": sum(x["neer"] for x in leden),
                           "nieuw": any(x["nieuw"] for x in leden), "wisselend": sleutel == "wisselend", "n": len(leden), "rollen": per_rol,
                           "leden": [x["id"] for x in leden], "_leden": leden})
            lijnen.append({"van": nid, "naar": gid, "soort": "net", "label": ""})
    tellers = {}
    for k in knopen:
        if k["soort"] in ("net",):
            continue
        for x in (k.pop("_leden") if "_leden" in k else [k]):
            tellers[x["staat"]] = tellers.get(x["staat"], 0) + 1
    return {"ts": t, "knopen": knopen, "lijnen": lijnen, "tellers": tellers}
