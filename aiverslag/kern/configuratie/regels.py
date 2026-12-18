# kern/configuratie/regels.py — de regels (ext56): een vaste catalogus (OPNsense, Easy Smart-switches, Omada) en jouw eigen regels
# ("moet bevatten" / "mag niet bevatten", zoals een policy in WhatsUp Gold). Een regel kijkt naar de canonieke regels van de nieuwste
# versie van een bron (Model) en geeft ('ok' | 'fout' | 'nvt', detail ≤ 300). Velden die ontbreken: nvt, nooit een gok.
#   Model(regels)                   w(pad), heeft(pad), kinderen(prefix), items(prefix)
#   context(c, opn_model)           (ctx, ok): de beheerinterfaces en -netten (V5_CONFIG_BEHEER_IF of de VLAN-rollen van ext22)
#   catalogus(stand)                alle regels met aan/uit (meta conf_regels)
#   evalueer(c, bron, …)            de stand per (bron, regel) in conf_regel_stand, met gebeurtenissen (alleen de taak 'configuratie')
# Eigen regels: nooit een reguliere expressie; een stuk tekst of een patroon met * en ? (eigen matcher, lineair in de tijd per regel).
import os
import sys
import time
import sqlite3
import ipaddress

from .. import E, OPSLAG, vroeg
from .canon import splits, kaal  # noqa: F401

SOORTEN = ("opnsense", "switch", "omada")
ERNST = ("laag", "midden", "hoog")
MAX_EIGEN = 50
EIGEN_TIJD_S = 10.0
WEER_S = 86400
NVT_VELD = "veld niet gevonden (andere OPNsense-versie?)"


def log(*a):
    print("kern.configuratie:", *a, file=sys.stderr, flush=True)


def aan(v):
    return str(v if v is not None else "").strip().lower() in {"1", "yes", "on", "enabled", "true"}


def vlag(model, pad):
    """Een aanwezigheidsvlag (<disabled/>, <nordr/>, <permitrootlogin>1): het pad bestaat en is leeg of 'aan'."""
    if not model.heeft(pad):
        return False
    w = model.w(pad)
    return w == "" or aan(w)


# ---------------------------------------------------------------- §4.1 model
class Model:
    """Een versie als opzoekbare regels: pad → waarde (de eerste bij een dubbel pad)."""

    def __init__(self, regels):
        self._w = {}
        self._paden = []
        for r in regels or ():
            p, w = splits(r)
            if p and p not in self._w:
                self._w[p] = w
                self._paden.append(p)

    @property
    def paden(self):
        return self._paden

    def w(self, pad):
        return self._w.get(pad)

    def heeft(self, pad):
        return pad in self._w

    def heeft_onder(self, prefix):
        p = prefix + "/"
        return prefix in self._w or any(x.startswith(p) for x in self._paden)

    def kinderen(self, prefix):
        """De padstukken (met sleutel) direct onder prefix, in volgorde."""
        p = prefix + "/" if prefix else ""
        uit = []
        for x in self._paden:
            if x.startswith(p):
                s = x[len(p):].split("/", 1)[0]
                if s and s not in uit:
                    uit.append(s)
        return uit

    def items(self, prefix):
        """Herhaalde elementen `prefix` (bv. 'filter/rule'): [(sleutel, {relatief pad: waarde})] in volgorde. Een enkel element heeft
        sleutel ''; een blad zonder kinderen heeft relatief pad ''."""
        ouder, _, tag = prefix.rpartition("/")
        basis = ouder + "/" if ouder else ""
        uit = {}
        for x in self._paden:
            if not x.startswith(basis + tag):
                continue
            rest = x[len(basis):]
            seg, _, rel = rest.partition("/")
            if seg != tag and not seg.startswith(tag + "["):
                continue
            k = seg[len(tag):]
            uit.setdefault(k, {})[rel] = self._w[x]
        return list(uit.items())


# ---------------------------------------------------------------- §4.2 context
def _v1_pad():
    return vroeg("DB") or os.path.join(OPSLAG, "verslag2.db")


def _vlan_rollen():
    """(interfaces met rol 'beheer', hun netten) uit de VLAN-rollen van ext22 (verslag2.db vlan_net + meta vlan_check). Rechtstreeks
    gelezen, zodat een leesfout opvalt (werpt). Zonder ext22-tabel: geen rollen."""
    import json
    p = _v1_pad()
    if not os.path.exists(p):
        return [], []
    c1 = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=10)
    try:
        c1.execute("PRAGMA query_only=1")
        tab = {r[0] for r in c1.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "vlan_net" not in tab:
            return [], []
        ids = [str(r[0]) for r in c1.execute("SELECT id FROM vlan_net WHERE lower(COALESCE(rol,''))='beheer' ORDER BY id") if r[0]]
        netten = []
        if ids and "meta" in tab:
            r = c1.execute("SELECT v FROM meta WHERE k='vlan_check'").fetchone()
            try:
                d = json.loads(r[0]) if r and r[0] else {}
            except ValueError:
                d = {}
            for n in (d.get("nets") or []) if isinstance(d, dict) else []:
                if isinstance(n, dict) and str(n.get("id")) in ids and n.get("cidr"):
                    try:
                        netten.append(ipaddress.ip_network(str(n["cidr"]), strict=False))
                    except ValueError:
                        pass
        return ids, netten
    finally:
        c1.close()


def interfaces(model):
    """{sleutel: beschrijving} van de interfaces in config.xml."""
    return {k: (model.w(f"interfaces/{k}/descr") or k) for k in model.kinderen("interfaces") if "[" not in k}


def wan_if(model):
    """De WAN-interfaces: 'wan' plus elke interface met een gateway (gateway/gatewayv6 niet leeg)."""
    uit = {"wan"}
    for k in interfaces(model):
        if (model.w(f"interfaces/{k}/gateway") or "").strip() or (model.w(f"interfaces/{k}/gatewayv6") or "").strip():
            uit.add(k)
    return uit


def _beheer_sleutels(model, namen):
    """De interfacesleutels die bij de opgegeven namen horen (sleutel of beschrijving, hoofdletterongevoelig)."""
    w = {str(x).strip().lower() for x in namen if str(x).strip()}
    uit = set()
    for k, d in interfaces(model).items():
        if k.lower() in w or str(d).lower() in w:
            uit.add(k)
    return uit | {x for x in w if x not in {d.lower() for d in interfaces(model).values()}}


def context(c=None, opn_model=None):
    """§4.2 (ctx, ok). ctx = {beheer_if: set, beheer_bron: 'instelling'|'vlan-rollen'|'geen', beheer_netten: [ip_network]}. Een leesfout
    → ok False (luid: het soort fout in het log); de regels die de context nodig hebben, blijven dan zoals ze waren."""
    ctx = {"beheer_if": set(), "beheer_bron": "geen", "beheer_netten": []}
    inst = [x.strip() for x in (E("V5_CONFIG_BEHEER_IF", "") or "").split(",") if x.strip()]
    try:
        ids, netten = _vlan_rollen()
    except Exception as ex:
        log("context", type(ex).__name__)
        if inst:
            ctx.update(beheer_if=set(inst), beheer_bron="instelling")
        return ctx, False
    if inst:
        ctx.update(beheer_if=set(inst), beheer_bron="instelling")
    elif ids:
        ctx.update(beheer_if=set(ids), beheer_bron="vlan-rollen")
    netten = list(netten)
    if opn_model is not None and ctx["beheer_if"]:            # ook de netten van de beheerinterfaces uit config.xml zelf
        for k in _beheer_sleutels(opn_model, ctx["beheer_if"]):
            ip, sub = opn_model.w(f"interfaces/{k}/ipaddr"), opn_model.w(f"interfaces/{k}/subnet")
            try:
                n = ipaddress.ip_network(f"{ip}/{sub}", strict=False)
                if n not in netten:
                    netten.append(n)
            except (ValueError, TypeError):
                pass
    ctx["beheer_netten"] = netten
    return ctx, True


# ---------------------------------------------------------------- §4.3 OPNsense
def _ssh(model):
    if not model.heeft_onder("system/ssh"):
        return None
    return aan(model.w("system/ssh/enabled"))


def _lijst(w):
    return [x.strip() for x in str(w or "").replace("\\n", ",").replace(" ", ",").split(",") if x.strip()]


def _namen(model, sleutels):
    ifs = interfaces(model)
    return ", ".join(sorted(str(ifs.get(k, k)) for k in sleutels))[:200]


def r_ssh_wan(model, ctx):
    s = _ssh(model)
    if s is None:
        return "nvt", NVT_VELD
    if not s:
        return "nvt", "SSH staat uit"
    ifs = _lijst(model.w("system/ssh/interfaces"))
    if not ifs:
        return "fout", "SSH luistert op alle interfaces, ook WAN"
    wan = [x for x in ifs if x in wan_if(model)]
    if wan:
        return "fout", f"SSH luistert op WAN ({_namen(model, wan)})"
    return "ok", f"SSH luistert op: {_namen(model, ifs)}"


def _alleen_beheer(model, ctx, pad, wat):
    if not ctx["beheer_if"]:
        return "nvt", "geef een net de rol 'beheer' in VLAN-beleid of zet V5_CONFIG_BEHEER_IF"
    beheer = _beheer_sleutels(model, ctx["beheer_if"]) | {"lo0"}
    ifs = _lijst(model.w(pad))
    if not ifs:
        return "fout", f"{wat} luistert op alle interfaces"
    buiten = [x for x in ifs if x not in beheer]
    if buiten:
        return "fout", f"{wat} luistert ook op {_namen(model, buiten)}"
    return "ok", f"{wat} alleen op {_namen(model, ifs)}"


def r_ssh_beheer(model, ctx):
    s = _ssh(model)
    if s is None:
        return "nvt", NVT_VELD
    if not s:
        return "nvt", "SSH staat uit"
    return _alleen_beheer(model, ctx, "system/ssh/interfaces", "SSH")


def r_ssh_root(model, ctx):
    s = _ssh(model)
    if s is None:
        return "nvt", NVT_VELD
    if not s:
        return "nvt", "SSH staat uit"
    return ("fout", "root mag via SSH aanmelden") if vlag(model, "system/ssh/permitrootlogin") else ("ok", "geen root-login via SSH")


def r_ssh_wachtwoord(model, ctx):
    s = _ssh(model)
    if s is None:
        return "nvt", NVT_VELD
    if not s:
        return "nvt", "SSH staat uit"
    return ("fout", "aanmelden met een wachtwoord mag") if vlag(model, "system/ssh/passwordauth") else ("ok", "alleen met sleutels")


def r_gui_https(model, ctx):
    w = model.w("system/webgui/protocol")
    if w is None:
        return "nvt", NVT_VELD
    return ("fout", "de WebGUI gebruikt HTTP") if w.strip().lower() == "http" else ("ok", f"protocol {w or 'https'}")


def r_gui_beheer(model, ctx):
    if not model.heeft_onder("system/webgui"):
        return "nvt", NVT_VELD
    return _alleen_beheer(model, ctx, "system/webgui/interfaces", "de WebGUI")


POORTNAMEN = {"telnet": [(23, 23)], "ftp": [(21, 21)], "ftp-data": [(20, 20)], "ssh": [(22, 22)], "http": [(80, 80)], "https": [(443, 443)],
              "smtp": [(25, 25)], "domain": [(53, 53)], "dns": [(53, 53)]}
_DOEL = (21, 23)


def _aliassen(model):
    """{naam (klein): inhoud} van de poort-aliassen (legacy aliases/alias en MVC OPNsense/Firewall/Alias)."""
    uit = {}
    for prefix, veld in (("aliases/alias", "address"), ("OPNsense/Firewall/Alias/aliases/alias", "content")):
        for _, d in model.items(prefix):
            naam = (d.get("name") or "").strip().lower()
            if not naam:
                continue
            soort = (d.get("type") or "").strip().lower()
            uit[naam] = (soort, d.get(veld) if d.get(veld) is not None else d.get("address", d.get("content", "")))
    return uit


def _bereiken(waarde, aliassen):
    """Poortwaarde → ([(van, tot)], onbekend). onbekend = een merkteken: een samengevatte alias (te lang om na te gaan) of een
    gemaskeerde naam («geheim·…», nooit gekoppeld aan zijn alias): niet na te gaan, dus nooit stil 'ok'. Een alias in een poort-alias
    (OPNsense laat dat toe) wordt gevolgd tot 8 niveaus diep, breedte eerst en elke alias één keer: een lus voegt niets toe, veel
    aliassen die elkaar noemen kosten geen exponentiële tijd; een alias die pas dieper zit is niet na te gaan (onbekend). Een onbekende
    naam zonder merkteken telt niet als onbekend: OPNsense aanvaardt ook dienstnamen (imaps …)."""
    uit, onbekend = [], False
    gezien, rij = set(), [(waarde, 0)]
    for w, diepte in rij:                                       # de rij groeit tijdens de lus: breedte eerst
        w = str(w or "").strip()
        if w.startswith("«"):
            onbekend = True
            continue
        for tok in _lijst(w):
            t = tok.lower()
            try:
                if "-" in t or ":" in t:
                    a, _, b = t.replace(":", "-").partition("-")
                    uit.append((int(a), int(b)))
                    continue
                uit.append((int(t), int(t)))
                continue
            except ValueError:
                pass
            if t in POORTNAMEN:
                uit += POORTNAMEN[t]
                continue
            if t in aliassen:
                soort, inhoud = aliassen[t]
                if (soort and soort != "port") or t in gezien:
                    continue
                if diepte >= 8:
                    onbekend = True
                    continue
                gezien.add(t)
                rij.append((inhoud, diepte + 1))
            elif t.startswith("«") or t.endswith("»"):
                onbekend = True
    return uit, onbekend


def _raakt(bereiken):
    return sorted({p for p in _DOEL for a, b in bereiken if a <= p <= b})


def r_onversleuteld(model, ctx):
    al = _aliassen(model)
    wan = wan_if(model)
    gevonden, onbekend = [], False

    def kijk(waarden, wat, descr):
        nonlocal onbekend
        for w in waarden:
            if w is None:
                continue
            b, o = _bereiken(w, al)
            onbekend |= o
            p = _raakt(b)
            if p:
                gevonden.append(f"{wat} naar poort {'/'.join(map(str, p))}" + (f" ({descr})" if descr else ""))
                return

    def wan_regel(iface):
        return any(x in wan for x in _lijst(iface))

    def zonder_poort(proto):
        return (proto or "any").strip().lower() in ("any", "tcp", "tcp/udp", "")

    def uitgaand(d):                                            # direction 'out': laat geen verkeer van buiten binnen (geen = in)
        return (d.get("direction") or "in").strip().lower() == "out"

    def doorverwijzing(d, poorten, descr):
        # alleen op een WAN-interface (zonder interface: op elke, dus ook WAN); zonder poort (alle poorten naar één adres, een
        # 'DMZ-host') telt zoals een WAN-regel zonder poortbeperking
        if not wan_regel(d.get("interface") or "wan"):
            return
        if not any((p or "").strip() for p in poorten):
            if zonder_poort(d.get("protocol")):
                gevonden.append("doorverwijzing zonder poortbeperking" + (f" ({descr})" if descr else ""))
            return
        kijk(poorten, "doorverwijzing", descr)

    for _, d in model.items("nat/rule"):                        # port forwards (legacy, en MVC DNat vanaf 26.1: ook onder nat/rule)
        if vlag_d(d, "disabled") or vlag_d(d, "nordr"):
            continue
        doorverwijzing(d, [d.get("destination/port"), d.get("local-port")], d.get("descr"))
    for _, d in model.items("OPNsense/Firewall/DNat/rule"):     # port forwards (MVC) [te verifiëren]
        if (d.get("enabled") or "1").strip() == "0" or vlag_d(d, "disabled"):
            continue
        doorverwijzing(d, [d.get("destination/port"), d.get("destination_port"), d.get("local-port"), d.get("target_port"),
                           d.get("local_port")], d.get("descr") or d.get("description"))

    for _, d in model.items("filter/rule"):                     # pass-regels (legacy)
        if (d.get("type") or "pass").strip().lower() != "pass" or vlag_d(d, "disabled") or not wan_regel(d.get("interface")) \
                or uitgaand(d):
            continue
        p = d.get("destination/port")
        if p is None or p == "":
            if zonder_poort(d.get("protocol")):
                gevonden.append("WAN-regel zonder poortbeperking" + (f" ({d.get('descr')})" if d.get("descr") else ""))
            continue
        kijk([p], "WAN-regel", d.get("descr"))
    for _, d in model.items("OPNsense/Firewall/Filter/rules/rule"):   # pass-regels (MVC)
        if (d.get("action") or "pass").strip().lower() != "pass" or (d.get("enabled") or "1").strip() == "0" \
                or not wan_regel(d.get("interface")) or uitgaand(d):
            continue
        p = d.get("destination_port") if d.get("destination_port") is not None else d.get("destination/port")
        if p is None or p == "":
            if zonder_poort(d.get("protocol")):
                gevonden.append("WAN-regel zonder poortbeperking" + (f" ({d.get('description')})" if d.get("description") else ""))
            continue
        kijk([p], "WAN-regel", d.get("description") or d.get("descr"))
    if gevonden:
        return "fout", "; ".join(gevonden[:3])[:300]
    if onbekend:
        return "nvt", "alias niet na te gaan (te lang, te diep genest of gemaskeerd)"
    return "ok", "geen doorverwijzing of WAN-regel naar poort 21 of 23"


def vlag_d(d, rel):
    if rel not in d:
        return False
    return d[rel] == "" or aan(d[rel])


def r_snmp_zwak(model, ctx):
    if not aan(model.w("OPNsense/netsnmp/general/enabled")):
        return "nvt", "SNMP staat uit"
    com = model.w("OPNsense/netsnmp/general/community")
    if com is None:
        return "nvt", NVT_VELD
    if com == "«leeg»" or com.endswith("·zwak»"):
        return "fout", "de SNMP-community is leeg of een standaardwaarde (of korter dan 8 tekens)"
    return "ok", "eigen community"


def r_upnp_uit(model, ctx):
    for p in model.paden:
        if p.startswith("OPNsense/miniupnpd/") and p.rsplit("/", 1)[-1].lower() in ("enabled", "enable") and aan(model.w(p)):
            return "fout", "UPnP staat aan"
    if vlag(model, "installedpackages/miniupnpd/config/enable"):
        return "fout", "UPnP staat aan (legacy)"
    return "ok", "UPnP staat uit"


def r_syslog_extern(model, ctx):
    for _, d in model.items("OPNsense/Syslog/destinations/destination"):
        if aan(d.get("enabled", "1")) and (d.get("hostname") or "").strip():
            return "ok", "minstens één externe syslog-bestemming"
    if vlag(model, "syslog/enable") and (model.w("syslog/remoteserver") or "").strip():
        return "ok", "externe syslog (legacy)"
    return "fout", "geen externe syslog-bestemming"


# ---------------------------------------------------------------- §4.3 switch
def poorten_uit(w):
    """'1-4,8' → {1, 2, 3, 4, 8}."""
    uit = set()
    for d in _lijst(w):
        a, _, b = d.partition("-")
        try:
            lo, hi = int(a), int(b or a)
        except ValueError:
            continue
        if 0 < lo <= hi <= 512:
            uit.update(range(lo, hi + 1))
    return uit


def r_sw_lus(model, ctx):
    w = model.w("lus/aan")
    if w is None:
        return "nvt", "de lusbeveiliging is niet gelezen (pagina ontbreekt op deze firmware?)"
    return ("ok", "lusbeveiliging aan") if aan(w) else ("fout", "lusbeveiliging uit")


def _sw_ip(model):
    for p in ("systeem/ip", "pagina/ip/ip_ds/ipStr"):
        w = (model.w(p) or "").split(",")[0].strip()
        if w:
            try:
                return ipaddress.ip_address(w)
            except ValueError:
                continue
    return None


def r_sw_beheer(model, ctx):
    if not ctx["beheer_netten"]:
        return "nvt", "geef een net de rol 'beheer' in VLAN-beleid of zet V5_CONFIG_BEHEER_IF"
    ip = _sw_ip(model)
    if ip is None:
        return "nvt", "beheeradres niet gelezen"
    if any(ip in n for n in ctx["beheer_netten"] if n.version == ip.version):
        return "ok", f"{ip} ligt in het beheernet"
    return "fout", f"{ip} ligt buiten het beheernet ({', '.join(str(n) for n in ctx['beheer_netten'][:3])})"


def r_sw_vlan1(model, ctx):
    if not model.heeft("vlan/aan"):
        return "nvt", "de 802.1Q-pagina is niet gelezen"
    if not aan(model.w("vlan/aan")):
        return "nvt", "802.1Q staat uit"
    untagged = poorten_uit(model.w("vlan/vlan[1]/untagged"))
    trunk = set()                                              # getagd lid van een ander VLAN: een uplink, geen toegangspoort
    for k, d in model.items("vlan/vlan"):
        if k != "[1]":
            trunk |= poorten_uit(d.get("tagged"))
    slecht = []
    for k, d in model.items("poort"):
        try:
            nr = int(k.strip("[]").split("]")[0])
        except ValueError:
            continue
        if (d.get("pvid") or "").strip() == "1" and nr in untagged and nr not in trunk:
            slecht.append(nr)
    if slecht:
        return "fout", f"poort {', '.join(map(str, sorted(slecht)[:20]))} in VLAN 1 (PVID 1, untagged)"
    return "ok", "geen toegangspoort in VLAN 1"


def r_sw_vast_ip(model, ctx):
    w = model.w("pagina/ip/ip_ds/state")
    if w is None:
        return "nvt", "de IP-pagina is niet gelezen"
    return ("fout", "DHCP staat aan") if aan(w) else ("ok", "vast adres")


# ---------------------------------------------------------------- §4.3 Omada
def _ssids(model):
    """[(naam, {relatief pad: waarde})] van elke SSID onder wlans[…]/ssids[…]."""
    uit = {}
    for p in model.paden:
        if not p.startswith("wlans"):
            continue
        i = p.find("/ssids")
        if i < 0:
            continue
        rest = p[i + 1:]
        seg, _, rel = rest.partition("/")
        if seg != "ssids" and not seg.startswith("ssids["):
            continue
        uit.setdefault(p[:i + 1] + seg, {})[rel] = model.w(p)
    lijst = []
    for k, d in uit.items():
        seg = k.rsplit("/", 1)[-1]
        naam = seg[seg.find("=") + 1:seg.rfind("]")] if "=" in seg else (d.get("name") or d.get("ssidName") or d.get("ssid") or seg)
        lijst.append((naam, d))
    return lijst


def r_om_open(model, ctx):
    s = _ssids(model)
    if not s:
        return "nvt", "geen SSID's gelezen"
    open_, gast, bekend = [], [], 0
    for naam, d in s:
        sec = d.get("security")
        if sec is None:
            continue
        bekend += 1
        if sec.strip() == "0":
            (gast if aan(d.get("guestNetEnable")) else open_).append(naam)
    if not bekend:
        return "nvt", "veld 'security' niet gevonden (andere Omada-versie?)"
    if open_:
        return "fout", ("open wifi: " + ", ".join(open_[:5]) + ("; gastnet open: " + ", ".join(gast[:5]) if gast else ""))[:300]
    if gast:
        return "ok", ("gastnet open: " + ", ".join(gast[:5]))[:300]
    return "ok", "geen open wifi"


def r_om_wep(model, ctx):
    s = _ssids(model)
    if not s:
        return "nvt", "geen SSID's gelezen"
    wep, bekend = [], 0
    for naam, d in s:
        sec = d.get("security")
        if sec is None:
            continue
        bekend += 1
        if sec.strip() == "1":
            wep.append(naam)
    if not bekend:
        return "nvt", "veld 'security' niet gevonden (andere Omada-versie?)"
    return ("fout", ("WEP: " + ", ".join(wep[:5]))[:300]) if wep else ("ok", "geen WEP")


# ---------------------------------------------------------------- catalogus
class Regel:
    __slots__ = ("id", "soort", "ernst", "standaard", "titel", "uitleg", "check", "ctx", "eigen", "patroon", "moet")

    def __init__(self, id_, soort, ernst, standaard, titel, uitleg, check=None, ctx=False, eigen=False, patroon=None, moet=None):
        self.id, self.soort, self.ernst, self.standaard, self.titel, self.uitleg = id_, soort, ernst, standaard, titel, uitleg
        self.check, self.ctx, self.eigen, self.patroon, self.moet = check, ctx, eigen, patroon, moet

    def past(self, soort):
        return self.soort == soort or self.soort == "alle"


VAST = [
    Regel("opn-ssh-wan", "opnsense", "midden", True, "SSH van de firewall luistert niet op WAN",
          "SSH op de WAN-interface stelt het beheer van de firewall bloot aan het internet.", r_ssh_wan),
    Regel("opn-ssh-beheer", "opnsense", "midden", True, "SSH alleen op het beheer-VLAN",
          "SSH hoort alleen te luisteren op de interface van het beheernet (rol 'beheer' in VLAN-beleid of V5_CONFIG_BEHEER_IF).",
          r_ssh_beheer, ctx=True),
    Regel("opn-ssh-root", "opnsense", "midden", True, "Geen root-login via SSH",
          "Aanmelden als root via SSH maakt een geraden of gelekt wachtwoord meteen allesbepalend.", r_ssh_root),
    Regel("opn-ssh-wachtwoord", "opnsense", "laag", True, "SSH alleen met sleutels",
          "Met wachtwoorden kan SSH geraden worden; met sleutels niet.", r_ssh_wachtwoord),
    Regel("opn-gui-https", "opnsense", "hoog", True, "WebGUI via HTTPS",
          "Over HTTP gaan het beheerwachtwoord en de sessie leesbaar over het netwerk.", r_gui_https),
    Regel("opn-gui-beheer", "opnsense", "midden", True, "WebGUI alleen op het beheer-VLAN",
          "De beheerpagina van de firewall hoort alleen bereikbaar te zijn vanuit het beheernet.", r_gui_beheer, ctx=True),
    Regel("opn-onversleuteld", "opnsense", "hoog", True, "Geen telnet of FTP vanaf WAN",
          "Telnet en FTP sturen wachtwoorden onversleuteld; een doorverwijzing of WAN-regel naar poort 21 of 23 zet ze open voor het internet.",
          r_onversleuteld),
    Regel("opn-snmp-zwak", "opnsense", "hoog", True, "Geen standaard-SNMP-community",
          "Een standaardcommunity (public, private …) of een korte laat iedereen op het netwerk de firewall uitlezen.", r_snmp_zwak),
    Regel("opn-upnp-uit", "opnsense", "laag", True, "UPnP uit",
          "Met UPnP kan elk toestel op het LAN zelf poorten openzetten naar het internet.", r_upnp_uit),
    Regel("opn-syslog-extern", "opnsense", "laag", False, "Logs gaan ook naar een externe syslog",
          "Een externe syslog bewaart de logs ook als de firewall zelf gewist of overgenomen wordt.", r_syslog_extern),
    Regel("sw-lus", "switch", "midden", True, "Lusbeveiliging aan",
          "Zonder lusbeveiliging legt één verkeerd ingeplugde kabel het hele netwerk plat.", r_sw_lus),
    Regel("sw-beheer", "switch", "midden", True, "Beheeradres in het beheer-VLAN",
          "Het beheeradres van de switch hoort in het beheernet, niet tussen de gewone toestellen.", r_sw_beheer, ctx=True),
    Regel("sw-vlan1", "switch", "laag", False, "Geen toegangspoort in VLAN 1",
          "VLAN 1 is het standaard-VLAN; toestellen horen in een eigen VLAN (trunkpoorten met getagde VLAN's tellen niet mee).",
          r_sw_vlan1),
    Regel("sw-vast-ip", "switch", "laag", False, "Vast beheeradres (geen DHCP)",
          "Met DHCP kan het beheeradres van de switch veranderen.", r_sw_vast_ip),
    Regel("om-ssid-open", "omada", "hoog", True, "Geen open wifi",
          "Een open SSID (zonder wachtwoord) laat iedereen in de buurt op je netwerk; een open gastnet mag.", r_om_open),
    Regel("om-ssid-wep", "omada", "hoog", True, "Geen WEP",
          "WEP is in minuten te kraken.", r_om_wep),
]
VAST_IDS = {r.id: r for r in VAST}


def stand_leeg():
    return {"uit": [], "aan": [], "volgende": 1, "eigen": []}


def normaliseer(stand):
    s = stand if isinstance(stand, dict) else {}
    uit = stand_leeg()
    uit["uit"] = [str(x) for x in (s.get("uit") or []) if str(x) in VAST_IDS or str(x).startswith("eigen-")][:200]
    uit["aan"] = [str(x) for x in (s.get("aan") or []) if str(x) in VAST_IDS][:200]
    try:
        uit["volgende"] = max(1, int(s.get("volgende") or 1))
    except (TypeError, ValueError):
        uit["volgende"] = 1
    for e in (s.get("eigen") or [])[:MAX_EIGEN]:
        if isinstance(e, dict) and str(e.get("id", "")).startswith("eigen-"):
            uit["eigen"].append({k: e.get(k) for k in ("id", "soort", "titel", "patroon", "moet", "ernst")})
    return uit


def eigen_regel(e):
    moet = e.get("moet") if e.get("moet") in ("bevat", "bevat_niet") else "bevat"
    uitleg = ("Jouw regel: de configuratie moet dit bevatten." if moet == "bevat" else "Jouw regel: de configuratie mag dit niet bevatten.")
    return Regel(str(e["id"]), str(e.get("soort") or "alle"), str(e.get("ernst") or "midden"), True, str(e.get("titel") or e["id"])[:80],
                 uitleg, None, eigen=True, patroon=str(e.get("patroon") or ""), moet=moet)


def catalogus(stand):
    """[(Regel, aan)] voor de vaste en de eigen regels volgens meta conf_regels."""
    s = normaliseer(stand)
    uit = []
    for r in VAST:
        a = (r.standaard and r.id not in s["uit"]) or (not r.standaard and r.id in s["aan"])
        uit.append((r, a))
    for e in s["eigen"]:
        r = eigen_regel(e)
        uit.append((r, r.id not in s["uit"]))
    return uit


# ---------------------------------------------------------------- §4.4 eigen regels
def glob(tekst, patroon):
    """Volledige glob-vergelijking (* = willekeurig stuk, ? = één teken), iteratief met twee wijzers: hoogstens O(len·len)."""
    t = p = 0
    ster, mt = -1, 0
    nt, np_ = len(tekst), len(patroon)
    while t < nt:
        if p < np_ and patroon[p] == "*":              # eerst: een '*' in de tekst zelf is geen jokerteken
            ster, mt = p, t
            p += 1
        elif p < np_ and (patroon[p] == "?" or patroon[p] == tekst[t]):
            t += 1
            p += 1
        elif ster != -1:
            p = ster + 1
            mt += 1
            t = mt
        else:
            return False
    while p < np_ and patroon[p] == "*":
        p += 1
    return p == np_


def _samengevoegd(patroon):
    uit = []
    for ch in patroon:
        if ch == "*" and uit and uit[-1] == "*":
            continue
        uit.append(ch)
    return "".join(uit)


def _vergelijker(patroon):
    """patroon → fn(regel in kleine letters) → bool. Met * of ?: eerst de letterlijke stukken (elk moet als stuk tekst in de regel
    staan, anders kan de glob niet passen), pas dan de glob: dezelfde uitkomst, zonder de glob op bijna elke regel."""
    p = patroon.lower()
    if "*" not in p and "?" not in p:
        return lambda r: p in r
    stukken = [s for s in p.replace("?", "*").split("*") if s]
    g = _samengevoegd("*" + p + "*")
    return lambda r: all(s in r for s in stukken) and glob(r, g)


def treft(regel, patroon):
    """Komt het patroon ergens in de regel voor (hoofdletterongevoelig)? Zonder * of ?: gewoon een stuk tekst."""
    return _vergelijker(patroon)(regel.lower())


class TeTraag(Exception):
    pass


TE_TRAAG = "kon niet nagaan: te traag"


def r_eigen(regel, regels, tot, lager=None):
    """Een eigen regel op de regels van een versie. `lager`: dezelfde regels al in kleine letters (eigen_vooraf maakt die één keer)."""
    n, eerste = 0, None
    past = _vergelijker(regel.patroon)
    for i, r in enumerate(regels):
        if i % 500 == 0 and time.monotonic() > tot:
            raise TeTraag()
        if past(lager[i] if lager is not None else r.lower()):
            n += 1
            if eerste is None:
                eerste = splits(r)[0]
    pad = (eerste or "")[:150]
    if regel.moet == "bevat":
        return ("ok", f"{n} regel(s), eerste: {pad}") if n else ("fout", "geen enkele regel bevat het patroon")
    return ("fout", f"{n} regel(s), eerste: {pad}") if n else ("ok", "geen enkele regel bevat het patroon")


def eigen_vooraf(regels_aan, regels, eerst=()):
    """§4.5 jouw regels van een bron, vóór de transactie van evalueer (die houdt de schrijfvergrendeling van werk.db; een groot
    config.xml met veel globs zou ze seconden vasthouden): {regel-id: (res, detail)}, samen binnen EIGEN_TIJD_S. De regels in `eerst`
    (vorige keer 'te traag') komen eerst, zodat niet altijd dezelfde achteraan blijven; de versie één keer in kleine letters."""
    eigen = sorted((r for r in regels_aan if r.eigen), key=lambda r: r.id not in eerst)
    if not eigen:
        return {}
    lager = [r.lower() for r in regels]
    tot = time.monotonic() + EIGEN_TIJD_S
    uit = {}
    for r in eigen:
        try:
            uit[r.id] = r_eigen(r, regels, tot, lager)
        except TeTraag:
            uit[r.id] = (None, TE_TRAAG)
        except Exception as ex:
            uit[r.id] = (None, f"kon niet nagaan: {type(ex).__name__}")
    return uit


def valideer_eigen(e):
    """Een nieuwe eigen regel uit de API → dict (zonder id) of ValueError."""
    if not isinstance(e, dict):
        raise ValueError("eigen: verwacht een object")
    soort = str(e.get("soort") or "alle").strip()
    if soort not in SOORTEN + ("alle",):
        raise ValueError("soort: opnsense, switch, omada of alle")
    titel = " ".join(str(e.get("titel") or "").split())
    if not 3 <= len(titel) <= 80:
        raise ValueError("titel: 3 tot 80 tekens")
    patroon = str(e.get("patroon") or "")
    if "\n" in patroon or "\r" in patroon or not 1 <= len(patroon.strip()) <= 200:
        raise ValueError("patroon: 1 tot 200 tekens op één regel")
    moet = str(e.get("moet") or "bevat").strip()
    if moet not in ("bevat", "bevat_niet"):
        raise ValueError("moet: bevat of bevat_niet")
    ernst = str(e.get("ernst") or "midden").strip()
    if ernst not in ERNST:
        raise ValueError("ernst: laag, midden of hoog")
    vreemd = [k for k in e if k not in ("soort", "titel", "patroon", "moet", "ernst")]
    if vreemd:
        raise ValueError(f"onbekend veld: {str(vreemd[0])[:30]}")
    return {"soort": soort, "titel": titel, "patroon": patroon.strip(), "moet": moet, "ernst": ernst}


# ---------------------------------------------------------------- §4.5 evaluatie
def _gebeurtenis(c, t, bron, soort, ernst, tekst, versie=None):
    c.execute("INSERT INTO conf_gebeurtenis(ts, bron, soort, ernst, tekst, versie) VALUES(?,?,?,?,?,?)",
              (int(t), bron, soort, ernst, str(tekst)[:300], versie))


def _klasse(ok):
    return "fout" if ok == 0 else "ok"


def uitkomst(res):
    return {"ok": 1, "fout": 0}.get(res)


def evalueer(c, bron, versie_id, model, ctx, ctx_ok, t, regels_aan, regels=None, baseline=False, stil=False, weer=None, bronsoort=None,
             scope_nieuw=False, bepaald=None, eigen_uit=None):
    """§4.5 (in een open transactie van de taak): de stand van elke regel die aan staat en bij de soort van de bron past. `regels_aan`:
    [Regel]. `weer`: {regel: {ts, gemeld}} — wat een regel had toen hij de laatste 24 u van fout naar ok ging (wordt bijgewerkt).
    baseline: eerste evaluatie van de bron (een overtreding wordt 'stil', gemeld 2). stil: niet te melden (V5_CONFIG_MELD uit of geen
    kanaal). bepaald: de set regels die op deze bron al eens ok of fout gaven (wordt bijgewerkt); scope_nieuw: de versie verbreedde
    de vorm (een deel dat eerder niet gelezen werd, is er) — de eerste overtreding van een regel die nog nooit bepaald was, is dan
    wat de baseline al gezien zou hebben: stil (gemeld 2). eigen_uit: {regel-id: (res, detail)} van eigen_vooraf (jouw regels, buiten
    de transactie berekend). Geeft tellers {'fout', 'ok', 'nvt', 'onbekend', 'gewijzigd'}."""
    weer = weer if weer is not None else {}
    vooraf = set(bepaald) if bepaald is not None else None
    tel = {"fout": 0, "ok": 0, "nvt": 0, "onbekend": 0, "gewijzigd": 0}
    tot = time.monotonic() + EIGEN_TIJD_S
    for r in regels_aan:
        oud = c.execute("SELECT * FROM conf_regel_stand WHERE bron=? AND regel=?", (bron, r.id)).fetchone()
        oud = dict(oud) if oud else None
        res, detail = None, ""
        if r.ctx and not ctx_ok:
            detail = "kon niet nagaan: context"
        else:
            try:
                if r.eigen and eigen_uit is not None and r.id in eigen_uit:
                    res, detail = eigen_uit[r.id]
                elif r.eigen:
                    res, detail = r_eigen(r, regels if regels is not None else [f"{p} = {model.w(p)}" for p in model.paden], tot)
                else:
                    res, detail = r.check(model, ctx)
            except TeTraag:
                res, detail = None, TE_TRAAG
            except Exception as ex:
                res, detail = None, f"kon niet nagaan: {type(ex).__name__}"
        if res is None:
            tel["onbekend"] += 1
            if oud:
                c.execute("UPDATE conf_regel_stand SET detail=?, ts=? WHERE bron=? AND regel=?", (detail[:300], t, bron, r.id))
            else:
                c.execute("INSERT INTO conf_regel_stand(bron, regel, ts, ok, versie, detail, sinds, gemeld) VALUES(?,?,?,NULL,?,?,?,1)",
                          (bron, r.id, t, versie_id, detail[:300], t))
            continue
        ok = uitkomst(res)
        tel[res] += 1
        if ok is not None and bepaald is not None:
            bepaald.add(r.id)
        detail = str(detail or "")[:300]
        if oud is None:
            gemeld = 1
            if ok == 0:
                gemeld = 2 if (baseline or stil) else 0
                _gebeurtenis(c, t, bron, "regel_fout", r.ernst, f"regel geschonden: {r.titel}", versie_id)
                tel["gewijzigd"] += 1
            c.execute("INSERT INTO conf_regel_stand(bron, regel, ts, ok, versie, detail, sinds, gemeld) VALUES(?,?,?,?,?,?,?,?)",
                      (bron, r.id, t, ok, versie_id, detail, t, gemeld))
            continue
        gemeld, sinds = oud["gemeld"] if oud["gemeld"] is not None else 1, oud["sinds"] or t
        if _klasse(oud["ok"]) != _klasse(ok):
            sinds = t
            tel["gewijzigd"] += 1
            if ok == 0:
                w = weer.get(r.id)
                if isinstance(w, dict) and t - int(w.get("ts") or 0) <= WEER_S:
                    # binnen 24 u opnieuw geschonden (ook fout → nvt → fout): niet twee keer dezelfde overtreding melden
                    wg = w.get("gemeld")
                    if gemeld == 3:                            # 'opgelost' was nog niet verstuurd: alsof er niets gebeurde
                        gemeld = 1
                    elif wg == 2:                              # was stil (eerste evaluatie, of melden uit): blijft stil
                        gemeld = 2
                    else:                                      # nog niet gemeld, of 'opgelost' was al verstuurd: (opnieuw) melden
                        gemeld = 2 if stil else 0
                    _gebeurtenis(c, t, bron, "regel_weer", r.ernst, f"regel weer geschonden: {r.titel}", versie_id)
                else:
                    # pas zichtbaar door een verbrede vorm en nooit eerder bepaald: was er al (een gat in de baseline), stil
                    nooit = scope_nieuw and vooraf is not None and r.id not in vooraf
                    gemeld = 2 if (stil or nooit) else 0
                    _gebeurtenis(c, t, bron, "regel_fout", r.ernst, f"regel geschonden: {r.titel}", versie_id)
                weer.pop(r.id, None)
            else:
                weer[r.id] = {"ts": t, "gemeld": gemeld}
                gemeld = {1: 3, 0: 1, 2: 1, 3: 3}.get(gemeld, 1)
                _gebeurtenis(c, t, bron, "regel_ok", "info", f"regel weer in orde: {r.titel}", versie_id)
        elif oud["ok"] != ok:
            sinds = oud["sinds"] or t                          # ok ↔ nvt: geen gebeurtenis
        c.execute("UPDATE conf_regel_stand SET ts=?, ok=?, versie=?, detail=?, sinds=?, gemeld=? WHERE bron=? AND regel=?",
                  (t, ok, versie_id, detail, sinds, gemeld, bron, r.id))
    for k in [k for k, w in weer.items() if not isinstance(w, dict) or t - int(w.get("ts") or 0) > WEER_S]:
        weer.pop(k, None)
    return tel
