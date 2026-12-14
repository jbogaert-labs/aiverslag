# kern/netwerk/easysmart.py — TP-Link Easy Smart-switches (TL-SG116E, TL-SG1016PE, TL-SG108E …) ALLEEN LEZEN via hun webinterface.
# Deze switches hebben geen SNMP, LLDP, syslog of MAC-tabel; wel per poort link/snelheid, goede/foute pakketten in en uit, VLAN
# (802.1Q + PVID), lusbeveiliging en (PoE-modellen) vermogen, stroom, spanning, PD-klasse en status per poort.
# Werkwijze per beurt: inloggen (POST /logon.cgi), de pagina's lezen (*Rpm.htm: een <script> met `var …`-declaraties, zie jsvars),
# en ALTIJD meteen weer uitloggen (/Logout.htm): de switch laat maar een paar sessies toe en jij moet er zelf nog in kunnen.
# Veiligheid: alleen privé-adressen (HTTP zonder TLS — het wachtwoord gaat onversleuteld over het LAN), geen proxy uit de omgeving,
# het wachtwoord komt nooit in een foutmelding of log; een geweigerde login stopt verdere pogingen (breaker in __init__),
# want herhaald fout inloggen blokkeert het beheeraccount. Een HTTP-statuscode zegt niets over de login: zonder sessie geeft elke
# pagina 200 + de loginpagina; we kijken dus naar de inhoud.
import re
import time
import ipaddress

from . import jsvars

SNELHEID = {0: None, 1: "auto", 2: "10M half", 3: "10M", 4: "100M half", 5: "100M", 6: "1G"}
MBIT = {2: 10, 3: 10, 4: 100, 5: 100, 6: 1000}
POE_STATUS = {0: "uit", 1: "start", 2: "aan", 3: "overbelast", 4: "kortsluiting", 5: "niet-standaard toestel", 6: "spanning te hoog",
              7: "spanning te laag", 8: "hardwarefout", 9: "te warm"}
POE_FOUT = {3, 4, 6, 7, 8, 9}
PD_KLASSE = {40: "1", 70: "2", 154: "3", 300: "4", 330: "0"}
POE_PRIO = {0: "hoog", 1: "midden", 2: "laag"}
LOGIN_FOUT = {1: "gebruikersnaam of wachtwoord fout", 2: "deze gebruiker mag niet inloggen", 3: "maximum aantal ingelogde gebruikers bereikt",
              4: "sessietabel van de switch is vol", 5: "sessie verlopen",
              6: "de switch staat in fabrieksmodus: stel eerst zelf een nieuw wachtwoord in via de webinterface"}
VERSLEUTELD = ("encryptType", "cryp_new", "plain_password", "g_tid", "securityEncode")
PAGINAS = {"info": "/SystemInfoRpm.htm", "poorten": "/PortSettingRpm.htm", "stats": "/PortStatisticsRpm.htm", "vlan": "/Vlan8021QRpm.htm",
           "pvid": "/Vlan8021QPvidRpm.htm", "lus": "/LoopPreventionRpm.htm", "poe": "/PoeConfigRpm.htm"}
NODIG = ("info", "poorten", "stats")
UA = "AI-verslag/45 (alleen lezen)"
# ext56 (Configuratiebeheer): extra instellingenpagina's, in dezelfde sessie gelezen ná de basispagina's. Welke pagina's en welke
# variabelen staat in kern.configuratie.bronnen.CONFIG_PAGINAS; hier alleen de veiligheid en de tijdslimiet. Alleen gewone
# *Rpm.htm-leespagina's: nooit een .cgi (die doen iets), nooit het gebruikersbeheer (UserAccountRpm.htm) of de back-up.
EXTRA_PAD = re.compile(r"/[A-Za-z0-9_]{1,60}Rpm\.htm")              # fullmatch: ook geen \n erachter
EXTRA_VERBODEN = ("user", "account", "passw", "reboot", "reset", "backup", "restore", "upgrade", "firmware", "factory", "logout", "cable",
                  "diag")
EXTRA_MARGE_S = 5                     # een extra pagina alleen zolang er meer dan timeout + 5 s van de beurt over is
EXTRA_MAX = 20
# De kandidaten van ontwerp ext56 §5 [te verifiëren], alleen voor 'python -m kern.netwerk probe' als kern.configuratie er niet is
PROBE_CONFIG = {"ip": "/IpSettingRpm.htm", "igmp": "/IgmpSnoopingRpm.htm", "lag": "/PortTrunkRpm.htm", "spiegel": "/PortMirrorRpm.htm",
                "qos": "/QosBasicRpm.htm", "bandbreedte": "/QosBandWidthControlRpm.htm", "storm": "/QosStormControlRpm.htm",
                "mtu_vlan": "/VlanMtuRpm.htm", "poort_vlan": "/VlanPortBasicRpm.htm"}


class SwitchFout(Exception):
    soort = "fout"


class AuthFout(SwitchFout):
    soort = "login"


class BezetFout(SwitchFout):
    soort = "bezet"


class NietOndersteund(SwitchFout):
    soort = "niet_ondersteund"


class ProtocolFout(SwitchFout):
    soort = "protocol"


class NetFout(SwitchFout):
    soort = "netwerk"


# Alleen echte LAN-reeksen. ipaddress.is_private telt ook 6to4 (2002::/16), Teredo (2001::/32) en NAT64 mee: die worden naar
# publieke IPv4 vertaald, dus met een tikfout in V5_SWITCHES zou het wachtwoord in klare HTTP over internet gaan.
LAN = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8",
                                              "fc00::/7", "fe80::/10", "::1/128"))


def adres_ok(host):
    """Alleen een privé LAN-adres (RFC 1918, ULA, link-local of loopback): HTTP zonder TLS mag nooit over internet."""
    try:
        a = ipaddress.ip_address(str(host).strip("[]"))
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return any(a in n for n in LAN if n.version == a.version)


def is_login(html, v=None):
    """De loginpagina van een Easy Smart-switch: de var logonInfo, of een formulier dat naar /logon.cgi post (lineair gezocht)."""
    try:
        v = jsvars.lees(html, alleen_eerste=True) if v is None else v
    except jsvars.Fout:
        v = {}
    if isinstance(v.get("logonInfo"), list):
        return True
    try:
        return any(re.search(r"(?i)\baction\s*=\s*[\"']?/logon\.cgi", a[:2000]) for a, _ in jsvars.tags(html or "", "form", inhoud=False))
    except jsvars.Fout:
        return False


def versleuteld(html):
    """Firmware die het wachtwoord in de browser versleutelt (script-token of extern script)."""
    try:
        t = jsvars.tags(html or "", "script")
    except jsvars.Fout:
        return False
    srcs = [m.group(1) for a, _ in t for m in [re.search(r"(?i)\bsrc\s*=\s*[\"']?([^\"' >]+)", a[:2000])] if m]
    blob = " ".join(x for _, x in t) + " " + " ".join(srcs)
    return any(m in blob for m in VERSLEUTELD)


# ---------------------------------------------------------------- ontleden (puur, getest met nagebootste pagina's)
def _ints(x, naam, n):
    if not isinstance(x, list) or len(x) < n:
        raise ProtocolFout(f"{naam} ontbreekt of is te kort ({len(x) if isinstance(x, list) else 'geen lijst'} < {n})")
    uit = []
    for i, w in enumerate(x[:max(n, len(x))]):
        if isinstance(w, bool) or not isinstance(w, int):
            raise ProtocolFout(f"{naam}[{i}] is geen geheel getal")
        uit.append(w)
    return uit


def _een(info, k):
    w = info.get(k)
    if isinstance(w, list) and w and isinstance(w[0], str):
        return w[0].strip()[:120]
    return w.strip()[:120] if isinstance(w, str) else None


def ontleed_info(v):
    info = v.get("info_ds")
    if not isinstance(info, dict):
        raise ProtocolFout("info_ds ontbreekt")
    hw = _een(info, "hardwareStr")
    return {"naam": _een(info, "descriStr"), "mac": (_een(info, "macStr") or "").lower().replace("-", ":") or None, "ip": _een(info, "ipStr"),
            "masker": _een(info, "netmaskStr"), "gateway": _een(info, "gatewayStr"), "firmware": _een(info, "firmwareStr"), "hardware": hw,
            "model": hw.split(" ")[0] if hw else None}


def ontleed_poorten(v):
    n = jsvars.telling(v, "max_port_num")
    a = v.get("all_info")
    if not isinstance(a, dict):
        raise ProtocolFout("all_info ontbreekt (Port Setting)")
    st = _ints(a.get("state"), "state", n)
    act = _ints(a.get("spd_act"), "spd_act", n)
    cfg = _ints(a.get("spd_cfg"), "spd_cfg", n) if "spd_cfg" in a else [1] * n
    fc = _ints(a.get("fc_act"), "fc_act", n) if "fc_act" in a else [0] * n
    lag = _ints(a.get("trunk_info"), "trunk_info", n) if "trunk_info" in a else [0] * n
    try:                                      # ext56: de INGESTELDE flow control (fc is de actuele); alleen voor de configuratie,
        fcc = _ints(a.get("fc_cfg"), "fc_cfg", n) if "fc_cfg" in a else None    # dus een rare waarde breekt de leesbeurt nooit
    except ProtocolFout:
        fcc = None
    uit = [{"nr": i + 1, "aan": st[i] == 1, "link": act[i] != 0, "snelheid": SNELHEID.get(act[i], f"code {act[i]}"), "mbit": MBIT.get(act[i]),
            "half": act[i] in (2, 4), "cfg": SNELHEID.get(cfg[i], f"code {cfg[i]}"), "fc": bool(fc[i]), "lag": lag[i] or None} for i in range(n)]
    if fcc is not None:
        for i, p in enumerate(uit):
            p["fc_cfg"] = bool(fcc[i])
    return uit


def ontleed_stats(v):
    n = jsvars.telling(v, "max_port_num")
    a = v.get("all_info")
    if not isinstance(a, dict):
        raise ProtocolFout("all_info ontbreekt (Port Statistics)")
    p = _ints(a.get("pkts"), "pkts", n * 4)
    link = _ints(a.get("link_status"), "link_status", n) if "link_status" in a else None
    uit = []
    for i in range(n):
        b = i * 4
        if min(p[b:b + 4]) < 0:
            raise ProtocolFout(f"negatieve teller op poort {i + 1}")
        uit.append({"nr": i + 1, "tx_goed": p[b], "tx_fout": p[b + 1], "rx_goed": p[b + 2], "rx_fout": p[b + 3],
                    "link": (link[i] != 0) if link else None})
    return uit


def _poorten_uit_masker(m, n):
    return [p for p in range(1, n + 1) if m & (1 << (p - 1))]


def ontleed_vlan(v):
    ds = v.get("qvlan_ds")
    if not isinstance(ds, dict):
        raise ProtocolFout("qvlan_ds ontbreekt (802.1Q VLAN)")
    n = jsvars.telling(ds, "portNum", 16)
    cnt = jsvars.telling(ds, "count", 0)
    vids, namen = ds.get("vids") or [], ds.get("names") or []
    tag = _ints(ds.get("tagMbrs") or [], "tagMbrs", cnt)
    untag = _ints(ds.get("untagMbrs") or [], "untagMbrs", cnt)
    if len(vids) < cnt:
        raise ProtocolFout("vids te kort")
    vl = []
    for i in range(cnt):
        vid = vids[i]
        if isinstance(vid, bool) or not isinstance(vid, int) or not 1 <= vid <= 4094:
            raise ProtocolFout(f"ongeldige VLAN-id {vid!r}")
        vl.append({"vid": vid, "naam": str(namen[i])[:40] if i < len(namen) else "", "tagged": _poorten_uit_masker(tag[i], n),
                   "untagged": _poorten_uit_masker(untag[i], n)})
    return {"aan": ds.get("state") == 1, "poorten": n, "vlans": vl}


def ontleed_pvid(v):
    ds = v.get("pvid_ds")
    if not isinstance(ds, dict):
        raise ProtocolFout("pvid_ds ontbreekt")
    n = jsvars.telling(ds, "portNum", 16)
    pv = _ints(ds.get("pvids"), "pvids", n)
    return {i + 1: pv[i] for i in range(n)}


def ontleed_lus(v):
    """Lusbeveiliging aan/uit. De naam van de variabele verschilt per firmware: elke gehele var waarvan de naam met lp of loop begint."""
    for k, w in v.items():
        if re.match(r"(?i)^(lp|loop)", k) and isinstance(w, int) and not isinstance(w, bool):
            return {"aan": w == 1, "var": k}
        if re.match(r"(?i)^(lp|loop)", k) and isinstance(w, dict):
            for k2, w2 in w.items():
                if re.search(r"(?i)(en|state|status)$", k2) and isinstance(w2, int) and not isinstance(w2, bool):
                    return {"aan": w2 == 1, "var": f"{k}.{k2}"}
    return {"aan": None, "var": None}


def ontleed_poe(v):
    n = jsvars.telling(v, "poe_port_num")
    cfg = v.get("portConfig")
    if not isinstance(cfg, dict):
        raise ProtocolFout("portConfig ontbreekt (PoE)")
    st, pr = _ints(cfg.get("state"), "state", n), _ints(cfg.get("priority"), "priority", n)
    lim, w = _ints(cfg.get("powerlimit"), "powerlimit", n), _ints(cfg.get("power"), "power", n)
    ma, vo = _ints(cfg.get("current"), "current", n), _ints(cfg.get("voltage"), "voltage", n)
    kl, ps = _ints(cfg.get("pdclass"), "pdclass", n), _ints(cfg.get("powerstatus"), "powerstatus", n)
    poorten = []
    for i in range(n):
        if min(w[i], ma[i], vo[i], lim[i]) < 0:
            raise ProtocolFout(f"negatieve PoE-waarde op poort {i + 1}")
        poorten.append({"nr": i + 1, "aan": st[i] == 1, "prio": POE_PRIO.get(pr[i], str(pr[i])), "limiet_w": None if lim[i] == 330 else lim[i] / 10,
                        "w": w[i] / 10, "ma": ma[i], "v": vo[i] / 10, "klasse": PD_KLASSE.get(kl[i]), "status": POE_STATUS.get(ps[i], f"code {ps[i]}"),
                        "fout": ps[i] in POE_FOUT})
    g = v.get("globalConfig") if isinstance(v.get("globalConfig"), dict) else {}

    def _w(k):
        x = g.get(k)
        return x / 10 if isinstance(x, int) and not isinstance(x, bool) and x >= 0 else None
    budget = {"limiet_w": _w("system_power_limit"), "verbruik_w": _w("system_power_consumption"), "rest_w": _w("system_power_remain")}
    if budget["verbruik_w"] is None:
        budget["verbruik_w"] = round(sum(p["w"] for p in poorten), 1)
    return {"poorten": poorten, "budget": budget}


# ---------------------------------------------------------------- ext56: extra configuratiepagina's (puur)
_NAAM = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,63}")                 # fullmatch
_SPEC_PAD = ("pad", "path")
_SPEC_VARS = ("vars", "velden", "variabelen", "toegestaan", "allow")
_SPEC_NODIG = ("nodig", "verplicht", "required")


def extra_pad_ok(pad):
    """Mag dit pad als extra pagina gelezen worden? Alleen een gewone *Rpm.htm-leespagina; niets dat iets doet (.cgi), niets met
    gebruikers of wachtwoorden, geen herstart, reset, back-up of firmware."""
    p = str(pad or "")
    return bool(EXTRA_PAD.fullmatch(p)) and not any(w in p.lower() for w in EXTRA_VERBODEN)


def config_paginas():
    """kern.configuratie.bronnen.CONFIG_PAGINAS (ext56) als dat pakket er is en laadt, anders {}. Nooit een fout: zonder ext56 (of met
    een kapotte versie) leest de switch precies wat hij vroeger las."""
    try:
        from ..configuratie import bronnen
        p = getattr(bronnen, "CONFIG_PAGINAS", None)
        return dict(p) if isinstance(p, dict) else {}
    except Exception:
        return {}


def _paren(x, uit):
    """Toegelaten variabelen → [(var, veld | None)] in volgorde (None = de hele var). Aanvaardt 'ip_ds.state', 'trunk_conf', een lijst
    daarvan, ('ip_ds', ('state', 'vlan')) en {'ip_ds': ['state', 'vlan'], 'trunk_conf': None}."""
    if isinstance(x, str):
        var, _, veld = x.strip().partition(".")
        if _NAAM.fullmatch(var):
            uit.append((var, veld if veld and veld != "*" else None))
        return uit
    if isinstance(x, dict):
        for var, velden in x.items():
            if not (isinstance(var, str) and _NAAM.fullmatch(var)):
                continue
            if velden is None or velden is True or velden == "*":
                uit.append((var, None))
            elif isinstance(velden, str):
                uit.append((var, velden))
            elif isinstance(velden, (list, tuple, set, frozenset)):
                for v in (velden if isinstance(velden, (list, tuple)) else sorted(velden, key=str)):
                    if isinstance(v, str) and v:
                        uit.append((var, None if v == "*" else v))
        return uit
    if isinstance(x, (list, tuple, set, frozenset)):
        items = list(x) if isinstance(x, (list, tuple)) else sorted(x, key=str)
        i = 0
        while i < len(items):
            a, b = items[i], items[i + 1] if i + 1 < len(items) else None
            if isinstance(a, str) and "." not in a and isinstance(b, (list, tuple, set, frozenset)) and b \
                    and all(isinstance(y, str) and "." not in y for y in b):
                _paren({a: b}, uit)                     # ('ip_ds', ('state', 'vlan')): de velden van ip_ds
                i += 2
                continue
            _paren(a, uit)
            i += 1
    return uit


def pagina_spec(sleutel, waarde=None, paginas=None):
    """(pad, [(var, veld)], verplicht) van een extra pagina, of None (onbekend, of geen veilige leespagina). `waarde` is het pad zoals
    kern.configuratie.switch_extra het geeft (de toegelaten variabelen komen dan uit CONFIG_PAGINAS[sleutel]) of een spec:
    (pad, vars…), {pad, vars, nodig}. De eerste toegelaten variabele is de verplichte, tenzij 'nodig' iets anders zegt."""
    pad, w, rest, nodig = None, waarde, None, None
    if w is None or isinstance(w, str):
        pad, w = w, (config_paginas() if paginas is None else paginas).get(sleutel)
    if isinstance(w, dict):
        if any(k in w for k in _SPEC_PAD + _SPEC_VARS + _SPEC_NODIG):
            pad = pad or next((w[k] for k in _SPEC_PAD if w.get(k)), None)
            rest = next((w[k] for k in _SPEC_VARS if k in w), None)
            nodig = next((w[k] for k in _SPEC_NODIG if w.get(k)), None)
        else:
            rest = w
    elif isinstance(w, (list, tuple)) and w:
        if isinstance(w[0], str) and w[0].startswith("/"):
            pad, rest = pad or w[0], tuple(w[1:])
        else:
            rest = w
    paren = []
    for p in _paren(rest, []) if rest is not None else []:
        if p not in paren:
            paren.append(p)
    if not (isinstance(pad, str) and extra_pad_ok(pad)) or not paren:
        return None
    verplicht = (_paren(nodig, []) if nodig else [])[:1]
    return pad, paren, verplicht[0] if verplicht else paren[0]


def extra_heeft(v, paar):
    var, veld = paar
    return isinstance(v, dict) and var in v and (veld is None or (isinstance(v[var], dict) and veld in v[var]))


def extra_filter(v, paren):
    """Alleen de toegelaten variabelen van een pagina: {var: waarde}; met velden {var: {veld: waarde}}. Al de rest (groepstabellen,
    MAC-adressen, onbekende variabelen) valt weg vóór iemand het ziet."""
    heel = {var for var, veld in paren if veld is None}
    uit = {}
    for var, veld in paren:
        if var not in v:
            continue
        if var in heel:
            uit[var] = v[var]
        elif isinstance(v[var], dict) and veld in v[var]:
            uit.setdefault(var, {})[veld] = v[var][veld]
    return uit


def _namen(v):
    """Alleen de NAMEN van de variabelen (en van de velden van een object), voor probe: nooit een waarde."""
    uit = []
    for k, w in list((v or {}).items())[:60]:
        if not _NAAM.fullmatch(str(k)):
            continue
        uit.append(k)
        if isinstance(w, dict):
            uit += [f"{k}.{k2}" for k2 in list(w)[:40] if _NAAM.fullmatch(str(k2))]
    return uit[:300]


# ---------------------------------------------------------------- de switch
class Switch:
    def __init__(self, naam, host, poort=80, gebruiker="admin", wachtwoord="", timeout=8.0, max_s=60.0):
        self.naam, self.host, self.poort = naam, str(host), int(poort or 80)
        self.gebruiker, self._ww, self.timeout = gebruiker or "admin", wachtwoord or "", float(timeout)
        self.max_s = max(float(max_s), self.timeout)            # één totale tijdslimiet per beurt (timeout geldt per socketoperatie)
        h = f"[{self.host}]" if ":" in self.host else self.host
        self.base = f"http://{h}" + ("" if self.poort == 80 else f":{self.poort}")
        self.oproepen = 0
        self._tot = None
        self._post = False                                       # de login-POST is verstuurd: er kan een sessie bestaan → uitloggen

    def __repr__(self):
        return f"Switch({self.naam!r}, {self.host!r})"

    def _sessie(self):
        import requests
        s = requests.Session()
        s.trust_env = False                       # nooit via een proxy uit de omgeving: de switch staat op het LAN
        s.headers.update({"User-Agent": UA, "Accept": "text/html,*/*"})
        return s

    def _start(self):
        self._tot, self._post = time.monotonic() + self.max_s, False

    def _lees_body(self, r, pad):
        """Het antwoord in stukken, met de totale tijdslimiet: een switch (of iets anders op dat adres) die byte per byte druppelt,
        houdt de werker anders onbeperkt bezig — de timeout van requests geldt per socketoperatie."""
        delen, n = [], 0
        lees = getattr(r.raw, "read1", None) or r.raw.read
        while True:
            if self._tot is not None and time.monotonic() > self._tot:
                raise NetFout(f"{self.naam}: de switch antwoordt te traag (beurt > {self.max_s:g} s)")
            b = lees(65536, decode_content=True)
            if not b:
                return b"".join(delen)
            delen.append(b)
            n += len(b)
            if n > jsvars.MAX_BYTES:
                raise ProtocolFout(f"{pad}: antwoord te groot")

    def _vraag(self, s, methode, pad, data=None):
        import codecs
        import requests
        if not adres_ok(self.host):
            raise NetFout(f"{self.host} is geen privé-adres: HTTP zonder TLS alleen op het LAN")
        if self._tot is not None and time.monotonic() > self._tot:
            raise NetFout(f"{self.naam}: de switch antwoordt te traag (beurt > {self.max_s:g} s)")
        self.oproepen += 1
        r = None
        try:
            r = s.request(methode, self.base + pad, data=data, headers={"Referer": self.base + "/"}, timeout=self.timeout,
                          allow_redirects=False, stream=True)
            body = self._lees_body(r, pad)
        except SwitchFout:
            raise
        except requests.exceptions.Timeout:
            raise NetFout(f"{self.naam}: geen antwoord binnen {self.timeout:g} s")
        except Exception as ex:                       # requests, urllib3 (ReadTimeoutError, ProtocolError …), sockets: allemaal netwerk
            raise NetFout(f"{self.naam}: niet bereikbaar of verbinding verbroken ({type(ex).__name__})")
        finally:
            if r is not None:
                r.close()
        enc = r.encoding or "utf-8"
        try:
            codecs.lookup(enc)
        except LookupError:
            enc = "utf-8"
        return r.status_code, body.decode(enc, "replace") if body else ""

    def _startpagina(self, s):
        code, html = self._vraag(s, "GET", "/")
        if code >= 400:
            raise ProtocolFout(f"startpagina: HTTP {code}")
        try:
            v0 = jsvars.lees(html, alleen_eerste=True)
        except jsvars.Fout:
            v0 = {}
        return html, v0

    def login(self, s):
        html, v0 = self._startpagina(s)
        if versleuteld(html):
            raise NietOndersteund("deze firmware versleutelt het wachtwoord in de browser (nieuwere variant): nog niet ondersteund")
        if not is_login(html, v0):
            # een sessie van dit adres staat nog open (de switch bindt sessies aan het IP): eerst uitloggen, dan opnieuw kijken
            self.uitloggen(s)
            html, v0 = self._startpagina(s)
        if not is_login(html, v0):
            # het wachtwoord gaat in klare HTTP: alleen naar een pagina die echt de Easy Smart-login is (niet naar eender wat
            # dat dit IP-adres kreeg)
            raise ProtocolFout("op dit adres staat geen Easy Smart-loginpagina: wachtwoord NIET verstuurd (klopt het IP in V5_SWITCHES?)")
        i0 = v0.get("logonInfo")
        if isinstance(i0, list) and i0 and i0[0] == 6:
            raise NietOndersteund(LOGIN_FOUT[6])
        self._post = True
        code, html = self._vraag(s, "POST", "/logon.cgi", {"username": self.gebruiker, "password": self._ww, "cpassword": "", "logon": "Login"})
        try:
            v = jsvars.lees(html, alleen_eerste=True)
        except jsvars.Fout:
            v = {}
        info = v.get("logonInfo")
        fout = info[0] if isinstance(info, list) and info and isinstance(info[0], int) and not isinstance(info[0], bool) else 0
        if fout in (1, 2):
            raise AuthFout(LOGIN_FOUT[fout])
        if fout in (3, 4):
            raise BezetFout(LOGIN_FOUT[fout])
        if fout:
            raise ProtocolFout(LOGIN_FOUT.get(fout, f"login geweigerd (code {fout})"))
        if code >= 400:
            raise ProtocolFout(f"login: HTTP {code}")

    def uitloggen(self, s):
        """Altijd proberen, ook na een fout of als de tijd op is (eigen korte termijn); faalt nooit."""
        tot, self._tot = self._tot, time.monotonic() + self.timeout
        try:
            self._vraag(s, "GET", "/Logout.htm")
            return True
        except Exception:
            return False
        finally:
            self._tot = tot

    def _pagina(self, s, sleutel):
        return self._pagina_r(s, sleutel)[0]

    def _pagina_r(self, s, sleutel):
        """(variabelen, None) of — voor een optionele pagina — (None, reden): '404' (de pagina bestaat niet op deze switch: de sectie
        ontbreekt echt), 'sessie' (de loginpagina kwam terug) of 'fout' (een andere HTTP-fout). ext56 houdt die twee laatste uit
        elkaar, want dan neemt de configuratieversie de vorige stand van die sectie over in plaats van ze te schrappen."""
        code, html = self._vraag(s, "GET", PAGINAS[sleutel])
        if code >= 400:
            if sleutel in NODIG:
                raise ProtocolFout(f"{PAGINAS[sleutel]}: HTTP {code}")
            return None, "404" if code in (404, 410) else "fout"
        try:
            v = jsvars.lees(html)
        except jsvars.Fout as ex:
            raise ProtocolFout(f"{PAGINAS[sleutel]}: {ex}")
        if is_login(html, v):
            if sleutel in NODIG:
                raise BezetFout("de switch aanvaardde de sessie niet (iemand anders ingelogd vanaf dit adres, of de sessie verliep)")
            return None, "sessie"
        return v, None

    def lees(self, extra=None):
        """Eén volledige leesbeurt. Geeft een momentopname (dict); werpt SwitchFout. Logt altijd uit.
        extra (ext56) = {sleutel: pad} van extra configuratiepagina's (of {sleutel: spec}, zie pagina_spec): gelezen ná de
        basispagina's, in dezelfde sessie, en alleen zolang de tijd het toelaat. Ze kunnen de leesbeurt nooit laten mislukken en raken
        'ontbreekt' en 'fouten' niet (die gaan naar de status en het Stappenplan): zie _lees_extra."""
        t0 = time.time()
        self._start()
        s = self._sessie()
        uit = {"naam": self.naam, "host": self.host, "ts": int(time.time()), "ontbreekt": [], "fouten": {}, "pagina_reden": {},
               "extra": {}, "extra_ontbreekt": {}, "extra_klaar": False}
        try:
            self.login(s)
            ruw = {}
            for k in PAGINAS:
                reden = None
                try:
                    ruw[k], reden = self._pagina_r(s, k)
                except ProtocolFout as ex:
                    if k in NODIG:
                        raise
                    uit["fouten"][k] = str(ex)[:200]
                    ruw[k], reden = None, "fout"
                if ruw[k] is None and k not in NODIG:
                    uit["ontbreekt"].append(k)
                    uit["pagina_reden"][k] = reden or "fout"
            uit["info"] = ontleed_info(ruw["info"])
            poorten = ontleed_poorten(ruw["poorten"])
            stats = {x["nr"]: x for x in ontleed_stats(ruw["stats"])}
            for p in poorten:
                st = stats.get(p["nr"]) or {}
                p.update({k: st.get(k) for k in ("tx_goed", "tx_fout", "rx_goed", "rx_fout")})
            for k, fn in (("vlan", ontleed_vlan), ("pvid", ontleed_pvid), ("lus", ontleed_lus), ("poe", ontleed_poe)):
                if ruw.get(k) is not None:
                    try:
                        uit[k] = fn(ruw[k])
                    except (ProtocolFout, jsvars.Fout) as ex:
                        uit["fouten"][k] = str(ex)[:200]
                        uit["pagina_reden"][k] = "fout"
            pv = uit.get("pvid") or {}
            for p in poorten:
                p["pvid"] = pv.get(p["nr"])
            poe = {x["nr"]: x for x in (uit.get("poe") or {}).get("poorten", [])}
            for p in poorten:
                if p["nr"] in poe:
                    p["poe"] = poe[p["nr"]]
            uit["poorten"] = poorten
            if extra:
                self._lees_extra(s, extra, uit)
            return uit
        except SwitchFout:
            raise
        except Exception as ex:                       # jsvars.Fout, of een pagina die anders is dan verwacht: protocol, nooit een crash
            raise ProtocolFout(f"onverwachte pagina: {type(ex).__name__}: {str(ex)[:150]}")
        finally:
            uit["uitgelogd"] = self.uitloggen(s) if self._post else None
            s.close()
            uit["duur_ms"] = int((time.time() - t0) * 1000)
            uit["oproepen"] = self.oproepen

    def _lees_extra(self, s, extra, uit):
        """ext56: de extra configuratiepagina's. Werpt NOOIT: een fout stopt alleen de extra fase. Per pagina komt in
        uit['extra'][k] {var: waarde} (alleen de toegelaten variabelen) of in uit['extra_ontbreekt'][k] de reden:
          'tijd'     te weinig tijd over in de beurt (of de totale tijdslimiet liep af) — stopt
          'netwerk'  geen antwoord, time-out of verbroken verbinding — stopt
          'sessie'   de loginpagina kwam terug (sessie kwijt) — stopt
          '404'      de pagina bestaat niet op deze switch — gaat door
          'onbekend' geen veilige leespagina, geen toegelaten variabelen, de verplichte variabele ontbreekt, een andere HTTP-fout of
                     een onleesbare pagina (die laatste stopt)
        Pagina's na een stop krijgen de reden van de stop. extra_klaar = de fase liep tot het einde zonder stop."""
        stop = None
        try:
            for k, w in list(extra.items())[:EXTRA_MAX]:
                k = str(k)
                if stop:
                    uit["extra_ontbreekt"][k] = stop
                    continue
                spec = pagina_spec(k, w)
                if not spec:
                    uit["extra_ontbreekt"][k] = "onbekend"
                    continue
                if self._tot is None or self._tot - time.monotonic() <= self.timeout + EXTRA_MARGE_S:
                    stop = uit["extra_ontbreekt"][k] = "tijd"
                    continue
                pad, paren, nodig = spec
                try:
                    code, html = self._vraag(s, "GET", pad)
                    if code >= 400:
                        uit["extra_ontbreekt"][k] = "404" if code in (404, 410) else "onbekend"
                        continue
                    v = jsvars.lees(html)
                    if is_login(html, v):
                        stop = uit["extra_ontbreekt"][k] = "sessie"
                        continue
                    if not extra_heeft(v, nodig):
                        uit["extra_ontbreekt"][k] = "onbekend"
                        continue
                    uit["extra"][k] = extra_filter(v, paren)
                except NetFout:
                    stop = uit["extra_ontbreekt"][k] = "tijd" if self._tot is not None and time.monotonic() >= self._tot else "netwerk"
                except BezetFout:
                    stop = uit["extra_ontbreekt"][k] = "sessie"
                except Exception:                         # ProtocolFout (te groot), jsvars.Fout (onleesbaar) of iets onverwachts
                    stop = uit["extra_ontbreekt"][k] = "onbekend"
        except Exception:
            stop = stop or "onbekend"
            for k in list(extra)[:EXTRA_MAX]:
                if str(k) not in uit["extra"]:
                    uit["extra_ontbreekt"].setdefault(str(k), stop)
        uit["extra_klaar"] = stop is None and bool(uit["extra"] or uit["extra_ontbreekt"])

    def kabeltest(self, poort):
        """Kabeltest op één poort (op vraag; de link kan even wegvallen). De pagina verschilt per firmware en is nog niet op een
        echte switch bevestigd: we tonen wat de switch teruggeeft (variabelen met 'cable'/'state'/'len' in de naam)."""
        poort = int(poort)
        self._start()
        s = self._sessie()
        try:
            self.login(s)
            pogingen = []
            for pad in (f"/cable_diag_get.cgi?portid={poort}", f"/cable_diag_get.cgi?portid={poort}&diagEn=1"):
                code, html = self._vraag(s, "GET", pad)
                pogingen.append({"pad": pad.split("?")[0], "http": code})
                if code < 400:
                    break
            time.sleep(2.5)
            code, html = self._vraag(s, "GET", "/CableDiagRpm.htm")
            if code >= 400:
                return {"ok": False, "fout": f"kabeltestpagina niet gevonden (HTTP {code})", "pogingen": pogingen}
            v = jsvars.lees(html)
            if is_login(html, v):
                raise BezetFout("sessie niet aanvaard")
            rel = {k: w for k, w in v.items() if re.search(r"(?i)cable|diag|len|state|status|pair", k)}
            return {"ok": True, "poort": poort, "variabelen": _kort(rel), "pogingen": pogingen,
                    "uitleg": "Ruwe uitvoer van de switch (nog niet op een echte TL-SG116E/1016PE bevestigd)."}
        except SwitchFout:
            raise
        except Exception as ex:
            raise ProtocolFout(f"onverwachte pagina: {type(ex).__name__}: {str(ex)[:150]}")
        finally:
            if self._post:
                self.uitloggen(s)
            s.close()

    def probe(self):
        """Welke pagina's en variabelen deze switch heeft — om het protocol op een echte switch na te kijken. Waarden worden
        ingekort; teksten vervangen door hun lengte (geen namen, geen adressen). ext56: ook welke configuratiepagina's bestaan
        (CONFIG_PAGINAS van kern.configuratie, anders de kandidaten van het ontwerp) met alleen de NAMEN van hun variabelen, om de
        [te verifiëren] paden en variabelen op de echte switch na te kijken."""
        self._start()
        s = self._sessie()
        uit = {"naam": self.naam, "paginas": {}, "config": {}}
        try:
            code, html = self._vraag(s, "GET", "/")
            uit["start"] = {"http": code, "login": is_login(html), "versleuteld": versleuteld(html)}
            self.login(s)
            for k, pad in list(PAGINAS.items()) + [("kabel", "/CableDiagRpm.htm")]:
                try:
                    code, html = self._vraag(s, "GET", pad)
                    v = jsvars.lees(html) if code < 400 else {}
                    uit["paginas"][pad] = {"http": code, "login": is_login(html, v) if code < 400 else None, "vars": _vorm(v)}
                except (SwitchFout, jsvars.Fout) as ex:
                    uit["paginas"][pad] = {"fout": str(ex)[:200]}
            cp = config_paginas()
            for k in list(cp) + [k for k in PROBE_CONFIG if k not in cp]:
                spec = pagina_spec(k, None, cp) if k in cp else None
                pad = spec[0] if spec else PROBE_CONFIG.get(k)
                if not (pad and extra_pad_ok(pad)):
                    uit["config"][str(k)] = {"overgeslagen": "geen gewone leespagina"}
                    continue
                try:
                    code, html = self._vraag(s, "GET", pad)
                    v = jsvars.lees(html) if code < 400 else {}
                    login = is_login(html, v) if code < 400 else None
                    r = {"pad": pad, "http": code, "login": login, "bestaat": code < 400 and not login and bool(v),
                         "vars": [] if login else _namen(v)}
                    if spec and code < 400 and not login:
                        r["verplicht"] = ".".join(x for x in spec[2] if x)
                        r["verplicht_gevonden"] = extra_heeft(v, spec[2])
                    uit["config"][str(k)] = r
                except (SwitchFout, jsvars.Fout) as ex:
                    uit["config"][str(k)] = {"pad": pad, "fout": getattr(ex, "soort", "protocol")}
            return uit
        finally:
            uit["uitgelogd"] = self.uitloggen(s) if self._post else None
            s.close()


def _vorm(v, d=0):
    if isinstance(v, dict):
        return {k: _vorm(w, d + 1) for k, w in list(v.items())[:60]} if d < 3 else "{…}"
    if isinstance(v, list):
        return f"lijst[{len(v)}]" + (f" {type(v[0]).__name__}" if v else "")
    if isinstance(v, str):
        return f"tekst[{len(v)}]"
    return type(v).__name__ if v is not None else "null"


def _kort(v):
    if isinstance(v, dict):
        return {k: _kort(w) for k, w in list(v.items())[:40]}
    if isinstance(v, list):
        return [_kort(w) for w in v[:40]]
    if isinstance(v, str):
        return v[:60]
    return v
