# kern/configuratie/geheim.py — redactie (ext56): elk geheim in een configuratie wordt in het geheugen, meteen bij het inlezen, een
# merkteken «geheim·xxxx» — vóór er iets gehasht, bewaard, vergeleken, nagekeken, gelogd, getoond of geëxporteerd wordt. Van de waarde
# blijft niets over behalve dat merkteken (xxxx = de eerste 4 hex van een HMAC met een eigen zout: dezelfde waarde op dezelfde plaats
# geeft hetzelfde merkteken, dus een verschil toont dát een wachtwoord veranderde, nooit wat het was).
#   Redactor(zout).waarde(bron, pad, naam, waarde)   de waarde van één blad zoals ze bewaard mag worden
#   Redactor(zout).tekst(t)                          vrije tekst (de beschrijving van een revisie)
#   maskeer_tekst(t, containers=True)                diff-tekst van ext24 (📜 Wijzigingen): *** zoals vroeger, met dezelfde regels
#   is_geheime_naam(naam), is_marker(v), zout(c), CaptureFout
# Alleen de standaardbibliotheek, plus kern.export.geheimen in een try (de unie van de veldnamen en de restscan). Opent werk.db nooit
# bij het importeren of in Redactor(): alleen zout() doet dat. Liever te veel weg dan te weinig: een gemist geheim is een fout.
import re
import hmac
import math
import hashlib
import binascii

try:                                   # nooit een harde afhankelijkheid: zonder de exportscanner gelden de eigen regels
    from ..export import geheimen as _gh
except Exception:                      # pragma: geen dekking — alleen bij een kapotte installatie
    _gh = None


class CaptureFout(Exception):
    """Fout bij het inlezen van een configuratie. De tekst noemt alleen het soort fout en de stap, nooit een stuk van de gegevens."""


def _norm(naam):
    return re.sub(r"[^a-z0-9]", "", str(naam or "").lower())


# ---------------------------------------------------------------- §2.1 op naam
_EXACT = frozenset("pass pwd pw pin key keys tls hash seed secret token psk prv salt cookie community shared otp totp auth cred creds "
                   "credential credentials hmac authdata keydata otpuri authorization bearer subscription".split())
_EINDE = tuple("password passwd pass pwd pw secret psk presharedkey sharedkey privkey privatekey prv apikey api token key keys hash seed "
               "bindpw passphrase community cookie salt securitykey authkey wepkey crypt bcrypt sha512 otpseed totpseed cred creds credential "
               "credentials hmac authdata keydata otpuri authorization bearer oinkcode".split())
_BEVAT = ("password", "passwd", "secret", "private", "passphrase", "bindpw", "credential")
# vlaggen en kenmerken, geen geheimen
_VRIJ = frozenset("pubkey publickey keyid keytype keylength keylen keysize keyusage keyformat keyalgo hashalgo hashtype bypass monkey "
                  "hotkey passwordauth hidepwd versionpsk encryptionpsk pmfmode authmode".split())
# Omada: pskSetting.versionPsk/encryptionPsk zijn kleine getallen (een keuze); os-zabbix-agent bewaart in <encryptionpsk> de PSK zelf.
# Alleen een waarde van hoogstens twee cijfers is dus een vlag, al de rest een geheim.
_PSK_VLAG = frozenset({"versionpsk", "encryptionpsk"})
# §2.2: onder een geheime container wordt elk blad weggelaten behalve deze structuurvelden
_STRUCTUUR = frozenset("index type mode enabled keyid description descr name method dnsservice dnssleep httpservice id uuid "
                       "property".split())
# IDS fileTags: de sleutels van de regelsets (property = 'et_telemetry.token', 'etpro.oinkcode', 'snort_vrt.oinkcode'; value = het geheim)
_CONTAINERS = ("opnsense/acmeclient/accounts/account", "opnsense/acmeclient/validations/validation", "opnsense/ids/filetags/tag")
try:
    _UNIE = frozenset(_norm(x) for x in _gh.GEHEIME_VELDEN) if _gh else frozenset()
except Exception:
    _UNIE = frozenset()
# extra namen van queryparameters in een URL die altijd een merkteken krijgen (§2.3)
_URL_PARAMS = frozenset({"key", "token", "pass", "pw", "auth", "sig", "signature", "apikey", "code"})
# §2.4: zwakke SNMP-community's
_ZWAK = frozenset({"public", "private", "community", "snmp", "admin", "default", "test", "1234", "12345", "123456"})


def is_geheime_naam(naam):
    """Is een veld met deze naam (tag, attribuut, JSON-sleutel) een geheim? Genormaliseerd: kleine letters, alleen [a-z0-9]."""
    n = _norm(naam)
    if not n or n in _VRIJ:
        return False
    return n in _EXACT or n.endswith(_EINDE) or any(b in n for b in _BEVAT) or n in _UNIE


# §2.2 naam/waarde-paren: de naam van het geheim staat in een broer, niet in de tag. IDS fileTags property/value, Caddy HeaderType/
# HeaderValue, HAProxy *_header_name/*_header_content, Telegraf *_header_name/*_header_value, de ACL's van HAProxy (cust_hdr*_name/
# cust_hdr*, url_param/url_param_value): draagt de naambroer een geheime naam (et_telemetry.token, etpro.oinkcode, Authorization,
# Proxy-Authorization, Cookie, X-API-Key, token …), dan is de waarde een geheim.
_PAAR_NAAM = frozenset({"property", "name", "key", "headertype"})
_PAAR_WAARDE = frozenset({"value", "headervalue", "headerreplace"})


def _paar(naam):
    """('naam' of 'waarde', groep) voor een blad van een naam/waarde-paar, anders (None, None). De groep koppelt X_header_name aan
    X_header_value en X_header_content (hetzelfde voorvoegsel X), cust_hdr_beg_name aan cust_hdr_beg, url_param aan url_param_value."""
    n = _norm(naam)
    if n in _PAAR_NAAM:
        return "naam", ""
    if n in _PAAR_WAARDE:
        return "waarde", ""
    if n.startswith("custhdr"):                       # HAProxy-ACL: cust_hdr[_beg|_end|_reg|_sub]_name / cust_hdr[…]
        return ("naam", n[:-4]) if n.endswith("name") else ("waarde", n)
    if n in ("urlparam", "urlparamvalue"):            # HAProxy-ACL: url_param (de naam) / url_param_value
        return ("naam" if n == "urlparam" else "waarde"), "urlparam"
    for eind, rol in (("headername", "naam"), ("headervalue", "waarde"), ("headercontent", "waarde")):
        if n.endswith(eind):
            return rol, n[:-len(eind)]
    return None, None


def _geheime_sleutelnaam(t):
    t = str(t or "").strip()
    return 0 < len(t) <= 128 and is_geheime_naam(t)


def geheime_broers(bladen):
    """bladen: [(naam, tekst)] van de bladeren onder één element → de namen van de waardebladen die een merkteken krijgen omdat een
    naambroer van dezelfde groep een geheime naam draagt (§2.2)."""
    groepen = {_paar(naam)[1] for naam, tekst in bladen if _paar(naam)[0] == "naam" and _geheime_sleutelnaam(tekst)}
    return {naam for naam, _ in bladen if _paar(naam)[0] == "waarde" and _paar(naam)[1] in groepen} if groepen else set()


_MARKER = re.compile(r"«(?:geheim·[0-9a-f]{4}(?:·zwak)?|leeg|\d+ tekens·[0-9a-f]{6})»")
_TAGPAD = re.compile(r"\[[^\]]*\]|#\d+")


def is_marker(v):
    """Is v (helemaal) een merkteken van deze redactie («geheim·…», «leeg», «… tekens·…», met of zonder ·zwak)?"""
    return isinstance(v, str) and _MARKER.fullmatch(v) is not None


def tagpad(pad):
    """Het pad zonder sleutels ([…]) en volgnummers (#n): stabiel als items van plaats wisselen."""
    return _TAGPAD.sub("", str(pad or ""))


# ---------------------------------------------------------------- §2.3 op inhoud
_CRYPT = re.compile(r"^\$(?:1|2[abxy]?|5|6|y|7|sha\d+)\$")
_ENTROPIE_TEKENS = re.compile(r"^[A-Za-z0-9+/=_-]{20,}$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")      # OPNsense: altijd met '-'
_HEX = re.compile(r"^[0-9a-fA-F]{20,}$")
_MAC = re.compile(r"^[0-9A-Fa-f]{2}(?:[-:.]?[0-9A-Fa-f]{2}){5}$")
_WOORD = re.compile(r"^(?=[A-Za-z])[A-Z]*[a-z]*[0-9]{0,3}$")          # 'WAN', 'dhcp', 'Gateway', 'OPNsense', 'igb1'; nooit 'aZk3x
_CAMEL = re.compile(r"^(?:[A-Z]{2,5}(?![a-z])|[A-Z]?[a-z]{2,})+[0-9]{0,3}$")  # 'GeoIP', 'HomeAssistant', 'WireGuard', 'TeamSpeak3'
_CAMEL_STUK = re.compile(r"[A-Z]{2,5}(?![a-z])|[A-Z]?[a-z]{2,}")
_KLINKER = re.compile(r"[aeiouAEIOU]")
_MEDEKLINKERS = re.compile(r"[b-df-hj-np-tv-xz]{5,}", re.I)
# vaste stukken van een naam die _WOORD/_CAMEL niet kennen (één kleine letter tussen hoofdletters, 'i' vooraan) — exact, geen patroon:
# een ruimer patroon laat drie keer zoveel korte willekeurige tokens als naam door (gemeten)
_NAAMSTUK = frozenset("WiFi WiFi6 VoIP UniFi IoT UPnP PoE iSCSI PiHole iPhone iPad iMac iCloud PPPoE PPPoA IPoE macOS iOS tvOS".split())
_EENHEID = re.compile(r"^[0-9]{1,4}(?:[kKMGT]?(?:bit|bps|b|B|Hz)|G|K)$")  # '4G', '5GHz', '500Mbit', '1000Mbps', '4K': telt als een getal
# afkortingen in kleine letters zonder klinker die in namen voorkomen ('backend_nextcloud_https', 'toegestane_landen_vpn')
_AFK = frozenset("http https ssh dns ntp vpn tcp udp smtp snmp dhcp mgmt ftp sftp tftp nfs smb rdp ssl tls lldp ddns nvr cctv lxc mqtt rtsp "
                 "sql bgp ospf www".split())
_IDENT = re.compile(r"^[A-Za-z0-9_]{1,32}$")                            # OPNsense: alias- en interfacenamen
_POORTVELD = frozenset({"port", "localport", "destinationport", "sourceport", "targetport"})
_ADRESVELD = frozenset({"address", "target", "network", "sourcenet", "destinationnet"})
# velden die alleen een naam dragen (OPNsense, Omada, switch): een naam zonder spaties (≤ 64 tekens uit [A-Za-z0-9_.-], geen zuiver hex)
# valt daar niet onder de entropieregel. De naamregel, de containers, de naam/waarde-paren, PEM, crypt, de URL-regel en de restscan
# gelden wel. Een geheim in een naamveld is geen echt geval; een naam als 'Kinderen_WiFi_VLAN60' of 'Proximus_PPPoE_Gateway' wel.
_NAAMVELD = frozenset("name descr description hostname naam ssid ssidname networkname profilename gateway sysname systemname".split())
_NAAM_LOS = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_LIJSTVELD = frozenset({"content", "address"})                          # de inhoud van een alias: elke regel apart (een geneste alias)
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://[^\s\"'<>]+")
_URL_REL = re.compile(r"(?<![\w.:/@-])(/[^\s\"'<>?#]*)\?([^\s\"'<>#]+)")      # '/api/firewall/filter/apply?token=…'

_B64_SPATIE = re.compile(r"\s+")


def _pem_bytes(raw):
    if b"-----BEGIN" not in raw:
        return False
    r = raw.upper()
    return b"PRIVATE KEY" in r or b"ENCRYPTED" in r or b"OPENVPN STATIC KEY" in r


def _pem(v):
    """Een privésleutel, versleuteld blok of OpenVPN-sleutel — als tekst of als base64 (eerste 4096 tekens, als bytes getest)."""
    if "-----BEGIN" in v:
        u = v.upper()
        if "PRIVATE KEY" in u or "ENCRYPTED" in u or "OPENVPN STATIC KEY" in u:
            return True
    if len(v) < 16:
        return False
    s = _B64_SPATIE.sub("", v[:8192])[:4096]
    s = s[:len(s) // 4 * 4]
    if len(s) < 16:
        return False
    try:
        raw = binascii.a2b_base64(s.encode("ascii", "ignore"))
    except (binascii.Error, ValueError):
        return False
    return _pem_bytes(raw)


def _entropie(s):
    n = len(s)
    tel = {}
    for ch in s:
        tel[ch] = tel.get(ch, 0) + 1
    return -sum(k / n * math.log2(k / n) for k in tel.values())


def _woordachtig(v):
    """Een naam als 'WAN_DHCP_GATEWAY', '/usr/local/opnsense/scripts', 'GeoIP_Blocked_Countries', 'Synology_Admin_Ports_5001',
    'Kinderen_WiFi_VLAN60', 'LTE_Backup_Gateway_4G' of 'WebServerPortsExternal': stukken die op woorden lijken, geen willekeurige tekens.
    Een CamelCase-stuk telt hoogstens één afkorting; elk woord met kleine letters (ook 'dhcp' of 'thuis') heeft een klinker en geen
    vijf medeklinkers op een rij, behalve de afkortingen van _AFK; _NAAMSTUK (WiFi, IoT, PPPoE …) en een getal met eenheid (5GHz)
    tellen als woord. Zuiver hex is nooit een naam. Gemeten (zie fase16_geheim geh_namen): van willekeurige url-safe- en
    base64-tokens van 20 tekens gaat zowat 1 op 1000 als naam door, vanaf 24 tekens geen. Van willekeurige groepjes kleine
    letters ('weglh-neavc-gxeup-govgw') zowat 1 op 6, van uitspreekbare wachtwoorden ('jihfyb-catmuj-dohsi5') zowat 1 op 4,
    van groepjes hoofdletters ('KQDGG-JNMXF-…', zoals WAN of DHCP) en van een wachtzin elk: die vormen beschermen alleen de
    naamregel en de naambroers (§2.1/§2.2)."""
    if "+" in v or "=" in v or _HEX.match(v):
        return False
    delen = [d for d in re.split(r"[_/-]+", v) if d]
    if any(d.isdigit() and len(d) > 5 for d in delen):
        return False
    woorden = []
    if len(delen) == 1:                                   # één CamelCase-naam: 'OPNsenseFirewallNoord01'
        d = delen[0]
        if len(d) > 32 or not _CAMEL.match(d):
            return False
        stukken = _CAMEL_STUK.findall(d)
        woorden = [s for s in stukken if not s.isupper()]
        letters = [c for c in d if c.isalpha()]
        if len(woorden) < 3 or len(stukken) - len(woorden) > 2 or sum(c.islower() for c in letters) < 0.6 * len(letters):
            return False
    else:
        tekst = [d for d in delen if not d.isdigit() and not _EENHEID.match(d)]   # een getal als deel: 'MGMT_VLAN_99_SWITCHES'
        if len(tekst) < 2:
            return False
        for d in tekst:
            if len(d) > 16:
                return False
            if d in _NAAMSTUK:
                continue
            if _WOORD.match(d):                           # 'WAN' telt niet, 'Gateway', 'thuis' en 'igb1' wel (zonder de cijfers)
                woorden += [s for s in _CAMEL_STUK.findall(d.rstrip("0123456789")) if not s.isupper()]
                continue
            if not _CAMEL.match(d):
                return False
            stukken = _CAMEL_STUK.findall(d)
            w = [s for s in stukken if not s.isupper()]
            if len(stukken) - len(w) > 1:
                return False
            woorden += w
        woorden = [s for s in woorden if s.lower() not in _AFK]
    return not any((len(s) >= 3 and not _KLINKER.search(s)) or _MEDEKLINKERS.search(s) for s in woorden)


def _identificatie(n, voorouders, s):
    """Een OPNsense-naam (alias, interfacebeschrijving) of een verwijzing ernaar (poort, adres of doel van een regel): [A-Za-z0-9_],
    hoogstens 32 tekens, geen hex. De entropieregel geldt daar niet: de naam en elke verwijzing blijven leesbaar en gelijk."""
    if not _IDENT.match(s) or _HEX.match(s):
        return False
    if n in _POORTVELD:
        return True
    if n in ("name", "descr"):
        return "alias" in voorouders or "interfaces" in voorouders
    return n in _ADRESVELD and "rule" in voorouders


def _naamveld(n, voorouders, onbekend=False):
    """Draagt veld n (genormaliseerd) alleen een naam (_NAAMVELD, elke bron), of is het de inhoud van een alias (content/address onder
    'alias', elke regel apart; `onbekend`: een stuk van ext24 waarin geen ouder van het veld te zien is)?"""
    return n in _NAAMVELD or (n in _LIJSTVELD and ("alias" in voorouders or onbekend))


def _naam_los(s):
    """Een naam zonder spaties: ≤ 64 tekens uit [A-Za-z0-9_.-], geen zuiver hex (dat blijft altijd een geheim)."""
    return _NAAM_LOS.match(s) is not None and not _HEX.match(s)


def _cert_naam(namen):
    return any(n in ("pubkey", "publickey", "crt", "ca", "fingerprint") or n.startswith("cert") for n in namen)


def _entropisch(v, namen=()):
    """§2.3 de entropieregel: ≥ 20 tekens uit [A-Za-z0-9+/=_-], ≥ 3,5 bit per teken, geen UUID/MAC/getal/naam, geen certificaatveld.
    Zuiver hex (≥ 20, cijfers én letters) is altijd een geheim: willekeurig hex haalt de 3,5 bit vaak niet (4 bit is het maximum)."""
    if len(v) < 20 or not _ENTROPIE_TEKENS.match(v) or v.isdigit() or _UUID.match(v) or _MAC.match(v):
        return False
    if _cert_naam(namen):
        return False
    if _HEX.match(v):
        return re.search(r"[0-9]", v) is not None and re.search(r"[a-fA-F]", v) is not None
    if _woordachtig(v):
        return False
    return _entropie(v) >= 3.5


def _url_vervang(v, merk):
    """§2.3 de URL-regel: elke URL in de waarde houdt schema, host en pad; de userinfo en elke geheime queryparameter (en elk lang
    willekeurig padstuk) worden merk(deel); ook de queryparameters van een pad zonder schema ('/api/…?token=…'). Al een merkteken:
    blijft staan (idempotent)."""
    if "://" not in v and "?" not in v:
        return v

    def _deel(x):
        return x if (not x or is_marker(x) or x == "***") else merk(x)

    def _params(q):
        uit = []
        for stuk in re.split(r"([&;])", q):
            if stuk in ("&", ";") or not stuk:
                uit.append(stuk)
                continue
            k, eq, w = stuk.partition("=")
            if eq:
                kn = _norm(k)
                if is_geheime_naam(k) or kn in _URL_PARAMS or _entropisch(w):
                    w = _deel(w)
                uit.append(k + eq + w)
            else:
                uit.append(_deel(stuk) if _entropisch(stuk) else stuk)
        return "".join(uit)

    def een(m):
        u = m.group(0)
        schema, _, rest = u.partition("://")
        i = len(rest)
        for ch in "/?#":
            j = rest.find(ch)
            if j != -1 and j < i:
                i = j
        auth, staart = rest[:i], rest[i:]
        if "@" in auth:
            ui, _, host = auth.rpartition("@")
            auth = _deel(ui) + "@" + host
        staart, hekje, frag = staart.partition("#")
        pad, vraag, q = staart.partition("?")
        # elk padstuk, ook elk deel rond ':' ('/bot7012345678:<token>/sendMessage' van Telegram)
        pad = "/".join(":".join(_deel(x) if _entropisch(x) else x for x in p.split(":")) for p in pad.split("/"))
        q = _params(q) if vraag else q
        frag = _params(frag) if hekje else frag
        return schema + "://" + auth + pad + vraag + q + hekje + frag

    return _URL_REL.sub(lambda m: m.group(1) + "?" + _params(m.group(2)), _URL.sub(een, v))


_SCHEIDING = re.compile(r"((?:[\s\"'`]|&quot;|&#0*39;|&#[xX]0*27;|&apos;)+)")   # ook geëscapet zoals de diff van ext24
_VLAG = re.compile(r"^--?([A-Za-z][\w.-]*)$")
_VOLGENDE_VLAG = re.compile(r"--[a-z][a-z0-9-]*(?:=.*)?|-[A-Za-z]")
_ESC_AANHALING = re.compile(r"&#[xX]0*27;|&#0*39;|&apos;")
_DUBBELPUNT = re.compile(r"(:)")
_IS_DUBBELPUNT = re.compile(r"([=:])")
_U_SAMEN = re.compile(r"^(-u)([^\s:=-][^\s:=]*):(.+)$")                # curl '-ugebruiker:wachtwoord' (vlag en waarde aan elkaar)
_GEBRUIKER_VLAG = frozenset({"u", "user", "proxyuser"})                     # curl -u / --user / --proxy-user gebruiker:wachtwoord
_LIJST_KV = re.compile(r"[&;,][A-Za-z_][\w.-]*=")                           # 'chat_id=1&token=…', 'ro,username=beheer,token=…'
_LIJST_SPLIT = re.compile(r"([&;,])")
# een waarde zonder spaties of aanhalingstekens (alleen '=' of ':'): een deel telt pas vanaf zoveel tekens als willekeurig. Een naam
# ervoor of erna ('alias:LegacyTelnetFtpPortsAlias', 'tag:RFC1918_Private_Networks', 'host=NAS_Synology_DS920plus:5001') blijft
# zo leesbaar (gemeten op de 331 namen van fase16_geheim: de langste naam die de entropieregel vangt, telt 25 tekens); het token van een
# Telegram-bot ('<id>:<35 tekens>') of een API-sleutel (≥ 32) niet. De naamregel ('token=…') geldt wel altijd.
_LOS_MIN = 30


def _stukken(v, merk, namen=(), vrij=None, minimum=20):
    """§2.3 een waarde met spaties of aanhalingstekens (de argumenten van een commando, een opdracht van HAProxy), of met '=' of ':'
    ('token=…', '<id>:<token>'): stuk per stuk, de scheiding blijft. merk(deel) vervangt alleen een stuk dat entropisch is (ook een
    deel rond '=' of ':'), de waarde na 'k=' met een geheime k of een naam van _URL_PARAMS ('-F token=…'), het stuk na een vlag met een
    geheime naam ('--token …', '--password "…"' tot het sluitende aanhalingsteken) en het wachtwoord na '-u gebruiker:' (ook
    '--user=gebruiker:…', "--user='gebruiker:…'", '--proxy-user' en '-ugebruiker:…'; HAProxy 'stats auth gebruiker:…' en
    'insecure-password …'). Een lijst van paren ('chat_id=1&token=…', 'ro,username=…,token=…') gaat paar per paar. Een entropisch
    stuk dat met '-' begint, is een token en geen vlag. De rest van het
    commando blijft leesbaar; een stuk met '://' of een pad met een query ('/api/…?token=…') laat het aan de URL-regel.
    vrij(stuk): de naamuitzondering van een naamveld (dat stuk valt niet onder de entropieregel); minimum: de kortste lengte van een
    willekeurig stuk (_LOS_MIN voor een waarde zonder spaties)."""
    def ent(x):
        return len(x) >= minimum and not (vrij and vrij(x)) and _entropisch(x, namen)

    def deel(x):
        return x if (not x or is_marker(x) or x == "***") else merk(x)
    uit, na, tot = [], None, None              # na: wat het vorige stuk vraagt; tot: een aanhalingsteken dat het geheim afsluit
    vorig_stuk = None                          # het vorige stuk zelf ('stats' voor 'auth')
    for i, d in enumerate(_SCHEIDING.split(v)):
        if i % 2:                                  # een scheiding (split met één groep: de oneven stukken)
            d0 = _ESC_AANHALING.sub("'", d.replace("&quot;", '"')) if "&" in d else d
            q = next((c for c in d0 if c in "\"'`"), None)
            if tot:
                if tot in d0:
                    tot = None
            elif na == "geheim" and q:
                tot, na = q, None
            uit.append(d)
            continue
        if not d:
            continue
        if tot:
            uit.append(deel(d))
            continue
        vorige, na = na, None
        prev, vorig_stuk = vorig_stuk, d
        if not vorige and (d == "insecure-password" or (d == "auth" and prev == "stats")):
            na = "geheim" if d == "insecure-password" else "gebruiker"   # HAProxy 'stats auth g:w', 'user g insecure-password w'
            uit.append(d)
            continue
        if not vorige and len(d) < 20 and "=" not in d and ":" not in d and d[0] != "-":
            uit.append(d)                          # snel: te kort voor de entropieregel, geen k=, geen vlag
            continue
        if is_marker(d) or d == "***" or "://" in d or _URL_REL.match(d):
            uit.append(d)                          # een URL of een pad met een query: de URL-regel
            continue
        if vorige == "geheim" and not _VOLGENDE_VLAG.fullmatch(d):
            uit.append(deel(d))                    # ook een token dat met '-' begint; niet de volgende vlag ('--verbose', '-v')
            continue
        if vorige == "gebruiker" and ":" in d:
            g, _, ww = d.partition(":")
            uit.append(g + ":" + deel(ww))
            continue
        mu = _U_SAMEN.match(d)
        if mu:                                     # '-ubeheer:…': alleen het wachtwoord
            uit.append(mu.group(1) + mu.group(2) + ":" + deel(mu.group(3)))
            continue
        e = ent(d)
        m = None if e else _VLAG.match(d)          # een willekeurig token dat met '-' begint, is geen vlag
        if m:
            nm = _norm(m.group(1))
            na = "gebruiker" if nm in _GEBRUIKER_VLAG else ("geheim" if is_geheime_naam(nm) else None)
            uit.append(d)
            continue
        if _LIJST_KV.search(d):                    # een lijst van paren: elk paar apart ('chat_id=1&token=…', ook '&amp;')
            uit.append("".join(x if x in ("&", ";", ",") else _stukken(x, merk, namen, vrij, minimum) for x in _LIJST_SPLIT.split(d)))
            continue
        k, eq, rest = d.partition("=")
        if eq and k and not rest and k[0] == "-" and _norm(k) in _GEBRUIKER_VLAG:
            na = "gebruiker"                       # "--user='beheer:…'": gebruiker:wachtwoord staat in het volgende stuk
            uit.append(d)
            continue
        if eq and k and not rest and (is_geheime_naam(k) or _norm(k) in _URL_PARAMS):
            na = "geheim"                          # 'token="…"': de waarde staat (tussen aanhalingstekens) in het volgende stuk
            uit.append(d)
            continue
        if eq and k and rest.strip("=") and k[0] == "-" and _norm(k) in _GEBRUIKER_VLAG and ":" in rest:
            g, _, ww = rest.partition(":")         # '--user=beheer:…': alleen het wachtwoord
            uit.append(k + eq + g + ":" + deel(ww))
            continue
        if eq and k and rest.strip("="):           # 'k=v' (niet: base64 met '='-opvulling); alleen v telt, ook rond ':'
            if is_geheime_naam(k) or _norm(k) in _URL_PARAMS or ent(rest):
                uit.append(k + eq + deel(rest))
            else:
                uit.append(k + eq + "".join(deel(x) if x != ":" and ent(x) else x for x in _DUBBELPUNT.split(rest)))
            continue
        if e:
            uit.append(deel(d))
            continue
        uit.append("".join(deel(x) if x not in ("=", ":") and ent(x) else x for x in _IS_DUBBELPUNT.split(d)))
    return "".join(uit)


def _stats_gebruikers(v, merk):
    """HAProxy general/stats/users (CSVListField 'gebruiker:wachtwoord,…'): elk wachtwoord merk(wachtwoord), de gebruikersnamen en
    de komma's blijven. Een stuk zonder ':' blijft zoals het is (de vorm van het model vraagt er altijd een)."""
    uit = []
    for stuk in v.split(","):
        g, dp, ww = stuk.partition(":")
        uit.append(g + dp + (ww if (not ww or is_marker(ww) or ww == "***") else merk(ww)) if dp else stuk)
    return ",".join(uit)


def _restscan(naam, waarde):
    """De patronen van de exportscanner op het ruwe paar 'naam = waarde' (nooit op de afgewerkte canonieke tekst)."""
    if _gh is None:
        return False
    try:
        return bool(_gh.scan_tekst(f"{naam} = {waarde}"))
    except Exception:
        return True                     # kan niet nagaan → liever weg


_CONTROLE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _canoniek(v):
    """Nooit een echte regelovergang in de canonieke tekst: \\n wordt '\\\\n', tabs een spatie, andere stuurtekens weg."""
    return _CONTROLE.sub("", v.replace("\r\n", "\n").replace("\n", "\\n").replace("\t", " "))


# ---------------------------------------------------------------- §2.4 merkteken, §2.5 tekst
class Redactor:
    """Redactie van één inleesronde. Puur: geen databank; het zout komt van zout() (alleen __init__.py roept dat op)."""

    def __init__(self, zout):
        self._zout = bytes(zout or b"")
        self.geheimen = 0

    def _hmac(self, bron, pad, waarde):
        m = (str(bron) + "\0" + tagpad(pad) + "\0" + str(waarde)).encode("utf-8", "surrogatepass")
        return hmac.new(self._zout, m, hashlib.sha256).hexdigest()

    def merk(self, bron, pad, waarde, naam=""):
        """Het merkteken voor een geheime waarde (leeg → «leeg»; een zwakke community → ·zwak)."""
        self.geheimen += 1
        if waarde is None or str(waarde).strip() == "":
            return "«leeg»"
        w = str(waarde)
        zwak = _norm(naam).endswith("community") and (w.strip().lower() in _ZWAK or len(w.strip()) < 8)
        return f"«geheim·{self._hmac(bron, pad, w)[:4]}{'·zwak' if zwak else ''}»"

    def samenvatting(self, bron, pad, w):
        """Een lange (niet-geheime) waarde als «<n> tekens·xxxxxx»."""
        w = str(w)
        return f"«{len(w)} tekens·{self._hmac(bron, pad, w)[:6]}»"

    def waarde(self, bron, pad, naam, waarde, geheim=False):
        """De waarde van blad `naam` op `pad` (het volledige pad van de regel, met sleutels) zoals ze bewaard mag worden. `geheim`: de
        aanroeper weet al dat het een geheim is (een naambroer met een geheime naam, §2.2)."""
        if waarde is None:
            w = ""
        elif isinstance(waarde, bool):
            w = "true" if waarde else "false"
        else:
            w = str(waarde)
        if is_marker(w):
            return w
        pad = str(pad or "")
        segs = [s for s in tagpad(pad).split("/") if s]
        voorouders = [_norm(s) for s in segs[:-1]]
        laag = "/".join(s.lower() for s in segs)
        n = _norm(naam)
        s = w.strip()
        geheim = geheim or is_geheime_naam(naam) or (n in _PSK_VLAG and not (s.isdigit() and len(s) <= 2))
        if not geheim and n not in _STRUCTUUR:
            # 'tls' is alleen als blad een geheim (de OpenVPN-sleutel), nooit als container (IDS eveLog/tls/enable is een vlag)
            if any(v and v not in _VRIJ and v != "tls" and is_geheime_naam(v) for v in voorouders) \
                    or any(laag.startswith(cont + "/") for cont in _CONTAINERS):
                geheim = True
        if geheim:
            return self.merk(bron, pad, w, naam)
        if w == "":
            return ""
        if n == "users" and "stats" in voorouders and ":" in w:
            # HAProxy general/stats/users: 'gebruiker:wachtwoord,…' — elk wachtwoord een merkteken, de gebruikersnamen leesbaar
            w = _canoniek(_stats_gebruikers(w, lambda deel: self.merk(bron, pad + "\0stuk", deel)))
            return w if len(w) <= 200 else f"«{len(w)} tekens·{self._hmac(bron, pad, w)[:6]}»"
        namen = [n] + voorouders[-1:]
        naamveld = _naamveld(n, voorouders)
        if _pem(w) or _CRYPT.match(s) or (not (naamveld and _naam_los(s)) and not _identificatie(n, voorouders, s)
                                          and _entropisch(s, namen)):
            return self.merk(bron, pad, w, naam)
        if _SCHEIDING.search(s) or "=" in s or ":" in s:      # ook 'token=…' en '<id>:<token>' zonder spaties
            w = _stukken(w, lambda deel: self.merk(bron, pad + "\0stuk", deel), namen, _naam_los if naamveld else None,
                         20 if _SCHEIDING.search(s) else _LOS_MIN)
        if "://" in w or "?" in w:
            w = _url_vervang(w, lambda deel: self.merk(bron, pad + "\0url", deel))
        if _restscan(naam, w):
            return self.merk(bron, pad, w, naam)
        w = _canoniek(w)
        ingeklapt = " ".join(w.split())
        grens = 2000 if (n in ("content", "address", "url") and "alias" in laag) else 200
        if len(ingeklapt) > grens:
            return f"«{len(ingeklapt)} tekens·{self._hmac(bron, pad, w)[:6]}»"
        return w

    def tekst(self, t):
        """§2.5 vrije tekst (de beschrijving van een revisie): geen querystrings, IP-adressen of @host; dan de URL- en de entropieregel;
        hoogstens 200 tekens."""
        s = _canoniek(str(t or ""))
        s = re.sub(r"\?\S*", "", s)
        s = re.sub(r"\S*@\S+", "", s)
        s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b", "", s)
        s = re.sub(r"(?i)(?<![\w:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f:]*(?![\w:])", "", s)
        s = _url_vervang(s, lambda deel: self.merk("tekst", "tekst", deel))
        delen = []
        for d in s.split(" "):
            if _entropisch(d) or _CRYPT.match(d) or _restscan("tekst", d):
                d = self.merk("tekst", "tekst", d)
            delen.append(d)
        s = " ".join(delen)
        if _restscan("tekst", s):
            return self.merk("tekst", "tekst", s)
        return " ".join(s.split())[:200]


def zout(c=None):
    """Het HMAC-zout (meta conf_zout, 32 willekeurige bytes): bij het eerste gebruik één keer gemaakt, in een transactie. Wordt nooit
    getoond of geëxporteerd."""
    import secrets
    from .. import werkdb
    eigen = c is None
    if eigen:
        c = werkdb.verbind()
    try:
        z = werkdb.meta_lees(c, "conf_zout")
        if not (isinstance(z, str) and re.fullmatch(r"[0-9a-f]{64}", z)):
            if c.in_transaction:
                z = secrets.token_hex(32)
                werkdb.meta_zet(c, "conf_zout", z)
            else:
                with werkdb.transactie(c):
                    z = werkdb.meta_lees(c, "conf_zout")
                    if not (isinstance(z, str) and re.fullmatch(r"[0-9a-f]{64}", z)):
                        z = secrets.token_hex(32)
                        werkdb.meta_zet(c, "conf_zout", z)
        return bytes.fromhex(z)
    finally:
        if eigen:
            c.close()


# ---------------------------------------------------------------- §2.6 maskeer_tekst (ext24)
_TAG = re.compile(r"(<|&lt;)(/?)([A-Za-z_][\w.:-]*)((?:(?!<|&lt;|>|&gt;).)*?)(/?)(>|&gt;)")
_ATTR = re.compile(r"([A-Za-z_][\w.:-]*)(\s*=\s*)(\"|'|&quot;|&#39;|&#x27;)(.*?)(\3)")
_PEM_BEGIN = re.compile(r"-----BEGIN [^-\n]*?(?:PRIVATE KEY|ENCRYPTED|OpenVPN Static key)[^-\n]*-----", re.I)
_PEM_EIND = re.compile(r"-----END [^-\n]*-----")
_B64_REGEL = re.compile(r"^(?:[A-Za-z0-9+/]{32,}={0,2}|[0-9a-fA-F]{32,})$")


class _Stand:
    __slots__ = ("pem", "geheim", "stapel", "broer", "open", "containers")

    def __init__(self, stapel=(), containers=True):
        self.pem = False
        self.geheim = None          # naam van een geheim element waarvan de waarde over regels loopt
        self.stapel = list(stapel)  # open elementen (genormaliseerd), voor de geheime containers
        self.broer = {}             # diepte → groepen van naam/waarde-paren waarvan de naambroer een geheime naam droeg (§2.2)
        self.open = None            # het element dat net op deze regel openging (om de tekst van een naambroer te lezen)
        self.containers = containers


def _in_container(stapel, containers=True):
    """Staat het element op `stapel` onder een geheime container? Een ouder met een geheime naam (nooit 'tls': alleen als blad een
    geheim); met `containers` ook de bekende lijsten (ACME-accounts en -validaties, IDS fileTags), ook als het stuk erin begint."""
    for i, s in enumerate(stapel):
        if s not in _VRIJ and s != "tls" and is_geheime_naam(s):
            return True
        if containers and i and (stapel[i - 1], s) in (("accounts", "account"), ("validations", "validation"), ("filetags", "tag")):
            return True
    # een stuk dat midden in de lijst begint (</tag>, <tag uuid=…>, <property> zonder <fileTags>): het eerste open element is een item
    return containers and bool(stapel) and stapel[0] in ("tag", "account", "validation")


def _sluit(stapel, n):
    for i in range(len(stapel) - 1, -1, -1):
        if stapel[i] == n:
            del stapel[i:]
            return


def _dicht(st, nn):
    """Element nn sluit: van de stapel, en de naambroers van de niveaus die nu dicht zijn vergeten. Een sluittag zonder opentag in het
    stuk sluit een element van vóór het stuk: het huidige niveau is dan ook dicht."""
    voor = len(st.stapel)
    _sluit(st.stapel, nn)
    grens = len(st.stapel) if len(st.stapel) < voor else len(st.stapel) - 1
    for d in [d for d in st.broer if d > grens]:
        del st.broer[d]


def _noteer_broer(st, nn, tekst):
    """Een naambroer (property, name, key, HeaderType, *_header_name) met een geheime naam: de waardebroers op hetzelfde niveau worden
    ***. De stapel bevat nn nog."""
    rol, groep = _paar(nn)
    if rol == "naam" and _geheime_sleutelnaam(tekst):
        st.broer.setdefault(len(st.stapel) - 1, set()).add(groep)


def _voorouders(regels):
    """De elementen die al open waren vóór het begin van een stuk (een sluittag zonder opentag in het stuk), van buiten naar binnen: een
    stuk van ext24 kan midden in een container beginnen (alleen de context van drie regels)."""
    open_, buiten = [], []
    for regel in regels:
        kern = regel[1:] if regel[:1] in ("+", "-", " ") else regel
        for m in _TAG.finditer(kern):
            if m.group(5):
                continue
            nn = _norm(m.group(3))
            if not m.group(2):
                open_.append(nn)
            elif nn in open_:
                del open_[len(open_) - 1 - open_[::-1].index(nn):]
            else:
                buiten.append(nn)
    return buiten[::-1][-64:]


def _tekst_inhoud(x, elem, stapel=()):
    """Inhoudsregels op een stuk elementtekst (HAProxy stats-gebruikers, crypt-hash, base64-PEM, entropie, stuk per stuk bij spaties,
    '=' of ':', URL): *** in de stijl van ext24. elem: het blad van de regel (een naamveld: de naamuitzondering), stapel: de open
    elementen tot en met elem."""
    s = x.strip()
    if not s or s == "***":
        return x
    if elem == "users" and ":" in s and ("stats" in stapel or len(stapel) <= 1):
        return x.replace(s, _stats_gebruikers(s, lambda deel: "***"))     # HAProxy stats: 'gebruiker:***,…' (ook zonder <stats> in zicht)
    naamveld = bool(elem) and _naamveld(elem, stapel, onbekend=len(stapel) <= 1)
    if _CRYPT.match(s) or _pem(s) or (not (naamveld and _naam_los(s)) and not _identificatie(elem, stapel, s)
                                      and _entropisch(s, (elem,))):
        return x.replace(s, "***")
    if _SCHEIDING.search(s) or "=" in s or ":" in s:
        t = _stukken(s, lambda deel: "***", (elem,), _naam_los if naamveld else None, 20 if _SCHEIDING.search(s) else _LOS_MIN)
        x, s = x.replace(s, t), t
    if "://" in s or "?" in s:
        return x.replace(s, _url_vervang(s, lambda deel: "***"))
    return x


def _attrs(a, geheim_elem):
    def een(m):
        naam, val = m.group(1), m.group(4)
        n = _norm(naam)
        if val and ((is_geheime_naam(naam)) or (geheim_elem and n not in _STRUCTUUR)):
            return m.group(1) + m.group(2) + m.group(3) + "***" + m.group(5)
        return m.group(1) + m.group(2) + m.group(3) + _tekst_inhoud(val, n) + m.group(5)
    return _ATTR.sub(een, a)


def _sluit_rx(naam):
    return re.compile(r"(?:<|&lt;)/" + re.escape(naam) + r"\s*(?:>|&gt;)")


def _regel(s, st):
    uit = []
    pos = 0
    n = len(s)
    st.open = None
    while pos < n:
        if st.pem:
            m = _PEM_EIND.search(s, pos)
            if not m:
                uit.append("***" if s[pos:].strip() else s[pos:])
                break
            uit.append("***" if s[pos:m.start()].strip() else s[pos:m.start()])
            uit.append(m.group(0))
            pos = m.end()
            st.pem = False
            continue
        if st.geheim:
            m = _sluit_rx(st.geheim).search(s, pos)
            if not m:
                uit.append("***" if s[pos:].strip() else s[pos:])
                break
            uit.append("***" if s[pos:m.start()].strip() else s[pos:m.start()])
            uit.append(m.group(0))
            _dicht(st, _norm(st.geheim))
            st.geheim = None
            pos = m.end()
            continue
        mt = _TAG.search(s, pos)
        mp = _PEM_BEGIN.search(s, pos)
        elem = st.stapel[-1] if st.stapel else ""
        if mp and (not mt or mp.start() < mt.start()):
            uit.append(_tekst_inhoud(s[pos:mp.start()], elem, st.stapel))
            uit.append(mp.group(0))
            st.pem = True
            st.open = None
            pos = mp.end()
            continue
        if not mt:
            uit.append(_tekst_inhoud(s[pos:], elem, st.stapel))
            break
        tekst = s[pos:mt.start()]
        uit.append(_tekst_inhoud(tekst, elem, st.stapel))
        lt, slash, naam, attrs, zelf, gt = mt.groups()
        nn = _norm(naam)
        pos = mt.end()
        if slash:
            if st.open == nn:
                _noteer_broer(st, nn, tekst)
            _dicht(st, nn)
            st.open = None
            uit.append(mt.group(0))
            continue
        st.open = None
        cont = _in_container(st.stapel, st.containers)
        rol, groep = _paar(nn)
        geheim = (is_geheime_naam(naam) or nn in _PSK_VLAG or (cont and nn not in _STRUCTUUR)
                  or (rol == "waarde" and groep in st.broer.get(len(st.stapel), ())))
        if geheim and nn == "tls" and not cont and not _sluit_rx(naam).search(s, pos):
            geheim = False          # <tls> dat hier alleen opengaat (IDS eveLog/tls): elk kind apart; een sleutel erin vangt PEM/base64
        uit.append(lt + naam + _attrs(attrs, cont or is_geheime_naam(naam)) + zelf + gt)
        if zelf:
            continue
        st.stapel.append(nn)
        del st.stapel[:-64]
        if geheim:
            m = _sluit_rx(naam).search(s, pos)
            if m:
                uit.append("***" if s[pos:m.start()].strip() else s[pos:m.start()])
                uit.append(m.group(0))
                _noteer_broer(st, nn, s[pos:m.start()])
                _dicht(st, nn)
                pos = m.end()
            else:
                uit.append("***" if s[pos:].strip() else s[pos:])
                st.geheim = naam
                break
        else:
            st.open = nn
    return "".join(uit)


def maskeer_tekst(t, containers=True):
    """§2.6 de diff-tekst van ext24 maskeren (uitvoer: *** zoals vroeger). Regel per regel met een toestand (een geheim element of een
    privésleutel die over regels loopt, de open elementen, de naambroers), met diff-voorvoegsels (+, -, spatie, @@) en ook
    HTML-geëscapet (&lt;tag&gt;). Elk stuk begint met de elementen die er al open waren (zijn sluittags zonder opentag).
    containers=False: onder een container telt alleen een ouder met een geheime naam, niet de bekende lijsten (ACME-accounts, IDS
    fileTags): dan blijft alleen weg wat een geheimregel wegnam (naam, naambroer, PEM, crypt, base64, entropie, URL), nooit een gewone
    waarde die alleen in zo'n lijst stond (hermaskeer gebruikt dat voor de tekst buiten de eigen rij)."""
    regels = str(t or "").split("\n")
    uit = []

    def stand(i):                               # de toestand aan het begin van het stuk dat op regel i begint
        j = i
        while j < len(regels) and not regels[j].startswith("@@"):
            j += 1
        return _Stand(_voorouders(regels[i:j]), containers)
    st = stand(0)
    for i, regel in enumerate(regels):
        if regel.startswith("@@"):
            st = stand(i + 1)                   # nieuw stuk: de toestand van het vorige geldt niet
            uit.append(regel)
            continue
        voor, kern = (regel[:1], regel[1:]) if regel[:1] in ("+", "-", " ") else ("", regel)
        if _B64_REGEL.match(kern.strip()) and not st.pem and not st.geheim:
            uit.append(voor + "***")            # een stuk base64 of hex (een stuk kan midden in een waarde beginnen)
            continue
        k = _regel(kern, st)
        if k.strip() and k.strip() != "***" and _restscan("regel", k):
            k = "***"
        uit.append(voor + k)
    return "\n".join(uit)
