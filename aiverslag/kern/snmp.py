# kern/snmp.py — SNMP-beheerder (client) voor de prestaties (ext54): GET, GETNEXT en GETBULK over UDP, SNMPv2c en SNMPv3 (USM),
# in pure Python. Alleen de standaardbibliotheek; `cryptography` pas bij authPriv (DES/AES) en dan uit hazmat.decrepit, zodat er
# nooit een CryptographyDeprecationWarning in het journaal komt. Geen threads en geen globale sockets: één Sessie per thread.
#   BER     eigen encoder en decoder met harde grenzen (diepte 16, 10.000 elementen per bericht, getallen tot 9 bytes, geen
#           onbepaalde lengte, hoogstens 65.507 bytes): een kapot of vijandig pakket geeft SnmpFout('protocol'), nooit een andere
#           fout en nooit een lus
#   Sessie  een verbonden UDP-socket (de kernel laat alleen datagrammen van doel:poort door), request-id (bij v3 ook msgID)
#           nagekeken, een harde tijdsgrens: elk verzoek wacht hoogstens `timeout` op een monotone klok (andere datagrammen
#           verlengen dat niet), hoogstens `pogingen` keer; een walk heeft daarbovenop één grens voor het geheel
#   SNMPv3  engine-ontdekking (RFC 3414 §4), het tijdvenster (één keer opnieuw synchroniseren), de digest van elk antwoord
#           nagekeken vóór de inhoud telt, een antwoord met een lager beveiligingsniveau dan gevraagd telt niet. HMAC-MD5/SHA-96
#           (RFC 3414), HMAC-SHA-2 (RFC 7860), DES-CBC (RFC 3414) en AES-128-CFB (RFC 3826); de privacysleutel is de gelokaliseerde
#           sleutel van de auth-hash, ingekort tot 16 bytes (zoals net-snmp)
# Waarden: INTEGER → int, OCTET STRING en Opaque → bytes, NULL en noSuchObject/noSuchInstance/endOfMibView → None,
# OBJECT IDENTIFIER → "1.3.6…", IpAddress → "a.b.c.d", Counter32/Gauge32/TimeTicks/Counter64 → int (TimeTicks in honderdsten).
# Community, wachtwoorden en sleutels komen nooit in een foutmelding, repr of log.
import os
import hmac
import math
import time
import socket
import struct
import hashlib
import threading
import ipaddress
from collections import OrderedDict

VERSIE = "54.0"
MAX_DATAGRAM = 65507
MAX_DIEPTE = 16
MAX_ELEMENTEN = 10000
MAX_INT_BYTES = 9
MAX_OID_DELEN = 128
MAX_OIDS = 64                      # per get()
TIJDVENSTER = 150                  # s, RFC 3414 §3.2
MIN_WACHTWOORD = 8                 # zoals net-snmp
ONTVANGBUFFER = 256 * 1024

INTEGER, OCTET_STRING, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NOSUCHOBJECT, NOSUCHINSTANCE, ENDOFMIBVIEW = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, SET, GETBULK, INFORM, TRAP2, REPORT = 0xA0, 0xA1, 0xA2, 0xA3, 0xA5, 0xA6, 0xA7, 0xA8
PDUS = (GET, GETNEXT, RESPONSE, SET, GETBULK, INFORM, TRAP2, REPORT)
UITZONDERINGEN = (NOSUCHOBJECT, NOSUCHINSTANCE, ENDOFMIBVIEW)
_ONGETEKEND = {COUNTER32: 0xFFFFFFFF, GAUGE32: 0xFFFFFFFF, TIMETICKS: 0xFFFFFFFF, COUNTER64: 0xFFFFFFFFFFFFFFFF}
_MAX31 = 0x7FFFFFFF

AUTH = {"MD5": ("md5", 12), "SHA": ("sha1", 12), "SHA224": ("sha224", 16), "SHA256": ("sha256", 24), "SHA384": ("sha384", 32),
        "SHA512": ("sha512", 48)}
PRIV = ("DES", "AES")
FOUTSTATUS = {1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr", 6: "noAccess", 7: "wrongType", 8: "wrongLength",
              9: "wrongEncoding", 10: "wrongValue", 11: "noCreation", 12: "inconsistentValue", 13: "resourceUnavailable",
              14: "commitFailed", 15: "undoFailed", 16: "authorizationError", 17: "notWritable", 18: "inconsistentName"}
_USM = "1.3.6.1.6.3.15.1.1."
RAPPORTEN = {_USM + "1.0": "niveau", _USM + "2.0": "tijd", _USM + "3.0": "gebruiker", _USM + "4.0": "engine", _USM + "5.0": "digest",
             _USM + "6.0": "ontsleutel", "1.3.6.1.6.3.12.1.4.0": "context", "1.3.6.1.6.3.12.1.5.0": "context"}
_SLEUTELS = OrderedDict()          # (auth, sha256(wachtwoord), engineID) → gelokaliseerde sleutel; de rek van 1 MB kost ±5 ms
_SLEUTELS_MAX = 64
_SLOT = threading.Lock()


class SnmpFout(Exception):
    """soort: timeout | auth | protocol | toestel | invoer; str(fout) is een korte Nederlandse tekst, zonder geheimen."""
    SOORTEN = ("timeout", "auth", "protocol", "toestel", "invoer")

    def __init__(self, soort, tekst):
        super().__init__(tekst)
        self.soort = soort if soort in self.SOORTEN else "protocol"
        self.tekst = tekst


class _Negeer(SnmpFout):
    """Een datagram dat niet telt (kapot, verkeerde digest, te laag niveau …): verder wachten, de reden onthouden."""


_OPNIEUW = object()                # v3: tijdvenster of engine bijgewerkt, het verzoek nog één keer sturen


def _ongeldig(reden=""):
    return SnmpFout("protocol", "ongeldig antwoord" + (f" ({reden})" if reden else ""))


def _bytes(x, wat="waarde"):
    if isinstance(x, str):
        return x.encode("utf-8")
    if isinstance(x, (bytes, bytearray, memoryview)):
        return bytes(x)
    raise SnmpFout("invoer", f"{wat} moet tekst of bytes zijn")


def _sec(t):
    return f"{t:g}".replace(".", ",")


# ------------------------------------------------------------------ OID's
def oid_tuple(s):
    """'1.3.6.1', '.1.3.6.1' of (1, 3, 6, 1) → (1, 3, 6, 1). Werpt SnmpFout('invoer')."""
    if isinstance(s, str):
        delen = s.strip().lstrip(".").split(".")
        if not all(d.isascii() and d.isdigit() for d in delen):
            raise SnmpFout("invoer", "ongeldige OID")
        t = tuple(int(d) for d in delen)
    elif isinstance(s, (tuple, list)) and all(isinstance(x, int) and not isinstance(x, bool) for x in s):
        t = tuple(s)
    else:
        raise SnmpFout("invoer", "ongeldige OID")
    if not 2 <= len(t) <= MAX_OID_DELEN or t[0] > 2 or (t[0] < 2 and t[1] >= 40) or any(x < 0 or x > 0xFFFFFFFF for x in t) \
            or t[0] * 40 + t[1] > 0xFFFFFFFF:
        raise SnmpFout("invoer", "ongeldige OID")
    return t


def oid_str(t):
    return ".".join(map(str, oid_tuple(t)))


def onder(oid, wortel):
    """Ligt oid strikt binnen de deelboom van wortel?"""
    o, w = oid_tuple(oid), oid_tuple(wortel)
    return len(o) > len(w) and o[:len(w)] == w


def _t(s):                         # een OID uit de eigen decoder (altijd geldig) als tuple
    return tuple(map(int, s.split(".")))


# ------------------------------------------------------------------ BER: coderen
def _lengte(n):
    if n < 0x80:
        return bytes((n,))
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes((0x80 | len(b),)) + b


def _tlv(tag, inhoud):
    return bytes((tag,)) + _lengte(len(inhoud)) + inhoud


def _int(v):
    return _tlv(INTEGER, v.to_bytes((v + (v < 0)).bit_length() // 8 + 1, "big", signed=True))


def _oid_inhoud(t):
    uit = bytearray()
    for x in (t[0] * 40 + t[1],) + tuple(t[2:]):
        stuk = [x & 0x7F]
        x >>= 7
        while x:
            stuk.append(0x80 | (x & 0x7F))
            x >>= 7
        uit += bytes(reversed(stuk))
    return bytes(uit)


def codeer(tag, waarde=None):
    """Eén BER-element: codeer(INTEGER, 5), codeer(OID, '1.3.6.1'), codeer(SEQUENCE, [(INTEGER, 1), …]) … (zoals ontleed() het
    teruggeeft). Werpt SnmpFout('invoer') bij een waarde buiten het bereik van het type."""
    if not isinstance(tag, int) or not 0 <= tag <= 0xFF or tag & 0x1F == 0x1F:
        raise SnmpFout("invoer", "onbekend BER-type")
    if tag & 0x20:
        try:
            return _tlv(tag, b"".join(codeer(t, w) for t, w in waarde))
        except (TypeError, ValueError):
            raise SnmpFout("invoer", "samengesteld element verwacht een lijst van (tag, waarde)") from None
    if tag == INTEGER or tag in _ONGETEKEND:
        laag, hoog = (-2 ** 31, _MAX31) if tag == INTEGER else (0, _ONGETEKEND[tag])
        if not isinstance(waarde, int) or isinstance(waarde, bool) or not laag <= waarde <= hoog:
            raise SnmpFout("invoer", "getal buiten het bereik van het type")
        return _int(waarde) if tag == INTEGER else _tlv(tag, waarde.to_bytes(waarde.bit_length() // 8 + 1, "big"))
    if tag == OID:
        return _tlv(OID, _oid_inhoud(oid_tuple(waarde)))
    if tag == IPADDRESS:
        try:
            return _tlv(IPADDRESS, ipaddress.IPv4Address(waarde).packed)
        except (ValueError, TypeError):
            raise SnmpFout("invoer", "ongeldig IPv4-adres") from None
    if tag == NULL or tag in UITZONDERINGEN:
        return _tlv(tag, b"")
    return _tlv(tag, _bytes(waarde if waarde is not None else b""))


# ------------------------------------------------------------------ BER: ontleden
class _Lezer:
    """Leest één bericht: telt de elementen en bewaakt de diepte; elke afwijking is SnmpFout('protocol')."""
    __slots__ = ("b", "n")

    def __init__(self, b):
        self.b, self.n = b, 0

    def kop(self, i, eind):
        b = self.b
        if eind - i < 2:
            raise _ongeldig("afgekapt")
        tag, n = b[i], b[i + 1]
        if tag & 0x1F == 0x1F:
            raise _ongeldig("onbekende tag")
        i += 2
        if n & 0x80:
            k = n & 0x7F
            if k == 0:
                raise _ongeldig("onbepaalde lengte")
            if k > 4 or eind - i < k:
                raise _ongeldig("lengte")
            n = int.from_bytes(b[i:i + k], "big")
            i += k
        if n > eind - i:
            raise _ongeldig("lengte voorbij het einde")
        self.n += 1
        if self.n > MAX_ELEMENTEN:
            raise _ongeldig("te veel elementen")
        return tag, i, i + n

    def kinderen(self, s, e):
        uit = []
        while s < e:
            t, a, z = self.kop(s, e)
            uit.append((t, a, z))
            s = z
        return uit

    def boom(self, tag, s, e, diepte):
        if tag & 0x20:
            if diepte >= MAX_DIEPTE:
                raise _ongeldig("te diep genest")
            return tag, [self.boom(t, a, z, diepte + 1) for t, a, z in self.kinderen(s, e)]
        return tag, _waarde(tag, self.b[s:e])


def _oid_lees(r):
    if not r or r[-1] & 0x80:
        raise _ongeldig("OID")
    delen, x, n = [], 0, 0
    for c in r:
        x = (x << 7) | (c & 0x7F)
        n += 1
        if n > 5 or x > 0xFFFFFFFF:
            raise _ongeldig("OID-deel te groot")
        if not c & 0x80:
            delen.append(x)
            x = n = 0
    if len(delen) >= MAX_OID_DELEN:
        raise _ongeldig("OID te lang")
    a = min(delen[0] // 40, 2)
    return ".".join(map(str, [a, delen[0] - 40 * a] + delen[1:]))


def _waarde(tag, r):
    if tag == INTEGER or tag in _ONGETEKEND:
        if not 0 < len(r) <= MAX_INT_BYTES:
            raise _ongeldig("getal")
        if tag == INTEGER:
            return int.from_bytes(r, "big", signed=True)
        return int.from_bytes(r, "big") & _ONGETEKEND[tag]     # ook een agent die de voorloopnul vergeet
    if tag == OID:
        return _oid_lees(r)
    if tag == IPADDRESS:
        if len(r) != 4:
            raise _ongeldig("IpAddress")
        return "%d.%d.%d.%d" % tuple(r)
    if tag == NULL or tag in UITZONDERINGEN:
        if r:
            raise _ongeldig("NULL met inhoud")
        return None
    return bytes(r)


def ontleed(data):
    """Eén BER-element (het hele buffer) → (tag, waarde); samengesteld → (tag, [(tag, waarde), …]). Werpt SnmpFout('protocol')."""
    b = _bytes(data)
    if len(b) > MAX_DATAGRAM:
        raise _ongeldig("te groot")
    L = _Lezer(b)
    tag, s, e = L.kop(0, len(b))
    if e != len(b):
        raise _ongeldig("bytes na het einde")
    return L.boom(tag, s, e, 0)


def _pdu_uit(boom):
    tag, k = boom
    if tag not in PDUS or len(k) != 4 or any(x[0] != INTEGER for x in k[:3]) or k[3][0] != SEQUENCE:
        raise _ongeldig("PDU")
    vbs = []
    for vb in k[3][1]:
        if vb[0] != SEQUENCE or len(vb[1]) != 2 or vb[1][0][0] != OID or vb[1][1][0] & 0x20:
            raise _ongeldig("varbind")
        vbs.append((vb[1][0][1], vb[1][1][0], vb[1][1][1]))
    return {"tag": tag, "reqid": k[0][1], "status": k[1][1], "index": k[2][1], "vbs": vbs}


def _scoped_uit(boom):
    tag, k = boom
    if tag != SEQUENCE or len(k) != 3 or k[0][0] != OCTET_STRING or k[1][0] != OCTET_STRING:
        raise _ongeldig("scopedPDU")
    return {"ctx_eid": k[0][1], "ctx_naam": k[1][1], "pdu": _pdu_uit(k[2])}


def _scoped_lees(pt):
    """De ontsleutelde scopedPDU; wat na het eerste element staat (DES-opvulling) telt niet."""
    L = _Lezer(pt)
    tag, s, e = L.kop(0, len(pt))
    return _scoped_uit(L.boom(tag, s, e, 0))


def ontleed_bericht(data):
    """Een SNMP-bericht in delen: v2c {'versie', 'community', 'pdu'}; v3 met de kop, de USM-velden (en de plaats van de digest)
    en 'scoped' (leesbaar) of 'versleuteld' (bytes). Werpt SnmpFout('protocol')."""
    b = _bytes(data)
    if not b or len(b) > MAX_DATAGRAM:
        raise _ongeldig("lengte")
    L = _Lezer(b)
    tag, s, e = L.kop(0, len(b))
    if tag != SEQUENCE or e != len(b):
        raise _ongeldig("geen SNMP-bericht")
    k = L.kinderen(s, e)
    if len(k) < 3 or k[0][0] != INTEGER:
        raise _ongeldig("geen SNMP-bericht")
    stuk = lambda x: b[x[1]:x[2]]                 # noqa: E731
    versie = _waarde(INTEGER, stuk(k[0]))
    if versie == 1:
        if len(k) != 3 or k[1][0] != OCTET_STRING:
            raise _ongeldig("v2c")
        return {"versie": "2c", "community": stuk(k[1]), "pdu": _pdu_uit(L.boom(*k[2], 1))}
    if versie != 3 or len(k) != 4:
        raise _ongeldig("onbekende SNMP-versie")
    g = L.boom(*k[1], 1)
    if g[0] != SEQUENCE or [x[0] for x in g[1]] != [INTEGER, INTEGER, OCTET_STRING, INTEGER] or len(g[1][2][1]) != 1 \
            or k[2][0] != OCTET_STRING:
        raise _ongeldig("v3-kop")
    ut, us, ue = L.kop(k[2][1], k[2][2])
    u = L.kinderen(us, ue) if ut == SEQUENCE and ue == k[2][2] else []
    if [x[0] for x in u] != [OCTET_STRING, INTEGER, INTEGER, OCTET_STRING, OCTET_STRING, OCTET_STRING]:
        raise _ongeldig("USM")
    m = {"versie": "3", "msgid": g[1][0][1], "maxsize": g[1][1][1], "flags": g[1][2][1][0], "model": g[1][3][1], "eid": stuk(u[0]),
         "boots": _waarde(INTEGER, stuk(u[1])), "tijd": _waarde(INTEGER, stuk(u[2])), "user": stuk(u[3]), "authp": stuk(u[4]),
         "auth_pos": (u[4][1], u[4][2]), "privp": stuk(u[5]), "scoped": None, "versleuteld": None}
    if not all(0 <= m[x] <= _MAX31 for x in ("msgid", "maxsize", "model", "boots", "tijd")) or len(m["eid"]) > 32 or len(m["user"]) > 32:
        raise _ongeldig("v3-kop")
    if k[3][0] == OCTET_STRING:
        m["versleuteld"] = stuk(k[3])
    elif k[3][0] == SEQUENCE:
        m["scoped"] = _scoped_uit(L.boom(*k[3], 1))
    else:
        raise _ongeldig("scopedPDU")
    return m


def _pdu(tag, reqid, oids, a=0, b=0):
    vbl = b"".join(_tlv(SEQUENCE, _tlv(OID, _oid_inhoud(t)) + b"\x05\x00") for t in oids)
    return _tlv(tag, _int(reqid) + _int(a) + _int(b) + _tlv(SEQUENCE, vbl))


# ------------------------------------------------------------------ traps (ext59): ontvangen, nooit versturen
# De client hierboven verandert niet: ontleed_bericht() kent nog altijd alleen v2c en v3 en PDUS bevat geen v1-Trap-PDU. Een
# trap-ontvanger gebruikt ontleed_trap(); v1 wordt vertaald volgens RFC 3584 §3.1 (generiek 0–5 → snmpTrapOID 1.3.6.1.6.3.1.1.5.(g+1),
# 6 → enterprise.0.specifiek). SNMPv3 komt pas in een latere fase: ontleed_trap() geeft dan alleen {'versie': '3'}.
TRAP1 = 0xA4
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"
TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
TRAP_ENTERPRISE = "1.3.6.1.6.3.1.1.4.3.0"
TRAP_ADRES = "1.3.6.1.6.3.18.1.3.0"                 # snmpTrapAddress.0 (RFC 3584): de agent-addr van een v1-trap
GENERIEK = "1.3.6.1.6.3.1.1.5."


def _varbinds(boom):
    if boom[0] != SEQUENCE:
        raise _ongeldig("varbinds")
    vbs = []
    for vb in boom[1]:
        if vb[0] != SEQUENCE or len(vb[1]) != 2 or vb[1][0][0] != OID or vb[1][1][0] & 0x20:
            raise _ongeldig("varbind")
        vbs.append((vb[1][0][1], vb[1][1][0], vb[1][1][1]))
    return vbs


def _trap1_uit(boom):
    """De v1-Trap-PDU (0xA4): enterprise, agent-addr, generic-trap, specific-trap, time-stamp, varbinds →
    {tag, enterprise, agent, generiek, specifiek, tijd, vbs}."""
    tag, k = boom
    if tag != TRAP1 or len(k) != 6 or [x[0] for x in k[:5]] != [OID, IPADDRESS, INTEGER, INTEGER, TIMETICKS]:
        raise _ongeldig("v1-trap")
    if not 0 <= k[2][1] <= 6 or not 0 <= k[3][1] <= _MAX31:
        raise _ongeldig("v1-trap")
    return {"tag": TRAP1, "enterprise": k[0][1], "agent": k[1][1], "generiek": k[2][1], "specifiek": k[3][1], "tijd": k[4][1],
            "vbs": _varbinds(k[5])}


def trap1_oid(enterprise, generiek, specifiek):
    """RFC 3584 §3.1: de snmpTrapOID van een v1-trap."""
    if generiek < 6:
        return GENERIEK + str(generiek + 1)
    return f"{enterprise}.0.{specifiek}"


def ontleed_trap(data):
    """Een ontvangen trap → {versie: '1'|'2c', pdu: 'trap'|'trap2'|'inform', community (bytes), reqid, uptime, trap_oid, vbs, agent?,
    enterprise?}; v1 vertaald naar de vorm van v2c (vbs zonder sysUpTime.0 en snmpTrapOID.0, met snmpTrapAddress.0 en
    snmpTrapEnterprise.0 erbij). SNMPv3 → {'versie': '3'} (nog niet ondersteund). Werpt SnmpFout('protocol') bij alles wat geen
    geldige trap is (ook een GET of RESPONSE). De community staat alleen in het antwoord, nooit in een fouttekst."""
    b = _bytes(data)
    if not b or len(b) > MAX_DATAGRAM:
        raise _ongeldig("lengte")
    L = _Lezer(b)
    tag, s, e = L.kop(0, len(b))
    if tag != SEQUENCE or e != len(b):
        raise _ongeldig("geen SNMP-bericht")
    k = L.kinderen(s, e)
    if len(k) < 3 or k[0][0] != INTEGER:
        raise _ongeldig("geen SNMP-bericht")
    versie = _waarde(INTEGER, b[k[0][1]:k[0][2]])
    if versie == 3:
        return {"versie": "3"}
    if versie not in (0, 1) or len(k) != 3 or k[1][0] != OCTET_STRING:
        raise _ongeldig("onbekende SNMP-versie")
    community = b[k[1][1]:k[1][2]]
    pdu = L.boom(*k[2], 1)
    if versie == 0:
        p = _trap1_uit(pdu)
        oid = trap1_oid(p["enterprise"], p["generiek"], p["specifiek"])
        vbs = list(p["vbs"]) + [(TRAP_ADRES, IPADDRESS, p["agent"]), (TRAP_ENTERPRISE, OID, p["enterprise"])]
        return {"versie": "1", "pdu": "trap", "community": community, "reqid": None, "uptime": p["tijd"], "trap_oid": oid, "vbs": vbs,
                "agent": p["agent"], "enterprise": p["enterprise"], "generiek": p["generiek"], "specifiek": p["specifiek"]}
    if pdu[0] not in (TRAP2, INFORM):
        raise _ongeldig("geen trap")
    p = _pdu_uit(pdu)
    vbs = p["vbs"]
    if len(vbs) < 2 or vbs[0][0] != SYS_UPTIME or vbs[0][1] != TIMETICKS or vbs[1][0] != TRAP_OID or vbs[1][1] != OID:
        raise _ongeldig("trap zonder sysUpTime.0 en snmpTrapOID.0")
    return {"versie": "2c", "pdu": "inform" if pdu[0] == INFORM else "trap2", "community": community, "reqid": p["reqid"],
            "uptime": vbs[0][2], "trap_oid": vbs[1][2], "vbs": vbs[2:]}


# ------------------------------------------------------------------ USM: sleutels en versleuteling
def _auth_naam(auth):
    a = str(auth or "").strip().upper().replace("-", "").replace("_", "")
    a = {"SHA1": "SHA", "HMACSHA": "SHA", "HMACMD5": "MD5"}.get(a, a)
    if a in ("", "NONE", "GEEN"):
        return None
    if a not in AUTH:
        raise SnmpFout("invoer", "onbekend auth-protocol (MD5, SHA, SHA224, SHA256, SHA384 of SHA512)")
    return a


def _priv_naam(priv):
    p = str(priv or "").strip().upper().replace("-", "").replace("_", "")
    p = {"AES128": "AES", "CFB128AES128": "AES", "DESCBC": "DES"}.get(p, p)
    if p in ("", "NONE", "GEEN"):
        return None
    if p not in PRIV:
        raise SnmpFout("invoer", "niet ondersteund privacy-protocol (alleen DES en AES-128)")
    return p


def sleutel_uit_wachtwoord(auth, wachtwoord):
    """Ku (RFC 3414 A.2, RFC 7860): de hash over de eerste 1.048.576 bytes van het herhaalde wachtwoord."""
    a, pw = _auth_naam(auth), _bytes(wachtwoord, "wachtwoord")
    if not a or not pw:
        raise SnmpFout("invoer", "auth-protocol en wachtwoord nodig")
    n = 1048576
    return hashlib.new(AUTH[a][0], (pw * (n // len(pw) + 1))[:n]).digest()


def lokaliseer(auth, ku, engine_id):
    """Kul = H(Ku || engineID || Ku)."""
    h = AUTH[_auth_naam(auth)][0]
    return hashlib.new(h, ku + bytes(engine_id) + ku).digest()


def lokale_sleutel(auth, wachtwoord, engine_id):
    """De gelokaliseerde sleutel, uit een kleine LRU (sleutel van de cache: de hash van het wachtwoord, niet het wachtwoord)."""
    a, pw = _auth_naam(auth), _bytes(wachtwoord, "wachtwoord")
    k = (a, hashlib.sha256(pw).digest(), bytes(engine_id))
    with _SLOT:
        if k in _SLEUTELS:
            _SLEUTELS.move_to_end(k)
            return _SLEUTELS[k]
    kul = lokaliseer(a, sleutel_uit_wachtwoord(a, pw), engine_id)
    with _SLOT:
        _SLEUTELS[k] = kul
        while len(_SLEUTELS) > _SLEUTELS_MAX:
            _SLEUTELS.popitem(last=False)
    return kul


def _cipher():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        raise SnmpFout("invoer", "versleuteling (authPriv) vraagt het pakket cryptography") from None
    return Cipher, algorithms, modes


def _des(sleutel, iv, data, versleutel):
    """DES-CBC (RFC 3414 §8): TripleDES met drie keer dezelfde sleutel is enkele DES."""
    Cipher, algorithms, modes = _cipher()
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:                          # oude cryptography zonder decrepit (en zonder waarschuwing)
        TripleDES = algorithms.TripleDES
    c = Cipher(TripleDES(sleutel * 3), modes.CBC(iv))
    x = c.encryptor() if versleutel else c.decryptor()
    return x.update(data) + x.finalize()


def _aes_cfb(sleutel, iv, data, versleutel, zelf=False):
    """AES-128-CFB128 (RFC 3826). Zonder decrepit.CFB: CFB met de hand, op AES-ECB."""
    Cipher, algorithms, modes = _cipher()
    CFB = None
    if not zelf:
        try:
            from cryptography.hazmat.decrepit.ciphers.modes import CFB
        except ImportError:
            CFB = None
    if CFB is not None:
        c = Cipher(algorithms.AES(sleutel), CFB(iv))
        x = c.encryptor() if versleutel else c.decryptor()
        return x.update(data) + x.finalize()
    e = Cipher(algorithms.AES(sleutel), modes.ECB()).encryptor()
    uit, vorig = bytearray(), iv
    for i in range(0, len(data), 16):
        blok = data[i:i + 16]
        c = bytes(a ^ b for a, b in zip(blok, e.update(vorig)))
        uit += c
        vorig = c if versleutel else blok        # het vorige blok cijfertekst
    return bytes(uit)


# ------------------------------------------------------------------ doel en sessie
class Doel:
    """Waar en hoe: adres (IPv4, IPv6 of naam), poort, versie '2c' (community) of '3' (gebruiker, auth, priv). Werpt
    SnmpFout('invoer'). repr() toont geen community en geen wachtwoorden."""

    def __init__(self, adres, poort=161, versie="2c", community="public", gebruiker=None, auth=None, auth_wachtwoord=None,
                 priv=None, priv_wachtwoord=None, context=""):
        a = str(adres or "").strip()
        if a.startswith("[") and a.endswith("]"):
            a = a[1:-1]
        if not a or len(a) > 253 or any(c.isspace() or ord(c) < 32 for c in a):
            raise SnmpFout("invoer", "ongeldig adres")
        try:
            p = int(poort)
        except (TypeError, ValueError):
            p = 0
        if isinstance(poort, bool) or not 0 < p < 65536:
            raise SnmpFout("invoer", "ongeldige poort")
        v = {"2": "2c", "2c": "2c", "3": "3"}.get(str(versie).strip().lower().lstrip("v"))
        if not v:
            raise SnmpFout("invoer", "SNMP-versie moet 2c of 3 zijn")
        au, pr = _auth_naam(auth), _priv_naam(priv)
        if pr and not au:
            raise SnmpFout("invoer", "privacy (priv) zonder authenticatie kan niet (SNMPv3)")
        if v == "2c" and not 1 <= len(_bytes(community or b"", "community")) <= 255:
            raise SnmpFout("invoer", "community ontbreekt of is te lang")
        if v == "3":
            if not 1 <= len(_bytes(gebruiker or b"", "gebruiker")) <= 32:
                raise SnmpFout("invoer", "SNMPv3-gebruiker ontbreekt of is te lang (1 tot 32 tekens)")
            if au and len(_bytes(auth_wachtwoord or b"", "wachtwoord")) < MIN_WACHTWOORD:
                raise SnmpFout("invoer", f"auth-wachtwoord ontbreekt of is te kort (minstens {MIN_WACHTWOORD} tekens)")
            if pr and len(_bytes(priv_wachtwoord or b"", "wachtwoord")) < MIN_WACHTWOORD:
                raise SnmpFout("invoer", f"priv-wachtwoord ontbreekt of is te kort (minstens {MIN_WACHTWOORD} tekens)")
        if len(_bytes(context or b"", "context")) > 32:
            raise SnmpFout("invoer", "context te lang (hoogstens 32 tekens)")
        self.adres, self.poort, self.versie, self.community = a, p, v, community
        self.gebruiker, self.auth, self.auth_wachtwoord = gebruiker, au, auth_wachtwoord
        self.priv, self.priv_wachtwoord, self.context = pr, priv_wachtwoord, context or ""

    @property
    def niveau(self):
        return "authPriv" if self.priv else "authNoPriv" if self.auth else "noAuthNoPriv"

    def __repr__(self):
        d = [f"adres={self.adres!r}", f"poort={self.poort}", f"versie={self.versie!r}"]
        if self.versie == "2c":
            d.append("community='***'")
        else:
            d += [f"gebruiker={self.gebruiker!r}", f"auth={self.auth!r}"] + (["auth_wachtwoord='***'"] if self.auth_wachtwoord else []) \
                 + [f"priv={self.priv!r}"] + (["priv_wachtwoord='***'"] if self.priv_wachtwoord else [])
            if self.context:
                d.append(f"context={self.context!r}")
        return "Doel(" + ", ".join(d) + ")"

    __str__ = __repr__


def _kort(ex):
    s = str(ex) or type(ex).__name__
    for k, v in (("Connection refused", "verbinding geweigerd"), ("No route to host", "geen route naar het toestel"),
                 ("Network is unreachable", "netwerk onbereikbaar"), ("Name or service not known", "naam niet gevonden"),
                 ("Temporary failure in name resolution", "naam (nu) niet op te zoeken")):
        if k in s:
            return v
    return s[:120]


def _is_ip(x):
    try:
        ipaddress.ip_address(x.split("%")[0])
        return True
    except ValueError:
        return False


class Sessie:
    """Eén doel, één verbonden UDP-socket. get(), getnext() en walk() werpen SnmpFout; .engine (v3: id in hex, boots, time),
    .rtt_ms (de laatste uitwisseling) en .afgekapt (de laatste walk is niet tot het einde gelopen) na elke vraag."""

    def __init__(self, doel, timeout=2.0, pogingen=2):
        if not isinstance(doel, Doel):
            raise SnmpFout("invoer", "doel moet een Doel zijn")
        try:
            timeout, pogingen = float(timeout), int(pogingen)
        except (TypeError, ValueError):
            raise SnmpFout("invoer", "ongeldige timeout of pogingen") from None
        if not 0 < timeout <= 60 or not 1 <= pogingen <= 10:
            raise SnmpFout("invoer", "timeout tussen 0 en 60 s, pogingen tussen 1 en 10")
        self.doel, self.timeout, self.pogingen = doel, timeout, pogingen
        self.engine, self.rtt_ms, self.afgekapt = None, None, False
        self._sok, self._adressen, self._ai = None, None, 0
        r = int.from_bytes(os.urandom(16), "big")
        self._id = (r & 0x3FFFFFFF) + 1
        self._salt = r >> 64                      # AES: 64 bits; DES: de laagste 32
        self._eid, self._boots, self._laatst, self._tijd0, self._t0 = None, 0, 0, 0, 0.0
        self._ak = self._pk = None

    def __repr__(self):
        return f"Sessie({self.doel!r}, timeout={self.timeout:g}, pogingen={self.pogingen})"

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.sluit()

    def sluit(self):
        if self._sok is not None:
            try:
                self._sok.close()
            finally:
                self._sok = None

    # ---- socket en uitwisseling
    def _open(self):
        if self._sok is not None:
            return self._sok
        d = self.doel
        if self._adressen is None:
            try:
                self._adressen = socket.getaddrinfo(d.adres, d.poort, 0, socket.SOCK_DGRAM, socket.IPPROTO_UDP,
                                                    socket.AI_NUMERICHOST if _is_ip(d.adres) else 0)
            except socket.gaierror as ex:
                if ex.errno == socket.EAI_NONAME:
                    raise SnmpFout("invoer", f"naam niet gevonden: {d.adres}") from None
                raise SnmpFout("timeout", f"naam niet op te zoeken: {d.adres} ({_kort(ex)})") from None
            except UnicodeError:
                raise SnmpFout("invoer", "ongeldig adres") from None
            self._ai = 0
        laatste = None
        while self._ai < len(self._adressen):
            fam, typ, proto, _, adr = self._adressen[self._ai]
            s = socket.socket(fam, typ, proto)
            try:
                try:
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, ONTVANGBUFFER)
                except OSError:
                    pass
                s.connect(adr)                    # de kernel laat voortaan alleen datagrammen van adr door
            except OSError as ex:
                s.close()
                laatste = ex
                self._ai += 1
                continue
            self._sok = s
            return s
        self._ai = 0
        raise SnmpFout("timeout", f"geen verbinding met {d.adres}: {_kort(laatste) if laatste else 'geen adres'}")

    def _volgend_adres(self):
        """Poort dicht (ICMP) op dit adres: het volgende adres van de naam proberen (localhost → ::1 en 127.0.0.1)."""
        self.sluit()
        if self._adressen and self._ai + 1 < len(self._adressen):
            self._ai += 1
            return True
        self._ai = 0
        return False

    def _nieuw_id(self):
        self._id = self._id % _MAX31 + 1
        return self._id

    def _wissel(self, maak, past, grens):
        """Hoogstens `pogingen` keer sturen; per poging hoogstens `timeout` wachten (en nooit voorbij grens). past(data) geeft het
        antwoord, None (niet voor ons) of werpt _Negeer (telt niet) of SnmpFout (definitief)."""
        afgewezen, dicht, poging = None, False, 0
        while poging < self.pogingen:
            nu = time.monotonic()
            if nu >= grens:
                break
            s = self._open()
            pakket = maak()
            if len(pakket) > MAX_DATAGRAM:
                raise SnmpFout("invoer", "verzoek te groot voor één UDP-pakket")
            t0 = time.perf_counter()
            try:
                s.send(pakket)
            except ConnectionRefusedError:
                dicht = True
                if not self._volgend_adres():
                    poging += 1
                continue
            except OSError as ex:
                raise SnmpFout("timeout", f"versturen mislukt: {_kort(ex)}") from None
            poging += 1
            eind = min(nu + self.timeout, grens)
            while True:
                rest = eind - time.monotonic()
                if rest <= 0:
                    break
                s.settimeout(rest)
                try:
                    data = s.recv(65536)
                except (socket.timeout, TimeoutError):
                    break
                except ConnectionRefusedError:    # ICMP 'poort onbereikbaar': hier luistert geen agent
                    dicht = True
                    if self._volgend_adres():
                        poging -= 1
                    break
                except OSError as ex:
                    raise SnmpFout("timeout", f"ontvangen mislukt: {_kort(ex)}") from None
                if len(data) > MAX_DATAGRAM:
                    afgewezen = _ongeldig("te groot")
                    continue
                try:
                    r = past(data)
                except _Negeer as ex:
                    afgewezen = ex
                    continue
                if r is not None:
                    self.rtt_ms = round((time.perf_counter() - t0) * 1000.0, 1)
                    return r
        if afgewezen is not None:
            raise SnmpFout(afgewezen.soort, afgewezen.tekst)
        if dicht:
            raise SnmpFout("timeout", f"geen antwoord: poort {self.doel.poort} dicht (geen SNMP-agent)")
        raise SnmpFout("timeout", f"geen antwoord binnen {_sec(self.timeout)} s")

    @staticmethod
    def _lees(data):
        try:
            return ontleed_bericht(data)
        except SnmpFout as ex:
            raise _Negeer("protocol", ex.tekst) from None

    # ---- v2c
    def _vraag_v2c(self, tag, oids, grens, a, b):
        reqid = self._nieuw_id()
        pakket = _tlv(SEQUENCE, _int(1) + _tlv(OCTET_STRING, _bytes(self.doel.community)) + _pdu(tag, reqid, oids, a, b))

        def past(data):
            m = self._lees(data)
            if m["versie"] != "2c" or m["pdu"]["reqid"] != reqid:
                return None
            if m["pdu"]["tag"] != RESPONSE:
                raise _Negeer("protocol", "ongeldig antwoord (geen Response)")
            return m["pdu"]
        return self._wissel(lambda: pakket, past, grens)

    # ---- v3
    def _tijd(self):
        return max(0, min(self._tijd0 + int(time.monotonic() - self._t0), _MAX31))

    def _sync(self, boots, tijd, forceer=False):
        if forceer or boots > self._boots or (boots == self._boots and tijd > self._laatst):
            self._boots, self._laatst, self._tijd0, self._t0 = boots, tijd, tijd, time.monotonic()
        self.engine = {"id": self._eid.hex(), "boots": self._boots, "time": self._tijd()}

    def _zet_engine(self, m):
        d = self.doel
        self._eid = m["eid"]
        self._sync(m["boots"], m["tijd"], forceer=True)
        self._ak = lokale_sleutel(d.auth, d.auth_wachtwoord, self._eid) if d.auth else None
        self._pk = lokale_sleutel(d.auth, d.priv_wachtwoord, self._eid)[:16] if d.priv else None

    def _scoped(self, pdu, ontdek=False):
        eid = b"" if ontdek else self._eid
        return _tlv(SEQUENCE, _tlv(OCTET_STRING, eid) + _tlv(OCTET_STRING, b"" if ontdek else _bytes(self.doel.context)) + pdu)

    def _versleutel(self, scoped, boots, tijd):
        pk = self._pk
        if self.doel.priv == "DES":
            self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
            salt = struct.pack(">II", boots, self._salt & 0xFFFFFFFF)
            iv = bytes(a ^ b for a, b in zip(pk[8:16], salt))
            return salt, _des(pk[:8], iv, scoped + b"\0" * (-len(scoped) % 8), True)
        self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
        salt = self._salt.to_bytes(8, "big")
        return salt, _aes_cfb(pk, struct.pack(">II", boots, tijd) + salt, scoped, True)

    def _ontsleutel(self, m):
        salt, ct, pk = m["privp"], m["versleuteld"], self._pk
        if ct is None or len(salt) != 8:
            raise _Negeer("protocol", "ongeldig antwoord (privacy)")
        if self.doel.priv == "DES":
            if not ct or len(ct) % 8:
                raise _Negeer("protocol", "ongeldig antwoord (DES-blokken)")
            pt = _des(pk[:8], bytes(a ^ b for a, b in zip(pk[8:16], salt)), ct, False)
        else:
            pt = _aes_cfb(pk, struct.pack(">II", m["boots"], m["tijd"]) + salt, ct, False)
        try:
            return _scoped_lees(pt)
        except SnmpFout:
            raise _Negeer("auth", "antwoord niet te ontsleutelen (verkeerd privacy-wachtwoord?)") from None

    def _bericht(self, msgid, scoped, ontdek=False):
        d = self.doel
        if ontdek:
            eid, boots, tijd, user, flags = b"", 0, 0, b"", 4
        else:
            eid, boots, tijd, user = self._eid, max(0, min(self._boots, _MAX31)), self._tijd(), _bytes(d.gebruiker)
            flags = 4 | (1 if d.auth else 0) | (2 if d.priv else 0)
        privp, data = b"", scoped
        if flags & 2:
            privp, ct = self._versleutel(scoped, boots, tijd)
            data = _tlv(OCTET_STRING, ct)
        n = AUTH[d.auth][1] if flags & 1 else 0
        voor = _int(3) + _tlv(SEQUENCE, _int(msgid) + _int(MAX_DATAGRAM) + _tlv(OCTET_STRING, bytes((flags,))) + _int(3))
        usm_kop = _tlv(OCTET_STRING, eid) + _int(boots) + _int(tijd) + _tlv(OCTET_STRING, user)
        usm_inh = usm_kop + _tlv(OCTET_STRING, b"\0" * n) + _tlv(OCTET_STRING, privp)
        usm = _tlv(SEQUENCE, usm_inh)
        sec = _tlv(OCTET_STRING, usm)
        inhoud = voor + sec + data
        bericht = _tlv(SEQUENCE, inhoud)
        if n:
            pos = (len(bericht) - len(inhoud)) + len(voor) + (len(sec) - len(usm)) + (len(usm) - len(usm_inh)) + len(usm_kop) + 2
            dig = hmac.new(self._ak, bericht, AUTH[d.auth][0]).digest()[:n]
            bericht = bericht[:pos] + dig + bericht[pos + n:]
        return bericht

    def _digest_ok(self, data, m):
        s, e = m["auth_pos"]
        h, n = AUTH[self.doel.auth]
        if e - s != n:
            return False
        verwacht = hmac.new(self._ak, data[:s] + b"\0" * n + data[e:], h).digest()[:n]
        return hmac.compare_digest(verwacht, data[s:e])

    def _ontdek(self, grens):
        reqid, msgids = self._nieuw_id(), set()

        def maak():
            mid = self._nieuw_id()
            msgids.add(mid)
            return self._bericht(mid, self._scoped(_pdu(GET, reqid, []), ontdek=True), ontdek=True)

        def past(data):
            m = self._lees(data)
            if m["versie"] != "3" or m["msgid"] not in msgids:
                return None
            if m["model"] != 3 or m["scoped"] is None or m["scoped"]["pdu"]["tag"] not in (REPORT, RESPONSE):
                raise _Negeer("protocol", "ongeldig antwoord op de engine-ontdekking")
            if not m["eid"]:
                raise _Negeer("protocol", "onbekende engine (geen engine-ID in het antwoord)")
            return m
        self._zet_engine(self._wissel(maak, past, grens))

    def _past_v3(self, data, msgids, reqid):
        d = self.doel
        m = self._lees(data)
        if m["versie"] != "3" or m["msgid"] not in msgids:
            return None
        if m["model"] != 3:
            raise _Negeer("protocol", "ongeldig antwoord (beveiligingsmodel)")
        geauth = False
        if m["flags"] & 1:
            if not d.auth or m["eid"] != self._eid or m["user"] != _bytes(d.gebruiker):
                raise _Negeer("auth", "antwoord van een andere engine of gebruiker (SNMPv3)")
            if not self._digest_ok(data, m):
                raise _Negeer("auth", "antwoord met een ongeldige digest (SNMPv3)")
            geauth = True
        if m["flags"] & 2:
            if not geauth or not d.priv:
                raise _Negeer("protocol", "ongeldig antwoord (privacy zonder authenticatie)")
            scoped = self._ontsleutel(m)
        elif m["scoped"] is None:
            raise _Negeer("protocol", "ongeldig antwoord (versleuteld zonder privacyvlag)")
        else:
            scoped = m["scoped"]
        pdu = scoped["pdu"]
        if pdu["tag"] == REPORT:
            return self._rapport(m, pdu, geauth)
        if pdu["tag"] != RESPONSE or pdu["reqid"] != reqid:
            return None
        if m["eid"] != self._eid:
            raise _Negeer("protocol", "antwoord van een andere engine (SNMPv3)")
        if (d.auth and not geauth) or (d.priv and not m["flags"] & 2):
            raise _Negeer("auth", "antwoord met een lager beveiligingsniveau dan gevraagd (SNMPv3)")
        if geauth:
            if m["boots"] >= _MAX31 or m["boots"] < self._boots or (m["boots"] == self._boots and m["tijd"] < self._laatst - TIJDVENSTER):
                raise _Negeer("auth", "antwoord buiten het tijdvenster (SNMPv3)")
            self._sync(m["boots"], m["tijd"])
        return pdu

    def _rapport(self, m, pdu, geauth):
        oid = pdu["vbs"][0][0] if pdu["vbs"] else ""
        soort = RAPPORTEN.get(oid)
        if soort == "tijd":
            if (self.doel.auth and not geauth) or m["eid"] != self._eid:
                raise _Negeer("auth", "tijdvenster-rapport zonder geldige digest genegeerd (SNMPv3)")
            self._sync(m["boots"], m["tijd"], forceer=True)
            return _OPNIEUW
        if soort == "engine":
            if m["eid"] and m["eid"] != self._eid:
                self._zet_engine(m)
                return _OPNIEUW
            raise SnmpFout("protocol", "onbekende engine (het toestel kent zijn eigen engine-ID niet)")
        if soort in ("gebruiker", "digest"):
            raise SnmpFout("auth", "verkeerde gebruiker of wachtwoord (SNMPv3)")
        if soort == "niveau":
            raise SnmpFout("auth", "beveiligingsniveau niet ondersteund door het toestel voor deze gebruiker (SNMPv3)")
        if soort == "ontsleutel":
            raise SnmpFout("auth", "verkeerd privacy-wachtwoord of -protocol (SNMPv3)")
        if soort == "context":
            raise SnmpFout("toestel", "onbekende context op het toestel (SNMPv3)")
        raise SnmpFout("protocol", "onverwacht rapport van het toestel" + (f" ({oid})" if oid else ""))

    def _vraag_v3(self, tag, oids, grens, a, b):
        if self._eid is None:
            self._ontdek(grens)
        for _ in range(2):
            reqid, msgids = self._nieuw_id(), set()
            pdu = _pdu(tag, reqid, oids, a, b)

            def maak():
                mid = self._nieuw_id()
                msgids.add(mid)
                return self._bericht(mid, self._scoped(pdu))
            r = self._wissel(maak, lambda data: self._past_v3(data, msgids, reqid), grens)
            if r is not _OPNIEUW:
                return r
        raise SnmpFout("auth", "tijdvenster van het toestel niet te synchroniseren (SNMPv3)")

    def _vraag(self, tag, oids, grens, a=0, b=0):
        if self.doel.versie == "3":
            return self._vraag_v3(tag, oids, grens, a, b)
        return self._vraag_v2c(tag, oids, grens, a, b)

    @staticmethod
    def _status(pdu):
        st = pdu["status"]
        if not st:
            return
        naam = FOUTSTATUS.get(st, str(st))
        if st in (6, 16):
            raise SnmpFout("auth", f"geen toegang tot deze gegevens ({naam})")
        raise SnmpFout("toestel", f"het toestel meldt een fout: {naam} (index {pdu['index']})")

    # ---- de vragen
    def _oids(self, oids):
        een = isinstance(oids, str) or (isinstance(oids, tuple) and oids and all(isinstance(x, int) for x in oids))
        lijst = [oids] if een else list(oids)
        if len(lijst) > MAX_OIDS:
            raise SnmpFout("invoer", f"hoogstens {MAX_OIDS} OID's per vraag")
        return [oid_tuple(o) for o in lijst]

    def get(self, oids):
        """{oid: waarde} in de volgorde van de vraag; None voor noSuchObject/noSuchInstance/endOfMibView."""
        lijst = self._oids(oids)
        if not lijst:
            return {}
        pdu = self._vraag(GET, lijst, time.monotonic() + self.timeout * self.pogingen + self.timeout)
        self._status(pdu)
        if len(pdu["vbs"]) != len(lijst):
            raise _ongeldig("aantal waarden")
        uit = {}
        for t, (oid, tag, w) in zip(lijst, pdu["vbs"]):
            s = oid_str(t)
            uit[s] = None if tag in UITZONDERINGEN or oid != s else w
        return uit

    def ontdek(self):
        """SNMPv3: alleen de engine-ontdekking, zonder gebruiker en zonder sleutel. Daarna staat de engine in .engine, en wie de engineID
        pint (kern.prestaties), kan hem controleren vóór er één met de sleutel ondertekend verzoek vertrekt. Geeft .engine."""
        if self.doel.versie != "3":
            raise SnmpFout("invoer", "engine-ontdekking bestaat alleen in SNMPv3")
        self._ontdek(time.monotonic() + self.timeout * self.pogingen + self.timeout)
        return self.engine

    def getnext(self, oids):
        """[(volgende oid, waarde)] per gevraagde OID (GETNEXT); endOfMibView → waarde None."""
        lijst = self._oids(oids)
        if not lijst:
            return []
        pdu = self._vraag(GETNEXT, lijst, time.monotonic() + self.timeout * self.pogingen + self.timeout)
        self._status(pdu)
        if len(pdu["vbs"]) != len(lijst):
            raise _ongeldig("aantal waarden")
        return [(oid, None if tag in UITZONDERINGEN else w) for oid, tag, w in pdu["vbs"]]

    def walk(self, wortel, max_rijen=2000, max_rep=25):
        """[(oid, waarde)] van de deelboom, in volgorde, met GETBULK. Stopt aan het einde van de deelboom, bij endOfMibView, bij
        een OID die niet stijgt (lus in de agent), na max_rijen rijen of na de grens timeout·pogingen·⌈max_rijen/max_rep⌉ +
        timeout; dan .afgekapt = True. Een time-out zonder één rij werpt SnmpFout('timeout')."""
        w = oid_tuple(wortel)
        try:
            max_rijen, max_rep = int(max_rijen), int(max_rep)
        except (TypeError, ValueError):
            raise SnmpFout("invoer", "max_rijen en max_rep moeten getallen zijn") from None
        if not 1 <= max_rijen <= 1000000 or not 1 <= max_rep <= 1000:
            raise SnmpFout("invoer", "max_rijen tussen 1 en 1.000.000, max_rep tussen 1 en 1000")
        self.afgekapt = False
        grens = time.monotonic() + self.timeout * self.pogingen * math.ceil(max_rijen / max_rep) + self.timeout
        rijen, huidig, rep = [], w, max_rep
        while len(rijen) < max_rijen:
            try:
                pdu = self._vraag(GETBULK, [huidig], grens, 0, min(rep, max_rijen - len(rijen)))
            except SnmpFout as ex:
                if ex.soort == "timeout" and rijen:
                    self.afgekapt = True
                    return rijen
                raise
            if pdu["status"] == 1 and rep > 1:   # tooBig: kleinere stukken
                rep = max(1, rep // 2)
                continue
            self._status(pdu)
            if not pdu["vbs"]:
                break
            for oid, tag, waarde in pdu["vbs"]:
                t = _t(oid)
                if tag == ENDOFMIBVIEW or len(t) <= len(w) or t[:len(w)] != w:
                    return rijen or self._blad(w, grens)
                if t <= huidig:                   # de agent loopt in een lus
                    self.afgekapt = True
                    return rijen
                rijen.append((oid, None if tag in UITZONDERINGEN else waarde))
                huidig = t
                if len(rijen) >= max_rijen:
                    break
        if len(rijen) >= max_rijen:
            self.afgekapt = True
        return rijen or self._blad(w, grens)

    def _blad(self, w, grens):
        """Een lege walk: is de wortel zelf een object (zoals snmpwalk doet)?"""
        pdu = self._vraag(GET, [w], grens)
        if pdu["status"] or len(pdu["vbs"]) != 1:
            return []
        oid, tag, waarde = pdu["vbs"][0]
        return [] if tag in UITZONDERINGEN or oid != oid_str(w) else [(oid, waarde)]
