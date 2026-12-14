# kern/passief/trapnamen.py — ext59: namen zonder MIB's (§9.4), **puur**. De standaardtraps (SNMPv2-MIB, IF-MIB, UPS-MIB, BRIDGE-MIB,
# ENTITY-MIB) en de varbinds die het verslag leesbaar maakt; elke andere OID blijft ruw, een enterprise-OID met alleen de naam van de
# leverancier uit een kleine tabel van PEN's: "TP-Link-trap 1.3.6.1.4.1.11863.6.1.2.3 (geen MIB: ruw)".
# Waarden: OCTET STRING als tekst als het printbare UTF-8 is, anders hex (0x…, hoogstens 64 bytes getoond); TimeTicks als duur;
# IpAddress als tekst; getallen als getal.
TRAPS = {
    "1.3.6.1.6.3.1.1.5.1": ("coldStart", "info"),
    "1.3.6.1.6.3.1.1.5.2": ("warmStart", "info"),
    "1.3.6.1.6.3.1.1.5.3": ("linkDown", "midden"),
    "1.3.6.1.6.3.1.1.5.4": ("linkUp", "info"),
    "1.3.6.1.6.3.1.1.5.5": ("authenticationFailure", "midden"),
    "1.3.6.1.6.3.1.1.5.6": ("egpNeighborLoss", "laag"),
    "1.3.6.1.2.1.33.2.1": ("upsTrapOnBattery", "hoog"),
    "1.3.6.1.2.1.33.2.2": ("upsTrapTestCompleted", "info"),
    "1.3.6.1.2.1.33.2.3": ("upsTrapAlarmEntryAdded", "midden"),
    "1.3.6.1.2.1.33.2.4": ("upsTrapAlarmEntryRemoved", "info"),
    "1.3.6.1.2.1.17.0.1": ("newRoot", "midden"),
    "1.3.6.1.2.1.17.0.2": ("topologyChange", "laag"),
    "1.3.6.1.2.1.47.2.0.1": ("entConfigChange", "info"),
}
VARBINDS = {
    "1.3.6.1.2.1.1.3.0": "sysUpTime.0", "1.3.6.1.6.3.1.1.4.1.0": "snmpTrapOID.0", "1.3.6.1.6.3.1.1.4.3.0": "snmpTrapEnterprise.0",
    "1.3.6.1.6.3.18.1.3.0": "snmpTrapAddress.0", "1.3.6.1.2.1.1.5.0": "sysName.0", "1.3.6.1.2.1.1.1.0": "sysDescr.0",
}
# tabelkolommen met een index als laatste deel: (prefix, naam)
KOLOMMEN = {
    "1.3.6.1.2.1.2.2.1.1": "ifIndex", "1.3.6.1.2.1.2.2.1.2": "ifDescr", "1.3.6.1.2.1.2.2.1.7": "ifAdminStatus",
    "1.3.6.1.2.1.2.2.1.8": "ifOperStatus", "1.3.6.1.2.1.31.1.1.1.1": "ifName", "1.3.6.1.2.1.31.1.1.1.18": "ifAlias",
    "1.3.6.1.2.1.33.1.6.2.1.2": "upsAlarmDescr",
}
IF_KOLOMMEN = ("ifIndex", "ifDescr", "ifAdminStatus", "ifOperStatus", "ifName", "ifAlias")
PEN = {9: "Cisco", 311: "Microsoft", 2021: "UCD/net-snmp", 8072: "net-snmp", 4413: "Broadcom", 6574: "Synology", 11863: "TP-Link",
       41112: "Ubiquiti", 24681: "QNAP", 534: "Eaton", 318: "APC", 674: "Dell", 232: "HP"}
ENTERPRISES = "1.3.6.1.4.1."
MAX_HEX = 64
MAX_WAARDE = 200
MAX_VARBINDS = 24
# BER-types (kern.snmp) zonder import: de module blijft puur
_OCTET, _OID, _IP, _TIMETICKS, _OPAQUE, _NULL = 0x04, 0x06, 0x40, 0x43, 0x44, 0x05


def leverancier(oid):
    """De leverancier van een enterprise-OID (1.3.6.1.4.1.<PEN>…), of None."""
    if not str(oid).startswith(ENTERPRISES):
        return None
    try:
        return PEN.get(int(str(oid)[len(ENTERPRISES):].split(".", 1)[0]))
    except ValueError:
        return None


def trapnaam(oid):
    """(naam, ernst) van een trap-OID: de standaardnaam, of de ruwe vorm met de leverancier (ernst 'info')."""
    oid = str(oid or "")
    if oid in TRAPS:
        return TRAPS[oid]
    lev = leverancier(oid)
    if lev:
        return f"{lev}-trap {oid} (geen MIB: ruw)", "info"
    return f"{oid} (geen MIB: ruw)", "info"


def varbindnaam(oid):
    """'ifName.12', 'sysName.0', of de ruwe OID."""
    oid = str(oid or "")
    if oid in VARBINDS:
        return VARBINDS[oid]
    kop, _, index = oid.rpartition(".")
    if kop in KOLOMMEN:
        return f"{KOLOMMEN[kop]}.{index}"
    return oid


def kolom(oid):
    """(kolomnaam, index) voor een tabelkolom uit KOLOMMEN, anders (None, None)."""
    kop, _, index = str(oid or "").rpartition(".")
    if kop in KOLOMMEN and index.isdigit():
        return KOLOMMEN[kop], int(index)
    return None, None


def duur(ticks):
    """TimeTicks (honderdsten van een seconde) → '3 d 4 u 5 min' / '12 s'."""
    s = int(ticks or 0) // 100
    d, s = divmod(s, 86400)
    u, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    if d:
        return f"{d} d {u} u {m} min"
    if u:
        return f"{u} u {m} min"
    if m:
        return f"{m} min {s} s"
    return f"{s} s"


def waarde(tag, w):
    """Een varbindwaarde als tekst (≤ 200 tekens)."""
    if w is None:
        return ""
    if tag in (_OCTET, _OPAQUE) and isinstance(w, (bytes, bytearray)):
        try:
            t = bytes(w).decode("utf-8")
            # tekst zolang er geen stuurtekens (C0/C1) in staan; scheidings- en opmaaktekens (U+2028, U+200B, …) blijven en
            # worden door de aanroeper geschoond (veilig.waarde)
            if not any(ord(ch) < 32 and ch not in "\t\n\r" or 0x7F <= ord(ch) < 0xA0 for ch in t):
                return t[:MAX_WAARDE]
        except UnicodeDecodeError:
            pass
        b = bytes(w)
        return ("0x" + b[:MAX_HEX].hex() + ("…" if len(b) > MAX_HEX else ""))[:MAX_WAARDE]
    if tag == _TIMETICKS:
        return duur(w)
    if tag == _OID:
        n, _ = trapnaam(w) if str(w) in TRAPS else (varbindnaam(w), None)
        return str(n)[:MAX_WAARDE]
    return str(w)[:MAX_WAARDE]


def leesbaar(vbs):
    """[(oid, tag, waarde)] → [{oid, naam, waarde}] (≤ 24; de waarde ongeschoond: de aanroeper maakt ze veilig)."""
    return [{"oid": oid, "naam": varbindnaam(oid), "waarde": waarde(tag, w)} for oid, tag, w in list(vbs)[:MAX_VARBINDS]]


def if_index(vbs):
    """Het ifIndex van een linkDown/linkUp: de varbind ifIndex, anders het laatste OID-deel van ifDescr/ifName/ifOperStatus/…"""
    for oid, tag, w in vbs:
        naam, index = kolom(oid)
        if naam == "ifIndex" and isinstance(w, int):
            return w
    for oid, tag, w in vbs:
        naam, index = kolom(oid)
        if naam in IF_KOLOMMEN and index is not None:
            return index
    return None


def if_naam(vbs):
    """ifName (of ifDescr) van de poort, als tekst, of None (alleen intern: e-mail, GUI en de detailroute, besluit 38)."""
    for gezocht in ("ifName", "ifDescr", "ifAlias"):
        for oid, tag, w in vbs:
            naam, _ = kolom(oid)
            if naam == gezocht and isinstance(w, (bytes, bytearray)):
                t = waarde(tag, w)
                if t and not t.startswith("0x"):
                    return t
    return None
