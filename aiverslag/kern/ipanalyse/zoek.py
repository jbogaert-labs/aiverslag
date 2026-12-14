# kern/ipanalyse/zoek.py — ext57: de zoekmotor van 🔎 IP-analyse. Leest alleen: aanm (werk.db) en fw_log, contact, paar, in_bron
#  (inzicht.db), altijd via een verbinding met mode=ro en query_only. Geen tekst van een gebruiker in de SQL: kolommen, groeperingen,
#  bronnen en sortering komen uit de vaste tabellen hieronder, elke waarde is een parameter en de adresfilters lopen via een SQL-functie
#  die het Python-predicaat toepast (alleen exacte adressen zonder uitsluiting worden een gewone IN).
#   lijst(weergave, p)      het lijstantwoord: kolommen, rijen (verrijkt), totaal, meer, en bij offset 0 samenvatting en grafiek
#   csv_vraag(weergave, p)  dezelfde vraag zonder paging, met een verbinding voor de stroom van uitvoer.py
#   meta()                  de stand van de bronnen, de groeperingen met hun kolommen, de netten, de poortnamen
#   ipkey(x)                sorteersleutel voor adressen (v4 numeriek, dan v6, dan tekst); één keer per adres en vraag, in het geheugen
# Periode: uurtabellen half open (uur >= vanaf//3600*3600 AND uur < tot), statetabellen 'actief in de periode' (laatst >= vanaf AND
#  eerst < tot). Tijdbudget V5_ANALYSE_TIJD_S per verzoek (CSV 120 s); hoogstens 2 lijstvragen tegelijk (de derde wacht tot het
#  budget op is). Statetabellen: de tellers lopen over de hele levensduur van de rij ("sinds eerst gezien").
# Besluiten: ontwerp §6 en besluiten §17.C (half open, labels van de statetabellen, Inkomend via de doorverwijzingen, één vraag per
#  weergave, de grafiekvorm, 'vast', toestelvensters uit arp, voorvoegsels en 'uitleg', vlaggen).
import os, re, json, math, time, functools, sqlite3, datetime, threading, ipaddress
from urllib.parse import quote

from .. import EI, aan
from . import (VERSIE, BRONNEN, BRON_NAAM, BRON_TIP, GEAUTHENTICEERD, log, actief, bewaar_d, interval_min, tijd_s, csv_max,
               bronnen_aan)

WEERGAVEN = ("aanmeldingen", "verbindingen")
VBRONNEN = ("fw", "internet", "lan", "inkomend")
VBRON_NAAM = {"fw": "Firewall-log", "internet": "Internet", "lan": "Tussen VLAN's", "inkomend": "Inkomend"}
STATE = ("internet", "lan", "inkomend")
PERIODES = {"1u": 3600, "6u": 6 * 3600, "24u": 86400, "7d": 7 * 86400, "14d": 14 * 86400, "30d": 30 * 86400, "90d": 90 * 86400,
            "alles": 400 * 86400}
MAX_DAGEN = 400
MAX_TERMEN, MAX_TERM, MAX_TOESTELLEN = 20, 64, 50
CSV_TIJD_S = 120
PLAATSHOUDERS = ("?", "lokaal", "(meer adressen)", "wan")
POORTNAMEN = {"ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "dns": 53, "http": 80, "ntp": 123, "snmp": 161, "https": 443,
              "smb": 445, "imaps": 993, "openvpn": 1194, "mqtt": 1883, "mysql": 3306, "rdp": 3389, "postgres": 5432, "vnc": 5900,
              "proxmox": 8006, "pbs": 8007, "wireguard": 51820}
_ICMP6 = ("ipv6-icmp", "ipv6-icm", "icmp6", "icmpv6")          # fw_log knipt de protocolnaam op 8 tekens
PROTOS = {"tcp": ("tcp",), "udp": ("udp",), "icmp": ("icmp",), "icmp6": _ICMP6, "ipv6-icmp": _ICMP6, "igmp": ("igmp",),
          "gre": ("gre",), "esp": ("esp",), "ah": ("ah",), "sctp": ("sctp",), "carp": ("carp",), "pfsync": ("pfsync",),
          "ospf": ("ospf",)}
METHODEN = ("wachtwoord", "sleutel", "token", "certificaat", "geen")
STATE_WAARSCHUWING = {
    "internet": "Statetabel: metingen, verstuurd en ontvangen lopen over de hele levensduur van een rij (sinds eerst gezien), niet "
                "alleen over de gekozen periode; een rij telt mee als ze in de periode actief was.",
    "lan": "Statetabel: 'states (opgeteld)' en 'dagen' lopen over de hele levensduur van een rij (sinds eerst gezien), niet alleen "
           "over de gekozen periode; een rij telt mee als ze in de periode actief was.",
    "inkomend": "Statetabel: de metingen lopen over de hele levensduur van een rij (sinds eerst gezien), niet alleen over de gekozen "
                "periode; een rij telt mee als ze in de periode actief was.",
}
GEEN_UURVERDELING = "geen uurverdeling: de statetabel bewaart alleen eerst/laatst"
_PRIVE = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8",
    "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "::1/128", "ff00::/8"))   # niet is_private: documentatie-adressen zijn extern
_ONEINDIG = float("inf")


# ---------------------------------------------------------------- kolommen, maten, groeperingen (data, geen tekst van een gebruiker)
def _echt(k):
    """De waarde van k, of NULL voor een plaatshouder (voor de distinct-tellingen, §17.C8)."""
    return f"CASE WHEN {k} IN ('?','lokaal','(meer adressen)','wan') OR {k} LIKE 'ext:%' THEN NULL ELSE {k} END"


_NIET_NAMEN = "CASE WHEN gebruiker NOT IN ('','(meer namen)') THEN gebruiker END"

# per bron: de tabel, de databank, het soort tijd en de kolommen (canonieke naam → SQL op de tabel)
BRON = {
    "aanm": {"tabel": "aanm", "db": "werk", "tijd": "uur",
             "proj": {"uur": "uur", "bron": "bron", "van": "van", "gebruiker": "gebruiker", "doel": "doel", "dienst": "dienst",
                      "methode": "methode", "resultaat": "resultaat", "n": "n", "eerst": "eerst", "laatst": "laatst",
                      "doel_ip": "doel_ip", "voorbeeld": "voorbeeld"}},
    "fw": {"tabel": "fw_log", "db": "inzicht", "tijd": "uur",
           "proj": {"uur": "uur", "van": "src", "naar": "dst", "poort": "dport", "proto": "proto", "actie": "actie",
                    "richting": "richting", "intf": "intf", "label": "label", "n": "n", "eerst": "eerst", "laatst": "laatst"}},
    "internet": {"tabel": "contact", "db": "inzicht", "tijd": "state",
                 "proj": {"van": "CASE WHEN richting='in' THEN ip ELSE dev END", "naar": "CASE WHEN richting='in' THEN dev ELSE ip END",
                          "poort": "poort", "proto": "proto", "richting": "richting", "n": "n", "up": "up", "down": "down",
                          "land": "land", "asn": "asn", "app": "app", "eerst": "eerst", "laatst": "laatst"}},
    "lan": {"tabel": "paar", "db": "inzicht", "tijd": "state",
            "proj": {"van": "src", "naar": "dst", "poort": "poort", "proto": "proto", "src_net": "src_net", "dst_net": "dst_net",
                     "n": "n", "dagen": "dagen", "status": "status", "eerst": "eerst", "laatst": "laatst"}},
    "inkomend": {"tabel": "in_bron", "db": "inzicht", "tijd": "state",
                 "proj": {"van": "ip", "naar": "fwd", "naar_ip": "aiv_fwdip(fwd)", "poort": "aiv_fwdpoort(fwd)",
                          "proto": "aiv_fwdproto(fwd)", "land": "land", "n": "n", "dreiging": "dreiging", "eerst": "eerst",
                          "laatst": "laatst"}},
}

_T_LOGREGELS = ("logregels: bij een pass-regel ongeveer de nieuwe verbindingen, bij block elk pakket (pf logt elk geblokkeerd "
                "pakket)")
_T_SINDS = "sinds eerst gezien: de teller loopt over de hele levensduur van de rij, niet alleen over de gekozen periode"
# kolom → (titel, soort, uitleg); soort ∈ ip, doel, tijd, getal, tekst, bytes, lijst
KOL = {
    "aanm": {"uur": ("Uur", "tijd", None), "bron": ("Bron (log)", "tekst", None), "van": ("Van", "ip", None),
             "gebruiker": ("Gebruiker", "tekst", None), "doel": ("Machine", "doel", None), "dienst": ("Dienst", "tekst", None),
             "methode": ("Methode", "tekst", None), "resultaat": ("Resultaat", "tekst", None), "n": ("Pogingen", "getal", None),
             "ok": ("Geslaagd", "getal", None), "mislukt": ("Mislukt", "getal", None), "eerst": ("Eerst", "tijd", None),
             "laatst": ("Laatst", "tijd", None), "uren": ("Uren", "getal", "in hoeveel verschillende uren"),
             "methoden": ("Methoden", "lijst", None), "logbronnen": ("Bronnen (log)", "lijst", None),
             "doel_ip": ("IP van de machine", "ip", None),
             "gebruikers": ("Gebruikers", "getal", "verschillende namen, zonder onbekend en (meer namen)"),
             "doelen": ("Machines", "getal", None),
             "bronnen": ("Bron-IP's", "getal", "verschillende bronadressen, zonder plaatshouders (?, lokaal, (meer adressen))"),
             "voorbeeld": ("Voorbeeld", "tekst", None)},
    "fw": {"uur": ("Uur", "tijd", None), "van": ("Van", "ip", None), "naar": ("Naar", "ip", None), "poort": ("Poort", "getal", None),
           "proto": ("Protocol", "tekst", None), "actie": ("Actie", "tekst", None), "richting": ("Richting", "tekst", None),
           "intf": ("Interface", "lijst", None), "label": ("Regel", "lijst", None), "n": ("Logregels", "getal", _T_LOGREGELS),
           "toegelaten": ("Toegelaten", "getal", _T_LOGREGELS), "geblokkeerd": ("Geblokkeerd", "getal", _T_LOGREGELS),
           "eerst": ("Eerst", "tijd", None), "laatst": ("Laatst", "tijd", None),
           "uren": ("Uren", "getal", "in hoeveel verschillende uren"), "bestemmingen": ("Bestemmingen", "getal", None),
           "bronnen": ("Bronnen", "getal", None), "poorten": ("Poorten", "getal", None)},
    "internet": {"van": ("Van", "ip", None), "naar": ("Naar", "ip", None), "poort": ("Poort", "getal", None),
                 "proto": ("Protocol", "tekst", None), "richting": ("Richting", "tekst", None),
                 "n": ("Metingen (sinds eerst gezien)", "getal", _T_SINDS), "up": ("Verstuurd (sinds eerst gezien)", "bytes", _T_SINDS),
                 "down": ("Ontvangen (sinds eerst gezien)", "bytes", _T_SINDS), "land": ("Land", "tekst", None),
                 "asn": ("AS", "getal", None), "app": ("App", "tekst", None), "eerst": ("Eerst gezien", "tijd", None),
                 "laatst": ("Laatst gezien", "tijd", None), "bestemmingen": ("Bestemmingen", "getal", None),
                 "bronnen": ("Bronnen", "getal", None), "poorten": ("Poorten", "getal", None)},
    "lan": {"van": ("Van", "ip", None), "naar": ("Naar", "ip", None), "poort": ("Poort", "getal", None),
            "proto": ("Protocol", "tekst", None), "n": ("States (opgeteld)", "getal", _T_SINDS),
            "dagen": ("Dagen", "getal", "op hoeveel dagen deze verbinding gezien werd (sinds eerst gezien)"),
            "status": ("Status", "tekst", None), "src_net": ("Net van", "tekst", None), "dst_net": ("Net naar", "tekst", None),
            "eerst": ("Eerst gezien", "tijd", None), "laatst": ("Laatst gezien", "tijd", None),
            "bestemmingen": ("Bestemmingen", "getal", None), "bronnen": ("Bronnen", "getal", None), "poorten": ("Poorten", "getal", None)},
    "inkomend": {"van": ("Van", "ip", None), "naar": ("Doorverwijzing", "doel", None), "naar_ip": ("Naar (IP)", "ip", None),
                 "n": ("Metingen (sinds eerst gezien)", "getal", _T_SINDS), "land": ("Land", "tekst", None),
                 "dreiging": ("Dreiging", "tekst", None), "eerst": ("Eerst gezien", "tijd", None),
                 "laatst": ("Laatst gezien", "tijd", None), "doorverwijzingen": ("Doorverwijzingen", "getal", None),
                 "bronnen": ("Bronnen", "getal", None)},
}
# het IP achter een doelkolom (verrijking en de GUI)
DOEL_IP = {("aanm", "doel"): "doel_ip", ("inkomend", "naar"): "naar_ip"}

_SOM = "COALESCE(SUM({}),0)"
AGG = {
    "aanm": {"n": "COALESCE(SUM(n),0)", "ok": "COALESCE(SUM(CASE WHEN resultaat='ok' THEN n END),0)",
             "mislukt": "COALESCE(SUM(CASE WHEN resultaat='mislukt' THEN n END),0)", "eerst": "MIN(eerst)", "laatst": "MAX(laatst)",
             "uren": "COUNT(DISTINCT uur)", "methoden": "GROUP_CONCAT(DISTINCT NULLIF(methode,''))",
             "logbronnen": "GROUP_CONCAT(DISTINCT bron)", "doel_ip": "MAX(doel_ip)", "gebruikers": f"COUNT(DISTINCT {_NIET_NAMEN})",
             "doelen": "COUNT(DISTINCT doel)", "bronnen": f"COUNT(DISTINCT {_echt('van')})"},
    "fw": {"n": "COALESCE(SUM(n),0)", "toegelaten": "COALESCE(SUM(CASE WHEN actie='pass' THEN n END),0)",
           "geblokkeerd": "COALESCE(SUM(CASE WHEN actie='block' THEN n END),0)", "eerst": "MIN(eerst)", "laatst": "MAX(laatst)",
           "uren": "COUNT(*)",                                  # intf en label als JSON-lijst: een regelnaam is vrije tekst en kan
           "intf": "NULLIF(json_group_array(DISTINCT intf) FILTER (WHERE intf <> ''),'[]')",     #  een komma bevatten; zonder
           "label": "NULLIF(json_group_array(DISTINCT label) FILTER (WHERE label <> ''),'[]')",  #  waarde NULL (sorteert vooraan)
           "bestemmingen": f"COUNT(DISTINCT {_echt('naar')})", "bronnen": f"COUNT(DISTINCT {_echt('van')})",
           "poorten": "COUNT(DISTINCT poort)"},
}
AGG["internet"] = AGG["lan"] = AGG["inkomend"] = {
    "n": "COALESCE(SUM(n),0)", "up": "COALESCE(SUM(up),0)", "down": "COALESCE(SUM(down),0)", "eerst": "MIN(eerst)",
    "laatst": "MAX(laatst)", "bestemmingen": f"COUNT(DISTINCT {_echt('naar')})", "bronnen": f"COUNT(DISTINCT {_echt('van')})",
    "poorten": "COUNT(DISTINCT poort)", "doorverwijzingen": "COUNT(DISTINCT naar)", "naar_ip": "MAX(naar_ip)"}
# tellers die nooit null zijn (§17.D8)
TELLERS = frozenset(("n", "ok", "mislukt", "toegelaten", "geblokkeerd", "uren", "gebruikers", "doelen", "bronnen", "bestemmingen",
                     "poorten", "up", "down", "dagen", "doorverwijzingen"))


def _g(naam, dims, maten=(), sort="n", rij=()):
    """Een groepering: dims (GROUP BY), maten (aggregaten) of rij (de kolommen van elke rij, zonder groeperen)."""
    return {"naam": naam, "dims": dims, "maten": maten, "rij": rij, "sort": sort}


GROEPEN = {
    "aanm": {
        "poging": _g("per poging", ("van", "gebruiker", "doel", "dienst", "resultaat"),
                     ("n", "eerst", "laatst", "uren", "methoden", "logbronnen", "doel_ip")),
        "van": _g("per bron-IP", ("van",), ("ok", "mislukt", "n", "gebruikers", "doelen", "eerst", "laatst")),
        "naar": _g("per machine", ("doel",), ("ok", "mislukt", "n", "bronnen", "gebruikers", "eerst", "laatst", "doel_ip")),
        "gebruiker": _g("per gebruiker", ("gebruiker",), ("ok", "mislukt", "n", "bronnen", "doelen", "eerst", "laatst")),
        "uur": _g("per uur", ("uur",), ("ok", "mislukt", "n", "bronnen"), sort="uur"),
        "geen": _g("geen (per uur en bron)", ("uur", "bron", "van", "gebruiker", "doel", "dienst", "methode", "resultaat"),
                   sort="uur", rij=("n", "eerst", "laatst", "voorbeeld", "doel_ip")),
    },
    "fw": {
        "verbinding": _g("per verbinding", ("van", "naar", "poort", "proto", "actie"),
                         ("n", "eerst", "laatst", "uren", "intf", "label")),
        "van": _g("per bron-IP", ("van",), ("toegelaten", "geblokkeerd", "n", "bestemmingen", "poorten", "eerst", "laatst")),
        "naar": _g("per bestemming", ("naar",), ("toegelaten", "geblokkeerd", "n", "bronnen", "poorten", "eerst", "laatst")),
        "poort": _g("per poort", ("poort", "proto"),
                    ("toegelaten", "geblokkeerd", "n", "bronnen", "bestemmingen", "eerst", "laatst")),
        "uur": _g("per uur", ("uur",), ("toegelaten", "geblokkeerd", "n", "bronnen"), sort="uur"),
        "geen": _g("geen (per uur)", ("uur", "van", "naar", "poort", "proto", "actie", "richting", "intf", "label"), sort="uur",
                   rij=("n", "eerst", "laatst")),
    },
    "internet": {
        "verbinding": _g("per verbinding", ("van", "naar", "poort", "proto", "richting"),
                         rij=("n", "up", "down", "land", "asn", "app", "eerst", "laatst")),
        "van": _g("per bron-IP", ("van",), ("n", "up", "down", "bestemmingen", "poorten", "eerst", "laatst")),
        "naar": _g("per bestemming", ("naar",), ("n", "up", "down", "bronnen", "poorten", "eerst", "laatst")),
        "poort": _g("per poort", ("poort", "proto"), ("n", "up", "down", "bronnen", "bestemmingen", "eerst", "laatst")),
    },
    "lan": {
        "verbinding": _g("per verbinding", ("van", "naar", "poort", "proto"),
                         rij=("n", "dagen", "status", "src_net", "dst_net", "eerst", "laatst")),
        "van": _g("per bron-IP", ("van",), ("n", "bestemmingen", "poorten", "eerst", "laatst")),
        "naar": _g("per bestemming", ("naar",), ("n", "bronnen", "poorten", "eerst", "laatst")),
        "poort": _g("per poort", ("poort", "proto"), ("n", "bronnen", "bestemmingen", "eerst", "laatst")),
    },
    "inkomend": {
        "verbinding": _g("per verbinding", ("van", "naar"), rij=("naar_ip", "n", "land", "dreiging", "eerst", "laatst")),
        "van": _g("per bron-IP", ("van",), ("n", "doorverwijzingen", "eerst", "laatst")),
        "naar": _g("per doorverwijzing", ("naar",), ("naar_ip", "n", "bronnen", "eerst", "laatst")),
    },
}

SAMENVATTING = {
    "aanm": {"rijen": "COUNT(*)", "n": "COALESCE(SUM(n),0)", "ok": AGG["aanm"]["ok"], "mislukt": AGG["aanm"]["mislukt"],
             "bronnen": AGG["aanm"]["bronnen"], "doelen": "COUNT(DISTINCT doel)", "gebruikers": AGG["aanm"]["gebruikers"],
             "landen_samengevat": "COUNT(DISTINCT CASE WHEN van LIKE 'ext:%' THEN van END)",
             "onbekend": "COALESCE(SUM(CASE WHEN van='?' THEN n END),0)",
             "meer_namen": "COALESCE(SUM(CASE WHEN gebruiker='(meer namen)' THEN n END),0)",
             "meer_adressen": "COALESCE(SUM(CASE WHEN van='(meer adressen)' THEN n END),0)"},
    "fw": {"rijen": "COUNT(*)", "n": "COALESCE(SUM(n),0)", "toegelaten": AGG["fw"]["toegelaten"],
           "geblokkeerd": AGG["fw"]["geblokkeerd"], "bronnen": AGG["fw"]["bronnen"], "bestemmingen": AGG["fw"]["bestemmingen"],
           "landen_samengevat": "COUNT(DISTINCT CASE WHEN van LIKE 'ext:%' THEN van END)"},
    "internet": {"rijen": "COUNT(*)", "n": "COALESCE(SUM(n),0)", "up": "COALESCE(SUM(up),0)", "down": "COALESCE(SUM(down),0)",
                 "bronnen": f"COUNT(DISTINCT {_echt('van')})", "bestemmingen": f"COUNT(DISTINCT {_echt('naar')})"},
    "lan": {"rijen": "COUNT(*)", "n": "COALESCE(SUM(n),0)", "bronnen": f"COUNT(DISTINCT {_echt('van')})",
            "bestemmingen": f"COUNT(DISTINCT {_echt('naar')})"},
    "inkomend": {"rijen": "COUNT(*)", "n": "COALESCE(SUM(n),0)", "bronnen": f"COUNT(DISTINCT {_echt('van')})",
                 "doorverwijzingen": "COUNT(DISTINCT naar)"},
}
GRAFIEK = {"aanm": ("COALESCE(SUM(CASE WHEN resultaat='ok' THEN n END),0)", "COALESCE(SUM(CASE WHEN resultaat='mislukt' THEN n END),0)",
                    {"a": "geslaagd", "b": "mislukt"}),
           "fw": ("COALESCE(SUM(CASE WHEN actie='pass' THEN n END),0)", "COALESCE(SUM(CASE WHEN actie='block' THEN n END),0)",
                  {"a": "toegelaten", "b": "geblokkeerd"})}


def kolom(bron, k):
    """De kolom voor de GUI: {k, l, soort, r, title?, oplopend?, ip?} (§6.5, §17.D2)."""
    l, soort, title = KOL[bron][k]
    d = {"k": k, "l": l, "soort": soort, "r": soort in ("getal", "bytes")}
    if title:
        d["title"] = title
    if soort in ("ip", "doel", "tekst"):
        d["oplopend"] = True
    if (bron, k) in DOEL_IP:
        d["ip"] = DOEL_IP[(bron, k)]
    return d


def kolommen(bron, groep):
    """De kolommen van een groepering; een lijstkolom die hier een dimensie is (intf, label bij 'geen') is één tekst."""
    g = GROEPEN[bron][groep]
    uit = []
    for k in g["dims"] + g["maten"] + g["rij"]:
        c = kolom(bron, k)
        if k in g["dims"] and c["soort"] == "lijst":
            c.update(soort="tekst", oplopend=True)
        uit.append(c)
    return uit


def groepen():
    """Per weergave (en bron) de groeperingen met hun kolommen, standaardsortering en dims (de kolommen van de groepsleutel; voor
    meta en de GUI: ontdubbelen bij "toon meer" en vast in het detail)."""
    def lijst(bron):
        return [{"id": gid, "naam": g["naam"], "sort": g["sort"], "dims": list(g["dims"]), "kolommen": kolommen(bron, gid)}
                for gid, g in GROEPEN[bron].items()]
    return {"aanmeldingen": lijst("aanm"), "verbindingen": {b: lijst(b) for b in VBRONNEN}}


# ---------------------------------------------------------------- hulp: adressen en tijd
def ip_obj(x):
    """ipaddress-object of None; ::ffff:a.b.c.d → a.b.c.d, [adres] en %zone weg."""
    s = str(x or "").strip().strip("[]").split("%")[0]
    if not s or len(s) > 64:
        return None
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped:
        return a.ipv4_mapped
    return a


@functools.lru_cache(maxsize=1 << 16)
def ipkey(x):
    """Sorteersleutel: v4 '4:' + vier octetten met nullen, v6 '6:' + de volledige hex, de rest '9:' + tekst (§6.6). Als aiv_ipkey één
    keer per verschillend adres van een vraag (Vraag._gesorteerd); in het geheugen (LRU, hoogstens 65 536 waarden, gedeeld door de
    vragen), zodat een lijst naast een CSV van dezelfde periode haar sleutels al vindt."""
    if x is None:
        return "9:"
    s = str(x)
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return "9:" + s.lower()
    if a.version == 4:
        return "4:" + ".".join(f"{o:03d}" for o in a.packed)
    return "6:" + a.exploded.replace(":", "")


def _tijdstip(naam, s):
    s = str(s).strip()
    if re.fullmatch(r"\d{1,14}(?:\.\d+)?", s):
        v = float(s)
        return int(v / 1000 if v > 1e11 else v)
    for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return int(datetime.datetime.strptime(s, fmt).timestamp())
        except ValueError:
            continue
    raise ValueError(f"{naam}: een tijdstip als epoch of als JJJJ-MM-DDTUU:MM (lokale tijd)")


def toon_tijd(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "?"


def _nu():
    from .. import werkdb
    return werkdb.nu()


def _lijst(w):
    """Een lijstparameter: komma's scheiden (een spatie hoort bij de term, §17.C11)."""
    return [x for x in (str(w).split(",") if w not in (None, "") else []) if x.strip()]


# ---------------------------------------------------------------- verbindingen (alleen lezen) en het tijdbudget
class TeLang(Exception):
    pass


def _ro(pad, threads=False):
    c = sqlite3.connect(f"file:{quote(pad, safe='/')}?mode=ro", uri=True, timeout=5, check_same_thread=not threads)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=1")
    c.execute("PRAGMA busy_timeout=5000")
    return c


_GEMIGREERD = set()


def werk_ro(threads=False):
    """werk.db alleen lezen; bestaat ze nog niet of mist migratie 9, dan eerst werkdb.verbind() (zoals ext56 _werkdb)."""
    from .. import werkdb
    p = werkdb.pad()
    if p not in _GEMIGREERD or not os.path.exists(p):
        nodig = not os.path.exists(p)
        if not nodig:
            c = _ro(p)
            try:
                nodig = c.execute("PRAGMA user_version").fetchone()[0] < 9
            finally:
                c.close()
        if nodig:
            werkdb.verbind(timeout=5).close()
        _GEMIGREERD.add(p)
    return _ro(p, threads)


def inzicht_pad():
    from v2 import kern as k2
    return k2.DB


def inzicht_ro(threads=False):
    """inzicht.db alleen lezen, of None als ze (nog) niet bestaat."""
    p = inzicht_pad()
    return _ro(p, threads) if os.path.exists(p) else None


def _v1():
    try:
        from v2 import kern as k2
        return k2.v1()
    except Exception:
        return None


def _intel_ro():
    try:
        from v4 import intel
        p = intel.DB
    except Exception:
        from v2 import kern as k2
        p = os.path.join(k2.OPSLAG, "intel.db")
    return _ro(p) if os.path.exists(p) else None


def _tabel_bestaat(c, naam):
    return c is not None and c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (naam,)).fetchone() is not None


class Budget:
    """Eén deadline per verzoek; de progress-handler breekt een SQL-vraag af als ze op is."""

    def __init__(self, s):
        self.s = s
        self.eind = time.monotonic() + s

    def rest(self):
        return self.eind - time.monotonic()

    def zet(self, c):
        if c is not None:
            c.set_progress_handler(lambda: 1 if time.monotonic() > self.eind else 0, 20000)

    def tekst(self):
        return f"Deze vraag duurt langer dan {self.s:g} s. Kies een kortere periode of filter op een adres."


def _afgebroken(ex):
    return isinstance(ex, sqlite3.OperationalError) and "interrupt" in str(ex).lower()


_SEM = threading.BoundedSemaphore(2)
_CACHE = {}
_CACHE_LOCK = threading.Lock()


def _gecachet(naam, s, maak):
    with _CACHE_LOCK:
        x = _CACHE.get(naam)
        if x is not None and time.monotonic() - x[0] < s:
            return x[1]
    w = maak()
    with _CACHE_LOCK:
        _CACHE[naam] = (time.monotonic(), w)
    return w


def herlaad():
    """De geheugens leeg (topologie, netten, namen, vlaggen): voor tests en na het zaaien."""
    with _CACHE_LOCK:
        _CACHE.clear()
    try:
        from v2 import topo as T
        T._WEB["t"], T._WEB["ts"] = None, 0
    except Exception:
        pass


# ---------------------------------------------------------------- de omgeving: topologie, netten, namen, vlaggen (één keer per verzoek)
class _AlleenLezen:
    """Een verbinding die alleen leest: wat v2.topo.laad in de cache van inzicht.db zou schrijven, gebeurt hier niet (§17.C3)."""

    def __init__(self, c):
        self._c = c

    def execute(self, sql, *a):
        if sql.lstrip()[:6].upper() == "SELECT":
            return self._c.execute(sql, *a)
        return self._c.execute("SELECT 0 WHERE 0")

    def commit(self):
        pass


def _laad_topo():
    from v2 import topo as T
    c = inzicht_ro() or sqlite3.connect(":memory:")
    c1 = _v1()
    try:
        return T.laad(_AlleenLezen(c), c1, None)
    finally:
        c.close()
        if c1 is not None:
            c1.close()


def topo():
    """De topologie zoals de webdienst ze kent (v2.topo.voor_web), maar zonder te schrijven; 10 min in het geheugen."""
    try:
        from v2 import topo as T, kern as k2
        if T._WEB.get("t") is not None and k2.nu() - (T._WEB.get("ts") or 0) <= 600:
            return T._WEB["t"]
        return _gecachet("topo", 600, _laad_topo)
    except Exception as ex:
        log("topologie:", type(ex).__name__)
        return None


def netten():
    """kern.netwerk.netten() (60 s in het geheugen); [] als inzicht.db er nog niet is."""
    def maak():
        if not os.path.exists(inzicht_pad()):
            return []
        try:
            from .. import netwerk
            return netwerk.netten()
        except Exception as ex:
            log("netten:", type(ex).__name__)
            return []
    return _gecachet("netten", 60, maak)


def _alias(data):
    try:
        d = json.loads(data or "{}")
        return str(d.get("alias") or "") if isinstance(d, dict) else ""
    except ValueError:
        return ""


def _namen():
    """Toestellen uit ont_toestel (werk.db) en v1 (apparaat + aliassen): {ip: info}, {mac: info} en de lijst (60 s)."""
    def maak():
        per_ip, per_mac, alle = {}, {}, []
        try:
            c = werk_ro()
            try:
                for r in c.execute("SELECT id, mac, ip, ip6, naam, hostname, naam_eigen, rol, rol_eigen, data, eerst, laatst "
                                   "FROM ont_toestel ORDER BY laatst"):
                    namen = list(dict.fromkeys(x for x in (r["naam_eigen"], _alias(r["data"]), r["naam"], r["hostname"]) if x))
                    ip6 = [str(a) for a in (ip_obj(x) for x in re.split(r"[\s,;]+", r["ip6"] or "")) if a]
                    t = {"naam": namen[0] if namen else "", "namen": namen, "mac": (r["mac"] or "").lower(), "ip": r["ip"] or "",
                         "ip6": ip6, "rol": r["rol_eigen"] or r["rol"] or "", "eerst": r["eerst"], "bron": "ont"}
                    alle.append(t)
                    for a in [t["ip"]] + ip6:
                        if a:
                            per_ip[a] = t
                    if t["mac"]:
                        per_mac[t["mac"]] = t
            finally:
                c.close()
        except sqlite3.Error as ex:
            log("ont_toestel:", type(ex).__name__)
        c1 = _v1()
        if c1 is not None:
            try:
                from v2 import kern as k2
                for ip, d in k2.apparaten(c1).items():
                    namen = list(dict.fromkeys(x for x in (d.get("alias"), d.get("naam")) if x))
                    t = {"naam": namen[0] if namen else "", "namen": namen, "mac": (d.get("mac") or "").lower(), "ip": ip, "ip6": [],
                         "rol": "", "eerst": d.get("eerst"), "bron": "v1"}
                    if t["mac"] and t["mac"] in per_mac:
                        continue
                    alle.append(t)
                    per_ip.setdefault(ip, t)
                    if t["mac"]:
                        per_mac.setdefault(t["mac"], t)
            finally:
                c1.close()
        return per_ip, per_mac, alle
    return _gecachet("namen", 60, maak)


def _vlaggen_bron():
    """cs_besluit (tot > nu) en pf_tabel: {ip: {vlag}} en [(net, vlag)] (60 s)."""
    def maak():
        per_ip, nets = {}, []
        c = inzicht_ro()
        if c is None:
            return per_ip, nets
        try:
            if _tabel_bestaat(c, "cs_besluit"):
                for r in c.execute("SELECT DISTINCT ip FROM cs_besluit WHERE tot > ?", (_nu(),)):
                    if r[0]:
                        per_ip.setdefault(str(r[0]), set()).add("crowdsec")
            if _tabel_bestaat(c, "pf_tabel"):
                for tabel, ip in c.execute("SELECT tabel, ip FROM pf_tabel LIMIT 300000"):
                    vlag = "crowdsec" if str(tabel or "").lower().startswith("crowdsec") else f"geblokkeerd:{tabel}"
                    s = str(ip or "")
                    if "/" in s:
                        try:
                            nets.append((ipaddress.ip_network(s, strict=False), vlag))
                        except ValueError:
                            pass
                    elif s:
                        per_ip.setdefault(str(ip_obj(s) or s), set()).add(vlag)
        finally:
            c.close()
        return per_ip, nets
    return _gecachet("vlaggen", 60, maak)


class Omgeving:
    """Alles wat een verzoek nodig heeft om adressen te klasseren en te verrijken; lui geladen, in het geheugen."""

    def __init__(self):
        self._topo, self._netten, self._fwd = False, None, None
        self._info = {}

    @property
    def topo(self):
        if self._topo is False:
            self._topo = topo()
        return self._topo

    @property
    def netten(self):
        if self._netten is None:
            self._netten = netten()
        return self._netten

    def wan(self):
        return set(getattr(self.topo, "wan", ()) or ())

    def fw(self):
        return set(getattr(self.topo, "fw", ()) or ())

    def klassen(self, a):
        """De klassen van een adres: {'intern'}, {'extern'}, {'firewall'} of {'intern', 'firewall'} (§17.C7)."""
        s = str(a)
        if s in self.wan():
            return {"firewall"}
        uit = {"firewall"} if s in self.fw() else set()
        t = self.topo
        if any(a in n for n in _PRIVE if n.version == a.version) or (a.version == 6 and any(a in n for n in getattr(t, "v6", ()))) \
                or (t is not None and t.net(s)):
            uit.add("intern")
        elif not uit:
            uit.add("extern")
        return uit

    def net_van(self, a):
        """(naam, tag, cidr) van het lokale net van een adres, of None."""
        for n in self.netten:
            if n.get("_net") is not None and a.version == n["_net"].version and a in n["_net"]:
                return n.get("naam") or n.get("dev") or "", n.get("tag"), n.get("cidr")
        t = self.topo.net(str(a)) if self.topo is not None else None
        return (t[2], None, t[0]) if t else None

    def zoek_net(self, naam, tag=None):
        """Een net op tag of naam (hoofdletterongevoelig) uit netten() en de topologie: [(cidr, naam, tag)]."""
        uit = []
        for n in self.netten:
            if n.get("_net") is None:
                continue
            if (tag is not None and n.get("tag") == tag) or (naam and naam.lower() in
                                                             {str(n.get("naam") or "").lower(), str(n.get("dev") or "").lower()}):
                uit.append((n["_net"], n.get("naam") or n.get("dev") or "", n.get("tag")))
        if not uit and naam and self.topo is not None:
            for net, iid, descr in self.topo.nets:
                if naam.lower() in (str(iid).lower(), str(descr).lower()):
                    uit.append((net, descr, None))
        return uit

    # -------- Inkomend: doorverwijzingen (labels van in_bron) → doeladres
    def fwd_doelen(self):
        if self._fwd is None:
            self._fwd = {}
            for f in getattr(self.topo, "forwards", None) or []:
                lab = f"fwd:{f.get('proto')}/{f.get('poort')}"
                if ip_obj(f.get("doel")):
                    self._fwd.setdefault(lab, str(ip_obj(f.get("doel"))))
        return self._fwd

    def fwd_doel(self, label):
        """Het doel van een label: een adres, 'firewall' (wan:/vpn:) of None (§17.C3)."""
        s = str(label or "")
        if s.startswith("fwd:"):
            return self.fwd_doelen().get(s)
        if s.startswith("onbekend:") and ">" in s:
            a = ip_obj(s.rsplit(">", 1)[1])
            return str(a) if a else None
        if s.startswith(("wan:", "vpn:")):
            return "firewall"
        return None

    # -------- verrijking (§6.7)
    def info(self, waarde):
        """{naam, rol, vlan, land, asn, vlag} voor een adres of plaatshouder (in het geheugen per waarde)."""
        s = "" if waarde is None else str(waarde)
        if s in self._info:
            return self._info[s]
        d = {"naam": None, "rol": None, "vlan": None, "land": None, "asn": None, "vlag": []}
        if s.startswith("ext:"):
            cc = s[4:]
            d["naam"], d["land"] = f"internet (land {cc})", (cc if cc != "??" else None)
        elif s == "wan":
            d["naam"] = "firewall (WAN)"
        elif s == "firewall":
            d["naam"] = "firewall"
        else:
            a = ip_obj(s)
            if a is not None:
                self._adres(d, a)
        self._info[s] = d
        return d

    def _adres(self, d, a):
        s = str(a)
        per_ip, _, _ = _namen()
        t = per_ip.get(s)
        if t:
            d["naam"], d["rol"] = t["naam"] or None, t["rol"] or None
        kl = self.klassen(a)
        if not d["naam"] and "firewall" in kl:
            d["naam"] = "firewall (WAN)" if s in self.wan() else "firewall"
        if "intern" in kl:
            n = self.net_van(a)
            if n:
                d["vlan"] = f"{n[0]} (VLAN {n[1]})" if n[1] is not None else (n[0] or None)
        elif "extern" in kl:
            try:
                from v2 import geo
                d["land"] = geo.land(s)
                x = geo.asn(s)
                d["asn"] = f"AS{x[0]} {x[1] or ''}".strip() if x else None
            except Exception:
                pass
        d["vlag"] = self.vlaggen(a)

    def vlaggen(self, a):
        """crowdsec (cs_besluit met tot > nu, pf-tabellen crowdsec*), geblokkeerd:<tabel>, dreiging (feeds) — §17.C12."""
        per_ip, nets = _vlaggen_bron()
        v = set(per_ip.get(str(a), ()))
        for n, vlag in nets:
            if n.version == a.version and a in n:
                v.add(vlag)
        try:
            from v2 import feeds
            if a.version == 4 and feeds.zoek(str(a)):
                v.add("dreiging")
        except Exception:
            pass
        return sorted(v)

    def verrijk(self, rijen, kols):
        """Velden <k>_naam, <k>_rol, <k>_vlan, <k>_land, <k>_asn, <k>_vlag bij elke ip- en doelkolom. Een fout laat de rij staan
        zonder die velden (log: alleen het soort fout)."""
        doelen = [(c["k"], c.get("ip")) for c in kols if c["soort"] in ("ip", "doel")]
        bij_doel = {c.get("ip") for c in kols if c["soort"] == "doel"}
        for r in rijen:
            for k, ipk in doelen:
                if k in bij_doel:
                    continue
                try:
                    if ipk:
                        lab = r.get(k)
                        ip = r.get(ipk)
                        if ip in (None, "") and str(lab or "").startswith(("wan:", "vpn:")):
                            ip = "firewall"
                        d = dict(self.info(ip if ip not in (None, "") else (lab if ip_obj(lab) or lab == "firewall" else None)))
                    else:
                        d = self.info(r.get(k))
                    for veld in ("naam", "rol", "vlan", "land", "asn", "vlag"):
                        r[f"{k}_{veld}"] = list(d[veld]) if veld == "vlag" else d[veld]
                except Exception as ex:
                    log("verrijking:", type(ex).__name__)
        return rijen

    # -------- toestellen (§17.C10)
    def toestellen(self, tekst):
        """Toestellen waarvan een naam gelijk is aan of de tekst bevat: [(toestel, {ip: [(van, tot)]})], gedeeld, te_veel."""
        t = tekst.lower()
        per_ip, per_mac, alle = _namen()
        hits = []
        for x in alle:
            namen = [n.lower() for n in x["namen"]]
            if t in namen:
                hits.append((0, x))
            elif any(t in n for n in namen):
                hits.append((1, x))
        hits.sort(key=lambda h: (h[0], h[1]["naam"].lower()))
        te_veel = len(hits) > MAX_TOESTELLEN
        gekozen = [x for _, x in hits[:MAX_TOESTELLEN]]
        macs = {x["mac"] for x in gekozen if x["mac"]}
        arp, ander = self._arp(macs)
        uit, gedeeld = [], []
        for x in gekozen:
            vensters = {}
            rijen = arp.get(x["mac"], []) if x["mac"] else []
            if rijen:
                huidig = max(rijen, key=lambda r: r[2])
                if x["ip"] and x["ip"] != huidig[0] and not any(r[0] == x["ip"] for r in rijen):
                    vensters.setdefault(x["ip"], []).append((-_ONEINDIG, _ONEINDIG))
                for ip, eerst, laatst in rijen:
                    eind = _ONEINDIG if (ip, eerst, laatst) == huidig else laatst
                    vensters.setdefault(ip, []).append((eerst, eind))
            elif x["ip"]:
                vensters.setdefault(x["ip"], []).append((-_ONEINDIG, _ONEINDIG))
            for a in x["ip6"] + [ip for ip, mac in (getattr(self.topo, "ndp", None) or {}).items() if x["mac"] and mac == x["mac"]]:
                if ip_obj(a):
                    vensters[str(ip_obj(a))] = [(-_ONEINDIG, _ONEINDIG)]
            uit.append((x, vensters))
            for ip, mac, eerst, laatst in ander:
                if ip in vensters and mac != x["mac"]:
                    andere = per_mac.get(mac)
                    gedeeld.append(f"{ip} gedeeld met {(andere or {}).get('naam') or 'een ander toestel'} tussen {toon_tijd(eerst)} "
                                   f"en {toon_tijd(laatst)}")
        return uit, sorted(set(gedeeld)), te_veel

    def _arp(self, macs):
        """arp (intel.db) voor deze MAC's: {mac: [(ip, eerst, laatst)]} en de rijen van andere MAC's op dezelfde adressen."""
        per, ander = {}, []
        c = _intel_ro() if macs else None
        if c is None:
            return per, ander
        try:
            if not _tabel_bestaat(c, "arp"):
                return per, ander
            lijst = sorted(macs)
            q = ",".join("?" * len(lijst))
            for r in c.execute(f"SELECT ip, lower(mac), eerst, laatst FROM arp WHERE lower(mac) IN ({q})", lijst):
                a = ip_obj(r[0])
                if a:
                    per.setdefault(r[1], []).append((str(a), r[2] or 0, r[3] or 0))
            ips = sorted({ip for rijen in per.values() for ip, _, _ in rijen})
            if ips:
                q2 = ",".join("?" * len(ips))
                for r in c.execute(f"SELECT ip, lower(mac), eerst, laatst FROM arp WHERE ip IN ({q2}) AND lower(mac) NOT IN ({q})",
                                   ips + lijst):
                    ander.append((r[0], r[1], r[2] or 0, r[3] or 0))
        finally:
            c.close()
        return per, ander


# ---------------------------------------------------------------- adresfilters: van en naar (§6.3, §17.C3, §17.C7, §17.C9–C11)
_LABEL = ("fwd:", "wan:", "vpn:", "onbekend:")
_VOORVOEGSEL = re.compile(r"\d{1,3}(?:\.\d{1,3}){0,2}\.?")
_EXT = re.compile(r"ext:([A-Za-z]{2}|\?\?)")


class Term:
    """Eén term van een adresfilter. soort: klasse, label, plaats, land, net, adres, toestel, doellabel."""

    def __init__(self, tekst, uit, soort, **k):
        self.tekst, self.uit, self.soort = tekst, uit, soort
        self.waarde = k.get("waarde")
        self.nets = k.get("nets") or []
        self.vensters = k.get("vensters") or {}
        self.uitleg = k.get("uitleg") or tekst

    def exact(self):
        """Het adres als dit een exact adres zonder venster is (dan mag het filter een IN worden)."""
        return self.waarde if self.soort == "adres" else None

    def past_adres(self, s, a, omg):
        """True/False, of een lijst vensters [(van, tot)] die de tijd van de rij moet raken."""
        sr = self.soort
        if sr == "plaats":
            return s == self.waarde
        if sr == "label":
            return s.startswith(self.waarde) if self.waarde.endswith(":") else s == self.waarde
        if sr == "klasse":
            if self.waarde == "firewall":
                return s in ("wan", "firewall") or (a is not None and "firewall" in omg.klassen(a))
            if self.waarde == "intern":
                return s == "lokaal" or (a is not None and "intern" in omg.klassen(a))
            return s.startswith("ext:") or (a is not None and "extern" in omg.klassen(a))
        if sr == "land":
            if s == "ext:" + self.waarde:
                return True
            if a is None or "extern" not in omg.klassen(a):
                return False
            try:
                from v2 import geo
                return (geo.land(s) or "").upper() == self.waarde
            except Exception:
                return False
        if a is None:
            return False
        if sr == "adres":
            return s == self.waarde
        if sr == "net":
            return any(a.version == n.version and a in n for n in self.nets)
        if sr == "toestel":
            return self.vensters.get(s) or False
        return False


def _venster_raakt(m, t0, t1):
    if m is True or m is False:
        return m
    if t0 is None and t1 is None:
        return True
    lo = -_ONEINDIG if t0 is None else t0
    hi = _ONEINDIG if t1 is None else t1
    return any(a <= hi and lo <= b for a, b in m)


class Adresfilter:
    """De termen van van of naar, gecompileerd tot een SQL-voorwaarde. modus: 'ip' (één adreskolom), 'doel' (Aanmeldingen naar:
    het label doel en doel_ip) of 'fwd' (Inkomend naar: het label van de doorverwijzing → haar doeladres)."""

    def __init__(self, veld, tekst, modus, omg, vraag):
        self.veld, self.modus, self.omg, self.vraag = veld, modus, omg, vraag
        self.termen = []
        ruw = _lijst(tekst)
        if len(ruw) > MAX_TERMEN:
            raise ValueError(f"{veld}: hoogstens {MAX_TERMEN} termen (gescheiden door komma's)")
        for x in ruw:
            t = x.strip()
            uit = t.startswith("!")
            if uit:
                t = t[1:].strip()
            if not t:
                raise ValueError(f"{veld}: een lege term na '!'")
            if len(t) > MAX_TERM:
                raise ValueError(f"{veld}: een term is hoogstens {MAX_TERM} tekens")
            self.termen.append(self._term(t, uit))
        self._geheugen = {}

    def uitleg(self):
        return ", ".join(("niet " if t.uit else "") + t.uitleg for t in self.termen)

    # -------- een term herkennen (volgorde zoals ontwerp §6.3)
    def _term(self, t, uit):
        lt = t.lower()
        if lt in ("intern", "extern", "firewall"):
            uitleg = {"intern": "intern (privé-adressen, eigen netten en IPv6-prefixen)",
                      "extern": "extern (publieke adressen en ext:XX)",
                      "firewall": "firewall (WAN, de adressen van de firewall en het doel 'firewall')"}[lt]
            return Term(t, uit, "klasse", waarde=lt, uitleg=uitleg)
        if lt.startswith(_LABEL):
            return Term(t, uit, "label", waarde=lt, uitleg=f"{lt} (label)")
        m = _EXT.fullmatch(t)
        if m:
            return Term(t, uit, "plaats", waarde="ext:" + m.group(1).upper(), uitleg="ext:" + m.group(1).upper())
        if lt in PLAATSHOUDERS:                    # hoofdletterongevoelig (de gsm zet 'Lokaal'); in de databank in kleine letters
            return Term(t, uit, "plaats", waarde=lt, uitleg=lt)
        if lt.startswith("land:"):
            cc = t[5:].strip().upper()
            if not re.fullmatch(r"[A-Z]{2}|\?\?", cc):
                raise ValueError(f"'{t}': land: met een landcode van twee letters (bv. land:BE)")
            return Term(t, uit, "land", waarde=cc, uitleg=f"land {cc}")
        if lt.startswith("vlan:"):
            w = t[5:].strip()
            gevonden = self.omg.zoek_net(w, int(w) if w.isdigit() else None)
            if not gevonden:
                raise ValueError(f"'{t}': geen adres, net, VLAN of toestel gevonden")
            return self._netterm(t, uit, gevonden)
        a = ip_obj(t)
        if a is not None and "/" not in t:
            return Term(t, uit, "adres", waarde=str(a), uitleg=str(a))
        if "/" in t:
            try:
                n = ipaddress.ip_network(t.strip("[]"), strict=False)
            except ValueError:
                raise ValueError(f"'{t}': geen adres, net, VLAN of toestel gevonden") from None
            return Term(t, uit, "net", nets=[n], uitleg=str(n))
        kaal = t[:-1] if t.endswith("*") else t
        if _VOORVOEGSEL.fullmatch(kaal):
            delen = [int(x) for x in kaal.rstrip(".").split(".")]
            if all(0 <= x <= 255 for x in delen):
                n = ipaddress.ip_network(".".join(map(str, delen + [0] * (4 - len(delen)))) + f"/{8 * len(delen)}")
                return Term(t, uit, "net", nets=[n], uitleg=str(n))
        gevonden = self.omg.zoek_net(t)
        if gevonden:
            return self._netterm(t, uit, gevonden)
        if len(t) < 2:
            raise ValueError(f"'{t}': geen adres, net, VLAN of toestel gevonden")
        return self._toestelterm(t, uit)

    def _netterm(self, t, uit, gevonden):
        tekst = ", ".join(f"{n} ({naam}{', VLAN ' + str(tag) if tag is not None else ''})" for n, naam, tag in gevonden)
        return Term(t, uit, "net", nets=[n for n, _, _ in gevonden], uitleg=f"'{t}' → {tekst}")

    def _toestelterm(self, t, uit):
        toestellen, gedeeld, te_veel = self.omg.toestellen(t)
        vensters = {}
        for _, v in toestellen:
            for ip, lijst in v.items():
                vensters.setdefault(ip, []).extend(lijst)
        labels = self.vraag.doellabels(t) if self.modus == "doel" else []
        if not vensters and not labels:
            raise ValueError(f"'{t}': geen adres, net, VLAN of toestel gevonden")
        w = self.vraag.waarschuwingen
        if te_veel:
            w.append(f"'{t}': meer dan {MAX_TOESTELLEN} toestellen gevonden; alleen de eerste {MAX_TOESTELLEN} tellen mee")
        for g in gedeeld:
            w.append(f"'{t}': adres {g}")
        if vensters:
            w.append(f"'{t}': tijdelijke IPv6-adressen van een toestel worden niet altijd gevonden")
        delen = []
        if toestellen:
            nt, ni = len(toestellen), len(vensters)
            delen.append(f"{nt} toestel{'len' if nt != 1 else ''}, {ni} IP{chr(39)}s" if ni != 1 else f"{nt} toestel, 1 IP")
        if labels:
            delen.append("machine " + ", ".join(f"'{x}'" for x in labels[:5]))
        return Term(t, uit, "toestel", vensters=vensters, waarde=t.lower(), uitleg=f"'{t}' → " + "; ".join(delen))

    # -------- toepassen
    def _resultaten(self, sleutel):
        """Per term: True/False/vensters, in het geheugen per verschillende waarde."""
        r = self._geheugen.get(sleutel)
        if r is None:
            r = [self._past(t, sleutel) for t in self.termen]
            if len(self._geheugen) < 200000:
                self._geheugen[sleutel] = r
        return r

    def _past(self, term, sleutel):
        omg = self.omg
        if self.modus == "doel":
            doel, doel_ip = sleutel
            s_doel = str(doel or "")
            if term.soort == "toestel" and term.waarde in s_doel.lower():
                return True
            if term.soort in ("plaats", "label") and s_doel == term.waarde:
                return True
            if term.soort == "klasse" and (term.waarde, s_doel) in (("firewall", "firewall"), ("intern", "deze server")):
                return True
            ip = doel_ip if doel_ip not in (None, "") else (s_doel if ip_obj(s_doel) else None)
            if ip is None:
                return False
            return term.past_adres(str(ip_obj(ip)), ip_obj(ip), omg)
        if self.modus == "fwd":
            label = str(sleutel or "")
            if term.soort == "label" or (term.soort == "plaats" and term.waarde == label):
                return term.past_adres(label, None, omg)
            doel = omg.fwd_doel(label)
            if doel is None:
                return False
            if doel == "firewall":
                return term.soort == "klasse" and term.waarde == "firewall"
            return term.past_adres(doel, ip_obj(doel), omg)
        s = str(sleutel or "")
        a = ip_obj(s)
        return term.past_adres(str(a) if a is not None else s, a, omg)

    def past(self, sleutel, t0, t1):
        res = self._resultaten(sleutel)
        pos = [r for t, r in zip(self.termen, res) if not t.uit]
        if pos and not any(_venster_raakt(r, t0, t1) for r in pos):
            return False
        return not any(_venster_raakt(r, t0, t1) for t, r in zip(self.termen, res) if t.uit)

    def sql(self, naam, kolom, tijd):
        """(voorwaarde, parameters, functies) voor de binnenste WHERE. Alleen exacte adressen zonder uitsluiting → IN (gebruikt de
        index); anders de SQL-functie <naam>."""
        if not self.termen:
            return None
        exact = [t.exact() for t in self.termen]
        if all(exact) and not any(t.uit for t in self.termen) and self.modus != "fwd":
            q = ",".join("?" * len(exact))
            if self.modus == "doel":
                return f"(doel_ip IN ({q}) OR doel IN ({q}))", exact + exact, {}
            return f"{kolom} IN ({q})", exact, {}
        t0, t1 = tijd
        if self.modus == "doel":
            fn = lambda d, ip, a, b: 1 if self.past((d, ip), a, b) else 0          # noqa: E731
            return f"{naam}(doel, doel_ip, {t0}, {t1}) = 1", [], {naam: (4, fn)}
        fn = lambda w, a, b: 1 if self.past(w, a, b) else 0                         # noqa: E731
        return f"{naam}({kolom}, {t0}, {t1}) = 1", [], {naam: (3, fn)}


# ---------------------------------------------------------------- de vraag: parameters controleren en de SQL bouwen
SLEUTELS = ("periode", "vanaf", "tot", "van", "naar", "vast", "gebruiker", "dienst", "resultaat", "bron", "methode", "poort", "proto",
            "actie", "richting", "groep", "sort", "asc", "n", "offset", "grafiek")
LIJST_PARAMETERS = ("van", "naar", "gebruiker", "dienst", "bron", "methode", "poort", "proto")   # meerdere waarden → komma's
AANM_ALLEEN = ("gebruiker", "dienst", "resultaat", "methode")
VERB_ALLEEN = ("poort", "proto", "actie", "richting")
_JA, _NEE = ("1", "true", "ja", "aan", "on"), ("0", "false", "nee", "uit", "off")


class Vraag:
    """Een gecontroleerde vraag voor één weergave: periode, bron, groepering, filters, sortering en paging. Elke fout in de
    parameters is een ValueError met een leesbare tekst (→ 400); geen waarde van de gebruiker komt in de SQL."""

    def __init__(self, weergave, p, budget=None, omg=None, threads=False):
        if weergave not in WEERGAVEN:
            raise ValueError("weergave: aanmeldingen of verbindingen")
        self.weergave = weergave
        self.p = {k: ("" if v is None else str(v)).strip() for k, v in (p or {}).items() if k in SLEUTELS}
        self.omg = omg or Omgeving()
        self.budget = budget or Budget(tijd_s())
        self.waarschuwingen, self.uitleg, self.alternatief = [], {}, None
        self.conds, self.functies, self.c = [], {}, None
        self.filters_log = {}
        try:
            self._periode()
            self._bron_groep(threads)
            self._paging()
            self._negeer()
            self._filters()
            self._vast()
            self._sort()
        except BaseException:
            self.sluit()
            raise
        for naam, (narg, fn) in self.functies.items():
            if self.c is not None:
                self.c.create_function(naam, narg, fn, deterministic=True)

    def sluit(self):
        if self.c is not None:
            try:
                self.c.close()
            except Exception:
                pass
            self.c = None

    # -------- periode (§6.2)
    def _periode(self):
        p = self.p
        naam = p.get("periode", "").lower()
        if naam and naam not in PERIODES:
            raise ValueError("periode: kies uit " + ", ".join(PERIODES))
        tot = _tijdstip("tot", p["tot"]) if p.get("tot") else _nu()
        if p.get("vanaf"):
            vanaf, naam = _tijdstip("vanaf", p["vanaf"]), "eigen"
        else:
            vanaf = tot - PERIODES[naam or "24u"]
            naam = "eigen" if p.get("tot") else (naam or "24u")
        if vanaf >= tot:
            raise ValueError("vanaf moet vóór tot liggen")
        if tot - vanaf > MAX_DAGEN * 86400:
            raise ValueError(f"de periode is hoogstens {MAX_DAGEN} dagen")
        self.vanaf, self.tot, self.periode_naam = vanaf, tot, naam
        self.filters_log["periode"] = naam
        self.filters_log["uren"] = round((tot - vanaf) / 3600, 1)

    # -------- bron, groepering, de verbinding
    def _bron_groep(self, threads):
        if self.weergave == "aanmeldingen":
            self.bron = "aanm"
        else:
            b = self.p.get("bron", "").lower() or "fw"
            if b not in VBRONNEN:
                raise ValueError("bron: kies uit " + ", ".join(VBRONNEN))
            self.bron = b
        G = GROEPEN[self.bron]
        g = self.p.get("groep", "").lower() or next(iter(G))
        if g not in G:
            if self.bron in STATE and g in ("uur", "geen"):
                raise ValueError(f"groep: '{g}' bestaat niet voor {VBRON_NAAM[self.bron]} ({GEEN_UURVERDELING}); kies uit "
                                 + ", ".join(G))
            raise ValueError("groep: kies uit " + ", ".join(G))
        self.groep, self.g, self.spec = g, G[g], BRON[self.bron]
        self.kols = kolommen(self.bron, g)
        self.state = self.bron in STATE
        self.c = werk_ro(threads) if self.spec["db"] == "werk" else inzicht_ro(threads)
        self.leeg = not _tabel_bestaat(self.c, self.spec["tabel"])
        self.budget.zet(self.c)
        if self.c is not None:
            omg = self.omg
            self.functies["aiv_ipkey"] = (1, ipkey)
            self.functies["aiv_fwdip"] = (1, lambda x: (lambda d: None if d in (None, "firewall") else d)(omg.fwd_doel(x)))
            self.functies["aiv_fwdpoort"] = (1, _fwd_poort)
            self.functies["aiv_fwdproto"] = (1, _fwd_proto)
            for naam, (narg, fn) in self.functies.items():
                self.c.create_function(naam, narg, fn, deterministic=True)
        self.filters_log.update(bron=self.bron, groep=g)

    def _getal(self, k, d, lo, hi):
        w = self.p.get(k, "")
        if w == "":
            return d
        if not re.fullmatch(r"\d{1,7}", w) or not lo <= int(w) <= hi:
            raise ValueError(f"{k}: een getal van {lo} tot {hi}")
        return int(w)

    def _janee(self, k, d):
        w = self.p.get(k, "").lower()
        if w == "":
            return d
        if w in _JA or w in _NEE:
            return w in _JA
        raise ValueError(f"{k}: 0 of 1")

    def _paging(self):
        self.n = self._getal("n", 200, 1, 1000)
        self.offset = self._getal("offset", 0, 0, 100000)
        self.met_grafiek = self._janee("grafiek", True)

    def _negeer(self):
        """Parameters van de andere weergave (of van een andere bron) gelden niet: een waarschuwing, geen 400."""
        if self.weergave == "aanmeldingen":
            gezet = [k for k in VERB_ALLEEN if self.p.get(k)]
            if gezet:
                self.waarschuwingen.append(", ".join(gezet) + ": geldt alleen voor Verbindingen (genegeerd)")
            return
        gezet = [k for k in AANM_ALLEEN if self.p.get(k)]
        if gezet:
            self.waarschuwingen.append(", ".join(gezet) + ": geldt alleen voor Aanmeldingen (genegeerd)")
        if self.p.get("actie") and self.bron != "fw":
            self.waarschuwingen.append("actie: geldt alleen voor het firewall-log (genegeerd)")
        if self.p.get("richting") and self.bron != "internet":
            self.waarschuwingen.append("richting: geldt alleen voor Internet (genegeerd)")

    # -------- filters (§6.3, §6.4)
    def _w(self, sql, *par):
        self.conds.append((sql, list(par)))

    def _tijd_kolommen(self):
        return ("uur", "uur + 3599") if self.spec["tijd"] == "uur" else ("eerst", "laatst")

    def _filters(self):
        p, proj = self.p, self.spec["proj"]
        if self.spec["tijd"] == "uur":
            self._w("uur >= ? AND uur < ?", self.vanaf // 3600 * 3600, self.tot)
        else:
            self._w("laatst >= ? AND eerst < ?", self.vanaf, self.tot)
        if self.bron == "aanm":
            self._filters_aanm()
        else:
            self._filters_verb()
        for veld in ("van", "naar"):
            if not p.get(veld):
                continue
            modus = "ip"
            if veld == "naar" and self.bron == "aanm":
                modus = "doel"
            elif veld == "naar" and self.bron == "inkomend":
                modus = "fwd"
            f = Adresfilter(veld, p[veld], modus, self.omg, self)
            self.uitleg[veld] = f.uitleg()
            self.filters_log[veld] = True
            if self.leeg:
                continue
            kolom = {"fwd": "fwd", "doel": "doel"}.get(modus) or proj[veld]
            sql, par, fns = f.sql(f"aiv_{veld}", kolom, self._tijd_kolommen())
            self._w(sql, *par)
            self.functies.update(fns)
            if modus == "fwd":
                self._inkomend_label(f)

    def _filters_aanm(self):
        p = self.p
        bronnen = [x.strip().lower() for x in _lijst(p.get("bron"))]
        if any(b not in BRONNEN for b in bronnen):
            raise ValueError("bron: kies uit " + ", ".join(BRONNEN))
        if bronnen:
            self._w(f"bron IN ({','.join('?' * len(bronnen))})", *bronnen)
            self.filters_log["bron"] = sorted(set(bronnen))
        r = p.get("resultaat", "").lower()
        if r not in ("", "alles"):
            r = {"geslaagd": "ok"}.get(r, r)
            if r not in ("ok", "mislukt"):
                raise ValueError("resultaat: kies uit ok, mislukt")
            self._w("resultaat = ?", r)
            self.filters_log["resultaat"] = r
        diensten = [x.strip().lower() for x in _lijst(p.get("dienst"))]
        if any(not re.fullmatch(r"[a-z0-9_.@+-]{1,24}", d) for d in diensten):
            raise ValueError("dienst: korte namen (letters, cijfers, . _ - @ +), gescheiden door komma's")
        if diensten:
            self._w(f"dienst IN ({','.join('?' * len(diensten))})", *diensten)
            self.filters_log["dienst"] = sorted(set(diensten))
        vast = self._vast_json()
        if "inspecteur" not in diensten and vast.get("dienst") != "inspecteur":
            self._w("dienst != 'inspecteur'")              # de eigen inspecteur standaard verborgen (§17.A6)
        methoden = [x.strip().lower() for x in _lijst(p.get("methode"))]
        if any(m not in METHODEN for m in methoden):
            raise ValueError("methode: kies uit " + ", ".join(METHODEN))
        if methoden:
            waarden = ["" if m == "geen" else m for m in methoden]
            self._w(f"methode IN ({','.join('?' * len(waarden))})", *waarden)
            self.filters_log["methode"] = sorted(set(methoden))
        self._gebruiker(p.get("gebruiker"))

    def _gebruiker(self, tekst):
        """Termen: deel van de naam (hoofdletterongevoelig); een merkteken («…») exact; '!' sluit uit."""
        termen = _lijst(tekst)
        if len(termen) > MAX_TERMEN:
            raise ValueError(f"gebruiker: hoogstens {MAX_TERMEN} termen (gescheiden door komma's)")
        pos, neg = [], []
        for x in termen:
            t = x.strip()
            uit = t.startswith("!")
            t = t[1:].strip() if uit else t
            if not t:
                raise ValueError("gebruiker: een lege term na '!'")
            if len(t) > MAX_TERM:
                raise ValueError(f"gebruiker: een term is hoogstens {MAX_TERM} tekens")
            cond = ("gebruiker = ?", t) if "«" in t else ("instr(lower(gebruiker), ?) > 0", t.lower())
            (neg if uit else pos).append(cond)
        if pos:
            self._w("(" + " OR ".join(s for s, _ in pos) + ")", *[v for _, v in pos])
        if neg:
            self._w("NOT (" + " OR ".join(s for s, _ in neg) + ")", *[v for _, v in neg])
        if termen:
            self.filters_log["gebruiker"] = True

    def _filters_verb(self):
        p, proj = self.p, self.spec["proj"]
        if p.get("poort"):
            self._poort(p["poort"], proj["poort"] if self.bron != "inkomend" else "aiv_fwdpoort(fwd)")
        protos = [x.strip().lower() for x in _lijst(p.get("proto"))]
        if any(x not in PROTOS for x in protos):
            raise ValueError("proto: kies uit " + ", ".join(PROTOS))
        if protos:
            waarden = sorted({w for x in protos for w in PROTOS[x]})
            kol = proj["proto"] if self.bron != "inkomend" else "aiv_fwdproto(fwd)"
            self._w(f"{kol} IN ({','.join('?' * len(waarden))})", *waarden)
            self.filters_log["proto"] = sorted(set(protos))
        a = p.get("actie", "").lower()
        if self.bron == "fw" and a not in ("", "alles"):
            a = {"toegelaten": "pass", "geblokkeerd": "block"}.get(a, a)
            if a not in ("pass", "block"):
                raise ValueError("actie: kies uit pass, block")
            self._w("actie = ?", a)
            self.filters_log["actie"] = a
        r = p.get("richting", "").lower()
        if self.bron == "internet" and r not in ("", "alles"):
            if r not in ("uit", "in"):
                raise ValueError("richting: kies uit uit, in")
            self._w("richting = ?", r)
            self.filters_log["richting"] = r

    def _poort(self, tekst, kol):
        pos, neg = [], []
        termen = _lijst(tekst)
        if len(termen) > MAX_TERMEN:
            raise ValueError(f"poort: hoogstens {MAX_TERMEN} termen")
        for x in termen:
            t = x.strip().lower()
            uit = t.startswith("!")
            t = t[1:].strip() if uit else t
            m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", t)
            if t in POORTNAMEN:
                lo = hi = POORTNAMEN[t]
            elif m:
                lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
            else:
                raise ValueError("poort: getallen (22), bereiken (8000-8100) of namen: " + ", ".join(POORTNAMEN))
            if not 0 <= lo <= hi <= 65535:
                raise ValueError("poort: van 0 tot 65535 (een bereik van laag naar hoog)")
            (neg if uit else pos).append((lo, hi))
        if pos:
            self._w("(" + " OR ".join(f"{kol} BETWEEN ? AND ?" for _ in pos) + ")", *[v for x in pos for v in x])
        if neg:
            self._w("NOT (" + " OR ".join(f"{kol} BETWEEN ? AND ?" for _ in neg) + ")", *[v for x in neg for v in x])
        self.filters_log["poort"] = True

    def _inkomend_label(self, f):
        """Inkomend: een naar-term die geen enkel label raakt → waarschuwing en een alternatief (Internet, richting in) — §17.C3."""
        if not any(not t.uit and t.soort not in ("label", "plaats") for t in f.termen):
            return
        labels = set(self.omg.fwd_doelen())
        labels |= {r[0] for r in self.c.execute("SELECT DISTINCT fwd FROM in_bron LIMIT 5000") if r[0]}
        if not any(f.past(lab, None, None) for lab in labels):
            self.waarschuwingen.append("naar: geen doorverwijzing (port-forward) naar dit adres gevonden; inkomend verkeer naar dat "
                                       "adres staat onder Internet, richting in")
            self.alternatief = {"bron": "internet", "richting": "in", "naar": self.p.get("naar", "")}

    def doellabels(self, tekst):
        """Aanmeldingen: labels van machines (doel) die de tekst bevatten (voor naar)."""
        if self.c is None or self.leeg:
            return []
        return [r[0] for r in self.c.execute("SELECT DISTINCT doel FROM aanm WHERE instr(lower(doel), ?) > 0 LIMIT 20",
                                             (tekst.lower(),))]

    # -------- vast (§17.C9)
    def _vast_json(self):
        w = self.p.get("vast", "")
        if not w:
            return {}
        try:
            d = json.loads(w)
        except ValueError:
            d = None
        if not isinstance(d, dict):
            raise ValueError("vast: een JSON-object {dimensie: waarde}")
        return d

    def _vast(self):
        d = self._vast_json()
        dims = self.g["dims"]
        for k, v in d.items():
            if k not in dims:
                raise ValueError("vast: alleen " + ", ".join(dims) + f" (de dimensies van '{self.groep}')")
            if isinstance(v, bool) or not isinstance(v, (str, int, float, type(None))) \
                    or (isinstance(v, int) and not -2 ** 63 <= v < 2 ** 63) or (isinstance(v, float) and not math.isfinite(v)):
                raise ValueError("vast: elke waarde is tekst of een getal")      # buiten 64 bit: sqlite3 gooit anders OverflowError
            if k in ("uur", "poort") and isinstance(v, str) and re.fullmatch(r"-?\d{1,12}", v):
                v = int(v)
            self._w(f"{self.spec['proj'][k]} IS ?", v)
        if d:
            self.filters_log["vast"] = True

    # -------- sortering (§6.6)
    def _sort(self):
        keys = [c["k"] for c in self.kols]
        s = self.p.get("sort", "") or self.g["sort"]
        if s not in keys:
            raise ValueError("sort: kies uit " + ", ".join(keys))
        soort = {c["k"]: c["soort"] for c in self.kols}
        standaard = bool(self.p.get("sort")) and soort[s] in ("ip", "doel", "tekst")
        self.sort, self.asc = s, self._janee("asc", standaard)
        volgorde = [s] + [k for k in self.g["dims"] if k != s]
        self.ipsort = [k for k in volgorde if soort[k] in ("ip", "doel")]      # numeriek: de sleutel van aiv_ipkey (zie _gesorteerd)

        def expr(k):
            return f"COALESCE(k_{k}.s, '9:')" if k in self.ipsort else f"g.{k}"      # NULL → '9:' zoals ipkey(None)
        self.order = ", ".join([f"{expr(s)} {'ASC' if self.asc else 'DESC'}"] + [expr(k) for k in volgorde[1:]])

    # -------- SQL
    def _binnen(self):
        proj = ", ".join(k if e == k else f"{e} AS {k}" for k, e in self.spec["proj"].items())
        waar = " AND ".join(s for s, _ in self.conds)
        return f"SELECT {proj} FROM {self.spec['tabel']} WHERE {waar}", [x for _, ps in self.conds for x in ps]

    def _groep_sql(self):
        binnen, par = self._binnen()
        g = self.g
        if g["rij"]:
            return f"SELECT {', '.join(g['dims'] + g['rij'])} FROM ({binnen})", par
        dims = ", ".join(g["dims"])
        aggs = ", ".join(f"{AGG[self.bron][m]} AS {m}" for m in g["maten"])
        return f"SELECT {dims}, {aggs} FROM ({binnen}) GROUP BY {dims}", par

    def _gesorteerd(self, q, extra=""):
        """De gegroepeerde vraag q als g, gesorteerd volgens self.order. De sorteersleutel van een IP- of doelkolom komt uit een tabel
        per vraag: elk verschillend adres gaat één keer door aiv_ipkey. In ORDER BY zelf zou de sorteerder die Python-functie voor elke
        rij oproepen (ook als gelijkspelbreker), en elke oproep wacht op de GIL die een CSV ernaast ook gebruikt (14 d → 400)."""
        if not self.ipsort:
            return f"SELECT g.*{extra} FROM ({q}) AS g ORDER BY {self.order}"
        adressen = " UNION ALL ".join(f"SELECT g.{k} AS a FROM g" for k in self.ipsort)
        koppel = " ".join(f"LEFT JOIN k AS k_{k} ON k_{k}.a = g.{k}" for k in self.ipsort)
        return (f"WITH g AS MATERIALIZED ({q}), adres AS MATERIALIZED (SELECT DISTINCT a FROM ({adressen})), "
                f"k AS MATERIALIZED (SELECT a, aiv_ipkey(a) AS s FROM adres) SELECT g.*{extra} FROM g {koppel} ORDER BY {self.order}")

    def lijst_sql(self):
        q, par = self._groep_sql()
        return self._gesorteerd(q, ", COUNT(*) OVER () AS _totaal") + " LIMIT ? OFFSET ?", par + [self.n, self.offset]

    def csv_sql(self, limiet):
        q, par = self._groep_sql()
        return self._gesorteerd(q) + " LIMIT ?", par + [int(limiet)]

    def samen_sql(self):
        binnen, par = self._binnen()
        return "SELECT " + ", ".join(f"{e} AS {k}" for k, e in SAMENVATTING[self.bron].items()) + f" FROM ({binnen})", par

    def grafiek_sql(self):
        binnen, par = self._binnen()
        a, b, _ = GRAFIEK[self.bron]
        return f"SELECT uur, {a} AS a, {b} AS b FROM ({binnen}) GROUP BY uur", par

    def rij(self, r):
        d = {}
        for c in self.kols:
            k = c["k"]
            v = r[k]
            if c["soort"] == "lijst":
                if isinstance(v, str) and v.startswith("["):              # json_group_array (fw: intf, label)
                    v = [x for x in json.loads(v) if x not in (None, "")]
                else:                                                     # GROUP_CONCAT van vaste waarden (methoden, logbronnen)
                    v = [x for x in str(v).split(",") if x] if v else []
            elif k in TELLERS:
                v = int(v or 0)
            d[k] = v
        return d


def _fwd_deel(label):
    s = str(label or "")
    if ":" not in s:
        return None, None
    s = s.split(":", 1)[1].split(">", 1)[0]
    proto, _, poort = s.partition("/")
    return proto.lower() or None, poort


def _fwd_poort(label):
    _, poort = _fwd_deel(label)
    m = re.match(r"\d{1,5}", poort or "")
    return int(m.group(0)) if m else None


def _fwd_proto(label):
    return _fwd_deel(label)[0]


# ---------------------------------------------------------------- het lijstantwoord (§7, §17.C4)
DRUK = "Er lopen al twee analyses tegelijk en de wachttijd is om; probeer het zo meteen opnieuw."


def periode_tekst(v):
    if v.periode_naam not in ("eigen", None):
        n = v.periode_naam
        return "de laatste " + (n[:-1] + " u" if n.endswith("u") else n[:-1] + " dagen" if n != "alles" else "400 dagen")
    return f"{toon_tijd(v.vanaf)} – {toon_tijd(v.tot)}"


def _samenvatting(v):
    if v.leeg:
        s = {k: 0 for k in SAMENVATTING[v.bron]}
    else:
        sql, par = v.samen_sql()
        r = v.c.execute(sql, par).fetchone()
        s = {k: int(r[k] or 0) for k in SAMENVATTING[v.bron]}
    if v.state:
        s["tekst"] = f"{s['rijen']} rijen actief in {periode_tekst(v)}; tellers sinds eerst gezien"
    return s


def _grafiek(v):
    if v.state:
        return {"soort": v.bron, "stap": None, "punten": [], "labels": {}, "reden": GEEN_UURVERDELING}
    from v2 import kern as k2
    a_sql, b_sql, labels = GRAFIEK[v.bron]
    per_uur = {}
    if not v.leeg:
        sql, par = v.grafiek_sql()
        per_uur = {int(r["uur"]): (int(r["a"] or 0), int(r["b"] or 0)) for r in v.c.execute(sql, par)}
    v0 = v.vanaf // 3600 * 3600
    punten = []
    if v.tot - v.vanaf <= 3 * 86400:
        stap, t = "uur", v0
        while t < v.tot:
            a, b = per_uur.get(t, (0, 0))
            punten.append({"t": t, "t_eind": t + 3600, "a": a, "b": b})
            t += 3600
    else:
        stap, d = "dag", k2.dag(v0)
        index = {}
        while True:
            t = max(k2.dagstart(d), v0)
            if t >= v.tot:
                break
            volgende = k2.dag_plus(d, 1)
            index[d] = len(punten)
            punten.append({"t": t, "t_eind": min(k2.dagstart(volgende), v.tot), "a": 0, "b": 0})
            d = volgende
        for uur, (a, b) in per_uur.items():
            i = index.get(k2.dag(uur))
            if i is not None:
                punten[i]["a"] += a
                punten[i]["b"] += b
    return {"soort": v.bron, "stap": stap, "punten": punten, "labels": labels}


def lijst(weergave, p):
    """GET /api/inzicht/ipanalyse/<weergave>: zie de kop van dit bestand en het koppelvlak in CHANGELOG-ext57."""
    t0 = time.monotonic()
    budget = Budget(tijd_s())
    if not _SEM.acquire(timeout=max(0.05, budget.rest())):
        raise ValueError(DRUK)
    v = None
    try:
        v = Vraag(weergave, p, budget=budget)
        return _antwoord(v, t0)
    except sqlite3.OperationalError as ex:
        if _afgebroken(ex):
            raise ValueError(budget.tekst()) from None
        raise
    finally:
        if v is not None:
            v.sluit()
        _SEM.release()


def _antwoord(v, t0):
    rijen, totaal = [], 0
    if v.leeg:
        v.waarschuwingen.append("Nog geen gegevens: " + ("werk.db heeft nog geen aanmeldingen." if v.bron == "aanm" else
                                                         f"inzicht.db heeft nog geen tabel {v.spec['tabel']}."))
    else:
        sql, par = v.lijst_sql()
        ruw = v.c.execute(sql, par).fetchall()
        rijen = [v.rij(r) for r in ruw]
        totaal = int(ruw[0]["_totaal"]) if ruw else (0 if v.offset == 0 else None)
    uit = {"weergave": v.weergave, "groep": v.groep, "kolommen": v.kols, "rijen": rijen, "totaal": totaal,
           "meer": totaal is not None and v.offset + len(rijen) < totaal, "n": v.n, "offset": v.offset, "sort": v.sort, "asc": v.asc,
           "periode": {"vanaf": v.vanaf, "tot": v.tot, "naam": v.periode_naam}, "samenvatting": None, "grafiek": None,
           "uitleg": v.uitleg, "waarschuwingen": v.waarschuwingen, "alternatief": v.alternatief}
    if v.weergave == "verbindingen":
        uit["bron"] = v.bron
    if v.state:
        v.waarschuwingen.append(STATE_WAARSCHUWING[v.bron])
    if v.offset == 0:
        for k, fn in (("samenvatting", _samenvatting), ("grafiek", _grafiek)):
            if k == "grafiek" and not v.met_grafiek:
                continue
            try:
                if v.budget.rest() <= 0:                     # al op: niet beginnen (een kleine vraag haalt de progress-handler niet)
                    raise sqlite3.OperationalError("interrupted")
                uit[k] = fn(v)
            except sqlite3.OperationalError as ex:
                if not _afgebroken(ex):
                    raise
                v.waarschuwingen.append(f"{k}: niet berekend, de tijd van {v.budget.s:g} s was op")
    v.omg.verrijk(rijen, v.kols)
    uit["ms"] = int((time.monotonic() - t0) * 1000)
    return uit


def csv_vraag(weergave, p):
    """Dezelfde vraag als lijst() zonder paging, met een verbinding die over threads mag (de stroom van uitvoer.py; §17.C13) en een
    tijdbudget van CSV_TIJD_S. Geeft de Vraag; de beller sluit ze (v.sluit())."""
    return Vraag(weergave, p, budget=Budget(CSV_TIJD_S), threads=True)


# ---------------------------------------------------------------- meta (§7)
NOTITIES = (
    "PBS: alleen mislukte aanmeldingen zichtbaar (geslaagde staan niet in het syslog van Proxmox Backup Server).",
    "WireGuard: actief in dit uur (geen aantal aanmeldingen).",
    "Remote syslog is niet geauthenticeerd: wat een toestel zelf logt, telt mee. Beperk de ontvanger tot je eigen toestellen.",
    "De eigen inspecteur is verborgen; kies de dienst 'inspecteur' om zijn aanmeldingen te zien.",
)
_DATA_VELDEN = ("gelezen", "nieuw", "groepen", "afgekapt", "ms", "onbekend", "verdacht", "fouten", "keuze", "klok", "laatst_gedaan",
                "zonder_aanmelding", "meer_namen", "meer_adressen", "achter")


def _bron_rij(r):
    d = {"status": r["status"], "ts": r["ts"], "laatst_ok": r["laatst_ok"], "fout": r["fout"], "tip": r["tip"]}
    try:
        data = json.loads(r["data"] or "{}")
    except ValueError:
        data = {}
    if isinstance(data, dict):
        d.update({k: data[k] for k in _DATA_VELDEN if k in data})
    return d


def _bronstand(c):
    aan_ = set(bronnen_aan())
    rijen = {}
    if _tabel_bestaat(c, "aanm_bron"):
        rijen = {r["id"]: _bron_rij(r) for r in c.execute("SELECT * FROM aanm_bron")}
    uit = []
    for b in BRONNEN:
        d = {"id": b, "naam": BRON_NAAM.get(b, b), "status": "nog", "ts": None, "laatst_ok": None, "fout": None, "tip": None,
             "geauthenticeerd": b in GEAUTHENTICEERD, "aan": b in aan_}
        d.update(rijen.get(b) or {})
        if b not in aan_:
            d["status"] = "uit"
        if d["status"] in ("recht", "fout") and not d.get("tip"):
            d["tip"] = BRON_TIP.get(b) or None
        uit.append(d)
    try:                                                   # bouwer A: kern.ipanalyse.bronstand() als die er is
        from .. import ipanalyse as I
        f = getattr(I, "bronstand", None)
        if callable(f):
            extra = {x.get("id"): x for x in (f(c) or []) if isinstance(x, dict) and x.get("id") in BRONNEN}
            for d in uit:
                x = extra.get(d["id"]) or {}
                data = x.get("data") if isinstance(x.get("data"), dict) else {}
                d.update({k: data[k] for k in _DATA_VELDEN if data.get(k) is not None})
                d.update({k: w for k, w in x.items() if k in ("status", "ts", "laatst_ok", "fout", "tip") and w is not None})
    except Exception as ex:
        log("bronstand:", type(ex).__name__)
    return uit


def _meta_aanm():
    uit = {"actief": actief(), "bewaar_d": bewaar_d(), "interval_min": interval_min(), "rijen": 0, "oudste": None, "nieuwste": None,
           "bronnen": [], "notities": list(NOTITIES)}
    c = werk_ro()
    try:
        Budget(tijd_s()).zet(c)
        if _tabel_bestaat(c, "aanm"):
            r = c.execute("SELECT COUNT(*), MIN(uur), MAX(laatst) FROM aanm").fetchone()
            uit.update(rijen=int(r[0] or 0), oudste=r[1], nieuwste=r[2])
        uit["bronnen"] = _bronstand(c)
        uit["diensten"] = [r[0] for r in c.execute("SELECT DISTINCT dienst FROM aanm ORDER BY dienst LIMIT 100")] \
            if _tabel_bestaat(c, "aanm") else []
    finally:
        c.close()
    return uit


def _meta_verb():
    from v2 import kern as k2
    nu = _nu()
    bronnen = {
        "fw": {"id": "fw", "naam": VBRON_NAAM["fw"], "tabel": "fw_log", "bewaar_d": max(1, EI("V3_FWLOG_DAGEN", 14)), "oudste": None,
               "nieuwste": None, "afgekapt": False, "toegelaten_gelogd": False},
        "internet": {"id": "internet", "naam": VBRON_NAAM["internet"], "tabel": "contact", "bewaar_d": max(1, EI("V3_CONTACT_DAGEN", 30)),
                     "oudste": None, "nieuwste": None, "rijen": 0},
        "lan": {"id": "lan", "naam": VBRON_NAAM["lan"], "tabel": "paar", "bewaar_d": None, "oudste": None, "nieuwste": None, "rijen": 0},
        "inkomend": {"id": "inkomend", "naam": VBRON_NAAM["inkomend"], "tabel": "in_bron", "bewaar_d": 35, "oudste": None,
                     "nieuwste": None, "rijen": 0},
    }
    c = inzicht_ro()
    if c is not None:
        try:
            Budget(tijd_s()).zet(c)
            for b, d in bronnen.items():
                if not _tabel_bestaat(c, d["tabel"]):
                    continue
                if b == "fw":
                    r = c.execute("SELECT MIN(uur), MAX(laatst) FROM fw_log").fetchone()
                    d["toegelaten_gelogd"] = c.execute("SELECT 1 FROM fw_log WHERE uur >= ? AND actie='pass' LIMIT 1",
                                                       (nu - 86400,)).fetchone() is not None
                    st = k2.mget(c, "bron:fwlog") or {}
                    d["afgekapt"] = bool(st.get("afgekapt"))
                    d["afgekapt_n"] = int(st.get("afgekapt_n") or 0)
                else:
                    r = c.execute(f"SELECT MIN(eerst), MAX(laatst), COUNT(*) FROM {d['tabel']}").fetchone()
                    d["rijen"] = int(r[2] or 0)
                d["oudste"], d["nieuwste"] = r[0], r[1]
        except sqlite3.OperationalError as ex:
            if not _afgebroken(ex):
                raise
        finally:
            c.close()
    for d in bronnen.values():
        d.pop("tabel")
    return {"bronnen": [bronnen[b] for b in VBRONNEN]}


def meta():
    """GET /api/inzicht/ipanalyse: geen vraag op de semafoor (§17.C4)."""
    uit = {"versie": VERSIE, "groepen": groepen(), "poortnamen": dict(POORTNAMEN), "protos": list(PROTOS), "methoden": list(METHODEN),
           "periodes": list(PERIODES), "csv_max": csv_max(), "tijd_s": tijd_s(), "csv_alleen_lan": aan("V5_EXPORT_ALLEEN_LAN", False),
           "logbronnen": [{"id": b, "naam": BRON_NAAM.get(b, b)} for b in BRONNEN], "fouten": []}
    for k, fn in (("aanmeldingen", _meta_aanm), ("verbindingen", _meta_verb)):
        try:
            uit[k] = fn()
        except Exception as ex:
            log("meta", k, type(ex).__name__)
            uit["fouten"].append(f"{k}: {type(ex).__name__}")
            uit[k] = None
    uit["diensten"] = (uit.get("aanmeldingen") or {}).pop("diensten", [])
    uit["netten"] = [{"naam": n.get("naam") or n.get("dev") or "", "tag": n.get("tag"), "cidr": n.get("cidr")} for n in netten()
                     if n.get("cidr")]
    return uit
