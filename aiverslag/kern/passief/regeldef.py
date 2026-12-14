# kern/passief/regeldef.py — ext59: syslog- en trapregels valideren (JSON → dict of ValueError met een Nederlandse tekst, §8.2 en §9.5)
# en de ingebouwde regels samenvoegen met hun aanpassingen uit pas_regel. Een eigen regel begint op 'aan', een ingebouwde syslogregel
# op 'proef' (besluit 52c); van een ingebouwde regel mag alleen AANPASBAAR afwijken. Hoogstens 50 regels die niet 'uit' staan.
import re
import json
import fnmatch
import hashlib
import ipaddress

from .. import werkdb
from ..werkdb import js, uit_js
from ..meldbeleid.model import ERNST, schoon_uit
from . import ingebouwd as IB, MAX_REGELS_ACTIEF

MODI = ("proef", "aan", "uit")
SLEUTELS_SYSLOG = ("host", "host+ip", "host+groep")
_OID = re.compile(r"\d+(\.\d+){1,127}")
_HOSTGLOB = re.compile(r"[A-Za-z0-9*?._\-\[\]]{1,64}")
_PROGGLOB = re.compile(r"[A-Za-z0-9*?._\-/@]{1,64}")
_ID = re.compile(r"[a-z0-9_]{1,40}")


def _js_in(def_):
    if isinstance(def_, str):
        try:
            def_ = json.loads(def_)
        except ValueError:
            raise ValueError("regel: geen geldige JSON") from None
    if not isinstance(def_, dict):
        raise ValueError("regel: een object verwacht")
    return def_


def _getal(v, naam, lo, hi):
    if isinstance(v, bool):
        raise ValueError(f"{naam}: geen getal")
    try:
        g = int(float(v))
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"{naam}: geen getal") from None
    if not lo <= g <= hi:
        raise ValueError(f"{naam}: tussen {lo} en {hi}")
    return g


def _lijst(v, naam, n, patroon=None):
    """Een lijst van tekst (of een tekst met komma's/|): ≤ n stukken, elk volgens patroon."""
    if v is None or v == "":
        return []
    if isinstance(v, str):
        v = [x for x in re.split(r"[,|]", v)]
    if not isinstance(v, (list, tuple)):
        raise ValueError(f"{naam}: een lijst verwacht")
    uit = []
    for x in v:
        x = str(x).strip()
        if not x:
            continue
        if patroon is not None and not patroon.fullmatch(x):
            raise ValueError(f"{naam}: ongeldige waarde")
        uit.append(x)
    if len(uit) > n:
        raise ValueError(f"{naam}: hoogstens {n}")
    return list(dict.fromkeys(uit))


def _ernst(v):
    e = str(v or "").strip().lower()
    if e not in ERNST:
        raise ValueError("ernst: één van " + ", ".join(ERNST))
    return e


def _modus(d, standaard):
    if "modus" in d and d["modus"] not in (None, ""):
        m = str(d["modus"]).strip().lower()
        if m not in MODI:
            raise ValueError("modus: proef, aan of uit")
        return m
    if "actief" in d and d["actief"] is not None:
        return standaard if d["actief"] else "uit"
    return standaard


def valideer_syslog(def_, proef=True):
    """Een eigen syslogregel (§8.2) → dict; ValueError met een Nederlandse tekst. proef=False slaat de giftige proef over (tests)."""
    from .regex import controleer
    d = _js_in(def_)
    naam = schoon_uit(d.get("naam"), 80)
    if not naam:
        raise ValueError("naam: verplicht")
    hl = bool(d.get("hoofdletters", False))
    uit = {"naam": naam, "hoofdletters": hl, "patroon": controleer(d.get("patroon"), hl, "patroon", proef),
           "hosts": _lijst(d.get("hosts", ["*"]), "hosts", 10, _HOSTGLOB), "prog": _lijst(d.get("prog"), "prog", 5, _PROGGLOB),
           "ernst": _ernst(d.get("ernst", "midden")), "drempel": _getal(d.get("drempel", 1), "drempel", 1, 1000),
           "venster_min": _getal(d.get("venster_min", 5), "venster_min", 5, 1440),
           "herstel_min": _getal(d.get("herstel_min", 60), "herstel_min", 5, 1440), "modus": _modus(d, "aan")}
    s = str(d.get("sleutel") or "host").strip().lower()
    if s not in SLEUTELS_SYSLOG:
        raise ValueError("sleutel: host, host+ip of host+groep")
    uit["sleutel"] = s
    for veld in ("herstel_patroon", "uitsluiten"):
        w = d.get(veld) or ""
        uit[veld] = controleer(w, hl, veld, proef) if str(w).strip() else ""
    if s == "host+groep" and not re.compile(uit["patroon"]).groups:
        raise ValueError("sleutel host+groep: het patroon heeft geen vanggroep")
    return uit


def _oidveld(v, naam, verplicht=True):
    s = str(v or "").strip()
    if not s:
        if verplicht:
            raise ValueError(f"{naam}: verplicht")
        return ""
    for deel in s.split("|"):
        kern = deel[:-2] if deel.endswith(".*") else deel
        if not _OID.fullmatch(kern):
            raise ValueError(f"{naam}: een OID zoals 1.3.6.1.6.3.1.1.5.3, een prefix met .* of alternatieven met |")
    if len(s) > 200 or s.count("|") > 4:
        raise ValueError(f"{naam}: te lang")
    return s


def valideer_trap(def_):
    """Een eigen trapregel (§9.5) → dict; ValueError met een Nederlandse tekst."""
    d = _js_in(def_)
    naam = schoon_uit(d.get("naam"), 80)
    if not naam:
        raise ValueError("naam: verplicht")
    van = []
    for x in _lijst(d.get("van"), "van", 20):
        try:
            n = ipaddress.ip_network(x, strict=False)
            if n.version == 6 and n.prefixlen >= 96 and n.network_address.ipv4_mapped:     # IPv4-mapped → IPv4 (besluit 35)
                n = ipaddress.ip_network(f"{n.network_address.ipv4_mapped}/{n.prefixlen - 96}")
            van.append(str(n))
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", x):
                raise ValueError("van: IP-adressen, CIDR's of toestelnamen") from None
            van.append(x.lower())
    s = str(d.get("sleutel") or "geen").strip()
    if s not in ("geen", "ifIndex") and not (s.startswith("varbind:") and _OID.fullmatch(s[8:])):
        raise ValueError("sleutel: geen, ifIndex of varbind:<oid>")
    return {"naam": naam, "oid": _oidveld(d.get("oid"), "oid"), "van": van, "ernst": _ernst(d.get("ernst", "midden")), "sleutel": s,
            "herstel_oid": _oidveld(d.get("herstel_oid"), "herstel_oid", False),
            "herstel_min": _getal(d.get("herstel_min", 60), "herstel_min", 0, 1440),
            "drempel": _getal(d.get("drempel", 1), "drempel", 1, 1000), "venster_min": _getal(d.get("venster_min", 5), "venster_min", 1, 1440),
            "modus": _modus(d, "aan")}


def _aanpassing(ingebouwd, d):
    """Alleen AANPASBAAR van een ingebouwde regel (gevalideerd); de rest komt altijd uit de code."""
    d = _js_in(d)
    uit = {}
    if "modus" in d or "actief" in d:
        uit["modus"] = _modus(d, "aan" if "oid" in ingebouwd else "proef")     # aanzetten van een ingebouwde syslogregel = eerst proef
    if "ernst" in d:
        uit["ernst"] = _ernst(d["ernst"])
    if "drempel" in d:
        uit["drempel"] = _getal(d["drempel"], "drempel", 1, 1000)
    if "venster_min" in d:
        uit["venster_min"] = _getal(d["venster_min"], "venster_min", 1 if "oid" in ingebouwd else 5, 1440)
    if "herstel_min" in d:
        uit["herstel_min"] = _getal(d["herstel_min"], "herstel_min", 0 if "oid" in ingebouwd else 5, 1440)
    if "hosts" in d and "oid" not in ingebouwd:
        uit["hosts"] = _lijst(d["hosts"], "hosts", 10, _HOSTGLOB)
    return uit


def _rijen(c, soort=None):
    try:
        q = "SELECT * FROM pas_regel" + (" WHERE soort=?" if soort else "") + " ORDER BY ingebouwd DESC, id"
        return [dict(r) for r in c.execute(q, (soort,) if soort else ())]
    except Exception:
        return []


def alle(c, soort=None):
    """Alle regels: [{id, soort, ingebouwd, aangepast, modus, actief, def}] — ingebouwd in de volgorde van de code, dan eigen regels."""
    rij = {r["id"]: r for r in _rijen(c, soort)}
    uit = []
    for s, bron in (("syslog", IB.syslogregels()), ("trap", IB.trapregels())):
        if soort and s != soort:
            continue
        for id_, d in bron.items():
            r = rij.get(id_)
            aanp = uit_js(r["def"], {}) if r and r["ingebouwd"] else {}
            d = dict(d, **{k: v for k, v in (aanp or {}).items() if k in IB.AANPASBAAR})
            uit.append({"id": id_, "soort": s, "ingebouwd": True, "aangepast": bool(aanp), "modus": d["modus"], "actief": d["modus"] != "uit",
                        "def": d})
    for id_, r in rij.items():
        if r["ingebouwd"]:
            continue
        d = uit_js(r["def"], None)
        if not isinstance(d, dict):
            continue
        d.setdefault("modus", "aan")
        uit.append({"id": id_, "soort": r["soort"], "ingebouwd": False, "aangepast": False, "modus": d["modus"], "actief": d["modus"] != "uit",
                    "def": d})
    return uit


def werkend(c, soort):
    """De regels die niet 'uit' staan, hoogstens MAX_REGELS_ACTIEF over syslog en trap samen (ingebouwd eerst)."""
    n = 0
    uit = []
    for x in alle(c):
        if x["modus"] == "uit":
            continue
        n += 1
        if n > MAX_REGELS_ACTIEF:
            break
        if x["soort"] == soort:
            uit.append(x)
    return uit


def _nieuw_id(soort, naam):
    return ("es_" if soort == "syslog" else "et_") + hashlib.sha1(f"{naam}{werkdb.stempel()}".encode()).hexdigest()[:8]


def bewaar(c, def_, id_=None, soort="syslog", door="gui", ip=None, ua=None):
    if soort not in ("syslog", "trap"):
        raise ValueError("soort: syslog of trap")
    ib = (IB.syslogregels() if soort == "syslog" else IB.trapregels())
    waarsch = []
    if id_ and id_ in ib:
        nieuw = _aanpassing(ib[id_], def_)                 # valideren buiten de transactie; samenvoegen erbinnen (hieronder)
        ingebouwd = 1
    else:
        if id_ and (not isinstance(id_, str) or not _ID.fullmatch(id_)):
            raise ValueError("id: ongeldig")
        if id_ and (id_.startswith(("ib_", "it_"))):
            raise ValueError("id: onbekende ingebouwde regel")
        d = valideer_syslog(def_) if soort == "syslog" else valideer_trap(def_)
        ingebouwd = 0
        id_ = id_ or _nieuw_id(soort, d["naam"])
    with werkdb.transactie(c):
        oud = c.execute("SELECT soort, ingebouwd, def FROM pas_regel WHERE id=?", (id_,)).fetchone()
        if oud and (oud["soort"] != soort or oud["ingebouwd"] != ingebouwd):
            raise ValueError("id: hoort bij een andere soort regel")
        if ingebouwd:
            # samenvoegen met de bewaarde aanpassing (oud ∪ nieuw), gelezen BINNEN de transactie (BEGIN IMMEDIATE): twee gelijktijdige
            # bewaringen verliezen elkaars wijziging niet. De GUI stuurt bij een moduswissel alleen {modus}, en dat mag de eerdere ernst,
            # drempel, vensters of hosts niet wissen; terugzetten gaat via wis()
            vorig = uit_js(oud["def"], {}) if oud else {}
            d = dict({k: v for k, v in (vorig if isinstance(vorig, dict) else {}).items() if k in IB.AANPASBAAR}, **nieuw)
            modus = d.get("modus") or ib[id_].get("modus")              # zonder 'modus' in de aanpassing: de standaard van de regel
            if id_ == "ib_omada_ap" and modus != "uit" and not (d.get("hosts") or []):
                waarsch.append("ib_omada_ap doet niets zonder hosts: vul de hosts van je Omada-controller in")
        else:
            modus = d.get("modus")
        if not ingebouwd and not oud and c.execute("SELECT COUNT(*) FROM pas_regel WHERE ingebouwd=0").fetchone()[0] >= 200:
            raise ValueError("hoogstens 200 eigen regels")
        c.execute("INSERT INTO pas_regel(id, soort, ingebouwd, actief, def, gewijzigd, door) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE "
                  "SET def=excluded.def, actief=excluded.actief, gewijzigd=excluded.gewijzigd, door=excluded.door",
                  (id_, soort, ingebouwd, 0 if modus == "uit" else 1, js(d), werkdb.stempel(), door))
        n = sum(1 for x in alle(c) if x["modus"] != "uit")
        if n > MAX_REGELS_ACTIEF:
            raise ValueError(f"hoogstens {MAX_REGELS_ACTIEF} regels tegelijk aan of in proef (ingebouwd en eigen samen)")
        werkdb.beslis_log(c, "pas_regel", id_, "bewaar", ip, ua, None, {"soort": soort, "ingebouwd": bool(ingebouwd), "door": door})
    regel = next((x for x in alle(c, soort) if x["id"] == id_), None)
    return {"ok": True, "regel": regel, "waarschuwingen": waarsch}


def wis(c, id_, door="gui", ip=None, ua=None):
    if not isinstance(id_, str) or not _ID.fullmatch(id_):
        raise ValueError("id: ongeldig")
    ingebouwd = id_ in IB.SYSLOG or id_ in IB.TRAP
    with werkdb.transactie(c):
        n = c.execute("DELETE FROM pas_regel WHERE id=?", (id_,)).rowcount
        if not n and not ingebouwd:
            raise ValueError("onbekende regel")
        werkdb.beslis_log(c, "pas_regel", id_, "terugzetten" if ingebouwd else "wis", ip, ua, None, {"door": door})
    return {"ok": True, "teruggezet": ingebouwd}


def host_past(host, globs):
    h = str(host or "").lower()
    return any(fnmatch.fnmatchcase(h, g.lower()) for g in globs or ())


def prog_past(prog, globs):
    if not globs:
        return True
    p = str(prog or "").lower()
    return bool(p) and any(fnmatch.fnmatchcase(p, g.lower()) for g in globs)
