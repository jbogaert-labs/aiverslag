# kern/meldbeleid/schema.py — ext59: schema's voor stilte en onderhoud, **puur** (geen databank): de vorm controleren (§6.1), de
# vensters rond een tijdstip berekenen in lokale wandkloktijd (zoneinfo, standaard Europe/Brussels: niet de zone van de server), en
# zeggen of een venster een melding of kanaal dekt.
# Zomer- en wintertijd (§6.2, besluit 27): een begin of einde dat niet bestaat (lente, 02:00–02:59) wordt het eerste bestaande moment
# erna (03:00, het epoch van de overgang zelf; vastgesteld met een heen-en-terugcontrole lokaal → UTC → lokaal); een dubbel uur (herfst)
# begint de eerste keer en eindigt de tweede keer. Een venster dat zo leeg wordt, valt die dag weg. Vensters zijn halfopen [van, tot).
#   def = {"soort": "stilte"|"onderhoud",
#          "wanneer": {"herhaling": "dag"|"week"|"maand"|"eenmalig", "dagen": [1..7], "maanddagen": [1..31], "nde": {"week", "dag"},
#                      "van": "UU:MM", "tot": "UU:MM", "van_datum": "JJJJ-MM-DDTUU:MM", "tot_datum": …},
#          "bereik": {"kanalen", "bronnen", "groepen", "monitors", "toestellen", "alles"}, "samenvatting": bool}
import os
import re
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from . import beleid as BL

MAX_SCHEMA = 30
EENMALIG_MAX_D = 14
_UU_MM = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_DATUM = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ]([01]\d|2[0-3]):([0-5]\d)$")


def _uu_mm(x, veld):
    m = _UU_MM.match(str(x or "").strip())
    if not m:
        raise ValueError(f"{veld}: een tijd als UU:MM (00:00–23:59)")
    return f"{m.group(1)}:{m.group(2)}"


def _datum(x, veld):
    m = _DATUM.match(str(x or "").strip())
    if not m:
        raise ValueError(f"{veld}: een datum en tijd als JJJJ-MM-DDTUU:MM")
    try:
        return datetime(*map(int, m.groups()))
    except ValueError:
        raise ValueError(f"{veld}: deze datum bestaat niet")


def valideer(d):
    """Een schema (dict of JSON) → (genormaliseerd dict, waarschuwingen); ValueError met een Nederlandse tekst bij een fout."""
    BRONNEN, KANALEN = BL._bronnen_kanalen()
    d = BL.uit_json(d, "schema")
    soort = str(d.get("soort") or "").strip().lower()
    if soort not in ("stilte", "onderhoud"):
        raise ValueError("soort: stilte of onderhoud")
    w = d.get("wanneer")
    if not isinstance(w, dict):
        raise ValueError("wanneer: een object verwacht")
    her = str(w.get("herhaling") or "").strip().lower()
    wanneer = {"herhaling": her}
    if her == "eenmalig":
        a, b = _datum(w.get("van_datum"), "van_datum"), _datum(w.get("tot_datum"), "tot_datum")
        if b == a:
            raise ValueError("van en tot zijn gelijk")
        if b < a:
            raise ValueError("tot_datum ligt vóór van_datum")
        if b - a > timedelta(days=EENMALIG_MAX_D):
            raise ValueError(f"eenmalig: hoogstens {EENMALIG_MAX_D} dagen")
        wanneer.update(van_datum=a.strftime("%Y-%m-%dT%H:%M"), tot_datum=b.strftime("%Y-%m-%dT%H:%M"))
    elif her in ("dag", "week", "maand"):
        van, tot = _uu_mm(w.get("van"), "van"), _uu_mm(w.get("tot"), "tot")
        if van == tot:
            raise ValueError("van en tot zijn gelijk")
        wanneer.update(van=van, tot=tot)
        if her == "week":
            dagen = sorted({BL._int(x, "dagen", 1, 7) for x in (w.get("dagen") or [])})
            if not dagen:
                raise ValueError("dagen: kies minstens één dag (1 = maandag … 7 = zondag)")
            wanneer["dagen"] = dagen
        elif her == "maand":
            md, nde = w.get("maanddagen") or [], w.get("nde")
            if md and nde:
                raise ValueError("maand: maanddagen óf nde, niet allebei")
            if md:
                wanneer["maanddagen"] = sorted({BL._int(x, "maanddagen", 1, 31) for x in md})
            elif isinstance(nde, dict):
                wk = BL._int(nde.get("week"), "nde.week", -1, 4)
                if wk == 0:
                    raise ValueError("nde.week: 1–4 of -1 (de laatste)")
                wanneer["nde"] = {"week": wk, "dag": BL._int(nde.get("dag"), "nde.dag", 1, 7)}
            else:
                raise ValueError("maand: kies maanddagen of nde (bv. eerste zondag)")
    else:
        raise ValueError("herhaling: dag, week, maand of eenmalig")
    br = d.get("bereik") or {}
    if not isinstance(br, dict):
        raise ValueError("bereik: een object verwacht")
    kanalen = BL._lijst(br.get("kanalen"), "bereik.kanalen")
    for k in kanalen:
        if k not in KANALEN:
            raise ValueError(f"bereik.kanalen: onbekend kanaal '{k[:30]}'")
    bronnen = BL._lijst(br.get("bronnen"), "bereik.bronnen")
    for b in bronnen:
        if b not in BRONNEN:
            raise ValueError(f"bereik.bronnen: onbekende bron '{b[:30]}'")
    groepen = BL._lijst(br.get("groepen"), "bereik.groepen")
    monitors = BL._lijst(br.get("monitors"), "bereik.monitors", 200)
    toestellen = BL.toestellen(br.get("toestellen"), "bereik.toestellen")
    alles = BL._bool(br.get("alles"), "bereik.alles", False)
    waarsch = []
    if soort == "onderhoud":
        if not (alles or bronnen or groepen or monitors or toestellen):
            raise ValueError("onderhoud: kies minstens één bron, groep, monitor of toestel, of 'alles'")
        if kanalen:
            waarsch.append("onderhoud geldt voor alle kanalen: de kanaalkeuze wordt genegeerd")
            kanalen = []
    uit = {"soort": soort, "wanneer": wanneer,
           "bereik": {"kanalen": kanalen, "bronnen": bronnen, "groepen": groepen, "monitors": monitors, "toestellen": toestellen,
                      "alles": alles},
           "samenvatting": soort == "stilte" and BL._bool(d.get("samenvatting"), "samenvatting", False)}
    return uit, waarsch


# ---------------------------------------------------------------- vensters
def geldig(naam):
    try:
        ZoneInfo(naam)
        return True
    except Exception:
        return False


def systeemzone():
    """De IANA-zone van deze server: TZ, anders /etc/timezone of de koppeling /etc/localtime, anders UTC."""
    kandidaten = [(os.environ.get("TZ") or "").strip().lstrip(":")]
    try:
        with open("/etc/timezone", encoding="ascii") as f:
            kandidaten.append(f.readline().strip())
    except (OSError, ValueError):
        pass
    pad = os.path.realpath("/etc/localtime")
    if "/zoneinfo/" in pad:
        kandidaten.append(pad.split("/zoneinfo/", 1)[1])
    return next((n for n in kandidaten if n and not n.startswith("/") and geldig(n)), "UTC")


def zone(naam):
    return ZoneInfo(naam if naam and geldig(naam) else systeemzone())


def _lokaal(ts, tz):
    return datetime.fromtimestamp(ts, tz).replace(tzinfo=None)


def moment(naief, tz, eind=False):
    """Lokale wandkloktijd → epoch. Bestaat de tijd niet (lente), dan het eerste bestaande moment erna (de overgang); een dubbel uur
    (herfst): het begin de eerste keer (fold=0), het einde de tweede keer (fold=1)."""
    ts = int(naief.replace(tzinfo=tz, fold=1 if eind else 0).timestamp())
    if _lokaal(ts, tz) == naief:                       # heen-en-terugcontrole: bestaat
        return ts
    a = int(naief.replace(tzinfo=tz, fold=0).timestamp())
    b = int(naief.replace(tzinfo=tz, fold=1).timestamp())
    lo, hi = min(a, b), max(a, b)
    while lo < hi:                                    # het kleinste epoch met lokale tijd ≥ de gevraagde
        mid = (lo + hi) // 2
        if _lokaal(mid, tz) >= naief:
            hi = mid
        else:
            lo = mid + 1
    return lo


def _past_dag(w, d):
    her = w["herhaling"]
    if her == "dag":
        return True
    if her == "week":
        return d.isoweekday() in w["dagen"]
    if her == "maand":
        if w.get("maanddagen"):
            return d.day in w["maanddagen"]           # 31 februari bestaat niet: die maand valt weg
        nde = w.get("nde") or {}
        if d.isoweekday() != nde.get("dag"):
            return False
        if nde.get("week") == -1:
            return (d + timedelta(days=7)).month != d.month
        return (d.day - 1) // 7 + 1 == nde.get("week")
    return False


def _hm(x):
    u, m = x.split(":")
    return int(u), int(m)


def _venster_op(w, d, tz):
    vu, vm = _hm(w["van"])
    tu, tm = _hm(w["tot"])
    eind_d = d if (tu, tm) > (vu, vm) else d + timedelta(days=1)   # tot ≤ van: over middernacht
    van = moment(datetime(d.year, d.month, d.day, vu, vm), tz)
    tot = moment(datetime(eind_d.year, eind_d.month, eind_d.day, tu, tm), tz, eind=True)
    return (van, tot) if tot > van else None


def _dagen(w, d0, d1, tz):
    d = d0
    while d <= d1:
        if _past_dag(w, d):
            v = _venster_op(w, d, tz)
            if v:
                yield v
        d += timedelta(days=1)


def vensters(d, rond, tz_naam=None, marge_d=8):
    """De vensters [(van, tot)] van schema d die rond ± marge_d dagen raken, gesorteerd."""
    tz = zone(tz_naam)
    w = d["wanneer"]
    lo, hi = rond - marge_d * 86400, rond + marge_d * 86400
    if w["herhaling"] == "eenmalig":
        v = (moment(datetime.strptime(w["van_datum"], "%Y-%m-%dT%H:%M"), tz),
             moment(datetime.strptime(w["tot_datum"], "%Y-%m-%dT%H:%M"), tz, eind=True))
        return [v] if v[1] > v[0] and v[1] > lo and v[0] < hi else []
    dag = datetime.fromtimestamp(rond, tz).date()
    return [v for v in _dagen(w, dag - timedelta(days=marge_d + 1), dag + timedelta(days=marge_d + 1), tz) if v[1] > lo and v[0] < hi]


def venster_op(d, t, tz_naam=None):
    """Het venster [van, tot) dat tijdstip t bevat, of None. Twee vensters die elkaar raken (bv. 22:00–23:00 en 23:00–07:00 in twee
    schema's) overlappen zo niet en laten geen gat."""
    for v in vensters(d, t, tz_naam, marge_d=2):
        if v[0] <= t < v[1]:
            return v
    return None


def volgende_vensters(d, nu, tz_naam=None, n=5):
    """De volgende n vensters die nog niet voorbij zijn (voor de voorvertoning): [{van, tot, duur_min, dst}] (dst = de klok verspringt
    tijdens het venster)."""
    tz = zone(tz_naam)
    w = d["wanneer"]
    if w["herhaling"] == "eenmalig":
        alle = [v for v in vensters(d, nu, tz_naam, marge_d=10 ** 4) if v[1] > nu]
    else:
        dag = datetime.fromtimestamp(nu, tz).date() - timedelta(days=1)
        alle = []
        for v in _dagen(w, dag, dag + timedelta(days=800), tz):
            if v[1] > nu:
                alle.append(v)
                if len(alle) >= n:
                    break
    uit = []
    for van, tot in alle[:n]:
        dst = datetime.fromtimestamp(van, tz).utcoffset() != datetime.fromtimestamp(tot, tz).utcoffset()
        uit.append({"van": van, "tot": tot, "duur_min": (tot - van) // 60, "dst": dst})
    return uit


# ---------------------------------------------------------------- bereik
def kanaal_past(d, kanaal):
    """Houdt dit schema kanaal tegen? Onderhoud: alle kanalen; stilte: bereik.kanalen (leeg = alle)."""
    if d["soort"] == "onderhoud":
        return True
    k = d["bereik"].get("kanalen") or []
    return not k or kanaal in k


def past(d, m, ctx=None):
    """Dekt het bereik van schema d melding m (dict: bron, sleutel, groep, toestel, data)? bronnen beperkt de bron; groepen, monitors en
    toestellen samen zeggen over welke dingen het gaat (leeg = alles). ctx = {"monitor_ip": {monitor: ip}, "groep_ips": {groep: {ip}}}:
    zo dekken monitors en groepen ook syslog- en trapmeldingen van hetzelfde toestel (besluit 54)."""
    b = d["bereik"]
    if b.get("alles"):
        return True
    if b.get("bronnen") and m.get("bron") not in b["bronnen"]:
        return False
    gr, mon, ts = b.get("groepen") or [], b.get("monitors") or [], b.get("toestellen") or []
    if not (gr or mon or ts):
        return True
    ctx = ctx or {}
    data = m.get("data") if isinstance(m.get("data"), dict) else {}
    toestel = str(m.get("toestel") or "").lower()
    if gr:
        if m.get("groep") in gr:
            return True
        if toestel and any(toestel in (ctx.get("groep_ips") or {}).get(g, ()) for g in gr):
            return True
    if mon:
        if m.get("bron") == "bewaking" and m.get("sleutel") in mon:
            return True
        ips = {str((ctx.get("monitor_ip") or {}).get(x) or "").lower() for x in mon} - {""}
        if toestel and toestel in ips:
            return True
    if ts and BL.toestel_past(ts, m.get("toestel"), data.get("host")):
        return True
    return False


def monitor_past(d, mon):
    """Valt monitor mon (dict: id, groep, host) onder het bereik van een onderhoudsschema (§6.3)?"""
    b = d["bereik"]
    if b.get("alles"):
        return True
    if b.get("bronnen") and "bewaking" not in b["bronnen"]:
        return False
    gr, mn, ts = b.get("groepen") or [], b.get("monitors") or [], b.get("toestellen") or []
    if not (gr or mn or ts):
        return bool(b.get("bronnen"))
    return mon.get("id") in mn or (mon.get("groep") in gr if gr else False) or (bool(ts) and BL.toestel_past(ts, mon.get("host")))


def dag_van(ts, tz_naam=None):
    return datetime.fromtimestamp(ts, zone(tz_naam)).date()
