# kern/meldbeleid/beleid.py — ext59: het beleid, **puur** (geen databank, geen netwerk): de vorm controleren (§4.1, besluiten 1, 10,
# 50, 55), welk beleid op een melding past (eerste actieve in volgorde, §4.2), en wanneer de volgende stap of herhaling mag
# (besluit 12: één functie volgende() voor de tik, bevestigen, heropenen, stil en een nieuwe toewijzing).
#   def = {"als": {"bronnen", "ernst_min", "rollen", "groepen", "toestellen", "tekst"},
#          "stappen": [{"na_min", "kanalen"}], "herhaal_min", "herhaal_max", "opgelost", "bevestig_stopt", "door_stilte"}
import ipaddress
import json
import re

from .model import ERNST, ernst_min_ok

MAX_STAPPEN = 5
MAX_BELEID = 20
TERUGVAL = "b_terugval"
NAAM_KORT = {"ntfy": "ntfy", "telegram": "telegram", "webhook": "webhook", "email": "e-mail", "webpush": "webpush", "app": "app"}
_NAAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$")
_ROL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,29}$")


def _bronnen_kanalen():
    from . import BRONNEN, KANALEN                    # lui: het pakket laadt dit bestand pas na zijn eigen constanten
    return BRONNEN, tuple(k for k in KANALEN if k != "gui")


def lijst_tekst(namen):
    """['telegram', 'e-mail'] → 'telegram en e-mail'; drie of meer met komma's."""
    namen = list(namen)
    if len(namen) <= 1:
        return "".join(namen)
    return ", ".join(namen[:-1]) + " en " + namen[-1]


def uit_json(x, wat="beleid"):
    if isinstance(x, (str, bytes)):
        try:
            x = json.loads(x)
        except ValueError:
            raise ValueError(f"{wat}: geen geldige JSON")
    if not isinstance(x, dict):
        raise ValueError(f"{wat}: een object verwacht")
    return x


def _lijst(x, veld, n=50):
    if x is None or x == "":
        return []
    if isinstance(x, str):
        x = [s for s in x.split(",")]
    if not isinstance(x, list):
        raise ValueError(f"{veld}: een lijst verwacht")
    uit = []
    for v in x:
        v = str(v if v is not None else "").strip()
        if v and v not in uit:
            uit.append(v)
    if len(uit) > n:
        raise ValueError(f"{veld}: hoogstens {n} waarden")
    return uit


def _bool(x, veld, d):
    if x is None:
        return d
    if isinstance(x, bool):
        return x
    if x in (0, 1, "0", "1"):
        return bool(int(x))
    raise ValueError(f"{veld}: waar of onwaar verwacht")


def _int(x, veld, lo, hi, d=None):
    if x is None and d is not None:
        return d
    try:
        if isinstance(x, bool) or float(x) != int(float(x)):
            raise ValueError
        v = int(float(x))
    except (TypeError, ValueError):
        raise ValueError(f"{veld}: een geheel getal verwacht")
    if not lo <= v <= hi:
        raise ValueError(f"{veld}: {lo}–{hi}")
    return v


def toestel_geldig(x):
    """Een toestel in een beleid of schema: IP, CIDR (IPv4 /16 of smaller, IPv6 /48 of smaller) of een naam."""
    if "/" in x:
        try:
            n = ipaddress.ip_network(x, strict=False)
        except ValueError:
            return False
        return n.prefixlen >= (16 if n.version == 4 else 48)
    try:
        ipaddress.ip_address(x)
        return True
    except ValueError:
        return bool(_NAAM_RE.match(x))


def toestellen(x, veld):
    uit = _lijst(x, veld)
    for v in uit:
        if not toestel_geldig(v):
            raise ValueError(f"{veld}: '{v[:40]}' is geen IP-adres, netwerk (minstens /16) of toestelnaam")
    return uit


def toestel_past(lijst, toestel, host=None):
    """Past een melding (toestel = IP of naam, host = de hostnaam uit data) op een lijst van IP's, netwerken en namen?"""
    kand = [str(x).strip().lower() for x in (toestel, host) if x]
    if not kand:
        return False
    adressen = []
    for k in kand:
        try:
            a = ipaddress.ip_address(k.strip("[]"))
            adressen.append(getattr(a, "ipv4_mapped", None) or a)
        except ValueError:
            pass
    for v in lijst:
        v = str(v).strip().lower()
        if "/" in v:
            try:
                n = ipaddress.ip_network(v, strict=False)
            except ValueError:
                continue
            if any(a.version == n.version and a in n for a in adressen):
                return True
        elif v in kand:
            return True
        else:
            try:
                a = ipaddress.ip_address(v)
                if any(a == b for b in adressen):
                    return True
            except ValueError:
                pass
    return False


def valideer(d, ingesteld=None):
    """Een beleid (dict of JSON) → (genormaliseerd dict, waarschuwingen); ValueError met een Nederlandse tekst bij een fout.
    ingesteld(kanaal) → bool geeft de waarschuwingen per stap zonder ingesteld kanaal (besluit 1); None = niet nagaan."""
    BRONNEN, KANALEN = _bronnen_kanalen()
    d = uit_json(d)
    als = d.get("als") or {}
    if not isinstance(als, dict):
        raise ValueError("als: een object verwacht")
    bronnen = _lijst(als.get("bronnen"), "als.bronnen")
    for b in bronnen:
        if b not in BRONNEN:
            raise ValueError(f"als.bronnen: onbekende bron '{b[:30]}' (kies uit {', '.join(BRONNEN)})")
    em = str(als.get("ernst_min") or "").strip().lower()
    if em and em not in ERNST:
        raise ValueError(f"als.ernst_min: kies uit {', '.join(ERNST)}")
    rollen = _lijst(als.get("rollen"), "als.rollen")
    for r in rollen:
        if not _ROL_RE.match(r):
            raise ValueError(f"als.rollen: '{r[:30]}' is geen rol")
    groepen = _lijst(als.get("groepen"), "als.groepen")
    if any(len(g) > 60 for g in groepen):
        raise ValueError("als.groepen: hoogstens 60 tekens per groep")
    tekst = str(als.get("tekst") or "").strip()
    if len(tekst) > 60:
        raise ValueError("als.tekst: hoogstens 60 tekens")
    st = d.get("stappen")
    if not isinstance(st, list) or not 1 <= len(st) <= MAX_STAPPEN:
        raise ValueError(f"stappen: 1 tot {MAX_STAPPEN} stappen")
    stappen, vorige = [], -1
    for i, s in enumerate(st, 1):
        if not isinstance(s, dict):
            raise ValueError(f"stap {i}: een object verwacht")
        na = _int(s.get("na_min", 0 if i == 1 else None), f"stap {i}: na_min", 0, 1440)
        if na <= vorige:
            raise ValueError(f"stap {i}: na_min moet groter zijn dan die van stap {i - 1}")
        vorige = na
        kn = _lijst(s.get("kanalen"), f"stap {i}: kanalen", 10)
        if not kn:
            raise ValueError(f"stap {i}: kies minstens één kanaal")
        for k in kn:
            if k == "gui":
                raise ValueError(f"stap {i}: de GUI krijgt altijd alles; kies een ander kanaal")
            if k not in KANALEN:
                raise ValueError(f"stap {i}: onbekend kanaal '{k[:30]}' (kies uit {', '.join(KANALEN)})")
        stappen.append({"na_min": na, "kanalen": kn})
    hm = _int(d.get("herhaal_min"), "herhaal_min", 0, 10080, 0)
    if 0 < hm < 30:                                   # besluit 10: 0 of 30–10080 (een week, ext58 B5)
        raise ValueError("herhaal_min: 0 (uit) of 30–10080 min")
    hx = _int(d.get("herhaal_max"), "herhaal_max", 0, 10, 0)
    uit = {"als": {"bronnen": bronnen, "ernst_min": em, "rollen": rollen, "groepen": groepen,
                   "toestellen": toestellen(als.get("toestellen"), "als.toestellen"), "tekst": tekst},
           "stappen": stappen, "herhaal_min": hm, "herhaal_max": hx if hm else 0,
           "opgelost": _bool(d.get("opgelost"), "opgelost", True), "bevestig_stopt": _bool(d.get("bevestig_stopt"), "bevestig_stopt", True),
           "door_stilte": _bool(d.get("door_stilte"), "door_stilte", False)}
    return uit, waarschuwingen(uit, ingesteld)


def waarschuwingen(d, ingesteld=None):
    w = []
    for i, s in enumerate(d["stappen"], 1):
        if ingesteld is not None and not any(ingesteld(k) for k in s["kanalen"]):
            namen = [NAAM_KORT.get(k, k) for k in s["kanalen"]]
            w.append(f"stap {i} gaat nergens heen: {lijst_tekst(namen)} {'is' if len(namen) == 1 else 'zijn'} niet ingesteld")
        if "app" in s["kanalen"] and ERNST.index(d["als"]["ernst_min"] or "info") < ERNST.index("hoog"):
            w.append(f"stap {i} gebruikt de app (luid, sirene op volledig scherm) ook voor meldingen onder ernst hoog")
    if d["herhaal_min"] and not d["herhaal_max"]:
        w.append("herhaal_min staat aan maar herhaal_max is 0: er komt geen herhaling")
    return w


def stap1_ingesteld(d, ingesteld):
    """Heeft stap 1 minstens één ingesteld kanaal (besluiten 16 en 50)? Geeft (ok, namen van de niet ingestelde kanalen)."""
    kn = (d.get("stappen") or [{}])[0].get("kanalen") or []
    niet = [k for k in kn if not ingesteld(k)]
    return len(niet) < len(kn), niet


def past(d, m):
    """Past melding m (dict: bron, ernst, rol, groep, toestel, titel, data) op de voorwaarden 'als' van beleid d? Lege lijst = alles."""
    a = d.get("als") or {}
    if a.get("bronnen") and m.get("bron") not in a["bronnen"]:
        return False
    if not ernst_min_ok(m.get("ernst"), a.get("ernst_min")):
        return False
    if a.get("rollen") and str(m.get("rol") or "").lower() not in a["rollen"]:
        return False
    if a.get("groepen") and str(m.get("groep") or "") not in a["groepen"]:
        return False
    data = m.get("data") if isinstance(m.get("data"), dict) else {}
    if a.get("toestellen") and not toestel_past(a["toestellen"], m.get("toestel"), data.get("host")):
        return False
    if a.get("tekst") and a["tekst"].lower() not in str(m.get("titel") or "").lower():
        return False
    return True


def dekt_bron(d, bron):
    """Dekt beleid d de bron (als.bronnen leeg = alle)? Voor de overname: een ernst_min of filter telt niet (§4.5)."""
    b = (d.get("als") or {}).get("bronnen") or []
    return not b or bron in b


def kies(beleiden, m):
    """Het eerste actieve beleid (in volgorde) dat past, of None. beleiden = [{id, actief, volgorde, def}]."""
    for b in sorted(beleiden, key=lambda x: (x.get("volgorde") or 0, x.get("id") or "")):
        if b.get("actief") and past(b["def"], m):
            return b
    return None


def terugval(kanalen):
    """Het impliciete terugvalbeleid (besluit 16): één stap op 0 min naar de kanalen die _stuur zou gebruiken; niet bewerkbaar."""
    if not kanalen:
        return None
    return {"id": TERUGVAL, "naam": "Terugval: wat geen beleid past, gaat zoals vroeger", "actief": True, "volgorde": 10 ** 6,
            "def": {"als": {"bronnen": [], "ernst_min": "", "rollen": [], "groepen": [], "toestellen": [], "tekst": ""},
                    "stappen": [{"na_min": 0, "kanalen": list(kanalen)}], "herhaal_min": 0, "herhaal_max": 0, "opgelost": True,
                    "bevestig_stopt": True, "door_stilte": False}}


def stap_tijd(m, d, k):
    bt = int(m.get("beleid_ts") or m.get("eerst") or 0)
    st = d["stappen"]
    if k < len(st):
        return bt + st[k]["na_min"] * 60
    hm = d.get("herhaal_min") or 0
    return bt + st[-1]["na_min"] * 60 + (int(m.get("herhaald") or 0) + 1) * hm * 60


def herhaald_na(m, d, nu):
    """De nieuwe teller herhaald na een herhaling op tijdstip nu: de herhaalmomenten die al voorbij zijn tellen mee (besluit 18: na een
    stilte, '1 u stil' of een late tik gaat er één herhaling weg, geen reeks), minstens één meer dan nu en hoogstens herhaal_max."""
    hm = int(d.get("herhaal_min") or 0) * 60
    h = int(m.get("herhaald") or 0) + 1
    if hm > 0:
        basis = int(m.get("beleid_ts") or m.get("eerst") or 0) + d["stappen"][-1]["na_min"] * 60
        h = max(h, (int(nu) - basis) // hm)
    return min(h, max(int(d.get("herhaal_max") or 0), int(m.get("herhaald") or 0) + 1))


def volgende(m, d, nu):
    """Besluit 12: wanneer mag het volgende bericht (stap of herhaling) voor melding m onder beleid d? epoch of None.
    bevestigd + bevestig_stopt → None; anders max(nu, beleid_ts + stappen[stap].na_min × 60); na de laatste stap het volgende
    herhaalmoment (zolang herhaald < herhaal_max), anders None; een stilte (stil_tot) in de toekomst schuift het op tot stil_tot."""
    if not d or m.get("staat") not in ("open", "bevestigd"):
        return None
    if m.get("staat") == "bevestigd" and d.get("bevestig_stopt", True):
        return None
    k = int(m.get("stap") or 0)
    if k >= len(d["stappen"]):
        if not d.get("herhaal_min") or int(m.get("herhaald") or 0) >= int(d.get("herhaal_max") or 0):
            return None
    t = max(int(nu), stap_tijd(m, d, k))
    st = m.get("stil_tot")
    if st and int(st) > int(nu):
        t = max(t, int(st))
    return t


def doelstap(m, d, nu):
    """De stap die nu verstuurd wordt: de hoogste stap (vanaf m.stap) waarvan het tijdstip voorbij is (besluit 18: na een stilte of
    een late tik alleen die, niet de hele reeks). Geeft (k, soort) of (None, None) als er niets te doen is."""
    k = int(m.get("stap") or 0)
    st = d["stappen"]
    if k >= len(st):
        if d.get("herhaal_min") and int(m.get("herhaald") or 0) < int(d.get("herhaal_max") or 0) and stap_tijd(m, d, k) <= nu:
            return len(st) - 1, "herhaal"
        return None, None
    if stap_tijd(m, d, k) > nu:
        return None, None
    while k + 1 < len(st) and stap_tijd(m, d, k + 1) <= nu:
        k += 1
    return k, "start" if k == 0 else "escalatie"


def startstap(d, beleid_ts, nu, ok_kanalen):
    """Besluit 19: bij een nieuw beleid start de melding bij de eerste stap met een kanaal dat nog geen ok=1 heeft en waarvan na_min
    (vanaf het oorspronkelijke beleid_ts) voorbij is; anders bij de eerstvolgende stap die nog moet komen."""
    st = d["stappen"]
    for k, s in enumerate(st):
        if beleid_ts + s["na_min"] * 60 <= nu and any(x not in ok_kanalen for x in s["kanalen"]):
            return k
    for k, s in enumerate(st):
        if beleid_ts + s["na_min"] * 60 > nu:
            return k
    return len(st)
