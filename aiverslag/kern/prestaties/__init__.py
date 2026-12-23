# kern/prestaties — ext54 (WhatsUp Gold fase 2): de prestaties van de toestellen, zoals in een netwerkmonitor. Hoe druk is elk toestel
# (cpu, geheugen, schijf, GPU), hoeveel verkeer en hoeveel fouten gaan er over elke poort, en hoe gaat het met wat erachter zit (VM's en
# containers op Proxmox, opslag, de gateways van de firewall, de radio's van de AP's)? Alleen lezen. Draait in de werker (elke
# V5_PRESTATIES_INTERVAL_S, standaard 5 min), nooit op de GPU.
#   toestellen    automatisch: deze server, de firewall (OPNsense-API), Proxmox (API, gepind certificaat), de Omada-AP's (de momentopname
#                 van de netwerkronde, geen extra verzoek) + jouw SNMP-toestellen uit V5_SNMP_TOESTELLEN (v2c of v3)
#   ronde         parallel lezen met een harde grens per toestel en een vangnet op het geheel (bronnen.py: één lezer per bron, één vorm),
#                 tempo's uit de tellers (bit/s, fouten per minuut; 32-bit omloop, reset, herstart, gaten en een ander toestel op hetzelfde
#                 adres geven geen tempo), bewaren in één transactie, de staat per toestel en de drempels (N rondes na elkaar, hysterese)
#   meldingen     alleen met V5_PRESTATIES_MELD=1: één bericht per ronde (drempel en weer normaal), met een eigen grens per uur — de
#                 meldingen van de bewaking (neer, terug) gaan altijd voor
#   lezen         overzicht, top 10 (poorten, fouten — ook van de Easy Smart-switches —, cpu, geheugen, schijf, latentie, verlies, jitter
#                 van de ping-monitors), het detail per toestel en live (in de webdienst, hoogstens 2 tegelijk, 1 per toestel per 4 s)
# Instellen (/etc/aiverslag.env): V5_PRESTATIES=1 (hoofdschakelaar), V5_SNMP_TOESTELLEN=nas-noord@192.168.1.40,switch-kelder@10.0.0.2/v3
# met V5_SNMP_COMMUNITY=… of (v3) V5_SNMP_GEBRUIKER / V5_SNMP_AUTHPASS / V5_SNMP_PRIVPASS — nooit in het paneel; de rest in het register.
import os
import re
import sys
import json
import math
import time
import fcntl
import secrets
import threading
import ipaddress
from urllib.parse import urlsplit

from .. import E, EI, aan, werkdb
from ..werkdb import js, uit_js, nu
from ..cache import TTLDict

VERSIE = "54.0"
INTERVAL_MIN = 300
MAX_POORTEN_TOTAAL = 512                          # over alle toestellen samen (per toestel: V5_SNMP_MAX_POORTEN in de lezer)
HYSTERESE = 5                                     # procentpunten: 'normaal' pas onder grens − 5 (een lage grens: de helft; fouten/min: de helft)
HERSTEL_N = 2                                     # rondes na elkaar onder de herstelgrens
STATEN = {"op": "op", "waarschuwing": "waarschuwing (drempel)", "fout": "geen antwoord", "onbekend": "onbekend (instelling, recht of nog niet gelezen)",
          "uit": "uit"}
BRON_NAMEN = {"snmp": "SNMP", "opnsense": "OPNsense-API", "pve": "Proxmox-API", "lokaal": "deze server", "omada": "Omada-controller"}
NIET_STORING = ("auth", "config", "recht")       # instelwerk, geen uitval: meteen 'onbekend', nooit 'fout'
DREMPEL_VELDEN = ("cpu_pct", "mem_pct", "schijf_pct", "poort_pct", "fout_pm")
PCT_VELDEN = ("cpu_pct", "mem_pct", "schijf_pct", "poort_pct")
FYSIEK = (6, 71, 161)                             # ethernetCsmacd, ieee80211, ieee8023adLag: alleen daar is ifSpeed de echte lijnsnelheid
W32 = 2 ** 32
TICKS_OMLOOP = W32 / 100.0                        # TimeTicks (1/100 s, 32-bit): na 497 dagen terug naar 0
TOP_SOORTEN = {"poort": "bit/s", "poort_pct": "%", "fouten": "/min", "cpu": "%", "mem": "%", "schijf": "%", "latentie": "ms", "verlies": "%",
               "jitter": "ms"}
TOP_UREN = (0, 1, 24, 168)
UUR_SLEUTELS = ("cpu", "mem", "schijf", "gpu", "vram", "clients")
LIVE_BRONNEN = ("snmp", "opnsense", "lokaal")
KOPPEL_SLEUTELS = ("engine", "pin", "terugval")    # in de cache van de lezer: de engineID (SNMPv3), het certificaat en de terugval (Proxmox)
LIVE_GRENS_S = 6.0
LIVE_MIN_S = 4.0
LIVE_STIL_S = 30.0                                # live: tellers langer stil (of de link neer) → 0, niet meer het vorige tempo
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.?$")
NAAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
_ONZICHTBAAR = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060\u2066-\u2069\ufeff]")
_GEHEIM_RAAD = "zet de community of het wachtwoord niet in V5_SNMP_TOESTELLEN (die lijst komt leesbaar in de exportinstellingen) maar in " \
               "V5_SNMP_COMMUNITY of V5_SNMP_AUTHPASS/V5_SNMP_PRIVPASS"
_CACHE = {"overzicht": TTLDict(20.0), "top": TTLDict(60.0), "detail": TTLDict(30.0)}


def log(*a):
    print("kern.prestaties:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen
def actief():
    return aan("V5_PRESTATIES", True)


def interval():
    return max(INTERVAL_MIN, min(3600, EI("V5_PRESTATIES_INTERVAL_S", 300)))


def parallel():
    return max(1, min(16, EI("V5_PRESTATIES_PARALLEL", 8)))


def toestel_s():
    return max(5, min(120, EI("V5_PRESTATIES_TOESTEL_S", 30)))


def drempel_n():
    return max(1, min(20, EI("V5_PRESTATIES_DREMPEL_N", 3)))


def standaard():
    """De algemene drempels (0 = uit) en het aantal rondes na elkaar."""
    pct = lambda v: max(0, min(100, v))
    return {"cpu_pct": pct(EI("V5_PRESTATIES_CPU_PCT", 90)), "mem_pct": pct(EI("V5_PRESTATIES_MEM_PCT", 95)),
            "schijf_pct": pct(EI("V5_PRESTATIES_SCHIJF_PCT", 90)), "poort_pct": pct(EI("V5_PRESTATIES_POORT_PCT", 0)),
            "fout_pm": max(0, min(100000, EI("V5_PRESTATIES_FOUT_PM", 10))), "drempel_n": drempel_n()}


def melden():
    return aan("V5_PRESTATIES_MELD", False)


def meld_uur():
    return max(1, EI("V5_PRESTATIES_MELD_UUR", 2))


def meting_d():
    return EI("V5_PRESTATIES_METING_D", 14)


def drempel(t, sleutel):
    """De grens van één toestel: zijn eigen waarde (kolom niet NULL), anders de algemene instelling. 0 = uit."""
    if sleutel not in DREMPEL_VELDEN:
        raise ValueError(f"onbekende drempel {sleutel!r}")
    v = (t or {}).get(sleutel)
    if v is not None:
        try:
            return max(0, int(v))
        except (TypeError, ValueError):
            pass
    return standaard()[sleutel]


# ---------------------------------------------------------------- hulpjes
def _tekst(s, n=64):
    """Tekst van een toestel of de controller voor namen en meldingen: geen besturings-, bidi- of nulbreedtetekens, één regel, begrensd."""
    s = re.sub(r"\s+", " ", _ONZICHTBAAR.sub(" ", str(s or ""))).strip()
    return s[:n] or None


def _md(s):
    """Een naam in een meldtekst: geen opmaak of link (Discord leest markdown, Slack <…>)."""
    return re.sub(r"[\[\]<>`*_|~]", "", str(s or ""))


def _slug(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "-", str(s or ""))[:50].strip("-") or "x"


def _url_host(u):
    try:
        s = urlsplit(u or "")
        return s.hostname, s.port
    except ValueError:
        return None, None


def _int(v):
    if v is None or isinstance(v, bool):
        return None
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        return None


def _getal(v, naam, laag, hoog):
    if v in (None, ""):
        return None
    try:
        g = int(float(v))
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f"{naam}: geen getal")
    if not laag <= g <= hoog:
        raise ValueError(f"{naam}: tussen {laag} en {hoog} (leeg = de algemene instelling, 0 = uit)")
    return g


def _fmt(v):
    if v is None:
        return "?"
    v = float(v)
    return f"{v:.0f}" if abs(v) >= 10 else f"{v:.1f}".replace(".", ",")


def _bits(v):
    if v is None:
        return "?"
    for grens, eenh in ((1e9, "Gbit/s"), (1e6, "Mbit/s"), (1e3, "kbit/s")):
        if v >= grens:
            return f"{_fmt(v / grens)} {eenh}"
    return f"{v:.0f} bit/s"


def _duur(s):
    s = int(s or 0)
    if s < 90:
        return f"{s} s"
    if s < 5400:
        return f"{round(s / 60)} min"
    if s < 172800:
        return f"{s / 3600:.1f} u".replace(".", ",")
    return f"{s / 86400:.1f} dagen".replace(".", ",")


def _wis_caches():
    for x in _CACHE.values():
        x.clear()


def _stand(c):
    """De stand van de gegevens: meta prs_laatste zoals de laatste ronde ze schreef. De ronde draait in de werker, een ander proces: zijn
    _wis_caches() leegt de caches van de webdienst niet. Elk antwoord in de cache draagt de stand mee; na een ronde in om het even welk
    proces is het meteen oud ('Nu lezen' toont dus de nieuwe ronde). Eén meta-SELECT per verzoek."""
    r = c.execute("SELECT v FROM meta WHERE k='prs_laatste'").fetchone()
    return r[0] if r else None


def _uit_cache(soort, sleutel, stand):
    x = _CACHE[soort].get(sleutel)
    return x[1] if x is not None and x[0] == stand else None


def _in_cache(soort, sleutel, stand, v):
    _CACHE[soort][sleutel] = (stand, v)
    return v


def _start_ts():
    """Wanneer dit proces zijn omgeving kreeg: systemd geeft /etc/aiverslag.env mee bij de start."""
    try:
        import psutil
        return psutil.Process(os.getpid()).create_time()
    except Exception:
        return time.time()


_ENV_TS = _start_ts()


def _gebeurtenis(c, ts, toestel, soort, tekst, ernst="info", data=None):
    gid = f"{toestel or 'alles'}:{soort}:{int(ts)}:{secrets.token_hex(3)}"
    c.execute("INSERT OR IGNORE INTO prs_gebeurtenis(id, ts, toestel, soort, ernst, tekst, data) VALUES(?,?,?,?,?,?,?)",
              (gid, int(ts), toestel, soort, ernst, str(tekst)[:400], js(data) if data is not None else None))


# ---------------------------------------------------------------- de toestellen
def _adres(s):
    """'adres[:poort]' → (adres, poort) of None: IPv4, [IPv6] of een hostnaam."""
    m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?|([A-Za-z0-9.-]+)(?::(\d{1,5}))?", s)
    if not m:
        return None
    if m.group(1):
        try:
            return str(ipaddress.IPv6Address(m.group(1))), int(m.group(2) or 161)
        except ValueError:
            return None
    h = m.group(3)
    if re.fullmatch(r"[0-9.]+", h):
        try:
            h = str(ipaddress.IPv4Address(h))
        except ValueError:
            return None
    elif not HOST_RE.match(h):
        return None
    return h, int(m.group(4) or 161)


def snmp_toestellen():
    """De SNMP-toestellen uit V5_SNMP_TOESTELLEN ("naam@adres[:poort][/v3]", gescheiden door komma's of spaties, hoogstens 30):
    [{id, naam, adres, poort, versie, fout}]. v2c tenzij /v3. Die lijst komt leesbaar in de exportinstellingen: een regel die een
    geheim lijkt te bevatten, wordt geweigerd zonder hem te herhalen (ook geen ongeldig adres of ongeldige naam in de fout)."""
    uit, gezien = [], set()
    delen = [x.strip() for x in re.split(r"[,;\s]+", E("V5_SNMP_TOESTELLEN", "") or "") if x.strip()]
    for nr, deel in enumerate(delen[:30], 1):
        t = {"id": None, "naam": f"#{nr}", "adres": None, "poort": None, "versie": "2c", "fout": None}
        uit.append(t)
        if deel.count("@") > 1 or "=" in deel or ("@" in deel and ":" in deel.split("@")[0]):
            t["fout"] = _GEHEIM_RAAD
            continue
        if "@" not in deel:
            t["fout"] = "verwacht naam@adres[:poort][/v3], bv. nas-noord@192.168.1.40"
            continue
        naam, rest = deel.split("@")
        adres, _, optie = rest.partition("/")
        if "/" in optie or optie.lower() not in ("", "v3", "3", "v2c", "2c"):
            t["fout"] = "onbekende toevoeging na '/': alleen /v3 (of /v2c)"
            continue
        t["versie"] = "3" if optie.lower() in ("v3", "3") else "2c"
        if not NAAM_RE.match(naam):
            t["fout"] = "ongeldige naam (letters, cijfers, . _ -, hoogstens 32, begint met een letter of cijfer)"
            continue
        t["naam"] = naam
        a = _adres(adres)
        if a is None:
            t["fout"] = "ongeldig adres (een IPv4-adres, [IPv6] of een hostnaam, eventueel met :poort)"
            continue
        t["adres"], t["poort"] = a
        if not 1 <= t["poort"] <= 65535:
            t["fout"] = "ongeldige poort (1-65535)"
        elif naam.lower() in gezien:
            t["fout"] = "dubbele naam"
        else:
            t["id"] = "snmp:" + naam
        gezien.add(naam.lower())
    if len(delen) > 30:
        uit.append({"id": None, "naam": "…", "adres": None, "poort": None, "versie": None,
                    "fout": f"{len(delen) - 30} toestellen te veel: hoogstens 30 in V5_SNMP_TOESTELLEN"})
    return uit


def automatisch():
    """De ingestelde toestellen: deze server (altijd), de firewall (OPN_URL + OPN_KEY), Proxmox (PVE_URL + PVE_TOKEN), elke AP van de
    Omada-controller (net_apparaat) en elk geldig SNMP-toestel. [{id, naam, bron, adres, poort, versie, fout, …}]."""
    uit = []

    def voeg(id_, naam, bron, adres=None, poort=None, versie=None, **extra):
        uit.append(dict({"id": id_, "naam": naam, "bron": bron, "adres": adres, "poort": poort, "versie": versie, "fout": None}, **extra))

    voeg("auto:lokaal", "Deze server", "lokaal")
    if E("OPN_URL") and E("OPN_KEY") and aan("V5_PRESTATIES_OPNSENSE", True):
        h, p = _url_host(E("OPN_URL"))
        voeg("auto:opnsense", "Firewall (OPNsense)", "opnsense", adres=h, poort=p)
    if E("PVE_URL") and E("PVE_TOKEN") and aan("V5_PRESTATIES_PVE", True):
        h, p = _url_host(E("PVE_URL"))
        voeg("auto:pve", "Proxmox", "pve", adres=h, poort=p)
    if aan("V5_PRESTATIES_OMADA", True):
        try:
            c = werkdb.verbind(schrijven=False)
            try:
                for r in c.execute("SELECT id, naam, host FROM net_apparaat WHERE soort='ap' AND ts >= ? ORDER BY id", (nu() - 7 * 86400,)):
                    voeg("auto:ap-" + _slug(r["id"]), "AP " + (_tekst(r["naam"] or r["host"] or r["id"], 60) or "?"), "omada", adres=r["host"],
                         ap=r["id"])
            finally:
                c.close()
        except Exception as ex:
            log("automatisch (omada):", repr(ex))
    for s in snmp_toestellen():
        if s["id"] and not s["fout"]:
            voeg(s["id"], s["naam"], "snmp", adres=s["adres"], poort=s["poort"], versie=s["versie"])
    return uit


def _snmp_stand(cfg):
    """Wat het overzicht over de SNMP-instellingen zegt (of iets ingesteld is, nooit de waarde) en de instelfouten."""
    sn = snmp_toestellen()
    fouten = [f"{x['naam']}: {x['fout']}" for x in sn if x["fout"]]
    fouten += [f"{x['naam']}: {_config_fout(x)}" for x in cfg.values() if _config_fout(x)]
    return {"toestellen": sum(1 for x in sn if x["id"] and not x["fout"]), "community": bool(E("V5_SNMP_COMMUNITY")),
            "v3": bool(E("V5_SNMP_GEBRUIKER") and E("V5_SNMP_AUTHPASS")), "fouten": fouten}


def _ingesteld(c):
    """Wat ingesteld is: {"ids", "cfg" (de eigen configuratie van die toestellen), "eigen" (alles uit de omgeving van dit proces), "snmp"}.
    /etc/aiverslag.env leest de werker bij elke start, de webdienst alleen bij de zijne. Kreeg het proces van de laatste ronde zijn
    omgeving later dan dit proces (meta prs_ingesteld: env_ts), dan geldt wat het las: een net toegevoegd SNMP-toestel staat dan niet op
    'niet meer ingesteld' tot de webdienst herstart (en een verwijderd niet op ingesteld). Anders de eigen omgeving."""
    eigen = {x["id"]: x for x in automatisch()}
    m = werkdb.meta_lees(c, "prs_ingesteld")
    if isinstance(m, dict) and isinstance(m.get("ids"), list) and isinstance(m.get("snmp"), dict) and (m.get("env_ts") or 0) > _ENV_TS:
        ids = {str(x) for x in m["ids"]}
        return {"ids": ids, "cfg": {k: v for k, v in eigen.items() if k in ids}, "eigen": eigen, "snmp": m["snmp"]}
    return {"ids": set(eigen), "cfg": eigen, "eigen": eigen, "snmp": _snmp_stand(eigen)}


def _wis_toestel(c, tid):
    for tabel, kol in (("prs_staat", "toestel"), ("prs_teller", "toestel"), ("prs_meting", "toestel"), ("prs_poort", "toestel"),
                       ("prs_poort_meting", "toestel"), ("prs_deel", "toestel"), ("prs_deel_meting", "toestel"), ("prs_uur", "toestel"),
                       ("prs_gebeurtenis", "toestel"), ("prs_toestel", "id")):
        c.execute(f"DELETE FROM {tabel} WHERE {kol}=?", (tid,))


def _wis_verdwenen(c, t, ingesteld):
    """Wat niet meer ingesteld is en al 30 dagen geen meting had: weg, met al zijn gegevens. Geeft het aantal."""
    weg = 0
    for r in c.execute("SELECT p.id, p.ts, s.ts AS laatst FROM prs_toestel p LEFT JOIN prs_staat s ON s.toestel=p.id").fetchall():
        if r["id"] not in ingesteld and (r["laatst"] or r["ts"] or 0) < t - 30 * 86400:
            _wis_toestel(c, r["id"])
            weg += 1
    return weg


def sync(c, nu_ts=None):
    """prs_toestel bijwerken in de transactie van de beller: nieuwe toestellen erbij, naam/bron/adres/poort/versie ververst (jouw aan,
    groep, notitie en drempels blijven). Wat niet meer ingesteld is, blijft staan ('niet meer ingesteld') tot 30 dagen zonder meting.
    Geeft {"nieuw", "weg", "ingesteld": {id: toestel}}."""
    t = int(nu_ts or nu())
    cfg = {x["id"]: x for x in automatisch()}
    bestaand = {r["id"]: dict(r) for r in c.execute("SELECT * FROM prs_toestel")}
    nieuw = 0
    for tid, x in cfg.items():
        o = bestaand.get(tid)
        if o is None:
            c.execute("INSERT INTO prs_toestel(id, naam, bron, adres, poort, versie, aan, ts, door) VALUES(?,?,?,?,?,?,1,?,'automatisch')",
                      (tid, x["naam"], x["bron"], x["adres"], x["poort"], x["versie"], t))
            nieuw += 1
        elif any(o.get(k) != x.get(k) for k in ("naam", "bron", "adres", "poort", "versie")):
            c.execute("UPDATE prs_toestel SET naam=?, bron=?, adres=?, poort=?, versie=? WHERE id=?",
                      (x["naam"], x["bron"], x["adres"], x["poort"], x["versie"], tid))
    return {"nieuw": nieuw, "weg": _wis_verdwenen(c, t, cfg), "ingesteld": cfg}


def toestellen(c=None):
    """De toestellen uit prs_toestel met 'ingesteld' en hun effectieve grenzen ('grens': {cpu_pct, …}; 0 = uit)."""
    eigen = c is None
    c = c or werkdb.verbind(schrijven=False)
    try:
        rij = [dict(r) for r in c.execute("SELECT * FROM prs_toestel ORDER BY COALESCE(groep,'~'), naam")]
        ids = _ingesteld(c)["ids"]
    finally:
        if eigen:
            c.close()
    for r in rij:
        r["ingesteld"] = r["id"] in ids
        r["grens"] = {k: drempel(r, k) for k in DREMPEL_VELDEN}
    return rij


def toestel_zet(b, door="web"):
    """Wat je van een toestel mag wijzigen (POST prestaties/toestel): aan, groep, notitie en de eigen drempels (leeg = algemeen,
    0 = uit). Het adres en de sleutels staan in /etc/aiverslag.env, nooit hier. Werpt ValueError met een leesbare reden."""
    b = dict(b or {})
    tid = str(b.get("id") or "").strip()
    nieuw = {}
    if "aan" in b:
        nieuw["aan"] = 0 if b["aan"] in (0, False, "0") else 1
    if "groep" in b:
        nieuw["groep"] = _tekst(b["groep"], 40)
    if "notitie" in b:
        nieuw["notitie"] = _tekst(b["notitie"], 200)
    for k in PCT_VELDEN:
        if k in b:
            nieuw[k] = _getal(b[k], k, 0, 100)
    if "fout_pm" in b:
        nieuw["fout_pm"] = _getal(b["fout_pm"], "fout_pm", 0, 100000)
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            oud = c.execute("SELECT * FROM prs_toestel WHERE id=?", (tid,)).fetchone() if tid else None
            if oud is None and tid:
                sync(c)                                      # ingesteld maar nog niet gelezen (vóór de eerste ronde)
                oud = c.execute("SELECT * FROM prs_toestel WHERE id=?", (tid,)).fetchone()
            if oud is None:
                raise ValueError("onbekend toestel")
            t = nu()
            if nieuw:
                c.execute(f"UPDATE prs_toestel SET {', '.join(k + '=?' for k in nieuw)}, ts=?, door=? WHERE id=?",
                          (*nieuw.values(), t, door, tid))
            if "aan" in nieuw and nieuw["aan"] != oud["aan"]:
                if not nieuw["aan"]:
                    c.execute("UPDATE prs_staat SET staat='uit', sinds=? WHERE toestel=? AND staat!='uit'", (t, tid))
                else:                                   # weer aan: niet meer 'uit' tot de volgende ronde, en de fouten van toen tellen niet
                    c.execute("UPDATE prs_staat SET staat='onbekend', sinds=?, reden='weer aangezet, nog niet gelezen', fouten_na_elkaar=0"
                              " WHERE toestel=? AND staat='uit'", (t, tid))
                _gebeurtenis(c, t, tid, "staat", f"{oud['naam']}: " + ("uitgezet" if not nieuw["aan"] else "weer aangezet"), "info",
                             {"door": door})
            werkdb.beslis_log(c, "prestaties", tid, "toestel bewaard", data={"door": door, "velden": nieuw})
    finally:
        c.close()
    _wis_caches()
    return next(x for x in toestellen() if x["id"] == tid)


def _config_fout(t):
    """Wat er ontbreekt om een toestel te lezen (dan wordt er niets verstuurd): de community (v2c) of de v3-gebruiker."""
    if t.get("bron") != "snmp":
        return None
    if str(t.get("versie")) == "3":
        return None if E("V5_SNMP_GEBRUIKER") else "SNMPv3-gebruiker niet ingesteld (V5_SNMP_GEBRUIKER)"
    return None if E("V5_SNMP_COMMUNITY") else "community niet ingesteld (V5_SNMP_COMMUNITY)"


def _toestel(c, tid):
    """(toestel met zijn configuratie, ingesteld, hier) of (None, False, False). ingesteld: zoals _ingesteld; hier: ook in de omgeving van
    dit proces (live heeft de community of het wachtwoord zelf nodig, en die komen nooit in werk.db). Een ingesteld toestel zonder rij
    (vóór de eerste ronde) bestaat ook."""
    ing = _ingesteld(c)
    cfg = ing["eigen"]
    r = c.execute("SELECT * FROM prs_toestel WHERE id=?", (tid,)).fetchone()
    if r is None and tid not in cfg:
        return None, False, False
    t = dict(r) if r is not None else {"aan": 1, "groep": None, "notitie": None, "ts": None, "door": None, **{k: None for k in DREMPEL_VELDEN}}
    t.update(cfg.get(tid) or {})
    return t, tid in ing["ids"], tid in cfg


# ---------------------------------------------------------------- lezen (parallel, met grenzen)
def _lezing_fout(soort, fout, t=None):
    return {"ok": False, "fout": fout, "soort_fout": soort, "ms": None, "t": float(t or time.time()), "onvolledig": False, "info": {},
            "cpu": None, "mem": None, "mem_drempel": False, "gpu": None, "vram": None, "clients": None, "schijven": [], "poorten": [],
            "delen": [], "cache": None, "extra": {}}


def _norm(x):
    """Een Lezing van een bron, met alle sleutels (een lezer die er één vergeet, laat de ronde niet vallen). cache None = de vorige houden."""
    if not isinstance(x, dict):
        return _lezing_fout("protocol", "ongeldig antwoord van de lezer")
    lz = _lezing_fout(None, None, None)
    lz.update({k: v for k, v in x.items() if k in lz})
    lz["ok"] = bool(lz["ok"])
    lz["onvolledig"] = bool(lz["onvolledig"])
    lz["mem_drempel"] = bool(lz["mem_drempel"])
    for k in ("schijven", "poorten", "delen"):
        lz[k] = [p for p in lz[k] if isinstance(p, dict)] if isinstance(lz[k], list) else []
    for k in ("info", "extra"):
        if not isinstance(lz[k], dict):
            lz[k] = {}
    if not isinstance(lz["cache"], dict):
        lz["cache"] = None
    try:
        lz["t"] = float(lz["t"])
    except (TypeError, ValueError):
        lz["t"] = time.time()
    if lz["ok"]:
        lz["soort_fout"] = None
    elif not lz["soort_fout"]:
        lz["soort_fout"] = "protocol"
    return lz


def _lees_alles(lijst, caches, rest):
    """Elk toestel lezen met hoogstens V5_PRESTATIES_PARALLEL daemon-threads tegelijk; elke lezer krijgt een deadline van
    V5_PRESTATIES_TOESTEL_S. Het vangnet op het geheel: min(TOESTEL_S × golven + 10, rest). Wie dan nog niet terug is, telt als time-out;
    zijn late antwoord wordt weggegooid. Geen ThreadPoolExecutor: die wacht bij het afsluiten op elke thread, ook op een die hangt."""
    from . import bronnen
    uit, rij, slot, dicht = {}, list(reversed(lijst)), threading.Lock(), []
    grens = toestel_s()

    def werk():
        while True:
            with slot:
                if not rij or dicht:
                    return
                t = rij.pop()
            fn = bronnen.BRONNEN.get(t["bron"])
            try:
                if fn is None:
                    lz = _lezing_fout("config", f"geen lezer voor bron {t['bron']!r}")
                else:
                    lz = _norm(fn(dict(t), json.loads(js(caches.get(t["id"]) or {})), time.time() + grens))
            except Exception as ex:                    # een fout in de lezer zelf: dit toestel faalt, de rest gaat door
                log(f"lezer {t['bron']} ({t['id']}):", repr(ex))
                lz = _lezing_fout("protocol", f"fout in de lezer ({type(ex).__name__})")
            with slot:
                if not dicht:
                    uit[t["id"]] = lz

    n = max(1, min(parallel(), len(lijst)))
    net = max(5.0, min(grens * math.ceil(len(lijst) / n) + 10, rest))
    eind = time.monotonic() + net
    draden = []
    for _ in range(n):
        d = threading.Thread(target=werk, name="prestaties-ronde", daemon=True)
        try:
            d.start()
            draden.append(d)
        except RuntimeError as ex:                     # geen nieuwe thread meer: de andere doen het werk
            log("thread:", repr(ex))
    for d in draden:
        d.join(max(0.0, eind - time.monotonic()))
    with slot:
        dicht.append(True)
        rij.clear()
        klaar = dict(uit)
    for t in lijst:
        if t["id"] not in klaar:
            klaar[t["id"]] = _lezing_fout("timeout", f"geen antwoord binnen de grens van de ronde ({net:.0f} s)")
    return klaar


# ---------------------------------------------------------------- tempo's uit de tellers
def _octet(nu_, oud, bits, mbit, dt):
    """Δ van een octetteller → bit/s, of None. 64-bit: Δ<0 = reset. 32-bit: alleen met een bekende snelheid waarbij de teller binnen
    Δt hoogstens één keer kan rondgaan (mbit·10⁶·Δt/8 < 2³²); Δ<0 is dan +2³². Anders geen tempo: een stille dubbele omloop zou te laag
    uitkomen en toch plausibel lijken."""
    nu_, oud = _int(nu_), _int(oud)
    if nu_ is None or oud is None or not dt or dt <= 0:
        return None
    d = nu_ - oud
    if bits == 32:
        if not mbit or mbit <= 0 or mbit * 1e6 * dt / 8 >= W32:
            return None
        if d < 0:
            d += W32
        if d < 0:
            return None
    elif d < 0:
        return None
    return d * 8.0 / dt


def _per_min(paren, dt):
    """Fout- of discardtellers (in en uit samen) → per minuut. Een teller die daalde (reset) → None."""
    som, gezien = 0, False
    for nu_, oud in paren:
        nu_, oud = _int(nu_), _int(oud)
        if nu_ is None or oud is None:
            continue
        if nu_ < oud:
            return None
        som += nu_ - oud
        gezien = True
    return som * 60.0 / dt if gezien and dt and dt > 0 else None


def _poort_tempo(p, o, dt):
    """Tempo's van één poort tegen zijn vorige tellers: {in_bps, uit_bps, pct, fout_pm, weg_pm, zeker}."""
    r = {"in_bps": None, "uit_bps": None, "pct": None, "fout_pm": None, "weg_pm": None, "zeker": None}
    bits = 32 if p.get("bits") == 32 else 64
    if not o or (32 if o.get("bits") == 32 else 64) != bits:
        return r
    try:
        mbit = float(p["mbit"]) if p.get("mbit") is not None else None
    except (TypeError, ValueError):
        mbit = None
    mbit = mbit if mbit and mbit > 0 else None
    i, u = _octet(p.get("in_oct"), o.get("in"), bits, mbit, dt), _octet(p.get("uit_oct"), o.get("uit"), bits, mbit, dt)
    if i is not None or u is not None:
        hoog = max(i or 0.0, u or 0.0)
        zeker = not (mbit and hoog > 1.2 * mbit * 1e6)        # boven de lijnsnelheid: tonen, maar niet in de top en de drempels
        r.update(in_bps=round(i) if i is not None else None, uit_bps=round(u) if u is not None else None, zeker=1 if zeker else 0)
        if zeker and mbit and mbit >= 10 and (p.get("type") in FYSIEK or p.get("type") is None):
            r["pct"] = round(hoog / (mbit * 1e6) * 100, 1)
    fpm = _per_min([(p.get("in_fout"), o.get("in_fout")), (p.get("uit_fout"), o.get("uit_fout"))], dt)
    wpm = _per_min([(p.get("in_weg"), o.get("in_weg")), (p.get("uit_weg"), o.get("uit_weg"))], dt)
    r["fout_pm"] = round(fpm, 2) if fpm is not None else None
    r["weg_pm"] = round(wpm, 2) if wpm is not None else None
    return r


def tempo(lz, vorige, iv=None, bron=None):
    """De tempo's van een lezing tegen de tellers van de vorige (de prs_teller-rij: {"ts", "vingerafdruk", "data"}). Geen tempo's bij de
    eerste meting, een andere vingerafdruk (ander toestel of andere agent op dit adres), een herstart (uptime + 120 < vorige + Δt; een
    omloop van de TimeTicks na 497 dagen is geen herstart), Δt < 60 s (de basis blijft: 'kort'), een klok die terugliep of een gat
    (Δt > 3 × interval). Geeft {"dt", "reden", "kort", "herstart", "poorten": {sleutel: {…}}, "delen": {sleutel: {in_bps, uit_bps}}}."""
    iv = iv or interval()
    v = vorige or {}
    vd = v.get("data") if isinstance(v.get("data"), dict) else (uit_js(v.get("data"), {}) or {})
    uit = {"dt": None, "reden": None, "kort": False, "herstart": False, "poorten": {}, "delen": {}}
    if v.get("ts") is None or not vd:
        uit["reden"] = "eerste meting"
    else:
        dt = uit["dt"] = lz["t"] - float(v["ts"])
        up, vup = (lz.get("info") or {}).get("uptime_s"), vd.get("uptime")
        if (v.get("vingerafdruk") or "") != ((lz.get("info") or {}).get("vingerafdruk") or ""):
            uit["reden"] = "ander toestel of andere agent op dit adres (vingerafdruk)"
        elif dt < 0:
            uit["reden"] = "de klok liep terug"
        elif up is not None and vup is not None and float(up) + 120 < float(vup) + dt:
            omloop = bron == "snmp" and float(vup) + dt >= TICKS_OMLOOP - 120 and float(up) <= max(0.0, float(vup) + dt - TICKS_OMLOOP) + 300
            if not omloop:
                uit["reden"], uit["herstart"] = "herstart", True
        if not uit["reden"]:
            if dt < 60:
                uit["reden"], uit["kort"] = "te kort na de vorige lezing (< 60 s)", True
            elif dt > 3 * iv:
                uit["reden"] = "gat sinds de vorige lezing"
    if uit["reden"]:
        return uit
    dt = uit["dt"]
    vp, vdl = vd.get("poorten") or {}, vd.get("delen") or {}
    for p in lz.get("poorten") or []:
        k = str(p.get("poort") or "")
        if k:
            uit["poorten"][k] = _poort_tempo(p, vp.get(k), dt)
    for d in lz.get("delen") or []:
        k = str(d.get("deel") or "")
        o = vdl.get(k) or {}
        if k:
            i, u = _octet(d.get("in_oct"), o.get("in"), 64, None, dt), _octet(d.get("uit_oct"), o.get("uit"), 64, None, dt)
            uit["delen"][k] = {"in_bps": round(i) if i is not None else None, "uit_bps": round(u) if u is not None else None}
    return uit


def _tellers(lz):
    poorten = {str(p["poort"]): {"in": _int(p.get("in_oct")), "uit": _int(p.get("uit_oct")), "in_fout": _int(p.get("in_fout")),
                                 "uit_fout": _int(p.get("uit_fout")), "in_weg": _int(p.get("in_weg")), "uit_weg": _int(p.get("uit_weg")),
                                 "bits": 32 if p.get("bits") == 32 else 64} for p in lz["poorten"]}
    delen = {str(d["deel"]): {"in": _int(d.get("in_oct")), "uit": _int(d.get("uit_oct"))} for d in lz["delen"]}
    return {"poorten": poorten, "delen": delen, "uptime": (lz.get("info") or {}).get("uptime_s")}


def _ontdubbel(rijen, sleutel, n=None):
    uit, gezien = [], set()
    for x in rijen:
        k = str(x.get(sleutel) or "")
        if k and k not in gezien:
            gezien.add(k)
            x[sleutel] = k
            uit.append(x)
    return uit if n is None else uit[:max(0, n)]


# ---------------------------------------------------------------- drempels
def _normaal_tekst(e):
    if e.get("verdwenen"):                             # de schijf is weg: haar laatste waarde is niet 'normaal'
        return f"{e.get('label') or '?'} niet meer gezien (drempel opgeheven)"
    return f"{e.get('label')} weer normaal ({_fmt(e.get('waarde'))} {'%' if e.get('soort') == 'pct' else 'fouten/min'})"


def _drempel_tekst(e, n=None):
    eenh = "%" if e.get("soort") == "pct" else "fouten/min"
    staart = f", {n} rondes na elkaar" if n and n > 1 else (", 1 ronde" if n == 1 else "")
    return f"{e.get('label') or '?'} {_fmt(e.get('waarde'))} {eenh} (grens {e.get('grens')} {eenh}{staart})"


def _drempels(dev, lz, tp, dr, laatst, run_actief, iv, dn):
    """De drempels van één toestel na een geslaagde lezing. dr = prs_staat.drempels {sleutel: {n, onder, actief, sinds, waarde, grens,
    label, soort, ts}}. Een ronde telt alleen als ze ≥ interval/2 na de vorige getelde komt (een 'Nu lezen' vlak na een ronde schuift de
    teller niet op). N rondes na elkaar boven de grens → actief; weer weg na HERSTEL_N rondes onder grens − HYSTERESE (pct; bij een grens
    onder 10 de helft, anders zakt de herstelgrens tot 0 of lager en komt 'normaal' nooit) of onder de helft (fouten/min). Een schijf die
    uit een volledige lezing weg is (afgekoppeld), telt als een ronde onder de grens: na HERSTEL_N zulke rondes vervalt haar drempel
    ('niet meer gezien', verdwenen=True) in plaats van nog 7 dagen te blijven staan. Geeft (dr, nieuw, weg, laatst): nieuw/weg = de
    sleutels die nu actief of weer normaal werden."""
    t = lz["t"]
    if dev.get("bron") == "omada":                     # geen drempels op de AP's (een momentopname van de controller)
        return {}, [], [], laatst
    if laatst is not None and t - laatst < iv / 2:
        return dr, [], [], laatst
    grens = {"cpu": drempel(dev, "cpu_pct"), "mem": drempel(dev, "mem_pct"), "schijf": drempel(dev, "schijf_pct"),
             "poort": drempel(dev, "poort_pct"), "fout": drempel(dev, "fout_pm")}
    bevroren = {"cpu", "mem"} if dev.get("bron") == "lokaal" and run_actief() else set()   # de AI-run belast deze server zelf
    w = {}
    if lz.get("cpu") is not None:
        w["cpu"] = (float(lz["cpu"]), "pct", "CPU")
    if lz.get("mem") is not None and lz.get("mem_drempel"):
        w["mem"] = (float(lz["mem"]), "pct", "geheugen")
    for d in lz["schijven"]:
        if d.get("data") and d.get("pct") is not None and d.get("sleutel"):
            w["schijf:" + str(d["sleutel"])] = (float(d["pct"]), "pct", "schijf " + str(d.get("naam") or d["sleutel"]))
    namen = {p["poort"]: p.get("naam") or p["poort"] for p in lz["poorten"]}
    for k, r in (tp.get("poorten") or {}).items():
        if r.get("zeker") == 1 and r.get("pct") is not None:
            w["poort:" + k] = (float(r["pct"]), "pct", f"poort {namen.get(k, k)}")
        if r.get("fout_pm") is not None:
            w["fout:" + k] = (float(r["fout_pm"]), "pm", f"poort {namen.get(k, k)}")
    # de schijven zijn deze ronde echt gelezen (volledig, niet afgekapt): een schijf die er dan niet bij is, is weg (afgekoppeld)
    from .bronnen import MAX_SCHIJVEN
    schijven = {str(d.get("sleutel")) for d in lz["schijven"]}
    heel = not lz["onvolledig"] and any(d.get("pct") is not None for d in lz["schijven"]) and len(lz["schijven"]) < MAX_SCHIJVEN
    nieuw, weg, uit = [], [], {}
    for k in sorted(set(w) | set(dr)):
        e = dict(dr.get(k) or {}) if isinstance(dr.get(k), dict) else {}
        g = grens.get(k.split(":", 1)[0], 0)
        if k in bevroren:
            # ext63: een drempel die al onder de herstelgrens zat toen de AI-run begon, bleef 'actief' zolang de runs duurden (zonder GPU
            # bijna altijd): "CPU op deze server 21.6 % (grens 90 %)". Die telt nu als weer normaal; een echte piek blijft bevroren.
            if e and e.get("actief") and e.get("onder", 0) >= 1:
                e.update(actief=False, n=0, onder=0, sinds=int(t))
                weg.append(k)
            if e:
                uit[k] = e
            continue
        if not g:                                      # drempel uit (0): de toestand vervalt
            continue
        if k not in w:
            if e.get("actief") and heel and k.startswith("schijf:") and k.split(":", 1)[1] not in schijven:
                # de schijf is weg: telt als een ronde onder de grens (één ontbrekende rij geeft dus nog geen 'normaal')
                e["onder"] = e.get("onder", 0) + 1
                if e["onder"] >= HERSTEL_N:
                    e.update(actief=False, n=0, onder=0, sinds=int(t), verdwenen=True)
                    weg.append(k)
                uit[k] = e
            elif e.get("actief") and t - (e.get("ts") or t) < 7 * 86400:
                uit[k] = e                             # geen waarde deze ronde (gat, herstart, onvolledig): blijft (hoogstens 7 dagen)
            continue
        e.pop("verdwenen", None)
        waarde, soort, label = w[k]
        e.setdefault("n", 0)
        e.setdefault("onder", 0)
        e.setdefault("actief", False)
        e.setdefault("sinds", None)
        e.update(waarde=round(waarde, 1), grens=g, label=label, soort=soort, ts=t)
        if not e["actief"]:
            e["onder"] = 0
            e["n"] = e["n"] + 1 if waarde >= g else 0
            e.pop("piek", None)
            if e["n"] >= dn:
                e["actief"], e["sinds"] = True, int(t)
                e["piek"] = round(waarde, 1)
                nieuw.append(k)
        else:
            e["piek"] = round(max(float(e.get("piek") or 0), waarde), 1)   # ext63: de meldtekst toont de piek, niet de dalende waarde
            laag = waarde < (max(g - HYSTERESE, g / 2.0) if soort == "pct" else g / 2.0)
            e["onder"] = e["onder"] + 1 if laag else 0
            if e["onder"] >= HERSTEL_N:
                e.update(actief=False, n=0, onder=0, sinds=int(t))
                weg.append(k)
        uit[k] = e
    return uit, nieuw, weg, t


# ---------------------------------------------------------------- de ronde
_SQL_POORT = ("INSERT INTO prs_poort(toestel, poort, idx, naam, alias, status, mbit, ts, in_bps, uit_bps, pct, fout_pm, weg_pm, bits, zeker)"
              " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(toestel, poort) DO UPDATE SET idx=excluded.idx, naam=excluded.naam,"
              " alias=excluded.alias, status=excluded.status, mbit=excluded.mbit, ts=excluded.ts, bits=excluded.bits")
_SQL_POORT_TEMPO = ", in_bps=excluded.in_bps, uit_bps=excluded.uit_bps, pct=excluded.pct, fout_pm=excluded.fout_pm, weg_pm=excluded.weg_pm," \
                   " zeker=excluded.zeker"
_SQL_DEEL = ("INSERT INTO prs_deel(toestel, deel, soort, naam, status, ts, cpu, mem, schijf, in_bps, uit_bps, ms, jitter, verlies, belasting,"
             " aantal) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(toestel, deel) DO UPDATE SET soort=excluded.soort,"
             " naam=excluded.naam, status=excluded.status, ts=excluded.ts, cpu=excluded.cpu, mem=excluded.mem, schijf=excluded.schijf,"
             " ms=excluded.ms, jitter=excluded.jitter, verlies=excluded.verlies, belasting=excluded.belasting, aantal=excluded.aantal")
_SQL_DEEL_TEMPO = ", in_bps=excluded.in_bps, uit_bps=excluded.uit_bps"
_SQL_UUR = ("INSERT INTO prs_uur(toestel, sleutel, uur, w, som, max) VALUES(?,?,?,?,?,?) ON CONFLICT(toestel, sleutel, uur) DO UPDATE SET"
            " w=w+excluded.w, som=som+excluded.som, max=CASE WHEN max IS NULL OR excluded.max > max THEN excluded.max ELSE max END")


def _f(v, n=1):
    try:
        return round(float(v), n) if v is not None else None
    except (TypeError, ValueError):
        return None


def _bewaar_meting(c, t, tid, lz, tp, w):
    """prs_meting, prs_poort(+_meting), prs_deel(+_meting) en prs_uur (gewogen: w = de tijd die deze meting dekt)."""
    schijf = max([float(d["pct"]) for d in lz["schijven"] if d.get("data") and d.get("pct") is not None] or [None], key=lambda x: x or 0)
    vals = {"cpu": _f(lz.get("cpu")), "mem": _f(lz.get("mem")), "schijf": _f(schijf), "gpu": _f(lz.get("gpu")), "vram": _f(lz.get("vram")),
            "clients": _int(lz.get("clients"))}
    if any(v is not None for v in vals.values()):
        c.execute("INSERT INTO prs_meting(ts, toestel, cpu, mem, schijf, gpu, vram, clients) VALUES(?,?,?,?,?,?,?,?)",
                  (t, tid, vals["cpu"], vals["mem"], vals["schijf"], vals["gpu"], vals["vram"], vals["clients"]))
    uur = t - t % 3600
    uw = {k: v for k, v in vals.items() if v is not None}
    for p in lz["poorten"]:
        k = p["poort"]
        r = tp["poorten"].get(k) or {}
        heeft = any(r.get(x) is not None for x in ("in_bps", "uit_bps", "fout_pm", "weg_pm"))
        c.execute(_SQL_POORT + ("" if tp["kort"] else _SQL_POORT_TEMPO),
                  (tid, k, _int(p.get("idx")), _tekst(p.get("naam") or k), _tekst(p.get("alias")), p.get("status") or "?", _f(p.get("mbit"), 3),
                   t, r.get("in_bps"), r.get("uit_bps"), r.get("pct"), r.get("fout_pm"), r.get("weg_pm"), 32 if p.get("bits") == 32 else 64,
                   r.get("zeker")))
        if heeft and not tp["kort"]:
            z = r.get("zeker") == 1                    # een onzeker tempo (boven de lijnsnelheid) niet in de reeksen
            c.execute("INSERT INTO prs_poort_meting(ts, toestel, poort, in_bps, uit_bps, pct, fout_pm, weg_pm) VALUES(?,?,?,?,?,?,?,?)",
                      (t, tid, k, r.get("in_bps") if z else None, r.get("uit_bps") if z else None, r.get("pct") if z else None, r.get("fout_pm"),
                       r.get("weg_pm")))
            if z and r.get("in_bps") is not None:
                uw[f"p:{k}:in"] = r["in_bps"]
            if z and r.get("uit_bps") is not None:
                uw[f"p:{k}:uit"] = r["uit_bps"]
            if r.get("fout_pm") is not None:
                uw[f"p:{k}:fout"] = r["fout_pm"]
    for d in lz["delen"]:
        k = d["deel"]
        r = tp["delen"].get(k) or {}
        dv = {"cpu": _f(d.get("cpu")), "mem": _f(d.get("mem")), "schijf": _f(d.get("schijf")), "in_bps": r.get("in_bps"), "uit_bps": r.get("uit_bps"),
              "ms": _f(d.get("ms"), 2), "jitter": _f(d.get("jitter"), 2), "verlies": _f(d.get("verlies")), "belasting": _f(d.get("belasting")),
              "aantal": _int(d.get("aantal"))}
        c.execute(_SQL_DEEL + ("" if tp["kort"] else _SQL_DEEL_TEMPO),
                  (tid, k, d.get("soort"), _tekst(d.get("naam") or k), _tekst(d.get("status"), 20), t, dv["cpu"], dv["mem"], dv["schijf"],
                   dv["in_bps"], dv["uit_bps"], dv["ms"], dv["jitter"], dv["verlies"], dv["belasting"], dv["aantal"]))
        if tp["kort"]:
            dv["in_bps"] = dv["uit_bps"] = None
        if any(v is not None for v in dv.values()):
            c.execute("INSERT INTO prs_deel_meting(ts, toestel, deel, cpu, mem, schijf, in_bps, uit_bps, ms, jitter, verlies, belasting, aantal)"
                      " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (t, tid, k, *dv.values()))
        for x in ("cpu", "mem", "ms", "verlies", "belasting"):
            if dv[x] is not None:
                uw[f"d:{k}:{x}"] = dv[x]
    if w > 0:
        c.executemany(_SQL_UUR, [(tid, k, uur, w, float(v) * w, float(v)) for k, v in uw.items()])


def _info(lz):
    i = lz.get("info") or {}
    uit = {k: i.get(k) for k in ("descr", "naam", "soort", "uptime_s", "uptime_bron", "engine", "vingerafdruk")}
    uit["schijven"] = [{"sleutel": d.get("sleutel"), "naam": _tekst(d.get("naam") or d.get("sleutel")), "pct": _f(d.get("pct")),
                        "tot": _int(d.get("tot")), "data": bool(d.get("data"))} for d in lz["schijven"]][:32]
    uit["onvolledig"] = lz["onvolledig"]
    uit["mem_drempel"] = bool(lz.get("mem_drempel"))
    uit["extra"] = lz.get("extra") or {}
    uit["ts"] = int(lz["t"])
    return uit


def _verwerk(c, t, dev, lz, s, tel, budget, iv, dn, run_actief):
    """Eén toestel na de lezing (in de schrijftransactie): tempo's, metingen, tellers, drempels, staat en gebeurtenissen."""
    tid, naam = dev["id"], dev.get("naam") or dev["id"]
    s, tel = s or {}, tel or {}
    td = uit_js(tel.get("data"), {}) or {}
    vorige = {"ts": tel.get("ts"), "vingerafdruk": tel.get("vingerafdruk"), "data": td} if tel else None
    info = uit_js(s.get("info"), {}) or {}
    dr = {k: v for k, v in (uit_js(s.get("drempels"), {}) or {}).items() if isinstance(v, dict)}
    res = {"nieuw": [], "weg": []}
    vers = lz["ok"] and not (lz.get("extra") or {}).get("oud")      # Omada: geen nieuwe momentopname → niets te meten
    nd, nts, nvf = dict(td), tel.get("ts"), tel.get("vingerafdruk")
    if lz["ok"]:
        lz["poorten"] = _ontdubbel(lz["poorten"], "poort", budget[0])
        budget[0] -= len(lz["poorten"])
        lz["delen"] = _ontdubbel(lz["delen"], "deel")
        lz["schijven"] = [d for d in lz["schijven"] if d.get("sleutel") is not None]
    if vers:
        tp = tempo(lz, vorige, iv, dev.get("bron"))
        if tp["herstart"]:
            up = (lz.get("info") or {}).get("uptime_s")
            wie = "de SNMP-agent van " + naam if (lz.get("info") or {}).get("uptime_bron") == "agent" else naam
            _gebeurtenis(c, t, tid, "herstart", f"{wie} is herstart (uptime {_duur(up)})", "info",
                         {"uptime_s": up, "vorige_uptime_s": td.get("uptime"), "dt": tp["dt"]})
        w_ts = td.get("w_ts")
        dtw = lz["t"] - float(w_ts) if w_ts is not None else None
        w = iv if dtw is None else (min(dtw, 2.0 * iv) if dtw > 0 else 0)
        _bewaar_meting(c, t, tid, lz, tp, w)
        vf = (lz.get("info") or {}).get("vingerafdruk") or ""
        anders = tp["herstart"] or (vorige is not None and (tel.get("vingerafdruk") or "") != vf)
        if anders or (not tp["kort"] and not (lz["onvolledig"] and not lz["poorten"] and not lz["delen"] and vorige)):
            # een nieuwe basis (een korte ronde of een lezing zonder tellers houdt de oude), na een herstart of op een ander toestel
            # altijd: de oude tellers zijn dan waardeloos, en met de oude uptime volgde elke ronde weer een 'herstart'
            nd = _tellers(lz)
            nts, nvf = lz["t"], vf
        nd["w_ts"] = lz["t"]
        dr, res["nieuw"], res["weg"], nd["drempel_laatst"] = _drempels(dev, lz, tp, dr, td.get("drempel_laatst"), run_actief, iv, dn)
        info = _info(lz)
    elif lz["ok"]:
        info["extra"] = lz.get("extra") or {}
    elif lz.get("extra"):
        info["extra"] = lz["extra"]
    if vers or lz.get("cache") is not None:
        nd["cache"] = lz["cache"] if lz.get("cache") is not None else (td.get("cache") or {})
        c.execute("INSERT INTO prs_teller(toestel, ts, vingerafdruk, data) VALUES(?,?,?,?) ON CONFLICT(toestel) DO UPDATE SET ts=excluded.ts,"
                  " vingerafdruk=excluded.vingerafdruk, data=excluded.data", (tid, nts, nvf, js(nd)))
    # de staat
    vorig = s.get("staat")
    fn = 0
    if lz["ok"]:
        act = [e for e in dr.values() if e.get("actief")]
        nieuwe = "waarschuwing" if act else "op"
        reden = "; ".join(_drempel_tekst(e) for e in act)[:400] if act else None
        fouten = (lz.get("extra") or {}).get("fouten")
        if not act and fouten:                             # bv. OPNsense zonder het recht 'Reporting: Traffic': op, maar zonder poorten
            reeks = list(fouten.values()) if isinstance(fouten, dict) else list(fouten) if isinstance(fouten, (list, tuple)) else [fouten]
            reden = _tekst("niet alles gelezen: " + "; ".join(str(x) for x in reeks[:3]), 400)
        elif not act and lz["onvolledig"]:                 # tijdsgrens of een afgekapte walk: wat er is, klopt
            w = (lz.get("extra") or {}).get("onvolledig")
            reden = _tekst("niet alles gelezen: " + (w if isinstance(w, str) and w != "deadline" else "tijdsgrens"), 400)
    elif lz["soort_fout"] in NIET_STORING:
        nieuwe, reden = "onbekend", lz["fout"]
    else:
        fn = (s.get("fouten_na_elkaar") or 0) + 1
        if fn >= 2:
            nieuwe, reden = "fout", lz["fout"]
        else:
            nieuwe = vorig if vorig in ("op", "waarschuwing", "fout") else "onbekend"
            reden = f"1e fout: nog niet bevestigd ({lz['fout']})"
    sinds = s.get("sinds") if nieuwe == vorig and s.get("sinds") else t
    if vorig and nieuwe != vorig and {vorig, nieuwe} != {"op", "waarschuwing"}:   # op ↔ waarschuwing: dat zeggen 'drempel'/'normaal'
        if nieuwe == "fout":
            tekst, ernst = f"{naam} geeft geen antwoord: {lz['fout']}", "midden"
        elif vorig == "fout" and nieuwe in ("op", "waarschuwing"):
            tekst, ernst = f"{naam} antwoordt weer (na {_duur(t - (s.get('sinds') or t))})", "info"
        elif nieuwe == "onbekend":
            tekst, ernst = f"{naam}: {reden or STATEN['onbekend']}", "info"
        elif vorig == "onbekend":
            tekst, ernst = f"{naam} is weer te lezen", "info"
        else:
            tekst, ernst = f"{naam}: {STATEN.get(nieuwe, nieuwe)}", "info"
        _gebeurtenis(c, t, tid, "staat", tekst, ernst, {"van": vorig, "naar": nieuwe, "fout": lz["fout"]})
    for k in res["nieuw"]:
        e = dr[k]
        _gebeurtenis(c, t, tid, "drempel", f"{naam}: {_drempel_tekst(e, e.get('n'))}", "midden",
                     {"sleutel": k, "waarde": e.get("waarde"), "grens": e.get("grens")})
    for k in res["weg"]:
        e = dr[k]
        _gebeurtenis(c, t, tid, "normaal", f"{naam}: {_normaal_tekst(e)}", "info", {"sleutel": k, "waarde": e.get("waarde")})
    c.execute("INSERT INTO prs_staat(toestel, staat, sinds, ts, ok, ms, fout, reden, fouten_na_elkaar, info, drempels)"
              " VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(toestel) DO UPDATE SET staat=excluded.staat, sinds=excluded.sinds, ts=excluded.ts,"
              " ok=excluded.ok, ms=excluded.ms, fout=excluded.fout, reden=excluded.reden, fouten_na_elkaar=excluded.fouten_na_elkaar,"
              " info=excluded.info, drempels=excluded.drempels",
              (tid, nieuwe, sinds, t, 1 if lz["ok"] else 0, _f(lz.get("ms"), 2), (lz["fout"] or None) if not lz["ok"] else None,
               reden, fn, js(info), js(dr)))
    res["meld_nieuw"] = [f"{_md(naam)}: {_md(_drempel_tekst(dr[k], dr[k].get('n')))}" for k in res["nieuw"]]
    res["meld_weg"] = [f"{_md(naam)}: {_md(_normaal_tekst(dr[k]))}" for k in res["weg"]]
    return res


def _na_koppel(c, tid, tel, lz):
    """Opnieuw gekoppeld terwijl de lezer bezig was (POST prestaties/koppel tijdens de ronde): de lezer kreeg de oude cache en geeft de
    oude pin terug. Wat koppel intussen vergat, blijft vergeten; de volgende ronde koppelt opnieuw. Geen cache van de lezer (= de
    vorige houden) → de cache zoals ze nu in werk.db staat, niet die van vóór de ronde."""
    if not tel:
        return
    r = c.execute("SELECT data FROM prs_teller WHERE toestel=?", (tid,)).fetchone()
    if r is None or r["data"] == tel.get("data"):
        return
    nu_cache = (uit_js(r["data"], {}) or {}).get("cache")
    nu_cache = nu_cache if isinstance(nu_cache, dict) else {}
    if not isinstance(lz.get("cache"), dict):
        lz["cache"] = dict(nu_cache)
        return
    for k in KOPPEL_SLEUTELS:
        if k not in nu_cache:
            lz["cache"].pop(k, None)


def ronde(nu_ts=None, forceer=False, rest=None):
    """Eén ronde: sync, elk toestel dat aan staat parallel lezen, tempo's, bewaren in één transactie, staat en drempels, meldingen.
    forceer = 'Nu lezen' (de taak wacht dan op een lopende ronde); rest = de tijd die de beller nog heeft (werker: ctx.rest_s() − 25)."""
    t = int(nu_ts or nu())
    if not actief():
        return {"overgeslagen": "V5_PRESTATIES=0"}
    t0 = time.monotonic()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            s = sync(c, t)
            # wat deze ronde ingesteld vond: de webdienst leest /etc/aiverslag.env alleen bij zijn start (zie _ingesteld)
            werkdb.meta_zet(c, "prs_ingesteld", {"ts": t, "env_ts": _ENV_TS, "ids": sorted(s["ingesteld"]), "snmp": _snmp_stand(s["ingesteld"])})
        rijen = {r["id"]: dict(r) for r in c.execute("SELECT * FROM prs_toestel")}
        staat = {r["toestel"]: dict(r) for r in c.execute("SELECT * FROM prs_staat")}
        teller = {r["toestel"]: dict(r) for r in c.execute("SELECT * FROM prs_teller")}
    finally:
        c.close()
    cfg, lijst, lezing, dev = s["ingesteld"], [], {}, {}
    for tid in sorted(cfg):
        r = rijen.get(tid)
        if not r or not r["aan"]:
            continue
        dev[tid] = dict(r, **{k: v for k, v in cfg[tid].items() if k != "aan"})
        cf = _config_fout(dev[tid])
        if cf:
            lezing[tid] = _lezing_fout("config", cf, t)        # er wordt niets verstuurd
        else:
            lijst.append(dev[tid])
    if lijst:
        caches = {x["id"]: (uit_js(teller.get(x["id"], {}).get("data"), {}) or {}).get("cache") or {} for x in lijst}
        lezing.update(_lees_alles(lijst, caches, 240.0 if rest is None else float(rest)))
    iv, dn = interval(), drempel_n()
    ra = {}

    def run_actief():                                  # één keer per ronde, alleen als het nodig is
        if "r" not in ra:
            try:
                from .. import werker
                ra["r"] = werker.run_actief()
            except Exception:
                ra["r"] = None
        return ra["r"]

    samen = {"n": len(lezing), "ok": 0, "fout": 0, "onvolledig": 0, "duur_s": None, "drempels_nieuw": 0, "drempels_weg": 0, "gemeld": None}
    nieuw, weg, budget = [], [], [MAX_POORTEN_TOTAAL]
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            bestaat = {r[0] for r in c.execute("SELECT id FROM prs_toestel")}   # intussen gewist: geen weesrijen
            for tid in sorted(lezing):
                if tid not in bestaat:
                    continue
                lz = lezing[tid]
                samen["ok" if lz["ok"] else "fout"] += 1
                samen["onvolledig"] += 1 if lz["ok"] and lz["onvolledig"] else 0
                _na_koppel(c, tid, teller.get(tid), lz)
                r = _verwerk(c, t, dev[tid], lz, staat.get(tid), teller.get(tid), budget, iv, dn, run_actief)
                samen["drempels_nieuw"] += len(r["nieuw"])
                samen["drempels_weg"] += len(r["weg"])
                nieuw += r["meld_nieuw"]
                weg += r["meld_weg"]
            for tid, r in rijen.items():                # uitgezet: staat 'uit'
                if not r["aan"] and (staat.get(tid) or {}).get("staat") not in (None, "uit"):
                    c.execute("UPDATE prs_staat SET staat='uit', sinds=? WHERE toestel=?", (t, tid))
            c.execute("DELETE FROM prs_poort WHERE ts < ?", (t - 7 * 86400,))   # 7 dagen niet meer gezien (een oude veth, een gewiste VM)
            c.execute("DELETE FROM prs_deel WHERE ts < ?", (t - 7 * 86400,))
            samen["duur_s"] = round(time.monotonic() - t0, 1)
            werkdb.meta_zet(c, "prs_laatste", {"ts": t, "duur_s": samen["duur_s"], "n": samen["n"], "ok": samen["ok"], "fout": samen["fout"],
                                                "onvolledig": samen["onvolledig"]})
    finally:
        c.close()
    _wis_caches()
    if nieuw or weg:
        try:
            samen["gemeld"] = _meld(nieuw, weg, t)
        except Exception as ex:
            samen["gemeld"] = {"verstuurd": False, "reden": f"{type(ex).__name__}: {ex}"[:200]}
    return samen


# ---------------------------------------------------------------- meldingen (de kanalen van de bewaking, een eigen grens per uur)
def _meld(nieuw, weg, t):
    """Eén bericht voor de drempels van deze ronde (nieuw actief en weer normaal). Hoogstens V5_PRESTATIES_MELD_UUR per uur in meta
    prs_meld_log (nooit de grens van de bewaking): het slot wordt in één transactie gereserveerd vóór het versturen."""
    if not melden():
        return {"verstuurd": False, "reden": "uit (V5_PRESTATIES_MELD=0)"}
    from .. import bewaking
    if not bewaking.kanalen():
        return {"verstuurd": False, "reden": "geen kanaal (NTFY_URL, TG_TOKEN/TG_CHAT, WEBHOOK_URL)"}
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            recent = [x for x in (werkdb.meta_lees(c, "prs_meld_log") or []) if isinstance(x, (int, float)) and x > t - 3600]
            if len(recent) >= meld_uur():
                return {"verstuurd": False, "reden": "maximum per uur bereikt (V5_PRESTATIES_MELD_UUR)"}
            werkdb.meta_zet(c, "prs_meld_log", recent + [t])
        regels = [f"🟠 {x}" for x in nieuw] + [f"🟢 {x}" for x in weg]
        if nieuw:
            titel = f"🟠 Prestaties: {nieuw[0]}" if len(nieuw) == 1 else f"🟠 Prestaties: {len(nieuw)} drempels overschreden"
        else:
            titel = "🟢 Prestaties: weer normaal" if len(weg) > 1 else f"🟢 Prestaties: {weg[0]}"
        titel = titel[:150]
        ok = bool(bewaking._stuur(titel, "\n".join(regels[:20]), 3, link="#prestaties"))
        _gebeurtenis(c, t, None, "melding", titel + (" (verstuurd)" if ok else " (versturen mislukt)"), "info", {"regels": regels[:20]})
        return {"verstuurd": ok, "titel": titel}
    finally:
        c.close()


# ---------------------------------------------------------------- overzicht, top, detail
def _spark(c, tid, t):
    """24 uurgemiddelden (gewogen) van cpu en geheugen, het oudste eerst; None waar niets gemeten werd."""
    u0 = (t - t % 3600) - 23 * 3600
    w = {}
    for r in c.execute("SELECT sleutel, uur, w, som FROM prs_uur WHERE toestel=? AND sleutel IN ('cpu','mem') AND uur>=?", (tid, u0)):
        w[(r["sleutel"], r["uur"])] = round(r["som"] / r["w"], 1) if r["w"] else None
    return {k: [w.get((k, u0 + i * 3600)) for i in range(24)] for k in ("cpu", "mem")}


def _drempelbaar(r, info):
    """De drempelvelden die voor dit toestel kunnen afgaan: geen bij een AP (een momentopname van de controller), geen geheugen bij
    Proxmox (de ZFS-ARC telt als gebruikt) of bij een lezing waarvan het geheugen de cache meetelt (mem_drempel)."""
    if r.get("bron") == "omada":
        return []
    mem = r.get("bron") != "pve" and info.get("mem_drempel", True)
    return [k for k in DREMPEL_VELDEN if k != "mem_pct" or mem]


def _rij(c, r, s, ingesteld, t, n_p, n_d):
    s = s or {}
    info = uit_js(s.get("info"), {}) or {}
    m = dict(c.execute("SELECT * FROM prs_meting WHERE toestel=? ORDER BY ts DESC LIMIT 1", (r["id"],)).fetchone() or {})
    staat_, reden = ("uit" if not r.get("aan") else (s.get("staat") or "onbekend")), s.get("reden")
    if not ingesteld:
        staat_, reden = ("onbekend" if r.get("aan") else "uit"), "niet meer ingesteld"
    elif not s and r.get("aan"):
        reden = "nog niet gelezen"
    dr = uit_js(s.get("drempels"), {}) or {}
    snmp = r.get("bron") == "snmp"
    return {"id": r["id"], "naam": r.get("naam"), "bron": r.get("bron"), "adres": r.get("adres") if snmp else None,
            "versie": r.get("versie") if snmp else None, "staat": staat_, "sinds": s.get("sinds"), "reden": reden, "fout": s.get("fout"),
            "ts": s.get("ts"), "ms": s.get("ms"), "cpu": m.get("cpu"), "mem": m.get("mem"), "schijf": m.get("schijf"), "gpu": m.get("gpu"),
            "vram": m.get("vram"), "clients": m.get("clients"), "meting_ts": m.get("ts"), "poorten_n": n_p.get(r["id"], 0),
            "delen_n": n_d.get(r["id"], 0), "aan": 1 if r.get("aan") else 0, "groep": r.get("groep"), "notitie": r.get("notitie"),
            "drempels": {k: r.get(k) for k in DREMPEL_VELDEN},
            "actief": [_drempel_tekst(e) for _, e in sorted(dr.items()) if isinstance(e, dict) and e.get("actief")],
            "spark": _spark(c, r["id"], t), "ingesteld": bool(ingesteld), "drempelbaar": _drempelbaar(r, info),
            "info": {k: info.get(k) for k in ("descr", "naam", "soort", "uptime_s")}}


def _alle_rijen(c, cfg):
    rijen = [dict(r) for r in c.execute("SELECT * FROM prs_toestel")]
    bekend = {r["id"] for r in rijen}
    for tid, x in cfg.items():                         # ingesteld maar nog geen ronde gezien: toch tonen
        if tid not in bekend:
            rijen.append(dict({"aan": 1, "groep": None, "notitie": None, **{k: None for k in DREMPEL_VELDEN}}, **x))
    return sorted(rijen, key=lambda r: (r.get("groep") or "~", str(r.get("naam") or "").lower(), r["id"]))


def overzicht():
    """GET prestaties: de toestellen met hun staat en laatste meting, de drempels, een top 5, de gebeurtenissen en de instellingen."""
    c = werkdb.verbind(schrijven=False)
    try:
        stand = _stand(c)
        o = _uit_cache("overzicht", "o", stand)
        if o is not None:
            return o
        t = nu()
        ing = _ingesteld(c)
        staat = {r["toestel"]: dict(r) for r in c.execute("SELECT * FROM prs_staat")}
        n_p = {r[0]: r[1] for r in c.execute("SELECT toestel, COUNT(*) FROM prs_poort GROUP BY toestel")}
        n_d = {r[0]: r[1] for r in c.execute("SELECT toestel, COUNT(*) FROM prs_deel GROUP BY toestel")}
        lijst = [_rij(c, r, staat.get(r["id"]), r["id"] in ing["ids"], t, n_p, n_d) for r in _alle_rijen(c, ing["cfg"])]
        geb = [dict(r, data=uit_js(r["data"])) for r in c.execute("SELECT * FROM prs_gebeurtenis ORDER BY ts DESC LIMIT 100")]
    finally:
        c.close()
    tel = {}
    for r in lijst:
        tel[r["staat"]] = tel.get(r["staat"], 0) + 1
    o = {"actief": actief(), "versie": VERSIE, "interval": interval(), "laatste": uit_js(stand, {}) or {}, "tellingen": tel, "toestellen": lijst,
         "top": {"poort": _top_stand("poort", 0, 5, stand), "cpu": _top_stand("cpu", 0, 5, stand), "fouten": _top_stand("fouten", 0, 5, stand)},
         "gebeurtenissen": geb, "standaard": standaard(), "staten": STATEN, "bronnen": BRON_NAMEN, "snmp": ing["snmp"], "meld": melden()}
    return _in_cache("overzicht", "o", stand, o)


def top(soort, uren=0, n=10):
    """De top-n van één soort: nu (uren 0: de laatste ronde) of het gemiddelde en maximum over 1, 24 of 168 uur. Rijen {toestel, naam,
    sleutel, label, waarde, max, eenheid, link}. Alleen zekere tempo's (niet boven de lijnsnelheid). Werpt ValueError."""
    if soort not in TOP_SOORTEN:
        raise ValueError(f"soort: kies uit {', '.join(TOP_SOORTEN)}")
    try:
        uren = int(uren)
    except (TypeError, ValueError):
        raise ValueError("uren: 0 (nu), 1, 24 of 168")
    if uren not in TOP_UREN:
        raise ValueError("uren: 0 (nu), 1, 24 of 168")
    try:
        n = max(1, min(100, int(n)))
    except (TypeError, ValueError):
        n = 10
    c = werkdb.verbind(schrijven=False)
    try:
        stand = _stand(c)
    finally:
        c.close()
    return _top_stand(soort, uren, n, stand)


def _top_stand(soort, uren, n, stand):
    rij = _uit_cache("top", (soort, uren), stand)
    if rij is None:
        rij = _in_cache("top", (soort, uren), stand, _top(soort, uren))
    return [dict(x) for x in rij[:n]]


def _top(soort, uren):
    t = nu()
    vanaf, vers = t - uren * 3600, t - 3 * interval() - 60
    eenh = TOP_SOORTEN[soort]
    uit = []
    c = werkdb.verbind(schrijven=False)
    try:
        namen = {r["id"]: r["naam"] or r["id"] for r in c.execute("SELECT id, naam FROM prs_toestel")}

        def voeg(tid, naam, sleutel, label, waarde, mx, link=None):
            if waarde is None:
                return
            nd = 0 if eenh == "bit/s" else (2 if eenh == "/min" else 1)
            rnd = (lambda v: None if v is None else (round(v) if nd == 0 else round(float(v), nd)))
            uit.append({"toestel": tid, "naam": naam, "sleutel": sleutel, "label": label, "waarde": rnd(waarde), "max": rnd(mx), "eenheid": eenh,
                        "link": link or f"#prestaties/{tid}"})

        if soort in ("poort", "poort_pct", "fouten"):
            pnaam = {(r["toestel"], r["poort"]): (r["naam"] or r["poort"]) + (f" ({r['alias']})" if r["alias"] else "")
                     for r in c.execute("SELECT toestel, poort, naam, alias FROM prs_poort")}
            lab = lambda tid, p: f"{namen.get(tid, tid)} · {pnaam.get((tid, p), p)}"
            if uren == 0:
                for r in c.execute("SELECT * FROM prs_poort WHERE ts>=?", (vers,)):
                    if soort == "poort" and r["zeker"] == 1 and (r["in_bps"] is not None or r["uit_bps"] is not None):
                        w = max(r["in_bps"] or 0, r["uit_bps"] or 0)
                    elif soort == "poort_pct" and r["zeker"] == 1:
                        w = r["pct"]
                    elif soort == "fouten" and r["fout_pm"] is not None:
                        w = r["fout_pm"] if r["fout_pm"] > 0 else None   # zoals de drempels: weggegooide pakketten (discards) zijn geen fouten
                    else:
                        continue
                    voeg(r["toestel"], namen.get(r["toestel"], r["toestel"]), r["poort"], lab(r["toestel"], r["poort"]), w, None)
            else:
                expr = {"poort": "MAX(COALESCE(in_bps,0), COALESCE(uit_bps,0))", "poort_pct": "pct",
                        "fouten": "fout_pm"}[soort]
                waar = {"poort": "(in_bps IS NOT NULL OR uit_bps IS NOT NULL)", "poort_pct": "pct IS NOT NULL",
                        "fouten": "fout_pm IS NOT NULL"}[soort]
                for r in c.execute(f"SELECT toestel, poort, AVG({expr}) AS gem, MAX({expr}) AS mx FROM prs_poort_meting WHERE ts>=? AND {waar}"
                                   " GROUP BY +toestel, +poort", (vanaf,)):
                    if soort == "fouten" and not (r["mx"] or 0) > 0:
                        continue
                    voeg(r["toestel"], namen.get(r["toestel"], r["toestel"]), r["poort"], lab(r["toestel"], r["poort"]), r["gem"], r["mx"])
            if soort == "fouten":
                for x in _easysmart(c, t, uren):
                    voeg(*x, link="#netwerk")
        elif soort in ("cpu", "mem", "schijf"):
            soorten = ("lxc", "opslag") if soort == "schijf" else ("qemu", "lxc")
            dnaam = {(r["toestel"], r["deel"]): (r["naam"] or r["deel"], r["soort"]) for r in c.execute("SELECT toestel, deel, naam, soort FROM prs_deel")}
            if uren == 0:
                staat = {r["toestel"]: dict(r) for r in c.execute("SELECT toestel, ts, ok, info FROM prs_staat")}
                for tid in namen:
                    m = c.execute(f"SELECT ts, {soort} AS v FROM prs_meting WHERE toestel=? ORDER BY ts DESC LIMIT 1", (tid,)).fetchone()
                    if not m or m["ts"] < vers or m["v"] is None:
                        continue
                    sch = [d for d in ((uit_js((staat.get(tid) or {}).get("info"), {}) or {}).get("schijven") or [])
                           if d.get("data") and d.get("pct") is not None] if soort == "schijf" else []
                    if sch and ((staat.get(tid) or {}).get("ts") or 0) >= vers:
                        for d in sch:
                            voeg(tid, namen[tid], d.get("sleutel"), f"{namen[tid]} · {d.get('naam') or d.get('sleutel')}", d["pct"], None)
                    else:
                        voeg(tid, namen[tid], None, namen[tid], m["v"], None)
                for r in c.execute(f"SELECT toestel, deel, naam, {soort} AS v FROM prs_deel WHERE ts>=? AND {soort} IS NOT NULL AND soort IN (?, ?)",
                                   (vers, *soorten)):
                    voeg(r["toestel"], namen.get(r["toestel"], r["toestel"]), r["deel"], f"{namen.get(r['toestel'], r['toestel'])} · {r['naam'] or r['deel']}",
                         r["v"], None)
            else:
                for r in c.execute(f"SELECT toestel, AVG({soort}) AS gem, MAX({soort}) AS mx FROM prs_meting WHERE ts>=? AND {soort} IS NOT NULL"
                                   " GROUP BY +toestel", (vanaf,)):
                    voeg(r["toestel"], namen.get(r["toestel"], r["toestel"]), None, namen.get(r["toestel"], r["toestel"]), r["gem"], r["mx"])
                for r in c.execute(f"SELECT toestel, deel, AVG({soort}) AS gem, MAX({soort}) AS mx FROM prs_deel_meting WHERE ts>=? AND {soort} IS NOT NULL"
                                   " GROUP BY +toestel, +deel", (vanaf,)):
                    nm, sd = dnaam.get((r["toestel"], r["deel"]), (r["deel"], None))
                    if sd in soorten:
                        voeg(r["toestel"], namen.get(r["toestel"], r["toestel"]), r["deel"], f"{namen.get(r['toestel'], r['toestel'])} · {nm}",
                             r["gem"], r["mx"])
        else:
            for x in _ping(c, soort, uren, t):
                voeg(*x, link="#bewaking")
            kol = {"latentie": "ms", "verlies": "verlies", "jitter": "jitter"}[soort]
            if uren == 0:
                for r in c.execute(f"SELECT toestel, deel, naam, {kol} AS v FROM prs_deel WHERE soort='gateway' AND ts>=? AND {kol} IS NOT NULL", (vers,)):
                    voeg(r["toestel"], namen.get(r["toestel"], r["toestel"]), r["deel"], f"{namen.get(r['toestel'], r['toestel'])} · {r['naam'] or r['deel']}",
                         r["v"], None)
            else:
                gw = {(r["toestel"], r["deel"]): r["naam"] or r["deel"] for r in c.execute("SELECT toestel, deel, naam FROM prs_deel WHERE soort='gateway'")}
                for r in c.execute(f"SELECT toestel, deel, AVG({kol}) AS gem, MAX({kol}) AS mx FROM prs_deel_meting WHERE ts>=? AND {kol} IS NOT NULL"
                                   " GROUP BY +toestel, +deel", (vanaf,)):
                    if (r["toestel"], r["deel"]) in gw:
                        voeg(r["toestel"], namen.get(r["toestel"], r["toestel"]), r["deel"],
                             f"{namen.get(r['toestel'], r['toestel'])} · {gw[(r['toestel'], r['deel'])]}", r["gem"], r["mx"])
    finally:
        c.close()
    uit.sort(key=lambda x: (-(x["waarde"] or 0), str(x["label"])))
    return uit[:100]


def _easysmart(c, t, uren):
    """Fouten per minuut van de Easy Smart-switchpoorten (net_meting, alleen lezen): rx_fout + tx_fout tussen twee metingen. uren 0 =
    de laatste stap, anders het gemiddelde (Σ fouten / Σ tijd) en de hoogste stap in het venster. [(toestel, naam, sleutel, label, waarde, max)]."""
    uit = []
    try:
        namen = {r["id"]: r["naam"] or r["id"].split(":", 1)[-1] for r in c.execute("SELECT id, naam FROM net_apparaat WHERE soort='switch'")}
        reeks = {}
        for r in c.execute("SELECT switch, poort, ts, rx_fout, tx_fout FROM net_meting WHERE ts>=? ORDER BY +switch, +poort, ts",
                           (t - (3600 if uren == 0 else uren * 3600),)):
            if r["rx_fout"] is not None or r["tx_fout"] is not None:
                reeks.setdefault((r["switch"], r["poort"]), []).append((r["ts"], (r["rx_fout"] or 0) + (r["tx_fout"] or 0)))
    except Exception as ex:                            # de netwerktabellen zijn er niet (of anders): geen switchpoorten
        log("easysmart:", repr(ex))
        return uit
    for (sw, p), xs in reeks.items():
        stappen = []
        for (t1, f1), (t2, f2) in zip(xs, xs[1:]):
            if t2 > t1 and f2 >= f1:                   # gedaald = tellers gewist of herstart: die stap telt niet
                stappen.append((f2 - f1, t2 - t1))
        if not stappen:
            continue
        nm = namen.get(sw, sw.split(":", 1)[-1])
        if uren == 0:
            w, mx = stappen[-1][0] * 60.0 / stappen[-1][1], None
        else:
            w = sum(d for d, _ in stappen) * 60.0 / sum(s for _, s in stappen)
            mx = max(d * 60.0 / s for d, s in stappen)
        if w > 0 or (mx or 0) > 0:
            uit.append((sw, nm, str(p), f"{nm} · poort {p}", w, mx))
    return uit


def _ping(c, soort, uren, t):
    """Latentie, verlies en jitter van de ping-monitors van de bewaking (alleen lezen): uren 0 = de staat (ms van een geslaagde ping, het
    glijdende venster data.kwaliteit), anders mon_uur (per monitor, op de sleutel). [(toestel, naam, sleutel, label, waarde, max)]."""
    uit = []
    try:
        mons = [dict(r) for r in c.execute("SELECT id, naam FROM mon_monitor WHERE soort='ping' AND aan=1")]
        for m in mons:
            if uren == 0:
                s = c.execute("SELECT ok, ms, data FROM mon_staat WHERE monitor=?", (m["id"],)).fetchone()
                if not s:
                    continue
                k = (uit_js(s["data"], {}) or {}).get("kwaliteit") or {}
                w = (s["ms"] if s["ok"] else None) if soort == "latentie" else k.get(soort)
                mx = None
            else:
                rs = c.execute("SELECT ms_som, ms_n, ms_max, verzonden, ontvangen, jitter_som, jitter_n FROM mon_uur WHERE monitor=? AND uur>=?",
                               (m["id"], (t - uren * 3600) - (t - uren * 3600) % 3600)).fetchall()
                if soort == "latentie":
                    n = sum(r["ms_n"] or 0 for r in rs)
                    w = sum(r["ms_som"] or 0 for r in rs) / n if n else None
                    mx = max([r["ms_max"] for r in rs if r["ms_max"] is not None] or [None], key=lambda x: x or 0)
                elif soort == "verlies":
                    vz = sum(r["verzonden"] or 0 for r in rs)
                    w = 100.0 * (vz - sum(r["ontvangen"] or 0 for r in rs)) / vz if vz else None
                    mx = max([100.0 * (r["verzonden"] - (r["ontvangen"] or 0)) / r["verzonden"] for r in rs if r["verzonden"]] or [None],
                             key=lambda x: x or 0)
                else:
                    n = sum(r["jitter_n"] or 0 for r in rs)
                    w = sum(r["jitter_som"] or 0 for r in rs) / n if n else None
                    mx = max([r["jitter_som"] / r["jitter_n"] for r in rs if r["jitter_n"]] or [None], key=lambda x: x or 0)
            if w is not None:
                uit.append((m["id"], m["naam"], None, m["naam"], w, mx))
    except Exception as ex:
        log("ping (bewaking):", repr(ex))
    return uit


def toestel_detail(tid, uren=24):
    """GET prestaties/toestel: het toestel (zoals in het overzicht), reeksen (tot 48 u de metingen, daarboven uurgemiddelden uit prs_uur),
    de poorten (drukste eerst), de delen, de laatste 50 gebeurtenissen en de reeksen in/uit van de 4 drukste poorten."""
    tid = str(tid or "").strip()
    try:
        uren = max(1, min(744, int(uren)))
    except (TypeError, ValueError):
        raise ValueError("uren: 1 tot 744")
    c = werkdb.verbind(schrijven=False)
    try:
        stand = _stand(c)
        o = _uit_cache("detail", (tid, uren), stand)
        if o is not None:
            return o
        t = nu()
        vanaf = t - uren * 3600
        dev, ingesteld, _ = _toestel(c, tid)
        if dev is None:
            raise ValueError("onbekend toestel")
        s = c.execute("SELECT * FROM prs_staat WHERE toestel=?", (tid,)).fetchone()
        n_p = {tid: c.execute("SELECT COUNT(*) FROM prs_poort WHERE toestel=?", (tid,)).fetchone()[0]}
        n_d = {tid: c.execute("SELECT COUNT(*) FROM prs_deel WHERE toestel=?", (tid,)).fetchone()[0]}
        toestel = _rij(c, dev, dict(s) if s else None, ingesteld, t, n_p, n_d)
        reeksen = {k: [] for k in UUR_SLEUTELS}
        if uren <= 48:
            for r in c.execute("SELECT ts, cpu, mem, schijf, gpu, vram, clients FROM prs_meting WHERE toestel=? AND ts>=? ORDER BY ts", (tid, vanaf)):
                for k in UUR_SLEUTELS:
                    if r[k] is not None:
                        reeksen[k].append([r["ts"], r[k]])
        else:
            for r in c.execute(f"SELECT sleutel, uur, w, som FROM prs_uur WHERE toestel=? AND sleutel IN ({','.join('?' * len(UUR_SLEUTELS))})"
                               " AND uur>=? ORDER BY uur", (tid, *UUR_SLEUTELS, vanaf - vanaf % 3600)):
                if r["w"]:
                    reeksen[r["sleutel"]].append([r["uur"], round(r["som"] / r["w"], 2)])
        poorten = [dict(r) for r in c.execute("SELECT * FROM prs_poort WHERE toestel=?", (tid,))]
        poorten.sort(key=lambda p: (-max(p["in_bps"] or 0, p["uit_bps"] or 0), str(p["naam"] or p["poort"]).lower()))
        delen = [dict(r) for r in c.execute("SELECT * FROM prs_deel WHERE toestel=? ORDER BY soort, naam", (tid,))]
        geb = [dict(r, data=uit_js(r["data"])) for r in c.execute("SELECT * FROM prs_gebeurtenis WHERE toestel=? ORDER BY ts DESC LIMIT 50", (tid,))]
        pr = {}
        for p in [p for p in poorten if p["in_bps"] is not None or p["uit_bps"] is not None][:4]:
            k = p["poort"]
            pr[k] = {"in": [], "uit": []}
            if uren <= 48:
                for r in c.execute("SELECT ts, in_bps, uit_bps FROM prs_poort_meting WHERE toestel=? AND poort=? AND ts>=? ORDER BY ts", (tid, k, vanaf)):
                    for x, kol in (("in", "in_bps"), ("uit", "uit_bps")):
                        if r[kol] is not None:
                            pr[k][x].append([r["ts"], r[kol]])
            else:
                for r in c.execute("SELECT sleutel, uur, w, som FROM prs_uur WHERE toestel=? AND sleutel IN (?, ?) AND uur>=? ORDER BY uur",
                                   (tid, f"p:{k}:in", f"p:{k}:uit", vanaf - vanaf % 3600)):
                    if r["w"]:
                        pr[k]["in" if r["sleutel"].endswith(":in") else "uit"].append([r["uur"], round(r["som"] / r["w"])])
    finally:
        c.close()
    o = {"toestel": toestel, "uren": uren, "reeksen": reeksen, "poorten": poorten, "delen": delen, "gebeurtenissen": geb, "poort_reeksen": pr}
    return _in_cache("detail", (tid, uren), stand, o)


# ---------------------------------------------------------------- live (alleen in de webdienst)
_LIVE = {}                                            # toestel → {"ts" (monotoon, laatste echte lezing), "antwoord", "tellers", "cache", "bezig"}
_LIVE_SLOT = threading.Lock()
_LIVE_SEM = threading.BoundedSemaphore(2)


def _live_ronde(tid):
    """Het antwoord uit de laatste ronde (WAN, of het live-lezen is bezig): poorten uit prs_poort, cpu/mem uit de laatste meting."""
    c = werkdb.verbind(schrijven=False)
    try:
        s = c.execute("SELECT ts FROM prs_staat WHERE toestel=?", (tid,)).fetchone()
        m = c.execute("SELECT cpu, mem FROM prs_meting WHERE toestel=? ORDER BY ts DESC LIMIT 1", (tid,)).fetchone()
        pp = [dict(r) for r in c.execute("SELECT poort, naam, in_bps, uit_bps, pct FROM prs_poort WHERE toestel=?", (tid,))]
    finally:
        c.close()
    pp.sort(key=lambda p: -max(p["in_bps"] or 0, p["uit_bps"] or 0))
    return {"id": tid, "ts": s["ts"] if s else None, "cache": True, "ronde": True, "cpu": m["cpu"] if m else None, "mem": m["mem"] if m else None,
            "poorten": pp}


def _ronde_cache(tid):
    """De cache van de lezer uit de laatste ronde (de gepinde engineID, de statische poortkolommen). Werpt nooit: de beller houdt
    het slot van live al vast."""
    try:
        c = werkdb.verbind(schrijven=False)
        try:
            r = c.execute("SELECT data FROM prs_teller WHERE toestel=?", (tid,)).fetchone()
        finally:
            c.close()
        d = (uit_js(r["data"], {}) or {}).get("cache") if r else None
        return d if isinstance(d, dict) else {}
    except Exception as ex:
        log("live (cache van de ronde):", repr(ex))
        return {}


def _live_lees(dev, cache):
    """Eén lezing in een daemon-thread met een harde grens van 6 s. Het slot (BoundedSemaphore) geeft de leesthread zelf vrij: een
    toestel dat blijft hangen, houdt zijn plaats bezet in plaats van elke 5 s een nieuwe thread te laten starten. Geeft de Lezing of None."""
    uit = {}

    def vrij():
        with _LIVE_SLOT:
            (_LIVE.get(dev["id"]) or {}).pop("bezig", None)
        _LIVE_SEM.release()

    try:
        from . import bronnen
        fn = bronnen.BRONNEN[dev["bron"]]
    except Exception as ex:                            # geen lezer (installatie onvolledig): het slot niet vasthouden
        vrij()
        return _lezing_fout("config", f"geen lezer voor bron {dev.get('bron')!r} ({type(ex).__name__})")

    def doe():
        try:
            uit["l"] = _norm(fn(dict(dev), json.loads(js(cache or {})), time.time() + LIVE_GRENS_S))
        except Exception as ex:
            uit["l"] = _lezing_fout("protocol", f"fout in de lezer ({type(ex).__name__})")
        finally:
            vrij()

    th = threading.Thread(target=doe, name="prestaties-live", daemon=True)
    try:
        th.start()
    except RuntimeError:
        vrij()
        return None
    th.join(LIVE_GRENS_S)
    return uit.get("l")


def live(tid, wan=False):
    """GET prestaties/live: één snelle lezing van de poorttellers (en cpu) voor snmp, opnsense en deze server, met tempo's tegen de
    vorige live-lezing (alleen als de tellers veranderden: een bron die trager ververst, geeft anders afwisselend 0 en het dubbele; staan
    ze langer dan LIVE_STIL_S stil of is de link neer, dan 0).
    Hoogstens 1 echte lezing per toestel per 4 s en 2 tegelijk (anders het vorige antwoord, 'cache'/'bezig'). Van buitenaf (wan) nooit
    een nieuwe lezing. Geeft {id, ts, cache, cpu, mem, poorten: [{poort, naam, in_bps, uit_bps, pct}], …}."""
    tid = str(tid or "").strip()
    c = werkdb.verbind(schrijven=False)
    try:
        dev, ingesteld, hier = _toestel(c, tid)
    finally:
        c.close()
    if dev is None:
        raise ValueError("onbekend toestel")
    reden = None
    if not actief():
        reden = "de prestaties staan uit (V5_PRESTATIES=0)"
    elif dev.get("bron") == "pve":
        reden = "Proxmox ververst zijn cijfers maar om de ~10 s: zie de ronde (elke 5 min)"
    elif dev.get("bron") == "omada":
        reden = "een AP is een momentopname van de Omada-controller: zie de ronde"
    elif dev.get("bron") not in LIVE_BRONNEN:
        reden = "geen live lezing voor deze bron"
    elif not ingesteld:
        reden = "niet meer ingesteld"
    elif not dev.get("aan"):
        reden = "het toestel staat uit"
    elif not hier:                                     # de werker leest het al; de webdienst kent het (en zijn sleutels) nog niet
        reden = "nieuw in /etc/aiverslag.env: de ronde leest het al, live pas na sudo systemctl restart aiverslag-web"
    else:
        reden = _config_fout(dev)
    if reden:
        return {"id": tid, "live": False, "reden": reden}
    mono = time.monotonic()
    with _LIVE_SLOT:
        for k in [k for k, v in _LIVE.items() if mono - v.get("ts", 0) > 900 and not v.get("bezig")]:
            _LIVE.pop(k, None)                         # de cache klein houden
        st = _LIVE.get(tid)
        keuze = None
        if wan:
            keuze = "bewaard"
        elif st and st.get("antwoord") and mono - st["ts"] < LIVE_MIN_S:
            keuze = "kort"
        elif (st and st.get("bezig")) or not _LIVE_SEM.acquire(blocking=False):
            keuze = "bezig"
        else:
            st = _LIVE.setdefault(tid, {"ts": 0.0, "antwoord": None, "tellers": {}, "cache": None})
            st["bezig"] = True
            vorig, cache = dict(st.get("tellers") or {}), st.get("cache")
        bewaard = dict(st["antwoord"]) if st and st.get("antwoord") else None
    if keuze:
        a = dict(bewaard, cache=True) if bewaard else _live_ronde(tid)
        if keuze == "bezig":
            a["bezig"] = True
        return a
    lz = _live_lees(dev, cache if cache is not None else _ronde_cache(tid))
    tellers = vorig
    if lz is None:
        a = {"id": tid, "ts": nu(), "cache": False, "live": True, "fout": f"geen antwoord binnen {LIVE_GRENS_S:.0f} s", "cpu": None, "mem": None,
             "poorten": []}
    elif not lz["ok"]:
        a = {"id": tid, "ts": nu(), "cache": False, "live": True, "fout": lz["fout"], "cpu": None, "mem": None, "poorten": []}
    else:
        tellers, poorten = {}, []
        for p in _ontdubbel(lz["poorten"], "poort"):
            k, o = p["poort"], vorig.get(p["poort"])
            bits = 32 if p.get("bits") == 32 else 64
            r = {"poort": k, "naam": _tekst(p.get("naam") or k), "in_bps": None, "uit_bps": None, "pct": None}
            if o and o.get("bits") == bits and _int(p.get("in_oct")) == o.get("in") and _int(p.get("uit_oct")) == o.get("uit"):
                if p.get("status") != "neer" and lz["t"] - o.get("t", lz["t"]) <= LIVE_STIL_S:
                    # de tellers veranderden niet (de bron ververst trager dan wij vragen): het vorige tempo
                    r.update(in_bps=o.get("in_bps"), uit_bps=o.get("uit_bps"), pct=o.get("pct"))
                else:                                  # de link is neer of de poort is echt stil: 0 (Δ = 0 sinds de basis)
                    x = _poort_tempo(p, {"in": o.get("in"), "uit": o.get("uit"), "bits": bits}, lz["t"] - o.get("t", lz["t"]))
                    r.update(in_bps=x["in_bps"], uit_bps=x["uit_bps"], pct=x["pct"])
                tellers[k] = dict(o, in_bps=r["in_bps"], uit_bps=r["uit_bps"], pct=r["pct"])   # de basis blijft
            else:
                if o and o.get("bits") == bits:
                    x = _poort_tempo(p, {"in": o.get("in"), "uit": o.get("uit"), "bits": bits}, lz["t"] - o.get("t", lz["t"]))
                    r.update(in_bps=x["in_bps"], uit_bps=x["uit_bps"], pct=x["pct"])
                tellers[k] = {"in": _int(p.get("in_oct")), "uit": _int(p.get("uit_oct")), "bits": bits, "t": lz["t"], "in_bps": r["in_bps"],
                              "uit_bps": r["uit_bps"], "pct": r["pct"]}
            poorten.append(r)
        poorten.sort(key=lambda p: -max(p["in_bps"] or 0, p["uit_bps"] or 0))
        a = {"id": tid, "ts": int(lz["t"]), "cache": False, "live": True, "basis": not vorig, "onvolledig": lz["onvolledig"],
             "cpu": _f(lz.get("cpu")), "mem": _f(lz.get("mem")), "poorten": poorten}
    with _LIVE_SLOT:
        st = _LIVE.setdefault(tid, {"ts": 0.0, "antwoord": None, "tellers": {}, "cache": None})
        st.update(ts=mono, antwoord=a, tellers=tellers)
        if lz is not None and lz["ok"] and lz.get("cache") is not None:
            st["cache"] = lz["cache"]
    return dict(a)


# ---------------------------------------------------------------- koppelen, nu lezen, de analist
def koppel(tid, door="web"):
    """POST prestaties/koppel: de gepinde engineID (SNMPv3) of het gepinde certificaat en de terugval na een geweigerd token (Proxmox)
    vergeten; de volgende ronde koppelt opnieuw (eerste contact)."""
    tid = str(tid or "").strip()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            r = c.execute("SELECT * FROM prs_toestel WHERE id=?", (tid,)).fetchone()
            if not r:
                raise ValueError("onbekend toestel")
            if r["bron"] not in ("snmp", "pve"):
                raise ValueError("opnieuw koppelen kan alleen voor een SNMP-toestel (engineID) of Proxmox (certificaat en token)")
            tel = c.execute("SELECT data FROM prs_teller WHERE toestel=?", (tid,)).fetchone()
            data = (uit_js(tel["data"], {}) or {}) if tel else {}
            cache = data.get("cache") if isinstance(data.get("cache"), dict) else {}
            weg = [k for k in KOPPEL_SLEUTELS if k in cache]
            for k in weg:
                cache.pop(k, None)
            data["cache"] = cache
            if tel:
                c.execute("UPDATE prs_teller SET data=? WHERE toestel=?", (js(data), tid))
            werkdb.beslis_log(c, "prestaties", tid, "opnieuw koppelen", data={"door": door, "vergeten": weg})
            _gebeurtenis(c, nu(), tid, "koppel", f"{r['naam']}: opnieuw koppelen — de volgende ronde neemt " +
                         ("de engineID" if r["bron"] == "snmp" else "het certificaat") + " opnieuw over", "info", {"door": door, "vergeten": weg})
    finally:
        c.close()
    with _LIVE_SLOT:
        _LIVE.pop(tid, None)
    _wis_caches()
    return {"id": tid, "vergeten": weg}


def nu_lezen(door="web"):
    if not actief():
        raise ValueError("de prestaties staan uit (V5_PRESTATIES=0 in /etc/aiverslag.env)")
    from .. import wachtrij
    r = wachtrij.voeg_toe("prestaties", {"forceer": True}, prio=5, sleutel="prestaties:nu", bron=door, max_s=240, max_pogingen=1)
    r["werker"] = wachtrij.start()
    return r


def voor_analist(waarde):
    """Voor het gereedschap 'prestaties' van de AI-analist: per toestel de staat en de cijfers (cpu, geheugen, schijf, de actieve
    drempels, de drukste poorten), of 'alles'. Alleen namen en getallen uit werk.db; geen beschrijving, notitie of lezing."""
    o = overzicht()
    w = str(waarde or "").strip().lower()
    alles = w in ("", "alles", "status")
    rij = o["toestellen"] if alles else [r for r in o["toestellen"] if r["id"].lower() == w or w in str(r["naam"] or "").lower()]
    feiten = []
    for r in rij[:15]:
        d = [f"toestel {r['naam']} ({BRON_NAMEN.get(r['bron'], r['bron'])}): {STATEN.get(r['staat'], r['staat'])}"]
        if r.get("reden") and r["staat"] not in ("op", "waarschuwing"):
            d.append(f"reden: {r['reden']}"[:160])
        for k, lab in (("cpu", "cpu"), ("mem", "geheugen"), ("schijf", "schijf"), ("gpu", "GPU")):
            if r.get(k) is not None:
                d.append(f"{lab} {_fmt(r[k])} %")
        if r.get("clients") is not None:
            d.append(f"{r['clients']} clients")
        d += ["drempel: " + x for x in r["actief"]]
        feiten.append({"tekst": "; ".join(d)[:400], "ts": r.get("ts")})
    if alles:
        for x in top("poort", 0)[:5]:
            feiten.append({"tekst": f"drukke poort {x['label']}: {_bits(x['waarde'])}"})
        for x in top("fouten", 0)[:5]:
            feiten.append({"tekst": f"poort met fouten {x['label']}: {_fmt(x['waarde'])} per minuut"})
        geb = o["gebeurtenissen"][:8]
    else:
        ids = {r["id"] for r in rij}
        c = werkdb.verbind(schrijven=False)
        try:
            for r in rij[:3]:
                for p in c.execute("SELECT naam, poort, in_bps, uit_bps, pct, fout_pm FROM prs_poort WHERE toestel=? AND zeker=1"
                                   " ORDER BY MAX(COALESCE(in_bps,0), COALESCE(uit_bps,0)) DESC LIMIT 5", (r["id"],)):
                    feiten.append({"tekst": f"{r['naam']} poort {p['naam'] or p['poort']}: in {_bits(p['in_bps'])}, uit {_bits(p['uit_bps'])}"
                                   + (f", {_fmt(p['pct'])} % belast" if p["pct"] is not None else "")
                                   + (f", {_fmt(p['fout_pm'])} fouten/min" if p["fout_pm"] else "")})
        finally:
            c.close()
        geb = [g for g in o["gebeurtenissen"] if g.get("toestel") in ids][:8]
        if not rij:
            feiten.insert(0, {"tekst": f"{w[:60]}: geen toestel met die naam in de prestaties"})
    for g in geb:
        feiten.append({"tekst": f"prestaties {g['soort']}: {g['tekst']}", "ts": g["ts"]})
    t = o["tellingen"]
    return {"samenvatting": (f"{sum(t.values())} toestellen: " + ", ".join(f"{v} {k}" for k, v in sorted(t.items())))[:300], "feiten": feiten[:20]}


# ---------------------------------------------------------------- de werker
_RONDE = threading.Lock()


def _ronde_slot(wacht_s=0):
    """Eén ronde tegelijk, ook tussen processen (flock). Een geplande ronde wacht niet; 'Nu lezen' wacht tot de lopende klaar is."""
    tot = time.time() + wacht_s
    while True:
        if _RONDE.acquire(blocking=False):
            f = None
            try:
                from .. import run as krun
                f = open(os.path.join(krun.data_map(), "prestaties.lock"), "w")
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return f
            except OSError:
                if f is not None:
                    f.close()
                _RONDE.release()
        if time.time() >= tot:
            return None
        time.sleep(1)


def _ronde_vrij(f):
    try:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()
    finally:
        _RONDE.release()


def _taak(taak, ctx):
    a = taak.get("args") or {}
    slot = _ronde_slot(120 if a.get("forceer") else 0)
    if slot is None:
        return {"overgeslagen": "er loopt al een ronde"}
    try:
        rest = (ctx.rest_s() - 25) if ctx is not None else 240.0
        if rest < 15:
            return {"overgeslagen": "te weinig tijd over in deze werkerbeurt"}
        if ctx is not None:
            ctx.voortgang("toestellen lezen", 10)
        return ronde(forceer=bool(a.get("forceer")), rest=rest)
    finally:
        _ronde_vrij(slot)


def werk_handlers():
    return {"prestaties": _taak}


def werk_plan(nu_ts):
    """Eén ronde per blok van V5_PRESTATIES_INTERVAL_S (eenmalig per sleutel, zoals netwerk): prio 7, na de bewaking en het netwerk."""
    if not actief():
        return []
    from .. import wachtrij
    blok = int(nu_ts // interval())
    r = wachtrij.voeg_toe("prestaties", {}, sleutel=f"prestaties:{blok}", prio=7, bron="timer", max_s=240, eenmalig=True, max_pogingen=1)
    return ["prestaties"] if r["nieuw"] else []


def opruimen(nu_ts):
    """Bewaren: metingen V5_PRESTATIES_METING_D dagen (14), prs_uur 400 dagen, gebeurtenissen 365 dagen; poorten en delen die 7 dagen niet
    meer gezien werden; toestellen die niet meer ingesteld zijn na 30 dagen zonder meting; weesrijen."""
    t = int(nu_ts)
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            d = meting_d()
            m = sum(c.execute(f"DELETE FROM {x} WHERE ts < ?", (t - d * 86400,)).rowcount
                    for x in ("prs_meting", "prs_poort_meting", "prs_deel_meting")) if d > 0 else 0
            u = c.execute("DELETE FROM prs_uur WHERE uur < ?", (t - 400 * 86400,)).rowcount
            g = c.execute("DELETE FROM prs_gebeurtenis WHERE ts < ?", (t - 365 * 86400,)).rowcount
            p = c.execute("DELETE FROM prs_poort WHERE ts < ?", (t - 7 * 86400,)).rowcount
            p += c.execute("DELETE FROM prs_deel WHERE ts < ?", (t - 7 * 86400,)).rowcount
            weg = _wis_verdwenen(c, t, {x["id"] for x in automatisch()})
            wees = 0
            for x in ("prs_staat", "prs_teller", "prs_meting", "prs_poort", "prs_poort_meting", "prs_deel", "prs_deel_meting", "prs_uur"):
                wees += c.execute(f"DELETE FROM {x} WHERE toestel NOT IN (SELECT id FROM prs_toestel)").rowcount
            wees += c.execute("DELETE FROM prs_gebeurtenis WHERE toestel IS NOT NULL AND toestel NOT IN (SELECT id FROM prs_toestel)").rowcount
    finally:
        c.close()
    _wis_caches()
    return {"metingen": m, "uren": u, "gebeurtenissen": g, "poorten": p, "toestellen": weg, "wees": wees}
