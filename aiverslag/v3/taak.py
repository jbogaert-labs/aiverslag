# v3/taak.py — de v3-stappen in de 10-minutentaak (aangeroepen vanuit v2/taak.draai):
#  bronnen (DNS-log elke 10 min, firewall-log elke 20 min, CrowdSec elke 30 min (LAPI of OPNsense-API), Maltrail elke 10 min,
#  pf-tabellen elke 10 min, Zenarmor elke keer) → patroonherkenning → geleerde verbanden (elk uur) → analyse (oorzaken, oordelen,
#  conflicten, incidenten; zonder terugschrijven) → geblokkeerde eigen toestellen (waarom + advies) → maandrapport.
import re, time, ipaddress

from v2 import kern
from . import bronnen, patroon, verbanden, analyse, maand, blokkade

BEWAAR = {"dns_q": ("ts", "V3_DNS_DAGEN", 3), "dns_dag": ("dag", None, 120), "fw_log": ("uur", "V3_FWLOG_DAGEN", 14), "cs_alert": ("ts", None, 120),
          "zen_rec": ("dag", None, 60), "contact": ("laatst", "V3_CONTACT_DAGEN", 30), "contact_uur": ("dag", None, 3), "app_dag": ("dag", None, 120), "detectie": ("laatst", None, 90),
          "oordeel_log": ("ts", None, 180), "conflict": ("ts", None, 60), "oorzaak": ("ts", None, 120), "run_item": ("run", None, 45),
          "incident": ("laatst", None, 400), "feit": ("ts", None, 7), "dns_dom": ("laatst", None, 180),
          "mt_event": ("laatst", "V3_MALTRAIL_DAGEN", 30), "blokkade_log": ("ts", None, 365), "cs_besluit": ("gezien", None, 7),
          "pf_tabel": ("ts", None, 2)}
RFC1918 = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _netten(t):
    """Eigen IPv4-netten, samengevat tot hun RFC1918-blok: 1 tot 3 LAPI-vragen in plaats van één per VLAN."""
    out = []
    for n, _, _ in (t.nets if t is not None else []):
        if n.version != 4 or not n.is_private:
            continue
        b = next((str(b) for b in RFC1918 if n.subnet_of(b)), str(n))
        if b not in out:
            out.append(b)
    return out


def _externe_ips(c1):
    ips = []
    for it in kern.v1_items(c1):
        if it.get("cat") not in ("crowdsec", "dreiging", "zenarmor", "onderzoek", "firewall"):
            continue
        for ip in kern.IPRE.findall(f"{it.get('key') or ''} {it.get('titel') or ''}"):
            if kern.publiek(ip) and ip not in ips:
                ips.append(ip)
    return ips[:25]


def stappen_bronnen(c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan):
    """Vóór gedrag/risico: nieuwe gegevens binnenhalen en patronen zoeken (de detecties tellen mee in de risicoscore)."""
    if args.alles or _aan_de_beurt(c, "v3_dns", max(1, kern.EI("V3_DNS_MIN", 10) - 1) * 60):
        _stap(log, "dns-log", bronnen.dnslog, c, c1, t, client)
        _gedaan(c, "v3_dns")
    fw_min = kern.EI("V3_FWLOG_MIN", 20)
    if (kern.mget(c, "bron:fwlog") or {}).get("afgekapt"):          # ext40: vorige ronde afgekapt → sneller ophalen
        fw_min = min(fw_min, kern.EI("V3_FWLOG_MIN_AFGEKAPT", 10))
    if args.alles or _aan_de_beurt(c, "v3_fw", max(1, fw_min - 1) * 60):
        _stap(log, "firewall-log", bronnen.fwlog, c, c1, t, client)
        _gedaan(c, "v3_fw")
    if (kern.E("CS_URL") or client is not None) and kern.aan("V3_CROWDSEC", True) and \
            (args.alles or _aan_de_beurt(c, "v3_cs", max(1, kern.EI("V3_CS_MIN", 30) - 1) * 60)):
        _stap(log, "crowdsec", bronnen.crowdsec, c, c1, _externe_ips(c1), client, _netten(t))
        _gedaan(c, "v3_cs")
    if kern.aan("V3_MALTRAIL", True) and (client is not None or kern.E("MALTRAIL_URL")):
        st = kern.mget(c, "bron:maltrail") or {}
        # niet geïnstalleerd: om de 6 uur opnieuw kijken; server onbereikbaar: om het uur (geen wachttijd in elke ronde)
        if st.get("nooit") and not st.get("ok"):
            sec = 6 * 3600
        elif not st.get("ok") and re.search(r"Connection|Timeout|timed out", str(st.get("fout") or "")):
            sec = 3600
        else:
            sec = max(1, kern.EI("V3_MALTRAIL_MIN", 10) - 1) * 60
        if args.alles or _aan_de_beurt(c, "v3_mt", sec):
            _stap(log, "maltrail", bronnen.maltrail, c, c1, client, t)
            _gedaan(c, "v3_mt")
    if client is not None and kern.aan("V3_BLOKKADES", True) and \
            (args.alles or _aan_de_beurt(c, "v3_pf", max(1, kern.EI("V3_BLOK_MIN", 10) - 1) * 60)):
        _stap(log, "pf-tabellen", blokkade.pf_controle, c, c1, client, t)
        _gedaan(c, "v3_pf")
    _stap(log, "zenarmor", bronnen.zen, c, c1)
    _stap(log, "patronen", patroon.bereken, c, c1)


def run_bezig(c, c1):
    """Reden om de timer-analyse over te slaan, of None. ext40: loopt de AI-run (v1) nu, dan doet die de analyse zelf (met de
    ruwe feiten en de AI-herbeoordeling) en zou de timer ze ≤ 10 min later overschrijven; analyseerde hij net, dan is er niets nieuws."""
    try:
        from kern import run as krun
        if krun.bezig(kern.v1meta(c1, "running")):
            return "de AI-run loopt (die analyseert zelf, met de ruwe feiten en de AI-herbeoordeling)"
    except ImportError:
        pass
    r = kern.mget(c, "v3_run") or {}
    if r.get("ts") and 0 <= kern.nu() - r["ts"] < kern.EI("V3_RUN_JONG_S", 600):
        return "de AI-run analyseerde net"
    return None


def stappen_analyse(c, c1, t, client, log, args, _stap, _aan_de_beurt, _gedaan):
    """Na risico/blootstelling: verbanden, oorzaken, oordelen, conflicten en incidenten (zonder terugschrijven)."""
    if args.alles or _aan_de_beurt(c, "v3_verband", 55 * 60):
        _stap(log, "verbanden", verbanden.bereken, c)
        _gedaan(c, "v3_verband")
    waarom = run_bezig(c, c1)
    if waarom:
        log["analyse"] = {"ok": True, "s": 0, "info": "overgeslagen: " + waarom}
        r = None
    else:
        r = _stap(log, "analyse", analyse.analyse, c, c1)
    if r:
        r["ts"] = kern.nu()
        kern.mset(c, "v3_timer", r)
        c.commit()
    if kern.aan("V3_BLOKKADES", True):
        _stap(log, "blokkades", blokkade.bereken, c, c1, None, t)
    if args.alles or _aan_de_beurt(c, "v3_maand", 6 * 3600):
        _stap(log, "maandrapport", maand.bewaar_maandelijks, c, c1)
        _gedaan(c, "v3_maand")


def onderhoud(c):
    ts = kern.nu()
    weg = {}
    for tabel, (kol, env, dagen) in BEWAAR.items():
        d = kern.EI(env, dagen) if env else dagen
        if kol == "dag":
            grens = kern.dag_plus(kern.dag(ts), -d)
        else:
            grens = ts - d * 86400
        try:
            weg[tabel] = c.execute(f"DELETE FROM {tabel} WHERE {kol} < ?", (grens,)).rowcount
        except Exception as ex:
            weg[tabel] = repr(ex)[:80]
    c.execute("DELETE FROM app_eerst WHERE laatst < ?", (ts - 180 * 86400,))
    c.commit()
    return weg


def zelftest(c, c1):
    """Snelle controle zonder netwerk: modules laden, tabellen bestaan, analyse op de huidige gegevens."""
    t0 = time.time()
    tabellen = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    nodig = {"dns_q", "fw_log", "cs_alert", "zen_rec", "contact", "detectie", "oordeel", "conflict", "oorzaak", "incident", "verband",
             "mt_event", "cs_besluit", "pf_tabel", "blokkade", "blokkade_log"}
    ontbreekt = sorted(nodig - tabellen)
    res = {"ok": not ontbreekt, "ontbreekt": ontbreekt}
    if c1 is not None and not ontbreekt:
        try:
            from . import bewijs, oordeel, oorzaak
            items = kern.v1_items(c1)
            g = oorzaak.bereken(c, c1, items)
            o = oordeel.alles(c, c1, items[:200], bron=bewijs.Bron(c, c1))
            res.update(items=len(items), oordelen=len(o), oorzaken=len(g))
        except Exception as ex:
            res.update(ok=False, fout=f"{type(ex).__name__}: {ex}"[:300])
    res["s"] = round(time.time() - t0, 2)
    return res
