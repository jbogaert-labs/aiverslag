# v4/ai.py — betere AI-analyse met dreigingsinformatie:
#  1) blok(prompt): achteraan elke AI-prompt (via v2/aikoppel, na v3) de gesynchroniseerde feiten over de domeinen, IP's en CVE's
#     die in de prompt staan ("staat op OpenPhish sinds …", "CISA KEV, EPSS 94 %, publieke exploit"). Samenvatting en
#     Poortwachter krijgen daarnaast de open v4-detecties met ernst en vertrouwen. Niets verzonnen: alleen wat in intel.db staat.
#  2) controleer(tekst, feiten): weigert AI-tekst met CVE's, domeinen of publieke IP's die niet in de feiten stonden.
#  3) briefing(): één keer per dag een korte dreigingsbriefing (5 punten) uit uitsluitend de feiten van vandaag, gecontroleerd.
import re, json, time, threading

from v2 import kern
from v3 import bewijs
from . import intel, detect

_S = {"blokken": 0, "fout": ""}
BELEID = {"datalek", "onversleuteld", "mailspoof", "kev_merk"}


def _rol():
    try:
        from v3 import gateway
        return gateway.rol()
    except Exception:
        return ""


def _detecties(c, dagen=1, min_prio=2.0, n=8):
    uit = []
    for d in detect.lijst(c, None, dagen=dagen):
        if d["prio"] >= min_prio:
            uit.append(d)
    uit.sort(key=lambda d: -d["prio"])
    return uit[:n]


def blok(prompt, rol_=None):
    """Extra tekst voor achteraan een prompt (of '')."""
    if not kern.aan("V4_AI", True) or not intel.bestaat():
        return ""
    try:
        r = rol_ or _rol()
        if r in ("v3", "v4", "bewijscontrole"):
            return ""
        max_t = kern.EI("V4_AI_MAX_TEKENS", 900)
        regels = []
        try:                                               # ext48: alleen uit de data, niet uit de vaste netwerknotities
            from kern import aijson
            data = aijson.data_deel(prompt)[-20000:]
        except Exception:
            data = prompt[-20000:]
        ent = bewijs.entiteiten(data)
        for dom in ent["domeinen"][:6]:
            t = intel.domein(dom)
            if t:
                regels.append(f"- {dom}: op {', '.join(sorted({x['label'] for x in t}))} ({', '.join(sorted({x['cat_label'] for x in t}))})")
        for ip in ent["extern"][:6]:
            t = intel.ip(ip)
            if t:
                regels.append(f"- {ip}: op {', '.join(sorted({x['label'] for x in t}))} ({', '.join(sorted({x['cat_label'] for x in t}))})")
        ids = sorted({x.upper() for x in intel.CVE_RE.findall(data)})[:8]
        for cid, x in intel.cves(ids).items():
            if intel.cve_label(x):
                regels.append(f"- {cid}: {intel.cve_label(x)}" + (f" ({x['vendor']} {x['product']})" if x.get("vendor") else ""))
        if r in ("samenvatting", "poortwachter"):
            with kern.verbindingen() as (c, c1):
                dets = _detecties(c, dagen=1, min_prio=2.5 if r == "samenvatting" else 4.0)
            for d in dets:
                if r == "poortwachter" and d["claim"] in BELEID:
                    continue
                regels.append(f"- [{d['soort']}] {d['titel']} — ernst {round(d['ernst'])}/10, vertrouwen {round(d['vertrouwen'])}/10"
                              + (" (tegengehouden)" if "tegengehouden" in (d.get("uitleg") or "") else ""))
        if not regels:
            return ""
        kop = ("\n\nDREIGINGSINFORMATIE (gesynchroniseerde bronnen: KEV, EPSS, abuse.ch, OpenPhish, Spamhaus, HIBP …; feiten, geen "
               "vermoedens — noem geen CVE, domein of IP dat hier of in de feiten hierboven niet staat):\n")
        staart = ("\nRegel: een bezochte phishingsite die NIET werd tegengehouden, C2-contact of ARP-spoofing van de firewall is een echte "
                  "aanval (melden); een datalek bij een dienst, een kwetsbaarheid zonder exploitpoging of een SPF/DMARC-probleem niet.") \
            if r == "poortwachter" else ""
        budget = max(200, max_t - len(staart))
        uit = kop
        for regel in regels:                          # hele regels, tot het budget op is (de regel achteraan blijft altijd)
            if len(uit) + len(regel) + 1 > budget:
                break
            uit += regel + "\n"
        _S["blokken"] += 1
        return uit.rstrip("\n") + staart
    except Exception as ex:
        _S["fout"] = repr(ex)[:200]
        return ""


# ---------------------------------------------------------------- controle van AI-tekst
def tokens(tekst):
    """(CVE's, domeinen, publieke IP's) — ext40: eerst genormaliseerd (andere streepjes, evil[.]com, hxxp, volle breedte) en
    met publieke IPv6-adressen erbij; vroeger glipten die vormen door de controle."""
    from kern import ioc
    t = ioc.normaliseer(tekst)
    return (ioc.cves(t), set(bewijs.domeinen(t)), {ip for ip in kern.IPRE.findall(t) if kern.publiek(ip)} | ioc.ipv6(t, publiek=True))


def controleer(tekst, feiten):
    """(ok, reden): AI-tekst mag alleen CVE's, domeinen en publieke IP's (v4 én v6) noemen die in de feiten staan."""
    c1, d1, i1 = tokens(tekst)
    c0, d0, i0 = tokens(feiten)
    vreemd = sorted((c1 - c0) | {d for d in d1 - d0 if not any(d.endswith("." + x) or x.endswith("." + d) for x in d0)} | (i1 - i0))
    return (not vreemd), ("verzonnen: " + ", ".join(vreemd[:5])) if vreemd else ""


# ---------------------------------------------------------------- ext58: advies dat meer kapotmaakt dan het oplost
GROTE_DIENSTEN = re.compile(r"\b(?:jsdelivr|cloudflare|akamai\w*|googleapis|gstatic|google|youtube|microsoft|windowsupdate|office365|outlook|"
                            r"amazonaws|cloudfront|apple|icloud|github\w*|fastly\w*|unpkg|cdnjs)\b", re.I)
BLOKKEER = re.compile(r"\b(?:blokkeer|blokkeren|block|weiger|zwarte lijst|blacklist)\w*", re.I)
SPF_HARD = re.compile(r"v=spf1\s+-all", re.I)


def gevaarlijk_advies(tekst, feiten=""):
    """Reden (tekst) als een AI-actie een grote dienst of CDN laat blokkeren (breekt een groot deel van het web) of SPF 'v=spf1 -all'
    voorstelt terwijl de feiten niet zeggen dat het domein geen mail verstuurt (blokkeert dan al je eigen mail); anders None.
    In de briefing van 22/11 stonden allebei: 'blokkeer tijdelijk jsdelivr.net' en 'voeg v=spf1 -all toe'."""
    t = str(tekst or "")
    if BLOKKEER.search(t):
        m = GROTE_DIENSTEN.search(t)
        if m:
            return f"advies blokkeert een grote dienst ({m.group(0)})"
    if SPF_HARD.search(t) and not re.search(r"geen (?:mail|e-mail|MX)|verstuurt geen", str(feiten or ""), re.I):
        return "advies 'v=spf1 -all' zou al je eigen mail blokkeren"
    return None


# ---------------------------------------------------------------- dagelijkse dreigingsbriefing
SCHEMA = {"type": "object", "properties": {
    "samenvatting": {"type": "string"},
    "punten": {"type": "array", "items": {"type": "object", "properties": {
        "titel": {"type": "string"}, "tekst": {"type": "string"}, "actie": {"type": "string"},
        "ernst": {"type": "string", "enum": ["hoog", "midden", "laag"]}}, "required": ["titel", "tekst", "actie", "ernst"]}}},
    "required": ["samenvatting", "punten"]}


def feiten(c, ci):
    """Feiten van de laatste 24 u voor de briefing (en voor de startpagina als er geen AI is)."""
    regels = []
    for d in _detecties(c, dagen=1, min_prio=1.5, n=12):
        regels.append(f"- {d['icoon']} {d['titel']} (ernst {round(d['ernst'])}/10, vertrouwen {round(d['vertrouwen'])}/10): {kern.clip(d['uitleg'], 220)}")
    try:
        from v3 import incident
        for i in [i for i in incident.lijst(c, dagen=2) if i["status"] == "open"][:4]:
            regels.append(f"- incident: {i['titel']} (prioriteit {i['prio']})")
    except Exception:
        pass
    st = intel.status()
    slecht = [f["label"] for f in st["feeds"] if f["aan"] and (not f["ok"] and not f["nooit"])]
    if slecht:
        regels.append(f"- bronnen die niet bijwerken: {', '.join(slecht[:4])}")
    dag = kern.dag_plus(kern.dag(), -1)
    for r in ci.execute("SELECT id, vendor, product, ransomware FROM cve WHERE kev=1 AND kev_datum>=? ORDER BY kev_datum DESC LIMIT 6", (dag,)):
        regels.append(f"- nieuw op CISA KEV: {r['id']} ({r['vendor']} {r['product']})" + (" — ransomware" if r["ransomware"] else ""))
    return regels


def _druk():
    """Loopt de uurlijkse AI-run nu? Dan geen extra AI-oproep (één model tegelijk op de GPU)."""
    try:
        with kern.verbindingen() as (c, c1):
            v = kern.v1meta(c1, "running")
        try:
            from kern import run as krun                       # ext40: 'running' is een tijdstip met verval
            return krun.bezig(v)
        except ImportError:
            return v == "1"
    except Exception:
        return False


def _ai_uit():
    """ext55: de reden waarom het AI-model nu uit is (kern/aiwachter), anders None."""
    try:
        from kern import aiwachter
        return aiwachter.uit()
    except ImportError:
        return None


def _is_ai_uit(ex):
    try:
        from kern import aiwachter
        return aiwachter.is_uit(ex)
    except ImportError:
        return False


def _roep_extra(fn, **kw):
    """ext55: alleen de sleutelwoorden die fn aanneemt (een vervangen roep zonder timeout/ctx blijft werken)."""
    import inspect
    try:
        ps = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return {}
    if any(p.kind == p.VAR_KEYWORD for p in ps.values()):
        return kw
    return {k: v for k, v in kw.items() if k in ps}


def _met_tijdslimiet(fn, sec):
    """fn() in een aparte thread; na sec seconden TimeoutError (de 10-minutentaak wacht nooit langer)."""
    uit = {}

    def loop():
        try:
            uit["r"] = fn()
        except BaseException as ex:          # noqa: BLE001 — doorgeven aan de aanroeper
            uit["fout"] = ex
    th = threading.Thread(target=loop, name="v4-briefing", daemon=True)
    th.start()
    th.join(sec)
    if th.is_alive():
        raise TimeoutError(f"AI antwoordde niet binnen {sec} s")
    if "fout" in uit:
        raise uit["fout"]
    return uit["r"]


def briefing(force=False):
    if not kern.aan("V4_BRIEFING", True):
        return {"uit": True}
    ci = intel.db()
    try:
        oud = intel.mget(ci, "briefing") or {}
        vandaag = kern.dag()
        if not force and (oud.get("dag") == vandaag or kern.uur() < kern.EI("V4_BRIEFING_UUR", 7)):
            return {"overgeslagen": True}
        pog = oud.get("pogingen") or {}
        if not force and oud.get("fout_ts") and pog.get("dag") == vandaag and (
                kern.nu() - oud["fout_ts"] < kern.EI("V4_BRIEFING_OPNIEUW_S", 3 * 3600) or (pog.get("n") or 0) >= 3):
            return {"overgeslagen": "vorige poging mislukte; later opnieuw"}
        if _druk():
            return {"uitgesteld": "AI-run bezig"}
        reden = _ai_uit()
        if reden:                                          # ext55: AI uit → later, zonder een poging te tellen
            return {"uitgesteld": f"AI uit: {reden}"}
        with kern.verbindingen() as (c, c1):
            fr = feiten(c, ci)
        if not fr:
            res = {"dag": vandaag, "ts": kern.nu(), "ok": True, "samenvatting": "Geen nieuwe dreigingen in de laatste 24 uur.", "punten": [],
                   "feiten": 0, "ai": False}
            intel.mset(ci, "briefing", res)
            ci.commit()
            return res
        ftekst = "\n".join(fr)
        prompt = ("Je bent de beveiligingsanalist van een thuisnetwerk in België. Schrijf in het Nederlands een korte dreigingsbriefing "
                  "voor de eigenaar op basis van UITSLUITEND de feiten hieronder. Maximaal 5 punten, het belangrijkste eerst. Per punt: "
                  "wat er gebeurde, waarom het telt en één concrete actie. Noem geen CVE, domein of IP-adres dat niet in de feiten staat. "
                  "Overdrijf niet: iets dat tegengehouden werd is minder erg. Een actie moet veilig zijn: laat nooit een grote dienst of "
                  "CDN blokkeren (jsdelivr, Cloudflare, Akamai, Google, Microsoft …) en stel voor SPF nooit 'v=spf1 -all' voor als je niet "
                  "weet of het domein mail verstuurt; zeg dan 'controleer welke servers mail versturen en zet die in SPF'.\n\nFEITEN (laatste 24 uur):\n" + ftekst +
                  "\n\nAntwoord als JSON: {\"samenvatting\": \"één zin\", \"punten\": [{\"titel\", \"tekst\", \"actie\", \"ernst\": \"hoog|midden|laag\"}]}")
        try:
            from v3 import gateway

            max_s = kern.EI("V4_BRIEFING_MAX_S", 240)

            def vraag():
                # ext55: de oproep zelf stopt op dezelfde limiet als de wachtende thread, met de num_ctx van de andere oproepen
                # (een andere laadt het model opnieuw)
                with gateway.als("v4"):
                    return gateway.roep(prompt, SCHEMA, predict=kern.EI("V4_BRIEFING_PREDICT", 900), temp=0.2,
                                        **_roep_extra(gateway.roep, timeout=max_s, ctx=kern.EI("LLM_CTX", 12288)))
            tekst, s = _met_tijdslimiet(vraag, max_s)
            j = json.loads(tekst)
        except Exception as ex:
            if _is_ai_uit(ex):                             # ext55: AI uit → later, zonder een poging te tellen
                return {"uitgesteld": f"AI uit: {getattr(ex, 'reden', '') or ex}"}
            n = (pog.get("n") or 0) + 1 if pog.get("dag") == vandaag else 1
            res = dict(oud, fout=f"{type(ex).__name__}: {ex}"[:200], fout_ts=kern.nu(), pogingen={"dag": vandaag, "n": n})
            intel.mset(ci, "briefing", res)
            ci.commit()
            return {"fout": res["fout"]}
        punten = []
        geweigerd = []
        for p in (j.get("punten") or [])[:5]:
            ok, reden = controleer(" ".join(str(p.get(k) or "") for k in ("titel", "tekst", "actie")), ftekst)
            if ok:
                gevaar = gevaarlijk_advies(" ".join(str(p.get(k) or "") for k in ("tekst", "actie")), ftekst)
                if gevaar:
                    ok, reden = False, gevaar
            if ok:
                punten.append({k: kern.clip(p.get(k), 400) for k in ("titel", "tekst", "actie", "ernst")})
            else:
                geweigerd.append(reden)
        sam = str(j.get("samenvatting") or "")
        if not controleer(sam, ftekst)[0]:
            sam = ""
        res = {"dag": vandaag, "ts": kern.nu(), "ok": bool(punten or sam), "samenvatting": kern.clip(sam, 300), "punten": punten,
               "feiten": len(fr), "ai": True, "s": s, "geweigerd": geweigerd}
        intel.mset(ci, "briefing", res)
        ci.commit()
        return res
    finally:
        ci.close()


def stats():
    return dict(_S)
