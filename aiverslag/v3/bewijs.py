# v3/bewijs.py — het bewijsmodel: ernst (hoe erg ALS het klopt), vertrouwen (hoe zeker het bewijs het maakt) en bewijsgraad.
#  - Bewijs komt in "families" (abuse.ch, Spamhaus, CrowdSec-eigen-detectie, CrowdSec-lijst, CTI, Zenarmor, DNS, metingen
#    van de firewall, firewall-log, gedrag, valstrik, antivirus, configuratie, syslog …). Per familie telt alleen het sterkste
#    stuk volledig (+25 % van de volgende twee): tien keer hetzelfde zeggen is geen tien keer zoveel bewijs.
#  - Wat NOOIT bewijs is: de tekst van de AI zelf, AI-onderzoek (telt licht mee, maar niet voor de bewijsgraad) en een
#    CrowdSec-ban die het AI-verslag zelf maakte (cirkelredenering; wordt wel getoond met "telt niet").
#  - Vertrouwen = 10 · sigmoid(prior van de claim + som van de gewichten). Ernst = impact van de claim, bijgesteld voor
#    "tegengehouden", servers en meerdere toestellen. Prioriteit = ernst · vertrouwen / 10.
import re, sys, json, math, ipaddress
from collections import defaultdict

from v2 import kern, feeds, geo, stroom, kennis

# claim: (label, ernst als het klopt, prior log-odds, groep)
CLAIMS = {
    "c2": ("command-and-control (botnet)", 9, -2.0, "dreiging"),
    "malware": ("malware/besmetting", 8, -2.0, "dreiging"),
    "download": ("download van malware", 8, -1.8, "dreiging"),
    "phishing": ("phishing", 7, -1.2, "dreiging"),
    "exfiltratie": ("gegevens weggesluisd", 9, -2.3, "dreiging"),
    "spam": ("spam-/mailbot", 7, -1.5, "dreiging"),
    "dga": ("willekeurige domeinen (DGA)", 8, -1.5, "dreiging"),
    "tunnel": ("DNS-tunnel", 8, -2.0, "dreiging"),
    "beacon": ("regelmatig contact (beacon)", 6, -1.2, "dreiging"),
    "blocklist": ("verdacht contact met een lijst-IP", 5, -0.8, "dreiging"),
    "scan_uit": ("scan naar internet (worm)", 8, -1.8, "dreiging"),
    "lateraal": ("laterale beweging", 8, -1.8, "intern"),
    "scan_intern": ("scan van binnenuit", 7, -1.2, "intern"),
    "valstrik": ("valstrik geraakt", 8, 1.0, "intern"),
    "inbraak": ("binnengekomen via een port-forward", 6, -0.8, "extern"),
    "scan_extern": ("scan van buitenaf", 2, 1.5, "extern"),
    "config": ("verdachte configuratiewijziging", 7, -0.5, "config"),
    "bescherming": ("beschermingslaag uitgevallen", 7, 1.0, "storing"),
    "storing": ("storing", 4, 1.2, "storing"),
    "infra": ("Proxmox/servers", 3, 1.2, "storing"),
    "capaciteit": ("capaciteit (schijf, geheugen, tabellen)", 4, 1.5, "storing"),
    "certificaat": ("certificaat/domein", 4, 1.5, "storing"),
    "update": ("updates", 3, 1.5, "storing"),
    "dns_omzeil": ("DNS buiten de firewall om", 3, 1.5, "beleid"),
    "p2p": ("P2P/BitTorrent", 2, 1.5, "beleid"),
    "nieuwe_app": ("nieuwe app op een toestel", 3, 0.0, "beleid"),
    "ruis": ("informatief", 1, 1.5, "ruis"),
    # v4 (ext39): kwetsbaarheden, exploits, spoofing, lookalikes, datalekken, onversleutelde logins, e-mailspoofing
    "kwetsbaar": ("kwetsbare dienst of software (CVE)", 7, 0.0, "extern"),
    "exploit": ("exploitpoging op een kwetsbaarheid", 7, -0.3, "extern"),
    "spoofing": ("adresvervalsing (ARP/IP-spoofing)", 8, -1.2, "intern"),
    "lookalike": ("lookalike-domein van je eigen domein", 6, 0.5, "extern"),
    "datalek": ("datalek bij een dienst die je gebruikt", 4, 2.0, "beleid"),
    "onversleuteld": ("login zonder versleuteling", 5, 1.5, "beleid"),
    "mailspoof": ("e-mail van je domein te vervalsen", 4, 2.0, "beleid"),
    "kev_merk": ("actief misbruikt lek bij een merk in je netwerk", 4, 0.5, "beleid"),
    # v5 (ext45): de fysieke laag — switchpoorten, PoE, access points, SSID/VLAN, rogue AP's
    "netwerk_storing": ("storing in het fysieke netwerk (poort, PoE, AP)", 4, 1.2, "storing"),
    "netwerk_beleid": ("toestel of poort op een verkeerde plek (SSID/VLAN/poort)", 4, 0.5, "beleid"),
    "nieuw_toestel": ("nieuw toestel in het netwerk", 3, 0.5, "beleid"),
    "rogue_ap": ("vreemd access point met jouw SSID (evil twin)", 7, -1.0, "intern"),
}
DREIGING = {"dreiging", "intern", "extern"}
COMPROMIS = {"c2", "malware", "download", "phishing", "exfiltratie", "spam", "dga", "tunnel", "beacon", "lateraal", "scan_intern",
             "scan_uit", "valstrik", "blocklist"}

FAM = {
    "abusech": "abuse.ch", "spamhaus": "Spamhaus", "et": "Emerging Threats", "lijst": "andere dreigingslijst",
    "crowdsec_lokaal": "CrowdSec (eigen detectie)", "crowdsec_lijst": "CrowdSec-lijst (community)", "cti": "CrowdSec CTI",
    "zenarmor": "Zenarmor", "dns": "DNS", "pf": "firewall-metingen", "fwlog": "firewall-log", "gedrag": "gedragsprofiel",
    "valstrik": "valstrik", "av": "antivirus", "config": "configuratiegeschiedenis", "syslog": "syslog", "proxmox": "Proxmox-API",
    "meting": "meting", "asn": "netwerkeigenaar", "p2p": "gemeten P2P", "eigen": "eigen infrastructuur", "normaal": "geleerd normaal",
    "label": "jouw beoordeling", "onderzoek": "AI-onderzoek", "kennis": "vakkennis", "zelf": "eigen ban (telt niet)", "v1": "ruwe feiten",
    "sessie": "gemeten sessie", "maltrail": "Maltrail",
    # v4 (ext39)
    "phishlijst": "phishinglijst (OpenPhish/Phishing Army)", "kev": "CISA KEV", "epss": "EPSS", "exploitdb": "Exploit-DB",
    "shodan": "Shodan InternetDB", "hibp": "Have I Been Pwned", "arp": "ARP-tabel/kernel", "merk": "merkherkenning",
    "dnspub": "publieke DNS", "audit": "pkg audit (OPNsense)", "tor": "Tor-exitlijst", "intel": "dreigingsfeed",
}
# families die niet onafhankelijk zijn (tellen niet voor de bewijsgraad)
NIET_ONAFH = {"onderzoek", "kennis", "zelf", "v1", "label", "normaal", "eigen", "p2p", "asn", "sessie"}
# per groep: hoe zwaar een familie meeweegt
REL = {
    "dreiging": {}, "intern": {"crowdsec_lijst": 0.4, "cti": 0.5, "spamhaus": 0.5, "et": 0.5, "asn": 0.3, "maltrail": 0.5},
    "extern": {"gedrag": 0.4, "dns": 0.6, "p2p": 0.5, "maltrail": 0.8},
    "config": {"abusech": 0.2, "crowdsec_lijst": 0.1, "p2p": 0.0, "gedrag": 0.3, "dns": 0.2, "pf": 0.3, "maltrail": 0.2},
    "storing": {"abusech": 0.0, "crowdsec_lijst": 0.0, "crowdsec_lokaal": 0.2, "cti": 0.0, "zenarmor": 0.3, "p2p": 0.0, "gedrag": 0.2, "asn": 0.0,
                "maltrail": 0.0},
    "beleid": {"abusech": 0.5, "crowdsec_lijst": 0.3, "cti": 0.3, "p2p": 0.5, "maltrail": 0.4},
    "ruis": {},
}
GROTE_AS = {15169: "Google", 19527: "Google", 396982: "Google Cloud", 36040: "YouTube", 43515: "YouTube", 8075: "Microsoft",
            8068: "Microsoft", 8069: "Microsoft", 714: "Apple", 6185: "Apple", 13335: "Cloudflare", 209242: "Cloudflare",
            16509: "Amazon", 14618: "Amazon", 20940: "Akamai", 16625: "Akamai", 2906: "Netflix", 40027: "Netflix", 55095: "Netflix",
            32934: "Meta", 63293: "Meta", 54113: "Fastly", 32590: "Valve", 46489: "Twitch", 8403: "Spotify", 36459: "GitHub",
            399358: "Anthropic"}
BLOK_RE = re.compile(r"\b(geblokkeerd|tegengehouden|gebannen|blocked|block|dropped|drop|geweigerd|in quarantaine)\b", re.I)
DOOR_RE = re.compile(r"\b(doorgelaten|toegelaten|binnengelaten|pass|passed|kwam (toch )?binnen|niet geblokkeerd)\b", re.I)
# Maltrail-meldingen: het info-veld zegt wat voor trail het is ("emotet (malware)", "known attacker", "potential malware site" …)
MT_ZWAAR = re.compile(r"malware|\bc2\b|c&c|botnet|ransom|trojan|backdoor|\brat\b|stealer|banker|keylog|exploit|sinkhole|phish|"
                      r"crypto ?min|miner|\bworm\b|infect|spyware|loader|dropper", re.I)
MT_VERDACHT = re.compile(r"potential|suspicious|heuristic|dynamic domain|parking|onion|\btor\b|proxy|anonymi|long domain|"
                         r"excessive|entropy|dga", re.I)
MT_REP = re.compile(r"attacker|reputation|scanner|spammer|compromised|\bbad\b|abuse|black ?list|block ?list|bruteforce|brute force", re.I)
DOM_RE = re.compile(r"(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}))(?![\w-])", re.I)
GEEN_DOM = re.compile(r"\.(py|js|json|xml|conf|log|html?|txt|db|sh|service|timer|php|cgi|gz|tgz|zip|jks|pem|crt|key)$", re.I)


# ---------------------------------------------------------------- v4: gesynchroniseerde dreigingsinformatie (optioneel)
def _v4_ip(ip):
    try:
        from v4 import intel
        if not kern.aan("V4_INTEL", True):
            return []
        t = intel.ip(ip)
        return [x for x in t if x["cat"] not in ("c2", "malware")] if t and intel.cdn(ip) else t   # CDN-IP: gedeeld door duizenden sites
    except ImportError:
        return []
    except Exception as ex:
        kern.log("v4 intel ip:", repr(ex)[:120])
        return []


def _v4_dom(dom):
    try:
        from v4 import intel
        return intel.domein(dom) if kern.aan("V4_INTEL", True) else []
    except ImportError:
        return []
    except Exception as ex:
        kern.log("v4 intel domein:", repr(ex)[:120])
        return []


# ---------------------------------------------------------------- bewijsstukken
def mt_gewicht(e):
    """(gewicht, soort, hard) van een Maltrail-melding: malware/C2-trail zwaar, heuristiek en reputatie licht."""
    inf = f"{e.get('info') or ''} {e.get('ref') or ''}"
    if MT_VERDACHT.search(inf):
        return (1.0, "verdacht", False) if MT_ZWAAR.search(inf) else (0.6, "verdacht", False)
    if MT_ZWAAR.search(inf):
        return 2.5, "malware", True
    if MT_REP.search(inf):
        return 0.8, "reputatie", False
    return 0.5, "melding", False


def mt_ref(e):
    """Eén Maltrail-melding = één feit, of ze nu via het toestel, het externe adres of de trail binnenkomt."""
    return f"mt:{e.get('src')}:{e.get('dst')}:{(e.get('trail') or '').lower()}"


def mt_bewijs(e, naam, w=None):
    """Bewijsstuk voor één (samengevatte) Maltrail-melding met een eigen toestel als bron; vaste ref zodat dubbels wegvallen."""
    gw, soort, hard = mt_gewicht(e)
    return plus("maltrail", gw if w is None else w, f"Maltrail: {naam} → {e.get('dst')}:{e.get('dport')} '{e.get('trail')}' "
                f"({e.get('info')}, {e.get('n') or 1}×)", ts=e.get("laatst"), hard=hard and (w is None or w >= 2.5), ref=mt_ref(e))


# ref = WELK FEIT een bewijsstuk draagt ("lijst:1.2.3.4" = dat adres staat op een dreigingslijst, "p2p:192.168.1.5" = dat toestel doet P2P,
# "det:<sleutel>" = die detectie …). Hetzelfde feit komt vaak langs meerdere wegen binnen (incident-signaal, toestel(), extern(), een
# detectie): per familie en teken telt elke ref maar één keer (het sterkste stuk) en de +25 % geldt alleen voor ANDERE refs.
# Zonder ref valt alles terug op de tekst (zoals vóór ext40).
def plus(fam, w, tekst, ts=None, hard=False, ref=None):
    return {"fam": fam, "teken": "+", "w": round(float(w), 2), "tekst": kern.clip(tekst, 200), "ts": ts, "hard": bool(hard), "ref": ref}


def tegen(fam, w, tekst, ts=None, ref=None):
    return {"fam": fam, "teken": "-", "w": round(float(w), 2), "tekst": kern.clip(tekst, 200), "ts": ts, "hard": False, "ref": ref}


def niets(fam, tekst, w=0.3, ref=None):
    """Bron werkt en werd nagekeken, maar zag niets (○). Telt licht tegen een dreigingsclaim."""
    return {"fam": fam, "teken": "0", "w": round(float(w), 2), "tekst": kern.clip(tekst, 200), "ts": None, "hard": False, "ref": ref}


def info(fam, tekst, ref=None):
    return {"fam": fam, "teken": "i", "w": 0.0, "tekst": kern.clip(tekst, 200), "ts": None, "hard": False, "ref": ref}


def feit(b):
    """Sleutel van het feit achter een bewijsstuk: de ref, of (zonder ref) de tekst."""
    r = b.get("ref")
    return ("r", str(r)) if r else ("t", b.get("tekst") or "")


def _sterker(a, b):
    return (float(a.get("w") or 0), bool(a.get("hard"))) > (float(b.get("w") or 0), bool(b.get("hard")))


def samenvoegen(*lijsten):
    """Eén lijst zonder dubbels: per (familie, teken, feit) blijft het sterkste stuk (bij gelijk gewicht het harde, daarna het eerste),
    op de plaats waar het feit het eerst opdook."""
    plaats, out = {}, []
    for lijst in lijsten:
        for b in lijst or []:
            k = (b["fam"], b["teken"], feit(b))
            i = plaats.get(k)
            if i is None:
                plaats[k] = len(out)
                out.append(b)
            elif _sterker(b, out[i]):
                out[i] = b
    return out


def groep(claim):
    return CLAIMS.get(claim, CLAIMS["ruis"])[3]


def _gewicht(b, grp):
    return b["w"] * REL.get(grp, {}).get(b["fam"], 1.0)


def vertrouwen(claim, bewijs):
    """(vertrouwen 0..10, logit). Per familie en teken: het sterkste feit volledig + 25 % van de volgende twee ANDERE feiten
    (hetzelfde feit langs twee wegen telt één keer, ook als de lijst niet eerst samengevoegd werd)."""
    label, _, prior, grp = CLAIMS.get(claim, CLAIMS["ruis"])
    tot = prior
    for teken, sgn in (("+", 1.0), ("-", -1.0), ("0", -1.0)):
        if teken == "0" and grp not in DREIGING:
            continue
        per = defaultdict(dict)                    # familie → {feit: sterkste gewicht}
        for b in bewijs:
            if b["teken"] == teken:
                w, k = _gewicht(b, grp), feit(b)
                if w > per[b["fam"]].get(k, -1.0):
                    per[b["fam"]][k] = w
        for fam, d in per.items():
            ws = sorted(d.values(), reverse=True)
            tot += sgn * (ws[0] + 0.25 * sum(ws[1:3]))
    v = 10.0 / (1.0 + math.exp(-tot))
    return round(v, 1), round(tot, 2)


def onafhankelijk(bewijs, min_w=0.6):
    return sorted({b["fam"] for b in bewijs if b["teken"] == "+" and b["fam"] not in NIET_ONAFH and b["w"] >= min_w})


def graad(bewijs):
    """A = ≥ 3 onafhankelijke families waarvan één hard · B = 2 families · C = 1 familie · D = alleen tekst/AI."""
    fams = onafhankelijk(bewijs)
    hard = any(b["teken"] == "+" and (b["hard"] or b["w"] >= 2.5) and b["fam"] not in NIET_ONAFH for b in bewijs)
    if len(fams) >= 3 and hard:
        return "A"
    if len(fams) >= 2:
        return "B"
    if len(fams) == 1:
        return "C"
    return "D"


def ernst(claim, ctx=None):
    ctx = ctx or {}
    _, e, _, grp = CLAIMS.get(claim, CLAIMS["ruis"])
    if grp in DREIGING:
        if ctx.get("tegengehouden"):
            e -= 3
        if ctx.get("binnengelaten"):
            e += 1
        if ctx.get("meerdere"):
            e += 1
        if ctx.get("server"):
            e += 1
    elif grp == "storing" and ctx.get("server"):
        e += 1
    e += int(ctx.get("delta") or 0)          # v4: KEV, ransomware, wachtwoorden in een lek …
    return max(1, min(10, e))


def prio(e, v):
    return round(e * v / 10.0, 1)


def v1_ernst(e, v):
    p = e * v / 10.0
    if p >= kern.EF("V3_HOOG_PRIO", 5.6) and e >= 7:
        return "hoog"
    if p >= kern.EF("V3_MIDDEN_PRIO", 2.5) or (e >= 8 and v >= 4):
        return "midden"
    return "laag"


def conclusie(claim, v, grp=None, graad=None):
    """Eén zin. 'Bevestigd door onafhankelijke bronnen' alleen als de bewijsgraad dat ook zegt (A of B): een hoog vertrouwen
    uit één familie (C) of uit tekst/AI (D) is 'zeer waarschijnlijk', geen bevestiging."""
    label = CLAIMS.get(claim, CLAIMS["ruis"])[0]
    grp = grp or groep(claim)
    if grp in ("storing", "beleid", "ruis"):
        return f"{label}: {'bevestigd' if v >= 7 else 'waarschijnlijk' if v >= 5 else 'onzeker'}"
    if v >= 8:
        if graad in ("A", "B"):
            return f"{label}: bevestigd door onafhankelijke bronnen"
        if graad == "C":
            return f"{label}: zeer waarschijnlijk (één onafhankelijke bron)"
        return f"{label}: zeer waarschijnlijk, maar niet onafhankelijk bevestigd"
    if v >= 6:
        return f"{label}: waarschijnlijk"
    if v >= 4:
        return f"{label}: mogelijk, te weinig bewijs"
    return f"{label}: niet gestaafd"


SYMBOOL = {"+": "✓", "-": "✗", "0": "○", "i": "ⓘ"}


def kort(bewijs, max_n=5):
    """'✓ abuse.ch · ✗ gemeten P2P · ○ Zenarmor' — sterkste eerst, per familie één keer."""
    volg = sorted([b for b in bewijs if b["teken"] in "+-0" or b["fam"] == "zelf"],
                  key=lambda b: ({"+": 0, "-": 1, "i": 2, "0": 3}[b["teken"]], -b["w"]))
    out, gezien = [], set()
    for b in volg:
        k = (b["fam"], b["teken"])
        if k in gezien:
            continue
        gezien.add(k)
        out.append(f"{SYMBOOL[b['teken']]} {FAM.get(b['fam'], b['fam'])}")
        if len(out) >= max_n:
            break
    return " · ".join(out)


def regel(e, v, g, claim, bewijs, sev_ai=None, sev_nieuw=None, extra=""):
    """De 🎯-regel die achteraan de uitleg van een v1-item komt."""
    s = f"🎯 Ernst {int(round(e))}/10 · Vertrouwen {int(round(v))}/10 (bewijsgraad {g}) — {conclusie(claim, v, graad=g)}."
    k = kort(bewijs)
    if k:
        s += f" Gebaseerd op: {k}."
    if extra:
        s += " " + extra
    if sev_ai and sev_nieuw and sev_ai != sev_nieuw:
        s += f" Inzicht: {sev_ai} → {sev_nieuw}."
    return kern.clip(s, 420)


def compact(bewijs, n=40, per=4):
    """Inkorten voor opslag/weergave zonder bronnen te verliezen: eerst het sterkste stuk van elke familie en teken
    (hard bewijs voorop), daarna aanvullen tot `per` stuks per familie. De top-3 per familie blijft, dus vertrouwen()
    op de ingekorte lijst geeft hetzelfde resultaat."""
    rang = {"+": 0, "-": 1, "i": 2, "0": 3}
    volg = sorted(bewijs, key=lambda b: (rang.get(b["teken"], 4), not b.get("hard"), -(b.get("w") or 0)))
    eerst, rest, tel = [], [], defaultdict(int)
    for b in volg:
        k = (b["fam"], b["teken"])
        tel[k] += 1
        if tel[k] == 1:
            eerst.append(b)
        elif tel[k] <= per:
            rest.append(b)
    houden = {id(b) for b in (eerst + rest)[:n]}
    return [b for b in volg if id(b) in houden]


def nummer(bewijs):
    """Geeft elk bewijsstuk een vast ID (E1, E2, …) voor de herbeoordeling en de UI."""
    for i, b in enumerate(bewijs, 1):
        b["id"] = f"E{i}"
    return bewijs


# ---------------------------------------------------------------- entiteiten uit tekst
def domeinen(tekst):
    out = []
    for m in DOM_RE.findall(tekst or ""):
        d = m.lower().rstrip(".")
        if kern.is_ip(d) or GEEN_DOM.search(d) or d.count(".") < 1 or len(d) > 253:
            continue
        if re.fullmatch(r"[\d.]+", d) or d.endswith((".local", ".lan", ".internal", ".arpa")):
            continue
        if d not in out:
            out.append(d)
    return out


def entiteiten(*teksten):
    t = "\n".join(x for x in teksten if x)
    intern = kern.interne_ips(t)
    extern = []
    for ip in kern.IPRE.findall(t):
        if kern.publiek(ip) and ip not in extern:
            extern.append(ip)
    return {"intern": intern[:6], "extern": extern[:6], "domeinen": domeinen(t)[:6]}


# ---------------------------------------------------------------- bronnen (één keer laden per oproep)
DREIG_DAGEN = 30                  # zo lang tellen contacten met lijst-IP's (dreiging_contact) mee als bewijs
REP_DAGEN = 7                     # contact met een reputatielijst (Spamhaus, ET …) zegt na zoveel dagen niets meer over C2 of besmetting

def noemt_adres(tekst, adres):
    """Staat dit adres als heel adres in de tekst? 192.168.1.1 staat niet in '192.168.1.10' of '10.192.168.1.1'."""
    na = r"(?![\w:])" if ":" in adres else r"(?!\w|\.\d)"      # na een IPv4-adres mag een poort volgen
    return re.search((r"(?<![\w:])" if ":" in adres else r"(?<![\w.])") + re.escape(adres) + na, tekst) is not None


class Bron:
    """Alle bewijsbronnen in het geheugen, voor één ronde oordelen (run of timer)."""

    def __init__(self, c, c1=None, ts=None):
        self.c, self.c1 = c, c1
        self.ts = ts or kern.nu()
        self.app = kern.apparaten(c1)
        # P2P geldt even lang als de lijstcontacten hieronder meetellen (30 dagen): anders telt een torrentcontact van 3 weken geleden
        # nog als bewijs, maar de verklaring "dit toestel doet P2P" (7 dagen) niet meer, en wordt een torrent-pc een C2-incident
        self.p2p = stroom.p2p_toestellen(c, DREIG_DAGEN)
        self.eigen_ips, self.eigen_nets, self.eigen_dom = {}, [], {}
        for r in c.execute("SELECT waarde, label FROM eigen"):
            w = r["waarde"]
            if kern.is_ip(w):
                self.eigen_ips[w] = r["label"] or "eigen"
            elif "/" in w:
                try:
                    self.eigen_nets.append((ipaddress.ip_network(w, strict=False), r["label"] or "eigen"))
                except ValueError:
                    pass
            else:
                self.eigen_dom[w] = r["label"] or "eigen"
        self.risico = {r["dev"]: dict(r) for r in c.execute("SELECT dev, score, gedrag, gedrag_tekst, p2p FROM risico")}
        t30 = self.ts - DREIG_DAGEN * 86400
        self.dreig_dev, self.dreig_ip = defaultdict(list), defaultdict(list)
        for r in c.execute("SELECT * FROM dreiging_contact WHERE laatst>=?", (t30,)):
            self.dreig_dev[r["dev"]].append(dict(r))
            self.dreig_ip[r["ip"]].append(dict(r))
        self.cs = defaultdict(list)
        self.zelf = {}
        for r in c.execute("SELECT * FROM cs_alert WHERE ts>=?", (self.ts - 90 * 86400,)):
            self.cs[r["ip"]].append(dict(r))
            if r["eigen"]:
                self.zelf[r["ip"]] = f"CrowdSec-ban door LabSentry zelf ({r['scenario']})"
        self.cti, self.hyp, self.normaal, self.quar, self.onderzoek_key = {}, defaultdict(list), [], set(), {}
        if c1 is not None:
            try:
                for r in c1.execute("SELECT ts, key, call FROM actions WHERE call LIKE '%cs_ban%'"):
                    try:
                        ip = (json.loads(r["call"] or "{}") or {}).get("param")
                    except Exception:
                        ip = None
                    ip = ip or (r["key"] or "").split(":")[-1]
                    if kern.is_ip(ip or ""):
                        self.zelf.setdefault(ip, f"CrowdSec-ban door LabSentry zelf ({kern.tijdstip(r['ts'])})")
            except Exception:
                pass
            try:
                for r in c1.execute("SELECT ip, ts, data FROM cti WHERE ts>=?", (kern.nu() - 90 * 86400,)):
                    try:
                        self.cti[r["ip"]] = json.loads(r["data"] or "{}") or {}
                    except Exception:
                        pass
            except Exception:
                pass
            try:
                for r in c1.execute("SELECT key, titel, ent, status, severity, notes FROM hypotheses"):
                    for ip in kern.interne_ips(r["ent"] or "", r["key"] or "") + [x for x in kern.IPRE.findall((r["ent"] or "") + " " + (r["key"] or "")) if kern.publiek(x)]:
                        self.hyp[ip].append(dict(r))
            except Exception:
                pass
            try:
                cols = [x[1] for x in c1.execute("PRAGMA table_info(normaal)")]
                self.normaal = [dict(zip(cols, tuple(r))) for r in c1.execute("SELECT * FROM normaal")]
            except Exception:
                pass
            try:
                self.quar = {r[0] for r in c1.execute("SELECT ip FROM quarantaine WHERE actief=1")}
            except Exception:
                pass
        self.zen_dst, self.zen_dev = defaultdict(list), defaultdict(list)
        for r in c.execute("SELECT * FROM zen_rec WHERE laatst>=?", (self.ts - 14 * 86400,)):
            d = dict(r)
            if d["dst"]:
                self.zen_dst[d["dst"]].append(d)
            if d["host"]:
                self.zen_dst[d["host"]].append(d)
            if d["dev"]:
                self.zen_dev[d["dev"]].append(d)
        self.det = defaultdict(list)
        for r in c.execute("SELECT * FROM detectie WHERE laatst>=? AND status='open'", (self.ts - 7 * 86400,)):
            self.det[r["dev"]].append(dict(r))
        self.scans = defaultdict(list)
        for r in c.execute("SELECT ts, tekst, data FROM gebeurtenis WHERE soort='scan_intern' AND ts>=?", (t30,)):
            try:
                src = json.loads(r["data"] or "{}").get("src")
            except Exception:
                src = None
            if src:
                self.scans[src].append(dict(r))
        self.paren = defaultdict(list)
        for r in c.execute("SELECT * FROM paar WHERE status='nieuw' AND eerst>=?", (t30,)):
            self.paren[r["src"]].append(dict(r))
        self.fwblok = defaultdict(lambda: {"n": 0, "dst": set(), "poorten": set(), "laatst": 0})
        for r in c.execute("SELECT src, dst, dport, n, laatst FROM fw_log WHERE actie='block' AND uur>=?", (self.ts - 7 * 86400,)):
            if kern.privaat(r["src"] or "") and kern.privaat(r["dst"] or "") and (r["dport"] or 0) not in RUIS_POORT \
                    and not (r["dst"] or "").endswith(".255"):
                x = self.fwblok[r["src"]]
                x["n"] += r["n"] or 0
                x["dst"].add(r["dst"])
                x["poorten"].add(r["dport"])
                x["laatst"] = max(x["laatst"], r["laatst"] or 0)
        self.labels = {r["sleutel"]: dict(r) for r in c.execute("SELECT * FROM label")}
        # Maltrail (14 dagen): per eigen toestel (als bron), per extern adres en per trail (domein/IP)
        self.mt_dev, self.mt_ip, self.mt_trail = defaultdict(list), defaultdict(list), defaultdict(list)
        for r in c.execute("SELECT src, dst, dport, proto, ttype, trail, info, ref, SUM(n) AS n, MIN(eerst) AS eerst, MAX(laatst) AS laatst, "
                           "MAX(f2b) AS f2b FROM mt_event WHERE laatst>=? GROUP BY src, dst, trail", (self.ts - 14 * 86400,)):
            d = dict(r)
            if kern.privaat(d["src"] or ""):
                self.mt_dev[d["src"]].append(d)
                if kern.publiek(d["dst"] or ""):
                    self.mt_ip[d["dst"]].append(d)
            elif kern.privaat(d["dst"] or ""):
                self.mt_ip[d["src"]].append(d)
            if d["trail"]:
                self.mt_trail[d["trail"].lower()].append(d)
        self.bron_ok = {k: bool((kern.mget(c, "bron:" + k) or {}).get("ok")) for k in ("dns", "fwlog", "crowdsec", "zen", "maltrail")}
        self.feeds_ok = feeds.aantal() > 0
        self.urlhaus = feeds.domeinen()
        self.zen_ok = bool(self.zen_dst) or self.bron_ok.get("zen")
        self._dom, self._vol = {}, {}

    # ------------------------------------------------ hulp
    def eigen(self, ip):
        if ip in self.eigen_ips:
            return self.eigen_ips[ip]
        a = kern.ip_obj(ip)
        for net, label in self.eigen_nets:
            if a is not None and a.version == net.version and a in net:
                return label
        return None

    def naam(self, ip):
        return kern.toon(ip, self.app)

    def is_server(self, dev):
        d = self.app.get(dev) or {}
        t = f"{d.get('naam', '')} {d.get('alias', '')} {d.get('vendor', '')} {d.get('intf', '')}".lower()
        return bool(re.search(r"\b(srv|server|servers|nas|proxmox|pve|plex|web|rustdesk|homeassistant|lokaleai)\b", t))

    def dom_info(self, dom):
        if dom not in self._dom:
            r = self.c.execute("SELECT * FROM dns_dom WHERE dom=?", (dom,)).fetchone()
            self._dom[dom] = dict(r) if r else None
        return self._dom[dom]

    # ------------------------------------------------ extern IP
    def extern(self, ip, claim):
        B = []
        lbl = self.eigen(ip)
        if lbl:
            return [tegen("eigen", 5.0, f"{ip} is eigen infrastructuur ({lbl})", ref=f"eigen:{ip}")]
        lijsten = feeds.zoek(ip)
        lref = f"lijst:{ip}"                     # "staat op een lijst" is één feit, op hoeveel lijsten van dezelfde familie ook
        v4 = [t for t in _v4_ip(ip) if t["bron"] not in lijsten]
        for t in v4:
            w = {"c2": 3.0, "malware": 2.5, "phishing": 2.0, "crimineel": 1.5, "gecompromitteerd": 1.2}.get(t["cat"], 0.8)
            B.append(plus(t["fam"], w, f"{ip} staat op {t['label']} ({t['cat_label']})", hard=t["cat"] in ("c2", "malware"), ref=lref))
        for n in lijsten:
            if n in ("feodo", "threatfox", "urlhaus"):
                B.append(plus("abusech", 3.0, f"{ip} staat op {feeds.label([n])}", hard=True, ref=lref))
            elif n in ("drop", "edrop"):
                B.append(plus("spamhaus", 1.5, f"{ip} ligt in een Spamhaus DROP-netwerk (gekaapt/crimineel)", ref=lref))
            elif n == "et":
                B.append(plus("et", 1.2, f"{ip} staat op de Emerging Threats-lijst (gecompromitteerd)", ref=lref))
            else:
                B.append(plus("lijst", 0.8, f"{ip} staat op {feeds.label([n])}", ref=lref))
        if not lijsten and not v4 and self.feeds_ok:
            B.append(niets("abusech", f"{ip} niet op abuse.ch, Spamhaus of ET", ref=lref))
        if ip in self.zelf:
            B.append(info("zelf", self.zelf[ip] + " — telt niet als bewijs (cirkelredenering)", ref=f"zelf:{ip}"))
        for a in self.cs.get(ip, [])[:6]:
            delen = (a.get("beslissing") or "").split(":")
            soort = delen[1] if len(delen) > 1 else "lokaal"
            sc = a["scenario"] or "?"
            if a["eigen"] or soort == "eigen":
                continue
            if soort == "lijst":
                B.append(plus("crowdsec_lijst", 1.0, f"{ip} op een CrowdSec-communitylijst ({sc})", ref=f"cs:{ip}:lijst"))
            elif soort == "handmatig":
                B.append(info("crowdsec_lijst", f"{ip} handmatig gebannen in CrowdSec ({sc})", ref=f"cs:{ip}:handmatig"))
            else:
                # hetzelfde scenario opnieuw is geen nieuw bewijs; een ánder scenario wel (+25 %)
                B.append(plus("crowdsec_lokaal", 2.0 if claim in ("scan_extern", "inbraak") else 1.2,
                              f"CrowdSec zag zelf {sc} van {ip} ({kern.tijdstip(a['ts'])})", ts=a["ts"], ref=f"cs:{ip}:{sc}"))
        cti = self.cti.get(ip)
        if cti:
            rep = str(cti.get("reputation") or "").lower()
            gedrag_ = ", ".join(str(b.get("label") or b.get("name")) for b in (cti.get("behaviors") or [])[:3] if isinstance(b, dict))
            if rep in ("malicious",):
                B.append(plus("cti", 1.5, f"CrowdSec CTI: kwaadaardig{(' (' + gedrag_ + ')') if gedrag_ else ''}", ref=f"cti:{ip}"))
            elif rep in ("suspicious",):
                B.append(plus("cti", 0.8, f"CrowdSec CTI: verdacht{(' (' + gedrag_ + ')') if gedrag_ else ''}", ref=f"cti:{ip}"))
            elif rep in ("benign", "safe", "known"):
                B.append(tegen("cti", 1.2, f"CrowdSec CTI: {rep} (gekende, onschuldige dienst)", ref=f"cti:{ip}"))
        zr = self.zen_dst.get(ip, [])
        dz = [z for z in zr if z.get("dreiging")]
        if dz:
            z = dz[0]
            B.append(plus("zenarmor", 2.5, f"Zenarmor: {z.get('cat') or z.get('soort')} ({z.get('host') or ip})"
                          + (" — geblokkeerd" if z.get("blok") else ""), ts=z.get("laatst"), hard=True, ref=f"zen:{ip}"))
        elif any(z["soort"] == "beacon" for z in zr):
            z = next(z for z in zr if z["soort"] == "beacon")
            B.append(plus("zenarmor", 1.0, f"Zenarmor zag regelmatige verbindingen naar {ip}" + (f" ({z['app']})" if z.get("app") else ""),
                          ref=f"zen:{ip}:beacon"))
        elif self.zen_ok and claim in COMPROMIS:
            B.append(niets("zenarmor", f"geen Zenarmor-alarm voor {ip}", ref=f"zen:{ip}"))
        mt = self.mt_ip.get(ip)
        if mt:
            (w, soort, hard), e = max(((mt_gewicht(e), e) for e in mt), key=lambda x: x[0][0])
            if claim == "inbraak":
                B.append(info("maltrail", f"Maltrail: '{e['trail']}' ({e['info']}) — reputatie zegt niets over of het binnenkwam", ref=mt_ref(e)))
            else:
                B.append(mt_bewijs(e, self.naam(e["src"]), min(w, 0.5) if claim == "scan_extern" else None))
        a = geo.asn(ip)
        if a and a[0] in GROTE_AS and claim in ("c2", "beacon", "blocklist"):
            B.append(tegen("asn", 0.8, f"{ip} hoort bij {GROTE_AS[a[0]]} (AS{a[0]}): grote, gekende dienst", ref=f"asn:{ip}"))
        if claim == "inbraak":
            B.extend(self.inkomend_bewijs(ip))
        for h in self.hyp.get(ip, [])[:1]:
            B.extend(self._hyp(h))
        return B

    def inkomend(self, ip):
        """Wat ging er werkelijk over inkomende verbindingen van `ip` (alle port-forwards samen)? (metingen, bytes terug, bytes binnen)"""
        r = self.c.execute("SELECT SUM(n) AS n, SUM(up) AS up, SUM(down) AS down, MAX(laatst) AS laatst FROM contact WHERE ip=? AND richting='in'",
                           (ip,)).fetchone()
        return (r["n"] or 0, r["up"] or 0, r["down"] or 0, r["laatst"]) if r and r["n"] else (0, 0, 0, None)

    def inkomend_bewijs(self, ip):
        """Een lijst-IP dat één keer een open poort aanraakt is achtergrondruis; megabytes terug naar dat adres of een sessie
        die blijft openstaan is een echte toegang."""
        n, up, down, laatst = self.inkomend(ip)
        if not n:
            return []
        ref = f"sessie:{ip}"
        if up >= 5e6:
            return [plus("sessie", 2.0, f"{kern.fmt_bytes(up)} teruggestuurd naar {ip} ({n} meting(en)): er werd echt iets opgehaald", ts=laatst, ref=ref)]
        if n >= 6 or up >= 5e5:
            return [plus("sessie", 1.0, f"de sessie van {ip} bleef {n} metingen open ({kern.fmt_bytes(up)} teruggestuurd)", ts=laatst, ref=ref)]
        if up < 1e5 and n <= 2:
            return [tegen("sessie", 1.5, f"slechts {n} korte verbinding(en) van {ip}, {kern.fmt_bytes(up + down)} in totaal: aanraking door een scanner, "
                                     "geen sessie", ts=laatst, ref=ref)]
        return []

    # ------------------------------------------------ P2P-toestellen: hoe goed verklaart P2P een contact met een zwaar lijst-IP?
    def volume(self, dev, ip):
        """(metingen, bytes op, bytes neer) van `dev` naar `ip` (uitgaand)."""
        k = (dev, ip)
        if k not in self._vol:
            r = self.c.execute("SELECT SUM(n) AS n, SUM(up) AS up, SUM(down) AS down FROM contact WHERE dev=? AND ip=? AND richting='uit'",
                               (dev, ip)).fetchone()
            self._vol[k] = (r["n"] or 0, r["up"] or 0, r["down"] or 0) if r and r["n"] else (0, 0, 0)
        return self._vol[k]

    def p2p_nuance(self, dev, x):
        """Eén contact (rij uit dreiging_contact) van een P2P-toestel met een Feodo/ThreatFox-adres. Geeft (delta, uitleg):
        delta < 0 = past bij C2 (typische C2-poort, veel korte contacten met weinig data), delta > 0 = past bij P2P (P2P-poort,
        veel data uitgewisseld zoals bij een peer)."""
        delta, why = 0, []
        poort = int(x.get("poort") or 0)
        if poort in C2_POORT:
            delta -= 1
            why.append(f"poort {poort} is typisch voor C2, niet voor P2P")
        elif poort in P2P_POORT:
            delta += 1
            why.append(f"poort {poort} is een P2P-poort")
        n, up, down = self.volume(dev, x.get("ip"))
        n = n or int(x.get("n") or 0)
        if up + down >= P2P_VOLUME:
            delta += 1
            why.append(f"{kern.fmt_bytes(up + down)} uitgewisseld, zoals met een peer")
        elif n >= 6 and up + down < BAKEN_VOLUME:
            delta -= 1
            why.append(f"{n}× kort contact met weinig data ({kern.fmt_bytes(up + down)}), zoals een baken")
        return delta, "; ".join(why)

    def p2p_tegen(self, dev, claim):
        """De P2P-tegenstem voor een toestel (één feit per toestel: ref p2p:<dev>), of None. Voor C2/malware/baken met contact naar
        Feodo/ThreatFox-adressen weegt hij minder als een contact niet op P2P lijkt (het verdachtste contact beslist), meer als alles
        op P2P lijkt."""
        if dev not in self.p2p or claim not in P2P_CLAIMS:
            return None
        naam, w, delta, why = self.naam(dev), 2.0, 0, ""
        if claim in ("c2", "malware", "beacon"):
            zwaar = [x for x in self.dreig_dev.get(dev, []) if x["richting"] == "uit" and feeds.zwaar((x["lijst"] or "").split(","))]
            if zwaar:
                delta, why = min((self.p2p_nuance(dev, x) for x in zwaar), key=lambda t: t[0])
                w = max(1.0, min(3.0, 2.0 + 0.5 * delta))
        if delta < 0:
            tekst = f"{naam} is een gemeten P2P/BitTorrent-toestel, maar {why}: P2P verklaart dit maar half"
        elif delta > 0:
            tekst = f"{naam} is een gemeten P2P/BitTorrent-toestel en {why}: contact met lijst-IP's als peer is normaal"
        else:
            tekst = f"{naam} is een gemeten P2P/BitTorrent-toestel: contact met lijst-IP's als peer is normaal"
        return tegen("p2p", w, tekst, ref=f"p2p:{dev}")

    # ------------------------------------------------ intern toestel
    def toestel(self, dev, claim):
        B = []
        grp = groep(claim)
        p2p = self.p2p_tegen(dev, claim)
        if p2p:
            B.append(p2p)
        elif claim == "blocklist" and kern.privaat(dev):
            B.append(info("p2p", f"{self.naam(dev)} doet geen P2P (gemeten)", ref=f"p2p:{dev}"))
        r = self.risico.get(dev)
        if r and claim in COMPROMIS | {"exfiltratie"}:
            g = r.get("gedrag") or 0
            if g >= 7:
                B.append(plus("gedrag", 1.2, f"gedrag sterk afwijkend ({kern.getal(g, 1)}/10: {kern.clip((r.get('gedrag_tekst') or '').split(';')[0], 80)})",
                              ref=f"gedrag:{dev}"))
            elif g >= 5:
                B.append(plus("gedrag", 0.6, f"gedrag afwijkend ({kern.getal(g, 1)}/10)", ref=f"gedrag:{dev}"))
            elif g < 2:
                B.append(niets("gedrag", "gedrag zoals gewoonlijk", 0.4, ref=f"gedrag:{dev}"))
        # zware lijsten (C2/malware) en het recentste contact eerst: er tellen er hooguit drie mee
        uit = sorted((x for x in self.dreig_dev.get(dev, []) if x["richting"] == "uit"),
                     key=lambda x: (not feeds.zwaar((x["lijst"] or "").split(",")), -(x["laatst"] or 0)))
        for x in uit[:3]:
            lijsten = (x["lijst"] or "").split(",")
            # een poging zonder antwoord (geen bytes terug, minder dan 1 kB weg) is geen verbinding: weegt veel minder en is nooit hard
            _, up, down = self.volume(dev, x["ip"])
            stil = down == 0 and up < 1024
            extra = f", zonder antwoord ({up} B)" if stil else ""
            # hetzelfde feit als extern(x['ip']) en het incident-signaal: ref lijst:<ip>
            if feeds.zwaar(lijsten):
                B.append(plus("abusech", 1.0 if stil else 3.0, f"maakte zelf verbinding met {x['ip']}:{x['poort']} ({feeds.label(lijsten)}, "
                              f"{kern.tijdstip(x['laatst'])}{extra})", ts=x["laatst"], hard=not stil, ref=f"lijst:{x['ip']}"))
            elif claim != "blocklist" and (x["laatst"] or 0) < self.ts - REP_DAGEN * 86400:
                B.append(info("lijst", f"oud contact met {x['ip']} ({feeds.label(lijsten)}, {kern.tijdstip(x['laatst'])}): telt niet als bewijs",
                              ref=f"lijst:{x['ip']}"))
            else:
                fam = "spamhaus" if any(n in ("drop", "edrop") for n in lijsten) else "et" if "et" in lijsten else "lijst"
                B.append(plus(fam, 0.4 if stil else 1.2, f"maakte zelf verbinding met {x['ip']}:{x['poort']} ({feeds.label(lijsten)}{extra})",
                              ts=x["laatst"], ref=f"lijst:{x['ip']}"))
        mt = self.mt_dev.get(dev)
        if mt and claim in COMPROMIS | {"exfiltratie"}:
            gewogen = sorted(((mt_gewicht(e), e) for e in mt), key=lambda x: -x[0][0])
            if dev in self.p2p:
                # peers van een P2P-toestel staan vaak op reputatielijsten: alleen malware-/heuristiek-trails tellen
                rep = [e for (w, soort, hard), e in gewogen if soort in ("reputatie", "melding")]
                gewogen = [x for x in gewogen if x[0][1] not in ("reputatie", "melding")]
                if rep:
                    B.append(info("maltrail", f"Maltrail: {len(rep)} reputatie-melding(en) bij peers van dit P2P-toestel — tellen niet als bewijs",
                                  ref=f"mt:{dev}:rep"))
            for (w, soort, hard), e in gewogen[:2]:
                B.append(mt_bewijs(e, self.naam(dev), round(w, 2)))
            mt_direct = bool(gewogen)
        else:
            mt_direct = False
        if not mt and self.bron_ok.get("maltrail") and claim in ("c2", "malware", "download"):
            B.append(niets("maltrail", f"geen Maltrail-melding voor {self.naam(dev)} (14 dagen)", 0.2, ref=f"mt:{dev}"))
        kand = [d for d in self.det.get(dev, []) if DET_FAM.get(d["soort"], ("pf", 1.0))[1] > 0]   # gewicht 0 (bv. de bewaking) neemt
        for d in sorted(kand, key=lambda d: -(d["ernst"] or 0) * (d["vertrouwen"] or 0))[:4]:          # geen van de vier plaatsen in
            if mt_direct and str(d["soort"]).startswith("mt_"):
                continue                                       # dezelfde Maltrail-melding staat er al rechtstreeks in
            fam, w = DET_FAM.get(d["soort"], ("pf", 1.0))
            if grp == "intern" and d["soort"] not in ("lateraal_fw", "scan_intern", "valstrik"):
                w *= 0.6
            B.append(plus(fam, w, d["titel"], ts=d["laatst"], hard=w >= 2.5, ref=det_ref(d)))
        sc = self.scans.get(dev)
        if sc:
            B.append(plus("pf", 2.0 if grp == "intern" else 1.0, f"interne scan gemeten ({len(sc)}×, laatst {kern.tijdstip(sc[0]['ts'])})", ts=sc[0]["ts"],
                          ref=f"scan:{dev}"))
        pr = [p for p in self.paren.get(dev, []) if (p["poort"] or 0) in GEVOELIG]
        if pr:
            p = pr[0]
            B.append(plus("pf", 1.5 if grp == "intern" else 0.6, f"nieuwe verbinding naar {self.naam(p['dst'])}:{p['poort']} ({len(pr)} gevoelige poort(en))",
                          ts=p["eerst"], ref=f"paar:{dev}:{p['dst']}:{p['poort']}"))
        fb = self.fwblok.get(dev)
        if fb and (len(fb["dst"]) >= 3 or fb["n"] >= 10):
            B.append(plus("fwlog", 1.5 if grp == "intern" else 0.6,
                          f"{fb['n']} geblokkeerde pogingen naar {len(fb['dst'])} interne adressen (poorten {', '.join(str(p) for p in sorted(fb['poorten'])[:5])})",
                          ts=fb["laatst"], ref=f"fwblok:{dev}"))
        if dev in self.quar:
            B.append(info("label", "staat in quarantaine", ref=f"quar:{dev}"))
        for n in self.normaal:
            if dev and noemt_adres(f"{n.get('ent') or ''} {n.get('sleutel') or ''}", dev):
                B.append(tegen("normaal", 3.0, f"door jou als normaal gemarkeerd: {kern.clip(n.get('titel') or n.get('reden') or '', 90)}",
                               ref=f"normaal:{dev}"))
                break
        for h in self.hyp.get(dev, [])[:1]:
            B.extend(self._hyp(h))
        vr = self.labels.get(f"vrij:{dev}")
        if vr:
            B.append(info("label", f"door jou vrijgegeven uit een blokkade ({kern.tijdstip(vr['ts'])})", ref=f"vrij:{dev}"))
        lb = self.labels.get(f"dev:{dev}")
        if lb:
            # bewust zonder ref: jouw label op het toestel, het item of het incident is één beslissing en draagt overal dezelfde
            # tekst, dus het valt (zoals vroeger) op de tekst samen
            B.append(tegen("label", 3.0, "door jou als vals alarm gemarkeerd") if lb["label"] == "vals" else plus("label", 2.0, "door jou als terecht gemarkeerd"))
        return B

    def _hyp(self, h):
        st = (h.get("status") or "").lower()
        notes = h.get("notes") or ""
        m = re.findall(r"(onschuldig|kwaadaardig|verdacht)\s*(\d{1,3})\s*%", notes, re.I)
        oordeel_, pct = (m[-1][0].lower(), int(m[-1][1])) if m else (None, None)
        ref = f"hyp:{h.get('key') or h.get('titel') or ''}"
        if st in ("afgewezen",) or oordeel_ == "onschuldig":
            return [tegen("onderzoek", 0.8, f"AI-onderzoek: onschuldig{f' ({pct} %)' if pct else ''} — {kern.clip(h.get('titel'), 60)}", ref=ref)]
        if st in ("bevestigd", "kwaadaardig") or oordeel_ == "kwaadaardig":
            return [plus("onderzoek", 0.8, f"AI-onderzoek: kwaadaardig{f' ({pct} %)' if pct else ''}", ref=ref)]
        return []

    # ------------------------------------------------ domein
    def domein(self, dom, claim):
        B = []
        dom = dom.lower().rstrip(".")
        if dom in self.eigen_dom or any(dom.endswith("." + d) for d in self.eigen_dom):
            return [tegen("eigen", 5.0, f"{dom} is eigen infrastructuur", ref=f"eigen:{dom}")]
        lref = f"lijst:{dom}"
        op_urlhaus = dom in self.urlhaus or basis(dom) in self.urlhaus
        if op_urlhaus:
            B.append(plus("abusech", 3.0, f"{dom} staat op URLhaus (malware-verspreiding)", hard=True, ref=lref))
        for t in _v4_dom(dom):
            if t["cat"] == "phishing":
                B.append(plus("phishlijst", 2.5 if t["bron"] == "openphish" else 2.0, f"{dom} staat op {t['label']}", hard=t["bron"] == "openphish",
                              ref=lref))
            elif t["cat"] in ("c2", "malware") and not (op_urlhaus and t["bron"] == "urlhaus"):
                B.append(plus("abusech", 3.0, f"{dom} staat op {t['label']} ({t['cat_label']})", hard=True, ref=lref))
        zr = [z for z in self.zen_dst.get(dom, []) if z.get("dreiging")]
        if zr:
            B.append(plus("zenarmor", 2.5, f"Zenarmor: {zr[0].get('cat') or 'dreiging'} ({dom})", hard=True, ref=f"zen:{dom}"))
        mt = self.mt_trail.get(dom) or self.mt_trail.get(basis(dom))
        if mt:
            (w, soort, hard), e = max(((mt_gewicht(e), e) for e in mt), key=lambda x: x[0][0])
            B.append(mt_bewijs(e, self.naam(e["src"])))
        di = self.dom_info(dom)
        if di:
            if (di.get("ndevs") or 0) >= 3 and (di.get("dagen") or 0) >= 7:
                B.append(tegen("dns", 0.8, f"{dom}: algemeen gebruikt in je netwerk ({di['ndevs']} toestellen, {di['dagen']} dagen)", ref=f"dns:{dom}"))
            elif (di.get("eerst") or 0) >= self.ts - 86400 and (di.get("ndevs") or 0) <= 1:
                B.append(plus("dns", 0.4, f"{dom}: voor het eerst gezien {kern.tijdstip(di['eerst'])}", ref=f"dns:{dom}:nieuw"))
        return B

    # ------------------------------------------------ kennisbank
    def kennis(self, tekst, claim):
        regels = kennis.match(tekst or "", max_n=4, c=self.c)
        B = []
        for r in regels:
            if r.get("ernst_max") in ("laag", "midden") and groep(claim) in DREIGING:
                B.append(tegen("kennis", 1.5 if r["ernst_max"] == "laag" else 0.8, f"vakkennis: {r['titel']} (hooguit {r['ernst_max']})",
                               ref=f"kennis:{r.get('id') or r['titel']}"))
        return B


GEVOELIG = {21, 22, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8006, 9200, 11211, 27017}
# ontdekking en achtergrondruis (SSDP, mDNS, NetBIOS, LLMNR, WS-Discovery, DHCP, NTP …): tegengehouden pogingen hierheen zijn geen verkenning
RUIS_POORT = {1900, 5353, 137, 138, 5355, 3702, 67, 68, 123, 0, 7680, 1124}
DET_FAM = {"dga": ("dns", 2.5), "tunnel": ("dns", 2.5), "beacon_dns": ("dns", 1.2), "nx_golf": ("dns", 1.0), "urlhaus_dns": ("abusech", 3.0),
           "smtp": ("pf", 2.0), "scan_uit": ("pf", 2.5), "exfiltratie": ("pf", 1.6), "lateraal_fw": ("fwlog", 1.5), "beacon_pf": ("pf", 1.0),
           "zen_dreiging": ("zenarmor", 2.5), "nieuwe_app": ("pf", 0.5), "cs_intern": ("crowdsec_lokaal", 2.0), "tor": ("pf", 1.0),
           "mt_malware": ("maltrail", 2.5), "mt_verdacht": ("maltrail", 0.8),
           # v4 (ext39): lijsttreffers wegen mee; beleid/blootstelling (lek, kwetsbaarheid, onversleuteld …) is geen bewijs van compromis
           "phishing_dns": ("phishlijst", 1.5), "merk_phish": ("merk", 0.8), "lookalike_dns": ("merk", 0.8), "c2_dns": ("abusech", 2.5),
           "c2_ip": ("abusech", 2.5), "malware_dns": ("abusech", 1.5), "arp_spoof": ("arp", 2.0), "ip_spoof": ("fwlog", 0.8),
           "exploit_poging": ("crowdsec_lokaal", 0.0), "kwetsbaar_wan": ("shodan", 0.0), "kwetsbaar_fw": ("audit", 0.0), "kev_merk": ("kev", 0.0),
           "datalek": ("hibp", 0.0), "onversleuteld": ("pf", 0.0), "mail_spoof": ("dnspub", 0.0), "lookalike": ("dnspub", 0.0)}

# detecties waarvan de kern een lijsttreffer of een meting is die toestel()/extern()/domein() ook rechtstreeks inbrengen: zelfde ref,
# zodat "C2-IP op ThreatFox" niet één keer als detectie en nog eens als lijstvermelding telt
DET_REF = {"c2_ip": "lijst", "c2_dns": "lijst", "malware_dns": "lijst", "urlhaus_dns": "lijst", "phishing_dns": "lijst", "zen_dreiging": "zen"}


def det_ref(d):
    """Ref van een detectie (rij uit `detectie` of het dict uit patroon.Detector.maak)."""
    soort, doel = str(d.get("soort") or ""), str(d.get("doel") or "")
    if soort in DET_REF and doel:
        return f"{DET_REF[soort]}:{doel.lower() if not kern.is_ip(doel) else doel}"
    if soort == "lateraal_fw" and d.get("dev"):
        return f"fwblok:{d['dev']}"
    sleutel = d.get("sleutel") or f"{soort}:{d.get('dev') or ''}:{doel}"
    return f"det:{sleutel}"


# welke bewijsfamilies een claim uit de AI-tekst kunnen dragen (hard bewijs draagt elke claim). Een reputatielijst (Spamhaus, ET), afwijkend
# gedrag of een upload zegt niets over malware of C2 en staat er daarom niet in.
DRAAGT = {"c2": {"abusech", "maltrail", "zenarmor", "cti"}, "malware": {"abusech", "maltrail", "zenarmor", "av"},
          "phishing": {"phishlijst", "merk", "abusech", "maltrail", "zenarmor", "cti"}, "exfiltratie": set(),
          "lateraal": {"fwlog", "valstrik", "arp"}, "scan_intern": {"fwlog", "valstrik", "crowdsec_lokaal"}}
DRAAGT_DET = {"c2": ("dga", "tunnel", "nx_golf", "beacon", "tor"), "malware": ("dga", "tunnel", "nx_golf", "smtp", "scan_uit"),
              "phishing": (), "exfiltratie": ("exfiltratie", "tunnel"), "lateraal": (), "scan_intern": ()}


def gestaafd(claim, B):
    """Is er eigen bewijs dat bij deze claim past, los van wat de AI schreef?"""
    for b in B or []:
        if b.get("teken") != "+" or b.get("fam") in NIET_ONAFH:
            continue
        if b.get("hard") or (b["fam"] in DRAAGT.get(claim, ()) and (b.get("w") or 0) >= 0.8):
            return True
        ref = str(b.get("ref") or "")
        if ref.startswith("det:") and ref[4:].startswith(DRAAGT_DET.get(claim, ())):
            return True
        if claim in ("lateraal", "scan_intern") and ref.startswith(("scan:", "paar:", "fwblok:")):
            return True
    return False


# P2P-nuance (v5 fase 0): poorten waarop Feodo/ThreatFox-C2's typisch luisteren (Emotet, TrickBot, QakBot, Dridex, Bazar …)
# tegenover de klassieke BitTorrent/eMule-poorten; volumes: een peer wisselt megabytes, een baken weinig maar vaak
C2_POORT = {80, 443, 447, 449, 465, 691, 993, 995, 2078, 2222, 3389, 4143, 7080, 8080, 8443}
P2P_POORT = set(range(6881, 6890)) | {6969, 51413, 1337, 4662, 4672}
P2P_VOLUME = 20e6
BAKEN_VOLUME = 1e6
P2P_CLAIMS = {"blocklist", "c2", "beacon", "scan_extern", "malware", "scan_uit"}

_MULTI = {"co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp", "or.jp",
          "com.br", "com.cn", "net.cn", "com.tr", "co.za", "com.mx", "com.ar", "co.in", "co.kr", "com.tw", "com.hk", "com.sg", "com.my",
          "co.il", "com.ua", "com.pl", "co.id", "com.vn", "com.ph", "com.sa", "com.eg", "com.co", "com.pe", "github.io", "herokuapp.com",
          "blogspot.com", "appspot.com", "azurewebsites.net", "cloudapp.net", "firebaseapp.com", "web.app", "pages.dev", "workers.dev",
          "ngrok.io", "ngrok-free.app", "duckdns.org", "no-ip.com", "ddns.net", "dyndns.org"}


def basis(dom):
    """Geregistreerd domein: laatste twee labels (drie bij bv. co.uk of github.io)."""
    d = (dom or "").lower().rstrip(".")
    delen = d.split(".")
    if len(delen) <= 2:
        return d
    if ".".join(delen[-2:]) in _MULTI:
        return ".".join(delen[-3:])
    return ".".join(delen[-2:])


# ================================================================ ext42/ext43: bijsturing en extern bewijs
# Families voor nieuwe, echte waarnemingen (packet capture, Insight/netflow, VPN-sessies, OPNsense-toestand, DNS-omzeiling,
# TLS-vingerafdruk, servicebanner, reverse DNS) en de inspecteur (fase 4). AI-uitspraken zijn nooit bewijs.
FAM.update({"pcap": "packet capture", "netflow": "Insight/netflow", "vpn": "VPN-sessies", "opn": "OPNsense-toestand",
            "doh": "DNS-omzeiling (DoH/DoT)", "ja3": "TLS-vingerafdruk (JA3)", "banner": "servicebanner", "rdns": "reverse DNS",
            "host": "hostinspectie"})
NIET_ONAFH.add("rdns")
# ext45: switch/AP (Easy Smart-webinterface, Omada Open API) — echte metingen van de fysieke laag
FAM["netwerk"] = "switch/AP (fysieke laag)"
DET_FAM.update({"net_nieuw_draadloos": ("netwerk", 1.5), "net_rol": ("netwerk", 1.5), "net_ap_weg": ("netwerk", 2.5), "net_ap_herstart": ("netwerk", 1.0),
                "net_rogue": ("netwerk", 2.5), "net_poort_onbekend": ("netwerk", 1.2), "net_poort_weg": ("netwerk", 2.0),
                "net_poort_fouten": ("netwerk", 1.5), "net_poe_weg": ("netwerk", 2.0), "net_poe_budget": ("netwerk", 1.5), "net_lus": ("netwerk", 2.0),
                "net_vlan": ("netwerk", 1.5), "net_dubbel": ("netwerk", 1.0)})
# ext53: de bewaking (ping, TCP, HTTP, DNS, TLS) — eigen controles van het verslag, één feit per monitor. Gewicht 0 als bewijs bij
# een ander toestel-dossier (C2, malware …): een toestel dat plat ligt, is geen aanwijzing van een aanval. De eigen detectie (claim
# netwerk_storing) weegt haar stukken zelf (kern/bewaking/detect.py).
FAM["bewaking"] = "bewaking (monitors)"
DET_FAM.update({"bw_neer": ("bewaking", 0.0), "bw_traag": ("bewaking", 0.0), "bw_cert": ("bewaking", 0.0), "bw_flap": ("bewaking", 0.0),
                "bw_kwaliteit": ("bewaking", 0.0)})              # ext54: verbinding met pakketverlies of jitter
# ext56: het configuratiebeheer (regels op de bewaarde configuratie van firewall, switches en Omada; familie 'config', zoals de
# configuratiegeschiedenis). Gewicht 0 als bewijs bij een ander toestel-dossier: een geschonden regel is geen aanwijzing van een
# aanval. De eigen detectie (claim netwerk_beleid) weegt haar stuk zelf (kern/configuratie/detect.py).
DET_FAM.update({"cfg_regel": ("config", 0.0)})


def drempel_hoog():
    return kern.EF("V3_HOOG_PRIO", 5.6)


def drempel_midden():
    return kern.EF("V3_MIDDEN_PRIO", 2.5)


def extra_voor_blokkade():
    """Extern bewijs (analist, packet capture) telt standaard NIET mee in het blokkade-advies: de AI mag nooit (onrechtstreeks) blokkeren."""
    return kern.aan("V5_BEWIJS_EXTRA_BLOKKADE", False)


def _past(stuk, claim):
    cl = stuk.get("_claims") or []
    if not cl:
        return True
    grp = CLAIMS.get(claim, CLAIMS["ruis"])[3]
    return claim in cl or grp in cl


_Bron_init = Bron.__init__


def _bron_init(self, c, c1=None, ts=None, extra=True):
    try:
        from kern import bijsturing as _bs
        _bs.pas_bewijs_toe(sys.modules[__name__])
    except Exception:
        pass
    _Bron_init(self, c, c1, ts)
    self.extra = {}
    if extra and kern.aan("V5_BEWIJS_EXTRA", True):
        try:
            from kern import bewijs_extra
            self.extra = bewijs_extra.laad(c, self.ts)
        except Exception:
            self.extra = {}


Bron.__init__ = _bron_init


def _met_extra(naam, soort):
    orig = getattr(Bron, naam)

    def f(self, x, claim):
        B = orig(self, x, claim)
        ex = (getattr(self, "extra", None) or {}).get((soort, x))
        if ex and not (len(B) == 1 and B[0].get("fam") == "eigen" and B[0].get("teken") == "-"):
            B = list(B) + [{k: v for k, v in s.items() if k != "_claims"} for s in ex if _past(s, claim)]
        return B
    f.__name__, f.__qualname__, f.__wrapped__, f.__doc__ = naam, f"Bron.{naam}", orig, orig.__doc__
    setattr(Bron, naam, f)


for _n, _s in (("extern", "ip"), ("toestel", "dev"), ("domein", "dom")):
    _met_extra(_n, _s)

try:
    from kern import bijsturing as _bs
    _bs.pas_bewijs_toe(sys.modules[__name__])
except Exception:
    pass
