# v3/oordeel.py — ⚖️ oordeel per v1-item: welke claim doet het item (en wat maakt de AI ervan), welk onafhankelijk bewijs
#  is er, en dus: ernst (als het klopt), vertrouwen (dat het klopt), bewijsgraad en de v1-ernst die daarbij past.
#  In de AI-run (vóór de samenvatting) wordt dat teruggeschreven in verslag2.db: de ernst wordt begrensd door het bewijs
#  en achteraan de uitleg komt één regel "🎯 Ernst 9/10 · Vertrouwen 2/10 … Gebaseerd op: ✓ … ✗ … ○ …".
#  Idempotent: een vorige 🎯-regel (en ↳/⟶-regels van de oorzaken) worden eerst weggehaald.
import re, json

from v2 import kern, kennis
from . import bewijs

BENIGN_RE = re.compile(r"\b(onschuldig\w*|normaal (gedrag|verkeer)|normale? p2p|geen (enkele )?aanwijzing\w*|geen (echte |actieve )?dreiging|"
                       r"niet kwaadaardig|legitie?m\w*|geen aanval|geen beveiligingsprobleem|geen probleem|waarschijnlijk onschuldig|"
                       r"is normaal|consistent met (de )?(patroon van )?onschuldig|afgekeurd als onschuldig|geen netwerkbeveiliging)\b", re.I)
DREIG = [("c2", r"\b(c2|command[- ]and[- ]control|botnet|naar huis bel\w*)\b"),
         ("exfiltratie", r"\b(exfiltr\w*|weggesluisd|datalek|gegevens\W.{0,25}(gestolen|weggestuurd))"),
         ("malware", r"\b(malware|besmet\w*|infectie|geïnfecteerd|trojan\w*|virus|ransomware|kwaadaardige software)\b"),
         ("phishing", r"\bphish\w*"),
         ("lateraal", r"\blaterale? (beweging|verspreiding)|\blateral movement"),
         ("scan_intern", r"\b(interne scan|scant (het )?(interne|eigen) netwerk)"),
         ("aanval", r"\b(actieve aanval|doorgedrongen|binnengedrongen|gecompromitteerd|gehackt|compromis)\b")]
DREIG_POL = re.compile(r"\b(kwaadaardig\w*|malicious|gevaarlijk\w*|verdacht\w*|aanval\w*|dreiging\w*|exploit\w*|isoleer|isoleren)\b", re.I)
NEG_RE = re.compile(r"\b(geen|niet|zonder|nergens)\b[^.;:!?\n]{0,45}", re.I)
MARK_RE = re.compile(r"\n?(🎯 Ernst \d+/10[^\n]*|↳ Gevolg van: [^\n]*|⟶ Oorzaak van [^\n]*)")
SEV = ("laag", "midden", "hoog")


def _zonder_ontkenning(t):
    return NEG_RE.sub(" ", t or "")


def ai_lezing(uitleg):
    """(zwaarste dreigingsclaim die de AI-tekst maakt of None, polariteit 'dreiging'/'onschuldig'/'neutraal')."""
    u = MARK_RE.sub("", uitleg or "")
    schoon = _zonder_ontkenning(u)
    claim = None
    for k, pat in DREIG:
        if re.search(pat, schoon, re.I):
            claim = "c2" if k == "aanval" else k
            break
    benign = bool(BENIGN_RE.search(u))
    dreig = bool(claim) or bool(DREIG_POL.search(schoon))
    if dreig and not benign:
        return claim, "dreiging"
    if benign and not dreig:
        return None, "onschuldig"
    if dreig and benign:
        return claim, "gemengd"
    return None, "neutraal"


def claim_van(item):
    """De claim van het item zelf (uit sleutel/titel/categorie), los van wat de AI erover schreef."""
    k = (item.get("key") or "").lower()
    t = (item.get("titel") or "").lower()
    cat = (item.get("cat") or "").lower()
    if k.startswith("ov:") and ("valstrik" in t or "honeypot" in t):
        return "ruis"                         # ext60: de statusregel "Valstrik: 13 lokaas-adressen actief, 0 … raakten ze aan"
    if k.startswith("lat:"):                  # ext60: geblokkeerde fan-out van binnenuit = een interne scan, geen C2
        return "scan_intern"
    if k.startswith("hp:") or "honeypot" in t or ("valstrik" in t and not re.search(r"\b0 (toestel|apparat|keer)", t)):
        return "valstrik"
    if k.startswith("av:") or re.search(r"\b(virus|clamav)\b", t):
        return "malware"
    if "phish" in k or "phishing" in t:
        return "phishing"
    if k.startswith("tl:in") or ("kwam binnen" in t and "forward" in t):
        return "inbraak"
    if k.startswith("tl:"):
        return "c2" if re.search(r"feodo|threatfox|c2|botnet", t) else "blocklist"
    if k.startswith("cslink:") or ("crowdsec-blocklist" in t and "contacteert" in t):
        return "blocklist"
    if "beacon" in k or "regelmatig verkeer" in t or "heel regelmatig" in t or "regelmatige verbinding" in t:
        return "beacon"
    if k.startswith(("zenalert", "zx:")):
        for cl, pat in DREIG:
            if re.search(pat, t, re.I):
                return "c2" if cl == "aanval" else cl
        return "malware" if "malware" in t else "blocklist"
    if k.startswith(("risico:", "jacht:", "hunt:")) or t.startswith("risico-apparaat"):
        return "blocklist"
    if k.startswith("intblk:") or "wordt geblokkeerd" in t:
        return "scan_intern" if "scan" in t else "ruis"
    if k.startswith(("agg:scans", "agg:bt")) or "externe scans" in t or "achtergrondruis" in t:
        return "scan_extern"
    if k.startswith("cfg:") or (cat == "wijz" and "gewijzigd" in t):
        return "config"
    if k.startswith("vlan:"):
        return "lateraal"
    if "dnsbypass" in k or "eigen dns-server" in t:
        return "dns_omzeil"
    if k.startswith(("dom:", "cert:")) or cat == "domein":
        return "certificaat"
    if k.startswith(("disk:", "tbl:")) or re.search(r"schijf (vol|bijna)|tabel (vol|bijna)", t):
        return "capaciteit"
    if k.startswith(("q:", "ov:")):
        return "ruis"
    if cat in ("services", "gateways") or k.startswith(("svc:", "gw:")):
        if re.search(r"crowdsec|zenarmor|bouncer|sensei", t) and re.search(r"niet actief|draait niet|gestopt|weg|down|uit\b", t):
            return "bescherming"
        return "storing"
    if k.startswith(("sl:", "pve:")) or cat == "diensten":
        return "infra"
    if k.startswith(("log:", "if:")) or cat in ("logs", "opndiensten", "netwerk") or "fouten/drops" in t:
        return "storing"
    if cat == "updates":
        return "update"
    if cat in ("crowdsec", "dreiging", "zenarmor", "onderzoek", "firewall", "gedrag"):
        return "blocklist" if kern.IPRE.search(t) and re.search(r"contact|verkeer|verbind", t) else "ruis"
    return "ruis"


def context(item, feiten, ent, bron):
    t = f"{item.get('titel') or ''}\n{feiten or ''}"
    blok = bool(bewijs.BLOK_RE.search(t)) and not bewijs.DOOR_RE.search(t)
    k = (item.get("key") or "").lower()
    if k.startswith(("intblk:", "agg:")):
        blok = True
    return {"tegengehouden": blok, "binnengelaten": k.startswith("tl:in") or bool(re.search(r"kwam binnen|doorgelaten naar", t, re.I)),
            "meerdere": len(ent["intern"]) >= 2, "server": any(bron.is_server(ip) for ip in ent["intern"][:2])}


def item_bewijs(item, claim, feiten, bron):
    k = (item.get("key") or "").lower()
    t = item.get("titel") or ""
    grp = bewijs.groep(claim)
    B = []
    if k.startswith("hp:"):
        B.append(bewijs.plus("valstrik", 4.0, "valstrik-adres werd geraakt (feit)", hard=True))
    elif k.startswith("av:"):
        B.append(bewijs.plus("av", 4.0, "antivirus vond malware (feit)", hard=True))
    elif k.startswith("tl:in"):
        B.append(bewijs.plus("pf", 0.8, "verbinding van buitenaf via een port-forward (feit)"))
    elif k.startswith("cslink:"):
        B.append(bewijs.plus("crowdsec_lijst", 1.0, "contact met IP's van de CrowdSec-communitylijst (feit)"))
    elif k.startswith("zx:beacon"):
        B.append(bewijs.plus("zenarmor", 1.0, "Zenarmor meet regelmatige verbindingen (feit)"))
    elif k.startswith("jacht:beacon"):
        B.append(bewijs.plus("pf", 0.6, "regelmaat gemeten in het firewall-verkeer (AI-jacht)"))
    elif k.startswith("cfg:"):
        B += config_bewijs(item, bron)
    if grp == "storing" or claim in ("infra", "capaciteit", "certificaat", "update"):
        fam = "syslog" if k.startswith("sl:") or "[" in t[:30] else "proxmox" if k.startswith("pve:") else "meting" if k.startswith(("disk:", "tbl:", "if:")) else "v1"
        B.append(bewijs.plus(fam, 2.0, "gemeld door de bron zelf (" + {"syslog": "syslog van het toestel", "proxmox": "Proxmox-API", "meting": "meting"}.get(fam, "verzamelaar van het verslag") + ")"))
    if claim == "scan_extern":
        B.append(bewijs.plus("v1", 1.5, "geblokkeerde pakketten van buitenaf (feit uit het firewall-log)"))
    if claim == "ruis" and k.startswith("intblk:"):
        B.append(bewijs.plus("v1", 1.0, "de firewall hield dit verkeer tegen (feit)"))
    if claim == "dns_omzeil":
        B.append(bewijs.plus("pf", 1.5, "DNS naar servers buiten de firewall gemeten"))
    if feiten:
        B.append(bewijs.info("v1", "ruwe feiten: " + kern.clip(feiten.replace("\n", " "), 160)))
    return B


def config_bewijs(item, bron):
    if bron.c1 is None:
        return []
    beheerders = {"root", "aiverslag"} | {x.strip().lower() for x in ((kern.E("OPN_API_USER", "") or "") + "," + (kern.E("V3_BEHEERDERS", "") or "")).split(",") if x.strip()}   # ext64: eigen namen in V3_BEHEERDERS
    fs = int(item.get("first_seen") or 0)
    try:
        r = bron.c1.execute("SELECT gebruiker, verdacht, reden FROM cfg_wijz WHERE ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 1",
                            (fs - 7200, fs + 600)).fetchone()
    except Exception:
        r = None
    if not r:
        return []
    wie = (r["gebruiker"] or "").split("@")[0].strip().lower()
    out = []
    if wie in beheerders:
        out.append(bewijs.tegen("config", 2.5, f"wijziging door {r['gebruiker']} (gekende beheerder)"))
    elif wie:
        out.append(bewijs.plus("config", 2.0, f"wijziging door {r['gebruiker']} (geen gekende beheerder)"))
    if r["verdacht"]:
        out.append(bewijs.plus("config", 1.0, f"configuratiegeschiedenis: verdacht ({kern.clip(r['reden'], 60)})"))
    return out


def onderzoek_bewijs(item):
    o = item.get("onderzoek") or ""
    m = re.findall(r"Oordeel:\s*(onschuldig|verdacht|kwaadaardig)\s*\((\d{1,3})\s*%", o, re.I)
    if not m:
        return []
    oordeel_, pct = m[-1][0].lower(), int(m[-1][1])
    if oordeel_ == "onschuldig":
        return [bewijs.tegen("onderzoek", 0.8 * pct / 100, f"AI-onderzoek: onschuldig ({pct} %)")]
    return [bewijs.plus("onderzoek", (0.8 if oordeel_ == "kwaadaardig" else 0.4) * pct / 100, f"AI-onderzoek: {oordeel_} ({pct} %)")]


def _normaal(item, bron):
    k, t = item.get("key") or "", item.get("titel") or ""
    for n in bron.normaal:
        s = (n.get("sleutel") or "").strip()
        if s and (s == k or k.startswith(s.rstrip(":") + ":")):       # hele delen: 'dev:x:10.0.0.1' past niet op 'dev:x:10.0.0.10'
            return bewijs.tegen("normaal", 3.0, f"door jou als normaal gemarkeerd ({kern.clip(n.get('reden') or n.get('titel') or '', 70)})")
        if n.get("titel") and n["titel"] == t:
            return bewijs.tegen("normaal", 3.0, "door jou als normaal gemarkeerd")
    lb = bron.labels.get(f"item:{k}")
    if lb:
        return bewijs.tegen("label", 3.0, "door jou als vals alarm gemarkeerd") if lb["label"] == "vals" else bewijs.plus("label", 2.0, "door jou als terecht gemarkeerd")
    return None


def vorige(c):
    """ext51: het vorige oordeel per key (basis-ernst en uitkomst), voor een stabiele invoer en de hysterese."""
    try:
        return {r["key"]: {"sev_ai": r["sev_ai"], "sev_nieuw": r["sev_nieuw"]}
                for r in c.execute("SELECT key, sev_ai, sev_nieuw FROM oordeel")}
    except Exception:
        return {}


def basis_ernst(sev_item, vorig):
    """ext51: de ernst waarop het oordeel steunt. Staat het item nog op wat dit oordeel er vorige keer zelf terugschreef, dan is
    dat geen nieuw oordeel van de AI of de verzamelaar: dan blijft de vorige basis gelden. Zonder dit wisselde de ernst elke run
    (de eigen terugschrijving werd de invoer van de volgende run, en de conflictcontrole zag die als een ander oordeel)."""
    if not vorig or not kern.aan("V3_STABIEL", True):
        return sev_item, False
    b, n = vorig.get("sev_ai"), vorig.get("sev_nieuw")
    if b in SEV and n in SEV and b != n and sev_item == n:
        return b, True
    return sev_item, False


def _verzamel(item, claim, feiten, bron, ent):
    B = item_bewijs(item, claim, feiten, bron)
    for ip in ent["intern"][:3]:
        B += bron.toestel(ip, claim)
    for ip in ent["extern"][:4]:
        B += bron.extern(ip, claim)
    for d in ent["domeinen"][:3]:
        B += bron.domein(d, claim)
    return B


def beoordeel(item, bron, feiten="", oorzaak=None, vorig=None):
    titel, uitleg = item.get("titel") or "", item.get("uitleg") or ""
    claim0 = claim_van(item)
    ai_claim, polariteit = ai_lezing(uitleg)
    claim = claim0
    grp0 = bewijs.groep(claim0)
    k = (item.get("key") or "").lower()
    veilig_cat = (item.get("cat") or "") in ("crowdsec", "dreiging", "zenarmor", "onderzoek", "firewall", "gedrag")
    if ai_claim and not k.startswith("ov:") and (grp0 in bewijs.DREIGING or (claim0 == "ruis" and veilig_cat and polariteit == "dreiging")) and \
            bewijs.CLAIMS[ai_claim][1] > bewijs.CLAIMS[claim0][1]:
        claim = ai_claim                       # de AI beweert iets zwaarders: dát moet het bewijs dragen
    ent = bewijs.entiteiten(item.get("key") or "", titel, feiten or uitleg)
    if claim == "c2" and claim0 != "c2" and (k.startswith(("lat:", "risk:")) or (not ent["extern"] and not ent["domeinen"])):
        claim = claim0                         # ext60: C2 zonder bestemming buiten het netwerk is geen C2 (lat:-items, 23/11)
    B = _verzamel(item, claim, feiten, bron, ent)
    los = claim != claim0 and not bewijs.gestaafd(claim, B)
    if los and claim0 != "ruis":               # alleen de AI zegt het: dan blijft de claim van het item zelf staan. Een item zonder eigen
        claim = claim0                         # claim blijft getoetst (en wordt zo verlaagd); incident.signalen() slaat het over
        B = _verzamel(item, claim, feiten, bron, ent)
    B += bron.kennis(f"{titel}\n{uitleg}", claim)
    B += onderzoek_bewijs(item)
    n = _normaal(item, bron)
    if n:
        B.append(n)
    B = bewijs.nummer(bewijs.samenvoegen(B))
    ctx = context(item, feiten, ent, bron)
    v, logit = bewijs.vertrouwen(claim, B)
    e = bewijs.ernst(claim, ctx)
    g = bewijs.graad(B)
    sev_item = (item.get("severity") or "laag").lower()
    sev_item = sev_item if sev_item in SEV else "laag"
    sev_ai, stabiel = basis_ernst(sev_item, vorig)
    vorige_sev = vorig.get("sev_nieuw") if vorig and (stabiel or vorig.get("sev_ai") == sev_ai) else None
    sev, reden = nieuwe_ernst(item, claim, e, v, g, B, sev_ai, oorzaak, vorige_sev)
    grp = bewijs.groep(claim)
    schrijf = grp in bewijs.DREIGING | {"config"} or sev_ai != "laag" or sev != sev_ai or sev != sev_item
    if (item.get("key") or "").startswith("ov:") and sev == sev_ai:
        schrijf = False
    extra = ""
    if los:
        extra = f"De AI-tekst spreekt van {bewijs.CLAIMS[ai_claim][0]}; daar is geen eigen bewijs voor."
    elif claim != claim0:
        extra = f"De AI-tekst spreekt van {bewijs.CLAIMS[claim][0]}; dat werd getoetst."
    o = {"key": item.get("key"), "cat": item.get("cat"), "titel": titel, "claim": claim, "claim_item": claim0, "ai_claim": ai_claim,
         "polariteit": polariteit, "ernst": e, "vertrouwen": v, "prio": bewijs.prio(e, v), "graad": g, "sev_ai": sev_ai, "sev_nieuw": sev,
         "reden": reden, "bewijs": B, "entiteiten": ent, "ctx": ctx, "logit": logit, "schrijf": schrijf, "sev_item": sev_item,
         "vorige_sev": vorige_sev,
         "actie_nodig": int(item.get("actie_nodig") or 0), "first_seen": item.get("first_seen"), "last_seen": item.get("last_seen")}
    o["regel"] = bewijs.regel(e, v, g, claim, B, sev_ai, sev, extra)
    if oorzaak:
        o["oorzaak"] = oorzaak
        o["oorzaak_regel"] = oorzaak.get("regel")
    return o


def hysterese(e, v, doel, vorige_sev):
    """ext51: ligt de prioriteit (ernst × vertrouwen) net over een grens, dan blijft de vorige uitkomst staan. Pas bij een verschil
    van meer dan V3_HYSTERESE prioriteitspunten verandert de ernst; zo springt een item dat op de grens zit niet elke run."""
    m = kern.EF("V3_HYSTERESE", 0.8)
    if not vorige_sev or vorige_sev not in SEV or vorige_sev == doel or m <= 0 or e <= 0:
        return doel
    dv = m * 10.0 / e
    alt = bewijs.v1_ernst(e, v + dv) if SEV.index(vorige_sev) > SEV.index(doel) else bewijs.v1_ernst(e, max(0.0, v - dv))
    return vorige_sev if alt == vorige_sev else doel


def nieuwe_ernst(item, claim, e, v, g, B, sev_ai, oorzaak=None, vorige_sev=None):
    """v1-ernst na toetsing aan het bewijs, met de veiligheidsregels. Geeft (ernst, reden). vorige_sev (ext51): de vorige
    uitkomst bij dezelfde basis, voor de hysterese."""
    grp = bewijs.groep(claim)
    doel = bewijs.v1_ernst(e, v)
    reden = []
    h = hysterese(e, v, doel, vorige_sev)
    if h != doel:
        doel = h
        reden.append(f"blijft {h}: net op de grens (prioriteit {bewijs.prio(e, v)})")
    ai_i, doel_i = SEV.index(sev_ai), SEV.index(doel)
    k = (item.get("key") or "").lower()
    if claim == "ruis" or k.startswith("ov:"):
        return sev_ai, "informatief: ongewijzigd"
    tegen_ = any(b["teken"] == "-" and b["fam"] in ("p2p", "eigen", "normaal", "label", "cti", "config", "asn") for b in B)
    hard = any(b["teken"] == "+" and b["hard"] for b in B)
    # kennisbank-grens (niet bij bewijsgraad A)
    grens = kennis.ernst_grens(f"{item.get('titel') or ''}\n{item.get('uitleg') or ''}")
    if grens and g != "A" and SEV.index(grens) < doel_i:
        doel_i = SEV.index(grens)
        reden.append(f"vakkennis: hooguit {grens}")
    # verlagen: hoogstens tot midden, tenzij het bewijs zwak is én er tegenbewijs is
    if doel_i < ai_i:
        if grp in bewijs.DREIGING and doel_i == 0 and ai_i == 2 and not (v <= 2.5 and tegen_):
            doel_i = 1
            reden.append("één trap lager (tegenbewijs te zwak om naar laag te gaan)")
        if hard and grp in bewijs.DREIGING and doel_i < 1:
            doel_i = 1
            reden.append("harde detectie: minstens midden")
    # verhogen: alleen met sterk, onafhankelijk bewijs
    if doel_i > ai_i:
        fams = bewijs.onafhankelijk(B, 1.0)
        mag = kern.aan("V3_VERHOGEN", True) and ((doel_i == 1 and v >= 6) or (doel_i == 2 and v >= 8 and len(fams) >= 2))
        if not mag:
            doel_i = ai_i if not (doel_i == 2 and v >= 6 and ai_i == 0) else 1
            if doel_i > ai_i:
                reden.append("één trap hoger (sterk bewijs)")
        else:
            reden.append(f"verhoogd: {len(fams)} onafhankelijke bronnen")
    # gevolg van een oorzaak: de oorzaak draagt de ernst
    if oorzaak and oorzaak.get("rol") == "gevolg" and not (grp in bewijs.DREIGING and bewijs.prio(e, v) >= 4) and doel_i > 0:
        doel_i = 0
        reden.append(f"gevolg van: {oorzaak.get('label')}")
    sev = SEV[doel_i]
    if sev != sev_ai and not reden:
        reden.append(f"prioriteit {bewijs.prio(e, v)} (ernst {int(round(e))} × vertrouwen {v:g})")
    return sev, "; ".join(reden) or "ongewijzigd"


def alles(c, c1, items=None, feiten=None, oorzaken=None, bron=None):
    """Oordelen over alle open v1-items. feiten: key -> ruwe feiten (alleen in de AI-run). oorzaken: key -> oorzaak-info."""
    bron = bron or bewijs.Bron(c, c1)
    items = items if items is not None else kern.v1_items(c1)
    feiten, oorzaken = feiten or {}, oorzaken or {}
    vorig = vorige(c)
    out = []
    for it in items:
        if not it.get("key"):
            continue
        try:
            out.append(beoordeel(it, bron, feiten.get(it["key"], ""), oorzaken.get(it["key"]), vorig.get(it["key"])))
        except Exception as ex:
            kern.log("oordeel", it.get("key"), repr(ex))
    return out


def beschermd(c, ts=None):
    """Oordelen uit de AI-run (bron 'run') die de 10-minutentaak niet mag overschrijven: ze zijn gemaakt met de ruwe feiten en
    de AI-herbeoordeling, en staan zo in het verslag. Tot de volgende run (V3_RUN_BESCHERM_S, standaard 65 min)."""
    grens = (ts or kern.nu()) - kern.EI("V3_RUN_BESCHERM_S", 3900)
    out = {}
    for r in c.execute("SELECT * FROM oordeel WHERE bron='run' AND ts>=?", (grens,)):
        x = dict(r)
        for k in ("bewijs", "entiteiten"):
            try:
                x[k] = json.loads(x[k]) if x.get(k) else ([] if k == "bewijs" else {})
            except ValueError:
                x[k] = [] if k == "bewijs" else {}
        x.setdefault("entiteiten", {})
        out[x["key"]] = x
    return out


def bewaar(c, oordelen, bron="timer", conflicten=None):
    ts = kern.nu()
    conflicten = conflicten or {}
    sleutels = set()
    vast = set(beschermd(c, ts)) if bron == "timer" else set()      # ext40: run-oordelen blijven staan
    for o in oordelen:
        sleutels.add(o["key"])
        if o["key"] in vast:
            continue
        vorige = c.execute("SELECT sev_nieuw, sev_ai FROM oordeel WHERE key=?", (o["key"],)).fetchone()
        c.execute("""INSERT OR REPLACE INTO oordeel(key, cat, ts, titel, claim, ernst, vertrouwen, prio, graad, sev_ai, sev_nieuw, reden, bewijs,
                     entiteiten, oorzaak, conflict, regel, bron) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (o["key"], o["cat"], ts, o["titel"], o["claim"], o["ernst"], o["vertrouwen"], o["prio"], o["graad"], o["sev_ai"], o["sev_nieuw"],
                   o["reden"], kern.jd(bewijs.compact(o["bewijs"], kern.EI("V3_BEWIJS_MAX", 30))), kern.jd(o["entiteiten"]), kern.jd(o.get("oorzaak")) if o.get("oorzaak") else None,
                   kern.jd(conflicten.get(o["key"])) if conflicten.get(o["key"]) else None, o["regel"], bron))
        if vorige is None or vorige["sev_nieuw"] != o["sev_nieuw"] or vorige["sev_ai"] != o["sev_ai"]:
            c.execute("INSERT OR REPLACE INTO oordeel_log(ts, key, claim, sev_ai, sev_nieuw, ernst, vertrouwen) VALUES(?,?,?,?,?,?,?)",
                      (ts, o["key"], o["claim"], o["sev_ai"], o["sev_nieuw"], o["ernst"], o["vertrouwen"]))
    if sleutels:
        c.execute(f"DELETE FROM oordeel WHERE key NOT IN ({','.join('?' * len(sleutels))})", tuple(sleutels))
    c.commit()


def terugschrijven(cv1, oordelen):
    """In de AI-run: ernst en 🎯-regel in verslag2.db zetten (via de verbinding van v1 zelf). Geeft statistiek."""
    st = {"bekeken": 0, "verlaagd": 0, "verhoogd": 0, "regels": 0, "actie_uit": 0}
    actie_uit = kern.aan("V3_ACTIE", True)
    for o in oordelen:
        if not o.get("schrijf"):
            continue
        cat = re.sub(r"[^a-z0-9_]", "", (o.get("cat") or "").lower())
        if not cat:
            continue
        try:
            r = cv1.execute(f"SELECT id, severity, uitleg, actie_nodig FROM f_{cat} WHERE key=?", (o["key"],)).fetchone()
        except Exception:
            continue
        if r is None:
            continue
        st["bekeken"] += 1
        oud = r["uitleg"] or ""
        basis = MARK_RE.sub("", oud).rstrip()
        regels = [o["regel"]] + ([o["oorzaak_regel"]] if o.get("oorzaak_regel") else [])
        nieuw = (basis + "\n" + "\n".join(regels)).strip()
        sev_oud = (r["severity"] or "laag").lower()
        sev = o["sev_nieuw"]
        actie = r["actie_nodig"]
        if SEV.index(sev) < SEV.index(sev_oud if sev_oud in SEV else "laag"):
            st["verlaagd"] += 1
            if sev == "laag" and actie_uit and o["vertrouwen"] <= 3:
                actie = 0
                st["actie_uit"] += 1 if r["actie_nodig"] else 0
        elif SEV.index(sev) > SEV.index(sev_oud if sev_oud in SEV else "laag"):
            st["verhoogd"] += 1
        if nieuw != oud or sev != sev_oud or actie != r["actie_nodig"]:
            cv1.execute(f"UPDATE f_{cat} SET severity=?, uitleg=?, actie_nodig=? WHERE id=?", (sev, nieuw, actie, r["id"]))
            st["regels"] += 1
    cv1.commit()
    return st


def lijst(c, c1=None):
    app = kern.apparaten(c1)
    out = []
    for r in c.execute("SELECT * FROM oordeel ORDER BY prio DESC, vertrouwen DESC"):
        x = dict(r)
        for k in ("bewijs", "entiteiten", "oorzaak", "conflict"):
            x[k] = json.loads(x[k]) if x.get(k) else None
        x["claim_label"] = bewijs.CLAIMS.get(x["claim"], ("?",))[0]
        x["groep"] = bewijs.groep(x["claim"])
        x["namen"] = [kern.kortnaam(ip, app) for ip in (x["entiteiten"] or {}).get("intern", [])[:2]]
        out.append(x)
    return out
