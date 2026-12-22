# v3/incident.py — 🚨 incidenten: signalen per toestel (of extern IP) samengevoegd tot één incident met fasen, bewijs,
#  ernst/vertrouwen, een attack graph (toestel → DNS → bestemming → activiteit → detectie/verdediging), een tijdlijn en
#  een geheugen ("zelfde patroon op 28/09 — toen vals alarm"). Vervangt de losse "Risico-apparaat"-dubbels.
#  Signalen: v1-items met een dreigingsclaim (na het oordeel), v3-detecties, v2-gebeurtenissen (interne scan, nieuw
#  intern verkeer op gevoelige poorten, sterke gedragsverandering) en contacten met dreigingslijsten.
import re, json, hashlib
from collections import defaultdict

from v2 import kern, geo, feeds
from . import bewijs, oordeel, patroon

FASEN = [("toegang", "🚪", "Toegang"), ("uitvoering", "⚙️", "Uitvoering"), ("c2", "📡", "Command & control"), ("verkenning", "🔍", "Verkenning"),
         ("lateraal", "↔️", "Laterale beweging"), ("exfiltratie", "📤", "Exfiltratie"), ("impact", "💥", "Impact"), ("verdediging", "🛡️", "Verdediging")]
FASE_VAN = {"inbraak": "toegang", "phishing": "toegang", "download": "uitvoering", "malware": "uitvoering", "nieuwe_app": "uitvoering",
            "c2": "c2", "beacon": "c2", "dga": "c2", "tunnel": "c2", "blocklist": "c2", "scan_intern": "verkenning", "valstrik": "verkenning",
            "lateraal": "lateraal", "exfiltratie": "exfiltratie", "spam": "impact", "scan_uit": "impact",
            "kwetsbaar": "toegang", "exploit": "toegang", "lookalike": "toegang", "spoofing": "lateraal", "rogue_ap": "toegang"}
WOORD = {"c2": "C2-contact", "beacon": "regelmatig contact", "dga": "DGA-domeinen", "tunnel": "DNS-tunnel", "blocklist": "contact met lijst-IP's",
         "malware": "malware", "download": "malware-download", "phishing": "phishing", "exfiltratie": "grote upload", "lateraal": "laterale beweging",
         "scan_intern": "interne scan", "valstrik": "valstrik geraakt", "inbraak": "binnengekomen via port-forward", "spam": "spam",
         "scan_uit": "scant internet", "nieuwe_app": "nieuwe app",
         "kwetsbaar": "kwetsbare dienst", "exploit": "exploitpoging", "spoofing": "ARP/IP-spoofing", "lookalike": "lookalike-domein",
         "rogue_ap": "vreemd access point met jouw SSID"}


def _sid(*a):
    return hashlib.md5("|".join(str(x) for x in a).encode()).hexdigest()[:10]


def signalen(c, c1, bron, oordelen=None):
    ts = kern.nu()
    t72 = ts - 72 * 3600
    S = []
    oordelen = oordelen if oordelen is not None else [dict(r) | {"bewijs": json.loads(r["bewijs"] or "[]"), "entiteiten": json.loads(r["entiteiten"] or "{}")}
                                                       for r in c.execute("SELECT * FROM oordeel")]
    items = {it["key"]: it for it in kern.v1_items(c1)} if c1 is not None else {}
    for o in oordelen:
        grp = bewijs.groep(o["claim"])
        if grp not in bewijs.DREIGING or o["claim"] == "scan_extern":
            continue
        p = bewijs.prio(o["ernst"], o["vertrouwen"])
        if p < kern.EF("V3_SIGNAAL_PRIO", 2.0):
            continue
        it = items.get(o["key"]) or {}
        claim0 = o.get("claim_item") or (oordeel.claim_van(it) if it else o["claim"])
        if claim0 == "ruis" and o["claim"] != "ruis" and not bewijs.gestaafd(o["claim"], o.get("bewijs")):
            continue                         # alleen de AI-tekst spreekt van een dreiging: geen signaal
        ent = o.get("entiteiten") or {}
        dev = (ent.get("intern") or [None])[0]
        doel = (ent.get("extern") or [None])[0]
        if not dev and doel:                 # bv. 'lijst-IP kwam binnen via een port-forward': koppel aan het toestel erachter
            r_in = [x for x in bron.dreig_ip.get(doel, []) if x["richting"] == "in"]
            if r_in:
                dev = r_in[0]["dev"]
        S.append({"id": "v1:" + o["key"], "bron": "v1", "soort": o["claim"], "fase": FASE_VAN.get(o["claim"], "c2"), "dev": dev, "doel": doel,
                  "titel": o["titel"], "ts": it.get("last_seen") or o.get("ts") or ts, "eerst": it.get("first_seen"), "ernst": o["ernst"],
                  "vertrouwen": o["vertrouwen"], "key": o["key"], "bewijs": o.get("bewijs") or []})
    for d in patroon.lijst(c, c1, dagen=3):
        if (d["laatst"] or 0) < t72 or d["prio"] < kern.EF("V3_SIGNAAL_PRIO", 2.0) * 0.75:
            continue
        if d["claim"] in ("datalek", "onversleuteld", "mailspoof", "kev_merk"):     # v4: advies, geen incident
            continue
        if d["claim"] in ("netwerk_storing", "netwerk_beleid", "nieuw_toestel"):    # ext45: werking/beleid van het netwerk, geen incident
            continue
        S.append({"id": "det:" + d["sleutel"], "bron": "detectie", "soort": d["claim"], "fase": FASE_VAN.get(d["claim"], "c2"), "dev": d["dev"],
                  "doel": d["doel"] if kern.is_ip(d["doel"] or "") else None, "domein": d["doel"] if d["doel"] and not kern.is_ip(d["doel"]) and "." in d["doel"] else None,
                  "titel": d["titel"], "ts": d["laatst"], "eerst": d["eerst"], "ernst": d["ernst"], "vertrouwen": d["vertrouwen"],
                  "sleutel": d["sleutel"], "detsoort": d["soort"], "bewijs": d["bewijs"]})
    for r in c.execute("SELECT ts, soort, sleutel, tekst, data FROM gebeurtenis WHERE ts>=? AND soort IN ('scan_intern','paar_nieuw','gedrag')", (t72,)):
        try:
            d = json.loads(r["data"] or "{}")
        except Exception:
            d = {}
        # ext40: refs = dezelfde feiten die toestel() inbrengt (scan, nieuw paar, gedrag): in het incident tellen ze één keer
        if r["soort"] == "scan_intern" and d.get("src"):
            S.append({"id": f"ev:{r['sleutel']}", "bron": "meting", "soort": "scan_intern", "fase": "verkenning", "dev": d["src"], "titel": r["tekst"],
                      "ts": r["ts"], "eerst": r["ts"], "ernst": 7, "vertrouwen": 7.0,
                      "bewijs": [bewijs.plus("pf", 2.0, r["tekst"], ts=r["ts"], ref=f"scan:{d['src']}")]})
        elif r["soort"] == "paar_nieuw" and d.get("src") and int(d.get("poort") or 0) in bewijs.GEVOELIG:
            S.append({"id": f"ev:{r['sleutel']}", "bron": "meting", "soort": "lateraal", "fase": "lateraal", "dev": d["src"], "intern_doel": d.get("dst"),
                      "poort": d.get("poort"), "titel": r["tekst"], "ts": r["ts"], "eerst": r["ts"], "ernst": 7, "vertrouwen": 5.0,
                      "bewijs": [bewijs.plus("pf", 1.5, r["tekst"], ts=r["ts"], ref=f"paar:{d['src']}:{d.get('dst')}:{d.get('poort')}")]})
        elif r["soort"] == "gedrag" and d.get("dev") and (d.get("score") or 0) >= 7:
            S.append({"id": f"ev:{r['sleutel']}", "bron": "meting", "soort": "gedrag", "fase": None, "dev": d["dev"], "titel": r["tekst"],
                      "ts": r["ts"], "eerst": r["ts"], "ernst": 4, "vertrouwen": 6.0,
                      "bewijs": [bewijs.plus("gedrag", 1.2, r["tekst"], ts=r["ts"], ref=f"gedrag:{d['dev']}")]})
    for r in c.execute("SELECT * FROM dreiging_contact WHERE laatst>=?", (t72,)):
        lijsten = (r["lijst"] or "").split(",")
        if bron.eigen(r["ip"]):
            continue
        lref = f"lijst:{r['ip']}"                 # hetzelfde feit als in toestel() en extern(): telt één keer
        if r["richting"] == "in":
            n, up, _, _ = bron.inkomend(r["ip"])
            e, v = (7, 7.0) if up >= 5e6 else (6, 6.0) if (n >= 6 or up >= 5e5) else (4, 4.0)
            S.append({"id": f"dc:{r['dev']}:{r['ip']}:in", "bron": "meting", "soort": "inbraak", "fase": "toegang", "dev": r["dev"], "doel": r["ip"],
                      "titel": f"{r['ip']} ({feeds.label(lijsten)}) kwam binnen via een port-forward", "ts": r["laatst"], "eerst": r["eerst"],
                      "ernst": e, "vertrouwen": v, "bewijs": [bewijs.plus("et" if "et" in lijsten else "abusech" if feeds.zwaar(lijsten) else "spamhaus",
                                                                          1.5, f"{r['ip']} op {feeds.label(lijsten)}", ref=lref)] + bron.inkomend_bewijs(r["ip"])})
        elif feeds.zwaar(lijsten):
            hoofd = bewijs.plus("abusech", 3.0, f"{r['ip']} op {feeds.label(lijsten)}", hard=True, ref=lref)
            sig = {"id": f"dc:{r['dev']}:{r['ip']}:uit", "bron": "meting", "soort": "c2", "fase": "c2", "dev": r["dev"], "doel": r["ip"],
                   "titel": f"Verbinding met {r['ip']}:{r['poort']} ({feeds.label(lijsten)})", "ts": r["laatst"], "eerst": r["eerst"],
                   "ernst": 9, "vertrouwen": 8.0, "bewijs": [hoofd]}
            _, up, down = bron.volume(r["dev"], r["ip"])
            if down == 0 and up < 1024:                     # poging zonder antwoord: geen C2-verbinding gemeten
                sig["vertrouwen"] = 4.0
                sig["titel"] += " (zonder antwoord)"
                sig["bewijs"].append(bewijs.info("pf", f"geen antwoord van {r['ip']} ({up} B weg, 0 B terug)", ref=f"vol:{r['dev']}:{r['ip']}"))
            if r["dev"] in bron.p2p:
                # ext40: een P2P-toestel raakt vanzelf lijst-IP's als peer — vroeger daarom géén signaal, zodat een besmette torrent-pc
                # nooit een incident werd. Nu: signaal met vertrouwen 5 en de P2P-tegenstem als bewijs; poort en volume schuiven het
                # (C2-poort of baken-achtig contact → hoger, P2P-poort of veel data → lager).
                delta, uitleg = bron.p2p_nuance(r["dev"], dict(r))
                sig["vertrouwen"] = min(sig["vertrouwen"], max(3.0, min(7.0, 5.0 - delta)))
                sig["p2p"] = True
                sig["titel"] += " vanaf een P2P-toestel"
                tg = bron.p2p_tegen(r["dev"], "c2")
                sig["bewijs"] = [hoofd] + ([tg] if tg else []) + ([bewijs.info("p2p", uitleg, ref=f"p2p:{r['dev']}:{r['ip']}")] if uitleg else [])
            S.append(sig)
    return S


def _klasse(dev, bron):
    if not dev or not kern.privaat(dev):
        return "extern"
    if dev in bron.p2p:
        return "p2p"
    if bron.is_server(dev):
        return "server"
    d = bron.app.get(dev) or {}
    if re.search(r"tv|cast|cam|p1|esp|shelly|sonos|hue|printer|tuya|plug|meter", f"{d.get('naam', '')} {d.get('vendor', '')}", re.I):
        return "iot"
    return "toestel"


MASSA = {"lateraal": "nieuwe interne verbindingen op gevoelige poorten", "scan_intern": "interne scans", "gedrag": "gedragsafwijkingen"}


def _compact_sig(sig, n=40):
    """Alle v1-, detectie- en lijstsignalen blijven; van massale metingen (nieuw intern verkeer, scans) alleen de eerste
    twee en de laatste drie per soort plus één samenvattende regel — anders duwen 27 'nieuw intern verkeer'-regels het
    C2-signaal uit de tijdlijn."""
    vast, massa = [], defaultdict(list)
    for s in sig:
        if s.get("bron") == "meting" and not str(s.get("id", "")).startswith("dc:") and s.get("soort") in MASSA:
            massa[s["soort"]].append(s)
        else:
            vast.append(s)
    vast = sorted(vast, key=lambda s: -bewijs.prio(s["ernst"], s["vertrouwen"]))[:n]
    extra = []
    for soort, lst in massa.items():
        lst.sort(key=lambda s: s["ts"] or 0)
        if len(lst) <= 6:
            extra += lst
            continue
        extra += lst[:2] + lst[-3:]
        midden = lst[2:-3]
        extra.append({"id": f"sam:{soort}", "bron": "meting", "soort": soort, "fase": midden[0]["fase"], "dev": midden[0].get("dev"),
                      "titel": f"… en nog {len(midden)} {MASSA[soort]} tussen {kern.tijdstip(midden[0]['ts'])} en {kern.tijdstip(midden[-1]['ts'])}",
                      "ts": midden[-1]["ts"], "eerst": midden[0]["ts"], "ernst": max(s["ernst"] for s in midden),
                      "vertrouwen": max(s["vertrouwen"] for s in midden), "bewijs": [], "samengevat": len(midden)})
    out = vast + extra[:max(0, n - len(vast))]
    return sorted(out, key=lambda s: s["ts"] or 0)


def bereken(c, c1, oordelen=None, bron=None):
    """Bouwt/actualiseert de incidenten. Geeft de lijst open incidenten (dicts)."""
    bron = bron or bewijs.Bron(c, c1)
    ts = kern.nu()
    S = signalen(c, c1, bron, oordelen)
    S, stil = _beheer_filter(c, S, getattr(bron, "app", None))
    per = defaultdict(list)
    for s in S:
        ent = s.get("dev") if s.get("dev") and kern.privaat(s["dev"]) else s.get("doel")
        if ent:
            per[ent].append(s)
    bestaand = {r["ent"]: dict(r) for r in c.execute("SELECT * FROM incident WHERE status IN ('open','stil') AND laatst>=?", (ts - 72 * 3600,))}
    gelabeld = defaultdict(list)
    for r in c.execute("SELECT id, ent, handtekening, label, label_ts, eerst, titel FROM incident WHERE label IS NOT NULL AND label<>''"):
        gelabeld[r["handtekening"]].append(dict(r))
        gelabeld["ent:" + (r["ent"] or "")].append(dict(r))
    actief = []
    for ent, sig in per.items():
        sig.sort(key=lambda s: s["ts"] or 0)
        fasen = sorted({s["fase"] for s in sig if s["fase"]}, key=lambda f: [x[0] for x in FASEN].index(f))
        max_p = max(bewijs.prio(s["ernst"], s["vertrouwen"]) for s in sig)
        max_v = max(s["vertrouwen"] for s in sig)
        if not ((max_p >= kern.EF("V3_INCIDENT_PRIO", 3.0) and max_v >= kern.EF("V3_INCIDENT_VERTROUWEN", 4.0))
                or (len(fasen) >= 2 and max_v >= 3.0)):
            continue
        if fasen == ["toegang"] and max_p < kern.EF("V3_TOEGANG_PRIO", 4.5):
            continue                         # alleen 'binnengekomen' zonder vervolg en zonder echte sessie: achtergrondruis van scanners
        laatst = max(s["ts"] or 0 for s in sig)
        if laatst < ts - 72 * 3600:
            continue
        claims = [s["soort"] for s in sorted(sig, key=lambda s: -bewijs.prio(s["ernst"], s["vertrouwen"])) if s["soort"] in bewijs.CLAIMS]
        top = max((cl for cl in claims), key=lambda cl: bewijs.CLAIMS[cl][1], default="blocklist")
        B = bewijs.samenvoegen(*[s.get("bewijs") or [] for s in sig])
        if kern.privaat(ent):
            B = bewijs.samenvoegen(B, bron.toestel(ent, top))
            for ip in list(dict.fromkeys(s.get("doel") for s in sig if s.get("doel")))[:3]:
                B = bewijs.samenvoegen(B, bron.extern(ip, top))
        else:
            B = bewijs.samenvoegen(B, bron.extern(ent, top))
        klasse = _klasse(ent, bron)
        hand = f"{klasse}|{'+'.join(fasen)}|{'+'.join(sorted(set(s['soort'] for s in sig))[:6])}"
        oud = bestaand.get(ent)
        iid = oud["id"] if oud else f"inc-{_sid(ent, kern.dag(sig[0]['ts'] or ts))}"
        geheugen = []
        for g in gelabeld.get(hand, []) + gelabeld.get("ent:" + ent, []):
            if g["id"] == iid or any(x["id"] == g["id"] for x in geheugen):
                continue
            geheugen.append({"id": g["id"], "dag": kern.dag(g["eerst"] or 0), "label": g["label"], "titel": g["titel"],
                             "zelfde": "patroon" if g["handtekening"] == hand else "toestel"})
            if g["label"] == "vals":
                B.append(bewijs.tegen("label", 3.0 if g["handtekening"] == hand else 1.5, f"zelfde {'patroon' if g['handtekening'] == hand else 'toestel'} op {kern.dag(g['eerst'] or 0)} was vals alarm"))
            elif g["label"] == "terecht":
                B.append(bewijs.plus("label", 1.5, f"zelfde {'patroon' if g['handtekening'] == hand else 'toestel'} op {kern.dag(g['eerst'] or 0)} was terecht"))
        if oud and oud.get("label") == "vals":
            B.append(bewijs.tegen("label", 3.0, "door jou als vals alarm gemarkeerd"))
        B = bewijs.nummer(B)
        v, _ = bewijs.vertrouwen(top, B)
        ctx = {"tegengehouden": all(s.get("detsoort") == "lateraal_fw" or "geblokkeerd" in (s["titel"] or "") for s in sig if s["fase"] in ("c2", "lateraal", "exfiltratie")) and
               any(s["fase"] in ("c2", "lateraal", "exfiltratie") for s in sig),
               "meerdere": False, "server": klasse == "server", "binnengelaten": "toegang" in fasen}
        e = bewijs.ernst(top, ctx) + (1 if len([f for f in fasen if f != "verdediging"]) >= 3 else 0)
        e = max(1, min(10, e))
        woorden = []
        for cl in claims:
            w = WOORD.get(cl)
            if w and w not in woorden:
                woorden.append(w)
        naam = kern.kortnaam(ent, bron.app) if kern.privaat(ent) else ent
        titel = f"{naam}: " + (", ".join(woorden[:2]) + (" en " + woorden[2] if len(woorden) > 2 else "") if woorden else "verdachte activiteit")
        inc = {"id": iid, "ent": ent, "soort": "toestel" if kern.privaat(ent) else "extern", "klasse": klasse, "titel": titel,
               "eerst": min((s.get("eerst") or s["ts"] or ts) for s in sig), "laatst": laatst, "ernst": e, "vertrouwen": v,
               "prio": bewijs.prio(e, v), "graad": bewijs.graad(B), "claim": top, "fasen": fasen, "signalen": sig, "bewijs": bewijs.compact(B, 40),
               "handtekening": hand, "status": "open" if laatst >= ts - 24 * 3600 else "stil", "label": (oud or {}).get("label"),
               "keys": sorted({s["key"] for s in sig if s.get("key")}), "geheugen": geheugen[:5]}
        inc["graaf"] = graaf(c, inc, bron)          # met álle signalen
        inc["signalen"] = _compact_sig(sig)
        actief.append(inc)
    bewaar(c, actief, ts)
    # ext58: een open incident waarvan nu alle signalen bij de rol van het toestel horen, gaat meteen naar 'stil'
    weg = [e for e in stil if e not in per]
    if weg:
        c.execute(f"UPDATE incident SET status='stil' WHERE status='open' AND ent IN ({','.join('?' * len(weg))})", weg)
        c.commit()
    return actief


def _beheer_filter(c, S, app=None):
    """ext58 (v3/beheer.py): signalen van beheertoestellen voor claims die bij hun rol horen, tellen niet voor een incident.
    Geeft (overige signalen, {toestel: {claim: aantal, 'reden': ..}}) en bewaart dat laatste in meta beheer_stil."""
    if not kern.aan("V3_BEHEER_AAN", True):
        kern.mset(c, "beheer_stil", {})
        return S, {}
    try:
        from . import beheer
        b = beheer.Beheer(c, app=app)
    except Exception as ex:
        print("v3: beheer:", repr(ex)[:200])
        return S, {}
    hou, stil = [], {}
    for s in S:
        dev = s.get("dev")
        reden = b.mag(dev, s.get("soort")) if dev and kern.privaat(dev) else None
        if reden:
            x = stil.setdefault(dev, {"reden": reden, "claims": {}})
            x["claims"][s["soort"]] = x["claims"].get(s["soort"], 0) + 1
        else:
            hou.append(s)
    kern.mset(c, "beheer_stil", {"ts": kern.nu(), "toestellen": stil})
    return hou, stil


# ---------------------------------------------------------------- attack graph
def graaf(c, inc, bron):
    """Knopen (kolom 0 bron · 1 toestel · 2 DNS · 3 bestemming · 4 detectie/verdediging) en lijnen voor de SVG in de UI."""
    K, L = {}, []
    ts = kern.nu()
    van = (inc["eerst"] or ts) - 3600

    def knoop(kid, soort, label, sub="", kolom=3, kleur="", badges=(), detail=(), t=None):
        if kid not in K:
            K[kid] = {"id": kid, "soort": soort, "label": kern.clip(label, 40), "sub": kern.clip(sub, 60), "kolom": kolom, "kleur": kleur,
                      "badges": list(badges)[:4], "detail": [kern.clip(d, 160) for d in detail][:6], "ts": t}
        else:
            for b in badges:
                if b not in K[kid]["badges"] and len(K[kid]["badges"]) < 4:
                    K[kid]["badges"].append(b)
            for d in detail:
                if kern.clip(d, 160) not in K[kid]["detail"] and len(K[kid]["detail"]) < 6:
                    K[kid]["detail"].append(kern.clip(d, 160))
        return kid

    def lijn(a, b, soort, label="", t=None, gestreept=False, kleur=""):
        if a in K and b in K and not any(x["van"] == a and x["naar"] == b and x["soort"] == soort for x in L):
            L.append({"van": a, "naar": b, "soort": soort, "label": kern.clip(label, 36), "ts": t, "gestreept": gestreept, "kleur": kleur})

    ent = inc["ent"]
    sig = inc["signalen"]
    if inc["soort"] == "toestel":
        d = bron.app.get(ent) or {}
        gscore = max([(bron.risico.get(ent) or {}).get("gedrag") or 0] + [7 for s in sig if s["soort"] == "gedrag"])
        dev = knoop("dev", "toestel", kern.kortnaam(ent, bron.app), f"{ent}{' · ' + d['vendor'] if d.get('vendor') else ''}", 1,
                    "hoog" if inc["prio"] >= kern.EF("V3_HOOG_PRIO", 5.6) else "midden" if inc["prio"] >= kern.EF("V3_MIDDEN_PRIO", 2.5) else "laag",
                    [x for x in ("P2P" if ent in bron.p2p else "", "server" if bron.is_server(ent) else "", "quarantaine" if ent in bron.quar else "",
                                 f"gedrag {kern.getal(gscore, 0)}/10" if gscore >= 5 else "") if x],
                    [s["titel"] for s in sig if s.get("bron") == "meting" and s["soort"] == "gedrag"][-1:])
    else:
        dev = knoop("dev", "extern", ent, _extern_sub(ent), 0, "hoog", _extern_badges(ent, bron))
    # inkomend (toegang)
    for s in sig:
        if s["fase"] == "toegang" and s.get("doel"):
            a = knoop("in:" + s["doel"], "extern", s["doel"], _extern_sub(s["doel"]), 0, "midden", _extern_badges(s["doel"], bron), [s["titel"]], s["ts"])
            lijn(a, dev, "inkomend", "via port-forward", s["ts"])
    # DNS
    dga_nx = [s for s in sig if s.get("detsoort") in ("dga", "nx_golf")]
    if dga_nx:
        s = dga_nx[0]
        n = re.search(r"(\d+)", s["titel"])
        dn = knoop("dns:dga", "domein", f"{n.group(1) if n else 'veel'} willekeurige domeinen", "DGA · meest NXDOMAIN", 2, "hoog", ["DGA"], [s["titel"]],
                   s.get("eerst") or s["ts"])
        lijn(dev, dn, "dns", "DNS-opvragingen", s.get("eerst") or s["ts"])
        dt = knoop("det:dns", "detectie", "DNS-analyse", "DGA-herkenning", 4, "detectie")
        lijn(dt, dn, "detectie", "herkend", s["ts"], True)
    doms = []
    for s in sig:
        if s.get("domein") and s["domein"] not in doms:
            doms.append(s["domein"])
    if inc["soort"] == "toestel":
        for r in c.execute("SELECT dom, COUNT(*) AS n, MIN(ts) AS eerst, SUM(rcode='NXDOMAIN') AS nx FROM dns_q WHERE dev=? AND ts>=? GROUP BY dom "
                           "ORDER BY n DESC LIMIT 400", (ent, van)):
            if r["dom"] in doms:
                continue
            if r["dom"] in bron.urlhaus or bewijs.basis(r["dom"]) in bron.urlhaus or any(z.get("dreiging") for z in bron.zen_dst.get(r["dom"], [])):
                doms.append(r["dom"])
        dns_rij = {r["dom"]: dict(r) for r in c.execute("SELECT dom, COUNT(*) AS n, MIN(ts) AS eerst, SUM(rcode='NXDOMAIN') AS nx FROM dns_q "
                                                         "WHERE dev=? AND ts>=? GROUP BY dom", (ent, van)) if r["dom"] in doms}
    else:
        dns_rij = {}
    for dom in doms[:5]:
        r = dns_rij.get(dom) or {}
        badges = (["URLhaus"] if dom in bron.urlhaus or bewijs.basis(dom) in bron.urlhaus else []) + \
                 [z.get("cat") for z in bron.zen_dst.get(dom, []) if z.get("dreiging") and z.get("cat")][:1]
        dn = knoop("dns:" + dom, "domein", dom, f"{r.get('n') or '?'}× opgevraagd" + (f", {r['nx']}× NXDOMAIN" if r.get("nx") else ""), 2,
                   "hoog" if badges else "midden", badges, [], r.get("eerst"))
        lijn(dev, dn, "dns", "DNS", r.get("eerst"))
        if "URLhaus" in badges:
            d_ = knoop("det:abusech", "detectie", "abuse.ch", "URLhaus / Feodo / ThreatFox", 4, "detectie")
            lijn(d_, dn, "detectie", "op de lijst", None, True)
    # bestemmingen (extern)
    ips = []
    for s in sig:
        if s.get("doel") and kern.is_ip(s["doel"]) and s["fase"] != "toegang" and s["doel"] not in ips:
            ips.append(s["doel"])
    if inc["soort"] == "toestel":
        for r in c.execute("SELECT ip, poort, up, down, eerst, n FROM contact WHERE dev=? AND richting='uit' AND laatst>=? ORDER BY up+down DESC LIMIT 200",
                           (ent, van)):
            if r["ip"] in ips:
                continue
            if feeds.zoek(r["ip"]) or any(z.get("dreiging") for z in bron.zen_dst.get(r["ip"], [])) or r["ip"] in bron.cs:
                ips.append(r["ip"])
            if len(ips) >= 6:
                break
    for ip in ips[:6]:
        r = c.execute("SELECT poort, SUM(up) AS up, SUM(down) AS down, MIN(eerst) AS eerst, SUM(n) AS n FROM contact WHERE dev=? AND ip=? GROUP BY ip",
                      (ent, ip)).fetchone() if inc["soort"] == "toestel" else None
        badges = _extern_badges(ip, bron)
        detail = []
        if r and r["n"]:
            detail.append(f"{r['n']} metingen, ↑ {kern.fmt_bytes(r['up'])} ↓ {kern.fmt_bytes(r['down'])}, sinds {kern.tijdstip(r['eerst'])}")
        en = knoop("ip:" + ip, "extern", ip, _extern_sub(ip), 3, "hoog" if any(b in badges for b in ("Feodo", "ThreatFox", "URLhaus")) else "midden",
                   badges, detail, r["eerst"] if r else None)
        fase = next((s["fase"] for s in sig if s.get("doel") == ip), "c2")
        lbl = (f"poort {r['poort']}" if r and r["poort"] else "verbinding") + (f" · ↑ {kern.fmt_bytes(r['up'])}" if r and (r["up"] or 0) > 5e6 else "")
        lijn(dev, en, fase, lbl, r["eerst"] if r else None, kleur="hoog" if fase in ("c2", "exfiltratie") else "")
        for z in bron.zen_dst.get(ip, [])[:1]:
            if z.get("host") and ("dns:" + z["host"]) in K:
                lijn("dns:" + z["host"], en, "resolutie", "wijst naar", None, True)
        lists = feeds.zoek(ip)
        if lists:
            d_ = knoop("det:abusech" if feeds.zwaar(lists) else "det:lijst", "detectie", "abuse.ch" if feeds.zwaar(lists) else feeds.label(lists[:1]),
                       feeds.label(lists), 4, "detectie")
            lijn(d_, en, "detectie", "op de lijst", None, True)
        if any(z.get("dreiging") for z in bron.zen_dst.get(ip, [])):
            zt = knoop("det:zen", "detectie", "Zenarmor", "app/web-filter", 4, "detectie")
            lijn(zt, en, "detectie", next((z.get("cat") for z in bron.zen_dst.get(ip, []) if z.get("cat")), "dreiging"), None, True)
        if any(not a["eigen"] for a in bron.cs.get(ip, [])):
            ct = knoop("det:cs", "detectie", "CrowdSec", "eigen detectie / lijst", 4, "detectie")
            lijn(ct, en, "detectie", "gezien", None, True)
    # intern (verkenning / lateraal)
    if inc["soort"] == "toestel":
        doelen = {}
        for r in c.execute("SELECT dst, poort, eerst, n, status FROM paar WHERE src=? AND laatst>=?", (ent, van)):
            doelen.setdefault(r["dst"], {"poorten": set(), "eerst": r["eerst"], "toegestaan": True, "n": 0})
            doelen[r["dst"]]["poorten"].add(r["poort"])
            doelen[r["dst"]]["n"] += r["n"] or 0
        fw_n = 0
        for r in c.execute("SELECT dst, dport, SUM(n) AS n, MIN(eerst) AS eerst FROM fw_log WHERE src=? AND actie='block' AND uur>=? GROUP BY dst, dport",
                           (ent, van - 3600)):
            if not kern.privaat(r["dst"] or ""):
                continue
            x = doelen.setdefault(r["dst"], {"poorten": set(), "eerst": r["eerst"], "toegestaan": False, "n": 0})
            x["poorten"].add(r["dport"])
            x.setdefault("geblokkeerd", 0)
            x["geblokkeerd"] = x.get("geblokkeerd", 0) + (r["n"] or 0)
            fw_n += r["n"] or 0
        gevoelig = sorted(doelen.items(), key=lambda kv: (-len(kv[1]["poorten"] & bewijs.GEVOELIG), -kv[1]["n"]))
        for dst, x in gevoelig[:5]:
            gp = sorted(p for p in x["poorten"] if p)
            ik = knoop("int:" + dst, "intern", kern.kortnaam(dst, bron.app), f"{dst} · poort {', '.join(map(str, gp[:4])) or 'dyn'}", 3,
                       "hoog" if x["toegestaan"] and set(gp) & bewijs.GEVOELIG else "midden",
                       (["toegestaan"] if x["toegestaan"] else []) + (["geblokkeerd"] if x.get("geblokkeerd") else []), [], x["eerst"])
            lijn(dev, ik, "lateraal" if x["toegestaan"] else "verkenning", ("toegestaan" if x["toegestaan"] else f"geblokkeerd {x.get('geblokkeerd', 0)}×"),
                 x["eerst"], kleur="hoog" if x["toegestaan"] and set(gp) & bewijs.GEVOELIG else "")
            if x.get("geblokkeerd"):
                fwk = knoop("det:fw", "verdediging", "Firewall", "regels hielden het tegen", 4, "ok")
                lijn(fwk, ik, "verdediging", "geblokkeerd", None, True, "ok")
        if len(gevoelig) > 5:
            rest = knoop("int:rest", "intern", f"+{len(gevoelig) - 5} interne adressen", "verkenning", 3, "midden")
            lijn(dev, rest, "verkenning", "scan", None)
    # gedrag en detecties zonder vaste bestemming
    for s in sig:
        if s.get("detsoort") in ("smtp", "scan_uit", "tor", "nieuwe_app", "exfiltratie") and not s.get("doel"):
            ak = knoop("act:" + s["detsoort"], "activiteit", s["titel"].split(":")[-1].strip() if ":" in s["titel"] else s["titel"], "", 3, "hoog", [], [s["titel"]], s["ts"])
            lijn(dev, ak, FASE_VAN.get(s["soort"], "impact"), "", s["ts"])
    # gedrag en quarantaine staan als badge op het toestel zelf (een lange lijn terug naar kolom 1 zou alles doorkruisen)
    return {"knopen": list(K.values()), "lijnen": L, "kolommen": ["Bron", "Toestel", "DNS", "Bestemming", "Detectie & verdediging"]}


def _extern_sub(ip):
    cc, a = geo.land(ip), geo.asn(ip)
    return " · ".join(x for x in ((geo.vlag(cc) + " " + geo.naam(cc)) if cc else "", f"AS{a[0]} {kern.clip(a[1], 22)}" if a else "") if x)


def _extern_badges(ip, bron):
    out = []
    for n in feeds.zoek(ip):
        out.append({"feodo": "Feodo", "threatfox": "ThreatFox", "urlhaus": "URLhaus", "drop": "Spamhaus", "edrop": "Spamhaus", "et": "ET"}.get(n, n))
    if ip in bron.zelf:
        out.append("eigen ban")
    if bron.eigen(ip):
        out.append("eigen")
    return out[:4]


def tijdlijn(inc):
    ev = []
    for s in inc["signalen"]:
        ev.append({"ts": s.get("eerst") or s["ts"], "fase": s.get("fase"), "tekst": s["titel"], "bron": s.get("bron")})
    for k in inc["graaf"]["knopen"]:
        if k["soort"] in ("extern", "domein", "intern") and k.get("ts") and k["id"] not in ("dns:dga", "int:rest"):
            ev.append({"ts": k["ts"], "fase": None, "tekst": f"eerste contact: {k['label']} ({k['sub']})", "bron": "meting"})
    gezien, out = set(), []
    for e in sorted(ev, key=lambda e: e["ts"] or 0):
        k = (e["tekst"], kern.tijdstip(e["ts"]))
        if k in gezien:
            continue
        gezien.add(k)
        out.append(e)
    return out[:60]


def bewaar(c, actief, ts):
    ids = set()
    for inc in actief:
        ids.add(inc["id"])
        r = c.execute("SELECT verhaal, verhaal_ts, verhaal_sig, label, label_ts FROM incident WHERE id=?", (inc["id"],)).fetchone()
        c.execute("""INSERT OR REPLACE INTO incident(id, ent, soort, titel, eerst, laatst, ernst, vertrouwen, prio, graad, claim, fasen, signalen, bewijs, graaf,
                     verhaal, verhaal_ts, verhaal_sig, handtekening, status, label, label_ts, keys, geheugen, ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (inc["id"], inc["ent"], inc["soort"], inc["titel"], inc["eerst"], inc["laatst"], inc["ernst"], inc["vertrouwen"], inc["prio"], inc["graad"],
                   inc["claim"], kern.jd(inc["fasen"]), kern.jd(inc["signalen"]), kern.jd(inc["bewijs"]), kern.jd(inc["graaf"]),
                   r["verhaal"] if r else None, r["verhaal_ts"] if r else None, r["verhaal_sig"] if r else None, inc["handtekening"],
                   "afgehandeld" if r and r["label"] in ("vals", "opgelost") else inc["status"], r["label"] if r else None, r["label_ts"] if r else None,
                   kern.jd(inc["keys"]), kern.jd(inc["geheugen"]), ts))
    q = "UPDATE incident SET status='gesloten' WHERE status IN ('open','stil') AND laatst<?"
    c.execute(q, (ts - 72 * 3600,))
    if ids:
        c.execute(f"UPDATE incident SET status='stil' WHERE status='open' AND id NOT IN ({','.join('?' * len(ids))}) AND laatst<?", (*ids, ts - 24 * 3600))
    c.commit()


def lees(c, iid):
    r = c.execute("SELECT * FROM incident WHERE id=?", (iid,)).fetchone()
    if not r:
        return None
    x = dict(r)
    for k in ("fasen", "signalen", "bewijs", "graaf", "keys", "geheugen"):
        x[k] = json.loads(x[k]) if x.get(k) else ([] if k != "graaf" else {"knopen": [], "lijnen": []})
    x["tijdlijn"] = tijdlijn(x)
    x["fasen_info"] = [{"id": f, "icoon": ic, "naam": n, "actief": f in x["fasen"]} for f, ic, n in FASEN]
    return x


def lijst(c, dagen=30):
    out = []
    for r in c.execute("SELECT id, ent, soort, titel, eerst, laatst, ernst, vertrouwen, prio, graad, claim, fasen, status, label, bewijs, geheugen, verhaal, keys "
                       "FROM incident WHERE laatst>=? ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'stil' THEN 1 ELSE 2 END, prio DESC, laatst DESC",
                       (kern.nu() - dagen * 86400,)):
        x = dict(r)
        x["fasen"] = json.loads(x["fasen"] or "[]")
        b = json.loads(x.pop("bewijs") or "[]")
        x["bewijs_kort"] = bewijs.kort(b, 6)
        x["n_bewijs"] = len(bewijs.onafhankelijk(b))
        x["geheugen"] = json.loads(x["geheugen"] or "[]")
        x["keys"] = json.loads(x["keys"] or "[]")
        out.append(x)
    return out


def label(c, iid, lbl, notitie=""):
    if lbl not in ("terecht", "vals", "opgelost", ""):
        raise ValueError("label moet terecht, vals of opgelost zijn")
    r = c.execute("SELECT id, ent, keys FROM incident WHERE id=?", (iid,)).fetchone()
    if not r:
        raise ValueError("onbekend incident")
    c.execute("UPDATE incident SET label=?, label_ts=?, status=CASE WHEN ? IN ('vals','opgelost') THEN 'afgehandeld' ELSE status END WHERE id=?",
              (lbl or None, kern.nu(), lbl, iid))
    c.execute("INSERT OR REPLACE INTO label(sleutel, soort, label, ts, notitie) VALUES(?,?,?,?,?)", (f"incident:{iid}", "incident", lbl, kern.nu(), notitie))
    if lbl in ("vals", "terecht") and r["ent"]:
        c.execute("INSERT OR REPLACE INTO label(sleutel, soort, label, ts, notitie) VALUES(?,?,?,?,?)", (f"dev:{r['ent']}", "toestel", lbl, kern.nu(), f"via incident {iid}"))
        for k in json.loads(r["keys"] or "[]"):
            c.execute("INSERT OR REPLACE INTO label(sleutel, soort, label, ts, notitie) VALUES(?,?,?,?,?)", (f"item:{k}", "item", lbl, kern.nu(), f"via incident {iid}"))
    elif not lbl:
        # label gewist: ook de afgeleide labels (toestel/items) van dit incident weer weg; heropenen als het nog recent is
        c.execute("DELETE FROM label WHERE notitie=? OR sleutel=?", (f"via incident {iid}", f"incident:{iid}"))
        c.execute("UPDATE incident SET status=CASE WHEN laatst>=? THEN 'open' WHEN laatst>=? THEN 'stil' ELSE 'gesloten' END "
                  "WHERE id=? AND status='afgehandeld'", (kern.nu() - 24 * 3600, kern.nu() - 72 * 3600, iid))
    c.commit()
    return {"ok": True}


# ---------------------------------------------------------------- verhaal (AI, in de run)
SCHEMA_VERHAAL = {"type": "object", "required": ["verhaal"], "properties": {"verhaal": {"type": "string"}}}


SOORT_TOESTEL = {"server": "een server", "p2p": "een toestel dat P2P gebruikt", "iot": "een IoT-toestel", "toestel": "een toestel (pc, laptop of telefoon)",
                 "extern": "een adres op internet"}
MAANDEN = ("januari", "februari", "maart", "april", "mei", "juni", "juli", "augustus", "september", "oktober", "november", "december")
_DATUM = re.compile(r"\b(\d{1,2})(?:\s*(?:tot|t/m|en|-|–)\s*(\d{1,2}))?\s+(" + "|".join(MAANDEN) + r")\b", re.I)
_MAAND = re.compile(r"\b(" + "|".join(MAANDEN) + r")\b", re.I)
_TOEKOMST = re.compile(r"\b(?:morgen|volgende week|volgende maand|de komende dagen|zal (?:blijven|doorgaan))\b", re.I)


def verhaal_prompt(inc):
    feiten = [f"- {kern.tijdstip(e['ts'])}: {e['tekst']}" for e in tijdlijn(inc)[:16]]
    klasse = inc.get("klasse") or (inc.get("handtekening") or "").split("|")[0]    # uit de db: de klasse staat vooraan in de handtekening
    soort = SOORT_TOESTEL.get(klasse, "een toestel")
    vandaag = kern.dag(kern.nu())
    # ext58: datum van vandaag en het soort toestel erbij. Zonder schreef de AI "tot begin december" (op 22/11), "de volgende dag"
    # na de laatste meting en noemde een pc "een server"; en een oorzaak bedenken ("aanval opgevoerd door updates") mag niet.
    return ("Schrijf in 2 à 3 korte zinnen (Nederlands, voor een niet-technische lezer) wat er in dit incident gebeurde, in volgorde. "
            "Gebruik UITSLUITEND de feiten hieronder; verzin geen IP-adressen, domeinen, toestellen, oorzaken of gebeurtenissen. "
            f"Vandaag is {vandaag}: noem geen datum na vandaag en niets wat nog moet gebeuren. "
            f"Het toestel is {soort}; noem het niet anders. "
            f"Zeg op het einde hoe zeker het is: vertrouwen {inc['vertrouwen']:g}/10 (bewijsgraad {inc['graad']}).\n"
            f"Toestel: {inc['titel'].split(':')[0]}\nFeiten:\n" + "\n".join(feiten))


def _maand_na(m, nu_m):
    """Ligt maand m (1..12) na de huidige maand? Tot 6 maanden vooruit = toekomst, verder terug = vorig jaar (dec. in januari)."""
    return 0 < (m - nu_m) % 12 <= 6


def toekomst(tekst, ts=None):
    """ext58: noemt de tekst een datum of maand na vandaag (of iets wat nog moet gebeuren)? Dan is hij verzonnen: de feiten
    eindigen vandaag. Geeft het gevonden stuk of None."""
    import datetime as _dt
    nu = _dt.datetime.fromtimestamp(ts or kern.nu())
    for m in _DATUM.finditer(tekst or ""):
        maand = MAANDEN.index(m.group(3).lower()) + 1
        for dag in (m.group(1), m.group(2)):
            if not dag:
                continue
            d = int(dag)
            if _maand_na(maand, nu.month) or (maand == nu.month and d > nu.day):
                return m.group(0)
    for m in _MAAND.finditer(tekst or ""):
        if _maand_na(MAANDEN.index(m.group(1).lower()) + 1, nu.month):
            return m.group(0)
    m = _TOEKOMST.search(tekst or "")
    return m.group(0) if m else None


def verhaal_geldig(tekst, inc):
    """De AI-tekst, of None als hij een adres, CVE of domein noemt dat niet in de signalen/graaf staat (ext40: genormaliseerd,
    met IPv6, en adressen als set i.p.v. als deeltekst: '1.2.3.4' telde vroeger als bekend als '11.2.3.45' er stond), of
    (ext58) een datum na vandaag noemt."""
    if not tekst or len(tekst) < 20:
        return None
    from kern import ioc
    blob = json.dumps(inc["signalen"], ensure_ascii=False) + json.dumps(inc["graaf"], ensure_ascii=False)
    if ioc.onbekend(tekst, blob, bewijs.domeinen, bewijs.basis):
        return None
    if toekomst(tekst):
        return None
    return kern.clip(tekst.strip(), 700)


def verhaal_sig(inc):
    return _sid(inc["handtekening"], len(inc["signalen"]), round(inc["vertrouwen"]))
