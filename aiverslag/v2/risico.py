# v2/risico.py — 🎯 risicoscore per toestel (0–100), met uitleg per onderdeel.
#  Bewijs van de laatste 30 dagen, met halfwaardetijd (standaard 7 dagen): wat lang geleden is weegt minder.
#  Elk onderdeel heeft een plafond, zodat één soort ruis (bv. geblokkeerde NTP) nooit alles overheerst.
#  P2P-toestellen worden gedempt op 'blocklist' en 'landen' (torrent-peers komen van overal).
import json, math
from collections import defaultdict

from . import kern, stroom, feeds

# onderdeel: (label, plafond)
DELEN = {
    "valstrik": ("Valstrik (honeypot) geraakt", 30),
    "dreiging": ("Contact met dreigingslijsten", 25),
    "malware": ("Malware/phishing gemeld", 25),
    "blocklist": ("Contact met CrowdSec-blocklist", 15),
    "beacon": ("Regelmatig verkeer (beaconing)", 15),
    "lateraal": ("Nieuwe interne verbindingen", 15),
    "jacht": ("AI-onderzoek / jacht", 15),
    "gedrag": ("Gedragsverandering", 15),
    "blok": ("Geblokkeerd door de firewall", 10),
    "landen": ("Ongewone landen", 10),
    "quarantaine": ("Quarantaine-verleden", 10),
    "hoog": ("Andere ernstige meldingen", 10),
    "dns": ("DNS buiten de firewall om", 6),
    "nieuw": ("Nieuw / onbekend toestel", 5),
    "patroon": ("Patroonherkenning (DNS, beacon, scans, uploads)", 20),
}
POORT_GEWICHT = {22: 3, 23: 3, 135: 3, 139: 3, 445: 3, 1433: 3, 3306: 3, 3389: 3, 5432: 3, 5900: 3, 5985: 3, 5986: 3, 6379: 3,
                 8006: 3, 2375: 3, 2376: 3, 6443: 3, 10250: 3, 9200: 3, 27017: 3, 11211: 3, 80: 1.5, 443: 1.5, 8080: 1.5,
                 8443: 1.5, 21: 1.5, 25: 1.5, 111: 1.5, 2049: 1.5, 161: 1.5, 1883: 1.5, 8883: 1.5, 0: 0.8}


def niveau(score):
    return "hoog" if score >= 60 else "midden" if score >= 30 else "laag" if score >= 10 else "minimaal"


def soort_item(key, titel):
    k, t = (key or "").lower(), (titel or "").lower()
    if k.startswith("risico:") or t.startswith("risico-apparaat"):
        return None
    if k.startswith("hp:") or "valstrik" in t or "honeypot" in t:
        return "valstrik"
    if k.startswith("av:") or "virus" in t or "malware" in t or "phish" in k or "phishing" in t:
        return "malware"
    if k.startswith("tl:") or "dreigingslijst" in t or "threatfox" in t or "feodo" in t or "urlhaus" in t:
        return "dreiging"
    if "beacon" in k or "regelmatig verkeer" in t or "heel regelmatig" in t:
        return "beacon"
    if k.startswith("cslink:") or ("crowdsec-blocklist" in t and "contacteert" in t):
        return "blocklist"
    if k.startswith("intblk:") or "wordt geblokkeerd" in t:
        return "blok"
    if "dnsbypass" in k:
        return "dns"
    if k.startswith("jacht:") or k.startswith("hunt:"):
        return "jacht"
    return "overig"


def _eigen_ips(c):
    return {r[0] for r in c.execute("SELECT waarde FROM eigen")}


def bereken(c, c1, topo, gedrag=None):
    ts = kern.nu()
    H = kern.EF("RISICO_HALF_DAGEN", 7)
    vandaag = kern.dag(ts)
    d0 = kern.dag_plus(vandaag, -30)
    app = kern.apparaten(c1)
    eigen = _eigen_ips(c)
    p2p = stroom.p2p_toestellen(c)
    lerend = ts < stroom.leren_tot(c)
    gedrag = gedrag or {}
    E = defaultdict(lambda: defaultdict(float))       # dev -> deel -> bewijs
    info = defaultdict(lambda: defaultdict(lambda: {"n": 0, "dagen": set(), "laatst": 0, "x": set()}))

    def noteer(dev, deel, e, d=None, t=0, x=None, n=1):
        E[dev][deel] += e
        i = info[dev][deel]
        i["n"] += n
        if d:
            i["dagen"].add(d)
        i["laatst"] = max(i["laatst"], t)
        if x:
            i["x"].add(x)

    # 1) v1-bevindingen uit het geheugen
    for r in c.execute("SELECT dag, cat, key, sev, ev, runs, titel FROM bev WHERE dag>=?", (d0,)):
        deel = soort_item(r["key"], r["titel"])
        if deel is None:
            continue
        devs = kern.interne_ips(r["key"]) or kern.interne_ips(r["titel"])
        if not devs:
            continue
        if deel == "beacon" and (any(e in (r["key"] or "") or e in (r["titel"] or "") for e in eigen) or "(eigen" in (r["titel"] or "")):
            continue
        t = kern.dagstart(r["dag"]) + 43200
        w = kern.verval(t, H, ts)
        ev = max(1, int(r["ev"] or 0))
        for dev in devs[:2]:
            if deel == "blok":
                noteer(dev, "blok", ev * w, r["dag"], t, n=ev)
            elif deel == "blocklist":
                noteer(dev, "blocklist", w * (1 + math.log10(1 + ev)), r["dag"], t)
            elif deel in ("valstrik", "malware", "dreiging"):
                noteer(dev, deel, 2.0 * w, r["dag"], t, x=kern.clip(r["titel"], 90))
            elif deel in ("beacon", "jacht"):
                noteer(dev, deel, (1.0 + 0.5 * r["sev"]) * w, r["dag"], t)
            elif deel == "overig" and r["sev"] >= 1:
                noteer(dev, "hoog", (1.0 if r["sev"] == 2 else 0.25) * w, r["dag"], t, x=r["titel"])

    # 2) eigen verkeersmetingen
    for r in c.execute("SELECT dev, ip, lijst, richting, poort, land, eerst, laatst, n FROM dreiging_contact WHERE laatst>=?", (ts - 30 * 86400,)):
        if r["ip"] in eigen:
            continue
        lijsten = (r["lijst"] or "").split(",")
        w = (2.0 if feeds.zwaar(lijsten) else 1.0) * (1.0 if r["richting"] == "uit" else 0.3)
        noteer(r["dev"], "dreiging", w * kern.verval(r["laatst"], H, ts), kern.dag(r["laatst"]), r["laatst"],
               x=f"{r['ip']} ({feeds.label(lijsten)}, {'uitgaand' if r['richting'] == 'uit' else 'inkomend'})", n=r["n"])
    for r in c.execute("SELECT dev, server, soort, laatst, n FROM dns_ext WHERE laatst>=?", (ts - 30 * 86400,)):
        noteer(r["dev"], "dns", math.log10(1 + r["n"]) * kern.verval(r["laatst"], H, ts), kern.dag(r["laatst"]), r["laatst"],
               x=f"{r['server']} ({r['soort'].upper()})", n=r["n"])
    if not lerend:
        leer_tot = stroom.leren_tot(c)
        for r in c.execute("SELECT dev, land, eerst FROM dev_land WHERE eerst>=? AND eerst>=?", (ts - 30 * 86400, leer_tot)):
            noteer(r["dev"], "landen", kern.verval(r["eerst"], H, ts), kern.dag(r["eerst"]), r["eerst"], x=r["land"])
    for r in c.execute("SELECT src, dst, poort, proto, eerst, laatst, n FROM paar WHERE status='nieuw' AND eerst>=?", (ts - 30 * 86400,)):
        w = POORT_GEWICHT.get(r["poort"], 1.0)
        noteer(r["src"], "lateraal", w * kern.verval(r["eerst"], H, ts), kern.dag(r["eerst"]), r["eerst"],
               x=f"{kern.kortnaam(r['dst'], app)} {r['proto']}/{r['poort'] or 'dyn'}")
    for r in c.execute("SELECT ts, data FROM gebeurtenis WHERE soort='scan_intern' AND ts>=?", (ts - 30 * 86400,)):
        try:
            src = json.loads(r["data"] or "{}").get("src")
        except Exception:
            src = None
        if src:
            noteer(src, "lateraal", 4.0 * kern.verval(r["ts"], H, ts), kern.dag(r["ts"]), r["ts"], x="interne scan")

    # 2b) v3: detecties van de patroonherkenning (ernst × vertrouwen, uitdovend)
    try:
        for r in c.execute("SELECT dev, soort, titel, ernst, vertrouwen, laatst FROM detectie WHERE status='open' AND laatst>=?", (ts - 30 * 86400,)):
            if str(r["soort"] or "").startswith("bw_") or r["soort"] == "cfg_regel":
                continue                                       # ext53: de bewaking meet de werking van een toestel, geen dreiging;
                                                               # ext56: een geschonden configuratieregel is beleid, geen dreiging
            if r["dev"] and kern.privaat(r["dev"]):
                w = (r["ernst"] or 0) * (r["vertrouwen"] or 0) / 100.0
                if w >= 0.1:
                    noteer(r["dev"], "patroon", 3.0 * w * kern.verval(r["laatst"], H, ts), kern.dag(r["laatst"]), r["laatst"], x=kern.clip(r["titel"], 90))
    except Exception:
        pass

    # 3) v1: quarantaine, AI-jacht, nieuwe toestellen
    if c1 is not None:
        try:
            for r in c1.execute("SELECT ip, sinds, tot, reden, actief FROM quarantaine"):
                if r["actief"]:
                    noteer(r["ip"], "quarantaine", 10.0, kern.dag(r["sinds"] or ts), r["sinds"] or ts, x=r["reden"])
                elif (r["sinds"] or 0) >= ts - 90 * 86400:
                    noteer(r["ip"], "quarantaine", 3.0 * kern.verval(r["sinds"], 30, ts), kern.dag(r["sinds"]), r["sinds"], x=r["reden"])
        except Exception:
            pass
        try:
            for r in c1.execute("SELECT key, ent, status, severity, created, last_checked FROM hypotheses"):
                st = (r["status"] or "").lower()
                w = {"bevestigd": 2.0, "kwaadaardig": 2.0, "verdacht": 1.0, "open": 0.3}.get(st, 0.0)
                if not w:
                    continue
                devs = kern.interne_ips(r["ent"] or "") or kern.interne_ips(r["key"] or "")
                t = r["last_checked"] or r["created"] or ts
                if t < ts - 30 * 86400:
                    continue
                for dev in devs[:1]:
                    noteer(dev, "jacht", w * kern.verval(t, H, ts), kern.dag(t), t, x=st)
        except Exception:
            pass
    for ip, d in app.items():
        if ":" in ip or not kern.privaat(ip):
            continue
        if d.get("eerst") and not d.get("bekend") and d["eerst"] >= ts - 7 * 86400:
            noteer(ip, "nieuw", 1.0 - (ts - d["eerst"]) / (7 * 86400.0), kern.dag(d["eerst"]), d["eerst"])

    # 4) punten per onderdeel
    devs = set(E) | {ip for ip in app if ":" not in ip and kern.privaat(ip)} | set(gedrag)
    devs -= topo.fw
    schaal = {"blok": None, "blocklist": 4.0, "dreiging": 1.0, "malware": 1.0, "valstrik": 1.0, "beacon": 2.0, "lateraal": 3.0,
              "jacht": 1.5, "hoog": 2.0, "dns": 3.0, "landen": 2.0, "quarantaine": 3.0, "nieuw": 1.0, "patroon": 2.5}
    resultaat = []
    for dev in devs:
        if not kern.is_ip(dev):
            continue
        delen, totaal = [], 0.0
        is_p2p = dev in p2p
        for deel, e in E[dev].items():
            label, plafond = DELEN[deel]
            if deel == "blok":
                frac = kern.verzadig(math.log10(1 + e), 3.0)
            elif deel == "nieuw":
                frac = min(1.0, e)
            else:
                frac = kern.verzadig(e, schaal[deel])
            demp = {"blocklist": 0.35, "landen": 0.2, "beacon": 0.5}.get(deel, 1.0) if is_p2p else 1.0
            p = plafond * frac * demp
            if p < 0.5:
                continue
            i = info[dev][deel]
            delen.append({"k": deel, "label": label, "p": round(p, 1), "max": plafond, "tekst": _tekst(deel, i, is_p2p)})
            totaal += p
        g = gedrag.get(dev) or {}
        if g.get("score", 0) >= 1:
            p = min(15.0, 1.5 * g["score"])
            delen.append({"k": "gedrag", "label": DELEN["gedrag"][0], "p": round(p, 1), "max": 15,
                          "tekst": f"{kern.getal(g['score'], 1)}/10 — {g.get('tekst', '')}"})
            totaal += p
        delen.sort(key=lambda x: -x["p"])
        resultaat.append({"dev": dev, "score": round(min(100.0, totaal), 1), "delen": delen, "p2p": is_p2p,
                          "gedrag": g.get("score", 0.0), "gedrag_tekst": g.get("tekst", ""), "gedrag_status": g.get("status", "")})
    resultaat.sort(key=lambda x: (-x["score"], x["dev"]))
    c.execute("DELETE FROM risico")
    for rang, x in enumerate(resultaat, 1):
        x["rang"] = rang
        c.execute("INSERT INTO risico(dev, ts, score, rang, delen, gedrag, gedrag_tekst, p2p) VALUES(?,?,?,?,?,?,?,?)",
                  (x["dev"], ts, x["score"], rang, kern.jd(x["delen"]), x["gedrag"], x["gedrag_tekst"], int(x["p2p"])))
        c.execute("INSERT OR REPLACE INTO risico_dag(dag, dev, score, rang, gedrag) VALUES(?,?,?,?,?)",
                  (vandaag, x["dev"], x["score"], rang, x["gedrag"]))
    c.commit()
    return resultaat


def _tekst(deel, i, is_p2p):
    n, dagen, laatst = i["n"], len(i["dagen"]), i["laatst"]
    x = sorted(i["x"])[:3]
    if deel in ("blok", "blocklist", "beacon", "valstrik", "malware", "hoog"):
        wanneer = f"laatst op {kern.tijdstip(laatst).split(' ')[0]}" if laatst else ""     # v1-items: alleen de dag is gekend
    else:
        wanneer = f"laatst {kern.tijdstip(laatst)}" if laatst else ""
    if deel == "blok":
        return f"{kern.getal(n)} geblokkeerde pakketten op {dagen} dag(en), {wanneer}"
    if deel == "blocklist":
        return f"op {dagen} dag(en) contact met IP's van de CrowdSec-blocklist, {wanneer}" + (" — P2P-toestel: sterk gedempt" if is_p2p else "")
    if deel == "dreiging":
        return f"{len(i['x']) or n} melding(en)/adres(sen) van dreigingslijsten: {kern.clip('; '.join(x), 200)}"
    if deel in ("malware", "valstrik"):
        return f"{dagen} dag(en), {wanneer}: {kern.clip('; '.join(x), 160)}"
    if deel == "beacon":
        return f"regelmatig verkeer naar dezelfde bestemming op {dagen} dag(en), {wanneer}" + (" — P2P-toestel: gedempt" if is_p2p else "")
    if deel == "lateraal":
        return f"nieuwe interne verbindingen: {', '.join(x)}"
    if deel == "landen":
        return f"{len(i['x'])} nieuw(e) land(en): {', '.join(x)}" + (" — P2P-toestel: sterk gedempt" if is_p2p else "")
    if deel == "dns":
        return f"eigen DNS-server(s): {', '.join(x)}"
    if deel == "quarantaine":
        return f"stond in quarantaine ({', '.join(str(v) for v in x if v) or 'zonder reden'}), {wanneer}"
    if deel == "jacht":
        return f"AI-onderzoek: {', '.join(x) or 'open hypothese'}, {wanneer}"
    if deel == "hoog":
        return f"{n} melding(en): {kern.clip('; '.join(x), 140)}"
    if deel == "nieuw":
        return "nieuw toestel, nog niet als 'bekend' gemarkeerd"
    if deel == "patroon":
        return f"{len(i['x'])} detectie(s): {kern.clip('; '.join(x), 200)}"
    return f"{dagen} dag(en), {wanneer}"


def reeks(c, dev, dagen=30):
    d0 = kern.dag_plus(kern.dag(), -dagen)
    return [dict(r) for r in c.execute("SELECT dag, score, rang, gedrag FROM risico_dag WHERE dev=? AND dag>=? ORDER BY dag", (dev, d0))]


def koploper_reeks(c, dev):
    """Aantal opeenvolgende dagen (tot vandaag) dat dit toestel het meest verdacht was."""
    n, d = 0, kern.dag()
    while n < 400:
        r = c.execute("SELECT rang, score FROM risico_dag WHERE dag=? AND dev=?", (d, dev)).fetchone()
        if not r or r["rang"] != 1 or (r["score"] or 0) < 10:
            break
        n += 1
        d = kern.dag_plus(d, -1)
    return n


def lijst(c, c1, topo=None):
    app = kern.apparaten(c1)
    week = kern.dag_plus(kern.dag(), -7)
    oud = {r["dev"]: r["score"] for r in c.execute("SELECT dev, score FROM risico_dag WHERE dag=?", (week,))}
    out = []
    for r in c.execute("SELECT * FROM risico ORDER BY rang"):
        d = app.get(r["dev"]) or {}
        out.append({"ip": r["dev"], "naam": kern.kortnaam(r["dev"], app), "score": r["score"], "niveau": niveau(r["score"]),
                    "rang": r["rang"], "delen": json.loads(r["delen"] or "[]"), "gedrag": r["gedrag"], "gedrag_tekst": r["gedrag_tekst"],
                    "p2p": bool(r["p2p"]), "vorige_week": oud.get(r["dev"]), "bekend": bool(d.get("bekend")),
                    "vlan": topo.netnaam(r["dev"]) if topo else "", "mac": d.get("mac", ""), "vendor": d.get("vendor", ""),
                    "laatst": d.get("laatst", 0), "ts": r["ts"]})
    if out and out[0]["score"] >= 10:
        out[0]["koploper_dagen"] = koploper_reeks(c, out[0]["ip"])
    return out
