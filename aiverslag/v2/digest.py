# v2/digest.py — 🌅 "Wat veranderde vandaag?": elke ochtend om 07:00 vastgelegd, live op te vragen.
#  Alleen tellers en lijstjes, geen AI-uitleg: mensen zien zelf snel wat afwijkt. Elk getal krijgt het gemiddelde
#  van de vorige 7 overzichten erbij ("22 nieuwe domeinen — gemiddeld 15").
import json

from . import kern, geo  # noqa: F401

ENT_LABELS = {"port": "nieuwe poorten per toestel", "dst": "nieuwe bestemmingen", "dns": "nieuwe domeinen", "domain": "nieuwe domeinen",
              "domein": "nieuwe domeinen", "app": "nieuwe apps", "land": "nieuwe landen", "proto": "nieuwe protocollen", "asn": "nieuwe netwerken"}


def venster(ts=None, live=False):
    """(van, tot, dag): het overzicht van dag D loopt van D-1 07:00 tot D 07:00; live = sinds de laatste 07:00 tot nu."""
    ts = ts or kern.nu()
    d = kern.dag(ts)
    zeven = kern.dagstart(d) + kern.EI("INZ_DIGEST_UUR", 7) * 3600
    if live:
        van = zeven if ts >= zeven else zeven - 86400
        return van, ts, d
    if ts < zeven:
        d = kern.dag_plus(d, -1)
        zeven = kern.dagstart(d) + kern.EI("INZ_DIGEST_UUR", 7) * 3600
    return zeven - 86400, zeven, d


def maak(c, c1, ts=None, live=False):
    van, tot, d = venster(ts, live)
    app = kern.apparaten(c1)
    T = []

    def teller(k, label, items, ernst="info", n=None):
        T.append({"k": k, "label": label, "n": len(items) if n is None else n, "items": items[:12], "ernst": ernst})

    # toestellen
    nieuw = sorted((v for v in app.values() if van <= (v.get("eerst") or 0) < tot and ":" not in v["ip"]), key=lambda v: v.get("eerst") or 0)
    teller("toestellen", "nieuwe toestellen",
           [f"{kern.toon(v['ip'], app)}" + (f" — {v['vendor']}" if v.get("vendor") else "") + (f" [{v['intf']}]" if v.get("intf") else "")
            for v in nieuw], "midden" if nieuw else "info")

    def geb(soorten):
        q = "SELECT ts, soort, tekst FROM gebeurtenis WHERE ts>=? AND ts<? AND soort IN (%s) ORDER BY ts" % ",".join("?" * len(soorten))
        return [dict(r) for r in c.execute(q, (van, tot, *soorten))]

    landen = geb(("land_nieuw", "dev_land_nieuw"))
    teller("landen", "eerste keer verkeer met een land", [f"{kern.tijdstip(x['ts'], False)} {x['tekst']}" for x in landen],
           "midden" if any(x["soort"] == "dev_land_nieuw" for x in landen) else "info")
    blok = geb(("geblokkeerd", "vrijgegeven", "vrijgeven_mislukt"))
    teller("blokkades", "eigen toestellen geblokkeerd of vrijgegeven", [f"{kern.tijdstip(x['ts'], False)} {'🚫' if x['soort'] == 'geblokkeerd' else '🔓' if x['soort'] == 'vrijgegeven' else '⚠️'} {x['tekst']}"
                                                                        for x in blok], "midden" if any(x["soort"] == "geblokkeerd" for x in blok) else "info")
    intern = geb(("paar_nieuw", "scan_intern"))
    teller("intern", "nieuwe verbindingen tussen VLAN's", [f"{kern.tijdstip(x['ts'], False)} {x['tekst']}" for x in intern],
           "hoog" if any(x["soort"] == "scan_intern" for x in intern) else ("midden" if intern else "info"))
    asn = [dict(r) for r in c.execute("SELECT dev, asn, naam, eerst FROM dev_asn WHERE eerst>=? AND eerst<? ORDER BY eerst", (van, tot))]
    eerste = kern.mget(c, "eerste_meting") or 0
    if eerste and eerste > van - 3 * 86400:
        asn_items = ["nog aan het leren (eerste dagen)"]
        asn_n = 0
    else:
        asn_items = [f"{kern.kortnaam(x['dev'], app)} → AS{x['asn']} {x['naam']}" for x in asn]
        asn_n = len(asn)
    teller("netwerken", "nieuwe bestemmingsnetwerken (ASN)", asn_items, "info", asn_n)

    # v1: regels, ent_seen, certificaten, meldingen
    regels, ent, cert, meld = [], {}, [], []
    if c1 is not None:
        try:
            for r in c1.execute("SELECT ts, gebruiker, samenvatting, besch, verdacht FROM cfg_wijz WHERE ts>=? AND ts<? ORDER BY ts", (van, tot)):
                regels.append(f"{kern.tijdstip(r['ts'], False)} {r['gebruiker'] or '?'}: {kern.clip(r['samenvatting'] or r['besch'], 140)}"
                              + (" ⚠️ verdacht" if r["verdacht"] else ""))
        except Exception:
            pass
        try:
            for r in c1.execute("SELECT kind, COUNT(*) FROM ent_seen WHERE first_ts>=? AND first_ts<? GROUP BY kind", (van, tot)):
                ent[r[0]] = r[1]
        except Exception:
            pass
        try:
            for r in c1.execute("SELECT key, titel, first_seen FROM f_domein WHERE first_seen>=? AND first_seen<?", (van, tot)):
                if any(w in (r["key"] or "") + (r["titel"] or "").lower() for w in ("cert", "ct:", "certificaat")):
                    cert.append(kern.clip(r["titel"], 140))
        except Exception:
            pass
        try:
            for r in c1.execute("SELECT ts, titel, alarm FROM push_log WHERE ts>=? AND ts<? ORDER BY ts", (van, tot)):
                meld.append(f"{kern.tijdstip(r['ts'], False)} {'🚨 ' if r['alarm'] else ''}{kern.clip(r['titel'], 120)}")
        except Exception:
            pass
    teller("regels", "firewallwijzigingen", regels, "midden" if any("verdacht" in x for x in regels) else "info")
    teller("blootstelling", "nieuwe publieke blootstellingen", [x["tekst"] for x in geb(("bloot",)) if "Nieuw publiek" in x["tekst"]],
           "midden")
    teller("certificaten", "nieuwe certificaten", cert)
    for kind, n in sorted(ent.items(), key=lambda x: -x[1]):
        teller(f"ent:{kind}", ENT_LABELS.get(kind, f"nieuw: {kind}"), [], "info", n)
    teller("meldingen", "meldingen naar je telefoon", meld, "midden" if meld else "info")

    # bevindingen: nieuwe hoog-items en verdwenen
    nieuw_hoog = [dict(r) for r in c.execute("SELECT cat, key, titel FROM bev_item WHERE max_sev=2 AND eerst>=? AND eerst<?", (van, tot))]
    teller("hoog", "nieuwe ernstige bevindingen", [x["titel"] for x in nieuw_hoog], "hoog" if nieuw_hoog else "info")
    weg = [dict(r) for r in c.execute("SELECT titel FROM bev_item WHERE max_sev=2 AND laatst>=? AND laatst<?", (van - 86400, van))]
    teller("opgelost", "ernstige bevindingen die verdwenen", [x["titel"] for x in weg])

    # gedrag, herstarts, voorspellingen
    gedrag = geb(("gedrag",))
    teller("gedrag", "sterke gedragsveranderingen", [f"{kern.tijdstip(x['ts'], False)} {x['tekst']}" for x in gedrag],
           "midden" if gedrag else "info")
    teller("herstarts", "herstarts", [x["tekst"] for x in geb(("herstart",))])
    trend = (kern.mget(c, "trend_laatst") or {}).get("items", [])
    teller("vooruitblik", "voorspelde problemen", [t.get("zin") or t["tekst"] for t in trend if t.get("waarschuwing")],
           "midden" if any(t.get("waarschuwing") for t in trend) else "info")

    # risico en score: vergelijking met gisteren
    gisteren = kern.dag_plus(d, -1)
    top = [dict(r) for r in c.execute("SELECT dev, score, rang FROM risico_dag WHERE dag=? ORDER BY rang LIMIT 3", (d,))]
    if not top:
        top = [dict(r) for r in c.execute("SELECT dev, score, rang FROM risico ORDER BY rang LIMIT 3")]
    oud = {r["dev"]: r["score"] for r in c.execute("SELECT dev, score FROM risico_dag WHERE dag=?", (gisteren,))}
    risico = []
    for x in top:
        if (x["score"] or 0) < 1:
            continue
        delta = (x["score"] - oud[x["dev"]]) if x["dev"] in oud else None
        risico.append(f"{kern.toon(x['dev'], app)}: {kern.getal(round(x['score']))}" +
                      (f" ({'+' if delta >= 0 else ''}{kern.getal(round(delta))})" if delta is not None and abs(delta) >= 1 else ""))
    s_nu = c.execute("SELECT score FROM score_dag WHERE dag<=? ORDER BY dag DESC LIMIT 1", (d,)).fetchone()
    s_oud = c.execute("SELECT score FROM score_dag WHERE dag<=? ORDER BY dag DESC LIMIT 1", (gisteren,)).fetchone()

    # vergelijking met de vorige 7 overzichten
    gem = {}
    for r in c.execute("SELECT data FROM digest WHERE dag<? ORDER BY dag DESC LIMIT 7", (d,)):
        try:
            for t in json.loads(r["data"]).get("tellers", []):
                gem.setdefault(t["k"], []).append(t["n"])
        except Exception:
            continue
    for t in T:
        xs = gem.get(t["k"])
        t["gem"] = round(sum(xs) / len(xs), 1) if xs and len(xs) >= 3 else None
        t["afwijkend"] = bool(t["gem"] is not None and t["n"] >= max(3, 2 * t["gem"] + 2))
    belangrijk = [t for t in T if t["n"] and t["ernst"] in ("hoog", "midden")]
    kort = ", ".join(f"{t['n']} {t['label']}" for t in (belangrijk or [t for t in T if t["n"]])[:5]) or "niets bijzonders"
    return {"dag": d, "van": van, "tot": tot, "live": live, "tellers": T, "risico_top": risico,
            "score": s_nu["score"] if s_nu else None, "score_gisteren": s_oud["score"] if s_oud else None, "samenvatting": kort,
            "ts": kern.nu()}


def bewaar_ochtend(c, c1):
    """Om 07:00 (of de eerste meting daarna): het overzicht van vandaag vastleggen, één keer per dag."""
    ts = kern.nu()
    van, tot, d = venster(ts, False)
    if ts < tot or c.execute("SELECT 1 FROM digest WHERE dag=?", (d,)).fetchone():
        return None
    res = maak(c, c1, ts, False)
    c.execute("INSERT OR REPLACE INTO digest(dag, ts, data) VALUES(?,?,?)", (d, ts, kern.jd(res)))
    c.commit()
    return res


def lees(c, d):
    r = c.execute("SELECT data FROM digest WHERE dag=?", (d,)).fetchone()
    return json.loads(r["data"]) if r else None


def dagen(c, n=14):
    return [r[0] for r in c.execute("SELECT dag FROM digest ORDER BY dag DESC LIMIT ?", (n,))]
