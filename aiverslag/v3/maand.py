# v3/maand.py — 📅 maandelijks gezondheidsrapport: score, incidenten, oorzaken, toestellen, nieuw, AI-kwaliteit.
#  Op de 1e van de maand (of de eerste meting daarna) wordt de vorige maand vastgelegd; de lopende maand is live op te vragen.
import json, time, calendar
from collections import Counter

from v2 import kern, geo


def grenzen(maand):
    j, m = (int(x) for x in maand.split("-"))
    kern.env_laden()
    van = int(time.mktime((j, m, 1, 0, 0, 0, 0, 0, -1)))
    j2, m2 = (j + 1, 1) if m == 12 else (j, m + 1)
    tot = int(time.mktime((j2, m2, 1, 0, 0, 0, 0, 0, -1)))
    return van, tot


def huidige():
    return kern.dag()[:7]


def vorige(maand):
    j, m = (int(x) for x in maand.split("-"))
    return f"{j - 1}-12" if m == 1 else f"{j}-{m - 1:02d}"


def bouw(c, c1, maand=None):
    maand = maand or huidige()
    van, tot = grenzen(maand)
    d0, d1 = kern.dag(van), kern.dag(tot - 1)
    app = kern.apparaten(c1)
    sc = [dict(r) for r in c.execute("SELECT dag, score FROM score_dag WHERE dag BETWEEN ? AND ? ORDER BY dag", (d0, d1))]
    scores = [x["score"] for x in sc if x["score"] is not None]
    vsc = [x["score"] for x in c.execute("SELECT score FROM score_dag WHERE dag BETWEEN ? AND ?", (kern.dag(grenzen(vorige(maand))[0]),
                                                                                                   kern.dag(grenzen(vorige(maand))[1] - 1)))]
    inc = [dict(r) for r in c.execute("SELECT id, titel, ernst, vertrouwen, prio, label, status, eerst, laatst FROM incident "
                                      "WHERE laatst>=? AND eerst<? ORDER BY prio DESC", (van, tot))]
    _h, _m = kern.EF("V3_HOOG_PRIO", 5.6), kern.EF("V3_MIDDEN_PRIO", 2.5)          # ext42: drempels i.p.v. vaste 5,6/2,5 (bijsturing)
    banden = Counter("hoog" if i["prio"] >= _h else "midden" if i["prio"] >= _m else "laag" for i in inc)
    oorz = [dict(r) for r in c.execute("SELECT label, status, vertrouwen, gevolgen, eerst FROM oorzaak WHERE ts>=? AND eerst<? ORDER BY vertrouwen DESC",
                                       (van, tot))]
    for o in oorz:
        o["n"] = len(json.loads(o.pop("gevolgen") or "[]"))
    oorz = [o for o in oorz if o["n"] >= 2][:6]
    risk = [dict(r) for r in c.execute("SELECT dev, MAX(score) AS max, AVG(score) AS gem FROM risico_dag WHERE dag BETWEEN ? AND ? GROUP BY dev "
                                       "ORDER BY max DESC LIMIT 5", (d0, d1))]
    for r in risk:
        r["naam"] = kern.kortnaam(r["dev"], app)
    ev = Counter()
    for r in c.execute("SELECT soort, COUNT(*) FROM gebeurtenis WHERE ts>=? AND ts<? GROUP BY soort", (van, tot)):
        ev[r[0]] = r[1]
    det = Counter()
    for r in c.execute("SELECT soort, COUNT(*) FROM detectie WHERE eerst>=? AND eerst<? GROUP BY soort", (van, tot)):
        det[r[0]] = r[1]
    aanp = Counter()
    for r in c.execute("SELECT sev_ai, sev_nieuw FROM oordeel_log WHERE ts>=? AND ts<?", (van, tot)):
        if r["sev_ai"] != r["sev_nieuw"]:
            aanp["verlaagd" if ("laag", "midden", "hoog").index(r["sev_nieuw"]) < ("laag", "midden", "hoog").index(r["sev_ai"]) else "verhoogd"] += 1
    conf = c.execute("SELECT COUNT(*) FROM conflict WHERE eerst>=? AND eerst<?", (van, tot)).fetchone()[0]
    meld = 0
    if c1 is not None:
        try:
            meld = c1.execute("SELECT COUNT(*) FROM push_log WHERE ts>=? AND ts<? AND alarm=1", (van, tot)).fetchone()[0]
        except Exception:
            pass
    landen = [dict(r) | {"naam": geo.naam(r["land"]), "vlag": geo.vlag(r["land"])} for r in
              c.execute("SELECT land, eerst FROM land_eerst WHERE eerst>=? AND eerst<? ORDER BY eerst", (van, tot))]
    apps = c.execute("SELECT COUNT(*) FROM app_eerst WHERE eerst>=? AND eerst<?", (van, tot)).fetchone()[0]
    doms = c.execute("SELECT COUNT(*) FROM dns_dom WHERE eerst>=? AND eerst<?", (van, tot)).fetchone()[0]
    herst = [dict(r) for r in c.execute("SELECT ts, tekst FROM gebeurtenis WHERE soort='herstart' AND ts>=? AND ts<? ORDER BY ts", (van, tot))]
    gem = round(sum(scores) / len(scores), 1) if scores else None
    vgem = round(sum(vsc) / len(vsc), 1) if vsc else None
    samenvatting = []
    if gem is not None:
        samenvatting.append(f"Netwerkscore gemiddeld {kern.getal(gem, 1)}" + (f" (vorige maand {kern.getal(vgem, 1)})" if vgem is not None else ""))
    samenvatting.append(("geen incidenten" if not inc else "1 incident" if len(inc) == 1 else f"{len(inc)} incidenten")
                        + (f", waarvan {banden['hoog']} met hoge prioriteit" if banden["hoog"] else ""))
    if oorz:
        samenvatting.append((f"1 storing die meerdere meldingen veroorzaakte ({oorz[0]['label']})" if len(oorz) == 1 else
                             f"{len(oorz)} storingen die meerdere meldingen veroorzaakten (o.a. {oorz[0]['label']})"))
    if aanp:
        samenvatting.append(f"de bewijscontrole zette {aanp['verlaagd']} AI-oordeel{'' if aanp['verlaagd'] == 1 else 'en'} lager en {aanp['verhoogd']} hoger")
    return {"maand": maand, "van": van, "tot": tot, "live": maand == huidige(), "score": {"gem": gem, "min": min(scores) if scores else None,
            "max": max(scores) if scores else None, "vorige_gem": vgem, "reeks": [[x["dag"], x["score"]] for x in sc]},
            "incidenten": {"n": len(inc), "banden": dict(banden), "top": inc[:6], "vals": sum(1 for i in inc if i["label"] == "vals"),
                           "terecht": sum(1 for i in inc if i["label"] == "terecht")},
            "oorzaken": oorz, "toestellen": risk, "gebeurtenissen": dict(ev), "detecties": dict(det), "aanpassingen": dict(aanp),
            "conflicten": conf, "meldingen": meld, "nieuwe_landen": landen, "nieuwe_apps": apps, "nieuwe_domeinen": doms, "herstarts": herst,
            "samenvatting": ("; ".join(samenvatting) + ".")[:1].upper() + ("; ".join(samenvatting) + ".")[1:]}


def bewaar_maandelijks(c, c1):
    vm = vorige(huidige())
    if c.execute("SELECT 1 FROM maand WHERE maand=?", (vm,)).fetchone():
        return None
    eerste = kern.mget(c, "eerste_meting") or kern.nu()
    if eerste >= grenzen(vm)[1]:
        return None                    # Inzicht bestond die maand nog niet
    d = bouw(c, c1, vm)
    c.execute("INSERT OR REPLACE INTO maand(maand, ts, data) VALUES(?,?,?)", (vm, kern.nu(), kern.jd(d)))
    c.commit()
    return {"maand": vm}


def lees(c, c1, maand=None):
    maand = maand or huidige()
    if maand != huidige():
        r = c.execute("SELECT data FROM maand WHERE maand=?", (maand,)).fetchone()
        if r:
            return json.loads(r["data"])
    return bouw(c, c1, maand)


def maanden(c):
    m = [r[0] for r in c.execute("SELECT maand FROM maand ORDER BY maand DESC LIMIT 12")]
    h = huidige()
    return [h] + [x for x in m if x != h]
