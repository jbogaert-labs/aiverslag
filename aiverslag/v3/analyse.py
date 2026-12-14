# v3/analyse.py — de gedeelde analyseketen (in de 10-minutentaak voor 🔭 Inzicht, en in de AI-run vóór de samenvatting):
#  oorzaken → oordelen per item → conflicten → (in de run: AI-herbeoordeling + terugschrijven) → bewaren → incidenten.
import time

from v2 import kern
from . import bewijs, oordeel, consistentie, oorzaak, incident


def analyse(c, c1, items=None, feiten=None, modus="timer", cv1=None, herbeoordeel=None):
    t0 = time.time()
    bron = bewijs.Bron(c, c1)
    items = items if items is not None else kern.v1_items(c1)
    feiten = feiten or {}
    groepen = oorzaak.bereken(c, c1, items)
    oorz_key = oorzaak.per_key(groepen)
    oordelen = oordeel.alles(c, c1, items, feiten, oorz_key, bron)
    per_key = {o["key"]: o for o in oordelen}
    per_item = {it["key"]: it for it in items if it.get("key")}
    conf = consistentie.zoek(oordelen, per_item, feiten)
    open_ = consistentie.los_op(conf, per_key)
    n_ai, ai_s = 0, 0.0
    if open_ and herbeoordeel is not None:
        try:
            t1 = time.time()
            n_ai = herbeoordeel(open_, per_key) or 0
            ai_s = round(time.time() - t1, 1)
        except Exception as ex:
            kern.log("herbeoordeling:", repr(ex))
    st = {}
    if cv1 is not None:
        st = oordeel.terugschrijven(cv1, oordelen)
    conf_per_key = {}
    for cf in conf:
        for k in cf["keys"]:
            conf_per_key.setdefault(k, []).append({"id": cf["id"], "soort": cf["soort"], "label": cf["label"], "status": cf["status"]})
    oordeel.bewaar(c, oordelen, modus, conf_per_key)
    consistentie.bewaar(c, conf, modus)
    oorzaak.bewaar(c, groepen)
    voor_inc = oordelen
    if modus == "timer":
        # ext40: de run-oordelen (met ruwe feiten en AI-herbeoordeling) blijven staan, dus de incidenten rekenen er ook mee
        vast = oordeel.beschermd(c)
        if vast:
            voor_inc = [vast.get(o["key"], o) for o in oordelen]
    inc = incident.bereken(c, c1, voor_inc, bron)
    verlaagd = sum(1 for o in oordelen if oordeel.SEV.index(o["sev_nieuw"]) < oordeel.SEV.index(o["sev_ai"]))
    verhoogd = sum(1 for o in oordelen if oordeel.SEV.index(o["sev_nieuw"]) > oordeel.SEV.index(o["sev_ai"]))
    res = {"modus": modus, "oordelen": len(oordelen), "verlaagd": verlaagd, "verhoogd": verhoogd, "conflicten": len(conf),
           "conflicten_open": len([cf for cf in conf if cf["status"] == "open"]), "herbeoordeeld": n_ai, "herbeoordeling_s": ai_s,
           "oorzaken": len([g for g in groepen if len(g["gevolgen"]) >= 2]), "incidenten": len([i for i in inc if i["status"] == "open"]),
           "s": round(time.time() - t0, 2)}
    if st:
        res["terugschrijven"] = st
    try:
        from . import gateway
        gateway.vergeet()
    except Exception:
        pass
    return res
