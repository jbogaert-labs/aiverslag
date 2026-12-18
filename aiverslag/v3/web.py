# v3/web.py — API voor de nieuwe delen van 🔭 Inzicht (incidenten, oorzaken, patronen, AI-controle, maandrapport, geblokkeerde toestellen).
#  Zelfde beveiliging als v2 (guard van app.py + kop X-Inzicht voor POST); ingehaakt via ext38.routes(app, guard).
import re, json

from v2 import kern, web as w2, geo, stroom, topo as topomod, opn as opnmod  # noqa: F401
from . import incident, oorzaak, oordeel, consistentie, patroon, kwaliteit, maand, bronnen, beleid, appid, verbanden, bewijs, dga, blokkade


def _ip(req):
    ip = req.query_params.get("ip") or ""
    if not kern.is_ip(ip):
        raise ValueError("ongeldig IP-adres")
    return ip


def soc(req, body):
    with kern.verbindingen() as (c, c1):
        inc = incident.lijst(c, dagen=7)
        open_ = [i for i in inc if i["status"] == "open"]
        oorz = [o for o in oorzaak.lijst(c) if len(o["gevolgen"]) >= 2]
        ords = [dict(r) for r in c.execute("SELECT sev_ai, sev_nieuw, vertrouwen, claim FROM oordeel")]
        S = oordeel.SEV
        verlaagd = sum(1 for o in ords if S.index(o["sev_nieuw"]) < S.index(o["sev_ai"]))
        verhoogd = sum(1 for o in ords if S.index(o["sev_nieuw"]) > S.index(o["sev_ai"]))
        conf = [dict(r) for r in c.execute("SELECT status, COUNT(*) AS n FROM conflict WHERE status<>'verdwenen' GROUP BY status")]
        det = c.execute("SELECT COUNT(*) FROM detectie WHERE status='open' AND laatst>=?", (kern.nu() - 24 * 3600,)).fetchone()[0]
        return {"incidenten": open_[:6], "incidenten_n": len(open_), "stil": len([i for i in inc if i["status"] == "stil"]),
                "oorzaken": [{"id": o["id"], "label": o["label"], "status": o["status"], "vertrouwen": o["vertrouwen"], "n": len(o["gevolgen"]),
                              "oplossing": o["oplossing"]} for o in oorz[:5]],
                "controle": {"oordelen": len(ords), "verlaagd": verlaagd, "verhoogd": verhoogd,
                             "zonder_bewijs": sum(1 for o in ords if o["sev_ai"] == "hoog" and (o["vertrouwen"] or 0) <= 3),
                             "conflicten": {x["status"]: x["n"] for x in conf}},
                "detecties_24u": det, "bronnen": {k: {"ok": v.get("ok"), "fout": v.get("fout"), "ts": v.get("ts"), "nooit": v.get("nooit")}
                                                  for k, v in bronnen.alle_status(c).items()},
                "blokkades": blokkade.samenvatting(c), "run": kern.mget(c, "v3_run"), "timer": kern.mget(c, "v3_timer")}


def incidenten(req, body):
    with kern.verbindingen() as (c, c1):
        return {"incidenten": incident.lijst(c, dagen=int(req.query_params.get("dagen") or 30)), "fasen": incident.FASEN}


def incident_detail(req, body):
    iid = req.query_params.get("id") or ""
    if not re.fullmatch(r"inc-[0-9a-f]{6,16}", iid):
        raise ValueError("ongeldig incident")
    with kern.verbindingen() as (c, c1):
        x = incident.lees(c, iid)
        if not x:
            raise ValueError("onbekend incident")
        x["bewijs_kort"] = bewijs.kort(x["bewijs"], 8)
        x["bronnen"] = [bewijs.FAM.get(f, f) for f in bewijs.onafhankelijk(x["bewijs"])]
        x["claim_label"] = bewijs.CLAIMS.get(x["claim"], ("?",))[0]
        x["conclusie"] = bewijs.conclusie(x["claim"], x["vertrouwen"], graad=x.get("graad"))
        x["fam"] = bewijs.FAM
        return x


def oorzaken(req, body):
    with kern.verbindingen() as (c, c1):
        alle = oorzaak.lijst(c, ook_oud=True)
        actief = [o for o in alle if o["actief"]]
        return {"groepen": [o for o in actief if len(o["gevolgen"]) >= 2 or o["comp"] in oorzaak.VERONDERSTELD],
                "los": [o for o in actief if len(o["gevolgen"]) < 2 and o["comp"] not in oorzaak.VERONDERSTELD],
                "vroeger": [o for o in alle if not o["actief"] and len(o["gevolgen"]) >= 2][:10],
                "verbanden": verbanden.lijst(c), "regels": [{"oorzaak": a, "gevolg": b, "uitleg": u} for a, b, _, u in oorzaak.REGELS]}


def controle(req, body):
    with kern.verbindingen() as (c, c1):
        st = kwaliteit.stats(c, c1)
        st["oordelen"] = [o for o in oordeel.lijst(c, c1) if o["claim"] != "ruis" or o["sev_nieuw"] != o["sev_ai"]][:80]
        st["conflicten_lijst"] = consistentie.lijst(c)[:40]
        st["fam"] = bewijs.FAM
        return st


def patronen(req, body):
    with kern.verbindingen() as (c, c1):
        t = topomod.voor_web(c, c1)
        return {"detecties": patroon.lijst(c, c1, dagen=int(req.query_params.get("dagen") or 7)),
                "normaal": [d for d in patroon.lijst(c, c1, dagen=30, ook_normaal=True) if d["status"] == "normaal"][:20],
                "beleid": beleid.voorstellen(c, c1, t), "apps": appid.netwerk(c), "bronnen": bronnen.alle_status(c),
                "dga": dga.uitleg(), "iconen": patroon.ICOON}


def dns(req, body):
    with kern.verbindingen() as (c, c1):
        app = kern.apparaten(c1)
        t24 = kern.nu() - 24 * 3600
        top = [dict(r) for r in c.execute("SELECT dom, COUNT(*) AS n, COUNT(DISTINCT dev) AS devs, SUM(rcode='NXDOMAIN') AS nx, SUM(blok) AS blok "
                                          "FROM dns_q WHERE ts>=? GROUP BY dom ORDER BY n DESC LIMIT 25", (t24,))]
        nieuw = [dict(r) for r in c.execute("SELECT dom, eerst, n, nx, devs FROM dns_dom WHERE eerst>=? ORDER BY eerst DESC LIMIT 60", (t24,))]
        for x in nieuw:
            devs = json.loads(x.pop("devs") or "[]")
            x["toestellen"] = [kern.kortnaam(d, app) if d != "firewall" else "firewall" for d in devs[:3]]
            x["willekeur"] = dga.willekeur(x["dom"], c)
        nieuw.sort(key=lambda x: -x["willekeur"])
        per_dev = [dict(r) | {"naam": kern.kortnaam(r["dev"], app)} for r in
                   c.execute("SELECT dev, SUM(n) AS n, SUM(nx) AS nx, SUM(blok) AS blok, SUM(nieuw) AS nieuw FROM dns_dag WHERE dag>=? GROUP BY dev "
                             "ORDER BY n DESC LIMIT 30", (kern.dag_plus(kern.dag(), -1),))]
        return {"top": top, "nieuw": nieuw[:40], "per_toestel": per_dev, "bron": bronnen.alle_status(c).get("dns"), "dga": dga.uitleg()}


def toestel3(req, body):
    ip = _ip(req)
    with kern.verbindingen() as (c, c1):
        inc = [i for i in incident.lijst(c, dagen=60) if i["ent"] == ip]
        det = [d for d in patroon.lijst(c, c1, dagen=30, ook_normaal=True) if d["dev"] == ip]
        cont = [dict(r) | {"vlag": geo.vlag(r["land"]), "lijsten": ""} for r in
                c.execute("SELECT ip, poort, proto, richting, eerst, laatst, n, up, down, land, asn, app FROM contact WHERE dev=? AND laatst>=? "
                          "ORDER BY up+down DESC LIMIT 25", (ip, kern.nu() - 7 * 86400))]
        from v2 import feeds
        for x in cont:
            x["lijsten"] = feeds.label(feeds.zoek(x["ip"]))
        dnsd = [dict(r) for r in c.execute("SELECT dom, COUNT(*) AS n, SUM(rcode='NXDOMAIN') AS nx, MAX(ts) AS laatst FROM dns_q WHERE dev=? AND ts>=? "
                                           "GROUP BY dom ORDER BY n DESC LIMIT 20", (ip, kern.nu() - 24 * 3600))]
        blok = next((d for d in blokkade.lijst(c) if d["ip"] == ip), None)
        return {"ip": ip, "apps": appid.profiel(c, ip), "incidenten": inc, "detecties": det, "contacten": cont, "dns": dnsd,
                "blokkade": {k: blok[k] for k in ("toestand", "advies", "advies_tekst")} | {"door": [m["label"] for m in blok["mechanismen"]]}
                if blok else None}


def maandrapport(req, body):
    m = req.query_params.get("m") or ""
    if m and not re.fullmatch(r"20\d\d-(0[1-9]|1[0-2])", m):
        raise ValueError("ongeldige maand")
    with kern.verbindingen() as (c, c1):
        d = maand.lees(c, c1, m or None)
        d["maanden"] = maand.maanden(c)
        return d


def blokkades(req, body):
    with kern.verbindingen() as (c, c1):
        st = bronnen.alle_status(c)
        rg = kern.mget(c, "blok_regels") or {}
        l = blokkade.lijst(c)
        vol = [d for d in l if d["toestand"] in ("volledig", "mogelijk")]
        return {"toestellen": l, "geschiedenis": blokkade.geschiedenis(c, 40),
                "tel": {"volledig": sum(1 for d in l if d["toestand"] == "volledig"), "mogelijk": sum(1 for d in l if d["toestand"] == "mogelijk"),
                        "gedeeltelijk": sum(1 for d in l if d["toestand"] == "gedeeltelijk"),
                        "onterecht": sum(1 for d in vol if d["advies"] == "vrijgeven")},
                "bronnen": {k: st.get(k) for k in ("pftabel", "maltrail", "crowdsec")},
                "regels": {"bron": rg.get("bron"), "fout": rg.get("fout"), "n": len(rg.get("regels") or [])},
                "tabellen": (kern.mget(c, "pf_tabellen") or {}).get("namen") or [],
                "acties": kern.aan("V3_ACTIES", True), "regels_knop": kern.aan("V3_REGELS", False),
                "schrijfsleutel": "OPN_KEY_RW" if kern.E("OPN_KEY_RW") else ("OPN_KEY" if kern.E("OPN_KEY") else None),
                "vrij": blokkade.vrijgegeven(c), "vrijhouden": kern.mget(c, "vrijhouden") or {}, "lus": blokkade.lus_status(),
                "fam": bewijs.FAM}


def blokkade_detail(req, body):
    ip = req.query_params.get("ip") or ""
    if not blokkade.geldig_ip(ip):
        raise ValueError("ongeldig IP-adres")
    with kern.verbindingen() as (c, c1):
        t = topomod.voor_web(c, c1)
        lst = [d for d in blokkade.vaststellen(c, c1, None, t, alleen=ip)]
        live, live_fout = None, None
        if req.query_params.get("live") == "1":
            cl = opnmod.maak()
            if cl is None:
                live_fout = "geen OPNsense-API ingesteld"
            else:
                try:
                    namen = set((kern.mget(c, "pf_tabellen") or {}).get("namen") or [])
                    live = [{"tabel": x, "blok": x in namen or blokkade.tabel_soort(x) != "alias"} for x in blokkade.find_references(cl, ip)]
                except Exception as ex:
                    live_fout = bronnen._fout_tekst(ex)
        return {"ip": ip, "naam": kern.kortnaam(ip, kern.apparaten(c1)), "blokkade": lst[0] if lst else None, "live": live, "live_fout": live_fout,
                "geschiedenis": blokkade.geschiedenis(c, 20, ip), "vrij": blokkade.vrijgegeven(c).get(ip), "acties": kern.aan("V3_ACTIES", True),
                "fam": bewijs.FAM}


def bronstatus(req, body):
    with kern.verbindingen() as (c, c1):
        return {"bronnen": bronnen.alle_status(c), "run": kern.mget(c, "v3_run"), "timer": kern.mget(c, "v3_timer")}


# ---------------------------------------------------------------- POST
def p_incident_label(req, body):
    b = body or {}
    with kern.verbindingen() as (c, c1):
        return incident.label(c, str(b.get("id") or ""), str(b.get("label") or ""), kern.clip(b.get("notitie") or "", 200))


def p_detectie_normaal(req, body):
    b = body or {}
    sl = str(b.get("sleutel") or "")
    if not sl or len(sl) > 200:
        raise ValueError("ongeldige detectie")
    with kern.verbindingen() as (c, c1):
        if b.get("normaal", True):
            c.execute("INSERT OR REPLACE INTO label(sleutel, soort, label, ts, notitie) VALUES(?,?,?,?,?)", (sl, "detectie", "normaal", kern.nu(), ""))
            n = c.execute("UPDATE detectie SET status='normaal' WHERE sleutel=?", (sl,)).rowcount
        else:
            c.execute("DELETE FROM label WHERE sleutel=? AND soort='detectie'", (sl,))
            n = c.execute("UPDATE detectie SET status='open' WHERE sleutel=?", (sl,)).rowcount
        c.commit()
        return {"ok": bool(n)}


def p_beleid_negeer(req, body):
    vid = str((body or {}).get("id") or "")
    if not vid or len(vid) > 200:
        raise ValueError("ongeldig voorstel")
    with kern.verbindingen() as (c, c1):
        c.execute("INSERT OR REPLACE INTO label(sleutel, soort, label, ts, notitie) VALUES(?,?,?,?,?)", (vid, "beleid", "negeer", kern.nu(), ""))
        c.commit()
        return {"ok": True}


def p_blokkade_actie(req, body):
    b = body or {}
    ip, actie = str(b.get("ip") or ""), str(b.get("actie") or "")
    if not blokkade.geldig_ip(ip):
        raise ValueError("ongeldig IP-adres")
    if actie not in blokkade.ACTIES:
        raise ValueError("onbekende actie")
    with kern.verbindingen() as (c, c1):
        t = topomod.voor_web(c, c1)
        try:
            return blokkade.uitvoeren(c, c1, ip, actie, str(b.get("doel") or "")[:300], bool(b.get("forceer")),
                                      kern.clip(str(b.get("notitie") or ""), 200), t)
        except blokkade.Weiger as ex:
            return {"ok": False, "geweigerd": True, "bevestigen": ex.bevestigen, "melding": str(ex)}


def p_item_label(req, body):
    b = body or {}
    key, lbl = str(b.get("key") or ""), str(b.get("label") or "")
    if not key or len(key) > 300 or lbl not in ("terecht", "vals", ""):
        raise ValueError("ongeldig label")
    with kern.verbindingen() as (c, c1):
        if lbl:
            c.execute("INSERT OR REPLACE INTO label(sleutel, soort, label, ts, notitie) VALUES(?,?,?,?,?)", (f"item:{key}", "item", lbl, kern.nu(), ""))
        else:
            c.execute("DELETE FROM label WHERE sleutel=?", (f"item:{key}",))
        c.commit()
        return {"ok": True}


GET = {"soc": soc, "incidenten": incidenten, "incident": incident_detail, "oorzaken": oorzaken, "controle": controle, "patronen": patronen,
       "dns": dns, "toestel3": toestel3, "maand": maandrapport, "bronnen": bronstatus, "blokkades": blokkades, "blokkade": blokkade_detail}
POST = {"incident/label": p_incident_label, "detectie/normaal": p_detectie_normaal, "beleid/negeer": p_beleid_negeer, "item/label": p_item_label,
        "blokkade/actie": p_blokkade_actie}


def routes(app, guard):
    w2.registreer(app, guard, GET, POST)
    try:
        blokkade.start_lus()             # vrijhouden: toestellen die je vrijgaf uit BlocklistMaltrail houden
    except Exception as ex:
        kern.log("vrijhoud-lus niet gestart:", repr(ex))


def kort_extra(c, c1):
    """Voor /api/inzicht/kort (app-widget): top-incidenten en aantal oorzaken."""
    inc = [i for i in incident.lijst(c, dagen=3) if i["status"] == "open"][:3]
    n_oorz = sum(1 for r in c.execute("SELECT gevolgen FROM oorzaak WHERE actief=1") if len(json.loads(r[0] or "[]")) >= 2)
    st = blokkade.samenvatting(c)
    return {"incidenten": [{"id": i["id"], "titel": i["titel"], "ernst": i["ernst"], "vertrouwen": i["vertrouwen"], "prio": i["prio"]} for i in inc],
            "oorzaken": n_oorz, "geblokkeerd": {"volledig": st["volledig"], "onterecht": st["onterecht"],
                                                 "toestellen": [{"naam": d["naam"], "advies": d["advies"]} for d in st["toestellen"][:3]]}}
