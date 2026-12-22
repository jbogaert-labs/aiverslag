# v4/web.py — API van v4 (ingehaakt via ext39.routes(app, guard)) en het script van de startpagina (/start.js).
#  GET  /api/inzicht/start      alles voor de SOC-band op de startpagina in één oproep (dreigingsniveau, nu belangrijk, NGFW, bronnen)
#  GET  /api/inzicht/dreiging   het tabblad 🛰️ Dreiging in Inzicht (detecties per soort, bronnen, kwetsbaarheden, datalekken, spoofing …)
#  GET  /api/inzicht/opzoeken?q=  één IP, domein, CVE of certificaat-SHA1 (SSLBL) opzoeken in de gesynchroniseerde bronnen en de eigen metingen
#  POST /api/inzicht/dreiging/sync      feeds nu bijwerken (op de achtergrond)
#  POST /api/inzicht/dreiging/briefing  de dreigingsbriefing nu (opnieuw) maken (op de achtergrond)
#  Dezelfde guard en X-Inzicht-kop als de rest van Inzicht (v2/web.registreer).
import os, sys, json, time, threading, subprocess

from v2 import kern, web as w2, score, risico, topo as topomod, geo, feeds as v2feeds
from v3 import bewijs
from kern import web as kweb
from . import intel, bronnen, detect, ai

HIER = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HIER, "start.js")
DREIGING = {"phishing", "c2", "download", "malware", "spoofing", "exploit", "kwetsbaar", "lookalike"}
_CACHE = {}
_LOCK = threading.Lock()


def _gecachet(sleutel, sec, fn):
    with _LOCK:
        x = _CACHE.get(sleutel)
        if x and time.time() - x[0] < sec:
            return x[1]
    v = fn()
    with _LOCK:
        _CACHE[sleutel] = (time.time(), v)
    return v


def vergeet():
    with _LOCK:
        _CACHE.clear()


# ---------------------------------------------------------------- NGFW-tellers (24 u)
def ngfw(c):
    ts = kern.nu()
    t24 = ts - 24 * 3600
    vandaag = kern.dag(ts)
    uit = {}
    try:
        r = c.execute("SELECT SUM(n) AS n, SUM(nx) AS nx, SUM(blok) AS blok, SUM(nieuw) AS nieuw, COUNT(DISTINCT dev) AS devs FROM dns_dag WHERE dag=?",
                      (vandaag,)).fetchone()
        uit["dns"] = {k: r[k] or 0 for k in ("n", "nx", "blok", "nieuw", "devs")}
    except Exception:
        uit["dns"] = None
    try:
        r = c.execute("""SELECT SUM(CASE WHEN actie LIKE 'block%' OR actie='drop' THEN n ELSE 0 END) AS blok,
                         SUM(CASE WHEN richting='in' AND (actie LIKE 'block%' OR actie='drop') THEN n ELSE 0 END) AS blok_in,
                         SUM(CASE WHEN richting='uit' AND (actie LIKE 'block%' OR actie='drop') THEN n ELSE 0 END) AS blok_uit,
                         COUNT(DISTINCT src) AS bronnen FROM fw_log WHERE laatst>=?""", (t24,)).fetchone()
        uit["firewall"] = {k: r[k] or 0 for k in ("blok", "blok_in", "blok_uit", "bronnen")}
    except Exception:
        uit["firewall"] = None
    try:
        uit["crowdsec"] = {"alerts": c.execute("SELECT COUNT(*) FROM cs_alert WHERE ts>=?", (t24,)).fetchone()[0],
                           "bans": c.execute("SELECT COUNT(*) FROM cs_besluit WHERE gezien>=?", (t24,)).fetchone()[0]}
    except Exception:
        uit["crowdsec"] = None
    try:
        r = c.execute("SELECT SUM(n), COUNT(DISTINCT src) FROM mt_event WHERE laatst>=?", (t24,)).fetchone()
        uit["maltrail"] = {"n": r[0] or 0, "toestellen": r[1] or 0}
    except Exception:
        uit["maltrail"] = None
    try:
        r = c.execute("SELECT SUM(CASE WHEN dreiging=1 THEN n ELSE 0 END), SUM(CASE WHEN blok=1 THEN n ELSE 0 END) FROM zen_rec WHERE dag=?",
                      (vandaag,)).fetchone()
        uit["zenarmor"] = {"dreiging": r[0] or 0, "blok": r[1] or 0}
    except Exception:
        uit["zenarmor"] = None
    try:
        uit["detecties"] = c.execute("SELECT COUNT(*) FROM detectie WHERE status='open' AND laatst>=?", (t24,)).fetchone()[0]
    except Exception:
        uit["detecties"] = None
    return uit


def zonder_gegevens(b3st):
    """Waarom er nog niets te beoordelen is: 'sleutel' (de OPNsense-API is niet ingesteld), 'meting' (nog geen enkele bron gelezen), of ''."""
    if not all(str(kern.E(k) or "").strip() for k in ("OPN_URL", "OPN_KEY", "OPN_SECRET")):
        return "sleutel"
    return "" if any(v and (v.get("ok") or v.get("laatst_ok")) for v in b3st.values()) else "meting"


def niveau(sc, inc, dets, blok, bronfout, leeg=""):
    """Dreigingsniveau voor de band bovenaan: kritiek · verhoogd · waakzaam · normaal · onbekend (met de reden)."""
    if leeg and not inc and not dets:                     # niets gelezen is niet hetzelfde als niets gevonden
        return {"niveau": "onbekend", "redenen": ["OPNsense is nog niet gekoppeld" if leeg == "sleutel" else "nog geen meting van de firewall"]}
    redenen = []
    laag = bool(sc) and sc.get("score") is not None and sc["score"] < 75        # 0 is ook een score
    hoog_inc = [i for i in inc if (i.get("prio") or 0) >= 7]
    dreig = [d for d in dets if d["claim"] in DREIGING and "tegengehouden" not in (d.get("uitleg") or "")]
    def kort(lijst, enkel, meer):
        return (f"{len(lijst)} {meer}: " if len(lijst) > 1 else f"{enkel}: ") + kern.clip(lijst[0]["titel"], 72)
    zwaar = [d for d in dreig if d["prio"] >= 6]
    if hoog_inc or zwaar:
        n = "kritiek"
        if hoog_inc:
            redenen.append(kort(hoog_inc, "incident", "ernstige incidenten"))
        if zwaar:
            redenen.append(kort(zwaar, "dreiging", "ernstige dreigingen"))
    elif inc or any(d["prio"] >= 4 for d in dreig):
        n = "verhoogd"
        if inc:
            redenen.append(kort(inc, "incident", "open incidenten"))
        mid = [d for d in dreig if d["prio"] >= 4]
        if mid:
            redenen.append(kort(mid, "dreiging", "dreigingen"))
    elif laag or dets or blok.get("volledig") or bronfout:
        n = "waakzaam"
        if laag:
            redenen.append(f"netwerkscore {sc.get('score')}/100")
        if dets:
            redenen.append(f"{len(dets)} aandachtspunt(en) van de dreigingsanalyse")
        if blok.get("volledig"):
            redenen.append(f"{blok['volledig']} eigen toestel(len) geblokkeerd")
        if bronfout:
            redenen.append(f"{bronfout} bron(nen) werken niet")
    else:
        n = "normaal"
        redenen.append("geen open incidenten of nieuwe dreigingen")
    return {"niveau": n, "redenen": redenen[:2]}


def _start():
    from v3 import incident, blokkade, bronnen as b3
    with kern.verbindingen() as (c, c1):
        sc = score.laatste(c) or {}
        inc = [i for i in incident.lijst(c, dagen=7) if i["status"] == "open"]
        blok = blokkade.samenvatting(c)
        dets = detect.lijst(c, c1, dagen=2)
        t = topomod.voor_web(c, c1)
        top = [x for x in risico.lijst(c, c1, t) if x["score"] >= 1][:3]
        b3st = b3.alle_status(c)
        tel = ngfw(c)
        v3run = kern.mget(c, "v3_run") or {}
        taak = kern.mget(c, "taak_laatst") or {}
    ist = intel.status()
    b4 = bronnen.alle_status()
    bronfout = sum(1 for v in b3st.values() if v and not v.get("ok") and not v.get("nooit")) + ist["fout"] + \
        sum(1 for v in b4.values() if v and v.get("ok") is False)
    leeg = zonder_gegevens(b3st)
    ci = intel.db()
    try:
        brief = intel.mget(ci, "briefing") or {}
        fw = intel.mget(ci, "firmware") or {}
        audit = intel.mget(ci, "audit") or {}
    finally:
        ci.close()
    nu_belangrijk = []
    for i in inc[:4]:
        nu_belangrijk.append({"icoon": "🚨", "titel": i["titel"], "tekst": f"ernst {round(i['ernst'] or 0)}/10 · vertrouwen {round(i['vertrouwen'] or 0)}/10"
                              + (f" · {i['bewijs_kort']}" if i.get("bewijs_kort") else ""), "prio": i["prio"] or 0,
                              "link": f"#inzicht/incident/{i['id']}", "soort": "incident"})
    in_incident = {i["ent"] for i in inc if i.get("ent")}
    for d in [d for d in sorted(dets, key=lambda d: -d["prio"]) if not ({d["dev"], d["doel"]} & in_incident)][:6]:
        nu_belangrijk.append({"icoon": d["icoon"], "titel": d["titel"], "tekst": kern.clip(d["uitleg"], 220), "prio": d["prio"],
                              "link": "#inzicht/dreiging", "soort": d["soort"], "claim": d["claim"],
                              "graad": d["graad"], "ernst": d["ernst"], "vertrouwen": d["vertrouwen"]})
    for x in blok.get("toestellen") or []:
        if x.get("advies") == "vrijgeven":
            nu_belangrijk.append({"icoon": "🚫", "titel": f"{x['naam']} is geblokkeerd door {x['door']}", "prio": 3.0,
                                  "tekst": "Volgens het bewijs waarschijnlijk onterecht: kijk het na en geef vrij met één knop.",
                                  "link": "#inzicht/blokkades", "soort": "blokkade"})
    nu_belangrijk.sort(key=lambda x: -(x["prio"] or 0))
    feeds_ = [{"naam": f["naam"], "label": f["label"], "ok": f["ok"], "oud": f["oud"], "nooit": f["nooit"], "n": f["n"], "gewijzigd": f["gewijzigd"],
               "fout": f["fout"]} for f in ist["feeds"] if f["aan"]]
    per_claim = {}
    for d in dets:
        per_claim[d["claim"]] = per_claim.get(d["claim"], 0) + 1
    return {"ts": kern.nu(), "versie": kern.APPVERSIE, "niveau": niveau(sc, inc, dets, blok, bronfout, leeg), "leeg": leeg, "weblogin": kweb.login_aan(),
            "score": {k: sc.get(k) for k in ("score", "gisteren", "dag")} | {"reeks": [x[1] for x in (sc.get("reeks") or [])][-14:]},
            "incidenten": [{"id": i["id"], "titel": i["titel"], "prio": i["prio"], "ernst": i["ernst"], "vertrouwen": i["vertrouwen"],
                            "fasen": i["fasen"], "laatst": i["laatst"]} for i in inc[:5]], "incidenten_n": len(inc),
            "blokkades": {k: blok.get(k) for k in ("volledig", "mogelijk", "gedeeltelijk", "onterecht")},
            "risico": [{"ip": x["ip"], "naam": x["naam"], "score": x["score"], "niveau": x["niveau"]} for x in top],
            "nu": nu_belangrijk[:6], "ngfw": tel, "dreiging": {"detecties": len(dets), "per_claim": per_claim},
            "feeds": {"aan": ist["aan"], "ok": ist["ok"], "fout": ist["fout"], "nooit": ist["nooit"], "lijst": feeds_,
                      "laatst": (ist.get("laatst") or {}).get("ts"), "tellers": ist["tellers"]},
            "bronnen": {"v3": {k: {"ok": v.get("ok"), "nooit": v.get("nooit"), "fout": v.get("fout")} for k, v in b3st.items()},
                        "v4": {k: {"ok": v.get("ok"), "nooit": v.get("nooit"), "fout": v.get("fout"), "ts": v.get("ts")} for k, v in b4.items()}},
            "briefing": {k: brief.get(k) for k in ("dag", "ts", "samenvatting", "punten", "ai", "fout")} if brief else None,
            "firewall": {"versie": fw.get("versie"), "updates": fw.get("updates"), "herstart": fw.get("herstart"),
                         "kwetsbaar": len(audit.get("pakketten") or []), "audit_ts": audit.get("ts")},
            "run": {"ts": v3run.get("ts"), "taak": taak.get("ts"), "taak_s": (taak.get("stappen") or {}).get("totaal_s")}}


def start(req, body):
    return _gecachet("start", kern.EI("V4_START_CACHE_S", 20), _start)


# ---------------------------------------------------------------- tabblad 🛰️ Dreiging
GROEPEN = [("phishing", "🎣 Phishing", {"phishing_dns", "merk_phish", "lookalike_dns"}),
           ("c2", "📡 C2 en malware", {"c2_dns", "c2_ip", "malware_dns"}),
           ("kwetsbaar", "🩹 Kwetsbaarheden en exploits", {"kwetsbaar_wan", "kwetsbaar_fw", "exploit_poging", "kev_merk"}),
           ("lek", "💧 Datalekken en logins", {"datalek", "onversleuteld"}),
           ("spoof", "🎭 Spoofing", {"arp_spoof", "ip_spoof", "mail_spoof", "lookalike"})]


def dreiging(req, body):
    dagen = max(1, min(90, int(req.query_params.get("dagen") or 14)))
    with kern.verbindingen() as (c, c1):
        dets = detect.lijst(c, c1, dagen=dagen, ook_normaal=True)
        sh = kern.mget(c, "shodan") or {}
    ci = intel.db()
    try:
        fw = intel.mget(ci, "firmware") or {}
        audit = intel.mget(ci, "audit") or {}
        mail = intel.mget(ci, "mail") or {}
        brief = intel.mget(ci, "briefing") or {}
        look = [dict(r) for r in ci.execute("SELECT * FROM lookalike WHERE actief=1 ORDER BY eerst DESC LIMIT 40")]
        basis = intel.mget(ci, "lookalike_basis")
        kev_nieuw = [dict(r) for r in ci.execute("SELECT id, vendor, product, naam, kev_datum, ransomware, epss, exploit FROM cve WHERE kev=1 "
                                                 "ORDER BY kev_datum DESC LIMIT 15")]
        arp_ev = [dict(r) | {"data": json.loads(r["data"] or "{}")} for r in
                  ci.execute("SELECT ts, soort, tekst, data FROM gebeur WHERE soort IN ('arp_log','arp_wissel') ORDER BY ts DESC LIMIT 25")]
    finally:
        ci.close()
    vulns = [v.upper() for v in sh.get("vulns") or [] if intel.CVE_RE.fullmatch(str(v))]
    info = intel.cves(vulns)
    wan = sorted(({"id": v} | {k: info.get(v, {}).get(k) for k in ("kev", "ransomware", "epss", "epss_pct", "exploit", "vendor", "product")}
                  | {"uitleg": intel.cve_label(info.get(v))} for v in vulns),
                 key=lambda x: (-(x["kev"] or 0), -(x["exploit"] or 0), -(x["epss"] or 0)))
    groepen = []
    for gid, naam, soorten in GROEPEN:
        lijst_ = [d for d in dets if d["soort"] in soorten]
        groepen.append({"id": gid, "naam": naam, "n_open": sum(1 for d in lijst_ if d["status"] == "open"), "detecties": lijst_[:40]})
    for m in look:
        m["a"] = json.loads(m["a"] or "[]")
        m["mx"] = json.loads(m["mx"] or "[]")
        m["nieuw"] = bool(basis) and (m["eerst"] or 0) > basis
    return {"groepen": groepen, "intel": intel.status(), "bronnen": bronnen.alle_status(), "briefing": brief or None,
            "firmware": fw, "audit": audit, "mail": mail, "lookalikes": look, "kev": kev_nieuw, "arp": arp_ev,
            "wan": {"ip": sh.get("ip"), "poorten": sh.get("ports") or [], "cves": wan[:30], "ts": sh.get("ts")},
            "domeinen": bronnen.eigen_domeinen(), "ai": ai.stats(), "fam": bewijs.FAM}


# ---------------------------------------------------------------- opzoeken (startpagina en tabblad)
def opzoeken(req, body):
    q = str(req.query_params.get("q") or (body or {}).get("q") or "").strip()[:200]
    if not q:
        raise ValueError("geef een IP, domein, CVE of certificaat-SHA1")
    uit = {"q": q}
    if intel.CVE_RE.fullmatch(q):
        cid = q.upper()
        try:
            intel.epss_bijwerken([cid], max_dagen=1)
        except Exception:
            pass
        x = intel.cves([cid]).get(cid)
        uit.update(soort="cve", cve=x, uitleg=intel.cve_label(x) or "Niet in KEV of Exploit-DB; geen EPSS bekend.")
        return uit
    sha = intel.norm_sha1(q)
    if sha:                                       # ext40: SHA1-vingerafdruk van een TLS-certificaat (SSLBL)
        t = intel.certificaat(sha)
        uit.update(soort="certificaat", sha1=sha, lijsten=[{"label": x["label"], "cat": x["cat_label"], "sinds": x["eerst"],
                                                            "malware": (x.get("extra") or {}).get("malware")} for x in t],
                   uitleg=("Certificaat van een malware-C2 (SSLBL)" if t else "Niet op SSLBL (abuse.ch)."))
        return uit
    a = kern.ip_obj(q)
    if a is not None:
        ip_ = str(a)
        uit["soort"] = "ip"
        if kern.privaat(ip_):
            with kern.verbindingen() as (c, c1):
                app = kern.apparaten(c1)
                r = c.execute("SELECT score, gedrag_tekst FROM risico WHERE dev=?", (ip_,)).fetchone()
                dets = [{"titel": d["titel"], "prio": d["prio"], "icoon": d["icoon"]} for d in detect.lijst(c, c1, dagen=14) if d["dev"] == ip_][:5]
            uit.update(intern=True, naam=kern.kortnaam(ip_, app), vendor=(app.get(ip_) or {}).get("vendor"), risico=dict(r) if r else None, detecties=dets)
        else:
            land = geo.land(ip_)
            asn = geo.asn(ip_)
            uit.update(intern=False, land=land, land_naam=geo.naam(land) if land else None, vlag=geo.vlag(land) if land else "",
                       asn=asn[0] if asn else None, asn_naam=asn[1] if asn else None, lijsten=[{"label": t["label"], "cat": t["cat_label"]}
                                                                                        for t in intel.ip(ip_)] +
                       [{"label": v2feeds.label([n]), "cat": "lijst (v1)"} for n in v2feeds.zoek(ip_)])
        return uit
    dom = intel.norm_dom(q)
    if not dom:
        raise ValueError("geen geldig IP, domein of CVE")
    with kern.verbindingen() as (c, c1):
        r = c.execute("SELECT eerst, laatst, n, nx, blok, ndevs, devs FROM dns_dom WHERE dom=?", (dom,)).fetchone()
        app = kern.apparaten(c1)
    gezien = None
    if r:
        try:
            devs = json.loads(r["devs"] or "[]")
        except ValueError:
            devs = []
        gezien = {"eerst": r["eerst"], "laatst": r["laatst"], "n": r["n"], "blok": r["blok"], "toestellen": [kern.kortnaam(d, app) for d in devs[:5]]}
    uit.update(soort="domein", domein=dom, lijsten=[{"label": t["label"], "cat": t["cat_label"], "sinds": t["eerst"]} for t in intel.domein(dom)],
               merk=detect.merk(dom), gezien=gezien, datalek=[{"titel": b["titel"], "datum": b["datum"], "klassen": b["klassen"][:6]}
                                                             for b in intel.breaches_voor([intel.apex(dom)])])
    return uit


# ---------------------------------------------------------------- acties (achtergrond)
def _achtergrond(args, vlag=None):
    """ext40: een vlagbestand + de 10-minutentaak nu starten (systemctl start aiverslag-inzicht.service), i.p.v. een willekeurig
    commando via systemd-run vanuit de webdienst. Zonder systemd: zoals vroeger een eigen proces."""
    if vlag:
        from . import taak as v4taak
        v4taak.zet_vlag(vlag)
        try:
            from kern import run as krun
            if krun.start_inzicht():
                return
        except ImportError:
            pass
    subprocess.Popen([sys.executable, "-m", "v4.taak"] + args, cwd=kern.BASE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def p_sync(req, body):
    ci = intel.db()
    try:
        laatst = intel.mget(ci, "sync_knop") or 0
        if kern.nu() - laatst < 300:
            return {"ok": False, "melding": "De bronnen werden minder dan 5 minuten geleden al bijgewerkt."}
        intel.mset(ci, "sync_knop", kern.nu())
        ci.commit()
    finally:
        ci.close()
    _achtergrond(["--sync", "--force", "--detecties"], "v4-sync")
    vergeet()
    return {"ok": True, "melding": "Bronnen worden bijgewerkt (1 à 3 minuten, in de Inzicht-taak); daarna lopen de detecties opnieuw."}


def p_briefing(req, body):
    ci = intel.db()
    try:
        laatst = intel.mget(ci, "briefing_knop") or 0
        if kern.nu() - laatst < 600:
            return {"ok": False, "melding": "Er werd minder dan 10 minuten geleden al een briefing gevraagd."}
        if ai._druk():
            return {"ok": False, "melding": "De AI-analyse van het verslag loopt nu; probeer het straks opnieuw."}
        intel.mset(ci, "briefing_knop", kern.nu())
        ci.commit()
    finally:
        ci.close()
    _achtergrond(["--briefing"], "v4-briefing")
    return {"ok": True, "melding": "De briefing wordt gemaakt (tot een paar minuten); ververs straks."}


GET = {"start": start, "dreiging": dreiging, "opzoeken": opzoeken}
POST = {"dreiging/sync": p_sync, "dreiging/briefing": p_briefing}


def routes(app, guard):
    from fastapi import Request
    from fastapi.responses import Response
    w2.registreer(app, guard, GET, POST)

    async def script(request: Request):
        try:
            st = os.stat(SCRIPT)
            etag = f'"{int(st.st_mtime)}-{st.st_size}"'
            if request.headers.get("if-none-match") == etag:
                return Response(status_code=304, headers={"ETag": etag})
            with open(SCRIPT, "rb") as f:
                return Response(f.read(), media_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache", "ETag": etag})
        except OSError:
            return Response("/* start.js ontbreekt */", media_type="application/javascript", status_code=404)
    app.add_api_route("/start.js", script, methods=["GET"], include_in_schema=False)
