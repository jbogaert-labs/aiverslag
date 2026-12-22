# ext9: CrowdSec-venster in de webpagina (met CTI-tabblad) en extra CrowdSec-bewaking.
#  - /api/crowdsec/overzicht: service, LAPI, bouncers, agents, hub, blocklist, alerts, lokale bans, CTI-budget/cache/logboek
#  - unban van een lokale CrowdSec-beslissing vanuit de webpagina (vraagt de schrijf-key, met bevestiging)
#  - bewaking per run:
#      * blocklist plots leeg of veel kleiner (zoals vandaag bij de crash van de bouncer)
#      * update beschikbaar voor crowdsec / crowdsec-firewall-bouncer
#      * piek in een CrowdSec-scenario t.o.v. het normale niveau
#      * hoeveel pakketten de CrowdSec-regel tegenhoudt (in het overzicht)
# Laden:  onderaan collect.py (na ext8):  import ext9; ext9.install(sys.modules[__name__])
#         onderaan app.py (na ext8):      import ext9; ext9.routes(app, guard)
import os, re, sys, json, time, statistics, collections, hashlib
from kern import komma_uit
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
import requests

E = os.environ.get
C = ext6 = ext8 = None
Counter = collections.Counter
BL_DROP = komma_uit("CS_BL_DROP", 0.5)     # waarschuwen als de blocklist onder 50% van het normale niveau zakt


def bl_size():
    b = ext6.banned()
    return dict.__len__(b) + len(b.nets)

def col_cs_health(c, since):
    out = []
    st = C.api("/api/crowdsec/service/status")
    running = isinstance(st, dict) and str(st.get("status", "")).lower() == "running"
    # 1. blocklist-grootte
    if running:
        ext6._BAN["v"] = None
        n = bl_size()
        try: hist = json.loads(C.getmeta(c, "cs_bl_hist") or "[]")
        except Exception: hist = []
        if len(hist) >= 6:
            med = statistics.median(hist)
            if med >= 100 and n < med * BL_DROP:
                out.append(C.F("csx:blocklist", "hoog", f"CrowdSec-blocklist bijna leeg: {n} IP's (normaal ~{med:.0f})",
                               f"De pf-tabellen {', '.join(ext6.CS_ALIASES)} bevatten nu {n} adressen tegenover ongeveer {med:.0f} normaal. "
                               "Meestal is de firewall-bouncer gecrasht of herstart en nog niet bijgeladen.", n,
                               actie="Op de firewall: service crowdsec_firewall status; zo nodig service crowdsec_firewall restart en cscli bouncers list."))
        if not out and (n or not hist): C.setmeta(c, "cs_bl_hist", json.dumps((hist + [n])[-48:]))   # een crash verlaagt het normale niveau niet
    # 2. updates voor CrowdSec-pakketten
    fw = C.api("/api/core/firmware/status")
    pk = []
    if isinstance(fw, dict):
        for k in ("upgrade_packages", "new_packages", "reinstall_packages"):
            for x in fw.get(k) or []:
                n = str(x.get("name") if isinstance(x, dict) else x)
                if "crowdsec" in n: pk.append(n + (f" {x.get('current_version', '')}->{x.get('new_version', '')}" if isinstance(x, dict) else ""))
    if pk:
        out.append(C.F("csx:pkg", "midden", f"Update beschikbaar voor {', '.join(pk[:3])}",
                       "Nieuwere CrowdSec-pakketten staan klaar. Oudere bouncer-versies kunnen crashen (zoals 0.0.36).", len(pk),
                       actie="System > Firmware > Updates, of op de firewall: pkg upgrade -y " + " ".join(p.split()[0] for p in pk if not p.startswith("os-"))[:120]))
    # 3. pieken per scenario
    al = []
    for a in C.rows_of(ext6.qapi("/api/crowdsec/alerts/search")):
        a = dict(a); a.setdefault("created_at", a.get("created"))
        if C.recent(a, since): al.append(a)
    hrs = max(0.5, (time.time() - since) / 3600)
    cnt = Counter(str(a.get("reason") or "onbekend") for a in al)
    for sc, n in cnt.items():
        m = "cs:" + sc[:60]; v = n / hrs
        prev = [r[0] for r in c.execute("SELECT value FROM stats WHERE metric=? ORDER BY ts DESC LIMIT 48", (m,))]
        c.execute("INSERT INTO stats VALUES(?,?,?)", (m, int(time.time()), v))
        if len(prev) >= 6:
            med = statistics.median(prev)
            if n >= 5 and v > 3 * max(med, 0.5):
                out.append(C.F("csx:spike:" + hashlib.md5(sc.encode()).hexdigest()[:8], "midden", f"CrowdSec-piek: {sc} ({v:.0f}/u, normaal ~{med:.1f})",
                               f"{n} alerts voor {sc} in deze periode. Bronnen: {C.top(Counter(str(a.get('value')) for a in al if a.get('reason') == sc), 3)}.", n))
    c.commit()
    # 4. effect van de CrowdSec-regel in het firewalllog
    hits = [e for e in C.rows_of(C.api(f"/api/diagnostics/firewall/log?limit={C.LOG_LIMIT}"))
            if C.recent(e, since) and re.search(r"crowdsec", str(e.get("label", "")), re.I)]
    C.setmeta(c, "cs_fw_hits", json.dumps({"n": len(hits), "src": len({e.get("src") for e in hits}), "uren": round(hrs, 1)}))
    return out


def opn_ingesteld():
    """OPNsense-API ingesteld (sleutel en geheim)? Zonder: geen netwerkoproepen naar het voorbeeldadres (die hangen tot de time-out)."""
    return bool(os.environ.get("OPN_KEY") and os.environ.get("OPN_SECRET"))


def overzicht():
    ok = opn_ingesteld()
    q = lambda p: ext6.qapi(p, cache=False) if ok else None
    st = q("/api/crowdsec/service/status")
    c = C.db()
    try:
        try: hub = json.loads(C.getmeta(c, "cs_hub") or "[]")
        except Exception: hub = []
        try: fwh = json.loads(C.getmeta(c, "cs_fw_hits") or "{}")
        except Exception: fwh = {}
        try: blh = json.loads(C.getmeta(c, "cs_bl_hist") or "[]")
        except Exception: blh = []
        u = ext8.usage(c) if ext8.KEY else None
        log = [dict(r) for r in c.execute("SELECT ts, ip, bron, reden, prio, status FROM cti_log ORDER BY id DESC LIMIT 40")]
        cache = []
        for ip, ts, data in c.execute("SELECT ip, ts, data FROM cti ORDER BY ts DESC LIMIT 60"):
            try: d = json.loads(data)
            except Exception: continue
            v, sc = ext8.verdict(d)
            cache.append({"ip": ip, "ts": ts, "oordeel": v, "score": sc, "tekst": ext8.ext7.cti_txt(d)})
    finally: c.close()
    now = time.time()
    bo = [{"naam": b.get("name"), "versie": b.get("version"), "type": b.get("type"), "laatst": b.get("last_seen") or b.get("last_pull"),
           "oud": (ext6.pts(b.get("last_seen") or b.get("last_pull")) or now) < now - ext6.CS_STALE_MIN * 60}
          for b in C.rows_of(q("/api/crowdsec/bouncers/search"))]
    ma = [{"naam": m.get("name"), "versie": m.get("version"), "laatst": m.get("last_seen")} for m in C.rows_of(q("/api/crowdsec/machines/search"))]
    al = C.rows_of(q("/api/crowdsec/alerts/search"))
    day = [a for a in al if (ext6.pts(a.get("created")) or 0) > now - 86400]
    dec = C.rows_of(q("/api/crowdsec/decisions/search"))
    ext6._BAN["v"] = None
    return {"status": (st or {}).get("status") if isinstance(st, dict) else None, "lapi": ext6.cs_ok(), "bouncers": bo, "agents": ma, "hub": hub,
            "blocklist": bl_size() if ok else 0, "ingesteld": ok, "blocklist_hist": blh[-24:], "fw_hits": fwh,
            "alerts": [{"ip": a.get("value"), "scenario": a.get("reason"), "land": a.get("country"), "as": a.get("as"),
                        "tijd": a.get("created"), "ban": bool(a.get("decisions"))} for a in al[:25]],
            "top24": {"scenarios": Counter(str(a.get("reason")) for a in day).most_common(6), "landen": Counter(str(a.get("country")) for a in day).most_common(6), "n": len(day)},
            "decisions": [{"id": d.get("id") or d.get("uuid"), "waarde": d.get("value") or d.get("ip"), "type": d.get("type"),
                           "reden": d.get("scenario") or d.get("reason") or d.get("origin"), "tot": d.get("until") or d.get("expiration") or d.get("duration")} for d in dec[:50]],
            "cti": {"actief": bool(ext8.KEY), "budget": u, "cache": cache, "log": log}}


def install(mod):
    global C, ext6, ext8
    if C is not None: return
    C = mod
    import ext6 as _6, ext8 as _8
    ext6, ext8 = _6, _8
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    C.COLL["crowdsec"] = ext6.chain(C.COLL["crowdsec"], col_cs_health)
    oov = C.OV.get("crowdsec")
    def ov(c, since, facts):
        r = oov(c, since, facts) if oov else []
        try: h = json.loads(C.getmeta(c, "cs_fw_hits") or "{}")
        except Exception: h = {}
        if r and h.get("n") is not None:
            r[0]["feiten"] = C.clip(r[0]["feiten"] + f" CrowdSec-regel hield {h['n']} pakketten van {h['src']} bronnen tegen in {h['uren']}u (firewalllog).", 500)
        return r
    C.OV["crowdsec"] = ov


def routes(app, guard):
    from fastapi import Request, HTTPException

    @app.get("/api/crowdsec/overzicht")
    def cs_overzicht():
        try: return overzicht()
        except Exception as ex: raise HTTPException(500, f"overzicht mislukt: {ex!r}"[:200])

    @app.post("/api/crowdsec/unban/{did}")
    def cs_unban(did: str, r: Request):
        guard(r)
        from v2 import kern                      # ext52: V3_ACTIES=0 is de noodrem voor elke firewallknop, ook deze oude
        if not kern.aan("V3_ACTIES", True): raise HTTPException(403, "CrowdSec-unban staat uit (V3_ACTIES=0, noodrem)")
        if not re.fullmatch(r"[\w-]{1,64}", did): raise HTTPException(400, "Ongeldig id")
        m = sys.modules.get("app") or sys.modules.get("__main__")
        wa = getattr(m, "WAUTH", ("", ""))
        if not all(wa): raise HTTPException(400, "Geen schrijf-key (OPN_WKEY/OPN_WSECRET) ingesteld.")
        try:
            res = requests.post(f"{C.BASE}/api/crowdsec/decisions/del/{did}", json={}, auth=wa, verify=_tlsv.opn(), timeout=30)
            txt = f"HTTP {res.status_code}: {res.text[:200]}"
        except Exception as ex: txt = f"FOUT: {ex!r}"[:200]
        ext6._BAN["v"] = None
        c = C.db()
        try:
            c.execute("INSERT INTO actions(ts,cat,key,call,result) VALUES(?,?,?,?,?)", (int(time.time()), "crowdsec", f"unban:{did}", "decisions/del", txt)); c.commit()
        finally: c.close()
        return {"result": txt}
