# kern/inspecteur — Fase 4 (ext44): de inspecteur. Kijkt op een geregistreerde host (Linux, Proxmox, Windows) met vaste,
# gevalideerde commando's over SSH en vergelijkt met de baseline van die host. Alleen lezen; beslist niets: nieuwe waarnemingen
# worden extern bewijs (familie 'host') en het bewijsmodel weegt ze.
# Verharding (verplicht): ForceCommand-wrapper op de host (wrapper.py), restrict in authorized_keys, geen agent-/poortdoorgifte,
# allowlist aan beide kanten, argumentvalidatie (alleen getallen binnen een bereik), time-out 20 s per commando, sha256 van elke
# uitvoer, auditlog (werk.db inspectie_log + beslislog, en op de host syslog/logbestand), gepinde hostsleutel na jouw bevestiging.
import re, json, time, secrets, concurrent.futures

from .. import E, EI, EF, aan, werkdb, wachtrij
from ..werkdb import nu, js, uit_js
from . import sets, transport, parse, baseline, profielen, wrapper

ID_RE = re.compile(r"^ins-\d{8}-\d{6}-[0-9a-f]{4}$")


def log(*a):
    import sys
    print("inspecteur:", *a, file=sys.stderr, flush=True)


def nieuw_id():
    return time.strftime("ins-%Y%m%d-%H%M%S-", time.localtime(nu())) + secrets.token_hex(2)


def profiel_voor(ip):
    p = profielen.voor_ip(ip)
    return p if p and p["aan"] and p.get("fingerprint") and p.get("gepind") else None


def _host(x):
    x = str(x or "").strip()
    if re.fullmatch(r"h[0-9a-f]{8}", x):
        p = profielen.lees(x)
    else:
        p = profielen.voor_ip(x)
        if not p:
            p = next((h for h in profielen.lijst() if h["hostname"].lower() == x.lower()), None)
    if not p:
        raise ValueError(f"geen hostprofiel voor {x[:60]!r} (registreer de host in Inspecteur › Hosts)")
    return p


def _klaar_voor_gebruik(p):
    if not p["aan"]:
        raise ValueError(f"host {p['hostname']} staat uit")
    if not p.get("fingerprint") or not p.get("gepind"):
        raise ValueError(f"host {p['hostname']} is niet gekoppeld: Koppelen en de vingerafdruk bevestigen")


def commando_lijst(p, gevraagd=None):
    toegestaan = [c for c in p["allowed_commands"] if c in sets.SETS and p["os"] in sets.SETS[c]["os"]]
    if not gevraagd:
        return toegestaan
    uit = []
    for cid in gevraagd:
        sets.valideer_id(str(cid), p["os"])
        if cid not in toegestaan:
            raise ValueError(f"commando {cid} staat niet in de allowlist van {p['hostname']}")
        uit.append(cid)
    return uit


# ---------------------------------------------------------------- starten
def start(host, commando=None, trigger="knop", door="gebruiker", incident=None, run=None, ip=None, ua=None):
    if not aan("V5_INSPECTEUR", True):
        raise ValueError("de inspecteur staat uit (V5_INSPECTEUR=0)")
    p = _host(host)
    _klaar_voor_gebruik(p)
    cmds = commando_lijst(p, commando)
    trigger = trigger if trigger in ("knop", "auto", "dagelijks", "analist", "test", "playbook") else "knop"
    c = werkdb.verbind()
    try:
        r = c.execute("SELECT id FROM inspectie WHERE host=? AND status IN ('wacht','bezig') ORDER BY ts DESC LIMIT 1", (p["id"],)).fetchone()
        if r:
            return {"ok": True, "inspectie": r["id"], "nieuw": False}
        iid = nieuw_id()
        c.execute("INSERT INTO inspectie(id, host, ts, trigger, door, incident, run, status, sets) VALUES(?,?,?,?,?,?,?,?,?)",
                  (iid, p["id"], nu(), trigger, str(door)[:60], incident, run, "wacht", js(cmds)))
        werkdb.beslis_log(c, "inspectie", iid, "gestart", ip=ip, ua=ua, data={"host": p["id"], "hostname": p["hostname"], "commando": cmds, "trigger": trigger})
    finally:
        c.close()
    t = wachtrij.voeg_toe("inspectie", {"inspectie": iid}, prio=2 if trigger in ("knop", "playbook") else 5, sleutel=f"inspectie:{iid}", bron=trigger,
                          max_s=120, max_pogingen=1)
    try:
        wachtrij.start()
    except Exception:
        pass
    return {"ok": True, "inspectie": iid, "taak": t["id"], "nieuw": t["nieuw"]}


# ---------------------------------------------------------------- uitvoeren
def _een(p, cid, iid):
    regel = sets.regel(cid)
    try:
        r = transport.voer_uit(p, regel)
    except Exception as ex:
        r = {"rc": None, "ms": 0, "bytes": 0, "sha256": None, "uitvoer": "", "afgekapt": False, "fout": f"{type(ex).__name__}: {ex}"[:300], "stderr": ""}
    r["ok"] = r.get("fout") is None and r.get("rc") == 0
    r["commando"], r["regel"] = cid, regel
    c = werkdb.verbind()
    try:
        bewaar = EI("V5_INSPECTEUR_UITVOER_KB", 64) * 1024
        c.execute("INSERT INTO inspectie_log(inspectie, host, ts, commando, args, rc, ms, bytes, sha256, ok, fout, uitvoer) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                  (iid, p["id"], nu(), cid, regel, r["rc"], r["ms"], r["bytes"], r["sha256"], 1 if r["ok"] else 0,
                   (r.get("fout") or (r.get("stderr") if not r["ok"] else None) or None), (r.get("uitvoer") or "")[:bewaar]))
    finally:
        c.close()
    return r


def inspecteer(iid, ctx=None, herbereken=True):
    """Voert inspectie `iid` uit (werker of analist). Geeft het resultaat; zet de rij en de host bij."""
    from .. import bewijs_extra
    c = werkdb.verbind()
    try:
        row = c.execute("SELECT * FROM inspectie WHERE id=?", (iid,)).fetchone()
    finally:
        c.close()
    if not row:
        raise ValueError("onbekende inspectie")
    row = dict(row)
    if row["status"] not in ("wacht", "bezig"):
        return {"inspectie": iid, "status": row["status"], "overgeslagen": True}
    p = profielen.lees(row["host"])
    t0 = time.time()

    def zet(**v):
        kol = ", ".join(f"{k}=?" for k in v)
        cc = werkdb.verbind()
        try:
            cc.execute(f"UPDATE inspectie SET {kol} WHERE id=?", (*v.values(), iid))
        finally:
            cc.close()
    if not p:
        zet(status="fout", fout="hostprofiel verdwenen")
        return {"inspectie": iid, "status": "fout"}
    try:
        _klaar_voor_gebruik(p)
        cmds = commando_lijst(p, uit_js(row.get("sets"), None) or None)
    except ValueError as ex:
        zet(status="fout", fout=str(ex)[:300], duur_ms=0)
        return {"inspectie": iid, "status": "fout", "fout": str(ex)}
    zet(status="bezig")
    if ctx is not None:
        ctx.voortgang("commando's uitvoeren", 10, inspectie=iid)
    resultaten = {}
    max_s = max(25, min(EI("V5_INSPECTEUR_MAX_S", 55), 120))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(EI("V5_INSPECTEUR_PARALLEL", 4), 8))) as ex:
        fut = {ex.submit(_een, p, cid, iid): cid for cid in cmds}
        try:
            for f in concurrent.futures.as_completed(fut, timeout=max_s):
                resultaten[fut[f]] = f.result()
        except concurrent.futures.TimeoutError:
            for f, cid in fut.items():
                if cid not in resultaten:
                    resultaten[cid] = {"ok": False, "fout": f"geen antwoord binnen {max_s} s", "commando": cid, "uitvoer": ""}
    ctxp = {"naam": p["hostname"], "ip": p["ip"], "os": p["os"]}
    items, feiten, voorstellen, soorten_ok = [], [], [], set()
    for cid in cmds:
        r = resultaten.get(cid) or {}
        spec = sets.SETS[cid]
        if not r.get("ok"):
            feiten.append({"tekst": f"{p['hostname']}: {cid} mislukt: {(r.get('fout') or r.get('stderr') or 'rc ' + str(r.get('rc')))[:150]}", "commando": cid})
            continue
        res = parse.ontleed(spec.get("parser"), r.get("uitvoer"), ctxp)
        if spec.get("soort"):
            soorten_ok.add(spec["soort"])
            for it in res["items"]:
                it["soort"] = spec["soort"]
            items += res["items"]
        feiten += [dict(f, commando=cid) for f in res["feiten"]]
        voorstellen += res["bewijs"]
    verschillen = baseline.vergelijk(p["id"], items, soorten_ok)
    for v in verschillen["nieuw"][:30]:
        feiten.append({"tekst": f"{p['hostname']}: NIEUW t.o.v. de baseline — {v['soort']} {str(v['sleutel'])[:100]}", "commando": "baseline"})
    voorstellen += baseline.bewijs_voor(p["ip"], p["hostname"], verschillen)
    feitentekst = " ".join(f["tekst"] for f in feiten)
    ids, geweigerd = [], []
    for v in voorstellen[:40]:
        try:
            ids.append(bewijs_extra.voeg_toe(v["stuk"], v["ent_soort"], v["ent"], bron="inspecteur", bron_id=iid, claims=v.get("claims"),
                                             incident=row.get("incident"), run=row.get("run"), feiten=feitentekst + " " + v["stuk"]["tekst"]))
        except (ValueError, KeyError) as e:
            geweigerd.append(str(e)[:120])
    herb = None
    if ids and herbereken:
        try:
            herb = bewijs_extra.herbereken(max_wacht_s=30)
        except Exception as e:
            herb = {"ok": False, "fout": repr(e)[:200]}
    n_ok = sum(1 for r in resultaten.values() if r.get("ok"))
    duur = int((time.time() - t0) * 1000)
    sam = (f"{n_ok}/{len(cmds)} commando's geslaagd in {duur / 1000:.1f} s; {len(verschillen['nieuw'])} nieuw en {len(verschillen['verdwenen'])} verdwenen "
           f"t.o.v. de baseline" + (f" (baseline geleerd: {', '.join(verschillen['geleerd'])})" if verschillen["geleerd"] else "") + f"; {len(ids)} bewijsstuk(ken)")
    status = "klaar" if n_ok else "fout"
    zet(status=status, duur_ms=duur, samenvatting=sam[:500], bewijs=js(ids),
        verschillen=js({"nieuw": verschillen["nieuw"][:200], "verdwenen": verschillen["verdwenen"][:200], "geleerd": verschillen["geleerd"],
                        "feiten": feiten[:150], "geweigerd": geweigerd[:10], "herberekening": herb}),
        fout=None if n_ok else "geen enkel commando geslaagd")
    c = werkdb.verbind()
    try:
        c.execute("UPDATE host SET laatst=?, laatst_ok=CASE WHEN ? THEN ? ELSE laatst_ok END, status=?, fout=? WHERE id=?",
                  (nu(), 1 if n_ok else 0, nu(), "ok" if n_ok == len(cmds) else ("deels" if n_ok else "fout"),
                   None if n_ok else (next((r.get("fout") for r in resultaten.values() if r.get("fout")), None) or "mislukt")[:300], p["id"]))
    finally:
        c.close()
    return {"inspectie": iid, "status": status, "host": p["id"], "samenvatting": sam, "feiten": feiten, "bewijs": ids, "verschillen": verschillen,
            "duur_ms": duur, "geslaagd": n_ok, "commando": len(cmds)}


def _taak(taak, ctx):
    iid = (taak.get("args") or {}).get("inspectie")
    r = inspecteer(iid, ctx)
    return {k: r.get(k) for k in ("inspectie", "status", "samenvatting", "bewijs", "duur_ms", "geslaagd", "commando")}


def voor_analist(host, run=None, incident=None, werkctx=None):
    """Tool 'inspecteer' van de analist: een volledige inspectie binnen de run (synchroon; herberekenen doet de analist)."""
    if not aan("V5_INSPECTEUR", True):                    # ext47: ook het gereedschap van de analist volgt de hoofdschakelaar
        raise ValueError("de inspecteur staat uit (V5_INSPECTEUR=0)")
    p = _host(host)
    _klaar_voor_gebruik(p)
    cmds = commando_lijst(p)
    iid = nieuw_id()
    c = werkdb.verbind()
    try:
        c.execute("INSERT INTO inspectie(id, host, ts, trigger, door, incident, run, status, sets) VALUES(?,?,?,?,?,?,?,?,?)",
                  (iid, p["id"], nu(), "analist", "analist", incident, run, "wacht", js(cmds)))
        werkdb.beslis_log(c, "inspectie", iid, "gestart", data={"host": p["id"], "trigger": "analist", "run": run})
    finally:
        c.close()
    r = inspecteer(iid, None, herbereken=False)
    feiten = [{"tekst": f["tekst"], "ts": f.get("ts")} for f in (r.get("feiten") or []) if f.get("commando") != "ping"][:15]
    return {"ok": r.get("status") == "klaar", "samenvatting": f"inspectie {iid} van {p['hostname']}: {r.get('samenvatting') or r.get('fout') or r.get('status')}",
            "feiten": feiten, "data": {"inspectie": iid, "bewijs": r.get("bewijs") or [], "nieuw": (r.get("verschillen") or {}).get("nieuw", [])[:20]}}


def test(hid):
    """Snelle verbindingstest ('aiv ping') zonder inspectie-rij; wel in het auditlog."""
    if not aan("V5_INSPECTEUR", True):                    # ext47
        raise ValueError("de inspecteur staat uit (V5_INSPECTEUR=0)")
    p = _host(hid)
    _klaar_voor_gebruik(p)
    r = _een(p, "ping", "test")
    return {"ok": r["ok"], "uitvoer": (r.get("uitvoer") or "").strip()[:200], "fout": r.get("fout"), "ms": r.get("ms"), "sha256": r.get("sha256")}


# ---------------------------------------------------------------- werker
def werk_handlers():
    return {"inspectie": _taak}


def werk_plan(nu_ts):
    """Dagelijkse inspectie per gekoppelde host (houdt de baseline vers) en automatisch bij een incident met hoge prio."""
    if not aan("V5_INSPECTEUR", True):
        return []
    uit = []
    dag = time.strftime("%Y-%m-%d", time.localtime(nu_ts))
    try:
        hosts = [h for h in profielen.lijst() if h["aan"] and h.get("fingerprint") and h.get("gepind")]
    except Exception:
        return []
    if aan("V5_INSPECTEUR_DAGELIJKS", True):
        for h in hosts:
            if (h.get("laatst") or 0) >= nu_ts - 20 * 3600:
                continue
            try:
                r = start(h["id"], trigger="dagelijks", door="planner")
                if r.get("nieuw"):
                    uit.append(f"inspectie:{h['id']}")
            except ValueError:
                pass
    if aan("V5_INSPECTEUR_AUTO", True):
        try:
            from v2 import kern as k2
            ci = k2.db()
            try:
                inc = [dict(r) for r in ci.execute("SELECT id, ent, prio FROM incident WHERE status='open' AND prio>=? ORDER BY prio DESC LIMIT 20",
                                                   (EF("V5_INSPECTEUR_PRIO", 7.0),))]
            finally:
                ci.close()
            per_ip = {h["ip"]: h for h in hosts}
            n = 0
            for i in inc:
                h = per_ip.get(i["ent"])
                if not h or n >= EI("V5_INSPECTEUR_PER_UUR", 4):
                    continue
                c = werkdb.verbind()
                try:
                    recent = c.execute("SELECT 1 FROM inspectie WHERE host=? AND ts>=?", (h["id"], nu_ts - 6 * 3600)).fetchone()
                finally:
                    c.close()
                if recent:
                    continue
                r = start(h["id"], trigger="auto", door="planner", incident=i["id"])
                if r.get("nieuw"):
                    n += 1
                    uit.append(f"inspectie:{h['id']}")
        except Exception as ex:
            log("plan:", repr(ex))
    return uit


def opruimen(nu_ts):
    c = werkdb.verbind()
    try:
        u = c.execute("UPDATE inspectie_log SET uitvoer=NULL WHERE ts < ? AND uitvoer IS NOT NULL", (nu_ts - EI("V5_INSPECTEUR_UITVOER_D", 30) * 86400,)).rowcount
        l = c.execute("DELETE FROM inspectie_log WHERE ts < ?", (nu_ts - EI("V5_INSPECTEUR_LOG_D", 365) * 86400,)).rowcount
        i = c.execute("DELETE FROM inspectie WHERE ts < ?", (nu_ts - 365 * 86400,)).rowcount
        h = c.execute("UPDATE inspectie SET status='fout', fout='taak verdwenen' WHERE status IN ('wacht','bezig') AND ts < ?", (nu_ts - 3 * 3600,)).rowcount
        return {"uitvoer": u, "log": l, "inspecties": i, "hangend": h}
    finally:
        c.close()


# ---------------------------------------------------------------- lezen (web)
def _ins_rij(r, kort=True):
    d = dict(r)
    d["sets"] = uit_js(d.get("sets"), [])
    d["bewijs"] = uit_js(d.get("bewijs"), [])
    v = uit_js(d.get("verschillen"), {}) or {}
    if kort:
        d["verschillen"] = {"nieuw": len(v.get("nieuw") or []), "verdwenen": len(v.get("verdwenen") or []), "geleerd": v.get("geleerd") or []}
    else:
        d["verschillen"] = v
    return d


def inspecties(n=50, host=None, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        q, par = "SELECT i.*, h.hostname, h.ip FROM inspectie i LEFT JOIN host h ON h.id=i.host", []
        if host:
            q += " WHERE i.host=?"
            par.append(host)
        q += " ORDER BY i.ts DESC LIMIT ?"
        par.append(int(max(1, min(n, 500))))
        return [_ins_rij(r) for r in c.execute(q, par)]
    finally:
        if eigen:
            c.close()


def inspectie(iid):
    if not ID_RE.match(str(iid or "")):
        raise ValueError("ongeldige inspectie-id")
    c = werkdb.verbind()
    try:
        r = c.execute("SELECT i.*, h.hostname, h.ip, h.os FROM inspectie i LEFT JOIN host h ON h.id=i.host WHERE i.id=?", (iid,)).fetchone()
        if not r:
            return None
        d = _ins_rij(r, kort=False)
        d["log"] = [dict(x) for x in c.execute("SELECT id, ts, commando, args, rc, ms, bytes, sha256, ok, fout, substr(uitvoer, 1, 6000) AS uitvoer"
                                                " FROM inspectie_log WHERE inspectie=? ORDER BY id", (iid,))]
    finally:
        c.close()
    return d


def sessies(n=100, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return [dict(r) for r in c.execute("SELECT l.id, l.inspectie, l.host, h.hostname, h.ip, l.ts, l.commando, l.args, l.rc, l.ms, l.bytes, l.sha256, l.ok, l.fout"
                                           " FROM inspectie_log l LEFT JOIN host h ON h.id=l.host ORDER BY l.id DESC LIMIT ?", (int(max(1, min(n, 1000))),))]
    finally:
        if eigen:
            c.close()


def verschillen(dagen=30, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        uit = []
        for r in c.execute("SELECT i.id, i.ts, i.host, h.hostname, h.ip, i.verschillen FROM inspectie i LEFT JOIN host h ON h.id=i.host"
                           " WHERE i.ts>=? AND i.status='klaar' ORDER BY i.ts DESC LIMIT 300", (nu() - dagen * 86400,)):
            v = uit_js(r["verschillen"], {}) or {}
            for soort, lijst in (("nieuw", v.get("nieuw") or []), ("verdwenen", v.get("verdwenen") or [])):
                for x in lijst:
                    w = baseline.GEWICHT.get(x.get("soort"), (0, (), ""))[0]
                    uit.append({"inspectie": r["id"], "ts": r["ts"], "host": r["host"], "hostname": r["hostname"], "ip": r["ip"], "wat": soort,
                                "soort": x.get("soort"), "sleutel": x.get("sleutel"), "gemarkeerd": soort == "nieuw" and w > 0})
        return uit[:1000]
    finally:
        if eigen:
            c.close()


def overzicht():
    hosts = profielen.lijst()
    for h in hosts:
        h["baseline"] = baseline.tellingen(h["id"])
    s = transport.sleutel(maak=False)
    return {"aan": aan("V5_INSPECTEUR", True), "hosts": hosts, "inspecties": inspecties(50), "sessies": sessies(100), "verschillen": verschillen(30)[:300],
            "sleutel": {"publiek": s.get("publiek"), "vingerafdruk": s.get("vingerafdruk")}, "catalogus": sets.catalogus(),
            "standaard": sets.STANDAARD, "wrapper_versie": wrapper.VERSIE,
            "verharding": ["ForceCommand-wrapper op de host (alleen 'aiv <id> [getal]')", "restrict in authorized_keys (geen agent-, poort- of X11-doorgifte, geen TTY)",
                           "allowlist op de client én de host", "argumenten: alleen gehele getallen binnen een bereik", "time-out 20 s per commando",
                           "sha256 van elke uitvoer", "auditlog: werk.db (inspectie_log, beslislog) en op de host (syslog/logbestand)",
                           "gepinde hostsleutel (StrictHostKeyChecking) na jouw bevestiging"]}
