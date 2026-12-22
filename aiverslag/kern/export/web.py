# kern/export/web.py — handlers van de exportroutes (ext42), aangeroepen via v2/web.registreer (guard + X-Inzicht) door ext42.
# Langlopend werk (het pakket bouwen) gebeurt in de werker: de webdienst zet alleen een taak in de wachtrij.
import os, time, json

from .. import E, EI, EF, aan, taal  # noqa: F401
from . import export_map, uitzonderingen_pad, nieuw_id, ID_RE, teksten


def _w():
    from .. import werkdb
    return werkdb


def _lijst(c, n=50):
    w = _w()
    uit = []
    for r in c.execute("SELECT * FROM export ORDER BY ts DESC LIMIT ?", (n,)):
        d = dict(r)
        scan = w.uit_js(d.get("scan"), {}) or {}
        d["scan"] = {"ok": scan.get("ok"), "n": scan.get("n", 0),
                     "bevindingen": [{k: v for k, v in b.items() if k != "sha256"} for b in (scan.get("bevindingen") or [])[:50]]}
        d["tellingen"] = w.uit_js(d.get("tellingen"), {})
        d["download"] = bool(d.get("bestand") and os.path.exists(d["bestand"]) and d.get("status") == "klaar")
        d["naam"] = os.path.basename(d["bestand"]) if d.get("bestand") else None
        d.pop("bestand", None)
        d["downloads"] = c.execute("SELECT COUNT(*) FROM export_download WHERE export=?", (d["id"],)).fetchone()[0]
        uit.append(d)
    return uit


def lijst(req, body):
    w = _w()
    c = w.verbind()
    try:
        ex = _lijst(c)
        bezig = [x["id"] for x in ex if x.get("status") in ("wacht", "bezig")]
        return {"exports": ex, "bezig": bezig,
                "instellingen": {"max_mb": EF("V5_EXPORT_MAX_MB", 20) if EF("V5_EXPORT_MAX_MB", 20) > 0 else 20.0, "prompts": EI("V5_EXPORT_PROMPTS", 50),
                                 "dagen_max": EI("V5_EXPORT_DAGEN_MAX", 30), "bewaar": EI("V5_EXPORT_BEWAAR", 10),
                                 "alleen_lan": aan("V5_EXPORT_ALLEEN_LAN", False)},
                "sjabloon": teksten.opdracht(taal.verzoek_taal(req) == "en"), "bijsturing_sjabloon": teksten.SJABLOON}
    finally:
        c.close()


def status(req, body):
    from .. import wachtrij, meet
    w = _w()
    c = w.verbind()
    try:
        laatste = c.execute("SELECT id, status, scan, ts FROM export WHERE status IN ('klaar','geblokkeerd') ORDER BY ts DESC LIMIT 1").fetchone()
        scan = None
        if laatste:
            s = w.uit_js(laatste["scan"], {}) or {}
            scan = {"id": laatste["id"], "ts": laatste["ts"], "ok": s.get("ok"), "n": s.get("n", 0)}
        taken = [dict(r) for r in c.execute("SELECT id, soort, status, aangemaakt, gestart, klaar, fout FROM taak ORDER BY id DESC LIMIT 15")]
        werker = {"laatst": w.meta_lees(c, "zelftest"), "deadline_s": EI("V5_WERKER_DEADLINE_S", 1500), "aan": aan("V5_WERKER", True)}
        mapinfo = {"bestaat": os.path.exists(os.path.join(export_map(), "export.map"))}
        if mapinfo["bestaat"]:
            try:
                with open(os.path.join(export_map(), "export.map"), encoding="utf-8") as f:
                    m = json.load(f)
                mapinfo["n"] = {k: len(m.get(k) or {}) for k in ("ip4", "ip6", "mac", "host", "user", "dom")}
            except Exception:
                mapinfo["n"] = {}
        pres = meet.samenvatting(1, c=c, soorten=("opnsense", "ollama", "web", "db", "taak", "stap"))
        kort = {k: sorted(v, key=lambda x: -(x.get("totaal_s") or 0))[:8] for k, v in pres.items()}
        return {"werker": werker, "wachtrij": wachtrij.samenvatting(c), "taken": taken,
                "werkdb": {"bytes": w.grootte(), "tabellen": w.tellingen(c)}, "scan_laatst": scan, "map": mapinfo, "prestaties": kort}
    finally:
        c.close()


def p_maak(req, body):
    from .. import wachtrij
    w = _w()
    dagen = int(body.get("dagen") or 7)
    if not 1 <= dagen <= EI("V5_EXPORT_DAGEN_MAX", 30):
        raise ValueError("ongeldig aantal dagen")
    prompts = body.get("prompts")
    prompts = EI("V5_EXPORT_PROMPTS", 50) if prompts is None else int(prompts)
    if not 0 <= prompts <= 1000:
        raise ValueError("ongeldig aantal prompts (0–1000)")
    anoniem = bool(body.get("anoniem"))
    c = w.verbind()
    try:
        if c.execute("SELECT COUNT(*) FROM export WHERE status IN ('wacht','bezig') AND ts > ?", (w.nu() - 3600,)).fetchone()[0]:
            return {"ok": False, "melding": "Er loopt al een export; wacht tot die klaar is."}
        eid = nieuw_id()
        while c.execute("SELECT 1 FROM export WHERE id=?", (eid,)).fetchone():
            time.sleep(1)
            eid = nieuw_id()
        c.execute("INSERT INTO export(id, ts, dagen, anoniem, prompts, status, door) VALUES(?,?,?,?,?,?,?)",
                  (eid, w.nu(), dagen, 1 if anoniem else 0, prompts, "wacht", _ip(req)))
    finally:
        c.close()
    t = wachtrij.voeg_toe("export", {"id": eid, "dagen": dagen, "anoniem": anoniem, "prompts": prompts, "door": "gui"}, prio=2,
                          sleutel=f"export:{eid}", bron="web", max_s=1200)
    c = w.verbind()
    try:
        c.execute("UPDATE export SET taak=? WHERE id=?", (t["id"], eid))
        w.beslis_log(c, "export", eid, "maak", ip=_ip(req), ua=_ua(req), data={"dagen": dagen, "anoniem": anoniem, "prompts": prompts})
    finally:
        c.close()
    start = wachtrij.start()
    return {"ok": True, "id": eid, "taak": t["id"], "werker": start, "melding": "Export gestart"}


def p_weg(req, body):
    w = _w()
    eid = str(body.get("id") or "")
    if not ID_RE.fullmatch(eid):
        raise ValueError("ongeldige export-id")
    c = w.verbind()
    try:
        r = c.execute("SELECT bestand, status FROM export WHERE id=?", (eid,)).fetchone()
        if not r:
            raise ValueError("export niet gevonden")
        if r["status"] in ("wacht", "bezig"):
            raise ValueError("export loopt nog")
        if r["bestand"] and os.path.dirname(os.path.realpath(r["bestand"])) == os.path.realpath(export_map()):
            try:
                os.remove(r["bestand"])
            except OSError:
                pass
        c.execute("DELETE FROM export WHERE id=?", (eid,))
        w.beslis_log(c, "export", eid, "weg", ip=_ip(req), ua=_ua(req))
    finally:
        c.close()
    return {"ok": True}


def p_uitzondering(req, body):
    """'Dit is geen geheim': de volledige sha256 van een treffer uit een geblokkeerde export op de uitzonderingslijst zetten."""
    w = _w()
    eid, kort = str(body.get("export") or ""), str(body.get("sha") or "")
    reden = str(body.get("reden") or "").strip()
    if not ID_RE.fullmatch(eid) or not (6 <= len(kort) <= 64):
        raise ValueError("ongeldige invoer")
    if len(reden) < 5:
        raise ValueError("geef een reden (≥ 5 tekens)")
    c = w.verbind()
    try:
        r = c.execute("SELECT scan FROM export WHERE id=?", (eid,)).fetchone()
        scan = w.uit_js(r["scan"], {}) if r else {}
        hit = [b for b in (scan or {}).get("bevindingen", []) if (b.get("sha256") or "").startswith(kort)]
        if not hit:
            raise ValueError("treffer niet gevonden in die export")
        if len({b.get("sha256") for b in hit}) > 1:
            raise ValueError("dat hashbegin is niet uniek; geef meer tekens van de sha256")
        if str(hit[0].get("soort") or "").startswith("instelling:"):
            raise ValueError("de waarde van een geheime instelling kan geen uitzondering krijgen — ze mag nooit in een export")
        p = uitzonderingen_pad()
        try:
            with open(p, encoding="utf-8") as f:
                lijst_ = json.load(f)
        except (OSError, ValueError):
            lijst_ = []
        if not any(x.get("sha256") == hit[0]["sha256"] for x in lijst_):
            lijst_.append({"sha256": hit[0]["sha256"], "soort": hit[0].get("soort"), "reden": reden[:300], "ts": w.nu(), "export": eid})
        tmp = p + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(lijst_, f, ensure_ascii=False, indent=1)
        os.replace(tmp, p)
        w.beslis_log(c, "export", eid, "geen_geheim", ip=_ip(req), ua=_ua(req), reden=reden, data={"soort": hit[0].get("soort")})
    finally:
        c.close()
    return {"ok": True}


def download_pad(eid):
    if not ID_RE.fullmatch(eid or ""):
        return None
    w = _w()
    c = w.verbind()
    try:
        r = c.execute("SELECT bestand, status FROM export WHERE id=?", (eid,)).fetchone()
    finally:
        c.close()
    if not r or r["status"] != "klaar" or not r["bestand"]:
        return None
    p = os.path.realpath(r["bestand"])
    if os.path.dirname(p) != os.path.realpath(export_map()) or not os.path.isfile(p):
        return None
    return p


def log_download(eid, ip, ua):
    w = _w()
    c = w.verbind()
    try:
        c.execute("INSERT INTO export_download(ts, export, ip, ua) VALUES(?,?,?,?)", (w.nu(), eid, ip, (ua or "")[:200]))
    finally:
        c.close()


def _ip(req):
    try:
        from .. import web
        return web.bron_ip(req)
    except Exception:
        try:
            return req.client.host
        except Exception:
            return None


def _ua(req):
    try:
        return req.headers.get("user-agent")
    except Exception:
        return None
