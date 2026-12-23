import json, os, sys, time, threading, secrets
import requests
from urllib.parse import urlparse
from fastapi import Depends, FastAPI, Request, HTTPException
from pathlib import Path
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from starlette.concurrency import run_in_threadpool
import collect, fixes

STATIC = Path(__file__).parent / "static"
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
WAUTH = (os.environ.get("OPN_WKEY", ""), os.environ.get("OPN_WSECRET", ""))
if not all(WAUTH): WAUTH = (os.environ.get("OPN_KEY_RW", ""), os.environ.get("OPN_SECRET_RW", ""))   # ext40: zelfde schrijfsleutel als Inzicht
ORDER = "CASE severity WHEN 'hoog' THEN 3 WHEN 'midden' THEN 2 ELSE 1 END DESC, actie_nodig DESC, last_seen DESC"
SOORT = {"block_ip": "IP-adres blokkeren via alias", "restart_service": "Service herstarten", "start_service": "Service starten", "manueel": "Handmatige stap"}

def _guard_v1(r: Request):
    o = r.headers.get("origin")
    if not o or urlparse(o).netloc != r.headers.get("host"): raise HTTPException(403)
try:                                    # ext40: hostcontrole + same-origin + X-Requested-With op schrijfacties; same-origin GET mag
    from kern.web import guard, json_body
    from kern import run as krun, hooks
except Exception as _ex:                # kern ontbreekt of is stuk: de oude Origin-controle blijft
    print("ext40: kern niet geladen, oude guard actief:", repr(_ex), flush=True)
    guard, krun, hooks = _guard_v1, None, None
    async def json_body(r: Request):
        guard(r)
        try: j = await r.json()
        except ValueError: j = None
        if not isinstance(j, dict): raise HTTPException(400, "JSON-object verwacht")
        return j
def bezig(c):
    v = collect.getmeta(c, "running")
    return krun.bezig(v) if krun else v == "1"
def chk(cat):
    if cat not in collect.CATS: raise HTTPException(404)
def services(c):
    try: return set(json.loads(collect.getmeta(c, "services") or "[]"))
    except Exception: return set()

V2 = STATIC / "v2" / "index.html"           # ext41: GUI V2 (gebouwd uit gui2/app); GUI=klassiek of ?gui=klassiek → de vorige interface
GUI_KOEKJE = "aiv_gui"                      # ext67: keuze per browser (schakelaar rechtsboven); wint van GUI in /etc/aiverslag.env
# ext67: knop rechtsboven in de klassieke interface om terug naar GUI V2 te gaan (de klassieke HTML zelf blijft onaangeroerd)
KNOP_V2 = ('<a id="aiv-gui-wissel" href="/gui/v2" title="Naar de nieuwe interface (GUI V2); dit wordt je standaard in deze browser" '
           'style="position:fixed;top:8px;right:8px;z-index:2147483000;padding:5px 10px;border-radius:6px;border:1px solid #3a4a5a;'
           'background:#0f1a24;color:#9fe0b0;font:600 12px/1.2 ui-monospace,Menlo,Consolas,monospace;text-decoration:none;'
           'box-shadow:0 2px 8px rgba(0,0,0,.35)">⇄ GUI V2</a>')

def gui_keuze(r: Request):
    """Welke interface op / komt: ?gui= (eenmalig) › koekje van de schakelaar › GUI in de env › v2."""
    for v in (r.query_params.get("gui"), r.cookies.get(GUI_KOEKJE), os.environ.get("GUI")):
        if (v or "").lower() in ("v2", "klassiek"):
            return v.lower()
    return "v2"

def klassiek_html():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    # ext65: in het Engels vertaalt een klein script uit GUI V2 de klassieke interface met dezelfde catalogus
    try:
        b = json.loads((STATIC / "v2" / "build.json").read_text())
        if b.get("klassiek") and b.get("taal_en") and "</head>" in html:
            html = html.replace("</head>", f'<meta name="aiv-taal-en" content="/v2/assets/{b["taal_en"]}">'
                                           f'<script src="/v2/assets/{b["klassiek"]}" defer></script></head>', 1)
    except Exception:
        pass
    if V2.exists() and "</body>" in html:
        html = html.replace("</body>", KNOP_V2 + "</body>", 1)
    kop = {"Cache-Control": "no-store"}
    if not os.environ.get("WEB_CSP"):                    # 1.8.6: alleen deze pagina heeft inline scripts nodig
        from kern import web as kweb
        kop["Content-Security-Policy"] = kweb.CSP_KLASSIEK
    return HTMLResponse(html, headers=kop)

@app.get("/", response_class=HTMLResponse)
def index(r: Request):
    if V2.exists() and gui_keuze(r) != "klassiek":
        return FileResponse(V2, headers={"Cache-Control": "no-cache"})
    return klassiek_html()

@app.get("/klassiek", response_class=HTMLResponse)
def klassiek():
    return klassiek_html()

@app.get("/gui/{keuze}")
def gui_wissel(keuze: str):
    """ext67: de schakelaar V1/V2. Onthoudt de keuze in deze browser (een jaar) en gaat naar /. Alleen een voorkeur, geen schrijfactie."""
    from fastapi.responses import RedirectResponse
    keuze = keuze.lower()
    if keuze not in ("v2", "klassiek"):
        raise HTTPException(404)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(GUI_KOEKJE, keuze, max_age=365 * 86400, path="/", samesite="lax", httponly=True)
    resp.headers["Cache-Control"] = "no-store"
    return resp

@app.get("/favicon.ico")
def favicon():
    p = STATIC / "favicon" / "favicon.ico"
    if not p.exists(): raise HTTPException(404)
    return FileResponse(p, media_type="image/x-icon", headers={"Cache-Control": "public, max-age=86400"})

def _vervalt(r):
    """ext40: wanneer het item vanzelf verdwijnt (expires_at, één bewaarbeleid in kern/db.py), of None."""
    try:
        from kern import db as _kdb
        return _kdb.vervalt(r["key"], r["severity"], r["status"], r["actie_nodig"], r["last_seen"])
    except Exception:
        return None

@app.get("/api/state")
def state():
    c = collect.db(); cats = []
    try:
        for cat, label in collect.CATS.items():
            rows = c.execute(f"SELECT * FROM f_{cat} ORDER BY {ORDER}").fetchall()
            st = c.execute("SELECT * FROM status WHERE cat=?", (cat,)).fetchone()
            cats.append({"id": cat, "label": label,
                "model": st["model"] if st else None, "n_facts": st["n_facts"] if st else None,
                "err": (st["err"] if st else "") or "",
                "items": [{"id": r["id"], "sev": r["severity"], "titel": r["titel"], "uitleg": r["uitleg"] or "",
                           "actie_nodig": bool(r["actie_nodig"]), "actie": r["actie"] or "", "fix": bool(r["fix"]) and bool(r["actie_nodig"]),
                           "status": r["status"], "ond": r["onderzoek"] or "", "ev": r["events"] or 0, "pv": r["prev_events"] or 0, "tot": r["total_events"] or 0, "first": r["first_seen"], "last": r["last_seen"], "count": r["count"],
                           "vervalt": _vervalt(r)}
                          for r in rows]})
        return {"running": bezig(c), "last": collect.getmeta(c, "last_ok"), "cats": cats, "sam": collect.getmeta(c, "samenvatting") or "", "busy": list(JOBS)}
    finally: c.close()

@app.post("/api/delete/{cat}/{i}")
def delete(cat: str, i: int, r: Request):
    guard(r); chk(cat); c = collect.db()
    row = c.execute(f"SELECT key, titel FROM f_{cat} WHERE id=?", (i,)).fetchone()
    if row: collect.note_feedback(c, cat, row[0], row[1])
    if row:
        c.execute("INSERT OR REPLACE INTO deleted VALUES(?,?,?)", (cat, row[0], int(time.time())))
        c.execute(f"DELETE FROM f_{cat} WHERE id=?", (i,)); c.commit()
    c.close(); return {"ok": True}

def start_run():
    if krun is None:
        threading.Thread(target=collect.run, daemon=True).start(); return {"ok": True}
    res = krun.start_run()               # ext40: als aparte dienst (aiverslag-run.service), niet in een thread van de webdienst
    if not res.get("ok"): return JSONResponse({"error": "Analyse starten mislukt: " + (res.get("fout") or "?")}, 500)
    return {"ok": True, "via": res.get("via")}

@app.post("/api/run")
def run(r: Request):
    guard(r); return start_run()

@app.post("/api/clearall")
def clearall(r: Request):
    guard(r); c = collect.db()
    if bezig(c):                               # de lopende analyse zou haar oude resultaten gewoon terugschrijven
        c.close(); raise HTTPException(409, "Er loopt al een volledige analyse. Probeer straks opnieuw.")
    for cat in collect.CATS: c.execute(f"DELETE FROM f_{cat}")
    c.executescript("DELETE FROM seen; DELETE FROM feedback; DELETE FROM stats; DELETE FROM ip_hist; DELETE FROM deleted; DELETE FROM approved; DELETE FROM status; DELETE FROM meta WHERE k IN ('init','last_ok','ifstat','dnsstat','inv_dns','samenvatting');")
    c.commit(); c.close()
    return start_run()

def load_fix(cat, i):
    chk(cat); c = collect.db()
    r = c.execute(f"SELECT * FROM f_{cat} WHERE id=?", (i,)).fetchone()
    if not r or not r["fix"]: raise HTTPException(404)
    fx = fixes.clean(json.loads(r["fix"]), r["key"] + " " + r["titel"], services(c))
    if not fx: raise HTTPException(400, "Fix niet meer geldig")
    return c, r, fx

@app.get("/api/fix/{cat}/{i}")
def fix_info(cat: str, i: int):
    c, r, fx = load_fix(cat, i); d = fixes.describe(fx, collect.BASE)
    return {"titel": r["titel"], "soort": SOORT.get(fx["type"], fx["type"]), "waarom": r["actie"] or r["uitleg"],
            "curl": d["curl"], "call": d["call"], "note": d["note"],
            "can_run": bool(d["call"] and all(WAUTH))}

def fix_fout(e):
    """Vaste tekst per soort fout; de details staan alleen in het log en in de tabel actions."""
    if isinstance(e, requests.exceptions.SSLError): return "FOUT: het certificaat van de firewall wordt niet vertrouwd. Details staan in het log van aiverslag-web."
    if isinstance(e, requests.exceptions.Timeout): return "FOUT: de firewall antwoordde niet op tijd. Kijk eerst na of de wijziging toch is doorgevoerd."
    if isinstance(e, requests.exceptions.ConnectionError): return "FOUT: geen verbinding met de firewall. Details staan in het log van aiverslag-web."
    return "FOUT: de fix kon niet worden uitgevoerd. Details staan in het log van aiverslag-web."

@app.post("/api/fix/{cat}/{i}/run")
def fix_run(cat: str, i: int, r: Request):
    guard(r); c, row, fx = load_fix(cat, i)
    if not fixes.plan(fx) or not all(WAUTH):
        return JSONResponse({"error": "Geen schrijf-key ingesteld of geen automatische fix."}, 400)
    try: res = uit = fixes.execute(fx, collect.BASE, WAUTH)
    except Exception as e:
        res, uit = f"FOUT: {e}", fix_fout(e)
        print(f"fix {cat}/{i} mislukt: {e!r}", file=sys.stderr)
    c.execute("INSERT INTO actions(ts,cat,key,call,result) VALUES(?,?,?,?,?)", (int(time.time()), cat, row["key"], json.dumps(fx), res))
    ok = fixes.gelukt(res)
    if ok: c.execute({k: f"UPDATE f_{k} SET status='fix uitgevoerd' WHERE id=?" for k in collect.CATS}[cat], (i,))       # mislukt: het item blijft open
    c.commit()
    return {"result": uit, "ok": ok}



JOBS, CHATS = {}, {}
INV_LOCK, CHAT_LOCK = threading.Lock(), threading.Lock()

@app.post("/api/investigate/{cat}/{i}")
def investigate_item(cat: str, i: int, r: Request):
    guard(r); chk(cat); c = collect.db()
    try:
        if bezig(c):
            return JSONResponse({"error": "Er loopt al een volledige analyse. Probeer straks opnieuw."}, 409)
        if not c.execute(f"SELECT 1 FROM f_{cat} WHERE id=?", (i,)).fetchone(): raise HTTPException(404)
    finally: c.close()
    k = f"{cat}:{i}"
    if k in JOBS: return {"ok": True}
    JOBS[k] = int(time.time())
    def work():
        try:
            try:
                from kern import aiwachter         # ext55: AI uit → meteen de reden in het item, ook bij een leeg dossier
            except Exception:
                aiwachter = None
            if aiwachter is not None:
                aiwachter.poort()
            with INV_LOCK:
                import investigate
                investigate.one(collect, cat, i)
        except Exception as e:
            print("onderzoek-fout:", repr(e), flush=True)
            try:                                   # ext55: AI uit → de reden in het item (zonder onderzoek_ts: later gewoon opnieuw),
                from kern import aiwachter         # ACHTER het vorige onderzoek: de opruiming (triage) leest daar het 'Oordeel:'
                if aiwachter.is_uit(e):
                    melding = f"[{time.strftime('%d/%m %H:%M')}] Het AI-model is nu niet beschikbaar ({e.reden}). Zie Taakbeheer › AI-wachter."
                    c2 = collect.db()
                    try:
                        c2.execute(f"UPDATE f_{cat} SET onderzoek = CASE WHEN COALESCE(onderzoek, '') = '' THEN ? "
                                   "ELSE onderzoek || char(10) || char(10) || ? END WHERE id=?", (melding, melding, i))
                        c2.commit()
                    finally: c2.close()
            except Exception as e2: print("onderzoek-fout (AI uit):", repr(e2), flush=True)
        finally: JOBS.pop(k, None)
    threading.Thread(target=work, daemon=True).start()
    return {"ok": True}

@app.post("/api/chat")
def chat_start(r: Request, body: dict = Depends(json_body)):
    guard(r)
    q = str(body.get("question", "")).strip()[:800]
    if not q: raise HTTPException(400, "Lege vraag")
    hist = [{"role": m["role"], "text": str(m.get("text", ""))[:600]} for m in (body.get("history") or [])[-6:]
            if isinstance(m, dict) and m.get("role") in ("u", "a")]
    for k in sorted(CHATS, key=lambda x: CHATS[x]["ts"])[:-19]: CHATS.pop(k, None)
    cid = secrets.token_hex(6)
    j = CHATS[cid] = {"steps": [], "answer": None, "done": False, "error": None, "ts": time.time()}
    def work():
        try:
            try:
                from kern import aiwachter         # ext55: AI uit → meteen het antwoord, ook als een andere vraag het slot heeft
            except Exception:
                aiwachter = None
            if aiwachter is not None:
                aiwachter.poort()
            with CHAT_LOCK:
                import chat
                if hooks is not None:
                    with hooks.als("chat"):        # ext40: expliciete rol voor de gecontroleerde context
                        j["answer"] = chat.run(collect, q, hist, j["steps"].append)
                else:
                    j["answer"] = chat.run(collect, q, hist, j["steps"].append)
        except Exception as e:
            if aiwachter is not None and aiwachter.is_uit(e):
                j["answer"] = f"Het AI-model is nu niet beschikbaar ({e.reden}). Zie Taakbeheer › AI-wachter."
            else: j["error"] = repr(e)[:200]
        finally: j["done"] = True
    threading.Thread(target=work, daemon=True).start()
    return {"id": cid}

@app.get("/api/chat/{cid}")
def chat_poll(cid: str):
    j = CHATS.get(cid)
    if not j: raise HTTPException(404)
    return {k: j[k] for k in ("steps", "answer", "done", "error")}

@app.get("/api/focus")
def focus_list():
    c = collect.db()
    try: return [dict(r) for r in c.execute("SELECT id, tekst, runs_left FROM focus WHERE runs_left>0 ORDER BY id")]
    finally: c.close()

@app.post("/api/focus")
def focus_add(r: Request, b: dict = Depends(json_body)):
    guard(r)
    t = str(b.get("tekst", "")).strip()[:300]
    if not t: raise HTTPException(400)
    try: n = max(1, min(24, int(b.get("runs", 3))))
    except Exception: n = 3
    c = collect.db(); c.execute("INSERT INTO focus(tekst, ts, runs_left) VALUES(?,?,?)", (t, int(time.time()), n)); c.commit(); c.close()
    return {"ok": True}

@app.post("/api/focus/{i}/delete")
def focus_del(i: int, r: Request):
    guard(r); c = collect.db(); c.execute("DELETE FROM focus WHERE id=?", (i,)); c.commit(); c.close(); return {"ok": True}

@app.get("/api/geheugen")
def geheugen_list():
    c = collect.db()
    try: return [dict(r) for r in c.execute("SELECT id, ts, soort, tekst FROM geheugen ORDER BY id DESC")]
    finally: c.close()

@app.post("/api/approve/{cat}/{i}")
def approve(cat: str, i: int, r: Request):
    guard(r); chk(cat); c = collect.db()
    row = c.execute(f"SELECT key, titel FROM f_{cat} WHERE id=?", (i,)).fetchone()
    if row:
        c.execute("INSERT OR REPLACE INTO approved VALUES(?,?,?,?)", (cat, row[0], row[1], int(time.time())))
        c.execute("UPDATE hypotheses SET status='afgewezen' WHERE key=?", (row[0],))
        c.execute(f"DELETE FROM f_{cat} WHERE id=?", (i,)); c.commit()
    c.close(); return {"ok": True}

@app.get("/api/triage")
def triage_log():
    c = collect.db()
    try: return [dict(r) for r in c.execute("SELECT ts,cat,key,titel,besluit,reden FROM triage_log ORDER BY id DESC LIMIT 100")]
    except Exception: return []
    finally: c.close()

@app.post("/api/ingest/zen")
async def ingest_zen(r: Request):
    tok = os.environ.get("ZEN_TOKEN", "")
    if not tok or not secrets.compare_digest(r.headers.get("x-token", "").encode("utf-8", "replace"), tok.encode("utf-8", "replace")): raise HTTPException(403)
    raw = await r.body()
    if len(raw) > 800000: raise HTTPException(413)
    try: j = json.loads(raw)
    except Exception: raise HTTPException(400)
    await run_in_threadpool(zen_bewaar, j)
    return {"ok": True}

def zen_bewaar(j):
    c = collect.db()
    c.execute("CREATE TABLE IF NOT EXISTS zen_push(id INTEGER PRIMARY KEY, ts INTEGER, data TEXT)")
    c.execute("INSERT INTO zen_push(ts, data) VALUES(?,?)", (int(time.time()), json.dumps(j)))
    c.execute("DELETE FROM zen_push WHERE id NOT IN (SELECT id FROM zen_push ORDER BY id DESC LIMIT 300)")
    c.commit(); c.close()
import ext6; ext6.routes(app, guard)
import ext7; ext7.routes(app, guard)
import ext8; ext8.routes(app, guard)
import ext9; ext9.routes(app, guard)
import ext17; ext17.routes(app, guard)
import ext18; ext18.routes(app, guard)
import ext19; ext19.routes(app, guard)
import ext20; ext20.routes(app, guard)
import ext21; ext21.routes(app, guard)
import ext22; ext22.routes(app, guard)
import ext23; ext23.routes(app, guard)
import ext24; ext24.routes(app, guard)
import ext25; ext25.routes(app, guard)
import ext26; ext26.routes(app, guard)
import ext27; ext27.routes(app, guard)
import ext28; ext28.routes(app, guard)
import ext29; ext29.routes(app, guard)
import ext30; ext30.routes(app, guard)
import ext31; ext31.routes(app, guard)
import ext32; ext32.routes(app, guard)
import ext33; ext33.routes(app, guard)
import ext34; ext34.routes(app, guard)
import ext35; ext35.routes(app, guard)
import ext37; ext37.routes(app, guard)
import ext38; ext38.routes(app, guard)
import ext39; ext39.routes(app, guard)
import ext40; ext40.routes(app, guard)
import ext41; ext41.routes(app, guard)
import ext42; ext42.routes(app, guard)
import ext43; ext43.routes(app, guard)
import ext44; ext44.routes(app, guard)
import ext45; ext45.routes(app, guard)
import ext46; ext46.routes(app, guard)
import ext47; ext47.routes(app, guard)
import ext48; ext48.routes(app, guard)
import ext49; ext49.routes(app, guard)
import ext50; ext50.routes(app, guard)
import ext51; ext51.routes(app, guard)
import ext52; ext52.routes(app, guard)
import ext53; ext53.routes(app, guard)
import ext54; ext54.routes(app, guard)
import ext55; ext55.routes(app, guard)
import ext56_configuratie; ext56_configuratie.routes(app, guard)
import ext57_ipanalyse; ext57_ipanalyse.routes(app, guard)
import ext59_meldbeleid; ext59_meldbeleid.routes(app, guard)
import ext62_meldfilter; ext62_meldfilter.routes(app, guard)
import ext64_over; ext64_over.routes(app, guard)
import ext66_crash; ext66_crash.routes(app, guard)
import ext67_uiterlijk; ext67_uiterlijk.routes(app, guard)
