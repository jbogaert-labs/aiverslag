# ext41: 🖥️ GUI V2 — AI-verslag V5 fase 1 (in de GUI heet alles gewoon AI-verslag / 🔭 Inzicht).
#  - De nieuwe interface (static/v2/, gebouwd uit gui2/app/ met esbuild) staat op /; de vorige blijft op /klassiek (en met GUI=klassiek
#    in /etc/aiverslag.env opnieuw op /; V2 blijft dan op /v2). Gehashte bestanden onder /v2/assets/ (immutable, 1 jaar in de cache).
#  - Realtime: GET /api/events (Server-Sent Events) — state, run (fase + voortgang), busy, niveau, gebeurtenis (verslag, detecties,
#    incidenten, blokkades, CrowdSec, intel, taak, AI, meldingen, wijzigingen), alarm, incident, blokkade, feed, ping. Eén poller voor
#    alle kijkers, alleen zolang er iemand kijkt; zie kern/sse.py.
#  - GET /api/gui/manifest (versie, build, panelen) en /api/gui/sse (status van de stroom).
#  - De service worker (/sw.js van ext17, met de bestaande pushmeldingen) krijgt een app-shell-cache: de schil en de laatste antwoorden
#    van de belangrijkste API's blijven beschikbaar als de server even onbereikbaar is (offline).
#  - In de uurlijkse analyse (collect-proces): de fase die nu loopt in inzicht.d/run-voortgang.json, zodat de GUI live meekijkt.
# Laden:  onderaan collect.py (na ext40): import ext41; ext41.install(sys.modules[__name__])
#         onderaan app.py (na ext40):     import ext41; ext41.routes(app, guard)
import os
import sys
import json
import time
import gzip
import functools

C = None
VERSIE = "41.0"
# Alleen de vaste bestanden van de interface gaan ingepakt weg: daar staat niets geheims in. API-antwoorden niet (BREACH).
GZIP_SOORT = {".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml"}
STATIC_V2 = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "v2")


@functools.lru_cache(maxsize=256)
def _gzip(pad, mtijd):
    """Het ingepakte bestand; één keer per versie (mtijd) gemaakt en daarna uit het geheugen."""
    with open(pad, "rb") as f:
        return gzip.compress(f.read(), 9, mtime=0)

HUB = None
API_CACHE = ["/api/state", "/api/runinfo", "/api/focus", "/api/inzicht/start", "/api/inzicht/soc", "/api/inzicht/incidenten",
             "/api/inzicht/toestellen", "/api/inzicht/blokkades", "/api/inzicht/dreiging", "/api/inzicht/patronen", "/api/gui/manifest"]


def _e(k, d=None):
    try:
        from kern import E
        return E(k, d)
    except Exception:
        return os.environ.get(k, d)


# ================================================================ collect-proces: run-voortgang
def _voortgang_pad():
    try:
        from kern import run as krun
        return os.path.join(krun.data_map(), "run-voortgang.json")
    except Exception:
        return None


def voortgang(fase, **extra):
    p = _voortgang_pad()
    if not p:
        return
    try:
        tmp = p + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"fase": fase, "ts": int(time.time()), **extra}, f)
        os.replace(tmp, p)
    except OSError:
        pass


def _met_fase(naam, fn):
    if getattr(fn, "_ext41", False):
        return fn

    def w(*a, **k):
        voortgang(naam)
        return fn(*a, **k)
    w._ext41 = True
    w.__wrapped__ = fn
    return w


def _ai_uit():
    """ext55: {"uit": True, "soort", "reden", "sinds"} als het AI-model uit is (de gedeelde staat van de AI-wachter, 3 s onthouden;
    blokkeert niet), anders None."""
    try:
        from kern import aiwachter
        return aiwachter.sse()
    except Exception:
        return None


def install(mod):
    """In het collect-proces: elke fase meldt zich aan het begin in run-voortgang.json (de webdienst leest dat voor de SSE-stroom)."""
    global C
    if C is not None:
        return
    C = mod
    try:
        for cat in list(C.COLL):
            C.COLL[cat] = _met_fase(f"verzamelen {cat}", C.COLL[cat])
        C.analyse = _met_fase("AI-analyse per categorie", C.analyse)
        try:
            import hunt
            hunt.run = _met_fase("jacht", hunt.run)
            hunt.explore_run = _met_fase("verkenning", hunt.explore_run)
            hunt.focus_run = _met_fase("focus", hunt.focus_run)
        except Exception:
            pass
        try:
            import investigate
            investigate.run = _met_fase("onderzoek", investigate.run)
            investigate.summarize = _met_fase("triage + samenvatting", investigate.summarize)
            investigate.learn = _met_fase("geheugen", investigate.learn)
        except Exception:
            pass
        orun = C.run

        def run(*a, **k):
            voortgang("start")
            try:
                return orun(*a, **k)
            finally:
                voortgang("klaar")
        C.run = run
    except Exception as ex:
        print("ext41 install:", repr(ex), file=sys.stderr)


# ================================================================ webdienst: bronnen voor de SSE-stroom
SEV = {"hoog": "hoog", "midden": "midden", "laag": "laag"}


def _bron_van(soort):
    s = (soort or "").lower()
    if s.startswith(("dns", "dga", "nx_", "tunnel", "beacon_dns", "phishing_dns", "c2_dns", "malware_dns", "lookalike_dns", "merk_phish",
                     "urlhaus_dns")):
        return "dns"
    if s.startswith(("cs_", "exploit_poging")):
        return "crowdsec"
    if s.startswith("mt_"):
        return "maltrail"
    if s.startswith(("zen_", "nieuwe_app")):
        return "zenarmor"
    if s.startswith(("kev", "kwetsbaar", "datalek", "lookalike", "mail_spoof")):
        return "intel"
    if s == "cfg_regel":                    # ext56: een geschonden regel van het configuratiebeheer
        return "configuratie"
    return "firewall"


def _ernst(prio=None, ernst=None, vertrouwen=None):
    try:
        p = float(prio if prio is not None else (float(ernst or 0) * float(vertrouwen or 0) / 10))
    except (TypeError, ValueError):
        return "laag"
    try:                                   # ext42: drempels i.p.v. vaste 5,6/2,5 (bijsturing)
        h, m = float(_e("V3_HOOG_PRIO", 5.6) or 5.6), float(_e("V3_MIDDEN_PRIO", 2.5) or 2.5)
    except (TypeError, ValueError):
        h, m = 5.6, 2.5
    return "hoog" if p >= h else "midden" if p >= m else "laag"


def _intern(ip):
    import ipaddress
    try:
        return ipaddress.ip_address(str(ip or "").split("/")[0]).is_private
    except ValueError:
        return False


class Bronnen:
    """Leest elke paar seconden wat er veranderde (goedkope queries op id/ts) en zet dat om in SSE-gebeurtenissen."""

    def __init__(self):
        self.cur = {}
        self.t = {}
        self.inc = {}
        self.eerste = True

    def mag(self, naam, s):
        nu = time.time()
        if nu - self.t.get(naam, 0) >= s:
            self.t[naam] = nu
            return True
        return False

    def poll(self):
        uit = []
        for naam, s, fn in (("v1", 0, self.v1), ("run", 0, self.run), ("busy", 0, self.busy), ("inzicht", 4, self.inzicht),
                            ("alarm", 3, self.alarm), ("schrijf", 5, self.schrijflog), ("intel", 15, self.intel), ("niveau", 30, self.niveau)):
            if s and not self.mag(naam, s):
                continue
            try:
                uit += fn() or []
            except Exception as ex:                     # één kapotte bron: de rest gaat door
                self.cur[f"fout:{naam}"] = repr(ex)[:200]
        self.eerste = False
        return uit

    # ---------------------------------------------------------------- v1-verslag
    def v1(self):
        collect = sys.modules.get("collect")
        if collect is None:
            return []
        c = collect.db()
        uit, cats = [], {}
        try:
            for cat, label in collect.CATS.items():
                r = c.execute(f"SELECT COUNT(*), SUM(severity='hoog'), SUM(actie_nodig), MAX(id), MAX(last_seen), TOTAL(LENGTH(onderzoek)), "
                              f"TOTAL(onderzoek_ts), SUM(status!='open'), TOTAL(count) FROM f_{cat}").fetchone()
                # sig: verandert ook als een item een onderzoek, een nieuwe status of een nieuwe run kreeg (niet alleen bij een ander aantal)
                cats[cat] = {"n": r[0] or 0, "hoog": r[1] or 0, "actie": r[2] or 0,
                             "sig": f"{r[3] or 0}:{r[4] or 0}:{int(r[5] or 0)}:{int(r[6] or 0)}:{r[7] or 0}:{int(r[8] or 0)}"}
                mx, vorige = r[3] or 0, self.cur.get("v1:" + cat)
                if vorige is not None and mx > vorige:
                    for x in c.execute(f"SELECT id, severity, titel FROM f_{cat} WHERE id>? ORDER BY id LIMIT 10", (vorige,)):
                        uit.append(("gebeurtenis", {"ts": int(time.time()), "bron": "verslag", "ernst": SEV.get(x[1], "laag"),
                                                    "tekst": f"nieuw in {label}: {x[2]}", "link": f"#verslag/{cat}/{x[0]}"}, f"v1:{cat}:{x[0]}"))
                self.cur["v1:" + cat] = mx
            last = collect.getmeta(c, "last_ok")
            sam = collect.getmeta(c, "samenvatting") or ""
        finally:
            c.close()
        st = {"cats": cats, "n": sum(x["n"] for x in cats.values()), "n_hoog": sum(x["hoog"] for x in cats.values()),
              "n_actie": sum(x["actie"] for x in cats.values()), "laatste": last, "sam": len(sam)}
        return [("state", st, None, True)] + uit

    def run(self):
        collect = sys.modules.get("collect")
        if collect is None:
            return []
        from kern import run as krun
        c = collect.db()
        try:
            v = collect.getmeta(c, "running")
            tijden = collect.getmeta(c, "tijden")
        finally:
            c.close()
        bezig, sinds = krun.bezig(v), krun.sinds(v)
        try:
            verwacht = (json.loads(tijden or "{}").get("fasen") or {}).get("totaal")
        except ValueError:
            verwacht = None
        fase = None
        if bezig:
            try:
                vg = json.load(open(_voortgang_pad()))
                if not sinds or vg.get("ts", 0) >= sinds - 5:
                    fase = vg.get("fase")
            except (OSError, ValueError, TypeError):
                pass
        pct = None
        if bezig and sinds and verwacht:
            pct = max(1, min(99, int((time.time() - sinds) * 100 / max(30, verwacht))))
        data = {"bezig": bezig, "sinds": sinds, "fase": fase if fase not in ("start", "klaar") else None, "pct": pct, "verwacht_s": verwacht,
                "ai": _ai_uit()}
        uit = [("run", data, None, True)]
        vorig = self.cur.get("run_bezig")
        if vorig is not None and vorig != bezig:
            uit.append(("gebeurtenis", {"ts": int(time.time()), "bron": "ai", "ernst": "ai",
                                        "tekst": "AI-run gestart" if bezig else "AI-run klaar — verslag bijgewerkt", "link": "#verslag"},
                        f"run:{int(sinds or time.time())}:{int(bezig)}"))
        self.cur["run_bezig"] = bezig
        return uit

    def busy(self):
        app = sys.modules.get("app")
        jobs = sorted(getattr(app, "JOBS", {}) or {}) if app else []
        return [("busy", {"jobs": jobs}, None, True)]

    # ---------------------------------------------------------------- Inzicht (inzicht.db)
    def inzicht(self):
        from v2 import kern as k2
        uit = []
        c = k2.db()
        try:
            eerste = "geb" not in self.cur
            # gebeurtenissen van Inzicht (nieuwe landen, interne scans, herstarts …; detecties komen uit de detectietabel)
            g0 = self.cur.get("geb")
            q = ("SELECT id, ts, soort, tekst, data FROM gebeurtenis WHERE soort!='detectie' AND " +
                 ("id>? ORDER BY id LIMIT 40" if g0 is not None else "ts>=? ORDER BY id DESC LIMIT 15"))
            mx = g0 if g0 is not None else c.execute("SELECT MAX(id) FROM gebeurtenis").fetchone()[0] or 0
            rijen = c.execute(q, (g0 if g0 is not None else int(time.time()) - 6 * 3600,)).fetchall()
            for r in (rijen if g0 is not None else reversed(rijen)):
                d = {}
                try:
                    d = json.loads(r["data"] or "{}")
                except ValueError:
                    pass
                dev = d.get("dev") or d.get("ip")
                uit.append(("gebeurtenis", {"ts": r["ts"], "bron": _bron_van(r["soort"]) if r["soort"] not in ("herstart", "bloot") else "taak",
                                            "ernst": "midden" if r["soort"] in ("scan_intern", "bloot", "land_nieuw") else "laag",
                                            "tekst": r["tekst"] or r["soort"], "link": f"#toestel/{dev}" if _intern(dev) else ""}, f"geb:{r['id']}"))
            self.cur["geb"] = max([mx] + [r["id"] for r in rijen])       # tot waar echt gelezen is: de rest volgt in de volgende ronde
            # nieuwe detecties
            d0 = self.cur.get("det") or (int(time.time()) - 6 * 3600, "")       # tijd én sleutel: er kunnen er meer dan 40 in één seconde zijn
            for r in c.execute("SELECT sleutel, soort, dev, doel, ernst, vertrouwen, titel, eerst, status FROM detectie WHERE (eerst, sleutel)>(?, ?) "
                               "ORDER BY eerst, sleutel LIMIT 40", d0):
                uit.append(("gebeurtenis", {"ts": r["eerst"], "bron": _bron_van(r["soort"]), "ernst": _ernst(None, r["ernst"], r["vertrouwen"]),
                                            "tekst": r["titel"] or r["soort"],
                                            "link": f"#toestel/{r['dev']}" if _intern(r["dev"]) else "#dreiging"}, f"det:{r['sleutel']}:{r['eerst']}"))
                d0 = (r["eerst"], r["sleutel"])
            self.cur["det"] = d0
            # incidenten: nieuw, of status/prioriteit gewijzigd
            for r in c.execute("SELECT id, titel, status, prio, ent, eerst, laatst FROM incident WHERE laatst>=? OR status='open'",
                               (int(time.time()) - 7 * 86400,)):
                sig = (r["status"], round(r["prio"] or 0, 1))
                oud = self.inc.get(r["id"])
                self.inc[r["id"]] = sig
                if oud == sig or (eerste and oud is None and (r["eerst"] or 0) < time.time() - 6 * 3600):
                    continue
                data = {"id": r["id"], "titel": r["titel"], "status": r["status"], "prio": round(r["prio"] or 0, 1), "ent": r["ent"]}
                uit.append(("incident", data, f"inc:{r['id']}:{sig[0]}:{sig[1]}"))
                tekst = (f"incident {r['titel']} (prio {sig[1]})" if oud is None else
                         f"incident {r['titel']}: {oud[0]} → {sig[0]}" if oud[0] != sig[0] else f"incident {r['titel']}: prio {oud[1]} → {sig[1]}")
                uit.append(("gebeurtenis", {"ts": r["laatst"] or int(time.time()), "bron": "incident", "ernst": _ernst(sig[1]) if sig[0] == "open" else "ok",
                                            "tekst": tekst, "link": f"#incident/{r['id']}"}, f"incg:{r['id']}:{sig[0]}:{sig[1]}"))
            # blokkades: wat de vrijhoud-lus of jij deed
            b0 = self.cur.get("blog")
            q = "SELECT id, ts, ip, actie, doel, ok, resultaat FROM blokkade_log WHERE " + ("id>? ORDER BY id LIMIT 30" if b0 is not None else
                                                                                           "ts>=? ORDER BY id DESC LIMIT 10")
            mx = b0 if b0 is not None else c.execute("SELECT MAX(id) FROM blokkade_log").fetchone()[0] or 0
            rijen = c.execute(q, (b0 if b0 is not None else int(time.time()) - 86400,)).fetchall()
            for r in (rijen if b0 is not None else reversed(rijen)):
                uit.append(("blokkade", {"ip": r["ip"], "actie": r["actie"], "ok": bool(r["ok"])}, f"blok:{r['id']}"))
                uit.append(("gebeurtenis", {"ts": r["ts"], "bron": "blokkade", "ernst": "ok" if r["ok"] else "hoog",
                                            "tekst": f"{r['actie']} {r['ip']}" + (f" → {r['doel']}" if r["doel"] else "") + ("" if r["ok"] else " (mislukt)"),
                                            "link": "#geblokkeerd"}, f"blogg:{r['id']}"))
            self.cur["blog"] = max([mx] + [r["id"] for r in rijen])
            # CrowdSec-alerts
            a0 = self.cur.get("cs", int(time.time()) - 6 * 3600)
            for r in c.execute("SELECT id, ts, scenario, ip, land, n FROM cs_alert WHERE ts>? AND id NOT LIKE 'd:%' ORDER BY ts LIMIT 30", (a0,)):
                sc = (r["scenario"] or "").split("/")[-1]
                uit.append(("gebeurtenis", {"ts": r["ts"], "bron": "crowdsec", "ernst": "midden",
                                            "tekst": f"{sc} van {r['ip']}" + (f" ({r['land']})" if r["land"] else "") + (f" ×{r['n']}" if (r["n"] or 0) > 1 else ""),
                                            "link": "#crowdsec"}, f"cs:{r['id']}"))
                a0 = max(a0, r["ts"] or 0)
            self.cur["cs"] = a0
            # de 10-minutentaak
            taak = k2.mget(c, "taak_laatst") or {}
            if taak.get("ts") and taak.get("ts") != self.cur.get("taak"):
                if "taak" in self.cur:
                    s = (taak.get("stappen") or {}).get("totaal_s")
                    uit.append(("gebeurtenis", {"ts": taak["ts"], "bron": "taak", "ernst": "laag",
                                                "tekst": "10-minutentaak klaar" + (f" in {round(s)} s" if s else ""), "link": ""}, f"taak:{taak['ts']}"))
                self.cur["taak"] = taak.get("ts")
        finally:
            c.close()
        return uit

    # ---------------------------------------------------------------- meldingen (verslag2.db push_log)
    def alarm(self):
        try:
            import ext17
            c = ext17.db()
        except Exception:
            return []
        uit = []
        try:
            p0 = self.cur.get("push")
            if p0 is None:
                p0 = c.execute("SELECT MAX(id) FROM push_log").fetchone()[0] or 0
                rijen = c.execute("SELECT id, ts, titel, tekst, alarm FROM push_log WHERE ts>=? ORDER BY id DESC LIMIT 8",
                                  (int(time.time()) - 86400,)).fetchall()[::-1]
                herhaal = True
            else:
                rijen = c.execute("SELECT id, ts, titel, tekst, alarm FROM push_log WHERE id>? ORDER BY id LIMIT 20", (p0,)).fetchall()
                herhaal = False
            for r in rijen:
                # ext59: alarm=1 = noodmelding (popup met sirene en de q/b-knoppen); alarm=2 = een bericht van 🚦 Meldingsbeleid naar de
                # app: alleen een gewone gebeurtenis (ernst hoog) in de feed, nooit de popup (besluit 31)
                soort = int(r["alarm"] or 0) if "alarm" in r.keys() else 0
                if soort == 1 and not herhaal:
                    uit.append(("alarm", {"id": r["id"], "ts": r["ts"], "titel": r["titel"], "tekst": r["tekst"]}, f"alarm:{r['id']}"))
                uit.append(("gebeurtenis", {"ts": r["ts"], "bron": "melding", "ernst": "hoog" if soort else "midden",
                                            "tekst": (r["titel"] or "") + (f" — {r['tekst']}" if r["tekst"] else ""),
                                            "link": "#meldbeleid" if soort == 2 else "#meldingen"}, f"push:{r['id']}"))
                p0 = max(p0, r["id"])
            self.cur["push"] = p0
        finally:
            c.close()
        return uit

    def schrijflog(self):
        try:
            from kern import web as kweb
            c = kweb._verbinding()
        except Exception:
            return []
        uit = []
        try:
            s0 = self.cur.get("schrijf")
            if s0 is None:
                self.cur["schrijf"] = c.execute("SELECT MAX(id) FROM schrijflog").fetchone()[0] or 0
                return []
            for r in c.execute("SELECT id, ts, methode, pad, status, ip FROM schrijflog WHERE id>? ORDER BY id LIMIT 30", (s0,)).fetchall():
                pad = r[3] or ""
                if not pad.startswith(("/api/push/ack", "/api/gui/")):
                    uit.append(("gebeurtenis", {"ts": r[1], "bron": "wijziging", "ernst": "info" if (r[4] or 0) < 400 else "midden",
                                                "tekst": f"{r[2]} {pad} → {r[4]}" + (f" ({r[5]})" if r[5] else ""), "link": "#systeem"}, f"sl:{r[0]}"))
                s0 = max(s0, r[0])
            self.cur["schrijf"] = s0
        finally:
            c.close()
        return uit

    def intel(self):
        try:
            from v4 import intel as v4intel
            c = v4intel.db()
        except Exception:
            return []
        uit = []
        try:
            f0 = self.cur.get("feed")
            rijen = c.execute("SELECT * FROM feed WHERE ts>? ORDER BY ts LIMIT 30", (f0 if f0 is not None else int(time.time()) - 3600,)).fetchall()
            for r in rijen:
                k = r.keys()
                nieuw = r["nieuw"] if "nieuw" in k else None
                uit.append(("feed", {"naam": r["naam"], "ok": bool(r["ok"]), "nieuw": nieuw, "n": r["n"] if "n" in k else None}, f"feed:{r['naam']}:{r['ts']}"))
                if f0 is not None and (not r["ok"] or nieuw):
                    uit.append(("gebeurtenis", {"ts": r["ts"], "bron": "intel", "ernst": "laag" if r["ok"] else "midden",
                                                "tekst": f"dreigingsfeed {r['naam']} " + (f"bijgewerkt (+{nieuw})" if r["ok"] else f"niet bijgewerkt: {(r['fout'] or '')[:80]}"),
                                                "link": "#dreiging"}, f"feedg:{r['naam']}:{r['ts']}"))
                f0 = max(f0 or 0, r["ts"] or 0)
            self.cur["feed"] = f0 if f0 is not None else int(time.time())
        finally:
            c.close()
        return uit

    def niveau(self):
        try:
            from v4 import web as v4web
            s = v4web.start(None, None)
        except Exception:
            return []
        n = s.get("niveau") or {}
        sc = s.get("score") or {}
        return [("niveau", {"niveau": n.get("niveau"), "redenen": n.get("redenen") or [], "score": sc.get("score"),
                            "incidenten": s.get("incidenten_n"), "ts": s.get("ts")}, None, True)]


def _interval():
    """SSE_INTERVAL_S uit de env (0,5–30 s); een ongeldige waarde valt terug op 2 s in plaats van de stroom te breken."""
    try:
        return min(30.0, max(0.5, float(_e("SSE_INTERVAL_S", "2") or 2)))
    except (TypeError, ValueError):
        return 2.0


def hub():
    global HUB
    if HUB is None:
        from kern import sse
        b = Bronnen()
        HUB = sse.Hub(poll=b.poll, interval=_interval())
        HUB.bronnen = b
    return HUB


# ================================================================ statische V2 en de service worker
def build_info():
    try:
        return json.load(open(os.path.join(STATIC_V2, "build.json")))
    except (OSError, ValueError):
        return None


SW_V2 = r"""
// ext41: GUI V2 — app-shell-cache en offline (de pushmeldingen hierboven blijven ongewijzigd)
const AIV_V2 = '@@BUILD@@', AIV_SHELL = @@SHELL@@, AIV_API = @@API@@;
const aivShell = 'aiv-v2-' + AIV_V2, aivApi = 'aiv-v2-api';
self.addEventListener('install', e => e.waitUntil(caches.open(aivShell).then(c => c.addAll(AIV_SHELL)).catch(() => null)));
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(L => Promise.all(L.filter(k => k.startsWith('aiv-v2-') && k !== aivShell && k !== aivApi).map(k => caches.delete(k))))));
const aivMetTijd = (r, ms) => new Promise((ok, nok) => { const t = setTimeout(() => nok(new Error('time-out')), ms); fetch(r).then(x => { clearTimeout(t); ok(x); }, e => { clearTimeout(t); nok(e); }); });
const aivOffline = (x, ts) => x ? x.blob().then(b => new Response(b, {status: 200, headers: {'Content-Type': x.headers.get('Content-Type') || 'application/json', 'X-AIV-Offline': ts || x.headers.get('X-AIV-Bewaard') || ''}})) : null;
const aivWeg = x => [502, 503, 504].includes(x.status);          // de proxy antwoordt, de webdienst zelf niet (herstart of update)
async function aivNavigatie(r) {
  let x;
  try { x = await aivMetTijd(r, 5000); if (x.ok) { const c = await caches.open(aivShell); c.put('/', x.clone()); } if (!aivWeg(x)) return x; }
  catch (e) { /* geen verbinding */ }
  const c = await caches.open(aivShell); return (await c.match('/')) || x || Response.error();
}
async function aivApiNetwerkEerst(r) {
  const c = await caches.open(aivApi);
  let x;
  try {
    x = await aivMetTijd(r, 12000);
    if (x.status === 401 || x.status === 403) { await caches.delete(aivApi); return x; }          // geen toegang (meer): ook geen bewaarde gegevens
    if (x.ok) { const b = await x.clone().blob(); c.put(r, new Response(b, {headers: {'Content-Type': x.headers.get('Content-Type') || 'application/json', 'X-AIV-Bewaard': new Date().toISOString()}})); }
    if (!aivWeg(x)) return x;
  } catch (e) { /* geen verbinding */ }
  return (await aivOffline(await c.match(r))) || x || Response.error();
}
self.addEventListener('fetch', e => {
  const r = e.request; if (r.method !== 'GET') return;
  const u = new URL(r.url); if (u.origin !== self.location.origin) return;
  if (u.pathname === '/api/events' || u.pathname.startsWith('/api/chat')) return;
  if (r.mode === 'navigate' && u.pathname === '/') { e.respondWith(aivNavigatie(r)); return; }
  if (u.pathname.startsWith('/v2/assets/')) {
    e.respondWith(caches.match(r).then(x => x || fetch(r).then(y => { if (y.ok) { const k = y.clone(); caches.open(aivShell).then(c => c.put(r, k)); } return y; })));
    return;
  }
  if (AIV_API.includes(u.pathname)) e.respondWith(aivApiNetwerkEerst(r));
});
"""


def sw_v2():
    """De app-shell-cache achteraan de service worker van ext17 (één SW per scope: de pushmeldingen blijven erin)."""
    try:
        import ext17
    except Exception:
        return False
    if "ext41: GUI V2" in ext17.SW:
        return True
    b = build_info()
    if not b:
        return False
    shell = ["/"] + ["/v2/assets/" + x for x in b.get("assets") or []]
    ext17.SW = ext17.SW + SW_V2.replace("@@BUILD@@", str(b.get("build", "0"))).replace("@@SHELL@@", json.dumps(shell)) \
        .replace("@@API@@", json.dumps(API_CACHE))
    return True


PANELEN = None


def routes(app, guard):
    from fastapi import Request
    from fastapi.responses import FileResponse, StreamingResponse, Response
    if getattr(app.state, "aiv_ext41", False):
        return
    app.state.aiv_ext41 = True
    sw_v2()

    @app.get("/api/events", include_in_schema=False)
    async def events(r: Request):
        guard(r)
        laatste = r.headers.get("last-event-id") or r.query_params.get("laatste") or None
        # ext46: ?soort=alarm[,niveau] — alleen die gebeurtenissen; alarm/niveau komen dan uit de lichte hub (kern.mobiel) die de
        # Android-app dag en nacht openhoudt (de volle GUI-hub bevraagt elke 2 s alle databanken)
        soorten, geldig = None, None
        h = hub()
        try:
            from kern import mobiel
            soorten = mobiel.soorten(r.query_params.get("soort"))
            if soorten and soorten <= mobiel.LICHT:
                h = mobiel.hub()
            tid = r.headers.get("x-av-app")             # app-token (ext33): bij elke ping nagaan of het nog bestaat (ingetrokken → stop)
            if tid:
                geldig = lambda: mobiel.app_token_geldig(tid)   # noqa: E731
        except Exception:
            pass
        return StreamingResponse(h.stroom(r, laatste, soorten, geldig), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no", "Connection": "keep-alive"})

    @app.get("/api/gui/manifest", include_in_schema=False)
    def manifest(r: Request):
        guard(r)
        b = build_info() or {}
        return {"versie": VERSIE, "build": b.get("build"), "gebouwd": b.get("gebouwd"), "v2": bool(b), "klassiek": "/klassiek",
                "standaard": "klassiek" if (_e("GUI", "v2") or "v2").lower() == "klassiek" else "v2", "sse": "/api/events",
                "sse_interval_s": hub().interval, "app_versie": _app_versie()}

    @app.get("/api/gui/sse", include_in_schema=False)
    def sse_status(r: Request):
        guard(r)
        h = hub()
        st = h.status()
        st["bronnen_fout"] = {k[5:]: v for k, v in h.bronnen.cur.items() if k.startswith("fout:")}
        return st

    @app.get("/v2", include_in_schema=False)
    @app.get("/v2/", include_in_schema=False)
    def v2_index():
        """GUI V2 altijd bereikbaar, ook met GUI=klassiek (de rooktest van de installer gebruikt dit adres)."""
        p = os.path.join(STATIC_V2, "index.html")
        if not os.path.isfile(p):
            return Response("GUI V2 is niet gebouwd (static/v2 ontbreekt)", status_code=404, media_type="text/plain; charset=utf-8")
        return FileResponse(p, headers={"Cache-Control": "no-cache"})

    @app.get("/v2/assets/{naam}", include_in_schema=False)
    def asset(naam: str, r: Request):
        # Het pad komt uit de lijst van de map zelf, nooit uit de naam in het verzoek
        try:
            with os.scandir(os.path.join(STATIC_V2, "assets")) as lijst:
                p = next((e.path for e in lijst if e.name == naam and e.is_file()), None)
        except OSError:
            p = None
        if not p:
            return Response(status_code=404)
        kop = {"Cache-Control": "public, max-age=31536000, immutable"}
        soort = GZIP_SOORT.get(os.path.splitext(p)[1])
        if soort:
            kop["Vary"] = "Accept-Encoding"
            if "gzip" in (r.headers.get("accept-encoding") or "").lower():
                return Response(_gzip(p, os.stat(p).st_mtime_ns), media_type=soort, headers=kop | {"Content-Encoding": "gzip"})
        return FileResponse(p, headers=kop)

    return True


def _app_versie():
    try:
        from v2 import kern as k2
        return k2.APPVERSIE
    except Exception:
        return None
