# kern/mobiel.py — ext46 (V5 fase 6): de server-kant van de Android-app. Het meldingssysteem blijft wat het was (webpush van
# ext17, het app-kanaal Noodmeldingen, /api/app/meldingen, de Poortwachter die beslist wat je telefoon haalt); hier komt alleen bij:
#   - /api/events?soort=alarm[,niveau]: dezelfde SSE-stroom als GUI V2, maar uit een LICHTE hub (alleen push_log en het
#     dreigingsniveau) — de app houdt die verbinding dag en nacht open; de volle GUI-hub (verslag, incidenten, schrijflog …) zou dan
#     elke 2 s alle databanken bevragen. Elk alarm draagt zijn knoppen mee: ✓ Gezien en de eenmalige codes van ext25.
#   - /api/app/actie: een knop in de melding (Gezien · 🚧 Quarantaine · ⛔ Blokkeer · 🔓 Vrijgeven · 🧪 test) — alleen met een geldig
#     app-token; via de bestaande eenmalige codes (ext25.doe). Na een geslaagde quarantaine krijg je meteen een 🔓 Vrijgeven-code terug.
#   - /api/app/start: het kleine overzicht voor de widget en de offline-weergave (niveau, score, open 'hoog', laatste alarmen).
#   - /api/app/testalarm: een testalarm met een onschuldige 🧪-knop (niets wordt gewijzigd), voor de controle "< 10 s, scherm uit".
# ext59 (meldingsbeleid): push_log-rijen met alarm=2 (kanaal 'app' van een beleid) komen ook als alarm in de app; hun knoppen
# (✅ Bevestigen, 🔕 1 u stil) zijn codes uit werk.db mb_code, nooit uit acties: doe() zoekt eerst in acties, daarna in mb_code.
# Een AI drukt nooit op een knop: dit zijn alleen jouw handelingen, elk in het beslislog van werk.db.
import time
import secrets

from . import E, EI, werkdb

ACTIE_SOORTEN = {"q": "quarantaine", "b": "blokkeren", "v": "vrijgeven", "t": "test"}


def beschermd(ip):
    """ext47: staat dit adres in PROTECT_IPS? Dezelfde lijst die de Fix-knop (ext.py) nooit blokkeert — de knoppen in een
    noodmelding (browser en app) blokkeren zo'n adres nu ook nooit. Exacte adressen (ook in een andere schrijfwijze) of een subnet."""
    import ipaddress
    try:
        doel = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return False
    for x in str(E("PROTECT_IPS", "") or "").replace(";", ",").split(","):
        x = x.strip()
        if not x:
            continue
        try:
            if "/" in x:
                if doel in ipaddress.ip_network(x, strict=False):
                    return True
            elif ipaddress.ip_address(x) == doel:
                return True
        except ValueError:
            continue
    return False
_HUB = {"hub": None}


def log(*a):
    import sys
    print("kern.mobiel:", *a, file=sys.stderr, flush=True)


def app_token_geldig(tid):
    """Bestaat dit app-token (id uit x-av-app) nog? Bij elke ping van een open stroom: een ingetrokken token stopt de stroom."""
    try:
        import collect
        c = collect.db()
        try:
            r = c.execute("SELECT ts, laatst FROM app_tokens WHERE id=?", (int(tid),)).fetchone()
            if r is None:
                return False
            import ext32                                # ext49: een verlopen token (APP_TOKEN_DAGEN) stopt de stroom ook
            return not ext32.verlopen(max(r["laatst"] or 0, r["ts"] or 0))
        finally:
            c.close()
    except Exception:
        return True                                     # databank even bezet: de stroom niet afbreken, de volgende ping kijkt opnieuw


# ---------------------------------------------------------------- acties bij een alarm
def _vdb():
    import ext17
    return ext17.db()


def _acties_tabel(c):
    try:
        c.execute("CREATE TABLE IF NOT EXISTS acties(token TEXT PRIMARY KEY, ts INTEGER, soort TEXT, ip TEXT, label TEXT, gebruikt INTEGER DEFAULT 0,"
                  " resultaat TEXT)")
    except Exception:
        pass


def _melding_van(keys):
    """ext59: het melding-id uit de keys van een alarm=2-rij (["melding:12"]), of None."""
    import json
    try:
        for k in json.loads(keys or "[]"):
            if str(k).startswith("melding:"):
                return int(str(k).split(":", 1)[1])
    except (TypeError, ValueError):
        pass
    return None


def _mb_codes(melding):
    """ext59: de open e/s-codes van een melding voor de app (werk.db mb_code)."""
    try:
        from .meldbeleid import opslag
        wc = werkdb.verbind(timeout=5, schrijven=False)
        try:
            return opslag.codes_open(wc, melding, "app", werkdb.nu())
        finally:
            wc.close()
    except Exception:
        return []


def acties_bij(c, ts, alarm_id=None, melding=None):
    """De knoppen bij een alarm (push_log-rij): eenmalige codes van ext25 die rond hetzelfde moment gemaakt werden (zoals de
    alarm-popup ze koppelt) + ✓ Gezien. Max. 3 (Android toont er 3). ext59: bij een alarm=2-rij (melding = het melding-id uit de keys)
    alleen de codes van die melding uit mb_code, nooit een beveiligingsknop uit het tijdvenster."""
    uit = []
    if melding is not None:
        open_ = [{"token": a["token"], "titel": a["titel"], "soort": a["soort"], "gebruikt": False, "resultaat": None} for a in _mb_codes(melding)][:2]
        return ([{"soort": "gezien", "titel": "✓ Gezien", "id": alarm_id}] if alarm_id is not None else []) + open_
    try:
        for r in c.execute("SELECT token, ts, soort, ip, label, gebruikt, resultaat FROM acties WHERE ts BETWEEN ? AND ? ORDER BY ts, rowid",
                           (int(ts) - 180, int(ts) + 5)).fetchall():
            if r["soort"] not in ACTIE_SOORTEN:
                continue
            uit.append({"token": r["token"], "titel": r["label"] or ACTIE_SOORTEN[r["soort"]], "soort": r["soort"], "gebruikt": bool(r["gebruikt"]),
                        "resultaat": r["resultaat"]})
    except Exception:
        pass
    open_ = [a for a in uit if not a["gebruikt"]][:2]
    return ([{"soort": "gezien", "titel": "✓ Gezien", "id": alarm_id}] if alarm_id is not None else []) + open_


def alarm_data(c, r):
    d = {"id": r["id"], "ts": r["ts"], "titel": r["titel"], "tekst": r["tekst"]}
    k = r.keys()
    mid = _melding_van(r["keys"]) if "alarm" in k and r["alarm"] == 2 and "keys" in k else None
    d["acties"] = acties_bij(c, r["ts"], r["id"], melding=mid if mid is not None else (-1 if "alarm" in k and r["alarm"] == 2 else None))
    if str(r["status"] if "status" in r.keys() else "").startswith("test"):
        d["test"] = True
    return d


def alarm(aid):
    c = _vdb()
    try:
        _acties_tabel(c)
        r = c.execute("SELECT id, ts, titel, tekst, status, ack, alarm, keys FROM push_log WHERE id=? AND alarm IN (1,2)", (int(aid),)).fetchone()
        if not r:
            return None
        d = alarm_data(c, r)
        d["gezien"] = bool(r["ack"])
        return d
    finally:
        c.close()


def maak_token(c, soort, ip, label):
    tok = secrets.token_urlsafe(16)
    c.execute("INSERT INTO acties(token, ts, soort, ip, label) VALUES(?,?,?,?,?)", (tok, int(time.time()), soort, ip, label))
    return tok


def doe(token):
    """Voert een eenmalige code uit: q/b zoals ext25 (quarantaine, blokkeren), v = vrijgeven, t = testknop. Geeft (ok, tekst).
    ATOMAIR: eerst claimen (gebruikt 0 → 2 'bezig') — twee gelijktijdige verzoeken (de knop in de browser én die in de app, of een
    dubbele tik) voeren de actie nooit twee keer uit. Een al gebruikte code geeft het bewaarde resultaat terug (geen replay)."""
    import ext25
    tok = str(token or "")[:64]
    c = _vdb()
    try:
        _acties_tabel(c)
        r = c.execute("SELECT * FROM acties WHERE token=?", (tok,)).fetchone()
        if not r:
            try:                                        # ext59: een code van het meldingsbeleid (app of webpush), nooit een ntfy-code
                from . import meldbeleid
                m = meldbeleid.code_doe(tok)
            except Exception as ex:
                log("meldbeleid-code:", type(ex).__name__)
                m = None
            return m if m is not None else (False, "onbekende of verlopen knop")
        if r["gebruikt"] == 1:
            return True, r["resultaat"] or "al uitgevoerd"
        if r["gebruikt"]:
            return False, "deze knop wordt al uitgevoerd"
        if (r["ts"] or 0) < time.time() - 86400:
            return False, "deze knop is verlopen (ouder dan 24 u)"
        if r["soort"] not in ACTIE_SOORTEN:
            return False, "onbekende knop"
        n = c.execute("UPDATE acties SET gebruikt=2 WHERE token=? AND gebruikt=0", (tok,)).rowcount
        c.commit()
        if n != 1:
            return False, "deze knop wordt al uitgevoerd"
    finally:
        c.close()
    try:
        if r["soort"] == "q":
            res = ext25.quarantaine(r["ip"], ext25.QUAR_H, "via noodmelding", "noodmelding")
        elif r["soort"] == "b":
            if beschermd(r["ip"]):                       # ext47: PROTECT_IPS geldt ook voor de knop in een noodmelding
                raise ValueError(f"{r['ip']} staat in PROTECT_IPS (beschermd adres): niet geblokkeerd")
            res = ext25.blokkeer(r["ip"])
        elif r["soort"] == "v":
            res = ext25.vrijgeven(r["ip"], "noodmelding (app)")
        else:
            res = "de testknop werkt — er is niets gewijzigd"
        ok = True
    except Exception as ex:
        res, ok = f"mislukt: {ex}"[:200], False
    c = _vdb()
    try:
        c.execute("UPDATE acties SET gebruikt=?, resultaat=? WHERE token=?", (1 if ok else 0, str(res)[:500], tok))
        c.commit()
    finally:
        c.close()
    return ok, res


_ORIG = {}


def installeer_doe():
    """ext25.doe vervangen door doe() hierboven: de bestaande /api/actie (webpush-knoppen) kent dan ook v en t, en q/b worden atomair
    geclaimd (dezelfde uitvoering als ext25: quarantaine QUAR_H uur of blokkeren)."""
    try:
        import ext25
    except Exception:
        return False
    if getattr(ext25.doe, "_ext46", False):
        return True
    _ORIG["doe"] = ext25.doe
    doe._ext46 = True
    ext25.doe = doe
    return True


def actie(body, app_id=None, ip=None, ua=None):
    """Een knop uit een melding van de app. body: {token} of {gezien: alarm-id}. Geeft {ok, tekst, vervolg}."""
    b = body or {}
    wc = werkdb.verbind()
    try:
        if b.get("gezien") is not None:
            try:
                aid = int(b.get("gezien"))
            except (TypeError, ValueError):
                raise ValueError("gezien: alarm-id ontbreekt")
            c = _vdb()
            try:
                n = c.execute("UPDATE push_log SET ack=1 WHERE id=? AND alarm IN (1,2)", (aid,)).rowcount
                c.commit()
            finally:
                c.close()
            werkdb.beslis_log(wc, "app", f"alarm:{aid}", "gezien via de app", ip=ip, ua=ua, data={"app": app_id})
            return {"ok": n > 0, "tekst": "✓ gezien" if n else "onbekend alarm", "vervolg": []}
        tok = str(b.get("token") or "")[:64]
        if len(tok) < 10:
            raise ValueError("token ontbreekt")
        c = _vdb()
        try:
            _acties_tabel(c)
            r = c.execute("SELECT soort, ip, label, gebruikt FROM acties WHERE token=?", (tok,)).fetchone()
        finally:
            c.close()
        ok, tekst = doe(tok)
        vervolg = []
        if ok and r and r["soort"] == "q" and not r["gebruikt"]:
            c = _vdb()
            try:
                t2 = maak_token(c, "v", r["ip"], f"🔓 Vrijgeven {r['ip']}")
                c.commit()
            finally:
                c.close()
            vervolg.append({"token": t2, "titel": f"🔓 Vrijgeven {r['ip']}", "soort": "v"})
        werkdb.beslis_log(wc, "app", f"actie:{(r['soort'] if r else 'meldbeleid')}:{(r['ip'] if r else '')}",
                          ("uitgevoerd: " if ok else "mislukt: ") + (r["label"] if r else "knop van het meldingsbeleid"), ip=ip, ua=ua, reden=str(tekst)[:300],
                          data={"app": app_id})
        return {"ok": ok, "tekst": tekst, "vervolg": vervolg}
    finally:
        wc.close()


def testalarm(app_id=None, ip=None, ua=None):
    """Testalarm voor de app (SSE + peiling): een push_log-rij met alarm=1 en een 🧪-knop die niets wijzigt."""
    import ext17
    c = _vdb()
    try:
        _acties_tabel(c)
        maak_token(c, "t", None, "🧪 Testknop")
        c.commit()
        ext17.log(c, "Test: noodmelding (app)", "Zo komt een noodmelding binnen: scherm aan, alarmgeluid, knoppen. Tik op ✓ Gezien om te stoppen.",
                  "test (app)", (), alarm=1)
        aid = c.execute("SELECT MAX(id) FROM push_log").fetchone()[0]
    finally:
        c.close()
    wc = werkdb.verbind()
    try:
        werkdb.beslis_log(wc, "app", f"alarm:{aid}", "testalarm gevraagd", ip=ip, ua=ua, data={"app": app_id})
    finally:
        wc.close()
    return {"ok": True, "id": aid}


def _open_hoog():
    try:
        import collect
        c = collect.db()
    except Exception:
        return None
    try:
        n = 0
        for cat in collect.CATS:
            try:
                n += c.execute(f"SELECT COUNT(*) FROM f_{cat} WHERE status='open' AND severity='hoog' AND key NOT LIKE 'ov:%'").fetchone()[0]
            except Exception:
                pass
        return n
    finally:
        c.close()


def start():
    """Klein overzicht voor de widget en de offline-weergave van de app."""
    uit = {"nu": int(time.time()), "niveau": None, "score": None, "redenen": [], "incidenten": None, "open_hoog": _open_hoog(), "meldingen": []}
    try:
        from v4 import web as v4web
        s = v4web.start(None, None)
        n, sc = s.get("niveau") or {}, s.get("score") or {}
        uit.update({"niveau": n.get("niveau"), "redenen": [str(x)[:120] for x in (n.get("redenen") or [])[:3]], "score": sc.get("score"),
                    "incidenten": s.get("incidenten_n"), "ts": s.get("ts")})
    except Exception as ex:
        uit["fout"] = f"{type(ex).__name__}"
    c = _vdb()
    try:
        for r in c.execute("SELECT id, ts, titel, tekst, ack FROM push_log WHERE alarm IN (1,2) ORDER BY id DESC LIMIT 10"):
            uit["meldingen"].append({"id": r["id"], "ts": r["ts"], "titel": r["titel"], "tekst": (r["tekst"] or "")[:300], "gezien": bool(r["ack"])})
        try:
            import collect
            uit["laatste_run"] = collect.getmeta(c, "last_ok")
        except Exception:
            pass
    finally:
        c.close()
    return uit


# ---------------------------------------------------------------- de lichte SSE-hub voor de app
class AppBron:
    """alarm (push_log, elke ~2 s) en niveau (elke V5_APP_NIVEAU_S, standaard 60 s) — niets anders."""

    def __init__(self):
        self.p0, self.t_niveau, self.start = None, 0.0, time.time()
        self.cur = {}

    def poll(self):
        uit = []
        try:
            uit += self.alarm()
            self.cur.pop("fout:alarm", None)
        except Exception as ex:
            self.cur["fout:alarm"] = repr(ex)[:200]
        if time.time() - self.t_niveau >= max(10, EI("V5_APP_NIVEAU_S", 60)):
            self.t_niveau = time.time()
            try:
                uit += self.niveau()
            except Exception as ex:
                self.cur["fout:niveau"] = repr(ex)[:200]
        return uit

    def alarm(self):
        c = _vdb()
        try:
            _acties_tabel(c)
            if self.p0 is None:
                self.p0 = c.execute("SELECT MAX(id) FROM push_log WHERE ts < ?", (int(self.start) - 5,)).fetchone()[0] or 0
            rijen = c.execute("SELECT id, ts, titel, tekst, status, alarm, keys FROM push_log WHERE id>? ORDER BY id LIMIT 20", (self.p0,)).fetchall()
            uit = []
            for r in rijen:
                self.p0 = max(self.p0, r["id"])
                if r["alarm"] in (1, 2):                 # ext59: 2 = meldingsbeleid (kanaal app), ook luid
                    uit.append(("alarm", alarm_data(c, r), f"alarm:{r['id']}"))
            return uit
        finally:
            c.close()

    def niveau(self):
        s = start()
        return [("niveau", {k: s.get(k) for k in ("niveau", "score", "redenen", "incidenten", "open_hoog", "ts")}, None, True)]


def hub():
    if _HUB["hub"] is None:
        from . import sse
        try:
            interval = min(10.0, max(1.0, float(EI("V5_APP_SSE_S", 2))))
        except Exception:
            interval = 2.0
        b = AppBron()
        ping = min(60.0, max(1.0, float(EI("V5_APP_PING_S", 20))))       # hartslag (de app rekent op elke 20 s; tests korter)
        h = sse.Hub(poll=b.poll, interval=interval, ping_s=ping, ring=100, wachtrij=200, naam="licht")
        h.bronnen = b
        _HUB["hub"] = h
    return _HUB["hub"]


LICHT = {"alarm", "niveau"}


def soorten(q):
    """'alarm,niveau' → {'alarm', 'niveau'}; leeg → None (alles)."""
    s = {x.strip().lower() for x in str(q or "").split(",") if x.strip()}
    return s or None
