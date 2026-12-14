# kern/meet.py — prestatiemetingen (ext42): HTTP-latentie (OPNsense, Ollama, feeds), DB-querytijden, weblatentie per route,
# plannerduur (run-fasen, stappen van de 10-minutentaak) en werkertaken. In het geheugen geaggregeerd (n, som, max, fouten,
# reservoir voor p50/p95) en periodiek als één rij per (bron, soort, naam) naar werk.db.prestatie — nooit per verzoek schrijven.
import os, re, time, random, sqlite3, threading, contextlib
from urllib.parse import urlsplit

from . import E, EF, aan

BRON = os.environ.get("AIV_MEET_BRON") or "?"
_AGG = {}
_LOCK = threading.Lock()
_GEINSTRUMENTEERD = {"http": False}
RESERVOIR = 256
_ID = re.compile(r"(?<=/)(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{36}|(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{6,}:[0-9a-f:]+)(?=/|$)", re.I)


def noteer(soort, naam, s, fout=False, bron=None):
    """Eén meting (seconden). Thread-veilig; wordt pas bij flush() weggeschreven."""
    if not aan("V5_MEET", True):
        return
    k = (bron or BRON, str(soort)[:40], str(naam)[:160])
    with _LOCK:
        a = _AGG.get(k)
        if a is None:
            a = _AGG[k] = {"n": 0, "s": 0.0, "max": 0.0, "fouten": 0, "res": []}
        a["n"] += 1
        a["s"] += float(s)
        a["max"] = max(a["max"], float(s))
        if fout:
            a["fouten"] += 1
        if len(a["res"]) < RESERVOIR:
            a["res"].append(float(s))
        else:
            i = random.randrange(a["n"])
            if i < RESERVOIR:
                a["res"][i] = float(s)


@contextlib.contextmanager
def tijd(soort, naam, bron=None):
    t0, fout = time.perf_counter(), False
    try:
        yield
    except BaseException:
        fout = True
        raise
    finally:
        noteer(soort, naam, time.perf_counter() - t0, fout=fout, bron=bron)


def _pct(xs, p):
    if not xs:
        return None
    xs = sorted(xs)
    k = max(0, min(len(xs) - 1, int(round(p * (len(xs) - 1)))))
    return xs[k]


def flush(bron=None):
    """Schrijft de aggregaten naar werk.db (één rij per sleutel) en leegt het geheugen. Fouten stil. Geeft het aantal rijen."""
    with _LOCK:
        if bron:
            sleutels = [k for k in _AGG if k[0] == bron]
        else:
            sleutels = list(_AGG)
        rijen = [(k, _AGG.pop(k)) for k in sleutels]
    if not rijen:
        return 0
    try:
        from . import werkdb
        c = werkdb.verbind(timeout=3)
        try:
            t = werkdb.nu()
            with werkdb.transactie(c):
                c.executemany("INSERT INTO prestatie(ts, bron, soort, naam, n, s, p50, p95, max, fouten) VALUES(?,?,?,?,?,?,?,?,?,?)",
                              [(t, k[0], k[1], k[2], a["n"], round(a["s"], 6), _pct(a["res"], .5), _pct(a["res"], .95), round(a["max"], 6),
                                a["fouten"]) for k, a in rijen])
        finally:
            c.close()
        return len(rijen)
    except Exception:
        return 0


def sjabloon_pad(url):
    """(soort, naam) voor een URL: OPNsense- en Ollama-paden als sjabloon (id's → {x}); andere hosts op hostnaam."""
    try:
        d = urlsplit(url)
    except Exception:
        return "http", "?"
    pad = _ID.sub("{x}", d.path or "/")
    basis = lambda u: urlsplit(u).netloc if u else None
    opn = basis(E("OPN_URL") or "")
    oll = basis(E("OLLAMA") or "http://127.0.0.1:11434")
    if opn and d.netloc == opn:
        return "opnsense", pad[:120]
    if oll and d.netloc == oll:
        return "ollama", pad[:120]
    return "http", d.netloc[:80]


def instrumenteer(bron):
    """Eén keer per proces: BRON zetten en requests.adapters.HTTPAdapter.send omwikkelen (alle HTTP van dit proces)."""
    global BRON
    BRON = bron
    if _GEINSTRUMENTEERD["http"]:
        return False
    try:
        from requests import adapters
    except Exception:
        return False
    orig = adapters.HTTPAdapter.send
    if getattr(orig, "_aiv_meet", False):
        _GEINSTRUMENTEERD["http"] = True
        return False

    def send(self, request, *a, **k):
        t0, fout = time.perf_counter(), False
        try:
            r = orig(self, request, *a, **k)
            fout = r.status_code >= 400
            return r
        except Exception:
            fout = True
            raise
        finally:
            try:
                soort, naam = sjabloon_pad(request.url)
                noteer(soort, f"{request.method} {naam}" if soort != "http" else naam, time.perf_counter() - t0, fout=fout)
            except Exception:
                pass
    send._aiv_meet = True
    adapters.HTTPAdapter.send = send
    _GEINSTRUMENTEERD["http"] = True
    return True


# ---------------------------------------------------------------- DB-querytijden
_SQL_SJ = re.compile(r"^\s*(\w+)(?:.*?\b(?:FROM|INTO|UPDATE|TABLE)\s+[\"'`]?(\w+))?", re.I | re.S)


def _sql_naam(db, sql):
    m = _SQL_SJ.match(sql or "")
    if not m:
        return f"{db}:?"
    w = (m.group(1) or "?").upper()
    if w == "UPDATE":
        t = re.match(r"^\s*UPDATE\s+[\"'`]?(\w+)", sql, re.I)
        return f"{db}:UPDATE {t.group(1) if t else '?'}"
    return f"{db}:{w} {m.group(2) or ''}".strip()


class Verbinding(sqlite3.Connection):
    """sqlite3.Connection die execute/executemany/executescript/commit timet (soort 'db'). Verder gelijk aan de gewone verbinding."""

    def __init__(self, database, *a, **k):
        super().__init__(database, *a, **k)
        try:
            self._aiv_db = os.path.basename(str(database).split("?")[0].replace("file:", "")) or "?"
        except Exception:
            self._aiv_db = "?"

    def execute(self, sql, *a, **k):
        t0, fout = time.perf_counter(), False
        try:
            return super().execute(sql, *a, **k)
        except Exception:
            fout = True
            raise
        finally:
            noteer("db", _sql_naam(self._aiv_db, sql), time.perf_counter() - t0, fout=fout)

    def executemany(self, sql, *a, **k):
        t0, fout = time.perf_counter(), False
        try:
            return super().executemany(sql, *a, **k)
        except Exception:
            fout = True
            raise
        finally:
            noteer("db", _sql_naam(self._aiv_db, sql) + " (many)", time.perf_counter() - t0, fout=fout)

    def executescript(self, sql, *a, **k):
        t0 = time.perf_counter()
        try:
            return super().executescript(sql, *a, **k)
        finally:
            noteer("db", f"{self._aiv_db}:SCRIPT", time.perf_counter() - t0)

    def commit(self):
        t0 = time.perf_counter()
        try:
            return super().commit()
        finally:
            noteer("db", f"{self._aiv_db}:COMMIT", time.perf_counter() - t0)


def factory():
    """De verbindingsklasse voor sqlite3.connect(factory=…): getimed als V5_MEET en V5_MEET_DB aan staan."""
    return Verbinding if (aan("V5_MEET", True) and aan("V5_MEET_DB", True)) else sqlite3.Connection


# ---------------------------------------------------------------- samenvatting (performance.json, GUI)
def samenvatting(dagen=7, c=None, soorten=None):
    """Gewogen aggregaat over de prestatie-rijen van de laatste `dagen`: {soort: [{bron, naam, n, gem_ms, p50_ms, p95_ms, max_ms, fouten}]}."""
    from . import werkdb
    eigen = c is None
    try:
        c = c or werkdb.verbind(timeout=5)
    except Exception:
        return {}
    try:
        since = werkdb.nu() - int(dagen * 86400)
        rijen = c.execute("SELECT bron, soort, naam, SUM(n) n, SUM(s) s, MAX(max) mx, SUM(fouten) f, SUM(p50*n)/SUM(n) p50,"
                          " MAX(p95) p95 FROM prestatie WHERE ts >= ? GROUP BY bron, soort, naam ORDER BY soort, s DESC", (since,)).fetchall()
        uit = {}
        for r in rijen:
            if soorten and r["soort"] not in soorten:
                continue
            n = r["n"] or 0
            uit.setdefault(r["soort"], []).append({
                "bron": r["bron"], "naam": r["naam"], "n": n, "gem_ms": round((r["s"] or 0) / n * 1000, 2) if n else None,
                "p50_ms": round((r["p50"] or 0) * 1000, 2) if r["p50"] is not None else None,
                "p95_ms": round((r["p95"] or 0) * 1000, 2) if r["p95"] is not None else None,
                "max_ms": round((r["mx"] or 0) * 1000, 2), "fouten": r["f"] or 0, "totaal_s": round(r["s"] or 0, 3)})
        for k in uit:
            uit[k] = uit[k][:300]
        return uit
    except Exception:
        return {}
    finally:
        if eigen:
            c.close()


_FLUSH = {"thread": None}


def flush_interval(elke_s=None):
    """ext47: seconden tussen twee flushes — minstens 10; een ongeldige V5_MEET_FLUSH_S = 300 (vroeger liep de lus dan zonder pauze)."""
    try:
        return max(10.0, float(elke_s or EF("V5_MEET_FLUSH_S", 300) or 300))
    except (TypeError, ValueError):
        return 300.0


def flush_thread(bron, elke_s=None):
    """Daemonthread die elke V5_MEET_FLUSH_S seconden flusht (webdienst). Eén per proces."""
    if _FLUSH["thread"] is not None:
        return _FLUSH["thread"]

    def lus():
        while True:
            try:
                time.sleep(flush_interval(elke_s))
                flush(bron)
            except Exception:
                time.sleep(10)
    t = threading.Thread(target=lus, name="aiv-meet-flush", daemon=True)
    t.start()
    _FLUSH["thread"] = t
    return t
