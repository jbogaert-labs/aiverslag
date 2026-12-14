# kern/db.py — databank van v1 (verslag2.db) zonder werk per verbinding:
#  - schema één keer per proces (en per set categorieën): collect.db() voerde bij ELKE verbinding ±35 CREATE/PRAGMA/ALTER
#    uit (/api/state elke 8 s ≈ 60 DDL-opdrachten); PRAGMA user_version noteert de schemaversie van v1 (40)
#  - indexen die ontbraken: stats(metric, ts), actions(ts), triage_log(ts), cti_log(ts), schrijflog(ts) (en ioc(cat) in intel.db)
#  - één bewaarbeleid voor de logtabellen van v1 (BEWAAR_V1), 's nachts uitgevoerd vanuit de 10-minutentaak
#  - één bewaarbeleid voor de items (f_*): kolom expires_at, berekend met vervalt()/vervalt_sql() — dezelfde regels die vroeger
#    verspreid zaten over collect.prune (per ernst ×(1 + actie nodig), 'fix uitgevoerd', 'mogelijk opgelost') en ext32 (open items
#    na STALE_H/STALE_HOOG_H); de CAP per categorie blijft apart
import os, json, time, sqlite3, threading

from . import E, EI, EF

SCHEMA_V1 = 40
_KLAAR = set()
_LOCK = threading.Lock()

INDEXEN_V1 = [("stats_metric_ts", "stats", "metric, ts"), ("actions_ts", "actions", "ts"), ("triage_log_ts", "triage_log", "ts"),
              ("cti_log_ts", "cti_log", "ts"), ("schrijflog_ts", "schrijflog", "ts")]
# tabel: (tijdkolom, standaard aantal dagen, env-sleutel om het aan te passen)
BEWAAR_V1 = {"triage_log": ("ts", 120, "BEWAAR_TRIAGE_D"), "actions": ("ts", 365, "BEWAAR_ACTIONS_D"), "cti_log": ("ts", 180, "BEWAAR_CTI_D"),
             "schrijflog": ("ts", 365, "BEWAAR_SCHRIJFLOG_D"), "stats": ("ts", 180, "BEWAAR_STATS_D")}


def eerste_keer(sleutel):
    """True de eerste keer dat dit proces `sleutel` ziet (thread-veilig)."""
    with _LOCK:
        if sleutel in _KLAAR:
            return False
        _KLAAR.add(sleutel)
        return True


def vergeet(sleutel=None):
    with _LOCK:
        if sleutel is None:
            _KLAAR.clear()
        else:
            _KLAAR.discard(sleutel)


def tabellen(c):
    return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def indexen_v1(c):
    """Ontbrekende indexen aanmaken (alleen voor tabellen die al bestaan). Geeft True als alles er is."""
    t = tabellen(c)
    alles = True
    for naam, tabel, kol in INDEXEN_V1:
        if tabel not in t:
            alles = False
            continue
        try:
            c.execute(f"CREATE INDEX IF NOT EXISTS {naam} ON {tabel}({kol})")
        except sqlite3.Error:
            alles = False
    return alles


def _sleutel_v1(pad, cats):
    return ("v1", os.path.abspath(pad), tuple(sorted(cats)))


def schema_v1_klaar(pad, cats):
    """Liep het schema van collect.db() al in dit proces voor deze databank en deze categorieën? (dan overslaan)"""
    with _LOCK:
        return _sleutel_v1(pad, cats) in _KLAAR


_IDX = {}


def na_schema_v1(c, pad, cats=None):
    """Na een geslaagd schema: onthouden (één keer per proces) en de versie noteren in PRAGMA user_version."""
    if cats is not None:
        with _LOCK:
            _KLAAR.add(_sleutel_v1(pad, cats))
    try:
        if c.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_V1:
            c.execute(f"PRAGMA user_version={SCHEMA_V1}")
            c.commit()
    except sqlite3.Error:
        pass


def indexen(c, pad):
    """Ontbrekende indexen (ook van extensietabellen zodra die bestaan); hoogstens één poging per 5 minuten tot alles er is."""
    k = os.path.abspath(pad)
    st = _IDX.get(k)
    if st == "klaar" or (st and time.time() - st < 300):
        return
    try:
        _IDX[k] = "klaar" if indexen_v1(c) else time.time()
        c.commit()
    except sqlite3.Error:
        _IDX[k] = time.time()


def opruimen_v1(pad=None, nu=None):
    """Bewaarbeleid voor de logtabellen van v1. Geeft {tabel: verwijderd}."""
    pad = pad or E("DB") or os.path.join(E("AIV_DIR") or "/opt/aiverslag", "verslag2.db")
    if not os.path.exists(pad):
        return {}
    nu = nu or int(time.time())
    weg = {}
    c = sqlite3.connect(pad, timeout=30)
    try:
        c.execute("PRAGMA busy_timeout=30000")
        t = tabellen(c)
        for tabel, (kol, dagen, env) in BEWAAR_V1.items():
            if tabel not in t:
                continue
            d = EI(env, dagen)
            if d <= 0:
                continue
            try:
                weg[tabel] = c.execute(f"DELETE FROM {tabel} WHERE {kol} < ?", (nu - d * 86400,)).rowcount
            except sqlite3.Error as ex:
                weg[tabel] = f"fout: {ex}"[:80]
        c.commit()
    finally:
        c.close()
    return weg


def opruimen_labels(c, nu=None):
    """inzicht.db: vrijgaven ('vrij:<ip>') die al meer dan 30 dagen verlopen zijn. Oordelen (vals/terecht) blijven altijd."""
    nu = nu or int(time.time())
    weg = 0
    try:
        for r in c.execute("SELECT sleutel, notitie FROM label WHERE soort='vrijgegeven'").fetchall():
            try:
                tot = (json.loads(r[1] or "{}") or {}).get("tot") or 0
            except (TypeError, ValueError):
                tot = 0
            if tot and tot < nu - 30 * 86400:
                weg += c.execute("DELETE FROM label WHERE sleutel=?", (r[0],)).rowcount
        c.commit()
    except sqlite3.Error:
        pass
    return weg


# ---------------------------------------------------------------- items van v1 (f_*): één bewaarbeleid met expires_at
NOOIT = 253402300799                           # 31/12/9999: 'verloopt niet vanzelf' in de MIN-berekening


def stale_uren():
    """Uren, uit dezelfde omgevingsvariabelen als vroeger. collect.prune: STALE_LAAG_H 3, STALE_MIDDEN_H 12, STALE_HOOG_H 48 (maal
    1 + actie_nodig); ext32: open items na STALE_H 24 (niet-hoog) en STALE_HOOG_H 72 (alle). Zonder STALE_HOOG_H in de omgeving
    gelden 48 en 72 naast elkaar, zoals vroeger."""
    return {"laag": EF("STALE_LAAG_H", 3), "midden": EF("STALE_MIDDEN_H", 12), "hoog": EF("STALE_HOOG_H", 48),
            "open": EF("STALE_H", 24), "open_hoog": EF("STALE_HOOG_H", 72)}


def _begint(k, *voor):
    k = (k or "").lower()                      # zoals SQLite's LIKE (ASCII hoofdletterongevoelig)
    return any(k.startswith(v) for v in voor)


def vervalt(key, severity, status, actie_nodig, last_seen, uren=None):
    """expires_at (epoch) van een item, of None als het niet vanzelf verloopt. Het item verdwijnt zodra expires_at < nu."""
    u = uren or stale_uren()
    kand = []
    ov = _begint(key, "ov:")
    if last_seen is not None and actie_nodig is not None and not ov and not _begint(key, "jacht:") and severity in ("laag", "midden", "hoog"):
        kand.append(last_seen + (1 + actie_nodig) * u[severity] * 3600)
    if status == "fix uitgevoerd" and not ov:
        kand.append(0)
    if status == "mogelijk opgelost" and last_seen is not None:
        kand.append(last_seen + 7200)
    if status == "open" and not ov and not _begint(key, "risico:") and last_seen is not None:
        # zoals SQL: 'severity != hoog' is onwaar als severity NULL is
        kand.append(last_seen + (min(u["open"], u["open_hoog"]) if severity is not None and severity != "hoog" else u["open_hoog"]) * 3600)
    return int(min(kand)) if kand else None


def vervalt_sql(uren=None):
    """Dezelfde berekening als vervalt(), als SQL-uitdrukking over de kolommen van een f_-tabel."""
    u = uren or stale_uren()
    r1 = ("CASE WHEN key NOT LIKE 'ov:%' AND key NOT LIKE 'jacht:%' AND severity IN ('laag','midden','hoog') THEN last_seen + "
          f"(1 + actie_nodig) * (CASE severity WHEN 'laag' THEN {u['laag']!r} WHEN 'midden' THEN {u['midden']!r} ELSE {u['hoog']!r} END) * 3600 END")
    r2 = "CASE WHEN status='fix uitgevoerd' AND key NOT LIKE 'ov:%' THEN 0 END"
    r3 = "CASE WHEN status='mogelijk opgelost' THEN last_seen + 7200 END"
    r4 = ("CASE WHEN status='open' AND key NOT LIKE 'ov:%' AND key NOT LIKE 'risico:%' THEN last_seen + "
          f"(CASE WHEN severity!='hoog' THEN {min(u['open'], u['open_hoog'])!r} ELSE {u['open_hoog']!r} END) * 3600 END")
    S = NOOIT
    return f"NULLIF(CAST(MIN(COALESCE({r1},{S}), COALESCE({r2},{S}), COALESCE({r3},{S}), COALESCE({r4},{S})) AS INTEGER), {S})"


def verloop(c, tabel, nu=None):
    """expires_at bijwerken en verlopen items verwijderen. Geeft het aantal verwijderde items."""
    if not tabel.startswith("f_") or not tabel[2:].replace("_", "").isalnum():
        raise ValueError("geen itemtabel: " + tabel)
    nu = int(nu or time.time())
    c.execute(f"UPDATE {tabel} SET expires_at = {vervalt_sql()}")
    return c.execute(f"DELETE FROM {tabel} WHERE expires_at IS NOT NULL AND expires_at < ?", (nu,)).rowcount
