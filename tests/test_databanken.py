"""The four SQLite databases: locks, maintenance, migrations and the queries that must not read a whole table.

Run from the repository root:  python -m pytest tests -q
"""
import os
import sqlite3
import subprocess
import sys
import time
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AIV = os.path.join(ROOT, "aiverslag")
sys.path.insert(0, AIV)

from v2 import kern, taak  # noqa: E402

DAG = 86400


@pytest.fixture
def inz(tmp_path, monkeypatch):
    monkeypatch.setattr(kern, "DB", str(tmp_path / "inzicht.db"))
    monkeypatch.setattr(kern, "DB1", str(tmp_path / "verslag2.db"))
    monkeypatch.setattr(kern, "DATA", str(tmp_path / "inzicht.d"))
    monkeypatch.setattr(taak, "_D", {"t0": None, "deadline": None, "overgeslagen": False})
    c = kern.db()
    yield c
    c.close()


def test_finished_step_releases_the_write_lock(inz):
    taak._gedaan(inz, "v3_dns")
    ander = sqlite3.connect(kern.DB, timeout=0)              # the next step now waits for the firewall
    ander.execute("INSERT INTO meta(k, v) VALUES('x', '1')")
    ander.close()


def test_blocked_sources_are_found_by_hour(inz):
    uur = 1_800_000_000 // 3600 * 3600
    inz.executemany("INSERT INTO fw_log(uur, src, dst, dport, proto, actie, n) VALUES(?,?,'192.0.2.1',?,'tcp','block',1)",
                    [(uur - u * 3600, f"192.168.1.{i}", u) for u in range(300) for i in range(20)])
    from v3 import blokkade
    plan = " ".join(r[3] for r in inz.execute("EXPLAIN QUERY PLAN " + blokkade.SQL_BRONNEN, (uur - DAG, 20)))
    assert "PRIMARY KEY (uur>?)" in plan, plan
    assert len(inz.execute(blokkade.SQL_BRONNEN, (uur - DAG, 20)).fetchall()) == 20


# --------------------------------------------------------------------------- nightly maintenance
def _ronde(monkeypatch, c, onderhoud):
    """One round of the 10-minute task in which every step exists but does nothing, and the deadline has passed once the findings are read."""
    niets = types.SimpleNamespace(stappen_bronnen=lambda *a: None, stappen_analyse=lambda *a: None, stappen_voor=lambda *a: None,
                                  stappen_na=lambda *a: None)
    volgorde = []
    monkeypatch.setattr(taak, "v3taak", niets)
    monkeypatch.setattr(taak, "v4taak", niets)
    monkeypatch.setattr(taak.opnmod, "maak", lambda *a: None)
    monkeypatch.setattr(taak, "onderhoud", lambda c: (volgorde.append("onderhoud"), onderhoud())[1])

    def stap(log, naam, fn, *a, **k):
        if naam not in taak.ESSENTIEEL and "bevindingen" in log:
            log[naam] = {"ok": True, "overgeslagen": "deadline"}
            taak._D["overgeslagen"] = True
            return None
        taak._D["overgeslagen"] = False
        try:
            log[naam] = {"ok": True}
            return fn(*a, **k) if naam == "onderhoud" else None
        except Exception as ex:
            log[naam] = {"ok": False, "fout": str(ex)}
    monkeypatch.setattr(taak, "_stap", stap)
    log = {}
    taak._draai(types.SimpleNamespace(alles=False, geo=False, zonder_meting=True), log, time.time())
    return volgorde


def test_overdue_maintenance_runs_before_the_deadline(inz, monkeypatch):
    kern.mset(inz, "stap_onderhoud", kern.nu() - 40 * 3600)
    inz.commit()
    assert _ronde(monkeypatch, inz, lambda: None) == ["onderhoud"]
    assert taak.onderhoud_leeftijd(inz) < 60
    assert _ronde(monkeypatch, inz, lambda: None) == []


def test_failing_maintenance_is_not_retried_every_round(inz, monkeypatch):
    inz.execute("INSERT INTO steekproef(ts) VALUES(?)", (kern.nu() - 5 * DAG,))       # never succeeded
    inz.commit()

    def fout():
        raise OSError("disk full")
    assert _ronde(monkeypatch, inz, fout) == ["onderhoud"]
    assert _ronde(monkeypatch, inz, fout) == []
    assert taak.onderhoud_leeftijd(inz) > 4 * DAG
    import ext49
    assert ext49.t_onderhoud()[0] == "let op"


def test_new_installation_has_no_overdue_maintenance(inz):
    assert not taak._onderhoud_achter(inz)


# --------------------------------------------------------------------------- retention
def _v1(tmp_path, monkeypatch):
    import collect
    import ext8
    monkeypatch.setattr(collect, "DB", str(tmp_path / "verslag2.db"))
    c = collect.db()
    ext8.db_init(c)
    return c


def test_old_rows_are_cleaned_up_and_own_choices_stay(inz, tmp_path, monkeypatch):
    from kern import db as kdb
    nu = int(time.time())
    c = _v1(tmp_path, monkeypatch)
    for d in (1, 100, 200):
        c.execute("INSERT INTO cti(ip, ts, data) VALUES(?,?,'{}')", (f"192.0.2.{d}", nu - d * DAG))
        c.execute("INSERT INTO deleted VALUES('dns', ?, ?)", (f"k{d}", nu - d * DAG))
        c.execute("INSERT INTO stats VALUES('m', ?, 1)", (nu - d * DAG,))
        for s in ("afgewezen", "bevestigd"):
            c.execute("INSERT INTO hypotheses(key, status, created, last_checked) VALUES(?,?,?,0)", (f"{s}{d}", s, nu - d * DAG))
    c.commit()
    kdb.opruimen_v1(str(tmp_path / "verslag2.db"))
    assert [r[0] for r in c.execute("SELECT ip FROM cti")] == ["192.0.2.1"]
    assert [r[0] for r in c.execute("SELECT key FROM deleted")] == ["k1"]
    assert c.execute("SELECT COUNT(*) FROM stats").fetchone()[0] == 2        # BEWAAR_STATS_D = 180
    assert sorted(r[0] for r in c.execute("SELECT key FROM hypotheses")) == \
        ["afgewezen1", "afgewezen100", "bevestigd1", "bevestigd100", "bevestigd200"]
    c.close()

    from kern import bewijs_extra
    inz.executescript(bewijs_extra.SCHEMA)
    for s in ("nieuw", "ok", "geleerd"):
        inz.execute("INSERT INTO paar(src, dst, poort, proto, laatst, status) VALUES('a', ?, 1, 'tcp', ?, ?)", (s, nu - 100 * DAG, s))
    for d in (1, 40):
        inz.execute("INSERT INTO bewijs_extra(id, ts, geldig_tot, bron, fam, teken, w, tekst, ref, ent_soort, ent) VALUES(?,1,?,'a','a','+',1,'t',?,'ip','x')",
                    (str(d), nu - d * DAG, str(d)))
    inz.commit()
    monkeypatch.setattr(taak, "v4taak", None)
    monkeypatch.setattr(kdb, "opruimen_v1", lambda: {})
    taak.onderhoud(inz)
    assert [r[0] for r in inz.execute("SELECT status FROM paar")] == ["ok"]
    assert [r[0] for r in inz.execute("SELECT id FROM bewijs_extra")] == ["1"]


@pytest.mark.parametrize("dagen,over", [("365", 2), ("0", 2), ("30", 1)])
def test_analyst_runs_follow_the_setting(tmp_path, monkeypatch, dagen, over):
    from kern import analist, werkdb
    monkeypatch.setenv("WERK_DB", str(tmp_path / "werk.db"))
    monkeypatch.setenv("V5_ANALIST_BEWAAR_D", dagen)
    c = werkdb.verbind()
    kol = [r for r in c.execute("PRAGMA table_info(analist_run)")]
    nu = int(time.time())
    for d in (1, 200):
        rij = {r["name"]: 0 for r in kol if r["notnull"] and r["dflt_value"] is None}
        rij.update(id=str(d), ts=nu - d * DAG)
        c.execute(f"INSERT INTO analist_run({','.join(rij)}) VALUES({','.join('?' * len(rij))})", list(rij.values()))
    werkdb.opruimen(c)
    analist.opruimen(nu)
    assert c.execute("SELECT COUNT(*) FROM analist_run").fetchone()[0] == over
    c.close()


def test_database_shrinks_after_a_peak(tmp_path):
    from kern import db as kdb
    p = str(tmp_path / "a.db")
    c = sqlite3.connect(p)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE t(x)")
    c.executemany("INSERT INTO t VALUES(?)", [("x" * 1000,)] * 15000)
    c.commit()
    assert kdb.krimp(p) == "niet nodig"
    c.execute("DELETE FROM t WHERE rowid>100")
    c.commit()
    c.close()
    assert "vrijgemaakt" in kdb.krimp(p) and os.path.getsize(p) < 1_000_000


# --------------------------------------------------------------------------- queries
def test_queries_use_the_time_index(inz, tmp_path, monkeypatch):
    from kern import werkdb
    monkeypatch.setenv("WERK_DB", str(tmp_path / "werk.db"))
    w = werkdb.verbind()
    for c, q, verwacht in (
            (w, "SELECT toestel, poort, MAX(pct) FROM prs_poort_meting WHERE ts>=? GROUP BY +toestel, +poort", "ts>?"),
            (w, "SELECT toestel, deel, MAX(ts) FROM prs_deel_meting WHERE ts>=? GROUP BY +toestel, +deel", "ts>?"),
            (w, "SELECT switch, poort, COUNT(*) FROM net_meting WHERE ts>=? GROUP BY +switch, +poort", "ts>?"),
            (w, "SELECT id FROM taak WHERE soort='a' AND sleutel=? ORDER BY id DESC LIMIT 1", "taak_sleutel"),
            (inz, "SELECT DISTINCT +src FROM fw_log WHERE dport=123 AND actie='block' AND uur>=?", "uur>?"),
            (inz, "SELECT dev, COUNT(DISTINCT ip) FROM contact WHERE poort=25 AND richting='uit' AND laatst>=? GROUP BY +dev", "laatst>?")):
        plan = " ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + q, (1,)))
        assert verwacht in plan, (q, plan)
    w.close()


# --------------------------------------------------------------------------- migrations
START = """
import os, sys, time
sys.path.insert(0, sys.argv[1]); os.environ["DB"] = sys.argv[2]
import sqlite3
from kern import db
c = sqlite3.connect(sys.argv[2], timeout=30)
while time.time() < float(sys.argv[3]): pass
db.kolommen(c, [("t", f"k{i}", "TEXT") for i in range(40)])
"""


def test_processes_that_start_together_do_not_collide(tmp_path):
    p = str(tmp_path / "a.db")
    c = sqlite3.connect(p)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE t(x)")
    c.commit()
    start = str(time.time() + 1.5)
    ps = [subprocess.Popen([sys.executable, "-c", START, AIV, p, start], stderr=subprocess.PIPE, text=True) for _ in range(6)]
    fouten = [x.communicate(timeout=60)[1] for x in ps]
    assert not any(fouten), fouten
    assert len(c.execute("PRAGMA table_info(t)").fetchall()) == 41


def test_migration_adds_tables_and_columns_once(tmp_path, capsys):
    from kern import db as kdb
    c = sqlite3.connect(tmp_path / "a.db")
    kdb.migreer(c, "a.db", 1, "CREATE TABLE IF NOT EXISTS t(x);")
    kdb.migreer(c, "a.db", 2, "CREATE TABLE IF NOT EXISTS t(x, y); CREATE TABLE IF NOT EXISTS u(x);", [("t", "y", "TEXT")])
    assert [r[1] for r in c.execute("PRAGMA table_info(t)")] == ["x", "y"] and c.execute("PRAGMA user_version").fetchone()[0] == 2
    with pytest.raises(sqlite3.Error):
        kdb.migreer(c, "a.db", 3, "CREATE TABLE v(x); fout;")
    assert c.execute("PRAGMA user_version").fetchone()[0] == 2 and not c.execute("SELECT 1 FROM sqlite_master WHERE name='v'").fetchone()
    try:                                                     # older code after a rolled back update: it keeps working, and says so
        kdb.migreer(c, "a.db", 1, "")
        assert kdb.NIEUWER["a.db"] == (2, 1) and "schemaversie 2" in capsys.readouterr().err
    finally:
        kdb.NIEUWER.clear()
    c.close()


def test_existing_intel_database_gets_a_version(tmp_path, monkeypatch):
    from v4 import intel
    monkeypatch.setattr(intel, "DB", str(tmp_path / "intel.db"))
    c = sqlite3.connect(tmp_path / "intel.db")
    c.executescript(intel.SCHEMA)
    c.close()
    c = intel.db()
    assert c.execute("PRAGMA user_version").fetchone()[0] == intel.SCHEMAVERSIE
    c.close()


# --------------------------------------------------------------------------- push and the live list
def test_push_does_not_lock_the_database_while_sending(tmp_path, monkeypatch):
    import ext17
    p = str(tmp_path / "p.db")
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE push_subs(id INTEGER PRIMARY KEY, naam, endpoint, p256dh, auth, last_ok, fails INTEGER DEFAULT 0)")
    c.executemany("INSERT INTO push_subs(naam, endpoint) VALUES(?, 'e')", [("a",), ("b",), ("c",)])
    c.commit()

    def verbind():
        x = sqlite3.connect(p)
        x.row_factory = sqlite3.Row
        return x

    class Fout(Exception):
        response = types.SimpleNamespace(status_code=410)
    n = []

    def webpush(*a, **k):
        n.append(1)
        c.execute("PRAGMA busy_timeout=0")
        c.execute("UPDATE push_subs SET naam=naam")          # another process writes in the meantime
        c.commit()
        if len(n) == 2:
            raise Fout()
        if len(n) == 3:
            raise OSError("timeout")
    monkeypatch.setitem(sys.modules, "pywebpush", types.SimpleNamespace(webpush=webpush, WebPushException=Fout))
    monkeypatch.setattr(ext17, "db", verbind)
    monkeypatch.setattr(ext17, "keys", lambda: None)
    ok, err = ext17.send({"title": "x"})
    assert ok == 1 and "timeout" in err
    assert c.execute("SELECT naam, fails FROM push_subs ORDER BY id").fetchall() == [("a", 0), ("c", 1)]


def test_live_list_skips_no_detections_in_the_same_second(inz):
    import ext41
    b = ext41.Bronnen()
    b.inzicht()
    nu = int(time.time())
    inz.executemany("INSERT INTO detectie(sleutel, soort, titel, ernst, vertrouwen, eerst, laatst) VALUES(?, 'scan', 'x', 1, 1, ?, ?)",
                    [(f"s{i}", nu, nu) for i in range(100)])
    inz.commit()
    gezien = [x[2] for _ in range(4) for x in b.inzicht() if str(x[2]).startswith("det:")]
    assert len(gezien) == len(set(gezien)) == 100
