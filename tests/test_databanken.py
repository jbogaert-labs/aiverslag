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
    """One round of the 10-minute task in which every step exists but does nothing, and the deadline has passed after the first step."""
    niets = types.SimpleNamespace(stappen_bronnen=lambda *a: None, stappen_analyse=lambda *a: None, stappen_voor=lambda *a: None,
                                  stappen_na=lambda *a: None)
    volgorde = []
    monkeypatch.setattr(taak, "v3taak", niets)
    monkeypatch.setattr(taak, "v4taak", niets)
    monkeypatch.setattr(taak.opnmod, "maak", lambda *a: None)
    monkeypatch.setattr(taak, "onderhoud", lambda c: (volgorde.append("onderhoud"), onderhoud())[1])

    def stap(log, naam, fn, *a, **k):
        if naam not in taak.ESSENTIEEL and len(log) > 0:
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
