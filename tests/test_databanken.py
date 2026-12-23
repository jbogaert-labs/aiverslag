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
