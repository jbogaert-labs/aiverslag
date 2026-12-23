"""Backup and restore: what a restore may never do to the databases, and what a backup must contain.

herstel.sh runs here for real, on a copy in which the system paths point to a temporary folder; systemctl, id and chown are stand-ins.
"""
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tarfile
import textwrap

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "aiverslag")
sys.path.insert(0, APP)

import ext31  # noqa: E402
from kern import hersteltest, werkdb  # noqa: E402
import kern  # noqa: E402

DBS = ("verslag2.db", "inzicht.db", "intel.db", "werk.db")
LOPEND = ["aiverslag-web.service", "aiverslag-meldwachter.service", "aiverslag-trap.socket", "aiverslag-run.timer", "aiverslag-update.path"]
SYSTEMCTL = """
    import fnmatch, json, os, signal, sys
    s = os.environ["NEP_STAND"]; d = json.load(open(s)); a = [x for x in sys.argv[1:] if not x.startswith("-")]
    d["log"].append(a)
    if a[0] == "list-units":
        for u in d["actief"]:
            if any(fnmatch.fnmatch(u, p) for p in a[1:]): print(u, "loaded active running x")
    elif a[0] == "stop":
        d["actief"] = [u for u in d["actief"] if u not in a]
        pid = d.get("pid", {}).pop(a[1], None)
        if pid: os.kill(pid, signal.SIGKILL)
    elif a[0] == "start":
        d["actief"] += a[1:]
    json.dump(d, open(s, "w"))
    sys.exit(1 if a[0] == "is-enabled" else 0)
"""


def vul(pad, rijen, tekst):
    c = sqlite3.connect(pad)
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("CREATE TABLE IF NOT EXISTS t(id INTEGER PRIMARY KEY, x TEXT)")
    c.execute("DELETE FROM t")
    c.executemany("INSERT INTO t(x) VALUES(?)", [(tekst + "x" * 200,)] * rijen)
    c.commit()
    c.close()


def lees(pad):
    c = sqlite3.connect(pad)
    try:
        assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        return sorted((r[0].rstrip("x"), r[1]) for r in c.execute("SELECT x, COUNT(*) FROM t GROUP BY x"))
    finally:
        c.close()


class Server:
    def __init__(self, tmp):
        self.w = tmp / "server"
        self.data = self.w / "var/lib/aiverslag"
        self.app = self.w / "opt/aiverslag"
        self.sysd = self.w / "etc/systemd/system"
        self.stand = tmp / "stand.json"
        for d in (self.data, self.app / "venv/bin", self.sysd, tmp / "bin"):
            d.mkdir(parents=True)
        (self.app / "venv/bin/python").symlink_to(sys.executable)
        for u in LOPEND + ["aiverslag-inzicht.timer"]:
            (self.sysd / u).write_text("[Unit]\n")
        self.env = self.w / "etc/aiverslag.env"
        self.env.write_text(f"AIV_DATA={self.data}\nDB={self.data}/verslag2.db\n")
        self.stub("systemctl", f"#!{sys.executable}\n" + textwrap.dedent(SYSTEMCTL))
        for n in ("id", "chown"):
            self.stub(n, "#!/bin/sh\n[ \"$1\" = -u ] && [ -z \"$2\" ] && exec /usr/bin/id -u\nexit 0\n")
        tekst = open(os.path.join(APP, "herstel.sh"), encoding="utf-8").read()
        for p in ("/opt/aiverslag", "/var/lib/aiverslag", "/etc/aiverslag.env", "/etc/systemd/system"):
            tekst = tekst.replace(p, f"{self.w}{p}")
        tekst = tekst.replace("for f in etc/", f"for f in {str(self.w).lstrip('/')}/etc/")      # these are relative to /
        self.script = tmp / "herstel.sh"
        self.script.write_text(tekst)
        self.zet()

    def stub(self, naam, tekst):
        p = self.stand.parent / "bin" / naam
        p.write_text(tekst)
        p.chmod(0o755)

    def zet(self, **k):
        self.stand.write_text(json.dumps({"actief": list(LOPEND), "log": [], **k}))

    def alles(self, rijen, tekst):
        for n in DBS:
            vul(self.data / n, rijen, tekst)

    def archief(self, pad, namen=DBS, extra=()):
        with tarfile.open(pad, "w:gz") as t:
            for n in namen:
                t.add(self.data / n)
            t.add(self.env)
            for p in extra:
                t.add(p)
        return pad

    def herstel(self, archief, *opties):
        env = {**os.environ, "PATH": f"{self.stand.parent / 'bin'}:{os.environ['PATH']}", "NEP_STAND": str(self.stand)}
        r = subprocess.run(["bash", str(self.script), "--ja", *opties, str(archief)], env=env, capture_output=True, text=True, timeout=60)
        self.na = json.loads(self.stand.read_text())
        return r

    def noodkopie(self):
        m = list((self.app / "backups").glob("voor-herstel-*"))
        assert len(m) == 1
        return m[0] / str(self.data).lstrip("/")


@pytest.fixture
def server(tmp_path):
    return Server(tmp_path)


def schrijver(pad, rijen):
    """A process that keeps the database open with its newest rows only in the -wal file, like the alert watcher."""
    code = f"""if 1:
        import sqlite3, time
        c = sqlite3.connect({str(pad)!r}); c.execute("PRAGMA wal_autocheckpoint=0")
        c.executemany("INSERT INTO t(x) VALUES(?)", [("wal" + "x" * 200,)] * {rijen}); c.commit()
        print("klaar", flush=True); time.sleep(60)"""
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    assert p.stdout.readline().strip() == "klaar"
    return p


@pytest.mark.parametrize("optie", [(), ("--gegevens",)])
def test_restore_over_a_leftover_wal_gives_exactly_the_backup(server, tmp_path, optie):
    server.alles(300, "backup")
    a = server.archief(tmp_path / "aiverslag-1.tar.gz")
    server.alles(50, "newer")
    for n in DBS:                                            # a crash: the -wal stays behind
        p = schrijver(server.data / n, 4000)
        p.send_signal(signal.SIGKILL)
        p.wait()
        assert (server.data / f"{n}-wal").stat().st_size > 100_000
    r = server.herstel(a, *optie)
    assert r.returncode == 0, r.stdout + r.stderr
    for n in DBS:
        assert lees(server.data / n) == [("backup", 300)]
        assert lees(server.noodkopie() / n) == [("newer", 50), ("wal", 4000)]      # everything from before is kept, -wal included


def test_restore_stops_the_alert_watcher_and_starts_it_again(server, tmp_path):
    server.alles(300, "backup")
    a = server.archief(tmp_path / "aiverslag-1.tar.gz")
    p = schrijver(server.data / "werk.db", 4000)
    try:
        server.zet(pid={"aiverslag-meldwachter.service": p.pid})
        r = server.herstel(a)
        assert r.returncode == 0, r.stdout + r.stderr
        assert p.wait(5) == -signal.SIGKILL
    finally:
        p.kill()
    assert lees(server.data / "werk.db") == [("backup", 300)]
    assert set(LOPEND) <= set(server.na["actief"])
    log = [x[1] for x in server.na["log"] if x[0] == "stop"]
    assert log.index("aiverslag-trap.socket") < log.index("aiverslag-meldwachter.service")


def test_restore_refuses_while_another_process_uses_a_database(server, tmp_path):
    server.alles(300, "backup")
    a = server.archief(tmp_path / "aiverslag-1.tar.gz")
    server.alles(50, "newer")
    p = schrijver(server.data / "werk.db", 400)
    try:
        r = server.herstel(a)
    finally:
        p.kill()
        p.wait()
    assert r.returncode == 1 and f"proces {p.pid}" in r.stdout and "Hersteld" not in r.stdout
    assert lees(server.data / "werk.db") == [("newer", 50), ("wal", 400)] and lees(server.data / "inzicht.db") == [("newer", 50)]
    assert set(LOPEND) <= set(server.na["actief"])


def test_damaged_backup_changes_nothing(server, tmp_path):
    server.alles(300, "backup")
    goed = (server.data / "intel.db").read_bytes()
    (server.data / "intel.db").write_bytes(goed[:4096] + b"\xff" * 8192 + goed[12288:])
    a = server.archief(tmp_path / "aiverslag-1.tar.gz")
    (server.data / "intel.db").write_bytes(goed)
    server.alles(50, "newer")
    r = server.herstel(a)
    assert r.returncode == 1 and "intel.db" in r.stdout
    assert all(lees(server.data / n) == [("newer", 50)] for n in DBS)
    assert server.na["log"] == []


def test_failure_halfway_puts_every_database_back(server, tmp_path):
    server.alles(300, "backup")
    a = server.archief(tmp_path / "aiverslag-1.tar.gz")
    server.alles(50, "newer")
    server.stub("sync", "#!/bin/sh\nexit 1\n")
    r = server.herstel(a)
    assert r.returncode == 1 and "MISLUKT" in r.stdout and "Hersteld:" not in r.stdout
    assert all(lees(server.data / n) == [("newer", 50)] for n in DBS)
    assert set(LOPEND) <= set(server.na["actief"])
    assert not [n for n in os.listdir(server.data) if n.endswith(".herstel")]


def test_restore_uses_the_configured_paths(server, tmp_path):
    server.alles(300, "backup")
    a = server.archief(tmp_path / "aiverslag-1.tar.gz")
    eigen = server.w / "srv/labsentry"
    eigen.mkdir(parents=True)
    server.env.write_text(f"AIV_DATA={server.data}\nWERK_DB='{eigen}/werk.db'\n")
    r = server.herstel(a, "--gegevens")
    assert r.returncode == 0, r.stdout + r.stderr
    assert lees(eigen / "werk.db") == [("backup", 300)]


# --------------------------------------------------------------------------- the backup itself
@pytest.fixture
def bk(tmp_path, monkeypatch):
    app, data, uit = tmp_path / "app", tmp_path / "data", tmp_path / "bk"
    for d in (app, data, uit):
        d.mkdir()
    for n in DBS:
        vul(data / n, 5, "a")
    for k, v in (("APP", app), ("DATA", data), ("DIR", uit)):
        monkeypatch.setattr(ext31, k, str(v))
    monkeypatch.setattr(ext31, "DB", str(data / "verslag2.db"))
    monkeypatch.setattr(ext31, "EXTRA", [])
    monkeypatch.setattr(ext31, "EENHEDEN", (str(tmp_path / "systemd/aiverslag-*"), str(tmp_path / "systemd/*.wants/aiverslag-*")))
    for k in ("PASS", "SCP", "COPY"):
        monkeypatch.setattr(ext31, k, "")
    monkeypatch.setattr(kern, "OPSLAG", str(data))
    monkeypatch.setattr(werkdb, "OPSLAG", str(data))
    monkeypatch.setenv("DB", str(data / "verslag2.db"))
    monkeypatch.delenv("WERK_DB", raising=False)
    return tmp_path


def test_restore_test_misses_no_database(bk):
    pad = ext31.maak()["bestand"]
    r = hersteltest.toets(pad)
    assert r["ok"] and r["databanken"] == 4, r
    for n in DBS[1:]:
        os.rename(bk / "data" / n, bk / n)
    pad = ext31.maak()["bestand"]
    for n in DBS[1:]:
        os.rename(bk / n, bk / "data" / n)
    r = hersteltest.toets(pad)
    assert not r["ok"] and r["fouten"] == ["databanken die in de back-up ontbreken: inzicht.db, intel.db, werk.db"]


def test_backup_fails_when_a_database_cannot_be_copied(bk):
    (bk / "data/inzicht.db").write_bytes(b"not a database" * 1000)
    with pytest.raises(RuntimeError, match="inzicht.db"):
        ext31.maak()
    assert os.listdir(bk / "bk") == []


def test_unknown_database_file_does_not_stop_the_backup(bk):
    (bk / "data/other.db").write_bytes(b"not a database" * 1000)
    r = ext31.maak()
    assert [x for x in r["overgeslagen"] if "other.db" in x]


def test_backup_contains_own_units_and_a_work_database_elsewhere(bk, monkeypatch):
    s = bk / "systemd"
    (s / "aiverslag-web.service.d").mkdir(parents=True)
    (s / "sockets.target.wants").mkdir()
    (s / "aiverslag-web.service.d/own.conf").write_text("x")
    (s / "aiverslag-trap.socket").write_text("x")
    (s / "sockets.target.wants/aiverslag-trap.socket").symlink_to("/etc/systemd/system/aiverslag-trap.socket")
    (bk / "elders").mkdir()
    os.rename(bk / "data/werk.db", bk / "elders/werk.db")
    monkeypatch.setenv("WERK_DB", str(bk / "elders/werk.db"))
    pad = ext31.maak()["bestand"]
    with tarfile.open(pad) as t:
        namen = [n for n in t.getnames()]
    for x in ("aiverslag-web.service.d/own.conf", "systemd/aiverslag-trap.socket", "sockets.target.wants/aiverslag-trap.socket", "elders/werk.db"):
        assert [n for n in namen if n.endswith(x)], x
    assert hersteltest.toets(pad)["ok"]


def _functie(naam):
    tekst = open(os.path.join(ROOT, "release/installer.sh"), encoding="utf-8").read()
    return tekst[tekst.index(f"\n{naam}() {{"):].split("\n}\n", 1)[0] + "\n}\n"


def test_update_copies_the_databases_including_the_wal(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    for n in DBS:
        vul(data / n, 5, "a")
    p = schrijver(data / "inzicht.db", 20)
    try:
        s = f"""BK={tmp_path}/bk; GEGEVENS={data}; WERKDB={data}/werk.db; PY={sys.executable}; mkdir $BK
        metenv() {{ "$@"; }}
        {_functie("db_kopie")}{_functie("db_melding")}
        db_kopie; echo "rc=$?"; db_melding $BK"""
        r = subprocess.run(["bash", "-uc", s], capture_output=True, text=True, env={**os.environ, "DB": str(data / "verslag2.db")})
    finally:
        p.kill()
        p.wait()
    assert "rc=0" in r.stdout and "bk/databanken/" in r.stdout, r.stdout + r.stderr
    assert lees(tmp_path / "bk/databanken/inzicht.db") == [("a", 5), ("wal", 20)]
    assert sorted(os.listdir(tmp_path / "bk/databanken")) == sorted(DBS)
