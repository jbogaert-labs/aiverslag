"""Failed notifications, backups, updates and settings: what must keep working when a part of it fails.

Run from the repository root:  python -m pytest tests -q
"""
import importlib
import os
import sqlite3
import subprocess
import sys
import tarfile
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "aiverslag"))

import ext7  # noqa: E402
import ext31  # noqa: E402
from kern import installatie, meldfilter, over  # noqa: E402
from kern.inspecteur import transport  # noqa: E402
from v2 import taak  # noqa: E402
from v4.detect import IntelDetector  # noqa: E402

NU = 1_800_000_000


@pytest.fixture
def filter_db(tmp_path, monkeypatch):
    for k in ("MF_DUBBEL_U", "MF_STIL", "MF_STORM_MAX", "MF_DIRECT"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("WERK_DB", str(tmp_path / "werk.db"))
    monkeypatch.setattr(meldfilter, "is_stil", lambda t=None: False)


def _besluit(nu):
    return meldfilter.besluit("verslag", "🔴 Disk failed", "disk 3 is offline", 5, nu=nu)


def test_failed_notification_is_sent_again(filter_db):
    a = _besluit(NU)
    assert a["lot"] == "direct"
    meldfilter.resultaat(a["id"], False)
    b = _besluit(NU + 60)
    assert b["lot"] == "direct" and b["id"] == a["id"]
    meldfilter.resultaat(b["id"], True)
    assert _besluit(NU + 120)["lot"] == "dubbel"


def test_notification_without_result_is_retried_later(filter_db):
    a = _besluit(NU)
    assert _besluit(NU + 60)["lot"] == "dubbel"              # still under way
    b = _besluit(NU + meldfilter.UITSLAG_S + 61)
    assert b["lot"] == "direct" and b["id"] == a["id"]


def test_one_broken_channel_does_not_stop_the_others(monkeypatch, capsys):
    verstuurd = []

    def post(url, **k):
        if "ntfy" in url:
            raise OSError("https://ntfy.example.org/?auth=hidden-token")
        verstuurd.append(url)
        return types.SimpleNamespace(ok=True)
    monkeypatch.setattr(ext7.requests, "post", post)
    monkeypatch.setenv("NTFY_URL", "https://ntfy.example.org/alerts")
    monkeypatch.setenv("WEBHOOK_URL", "https://hook.example.org/x")
    ext7.notify("t", "x", filter=False)
    assert verstuurd == ["https://hook.example.org/x"]
    assert "hidden-token" not in capsys.readouterr().err


@pytest.fixture
def bk(tmp_path, monkeypatch):
    app, data, uit = tmp_path / "app", tmp_path / "data", tmp_path / "bk"
    for d in (app, data, uit):
        d.mkdir()
    (app / "app.py").write_text("x")
    sqlite3.connect(data / "verslag2.db").close()
    monkeypatch.setattr(ext31, "APP", str(app))
    monkeypatch.setattr(ext31, "DATA", str(data))
    monkeypatch.setattr(ext31, "DB", str(data / "verslag2.db"))
    monkeypatch.setattr(ext31, "DIR", str(uit))
    monkeypatch.setattr(ext31, "EXTRA", [])
    monkeypatch.setattr(ext31, "PASS", "")
    monkeypatch.setattr(ext31, "SCP", "")
    monkeypatch.setattr(ext31, "COPY", str(tmp_path / "nas"))
    return tmp_path


def test_backup_is_complete_and_leaves_nothing_behind(bk):
    (bk / "bk" / ".bezig-old").mkdir()                       # an earlier run that was killed
    r = ext31.maak()
    assert r["kopie"] == "ok"
    with tarfile.open(r["bestand"]) as t:
        assert any(n.endswith("app/app.py") for n in t.getnames())
    assert not [n for n in os.listdir(bk / "bk") + os.listdir(bk / "nas") if n.startswith(".")]


def test_failed_backup_leaves_no_half_archive(bk, monkeypatch):
    monkeypatch.setattr(ext31.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        ext31.maak()
    assert os.listdir(bk / "bk") == []


def test_backup_keeps_at_least_one(monkeypatch):
    monkeypatch.setenv("BACKUP_HOUDEN", "0")
    try:
        assert importlib.reload(ext31).KEEP == 1
    finally:
        monkeypatch.undo()
        importlib.reload(ext31)


def test_backup_folder_becomes_writable_for_the_services(tmp_path):
    env = tmp_path / "env"
    for u in ("web", "run"):
        (tmp_path / f"aiverslag-{u}.service.d").mkdir()
        (tmp_path / f"aiverslag-{u}.service.d" / installatie.DROPIN).write_text("[Service]\nProtectSystem=strict\n")
    conf = tmp_path / "aiverslag-web.service.d" / installatie.SCHRIJF_CONF
    env.write_text("BACKUP_KOPIE=/mnt/nas/labsentry\n")
    installatie.schrijfpaden(str(tmp_path), str(env))
    assert "ReadWritePaths=-/mnt/nas/labsentry" in conf.read_text()
    for weiger in ("/", "/etc/x", "/mnt/../etc", ""):
        env.write_text(f"BACKUP_KOPIE={weiger}\n")
        installatie.schrijfpaden(str(tmp_path), str(env))
        assert not conf.exists() or "=-/mnt/nas/labsentry" in conf.read_text()
    assert not conf.exists()                                 # no folder set: the drop-in goes away


def test_update_notice_disappears_after_the_update(monkeypatch):
    monkeypatch.setattr(over, "_lees", lambda n: {"ok": True, "laatste": over.RELEASE, "nieuwer": True})
    assert over._laatste_controle()["nieuwer"] is False


def test_failed_step_runs_again_next_time():
    assert not taak.gelukt({"geo": {"ok": False}}, "geo") and not taak.gelukt({}, "geo")
    assert not taak.gelukt({"geo": {"ok": True, "overgeslagen": "deadline"}}, "geo")
    assert taak.gelukt({"geo": {"ok": True}}, "geo")


def test_fixed_failover_addresses(monkeypatch):
    monkeypatch.setenv("V4_ARP_VIP", "192.168.1.9, ")
    assert IntelDetector._vaste_vips() == {"192.168.1.9"}


def test_missing_ssh_keygen_says_what_to_install(tmp_path, monkeypatch):
    monkeypatch.setattr(transport.shutil, "which", lambda n: None)
    monkeypatch.setattr(transport.os.path, "exists", lambda p: False)
    with pytest.raises(ValueError, match="openssh-client"):
        transport.sleutel(maak=True)


def test_web_service_loads_without_opnsense_settings(tmp_path):
    env = {k: v for k, v in os.environ.items() if not k.startswith("OPN_")} | {"DB": str(tmp_path / "v.db"), "AIV_DATA": str(tmp_path)}
    r = subprocess.run([sys.executable, "-c", "import collect; print(repr(collect.BASE))"], cwd=os.path.join(ROOT, "aiverslag"), env=env,
                       capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() == "''", r.stderr[-500:]


def test_settings_register_knows_the_catch_up_limit():
    from kern import instellingen_code, instellingen_lijst
    assert "RUN_INHAAL_U" in {o.naam for o in instellingen_lijst.OPTIES} and "RUN_INHAAL_U" in instellingen_code.LEZING
