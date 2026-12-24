"""Behaviour of a new installation, the translation and the installer.

Run from the repository root:  python -m pytest tests -q
"""
import gzip
import json
import os
import re
import subprocess
import sys
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "aiverslag")
sys.path.insert(0, APP)

from kern import taal, web  # noqa: E402
from kern.export import teksten  # noqa: E402
from kern.meldbeleid import schema  # noqa: E402


# --------------------------------------------------------------------------- nothing connected yet
def test_niveau_zonder_gegevens(monkeypatch):
    from v4 import web as v4web
    for k in ("OPN_URL", "OPN_KEY", "OPN_SECRET"):
        monkeypatch.delenv(k, raising=False)
    assert v4web.zonder_gegevens({}) == "sleutel"
    assert v4web.niveau({}, [], [], [], [], "sleutel")["niveau"] == "onbekend"
    monkeypatch.setenv("OPN_URL", "https://192.0.2.1")
    monkeypatch.setenv("OPN_KEY", "k")
    monkeypatch.setenv("OPN_SECRET", "s")
    assert v4web.zonder_gegevens({"dns": {"ok": False}}) == "meting"
    assert v4web.zonder_gegevens({"dns": {"ok": True}}) == ""


# --------------------------------------------------------------------------- translation
@pytest.mark.parametrize("nl, en", [
    ("Actieve verbindingen (states): nog te weinig dagen (1/5) voor een voorspelling", "not enough days yet (1/5) for a forecast"),
    ("0 open, 0 bron(nen) met een beleid; meldwachter uit (de werker tikt)", "0 open, 0 source(s) with a policy; notification guard off"),
    ("3 op · laatste ronde 12:07", "3 up · last round 12:07"),
    ("update.voorbeeld.example: nieuw domein (16/12 14:24)", "update.voorbeeld.example: new domain (16/12 14:24)"),
    ("camera-tuin: DGA-domeinen, laterale beweging", "camera-tuin: DGA domains, lateral movement"),
    ("hue-bridge: phishing, grote upload", "hue-bridge: phishing, large upload"),
    ("08:00 pbs (192.0.2.23): gedragsverandering 9.6/10 — upload: 60,0 GB per uur (normaal 143 MB, ×421,1)",
     "behaviour change 9.6/10 — upload: 60,0 GB per hour (normally 143 MB, ×421,1)"),
])
def test_samengestelde_tekst(nl, en):
    assert en in taal.vt(nl)


def test_onbekende_zin_blijft_heel():
    zin = "Zomaar een zin die nergens in de catalogus staat, van Jan."
    assert taal.vt(zin) == zin


def test_oordeel_volledig_engels():
    from v3 import bewijs
    for claim in bewijs.CLAIMS:
        for v in (9, 7, 5, 1):
            for graad in "ACD":
                en = taal.vt(bewijs.regel(5, v, graad, claim, []))
                assert not re.search(r"Vertrouwen|bewijsgraad|waarschijnlijk|bevestigd|gestaafd|onzeker|bewijs\b", en), en


def test_exportuitleg_in_beide_talen(monkeypatch):
    assert "export package" in teksten.opdracht(True)
    assert "exportpakket" in teksten.opdracht(False)
    assert {n for n, _ in teksten.BESTANDEN} == set(teksten.BESTANDEN_EN)
    monkeypatch.setenv("AIV_TAAL", "en")
    assert teksten.readme({"id": "x"}, True).startswith("# LabSentry export package x")


# --------------------------------------------------------------------------- time zone
def test_tijdzone_volgt_server(monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Tokyo")
    assert str(schema.zone("")) == "Asia/Tokyo"
    assert str(schema.zone("Bestaat/Niet")) == "Asia/Tokyo"
    assert str(schema.zone("Europe/Lisbon")) == "Europe/Lisbon"


# --------------------------------------------------------------------------- refusal behind an undeclared proxy
def test_tip_bij_niet_aangegeven_proxy(monkeypatch):
    monkeypatch.delenv("WEB_PROXY_IPS", raising=False)
    kop = {"x-real-ip": "192.168.1.9", "x-forwarded-for": "203.0.113.7, 192.168.1.9"}
    r = types.SimpleNamespace(client=types.SimpleNamespace(host="127.0.0.1"), headers=kop, cookies={}, method="GET",
                              url=types.SimpleNamespace(path="/", scheme="https"))
    assert "WEB_PROXY_IPS" in web.wan_tip(r)


# --------------------------------------------------------------------------- compressed static files
def test_vaste_bestanden_ingepakt():
    import ext41
    pad = os.path.join(APP, "static", "v2", "assets")
    groot = max((os.path.join(pad, n) for n in os.listdir(pad) if n.endswith(".json")), key=os.path.getsize)
    uit = ext41._gzip(groot, os.stat(groot).st_mtime_ns)
    with open(groot, "rb") as f:
        assert gzip.decompress(uit) == f.read()
    assert len(uit) < os.path.getsize(groot) / 2


# --------------------------------------------------------------------------- no web login
def test_zelftest_waarschuwt_zonder_weblogin(monkeypatch):
    import ext19
    from kern import web
    monkeypatch.setattr(web, "_S", {})                    # no proxies seen by other tests
    for k in ("WEB_USER", "WEB_PASS", "WEB_WAN", "WEB_PROXY_IPS"):
        monkeypatch.delenv(k, raising=False)
    status, _, tip = ext19.t_web_toegang()
    assert status == ext19.WARN and "WEB_USER" in tip
    monkeypatch.setenv("WEB_USER", "admin")
    monkeypatch.setenv("WEB_PASS", "x" * 24)
    assert ext19.t_web_toegang()[0] == ext19.OK


# --------------------------------------------------------------------------- uninstall
def _verwijder(tmp_path, *opties, app="aiverslag"):
    d, data, env, sysd = tmp_path / app, tmp_path / "data-aiverslag", tmp_path / "aiverslag.env", tmp_path / "systemd"
    for m in (d / "v2", d / "backups", data, sysd / "timers.target.wants"):
        m.mkdir(parents=True)
    (d / "app.py").write_text("")
    (d / "v2" / "kern.py").write_text("")
    (sysd / "aiverslag-web.service").write_text("")
    (sysd / "ander.service").write_text("")
    (sysd / "timers.target.wants" / "aiverslag-run.timer").symlink_to("/nergens")
    env.write_text(f"AIV_DATA={data}\n")
    # only the uninstall part of the installer; the fixed system paths and the user are outside the test
    with open(os.path.join(ROOT, "release", "installer.sh"), encoding="utf-8") as f:
        tekst = f.read().split("# ------------------------------------------------------------------ detach from the terminal")[0]
    for vast in ("/var/lib/systemd/timers/", "/etc/nginx/", "/etc/ssl/", "/var/log/aiverslag", "/root/aiverslag"):
        tekst = tekst.replace(vast, f"{tmp_path}/vast{vast}")
    script = tmp_path / "installer.sh"
    script.write_text(tekst.replace("GEBR_NIEUW=aiverslag", "GEBR_NIEUW=aiv-bestaat-niet"))
    r = subprocess.run(["bash", str(script), "--uninstall", *opties], capture_output=True, text=True, start_new_session=True,
                       env={"PATH": os.environ["PATH"], "AIV_TEST": "1", "AIV_DIR": str(d), "AIV_ENV": str(env), "AIV_SYSTEMD": str(sysd),
                            "AIV_SYSTEMCTL": "true", "AIV_LOGINBESTAND": str(tmp_path / "login.txt")})
    return r, d, data, env, sysd


def test_verwijderen(tmp_path):
    r, d, data, env, sysd = _verwijder(tmp_path, "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not d.exists() and not data.exists() and not env.exists()
    assert [p.name for p in sysd.iterdir() if p.is_file()] == ["ander.service"]
    assert not list((sysd / "timers.target.wants").iterdir())


def test_verwijderen_houdt_gegevens(tmp_path):
    r, d, data, env, _ = _verwijder(tmp_path, "--yes", "--keep-data")
    assert r.returncode == 0, r.stdout + r.stderr
    assert data.exists() and env.exists() and [p.name for p in d.iterdir()] == ["backups"]


def test_verwijderen_vraagt_eerst(tmp_path):
    r, d, data, *_ = _verwijder(tmp_path)
    assert r.returncode == 1 and d.exists() and data.exists()


def test_verwijderen_blijft_van_vreemde_map_af(tmp_path):
    r, d, *_ = _verwijder(tmp_path / "x", "--yes", app="programmas")
    assert r.returncode == 0 and d.exists()


def test_catalogus_zonder_dode_patronen():
    with open(os.path.join(ROOT, "gui2", "app", "src", "taal", "en.json"), encoding="utf-8") as f:
        cat = json.load(f)
    for nl, en in cat["patronen"].items():
        assert set(re.findall(r"\{\d+\}", en)) <= set(re.findall(r"\{\d+\}", nl)), nl


def test_release_notes_match_the_version():
    sys.path.insert(0, os.path.join(ROOT, "release"))
    import release_notes
    number = release_notes.version()
    with open(os.path.join(ROOT, "CHANGELOG.md"), encoding="utf-8") as f:
        assert release_notes.notes(number, f.read())
    text = release_notes.notes("2.0.0", "## [2.0.0]\n\nFirst\nline.\n\n### Added\n- One\n  more, see [guide](docs/a.md).\n- [Two](https://example.org)\n\n## [1.0.0]\n- Old\n")
    assert "First line.\n\n### Added\n- One more, see [guide](https://github.com/jbogaert-labs/labsentry/blob/v2.0.0/docs/a.md).\n- [Two](https://example.org)\n" in text
    assert "Old" not in text
    with pytest.raises(SystemExit):
        release_notes.notes("3.0.0", "## [2.0.0]\n- One\n")
