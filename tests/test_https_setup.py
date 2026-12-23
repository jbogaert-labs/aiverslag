"""https_setup.sh: the certificate must stay valid when the name or host name changes after the CA was made."""
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "aiverslag", "https_setup.sh")
pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="openssl is needed")


@pytest.fixture
def draai(tmp_path):
    bak = tmp_path / "bin"
    bak.mkdir()
    for naam, tekst in (("nginx", "exit 0"), ("systemctl", "exit 0"), ("ss", "exit 0"), ("hostname", 'echo "${TESTHOST:-server1}"')):
        (bak / naam).write_text("#!/bin/sh\n" + tekst + "\n")
        (bak / naam).chmod(0o755)
    for d in ("sites-available", "sites-enabled"):
        (tmp_path / "nginx" / d).mkdir(parents=True)

    def f(**env):
        e = {"PATH": f"{bak}:{os.environ['PATH']}", "AIV_SSL_DIR": str(tmp_path / "ssl"), "AIV_NGINX_DIR": str(tmp_path / "nginx"),
             "AIV_CA_KOPIE": str(tmp_path / "ca-copy.crt"), "AIV_TAAL": "en", "AIV_GEEN_APT": "1", "AIV_ENV": "/nonexistent", "IP": "192.168.1.9"}
        return subprocess.run(["bash", SCRIPT], env=e | env, capture_output=True, text=True)
    f.ssl = tmp_path / "ssl"
    return f


def geldig(ssl, naam):
    r = subprocess.run(["openssl", "verify", "-CAfile", "ca.crt", "-verify_hostname", naam, "server.crt"], cwd=ssl, capture_output=True, text=True)
    return r.returncode == 0


def test_same_names_keep_the_ca(draai):
    r = draai(NAME="report.example.org")
    assert r.returncode == 0, r.stderr
    ca = (draai.ssl / "ca.crt").read_bytes()
    assert draai(NAME="report.example.org").returncode == 0
    assert (draai.ssl / "ca.crt").read_bytes() == ca
    assert geldig(draai.ssl, "report.example.org") and geldig(draai.ssl, "server1")


def test_run_without_name_keeps_the_name(draai):
    assert draai(NAME="report.example.org").returncode == 0
    r = draai()
    assert r.returncode == 0, r.stderr
    assert geldig(draai.ssl, "report.example.org")
    assert draai(NAME="").returncode == 0
    assert not geldig(draai.ssl, "report.example.org")


def test_new_name_is_refused_without_changes(draai):
    assert draai(NAME="report.example.org").returncode == 0
    oud = (draai.ssl / "server.crt").read_bytes()
    r = draai(NAME="other.example.net")
    assert r.returncode == 1 and "AIV_NIEUWE_CA=1" in r.stderr
    assert (draai.ssl / "server.crt").read_bytes() == oud
    r = draai(NAME="other.example.net", AIV_NIEUWE_CA="1")
    assert r.returncode == 0, r.stderr
    assert geldig(draai.ssl, "other.example.net")
    assert len(list(draai.ssl.glob("oud-*/ca.key"))) == 1


def test_changed_host_name_is_left_out(draai):
    assert draai().returncode == 0
    r = draai(TESTHOST="server2")
    assert r.returncode == 0 and "server2 is not in the certificate" in r.stdout
    assert geldig(draai.ssl, "localhost") and not geldig(draai.ssl, "server2")


@pytest.mark.parametrize("ip", ["100.20.1.1", "203.0.113.24"])
def test_public_address_gets_its_own_permission(draai, ip):
    r = draai(IP=ip)
    assert r.returncode == 0, r.stderr
    assert draai(IP=ip).returncode == 0
    assert draai(IP="203.0.113.99").returncode == 1


@pytest.mark.parametrize("versie,module,verwacht", [("1.24.0", True, "listen 443 ssl http2;"), ("1.25.1", True, "http2 on;"), ("1.27.3", True, "http2 on;"),
                                                    ("1.24.0", False, "")])
def test_http2_in_the_form_this_nginx_knows(draai, tmp_path, versie, module, verwacht):
    (tmp_path / "bin" / "nginx").write_text(f'#!/bin/sh\ncase "$1" in -v|-V) echo "nginx version: nginx/{versie} (Ubuntu)" >&2;; esac\n'
                                            + ('[ "$1" != -V ] || echo "configure arguments: --with-http_v2_module" >&2\n' if module else ""))
    r = draai()
    assert r.returncode == 0, r.stderr
    regels = [x.strip() for x in (tmp_path / "nginx" / "sites-available" / "aiverslag").read_text().splitlines()]
    assert [x for x in regels if x.endswith(" http2;") and "[::]" not in x or x == "http2 on;"] == ([verwacht] if verwacht else [])


def test_live_stream_is_not_compressed(draai, tmp_path):
    assert draai().returncode == 0
    types = next(x for x in (tmp_path / "nginx" / "sites-available" / "aiverslag").read_text().splitlines() if "gzip_types" in x)
    assert "application/json" in types and "event-stream" not in types
