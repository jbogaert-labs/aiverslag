"""zenpush.py (runs on the firewall) sends the token only to the right LabSentry, when "ca" or "vingerafdruk" is set."""
import datetime
import http.server
import importlib.util
import ipaddress
import os
import ssl
import threading

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("zenpush", os.path.join(ROOT, "aiverslag", "zenpush.py"))
zenpush = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(zenpush)


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    pem = tmp_path_factory.mktemp("cert") / "s.pem"
    k = ec.generate_private_key(ec.SECP256R1())
    naam = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "labsentry")])
    nu = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(naam).issuer_name(naam).public_key(k.public_key()).serial_number(1)
         .not_valid_before(nu - datetime.timedelta(days=1)).not_valid_after(nu + datetime.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), False)
         .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), True)
         .sign(k, hashes.SHA256()))
    crt = c.public_bytes(serialization.Encoding.PEM)
    pem.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + crt)
    (pem.parent / "ca.crt").write_bytes(crt)
    gezien = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            gezien.append(self.headers.get("x-token"))
            om = self.path == "/om"
            self.send_response(302 if om else 200)
            if om:
                self.send_header("Location", "/elders")
            self.end_headers()

        def do_GET(self):
            gezien.append("GET")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pem)
    s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    s.handle_error = lambda *a: None
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield {"url": f"https://127.0.0.1:{s.server_port}/api", "fp": c.fingerprint(hashes.SHA256()).hex(), "ca": str(pem.parent / "ca.crt"),
           "gezien": gezien}
    s.shutdown()


@pytest.fixture(autouse=True)
def leeg(monkeypatch, server):
    monkeypatch.setenv("no_proxy", "*")
    server["gezien"].clear()


def _stuur(server, **extra):
    return zenpush.post({"url": server["url"], "token": "t", **extra}, "test", [{"a": 1}])


def test_zonder_instelling_zoals_vroeger(server):
    assert _stuur(server) == 1 and server["gezien"] == ["t"]
    assert server["fp"].upper() in zenpush.tip({"url": server["url"]})


def test_juist_certificaat(server):
    dp = ":".join(server["fp"][i:i + 2] for i in range(0, 64, 2))
    for extra in ({"ca": server["ca"]}, {"vingerafdruk": server["fp"]}, {"vingerafdruk": "sha256:" + dp}, {"vingerafdruk": "SHA256 Fingerprint=" + dp}):
        assert _stuur(server, **extra) == 1
    assert server["gezien"] == ["t"] * 4


def test_ander_certificaat_krijgt_geen_token(server):
    import certifi
    for extra in ({"ca": certifi.where()}, {"vingerafdruk": "ab" * 32}, {"ca": "/bestaat/niet.crt"}):
        with pytest.raises(OSError):
            _stuur(server, **extra)
    for extra in ({"vingerafdruk": "abc"}, {"ca": server["ca"], "url": "http://127.0.0.1:9/"}):
        with pytest.raises(SystemExit):
            _stuur(server, **extra)
    assert server["gezien"] == []


def test_geen_omleiding_met_controle(server):
    with pytest.raises(OSError):
        _stuur(server, ca=server["ca"], url=server["url"].replace("/api", "/om"))
    assert server["gezien"] == ["t"]
