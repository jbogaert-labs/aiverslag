"""The one OPNsense client and TLS verification (kern/tls.py), against a real local HTTPS server with a self-signed certificate.

The certificate carries only the name OPNsense.localdomain, like that of a home firewall that is reached by its IP address.
"""
import datetime
import http.server
import json
import os
import re
import ssl
import sys
import threading
import warnings

import pytest
import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "aiverslag")
sys.path.insert(0, APP)

from kern import tls  # noqa: E402
from kern.bronnen import opnsense  # noqa: E402

VERIFY = ("INZ_OPN_VERIFY", "PVE_VERIFY", "ZBX_VERIFY", "INZ_CS_VERIFY", "INZ_MT_VERIFY")
SLEUTELS = ("OPN_WKEY", "OPN_WSECRET", "OPN_KEY_RW", "OPN_SECRET_RW", "OPN_KEY_CONFIG", "OPN_SECRET_CONFIG")


def _cert(pad):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    naam = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OPNsense.localdomain")])
    nu = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(naam).issuer_name(naam).public_key(k.public_key()).serial_number(1)
         .not_valid_before(nu - datetime.timedelta(days=1)).not_valid_after(nu + datetime.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("OPNsense.localdomain")]), False)
         .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
         .sign(k, hashes.SHA256()))
    pad.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                    + c.public_bytes(serialization.Encoding.PEM))
    return tls.pin(c.fingerprint(hashes.SHA256()).hex())


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    pem = tmp_path_factory.mktemp("cert") / "fw.pem"
    fp = _cert(pem)
    gezien = []

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _doe(self):
            n = int(self.headers.get("Content-Length") or 0)
            gezien.append((self.command, self.path, self.headers.get("Authorization"), self.rfile.read(n).decode()))
            uit = json.dumps({"status": "ok", "rows": [{"ip": "192.0.2.7"}]}).encode()
            self.send_response(404 if "weg" in self.path else 200)
            self.send_header("Content-Length", str(len(uit)))
            self.end_headers()
            self.wfile.write(uit)
        do_GET = do_POST = _doe

        def log_message(self, *a):
            pass

    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pem)
    s.socket = ctx.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    s.handle_error = lambda *a: None                        # a refused certificate is what the tests are about
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield {"url": f"https://127.0.0.1:{s.server_port}", "pin": fp, "pem": str(pem), "gezien": gezien}
    s.shutdown()


@pytest.fixture(autouse=True)
def omgeving(monkeypatch, server):
    for k in VERIFY + SLEUTELS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("OPN_URL", server["url"] + "/")
    monkeypatch.setenv("OPN_KEY", "lees")
    monkeypatch.setenv("OPN_SECRET", "geheim")
    monkeypatch.setenv("NO_PROXY", "*")
    server["gezien"].clear()


def _anders(fp):
    return fp[:-1] + ("0" if fp[-1] != "0" else "1")


# --------------------------------------------------------------------------- the setting
def test_vingerafdruk_vormen():
    kaal = "ab" * 32
    goed = "sha256:" + ":".join(["AB"] * 32)
    import base64
    for v in (kaal, goed, "SHA256:" + kaal, "sha256 Fingerprint=" + goed[7:], "SHA256:" + base64.b64encode(bytes.fromhex(kaal)).decode().rstrip("=")):
        assert tls.pin(v) == goed
    for v in ("", None, "sha256:", "sha256:abcd", "/etc/ssl/ca.pem", kaal[:-1], "sha256:" + "zz" * 32):
        assert tls.pin(v) is None


@pytest.mark.parametrize("v, wil", [("True", True), ("JA", True), ("Aan", True), ("Uit", False), ("NEE", False), ("", False),
                                    ("/Pad/CA.pem", "/Pad/CA.pem")])
def test_hoofdletters_tellen_niet(monkeypatch, v, wil):
    monkeypatch.setenv("INZ_OPN_VERIFY", v)
    assert tls.opn() == wil


# --------------------------------------------------------------------------- connecting
def test_zonder_instelling_blijft_het_werken(server):
    assert opnsense.vraag("/api/x").data["status"] == "ok"


def test_controle_uit_wint_van_requests_ca_bundle(monkeypatch, server):
    import certifi
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", certifi.where())
    assert opnsense.verzoek("GET", "/api/x").status_code == 200
    monkeypatch.setenv("INZ_OPN_VERIFY", server["pin"])
    assert opnsense.verzoek("GET", "/api/x").status_code == 200


def test_vingerafdruk_werkt_op_een_ip_adres(monkeypatch, server):
    monkeypatch.setenv("INZ_OPN_VERIFY", server["pem"])     # the certificate as a CA file: the IP address is not in it
    with pytest.raises(requests.exceptions.SSLError):
        opnsense.verzoek("GET", "/api/x")
    monkeypatch.setenv("INZ_OPN_VERIFY", server["pin"])
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert opnsense.verzoek("GET", "/api/x").status_code == 200


@pytest.mark.parametrize("soort", ["anders", "1", "/bestaat/niet.pem", "sha256:onzin"])
def test_geweigerd_certificaat_krijgt_geen_sleutel(monkeypatch, server, soort):
    monkeypatch.setenv("INZ_OPN_VERIFY", _anders(server["pin"]) if soort == "anders" else soort)
    with pytest.raises(OSError) as ex:
        opnsense.verzoek("POST", "/api/x", {})
    assert server["gezien"] == []
    if soort == "anders":
        assert server["pin"] in str(ex.value)               # the message names the certificate that was offered


def test_vingerafdruk_nooit_over_http(monkeypatch, server):
    monkeypatch.setenv("INZ_OPN_VERIFY", server["pin"])
    monkeypatch.setenv("OPN_URL", "http://127.0.0.1:9")
    with pytest.raises(requests.exceptions.SSLError, match="geen http://"):
        opnsense.verzoek("GET", "/api/x")


def test_aangeboden(server):
    assert tls.aangeboden(server["url"]) == (server["pin"], False)


# --------------------------------------------------------------------------- one client
def test_alle_oude_onderdelen_via_de_ene_client(monkeypatch, server):
    """Every older part works with the fingerprint, sends the right key, and sends nothing when the certificate is another one."""
    import collect
    import ext19
    import ext2
    import ext24
    import ext25
    import ext6
    import ext7
    import fixes
    from kern.configuratie import bronnen as conf
    from v3 import beheer
    for k, v in (("OPN_WKEY", "schrijf"), ("OPN_WSECRET", "w"), ("OPN_KEY_CONFIG", "conf"), ("OPN_SECRET_CONFIG", "c")):
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(ext7, "GETS", ["/api/pre"])
    monkeypatch.setattr(ext7, "QGETS", [])
    monkeypatch.setattr(ext7, "QALL", [])
    monkeypatch.setattr(collect, "LOG_MODULES", [])
    fix = {"type": "restart_service", "param": "unbound"}
    delen = {"collect.api": ("lees", lambda: collect.api("/api/a")), "ext2": ("lees", lambda: ext2.qapi("/api/b")),
             "ext6": ("lees", lambda: ext6.qapi("/api/c")), "ext7": ("lees", ext7.prefetch), "ext19": ("lees", lambda: ext19.opn("/api/d")),
             "ext24": ("lees", lambda: ext24.raw("/api/e")), "beheer": ("lees", lambda: beheer.alias_inhoud("X")),
             "ext25": ("schrijf", lambda: ext25.opn("POST", "/api/f", {"a": 1})),
             "fixes": ("schrijf", lambda: fixes.execute(fix, server["url"], ("schrijf", "w"))), "config": ("conf", conf.download)}

    def draai(fn):
        collect._CACHE.clear()
        server["gezien"].clear()
        try:
            fn()
        except Exception:
            pass
        return list(server["gezien"])
    from base64 import b64encode
    paar = {"lees": b"lees:geheim", "schrijf": b"schrijf:w", "conf": b"conf:c"}
    for naam, (sleutel, fn) in delen.items():
        monkeypatch.setenv("INZ_OPN_VERIFY", server["pin"])
        g = draai(fn)
        assert g and {x[2] for x in g} == {"Basic " + b64encode(paar[sleutel]).decode()}, naam
        monkeypatch.setenv("INZ_OPN_VERIFY", _anders(server["pin"]))
        assert draai(fn) == [], naam


def test_geen_eigen_verbindingen_met_opnsense():
    """Only v2/opn.py builds a request to OPN_URL; the others go through it."""
    fout = []
    for map_, _, namen in os.walk(APP):
        for n in namen:
            p = os.path.join(map_, n)
            if not n.endswith(".py") or p.endswith(os.path.join("v2", "opn.py")):
                continue
            with open(p, encoding="utf-8") as f:
                t = f.read()
            if re.search(r"(?:verify=|request\(|Sessie\()\s*_?tls\w*\.opn\(\)|requests\.\w+\([^\n]*\b(?:C|collect)?\.?BASE\b", t) and n != "tls.py":
                fout.append(os.path.relpath(p, APP))
    assert fout == []


# --------------------------------------------------------------------------- the other sources, self-test, settings, examples
def test_crowdsec_en_maltrail_volgen_dezelfde_regels(monkeypatch, server):
    import collect
    from v3 import bronnen
    for k, v in (("CS_URL", server["url"]), ("CS_MACHINE", "m"), ("CS_PASSWORD", "p")):
        monkeypatch.setenv(k, v)

    def oud():                                              # the hourly analysis
        collect._CS.clear()
        collect.cs_get("/v1/alerts")
        return "dood" not in collect._CS

    def nieuw():                                            # Inzicht
        url, s = bronnen._cs_sessie()
        try:
            return s.get(url + "/x", timeout=5).ok
        except requests.exceptions.SSLError:
            return False
    assert (oud(), nieuw()) == (False, True)                # not set: each as before
    for v, wil in (("0", True), (server["pin"], True), ("1", False), (_anders(server["pin"]), False)):
        monkeypatch.setenv("INZ_CS_VERIFY", v)
        assert (oud(), nieuw()) == (wil, wil), v
    monkeypatch.setenv("INZ_MT_VERIFY", server["pin"])
    assert tls.mt() == server["pin"]


def test_zelftest_tls(monkeypatch, server):
    import ext19
    for k in ("PVE_URL", "ZBX_URL", "CS_URL", "MALTRAIL_URL"):
        monkeypatch.delenv(k, raising=False)
    st, tekst, tip = ext19.t_api_tls()
    assert st == ext19.WARN and f"INZ_OPN_VERIFY={server['pin']}" in tip
    monkeypatch.setenv("INZ_OPN_VERIFY", server["pin"])
    assert ext19.t_api_tls()[0] == ext19.OK
    monkeypatch.setenv("INZ_OPN_VERIFY", _anders(server["pin"]))
    st, tekst, tip = ext19.t_api_tls()
    assert st == ext19.ERR and server["pin"] in tekst
    for fout in ("/bestaat/niet.pem", "sha256:onzin"):
        monkeypatch.setenv("INZ_OPN_VERIFY", fout)
        assert ext19.t_api_tls()[0] == ext19.ERR
    monkeypatch.setenv("INZ_OPN_VERIFY", server["pin"])
    monkeypatch.setenv("CS_URL", "http://192.0.2.1:8080")
    assert ext19.t_api_tls()[0] == ext19.WARN
    monkeypatch.setenv("OPN_URL", "http://192.0.2.1")
    st, tekst, tip = ext19.t_api_tls()
    assert st == ext19.ERR and "https://" in tip


def test_zelftest_noemt_een_geweigerd_certificaat(monkeypatch, server):
    import ext19
    monkeypatch.setenv("INZ_OPN_VERIFY", _anders(server["pin"]))
    monkeypatch.setattr(ext19, "CHECKS", [("OPNsense", "API bereikbaar", ext19.t_opn)])
    r = ext19.run()["checks"][0]
    assert r["status"] == ext19.ERR and "certificaat geweigerd" in r["detail"] and server["pin"] in r["detail"]


def test_instellingenpagina_waarschuwt_voor_http():
    from kern import instellingen, instellingen_lijst
    o = {x.naam: x for x in instellingen_lijst.OPTIES}["OPN_URL"]
    assert any("leesbaar" in t for _, t in instellingen.controleer(o, "http://192.0.2.1", "", toon="x"))
    for goed in ("https://192.0.2.1", "http://127.0.0.1:8080"):
        assert not instellingen.controleer(o, goed, "", toon="x")


def test_curl_voorbeeld(monkeypatch, server):
    import fixes

    def curl():
        return fixes.describe({"type": "restart_service", "param": "unbound"}, "https://192.0.2.1")["curl"]
    assert curl().startswith("curl -k -u ")
    monkeypatch.setenv("INZ_OPN_VERIFY", "/pad/met spatie/ca.pem")
    assert curl().startswith("curl --cacert '/pad/met spatie/ca.pem' -u ")
    monkeypatch.setenv("INZ_OPN_VERIFY", "1")
    assert curl().startswith("curl -u ")


def test_waarschuwing_alleen_stil_waar_de_controle_uit_staat():
    from urllib3.exceptions import InsecureRequestWarning
    tekst = "Unverified HTTPS request is being made to host '%s'. Adding certificate verification"
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        tls._STIL.discard("192.0.2.55")
        tls.stil("https://192.0.2.55:8443/api")
        for h in ("192.0.2.55", "192.0.2.5"):
            warnings.warn(tekst % h, InsecureRequestWarning)
        assert [str(x.message) for x in w] == [tekst % "192.0.2.5"]


def test_register_kent_de_gebruikers_van_kern_tls():
    """kern/instellingen_code.py names every module that uses a setting through kern.tls."""
    from kern import instellingen_code
    namen = {"opn": "INZ_OPN_VERIFY", "pve": "PVE_VERIFY", "zbx": "ZBX_VERIFY", "cs": "INZ_CS_VERIFY", "mt": "INZ_MT_VERIFY"}
    wil = {n: {"kern.tls"} | ({"ext19"} if n in ("INZ_OPN_VERIFY", "INZ_MT_VERIFY") else set()) for n in namen.values()}   # ext19: stand()
    for map_, _, bestanden in os.walk(APP):
        for b in bestanden:
            p = os.path.join(map_, b)
            if b.endswith(".py") and p != os.path.join(APP, "kern", "tls.py"):
                with open(p, encoding="utf-8") as f:
                    for k in re.findall(r"\b_?tlsv?\.(opn|pve|zbx|cs|mt)\(", f.read()):
                        wil[namen[k]].add(os.path.relpath(p, APP)[:-3].replace(os.sep, "."))
    assert {n: set(instellingen_code.LEZING[n][1]) for n in wil} == wil


# --------------------------------------------------------------------------- the installer
def _installer(tmp_path, server, antwoord, url=None, env=""):
    """check_opn_certificate from docs/install.sh with the real kern.tls; the terminal and systemd are replaced."""
    import subprocess
    with open(os.path.join(ROOT, "docs", "install.sh"), encoding="utf-8") as f:
        tekst = f.read().rsplit('main "$@"', 1)[0]
    envf = tmp_path / "aiverslag.env"
    envf.write_text("OPN_URL=x\n" + env)
    py = tmp_path / "venv" / "bin" / "python"
    py.parent.mkdir(parents=True)
    py.write_text(f'#!/bin/sh\nPYTHONPATH="{APP}" exec "{sys.executable}" "$@"\n')
    py.chmod(0o755)
    script = tmp_path / "t.sh"
    script.write_text(tekst.replace("ENVF=/etc/aiverslag.env", f"ENVF={envf}").replace("APP_DIR=/opt/aiverslag", f"APP_DIR={tmp_path}")
                      + '\nas_root() { [ "$1" = systemctl ] && echo "RESTART" || "$@"; }\n'
                      + f"has_tty() {{ {'false' if antwoord is None else 'true'}; }}\nask_yes() {{ {'true' if antwoord else 'false'}; }}\n"
                      + f'check_opn_certificate "{url or server["url"]}"\n')
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True, env={**os.environ, "NO_PROXY": "*"})
    assert r.returncode == 0, r.stderr
    return envf.read_text(), r.stdout


def test_installer_zet_de_vingerafdruk_na_bevestiging(tmp_path, server):
    env, uit = _installer(tmp_path, server, True)
    assert f"INZ_OPN_VERIFY={server['pin']}\n" in env and server["pin"][7:] in uit and "RESTART" in uit
    assert server["gezien"] == []


@pytest.mark.parametrize("antwoord, url, al", [(False, None, ""), (None, None, ""), (True, "https://127.0.0.1:9", ""),
                                               (True, "http://192.0.2.1", ""), (True, None, "INZ_OPN_VERIFY=0\n")])
def test_installer_wijzigt_niets_zonder_bevestiging(tmp_path, server, antwoord, url, al):
    env, uit = _installer(tmp_path, server, antwoord, url, al)
    assert env == "OPN_URL=x\n" + al and "RESTART" not in uit
    if antwoord is None:
        assert f"INZ_OPN_VERIFY={server['pin']}" in uit
