"""The running web service: one slow or wrong request must not get in the way of the others."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "aiverslag")

# routes that take a JSON object
JSON_ROUTES = ("aliassen", "apparaat", "chat", "cti/lookup", "dreiging/verwacht", "focus", "actie", "normaal/dns/1", "normaal/terug", "push/ack",
               "push/cfg", "push/level", "push/remove", "push/subscribe", "push/test", "quarantaine", "valstrik/uitzonderingen", "vlan")


class Dienst:
    def __init__(self, poort, data):
        self.basis, self.data = f"http://127.0.0.1:{poort}", data

    def vraag(self, pad, body=None, timeout=20):
        """(status, headers, text) of a GET, or of a POST with the headers of the own page."""
        koppen = {"Origin": self.basis, "X-Requested-With": "aiverslag", "Content-Type": "application/json", "X-Inzicht": "1"} if body is not None \
            else {"Sec-Fetch-Site": "same-origin"}
        r = urllib.request.Request(self.basis + pad, None if body is None else body.encode(), koppen)
        try:
            with urllib.request.urlopen(r, timeout=timeout) as a:
                return a.status, a.headers, a.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode()


@pytest.fixture(scope="module")
def dienst(tmp_path_factory):
    """The web service with a firewall that accepts connections and never answers."""
    data = tmp_path_factory.mktemp("webdienst")
    stil = socket.create_server(("127.0.0.1", 0), backlog=50)
    with socket.create_server(("127.0.0.1", 0)) as s:
        poort = s.getsockname()[1]
    omgeving = {k: v for k, v in os.environ.items() if not k.startswith(("WEB_", "OPN_", "INZ_"))} | {
        "OPN_URL": f"https://127.0.0.1:{stil.getsockname()[1]}", "OPN_KEY": "test", "OPN_SECRET": "test", "OPN_WKEY": "test", "OPN_WSECRET": "test",
        "AIV_DIR": str(data), "AIV_DATA": str(data), "DB": str(data / "verslag2.db"), "AIV_ENV": str(data / "none.env"), "WEB_HOSTS": "127.0.0.1",
        "AIV_TIJDENS_INSTALLATIE": "1", "no_proxy": "*"}
    log = open(data / "web.log", "w")
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(poort), "--no-proxy-headers", "--no-server-header"],
                         cwd=APP, env=omgeving, stdout=log, stderr=log)
    d = Dienst(poort, data)
    try:
        for _ in range(120):
            try:
                if d.vraag("/api/app/ping", timeout=2)[0] == 200:
                    break
            except OSError:
                time.sleep(0.25)
        else:
            pytest.fail((data / "web.log").read_text()[-2000:])
        yield d
    finally:
        p.kill()
        p.wait()
        log.close()
        stil.close()


def test_slow_firewall_does_not_hold_up_the_others(dienst):
    traag = threading.Thread(target=lambda: _stil(dienst, "/api/quarantaine", '{"ip": "192.168.1.50", "vrij": true}'), daemon=True)
    traag.start()
    time.sleep(1)
    t0 = time.monotonic()
    assert dienst.vraag("/api/app/ping")[0] == 200
    assert time.monotonic() - t0 < 1.5
    assert traag.is_alive(), "the firewall answered: this test checks nothing"


def _stil(dienst, pad, body):
    try:
        dienst.vraag(pad, body, timeout=8)
    except OSError:
        pass


@pytest.mark.parametrize("body", ["", "{", "[]", '"text"', "null"])
def test_body_that_is_no_json_object_is_refused(dienst, body):
    assert {pad: dienst.vraag("/api/" + pad, body)[0] for pad in JSON_ROUTES} == dict.fromkeys(JSON_ROUTES, 400)


def test_refused_body_makes_no_crash_report(dienst):
    voor = json.loads(dienst.vraag("/api/inzicht/crash")[2])
    dienst.vraag("/api/push/ack", "[]")
    assert json.loads(dienst.vraag("/api/inzicht/crash")[2]) == voor


def test_unexpected_error_keeps_the_headers_and_the_details_inside(dienst):
    c = sqlite3.connect(dienst.data / "verslag2.db", timeout=10)
    try:
        c.execute("ALTER TABLE focus RENAME TO focus_weg")
        c.commit()
        status, koppen, tekst = dienst.vraag("/api/focus", json.dumps({"tekst": "test"}))
    finally:
        c.execute("DROP TABLE IF EXISTS focus")
        c.execute("ALTER TABLE focus_weg RENAME TO focus")
        c.commit()
        c.close()
    assert status == 500 and "focus" not in tekst
    assert koppen["X-Content-Type-Options"] == "nosniff" and koppen["X-Frame-Options"] == "DENY"
    assert json.loads(dienst.vraag("/api/schrijflog?pad=/api/focus")[2])["items"][0]["status"] == 500


def test_pairing_code_works_once(dienst):
    code = json.loads(dienst.vraag("/api/app/tokens", '{"naam": "test"}')[2])["code"]
    uit = []
    draden = [threading.Thread(target=lambda: uit.append(dienst.vraag("/api/app/pair", json.dumps({"code": code}))[0])) for _ in range(8)]
    for d in draden:
        d.start()
    for d in draden:
        d.join()
    assert sorted(uit) == [200] + [403] * 7
