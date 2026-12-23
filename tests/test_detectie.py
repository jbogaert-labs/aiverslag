"""Detection, notification and settings rules: each test shows a case that used to go wrong.

Run from the repository root:  python -m pytest tests -q
"""
import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import types

import fastapi
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AIV = os.path.join(ROOT, "aiverslag")
sys.path.insert(0, AIV)

import collect  # noqa: E402
import ext5  # noqa: E402
import ext6  # noqa: E402
import ext10  # noqa: E402
import ext16  # noqa: E402
import ext17  # noqa: E402
import ext20  # noqa: E402
import ext21  # noqa: E402
import ext22  # noqa: E402
import ext24  # noqa: E402
import ext32  # noqa: E402
import ext34  # noqa: E402
import ext36  # noqa: E402
import ext41  # noqa: E402
import fixes  # noqa: E402
import kern  # noqa: E402
from kern.bewaking import controles  # noqa: E402
from v3 import bewijs, blokkade, oordeel  # noqa: E402
from v4 import web as web4  # noqa: E402


def geheugen():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT)")
    return c


@pytest.fixture
def db():
    return geheugen()


# ------------------------------------------------------------ marked as normal
@pytest.mark.parametrize("tekst,adres,ja", [
    ("gedrag:lateraal:192.168.1.10", "192.168.1.1", False), ("dev:x:192.168.1.1", "192.168.1.1", True),
    ("192.168.1.1:445", "192.168.1.1", True), ("zx:10.192.168.1.1", "192.168.1.1", False), ("a 192.168.1.1.", "192.168.1.1", True),
    ("192.168.1.1.5", "192.168.1.1", False), ("fe80::12", "fe80::1", False), ("dev fe80::1", "fe80::1", True)])
def test_marked_as_normal_compares_whole_addresses(tekst, adres, ja):
    assert bewijs.noemt_adres(tekst, adres) is ja


def test_marked_as_normal_does_not_reach_a_similar_item():
    bron = types.SimpleNamespace(normaal=[{"sleutel": "dev:data:192.168.1.1", "reden": "backup"}], labels={})
    assert oordeel._normaal({"key": "dev:data:192.168.1.10"}, bron) is None
    assert oordeel._normaal({"key": "dev:data:192.168.1.1"}, bron)
    assert oordeel._normaal({"key": "dev:data:192.168.1.1:443"}, bron)


@pytest.mark.parametrize("key,bereik,ent,wel,niet", [
    ("gedrag:lateraal:192.168.1.1", "apparaat", "192.168.1.1", ["jacht:lateraal:192.168.1.1", "jacht:beacon:192.168.1.1>8.8.8.8:443"],
     ["jacht:lateraal:192.168.1.10", "jacht:lateraal:192.168.1.123"]),
    ("jacht:in:443", "soort", "", ["jacht:in:443", "jacht:in:22"], ["jacht:dns:linkedin.com", "jacht:lateraal:192.168.1.1"]),
    ("jacht:in:443", "item", "", ["jacht:in:443"], ["jacht:in:4433"])])
def test_marked_as_normal_rejects_only_its_own_hypotheses(tmp_path, monkeypatch, key, bereik, ent, wel, niet):
    pad = str(tmp_path / "v.db")

    def verbind():
        c = sqlite3.connect(pad)
        c.row_factory = sqlite3.Row
        return c
    c = verbind()
    c.executescript("CREATE TABLE f_net(id INTEGER PRIMARY KEY, key, titel, uitleg, severity, actie_nodig); CREATE TABLE hypotheses(key, status);"
                    "CREATE TABLE approved(cat, key, titel, ts, PRIMARY KEY(cat, key)); CREATE TABLE geheugen(ts, soort, tekst);")
    c.execute("INSERT INTO f_net VALUES(1,?,'T','','hoog',1)", (key,))
    c.executemany("INSERT INTO hypotheses VALUES(?,'open')", [(h,) for h in wel + niet])
    c.commit()
    monkeypatch.setattr(ext20, "C", types.SimpleNamespace(db=verbind, clip=collect.clip))
    monkeypatch.setattr(collect, "CATS", {"net": ""})
    monkeypatch.setitem(ext20._R, "t", 0)
    app = fastapi.FastAPI()
    ext20.routes(app, lambda rq: None)
    maak = next(r.endpoint for r in app.routes if getattr(r, "path", "") == "/api/normaal/{cat}/{i}")

    async def body():
        return {"bereik": bereik, "ent": ent}
    asyncio.run(maak("net", 1, types.SimpleNamespace(json=body)))
    assert [r["key"] for r in c.execute("SELECT key FROM hypotheses WHERE status='afgewezen'")] == wel


# ------------------------------------------------------------ settings
@pytest.mark.parametrize("waarde,uit", [("", 7), ("7u", 7), ("nan", 7), ("1e999", 7), ("9", 9), ("9.0", 9)])
def test_bad_number_falls_back_to_the_default(monkeypatch, waarde, uit):
    monkeypatch.setenv("DAGRAPPORT_UUR", waarde)
    assert kern.getal_uit("DAGRAPPORT_UUR", 7) == uit


def test_every_number_setting_may_be_wrong(tmp_path):
    from kern import instellingen_lijst as L
    env = {**os.environ, "AIV_DATA": str(tmp_path), "DB": str(tmp_path / "v.db"), "AIV_ENV": str(tmp_path / "geen.env")}
    env.update({o.naam: "x7" for o in L.OPTIES if o.type in ("getal", "kommagetal") and not o.naam.endswith("*")})
    p = subprocess.run([sys.executable, "-c", "import app"], cwd=AIV, env=env, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-1500:]


# ------------------------------------------------------------ fixes
@pytest.mark.parametrize("res,ok", [("HTTP 200: {\"result\":\"saved\"}", True), ("HTTP 201: [\"1\"]", True), ("HTTP 403: Forbidden", False),
                                    ("FOUT: timeout", False), ("HTTP 200: {\"result\": \"failed\"}", False), ("", False)])
def test_only_an_accepted_fix_counts(res, ok):
    assert fixes.gelukt(res) is ok


RUN_FIX = """
import sqlite3, requests, app, collect, fixes
c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row
c.executescript("CREATE TABLE f_diensten(id INTEGER, status TEXT); INSERT INTO f_diensten VALUES(1,'open'),(2,'open');"
                "CREATE TABLE actions(ts,cat,key,call,result);")
app.guard = lambda r: None
app.WAUTH = ("k", "s")
app.load_fix = lambda cat, i: (c, {"key": "x"}, {"type": "restart_service", "param": "unbound"})
def stuk(*a): raise requests.ConnectionError("secret-detail /opt/path")
fixes.execute = stuk
r = app.fix_run("diensten", 1, None)
assert r["ok"] is False and r["result"].startswith("FOUT: geen verbinding") and "secret-detail" not in r["result"], r
assert "secret-detail" in c.execute("SELECT result FROM actions").fetchone()[0]
fixes.execute = lambda *a: 'HTTP 200: {"result":"ok"}'
assert app.fix_run("diensten", 1, None)["ok"] is True
assert [x[0] for x in c.execute("SELECT status FROM f_diensten ORDER BY id")] == ["fix uitgevoerd", "open"]
"""


def test_failed_fix_stays_open_and_keeps_details_in_the_log(tmp_path):
    env = {**os.environ, "AIV_DATA": str(tmp_path), "DB": str(tmp_path / "v.db"), "AIV_ENV": str(tmp_path / "geen.env")}
    p = subprocess.run([sys.executable, "-c", RUN_FIX], cwd=AIV, env=env, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-1500:]


# ------------------------------------------------------------ configuration history
def test_more_than_twelve_changes_are_all_kept(db, monkeypatch, tmp_path):
    hist = [{"id": f"config-{i}", "ts": 1_800_000_000 + i // 2, "gebruiker": "admin", "besch": ""} for i in range(1, 31)]
    monkeypatch.setattr(ext24, "C", collect)
    monkeypatch.setattr(ext24, "BK_DIR", str(tmp_path))
    monkeypatch.setattr(ext24, "history", lambda: (hist, ""))
    monkeypatch.setattr(ext24, "hdiff", lambda a, b: "x")
    monkeypatch.setattr(ext24, "download", lambda: None)
    monkeypatch.setattr(ext24, "explain", lambda c, new: {})
    monkeypatch.setattr(ext24.time, "time", lambda: 1_800_000_100)
    ext24.ensure(db)
    collect.setmeta(db, "cfg_hist_ts", 1_799_999_999)
    for _ in range(3):
        ext24.col_wijz(db, 0)
    assert db.execute("SELECT COUNT(*) FROM cfg_wijz").fetchone()[0] == 30


# ------------------------------------------------------------ countries per device
def test_known_countries_are_not_cut_off(db, monkeypatch):
    landen = {f"L{i:03d}": 3 for i in range(80)}
    pushes = [(0, {"x": {"cty": {"192.168.1.5": list(landen.items())}}})]
    monkeypatch.setattr(ext16, "C", collect)
    monkeypatch.setattr(ext5, "pushes", lambda h: pushes)
    monkeypatch.setattr(ext5, "merged", lambda h: {"dev": {}})
    monkeypatch.setattr(ext16, "_X", {"v": None, "t": 0})
    monkeypatch.setattr(ext6, "banned", lambda: ext6.BanSet())
    collect.setmeta(db, "zx_cty_t0", "1")
    collect.setmeta(db, "zx_cty", json.dumps({"192.168.1.5": ["L000"]}))
    eerste = [f["key"] for f in ext16.col_zx(db, 0)]
    tweede = [f["key"] for f in ext16.col_zx(db, 0)]
    assert "zx:land:192.168.1.5" in eerste and "zx:land:192.168.1.5" not in tweede


# ------------------------------------------------------------ port forwards
def test_wide_range_and_port_alias_are_forwards(monkeypatch):
    regels = [{"interface": "wan", "destination_port": "10000-20000", "description": "games"},
              {"interface": "wan", "destination_port": "Web2", "description": "sites"},
              {"interface": "wan", "destination_port": "https", "description": "nginx"},
              {"interface": "wan", "destination_port": "Weg", "description": "?"}]
    alias = [{"name": "Web2", "type": "port", "content": "8080\nNog", "enabled": "1"}, {"name": "Nog", "type": "port", "content": "9000:9100"}]
    monkeypatch.setattr(ext32, "C", types.SimpleNamespace(rows_of=lambda x: x, api=lambda p, b=None: alias if "alias" in p else regels))
    fw = ext32.forwards()
    assert 15000 in fw and fw.get(15000) == "games" and 20001 not in fw
    assert 8080 in fw and 9099 in fw and 443 in fw and 2 not in fw
    assert fw.onbekend == ["Weg"]


# ------------------------------------------------------------ devices
def test_device_that_is_off_is_not_seen_through_its_lease(monkeypatch):
    nu = 1_800_000_000
    lease = {"address": "192.168.1.7", "hwaddr": "aa:bb:cc:dd:ee:07", "expire": str(nu + 40_000), "valid_lifetime": "86400"}
    monkeypatch.setattr(ext21, "C", types.SimpleNamespace(rows_of=lambda x: x, api=lambda p, b=None: [lease] if "kea" in p else []))
    monkeypatch.setattr(ext21, "fw_ips", lambda: set())
    assert ext21.sources()["192.168.1.7"]["lease"] == nu + 40_000 - 86_400


# ------------------------------------------------------------ VLAN policy
def _vlan(monkeypatch, *regels):
    import ipaddress
    monkeypatch.setattr(ext22, "C", types.SimpleNamespace(rows_of=lambda x: x, api=lambda p, b=None: list(regels) if "filter" in p else []))
    nn = [{"id": "lan", "_net": ipaddress.ip_network("192.0.2.0/25")}, {"id": "iot", "_net": ipaddress.ip_network("192.0.2.128/25")}]
    basis = {"interface": "lan", "enabled": "1", "source_net": "any"}
    for i, r in enumerate(regels):
        for k, v in {**basis, "sequence": i}.items():
            r.setdefault(k, v)
    return ext22.rules_check(nn, {}, {("lan", "iot"): "nee"})[0]


def test_block_for_one_port_does_not_hide_the_pass_rule(monkeypatch):
    uit = _vlan(monkeypatch, {"action": "block", "destination_net": "iot", "destination_port": "445", "protocol": "TCP"},
                {"action": "pass", "destination_net": "any", "description": "alles"})
    assert [(x["regel"], x["deel"]) for x in uit] == [("alles", "")]


def test_pass_for_one_port_is_reported_as_a_part(monkeypatch):
    uit = _vlan(monkeypatch, {"action": "pass", "destination_net": "iot", "destination_port": "80", "protocol": "TCP"},
                {"action": "block", "destination_net": "any", "protocol": "any"})
    assert [x["deel"] for x in uit] == ["TCP poort 80"]


def test_floating_block_goes_first(monkeypatch):
    assert not _vlan(monkeypatch, {"action": "pass", "destination_net": "any"},
                     {"action": "block", "destination_net": "iot", "interface": "lan,iot", "sequence": 99})


@pytest.mark.parametrize("blok,regel,uit", [
    ({"quick": "0"}, {}, [("alles", "")]),                                             # without quick the later rule decides
    ({"quick": "1"}, {}, []),
    ({"quick": "0"}, {"destination_net": "iot", "destination_port": "80", "protocol": "TCP"}, [("alles", "TCP poort 80")])])
def test_floating_rule_without_quick_does_not_decide(monkeypatch, blok, regel, uit):
    r = _vlan(monkeypatch, {"action": "block", "destination_net": "any", "interface": "", **blok},
              {"action": "pass", "destination_net": "any", "description": "alles", "sequence": 9, **regel})
    assert [(x["regel"], x["deel"]) for x in r] == uit


def test_floating_pass_without_quick_counts_until_a_later_rule_fits(monkeypatch):
    los = {"action": "pass", "destination_net": "any", "interface": "", "quick": "0", "description": "los"}
    assert [x["regel"] for x in _vlan(monkeypatch, dict(los))] == ["los"]
    assert not _vlan(monkeypatch, dict(los), {"action": "block", "destination_net": "iot", "sequence": 9})


# ------------------------------------------------------------ catching up after a standstill
def _log(monkeypatch, regels):
    api = lambda p, b=None: regels if "firewall/log" in p else []  # noqa: E731
    monkeypatch.setattr(collect, "api", api)


@pytest.mark.parametrize("tussen,sleutel", [(3600, None), (300, "scan:8.8.4.4")])
def test_slow_blocks_over_a_day_are_not_a_port_scan(db, monkeypatch, tussen, sleutel):
    nu = collect.time.time()
    _log(monkeypatch, [{"__timestamp__": nu - 60 - i * tussen, "action": "block", "src": "8.8.4.4", "dst": "192.168.1.1", "protoname": "tcp",
                        "dstport": 1000 + i} for i in range(24)])
    assert [f["key"] for f in collect.col_firewall(db, nu - 86_400)] == ([sleutel] if sleutel else [])


@pytest.mark.parametrize("tussen,gemeld", [(7200, False), (60, True)])
def test_internal_contacts_over_a_day_are_not_an_internal_scan(db, monkeypatch, tussen, gemeld):
    nu = collect.time.time()
    db.executescript("CREATE TABLE ent_seen(ent, kind, val, first_ts, last_ts, PRIMARY KEY(ent, kind, val)); CREATE TABLE stats(metric, ts, value)")
    _log(monkeypatch, [{"__timestamp__": nu - 60 - i * tussen, "action": "pass", "src": "192.168.1.5", "dst": f"192.168.1.{20 + i}", "protoname": "tcp",
                        "dstport": 445} for i in range(12)])
    uit = ext10.detect(db, nu - 86_400)
    assert any("gedrag:lateraal:192.168.1.5" == f["key"] for f in uit) is gemeld


@pytest.mark.parametrize("uren,vol", [(24, True), (1, False)])
def test_cut_off_log_is_noted_when_catching_up(db, monkeypatch, uren, vol):
    nu = collect.time.time()
    monkeypatch.setattr(collect, "LOG_LIMIT", 10)
    _log(monkeypatch, [{"__timestamp__": nu - i * 60, "action": "pass"} for i in range(10)])
    collect.col_firewall(db, nu - uren * 3600)
    assert bool(collect.getmeta(db, "log_vol")) is vol


# ------------------------------------------------------------ blocked devices
@pytest.mark.parametrize("extra,uit", [({}, "alles"), ({"protocol": "any", "ipprotocol": "inet46"}, "alles"), ({"protocol": "ICMP"}, "deel"),
                                       ({"ipprotocol": "inet6"}, "deel")])
def test_rule_for_one_protocol_is_not_a_full_block(extra, uit):
    r = blokkade._norm_live({"action": "block", "source_net": "Stil", "destination_net": "any", "interface": "lan", **extra})
    assert blokkade.effect("Stil", [r], "api", None)[0] == uit


def test_keep_free_loop_clears_an_old_error(monkeypatch):
    monkeypatch.setitem(blokkade._LUS, "fout", "HTTP 500")
    monkeypatch.setattr(blokkade, "vrijgegeven", lambda c: {})
    assert blokkade.vrijhouden_een_keer(c=object()) == 0 and blokkade.lus_status()["fout"] == ""


def test_network_score_zero_is_not_normal():
    n = web4.niveau({"score": 0}, [], [], {}, 0)
    assert n["niveau"] == "waakzaam" and any("0/100" in x for x in n["redenen"])


# ------------------------------------------------------------ CrowdSec blocklist unknown
@pytest.mark.parametrize("ban,verwacht", [({}, False), ({"203.0.113.1": "ban"}, True)])
def test_unread_blocklist_makes_no_claim(monkeypatch, ban, verwacht):
    ev = [{"src": "192.168.1.5", "dst": "8.8.4.4", "cat": "malware", "msg": "", "host": "", "act": "", "app": "", "ts": 1}] * 8
    b = ext6.BanSet(ban)
    monkeypatch.setattr(ext6, "C", types.SimpleNamespace(F=collect.F, top=collect.top, clip=collect.clip, setmeta=lambda *a: None,
                                                         api=lambda *a, **k: None, rows_of=lambda x: []))
    monkeypatch.setattr(ext6, "ext", types.SimpleNamespace(PROTECT=set(), zen_services=lambda: []), raising=False)
    monkeypatch.setattr(ext6, "banned", lambda: b)
    monkeypatch.setattr(ext6, "zen_events", lambda c, s: ev)
    monkeypatch.setattr(ext6, "zsum", lambda e: "")
    monkeypatch.setattr(ext6, "is_threat", lambda e: True)
    monkeypatch.setattr(ext6, "qapi", lambda *a, **k: None)
    monkeypatch.setattr(ext6, "cs_ok", lambda: False)
    uit = ext6.col_zen2(None, 0)
    assert any(f["key"] == "zenp:ext:8.8.4.4" for f in uit) is verwacht
    assert any("Geen van die IP's" in f["feiten"] for f in uit) is verwacht


# ------------------------------------------------------------ gatekeeper and push
def _poort(db, monkeypatch, antwoord, n_push=1):
    cands = [{"key": "av:found:192.168.1.9", "titel": "Virus on 192.168.1.9", "uitleg": "x", "regel": "virus", "cat": "av", "altijd": True},
             {"key": "gedrag:lateraal:192.168.1.50", "titel": "Scan by 192.168.1.50", "uitleg": "y", "regel": "lateraal", "cat": "gedrag", "altijd": False}]
    verstuurd = []
    monkeypatch.setattr(ext34, "C", collect)
    monkeypatch.setattr(ext17, "C", collect)
    monkeypatch.setattr(ext17, "_MIG", [])
    monkeypatch.setattr(ext17, "candidates", lambda c, cf: cands)
    monkeypatch.setattr(ext17, "send", lambda p, only=None: (verstuurd.append(p), (n_push, "" if n_push else "timeout"))[1])
    monkeypatch.setattr(ext34, "_wachter", lambda: None)
    monkeypatch.setattr(ext34, "poortwachter_ai", lambda c, k: antwoord)
    return verstuurd


def _oordeel(i, score):
    return {"id": i, "melden": score >= 8, "score": score, "opgelost": False, "reden": "r"}


def test_other_candidates_are_not_silenced(db, monkeypatch):
    verstuurd = _poort(db, monkeypatch, {"items": [_oordeel(0, 9), _oordeel(1, 5)], "titel": "Virus", "tekst": "Virus found"})
    ext34.check(db)
    assert len(verstuurd) == 1 and list(json.loads(collect.getmeta(db, "pw_incidenten"))) == ["virus:192.168.1.9"]


def test_unjudged_candidate_waits_for_the_next_run(db, monkeypatch):
    _poort(db, monkeypatch, {"items": [_oordeel(0, 9)], "titel": "Virus", "tekst": "Virus found"})
    ext34.check(db)
    assert list(json.loads(collect.getmeta(db, "pw_beoordeeld"))) == ["av:found:192.168.1.9"]


def test_second_threat_is_named_in_the_message(db, monkeypatch):
    verstuurd = _poort(db, monkeypatch, {"items": [_oordeel(0, 9), _oordeel(1, 8)], "titel": "Virus", "tekst": "Virus found"})
    ext34.check(db)
    assert "Scan by 192.168.1.50" in verstuurd[0]["body"] and len(json.loads(collect.getmeta(db, "pw_incidenten"))) == 2


def test_push_that_reached_nobody_is_sent_again(db, monkeypatch):
    antwoord = {"items": [_oordeel(0, 9), _oordeel(1, 2)], "titel": "Virus", "tekst": "Virus found"}
    verstuurd = _poort(db, monkeypatch, antwoord, n_push=0)
    ext17.ensure(db)
    db.execute("INSERT INTO push_subs(endpoint) VALUES('https://push.example/1')")
    ext34.check(db)
    ext34.check(db)
    assert len(verstuurd) == 2
    monkeypatch.setattr(ext17, "send", lambda p, only=None: (verstuurd.append(p), (1, ""))[1])
    ext34.check(db)
    ext34.check(db)
    assert len(verstuurd) == 3                                                       # delivered once, then silent
    assert db.execute("SELECT COUNT(*) FROM push_log WHERE alarm=1").fetchone()[0] == 1    # and one alarm in the app


def test_failed_judgement_reports_the_virus_and_keeps_the_rest_for_later(db, monkeypatch):
    verstuurd = _poort(db, monkeypatch, {"items": []})                                 # an answer without a usable judgement
    ext17.candidates(db, None).reverse()                                              # the scan is listed before the virus
    ext34.check(db)
    assert "Virus on 192.168.1.9" in verstuurd[0]["title"] and "Ook:" not in verstuurd[0]["body"]
    assert list(json.loads(collect.getmeta(db, "pw_incidenten"))) == ["virus:192.168.1.9"]
    assert list(json.loads(collect.getmeta(db, "pw_beoordeeld"))) == ["av:found:192.168.1.9"]
    assert db.execute("SELECT titel FROM push_log WHERE status LIKE 'niet gemeld%'").fetchone()[0] == "Scan by 192.168.1.50"


def _push(db, monkeypatch, bereikt):
    """bereikt: a list with one bool, so a test can switch the push service on."""
    verstuurd = []
    monkeypatch.setattr(ext17, "C", collect)
    monkeypatch.setattr(ext17, "_MIG", [])
    monkeypatch.setattr(ext17, "send", lambda p, only=None: (verstuurd.append(p["title"]), (1, "") if bereikt[0] else (0, "timeout"))[1])
    ext17.ensure(db)
    db.execute("INSERT INTO push_subs(endpoint) VALUES('https://push.example/1')")
    return verstuurd


def test_every_waiting_push_is_sent_again(db, monkeypatch):
    bereikt = [False]
    verstuurd = _push(db, monkeypatch, bereikt)
    collect.setmeta(db, "push_open", json.dumps({"payload": {"title": "old"}, "titel": "old", "keys": [], "n": 1, "ts": ext17.time.time()}))   # from 1.10.0
    for t in ("A", "B"):
        ext17.onthoud(db, {"title": t}, 0, t, [])
    ext17.opnieuw(db)
    assert verstuurd == ["old"]                                                       # still unreachable: one attempt per run is enough
    bereikt[0] = True
    ext17.opnieuw(db)
    ext17.opnieuw(db)
    assert verstuurd == ["old", "old", "A", "B"]


def test_waiting_push_stops_after_a_while(db, monkeypatch):
    verstuurd = _push(db, monkeypatch, [False])
    ext17.onthoud(db, {"title": "A"}, 0, "A", [])
    for _ in range(10):
        ext17.opnieuw(db)
    assert len(verstuurd) == ext17.OPNIEUW_MAX and ext17.wachtrij(db) == []


@pytest.mark.parametrize("later,pogingen", [(True, 3), (False, 1 + ext17.OPNIEUW_MAX)])
def test_watchdog_push_is_sent_again(db, monkeypatch, later, pogingen):
    bereikt = [False]
    verstuurd = _push(db, monkeypatch, bereikt)
    collect.setmeta(db, "push_cfg", json.dumps({"level": "kritiek"}))
    collect.setmeta(db, "last_ok", ext17.time.time() - 10 * 3600)
    for i in range(12):
        bereikt[0] = later and i >= 2
        ext17.stil_check(db)
    assert len(verstuurd) == pogingen
    assert db.execute("SELECT COUNT(*) FROM push_log WHERE alarm=1").fetchone()[0] == 1    # one alarm in the app


# ------------------------------------------------------------ evidence check
def test_lowered_item_is_lowered_again_without_asking(tmp_path, monkeypatch):
    pad = str(tmp_path / "v.db")

    def verbind():
        c = sqlite3.connect(pad)
        c.row_factory = sqlite3.Row
        return c
    c = verbind()
    c.executescript("CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT); CREATE TABLE f_net(id INTEGER PRIMARY KEY, key, titel, uitleg, severity, status);"
                    "INSERT INTO f_net VALUES(1,'fw:x','T','Attack','hoog','open')")
    c.commit()
    vragen = []
    monkeypatch.setitem(sys.modules, "llm", types.SimpleNamespace(FAST="m", llm=lambda *a, **k: (vragen.append(1), json.dumps(
        {"items": [{"id": 0, "bewezen": False, "reden": "blocked"}]}))[1]))
    monkeypatch.setattr(ext36, "C", types.SimpleNamespace(db=verbind, CATS={"net": ""}, getmeta=collect.getmeta, setmeta=collect.setmeta, clip=collect.clip))
    monkeypatch.setattr(ext36, "FEITEN", {"fw:x": "facts"})
    monkeypatch.setattr(ext36, "AAN", True)
    ext36.controle()
    for _ in range(3):
        c.execute("UPDATE f_net SET severity='hoog'")                                 # the collector reports it again
        c.commit()
        ext36.controle()
    r = c.execute("SELECT severity, uitleg FROM f_net").fetchone()
    assert len(vragen) == 1 and r["severity"] == "midden" and r["uitleg"].count("Bewijscontrole") == 1


# ------------------------------------------------------------ live list
def test_live_list_skips_nothing(tmp_path, monkeypatch):
    from v2 import kern as k2
    pad = str(tmp_path / "i.db")

    def verbind():
        c = sqlite3.connect(pad)
        c.row_factory = sqlite3.Row
        return c
    c = verbind()
    c.executescript("""CREATE TABLE gebeurtenis(id INTEGER PRIMARY KEY, ts, soort, tekst, data);
        CREATE TABLE detectie(sleutel, soort, dev, doel, ernst, vertrouwen, titel, eerst, status);
        CREATE TABLE incident(id, titel, status, prio, ent, eerst, laatst);
        CREATE TABLE blokkade_log(id INTEGER PRIMARY KEY, ts, ip, actie, doel, ok, resultaat);
        CREATE TABLE cs_alert(id, ts, scenario, ip, land, n);""")
    c.commit()
    monkeypatch.setattr(k2, "db", verbind)
    b = ext41.Bronnen()
    b.inzicht()
    c.executemany("INSERT INTO gebeurtenis(ts,soort,tekst,data) VALUES(?,'herstart','x','{}')", [(i,) for i in range(100)])
    c.executemany("INSERT INTO blokkade_log(ts,ip,actie,ok) VALUES(?,'192.168.1.5','vrij',1)", [(i,) for i in range(70)])
    c.commit()
    sleutels = [x[2] for _ in range(4) for x in b.inzicht()]
    assert len([s for s in sleutels if s.startswith("geb:")]) == 100 and len([s for s in sleutels if s.startswith("blok:")]) == 70


def test_monitored_device_is_reported_although_its_lease_lives(db, monkeypatch):
    nu = 1_800_000_000
    lease = {"address": "192.168.1.7", "hwaddr": "aa:bb:cc:dd:ee:07", "expire": str(nu + 80_000), "valid_lifetime": "86400"}
    arp = [{"ip": "192.168.1.7", "mac": "aa:bb:cc:dd:ee:07"}]
    api = lambda p, b=None: [lease] if "kea" in p else arp if "getArp" in p else []  # noqa: E731
    monkeypatch.setattr(ext21, "C", types.SimpleNamespace(rows_of=lambda x: x, api=api, F=collect.F, getmeta=collect.getmeta, setmeta=collect.setmeta))
    monkeypatch.setattr(ext21, "fw_ips", lambda: set())
    monkeypatch.setattr(ext21, "pve_names", lambda c: {})
    monkeypatch.setattr(controles, "ping", lambda ip, **k: types.SimpleNamespace(ok=False))
    monkeypatch.setattr(ext6, "qapi", lambda *a, **k: [])
    monkeypatch.setattr(ext5, "merged", lambda h: {"dev": {}})
    monkeypatch.setattr(ext5, "pushes", lambda h: [])
    klok = [nu]
    monkeypatch.setattr(ext21.time, "time", lambda: klok[0])
    ext21.col_apparaten(db, nu - 3600)
    db.execute("UPDATE apparaat SET bewaken=1")
    arp.clear()
    klok[0] = nu + 3 * 3600                                                            # switched off for 3 hours, the lease is still listed
    assert any(f["key"].startswith("dev:weg:") for f in ext21.col_apparaten(db, nu))
    lease["expire"] = str(klok[0] + 86_000)                                            # renewed a moment ago: the device is on
    assert not any(f["key"].startswith("dev:weg:") for f in ext21.col_apparaten(db, nu))


@pytest.mark.parametrize("ping,arp,ander,gemeld", [
    (True, False, False, False), (False, True, False, False), (False, False, False, True), (True, True, True, True)])
def test_quiet_device_that_is_on_is_not_offline(db, monkeypatch, ping, arp, ander, gemeld):
    nu = 1_800_000_000
    lease = {"address": "192.168.1.7", "hwaddr": "aa:bb:cc:dd:ee:07", "expire": str(nu + 14 * 3600), "valid_lifetime": "86400"}     # renewed 10 h ago
    api = lambda p, b=None: [lease] if "kea" in p else []  # noqa: E731
    monkeypatch.setattr(ext21, "C", types.SimpleNamespace(rows_of=lambda x: x, api=api, F=collect.F, getmeta=collect.getmeta, setmeta=collect.setmeta))
    monkeypatch.setattr(ext21, "fw_ips", lambda: set())
    monkeypatch.setattr(ext21, "pve_names", lambda c: {})
    monkeypatch.setattr(ext5, "merged", lambda h: {"dev": {}})
    monkeypatch.setattr(ext5, "pushes", lambda h: [])
    monkeypatch.setattr(ext21.time, "time", lambda: nu)
    monkeypatch.setattr(controles, "ping", lambda ip, **k: types.SimpleNamespace(ok=ping))
    monkeypatch.setattr(ext6, "qapi", lambda *a, **k: [{"ip": "192.168.1.7", "mac": "AA:BB:CC:DD:EE:07"}] if arp else [])
    ext21.col_apparaten(db, nu - 3600)
    db.execute("UPDATE apparaat SET bewaken=1")
    if ander:                                                                         # the address belongs to another device by now
        db.execute("INSERT INTO apparaat(sleutel, mac, ip, eerst, laatst) VALUES('x','x','192.168.1.7',?,?)", (nu, nu))
    assert any(f["key"].startswith("dev:weg:") for f in ext21.col_apparaten(db, nu)) is gemeld
