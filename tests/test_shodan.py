"""Shodan: a new installation does not ask, an existing one without the setting keeps asking."""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE = """
import sys, json, types, sqlite3
import ext23, requests
from v2 import bloot
vragen = []
def get(url, **k):
    vragen.append(url)
    raise requests.ConnectionError("test")
requests.get = get
c = sqlite3.connect(":memory:"); c.row_factory = sqlite3.Row
c.execute("CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT)")
meta = {}
ext23.C = types.SimpleNamespace(getmeta=lambda c, k: meta.get(k), setmeta=lambda c, k, v: meta.update({k: v}))
ext23.wan_ips = lambda: ["203.0.113.7"]
bloot.kern.mget = lambda c, k: None
bloot.kern.mset = lambda c, k, v: None
ext23.shodan(force=True, c=c)
bloot.shodan(c, "203.0.113.7")
print(json.dumps(vragen))
"""


@pytest.mark.parametrize("waarde,aantal", [(None, 2), ("1", 2), ("0", 0)])
def test_switch_covers_both_checks(tmp_path, waarde, aantal):
    env = {k: v for k, v in os.environ.items() if k != "INZ_SHODAN"} | {"AIV_DATA": str(tmp_path), "AIV_ENV": "/nonexistent"}
    if waarde is not None:
        env["INZ_SHODAN"] = waarde
    r = subprocess.run([sys.executable, "-c", CODE], cwd=os.path.join(ROOT, "aiverslag"), env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-800:]
    assert len(json.loads(r.stdout.splitlines()[-1])) == aantal


def test_new_installation_starts_with_shodan_off():
    regels = open(os.path.join(ROOT, "systeem", "aiverslag.env.example"), encoding="utf-8").read().splitlines()
    assert "INZ_SHODAN=0" in regels
