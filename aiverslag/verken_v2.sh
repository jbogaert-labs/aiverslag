#!/bin/bash
# verken_v2.sh – verzamelt (alleen-lezen) wat nodig is om ext37+ te bouwen.
# Wijzigt niets. Uitvoer: /root/verken_v2.txt  (geheimen worden gemaskeerd)
set -u
D=/opt/aiverslag
DB=$D/verslag2.db
OUT=/root/verken_v2.txt
exec > "$OUT" 2>&1

echo "=== datum/versies ==="
date; uname -r; python3 --version; sqlite3 --version 2>/dev/null || echo "sqlite3-cli ontbreekt"
"$D/venv/bin/python" -c "import fastapi,sys;print('fastapi',fastapi.__version__)" 2>/dev/null
"$D/venv/bin/pip" list 2>/dev/null | grep -iE "fastapi|uvicorn|httpx|requests|geoip|maxmind|pywebpush" 

echo; echo "=== /etc/aiverslag.env (alleen namen, waarden gemaskeerd) ==="
sed -E 's/^([A-Za-z_][A-Za-z0-9_]*)=.*/\1=***/' /etc/aiverslag.env 2>/dev/null | grep -v '^#'

echo; echo "=== databank: tabellen, kolommen, aantal rijen ==="
"$D/venv/bin/python" - "$DB" <<'PY'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
for (n, sql) in c.execute("select name, sql from sqlite_master where type in ('table','view') order by name"):
    try: cnt = c.execute(f'select count(*) from "{n}"').fetchone()[0]
    except Exception as e: cnt = f"? {e}"
    print(f"\n--- {n} ({cnt} rijen)")
    print(sql)
    for (iname, isql) in c.execute("select name, sql from sqlite_master where type='index' and tbl_name=?", (n,)):
        if isql: print("  idx:", isql)
    try:
        r = c.execute(f'select * from "{n}" order by rowid desc limit 1').fetchone()
        if r: print("  laatste rij:", tuple((str(v)[:80] if v is not None else None) for v in r))
    except Exception: pass
PY

echo; echo "=== hoe extensies inhaken: collect.py ==="
grep -nE "^(import|from) |ext[0-9]+|def (main|run|collect)|^[a-zA-Z_]+ *= *\[" $D/collect.py | head -150

echo; echo "=== app.py: app-object, routers, routes, statische bestanden ==="
grep -nE "FastAPI\(|include_router|APIRouter|mount\(|@app\.|ext[0-9]+|StaticFiles|def _auth|Depends" $D/app.py | head -150

echo; echo "=== ext34.py en ext35.py: kop + publieke functies ==="
for f in ext34.py ext35.py; do echo "--- $f"; head -40 $D/$f; grep -nE "^def |^class |router|@" $D/$f | head -60; done

echo; echo "=== ext34_install.sh / ext35_install.sh / ext36_install.sh: patchstappen ==="
for f in ext34_install.sh ext35_install.sh ext36_install.sh; do echo "--- $f"; grep -nE "python3? - |sed -i|cat >|cp |systemctl|grep -q|PATCH|marker|# ---" $D/$f | head -60; done
echo "--- ext36_install.sh volledig"; cat $D/ext36_install.sh

echo; echo "=== static/index.html: tabs/menu ==="
ls -la $D/static
grep -noE "data-tab=\"[^\"]+\"|id=\"tab-[^\"]+\"|showTab\([^)]*\)|function [a-zA-Z_]+\(" $D/static/index.html | head -120
wc -c $D/static/index.html

echo; echo "=== diensten/timers ==="
systemctl list-timers --all 2>/dev/null | grep -i aiverslag
systemctl cat aiverslag-run.service 2>/dev/null | grep -E "ExecStart|Environment"
journalctl -u aiverslag-run.service --since -2h --no-pager 2>/dev/null | grep -E "fasetijden|optimalisatie|poortwachter|Traceback" | tail -8

echo; echo "=== GeoIP aanwezig? ==="
ls /usr/share/GeoIP /var/lib/GeoIP $D/feeds 2>/dev/null
echo "KLAAR"
