#!/bin/bash
# zelfupdate.sh — ext64: zelf bijwerken zonder ClusterForge. Gestart door aiverslag-update.service (root) zodra de webinterface
# (ℹ️ Over & updates › Bijwerken) een aanvraag schreef in $AIV_DATA/update/aanvraag.json. Downloadt aiverslag_install.sh en
# aiverslag_install.sh.sha256 van de GitHub-vrijgave, controleert de sha256 en voert de installer uit (die maakt zelf een back-up en
# zet bij een fout alles terug). Het logboek staat in backups/zelfupdate-<tijd>.log; de voortgang (zelfupdate-status.json) en een
# leesbare kopie van het logboek (zelfupdate.log, root:<dienstgroep> 640) in /var/log/aiverslag, die de webinterface live toont
# (⚙️ Systeem › 🔄 Updates; ext66).
# 1.8.4 (AV-01, AV-07): root opent, maakt of wist NIETS op naam in update/ (die map is van de dienstgebruiker): de aanvraag wordt één
# keer gelezen en gewist via een descriptor van de map (O_NOFOLLOW, alleen een gewoon bestand), en de status staat in een map van
# root. Alleen een versie die NIEUWER is dan de geïnstalleerde (RELEASE in de code van root) wordt geïnstalleerd.
# Self-update without ClusterForge: started by aiverslag-update.service when the web UI requests it.
set -u
set -o pipefail
umask 022
D=${AIV_DIR:-/opt/aiverslag}
DATA=${AIV_DATA:-$D}
X=""; [ -f /etc/aiverslag.env ] && X=$(sed -n 's/^AIV_DATA=//p' /etc/aiverslag.env | tail -1 | tr -d "\"'")
[ -n "$X" ] && DATA=$X
U="$DATA/update"
PY=$D/venv/bin/python
TS=$(date +%Y%m%d%H%M%S)
LOG="$D/backups/zelfupdate-$TS.log"
LIVEMAP=${AIV_STATUS_DIR:-/var/log/aiverslag}
LIVE="$LIVEMAP/zelfupdate.log"
STATUS="$LIVEMAP/zelfupdate-status.json"

# alleen echte mappen van root (geen symlink, geen map van de dienstgebruiker; id -u = 0 onder systemd)
rootmap() { mkdir -p "$1" && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = "$(id -u)" ] && chmod "$2" "$1"; }
rootmap "$LIVEMAP" 755 || { echo "zelfupdate: $LIVEMAP is geen map van root, geweigerd" >&2; exit 1; }
rootmap "$D/backups" 700 || { echo "zelfupdate: $D/backups is geen map van root, geweigerd" >&2; exit 1; }
# alles wat naar het logboek gaat, ook naar de live kopie
logt() { tee -a "$LIVE" >> "$LOG"; }

status() {   # $1 = bezig|klaar|fout, $2 = tekst
  "$PY" - "$STATUS" "$1" "$2" "$LOG" <<'PY'
import json, os, sys, time
p, st, tekst, log = sys.argv[1:5]
d = {"ts": int(time.time()), "bezig": st == "bezig", "stand": st, "tekst": tekst[:300], "log": log}
tmp = p + ".tmp"
try:
    os.unlink(tmp)
except FileNotFoundError:
    pass
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
with os.fdopen(fd, "w") as f:
    f.write(json.dumps(d, ensure_ascii=False))
os.replace(tmp, p)
PY
}

# De aanvraag één keer lezen en meteen wissen, via een descriptor van de map: geen symlink, geen named pipe, max. 4 KB.
# Uitvoer: "versie repo"; exit 3 = geen aanvraag, 2 = ongeldig.
AANVRAAG=$("$PY" -I - "$U" <<'PY'
import json, os, re, stat, sys
try:
    d = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
except OSError:
    sys.exit(3)
try:
    try:
        fd = os.open("aanvraag.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=d)
    except FileNotFoundError:
        sys.exit(3)
    except OSError:
        sys.exit(2)
    try:
        st = os.fstat(fd)
        ruw = os.read(fd, 4097) if stat.S_ISREG(st.st_mode) else b""
    finally:
        os.close(fd)
        try:
            os.unlink("aanvraag.json", dir_fd=d)
        except OSError:
            pass
    try:
        a = json.loads(ruw.decode("utf-8")) if 0 < len(ruw) <= 4096 else {}
        v, r = str(a["versie"]), str(a["repo"])
    except (ValueError, KeyError, TypeError):
        sys.exit(2)
    if not (re.fullmatch(r"\d+\.\d+\.\d+", v) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", r)):
        sys.exit(2)
    print(v, r)
finally:
    os.close(d)
PY
)
RC=$?
[ "$RC" = 3 ] && exit 0
[ "$RC" = 0 ] || { status fout "ongeldige aanvraag"; exit 1; }
read -r VERSIE REPO <<< "$AANVRAAG"
if [ -f /etc/aiverslag.clusterforge ] || grep -qiE '^AIV_BEHEERD_DOOR=.?clusterforge' /etc/aiverslag.env 2>/dev/null; then
  status fout "beheerd door ClusterForge: bijwerken via ClusterForge"; exit 1
fi
# De repo komt NIET uit de aanvraag (die schrijft de dienstgebruiker): alleen uit /etc/aiverslag.env (root) of de standaard.
# Anders kan wie de webdienst overneemt een eigen "installer" als root laten draaien.
VAST=jbogaert-labs/aiverslag
[ -f /etc/aiverslag.env ] && { R=$(sed -n 's/^AIV_UPDATE_REPO=//p' /etc/aiverslag.env | tail -1 | tr -d "\"' "); [ -n "$R" ] && VAST=${R%/}; }
if [ "$REPO" != "$VAST" ]; then status fout "aanvraag voor $REPO, ingesteld is $VAST: geweigerd"; exit 1; fi
# AV-07: alleen vooruit. De geïnstalleerde versie komt uit de code van root, niet uit de aanvraag. Terug kan alleen met de hand
# (de installer met --terug of --forceer).
NU=$(sed -n 's/^RELEASE = "\([0-9][0-9.]*\)".*/\1/p' "$D/kern/over.py" 2>/dev/null | head -1)
if [ -z "$NU" ] || ! "$PY" -I -c 'import sys; t=lambda s: tuple(int(x) for x in s.split(".")); sys.exit(0 if t(sys.argv[1]) > t(sys.argv[2]) else 1)' "$VERSIE" "$NU"; then
  status fout "v$VERSIE is niet nieuwer dan de geïnstalleerde versie ${NU:-?}: geweigerd"; exit 1
fi
# de live kopie: het oude bestand eerst weg, nieuw aangemaakt (set -C), leesbaar voor root en de groep van de dienst (AV-15)
GROEP=$(stat -c %G "$DATA" 2>/dev/null)
rm -f "$LIVE" && (set -C; : > "$LIVE") && chmod 640 "$LIVE" && { [ -z "$GROEP" ] || [ "$GROEP" = root ] || chgrp "$GROEP" "$LIVE"; } || LIVE=/dev/null
status bezig "downloaden v$VERSIE"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
BASIS="https://github.com/$REPO/releases/download/v$VERSIE"
{
  echo "zelfupdate $TS: v$VERSIE uit $REPO (geïnstalleerd: $NU)"
  echo "downloaden: $BASIS/aiverslag_install.sh"
  curl -fsSL --proto '=https' --max-time 300 -o "$W/aiverslag_install.sh" "$BASIS/aiverslag_install.sh" \
    && curl -fsSL --proto '=https' --max-time 60 -o "$W/aiverslag_install.sh.sha256" "$BASIS/aiverslag_install.sh.sha256"
} 2>&1 | logt || { status fout "download mislukt (zie logboek)"; exit 1; }
VERWACHT=$(grep -oE '^[0-9a-f]{64}' "$W/aiverslag_install.sh.sha256" | head -1)
ECHT=$(sha256sum "$W/aiverslag_install.sh" | cut -d' ' -f1)
if [ -z "$VERWACHT" ] || [ "$VERWACHT" != "$ECHT" ]; then
  echo "sha256 klopt niet: verwacht $VERWACHT, kreeg $ECHT" | logt; status fout "sha256 klopt niet: niets gewijzigd"; exit 1
fi
echo "sha256 klopt: $ECHT" | logt
status bezig "installeren v$VERSIE"
cp "$W/aiverslag_install.sh" "$D/backups/aiverslag_install-v$VERSIE.sh"
# de installer koppelt zich los (setsid) en wacht zelf op een lopende analyse; AIV_EEN_LOS=1 houdt hem hier zodat de status klopt
if AIV_EEN_LOS=1 bash "$D/backups/aiverslag_install-v$VERSIE.sh" 2>&1 | logt; then
  echo "klaar: bijgewerkt naar v$VERSIE" | logt
  status klaar "bijgewerkt naar v$VERSIE"
else
  echo "MISLUKT: de installer zette alles terug" | logt
  status fout "installer faalde (alles teruggezet; zie logboek)"; exit 1
fi
