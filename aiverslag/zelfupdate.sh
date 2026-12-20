#!/bin/bash
# zelfupdate.sh — ext64: zelf bijwerken zonder ClusterForge. Gestart door aiverslag-update.service (root) zodra de webinterface
# (ℹ️ Over & updates › Bijwerken) een aanvraag schreef in $AIV_DATA/update/aanvraag.json. Downloadt aiverslag_install.sh en
# aiverslag_install.sh.sha256 van de GitHub-vrijgave, controleert de sha256 en voert de installer uit (die maakt zelf een back-up en
# zet bij een fout alles terug). De voortgang staat in update/status.json; het logboek in backups/zelfupdate-<tijd>.log, en een
# leesbare kopie in /var/log/aiverslag/zelfupdate.log die de webinterface live toont (⚙️ Systeem › 🔄 Updates; ext66). Bewust
# niet in update/: die map is van de dienstgebruiker, en root mag daar niets openen dat een symlink kan zijn.
# Self-update without ClusterForge: started by aiverslag-update.service when the web UI requests it.
set -u
set -o pipefail
umask 022
D=${AIV_DIR:-/opt/aiverslag}
DATA=${AIV_DATA:-$D}
X=""; [ -f /etc/aiverslag.env ] && X=$(sed -n 's/^AIV_DATA=//p' /etc/aiverslag.env | tail -1 | tr -d "\"'")
[ -n "$X" ] && DATA=$X
U="$DATA/update"
AANVRAAG="$U/aanvraag.json"
PY=$D/venv/bin/python
TS=$(date +%Y%m%d%H%M%S)
LOG="$D/backups/zelfupdate-$TS.log"
LIVEMAP=/var/log/aiverslag
LIVE="$LIVEMAP/zelfupdate.log"
mkdir -p "$U" "$D/backups"
# alles wat naar het logboek gaat, ook naar de live kopie (die de webdienst mag lezen; backups/ is 700)
logt() { tee -a "$LIVE" >> "$LOG"; }

status() {   # $1 = bezig|klaar|fout, $2 = tekst
  "$PY" - "$U/status.json" "$1" "$2" "$LOG" <<'PY'
import json, os, sys, time
p, st, tekst, log = sys.argv[1:5]
d = {"ts": int(time.time()), "bezig": st == "bezig", "stand": st, "tekst": tekst[:300], "log": log}
# root schrijft in een map van de dienstgebruiker: nooit een symlink volgen (O_EXCL|O_NOFOLLOW), rename volgt er ook geen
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

[ -L "$U" ] && { echo "zelfupdate: $U is een symlink, geweigerd" >&2; exit 1; }
[ -s "$AANVRAAG" ] && [ ! -L "$AANVRAAG" ] || exit 0
if [ -f /etc/aiverslag.clusterforge ] || grep -qiE '^AIV_BEHEERD_DOOR=.?clusterforge' /etc/aiverslag.env 2>/dev/null; then
  status fout "beheerd door ClusterForge: bijwerken via ClusterForge"; rm -f "$AANVRAAG"; exit 1
fi
read -r VERSIE REPO < <("$PY" -c 'import json,re,sys; a=json.load(open(sys.argv[1])); v=str(a["versie"]); r=str(a["repo"])
assert re.fullmatch(r"\d+\.\d+\.\d+", v) and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", r); print(v, r)' "$AANVRAAG" 2>/dev/null) \
  || { status fout "ongeldige aanvraag"; rm -f "$AANVRAAG"; exit 1; }
rm -f "$AANVRAAG"
# De repo komt NIET uit de aanvraag (die schrijft de dienstgebruiker): alleen uit /etc/aiverslag.env (root) of de standaard.
# Anders kan wie de webdienst overneemt een eigen "installer" als root laten draaien.
VAST=jbogaert-labs/aiverslag
[ -f /etc/aiverslag.env ] && { R=$(sed -n 's/^AIV_UPDATE_REPO=//p' /etc/aiverslag.env | tail -1 | tr -d "\"' "); [ -n "$R" ] && VAST=${R%/}; }
if [ "$REPO" != "$VAST" ]; then status fout "aanvraag voor $REPO, ingesteld is $VAST: geweigerd"; exit 1; fi
# alleen een echte map van root (geen symlink, geen map van de dienstgebruiker), en het oude bestand eerst weg
mkdir -p "$LIVEMAP" && [ ! -L "$LIVEMAP" ] && [ "$(stat -c %u "$LIVEMAP")" = 0 ] && chmod 755 "$LIVEMAP" \
  && rm -f "$LIVE" && (set -C; : > "$LIVE") && chmod 644 "$LIVE" || LIVE=/dev/null
status bezig "downloaden v$VERSIE"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
BASIS="https://github.com/$REPO/releases/download/v$VERSIE"
{
  echo "zelfupdate $TS: v$VERSIE uit $REPO"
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
