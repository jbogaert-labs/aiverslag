#!/bin/bash
# aiverslag_install.sh — LabSentry @@RELEASE@@ (Inzicht @@VERSIE@@), built from commit @@COMMIT@@. Licence: AGPL-3.0-or-later.
# One installer for a NEW server and for UPDATING an existing one (version 64.0 or newer). It contains the complete application
# (a tar.gz inside this script, checked with sha256) and nothing else: no older code, no addresses of anyone's network.
#
#   sudo bash aiverslag_install.sh               install (new server) or update (existing installation)
#   sudo bash aiverslag_install.sh --stand       show what would happen; changes nothing
#   sudo bash aiverslag_install.sh --controle    check /etc/aiverslag.env against the settings of this version; changes nothing
#   sudo bash aiverslag_install.sh --terug       undo the last update made with this installer (safe to repeat)
#   sudo bash aiverslag_install.sh --forceer     update even if files of the application were changed locally (they stay in the backup)
#   sudo bash aiverslag_install.sh --snel        update without the slow tests (one 10-minute task and one worker turn)
#   sudo bash aiverslag_install.sh --uninstall   remove LabSentry and all its data (shows the list and asks first; --yes skips the question,
#                                                --keep-data keeps the data, the backups, the settings and the certificates)
#
# New server (Debian 12/13 or Ubuntu 24.04, root): installs python3, venv, nginx and openssl with apt, the code in /opt/aiverslag,
# a service user 'aiverslag', data in /var/lib/aiverslag, /etc/aiverslag.env from the example, the systemd units (hardened),
# HTTPS with a local CA (https_setup.sh) and starts everything. Options as environment variables:
#   AIV_OLLAMA=1        also install Ollama (https://ollama.com/install.sh) and pull MODEL from the env file
#   AIV_NGINX=0         no nginx/HTTPS (the web service listens on 127.0.0.1:8088 only)
#   AIV_HOST=name      (or --host=name) the DNS name you will open it with: added to WEB_HOSTS and to the HTTPS certificate
#   AIV_LOGIN=1         update: also create a web login when there is none
#   AIV_LOGIN=0         no web login on a new install (default: user admin with a random password in /root/aiverslag-login.txt)
#   AIV_GEEN_APT=1      do not run apt-get (you installed python3-venv, nginx, openssl, curl, sqlite3 yourself)
# Update: stops the timers and waits for a running analysis, makes a backup in /opt/aiverslag/backups/update-<time>/, replaces the
# code, runs the self-test, the smoke test against the real web service and one 10-minute task, and rolls everything back on any error.
# A hook line of another program in app.py (`import X; X.routes(app, guard)`) is kept. Log: /opt/aiverslag/backups/update-<time>.log
# Payload: @@PAKKET@@
set -u
set -o pipefail
umask 022
export PATH="${PATH:+$PATH:}/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
VERSIE="@@VERSIE@@"
RELEASE="@@RELEASE@@"
D=${AIV_DIR:-/opt/aiverslag}
ENVF=${AIV_ENV:-/etc/aiverslag.env}
SYSD=${AIV_SYSTEMD:-/etc/systemd/system}
DATA_NIEUW=${AIV_DATA_NIEUW:-/var/lib/aiverslag}
GEBR_NIEUW=aiverslag
# ext65: language of the server (notifications, AI texts): English, or Dutch when the system locale is Dutch (AIV_TAAL=nl|en to choose)
case "${AIV_TAAL:-${LC_ALL:-${LANG:-}}}" in nl*|NL*) TAAL_NIEUW=nl ;; *) TAAL_NIEUW=en ;; esac
LOGINF=${AIV_LOGINBESTAND:-/root/aiverslag-login.txt}
SYSTEMCTL=${AIV_SYSTEMCTL:-systemctl}
SYSTEMD_RUN=${AIV_SYSTEMD_RUN_BIN:-systemd-run}
POORT=${AIV_WEBPOORT:-8088}
WACHT_S=${AIV_WACHT_S:-3300}
TAAK_S=${AIV_TAAK_S:-1600}
MANIFEST=.ext-vrijgave-manifest.json
WUNITS="aiverslag-werker.service aiverslag-werker.timer aiverslag-werker-nu.path"
MWUNITS="aiverslag-trap.socket aiverslag-meldwachter.service"
TLSUNITS="aiverslag-tls-backup.service aiverslag-tls-backup.timer"
PY=$D/venv/bin/python
TS=${AIV_UPD_TS:-$(date +%Y%m%d%H%M%S)}
BK=$D/backups/update-$TS
LOGF=$D/backups/update-$TS.log
NAAM=${AIV_UPD_ZELF:-$0}
UNINSTALL=0; JA=0; HOUD=0; STAND=0; CONTROLE=0; TERUG=0; FORCEER=0; SNEL=0
HOSTNAAM=${AIV_HOST:-}
for a in "$@"; do
  case "$a" in
    --host=*) HOSTNAAM=${a#--host=} ;;
    --stand) STAND=1 ;; --controle) CONTROLE=1 ;; --terug) TERUG=1 ;; --forceer) FORCEER=1 ;; --snel) SNEL=1 ;;
    --uninstall) UNINSTALL=1 ;; --keep-data) HOUD=1 ;; --yes) JA=1 ;;
    -h|--help) sed -n '2,/^# Payload/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $a (see: bash $NAAM --help)"; exit 2 ;;
  esac
done
groen() { printf '\033[32m%s\033[0m\n' "$*"; }
geel() { printf '\033[33m%s\033[0m\n' "$*"; }
rood() { printf '\033[31m%s\033[0m\n' "$*"; }
if [ "$(id -u)" != 0 ] && [ -z "${AIV_TEST:-}" ]; then echo "Run as root: sudo bash $NAAM"; exit 1; fi
# a first installation that stopped halfway leaves this mark: the next run continues it instead of treating it as an update
HALF=$D/.installatie-bezig
GEINSTALLEERD=0; [ -f "$D/app.py" ] && [ -f "$D/v2/kern.py" ] && [ ! -e "$HALF" ] && GEINSTALLEERD=1
sc() { "$SYSTEMCTL" "$@" 3>&- 4>&- 9>&-; }
versie() { grep -o 'APPVERSIE = "[^"]*"' "$D/v2/kern.py" 2>/dev/null | cut -d'"' -f2; }
# versions as numbers: 64.0 → 64000, 64.12 → 64012
vnum() { awk -F. '{printf "%d", $1 * 1000 + ($2 == "" ? 0 : $2)}' <<< "${1:-0}"; }

# ------------------------------------------------------------------ uninstall (needs nothing from the payload; safe to repeat)
if [ "$UNINSTALL" = 1 ]; then
  WEG=(); BLIJFT=()
  weg() { local p; for p in "$@"; do { [ -e "$p" ] || [ -L "$p" ]; } && WEG+=("$p"); done; return 0; }
  # a folder of a custom path is only removed when it is clearly ours: its name says so, never / or a top-level folder
  eigen() { case "$1" in *..*|/|/*/|"") return 1 ;; /*/*aiverslag*) return 0 ;; *) return 1 ;; esac; }
  DATA=$(sed -n 's/^AIV_DATA=//p' "$ENVF" 2>/dev/null | tail -1 | tr -d "\"'"); DATA=${DATA:-$DATA_NIEUW}
  UNITS=$( { sc list-unit-files 'aiverslag-*' --no-legend --plain; sc list-units --all 'aiverslag-*' --no-legend --plain; } 2>/dev/null | awk '{print $1}' | sort -u)
  weg "$SYSD"/aiverslag-* "$SYSD"/*.wants/aiverslag-* /var/lib/systemd/timers/stamp-aiverslag-* \
    /etc/nginx/sites-enabled/aiverslag /etc/nginx/sites-available/aiverslag /var/log/aiverslag /root/aiverslag-installer
  if ! eigen "$D"; then BLIJFT+=("$D")
  elif [ "$HOUD" = 1 ] && [ -d "$D/backups" ]; then                # a later install accepts a folder that holds only backups/
    while IFS= read -r p; do WEG+=("$p"); done < <(find "$D" -mindepth 1 -maxdepth 1 ! -name backups); BLIJFT+=("$D/backups")
  else weg "$D"; fi
  if [ "$HOUD" = 1 ]; then BLIJFT+=("$DATA" "$ENVF" /etc/ssl/aiverslag /root/aiverslag-ca.crt)
    if [ -e "$LOGINF" ]; then BLIJFT+=("$LOGINF"); fi
  else
    weg "$ENVF" "$LOGINF" /etc/ssl/aiverslag /root/aiverslag-ca.crt
    if eigen "$DATA"; then weg "$DATA"; elif [ -e "$DATA" ]; then BLIJFT+=("$DATA"); fi
  fi
  USERWEG=0; [ "$HOUD" = 0 ] && id "$GEBR_NIEUW" >/dev/null 2>&1 && USERWEG=1
  if [ "${#WEG[@]}" = 0 ] && [ -z "$UNITS" ] && [ "$USERWEG" = 0 ]; then echo ">>> LabSentry is not installed here: nothing to remove."; exit 0; fi
  echo ">>> Uninstalling LabSentry removes:"
  [ -n "$UNITS" ] && echo "    services and timers: $(wc -w <<< "$UNITS")"
  [ "${#WEG[@]}" -gt 0 ] && printf '%s\n' "${WEG[@]}" | grep -v -e "^$SYSD/" -e "^/var/lib/systemd/timers/" -e "^$D/" | sed 's/^/    /'
  [ "$HOUD" = 1 ] && printf '%s\n' "${WEG[@]}" | grep -q "^$D/" && echo "    $D (everything except backups)"
  [ "$USERWEG" = 1 ] && echo "    user $GEBR_NIEUW"
  [ "${#BLIJFT[@]}" -gt 0 ] && echo "    kept: ${BLIJFT[*]}"
  [ "$HOUD" = 1 ] || geel "    This deletes all data, settings and local backups. It cannot be undone (--keep-data keeps them)."
  if [ "$STAND" = 1 ]; then echo ">>> --stand: nothing was changed."; exit 0; fi
  if [ "$JA" != 1 ]; then
    ANTW=""
    { printf 'Type "yes" to continue: ' > /dev/tty && read -r ANTW < /dev/tty; } 2>/dev/null || { rood ">>> No terminal to ask on: add --yes. Nothing was changed."; exit 1; }
    [ "$ANTW" = yes ] || { echo ">>> Nothing was changed."; exit 1; }
  fi
  if [ -n "$UNITS" ]; then
    echo ">>> Stopping the services (up to two minutes when an analysis is running)"
    # timers, sockets and paths first, so nothing starts a service again
    for u in $(grep -E '\.(timer|path|socket)$' <<< "$UNITS") $(grep -vE '\.(timer|path|socket)$' <<< "$UNITS"); do sc stop "$u" >/dev/null 2>&1; done
    for u in $UNITS; do sc disable "$u" >/dev/null 2>&1; done
  fi
  RC=0
  if [ "${#WEG[@]}" -gt 0 ]; then rm -rf -- "${WEG[@]}" || RC=1; fi
  if [ "$USERWEG" = 1 ]; then userdel "$GEBR_NIEUW" || RC=1; fi
  sc daemon-reload; sc reset-failed 'aiverslag-*' >/dev/null 2>&1
  if sc is-active --quiet nginx 2>/dev/null; then sc reload nginx || RC=1; fi
  [ "$RC" = 0 ] || { rood ">>> Not everything could be removed (see above)."; exit 1; }
  groen ">>> LabSentry is removed."
  echo "    nginx, Python and Ollama are still installed. Also remove the LabSentry CA from the devices where you installed it."
  exit 0
fi

# ------------------------------------------------------------------ detach from the terminal for an update (a lost SSH session stops nothing)
ZELF=$(readlink -f "$0" 2>/dev/null || true)
if [ "$GEINSTALLEERD" = 1 ] && [ "$STAND" = 0 ] && [ "$CONTROLE" = 0 ] && [ -z "${AIV_UPD_LOS:-}" ] && [ -z "${AIV_EEN_LOS:-}" ] \
   && [ -n "$ZELF" ] && [ -f "$ZELF" ] && command -v setsid >/dev/null 2>&1; then
  mkdir -p "$D/backups" && chmod 700 "$D/backups" && : >> "$LOGF" && chmod 600 "$LOGF" || { echo "Cannot create the log $LOGF"; exit 1; }
  LOSD=$(mktemp -d /tmp/aiv-update-los.XXXXXX) && cp "$ZELF" "$LOSD/aiverslag_install.sh" || { echo "Cannot copy the script to /tmp"; exit 1; }
  echo ">>> Log: $LOGF  (runs detached from this terminal: follow again with tail -f $LOGF; Ctrl+C = abort and roll back)"
  AIV_UPD_LOS=1 AIV_UPD_TS=$TS AIV_UPD_ZELF=$ZELF AIV_UPD_LOSD=$LOSD setsid bash "$LOSD/aiverslag_install.sh" "$@" >> "$LOGF" 2>&1 < /dev/null &
  PID=$!
  tail --pid="$PID" -n +1 -f "$LOGF" 2>/dev/null &
  TPID=$!
  trap 'echo; geel ">>> Abort requested: rolling back (please wait)…"; kill -TERM -- "-$PID" 2>/dev/null || kill -TERM "$PID" 2>/dev/null' INT TERM
  trap '' HUP
  while kill -0 "$PID" 2>/dev/null; do wait "$PID" 2>/dev/null; done
  wait "$PID" 2>/dev/null; RC=$?
  wait "$TPID" 2>/dev/null
  exit "$RC"
fi
if [ "$GEINSTALLEERD" = 1 ] && [ -n "${AIV_EEN_LOS:-}" ] && [ -z "${AIV_UPD_LOS:-}" ] && [ "$STAND" = 0 ] && [ "$CONTROLE" = 0 ]; then
  mkdir -p "$D/backups" && chmod 700 "$D/backups"; : >> "$LOGF"; chmod 600 "$LOGF"
  exec > >(tee -a "$LOGF") 2>&1
fi

TMP=$(mktemp -d /tmp/aiv-install.XXXXXX) || { echo "Cannot create a temporary directory in /tmp"; exit 1; }
opruimen() { rm -rf "$TMP"; case "${AIV_UPD_LOSD:-}" in /tmp/aiv-update-los.*) rm -rf "$AIV_UPD_LOSD" ;; esac; }
trap opruimen EXIT
exec 3>&1 4>&2

# ------------------------------------------------------------------ payload
base64 -d > "$TMP/pakket.tgz" <<'B64EOF'
@@PAYLOAD@@
B64EOF
echo "@@SHA256@@  $TMP/pakket.tgz" | sha256sum -c --quiet - || { rood ">>> Payload damaged (incomplete download?): nothing was changed."; exit 1; }
mkdir -p "$TMP/x" && tar xzf "$TMP/pakket.tgz" -C "$TMP/x" || { rood ">>> Unpacking failed: nothing was changed."; exit 1; }
X=$TMP/x
# the helpers always come from the payload (from a neutral directory: 'python -m' puts the current directory first)
HULP() { ( cd "$TMP" && PYTHONPATH="$X/code" exec "${HPY:-$PY}" -m kern.installatie "$@" ); }
ENVCONTROLE() { ( cd "$TMP" && AIV_ENV="$ENVF" AIV_DIR="$D" PYTHONPATH="$X/code" exec "${HPY:-$PY}" -m kern.instellingen --controle --env "$ENVF" "$@" ); }
metenv() { ( cd "$D" && set -a && { [ -f "$ENVF" ] && . "$ENVF"; true; } && set +a && "$@" ); }
json() { "${HPY:-$PY}" -c 'import json, sys; v = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1]); print(eval(sys.argv[2], {"v": v}))' "$@"; }

# BACKUP_KOPIE points at a system folder: the services do not get write access, so say it here and not only in the self-test
kopiemelding() {
  if grep -q '"overgeslagen"' "$TMP/schrijf.json" 2>/dev/null; then
    echo "    NOTE: BACKUP_KOPIE in $ENVF is not a folder the services may write to; backups are not copied there. Choose a folder such as /mnt/nas/labsentry."
  fi
}

# web login: user admin with a random password, in the settings and in a file only root can read
maak_login() {
  local ww
  ww=$("$PY" -c 'import secrets, string; print("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24)))')
  [ "${#ww}" -ge 20 ] || return 1
  ( umask 077; printf 'LabSentry web login\nuser: admin\npassword: %s\nChange it: sudo bash %s/weblogin.sh\n' "$ww" "$D" > "$LOGINF" ) \
    && chmod 600 "$LOGINF" && printf '\n# login for the web interface (installer)\nWEB_USER=admin\nWEB_PASS=%s\n' "$ww" >> "$ENVF"
}
# shellcheck disable=SC2016 # expanded by the inner shell, after the settings are read
heeft_login() { [ "$(metenv bash -c 'echo "${WEB_USER:+u}${WEB_PASS:+p}"' 2>/dev/null)" = up ]; }

if [ "$CONTROLE" = 1 ]; then
  [ -x "$PY" ] || HPY=python3
  echo ">>> Checking $ENVF against the settings of Inzicht $VERSIE (nothing is changed)"
  ENVCONTROLE --alles; exit $?
fi

# ================================================================== NEW SERVER
if [ "$GEINSTALLEERD" = 0 ]; then
  if [ "$TERUG" = 1 ]; then echo ">>> Nothing installed in $D: nothing to roll back."; exit 0; fi
  HERVAT=0; [ -e "$HALF" ] && HERVAT=1
  if [ "$HERVAT" = 0 ] && [ -e "$D" ] && [ -n "$(ls -A "$D" 2>/dev/null | grep -v '^backups$')" ]; then
    rood ">>> $D exists but holds no LabSentry installation (app.py, v2/kern.py). Empty or move it first; nothing was changed."; exit 1
  fi
  IP=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo ">>> New installation of LabSentry $RELEASE (Inzicht $VERSIE) in $D"
  [ "$HERVAT" = 1 ] && echo "    an earlier installation stopped halfway: it is completed now"
  echo "    code $D · data $DATA_NIEUW · settings $ENVF · service user $GEBR_NIEUW · web https://${IP:-<address>}/"
  [ "${AIV_GEEN_APT:-0}" = 1 ] || echo "    apt-get: python3 python3-venv python3-pip nginx openssl curl sqlite3"
  [ -n "$HOSTNAAM" ] && echo "    host name: $HOSTNAAM (WEB_HOSTS and the certificate)"
  [ "${AIV_LOGIN:-1}" != 0 ] && echo "    web login: user admin with a random password in $LOGINF (AIV_LOGIN=0: no login)"
  [ "${AIV_OLLAMA:-0}" = 1 ] && echo "    Ollama: installed via https://ollama.com/install.sh, then the model from MODEL is pulled"
  if [ "$STAND" = 1 ]; then echo ">>> --stand: nothing was changed."; exit 0; fi
  NIEUW_FOUT() { rood ">>> ERROR: $*"; rood "    The installation stopped. What was already done stays (run the installer again after fixing the cause)."; exit 1; }
  # the answers given to install.sh (AIV_ANTWOORDEN = a root-only file with KEY=VALUE lines): straight into the settings file
  ANTWOORDEN() {
    local sleutel waarde
    [ -n "${AIV_ANTWOORDEN:-}" ] && [ -f "$AIV_ANTWOORDEN" ] || return 0
    while IFS='=' read -r sleutel waarde; do
      case "$sleutel" in OPN_URL|OPN_KEY|OPN_SECRET|OLLAMA) ;; *) continue ;; esac
      [ -n "$waarde" ] || continue
      case "$waarde" in *[!A-Za-z0-9:/.,_+=@%~-]*) echo "    $sleutel: unexpected characters, not saved: fill it in yourself in $ENVF"; continue ;; esac
      sed -i "/^$sleutel=/d" "$ENVF" && printf '%s=%s\n' "$sleutel" "$waarde" >> "$ENVF" || return 1
    done < "$AIV_ANTWOORDEN"
  }
  WAARDE() { sed -n "s/^$1=//p" "$ENVF" 2>/dev/null | tail -1 | tr -d "\"'"; }
  INGEVULD() { [ -n "$(WAARDE OPN_URL)" ] && [ -n "$(WAARDE OPN_KEY)" ] && [ -n "$(WAARDE OPN_SECRET)" ]; }
  if [ "${AIV_GEEN_APT:-0}" != 1 ]; then
    command -v apt-get >/dev/null 2>&1 || NIEUW_FOUT "no apt-get: install python3-venv, nginx, openssl, curl and sqlite3 yourself and use AIV_GEEN_APT=1"
    echo ">>> Packages"
    DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv python3-pip \
      nginx openssl curl sqlite3 >/dev/null || NIEUW_FOUT "apt-get install failed"
  fi
  command -v python3 >/dev/null 2>&1 || NIEUW_FOUT "python3 not found"
  echo ">>> Code and virtualenv"
  mkdir -p "$D" && touch "$HALF" && cp -a "$X/code/." "$D/" || NIEUW_FOUT "copying the code to $D failed"
  python3 -m venv "$D/venv" || NIEUW_FOUT "python3 -m venv failed (python3-venv installed?)"
  "$PY" -m pip install -q --disable-pip-version-check -r "$X/extra/requirements.txt" || NIEUW_FOUT "pip install -r requirements.txt failed (internet access to pypi.org?)"
  sha256sum "$X/extra/requirements.txt" | cut -d' ' -f1 > "$D/.requirements.sha256"
  cp "$X/manifest.json" "$D/$MANIFEST"
  echo ">>> Service user and data"
  id "$GEBR_NIEUW" >/dev/null 2>&1 || useradd --system --home-dir "$DATA_NIEUW" --no-create-home --shell /usr/sbin/nologin "$GEBR_NIEUW" \
    || NIEUW_FOUT "creating user $GEBR_NIEUW failed"
  install -d -o "$GEBR_NIEUW" -g "$GEBR_NIEUW" -m 750 "$DATA_NIEUW" || NIEUW_FOUT "creating $DATA_NIEUW failed"
  HOSTGEZET=0
  if [ ! -f "$ENVF" ]; then
    { cat "$X/extra/aiverslag.env.example"; printf '\n# installer\nAIV_DATA=%s\nAIV_TAAL=%s\n' "$DATA_NIEUW" "$TAAL_NIEUW"; } > "$ENVF" || NIEUW_FOUT "writing $ENVF failed"
    ANTWOORDEN || NIEUW_FOUT "writing $ENVF failed"
    if INGEVULD; then echo "    $ENVF created, with your OPNsense address and API key"
    else echo "    $ENVF created from the example: fill in at least OPN_URL, OPN_KEY and OPN_SECRET"; fi
    if [ -n "$HOSTNAAM" ]; then
      case "$HOSTNAAM" in *[!A-Za-z0-9.*-]*) NIEUW_FOUT "invalid host name: $HOSTNAAM" ;; esac
      printf 'WEB_HOSTS=%s\n' "$HOSTNAAM" >> "$ENVF" || NIEUW_FOUT "writing $ENVF failed"
      HOSTGEZET=1
    fi
    if [ "${AIV_LOGIN:-1}" != 0 ]; then                       # first admin: a random password in a root-only file, never "first visitor"
      maak_login || NIEUW_FOUT "creating the web login failed"
      echo "    web login: user admin, password in $LOGINF (root only)"
    fi
  elif ! grep -q '^AIV_DATA=' "$ENVF"; then
    printf '\n# installer\nAIV_DATA=%s\n' "$DATA_NIEUW" >> "$ENVF"
  fi
  if [ "$HERVAT" = 1 ]; then                                  # the settings file may date from the attempt that stopped
    ANTWOORDEN || NIEUW_FOUT "writing $ENVF failed"
    if [ "${AIV_LOGIN:-1}" != 0 ] && ! heeft_login; then maak_login || NIEUW_FOUT "creating the web login failed"; fi
  fi
  if [ -n "$HOSTNAAM" ] && [ "$HERVAT" = 1 ] && [ -z "$(WAARDE WEB_HOSTS)" ]; then
    case "$HOSTNAAM" in *[!A-Za-z0-9.*-]*) NIEUW_FOUT "invalid host name: $HOSTNAAM" ;; esac
    printf 'WEB_HOSTS=%s\n' "$HOSTNAAM" >> "$ENVF" || NIEUW_FOUT "writing $ENVF failed"
  fi
  if [ -n "$HOSTNAAM" ] && [ "$(WAARDE WEB_HOSTS)" = "$HOSTNAAM" ]; then HOSTGEZET=1; fi
  mkdir -p "$D/backups" && chmod 700 "$D/backups"
  # the data paths (DB, FEED_DIR, CFG_BACKUP_DIR, PUSH_KEYFILE, BACKUP_DIR) under $DATA_NIEUW in the env file, folders created
  mkdir -p "$D/backups/nieuw-$TS" && chmod 700 "$D/backups/nieuw-$TS"
  HULP verhuis "$D" "$DATA_NIEUW" "$ENVF" "$D/backups/nieuw-$TS" > "$TMP/verhuis.json" || { cat "$TMP/verhuis.json"; NIEUW_FOUT "setting the data paths failed"; }
  chown -R "$GEBR_NIEUW:$GEBR_NIEUW" "$DATA_NIEUW" && chmod 750 "$DATA_NIEUW" || NIEUW_FOUT "setting the owner of $DATA_NIEUW failed"
  chown "root:$GEBR_NIEUW" "$ENVF" && chmod 640 "$ENVF"
  chown -R root:root "$D" && chmod -R go-w "$D" && chmod 700 "$D/backups"
  echo ">>> systemd units"
  for u in aiverslag-web.service aiverslag-run.service aiverslag-run.timer aiverslag-inzicht.service aiverslag-inzicht.timer; do
    sed -e "s#/opt/aiverslag#$D#g" -e "s#/etc/aiverslag.env#$ENVF#g" -e "s#--port 8088#--port $POORT#" "$X/extra/systemd/$u" > "$SYSD/$u" \
      || NIEUW_FOUT "writing $SYSD/$u failed"
  done
  : > "$TMP/props"
  for prop in NoNewPrivileges=yes PrivateTmp=yes ProtectSystem=strict ProtectHome=yes ProtectKernelTunables=yes ProtectKernelModules=yes \
              ProtectControlGroups=yes RestrictSUIDSGID=yes LockPersonality=yes; do
    if timeout 30 "$SYSTEMD_RUN" --wait --quiet --collect -p "$prop" -p "User=$GEBR_NIEUW" /bin/true >/dev/null 2>&1; then echo "$prop" >> "$TMP/props"; fi
  done
  echo "    hardening: $(wc -l < "$TMP/props") of 9 properties supported here"
  AIV_ENV=$ENVF HULP afscherming "$SYSD" "$GEBR_NIEUW" "$DATA_NIEUW" "$TMP/props" >/dev/null || NIEUW_FOUT "writing the systemd drop-ins failed"
  HULP werker "$SYSD" "$D" "$DATA_NIEUW" "$ENVF" >/dev/null || NIEUW_FOUT "writing the worker units failed"
  HULP meldwachter "$SYSD" "$D" "$DATA_NIEUW" "$ENVF" nee >/dev/null || NIEUW_FOUT "writing the alert watcher units failed"
  HULP update "$SYSD" "$D" "$DATA_NIEUW" >/dev/null || NIEUW_FOUT "writing the self-update units failed"
  HULP tls-backup "$SYSD" "$D" "$DATA_NIEUW" "$ENVF" >/dev/null || NIEUW_FOUT "writing the TLS key backup units failed"
  HULP web-koppen "$SYSD" >/dev/null || NIEUW_FOUT "writing the web service drop-in failed"
  HULP schrijfpaden "$SYSD" "$ENVF" > "$TMP/schrijf.json" || NIEUW_FOUT "writing the backup folder drop-in failed"
  kopiemelding
  "$PY" -m compileall -q "$D" >/dev/null 2>&1
  sc daemon-reload || NIEUW_FOUT "systemctl daemon-reload failed"
  if [ "${AIV_OLLAMA:-0}" = 1 ] && ! command -v ollama >/dev/null 2>&1; then
    echo ">>> Ollama"
    curl -fsSL --proto '=https' https://ollama.com/install.sh | sh || geel "    installing Ollama failed: see https://ollama.com/download"
  fi
  if command -v ollama >/dev/null 2>&1; then
    M=$(WAARDE MODEL)
    [ -n "$M" ] && { echo "    ollama pull $M (can take a while)"; ollama pull "$M" >/dev/null 2>&1 || geel "    ollama pull $M failed: run it yourself"; }
  elif case "$(WAARDE OLLAMA)" in ''|*//127.*|*//localhost*) false ;; esac; then
    echo "    AI model: Ollama at $(WAARDE OLLAMA)"
  else
    geel "    No Ollama on this server: install it (https://ollama.com/download) or set OLLAMA= in $ENVF to another server (for example OLLAMA=http://192.168.1.20:11434)."
  fi
  HTTPSOK=0
  if [ "${AIV_NGINX:-1}" != 0 ]; then
    echo ">>> HTTPS (nginx with a local CA)"
    AIV_TAAL="$TAAL_NIEUW" NAME="${HOSTNAAM#\*.}" bash "$D/https_setup.sh" > "$TMP/https.txt" 2>&1 && HTTPSOK=1 || tail -20 "$TMP/https.txt"
  fi
  echo ">>> Starting"
  sc enable --now aiverslag-web.service aiverslag-run.timer aiverslag-inzicht.timer aiverslag-run-nu.path aiverslag-inzicht-nu.path \
    aiverslag-werker.timer aiverslag-werker-nu.path aiverslag-update.path aiverslag-tls-backup.timer >/dev/null 2>&1 \
    || NIEUW_FOUT "starting the services failed (journalctl -u aiverslag-web)"
  sc start aiverslag-tls-backup.service >/dev/null 2>&1 || geel "    the first copy of the TLS keys failed (journalctl -u aiverslag-tls-backup)"
  sc enable --now aiverslag-meldwachter.service >/dev/null 2>&1 || geel "    the alert watcher did not start (journalctl -u aiverslag-meldwachter)"
  OK=0
  for _ in $(seq 1 60); do
    case "$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$POORT/api/inzicht/ping" 2>/dev/null)" in 200|401) OK=1; break ;; esac
    sleep 2
  done
  [ "$OK" = 1 ] || { journalctl -u aiverslag-web.service -n 30 --no-pager 2>/dev/null | tail -30; NIEUW_FOUT "the web service does not answer on 127.0.0.1:$POORT"; }
  rm -f "$HALF"
  PORT=$(grep -oE 'listen [0-9]+ ssl' /etc/nginx/sites-available/aiverslag 2>/dev/null | head -1 | grep -oE '[0-9]+')
  groen ">>> Done: LabSentry $RELEASE (Inzicht $VERSIE) is running."
  if INGEVULD; then echo "    1. Your OPNsense address and API key are in $ENVF (every setting is explained in the Settings panel)."
  else
    echo "    1. Fill in $ENVF (at least OPN_URL, OPN_KEY, OPN_SECRET; every setting is explained in the Settings panel)"
    echo "       then: systemctl restart aiverslag-web"
  fi
  if [ "$HOSTGEZET" = 1 ]; then echo "       Host name $HOSTNAAM is allowed (WEB_HOSTS)."
  elif [ -n "$HOSTNAAM" ]; then geel "       $ENVF already existed and was not changed: add $HOSTNAAM to WEB_HOSTS yourself, then: systemctl restart aiverslag-web"
  else echo "       Opening it through a DNS name? Add that name to WEB_HOSTS in $ENVF (or install with --host=name)."; fi
  [ -f "$LOGINF" ] && echo "       Login: user admin, password in $LOGINF (cat $LOGINF)."
  if [ "$HTTPSOK" = 1 ]; then
    echo "    2. Open https://${IP:-<address>}$([ -n "$PORT" ] && [ "$PORT" != 443 ] && echo ":$PORT")/ → 🩺 Self-test shows what works and what is still missing."
    echo "       Install https://${IP:-<address>}/aiverslag-ca.crt once on each device to get rid of the browser warning."
  elif [ "${AIV_NGINX:-1}" = 0 ]; then echo "    2. It listens on http://127.0.0.1:$POORT only: point your reverse proxy at it, then open that address → 🩺 Self-test."
  else
    rood "    2. HTTPS was NOT set up (see above), so other devices cannot open LabSentry yet. It only listens on http://127.0.0.1:$POORT."
    rood "       Fix the cause, then run: sudo bash $D/https_setup.sh"
  fi
  echo "    3. Updates: ℹ️ About & updates, or run a newer aiverslag_install.sh. No telemetry; licence AGPL-3.0-or-later."
  exit 0
fi

# ================================================================== UPDATE
[ -n "$HOSTNAAM" ] && geel ">>> --host only applies to a new installation. Add $HOSTNAAM to WEB_HOSTS in $ENVF yourself, then: systemctl restart aiverslag-web"
[ -x "$PY" ] || { rood ">>> Python of the virtualenv not found: $PY"; exit 1; }
GEBR=$(sc show -p User --value aiverslag-web.service 2>/dev/null); GEBR=${GEBR:-root}
GEGEVENS=$(metenv sh -c 'echo "${AIV_DATA:-'"$D"'}"' 2>/dev/null); GEGEVENS=${GEGEVENS:-$D}
alsdienst() {
  if [ "$GEBR" = root ] || ! id "$GEBR" >/dev/null 2>&1; then metenv "$@"; return; fi
  metenv runuser -u "$GEBR" -- env HOME="$GEGEVENS" PYTHONDONTWRITEBYTECODE=1 "$@"
}
bezig() { case "$(sc show -p ActiveState --value "$1" 2>/dev/null)" in active|activating|deactivating|reloading|refreshing) return 0 ;; esac; return 1; }
iets_bezig() {
  bezig aiverslag-run.service && return 0
  bezig aiverslag-inzicht.service && return 0
  bezig aiverslag-werker.service && return 0
  [ -n "$(sc list-units --type=service --no-legend --plain 'aiverslag-v4-*' 2>/dev/null | awk '$3 ~ /^(active|activating|deactivating)$/ {print $1}')" ] && return 0
  return 1
}
wacht_stil() { local max=${1:-0} n=0; while iets_bezig; do [ "$n" -ge "$max" ] && return 1; sleep 1; n=$((n + 1)); done; return 0; }
TIMERS=""; PADEN=""; MWAAN=""; GEWIJZIGD=0; TAAKPID=""
timers_stoppen() {
  local t
  for t in aiverslag-run.timer aiverslag-inzicht.timer aiverslag-werker.timer; do
    if sc is-active --quiet "$t" 2>/dev/null; then case " $TIMERS " in *" $t "*) ;; *) TIMERS="$TIMERS $t" ;; esac; sc stop "$t" >/dev/null 2>&1; fi
  done
}
timers_terug() { local t; for t in $TIMERS; do sc start "$t" >/dev/null 2>&1; done; TIMERS=""; }
paden_uit() {
  local p
  for p in aiverslag-run-nu.path aiverslag-inzicht-nu.path aiverslag-werker-nu.path aiverslag-update.path; do
    if sc is-active --quiet "$p" 2>/dev/null; then case " $PADEN " in *" $p "*) ;; *) PADEN="$PADEN $p" ;; esac; sc stop "$p" >/dev/null 2>&1; fi
  done
}
paden_terug() { local p; for p in $PADEN; do sc start "$p" >/dev/null 2>&1; done; PADEN=""; }
mw_stoppen() {
  local u
  for u in $MWUNITS; do
    if sc is-active --quiet "$u" 2>/dev/null; then case " $MWAAN " in *" $u "*) ;; *) MWAAN="$MWAAN $u" ;; esac; sc stop "$u" >/dev/null 2>&1; fi
  done
}
mw_aan() {   # $1 = units: start in reverse stop order (the socket first)
  local u ok=0
  for u in aiverslag-trap.socket aiverslag-meldwachter.service; do case " $1 " in *" $u "*) sc start "$u" >/dev/null 2>&1 || ok=1 ;; esac; done
  return $ok
}
alles_stil() {
  local u
  paden_uit; timers_stoppen; mw_stoppen
  for u in aiverslag-web.service aiverslag-run.service aiverslag-inzicht.service aiverslag-werker.service 'aiverslag-v4-*.service'; do sc stop "$u" >/dev/null 2>&1; done
  wacht_stil 180
}
compileer() {
  find "$D" -path "$D/venv" -prune -o -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null
  "$PY" -m compileall -q -l "$D" >/dev/null 2>&1
  local m; for m in v2 v3 v4 kern; do [ -d "$D/$m" ] && "$PY" -m compileall -q "$D/$m" >/dev/null 2>&1; done
  return 0
}
code_terug() {   # $1 = backup: the code as before that update (safe to repeat). 0 = done
  local B=$1 rel ok=0
  [ -f "$B/.compleet" ] || { rood ">>> No complete backup in $B: code not restored."; return 1; }
  while IFS= read -r rel; do
    [ -n "$rel" ] && [ -f "$B/code/$rel" ] || continue
    { mkdir -p "$(dirname "$D/$rel")" && cp -a "$B/code/$rel" "$D/$rel.terug" && mv -f "$D/$rel.terug" "$D/$rel"; } || { rood "    restoring $rel failed"; ok=1; }
  done < "$B/bestanden.txt"
  while IFS= read -r rel; do [ -n "$rel" ] && { rm -f "$D/$rel" || ok=1; }; done < "$B/nieuw.txt"
  if [ -f "$B/manifest.json" ]; then cp -a "$B/manifest.json" "$D/$MANIFEST" || ok=1; else rm -f "$D/$MANIFEST"; fi
  if [ -d "$B/venv" ]; then                       # the update replaced Python packages: the virtualenv as it was
    rm -rf "$D/venv.terug" "$D/venv.weg"
    if cp -a --reflink=auto "$B/venv" "$D/venv.terug" && mv "$D/venv" "$D/venv.weg" && mv "$D/venv.terug" "$D/venv"; then
      rm -rf "$D/venv.weg"
      if [ -f "$B/requirements.sha256" ]; then cp "$B/requirements.sha256" "$D/.requirements.sha256" || ok=1; else rm -f "$D/.requirements.sha256"; fi
    else [ -d "$D/venv" ] || mv "$D/venv.weg" "$D/venv"; rood "    restoring the Python packages failed"; ok=1; fi
  fi
  compileer
  return $ok
}
units_terug() {   # $1 = backup: the worker, alert watcher and self-update units as before (units that did not exist: off and gone)
  local B=$1 u ok=0
  [ -f "$B/units.txt" ] || return 0
  for u in $WUNITS $MWUNITS aiverslag-update.path aiverslag-update.service $TLSUNITS; do
    if grep -qx "$u" "$B/units.txt"; then
      cp -a "$B/systemd/$u" "$SYSD/$u.terug" && mv -f "$SYSD/$u.terug" "$SYSD/$u" || ok=1
    elif [ -e "$SYSD/$u" ]; then
      sc disable --now "$u" >/dev/null 2>&1; rm -f "$SYSD/$u" || ok=1
    fi
  done
  sc daemon-reload >/dev/null 2>&1 || ok=1
  return $ok
}
# The databases are not rolled back: that would throw away everything recorded since the update. Older code ignores new tables and columns.
db_melding() {   # $1 = backup
  if [ -n "$(ls -A "$1/databanken" 2>/dev/null)" ]; then echo "    The databases keep their current contents. A copy from before the update is in $1/databanken/."
  else echo "    The databases keep their current contents."; fi
}
alles_terug() {
  local B=$1 ONV=""
  trap '' INT HUP TERM PIPE
  geel ">>> Rolling back from $B"
  [ -n "$TAAKPID" ] && kill "$TAAKPID" 2>/dev/null
  alles_stil || ONV="$ONV; a service did not stop within 3 min"
  code_terug "$B" || ONV="$ONV; code"
  units_terug "$B" || ONV="$ONV; units"
  if [ -f "$B/vreemd.json" ]; then HULP vreemd-zet "$D" "$B/vreemd.json" >/dev/null 2>&1; fi
  sc restart aiverslag-web.service >/dev/null 2>&1 || ONV="$ONV; aiverslag-web does not start"
  paden_terug; timers_terug
  mw_aan "$MWAAN" || ONV="$ONV; the alert watcher does not start"
  MWAAN=""
  if [ -z "$ONV" ]; then touch "$B/.teruggezet"; groen ">>> Rolled back: code, packages and services are as before the update (Inzicht $(versie))."; db_melding "$B"
  else rood ">>> Rollback INCOMPLETE: ${ONV#; }"; rood "    Fix the cause and run 'bash $NAAM --terug' (safe to repeat). The old code is in $B/code/."; fi
}
fout() {
  trap '' INT HUP TERM PIPE
  exec 1>&3 2>&4
  rood ">>> ERROR: $*"
  if [ "$GEWIJZIGD" = 1 ]; then alles_terug "$BK"
  else
    paden_terug; timers_terug; mw_aan "$MWAAN"; MWAAN=""
    [ -d "$BK" ] && { if [ -f "$BK/.compleet" ]; then touch "$BK/.teruggezet"; else rm -rf "$BK"; fi; }
    geel ">>> Nothing was changed in $D yet."
  fi
  rood ">>> Update aborted.$([ -s "$LOGF" ] && echo " Log: $LOGF")"
  exit 1
}

if command -v flock >/dev/null 2>&1 && [ "$STAND" = 0 ]; then
  exec 9>"$D/.update-install.lock" || { echo "Cannot create $D/.update-install.lock"; exit 1; }
  flock -n 9 || { rood "Another update or rollback is running; wait until it is done."; exit 1; }
fi

# ------------------------------------------------------------------ --terug
if [ "$TERUG" = 1 ]; then
  B=$(find "$D/backups" -maxdepth 1 -type d -name 'update-*' 2>/dev/null | sort -r | while IFS= read -r b; do
        [ -f "$b/.compleet" ] && [ ! -f "$b/.teruggezet" ] && { echo "$b"; break; }; done)
  [ -n "$B" ] || { groen ">>> No update of this installer to roll back (Inzicht $(versie))."; exit 0; }
  echo ">>> Back to the state before $(basename "$B") (Inzicht $(cat "$B/versie.txt" 2>/dev/null || echo ?))"
  SNAP=$D/backups/voor-terug-$TS
  mkdir -p "$SNAP/code" && chmod 700 "$SNAP"
  while IFS= read -r rel; do [ -n "$rel" ] && [ -f "$D/$rel" ] && mkdir -p "$(dirname "$SNAP/code/$rel")" && cp -a "$D/$rel" "$SNAP/code/$rel"; done \
    < <(cat "$B/bestanden.txt" "$B/nieuw.txt")
  echo "    current code kept in $SNAP"
  timers_stoppen
  sc stop aiverslag-werker.service >/dev/null 2>&1
  wacht_stil 300 || geel "    an analysis is still running: it is stopped now"
  MWAAN=$(cat "$B/meldwachter_aan.txt" 2>/dev/null)
  GEWIJZIGD=1
  alles_terug "$B"
  [ -f "$B/.teruggezet" ] && exit 0 || exit 1
fi

# ------------------------------------------------------------------ 1. checks
OUD=$(versie)
if [ "$(vnum "$OUD")" -lt 64000 ]; then
  rood ">>> Found Inzicht ${OUD:-?}: this installer updates from Inzicht 64.0 (release 1.0.0) or newer. Nothing was changed."; exit 1
fi
if [ "$(vnum "$OUD")" -gt "$(vnum "$VERSIE")" ] && [ "$FORCEER" = 0 ]; then
  rood ">>> Installed: Inzicht $OUD, this installer: $VERSIE (older). Use --forceer to go back anyway; nothing was changed."; exit 1
fi
# 1.8.4 (AV-07): ook de publieke versie mag niet terug (1.8.1 t.e.m. 1.8.3 delen Inzicht 67.0); terug kan alleen met --forceer of --terug
OUDR=$(sed -n 's/^RELEASE = "\([0-9][0-9.]*\)".*/\1/p' "$D/kern/over.py" 2>/dev/null | head -1)
if [ -n "$OUDR" ] && [ "$FORCEER" = 0 ] && [ "$(printf '%s\n%s\n' "$OUDR" "$RELEASE" | sort -V | tail -1)" != "$RELEASE" ]; then
  rood ">>> Installed: LabSentry $OUDR, this installer: $RELEASE (older). Use --forceer to go back anyway; nothing was changed."; exit 1
fi
echo ">>> LabSentry $RELEASE (Inzicht $VERSIE): update in $D (now: Inzicht $OUD)"
HULP bekend "$X/manifest.json" "$D" > "$TMP/bekend.json" 2>&1 || { cat "$TMP/bekend.json"; rood ">>> Check failed: nothing was changed."; exit 1; }
"$PY" - "$TMP/bekend.json" "$FORCEER" <<'PY' || exit 1
import json, sys
c = json.loads(open(sys.argv[1]).read().strip().splitlines()[-1])
print(f"    {c['totaal']} files: {c['al_nieuw']} already current, {c['vrijgegeven']} from an earlier release, {c['nieuw']} new"
      + (f", {len(c['zonder_geschiedenis'])} without release history" if c["zonder_geschiedenis"] else ""))
if c.get("vreemd"):
    print(f"    app.py: the hook line of another program ({', '.join(c['vreemd'])}) is not a local change and stays")
if c["gewijzigd"]:
    print("\033[33m    Changed locally (never released in this form):\033[0m")
    for f in c["gewijzigd"][:30]:
        print("      - " + f)
    if sys.argv[2] != "1":
        print("\033[31m>>> Stopped: nothing was changed. Keep your changes elsewhere, or update anyway with --forceer (they stay in the backup).\033[0m")
        sys.exit(1)
PY
HULP vreemd "$X/manifest.json" "$D" > "$TMP/vreemd.json" 2> "$TMP/vreemd.err" || { cat "$TMP/vreemd.json" "$TMP/vreemd.err"; rood ">>> Checking app.py failed: nothing was changed."; exit 1; }
"$PY" - "$TMP/vreemd.json" "$TMP/eigen_oud.txt" <<'PY' || exit 1
import json, sys
v = json.load(open(sys.argv[1]))
for x in v.get("vreemd") or []:
    print(f"    {x['bestand']} belongs to another program: it stays; '{x['regel']}' goes back at the end of app.py")
with open(sys.argv[2], "w") as f:
    f.write("".join(x["bestand"] + "\n" for x in (v.get("eigen_oud") or []) + (v.get("eigen_gewijzigd") or [])))
if v.get("geblokkeerd"):
    print("\033[31m>>> Stopped: this update would overwrite a file that another program put here and loads via app.py:\033[0m")
    for x in v["geblokkeerd"]:
        print(f"\033[31m      - {x['bestand']} (loaded by '{x['regel']}')\033[0m")
    sys.exit(1)
PY
echo ">>> Checking $ENVF"
ENVCONTROLE > "$TMP/env.txt" 2>&1
sed 's/^/  /' "$TMP/env.txt" | head -30
LC_ALL=C sort -u "$X/bestanden.txt" > "$TMP/pakket.txt"
( cd "$D" && [ -d static/v2 ] && find static/v2 -type f ! -name '*.terug' ) 2>/dev/null | LC_ALL=C sort -u > "$TMP/v2-nu.txt"
LC_ALL=C comm -23 "$TMP/v2-nu.txt" "$TMP/pakket.txt" > "$TMP/weg.txt"
cat "$TMP/eigen_oud.txt" >> "$TMP/weg.txt"
REQ_OUD=$(cat "$D/.requirements.sha256" 2>/dev/null); REQ_NIEUW=$(sha256sum "$X/extra/requirements.txt" | cut -d' ' -f1)
echo "    $(wc -l < "$TMP/pakket.txt") files to place, $(wc -l < "$TMP/weg.txt") old GUI files to remove$([ "$REQ_OUD" != "$REQ_NIEUW" ] && echo ", Python packages checked (pip)")"
if [ "$STAND" = 1 ]; then echo ">>> --stand: nothing was changed."; exit 0; fi

# ------------------------------------------------------------------ 2. quiet: timers, alert watcher, running analysis
trap 'timers_terug; paden_terug; mw_aan "$MWAAN"; rood ">>> Interrupted: nothing was changed."; exit 1' INT HUP TERM
timers_stoppen
sc stop aiverslag-werker.service >/dev/null 2>&1
if ! wacht_stil 2; then
  geel ">>> An analysis or task is running; waiting (at most $((WACHT_S / 60)) min)…"
  wacht_stil "$WACHT_S" || { timers_terug; rood ">>> Stopped: the analysis is still running. Try again later; nothing was changed."; exit 1; }
fi
mw_stoppen                                        # only now: alerts and SNMP traps keep coming in while we wait
WERKDB=$(metenv sh -c 'echo "${WERK_DB:-'"$GEGEVENS"'/werk.db}"' 2>/dev/null)
alsdienst "$PY" - meldwachter-uit "${WERKDB:-$GEGEVENS/werk.db}" < "$X/code/kern/installatie.py" >/dev/null 2>&1 || true
trap 'fout "interrupted (Ctrl+C or stop signal)"' INT HUP TERM

# ------------------------------------------------------------------ 3. backup
db_kopie() {   # a consistent copy of the databases, also while the web service writes; 0 = done, 3 = not enough disk space
  mkdir -p "$BK/databanken" && chmod 700 "$BK/databanken" || return 1
  "$PY" -I - "$BK/databanken" "$(metenv sh -c 'echo "${DB:-}"' 2>/dev/null)" "$WERKDB" "$GEGEVENS" <<'PY'
import os, shutil, sqlite3, sys, urllib.parse
doel, db, werk, data = sys.argv[1:5]
paden = {"verslag2.db": db or os.path.join(data, "verslag2.db"), "inzicht.db": os.path.join(data, "inzicht.db"),
         "intel.db": os.path.join(data, "intel.db"), "werk.db": werk or os.path.join(data, "werk.db")}
paden = {n: p for n, p in paden.items() if os.path.isfile(p)}
nodig = sum(os.path.getsize(p + s) for p in paden.values() for s in ("", "-wal") if os.path.exists(p + s))
if shutil.disk_usage(doel).free < nodig * 1.1 + 500e6:
    sys.exit(3)
for n, p in paden.items():
    s = sqlite3.connect("file:" + urllib.parse.quote(p) + "?mode=ro", uri=True, timeout=60)
    d = sqlite3.connect(os.path.join(doel, n))
    s.backup(d)
    d.close()
    s.close()
PY
}
maak_backup() {
  local rel u
  mkdir -p "$BK/code" "$BK/systemd" && chmod 700 "$BK" || return 1
  : > "$BK/bestanden.txt"; : > "$BK/nieuw.txt"; : > "$BK/units.txt"
  while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    echo "$rel" >> "$BK/bestanden.txt"
    if [ -f "$D/$rel" ]; then
      mkdir -p "$(dirname "$BK/code/$rel")" && cp -a "$D/$rel" "$BK/code/$rel" && cmp -s "$D/$rel" "$BK/code/$rel" || return 1
    else
      echo "$rel" >> "$BK/nieuw.txt"
    fi
  done < <(cat "$TMP/pakket.txt" "$TMP/weg.txt")
  if [ -f "$D/$MANIFEST" ]; then cp -a "$D/$MANIFEST" "$BK/manifest.json" || return 1; fi
  for u in $WUNITS $MWUNITS aiverslag-update.path aiverslag-update.service $TLSUNITS; do
    if [ -f "$SYSD/$u" ]; then cp -a "$SYSD/$u" "$BK/systemd/$u" && echo "$u" >> "$BK/units.txt" || return 1; fi
  done
  if [ "$REQ_OUD" != "$REQ_NIEUW" ]; then
    cp -a --reflink=auto "$D/venv" "$BK/venv" || return 1
    if [ -f "$D/.requirements.sha256" ]; then cp "$D/.requirements.sha256" "$BK/requirements.sha256" || return 1; fi
  fi
  cp "$TMP/vreemd.json" "$BK/vreemd.json" && echo "$OUD" > "$BK/versie.txt" && echo "$MWAAN" > "$BK/meldwachter_aan.txt" || return 1
  touch "$BK/.compleet"
}
maak_backup || { rm -rf "$BK"; timers_terug; mw_aan "$MWAAN"; rood ">>> Backup failed (disk full?): nothing was changed."; exit 1; }
echo ">>> Backup: $BK"
db_kopie 2> "$TMP/db.err"; case $? in
  0) echo "    databases copied to $BK/databanken/" ;;
  3) rm -rf "$BK/databanken"; geel "    Not enough disk space for a copy of the databases: the update continues without one." ;;
  *) sed 's/^/    /' "$TMP/db.err" | tail -3; rm -rf "$BK"; timers_terug; mw_aan "$MWAAN"; rood ">>> Copying the databases failed: nothing was changed."; exit 1 ;;
esac

# ------------------------------------------------------------------ 4. replace the code
GEWIJZIGD=1
sc stop aiverslag-web.service >/dev/null 2>&1
paden_uit
wacht_stil "$WACHT_S" || fout "an analysis is still running: the update cannot continue safely"
if [ -f "$ENVF" ]; then HULP env-ext64 "$ENVF" "$D" > "$TMP/env64.json" 2>&1 || true; fi
while IFS= read -r rel; do
  [ -n "$rel" ] || continue
  mkdir -p "$(dirname "$D/$rel")" && cp "$X/code/$rel" "$D/$rel.nieuw" && mv -f "$D/$rel.nieuw" "$D/$rel" || fout "placing $rel failed"
done < "$TMP/pakket.txt"
while IFS= read -r rel; do [ -n "$rel" ] && { rm -f "$D/$rel" || fout "removing $rel failed"; }; done < "$TMP/weg.txt"
HULP vreemd-zet "$D" "$TMP/vreemd.json" > "$TMP/vreemd-zet.json" 2>&1 || { cat "$TMP/vreemd-zet.json"; fout "restoring the hook lines of other programs in app.py failed"; }
cp "$X/manifest.json" "$D/$MANIFEST.nieuw" && mv -f "$D/$MANIFEST.nieuw" "$D/$MANIFEST" || fout "writing $D/$MANIFEST failed"
if [ "$REQ_OUD" != "$REQ_NIEUW" ]; then
  "$PY" -m pip install -q --disable-pip-version-check -r "$X/extra/requirements.txt" > "$TMP/pip.txt" 2>&1 || { tail -15 "$TMP/pip.txt"; fout "pip install -r requirements.txt failed"; }
  echo "$REQ_NIEUW" > "$D/.requirements.sha256"
fi
compileer
echo "    code replaced ($(wc -l < "$TMP/pakket.txt") files)"
HULP werker "$SYSD" "$D" "$GEGEVENS" "$ENVF" > "$TMP/werker.json" 2>&1 || { cat "$TMP/werker.json"; fout "writing the worker units failed"; }
TRAP=nee; case " $MWAAN " in *" aiverslag-trap.socket "*) TRAP=ja ;; esac
[ -f "$SYSD/aiverslag-trap.socket" ] && sc is-enabled --quiet aiverslag-trap.socket 2>/dev/null && TRAP=ja
HULP meldwachter "$SYSD" "$D" "$GEGEVENS" "$ENVF" "$TRAP" > "$TMP/mw.json" 2>&1 || { cat "$TMP/mw.json"; fout "writing the alert watcher units failed"; }
HULP update "$SYSD" "$D" "$GEGEVENS" > "$TMP/upd.json" 2>&1 || { cat "$TMP/upd.json"; fout "writing the self-update units failed"; }
HULP tls-backup "$SYSD" "$D" "$GEGEVENS" "$ENVF" > "$TMP/tls.json" 2>&1 || { cat "$TMP/tls.json"; fout "writing the TLS key backup units failed"; }
HULP web-koppen "$SYSD" > "$TMP/webk.json" 2>&1 || { cat "$TMP/webk.json"; fout "writing the web service drop-in failed"; }
HULP schrijfpaden "$SYSD" "$ENVF" > "$TMP/schrijf.json" 2>&1 || { cat "$TMP/schrijf.json"; fout "writing the backup folder drop-in failed"; }
kopiemelding
# the old name in the description of three services (only that line, and only when it was never changed)
sed -i -e 's/^Description=AI verslag webapp$/Description=LabSentry: webinterface/' -e 's/^Description=AI verslag uurlijkse analyse$/Description=LabSentry: analyse van elk uur/' \
  -e 's/^Description=Elk uur AI verslag$/Description=LabSentry: elk uur een analyse/' "$SYSD/aiverslag-web.service" "$SYSD/aiverslag-run.service" "$SYSD/aiverslag-run.timer" 2>/dev/null || true
sc daemon-reload >/dev/null 2>&1 || fout "systemctl daemon-reload failed"

# ------------------------------------------------------------------ 5. tests
echo ">>> Tests"
alsdienst timeout --foreground 300 "$PY" -m v2.taak --test --offline > "$TMP/zelftest.json" 2> "$TMP/zelftest.err" || { tail -20 "$TMP/zelftest.err"; fout "self-test failed"; }
"$PY" - "$TMP/zelftest.json" "$VERSIE" <<'PY' || fout "self-test: parts do not load"
import json, sys
t = json.load(open(sys.argv[1]))
if t.get("versie") != sys.argv[2]:
    sys.exit(f"    version {t.get('versie')} instead of {sys.argv[2]}")
for naam in ("v3", "v4"):
    x = t.get(naam) or {}
    if not x.get("ok"):
        sys.exit(f"    {naam} self-test: {x.get('fout') or x.get('ontbreekt') or 'not loaded'}")
print(f"    self-test: ok — Inzicht {t['versie']}")
PY
UIT=$(alsdienst timeout --foreground 180 "$PY" -c "
import os, sys, app
r = {getattr(x, 'path', '') for x in app.app.routes}
print('routes', len(r), all(p in r for p in ('/api/events', '/v2', '/api/inzicht/over', '/api/inzicht/over/bijwerken', '/api/inzicht/stappenplan')), flush=True)
sys.stderr.flush(); os._exit(0)" 2>&1) || { echo "$UIT" | tail -20; fout "'import app' failed"; }
grep -q '^routes [0-9]* True' <<< "$UIT" || { echo "$UIT" | tail -20; fout "routes of the web service missing"; }
echo "    import app: $(grep '^routes' <<< "$UIT")"
UIT=$(alsdienst timeout --foreground 180 "$PY" -m kern.werker --test 2>&1) || { echo "$UIT" | tail -20; fout "worker self-test failed"; }
UNIT=$(sc cat aiverslag-web.service 2>/dev/null)
POORT=$(grep -oE -- '--port[= ]+[0-9]+' <<< "$UNIT" | grep -oE '[0-9]+' | head -1); POORT=${POORT:-8088}
HOST=$(grep -oE -- '--host[= ]+[^ ]+' <<< "$UNIT" | sed -E 's/--host[= ]+//' | head -1)
case "$HOST" in ""|0.0.0.0|"::"|"[::]") HOST=127.0.0.1 ;; esac
sc restart aiverslag-web.service || fout "starting aiverslag-web failed"
for _ in $(seq 1 30); do sc is-active --quiet aiverslag-web.service && break; sleep 1; done
RT=$( cd "$D" && AIV_TIJDENS_INSTALLATIE=1 "$PY" -m kern.rooktest "http://$HOST:$POORT" --v2 --v5 --v6 --v7 --v8 --v9 --v10 --v11 --v12 --v13 --v14 2>&1 | tail -1)
"$PY" - "$RT" <<'PY' || { journalctl -u aiverslag-web.service -n 30 --no-pager 2>/dev/null | tail -30; fout "smoke test against the real web service failed"; }
import json, sys
try:
    r = json.loads(sys.argv[1])
except Exception:
    r = {"ok": False, "stappen": [{"naam": "smoke test did not run: " + sys.argv[1][-300:], "ok": False}]}
bad = [s for s in r["stappen"] if not s["ok"]]
for s in bad:
    print("    ✗ " + s["naam"] + "  → " + s.get("info", ""))
print(f"    smoke test: {len(r['stappen']) - len(bad)} of {len(r['stappen'])} ok")
sys.exit(0 if r["ok"] else 1)
PY
paden_terug
if [ "$SNEL" = 0 ]; then
  echo "    one 10-minute task … (can take a few minutes)"
  sc start aiverslag-inzicht.service > "$TMP/taak.out" 2>&1 &
  TAAKPID=$!; N=0
  while kill -0 "$TAAKPID" 2>/dev/null; do
    [ "$N" -ge "$TAAK_S" ] && { sc stop aiverslag-inzicht.service >/dev/null 2>&1; fout "the 10-minute task took longer than $((TAAK_S / 60)) min"; }
    sleep 2; N=$((N + 2))
  done
  wait "$TAAKPID"; TAAKRC=$?; TAAKPID=""
  RES=$(sc show -p Result --value aiverslag-inzicht.service 2>/dev/null)
  [ "$TAAKRC" = 0 ] && [ "$RES" = success ] || { journalctl -u aiverslag-inzicht.service -n 30 --no-pager 2>/dev/null | tail -30; fout "the 10-minute task failed (Result=${RES:-?})"; }
  echo "    10-minute task: ok ($N s)"
fi

# ------------------------------------------------------------------ done
trap '' INT HUP TERM PIPE
timers_terug
for t in aiverslag-run.timer aiverslag-inzicht.timer aiverslag-werker.timer; do sc is-enabled --quiet "$t" && sc start "$t" >/dev/null 2>&1; done
sc enable --now aiverslag-werker.timer aiverslag-werker-nu.path aiverslag-update.path >/dev/null 2>&1 || geel "    enabling the worker or self-update units failed"
sc enable --now aiverslag-tls-backup.timer >/dev/null 2>&1 && sc start aiverslag-tls-backup.service >/dev/null 2>&1 \
  || geel "    the TLS key backup did not run (journalctl -u aiverslag-tls-backup)"
MWSTART="$MWAAN"; [ -z "$MWSTART" ] && MWSTART="aiverslag-meldwachter.service"
mw_aan "$MWSTART" || geel "    the alert watcher did not start (journalctl -u aiverslag-meldwachter)"
sc enable aiverslag-meldwachter.service >/dev/null 2>&1
MWAAN=""
# old update backups, logs and downloaded installers: the newest stay (the nightly backups are not touched)
bewaar_nieuwste() {   # $1 = how many, $2 = type (d|f), $3 = name pattern
  find "$D/backups" -mindepth 1 -maxdepth 1 -type "$2" -name "$3" -printf '%T@ %p\n' 2>/dev/null | sort -rn | tail -n +"$(($1 + 1))" | cut -d' ' -f2- \
    | while IFS= read -r p; do [ "$p" = "$BK" ] || rm -rf -- "$p"; done
}
for p in "$D"/backups/update-*/databanken; do [ "$p" = "$BK/databanken" ] || rm -rf -- "$p"; done     # only of the last update: they can be large
bewaar_nieuwste 5 d 'update-*'; bewaar_nieuwste 3 d 'voor-terug-*'; bewaar_nieuwste 3 d 'nieuw-*'
bewaar_nieuwste 10 f 'update-*.log'; bewaar_nieuwste 10 f 'zelfupdate-*.log'; bewaar_nieuwste 3 f 'aiverslag_install-v*.sh'
groen ">>> Done: LabSentry $RELEASE (Inzicht $OUD → $VERSIE). Backup: $BK (undo: bash $NAAM --terug)"
if ! heeft_login; then
  if [ "${AIV_LOGIN:-}" = 1 ]; then
    if maak_login && sc restart aiverslag-web.service; then echo "    web login created: user admin, password in $LOGINF (root only)"
    else rood "    creating the web login failed: set WEB_USER and WEB_PASS in $ENVF, then: systemctl restart aiverslag-web"; fi
  else
    geel "    Warning: there is no web login. Everyone on your network who can reach this server can open LabSentry."
    geel "    Add one: AIV_LOGIN=1 bash $NAAM   (user admin, random password in $LOGINF),"
    geel "    or choose your own: sudo bash $D/weblogin.sh"
  fi
fi
exit 0
