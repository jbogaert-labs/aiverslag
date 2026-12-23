#!/usr/bin/env bash
# LabSentry installer v2: install or update in one line (Debian 12/13, Ubuntu 24.04).
#
#   curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash
#
# What it does:
#   1. shows this machine next to the minimum and recommended requirements (CPU, memory, disk);
#   2. new install: asks the language (English or Dutch), a DNS name, HTTPS, a web login and Ollama, and checks that
#      ports 80 and 443 are free for nginx;
#   3. new install: asks the OPNsense address and API key (Enter skips; you can fill them in later), and at the end whether
#      the certificate of the firewall is the right one;
#   4. downloads aiverslag_install.sh of the latest release from GitHub with its sha256 and checks it;
#   5. runs it: a new install sets up Python, nginx, HTTPS, a service user and the systemd units; an existing install is
#      updated (backup first, rolled back on any error). /etc/aiverslag.env is never overwritten on an update.
# Running the same command again updates.
#
# Options (after "bash -s --", e.g. curl ... | bash -s -- --stand):
#   --stand              show what would happen; change nothing
#   --controle           check /etc/aiverslag.env against the settings of the release; change nothing
#   --terug              undo the last update
#   --forceer            update even if files of the application were changed locally
#   --snel               update without the slow tests
#   --host=name          the DNS name you will open it with (WEB_HOSTS and the certificate)
#   --login              create a web login when there is none (user admin, random password in /root/aiverslag-login.txt)
#   --uninstall          remove LabSentry and all its data (asks first; add --keep-data to keep data and settings)
#   --yes                answer every question with its default (same as NONINTERACTIVE=1)
#
# Environment variables:
#   AIVERSLAG_VERSION    a release tag, v1.2.3 (default: the latest release)
#   AIV_TAAL             language of a new install: en or nl (default: ask; Enter = en, or nl with a Dutch system language)
#   AIV_LOGIN            1: web login on a new install; 0: none (default: ask, Enter = create the login)
#   AIV_NGINX            0: no nginx/HTTPS (the web service listens on 127.0.0.1:8088 only)
#   AIV_OLLAMA           1: also install Ollama on this machine and pull the model
#   OLLAMA               address of an Ollama server on your network, e.g. http://192.0.2.20:11434
#   OPN_URL, OPN_KEY, OPN_SECRET   the OPNsense API (otherwise asked; Enter skips)
#   NONINTERACTIVE=1     no questions: every default
#   AIV_SKIP_CHECKS=1    continue when this machine is below the minimum requirements
#   AIVERSLAG_REPO       owner/repository of the releases (a fork), default jbogaert-labs/aiverslag
#   AIVERSLAG_BASE       https URL of a directory with aiverslag_install.sh and its .sha256 (a mirror)
#
# Everything runs inside main(), so a download that breaks off halfway does nothing.
set -euo pipefail

# The same values as in README.md and docs/install.md (memory without the AI model).
MIN_CPUS=2
REC_CPUS=4
MIN_RAM_MB=2048
REC_RAM_MB=4096
MIN_DISK_MB=10240
MIN_UPDATE_MB=1024
REC_DISK_MB=20480

DOCS_URL="https://docs.jbogaert.be/aiverslag/"
ENVF=/etc/aiverslag.env
APP_DIR=/opt/aiverslag
KEEP_DIR=/root/aiverslag-installer

say() { printf '==> %s\n' "$*"; }
warn() { printf 'Warning: %s\n' "$*" >&2; }
die() {
  printf 'Error: %s\n' "$*" >&2
  exit 1
}

as_root() {
  if [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    sudo "$@"
  fi
}

has_tty() {
  [ "${NONINTERACTIVE:-0}" != 1 ] && (exec </dev/tty) 2>/dev/null
}

# Yes/no question on the terminal (stdin is this script when it comes from curl). $2: answer for Enter and without
# a terminal (y or n).
ask_yes() {
  local answer="" default=${2:-n}
  if ! has_tty; then
    [ "$default" = y ]
    return
  fi
  printf '%s' "$1" >/dev/tty
  read -r answer </dev/tty || answer=""
  [ -n "$answer" ] || answer=$default
  case "$answer" in
    [yY] | [yY][eE][sS] | [jJ] | [jJ][aA]) return 0 ;;
    *) return 1 ;;
  esac
}

# A value from the terminal; prints the answer, or $2 for Enter and without a terminal. $3=secret: not echoed.
ask_value() {
  local answer=""
  if has_tty; then
    printf '%s' "$1" >/dev/tty
    if [ "${3:-}" = secret ]; then
      read -rs answer </dev/tty || answer=""
      printf '\n' >/dev/tty
    else
      read -r answer </dev/tty || answer=""
    fi
  fi
  printf '%s' "${answer:-$2}"
}

free_mb() {
  local path=$1
  while [ ! -e "$path" ] && [ "$path" != "/" ]; do
    path=$(dirname "$path")
  done
  df -Pk "$path" | awk 'NR == 2 { print int($4 / 1024) }'
}

# KEY=VALUE in the env file: the old line goes, the new one comes at the end. "cat >" keeps owner and mode (640).
env_set() {
  local key=$1 value=$2 tmp
  tmp=$(mktemp)
  as_root grep -v "^${key}=" "$ENVF" >"$tmp" || true
  printf '%s=%s\n' "$key" "$value" >>"$tmp"
  as_root sh -c "cat '$tmp' > '$ENVF'"
  rm -f "$tmp"
}

# New install: check the certificate of the firewall from now on, so that nobody in between can read the API key. A home firewall
# has a self-signed certificate: its fingerprint is pinned after you confirm it. Never set without an answer.
check_opn_certificate() {
  local url=$1 value
  case "$url" in https://*) ;; *) return 0 ;; esac
  as_root grep -q '^INZ_OPN_VERIFY=' "$ENVF" && return 0
  # an older release has no such option and prints nothing
  value=$(as_root env PYTHONSAFEPATH=1 PYTHONPATH="$APP_DIR" "$APP_DIR/venv/bin/python" -m kern.tls --kort "$url" 2>/dev/null) || value=""
  case "$value" in
    1) say "The certificate of $url is trusted: it is checked from now on (INZ_OPN_VERIFY=1)." ;;
    sha256:*)
      printf '\n  The certificate of %s has this fingerprint (SHA-256):\n\n    %s\n\n' "$url" "${value#sha256:}"
      printf '  Compare it with OPNsense: System › Trust › Certificates, or the certificate your browser shows.\n\n'
      if ! has_tty; then
        printf '  To have it checked, add to %s: INZ_OPN_VERIFY=%s\n' "$ENVF" "$value"
        return 0
      fi
      if ! ask_yes "Is it the same? Then LabSentry only sends the API key to this certificate. [Y/n] " y; then
        warn "the certificate of the firewall is not checked. The self-test shows how to turn that on (INZ_OPN_VERIFY)."
        return 0
      fi
      ;;
    *) return 0 ;;
  esac
  env_set INZ_OPN_VERIFY "$value"
  as_root systemctl restart aiverslag-web.service || warn "restarting aiverslag-web failed (journalctl -u aiverslag-web)"
}

check_system() {
  local machine id="" version="" like=""
  [ "$(uname -s)" = Linux ] || die "this installer is for Linux (Debian 12/13 or Ubuntu 24.04)."
  machine=$(uname -m)
  case "$machine" in
    x86_64 | amd64) ;;
    *) warn "this CPU ($machine) is not tested; LabSentry is made for amd64." ;;
  esac
  if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    id=$(. /etc/os-release && printf '%s' "${ID:-}")
    version=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
    like=$(. /etc/os-release && printf '%s' "${ID_LIKE:-}")
  fi
  case "$id:$version" in
    debian:12 | debian:13 | ubuntu:24.04) say "System: $id $version" ;;
    *)
      case "$id $like" in
        *debian* | *ubuntu*) warn "$id $version is not tested (Debian 12/13 or Ubuntu 24.04 are); continuing." ;;
        *) die "$id $version is not supported: the installer needs apt and systemd (Debian 12/13 or Ubuntu 24.04)." ;;
      esac
      ;;
  esac
  command -v systemctl >/dev/null 2>&1 || die "systemd is needed."
}

check_requirements() {
  local cpus ram_mb disk_mb problems=() cpu_mark=ok ram_mark=ok disk_mark=ok
  cpus=$(nproc 2>/dev/null || echo 1)
  ram_mb=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)
  disk_mb=$(free_mb "$APP_DIR")
  [ "$cpus" -ge "$REC_CPUS" ] || cpu_mark=min
  [ "$cpus" -ge "$MIN_CPUS" ] || cpu_mark=LOW
  [ $((ram_mb * 10)) -ge $((REC_RAM_MB * 9)) ] || ram_mark=min
  [ $((ram_mb * 10)) -ge $((MIN_RAM_MB * 9)) ] || ram_mark=LOW
  [ "$disk_mb" -ge "$REC_DISK_MB" ] || disk_mark=min
  [ "$disk_mb" -ge "$MIN_DISK_MB" ] || disk_mark=LOW

  say "This machine and what LabSentry needs (without the AI model):"
  printf '\n    %-16s %-16s %-12s %-14s\n' "" "This machine" "Minimum" "Recommended"
  printf '    %-16s %-16s %-12s %-14s %s\n' "CPU cores" "$cpus" "$MIN_CPUS" "$REC_CPUS" "$cpu_mark"
  printf '    %-16s %-16s %-12s %-14s %s\n' "Memory" "$ram_mb MB" "$MIN_RAM_MB MB" "$REC_RAM_MB MB" "$ram_mark"
  printf '    %-16s %-16s %-12s %-14s %s\n' "Free disk" "$disk_mb MB" "$MIN_DISK_MB MB" "$REC_DISK_MB MB" "$disk_mark"
  printf '    (free disk for %s)\n\n' "$APP_DIR"

  [ "$cpu_mark" != LOW ] || problems+=("at least $MIN_CPUS CPU cores are needed (found $cpus)")
  [ "$ram_mark" != LOW ] || problems+=("at least $MIN_RAM_MB MB memory is needed (found $ram_mb MB)")
  [ "$disk_mark" != LOW ] || problems+=("at least $MIN_DISK_MB MB free disk space is needed (found $disk_mb MB)")
  if [ "${#problems[@]}" -gt 0 ]; then
    local p
    for p in "${problems[@]}"; do printf 'Error: %s\n' "$p" >&2; done
    if [ "${AIV_SKIP_CHECKS:-0}" = 1 ]; then
      warn "continuing anyway (AIV_SKIP_CHECKS=1)"
    elif has_tty && ask_yes "Install anyway? [y/N] " n; then
      warn "continuing below the minimum"
    else
      die "this machine is below the minimum requirements ($DOCS_URL). Set AIV_SKIP_CHECKS=1 to install anyway."
    fi
  elif [ "$cpu_mark$ram_mark$disk_mark" = okokok ]; then
    say "Enough for LabSentry with everything on."
  else
    say "Enough for LabSentry; below the recommendation where it says 'min'."
  fi
}

# An update only needs room for its own backup and the new files, not for a new installation.
check_update_space() {
  local mb
  mb=$(free_mb "$APP_DIR")
  if [ "$mb" -lt "$MIN_UPDATE_MB" ] && [ "${AIV_SKIP_CHECKS:-0}" != 1 ]; then
    die "an update needs $MIN_UPDATE_MB MB free disk space in $APP_DIR (found $mb MB). Set AIV_SKIP_CHECKS=1 to update anyway."
  fi
  say "Update of the existing installation ($mb MB free)"
}

# Is TCP port $1 taken by something other than nginx?
port_taken_by_other() {
  local line
  command -v ss >/dev/null 2>&1 || return 1
  line=$(as_root ss -Hltnp "sport = :$1" 2>/dev/null || true)
  [ -n "$line" ] && ! grep -q '"nginx"' <<<"$line"
}

main() {
  local repo=${AIVERSLAG_REPO:-jbogaert-labs/aiverslag} version=${AIVERSLAG_VERSION:-latest}
  local new_install=0 uninstall=0 pass=() info_only=0 login=${AIV_LOGIN:-} taal=${AIV_TAAL:-} nginx=${AIV_NGINX:-1}
  local ollama_local=${AIV_OLLAMA:-0} ollama_url=${OLLAMA:-} host="" opn_url=${OPN_URL:-} opn_key=${OPN_KEY:-}
  local opn_secret=${OPN_SECRET:-} base tmpdir arg sys_lang

  for arg in "$@"; do
    case "$arg" in
      --stand | --controle | --terug) info_only=1; pass+=("$arg") ;;
      --forceer | --snel) pass+=("$arg") ;;
      --host=*) host=${arg#--host=}; pass+=("$arg") ;;
      --login) login=1 ;;
      --uninstall) info_only=1; uninstall=1; pass+=("$arg") ;;
      --keep-data) pass+=("$arg") ;;
      --yes) export NONINTERACTIVE=1 ;;
      -h | --help)
        sed -n '2,/^set -euo/p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null | sed 's/^# \{0,1\}//; /^set -euo/d' ||
          printf 'See %s\n' "$DOCS_URL"
        return 0
        ;;
      *) die "unknown option: $arg (see the top of install.sh or $DOCS_URL)" ;;
    esac
  done

  # an uninstall asks its own question; --yes answers it
  if [ "$uninstall" = 1 ] && [ "${NONINTERACTIVE:-0}" = 1 ]; then pass+=(--yes); fi

  command -v curl >/dev/null 2>&1 || die "curl is needed (apt-get install curl)."
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is needed (coreutils)."
  if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "run this as root, or install sudo."
    say "The installer needs root: sudo may ask for your password."
    as_root true
  fi

  printf '\n  LabSentry installer v2\n  %s\n\n' "$DOCS_URL"
  check_system
  if ! as_root test -e "$ENVF" || as_root test -e "$APP_DIR/.installatie-bezig"; then new_install=1; fi
  if [ "$info_only" = 0 ]; then
    if [ "$new_install" = 0 ] && as_root test -f "$APP_DIR/app.py"; then check_update_space; else check_requirements; fi
  fi

  if [ "$new_install" = 1 ] && [ "$info_only" = 0 ]; then
    say "New installation"
    # Language of notifications and of what the AI writes. The screen language is chosen per browser (About & updates).
    sys_lang=en
    case "${LC_ALL:-${LANG:-}}" in nl* | NL*) sys_lang=nl ;; esac
    while [ "$taal" != en ] && [ "$taal" != nl ]; do
      taal=$(ask_value "Language of notifications and AI reports: en (English) or nl (Nederlands) [$sys_lang]: " "$sys_lang")
      taal=$(printf '%s' "$taal" | tr 'A-Z' 'a-z')
    done
    if [ -z "$host" ]; then
      host=$(ask_value "DNS name you will open it with, e.g. aiverslag.home.arpa (Enter: only the IP address): " "")
      [ -z "$host" ] || pass+=("--host=$host")
    fi
    if [ "${AIV_NGINX+set}" != set ]; then
      printf '\n  LabSentry serves the web interface over HTTPS with nginx and its own local CA (ports 80 and 443).\n'
      printf '  Without it, it only listens on 127.0.0.1:8088 (for your own reverse proxy on this machine).\n\n'
      if ask_yes "Set up nginx with HTTPS? [Y/n] " y; then nginx=1; else nginx=0; fi
    fi
    if [ "$nginx" = 1 ]; then
      local p
      for p in 80 443; do
        if port_taken_by_other "$p"; then
          warn "port $p is already used by another program: $(as_root ss -Hltnp "sport = :$p" 2>/dev/null | grep -o 'users:(("[^"]*"' | head -1 | cut -d'"' -f2)"
          if ask_yes "Continue without nginx (127.0.0.1:8088 only)? [Y/n] " y; then nginx=0; break; fi
          die "free port $p first, or run with AIV_NGINX=0."
        fi
      done
    fi
    if [ -z "$login" ]; then
      printf '\n  Without a web login, everyone on your network who can reach this server can open LabSentry.\n'
      printf '  You can add one later: sudo bash /opt/aiverslag/weblogin.sh\n\n'
      if ask_yes "Create a web login now (user admin, random password)? [Y/n] " y; then login=1; else login=0; fi
    fi
    if [ "$ollama_local" != 1 ] && [ -z "$ollama_url" ]; then
      printf '\n  The AI reports need an Ollama server: on this machine, or one on your network (e.g. HomeNeuron).\n\n'
      if ask_yes "Install Ollama on this machine (it pulls the model, several GB)? [y/N] " n; then
        ollama_local=1
      else
        ollama_url=$(ask_value "Address of your Ollama server, e.g. http://192.0.2.20:11434 (Enter: later): " "")
      fi
    fi
    printf '\n  OPNsense: an API key of a user with read rights (System › Access › Users › API keys).\n\n'
    [ -n "$opn_url" ] || opn_url=$(ask_value "OPNsense address, e.g. https://192.0.2.1 (Enter: later): " "")
    if [ -n "$opn_url" ]; then
      [ -n "$opn_key" ] || opn_key=$(ask_value "API key: " "")
      [ -n "$opn_secret" ] || opn_secret=$(ask_value "API secret (not shown): " "" secret)
    fi
  fi

  tmpdir=$(mktemp -d)
  # shellcheck disable=SC2064 # expand now: tmpdir is local to main
  trap "rm -rf '$tmpdir'" EXIT
  if [ -n "${AIVERSLAG_BASE:-}" ]; then
    base=$AIVERSLAG_BASE
  elif [ "$version" = latest ]; then
    base="https://github.com/$repo/releases/latest/download"
  else
    base="https://github.com/$repo/releases/download/$version"
  fi
  say "Downloading aiverslag_install.sh (${version}) from github.com/$repo"
  curl -fsSL --proto '=https' "$base/aiverslag_install.sh" -o "$tmpdir/aiverslag_install.sh" ||
    die "could not download $base/aiverslag_install.sh"
  curl -fsSL --proto '=https' "$base/aiverslag_install.sh.sha256" -o "$tmpdir/aiverslag_install.sh.sha256" ||
    die "could not download $base/aiverslag_install.sh.sha256"
  (cd "$tmpdir" && sha256sum -c --quiet aiverslag_install.sh.sha256) || die "the sha256 of the installer does not match: nothing was changed."
  say "sha256 ok: $(head -2 "$tmpdir/aiverslag_install.sh" | sed -n 's/^# aiverslag_install.sh — \(.*\), built from.*/\1/p')"
  # A copy that stays: its messages ("undo: bash … --terug") then point to a file that exists.
  as_root install -d -m 700 "$KEEP_DIR"
  as_root install -m 700 "$tmpdir/aiverslag_install.sh" "$KEEP_DIR/aiverslag_install.sh"
  as_root install -m 600 "$tmpdir/aiverslag_install.sh.sha256" "$KEEP_DIR/aiverslag_install.sh.sha256"

  local envs=()
  if [ "$new_install" = 1 ] && [ "$info_only" = 0 ]; then
    # The answers go through a file only root and you can read, not through the command line (visible to every local user).
    (umask 077; printf 'OPN_URL=%s\nOPN_KEY=%s\nOPN_SECRET=%s\nOLLAMA=%s\n' "$opn_url" "$opn_key" "$opn_secret" "$ollama_url" >"$tmpdir/answers")
    envs=("AIV_TAAL=$taal" "AIV_LOGIN=$login" "AIV_NGINX=$nginx" "AIV_OLLAMA=$ollama_local" "AIV_ANTWOORDEN=$tmpdir/answers")
  elif [ "$info_only" = 0 ] && [ "$login" = 1 ]; then
    envs=("AIV_LOGIN=1")                 # an update adds the login when there is none
  fi
  say "Running the installer${pass[*]:+ (${pass[*]})}"
  # The installer is not piped: its own Ctrl+C handling and the detached update keep working.
  as_root env "${envs[@]}" bash "$KEEP_DIR/aiverslag_install.sh" "${pass[@]}" </dev/null || die "the installer stopped (see above)."

  [ "$uninstall" = 0 ] || return 0
  if [ "$new_install" = 1 ] && [ "$info_only" = 0 ] && as_root test -e "$ENVF"; then
    # The installer writes the answers itself; an older release (AIVERSLAG_VERSION) does not, then it happens here.
    local changed=0 key value
    while IFS='=' read -r key value; do
      if [ -n "$value" ] && ! as_root grep -qxF "$key=$value" "$ENVF"; then env_set "$key" "$value"; changed=1; fi
    done <"$tmpdir/answers"
    if [ "$changed" = 1 ]; then
      say "Saved your answers in $ENVF"
      as_root systemctl restart aiverslag-web.service || warn "restarting aiverslag-web failed (journalctl -u aiverslag-web)"
    fi
    [ "$login" = 1 ] || printf '\n  No web login was created. Add one later: sudo bash /opt/aiverslag/weblogin.sh\n'
    [ -z "$opn_url" ] || check_opn_certificate "$opn_url"
    [ -n "$opn_url" ] || printf '  Fill in OPN_URL, OPN_KEY and OPN_SECRET in %s, then: systemctl restart aiverslag-web\n' "$ENVF"
  fi
  printf '\n  Documentation:  %s\n  Installer kept: %s\n' "$DOCS_URL" "$KEEP_DIR/aiverslag_install.sh"
  printf '\nTo update later, run the same install command again (or use About & updates in the web interface).\n'
}

main "$@"
