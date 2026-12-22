#!/bin/bash
# Kiest zelf de gebruikersnaam en het wachtwoord van de webpagina (WEB_USER en WEB_PASS), zonder dat ze in een opdrachtregel of log komen.
# Choose the user name and password of the web page yourself; they never appear in a command line or a log.
#   sudo bash /opt/aiverslag/weblogin.sh
set -e
ENVF="${AIV_ENV:-/etc/aiverslag.env}"
LOGINF="${AIV_LOGINBESTAND:-/root/aiverslag-login.txt}"
TAAL="${AIV_TAAL:-$(sed -n 's/^AIV_TAAL=//p' "$ENVF" 2>/dev/null | tail -1 | tr -d "\"' ")}"
T() { if [ "$TAAL" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }        # T "Nederlands" "English"

[ "$(id -u)" = 0 ] || [ -n "${AIV_TEST:-}" ] || { T "Start dit als root (sudo)." "Run this as root (sudo)."; echo; exit 1; }
[ -f "$ENVF" ] || { T "$ENVF ontbreekt." "$ENVF is missing."; echo; exit 1; }
[ -t 0 ] || { T "Dit script vraagt een wachtwoord en heeft een terminal nodig." "This script asks for a password and needs a terminal."; echo; exit 1; }

NU=$(sed -n 's/^WEB_USER=//p' "$ENVF" | tail -1 | tr -d "\"' "); NU=${NU:-admin}
read -r -p "$(T "Gebruikersnaam [$NU]: " "User name [$NU]: ")" GEBR
GEBR=${GEBR:-$NU}
[[ "$GEBR" =~ ^[A-Za-z0-9._@-]{1,64}$ ]] || { T "Gebruik letters, cijfers en . _ @ -" "Use letters, digits and . _ @ -"; echo; exit 1; }

while :; do
  read -r -s -p "$(T "Nieuw wachtwoord (minstens 12 tekens): " "New password (at least 12 characters): ")" WW; echo
  if [ "${#WW}" -lt 12 ]; then T "Te kort." "Too short."; echo; continue; fi
  if ! [[ "$WW" =~ ^[A-Za-z0-9._~!@%^*+=:,/?_-]+$ ]]; then
    T "Gebruik letters, cijfers en . _ ~ ! @ % ^ * + = : , / ? -" "Use letters, digits and . _ ~ ! @ % ^ * + = : , / ? -"; echo; continue
  fi
  read -r -s -p "$(T "Nog eens: " "Once more: ")" WW2; echo
  [ "$WW" = "$WW2" ] && break
  T "De twee wachtwoorden zijn niet gelijk." "The two passwords differ."; echo
done

# via een tijdelijk bestand in dezelfde map: nooit een half instellingenbestand; rechten en eigenaar blijven
TMP=$(mktemp "$ENVF.XXXXXX")
trap 'rm -f "$TMP"' EXIT
chmod --reference="$ENVF" "$TMP"; chown --reference="$ENVF" "$TMP"
grep -vE '^[[:space:]]*(export[[:space:]]+)?(WEB_USER|WEB_PASS)[[:space:]]*=' "$ENVF" > "$TMP" || true
printf 'WEB_USER=%s\nWEB_PASS=%s\n' "$GEBR" "$WW" >> "$TMP"
mv -f "$TMP" "$ENVF"
rm -f "$LOGINF"                                   # daar stond het wachtwoord van de installer in
unset WW WW2

${AIV_SYSTEMCTL:-systemctl} restart aiverslag-web
T "Klaar. Meld je op de webpagina aan als $GEBR. Gekoppelde telefoons blijven gekoppeld." "Done. Sign in on the web page as $GEBR. Paired phones stay paired."; echo
