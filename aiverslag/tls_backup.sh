#!/bin/bash
# tls_backup.sh — kopie van de TLS-sleutels van het AI-verslag (eigen CA + servercertificaat in /etc/ssl/aiverslag), als ROOT.
# De nachtelijke back-up draait als de dienstgebruiker en kan ca.key/server.key bewust niet lezen; dit script (aiverslag-tls-backup.timer,
# dagelijks) bewaart ze apart: $AIV_DIR/backups/tls/aiverslag-tls-<tijd>.tar.gz (alleen root). Alleen een nieuwe kopie als de inhoud
# veranderde; de laatste 5 blijven. Verloopt het servercertificaat binnen 30 dagen, dan maakt het een nieuw (825 dagen) met de eigen CA
# en herlaadt nginx. Terugzetten: tar xzf aiverslag-tls-<tijd>.tar.gz -C /
# Status voor de zelftest: /var/log/aiverslag/tls-backup.json (map van root, zonder geheimen).
# 1.8.4 (AV-01, AV-09): root schrijft niets meer in de datamap van de dienstgebruiker en kopieert de sleutels niet meer naar
# BACKUP_KOPIE (die map moet de dienstgebruiker kunnen schrijven). Bewaar de kopie in backups/tls zelf op een veilige plek.
set -u
umask 077
D=${AIV_DIR:-/opt/aiverslag}
SSL=${AIV_SSL_DIR:-/etc/ssl/aiverslag}
SM=${AIV_STATUS_DIR:-/var/log/aiverslag}
DOEL=$D/backups/tls
STATUS=$SM/tls-backup.json
# alleen echte mappen van root (geen symlink): anders schrijft root niets
rootmap() { mkdir -p "$1" && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = "$(id -u)" ] && chmod "$2" "$1"; }
rootmap "$SM" 755 || { echo "tls_backup: $SM is geen map van root" >&2; exit 1; }
schrijf() { local t; t=$(mktemp "$SM/.tls-backup.XXXXXX") || return 1
            printf '{"ts": %s, "ok": %s, "bestand": "%s", "kopie": "", "vernieuwd": "%s", "fout": "%s"}\n' "$(date +%s)" "$1" "$2" "$3" "$4" > "$t" \
            && chmod 644 "$t" && mv -f "$t" "$STATUS"; }
if [ ! -d "$SSL" ] || [ -L "$SSL" ]; then schrijf true "" "" "geen $SSL (geen HTTPS via https_setup.sh)"; exit 0; fi
rootmap "$D/backups" 700 && rootmap "$DOEL" 700 || { schrijf false "" "" "kan $DOEL niet maken"; exit 1; }
# de sleutelmap: alleen root kan er de lijst van zien; ca.crt en server.crt blijven leesbaar (de app toont de vingerafdruk)
[ "$(stat -c %u "$SSL")" = "$(id -u)" ] && chmod 711 "$SSL"
VERNIEUWD=""
if [ -f "$SSL/server.crt" ] && [ -f "$SSL/ca.key" ] && [ -f "$SSL/server.csr" ] && [ -f "$SSL/server.ext" ] \
   && ! openssl x509 -checkend $((30 * 86400)) -noout -in "$SSL/server.crt" >/dev/null 2>&1; then
  if (cd "$SSL" && openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt.nieuw -days 825 -sha256 \
        -extfile server.ext 2>/dev/null && chmod 644 server.crt.nieuw && mv -f server.crt.nieuw server.crt \
        && cat server.crt ca.crt > fullchain.crt.nieuw && chmod 644 fullchain.crt.nieuw && mv -f fullchain.crt.nieuw fullchain.crt); then
    VERNIEUWD=$(openssl x509 -enddate -noout -in "$SSL/server.crt" | cut -d= -f2)
    systemctl reload nginx 2>/dev/null || true
  fi
fi
SOM=$(cd / && find "${SSL#/}" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)
LAATST=$(ls -1 "$DOEL"/aiverslag-tls-*.tar.gz 2>/dev/null | tail -1)
if [ -n "$LAATST" ] && [ -f "$DOEL/.som" ] && [ "$(cat "$DOEL/.som")" = "$SOM" ]; then
  B=$LAATST
else
  B=$DOEL/aiverslag-tls-$(date +%Y%m%d-%H%M).tar.gz
  tar czf "$B.tmp" -C / "${SSL#/}" && mv -f "$B.tmp" "$B" && chmod 600 "$B" && echo "$SOM" > "$DOEL/.som" \
    || { rm -f "$B.tmp"; schrijf false "" "$VERNIEUWD" "tar mislukt"; exit 1; }
  ls -1 "$DOEL"/aiverslag-tls-*.tar.gz | head -n -5 | xargs -r rm -f
fi
schrijf true "$(basename "$B")" "$VERNIEUWD" ""
