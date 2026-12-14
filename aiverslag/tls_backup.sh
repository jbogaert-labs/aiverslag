#!/bin/bash
# tls_backup.sh — kopie van de TLS-sleutels van het AI-verslag (eigen CA + servercertificaat in /etc/ssl/aiverslag), als ROOT.
# De nachtelijke back-up draait als de dienstgebruiker en kan ca.key/server.key bewust niet lezen; dit script (aiverslag-tls-backup.timer,
# dagelijks) bewaart ze apart: $AIV_DIR/backups/tls/aiverslag-tls-<tijd>.tar.gz (alleen root) en, als BACKUP_KOPIE in het env-bestand
# staat, ook daar (de NAS-map van de gewone back-up). Alleen een nieuwe kopie als de inhoud veranderde; de laatste 5 blijven.
# Status voor de zelftest: $AIV_DATA/tls-backup.json (zonder geheimen). Terugzetten: tar xzf aiverslag-tls-<tijd>.tar.gz -C /
set -u
umask 077
D=${AIV_DIR:-/opt/aiverslag}
DATA=${AIV_DATA:-$D}
ENVF=${AIV_ENV:-/etc/aiverslag.env}
SSL=${AIV_SSL_DIR:-/etc/ssl/aiverslag}
DOEL=$D/backups/tls
STATUS=$DATA/tls-backup.json
schrijf() { printf '{"ts": %s, "ok": %s, "bestand": "%s", "kopie": "%s", "fout": "%s"}\n' "$(date +%s)" "$1" "$2" "$3" "$4" > "$STATUS.tmp" \
            && chmod 644 "$STATUS.tmp" && mv -f "$STATUS.tmp" "$STATUS"; }
if [ ! -d "$SSL" ]; then schrijf true "" "" "geen $SSL (geen HTTPS via https_setup.sh)"; exit 0; fi
mkdir -p "$DOEL" && chmod 700 "$D/backups" "$DOEL" || { schrijf false "" "" "kan $DOEL niet maken"; exit 1; }
SOM=$(cd / && find "${SSL#/}" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -c1-16)
LAATST=$(ls -1 "$DOEL"/aiverslag-tls-*.tar.gz 2>/dev/null | tail -1)
if [ -n "$LAATST" ] && [ -f "$DOEL/.som" ] && [ "$(cat "$DOEL/.som")" = "$SOM" ]; then
  B=$LAATST
else
  B=$DOEL/aiverslag-tls-$(date +%Y%m%d-%H%M).tar.gz
  tar czf "$B.tmp" -C / "${SSL#/}" && mv -f "$B.tmp" "$B" && chmod 600 "$B" && echo "$SOM" > "$DOEL/.som" \
    || { rm -f "$B.tmp"; schrijf false "" "" "tar mislukt"; exit 1; }
  ls -1 "$DOEL"/aiverslag-tls-*.tar.gz | head -n -5 | xargs -r rm -f
fi
KOPIE=$(sed -n 's/^BACKUP_KOPIE=//p' "$ENVF" 2>/dev/null | tail -1 | tr -d "\"'")
K=""
if [ -n "$KOPIE" ]; then
  if [ -d "$KOPIE" ] && cp -p "$B" "$KOPIE/" 2>/dev/null; then K=ok; else K=mislukt; fi
fi
schrijf true "$(basename "$B")" "$K" ""
