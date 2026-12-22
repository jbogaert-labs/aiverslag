#!/bin/bash
# herstel.sh — zet een back-up van het AI-verslag terug, als ROOT.
#   bash /opt/aiverslag/herstel.sh [--gegevens] [--ja] /pad/aiverslag-JJJJMMDD-UUMM.tar.gz[.enc]
#   --gegevens  alleen de gegevens (databanken, instellingen van het verslag in /var/lib/aiverslag); geen code, units, nginx of env
#   --ja        niet vragen om bevestiging
# Gebruik bij voorkeur de kopie in /opt/aiverslag (van root). Een volledige herstelling zet code en systemd-units als root terug: gebruik
# alleen een back-up die je vertrouwt, of --gegevens als hij op een gedeelde map stond.
set -e
ALLEEN=0; JA=0; B=""
for a in "$@"; do
  case "$a" in --gegevens) ALLEEN=1 ;; --ja) JA=1 ;; -*) echo "onbekende optie: $a"; exit 1 ;; *) B="$a" ;; esac
done
[ -f "$B" ] || { echo "gebruik: bash herstel.sh [--gegevens] [--ja] <back-upbestand>"; exit 1; }
echo "Back-up: $B"
echo "sha256:  $(sha256sum "$B" | cut -d' ' -f1)"
[ "$ALLEEN" = 1 ] && echo "Alleen de gegevens worden teruggezet." || echo "Code, systemd-units, nginx, instellingen en gegevens worden als root teruggezet."
if [ "$JA" != 1 ]; then
  [ -t 0 ] || { echo "Geen terminal: geef --ja mee om te bevestigen."; exit 1; }
  read -r -p "Vertrouw je dit bestand en wil je doorgaan? [j/N] " x; case "$x" in j|J|y|Y) ;; *) echo "Gestopt, er is niets gewijzigd."; exit 1 ;; esac
fi
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
if [[ "$B" == *.enc ]]; then openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 -in "$B" -out "$T/b.tar.gz"; B="$T/b.tar.gz"; fi
mkdir "$T/x"; tar xzf "$B" -C "$T/x"; X="$T/x"
systemctl stop aiverslag-run.timer aiverslag-inzicht.timer aiverslag-werker.timer aiverslag-run.service aiverslag-inzicht.service aiverslag-werker.service aiverslag-web.service 2>/dev/null || true
mkdir -p /opt/aiverslag
for d in /opt/aiverslag /var/lib/aiverslag; do
  [ -f "$d/verslag2.db" ] && cp -a "$d/verslag2.db" "$d/verslag2.db.voor-herstel.$(date +%s)"
done
if [ "$ALLEEN" = 1 ]; then
  if [ ! -d "$X/var/lib/aiverslag" ]; then          # oude indeling: databanken naast de code
    for f in "$X"/opt/aiverslag/*.db; do [ -f "$f" ] && [ ! -L "$f" ] && cp -a "$f" /opt/aiverslag/; done
  fi
else
  # met een aparte datamap is de code van root, wat er ook in het archief staat
  [ -d "$X/var/lib/aiverslag" ] && [ -d "$X/opt/aiverslag" ] && { chown -hR root:root "$X/opt/aiverslag"; chmod -R go-w "$X/opt/aiverslag"; }
  [ -d "$X/opt/aiverslag" ] && cp -a "$X/opt/aiverslag/." /opt/aiverslag/
  for f in etc/aiverslag.env etc/systemd/system etc/nginx/sites-available/aiverslag etc/ssl/aiverslag; do
    [ -e "$X/$f" ] && { mkdir -p "/$(dirname $f)"; cp -a "$X/$f" "/$(dirname $f)/"; }
  done
  [ -f /etc/ssl/aiverslag/server.key ] || echo "Let op: de TLS-sleutels zitten niet in deze back-up. Zet ze terug uit de aparte kopie (alleen root): tar xzf aiverslag-tls-<tijd>.tar.gz -C /  (in /opt/aiverslag/backups/tls/)"
  if [ ! -d /opt/aiverslag/venv ]; then            # dezelfde pakketversies als op het moment van de back-up
    python3 -m venv /opt/aiverslag/venv
    if [ -f "$X/pakketten.txt" ]; then /opt/aiverslag/venv/bin/pip install -q -r "$X/pakketten.txt"
    else echo "Let op: deze oudere back-up heeft geen pakkettenlijst. Draai de installer van de vrijgave om de Python-pakketten te zetten."; fi
  fi
fi
if [ -d "$X/var/lib/aiverslag" ]; then              # ext40: gegevens los van de code
  mkdir -p /var/lib/aiverslag && cp -a "$X/var/lib/aiverslag/." /var/lib/aiverslag/
  id aiverslag >/dev/null 2>&1 && chown -hR aiverslag:aiverslag /var/lib/aiverslag
fi
systemctl daemon-reload
systemctl start aiverslag-web.service aiverslag-run.timer aiverslag-inzicht.timer
[ -f /etc/systemd/system/aiverslag-werker.timer ] && systemctl start aiverslag-werker.timer aiverslag-werker-nu.path
systemctl reload nginx 2>/dev/null || true
echo "Hersteld. Controleer met de 🩺 Zelftest."
