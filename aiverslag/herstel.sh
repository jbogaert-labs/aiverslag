#!/bin/bash
# herstel.sh — zet een back-up van LabSentry terug, als ROOT.
#   bash /opt/aiverslag/herstel.sh [--gegevens] [--ja] /pad/aiverslag-JJJJMMDD-UUMM.tar.gz[.enc]
#   --gegevens  alleen de gegevens (databanken, instellingen van het verslag in /var/lib/aiverslag); geen code, units, nginx of env
#   --ja        niet vragen om bevestiging
# Gebruik bij voorkeur de kopie in /opt/aiverslag (van root). Een volledige herstelling zet code en systemd-units als root terug: gebruik
# alleen een back-up die je vertrouwt, of --gegevens als hij op een gedeelde map stond.
# De databanken: eerst nagekeken, dan stopt alles wat ze gebruikt, en pas daarna verhuizen de huidige (met hun -wal) samen naar
# /opt/aiverslag/backups/voor-herstel-<tijd>/ en komen die uit de back-up op hun plaats. Lukt dat niet, dan gaat alles terug.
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
# Waar staan de gegevens? In de back-up volgens het env-bestand van toen, op de server volgens het env-bestand dat straks geldt.
env_uit() { sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}$2[[:space:]]*=[[:space:]]*//p" "$1" 2>/dev/null | tail -1 | sed -e 's/[[:space:]]*$//' -e "s/^\([\"']\)\(.*\)\1\$/\2/"; }
map_ok() {   # een absoluut pad zonder '..', geen systeemmap
  case "$1/" in *"/../"*|*"/./"*|//*) return 1 ;; /etc/*|/usr/*|/boot/*|/root/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/proc/*|/sys/*|/dev/*|/run/*) return 1 ;; /*/*) return 0 ;; esac
  return 1
}
ENVB="$X/etc/aiverslag.env"; ENVD=/etc/aiverslag.env
[ "$ALLEEN" = 1 ] || [ ! -f "$ENVB" ] || ENVD=$ENVB
BRON=$(env_uit "$ENVB" AIV_DATA); BRON=${BRON%/}; map_ok "$BRON" && [ "$BRON" != /opt/aiverslag ] && [ -d "$X$BRON" ] || BRON=/var/lib/aiverslag
DOEL=$(env_uit "$ENVD" AIV_DATA); DOEL=${DOEL%/}; map_ok "$DOEL" && [ "$DOEL" != /opt/aiverslag ] || DOEL=/var/lib/aiverslag
# geen symbolische koppeling in het archief die buiten de uitgepakte map wijst
[ ! -d "$X$BRON" ] || [ "$(realpath "$X$BRON")" = "$(realpath "$X")$BRON" ] || { echo "Geweigerd: $BRON in de back-up is een koppeling. Er is niets gewijzigd."; exit 1; }
# Een lege server: de back-up bevat geen gebruiker, geen pakketten en niet alle units. Die zet de installer.
if [ ! -f /etc/systemd/system/aiverslag-web.service ] || [ ! -x /opt/aiverslag/venv/bin/python ] || ! id aiverslag >/dev/null 2>&1; then
  if [ -d "$X$BRON" ]; then
    V=$(sed -n 's/^RELEASE = "\([0-9][0-9.]*\)".*/\1/p' "$X/opt/aiverslag/kern/over.py" 2>/dev/null | head -1)
    echo "LabSentry is hier nog niet geïnstalleerd. Er is niets gewijzigd. Doe dit eerst en draai dan herstel.sh opnieuw:"
    echo "  curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | sudo ${V:+AIVERSLAG_VERSION=v$V }bash -s -- --yes"
    exit 1
  fi
fi
# ------------------------------------------------------------------ welke databanken, en zijn ze heel?
PY=/opt/aiverslag/venv/bin/python; [ -x "$PY" ] || PY=python3
VAN=(); NAAR=()
db_erbij() {   # $1 = bestand in de uitgepakte back-up, $2 = plaats op de server
  local i
  [ -f "$1" ] && [ ! -L "$1" ] || return 0
  [ "$(realpath "$1")" = "$(realpath "$X")${1#"$X"}" ] || return 0
  for i in "${VAN[@]}"; do [ "$i" != "$1" ] || return 0; done
  for i in "${NAAR[@]}"; do [ "$i" != "$2" ] || { echo "Let op: ${1#"$X"} in de back-up wordt niet gebruikt: $2 komt van een andere plaats."; return 0; }; done
  VAN+=("$1"); NAAR+=("$2")
}
db_eigen() {   # $1 = instelling, $2 = bestandsnaam: een databank met een eigen plaats (DB, WERK_DB)
  local s d
  s=$(env_uit "$ENVB" "$1"); map_ok "$s" || s="$BRON/$2"
  d=$(env_uit "$ENVD" "$1"); map_ok "$d" || d="$DOEL/$2"
  db_erbij "$X$s" "$d"
}
if [ -d "$X$BRON" ]; then
  db_eigen DB verslag2.db; db_eigen WERK_DB werk.db
  while IFS= read -r -d '' f; do db_erbij "$f" "$DOEL${f#"$X$BRON"}"; done < <(find "$X$BRON" -type f -name '*.db' -print0)
fi
if [ -d "$X/opt/aiverslag" ] && { [ "$ALLEEN" != 1 ] || [ ! -d "$X$BRON" ]; }; then       # oude indeling: databanken naast de code
  while IFS= read -r -d '' f; do
    if [ "$ALLEEN" = 1 ] && [ -d "$DOEL" ]; then db_erbij "$f" "$DOEL/${f##*/}"; else db_erbij "$f" "${f#"$X"}"; fi
  done < <(find "$X/opt/aiverslag" -type f -name '*.db' -print0)
fi
heel() {   # $1 = bestand, $2 = extra voor de URI: integrity_check, zonder iets anders te laden
  "$PY" -I - "$1" "${2:-}" <<'PYEIND'
import sqlite3, sys, urllib.parse
try:
    c = sqlite3.connect("file:" + urllib.parse.quote(sys.argv[1]) + "?mode=rw" + sys.argv[2], uri=True)
    r = c.execute("PRAGMA integrity_check").fetchone()[0]
    c.close()
except sqlite3.Error as ex:
    r = str(ex)
if r != "ok":
    print("    " + r.splitlines()[0][:200])
    sys.exit(1)
PYEIND
}
for i in "${!VAN[@]}"; do
  heel "${VAN[$i]}" || { echo "Gestopt: $(basename "${VAN[$i]}") in deze back-up is beschadigd. Er is niets gewijzigd; kies een andere back-up."; exit 1; }
done
[ "${#VAN[@]}" -gt 0 ] || echo "Let op: er zit geen databank in deze back-up."
for n in verslag2.db inzicht.db intel.db werk.db; do
  [ ! -f "$DOEL/$n" ] || [[ " ${NAAR[*]##*/} " == *" $n "* ]] || echo "Let op: $n zit niet in deze back-up. De huidige blijft staan en kan dus nieuwer zijn dan de rest."
done

# ------------------------------------------------------------------ alles stil: eerst wat iets kan starten, dan de diensten
actief() { systemctl list-units --plain --no-legend --state=active,activating,reloading,deactivating "$@" 2>/dev/null | awk '{print $1}'; }
mapfile -t LIEP < <(actief 'aiverslag-*.socket' 'aiverslag-*.path' 'aiverslag-*.timer' aiverslag-web.service aiverslag-meldwachter.service)
alles_stil() {
  local u
  for soort in socket path timer service; do
    while IFS= read -r u; do [ -z "$u" ] || systemctl stop "$u" 2>/dev/null || true; done < <(actief "aiverslag-*.$soort")
  done
}
alles_aan() {   # de vaste eenheden, wat ervoor liep en wat aan staat; de trap-socket vóór de meldwachter
  local u
  for u in $( { for p in /etc/systemd/system/aiverslag-*.socket; do echo "${p##*/}"; done
                echo aiverslag-web.service; echo aiverslag-meldwachter.service
                for p in /etc/systemd/system/aiverslag-*.timer /etc/systemd/system/aiverslag-*.path; do echo "${p##*/}"; done; } | awk '!z[$0]++'); do
    [ -f "/etc/systemd/system/$u" ] || continue
    case " aiverslag-web.service aiverslag-run.timer aiverslag-inzicht.timer aiverslag-werker.timer aiverslag-werker-nu.path ${LIEP[*]} " in
      *" $u "*) ;;
      *) systemctl is-enabled --quiet "$u" 2>/dev/null || continue ;;
    esac
    systemctl start "$u" || echo "Let op: $u startte niet (journalctl -u $u)"
  done
}
gebruikers() {   # processen die een van de databanken (of hun -wal/-shm) open hebben
  local d a=()
  for d in "${NAAR[@]}"; do a+=(-o -lname "$d" -o -lname "$d-wal" -o -lname "$d-shm"); done
  [ "${#a[@]}" -gt 0 ] || return 0
  find /proc/[0-9]*/fd -maxdepth 1 -type l \( "${a[@]:1}" \) 2>/dev/null | cut -d/ -f3 | sort -un \
    | while read -r p; do echo "    proces $p: $(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null | cut -c1-120)"; done
}
# een databank achter een koppeling van root staat eigenlijk elders: daar vervangen
for i in "${!NAAR[@]}"; do
  d=${NAAR[$i]}
  if [ -L "$d" ] && [ "$(stat -c %u "$d")" = "$(id -u)" ] && [ -f "$d" ]; then NAAR[i]=$(readlink -f "$d"); fi
done
alles_stil
for _ in 1 2 3 4 5; do G=$(gebruikers); [ -n "$G" ] || break; sleep 1; done
if [ -n "$G" ]; then
  echo "Gestopt: de databanken zijn nog in gebruik. Er is niets gewijzigd. Sluit dit eerst af en probeer opnieuw:"; echo "$G"
  alles_aan; exit 1
fi

# ------------------------------------------------------------------ de databanken wisselen
NOOD=/opt/aiverslag/backups/voor-herstel-$(date +%Y%m%d-%H%M%S)
STAND=klaarzetten
bij_fout() {
  local i d s
  case "$STAND" in
    klaar) ;;
    klaarzetten|wisselen)
      for i in "${!NAAR[@]}"; do
        d=${NAAR[$i]}; rm -f "$d.herstel"
        [ "$STAND" = wisselen ] || continue
        # alleen weg wat door dit herstel geplaatst is; staat er niets in de noodkopie, dan is de databank nog de oude
        [ ! -f "$NOOD$d.nieuw" ] || rm -f "$d" "$d-wal" "$d-shm" "$d-journal" "$NOOD$d.nieuw"
        for s in "" -wal -shm -journal; do [ ! -e "$NOOD$d$s" ] || mv -f "$NOOD$d$s" "$d$s" || echo "Let op: zet $NOOD$d$s zelf terug naar $d$s"; done
      done
      find "$NOOD" -depth -type d -empty -delete 2>/dev/null || true
      echo "Herstel MISLUKT: de databanken staan terug zoals ze waren."; alles_aan ;;
    *) echo "Herstel AFGEBROKEN na het terugzetten van de databanken; de diensten staan stil. De databanken van ervoor staan in $NOOD." ;;
  esac
  rm -rf "$T"
}
trap bij_fout EXIT; trap 'exit 1' INT TERM HUP
for i in "${!VAN[@]}"; do                       # eerst alles klaarzetten: een volle schijf valt hier op, vóór er iets weg is
  d=${NAAR[$i]}; mkdir -p "$(dirname "$d")"; rm -f "$d.herstel"
  cp -a "${VAN[$i]}" "$d.herstel"
  if [ -f "$d" ]; then chown --reference="$d" "$d.herstel"; chmod --reference="$d" "$d.herstel"
  else chown --reference="$(dirname "$d")" "$d.herstel"; fi
done
mkdir -p /opt/aiverslag/backups; mkdir -m 700 "$NOOD"
STAND=wisselen
for i in "${!NAAR[@]}"; do
  d=${NAAR[$i]}; mkdir -p "$NOOD$(dirname "$d")"
  # het hoofdbestand het laatst: de -wal hoort bij de oude databank en mag nooit naast de nieuwe staan
  for s in -wal -shm -journal ""; do [ ! -e "$d$s" ] && [ ! -L "$d$s" ] || mv "$d$s" "$NOOD$d$s"; done
  : > "$NOOD$d.nieuw"; mv "$d.herstel" "$d"
done
sync
for d in "${NAAR[@]}"; do heel "$d" "&immutable=1" || { echo "$d is na het terugzetten niet in orde."; exit 1; }; done
for d in "${NAAR[@]}"; do rm -f "$NOOD$d.nieuw"; done
# staan al op hun plaats: niet nog eens meekopiëren, en nooit een -wal of -shm uit het archief ernaast
for d in "$X$BRON" "$X/opt/aiverslag"; do
  [ ! -d "$d" ] || find "$d" \( -name '*.db' -o -name '*.db-wal' -o -name '*.db-shm' -o -name '*.db-journal' \) ! -type d -delete
done
STAND=rest

# ------------------------------------------------------------------ code, units en instellingen; dan de overige gegevens
if [ "$ALLEEN" != 1 ]; then
  # met een aparte datamap is de code van root, wat er ook in het archief staat
  [ -d "$X$BRON" ] && [ -d "$X/opt/aiverslag" ] && { chown -hR root:root "$X/opt/aiverslag"; chmod -R go-w "$X/opt/aiverslag"; }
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
if [ -d "$X$BRON" ]; then                          # ext40: gegevens los van de code
  mkdir -p "$DOEL" && cp -a "$X$BRON/." "$DOEL/"
  if id aiverslag >/dev/null 2>&1; then
    chown -hR aiverslag:aiverslag "$DOEL"
  fi
fi
systemctl daemon-reload
STAND=klaar
alles_aan
systemctl reload nginx 2>/dev/null || true
if [ -n "$(find "$NOOD" -type f 2>/dev/null | head -1)" ]; then
  echo "De databanken van vóór dit herstel staan in $NOOD (wissen mag als alles in orde is)."
else rm -rf "$NOOD"; fi
echo "Hersteld: ${#NAAR[@]} databank(en) nagekeken en teruggezet. Controleer met de 🩺 Zelftest."
