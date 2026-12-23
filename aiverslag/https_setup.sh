#!/bin/bash
# HTTPS voor LabSentry: eigen CA (10 jaar, beperkt tot eigen namen) + servercertificaat (825 dagen) + nginx als reverse proxy naar uvicorn (127.0.0.1:8088).
# Daarna: ca.crt 1x installeren op elk toestel (Windows/Android) -> https://IP werkt zonder waarschuwing en pushmeldingen kunnen.
# Opnieuw draaien mag: de CA blijft behouden, het servercertificaat wordt vernieuwd (bv. na IP- of naamwijziging).
set -e
IP="${IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"                     # adres waarop je het verslag opent
NAME_GEGEVEN=${NAME+ja}
NAME="${NAME:-}"                                           # optionele naam (Unbound host override); niet meegegeven = de naam van het vorige certificaat
UPSTREAM="${UPSTREAM:-127.0.0.1:8088}"          # uvicorn
# HSTS: standaard aan (alleenstaande server). Staat er een reverse proxy voor die zelf HSTS zet (NPM, Traefik …), draai dan met
# AIV_HSTS=0, anders krijgt de browser de kop dubbel.
HSTS='add_header Strict-Transport-Security "max-age=31536000" always;'
[ "${AIV_HSTS:-1}" = 0 ] && HSTS='# HSTS: gezet door de reverse proxy ervoor (AIV_HSTS=0)'
D=${AIV_SSL_DIR:-/etc/ssl/aiverslag}
NGX=${AIV_NGINX_DIR:-/etc/nginx}
CAKOPIE=${AIV_CA_KOPIE:-/root/aiverslag-ca.crt}
# taal van de uitvoer: AIV_TAAL uit de omgeving of uit /etc/aiverslag.env (en of nl)
TAAL="${AIV_TAAL:-$(sed -n 's/^AIV_TAAL=//p' "${AIV_ENV:-/etc/aiverslag.env}" 2>/dev/null | tail -1 | tr -d "\"' ")}"
T() { if [ "$TAAL" = en ]; then printf '%s\n' "$2"; else printf '%s\n' "$1"; fi; }        # T "Nederlands" "English"

if [ "${AIV_GEEN_APT:-0}" != 1 ] && ! { command -v nginx && command -v openssl; } >/dev/null 2>&1; then apt-get install -y nginx openssl >/dev/null; fi
command -v nginx >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 \
  || { T "nginx en openssl zijn nodig: installeer ze eerst." "nginx and openssl are needed: install them first." >&2; exit 1; }
mkdir -p $D && cd $D
HOST=$(hostname)
if [ -z "$NAME_GEGEVEN" ] && [ -f server.crt ]; then       # een nieuwe run zonder NAME= mag de naam niet uit het certificaat halen (NAME= leeg doet dat wel)
  NAME=$(openssl x509 -in server.crt -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/^ *DNS://p' \
    | grep -E '^[A-Za-z0-9.*-]+$' | grep -vxF -e localhost -e "$HOST" | tr '\n' ' ' | sed 's/ *$//' || true)
fi

# Past een naam of adres binnen wat de CA mag ondertekenen (nameConstraints)? Een CA van vóór 1.8.4 heeft geen beperking.
privaat() { case "$1" in 10.*|192.168.*|127.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0 ;; esac; return 1; }
beperking() { openssl x509 -in ca.crt -noout -ext nameConstraints 2>/dev/null | tr ',' '\n' | tr -d ' ' | grep -E '^(DNS|IP):' || true; }
dns_past() {
  local n p
  [ -n "$NCS" ] || return 0
  n=$(printf '%s' "$1" | tr 'A-Z' 'a-z')
  while IFS= read -r p; do
    case "$p" in DNS:*) p=$(printf '%s' "${p#DNS:}" | tr 'A-Z' 'a-z'); case "$n" in "$p"|*".$p") return 0 ;; esac ;; esac
  done <<< "$NCS"
  return 1
}
ip_past() { [ -z "$NCS" ] || privaat "$1" || grep -qxF "IP:$1/255.255.255.255" <<< "$NCS"; }
if [ -f ca.key ] && [ -f ca.crt ]; then
  NCS=$(beperking); FOUT=""
  for n in $NAME ${AIV_CA_DOMEINEN//,/ }; do dns_past "$n" || FOUT="$FOUT $n"; done
  [ -z "$IP" ] || ip_past "$IP" || FOUT="$FOUT $IP"
  if [ -n "$FOUT" ] && [ "${AIV_NIEUWE_CA:-0}" != 1 ]; then
    T "De bestaande CA mag geen certificaat maken voor:$FOUT. Er is niets gewijzigd." "The existing CA cannot sign a certificate for:$FOUT. Nothing was changed." >&2
    T "Maak een nieuwe CA door dit opnieuw te draaien met AIV_NIEUWE_CA=1. Installeer daarna ca.crt opnieuw op elk toestel." \
      "Create a new CA by running this again with AIV_NIEUWE_CA=1. Then install ca.crt again on every device." >&2
    exit 1
  fi
  if [ "${AIV_NIEUWE_CA:-0}" = 1 ]; then
    OUD="oud-$(date +%Y%m%d%H%M%S)"; mkdir -m 700 "$OUD" && mv ca.key ca.crt "$OUD/"
    T ">>> oude CA bewaard in $D/$OUD: installeer de nieuwe ca.crt op elk toestel" ">>> old CA kept in $D/$OUD: install the new ca.crt on every device"
  fi
fi

chmod 711 $D                                     # alleen root ziet de lijst; ca.crt en server.crt blijven leesbaar

# 1. eigen CA (eenmalig). 1.8.4 (AV-09): de CA mag alleen certificaten maken voor privé-adressen, de eigen hostnaam, NAME en
#    AIV_CA_DOMEINEN (komma-gescheiden, bv. verslag.example.org): een gestolen sleutel kan zo geen andere websites nabootsen.
#    Een CA van vóór 1.8.4 blijft (anders moet je hem op elk toestel opnieuw installeren).
if [ ! -f ca.key ]; then
  NC="permitted;IP:10.0.0.0/255.0.0.0,permitted;IP:172.16.0.0/255.240.0.0,permitted;IP:192.168.0.0/255.255.0.0"
  NC="$NC,permitted;IP:100.64.0.0/255.192.0.0,permitted;IP:127.0.0.0/255.0.0.0,permitted;DNS:localhost,permitted;DNS:$HOST"
  for n in $NAME ${AIV_CA_DOMEINEN//,/ }; do [ -n "$n" ] && NC="$NC,permitted;DNS:$n"; done
  if [ -n "$IP" ] && ! privaat "$IP"; then NC="$NC,permitted;IP:$IP/255.255.255.255"; fi
  openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes -keyout ca.key -out ca.crt \
    -subj "/O=LabSentry/CN=LabSentry lokale CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,$NC" 2>"$D/openssl.log" || { cat "$D/openssl.log" >&2; exit 1; }
  rm -f "$D/openssl.log"
  EIGEN="localhost, $HOST${NAME:+, $NAME}${AIV_CA_DOMEINEN:+, $AIV_CA_DOMEINEN}"
  T ">>> nieuwe CA gemaakt (alleen geldig voor: privé-adressen, $EIGEN)" ">>> new CA created (only valid for: private addresses, $EIGEN)"
fi

# 2. servercertificaat, ondertekend door de CA. Een hostnaam die na het maken van de CA veranderde, past niet meer: die blijft weg, want
#    één naam buiten de beperking maakt het hele certificaat ongeldig.
NCS=$(beperking)
SAN="IP:$IP,IP:127.0.0.1,DNS:localhost"
for n in $NAME ${AIV_CA_DOMEINEN//,/ }; do case ",$SAN," in *",DNS:$n,"*) ;; *) SAN="$SAN,DNS:$n" ;; esac; done
if dns_past "$HOST"; then case ",$SAN," in *",DNS:$HOST,"*) ;; *) SAN="$SAN,DNS:$HOST" ;; esac
else T ">>> de hostnaam $HOST staat niet in het certificaat: de CA is gemaakt voor andere namen (AIV_NIEUWE_CA=1 maakt een nieuwe CA)" \
       ">>> the host name $HOST is not in the certificate: the CA was made for other names (AIV_NIEUWE_CA=1 creates a new CA)"; fi
openssl req -newkey rsa:2048 -sha256 -nodes -keyout server.key -out server.csr -subj "/O=LabSentry/CN=$IP" 2>/dev/null
cat > server.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$SAN
EOF
# 825 dagen (de grens van Apple voor eigen CA's); aiverslag-tls-backup.timer maakt een nieuw zodra het binnen 30 dagen verloopt
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 825 -sha256 -extfile server.ext 2>/dev/null
openssl verify -CAfile ca.crt server.crt >/dev/null || { T "Het nieuwe certificaat past niet bij de CA." "The new certificate does not match the CA." >&2; exit 1; }
cat server.crt ca.crt > fullchain.crt
chmod 600 ca.key server.key; chmod 644 ca.crt server.crt fullchain.crt
cp ca.crt "$CAKOPIE"

# 3. poort kiezen: 443, of 8443 als 443 al in gebruik is (door iets anders dan nginx)
PORT=443
if ss -ltnp | grep -E ':443 ' | grep -vq nginx; then PORT=8443; fi

# http → https op poort 80, tenzij een ander programma die poort gebruikt; IPv6 alleen als de kernel het heeft
HTTP80=1
if ss -ltnp | grep -E ':80 ' | grep -vq nginx; then HTTP80=0; fi
IF6=${AIV_IF_INET6:-/proc/net/if_inet6}
V6() { [ ! -e "$IF6" ] || printf '\n    listen [::]:%s;' "$1"; }
DOEL="https://\$host"; [ "$PORT" = 443 ] || DOEL="https://\$host:$PORT"

# 4. nginx
# HTTP/2: een browser opent anders hoogstens zes verbindingen per server, en elk open tabblad houdt er één bezet voor de live-stroom.
# Vanaf nginx 1.25.1 is het een eigen regel; daarvoor staat het bij listen.
H2=""; H2REGEL=""
if nginx -V 2>&1 | grep -q http_v2_module; then
  NV=$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')
  if [ "$(printf '%s\n' 1.25.1 "$NV" | sort -V | head -1)" = 1.25.1 ]; then H2REGEL="
    http2 on;"; else H2=" http2"; fi
fi
cat > "$NGX/sites-available/aiverslag" <<EOF
server {
    listen $PORT ssl$H2;$(V6 "$PORT ssl$H2")$H2REGEL
    server_name $IP $NAME $(hostname) localhost;

    ssl_certificate     $D/fullchain.crt;
    ssl_certificate_key $D/server.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_session_cache   shared:aiverslag:5m;
    $HSTS
    server_tokens off;
    client_max_body_size 2m;
    gzip on;                                        # de live-stroom (text/event-stream) staat er bewust niet bij
    gzip_proxied any;
    gzip_vary on;
    gzip_min_length 1024;
    gzip_types application/json application/javascript text/css image/svg+xml;

    # CA downloaden voor telefoons: https://$IP:$PORT/aiverslag-ca.crt (1x de waarschuwing wegklikken)
    location = /aiverslag-ca.crt { alias $D/ca.crt; default_type application/x-x509-ca-cert; }

    location / {
        proxy_pass http://$UPSTREAM;
        proxy_http_version 1.1;
        proxy_set_header Host \$http_host;            # met poort: nodig voor de Origin-controle van het verslag
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$http_connection;
        proxy_buffering off;                            # chat/analyse-voortgang direct doorgeven
        proxy_read_timeout 900s;
        error_page 502 503 504 @herstart;
    }

    # tijdens een herstart of een update: een korte uitleg die zichzelf ververst, in plaats van een kale foutpagina
    location @herstart {
        default_type "text/html; charset=utf-8";
        return 503 '<!doctype html><meta name="viewport" content="width=device-width"><meta http-equiv="refresh" content="5"><title>LabSentry</title><body style="font-family:sans-serif;background:#111;color:#eee;padding:24px"><h1>LabSentry</h1><p>LabSentry is starting. This page tries again every 5 seconds.</p><p lang="nl">LabSentry start op. Deze pagina probeert het elke 5 seconden opnieuw.</p>';
    }
}
EOF
if [ "$HTTP80" = 1 ]; then
  cat >> "$NGX/sites-available/aiverslag" <<EOF

# http://… stuurt door naar https; het CA-certificaat is hier ook te halen (een telefoon krijgt dan geen waarschuwing)
server {
    listen 80;$(V6 80)
    server_name $IP $NAME $(hostname) localhost;
    location = /aiverslag-ca.crt { alias $D/ca.crt; default_type application/x-x509-ca-cert; }
    location / { return 301 $DOEL\$request_uri; }
}
EOF
fi
ln -sf "$NGX/sites-available/aiverslag" "$NGX/sites-enabled/aiverslag"
# zonder IPv6 in de kernel weigert nginx de standaardsite van de distributie (listen [::]:80), en dan start er niets. Die site gaat dan uit,
# alleen als ze nog precies die van het pakket is; het bestand zelf blijft staan.
STD="$NGX/sites-enabled/default"
if [ ! -e "$IF6" ] && [ -L "$STD" ] && grep -qE '^[[:space:]]*listen[[:space:]]+\[::\]' "$STD" 2>/dev/null; then
  if dpkg-query -W -f '${Conffiles}\n' nginx-common 2>/dev/null | grep -qF "/etc/nginx/sites-available/default $(md5sum < "$STD" | cut -d' ' -f1)"; then
    rm -f "$STD"
    T ">>> deze machine heeft geen IPv6: de standaardsite van nginx is uitgezet (sites-available/default blijft staan)" \
      ">>> this machine has no IPv6: the default site of nginx was turned off (sites-available/default stays)"
  else
    T ">>> deze machine heeft geen IPv6: haal de regels 'listen [::]:…' uit $STD als nginx hieronder een fout geeft" \
      ">>> this machine has no IPv6: remove the lines 'listen [::]:…' from $STD if nginx reports an error below"
  fi
fi
nginx -t
systemctl enable --now nginx >/dev/null 2>&1 || true
systemctl reload nginx

echo
echo "================================================================"
ADRES="https://$IP$( [ $PORT = 443 ] || echo :$PORT )"
CAURL="$ADRES/aiverslag-ca.crt"; [ "$HTTP80" = 0 ] || CAURL="http://$IP/aiverslag-ca.crt"
T " Klaar:  $ADRES/" " Done:  $ADRES/"
T " CA-certificaat: $CAKOPIE  (ook via $CAURL)" " CA certificate: $CAKOPIE  (also at $CAURL)"
openssl x509 -in server.crt -noout -subject -enddate -ext subjectAltName | sed 's/^/ /'
echo "================================================================"
