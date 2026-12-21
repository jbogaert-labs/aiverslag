#!/bin/bash
# HTTPS voor het AI-verslag: eigen CA (10 jaar, beperkt tot eigen namen) + servercertificaat (825 dagen) + nginx als reverse proxy naar uvicorn (127.0.0.1:8088).
# Daarna: ca.crt 1x installeren op elk toestel (Windows/Android) -> https://IP werkt zonder waarschuwing en pushmeldingen kunnen.
# Opnieuw draaien mag: de CA blijft behouden, het servercertificaat wordt vernieuwd (bv. na IP- of naamwijziging).
set -e
IP="${IP:-$(hostname -I 2>/dev/null | awk '{print $1}')}"                     # adres waarop je het verslag opent
NAME="${NAME:-}"                                           # optionele naam (Unbound host override), mag ook niet bestaan
UPSTREAM="${UPSTREAM:-127.0.0.1:8088}"          # uvicorn
# HSTS: standaard aan (alleenstaande server). Staat er een reverse proxy voor die zelf HSTS zet (NPM, Traefik …), draai dan met
# AIV_HSTS=0, anders krijgt de browser de kop dubbel.
HSTS='add_header Strict-Transport-Security "max-age=31536000" always;'
[ "${AIV_HSTS:-1}" = 0 ] && HSTS='# HSTS: gezet door de reverse proxy ervoor (AIV_HSTS=0)'
D=/etc/ssl/aiverslag

apt-get install -y nginx openssl >/dev/null
mkdir -p $D && cd $D

chmod 711 $D                                     # alleen root ziet de lijst; ca.crt en server.crt blijven leesbaar

# 1. eigen CA (eenmalig). 1.8.4 (AV-09): de CA mag alleen certificaten maken voor privé-adressen, de eigen hostnaam, NAME en
#    AIV_CA_DOMEINEN (komma-gescheiden, bv. verslag.example.org): een gestolen sleutel kan zo geen andere websites nabootsen.
#    Een CA van vóór 1.8.4 blijft (anders moet je hem op elk toestel opnieuw installeren).
if [ ! -f ca.key ]; then
  NC="permitted;IP:10.0.0.0/255.0.0.0,permitted;IP:172.16.0.0/255.240.0.0,permitted;IP:192.168.0.0/255.255.0.0"
  NC="$NC,permitted;IP:100.64.0.0/255.192.0.0,permitted;IP:127.0.0.0/255.0.0.0,permitted;DNS:localhost,permitted;DNS:$(hostname)"
  for n in $NAME ${AIV_CA_DOMEINEN//,/ }; do [ -n "$n" ] && NC="$NC,permitted;DNS:$n"; done
  case "$IP" in 10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*|100.*|127.*) ;; *) [ -n "$IP" ] && NC="$NC,permitted;IP:$IP/255.255.255.255" ;; esac
  openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes -keyout ca.key -out ca.crt \
    -subj "/O=AI-verslag/CN=AI-verslag lokale CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "nameConstraints=critical,$NC"
  echo ">>> nieuwe CA gemaakt (alleen geldig voor: privé-adressen, localhost, $(hostname)${NAME:+, $NAME}${AIV_CA_DOMEINEN:+, $AIV_CA_DOMEINEN})"
fi

# 2. servercertificaat, ondertekend door de CA
openssl req -newkey rsa:2048 -sha256 -nodes -keyout server.key -out server.csr -subj "/O=AI-verslag/CN=$IP" 2>/dev/null
cat > server.ext <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:$IP,${NAME:+DNS:$NAME,}DNS:$(hostname),DNS:localhost,IP:127.0.0.1
EOF
# 825 dagen (de grens van Apple voor eigen CA's); aiverslag-tls-backup.timer maakt een nieuw zodra het binnen 30 dagen verloopt
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 825 -sha256 -extfile server.ext 2>/dev/null
cat server.crt ca.crt > fullchain.crt
chmod 600 ca.key server.key; chmod 644 ca.crt server.crt fullchain.crt
cp ca.crt /root/aiverslag-ca.crt

# 3. poort kiezen: 443, of 8443 als 443 al in gebruik is (door iets anders dan nginx)
PORT=443
if ss -ltnp | grep -E ':443 ' | grep -vq nginx; then PORT=8443; fi

# 4. nginx
cat > /etc/nginx/sites-available/aiverslag <<EOF
server {
    listen $PORT ssl;
    listen [::]:$PORT ssl;
    server_name $IP $NAME $(hostname) localhost;

    ssl_certificate     $D/fullchain.crt;
    ssl_certificate_key $D/server.key;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_session_cache   shared:aiverslag:5m;
    $HSTS
    client_max_body_size 2m;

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
    }
}
EOF
ln -sf /etc/nginx/sites-available/aiverslag /etc/nginx/sites-enabled/aiverslag
nginx -t
systemctl enable --now nginx >/dev/null 2>&1 || true
systemctl reload nginx

echo
echo "================================================================"
echo " Klaar:  https://$IP$( [ $PORT = 443 ] || echo :$PORT )/"
echo " CA-certificaat: /root/aiverslag-ca.crt  (ook via https://$IP:$PORT/aiverslag-ca.crt)"
openssl x509 -in server.crt -noout -subject -enddate -ext subjectAltName | sed 's/^/ /'
echo "================================================================"
