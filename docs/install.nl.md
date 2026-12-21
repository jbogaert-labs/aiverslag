# AI-verslag installeren

*[English](install.md)*

Deze handleiding installeert AI-verslag op een verse Debian 12/13- of Ubuntu 24.04-machine (VM of LXC-container) naast je
OPNsense-firewall. Dat duurt ongeveer 20 minuten, plus de tijd om een model te downloaden. Voer elk commando uit als root.

## Snelle installatie (één regel)

```bash
curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash
```

Het script ([`docs/install.sh`](install.sh)) toont deze machine naast de vereisten en vraagt bij een nieuwe installatie:

- de taal van meldingen en AI-verslagen (`en` of `nl`; de schermtaal kies je per browser);
- een DNS-naam waarmee je het opent (komt in `WEB_HOSTS` en in het certificaat);
- nginx met HTTPS (poort 80 en 443 moeten vrij zijn), of alleen `127.0.0.1:8088` voor je eigen reverse proxy;
- een weblogin (standaard: **geen** — iedereen die de server in je netwerk bereikt, kan het openen; voeg later `WEB_USER` /
  `WEB_PASS` toe in `/etc/aiverslag.env`);
- Ollama op deze machine, of het adres van een Ollama-server in je netwerk;
- het OPNsense-adres, de API-key en het secret (het secret wordt niet getoond terwijl je typt).

Met Enter sla je elke vraag over. Daarna haalt het `aiverslag_install.sh` van de laatste vrijgave met de sha256 binnen,
controleert die, bewaart een kopie in `/root/aiverslag-installer/` en voert hem uit. Hetzelfde commando opnieuw werkt bij.

Opties na `bash -s --`: `--stand` (tonen, niets veranderen), `--controle` (instellingen nakijken), `--terug` (laatste update
ongedaan maken), `--forceer`, `--snel`, `--host=naam`, `--login` (een weblogin maken), `--yes` (geen vragen).
Omgevingsvariabelen: `AIVERSLAG_VERSION=v1.8.4` (een vaste vrijgave), `AIV_TAAL`, `AIV_LOGIN`, `AIV_NGINX`, `AIV_OLLAMA`,
`OLLAMA`, `OPN_URL`, `OPN_KEY`, `OPN_SECRET`, `NONINTERACTIVE=1`, `AIV_SKIP_CHECKS=1`. Bijvoorbeeld zonder vragen:

```bash
curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | AIV_TAAL=nl OPN_URL=https://192.0.2.1 bash -s -- --yes
```

## Handmatige installatie (gecontroleerd bestand)

Elke vrijgave heeft een installer, `aiverslag_install.sh`, met de sha256 ernaast. Die bevat de volledige toepassing en verder
niets (geen oudere code, geen adressen uit iemands netwerk).

```bash
V=v1.8.4                                                   # de vrijgave die je wilt, zie de pagina Releases
curl -fLO https://github.com/jbogaert-labs/aiverslag/releases/download/$V/aiverslag_install.sh
curl -fLO https://github.com/jbogaert-labs/aiverslag/releases/download/$V/aiverslag_install.sh.sha256
sha256sum -c aiverslag_install.sh.sha256
sudo bash aiverslag_install.sh --stand                     # toont wat hij zal doen, verandert niets
sudo bash aiverslag_install.sh                             # installeert: pakketten, code, dienstgebruiker, units, HTTPS
nano /etc/aiverslag.env                                    # minstens OPN_URL, OPN_KEY, OPN_SECRET (zie stap 4 hieronder)
sudo bash aiverslag_install.sh --controle                  # controleert de instellingen
```

Een nieuwe installatie beschermt de webinterface met een login: gebruiker `admin` en een willekeurig wachtwoord in
`/root/aiverslag-login.txt` (alleen leesbaar voor root). Wijzigen: `WEB_USER` / `WEB_PASS` in `/etc/aiverslag.env`, daarna
`systemctl restart aiverslag-web`.

Opties als omgevingsvariabelen: `AIV_OLLAMA=1` installeert ook Ollama en haalt `MODEL` binnen; `AIV_NGINX=0` slaat nginx/HTTPS
over; `AIV_GEEN_APT=1` slaat `apt-get` over als je de pakketten zelf installeerde; `AIV_TAAL=nl` zet de servertaal op
Nederlands; `AIV_LOGIN=0` slaat de weblogin over; `--host=aiverslag.example.org` (of `AIV_HOST=`) laat die DNS-naam toe (`WEB_HOSTS`) en zet hem in het certificaat. Op een geïnstalleerde server **werkt** hetzelfde bestand **bij**: het maakt een back-up in
`/opt/aiverslag/backups/update-<tijd>/`, draait de zelftest en de rooktest en zet bij een fout alles terug. `--terug` maakt de
laatste update ongedaan, `--forceer` werkt ook bij als er lokaal bestanden gewijzigd zijn (die blijven in de back-up).

De stappen hieronder doen hetzelfde met de hand.

## 1. Pakketten en Ollama

```bash
apt update && apt install -y python3 python3-venv python3-pip nginx openssl git curl sqlite3
curl -fsSL https://ollama.com/install.sh | sh          # zie https://ollama.com/download voor andere mogelijkheden
ollama pull qwen3.5:9b && ollama pull qwen3.5:4b       # of een ander model naar keuze; zet MODEL= dan overeenkomstig
```

## 2. Code en virtualenv

```bash
git clone https://github.com/jbogaert-labs/aiverslag.git /tmp/aiverslag-src     # of pak een vrijgave-archief uit
mkdir -p /opt/aiverslag && cp -a /tmp/aiverslag-src/aiverslag/. /opt/aiverslag/
python3 -m venv /opt/aiverslag/venv
/opt/aiverslag/venv/bin/pip install -r /tmp/aiverslag-src/requirements.txt
```

## 3. Dienstgebruiker en datamap

De diensten draaien als gebruiker zonder rechten; data (databanken, verslagen, back-ups) staat buiten de code.

```bash
useradd --system --home /var/lib/aiverslag --shell /usr/sbin/nologin aiverslag
install -d -o aiverslag -g aiverslag -m 750 /var/lib/aiverslag
```

## 4. Instellingen

```bash
cp /tmp/aiverslag-src/systeem/aiverslag.env.example /etc/aiverslag.env
echo "AIV_DATA=/var/lib/aiverslag" >> /etc/aiverslag.env
echo "AIV_TAAL=nl" >> /etc/aiverslag.env                 # meldingen en AI-tekst in het Nederlands (standaard in de code: nl)
mkdir -p /opt/aiverslag/backups/nieuw && chmod 700 /opt/aiverslag/backups     # datapaden (DB, feeds, …) onder /var/lib/aiverslag
cd /opt/aiverslag && venv/bin/python -m kern.installatie verhuis /opt/aiverslag /var/lib/aiverslag /etc/aiverslag.env /opt/aiverslag/backups/nieuw
chown -R aiverslag:aiverslag /var/lib/aiverslag
chown root:aiverslag /etc/aiverslag.env && chmod 640 /etc/aiverslag.env
nano /etc/aiverslag.env                                  # minstens OPN_URL, OPN_KEY, OPN_SECRET
cd /opt/aiverslag && venv/bin/python -m kern.instellingen --controle --env /etc/aiverslag.env
```

Maak in OPNsense de API-sleutel aan onder *System › Access › Users* (een aparte gebruiker met leestoegang tot de firewall-, DNS-
en diagnosepagina's volstaat om te beginnen).

## 5. systemd-units

```bash
S=/tmp/aiverslag-src/systeem/systemd
cp $S/aiverslag-web.service $S/aiverslag-run.service $S/aiverslag-run.timer $S/aiverslag-inzicht.service \
   $S/aiverslag-inzicht.timer /etc/systemd/system/
for u in aiverslag-web aiverslag-run aiverslag-inzicht; do              # als dienstgebruiker, niet als root
  mkdir -p /etc/systemd/system/$u.service.d
  printf '[Service]\nUser=aiverslag\nGroup=aiverslag\n' > /etc/systemd/system/$u.service.d/gebruiker.conf
done
cd /opt/aiverslag
venv/bin/python -m kern.installatie werker /etc/systemd/system /opt/aiverslag /var/lib/aiverslag /etc/aiverslag.env
venv/bin/python -m kern.installatie meldwachter /etc/systemd/system /opt/aiverslag /var/lib/aiverslag /etc/aiverslag.env nee
venv/bin/python -m kern.installatie update /etc/systemd/system /opt/aiverslag /var/lib/aiverslag
chown aiverslag:aiverslag /var/lib/aiverslag/update
systemctl daemon-reload
systemctl enable --now aiverslag-web.service aiverslag-run.timer aiverslag-inzicht.timer aiverslag-werker.timer \
  aiverslag-werker-nu.path aiverslag-meldwachter.service aiverslag-update.path
```

## 6. HTTPS met nginx

```bash
cp /tmp/aiverslag-src/systeem/nginx/aiverslag /etc/nginx/sites-available/aiverslag
ln -sf /etc/nginx/sites-available/aiverslag /etc/nginx/sites-enabled/aiverslag
IP=192.168.1.10 NAME=aiverslag.example.org bash /opt/aiverslag/https_setup.sh    # adres van je server en eventueel een naam
nginx -t && systemctl reload nginx
```

Staat er een reverse proxy voor die zelf al HSTS stuurt (bijvoorbeeld Nginx Proxy Manager), draai het dan met `AIV_HSTS=0`,
zodat browsers de header niet dubbel krijgen.

Achter een reverse proxy: lees ook [Reverse proxy en toegang van buitenaf](reverse-proxy.md) en zet de proxy in `WEB_PROXY_IPS`.

`https_setup.sh` maakt een lokale CA en een servercertificaat. Installeer `https://<adres>/aiverslag-ca.crt` één keer op elk
toestel om de browserwaarschuwing kwijt te raken (nodig voor pushmeldingen op telefoons).

## 7. Eerste run

Open `https://<adres>/`; het *Stappenplan* (🗺️) toont wat ingesteld is en wat nog ontbreekt. Start een eerste analyse met
*Nu analyseren*. Het eerste uurverslag verschijnt na het volgende volle uur.

## Taal

De schermtaal volgt de browser (Nederlandstalige browsers krijgen Nederlands, alle andere Engels) en kies je per browser onder
*Over & updates*. Meldingen (ntfy, Telegram, webhook, e-mail, webpush) en wat de AI schrijft (verslagen, chat, uitleg) volgen
`AIV_TAAL` in `/etc/aiverslag.env`: `en` of `nl`. De installer zet `en` op een nieuwe server, of `nl` als de systeemtaal
Nederlands is. Logregels in het journal blijven Nederlands.

## Bijwerken en verwijderen

- Bijwerken: *Over & updates › Controleren op updates › Nu bijwerken*, of `sudo bash aiverslag_install.sh` uit een vrijgave.
- Verwijderen: `systemctl disable --now 'aiverslag-*'`, wis `/etc/systemd/system/aiverslag-*`, `/opt/aiverslag`,
  `/var/lib/aiverslag`, `/etc/aiverslag.env` en de nginx-site.
