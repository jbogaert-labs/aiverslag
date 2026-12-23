# LabSentry installeren

*[English](install.md)*

Deze handleiding installeert LabSentry op een verse Debian 12/13- of Ubuntu 24.04-machine (VM of LXC-container) naast je
OPNsense-firewall. Dat duurt enkele minuten, plus de tijd om een model te downloaden. Voer elk commando uit als root.

## Snelle installatie (één regel)

```bash
curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash
```

Op een kale Debian: eerst `apt install curl`; als root laat je `sudo` weg in de commando's hieronder.

Het script ([`docs/install.sh`](install.sh)) toont deze machine naast de vereisten en vraagt bij een nieuwe installatie:

- de taal van meldingen en AI-verslagen (`en` of `nl`; de schermtaal kies je per browser);
- een DNS-naam waarmee je het opent (komt in `WEB_HOSTS` en in het certificaat);
- nginx met HTTPS (poort 80 en 443 moeten vrij zijn), of alleen `127.0.0.1:8088` voor je eigen reverse proxy;
- een weblogin (standaard: **ja** — gebruiker `admin` met een willekeurig wachtwoord in `/root/aiverslag-login.txt`; antwoord `n`
  om dat over te slaan, dan kan iedereen die de server in je netwerk bereikt het openen);
- Ollama op deze machine, of het adres van een Ollama-server in je netwerk;
- het OPNsense-adres, de API-key en het secret (het secret wordt niet getoond terwijl je typt).

Met Enter kies je de standaard van een vraag, of sla je ze over. Daarna haalt het `aiverslag_install.sh` van de laatste vrijgave met de sha256 binnen,
controleert die, bewaart een kopie in `/root/aiverslag-installer/` en voert hem uit. Hetzelfde commando opnieuw werkt bij.

Opties na `bash -s --`: `--stand` (tonen, niets veranderen), `--controle` (instellingen nakijken), `--terug` (laatste update
ongedaan maken), `--forceer`, `--snel`, `--host=naam`, `--login` (een weblogin maken), `--yes` (geen vragen).
Omgevingsvariabelen: `AIVERSLAG_VERSION` (de tag van een vaste vrijgave in plaats van de laatste), `AIV_TAAL`, `AIV_LOGIN`, `AIV_NGINX`, `AIV_OLLAMA`,
`OLLAMA`, `OPN_URL`, `OPN_KEY`, `OPN_SECRET`, `NONINTERACTIVE=1`, `AIV_SKIP_CHECKS=1`. Bijvoorbeeld zonder vragen:

```bash
curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | AIV_TAAL=nl OPN_URL=https://192.0.2.1 bash -s -- --yes
```

## Handmatige installatie (gecontroleerd bestand)

Elke vrijgave heeft een installer, `aiverslag_install.sh`, met de sha256 ernaast. Die bevat de volledige toepassing en verder
niets (geen oudere code, geen adressen uit iemands netwerk).

```bash
curl -fLO https://github.com/jbogaert-labs/aiverslag/releases/latest/download/aiverslag_install.sh
curl -fLO https://github.com/jbogaert-labs/aiverslag/releases/latest/download/aiverslag_install.sh.sha256
sha256sum -c aiverslag_install.sh.sha256
sudo bash aiverslag_install.sh --stand                     # toont wat hij zal doen, verandert niets
sudo bash aiverslag_install.sh                             # installeert: pakketten, code, dienstgebruiker, units, HTTPS
nano /etc/aiverslag.env                                    # minstens OPN_URL, OPN_KEY, OPN_SECRET (zie stap 4 hieronder)
sudo bash aiverslag_install.sh --controle                  # controleert de instellingen
```

Een nieuwe installatie beschermt de webinterface met een login: gebruiker `admin` en een willekeurig wachtwoord in
`/root/aiverslag-login.txt` (alleen leesbaar voor root). Kies zelf een naam en wachtwoord met `sudo bash /opt/aiverslag/weblogin.sh`: dat
vraagt ze in de terminal en herstart de webdienst. Gekoppelde telefoons blijven gekoppeld.

Is er nog geen login, bijvoorbeeld op een installatie van vóór 1.8.4? Het bijwerken meldt dat. `AIV_LOGIN=1` (installatie met één
regel: `--login`) maakt er een tijdens het bijwerken.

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

Laat LabSentry het certificaat van de firewall controleren, zodat niemand onderweg de API-sleutel kan lezen. Dit toont de
vingerafdruk en de regel voor `/etc/aiverslag.env`; vergelijk de vingerafdruk eerst met *System › Trust › Certificates*. Het werkt ook
met het zelfgetekende certificaat van OPNsense en met een IP-adres. Vernieuw je dat certificaat, zet dan de nieuwe vingerafdruk (de
zelftest toont hem).

```bash
cd /opt/aiverslag && venv/bin/python -m kern.tls https://192.0.2.1        # het adres van je firewall
```

## 5. systemd-units

```bash
S=/tmp/aiverslag-src/systeem/systemd
cp $S/aiverslag-web.service $S/aiverslag-run.service $S/aiverslag-run.timer $S/aiverslag-inzicht.service \
   $S/aiverslag-inzicht.timer /etc/systemd/system/
cd /opt/aiverslag
: > /tmp/props                                                          # welke afscherming deze machine ondersteunt
for p in NoNewPrivileges=yes PrivateTmp=yes ProtectSystem=strict ProtectHome=yes ProtectKernelTunables=yes ProtectKernelModules=yes \
         ProtectControlGroups=yes RestrictSUIDSGID=yes LockPersonality=yes; do
  systemd-run --wait --quiet --collect -p $p -p User=aiverslag /bin/true && echo $p >> /tmp/props
done
AIV_ENV=/etc/aiverslag.env venv/bin/python -m kern.installatie afscherming /etc/systemd/system aiverslag /var/lib/aiverslag /tmp/props
venv/bin/python -m kern.installatie werker /etc/systemd/system /opt/aiverslag /var/lib/aiverslag /etc/aiverslag.env
venv/bin/python -m kern.installatie meldwachter /etc/systemd/system /opt/aiverslag /var/lib/aiverslag /etc/aiverslag.env nee
venv/bin/python -m kern.installatie update /etc/systemd/system /opt/aiverslag /var/lib/aiverslag
venv/bin/python -m kern.installatie tls-backup /etc/systemd/system /opt/aiverslag /var/lib/aiverslag /etc/aiverslag.env
venv/bin/python -m kern.installatie web-koppen /etc/systemd/system
venv/bin/python -m kern.installatie schrijfpaden /etc/systemd/system /etc/aiverslag.env
chown aiverslag:aiverslag /var/lib/aiverslag/update
systemctl daemon-reload
systemctl enable --now aiverslag-web.service aiverslag-run.timer aiverslag-inzicht.timer aiverslag-werker.timer \
  aiverslag-werker-nu.path aiverslag-run-nu.path aiverslag-inzicht-nu.path aiverslag-meldwachter.service \
  aiverslag-update.path aiverslag-tls-backup.timer
bash /opt/aiverslag/weblogin.sh                           # weblogin; zonder kan iedereen op je netwerk LabSentry openen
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
toestel om de browserwaarschuwing kwijt te raken (nodig voor pushmeldingen op telefoons). `http://<adres>/` stuurt door naar HTTPS en
biedt het certificaat ook aan, op `http://<adres>/aiverslag-ca.crt`. Een installatie van vóór deze doorverwijzing krijgt ze door
`https_setup.sh` opnieuw te draaien; de CA blijft dezelfde.

De CA mag alleen privé-adressen ondertekenen en de namen waarmee ze gemaakt is (plus `AIV_CA_DOMEINEN=example.org`, op dat moment
meegegeven). Voor een andere naam draai je het script met `NAME=<nieuwe naam> AIV_NIEUWE_CA=1`: het bewaart de oude CA in
`/etc/ssl/aiverslag/oud-<tijd>/` en maakt een nieuwe, en je installeert de nieuwe `ca.crt` één keer op elk toestel. Zonder
`AIV_NIEUWE_CA=1` stopt het zonder iets te wijzigen.

## 7. Eerste run

Open `https://<adres>/`; de *Zelftest* (🩺) toont wat werkt en wat nog ontbreekt. Start een eerste analyse met
*Nu analyseren*. Het eerste uurverslag verschijnt na het volgende volle uur.

## Taal

De schermtaal volgt de browser (Nederlandstalige browsers krijgen Nederlands, alle andere Engels) en kies je per browser onder
*Over & updates*. Meldingen (ntfy, Telegram, webhook, e-mail, webpush) en wat de AI schrijft (verslagen, chat, uitleg) volgen
`AIV_TAAL` in `/etc/aiverslag.env`: `en` of `nl`. De installer zet `en` op een nieuwe server, of `nl` als de systeemtaal
Nederlands is. Logregels in het journal blijven Nederlands.

## Uitgaande verbindingen

Logs, prompts en verslagen blijven op je eigen netwerk, en er is geen telemetrie. LabSentry gebruikt het internet wel hiervoor:

| Wat | Waar | Wat er verstuurd wordt | Uitzetten |
|---|---|---|---|
| Dreigingslijsten | abuse.ch, Spamhaus, Emerging Threats, OpenPhish, CISA KEV, Have I Been Pwned (lijst van datalekken) en andere | niets: het haalt lijsten op | `V4_INTEL=0` voor de meeste |
| Land en netwerkeigenaar van adressen | db-ip.com, iptoasn.com | niets: het opzoeken zelf gebeurt lokaal | `INZ_GEO=0` |
| Kans dat een lek misbruikt wordt | FIRST.org (EPSS) | CVE-nummers | `V4_EPSS=0` |
| Werkt het internet | ping naar 1.1.1.1 | niets | `V5_BEWAKING_INTERNET=0` |

Shodan InternetDB kan tonen welke poorten en lekken het internet op je publieke adres ziet. Op een nieuwe installatie staat dit uit;
`INZ_SHODAN=1` zet het aan, en dan gaat je publieke adres naar Shodan. Een bestaande installatie houdt wat ze had: daar staat het aan,
tenzij er `INZ_SHODAN=0` in `/etc/aiverslag.env` staat.

Alleen als je de instelling invult: je eigen domeinen (`DOMEINEN`) worden opgezocht bij crt.sh, rdap.org en publieke DNS-servers; met
een sleutel voor CrowdSec CTI of AbuseIPDB, of met GreyNoise aan (`V5_GREYNOISE=1`), worden verdachte externe adressen daar opgezocht; en meldingen gaan naar het
ntfy-, Telegram-, e-mail- of webhookadres dat je instelt. LabSentry kijkt alleen naar een nieuwe versie als je op de knop drukt,
tenzij je `AIV_UPDATE_AUTO=1` zet.

## Bijwerken en verwijderen

- Bijwerken: *Over & updates › Controleren op updates › Nu bijwerken*, of `sudo bash aiverslag_install.sh` uit een vrijgave.
- Verwijderen, met alle gegevens en de lokale back-ups (het toont de lijst en vraagt eerst bevestiging):

  ```bash
  curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash -s -- --uninstall
  ```

  Of `sudo bash aiverslag_install.sh --uninstall` met de installer van een vrijgave. `--keep-data` houdt de gegevens, de back-ups,
  de instellingen en de certificaten; een latere installatie neemt ze weer op. Met de hand is het hetzelfde als:

  ```bash
  systemctl stop 'aiverslag-*'
  systemctl disable $(systemctl list-unit-files 'aiverslag-*' --no-legend | awk '{print $1}')
  rm -rf /etc/systemd/system/aiverslag-* /opt/aiverslag /var/lib/aiverslag /var/log/aiverslag \
         /etc/aiverslag.env /etc/ssl/aiverslag /root/aiverslag-ca.crt /root/aiverslag-login.txt \
         /root/aiverslag-installer /var/lib/systemd/timers/stamp-aiverslag-* \
         /etc/nginx/sites-enabled/aiverslag /etc/nginx/sites-available/aiverslag
  userdel aiverslag
  systemctl daemon-reload && systemctl reload nginx
  ```

  Verwijder ook de CA van LabSentry van de toestellen waarop je ze installeerde. nginx, Python en Ollama blijven staan.
