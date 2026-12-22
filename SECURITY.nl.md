# Beveiligingsbeleid

*[English](SECURITY.md)*

## Ondersteunde versies

Alleen de laatste vrijgave krijgt beveiligingsfixes. Werk bij via *Over & updates* of draai de laatste `aiverslag_install.sh`.

## Een kwetsbaarheid melden

Open **geen publieke issue** voor een beveiligingsprobleem. Gebruik de privémelding van GitHub:
*Security › Report a vulnerability* in deze repository. Vermeld de versie (*Over & updates*), wat je deed, wat er gebeurde en,
als het kan, een minimaal proof of concept. Je krijgt binnen 7 dagen antwoord; een fix voor een bevestigd probleem verschijnt
normaal binnen 30 dagen, en je wordt in de changelog vermeld tenzij je dat liever niet hebt.

## Controles

De recente vrijgaven zijn nagekeken in aparte securityreviews met AI; elke wijziging doorloopt securitytests, CodeQL en `pip-audit`.
Er heeft nog geen menselijke derde partij een audit van dit project gedaan.

## Reikwijdte en ontwerp

AI-verslag bewaart een OPNsense-API-sleutel en kan, met een schrijfsleutel, adressen blokkeren op je firewall. Behandel de server
als gevoelig.

- **Blootstelling op het netwerk.** De webdienst luistert op `127.0.0.1` achter nginx en is bedoeld voor je LAN. Wat hij van
  buitenaf (WAN) beantwoordt, hangt af van `WEB_WAN` (alleen lezen, alleen gekoppelde app, of open) en van een vertrouwde reverse
  proxy met forward-authenticatie (`WEB_PROXY_IPS`, standaard leeg). Opnames, exports, configuratieverschillen en zelf bijwerken
  zijn van buitenaf nooit bereikbaar zonder token van een gekoppelde app. Gebruik `WEB_WAN=open` niet op het internet.
- **Schrijfacties** vereisen dezelfde oorsprong en een CSRF-controle, en komen in een auditlog (*Systeem › Beveiliging*).
- **Zelf bijwerken** draait als root via een systemd-path-unit; het webproces schrijft alleen een aanvraagbestand en krijgt nooit
  root. De installer wordt via HTTPS gedownload uit de ingestelde GitHub-repository (`AIV_UPDATE_REPO`) en de sha256 wordt
  vóór het draaien vergeleken met die van de vrijgave.
- **Geheimen** staan alleen in `/etc/aiverslag.env` (alleen leesbaar voor root en de dienstgebruiker, bv. modus 0640). Ze
  verschijnen nooit in de webinterface, exports of logs.
- **Het lokale model** ziet logdata van je netwerk. Prompts gaan niet naar derden.

Buiten de reikwijdte: aanvallen waarvoor root op de AI-verslag-server of beheerderstoegang tot OPNsense nodig is, en bevindingen
in onderdelen van derden zonder werkend aanvalspad via AI-verslag (meld die bij de makers zelf).
