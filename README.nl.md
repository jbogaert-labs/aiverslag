<p align="center">
  <img src="docs/assets/logo.svg" alt="AI-verslag" width="96">
</p>

<h1 align="center">AI-verslag</h1>

<p align="center">
  <b>Een lokale AI-beveiligingsanalist voor je OPNsense-netwerk: hij volgt je toestellen, verkeer en logs, en schrijft een helder verslag van wat ertoe doet.</b><br>
  <a href="README.md">English</a> · Nederlands
</p>

<p align="center">
  <a href="https://github.com/jbogaert-labs/aiverslag/releases"><img src="https://img.shields.io/github/v/release/jbogaert-labs/aiverslag?include_prereleases" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/jbogaert-labs/aiverslag" alt="Licentie"></a>
  <!-- Geactiveerd na de beveiligingstestronde:
  <a href="https://scorecard.dev/viewer/?uri=github.com/jbogaert-labs/aiverslag"><img src="https://api.scorecard.dev/projects/github.com/jbogaert-labs/aiverslag/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/jbogaert-labs/aiverslag/actions/workflows/codeql.yml"><img src="https://github.com/jbogaert-labs/aiverslag/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://www.bestpractices.dev/projects/PROJECT_ID"><img src="https://www.bestpractices.dev/projects/PROJECT_ID/badge" alt="OpenSSF Best Practices"></a>
  -->
</p>

<p align="center">
  <a href="docs/install.nl.md"><b>📖 Documentatie</b></a> ·
  <a href="https://github.com/orgs/jbogaert-labs/discussions">💬 Vragen & ideeën</a> ·
  <a href="https://github.com/sponsors/Jonasz1996">💖 Sponsor</a> ·
  <a href="https://buymeacoffee.com/jbogaertlabs">☕ Trakteer me op een koffie</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/soc.png" alt="AI-verslag beveiligingsoverzicht (voorbeelddata)" width="900">
</p>

<details>
<summary>Meer schermafbeeldingen (voorbeelddata)</summary>

| | |
|---|---|
| ![Verslag](docs/assets/screenshots/report.png) | ![Incidenten](docs/assets/screenshots/incidents.png) |
| ![Toestellen](docs/assets/screenshots/devices.png) | ![Blootstelling](docs/assets/screenshots/exposure.png) |

</details>

> [!WARNING]
> **Vroeg stadium.** AI-verslag bewaakt elke dag mijn eigen netwerk, maar een AI-analyse kan fout zijn: ze kan dingen missen en vals alarm geven. Gebruik het als assistent, niet als je enige beveiliging. Lees de [changelog](CHANGELOG.md) voor je bijwerkt.

## Belangrijkste functies

- **AI-verslag elk uur** in gewone taal: wat er gebeurde, wat nieuw is, wat actie vraagt, met een tweede mening tegen ruis.
- **Draait met een lokaal AI-model** (Ollama, bv. via [Lokale AI](https://github.com/jbogaert-labs/lokale-ai)): je logs verlaten je netwerk nooit.
- **Incidenten** met ernst, vertrouwen, bewijs en rustige meldingen (geen alarmstormen).
- **Detecties**: poortscans, laterale beweging, C2- en phishingcontact, DNS-tunnels, ARP-spoofing, treffers op dreigingslijsten.
- **Toestellen en verkeer**: overzicht van alles op je netwerk, wie met wie praat, en een netwerkkaart.
- **Blootstelling**: open poorten, diensten die van op internet bereikbaar zijn en bekende kwetsbaarheden (Shodan, CISA KEV).
- **Bewaking en configuratie**: uptimecontroles, SNMP, Proxmox, OPNsense-configuratieversies en verschillen.
- **Meldingen** via ntfy, Telegram, webhook, e-mail, webpush en de Android-app.
- Interface in het Engels en Nederlands, ingebouwd **Over & updates** (zelf bijwerken met sha256-controle).

## Snel starten

Op een Debian 12/13- of Ubuntu 24.04-server, VM of LXC-container:

```bash
curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash
```

Op een kale Debian: eerst `apt install curl`; als root laat je `sudo` weg in de commando's hieronder.

Het script toont je machine naast de vereisten en vraagt de taal, een DNS-naam, HTTPS, een weblogin, Ollama en je
OPNsense-API-sleutel (met Enter sla je elke vraag over). Daarna haalt het de installer van de laatste vrijgave binnen, controleert
de sha256 en voert hem uit: Python, nginx met HTTPS, een dienstgebruiker en afgeschermde systemd-units. Open daarna het adres
dat hij toont. Hetzelfde commando opnieuw werkt bij; je instellingen in `/etc/aiverslag.env` worden nooit overschreven. Opties
na `bash -s --`, bv. `curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash -s -- --stand` (toont wat hij zou doen).
Liever eerst zelf het bestand nakijken? Zie de [handmatige installatie](docs/install.nl.md#handmatige-installatie-gecontroleerd-bestand).

## Vereisten

| | Minimum | Aanbevolen |
|---|---|---|
| Firewall | OPNsense met een API-sleutel (alleen lezen volstaat om te beginnen) | een schrijfsleutel voor blokkeeracties |
| CPU | 2 kernen (amd64) | 4 kernen |
| RAM | 2 GB (zonder het AI-model) | 4 GB |
| Schijf | 10 GB | 20 GB + logbewaring |
| Software | Debian 12/13 of Ubuntu 24.04, Python 3.11+, systemd, nginx (wordt voor je geïnstalleerd) | Python 3.13 |
| AI | een Ollama-server (lokaal of op je netwerk) | een GPU voor snellere verslagen (`qwen3.5:9b` vraagt ongeveer 8 GB) |

Zonder Ollama blijven verzamelen, detecties en meldingen werken; alleen de AI-verslagen en de chat vallen weg.
Optionele bronnen: CrowdSec, Zenarmor, Maltrail, Proxmox, SNMP-toestellen, Omada/TP-Link-switches.

## Documentatie

[Installatie](docs/install.nl.md) ·
[Alle instellingen](docs/instellingen.md) ·
[Beveiliging](SECURITY.nl.md) ·
[Changelog](CHANGELOG.md)

## Beveiliging

Een kwetsbaarheid gevonden? Open **geen** publieke issue, maar meld ze privé zoals beschreven in [SECURITY.nl.md](SECURITY.nl.md).

## Steun het project

AI-verslag is gratis. Heb je er iets aan, dan kan je me [💖 sponsoren op GitHub](https://github.com/sponsors/Jonasz1996) of [☕ trakteren op een koffie](https://buymeacoffee.com/jbogaertlabs). Zo blijven de updates komen.

## Over dit project

Gebouwd door een systeembeheerder als homelab-hobby, ontwikkeld met hulp van AI (Claude) en dagelijks getest op een Proxmox-cluster met meerdere nodes.
De code is grotendeels "gevibecodet" met Claude: ik ontwerp, test en draai het, de AI schrijft het meeste van de code. Bekijk het zoals elk jong project voor je het belangrijke gegevens toevertrouwt.

## Licentie

[GNU AGPL-3.0](LICENSE). Je mag het gebruiken, aanpassen en delen; bied je een aangepaste versie aan als dienst, dan moet je je aanpassingen ook delen.
