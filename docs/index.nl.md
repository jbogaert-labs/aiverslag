# LabSentry

Een lokale AI-beveiligingsanalist voor je OPNsense-netwerk: hij volgt je toestellen, verkeer en logs, en schrijft een
helder verslag van wat ertoe doet. Je logs verlaten je netwerk nooit: de AI draait op je eigen Ollama-server. Wat hij
wel van het internet haalt, staat in [Uitgaande verbindingen](install.nl.md#uitgaande-verbindingen).

## Installeren in één regel

Op een Debian 12/13- of Ubuntu 24.04-server, VM of LXC-container:

```bash
curl -fsSL https://docs.jbogaert.be/labsentry/install.sh | bash
```

Het kijkt je machine na, stelt een paar vragen (met Enter sla je er een over), haalt de installer van de laatste vrijgave
binnen, controleert de sha256 en voert hem uit. Opnieuw uitvoeren werkt bij. Meer: [Installatie](install.md).

## Meer

- [Installatie](install.md): de installer in één regel, de opties, en de handmatige installatie stap voor stap.
- [Instellingen](instellingen.md): elke instelling in `/etc/aiverslag.env`, met de standaardwaarde en uitleg.
- [Broncode en vrijgaven](https://github.com/jbogaert-labs/labsentry) · [Changelog](https://github.com/jbogaert-labs/labsentry/blob/main/CHANGELOG.md)
