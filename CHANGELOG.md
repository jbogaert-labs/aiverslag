# Changelog

All notable changes to AI-verslag. Versions follow [Semantic Versioning](https://semver.org/); the internal "Inzicht" number
(for example 64.0) is shown next to each release. Format: [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

## [1.8.2] — Inzicht 67.0

### Security
- **Zelf bijwerken nam de repo over uit de aanvraag van de webdienst.** `zelfupdate.sh` draait als root, maar las de
  GitHub-repo uit `update/aanvraag.json`, en dat bestand schrijft de dienstgebruiker. Wie de webdienst overneemt, kon zo een
  eigen "installer" als root laten draaien. De repo komt nu alleen nog uit `AIV_UPDATE_REPO` in `/etc/aiverslag.env` (of de
  standaard `jbogaert-labs/aiverslag`); een andere repo in de aanvraag wordt geweigerd.
- `zelfupdate.sh` volgt geen symlinks meer in de map `update/` (status.json, aanvraag.json) en schrijft het live logboek alleen
  in een map van root.
- **De one-line installer maakte standaard geen weblogin.** Op Enter, of zonder terminal (`curl | bash` in een script), kwam
  er een server zonder login op het netwerk. Standaard is nu: wel een login (gebruiker `admin`, willekeurig wachtwoord in
  `/root/aiverslag-login.txt`); `AIV_LOGIN=0` slaat hem bewust over.
- **Python-pakketten bijgewerkt: 23 bekende kwetsbaarheden weg** (aiohttp 3.14.5, certifi 2026.11.20, dnspython 2.9.2,
  opentelemetry-api 1.46.1, plus FastAPI 0.168, Starlette 1.10, uvicorn 0.57 en de rest van de groep van Dependabot).
  `pip-audit -r requirements.txt` meldt niets meer. Getest op Python 3.11 en 3.13, met en zonder weblogin.
- **CodeQL** (`.github/workflows/codeql.yml`) scant Python, JavaScript en de workflows bij elke PR en elke week; de badge in de
  README wees naar een workflow die niet bestond.
- **Lekscan in CI:** `release/publiek.py --scan` loopt bij elke PR (geen interne adressen; eigen namen via het geheim
  `RELEASE_EIGEN`). Voorbeeldadressen staan in `.release-allow`. Een regel met een voorbeeld én een echt adres glipt niet meer
  door: wat `.release-allow` toelaat wordt uit de regel geknipt en de rest wordt opnieuw gescand.

### Fixed
- Stappenplan en instellingen meldden nog Inzicht 64.0; nu 67.0 zoals de rest. `docs/settings.md` en `docs/instellingen.md`
  opnieuw gegenereerd (de Engelse lijst toonde enkele standaardwaarden nog in het Nederlands).
- Uitleg van `V3_BEHEER_NAMEN` was te lang om te tonen (288 tekens, grens 260); ingekort in NL en EN.
- **Bijwerken faalde op elke server met een weblogin.** De rooktest die de installer na het plaatsen draait, stuurde bij de
  live-stroom (`/api/events`) geen login mee, kreeg 401 en dus zette de installer alles terug. Nieuwe installaties krijgen
  standaard een login, dus dit trof vooral hen. CI draait de rooktest nu ook met `WEB_USER`/`WEB_PASS`.
- Weigerpagina's en foutteksten zonder taalvoorkeur (curl, scripts, monitoring) volgen nu de servertaal (`AIV_TAAL`) in plaats
  van altijd Engels.
- Het vooraf ingevulde GitHub-issue van 🐞 Crashrapporten is nu in het Engels, zoals de publieke repo (was altijd Nederlands).
- CI controleert ook dat Stappenplan en Instellingen dezelfde Inzicht-versie tonen als de app.
- GitHub Actions bijgewerkt (checkout v7, setup-python v7, setup-node v7).

## [1.8.1] — Inzicht 67.0

### Fixed
- **De installer van 1.7.0 en 1.8.0 werkte op geen enkele server bij.** `kern/over.py` stond nog op Inzicht 64.0, en daaruit
  haalt `release/bouw_installer.py` de versie die de installer na het plaatsen controleert. De code meldt 67.0, dus de zelftest
  faalde altijd ("version 67.0 instead of 64.0") en de installer zette alles terug. `over.py` staat nu op 67.0.
- CI controleert voortaan dat `VERSIE` in `kern/over.py` gelijk is aan `APPVERSIE` in `v2/kern.py`, zodat een vrijgave met een
  installer die zichzelf afkeurt niet meer kan.

## [1.8.0] — Inzicht 67.0

### Added
- **Schakelaar tussen GUI V2 en de klassieke interface, rechtsboven.** In GUI V2 staat naast "live" een knop **⇄ V1**, in de
  klassieke interface rechtsboven een knop **⇄ GUI V2**. De keuze wordt per browser onthouden (koekje `aiv_gui`, een jaar) en
  gaat voor op `GUI` in `/etc/aiverslag.env`. Het menu "Klassieke interface" en Ctrl K gebruiken dezelfde schakelaar.

### Changed
- GUI V2 blijft de standaard op `/`. Stond er nog `GUI=klassiek` in `/etc/aiverslag.env` (van een oudere installatie), dan zet
  één klik op **⇄ GUI V2** het in die browser recht; haal de regel weg om het voor iedereen te veranderen.
- Nagekeken: elke API-oproep van de klassieke interface (`index.html` en alle 17 scripts, zoals de webdienst ze serveert) heeft
  een tegenhanger in GUI V2.

## [1.7.0] — Inzicht 66.0

### Added
- **🔄 Updates** (Systeem › Updates, ook te vinden via 🎛️ Instellingen): huidige en nieuwste versie, de changelog van elke
  vrijgave die je nog niet hebt (en van de versie die nu draait), zelf bijwerken met het **live logboek van de installer**
  (vult zich elke 1,5 s aan, ook terwijl de webdienst halverwege herstart), en de twee sponsorknoppen (💖 GitHub Sponsors en
  ☕ Buy Me a Coffee). Een vaste kaart legt uit hoe je bijwerkt als je **ClusterForge** gebruikt, waarom je dan niet hier mag
  bijwerken (ClusterForge draait de versie terug of laat de nodes met verschillende versies achter) en hoe je de server als
  beheerd door ClusterForge markeert, zodat de knop geblokkeerd is. `zelfupdate.sh` schrijft daarvoor een leesbare kopie van
  zijn logboek in `/var/log/aiverslag/zelfupdate.log` (root, 644; bewust niet in de map van de dienstgebruiker).
- **🐞 Crashrapporten** (Systeem › Crashrapporten): onopgevangen fouten van de webdienst (elke 500, ook buiten een verzoek),
  de werker en de interface zelf (JavaScript-fouten in de browser) met hun stacktrace, lokaal in `AIV_DATA/crash/`. Aan/uit,
  dezelfde fout telt op (hoogstens 200 verschillende), exporteren als `.md` en een **bug melden op GitHub** met een vooraf
  ingevuld issue (versie, systeem, laatste fout). Geheimen uit de omgeving (sleutels, tokens, wachtwoorden) worden `***`
  vóór ze op schijf komen. Van buitenaf zonder de gekoppelde app niet leesbaar.
- **🔕 Meldfilter** als tabblad in 🔔 Meldingen: wat er met elk bericht naar ntfy, Telegram en webhook gebeurde (meteen,
  dubbel, gebundeld, wacht nog), met de tellers en wanneer de volgende samenvatting komt. De API bestond al sinds Inzicht
  62.0, maar GUI V2 had er geen scherm voor: het enige stuk dat bij de overstap naar GUI V2 ontbrak.
- `.github/FUNDING.yml` (sponsorknop op GitHub) en een sjabloon voor bugmeldingen.

### Changed
- ℹ️ Over & updates toont beide sponsorknoppen (de Buy Me a Coffee-link stond nog leeg) en verwijst naar 🔄 Updates voor de
  changelog en het logboek. Het stappenplan linkt "Bijwerken" naar 🔄 Updates.
- De updatecontrole haalt de lijst vrijgaven op (één extra aanvraag naar GitHub) voor de changelog.

## [1.6.1] — Inzicht 64.0

### Fixed
- **De webdienst start weer op Python 3.11 (Debian 12).** Twee f-strings in `ext32.py` en `hunt.py` gebruikten schrijfwijze die
  pas vanaf Python 3.12 mag; op Debian 12 viel `app.py` daardoor bij het opstarten om met een `SyntaxError`. Debian 13 en
  Ubuntu 24.04 hadden er geen last van.
- **Over & updates toont de juiste versie.** `RELEASE` in `kern/over.py` stond sinds 1.4.0 stil, waardoor de app 1.4.0 meldde
  en altijd een "nieuwere" versie aanbood. Een nieuwe controle in CI houdt dit voortaan gelijk met deze changelog.

### Changed
- Opgeruimd zonder gedragswijziging: 62 ongebruikte imports en 6 ongebruikte variabelen weg (o.a. een vergeten `skip`-lijst
  in de back-up van `ext31.py`, de echte uitsluitingen staan een paar regels lager), en de oude proefscripts `probe3.py`,
  `probe4.py` en `probe7.py` verwijderd. Imports van eigen modules die mogelijk voor hun neveneffect geladen worden, blijven staan.

### Added
- **CI bij elke pull request** (`.github/workflows/ci.yml`): `ruff` (alleen echte fouten, zie `ruff.toml`), `bash -n` op alle
  scripts, de code compileren op Python 3.11 en 3.13, controleren dat de gecommitte GUI V2-build bij `gui2/app/src` hoort, en de
  webdienst starten met de volledige rooktest (`kern.rooktest --v2 … --v14`) ertegen, zonder OPNsense of Ollama.
- Dependabot: wekelijks een gegroepeerde PR voor de Python-pakketten en de GitHub Actions.

## [1.6.0] — Inzicht 64.0

### Changed
- **Rustiger navigatie in GUI V2: categorieën bovenaan, tabbladen links.** In plaats van één lange lijst van 43 tabbladen staat er
  onder de bovenbalk een categoriebalk (Overzicht, Analyse, Netwerk & bewaking, Beheer, AI, Systeem); links zie je alleen de
  tabbladen van de gekozen categorie. Een categorie onthoudt welk tabblad je er het laatst open had, en toont de som van de
  badges van haar tabbladen (bv. open incidenten), zodat je niets mist in een andere categorie. De groep "V5" is opgegaan in
  Netwerk & bewaking, AI en Systeem. Alle panelen, links (`#…`), Ctrl K en het "Meer"-menu op gsm blijven werken zoals voorheen.

## [1.5.0] — Inzicht 64.0

### Changed
- **Minder vals alarm over je eigen reverse proxy's.** Een toestel met `nginx`, `haproxy`, `traefik`, `caddy`, `npm` of `proxy` in
  zijn naam, alias of beschrijving telt nu als beheertoestel voor `scan_intern` en `lateraal`: een proxy spreekt voor zijn werk veel
  interne backends aan, en dat werd telkens een incident "interne scan / laterale beweging" met noodmelding. C2, malware en
  lijst-IP's blijven gewoon tellen. Nieuwe instelling `V3_BEHEER_NAMEN` (`"nginx,proxy=scan_intern,lateraal; zabbix=scan_intern"`,
  `geen` = uit). Werkt ook voor de detectie "probeert veel andere interne apparaten" en de quarantaineknop.

## [1.4.0] — Inzicht 64.0

### Added
- **The rest of the server in English.** About 900 more fixed texts are now in the English catalogue: the titles,
  explanations and advice of findings from every collector and detector (devices, DNS, CrowdSec, Zenarmor, certificates,
  uptime, configuration rules, performance, network, inspector, threat intel, root causes), the self-test and roadmap
  lines, the knowledge rules ("Nothing needed."), setting units, playbook buttons, validation errors of the API and the
  alert-policy messages. Notifications, e-mail and the pages the server shows follow `AIV_TAAL`, the panels follow the
  language of the browser.
- **One-line installer:** `curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash` (`docs/install.sh`). It shows
  the machine next to the requirements; on a new install it asks the language, a DNS name, nginx/HTTPS (and checks ports 80
  and 443), a web login (default: none), Ollama and the OPNsense API key; then it downloads the installer of the latest
  release, checks its sha256, keeps a copy in `/root/aiverslag-installer/` and runs it. Running it again updates. Options after
  `bash -s --` (`--stand`, `--controle`, `--terug`, `--login`, `--yes`, …); `AIVERSLAG_VERSION` pins a release.
- Documentation site https://docs.jbogaert.be/aiverslag/ (English and Dutch), published by `.github/workflows/docs.yml`.

### Changed
- README and install guide: the one-line installer first; the manual install with a verified file stays.
- Panels: text from the server with clickable addresses (`rich()`: titles, explanations, actions, causes) now goes through
  the English catalogue as a whole before the addresses become links; free text written by the AI stays as it is. Text that
  was drawn before the catalogue arrived is translated as soon as it is loaded.
- The AI investigation of an item (🔍) is translated line by line (verdict, sources, earlier findings).

### Not translated (on purpose)
- Prompts and instructions for the AI, tool descriptions for the analyst, regular expressions, SQL, generated scripts and
  systemd units, the README inside an export package, and log lines in the journal (`journalctl`) stay Dutch.

## [1.3.0] — Inzicht 64.0

### Added
- **Server messages in both languages.** About 440 texts that the server itself sends to the screen are now in the English
  catalogue: error messages of the API, permission tips ("Give the API user the privilege …"), the status lines in the
  notification log, notification titles, the self-test steps, the roadmap and the setting groups, types and units.
- Pages the server shows directly to a browser (unknown host name, refused from outside, the app pairing page) follow the
  language of that browser: the `aiv_taal` cookie set by the interface, otherwise `Accept-Language`. `AIV_TAAL` still decides the
  language of notifications and of what the AI writes.
- English settings reference: `docs/settings.md` (`python -m kern.instellingen --lijst --taal en`). The README links to it; the
  Dutch `docs/instellingen.md` stays.
- Android app: the widget description and the remaining fixed texts (alarm screen, status lines) in English and Dutch.

### Fixed
- Translation of messages with a technical tail, such as `invalid certificate: <error>`: the part after the colon no longer
  blocks the translation of the fixed text in front (same rule in the browser and on the server).

## [1.2.1] — Inzicht 64.0

### Fixed
- Release workflow: the installer is attached to the release again (the leak scan runs when publishing, not on the release).

## [1.2.0] — Inzicht 64.0

### Security
- **Login by default on new installs.** The installer sets user `admin` with a random password, stored in
  `/root/aiverslag-login.txt` (mode 600), instead of leaving the web interface open to the whole network. `AIV_LOGIN=0` skips it.
  Existing installs are not changed. The smoke test logs in when `WEB_USER`/`WEB_PASS` are set.

### Fixed
- Installer: `--host=name` / `AIV_HOST` adds your DNS name to `WEB_HOSTS` and the certificate; the final text says how otherwise.
  The "unknown host name" page follows `AIV_TAAL`.
- Self-test and the CrowdSec panel answer at once with "not configured" when no OPNsense API key is set, instead of hanging on
  the example address until a gateway time-out.

### Added
- **Fully bilingual (English/Dutch).** New setting `AIV_TAAL` (`en`/`nl`) for everything the server sends or the AI writes:
  ntfy, Telegram, webhook, e-mail and web push notifications, reports, chat and explanations. New installations get `en`
  (`nl` with a Dutch system language); existing servers keep Dutch.
- All setting explanations, detection and root-cause texts and server messages shown in the panels are translated.
- The classic view (`/klassiek`) is translated with the same catalogue.
- Dutch versions of the install guide and security policy (`docs/install.nl.md`, `SECURITY.nl.md`).

### Changed
- `https_setup.sh`: `AIV_HSTS=0` leaves the HSTS header to a reverse proxy in front (no double header).

### Security (Android app)
- A pairing link (`aiverslag://pair?...`) no longer pairs automatically: the app shows the address and you tap *Pair* yourself.
- The CA certificate is first fetched with a normal HTTPS check. If the server uses its own CA, you must tick that you compared
  the fingerprint with *📱 App* on your PC (or scan the QR code, which carries the fingerprint).
- User-installed CA certificates are no longer trusted app-wide; the server's own CA is pinned at pairing. Phones that relied on
  a CA installed in Android get one notification asking to pair once more.
- The server certificate's host name (SAN/CN) is now checked, and the JavaScript bridges check the page the WebView really shows.

- *Instant alerts* use the new stream `/api/app/events` (same light stream, but under `/api/app/` so a forward-auth proxy such
  as Authentik in front of the server no longer blocks it). Older servers fall back to `/api/events`. The app no longer follows
  a proxy's login redirect silently and shows "proxy asks for login" instead.

### Added (Android app)
- English texts (notifications, alarm screen, widget, setup and offline pages); Dutch phones keep Dutch.
- GitHub Actions workflow `android-app` builds the APK with `app/bouw.sh` (real signing key only from repository secrets).

## [1.1.0] — Inzicht 64.0

### Added
- **One-command installer** for new servers and updates (`aiverslag_install.sh`, attached to every release with its sha256):
  installs packages, code, service user, hardened systemd units and HTTPS; updates with backup, self-test, smoke test and
  automatic rollback (`--stand`, `--controle`, `--terug`, `--forceer`).
- **Every panel in English** (Dutch browsers keep Dutch; switch under *About & updates*). Texts written by the server or the AI
  (reports, setting explanations, roadmap details) stay in Dutch for now.

### Changed
- Android app setup: no default server address any more; type your own or scan the QR code under *📱 App*.
- Example SSH commands in the panels use `root@aiverslag` instead of a host name from the author's network.

### Fixed
- *Exposure* listed threat-list sources as "[object Object]"; it now shows the address and the list.
- abuse.ch moved its downloads (the old URLs answer 410 Gone): URLhaus and ThreatFox now use the v2 exports with your free
  Auth-Key (`ABUSECH_KEY`, from auth.abuse.ch). Without a key these two feeds are switched off cleanly instead of failing every
  6 hours; the key never appears in stored URLs, errors or the interface.
- The nightly backup (run as the service user) cannot read the TLS private keys by design. A new root timer
  (`aiverslag-tls-backup.timer`, daily) keeps a separate copy in `/opt/aiverslag/backups/tls/` and in `BACKUP_KOPIE`; the
  self-test no longer warns when that copy is recent, and `herstel.sh` says where to find it.
- `/.well-known/security.txt` (RFC 9116); contact via `AIV_SECURITY_CONTACT` or private reporting on GitHub.
- Management devices (`V3_BEHEER`, this server) no longer raise a lateral-movement emergency alert in the hourly report and
  never get a quarantine button in an emergency alert.
- Outbound pass rules on the WAN interface (direction out, internal source, or a destination such as 1.1.1.1 or package
  mirrors) are no longer reported as "newly reachable from the internet".
- The update check shows "no public release yet" instead of an error while the release repository does not exist.

## [1.0.0] — Inzicht 64.0

First public release.

### Added
- **About & updates** panel: version, licence, source link, Buy Me a Coffee, language choice, and self-update to the latest
  GitHub release (installer verified with sha256, run as root through `aiverslag-update.path`; the web service never gets root).
  Self-update is disabled with step-by-step instructions when the installation is managed by ClusterForge
  (`AIV_BEHEERD_DOOR=clusterforge`).
- **English and Dutch** interface. English by default, Dutch for Dutch-language browsers; the shell and *About* are translated,
  the other panels follow in later releases.
- Optional daily update check (`AIV_UPDATE_AUTO=1`, off by default). No telemetry.
- One notification per outage when several monitors go down together; monitors down for longer than a day close silently and
  appear under *Uptime › Down for a long time*, where you can re-test them or decommission them in bulk.
- Learned noise in the hourly report, quieter internal-block and DNS-top findings, SMART temperature no longer a disk error.

### Changed
- No addresses, domains or names of the author's network remain as defaults in the code. Existing installations keep their
  behaviour: the installer moves the old defaults into `/etc/aiverslag.env` (`WEB_PROXY_IPS`, `DOMEINEN`, `WAN_IP`,
  `V3_BEHEERDERS`, `NETWORK_NOTES`) when they are not set there yet.
- Licensed under AGPL-3.0-or-later.

### Known limitations
- Most panels are still in Dutch only (translated in 1.1.0).
- The Android app's first-run screen still suggests an example address from the author's network (fixed in 1.1.0).
