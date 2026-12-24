# Changelog

All notable changes to LabSentry. Versions follow [Semantic Versioning](https://semver.org/); releases up to 1.8.5 also
list the internal "Inzicht" number. Format: [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Added
- **Check the certificate of the firewall, also a self-signed one on an IP address.** `INZ_OPN_VERIFY` accepts the SHA-256 fingerprint
  of the certificate (`sha256:…`). No API key is sent to another certificate. A new installation shows the fingerprint and asks to
  confirm it; on an existing one nothing changes until you set it, and the self-test shows the line to add. `PVE_VERIFY`, `ZBX_VERIFY`,
  `INZ_CS_VERIFY` and `INZ_MT_VERIFY` accept a fingerprint too.
- `zenpush.py` on the firewall can check the certificate of LabSentry: set `ca` (the LabSentry CA) or `vingerafdruk` (SHA-256) in
  `zenpush.json`. Without it nothing changes; `zenpush.py --test` shows how to turn it on. Copy the new script to the firewall yourself.

### Changed
- The text and HTML exports and the descriptions of the systemd services say LabSentry instead of the old name. File names and service
  names stay the same.
- The repository is now `jbogaert-labs/labsentry` and the documentation is at https://docs.jbogaert.be/labsentry/. Installations keep
  updating without a change, also with the old name in `AIV_UPDATE_REPO`; GitHub forwards it.
- **A new installation no longer asks Shodan about your public address.** `INZ_SHODAN=1` turns it on. Existing installations keep what they
  had. `INZ_SHODAN=0` now also stops the check of the hourly analysis and of *Refresh now*, not only the exposure map.
- Numbers and dates follow the language of the screen: `1.6` in English, `1,6` in Dutch.
- The manual installation steps now give the same result as the installer: hardened services, *Analyse now*, the backup of the TLS keys,
  a web login and the language of notifications and AI reports.
- The installation guide lists every outgoing connection, what is sent and how to turn it off.
- The thresholds for a port scan, blocked devices and internal scans count per 3 hours, also when the first analysis after a standstill
  catches up on more. One blocked packet per hour for a day is no longer a port scan.
- The backup now contains every `aiverslag-*` systemd unit with your own changes to it, which units are enabled, and a `WERK_DB` that is
  stored outside the data folder. `herstel.sh` uses the configured `AIV_DATA`, `DB` and `WERK_DB`.
- All parts reach OPNsense through one client.
- `INZ_CS_VERIFY` now applies to every connection with the CrowdSec LAPI. Not set, each part keeps doing what it did. It and
  `INZ_MT_VERIFY` also accept a CA file, and `true`, `ja` or `aan` now turn verification on.
- The self-test reports an `OPN_URL` with `http://` as an error, and also looks at CrowdSec and Maltrail.
- The self-test has a new line "Database maintenance": it warns when the nightly clean-up of `inzicht.db` has not succeeded for two days.
- `verslag2.db` and `werk.db` are made smaller once a month when more than a quarter of the file is empty. They never shrank after a peak.
- More old data is cleaned up: CrowdSec CTI answers after 90 days, closed hypotheses after 180 days, expired extra evidence, old
  suppressions, and connections between devices that have not been seen for 90 days, unless you marked them as fine.
- A schema change reaches `inzicht.db` and `intel.db` completely, and a database from a newer version is reported.

### Fixed
- On a machine without IPv6 the installation finished without HTTPS, because the default site of nginx does not start there. That site is
  now turned off when it was never changed. When HTTPS fails, the installer says so instead of "open https://…".
- Screens without data no longer say that all is well: they say that there is no data yet.
- Texts that were still Dutch, or half Dutch, in the English interface.
- Texts and rules that assumed one particular network: a fixed port for a download client, the DNS servers of one provider, and "in Belgium"
  in a question to the AI.
- A threat list that could not be updated is reported as such in the log, and the self-test says how to get Ollama when it is not installed.
- "Marked as normal" for a device or a kind of alert also rejected findings of the AI hunt about other devices: 192.0.2.1 reached
  192.0.2.10 there too.
- When the AI judgement failed while a virus was found, another threat of the same run stayed silent for 7 days without being reported.
- Several emergency pushes that reached no device are all sent again; the newest used to replace the others. The warning that LabSentry
  no longer runs is tried again too.
- `BACKUP_KOPIE` may be a folder directly under the root, such as `/backup`. For a system folder the installer and the self-test say
  that another folder is needed.
- Two backups at the same time (the nightly one and "Create now") wait for each other instead of breaking each other off.
- A monitored device that is on but rarely talks through the firewall is no longer reported as offline: it gets a ping first.
- VLAN policy: a floating rule without "quick" no longer hides the pass rule below it.
- A failed GeoIP or ASN download no longer counts as done; it shows as a failed step and is tried again after an hour.
- When a run catches up after a standstill and the firewall log is longer than `LOG_LIMIT`, the self-test says how many hours are missing.
- Labels that stayed Dutch in the English interface, and the language check that did not see them.
- **Restoring a backup could damage a database or silently bring back the old data.** `herstel.sh` left the alert watcher running and the
  old `-wal` files in place. It now checks the databases in the backup first, stops everything that uses them, refuses to continue while
  another process has one open, and checks them again afterwards. If something fails, the previous databases are put back.
- `herstel.sh` keeps all previous databases in `/opt/aiverslag/backups/voor-herstel-<time>/`, not only `verslag2.db`.
- An update copies the databases to its backup folder first (of the last update only, and only with enough free disk space). Rolling back
  no longer claims that everything is as before: it says that the databases keep their contents and where the copy is.
- The weekly restore test reports databases that are missing from the backup. It said "ok" with three of the four missing.
- A database that cannot be copied consistently now makes the backup fail with its name, instead of saving a possibly damaged copy.
- `True`, `JA` or `Aan` in a TLS setting was read as the path of a CA file.
- With `REQUESTS_CA_BUNDLE` set, a connection without verification failed on a self-signed certificate.
- The curl example of a fix uses the CA file from `INZ_OPN_VERIFY` instead of `-k`.
- The 10-minute task no longer keeps `inzicht.db` locked while it waits for the firewall, CrowdSec or Maltrail. Saving a label or
  releasing a device could fail in the meantime.
- Nightly maintenance could be skipped forever on a slow system, so the database kept growing. Overdue maintenance now runs first.
- The check for blocked devices reads one day of the firewall log instead of two weeks. Performance and policy queries are faster too.
- `BEWAAR_STATS_D` and `V5_ANALIST_BEWAAR_D` had no effect above 14 and 90 days. They now do what the documentation says.
- Two processes that start at the same time after an update no longer stop with "duplicate column name".
- Push notifications no longer lock the database while they are being sent.
- The live list no longer skips detections when more than 40 arrive in the same second.
- The web service keeps answering everyone while one request waits for a slow firewall, push service or lookup.
- The live drawer can be used again on phones and laptops: it has a close button, and a click beside it closes it.
- More than six open tabs work: the nginx configuration uses HTTP/2. It also compresses the data and shows a short page while LabSentry
  starts. An existing installation gets this by running `https_setup.sh` again.
- The interface and the last data stay available while the service restarts or updates.
- A tab that was open during an update loads the new version by itself; screens could no longer be opened there.
- An answer that stalls halfway ends in a message instead of a screen that keeps loading. A damaged link opens a screen.
- Chat: the answer still arrives after a short interruption or after a visit to another screen, and a link with a question asks it once.
- Settings and lists fit on a phone, charts and lists are clearer for a screen reader, and the page title comes back after an emergency
  alert.
- A request with an unusable body gets a clear refusal instead of a crash report.

## [1.10.0]

Your own look, and a round of fixes for detection, notifications and settings.

### Added
- **Your own look**, in Settings › Appearance: an accent colour from the palette or any other colour, a background image and a logo, for
  everyone who opens this installation. The background can be dimmed or switched off without losing the image. Colours are adjusted per
  theme so text stays readable. Without a choice nothing changes. The light, dark and automatic theme can be chosen there too.

### Changed
- The gatekeeper judges every candidate for an emergency alert separately. Only what is named in the message counts as reported; the
  others are assessed again instead of staying silent for a week.
- An empty or wrong number in `/etc/aiverslag.env` no longer stops the web service and the analysis: the default applies, and Settings
  shows the wrong value.

### Fixed
- **"Marked as normal" reached other devices.** Addresses were compared as text, so marking 192.0.2.10 as normal also lowered threats of
  192.0.2.1. Whole addresses are compared now.
- An emergency push that reached no device was not tried again for 24 hours. It is now sent again in the next runs.
- A fix that the firewall or CrowdSec refused was recorded as done and the item disappeared for a day. The item stays open.
- With more than 12 configuration changes in one run the newest were never recorded. The rest now follows in the next run.
- Blocked devices: a rule for one protocol (such as ICMP) or for IPv6 only no longer counts as a full block, and the tooltip of the
  keep-free loop no longer shows an error that has been resolved.
- VLAN policy: a block rule for one port no longer hides the pass rule below it, a pass rule for one port says which part it allows, and
  floating rules go before interface rules.
- Exposed ports: port forwards with a wide range, a port alias or a service name are recognised.
- A monitored device that is switched off is reported in time, instead of when its DHCP lease expires.
- "CrowdSec does not block it" is no longer said when the blocklist could not be read.
- A device that talks to more than 60 countries is not reported as new in the same countries every run.
- The evidence check no longer asks the AI about the same lowered item every run, and no longer repeats its note.
- The live event list no longer skips events when many arrive at once.
- Running `https_setup.sh` again without `NAME=` keeps the name of the current certificate.
- A network score of 0 now raises the threat level like any other low score.

## [1.9.2]

A reliability release: what happens when an installation, a backup, a notification or an analysis is interrupted.

### Added
- `RUN_INHAAL_U` (default 24): how many hours of firewall log the first analysis catches up on after a standstill. It was always 3 hours.
  If the standstill was longer, the self-test says how many hours were not assessed.
- `AIV_NIEUWE_CA=1` for `https_setup.sh`: creates a new local CA and keeps the old one.

### Changed
- After a successful update the installer keeps the 5 newest update backups, 3 rollback snapshots and downloaded installers, and 10 logs.
  The nightly backups are not touched.
- An update needs 1 GB of free disk space instead of the space for a new installation.
- `--host` during an update says that it only applies to a new installation.

### Fixed
- **HTTPS after a name change.** `https_setup.sh` made a certificate that browsers rejected when the name or the host name was not covered
  by the existing CA. A new name is now refused with an explanation, and a changed host name is left out of the certificate.
- **A failed notification is sent again.** It used to count as delivered, so a repeat was dropped as a duplicate. Every channel is tried
  separately: a broken ntfy server no longer stops Telegram or the webhook.
- **An installation that stopped halfway can be completed** by running the installer again.
- **A failed update also restores the Python packages**, not only the code.
- **Backup copies to another folder** (`BACKUP_KOPIE`) failed because the service was not allowed to write there. The installer now
  gives access to that folder, and the self-test reports a failed copy.
- A backup is built next to the other backups instead of in `/tmp`, and only gets its name when it is complete.
- `herstel.sh` on an empty server explains that LabSentry must be installed first, instead of stopping halfway.
- `BACKUP_HOUDEN=0` kept every backup; it now keeps the newest one.
- The notice about a new version disappears right after the update.
- Addresses in `V4_ARP_VIP` are also ignored when the firewall itself reports the address change.
- Location data, forecasts and maintenance that failed are retried in the next round instead of the next day.
- "Clear all" is refused while an analysis is running, because that analysis would write its old results back.
- The web service starts without OPNsense settings, and the inspector says which package to install when `ssh-keygen` is missing.
- A required field inside a collapsed section opens when a form cannot be sent.
- **English interface:** more than 300 texts that stayed Dutch are translated, among them labels, self-test details and findings.
- Alerts and SNMP traps keep coming in while an update waits for a running analysis. The self-update may take three hours.

## [1.9.1]

Makes the web login work together with Authentik and with a monitor on the server itself, and stops several false critical incidents.

### Added
- **Choose your own web login.** `sudo bash /opt/aiverslag/weblogin.sh` asks for a user name and password in the terminal and turns the
  login on. Paired phones stay paired.

### Fixed
- **No second login after Authentik.** With `WEB_AUTHENTIK_GEHEIM` set, a visitor who passed Authentik does not get the web login on top
  of it. From outside, that combination was refused before.
- A monitor on the server can read `/api/inzicht/ping` (version and state, no data) when a web login is set.
- **No incident on the word of the AI alone.** When the AI text mentions malware, command-and-control or exfiltration, an item only gets
  that label if the measurements or a detection support it. Antivirus finds and other hard detections are judged as before.
- A contact with a reputation list (Spamhaus, Emerging Threats) of more than a week ago no longer counts as evidence, for example an old
  BitTorrent peer. Contacts with known command-and-control addresses still count for 30 days.
- **An upload peak names where that hour's data went**, with the amount, instead of the largest destination of the past weeks. If the
  destination was not measured, the message says so. A peak to your own servers is not reported.

## [1.9.0]

AI-verslag is now called **LabSentry**. Nothing changes in how you install, update or configure it.

### Changed
- **New name: LabSentry.** The interface, the notifications, the installer, the Android app and the documentation use it, in English and
  Dutch. The repository, folders, services, settings and the Android package keep their technical name `aiverslag`, so an update needs
  no migration, bookmarks keep working and paired phones stay paired.
- Existing firewall rules made by the quarantine and the honeypot keep their description, so they are still recognised.
- New screenshots in the README.
- The overview shows the phases of an incident by their full name.

## [1.8.6]

A cleaner first run, a complete English interface and better use on a phone, plus security hardening after a separate AI-assisted
security review of 1.8.5. Behind a reverse proxy? Read the upgrade notes at the end.

### Added
- **Uninstall.** `aiverslag_install.sh --uninstall` (also through the one-line installer) shows what it will remove, asks for
  confirmation and removes the services, the code, the data and the service user. `--keep-data` keeps the data, backups and settings.
- `http://` on port 80 now redirects to HTTPS and offers the CA certificate, instead of showing the default nginx page.
- The overview says *Not connected yet* and shows a grey level until the first data arrives, instead of a green "normal".
- The self-test has two new states: *not applicable* (for example CrowdSec, Zenarmor or a GPU you do not have) and *not yet run*.
- Self-test line *Security › Own CA*: reports a local CA that was created before 1.8.4 and is not limited to your own names.
- The self-test warns when backups are copied elsewhere without encryption (`BACKUP_WACHTWOORD`).
- **Warning when there is no web login.** Installations from before 1.8.4 could be left without one. The update, the overview and the
  self-test now say so. `--login` with the one-line installer (or `AIV_LOGIN=1`) also creates a login while updating.
- The page a visitor gets when access from outside is refused now says which proxy setting is missing (`WEB_PROXY_IPS`).

### Changed
- **English interface:** every screen is translated, including the self-test, forecasts, evidence lines and the assignment for an
  external AI in the export package. The page waits for the translation instead of showing Dutch first.
- **Phone:** larger buttons, checkboxes and text, no more zooming in on input fields, and the figures at the top scroll in one row.
  The main button has more contrast.
- **Faster and quieter:** scripts and translations are sent compressed. Animations stop after 30 seconds without input, and
  *effects off* really stops all of them.
- New installations use the time zone of the server; `V5_MB_TZ` follows `TZ`. The example file no longer contains an OPNsense address.
- New installations keep performance measurements for 30 days (`V5_PRESTATIE_DAGEN`); existing installations keep their 90 days.
- The plain-HTTP example vhost and the reverse proxy guide pass on the visitor's address in every location.
- The build roadmap is no longer in the menu; the installer and the guide point to the self-test instead.
- "Clear all" is now "Alles wissen" in the Dutch interface.

### Fixed
- The removal commands in the installation guide left services running. They are replaced and tested.
- The installer asked for the OPNsense settings you had just entered, and printed Dutch lines in an English installation.
- The Settings screen said there was no web login while there was one.
- A new installation no longer shows red self-test lines for things that simply have not happened yet.
- Queries on the firewall log are faster (a missing database index).
- The installation guide: default for the web login, download links to the latest release, and what a minimal Debian needs first.

### Security
- **Stricter detection of outside visitors behind a reverse proxy.** When it is not certain who the visitor is, the request counts as
  outside. The self-test (*Security › Web access*) names the proxy that needs attention.
- The Content-Security-Policy no longer allows inline scripts, except on the classic interface.
- The one-time pairing code is no longer part of the address the browser requests, so it does not end up in access logs. A link
  preview no longer uses up the code.
- Python packages are installed with checksums (`requirements.txt` lists the sha256 of every file).
- `herstel.sh` is now a root-owned file in `/opt/aiverslag`. It shows the checksum of the backup, asks for confirmation (`--ja`
  skips the question), can restore the data only (`--gegevens`) and reinstalls the exact package versions of the backup.

### Upgrade notes
- Every proxy in `WEB_PROXY_IPS` must send `X-Forwarded-For`, in every nginx `location` that sets headers itself; see
  [docs/reverse-proxy.md](docs/reverse-proxy.md). List only proxies there, not a network that also holds ordinary devices.
- Scripts that call `herstel.sh` without a terminal must add `--ja`.
- `https_setup.sh` is not run by an update. To get the redirect on port 80, run `sudo bash /opt/aiverslag/https_setup.sh` once.

## [1.8.5] — Inzicht 67.0

### Fixed
- The daily TLS key backup failed after updating to 1.8.4: its sandbox makes `/var` read-only, so the new status folder
  `/var/log/aiverslag` could not be created. The installer now creates it.

## [1.8.4] — Inzicht 67.0

Security release, following a separate AI-assisted security review of 1.8.3. Update as soon as possible; see the upgrade notes at the end.

### Security
- **Root helpers no longer act on names inside the service account's folders.** The self-update and the daily TLS key backup
  keep their state in a root-owned folder (`/var/log/aiverslag`), read the update request once through a descriptor that refuses
  links and named pipes, and the installer no longer changes ownership of the update folder by name. The TLS key backup runs in a
  systemd sandbox where the host supports it.
- **The TLS key archive is no longer copied to `BACKUP_KOPIE`**, a folder the service account must be able to write. It stays in
  the root-only `backups/tls` folder; copy it to a safe place yourself.
- **Self-update only moves forward.** The root updater refuses any version that is not newer than the installed release, and the
  installer compares the public release number as well (`--forceer` or `--terug` still go back on purpose).
- **The visitor's address can no longer be forged with `X-Forwarded-For`.** uvicorn runs with `--no-proxy-headers` (also on
  existing installations, through a systemd drop-in); the application follows `X-Forwarded-For` only through declared proxies
  (`WEB_PROXY_IPS`).
- **Forwarded traffic from an undeclared proxy counts as outside.** A reverse proxy on the LAN that is not in `WEB_PROXY_IPS` no
  longer makes internet visitors look like home. The self-test lists such addresses.
- **Without a web login, outside visitors need the paired app** (`WEB_WAN` now defaults to `app` when `WEB_USER`/`WEB_PASS` are
  empty; it stays `lezen` with a login, and an explicit value is kept).
- **Forward authentication can require a proxy secret** (`WEB_AUTHENTIK_GEHEIM`), and any `Cookie` header containing `av_app`
  now disables the Authentik header. The proxy contract is documented in `docs/reverse-proxy.md`.
- **Failed logins are rate-limited** (429 after 10 failures in 5 minutes per visitor, `WEB_LOGIN_MAX_FOUT`); credentials are
  compared as bytes, so a non-ASCII header no longer causes a 500.
- **Cross-site requests to `/api/` are refused** for every route, including the older read routes without their own check.
- **New local CAs are name-constrained** (private addresses, the host name, `NAME` and `AIV_CA_DOMEINEN`), valid for 10 years
  instead of 27; server certificates are valid for 825 days and renewed automatically by the TLS timer. The key folder is no
  longer listable. Existing CAs are kept, so devices do not need to trust a new one.
- **TLS verification of the OPNsense API is one setting for all parts** (`INZ_OPN_VERIFY`, now also for the older collectors), with
  `PVE_VERIFY` and `ZBX_VERIFY` for Proxmox and Zabbix. A CA path that does not exist is now an error instead of silently no check.
  The self-test warns while verification is off.
- The QR-code library is served by the application itself; the CDN is removed from the Content Security Policy.
- The pairing cookie lives 30 days (was 400) and is renewed on use.
- The AI triage never clears an item whose evidence mentions a blocklist or inbound traffic, and the prompt states that text from
  the network is data, not an instruction.
- No `server: uvicorn` header, no exception details in error responses (they stay in the crash reports),
  `GET /api/backup` has the same-origin check, the self-update log is `640`, `security.txt` is readable without a login, and the
  ingest token is compared as bytes.

### Changed
- Release workflow: the tag is passed through the environment and published assets are never replaced (`--clobber` removed).
  All GitHub Actions are pinned by commit SHA.
- CI runs `pip-audit` on `requirements.txt` and a new set of security regression tests (`tests/`).

### Fixed
- `/api/push/test` returned 500 when no push key existed.

### Upgrade notes
- **Behind a reverse proxy** (Nginx Proxy Manager, Traefik, …) put the address of **every** proxy node in `WEB_PROXY_IPS`.
  Otherwise all traffic through it counts as outside after this update. See the self-test line *Security › Web access*.
- Using Authentik forward authentication? Set `WEB_AUTHENTIK_GEHEIM` and the matching proxy header (`docs/reverse-proxy.md`).
- `INZ_OPN_VERIFY` pointing to a file that does not exist now makes the OPNsense calls fail; fix the path or set `0`.
- `BACKUP_KOPIE` no longer receives `aiverslag-tls-*.tar.gz`: keep a copy of `/opt/aiverslag/backups/tls` yourself.

## [1.8.3] — Inzicht 67.0

### Fixed
- **False C2 alarm on a BitTorrent PC.** Contacts with blocklisted IPs count as evidence for 30 days, but the counter-evidence "this
  device does P2P" only looked at the last 7 days. Three weeks after some torrent traffic, the old peer contacts still counted
  while the explanation no longer did, and a normal PC became an incident "C2 contact, malware" with confidence 10/10. The P2P
  window now matches the evidence window (30 days).
- **A connection attempt without an answer is no longer a C2 connection.** An outgoing contact with a blocklisted IP that got no
  bytes back (and sent less than 1 kB) weighs much less, is never hard evidence, and says "no answer" in the evidence and the
  incident title.
- Task manager opened in 3 to 6 seconds: GPU (`nvidia-smi`), Ollama and service checks now run side by side, and an absent GPU or
  unreachable Ollama is remembered for a while instead of being asked again on every refresh.
- **Exposure: a floating rule without an interface is no longer a "WAN rule".** OPNsense applies such a rule on every interface;
  only when a port forward points to the same destination is it exposure from outside. Internal rules like "any → ClusterForge
  tcp/8080" no longer show up with "0 connections in 30 days, close it?".
- cloudflared noise (a UDP session closing after a while without traffic, "datagram handler … no recent network activity") is no
  longer a finding; real tunnel errors still are.

## [1.8.2] — Inzicht 67.0

### Security
- **Self-update took the repository from the web service's request.** `zelfupdate.sh` runs as root, but read the GitHub
  repository from `update/aanvraag.json`, a file written by the service user. Whoever took over the web service could make
  root run their own "installer". The repository now only comes from `AIV_UPDATE_REPO` in `/etc/aiverslag.env` (or the
  default `jbogaert-labs/aiverslag`); a request for any other repository is refused.
- `zelfupdate.sh` no longer follows symlinks in the `update/` folder (status.json, aanvraag.json) and only writes the live log
  in a folder owned by root.
- **The one-line installer created no web login by default.** Pressing Enter, or running without a terminal (`curl | bash` in
  a script), put a server without a login on the network. The default is now a login (user `admin`, random password in
  `/root/aiverslag-login.txt`); `AIV_LOGIN=0` skips it on purpose.
- **Python packages updated: 23 known vulnerabilities gone** (aiohttp 3.14.5, certifi 2026.11.20, dnspython 2.9.2,
  opentelemetry-api 1.46.1, plus FastAPI 0.168, Starlette 1.10, uvicorn 0.57 and the rest of the Dependabot group).
  `pip-audit -r requirements.txt` reports nothing. Tested on Python 3.11 and 3.13, with and without a web login.
- **CodeQL** (`.github/workflows/codeql.yml`) scans Python, JavaScript and the workflows on every pull request and every week;
  the README badge pointed to a workflow that did not exist.
- **Leak scan in CI:** `release/publiek.py --scan` runs on every pull request (no internal addresses; own names through the
  `RELEASE_EIGEN` secret). Example addresses are listed in `.release-allow`. A line with an example and a real address no
  longer slips through: whatever `.release-allow` allows is cut from the line and the rest is scanned again.

### Fixed
- **Updating failed on every server with a web login.** The smoke test the installer runs after placing the files sent no
  login to the live stream (`/api/events`), got 401, and the installer rolled everything back. New installs get a login by
  default, so they were hit most. CI now also runs the smoke test with `WEB_USER`/`WEB_PASS`.
- The roadmap and settings still reported Inzicht 64.0; now 67.0 like the rest. `docs/settings.md` and `docs/instellingen.md`
  regenerated (the English list still showed some default values in Dutch).
- The explanation of `V3_BEHEER_NAMEN` was too long to show (288 characters, limit 260); shortened in Dutch and English.
- Refusal pages and error texts without a language preference (curl, scripts, monitoring) now follow the server language
  (`AIV_TAAL`) instead of always English.
- The pre-filled GitHub issue from 🐞 Crash reports is now in English, like the public repository (it was always Dutch).
- CI also checks that the roadmap and settings show the same Inzicht version as the app.
- GitHub Actions updated (checkout v7, setup-python v7, setup-node v7).

## [1.8.1] — Inzicht 67.0

### Fixed
- **The installers of 1.7.0 and 1.8.0 could not update any server.** `kern/over.py` still said Inzicht 64.0, and
  `release/bouw_installer.py` takes from it the version the installer checks after placing the files. The code reports 67.0,
  so the self-test always failed ("version 67.0 instead of 64.0") and the installer rolled everything back. `over.py` now says 67.0.
- CI now checks that `VERSIE` in `kern/over.py` equals `APPVERSIE` in `v2/kern.py`, so a release whose installer rejects
  itself can no longer happen.

## [1.8.0] — Inzicht 67.0

### Added
- **Switch between GUI V2 and the classic interface, top right.** GUI V2 has a **⇄ V1** button next to "live", the classic
  interface a **⇄ GUI V2** button top right. The choice is remembered per browser (cookie `aiv_gui`, one year) and takes
  precedence over `GUI` in `/etc/aiverslag.env`. The "Classic interface" menu and Ctrl K use the same switch.

### Changed
- GUI V2 stays the default on `/`. If `/etc/aiverslag.env` still has `GUI=klassiek` (from an older install), one click on
  **⇄ GUI V2** fixes it for that browser; remove the line to change it for everyone.
- Checked: every API call of the classic interface (`index.html` and all 17 scripts, as the web service serves them) has a
  counterpart in GUI V2.

## [1.7.0] — Inzicht 66.0

### Added
- **🔄 Updates** (System › Updates, also reachable from 🎛️ Settings): current and latest version, the changelog of every
  release you don't have yet (and of the version running now), self-update with the **live log of the installer** (refreshed
  every 1.5 s, also while the web service restarts halfway), and the two sponsor buttons (💖 GitHub Sponsors and ☕ Buy Me a
  Coffee). A fixed card explains how to update when you use **ClusterForge**, why you must not update here in that case
  (ClusterForge rolls the version back or leaves the nodes on different versions) and how to mark the server as managed by
  ClusterForge so the button is blocked. For this, `zelfupdate.sh` writes a readable copy of its log to
  `/var/log/aiverslag/zelfupdate.log` (root, 644; deliberately not in the service user's folder).
- **🐞 Crash reports** (System › Crash reports): uncaught errors of the web service (every 500, also outside a request), the
  worker and the interface itself (JavaScript errors in the browser) with their stack trace, stored locally in
  `AIV_DATA/crash/`. On/off, the same error is counted (at most 200 different ones), export as `.md` and **report a bug on
  GitHub** with a pre-filled issue (version, system, last error). Secrets from the environment (keys, tokens, passwords)
  become `***` before they are written to disk. Not readable from outside without the paired app.
- **🔕 Notification filter** as a tab in 🔔 Notifications: what happened to each message to ntfy, Telegram and webhook (sent
  right away, duplicate, bundled, still waiting), with the counters and when the next summary is due. The API existed since
  Inzicht 62.0, but GUI V2 had no screen for it: the only piece missing after the move to GUI V2.
- `.github/FUNDING.yml` (sponsor button on GitHub) and a bug report template.

### Changed
- ℹ️ About & updates shows both sponsor buttons (the Buy Me a Coffee link was still empty) and points to 🔄 Updates for the
  changelog and the log. The roadmap links "Update" to 🔄 Updates.
- The update check fetches the list of releases (one extra request to GitHub) for the changelog.

## [1.6.1] — Inzicht 64.0

### Fixed
- **The web service starts again on Python 3.11 (Debian 12).** Two f-strings in `ext32.py` and `hunt.py` used syntax that is
  only allowed from Python 3.12; on Debian 12, `app.py` crashed at startup with a `SyntaxError`. Debian 13 and Ubuntu 24.04
  were not affected.
- **About & updates shows the right version.** `RELEASE` in `kern/over.py` had not moved since 1.4.0, so the app reported
  1.4.0 and always offered a "newer" version. A new CI check keeps it equal to this changelog.

### Changed
- Cleaned up without any change in behaviour: 62 unused imports and 6 unused variables removed (among them a forgotten `skip`
  list in the backup of `ext31.py`; the real exclusions are a few lines further down), and the old probe scripts `probe3.py`,
  `probe4.py` and `probe7.py` removed. Imports of own modules that may be loaded for their side effects stay.

### Added
- **CI on every pull request** (`.github/workflows/ci.yml`): `ruff` (real errors only, see `ruff.toml`), `bash -n` on all
  scripts, compiling the code on Python 3.11 and 3.13, checking that the committed GUI V2 build matches `gui2/app/src`, and
  starting the web service with the full smoke test (`kern.rooktest --v2 … --v14`) against it, without OPNsense or Ollama.
- Dependabot: a weekly grouped pull request for the Python packages and the GitHub Actions.

## [1.6.0] — Inzicht 64.0

### Changed
- **Calmer navigation in GUI V2: categories at the top, tabs on the left.** Instead of one long list of 43 tabs, a category
  bar sits below the top bar (Overview, Analysis, Network & monitoring, Management, AI, System); on the left you only see the
  tabs of the chosen category. A category remembers which tab you last had open there, and shows the sum of the badges of its
  tabs (e.g. open incidents), so you miss nothing in another category. The "V5" group was merged into Network & monitoring,
  AI and System. All panels, links (`#…`), Ctrl K and the "More" menu on phones keep working as before.

## [1.5.0] — Inzicht 64.0

### Changed
- **Fewer false alarms about your own reverse proxies.** A device with `nginx`, `haproxy`, `traefik`, `caddy`, `npm` or
  `proxy` in its name, alias or description now counts as a management device for `scan_intern` and `lateraal`: a proxy
  talks to many internal backends as part of its job, and that kept becoming an "internal scan / lateral movement" incident
  with an urgent notification. C2, malware and blocklisted IPs still count. New setting `V3_BEHEER_NAMEN`
  (`"nginx,proxy=scan_intern,lateraal; zabbix=scan_intern"`, `geen` = off). Also applies to the detection "tries many other
  internal devices" and the quarantine button.

## [1.4.0] — Inzicht 64.0

### Added
- **The rest of the server in English.** About 900 more fixed texts are now in the English catalogue: the titles,
  explanations and advice of findings from every collector and detector (devices, DNS, CrowdSec, Zenarmor, certificates,
  uptime, configuration rules, performance, network, inspector, threat intel, root causes), the self-test and roadmap
  lines, the knowledge rules ("Nothing needed."), setting units, playbook buttons, validation errors of the API and the
  alert-policy messages. Notifications, e-mail and the pages the server shows follow `AIV_TAAL`, the panels follow the
  language of the browser.
- **One-line installer:** `curl -fsSL https://docs.jbogaert.be/labsentry/install.sh | bash` (`docs/install.sh`). It shows
  the machine next to the requirements; on a new install it asks the language, a DNS name, nginx/HTTPS (and checks ports 80
  and 443), a web login (default: none), Ollama and the OPNsense API key; then it downloads the installer of the latest
  release, checks its sha256, keeps a copy in `/root/aiverslag-installer/` and runs it. Running it again updates. Options after
  `bash -s --` (`--stand`, `--controle`, `--terug`, `--login`, `--yes`, …); `AIVERSLAG_VERSION` pins a release.
- Documentation site https://docs.jbogaert.be/labsentry/ (English and Dutch), published by `.github/workflows/docs.yml`.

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
