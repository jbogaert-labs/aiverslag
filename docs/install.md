# Installing LabSentry

*[Nederlands](install.nl.md)*

This guide installs LabSentry on a fresh Debian 12/13 or Ubuntu 24.04 machine (VM or LXC container) next to your OPNsense
firewall. It takes a few minutes, plus the time to download a model. Run every command as root.

## Quick install (one line)

```bash
curl -fsSL https://docs.jbogaert.be/labsentry/install.sh | bash
```

On a minimal Debian: `apt install curl` first; as root, leave out `sudo` in the commands below.

The script ([`docs/install.sh`](install.sh)) shows this machine next to the requirements and, on a new install, asks:

- the language of notifications and AI reports (`en` or `nl`; the screen language is chosen per browser);
- a DNS name you will open it with (added to `WEB_HOSTS` and the certificate);
- nginx with HTTPS (ports 80 and 443 must be free), or only `127.0.0.1:8088` for your own reverse proxy;
- a web login (default: **yes** — user `admin` with a random password in `/root/aiverslag-login.txt`; answer `n` to skip it, then
  everyone who can reach the server on your network can open it);
- Ollama on this machine, or the address of an Ollama server on your network;
- the OPNsense address, API key and secret (the secret is not shown while you type).

Enter takes the default of a question, or skips it. Then it downloads `aiverslag_install.sh` of the latest release with its sha256, checks it, keeps a
copy in `/root/aiverslag-installer/` and runs it. Running the same command again updates.

Options after `bash -s --`: `--stand` (show, change nothing), `--controle` (check the settings), `--terug` (undo the last
update), `--forceer`, `--snel`, `--host=name`, `--login` (create a web login), `--yes` (no questions). Environment
variables: `AIVERSLAG_VERSION` (the tag of a fixed release instead of the latest), `AIV_TAAL`, `AIV_LOGIN`, `AIV_NGINX`, `AIV_OLLAMA`, `OLLAMA`,
`OPN_URL`, `OPN_KEY`, `OPN_SECRET`, `NONINTERACTIVE=1`, `AIV_SKIP_CHECKS=1`. For example, unattended:

```bash
curl -fsSL https://docs.jbogaert.be/labsentry/install.sh | AIV_TAAL=nl OPN_URL=https://192.0.2.1 bash -s -- --yes
```

## Manual install (verified file)

Every release has an installer, `aiverslag_install.sh`, with its sha256 next to it. It contains the complete application and
nothing else (no older code, no addresses of anyone's network).

```bash
curl -fLO https://github.com/jbogaert-labs/labsentry/releases/latest/download/aiverslag_install.sh
curl -fLO https://github.com/jbogaert-labs/labsentry/releases/latest/download/aiverslag_install.sh.sha256
sha256sum -c aiverslag_install.sh.sha256
sudo bash aiverslag_install.sh --stand                     # shows what it will do, changes nothing
sudo bash aiverslag_install.sh                             # installs: packages, code, service user, units, HTTPS
nano /etc/aiverslag.env                                    # at least OPN_URL, OPN_KEY, OPN_SECRET (see step 4 below)
sudo bash aiverslag_install.sh --controle                  # checks the settings
```

A new install protects the web interface with a login: user `admin` and a random password in `/root/aiverslag-login.txt`
(readable by root only). Choose your own name and password with `sudo bash /opt/aiverslag/weblogin.sh`; it asks for them in the
terminal and restarts the web service. Paired phones stay paired.

Is there no login yet, for example on an installation from before 1.8.4? The update says so. `AIV_LOGIN=1` (one-line installer: `--login`)
creates one while updating.

Options as environment variables: `AIV_OLLAMA=1` also installs Ollama and pulls `MODEL`; `AIV_NGINX=0` skips nginx/HTTPS;
`AIV_GEEN_APT=1` skips `apt-get` when you installed the packages yourself; `AIV_TAAL=nl` sets the server language to Dutch; `AIV_LOGIN=0` skips the web login; `--host=aiverslag.example.org` (or `AIV_HOST=`) allows that DNS name (`WEB_HOSTS`) and puts it in the certificate. On an installed server the same file **updates**:
it makes a backup in `/opt/aiverslag/backups/update-<time>/`, runs the self-test and the smoke test and rolls back on any error.
`--terug` undoes the last update, `--forceer` updates even when files were changed locally (they stay in the backup).

The steps below do the same by hand.

## 1. Packages and Ollama

```bash
apt update && apt install -y python3 python3-venv python3-pip nginx openssl git curl sqlite3
curl -fsSL https://ollama.com/install.sh | sh          # see https://ollama.com/download for other options
ollama pull qwen3.5:9b && ollama pull qwen3.5:4b       # or any model you prefer; set MODEL= accordingly
```

## 2. Code and virtualenv

```bash
git clone https://github.com/jbogaert-labs/labsentry.git /tmp/aiverslag-src     # or unpack a release archive
mkdir -p /opt/aiverslag && cp -a /tmp/aiverslag-src/aiverslag/. /opt/aiverslag/
python3 -m venv /opt/aiverslag/venv
/opt/aiverslag/venv/bin/pip install -r /tmp/aiverslag-src/requirements.txt
```

## 3. Service user and data directory

The services run as an unprivileged user; data (databases, reports, backups) lives outside the code.

```bash
useradd --system --home /var/lib/aiverslag --shell /usr/sbin/nologin aiverslag
install -d -o aiverslag -g aiverslag -m 750 /var/lib/aiverslag
```

## 4. Settings

```bash
cp /tmp/aiverslag-src/systeem/aiverslag.env.example /etc/aiverslag.env
echo "AIV_DATA=/var/lib/aiverslag" >> /etc/aiverslag.env
echo "AIV_TAAL=en" >> /etc/aiverslag.env                 # language of notifications and AI reports (en or nl)
mkdir -p /opt/aiverslag/backups/nieuw && chmod 700 /opt/aiverslag/backups     # data paths (DB, feeds, …) under /var/lib/aiverslag
cd /opt/aiverslag && venv/bin/python -m kern.installatie verhuis /opt/aiverslag /var/lib/aiverslag /etc/aiverslag.env /opt/aiverslag/backups/nieuw
chown -R aiverslag:aiverslag /var/lib/aiverslag
chown root:aiverslag /etc/aiverslag.env && chmod 640 /etc/aiverslag.env
nano /etc/aiverslag.env                                  # at least OPN_URL, OPN_KEY, OPN_SECRET
cd /opt/aiverslag && venv/bin/python -m kern.instellingen --controle --env /etc/aiverslag.env
```

In OPNsense, create the API key under *System › Access › Users* (a dedicated user with read access to the firewall, DNS and
diagnostics pages is enough to start).

Let LabSentry check the certificate of the firewall, so that nobody in between can read the API key. This shows the fingerprint and
the line for `/etc/aiverslag.env`; compare the fingerprint with *System › Trust › Certificates* first. It also works with the
self-signed certificate of OPNsense and with an IP address. After renewing that certificate, set the new fingerprint (the self-test
shows it).

```bash
cd /opt/aiverslag && venv/bin/python -m kern.tls https://192.0.2.1        # the address of your firewall
```

## 5. systemd units

```bash
S=/tmp/aiverslag-src/systeem/systemd
cp $S/aiverslag-web.service $S/aiverslag-run.service $S/aiverslag-run.timer $S/aiverslag-inzicht.service \
   $S/aiverslag-inzicht.timer /etc/systemd/system/
cd /opt/aiverslag
: > /tmp/props                                                          # hardening options this machine supports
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
bash /opt/aiverslag/weblogin.sh                           # web login; without it everyone on your network can open LabSentry
```

## 6. HTTPS with nginx

```bash
cp /tmp/aiverslag-src/systeem/nginx/aiverslag /etc/nginx/sites-available/aiverslag
ln -sf /etc/nginx/sites-available/aiverslag /etc/nginx/sites-enabled/aiverslag
IP=192.168.1.10 NAME=aiverslag.example.org bash /opt/aiverslag/https_setup.sh    # your server's address and optional name
nginx -t && systemctl reload nginx
```

Behind a reverse proxy that already sends HSTS (for example Nginx Proxy Manager), run it with `AIV_HSTS=0` so browsers do not get
the header twice.

Behind a reverse proxy, also read [Reverse proxy and outside access](reverse-proxy.md): list the proxy in `WEB_PROXY_IPS`.

`https_setup.sh` creates a local CA and a server certificate. Install `https://<address>/aiverslag-ca.crt` once on each device
to get rid of the browser warning (needed for push notifications on phones). `http://<address>/` redirects to HTTPS and also offers
the certificate, at `http://<address>/aiverslag-ca.crt`. An installation from before this redirect gets it by running
`https_setup.sh` again; the CA stays the same.

The CA can only sign private addresses and the names it was created with (plus `AIV_CA_DOMEINEN=example.org`, given at that moment). For a
different name, run the script with `NAME=<new name> AIV_NIEUWE_CA=1`: it keeps the old CA in `/etc/ssl/aiverslag/oud-<time>/`, creates a new
one, and you install the new `ca.crt` once on each device. Without `AIV_NIEUWE_CA=1` it stops and changes nothing.

## 7. First run

Open `https://<address>/`, then *Self-test* (🩺) shows what works and what is still missing. Start a first analysis with
*Analyse now*. The first hourly report appears after the next full hour.

## Language

The screen language follows the browser (Dutch browsers get Dutch, everything else English) and can be switched per browser
under *About & updates*. Notifications (ntfy, Telegram, webhook, e-mail, web push) and what the AI writes (reports, chat,
explanations) follow `AIV_TAAL` in `/etc/aiverslag.env`: `en` or `nl`. The installer sets `en` on a new server, or `nl` when
the system language is Dutch. Log lines in the journal stay in Dutch.

## Outgoing connections

Logs, prompts and reports stay on your own network, and there is no telemetry. LabSentry does use the internet for this:

| What | Where | What is sent | Turn it off |
|---|---|---|---|
| Threat lists | abuse.ch, Spamhaus, Emerging Threats, OpenPhish, CISA KEV, Have I Been Pwned (list of breaches) and others | nothing: it downloads lists | `V4_INTEL=0` for most of them |
| Country and network owner of addresses | db-ip.com, iptoasn.com | nothing: the lookup itself is local | `INZ_GEO=0` |
| Chance that a vulnerability is used | FIRST.org (EPSS) | CVE numbers | `V4_EPSS=0` |
| Is the internet up | ping to 1.1.1.1 | nothing | `V5_BEWAKING_INTERNET=0` |

Shodan InternetDB can show which ports and vulnerabilities the internet sees on your public address. A new installation has this off;
`INZ_SHODAN=1` turns it on, and your public address is then sent to Shodan. An existing installation keeps what it had: there it is on
unless `/etc/aiverslag.env` contains `INZ_SHODAN=0`.

Only when you fill in the setting: your own domains (`DOMEINEN`) are looked up at crt.sh, rdap.org and public DNS servers; with a
CrowdSec CTI or AbuseIPDB key, or GreyNoise turned on (`V5_GREYNOISE=1`), suspicious external addresses are looked up there; and notifications go to the ntfy,
Telegram, e-mail or webhook address you set. LabSentry looks for a new version only when you press the button, unless you set
`AIV_UPDATE_AUTO=1`.

## Updating and removing

- Update: *About & updates › Check for updates › Update now*, or `sudo bash aiverslag_install.sh` from a release.
- Remove, with all data and the local backups (it shows the list and asks first):

  ```bash
  curl -fsSL https://docs.jbogaert.be/labsentry/install.sh | bash -s -- --uninstall
  ```

  Or `sudo bash aiverslag_install.sh --uninstall` with the installer of a release. `--keep-data` keeps the data, the backups, the
  settings and the certificates; a later install picks them up again. By hand it is the same as:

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

  Also remove the LabSentry CA from the devices where you installed it. nginx, Python and Ollama are left in place.
