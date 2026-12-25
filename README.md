<p align="center">
  <img src="docs/assets/logo.svg" alt="LabSentry" width="96">
</p>

<h1 align="center">LabSentry</h1>

<p align="center">
  <b>A local AI security analyst for your OPNsense network: it watches your devices, traffic and logs, and writes a clear report of what matters.</b><br>
  English · <a href="README.nl.md">Nederlands</a>
</p>

<p align="center">
  <a href="https://github.com/jbogaert-labs/labsentry/releases"><img src="https://img.shields.io/github/v/release/jbogaert-labs/labsentry?include_prereleases" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/jbogaert-labs/labsentry" alt="License"></a>
  <a href="https://github.com/jbogaert-labs/labsentry/actions/workflows/codeql.yml"><img src="https://github.com/jbogaert-labs/labsentry/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL"></a>
</p>

<p align="center">
  <a href="docs/install.md"><b>📖 Documentation</b></a> ·
  <a href="https://github.com/jbogaert-labs/labsentry/issues">💬 Questions & ideas</a> ·
  <a href="https://github.com/sponsors/Jonasz1996">💖 Sponsor</a> ·
  <a href="https://buymeacoffee.com/jbogaertlabs">☕ Buy me a coffee</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/soc.png" alt="LabSentry security overview (sample data)" width="900">
</p>

<details>
<summary>More screenshots (sample data)</summary>

| | |
|---|---|
| ![Report](docs/assets/screenshots/report.png) | ![Incidents](docs/assets/screenshots/incidents.png) |
| ![Devices](docs/assets/screenshots/devices.png) | ![Exposure](docs/assets/screenshots/exposure.png) |

</details>

> [!WARNING]
> **Early stage.** LabSentry watches my own network every day, but AI analysis can be wrong: it can miss things and raise false alarms. Treat it as an assistant, not as your only security tool. Read the [changelog](CHANGELOG.md) before you update.

## Key features

- **Hourly AI report** in plain language: what happened, what is new, what needs action, with a second opinion to cut noise.
- **Runs with a local AI model** (Ollama, e.g. via [HomeNeuron](https://github.com/jbogaert-labs/homeneuron)), so your logs never leave your network. What does go out is listed under [Outgoing connections](docs/install.md#outgoing-connections).
- **Incidents** with severity, confidence, evidence and quiet notifications (no alarm storms).
- **Detections**: port scans, lateral movement, C2 and phishing contacts, DNS tunnelling, ARP spoofing, threat-list hits.
- **Devices and traffic**: inventory of everything on your network, who talks to whom, and a network map.
- **Exposure**: open ports, services reachable from the internet and known vulnerabilities (Shodan, CISA KEV).
- **Monitoring and configuration**: uptime checks, SNMP, Proxmox, OPNsense config versions and diffs.
- **Notifications** via ntfy, Telegram, webhook, e-mail, web push and the Android app.
- English and Dutch interface, built-in **About & updates** (sha256-verified self-update).

## Quick start

On a Debian 12/13 or Ubuntu 24.04 server, VM or LXC container:

```bash
curl -fsSL https://docs.jbogaert.be/labsentry/install.sh | bash
```

On a minimal Debian: `apt install curl` first; as root, leave out `sudo` in the commands below.

The script shows your machine next to the requirements, asks the language, a DNS name, HTTPS, a web login, Ollama and your
OPNsense API key (Enter skips any of them), then downloads the installer of the latest release, checks its sha256 and runs it:
Python, nginx with HTTPS, a service user and hardened systemd units. Open the address it prints. Running the same command
again updates; your settings in `/etc/aiverslag.env` are never overwritten. Options after `bash -s --`, e.g.
`curl -fsSL https://docs.jbogaert.be/labsentry/install.sh | bash -s -- --stand` (shows what it would do). Prefer to check
the file yourself first? See the [manual install](docs/install.md#manual-install-verified-file).

## Requirements

| | Minimum | Recommended |
|---|---|---|
| Firewall | OPNsense with an API key (read-only to start) | a write key for blocking actions |
| CPU | 2 cores (amd64) | 4 cores |
| RAM | 2 GB (without the AI model) | 4 GB |
| Disk | 10 GB | 20 GB + log retention |
| Software | Debian 12/13 or Ubuntu 24.04, Python 3.11+, systemd, nginx (installed for you) | Python 3.13 |
| AI | an Ollama server (local or on your network) | a GPU for faster reports (`qwen3.5:9b` needs about 8 GB) |

Without Ollama, collection, detections and notifications keep working; only the AI reports and chat are missing.
Optional sources: CrowdSec, Zenarmor, Maltrail, Proxmox, SNMP devices, Omada/TP-Link switches.

## Documentation

[Installation](docs/install.md) ·
[All settings](docs/settings.md) ·
[Security](SECURITY.md) ·
[Changelog](CHANGELOG.md)

## Security

Found a vulnerability? Please **do not** open a public issue. Report it privately as described in [SECURITY.md](SECURITY.md).

## Support the project

LabSentry is free. If it helps you, you can [💖 sponsor me on GitHub](https://github.com/sponsors/Jonasz1996) or [☕ buy me a coffee](https://buymeacoffee.com/jbogaertlabs). It keeps the updates coming.

## About this project

Built by a sysadmin as a homelab hobby, developed with the help of AI (Claude) and tested daily on a multi-node Proxmox cluster.
The code is largely "vibe-coded" with Claude: I design, test and run it, the AI writes most of the code. Review it like you would any young project before trusting it with important data.

## License

[GNU AGPL-3.0](LICENSE). You may use, change and share it; if you offer a modified version as a service, you must share your changes too.
