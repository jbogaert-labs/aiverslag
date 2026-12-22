# Security policy

*[Nederlands](SECURITY.nl.md)*

## Supported versions

Only the latest release receives security fixes. Update through *About & updates* or run the latest `aiverslag_install.sh`.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private reporting instead:
*Security › Report a vulnerability* on this repository. Include the version (*About & updates*), what you did, what happened,
and, if you can, a minimal proof of concept. You get an answer within 7 days; a fix for a confirmed issue normally ships within
30 days, and you are credited in the changelog unless you prefer otherwise.

## Reviews

Recent releases were checked in separate AI-assisted security reviews; every change runs security regression tests, CodeQL and
`pip-audit`. No human third party has audited this project yet.

## Scope and design notes

AI-verslag holds an OPNsense API key and can, with a write key, block addresses on your firewall. Treat the server as sensitive.

- **Network exposure.** The web service listens on `127.0.0.1` behind nginx and is meant for your LAN. What it answers from
  outside (WAN) depends on `WEB_WAN` (read-only, paired app only, or open) and on a trusted reverse proxy with forward
  authentication (`WEB_PROXY_IPS`, empty by default). Recordings, exports, configuration diffs and self-update are never
  reachable from outside without a paired app token. Do not use `WEB_WAN=open` on the internet.
- **Write actions** require same-origin and CSRF checks, and are written to an audit log (*System › Security*).
- **Self-update** runs as root through a systemd path unit; the web process only writes a request file and never gets root.
  The installer is downloaded over HTTPS from the configured GitHub repository (`AIV_UPDATE_REPO`) and its sha256 is checked
  against the release before it runs.
- **Secrets** live only in `/etc/aiverslag.env` (keep it readable by root and the service user only, e.g. mode 0640). They are never shown in the web interface, exports or logs.
- **The local model** sees log data from your network. Prompts are not sent to any third party.

Out of scope: attacks that need root on the AI-verslag server or admin access to OPNsense, and findings in third-party
components without a working exploit path through AI-verslag (report those upstream).

