# LabSentry

A local AI security analyst for your OPNsense network: it watches your devices, traffic and logs, and writes a clear report
of what matters. Your logs never leave your network: the AI runs on your own Ollama server. See
[Outgoing connections](install.md#outgoing-connections) for what it does fetch from the internet.

## Install in one line

On a Debian 12/13 or Ubuntu 24.04 server, VM or LXC container:

```bash
curl -fsSL https://docs.jbogaert.be/aiverslag/install.sh | bash
```

It checks your machine, asks a few questions (Enter skips any of them), downloads the installer of the latest release,
checks its sha256 and runs it. Running it again updates. Details: [Installation](install.md).

## More

- [Installation](install.md): the one-line installer, its options, and the manual install step by step.
- [Settings](settings.md): every setting in `/etc/aiverslag.env`, with its default and an explanation.
- [Source code and releases](https://github.com/jbogaert-labs/aiverslag) · [Changelog](https://github.com/jbogaert-labs/aiverslag/blob/main/CHANGELOG.md)
