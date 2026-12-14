# kern/inspecteur/wrapper.py — maakt de ForceCommand-wrapper voor een host uit dezelfde allowlist als de client (sets.py):
#   Linux/Proxmox: /usr/local/bin/aiv-inspect (POSIX sh) · Windows: C:\ProgramData\aiverslag\aiv-inspect.ps1 (PowerShell)
# De wrapper leest SSH_ORIGINAL_COMMAND ("aiv <id> [getal]"), weigert alles wat niet exact zo is, voert alleen het vaste commando
# van die id uit (time-out 20 s), logt elke oproep (syslog / logbestand) en kent geen eval, geen globbing en geen vrije tekst.
from .sets import SETS

VERSIE = 1


def linux():
    r = [
        "#!/bin/sh",
        "# aiv-inspect — ForceCommand-wrapper van de AIverslag-inspecteur (GEGENEREERD door kern/inspecteur/wrapper.py, versie %d)." % VERSIE,
        "# Niet aanpassen: elke wijziging hoort in de allowlist (sets.py). Installatie: zie installatie_linux() / de GUI (Inspecteur › Hosts).",
        "#   authorized_keys:  restrict,command=\"sudo -n /usr/local/bin/aiv-inspect\" ssh-ed25519 AAAA… aiverslag-inspecteur",
        "#   sudoers:          aiv-inspect ALL=(root) NOPASSWD: /usr/local/bin/aiv-inspect",
        "#                     Defaults!/usr/local/bin/aiv-inspect env_keep += \"SSH_ORIGINAL_COMMAND\"",
        "set -u",
        "set -f",
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "LC_ALL=C",
        "export PATH LC_ALL",
        "umask 077",
        "CMD=\"${SSH_ORIGINAL_COMMAND:-}\"",
        "log() { logger -t aiv-inspect -- \"$*\" 2>/dev/null || true; }",
        "weiger() { log \"geweigerd: $1 (${CMD})\"; echo \"aiv-inspect: geweigerd: $1\" >&2; exit 126; }",
        "case \"$CMD\" in",
        "  *[!a-z0-9.\\ ]*) weiger \"ongeldige tekens\" ;;",
        "esac",
        "[ ${#CMD} -le 64 ] || weiger \"te lang\"",
        "set -- $CMD",
        "[ \"${1:-}\" = \"aiv\" ] || weiger \"geen aiv-commando\"",
        "[ $# -le 3 ] || weiger \"te veel argumenten\"",
        "ID=\"${2:-}\"",
        "A1=\"${3:-}\"",
        "getal() { case \"$1\" in ''|*[!0-9]*) return 1 ;; esac; [ ${#1} -le 5 ] && [ \"$1\" -ge \"$2\" ] && [ \"$1\" -le \"$3\" ]; }",
        "T=\"timeout -k 2 20\"",
        "VAN=\"${SSH_CLIENT:-lokaal}\"",
        "log \"uitvoeren: $ID $A1 (gebruiker $(id -un 2>/dev/null), van ${VAN%% *})\"",
        "case \"$ID\" in",
    ]
    for cid, v in SETS.items():
        if not set(v["os"]) & {"linux", "proxmox"}:
            continue
        if v.get("arg"):
            naam, lo, hi, d = v["arg"]
            r.append(f"  {cid}) N=\"${{A1:-{d}}}\"; getal \"$N\" {lo} {hi} || weiger \"{naam} moet tussen {lo} en {hi} liggen\"; $T {v['sh']} ;;")
        else:
            r.append(f"  {cid}) [ -z \"$A1\" ] || weiger \"{cid} neemt geen argument\"; $T {v['sh']} ;;")
    r += ["  *) weiger \"onbekend commando\" ;;", "esac", ""]
    return "\n".join(r)


def windows():
    blokken, args = [], []
    for cid, v in SETS.items():
        if "windows" not in v["os"]:
            continue
        blokken.append(f"  '{cid}' = {{ param($N) {v['ps']} }}")
        if v.get("arg"):
            naam, lo, hi, d = v["arg"]
            args.append(f"  '{cid}' = @({lo}, {hi}, {d})")
    r = [
        "# aiv-inspect.ps1 - ForceCommand-wrapper van de AIverslag-inspecteur (GEGENEREERD door kern/inspecteur/wrapper.py, versie %d)." % VERSIE,
        "# Puur ASCII: Windows PowerShell 5.1 leest een .ps1 zonder BOM als ANSI.",
        "# Niet aanpassen. sshd_config:  Match User aiv-inspect",
        "#   ForceCommand powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\\ProgramData\\aiverslag\\aiv-inspect.ps1",
        "#   AllowAgentForwarding no / AllowTcpForwarding no / X11Forwarding no / PermitTTY no",
        "$ErrorActionPreference = 'Stop'",
        "$ProgressPreference = 'SilentlyContinue'",
        "try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } catch {}   # uitvoer in UTF-8 zonder BOM (namen met accenten)",
        "$cmd = [string]$env:SSH_ORIGINAL_COMMAND",
        "$logmap = Join-Path $env:ProgramData 'aiverslag'",
        "$log = Join-Path $logmap 'aiv-inspect.log'",
        "function Log([string]$t) { try { if (-not (Test-Path $logmap)) { New-Item -ItemType Directory -Path $logmap | Out-Null }; "
        "Add-Content -Path $log -Value ((Get-Date).ToString('o') + ' ' + $t) } catch {} }",
        "function Weiger([string]$t) { Log ('geweigerd: ' + $t + ' (' + $cmd + ')'); [Console]::Error.WriteLine('aiv-inspect: geweigerd: ' + $t); exit 126 }",
        "if ($cmd.Length -gt 64 -or $cmd -cnotmatch '^aiv [a-z0-9.]{1,30}( [0-9]{1,5})?\\z') { Weiger 'ongeldig commando' }   # \\z: ook geen newline op het einde",
        "$d = $cmd.Split(' ')",
        "$id = $d[1]",
        "$a1 = $null",
        "if ($d.Count -gt 2) { $a1 = [int]$d[2] }",
        "$blokken = @{",
        *blokken,
        "}",
        "$bereik = @{",
        *args,
        "}",
        "if (-not $blokken.ContainsKey($id)) { Weiger 'onbekend commando' }",
        "$N = $null",
        "if ($bereik.ContainsKey($id)) { $b = $bereik[$id]; if ($null -eq $a1) { $N = $b[2] } elseif ($a1 -lt $b[0] -or $a1 -gt $b[1]) { Weiger 'argument buiten bereik' } else { $N = $a1 } }",
        "elseif ($null -ne $a1) { Weiger ($id + ' neemt geen argument') }",
        "Log ('uitvoeren: ' + $cmd + ' (van ' + [string]$env:SSH_CLIENT + ')')",
        "$job = Start-Job -ScriptBlock $blokken[$id] -ArgumentList $N",
        "if (-not (Wait-Job $job -Timeout 20)) { Stop-Job $job; Remove-Job $job -Force; Weiger 'time-out (20 s)' }",
        "Receive-Job $job",
        "Remove-Job $job -Force",
        "",
    ]
    return "\n".join(r)


def installatie(os_naam, pubkey=None):
    """Stappen voor de host (tekst voor de GUI)."""
    sleutel = pubkey or "ssh-ed25519 AAAA… aiverslag-inspecteur"
    if os_naam == "windows":
        return [
            "Installeer OpenSSH Server (Instellingen › Apps › Optionele onderdelen) en maak een lokale gebruiker aiv-inspect (lid van Administrators "
            "voor Get-WinEvent/Defender, of Event Log Readers voor minder).",
            "Zet aiv-inspect.ps1 in C:\\ProgramData\\aiverslag\\ (alleen Administrators/SYSTEM mogen schrijven).",
            "Voeg in C:\\ProgramData\\ssh\\sshd_config toe: Match User aiv-inspect · ForceCommand powershell.exe -NoProfile -NonInteractive "
            "-ExecutionPolicy Bypass -File C:\\ProgramData\\aiverslag\\aiv-inspect.ps1 · AllowAgentForwarding no · AllowTcpForwarding no · "
            "X11Forwarding no · PermitTTY no",
            f"Zet de publieke sleutel in de authorized_keys van aiv-inspect (beheerders: C:\\ProgramData\\ssh\\administrators_authorized_keys): "
            f"restrict {sleutel}",
            "Herstart de dienst sshd; klik daarna op Koppelen (controleer de vingerafdruk met: ssh-keygen -lf C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub).",
        ]
    return [
        "Maak een gebruiker zonder wachtwoord: useradd -r -m -s /bin/sh aiv-inspect",
        "Zet de wrapper op /usr/local/bin/aiv-inspect (eigenaar root, chmod 755).",
        "Sudo voor volledige gegevens (processen en poorten van alle gebruikers): in /etc/sudoers.d/aiv-inspect: "
        "aiv-inspect ALL=(root) NOPASSWD: /usr/local/bin/aiv-inspect — en: Defaults!/usr/local/bin/aiv-inspect env_keep += \"SSH_ORIGINAL_COMMAND\"",
        f"In ~aiv-inspect/.ssh/authorized_keys: restrict,command=\"sudo -n /usr/local/bin/aiv-inspect\" {sleutel}  "
        "(zonder sudo: command=\"/usr/local/bin/aiv-inspect\")",
        "Optioneel in /etc/ssh/sshd_config: Match User aiv-inspect · ForceCommand /usr/local/bin/aiv-inspect · AllowAgentForwarding no · "
        "AllowTcpForwarding no · X11Forwarding no · PermitTTY no",
        "Klik daarna op Koppelen en vergelijk de vingerafdruk met: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub",
    ]
