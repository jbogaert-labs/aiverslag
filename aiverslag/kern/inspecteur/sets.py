# kern/inspecteur/sets.py — de allowlist van de inspecteur (ext44): elk commando heeft een vaste id, de besturingssystemen waarop
# het mag, hoogstens één numeriek argument met een bereik, het VASTE commando (Linux: sh, Windows: PowerShell) en een parser.
# Dezelfde catalogus maakt de ForceCommand-wrapper voor de host (wrapper.py): de client stuurt alleen "aiv <id> [getal]", de host
# voert alleen het vaste commando uit dat bij die id hoort. Er is nergens vrije tekst, shell-interpolatie of eval.
import re

ID_RE = re.compile(r"^[a-z0-9]{1,8}(\.[a-z0-9]{1,16})?$")
OS = ("linux", "proxmox", "windows")

SETS = {
    "ping": {"os": OS, "titel": "verbinding testen", "sh": "echo \"aiv-inspect ok 1 $(uname -s 2>/dev/null)\"", "ps": "'aiv-inspect ok 1 windows'",
             "parser": "ping"},
    # ---------------------------------------------------------------- Linux (en Proxmox)
    "linux.ss": {"os": ("linux", "proxmox"), "titel": "verbindingen (ss -tunap)", "sh": "ss -tunap", "parser": "ss"},
    "linux.listen": {"soort": "poort", "os": ("linux", "proxmox"), "titel": "luisterende poorten (ss -tulnp)", "sh": "ss -tulnp", "parser": "ss_listen"},
    "linux.ps": {"soort": "proces", "os": ("linux", "proxmox"), "titel": "processen (ps -eo pid,ppid,user,etime,cmd)", "sh": "ps -eo pid,ppid,user,etime,cmd --no-headers",
                 "parser": "ps"},
    "linux.last": {"soort": "login", "os": ("linux", "proxmox"), "titel": "laatste logins (last -n N)", "arg": ("n", 1, 200, 30), "sh": "last -n \"$N\" -w", "parser": "last"},
    "linux.who": {"os": ("linux", "proxmox"), "titel": "wie is er ingelogd (who)", "sh": "who", "parser": "who"},
    "linux.failed": {"os": ("linux", "proxmox"), "titel": "gefaalde diensten (systemctl --failed)", "sh": "systemctl --failed --no-legend --plain",
                     "parser": "failed"},
    "linux.services": {"soort": "dienst", "os": ("linux", "proxmox"), "titel": "draaiende diensten", "sh": "systemctl list-units --type=service --state=running --no-legend --plain",
                       "parser": "services"},
    "linux.timers": {"soort": "timer", "os": ("linux", "proxmox"), "titel": "systemd-timers", "sh": "systemctl list-timers --all --no-legend --plain", "parser": "timers"},
    "linux.cron": {"soort": "cron", "os": ("linux", "proxmox"), "titel": "crontabs (systeem en gebruikers)",
                   # bestandsnamen nooit in een programma (sed/awk) plakken: een spoolbestand met een vreemde naam zou code worden
                   "sh": "sh -c 'cat /etc/crontab /etc/cron.d/* 2>/dev/null; for f in /var/spool/cron/crontabs/*; do [ -f \"$f\" ] || continue; "
                         "n=${f##*/}; while IFS= read -r l || [ -n \"$l\" ]; do printf \"%s: %s\\n\" \"$n\" \"$l\"; done < \"$f\"; done 2>/dev/null'",
                   "parser": "cron"},
    "linux.users": {"soort": "gebruiker", "os": ("linux", "proxmox"), "titel": "gebruikers (getent passwd)", "sh": "getent passwd", "parser": "passwd"},
    "linux.docker": {"soort": "container", "os": ("linux", "proxmox"), "titel": "containers (docker ps)", "sh": "docker ps --format '{{.ID}}|{{.Image}}|{{.Names}}|{{.Status}}'",
                     "parser": "docker"},
    "linux.journal": {"os": ("linux", "proxmox"), "titel": "journal: waarschuwingen (laatste N uur)", "arg": ("uren", 1, 24, 1),
                      "sh": "journalctl -p warning --since \"-${N}h\" --no-pager -o short-iso -n 300", "parser": "journal"},
    "linux.tmp": {"os": ("linux", "proxmox"), "titel": "nieuwe bestanden in /tmp, /dev/shm, /var/tmp (laatste N minuten)", "arg": ("minuten", 1, 1440, 60),
                  "sh": "find /tmp /dev/shm /var/tmp -xdev -type f -mmin \"-$N\" -printf '%TY-%Tm-%Td %TH:%TM|%m|%u|%s|%p\\n' 2>/dev/null | head -n 500",
                  "parser": "tmp"},
    # ---------------------------------------------------------------- Proxmox
    "pve.tasks": {"os": ("proxmox",), "titel": "Proxmox-taken (pvesh get /cluster/tasks)", "sh": "pvesh get /cluster/tasks --output-format json",
                  "parser": "pve_tasks"},
    "pve.qm": {"soort": "vm", "os": ("proxmox",), "titel": "VM's (qm list)", "sh": "qm list", "parser": "pve_lijst"},
    "pve.pct": {"soort": "ct", "os": ("proxmox",), "titel": "containers (pct list)", "sh": "pct list", "parser": "pve_lijst"},
    # ---------------------------------------------------------------- Windows (PowerShell, -NonInteractive -NoProfile)
    "win.tcp": {"soort": "poort", "os": ("windows",), "titel": "TCP-verbindingen en luisterende poorten (Get-NetTCPConnection)",
                "ps": "Get-NetTCPConnection -State Established,Listen | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,"
                      "@{n='State';e={[string]$_.State}},OwningProcess,@{n='Proces';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}}"
                      " | ConvertTo-Json -Compress -Depth 3", "parser": "win_tcp"},
    "win.proc": {"soort": "proces", "os": ("windows",), "titel": "processen (Get-Process)",
                 "ps": "Get-Process | Select-Object Id,ProcessName,Path,@{n='Start';e={if($_.StartTime){$_.StartTime.ToString('o')}}} | ConvertTo-Json -Compress -Depth 3",
                 "parser": "win_proc"},
    "win.events": {"os": ("windows",), "titel": "beveiligingslog: logins, mislukte logins, nieuwe processen, nieuwe gebruikers (laatste N uur)",
                   "arg": ("uren", 1, 72, 24),
                   "ps": "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4624,4625,4688,4720;StartTime=(Get-Date).AddHours(-$N)} -MaxEvents 300 "
                         "-ErrorAction SilentlyContinue | Select-Object @{n='Tijd';e={$_.TimeCreated.ToString('o')}},Id,"
                         "@{n='Tekst';e={($_.Message -split \"`n\")[0..12] -join ' '}} | ConvertTo-Json -Compress -Depth 3", "parser": "win_events"},
    "win.defender": {"os": ("windows",), "titel": "Microsoft Defender: detecties (Get-MpThreatDetection) en status",
                     "ps": "@{detecties=@(Get-MpThreatDetection -ErrorAction SilentlyContinue | Select-Object ThreatID,ProcessName,"
                           "@{n='Bestanden';e={$_.Resources -join ';'}},@{n='Tijd';e={$_.InitialDetectionTime.ToString('o')}},ActionSuccess);"
                           "status=(Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,"
                           "@{n='Handtekeningen';e={$_.AntivirusSignatureLastUpdated.ToString('o')}})} | ConvertTo-Json -Compress -Depth 4",
                     "parser": "win_defender"},
    "win.tasks": {"soort": "taak", "os": ("windows",), "titel": "geplande taken (Get-ScheduledTask)",
                  "ps": "Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | Select-Object TaskPath,TaskName,@{n='State';e={[string]$_.State}},Author,"
                        "@{n='Actie';e={($_.Actions | ForEach-Object {$_.Execute + ' ' + $_.Arguments}) -join ' ; '}} | ConvertTo-Json -Compress -Depth 3",
                  "parser": "win_tasks"},
    "win.startup": {"soort": "startup", "os": ("windows",), "titel": "opstartprogramma's (Win32_StartupCommand)",
                    "ps": "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | ConvertTo-Json -Compress -Depth 3",
                    "parser": "win_startup"},
    "win.users": {"soort": "gebruiker", "os": ("windows",), "titel": "lokale gebruikers (Get-LocalUser)",
                  "ps": "Get-LocalUser | Select-Object Name,Enabled,@{n='LaatsteLogin';e={if($_.LastLogon){$_.LastLogon.ToString('o')}}} | ConvertTo-Json -Compress -Depth 3",
                  "parser": "win_users"},
    "win.firewall": {"os": ("windows",), "titel": "Windows Firewall-profielen", "ps": "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
                     "parser": "win_firewall"},
    "win.dns": {"os": ("windows",), "titel": "DNS-cache (Get-DnsClientCache)", "ps": "Get-DnsClientCache | Select-Object Entry,Data -First 300 | ConvertTo-Json -Compress",
                "parser": "win_dns"},
    "win.ps4104": {"os": ("windows",), "titel": "PowerShell-scriptblokken (4104, laatste N uur)", "arg": ("uren", 1, 72, 24),
                   "ps": "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational';Id=4104;StartTime=(Get-Date).AddHours(-$N)} "
                         "-MaxEvents 100 -ErrorAction SilentlyContinue | Select-Object @{n='Tijd';e={$_.TimeCreated.ToString('o')}},"
                         "@{n='Tekst';e={$_.Message.Substring(0, [Math]::Min(400, $_.Message.Length))}} | ConvertTo-Json -Compress -Depth 3",
                   "parser": "win_4104"},
}

STANDAARD = {
    "linux": ["ping", "linux.ss", "linux.listen", "linux.ps", "linux.last", "linux.who", "linux.failed", "linux.services", "linux.timers", "linux.cron",
              "linux.users", "linux.docker", "linux.journal", "linux.tmp"],
    "proxmox": ["ping", "linux.ss", "linux.listen", "linux.ps", "linux.last", "linux.who", "linux.failed", "linux.services", "linux.timers", "linux.cron",
                "linux.users", "linux.journal", "linux.tmp", "pve.tasks", "pve.qm", "pve.pct"],
    "windows": ["ping", "win.tcp", "win.proc", "win.events", "win.defender", "win.tasks", "win.startup", "win.users", "win.firewall", "win.dns", "win.ps4104"],
}


def voor_os(os_naam):
    return [k for k, v in SETS.items() if os_naam in v["os"]]


def valideer_id(cid, os_naam=None):
    if not isinstance(cid, str) or not ID_RE.match(cid) or cid not in SETS:
        raise ValueError(f"onbekend commando {str(cid)[:30]!r} (niet in de allowlist)")
    if os_naam and os_naam not in SETS[cid]["os"]:
        raise ValueError(f"commando {cid} is niet toegestaan voor {os_naam}")
    return cid


def valideer_arg(cid, waarde):
    """Het enige argument: een geheel getal binnen het bereik van het commando (of de standaard). Nooit tekst."""
    spec = SETS[cid].get("arg")
    if spec is None:
        if waarde not in (None, ""):
            raise ValueError(f"{cid} neemt geen argument")
        return None
    naam, lo, hi, d = spec
    if waarde in (None, ""):
        return d
    if isinstance(waarde, bool) or not re.fullmatch(r"\d{1,5}", str(waarde).strip()):
        raise ValueError(f"{cid}: {naam} moet een geheel getal zijn")
    v = int(str(waarde).strip())
    if not lo <= v <= hi:
        raise ValueError(f"{cid}: {naam} moet tussen {lo} en {hi} liggen")
    return v


def regel(cid, arg=None):
    """Wat de client over SSH stuurt: 'aiv <id> [getal]' (de wrapper op de host vertaalt dat naar het vaste commando)."""
    valideer_id(cid)
    a = valideer_arg(cid, arg)
    return f"aiv {cid}" + (f" {a}" if a is not None else "")


def catalogus():
    return [{"id": k, "titel": v["titel"], "os": list(v["os"]), "arg": (dict(zip(("naam", "min", "max", "standaard"), v["arg"])) if v.get("arg") else None)}
            for k, v in SETS.items()]
