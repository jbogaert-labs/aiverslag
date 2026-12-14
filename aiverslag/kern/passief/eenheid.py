# kern/passief/eenheid.py — ext59: de systemd-units van de meldwachter en de poortproef voor de installer (besluiten 36, 41, 42, 44, 47).
# Puur op trapproef() na (die roept ss en systemctl aan, in te spuiten met AIV_SS en AIV_SYSTEMCTL), zodat de installer (kern/installatie.py:
# HULP meldwachter) en de eenheidstest ze zonder pakket kunnen gebruiken.
#   unit_tekst(paden, groepen, trap)  aiverslag-meldwachter.service: Type=simple, Restart=always, eigen afscherming (niet letterlijk
#                                      ext40.conf: geen video/render, SupplementaryGroups=adm alleen als de aanroeper 'adm' meegeeft,
#                                      CapabilityBoundingSet= leeg, PrivateDevices, SystemCallFilter, …), Sockets= alleen bij trap
#   socket_tekst(poort)               aiverslag-trap.socket: ListenDatagram=162, BindIPv6Only=both (systemd bindt als root en geeft fd 3)
#   trapproef(poort)                  wie luistert al op UDP 162: {stand: vrij | bezet | eigen, proces, snmptrapd}
import os
import re
import json
import shutil
import subprocess

DIENST = "aiverslag-meldwachter.service"
SOCKET = "aiverslag-trap.socket"
MWUNITS = (SOCKET, DIENST)                 # stoppen in deze volgorde: eerst de socket, dan de dienst (besluit 41)
AFSCHERMING = ("NoNewPrivileges=yes", "PrivateTmp=yes", "ProtectSystem=strict", "ProtectHome=yes", "ProtectKernelTunables=yes",
               "ProtectKernelModules=yes", "ProtectControlGroups=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes",
               "CapabilityBoundingSet=", "PrivateDevices=yes", "SystemCallFilter=@system-service", "SystemCallArchitectures=native",
               "ProtectKernelLogs=yes", "ProtectClock=yes", "ProtectHostname=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes",
               "MemoryDenyWriteExecute=yes", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX")
_PAD = re.compile(r"[A-Za-z0-9/._@+-]{1,200}")
_NAAM = re.compile(r"[a-z_][a-z0-9_-]{0,31}")


def _pad(p, naam):
    p = str(p or "")
    if not p.startswith("/") or not _PAD.fullmatch(p) or "/../" in p + "/":
        raise ValueError(f"{naam}: een absoluut pad zonder spaties of bijzondere tekens")
    return p.rstrip("/") or "/"


def _rw_pad(p):
    """Een eigen schrijfbaar pad uit ext40.conf (DB of PUSH_KEYFILE buiten AIV_DATA): absoluut, zonder regeleinde of aanhalingsteken."""
    p = str(p or "")
    if not p.startswith("/") or len(p) > 1024 or any(t in p for t in "\n\r\"'\\") or "/../" in p + "/":
        raise ValueError("extra_rw: een absoluut pad zonder aanhalingstekens of regeleinden")
    return p.rstrip("/") or "/"


def unit_tekst(paden, groepen=(), trap=False):
    """De tekst van aiverslag-meldwachter.service. paden = {d: codemap (/opt/aiverslag), envf: env-bestand, data: gegevensmap
    (ReadWritePaths en HOME), gebruiker: dienstgebruiker of leeg (dan geen User/Group: installatie als root), extra_rw: de eigen paden
    buiten de gegevensmap uit ReadWritePaths van ext40.conf (zoals de werker ze krijgt; met '-': ontbreekt het pad, dan start de dienst
    toch)}; groepen = de groepen die de
    aanroeper voorstelt (alleen 'adm' blijft over, en alleen als de aanroeper hem geeft: dat doet hij als SYSLOG_DIR bestaat); trap = er
    is een aiverslag-trap.socket (Sockets=, Wants=)."""
    d = _pad(paden.get("d") or "/opt/aiverslag", "d")
    envf = _pad(paden.get("envf") or "/etc/aiverslag.env", "envf")
    data = _pad(paden.get("data") or d, "data")
    gebruiker = str(paden.get("gebruiker") or "")
    if gebruiker and not _NAAM.fullmatch(gebruiker):
        raise ValueError("gebruiker: ongeldige naam")
    rw = [data]
    for p in paden.get("extra_rw") or ():
        p = "-" + _rw_pad(p)
        rw.append(f'"{p}"' if re.search(r"\s", p) else p)
    py = os.path.join(d, "venv", "bin", "python")
    r = ["# ext59: de meldwachter van AI-verslag — escalatie van het meldingsbeleid (elke 30 s), syslogregels (elke 10 s) en de",
         "# SNMP-trap-ontvanger (fd 3 van aiverslag-trap.socket). Resident; elke installer stopt eerst aiverslag-trap.socket en dan deze",
         "# dienst vóór de code, en start ze pas na de rooktest. Stoppen: sudo systemctl stop aiverslag-trap.socket aiverslag-meldwachter.service",
         "[Unit]", "Description=AI-verslag: meldwachter (escalatie, syslogregels, SNMP-traps)", "After=network-online.target",
         "Wants=network-online.target" + (f" {SOCKET}" if trap else ""), "", "[Service]", "Type=simple", f"WorkingDirectory={d}",
         f"EnvironmentFile=-{envf}", f"ExecStart={py} -m kern.passief meldwachter", "Restart=always", "RestartSec=10", "Nice=5",
         "MemoryMax=256M", "TasksMax=32", "TimeoutStopSec=30", "KillMode=mixed"]
    if trap:
        r.append(f"Sockets={SOCKET}")
    if gebruiker:
        r += [f"User={gebruiker}", f"Group={gebruiker}"]
    if "adm" in (groepen or ()):
        r.append("SupplementaryGroups=adm")
    r += [f"Environment=HOME={data}", "UMask=0027"] + list(AFSCHERMING) + ["ReadWritePaths=" + " ".join(dict.fromkeys(rw)), "", "[Install]",
                                                                         "WantedBy=multi-user.target"]
    return "\n".join(r) + "\n"


def socket_tekst(poort=162):
    """De tekst van aiverslag-trap.socket."""
    poort = int(poort)
    if not 1 <= poort <= 65535:
        raise ValueError("poort: 1 tot 65535")
    return ("# ext59: de SNMP-trap-poort van de meldwachter. systemd bindt als root en geeft de socket als fd 3 door; de dienst zelf krijgt\n"
            "# geen enkele capability. Alleen geschreven bij V5_TRAP=1.\n"
            f"[Unit]\nDescription=AI-verslag: SNMP-traps (UDP {poort})\n\n[Socket]\nListenDatagram={poort}\nBindIPv6Only=both\n"
            f"ReceiveBuffer=262144\nService={DIENST}\n\n[Install]\nWantedBy=sockets.target\n")


def _draai(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def _proces(regel):
    m = re.search(r'users:\(\("([^"]{1,64})"', regel)
    return m.group(1) if m else None


def trapproef(poort=162):
    """Wie gebruikt UDP <poort> al? {stand: vrij | bezet | eigen, proces, snmptrapd: bool, ss: bool}. 'eigen' = de eigen
    aiverslag-trap.socket is actief (een herinstallatie zet hem nooit uit, besluit 42). ss en systemctl zijn in te spuiten met AIV_SS en
    AIV_SYSTEMCTL (tests); ontbreekt ss, dan telt alleen systemctl (stand vrij, ss=false)."""
    ss = os.environ.get("AIV_SS", "ss") or "ss"
    sc = os.environ.get("AIV_SYSTEMCTL", "systemctl") or "systemctl"
    uit = {"stand": "vrij", "proces": None, "snmptrapd": False, "ss": False, "poort": int(poort)}
    if shutil.which(sc) or os.path.isfile(sc):
        rc, out = _draai([sc, "is-active", SOCKET])
        if rc == 0 and out.strip() == "active":
            uit.update(stand="eigen", proces="systemd")
            return uit
        rc, out = _draai([sc, "is-active", "snmptrapd"])
        if rc == 0 and out.strip() == "active":
            uit.update(stand="bezet", proces="snmptrapd", snmptrapd=True)
    if shutil.which(ss) or os.path.isfile(ss):
        rc, out = _draai([ss, "-Hlunp", f"sport = :{int(poort)}"])
        if rc == 0:
            uit["ss"] = True
            regels = [x for x in out.splitlines() if x.strip()]
            if regels and uit["stand"] == "vrij":
                uit.update(stand="bezet", proces=_proces(regels[0]))     # None: ss kent het proces niet (andere namespace, hidepid)
    return uit


def main(argv):
    """python -m kern.passief trapproef [poort] → één JSON-regel."""
    poort = int(argv[0]) if argv and argv[0].isdigit() else 162
    print(json.dumps(trapproef(poort), ensure_ascii=False))
    return 0
