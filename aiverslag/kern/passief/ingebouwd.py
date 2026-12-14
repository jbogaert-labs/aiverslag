# kern/passief/ingebouwd.py — ext59: de ingebouwde regels, **puur** (geen databank, geen instellingen). De patronen gebruiken .{0,50}
# in plaats van .* (besluit 34) en zijn beperkt tot hun programma waar dat kan (besluit 52a); de syslogregels beginnen in de modus
# 'proef' (alleen tellen: "zou N meldingen gegeven hebben", nooit signaal(); besluit 52c). Getoetst op voorbeeldregels uit de
# documentatie van de leveranciers in fase19_syslog (geen echte logs). pas_regel bevat alleen eigen regels en aanpassingen.
#
# Syslogregel (§8.2): naam, patroon, hoofdletters, hosts (globs op de bestandsnaam zonder .log; leeg = de regel doet niets), prog (globs
# op het programma; leeg = elk), ernst, drempel, venster_min, sleutel (host | host+ip | host+groep), herstel_min, herstel_patroon,
# uitsluiten, modus (proef | aan | uit), uitleg (alleen de GUI).
# Trapregel (§9.5): naam, oid (exact, prefix met .* of alternatieven met |), van, ernst, sleutel (geen | ifIndex | varbind:<oid>), herstel_oid, herstel_min
# (0 = gebeurtenis: open en na 10 min vanzelf opgelost), drempel, venster_min, modus.

PROXMOX_MAILT = "Proxmox mailt dit ook zelf."

SYSLOG = {
    "ib_gateway": {"naam": "Gateway weg (dpinger)", "prog": ["dpinger"], "patroon": r"\bALARM\b", "uitsluiten": r"\bAlarm: 0\b",
                   "herstel_patroon": r"\b(clear|Alarm: 0)\b", "ernst": "hoog", "drempel": 1, "venster_min": 5, "herstel_min": 30},
    # besluit 7: alleen FAULT telt; een gewone VIP-wissel (MASTER of BACKUP) is failover en geen storing
    "ib_ha_wissel": {"naam": "HA-knoop in FAULT", "prog": ["keepalived", "Keepalived*", "kernel"],
                     "patroon": r"\b(Entering FAULT STATE|carp\b.{0,80}\bFAULT)\b", "ernst": "midden", "drempel": 1, "venster_min": 5,
                     "herstel_min": 30, "modus": "uit", "uitleg": "Een VIP-wissel is failover (zie ext58); alleen FAULT telt."},
    # flapdetectie: ≥ 6 overgangen naar MASTER in 10 min per host
    "ib_ha_flap": {"naam": "HA-knoop flapt (MASTER)", "prog": ["keepalived", "Keepalived*", "kernel"],
                   "patroon": r"\b(Entering MASTER STATE|carp\b.{0,50}-> MASTER)\b", "ernst": "midden", "drempel": 6, "venster_min": 10,
                   "herstel_min": 30, "modus": "uit", "uitleg": "Een VIP-wissel is failover (zie ext58); pas 6 keer MASTER in 10 min telt."},
    "ib_zfs": {"naam": "ZFS-pool niet gezond", "prog": ["zed", "kernel", "zpool"],
               "patroon": r"\b(zfs|zpool|pool)\b.{0,80}\b(DEGRADED|FAULTED|UNAVAIL)\b", "ernst": "hoog", "drempel": 1, "venster_min": 5,
               "herstel_min": 60, "uitleg": PROXMOX_MAILT},
    "ib_corosync": {"naam": "Clusterlink down (corosync)", "prog": ["corosync"], "patroon": r"\blink\b.{0,50}\bis down\b",
                    "herstel_patroon": r"\blink\b.{0,50}\bis up\b", "ernst": "hoog", "drempel": 1, "venster_min": 5, "herstel_min": 60},
    "ib_vzdump": {"naam": "Back-up mislukt (Proxmox)", "prog": ["vzdump", "proxmox-backup*", "pvescheduler", "pvedaemon"],
                  "patroon": r"\b(vzdump|backup)\b.{0,80}\b(ERROR|failed|errors)\b|\bTASK ERROR\b", "ernst": "midden", "drempel": 1,
                  "venster_min": 5, "herstel_min": 720, "uitleg": PROXMOX_MAILT},
    "ib_smart": {"naam": "Schijf meldt een SMART-fout", "prog": ["smartd"], "patroon": r"\b(FAILED|Prefailure|Currently unreadable)\b",
                 "hoofdletters": True,                     # alleen FAILED in hoofdletters: niet 'open() failed' of 'failed to read'
                 # ext63: een temperatuurattribuut (Airflow_Temperature_Cel, Temperature_Celsius) dat ooit boven zijn grens ging, is geen
                 # stervende schijf; smartd herhaalt dat elke halve dag ('FAILED in the past')
                 "uitsluiten": r"Temperature",
                 "ernst": "hoog", "drempel": 1, "venster_min": 5, "herstel_min": 1440, "uitleg": PROXMOX_MAILT},
    "ib_io": {"naam": "I/O-fouten (kernel)", "prog": ["kernel"], "patroon": r"\b(I/O error|blk_update_request)\b", "ernst": "midden",
              "drempel": 5, "venster_min": 10, "herstel_min": 60},
    "ib_oom": {"naam": "Geheugen op (OOM)", "prog": ["kernel", "systemd", "systemd-oomd"], "patroon": r"\b(Out of memory|oom-kill)",
               "ernst": "midden", "drempel": 1, "venster_min": 5, "herstel_min": 60},
    "ib_schijf_vol": {"naam": "Schijf vol", "prog": [], "patroon": r"No space left on device", "ernst": "hoog", "drempel": 1,
                      "venster_min": 5, "herstel_min": 60},
    "ib_nic": {"naam": "Netwerkkaart down", "prog": ["kernel"], "patroon": r"(\w[\w.-]{0,30}): NIC Link is Down",
               "herstel_patroon": r"(\w[\w.-]{0,30}): NIC Link is Up", "sleutel": "host+groep", "ernst": "midden", "drempel": 1,
               "venster_min": 5, "herstel_min": 1440},
    # besluiten 2 en 7: standaard uit; aangezet alleen op de hosts die je zelf invult (leeg = de regel doet niets)
    "ib_omada_ap": {"naam": "Omada-AP offline", "prog": [], "hosts": [], "patroon": r"\bAP\b.{0,50}\b(disconnected|went offline|heartbeat lost)\b",
                    "uitsluiten": r"\b(client|STA|station)\b", "herstel_patroon": r"\bAP\b.{0,50}\b(connected|online)\b", "ernst": "midden",
                    "drempel": 1, "venster_min": 5, "herstel_min": 30, "modus": "uit",
                    "uitleg": "De Omada-API meldt dit al (bron netwerk); vul de hosts van je controller in."},
    "ib_omada_rogue": {"naam": "Rogue AP of DHCP (Omada)", "prog": [], "patroon": r"\brogue\b.{0,50}\b(AP|DHCP)\b", "ernst": "midden",
                       "drempel": 1, "venster_min": 5, "herstel_min": 1440},
    "ib_ssh_brute": {"naam": "Veel mislukte SSH-aanmeldingen", "prog": ["sshd", "sshd-session", "sshd-auth"],
                     "patroon": r"\b(Failed password|Invalid user)\b", "sleutel": "host+ip", "ernst": "laag", "drempel": 20, "venster_min": 10,
                     "herstel_min": 60, "uitleg": "CrowdSec bant al; alleen tellen."},
    "ib_segfault": {"naam": "Programma crasht (segfault)", "prog": ["kernel"], "patroon": r"\bsegfault\b", "ernst": "laag", "drempel": 3,
                    "venster_min": 60, "herstel_min": 360},
    "ib_pve_firewall": {"naam": "Proxmox-firewall: statusfout", "prog": ["pve-firewall"], "patroon": r"\bstatus update error\b",
                        "ernst": "laag", "drempel": 3, "venster_min": 60, "herstel_min": 360},
    "ib_dsm_volume": {"naam": "Synology: opslagpool of volume niet gezond", "prog": [],
                      "patroon": r"\b(volume|storage pool)\b.{0,60}\b(degraded|crashed)\b", "ernst": "hoog", "drempel": 1, "venster_min": 5,
                      "herstel_min": 1440},
    "ib_dsm_schijf": {"naam": "Synology: schijf faalt", "prog": [], "patroon": r"\b(disk|drive)\b.{0,60}\b(failing|failed|abnormal)\b",
                      "ernst": "hoog", "drempel": 1, "venster_min": 5, "herstel_min": 1440},
}
SYSLOG_STANDAARD = {"hoofdletters": False, "hosts": ["*"], "prog": [], "ernst": "midden", "drempel": 1, "venster_min": 5,
                    "sleutel": "host", "herstel_min": 60, "herstel_patroon": "", "uitsluiten": "", "modus": "proef", "uitleg": ""}

# trapregels (§9.5): standaard aan (de ontvanger zelf staat standaard uit en opent niets zonder community, besluiten 4 en 29)
LINKDOWN, LINKUP = "1.3.6.1.6.3.1.1.5.3", "1.3.6.1.6.3.1.1.5.4"
TRAP = {
    "it_linkdown": {"naam": "Poort down", "oid": LINKDOWN, "herstel_oid": LINKUP, "sleutel": "ifIndex", "ernst": "midden",
                    "herstel_min": 0, "drempel": 1, "venster_min": 5},
    "it_auth": {"naam": "SNMP-aanmelding mislukt", "oid": "1.3.6.1.6.3.1.1.5.5", "sleutel": "geen", "ernst": "laag", "drempel": 3,
                "venster_min": 10, "herstel_min": 60, "uitleg": "CrowdSec bant al; alleen tellen."},
    "it_herstart": {"naam": "Toestel herstart", "oid": "1.3.6.1.6.3.1.1.5.1|1.3.6.1.6.3.1.1.5.2", "sleutel": "geen", "ernst": "info", "herstel_min": 0},
    "it_ups": {"naam": "UPS op batterij", "oid": "1.3.6.1.2.1.33.2.1", "herstel_oid": "1.3.6.1.2.1.33.2.4", "sleutel": "geen",
               "ernst": "hoog", "herstel_min": 60},
    "it_root": {"naam": "Nieuwe root-bridge", "oid": "1.3.6.1.2.1.17.0.1", "sleutel": "geen", "ernst": "midden", "herstel_min": 0},
}
TRAP_STANDAARD = {"van": [], "ernst": "midden", "sleutel": "geen", "herstel_oid": "", "herstel_min": 60, "drempel": 1, "venster_min": 5,
                  "modus": "aan", "uitleg": ""}
# wat je aan een ingebouwde regel mag aanpassen (ontwerp §2; 'hosts' erbij voor ib_omada_ap, besluit 7)
AANPASBAAR = ("modus", "ernst", "drempel", "venster_min", "herstel_min", "hosts")


def syslogregels():
    """{id: volledige definitie} van de ingebouwde syslogregels (kopieën)."""
    return {k: dict(SYSLOG_STANDAARD, **v) for k, v in SYSLOG.items()}


def trapregels():
    """{id: volledige definitie} van de ingebouwde trapregels (kopieën). it_herstart dekt cold- en warmStart (.1 en .2)."""
    return {k: dict(TRAP_STANDAARD, **v) for k, v in TRAP.items()}
