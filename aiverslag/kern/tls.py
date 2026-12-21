# kern/tls.py — 1.8.4 (AV-08): één plek voor de TLS-controle van de uitgaande API-verbindingen (OPNsense, Proxmox, Zabbix).
#  Waarde van de instelling: 0 = geen controle (standaard, voor de zelfgetekende certificaten van een thuisnetwerk), 1 = de CA's van
#  het systeem, of het pad naar een CA-bestand (bv. het certificaat van de firewall). Een pad dat niet bestaat geeft nu een FOUT
#  (vroeger stil geen controle): wie controle vraagt, krijgt controle of een melding, nooit stil niets.
#   INZ_OPN_VERIFY   OPNsense (alle onderdelen, oud en nieuw)
#   PVE_VERIFY       Proxmox
#   ZBX_VERIFY       Zabbix
# One place for TLS verification of outgoing API calls. 0 = off (default), 1 = system CAs, or a path to a CA file.
import os


def _waarde(naam):
    v = (os.environ.get(naam) or "0").strip()
    if v in ("", "0", "nee", "false", "uit"):
        return False
    if v in ("1", "ja", "true", "aan"):
        return True
    return v                                      # een pad: bestaat het niet, dan faalt de verbinding met een duidelijke fout


def opn():
    return _waarde("INZ_OPN_VERIFY")


def pve():
    return _waarde("PVE_VERIFY")


def zbx():
    return _waarde("ZBX_VERIFY")


def stand():
    """Voor de zelftest: per bron (naam, instelling, waarde, ok, uitleg)."""
    uit = []
    for bron, naam in (("OPNsense", "INZ_OPN_VERIFY"), ("Proxmox", "PVE_VERIFY"), ("Zabbix", "ZBX_VERIFY")):
        v = _waarde(naam)
        if v is False:
            uit.append((bron, naam, "0", False, "geen certificaatcontrole"))
        elif v is True:
            uit.append((bron, naam, "1", True, "CA's van het systeem"))
        else:
            uit.append((bron, naam, v, os.path.isfile(v), "CA-bestand" if os.path.isfile(v) else "CA-bestand bestaat niet"))
    return uit
