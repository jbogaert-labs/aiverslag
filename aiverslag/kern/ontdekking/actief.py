# kern/ontdekking/actief.py — ext55: de plaats van de actieve netwerkscan (taak 'ontdekking_scan'). In deze versie stuurt de ontdekking
# zelf GEEN pakketten: de inventaris komt volledig uit wat het verslag al weet (passief.py). De taaksoort bestaat wel (een taak uit een
# andere versie wordt netjes afgesloten), en de instelling V5_ONTDEK_ACTIEF wordt gelezen om in het paneel en het Stappenplan te tonen
# wat er zou gelden; 'uit' weigert ook de knop 'Nu scannen'.

from .. import E

UITLEG = "de actieve netwerkscan zit niet in deze versie: de inventaris komt uit wat het verslag al weet (ARP, DHCP, Omada, inspecteur, SNMP)"


def bereik():
    """'eigen' (standaard), 'uit' of 'lijst' (een komma-lijst van CIDR's of VLAN-nummers) volgens V5_ONTDEK_ACTIEF."""
    v = str(E("V5_ONTDEK_ACTIEF", "eigen") or "eigen").strip().lower()
    if v in ("eigen", "uit"):
        return v
    if v in ("0", "nee", "off", "false"):
        return "uit"
    return "lijst"


def taak(taak, ctx):
    """Een scantaak (uit een andere versie of met de hand in de wachtrij gezet): niets sturen, netjes afsluiten."""
    return {"overgeslagen": UITLEG}
