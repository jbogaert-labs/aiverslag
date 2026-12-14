# kern/playbooks/catalogus.py — de 14 playbooks van de AI-analist (ext43). Een playbook is data: welke controles de analist
# ALTIJD doet (deterministisch, vóór de AI-stappen), welke tegencontroles (wat het tegendeel zou bewijzen), welke acties jij kunt
# nemen (elk met de exacte bestaande API-oproep — de analist voert er zelf nooit één uit), wat je zelf moet doen en wanneer je
# opnieuw kijkt. Sjablonen: {dev} eigen toestel, {doel} extern IP, {dom} domein, {incident} incident-id, {titel} playbooktitel.

# acties die in meerdere playbooks terugkomen (exacte bestaande routes)
QUARANTAINE = {"id": "quarantaine", "titel": "🚧 Toestel in quarantaine (24 u)", "methode": "POST", "pad": "/api/quarantaine",
               "body": {"ip": "{dev}", "uren": 24, "reden": "playbook {titel} ({incident})"}, "voorwaarde": "dev", "gevaar": "hoog",
               "uitleg": "isoleert het toestel van internet en de rest van het netwerk (ext25); vrijgeven via dezelfde knop"}
CAPTURE = {"id": "capture", "titel": "📼 Packet capture aanvragen (≤ 30 s)", "methode": "POST", "pad": "/api/inzicht/pcap/aanvragen",
           "body": {"host": "{dev}", "reden": "playbook {titel}: verkeer van het toestel bekijken", "incident": "{incident}"}, "voorwaarde": "dev",
           "gevaar": "laag", "uitleg": "korte opname op de firewall; jij keurt goed (PCAP_APPROVAL_MODE)"}
INSPECTIE = {"id": "inspectie", "titel": "🔬 Host inspecteren (SSH, alleen lezen)", "methode": "POST", "pad": "/api/inzicht/inspecteur/start",
             "body": {"ip": "{dev}", "incident": "{incident}"}, "voorwaarde": "host", "gevaar": "laag",
             "uitleg": "vaste, gevalideerde commando's op een geregistreerde host (fase 4); vergelijkt met de baseline"}
TERECHT = {"id": "label_terecht", "titel": "✅ Terecht (bevestigen)", "methode": "POST", "pad": "/api/inzicht/incident/label",
           "body": {"id": "{incident}", "label": "terecht"}, "voorwaarde": "incident", "gevaar": "laag",
           "uitleg": "jouw label telt als bewijs bij hetzelfde patroon later"}
VALS = {"id": "label_vals", "titel": "🙅 Vals alarm", "methode": "POST", "pad": "/api/inzicht/incident/label",
        "body": {"id": "{incident}", "label": "vals"}, "voorwaarde": "incident", "gevaar": "laag",
        "uitleg": "sluit het incident; hetzelfde patroon weegt later lichter"}
OPGELOST = {"id": "label_opgelost", "titel": "🧹 Opgelost", "methode": "POST", "pad": "/api/inzicht/incident/label",
            "body": {"id": "{incident}", "label": "opgelost"}, "voorwaarde": "incident", "gevaar": "laag", "uitleg": "sluit het incident"}
OPNIEUW = {"id": "analist_opnieuw", "titel": "🧪 Analist opnieuw laten kijken", "methode": "POST", "pad": "/api/inzicht/analist/start",
           "body": {"incident": "{incident}"}, "voorwaarde": "incident", "gevaar": "laag", "uitleg": "nieuwe run met het bewijs van nu"}
CTI = {"id": "cti", "titel": "🔎 CrowdSec CTI opvragen", "methode": "POST", "pad": "/api/cti/lookup",
       "body": {"ip": "{doel}", "reden": "playbook {titel}"}, "voorwaarde": "doel", "gevaar": "laag", "uitleg": "gebruikt één CTI-opzoeking van het dagquotum"}
STANDAARD = [TERECHT, VALS, OPGELOST, OPNIEUW]

PLAYBOOKS = {
    "besmet_toestel": {
        "titel": "Geïnfecteerd toestel", "claims": ["malware", "download", "spam", "blocklist", "scan_uit"],
        "uitleg": "Een eigen toestel gedraagt zich als besmet: malwaredownload, contact met lijst-IP's, spam of scans naar internet.",
        "controles": [{"tool": "toestel", "args": {"ip": "{dev}"}}, {"tool": "contact", "args": {"ip": "{dev}", "uren": 72}},
                      {"tool": "dnslog", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "detecties", "args": {"ip": "{dev}", "dagen": 7}},
                      {"tool": "intel", "args": {"waarde": "{doel}"}}, {"tool": "states", "args": {"ip": "{dev}"}}],
        "tegencontroles": [{"tool": "geo", "args": {"ip": "{doel}"}, "waarom": "groot AS/CDN maakt een lijsttreffer minder zeker"},
                           {"tool": "maltrail", "args": {"ip": "{dev}", "uren": 168}, "waarom": "bevestigt of ontkracht dezelfde bestemming"}],
        "acties": [QUARANTAINE, CAPTURE, INSPECTIE, CTI],
        "zelf": ["Scan het toestel met een up-to-date antivirus (offline scan bij Windows Defender).",
                 "Verander wachtwoorden die op het toestel gebruikt werden, vanaf een ánder toestel.",
                 "Herinstalleer het toestel als de besmetting bevestigd is."], "hercontrole_u": 24},
    "c2": {
        "titel": "Command-and-control", "claims": ["c2", "beacon"],
        "uitleg": "Het toestel praat (regelmatig) met een gekende C2-server of vertoont beacongedrag.",
        "controles": [{"tool": "intel", "args": {"waarde": "{doel}"}}, {"tool": "contact", "args": {"ip": "{dev}", "uren": 72}},
                      {"tool": "states", "args": {"ip": "{dev}"}}, {"tool": "insight", "args": {"ip": "{dev}", "uren": 24}},
                      {"tool": "dnslog", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "risico", "args": {"ip": "{doel}"}}],
        "tegencontroles": [{"tool": "geo", "args": {"ip": "{doel}"}, "waarom": "CDN/groot AS = mogelijk gedeelde infrastructuur"},
                           {"tool": "rdns", "args": {"ip": "{doel}"}, "waarom": "PTR van een legitieme dienst"}],
        "acties": [QUARANTAINE, CAPTURE, INSPECTIE, CTI],
        "zelf": ["Kijk welk programma op het toestel de verbinding maakt (Windows: Get-NetTCPConnection + Get-Process; Linux: ss -tunap).",
                 "Verwijder onbekende software en geplande taken; scan met een tweede antivirus."], "hercontrole_u": 12},
    "phishing": {
        "titel": "Phishing", "claims": ["phishing", "lookalike"],
        "uitleg": "Een toestel bezocht een phishingsite of een lookalike van je eigen domein.",
        "controles": [{"tool": "dnslog", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "intel", "args": {"waarde": "{dom}"}},
                      {"tool": "zenarmor", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "contact", "args": {"ip": "{dev}", "uren": 24}}],
        "tegencontroles": [{"tool": "intel", "args": {"waarde": "{doel}"}, "waarom": "een legitieme gedeelde host (Google Docs, …) is geen phishingserver"}],
        "acties": [CAPTURE],
        "zelf": ["Vraag de gebruiker of er iets ingevuld werd; zo ja: wachtwoord meteen wijzigen en 2FA aanzetten.",
                 "Meld de URL bij je bank of de dienst die nagemaakt werd."], "hercontrole_u": 24},
    "exploit": {
        "titel": "Exploitpoging / inbraak", "claims": ["exploit", "inbraak", "scan_extern"],
        "uitleg": "Een extern adres probeert een kwetsbaarheid uit te buiten of kwam binnen via een port-forward.",
        "controles": [{"tool": "crowdsec", "args": {"ip": "{doel}"}}, {"tool": "fwlog", "args": {"ip": "{doel}", "uren": 72}},
                      {"tool": "intel", "args": {"waarde": "{doel}"}}, {"tool": "risico", "args": {"ip": "{doel}"}},
                      {"tool": "proxy", "args": {"soort": "alle"}}],
        "tegencontroles": [{"tool": "geo", "args": {"ip": "{doel}"}, "waarom": "scanners van onderzoeksbedrijven zijn ruis"}],
        "acties": [CTI, INSPECTIE],
        "zelf": ["Controleer of de aangevallen dienst up-to-date is; zet de port-forward uit als hij niet nodig is."], "hercontrole_u": 24},
    "vpn_anomalie": {
        "titel": "VPN-anomalie", "claims": [],
        "uitleg": "Een VPN-sessie of -peer gedraagt zich anders dan normaal (nieuw land, verdacht adres, ongewone tijd).",
        "controles": [{"tool": "vpn", "args": {"soort": "alle"}}, {"tool": "audit", "args": {"uren": 72}}, {"tool": "intel", "args": {"waarde": "{doel}"}},
                      {"tool": "geo", "args": {"ip": "{doel}"}}],
        "tegencontroles": [{"tool": "rdns", "args": {"ip": "{doel}"}, "waarom": "mobiel netwerk of hotel-wifi verklaart een vreemd land"}],
        "acties": [CTI],
        "zelf": ["Trek de sleutel/het certificaat van de peer in als je de sessie niet herkent.", "Kijk of de gebruiker op dat moment echt verbonden was."],
        "hercontrole_u": 24},
    "rogue_device": {
        "titel": "Onbekend toestel (rogue device)", "claims": [],
        "uitleg": "Een nieuw, onbekend toestel verscheen op het netwerk.",
        "controles": [{"tool": "toestel", "args": {"ip": "{dev}"}}, {"tool": "ipv6", "args": {"ip": "{dev}"}}, {"tool": "contact", "args": {"ip": "{dev}", "uren": 24}},
                      {"tool": "dnslog", "args": {"ip": "{dev}", "uren": 24}}],
        "tegencontroles": [{"tool": "zenarmor", "args": {"ip": "{dev}", "uren": 24}, "waarom": "app-herkenning toont of het een gekend soort toestel is"}],
        "acties": [QUARANTAINE, CAPTURE],
        "zelf": ["Zoek het toestel fysiek (MAC-fabrikant, switchpoort of wifi-AP).", "Zet MAC-filtering of een apart VLAN voor gasten op."],
        "hercontrole_u": 12},
    "kwetsbare_dienst": {
        "titel": "Kwetsbare dienst", "claims": ["kwetsbaar", "kev_merk"],
        "uitleg": "Een dienst in je netwerk of op je WAN heeft een (actief misbruikt) lek.",
        "controles": [{"tool": "intel", "args": {"waarde": "{dom}"}}, {"tool": "toestel", "args": {"ip": "{dev}"}},
                      {"tool": "proxy", "args": {"soort": "alle"}}, {"tool": "acme", "args": {}}],
        "tegencontroles": [{"tool": "fwlog", "args": {"ip": "{dev}", "uren": 72}, "waarom": "is de dienst van buitenaf bereikbaar?"}],
        "acties": [INSPECTIE],
        "zelf": ["Installeer de update van de fabrikant (zie CISA KEV voor de deadline).", "Zet de dienst achter VPN zolang er geen update is."],
        "hercontrole_u": 72},
    "arp_spoofing": {
        "titel": "ARP-/IP-spoofing", "claims": ["spoofing"],
        "uitleg": "Een MAC-adres neemt het IP van een ander toestel (of van de firewall) over.",
        "controles": [{"tool": "toestel", "args": {"ip": "{dev}"}}, {"tool": "ipv6", "args": {"ip": "{dev}"}}, {"tool": "carp", "args": {}},
                      {"tool": "detecties", "args": {"ip": "{dev}", "dagen": 3}}],
        "tegencontroles": [{"tool": "routes", "args": {}, "waarom": "een repeater met MAC-NAT of CARP-failover verklaart een wisselend MAC"}],
        "acties": [QUARANTAINE, CAPTURE],
        "zelf": ["Zoek het toestel met het nieuwe MAC-adres; zet statische ARP voor de gateway als het blijft gebeuren."], "hercontrole_u": 6},
    "datalek": {
        "titel": "Datalek / exfiltratie", "claims": ["exfiltratie", "datalek"],
        "uitleg": "Grote uploads naar een onbekende bestemming, of een dienst die je gebruikt zat in een datalek.",
        "controles": [{"tool": "insight", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "contact", "args": {"ip": "{dev}", "uren": 72}},
                      {"tool": "geo", "args": {"ip": "{doel}"}}, {"tool": "intel", "args": {"waarde": "{doel}"}}],
        "tegencontroles": [{"tool": "zenarmor", "args": {"ip": "{dev}", "uren": 24}, "waarom": "back-up naar de cloud is een gekende grote upload"}],
        "acties": [QUARANTAINE, CAPTURE, INSPECTIE],
        "zelf": ["Ga na welke gegevens er op het toestel staan en of de upload verklaard kan worden (back-up, sync).",
                 "Bij een datalek bij een dienst: wachtwoord wijzigen, 2FA aanzetten."], "hercontrole_u": 12},
    "dns_tunneling": {
        "titel": "DNS-tunneling / DGA", "claims": ["tunnel", "dga"],
        "uitleg": "Lange of willekeurige DNS-namen in grote aantallen: gegevens of commando's verstopt in DNS.",
        "controles": [{"tool": "dnslog", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "detecties", "args": {"ip": "{dev}", "dagen": 3}},
                      {"tool": "unbound", "args": {}}, {"tool": "intel", "args": {"waarde": "{dom}"}}],
        "tegencontroles": [{"tool": "zenarmor", "args": {"ip": "{dev}", "uren": 24}, "waarom": "antivirus en CDN's gebruiken ook lange DNS-namen"}],
        "acties": [QUARANTAINE, CAPTURE],
        "zelf": ["Blokkeer het basisdomein in Unbound als het geen gekende dienst is."], "hercontrole_u": 12},
    "doh_bypass": {
        "titel": "DoH-/DNS-omzeiling", "claims": ["dns_omzeil"],
        "uitleg": "Het toestel gebruikt DNS-over-HTTPS/TLS of een externe DNS-server langs je eigen resolver om (filters en logging omzeild).",
        "controles": [{"tool": "doh", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "unbound", "args": {}}, {"tool": "tls", "args": {"ip": "{dev}"}}],
        "tegencontroles": [{"tool": "toestel", "args": {"ip": "{dev}"}, "waarom": "browsers (Firefox, Chrome) doen dit standaard; malware ook"}],
        "acties": [CAPTURE],
        "zelf": ["Zet DoH uit in de browser of via de canary 'use-application-dns.net'; blokkeer DoH-resolvers op poort 443/853."],
        "hercontrole_u": 72},
    "privilege_escalation": {
        "titel": "Privilege escalation / configuratie", "claims": ["config", "bescherming"],
        "uitleg": "Rechten of configuratie van de firewall veranderden onverwacht (nieuwe gebruiker, shell, API-sleutel, regel).",
        "controles": [{"tool": "audit", "args": {"uren": 72}}, {"tool": "syslog", "args": {}}, {"tool": "routes", "args": {}}, {"tool": "systeem", "args": {}}],
        "tegencontroles": [{"tool": "acme", "args": {}, "waarom": "een automatische vernieuwing past ook de configuratie aan"}],
        "acties": [],
        "zelf": ["Controleer in System › Configuration › History wie wat wijzigde; draai ongewenste wijzigingen terug.",
                 "Trek onbekende API-sleutels in en zet 2FA aan voor elke beheerder."], "hercontrole_u": 6},
    "laterale_beweging": {
        "titel": "Laterale beweging", "claims": ["lateraal", "scan_intern", "valstrik"],
        "uitleg": "Een toestel verkent of benadert andere toestellen in het eigen netwerk.",
        "controles": [{"tool": "fwlog", "args": {"ip": "{dev}", "uren": 24}}, {"tool": "detecties", "args": {"ip": "{dev}", "dagen": 3}},
                      {"tool": "states", "args": {"ip": "{dev}"}}, {"tool": "toestel", "args": {"ip": "{dev}"}}],
        "tegencontroles": [{"tool": "zenarmor", "args": {"ip": "{dev}", "uren": 24}, "waarom": "netwerkscanners, NAS-zoekers en printers scannen ook"}],
        "acties": [QUARANTAINE, CAPTURE, INSPECTIE],
        "zelf": ["Kijk of de bezochte toestellen ongewone logins hadden."], "hercontrole_u": 6},
    "ransomware": {
        "titel": "Ransomwaregedrag", "claims": [],
        "uitleg": "Massaal SMB (445) naar andere toestellen, mogelijk met versleuteling: snel handelen.",
        "controles": [{"tool": "fwlog", "args": {"ip": "{dev}", "uren": 6}}, {"tool": "states", "args": {"ip": "{dev}"}},
                      {"tool": "detecties", "args": {"ip": "{dev}", "dagen": 1}}, {"tool": "contact", "args": {"ip": "{dev}", "uren": 24}}],
        "tegencontroles": [{"tool": "toestel", "args": {"ip": "{dev}"}, "waarom": "een back-upserver of NAS spreekt legitiem SMB met veel toestellen"}],
        "acties": [QUARANTAINE, INSPECTIE],
        "zelf": ["Haal het toestel meteen van het netwerk (kabel/wifi) als bestanden versleuteld worden.", "Controleer je back-ups (offline kopie!)."],
        "hercontrole_u": 2},
}
