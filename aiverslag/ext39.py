# ext39: 🛰️ Dreigingsinformatie & startpagina — AI-verslag v4 (interne naam; in de GUI heet alles 🔭 Inzicht en de startpagina).
#  - Bekende bronnen gesynchroniseerd in intel.db: CISA KEV, Exploit-DB, EPSS, URLhaus, ThreatFox, Feodo, OpenPhish, Phishing Army,
#    Spamhaus DROP, Emerging Threats, Tor-exitnodes en de datalekkencatalogus van Have I Been Pwned (elk met eigen interval).
#  - Nieuwe detecties (als v3-detecties met ernst, vertrouwen en bewijs; ze tellen mee in incidenten en de risicoscore):
#    phishing (lijsten + merkherkenning), C2/malware, kwetsbare dienst van buitenaf (KEV/EPSS/exploit), kwetsbare pakketten op de
#    firewall (pkg audit), exploitpogingen (CrowdSec + CVE), datalekken bij diensten die je gebruikt, onversleutelde logins,
#    ARP- en IP-spoofing, e-mailspoofing (SPF/DMARC) en lookalike-domeinen van je eigen domein.
#  - Betere AI-analyse: elke AI-prompt krijgt de feiten uit de bronnen over de IP's, domeinen en CVE's die erin staan; de
#    samenvatting en de Poortwachter krijgen de open dreigingen; dagelijkse dreigingsbriefing, gecontroleerd op verzonnen CVE's/IP's.
#  - Startpagina als SOC-dashboard (/start.js): dreigingsniveau, nu belangrijk, next-gen firewall (24 u), briefing, en in elk
#    item een badge ernst · vertrouwen en links/kaartjes voor IP's, domeinen en CVE's. Het verslag ververst niet meer onzichtbaar.
#  - Nieuw tabblad 🛰️ Dreiging in Inzicht. Alleen-lezen t.o.v. OPNsense; geen automatische blokkades, geen extra telefoonmeldingen.
#  Instellen (optioneel, /etc/aiverslag.env):
#    V4=1  V4_INTEL=1  V4_FEED_<NAAM>=0  V4_URL_<NAAM>=  ABUSECH_KEY=  V4_ARP=1  V4_FIRMWARE=1  V4_AUDIT=1  V4_DOMEIN=1  V4_LOOKALIKE=1
#    DOMEINEN=example.org  V4_AI=1  V4_AI_MAX_TEKENS=900  V4_BRIEFING=1  V4_BRIEFING_UUR=7  V4_EPSS_GRENS=0.3  V4_LEK_DAGEN=120
# Laden:  onderaan collect.py (na ext38): import ext39; ext39.install(sys.modules[__name__])
#         onderaan app.py (na ext38):     import ext39; ext39.routes(app, guard)
import sys

C = None


def install(mod):
    """In de AI-run: de dreigingsinformatie komt via v2/aikoppel (_extra) achteraan elke prompt; hier alleen controleren."""
    global C
    if C is not None:
        return
    C = mod
    try:
        from v4 import ai  # noqa: F401  (laadt intel/detect; fouten worden hier zichtbaar in de journal)
        from v2 import aikoppel
        aikoppel.installeer()
    except Exception as ex:
        print("ext39 install:", repr(ex), file=sys.stderr)


def routes(app, guard):
    from v4 import web
    web.routes(app, guard)
