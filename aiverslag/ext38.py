# ext38: ⚖️ Oordeel & patronen — AI-verslag v3 (interne naam; in de GUI blijft het 🔭 Inzicht).
#  - Ernst + vertrouwen + bewijsgraad bij elk item ("🎯 Ernst 9/10 · Vertrouwen 2/10 — Gebaseerd op: ✓ … ✗ … ○ …"):
#    de ernst die de AI gaf wordt vóór de samenvatting begrensd door onafhankelijk bewijs; eigen bans tellen nooit.
#  - Consistentiecontrole: tegenstrijdige oordelen worden opgespoord en opgelost (bewijs, of 1 AI-herbeoordeling met bewijs-ID's).
#  - Root-cause-engine: één oorzaak in plaats van tien meldingen (afhankelijkheidsgraaf + geleerde verbanden).
#  - Incidenten met attack graph, tijdlijn en geheugen; patroonherkenning op DNS-log, firewall-log, CrowdSec, Maltrail en Zenarmor;
#    app-herkenning en beleidsvoorstellen; AI-controle en maandrapport. Alles zichtbaar in 🔭 Inzicht.
#  - 🚫 Geblokkeerde eigen toestellen: wie blokkeert (pf-tabellen, CrowdSec, Maltrail, quarantaine, regels), waarom, is het terecht
#    (bewijs), en vrijgeven/uitzonderen met een knop (met de exacte API-oproep). Alleen op jouw klik; regels enkel met V3_REGELS=1.
#  - De samenvatting en de Poortwachter krijgen oorzaken, incidenten, geblokkeerde en vrijgegeven toestellen mee (AI-gateway).
#  - Geen extra telefoonmeldingen en geen automatische blokkades: v3 adviseert, jij beslist.
#  Instellen (optioneel, /etc/aiverslag.env):
#    V3_HERBEOORDEEL=1  V3_HERBEOORDEEL_MAX=4  V3_VERHAAL=1  V3_VERHAAL_MAX=2  V3_VERHOGEN=1  V3_ACTIE=1  V3_GATEWAY=1  V3_EXT36=0
#    V3_DNS_MIN=10  V3_DNS_LIMIET=3000  V3_DNS_DAGEN=3  V3_FWLOG_MIN=20  V3_FWLOG_LIMIET=1500  V3_CS_MIN=30  V3_MAILSERVERS=  V3_MODEL=
#    V3_MALTRAIL=1  V3_MALTRAIL_MIN=10  MALTRAIL_URL=  MALTRAIL_PASSWORD=  V3_BLOKKADES=1  V3_BLOK_MIN=10  V3_ACTIES=1  V3_REGELS=0  # gitleaks:allow (lege voorbeeldsleutels)
#    V3_VRIJHOUDEN=1  V3_VRIJ_DAGEN=30  OPN_KEY_RW=  OPN_SECRET_RW=
# Laden:  onderaan collect.py (na ext37): import ext38; ext38.install(sys.modules[__name__])
#         onderaan app.py (na ext37):     import ext38; ext38.routes(app, guard)
import sys

C = None


def install(mod):
    global C
    if C is not None:
        return
    C = mod
    try:
        from v2 import aikoppel
        aikoppel.installeer()
        aikoppel.installeer_run(mod)
        from v3 import run
        run.installeer(mod)
    except Exception as ex:
        print("ext38 install:", repr(ex), file=sys.stderr)


def routes(app, guard):
    from v3 import web
    web.routes(app, guard)
    try:
        from v2 import aikoppel
        aikoppel.installeer()
    except Exception as ex:
        print("ext38 aikoppel:", repr(ex), file=sys.stderr)
