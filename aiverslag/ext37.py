# ext37: 🔭 Inzicht — eerste stap van AI-verslag v2 (fundament + nieuwe inzichten)
#  Nieuw venster '🔭 Inzicht' (ook in de Android-app): netwerkscore met minpunten en oplossingen, risicoscore per toestel
#  (30 dagen, met uitleg per onderdeel), gedragsverandering per toestel, 'wat veranderde vandaag' (07:00), landenprofiel,
#  laterale beweging tussen VLAN's, blootstellingskaart (port-forwards, WAN-regels, VPN, Shodan, werkelijk gebruik),
#  vooruitblik (voorspellingen + herstarts) en een kennisbank met eigen infrastructuur.
#  - Code in /opt/aiverslag/v2/, eigen databank inzicht.db; verslag2.db wordt alleen gelezen.
#  - Metingen: aiverslag-inzicht.timer (elke 10 min, 1 API-oproep naar de pf-statetabel).
#  - In de AI-run (collect.py): vakkennis + eigen infrastructuur gaan mee in elke prompt waarin ze van toepassing zijn,
#    het model blijft geladen tussen de uurlijkse runs, en elke run wordt gemeten.
#  - Geen extra telefoonmeldingen: die blijven uitsluitend via de Poortwachter (ext34).
#  Instellen (optioneel, /etc/aiverslag.env):
#    INZ_INTERVAL=10  INZ_STATES_MAX=8000  INZ_LEER_DAGEN=7  INZ_GEDRAG_LEER_DAGEN=4  RISICO_HALF_DAGEN=7  P2P_MIN_PEERS=25
#    LLM_KEEP=65m (0 = uit)  KENNIS_IN_PROMPT=1  INZ_SHODAN=1  INZ_GEO=1  INZ_ASN=1  INZ_STROOM=1  INZ_DIGEST_UUR=7
# Laden:  onderaan collect.py (na de laatste extensie): import ext37; ext37.install(sys.modules[__name__])
#         onderaan app.py:                              import ext37; ext37.routes(app, guard)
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
    except Exception as ex:
        print("ext37 install:", repr(ex), file=sys.stderr)


def routes(app, guard):
    from v2 import web, aikoppel
    web.routes(app, guard)
    try:
        aikoppel.installeer()
    except Exception as ex:
        print("ext37 aikoppel:", repr(ex), file=sys.stderr)
