# kern/stappenplan.py — ext47: het Stappenplan van V5 met de LIVE stand. Per fase: gebouwd (in deze versie), op de server (het
# manifest van de installer) en wat er nog open staat, zoveel mogelijk gemeten op de server zelf (export gemaakt? bijsturing
# toegepast? bronnen in orde? labels? hosts gekoppeld? switch en controller gelezen? app verbonden?). Wat alleen jij kunt nagaan
# (testalarm met het scherm uit, na een herstart van de telefoon …) vink je af in het paneel: POST /api/inzicht/stappenplan/vink —
# een gewone schrijfactie (guard + X-Requested-With + X-Inzicht, in de schrijflog), bewaard in werk.db (meta 'stappenplan_vink').
# Elke controle staat los: faalt er één (databank bezet, module ontbreekt), dan krijgt alleen die de stand 'onbekend'.
import os, re, sys, json, time, sqlite3

from . import BASE, E, EI, aan, werkdb

VERSIE = "64.0"
VINK_SLEUTEL = "stappenplan_vink"

# id, ext, naam, manifest van de installer die de fase bevat, wat erin zit (gebouwd)
FASEN = [
    ("0", "40", "Fundament", ".ext40-manifest.json",
     ["CSRF op elke POST + logging per schrijfactie — geen login, van overal bereikbaar", "één AI-pad (context bereikt samenvatting/chat)",
      "bewijs-dedup op ref, ernst niet middelen", "ThreatFox-retentie + SSLBL", "timer-deadline, running-timestamp, api-TTL"]),
    ("1", "41", "GUI V2", ".ext41-manifest.json",
     ["prototype → echte bundel (esbuild, ES-modules, lui laden)", "SSE /api/events, manifest, CSP", "alle bestaande panelen en routes gedekt",
      "PWA offline, mobiel-eerst"]),
    ("3", "42", "Exportmodus", ".ext44-manifest.json",
     ["export (anoniem, geheimenscan) → externe AI → bijsturing.json", "voorstellen met diff en impact, toepassen als versie, terugdraaien"]),
    ("2", "43", "AI-firewall-analist", ".ext44-manifest.json",
     ["bronadapters (Insight, VPN, IPv6, pf, audit, proxy's, ACME, syslog, pcap)", "DoH, ASN/geo, rDNS, JA3, risico, banners",
      "analistlus met budget, hallucinatiecontrole en 14 playbooks", "packet capture met goedkeuring"]),
    ("4", "44", "Inspecteur", ".ext44-manifest.json",
     ["SSH Linux/Proxmox, PowerShell via OpenSSH op Windows", "ForceCommand-wrapper, allowlist, gepinde hostsleutel, auditlog",
      "baselinevergelijking → extern bewijs"]),
    ("5", "45", "Switch/AP", ".ext46-manifest.json",
     ["EAP650 via Omada Open API (controller in Docker), certificaat gepind", "TL-SG116E / TL-SG1016PE via hun webinterface (inloggen, lezen, uitloggen)",
      "poortkaart, PoE, rogue AP, poortfouten, VLAN-vergelijking", "getest tegen een nagebootste EAP650 en TL-SG1016PE"]),
    ("6", "46", "Android", ".ext46-manifest.json",
     ["bestaande meldingen behouden (webpush + app)", "directe levering in de app via eigen SSE-verbinding", "alarm met scherm aan, actieknoppen, widget, offline"]),
    ("D", "47", "Doorlopend: afronding", ".ext47-manifest.json",
     ["instellingenoverzicht: alle opties met type, standaard en uitleg, controle van /etc/aiverslag.env", "één installer aiverslag_install.sh met --terug",
      "dit Stappenplan met de live stand", "onderweg: PROTECT_IPS ook voor de noodmeldingsknoppen; hoofdschakelaars gelden overal"]),
    ("N", "48", "Na V5: toegang van buitenaf, AI-pijplijn, labelsprint", ".ext48-manifest.json",
     ["van buitenaf lezen, schrijven alleen met de gekoppelde app (WEB_WAN); X-Real-IP alleen van de server zelf",
      "AI: dossier altijd geldige JSON (nieuwste eerst), JSON-herstel, back-off na mislukte antwoorden, vaste num_ctx",
      "kleiner batch voor het kleine model, gateway-feiten alleen uit de data", "🎯 Labelsprint: snel 50 labels voor de testset"]),
    ("O", "49", "Na V5: onderhoud en bewaking", ".ext49-manifest.json",
     ["jacht: open hypotheses met ongewijzigde feiten pas na 6 u opnieuw (HUNT_ONVERANDERD_S)",
      "app-tokens verlopen na 90 dagen zonder gebruik (APP_TOKEN_DAGEN)", "wekelijkse hersteltest van de back-up (BACKUP_TEST_DAGEN)",
      "GitHub-synchronisatie: wanneer de laatste momentopname lukte"]),
    ("P", "50", "Na V5: verdieping", ".ext50-manifest.json",
     ["klok van de run: doel 12 min (RUN_TARGET_MIN), plafond 15 min (RUN_MAX_MIN)",
      "werkfactor: na korte runs meer jacht, verkenning en onderzoek (tot 2×, RUN_GROEI_MAX), na lange minder",
      "INV_MAX telt alleen het onderzoek van open items", "tweede mening op elk nieuw zwaar oordeel, verbandanalyse over de open bevindingen"]),
    ("Q", "51", "Na V5: lessen uit de export", ".ext51-manifest.json",
     ["stabiele ernst: v3 rekent op de basis-ernst, niet op zijn eigen terugschrijving (V3_STABIEL)",
      "hysterese: een uitkomst op de grens blijft staan (V3_HYSTERESE)",
      "tweede mening met denken zonder JSON-schema (één oproep i.p.v. twee)",
      "rondgang: de rest van de tijd tot het doel gaat naar oudere open zware bevindingen (VERDIEP_RONDGANG_MAX)"]),
    ("R", "52", "Na V5: naspeeltests en eerste consolidatie", ".ext52-manifest.json",
     ["naspeeltests op je export van 18/10 (zonder echte namen of adressen): oordelen, opruiming, AI-antwoorden, analiststappen",
      "analist: ziet wat al gedaan is, stopt na herhalingen (V5_ANALIST_DUBBEL_MAX), verkeerde argumentnamen hersteld",
      "consolidatiestap 7.1: de prefixlijsten (STATE_PREFIX, KEEP, DIRECT) op één plaats",
      "oude modules: nieuwe toestellen weer gemeld, verval en CAP ook als een bron faalt, dreigingslijsten, knoppen bij een noodmelding"]),
    ("S", "53", "WhatsUp Gold fase 1: bewaking", ".ext53-manifest.json",
     ["monitors: ping, TCP-poort, HTTP(S), DNS en TLS-certificaat, automatisch voor wat het verslag al kent",
      "afhankelijkheden: ligt de ouder plat, dan is het kind 'onbereikbaar' (één melding, geen storm)",
      "onderhoud per monitor of voor alles, beschikbaarheid 24 u / 7 d / 30 d met een doel (V5_BEWAKING_SLA)",
      "meldingen bij neer en terug (gebundeld, max per uur, één herinnering), detecties en een tool voor de analist"]),
    ("T", "54", "WhatsUp Gold fase 2: prestaties", ".ext54-manifest.json",
     ["cpu, geheugen, schijf en GPU van deze server, de firewall (API), Proxmox (API, gepind certificaat) en de AP's (Omada)",
      "SNMP v2c/v3 voor je eigen toestellen (NAS, switch): verkeer, fouten en status per poort, 64-bit tellers",
      "drempels per toestel (N rondes na elkaar, hysterese), top 10, grafieken per toestel en per poort, live",
      "ping met meerdere echo's: pakketverlies en jitter in de bewaking (V5_BEWAKING_PING_N)"]),
    ("U", "55", "WhatsUp Gold fase 3: ontdekking, rollen en kaart", ".ext55-manifest.json",
     ["inventaris uit wat het verslag al weet (ARP, Omada, switches en AP's, inspecteur, SNMP, deze server), zonder nieuwe pakketten",
      "een rol per toestel met redenen (server, NAS, camera, printer, IoT …); jouw keuze wint altijd",
      "monitors per rol in de bewaking (ping, SSH, SMB, HTTPS, RTSP, IPP), niet vanzelf voor een wisselend MAC-adres",
      "🗺️ Kaart: firewall → netten → switches en AP's → toestellen, gekleurd naar de staat van hun monitors"]),
    ("V", "55", "Na V5: AI-wachter", ".ext55-manifest.json",
     ["een proef bij elke uurrun: antwoordt het model, hoe snel, en staat het in het GPU-geheugen?",
      "een stroomonderbreker voor alle processen: zonder antwoord slaan run, web, werker en briefing het model over tot het terug is",
      "de uurrun blijft onder 15 min, ook zonder GPU; één melding als het model wegvalt en één als het terug is"]),
    ("W", "56", "WhatsUp Gold fase 4: configuratiebeheer", ".ext56-manifest.json",
     ["versies van config.xml van de firewall (elk uur, alleen lezen), van de Easy Smart-switches en van de Omada-controller",
      "elk geheim wordt een merkteken vóór er iets bewaard of getoond wordt; nooit een restore of een schrijfactie",
      "het verschil tussen twee versies, per sectie, met de AI-uitleg van 📜 Wijzigingen ernaast (firewall)",
      "regels (geen telnet vanaf WAN, SSH alleen op het beheer-VLAN, geen open wifi …) en jouw eigen 'moet/mag niet bevatten', "
      "met één melding en een detectie (nooit een incident) als er een geschonden wordt"]),
    ("X", "57", "IP-analyse: aanmeldingen en verbindingen", ".ext57-manifest.json",
     ["🔎 IP-analyse: per IP-adres wie zich wanneer aanmeldde op welke machine, en welke verbindingen er liepen",
      "aanmeldingen elke 10 min uit de logs (firewall, OpenVPN, gastportaal, WireGuard, Proxmox, remote syslog, inspecteur, deze server, "
      "de app), alleen lezen; een wachtwoord in het naamveld wordt een merkteken",
      "verbindingen uit wat de databank al heeft (firewall-log, contacten, LAN-paren, inkomend), zonder nieuwe opslag",
      "sorteren (ook numeriek op IP), filteren per intern adres, net, VLAN of toestel, en een CSV met dezelfde filters"]),
    ("Y", "58", "Na de doorlichting: minder vals alarm", ".ext58-manifest.json",
     ["beheertoestellen (Zabbix, ClusterForge, Proxmox-nodes, deze server) maken voor hun eigen werk geen incident meer: "
      "V3_BEHEER en OPNsense-aliassen (V3_BEHEER_ALIASSEN, standaard Proxmox_nodes)",
      "een HA-adres (keepalived/CARP) dat tussen twee eigen toestellen wisselt is geen ARP-spoofing",
      "incidentverhalen met een datum na vandaag worden geweigerd; de AI krijgt de datum en het soort toestel mee",
      "geen briefingadvies meer dat een CDN blokkeert of SPF '-all' voorstelt",
      "CrowdSec-LAPI die niet antwoordt kost nog één time-out per run i.p.v. 106 s; één SERVFAIL stopt de lookalike-controle niet meer"]),
    ("Z", "59", "Meldingsbeleid en passieve monitors", ".ext59-manifest.json",
     ["🚦 Meldingsbeleid: één melding per probleem met een begin en een einde; een beleid zegt welke kanalen wanneer (escalatie, "
      "herhaling, opgelost), standaard staat er niets aan",
      "schema's voor stilte en onderhoud (per kanaal, bron, groep of toestel; zomer- en wintertijd), met een samenvatting na de stilte",
      "bevestigen of 1 u stil vanuit de GUI, de app, webpush of een ntfy-knop (eenmalige codes); e-mail over SMTP als nieuw kanaal",
      "syslogregels (ingebouwd in proef, eigen regels, veilige regex) en een SNMP-trap-ontvanger (v1/v2c, standaard uit) in de "
      "meldwachter (aiverslag-meldwachter.service)"]),
    ("AA", "60", "Derde nazicht: vals alarm en kortere runs", ".ext60-manifest.json",
     ["geblokkeerde fan-out van binnenuit (lat:) is een interne scan, nooit C2; C2 vraagt een bestemming buiten het netwerk",
      "de statusregel van de valstrik ('0 toestellen raakten ze aan') is geen 'valstrik geraakt' meer",
      "een URLhaus-link op een CDN (cdn.jsdelivr.net …) maakt van je pc geen malwaretoestel meer",
      "tweede mening zonder 'denken' (VERDIEP_DENKEN) en geen verkenning als de open items niet veranderden: minuten korter per run",
      "schijfwachter: melding vanaf 85 %, geen pcap of export meer vanaf 92 %; meldingen van AI-wachter en schijf ook als pushmelding"]),
    ("AB", "61", "Toegang na Authentik en een vlotte herstart", ".ext61-manifest.json",
     ["van buitenaf in de browser na Authentik: de kop X-authentik-username telt alleen van NPM (WEB_PROXY_IPS), niet op de paden die "
      "NPM zonder Authentik doorlaat en niet samen met een app-sleutel of av_app-cookie",
      "herstart van de webdienst in seconden: open stromen (GUI, app) sluiten bij SIGTERM in plaats van na 90 s SIGKILL",
      "Zenarmor kan uit (ZEN_AAN=0): geen storing meer omdat er nooit een push komt"]),
    ("AC", "62", "Rustige meldingen: belangrijk eerst", ".ext62-manifest.json",
     ["meldfilter voor ntfy, Telegram en webhook: kritiek en hoog meteen, dubbele berichten niet opnieuw, de rest in één stille "
      "samenvatting (V5_MF_BUNDEL_U, standaard elke 6 u)",
      "stormbeveiliging: meer dan 5 berichten in 10 min worden één stormbericht; optioneel stille uren (V5_MF_STIL)",
      "nieuwe items: hoog met actie nodig bovenaan en als kritiek; dag- en weekrapport zonder geluid",
      "de lijst met wat er met elk bericht gebeurde: /api/inzicht/meldfilter"]),
    ("AD", "63", "Minder troep: één melding per storing, geen herhaling van wat al weken weg is", ".ext63-manifest.json",
     ["monitors die binnen 2 min na elkaar plat gaan worden één melding 'n toestellen tegelijk plat' (V5_BEWAKING_SAMEN_S/_N)",
      "al langer dan een dag plat (V5_BEWAKING_LANG_U): de melding sluit stil; in 🟢 Bewaking › Al lang plat opnieuw testen of "
      "in één keer uit dienst nemen (gedecommissioneerd)",
      "meldfilter onderscheidt toestellen met een nummer in hun naam; prestatiemelding toont de piek; geleerde ruis in de opruiming; "
      "eigen VLAN-blokkades laag, gewone DNS-domeinen aangeleerd"]),
    ("AE", "64", "Klaar voor publiek: ℹ️ Over & updates, Engels en Nederlands, geen eigen netwerk in de code", ".ext64-manifest.json",
     ["ℹ️ Over & updates: versie, licentie (AGPL-3.0), broncode en zelf bijwerken naar een GitHub-vrijgave (installer met sha256), "
      "geblokkeerd met de stappen als ClusterForge de installatie beheert",
      "taal: Engels standaard, Nederlands voor een Nederlandstalige browser (schil en ℹ️ Over eerst, de panelen volgen)",
      "geen telemetrie; updatecontrole alleen op de knop of met AIV_UPDATE_AUTO=1",
      "geen vaste adressen, domeinen of namen meer in de code: wat vroeger standaard was, staat nu in /etc/aiverslag.env"]),
]
# ext57 (besluiten §19.1): de ene installer brengt ext56 en ext57 in één stap en schrijft alleen het manifest van ext57; een fase telt
# dan ook als 'op de server' met het manifest van een latere installer die haar code meebrengt
# ext59: de ene installer brengt ext58 en ext59 na elkaar; staat alleen het manifest van ext59 er, dan staat de code van ext58 er ook
OOK_MANIFEST = {"W": (".ext57-manifest.json",), "Y": (".ext59-manifest.json",)}
# wat jij zelf nagaat (afvinken): id → (fase, tekst)
HANDMATIG = {
    "gsm_v2": ("1", "Op je gsm: GUI V2 geopend, elke knop bereikbaar zonder horizontaal scrollen"),
    "app_scherm_uit": ("6", "Testalarm met het scherm uit en de gsm stil op tafel: binnen 10 s"),
    "app_herstart": ("6", "Na een herstart van de gsm: nog een testalarm, ook binnen 10 s"),
    "app_offline": ("6", "Zonder netwerk opent de app met de laatste stand"),
    "app_hyperos": ("6", "HyperOS: Autostart aan en Batterijbesparing ‘Geen beperkingen’ voor de app"),
    "kabel_trekken": ("5", "Een kabel uittrekken (of een PoE-toestel loskoppelen): binnen 10 min een detectie"),
    "z_trap_doel": ("Z", "Je toestellen sturen traps naar deze server en de firewall laat UDP 162 door"),
}


def _z_trap_doel():
    from .meldbeleid.stappen import trap_doel_rij
    return trap_doel_rij()


# ext59: een handmatig punt waarvan de tekst live afgeleid wordt (het adres, besluit 58) en dat niet meetelt zolang het niet van
# toepassing is: id → fn() → (tekst, None) of (tekst, reden voor 'nvt')
HANDMATIG_LIVE = {"z_trap_doel": _z_trap_doel}


# ---------------------------------------------------------------- hulp
def _rij(id_, tekst, stand, detail=None, link=None, handmatig=False, **extra):
    x = {"id": id_, "tekst": tekst, "stand": stand}
    if detail:
        x["detail"] = str(detail)[:300]
    if link:
        x["link"] = link
    if handmatig:
        x["handmatig"] = True
    x.update(extra)
    return x


def _veilig(id_, tekst, fn, link=None):
    try:
        return fn()
    except Exception as ex:
        return _rij(id_, tekst, "onbekend", f"kon niet nagaan: {type(ex).__name__}: {ex}"[:200], link)


def _ro(pad):
    if not pad or not os.path.exists(pad):
        raise FileNotFoundError(os.path.basename(pad or "?"))
    c = sqlite3.connect(f"file:{pad}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def _werk():
    return werkdb.verbind(timeout=5, schrijven=False)


SYNC_OUD_S = 2 * 86400


def github_sync_stand(nu=None):
    """ext49: stand van de GitHub-synchronisatie, ook voor de dienstgebruiker (de staatsmap van github_sync.sh is alleen voor root):
    of de timer aan staat, en wanneer de laatste run van aiverslag-github.service lukte (systemctl show, of laatste.json als leesbaar).
    Geeft {"timer", "laatste_ts", "resultaat", "oud", "tekst"}; "oud" = de laatste geslaagde synchronisatie is ouder dan 2 dagen."""
    import subprocess
    nu = nu or time.time()
    sc = E("AIV_SYSTEMCTL", "systemctl")
    uit = {"timer": None, "laatste_ts": None, "resultaat": None, "oud": False, "tekst": ""}
    try:
        r = subprocess.run([sc, "is-enabled", "aiverslag-github.timer"], capture_output=True, text=True, timeout=10)
        uit["timer"] = (r.stdout or "").strip()
        r = subprocess.run([sc, "show", "aiverslag-github.service", "-p", "Result", "-p", "ExecMainStatus", "-p", "ExecMainExitTimestamp",
                            "--timestamp=unix"], capture_output=True, text=True, timeout=10)
        v = dict(x.split("=", 1) for x in (r.stdout or "").splitlines() if "=" in x)
        t = (v.get("ExecMainExitTimestamp") or "").lstrip("@").strip()
        if t.isdigit() and int(t) > 0:
            uit["resultaat"] = "ok" if v.get("Result") == "success" and v.get("ExecMainStatus", "0") == "0" else "fout"
            if uit["resultaat"] == "ok":
                uit["laatste_ts"] = int(t)
    except (OSError, subprocess.SubprocessError, ValueError) as ex:
        uit["fout"] = type(ex).__name__
        return uit
    try:                                                 # ook een handmatige synchronisatie telt (als de staat leesbaar is)
        with open(os.path.join(E("AIV_GH_STAAT", "/var/lib/aiverslag-github"), "laatste.json"), encoding="utf-8") as f:
            ts = json.load(f).get("ts") or ""
        t = int(time.mktime(time.strptime(ts, "%Y-%m-%d %H:%M")))
        uit["laatste_ts"] = max(uit["laatste_ts"] or 0, t)
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    if uit["laatste_ts"]:
        uit["oud"] = nu - uit["laatste_ts"] > SYNC_OUD_S
        uit["tekst"] = "laatste momentopname " + _datum(uit["laatste_ts"]) + (" (meer dan 2 dagen geleden)" if uit["oud"] else "")
    else:
        uit["oud"] = uit["timer"] == "enabled"
        uit["tekst"] = "nog geen geslaagde momentopname" + (" (de laatste run mislukte)" if uit["resultaat"] == "fout" else "")
    if uit["resultaat"] == "fout" and uit["laatste_ts"]:
        uit["tekst"] += "; de laatste run mislukte"
        uit["oud"] = True
    return uit


def _datum(ts):
    try:
        return time.strftime("%d/%m/%Y %H:%M", time.localtime(int(ts)))
    except Exception:
        return "?"


def manifest(naam, basis=None):
    try:
        with open(os.path.join(basis or BASE, naam), encoding="utf-8") as f:
            m = json.load(f)
        return {"versie": m.get("versie"), "gebouwd": m.get("gebouwd"), "commit": m.get("commit")}
    except (OSError, ValueError):
        return None


def vinkjes(c=None):
    eigen = c is None
    c = c or _werk()
    try:
        return werkdb.meta_lees(c, VINK_SLEUTEL, {}) or {}
    except sqlite3.Error:
        return {}
    finally:
        if eigen:
            c.close()


def vink(id_, aan_=True, ip=None, ua=None):
    """Een punt dat alleen jij kunt nagaan, afvinken (of weer open zetten). Alleen ids uit HANDMATIG."""
    if id_ not in HANDMATIG:
        raise ValueError("onbekend punt")
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            v = werkdb.meta_lees(c, VINK_SLEUTEL, {}) or {}
            if aan_:
                v[id_] = {"ts": werkdb.nu(), "ip": ip}
            else:
                v.pop(id_, None)
            werkdb.meta_zet(c, VINK_SLEUTEL, v)
            werkdb.beslis_log(c, "stappenplan", id_, "afgevinkt" if aan_ else "weer open", ip=ip, ua=ua)
    finally:
        c.close()
    return {"ok": True, "id": id_, "aan": bool(aan_)}


# ---------------------------------------------------------------- controles per fase
def _fase0():
    uit = []

    def gebruiker():
        try:
            import pwd
            naam = pwd.getpwuid(os.geteuid()).pw_name
        except Exception:
            naam = str(os.geteuid())
        if os.geteuid() == 0:
            return _rij("f0_gebruiker", "Webdienst draait als eigen gebruiker (niet root)", "let_op", "draait als root (ext40 met --als-root?)", "#systeem")
        return _rij("f0_gebruiker", "Webdienst draait als eigen gebruiker (niet root)", "ok", f"gebruiker {naam}", "#systeem")
    uit.append(_veilig("f0_gebruiker", "Webdienst draait als eigen gebruiker", gebruiker, "#systeem"))

    def beveiliging():
        csrf, log = aan("WEB_CSRF_KOP", True), aan("WEB_SCHRIJFLOG", True)
        try:                                             # in de webdienst: wat kern.web echt afdwingt (niet alleen de env)
            from . import web as kweb
            st = kweb.status()
            if st.get("actief"):
                csrf, log = bool(st.get("kop_verplicht")), bool(st.get("schrijflog"))
            elif "app" in sys.modules or "uvicorn" in sys.modules:
                return _rij("f0_beveiliging", "CSRF-kop en schrijflog aan", "let_op", "de beveiliging van ext40 (kern.web) is niet actief in de webdienst", "#systeem")
        except Exception:
            pass
        if csrf and log:
            return _rij("f0_beveiliging", "CSRF-kop en schrijflog aan", "ok", "elke schrijfactie: X-Requested-With + logregel met bron-IP", "#systeem")
        return _rij("f0_beveiliging", "CSRF-kop en schrijflog aan", "let_op",
                    ", ".join(x for x, a in (("WEB_CSRF_KOP=0", not csrf), ("WEB_SCHRIJFLOG=0", not log)) if a) + " in /etc/aiverslag.env", "#instellingen")
    uit.append(_veilig("f0_beveiliging", "CSRF-kop en schrijflog aan", beveiliging))

    def sleutels():
        schrijf = bool((E("OPN_KEY_RW") and E("OPN_SECRET_RW")) or (E("OPN_WKEY") and E("OPN_WSECRET")))
        fw = bool(E("OPN_KEY_FW") and E("OPN_SECRET_FW"))
        if schrijf and fw:
            return _rij("f0_sleutels", "Aparte OPNsense-sleutels: lezen, schrijven en firmware-audit", "ok", "drie API-gebruikers", "#instellingen")
        mist = [x for x, a in (("schrijven (OPN_KEY_RW/OPN_SECRET_RW)", not schrijf), ("firmware (OPN_KEY_FW/OPN_SECRET_FW)", not fw)) if a]
        return _rij("f0_sleutels", "Aparte OPNsense-sleutels: lezen, schrijven en firmware-audit", "open",
                    "nog met de leessleutel: " + "; ".join(mist) + " — optioneel, maar beperkt wat één gelekte sleutel kan", "#instellingen")
    uit.append(_veilig("f0_sleutels", "Aparte OPNsense-sleutels", sleutels))
    return uit


def _fase1():
    def gui():
        if (E("GUI", "v2") or "v2").lower() == "klassiek":
            return _rij("f1_gui", "GUI V2 is de standaard op /", "open", "GUI=klassiek in /etc/aiverslag.env (V2 staat op /v2)", "#instellingen")
        return _rij("f1_gui", "GUI V2 is de standaard op /", "ok")
    return [_veilig("f1_gui", "GUI V2 is de standaard", gui)]


def _fase3():
    uit = []

    def export():
        c = _werk()
        try:
            r = c.execute("SELECT COUNT(*) n, MAX(klaar) laatst FROM export WHERE status='klaar'").fetchone()
            d = c.execute("SELECT COUNT(*) n, MAX(ts) laatst FROM export_download").fetchone()
        finally:
            c.close()
        if not r["n"]:
            return _rij("f3_export", "Eerste export gemaakt (7 dagen, anoniem)", "open", "Export › Nieuwe export; daarna aan Claude geven", "#export")
        det = f"{r['n']} export(en), laatst {_datum(r['laatst'])}" + (f"; {d['n']}× gedownload" if d["n"] else "; nog niet gedownload")
        return _rij("f3_export", "Eerste export gemaakt (7 dagen, anoniem)", "ok" if d["n"] else "let_op", det, "#export")
    uit.append(_veilig("f3_export", "Eerste export gemaakt", export, "#export"))

    def bijsturing():
        c = _werk()
        try:
            v = c.execute("SELECT COUNT(*) n FROM versie WHERE versie<>'v000'").fetchone()["n"]
            act = c.execute("SELECT versie, ts FROM versie WHERE actief=1 ORDER BY ts DESC LIMIT 1").fetchone()
            imp = c.execute("SELECT COUNT(*) n FROM bijsturing").fetchone()["n"]
        finally:
            c.close()
        if not v:
            return _rij("f3_bijsturing", "Bijsturing teruggezet (bijsturing.json) en toegepast", "open",
                        f"{imp} voorstel(len) geïmporteerd, nog geen toegepast" if imp else "na de eerste export: Voorstellen › Importeren", "#voorstellen")
        return _rij("f3_bijsturing", "Bijsturing teruggezet (bijsturing.json) en toegepast", "ok",
                    f"{v} versie(s); actief: {act['versie'] if act else 'v000'}", "#voorstellen")
    uit.append(_veilig("f3_bijsturing", "Bijsturing toegepast", bijsturing, "#voorstellen"))
    return uit


def _labels():
    from v2 import kern as k2
    c = _ro(k2.DB)
    try:
        rijen = c.execute("SELECT label, ernst, COALESCE(label_ts, laatst, eerst) ts FROM incident WHERE label IN ('terecht','vals')").fetchall()
    finally:
        c.close()
    return [dict(r) for r in rijen]


def _fase2():
    uit = []

    def bronnen():
        c = _werk()
        try:
            rijen = [dict(r) for r in c.execute("SELECT naam, ok, nooit, soort_fout, tip FROM bron")]
        finally:
            c.close()
        if not rijen:
            return _rij("f2_bronnen", "Bronnen van de analist: status en rechten in orde", "open", "de bronnencontrole liep nog niet (werker)", "#analist")
        slecht = [r for r in rijen if not r["ok"] and not r["nooit"]]
        if not slecht:
            return _rij("f2_bronnen", "Bronnen van de analist: status en rechten in orde", "ok", f"{len(rijen)} bronnen ok", "#analist")
        return _rij("f2_bronnen", "Bronnen van de analist: status en rechten in orde", "let_op",
                    f"{len(slecht)} van {len(rijen)} niet in orde: " + ", ".join(f"{r['naam']} ({r['soort_fout'] or 'fout'})" for r in slecht[:6]), "#analist")
    uit.append(_veilig("f2_bronnen", "Bronnen in orde", bronnen, "#analist"))

    def analist():
        c = _werk()
        try:
            r = c.execute("SELECT COUNT(*) n, MAX(klaar) laatst FROM analist_run WHERE status='klaar'").fetchone()
        finally:
            c.close()
        if not r["n"]:
            return _rij("f2_analist", "De analist heeft een incident onderzocht", "open", "🧪 Analyseer op een incident, of wacht op een incident met hoge prio", "#analist")
        return _rij("f2_analist", "De analist heeft een incident onderzocht", "ok", f"{r['n']} run(s), laatst {_datum(r['laatst'])}", "#analist")
    uit.append(_veilig("f2_analist", "De analist heeft gedraaid", analist, "#analist"))

    def testset():
        lab = _labels()
        n = len(lab)
        if n < 50:
            return _rij("f2_testset", "Testset: minstens 50 incidenten met jouw label (terecht/vals)", "open", f"{n} van 50 — snel labelen in 🎯 Labelsprint", "#labels", teller=[n, 50])
        return _rij("f2_testset", "Testset: minstens 50 incidenten met jouw label (terecht/vals)", "ok", f"{n} gelabeld", "#labels", teller=[n, 50])
    uit.append(_veilig("f2_testset", "Testset met labels", testset, "#labels"))

    def kwaliteit():
        lab = _labels()
        if len(lab) < 50:
            return _rij("f2_kwaliteit", "Kwaliteit: ≥ 90 % terecht en ≤ 1 vals alarm per maand", "open", "nog niet meetbaar: eerst 50 labels", "#controle")
        hoog = [r for r in lab if (r.get("ernst") or 0) >= 7] or lab
        terecht = sum(1 for r in hoog if r["label"] == "terecht") / max(1, len(hoog))
        maand = time.time() - 30 * 86400
        vals = sum(1 for r in lab if r["label"] == "vals" and (r.get("ernst") or 0) >= 7 and (r.get("ts") or 0) >= maand)
        ok = terecht >= 0.9 and vals <= 1
        return _rij("f2_kwaliteit", "Kwaliteit: ≥ 90 % terecht en ≤ 1 vals alarm per maand", "ok" if ok else "let_op",
                    f"{terecht * 100:.0f} % terecht ({len(hoog)} hoge), {vals} vals alarm in 30 dagen (benadering uit je labels)", "#controle")
    uit.append(_veilig("f2_kwaliteit", "Kwaliteit van de analist", kwaliteit, "#controle"))
    return uit


def _fase4():
    def hosts():
        c = _werk()
        try:
            rijen = [dict(r) for r in c.execute("SELECT os, fingerprint, laatst_ok, aan FROM host")]
        finally:
            c.close()
        uit = []
        for soort, label, oss in (("linux", "Een Linux- of Proxmox-host gekoppeld en geïnspecteerd", ("linux", "proxmox", "nas")),
                                  ("windows", "Een Windows-pc gekoppeld en geïnspecteerd (OpenSSH Server)", ("windows",))):
            r = [h for h in rijen if (h.get("os") or "").lower() in oss]
            ok = [h for h in r if h.get("fingerprint") and h.get("laatst_ok")]
            if ok:
                uit.append(_rij(f"f4_{soort}", label, "ok", f"{len(ok)} host(s), laatst {_datum(max(h['laatst_ok'] for h in ok))}", "#inspecteur"))
            elif r:
                uit.append(_rij(f"f4_{soort}", label, "open", f"{len(r)} host(s) aangemaakt, nog niet gekoppeld of geïnspecteerd", "#inspecteur"))
            else:
                uit.append(_rij(f"f4_{soort}", label, "open", "Inspecteur › Hosts: host toevoegen, wrapper installeren, Koppelen", "#inspecteur"))
        if not aan("V5_INSPECTEUR", True):
            for x in uit:
                x["detail"] = "V5_INSPECTEUR=0 (staat uit) — " + x.get("detail", "")
        return uit
    try:
        return hosts()
    except Exception as ex:
        return [_rij("f4_hosts", "Hosts gekoppeld en geïnspecteerd", "onbekend", f"kon niet nagaan: {type(ex).__name__}", "#inspecteur")]


def _fase5():
    try:
        from . import netwerk
        o = netwerk.overzicht()
    except Exception as ex:
        return [_rij("f5_netwerk", "Switch en AP gelezen", "onbekend", f"kon niet nagaan: {type(ex).__name__}: {ex}"[:200], "#netwerk")]
    uit = []
    sw = o.get("switches") or []
    if not sw:
        uit.append(_rij("f5_switch", "Switch ingesteld en gelezen (TL-SG116E)", "open", "V5_SWITCHES en V5_SWITCH_PASS in /etc/aiverslag.env", "#netwerk"))
    else:
        goed = [s for s in sw if s.get("laatst_ok")]
        fout = [s for s in sw if s.get("config_fout") or s.get("status") not in (None, "ok")]      # ook een switch die ooit wel werkte
        det = ", ".join(f"{s.get('naam')}: {s.get('status') or 'nog niet gelezen'}" for s in sw[:4])
        uit.append(_rij("f5_switch", "Switch ingesteld en gelezen (TL-SG116E)", "ok" if goed and not fout else ("let_op" if fout else "open"), det, "#netwerk"))
        ontbreekt = sorted({x for s in sw for x in (s.get("ontbreekt") or [])})
        if ontbreekt:
            uit.append(_rij("f5_probe", "Alle pagina's van de echte firmware gevonden", "let_op",
                            "ontbreekt: " + ", ".join(ontbreekt[:6]) + " — draai python -m kern.netwerk probe en stuur me de uitvoer", "#netwerk"))
        elif goed:
            uit.append(_rij("f5_probe", "Alle pagina's van de echte firmware gevonden", "ok", "niets ontbreekt", "#netwerk"))
        poe = [s for s in sw if s.get("poe")]
        uit.append(_rij("f5_poe", "PoE per poort gelezen (TL-SG1016PE)", "ok" if any(s.get("poe_budget") for s in poe) else "open",
                        "PoE-budget gelezen" if any(s.get("poe_budget") for s in poe) else "zodra de TL-SG1016PE er is (besteld)", "#netwerk"))
        # poortkaart: elke poort met link heeft een koppeling
        met_link, zonder = 0, []
        for s in sw:
            for p in s.get("poorten") or []:
                if p.get("link"):
                    met_link += 1
                    if not p.get("kaart"):
                        zonder.append(f"{s.get('naam')} p{p.get('poort')}")
        if met_link:
            uit.append(_rij("f5_poortkaart", "Poortkaart: elke poort met link gekoppeld aan een toestel", "ok" if not zonder else "open",
                            f"{met_link - len(zonder)} van {met_link} gekoppeld" + (f"; nog: {', '.join(zonder[:6])}" if zonder else ""), "#netwerk"))
    om = o.get("omada") or {}
    if not om.get("ingesteld"):
        uit.append(_rij("f5_omada", "Omada-controller ingesteld en gelezen (EAP650)", "open",
                        om.get("config_fout") or "zodra de EAP650 er is: Open API-app (clientmodus, alleen lezen) → V5_OMADA_URL/CLIENT_ID/CLIENT_SECRET", "#netwerk"))
    else:
        st = om.get("status")
        uit.append(_rij("f5_omada", "Omada-controller ingesteld en gelezen (EAP650)", "ok" if st == "ok" else ("open" if st is None else "let_op"),
                        "gelezen" if st == "ok" else (om.get("fout") or "nog niet gelezen"), "#netwerk"))
    aps = o.get("aps") or []
    uit.append(_rij("f5_ap", "EAP650 gezien (clients met AP, SSID en signaal)", "ok" if aps else "open",
                    ", ".join(f"{a.get('naam')}: {'online' if a.get('online') else 'offline'}" for a in aps[:3]) if aps else "na het adopteren in Omada", "#netwerk"))
    if not o.get("actief", True) and (sw or om.get("ingesteld")):
        uit.append(_rij("f5_aan", "Switch/AP staat aan", "let_op", "V5_NETWERK=0", "#instellingen"))
    return uit


def _fase6():
    uit = []

    def app():
        from v2 import kern as k2
        c = _ro(k2.DB1)
        try:
            rijen = [dict(r) for r in c.execute("SELECT naam, ts, laatst FROM app_tokens ORDER BY laatst DESC")]
        except sqlite3.Error:
            rijen = []
        finally:
            c.close()
        if not rijen:
            return _rij("f6_app", "App gekoppeld", "open", "🔔 Meldingen › App: koppelen met de QR-code", "#meldingen")
        return _rij("f6_app", "App gekoppeld", "ok", f"{len(rijen)} toestel(len); laatst gezien {_datum(rijen[0]['laatst'])}", "#meldingen")
    uit.append(_veilig("f6_app", "App gekoppeld", app, "#meldingen"))

    def meteen():
        try:
            from . import mobiel
            h = mobiel._HUB.get("hub")
            klanten = (h.status() or {}).get("klanten", 0) if h is not None else 0
        except Exception:
            klanten = 0
        if klanten:
            return _rij("f6_meteen", "Meteen melden: de app houdt de verbinding open", "ok", f"nu {klanten} verbinding(en) open", "#meldingen")
        return _rij("f6_meteen", "Meteen melden: de app houdt de verbinding open", "open",
                    "nu geen verbinding — in de app: Meteen melden aan (en HyperOS: Autostart, Geen beperkingen)", "#meldingen")
    uit.append(_veilig("f6_meteen", "Meteen melden verbonden", meteen, "#meldingen"))

    def testalarm():
        c = _werk()
        try:
            gevr = c.execute("SELECT ts, sleutel FROM beslislog WHERE soort='app' AND actie='testalarm gevraagd' ORDER BY ts DESC LIMIT 20").fetchall()
            gezien = {r["sleutel"]: r["ts"] for r in c.execute("SELECT sleutel, MIN(ts) ts FROM beslislog WHERE soort='app' AND actie='gezien via de app' GROUP BY sleutel")}
        finally:
            c.close()
        if not gevr:
            return _rij("f6_test", "Testalarm vanuit de app, met ✓ Gezien", "open", "in de app: testalarm", "#meldingen")
        for r in gevr:
            if r["sleutel"] in gezien:
                s = max(0, gezien[r["sleutel"]] - r["ts"])
                return _rij("f6_test", "Testalarm vanuit de app, met ✓ Gezien", "ok", f"{_datum(r['ts'])}: ✓ Gezien na {s} s", "#meldingen")
        return _rij("f6_test", "Testalarm vanuit de app, met ✓ Gezien", "let_op", f"gevraagd op {_datum(gevr[0]['ts'])}, maar (nog) niet ✓ Gezien in de app", "#meldingen")
    uit.append(_veilig("f6_test", "Testalarm", testalarm, "#meldingen"))
    return uit


def _doorlopend():
    uit = []

    def instellingen():
        from . import instellingen as I
        o = I.overzicht()
        t = o["tellers"]
        if not o["bestand"]["leesbaar"]:
            return _rij("d_instellingen", "Instellingenoverzicht en controle van /etc/aiverslag.env", "let_op", f"bestand: {o['bestand']['fout']}", "#instellingen")
        stand = "let_op" if t["fout"] else "ok"
        return _rij("d_instellingen", "Instellingenoverzicht en controle van /etc/aiverslag.env", stand,
                    f"{t['ingesteld']} van {t['totaal']} ingesteld; {t['fout']} fout(en), {t['waarschuwing']} waarschuwing(en)", "#instellingen")
    uit.append(_veilig("d_instellingen", "Instellingenoverzicht", instellingen, "#instellingen"))

    def installer():
        p = os.path.join(BASE, ".aiverslag-install.json")
        tekst = "Eén installer (aiverslag_install.sh) met --terug"
        try:
            with open(p, encoding="utf-8") as f:
                m = json.load(f)
        except FileNotFoundError:
            return _rij("d_installer", tekst, "open", "gebouwd, hier nog niet gebruikt — draai één keer: sudo bash aiverslag_install.sh "
                                                      "(--stand toont eerst wat er gebeurt; staat alles erop, dan doet hij niets)")
        except (OSError, ValueError) as ex:
            return _rij("d_installer", tekst, "onbekend", f"{os.path.basename(p)} onleesbaar ({type(ex).__name__})")
        stappen = " ".join(m.get("stappen") or []) or "niets te doen"
        det = f"laatst op {_datum(m.get('ts'))}: {m.get('van') or '?'} → {m.get('naar') or '?'} ({stappen})"
        if not m.get("ok"):
            return _rij("d_installer", tekst, "let_op", "de laatste run lukte niet — " + det + "; de uitvoer staat in backups/aiverslag-install-<tijd>.log")
        return _rij("d_installer", tekst, "ok", det)
    uit.append(_veilig("d_installer", "Eén installer", installer))

    def kern_():
        oud = sorted(int(m[3:]) for m in sys.modules if re.fullmatch(r"ext\d+", m) and int(m[3:]) <= 39)
        if not oud:
            return _rij("d_kern", "Code samengebracht in kern/ (strangler)", "nvt", "niet na te gaan vanuit dit proces")
        return _rij("d_kern", "Code samengebracht in kern/ (strangler)", "open",
                    f"{len(oud)} oude modules (ext{oud[0]}–ext{oud[-1]}) nog apart geladen; stap 7.1 (prefixlijsten op één plaats) is klaar "
                    "in ext52, daarna volgen de omwikkelde functies (7.2), één module per keer met de naspeeltests als vangnet")
    uit.append(_veilig("d_kern", "Kern-consolidatie", kern_))

    def naspelen():
        c = _werk()
        try:
            n = c.execute("SELECT COUNT(*) n FROM export WHERE status='klaar'").fetchone()["n"]
        finally:
            c.close()
        if manifest(".ext52-manifest.json"):                 # ext52: test_fase12 speelt de export van 18/10 na, ook in CI
            return _rij("d_naspelen", "Tests die een echte run uit je export naspelen", "ok",
                        f"export van 18/10 nagespeeld (v5bouw/test/test_fase12.py, zonder echte namen of adressen); {n} export(en) hier")
        return _rij("d_naspelen", "Tests die een echte run uit je export naspelen", "open",
                    "kan nu: er is een export" if n else "wacht op je eerste export", "#export")
    uit.append(_veilig("d_naspelen", "Naspeeltests", naspelen, "#export"))
    return uit


def _na_v5():
    uit = []

    def wan():
        from . import web
        m = web.wan_modus()
        tekst = "Van buitenaf: lezen, schrijven alleen met de gekoppelde app (WEB_WAN)"
        if m == "open":
            return _rij("n_wan", tekst, "let_op", "WEB_WAN=open: iedereen die de publieke naam bereikt, kan alle knoppen gebruiken", "#systeem/beveiliging")
        return _rij("n_wan", tekst, "ok", "WEB_WAN=" + m + (" (ook lezen alleen met de app)" if m == "app" else ""), "#systeem/beveiliging")
    uit.append(_veilig("n_wan", "Toegang van buitenaf", wan, "#systeem/beveiliging"))

    def sync():
        tekst = "Nachtelijke momentopname naar GitHub (aiverslag-github.timer)"
        st = github_sync_stand()
        if st["timer"] is None:
            return _rij("n_sync", tekst, "onbekend", st.get("fout") or "systemctl niet bruikbaar")
        if st["timer"] != "enabled":
            return _rij("n_sync", tekst, "open", f"timer {st['timer'] or 'niet gevonden'} — zet hem aan: sudo bash {BASE}/github_sync.sh --timer")
        if st["oud"]:                                    # ext49: de timer staat aan, maar lukt de synchronisatie ook?
            return _rij("n_sync", tekst, "let_op", st["tekst"] + " — kijk met: sudo bash " + BASE + "/github_sync.sh --status")
        return _rij("n_sync", tekst, "ok", "timer aan; " + st["tekst"])
    uit.append(_veilig("n_sync", "GitHub-synchronisatie", sync))
    return uit


def _onderhoud():
    uit = []

    def hersteltest():
        from v2 import kern as k2
        from . import hersteltest as ht
        tekst = "Back-up is terug te zetten (wekelijkse hersteltest)"
        if not ht.dagen():
            return _rij("o_hersteltest", tekst, "let_op", "BACKUP_TEST_DAGEN=0: uit", "#instellingen")
        c = _ro(k2.DB1)
        try:
            r = c.execute("SELECT v FROM meta WHERE k='hersteltest'").fetchone()
        except sqlite3.Error:
            r = None
        finally:
            c.close()
        x = json.loads(r[0]) if r and r[0] else {}
        if not x:
            return _rij("o_hersteltest", tekst, "open", "nog niet getoetst: gebeurt na de eerstvolgende uurrun als er een back-up is")
        if not x.get("ok"):
            return _rij("o_hersteltest", tekst, "let_op", f"mislukt op {_datum(x.get('ts'))}: " + "; ".join(x.get("fouten") or ["?"]))
        return _rij("o_hersteltest", tekst, "ok", f"{_datum(x.get('ts'))}: {x.get('bestand')}, {x.get('databanken')} databank(en) in orde")
    uit.append(_veilig("o_hersteltest", "Hersteltest back-up", hersteltest))

    def tokens():
        from v2 import kern as k2
        tekst = "App-tokens vervallen na inactiviteit (APP_TOKEN_DAGEN)"
        try:
            d = max(0.0, float(E("APP_TOKEN_DAGEN", "90")))
        except ValueError:
            d = 90.0
        if not d:
            return _rij("o_tokens", tekst, "let_op", "APP_TOKEN_DAGEN=0: een gekoppelde gsm houdt zijn schrijfrecht van buitenaf voor altijd", "#instellingen")
        c = _ro(k2.DB1)
        try:
            rijen = [dict(r) for r in c.execute("SELECT naam, ts, laatst FROM app_tokens")]
        except sqlite3.Error:
            rijen = []
        finally:
            c.close()
        weg = [r["naam"] for r in rijen if max(r["laatst"] or 0, r["ts"] or 0) < time.time() - d * 86400]
        if weg:
            return _rij("o_tokens", tekst, "let_op", f"{len(weg)} verlopen: " + ", ".join(weg[:4]) + " — ontkoppelen of opnieuw koppelen", "#meldingen")
        return _rij("o_tokens", tekst, "ok", f"na {d:g} dagen zonder gebruik; {len(rijen)} gekoppeld")
    uit.append(_veilig("o_tokens", "App-tokens", tokens, "#meldingen"))
    return uit


def _verdieping():
    from v2 import kern as k2
    from . import runtijd

    def meta(c, k):
        try:
            r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        except sqlite3.Error:
            r = None
        return r[0] if r and r[0] else None

    c = _ro(k2.DB1)
    try:
        f, tij, v = meta(c, "werkfactor"), meta(c, "tijden"), meta(c, "verdieping_stats")
    finally:
        c.close()
    try:
        tij = json.loads(tij or "{}")
    except ValueError:
        tij = {}
    try:
        v = json.loads(v or "{}")
    except ValueError:
        v = {}
    uit = []
    duur = (tij.get("fasen") or {}).get("totaal")
    tekst = f"Run binnen het plafond ({runtijd.max_s() / 60:g} min), werkfactor volgt het doel ({runtijd.doel_s() / 60:g} min)"
    if not duur:
        uit.append(_rij("p_klok", tekst, "open", "nog geen run gemeten"))
    else:
        txt = f"laatste run {duur / 60:.1f} min, werkfactor ×{float(f or 1):g}"
        boven = runtijd.max_s() and duur > runtijd.max_s() + 60
        uit.append(_rij("p_klok", tekst, "let_op" if boven else "ok", txt + (" — langer dan het plafond" if boven else ""), "#instellingen" if boven else None))
    tekst = "Verdieping: tweede mening en verbanden (VERDIEPING)"
    if E("VERDIEPING", "1") != "1":
        uit.append(_rij("p_verdieping", tekst, "let_op", "VERDIEPING=0: uit", "#instellingen"))
    elif not v:
        uit.append(_rij("p_verdieping", tekst, "open", "nog niet gelopen: gebeurt in de eerstvolgende uurrun"))
    else:
        uit.append(_rij("p_verdieping", tekst, "ok", f"{_datum(v.get('ts'))}: {v.get('bevestigd', 0)} bevestigd, {v.get('afgezwakt', 0)} afgezwakt, "
                        f"{v.get('onzeker', 0)} onzeker; verbanden: {v.get('verband') or v.get('verbanden', 0)}"))
    return uit


def _export_lessen():
    from v2 import kern as k2
    uit = []
    tekst = "Ernst van de items blijft stabiel (V3_STABIEL, V3_HYSTERESE)"
    if not aan("V3_STABIEL", True):
        uit.append(_rij("q_stabiel", tekst, "let_op", "V3_STABIEL=0: uit", "#instellingen"))
    else:
        c = _ro(k2.DB)
        try:
            import ext51
            n, sp = ext51.springers(c)
        except Exception:
            n, sp = None, []
        finally:
            c.close()
        if n is None:
            uit.append(_rij("q_stabiel", tekst, "open", "nog geen oordelen"))
        elif sp:
            uit.append(_rij("q_stabiel", tekst, "let_op", f"laatste 24 u: {n} wissels, {len(sp)} items 3 keer of meer (bv. {sp[0]})"))
        else:
            uit.append(_rij("q_stabiel", tekst, "ok", f"laatste 24 u: {n} wissels, geen item 3 keer of meer"))
    c = _ro(k2.DB1)
    try:
        r = c.execute("SELECT v FROM meta WHERE k='verdieping_stats'").fetchone()
    except sqlite3.Error:
        r = None
    finally:
        c.close()
    try:
        v = json.loads(r[0]) if r and r[0] else {}
    except ValueError:
        v = {}
    tekst = "Rondgang: oudere zware bevindingen krijgen een tweede mening (VERDIEP_RONDGANG_MAX)"
    if not v or "rondgang" not in v:
        uit.append(_rij("q_rondgang", tekst, "open", "nog niet gelopen: gebeurt in de eerstvolgende uurrun"))
    else:
        uit.append(_rij("q_rondgang", tekst, "ok", f"{_datum(v.get('ts'))}: {v.get('rondgang', 0)} herbekeken; denken {v.get('denken') or 'aan'}"))
    return uit


def _naspel_consolidatie():
    uit = []
    c = _werk()
    try:
        import ext52
        n, h, st, gw = ext52.herhalingen(c, ext52.sinds())
    except Exception:
        n = None
    finally:
        c.close()
    tekst = f"Analist herhaalt geen stappen (stopt na {max(1, EI('V5_ANALIST_DUBBEL_MAX', 2))} herhalingen na elkaar)"
    if not n:
        uit.append(_rij("r_analist", tekst, "open", "nog geen AI-keuzes van de analist sinds ext52: gebeurt bij het volgende incident"))
    elif n >= 20 and h / n > 0.25:
        uit.append(_rij("r_analist", tekst, "let_op", f"{n} AI-keuzes, {h} herhalingen ({h / n:.0%}; vóór ext52 62 %), {st} keer gestopt"))
    else:
        uit.append(_rij("r_analist", tekst, "ok", f"{n} AI-keuzes, {h} herhalingen ({h / n:.0%}; vóór ext52 62 %), {gw} geweigerd"))
    uit.append(_veilig("r_bronnen", "Elke bron antwoordt", _bronnen))
    return uit


def _bewaking():
    """ext53: draait de bewaking, ligt er iets plat, mag ping (ICMP), heb je eigen monitors en een meldingskanaal?"""
    uit = []
    try:
        from . import bewaking
    except ImportError:
        return [_rij("s_ronde", "De bewaking controleert elke 5 min", "onbekend", "kern/bewaking ontbreekt")]
    if not bewaking.actief():
        return [_rij("s_ronde", "De bewaking controleert elke 5 min", "nvt", "uit (V5_BEWAKING=0)")]
    c = _werk()
    try:
        laatste = werkdb.meta_lees(c, "bw_laatste", {}) or {}
        ms = [dict(r) for r in c.execute("SELECT m.id, m.naam, m.bron, m.soort, m.aan, s.staat, s.data FROM mon_monitor m "
                                         "LEFT JOIN mon_staat s ON s.monitor=m.id")]
    except sqlite3.Error:
        laatste, ms = {}, []
    finally:
        c.close()
    oud = werkdb.nu() - (laatste.get("ts") or 0)
    if not laatste.get("ts"):
        uit.append(_rij("s_ronde", "De bewaking controleert elke 5 min", "open", "nog geen ronde: de werker doet de eerste binnen 5 min na de installatie"))
    elif oud > 3 * bewaking.interval() + 300:
        uit.append(_rij("s_ronde", "De bewaking controleert elke 5 min", "let_op", f"laatste ronde {oud // 60} min geleden: draait de werker (aiverslag-werker.timer)?"))
    else:
        uit.append(_rij("s_ronde", "De bewaking controleert elke 5 min", "ok", f"{sum(1 for m in ms if m['aan'])} monitors, laatste ronde {_datum(laatste['ts'])}",
                        "#bewaking"))
    neer = [m["naam"] for m in ms if m["aan"] and m["staat"] == "neer"]
    if ms:
        uit.append(_rij("s_neer", "Niets ligt plat", "let_op" if neer else "ok", ("neer: " + ", ".join(neer[:6])) if neer else "alle monitors op of bewust in onderhoud",
                        "#bewaking"))
    pings = [m for m in ms if m["soort"] == "ping" and m["aan"] and m["data"]]
    proef = [m for m in pings if "tcp" in str((json.loads(m["data"] or "{}") or {}).get("methode") or "")]
    if pings:
        uit.append(_rij("s_icmp", "Ping met ICMP (niet alleen een TCP-proef)", "let_op" if len(proef) == len(pings) else "ok",
                        ("de dienst mag geen ICMP sturen: zet net.ipv4.ping_group_range = 0 2147483647 (sysctl), anders is ping een TCP-proef op 443/80/22"
                         if len(proef) == len(pings) else f"{len(pings) - len(proef)} van {len(pings)} pings via ICMP")))
    eigen = sum(1 for m in ms if m["bron"] == "jij")
    uit.append(_rij("s_eigen", "Eigen toestellen bewaakt (NAS, printer, camera's …)", "ok" if eigen else "open",
                    f"{eigen} eigen monitors" if eigen else "voeg in 🟢 Bewaking › Monitors je eigen toestellen en diensten toe", "#bewaking/monitors"))
    k = bewaking.kanalen_eigen()
    uit.append(_rij("s_kanaal", "Meldingen van de bewaking komen aan", "ok" if k and aan("V5_BEWAKING_MELD", True) else "open",
                    ("via " + ", ".join(k)) if k else "geen kanaal: NTFY_URL, TG_TOKEN + TG_CHAT of WEBHOOK_URL in /etc/aiverslag.env", "#instellingen"))
    return uit


def _prestaties():
    """ext54: loopt de ronde van de prestaties, antwoorden je SNMP-toestellen (en veilig), aanvaardt Proxmox het token, meet de ping
    verlies en jitter, en staat er een drempel open? Leest werk.db; elke controle staat los (_veilig)."""
    try:
        from . import prestaties
    except ImportError:
        return [_rij("t_ronde", "De prestaties lezen je toestellen elke 5 min", "onbekend", "kern/prestaties ontbreekt")]
    uit = []
    if not prestaties.actief():
        uit.append(_rij("t_ronde", "De prestaties lezen je toestellen elke 5 min", "nvt", "uit (V5_PRESTATIES=0)"))
    else:
        c = _werk()
        try:
            rijen = [dict(r) for r in c.execute("SELECT p.id, p.naam, p.bron, p.adres, p.versie, p.aan, s.staat, s.reden, s.fout, s.drempels"
                                                " FROM prs_toestel p LEFT JOIN prs_staat s ON s.toestel=p.id")]
            tellers = {r["toestel"]: r["data"] for r in c.execute("SELECT toestel, data FROM prs_teller WHERE toestel='auto:pve'")}
        except sqlite3.Error:
            rijen, tellers = [], {}
        finally:
            c.close()
        uit.append(_veilig("t_ronde", "De prestaties lezen je toestellen elke 5 min", lambda: _prs_ronde(prestaties, rijen)))
        uit.append(_veilig("t_snmp", "SNMP-toestellen antwoorden (en veilig: v3 of een eigen community op het LAN)",
                           lambda: _prs_snmp(prestaties, rijen)))
        uit.append(_veilig("t_pve", "Proxmox aanvaardt het API-token", lambda: _prs_pve(rijen, tellers)))
        uit.append(_veilig("t_drempels", "Geen drempel overschreden (cpu, geheugen, schijf, poorten)", lambda: _prs_drempels(rijen)))
    uit.append(_veilig("t_ping", "Ping meet pakketverlies en jitter", _prs_ping))
    return uit


def _prs_ronde(prestaties, rijen):
    tekst = "De prestaties lezen je toestellen elke 5 min"
    c = _werk()
    try:
        laatste = werkdb.meta_lees(c, "prs_laatste", {}) or {}
    finally:
        c.close()
    ts = laatste.get("ts") or 0
    oud = werkdb.nu() - ts
    if not ts:
        return _rij("t_ronde", tekst, "open", "nog geen ronde: de werker doet de eerste binnen 5 min na de installatie")
    if oud > 3 * prestaties.interval() + 300:
        return _rij("t_ronde", tekst, "let_op", f"laatste ronde {oud // 60} min geleden: draait de werker (aiverslag-werker.timer)?")
    tel = {}
    for r in rijen:
        st = "uit" if not r["aan"] else (r["staat"] or "onbekend")
        tel[st] = tel.get(st, 0) + 1
    deel = ", ".join(f"{n} {k}" for k, n in sorted(tel.items()))
    stand = "let_op" if tel.get("fout") else "ok"
    return _rij("t_ronde", tekst, stand, f"{len(rijen)} toestellen ({deel}), laatste ronde {_datum(ts)}, {laatste.get('ok', '?')} gelezen"
                + (f", {laatste['onvolledig']} onvolledig" if laatste.get("onvolledig") else "")
                + (f" — geen antwoord: {', '.join(r['naam'] for r in rijen if r['aan'] and r['staat'] == 'fout')[:120]}" if tel.get("fout") else ""),
                "#prestaties")


def _prive(adres):
    """True/False voor een IP-adres (privé, lus, link-lokaal), None voor een hostnaam (die zoekt het Stappenplan niet op)."""
    import ipaddress
    try:
        ip = ipaddress.ip_address(str(adres or "").strip("[]"))
    except ValueError:
        return None
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _prs_snmp(prestaties, rijen):
    tekst = "SNMP-toestellen antwoorden (en veilig: v3 of een eigen community op het LAN)"
    lijst = prestaties.snmp_toestellen()
    if not lijst:
        # de webdienst leest /etc/aiverslag.env alleen bij zijn start; de werker bij elke ronde: kent die er al, dan is de webdienst oud
        c = _werk()
        try:
            n = int(((prestaties._ingesteld(c) or {}).get("snmp") or {}).get("toestellen") or 0)
        finally:
            c.close()
        if n:
            return _rij("t_snmp", tekst, "let_op", f"de werker leest al {n} SNMP-toestel(len) uit V5_SNMP_TOESTELLEN, de webdienst nog niet: "
                        "sudo systemctl restart aiverslag-web (dan ook Live en deze controle)", "#prestaties/toestellen")
        return _rij("t_snmp", tekst, "nvt", "geen SNMP-toestellen (V5_SNMP_TOESTELLEN): alleen nodig voor een NAS of switch met SNMP")
    raad = []
    fout = [f"{x['naam']}: {x['fout']}" for x in lijst if x["fout"]]
    goed = [x for x in lijst if x["id"] and not x["fout"]]
    v2c = [x for x in goed if x["versie"] != "3"]
    com = E("V5_SNMP_COMMUNITY", "")
    if v2c and not com:
        raad.append("v2c zonder community: zet V5_SNMP_COMMUNITY in /etc/aiverslag.env (of gebruik /v3)")
    elif v2c and com.strip().lower() in ("public", "private"):
        raad.append("de community is 'public' of 'private': iedereen op het LAN kan die raden; kies een eigen community of SNMPv3")
    publiek = [x["naam"] for x in v2c if _prive(x["adres"]) is False]
    if publiek:
        raad.append("v2c naar een publiek adres (" + ", ".join(publiek[:4]) + "): de community gaat in klare tekst over het internet; gebruik /v3")
    st = {r["id"]: r for r in rijen}
    ok = [x["naam"] for x in goed if (st.get(x["id"]) or {}).get("staat") in ("op", "waarschuwing")]
    mis = [f"{x['naam']}: {(st.get(x['id']) or {}).get('reden') or (st.get(x['id']) or {}).get('fout') or 'nog niet gelezen'}"
           for x in goed if (st.get(x["id"]) or {}).get("staat") not in ("op", "waarschuwing")]
    detail = "; ".join(raad + fout + mis) or f"{len(ok)} van {len(goed)} toestellen antwoorden"
    if raad or fout or mis:
        return _rij("t_snmp", tekst, "let_op", f"{len(ok)} van {len(goed)} antwoorden — " + detail, "#prestaties/toestellen")
    return _rij("t_snmp", tekst, "ok", detail + (" (v3)" if not v2c else ""), "#prestaties/toestellen")


def _prs_pve(rijen, tellers):
    tekst = "Proxmox aanvaardt het API-token"
    if not (E("PVE_URL") and E("PVE_TOKEN")):
        return _rij("t_pve", tekst, "nvt", "geen PVE_URL en PVE_TOKEN in /etc/aiverslag.env")
    if not aan("V5_PRESTATIES_PVE", True):
        return _rij("t_pve", tekst, "nvt", "uit (V5_PRESTATIES_PVE=0)")
    r = next((x for x in rijen if x["id"] == "auto:pve"), None)
    if not r or not r["staat"]:
        return _rij("t_pve", tekst, "open", "nog niet gelezen: gebeurt in de volgende ronde")
    try:
        cache = (json.loads(tellers.get("auto:pve") or "{}") or {}).get("cache") or {}
    except ValueError:
        cache = {}
    tv = cache.get("terugval") if isinstance(cache.get("terugval"), dict) else {}
    reden = str(r["reden"] or r["fout"] or "")
    if "token geweigerd" in reden or tv:
        na = f" De volgende poging na {_datum(tv['tot'])} (of meteen bij een ander token)." if (tv.get("tot") or 0) > time.time() else ""
        return _rij("t_pve", tekst, "let_op", "token geweigerd: maak een nieuw API-token (rol PVEAuditor) en zet het als PVE_TOKEN in "
                    "/etc/aiverslag.env; met 'Privilege Separation' aan krijgt het token zelf de rol (Datacenter › Permissions › "
                    "API Token Permission)." + na, "#prestaties/toestellen")
    if r["staat"] in ("op", "waarschuwing"):
        pin = "certificaat gepind (V5_PVE_PIN)" if E("V5_PVE_PIN") else ("certificaat gepind bij het eerste contact" if cache.get("pin") else "")
        return _rij("t_pve", tekst, "ok", "token aanvaard" + (f", {pin}" if pin else ""), "#prestaties")
    return _rij("t_pve", tekst, "let_op", (reden or r["staat"])[:200], "#prestaties/toestellen")


def _prs_drempels(rijen):
    tekst = "Geen drempel overschreden (cpu, geheugen, schijf, poorten)"
    act = []
    for r in rijen:
        if not r["aan"]:
            continue
        try:
            dr = json.loads(r["drempels"] or "{}") or {}
        except ValueError:
            continue
        for e in (dr.values() if isinstance(dr, dict) else []):
            if isinstance(e, dict) and e.get("actief"):
                eenh = "%" if e.get("soort") == "pct" else "fouten/min"
                act.append(f"{r['naam']}: {e.get('label') or '?'} {e.get('waarde')} {eenh} (grens {e.get('grens')})")
    if act:
        return _rij("t_drempels", tekst, "let_op", f"{len(act)} actief: " + "; ".join(act[:5]), "#prestaties")
    return _rij("t_drempels", tekst, "ok", "geen drempel actief", "#prestaties")


def _prs_ping():
    """De echo's per ping (V5_BEWAKING_PING_N) en de grenzen voor verlies en jitter; welke ping-monitors erboven zitten."""
    tekst = "Ping meet pakketverlies en jitter"
    try:
        from . import bewaking
    except ImportError:
        return _rij("t_ping", tekst, "onbekend", "kern/bewaking ontbreekt")
    if not bewaking.actief():
        return _rij("t_ping", tekst, "nvt", "de bewaking staat uit (V5_BEWAKING=0)")
    n = bewaking.ping_n()
    vg, jg = bewaking.verlies_std(), bewaking.jitter_std()
    grenzen = f"grens verlies {f'{vg} %' if vg else 'uit'}, jitter {f'{jg} ms' if jg else 'uit'} (V5_BEWAKING_VERLIES_PCT, V5_BEWAKING_JITTER_MS)"
    if n < 2:
        return _rij("t_ping", tekst, "let_op", "1 echo per ping: geen verlies of jitter; zet V5_BEWAKING_PING_N=3 (de standaard)")
    c = _werk()
    try:
        rijen = [dict(r) for r in c.execute("SELECT m.naam, s.staat, s.reden, s.data FROM mon_monitor m JOIN mon_staat s ON s.monitor=m.id"
                                            " WHERE m.soort='ping' AND m.aan=1")]
    except sqlite3.Error:
        rijen = []
    finally:
        c.close()
    gemeten, slecht = 0, []
    for r in rijen:
        try:
            d = json.loads(r["data"] or "{}") or {}
        except ValueError:
            d = {}
        if isinstance(d.get("kwaliteit"), dict):
            gemeten += 1
        if r["staat"] == "waarschuwing" and d.get("waarschuwing") in ("verlies", "jitter"):
            slecht.append(f"{r['naam']} ({r['reden'] or d['waarschuwing']})")
    basis = f"{n} echo's per ping, {gemeten} van {len(rijen)} ping-monitors met verlies en jitter; {grenzen}"
    if slecht:
        return _rij("t_ping", tekst, "let_op", "boven de grens: " + "; ".join(slecht[:4]) + " — " + basis, "#bewaking")
    return _rij("t_ping", tekst, "ok", basis, "#bewaking")


def _bronnen():
    """ext52: welke categorie bij de laatste run een fout gaf. In de export van 18/10 weigerde Proxmox elke run het token (401)."""
    from v2 import kern as k2
    tekst = "Elke bron antwoordt bij de laatste run"
    c = _ro(k2.DB1)
    try:
        rijen = [dict(r) for r in c.execute("SELECT cat, ts, err FROM status")]
    except sqlite3.Error:
        rijen = []
    finally:
        c.close()
    if not rijen:
        return _rij("r_bronnen", tekst, "open", "nog geen run")
    laatst = max(r["ts"] or 0 for r in rijen)
    fout = [r for r in rijen if (r["ts"] or 0) >= laatst - 3600 and (r["err"] or "").strip()]
    if not fout:
        return _rij("r_bronnen", tekst, "ok", f"{len(rijen)} categorieën zonder fout bij de run van {_datum(laatst)}")
    pve = [r for r in fout if re.search(r"proxmox[^|]*\b40[13]\b", r["err"] or "", re.I)]
    fout.sort(key=lambda r: r not in pve)                  # de raad en de Proxmox-fout eerst: het detail stopt na 300 tekens
    raad = ("Proxmox weigert het token: maak een nieuw API-token en zet het als PVE_TOKEN in /etc/aiverslag.env"
            " (de categorie veroudert sinds ext52 wel gewoon). ") if pve else ""
    n, br = (2, 50) if raad else (3, 80)                    # samen met de raad onder 300 tekens, ook het aantal erna
    return _rij("r_bronnen", tekst, "let_op", raad + "; ".join(f"{r['cat']}: {(r['err'] or '').strip()[:br]}" for r in fout[:n])
                + (f" (+{len(fout) - n})" if len(fout) > n else ""), "#instellingen")


def _ontdekking():
    """ext55: fase U komt uit kern/ontdekking (stappen(): de ronde, ICMP, de scan, de rollen en de rolmonitors), elke rij daar los.
    Ontbreekt de module, dan één rij 'onbekend' (het Stappenplan valt niet om)."""
    try:
        from . import ontdekking
    except ImportError:
        return [_rij("u_ronde", "De ontdekking voegt elke 15 min samen wat het netwerk al weet", "onbekend", "kern/ontdekking ontbreekt")]
    return ontdekking.stappen()


def _configuratie():
    """ext56: fase W komt uit kern/configuratie (stappen(): de firewall, de switches, Omada en de regels), elke rij daar los."""
    try:
        from . import configuratie
    except ImportError:
        return [_rij("w_firewall", "Firewallconfiguratie gelezen", "onbekend", "kern/configuratie ontbreekt")]
    return configuratie.stappen()


def _ipanalyse():
    """ext57: fase X komt uit kern/ipanalyse (stappen(): het scherm, de aanmeldingen, de verbindingen), elke rij daar los."""
    try:
        from . import ipanalyse
    except ImportError:
        return [_rij("x_scherm", "Scherm 🔎 IP-analyse", "onbekend", "kern/ipanalyse ontbreekt")]
    return ipanalyse.stappen()


def _ext58():
    """ext58: fase Y, wat de doorlichting van 22/11 rechtzette."""
    from v2 import kern as k2
    uit = []

    def beheer():
        c = _ro(k2.DB)
        try:
            al = k2.mget(c, "beheer_alias") or {}
            stil = (k2.mget(c, "beheer_stil") or {}).get("toestellen") or {}
        finally:
            c.close()
        fout = [f"{k}: {v.get('fout')}" for k, v in al.items() if v.get("fout")]
        n_al = sum(len(v.get("netten") or []) for v in al.values())
        handmatig = len([x for x in re.split(r"[;\n]+", E("V3_BEHEER", "") or "") if "=" in x])
        detail = (f"{n_al} adres(sen) uit {len(al)} alias(sen), {handmatig} regel(s) in V3_BEHEER; laatste berekening: "
                  f"{len(stil)} beheertoestel(len) stilgezet" + (f" ({', '.join(list(stil)[:4])})" if stil else ""))
        if fout:
            return _rij("y_beheer", "Beheertoestellen gekend (V3_BEHEER, OPNsense-aliassen)", "let_op", detail + " · fout: " + "; ".join(fout)[:120])
        if not (n_al or handmatig):
            return _rij("y_beheer", "Beheertoestellen gekend (V3_BEHEER, OPNsense-aliassen)", "open",
                        "nog geen: zet je Zabbix-server, ClusterForge … in V3_BEHEER (bv. 10.0.0.14=scan_intern,lateraal)", "#instellingen")
        return _rij("y_beheer", "Beheertoestellen gekend (V3_BEHEER, OPNsense-aliassen)", "ok", detail, "#incidenten")

    def vip():
        from v4 import intel
        if not intel.bestaat():
            return _rij("y_vip", "HA-adressen herkend (geen ARP-spoofing)", "onbekend", "intel.db ontbreekt nog")
        c = _ro(intel.DB)
        try:
            r = c.execute("SELECT v FROM meta WHERE k='arp_vip'").fetchone()
            x = json.loads(r[0]) if r and r[0] else {}
        finally:
            c.close()
        v = x.get("vips") or {}
        return _rij("y_vip", "HA-adressen herkend (geen ARP-spoofing)", "ok" if x else "onbekend",
                    (f"{len(v)} HA-adres(sen): {', '.join(list(v)[:5])}" if v else "geen wisselende HA-adressen gezien") if x else "nog geen ronde van de detecties")

    def verhalen():
        from v3.incident import toekomst
        c = _ro(k2.DB)
        try:
            rijen = c.execute("SELECT id, verhaal FROM incident WHERE status IN ('open','stil') AND verhaal IS NOT NULL").fetchall()
        finally:
            c.close()
        fout = [r["id"] for r in rijen if toekomst(r["verhaal"])]
        return _rij("y_verhaal", "Incidentverhalen zonder datums in de toekomst", "let_op" if fout else "ok",
                    f"{len(fout)} van {len(rijen)} verhalen noemen een datum na vandaag (worden bij de volgende AI-run herschreven)" if fout
                    else f"{len(rijen)} verhaal/verhalen nagekeken", "#incidenten")

    uit.append(_veilig("y_beheer", "Beheertoestellen gekend", beheer, "#incidenten"))
    uit.append(_veilig("y_vip", "HA-adressen herkend", vip))
    uit.append(_veilig("y_verhaal", "Incidentverhalen zonder datums in de toekomst", verhalen, "#incidenten"))
    return uit


def _meldbeleid():
    """ext59: fase Z komt uit kern/meldbeleid (stappen(): meldwachter, kanaal, beleid, link, e-mail, syslog, traps), elke rij daar los."""
    try:
        from . import meldbeleid
    except ImportError:
        return [_rij("z_meldwachter", "Meldwachter draait", "onbekend", "kern/meldbeleid ontbreekt")]
    return meldbeleid.stappen()
def _ext60():
    """ext60: fase AA, het derde nazicht (23/11)."""
    from v2 import kern as k2

    def claims():
        c = _ro(k2.DB)
        try:
            n_lat = c.execute("SELECT COUNT(*) FROM oordeel WHERE (key LIKE 'lat:%' OR key LIKE 'risk:%') AND claim='c2'").fetchone()[0]
            n_ov = c.execute("SELECT COUNT(*) FROM oordeel WHERE key LIKE 'ov:%' AND claim='valstrik'").fetchone()[0]
        finally:
            c.close()
        if n_lat or n_ov:
            return _rij("aa_claims", "Geen C2 voor interne scans, geen valstrik voor de statusregel", "let_op",
                        f"{n_lat} scan-item(s) nog als C2, {n_ov} statusregel(s) als valstrik (verdwijnt bij de volgende uurrun: de oordelen van een run blijven 65 min staan)",
                        "#incidenten")
        return _rij("aa_claims", "Geen C2 voor interne scans, geen valstrik voor de statusregel", "ok", "nagekeken in de oordelen", "#incidenten")

    def schijf_():
        from . import schijf
        st = schijf.stand()
        if not st.get("ok"):
            return _rij("aa_schijf", "Schijfwachter", "onbekend", st.get("fout") or "?")
        groot = ", ".join(f"{p} {mb:.0f} MB" for p, mb in (st.get("grootste") or [])[:4])
        detail = f"{st['pct']:.0f} % in gebruik, {st['vrij_gb']:.1f} GB vrij (melding vanaf {st['waarschuw_pct']} %, stop pcap/export vanaf {st['stop_pct']} %)" + \
            (f" · grootste: {groot}" if groot else "")
        return _rij("aa_schijf", "Schijfwachter", {"ok": "ok", "waarschuw": "let_op", "stop": "let_op"}[st["niveau"]], detail)

    def runtijd_():
        denken = (E("VERDIEP_DENKEN", "0") or "0").strip() == "1"
        return _rij("aa_ai", "Tweede mening zonder denken, verkenning alleen bij nieuwe items", "let_op" if denken else "ok",
                    "VERDIEP_DENKEN=1: de tweede mening denkt nog (trager)" if denken else
                    f"denken uit; verkenning hoogstens elke {E('VERKEN_MAX_H', '6') or '6'} u als de open items gelijk bleven")

    return [_veilig("aa_claims", "Geen C2 voor interne scans", claims, "#incidenten"), _veilig("aa_schijf", "Schijfwachter", schijf_),
            _veilig("aa_ai", "Kortere AI-stappen", runtijd_)]


def _ext61():
    """ext61: fase AB, toegang van buitenaf na Authentik."""
    def toegang():
        from . import web
        modus = web.wan_modus()
        proxy = os.environ["WEB_PROXY_IPS"] if "WEB_PROXY_IPS" in os.environ else ""
        if not aan("WEB_AUTHENTIK", True):
            return _rij("ab_authentik", "Van buitenaf na Authentik", "nvt", f"uit (WEB_AUTHENTIK=0); WEB_WAN={modus}", "#instellingen")
        if not (proxy or "").strip():
            return _rij("ab_authentik", "Van buitenaf na Authentik", "open", "geen vertrouwde proxy: zet WEB_PROXY_IPS (het adres van NPM)",
                        "#instellingen")
        return _rij("ab_authentik", "Van buitenaf na Authentik", "ok",
                    f"WEB_WAN={modus}; de Authentik-kop telt alleen van {proxy}", "#instellingen")

    def zen():
        z = (E("ZEN_AAN", "1") or "1").strip().lower() not in ("0", "nee", "no", "false", "uit", "off")
        return _rij("ab_zen", "Zenarmor in gebruik of uitgezet", "ok",
                    "Zenarmor wordt nagekeken" if z else "Zenarmor staat uit (ZEN_AAN=0): geen storing door ontbrekende pushes")

    return [_veilig("ab_authentik", "Van buitenaf na Authentik", toegang, "#instellingen"), _veilig("ab_zen", "Zenarmor", zen)]


def _ext62():
    """ext62: fase AC, de meldfilter (kern/meldfilter.py)."""
    def filter_():
        from . import meldfilter as mf
        if not mf.actief():
            return _rij("ac_meldfilter", "Rustige meldingen (meldfilter)", "nvt", "uit (V5_MF_AAN=0): elk bericht gaat meteen", "#instellingen")
        o = mf.overzicht(uren=24, n=1)
        t = o["tellers"]
        bundel = f"samenvatting elke {o['bundel_u']} u" if o["bundel_u"] else "geen samenvatting (V5_MF_BUNDEL_U=0)"
        return _rij("ac_meldfilter", "Rustige meldingen (meldfilter)", "ok",
                    f"laatste 24 u: {t['direct']} meteen, {t['dubbel']} dubbel, {t['gebundeld']} in een samenvatting, {t['wacht']} wachtend; "
                    f"meteen vanaf {o['direct_vanaf']}; {bundel}" + (f"; stille uren {o['stil']}" if o["stil"] else ""), "#instellingen")
    return [_veilig("ac_meldfilter", "Rustige meldingen (meldfilter)", filter_, "#instellingen")]


def _ext63():
    """ext63: fase AD, minder troep (al lang plat, gelijktijdige uitval)."""
    def lang():
        from . import bewaking as B
        if not B.lang_u():
            return _rij("ad_langplat", "Al lang plat", "nvt", "uit (V5_BEWAKING_LANG_U=0)", "#bewaking")
        L = B.lang_plat()
        if L:
            return _rij("ad_langplat", "Al lang plat", "let_op", f"{len(L)} monitor(s) al langer dan {B.lang_u()} u plat: opnieuw testen of "
                        "uit dienst nemen in 🟢 Bewaking", "#bewaking")
        return _rij("ad_langplat", "Al lang plat", "ok", f"geen monitor langer dan {B.lang_u()} u plat", "#bewaking")
    return [_veilig("ad_langplat", "Al lang plat", lang, "#bewaking")]


def _ext64():
    """ext64: fase AE, klaar voor publiek (zelf bijwerken)."""
    def upd():
        from . import over
        if over.beheer() == "clusterforge":
            return _rij("ae_update", "Bijwerken", "ok", "beheerd door ClusterForge (zelf bijwerken staat uit)", "#updates")
        unit = any(os.path.exists(os.path.join(d, "aiverslag-update.path")) for d in ("/etc/systemd/system", "/lib/systemd/system"))
        if not unit:
            return _rij("ae_update", "Bijwerken", "let_op", "aiverslag-update.path ontbreekt: zelf bijwerken werkt niet (installer ext64 opnieuw)", "#updates")
        c = (over.info() or {}).get("controle") or {}
        if c.get("ok") and c.get("nieuwer"):
            return _rij("ae_update", "Bijwerken", "let_op", f"nieuwere versie v{c.get('laatste')} beschikbaar: 🔄 Updates", "#updates")
        return _rij("ae_update", "Bijwerken", "ok", "zelf bijwerken klaar" + (f" (laatst v{c['laatste']})" if c.get("ok") else ""), "#updates")
    return [_veilig("ae_update", "Bijwerken", upd, "#updates")]


def _aiwachter():
    """ext55: fase V komt uit kern/aiwachter (stappen(): de onderbreker, het GPU-geheugen, de fouten, de laatste run en de klok)."""
    try:
        from . import aiwachter
    except ImportError:
        return [_rij("v_breker", "Het AI-model antwoordt (AI-wachter)", "onbekend", "kern/aiwachter ontbreekt")]
    return aiwachter.stappen()


CONTROLES = {"0": _fase0, "1": _fase1, "3": _fase3, "2": _fase2, "4": _fase4, "5": _fase5, "6": _fase6, "D": _doorlopend, "N": _na_v5,
             "O": _onderhoud, "P": _verdieping, "Q": _export_lessen,
             "R": _naspel_consolidatie, "S": _bewaking, "T": _prestaties, "U": _ontdekking, "V": _aiwachter,
             "W": _configuratie, "X": _ipanalyse, "Y": _ext58, "Z": _meldbeleid, "AA": _ext60, "AB": _ext61, "AC": _ext62, "AD": _ext63, "AE": _ext64}


def stand(basis=None):
    """Het Stappenplan met de live stand, voor GET /api/inzicht/stappenplan."""
    v = vinkjes()
    fasen, open_tot = [], 0
    for fid, ext, naam, man, punten in FASEN:
        m = manifest(man, basis)
        for ook in OOK_MANIFEST.get(fid, ()):
            m = m or manifest(ook, basis)
        try:
            controles = CONTROLES[fid]()
        except Exception as ex:
            controles = [_rij(f"f{fid}", "controle", "onbekend", f"{type(ex).__name__}: {ex}"[:200])]
        for hid, (f, tekst) in HANDMATIG.items():
            if f == fid:
                x = v.get(hid)
                nvt = None
                if hid in HANDMATIG_LIVE:
                    try:
                        tekst, nvt = HANDMATIG_LIVE[hid]()
                    except Exception:
                        pass                                  # de vaste tekst; het punt blijft gewoon af te vinken
                if nvt:
                    controles.append(_rij(hid, tekst, "nvt", nvt, handmatig=True))
                    continue
                controles.append(_rij(hid, tekst, "ok" if x else "open", f"afgevinkt op {_datum(x['ts'])}" if x else "ga dit zelf na en vink het af",
                                      handmatig=True))
        tel = {s: sum(1 for c in controles if c["stand"] == s) for s in ("ok", "open", "let_op", "onbekend", "nvt")}
        n_open = tel["open"] + tel["let_op"]
        open_tot += n_open
        if not m:
            status = "niet op de server"
        elif n_open == 0 and tel["onbekend"] == 0:
            status = "klaar"
        else:
            status = "op de server"
        fasen.append({"id": fid, "ext": ext, "naam": naam, "gebouwd": True, "manifest": m, "status": status, "punten": punten,
                      "controles": controles, "tellers": tel})
    return {"versie": VERSIE, "nu": int(time.time()), "fasen": fasen, "open": open_tot,
            "samenvatting": ("alles gebouwd; " + (f"nog {open_tot} punt(en) open" if open_tot else "niets meer open")),
            "volgorde": [f[0] for f in FASEN]}
