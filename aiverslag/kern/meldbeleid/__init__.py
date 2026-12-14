# kern/meldbeleid — ext59: 🚦 Meldingsbeleid. Eén meldkern boven de bestaande meldingen: een probleem wordt één melding met een begin
# en een einde, een beleid zegt naar welke kanalen ze gaat en wanneer (escalatie, herhaling, opgelost), schema's zetten stilte of
# onderhoud, en bevestigen kan vanuit de GUI, de app, webpush of een ntfy-knop.
#   model.py      puur: ernst, schoon_uit, sleutels, teksten, validatie van beleid en schema
#   beleid.py     puur: welk beleid past, de volgende stap en het tijdstip ervan (beleid.volgende)
#   schema.py     puur: vensters rond een tijdstip (zoneinfo, zomertijd), stilte en onderhoud
#   verzamel.py   per bron de open problemen lezen (alleen lezen) en signaal() aanroepen
#   opslag.py     signaal/signalen, bevestigen, stil, heropenen, de eenmalige codes (mb_code)
#   beheer.py     overzicht, meldingen, beleiden en schema's bewaren, de webpush-outbox, het zaad
#   escalatie.py  tik(nu): de outbox (claim, versturen buiten de transactie, vastleggen), bundels, plafonds, samenvatting na stilte
#   kanalen.py    ntfy, Telegram, webhook, app (push_log alarm=2), webpush (outbox), e-mail; smtp.py: de e-mail zelf
#   __main__.py   python -m kern.meldbeleid status | proef | tik [--droog] | test <kanaal>
#   stappen.py    de rijen van fase Z in het Stappenplan
# Producenten veranderen niet: de meldkern leest hun staat, of neemt hun bericht over (neemt_over in bewaking._stuur).
# Instellen: V5_MB=1 (hoofdschakelaar), de rest in het register (groep 'meldbeleid').
import sys
import ipaddress
from urllib.parse import urlsplit

from .. import E, EI, aan
from .model import ERNST, ERNST_RANG, PICTOGRAM, schoon_uit  # noqa: F401  (publiek: ook voor ext59_meldbeleid, kern/passief, stappen)

VERSIE = "59.0"

# De bronnen (besluiten §19): 'verslag' is voorbehouden voor ext58 (B5: herinneringen via signaal("verslag", …)).
BRONNEN = ("bewaking", "prestaties", "netwerk", "configuratie", "ai", "syslog", "trap", "verslag")
BRON_NAAM = {"bewaking": "Bewaking", "prestaties": "Prestaties", "netwerk": "Netwerk", "configuratie": "Configuratie", "ai": "AI-model",
             "syslog": "Syslog", "trap": "SNMP-trap", "verslag": "Verslag"}
# Berichtbronnen (besluit 3): geen eigen verzamelaar; een overgenomen bericht wordt een gebeurtenismelding die na 10 min vanzelf oplost.
BERICHTBRONNEN = ("configuratie", "ai")
# De kanalen (§7, besluit 1); 'gui' krijgt altijd alles en staat nooit in een beleid.
KANALEN = ("ntfy", "telegram", "webhook", "email", "webpush", "app", "gui")
KANAAL_NAAM = {"ntfy": "ntfy", "telegram": "Telegram", "webhook": "Webhook", "email": "E-mail", "webpush": "Webpush (stil)",
               "app": "App (luid, sirene op volledig scherm)", "gui": "GUI"}
# Vaste foutwoorden voor mb_verzending.fout: nooit een URL, adres of serverantwoord.
FOUTEN = ("timeout", "tls", "auth", "geweigerd", "verbinding", "ontvanger", "inhoud", "niet ingesteld", "plafond", "stilte", "vervallen",
          "onbekend", "web niet actief", "bezig", "wacht")
STATEN = ("open", "bevestigd", "opgelost")
SOORTEN = ("start", "escalatie", "herhaal", "opgelost", "samenvatting", "test")
# De meta-sleutels van ext59 in werk.db (mb_opruimen wist ze; besluit 43).
META = ("mb_zaad", "mb_tik_ok", "mb_onderhoud", "mb_samenvat_gedaan", "mb_kanaal_stand")


def log(*a):
    print("kern.meldbeleid:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen (ontwerp §14, besluiten §17.X)
def _getal(k, d, lo, hi):
    return max(lo, min(hi, EI(k, d)))


def actief():
    return aan("V5_MB", True)


def overname():
    return aan("V5_MB_OVERNAME", True)


def bronnen_aan():
    """De ingeschakelde bronnen (V5_MB_BRONNEN, leeg = alle) in de volgorde van BRONNEN; onbekende namen worden genegeerd."""
    w = E("V5_MB_BRONNEN", "") or ""
    if not w.strip():
        return BRONNEN
    gekozen = {x.strip().lower() for x in w.split(",") if x.strip()}
    return tuple(b for b in BRONNEN if b in gekozen)


def tik_s():
    return _getal("V5_MB_TIK_S", 30, 10, 300)


def bundel():
    return _getal("V5_MB_BUNDEL", 3, 1, 20)


def max_uur():
    return _getal("V5_MB_MAX_UUR", 6, 1, 200)


def app_dag():
    """Plafond van het luide kanaal app per 24 u; 0 = kanaal app uit (besluit 55)."""
    return _getal("V5_MB_APP_DAG", 3, 0, 50)


def heropen_min():
    return _getal("V5_MB_HEROPEN_MIN", 15, 0, 240)


def samen_s():
    """ext63: monitors die binnen zoveel seconden na elkaar plat gaan, horen bij één storing (host, VLAN, stroom). 0 = uit."""
    return _getal("V5_BEWAKING_SAMEN_S", 120, 0, 900)


def samen_n():
    """ext63: vanaf zoveel monitors tegelijk plat wordt het één melding 'n toestellen tegelijk plat'."""
    return _getal("V5_BEWAKING_SAMEN_N", 3, 2, 50)


TZ_STANDAARD = "Europe/Brussels"


def tz_naam():
    """De IANA-zone van de schema's (V5_MB_TZ); een ongeldige naam wordt Europe/Brussels (het Stappenplan toont dan let_op)."""
    from zoneinfo import ZoneInfo
    n = str(E("V5_MB_TZ", TZ_STANDAARD) or "").strip() or TZ_STANDAARD
    try:
        ZoneInfo(n)
        return n
    except Exception:
        return TZ_STANDAARD


def tz_geldig():
    return tz_naam() == (str(E("V5_MB_TZ", TZ_STANDAARD) or "").strip() or TZ_STANDAARD)


def voorloop_s():
    return _getal("V5_MB_VOORLOOP_S", 300, 0, 600)


def link():
    """Het adres van het verslag in berichten (V5_MB_LINK, standaard WEB_URL), zonder '/' op het einde; '' = geen linkregels en geen
    ntfy-knoppen (besluiten 9 en 45). Alleen http(s)."""
    w = str(E("V5_MB_LINK", "") or E("WEB_URL", "") or "").strip().rstrip("/")
    return w if w.lower().startswith(("http://", "https://")) else ""


# Zoals kern/web._LAN (niet is_private: dat telt ook documentatie-adressen mee): privé, CGNAT, link-local, loopback.
_LAN = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
                                                 "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128"))


def _prive_host(h):
    """Waar voor een adres uit _LAN, of een naam zonder punt of onder .lan/.local/.internal/.home.arpa."""
    h = (h or "").strip().strip("[]").lower()
    if not h:
        return False
    try:
        a = ipaddress.ip_address(h)
        a = getattr(a, "ipv4_mapped", None) or a
        return any(a in n for n in _LAN if n.version == a.version)
    except ValueError:
        return "." not in h or h.endswith((".lan", ".local", ".internal", ".home.arpa"))


def ntfy_knoppen():
    """Krijgt een ntfy-bericht de knop '🔕 1 u stil'? V5_MB_NTFY_KNOPPEN auto (standaard) = alleen als NTFY_URL naar een privé-adres
    wijst of NTFY_TOKEN gezet is (besluit 30); aan; uit. Zonder link nooit (besluit 9)."""
    if not link():
        return False
    k = str(E("V5_MB_NTFY_KNOPPEN", "auto") or "auto").strip().lower()
    if k in ("aan", "1", "ja"):
        return True
    if k in ("uit", "0", "nee"):
        return False
    if str(E("NTFY_TOKEN", "") or "").strip():
        return True
    try:
        return _prive_host(urlsplit(str(E("NTFY_URL", "") or "")).hostname)
    except ValueError:
        return False


def ruw_extern():
    return aan("V5_MB_RUW_EXTERN", False)


def ruw_email():
    return aan("V5_MB_RUW_EMAIL", False)


def bewaar_d():
    return _getal("V5_MB_BEWAAR_D", 180, 30, 730)


def smtp_instellingen():
    """De SMTP-instellingen (§7.2) zonder het wachtwoord zelf: {host, poort, tls, gebruiker, van, aan: [..], timeout_s, ca, wachtwoord: bool}."""
    tls = str(E("V5_SMTP_TLS", "starttls") or "starttls").strip().lower()
    gebruiker = str(E("V5_SMTP_GEBRUIKER", "") or "").strip()
    aan_ = [x.strip() for x in str(E("V5_SMTP_AAN", "") or "").split(",") if x.strip()][:5]
    return {"host": str(E("V5_SMTP_HOST", "") or "").strip(), "poort": _getal("V5_SMTP_POORT", 587, 1, 65535),
            "tls": tls if tls in ("starttls", "ssl", "geen") else "starttls", "gebruiker": gebruiker,
            "van": str(E("V5_SMTP_VAN", "") or "").strip() or gebruiker, "aan": aan_, "timeout_s": _getal("V5_SMTP_TIMEOUT_S", 15, 3, 60),
            "ca": str(E("V5_SMTP_CA", "") or "").strip(), "wachtwoord": bool(str(E("V5_SMTP_WACHTWOORD", "") or ""))}


def instellingen():
    return {"aan": actief(), "overname": overname(), "bronnen": list(bronnen_aan()), "tik_s": tik_s(), "bundel": bundel(),
            "max_uur": max_uur(), "app_dag": app_dag(), "heropen_min": heropen_min(), "tz": tz_naam(), "voorloop_s": voorloop_s(),
            "link": bool(link()), "ntfy_knoppen": ntfy_knoppen(), "ruw_extern": ruw_extern(), "ruw_email": ruw_email(),
            "bewaar_d": bewaar_d()}


# ---------------------------------------------------------------- publieke API (besluiten §19)
# De motor zit in opslag.py (signaal, bevestigen, codes), beheer.py (overzicht, beleiden, schema's, webpush-outbox, zaad) en escalatie.py
# (de tik); hier alleen de vaste ingangen. Zonder actief beleid verandert er niets aan de bestaande meldingen (standaard stil).
def signaal(bron, sleutel, open_, titel=None, tekst=None, ernst=None, toestel=None, groep=None, rol=None, link=None, data=None, nu=None):
    """Opent of ververst (open_=True) of lost op (open_=False) de melding (bron, sleutel). Geeft het melding-id, of None als er niets
    gebeurde (V5_MB=0, bron uit, onbekende bron, niets open om op te lossen). Schrijft alleen in werk.db.
    data: vrije JSON per bron (nooit geheimen); vaste sleutels: 'reden' (bij oplossen: 'uitgezet', 'verdwenen' of 'gebeurtenis' =
    zonder opgelost-bericht), 'auto_op' (epoch: dan vanzelf opgelost zonder opgelost-bericht), 'extern' ({titel, tekst} voor derden
    zonder ruwe inhoud, besluit 38), 'ruw' (een geredigeerde logregel: e-mail alleen met V5_MB_RUW_EMAIL=1), 'host' (de hostnaam)."""
    from . import opslag
    return opslag.signaal(bron, sleutel, open_, titel=titel, tekst=tekst, ernst=ernst, toestel=toestel, groep=groep, rol=rol, link=link,
                          data=data, nu=nu)


def signalen(bron, lijst, sleutels=None, nu=None):
    """Bulkvariant voor één bron in één transactie: lijst = [{sleutel, open_, titel, tekst, ernst, toestel, groep, rol, link, data}];
    sleutels = de volledige set bekende sleutels bij verse gegevens (besluit 15) of None. Geeft [id | None] in de volgorde van lijst."""
    from . import opslag
    return opslag.signalen(bron, lijst, sleutels, nu)


def bevestig(id_, door="gui", ip=None, ua=None, notitie=None, nu=None):
    """Bevestigt een melding (door ∈ gui, app, knop). Geeft {ok, tekst, melding}; ok=False alleen als de melding niet bestaat."""
    from . import opslag
    return opslag.bevestig(id_, door, ip, ua, notitie, nu)


def stil(id_, minuten=60, door="gui", ip=None, ua=None, nu=None):
    """Zet een melding minuten (15–1440, anders ValueError) stil. Geeft {ok, tekst, melding}."""
    from . import opslag
    return opslag.stil(id_, minuten, door, ip, ua, nu)


def heropen(id_, door="gui", ip=None, ua=None, nu=None):
    """Bevestigd → open; de escalatie gaat verder. Geeft {ok, tekst, melding}."""
    from . import opslag
    return opslag.heropen(id_, door, ip, ua, nu)


def knop(token, ip=None, ua=None, nu=None):
    """De eenmalige code van een ntfy-knop (alleen soort 's', besluit 30). Geeft {ok, tekst} of werpt ValueError ('onbekende code')."""
    from . import opslag
    return opslag.knop(token, ip, ua, nu)


def code_doe(token, ip=None, ua=None, nu=None):
    """Een e/s-code uit mb_code voor de app of webpush (mobiel.doe na acties). None = geen mb_code van die kanalen; anders (ok, tekst)."""
    from . import opslag
    return opslag.code_doe(token, ip=ip, ua=ua, nu=nu)


BERICHT_LINK = {"#bewaking": "bewaking", "#prestaties": "prestaties", "#configuratie": "configuratie", "#stappenplan": "ai"}
_CACHE = {}
CACHE_S = 30
GEBEURTENIS_S = 600


def _stand_overname():
    """(tik_ts, set van overgenomen bronnen). De set blijft 30 s in het geheugen per werk.db (§12.2), maar alleen zolang de beleiden
    zelf niet veranderden: elke oproep leest een goedkope vingerafdruk van mb_beleid (id, actief, gewijzigd, def). Een beleid dat in een
    ander proces (de webdienst) uitgezet of gewist werd, telt zo meteen niet meer mee (besluit 16: nooit minder dan 57.0)."""
    import time
    import hashlib
    from .. import werkdb
    k = werkdb.pad()
    c = werkdb.verbind(timeout=5, schrijven=False)
    try:
        hart = werkdb.meta_lees(c, "mb_tik_ok", {}) or {}
        h = hashlib.sha1()
        for r in c.execute("SELECT id, actief, gewijzigd, def FROM mb_beleid ORDER BY id"):
            h.update(repr(tuple(r)).encode("utf-8", "replace"))
        vinger = h.hexdigest()
        oud = _CACHE.get(k)
        if oud and time.time() - oud[0] < CACHE_S and oud[1] == vinger:
            ov = oud[2]
        else:
            from . import opslag
            ov = opslag.overgenomen(opslag.beleiden(c, alleen_actief=True))
            _CACHE[k] = (time.time(), vinger, ov)
    finally:
        c.close()
    ts = int(hart.get("ts") or 0) if isinstance(hart, dict) else 0
    return ts, ov


def _overname_bronnen():
    """De bronnen die neemt_over nu zou overnemen (zonder het bericht zelf): V5_MB, V5_MB_OVERNAME, de bron aan, een dekkend actief
    beleid met een ingesteld kanaal in stap 1 en een verse tik."""
    if not actief() or not overname():
        return set()
    from .. import werkdb
    ts, ov = _stand_overname()
    if werkdb.nu() - ts > max(3 * tik_s(), 600):
        return set()
    return set(ov) & set(bronnen_aan())


def neemt_berichten_over(bron=None):
    """Neemt de meldkern nu een berichtbron (configuratie, ai) over? Dan noemt bewaking.kanalen() ook 'meldbeleid': die producenten
    vragen eerst of er een kanaal is en roepen _stuur (en dus neemt_over) anders nooit aan, ook niet als het beleid alleen app, webpush
    of e-mail gebruikt. bron: alleen die bron (een bron die geen berichtbron is, is nooit waar); None = een van beide. Nooit een fout
    naar de oproeper."""
    try:
        gevraagd = set(BERICHTBRONNEN) if bron is None else ({bron} & set(BERICHTBRONNEN))
        return bool(gevraagd and _overname_bronnen() & gevraagd)
    except Exception as ex:
        log("neemt_berichten_over:", type(ex).__name__)
        return False


def neemt_over(link, titel=None, tekst=None, prio=None):
    """Neemt de meldkern het bericht van een producent over (besluiten 3, 16, 50a)? Alleen als (1) V5_MB, V5_MB_OVERNAME en de bron aan
    staan, (2) de tik vers is (mb_tik_ok jonger dan max(3 × V5_MB_TIK_S, 600) s), (3) een actief beleid de bron dekt en (4) stap 1 van
    dat beleid een ingesteld kanaal heeft. Dan verstuurt bewaking._stuur zelf niets. Een bericht van een berichtbron (configuratie, ai)
    wordt een gebeurtenismelding die na 10 min vanzelf oplost; bewaking en prestaties bouwt de meldkern zelf na uit hun staat.
    Elk bericht van een berichtbron is een eigen melding (de sleutel krijgt een uniek achtervoegsel): een tweede bericht met dezelfde
    titel binnen 10 min mag de eerste niet stil verversen (besluit 16). En het telt pas als overgenomen als die melding een beleid kreeg;
    anders verstuurt de producent zelf."""
    bron = BERICHT_LINK.get("#" + str(link or "").lstrip("#/").split("/")[0])
    if not bron or not actief() or not overname() or bron not in bronnen_aan():
        return False
    from .. import werkdb
    nu = werkdb.nu()
    ts, ov = _stand_overname()
    if bron not in ov or nu - ts > max(3 * tik_s(), 600):
        return False
    if bron not in BERICHTBRONNEN:
        return True
    from .model import sleutel_hash
    t = schoon_uit(titel, 120) or BRON_NAAM[bron]
    eerste = t.split(" ", 1)                          # het pictogram van de producent (🗂️, 🔴, ⏰ …): de meldkern zet er zelf een
    if len(eerste) == 2 and not any(ch.isalnum() for ch in eerste[0]):
        t = eerste[1]
    if t.lower().startswith(BRON_NAAM[bron].lower() + ": ") and len(t) > len(BRON_NAAM[bron]) + 2:
        t = t[len(BRON_NAAM[bron]) + 2:]               # "Configuratie: x" → "x" (het bericht zegt de bron zelf)
    try:
        p = int(prio or 0)
    except (TypeError, ValueError):
        p = 0
    import secrets
    mid = signaal(bron, "bericht:" + sleutel_hash(titel) + ":" + secrets.token_hex(4), True, titel=t, tekst=tekst,
                  ernst="hoog" if p >= 4 else "midden", link=str(link or ""), data={"gebeurtenis": True, "auto_op": nu + GEBEURTENIS_S}, nu=nu)
    if mid is None:
        return False
    c = werkdb.verbind(timeout=5, schrijven=False)
    try:
        r = c.execute("SELECT beleid FROM mb_melding WHERE id=?", (mid,)).fetchone()
    finally:
        c.close()
    return bool(r and r[0])


def kanaal_ingesteld(k):
    """Is kanaal k ingesteld (app: V5_MB_APP_DAG > 0 en een gekoppeld toestel, webpush: een abonnement, gui: altijd)?"""
    from . import kanalen
    return kanalen.ingesteld(k)


def valideer_beleid(def_):
    """JSON (dict of tekst) → (dict, waarschuwingen); ValueError met een Nederlandse tekst bij een fout."""
    from . import beleid
    return beleid.valideer(def_, kanaal_ingesteld)


def valideer_schema(def_):
    """JSON (dict of tekst) → (dict, waarschuwingen); ValueError met een Nederlandse tekst bij een fout."""
    from . import schema
    return schema.valideer(def_)


def zaai(c):
    """De voorbeelden (alle uit) één keer, idempotent via meta mb_zaad (besluit 20). Geeft True als er gezaaid werd."""
    from . import beheer
    return beheer.zaai(c)


def overzicht(nu=None):
    """Voor GET meldbeleid (§12.3)."""
    from . import beheer
    return beheer.overzicht(nu)


def meldingen(staat="open", bron=None, ernst=None, n=50, offset=0):
    """Voor GET meldbeleid/meldingen: {rijen, totaal, meer}."""
    from . import beheer
    return beheer.meldingen(staat, bron, ernst, n, offset)


def melding(id_):
    """Eén melding met tekst, data en verzendingen (≤ 100), of None."""
    from . import beheer
    return beheer.melding(id_)


def webpush_wachtend(n=20):
    """De webpush-rijen van de outbox die de doorgever (ext59_meldbeleid) mag nemen: [{id, melding, titel, tekst, url, tag, acties}]."""
    from . import beheer
    return beheer.webpush_wachtend(n)


def webpush_neem(id_):
    """Neemt één webpush-rij voor de doorgever (fout='bezig' als ok en fout nog NULL zijn). True = van jou: nu ext17.send en webpush_klaar."""
    from . import beheer
    return beheer.webpush_neem(id_)


def webpush_klaar(id_, ok, fout=None):
    """Legt de uitkomst van één webpush-rij (en haar bundel) vast (ok IS NULL → 1/0). Geeft True als de rij nog onderweg was."""
    from . import beheer
    return beheer.webpush_klaar(id_, ok, fout)


def tik(nu=None, droog=False):
    """Eén escalatietik (de meldwachter elke V5_MB_TIK_S, de werker als val-terug)."""
    from . import escalatie
    return escalatie.tik(nu, droog)


def test(kanaal, nu=None):
    """Een testbericht naar één kanaal. Geeft {ok, fout}."""
    from . import escalatie
    return escalatie.test(kanaal, nu)


# ---------------------------------------------------------------- de werker (val-terug als de meldwachter niet klopt, §5.2)
WACHTER_OUD_S = 90


def wachter_hart(c=None):
    """De laatste hartslag van de meldwachter (pas_bron('meldwachter').data.hart of ts), of 0."""
    from .. import werkdb
    eigen = c is None
    c = c or werkdb.verbind(timeout=5, schrijven=False)
    try:
        r = c.execute("SELECT ts, data FROM pas_bron WHERE id='meldwachter'").fetchone()
        if not r:
            return 0
        d = werkdb.uit_js(r["data"], {}) or {}
        return int(d.get("hart") or r["ts"] or 0)
    except Exception:
        return 0
    finally:
        if eigen:
            c.close()


def _taak(taak, ctx):
    """De val-terug van de werker: zonder verse hartslag van de meldwachter (> 90 s) eerst een syslogronde (het slot van kern.passief
    voorkomt twee lezers), dan de tik (die zelf mb_tik_ok schrijft)."""
    from .. import werkdb
    nu = werkdb.nu()
    sys_r = None
    if nu - wachter_hart() > WACHTER_OUD_S:
        try:
            from .. import passief
            sys_r = passief.syslog_ronde(nu, bron="werker")
        except Exception as ex:
            log("syslog_ronde:", type(ex).__name__)
            sys_r = {"fout": type(ex).__name__}
        try:                                  # V5_TRAP=0: open trapmeldingen sluiten met 'bron uit' (besluit 60), zoals de meldwachter
            from .. import passief
            if not passief.trap_aan():
                passief.bron_uit_sluiten("trap", nu, status="nvt", tip=passief.TRAP_TIP)
        except Exception as ex:
            log("bron_uit(trap):", type(ex).__name__)
    r = tik()
    uit = {k: v for k, v in r.items() if k in ("verstuurd", "geclaimd", "herkansingen", "fout", "overgeslagen", "uit", "duur_s")}
    if isinstance(sys_r, dict):
        uit["syslog"] = {k: v for k, v in sys_r.items() if k in ("status", "verwerkt", "treffers", "open", "gesloten", "overgeslagen", "fout")}
    return uit


def werk_handlers():
    return {"meldbeleid": _taak}


def werk_plan(nu_ts):
    """Zaad en onderhoudsvensters (een snelle UPDATE vóór de bewakingsronde van dezelfde timertik, §5.3); een taak 'meldbeleid' per
    minuutblok alleen als de meldwachter zijn hartslag niet meer geeft (> 90 s)."""
    if not actief():
        return []
    from .. import werkdb
    nu_ts = int(nu_ts)
    try:
        c = werkdb.verbind()
        try:
            zaai(c)
            from . import escalatie
            escalatie.onderhoud(c, nu_ts)
            hart = wachter_hart(c)
        finally:
            c.close()
    except Exception as ex:
        log("werk_plan:", type(ex).__name__)
        return []
    if nu_ts - hart <= WACHTER_OUD_S:
        return []
    from .. import wachtrij
    r = wachtrij.voeg_toe("meldbeleid", {}, sleutel=f"meldbeleid:{nu_ts // 60}", prio=3, bron="timer", max_s=90, eenmalig=True,
                          max_pogingen=1, vervalt=nu_ts + 240)
    return ["meldbeleid"] if r["nieuw"] else []


def werk_naast(nu_ts):
    """Elke 30 s naast een lange taak, onder dezelfde voorwaarde (geen verse hartslag van de meldwachter)."""
    if not actief() or int(nu_ts) - wachter_hart() <= WACHTER_OUD_S:
        return None
    return _taak({}, None)


TRAP_MAX = 50000


def opruimen(nu_ts):
    """werkdb.BEWAAR ruimt de tijd op; hier het plafond van pas_trap (50 000 rijen, oudste eerst) en de codes die vervallen zijn."""
    from .. import werkdb
    try:
        c = werkdb.verbind()
        try:
            with werkdb.transactie(c):
                t = c.execute("DELETE FROM pas_trap WHERE id <= (SELECT MAX(id) FROM pas_trap) - ?", (TRAP_MAX,)).rowcount
                k = c.execute("DELETE FROM mb_code WHERE geldig_tot < ?", (int(nu_ts) - 7 * 86400,)).rowcount
            return {"pas_trap": t, "mb_code": k} if t or k else {}
        finally:
            c.close()
    except Exception as ex:
        return {"fout": type(ex).__name__}


# ---------------------------------------------------------------- Stappenplan fase Z
def stappen():
    """De rijen van fase Z (kern/meldbeleid/stappen.py)."""
    from .stappen import stappen as _stappen
    return _stappen()


# smtp.py is ook een submodule: importeren zet het attribuut 'smtp' van dit pakket op die module. Daarom laden we hem hier meteen en
# is de module zelf aanroepbaar: smtp() geeft smtp_instellingen(), smtp.stuur(...) verstuurt (beide namen staan in §19).
from . import smtp  # noqa: E402,F401
