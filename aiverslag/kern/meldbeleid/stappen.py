# kern/meldbeleid/stappen.py — ext59: de rijen van fase Z "Meldingsbeleid en passieve monitors" in het Stappenplan (ontwerp §13.1,
# besluiten 1, 4, 9, 30, 50, 51, 53, 57, 58, 59). Elke rij staat los: een fout in één rij maakt alleen die rij 'onbekend'.
# Leest alleen de publieke functies van de meldkern (overzicht, beleid_lijst, valideer_beleid, smtp, link …) en van kern.passief
# (bronstand, passief, traps, instellingen); nooit iets schrijven, nooit iets versturen. Het handmatige punt z_trap_doel staat in
# kern/stappenplan.HANDMATIG; zijn tekst (het adres) en of het meetelt komen uit trap_doel_rij() hieronder.
import os
import sys
import types
import socket
import subprocess
from urllib.parse import urlsplit

from .. import E

LINK = "#meldbeleid"
KANAAL_DAGEN = 30
HART_OK_S = 120                      # hartslag van de meldwachter jonger dan dit: ok
SYSLOG_STIL_S = 3600                 # het nieuwste syslogbestand ouder dan dit: "al >1 u niets ontvangen" (besluit 53c)
NOOIT_KANAAL = ("Nog geen kanaal: zet NTFY_URL, TG_TOKEN+TG_CHAT, WEBHOOK_URL of V5_SMTP_HOST + V5_SMTP_AAN in /etc/aiverslag.env, "
                "of koppel de app.")
ZONDER_LINK = ("zonder WEB_URL krijgen Telegram en e-mail geen link en ntfy geen knop; bevestigen kan dan via de app, webpush of de GUI")
KNOP_TIP = ("De ntfy-knop werkt alleen als je telefoon WEB_URL bereikt en het certificaat vertrouwt (eigen CA: de ntfy-app vertrouwt die "
            "meestal niet).")
TRAP_NVT = "zet aan zodra een toestel traps stuurt (V5_TRAP=1 en V5_TRAP_COMMUNITY, herinstalleer)"
TRAP_DOEL = "Je toestellen sturen traps naar {adres} ({naam}) en de firewall laat UDP 162 door"
VERSTUURKANALEN = ("ntfy", "telegram", "webhook", "email")
# de drie e-mailroutes kort (besluit 57; de volle tekst staat in smtp.ROUTES en op het tabblad Kanalen)
ROUTES_KORT = ("Routes: een provider met een app-wachtwoord (587/465), de postfix van een Proxmox-node als relay (poort 25, "
               "V5_SMTP_TLS=geen), of Microsoft 365 alleen met SMTP AUTH.")


def _smtp_tip(fout, host):
    """De tip van smtp.tip zonder de lange routetekst (die past niet in een rij van 300 tekens) + de korte routes."""
    t = _mb().smtp.tip(fout, host).split(" Routes: ", 1)[0].strip()
    return (t + " " if t else "") + ROUTES_KORT


def _rij(id_, tekst, stand, detail=None, link=LINK):
    x = {"id": id_, "tekst": tekst, "stand": stand}
    if detail:
        x["detail"] = str(detail)[:300]
    if link:
        x["link"] = link
    return x


def _veilig(id_, tekst, fn, *a):
    try:
        return fn(*a)
    except Exception as ex:
        return _rij(id_, tekst, "onbekend", f"kon niet nagaan: {type(ex).__name__}")


def _mb():
    from .. import meldbeleid
    return meldbeleid


def _nu():
    from .. import werkdb
    return int(werkdb.nu())


def _uur(ts):
    import time
    return time.strftime("%d/%m %H:%M", time.localtime(int(ts)))


def _passief_bron(id_):
    from .. import passief
    return next((b for b in passief.bronstand() if b["id"] == id_), {})


def _passief_aan():
    """Is er een passieve bron die de meldwachter nodig heeft (syslogregels met een bestaande SYSLOG_DIR, of de trap-ontvanger)?"""
    from .. import passief
    return (passief.syslog_aan() and os.path.isdir(passief.syslog_dir())) or passief.trap_aan()


# ---------------------------------------------------------------- z_meldwachter
def _meldwachter(ov):
    tekst = "Meldwachter draait"
    if not _mb().actief() and not _passief_aan():
        return _rij("z_meldwachter", tekst, "nvt", "niets te doen: V5_MB=0, geen syslogregels (SYSLOG_DIR) en geen trap-ontvanger")
    b = _passief_bron("meldwachter")
    d = b.get("data") or {}
    hart = d.get("hart") or b.get("ts")
    if d.get("schijf"):                       # besluit 59: database or disk is full / disk I/O error → terugvallen en let_op
        return _rij("z_meldwachter", tekst, "let_op", f"schrijffout in werk.db ({'schijf vol' if d['schijf'] == 'vol' else 'I/O-fout'}): "
                    "de meldwachter wacht tot 5 min tussen pogingen; maak plaats op de schijf")
    if not hart:
        return _rij("z_meldwachter", tekst, "let_op", "nog geen hartslag van aiverslag-meldwachter.service: de werker neemt over, "
                    "escalatie ±5 min (sudo systemctl status aiverslag-meldwachter)")
    oud = _nu() - int(hart)
    if b.get("status") == "uit":
        return _rij("z_meldwachter", tekst, "let_op", f"gestopt op {_uur(hart)}: de werker neemt over, escalatie ±5 min "
                    "(sudo systemctl start aiverslag-meldwachter)")
    if oud >= HART_OK_S:
        return _rij("z_meldwachter", tekst, "let_op", f"laatste hartslag {oud // 60} min geleden ({_uur(hart)}): de werker neemt over, "
                    "escalatie ±5 min")
    trap = (d.get("trap") or {}).get("soort")
    extra = "; slaapt (geen beleid, geen syslog, geen trap)" if d.get("slaapt") else ""
    return _rij("z_meldwachter", tekst, "ok", f"hartslag {oud} s geleden, versie {d.get('versie') or '?'}"
                + (f", trap-ontvanger via {'systemd-socket' if trap == 'systemd' else 'eigen poort'}" if trap else "") + extra)


# ---------------------------------------------------------------- z_kanaal
def _kanaal(ov):
    tekst = "Een kanaal bereikt je"
    mb = _mb()
    grens = _nu() - KANAAL_DAGEN * 86400
    k = {x["id"]: x for x in ov.get("kanalen") or []}
    werkend = [mb.KANAAL_NAAM[i] for i in VERSTUURKANALEN if (k.get(i) or {}).get("laatste_ok") and k[i]["laatste_ok"] >= grens]
    gekoppeld = [mb.KANAAL_NAAM[i] for i in ("app", "webpush") if (k.get(i) or {}).get("ingesteld")]
    if not werkend and not gekoppeld:
        ingesteld = [mb.KANAAL_NAAM[i] for i in VERSTUURKANALEN if (k.get(i) or {}).get("ingesteld")]
        return _rij("z_kanaal", tekst, "open", NOOIT_KANAAL + (f" Ingesteld maar nog nooit gelukt (of niet getest): {', '.join(ingesteld)}."
                                                          if ingesteld else ""))
    detail = ", ".join(werkend + [f"{n} gekoppeld" for n in gekoppeld])
    if mb.link() and E("NTFY_URL", "") and not mb.ntfy_knoppen() and str(E("V5_MB_NTFY_KNOPPEN", "auto") or "auto").lower() == "auto":
        return _rij("z_kanaal", tekst, "let_op", f"{detail}. ntfy krijgt geen knop '1 u stil': NTFY_URL is publiek zonder NTFY_TOKEN "
                    "(zet NTFY_TOKEN, of V5_MB_NTFY_KNOPPEN=aan als je onderwerp geheim genoeg is)")
    return _rij("z_kanaal", tekst, "ok", f"{detail} (geslaagd in {KANAAL_DAGEN} d)" if werkend else detail)


# ---------------------------------------------------------------- z_beleid
def _beleid(ov):
    tekst = "Een meldingsbeleid staat aan"
    from . import beheer
    mb = _mb()
    if not mb.actief():
        return _rij("z_beleid", tekst, "nvt", "de meldkern staat uit (V5_MB=0): de bestaande meldingen werken zoals vroeger")
    lijst = [b for b in beheer.beleid_lijst()["beleid"] if b.get("actief")]
    if not lijst:                             # nooit let_op: stil is een keuze (§13.1)
        return _rij("z_beleid", tekst, "open", "nog geen beleid aan: meldingen staan alleen in de GUI (🚦 Meldingsbeleid → Beleid)")
    waarsch = []
    for b in lijst:
        if not b.get("stap1_ingesteld"):
            waarsch.append(f"{b['naam']}: overname uit: stap 1 heeft geen ingesteld kanaal")
        try:
            w = mb.valideer_beleid(b["def"])[1]
        except ValueError:
            w = []
        waarsch += [f"{b['naam']}: {x}" for x in w if "gaat nergens heen" in x]
    namen = ", ".join(b["naam"] for b in lijst)
    if waarsch:
        return _rij("z_beleid", tekst, "let_op", "; ".join(waarsch))
    return _rij("z_beleid", tekst, "ok", namen)


# ---------------------------------------------------------------- z_link
def _link(ov):
    tekst = "Link en knoppen in meldingen"
    mb = _mb()
    if not mb.link():
        return _rij("z_link", tekst, "open", ZONDER_LINK)
    from .. import werkdb
    c = werkdb.verbind(schrijven=False)
    try:
        r = c.execute("SELECT MAX(gebruikt) FROM mb_code WHERE kanaal='ntfy' AND gebruikt IS NOT NULL").fetchone()
    finally:
        c.close()
    knop = "aan" if mb.ntfy_knoppen() else "uit"
    gebruikt = f"knop laatst gebruikt op {_uur(r[0])}" if r and r[0] else "knop nog nooit gebruikt"
    return _rij("z_link", tekst, "ok", f"link naar het verslag in elke melding; ntfy-knop '1 u stil' {knop}"
                + (f", {gebruikt}. {KNOP_TIP}" if knop == "aan" else ""))


# ---------------------------------------------------------------- z_smtp
def _smtp(ov):
    tekst = "E-mail"
    mb = _mb()
    s = mb.smtp()
    if not s["host"]:
        return _rij("z_smtp", tekst, "nvt", "geen e-mail (V5_SMTP_HOST leeg). " + ROUTES_KORT)
    if not s["aan"]:
        return _rij("z_smtp", tekst, "let_op", "V5_SMTP_HOST staat, maar er is geen ontvanger (V5_SMTP_AAN)")
    k = next((x for x in ov.get("kanalen") or [] if x["id"] == "email"), {})
    ok_ts, fout_ts = k.get("laatste_ok") or 0, k.get("laatste_fout") or 0
    if fout_ts > ok_ts:
        f = k.get("fout") or "fout"
        return _rij("z_smtp", tekst, "let_op", f"laatste poging mislukt ({f}, {_uur(fout_ts)}). " + _smtp_tip(f, s["host"]))
    if ok_ts:
        return _rij("z_smtp", tekst, "ok", f"laatste e-mail verstuurd op {_uur(ok_ts)} ({s['tls']}, poort {s['poort']})")
    return _rij("z_smtp", tekst, "open", "nog geen e-mail verstuurd: stuur een test op het tabblad Kanalen. " + ROUTES_KORT)


# ---------------------------------------------------------------- z_syslog
def _syslog(ov):
    tekst = "Syslogregels"
    from .. import passief
    if not passief.syslog_aan():
        return _rij("z_syslog", tekst, "nvt", "uit (V5_PAS_SYSLOG=0)")
    if not os.path.isdir(passief.syslog_dir()):
        return _rij("z_syslog", tekst, "nvt", "geen remote syslog op deze server (SYSLOG_DIR bestaat niet)")
    p = passief.passief()["syslog"]
    d = _passief_bron("syslog").get("data") or {}
    regels = p.get("regels") or []
    aan_ = sum(1 for r in regels if r.get("modus") == "aan")
    proef = sum(1 for r in regels if r.get("modus") == "proef")
    treffers = sum(int(r.get("treffers_24u") or 0) for r in regels)
    if p.get("status") is None:
        return _rij("z_syslog", tekst, "open", "nog geen syslogronde gelezen (draait de meldwachter?)")
    if p.get("status") == "recht" or (p.get("fout") or "").endswith("PermissionError"):
        return _rij("z_syslog", tekst, "let_op", p.get("tip") or passief.SYSLOG_TIP)
    traag = p.get("traag_regels") or {}
    if traag:
        return _rij("z_syslog", tekst, "let_op", f"te traag op een lange regel (overgeslagen, de regel blijft aan): {', '.join(sorted(traag))[:150]}")
    nieuwste = d.get("nieuwste")
    if nieuwste and _nu() - int(nieuwste) > SYSLOG_STIL_S:
        return _rij("z_syslog", tekst, "let_op", f"al >1 u niets ontvangen (laatste wijziging {_uur(nieuwste)}): stuurt rsyslog nog?")
    detail = f"{p.get('bestanden', 0)} bestanden, {aan_} regels aan, {treffers} treffers in 24 u"
    if proef:
        detail += f"; {proef} in proef (tellen, nooit melden)"
    if p.get("achter"):
        detail += "; loopt achter (veel regels)"
    return _rij("z_syslog", tekst, "ok", detail)


# ---------------------------------------------------------------- z_trap
def _trap(ov):
    tekst = "SNMP-traps ontvangen"
    from .. import passief
    if not passief.trap_aan():
        return _rij("z_trap", tekst, "nvt", TRAP_NVT)
    p = passief.passief()["trap"]
    if not passief.community_ingesteld():
        return _rij("z_trap", tekst, "let_op", passief.COMMUNITY_TIP)
    if (_passief_bron("trap").get("data") or {}).get("community") is False:   # de meldwachter draait nog met de oude instellingen
        return _rij("z_trap", tekst, "let_op", "V5_TRAP_COMMUNITY staat in het bestand, maar de meldwachter draait nog zonder: elke trap "
                    "blijft ongecontroleerd. " + passief.HERSTART_TIP)
    if not p.get("socket"):
        reden = "nog niet gestart door de meldwachter" if p.get("status") is None else "luistert niet: poort 162 bezet of de socket staat uit"
        return _rij("z_trap", tekst, "let_op", f"de ontvanger {reden} (python -m kern.passief trapproef). " + passief.STOP_TIP)
    poort = p.get("poort") or 162
    n24 = int(p.get("ontvangen_24u") or 0)
    if n24:
        return _rij("z_trap", tekst, "ok", f"{n24} traps in 24 u (poort {poort})")
    ooit = passief.traps(n=1).get("rijen") or []
    if ooit:
        return _rij("z_trap", tekst, "ok", f"geen trap in 24 u, de laatste op {_uur(ooit[0]['ts'])} (poort {poort})")
    return _rij("z_trap", tekst, "open", f"luistert op poort {poort}; nog geen trap ontvangen")


# ---------------------------------------------------------------- z_tz
def _tz(ov):
    return _rij("z_tz", "Tijdzone van de schema's", "let_op", f"V5_MB_TZ is geen geldige tijdzone: {_mb().tz_naam()} wordt gebruikt")


# ---------------------------------------------------------------- z_trap_doel (handmatig, besluit 58)
def trap_doel():
    """(adres, hostnaam) waarop je toestellen deze server bereiken: het bronadres naar de firewall (UDP-socket connect op de host van
    OPN_URL, poort 162 + getsockname; er gaat geen pakket weg), anders het eerste adres van `hostname -I`. Nooit hard gecodeerd."""
    naam = socket.gethostname()
    host = None
    try:
        host = urlsplit(str(E("OPN_URL", "") or "")).hostname
    except ValueError:
        pass
    if host:
        try:
            fam, _, _, _, doel = socket.getaddrinfo(host, 162, type=socket.SOCK_DGRAM)[0]
            s = socket.socket(fam, socket.SOCK_DGRAM)
            try:
                s.connect(doel)
                adres = s.getsockname()[0]
            finally:
                s.close()
            if adres and adres not in ("0.0.0.0", "::"):
                return adres, naam
        except OSError:
            pass
    try:
        r = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3)
        eerste = (r.stdout.split() or [None])[0]
        if eerste:
            return eerste, naam
    except (OSError, subprocess.SubprocessError):
        pass
    return None, naam


def trap_doel_rij():
    """(tekst, nvt-detail of None) voor het handmatige punt z_trap_doel; zonder V5_TRAP telt het niet mee (nvt)."""
    from .. import passief
    adres, naam = trap_doel()
    tekst = TRAP_DOEL.format(adres=adres or "deze server", naam=naam)
    return tekst, (None if passief.trap_aan() else TRAP_NVT)


# ---------------------------------------------------------------- alles
def stappen():
    """De rijen van fase Z, elk los van de andere."""
    try:
        ov = _mb().overzicht()
    except Exception:
        ov = None                             # z_kanaal en z_smtp worden dan 'onbekend' (geen vals "nog geen kanaal")
    uit = [_veilig("z_meldwachter", "Meldwachter draait", _meldwachter, ov), _veilig("z_kanaal", "Een kanaal bereikt je", _kanaal, ov),
           _veilig("z_beleid", "Een meldingsbeleid staat aan", _beleid, ov), _veilig("z_link", "Link en knoppen in meldingen", _link, ov),
           _veilig("z_smtp", "E-mail", _smtp, ov), _veilig("z_syslog", "Syslogregels", _syslog, ov),
           _veilig("z_trap", "SNMP-traps ontvangen", _trap, ov)]
    try:
        tz_ok = _mb().tz_geldig()
    except Exception:
        tz_ok = True
    if not tz_ok:
        uit.append(_tz(ov))
    return uit


# Zodra deze submodule geladen is, wijst het attribuut 'stappen' van het pakket kern.meldbeleid naar de module in plaats van naar de
# functie stappen() uit __init__ (zoals bij smtp). Daarom is de module zelf aanroepbaar: meldbeleid.stappen() geeft altijd de rijen.
class _Aanroepbaar(types.ModuleType):
    def __call__(self):
        return stappen()


sys.modules[__name__].__class__ = _Aanroepbaar
