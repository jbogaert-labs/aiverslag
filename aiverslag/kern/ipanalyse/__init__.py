# kern/ipanalyse — ext57: 🔎 IP-analyse. Aanmeldingen en verbindingen per IP: wie meldde zich wanneer aan op welke machine, en welke
# verbindingen liepen er, te sorteren, te filteren (ook per intern IP) en als CSV te downloaden.
#   regels.py    puur: tijdstempels, IP-adressen, de logregelparsers en het beleid voor gebruikersnamen
#   verzamel.py  de werkertaak 'aanmeldingen': elke bron met een cursor lezen, tellen per uur in werk.db (aanm, aanm_bron)
#   zoek.py      de zoekmotor: filters, groeperingen, sorteren, paging, verrijking, de meta van het scherm
#   uitvoer.py   de CSV (streaming, formule-injectie onschadelijk)
# Verbindingen komen uit inzicht.db (fw_log, contact, paar, in_bron) en worden alleen gelezen. Naar toestellen wordt nooit geschreven.
# Instellen: V5_AANM=1 (hoofdschakelaar), de rest in het register (groep 'ipanalyse').
import sys

from .. import E, EI, aan

VERSIE = "57.0"

# De bronnen van de aanmeldingen, in de standaardvolgorde (ontwerp §4.4).
BRONNEN = ("opnsense", "openvpn", "portaal", "wireguard", "server", "proxmox", "syslog", "inspecteur", "app")
BRON_NAAM = {"opnsense": "Firewall (OPNsense)", "openvpn": "OpenVPN", "portaal": "Gastportaal", "wireguard": "WireGuard",
             "server": "Deze server", "proxmox": "Proxmox", "syslog": "Remote syslog", "inspecteur": "Inspecteur", "app": "App koppelen"}
# Vaste tips per bron bij status 'recht' (nooit tekst uit een antwoord of een logregel).
BRON_TIP = {
    "opnsense": "Geef de API-gebruiker van het verslag in OPNsense het recht 'Diagnostics: Logs: System' (26.7; op 26.1 kan alleen een "
                "beheerder het auditlog lezen).",
    "openvpn": "Geef de API-gebruiker het recht 'Status: System logs: OpenVPN'.",
    "portaal": "Geef de API-gebruiker het recht 'Status: System logs: Captive portal' (terugval: 'Services: Captive Portal').",
    "wireguard": "Geef de API-gebruiker het recht 'VPN: WireGuard: Status'.",
    "proxmox": "Geef het Proxmox-token het recht Sys.Syslog op /nodes (de rol PVEAuditor heeft het niet).",
    # server en syslog: een eigen drop-in, want elke installer schrijft aiverslag-werker.service zelf opnieuw (HULP werker); een lijst als
    # SupplementaryGroups= in een drop-in vult de unit aan in plaats van ze te vervangen
    "syslog": "De werker moet SYSLOG_DIR kunnen lezen: geef aiverslag-werker.service de groep adm met een eigen drop-in: sudo systemctl "
              "edit aiverslag-werker.service, dan onder [Service] de regel SupplementaryGroups=adm. Een installer raakt die drop-in niet aan.",
    "server": "Geef aiverslag-werker.service de groep adm (of systemd-journal) met een eigen drop-in, zodat de werker het sshd-log van deze "
              "server kan lezen: sudo systemctl edit aiverslag-werker.service, dan onder [Service] de regel SupplementaryGroups=adm. Een "
              "installer raakt die drop-in niet aan.",
    "inspecteur": "",
    "app": "",
}
# Korte vorm van dezelfde tips voor de rij x_aanm van het Stappenplan (300 tekens): alleen als de volledige tips daar niet passen.
# Het paneel #ipanalyse toont altijd de volledige tekst.
BRON_TIP_KORT = {
    "opnsense": "OPNsense: recht 'Diagnostics: Logs: System' voor de API-gebruiker.",
    "openvpn": "OpenVPN: recht 'Status: System logs: OpenVPN'.",
    "portaal": "Gastportaal: recht 'Status: System logs: Captive portal'.",
    "wireguard": "WireGuard: recht 'VPN: WireGuard: Status'.",
    "proxmox": "Proxmox-token: recht Sys.Syslog op /nodes.",
    "syslog": "Remote syslog: sudo systemctl edit aiverslag-werker.service, onder [Service] SupplementaryGroups=adm.",
    "server": "Deze server: sudo systemctl edit aiverslag-werker.service, onder [Service] SupplementaryGroups=adm.",
}
# Bronnen waarvan een geslaagde aanmelding een echt account is (namen voor de export en voor 'gekend', besluiten §17.B).
GEAUTHENTICEERD = frozenset(("opnsense", "openvpn", "proxmox", "inspecteur", "server"))


def log(*a):
    print("kern.ipanalyse:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen (ontwerp §11, besluiten §17.E4)
def actief():
    return aan("V5_AANM", True)


def interval_min():
    return max(5, min(60, EI("V5_AANM_INTERVAL_MIN", 10)))


def interval_s():
    return interval_min() * 60


def bewaar_d():
    return max(7, min(400, EI("V5_AANM_BEWAAR_D", 90)))


def terug_d():
    return max(0, min(30, EI("V5_AANM_TERUG_D", 7)))


def bronnen_aan():
    """De ingeschakelde bronnen (V5_AANM_BRONNEN, leeg = alle); onbekende namen worden genegeerd."""
    w = E("V5_AANM_BRONNEN", "") or ""
    if not w.strip():
        return BRONNEN
    gekozen = {x.strip().lower() for x in w.split(",") if x.strip()}
    return tuple(b for b in BRONNEN if b in gekozen)


def syslog_mb():
    return max(1, min(500, EI("V5_AANM_SYSLOG_MB", 50)))


def max_regels():
    return max(1000, min(2000000, EI("V5_AANM_MAX_REGELS", 200000)))


def tijd_s():
    return max(2, min(60, EI("V5_ANALYSE_TIJD_S", 10)))


def csv_max():
    return max(1000, min(1000000, EI("V5_ANALYSE_CSV_MAX", 100000)))


def instellingen():
    return {"aan": actief(), "interval_min": interval_min(), "bewaar_d": bewaar_d(), "terug_d": terug_d(), "bronnen": list(bronnen_aan()),
            "syslog_mb": syslog_mb(), "max_regels": max_regels(), "tijd_s": tijd_s(), "csv_max": csv_max()}


# Vaste notities voor het scherm en de meta (ontwerp §10, besluiten §17.A5/A6/A8/A10): per bron, alleen als die bron aan staat.
NOTITIES = {
    "proxmox": "PBS: alleen mislukte aanmeldingen zichtbaar (Proxmox Backup Server schrijft geslaagde aanmeldingen niet in het syslog).",
    "wireguard": "WireGuard: actief in dit uur (geen aantal aanmeldingen): één rij per uur, peer en adres zolang er handshakes zijn.",
    "syslog": "Remote syslog is niet geauthenticeerd: elk toestel dat de ontvanger bereikt, kan regels sturen. Beperk de ontvanger tot "
              "je eigen toestellen.",
    "inspecteur": "De aanmeldingen van de eigen inspecteur (dienst 'inspecteur') zijn standaard verborgen; kies de dienst in de filter "
                  "om ze te zien.",
}
GEBRUIKERS_ENV = ("WEB_USER", "OPN_API_USER", "MALTRAIL_USER")
PLAATSHOUDERS = frozenset(("", "(meer namen)"))


def notities():
    """De notities voor de ingeschakelde bronnen, in de volgorde van BRONNEN: [{bron, tekst}]."""
    aan_ = set(bronnen_aan()) if actief() else set()
    return [{"bron": b, "tekst": NOTITIES[b]} for b in BRONNEN if b in NOTITIES and b in aan_]


# ---------------------------------------------------------------- de werker
def werk_handlers():
    from . import verzamel
    return {"aanmeldingen": verzamel.taak}


def werk_plan(nu_ts):
    """Eén taak 'aanmeldingen' per blok van V5_AANM_INTERVAL_MIN (eenmalig per sleutel), met vervalt = nu + 2 × interval (§17.A21)."""
    if not actief():
        return []
    import inspect
    from .. import wachtrij
    k = {"sleutel": f"aanmeldingen:{int(nu_ts) // interval_s()}", "prio": 7, "bron": "timer", "max_s": 240, "eenmalig": True,
         "max_pogingen": 1}
    if "vervalt" in inspect.signature(wachtrij.voeg_toe).parameters:
        k["vervalt"] = int(nu_ts) + 2 * interval_s()
    r = wachtrij.voeg_toe("aanmeldingen", {}, **k)
    return ["aanmeldingen"] if r["nieuw"] else []


def opruimen(nu_ts):
    """De rijen van aanm ruimt werkdb.BEWAAR op (V5_AANM_BEWAAR_D); aanm_bron blijft. Hier alleen de standen van bronnen die niet meer
    bestaan. Werpt nooit."""
    from .. import werkdb
    try:
        c = werkdb.verbind()
        try:
            with werkdb.transactie(c):
                n = c.execute(f"DELETE FROM aanm_bron WHERE id NOT IN ({','.join('?' * len(BRONNEN))})", BRONNEN).rowcount
            return {"bronnen_weg": n} if n else {}
        finally:
            c.close()
    except Exception as ex:
        return {"fout": type(ex).__name__}


# ---------------------------------------------------------------- stand en namen (voor zoek, stappen, export)
def _verbind(c):
    if c is not None:
        return c, False
    from .. import werkdb
    return werkdb.verbind(), True


def bronstand(c=None):
    """De stand per bron in de volgorde van BRONNEN: [{id, naam, status, ts, laatst_ok, fout, tip, data}]. status = die van aanm_bron
    (ok, fout, recht, nvt, uit), 'uit' als de bron in V5_AANM_BRONNEN uitstaat, None als ze nog niet gelezen werd. data = dict."""
    from ..werkdb import uit_js
    c, eigen = _verbind(c)
    try:
        rijen = {r["id"]: dict(r) for r in c.execute("SELECT id, ts, laatst_ok, status, fout, tip, data FROM aanm_bron")}
    finally:
        if eigen:
            c.close()
    aan_ = set(bronnen_aan()) if actief() else set()
    uit = []
    for b in BRONNEN:
        r = rijen.get(b) or {}
        status = r.get("status") if b in aan_ else "uit"
        uit.append({"id": b, "naam": BRON_NAAM[b], "status": status, "ts": r.get("ts"), "laatst_ok": r.get("laatst_ok"),
                    "fout": r.get("fout"), "tip": r.get("tip") or (BRON_TIP.get(b) or None if status == "recht" else None),
                    "data": uit_js(r.get("data"), {}) or {}})
    return uit


def _merkteken(n):
    from .regels import is_merkteken
    return is_merkteken(n)


def gekende_namen(c):
    """De namen die bij een mislukte aanmelding zichtbaar blijven (§17.B1), in kleine letters: env-gebruikers (WEB_USER, OPN_API_USER,
    MALTRAIL_USER), de ok-namen van de geauthenticeerde bronnen binnen de bewaartermijn, en de gangbare brute-forcenamen."""
    from .regels import GANGBAAR
    uit = set(GANGBAAR)
    for k in GEBRUIKERS_ENV:
        for x in str(E(k, "") or "").split(","):
            if x.strip():
                uit.add(x.strip().lower())
    try:
        q = (f"SELECT DISTINCT gebruiker FROM aanm WHERE resultaat='ok' AND bron IN ({','.join('?' * len(GEAUTHENTICEERD))}) "
             "AND gebruiker != '' LIMIT 5000")
        for (n,) in c.execute(q, sorted(GEAUTHENTICEERD)):
            if n and n not in PLAATSHOUDERS and not _merkteken(n):
                uit.add(str(n).lower())
                if "@" in n:
                    uit.add(str(n).split("@", 1)[0].lower())
    except Exception:
        pass
    return frozenset(uit)


def namen_voor_export(c):
    """§17.B3: de ok-namen uit GEAUTHENTICEERD (opnsense, openvpn, proxmox, inspecteur, server), hoogstens 200, ≥ 3 tekens, zonder
    merktekens en plaatshouders, de meest gebruikte eerst. (De stoplijst GEBRUIKER_ALGEMEEN past kern/export/bouw.py toe.)"""
    q = (f"SELECT gebruiker, SUM(n) AS s FROM aanm WHERE resultaat='ok' AND bron IN ({','.join('?' * len(GEAUTHENTICEERD))}) "
         "GROUP BY gebruiker ORDER BY s DESC, gebruiker LIMIT 1000")
    uit = []
    try:
        for r in c.execute(q, sorted(GEAUTHENTICEERD)):
            n = r[0]
            if not n or n in PLAATSHOUDERS or len(n) < 3 or _merkteken(n) or n.startswith("("):
                continue
            uit.append(n)
            if len(uit) >= 200:
                break
    except Exception:
        return []
    return uit


# ---------------------------------------------------------------- Stappenplan fase X (ontwerp §11)
def _rij_sp(id_, tekst, stand, detail=None, link="#ipanalyse"):
    x = {"id": id_, "tekst": tekst, "stand": stand}
    if detail:
        x["detail"] = str(detail)[:300]
    if link:
        x["link"] = link
    return x


def _veilig(id_, tekst, fn):
    try:
        return fn()
    except Exception as ex:
        return _rij_sp(id_, tekst, "onbekend", f"kon niet nagaan: {type(ex).__name__}")


_STATUS_TEKST = {"ok": "ok", "fout": "fout", "recht": "geen recht", "nvt": "niet ingesteld", "uit": "uit", None: "nog niet gelezen"}


def _scherm():
    """x_scherm: de routes van ext57 zijn geregistreerd (in de webdienst: de vlag op app.state), anders staan module en haakregel klaar."""
    import os
    tekst = "Scherm 🔎 IP-analyse"
    appmod = sys.modules.get("app")
    app_ = getattr(appmod, "app", None) if appmod is not None else None
    if app_ is not None and getattr(app_, "state", None) is not None:
        if getattr(app_.state, "aiv_ext57_ipanalyse", False):
            return _rij_sp("x_scherm", tekst, "ok", "routes /api/inzicht/ipanalyse* geregistreerd")
        return _rij_sp("x_scherm", tekst, "let_op", "de webdienst laadde ext57_ipanalyse niet (app.py)")
    from .. import BASE
    try:
        with open(os.path.join(BASE, "app.py"), encoding="utf-8") as f:
            haak = "import ext57_ipanalyse; ext57_ipanalyse.routes(app, guard)" in f.read()
    except OSError:
        haak = False
    if haak and os.path.exists(os.path.join(BASE, "ext57_ipanalyse.py")):
        return _rij_sp("x_scherm", tekst, "ok", "ext57_ipanalyse.py en de haakregel in app.py staan klaar")
    return _rij_sp("x_scherm", tekst, "let_op", "ext57_ipanalyse.py of de haakregel in app.py ontbreekt")


def _aanm():
    from .. import werkdb
    from .verzamel import TZ_TIP, NTP_TIP
    tekst = "Aanmeldingen verzameld"
    if not actief():
        return _rij_sp("x_aanm", tekst, "nvt", "uit (V5_AANM=0)")
    c = werkdb.verbind()
    try:
        stand = bronstand(c)
        rijen = c.execute("SELECT COUNT(*) FROM aanm").fetchone()[0]
    finally:
        c.close()
    nu = werkdb.nu()
    actief_ = [b for b in stand if b["status"] != "uit"]
    if not actief_:
        return _rij_sp("x_aanm", tekst, "let_op", "alle bronnen staan uit (V5_AANM_BRONNEN)")
    delen, probleem, tips, slecht, kort = [], [], [], False, {}
    for b in actief_:
        d = b["data"] or {}
        s = _STATUS_TEKST.get(b["status"], str(b["status"]))
        if b["id"] == "syslog" and b["status"] == "ok":
            s = f"{len([k for k, v in (d.get('keuze') or {}).items() if v == 'telt'])} toestellen"
        delen.append(f"{BRON_NAAM[b['id']].split(' (')[0].lower()}: {s}")
        if b["status"] in ("recht", "fout"):
            slecht = True
            probleem.append(delen[-1])
            if b.get("tip"):                         # de bewaarde tip van aanm_bron wint; bronstand valt bij 'recht' terug op BRON_TIP
                tips.append(b["tip"])
                if b["tip"] == BRON_TIP.get(b["id"]) and BRON_TIP_KORT.get(b["id"]):
                    kort[b["tip"]] = BRON_TIP_KORT[b["id"]]
        if b["id"] == "opnsense" and d.get("klok"):
            slecht = True
            tips.append(TZ_TIP)
        if b["id"] == "syslog" and b["status"] == "ok" and d.get("klok"):
            tips.append(NTP_TIP)                     # een toestel met een verkeerde klok: tip, geen let_op (ontwerp §11)
    if all(b["status"] is None for b in actief_):
        return _rij_sp("x_aanm", tekst, "open", f"nog niet verzameld; de eerste ronde loopt binnen {interval_min()} min na de installatie")
    recent = [b for b in actief_ if b["laatst_ok"] and b["laatst_ok"] >= nu - 2 * interval_s()]
    if not recent and any(b["status"] not in ("nvt", None) for b in actief_):
        slecht = True
        tips.insert(0, f"geen enkele bron werd de laatste {2 * interval_min()} min gelezen")
    if not slecht:
        detail = f"{rijen} groepen; " + ", ".join(delen) + ((" — " + " ".join(dict.fromkeys(tips))) if tips else "")
        return _rij_sp("x_aanm", tekst, "ok", detail)
    # let_op: het detail stopt na 300 tekens, dus eerst de tips, dan alleen de bronnen met recht/fout en een telling van de rest;
    # past dat niet, dan de korte vorm van de vaste tips (BRON_TIP_KORT), zodat elke tip en de namen van de bronnen zichtbaar blijven
    rest = len(actief_) - len(probleem)
    staart = f"{rijen} groepen; " + ", ".join(probleem + ([f"{rest} andere bron{'nen' if rest != 1 else ''} zonder fout"] if rest else []))
    detail = (" ".join(dict.fromkeys(tips)) + " — " if tips else "") + staart
    if len(detail) > 300 and kort:
        detail = " ".join(dict.fromkeys(kort.get(x, x) for x in tips)) + " — " + staart
    return _rij_sp("x_aanm", tekst, "let_op", detail)


def _verbindingen():
    import sqlite3
    tekst = "Verbindingen in de databank"
    from v2 import kern as k2
    from .. import werkdb
    t = werkdb.nu()
    try:
        c = sqlite3.connect(f"file:{k2.DB}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return _rij_sp("x_verbindingen", tekst, "open", "inzicht.db bestaat nog niet")
    try:
        try:
            n = c.execute("SELECT COUNT(*) FROM fw_log WHERE uur >= ?", (t - 86400,)).fetchone()[0]
            pas = c.execute("SELECT COUNT(*) FROM fw_log WHERE uur >= ? AND actie='pass'", (t - 86400,)).fetchone()[0]
        except sqlite3.Error:
            n = pas = 0
    finally:
        c.close()
    if not n:
        if E("OPN_URL"):
            return _rij_sp("x_verbindingen", tekst, "let_op", "het firewall-log (fw_log) is de laatste 24 u leeg terwijl OPNsense ingesteld is")
        return _rij_sp("x_verbindingen", tekst, "nvt", "geen OPNsense ingesteld (OPN_URL)")
    soort = "toegelaten en geblokkeerd" if pas else "alleen geblokkeerd verkeer"
    return _rij_sp("x_verbindingen", tekst, "ok", f"firewall-log 14 d ({soort})")


def stappen():
    """De rijen van fase X in het Stappenplan, elk los van de andere."""
    return [_veilig("x_scherm", "Scherm 🔎 IP-analyse", _scherm), _veilig("x_aanm", "Aanmeldingen verzameld", _aanm),
            _veilig("x_verbindingen", "Verbindingen in de databank", _verbindingen)]
