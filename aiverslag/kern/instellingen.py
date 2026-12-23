# kern/instellingen.py — ext47: alle instellingen van /etc/aiverslag.env in één overzicht, met controle. ALLEEN LEZEN.
#  - het register (kern/instellingen_lijst.py): type, standaard, groep, uitleg per instelling; hoe de code ze leest staat in
#    kern/instellingen_code.py (gemaakt door de scanner: verplicht, "leeg = fout bij het opstarten", alleen 1 = aan, …)
#  - per instelling de waarde die geldt en waar ze vandaan komt: het env-bestand, de omgeving van de dienst, een bijsturing (ext42)
#    of de standaard van de code; en of het bestand gewijzigd is sinds de webdienst startte (dan: herstart aiverslag-web)
#  - controle: ongeldige getallen (en welke de analyse of de webdienst doen falen bij het opstarten), schakelaars die alleen 1 kennen,
#    keuzes, URL's, reguliere expressies, onbekende sleutels (tikfout? → "bedoel je …"), dubbele sleutels, regels die systemd negeert
#    en waarden die bash (de installers) anders leest dan systemd
#  - GEHEIMEN: een geheime waarde verlaat dit proces nooit (alleen "ingesteld"); ook een niet-geheime waarde wordt gemaskeerd als er
#    een geheim in staat (userinfo in een URL — tot de LAATSTE @ —, sleutels in de query of het pad, tokens die de exportscanner
#    herkent, of de waarde van een geheime instelling). Een melding citeert nooit meer dan wat getoond mag worden. Van een onbekende
#    sleutel nooit de waarde (en ook de naam niet als die op een geplakte waarde lijkt).
#  - GEVOELIG (geen geheim, wel wat de export ook maskeert of wat een aanvaller helpt): gebruikersnamen, de Omada-id's en de
#    uitzonderingslijsten van de detecties ("blinde vlekken") — alleen "ingesteld" en het aantal waarden.
# Waarom niet bewerken in de interface: een weblogin is niet verplicht — wie de pagina zonder login bereikt, zou dan
# OPN_URL of OLLAMA naar zijn eigen server kunnen zetten en zo de API-sleutels en gegevens wegleiden. Wijzigen blijft dus
# `sudo nano /etc/aiverslag.env` (root), daarna `python -m kern.instellingen --controle` en een herstart van de webdienst.
#   python -m kern.instellingen --controle [--env PAD] [--json]   → bevindingen; exit 1 bij een fout
#   python -m kern.instellingen --lijst                          → het register als markdown (docs/instellingen.md)
#   python -m kern.instellingen --lijst --taal en                → hetzelfde in het Engels (docs/settings.md)
import os, re, sys, json, math, time, difflib

VERSIE = "67.0"
SCHAKEL_JA = ("1", "ja", "aan", "true", "yes", "on")
SCHAKEL_NEE = ("0", "nee", "uit", "false", "no", "off")
BASH_SPECIAAL = re.compile(r"[\s|&;<>()$`\\\"']")       # breekt of verandert een onbeschermde waarde als bash het bestand inleest
DIENST = {"aan": False}                                  # True in de webdienst (ext47): dan betekent "gewijzigd" = herstart nodig
# geen geheim, maar ook niet voor iedereen die de pagina bereikt (een weblogin is niet verplicht): gebruikersnamen, wat de export als
# identificerend maskeert (kern/export/bouw.py MASKEER) en de uitzonderingen van de detecties — alleen "ingesteld" + het aantal waarden
GEVOELIG = {"OPN_API_USER", "CFG_USERS", "MALTRAIL_USER", "WEB_USER", "V5_SWITCH_USER", "V5_OMADA_CLIENT_ID", "V5_OMADA_SCHRIJF_CLIENT_ID",
            "V5_SNMP_GEBRUIKER", "V5_OMADA_ID", "V5_OMADA_SITE", "INTERNAL_IGNORE", "INV_SKIP", "DGA_BENIGN", "BEACON_SKIP", "P2P_DEVS", "ZX_UP_OK",
            "V5_SMTP_AAN", "V5_SMTP_VAN", "V5_SMTP_GEBRUIKER", "V5_TRAP_VAN"}
# een URL-optie waarvan het pad een toegangscode kan bevatten (bv. ET Pro: https://rules.emergingthreatspro.com/<code>/…): alleen schema + host
URL_KORT = ("V4_URL_",)
INT_RE = re.compile(r"\s*[+-]?\d+(?:_\d+)*\s*")         # wat int() aanvaardt (geen 20.0 of 2e4)
NAAM_RE = re.compile(r"[A-Z][A-Z0-9_]{1,63}")             # zo ziet een instelling eruit; anders kan het een geplakte waarde zijn
_START_TS = time.time()


def _start_omgeving():
    """De omgeving zoals dit proces ze bij het opstarten kreeg (systemd), zonder de drempels die een bijsturing (ext42) er intussen
    in zette: voor die sleutels de oorspronkelijke waarde (of afwezig)."""
    o = dict(os.environ)
    try:
        import kern as _k
        bij = getattr(_k, "_BIJ", None) or {}
        for k in list(bij.get("keys") or ()):
            v = (bij.get("orig") or {}).get(k)
            if v is not None:                            # de waarde van vóór de bijsturing
                o[k] = v
            else:                                        # None = de sleutel bestond niet vóór de bijsturing
                o.pop(k, None)
    except Exception:
        pass
    return o


_START = _start_omgeving()


def env_pad():
    return os.environ.get("AIV_ENV") or "/etc/aiverslag.env"


# ---------------------------------------------------------------- het env-bestand
def lees_bestand(pad=None):
    """Het env-bestand regel per regel, zoals systemd (EnvironmentFile) het leest: KEY=waarde, optioneel 'export ', waarde eventueel
    tussen gelijke aanhalingstekens; # en ; = commentaar. Geeft {leesbaar, fout, pad, mtime, regels: [{nr, naam, ruw, waarde,
    aanhaling}], ongeldig: [nr], sleutels: {naam: laatste waarde}, dubbel: {naam: aantal}}. De ruwe regel van een ongeldige regel
    wordt NIET bewaard (er kan een geheim in staan)."""
    pad = pad or env_pad()
    uit = {"pad": pad, "leesbaar": False, "fout": None, "mtime": None, "regels": [], "ongeldig": [], "sleutels": {}, "dubbel": {}}
    try:
        st = os.stat(pad)
        with open(pad, encoding="utf-8", errors="replace") as f:
            tekst = f.read(2 * 1024 * 1024)
        uit["leesbaar"], uit["mtime"] = True, int(st.st_mtime)
    except FileNotFoundError:
        uit["fout"] = "bestaat niet"
        return uit
    except PermissionError:
        uit["fout"] = "geen leesrecht (ext40 zet root:aiverslag 0640)"
        return uit
    except OSError as ex:
        uit["fout"] = type(ex).__name__
        return uit
    for nr, regel in enumerate(tekst.split("\n"), 1):
        r = regel.strip()
        if not r or r.startswith(("#", ";")):
            continue
        m = re.match(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", r)
        if not m:
            uit["ongeldig"].append(nr)
            continue
        naam, ruw = m.group(1), m.group(2).strip()
        aanh = ruw[0] if len(ruw) >= 2 and ruw[0] == ruw[-1] and ruw[0] in "\"'" else ""
        waarde = ruw[1:-1] if aanh else ruw
        uit["regels"].append({"nr": nr, "naam": naam, "ruw": ruw, "waarde": waarde, "aanhaling": aanh})
        if naam in uit["sleutels"]:
            uit["dubbel"][naam] = uit["dubbel"].get(naam, 1) + 1
        uit["sleutels"][naam] = waarde
    return uit


# ---------------------------------------------------------------- register
def register():
    from . import instellingen_lijst as L
    try:
        from . import instellingen_code as C
        lezing = C.LEZING
    except Exception:
        lezing = {}
    return L, lezing


def _patroon(L, naam):
    for o in L.OPTIES:
        if o.naam.endswith("*") and naam.startswith(o.naam[:-1]) and len(naam) > len(o.naam) - 1:
            return o
    return None


def _bijsturing():
    """(versie, {naam: waarde}) van de actieve bijsturing (ext42), of (None, {})."""
    try:
        from . import bijsturing
        a = bijsturing.actief() or {}
        return a.get("versie"), {k: str(v) for k, v in (a.get("drempels") or {}).items()}
    except Exception:
        return None, {}


def _bijsturing_bereik():
    try:
        from . import bijsturing
        return {k: [v[1], v[2]] for k, v in bijsturing.DREMPELS.items()}
    except Exception:
        return {}


# ---------------------------------------------------------------- geheimen
def _geheim_naam(o, naam=None):
    """Geheim volgens het register, of een tekst-achtige instelling met een geheim-achtige naam (ook een lid van een familie,
    bv. V4_URL_<NAAM>TOKEN). Zonder de exportscanner: alles wat op een geheim lijkt, telt als geheim."""
    if o.geheim:
        return True
    namen = {o.naam, naam or o.naam}
    try:
        from .export.geheimen import GEHEIM_SLEUTEL, NIET_GEHEIM
    except Exception:
        GEHEIM_SLEUTEL, NIET_GEHEIM = re.compile(r"(KEY|SECRET|PASS|PASSWORD|WACHTWOORD|TOKEN|HASH|PRIVATE|PSK|CREDENTIAL|AUTH|COMMUNITY)", re.I), set()
    return o.type in ("tekst", "url", "lijst", "pad", "regex") and any(GEHEIM_SLEUTEL.search(n) and n not in NIET_GEHEIM for n in namen)


def geheime_waarden_echt(env=None, envbestand=None):
    """geheime_waarden() van de exportscanner ({waarde: naam}), zonder wat volgens het register geen geheim is: een PAD naar een
    sleutelbestand (PUSH_KEYFILE) of een getal met KEY/TOKEN/AUTH in de naam. Een pad deelt stukken met elk ander pad (/opt/aiverslag…):
    als 'geheim' zou het gewone waarden maskeren en de rooktest laten falen (ext47)."""
    from .export.geheimen import geheime_waarden
    L, _ = register()
    soort = {o.naam: o for o in L.OPTIES}
    uit = {}
    for w, k in geheime_waarden(env=env, envbestand=envbestand).items():
        naam = str(k).split(" ", 1)[0]
        o = soort.get(naam) or _patroon(L, naam)
        if o is not None and not o.geheim and o.type in ("pad", "getal", "kommagetal", "aan", "keuze") and not str(k).endswith("(inlog)"):
            continue
        uit[w] = k
    return uit


def _geheime_waarden(bestand):
    """Alle geheime waarden (uit de omgeving én het bestand) die nooit in een getoonde waarde mogen staan."""
    L, _ = register()
    w = set()
    alles = dict(_START)
    alles.update(bestand.get("sleutels") or {})
    try:
        w |= {x for x in geheime_waarden_echt(env=alles, envbestand="/nonexistent") if x}
    except Exception:
        pass
    for o in L.OPTIES:                                     # ook wat het register geheim noemt maar geen geheim-achtige naam heeft
        if not o.geheim:
            continue
        for k, v in alles.items():
            if v and len(v) >= 6 and (k == o.naam or (o.naam.endswith("*") and k.startswith(o.naam[:-1]))):
                w.add(v)
    return w


_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://[^\s,;\"'<>]+")
_QUERY_GEHEIM = re.compile(r"(?i)([?&;#][^=&#\s]*(?:key|token|auth|secret|code|pass|pwd|sig|session|sid|access|cred)[^=&#\s]*=)[^&#\s,;]+")
_TOKEN = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
GEMASKEERD = "«bevat een geheime waarde»"


def _codeachtig(seg):
    """Een padsegment of los stuk tekst dat op een toegangscode lijkt: lang, zonder woordtekens als - of ., met cijfers én letters (of
    lange hex)."""
    if len(seg) < 12 or not re.fullmatch(r"[A-Za-z0-9_]+", seg):
        return False
    cijfers, letters = sum(c.isdigit() for c in seg), sum(c.isalpha() for c in seg)
    return (cijfers >= 3 and letters >= 1) or (len(seg) >= 16 and re.fullmatch(r"[0-9a-fA-F]+", seg) is not None)


def _url_veilig(u, kort=False):
    """Eén URL zonder userinfo (alles tot de LAATSTE @ na ://), zonder geheime queryparameters en zonder codeachtige padsegmenten; kort =
    alleen schema + host."""
    schema, _, rest = u.partition("://")
    if "@" in rest:                                       # urllib neemt de laatste @: een @ in het wachtwoord verstopt de rest niet
        rest = "***@" + rest.rsplit("@", 1)[1]
    host, sep, pad = rest.partition("/")
    if kort:
        return f"{schema}://{host}/…" if (sep and pad) else f"{schema}://{host}"
    pad = _QUERY_GEHEIM.sub(lambda m: m.group(1) + "***", pad)
    stukken = re.split(r"([/?&=#])", pad)
    pad = "".join("***" if _codeachtig(x) else x for x in stukken)
    return f"{schema}://{host}{sep}{pad}"


def toonbaar(waarde, geheimen, naam=""):
    """Een niet-geheime waarde zoals ze getoond mag worden: URL's zonder inlog, sleutels en codes; zonder de waarde van een geheime
    instelling of iets wat de exportscanner als geheim herkent (anders «bevat een geheime waarde»); max. 400 tekens."""
    if waarde is None:
        return None
    w = str(waarde)
    kort = bool(naam) and naam.startswith(URL_KORT)
    w = _URL.sub(lambda m: _url_veilig(m.group(0), kort), w)
    try:
        from .export.geheimen import zonder_inlog, PATRONEN
        w = zonder_inlog(w)                               # gebruiker:wachtwoord@host zonder schema (bv. in een lijst)
        if any(p.search(w) for _, p in PATRONEN):
            return GEMASKEERD
    except Exception:
        w = re.sub(r"[^\s,;/@:]+:[^\s,;@]+@", "***@", w)
    for t in _TOKEN.findall(w):                           # een los token met hoofd- en kleine letters en cijfers (API-sleutel, base64)
        if sum(c.isdigit() for c in t) >= 3 and sum(c.isupper() for c in t) >= 3 and sum(c.islower() for c in t) >= 3:
            return GEMASKEERD
    # wat na het maskeren overblijft, mag geen geheime waarde bevatten — en ook geen stuk ervan (12 tekens van de kern: van een URL
    # alles behalve schema en host). geheimen = de geheime waarden en hun stukken (vensters(); gewone strings mogen ook)
    if any(g and g in w for g in geheimen):
        return GEMASKEERD
    return w if len(w) <= 400 else w[:397] + "…"


def _citaat(toon, n=40):
    """Hoe een melding de waarde noemt: het (gemaskeerde) toonbare stuk, of — als er iets verborgen moest worden — 'deze waarde'."""
    if not toon or toon == GEMASKEERD or "***" in toon or len(toon) > n:
        return "deze waarde"
    return f"‘{toon}’"


# ---------------------------------------------------------------- controle
def _getal(v):
    """Het getal, of None voor alles wat geen eindig getal is (ook nan en inf: de code valt dan terug op de standaard of faalt)."""
    try:
        g = float(v)
    except (TypeError, ValueError, OverflowError):
        return None
    return g if math.isfinite(g) else None


def _leesbaar(url):
    from . import tls                                    # pas hier: tls laadt requests
    return tls.leesbaar(url)


def controleer(o, waarde, vlag, ruw="", aanhaling="", toon=None):
    """Bevindingen voor één ingestelde waarde: [(niveau, tekst)] met niveau fout · waarschuwing · info. vlag = de leesvlaggen van de
    scanner (zie instellingen_code.py). toon = de waarde zoals ze getoond mag worden (None = niets van de waarde citeren): een
    melding noemt nooit meer dan dat."""
    m = []
    v = waarde if waarde is not None else ""
    q = _citaat(toon)
    if o.intern and o.naam != "PUSH_KEYFILE":              # die zet de installer zelf in het env-bestand
        m.append(("info", "interne hulpvariabele (installer, tests): hoort normaal niet in het env-bestand"))
    if not o.geheim and v and "@" in v and ":" in v:
        try:
            from .export.geheimen import inlog_wachtwoorden
            if inlog_wachtwoorden(v):
                m.append(("waarschuwing", "bevat een wachtwoord (gebruiker:wachtwoord@…): dat hoort in de geheime instelling ervoor "
                                          "(bv. V5_SWITCH_PASS), niet hier — het wordt in de interface gemaskeerd"))
        except Exception:
            pass
    if o.type in ("getal", "kommagetal"):
        if v == "":
            if "L" in vlag:
                m.append(("fout", "leeg: de analyse en de webdienst lezen dit bij het opstarten als getal en starten dan niet — zet een getal of haal de regel weg"))
            else:
                m.append(("info", "leeg = de standaard"))
        else:
            g = _getal(v)
            komma = " (gebruik een punt, geen komma)" if re.fullmatch(r"\s*[+-]?\d+,\d+\s*", v) else ""
            if g is None:
                if "F" in vlag:
                    m.append(("fout", f"{q} is geen getal: de analyse en de webdienst starten dan niet{komma}"))
                elif "f" in vlag:
                    m.append(("waarschuwing", f"{q} is geen getal: dit onderdeel faalt zodra het de waarde gebruikt{komma}"))
                else:
                    m.append(("waarschuwing", f"{q} is geen getal (nan en inf tellen niet): de standaard ({o.standaard or '—'}) wordt gebruikt{komma}"))
            else:
                if "I" in vlag and not INT_RE.fullmatch(v):          # int() bij het lezen: 20.0, 2e4 of 1.5 → ValueError
                    m.append(("fout" if "F" in vlag else "waarschuwing", "geen geheel getal zoals de code het leest (schrijf bv. 20, niet 20.0 of 2e4): "
                              + ("de analyse en de webdienst starten dan niet" if "F" in vlag else "dit onderdeel faalt zodra het de waarde gebruikt")))
                if o.bereik:
                    lo, hi = (list(o.bereik) + [None, None])[:2]
                    if (lo is not None and g < lo) or (hi is not None and g > hi):
                        m.append(("waarschuwing", f"buiten het bereik {lo if lo is not None else '…'}–{hi if hi is not None else '…'}"))
    elif o.type == "aan":
        lw = v.strip().lower()
        if v == "":
            m.append(("info", "leeg = uit" if "1" in vlag else "leeg = de standaard"))
        elif lw not in SCHAKEL_JA + SCHAKEL_NEE:
            if "1" in vlag:
                m.append(("waarschuwing", f"{_citaat(toon, 20)}: alleen 1 zet dit aan — dit telt als uit"))
            elif "0" in vlag:
                m.append(("waarschuwing", f"{_citaat(toon, 20)}: alleen 0 zet dit uit — dit telt als aan"))
            else:
                m.append(("waarschuwing", f"{_citaat(toon, 20)} is geen 1 of 0: telt als aan"))
        elif lw not in ("0", "1"):
            if "1" in vlag and lw in SCHAKEL_JA:
                m.append(("waarschuwing", f"‘{v}’: alleen 1 zet dit aan — ‘{v}’ telt hier als uit; schrijf 1"))
            elif "0" in vlag and lw in SCHAKEL_NEE:
                m.append(("waarschuwing", f"‘{v}’: niet elk onderdeel leest dit als uit — schrijf 0"))
            else:
                m.append(("info", "schrijf liefst 1 of 0 (niet elk onderdeel kent ja/nee)"))
    elif o.type == "keuze" and o.keuzes:
        if v and v.strip().lower() not in [k.lower() for k in o.keuzes]:
            m.append(("waarschuwing", f"{_citaat(toon, 30)} is geen geldige keuze ({' · '.join(o.keuzes)})"))
    elif o.type == "lijst" and o.keuzes and v:
        fout = [x.strip() for x in v.split(",") if x.strip() and x.strip() not in o.keuzes]
        if fout:
            welke = ", ".join(_citaat(x, 30) for x in fout[:5]) if q != "deze waarde" else f"{len(fout)} element(en)"
            m.append(("waarschuwing", f"onbekend: {welke} (kan zijn: {', '.join(o.keuzes)})"))
    elif o.type == "url" and v and not o.geheim:
        if not re.match(r"^https?://[^\s/]+", v):
            m.append(("waarschuwing", "geen geldige URL (http:// of https://…)"))
        elif o.naam == "OPN_URL" and _leesbaar(v):
            m.append(("waarschuwing", "http://: de API-sleutels gaan leesbaar over het netwerk, gebruik https://"))
    elif o.type == "regex":
        if v == "":
            m.append(("waarschuwing", "leeg patroon: past op alles"))
        else:
            try:
                re.compile(v)
            except re.error as ex:
                m.append(("fout" if "M" in vlag else "waarschuwing", f"ongeldige reguliere expressie: {ex}"))
    # bash leest het bestand ook (de installers: set -a; . /etc/aiverslag.env): een onbeschermde spatie of | ; & ( ) $ ` \ breekt dat
    if ruw and not aanhaling and BASH_SPECIAAL.search(ruw):
        m.append(("waarschuwing", "zet de waarde tussen enkele aanhalingstekens ('…'): de installers lezen dit bestand met bash, en die leest een spatie of | ; & ( ) $ ` \\ anders dan systemd"))
    elif aanhaling == '"' and re.search(r"[$`\\]", ruw[1:-1] if len(ruw) >= 2 else ""):
        m.append(("waarschuwing", "gebruik enkele aanhalingstekens: tussen dubbele vervangt bash $, ` en \\"))
    return m


# ---------------------------------------------------------------- overzicht (API en CLI)
def overzicht(pad=None, intern=True):
    """Alles voor het paneel Instellingen › Server. Geen enkele geheime waarde."""
    L, lezing = register()
    b = lees_bestand(pad)
    geheimen = _geheime_waarden(b)
    try:
        from .export.geheimen import vensters
        geheimen = geheimen | vensters(geheimen)
    except Exception:
        pass
    bver, overlay = _bijsturing()
    bbereik = _bijsturing_bereik()
    regel_van = {}
    for r in b["regels"]:
        regel_van[r["naam"]] = r                            # de laatste regel per sleutel telt
    opties, tel = [], {"fout": 0, "waarschuwing": 0, "info": 0}
    herstart = []
    bekend = set()
    # de omgeving telt alleen in de webdienst (wat systemd meegaf: het bestand bij de start + Environment= van de unit). De CLI
    # controleert het BESTAND: de diensten krijgen niets uit de shell van wie de controle draait.
    omg = _START if DIENST["aan"] else {}
    exact = {o.naam for o in L.OPTIES if not o.naam.endswith("*")}
    for o in L.OPTIES:
        if o.intern and not intern and o.naam not in b["sleutels"]:
            continue
        namen = [o.naam]
        if o.naam.endswith("*"):                            # een familie: elke ingestelde sleutel die erbij hoort, apart (behalve wat zelf
            pre = o.naam[:-1]                               # een instelling is, bv. V4_URL_EPSS naast V4_URL_*)
            namen = sorted(k for k in set(b["sleutels"]) | set(omg) if k.startswith(pre) and k != pre and k not in exact) or [o.naam]
        for naam in namen:
            bekend.add(naam)
            vlag = (lezing.get(naam) or lezing.get(o.naam) or ("", ()))[0]
            waar = list((lezing.get(naam) or lezing.get(o.naam) or ("", ()))[1])
            in_bestand = naam in b["sleutels"]
            if naam in overlay:
                bron, waarde = "bijsturing", overlay[naam]
            elif in_bestand:
                bron, waarde = "bestand", b["sleutels"][naam]
            elif naam in omg and not naam.endswith("*") and omg[naam] is not None:
                bron, waarde = "omgeving", omg[naam]
            else:
                bron, waarde = "standaard", None
            geheim = _geheim_naam(o, naam)
            gevoelig = not geheim and (naam in GEVOELIG or o.naam in GEVOELIG)
            toon = None if (geheim or gevoelig or waarde is None) else toonbaar(waarde, geheimen, naam)
            r = regel_van.get(naam) or {}
            # alleen wat in het bestand staat (of, in de webdienst, wat systemd meegaf) — niet de omgeving van een shell (CLI)
            try:
                m = controleer(o, waarde, vlag, r.get("ruw", ""), r.get("aanhaling", ""), toon) if bron in ("bestand", "omgeving") else []
            except Exception as ex:                          # één rare waarde mag het overzicht (en de installer) nooit laten falen
                m = [("info", f"kon deze waarde niet nagaan ({type(ex).__name__})")]
            if "V" in vlag and bron == "standaard":
                m.insert(0, ("fout", "verplicht: zonder deze sleutel starten de analyse en de webdienst niet"))
            if naam in b["dubbel"]:
                m.append(("info", f"staat {b['dubbel'][naam]} keer in het bestand: de laatste regel ({r.get('nr')}) telt"))
            # gewijzigd in het bestand sinds de webdienst startte? (de geplande taken nemen het bij hun volgende start wel mee)
            nieuw = DIENST["aan"] and in_bestand and b["leesbaar"] and _START.get(naam) != b["sleutels"][naam] and naam not in overlay
            if nieuw:
                herstart.append(naam)
            for niv, _ in m:
                tel[niv] += 1
            x = {"naam": naam, "type": o.type, "groep": o.groep, "uitleg": o.uitleg, "standaard": o.standaard, "bron": bron,
                 "ingesteld": bron in ("bestand", "omgeving", "bijsturing")}
            if geheim:
                x["geheim"] = True
            elif gevoelig:
                x["gevoelig"] = True
                if waarde:
                    x["aantal"] = len([y for y in re.split(r"[,;]", waarde) if y.strip()]) if o.type == "lijst" else 1
            else:
                x["waarde"] = toon
            for k in ("eenheid", "keuzes", "bereik"):
                if getattr(o, k):
                    x[k] = list(getattr(o, k)) if k != "eenheid" else o.eenheid
            if o.intern and o.naam != "PUSH_KEYFILE":              # die zet de installer zelf in het env-bestand
                x["intern"] = True
            if o.extern:
                x["extern"] = True
            if naam in bbereik:
                x["bijsturing"] = bbereik[naam]
            if m:
                x["meldingen"] = [list(y) for y in m]
            if nieuw:
                x["nieuw"] = True
            if vlag:
                x["lezing"] = vlag
            if waar:
                x["waar"] = waar[:8]
            if r.get("nr"):
                x["regel"] = r["nr"]
            opties.append(x)
    # onbekende sleutels: alleen de naam (de waarde kan een geheim met een tikfout zijn)
    namen_reg = [o.naam for o in L.OPTIES if not o.naam.endswith("*")]
    onbekend = []
    for k in sorted(b["sleutels"]):
        if k in bekend or _patroon(L, k) or k in L.SYSTEEM:
            continue
        sug = difflib.get_close_matches(k, namen_reg, n=1, cutoff=0.75)
        x = {"naam": k, "regel": (regel_van.get(k) or {}).get("nr"), "suggestie": sug[0] if sug else None}
        if not sug and not (NAAM_RE.fullmatch(k) and ("_" in k or len(k) <= 12)):
            # lijkt niet op een instelling (kleine letters, lang, geen _): misschien een geplakte sleutel op een eigen regel → niet tonen
            x.update(naam=f"{k[:3]}… ({len(k)} tekens)", verborgen=True)
        onbekend.append(x)
        tel["waarschuwing"] += 1
    regelfouten = [{"regel": nr, "tekst": "geen NAAM=waarde: systemd slaat deze regel over"} for nr in b["ongeldig"]]
    tel["waarschuwing"] += len(regelfouten)
    tel["ingesteld"] = sum(1 for x in opties if x["bron"] in ("bestand", "omgeving", "bijsturing"))
    tel["totaal"] = len(opties)
    py = "/opt/aiverslag/venv/bin/python"
    return {"versie": VERSIE, "nu": int(time.time()), "webdienst_sinds": int(_START_TS),
            "bestand": {"pad": b["pad"], "leesbaar": b["leesbaar"], "fout": b["fout"], "gewijzigd": b["mtime"], "sleutels": len(b["sleutels"]),
                        "regels": len(b["regels"])},
            "groepen": [list(g) for g in L.GROEPEN], "opties": opties, "onbekend": onbekend, "regelfouten": regelfouten, "tellers": tel,
            "bijsturing": {"versie": bver, "sleutels": sorted(overlay)} if overlay else None, "herstart": sorted(herstart),
            "hoe": {"bewerken": f"sudo nano {b['pad']}", "controle": f"cd /opt/aiverslag && sudo {py} -m kern.instellingen --controle",
                    "herstart": _herstart_cmd(),
                    "uitleg": _uitleg()}}


def _uitleg():
    """Hoe je de instellingen wijzigt, zin per zin (de interface vertaalt per zin); met of zonder weblogin klopt de reden."""
    login = bool(os.environ.get("WEB_USER") and os.environ.get("WEB_PASS"))
    return ["De analyse, de 10-minutentaak en de werker lezen het bestand bij elke start opnieuw; de webdienst pas na een herstart."] \
        + (["De meldwachter (aiverslag-meldwachter) leest het ook pas na een herstart."] if _meldwachter() else []) \
        + ["Wijzigen kan nog niet op dit scherm: pas /etc/aiverslag.env aan op de server, als root." if login else
           "Wijzigen kan niet op dit scherm zolang er geen weblogin is (WEB_USER en WEB_PASS): iedereen die de pagina bereikt, zou het dan kunnen."]


def _meldwachter():
    """ext59: is aiverslag-meldwachter.service geïnstalleerd? Die leest het env-bestand ook alleen bij zijn start."""
    for d in (os.environ.get("AIV_SYSTEMD") or "/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"):
        if os.path.exists(os.path.join(d, "aiverslag-meldwachter.service")):
            return True
    return False


def _herstart_cmd():
    return "sudo systemctl restart aiverslag-web" + (" aiverslag-meldwachter" if _meldwachter() else "")


def bevindingen(o_):
    """[(niveau, naam, tekst)] uit een overzicht, ernstigste eerst."""
    uit = []
    for x in o_["opties"]:
        for niv, t in x.get("meldingen") or []:
            uit.append((niv, x["naam"], t))
    for x in o_["onbekend"]:
        if x.get("verborgen"):
            uit.append(("waarschuwing", f"regel {x.get('regel')}", "geen instelling: dit lijkt op een geplakte waarde (sleutel?) op een eigen regel — de naam "
                                                                    "wordt niet getoond; haal de regel weg of zet er NAAM= voor"))
            continue
        uit.append(("waarschuwing", x["naam"], "onbekende sleutel (tikfout of een oude instelling?)" + (f" — bedoel je {x['suggestie']}?" if x.get("suggestie") else "")))
    for x in o_["regelfouten"]:
        uit.append(("waarschuwing", f"regel {x['regel']}", x["tekst"]))
    volg = {"fout": 0, "waarschuwing": 1, "info": 2}
    uit.sort(key=lambda y: (volg.get(y[0], 3), y[1]))
    return uit


# ---------------------------------------------------------------- CLI
def _markdown(en=False):
    """Het register als markdown; en=True: in het Engels met de catalogus van kern/taal (docs/settings.md)."""
    L, lezing = register()
    vt = (lambda x: x)
    if en:
        from . import taal
        vt = taal.vt
    if en:
        regels = ["# LabSentry — all settings (/etc/aiverslag.env)", "",
                  f"*Made with `python -m kern.instellingen --lijst --taal en` (Inzicht {VERSIE}). {len(L.OPTIES)} settings. Source: "
                  "`aiverslag/kern/instellingen_lijst.py`. Secret = the value never appears in the web interface or an export. "
                  "Nederlands: [instellingen.md](instellingen.md).*", ""]
        kop = "| Setting | Type | Default | Explanation |"
    else:
        regels = ["# LabSentry — alle instellingen (/etc/aiverslag.env)", "",
                  f"*Gemaakt met `python -m kern.instellingen --lijst` (Inzicht {VERSIE}). {len(L.OPTIES)} instellingen. Bron: "
                  "`aiverslag/kern/instellingen_lijst.py`. Geheim = de waarde komt nooit in de webinterface of een export. "
                  "English: [settings.md](settings.md).*", ""]
        kop = "| Instelling | Type | Standaard | Uitleg |"
    tekens = {"V": "verplicht", "L": "leeg = fout bij het opstarten", "F": "ongeldig = fout bij het opstarten", "1": "alleen 1 = aan",
              "0": "alleen 0 = uit", "M": "webdienst: na een herstart"}
    for g, label in L.GROEPEN:
        rij = [o for o in L.OPTIES if o.groep == g]
        if not rij:
            continue
        regels += ["", f"## {vt(label)}", "", kop, "|---|---|---|---|"]
        for o in rij:
            vl = (lezing.get(o.naam) or ("", ()))[0]
            extra = [vt(tekens[c]) for c in vl if c in tekens and c != "M"]
            if en:
                typ = ("on/off" if o.type == "aan" else vt(o.type)) + (f" ({vt(o.type + ' · ' + o.eenheid).split(' · ', 1)[-1]})" if o.eenheid else "") + \
                    (" · secret" if o.geheim else "") + (" · internal" if o.intern else "")
            else:
                typ = o.type + (f" ({o.eenheid})" if o.eenheid else "") + (" · geheim" if o.geheim else "") + (" · intern" if o.intern else "")
            st = (vt(o.standaard) if en and o.standaard and o.standaard.startswith("<") else (o.standaard or "—")).replace("|", "\\|")
            if len(st) > 60:
                st = st[:57] + "…"
            u = vt(o.uitleg).replace("|", "\\|") + (f" *({'; '.join(extra)})*" if extra else "") + \
                (f" {'Choices' if en else 'Keuzes'}: {', '.join(o.keuzes)}." if o.keuzes and o.type == "keuze" else "")
            regels.append(f"| `{o.naam}` | {typ} | `{st}` | {u} |")
    return "\n".join(regels) + "\n"


def _bestand_taal(pad):
    """AIV_TAAL in het instellingenbestand, anders uit de omgeving ('en' of iets anders)."""
    try:
        with open(pad, encoding="utf-8", errors="replace") as f:
            w = [r.split("=", 1)[1].strip().strip("\"'") for r in f if r.startswith("AIV_TAAL=")]
        if w:
            return w[-1].lower()[:2]
    except OSError:
        pass
    return os.environ.get("AIV_TAAL", "nl").strip().lower()[:2]


def _vt_regel(tekst):
    try:
        from kern import taal
        return taal.vt(tekst)
    except Exception:
        return tekst


def main(argv):
    pad = argv[argv.index("--env") + 1] if "--env" in argv and argv.index("--env") + 1 < len(argv) else None
    if "--lijst" in argv:
        sys.stdout.write(_markdown(en="--taal" in argv and argv.index("--taal") + 1 < len(argv) and argv[argv.index("--taal") + 1] == "en"))
        return 0
    o_ = overzicht(pad)
    bv = bevindingen(o_)
    if "--json" in argv:
        print(json.dumps({"bestand": o_["bestand"], "tellers": o_["tellers"], "herstart": o_["herstart"],
                          "bevindingen": [{"niveau": a, "naam": b, "tekst": c} for a, b, c in bv]}, ensure_ascii=False))
        return 1 if o_["tellers"]["fout"] else 0
    b = o_["bestand"]
    if not b["leesbaar"]:
        print(f"{b['pad']}: {b['fout']}")
        return 1
    t = o_["tellers"]
    # de taal van de server: AIV_TAAL in het nagekeken bestand (de installer geeft de omgeving niet mee)
    en = _bestand_taal(b["pad"]) == "en"
    if en:
        print(f"{b['pad']}: {b['sleutels']} keys, {t['ingesteld']} of {t['totaal']} settings set — "
              f"errors: {t['fout']}, warnings: {t['waarschuwing']}, notes: {t['info']}")
    else:
        print(f"{b['pad']}: {b['sleutels']} sleutels, {t['ingesteld']} van {t['totaal']} instellingen ingesteld — "
              f"fouten: {t['fout']}, waarschuwingen: {t['waarschuwing']}, opmerkingen: {t['info']}")
    teken = {"fout": "✗", "waarschuwing": "!", "info": "·"}
    toon_info = "--alles" in argv
    for niv, naam, tekst in bv:
        if niv == "info" and not toon_info:
            continue
        print(f"  {teken.get(niv, '?')} {naam}: {_vt_regel(tekst) if en else tekst}")
    if o_["herstart"]:
        print(f"  {'changed since the web service started' if en else 'gewijzigd sinds de webdienst startte'}: {', '.join(o_['herstart'][:12])}{' …' if len(o_['herstart']) > 12 else ''} — {_herstart_cmd()}")
    if not toon_info and t["info"]:
        tip = "sudo bash aiverslag_install.sh --controle"
        print(f"  ({'notes not shown' if en else 'opmerkingen niet getoond'}: {t['info']} — {tip})")
    return 1 if t["fout"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
