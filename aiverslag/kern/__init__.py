# kern — gedeelde kern van AI-verslag V5 (strangler: elke fase verhuist hierheen wat ze raakt; zie claude/aiverslag-v5-plan.md).
#  Fase 0 (ext40 / Inzicht 40.0):
#   hooks.py   één AI-pad met rol en tijdslimiet (llm), feiten van de verzamelaars (feiten), einde van de run (run_einde)
#   web.py     beveiliging zonder login: hostnaamcontrole (DNS-rebinding), same-origin + X-Requested-With op elke schrijfactie,
#              GET same-origin toegestaan (geen q/-spiegels meer nodig), schrijflog met bron-IP en user-agent, security-headers
#   run.py     run-toestand als tijdstip met verval, SIGTERM-afhandeling, /api/run via systemd i.p.v. een thread in de webdienst
#   db.py      schema één keer per proces, indexen en één bewaarbeleid voor de logtabellen van v1
#   cache.py   API-cache met houdbaarheid (TTL) voor de webdienst
#   ioc.py     tekst normaliseren vóór de controle op verzonnen adressen (andere streepjes, evil[.]com, hxxp, IPv6)
#   rooktest.py  echte-stack-rooktest tegen de draaiende webdienst, voor de installer
#  Niets hier importeert FastAPI behalve web.py (dat alleen de webdienst laadt).
import os
import re

VERSIE = "40.0"
BASE = os.environ.get("AIV_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENVBESTAND = os.environ.get("AIV_ENV") or "/etc/aiverslag.env"


def vroeg(k):
    """Waarde uit de omgeving, of (handmatig gestart, zonder systemd) rechtstreeks uit /etc/aiverslag.env — voor de paden, die al
    bij het importeren vastliggen. Zonder leesrecht of zonder sleutel: None."""
    v = os.environ.get(k)
    if v:
        return v
    try:
        with open(ENVBESTAND, encoding="utf-8", errors="replace") as f:
            uit = None
            for regel in f:
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", regel)
                if m and m.group(1) == k:
                    w = m.group(2)
                    uit = w[1:-1] if len(w) >= 2 and w[0] == w[-1] and w[0] in "\"'" else w      # laatste waarde wint
            return uit or None
    except OSError:
        return None


# ext40: de gegevens (databanken, inzicht.d, feeds, back-ups) kunnen los van de code staan (AIV_DATA, bv. /var/lib/aiverslag):
# dan draait de dienst als gebruiker 'aiverslag' zonder schrijfrecht op de code. Zonder AIV_DATA: alles in AIV_DIR, zoals vroeger.
OPSLAG = vroeg("AIV_DATA") or BASE


def E(k, d=None):
    _bijsturing_env()
    v = os.environ.get(k)
    return d if v is None or v == "" else v


def EI(k, d):
    """Geheel getal uit de env; geen getal, nan of inf → de standaard (ext47: inf gaf OverflowError, nan ValueError)."""
    try:
        f = float(E(k, d))
    except (TypeError, ValueError, OverflowError):
        return d
    return int(f) if f == f and f not in (float("inf"), float("-inf")) else d


def EF(k, d):
    """Kommagetal uit de env; geen getal, nan of inf → de standaard (ext47: nan liet elke vergelijking stil mislukken)."""
    try:
        f = float(E(k, d))
    except (TypeError, ValueError, OverflowError):
        return d
    return f if f == f and f not in (float("inf"), float("-inf")) else d


def getal_uit(k, d):
    """Geheel getal uit de omgeving, voor het opstarten: leeg of geen getal → de standaard. Eén tikfout in het env-bestand hield anders
    de webdienst en de analyse tegen; de foute waarde staat bij Instellingen en in de zelftest."""
    f = komma_uit(k, d)
    return d if f == d else int(f)


def komma_uit(k, d):
    """Zoals getal_uit, met decimalen."""
    try:
        f = float(os.environ.get(k) or d)
    except ValueError:
        return d
    return f if f == f and abs(f) != float("inf") else d


def ip_strikt(x):
    """Eén IP-adres, genormaliseerd. Werpt ValueError — ook voor een IPv6-scope ('fe80::1%…'): ipaddress aanvaardt na de % willekeurige
    tekst, en die mag nooit in een capturefilter, een opdracht of een profiel terechtkomen."""
    import ipaddress
    s = str(x if x is not None else "").strip()
    if "%" in s:
        raise ValueError("een IP-adres met een scope (%…) is niet toegestaan")
    return str(ipaddress.ip_address(s))


def aan(k, d=True):
    v = str(E(k, "1" if d else "0")).strip().lower()
    return v not in ("0", "nee", "no", "false", "uit", "off")


# ---------------------------------------------------------------- ext42: bijsturing van drempels (overlay)
# AIV_DATA/bijsturing/actief.json → "drempels": {NAAM: waarde}. Lichtgewicht (geen import van submodules): stat hoogstens elke 2 s;
# bij een nieuwe versie de waarden in os.environ zetten (de oorspronkelijke waarde wordt onthouden en teruggezet als de drempel uit de
# overlay verdwijnt). Per-oproeplezers (kern.E, v2.kern.E) zien het meteen; importconstanten bij de volgende start van het proces.
import time as _time, json as _json
# de namen van kern.bijsturing.DREMPELS (daar staan type en bereik; een test bewaakt dat beide lijsten gelijk zijn)
DREMPEL_SLEUTELS = frozenset((
    "V3_HOOG_PRIO", "V3_MIDDEN_PRIO", "V3_SIGNAAL_PRIO", "V3_INCIDENT_PRIO", "V3_INCIDENT_VERTROUWEN", "V3_TOEGANG_PRIO", "V3_VERHAAL_PRIO",
    "V3_DGA_GRENS", "V3_DGA_MIN", "V3_NX_MIN", "V3_TUNNEL_UNIEK", "V3_SCAN_UIT", "V3_EXFIL_MB", "V4_EPSS_GRENS", "V4_SPOOF_MIN", "V4_ARP_FLAP",
    "V4_KEV_DAGEN", "V4_LEK_DAGEN", "MELD_MIN_SCORE", "MELD_MAX_DAG", "MELD_DEDUP_DAGEN", "MELD_HERBEKIJK_U", "TRIAGE_SUPPRESS_H", "V5_ANALIST_PRIO"))
_BIJ = {"t": 0.0, "mtime": None, "orig": {}, "keys": set()}


def _bijsturing_env(forceer=False):
    nu = _time.time()
    if not forceer and nu - _BIJ["t"] < 2.0:
        return
    _BIJ["t"] = nu
    p = os.path.join(OPSLAG, "bijsturing", "actief.json")
    try:
        m = os.stat(p).st_mtime
    except OSError:
        m = None
    if m == _BIJ["mtime"] and not forceer:
        return
    _BIJ["mtime"] = m
    drempels = {}
    if m is not None:
        try:
            with open(p, encoding="utf-8") as f:
                drempels = (_json.load(f) or {}).get("drempels") or {}
        except (OSError, ValueError):
            return
    for k in list(_BIJ["keys"]):
        if k not in drempels:
            o = _BIJ["orig"].pop(k, None)
            if o is None:
                os.environ.pop(k, None)
                v = vroeg(k)
                if v:
                    os.environ[k] = v
            else:
                os.environ[k] = o
            _BIJ["keys"].discard(k)
    for k, v in drempels.items():
        if not isinstance(k, str) or k not in DREMPEL_SLEUTELS:
            continue                                   # alleen de bij te sturen drempels — nooit bv. PCAP_APPROVAL_MODE of V3_ACTIES
        try:
            float(v)
        except (TypeError, ValueError):
            continue
        if k not in _BIJ["keys"]:
            _BIJ["orig"][k] = os.environ.get(k)
            _BIJ["keys"].add(k)
        os.environ[k] = str(v)


try:
    _bijsturing_env(forceer=True)
except Exception:
    pass
