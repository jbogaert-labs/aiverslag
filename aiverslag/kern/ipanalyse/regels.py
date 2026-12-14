# kern/ipanalyse/regels.py — ext57: puur (geen I/O, geen databank, geen omgeving). Tijdstempels lezen, IP-adressen normaliseren, de
# logregelparsers (sshd, OPNsense-audit en authgui, OpenVPN, Proxmox VE/Backup Server, gastportaal, `last`, algemeen), de combinatie per
# verbinding/sessie (besluiten §17.A2, A3, A7, A8, A18) en het beleid voor gebruikersnamen en voorbeeldregels (§17.B1, B2).
# Ontleden (§17.A1): de boodschap eerst afkappen op 2 KB; elke vorm is één verankerde fullmatch met een gretige naamgroep (.*), adres,
# poort en dienst als \S+ van rechts; mislukt-vormen vóór ok-vormen; nooit een luie .+? in een onverankerde search.
# Een naam met ' from ', ' port ', ' at ' (of ' msg=', ' rhost=', ' user=') of een IP-adres erin is verdacht: altijd een merkteken.
import re
import hashlib
import ipaddress
import calendar
from collections import namedtuple
from datetime import datetime, timedelta, timezone

MAX_BERICHT = 2048
MAX_NAAM = 64
MAX_VOORBEELD = 200
VERTRAGING_S = 150           # sshd LoginGraceTime 120 s + marge (ontwerp §3)
VERGEET_S = 300              # een toegekende verbinding: latere regels binnen 300 s horen er nog bij (§17.A2)
OVPN_VENSTER_S = 10          # OpenVPN: scriptregel ±10 s rond de Peer-regel (§17.A3)
GUI_VENSTER_S = 5            # authgui-regel ontdubbelen tegen een WebGui-regel van de factory (ontwerp §4.2)
PAM_VENSTER_S = 2            # algemene parser: pam_unix-regel zonder pid tegen een regel van het programma zelf (§17.A18)
PVE_SESSIE_S = 1200          # Proxmox: een ok telt pas als de vorige ok > 20 min eerder lag (§17.A7)
PVE_TFA_S = 120              # ok gevolgd door een failure binnen 2 min = TFA stap 1, telt niet

MEER_NAMEN = "(meer namen)"
MEER_ADRESSEN = "(meer adressen)"
ONBEKEND_VAN = "?"
LOKAAL = "lokaal"

# Pogingen en gebeurtenissen.
#   Poging: één aanmelding zoals ze geteld wordt (n=1), of een verlenging (n=0: alleen 'laatst' van een bestaande rij).
#   G: wat een parser in één regel herkent. vorm ∈ ok | mislukt | merk (sshd-merkteken) | niets (herkend, telt niet) | geen_aanmelding
#      (PBS zonder gegevens) | pve_ok | ovpn_peer | ovpn_deferred | ovpn_script | ovpn_control | authgui | pam | onbekend
#   onbegrensd: de algemene parser vond de naam niet in een begrensd veld (user=<…>, '…', de staart van pam_unix): wat er na de naam
#      komt, kan nog getypte tekst zijn, dus bij mislukt geen voorbeeldregel (§17.B2).
Poging = namedtuple("Poging", "ts van gebruiker dienst methode resultaat doel doel_ip regel n onbegrensd", defaults=(False,))
G = namedtuple("G", "vorm resultaat gebruiker van poort dienst methode onbegrensd", defaults=(False,))


def g(vorm, resultaat="", gebruiker=None, van=ONBEKEND_VAN, poort=None, dienst="", methode="", onbegrensd=False):
    return G(vorm, resultaat, gebruiker, van, poort, dienst, methode, onbegrensd)


# ---------------------------------------------------------------- tijd (ontwerp §4.1, besluiten §17.A11)
MAANDEN = {m: i for i, m in enumerate(("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}
DAGEN = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_ISO = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d{1,9}))?(Z|[+-]\d\d:?\d\d)?")
_RFC3164 = re.compile(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ \d]?\d) (\d\d):(\d\d):(\d\d)")


def epoch_naief(dt, tz, vorige=None):
    """Een naïeve lokale tijd → epoch, met zoneinfo en een expliciete fold (nooit time.mktime). In het dubbele uur bij de overgang naar
    wintertijd: fold=1 (het tweede voorkomen) als fold=0 meer dan een minuut vóór de vorige regel van dezelfde bron zou liggen (logs lopen
    vooruit). tz=None → UTC."""
    if tz is None:
        return calendar.timegm(dt.timetuple())
    a = int(dt.replace(tzinfo=tz, fold=0).timestamp())
    b = int(dt.replace(tzinfo=tz, fold=1).timestamp())
    if a != b and vorige is not None and a < vorige - 60 <= b:
        return b
    return a


def _offset(s):
    if s == "Z":
        return timezone.utc
    t = s.replace(":", "")
    m = int(t[1:3]) * 60 + int(t[3:5])
    return timezone(timedelta(minutes=-m if t[0] == "-" else m))


def iso_tijd(s, tz=None, vorige=None):
    """ISO 8601 met of zonder offset (ook met fracties); zonder offset = lokale tijd in tz. Geen geldige tijd → None."""
    m = _ISO.fullmatch(str(s or "").strip())
    if not m:
        return None
    try:
        dt = datetime(*(int(m.group(i)) for i in range(1, 7)))
    except ValueError:
        return None
    if m.group(8):
        return int(dt.replace(tzinfo=_offset(m.group(8))).timestamp())
    return epoch_naief(dt, tz, vorige)


def kies_jaar(maand, dag, uur, minuut, seconde, nu, tz=None, weekdag=None):
    """RFC 3164 kent geen jaar: het jaar uit {j−1, j, j+1} met de kleinste |ts − nu| (§17.A11). Met een weekdag (`last`) wint een jaar
    waarin die dag klopt. Geeft (jaar, ts) of (None, None)."""
    j = datetime.fromtimestamp(nu, tz or timezone.utc).year
    kandidaten = []
    for jaar in (j - 1, j, j + 1):
        try:
            dt = datetime(jaar, maand, dag, uur, minuut, seconde)
        except ValueError:
            continue
        ts = epoch_naief(dt, tz)
        kandidaten.append((0 if weekdag is None or dt.weekday() == weekdag else 1, abs(ts - nu), jaar, ts))
    if not kandidaten:
        return None, None
    _, _, jaar, ts = min(kandidaten)
    return jaar, ts


def rfc3164_tijd(s, nu, tz=None, vorige=None):
    m = _RFC3164.fullmatch(str(s or "").strip())
    if not m:
        return None
    jaar, ts = kies_jaar(MAANDEN[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), nu, tz)
    if jaar is None or vorige is None or tz is None:
        return ts
    return epoch_naief(datetime(jaar, MAANDEN[m.group(1)], int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5))), tz, vorige)


def tijd(s, nu, tz=None, vorige=None):
    """ISO of RFC 3164; anders None."""
    return iso_tijd(s, tz, vorige) if s and s[:1].isdigit() else rfc3164_tijd(s, nu, tz, vorige)


def wintertijd_overgang(ts, tz, venster=7200):
    """Het tijdstip (epoch) van een overgang naar wintertijd (de klok gaat terug) in (ts − venster, ts], of None."""
    if tz is None or ts is None:
        return None
    try:
        a = datetime.fromtimestamp(ts - venster, tz).utcoffset()
        b = datetime.fromtimestamp(ts, tz).utcoffset()
    except (OverflowError, OSError, ValueError):
        return None
    if a is None or b is None or b >= a:
        return None
    lo, hi = int(ts - venster), int(ts)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if datetime.fromtimestamp(mid, tz).utcoffset() == a:
            lo = mid
        else:
            hi = mid
    return hi


# ---------------------------------------------------------------- IP (ontwerp §4.1)
_HOSTNAAM = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,62}[A-Za-z0-9])?")
_IP4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_IP6 = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])")


def adres(x):
    """Canonieke vorm van een adres: '::ffff:a.b.c.d' → 'a.b.c.d', '[addr]:poort', 'a.b.c.d:poort' en 'addr%zone' → addr, v6
    gecomprimeerd. Geen geldig adres → '?'."""
    s = str(x if x is not None else "").strip()
    if not s or len(s) > 80:
        return ONBEKEND_VAN
    if s.startswith("["):
        s = s[1:s.find("]")] if "]" in s else s[1:]
    elif s.count(":") == 1 and "." in s:
        s = s.split(":", 1)[0]
    s = s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return ONBEKEND_VAN
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


def van_tekst(x):
    """Het bronadres van een aanmelding: een adres (canoniek), anders een hostnaam als tekst (sshd met UseDNS yes; ≤ 64), anders '?'."""
    a = adres(x)
    if a != ONBEKEND_VAN:
        return a
    s = str(x if x is not None else "").strip()
    return s.lower() if _HOSTNAAM.fullmatch(s) and not s.replace(".", "").isdigit() else ONBEKEND_VAN


def is_ip(x):
    return adres(x) != ONBEKEND_VAN and x not in (None, "")


def publiek(x):
    """Een globaal (publiek) adres. Plaatshouders, hostnamen en privé-adressen: False."""
    try:
        return ipaddress.ip_address(str(x)).is_global
    except ValueError:
        return False


def heeft_ip(t):
    """Staat er een IP-adres in de tekst (v4, of v6 met minstens twee dubbelpunten en een geldig adres)?"""
    if _IP4.search(t):
        return True
    for m in _IP6.finditer(t):
        if m.group(0).count(":") >= 2 and adres(m.group(0)) != ONBEKEND_VAN and any(ch.isalnum() for ch in m.group(0)):
            return True
    return False


def laatste_ip(t):
    gevonden = None
    for m in _IP4.finditer(t):
        gevonden = m.group(0)
    if gevonden is None:
        for m in _IP6.finditer(t):
            if adres(m.group(0)) != ONBEKEND_VAN and any(ch.isalnum() for ch in m.group(0)):
                gevonden = m.group(0)
    return adres(gevonden) if gevonden else ONBEKEND_VAN


# ---------------------------------------------------------------- syslogregels
_PRI = re.compile(r"<\d{1,3}>(?:1 )?")
_PROG = re.compile(r"([^\s\[\]:]{1,64})(?:\[(\d{1,10})\])?: ")
_HERHAALD = re.compile(r"(?:last )?message repeated \d+ times?.*")


def schoon(t, n=None):
    """Controletekens (C0, DEL, C1) weg; ≤ n tekens."""
    s = "".join(ch for ch in str(t or "") if ch >= " " and not ("\x7f" <= ch <= "\x9f"))
    return s if n is None else s[:n]


def prog_split(bericht):
    """'prog[pid]: rest' → (prog, pid, rest); zonder programma (None, None, bericht)."""
    m = _PROG.match(bericht)
    if not m:
        return None, None, bericht
    return m.group(1), (int(m.group(2)) if m.group(2) else None), bericht[m.end():]


def syslog_regel(regel, nu, tz=None, vorige=None):
    """Eén regel van een syslogbestand: '[<pri>][1 ]TIJD HOST prog[pid]: boodschap' met TIJD in ISO 8601 of RFC 3164. Geeft {ts, host,
    prog, pid, bericht} (ts None zonder leesbare tijd; de aanroeper neemt dan die van de vorige regel), of None voor een lege regel."""
    s = regel.rstrip("\r\n")
    if not s.strip():
        return None
    kop = s[:160]
    m = _PRI.match(kop)
    p = m.end() if m else 0
    ts, rest = None, s[p:]
    m = _ISO.match(rest)
    if m and rest[m.end():m.end() + 1] == " ":
        ts = iso_tijd(m.group(0), tz, vorige)
        rest = rest[m.end() + 1:]
    else:
        m = _RFC3164.match(rest)
        if m and rest[m.end():m.end() + 1] == " ":
            ts = rfc3164_tijd(m.group(0), nu, tz, vorige)
            rest = rest[m.end() + 1:]
    host = None
    if ts is not None:
        h, _, r2 = rest.partition(" ")
        if r2 and not h.endswith(":") and "[" not in h:
            host, rest = h, r2
    prog, pid, bericht = prog_split(rest)
    return {"ts": ts, "host": host, "prog": prog, "pid": pid, "bericht": bericht[:MAX_BERICHT]}


def regel_hash(*delen):
    return hashlib.sha1("\x1f".join(str(x) for x in delen).encode("utf-8", "surrogatepass")).hexdigest()[:16]


# ---------------------------------------------------------------- sshd (ontwerp §4.2, §17.A1, A2)
_SSH_FAILED = re.compile(r"Failed (\S+) for (?:invalid user )?(.*) from (\S+) port (\d+) ssh2(?:: .*)?")
_SSH_ACCEPTED = re.compile(r"Accepted (\S+) for (.*) from (\S+) port (\d+) ssh2(?:: .*)?")
_SSH_INVALID = re.compile(r"Invalid user (.*) from (\S+)(?: port (\d+))?")
_SSH_CLOSED = re.compile(r"Connection closed by (?:authenticating|invalid) user (.*) (\S+) port (\d+) \[preauth\]")
_SSH_DISC = re.compile(r"Disconnected from (?:authenticating|invalid) user (.*) (\S+) port (\d+) \[preauth\]")
_SSH_MAX = re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(.*) from (\S+) port (\d+) ssh2(?: \[preauth\])?")
_SSH_NIETS = ("pam_unix(sshd:", "PAM ", "Received disconnect", "Connection reset", "Timeout", "Disconnected from user", "Connection closed by",
              "Postponed ", "Partial ", "pam_unix(sshd-session:", "Received signal", "Server listening", "fatal: Timeout")
SSH_PROGS = frozenset(("sshd", "sshd-session", "sshd-auth"))


def ssh_methode(m):
    m = (m or "").lower()
    if m in ("publickey", "hostbased"):
        return "sleutel"
    if m.startswith(("password", "keyboard-interactive")):
        return "wachtwoord"
    return ""


def sshd(bericht):
    t = bericht[:MAX_BERICHT]
    if t.startswith("error: "):
        t = t[7:]
    m = _SSH_FAILED.fullmatch(t)
    if m:
        if m.group(1) == "none":
            return g("merk", "mislukt", m.group(2), van_tekst(m.group(3)), int(m.group(4)), "ssh")
        return g("mislukt", "mislukt", m.group(2), van_tekst(m.group(3)), int(m.group(4)), "ssh", ssh_methode(m.group(1)))
    for rx in (_SSH_INVALID, _SSH_CLOSED, _SSH_DISC, _SSH_MAX):
        m = rx.fullmatch(t)
        if m:
            poort = m.group(3)
            return g("merk", "mislukt", m.group(1), van_tekst(m.group(2)), int(poort) if poort else None, "ssh")
    m = _SSH_ACCEPTED.fullmatch(t)
    if m:
        return g("ok", "ok", m.group(2), van_tekst(m.group(3)), int(m.group(4)), "ssh", ssh_methode(m.group(1)))
    if t.startswith(_SSH_NIETS):
        return g("niets")
    return g("onbekend") if lijkt_aanmelding(t) else None


# ---------------------------------------------------------------- OPNsense-audit (AuthenticationFactory) en authgui
_AUD_NIET = re.compile(r"user (.*) could not authenticate for (\S+?)(?:[.,] .*)? at (\S+)")
_AUD_OK = re.compile(r"user (.*) authenticated successfully for (\S+) (?:\[using [^\]]*\] )?at (\S+)")
_AUD_DEBUG = re.compile(r"user (.*) failed authentication for (\S+) on (.*) at (\S+)")
_GUI_NIET = re.compile(r"(?:\S+: )?Web GUI authentication error for (?:user )?'(.*)' from:? (\S+)")
_GUI_OK = re.compile(r"(?:\S+: )?Successful login for user '(.*)' from:? (\S+)")
_OVPN_SCRIPT_OK = re.compile(r"user '(.*)' authenticated using '.*")
_OVPN_SCRIPT_NIET = (re.compile(r"user '(.*)' could not authenticate\."), re.compile(r"Denying authentication for user (.*)"),
                     re.compile(r"authentication failed for user '(.*)'\..*"))


def audit_dienst(svc):
    return "webgui" if svc == "WebGui" else schoon(svc, 24).lower()


def audit(bericht):
    """Een regel van het OPNsense-auditlog (AuthenticationFactory, authgui, het OpenVPN-script). Adres '-' (geen webverzoek) → niets."""
    t = bericht[:MAX_BERICHT]
    m = _AUD_NIET.fullmatch(t)
    if m:
        return g("niets") if m.group(3) == "-" else g("mislukt", "mislukt", m.group(1), van_tekst(m.group(3)), None, audit_dienst(m.group(2)),
                                                       "wachtwoord")
    m = _AUD_OK.fullmatch(t)
    if m:
        return g("niets") if m.group(3) == "-" else g("ok", "ok", m.group(1), van_tekst(m.group(3)), None, audit_dienst(m.group(2)), "wachtwoord")
    if _AUD_DEBUG.fullmatch(t):
        return g("niets")
    m = _GUI_NIET.fullmatch(t)
    if m:
        return g("authgui", "mislukt", m.group(1), van_tekst(m.group(2)), None, "webgui", "wachtwoord")
    m = _GUI_OK.fullmatch(t)
    if m:
        return g("authgui", "ok", m.group(1), van_tekst(m.group(2)), None, "webgui", "wachtwoord")
    if ovpn_script(t) is not None:
        return g("niets")                                   # geen adres: §17.A3 koppelt ze in het OpenVPN-log
    return g("onbekend") if lijkt_aanmelding(t) else None


# ---------------------------------------------------------------- OpenVPN (§17.A3)
# Met pktinfo (de optie multihome) zet OpenVPN ' (via [AF_INET]<lokaal adres>%<if>)' achter het eindpunt.
_OVPN_PEER = re.compile(r"(\S+) \[(.*)\] Peer Connection Initiated with \S+(?: \(via \S+\))?")
_OVPN_PEER_KAAL = re.compile(r"(\S+) Peer Connection Initiated with \S+(?: \(via \S+\))?")
_OVPN_DEFER = re.compile(r"(\S+) TLS: Username/Password authentication deferred for username '(.*)'(?: \[CN SET\])?")
_OVPN_CONTROL = re.compile(r"(\S+) SENT CONTROL \[(.*)\]: '(AUTH_FAILED|PUSH_REPLY)[^']*'.*")
_OVPN_NIETS = re.compile(r"(?:\S+ )?TLS Error: TLS handshake failed")


def ovpn_eindpunt(x):
    """'cn/1.2.3.4:5000', '1.2.3.4:5000', '[AF_INET6]2001:db8::5:5000' of '2001:db8::5:5000' → (adres, poort)."""
    s = str(x or "")
    if "]" in s and s.startswith("[AF_"):
        s = s.split("]", 1)[1]
    if "/" in s:
        s = s.rsplit("/", 1)[1]
    a, sep, p = s.rpartition(":")
    if not sep or not p.isdigit():
        return van_tekst(s), None
    return adres(a), int(p)


def ovpn_script(t):
    m = _OVPN_SCRIPT_OK.fullmatch(t)
    if m:
        return g("ovpn_script", "ok", m.group(1), dienst="openvpn", methode="wachtwoord")
    for rx in _OVPN_SCRIPT_NIET:
        m = rx.fullmatch(t)
        if m:
            return g("ovpn_script", "mislukt", m.group(1), dienst="openvpn", methode="wachtwoord")
    if t.startswith("username or password missing"):
        return g("ovpn_script", "mislukt", None, dienst="openvpn", methode="wachtwoord")
    return None


def openvpn(bericht):
    t = bericht[:MAX_BERICHT]
    m = _OVPN_PEER.fullmatch(t) or _OVPN_PEER_KAAL.fullmatch(t)
    if m:
        a, p = ovpn_eindpunt(m.group(1))
        return g("ovpn_peer", "", m.group(2) if m.re is _OVPN_PEER else None, a, p, "openvpn")
    m = _OVPN_DEFER.fullmatch(t)
    if m:
        a, p = ovpn_eindpunt(m.group(1))
        return g("ovpn_deferred", "", m.group(2), a, p, "openvpn", "wachtwoord")
    m = _OVPN_CONTROL.fullmatch(t)
    if m:
        a, p = ovpn_eindpunt(m.group(1))
        return g("ovpn_control", "mislukt" if m.group(3) == "AUTH_FAILED" else "ok", None, a, p, "openvpn")
    s = ovpn_script(t)
    if s is not None:
        return s
    if _OVPN_NIETS.fullmatch(t):
        return g("niets")
    return None


# ---------------------------------------------------------------- Proxmox VE en Backup Server (§17.A7, A8)
_PVE_FOUT = re.compile(r"authentication failure; rhost=(\S+) user=(.*) msg=(.*)")
_PBS_FOUT = re.compile(r"authentication failure; rhost=(\S+)(?: user=(.*))? msg=(.*)")
_PVE_OPENID = re.compile(r"openid authentication failure; rhost=(\S+) msg=(.*)")
_PVE_OK = re.compile(r"(?:<[^>]*> )?successful auth for user '(.*)'")
_PVE_401 = re.compile(r"(?:GET|POST|PUT|DELETE) \S+: 401 Unauthorized.*")
PVE_PROGS = frozenset(("pvedaemon", "pveproxy", "pvesh", "pve-ha-crm", "pve-ha-lrm", "pvescheduler", "pvestatd", "spiceproxy"))
PBS_PROGS = frozenset(("proxmox-backup-proxy", "proxmox-backup-api", "proxmox-backup-manager"))
GEEN_GEGEVENS = "no authentication credentials provided"


def proxmox(bericht, pbs=False):
    t = bericht[:MAX_BERICHT]
    dienst = "pbs" if pbs else "proxmox"
    m = _PVE_OPENID.fullmatch(t)
    if m:
        return g("mislukt", "mislukt", "", van_tekst(m.group(1)), None, dienst, "")
    m = (_PBS_FOUT if pbs else _PVE_FOUT).fullmatch(t)
    if m:
        u = m.group(2)
        if pbs and u is None and m.group(3).strip() == GEEN_GEGEVENS:
            return g("geen_aanmelding")
        methode = "token" if pbs and u and "!" in u else "wachtwoord"
        return g("mislukt", "mislukt", u or "", van_tekst(m.group(1)), None, dienst, methode)
    m = _PVE_OK.fullmatch(t)
    if m:
        u = m.group(1)
        return g("pve_ok", "ok", u, ONBEKEND_VAN, None, dienst, "token" if "!" in u else "wachtwoord")
    if _PVE_401.fullmatch(t) or t.startswith(("pam_unix(proxmox-ve-auth:", "pam_unix(proxmox-backup-auth:")):
        return g("niets")
    return g("onbekend") if lijkt_aanmelding(t) else None


# ---------------------------------------------------------------- gastportaal (§17.A9)
_PORTAAL = re.compile(r"(AUTH|DENY) (.*) \((\S+)\) zone (\S+)")


def portaal(bericht):
    t = bericht[:MAX_BERICHT]
    m = _PORTAAL.fullmatch(t)
    if m:
        res = "ok" if m.group(1) == "AUTH" else "mislukt"
        return g(res, res, m.group(2), van_tekst(m.group(3)), None, "gastportaal", "wachtwoord")
    if t.startswith("LOGOUT "):
        return g("niets")
    return None


# ---------------------------------------------------------------- `last` van de inspecteur (§17.A12)
_LAST_TIJD = re.compile(r"(Mon|Tue|Wed|Thu|Fri|Sat|Sun) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([ \d]\d) (\d\d):(\d\d)")
_LAST_OVERSLAAN = ("reboot", "shutdown", "wtmp", "wtmpdb", "runlevel")


def last_regel(regel, ref_ts, tz=None):
    """Eén regel van `last -n N -w`: {gebruiker, tty, van, dienst, ts, sleutel} of None (reboot/shutdown/wtmp begins, leeg, onleesbaar).
    Het jaar: zoals RFC 3164 t.o.v. het moment van de inspectie, met de weekdag als voorkeur."""
    s = schoon(regel, 400)
    if not s.strip() or s.split(None, 1)[0] in _LAST_OVERSLAAN:
        return None
    m = _LAST_TIJD.search(s)
    if not m:
        return None
    links = s[:m.start()].split()
    if len(links) < 2:
        return None
    gebruiker, tty, host = links[0], links[1], " ".join(links[2:])
    jaar, ts = kies_jaar(MAANDEN[m.group(2)], int(m.group(3)), int(m.group(4)), int(m.group(5)), 0, ref_ts, tz, DAGEN.index(m.group(1)))
    if ts is None:
        return None
    van = LOKAAL if host in ("", ":0", ":0.0") or host.startswith(":") else van_tekst(host)
    dienst = "ssh" if tty.startswith("pts") and van != LOKAAL else "console"
    return {"gebruiker": gebruiker, "tty": tty, "van": van, "dienst": dienst, "ts": ts, "sleutel": f"{gebruiker}|{tty}|{van}|{ts // 60}"}


# ---------------------------------------------------------------- algemeen (§17.A18)
# ok alleen voor een korte witte lijst van verankerde vormen; mislukt via de AUTH-test met een adres.
_ALG_OK = (
    (re.compile(r"(?:imap|pop3|managesieve|submission)-login: Login: user=<(.*)>, method=(\S+), rip=(\S+), lip=\S+.*"), 1, 3, "wachtwoord"),
    (re.compile(r"(?:Password|Pubkey) auth succeeded for '(.*)' from (\S+)"), 1, 2, None),
    (re.compile(r"User \[(.*)\] from \[(\S+)\] signed in to \[[^\]]*\] successfully via \[[^\]]*\]\.?"), 1, 2, "wachtwoord"),
)
_ALG_NIET = (
    (re.compile(r"Bad password attempt for '(.*)' from (\S+)"), 1, 2),
    (re.compile(r"User \[(.*)\] from \[(\S+)\] failed to sign in to \[[^\]]*\] via \[[^\]]*\] due to authorization failure\.?"), 1, 2),
)
_ALG_PAM = re.compile(r"pam_unix\(([^:()\s]{1,40}):auth\): authentication failure;.*")
_ALG_RHOST = re.compile(r"rhost=(\S+)")
_ALG_RIP = re.compile(r"\brip=\[?([0-9A-Fa-f:.]+)\]?")             # dovecot: rip = de client, lip = de server zelf
_ALG_FROM = re.compile(r" from \[?([0-9A-Fa-f:.]+)\]?")
_ALG_CLIENT = re.compile(r"client[ :=]\[?([0-9A-Fa-f:.]+)\]?")
_ALG_SRC = re.compile(r"src=(\S+)")
# De naam (§17.B2): eerst de begrensde velden (tot de sluitende '>' of het sluitende aanhalingsteken: het hele getypte veld), dan pas
# de smalle vormen; die laatste zijn 'onbegrensd' (een naam met een spatie of komma wordt afgeknipt, de rest blijft in de regel staan).
# Het getypte veld kan zelf het afsluitteken bevatten (dovecot escapet '>' niet): user=<…> is alleen begrensd als na de '>' meteen
# een volgend veld (sleutel=) of het einde komt en er daarna geen losse '>' meer staat (paren als session=<…> tellen niet); '…' alleen
# als er na het sluitende aanhalingsteken geen aanhalingsteken meer in de regel staat. Anders geldt de naam als onbegrensd.
_ALG_GEBR = (re.compile(r"(?<![\w])user=<([^<>]*)>(?=[,;]?\s*(?:[A-Za-z_][\w.-]*=|$))"), re.compile(r"(?<![\w])user '([^']*)'(?![\w'])"),
             re.compile(r"(?<![\w])login '([^']*)'(?![\w'])"))
_PAAR = re.compile(r"<[^<>]*>")
_ALG_GEBR_SMAL = (re.compile(r" for (?:invalid user )?(\S+) from "), re.compile(r"(?<![\w])user=<?([^\s<>,;]+)"))
_PAM_NIETS = frozenset(("sshd", "sshd-session", "proxmox-ve-auth", "proxmox-backup-auth"))


def auth_test(t):
    """De lineaire AUTH-test: 'auth' en daarna 'fail' (hoofdletterongevoelig)."""
    s = t.lower()
    i = s.find("auth")
    return i >= 0 and "fail" in s[i + 4:]


def lijkt_aanmelding(t):
    s = t.lower()
    return auth_test(t) or (("fail" in s or "invalid" in s or "denied" in s) and ("login" in s or "password" in s or " user" in s))


def _alg_adres(t):
    for rx in (_ALG_RHOST, _ALG_RIP, _ALG_FROM, _ALG_CLIENT, _ALG_SRC):
        m = rx.search(t)
        if m:
            a = adres(m.group(1))
            if a != ONBEKEND_VAN:
                return a
    return laatste_ip(t)


def _alg_gebruiker(t):
    """(naam, onbegrensd): eerst een begrensd veld, dan de smalle vormen (onbegrensd); geen naam → (None, False)."""
    for i, rx in enumerate(_ALG_GEBR):
        m = rx.search(t)
        if m and m.group(1):
            rest = t[m.end():]
            los = ">" in _PAAR.sub("", rest) if i == 0 else "'" in rest
            return m.group(1), los
    for rx in _ALG_GEBR_SMAL:
        m = rx.search(t)
        if m and m.group(1):
            return m.group(1), True
    return None, False


def _pam_gebruiker(t):
    """pam_unix: '… ruser=<r> rhost=<h> user=<u>' met user= als laatste veld: u = de hele staart (begrensd). Een ruser die iets anders
    is dan u (ook getypt) of een regel zonder rhost= geeft onbegrensd. Geen user= → (None, False)."""
    i = t.find(" rhost=")
    j = t.find(" user=", i + 7 if i >= 0 else 0)
    if j < 0:
        return None, False
    naam = t[j + 6:]
    k = t.find(" ruser=")
    ruser = t[k + 7:i] if 0 <= k < i else ""
    return (naam or None), bool(i < 0 or (ruser and ruser != naam))


def algemeen(prog, bericht):
    """Elk ander programma (best effort, zo gedocumenteerd). dienst = programmanaam (≤ 24)."""
    t = bericht[:MAX_BERICHT]
    dienst = schoon(prog or "", 24).lower() or "onbekend"
    for rx, gi, ai, methode in _ALG_OK:
        m = rx.fullmatch(t)
        if m:
            meth = methode if methode is not None else ("sleutel" if t.startswith("Pubkey") else "wachtwoord")
            return g("ok", "ok", m.group(gi), van_tekst(m.group(ai)), None, dienst, meth)
    for rx, gi, ai in _ALG_NIET:
        m = rx.fullmatch(t)
        if m:
            return g("mislukt", "mislukt", m.group(gi), van_tekst(m.group(ai)), None, dienst, "wachtwoord")
    m = _ALG_PAM.fullmatch(t)
    if m:
        if m.group(1) in _PAM_NIETS:
            return g("niets")
        a = _alg_adres(t)
        if a == ONBEKEND_VAN:
            return g("onbekend")
        naam, onb = _pam_gebruiker(t)
        return g("pam", "mislukt", naam, a, None, dienst, "wachtwoord", onb)
    if auth_test(t):
        a = _alg_adres(t)
        if a == ONBEKEND_VAN:
            return g("onbekend")
        naam, onb = _alg_gebruiker(t)
        return g("mislukt", "mislukt", naam, a, None, dienst, "", onb)
    return None


def ontleed(prog, bericht, soort="syslog"):
    """Kies de parser: per programma (syslog, Proxmox-API, journal) of per log (soort 'audit', 'openvpn', 'portaal')."""
    p = (prog or "").lower()
    if soort == "portaal":
        return portaal(bericht)
    if soort == "openvpn":
        return openvpn(bericht)
    if p in SSH_PROGS:
        return sshd(bericht)
    if soort == "audit" or p == "audit":
        return audit(bericht)
    if p in PVE_PROGS:
        return proxmox(bericht)
    if p in PBS_PROGS:
        return proxmox(bericht, pbs=True)
    if p.startswith("openvpn"):
        return openvpn(bericht)
    if soort == "ssh":
        return None
    return algemeen(prog, bericht)


# ---------------------------------------------------------------- combinatie (§17.A2, A3, A7, A18)
# items: [{ts, prog, pid, bericht, verwerk, doel, doel_ip}] chronologisch; verwerk=False = context (na de snede, alleen vooruitlezen).
# staat (uit de cursor): {"verb": {sleutel: laatste ts}, "ok": {doel\0gebruiker: ts van de laatste ok}, "gui": {doel\0gebruiker\0van\0
# resultaat: ts van de laatst getelde factory-regel}, "pam": {doel\0prog: [[ts, pid], …] programmaregels vlak voor de snede die nog geen
# pam-regel ontdubbelden}}. Snoeien gebeurt per doel op de regeltijd (de hoogste verwerkte ts van dat doel in deze ronde), niet op de
# wandklok: een venster ver in het verleden (inhalen) of een toestel met een achterlopende klok houdt zo zijn staat tot de volgende ronde.
STAAT_MAX = 20000            # hoogstens zoveel sleutels per soort (de nieuwste blijven)
STAAT_TERUG_S = 31 * 86400   # een doel zonder verwerkte regels in deze ronde: zijn sleutels blijven tot nu − 31 d (TERUG_D ≤ 30)
STAAT_SNEDE_S = 60           # gui/pam: alleen regels tot zoveel vóór de snede gaan mee naar de volgende ronde


def _poging(item, e, resultaat=None, methode=None, gebruiker=None, n=1):
    return Poging(item["ts"], e.van, e.gebruiker if gebruiker is None else gebruiker, e.dienst, e.methode if methode is None else methode,
                  resultaat or e.resultaat, item["doel"], item.get("doel_ip"), item["bericht"], n, e.onbegrensd)


def _doel_verb(k):
    """'ssh|<doel>|<van>|<poort>' (ook 'ovpn|…') → doel; van en poort bevatten geen '|'."""
    return k.split("|", 1)[-1].rsplit("|", 2)[0]


def _doel_nul(k):
    return k.split("\0", 1)[0]


def _snoei(d, doel_van, hoogste, marge, nu):
    """Houd een sleutel zolang t ≥ (hoogste verwerkte ts van zijn doel in deze ronde) − marge; een doel zonder verwerkte regels houdt
    zijn sleutels tot nu − STAAT_TERUG_S. Hoogstens STAAT_MAX (de nieuwste)."""
    uit = {}
    for k, t in d.items():
        h = hoogste.get(doel_van(k))
        if (h is not None and t < h - marge) or (h is None and nu is not None and t < nu - STAAT_TERUG_S):
            continue
        uit[k] = t
    if len(uit) > STAAT_MAX:
        uit = dict(sorted(uit.items(), key=lambda kv: -kv[1])[:STAAT_MAX])
    return uit


def _verbinding(lijst):
    """De telling van één sshd-verbinding (§17.A2): Accepted = ok; Failed m≠none = mislukt (behalve publickey/hostbased als er een
    Accepted is); merktekens samen hoogstens één mislukt, alleen zonder telbare regel."""
    acc = [(it, e) for it, e in lijst if e.vorm == "ok"]
    fail = [(it, e) for it, e in lijst if e.vorm == "mislukt" and not (acc and e.methode == "sleutel")]
    uit = [_poging(it, e) for it, e in sorted(acc + fail, key=lambda x: x[0]["ts"])]
    if not uit:
        merk = [(it, e) for it, e in lijst if e.vorm == "merk"]
        if merk:
            it, e = merk[0]
            naam = next((x.gebruiker for _, x in merk if x.gebruiker), e.gebruiker)
            uit.append(_poging(it, e, "mislukt", "", naam))
    return uit


def combineer(items, staat=None, nu=None):
    """De pogingen van een reeks regels van één bron. Geeft {pogingen, verlengingen, staat, tel: {onbekend, zonder_aanmelding, niets,
    herkend}}. Puur: de staat gaat erin en komt (bijgewerkt) terug. nu (de wandklok) dient alleen als harde grens voor de sleutels van een
    doel zonder verwerkte regels in deze ronde."""
    oud = staat or {}
    staat = {"verb": dict(oud.get("verb") or {}), "ok": dict(oud.get("ok") or {}), "gui": dict(oud.get("gui") or {}),
             "pam": {k: [list(x) for x in v] for k, v in (oud.get("pam") or {}).items() if isinstance(v, list)}}
    tel = {"onbekend": 0, "zonder_aanmelding": 0, "herkend": 0}
    pogingen, verlengingen = [], []
    ssh, ovpn, gui, pve, pam, alg = {}, [], [], [], [], []
    hoogste = {}                                             # doel → de hoogste verwerkte ts in deze ronde (de snede)
    for it in items:
        if it.get("verwerk"):
            d = it.get("doel")
            hoogste[d] = it["ts"] if d not in hoogste else max(hoogste[d], it["ts"])
    for it in items:
        e = it.get("g")
        if e is None:
            continue
        tel["herkend"] += e.vorm not in ("onbekend",)
        if e.vorm == "onbekend":
            tel["onbekend"] += it["verwerk"]
        elif e.vorm == "geen_aanmelding":
            tel["zonder_aanmelding"] += it["verwerk"]
        elif e.dienst == "ssh" and e.vorm in ("ok", "mislukt", "merk"):
            ssh.setdefault(f"ssh|{it['doel']}|{e.van}|{e.poort}", []).append((it, e))
        elif e.vorm.startswith("ovpn_"):
            ovpn.append((it, e))
        elif e.vorm == "authgui" or (e.dienst == "webgui" and e.vorm in ("ok", "mislukt")):
            gui.append((it, e))
        elif e.vorm == "pve_ok" or (e.dienst in ("proxmox", "pbs") and e.vorm == "mislukt"):
            pve.append((it, e))
        elif e.vorm == "pam":
            pam.append((it, e))
        elif e.vorm in ("ok", "mislukt"):
            if e.dienst not in ("ssh",):
                alg.append((it, e))
            if it["verwerk"]:
                pogingen.append(_poging(it, e))
    pogingen += _comb_ssh(ssh, staat)
    pogingen += _comb_ovpn(ovpn, staat)
    pogingen += _comb_gui(gui, staat, hoogste)
    p, v = _comb_pve(pve, staat)
    pogingen += p
    verlengingen += v
    pogingen += _comb_pam(pam, alg, staat, hoogste)
    # oude sleutels vergeten op de regeltijd van hun doel (de 300-s-regel en de 20-min-regel gelden per regeltijd)
    staat["verb"] = _snoei(staat["verb"], _doel_verb, hoogste, 3600, nu)
    staat["ok"] = _snoei(staat["ok"], _doel_nul, hoogste, 86400, nu)
    staat["gui"] = _snoei(staat["gui"], _doel_nul, hoogste, STAAT_SNEDE_S, nu)
    pst = {}
    for k, lijst in staat["pam"].items():
        h = hoogste.get(_doel_nul(k))
        grens = h - STAAT_SNEDE_S if h is not None else (nu - STAAT_TERUG_S if nu is not None else None)
        houd = [x for x in lijst if grens is None or x[0] >= grens]
        if houd:
            pst[k] = houd[-200:]
    staat["pam"] = pst
    for k in ("gui", "pam"):
        if not staat[k]:
            del staat[k]
    return {"pogingen": sorted(pogingen, key=lambda x: x.ts), "verlengingen": verlengingen, "staat": staat, "tel": tel}


def _splits_verbindingen(sleutel, lijst, verb):
    """Eén sleutel (doel, ip, poort) kan na een pauze van > 300 s een nieuwe verbinding zijn (hergebruik van de poort)."""
    delen, huidig, vorige = [], [], verb.get(sleutel)
    for it, e in lijst:
        if huidig and it["ts"] - huidig[-1][0]["ts"] > VERGEET_S:
            delen.append(huidig)
            huidig = []
        huidig.append((it, e))
    if huidig:
        delen.append(huidig)
    return delen, vorige


def _comb_ssh(ssh, staat):
    uit, verb = [], staat["verb"]
    for k, lijst in ssh.items():
        delen, vorige = _splits_verbindingen(k, lijst, verb)
        for deel in delen:
            eerste = deel[0][0]
            laatste_ts = max(it["ts"] for it, _ in deel)
            if vorige is not None and eerste["ts"] - vorige <= VERGEET_S:
                verb[k] = max(vorige, laatste_ts)            # hoort bij een verbinding die al geteld is
                vorige = verb[k]
                continue
            if not eerste["verwerk"]:
                continue                                      # begint na de snede: de volgende ronde
            uit += _verbinding(deel)
            verb[k] = laatste_ts
            vorige = laatste_ts
    return uit


def _comb_ovpn(lijst, staat):
    """§17.A3: één aanmelding per Peer-regel; het resultaat uit de scriptregel van dezelfde gebruiker binnen ±10 s, of uit SENT CONTROL op
    hetzelfde ip:poort; de gebruiker uit de deferred-regel als die er is. Zonder script en zonder CONTROL: ok met certificaat."""
    uit, verb = [], staat["verb"]
    per_ep = {}
    scripts = [(it, e) for it, e in lijst if e.vorm == "ovpn_script"]
    for it, e in lijst:
        if e.vorm in ("ovpn_deferred", "ovpn_control"):
            per_ep.setdefault((e.van, e.poort), []).append((it, e))
    for it, e in lijst:
        if e.vorm != "ovpn_peer":
            continue
        k = f"ovpn|{it['doel']}|{e.van}|{e.poort}"
        vorige = verb.get(k)
        if vorige is not None and it["ts"] - vorige <= VERGEET_S:
            continue
        if not it["verwerk"]:
            continue
        rond = [x for x in per_ep.get((e.van, e.poort), []) if abs(x[0]["ts"] - it["ts"]) <= 60]
        defer = next((x for _, x in rond if x.vorm == "ovpn_deferred"), None)
        naam = defer.gebruiker if defer is not None else e.gebruiker
        script = next((x for sit, x in scripts if abs(sit["ts"] - it["ts"]) <= OVPN_VENSTER_S and x.gebruiker is not None
                       and naam is not None and x.gebruiker == naam), None)
        if script is None:
            script = next((x for sit, x in scripts if abs(sit["ts"] - it["ts"]) <= OVPN_VENSTER_S and x.gebruiker is None), None)
        control = next((x for _, x in rond if x.vorm == "ovpn_control"), None)
        if script is not None:
            res, methode = script.resultaat, "wachtwoord"
        elif control is not None:
            res, methode = control.resultaat, "wachtwoord" if defer is not None else "certificaat"
        else:
            res, methode = "ok", "wachtwoord" if defer is not None else "certificaat"
        uit.append(Poging(it["ts"], e.van, naam or "", "openvpn", methode, res, it["doel"], it.get("doel_ip"), it["bericht"], 1))
        verb[k] = it["ts"]
    return uit


def _comb_gui(lijst, staat, hoogste):
    """authgui-regels tellen niet als er voor dezelfde (gebruiker, ip, resultaat) een WebGui-regel van de factory binnen 5 s ligt, ook een
    die de vorige ronde telde (staat 'gui': de snede kan tussen de twee regels vallen, §17.A2)."""
    uit, vorig = [], staat["gui"]
    fac = [(it, e) for it, e in lijst if e.vorm != "authgui"]
    for it, e in lijst:
        if not it["verwerk"]:
            continue
        k = "\0".join((str(it["doel"]), str(e.gebruiker), str(e.van), e.resultaat))
        if e.vorm == "authgui":
            if any(abs(fit["ts"] - it["ts"]) <= GUI_VENSTER_S and f.gebruiker == e.gebruiker and f.van == e.van and f.resultaat == e.resultaat
                   for fit, f in fac) or (k in vorig and abs(vorig[k] - it["ts"]) <= GUI_VENSTER_S):
                continue
            uit.append(_poging(it, e))
        else:
            uit.append(_poging(it, e))
            if it["ts"] >= hoogste.get(it["doel"], it["ts"]) - STAAT_SNEDE_S:
                vorig[k] = max(vorig.get(k, it["ts"]), it["ts"])
    return uit


def _comb_pve(lijst, staat):
    """§17.A7/A8: een ok telt alleen als de vorige ok voor (doel, gebruiker) > 20 min eerder lag (latere ok's verlengen alleen 'laatst');
    ok gevolgd door een failure voor hetzelfde paar binnen 2 min = 0 ok (TFA stap 1). Failures tellen altijd."""
    uit, verl, ok = [], [], staat["ok"]
    for i, (it, e) in enumerate(lijst):
        if e.vorm != "pve_ok":
            if it["verwerk"]:
                uit.append(_poging(it, e))
            continue
        if not it["verwerk"]:
            continue
        k = f"{it['doel']}\0{e.gebruiker}"
        tfa = any(x.vorm == "mislukt" and x.gebruiker == e.gebruiker and x.dienst == e.dienst and 0 <= jt["ts"] - it["ts"] <= PVE_TFA_S
                  for jt, x in lijst[i + 1:])
        if tfa:
            continue
        vorige = ok.get(k)
        ok[k] = max(it["ts"], vorige or 0)
        if vorige is not None and it["ts"] - vorige <= PVE_SESSIE_S:
            verl.append(_poging(it, e, n=0))
            continue
        uit.append(_poging(it, e))
    return uit, verl


def _comb_pam(pam, alg, staat, hoogste):
    """§17.A18: een pam_unix(<svc>:auth)-regel telt niet als er één regel van het programma zelf bij hoort (zelfde pid, of zonder pid
    binnen 2 s); elke programmaregel ontdubbelt hoogstens één pam-regel. Ook over rondes heen (§17.A2): de programmaregels van vlak vóór
    de vorige snede die nog niets ontdubbelden, staan in de staat 'pam' (zelfde pid binnen 60 s, of zonder pid binnen 2 s)."""
    uit, gebruikt, vorig = [], set(), staat["pam"]
    for it, e in pam:
        if not it["verwerk"]:
            continue
        paar = None
        for j, (ait, a) in enumerate(alg):
            if j in gebruikt or ait.get("prog") != it.get("prog"):
                continue
            if (it.get("pid") is not None and ait.get("pid") == it.get("pid")) or \
               (it.get("pid") is None and abs(ait["ts"] - it["ts"]) <= PAM_VENSTER_S):
                paar = j
                break
        if paar is not None:
            gebruikt.add(paar)
            continue
        lijst = vorig.get("\0".join((str(it["doel"]), str(it.get("prog")))), [])
        oud = next((i for i, (ts, pid) in enumerate(lijst) if (it.get("pid") is not None and pid == it.get("pid") and abs(ts - it["ts"]) <= 60)
                    or (it.get("pid") is None and abs(ts - it["ts"]) <= PAM_VENSTER_S)), None)
        if oud is not None:
            del lijst[oud]
            continue
        uit.append(_poging(it, e))
    for j, (ait, a) in enumerate(alg):
        if ait["verwerk"] and j not in gebruikt and ait["ts"] >= hoogste.get(ait["doel"], ait["ts"]) - STAAT_SNEDE_S:
            vorig.setdefault("\0".join((str(ait["doel"]), str(ait.get("prog")))), []).append([ait["ts"], ait.get("pid")])
    return uit


# ---------------------------------------------------------------- gebruikersnamen (§17.B1)
GANGBAAR = frozenset("""root admin administrator user test guest pi ubuntu oracle postgres ftp support debian centos ec2-user azureuser
mysql git www-data nobody operator service monitor backup demo default sysadmin webmaster info mail apache nginx tomcat jenkins
hadoop ansible vagrant docker deploy dev developer manager staff student teacher temp tmp guest1 user1 test1 testuser admin1 sa
postmaster usuario usuario1 adm uucp ftpuser anonymous ubnt cisco telnet supervisor system 1234 shell dbadmin odoo minecraft
steam ts3 teamspeak elastic kafka zabbix nagios git-user gitlab bitcoin solana sol validator""".split())
_VERDACHT = (" from ", " port ", " at ", " msg=", " rhost=", " user=")
_VORM_OK = re.compile(r"[A-Za-z0-9._@\-+$]*")
_REALM = re.compile(r"[^@\s]{1,32}@(?:pam|pve|pbs|[A-Za-z0-9_-]{1,32})")
_TOKEN_ID = re.compile(r"[^@\s!]{1,32}@[A-Za-z0-9_-]{1,32}![A-Za-z0-9_.-]{1,64}")
_MARKER = re.compile(r"«(?:geheim·[0-9a-f]{4}(?:·zwak)?|leeg|\d+ tekens·[0-9a-f]{6})»")


def is_merkteken(v):
    return isinstance(v, str) and _MARKER.fullmatch(v) is not None


def verdacht(naam):
    """§17.A1: een naam met ' from ', ' port ', ' at ' (ook ' msg=', ' rhost=', ' user=') of een IP-adres erin."""
    s = str(naam or "")
    return any(x in s for x in _VERDACHT) or heeft_ip(s)


def _entropisch(v):
    try:
        from ..configuratie.geheim import _entropisch as ent
        return ent(v)
    except Exception:
        return False


def lijkt_wachtwoord(naam, dienst=""):
    """De vormregel (ontwerp §5.1 punt 3): een teken buiten [A-Za-z0-9._@-+$], of hoofdletters én kleine letters én cijfers samen (bij
    proxmox/pbs en een realm alleen het deel vóór '@'), of > 32 tekens, of de entropieregel van ext56."""
    if len(naam) > 32 or not _VORM_OK.fullmatch(naam):
        return True
    deel = naam.split("@", 1)[0] if dienst in ("proxmox", "pbs") and _REALM.fullmatch(naam) else naam
    if re.search(r"[A-Z]", deel) and re.search(r"[a-z]", deel) and re.search(r"[0-9]", deel):
        return True
    return _entropisch(naam)


def naam_schoon(naam):
    return schoon(naam).strip()


def gebruiker_veilig(naam, resultaat, geheimen=(), gekend=(), van_publiek=False, bron="", doel="", van="", redactor=None, dienst=""):
    """§17.B1 (puur): de naam zoals ze bewaard en getoond mag worden, of een merkteken «geheim·xxxx» (HMAC met het zout van ext56, reikwijdte
    'aanm' + f'{bron}/{doel}/{van}'). Geeft (tekst, verdacht: bool). Onbekend/leeg → ''."""
    if naam is None:
        return "", False
    s = naam_schoon(naam)
    if not s:
        return "", False

    def merk():
        if redactor is None:
            return "«geheim·0000»"
        return redactor.merk("aanm", f"{bron}/{doel}/{van}", s)

    if s in geheimen or naam in geheimen:
        return merk(), False
    if verdacht(s):
        return merk(), True
    if len(s) > MAX_NAAM:
        return merk(), False
    if resultaat == "ok":
        return s, False
    if dienst in ("proxmox", "pbs") and _TOKEN_ID.fullmatch(s):
        return s, False
    if s.isdigit() and len(s) >= 4:
        return merk(), False
    if s.lower() in gekend:
        return s, False
    if dienst in ("proxmox", "pbs") and _REALM.fullmatch(s) and s.split("@", 1)[0].lower() in gekend:
        return s, False
    if van_publiek and not lijkt_wachtwoord(s, dienst):
        return s, False
    return merk(), False


# ---------------------------------------------------------------- voorbeeld (§17.B2)
_KV = re.compile(r"(?i)\b(pass|passwd|password|pwd|token|key|secret|auth)(=|: ?)([^\s&;,'\"]+)")


def _url_vervang(v, merk):
    try:
        from ..configuratie.geheim import _url_vervang as uv
        return uv(v, merk)
    except Exception:
        return v


def voorbeeld_veilig(regel, ruwe_naam, veilige_naam, resultaat, geheimen=(), merk=None, onbegrensd=False):
    """De voorbeeldregel: leeg bij mislukt zonder gevonden naam, en bij mislukt als de algemene parser de naam niet uit een begrensd
    veld haalde (onbegrensd: de rest van het getypte veld kan een wachtwoord zijn, §17.B2); elk voorkomen van de ruwe naam (ook tussen
    aanhalingstekens of ge-escapet) vervangen door de bewaarde vorm; dan URL's (userinfo, geheime queryparameters) en key=value-paren met
    pass/token/key/… als merkteken; geheimen uit de env ook; ≤ 200 tekens."""
    t = schoon(regel, MAX_BERICHT)
    if resultaat == "mislukt" and (not ruwe_naam or onbegrensd):
        return ""
    merk = merk or (lambda w: "«geheim·0000»")
    if ruwe_naam:
        rn = schoon(ruwe_naam)
        vormen = {rn, ruwe_naam, rn.strip()}
        for q in ("'", '"'):
            vormen.add(rn.replace(q, "\\" + q))
        vormen.add(rn.replace("\\", "\\\\"))
        for v in sorted((x for x in vormen if x), key=len, reverse=True):
            if v != veilige_naam:
                t = t.replace(v, veilige_naam)
    for w in sorted((x for x in geheimen if x and len(x) >= 4), key=len, reverse=True):
        if w in t:
            t = t.replace(w, merk(w))
    t = _url_vervang(t, merk)
    t = _KV.sub(lambda m: m.group(1) + m.group(2) + (m.group(3) if is_merkteken(m.group(3)) else merk(m.group(3))), t)
    return t[:MAX_VOORBEELD]
