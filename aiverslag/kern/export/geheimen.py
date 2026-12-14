# kern/export/geheimen.py — geheimenscanner (ext42): de laatste poort vóór het zippen van een exportpakket. Elke treffer
# blokkeert de export. Zoekt (1) de exacte waarden van elke geheime instelling (env + /etc/aiverslag.env + VAPID-sleutel) en
# (2) patronen: API-sleutels, JWT's, OAuth-tokens, wachtwoorden, private keys, certificaten, wachtwoordhashes, WireGuard-sleutels.
# Het rapport toont nooit de waarde zelf: soort, bestand, regel, lengte, sha256[:12] en bij een patroon de eerste 4 tekens (het
# vaste voorvoegsel zoals 'AKIA', 'eyJh', 'pass'); van de waarde van een geheime instelling geen enkel teken.
import os, re, json, hashlib

# ext54: COMMUNITY (V5_SNMP_COMMUNITY: wie ze kent, leest elk v2c-toestel); de SNMPv3-wachtwoorden heten …PASS
# ext59: WACHTWOORD (V5_SMTP_WACHTWOORD; ook BACKUP_WACHTWOORD, dat het register al geheim noemde)
GEHEIM_SLEUTEL = re.compile(r"(KEY|SECRET|PASS|PASSWORD|WACHTWOORD|TOKEN|HASH|PRIVATE|PSK|CREDENTIAL|AUTH|COMMUNITY)", re.I)
NIET_GEHEIM = {"OPN_API_USER", "MALTRAIL_USER", "CS_MACHINE", "V5_ABUSEIPDB_URL", "V5_GREYNOISE_URL", "KENNIS_IN_PROMPT",
               "WEB_CSRF_KOP", "V3_HOOG_PRIO", "KENNIS_MAX_TEKENS", "V5_SNMP_AUTHPROT"}

# ext56: een merkteken van het configuratiebeheer (kern/configuratie/geheim.py) staat in de plaats van een geheim; het is zelf geen
# geheim en mag een export niet blokkeren ('password = «geheim·1a2b»')
MERKTEKEN = r"«(?:geheim·[0-9a-f]{4}(?:·zwak)?|leeg|\d+ tekens·[0-9a-f]{6})»"

PATRONEN = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("certificaat", re.compile(r"-----BEGIN (?:CERTIFICATE|X509 CRL|CERTIFICATE REQUEST|TRUSTED CERTIFICATE)-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("aws_sleutel", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_sleutel", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("oauth_google", re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}")),
    ("stripe_sleutel", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("bearer_token", re.compile(r"\b[Bb]earer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    ("oauth_token", re.compile(r"""(?i)["']?(?:access|refresh|id)_token["']?\s*[:=]\s*["']?[A-Za-z0-9\-._~+/]{12,}""")),
    ("api_sleutel", re.compile(r"""(?i)\b(?:api[_-]?key|apikey|api[_-]?secret|x-api-key|client[_-]?secret)["']?\s*[:=]\s*["']?[A-Za-z0-9\-._~+/=]{16,}""")),
    ("wachtwoord", re.compile(r"""(?i)\b(?:password|passwd|pwd|wachtwoord|passphrase)["']?\s*[:=]\s*["']?(?!\*\*\*|<|\{|null|none|""|"""
                              + MERKTEKEN + r""")[^\s"',;}{]{4,}""")),
    ("url_met_wachtwoord", re.compile(r"\b[a-z][a-z0-9+.-]{1,15}://[^\s/:@]{1,64}:[^\s/@]{3,128}@[^\s/]{3,}")),
    ("wachtwoordhash", re.compile(r"\$(?:2[aby]|5|6|y|argon2id|argon2i|scrypt)\$[^\s\"',]{20,}")),
    ("wireguard_sleutel", re.compile(r"""(?i)(?:privkey|private[_ ]?key|psk|preshared[_ ]?key)["']?\s*[:=]\s*["']?[A-Za-z0-9+/]{42,43}=""")),
    ("otp_seed", re.compile(r"""(?i)\botp_seed["']?\s*[:=]\s*["']?[A-Z2-7]{16,}""")),
    ("opnsense_sleutel", re.compile(r"""(?i)\b(?:opn_)?(?:key|secret)["']?\s*[:=]\s*["']?[A-Za-z0-9+/]{60,}={0,2}""")),
]


def _env_bestand(pad):
    uit = {}
    try:
        with open(pad, encoding="utf-8", errors="replace") as f:
            for regel in f:
                m = re.match(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", regel)
                if m:
                    w = m.group(2)
                    if len(w) >= 2 and w[0] == w[-1] and w[0] in "\"'":
                        w = w[1:-1]
                    uit[m.group(1)] = w
    except OSError:
        pass
    return uit


# ext45: inloggegevens IN een instelling — "gebruiker:wachtwoord@host" in V5_SWITCHES (die weigert dat, maar de waarde staat dan wel
# in /etc/aiverslag.env) of "https://gebruiker:wachtwoord@host" in een URL. Het wachtwoord is een geheim, de instelling heet er niet naar.
_INLOG_URL = re.compile(r"//([^/@\s:]*):([^/@\s]*)@")
_INLOG_LIJST = re.compile(r"(?:^|(?<=[,;\s]))([^,;\s/@:]*):([^,;\s]*)@")
MIN_LENGTE = {"V5_SWITCH_PASS": 6}       # Easy Smart-wachtwoorden zijn vaak kort; korter dan 6 (bv. 'admin') is te algemeen om op te zoeken


def inlog_wachtwoorden(v):
    """De wachtwoorden uit 'gebruiker:wachtwoord@…' in een instellingswaarde (leeg als er geen zijn)."""
    if not isinstance(v, str) or "@" not in v or ":" not in v:
        return []
    rx = _INLOG_URL if "://" in v else _INLOG_LIJST
    return [m.group(2) for m in rx.finditer(v) if m.group(2)]


def zonder_inlog(v):
    """De instellingswaarde met '***@' in plaats van 'gebruiker:wachtwoord@' (voor config.json in een export)."""
    if not isinstance(v, str) or "@" not in v or ":" not in v:
        return v
    if "://" in v:
        return _INLOG_URL.sub("//***@", v)
    return _INLOG_LIJST.sub("***@", v)


def kern_van(w):
    """Het eigenlijke geheim in een waarde: van een URL alles behalve schema en host (de userinfo tot de laatste @, het pad, de query) —
    schema en host deelt ze met gewone instellingen —, anders de hele waarde (ext47)."""
    w = str(w or "")
    m = re.match(r"[A-Za-z][A-Za-z0-9+.-]{0,15}://", w)
    if not m:
        return w
    ui, at, na = w[m.end():].rpartition("@")             # zonder @: ui = at = "", na = alles na ://
    host, sep, pad = na.partition("/")
    return (ui + "@" if at else "") + (sep + pad if sep else "")


def vensters(geheimen, n=12, min_lengte=6):
    """Elk stuk van n tekens van de kern van elk geheim (een kortere kern: in zijn geheel) — wat nooit in een antwoord of een melding
    mag staan, ook niet half (ext47)."""
    uit = set()
    for g in geheimen:
        k = kern_van(g)
        if len(k) < min_lengte:
            continue
        uit.update([k] if len(k) <= n else (k[i:i + n] for i in range(len(k) - n + 1)))
    return uit


def _min_lengte(k):
    return next((n for p, n in MIN_LENGTE.items() if k.startswith(p)), 8)


# ext59: een community is een geheim vanaf 4 tekens (zoals kern/passief/veilig.Veilig), elke community van een lijst apart. Korter dan
# KORT telt alleen als los woord (niet midden in een ander woord), zodat een export niet blokkeert op gewone tekst; de bekende
# standaarden (ALGEMEEN) raadt iedereen en zijn geen geheim om op te zoeken.
COMMUNITY_MIN = 4
KORT = 8
ALGEMEEN = {"public", "private"}


def is_community(naam):
    return str(naam or "").split(" ", 1)[0].upper().endswith("COMMUNITY")


def communities(v):
    """De communities van een …_COMMUNITY-waarde (één of een lijst met ',' of ';'), elk vanaf COMMUNITY_MIN tekens, zonder ALGEMEEN."""
    return [w for w in (x.strip() for x in re.split(r"[,;]", str(v or ""))) if len(w) >= COMMUNITY_MIN and w.lower() not in ALGEMEEN]


def komt_voor(w, naam, tekst, hoofdletters=True):
    """Staat geheime waarde w (van instelling naam) in tekst? Een korte community (< KORT tekens) alleen als los woord."""
    if not w:
        return False
    if not hoofdletters:
        w, tekst = w.lower(), tekst.lower()
    if w not in tekst:
        return False
    if len(w) < KORT and is_community(naam):
        return re.search(r"(?<![A-Za-z0-9_])" + re.escape(w) + r"(?![A-Za-z0-9_])", tekst) is not None
    return True


def geheime_waarden(env=None, envbestand=None, extra_bestanden=()):
    """De exacte waarden (≥ 8 tekens; switchwachtwoorden ≥ 6) van alles wat op een geheim lijkt: {waarde: naam}; ook wachtwoorden
    die als 'gebruiker:wachtwoord@' in een andere instelling staan, en elke community van een …_COMMUNITY-waarde apart (ook uit een lijst
    met ',' of ';'), vanaf 4 tekens (komt_voor() zoekt een korte als los woord)."""
    env = dict(os.environ if env is None else env)
    env.update({k: v for k, v in _env_bestand(envbestand or os.environ.get("AIV_ENV") or "/etc/aiverslag.env").items() if k not in env})
    uit = {}
    for k, v in env.items():
        if k in NIET_GEHEIM or not v:
            continue
        for w in inlog_wachtwoorden(v):
            if len(w) >= 6:
                uit[w] = k + " (inlog)"
        if is_community(k):
            # ext59: één community of een komma-lijst (V5_TRAP_COMMUNITY): elke community apart, vanaf COMMUNITY_MIN tekens
            for w in communities(v):
                uit[w] = k
            continue
        if len(v) < _min_lengte(k):
            continue
        if GEHEIM_SLEUTEL.search(k):
            uit[v] = k
    for p in extra_bestanden:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                t = f.read()
            for blok in re.findall(r"-----BEGIN [A-Z ]+-----[\s\S]+?-----END [A-Z ]+-----", t):
                kern = "".join(blok.splitlines()[1:-1]).strip()
                if len(kern) >= 16:
                    uit[kern[:64]] = os.path.basename(p)
        except OSError:
            pass
    return uit


def _sha(x):
    return hashlib.sha256(x.encode("utf-8", "replace")).hexdigest()


def uitzonderingen(pad):
    try:
        with open(pad, encoding="utf-8") as f:
            d = json.load(f)
        return {x["sha256"] for x in d if isinstance(x, dict) and x.get("sha256")} if isinstance(d, list) else set()
    except (OSError, ValueError):
        return set()


_UNIE = []


def _unie():
    """Alle patronen in één regex: een snelle voorselectie per regel. Een treffer van een patroon op een regel is altijd ook een
    treffer van de unie op die regel, dus de voorselectie laat niets door de mazen glippen; ze bespaart alleen de 18 afzonderlijke
    zoekopdrachten op de (meeste) regels zonder treffer."""
    if not _UNIE:
        delen = []
        for _, rx in PATRONEN:
            p = rx.pattern
            if p.startswith("(?i)"):
                p = "(?i:" + p[4:] + ")"
            elif rx.flags & re.I:
                p = "(?i:" + p + ")"
            delen.append("(?:" + p + ")")
        _UNIE.append(re.compile("|".join(delen)))
    return _UNIE[0]


def scan_tekst(tekst, bestand="?", waarden=None, uitz=None):
    bevindingen = []
    uitz = uitz or set()
    waarden = waarden or {}
    unie = _unie()
    for nr, regel in enumerate(tekst.splitlines(), 1):
        if not unie.search(regel) and not any(w and w in regel for w in waarden):
            continue
        for w, naam in waarden.items():
            if komt_voor(w, naam, regel):
                h = _sha(w)
                if h not in uitz:
                    bevindingen.append({"bestand": bestand, "regel": nr, "soort": "instelling:" + naam, "lengte": len(w), "sha256": h,
                                        "voorvertoning": "…"})          # van een echte instelling geen enkel teken tonen
        for soort, rx in PATRONEN:
            for m in rx.finditer(regel):
                t = m.group(0)
                h = _sha(t)
                if h in uitz:
                    continue
                bevindingen.append({"bestand": bestand, "regel": nr, "soort": soort, "lengte": len(t), "sha256": h,
                                    "voorvertoning": t[:4] + "…"})
    return bevindingen


# velden in JSON die per definitie een geheim bevatten (de waarde wordt gemeld als ze op een echte waarde lijkt)
GEHEIME_VELDEN = {"password", "passwd", "pwd", "wachtwoord", "passphrase", "secret", "client_secret", "secret_key", "api_key", "apikey", "api_secret",
                  "private_key", "privkey", "privatekey", "token", "access_token", "refresh_token", "id_token", "auth_token", "bearer", "authorization",
                  "psk", "preshared_key", "pre_shared_key", "otp_seed", "otp_uri", "credential", "credentials", "session_key", "cookie"}
_PLAATSHOUDER = re.compile(r"^(\*+|x+|<[^>]*>|\{\{.*\}\}|null|none|false|true|redacted|verborgen|geheim|weggelaten|\.\.\.|…|-+|"
                           + MERKTEKEN + r")$", re.I)


def _geheim_veld(k):
    k = str(k or "").strip().lower().replace("-", "_")
    return k in GEHEIME_VELDEN or (k.endswith(("_password", "_passwd", "_secret", "_token", "_apikey", "_api_key", "_private_key", "_psk"))
                                   and not k.endswith(("_tokens", "_token_count")))


def _strings(x, diepte=0):
    """Elke string in een JSON-waarde (sleutels en waarden), ook in JSON die zelf als string is ingebed (tot 3 niveaus), plus
    'sleutel=waarde' per veld — zo ontsnapt een geheim niet aan de patronen door JSON-escaping (\\" en \\\\)."""
    if diepte > 40:
        return
    if isinstance(x, dict):
        for k, v in x.items():
            yield "tekst", str(k), None
            if isinstance(v, str):
                yield "paar", f"{k}={v}", str(k)
            yield from _strings(v, diepte + 1)
    elif isinstance(x, list):
        for v in x[:5000]:
            yield from _strings(v, diepte + 1)
    elif isinstance(x, str):
        yield "tekst", x, None
        s = x.strip()
        if diepte < 30 and len(s) >= 2 and s[0] in "{[" and s[-1] in "}]":
            try:
                yield from _strings(json.loads(s), diepte + 10)
            except ValueError:
                pass


_ESCAPE = re.compile(r'[\x00-\x1f"\\]')


def _letterlijk(s):
    """Staat deze string ongewijzigd (zonder JSON-escapes, ook met ensure_ascii) tussen aanhalingstekens in de ruwe JSON? Dan heeft de
    ruwe scan precies deze tekens al gezien en hoeft de gedecodeerde scan hem niet opnieuw te doen."""
    return s.isascii() and not _ESCAPE.search(s)


def scan_json(tekst, bestand="?", waarden=None, uitz=None):
    """De gedecodeerde inhoud van een .json-bestand of elke regel van een .jsonl-bestand scannen (aanvulling op scan_tekst)."""
    uitz = uitz or set()
    regels = tekst.splitlines() if bestand.endswith(".jsonl") else [tekst]
    uit = []
    for nr, regel in enumerate(regels, 1):
        try:
            data = json.loads(regel)
        except ValueError:
            continue
        blok = []
        for soort, s, sleutel in _strings(data):
            if soort == "paar":
                v = s.split("=", 1)[1]
                if _geheim_veld(sleutel) and len(v) >= 8 and not re.search(r"\s", v) and not _PLAATSHOUDER.match(v) and not v.isdigit():
                    h = _sha(v)
                    if h not in uitz:
                        uit.append({"bestand": bestand, "regel": nr, "soort": "veld:" + str(sleutel)[:40], "lengte": len(v), "sha256": h,
                                    "voorvertoning": "…"})
                if _letterlijk(sleutel) and _letterlijk(v):
                    continue            # staat als "sleutel": "waarde" letterlijk in de ruwe regel, die scan_tekst al zag
            elif _letterlijk(s):
                continue                # idem: geen escapes, dus dezelfde tekens tussen dezelfde aanhalingstekens in de ruwe regel
            blok.append(s)
        # alle strings van deze JSON-regel in één keer: scan_tekst werkt per regel, dus elke string blijft apart gescand
        for b in scan_tekst("\n".join(blok), bestand, waarden, uitz):
            b["regel"] = nr
            uit.append(b)
    return uit


def scan(pad, waarden=None, uitz_pad=None, max_bevindingen=200):
    """Scant een bestand of een map (recursief): de ruwe tekst én, voor .json/.jsonl, elke gedecodeerde string. Geeft {'ok',
    'bestanden', 'bevindingen': […]} (sha256 afgekapt op 12; dezelfde treffer op dezelfde regel één keer)."""
    if waarden is None:
        waarden = geheime_waarden()
    uitz = uitzonderingen(uitz_pad) if uitz_pad else set()
    bestanden = []
    if os.path.isdir(pad):
        for wortel, _, namen in os.walk(pad):
            for n in sorted(namen):
                bestanden.append(os.path.join(wortel, n))
    else:
        bestanden = [pad]
    bev, gezien = [], set()
    for p in bestanden:
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                t = f.read()
        except OSError:
            continue
        rel = os.path.relpath(p, pad) if os.path.isdir(pad) else os.path.basename(p)
        gevonden = scan_tekst(t, rel, waarden, uitz)
        if rel.endswith((".json", ".jsonl")):
            gevonden += scan_json(t, rel, waarden, uitz)
        for b in gevonden:
            k = (b["bestand"], b["regel"], b["soort"], b["sha256"])
            if k not in gezien:
                gezien.add(k)
                bev.append(b)
        if len(bev) >= max_bevindingen:
            break
    for b in bev:
        b["sha256_kort"] = b["sha256"][:12]
    return {"ok": not bev, "bestanden": len(bestanden), "n": len(bev), "bevindingen": bev[:max_bevindingen]}


def sleutelbestanden():
    """Bestanden met eigen sleutels waarvan de inhoud nooit in een export mag: de VAPID-sleutel (webpush) en de sleutel van de
    inspecteur."""
    uit = []
    for p in (os.environ.get("PUSH_KEYFILE"),):
        if p and os.path.isfile(p):
            uit.append(p)
    try:
        from ..inspecteur import transport
        p = transport.sleutel_pad()
        if os.path.isfile(p):
            uit.append(p)
    except Exception:
        pass
    return uit


def openbaar(rapport):
    """Rapport zonder volledige hash (voor de GUI/het pakket)."""
    r = dict(rapport)
    r["bevindingen"] = [{k: v for k, v in b.items() if k != "sha256"} for b in rapport.get("bevindingen", [])]
    return r
