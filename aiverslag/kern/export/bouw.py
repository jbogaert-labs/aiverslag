# kern/export/bouw.py — de inhoud van een exportpakket (ext42): momentopname van de databanken en de JSONL/JSON-bestanden.
# Alles leest uit een momentopname (sqlite-backup-API) zodat het pakket consistent is en de 10-minutentaak niet hindert.
import os, re, json, time, sqlite3, hashlib
from collections import Counter

from .. import E, EI  # noqa: F401
from . import schema as schema_mod, teksten

LIMIETEN = {"items": 20000, "historiek": 20000, "oordelen": 20000, "oordeel_log": 50000, "incidenten": 5000, "detecties": 20000,
            "blokkades": 20000, "bewijsmodel": 150000, "analist": 50000, "tekst": 1500, "signalen": 40, "sig_bewijs": 8,
            "bewijs_per": 60, "prompt_tekens": 12000, "meldbeleid": 20000}
OPTIE_PREFIX = ("V3_", "V4_", "V5_", "INZ_", "MELD_", "HUNT_", "INV_", "CHAT_", "LLM_", "KENNIS_", "CONTEXT_", "TRIAGE_", "PCAP_",
                "BEWIJS_", "MODEL", "OLLAMA", "SSE_", "WEB_", "RUN_", "EXPLORE_", "ANALYSE_", "L_MAX", "CAP", "TZ", "AGG_", "STALE_",
                "P2P_", "RISICO_", "LOG_", "PROTECT_", "OWN_DNS", "WAN_IP", "DOMEINEN", "NETWORK_NOTES", "AIV_DATA", "GUI")


class Doorgeven:
    """Geen anonimisering: alles ongewijzigd."""
    actief = False

    def waarde(self, x, sleutel=None, velden=True):
        return x

    def tekst(self, x):
        return x

    def ip(self, x):
        return x


def _iso(ts):
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(int(ts))) if ts else None
    except (TypeError, ValueError, OverflowError):
        return None


def _j(x, d=None):
    if isinstance(x, (list, dict)):
        return x
    try:
        return json.loads(x) if x else d
    except (TypeError, ValueError):
        return d


def _clip(s, n):
    if not isinstance(s, str):
        return s
    return s if len(s) <= n else s[: n - 1] + "…"


class Schrijver:
    def __init__(self, ctx, naam, limiet):
        limiet = min(limiet, (ctx.get("lim_bestand") or {}).get(naam, limiet))     # na een te groot pakket: precies zoveel regels als past
        self.ctx, self.naam, self.limiet = ctx, naam, limiet
        self.pad = os.path.join(ctx["map"], naam)
        os.makedirs(os.path.dirname(self.pad), exist_ok=True)
        self.f = open(self.pad, "w", encoding="utf-8")
        self.n = self.weg = self.bytes = 0
        self.tot = []                                     # cumulatieve grootte na elke regel (om bij inkorten exact te kunnen afkappen)

    def regel(self, obj):
        if self.n >= self.limiet:
            self.weg += 1
            return False
        obj = self.ctx["anon"].waarde(obj)
        r = json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str) + "\n"
        self.f.write(r)
        self.n += 1
        self.bytes += len(r.encode("utf-8"))
        self.tot.append(self.bytes)
        return True

    def sluit(self):
        self.f.close()
        self.ctx["tellingen"][self.naam] = {"regels": self.n, "afgekapt": self.weg}
        self.ctx.setdefault("groottes", {})[self.naam] = self.tot


def _schrijf_json(ctx, naam, obj, anonimiseer=True, velden=True):
    p = os.path.join(ctx["map"], naam)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if anonimiseer:
        obj = ctx["anon"].waarde(obj, velden=velden)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1, default=str)
    ctx["tellingen"][naam] = {"bytes": os.path.getsize(p)}


# ---------------------------------------------------------------- momentopname
def momentopname(tmp):
    """Kopie van inzicht.db en verslag2.db (backup-API) naar tmp. Geeft {'inzicht': pad|None, 'verslag': pad|None}."""
    from v2 import kern as k2
    os.makedirs(tmp, exist_ok=True)
    uit = {}
    for naam, bron in (("inzicht", k2.DB), ("verslag", k2.DB1)):
        if not os.path.exists(bron):
            uit[naam] = None
            continue
        doel = os.path.join(tmp, naam + ".db")
        src = sqlite3.connect(bron, timeout=30)
        try:
            dst = sqlite3.connect(doel)
            try:
                src.backup(dst)
            finally:
                dst.close()
        finally:
            src.close()
        uit[naam] = doel
    return uit


def ro(pad):
    if not pad or not os.path.exists(pad):
        return None
    c = sqlite3.connect(f"file:{pad}?mode=ro", uri=True, timeout=20)
    c.row_factory = sqlite3.Row
    return c


def _tabellen(c):
    try:
        return {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except Exception:
        return set()


def _meta(c, k, d=None):
    if c is None:
        return d
    try:
        r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    except sqlite3.Error:
        return d
    if not r or r[0] is None:
        return d
    try:
        return json.loads(r[0])
    except (TypeError, ValueError):
        return r[0]


# ---------------------------------------------------------------- namen voor de anonimisering
# ext45: een SSID die alleen uit rolwoorden bestaat ('IoT', 'Gast-5G') is geen persoonsgegeven en komt overal in de teksten voor
# (rollen, VLAN-namen): niet pseudonimiseren. 'Familienaam-IoT' of 'Telenet-1234567' wel. ext56: ook een VLAN-label ('VLAN20', 'VLAN 30',
# een Omada-netwerk of een VLAN van de switch) is algemeen.
SSID_ALGEMEEN = {"iot", "gast", "guest", "guests", "gasten", "camera", "cameras", "cam", "lan", "wlan", "vlan", "wifi", "wi", "fi", "thuis", "home",
                 "smart", "beheer", "mgmt", "management", "kids", "kinderen", "werk", "office", "kantoor", "media", "tv", "net", "netwerk",
                 "ghz", "g", "ext", "mesh", "privé", "prive", "private", "public", "open", "intern", "extern", "admin", "test", "lab",
                 "voip", "sonos", "printer", "gaming", "work", "family", "familie", "bezoek", "visitors", "devices"}
_MACACHTIG = re.compile(r"(?i)^[0-9a-f]{2}(?:[-:.]?[0-9a-f]{2}){5}$")


def ssid_persoonlijk(s):
    delen = [x for x in re.split(r"[^0-9a-zà-ÿ]+", (s or "").lower()) if x]
    return bool(delen) and any(not x.isdigit() and x not in SSID_ALGEMEEN and not re.fullmatch(r"\d+(?:g|ghz)|vlan\d{1,4}", x) for x in delen)


_NAAM_ALGEMEEN = {"internet", "google", "cloudflare", "quad9", "router", "modem", "website", "webserver", "mailserver", "docker", "debian",
                  "ubuntu", "server", "wan", "lan", "printer", "nas", "firewall", "switch", "proxmox", "ollama", "opnsense", "omada", "camera",
                  "wifi", "localhost", "pve", "lo", "uplink", "trunk"}
# ext54: de vaste namen van Proxmox-opslag (local, local-lvm, local-zfs, local-btrfs), van netwerkkaarten (vmbr0, eth0, enp3s0,
# enp0s31f6, eno1, ens18, igb1) en van een OPNsense-interface zonder beschrijving (opt1): geen naam. Alleen die vormen: een eigen
# monitor-, host- of VM-naam die met 'local' of 'enp' begint ('Local NAS …', 'local-…-win11') blijft een naam, zoals in ext53
_NAAM_ALGEMEEN_RE = re.compile(r"local(?:-(?:lvm|zfs|btrfs))?|vmbr\d+|eth\d+|en[ops]\d+(?:s\d+)?(?:f\d+)?(?:np\d+)?|igb\d+|opt\d+")


def _bw_naam(n):
    """ext53: een monitor- of hostnaam die als naam geanonimiseerd mag worden. Niet: een rol- of merkwoord ('Printer', 'Cloudflare')
    of een publiek infrastructuurdomein ('google.com'): die zouden overal in de export vervangen worden en zijn geen persoonsgegeven.
    Een eigen domein (nas.jouwnaam.be) blijft wel een naam: liever te veel vervangen dan een naam lekken."""
    from .anoniem import INFRA, GENERIEK
    l = n.strip().lower()
    if l in _NAAM_ALGEMEEN or l in GENERIEK or _NAAM_ALGEMEEN_RE.fullmatch(l):
        return False
    return not any(l == d or l.endswith("." + d) for d in INFRA)


def netwerk_namen(wc):
    """ext45: namen die Omada of jij aan toestellen gaf (clients, poortkaart) en persoonlijke SSID's — anders lekken ze via de titels
    van de netwerkdetecties ('Nieuw draadloos toestel op Gast: iPhone-van-…')."""
    uit = set()
    if wc is None:
        return uit
    t = _tabellen(wc)
    vragen = []
    if "net_client" in t:
        vragen += [("SELECT DISTINCT naam FROM net_client WHERE naam IS NOT NULL AND naam != ''", False),
                   ("SELECT DISTINCT ssid FROM net_client WHERE ssid IS NOT NULL AND ssid != ''", True)]
    if "poortkaart" in t:
        vragen.append(("SELECT DISTINCT naam FROM poortkaart WHERE naam IS NOT NULL AND naam != ''", False))
    if "net_apparaat" in t:                       # de namen van je AP's ('AP-zolder', 'EAP-van-…'): in titels als 'Access point X is offline'
        vragen.append(("SELECT DISTINCT naam FROM net_apparaat WHERE soort='ap' AND naam IS NOT NULL AND naam != ''", False))
    if "mon_monitor" in t:                        # ext53: de namen van je monitors ('NAS van …' in 'NAS van … ligt plat'); van de automatische
        vragen += [("SELECT DISTINCT naam FROM mon_monitor WHERE bron!='auto' AND naam IS NOT NULL AND naam != ''", "bw"),   # de toestelnaam
                   ("SELECT DISTINCT CASE WHEN naam LIKE 'Switch %' THEN substr(naam, 8) WHEN naam LIKE 'AP %' THEN substr(naam, 4)"
                    " WHEN naam LIKE '% SSH' THEN substr(naam, 1, length(naam) - 4) ELSE naam END FROM mon_monitor"
                    " WHERE bron='auto' AND (id LIKE 'auto:sw-%' OR id LIKE 'auto:ap-%' OR id LIKE 'auto:host-%') AND naam IS NOT NULL", "bw")]
        # ext55: de rolmonitors (auto:rol-*) zoals bewaard, zonder hun achtervoegsel (' SMB', ' RTSP' … uit rollen.KINDEREN): bewaking.schoon
        # kort een naam tot 60 tekens, dan dragen hun detecties ('… ligt plat') een ingekorte naam die de volle uit ont_toestel niet vangt
        try:
            from ..ontdekking.rollen import KINDEREN
            staart = sorted({k[2] for k in KINDEREN.values() if k[2]}, key=len, reverse=True)
        except Exception:
            staart = []
        geval = "".join(f" WHEN substr(naam, -{len(s)}) = '{s.replace(chr(39), chr(39) * 2)}' THEN substr(naam, 1, length(naam) - {len(s)})"
                        for s in staart)
        vragen.append((f"SELECT DISTINCT {'CASE' + geval + ' ELSE naam END' if geval else 'naam'} FROM mon_monitor"
                       " WHERE bron='auto' AND id LIKE 'auto:rol-%' AND naam IS NOT NULL AND naam != ''", "bw"))
    if "host" in t:                               # de hosts van de inspecteur (hun hostnaam staat ook in de monitors)
        vragen.append(("SELECT DISTINCT hostname FROM host WHERE hostname IS NOT NULL AND hostname != ''", "bw"))
    # ext55: de inventaris van de ontdekking (de tabel zelf gaat niet mee, maar haar namen staan in de rolmonitors, hun detecties en het
    # gereedschap 'inventaris'): de naam, jouw naam en de hostnaam — rechtstreeks, en een lange ook ingekort tot 60 zoals bewaking.schoon
    # hem in de rolmonitors bewaart (hun detecties houden die titel ook nadat de monitor weg is); een naam die er niet meer staat, in meta
    # ont_oude_namen (hieronder)
    if "ont_toestel" in t:
        vragen += [(f"SELECT DISTINCT {k} FROM ont_toestel WHERE {k} IS NOT NULL AND {k} != ''", "bw") for k in ("naam", "naam_eigen", "hostname")]
        vragen += [(f"SELECT DISTINCT substr({k}, 1, 60) FROM ont_toestel WHERE length({k}) > 60", "bw") for k in ("naam", "naam_eigen", "hostname")]
    # ext54: de prestaties (de prs_*-tabellen zelf gaan niet mee, maar het gereedschap 'prestaties' komt in de prompts en de acties van de
    # analist): je SNMP-toestellen, de namen van Proxmox-nodes, VM's, containers en opslag, de alias van een poort (ook de beschrijving
    # van een OPNsense-interface) — nooit ifName/ifDescr of de vaste namen (eth0, vmbr0, local-lvm …: zie _NAAM_ALGEMEEN_RE)
    if "prs_toestel" in t:
        vragen.append(("SELECT DISTINCT naam FROM prs_toestel WHERE bron='snmp' AND naam IS NOT NULL AND naam != ''", "bw"))
    if "prs_deel" in t:
        vragen.append(("SELECT DISTINCT naam FROM prs_deel WHERE soort IN ('node', 'qemu', 'lxc', 'opslag') AND naam IS NOT NULL AND naam != ''",
                       "bw"))
    if "prs_poort" in t:
        vragen.append(("SELECT DISTINCT alias FROM prs_poort WHERE alias IS NOT NULL AND alias != ''", "bw"))
    if "prs_staat" in t:                          # de sysName (of hostnaam) die het toestel zelf meldt: het korte deel vóór de eerste punt
        try:
            info = [r[0] for r in wc.execute("SELECT info FROM prs_staat WHERE info IS NOT NULL LIMIT 5000")]
        except sqlite3.Error:
            info = []
        for i in info:                            # één onleesbare rij houdt de andere niet tegen
            try:
                n = (json.loads(i) or {}).get("naam") if i else None
            except (ValueError, TypeError, AttributeError):
                continue
            n = str(n or "").strip().split(".")[0].strip()
            # een toestel dat zijn IP of MAC als sysName meldt ('192.168.1.5' → '192', '0000.5e00.5301' → '0000'): geen naam
            if len(n) >= 3 and re.search(r"[A-Za-z]", n) and not _MACACHTIG.fullmatch(n) and ":" not in n and _bw_naam(n):
                uit.add(n)
    if "meta" in t:                               # de SSID's en de sitenaam uit de controllerconfig (ook een SSID zonder clients)
        try:
            r = wc.execute("SELECT v FROM meta WHERE k='net_omada_stand'").fetchone()
            st = json.loads(r[0]) if r and r[0] else {}
            for x in (st.get("ssids") or [])[:200] if isinstance(st, dict) else []:
                n = str((x or {}).get("naam") or "").strip()
                if len(n) >= 3 and ssid_persoonlijk(n):
                    uit.add(n)
            n = str(st.get("site_naam") or "").strip() if isinstance(st, dict) else ""
            if len(n) >= 3 and ssid_persoonlijk(n) and n.lower() not in ("default", "standaard"):
                uit.add(n)
        except (sqlite3.Error, ValueError, TypeError, AttributeError):
            pass
        # ext55: de namen die uit de inventaris verdwenen (jouw naam gewijzigd of gewist, een vervangen naam of hostnaam, een opgeruimd
        # toestel; 60 dagen, zie ontdekking.passief._onthoud): oude detecties en prompts dragen ze nog. Dezelfde filter als de inventaris,
        # ook de ingekorte vorm van een lange naam (de titel van een rolmonitor)
        try:
            r = wc.execute("SELECT v FROM meta WHERE k='ont_oude_namen'").fetchone()
            oud = json.loads(r[0]) if r and r[0] else {}
            for n in list(oud)[:5000] if isinstance(oud, dict) else []:
                n = str(n).strip()
                for v in {n, n[:60].strip()}:
                    if len(v) >= 3 and not _MACACHTIG.fullmatch(v) and _bw_naam(v):
                        uit.add(v)
        except (sqlite3.Error, ValueError, TypeError, AttributeError):
            pass
    # ext59: de hosts van de syslogbestanden (pve1.log → 'pve1': in de titels van de syslogmeldingen, 'ib_corosync op pve1') en de
    # hostnaam die een melding van het meldbeleid draagt (data.host); een IP-adres vangt de anonimisering al
    if "pas_bron" in t:
        try:
            r = wc.execute("SELECT data FROM pas_bron WHERE id='syslog'").fetchone()
            d = json.loads(r[0]) if r and r[0] else {}
            for n in list((d.get("gegroeid") or {}) if isinstance(d, dict) else {})[:2000]:
                n = str(n).strip()
                if len(n) >= 3 and not _MACACHTIG.fullmatch(n) and _bw_naam(n):
                    uit.add(n)
        except (sqlite3.Error, ValueError, TypeError, AttributeError):
            pass
    if "mb_melding" in t:
        vragen.append(("SELECT DISTINCT json_extract(data, '$.host') FROM mb_melding WHERE json_valid(data) AND json_extract(data, '$.host') "
                       "IS NOT NULL", "bw"))
    # ext56: het configuratiebeheer (de conf_*-tabellen gaan niet mee, maar bronnamen staan in de titels van de regeldetecties en in de
    # feiten van het gereedschap 'configuratie'): de naam van elke bron (switch, hostnaam van de firewall) en de namen die een vangst
    # zag (switch: systeem- en VLAN-namen; Omada: site, netwerken, profielen, WLAN's en SSID's) — die van Omada met de SSID-filter én
    # de lijst van algemene woorden (een profiel 'Trunk' of 'Uplink' is geen naam); namen die uit de Omada-configuratie verdwenen, in
    # meta conf_oude_namen (60 dagen)
    from ..configuratie.bronnen import FABRIEKSNAMEN        # dezelfde lijst als de vangst ('Default', 'All', 'Disable' …)
    if "conf_bron" in t:
        try:
            rijen = wc.execute("SELECT soort, naam, data FROM conf_bron LIMIT 5000").fetchall()
        except sqlite3.Error:
            rijen = []
        for soort, naam, data in rijen:
            try:
                d = json.loads(data) if data else {}
            except (ValueError, TypeError):
                d = {}
            kand = [naam] + [x for x in ((d.get("namen") or []) if isinstance(d, dict) else [])[:2000]]
            for n in kand:
                n = str(n or "").strip()
                if len(n) < 3 or _MACACHTIG.fullmatch(n):
                    continue
                if soort == "omada" and n != naam:
                    if ssid_persoonlijk(n) and n.lower() not in FABRIEKSNAMEN and _bw_naam(n):
                        uit.add(n)
                elif _bw_naam(n):
                    uit.add(n)
    if "meta" in t:
        try:
            r = wc.execute("SELECT v FROM meta WHERE k='conf_oude_namen'").fetchone()
            oud = json.loads(r[0]) if r and r[0] else {}
            for n in list(oud)[:5000] if isinstance(oud, dict) else []:
                n = str(n).strip()
                if len(n) >= 3 and not _MACACHTIG.fullmatch(n) and ssid_persoonlijk(n) and n.lower() not in FABRIEKSNAMEN \
                        and _bw_naam(n):
                    uit.add(n)
        except (sqlite3.Error, ValueError, TypeError, AttributeError):
            pass
    for sql, is_ssid in vragen:
        try:
            for (n,) in wc.execute(sql + " LIMIT 5000"):
                n = str(n).strip()
                if len(n) < 3 or _MACACHTIG.fullmatch(n) or (is_ssid is True and not ssid_persoonlijk(n)) or (is_ssid == "bw" and not _bw_naam(n)):
                    continue
                uit.add(n)
        except sqlite3.Error:
            pass
    return uit


# ext57 (besluiten §17.B3): gangbare accountnamen zijn ook gewone woorden ('Root cause', 'admin account', 'Ubuntu'). Als gebruiker in de
# export zou elk voorkomen in elke tekst een USER_… worden; ze blijven daarom leesbaar, uit welke bron de naam ook komt.
GEBRUIKER_ALGEMEEN = frozenset((
    "root", "admin", "administrator", "beheerder", "user", "users", "gebruiker", "guest", "gast", "test", "tester", "demo", "backup",
    "ubuntu", "debian", "centos", "fedora", "alpine", "pi", "nobody", "daemon", "operator", "support", "service", "monitor", "monitoring",
    "www-data", "www", "http", "nginx", "apache", "git", "ftp", "sftp", "anonymous", "postgres", "mysql", "oracle", "system", "default",
    "public", "info", "mail", "api"))


def _gebruiker(naam, vrij=False):
    """Een gebruikersnaam zoals de anonimisering hem krijgt: zonder @realm en !token; None voor een leeg stuk of een gewoon woord uit
    GEBRUIKER_ALGEMEEN (hoofdletterongevoelig). vrij=True is een stuk dat uit vrije tekst gesplitst is (cfg_wijz, conf_versie): dat
    valt ook weg als het korter is dan 3 tekens of met een cijfer begint, zoals vóór ext57. Een waarde uit de env (WEB_USER,
    CS_MACHINE, ...) of een ok-naam uit aanm krijgt die filter niet (§17.B3): een machine-id als '3f9a…' werd vroeger ook een USER_…."""
    u = (naam or "").strip().split("!", 1)[0].split("@", 1)[0].strip()
    if not u or u.lower() in GEBRUIKER_ALGEMEEN or (vrij and (len(u) < 3 or u[0].isdigit())):
        return None
    return u


def _gebruikers_aanm(wc):
    """ext57 (§17.B3): de ok-namen van de geauthenticeerde bronnen van 🔎 IP-analyse (aanm in werk.db); leeg zonder kern/ipanalyse."""
    if wc is None:
        return []
    try:
        from .. import ipanalyse
    except ImportError:
        return []
    return ipanalyse.namen_voor_export(wc)


def namen_en_gebruikers(c1, wc=None):
    namen, ruw = set(netwerk_namen(wc)), []
    if c1 is not None:
        t = _tabellen(c1)
        if "apparaat" in t:
            for r in c1.execute("SELECT naam FROM apparaat WHERE naam IS NOT NULL AND naam != ''"):
                namen.add(r[0])
        if "aliassen" in t:
            for r in c1.execute("SELECT naam FROM aliassen WHERE naam IS NOT NULL"):
                namen.add(r[0])
        if "cfg_wijz" in t:
            for r in c1.execute("SELECT DISTINCT gebruiker FROM cfg_wijz WHERE gebruiker IS NOT NULL"):
                ruw.extend(re.split(r"[\s,@()]+", r[0] or ""))
    if wc is not None and "conf_versie" in _tabellen(wc):     # ext56: wie de firewallconfiguratie wijzigde (feiten van de analist)
        try:
            for (g,) in wc.execute("SELECT DISTINCT gebruiker FROM conf_versie WHERE gebruiker IS NOT NULL LIMIT 5000"):
                ruw.extend(re.split(r"[\s,@()]+", g or ""))
        except sqlite3.Error:
            pass
    users = {u for u in (_gebruiker(x, vrij=True) for x in ruw) if u}
    vast = list(_gebruikers_aanm(wc)) + [E(k) or "" for k in ("WEB_USER", "OPN_API_USER", "MALTRAIL_USER", "CS_MACHINE")]
    users.update(u for u in map(_gebruiker, vast) if u)
    return sorted(n for n in namen if n and len(n) >= 3), sorted(users)


def eigen_domeinen():
    uit = set()
    for k in ("DOMEINEN", "V4_DOMEINEN"):
        for d in re.split(r"[\s,;]+", E(k) or ""):
            if d:
                uit.add(d.lower())
    for k in ("WEB_URL", "PUBLIEK_URL", "AIV_URL"):
        v = E(k) or ""
        m = re.match(r"https?://([^/:]+)", v)
        if m and not re.fullmatch(r"[\d.]+", m.group(1)):
            delen = m.group(1).lower().split(".")
            uit.add(".".join(delen[-2:]))
    return sorted(uit)


IOC_SLECHT = ("phishing", "malware", "c2", "crimineel", "gecompromitteerd")
VASTE_TERMEN = ("feodo", "urlhaus", "threatfox", "openphish", "phishingarmy", "sslbl", "kev", "exploitdb", "hibp", "tor", "drop", "et",
                "spamhaus", "crowdsec", "maltrail", "zenarmor", "opnsense", "ollama", "abuseipdb", "greynoise", "shodan", "epss", "nvd")


def vaste_termen():
    """Namen van het product zelf — feeds, bewijsfamilies, claims, bronadapters, gereedschap, playbooks — zijn nooit een toestel- of
    gebruikersnaam. Zonder deze lijst maakte de lijst met feeds in stats.json van 'feodo', 'kev' of 'tor' een HOST_…, en verving de
    anonimisering daarna elk voorkomen in het hele pakket (het bewijsmodel werd onleesbaar)."""
    import importlib
    t = set(VASTE_TERMEN)
    for mod, attr in (("v4.intel", "FEEDS"), ("v3.bewijs", "FAM"), ("v3.bewijs", "CLAIMS"), ("kern.bronnen.adapters", None),
                      ("kern.bronnen.basis", "REGISTER"), ("kern.gereedschap", "GEREEDSCHAP"), ("kern.playbooks.catalogus", "PLAYBOOKS"),
                      ("kern.bewijs_extra", "FAMILIES"), ("kern.bewijs_extra", "BRONNEN")):
        try:
            m = importlib.import_module(mod)
            if attr:
                t.update(str(k) for k in getattr(m, attr))
        except Exception:
            continue
    return t


def is_ioc():
    """Staat dit domein als dreiging in intel.db? (dan blijft het leesbaar in een geanonimiseerde export). Dezelfde regels als
    v4.intel.domein, maar met één alleen-lezen verbinding voor de hele export — vroeger een nieuwe verbinding per domein, wat bij
    tienduizenden domeinen de helft van de exporttijd kostte."""
    try:
        from v4 import intel
    except Exception:
        return lambda d: False
    staat = {"c": None}

    def oud(d):
        return any(t.get("cat") in IOC_SLECHT for t in intel.domein(d) or [])

    def f(d):
        dom = intel.norm_dom(d)
        if not dom or not intel.bestaat():
            return False
        k = intel.kandidaten(dom)
        kaal = dom[4:] if dom.startswith("www.") else dom
        h = sorted({kaal, intel.apex(kaal)})
        try:
            if staat["c"] is None:
                staat["c"] = sqlite3.connect(f"file:{intel.DB}?mode=ro", uri=True, timeout=20, check_same_thread=False)
            rijen = staat["c"].execute(
                f"SELECT soort, waarde FROM ioc WHERE ((soort='domein' AND waarde IN ({','.join('?' * len(k))})) OR "
                f"(soort='host' AND waarde IN ({','.join('?' * len(h))}))) AND cat IN ({','.join('?' * len(IOC_SLECHT))})",
                k + h + list(IOC_SLECHT)).fetchall()
        except sqlite3.Error:
            return oud(d)
        return any(r[0] == "domein" or r[1] == kaal or r[1] == intel.apex(r[1]) for r in rijen)
    f.oud = oud
    return f


# ---------------------------------------------------------------- bestanden
def items(ctx):
    c, c1, since = ctx["c"], ctx["c1"], ctx["since"]
    w = Schrijver(ctx, "items.jsonl", ctx["lim"]["items"] + ctx["lim"]["historiek"])
    if c1 is not None:
        t1 = _tabellen(c1)
        lbl = {}
        for tab, waarde in (("approved", "goedgekeurd"), ("deleted", "gewist"), ("feedback", "feedback")):
            if tab in t1:
                for r in c1.execute(f"SELECT cat, key FROM {tab}"):
                    lbl.setdefault((r[0], r[1]), []).append(waarde)
        if "normaal" in t1:
            for r in c1.execute("SELECT cat, sleutel FROM normaal WHERE bereik='item'"):
                lbl.setdefault((r[0], r[1]), []).append("normaal")
        ilbl = {}
        oord = {}
        if c is not None:
            for r in c.execute("SELECT sleutel, label FROM label WHERE soort='item'"):
                ilbl[r[0][5:]] = r[1]
            for r in c.execute("SELECT key, claim, ernst, vertrouwen, graad, sev_ai, sev_nieuw, reden FROM oordeel"):
                oord[r["key"]] = {k: r[k] for k in r.keys() if k != "key"}
        for tab in sorted(x for x in t1 if x.startswith("f_")):
            cat = tab[2:]
            try:
                rijen = c1.execute(f'SELECT * FROM "{tab}" WHERE last_seen >= ? ORDER BY last_seen DESC', (since,)).fetchall()
            except sqlite3.Error:
                continue
            for r in rijen:
                d = dict(r)
                labels = list(lbl.get((cat, d.get("key")), []))
                if d.get("key") in ilbl:
                    labels.append("item:" + str(ilbl[d["key"]]))
                w.regel({"type": "item", "cat": cat, "key": d.get("key"), "severity": d.get("severity"), "titel": d.get("titel"),
                         "uitleg": _clip(d.get("uitleg"), ctx["lim"]["tekst"]), "actie_nodig": d.get("actie_nodig"), "actie": _clip(d.get("actie"), 600),
                         "fix": _clip(d.get("fix"), 600), "status": d.get("status"), "first_seen": d.get("first_seen"), "last_seen": d.get("last_seen"),
                         "last_seen_iso": _iso(d.get("last_seen")), "count": d.get("count"), "events": d.get("events"),
                         "total_events": d.get("total_events"), "onderzoek": _clip(d.get("onderzoek"), ctx["lim"]["tekst"]),
                         "onderzoek_ts": d.get("onderzoek_ts"), "labels": labels, "oordeel": oord.get(d.get("key"))})
    if c is not None and "bev_item" in _tabellen(c):
        for r in c.execute("SELECT * FROM bev_item WHERE laatst >= ? ORDER BY laatst DESC", (since,)):
            d = dict(r)
            w.regel({"type": "historiek", "cat": d.get("cat"), "key": d.get("key"), "titel": d.get("titel"), "first_seen": d.get("eerst"),
                     "last_seen": d.get("laatst"), "dagen": d.get("dagen"), "max_sev": d.get("max_sev"), "devs": _j(d.get("devs"), d.get("devs")),
                     "laatste_dag": d.get("laatste_dag")})
    w.sluit()


def oordelen(ctx):
    c, since = ctx["c"], ctx["since"]
    w = Schrijver(ctx, "oordelen.jsonl", ctx["lim"]["oordelen"] + ctx["lim"]["oordeel_log"])
    if c is not None:
        for r in c.execute("SELECT * FROM oordeel ORDER BY ts DESC"):
            d = dict(r)
            for k in ("bewijs", "entiteiten", "oorzaak", "conflict"):
                d[k] = _j(d.get(k), d.get(k))
            d["type"] = "oordeel"
            d["ts_iso"] = _iso(d.get("ts"))
            w.regel(d)
        if "oordeel_log" in _tabellen(c):
            for r in c.execute("SELECT * FROM oordeel_log WHERE ts >= ? ORDER BY ts DESC", (since,)):
                d = dict(r)
                d["type"] = "log"
                w.regel(d)
    w.sluit()


def _graaf_kort(g):
    g = _j(g, {}) or {}
    if not isinstance(g, dict):
        return None
    kn, li = g.get("knopen") or [], g.get("lijnen") or []
    return {"knopen": len(kn), "lijnen": len(li), "soorten": dict(Counter(k.get("soort") for k in kn if isinstance(k, dict))),
            "kolommen": g.get("kolommen")}


def incidenten(ctx):
    c, since, lim = ctx["c"], ctx["since"], ctx["lim"]
    w = Schrijver(ctx, "incidenten.jsonl", lim["incidenten"])
    if c is not None:
        lbl = {r[0][9:]: dict(r) for r in c.execute("SELECT sleutel, label, ts, notitie FROM label WHERE sleutel LIKE 'incident:%'")}
        for r in c.execute("SELECT * FROM incident WHERE laatst >= ? ORDER BY laatst DESC", (since,)):
            d = dict(r)
            sig = _j(d.get("signalen"), []) or []
            for s in sig[: lim["signalen"]]:
                if isinstance(s, dict) and isinstance(s.get("bewijs"), list):
                    s["bewijs"] = s["bewijs"][: lim["sig_bewijs"]]
            d["signalen_n"] = len(sig)
            d["signalen"] = sig[: lim["signalen"]]
            d["bewijs"] = _j(d.get("bewijs"), [])
            d["fasen"] = _j(d.get("fasen"), d.get("fasen"))
            d["keys"] = _j(d.get("keys"), d.get("keys"))
            d["geheugen"] = _j(d.get("geheugen"), d.get("geheugen"))
            d["graaf"] = _graaf_kort(d.get("graaf"))
            d["verhaal"] = _clip(d.get("verhaal"), lim["tekst"])
            l = lbl.get(d["id"])
            if l:
                d["label_notitie"] = l.get("notitie")
            d["laatst_iso"] = _iso(d.get("laatst"))
            w.regel(d)
    w.sluit()


def detecties(ctx):
    c, since = ctx["c"], ctx["since"]
    w = Schrijver(ctx, "detecties.jsonl", ctx["lim"]["detecties"])
    try:
        from v3 import patroon, bewijs as bw
        claim_van, graad = patroon.CLAIM, bw.graad
    except Exception:
        claim_van, graad = {}, (lambda B: None)
    if c is not None:
        for r in c.execute("SELECT * FROM detectie WHERE laatst >= ? ORDER BY laatst DESC", (since,)):
            d = dict(r)
            d["bewijs"] = _j(d.get("bewijs"), []) or []
            d["claim"] = claim_van.get(d.get("soort"), "ruis")
            try:
                d["graad"] = graad(d["bewijs"])
            except Exception:
                d["graad"] = None
            d["uitleg"] = _clip(d.get("uitleg"), ctx["lim"]["tekst"])
            w.regel(d)
    w.sluit()


def blokkades(ctx):
    c, since = ctx["c"], ctx["since"]
    w = Schrijver(ctx, "blokkades.jsonl", ctx["lim"]["blokkades"])
    if c is not None:
        t = _tabellen(c)
        if "blokkade" in t:
            for r in c.execute("SELECT * FROM blokkade"):
                d = dict(r)
                d["data"] = _j(d.get("data"), d.get("data"))
                d["type"] = "stand"
                w.regel(d)
        if "blokkade_log" in t:
            for r in c.execute("SELECT * FROM blokkade_log WHERE ts >= ? ORDER BY ts DESC", (since,)):
                d = dict(r)
                d["type"] = "log"
                w.regel(d)
    w.sluit()


def bewijsmodel(ctx):
    from .. import watals
    c, since, lim = ctx["c"], ctx["since"], ctx["lim"]
    w = Schrijver(ctx, "bewijsmodel.jsonl", lim["bewijsmodel"])
    try:
        from v3 import bewijs as bw, patroon
        fam_lbl, claims, rel, claim_van = bw.FAM, bw.CLAIMS, bw.REL, patroon.CLAIM
    except Exception:
        fam_lbl, claims, rel, claim_van = {}, {"ruis": ("ruis", 1, 1.5, "ruis")}, {}, {}
    if c is None:
        w.sluit()
        return
    lbl = {r[0]: r[1] for r in c.execute("SELECT sleutel, label FROM label")}

    def bron_van(b):
        ref = b.get("ref") or ""
        if ":" in ref:
            return ref.split(":", 1)[0]
        m = re.search(r"\bop ([A-Z][\w .-]{2,30}?)(?: \(|$)", b.get("tekst") or "")
        return m.group(1) if m else b.get("fam")

    def container(soort, cid, claim, ts, B, ernst=None, vertrouwen=None, graad=None, sev_ai=None, sev_nieuw=None, label=None, bron=None):
        grp = (claims.get(claim) or claims.get("ruis") or ("", 0, 0, "ruis"))[3]
        rollen = watals.bijdragen(claim, B, rel, claims)
        cont = {"soort": soort, "id": cid, "claim": claim, "groep": grp, "ts": ts, "ernst": ernst, "vertrouwen": vertrouwen, "graad": graad,
                "sev_ai": sev_ai, "sev_nieuw": sev_nieuw, "label": label, "bron": bron}
        for i, b in enumerate(B[: lim["bewijs_per"]]):
            if not isinstance(b, dict):
                continue
            r = rollen[i] if i < len(rollen) else {"rel": 1.0, "w_eff": 0.0, "rol": "telt_niet"}
            fid = hashlib.sha1(f"{b.get('fam')}|{b.get('teken')}|{watals.feit(b)}".encode("utf-8", "replace")).hexdigest()[:16]
            if not w.regel({"container": cont, "bewijs": b.get("tekst"), "fam": b.get("fam"), "fam_label": fam_lbl.get(b.get("fam")),
                            "bron": bron_van(b), "teken": b.get("teken"), "tegenbewijs": b.get("teken") in ("-", "0"),
                            "gewicht": b.get("w"), "rel": r["rel"], "gewicht_eff": r["w_eff"], "rol": r["rol"], "hard": bool(b.get("hard")),
                            "ref": b.get("ref"), "ts": b.get("ts") or ts, "ts_bron": "stuk" if b.get("ts") else "container", "feit_id": fid,
                            "id": b.get("id")}):
                return False
        return True

    for r in c.execute("SELECT key, claim, ts, bewijs, ernst, vertrouwen, graad, sev_ai, sev_nieuw, bron FROM oordeel"):
        if not container("oordeel", r["key"], r["claim"], r["ts"], _j(r["bewijs"], []) or [], r["ernst"], r["vertrouwen"], r["graad"],
                         r["sev_ai"], r["sev_nieuw"], lbl.get("item:" + (r["key"] or "")), r["bron"]):
            break
    for r in c.execute("SELECT id, claim, laatst, bewijs, ernst, vertrouwen, graad, label FROM incident WHERE laatst >= ?", (since,)):
        if not container("incident", r["id"], r["claim"], r["laatst"], _j(r["bewijs"], []) or [], r["ernst"], r["vertrouwen"], r["graad"],
                         label=r["label"] or lbl.get("incident:" + r["id"])):
            break
    for r in c.execute("SELECT sleutel, soort, laatst, bewijs, ernst, vertrouwen, status FROM detectie WHERE laatst >= ?", (since,)):
        if not container("detectie", r["sleutel"], claim_van.get(r["soort"], "ruis"), r["laatst"], _j(r["bewijs"], []) or [], r["ernst"],
                         r["vertrouwen"], label="normaal" if r["status"] == "normaal" else None):
            break
    if "bewijs_extra" in _tabellen(c):
        for r in c.execute("SELECT * FROM bewijs_extra WHERE ts >= ?", (since,)):
            d = dict(r)
            b = {"fam": d["fam"], "teken": d["teken"], "w": d["w"], "tekst": d["tekst"], "ts": d["ts"], "hard": bool(d["hard"]), "ref": d["ref"],
                 "id": d["id"]}
            cl = (_j(d.get("claims"), []) or ["ruis"])[0]
            container("extra", d["id"], cl if cl in claims else "ruis", d["ts"], [b], label=d.get("status"), bron=d.get("bron"))
    w.sluit()


def analist_acties(ctx):
    wc, since = ctx["wc"], ctx["since"]
    w = Schrijver(ctx, "analist_acties.jsonl", ctx["lim"]["analist"])
    if wc is not None and "analist_actie" in _tabellen(wc):
        runs = {r["id"]: dict(r) for r in wc.execute("SELECT id, incident, playbook, status FROM analist_run WHERE ts >= ?", (since,))}
        for r in wc.execute("SELECT * FROM analist_actie WHERE ts >= ? ORDER BY run, stap", (since,)):
            d = dict(r)
            run = runs.get(d["run"], {})
            feiten = _j(d.get("feiten"), []) or []
            w.regel({"run": d["run"], "incident": run.get("incident"), "playbook": run.get("playbook"), "run_status": run.get("status"),
                     "stap": d["stap"], "ts": d["ts"], "soort": d["soort"], "tool": d["tool"], "args": _j(d.get("args"), {}),
                     "tokens": {"in": d.get("tok_in") or 0, "uit": d.get("tok_uit") or 0}, "runtime_ms": d.get("ms"), "api_calls": d.get("api") or 0,
                     "resultaat": {"ok": bool(d.get("ok")), "samenvatting": _clip(d.get("samenvatting"), 600), "feiten": len(feiten),
                                   "bewijs": _j(d.get("bewijs"), []), "hash": d.get("hash")}, "fout": d.get("fout")})
    w.sluit()


def prompts(ctx, n):
    from .. import promptlog
    os.makedirs(os.path.join(ctx["map"], "prompts"), exist_ok=True)
    if ctx["wc"] is None or n <= 0:
        ctx["tellingen"]["prompts/"] = {"bestanden": 0}
        return
    rijen = promptlog.steekproef(n, ctx["dagen"], c=ctx["wc"])
    mx = ctx["lim"]["prompt_tekens"]
    for i, r in enumerate(rijen, 1):
        obj = {"rol": r.get("rol"), "fase": r.get("fase"), "model": r.get("model"), "model_echt": r.get("model_echt"), "ts": r.get("ts"),
               "ts_iso": _iso(r.get("ts")), "proces": r.get("proces"),
               "ms": {"wand": r.get("ms_wand"), "totaal": r.get("ms_totaal"), "laden": r.get("ms_laden"), "prompt": r.get("ms_prompt"),
                      "gen": r.get("ms_gen")},
               "tokens": {"prompt": r.get("tok_prompt"), "gen": r.get("tok_gen")}, "done_reason": r.get("done_reason"), "ok": bool(r.get("ok")),
               "fout": r.get("fout"), "bijsturing": r.get("bijsturing"), "num_ctx": r.get("num_ctx"), "num_predict": r.get("num_predict"),
               "formaat": r.get("formaat"), "prompt": _clip(r.get("prompt"), mx), "antwoord": _clip(r.get("antwoord"), mx)}
        _schrijf_json(ctx, f"prompts/prompt_{i:03d}.json", obj)
    ctx["tellingen"]["prompts/"] = {"bestanden": len(rijen)}


def stats(ctx):
    c, c1, wc, ic = ctx["c"], ctx["c1"], ctx["wc"], ctx["ic"]
    uit = {"runs": {}, "inzicht": {}, "kalibratie": {}, "feeds": [], "bronnen": {}, "labels": {}, "tellingen": {}, "promptlog": []}
    for k in ("tijden", "run_hist", "run_einde", "llm_stats", "llm_snelheid", "adapt_lvl", "run_n", "opt_stats", "opt_hist", "hunt_stats",
              "zelftest", "zelftest_laatst"):
        v = _meta(c1, k)
        if v is not None:
            (uit["kalibratie"] if k.startswith("opt_") else uit["runs"])[k] = v
    for k in ("taak_laatst", "v3_run", "v3_timer", "ai_laatste_run"):
        v = _meta(c, k)
        if v is not None:
            uit["inzicht"][k] = v
    if c is not None:
        try:
            uit["inzicht"]["metingen_v1"] = [dict(r) for r in c.execute("SELECT m, ts, v FROM meting WHERE m LIKE 'v1.%' AND ts >= ? ORDER BY ts",
                                                                        (ctx["since"],))][:5000]
        except sqlite3.Error:
            pass
        for r in c.execute("SELECT k, v FROM meta WHERE k LIKE 'bron:%'"):
            uit["bronnen"][r[0]] = _j(r[1], r[1])
        try:
            from v3 import kwaliteit
            uit["kalibratie"]["controle"] = kwaliteit.stats(c, c1, dagen=ctx["dagen"])
        except Exception as ex:
            uit["kalibratie"]["controle_fout"] = f"{type(ex).__name__}: {ex}"[:200]
        for r in c.execute("SELECT soort, label, COUNT(*) n FROM label GROUP BY soort, label"):
            uit["labels"][f"{r['soort']}:{r['label']}"] = r["n"]
    if c1 is not None:
        for t in ("approved", "deleted", "normaal", "feedback"):
            if t in _tabellen(c1):
                uit["labels"]["v1:" + t] = c1.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        if "status" in _tabellen(c1):
            uit["runs"]["status"] = [dict(r) for r in c1.execute("SELECT * FROM status")]
    if ic is not None and "feed" in _tabellen(ic):
        uit["feeds"] = [{k: r[k] for k in r.keys() if k not in ("etag", "lastmod")} for r in ic.execute("SELECT * FROM feed")]
    if wc is not None:
        uit["bronnen"]["v5"] = [dict(r) for r in wc.execute("SELECT * FROM bron")] if "bron" in _tabellen(wc) else []
        try:
            from .. import promptlog
            uit["promptlog"] = promptlog.stats(ctx["dagen"], c=wc)
        except Exception:
            pass
    for naam, cc in (("verslag", c1), ("inzicht", c), ("werk", wc)):
        if cc is not None:
            d = {}
            for t in sorted(_tabellen(cc)):
                if t.startswith("sqlite_"):
                    continue
                try:
                    d[t] = cc.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                except sqlite3.Error:
                    pass
            uit["tellingen"][naam] = d
    uit["export"] = ctx["meta"]
    _schrijf_json(ctx, "stats.json", uit, velden=False)        # 'naam' is hier een feed, bron of meting, geen toestel: als vrije tekst


def performance(ctx):
    from .. import meet, promptlog
    wc, c, c1, dagen = ctx["wc"], ctx["c"], ctx["c1"], ctx["dagen"]
    uit = {"periode": {"van": ctx["since"], "tot": ctx["nu"], "dagen": dagen}, "api": [], "ai": [], "wachtrij": [], "planner": {}, "db": [],
           "web": [], "http_extern": [], "werker": []}
    if wc is not None:
        s = meet.samenvatting(dagen, c=wc)
        uit["api"] = ([dict(x, endpoint=x["naam"], dienst="opnsense") for x in s.get("opnsense", [])]
                      + [dict(x, endpoint=x["naam"], dienst="ollama") for x in s.get("ollama", [])])
        uit["http_extern"] = s.get("http", [])
        uit["db"] = s.get("db", [])
        uit["web"] = s.get("web", [])
        uit["werker"] = s.get("taak", [])
        uit["planner"]["inzicht_stappen"] = s.get("stap", [])
        uit["planner"]["run_fasen"] = s.get("fase", [])
        uit["ai_meting"] = s.get("ai", [])
        try:
            uit["ai"] = promptlog.percentielen(dagen, c=wc)
        except Exception:
            pass
        if "taak" in _tabellen(wc):
            per = {}
            for r in wc.execute("SELECT soort, gestart - aangemaakt w, klaar - gestart d FROM taak WHERE aangemaakt >= ? AND gestart IS NOT NULL",
                                (ctx["since"],)):
                per.setdefault(r["soort"], ([], []))
                per[r["soort"]][0].append(max(0, r["w"] or 0))
                if r["d"] is not None:
                    per[r["soort"]][1].append(max(0, r["d"]))
            for soort, (ws, ds) in per.items():
                ws, ds = sorted(ws), sorted(ds)
                pc = lambda xs, p: xs[min(len(xs) - 1, int(p * (len(xs) - 1) + .5))] if xs else None
                uit["wachtrij"].append({"soort": soort, "n": len(ws), "wacht_p50_s": pc(ws, .5), "wacht_p95_s": pc(ws, .95),
                                        "duur_p50_s": pc(ds, .5), "duur_p95_s": pc(ds, .95)})
    if c is not None:
        try:
            uit["planner"]["run_reeks"] = [[r["ts"], r["v"]] for r in c.execute("SELECT ts, v FROM meting WHERE m='v1.run_s' AND ts >= ? ORDER BY ts",
                                                                                 (ctx["since"],))]
            uit["planner"]["ai_reeks"] = [[r["ts"], r["v"]] for r in c.execute("SELECT ts, v FROM meting WHERE m='v1.ai_s' AND ts >= ? ORDER BY ts",
                                                                                (ctx["since"],))]
        except sqlite3.Error:
            pass
        uit["planner"]["taak_laatst"] = _meta(c, "taak_laatst")
    if c1 is not None:
        uit["planner"]["run_tijden_laatst"] = _meta(c1, "tijden")
        uit["planner"]["run_hist"] = _meta(c1, "run_hist")
    _schrijf_json(ctx, "performance.json", uit, anonimiseer=False)


# geen geheimen (zonder het secret niets waard), wel identificerend: de client-id's van jouw controller, de naam van je site,
# (ext54) de SNMPv3-gebruiker en (ext59, besluit 45) de e-mailontvangers, de afzender, de SMTP-gebruiker en de toegelaten trapafzenders
MASKEER = {"V5_OMADA_CLIENT_ID", "V5_OMADA_SCHRIJF_CLIENT_ID", "V5_OMADA_SITE", "V5_OMADA_ID", "V5_SNMP_GEBRUIKER",
           "V5_SMTP_AAN", "V5_SMTP_VAN", "V5_SMTP_GEBRUIKER", "V5_TRAP_VAN"}


def _register_geheim():
    """ext59: de namen die het register geheim noemt, ook als GEHEIM_SLEUTEL ze niet aan hun naam herkent."""
    try:
        from .. import instellingen_lijst as L
        return {o.naam for o in L.OPTIES if o.geheim}
    except Exception:
        return {"V5_SMTP_WACHTWOORD", "V5_TRAP_COMMUNITY"}


def config(ctx):
    from .geheimen import GEHEIM_SLEUTEL, NIET_GEHEIM, _env_bestand, zonder_inlog
    env = dict(_env_bestand(os.environ.get("AIV_ENV") or "/etc/aiverslag.env"))
    env.update({k: v for k, v in os.environ.items()})
    opties = {}
    geheim = _register_geheim()
    for k in sorted(env):
        if not k.startswith(OPTIE_PREFIX):
            continue
        v = env[k]
        opties[k] = "***" if (GEHEIM_SLEUTEL.search(k) and k not in NIET_GEHEIM) or ((k in MASKEER or k in geheim) and v) else zonder_inlog(v)
    uit = {"opties": opties}
    try:
        from v2 import kern as k2
        uit["versie"] = k2.APPVERSIE
    except Exception:
        pass
    try:
        from v3 import bewijs as bw
        uit["drempels"] = {k: E(k, d) for k, d in (("V3_HOOG_PRIO", 5.6), ("V3_MIDDEN_PRIO", 2.5), ("V3_SIGNAAL_PRIO", 2.0),
                                                   ("V3_INCIDENT_PRIO", 3.0), ("V3_INCIDENT_VERTROUWEN", 4.0), ("V3_TOEGANG_PRIO", 4.5))}
        uit["REL"] = bw.REL
        uit["claims"] = {k: {"label": v[0], "ernst": v[1], "prior": v[2], "groep": v[3]} for k, v in bw.CLAIMS.items()}
        uit["DET_FAM"] = {k: {"fam": v[0], "w": v[1]} for k, v in bw.DET_FAM.items()}
        uit["families"] = bw.FAM
        uit["niet_onafhankelijk"] = sorted(bw.NIET_ONAFH)
    except Exception as ex:
        uit["bewijs_fout"] = f"{type(ex).__name__}: {ex}"[:200]
    try:
        from .. import bijsturing
        uit["bijsturing"] = {"versie": bijsturing.versie(), "overlay": bijsturing.actief()}
        uit["bijsturing_whitelist"] = bijsturing.whitelist()
    except Exception:
        pass
    uit["modellen"] = {k: E(k) for k in ("MODEL", "MODEL_KLEIN", "INV_MODEL", "CHAT_MODEL", "V3_MODEL", "V5_ANALIST_MODEL")}
    _schrijf_json(ctx, "config.json", uit, anonimiseer=True, velden=False)


# ext59: wat van een melding meegaat (data: alleen deze sleutels; nooit de ruwe logregel, het voorbeeld, de varbinds, de afzender of
# een notitie: die kunnen namen, adressen of geheimen dragen)
MB_DATA = ("n", "regel", "venster_min", "drempel", "heropend", "reden", "opgelost_door", "gebeurtenis", "monitors_onbereikbaar", "ifIndex",
           "naam", "oid", "versie", "gecontroleerd")
MB_VERZ_MAX = 50


def meldbeleid(ctx):
    """ext59: meldbeleid.jsonl — de meldingen van de periode met hun verzendingen (soort, kanaal, stap, ok, foutwoord), de beleiden,
    de schema's, de eigen syslog- en trapregels en de traps geteld per naam, geldigheid en regel (geen afzender, geen varbinds). Alles
    gaat door de anonimisering (Schrijver); de tabellen bestaan pas vanaf werk.db-migratie 10."""
    wc, since = ctx["wc"], ctx["since"]
    w = Schrijver(ctx, "meldbeleid.jsonl", ctx["lim"].get("meldbeleid", 20000))
    t = _tabellen(wc) if wc is not None else set()
    if "mb_melding" in t:
        verz = {}
        if "mb_verzending" in t:
            for r in wc.execute("SELECT melding, ts, soort, kanaal, stap, ok, fout, bundel FROM mb_verzending WHERE ts >= ? AND melding IS NOT NULL "
                                "ORDER BY id", (since,)):
                lijst = verz.setdefault(r["melding"], [])
                if len(lijst) < MB_VERZ_MAX:
                    lijst.append({"ts": r["ts"], "soort": r["soort"], "kanaal": r["kanaal"], "stap": r["stap"], "ok": r["ok"], "fout": r["fout"],
                                  "bundel": r["bundel"] is not None})
        for r in wc.execute("SELECT * FROM mb_melding WHERE laatst >= ? OR staat <> 'opgelost' ORDER BY id", (since,)):
            d = dict(r)
            data = _j(d.get("data"), {}) or {}
            w.regel({"type": "melding", "id": d["id"], "bron": d["bron"], "sleutel": d["sleutel"], "staat": d["staat"], "ernst": d["ernst"],
                     "titel": _clip(d["titel"], 200), "tekst": _clip(d.get("tekst"), 600), "toestel": d.get("toestel"), "groep": d.get("groep"),
                     "rol": d.get("rol"), "eerst": d["eerst"], "laatst": d["laatst"], "opgelost_ts": d.get("opgelost_ts"), "n": d.get("n"),
                     "beleid": d.get("beleid"), "stap": d.get("stap"), "herhaald": d.get("herhaald"), "stil_tot": d.get("stil_tot"),
                     "bevestigd_ts": d.get("bevestigd_ts"), "bevestigd_door": d.get("bevestigd_door"),
                     "data": {k: data[k] for k in MB_DATA if isinstance(data, dict) and k in data},
                     "verzendingen": verz.get(d["id"], [])})
    for tabel, soort, velden in (("mb_beleid", "beleid", ("id", "naam", "actief", "volgorde", "def", "aan_ts", "gewijzigd")),
                                 ("mb_schema", "schema", ("id", "naam", "actief", "soort", "def", "gewijzigd")),
                                 ("pas_regel", "regel", ("id", "soort", "ingebouwd", "actief", "def", "gewijzigd"))):
        if tabel in t:
            for r in wc.execute(f"SELECT * FROM {tabel} ORDER BY id"):
                d = dict(r)
                x = {"type": soort, **{k: d.get(k) for k in velden}}
                x["def"] = _j(d.get("def"), {})
                if soort == "regel":
                    x["regelsoort"] = x.pop("soort")
                w.regel(x)
    if "pas_trap" in t:
        for r in wc.execute("SELECT naam, geldig, regel, versie, COUNT(*) n, MIN(ts) eerst, MAX(ts) laatst FROM pas_trap WHERE ts >= ? "
                            "GROUP BY naam, geldig, regel, versie ORDER BY n DESC LIMIT 500", (since,)):
            w.regel({"type": "traps", "naam": r["naam"], "geldig": r["geldig"], "regel": r["regel"], "versie": r["versie"], "n": r["n"],
                     "eerst": r["eerst"], "laatst": r["laatst"]})
    w.sluit()


def schema_bestand(ctx):
    _schrijf_json(ctx, "schema.json", schema_mod.maak({"verslag": ctx["c1"], "inzicht": ctx["c"], "werk": ctx["wc"]}), anonimiseer=False)


def readme(ctx):
    p = os.path.join(ctx["map"], "README.md")
    with open(p, "w", encoding="utf-8") as f:
        f.write(teksten.readme(ctx["meta"], ctx["anon"].actief))
    _schrijf_json(ctx, "bijsturing_sjabloon.json", dict(teksten.SJABLOON, export=ctx["meta"].get("id")), anonimiseer=False)


def manifest(ctx, scan=None):
    bestanden = {}
    for wortel, _, namen in os.walk(ctx["map"]):
        for n in sorted(namen):
            p = os.path.join(wortel, n)
            rel = os.path.relpath(p, ctx["map"])
            if rel == "manifest.json":
                continue
            h = hashlib.sha256()
            regels = 0
            with open(p, "rb") as f:
                for blok in iter(lambda: f.read(1 << 16), b""):
                    h.update(blok)
                    regels += blok.count(b"\n")
            bestanden[rel] = {"sha256": h.hexdigest(), "bytes": os.path.getsize(p), "regels": regels}
    m = dict(ctx["meta"], bestanden=bestanden, tellingen=ctx["tellingen"])
    if scan is not None:
        m["scan"] = {"ok": scan.get("ok"), "n": scan.get("n"), "bestanden": scan.get("bestanden")}
    with open(os.path.join(ctx["map"], "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(m, f, ensure_ascii=False, indent=1, default=str)
    return m


STAPPEN = [("items", items), ("oordelen", oordelen), ("incidenten", incidenten), ("detecties", detecties), ("blokkades", blokkades),
           ("bewijsmodel", bewijsmodel), ("analist_acties", analist_acties), ("meldbeleid", meldbeleid), ("stats", stats), ("performance", performance),
           ("config", config), ("schema", schema_bestand), ("readme", readme)]
