# v2/kennis.py — 📘 kennisbank + eigen infrastructuur.
#  Vaste vakkennis over OPNsense, Proxmox, CrowdSec, Zenarmor en thuisnetwerken, zodat het 9B-model niet meer
#  "AppArmor ALLOWED = geweigerd" of "51413 = uitgaand" schrijft. Komt automatisch mee in elke AI-prompt waarin het
#  patroon voorkomt (zie aikoppel.py), en is zichtbaar in 🔭 Inzicht › Kennis. Eigen regels kunnen erbij.
import re, time, json, threading, ipaddress, atexit

from . import kern

ERNST = ("laag", "midden", "hoog")

REGELS = [
    {"id": "apparmor-allowed", "patroon": r'apparmor="?ALLOWED',
     "titel": "AppArmor ALLOWED",
     "uitleg": "apparmor=\"ALLOWED\" betekent dat het profiel in complain-modus staat: de actie werd TOEGESTAAN en alleen gelogd. "
               "Het is geen weigering en geen aanval.",
     "actie": "Niets nodig. Wil je afdwingen: profiel in enforce-modus zetten (aa-enforce).", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "apparmor-denied", "patroon": r'apparmor="?DENIED',
     "titel": "AppArmor DENIED",
     "uitleg": "AppArmor (enforce-modus) heeft een actie geweigerd. Meestal een te strak profiel na een update, zelden een aanval.",
     "actie": "Kijk welk programma en welk pad; profiel aanpassen of in complain-modus zetten.", "ernst_max": "midden", "richting": "lokaal"},
    {"id": "zfs-no-pool", "patroon": r"cannot open '[\w.-]+': no such pool",
     "titel": "ZFS-pool bestaat niet op deze node",
     "uitleg": "In een Proxmox-cluster is ZFS-opslag vaak clusterbreed gedefinieerd terwijl de pool maar op sommige nodes bestaat. "
               "pvestatd klaagt dan elke 10 s op de nodes zonder die pool. Er is geen data verloren en de andere opslag werkt gewoon.",
     "actie": "Datacenter › Storage › (die opslag) › Nodes beperken tot de nodes die de pool echt hebben.", "ernst_max": "laag",
     "richting": "lokaal"},
    {"id": "corosync-qdevice", "patroon": r"corosync-qdevice.*(CS_ERR_LIBRARY|votequorum_qdevice_poll|Can't call)",
     "titel": "corosync-qdevice kan corosync niet bereiken",
     "uitleg": "De qdevice-daemon kan niet met corosync praten: corosync draait niet (goed) op deze node of de node zit niet meer in "
               "het cluster. De node telt dan niet mee voor het quorum; VM's erop draaien meestal gewoon verder. Geen beveiligingsprobleem.",
     "actie": "Op die node: pvecm status; systemctl status corosync corosync-qdevice pve-cluster; zo nodig corosync herstarten.",
     "ernst_max": "midden", "richting": "lokaal"},
    {"id": "pve-node-offline", "patroon": r"Proxmox-node \S+ is offline",
     "titel": "Proxmox-node 'offline'",
     "uitleg": "'Offline' in de cluster-API betekent dat de node niet in het quorum zit of pve-cluster/pveproxy hapert. Stuurt de node nog "
               "syslog, dan draait hij wel. Een uitgevallen node is nooit een beveiligingsincident en nooit urgent voor de firewall.",
     "actie": "pvecm status op de node; controleer netwerk en corosync.", "ernst_max": "midden", "richting": "lokaal"},
    {"id": "pve-firewall-iptables", "patroon": r"pve-firewall.*iptables[_-]restore",
     "titel": "pve-firewall kan regels niet laden",
     "uitleg": "iptables-restore faalt, meestal door een iptables/nftables-mismatch of ontbrekende kernelmodules (vaak op een Raspberry Pi). "
               "De Proxmox-firewall van die node werkt dan niet; je OPNsense-firewall blijft wel beschermen. Geen aanval.",
     "actie": "pve-firewall compile en journalctl -u pve-firewall; op een Pi eventueel iptables-legacy kiezen of pve-firewall uitzetten.",
     "ernst_max": "midden", "richting": "lokaal"},
    {"id": "pve-401", "patroon": r"401 Client Error.*Authentication failed|proxmox.*401",
     "titel": "Proxmox-API weigert het token (401)",
     "uitleg": "Het API-token wordt geweigerd: token verwijderd/verlopen, verkeerde realm of rechten, of de node is niet gesynchroniseerd "
               "met het cluster. Geen aanval.",
     "actie": "Datacenter › Permissions › API Tokens controleren; rol met Sys.Audit, Sys.Syslog, VM.Audit, Datastore.Audit op /.",
     "ernst_max": "laag", "richting": "lokaal"},
    {"id": "cloudflared-srv", "patroon": r"cloudflared.*(SRV record|argotunnel)|Couldn't resolve SRV",
     "titel": "cloudflared vindt de Cloudflare-edge niet via DNS",
     "uitleg": "cloudflared zoekt via DNS (SRV _v2-origintunneld._tcp.argotunnel.com en regionN.v2.argotunnel.com) met welke Cloudflare-servers "
               "het moet verbinden. Deze fout betekent dat de lokale resolver (Unbound) dat niet beantwoordde: blocklist, DNSSEC, "
               "time-out of een herstart van Unbound. cloudflared probeert opnieuw. configd herstarten helpt hier niet.",
     "actie": "Op de firewall: drill SRV _v2-origintunneld._tcp.argotunnel.com @127.0.0.1; zo nodig argotunnel.com op de allowlist.",
     "ernst_max": "midden", "richting": "uit"},
    {"id": "configd-not-found", "patroon": r"action \S+ not found",
     "titel": "configd kent een actie niet",
     "uitleg": "Een cron-taak of script roept een configd-actie aan waarvan het actions-bestand ontbreekt of nog niet geladen is. "
               "'for user nobody' is de interne gebruiker van configd: niemand probeert in te loggen.",
     "actie": "Na het toevoegen van een actions_*.conf: service configd restart en test met configctl <actie>; anders de cron-taak "
              "aanpassen (System › Settings › Cron).", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "configd-tranco", "patroon": r"tranco allow",
     "titel": "Unbound-blocklist: tranco-update",
     "uitleg": "tranco = lijst van populaire domeinen die nooit geblokkeerd mogen worden. Een mislukte update is onschuldig: de vorige lijst blijft gelden.",
     "actie": "Niets nodig; blijft het falen, dan Services › Unbound DNS › Blocklist opnieuw toepassen.", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "bt-51413", "patroon": r"\b51413\b|\b688[1-9]\b",
     "titel": "BitTorrent-poort (51413 / 6881-6889)",
     "uitleg": "51413 is de standaardpoort van Transmission. Geblokkeerde pakketten op die poort aan de WAN-kant zijn INKOMENDE pogingen van "
               "peers op internet die je IP nog kennen uit een swarm; het is geen uitgaand verkeer van je toestellen en het werd tegengehouden.",
     "actie": "Niets nodig. Wil je minder ruis: de torrent-client een andere poort geven of de poort niet meer aankondigen.",
     "ernst_max": "laag", "richting": "in"},
    {"id": "externe-scans", "patroon": r"Externe scans|Achtergrondruis op",
     "titel": "Scans van buitenaf / achtergrondruis",
     "uitleg": "Dit zijn INKOMENDE pakketten van internet naar je WAN-adres die de firewall tegenhield (scanners, oude P2P-peers, botnets "
               "die het hele internet aflopen). Het zegt niets over je eigen toestellen en is geen uitgaand verkeer.",
     "actie": "Niets nodig. Alleen relevant als een dreigingslijst-IP toch binnenkwam via een port-forward.", "ernst_max": "laag", "richting": "in"},
    {"id": "cs-pf-scan", "patroon": r"pf-scan-multi_ports|port-scan|portscan",
     "titel": "CrowdSec: poortscan van buitenaf",
     "uitleg": "CrowdSec herkende een poortscan van buitenaf en heeft de bron al gebannen. Opgelost.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "in"},
    {"id": "cs-eigen-ban", "patroon": r"zenarmor-dreiging|aiverslag:",
     "titel": "CrowdSec-beslissing door het AI-verslag zelf",
     "uitleg": "Een CrowdSec-ban met scenario 'aiverslag: zenarmor-dreiging' of herkomst 'cscli' is door het AI-verslag zelf aangemaakt. "
               "Gebruik die ban NIET als onafhankelijk bewijs dat het IP kwaadaardig is (cirkelredenering); kijk naar de oorspronkelijke "
               "Zenarmor-melding of CTI.", "actie": "", "ernst_max": "", "richting": ""},
    {"id": "cs-blocklist-p2p", "patroon": r"contacteert IP's van de CrowdSec-blocklist|blocklist-IP'?s?\b.{0,40}(contact|gecontacteerd)",
     "titel": "CrowdSec-blocklist en P2P",
     "uitleg": "De CrowdSec-blocklist bevat tienduizenden thuis-IP's die ooit scanden. Een toestel met BitTorrent/P2P (of een Plex-server "
               "met torrent-client) raakt zulke IP's vanzelf als peer. Alleen verdacht als het toestel geen P2P doet, bij een "
               "abuse.ch/Feodo-treffer, of bij regelmatig verkeer (beacon) naar één IP.",
     "actie": "Controleer of het toestel P2P doet; zo ja: hooguit midden.", "ernst_max": "midden", "richting": "uit"},
    {"id": "uvcvideo", "patroon": r"uvcvideo.*(SET_CUR|GET_CUR|Failed to query)",
     "titel": "Webcam-driverruis (UVC)",
     "uitleg": "Een USB-webcam ondersteunt een gevraagde instelling niet. Pure driverruis, geen invloed op netwerk of beveiliging.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "wpad", "patroon": r"\bwpad\.",
     "titel": "WPAD (automatische proxy)",
     "uitleg": "Windows en browsers zoeken automatisch een proxyconfiguratie via wpad.<domein>. Blokkeren is goed en voorkomt WPAD-kaping.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "uit"},
    {"id": "browser-doh", "patroon": r"chrome\.cloudflare-dns\.com|mozilla\.cloudflare-dns\.com|dns\.google|use-application-dns\.net",
     "titel": "Browser probeert DNS-over-HTTPS",
     "uitleg": "Browsers proberen 'Secure DNS' te gebruiken. Dat de blocklist dit tegenhoudt is gewenst: zo blijft DNS via je eigen firewall en filters lopen.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "uit"},
    {"id": "ms-telemetrie", "patroon": r"watson\.events\.data\.microsoft\.com|vortex\.data\.microsoft\.com|settings-win\.data\.microsoft\.com",
     "titel": "Windows-telemetrie", "uitleg": "Diagnostische gegevens van Windows. Blokkeren is onschuldig.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "uit"},
    {"id": "ntp-geblokkeerd", "patroon": r"(\bNTP\b|udp/123\b)[^\n]{0,80}(geblokkeerd|block)|(geblokkeerd|block)[^\n]{0,80}(\bNTP\b|udp/123\b)",
     "titel": "NTP (tijdsynchronisatie)",
     "uitleg": "Een toestel dat NTP (udp/123) naar buiten probeert en geblokkeerd wordt, krijgt geen juiste tijd (certificaten en logs lopen "
               "dan fout). Geen aanval.",
     "actie": "NTP naar de firewall toelaten, of een NAT-regel die udp/123 van dat VLAN naar de firewall omleidt.", "ernst_max": "laag",
     "richting": "uit"},
    {"id": "rustdesk", "patroon": r"\b2111[5-9]\b|rustdesk",
     "titel": "RustDesk (eigen server)",
     "uitleg": "Poorten 21115–21119 horen bij een RustDesk-server (ID/relay). Regelmatige verbindingen ernaartoe (ongeveer elke minuut) "
               "zijn keep-alives van RustDesk-clients: normaal, geen beaconing van malware.",
     "actie": "Niets nodig als de server van jou is.", "ernst_max": "laag", "richting": ""},
    {"id": "plex", "patroon": r"\b32400\b|\bplex",
     "titel": "Plex Media Server",
     "uitleg": "32400 is Plex (externe toegang). Plex maakt verbindingen naar relay- en metadataservers. Veel verbindingen naar thuis-IP's op "
               "hoge poorten komen eerder van een torrent-client op dezelfde machine dan van Plex zelf.",
     "actie": "Kijk welke dienst de poort gebruikt voor je van malware spreekt.", "ernst_max": "", "richting": ""},
    {"id": "intern-geblokkeerd", "patroon": r"Intern apparaat \S+ wordt geblokkeerd",
     "titel": "Intern toestel wordt geblokkeerd",
     "uitleg": "Pakketten van een INTERN toestel die door je firewallregels werden tegengehouden (naar een ander VLAN, een geblokkeerde poort "
               "of naar buiten). Tegengehouden = er gebeurde niets. Alleen verdacht bij een scanpatroon (veel doelen/poorten) of contact met een dreigingslijst.",
     "actie": "Bekijk welke poorten; is het gewenst verkeer, maak er een regel voor.", "ernst_max": "midden", "richting": "uit"},
    {"id": "if-drops", "patroon": r"Fouten/drops op interface|interface .*(errors|drops)",
     "titel": "Fouten/drops op een interface",
     "uitleg": "Wijst op een fysieke of driverkwestie (kabel, duplex, buffers, MTU) of overbelasting, niet op een aanval.",
     "actie": "Interfaces › Overview: foutentellers vergelijken; kabel en switchpoort controleren.", "ernst_max": "midden", "richting": "lokaal"},
    {"id": "link-state", "patroon": r"link state changed to (DOWN|UP)",
     "titel": "Netwerkpoort ging even uit/aan",
     "uitleg": "Kabel, switch, energiebesparing of herstart van een toestel. Alleen relevant als het vaak gebeurt.",
     "actie": "Bij herhaling: kabel/poort vervangen.", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "firmware-none", "patroon": r"Firmware status requires to check|Firmware-status: none",
     "titel": "OPNsense-updatecontrole nooit uitgevoerd",
     "uitleg": "OPNsense weet nog niet of er updates zijn omdat de updatecontrole niet uitgevoerd werd.",
     "actie": "System › Firmware › Status › Check for updates, of een cron-taak 'Firmware update check'.", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "zfs-snapshots", "patroon": r"ZFS-snapshots",
     "titel": "ZFS-snapshots van de firewall",
     "uitleg": "Bootomgevingen/snapshots van de firewall-schijf. Oude snapshots zijn geen probleem; wel goed om er één te maken vóór elke update.",
     "actie": "System › Snapshots: snapshot maken vóór een update.", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "caa", "patroon": r"geen CAA-record",
     "titel": "CAA-record", "uitleg": "Een CAA-record bepaalt welke certificaatautoriteiten certificaten voor je domein mogen uitgeven. Aanbevolen, niet urgent.",
     "actie": "Bij je DNS-provider: CAA 0 issue \"letsencrypt.org\".", "ernst_max": "laag", "richting": ""},
    {"id": "dns-omzeiling", "patroon": r"eigen DNS-server|DNS-omzeiling|\bDoH\b",
     "titel": "Toestellen met eigen DNS-server",
     "uitleg": "Toestellen die zelf 1.1.1.1/8.8.8.8 of DoH/DoT gebruiken, omzeilen je DNS-filter (Unbound-blocklists). Meestal browsers of "
               "Android 'Privé-DNS'. Geen besmetting op zich.",
     "actie": "Optioneel afdwingen: NAT-regel die poort 53 naar de firewall omleidt en uitgaand 853 blokkeren.", "ernst_max": "laag", "richting": "uit"},
    {"id": "kea", "patroon": r"kea-dhcp[46]",
     "titel": "Kea DHCP", "uitleg": "Kea is de DHCP-server van OPNsense; meldingen over leases en aanvragen zijn normaal.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "lokaal"},
    {"id": "ssh-fail", "patroon": r"sshd(-session)?.*(Failed password|Invalid user|authenticating user)",
     "titel": "Mislukte SSH-aanmeldingen",
     "uitleg": "Van buitenaf = internetruis (CrowdSec bant). Van binnenuit en herhaald = verkeerd wachtwoord in een script of een gecompromitteerd toestel.",
     "actie": "Kijk naar het bron-IP: intern of extern?", "ernst_max": "midden", "richting": ""},
    {"id": "ssdp-mdns", "patroon": r"udp/1900\b|udp/5353\b|\bSSDP\b|\bmDNS\b",
     "titel": "Ontdekkingsprotocollen (SSDP/mDNS)",
     "uitleg": "Tv's, Chromecasts en printers die elkaar zoeken. Geblokkeerd tussen VLAN's is normaal.",
     "actie": "Niets nodig (of een mDNS-repeater als je casten tussen VLAN's wilt).", "ernst_max": "laag", "richting": "intern"},
    {"id": "netbios", "patroon": r"udp/13[78]\b|tcp/139\b|udp/5355\b|\bLLMNR\b|\bNetBIOS\b",
     "titel": "Windows-naamresolutie (NetBIOS/LLMNR)", "uitleg": "Ruis van Windows-toestellen tussen VLAN's.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "intern"},
    {"id": "quic", "patroon": r"udp/443\b",
     "titel": "QUIC (HTTP/3)", "uitleg": "Browsers en apps gebruiken udp/443 voor HTTP/3. Normaal verkeer.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "uit"},
    {"id": "wan-dhcp", "patroon": r"allow DHCP client on|dhcpv6 client",
     "titel": "WAN-adres van de provider", "uitleg": "Automatische regels om je WAN-adres bij de provider te krijgen; normaal.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": "in"},
    {"id": "gastportaal", "patroon": r"Gastportaal",
     "titel": "Gastportaal", "uitleg": "Captive-portal-sessies van gasten; het verbruik per sessie is informatief.",
     "actie": "Niets nodig.", "ernst_max": "laag", "richting": ""},
]

_STATE = {"t": 0, "regels": [], "eigen": [], "lock": threading.Lock(), "hits": {}, "flush": 0}


def _compileer(regels, uit):
    out = []
    for r in regels:
        if r["id"] in uit:
            continue
        try:
            out.append(dict(r, _re=re.compile(r["patroon"], re.I)))
        except re.error:
            continue
    return out


def _eigen_regels(c):
    out = []
    for r in c.execute("SELECT id, patroon, titel, uitleg, actie, ernst_max, richting FROM kennis"):
        out.append({k: r[k] or "" for k in r.keys()} | {"eigen": True})
    return out


def alle(c):
    """Ingebouwde + eigen regels met aan/uit en treffers."""
    stat = {r["id"]: dict(r) for r in c.execute("SELECT id, aan, hits, laatst FROM kennis_stat")}
    out = []
    for r in REGELS + _eigen_regels(c):
        s = stat.get(r["id"], {})
        out.append(dict(r, aan=bool(s.get("aan", 1)), hits=s.get("hits", 0), laatst=s.get("laatst", 0), eigen=r.get("eigen", False)))
    return out


def _vernieuw(c=None):
    if time.time() - _STATE["t"] < 120 and _STATE["regels"]:
        return
    eigen_c = c is None
    try:
        if eigen_c:
            c = kern.db()
        uit = {r[0] for r in c.execute("SELECT id FROM kennis_stat WHERE aan=0")}
        _STATE["regels"] = _compileer(REGELS + _eigen_regels(c), uit)
        _STATE["eigen"] = [dict(r) for r in c.execute("SELECT waarde, label, soort FROM eigen")]
        _STATE["t"] = time.time()
    except Exception as ex:
        kern.log("kennis laden:", repr(ex))
        if not _STATE["regels"]:
            _STATE["regels"] = _compileer(REGELS, set())
            _STATE["t"] = time.time()
    finally:
        if eigen_c and c is not None:
            c.close()


def vergeet_cache():
    _STATE["t"] = 0


def match(tekst, max_n=6, c=None):
    _vernieuw(c)
    if not tekst:
        return []
    hits = []
    for r in _STATE["regels"]:
        m = r["_re"].search(tekst)
        if m:
            hits.append((m.start(), r))
    hits.sort(key=lambda x: x[0])
    return [r for _, r in hits[:max_n]]


def eigen_in(tekst, c=None):
    """Eigen-infrastructuur-items die in de tekst voorkomen."""
    _vernieuw(c)
    if not tekst:
        return []
    ips = set(kern.IPRE.findall(tekst))
    out = []
    for e in _STATE["eigen"]:
        w = e["waarde"]
        if "/" in w:
            try:
                net = ipaddress.ip_network(w, strict=False)
                if any(kern.ip_obj(ip) in net for ip in ips if kern.ip_obj(ip) and kern.ip_obj(ip).version == net.version):
                    out.append(e)
            except ValueError:
                continue
        elif kern.is_ip(w):
            if w in ips or (":" in w and w in tekst):
                out.append(e)
        elif w and w.lower() in tekst.lower():
            out.append(e)
    return out


def _tel(ids):
    with _STATE["lock"]:
        for i in ids:
            _STATE["hits"][i] = _STATE["hits"].get(i, 0) + 1
        if time.time() - _STATE["flush"] > 60:
            _flush_locked()


def _flush_locked():
    if not _STATE["hits"]:
        return
    try:
        import sqlite3
        c = sqlite3.connect(kern.DB, timeout=2)
        try:
            for i, n in _STATE["hits"].items():
                c.execute("INSERT INTO kennis_stat(id, aan, hits, laatst) VALUES(?,1,?,?) ON CONFLICT(id) DO UPDATE SET hits=hits+?, laatst=?",
                          (i, n, kern.nu(), n, kern.nu()))
            c.commit()
        finally:
            c.close()
        _STATE["hits"] = {}
    except Exception:
        pass
    _STATE["flush"] = time.time()


def flush():
    with _STATE["lock"]:
        _flush_locked()


atexit.register(flush)


def blok(tekst, max_tekens=None, tel=True):
    """Tekst die achteraan een AI-prompt komt: de toepasselijke vakkennis en eigen infrastructuur. '' als niets past."""
    regels = match(tekst)
    eigen = eigen_in(tekst)
    if not regels and not eigen:
        return ""
    max_tekens = max_tekens or kern.EI("KENNIS_MAX_TEKENS", 1400)
    delen = ["\n"]
    if eigen:
        delen.append("EIGEN INFRASTRUCTUUR (van de eigenaar zelf; nooit als dreiging, C2 of beaconing behandelen, geen CTI nodig): " +
                     "; ".join(f"{e['waarde']} = {e['label'] or 'eigen'}" for e in eigen[:6]))
    if regels:
        delen.append("VAKKENNIS (vaste, gecontroleerde feiten over deze software en dit netwerk; gebruik ze bij je oordeel en spreek ze niet tegen):")
        for r in regels:
            s = f"- {r['titel']}: {r['uitleg']}"
            if r.get("ernst_max"):
                s += f" Ernst hooguit {r['ernst_max']}, tenzij de feiten een echte, lopende aanval tonen."
            if r.get("actie"):
                s += f" Juiste actie: {r['actie']}"
            delen.append(s)
    out = "\n".join(delen)
    if len(out) > max_tekens:
        out = out[:max_tekens].rsplit("\n", 1)[0]
    if tel:
        _tel([r["id"] for r in regels] + [f"eigen:{e['waarde']}" for e in eigen])
    return out


def ernst_grens(tekst):
    """Laagste 'ernst hooguit' van de regels die passen (of None)."""
    gr = [ERNST.index(r["ernst_max"]) for r in match(tekst) if r.get("ernst_max") in ERNST]
    return ERNST[min(gr)] if gr else None


# ---------------------------------------------------------------- beheer
def regel_bewaar(c, d):
    rid = re.sub(r"[^a-z0-9-]", "-", (d.get("id") or "").lower()).strip("-")[:40] or f"eigen-{int(time.time())}"
    if any(r["id"] == rid for r in REGELS):
        raise ValueError("die naam is van een ingebouwde regel")
    patroon = (d.get("patroon") or "").strip()
    if not patroon or len(patroon) > 300:
        raise ValueError("patroon ontbreekt of is te lang")
    try:
        re.compile(patroon, re.I)
    except re.error as ex:
        raise ValueError(f"ongeldig patroon: {ex}")
    ernst = (d.get("ernst_max") or "").strip().lower()
    if ernst and ernst not in ERNST:
        raise ValueError("ernst_max moet laag, midden of hoog zijn")
    c.execute("INSERT OR REPLACE INTO kennis(id, patroon, titel, uitleg, actie, ernst_max, richting, ts) VALUES(?,?,?,?,?,?,?,?)",
              (rid, patroon, kern.clip(d.get("titel") or rid, 80), kern.clip(d.get("uitleg") or "", 600), kern.clip(d.get("actie") or "", 300),
               ernst, kern.clip(d.get("richting") or "", 10), kern.nu()))
    c.commit()
    vergeet_cache()
    return rid


def regel_aan(c, rid, aan_):
    c.execute("INSERT INTO kennis_stat(id, aan) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET aan=excluded.aan", (rid, 1 if aan_ else 0))
    c.commit()
    vergeet_cache()


def regel_weg(c, rid):
    c.execute("DELETE FROM kennis WHERE id=?", (rid,))
    c.commit()
    vergeet_cache()


def eigen_bewaar(c, waarde, label, soort="eigen"):
    w = (waarde or "").strip().lower()
    if kern.is_ip(w):
        pass
    else:
        try:
            w = str(ipaddress.ip_network(w, strict=False))
        except ValueError:
            if not re.fullmatch(r"[a-z0-9.-]{3,253}", w) or "." not in w:
                raise ValueError("geef een IP-adres, netwerk (CIDR) of domeinnaam")
    c.execute("INSERT INTO eigen(waarde, label, soort, ts) VALUES(?,?,?,?) ON CONFLICT(waarde) DO UPDATE SET label=excluded.label, soort=excluded.soort",
              (w, kern.clip(label or "", 80), soort if soort in ("eigen", "vertrouwd") else "eigen", kern.nu()))
    c.commit()
    vergeet_cache()
    return w


def eigen_weg(c, eid):
    c.execute("DELETE FROM eigen WHERE id=?", (eid,))
    c.commit()
    vergeet_cache()


def eigen_lijst(c):
    return [dict(r) for r in c.execute("SELECT id, waarde, label, soort, ts FROM eigen ORDER BY waarde")]


def voorstellen(c, c1):
    """Publieke IP's die waarschijnlijk van jezelf zijn (v1 noemt ze 'eigen' of het zijn doelen van je eigen diensten)."""
    al = {r[0] for r in c.execute("SELECT waarde FROM eigen")}
    out = {}
    for it in kern.v1_items(c1):
        t = f"{it.get('titel') or ''} {it.get('uitleg') or ''}"
        if "(eigen" not in t.lower() and "eigen dienst" not in t.lower():
            continue
        m = re.search(r"—\s*([\w .-]+?)\s*\(eigen", t)
        for ip in kern.IPRE.findall(t):
            if kern.publiek(ip) and ip not in al:
                out[ip] = {"waarde": ip, "label": (m.group(1).strip() + " (eigen)") if m else "eigen dienst", "reden": kern.clip(it.get("titel"), 120)}
    if c1 is not None:
        try:
            for r in c1.execute("SELECT ip, reden FROM cti_log ORDER BY ts DESC LIMIT 50"):
                if r["ip"] in out:
                    out[r["ip"]]["reden"] += " — er werd al CTI-budget aan besteed"
        except Exception:
            pass
    return list(out.values())[:10]


def toepassing(c, c1):
    """Huidige v1-items waarop een regel van toepassing is, en of de AI de ernst hoger inschatte dan de regel toelaat."""
    out = []
    for it in kern.v1_items(c1):
        tekst = f"{it.get('titel') or ''}\n{it.get('uitleg') or ''}"
        regels = match(tekst, c=c)
        if not regels:
            continue
        grens = [ERNST.index(r["ernst_max"]) for r in regels if r.get("ernst_max") in ERNST]
        sev = kern.sev_num(it.get("severity"))
        out.append({"cat": it["cat"], "key": it.get("key"), "titel": it.get("titel"), "ernst": kern.SEV[sev],
                    "regels": [{"id": r["id"], "titel": r["titel"]} for r in regels],
                    "te_hoog": bool(grens) and sev > min(grens), "grens": ERNST[min(grens)] if grens else None})
    out.sort(key=lambda x: (not x["te_hoog"], x["cat"]))
    return out
