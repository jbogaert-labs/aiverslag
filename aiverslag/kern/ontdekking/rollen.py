# kern/ontdekking/rollen.py — ext55: de rol van een toestel (router, switch, AP, server, NAS, camera …) uit wat het verslag al weet, met
# een zekerheid en de redenen ("waarom camera?"), en wat een rol aan monitors krijgt (de sjablonen).
#   regels     een tabel (rol, gewicht 0..1, reden, voorwaarde) over het samengevoegde toestel, zijn diensten, SNMP en de rol van zijn
#              VLAN. Per rol samen: 1 − Π(1 − w); de beste rol wint vanaf 0,4, anders geen rol. Jouw rol (rol_eigen) wint altijd
#   sjablonen  rol → monitors (code, geen meta): server, NAS, camera, printer en IoT; router, switch en AP hebben al automatische
#              monitors; tv, telefoon en pc komen en gaan (geen monitors, tenzij je het toestel zelf laat bewaken: dan een ping)
#   monitors   het blok rolmonitors voor bewaking.automatisch(): alleen lezen (de ronde houdt het schrijfslot van werk.db vast)
import re
import sqlite3

from .. import E, EI, werkdb
from ..werkdb import uit_js, nu

ROLLEN = {"router": ("Router/firewall", "🧱"), "switch": ("Switch", "🔀"), "ap": ("Access point", "📶"), "server": ("Server", "🖥️"),
          "nas": ("NAS", "🗄️"), "camera": ("Camera", "📷"), "printer": ("Printer", "🖨️"), "iot": ("IoT", "💡"),
          "tv": ("Tv/mediaspeler", "📺"), "telefoon": ("Telefoon/tablet", "📱"), "pc": ("Pc/laptop", "💻")}
DREMPEL = 0.4                                     # vanaf deze zekerheid krijgt een toestel een rol
ZEKER = 0.6                                       # vanaf deze zekerheid wordt een bewaakte rol standaard bewaakt
# kind → (bewaking-soort, poort, naamstuk); de id van een rolmonitor is auto:rol-<toestel-id>-<kind>
KINDEREN = {"ping": ("ping", None, ""), "ssh": ("tcp", 22, " SSH"), "smb": ("tcp", 445, " SMB"), "https": ("tls", None, " HTTPS"),
            "rtsp": ("tcp", 554, " RTSP"), "ipp": ("tcp", 631, " IPP")}
_PRINTER_MERK = re.compile(r"\b(?:brother|epson|canon|hp|hewlett|kyocera|lexmark|xerox)\b", re.I)
_PRINTER_NAAM = re.compile(r"print|mfc|laserjet", re.I)
_NAS_NAAM = re.compile(r"synology|qnap|\bnas\b", re.I)
_CAM_NAAM = re.compile(r"cam|ipc|doorbell|deurbel", re.I)
_TV = re.compile(r"bravia|chromecast|roku|shield|apple-?tv|smart-?tv", re.I)
_TEL_NAAM = re.compile(r"iphone|ipad|android|galaxy|pixel", re.I)
_PC_NAAM = re.compile(r"desktop|laptop|macbook|\bpc-", re.I)


def _netdetect():
    try:
        from ..netwerk import detect
        return detect.IOT_FABRIKANT, detect.CAMERA_FABRIKANT
    except Exception:                              # zonder de netwerkmodule: geen merk-signalen voor IoT en camera
        return re.compile(r"(?!)"), re.compile(r"(?!)")


def signalen(r, diensten):
    """Wat de regels lezen, uit een rij van ont_toestel (dict, met data als dict) en de open poorten (set)."""
    d = r.get("data") if isinstance(r.get("data"), dict) else (uit_js(r.get("data"), {}) or {})
    s = d.get("sig") or {}
    snmp = r.get("snmp") if isinstance(r.get("snmp"), dict) else (uit_js(r.get("snmp"), {}) or {})
    namen = " ".join(str(x) for x in (r.get("naam"), r.get("hostname"), d.get("alias"), r.get("naam_eigen")) if x)
    return {"sig": s, "poorten": set(diensten or ()), "fab": str(r.get("fabrikant") or ""), "os": str(r.get("os") or "").lower(),
            "namen": namen, "snmp": str((snmp or {}).get("fabrikant") or "").lower(), "vlan_rol": str(d.get("vlan_rol") or "").lower(),
            "wisselend": bool(r.get("wisselend")), "draadloos": bool(r.get("draadloos"))}


def _regels():
    iot, cam = _netdetect()
    p = lambda *ps: (lambda x: all(q in x["poorten"] for q in ps))
    return [
        ("router", 1.0, "IP-adres van de firewall", lambda x: x["sig"].get("firewall")),
        ("switch", 1.0, "switch uit de netwerkronde (V5_SWITCHES)", lambda x: x["sig"].get("switch")),
        ("ap", 1.0, "access point van de Omada-controller", lambda x: x["sig"].get("ap")),
        ("server", 1.0, "deze server", lambda x: x["sig"].get("eigen")),
        ("server", 0.9, "host van de inspecteur", lambda x: x["sig"].get("inspecteur")),
        ("server", 0.9, "Proxmox-host (PVE_URL)", lambda x: x["sig"].get("pve")),
        ("server", 0.7, "VM of container op Proxmox", lambda x: x["sig"].get("proxmox_vm")),
        ("server", 0.8, "SSH en de Proxmox-webinterface (22 + 8006) open", p(22, 8006)),
        ("server", 0.6, "SNMP-agent net-snmp", lambda x: x["snmp"] == "net-snmp"),
        ("server", 0.5, "SSH open en Linux", lambda x: 22 in x["poorten"] and "linux" in x["os"]),
        ("nas", 0.9, "SNMP: Synology of QNAP", lambda x: x["snmp"] in ("synology", "qnap")),
        ("nas", 0.8, "NAS-webinterface (5000/5001) en SMB (445) open", lambda x: 445 in x["poorten"] and (5000 in x["poorten"] or 5001 in x["poorten"])),
        ("nas", 0.6, "fabrikant of naam: Synology, QNAP of NAS", lambda x: bool(_NAS_NAAM.search(x["fab"]) or _NAS_NAAM.search(x["namen"]))),
        ("camera", 0.8, "fabrikant van camera's", lambda x: bool(cam.search(x["fab"]))),
        ("camera", 0.7, "RTSP (554) open", p(554)),
        ("camera", 0.5, "in het camera-VLAN", lambda x: x["vlan_rol"] == "camera"),
        ("camera", 0.5, "naam als een camera (cam, ipc, deurbel)", lambda x: bool(_CAM_NAAM.search(x["namen"]))),
        ("printer", 0.8, "afdrukpoort (631 of 515) open", lambda x: 631 in x["poorten"] or 515 in x["poorten"]),
        ("printer", 0.5, "fabrikant van printers", lambda x: bool(_PRINTER_MERK.search(x["fab"]))),
        ("printer", 0.5, "naam als een printer", lambda x: bool(_PRINTER_NAAM.search(x["namen"]))),
        ("iot", 0.7, "fabrikant van IoT-toestellen", lambda x: bool(iot.search(x["fab"]))),
        ("iot", 0.6, "in het IoT-VLAN", lambda x: x["vlan_rol"] == "iot"),
        ("iot", 0.5, "MQTT (1883) open", p(1883)),
        ("tv", 0.7, "Cast (8008/8009) open", lambda x: 8008 in x["poorten"] or 8009 in x["poorten"]),
        ("tv", 0.5, "naam of fabrikant van een tv of mediaspeler", lambda x: bool(_TV.search(x["namen"]) or _TV.search(x["fab"]))),
        ("telefoon", 0.7, "besturingssysteem iOS of Android", lambda x: "ios" in x["os"] or "android" in x["os"]),
        ("telefoon", 0.6, "naam als een telefoon of tablet", lambda x: bool(_TEL_NAAM.search(x["namen"]))),
        ("telefoon", 0.4, "wisselend MAC-adres op wifi", lambda x: x["wisselend"] and x["draadloos"]),
        ("pc", 0.7, "besturingssysteem Windows of macOS", lambda x: "windows" in x["os"] or "macos" in x["os"] or "mac os" in x["os"]),
        ("pc", 0.7, "SMB (445) en extern bureaublad (3389) open", p(445, 3389)),
        ("pc", 0.5, "naam als een pc of laptop", lambda x: bool(_PC_NAAM.search(x["namen"]))),
    ]


def bepaal(r, diensten=()):
    """(rol of None, rol_bron, rol_zeker, redenen [{rol, w, reden}]) voor één toestel. rol_eigen wint (bron 'jij', zekerheid 1)."""
    x = signalen(r, diensten)
    redenen, score = [], {}
    for rol, w, reden, f in _regels():
        try:
            ja = f(x)
        except Exception:                          # één kapotte regel mag de andere niet tegenhouden
            ja = False
        if ja:
            redenen.append({"rol": rol, "w": w, "reden": reden})
            score[rol] = 1 - (1 - score.get(rol, 0.0)) * (1 - w)
    beste = max(ROLLEN, key=lambda k: (round(score.get(k, 0.0), 6), -list(ROLLEN).index(k)))
    zeker = round(score.get(beste, 0.0), 3)
    eigen = r.get("rol_eigen")
    if eigen in ROLLEN:
        return eigen, "jij", 1.0, redenen
    if zeker >= DREMPEL:
        return beste, "auto", zeker, redenen
    return None, "auto", zeker, redenen


def bewaak_rollen():
    return {x.strip().lower() for x in (E("V5_ONTDEK_BEWAAK_ROLLEN", "server,nas,camera") or "").split(",") if x.strip()}


def max_mon():
    return max(0, min(300, EI("V5_ONTDEK_MAX_MON", 60)))


def bewaakt(r):
    """Krijgt dit toestel monitors? Jouw keuze (0/1) wint, ook bij een wisselend MAC-adres (een Proxmox-VM of Docker-container krijgt er
    vaak een); wisselend niet vanzelf; deze server standaard niet (die is altijd 'op'); anders volgens de rol: een rol uit
    V5_ONTDEK_BEWAAK_ROLLEN die je zelf koos of die zeker genoeg is."""
    if r.get("bewaken") in (0, 1):
        return bool(r["bewaken"])
    if r.get("wisselend"):
        return False
    d = r.get("data") if isinstance(r.get("data"), dict) else (uit_js(r.get("data"), {}) or {})
    if (d.get("sig") or {}).get("eigen"):
        return False
    return bool(r.get("rol")) and r["rol"] in bewaak_rollen() and (bool(r.get("rol_eigen")) or (r.get("rol_zeker") or 0) >= ZEKER)


def sjabloon(rol, poorten, expliciet=False):
    """De monitors die een rol krijgt: [{kind, soort, poort, interval_s, bevat}]. 'expliciet' (jij zei bewaken) geeft een rol zonder
    sjabloon (tv, telefoon, pc, geen rol) toch een ping; router, switch en AP nooit (die hebben al automatische monitors)."""
    p = set(poorten or ())
    uit = []

    def k(kind, poort=None, interval=None, bevat=None):
        s, pv, _ = KINDEREN[kind]
        uit.append({"kind": kind, "soort": s, "poort": poort or pv, "interval_s": interval, "bevat": bevat})

    if rol == "server":
        k("ping")
        if 22 in p:
            k("ssh", bevat="SSH-")
        if 443 in p:
            k("https", 443)
        elif 8006 in p:
            k("https", 8006)
    elif rol == "nas":
        k("ping")
        if 445 in p:
            k("smb")
        if 5001 in p:
            k("https", 5001)
    elif rol == "camera":
        k("ping")
        if 554 in p:
            k("rtsp")
    elif rol == "printer":
        k("ping")
        if 631 in p:
            k("ipp")
    elif rol == "iot":
        k("ping", interval=600)
    elif expliciet and rol not in ("router", "switch", "ap"):
        k("ping")
    return uit


def sjabloon_kinderen(rol):
    """Alle soorten monitors die een rol kan krijgen (voor het overzicht), ongeacht de open poorten."""
    return [x["kind"] for x in sjabloon(rol, {22, 443, 445, 554, 631, 5001})]


def weergave(r):
    """De naam die je ziet: jouw naam → de alias uit de toestelkaart → de naam → de hostnaam → het IP."""
    d = r.get("data") if isinstance(r.get("data"), dict) else (uit_js(r.get("data"), {}) or {})
    for x in (r.get("naam_eigen"), d.get("alias"), r.get("naam"), r.get("hostname"), r.get("ip")):
        if x and str(x).strip():
            return str(x).strip()
    return "toestel"


# ---------------------------------------------------------------- het blok rolmonitors voor de bewaking
def _lees():
    """Alleen-lezen verbinding met werk.db (de ronde houdt het schrijfslot vast; lezen mag naast een schrijver in WAL)."""
    c = sqlite3.connect(f"file:{werkdb.pad()}?mode=ro", uri=True, timeout=10)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA query_only=1")
    return c


def monitors(bestaand):
    """Het blok rolmonitors, na de automatische lijst van de bewaking ('bestaand'). Geeft (lijst, tellers): lijst in de vorm van
    bewaking.automatisch() (ids auto:rol-<toestel>-<kind>), tellers {gemaakt, niet_gemaakt, dubbel, ts}. Onder de grens: wat al bestaat,
    dan actieve toestellen, jouw rol, de zekerheid, het laatst gezien. Schrijft niets: sync_auto bewaart de tellers op zijn eigen
    verbinding. Werpt bij een fout (de bewaking houdt dan de bestaande rolmonitors: fail closed)."""
    from .. import bewaking as B
    t = nu()
    bestaand = list(bestaand or [])
    ids = {m["id"] for m in bestaand}
    c = _lees()
    try:
        rijen = [dict(r) for r in c.execute("SELECT * FROM ont_toestel WHERE (ip IS NOT NULL AND ip != '') OR (hostname IS NOT NULL AND hostname != '')")]
        diensten = {}
        for d in c.execute("SELECT toestel, poort FROM ont_dienst WHERE open=1 AND proto='tcp'"):
            diensten.setdefault(d["toestel"], set()).add(d["poort"])
        eigen = [dict(r) for r in c.execute("SELECT id, soort, doel, poort FROM mon_monitor WHERE bron='jij'")]
        al = {r[0] for r in c.execute("SELECT id FROM mon_monitor WHERE id LIKE 'auto:rol-%'")}
    finally:
        c.close()
    sleutel = lambda m: (B.host_van(m), m.get("soort"), int(m["poort"]) if m.get("poort") else None)
    dubbel = {sleutel(m) for m in bestaand + eigen}
    infra = {B.host_van(m) for m in bestaand if str(m["id"]).startswith(("auto:fw-", "auto:sw-", "auto:ap-", "auto:pve-", "auto:host-"))}
    kandidaten, n_dubbel = [], 0
    # actieve toestellen eerst: twee rijen op hetzelfde doel (een vervangen camera met hetzelfde IP) → het toestel dat nu gezien wordt
    # krijgt het, de andere telt als dubbel; daarna wie al rolmonitors heeft (geen wissel tussen twee actieve), jouw rol, de zekerheid
    hebben = {mid[len("auto:rol-"):].rsplit("-", 1)[0] for mid in al}
    rijen.sort(key=lambda r: (0 if r.get("actief") else 1, 0 if r["id"] in hebben else 1, 0 if r.get("rol_eigen") else 1,
                              -(r.get("rol_zeker") or 0.0), -(r.get("laatst") or 0), r["id"]))
    for r in rijen:
        r["data"] = uit_js(r.get("data"), {}) or {}
        if not bewaakt(r):
            continue
        doel = (r.get("ip") or r.get("hostname") or "").strip()
        if not doel or not B._host_ok(doel) or doel.lower() in infra:
            continue
        naam = weergave(r)
        groep = ROLLEN[r["rol"]][0] if r.get("rol") in ROLLEN else "Ontdekt"
        for s in sjabloon(r.get("rol"), diensten.get(r["id"]), expliciet=r.get("bewaken") == 1):
            mid = f"auto:rol-{r['id']}-{s['kind']}"
            m = {"id": mid, "bron": "auto", "aan": 1, "naam": (naam + KINDEREN[s["kind"]][2])[:60], "soort": s["soort"], "doel": doel,
                 "poort": s["poort"], "groep": groep, "ouder": None}
            if s["interval_s"]:
                m["interval_s"] = s["interval_s"]
            if s["bevat"]:
                m["bevat"] = s["bevat"]
            if s["kind"] == "ping" and r.get("draadloos") and r.get("ap"):
                ap = "auto:ap-" + B._slug(r["ap"])       # alleen de ping van een draadloos toestel hangt expliciet aan zijn AP
                if ap in ids:
                    m["ouder"] = ap
            if not B.ID_RE.match(mid):
                continue
            # een NIEUWE rolmonitor alleen voor een actief toestel of een dat je zelf liet bewaken: de bronnen kennen toestellen die al
            # maanden weg zijn (hun monitor zou meteen 'ligt plat' melden); een bestaande blijft (offline gaan houdt ze)
            if mid not in al and not r.get("actief") and r.get("bewaken") != 1:
                continue
            if sleutel(m) in dubbel:
                n_dubbel += 1
                continue
            dubbel.add(sleutel(m))
            kandidaten.append((0 if mid in al else 1, 0 if r.get("actief") else 1, 0 if r.get("rol_eigen") else 1, -(r.get("rol_zeker") or 0.0),
                               -(r.get("laatst") or 0), r.get("eerst") or 0, mid, m))
    kandidaten.sort(key=lambda x: x[:7])
    n = max_mon()
    lijst = [x[-1] for x in kandidaten[:n]]
    return lijst, {"gemaakt": len(lijst), "niet_gemaakt": max(0, len(kandidaten) - n), "dubbel": n_dubbel, "ts": t}
