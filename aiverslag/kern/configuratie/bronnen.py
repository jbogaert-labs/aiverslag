# kern/configuratie/bronnen.py — de drie bronnen van ext56, alleen lezen:
#   opnsense(redactor)          config.xml via de API (eigen streaming-GET, met een grens op de grootte), ontleed en geredigeerd
#   switch_config(…)            een Easy Smart-leesbeurt (kern.netwerk) → dict voor canon.lijnen_dict
#   omada_config(…)             de Omada-instellingen (kern.netwerk, Omada.config()) → dict
#   CONFIG_PAGINAS              de extra switchpagina's met hun toegelaten variabelen (de eerste is verplicht); kern.netwerk.easysmart
#                               leest ze in dezelfde sessie als de gewone pagina's
# Nooit een restore, upload of schrijfactie; nooit UserAccountRpm.htm of een .cgi; nooit het SSID-detail van Omada (de PSK).
# Ruwe bytes en ruwe JSON gaan meteen na het canoniseren weg; elke fout wordt CaptureFout zonder de oorspronkelijke tekst.
import re
import ipaddress
import xml.etree.ElementTree as ET
from urllib.parse import urlsplit

from .. import E, EI, aan
from .geheim import CaptureFout
from . import canon

# §5 [te verifiëren]: (pad, toegelaten variabelen…); de eerste variabele is de verplichte
CONFIG_PAGINAS = {
    "ip": ("/IpSettingRpm.htm", "ip_ds.state", "ip_ds.vlan", "ip_ds.ipStr", "ip_ds.netmaskStr", "ip_ds.gatewayStr"),
    "igmp": ("/IgmpSnoopingRpm.htm", "igmp_ds.state"),
    "lag": ("/PortTrunkRpm.htm", "trunk_conf"),
    "spiegel": ("/PortMirrorRpm.htm", "MirrEn", "MirrPort", "mirr_info"),
    "qos": ("/QosBasicRpm.htm", "qosMode", "pPri"),
    "bandbreedte": ("/QosBandWidthControlRpm.htm", "bcInfo"),
    "storm": ("/QosStormControlRpm.htm", "scInfo"),
    "mtu_vlan": ("/VlanMtuRpm.htm", "mtu_ds"),
    "poort_vlan": ("/VlanPortBasicRpm.htm", "pvlan_ds"),
}
BASIS_OPTIONEEL = ("vlan", "pvid", "lus", "poe")
DOWNLOAD_PAD = "/api/core/backup/download/this"
RECHT = ("geef de API-gebruiker het recht 'Diagnostics: Configuration History' (oudere versies: 'Diagnostics: Backup & Restore')")
RECHT_APART = " en zet voor die gebruiker 'System: Deny config write' aan"
# §6: vluchtige sleutels, alleen voor de sectie toestellen
OMADA_VLUCHTIG = ("ts", "time", "timestamp", "lastseen", "uptime", "status", "statuscategory", "clientnum", "clients", "download", "upload",
                  "traffic", "activity", "cpuutil", "memutil", "online", "needupgrade", "lastupdate", "updatetime", "createtime", "modifytime",
                  "modifiedtime", "createdtime")
OMADA_DELEN = ("site", "netwerken", "profielen", "acl_eap", "acl_gateway", "acl_switch", "wlans")
# Fabrieksnamen die op elk toestel staan (VLAN 1 'Default' van de Easy Smart-switch, de vaste poortprofielen 'All' en 'Disable' en
# de site 'Default' van Omada): geen naam voor de anonieme export, die namen als heel woord en hoofdletterongevoelig vervangt (elk
# 'all', 'default' en 'disable'). kern.export.bouw.netwerk_namen gebruikt dezelfde lijst.
FABRIEKSNAMEN = ("default", "standaard", "all", "disable")


class OpnFout(Exception):
    """Een fout van de download, met een tekst die alleen het soort fout en een advies noemt."""


def _ip_privé(h):
    try:
        ip = ipaddress.ip_address(str(h or "").strip("[]"))
    except ValueError:
        return None
    return str(ip) if (ip.is_private and not ip.is_loopback) else None


# ---------------------------------------------------------------- §7.1 OPNsense
def opnsense_status():
    """'uit' | 'niet ingesteld' | None (ingesteld)."""
    if not aan("V5_CONFIG", True) or not aan("V5_CONFIG_OPNSENSE", True):
        return "uit"
    if not E("OPN_URL"):
        return "niet ingesteld"
    return None


def sleutel():
    """(key, secret, apart): OPN_KEY_CONFIG/OPN_SECRET_CONFIG als die er zijn, anders de leessleutel OPN_KEY/OPN_SECRET."""
    k, s = E("OPN_KEY_CONFIG"), E("OPN_SECRET_CONFIG")
    if k and s:
        return k, s, True
    return E("OPN_KEY"), E("OPN_SECRET"), False


def max_bytes():
    return max(1, min(32, EI("V5_CONFIG_MAX_MB", 16))) * 1024 * 1024


def download(timeout=60):
    """De ruwe config.xml (bytes). Eigen streaming-GET met een grens op de grootte. Werpt OpnFout met een veilige tekst."""
    import requests
    url = (E("OPN_URL") or "").rstrip("/")
    key, secret, apart = sleutel()
    if not (url and key and secret):
        raise OpnFout("geen OPNsense-API ingesteld (OPN_URL / OPN_KEY / OPN_SECRET)")
    v = E("INZ_OPN_VERIFY", "0")
    verify = v if v not in ("0", "1") else v == "1"
    if isinstance(verify, str):
        import os
        if not os.path.exists(verify):
            verify = False
    grens = max_bytes()
    try:
        with requests.get(url + DOWNLOAD_PAD, auth=(key, secret), verify=verify, timeout=timeout, stream=True,
                          headers={"User-Agent": "aiverslag-configuratie/56 (alleen lezen)"}) as r:
            if r.status_code in (401, 403):
                raise OpnFout(f"HTTP {r.status_code}: {RECHT}" + (RECHT_APART if apart else ""))
            if r.status_code != 200:
                raise OpnFout(f"HTTP {r.status_code} van de back-up-API")
            stukken, n = [], 0
            for stuk in r.iter_content(65536):
                n += len(stuk)
                if n > grens:
                    raise OpnFout("config.xml groter dan V5_CONFIG_MAX_MB")
                stukken.append(stuk)
            return b"".join(stukken)
    except OpnFout:
        raise
    except requests.Timeout:
        raise OpnFout("time-out bij het ophalen van config.xml") from None
    except requests.RequestException as ex:
        raise OpnFout(f"OPNsense niet bereikbaar ({type(ex).__name__})") from None


_DECL = re.compile(rb"^\s*<\?xml[^>]*?encoding\s*=\s*[\"']([A-Za-z0-9._-]+)[\"']")


def controleer(raw):
    """Vóór het ontleden: geen DOCTYPE of ENTITY (ergens), alleen UTF-8/ASCII, <opnsense in de eerste 2 kB. Werpt OpnFout."""
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        raise OpnFout("lege config.xml")
    if b"<!DOCTYPE" in raw or b"<!ENTITY" in raw or b"<!doctype" in raw.lower()[:4096]:
        raise OpnFout("config.xml geweigerd (DOCTYPE of ENTITY)")
    m = _DECL.match(raw[:200])
    if m and m.group(1).lower().replace(b"_", b"-") not in (b"utf-8", b"utf8", b"us-ascii", b"ascii"):
        raise OpnFout("config.xml met een andere codering dan UTF-8")
    if b"<opnsense" not in raw[:2048]:
        raise OpnFout("geen config.xml van OPNsense (geen <opnsense> vooraan)")


def ontleed(raw):
    """Bytes → ElementTree-wortel. Nooit een strikte decode: ongeldige UTF-8 wordt U+FFFD (in een geheim veld toch weggelaten)."""
    tekst = raw.decode("utf-8", errors="replace")
    tekst = re.sub(r"^\s*<\?xml[^>]*\?>", "", tekst, count=1)
    return ET.fromstring(tekst)


def _besch(t, redactor):
    """§7.1 alleen het pad van de URI uit de beschrijving van de revisie (geen querystring, geen IP, geen @host)."""
    s = str(t or "").replace(" made changes", "")
    s = s.split("?", 1)[0]
    m = re.search(r"(/[A-Za-z0-9_./-]*)", s)
    s = m.group(1) if m else s
    return redactor.tekst(s)[:200]


def revisie(root, redactor):
    """(gebruiker, revisie_ts, besch) uit <revision>."""
    rev = root.find("revision")
    if rev is None:
        return None, None, None
    g = (rev.findtext("username") or "").strip()
    g = re.sub(r"[\x00-\x1f\x7f]", "", g.split("@", 1)[0])[:64] or None
    try:
        ts = int(float(rev.findtext("time") or ""))
    except ValueError:
        ts = None
    b = _besch(rev.findtext("description") or "", redactor) or None
    return g, ts, b


def opnsense(redactor, raw=None):
    """§7.1 config.xml lezen en canoniseren. Geeft {status: 'ok'|'uit'|'niet ingesteld'|'fout', fout, regels, naam, host, gebruiker,
    revisie_ts, besch}. Werpt nooit; de fouttekst noemt nooit gegevens."""
    st = opnsense_status()
    if st:
        return {"status": st, "fout": None}
    stap = "download"
    try:
        if raw is None:
            raw = download()
        stap = "controle"
        controleer(raw)
        stap = "ontleden"
        root = ontleed(raw)
        raw = None                                        # de ruwe bytes zo vroeg mogelijk los
        if root.tag != "opnsense":
            raise OpnFout("geen config.xml van OPNsense")
        stap = "canoniseren"
        regels = canon.lijnen_xml(root, redactor, "opnsense")
        stap = "metadata"
        gebruiker, rts, besch = revisie(root, redactor)
        naam = redactor.waarde("opnsense", "system/hostname", "hostname", (root.findtext("system/hostname") or "").strip())
        if not naam or naam.startswith("«"):
            naam = "Firewall"
        host = _ip_privé(urlsplit(E("OPN_URL") or "").hostname)
        if not host:
            host = _ip_privé((root.findtext("interfaces/lan/ipaddr") or "").strip())
        return {"status": "ok", "fout": None, "regels": regels, "naam": naam[:64], "host": host or "", "gebruiker": gebruiker,
                "revisie_ts": rts, "besch": besch}
    except OpnFout as ex:
        return {"status": "fout", "fout": str(ex)[:300]}
    except CaptureFout as ex:
        return {"status": "fout", "fout": str(ex)[:300]}
    except Exception as ex:
        return {"status": "fout", "fout": f"{type(ex).__name__} in {stap}"}


# ---------------------------------------------------------------- §5 switch
def compact(poorten):
    """[1, 2, 3, 4, 8] → '1-4,8'."""
    p = sorted({int(x) for x in poorten or () if isinstance(x, int) or str(x).isdigit()})
    uit, i = [], 0
    while i < len(p):
        j = i
        while j + 1 < len(p) and p[j + 1] == p[j] + 1:
            j += 1
        uit.append(str(p[i]) if i == j else f"{p[i]}-{p[j]}")
        i = j + 1
    return ",".join(uit)


def redigeer(x, redactor, bron, pad, naam="", diepte=0):
    """Een ruwe structuur (extra switchpagina) → dezelfde structuur met geredigeerde bladwaarden (MAC-achtige waarden weg)."""
    if diepte > 20:
        return None
    if isinstance(x, dict):
        uit = {}
        for k, v in x.items():
            s = canon._seg(k)
            w = redigeer(v, redactor, bron, f"{pad}/{s}", str(k), diepte + 1)
            if w is not None:
                uit[s] = w
        return uit
    if isinstance(x, (list, tuple)):
        return [w for w in (redigeer(v, redactor, bron, pad, naam, diepte + 1) for v in list(x)[:4096]) if w is not None]
    t = canon._als_tekst(x).strip()
    if canon._MACACHTIG.match(t):
        return None
    return redactor.waarde(bron, pad, naam, t)


def switch_config(snap, extra, vorige_tekst=""):
    """Een leesbeurt (easysmart.Switch.lees) → (config-dict, scope). `extra` = de extra pagina's, al geredigeerd ({pagina: {…}}),
    samengevoegd met de vorige. Een optionele basispagina met reden 'sessie'/'fout' neemt de regels van de vorige versie over; met
    '404' ontbreekt ze (de scope verandert)."""
    reden = snap.get("pagina_reden") or {}
    info = snap.get("info") or {}
    d = {"systeem": {k: info.get(k) for k in ("naam", "ip", "masker", "gateway", "firmware", "hardware", "model") if info.get(k) not in (None, "")}}
    scope = {"info", "poorten"}

    def overnemen(prefix):
        o = canon.Overgedragen.uit_tekst(vorige_tekst, prefix)
        return o if o.regels else None

    def basis(k):
        """'ok' (gelezen), 'over' (vorige overnemen) of None (afwezig)."""
        if snap.get(k) is not None and k not in reden:
            return "ok"
        if reden.get(k) in ("sessie", "fout"):
            return "over"
        return None

    st_pvid, st_poe = basis("pvid"), basis("poe")
    poorten = []
    for p in snap.get("poorten") or []:
        nr = p.get("nr")
        if not isinstance(nr, int):
            continue
        e = {"nr": nr, "aan": p.get("aan"), "cfg": p.get("cfg"), "lag": p.get("lag")}
        if "fc_cfg" in p:
            e["fc_cfg"] = p.get("fc_cfg")
        if st_pvid == "ok":
            e["pvid"] = (snap.get("pvid") or {}).get(nr, p.get("pvid"))
        elif st_pvid == "over":
            o = overnemen(f"poort[{nr}]/pvid")
            if o:
                e["pvid"] = o
        if st_poe == "ok" and isinstance(p.get("poe"), dict):
            q = p["poe"]
            e["poe"] = {"aan": q.get("aan"), "prio": q.get("prio"), "limiet_w": q.get("limiet_w")}
        elif st_poe == "over":
            o = overnemen(f"poort[{nr}]/poe")
            if o:
                e["poe"] = o
        poorten.append(e)
    d["poort"] = poorten
    if st_pvid:
        scope.add("pvid")
    st = basis("vlan")
    if st == "ok":
        v = snap["vlan"]
        d["vlan"] = {"aan": v.get("aan"), "vlan": [{"vid": x.get("vid"), "naam": x.get("naam") or "", "tagged": compact(x.get("tagged")),
                                                    "untagged": compact(x.get("untagged"))} for x in v.get("vlans") or [] if isinstance(x, dict)]}
        scope.add("vlan")
    elif st == "over" and overnemen("vlan"):
        d["vlan"] = overnemen("vlan")
        scope.add("vlan")
    st = basis("lus")
    if st == "ok" and (snap.get("lus") or {}).get("aan") is not None:
        d["lus"] = {"aan": snap["lus"]["aan"]}
        scope.add("lus")
    elif st == "over" and overnemen("lus"):
        d["lus"] = overnemen("lus")
        scope.add("lus")
    if st_poe == "ok":
        d["poe"] = {"limiet_w": ((snap.get("poe") or {}).get("budget") or {}).get("limiet_w")}
        scope.add("poe")
    elif st_poe == "over" and overnemen("poe"):
        d["poe"] = overnemen("poe")
        scope.add("poe")
    if extra:
        d["pagina"] = {k: v for k, v in sorted(extra.items())}
        scope.update(f"pagina.{k}" for k in extra)
    return d, ",".join(sorted(scope))


def switch_namen(snap):
    """De namen die je de switch en zijn VLAN's gaf (voor de anonieme export); geen FABRIEKSNAMEN (VLAN 1 'Default') en van de VLAN's
    alleen een eigen naam: een rolwoord ('IoT', 'Gast', 'Camera') blijft leesbaar, met dezelfde filter als de SSID's in de export
    (kern.export.bouw.ssid_persoonlijk), anders werd elk 'IoT' in de anonieme export een pseudoniem. Een systeemnaam die nooit
    gewijzigd werd, is het model (de fabriekswaarde van 'Device Description', bv. TL-SG108E): geen naam, anders werd het model overal in
    de export (inventaris, kwetsbaarheden) een pseudoniem."""
    from ..export.bouw import ssid_persoonlijk
    vlans = [v.get("naam") for v in (snap.get("vlan") or {}).get("vlans") or [] if isinstance(v, dict)]
    info = snap.get("info") or {}
    fab = {str(x).strip().lower() for x in (info.get("model"), str(info.get("hardware") or "").split(" ")[0]) if str(x or "").strip()}
    sysnaam = info.get("naam") if not (isinstance(info.get("naam"), str) and info["naam"].strip().lower() in fab) else None
    uit = []
    for x in [sysnaam, snap.get("naam")] + [n for n in vlans if isinstance(n, str) and ssid_persoonlijk(n)]:
        if isinstance(x, str) and x.strip() and x.strip() not in uit and x.strip().lower() not in FABRIEKSNAMEN:
            uit.append(x.strip()[:64])
    return uit


# ---------------------------------------------------------------- §6 Omada
_ID_SLEUTEL = re.compile(r"(?:Id|Ids|ID)$")


def _id_namen(data):
    """{id: naam} van de netwerken, profielen, WLAN's en SSID's in deze vangst (om *Id-waarden te vertalen)."""
    uit = {}

    def neem(x, *velden):
        if isinstance(x, dict):
            i = x.get("id") or x.get("_id")
            n = next((x.get(v) for v in velden if isinstance(x.get(v), str) and x.get(v)), None)
            if isinstance(i, str) and i and n:
                uit[i] = n[:64]
    for x in data.get("netwerken") or []:
        neem(x, "name", "networkName")
    for x in data.get("profielen") or []:
        neem(x, "name", "profileName")
    for w in data.get("wlans") or []:
        if isinstance(w, dict):
            if isinstance(w.get("id"), str) and w.get("naam"):
                uit[w["id"]] = str(w["naam"])[:64]
            for s in w.get("ssids") or []:
                neem(s, "name", "ssidName", "ssid")
    return uit


def _vertaal(x, namen, diepte=0):
    """*Id/*Ids-waarden die naar een object in deze vangst wijzen → de naam; de rest blijft."""
    if diepte > 20:
        return x
    if isinstance(x, dict):
        uit = {}
        for k, v in x.items():
            if isinstance(k, str) and _ID_SLEUTEL.search(k) and k not in ("id", "_id"):
                if isinstance(v, str) and v in namen:
                    v = namen[v]
                elif isinstance(v, list):
                    v = [namen.get(i, i) if isinstance(i, str) else i for i in v]
            uit[k] = _vertaal(v, namen, diepte + 1)
        return uit
    if isinstance(x, list):
        return [_vertaal(v, namen, diepte + 1) for v in x]
    return x


def omada_config(data, devs, vorige_tekst="", vorige_ids=None, red=None):
    """Omada.config() + de apparatenlijst → (config-dict per sectie, scope, delen_fout, namen, ids). Een deel dat mislukte (of
    overgeslagen werd) neemt de regels van de vorige versie over; een deel dat afwezig is, ontbreekt. `ids` ({id: naam}, voor
    conf_bron.data) vertaalt de *Id-waarden: mislukte het deel met de netwerken, dan blijven de namen van de vorige leesbeurt gelden
    (anders zou een ACL die naar 'LAN' wijst plots naar 'net1' wijzen: een wijziging die er geen is). De toestellen op MAC gesorteerd
    (de volgorde van de API telt nooit); kan de naam geen sleutel zijn (een toestel met zijn MAC als naam, twee dezelfde namen), dan
    krijgt elk toestel met de Redactor `red` een vaste sleutel 'id': 8 tekens van een HMAC van het MAC (geen MAC, geen geheim)."""
    data = data if isinstance(data, dict) else {}
    fouten = [str(x) for x in data.get("fouten") or []]
    overgeslagen = [str(x) for x in data.get("overgeslagen") or []]
    namen_id = _id_namen(data)
    if (fouten or overgeslagen) and isinstance(vorige_ids, dict):
        namen_id = {**{str(k): str(v)[:64] for k, v in vorige_ids.items() if isinstance(v, str)}, **namen_id}
    if len(namen_id) > 2000:
        namen_id = dict(list(namen_id.items())[-2000:])
    d = {}
    for deel in OMADA_DELEN:
        v = data.get(deel)
        if v is not None and deel not in fouten and deel not in overgeslagen:
            if deel == "wlans":
                v = [{"naam": w.get("naam"), "ssids": list(w.get("ssids") or [])} for w in v if isinstance(w, dict)]
            d[deel] = _vertaal(v, namen_id)
        elif deel in fouten or deel in overgeslagen:
            o = canon.Overgedragen.uit_tekst(vorige_tekst, deel)
            if o.regels:
                d[deel] = o
    if devs is not None:
        lijst = sorted((x for x in devs if isinstance(x, dict)), key=lambda x: str(x.get("mac") or ""))
        d["toestellen"] = [{"naam": x.get("naam"), "model": x.get("model"), "firmware": x.get("firmware"), "soort": x.get("soort")}
                           for x in lijst]
        nm = [canon._als_tekst(x.get("naam")).strip() if x.get("naam") is not None else "" for x in lijst]
        if red is not None and (len(set(nm)) != len(nm) or any(not n or canon._MACACHTIG.match(n)
                                                                or red.waarde("omada", "toestellen/naam", "naam", n) != n for n in nm)):
            for e, x in zip(d["toestellen"], lijst):
                if x.get("mac"):
                    e["id"] = red._hmac("omada", "toestellen/id", str(x["mac"]).lower())[:8]
    namen = []

    def bij(n):
        if isinstance(n, str) and n.strip() and n.strip().lower() not in FABRIEKSNAMEN and n.strip() not in namen:
            namen.append(n.strip()[:64])
    site = data.get("site") if isinstance(data.get("site"), dict) else {}
    bij(site.get("name"))
    for x in (data.get("netwerken") or []) + (data.get("profielen") or []):
        if isinstance(x, dict):
            bij(x.get("name") or x.get("networkName") or x.get("profileName"))
    for w in data.get("wlans") or []:
        if isinstance(w, dict):
            bij(w.get("naam"))
            for s in w.get("ssids") or []:
                if isinstance(s, dict):
                    bij(s.get("name") or s.get("ssidName") or s.get("ssid"))
    scope = ",".join(sorted(d))
    return d, scope, [x for x in fouten if x in OMADA_DELEN], namen, namen_id
