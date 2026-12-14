# kern/configuratie — ext56 (WhatsUp Gold fase 4): configuratiebeheer. Versies van de firewallconfiguratie (config.xml van OPNsense),
# van de Easy Smart-switches en van de Omada-controller, met het verschil tussen twee versies en regels ('geen telnet vanaf WAN', 'SSH
# alleen op het beheer-VLAN', jouw eigen 'moet/mag niet bevatten'). Alleen lezen en bewaren, nooit terugzetten.
#   geheim.py    redactie: elk geheim wordt in het geheugen een merkteken «geheim·xxxx», vóór er iets bewaard of getoond wordt
#   canon.py     de canonieke vorm ('pad = waarde' per regel) en het verschil
#   regels.py    de regelcatalogus, jouw eigen regels en de evaluatie
#   bronnen.py   OPNsense (eigen download), switch- en Omada-gegevens → dict
#   detect.py    geschonden regels als detecties (cfg_regel, claim netwerk_beleid, gewicht 0: nooit een incident)
# De switch- en Omada-instellingen komen uit de gewone netwerkleesbeurt (kern.netwerk, één login per switch): switch_extra, vang_switch,
# omada_nodig, vang_omada. config.xml haalt de taak 'configuratie' zelf; alleen die taak evalueert de regels en stuurt meldingen.
# Instellen: V5_CONFIG=1 (hoofdschakelaar), de rest in het register (groep 'configuratie').
import os
import re
import sys
import json
import time
import zlib
import hashlib
import sqlite3

from .. import E, EI, aan, werkdb
from ..werkdb import uit_js, js
from ..werkdb import nu as _nu
from . import geheim, canon, bronnen
from . import regels as R
from .geheim import CaptureFout

VERSIE = "56.0"
OPN, OMADA = "opnsense", "omada"
MAX_BEHOUDEN = 20
NU_RUST_S = 120
MAX_TEKST = 2 * 1024 * 1024
MELD_MAX = 20
NAMEN_D = 60
WEG_D = 1
LET_OP = "namen, IP-adressen en publieke sleutels staan erin; geheimen niet"
FORMAAT_TEKST = "vorm van de opslag gewijzigd (nieuwe versie van aiverslag of andere pagina's gelezen)"
_SW_NAAM = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
SOORT_LABEL = {"opnsense": "firewall", "switch": "switch", "omada": "Omada"}


def log(*a):
    print("kern.configuratie:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen (§1.1)
def actief():
    return aan("V5_CONFIG", True)


def interval_min():
    return max(15, min(1440, EI("V5_CONFIG_INTERVAL_MIN", 60)))


def interval_s():
    return interval_min() * 60


def deel_aan(soort):
    """Staat het lezen van deze soort bron aan (V5_CONFIG en de eigen schakelaar)?"""
    if not actief():
        return False
    if soort == "opnsense":
        return aan("V5_CONFIG_OPNSENSE", True)
    if soort == "switch":
        return aan("V5_CONFIG_SWITCH", True)
    if soort == "omada":
        return aan("V5_CONFIG_OMADA", True)
    return False


def extra_aan():
    return deel_aan("switch") and aan("V5_CONFIG_SWITCH_EXTRA", True)


def max_versies():
    return max(10, min(1000, EI("V5_CONFIG_VERSIES", 100)))


def bewaar_d():
    return max(30, min(3650, EI("V5_CONFIG_BEWAAR_D", 365)))


def detecties_aan():
    return actief() and aan("V5_CONFIG_DETECTIES", True)


def meld_aan():
    return aan("V5_CONFIG_MELD", True)


def meld_wijziging():
    return aan("V5_CONFIG_MELD_WIJZIGING", False)


def meld_uur():
    return max(1, min(60, EI("V5_CONFIG_MELD_UUR", 4)))


def beheer_if():
    return [x.strip() for x in (E("V5_CONFIG_BEHEER_IF", "") or "").split(",") if x.strip()]


def instellingen():
    return {"aan": actief(), "interval_min": interval_min(), "opnsense": deel_aan("opnsense"), "switch": deel_aan("switch"),
            "switch_extra": extra_aan(), "omada": deel_aan("omada"), "versies": max_versies(), "bewaar_d": bewaar_d(),
            "detecties": detecties_aan(), "meld": meld_aan(), "meld_wijziging": meld_wijziging(), "meld_uur": meld_uur(),
            "beheer_if": beheer_if(), "max_mb": max(1, min(32, EI("V5_CONFIG_MAX_MB", 16))), "aparte_sleutel": bronnen.sleutel()[2]}


def zout(c=None):
    """Het HMAC-zout van de redactie (meta conf_zout; bij het eerste gebruik gemaakt)."""
    return geheim.zout(c)


# ---------------------------------------------------------------- opslag
def _tekst(inhoud):
    if inhoud is None:
        return ""
    return zlib.decompress(inhoud).decode("utf-8", errors="replace")


def _bron(c, bid):
    r = c.execute("SELECT * FROM conf_bron WHERE id=?", (bid,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["data"] = uit_js(d.get("data"), {}) or {}
    return d


def _bron_zet(c, bid, soort, **v):
    """conf_bron bijwerken (in een open transactie). v: naam, host, ts, laatst_ok, status, fout; data_upd: {sleutel: waarde | None}."""
    oud = _bron(c, bid)
    data = dict((oud or {}).get("data") or {})
    for k, w in (v.pop("data_upd", None) or {}).items():
        if w is None:
            data.pop(k, None)
        else:
            data[k] = w
    if oud is None:
        c.execute("INSERT INTO conf_bron(id, soort, naam, host, ts, laatst_ok, status, fout, data) VALUES(?,?,?,?,?,?,?,?,?)",
                  (bid, soort, v.get("naam") or _standaard_naam(bid, soort), v.get("host") or "", v.get("ts"), v.get("laatst_ok"),
                   v.get("status"), v.get("fout"), js(data)))
        return None
    zet = {k: w for k, w in v.items() if k in ("ts", "laatst_ok", "status", "fout") or (k in ("naam", "host") and w is not None)}
    zet["data"] = js(data)
    zet["soort"] = soort
    c.execute(f"UPDATE conf_bron SET {', '.join(k + '=?' for k in zet)} WHERE id=?", (*zet.values(), bid))
    return oud


def _standaard_naam(bid, soort):
    if soort == "switch" or bid.startswith("sw:"):
        return bid[3:] if bid.startswith("sw:") else bid
    return {"opnsense": "Firewall", "omada": "Omada"}.get(soort, bid)


def _gebeurtenis(c, t, bron, soort, tekst, ernst="info", versie=None, data=None):
    c.execute("INSERT INTO conf_gebeurtenis(ts, bron, soort, ernst, tekst, versie, data) VALUES(?,?,?,?,?,?,?)",
              (int(t), bron, soort, ernst, str(tekst)[:300], versie, js(data) if data is not None else None))


def _nieuwste(c, bid):
    r = c.execute("SELECT * FROM conf_versie WHERE bron=? ORDER BY id DESC LIMIT 1", (bid,)).fetchone()
    return dict(r) if r else None


def _secties(regels):
    tel = {}
    for r in regels:
        s = canon.sectie(canon.splits(r)[0])
        tel[s] = tel.get(s, 0) + 1
    return [[s, n] for s, n in sorted(tel.items(), key=lambda kv: (-kv[1], kv[0]))[:12]]


def _wijz_tekst(w):
    if w.get("eerste"):
        return f"eerste versie bewaard ({w.get('plus', 0)} regels)"
    if w.get("formaat"):
        return FORMAAT_TEKST
    if w.get("migratie"):
        return "alleen versienummers gewijzigd (migratie na een update)"
    s = ", ".join(x[0] for x in (w.get("secties") or [])[:4])
    return f"+{w.get('plus', 0)} −{w.get('min', 0)}" + (f" ({s})" if s else "")


def _wijz_soort(w):
    return "eerste" if w.get("eerste") else "formaat" if w.get("formaat") else "migratie" if w.get("migratie") else "gewijzigd"


def _bewaar(bid, soort, regels, scope, t, naam=None, host=None, gebruiker=None, besch=None, revisie_ts=None, status="ok", fout=None,
            data_upd=None, extra=None):
    """Een vangst bewaren. Het verschil wordt buiten de transactie berekend; binnen wordt nagegaan dat er intussen geen nieuwere versie
    kwam (anders opnieuw). Geeft {nieuw, versie, status_veranderd, wijz}."""
    tekst = "\n".join(regels)
    ruw = tekst.encode("utf-8", errors="replace")
    h = hashlib.sha256(ruw).hexdigest()
    cn = f"{canon.CANON_VERSIE}:{scope}"
    c = werkdb.verbind()
    try:
        for _ in range(4):
            vorige = _nieuwste(c, bid)
            nieuw = vorige is None or vorige["hash"] != h or vorige["canon"] != cn
            wijz = None
            if nieuw:
                if vorige is None:
                    wijz = {"plus": len(regels), "min": 0, "secties": _secties(regels), "eerste": True, "formaat": False, "migratie": False}
                else:
                    v = canon.verschil(canon.regels_van(_tekst(vorige["inhoud"])), regels, max_regels=0)
                    formaat = vorige["canon"] != cn
                    wijz = {"plus": v["plus"], "min": v["min"], "secties": v["secties"], "eerste": False, "formaat": formaat,
                            "migratie": bool(v["migratie"]) and not formaat}
            with werkdb.transactie(c):
                n = c.execute("SELECT MAX(id) FROM conf_versie WHERE bron=?", (bid,)).fetchone()[0]
                if n != (vorige["id"] if vorige else None):
                    continue
                oud = _bron(c, bid)
                st_oud = (oud or {}).get("status")
                vid = vorige["id"] if vorige else None
                if nieuw:
                    cur = c.execute("INSERT INTO conf_versie(bron, ts, hash, canon, regels, grootte, inhoud, gebruiker, besch, revisie_ts, wijz,"
                                    " behouden) VALUES(?,?,?,?,?,?,?,?,?,?,?,0)",
                                    (bid, int(t), h, cn, len(regels), len(ruw), zlib.compress(ruw, 6), gebruiker, besch, revisie_ts, js(wijz)))
                    vid = cur.lastrowid
                    _gebeurtenis(c, t, bid, _wijz_soort(wijz), _wijz_tekst(wijz), versie=vid)
                upd = dict(data_upd or {})
                if status == "fout":
                    if st_oud != "fout":
                        upd["fout_sinds"] = int(t)
                else:
                    upd["fout_sinds"] = None
                upd["weg_sinds"] = None
                _bron_zet(c, bid, soort, naam=naam, host=host, ts=int(t), laatst_ok=int(t), status=status, fout=fout, data_upd=upd)
                if st_oud != status:
                    if status == "fout":
                        _gebeurtenis(c, t, bid, "fout", f"deels niet gelezen: {fout}" if fout else "niet gelezen", "midden")
                    elif st_oud == "fout":
                        _gebeurtenis(c, t, bid, "ok", "weer gelezen")
                if extra:
                    extra(c)
                return {"nieuw": nieuw, "versie": vid, "status_veranderd": st_oud != status, "wijz": wijz}
        raise CaptureFout("versie bewaren: gelijktijdige wijziging")
    finally:
        c.close()


def _fout(bid, soort, t, fout, naam=None):
    """Een mislukte vangst: status fout (de regels blijven staan), één gebeurtenis bij de overgang. Geeft True als de status veranderde."""
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            oud = _bron(c, bid)
            st_oud = (oud or {}).get("status")
            upd = {"fout_sinds": int(t)} if st_oud != "fout" else {}
            _bron_zet(c, bid, soort, naam=naam or (oud or {}).get("naam"), ts=int(t), status="fout", fout=str(fout or "")[:300], data_upd=upd)
            if st_oud != "fout":
                _gebeurtenis(c, t, bid, "fout", f"niet gelezen: {str(fout or '')[:200]}", "midden")
            return st_oud != "fout"
    finally:
        c.close()


def _volg(bid):
    """De vervolgtaak na een haak van kern.netwerk (pas na de vastgelegde transactie): evalueren en melden."""
    from .. import wachtrij
    r = wachtrij.voeg_toe("configuratie", {"bron": bid}, prio=6, sleutel="configuratie:volg", bron="netwerk", max_s=60, max_pogingen=1)
    if not r.get("nieuw"):
        c = werkdb.verbind()
        try:
            st = c.execute("SELECT status FROM taak WHERE id=?", (r["id"],)).fetchone()
        finally:
            c.close()
        if st and st[0] == "bezig":                    # die loopt al (en zag deze versie misschien niet meer): één erna
            wachtrij.voeg_toe("configuratie", {"bron": bid}, prio=6, sleutel="configuratie:volg:na", bron="netwerk", max_s=60,
                              max_pogingen=1)


def _oude_namen(c, namen, t):
    if not namen:
        return
    d = werkdb.meta_lees(c, "conf_oude_namen", {}) or {}
    if not isinstance(d, dict):
        d = {}
    for n in namen:
        d[str(n)[:64]] = int(t)
    if len(d) > 2000:
        d = dict(sorted(d.items(), key=lambda kv: -kv[1])[:2000])
    werkdb.meta_zet(c, "conf_oude_namen", d)


def _privé_ip(h):
    return bronnen._ip_privé(h) or ""


# ---------------------------------------------------------------- §5 switch (haken van kern.netwerk)
def switch_extra(sw_id: str, t: int, forceer: bool = False) -> dict:
    """{pagina: pad} van de extra configuratiepagina's die nu aan de beurt zijn ({} als geen). Aan de beurt: forceer, of het interval
    is om sinds de laatste (geslaagde of geprobeerde) extra fase; een pagina die < 24 u geleden 404 gaf, niet. Werpt nooit."""
    try:
        if not extra_aan() or not isinstance(sw_id, str) or not sw_id.startswith("sw:"):
            return {}
        c = werkdb.verbind()
        try:
            b = _bron(c, sw_id)
            d = (b or {}).get("data") or {}
            laatst = max(int(d.get("extra_ts") or 0), int(d.get("extra_poging_ts") or 0))
            if not forceer and t - laatst < interval_s():
                return {}
            ontbr = d.get("extra_ontbreekt") or {}
            pag = {}
            for k, spec in bronnen.CONFIG_PAGINAS.items():
                o = ontbr.get(k)
                if isinstance(o, (list, tuple)) and len(o) == 2 and o[0] == "404" and t - int(o[1] or 0) < 86400:
                    continue
                pag[k] = spec[0]
            if pag:
                with werkdb.transactie(c):
                    _bron_zet(c, sw_id, "switch", data_upd={"extra_poging_ts": int(t)})
            return pag
        finally:
            c.close()
    except Exception as ex:
        log("switch_extra", type(ex).__name__)
        return {}


def vang_switch(sw: dict, snap: dict, t: int) -> None:
    """Na bewaar_switch (die transactie is vastgelegd): de instellingen van deze leesbeurt als versie. De extra pagina's die nu niet
    gelezen werden, komen (al geredigeerd) uit conf_bron.data['extra']. Na de eigen transactie: de vervolgtaak, als er een nieuwe versie
    is of de status veranderde. Werpt alleen CaptureFout (zonder gegevens)."""
    if not deel_aan("switch"):
        return
    stap = "begin"
    try:
        bid = sw.get("id") or ("sw:" + str(sw.get("naam")))
        stap = "voorbereiden"
        c = werkdb.verbind()
        try:
            red = geheim.Redactor(geheim.zout(c))
            b = _bron(c, bid) or {}
            vorige = _nieuwste(c, bid)
            vorige_tekst = _tekst(vorige["inhoud"]) if vorige else ""
        finally:
            c.close()
        d = dict(b.get("data") or {})
        stap = "extra"
        gelezen = snap.get("extra") or {}
        ontbr_nu = snap.get("extra_ontbreekt") or {}
        oud_extra = d.get("extra") or {}
        pag_ts = dict(d.get("extra_pag_ts") or {})
        ontbr = dict(d.get("extra_ontbreekt") or {})
        extra = {}
        if extra_aan():
            for k in bronnen.CONFIG_PAGINAS:
                if isinstance(gelezen.get(k), dict):
                    extra[k] = bronnen.redigeer(gelezen[k], red, bid, f"pagina/{k}", k)
                    pag_ts[k] = int(t)
                    ontbr.pop(k, None)
                elif k in oud_extra and ontbr_nu.get(k) != "404":
                    extra[k] = bronnen.redigeer(oud_extra[k], red, bid, f"pagina/{k}", k)
                if k in ontbr_nu:
                    ontbr[k] = [str(ontbr_nu[k])[:20], int(t)]
                    if ontbr_nu[k] == "404":
                        pag_ts.pop(k, None)
        stap = "canoniseren"
        cfg, scope = bronnen.switch_config(snap, extra, vorige_tekst)
        regels = canon.lijnen_dict(cfg, red, bid)
        upd = {"extra": extra, "extra_pag_ts": {k: v for k, v in pag_ts.items() if k in extra}, "extra_ontbreekt": ontbr,
               "namen": bronnen.switch_namen(snap)}
        if snap.get("extra_klaar"):
            upd["extra_ts"] = int(t)
        stap = "bewaren"
        info = snap.get("info") or {}
        res = _bewaar(bid, "switch", regels, scope, t, naam=str(sw.get("naam") or bid[3:])[:64],
                      host=_privé_ip(info.get("ip")) or _privé_ip(sw.get("host")), data_upd=upd)
        if res["nieuw"] or res["status_veranderd"]:
            stap = "vervolg"
            _volg(bid)
    except Exception as ex:
        log("vang_switch", stap, type(ex).__name__)
        raise CaptureFout(f"{type(ex).__name__} in {stap}") from None


# ---------------------------------------------------------------- §6 Omada (haken van kern.netwerk)
def omada_nodig(t: int, forceer: bool = False) -> bool:
    """Moeten de Omada-instellingen in deze leesbeurt gelezen worden? Werpt nooit."""
    try:
        if not deel_aan("omada"):
            return False
        c = werkdb.verbind()
        try:
            d = (_bron(c, OMADA) or {}).get("data") or {}
            laatst = max(int(d.get("extra_ts") or 0), int(d.get("poging_ts") or 0))
            if not forceer and t - laatst < interval_s():
                return False
            with werkdb.transactie(c):
                _bron_zet(c, OMADA, "omada", data_upd={"poging_ts": int(t)})
            return True
        finally:
            c.close()
    except Exception as ex:
        log("omada_nodig", type(ex).__name__)
        return False


def vang_omada(stand: dict, data: dict, devs: list, t: int) -> None:
    """Na bewaar_omada: de instellingen (Omada.config()) en de apparatenlijst als versie. Een mislukt deel neemt de vorige regels over
    (status fout); een afwezig deel ontbreekt. Werpt alleen CaptureFout."""
    if not deel_aan("omada"):
        return
    stap = "begin"
    try:
        stap = "voorbereiden"
        c = werkdb.verbind()
        try:
            red = geheim.Redactor(geheim.zout(c))
            vorige = _nieuwste(c, OMADA)
            vorige_tekst = _tekst(vorige["inhoud"]) if vorige else ""
            vorige_ids = ((_bron(c, OMADA) or {}).get("data") or {}).get("ids")
        finally:
            c.close()
        stap = "canoniseren"
        overgeslagen = bool((data or {}).get("overgeslagen")) if isinstance(data, dict) else False
        cfg, scope, delen_fout, namen, ids = bronnen.omada_config(data, devs, vorige_tekst, vorige_ids, red=red)
        regels = []
        for sectie in sorted(cfg):
            regels += canon.lijnen_dict(cfg[sectie], red, OMADA, weg=bronnen.OMADA_VLUCHTIG if sectie == "toestellen" else (), pad=sectie)
        data = None                                       # de ruwe gegevens (met de PSK) los
        stand = stand if isinstance(stand, dict) else {}
        upd = {"namen": namen, "site": str(stand.get("site") or "")[:64] or None, "delen_fout": delen_fout or None, "ids": ids or None}
        stap = "bewaren"
        status = "fout" if delen_fout else "ok"
        fout = ("deel mislukt: " + ", ".join(delen_fout)) if delen_fout else None
        res = _bewaar(OMADA, "omada", regels, scope, t, naam="Omada", host=_privé_ip(stand.get("host")), status=status, fout=fout,
                      data_upd=upd if overgeslagen else dict(upd, extra_ts=int(t)), extra=lambda cc: _oude_namen(cc, namen, t))
        if res["nieuw"] or res["status_veranderd"]:
            stap = "vervolg"
            _volg(OMADA)
    except Exception as ex:
        log("vang_omada", stap, type(ex).__name__)
        raise CaptureFout(f"{type(ex).__name__} in {stap}") from None


# ---------------------------------------------------------------- §7.1 OPNsense
def _vang_opnsense(t):
    st = bronnen.opnsense_status()
    if st:
        return {"status": st}
    c = werkdb.verbind()
    try:
        red = geheim.Redactor(geheim.zout(c))
    finally:
        c.close()
    r = bronnen.opnsense(red)
    if r["status"] != "ok":
        veranderd = _fout(OPN, "opnsense", t, r.get("fout"))
        return {"status": "fout", "veranderd": veranderd}
    res = _bewaar(OPN, "opnsense", r["regels"], "xml", t, naam=r["naam"], host=r["host"], gebruiker=r["gebruiker"], besch=r["besch"],
                  revisie_ts=r["revisie_ts"])
    return {"status": "ok", "nieuw": res["nieuw"], "regels": len(r["regels"]), "geheimen": red.geheimen}


# ---------------------------------------------------------------- §7.3 ext24 opnieuw maskeren
_VERSCHIL = re.compile(r'"verschil":\s*"((?:[^"\\]|\\.)*)("?)')
_TAGS = re.compile(r"(?:<|&lt;)/?[A-Za-z_][\w:.-]*(?:\s[^<>]*?)?/?(?:>|&gt;)")
ELDERS_MIN = 6                                           # een stuk dat ook uit andere teksten gaat: minstens zoveel tekens
# keuzes die de naamregel in een geheim veld wegneemt ('<auth>SHA256</auth>' van OpenVPN, swanctl 'eap-tls'): geen geheim, en een ander
# item of de samenvatting per uur mag ze noemen
KEUZEWOORDEN = frozenset("sha1 sha224 sha256 sha384 sha512 sha3-256 sha3-512 md5 none psk pubkey eap-tls eap-ttls eap-peap eap-md5 "
                         "eap-mschapv2 eap-radius xauth rsa ecdsa ed25519 aes128 aes192 aes256 aes128gcm aes256gcm chacha20poly1305 "
                         "tls-auth tls-crypt tls-crypt-v2".split())


def _weggenomen(oud, nieuw, minimum=4):
    """De stukken van `oud` die maskeer_tekst door *** verving (≥ `minimum` tekens): het antwoord van de AI of de samenvatting van
    ext24 kan ze herhalen, en die worden niet als diff gemaskeerd. Alleen de tekst, nooit de opmaak: van een regel die helemaal ***
    werd (in een geheim element over meerdere regels) telt wat tussen de tags staat; '<item>', '</item>', '<enable>1</enable>' of
    '<custom/>' geven niets."""
    uit = set()
    for a, b in zip(str(oud or "").split("\n"), str(nieuw or "").split("\n")):
        if a == b or "***" not in b:
            continue
        delen = b.split("***")
        if not a.startswith(delen[0]):
            continue
        pos = len(delen[0])
        for k, d in enumerate(delen[1:], 1):
            if k == len(delen) - 1:
                j = len(a) - len(d) if a.endswith(d) else -1
            else:
                j = a.find(d, pos) if d else pos
            if j < pos:
                break
            for x in _TAGS.split(a[pos:j]):
                x = x.strip()
                if len(x) >= minimum and x != "***":
                    uit.add(x)
            pos = j + len(d)
    return uit


def _vormen(x):
    """Een weggenomen geheim zoals het in een vrije tekst kan staan: zelf en in zijn JSON-vormen."""
    j = json.dumps(x, ensure_ascii=False)[1:-1]
    return [v for v in dict.fromkeys((x, j, j.replace("<", "\\u003c"), json.dumps(x)[1:-1])) if v]


def _schrap(tekst, weg):
    """Elk weggenomen geheim (ook in zijn JSON-vorm) uit een vrije tekst."""
    if not tekst or not weg:
        return tekst
    for x in sorted(weg, key=len, reverse=True):
        for v in _vormen(x):
            if v in tekst:
                tekst = tekst.replace(v, "***")
    return tekst


def _schrap_los(tekst, weg):
    """Zoals _schrap, maar alleen als los stuk: niet midden in een woord, een domeinnaam of een adres ('cloudflare' blijft in
    'cloudflared', 'thuis.example' in 'vpn.thuis.example'). Na een JSON-escape (\\n, \\t, \\r) begint een stuk ook."""
    if not tekst or not weg:
        return tekst
    for x in sorted(weg, key=len, reverse=True):
        for v in _vormen(x):
            if v in tekst:
                tekst = re.sub(r"(?:(?<![\w.@-])|(?<=\\[nrt]))" + re.escape(v) + r"(?![\w-])", "***", tekst)
    return tekst


def _voor_elders(oud, nieuw, ai):
    """Wat uit `oud` (een diff, `nieuw` met maskeer_tekst) ook uit de andere teksten gaat (de andere items van f_wijz, de andere
    prompts): alleen wat een geheime regel wegnam, niet wat alleen in een bekende lijst stond (maskeer_tekst met containers=False:
    ACME-accounts, IDS fileTags), van ≥ ELDERS_MIN tekens, en alleen wat de AI in `ai` (zijn eigen tekst bij deze wijziging) ook
    schreef: de andere teksten zijn kopieën daarvan (het item, de samenvatting per uur, de chat). Nooit een vrij woord van de
    naamregel (geheim._VRIJ: 'pubkey' uit '<auth>pubkey</auth>', 'publickey', 'keyid' …): dat is een keuze, geen geheim, en een ander
    item mag het noemen; ook geen KEUZEWOORDEN ('SHA256', 'eap-tls'). Leeg als niets weggenomen werd."""
    if not ai or nieuw == oud:
        return set()
    return {x for x in _weggenomen(oud, geheim.maskeer_tekst(oud, containers=False), ELDERS_MIN)
            if geheim._norm(x) not in geheim._VRIJ and x.strip().lower() not in KEUZEWOORDEN and any(v in ai for v in _vormen(x))}


def _prompt_hermaskeer(p, weg=None, elders=None, ai=""):
    """Het <wijzigingen>-blok van een ext24-prompt: elk 'verschil' (JSON, met < als \\u003c) opnieuw gemaskeerd. `weg` (een set) krijgt
    wat er weggenomen werd, `elders` (een set) wat daarvan ook uit de andere teksten gaat (_voor_elders, met `ai` het antwoord)."""
    weg = set() if weg is None else weg
    i = p.find("<wijzigingen>")
    if i < 0:
        return p
    j = p.find("</wijzigingen>", i)
    blok = p[i:j if j >= 0 else len(p)]

    def een(m):
        s = m.group(1)
        try:
            w = json.loads('"' + s + '"')
        except ValueError:
            k = s.rstrip("\\")
            try:
                w = json.loads('"' + k + '"')
            except ValueError:
                return '"verschil": "***"' + m.group(2)
        g = geheim.maskeer_tekst(w)
        weg.update(_weggenomen(w, g))
        if elders is not None:
            elders.update(_voor_elders(w, g, ai))
        return '"verschil": ' + json.dumps(g, ensure_ascii=False)[:-1].replace("<", "\\u003c") + m.group(2)
    nieuw = _VERSCHIL.sub(een, blok)
    return p[:i] + nieuw + (p[j:] if j >= 0 else "")


def _mark(c, volledig=False):
    """Het merkteken (rowid in cfg_wijz, id in promptlog). volledig: ook wat er op die plaats stond (id van de rij, ts van de prompt),
    om te zien dat een tabel leeggemaakt werd en de nummering opnieuw begon."""
    m = werkdb.meta_lees(c, "conf_wijz_hermaskeerd", None)
    if isinstance(m, dict):
        try:
            a, b = int(m.get("cfg_wijz") or 0), int(m.get("promptlog") or 0)
        except (TypeError, ValueError):
            a, b = 0, 0
        return (a, b, m.get("cfg_wijz_id"), m.get("promptlog_ts")) if volledig else (a, b)
    try:
        a = int(m or 0)
    except (TypeError, ValueError):
        a = 0
    return (a, 0, None, None) if volledig else (a, 0)


def hermaskeer(t=None):
    """§7.3 de diffs van ext24 (verslag2.db cfg_wijz) en de ext24-prompts in werk.db promptlog opnieuw maskeren met maskeer_tekst,
    incrementeel (meta conf_wijz_hermaskeerd = {cfg_wijz: rowid, promptlog: id, cfg_wijz_id, promptlog_ts}: met wat er op die plaats
    stond, zodat een tabel die leeggemaakt werd en opnieuw begint te nummeren, opnieuw doorlopen wordt). Wat uit de diff van een rij
    weggenomen wordt, gaat ook uit de eigen teksten van die rij: samenvatting en reden van cfg_wijz en het item cfg:<id> van verslag2.db
    f_wijz (uitleg, onderzoek; gaat mee in de export); wat uit een ext24-prompt wegging, uit het antwoord van de AI bij die prompt
    (alleen met _schrap: het antwoord is geen XML-diff, en maskeer_tekst zou alles na een vermelde tag als '<password>' wegknippen).
    Te veel weggenomen mag daar. De andere items cfg:… en de andere prompts (de samenvatting per uur, de chat) krijgen alleen wat
    _voor_elders teruggeeft, als los stuk (_schrap_los). Met secure_delete en daarna een WAL-checkpoint (TRUNCATE): de oude tekst blijft
    niet in vrije pagina's of de WAL staan.
    Volgorde: eerst cfg_wijz en f_wijz lezen en de nieuwe teksten in het geheugen berekenen, dan werk.db (promptlog) bewaren met wat
    daaruit volgt, en pas daarna verslag2.db. Mislukt werk.db, dan blijft verslag2.db ongewijzigd: de geheimen staan nog in cfg_wijz en
    de volgende ronde haalt ze opnieuw ook uit de andere prompts (ze gaan nooit naar meta of ergens anders heen). Mislukt verslag2.db,
    dan doet de volgende ronde dat deel opnieuw (idempotent). Een rij die intussen veranderde (ext24 schreef de uitleg erbij), wordt
    niet overschreven; het merkteken van cfg_wijz blijft dan staan. Het merkteken van cfg_wijz schuift pas na de commit van verslag2.db
    op, dat van promptlog alleen als ook verslag2.db lukte (anders zoekt de volgende ronde ook de oudere prompts af met wat die in
    cfg_wijz vindt)."""
    uit = {"cfg_wijz": 0, "promptlog": 0}
    elders = set()                                       # wat ook uit de andere items en prompts gaat (_voor_elders)
    eigen = {}                                           # per item cfg:<id> van f_wijz: alles wat uit de diff van die rij wegging
    w_rijen, f_rijen, kol = [], [], []                   # voor verslag2.db: (sleutel, oude teksten, nieuwe teksten), pas na werk.db
    c = werkdb.verbind()
    try:
        m_wijz, m_prompt, id_wijz, ts_prompt = _mark(c, volledig=True)
        m0 = (m_wijz, m_prompt, id_wijz, ts_prompt)
        nieuw_wijz, nieuw_prompt = m_wijz, m_prompt
        hoogste, id_hoogste = m_wijz, id_wijz
        p = R._v1_pad()
        gelezen = False                                  # cfg_wijz gelezen (verslag2.db met die tabel)
        if os.path.exists(p):
            try:
                c1 = sqlite3.connect(p, timeout=30)
                try:
                    if c1.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cfg_wijz'").fetchone():
                        op = c1.execute("SELECT id FROM cfg_wijz WHERE rowid=?", (m_wijz,)).fetchone() if m_wijz else None
                        if (c1.execute("SELECT MAX(rowid) FROM cfg_wijz").fetchone()[0] or 0) < m_wijz or (op and id_wijz and op[0] != id_wijz):
                            m_wijz = nieuw_wijz = hoogste = 0    # de tabel werd leeggemaakt: de rowids beginnen opnieuw bij 1
                            id_hoogste = None
                        rijen = c1.execute("SELECT rowid, id, diff, samenvatting, reden FROM cfg_wijz WHERE rowid > ? ORDER BY rowid LIMIT 20000",
                                           (m_wijz,)).fetchall()
                        for rid, cid, diff, sv, rd in rijen:
                            if diff:
                                g = geheim.maskeer_tekst(diff)
                                if g != diff:
                                    weg = _weggenomen(diff, g)
                                    elders |= _voor_elders(diff, g, "\n".join(x for x in (sv, rd) if x))
                                    if weg and cid is not None:
                                        eigen.setdefault("cfg:" + str(cid)[-40:], set()).update(weg)   # de sleutel van ext24._feit
                                    w_rijen.append((rid, (diff, sv, rd), (g, _schrap(sv, weg), _schrap(rd, weg))))
                            if rid > hoogste:
                                hoogste, id_hoogste = rid, cid
                        if hoogste and id_hoogste is None:       # een oud merkteken (zonder id): wat er nu op die plaats staat
                            op = c1.execute("SELECT id FROM cfg_wijz WHERE rowid=?", (hoogste,)).fetchone()
                            id_hoogste = op[0] if op else None
                        if (eigen or elders) and c1.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='f_wijz'").fetchone():
                            # ext24._feit → merge: samenvatting en reden van de AI staan ook in het item cfg:<id> (uitleg, onderzoek)
                            kol = [k for k in ("uitleg", "onderzoek") if k in {r[1] for r in c1.execute("PRAGMA table_info(f_wijz)")}]
                            for r in (c1.execute(f"SELECT id, key, {', '.join(kol)} FROM f_wijz WHERE key LIKE 'cfg:%'").fetchall() if kol else []):
                                nw = [_schrap_los(_schrap(x, eigen.get(r[1])), elders) for x in r[2:]]
                                if nw != list(r[2:]):
                                    f_rijen.append((r[0], tuple(r[2:]), tuple(nw)))
                        gelezen = True
                finally:
                    c1.close()
            except sqlite3.Error as ex:
                uit["fout_verslag"] = type(ex).__name__
        grens = None
        try:
            c.execute("PRAGMA secure_delete=ON")
            mx = c.execute("SELECT MAX(id) FROM promptlog").fetchone()[0] or 0
            op = c.execute("SELECT ts FROM promptlog WHERE id=?", (m_prompt,)).fetchone() if m_prompt else None
            if mx < m_prompt or (op and ts_prompt is not None and op[0] != ts_prompt):
                m_prompt = nieuw_prompt = 0                     # alles ouder dan de bewaartermijn was weg: de id's beginnen opnieuw
            rijen = c.execute("SELECT id, prompt, antwoord FROM promptlog WHERE id > ? AND prompt LIKE '%<wijzigingen>%' ORDER BY id LIMIT 20000",
                              (m_prompt,)).fetchall()
            g_ = mx if len(rijen) < 20000 else rijen[-1]["id"]
            gewijzigd = set()
            with werkdb.transactie(c):
                for r in rijen:
                    pr, an = r["prompt"] or "", r["antwoord"] or ""
                    weg = set()
                    pr2 = _prompt_hermaskeer(pr, weg, elders, an)
                    an2 = _schrap(an, weg) if an else an       # het antwoord: alleen wat uit de verschillen van de prompt wegging
                    if pr2 != pr or an2 != an:
                        c.execute("UPDATE promptlog SET prompt=?, antwoord=? WHERE id=?", (pr2, an2, r["id"]))
                        gewijzigd.add(r["id"])
                if elders:
                    # elke prompt tot op hetzelfde merkteken (de samenvatting per uur met de uitleg van de items, de chat) die een stuk
                    # van `elders` bevat; eerst in SQLite gezocht, zodat niet elke prompt in het geheugen komt
                    vormen = sorted({v for x in elders for v in _vormen(x)})
                    ids = set()
                    for i in range(0, len(vormen), 200):
                        deel = vormen[i:i + 200]
                        of = " OR ".join(["instr(prompt, ?) > 0 OR instr(COALESCE(antwoord, ''), ?) > 0"] * len(deel))
                        ids |= {x[0] for x in c.execute(f"SELECT id FROM promptlog WHERE id > ? AND id <= ? AND prompt IS NOT NULL AND ({of})",
                                                        (m_prompt, g_, *[v for v in deel for _ in (0, 1)]))}
                    for i in sorted(ids):
                        pr, an = c.execute("SELECT prompt, antwoord FROM promptlog WHERE id=?", (i,)).fetchone()
                        pr2, an2 = _schrap_los(pr, elders), _schrap_los(an, elders)
                        if (pr2, an2) != (pr, an):
                            c.execute("UPDATE promptlog SET prompt=?, antwoord=? WHERE id=?", (pr2, an2, i))
                            gewijzigd.add(i)
            uit["promptlog"] = len(gewijzigd)                  # pas na de commit
            grens = g_
        except sqlite3.Error as ex:
            uit["fout_werk"] = type(ex).__name__
        # verslag2.db pas nu, en alleen als werk.db bewaard is: anders zou de volgende ronde in cfg_wijz niets meer vinden om uit de
        # andere prompts te halen. Elke rij alleen als ze nog is zoals gelezen.
        volledig = False                                 # verslag2.db helemaal bijgewerkt (of er viel niets bij te werken)
        if gelezen and "fout_verslag" not in uit and "fout_werk" not in uit:
            if not (w_rijen or f_rijen or kol):
                nieuw_wijz, id_wijz, volledig = hoogste, id_hoogste, True
            else:
                try:
                    c1 = sqlite3.connect(p, timeout=30)
                    try:
                        c1.execute("PRAGMA secure_delete=ON")
                        c1.execute("BEGIN IMMEDIATE")
                        if kol:
                            # f_wijz opnieuw onder het schrijfslot: een item dat de analist (onderzoek) of collect.merge tijdens de
                            # werk.db-stap schreef, gaat ook mee; anders bleef het geheim erin staan (de diff is hierna al gemaskeerd)
                            f_rijen = []
                            for r in c1.execute(f"SELECT id, key, {', '.join(kol)} FROM f_wijz WHERE key LIKE 'cfg:%'").fetchall():
                                nw = [_schrap_los(_schrap(x, eigen.get(r[1])), elders) for x in r[2:]]
                                if nw != list(r[2:]):
                                    f_rijen.append((r[0], tuple(r[2:]), tuple(nw)))
                        n_w = n_f = 0
                        alles = True
                        for rid, oud, nieuw in w_rijen:
                            n = c1.execute("UPDATE cfg_wijz SET diff=?, samenvatting=?, reden=? WHERE rowid=? AND diff IS ? AND samenvatting IS ? "
                                           "AND reden IS ?", (*nieuw, rid, *oud)).rowcount
                            n_w += n
                            alles = alles and n == 1
                        for fid, oud, nieuw in f_rijen:
                            n = c1.execute(f"UPDATE f_wijz SET {', '.join(k + '=?' for k in kol)} WHERE id=? AND "
                                           f"{' AND '.join(k + ' IS ?' for k in kol)}", (*nieuw, fid, *oud)).rowcount
                            n_f += n
                            alles = alles and n == 1
                        c1.commit()
                        uit["cfg_wijz"] = n_w                  # pas na de commit: een mislukte ronde doet dezelfde rijen opnieuw
                        if n_f:
                            uit["f_wijz"] = n_f
                        if alles:
                            nieuw_wijz, id_wijz, volledig = hoogste, id_hoogste, True
                        if n_w or n_f:
                            c1.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
                    finally:
                        c1.close()
                except sqlite3.Error as ex:
                    uit["fout_verslag"] = type(ex).__name__
        try:
            if grens is not None and (volledig or not gelezen) and "fout_verslag" not in uit:
                nieuw_prompt = max(nieuw_prompt, grens)
            op = c.execute("SELECT ts FROM promptlog WHERE id=?", (nieuw_prompt,)).fetchone() if nieuw_prompt else None
            ts_prompt = op[0] if op else None
        except sqlite3.Error as ex:
            uit.setdefault("fout_werk", type(ex).__name__)
        if (nieuw_wijz, nieuw_prompt, id_wijz, ts_prompt) != m0 or werkdb.meta_lees(c, "conf_wijz_hermaskeerd", None) is None:
            with werkdb.transactie(c):
                werkdb.meta_zet(c, "conf_wijz_hermaskeerd", {"cfg_wijz": nieuw_wijz, "promptlog": nieuw_prompt, "cfg_wijz_id": id_wijz,
                                                             "promptlog_ts": ts_prompt})
        if uit["promptlog"]:
            try:
                c.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            except sqlite3.Error:
                pass
    finally:
        c.close()
    return uit


# ---------------------------------------------------------------- §9 status van de bronnen
def _netwerk():
    try:
        from .. import netwerk
        return netwerk
    except Exception:
        return None


def bekende_bronnen():
    """De bronnen die altijd bestaan (firewall, Omada) plus elke ingestelde switch: [{id, soort, naam, ingesteld}]."""
    uit = [{"id": OPN, "soort": "opnsense", "naam": "Firewall", "ingesteld": bool(E("OPN_URL"))}]
    nw = _netwerk()
    om_ingesteld = False
    sws = []
    if nw is not None:
        try:
            om_ingesteld = bool(nw.omada_cfg().get("url"))
        except Exception:
            om_ingesteld = False
        try:
            sws = [s for s in nw.switches() if s.get("id")]
        except Exception:
            sws = []
    uit.append({"id": OMADA, "soort": "omada", "naam": "Omada", "ingesteld": om_ingesteld})
    for s in sws:
        uit.append({"id": s["id"], "soort": "switch", "naam": s["naam"], "ingesteld": not s.get("fout")})
    return uit


def _gewenste_status(b, bekend, heeft_versies, c):
    """De status van een bron volgens de instellingen (None = laten zoals de laatste vangst hem zette)."""
    soort = b["soort"]
    if not deel_aan(soort):
        return "uit", None
    if soort in ("switch", "omada") and not aan("V5_NETWERK", True):
        return "uit", "V5_NETWERK=0"
    ingesteld = bekend.get(b["id"], {}).get("ingesteld", False)
    if not ingesteld:
        return ("weg" if heeft_versies else "niet ingesteld"), None
    if soort == "switch":
        r = c.execute("SELECT status FROM net_apparaat WHERE id=?", (b["id"],)).fetchone() if _tabel(c, "net_apparaat") else None
        if r and r[0] not in (None, "ok"):
            return "fout", "de switch was bij de laatste leesbeurt niet uit te lezen"
    if soort == "omada":
        st = werkdb.meta_lees(c, "net_omada_stand", {}) or {}
        if isinstance(st, dict) and st.get("ts") and st.get("ok") is False:
            return "fout", "de controller was bij de laatste leesbeurt niet bereikbaar"
    return None, None


def _tabel(c, naam):
    return c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (naam,)).fetchone() is not None


_VEROUDERD = ("de switch was bij de laatste leesbeurt niet uit te lezen", "de controller was bij de laatste leesbeurt niet bereikbaar")


def _statussen(t):
    """§9: uit / niet ingesteld / weg / fout / ok per bron. uit en niet ingesteld wissen de regelrijen meteen, weg na 1 dag (één
    gebeurtenis 'weg'). Een gekende bron zonder rij krijgt er geen: overzicht() berekent haar status."""
    bekend = {b["id"]: b for b in bekende_bronnen()}
    uit = {}
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            rijen = {r[0]: _bron(c, r[0]) for r in c.execute("SELECT id FROM conf_bron").fetchall()}
            for bid, k in bekend.items():
                if bid not in rijen:
                    uit[bid] = _status_van(None, k)
            for bid, b in rijen.items():
                soort = b.get("soort") or ("switch" if bid.startswith("sw:") else bid)
                heeft = c.execute("SELECT 1 FROM conf_versie WHERE bron=? LIMIT 1", (bid,)).fetchone() is not None
                st, fout = _gewenste_status({"id": bid, "soort": soort}, bekend, heeft, c)
                oud = b.get("status")
                d = b.get("data") or {}
                if st is None:
                    if oud in ("uit", "niet ingesteld", "weg"):          # weer ingesteld of aangezet: de volgende vangst zet de status
                        _bron_zet(c, bid, soort, status=None, fout=None, data_upd={"weg_sinds": None})
                        uit[bid] = "wacht"
                    elif oud == "fout" and b.get("fout") in _VEROUDERD:   # de leesbeurt lukt weer
                        _bron_zet(c, bid, soort, status="ok" if heeft else None, fout=None, data_upd={"fout_sinds": None})
                        if heeft:
                            _gebeurtenis(c, t, bid, "ok", "weer gelezen")
                        uit[bid] = "ok" if heeft else "wacht"
                    else:
                        uit[bid] = oud or "wacht"
                    continue
                upd = {}
                if st == "weg":
                    if not d.get("weg_sinds"):
                        upd["weg_sinds"] = int(t)
                        _gebeurtenis(c, t, bid, "weg", "niet meer ingesteld")
                    elif t - int(d["weg_sinds"]) >= WEG_D * 86400:
                        c.execute("DELETE FROM conf_regel_stand WHERE bron=?", (bid,))
                elif d.get("weg_sinds"):
                    upd["weg_sinds"] = None
                if st in ("uit", "niet ingesteld"):
                    c.execute("DELETE FROM conf_regel_stand WHERE bron=?", (bid,))
                if st == "fout" and oud != "fout":
                    upd["fout_sinds"] = int(t)
                    _gebeurtenis(c, t, bid, "fout", fout or "niet gelezen", "midden")
                nieuwe_fout = fout if st == "fout" else None
                if oud != st or upd or b.get("fout") != nieuwe_fout:
                    _bron_zet(c, bid, soort, status=st, fout=nieuwe_fout, data_upd=upd)
                uit[bid] = st
    finally:
        c.close()
    return uit


# ---------------------------------------------------------------- §4.5 evalueren
def regelstand(c):
    return R.normaliseer(werkdb.meta_lees(c, "conf_regels", None))


def _kanalen():
    try:
        from .. import bewaking
        return bool(bewaking.kanalen())
    except Exception:
        return False


def _evalueer_alles(t):
    """Elke bron met een versie (status ok, fout of weg): de regels op de nieuwste versie. Uitgezette regels en regels van bronnen die
    uit staan: rijen weg."""
    c = werkdb.verbind()
    tot = {"fout": 0, "ok": 0, "nvt": 0, "onbekend": 0, "gewijzigd": 0, "bronnen": 0}
    try:
        stand = regelstand(c)
        cat = R.catalogus(stand)
        aan_ids = {r.id for r, a in cat if a}
        bronnen_rij = {r["id"]: dict(r) for r in c.execute("SELECT id, soort, status, data FROM conf_bron")}
        with werkdb.transactie(c):
            for (bid, regel) in c.execute("SELECT bron, regel FROM conf_regel_stand").fetchall():
                b = bronnen_rij.get(bid)
                r = next((x for x, _ in cat if x.id == regel), None)
                if regel not in aan_ids or b is None or r is None or not r.past(b["soort"]):
                    c.execute("DELETE FROM conf_regel_stand WHERE bron=? AND regel=?", (bid, regel))
        opn = _nieuwste(c, OPN) if (bronnen_rij.get(OPN) or {}).get("status") in ("ok", "fout", "weg") else None
        opn_model = R.Model(canon.regels_van(_tekst(opn["inhoud"]))) if opn else None
        ctx, ctx_ok = R.context(c, opn_model)
        stil = not (meld_aan() and _kanalen())
        for bid, b in bronnen_rij.items():
            if b["status"] not in ("ok", "fout", "weg"):
                continue
            ws = (uit_js(b["data"], {}) or {}).get("weg_sinds") if b["status"] == "weg" else None
            if ws and t - int(ws) >= WEG_D * 86400:             # al een dag weg: geen regelrijen meer (§9)
                continue
            v = _nieuwste(c, bid)
            if not v:
                continue
            regels = canon.regels_van(_tekst(v["inhoud"]))
            model = opn_model if (bid == OPN and opn and opn["id"] == v["id"]) else R.Model(regels)
            ra = [r for r, a in cat if a and r.past(b["soort"])]
            # jouw regels (glob over elke regel van de versie) vóór de transactie: een groot config.xml houdt de schrijfvergrendeling
            # van werk.db dan niet seconden vast; wat vorige keer 'te traag' was, eerst
            traag = {r[0] for r in c.execute("SELECT regel FROM conf_regel_stand WHERE bron=? AND detail=?", (bid, R.TE_TRAAG))}
            eig = R.eigen_vooraf(ra, regels, traag)
            with werkdb.transactie(c):
                d = (_bron(c, bid) or {}).get("data") or {}
                weer = dict(d.get("weer") or {})
                bep = set(d.get("bepaald") or [])
                # een versie die de vorm verbreedde (een deel dat bij de eerste vangst niet gelezen werd, verschijnt): sinds de vorige
                # evaluatie, of de nieuwste als die niet bekend is
                vorige = d.get("ge_versie")
                wz = [v["wijz"]] if not isinstance(vorige, int) else [x[0] for x in c.execute(
                    "SELECT wijz FROM conf_versie WHERE bron=? AND id>? AND id<=?", (bid, vorige, v["id"]))]
                breder = any((uit_js(x, {}) or {}).get("formaat") for x in wz)
                tel = R.evalueer(c, bid, v["id"], model, ctx, ctx_ok, t, ra, regels=regels, baseline=not d.get("geevalueerd"), stil=stil,
                                 weer=weer, scope_nieuw=breder, bepaald=bep, eigen_uit=eig)
                _bron_zet(c, bid, b["soort"], data_upd={"geevalueerd": True, "weer": weer or None, "bepaald": sorted(bep) or None,
                                                        "ge_versie": v["id"]})
            for k in ("fout", "ok", "nvt", "onbekend", "gewijzigd"):
                tot[k] += tel[k]
            tot["bronnen"] += 1
        tot["context"] = "ok" if ctx_ok else "kon niet nagaan"
    finally:
        c.close()
    return tot


# ---------------------------------------------------------------- §8 melden
def _md(s):
    return re.sub(r"[\[\]<>`*_|~]", "", str(s or ""))[:64]


def _meld(t):
    """§8 één bericht met de nieuwe overtredingen, wat opgelost is en (V5_CONFIG_MELD_WIJZIGING) de gewijzigde switch- en Omada-
    configuraties. Hoogstens V5_CONFIG_MELD_UUR per uur; het slot wordt gereserveerd vóór het versturen, de rijen pas na een gelukte
    verzending als gemeld gemarkeerd."""
    from .. import wachtrij
    meld, wijz = meld_aan(), meld_wijziging()
    kan = _kanalen()
    c = werkdb.verbind()
    try:
        cat = {r.id: r for r, _ in R.catalogus(regelstand(c))}
        with werkdb.transactie(c):
            mx = c.execute("SELECT MAX(id) FROM conf_versie").fetchone()[0] or 0
            mark = werkdb.meta_lees(c, "conf_meld_versie", None)
            if not isinstance(mark, int) or not (meld and wijz and kan) or mark > mx:
                werkdb.meta_zet(c, "conf_meld_versie", mx)          # volgt stil (eerste keer, melden van wijzigingen uit, geen kanaal)
                mark = mx
            if not meld or not kan:                                 # niets dat later in één keer losbarst
                n = c.execute("UPDATE conf_regel_stand SET gemeld=2 WHERE gemeld=0").rowcount
                n += c.execute("UPDATE conf_regel_stand SET gemeld=1 WHERE gemeld=3").rowcount
                return {"verstuurd": False, "reden": "uit (V5_CONFIG_MELD=0)" if not meld else "geen kanaal", "stil": n}
            rijen = [dict(r) for r in c.execute("SELECT r.bron, r.regel, r.ok, r.gemeld, r.sinds, b.naam FROM conf_regel_stand r "
                                                "LEFT JOIN conf_bron b ON b.id=r.bron WHERE r.gemeld IN (0,3) ORDER BY r.sinds, r.bron, r.regel")]
            rijen = [r for r in rijen if r["regel"] in cat]
            versies = []
            if wijz:
                for v in c.execute("SELECT v.id, v.bron, v.wijz, b.naam, b.soort FROM conf_versie v LEFT JOIN conf_bron b ON b.id=v.bron "
                                   "WHERE v.id > ? ORDER BY v.id", (mark,)):
                    w = uit_js(v["wijz"], {}) or {}
                    if v["soort"] in ("switch", "omada") and not (w.get("eerste") or w.get("formaat") or w.get("migratie")):
                        versies.append(dict(v, w=w))
            if not rijen and not versies:
                if mark < mx:
                    werkdb.meta_zet(c, "conf_meld_versie", mx)
                return {"verstuurd": False, "reden": "niets te melden"}
            recent = [x for x in (werkdb.meta_lees(c, "conf_meld_log") or []) if isinstance(x, (int, float)) and x > t - 3600]
            if len(recent) >= meld_uur():
                vrij = int(sorted(recent)[len(recent) - meld_uur()]) + 3600     # dan zijn er minder dan het maximum in het uur ervoor
                cap = True
            else:
                cap = False
                werkdb.meta_zet(c, "conf_meld_log", recent + [int(t)])
                snap_r = rijen[:MELD_MAX]
                per_bron = {}
                for v in versies:               # afgekapt in volgorde van id: elke versie tot op het nieuwe merkteken zit in het bericht
                    if v["bron"] not in per_bron and len(per_bron) >= MELD_MAX - len(snap_r):
                        break
                    per_bron.setdefault(v["bron"], []).append(v)
                snap_v = list(per_bron.items())
        if cap:
            wachtrij.voeg_toe("configuratie", {"meld": True}, sleutel=f"configuratie:meld:{vrij}", niet_voor=vrij, prio=6, max_s=60,
                              max_pogingen=1, bron="timer")
            return {"verstuurd": False, "reden": "maximum per uur bereikt (V5_CONFIG_MELD_UUR)", "volgende": vrij}
        regels_txt, hoog = [], False
        nieuw = [r for r in snap_r if r["gemeld"] == 0]
        weg = [r for r in snap_r if r["gemeld"] == 3]
        for r in nieuw:
            g = cat[r["regel"]]
            hoog |= g.ernst == "hoog"
            regels_txt.append(f"🔴 Regel geschonden: {_md(g.titel)} ({_md(r['naam'] or r['bron'])})")
        for r in weg:
            regels_txt.append(f"🟢 Opgelost: {_md(cat[r['regel']].titel)} ({_md(r['naam'] or r['bron'])})")
        for bid, vs in snap_v:
            plus = sum(int(v["w"].get("plus") or 0) for v in vs)
            mn = sum(int(v["w"].get("min") or 0) for v in vs)
            sec = []
            for v in vs:
                for s, _ in v["w"].get("secties") or []:
                    if s not in sec:
                        sec.append(s)
            regels_txt.append(f"🔧 {_md(vs[0]['naam'] or bid)} gewijzigd{f' ({len(vs)}×)' if len(vs) > 1 else ''}: +{plus} −{mn}"
                              + (f" ({', '.join(_md(s) for s in sec[:4])})" if sec else ""))
        if nieuw:
            g = cat[nieuw[0]["regel"]]
            titel = (f"🗂️ Configuratie: {_md(g.titel)} ({_md(nieuw[0]['naam'] or nieuw[0]['bron'])})" if len(nieuw) == 1
                     else f"🗂️ Configuratie: {len(nieuw)} regels geschonden")
        elif weg:
            titel = "🗂️ Configuratie: weer in orde"
        else:
            titel = (f"🗂️ Configuratie: {_md(snap_v[0][1][0]['naam'] or snap_v[0][0])} gewijzigd" if len(snap_v) == 1
                     else f"🗂️ Configuratie: {len(snap_v)} configuraties gewijzigd")
        titel = titel[:150]
        try:
            from .. import bewaking
            ok = bool(bewaking._stuur(titel, "\n".join(regels_txt[:MELD_MAX]), 4 if hoog else 3, link="#configuratie"))
        except Exception as ex:
            log("melden", type(ex).__name__)
            ok = False
        with werkdb.transactie(c):
            if ok:
                for r in snap_r:
                    c.execute("UPDATE conf_regel_stand SET gemeld=1 WHERE bron=? AND regel=? AND gemeld=?", (r["bron"], r["regel"], r["gemeld"]))
                if snap_v:
                    hoogste = max(v["id"] for _, vs in snap_v for v in vs)
                    oud = werkdb.meta_lees(c, "conf_meld_versie", 0)
                    werkdb.meta_zet(c, "conf_meld_versie", max(int(oud or 0), int(hoogste)))
            _gebeurtenis(c, t, None, "melding", titel + (" (verstuurd)" if ok else " (versturen mislukt)"),
                         data={"regels": len(snap_r), "wijzigingen": len(snap_v)})
        rest = (len(rijen) > len(snap_r)) or (len(versies) and sum(len(vs) for _, vs in snap_v) < len(versies))
        if ok and rest:
            vrij = int(t) + 60
            wachtrij.voeg_toe("configuratie", {"meld": True}, sleutel=f"configuratie:meld:{vrij}", niet_voor=vrij, prio=6, max_s=60,
                              max_pogingen=1, bron="timer")
        return {"verstuurd": ok, "regels": len(snap_r), "wijzigingen": len(snap_v)}
    finally:
        c.close()


# ---------------------------------------------------------------- §7.4 de taak
def _tel(st):
    """{bron: status} → {status: aantal}: het resultaat van de taak (en meta conf_laatste) noemt geen bronnen (switchnamen)."""
    uit = {}
    for v in (st or {}).values():
        uit[v] = uit.get(v, 0) + 1
    return uit


def _taak(taak, ctx=None):
    a = taak.get("args") or {}
    t = _nu()
    stap = "begin"
    uit = {}
    try:
        if not actief():
            stap = "statussen"
            uit["bronnen"] = _tel(_statussen(t))
            stap = "hermaskeer"
            uit["hermaskeerd"] = hermaskeer(t)
            return dict(uit, overgeslagen="V5_CONFIG=0")
        if not (a.get("bron") or a.get("herbereken") or a.get("meld")):
            stap = "firewall"
            r = _vang_opnsense(t)
            uit["firewall"] = r.get("status")
            if r.get("nieuw"):
                uit["firewall_nieuw"] = True
        stap = "hermaskeer"
        uit["hermaskeerd"] = hermaskeer(t)
        stap = "statussen"
        uit["bronnen"] = _tel(_statussen(t))
        stap = "regels"
        uit["regels"] = _evalueer_alles(t)
        stap = "melden"
        uit["melding"] = _meld(t)
        stap = "afsluiten"
        c = werkdb.verbind()
        try:
            with werkdb.transactie(c):
                werkdb.meta_zet(c, "conf_laatste", {"ts": int(t), "args": sorted(k for k in a if a.get(k)), "bronnen": uit["bronnen"],
                                                    "regels": uit["regels"], "melding": {k: v for k, v in uit["melding"].items()
                                                                                         if k in ("verstuurd", "reden", "regels", "wijzigingen")}})
        finally:
            c.close()
        return uit
    except Exception as ex:
        log("taak", stap, type(ex).__name__)
        raise CaptureFout(f"{type(ex).__name__} in {stap}") from None


def werk_handlers():
    return {"configuratie": _taak}


def werk_plan(nu_ts):
    """Eén taak per blok van V5_CONFIG_INTERVAL_MIN (eenmalig per sleutel): config.xml ophalen, evalueren, melden."""
    if not actief():
        return []
    from .. import wachtrij
    r = wachtrij.voeg_toe("configuratie", {}, sleutel=f"configuratie:{int(nu_ts) // interval_s()}", prio=7, bron="timer", max_s=150,
                          eenmalig=True, max_pogingen=1)
    return ["configuratie"] if r["nieuw"] else []


# ---------------------------------------------------------------- §14 bewaren
def opruimen(nu_ts):
    """Per bron: versies ouder dan V5_CONFIG_BEWAAR_D weg, dan de oudste boven V5_CONFIG_VERSIES; nooit een vastgezette, de nieuwste of
    een die een regelstand nog noemt. Ook: ext24 opnieuw maskeren (altijd, ook met V5_CONFIG=0), conf_oude_namen na 60 dagen, de
    regelrijen van een bron die al een dag weg is. Werpt nooit (alleen het soort fout in het resultaat)."""
    t = int(nu_ts)
    uit = {}
    try:
        uit["hermaskeer"] = hermaskeer(t)
    except Exception as ex:
        uit["hermaskeer"] = {"fout": type(ex).__name__}
    try:
        c = werkdb.verbind()
        try:
            with werkdb.transactie(c):
                weg_tot = 0
                grens = t - bewaar_d() * 86400
                for (bid,) in c.execute("SELECT DISTINCT bron FROM conf_versie").fetchall():
                    nieuwste = c.execute("SELECT MAX(id) FROM conf_versie WHERE bron=?", (bid,)).fetchone()[0]
                    vast = {r[0] for r in c.execute("SELECT versie FROM conf_regel_stand WHERE bron=? AND versie IS NOT NULL", (bid,))}
                    vast.add(nieuwste)
                    rijen = c.execute("SELECT id, ts, behouden FROM conf_versie WHERE bron=? ORDER BY id", (bid,)).fetchall()
                    kan = [r for r in rijen if not r["behouden"] and r["id"] not in vast]
                    weg = {r["id"] for r in kan if (r["ts"] or 0) < grens}
                    over = len(rijen) - len(weg) - max_versies()
                    for r in kan:
                        if over <= 0:
                            break
                        if r["id"] not in weg:
                            weg.add(r["id"])
                            over -= 1
                    if weg:
                        c.executemany("DELETE FROM conf_versie WHERE id=?", [(i,) for i in sorted(weg)])
                        _gebeurtenis(c, t, bid, "opgeschoond", f"{len(weg)} oude versie(s) opgeruimd")
                        weg_tot += len(weg)
                uit["versies"] = weg_tot
                d = werkdb.meta_lees(c, "conf_oude_namen", {}) or {}
                if isinstance(d, dict):
                    d2 = {k: v for k, v in d.items() if isinstance(v, (int, float)) and v >= t - NAMEN_D * 86400}
                    if len(d2) != len(d):
                        werkdb.meta_zet(c, "conf_oude_namen", d2)
                        uit["namen"] = len(d) - len(d2)
                for r in c.execute("SELECT id, data FROM conf_bron WHERE status='weg'").fetchall():
                    ws = (uit_js(r["data"], {}) or {}).get("weg_sinds")
                    if ws and t - int(ws) >= WEG_D * 86400:
                        c.execute("DELETE FROM conf_regel_stand WHERE bron=?", (r["id"],))
        finally:
            c.close()
    except Exception as ex:
        uit["fout"] = type(ex).__name__
    return uit


# ---------------------------------------------------------------- §12 API
def _is_bron_id(bid):
    return isinstance(bid, str) and (bid in (OPN, OMADA) or (bid.startswith("sw:") and bool(_SW_NAAM.match(bid[3:]))))


def _versie_meta(r, met_wijz=True):
    x = {"id": r["id"], "bron": r["bron"], "ts": r["ts"], "gebruiker": r["gebruiker"], "besch": r["besch"], "revisie_ts": r["revisie_ts"],
         "regels": r["regels"], "grootte": r["grootte"], "behouden": bool(r["behouden"])}
    if met_wijz:
        x["wijz"] = uit_js(r["wijz"], {}) or {}
    return x


def _status_van(b, bekend):
    """De status voor de API van een bron zonder (bijgewerkte) rij."""
    if b is not None and b.get("status"):
        return b["status"]
    soort = bekend.get("soort")
    if not deel_aan(soort):
        return "uit"
    if not bekend.get("ingesteld"):
        return "niet ingesteld"
    return "wacht"


def overzicht():
    """GET /api/inzicht/configuratie."""
    t = _nu()
    c = werkdb.verbind()
    try:
        bekend = {b["id"]: b for b in bekende_bronnen()}
        rijen = {r["id"]: _bron(c, r["id"]) for r in c.execute("SELECT id FROM conf_bron ORDER BY id")}
        ids = list(bekend) + [i for i in sorted(rijen) if i not in bekend]
        geschonden = {r[0]: r[1] for r in c.execute("SELECT bron, COUNT(*) FROM conf_regel_stand WHERE ok=0 GROUP BY bron")}
        aantallen = {r[0]: r[1] for r in c.execute("SELECT bron, COUNT(*) FROM conf_versie GROUP BY bron")}
        bronnen_uit = []
        for bid in ids:
            b = rijen.get(bid)
            k = bekend.get(bid) or {"soort": (b or {}).get("soort"), "ingesteld": False}
            v = _nieuwste(c, bid)
            bronnen_uit.append({"id": bid, "soort": k.get("soort") or (b or {}).get("soort"),
                                "naam": (b or {}).get("naam") or k.get("naam") or bid, "status": _status_van(b, k), "fout": (b or {}).get("fout"),
                                "ts": (b or {}).get("ts"), "laatst_ok": (b or {}).get("laatst_ok"), "versies": aantallen.get(bid, 0),
                                "laatste": ({"id": v["id"], "ts": v["ts"], "gebruiker": v["gebruiker"], "besch": v["besch"],
                                             "wijz": uit_js(v["wijz"], {}) or {}} if v else None), "geschonden": geschonden.get(bid, 0)})
        cat = R.catalogus(regelstand(c))
        geb = [dict(r) for r in c.execute("SELECT id, ts, bron, soort, ernst, tekst, versie FROM conf_gebeurtenis ORDER BY id DESC LIMIT 30")]
        namen = {b["id"]: b["naam"] for b in bronnen_uit}
        for g in geb:
            g["naam"] = namen.get(g["bron"]) if g["bron"] else None
        laatste_nu = werkdb.meta_lees(c, "conf_nu", 0) or 0
        return {"aan": actief(), "bronnen": bronnen_uit,
                "regels": {"totaal": len(cat), "aan": sum(1 for _, a in cat if a), "geschonden": sum(geschonden.values())},
                "gebeurtenissen": geb, "instellingen": instellingen(),
                "nu_rust_s": max(0, int(laatste_nu) + NU_RUST_S - t) if isinstance(laatste_nu, (int, float)) else 0,
                "laatste_run": werkdb.meta_lees(c, "conf_laatste", None)}
    finally:
        c.close()


def _bron_check(bron):
    if bron in (None, ""):
        raise ValueError("bron ontbreekt (opnsense, omada of sw:<naam>)")
    if not _is_bron_id(bron):
        raise ValueError("onbekende bron (opnsense, omada of sw:<naam>)")
    return bron


def versies(bron, n=100):
    """GET /api/inzicht/configuratie/versies?bron=&n= (n ≤ 500). Een gekende bron zonder versies: lege lijst. Daarnaast het aantal
    vastgezette versies van de bron (vastgezet) en de vastgezette versies die ouder zijn dan de n nieuwste (vast_ouder, hoogstens
    MAX_BEHOUDEN): met V5_CONFIG_VERSIES > n blijven ze zichtbaar en los te maken."""
    bron = _bron_check(bron)
    try:
        n = max(1, min(500, int(n if n not in (None, "") else 100)))
    except (TypeError, ValueError, OverflowError):     # OverflowError: int(inf) uit een JSON-body (1e999) van de q/-spiegel
        raise ValueError("n: een getal (1–500)")
    c = werkdb.verbind()
    try:
        b = _bron(c, bron)
        k = next((x for x in bekende_bronnen() if x["id"] == bron), {"soort": "switch", "ingesteld": False, "naam": bron[3:]})
        kol = "SELECT id, bron, ts, gebruiker, besch, revisie_ts, regels, grootte, behouden, wijz FROM conf_versie WHERE bron=? "
        rijen = [_versie_meta(dict(r)) for r in c.execute(kol + "ORDER BY id DESC LIMIT ?", (bron, n))]
        ouder = [_versie_meta(dict(r)) for r in c.execute(kol + "AND behouden=1 AND id<? ORDER BY id DESC LIMIT ?",
                                                          (bron, rijen[-1]["id"], MAX_BEHOUDEN))] if len(rijen) == n else []
        vast = c.execute("SELECT COUNT(*) FROM conf_versie WHERE bron=? AND behouden=1", (bron,)).fetchone()[0]
        return {"bron": bron, "naam": (b or {}).get("naam") or k.get("naam") or bron, "status": _status_van(b, k), "versies": rijen,
                "vastgezet": vast, "vast_ouder": ouder}
    finally:
        c.close()


def _id(x, naam="id"):
    try:
        v = int(str(x).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{naam}: een versienummer")
    if v <= 0 or v > 2 ** 63 - 1:                   # groter past niet in een SQLite-INTEGER (OverflowError → 500)
        raise ValueError(f"{naam}: een versienummer")
    return v


def versie(id):
    """GET /api/inzicht/configuratie/versie?id= : de metadata en de tekst (≤ 2 MB)."""
    vid = _id(id)
    c = werkdb.verbind()
    try:
        r = c.execute("SELECT * FROM conf_versie WHERE id=?", (vid,)).fetchone()
        if not r:
            raise ValueError("onbekende versie")
        r = dict(r)
        b = _bron(c, r["bron"]) or {}
        tekst = _tekst(r["inhoud"])
        afgekapt = len(tekst.encode("utf-8")) > MAX_TEKST
        if afgekapt:
            tekst = tekst.encode("utf-8")[:MAX_TEKST].decode("utf-8", errors="ignore").rsplit("\n", 1)[0]
        return dict(_versie_meta(r), naam=b.get("naam") or r["bron"], canon=r["canon"], tekst=tekst, afgekapt=afgekapt, let_op=LET_OP)
    finally:
        c.close()


def _uitleg(a, b):
    """De AI-uitleg van ext24 (verslag2.db cfg_wijz) tussen twee firewallversies: nooit hun diff."""
    if a.get("revisie_ts") and b.get("revisie_ts"):
        van, tot = int(a["revisie_ts"]), int(b["revisie_ts"])
    else:
        van, tot = int(a["ts"]), int(b["ts"]) + 300
    p = R._v1_pad()
    if not os.path.exists(p):
        return []
    c1 = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=10)
    try:
        c1.row_factory = sqlite3.Row
        c1.execute("PRAGMA query_only=1")
        if not c1.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cfg_wijz'").fetchone():
            return []
        return [{"ts": r["ts"], "gebruiker": r["gebruiker"], "besch": r["besch"], "samenvatting": r["samenvatting"], "risico": r["risico"],
                 "verdacht": bool(r["verdacht"])}
                for r in c1.execute("SELECT ts, gebruiker, besch, samenvatting, risico, verdacht FROM cfg_wijz WHERE ts > ? AND ts <= ? "
                                    "ORDER BY ts LIMIT 50", (van, tot))]
    except sqlite3.Error:
        return []
    finally:
        c1.close()


def verschil(b=None, a=None, bron=None):
    """GET /api/inzicht/configuratie/verschil?b=&a=&bron= : b standaard de nieuwste van bron, a standaard de versie ervoor (dezelfde
    bron). Zonder voorganger: {eerste: true, …}. Een ongeldige a geeft altijd 400, ook bij een bron zonder versies."""
    if bron not in (None, ""):
        bron = _bron_check(bron)
    if b in (None, "") and bron in (None, ""):
        raise ValueError("geef b (een versie) of bron")
    vb = _id(b, "b") if b not in (None, "") else None     # vóór elke return: b eerst, zoals altijd
    va = _id(a, "a") if a not in (None, "") else None
    c = werkdb.verbind()
    try:
        if b in (None, ""):
            rb = _nieuwste(c, bron)
            if rb is None:
                return {"bron": bron, "eerste": True, "leeg": True, "a": None, "b": None, "plus": 0, "min": 0, "secties": [], "hunks": [],
                        "afgekapt": False, "migratie": False, "uitleg": []}
        else:
            r = c.execute("SELECT * FROM conf_versie WHERE id=?", (vb,)).fetchone()
            if not r:
                raise ValueError("onbekende versie b")
            rb = dict(r)
            if bron not in (None, "") and rb["bron"] != bron:
                raise ValueError("versie b hoort niet bij deze bron")
        bron = rb["bron"]
        if va is None:
            r = c.execute("SELECT * FROM conf_versie WHERE bron=? AND id<? ORDER BY id DESC LIMIT 1", (bron, rb["id"])).fetchone()
            ra = dict(r) if r else None
        else:
            r = c.execute("SELECT * FROM conf_versie WHERE id=?", (va,)).fetchone()
            if not r:
                raise ValueError("onbekende versie a")
            ra = dict(r)
            if ra["bron"] != bron:
                raise ValueError("a en b horen niet bij dezelfde bron")
        naam = (_bron(c, bron) or {}).get("naam") or bron
        if ra is None:
            return {"bron": bron, "naam": naam, "eerste": True, "a": None, "b": _versie_meta(rb), "plus": int(rb["regels"] or 0), "min": 0,
                    "secties": (uit_js(rb["wijz"], {}) or {}).get("secties") or [], "hunks": [], "afgekapt": False, "migratie": False,
                    "uitleg": []}
        v = canon.verschil(canon.regels_van(_tekst(ra["inhoud"])), canon.regels_van(_tekst(rb["inhoud"])))
        v.update({"bron": bron, "naam": naam, "eerste": False, "a": _versie_meta(ra), "b": _versie_meta(rb),
                  "uitleg": _uitleg(ra, rb) if bron == OPN else []})
        return v
    finally:
        c.close()


def regels():
    """GET /api/inzicht/configuratie/regels: de catalogus (met jouw regels), de stand per bron en de beheercontext."""
    c = werkdb.verbind()
    try:
        cat = R.catalogus(regelstand(c))
        lijst = []
        for r, a in cat:
            x = {"id": r.id, "soort": r.soort, "titel": r.titel, "uitleg": r.uitleg, "ernst": r.ernst, "standaard": r.standaard, "aan": a,
                 "eigen": r.eigen}
            if r.eigen:
                x.update(patroon=r.patroon, moet=r.moet)
            lijst.append(x)
        namen = {r["id"]: r["naam"] for r in c.execute("SELECT id, naam FROM conf_bron")}
        stand = [{"bron": r["bron"], "naam": namen.get(r["bron"]) or r["bron"], "regel": r["regel"], "ok": r["ok"], "detail": r["detail"],
                  "sinds": r["sinds"], "ts": r["ts"], "nagaan": not str(r["detail"] or "").startswith("kon niet nagaan")}
                 for r in c.execute("SELECT * FROM conf_regel_stand ORDER BY bron, regel")]
        opn = _nieuwste(c, OPN)
    finally:
        c.close()
    ctx, ok = R.context(None, R.Model(canon.regels_van(_tekst(opn["inhoud"]))) if opn else None)
    return {"catalogus": lijst, "stand": stand, "context": {"beheer_if": sorted(ctx["beheer_if"]), "bron": ctx["beheer_bron"],
                                                            "netten": [str(n) for n in ctx["beheer_netten"]], "ok": ok}}


def regels_zet(body, door="web"):
    """POST /api/inzicht/configuratie/regels: {"aan": {id: bool}} | {"eigen": {soort, titel, patroon, moet, ernst}} | {"eigen_weg": id}.
    Lezen-wijzigen-schrijven van meta conf_regels in één transactie; daarna een herberekening in de wachtrij. Geeft regels()."""
    if not isinstance(body, dict) or len([k for k in ("aan", "eigen", "eigen_weg") if k in body]) != 1 or len(body) != 1:
        raise ValueError("geef precies één van: aan, eigen, eigen_weg")
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            s = regelstand(c)
            eigen_ids = {e["id"] for e in s["eigen"]}
            if "aan" in body:
                if not isinstance(body["aan"], dict) or not body["aan"] or len(body["aan"]) > 100:
                    raise ValueError("aan: {regel-id: true|false}")
                for rid, w in body["aan"].items():
                    if not isinstance(w, bool):
                        raise ValueError("aan: elke waarde true of false")
                    r = R.VAST_IDS.get(rid)
                    if r is None and rid not in eigen_ids:
                        raise ValueError(f"onbekende regel: {str(rid)[:40]}")
                    if r is not None and not r.standaard:
                        s["aan"] = [x for x in s["aan"] if x != rid] + ([rid] if w else [])
                    else:
                        s["uit"] = [x for x in s["uit"] if x != rid] + ([] if w else [rid])
                actie = "regels aan/uit"
            elif "eigen" in body:
                e = R.valideer_eigen(body["eigen"])
                if len(s["eigen"]) >= R.MAX_EIGEN:
                    raise ValueError(f"hoogstens {R.MAX_EIGEN} eigen regels")
                e["id"] = f"eigen-{s['volgende']}"
                s["volgende"] += 1
                s["eigen"].append(e)
                actie = f"eigen regel {e['id']} toegevoegd"
            else:
                rid = str(body["eigen_weg"] or "")
                if rid not in eigen_ids:
                    raise ValueError("onbekende eigen regel")
                s["eigen"] = [e for e in s["eigen"] if e["id"] != rid]
                s["uit"] = [x for x in s["uit"] if x != rid]
                actie = f"eigen regel {rid} verwijderd"
            werkdb.meta_zet(c, "conf_regels", s)
            werkdb.beslis_log(c, "configuratie", "regels", actie, data={"door": door})
    finally:
        c.close()
    _herbereken(door)
    return regels()


def _herbereken(door="web"):
    """De herberekening na een wijziging van de regels. Wacht er al een, dan leest die de nieuwe catalogus nog; loopt ze al (of is ze
    intussen klaar), dan las ze hem misschien al: één erna ('configuratie:herbereken:na', ontdubbelt zelf), zoals _volg."""
    from .. import wachtrij
    r = wachtrij.voeg_toe("configuratie", {"herbereken": True}, prio=5, sleutel="configuratie:herbereken", bron=door, max_s=150,
                          max_pogingen=1)
    if not r.get("nieuw"):
        c = werkdb.verbind()
        try:
            st = c.execute("SELECT status FROM taak WHERE id=?", (r["id"],)).fetchone()
        finally:
            c.close()
        if not st or st[0] != "wacht":
            wachtrij.voeg_toe("configuratie", {"herbereken": True}, prio=5, sleutel="configuratie:herbereken:na", bron=door, max_s=150,
                              max_pogingen=1)
    _werker_start()


def _werker_start():
    try:
        from .. import wachtrij
        fn = getattr(wachtrij, "start", None)
        if callable(fn):
            fn()
    except Exception:
        pass


def nu_ophalen(door="web"):
    """POST /api/inzicht/configuratie/nu: hoogstens één keer per 120 s (meta conf_nu, in een transactie). Zet de taak configuratie
    (forceer) en de netwerkleesbeurt met de extra pagina's (netwerk:config; een pauze geldt) in de wachtrij. Geeft {ok, rust_s, netwerk}."""
    if not actief():
        raise ValueError("configuratiebeheer staat uit (V5_CONFIG=0)")
    t = _nu()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            laatst = werkdb.meta_lees(c, "conf_nu", 0) or 0
            laatst = int(laatst) if isinstance(laatst, (int, float)) else 0
            if t - laatst < NU_RUST_S:
                return {"ok": False, "rust_s": laatst + NU_RUST_S - t, "netwerk": None}
            werkdb.meta_zet(c, "conf_nu", int(t))
            werkdb.beslis_log(c, "configuratie", "nu", "nu ophalen", data={"door": door})
    finally:
        c.close()
    from .. import wachtrij
    wachtrij.voeg_toe("configuratie", {"forceer": True}, prio=5, sleutel="configuratie:nu", bron=door, max_s=150, max_pogingen=1)
    netwerk_st = "niet ingesteld"
    nw = _netwerk()
    if nw is not None and (deel_aan("switch") or deel_aan("omada")):
        try:
            fn = getattr(nw, "config_lezen", None)
            if callable(fn):
                netwerk_st = (fn(door) or {}).get("netwerk") or "gepland"
            elif nw.actief():
                if nw.pauze():
                    netwerk_st = "gepauzeerd"
                else:
                    wachtrij.voeg_toe("netwerk", {"config": True}, prio=5, sleutel="netwerk:config", bron=door, max_s=180, max_pogingen=1)
                    netwerk_st = "gepland"
        except Exception as ex:
            log("nu", type(ex).__name__)
            netwerk_st = "fout"
    _werker_start()
    return {"ok": True, "rust_s": NU_RUST_S, "netwerk": netwerk_st}


def nu(door="web"):              # noqa: F811 — de API-naam van §12; werkdb.nu() blijft als werkdb.nu bereikbaar
    return nu_ophalen(door)


def behoud(body, door="web"):
    """POST /api/inzicht/configuratie/behoud {"id", "behouden": bool}: een versie vastzetten (nooit opgeruimd), hoogstens 20 per bron."""
    if not isinstance(body, dict) or not isinstance(body.get("behouden"), bool):
        raise ValueError("geef id en behouden (true/false)")
    vid = _id(body.get("id"))
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            r = c.execute("SELECT bron, behouden FROM conf_versie WHERE id=?", (vid,)).fetchone()
            if not r:
                raise ValueError("onbekende versie")
            if body["behouden"] and not r["behouden"]:
                n = c.execute("SELECT COUNT(*) FROM conf_versie WHERE bron=? AND behouden=1", (r["bron"],)).fetchone()[0]
                if n >= MAX_BEHOUDEN:
                    raise ValueError(f"hoogstens {MAX_BEHOUDEN} vastgezette versies per bron")
            n = c.execute("UPDATE conf_versie SET behouden=? WHERE id=?", (1 if body["behouden"] else 0, vid)).rowcount
            if n != 1:
                raise ValueError("onbekende versie")
            werkdb.beslis_log(c, "configuratie", str(vid), "versie vastgezet" if body["behouden"] else "versie losgemaakt", data={"door": door})
        return {"ok": True, "id": vid, "behouden": body["behouden"]}
    finally:
        c.close()


# ---------------------------------------------------------------- §11 analist en Stappenplan
def _wanneer(ts):
    return time.strftime("%d/%m %H:%M", time.localtime(ts)) if ts else "?"


def _label(b):
    s = b.get("soort")
    if s == "switch":
        return f"switch {b.get('naam') or b['id'][3:]}"
    return SOORT_LABEL.get(s, b.get("naam") or b["id"])


def voor_analist(soort="alle"):
    """Voor het gereedschap 'configuratie': tellingen, kale sectienamen, regeltitels en bronnamen — nooit waarden, diffregels, de
    beschrijving van een revisie, details of de patronen van eigen regels."""
    s = str(soort or "alle").strip().lower()
    if s not in ("alle", "opnsense", "switch", "omada"):
        raise ValueError("soort: alle, opnsense, switch of omada")
    if not actief():
        return {"samenvatting": "configuratiebeheer staat uit (V5_CONFIG=0)", "feiten": []}
    c = werkdb.verbind()
    try:
        cat = {r.id: r for r, _ in R.catalogus(regelstand(c))}
        rijen = [_bron(c, r["id"]) for r in c.execute("SELECT id FROM conf_bron ORDER BY soort, id")]
        rijen = [b for b in rijen if b and (s == "alle" or b["soort"] == s)]
        feiten = []
        n_fout = 0
        for b in rijen:
            n = c.execute("SELECT COUNT(*) FROM conf_versie WHERE bron=?", (b["id"],)).fetchone()[0]
            w = c.execute("SELECT ts, gebruiker, wijz FROM conf_versie WHERE bron=? ORDER BY id DESC LIMIT 1", (b["id"],)).fetchone()
            d = [f"{_label(b)}: {n} versies"]
            if w:
                wz = uit_js(w["wijz"], {}) or {}
                sec = ", ".join(x[0] for x in (wz.get("secties") or [])[:4])
                d.append(f"laatste wijziging {_wanneer(w['ts'])}" + (f" door {w['gebruiker']}" if w["gebruiker"] else "")
                         + (f" (secties: {sec})" if sec else ""))
            if b.get("status") and b["status"] != "ok":
                d.append(f"status {b['status']}")
            feiten.append({"tekst": "; ".join(d)[:300], "ts": w["ts"] if w else None})
            for r in c.execute("SELECT regel, sinds FROM conf_regel_stand WHERE bron=? AND ok=0 ORDER BY regel", (b["id"],)):
                g = cat.get(r["regel"])
                if g is None:
                    continue
                n_fout += 1
                feiten.append({"tekst": f"regel geschonden: {g.titel} ({_label(b)}), ernst {g.ernst}, sinds {_wanneer(r['sinds'])}"[:300],
                               "ts": r["sinds"]})
    finally:
        c.close()
    return {"samenvatting": f"{len(rijen)} bronnen met configuratieversies; {n_fout} regels geschonden"[:300], "feiten": feiten[:40]}


def _rij_sp(id_, tekst, stand, detail=None, link="#configuratie"):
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


def stappen():
    """De rijen van fase W in het Stappenplan, elk los van de andere."""
    if not actief():
        return [_rij_sp("w_firewall", "Firewallconfiguratie gelezen", "nvt", "uit (V5_CONFIG=0)")]

    def lees(bid):
        c = werkdb.verbind()
        try:
            return _bron(c, bid), c.execute("SELECT COUNT(*) FROM conf_versie WHERE bron=?", (bid,)).fetchone()[0]
        finally:
            c.close()

    def firewall():
        tekst = "Firewallconfiguratie gelezen"
        st = bronnen.opnsense_status()
        if st:
            return _rij_sp("w_firewall", tekst, "nvt", "uit (V5_CONFIG_OPNSENSE=0)" if st == "uit" else "geen OPN_URL")
        e24 = sys.modules.get("ext24")
        m24 = getattr(e24, "_MASKER", None) if e24 is not None else None
        if isinstance(m24, dict) and m24.get("fout"):          # ext24 in dit proces kon geheim.py niet laden: volledige maskering
            return _rij_sp("w_firewall", tekst, "let_op", f"📜 Wijzigingen (ext24) maskeert volledig: kern.configuratie.geheim niet "
                                                          f"laadbaar ({m24['fout']})")
        b, n = lees(OPN)
        if b and b.get("status") == "fout":
            return _rij_sp("w_firewall", tekst, "let_op", b.get("fout") or "niet gelezen")
        if not n:
            return _rij_sp("w_firewall", tekst, "open", f"nog niet gelezen; de API-gebruiker heeft het recht 'Diagnostics: Configuration "
                                                        f"History' nodig (de taak loopt elke {interval_min()} min)")
        return _rij_sp("w_firewall", tekst, "ok", f"{n} versies; laatst gelezen {_wanneer(b.get('laatst_ok'))}")

    def switch():
        tekst = "Switchconfiguratie bewaard"
        sws = [b for b in bekende_bronnen() if b["soort"] == "switch"]
        if not sws:
            return _rij_sp("w_switch", tekst, "nvt", "geen switches ingesteld (V5_SWITCHES)")
        if not deel_aan("switch"):
            return _rij_sp("w_switch", tekst, "nvt", "uit (V5_CONFIG_SWITCH=0)")
        delen, slecht = [], False
        for s in sws:
            b, n = lees(s["id"])
            if not n:
                delen.append(f"{s['naam']}: nog geen versie")
                slecht = True
                continue
            d = (b or {}).get("data") or {}
            gevonden = sorted(d.get("extra") or {})
            ontbr = sorted(k for k, v in (d.get("extra_ontbreekt") or {}).items() if k not in gevonden)
            delen.append(f"{s['naam']}: {n} versies" + (f", extra pagina's {len(gevonden)}/{len(bronnen.CONFIG_PAGINAS)}" if extra_aan() else "")
                         + (f" (ontbreekt: {', '.join(ontbr[:4])})" if ontbr else ""))
            slecht |= (b or {}).get("status") == "fout"
        return _rij_sp("w_switch", tekst, "let_op" if slecht else "ok", "; ".join(delen))

    def omada():
        tekst = "Omada-configuratie bewaard"
        k = next((b for b in bekende_bronnen() if b["id"] == OMADA), {})
        if not k.get("ingesteld"):
            return _rij_sp("w_omada", tekst, "nvt", "geen Omada-controller ingesteld")
        if not deel_aan("omada"):
            return _rij_sp("w_omada", tekst, "nvt", "uit (V5_CONFIG_OMADA=0)")
        b, n = lees(OMADA)
        if not n:
            return _rij_sp("w_omada", tekst, "open", "nog geen versie (volgt bij een netwerkleesbeurt)")
        if (b or {}).get("status") == "fout":
            return _rij_sp("w_omada", tekst, "let_op", (b or {}).get("fout") or "niet gelezen")
        return _rij_sp("w_omada", tekst, "ok", f"{n} versies")

    def regels_rij():
        tekst = "Regels nagekeken"
        c = werkdb.verbind()
        try:
            n = c.execute("SELECT COUNT(*) FROM conf_regel_stand").fetchone()[0]
            f = c.execute("SELECT COUNT(*) FROM conf_regel_stand WHERE ok=0").fetchone()[0]
        finally:
            c.close()
        if not n:
            return _rij_sp("w_regels", tekst, "open", "nog niet nagekeken (na de eerste versie)")
        if f:
            return _rij_sp("w_regels", tekst, "let_op", f"{f} regel(s) geschonden: zie 🗂️ Configuratie › Regels")
        return _rij_sp("w_regels", tekst, "ok", f"{n} regelstanden, niets geschonden")

    return [_veilig("w_firewall", "Firewallconfiguratie gelezen", firewall), _veilig("w_switch", "Switchconfiguratie bewaard", switch),
            _veilig("w_omada", "Omada-configuratie bewaard", omada), _veilig("w_regels", "Regels nagekeken", regels_rij)]
