# kern/netwerk — ext45 (V5 fase 5): de fysieke laag. Wáár zit een toestel (AP, SSID, signaal, switchpoort), en wat gebeurt er
# onder de firewall (poort weg, foute pakketten, PoE, rogue AP, lus, VLAN-verschillen)? Alleen lezen; het bewijsmodel weegt.
#   easysmart.py  TP-Link Easy Smart (TL-SG116E, TL-SG1016PE): webinterface, inloggen → lezen → meteen uitloggen
#   omada.py      Omada Software Controller (EAP650): Open API, client-modus, vingerafdruk van het certificaat gepind
#   jsvars.py     veilige lezer van de `var …`-blokken van de switchpagina's
#   detect.py     de detecties (familie 'netwerk') voor het bewijsmodel
#   __init__.py   instellingen, de leesbeurt van de werker (elke V5_SWITCH_INTERVAL_S, standaard 5 min), overgangen → gebeurtenissen,
#                 poortkaart (jouw koppeling poort → toestel), pauze, breaker na een geweigerde login, lezen voor web en analist
# Instellen (/etc/aiverslag.env):
#   V5_SWITCHES=TL-SG116E@192.168.1.3,TL-SG1016PE@192.168.1.4     naam@ip[:poort] — GEEN wachtwoord hier (komt in de export)
#   V5_SWITCH_USER=admin · V5_SWITCH_PASS=…  (of per switch V5_SWITCH_PASS_TL_SG1016PE=…)
#   V5_OMADA_URL=https://<docker-host>:8043 · V5_OMADA_CLIENT_ID=… · V5_OMADA_CLIENT_SECRET=… · V5_OMADA_ID=<omadacId> (optioneel)
#   V5_OMADA_SITE=<naam> (optioneel) · V5_OMADA_PIN=<sha256> of V5_OMADA_CA=<pem> (optioneel; anders gepind bij het eerste contact)
#   V5_OMADA_SCHRIJF=1 (client blokkeren/deblokkeren vanuit het paneel, met bevestiging en log; standaard uit)
import re
import sys
import json
import time
import hashlib
import ipaddress

from .. import E, EI, EF, aan, werkdb
from ..werkdb import js, uit_js, nu

VERSIE = "45.0"
NAAM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
ROLLEN = {"toestel": "toestel", "uplink": "uplink (firewall of andere switch)", "ap": "access point", "wissel": "wisselend (laptop, gast …)",
          "leeg": "bewust leeg"}
SOORT_GEBEURTENIS = {"link_op", "link_weg", "snelheid", "fouten", "poe_weg", "poe_fout", "poe_budget", "lus", "switch_fout", "switch_ok",
                     "switch_herstart", "login", "ap_weg", "ap_terug", "ap_herstart", "client_nieuw", "rogue_kloon", "omada_fout", "omada_ok",
                     "alarm", "event", "certificaat"}


def log(*a):
    print("kern.netwerk:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen
def _sleutelnaam(naam):
    return re.sub(r"[^A-Z0-9]", "_", str(naam).upper())


def wachtwoord(naam):
    return E("V5_SWITCH_PASS_" + _sleutelnaam(naam)) or E("V5_SWITCH_PASS") or ""


def _ww_merk(c, naam):
    """Een merkteken om te zien of het wachtwoord veranderde (dan vervalt de breaker vanzelf). Bewust maar 16 bits, met het zout van
    deze installatie: genoeg om een wijziging te zien, te weinig om het wachtwoord offline uit werk.db (of een back-up) te kraken —
    elke gok past bij één op de 65 536 wachtwoorden."""
    import hmac
    return hmac.new(zout(c).encode(), ("aiv45|" + naam + "|" + wachtwoord(naam)).encode(), hashlib.sha256).hexdigest()[:4]


def switches():
    """De switches uit V5_SWITCHES: [{id, naam, host, poort, gebruiker, wachtwoord (bool), fout}]."""
    uit, gezien = [], set()
    for deel in [x.strip() for x in re.split(r"[,;\s]+", E("V5_SWITCHES", "") or "") if x.strip()][:8]:
        if deel.count("@") > 1 or ("@" in deel and ":" in deel.split("@")[0]):
            uit.append({"id": None, "naam": "?", "fout": "zet het wachtwoord niet in V5_SWITCHES maar in V5_SWITCH_PASS "
                                                           "(V5_SWITCHES komt leesbaar in de exportinstellingen)"})
            continue
        naam, _, adres = deel.rpartition("@")
        m = re.fullmatch(r"\[([0-9a-fA-F:]+)\](?::(\d{1,5}))?|([0-9.]+)(?::(\d{1,5}))?", adres)
        if not m:
            uit.append({"id": None, "naam": naam or adres, "fout": f"ongeldig adres {adres!r} (verwacht naam@ip of naam@ip:poort)"})
            continue
        host, poort = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        naam = naam or host
        sw = {"id": "sw:" + naam, "naam": naam, "host": host, "poort": int(poort or 80), "gebruiker": E("V5_SWITCH_USER", "admin") or "admin",
              "wachtwoord": bool(wachtwoord(naam)), "fout": None}
        from .easysmart import adres_ok
        if not NAAM_RE.match(naam):
            sw["fout"] = "ongeldige naam (letters, cijfers, . _ -, max 32)"
        elif not adres_ok(host):
            sw["fout"] = f"{host} is geen privé-adres: de webinterface is HTTP zonder TLS en mag alleen op het LAN"
        elif not 1 <= sw["poort"] <= 65535:
            sw["fout"] = "ongeldige poort"
        elif not sw["wachtwoord"]:
            sw["fout"] = "geen wachtwoord (V5_SWITCH_PASS in /etc/aiverslag.env)"
        elif naam in gezien:
            sw["fout"] = "dubbele naam"
        gezien.add(naam)
        uit.append(sw)
    return uit


def omada_cfg():
    from .omada import norm_fp
    url = (E("V5_OMADA_URL", "") or "").strip().rstrip("/")
    cid, sec = E("V5_OMADA_CLIENT_ID", "") or "", E("V5_OMADA_CLIENT_SECRET", "") or ""
    fout = None
    if url and not url.startswith("https://"):
        fout = "V5_OMADA_URL moet met https:// beginnen (de Open API werkt alleen over https)"
    elif url and not (cid and sec):
        fout = "V5_OMADA_CLIENT_ID en V5_OMADA_CLIENT_SECRET ontbreken"
    elif E("V5_OMADA_PIN") and not norm_fp(E("V5_OMADA_PIN")):
        # een ongeldige vaste pin mag het pinnen NOOIT stil uitzetten (dan zou elk certificaat het secret krijgen): niet verbinden
        fout = "V5_OMADA_PIN is geen geldige SHA-256-vingerafdruk (64 hextekens, bv. AB:CD:…): er wordt niet verbonden"
    host = None
    if url:
        try:
            from urllib.parse import urlsplit
            host = urlsplit(url).hostname
        except ValueError:
            fout = fout or "ongeldige V5_OMADA_URL"
    return {"url": url or None, "host": host, "client_id_ingesteld": bool(cid), "secret_ingesteld": bool(sec), "id": E("V5_OMADA_ID") or None,
            "site": E("V5_OMADA_SITE") or None, "pin_env": bool(E("V5_OMADA_PIN")), "ca": E("V5_OMADA_CA") or None,
            "tofu": aan("V5_OMADA_TOFU", True), "schrijf": aan("V5_OMADA_SCHRIJF", False), "ingesteld": bool(url and cid and sec and not fout),
            "schrijf_app": bool(E("V5_OMADA_SCHRIJF_CLIENT_ID") and E("V5_OMADA_SCHRIJF_CLIENT_SECRET")), "fout": fout}


def actief():
    if not aan("V5_NETWERK", True):
        return False
    return bool(switches()) or bool(omada_cfg()["url"])


def interval():
    return max(60, EI("V5_SWITCH_INTERVAL_S", EI("V5_NETWERK_INTERVAL_S", 300)))


# ---------------------------------------------------------------- toestand (werk.db meta)
def _meta(k, d=None, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return werkdb.meta_lees(c, k, d)
    finally:
        if eigen:
            c.close()


def _meta_zet(k, v, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        werkdb.meta_zet(c, k, v)
    finally:
        if eigen:
            c.close()


def pauze():
    p = _meta("net_pauze") or {}
    return p if (p.get("tot") or 0) > nu() else None


def zet_pauze(minuten, door="web", reden=None):
    minuten = int(minuten)
    if minuten < 0 or minuten > 24 * 60:
        raise ValueError("pauze: 0 (opheffen) tot 1440 minuten")
    c = werkdb.verbind()
    try:
        if minuten == 0:
            werkdb.meta_zet(c, "net_pauze", {})
            werkdb.beslis_log(c, "netwerk", "pauze", "pauze opgeheven", reden=reden, data={"door": door})
            return None
        p = {"tot": nu() + minuten * 60, "door": door, "reden": (reden or "")[:200], "ts": nu()}
        werkdb.meta_zet(c, "net_pauze", p)
        werkdb.beslis_log(c, "netwerk", "pauze", f"lezen gepauzeerd voor {minuten} min", reden=reden, data={"door": door})
        return p
    finally:
        c.close()


def breakers():
    return _meta("net_breaker", {}) or {}


def breaker_wis(sid, door="web"):
    c = werkdb.verbind()
    try:
        b = werkdb.meta_lees(c, "net_breaker", {}) or {}
        weg = b.pop(sid, None)
        werkdb.meta_zet(c, "net_breaker", b)
        werkdb.beslis_log(c, "netwerk", sid, "breaker gewist (opnieuw proberen)", data={"door": door})
        return weg is not None
    finally:
        c.close()


def zout(c):
    """Willekeurig zout van deze installatie (werk.db › meta, nooit in een export) voor de korte vingerafdrukken in detectiesleutels."""
    z = werkdb.meta_lees(c, "net_zout")
    if not (isinstance(z, str) and len(z) == 32):
        import secrets
        z = secrets.token_hex(16)
        c.execute("INSERT OR IGNORE INTO meta(k, v) VALUES('net_zout', ?)", (js(z),))
        z = werkdb.meta_lees(c, "net_zout") or z           # twee gelijktijdige eerste keren: dezelfde waarde voor allebei
    return z


def kort(c, waarde):
    """'ssid-…', 'rogue-…', 'mac-…' in een detectiesleutel: een SSID of een MAC zonder scheidingstekens zou ongemaskeerd in een export
    belanden (de anonimisering herkent ze daar niet), en met een gewone hash is een MAC terug te rekenen. Dus: HMAC met het zout."""
    import hmac
    return hmac.new(zout(c).encode(), str(waarde or "").strip().lower().encode(), hashlib.sha256).hexdigest()[:12]


def omada_pin():
    """(vingerafdruk, bron) — bron: env, bevestigd, tofu of None."""
    if E("V5_OMADA_PIN"):
        from .omada import norm_fp
        return norm_fp(E("V5_OMADA_PIN")), "env"
    p = _meta("net_omada_pin") or {}
    return (p.get("fp"), p.get("bron") or "tofu") if p.get("fp") else (None, None)


def omada_pin_voor(cfg):
    """(pin, bron) voor een verbinding. Naast een eigen CA (V5_OMADA_CA) geldt alleen een VASTE pin uit de env: een TOFU-pin van het
    vroegere zelfondertekende certificaat zou anders elke geldige vernieuwing door die CA weigeren (ext47)."""
    pin, bron = omada_pin()
    if (cfg or {}).get("ca") and bron != "env":
        return None, bron
    return pin, bron


def omada_pin_zet(fp, bron, door="web", c=None):
    from .omada import norm_fp
    f = norm_fp(fp)
    if not f:
        raise ValueError("ongeldige vingerafdruk (SHA-256, 64 hextekens)")
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        werkdb.meta_zet(c, "net_omada_pin", {"fp": f, "bron": bron, "ts": nu(), "door": door})
        werkdb.beslis_log(c, "netwerk", "omada", f"certificaat gepind ({bron})", data={"vingerafdruk": f, "door": door})
    finally:
        if eigen:
            c.close()
    return f


def omada_pin_wis(door="web"):
    c = werkdb.verbind()
    try:
        werkdb.meta_zet(c, "net_omada_pin", {})
        werkdb.beslis_log(c, "netwerk", "omada", "gepind certificaat vergeten", data={"door": door})
    finally:
        c.close()


# ---------------------------------------------------------------- gebeurtenissen
def gebeurtenis(c, ts, bron, soort, tekst, ernst="info", apparaat=None, poort=None, mac=None, data=None, gid=None):
    gid = gid or f"{bron}:{apparaat or ''}:{poort or ''}:{soort}:{ts}"
    c.execute("INSERT OR IGNORE INTO net_gebeurtenis(id, ts, bron, soort, ernst, tekst, apparaat, poort, mac, data) VALUES(?,?,?,?,?,?,?,?,?,?)",
              (gid[:200], int(ts), bron, soort, ernst, str(tekst)[:400], apparaat, poort, mac, js(data) if data is not None else None))


# ---------------------------------------------------------------- ext56: configuratiebeheer (kern.configuratie, als het er is)
# De switch- en Omada-instellingen worden in DEZE leesbeurt gelezen (één login per switch: de Easy Smart bindt de sessie aan het IP,
# een tweede lezer zou de eerste eruit gooien). Afspraak met kern.configuratie:
#   switch_extra(sw_id, t, forceer=False) → {sleutel: pad}   welke extra pagina's nu aan de beurt zijn ({} = geen)
#   vang_switch(sw, snap, t)                                 na bewaar_switch (die transactie is dan al vastgelegd)
#   omada_nodig(t, forceer=False) → bool                     moeten de Omada-instellingen nu gelezen worden?
#   vang_omada(stand, data, devs, t)                         na bewaar_omada, met data = Omada.config()
# Zonder ext56, met een kapotte versie of met V5_CONFIG=0 leest dit pakket precies wat het vóór ext56 las. Een fout in die haken of
# in de extra pagina's laat de leesbeurt nooit mislukken en verandert haar status niet; gelogd worden alleen de stap en de soort
# van de fout (de melding zelf kan configuratie bevatten).
CONF_HAKEN = ("switch_extra", "vang_switch", "omada_nodig", "vang_omada")
_conf_gemeld = set()


def _conf():
    """kern.configuratie (ext56) als het er is, aan staat (V5_CONFIG) en alle vier de haken heeft; anders None en leest netwerk
    precies zoals vroeger. Een half geïnstalleerd pakket meldt dat één keer per proces in de log (alleen de stap, nooit een melding)."""
    if not aan("V5_CONFIG", True):
        return None
    naam = __name__.rsplit(".", 1)[0] + ".configuratie"
    try:
        import importlib
        m = importlib.import_module(naam)
    except ModuleNotFoundError as ex:
        if ex.name != naam:                                       # ext56 is er wel, maar iets wat het nodig heeft niet
            log("configuratie", "laden", type(ex).__name__)
        return None
    except Exception as ex:
        log("configuratie", "laden", type(ex).__name__)
        return None
    if all(callable(getattr(m, h, None)) for h in CONF_HAKEN):
        return m
    if "onvolledig" not in _conf_gemeld:
        _conf_gemeld.add("onvolledig")
        log("configuratie", "laden", "onvolledig")
    return None


def _haak(stap, fn, standaard=None):
    try:
        return fn()
    except Exception as ex:
        log("configuratie", stap, type(ex).__name__)
        return standaard


def _switch_extra(conf, sw, t, config):
    if conf is None:
        return {}
    r = _haak("switch_extra", lambda: conf.switch_extra(sw["id"], t, forceer=bool(config)), {})
    return dict(r) if isinstance(r, dict) else {}


def _omada_config(conf, o, stand, devs, t, config):
    """Na de gewone Omada-leesbeurt (al bewaard): de instellingen van de site, met hetzelfde token, als kern.configuratie ze nu wil."""
    if conf is None or not _haak("omada_nodig", lambda: conf.omada_nodig(t, forceer=bool(config)), False):
        return None
    data = _haak("omada_config", o.config)
    if not isinstance(data, dict):
        return None
    _haak("vang_omada", lambda: conf.vang_omada(stand, data, devs, t))
    return {"fouten": len(data.get("fouten") or []), "afwezig": len(data.get("afwezig") or []), "overgeslagen": len(data.get("overgeslagen") or [])}


# ---------------------------------------------------------------- de leesbeurt
def poll(nu_ts=None, forceer=False, config=False):
    """Eén leesbeurt van alle switches en de Omada-controller. Geeft een samenvatting. config (ext56): de extra configuratiepagina's
    en de Omada-instellingen nu lezen, ook als het interval nog niet om is ('Nu ophalen'); een pauze geldt ook dan (alleen forceer
    gaat erdoor)."""
    t = int(nu_ts or nu())
    if not actief():
        return {"overgeslagen": "niets ingesteld (V5_SWITCHES / V5_OMADA_URL)"}
    p = pauze()
    if p and not forceer:
        return {"overgeslagen": f"gepauzeerd tot {time.strftime('%H:%M', time.localtime(p['tot']))}"}
    uit = {"switches": {}, "omada": None, "ts": t}
    for sw in switches():
        if sw.get("fout") or not sw.get("id"):
            uit["switches"][sw.get("naam") or "?"] = {"ok": False, "fout": sw.get("fout")}
            continue
        try:
            uit["switches"][sw["naam"]] = poll_switch(sw, t, config)
        except Exception as ex:                                   # één switch mag de rest nooit tegenhouden
            log("switch", sw["naam"], repr(ex))
            uit["switches"][sw["naam"]] = {"ok": False, "fout": f"{type(ex).__name__}: {ex}"[:200]}
    cfg = omada_cfg()
    if cfg["url"]:
        try:
            uit["omada"] = poll_omada(cfg, t, config) if cfg["ingesteld"] else {"ok": False, "fout": cfg["fout"]}
        except Exception as ex:
            log("omada", repr(ex))
            uit["omada"] = {"ok": False, "fout": f"{type(ex).__name__}: {ex}"[:200]}
    try:
        _opn_vlans(t)
    except Exception as ex:
        log("opnsense-vlans", repr(ex))
    return uit


def _status_apparaat(c, aid, soort, naam, host, t, fout, status):
    """Een apparaat dat niet uit te lezen was: status en fout bijwerken (de laatste goede gegevens blijven staan)."""
    oud = c.execute("SELECT status, online FROM net_apparaat WHERE id=?", (aid,)).fetchone()
    c.execute("INSERT INTO net_apparaat(id, soort, naam, host, ts, status, fout) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
              " ts=excluded.ts, status=excluded.status, fout=excluded.fout, host=excluded.host, naam=excluded.naam",
              (aid, soort, naam, host, t, status, (fout or "")[:300] or None))
    return dict(oud) if oud else None


def poll_switch(sw, t, config=False):
    from . import easysmart
    sid = sw["id"]
    br = breakers().get(sid)
    c0 = werkdb.verbind()
    try:
        wh = _ww_merk(c0, sw["naam"])
    finally:
        c0.close()
    if br and br.get("ww") == wh:
        c = werkdb.verbind()
        try:
            _status_apparaat(c, sid, "switch", sw["naam"], sw["host"], t, f"gestopt na een geweigerde login ({br.get('reden')}): "
                             "pas het wachtwoord aan of kies 'opnieuw proberen'", "gestopt")
        finally:
            c.close()
        return {"ok": False, "gestopt": True, "fout": br.get("reden")}
    if br:                                                        # wachtwoord intussen gewijzigd: breaker vervalt vanzelf
        breaker_wis(sid, "wachtwoord gewijzigd")
    conf = _conf()
    extra = _switch_extra(conf, sw, t, config)                    # ext56: {} zonder ext56 of als ze niet aan de beurt zijn
    s = easysmart.Switch(sw["naam"], sw["host"], sw["poort"], sw["gebruiker"], wachtwoord(sw["naam"]), timeout=EF("V5_SWITCH_TIMEOUT_S", 8.0),
                         max_s=EF("V5_SWITCH_MAX_S", 45.0))
    try:
        try:
            snap = s.lees(extra=extra or None)
        except easysmart.SwitchFout:
            raise
        except Exception as ex:                                   # nooit een stille fout: zelfde boekhouding (status, gebeurtenis)
            raise easysmart.ProtocolFout(f"onverwachte fout: {type(ex).__name__}")
    except easysmart.SwitchFout as ex:
        c = werkdb.verbind()
        try:
            with werkdb.transactie(c):
                oud = _status_apparaat(c, sid, "switch", sw["naam"], sw["host"], t, str(ex)[:300], ex.soort)
                if isinstance(ex, easysmart.AuthFout):
                    b = werkdb.meta_lees(c, "net_breaker", {}) or {}
                    b[sid] = {"ts": t, "reden": str(ex)[:200], "ww": wh}
                    werkdb.meta_zet(c, "net_breaker", b)
                    werkdb.beslis_log(c, "netwerk", sid, "login geweigerd: verdere pogingen gestopt (breaker)", reden=str(ex)[:200])
                    gebeurtenis(c, t, "switch", "login", f"{sw['naam']}: login geweigerd ({ex}) — het verslag probeert niet opnieuw tot het "
                                "wachtwoord verandert of je 'opnieuw proberen' kiest", "midden", sid)
                elif not oud or oud.get("status") == "ok":
                    gebeurtenis(c, t, "switch", "switch_fout", f"{sw['naam']} niet uit te lezen: {ex}", "midden", sid)
        finally:
            c.close()
        return {"ok": False, "fout": str(ex)[:200], "soort": ex.soort}
    r = bewaar_switch(sw, snap, t)
    if conf is not None:                                          # ext56: pas NA de vastgelegde transactie van bewaar_switch
        _haak("vang_switch", lambda: conf.vang_switch(sw, snap, t))
    return r


def bewaar_switch(sw, snap, t):
    sid, naam = sw["id"], sw["naam"]
    drempel = EI("V5_NET_FOUT_DREMPEL", 20)
    poe = snap.get("poe") or None
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            oud = {r["poort"]: dict(r) for r in c.execute("SELECT * FROM net_poort WHERE switch=?", (sid,))}
            app_oud = c.execute("SELECT status, data FROM net_apparaat WHERE id=?", (sid,)).fetchone()
            data_oud = uit_js(app_oud["data"], {}) if app_oud else {}
            kaart = {r["poort"]: dict(r) for r in c.execute("SELECT * FROM poortkaart WHERE switch=?", (sid,))}
            gedaald, n_tellers = 0, 0
            for p in snap["poorten"]:
                o = oud.get(p["nr"])
                k = kaart.get(p["nr"]) or {}
                wie = f" ({k['naam']})" if k.get("naam") else ""
                link = 1 if p["link"] else 0
                link_sinds = o["link_sinds"] if o and o["link"] == link and o.get("link_sinds") else t
                if o is not None and o["link"] != link:
                    gebeurtenis(c, t, "switch", "link_op" if link else "link_weg",
                                f"{naam} poort {p['nr']}{wie}: " + (f"link op ({p['snelheid']})" if link else "geen link meer"),
                                "info" if link or k.get("rol") in ("wissel", "leeg") else "midden", sid, p["nr"])
                elif o is not None and link and o["snelheid"] and o["snelheid"] != p["snelheid"]:
                    gebeurtenis(c, t, "switch", "snelheid", f"{naam} poort {p['nr']}{wie}: snelheid {o['snelheid']} → {p['snelheid']}",
                                "midden" if (p.get("mbit") or 0) < (o.get("mbit") or 0) else "info", sid, p["nr"])
                fd = None
                if o is not None and o.get("rx_fout") is not None and p.get("rx_fout") is not None:
                    actief_ = (o.get("rx_goed") or 0) + (o.get("tx_goed") or 0) > 0
                    n_tellers += 1 if actief_ else 0
                    if p["rx_fout"] < o["rx_fout"] or p["tx_fout"] < o["tx_fout"] or (p.get("rx_goed") or 0) < (o.get("rx_goed") or 0):
                        gedaald += 1 if actief_ else 0
                        fd = (p["rx_fout"] or 0) + (p["tx_fout"] or 0)    # tellers op nul gezet (herstart of 'reset'): alles is nieuw
                    else:
                        fd = (p["rx_fout"] - o["rx_fout"]) + (p["tx_fout"] - o["tx_fout"])
                    if fd >= drempel and (o.get("fout_delta") or 0) < drempel:
                        gebeurtenis(c, t, "switch", "fouten", f"{naam} poort {p['nr']}{wie}: +{fd} foute pakketten sinds de vorige meting",
                                    "midden", sid, p["nr"], data={"delta": fd})
                pp = p.get("poe") or {}
                poe_max = max(o.get("poe_max_w") or 0 if o else 0, pp.get("w") or 0) if pp else (o.get("poe_max_w") if o else None)
                if pp and o is not None and (o.get("poe_w") or 0) >= 1.0 and (pp.get("w") or 0) < 0.5 and pp.get("aan"):
                    gebeurtenis(c, t, "switch", "poe_weg", f"{naam} poort {p['nr']}{wie}: PoE-toestel trekt geen stroom meer "
                                f"(was {o['poe_w']:.1f} W)", "midden", sid, p["nr"], data={"was_w": o["poe_w"]})
                if pp.get("fout") and not (o and o.get("poe_fout")):
                    gebeurtenis(c, t, "switch", "poe_fout", f"{naam} poort {p['nr']}{wie}: PoE {pp.get('status')}", "hoog", sid, p["nr"])
                c.execute("INSERT INTO net_poort(switch, poort, ts, aan, link, snelheid, mbit, half, tx_goed, tx_fout, rx_goed, rx_fout, pvid, poe_aan,"
                          " poe_w, poe_ma, poe_v, poe_klasse, poe_status, poe_fout, link_sinds, fout_delta, poe_max_w)"
                          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(switch, poort) DO UPDATE SET ts=excluded.ts, aan=excluded.aan,"
                          " link=excluded.link, snelheid=excluded.snelheid, mbit=excluded.mbit, half=excluded.half, tx_goed=excluded.tx_goed,"
                          " tx_fout=excluded.tx_fout, rx_goed=excluded.rx_goed, rx_fout=excluded.rx_fout, pvid=excluded.pvid, poe_aan=excluded.poe_aan,"
                          " poe_w=excluded.poe_w, poe_ma=excluded.poe_ma, poe_v=excluded.poe_v, poe_klasse=excluded.poe_klasse,"
                          " poe_status=excluded.poe_status, poe_fout=excluded.poe_fout, link_sinds=excluded.link_sinds, fout_delta=excluded.fout_delta,"
                          " poe_max_w=excluded.poe_max_w",
                          (sid, p["nr"], t, 1 if p.get("aan") else 0, link, p.get("snelheid"), p.get("mbit"), 1 if p.get("half") else 0, p.get("tx_goed"),
                           p.get("tx_fout"), p.get("rx_goed"), p.get("rx_fout"), p.get("pvid"), (1 if pp.get("aan") else 0) if pp else None,
                           pp.get("w") if pp else None, pp.get("ma") if pp else None, pp.get("v") if pp else None, pp.get("klasse") if pp else None,
                           pp.get("status") if pp else None, (1 if pp.get("fout") else 0) if pp else None, link_sinds, fd, poe_max))
                c.execute("INSERT INTO net_meting(ts, switch, poort, link, snelheid, tx_goed, tx_fout, rx_goed, rx_fout, poe_w, poe_status)"
                          " VALUES(?,?,?,?,?,?,?,?,?,?,?)", (t, sid, p["nr"], link, p.get("snelheid"), p.get("tx_goed"), p.get("tx_fout"),
                                                             p.get("rx_goed"), p.get("rx_fout"), pp.get("w") if pp else None,
                                                             pp.get("status") if pp else None))
            if n_tellers >= 2 and gedaald >= max(2, (n_tellers + 1) // 2):    # de meeste poorten met verkeer staan (bijna) op nul
                gebeurtenis(c, t, "switch", "switch_herstart", f"{naam}: de pakkettellers staan op nul — herstart of tellers gewist", "midden", sid)
            budget = (poe or {}).get("budget") or {}
            pct = None
            if budget.get("limiet_w") and budget.get("verbruik_w") is not None:
                pct = round(100.0 * budget["verbruik_w"] / budget["limiet_w"], 1)
                oud_pct = ((data_oud.get("poe") or {}).get("budget") or {}).get("pct")
                if pct >= EF("V5_NET_POE_BUDGET_PCT", 85) and (oud_pct is None or oud_pct < EF("V5_NET_POE_BUDGET_PCT", 85)):
                    gebeurtenis(c, t, "switch", "poe_budget", f"{naam}: PoE-verbruik {budget['verbruik_w']:.1f} W = {pct:.0f} % van "
                                f"{budget['limiet_w']:.0f} W", "midden", sid)
                budget["pct"] = pct
            lus = snap.get("lus") or {}
            if (data_oud.get("lus") or {}).get("aan") is True and lus.get("aan") is False:
                gebeurtenis(c, t, "switch", "lus", f"{naam}: lusbeveiliging (Loop Prevention) staat UIT", "midden", sid)
            info = snap.get("info") or {}
            data = {"info": info, "vlan": snap.get("vlan"), "lus": lus, "poe": poe, "ontbreekt": snap.get("ontbreekt"), "fouten": snap.get("fouten"),
                    "duur_ms": snap.get("duur_ms"), "uitgelogd": snap.get("uitgelogd")}
            c.execute("INSERT INTO net_apparaat(id, soort, naam, host, model, firmware, mac, poorten, poe, online, ts, laatst_ok, status, fout, data)"
                      " VALUES(?,?,?,?,?,?,?,?,?,1,?,?,'ok',NULL,?) ON CONFLICT(id) DO UPDATE SET naam=excluded.naam, host=excluded.host,"
                      " model=excluded.model, firmware=excluded.firmware, mac=excluded.mac, poorten=excluded.poorten, poe=excluded.poe, online=1,"
                      " ts=excluded.ts, laatst_ok=excluded.laatst_ok, status='ok', fout=NULL, data=excluded.data",
                      (sid, "switch", naam, sw["host"], info.get("model"), info.get("firmware"), info.get("mac"), len(snap["poorten"]),
                       1 if poe else 0, t, t, js(data)))
            if app_oud and app_oud["status"] not in ("ok", None):
                gebeurtenis(c, t, "switch", "switch_ok", f"{naam} is weer uit te lezen", "info", sid)
    finally:
        c.close()
    return {"ok": True, "poorten": len(snap["poorten"]), "link": sum(1 for p in snap["poorten"] if p["link"]), "poe": bool(poe),
            "duur_ms": snap.get("duur_ms"), "uitgelogd": snap.get("uitgelogd")}


def poll_omada(cfg, t, config=False):
    from . import omada as om
    pin, bron = omada_pin_voor(cfg)
    stand = _meta("net_omada_stand", {}) or {}
    vorig_ok = stand.get("ok")
    o = om.Omada(cfg["url"], E("V5_OMADA_CLIENT_ID"), E("V5_OMADA_CLIENT_SECRET"), cfg["id"], cfg["site"], pin=pin, ca=cfg["ca"],
                 tofu=cfg["tofu"] and bron != "env", timeout=EF("V5_OMADA_TIMEOUT_S", 10.0), max_s=EF("V5_OMADA_MAX_S", 90.0))
    zelfde = stand.get("host") == cfg["host"]
    o.werkt = dict(stand.get("werkt") or {}) if zelfde else {}
    o.werkt_nee = dict(stand.get("werkt_nee") or {}) if zelfde else {}
    if "ssids" in (stand.get("werkt") or {}):
        # ext56: een stand van ext55 — die las elke WLAN met het pad van WLAN 1, dus de onthouden SSID-lijst klopt niet (WLAN 2 met de
        # SSID's van WLAN 1): eenmalig weg en meteen vers gelezen, niets ervan overnemen (stand['werkt'] heeft daarna geen 'ssids' meer)
        stand["ssids"], stand["ssids_ts"] = [], 0
    o.werkt.pop("ssids", None)                                    # ext56: was het pad van WLAN 1 (de SSID-fout); niet meer gebruikt
    o.werkt_nee.pop("ssids", None)
    fout, soort = None, None
    r = {"ok": False}
    try:
        fp = o.verbind()
        if not pin and not cfg["ca"] and bron != "env":
            omada_pin_zet(fp, "tofu", "eerste contact")
        info = o.info()
        o.aanmelden()
        o.kies_site()
        if stand.get("site") and stand.get("site") != o.site:
            # ext56: een andere site op dezelfde controller (V5_OMADA_SITE gewijzigd): elk onthouden pad bevat de oude siteId, en de
            # SSID's zijn die van de oude site → alles opnieuw zoeken en lezen
            o.werkt, o.werkt_nee = {}, {}
            stand["ssids"], stand["ssids_ts"] = [], 0
        devs = [om.apparaat(d) for d in o.apparaten()]
        for d in devs:
            if d["soort"] == "ap" and d["mac"]:
                try:
                    d["radios"] = om.radios(o.ap_detail(d["mac"]))
                except om.OmadaFout:
                    d["radios"] = []
        clients = [x for x in (om.client(d, t) for d in o.clients()) if x["mac"]]
        sinds = max(stand.get("log_sinds") or 0, t - 6 * 3600)
        logs = []
        for s in ("alerts", "events"):
            try:
                logs += [om.logregel(d, s) for d in (o.logboek(s, sinds) or [])]
            except om.OmadaFout:
                pass
        rogues = None
        try:
            rr = o.rogues()
            rogues = [x for x in (om.rogue(d) for d in rr) if x["bssid"]] if rr is not None else None
        except om.OmadaFout:
            rogues = None
        ssids = stand.get("ssids")
        if not ssids or t - (stand.get("ssids_ts") or 0) > 3600:
            try:
                nieuw = o.ssids()
                # ext56: een WLAN waarvan de SSID-lijst mislukte, houdt zijn vorige regels; de andere WLAN's zijn vers
                weg = set(o.ssid_mislukt or [])
                ssids = nieuw + [x for x in (ssids or []) if x.get("wlan") in weg]
                stand["ssids_ts"] = t
            except om.OmadaFout:
                ssids = ssids or []
                if ssids:
                    stand["ssids_ts"] = t                           # de vorige lijst blijft; over een uur opnieuw, niet elke beurt
        r = bewaar_omada(t, devs, clients, logs, rogues, ssids or [])
        stand.update({"ts": t, "ok": True, "fout": None, "soort": None, "versie": info.get("versie"), "site": o.site, "site_naam": o.site_naam,
                      "omadac_id": o.cid, "werkt": o.werkt, "werkt_nee": o.werkt_nee, "ssids": ssids or [],
                      "log_sinds": max([x["ts"] for x in logs] + [sinds]), "laatst_ok": t, "fp": o.fp, "host": cfg["host"], "oproepen": o.oproepen})
        r["ok"] = True
        # ext56: pas nu (bewaar_omada is vastgelegd, de status staat op ok) de instellingen; nooit een fout naar buiten
        _haak("omada_config", lambda: _omada_config(_conf(), o, stand, devs, t, config))
        stand["oproepen"] = o.oproepen
    except om.PinFout as ex:
        fout, soort = str(ex), "certificaat"
        stand["fp_nieuw"] = ex.vingerafdruk
    except om.OmadaFout as ex:
        fout, soort = str(ex)[:300], ex.soort
    except Exception as ex:                                       # een antwoord dat anders is dan verwacht: geen stille fout
        fout, soort = f"onverwacht antwoord van de controller ({type(ex).__name__})", "protocol"
        log("omada", repr(ex))
    finally:
        o.sluit()
    if fout:
        oud_ok = stand.get("ok", True)
        stand.update({"ts": t, "ok": False, "fout": fout, "soort": soort, "host": cfg["host"], "werkt": o.werkt, "werkt_nee": o.werkt_nee})
        c = werkdb.verbind()
        try:
            if oud_ok:
                gebeurtenis(c, t, "omada", "certificaat" if soort == "certificaat" else "omada_fout", f"Omada-controller: {fout}",
                            "hoog" if soort == "certificaat" else "midden", "omada")
        finally:
            c.close()
        r = {"ok": False, "fout": fout, "soort": soort}
    elif vorig_ok is False:
        c = werkdb.verbind()
        try:
            gebeurtenis(c, t, "omada", "omada_ok", "Omada-controller is weer bereikbaar", "info", "omada")
        finally:
            c.close()
    _meta_zet("net_omada_stand", stand)
    return r


def bewaar_omada(t, devs, clients, logs, rogues, ssids):
    eigen_ssid = {str(s.get("naam") or "").strip().lower() for s in ssids if s.get("naam")}
    eigen_ssid |= {str(x.get("ssid") or "").strip().lower() for x in clients if x.get("ssid")}
    nieuw_n = roams = 0
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            oud_ap = {r["id"]: dict(r) for r in c.execute("SELECT * FROM net_apparaat WHERE soort='ap'")}
            for d in devs:
                if d["soort"] not in ("ap", None) or not d["mac"]:
                    continue
                aid = "ap:" + d["mac"]
                o = oud_ap.get(aid)
                odata = uit_js(o["data"], {}) if o else {}
                if o is not None and o["online"] and not d["online"]:
                    gebeurtenis(c, t, "omada", "ap_weg", f"AP {d['naam']} is offline (status {d['status']})", "hoog", aid, mac=d["mac"])
                elif o is not None and not o["online"] and d["online"]:
                    gebeurtenis(c, t, "omada", "ap_terug", f"AP {d['naam']} is weer online", "info", aid, mac=d["mac"])
                elif o is not None and d["online"] and d["uptime"] is not None and odata.get("uptime") is not None \
                        and d["uptime"] + 120 < odata["uptime"] + max(0, t - (o["ts"] or t)):
                    gebeurtenis(c, t, "omada", "ap_herstart", f"AP {d['naam']} is herstart (uptime {d['uptime'] // 60} min)", "midden", aid,
                                mac=d["mac"])
                c.execute("INSERT INTO net_apparaat(id, soort, naam, host, model, firmware, mac, online, ts, laatst_ok, status, data)"
                          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET naam=excluded.naam, host=excluded.host, model=excluded.model,"
                          " firmware=excluded.firmware, online=excluded.online, ts=excluded.ts, laatst_ok=excluded.laatst_ok, status=excluded.status,"
                          " data=excluded.data",
                          (aid, "ap", d["naam"], d["ip"], d["model"], d["firmware"], d["mac"], 1 if d["online"] else 0, t, t if d["online"] else
                           (o["laatst_ok"] if o else None), "ok" if d["online"] else "offline", js(d)))
            gezien = set()
            oud_cl = {r["mac"]: dict(r) for r in c.execute("SELECT mac, ap_mac, ssid, vlan, actief, eerst, ip, roams FROM net_client")}
            basis = not oud_cl                  # eerste leesbeurt: wat er al is, is de basis — niet "nieuw" (anders bij de installatie een golf)
            for x in clients:
                m = x["mac"]
                gezien.add(m)
                o = oud_cl.get(m)
                if o is None:
                    nieuw_n += 0 if basis else 1
                    c.execute("INSERT INTO net_client_hist(ts, mac, soort, van, naar) VALUES(?,?,?,?,?)",
                              (t, m, "basis" if basis else "nieuw", None, x.get("ssid") or "bedraad"))
                    if x["draadloos"] and not basis:
                        gebeurtenis(c, t, "omada", "client_nieuw", f"nieuw draadloos toestel {x.get('naam') or m} ({x.get('fabrikant') or 'fabrikant onbekend'})"
                                    f" op SSID {x.get('ssid') or '?'}" + (f" (VLAN {x['vlan']})" if x.get("vlan") else "") + f" via {x.get('ap') or 'AP'}",
                                    "info", "ap:" + (x.get("ap_mac") or ""), mac=m, gid=f"omada:nieuw:{m}")
                else:
                    if o["actief"] and o["ap_mac"] and x.get("ap_mac") and o["ap_mac"] != x["ap_mac"]:
                        roams += 1
                        c.execute("INSERT INTO net_client_hist(ts, mac, soort, van, naar) VALUES(?,?,?,?,?)", (t, m, "roam", o["ap_mac"], x["ap_mac"]))
                    for veld in ("ssid", "vlan"):
                        if o[veld] is not None and x.get(veld) is not None and str(o[veld]) != str(x[veld]):
                            c.execute("INSERT INTO net_client_hist(ts, mac, soort, van, naar) VALUES(?,?,?,?,?)", (t, m, veld, str(o[veld]), str(x[veld])))
                    if not o["actief"]:
                        c.execute("INSERT INTO net_client_hist(ts, mac, soort, van, naar) VALUES(?,?,?,?,?)", (t, m, "terug", None, x.get("ssid") or "bedraad"))
                roam_inc = 1 if (o and o["actief"] and o["ap_mac"] and x.get("ap_mac") and o["ap_mac"] != x["ap_mac"]) else 0
                c.execute("INSERT INTO net_client(mac, naam, ip, draadloos, ssid, vlan, ap, ap_mac, radio, kanaal, rssi, signaal, snr, rx_rate, tx_rate,"
                          " verkeer_in, verkeer_uit, sinds, eerst, laatst, actief, gast, geblokkeerd, fabrikant, switch, switch_poort, roams, data)"
                          " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?,?,0,NULL) ON CONFLICT(mac) DO UPDATE SET naam=excluded.naam,"
                          " ip=COALESCE(excluded.ip, ip), draadloos=excluded.draadloos, ssid=excluded.ssid, vlan=excluded.vlan, ap=excluded.ap,"
                          " ap_mac=excluded.ap_mac, radio=excluded.radio, kanaal=excluded.kanaal, rssi=excluded.rssi, signaal=excluded.signaal,"
                          " snr=excluded.snr, rx_rate=excluded.rx_rate, tx_rate=excluded.tx_rate, verkeer_in=excluded.verkeer_in,"
                          " verkeer_uit=excluded.verkeer_uit, sinds=excluded.sinds, laatst=excluded.laatst, actief=1, gast=excluded.gast,"
                          " geblokkeerd=excluded.geblokkeerd, fabrikant=COALESCE(excluded.fabrikant, fabrikant), switch=excluded.switch,"
                          f" switch_poort=excluded.switch_poort, roams=roams+{roam_inc}",
                          (m, x.get("naam"), x.get("ip"), 1 if x["draadloos"] else 0, x.get("ssid"), x.get("vlan"), x.get("ap"), x.get("ap_mac"),
                           x.get("radio"), x.get("kanaal"), x.get("rssi"), x.get("signaal"), x.get("snr"), x.get("rx_rate"), x.get("tx_rate"),
                           x.get("verkeer_in"), x.get("verkeer_uit"), x.get("sinds"), t, t, 1 if x.get("gast") else 0, 1 if x.get("geblokkeerd") else 0,
                           x.get("fabrikant"), x.get("switch"), x.get("switch_poort")))
            for m, o in oud_cl.items():
                if o["actief"] and m not in gezien:
                    c.execute("UPDATE net_client SET actief=0 WHERE mac=?", (m,))
                    c.execute("INSERT INTO net_client_hist(ts, mac, soort, van, naar) VALUES(?,?,?,?,?)", (t, m, "weg", o["ssid"], None))
            for lg in logs:
                gebeurtenis(c, lg["ts"], "omada", "alarm" if ":alerts:" in lg["id"] else "event", lg["tekst"] or lg["soort"], lg["ernst"],
                            "omada", mac=lg.get("mac"), data={"soort": lg["soort"], "opgelost": lg["opgelost"]}, gid=lg["id"])
            if rogues is not None:
                for rg in rogues:
                    kloon = 1 if rg["ssid"] and rg["ssid"].strip().lower() in eigen_ssid else 0
                    oud = c.execute("SELECT kloon, bekend FROM net_rogue WHERE bssid=?", (rg["bssid"],)).fetchone()
                    c.execute("INSERT INTO net_rogue(bssid, ssid, kanaal, rssi, beveiliging, fabrikant, eerst, laatst, gezien_door, kloon)"
                              " VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(bssid) DO UPDATE SET ssid=excluded.ssid, kanaal=excluded.kanaal,"
                              " rssi=excluded.rssi, beveiliging=excluded.beveiliging, fabrikant=COALESCE(excluded.fabrikant, fabrikant),"
                              " laatst=excluded.laatst, gezien_door=excluded.gezien_door, kloon=excluded.kloon",
                              (rg["bssid"], rg["ssid"], rg["kanaal"], rg["rssi"], rg["beveiliging"], rg["fabrikant"], rg.get("eerst") or t,
                               rg.get("laatst") or t, rg["gezien_door"], kloon))
                    if kloon and not (oud and oud["kloon"]) and not (oud and oud["bekend"]):
                        gebeurtenis(c, t, "omada", "rogue_kloon", f"vreemd access point {rg['bssid']} zendt jouw SSID '{rg['ssid']}' uit "
                                    f"(kanaal {rg['kanaal'] or '?'}, {rg['rssi'] if rg['rssi'] is not None else '?'} dBm)", "hoog", "omada", mac=rg["bssid"],
                                    gid=f"omada:kloon:{rg['bssid']}")
    finally:
        c.close()
    return {"aps": sum(1 for d in devs if d["soort"] in ("ap", None)), "clients": len(clients), "nieuw": nieuw_n, "roams": roams,
            "logs": len(logs), "rogues": len(rogues) if rogues is not None else None}


# ---------------------------------------------------------------- OPNsense-VLAN's (voor de vergelijking met de switch)
def _opn_vlans(t, forceer=False):
    oud = _meta("net_opn_vlans", {}) or {}
    if not forceer and t - (oud.get("ts") or 0) < 3600:
        return oud
    nieuw = {"ts": t, "vlans": oud.get("vlans") or [], "fout": None}
    try:
        from v2 import opn as opnmod
        o = opnmod.maak("lezen")
        if o is not None:
            j = o.get("/api/interfaces/vlan_settings/searchItem")
            rows = (j or {}).get("rows") if isinstance(j, dict) else None
            if isinstance(rows, list):
                nieuw["vlans"] = [{"tag": int(r.get("tag")), "vlanif": str(r.get("vlanif") or ""), "if": str(r.get("if") or ""),
                                   "descr": str(r.get("descr") or "")[:60]} for r in rows if str(r.get("tag") or "").isdigit()]
    except Exception as ex:
        nieuw["fout"] = f"{type(ex).__name__}: {ex}"[:200]
    _meta_zet("net_opn_vlans", nieuw)
    return nieuw


def netten():
    """Subnetten van OPNsense met (indien bekend) VLAN-tag, interface-id en rol uit 🧱 VLAN-beleid:
    [{cidr, dev, naam, tag, id, rol}] — uit de gecachete topologie (inzicht.db topo_api), ext22 (vlan_check, vlan_net) en net_opn_vlans."""
    uit, per_dev = [], {}
    vl = (_meta("net_opn_vlans", {}) or {}).get("vlans") or []
    tag_van = {v["vlanif"]: v["tag"] for v in vl if v.get("vlanif")}
    try:
        from v2 import kern as k2
        with k2.verbindingen() as (c, c1):
            topo = k2.mget(c, "topo_api") or {}
            for cidr, dev, descr in topo.get("subnets") or []:
                per_dev[dev] = {"cidr": cidr, "dev": dev, "naam": descr}
            meta = {}
            if c1 is not None:
                try:
                    vc = json.loads((c1.execute("SELECT v FROM meta WHERE k='vlan_check'").fetchone() or ["{}"])[0] or "{}")
                except Exception:
                    vc = {}
                try:
                    meta = {r["id"]: dict(r) for r in c1.execute("SELECT id, naam, rol FROM vlan_net")}
                except Exception:
                    meta = {}
                for n in vc.get("nets") or []:
                    d = per_dev.setdefault(n.get("device") or n.get("id"), {"cidr": n.get("cidr"), "dev": n.get("device"), "naam": n.get("descr")})
                    d["id"] = n.get("id")
                    d["cidr"] = d.get("cidr") or n.get("cidr")
                    m = meta.get(n.get("id")) or {}
                    d["rol"] = m.get("rol") or None
                    d["naam"] = m.get("naam") or d.get("naam")
    except Exception as ex:
        log("netten:", repr(ex))
    for dev, d in per_dev.items():
        tag = tag_van.get(dev)
        if tag is None and dev:
            m = re.search(r"(?:vlan0?\.|_vlan|\.)(\d{1,4})$", str(dev))
            if m and 1 <= int(m.group(1)) <= 4094:
                tag = int(m.group(1))
        d["tag"] = tag
        try:
            d["_net"] = ipaddress.ip_network(d["cidr"], strict=False) if d.get("cidr") else None
        except ValueError:
            d["_net"] = None
        uit.append(d)
    return uit


def net_van(ip, nn=None):
    try:
        a = ipaddress.ip_address(str(ip))
    except ValueError:
        return None
    for n in nn if nn is not None else netten():
        if n.get("_net") is not None and a.version == n["_net"].version and a in n["_net"]:
            return n
    return None


# ---------------------------------------------------------------- poortkaart
def _apparaat_info(sleutel=None, ip=None, mac=None):
    try:
        from v2 import kern as k2
        c1 = k2.v1()
    except Exception:
        return None
    try:
        q, par = None, ()
        if sleutel:
            q, par = "SELECT * FROM apparaat WHERE sleutel=?", (sleutel,)
        elif mac:
            q, par = "SELECT * FROM apparaat WHERE lower(mac)=? OR sleutel=? ORDER BY laatst DESC LIMIT 1", (mac, mac)
        elif ip:
            q, par = "SELECT * FROM apparaat WHERE ip=? ORDER BY laatst DESC LIMIT 1", (ip,)
        if not q:
            return None
        cur = c1.execute(q, par)
        r = cur.fetchone()
        if not r:
            return None
        d = dict(zip([x[0] for x in cur.description], tuple(r)))
        try:
            al = c1.execute("SELECT naam FROM aliassen WHERE waarde=? LIMIT 1", (d.get("ip"),)).fetchone()
            if al and al[0]:
                d["alias"] = al[0]
        except Exception:
            pass
        return d
    except Exception:
        return None
    finally:
        c1.close()


def poortkaart_zet(switch, poort, rol="toestel", toestel=None, naam=None, notitie=None, door="web"):
    sw = next((s for s in switches() if s.get("id") == switch or s.get("naam") == switch), None)
    if not sw or not sw.get("id"):
        raise ValueError("onbekende switch")
    try:
        poort = int(poort)
    except (TypeError, ValueError):
        raise ValueError("poort moet een getal zijn")
    if not 1 <= poort <= 64:
        raise ValueError("poort buiten 1..64")
    if rol not in ROLLEN:
        raise ValueError(f"rol moet een van {', '.join(ROLLEN)} zijn")
    info = _apparaat_info(sleutel=toestel) if toestel else None
    if toestel and not info:
        raise ValueError("onbekend toestel (kies er een uit de toestellenlijst)")
    naam = (naam or (info or {}).get("alias") or (info or {}).get("naam") or "").strip()[:60] or None
    if rol == "toestel" and not (toestel or naam):
        raise ValueError("kies een toestel of geef een naam")
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            c.execute("INSERT INTO poortkaart(switch, poort, rol, toestel, naam, ip, mac, notitie, ts, door) VALUES(?,?,?,?,?,?,?,?,?,?)"
                      " ON CONFLICT(switch, poort) DO UPDATE SET rol=excluded.rol, toestel=excluded.toestel, naam=excluded.naam, ip=excluded.ip,"
                      " mac=excluded.mac, notitie=excluded.notitie, ts=excluded.ts, door=excluded.door",
                      (sw["id"], poort, rol, toestel, naam, (info or {}).get("ip"), ((info or {}).get("mac") or "").lower() or None,
                       (notitie or "")[:200] or None, nu(), door))
            werkdb.beslis_log(c, "poortkaart", f"{sw['id']}:{poort}", f"gekoppeld: {rol} {naam or ''}".strip(), data={"toestel": toestel, "door": door})
    finally:
        c.close()
    return {"switch": sw["id"], "poort": poort, "rol": rol, "toestel": toestel, "naam": naam}


def poortkaart_wis(switch, poort, door="web"):
    c = werkdb.verbind()
    try:
        n = c.execute("DELETE FROM poortkaart WHERE switch=? AND poort=?", (switch, int(poort))).rowcount
        if n:
            werkdb.beslis_log(c, "poortkaart", f"{switch}:{poort}", "koppeling gewist", data={"door": door})
        return n > 0
    finally:
        c.close()


def poortkaart(c=None):
    """{switch: {poort: rij}} met het actuele IP van het gekoppelde toestel (het IP kan veranderen, de sleutel/MAC niet)."""
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        rijen = [dict(r) for r in c.execute("SELECT * FROM poortkaart")]
    finally:
        if eigen:
            c.close()
    uit = {}
    for r in rijen:
        if r.get("toestel"):
            info = _apparaat_info(sleutel=r["toestel"])
            if info:
                r["ip"] = info.get("ip") or r.get("ip")
                r["mac"] = (info.get("mac") or r.get("mac") or "").lower() or None
                r["naam"] = r.get("naam") or info.get("alias") or info.get("naam")
        uit.setdefault(r["switch"], {})[r["poort"]] = r
    return uit


# ---------------------------------------------------------------- lezen voor web, toestelkaart en analist
def plek(ip=None, mac=None, sleutel=None):
    """Waar zit dit toestel: draadloos (AP, SSID, signaal, kanaal) en/of bedraad (switchpoort uit jouw poortkaart)."""
    info = _apparaat_info(sleutel=sleutel, ip=ip, mac=(mac or "").lower() or None) if (sleutel or ip or mac) else None
    mac = ((mac or (info or {}).get("mac") or "")).lower() or None
    sleutel = sleutel or (info or {}).get("sleutel")
    ip = ip or (info or {}).get("ip")
    uit = {"ip": ip, "mac": mac, "draadloos": None, "bedraad": None}
    c = werkdb.verbind()
    try:
        r = None
        if mac:
            r = c.execute("SELECT * FROM net_client WHERE mac=?", (mac,)).fetchone()
        if r is None and ip:
            r = c.execute("SELECT * FROM net_client WHERE ip=? ORDER BY laatst DESC LIMIT 1", (ip,)).fetchone()
        if r is not None:
            r = dict(r)
            uit["draadloos" if r["draadloos"] else "omada_bedraad"] = {
                "actief": bool(r["actief"]), "ap": r["ap"], "ssid": r["ssid"], "vlan": r["vlan"], "rssi": r["rssi"], "signaal": r["signaal"],
                "kanaal": r["kanaal"], "radio": r["radio"], "sinds": r["sinds"], "laatst": r["laatst"], "roams": r["roams"],
                "switch": r["switch"], "switch_poort": r["switch_poort"]}
        q = "SELECT k.*, p.link, p.snelheid, p.link_sinds, p.poe_w, p.ts AS poort_ts FROM poortkaart k LEFT JOIN net_poort p " \
            "ON p.switch=k.switch AND p.poort=k.poort WHERE "
        par, cond = [], []
        if sleutel:
            cond.append("k.toestel=?")
            par.append(sleutel)
        if mac:
            cond.append("k.mac=?")
            par.append(mac)
        if cond:
            k = c.execute(q + " OR ".join(cond) + " LIMIT 1", par).fetchone()
            if k is not None:
                k = dict(k)
                sw = c.execute("SELECT naam FROM net_apparaat WHERE id=?", (k["switch"],)).fetchone()
                uit["bedraad"] = {"switch": k["switch"], "switch_naam": sw["naam"] if sw else k["switch"].split(":", 1)[-1], "poort": k["poort"],
                                  "rol": k["rol"], "link": None if k["link"] is None else bool(k["link"]), "snelheid": k["snelheid"],
                                  "sinds": k["link_sinds"], "poe_w": k["poe_w"], "gemeten": k["poort_ts"], "koppeling": "jouw koppeling"}
    finally:
        c.close()
    return uit


def overzicht(n_clients=400, n_geb=120):
    from . import detect
    cfg = omada_cfg()
    sws = switches()
    kaart = poortkaart()
    br = breakers()
    c = werkdb.verbind()
    try:
        app = {r["id"]: dict(r) for r in c.execute("SELECT * FROM net_apparaat")}
        poorten = {}
        for r in c.execute("SELECT * FROM net_poort ORDER BY switch, poort"):
            poorten.setdefault(r["switch"], []).append(dict(r))
        dag = nu() - 86400
        fout24 = {}
        for r in c.execute("SELECT switch, poort, MIN(rx_fout + tx_fout) AS mn, MAX(rx_fout + tx_fout) AS mx, SUM(1 - link) AS weg, COUNT(*) AS n "
                           "FROM net_meting WHERE ts>=? GROUP BY +switch, +poort", (dag,)):
            fout24[(r["switch"], r["poort"])] = {"fouten": max(0, (r["mx"] or 0) - (r["mn"] or 0)), "weg_n": r["weg"], "n": r["n"]}
        clients = [dict(r) for r in c.execute("SELECT * FROM net_client WHERE actief=1 ORDER BY ap, ssid, naam LIMIT ?", (int(n_clients),))]
        n_cl = c.execute("SELECT COUNT(*) FROM net_client WHERE actief=1").fetchone()[0]
        geb = [dict(r) for r in c.execute("SELECT * FROM net_gebeurtenis ORDER BY ts DESC LIMIT ?", (int(n_geb),))]
        rogues = [dict(r) for r in c.execute("SELECT * FROM net_rogue WHERE laatst>=? ORDER BY kloon DESC, rssi DESC LIMIT 100", (nu() - 7 * 86400,))]
        stand = werkdb.meta_lees(c, "net_omada_stand", {}) or {}
    finally:
        c.close()
    uit_sw = []
    for sw in sws:
        a = app.get(sw.get("id")) or {}
        data = uit_js(a.get("data"), {}) or {}
        pp = []
        for p in poorten.get(sw.get("id"), []):
            k = (kaart.get(sw.get("id")) or {}).get(p["poort"])
            f = fout24.get((sw.get("id"), p["poort"])) or {}
            pp.append(dict(p, kaart=k, fouten_24u=f.get("fouten"), weg_24u=f.get("weg_n")))
        uit_sw.append({"id": sw.get("id"), "naam": sw.get("naam"), "host": sw.get("host"), "config_fout": sw.get("fout"), "status": a.get("status"),
                       "fout": a.get("fout"), "ts": a.get("ts"), "laatst_ok": a.get("laatst_ok"), "model": a.get("model"), "firmware": a.get("firmware"),
                       "mac": a.get("mac"), "poe": bool(a.get("poe")), "poe_budget": ((data.get("poe") or {}).get("budget")), "vlan": data.get("vlan"),
                       "lus": data.get("lus"), "ontbreekt": data.get("ontbreekt"), "breaker": br.get(sw.get("id")), "poorten": pp,
                       "info": data.get("info"), "uitgelogd": data.get("uitgelogd"), "duur_ms": data.get("duur_ms")})
    aps = []
    for a in app.values():
        if a["soort"] != "ap":
            continue
        d = uit_js(a.get("data"), {}) or {}
        aps.append({"id": a["id"], "naam": a["naam"], "mac": a["mac"], "ip": a["host"], "model": a["model"], "firmware": a["firmware"],
                    "online": bool(a["online"]), "ts": a["ts"], "laatst_ok": a["laatst_ok"], "uptime": d.get("uptime"), "cpu": d.get("cpu"),
                    "mem": d.get("mem"), "clients": d.get("clients"), "radios": d.get("radios") or [], "update": d.get("update")})
    pin, bron = omada_pin()
    try:
        dets = detect.open_detecties()
    except Exception as ex:
        dets = []
        log("overzicht detecties:", repr(ex))
    try:
        vv = vlan_vergelijking(uit_sw)
    except Exception as ex:
        vv = {"fout": f"{type(ex).__name__}: {ex}"[:200], "verschillen": []}
    return {"versie": VERSIE, "actief": actief(), "interval_s": interval(), "pauze": pauze(), "kabeltest": aan("V5_SWITCH_KABELTEST", True),
            "switches": uit_sw,
            "omada": {"ingesteld": cfg["ingesteld"], "config_fout": cfg["fout"], "url_host": cfg["host"], "schrijf": cfg["schrijf"],
                      "schrijf_app": cfg["schrijf_app"],
                      "status": ("ok" if stand.get("ok") else (stand.get("soort") or "fout")) if stand.get("ts") else None, "fout": stand.get("fout"),
                      "ts": stand.get("ts"), "laatst_ok": stand.get("laatst_ok"), "versie": stand.get("versie"), "site": stand.get("site_naam"),
                      "pin": pin, "pin_bron": bron, "fp_gezien": stand.get("fp"), "fp_nieuw": stand.get("fp_nieuw") if stand.get("soort") == "certificaat" else None,
                      "werkt": stand.get("werkt") or {}, "ssids": stand.get("ssids") or []},
            "aps": aps, "clients": clients, "clients_n": n_cl, "rogues": rogues, "gebeurtenissen": geb, "detecties": dets,
            "vlan": vv, "rollen": ROLLEN}


def vlan_vergelijking(uit_sw=None, nn=None):
    """Verschillen tussen de VLAN's op de switches en die in OPNsense (+ de PVID van een poort t.o.v. het subnet van het gekoppelde toestel)."""
    nn = nn if nn is not None else netten()
    opn_tags = {n["tag"]: n for n in nn if n.get("tag")}
    uit = {"opnsense": sorted(opn_tags), "verschillen": [], "switches": {}}
    if uit_sw is None:
        uit_sw = overzicht_switches_kort()
    kaart_ip = {}
    for sw in uit_sw:
        v = sw.get("vlan") or {}
        if not v or not v.get("aan"):
            continue
        vids = {x["vid"] for x in v.get("vlans") or []}
        uit["switches"][sw["naam"]] = sorted(vids)
        for vid in sorted(vids - set(opn_tags) - {1}):
            uit["verschillen"].append({"soort": "vlan_niet_in_opnsense", "switch": sw["id"], "vid": vid,
                                       "tekst": f"VLAN {vid} staat op {sw['naam']} maar bestaat niet in OPNsense"})
        for p in sw.get("poorten") or []:
            k = p.get("kaart") or {}
            if k.get("rol") == "uplink":
                ontbreekt = sorted(t for t in opn_tags if t in vids and p["poort"] not in next((x["tagged"] for x in v["vlans"] if x["vid"] == t), []))
                if ontbreekt:
                    uit["verschillen"].append({"soort": "uplink_mist_vlan", "switch": sw["id"], "poort": p["poort"],
                                               "tekst": f"{sw['naam']} poort {p['poort']} (uplink) draagt VLAN {', '.join(map(str, ontbreekt))} niet getagd"})
            ip = k.get("ip")
            if k.get("rol") in ("toestel", "ap") and ip and p.get("pvid"):
                n = net_van(ip, nn)
                if n and n.get("tag") and n["tag"] != p["pvid"]:
                    getagd = p["poort"] in next((x["tagged"] for x in v["vlans"] if x["vid"] == n["tag"]), [])
                    if not getagd:
                        uit["verschillen"].append({"soort": "pvid_past_niet", "switch": sw["id"], "poort": p["poort"], "ip": ip, "vid": n["tag"],
                                                   "pvid": p["pvid"], "tekst": f"{sw['naam']} poort {p['poort']} ({k.get('naam') or ip}): PVID {p['pvid']}, "
                                                   f"maar het toestel heeft een adres uit VLAN {n['tag']} ({n.get('naam') or n.get('cidr')})"})
                kaart_ip[ip] = p["poort"]
    alle = set().union(*[set(x) for x in uit["switches"].values()]) if uit["switches"] else set()
    if uit["switches"]:
        for tag in sorted(set(opn_tags) - alle):
            uit["verschillen"].append({"soort": "vlan_niet_op_switch", "vid": tag, "info": True,
                                       "tekst": f"VLAN {tag} ({opn_tags[tag].get('naam') or ''}) uit OPNsense staat op geen enkele uitgelezen switch"})
    return uit


def overzicht_switches_kort():
    kaart = poortkaart()
    c = werkdb.verbind()
    try:
        app = {r["id"]: dict(r) for r in c.execute("SELECT * FROM net_apparaat WHERE soort='switch'")}
        poorten = {}
        for r in c.execute("SELECT switch, poort, link, pvid FROM net_poort"):
            poorten.setdefault(r["switch"], []).append(dict(r))
    finally:
        c.close()
    uit = []
    for sid, a in app.items():
        d = uit_js(a.get("data"), {}) or {}
        uit.append({"id": sid, "naam": a["naam"], "vlan": d.get("vlan"),
                    "poorten": [dict(p, kaart=(kaart.get(sid) or {}).get(p["poort"])) for p in poorten.get(sid, [])]})
    return uit


def poort_detail(switch, poort, uren=24):
    c = werkdb.verbind()
    try:
        p = c.execute("SELECT * FROM net_poort WHERE switch=? AND poort=?", (switch, int(poort))).fetchone()
        m = [dict(r) for r in c.execute("SELECT ts, link, snelheid, tx_fout, rx_fout, tx_goed, rx_goed, poe_w, poe_status FROM net_meting "
                                        "WHERE switch=? AND poort=? AND ts>=? ORDER BY ts", (switch, int(poort), nu() - int(uren) * 3600))]
        g = [dict(r) for r in c.execute("SELECT * FROM net_gebeurtenis WHERE apparaat=? AND poort=? ORDER BY ts DESC LIMIT 50", (switch, int(poort)))]
        k = c.execute("SELECT * FROM poortkaart WHERE switch=? AND poort=?", (switch, int(poort))).fetchone()
    finally:
        c.close()
    return {"poort": dict(p) if p else None, "metingen": m, "gebeurtenissen": g, "kaart": dict(k) if k else None}


def clients(ssid=None, ap=None, actief_=True, n=1000):
    c = werkdb.verbind()
    try:
        q, par = "SELECT * FROM net_client WHERE 1=1", []
        if actief_:
            q += " AND actief=1"
        if ssid:
            q += " AND ssid=?"
            par.append(ssid)
        if ap:
            q += " AND (ap=? OR ap_mac=?)"
            par += [ap, ap]
        q += " ORDER BY laatst DESC LIMIT ?"
        par.append(int(n))
        return [dict(r) for r in c.execute(q, par)]
    finally:
        c.close()


def rogue_bekend(bssid, bekend=True, door="web"):
    from .omada import norm_mac
    b = norm_mac(bssid)
    if not b:
        raise ValueError("ongeldige BSSID")
    c = werkdb.verbind()
    try:
        n = c.execute("UPDATE net_rogue SET bekend=? WHERE bssid=?", (1 if bekend else 0, b)).rowcount
        if not n:
            raise ValueError("onbekende BSSID")
        werkdb.beslis_log(c, "netwerk", b, "rogue AP gemarkeerd als " + ("bekend (buren)" if bekend else "onbekend"), data={"door": door})
    finally:
        c.close()
    return True


def omada_blokkeer(mac, blokkeren=True, bevestiging=None, door="web", ip=None, ua=None):
    """Client blokkeren/deblokkeren in Omada — alleen met V5_OMADA_SCHRIJF=1 en een expliciete bevestiging; altijd in het beslislog."""
    from . import omada as om
    if not aan("V5_NETWERK", True):                       # ext47: de hoofdschakelaar geldt ook voor schrijven naar Omada
        raise ValueError("switch/AP staat uit (V5_NETWERK=0 in /etc/aiverslag.env)")
    cfg = omada_cfg()
    if not cfg["schrijf"]:
        raise ValueError("schrijven naar Omada staat uit (V5_OMADA_SCHRIJF=1 in /etc/aiverslag.env)")
    if not cfg["ingesteld"]:
        raise ValueError("Omada is niet ingesteld")
    m = om.norm_mac(mac)
    if not m:
        raise ValueError("ongeldig MAC-adres")
    woord = "BLOKKEER" if blokkeren else "DEBLOKKEER"
    if str(bevestiging or "").strip().upper() != f"{woord} {m.upper()}":
        raise ValueError(f"bevestig met de tekst: {woord} {m.upper()}")
    pin, _ = omada_pin_voor(cfg)
    # bij voorkeur een APARTE Open API-app met schrijfrecht (V5_OMADA_SCHRIJF_CLIENT_ID/_SECRET), alleen voor deze actie: dan blijft
    # het token van elke leesbeurt een alleen-lezen-token
    ci, se = (E("V5_OMADA_SCHRIJF_CLIENT_ID"), E("V5_OMADA_SCHRIJF_CLIENT_SECRET")) if cfg["schrijf_app"] else \
        (E("V5_OMADA_CLIENT_ID"), E("V5_OMADA_CLIENT_SECRET"))
    o = om.Omada(cfg["url"], ci, se, cfg["id"], cfg["site"], pin=pin, ca=cfg["ca"], tofu=False, timeout=EF("V5_OMADA_TIMEOUT_S", 10.0), max_s=60)
    c = werkdb.verbind()
    try:
        try:
            o.verbind()
            o.aanmelden()
            o.blokkeer(m, blokkeren)
            ok, res = True, f"{m} {'geblokkeerd' if blokkeren else 'gedeblokkeerd'} in Omada"
        except om.OmadaFout as ex:
            ok, res = False, str(ex)[:300]
        finally:
            o.sluit()
        werkdb.beslis_log(c, "omada", m, ("blokkeren" if blokkeren else "deblokkeren") + (" gelukt" if ok else " mislukt"), ip=ip, ua=ua,
                          reden=res, data={"door": door, "app": "schrijf-app" if cfg["schrijf_app"] else "lees-app"})
        if ok:
            c.execute("UPDATE net_client SET geblokkeerd=? WHERE mac=?", (1 if blokkeren else 0, m))
    finally:
        c.close()
    if not ok:
        raise ValueError(res)
    return {"ok": True, "tekst": res}


def voor_analist(waarde):
    """Feiten voor het gereedschap 'netwerk' van de AI-analist: plek van een toestel (IP of MAC) of de toestand van het netwerk."""
    feiten = []
    w = str(waarde or "").strip()
    if w and w != "status":
        from .omada import norm_mac
        m = norm_mac(w) if re.fullmatch(r"(?i)[0-9a-f]{2}([:-][0-9a-f]{2}){5}", w) else None
        p = plek(ip=None if m else w, mac=m)
        dl, bd = p.get("draadloos"), p.get("bedraad")
        if dl:
            feiten.append({"tekst": f"{w}: draadloos via AP {dl['ap'] or '?'}, SSID {dl['ssid'] or '?'}" + (f", VLAN {dl['vlan']}" if dl.get("vlan") else "")
                           + (f", {dl['rssi']} dBm" if dl.get("rssi") is not None else "") + (f", kanaal {dl['kanaal']}" if dl.get("kanaal") else "")
                           + ("" if dl["actief"] else " (nu niet verbonden)"), "ts": dl.get("laatst")})
        if bd:
            feiten.append({"tekst": f"{w}: bedraad op {bd['switch_naam']} poort {bd['poort']} (jouw poortkaart): "
                                    + ("link " + (bd.get("snelheid") or "") if bd.get("link") else "GEEN link") +
                                    (f" sinds {time.strftime('%d/%m %H:%M', time.localtime(bd['sinds']))}" if bd.get("sinds") else ""), "ts": bd.get("gemeten")})
        if not feiten:
            feiten.append({"tekst": f"{w}: niet gezien door de Omada-controller en niet in de poortkaart"})
        return {"samenvatting": "; ".join(f["tekst"] for f in feiten)[:400], "feiten": feiten, "data": p}
    o = overzicht(n_clients=0, n_geb=20)
    for sw in o["switches"]:
        weg = [p["poort"] for p in sw["poorten"] if (p.get("kaart") or {}).get("rol") in ("toestel", "ap", "uplink") and not p["link"]]
        feiten.append({"tekst": f"switch {sw['naam']}: {sw['status'] or 'nog niet gelezen'}; {sum(1 for p in sw['poorten'] if p['link'])} poorten met link"
                                + (f"; gekoppelde poorten zonder link: {', '.join(map(str, weg))}" if weg else ""), "ts": sw.get("ts")})
    for a in o["aps"]:
        feiten.append({"tekst": f"AP {a['naam']}: {'online' if a['online'] else 'OFFLINE'}, {a.get('clients') or 0} clients", "ts": a.get("ts")})
    for g in o["gebeurtenissen"][:8]:
        feiten.append({"tekst": f"{g['soort']}: {g['tekst']}", "ts": g["ts"]})
    return {"samenvatting": f"{len(o['switches'])} switch(es), {len(o['aps'])} AP('s), {o['clients_n']} clients", "feiten": feiten[:15]}


# ---------------------------------------------------------------- werker
def _taak(taak, ctx):
    from . import detect
    a = taak.get("args") or {}
    if ctx is not None:
        ctx.voortgang("switches en controller lezen", 10)
    r = poll(forceer=bool(a.get("forceer")), config=bool(a.get("config")))     # config: ext56 'Nu ophalen' (sleutel netwerk:config)
    if ctx is not None:
        ctx.voortgang("detecties", 80)
    try:
        r["detecties"] = detect.na_poll()
    except Exception as ex:
        r["detecties"] = {"fout": f"{type(ex).__name__}: {ex}"[:200]}
    return r


def kabeltest_mag():
    """De kabeltest is de enige handeling op de switch die meer doet dan lezen (de link valt even weg): uit te zetten met
    V5_SWITCH_KABELTEST=0, en nooit tijdens een pauze."""
    if not aan("V5_NETWERK", True):                       # ext47: de hoofdschakelaar geldt ook voor de kabeltest
        raise ValueError("switch/AP staat uit (V5_NETWERK=0 in /etc/aiverslag.env)")
    if not aan("V5_SWITCH_KABELTEST", True):
        raise ValueError("de kabeltest staat uit (V5_SWITCH_KABELTEST=0 in /etc/aiverslag.env)")
    if pauze():
        raise ValueError("het netwerklezen is gepauzeerd: geen kabeltest tijdens een pauze")


def _kabeltest(taak, ctx):
    from . import easysmart
    a = taak.get("args") or {}
    kabeltest_mag()
    sw = next((s for s in switches() if s.get("id") == a.get("switch")), None)
    if not sw or sw.get("fout"):
        raise ValueError("onbekende of foutief ingestelde switch")
    if breakers().get(sw["id"]):
        raise ValueError("deze switch staat op 'gestopt' na een geweigerde login")
    s = easysmart.Switch(sw["naam"], sw["host"], sw["poort"], sw["gebruiker"], wachtwoord(sw["naam"]), timeout=EF("V5_SWITCH_TIMEOUT_S", 8.0),
                         max_s=EF("V5_SWITCH_MAX_S", 45.0))
    r = s.kabeltest(int(a.get("poort")))
    c = werkdb.verbind()
    try:
        gebeurtenis(c, nu(), "switch", "kabeltest", f"{sw['naam']} poort {a.get('poort')}: kabeltest uitgevoerd", "info", sw["id"], int(a.get("poort")),
                    data=r, gid=f"kabeltest:{sw['id']}:{a.get('poort')}:{nu()}")
    finally:
        c.close()
    return r


def kabeltest_start(switch, poort, door="web"):
    from .. import wachtrij
    kabeltest_mag()
    sw = next((s for s in switches() if s.get("id") == switch), None)
    if not sw or sw.get("fout"):
        raise ValueError("onbekende switch")
    p = int(poort)
    if not 1 <= p <= 64:
        raise ValueError("ongeldige poort")
    r = wachtrij.voeg_toe("netwerk_kabeltest", {"switch": switch, "poort": p}, prio=4, sleutel=f"kabeltest:{switch}:{p}", bron=door, max_s=60, max_pogingen=1)
    c = werkdb.verbind()
    try:
        werkdb.beslis_log(c, "netwerk", f"{switch}:{p}", "kabeltest gevraagd", data={"door": door, "taak": r["id"]})
    finally:
        c.close()
    r["werker"] = wachtrij.start()
    return r


def nu_lezen(door="web"):
    from .. import wachtrij
    r = wachtrij.voeg_toe("netwerk", {"forceer": True}, prio=5, sleutel="netwerk:nu", bron=door, max_s=180, max_pogingen=1)
    r["werker"] = wachtrij.start()
    return r


def config_lezen(door="web"):
    """ext56 'Nu ophalen': één leesbeurt die ook de extra switchpagina's en de Omada-instellingen leest. Eigen sleutel (netwerk:config,
    zodat 'Nu lezen' van Netwerk / AP ze niet opslokt of omgekeerd) en GEEN forceer: een pauze geldt (dan wordt er niets gepland).
    Geeft {netwerk: 'gepland'|'gepauzeerd'|'niet ingesteld', id?, nieuw?, werker?, tot?}."""
    if not actief():
        return {"netwerk": "niet ingesteld"}
    p = pauze()
    if p:
        return {"netwerk": "gepauzeerd", "tot": p.get("tot")}
    from .. import wachtrij
    r = wachtrij.voeg_toe("netwerk", {"config": True}, prio=5, sleutel="netwerk:config", bron=door, max_s=180, max_pogingen=1)
    r["werker"] = wachtrij.start()
    r["netwerk"] = "gepland"
    return r


def werk_handlers():
    return {"netwerk": _taak, "netwerk_kabeltest": _kabeltest}


def werk_plan(nu_ts):
    if not actief():
        return []
    from .. import wachtrij
    blok = int(nu_ts // interval())
    r = wachtrij.voeg_toe("netwerk", {}, sleutel=f"netwerk:{blok}", prio=6, bron="timer", max_s=180, eenmalig=True, max_pogingen=1)
    return ["netwerk"] if r["nieuw"] else []


def opruimen(nu_ts):
    c = werkdb.verbind()
    try:
        weg = c.execute("DELETE FROM net_client WHERE actief=0 AND laatst < ?", (nu_ts - 180 * 86400,)).rowcount
        rg = c.execute("DELETE FROM net_rogue WHERE laatst < ? AND bekend=0", (nu_ts - 60 * 86400,)).rowcount
        return {"clients": weg, "rogues": rg}
    finally:
        c.close()
