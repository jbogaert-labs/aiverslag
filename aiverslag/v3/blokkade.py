# v3/blokkade.py — 🚫 geblokkeerde eigen toestellen.
#  WIE    pf-tabellen (BlocklistMaltrail, AI_Quarantaine, crowdsec_blacklists, sshlockout, virusprot, eigen blokkeerlijsten),
#         CrowdSec-beslissingen, de quarantaine van het verslag, een blokkeerregel voor het toestel zelf; gedeeltelijk: firewallregels,
#         Zenarmor, DNS-blocklist.
#  WAAROM de Maltrail-melding (bestemming, trail, tijd), het CrowdSec-scenario, de actie van het AI-verslag en het item erachter,
#         en de firewallregel die de lijst gebruikt (live via de API of uit de dagelijkse config-kopie).
#  TERECHT? het bewijs over het toestel zelf (abuse.ch, Zenarmor, DNS, gedrag, P2P, Maltrail-malware, incidenten …) — de blokkade
#         zelf telt nooit mee (cirkelredenering).
#  OPLOSSEN per mechanisme de juiste ingreep met de exacte API-oproep en een knop; alles komt in blokkade_log.
#
#  OPNsense-API (rechten van de API-gebruiker):
#   - pf-tabellen lezen / een IP eruit halen   alias_util/aliases, alias_util/list/<t> (POST, zoekt op de server),
#                                              alias_util/find_references, alias_util/delete/<t>      'Diagnostics: PF Table IP addresses'
#   - CrowdSec-beslissing opheffen             crowdsec/decisions/del/<id>  (of LAPI DELETE /v1/decisions?ip=)   'CrowdSec'
#   - uitzondering in Maltrail                 maltrail/general/get + set (whitelist) + maltrail/service/reconfigure 'Services: Maltrail'
#   - regels lezen / (opt-in) aanpassen        firewall/filter/search_rule, toggle_rule, add_rule, apply           'Firewall: Rules [new]'
#  Schrijven gebruikt OPN_KEY_RW/OPN_SECRET_RW als die bestaan, anders OPN_KEY/OPN_SECRET. Knoppen: V3_ACTIES=1 (standaard);
#  regels maken of uitschakelen alleen met V3_REGELS=1. Nooit voor externe adressen; bij sterk bewijs tegen het toestel weigert de
#  knop tenzij je het expliciet bevestigt.
#
#  "Vrijhouden": Maltrail zet een toestel tot middernacht om de 5 minuten terug op BlocklistMaltrail (de lijst komt uit het log van
#  vandaag). Voor een toestel dat je vrijgaf, haalt Inzicht het er elke minuut weer uit (achtergrondlus in de webdienst), zolang het
#  advies 'vrijgeven' blijft — tot je de oorzaak wegneemt (regel enkel op WAN, of het toestel uitzonderen in Maltrail).
import os, re, sys, json, time, hashlib, threading
from collections import defaultdict

import requests

from v2 import kern, opn as opnmod, cfgxml
from . import bewijs, bronnen

# kandidaat-blokkeerlijsten op naam (alleen als de regels onbekend zijn); nooit namen die op toelaten wijzen
TABEL_RE = re.compile(r"(?i)(blocklist|blacklist|block|^ban|_ban|ban_|banned|quarant|lockout|virusprot|crowdsec|maltrail|_drop|drop_|deny|threat|"
                      r"abuse|spamhaus|firehol|reject|isolat)")
GEEN_BLOK_RE = re.compile(r"(?i)(unblock|allow|white|pass|trust|exempt|exclu|bypass|vrij|toegestaan|safe|dropbox)")
GEEN_TABEL = re.compile(r"(?i)^(__|bogons|bogonsv6$|virusprot6$|sshlockout6$|crowdsec6_)")
NAAM_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
# +src: zonder de plus kiest SQLite voor het groeperen de index op src en leest het de hele firewall-log in plaats van één dag
SQL_BRONNEN = "SELECT src FROM fw_log WHERE actie='block' AND uur>=? GROUP BY +src HAVING SUM(n)>=?"
DOMEIN_RE = re.compile(r"(?=.{4,200}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}")
MECH = {"crowdsec": ("CrowdSec-ban", "🛡️"), "maltrail": ("Maltrail-blocklist", "🧿"), "quarantaine": ("Quarantaine", "🚧"),
        "sshlockout": ("Lockout na mislukte aanmeldingen", "🔐"), "virusprot": ("Overbelastingsbescherming", "🦠"),
        "alias": ("Blokkeerlijst", "🧱"), "regel_toestel": ("Blokkeerregel voor dit toestel", "🧱"), "regel": ("Firewallregel", "🧱"),
        "zenarmor": ("Zenarmor-beleid", "🧠"), "dnsbl": ("DNS-blocklist", "🧭")}
# tabellen met een regel van OPNsense of een plugin zelf (staan niet als gewone regel in de configuratie)
INGEBOUWD = {"crowdsec": "alles", "virusprot": "alles", "sshlockout": "deel"}
ACTIES = ("alles_vrij", "tabel_vrij", "crowdsec_vrij", "maltrail_toestel", "maltrail_toestel_weg", "maltrail_uitzondering",
          "regel_uit", "regel_uitzondering", "ai_uitzondering", "ai_uitzondering_weg")
RECHT = {"tabel_vrij": "Diagnostics: PF Table IP addresses", "crowdsec_vrij": "CrowdSec", "maltrail_toestel": "Services: Maltrail",
         "maltrail_toestel_weg": "Services: Maltrail", "maltrail_uitzondering": "Services: Maltrail", "regel_uit": "Firewall: Rules [new]",
         "regel_uitzondering": "Firewall: Rules [new]"}


def tabel_soort(naam):
    n = (naam or "").lower()
    if n.startswith("crowdsec"):
        return "crowdsec"
    if "maltrail" in n:
        return "maltrail"
    if "quarant" in n:
        return "quarantaine"
    if n in ("sshlockout", "sshlockout6"):
        return "sshlockout"
    if n.startswith("virusprot"):
        return "virusprot"
    return "alias"


def _waar(x):
    return str(x if x is not None else "").strip().lower() in ("1", "yes", "on", "true")


def lijstwaarde(x):
    """Waarde van een CSV-lijstveld uit een OPNsense-GET: {"a": {"value": "a", "selected": 1}, …}, een lijst of 'a,b'."""
    if isinstance(x, dict):
        return [str(k).strip() for k, v in x.items() if str(k).strip() and (not isinstance(v, dict) or v.get("selected", 1))]
    if isinstance(x, list):
        return [str(v.get("value") if isinstance(v, dict) else v).strip() for v in x if str(v.get("value") if isinstance(v, dict) else v).strip()]
    return [s.strip() for s in str(x or "").split(",") if s.strip()]


# ---------------------------------------------------------------- firewallregels (live via de API, anders uit de config-kopie)
_CFG = {"pad": None, "mt": 0, "cfg": None, "regels": []}


def _adr(el):
    if el is None:
        return "any", False
    niet = el.find("not") is not None
    if el.find("any") is not None:
        return "any", niet
    return (el.findtext("address") or el.findtext("network") or "any").strip(), niet


def _proto(protocol, ipversie):
    """protocol ('' = alle) en alleen6 (de regel raakt geen IPv4)."""
    p, v = str(protocol or "").strip(), str(ipversie or "").strip().lower()
    return {"protocol": "" if p.lower() in ("any", "*") else p, "alleen6": v in ("inet6", "ipv6")}


def _alles(r):
    """Houdt deze regel al het IPv4-verkeer naar eender waar tegen? Een regel voor één bestemming, poort of protocol (bv. ICMP) niet."""
    return r["doel"] in ("any", "") and not r["doel_niet"] and not r.get("poort") and not r.get("protocol") and not r.get("alleen6")


def _regels_uit_xml(pad):
    import xml.etree.ElementTree as ET
    root = ET.parse(pad).getroot()
    out = []
    for el in root.iterfind("filter/rule"):
        act = (el.findtext("type") or "pass").strip().lower()
        if act not in ("block", "reject") or cfgxml._uit(el):
            continue
        b, bn = _adr(el.find("source"))
        d, dn = _adr(el.find("destination"))
        intf = [x for x in (el.findtext("interface") or "").split(",") if x.strip()]
        dst = el.find("destination")
        out.append({"uuid": el.get("uuid") or "", "mvc": False, "auto": False, "intf": intf, "intf_niet": False,
                    "floating": _waar(el.findtext("floating")), "richting": (el.findtext("direction") or "in").strip() or "in",
                    "bron": b, "bron_niet": bn, "doel": d, "doel_niet": dn, "poort": ((dst.findtext("port") if dst is not None else "") or "").strip(),
                    "naam": (el.findtext("descr") or "").strip(), "actie": act, **_proto(el.findtext("protocol"), el.findtext("ipprotocol"))})
    for el in root.iterfind("OPNsense/Firewall/Filter/rules/rule"):
        act = (el.findtext("action") or "pass").strip().lower()
        if act not in ("block", "reject") or (el.findtext("enabled") or "1").strip() == "0":
            continue
        intf = [x for x in (el.findtext("interface") or "").split(",") if x.strip()]
        out.append({"uuid": el.get("uuid") or "", "mvc": True, "auto": False, "intf": intf, "intf_niet": _waar(el.findtext("interfacenot")),
                    "floating": len(intf) != 1, "richting": (el.findtext("direction") or "in").strip() or "in",
                    "bron": (el.findtext("source_net") or "any").strip(), "bron_niet": _waar(el.findtext("source_not")),
                    "doel": (el.findtext("destination_net") or "any").strip(), "doel_niet": _waar(el.findtext("destination_not")),
                    "poort": (el.findtext("destination_port") or "").strip(), "naam": (el.findtext("description") or "").strip(), "actie": act,
                    **_proto(el.findtext("protocol"), el.findtext("ipprotocol"))})
    return out


def _cfg_kopie():
    """(cfg, blokkeerregels) uit de nieuwste config-kopie van ext24; gecachet op de wijzigingstijd."""
    pad = cfgxml.laatste()
    if not pad:
        return None, []
    try:
        mt = os.path.getmtime(pad)
    except OSError:
        return None, []
    if _CFG["pad"] != pad or _CFG["mt"] != mt:
        try:
            cfg, rs = cfgxml.lees(pad), _regels_uit_xml(pad)
        except Exception:
            cfg, rs = None, []
        _CFG.update(pad=pad, mt=mt, cfg=cfg, regels=rs)
    return _CFG["cfg"], _CFG["regels"]


def _norm_live(r):
    intf = [x for x in str(r.get("interface") or "").split(",") if x.strip()]
    schoon = lambda x: str(x or "any").strip().strip("<>{}") or "any"
    return {"uuid": str(r.get("uuid") or ""), "mvc": not r.get("legacy"), "auto": bool(r.get("is_automatic")), "intf": intf,
            "intf_niet": _waar(r.get("interfacenot")), "floating": _waar(r.get("floating")) or len(intf) != 1,
            "richting": str(r.get("direction") or "in"), "bron": schoon(r.get("source_net")), "bron_niet": _waar(r.get("source_not")),
            "doel": schoon(r.get("destination_net")), "doel_niet": _waar(r.get("destination_not")),
            "poort": str(r.get("destination_port") or ""), "naam": str(r.get("description") or "")[:120],
            "actie": str(r.get("action") or "pass").lower(), "aan": str(r.get("enabled") if r.get("enabled") is not None else "1") != "0",
            **_proto(r.get("protocol"), r.get("ipprotocol"))}


def regels(c, client=None, max_oud=3600):
    """(blokkeerregels, bron) — live via firewall/filter/search_rule (ook regels van plugins en de oude regels), anders uit de
    config-kopie. Eén keer per uur opgevraagd; zonder client de laatst bekende lijst."""
    cache = kern.mget(c, "blok_regels") or {}
    vers = cache.get("ts", 0) > kern.nu() - max_oud and (cache.get("bron") == "api" or client is None)
    if isinstance(cache.get("regels"), list) and (vers or (client is None and cache.get("ts", 0) > kern.nu() - 86400)):
        return cache["regels"], cache.get("bron")
    rs, bron, fout = None, None, None
    if client is not None and kern.aan("V3_REGELS_LEZEN", True):
        try:
            j = client.post("/api/firewall/filter/search_rule", {"current": 1, "rowCount": -1, "searchPhrase": ""}, timeout=60)
            rows = j.get("rows") if isinstance(j, dict) else None
            if isinstance(rows, list):
                rs = [x for x in (_norm_live(r) for r in rows if isinstance(r, dict)) if x["actie"] in ("block", "reject") and x["aan"]]
                bron = "api"
        except Exception as ex:
            fout = bronnen._fout_tekst(ex)
    if rs is None:
        cfg, rx = _cfg_kopie()
        if cfg is not None:
            rs, bron = rx, "config"
    if rs is None:
        rs = []
    kern.mset(c, "blok_regels", {"ts": kern.nu(), "bron": bron, "regels": rs[:600], "fout": fout})
    return rs, bron


def _intf_naam(iid, cfg):
    if cfg and iid in (cfg.get("interfaces") or {}):
        return cfg["interfaces"][iid].get("descr") or iid.upper()
    return iid.upper() if iid else "?"


def regel_tekst(r, cfg=None):
    waar = ", ".join(_intf_naam(i, cfg) for i in r["intf"]) or "alle interfaces"
    if r.get("intf_niet"):
        waar = "alle interfaces behalve " + waar
    s = (f"'{r['naam'] or '(zonder omschrijving)'}': {r['actie']} {(r.get('protocol') or '') + ' ' if r.get('protocol') else ''}van {'niet ' if r['bron_niet'] else ''}{r['bron']} naar "
         f"{'niet ' if r['doel_niet'] else ''}{r['doel']}{(':' + r['poort']) if r['poort'] else ''} op {waar}")
    if r["floating"]:
        s += " (zwevende regel)"
    if r.get("auto"):
        s += " (automatisch, van een plugin)"
    return s


def _omvattend(naam, cfg):
    """De naam + elke alias die hem (genest) bevat."""
    namen = {naam}
    if cfg:
        veranderd = True
        while veranderd:
            veranderd = False
            for n, a in (cfg.get("aliassen") or {}).items():
                if n in namen:
                    continue
                if set(re.split(r"[\s,]+", a.get("content") or "")) & namen:
                    namen.add(n)
                    veranderd = True
    return namen


def _wan(cfg):
    return set(cfg["wan_ids"]) if cfg and cfg.get("wan_ids") else {"wan"}


def effect(tabel, rs, rbron, cfg):
    """Wat betekent 'staat in deze tabel' voor een eigen toestel? ('alles'|'deel'|'geen'|'onbekend', [regels])."""
    soort = tabel_soort(tabel)
    namen = _omvattend(tabel, cfg)
    als_bron = [r for r in rs if r["bron"] in namen and not r["bron_niet"]]
    als_doel = [r for r in rs if r["doel"] in namen and not r["doel_niet"]]
    if soort in INGEBOUWD and not als_bron:
        return INGEBOUWD[soort], als_doel
    if not rbron:
        return "onbekend", []
    wan = _wan(cfg)
    intern = [r for r in als_bron if not r["intf"] or r.get("intf_niet") or any(i not in wan for i in r["intf"])]
    # alles = naar eender waar (geen bestemming of poort); anders houdt de regel maar een deel van het verkeer tegen (bv. IoT → LAN)
    volledig = [r for r in intern if _alles(r)]
    if volledig:
        return "alles", volledig + [r for r in als_bron if r not in volledig]
    if intern:
        return "deel", intern
    if als_doel:
        return "deel", als_bron + als_doel
    return "geen", als_bron


def tabellen(c, client):
    """Namen van pf-tabellen die op een blokkeerlijst lijken of als bron in een blokkeerregel staan (1 keer per uur opgevraagd)."""
    cache = kern.mget(c, "pf_tabellen") or {}
    if client is None or (cache.get("ts", 0) > kern.nu() - 3600 and cache.get("namen") is not None):
        return cache.get("namen") or []
    alle = client.get("/api/firewall/alias_util/aliases", timeout=30)
    alle = [str(x) for x in alle] if isinstance(alle, list) else []
    rs, rb = regels(c, client)
    in_regel = {r["bron"] for r in rs if not r["bron_niet"]}
    ingebouwd = lambda n: tabel_soort(n) != "alias"          # crowdsec_*, BlocklistMaltrail, *Quarant*, sshlockout, virusprot
    namen = sorted({n for n in alle if NAAM_RE.match(n) and not GEEN_TABEL.match(n) and
                    (ingebouwd(n) or n in in_regel or (not rb and TABEL_RE.search(n) and not GEEN_BLOK_RE.search(n)))})
    kern.mset(c, "pf_tabellen", {"ts": kern.nu(), "namen": namen, "alle": len(alle)})
    return namen


def _voorvoegsels(topo):
    """'192.168.' / '10.' … — zoekterm voor alias_util/list (de server filtert, zodat een grote CrowdSec-tabel niet heen en weer moet)."""
    out = set()
    for net, _, _ in (topo.nets if topo is not None else []):
        if net.version == 4 and net.is_private:
            a = str(net.network_address).split(".")
            out.add(".".join(a[:2]) + "." if a[0] in ("192", "172") else a[0] + ".")
    return sorted(out) or ["192.168.", "10.", "172."]


def geldig_ip(ip):
    """Alleen een canoniek IPv4-adres ('192.168.1.5'), zonder zone-achtervoegsel, spaties of andere tekens."""
    a = kern.ip_obj(ip) if isinstance(ip, str) else None
    return a is not None and a.version == 4 and str(a) == ip


def _intern(ip, topo):
    if not geldig_ip(ip) or not kern.privaat(ip):
        return False
    if topo is None or not getattr(topo, "nets", None):
        return True
    n = topo.net(ip)
    if n is None:
        return False
    cfg, _ = _cfg_kopie()
    return n[1] not in (_wan(cfg) if cfg else {"wan"})          # het subnet van de WAN-poort (modem, CGNAT) is geen eigen netwerk


def pf_controle(c, c1, client, topo=None):
    """Welke eigen toestellen staan nu in een blokkeertabel? Ververst pf_tabel; status in bron:pftabel."""
    if client is None:
        return bronnen.status(c, "pftabel", False, fout="geen OPN_URL/OPN_KEY")
    t0 = kern.nu()
    try:
        namen = tabellen(c, client)
    except Exception as ex:
        tip = "Geef de API-gebruiker het recht 'Diagnostics: PF Table IP addresses'." if "403" in str(ex) or "401" in str(ex) else ""
        return bronnen.status(c, "pftabel", False, fout=bronnen._fout_tekst(ex), tip=tip)
    gevonden, fouten, gecontroleerd = {}, [], []
    onbereikbaar = False
    for t in namen:
        if onbereikbaar:
            break
        ok = True
        for vv in _voorvoegsels(topo):
            try:
                # POST: OPNsense leest searchPhrase/rowCount alleen uit de body (GET-parameters worden genegeerd); -1 = alle treffers
                j = client.post(f"/api/firewall/alias_util/list/{t}", {"current": 1, "rowCount": -1, "searchPhrase": vv}, timeout=60)
            except Exception as ex:
                fouten.append(f"{t}: {bronnen._fout_tekst(ex)}")
                ok = False
                onbereikbaar = isinstance(ex, (requests.ConnectionError, requests.Timeout))
                break
            rows = j.get("rows") if isinstance(j, dict) else j if isinstance(j, list) else []
            for r in rows or []:
                waarde = str((r or {}).get("ip") or "") if isinstance(r, dict) else str(r)
                if "/" in waarde and not waarde.endswith("/32"):
                    continue                                      # een heel netwerk in een lijst (bv. FireHOL met RFC1918) is geen toestel
                ip = waarde.split("/")[0]
                if _intern(ip, topo):
                    teller = {k: v for k, v in (r.items() if isinstance(r, dict) else []) if k.endswith(("_p", "_b")) and isinstance(v, int)}
                    gevonden[(t, ip)] = teller
        if ok:
            gecontroleerd.append(t)
    for (t, ip), teller in gevonden.items():
        c.execute("""INSERT INTO pf_tabel(tabel, ip, ts, eerst, teller) VALUES(?,?,?,?,?) ON CONFLICT(tabel, ip)
                     DO UPDATE SET ts=excluded.ts, teller=excluded.teller""", (t, ip, t0, t0, json.dumps(teller) if teller else None))
    if gecontroleerd:
        q = ",".join("?" * len(gecontroleerd))
        c.execute(f"DELETE FROM pf_tabel WHERE tabel IN ({q}) AND ts<?", (*gecontroleerd, t0))
    if namen:
        c.execute("DELETE FROM pf_tabel WHERE tabel NOT IN (%s)" % ",".join("?" * len(namen)), tuple(namen))
    else:
        c.execute("DELETE FROM pf_tabel")
    c.commit()
    res = {"tabellen": len(namen), "gecontroleerd": len(gecontroleerd), "intern": len(gevonden)}
    st = kern.mget(c, "blok_regels") or {}
    return bronnen.status(c, "pftabel", bool(gecontroleerd) or not namen, laatste=res, tabellen=namen, gecontroleerd=gecontroleerd,
                          regels=st.get("bron"), regels_fout=st.get("fout"), waarschuwing="; ".join(fouten)[:200],
                          **({"fout": "; ".join(fouten)[:200]} if fouten and not gecontroleerd else {}))


def find_references(client, ip):
    """Live: in welke pf-tabellen zit dit IP (alle tabellen, ook aliassen die niets blokkeren)."""
    j = client.post("/api/firewall/alias_util/find_references", {"ip": ip}, timeout=60)
    if not isinstance(j, dict) or j.get("status") != "ok":
        raise RuntimeError(str((j or {}).get("status") if isinstance(j, dict) else j)[:120])
    return [m for m in j.get("matches") or [] if isinstance(m, str) and not GEEN_TABEL.match(m)]


# ---------------------------------------------------------------- vaststellen
def _v1_quarantaine(c1):
    out = {}
    if c1 is None:
        return out
    try:
        for r in c1.execute("SELECT ip, sinds, tot, reden, door FROM quarantaine WHERE actief=1"):
            out[r["ip"]] = dict(r)
    except Exception:
        pass
    return out


def _v1_ban_actie(c1, ip):
    """De actie (cs_ban) waarmee LabSentry dit IP bande, met de titel van het item dat ze uitlokte."""
    if c1 is None:
        return None
    try:
        rx = re.compile(r"(?<![\d.])" + re.escape(ip) + r"(?!\d)(?!\.\w)")
        for r in c1.execute("SELECT ts, cat, key, call FROM actions WHERE call LIKE ? AND call LIKE '%cs_ban%' ORDER BY ts DESC LIMIT 20", (f"%{ip}%",)):
            if not rx.search(r["call"] or ""):
                continue
            x = dict(r)
            cat = re.sub(r"[^a-z0-9_]", "", (x.get("cat") or "").lower())
            x["titel"] = None
            if cat:
                try:
                    it = c1.execute(f"SELECT titel FROM f_{cat} WHERE key=?", (x["key"],)).fetchone()
                    x["titel"] = it["titel"] if it else None
                except Exception:
                    pass
            return x
    except Exception:
        pass
    return None


def vrijgegeven(c):
    """{ip: {ts, reden, tot}} — toestellen die je vrijgaf (label 'vrijgegeven', 30 dagen)."""
    out = {}
    for r in c.execute("SELECT sleutel, ts, notitie FROM label WHERE soort='vrijgegeven'"):
        try:
            n = json.loads(r["notitie"] or "{}")
        except Exception:
            n = {}
        if n.get("tot") and n["tot"] < kern.nu():
            continue
        out[r["sleutel"][5:]] = {"ts": r["ts"], **n}
    return out


def _fw_regels(c, ip, t24):
    """Blokkades door firewallregels: per regel (label) aantallen en de belangrijkste bestemmingen."""
    per = defaultdict(lambda: {"n": 0, "doelen": defaultdict(int), "laatst": 0, "intf": ""})
    for r in c.execute("SELECT dst, dport, proto, label, intf, n, laatst FROM fw_log WHERE src=? AND actie='block' AND uur>=?", (ip, t24)):
        x = per[r["label"] or "(zonder omschrijving)"]
        x["n"] += r["n"] or 0
        x["doelen"][(r["dst"], r["dport"], r["proto"])] += r["n"] or 0
        x["laatst"] = max(x["laatst"], r["laatst"] or 0)
        x["intf"] = r["intf"] or x["intf"]
    out = []
    for label, x in sorted(per.items(), key=lambda kv: -kv[1]["n"]):
        doelen = sorted(x["doelen"].items(), key=lambda kv: -kv[1])[:5]
        out.append({"label": label, "n": x["n"], "laatst": x["laatst"], "intf": x["intf"],
                    "doelen": [{"dst": d, "poort": p, "proto": pr, "n": n} for (d, p, pr), n in doelen]})
    return out[:6]


def _teller_tekst(teller):
    try:
        t = json.loads(teller) if isinstance(teller, str) else (teller or {})
    except Exception:
        return ""
    blok = (t.get("in_block_p") or 0) + (t.get("out_block_p") or 0)
    return f"pf hield {blok} pakket(ten) van/naar dit adres tegen" if blok else ""


def _api_del(t, ip):
    return f"POST /api/firewall/alias_util/delete/{t}  {{\"address\": \"{ip}\"}}"


def _advies(ip, mechs, delen, bron, inc, vrij):
    """Is de blokkade terecht? Op basis van het bewijs over het toestel zelf, niet van de blokkade."""
    B = bron.toestel(ip, "c2")
    v, _ = bewijs.vertrouwen("c2", B)
    p2p = ip in bron.p2p
    if not mechs:
        return ("beleid", "Dit is je eigen firewallbeleid: het toestel werkt, alleen bepaald verkeer wordt tegengehouden. "
                          "Maak alleen een uitzondering als dat verkeer gewenst is.", v, B)
    if all(m["soort"] in ("regel_toestel", "alias") for m in mechs) and v < 7:
        wat = "; ".join(f"{m['label'].lower()} {('“' + m['tabel'] + '”') if m.get('tabel') else ''}".strip() for m in mechs)
        return ("beleid", f"Geblokkeerd door je eigen keuze ({wat}). Was dat bewust, dan hoef je niets te doen; zo niet, haal het toestel uit "
                          f"de lijst of schakel de regel uit. Het bewijs zegt niets verdachts over het toestel (vertrouwen {kern.getal(v, 0)}/10).", v, B)
    hard = [b for b in B if b["teken"] == "+" and (b.get("hard") or b["w"] >= 2.5) and b["fam"] not in bewijs.NIET_ONAFH]
    zachte_bron = all(m["soort"] in ("maltrail", "sshlockout", "virusprot") or (m["soort"] == "crowdsec" and (m.get("eigen") or m.get("handmatig")))
                      or (m["soort"] == "quarantaine" and not m.get("v1")) for m in mechs)
    if inc and inc["prio"] >= kern.EF("V3_HOOG_PRIO", 5.6):
        a, t = "laten", (f"Terecht: open incident '{inc['titel']}' (prioriteit {kern.getal(inc['prio'], 1)}, vertrouwen "
                         f"{kern.getal(inc['vertrouwen'], 0)}/10). Eerst het toestel nakijken en opkuisen, dan pas vrijgeven.")
    elif v >= 7 or (hard and v >= 6):
        a, t = "laten", f"Terecht: het bewijs tegen dit toestel is sterk (vertrouwen {kern.getal(v, 0)}/10: {bewijs.kort(B, 4)})."
    elif v <= 3.5 and not hard and zachte_bron:
        reden = []
        if p2p:
            reden.append("het is een gemeten P2P-toestel (contact met lijst-IP's als peer is normaal)")
        if any(m["soort"] == "crowdsec" and m.get("eigen") for m in mechs):
            reden.append("de ban kwam van LabSentry zelf en is op zich geen bewijs")
        if any(m["soort"] == "maltrail" for m in mechs):
            reden.append("Maltrail zet elke bron van een reputatie-melding op de lijst, ook een eigen toestel dat een verdacht adres contacteerde")
        if any(m["soort"] == "sshlockout" for m in mechs):
            reden.append("een lockout komt meestal van een fout opgeslagen wachtwoord")
        if any(m["soort"] == "virusprot" for m in mechs):
            reden.append("veel gelijktijdige verbindingen zijn normaal voor bv. P2P, back-ups of updates")
        a, t = "vrijgeven", ("Waarschijnlijk onterecht: " + "; ".join(reden or ["geen onafhankelijk bewijs van een besmetting"]) +
                             f". Vertrouwen dat het toestel besmet is: {kern.getal(v, 0)}/10.")
    else:
        a, t = "nakijken", (f"Onduidelijk: vertrouwen {kern.getal(v, 0)}/10 ({bewijs.kort(B, 4) or 'weinig bewijs'}). "
                            "Kijk de reden hieronder na voor je vrijgeeft.")
    if vrij:
        t += f" Je gaf dit toestel eerder vrij ({kern.tijdstip(vrij['ts'])})."
    return a, t, v, B


def _maltrail_mech(c, ip, t, ev, eff, regels_, st_mt, cfg, vrij, p2p=False):
    trails = []
    for e in ev:
        if e.get("trail") and e["trail"] not in trails:
            trails.append(e["trail"])
    m = {"soort": "maltrail", "tabel": t["tabel"] if t else None, "sinds": t["eerst"] if t else (ev[-1]["eerst"] if ev else None),
         "label": MECH["maltrail"][0], "icoon": MECH["maltrail"][1], "bereik": eff if t else "onzeker", "trails": trails[:6],
         "waarom": [], "fix": [], "regels": [regel_tekst(r, cfg) for r in regels_[:3]]}
    for e in sorted(ev, key=lambda e: (-e["f2b"], -(e["n"] or 0)))[:4]:
        m["waarom"].append(f"Maltrail {kern.tijdstip(e['eerst'])}: {ip} → {e['dst']}:{e['dport']} ({e['proto']}) — '{e['trail']}' "
                           f"({e['info']}{', bron ' + e['ref'] if e.get('ref') else ''}), {e['n']}×" + (" → fail2ban-lijst" if e["f2b"] else ""))
    if not ev:
        m["waarom"].append("Maltrail zette dit toestel vandaag op de lijst (de meldingen zelf konden niet gelezen worden"
                           + ("" if st_mt.get("ok") else ": koppel Maltrail in 🧬 Patronen › Bronnen") + ").")
    m["waarom"].append("Maltrail zet de BRON van elke melding die op zijn fail2ban-regel past (attacker, reputation, spammer, mass scanner …) "
                       "tot middernacht op BlocklistMaltrail — ook een eigen toestel dat zo'n adres contacteerde.")
    for r in regels_[:2]:
        m["waarom"].append(f"Regel {regel_tekst(r, cfg)}" + (" — geldt ook voor interne netwerken, daardoor ligt dit toestel plat."
                                                              if eff == "alles" else "."))
    if t and t.get("teller"):
        tt = _teller_tekst(t["teller"])
        if tt:
            m["waarom"].append(tt + ".")
    if t:
        m["fix"].append({"actie": "tabel_vrij", "label": "🔓 Nu uit BlocklistMaltrail halen", "doel": t["tabel"], "api": _api_del(t["tabel"], ip),
                         "let_op": "Werkt meteen. De lijst komt uit het Maltrail-log van vandaag en wordt om de 5 min ververst: als je het toestel "
                                   "vrijgeeft, haalt Inzicht het er elke minuut opnieuw uit tot middernacht (vrijhouden)."})
    m["fix"].append({"actie": "maltrail_toestel", "label": "🧿 Toestel uitzonderen in Maltrail", "doel": ip,
                     "api": "GET /api/maltrail/general/get → whitelist + \"" + ip + "\" → POST /api/maltrail/general/set {\"general\": {\"whitelist\": \"…\"}} "
                            "→ POST /api/maltrail/service/reconfigure",
                     "let_op": "Maltrail logt daarna geen IP-meldingen meer met dit toestel als bron of doel (DNS-meldingen wel). Vanaf middernacht "
                               "komt het niet meer op de lijst. Nadeel: minder zicht op dit toestel — Inzicht blijft het wel opvolgen."})
    # een bestemming uitzonderen heeft alleen zin bij één of twee vaste vals-positieve adressen (niet bij de peers van een P2P-toestel)
    for tr in (trails[:2] if len(trails) <= 2 and not p2p else []):
        if (kern.is_ip(tr) and not kern.privaat(tr)) or (not kern.is_ip(tr) and DOMEIN_RE.fullmatch(tr.lower())):
            m["fix"].append({"actie": "maltrail_uitzondering", "label": f"Bestemming '{tr}' uitzonderen in Maltrail", "doel": tr,
                             "api": "POST /api/maltrail/general/set (whitelist + \"" + tr + "\") → POST /api/maltrail/service/reconfigure",
                             "let_op": "Maltrail meldt deze bestemming daarna voor geen enkel toestel meer. Alleen doen als ze echt onschuldig is."})
    stappen = ["Firewall › Rules: zoek de regel met bron BlocklistMaltrail"
               + (f" ({', '.join(repr(r['naam'] or '(zonder omschrijving)') for r in regels_[:2])})" if regels_ else "") + ".",
               "Zet die regel enkel op WAN (aanvallers van buiten blijven geblokkeerd), of zet erboven een pass-regel voor je eigen netwerken.",
               "Wil je net wél dat Maltrail besmette eigen toestellen afsluit? Laat de regel dan staan en zonder alleen de vals-positieve toestellen uit (knop hierboven)."]
    if any(r.get("mvc") and r.get("uuid") for r in regels_):
        r0 = next(r for r in regels_ if r.get("mvc") and r.get("uuid"))
        api = (f"POST /api/firewall/filter/set_rule/{r0['uuid']} {{\"rule\": {{\"interface\": \"{','.join(sorted(_wan(cfg)))}\"}}}} "
               "→ POST /api/firewall/filter/apply")
    else:
        api = "(oude regel: alleen via de webinterface)"
    m["fix"].append({"actie": "advies", "label": "Blijvend: interne toestellen niet laten blokkeren door BlocklistMaltrail", "stappen": stappen, "api": api})
    m["fix"].append({"actie": "advies", "label": "Nieuwere Maltrail-versies: alleen de meldingen van vandaag wissen",
                     "stappen": ["Op de firewall (shell): echo \"" + ip + " $(date '+%Y-%m-%d %H:%M:%S')\" >> /var/log/maltrail/cleared.txt",
                                 "Meldingen van vóór dat moment tellen dan niet meer mee; een nieuwe melding zet het toestel wel terug op de lijst."],
                     "cli": f"echo \"{ip} $(date '+%Y-%m-%d %H:%M:%S')\" >> /var/log/maltrail/cleared.txt"})
    return m


def vaststellen(c, c1, bron=None, topo=None, alleen=None):
    """Eigen toestellen met een blokkade (volledig, mogelijk of gedeeltelijk), met waarom, advies en oplossingen."""
    ts = kern.nu()
    bron = bron or bewijs.Bron(c, c1, extra=bewijs.extra_voor_blokkade())
    app = bron.app
    t24, middernacht = ts - 86400, kern.dagstart(kern.dag(ts))
    pf = defaultdict(list)
    for r in c.execute("SELECT tabel, ip, eerst, ts, teller FROM pf_tabel WHERE ts>=?", (ts - 3 * 3600,)):
        pf[r["ip"]].append(dict(r))
    besl = defaultdict(list)
    for r in c.execute("SELECT * FROM cs_besluit WHERE tot IS NULL OR tot>?", (ts,)):
        if kern.privaat(r["ip"] or ""):
            besl[r["ip"]].append(dict(r))
    quar = _v1_quarantaine(c1)
    vrij = vrijgegeven(c)
    mt = defaultdict(list)
    for r in c.execute("SELECT * FROM mt_event WHERE laatst>=? ORDER BY laatst DESC", (middernacht,)):
        if kern.privaat(r["src"] or ""):
            mt[r["src"]].append(dict(r))
    st_mt, st_pf = kern.mget(c, "bron:maltrail") or {}, kern.mget(c, "bron:pftabel") or {}
    gecontroleerd = set(st_pf.get("gecontroleerd") or []) if st_pf.get("ok") else set()
    rs, rbron = regels(c, None)
    cfg, _ = _cfg_kopie()
    blok_tabellen = set((kern.mget(c, "pf_tabellen") or {}).get("namen") or [])
    mt_tabellen = {t for t in gecontroleerd if tabel_soort(t) == "maltrail"}
    cs_tabel = next((t for t in sorted(blok_tabellen) if tabel_soort(t) == "crowdsec" and "6" not in t), "crowdsec_blacklists")
    cs_eff, cs_regels = effect(cs_tabel, rs, rbron, cfg)          # gelden de CrowdSec-regels ook voor eigen netwerken?
    eigen_regels = defaultdict(list)                       # blokkeerregel met het toestel zelf als bron (naar alles)
    for r in rs:
        b = r["bron"][:-3] if r["bron"].endswith("/32") else r["bron"]
        if kern.is_ip(b) and not r["bron_niet"] and _alles(r):
            eigen_regels[b].append(r)
    kandidaten = set(pf) | set(besl) | set(quar) | set(eigen_regels) | {ip for ip, ev in mt.items() if any(e["f2b"] for e in ev)}
    regels_dev = {r[0] for r in c.execute(SQL_BRONNEN, (t24, kern.EI("V3_BLOK_MIN_POGINGEN", 20))) if kern.privaat(r[0] or "")}
    if alleen:
        kandidaten, regels_dev = {alleen}, set()
    inc_per = {}
    for r in c.execute("SELECT id, ent, titel, prio, vertrouwen FROM incident WHERE status='open' ORDER BY prio"):
        inc_per[r["ent"]] = dict(r)
    uit = []
    for ip in sorted(kandidaten | regels_dev):
        if not _intern(ip, topo):
            continue
        mechs, info = [], []
        heeft_mt = False
        for t in pf.get(ip, []):
            soort = tabel_soort(t["tabel"])
            eff, rl = effect(t["tabel"], rs, rbron, cfg)
            if eff == "geen":
                info.append(f"Staat in '{t['tabel']}', maar geen blokkeerregel met die lijst geldt voor interne netwerken"
                            + (f" ({'; '.join(regel_tekst(r, cfg) for r in rl[:2])})" if rl else "") + ": geen effect op dit toestel.")
                continue
            bereik = "alles" if eff in ("alles", "onbekend") else eff
            onbekend = " (de regel die deze lijst gebruikt kon niet nagekeken worden)" if eff == "onbekend" else ""
            if eff == "onbekend" and soort == "alias":
                bereik = "onzeker"                              # een gewone alias waarvan we niet weten of ze blokkeert
            if soort == "crowdsec":
                if besl.get(ip):
                    continue                                   # beschreven via de beslissingen hieronder
                m = {"soort": "crowdsec", "tabel": t["tabel"], "sinds": t["eerst"], "label": MECH["crowdsec"][0], "icoon": MECH["crowdsec"][1],
                     "bereik": bereik, "waarom": [f"Staat in de CrowdSec-tabel '{t['tabel']}': de bouncer blokkeert het toestel.",
                                                  "De beslissing zelf kon niet gelezen worden (geef de API-gebruiker het recht 'CrowdSec' of zet CS_MACHINE/CS_PASSWORD)."],
                     "fix": [{"actie": "tabel_vrij", "label": "Uit de CrowdSec-tabel halen (tijdelijk)", "doel": t["tabel"], "api": _api_del(t["tabel"], ip),
                              "cli": f"cscli decisions delete --ip {ip}",
                              "let_op": "De bouncer zet het terug zolang de beslissing in CrowdSec actief is; hef ze op met cscli."}]}
                mechs.append(m)
                continue
            if soort == "maltrail":
                heeft_mt = True
                mechs.append(_maltrail_mech(c, ip, t, mt.get(ip, []), bereik, rl, st_mt, cfg, vrij.get(ip), ip in bron.p2p))
                if onbekend:
                    mechs[-1]["waarom"].append("Let op" + onbekend + ".")
                continue
            m = {"soort": soort, "tabel": t["tabel"], "sinds": t["eerst"], "label": MECH[soort][0], "icoon": MECH[soort][1], "bereik": bereik,
                 "waarom": [], "fix": [], "regels": [regel_tekst(r, cfg) for r in rl[:3]]}
            tt = _teller_tekst(t.get("teller"))
            if soort == "quarantaine":
                q = quar.get(ip)
                if q:
                    m["v1"] = True
                    m["waarom"].append(f"In quarantaine gezet door {q.get('door') or 'LabSentry'} op {kern.tijdstip(q.get('sinds'))}"
                                       + (f" tot {kern.tijdstip(q['tot'])}" if q.get("tot") else "") + (f": {q['reden']}" if q.get("reden") else "") + ".")
                    m["fix"] = [{"actie": "v1_quarantaine", "label": "🚧 Open Quarantaine in het verslag", "ui": True,
                                 "let_op": "Vrijgeven via het verslag zelf, zodat het weet dat de quarantaine opgeheven is."}]
                else:
                    m["waarom"].append(f"Staat nog in de alias '{t['tabel']}', maar volgens het verslag is de quarantaine niet (meer) actief.")
                    m["fix"] = [{"actie": "tabel_vrij", "label": f"🔓 Uit {t['tabel']} halen", "doel": t["tabel"], "api": _api_del(t["tabel"], ip),
                                 "let_op": "Het adres verdwijnt ook uit de alias in de configuratie (host-alias)."}]
            elif soort == "sshlockout":
                m["waarom"].append("Te veel mislukte aanmeldingen op de firewall zelf (SSH of webinterface) vanaf dit toestel: OPNsense sluit het "
                                   "tijdelijk buiten voor de beheerpoorten. Het gewone verkeer werkt nog.")
                m["fix"] = [{"actie": "tabel_vrij", "label": f"🔓 Uit {t['tabel']} halen", "doel": t["tabel"], "api": _api_del(t["tabel"], ip),
                             "let_op": "Kijk eerst het opgeslagen wachtwoord na op dit toestel (app, script, back-up), anders volgt een nieuwe lockout."}]
            elif soort == "virusprot":
                m["waarom"].append("Dit toestel opende te veel verbindingen tegelijk of te snel (max-src-conn/-rate van een regel): OPNsense zette "
                                   "het in virusprot en blokkeert het.")
                m["fix"] = [{"actie": "tabel_vrij", "label": f"🔓 Uit {t['tabel']} halen", "doel": t["tabel"], "api": _api_del(t["tabel"], ip),
                             "let_op": "Komt terug als het gedrag zich herhaalt; verhoog dan de limiet van de regel of zonder het toestel uit."}]
            elif bereik == "deel":
                m["waarom"].append(f"Staat in de alias '{t['tabel']}', die in een regel een deel van het verkeer van dit toestel tegenhoudt "
                                   "(je eigen beleid, bv. geen toegang tot je LAN).")
                m["fix"] = [{"actie": "advies", "label": "Beleid aanpassen (alleen als dit verkeer gewenst is)",
                             "stappen": [f"Firewall › Rules: pas de regel met bron '{t['tabel']}' aan, of zet erboven een pass-regel voor wat wel mag.",
                                         f"Of haal {ip} uit de alias '{t['tabel']}' (Firewall › Aliases) als het toestel er niet in hoort."],
                             "api": _api_del(t["tabel"], ip)}]
            elif bereik == "onzeker":
                m["waarom"].append(f"Staat in de alias '{t['tabel']}'; de naam lijkt op een blokkeerlijst, maar de firewallregels konden niet "
                                   "gelezen worden (recht 'Firewall: Rules [new]' of een config-kopie ontbreekt).")
                m["fix"] = [{"actie": "advies", "label": f"Nakijken: blokkeert '{t['tabel']}' dit toestel?",
                             "stappen": [f"Firewall › Rules: zoek een block-regel met bron '{t['tabel']}'.",
                                         f"Zo ja: Firewall › Aliases › {t['tabel']} › haal {ip} eruit (of zet de regel enkel op WAN)."],
                             "api": _api_del(t["tabel"], ip)}]
            else:
                m["waarom"].append(f"Staat in de pf-tabel/alias '{t['tabel']}', die in een blokkeerregel gebruikt wordt.")
                m["fix"] = [{"actie": "tabel_vrij", "label": f"🔓 Uit {t['tabel']} halen", "doel": t["tabel"], "api": _api_del(t["tabel"], ip),
                             "let_op": "Bij een host/netwerk-alias verdwijnt het adres ook uit de configuratie; bij een URL-lijst enkel tot de volgende verversing."}]
            for r in rl[:2]:
                m["waarom"].append(f"Regel {regel_tekst(r, cfg)}.")
            if onbekend:
                m["waarom"].append("Let op" + onbekend + ".")
            if tt:
                m["waarom"].append(tt + ".")
            mechs.append(m)
        for b in besl.get(ip, []):
            soort = bronnen.cs_soort(b["scenario"], b["origin"])
            num = b["id"].split(":", 1)[-1]
            if cs_eff == "geen":
                info.append(f"CrowdSec heeft een ban voor dit toestel ('{b['scenario']}'), maar de CrowdSec-regels gelden alleen op WAN: "
                            "geen effect op dit toestel.")
                continue
            m = {"soort": "crowdsec", "label": MECH["crowdsec"][0], "icoon": MECH["crowdsec"][1], "sinds": b["ts"],
                 "bereik": "deel" if cs_eff == "deel" else "alles",
                 "eigen": soort == "eigen", "handmatig": soort == "handmatig", "besluit": b["id"], "via": b["via"], "waarom": [], "fix": []}
            if soort == "eigen":
                act = _v1_ban_actie(c1, ip)
                m["waarom"].append(f"LabSentry bande dit toestel zelf via CrowdSec (scenario '{b['scenario']}')"
                                   + (f" op {kern.tijdstip(act['ts'])} naar aanleiding van '{act['titel']}'" if act and act.get("titel") else "") + ".")
            elif soort == "handmatig":
                m["waarom"].append(f"Handmatig gebannen in CrowdSec (cscli, scenario '{b['scenario']}').")
            elif soort == "lijst":
                m["waarom"].append(f"Staat op een CrowdSec-blocklist ({b['scenario']}).")
            else:
                m["waarom"].append(f"CrowdSec zag zelf '{b['scenario']}' vanaf dit toestel en bande het.")
            rest = kern.duur(b["tot"] - ts) if b.get("tot") else (b["duur"] or "?")
            m["waarom"].append(f"Beslissing {b['type'] or 'ban'}, nog {rest} (ID {num}).")
            m["fix"] = [{"actie": "crowdsec_vrij", "label": "🔓 CrowdSec-ban opheffen", "doel": b["id"],
                         "api": (f"POST /api/crowdsec/decisions/del/{num}" if b["via"] == "opn" else
                                 f"DELETE {kern.E('CS_URL') or '<CS_URL>'}/v1/decisions?ip={ip}  (machine-token)"),
                         "cli": f"cscli decisions delete --ip {ip}",
                         "let_op": "CrowdSec kan het toestel opnieuw bannen als het gedrag zich herhaalt. Blijvend: zet je eigen netwerken op een "
                                   "allowlist (cscli allowlists create intern -d 'eigen netwerken'; cscli allowlists add intern 192.168.0.0/16)."}]
            if not any(x.get("besluit") == m["besluit"] for x in mechs):
                mechs.append(m)
        if ip in quar and not any(m["soort"] == "quarantaine" for m in mechs):
            q = quar[ip]
            mechs.append({"soort": "quarantaine", "label": MECH["quarantaine"][0], "icoon": MECH["quarantaine"][1], "sinds": q.get("sinds"),
                          "bereik": "onzeker", "v1": True,
                          "waarom": [f"In quarantaine gezet door {q.get('door') or 'LabSentry'} op {kern.tijdstip(q.get('sinds'))}"
                                     + (f": {q['reden']}" if q.get("reden") else "") + ".",
                                     "Het adres werd niet in een pf-tabel gevonden: staat de alias AI_Quarantaine met de regels in OPNsense?"],
                          "fix": [{"actie": "v1_quarantaine", "label": "🚧 Open Quarantaine in het verslag", "ui": True}]})
        ev = mt.get(ip, [])
        if not heeft_mt and any(e["f2b"] for e in ev):
            # Maltrail zette het toestel op zijn fail2ban-lijst, maar het zit niet in een (nagekeken) tabel
            if st_mt.get("alias") is False:
                info.append("Maltrail zette dit toestel vandaag op zijn fail2ban-lijst, maar de alias BlocklistMaltrail staat uit: geen blokkade.")
            elif mt_tabellen:
                info.append(f"Maltrail zette dit toestel vandaag op zijn fail2ban-lijst ({sum(1 for e in ev if e['f2b'])} melding(en)), "
                            "maar het staat (nog) niet in " + (", ".join(sorted(mt_tabellen)) or "een gecontroleerde tabel")
                            + ": de alias wordt om de 5 minuten ververst.")
            else:
                m = _maltrail_mech(c, ip, None, [e for e in ev if e["f2b"]], "onzeker", [], st_mt, cfg, vrij.get(ip), ip in bron.p2p)
                m["label"] = "Maltrail-melding (fail2ban-lijst)"
                m["waarom"].append("Of het toestel daardoor ook geblokkeerd is, hangt af van een regel met BlocklistMaltrail "
                                   "(de pf-tabellen konden niet nagekeken worden).")
                mechs.append(m)
        for r in eigen_regels.get(ip, []):
            gezien = c.execute("SELECT SUM(n) FROM fw_log WHERE src=? AND actie='block' AND label=? AND uur>=?", (ip, r["naam"], t24)).fetchone()[0]
            fix = [{"actie": "advies", "label": f"Regel '{r['naam'] or '(zonder omschrijving)'}' uitschakelen",
                    "stappen": [f"Firewall › Rules › {', '.join(_intf_naam(i, cfg) for i in r['intf']) or 'Floating'}: schakel de regel uit of verwijder hem."],
                    "api": (f"POST /api/firewall/filter/toggle_rule/{r['uuid']}/0 → POST /api/firewall/filter/apply" if r.get("mvc") and r.get("uuid")
                            else "(oude regel: alleen via de webinterface)")}]
            if r.get("mvc") and r.get("uuid") and kern.aan("V3_REGELS", False):
                fix.insert(0, {"actie": "regel_uit", "label": "🔓 Regel uitschakelen", "doel": r["uuid"],
                               "api": f"POST /api/firewall/filter/toggle_rule/{r['uuid']}/0 → POST /api/firewall/filter/apply",
                               "let_op": "Terugdraaien: dezelfde regel weer aanzetten in Firewall › Rules."})
            mechs.append({"soort": "regel_toestel", "label": MECH["regel_toestel"][0], "icoon": MECH["regel_toestel"][1], "sinds": None,
                          "bereik": "alles" if gezien else "onzeker", "regel_uuid": r.get("uuid"),
                          "waarom": [f"Regel {regel_tekst(r, cfg)}." + (f" {gezien} poging(en) tegengehouden in 24 u." if gezien else
                                                                         " (nog geen tegengehouden verkeer gezien in het firewall-log)")],
                          "fix": fix})
        volledig = any(m["bereik"] == "alles" for m in mechs)
        onzeker = any(m["bereik"] == "onzeker" for m in mechs)
        # gedeeltelijk: firewallregels; Zenarmor en DNS-blocklist alleen als het toestel om een andere reden op de lijst staat
        delen = []
        for r in _fw_regels(c, ip, t24):
            if re.search(r"(?i)quarant|crowdsec|maltrail|sshlockout|virusprot", r["label"]) or any(r["label"] == x["naam"] for x in eigen_regels.get(ip, [])):
                continue
            d0 = r["doelen"][0] if r["doelen"] else {}
            fixes = [{"actie": "advies", "label": "Uitzondering maken (als dit verkeer gewenst is)",
                      "stappen": [f"Firewall › Rules › (interface van {kern.kortnaam(ip, app)}): pass-regel bóven '{r['label']}' van {ip} naar "
                                  f"{d0.get('dst')}:{d0.get('poort')} ({d0.get('proto')}).", "Alleen voor verkeer dat je echt wilt toelaten."],
                      "api": (f"POST /api/firewall/filter/add_rule {{\"rule\": {{\"action\": \"pass\", \"interface\": \"<if>\", \"source_net\": \"{ip}\", "
                              f"\"destination_net\": \"{d0.get('dst')}\", \"destination_port\": \"{d0.get('poort')}\", \"protocol\": \"{(d0.get('proto') or 'any').upper()}\", "
                              f"\"description\": \"Inzicht: uitzondering\"}}}} → POST /api/firewall/filter/apply")}]
            if kern.aan("V3_REGELS", False) and d0.get("dst") and d0.get("poort") and (d0.get("proto") or "").lower() in ("tcp", "udp"):
                fixes.insert(0, {"actie": "regel_uitzondering", "label": f"Uitzonderingsregel maken naar {d0['dst']}:{d0['poort']}",
                                 "doel": json.dumps({"dst": d0["dst"], "poort": d0["poort"], "proto": d0.get("proto") or "tcp"}),
                                 "let_op": "Maakt een pass-regel (Firewall › Rules, omschrijving 'Inzicht: uitzondering …'); verwijderen = terugdraaien."})
            delen.append({"soort": "regel", "label": f"Regel '{r['label']}'", "icoon": "🧱", "n": r["n"], "laatst": r["laatst"],
                          "waarom": [f"{r['n']} poging(en) tegengehouden in 24 u, o.a. naar " +
                                     ", ".join(f"{kern.kortnaam(d['dst'], app)}:{d['poort']}/{d['proto']} ({d['n']}×)" for d in r["doelen"][:3]) + "."],
                          "fix": fixes})
        groot = [d for d in delen if d["n"] >= kern.EI("V3_BLOK_MIN_POGINGEN", 20)]
        if not (mechs or groot or alleen):
            continue
        if mechs or alleen:
            zb = c.execute("SELECT cat, app, host, SUM(n) AS n FROM zen_rec WHERE dev=? AND blok=1 AND laatst>=? GROUP BY cat, app, host "
                           "ORDER BY n DESC LIMIT 5", (ip, t24)).fetchall()
            if zb:
                delen.append({"soort": "zenarmor", "label": MECH["zenarmor"][0], "icoon": MECH["zenarmor"][1], "n": sum(r["n"] or 0 for r in zb),
                              "waarom": ["Zenarmor hield tegen: " + ", ".join(f"{r['host'] or r['app'] or r['cat']} ({r['cat'] or '?'}, {r['n']}×)" for r in zb[:4]) + "."],
                              "fix": [{"actie": "advies", "label": "Uitzondering in Zenarmor",
                                       "stappen": ["Zenarmor › Policies › (het beleid van dit toestel) › Exclusions: voeg het domein of de app toe."]}]})
            db = c.execute("SELECT dom, COUNT(*) AS n FROM dns_q WHERE dev=? AND blok=1 AND ts>=? GROUP BY dom ORDER BY n DESC LIMIT 5", (ip, t24)).fetchall()
            if sum(r["n"] for r in db) >= 5:
                delen.append({"soort": "dnsbl", "label": MECH["dnsbl"][0], "icoon": MECH["dnsbl"][1], "n": sum(r["n"] for r in db),
                              "waarom": ["Unbound beantwoordde opvragingen niet (blocklist): " + ", ".join(f"{r['dom']} ({r['n']}×)" for r in db[:4]) + "."],
                              "fix": [{"actie": "advies", "label": "Domein toelaten (als het nodig is)",
                                       "stappen": ["Services › Unbound DNS › Blocklist: zet het domein bij de toegestane domeinen (allowlist) en pas toe."]}]})
        if not mechs and not delen and not info:
            continue
        inc = inc_per.get(ip)
        advies, tekst, v, B = _advies(ip, mechs, delen, bron, inc, vrij.get(ip))
        toestand = "volledig" if volledig else "mogelijk" if onzeker else "gedeeltelijk" if (mechs or delen) else "vrij"
        knop = [m for m in mechs if any(f["actie"] in ("tabel_vrij", "crowdsec_vrij") for f in m["fix"])]
        d = {"ip": ip, "naam": kern.kortnaam(ip, app), "toestand": toestand, "mechanismen": mechs, "gedeeltelijk": delen, "info": info,
             "sinds": min([m["sinds"] for m in mechs if m.get("sinds")] or [None]), "advies": advies, "advies_tekst": tekst,
             "vertrouwen": v, "bewijs": bewijs.compact(B, 12), "bewijs_kort": bewijs.kort(B, 5), "p2p": ip in bron.p2p,
             "incident": {"id": inc["id"], "titel": inc["titel"], "prio": inc["prio"]} if inc else None, "vrijgegeven": vrij.get(ip),
             "maltrail": [{k: e[k] for k in ("eerst", "laatst", "dst", "dport", "proto", "trail", "info", "ref", "n", "f2b")} for e in ev[:12]],
             "kan_alles_vrij": bool(knop) and toestand in ("volledig", "mogelijk", "gedeeltelijk")}
        uit.append(d)
    volg = {"volledig": 0, "mogelijk": 1, "gedeeltelijk": 2, "vrij": 3}
    uit.sort(key=lambda d: (volg.get(d["toestand"], 4), {"vrijgeven": 0, "nakijken": 1, "laten": 2, "beleid": 3}.get(d["advies"], 4),
                            -sum(x.get("n") or 0 for x in d["gedeeltelijk"]), d["ip"]))
    return uit


def bewaar(c, lijst_, volledig_lijst=True):
    ts = kern.nu()
    for d in lijst_:
        c.execute("INSERT OR REPLACE INTO blokkade(ip, ts, toestand, sinds, advies, data) VALUES(?,?,?,?,?,?)",
                  (d["ip"], ts, d["toestand"], d["sinds"], d["advies"], kern.jd(d)))
    if volledig_lijst:
        ips = [d["ip"] for d in lijst_]
        if ips:
            c.execute(f"DELETE FROM blokkade WHERE ip NOT IN ({','.join('?' * len(ips))})", tuple(ips))
        else:
            c.execute("DELETE FROM blokkade")
    c.commit()


def lijst(c):
    verhalen = kern.mget(c, "blok_verhaal") or {}
    out = []
    for r in c.execute("SELECT data FROM blokkade ORDER BY CASE toestand WHEN 'volledig' THEN 0 WHEN 'mogelijk' THEN 1 ELSE 2 END, ip"):
        try:
            d = json.loads(r["data"])
        except Exception:
            continue
        vh = verhalen.get(d["ip"])
        if vh and vh.get("sig") == verhaal_sig(d) and vh.get("tekst"):
            d["verhaal"] = vh["tekst"]
        out.append(d)
    return out


def bereken(c, c1, bron=None, topo=None):
    bron = bron or bewijs.Bron(c, c1, extra=bewijs.extra_voor_blokkade())
    l = vaststellen(c, c1, bron, topo)
    bewaar(c, l)
    # vrijgegeven toestellen: oordeelt het bewijs (niet de blokkade) nu 'terecht'? Dan stopt het vrijhouden.
    vrij, oud_o, nieuw_o = vrijgegeven(c), kern.mget(c, "vrij_oordeel") or {}, {}
    if vrij:
        inc = {r["ent"]: r["prio"] for r in c.execute("SELECT ent, MAX(prio) AS prio FROM incident WHERE status='open' GROUP BY ent")}
        for ip in vrij:
            B = bron.toestel(ip, "c2")
            v, _ = bewijs.vertrouwen("c2", B)
            laten = v >= 7 or (inc.get(ip) or 0) >= kern.EF("V3_HOOG_PRIO", 5.6)
            nieuw_o[ip] = {"v": v, "laten": laten, "ts": kern.nu()}
            if laten and not (oud_o.get(ip) or {}).get("laten"):
                kern.gebeurtenis(c, "vrijhouden_gestopt", f"{ip}|{kern.dag()}",
                                 f"{kern.kortnaam(ip, bron.app)}: nieuw, sterk bewijs (vertrouwen {kern.getal(v, 0)}/10) — Inzicht houdt het niet meer vrij",
                                 {"ip": ip, "v": v})
    kern.mset(c, "vrij_oordeel", nieuw_o)
    oud = kern.mget(c, "blok_stand") or {}
    nu_ = {d["ip"]: d["toestand"] for d in l if d["toestand"] in ("volledig", "mogelijk")}
    for ip, t in nu_.items():
        if ip not in oud:
            d = next(x for x in l if x["ip"] == ip)
            kern.gebeurtenis(c, "geblokkeerd", f"{ip}|{kern.nu() // 3600}",
                             f"{d['naam']}: {'geblokkeerd' if t == 'volledig' else 'mogelijk geblokkeerd'} door "
                             + ", ".join(m["label"] for m in d["mechanismen"][:3]) + f" — advies: {d['advies']}",
                             {"ip": ip, "toestand": t, "advies": d["advies"]})
    kern.mset(c, "blok_stand", nu_)
    c.commit()
    return {"volledig": sum(1 for d in l if d["toestand"] == "volledig"), "mogelijk": sum(1 for d in l if d["toestand"] == "mogelijk"),
            "gedeeltelijk": sum(1 for d in l if d["toestand"] == "gedeeltelijk"),
            "vrijgeven": sum(1 for d in l if d["advies"] == "vrijgeven" and d["toestand"] in ("volledig", "mogelijk"))}


def samenvatting(c):
    """Kort, voor de SOC-tegel, /kort en de AI-gateway."""
    l = lijst(c)
    vol = [d for d in l if d["toestand"] in ("volledig", "mogelijk")]
    return {"volledig": sum(1 for d in l if d["toestand"] == "volledig"), "mogelijk": sum(1 for d in l if d["toestand"] == "mogelijk"),
            "gedeeltelijk": sum(1 for d in l if d["toestand"] == "gedeeltelijk"),
            "onterecht": sum(1 for d in vol if d["advies"] == "vrijgeven"),
            "toestellen": [{"ip": d["ip"], "naam": d["naam"], "toestand": d["toestand"], "advies": d["advies"],
                            "door": ", ".join(m["label"] for m in d["mechanismen"][:2])} for d in vol[:6]]}


# ---------------------------------------------------------------- AI-uitleg (einde van de AI-run, gecontroleerd)
SCHEMA_VERHAAL = {"type": "object", "properties": {"uitleg": {"type": "string"}}, "required": ["uitleg"]}


def verhaal_sig(d):
    k = json.dumps([d["toestand"], d["advies"], sorted((m["soort"], m.get("tabel") or m.get("besluit") or "") for m in d["mechanismen"]),
                    sorted(m.get("trails") and tuple(m["trails"][:3]) or () for m in d["mechanismen"])], default=str)
    return hashlib.sha1(k.encode()).hexdigest()[:12]


def verhaal_feiten(d):
    f = [f"- toestel: {d['naam']} ({d['ip']}), toestand: {d['toestand']}"]
    for m in d["mechanismen"][:4]:
        f.append(f"- {m['label']}: " + " ".join(m["waarom"][:3]))
    if d.get("bewijs_kort"):
        f.append(f"- bewijs over het toestel zelf: {d['bewijs_kort']} → vertrouwen {kern.getal(d['vertrouwen'], 0)}/10 dat het besmet is")
    f.append(f"- advies van de bewijscontrole: {d['advies']} — {d['advies_tekst']}")
    return "\n".join(f)


def verhaal_prompt(d):
    return ("Leg in 2 à 3 korte zinnen (Nederlands, voor een niet-technische lezer) uit WAAROM dit eigen toestel geblokkeerd is en wat de "
            "gebruiker het best doet. Volg het advies van de bewijscontrole. Gebruik UITSLUITEND de feiten hieronder; verzin geen IP-adressen, "
            "domeinen of gebeurtenissen.\nFeiten:\n" + verhaal_feiten(d))


def verhaal_geldig(tekst, d):
    if not tekst or len(tekst) < 20:
        return None
    from kern import ioc                         # ext40: genormaliseerd, met IPv6, adressen als set (zie incident.verhaal_geldig)
    if ioc.onbekend(tekst, json.dumps(d, ensure_ascii=False, default=str), bewijs.domeinen, bewijs.basis):
        return None
    from .incident import toekomst              # ext58: geen datums na vandaag
    if toekomst(tekst):
        return None
    return kern.clip(tekst.strip(), 600)


def verhalen(c, roep, max_n=1):
    """AI-uitleg voor (mogelijk) geblokkeerde toestellen waarvan de toestand veranderde. `roep(prompt, schema, predict, temp)` → (tekst, s)."""
    bestaand = kern.mget(c, "blok_verhaal") or {}
    n = 0
    for d in lijst(c):
        if n >= max_n:
            break
        if d["toestand"] not in ("volledig", "mogelijk"):
            continue
        sig = verhaal_sig(d)
        if (bestaand.get(d["ip"]) or {}).get("sig") == sig:
            continue
        tekst, _ = roep(verhaal_prompt(d), SCHEMA_VERHAAL, 220, 0.2)
        try:
            u = json.loads(tekst).get("uitleg") if isinstance(tekst, str) else (tekst or {}).get("uitleg")
        except Exception:
            u = tekst if isinstance(tekst, str) else None
        bestaand[d["ip"]] = {"sig": sig, "tekst": verhaal_geldig(u, d), "ts": kern.nu()}
        n += 1
    ips = {d["ip"] for d in lijst(c)}
    kern.mset(c, "blok_verhaal", {k: v for k, v in bestaand.items() if k in ips})
    c.commit()
    return n


# ---------------------------------------------------------------- uitvoeren
class Weiger(Exception):
    def __init__(self, tekst, bevestigen=False):
        super().__init__(tekst)
        self.bevestigen = bevestigen


def schrijf_client():
    """Client met de schrijfsleutel OPN_KEY_RW (anders de leessleutel, zoals vroeger)."""
    return opnmod.maak("schrijven")


def _api_fout(ex, recht):
    if isinstance(ex, requests.HTTPError) and ex.response is not None and ex.response.status_code in (401, 403):
        _, _, naam = opnmod.sleutel("schrijven")
        return (f"de API-sleutel mag dit niet (HTTP {ex.response.status_code}): geef de API-gebruiker het recht '{recht}'"
                + (", of zet OPN_KEY_RW/OPN_SECRET_RW voor een sleutel die mag schrijven" if naam == "OPN_KEY" else ""))
    return bronnen._fout_tekst(ex)


def _log_rij(c, ip, actie, doel, ok, resultaat, api="", ts=None):
    """Logregel + gebeurtenis, zonder commit (de aanroeper bundelt de schrijfacties in één korte transactie)."""
    ts = ts or kern.nu()
    c.execute("INSERT INTO blokkade_log(ts, ip, actie, doel, ok, resultaat, api) VALUES(?,?,?,?,?,?,?)",
              (ts, ip, actie, kern.clip(str(doel or ""), 200), int(bool(ok)), kern.clip(str(resultaat or ""), 300), kern.clip(api or "", 300)))
    kern.gebeurtenis(c, "vrijgegeven" if ok else "vrijgeven_mislukt", f"{ip}|{actie}|{doel}|{time.time():.3f}",
                     f"{ip}: {actie} {doel or ''} — {resultaat}"[:300], {"ip": ip, "actie": actie, "doel": doel, "ok": bool(ok)}, ts)


def log(c, ip, actie, doel, ok, resultaat, api=""):
    _log_rij(c, ip, actie, doel, ok, resultaat, api)
    c.commit()


def _maltrail_whitelist(cl, toevoegen=(), weghalen=()):
    for x in toevoegen:
        if not x or re.search(r"[\s,;]", x):
            raise ValueError("ongeldige uitzondering")
    g = (cl.get("/api/maltrail/general/get") or {}).get("general") or {}
    huidig = lijstwaarde(g.get("whitelist"))
    nieuw = [x for x in huidig if x not in weghalen] + [x for x in toevoegen if x not in huidig]
    if nieuw == huidig:
        return False
    j = cl.post("/api/maltrail/general/set", {"general": {"whitelist": ",".join(nieuw)}})
    if not (isinstance(j, dict) and j.get("result") == "saved"):
        raise RuntimeError(f"Maltrail weigerde de wijziging: {json.dumps(j)[:160]}")
    cl.post("/api/maltrail/service/reconfigure", {})
    return True


def _ai_vrij(c, ip, notitie="", vrijhouden=True):
    tot = kern.nu() + kern.EI("V3_VRIJ_DAGEN", 30) * 86400
    c.execute("INSERT OR REPLACE INTO label(sleutel, soort, label, ts, notitie) VALUES(?,?,?,?,?)",
              (f"vrij:{ip}", "vrijgegeven", "ja", kern.nu(), json.dumps({"reden": kern.clip(notitie or "", 200), "tot": tot, "vrijhouden": bool(vrijhouden)})))
    c.commit()
    try:
        from . import gateway
        gateway.vergeet()
    except Exception:
        pass
    return tot


def _stap(c, cl, ip, actie, doel, d, bron, topo):
    """Eén schrijfactie op de firewall. Geeft (ok, resultaat, api)."""
    if actie == "tabel_vrij":
        t = str(doel or "")
        if not NAAM_RE.match(t) or GEEN_TABEL.match(t):
            raise ValueError("ongeldige tabel")
        toegelaten = {f.get("doel") for m in (d["mechanismen"] if d else []) for f in m.get("fix", []) if f.get("actie") == "tabel_vrij"}
        if t not in toegelaten:
            raise Weiger(f"'{t}' is geen blokkeerlijst die dit toestel nu tegenhoudt; Inzicht haalt geen adressen uit andere aliassen")
        api = _api_del(t, ip)
        j = cl.post(f"/api/firewall/alias_util/delete/{t}", {"address": ip})
        ok = isinstance(j, dict) and j.get("status") == "done"
        res = f"uit {t} gehaald" if ok else f"antwoord van de firewall: {json.dumps(j)[:120]}"
        try:
            nog = find_references(cl, ip)
            if nog:
                c.execute("DELETE FROM pf_tabel WHERE ip=? AND tabel NOT IN (%s)" % ",".join("?" * len(nog)), (ip, *nog))
            else:
                c.execute("DELETE FROM pf_tabel WHERE ip=?", (ip,))
            if t in nog:
                ok, res = False, f"{ip} staat nog altijd in {t}"
        except Exception:
            c.execute("DELETE FROM pf_tabel WHERE ip=? AND tabel=?", (ip, t))
        c.commit()
        return ok, res, api
    if actie == "crowdsec_vrij":
        ids = [m["besluit"] for m in (d["mechanismen"] if d else []) if m["soort"] == "crowdsec" and m.get("besluit")]
        if doel and doel not in ids:
            raise Weiger("deze beslissing hoort niet bij dit toestel of is al verlopen")
        ids = [doel] if doel else ids
        if not ids:
            raise Weiger("geen actieve CrowdSec-beslissing voor dit toestel")
        res, api, ok_all = [], "", True
        lapi_gedaan = False
        for bid in ids:
            via, num = bid.split(":", 1)
            if via == "opn":
                if not re.fullmatch(r"\d{1,12}", num):
                    raise ValueError("ongeldig beslissing-ID")
                api = f"POST /api/crowdsec/decisions/del/{num}"
                j = cl.post(f"/api/crowdsec/decisions/del/{num}", {})
                r_ = str((j or {}).get("result") if isinstance(j, dict) else j)
                res.append(f"beslissing {num}: {'opgeheven' if r_ == 'deleted' else r_}")
                ok_all &= r_ == "deleted"
            elif not lapi_gedaan:                                     # de LAPI heft alle beslissingen van dit IP in één keer op
                url, s = bronnen._cs_sessie()
                m_, p_ = kern.E("CS_MACHINE"), kern.E("CS_PASSWORD")
                if not (url and m_ and p_):
                    raise Weiger("CrowdSec-LAPI niet ingesteld (CS_URL, CS_MACHINE, CS_PASSWORD in /etc/aiverslag.env)")
                api = f"DELETE {url}/v1/decisions?ip={ip}"
                try:
                    r = s.post(url + "/v1/watchers/login", json={"machine_id": m_, "password": p_, "scenarios": []}, timeout=(5, 15))
                    r.raise_for_status()
                    tok = (r.json() or {}).get("token")
                    r = s.delete(url + "/v1/decisions", params={"ip": ip}, headers={"Authorization": f"Bearer {tok}"}, timeout=(5, 15))
                    r.raise_for_status()
                except requests.HTTPError as ex:
                    code = ex.response.status_code if ex.response is not None else "?"
                    raise RuntimeError(f"de CrowdSec-LAPI weigerde (HTTP {code}): controleer CS_URL, CS_MACHINE en CS_PASSWORD")
                nb = str((r.json() or {}).get("nbDeleted", "?"))
                res.append(f"{nb} beslissing(en) opgeheven via de LAPI")
                ok_all &= nb not in ("0", "?")
                lapi_gedaan = True
        if ok_all:
            c.execute("DELETE FROM cs_besluit WHERE ip=?" if not doel else "DELETE FROM cs_besluit WHERE id=?", (ip,) if not doel else (doel,))
            if lapi_gedaan:
                c.execute("DELETE FROM cs_besluit WHERE ip=? AND via='lapi'", (ip,))
            if not c.execute("SELECT 1 FROM cs_besluit WHERE ip=?", (ip,)).fetchone():
                c.execute("DELETE FROM pf_tabel WHERE ip=? AND tabel LIKE 'crowdsec%'", (ip,))   # de bouncer haalt het meteen uit de tabel
            c.execute("UPDATE cs_alert SET beslissing=REPLACE(beslissing, 'beslissing:', 'opgeheven:') WHERE ip=? AND beslissing LIKE 'beslissing:%'", (ip,))
            c.commit()
        return ok_all, "; ".join(res), api
    if actie in ("maltrail_toestel", "maltrail_toestel_weg"):
        api = "POST /api/maltrail/general/set (whitelist) + POST /api/maltrail/service/reconfigure"
        if actie == "maltrail_toestel":
            gewijzigd = _maltrail_whitelist(cl, toevoegen=[ip])
            return True, (f"{ip} staat in de uitzonderingen van Maltrail" + ("" if gewijzigd else " (stond er al)")
                          + "; vanaf middernacht komt het niet meer op BlocklistMaltrail"), api
        gewijzigd = _maltrail_whitelist(cl, weghalen=[ip])
        return True, f"{ip} uit de uitzonderingen van Maltrail gehaald" + ("" if gewijzigd else " (stond er niet in)"), api
    if actie == "maltrail_uitzondering":
        tr = str(doel or "").strip().lower()
        if not ((kern.is_ip(tr) and not kern.privaat(tr)) or (not kern.is_ip(tr) and DOMEIN_RE.fullmatch(tr))):
            raise ValueError("ongeldige uitzondering (alleen een domein of een extern IP)")
        gezien = c.execute("SELECT 1 FROM mt_event WHERE src=? AND lower(trail)=? LIMIT 1", (ip, tr)).fetchone()
        if not gezien:
            raise Weiger("Maltrail meldde deze bestemming niet voor dit toestel")
        gewijzigd = _maltrail_whitelist(cl, toevoegen=[tr])
        return True, f"'{tr}' staat in de uitzonderingen van Maltrail" + ("" if gewijzigd else " (stond er al)"), \
            "POST /api/maltrail/general/set (whitelist) + POST /api/maltrail/service/reconfigure"
    if actie == "regel_uit":
        if not kern.aan("V3_REGELS", False):
            raise Weiger("regels aanpassen met een knop staat uit (zet V3_REGELS=1 in /etc/aiverslag.env)")
        uuid = str(doel or "")
        if not re.fullmatch(r"[0-9a-f-]{36}", uuid):
            raise ValueError("ongeldige regel")
        if not d or not any(m.get("regel_uuid") == uuid for m in d["mechanismen"]):
            raise Weiger("deze regel blokkeert dit toestel niet (volgens de laatste controle)")
        api = f"POST /api/firewall/filter/toggle_rule/{uuid}/0 → POST /api/firewall/filter/apply"
        j = cl.post(f"/api/firewall/filter/toggle_rule/{uuid}/0", {})
        if not (isinstance(j, dict) and str(j.get("result", "")).lower() in ("disabled", "0", "ok")):
            raise RuntimeError(f"regel niet uitgeschakeld: {json.dumps(j)[:160]}")
        cl.post("/api/firewall/filter/apply", {})
        kern.mset(c, "blok_regels", {})
        try:
            regels(c, cl, max_oud=0)                                  # meteen de nieuwe toestand van de regels
        except Exception:
            pass
        c.commit()
        return True, "regel uitgeschakeld; terugdraaien: dezelfde regel weer aanzetten in Firewall › Rules", api
    if actie == "regel_uitzondering":
        if not kern.aan("V3_REGELS", False):
            raise Weiger("regels maken met een knop staat uit (zet V3_REGELS=1 in /etc/aiverslag.env)")
        try:
            x = json.loads(doel or "{}")
            dst, poort, proto = str(x.get("dst") or ""), int(x.get("poort") or 0), str(x.get("proto") or "tcp").lower()
        except (ValueError, TypeError, AttributeError):
            raise ValueError("ongeldige uitzondering")
        if not kern.is_ip(dst) or not (0 < poort < 65536) or proto not in ("tcp", "udp"):
            raise ValueError("ongeldige uitzondering")
        if not c.execute("SELECT 1 FROM fw_log WHERE src=? AND dst=? AND dport=? AND actie='block' LIMIT 1", (ip, dst, poort)).fetchone():
            raise Weiger("dit verkeer werd niet tegengehouden gezien; geen regel gemaakt")
        net = topo.net(ip) if topo is not None else None
        if not net:
            raise Weiger("de interface van het toestel is onbekend")
        regel = {"rule": {"enabled": "1", "action": "pass", "quick": "1", "interface": net[1], "direction": "in", "ipprotocol": "inet",
                          "protocol": proto.upper(), "source_net": ip, "destination_net": dst, "destination_port": str(poort), "log": "1",
                          "description": f"Inzicht: uitzondering {kern.kortnaam(ip, bron.app)} → {dst}:{poort}"[:200]}}
        api = "POST /api/firewall/filter/add_rule + POST /api/firewall/filter/apply"
        j = cl.post("/api/firewall/filter/add_rule", regel)
        if not (isinstance(j, dict) and j.get("result") == "saved"):
            raise RuntimeError(f"regel niet bewaard: {json.dumps(j)[:200]}")
        cl.post("/api/firewall/filter/apply", {})
        return True, f"pass-regel gemaakt (uuid {j.get('uuid')}); terugdraaien: Firewall › Rules › 'Inzicht: uitzondering …' verwijderen", api
    raise ValueError("onbekende actie")


def _herbereken(c, c1, bron, topo, ip):
    """Na een actie: de toestand van dit ene toestel opnieuw vaststellen en bewaren (of weghalen als het vrij is)."""
    nieuw = [d for d in vaststellen(c, c1, bron, topo, alleen=ip) if d["toestand"] != "vrij"]
    if nieuw:
        bewaar(c, nieuw, volledig_lijst=False)
    else:
        c.execute("DELETE FROM blokkade WHERE ip=?", (ip,))
        c.commit()
    return nieuw


def uitvoeren(c, c1, ip, actie, doel="", forceer=False, notitie="", topo=None):
    """Voert een vrijgeef-actie uit. Geeft {'ok', 'melding', 'api', 'stappen', 'blokkade'} (de nieuwe toestand van dit toestel)."""
    if not kern.aan("V3_ACTIES", True):
        raise Weiger("vrijgeven met een knop staat uit (V3_ACTIES=0)")
    if not geldig_ip(ip) or not _intern(ip, topo):
        raise ValueError("alleen eigen (interne) toestellen kunnen vrijgegeven worden")
    if actie not in ACTIES:
        raise ValueError("onbekende actie")
    bron = bewijs.Bron(c, c1, extra=bewijs.extra_voor_blokkade())
    huidig = vaststellen(c, c1, bron, topo, alleen=ip)
    d = huidig[0] if huidig else None
    if d and d["advies"] == "laten" and not forceer and actie != "ai_uitzondering_weg":
        raise Weiger(f"Niet vrijgegeven. {d['advies_tekst']} Bevestig expliciet als je het toch wilt.", bevestigen=True)
    if actie == "ai_uitzondering":
        tot = _ai_vrij(c, ip, notitie)
        log(c, ip, actie, "", True, f"vrijgegeven tot {kern.tijdstip(tot)}: niet opnieuw blokkeren zonder nieuw, sterk bewijs")
        nieuw = _herbereken(c, c1, bron, topo, ip)
        return {"ok": True, "melding": f"LabSentry blokkeert dit toestel niet opnieuw zonder nieuw, sterk bewijs (tot {kern.tijdstip(tot)}); "
                                       "Inzicht houdt het uit BlocklistMaltrail.", "stappen": [], "blokkade": nieuw[0] if nieuw else None}
    if actie == "ai_uitzondering_weg":
        c.execute("DELETE FROM label WHERE sleutel=?", (f"vrij:{ip}",))
        c.commit()
        log(c, ip, actie, "", True, "vrijgave ingetrokken")
        nieuw = _herbereken(c, c1, bron, topo, ip)
        return {"ok": True, "melding": "Vrijgave ingetrokken: het toestel wordt weer gewoon beoordeeld.", "stappen": [], "blokkade": nieuw[0] if nieuw else None}
    cl = schrijf_client()
    if cl is None:
        raise Weiger("geen OPNsense-API ingesteld (OPN_URL/OPN_KEY in /etc/aiverslag.env)")
    if actie == "alles_vrij":
        plan = []
        for m in (d["mechanismen"] if d else []):
            for f in m["fix"]:
                if f["actie"] == "tabel_vrij" and not m.get("v1"):
                    plan.append(("tabel_vrij", f["doel"]))
                elif f["actie"] == "crowdsec_vrij":
                    plan.append(("crowdsec_vrij", ""))          # één stap voor alle beslissingen van dit toestel
        plan = list(dict.fromkeys(plan))
        if not plan:
            raise Weiger("niets om vrij te geven met een knop" + (" — de quarantaine geef je vrij in 🚧 Quarantaine"
                                                                  if d and any(m.get("v1") for m in d["mechanismen"]) else ""))
    else:
        plan = [(actie, doel)]
    stappen = []
    for a, dl in plan:
        try:
            ok, res, api = _stap(c, cl, ip, a, dl, d, bron, topo)
        except (Weiger, ValueError) as ex:
            if actie != "alles_vrij":
                raise
            ok, res, api = False, str(ex), ""
        except Exception as ex:
            ok, res, api = False, _api_fout(ex, RECHT.get(a, "")), ""
        log(c, ip, a, dl, ok, res, api)
        stappen.append({"actie": a, "doel": dl, "ok": ok, "melding": res, "api": api})
    ok = all(s["ok"] for s in stappen)
    if actie == "alles_vrij" and any(s["ok"] for s in stappen):
        _ai_vrij(c, ip, notitie or "vrijgegeven met de knop")
        log(c, ip, "ai_uitzondering", "", True, "vrijgegeven: niet opnieuw blokkeren zonder nieuw, sterk bewijs")
    nieuw = _herbereken(c, c1, bron, topo, ip)
    melding = "; ".join(s["melding"] for s in stappen)
    if actie == "alles_vrij" and ok and any(m["soort"] == "maltrail" for m in (d["mechanismen"] if d else [])):
        melding += ". Maltrail zet het toestel tot middernacht terug op de lijst; Inzicht haalt het er elke minuut weer uit (vrijhouden)."
    return {"ok": ok, "melding": melding, "api": " · ".join(s["api"] for s in stappen if s["api"]), "stappen": stappen,
            "blokkade": nieuw[0] if nieuw else None}


def geschiedenis(c, n=30, ip=None):
    if ip:
        return [dict(r) for r in c.execute("SELECT * FROM blokkade_log WHERE ip=? ORDER BY id DESC LIMIT ?", (ip, n))]
    return [dict(r) for r in c.execute("SELECT * FROM blokkade_log ORDER BY id DESC LIMIT ?", (n,))]


# ---------------------------------------------------------------- vrijhouden (achtergrondlus in de webdienst)
_LUS = {"draait": False, "laatst": 0, "fout": ""}


def vrijhouden_een_keer(c=None, cl=None):
    """Toestellen die je vrijgaf en die (opnieuw) in een Maltrail-tabel staan: er weer uithalen, zolang het advies 'vrijgeven' of
    'nakijken' is (niet bij 'laten'). Geeft het aantal verwijderingen."""
    eigen = c is None
    if eigen:
        c = kern.db()
    fout = ""
    try:
        vrij = {ip: x for ip, x in vrijgegeven(c).items() if x.get("vrijhouden", True)}
        if not vrij:
            return 0
        cl = cl or schrijf_client()
        if cl is None:
            return 0
        oordeel_ = kern.mget(c, "vrij_oordeel") or {}               # elke 10 min uit het bewijs zelf (bereken), niet uit de blokkade
        stand = kern.mget(c, "vrijhouden") or {}
        # ext40: eerst alle HTTP-oproepen (alleen lezen in de databank), daarna één korte schrijftransactie. Vroeger bleef er een
        # schrijftransactie open terwijl OPNsense antwoordde (tot 60 s per oproep): de 10-minutentaak en de webdienst wachtten.
        n, logs, weg_per_ip = 0, [], {}
        for ip in sorted(vrij, key=lambda k: -(vrij[k].get("ts") or 0))[:20]:
            if (oordeel_.get(ip) or {}).get("laten") or not geldig_ip(ip):
                continue
            try:
                tabellen_ = [t for t in find_references(cl, ip) if tabel_soort(t) == "maltrail"]
            except Exception as ex:
                fout = bronnen._fout_tekst(ex)
                break
            weg = []
            for t in tabellen_:
                try:
                    j = cl.post(f"/api/firewall/alias_util/delete/{t}", {"address": ip})
                    ok = isinstance(j, dict) and j.get("status") == "done"
                except Exception as ex:
                    ok, j = False, bronnen._fout_tekst(ex)
                n += int(ok)
                if ok:
                    weg.append(t)
                x = stand.get(ip) or {"n": 0, "log": 0}
                x["n"] += 1
                x["laatst"] = kern.nu()
                if kern.nu() - x.get("log", 0) >= 3600:          # hoogstens één logregel per uur per toestel
                    logs.append((ip, "vrijhouden", t, ok, f"opnieuw uit {t} gehaald (Maltrail zette het terug; {x['n']}× vandaag)" if ok
                                 else f"vrijhouden mislukt: {j}", _api_del(t, ip), kern.nu()))
                    x["log"] = kern.nu()
                stand[ip] = x
            if weg:
                weg_per_ip[ip] = weg
        vandaag = kern.dagstart(kern.dag())
        for rij in logs:
            _log_rij(c, *rij)
        for ip, weg in weg_per_ip.items():
            c.execute("DELETE FROM pf_tabel WHERE ip=? AND tabel IN (%s)" % ",".join("?" * len(weg)), (ip, *weg))
        kern.mset(c, "vrijhouden", {k: v for k, v in stand.items() if v.get("laatst", 0) >= vandaag and k in vrij})
        c.commit()
        return n
    finally:
        _LUS["fout"] = fout                                      # een geslaagde ronde wist de fout van de vorige
        if eigen:
            c.close()


def start_lus():
    """Start de vrijhoud-lus (1 keer per proces), als V3_VRIJHOUDEN niet 0 is."""
    if _LUS["draait"] or not kern.aan("V3_VRIJHOUDEN", True) or not kern.aan("V3_ACTIES", True):
        return False
    _LUS["draait"] = True

    def lus():
        time.sleep(30)
        while True:
            try:
                vrijhouden_een_keer()
                _LUS["laatst"] = kern.nu()
            except Exception as ex:
                _LUS["fout"] = repr(ex)[:200]
            time.sleep(max(20, kern.EI("V3_VRIJHOUDEN_S", 60)))
    threading.Thread(target=lus, name="inzicht-vrijhouden", daemon=True).start()
    return True


def lus_status():
    return dict(_LUS)


if __name__ == "__main__":
    kern.env_laden()
    import argparse
    from v2 import topo as topomod
    a = argparse.ArgumentParser(description="Geblokkeerde eigen toestellen (Inzicht)")
    a.add_argument("--ip", help="alleen dit toestel")
    a.add_argument("--vrijhouden", action="store_true", help="één ronde vrijhouden")
    args = a.parse_args()
    if args.vrijhouden:
        print(json.dumps({"verwijderd": vrijhouden_een_keer()}))
        sys.exit(0)
    with kern.verbindingen() as (c, c1):
        t = topomod.laad(c, c1, None)
        for d in vaststellen(c, c1, None, t, alleen=args.ip):
            print(f"{d['toestand']:12} {d['ip']:15} {d['naam'][:24]:24} advies {d['advies']:9} — " + ", ".join(m["label"] for m in d["mechanismen"]))
            if args.ip:
                print(json.dumps(d, ensure_ascii=False, indent=1, default=str))
