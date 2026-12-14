# kern/ontdekking — ext55 (WhatsUp Gold fase 3): ontdekking, rollen en kaart. Welke toestellen staan er op je netwerk, wat zijn ze
# (router, switch, AP, server, NAS, camera, printer, IoT, tv, telefoon, pc) en hoe gaat het met hun monitors? Draait in de werker, nooit
# op de GPU, en stuurt zelf geen pakketten.
#   passief.py   elke V5_ONTDEK_INTERVAL_S (standaard 15 min): één inventaris (ont_toestel) uit wat het verslag al verzamelt — de
#                ARP-geschiedenis, de apparaten en aliassen van v1, Omada, de switches en AP's, de inspecteur, SNMP en deze server
#   rollen.py    de rol met zekerheid en redenen; jouw rol wint. De sjablonen geven bewaakte toestellen hun monitors in de bewaking
#                (auto:rol-*): een nieuwe alleen voor een actief toestel (of een dat je zelf liet bewaken); een toestel dat offline gaat,
#                houdt ze (de inventaris blijft)
#   kaart.py     de kaart: firewall → netten → switches en AP's → toestellen, met de staat van hun monitors
#   actief.py    de plaats van de actieve netwerkscan (niet in deze versie: de taak sluit netjes af)
# Instellen (/etc/aiverslag.env): V5_ONTDEK=1 (hoofdschakelaar), de rest in het register (groep 'ontdekking').
import time
import fcntl
import threading

from .. import EI, aan, werkdb
from ..werkdb import uit_js, nu
from . import rollen, passief, kaart as _kaart, actief as _actief
from .rollen import ROLLEN

VERSIE = "55.0"
MAX_LIJST = 2000
VELDEN_ZET = ("rol", "naam", "bewaken", "notitie")
SCAN_RUST_S = 600                                 # 'Nu ontdekken': hoogstens één keer per 10 min


def log(*a):
    passief.log(*a)


# ---------------------------------------------------------------- instellingen
def actief():
    return aan("V5_ONTDEK", True)


def interval():
    return max(300, min(86400, EI("V5_ONTDEK_INTERVAL_S", 900)))


def vergeet_d():
    return max(7, min(3650, EI("V5_ONTDEK_VERGEET_D", 180)))


def _wis_caches():
    _kaart.wis()


def _uur(ts):
    return time.strftime("%H:%M", time.localtime(ts)) if ts else "?"


# ---------------------------------------------------------------- lezen
def _rijen(c):
    rijen = []
    for r in c.execute("SELECT * FROM ont_toestel"):
        r = dict(r)
        r["data"] = uit_js(r.get("data"), {}) or {}
        rijen.append(r)
    return rijen


def _lijstrij(r, per_host, t):
    st = [s for h in (r.get("ip"), r.get("hostname")) if h for s in per_host.get(str(h).lower(), [])]
    rol = r.get("rol") if r.get("rol") in ROLLEN else ""
    return {"id": r["id"], "naam": rollen.weergave(r), "ip": r.get("ip") or "", "vlan": r["vlan"] if r.get("vlan") is not None else "",
            "net": r.get("net") or "", "fabrikant": r.get("fabrikant") or "", "model": r.get("model") or "", "os": r.get("os") or "",
            "rol": rol, "rol_naam": ROLLEN[rol][0] if rol else "", "rol_bron": r.get("rol_bron") or "auto", "rol_zeker": round(r.get("rol_zeker") or 0.0, 2),
            "bewaken": rollen.bewaakt(r), "bewaken_eigen": r.get("bewaken") in (0, 1), "staat": _kaart.slechtste(st), "actief": bool(r.get("actief")),
            "eerst": r.get("eerst") or 0, "laatst": r.get("laatst") or 0, "nieuw": (r.get("eerst") or 0) >= t - 7 * 86400,
            "wisselend": bool(r.get("wisselend")), "draadloos": None if r.get("draadloos") is None else bool(r["draadloos"]), "monitors": len(st)}


def overzicht():
    """GET /api/inzicht/ontdekking: de stand, tellers, rollen, netten, toestellen (≤ 2000) en de laatste rondes."""
    t = nu()
    c = rollen._lees()
    try:
        rijen = _rijen(c)
        per_host = _kaart.monitor_staat(c)
        n_mon = c.execute("SELECT COUNT(*) FROM mon_monitor WHERE id LIKE 'auto:rol-%'").fetchone()[0]
        ont_mon = werkdb.meta_lees(c, "ont_mon", {}) or {}
        laatste = werkdb.meta_lees(c, "ont_laatste", {}) or {}
        scans = [dict(r) for r in c.execute("SELECT id, ts, net, soort, doelen, levend, nieuw, duur_ms, fout, door FROM ont_scan ORDER BY ts DESC LIMIT 20")]
        laatste_scan = c.execute("SELECT MAX(ts) FROM ont_scan WHERE soort='actief'").fetchone()[0]
    finally:
        c.close()
    lijst = [_lijstrij(r, per_host, t) for r in rijen]
    lijst.sort(key=lambda x: (not x["actief"], x["rol"] or "~", x["naam"].lower()))
    try:
        from .. import netwerk
        netten = netwerk.netten()
    except Exception:
        netten = []
    per_net = {}
    for r in rijen:
        per_net[r.get("net")] = per_net.get(r.get("net"), 0) + 1
    for s in scans:
        for k in ("net", "fout", "door"):
            s[k] = s.get(k) or ""
    bereik = _actief.bereik()
    return {"actief": actief(), "versie": VERSIE,
            "stand": {"laatste_ronde": laatste.get("ts"), "laatste_scan": laatste_scan, "bereik": bereik, "icmp": None,
                      "reden": _actief.UITLEG},
            "tellers": {"toestellen": len(lijst), "actief": sum(1 for x in lijst if x["actief"]), "zonder_rol": sum(1 for x in lijst if x["actief"] and not x["rol"]),
                        "bewaakt": sum(1 for x in lijst if x["bewaken"]), "monitors": n_mon, "niet_gemaakt": int(ont_mon.get("niet_gemaakt") or 0),
                        "wisselend": sum(1 for x in lijst if x["wisselend"]), "nieuw_7d": sum(1 for x in lijst if x["nieuw"])},
            "rollen": [{"id": k, "naam": v[0], "icoon": v[1], "standaard_bewaken": k in rollen.bewaak_rollen(),
                        "monitors": rollen.sjabloon_kinderen(k)} for k, v in ROLLEN.items()],
            "netten": [{"net": n["cidr"], "vlan": n.get("tag") if n.get("tag") is not None else "",
                        "naam": passief.schone_naam(n.get("naam"), 60) or n["cidr"], "actief_scannen": False, "laatste_scan": None,
                        "toestellen": per_net.get(n["cidr"], 0)} for n in netten if n.get("cidr")],
            "toestellen": lijst[:MAX_LIJST], "scans": scans}


def _rij(c, tid):
    r = c.execute("SELECT * FROM ont_toestel WHERE id=?", (str(tid or ""),)).fetchone()
    if r is None:
        raise KeyError("onbekend toestel")
    r = dict(r)
    r["data"] = uit_js(r.get("data"), {}) or {}
    return r


def toestel_detail(tid):
    """GET /api/inzicht/ontdekking/toestel?id=: de lijstrij plus MAC (alleen hier), redenen, bronnen, diensten, monitors, wat het sjabloon
    zou maken (en of dat wacht tot het toestel weer gezien wordt), de laatste gebeurtenissen en de plek (AP of switchpoort). KeyError → 404."""
    from .. import bewaking as B
    t = nu()
    c = rollen._lees()
    try:
        r = _rij(c, tid)
        per_host = _kaart.monitor_staat(c)
        diensten = [dict(d) for d in c.execute("SELECT proto, poort, open, product, versie, laatst FROM ont_dienst WHERE toestel=? ORDER BY poort",
                                               (r["id"],))]
        hosts = {str(h).lower() for h in (r.get("ip"), r.get("hostname")) if h}
        mons = []
        for m in c.execute("SELECT m.id, m.naam, m.soort, m.doel, m.aan, s.staat, s.ms, s.sinds FROM mon_monitor m LEFT JOIN mon_staat s ON s.monitor=m.id"
                           " ORDER BY m.naam"):
            if B.host_van(dict(m)) in hosts or str(m["id"]).startswith(f"auto:rol-{r['id']}-"):
                mons.append({"id": m["id"], "naam": m["naam"] or "", "soort": m["soort"], "staat": "uit" if not m["aan"] else (m["staat"] or "onbekend"),
                             "ms": m["ms"], "sinds": m["sinds"]})
        geb = [dict(g) for g in c.execute("SELECT ts, soort, tekst FROM ont_gebeurtenis WHERE toestel=? ORDER BY ts DESC, id DESC LIMIT 20", (r["id"],))]
    finally:
        c.close()
    uit = _lijstrij(r, per_host, t)
    open_ = {d["poort"] for d in diensten if d["open"] and d["proto"] == "tcp"}
    naam = rollen.weergave(r)
    voorstel = [{"kind": s["kind"], "soort": s["soort"], "poort": s["poort"], "naam": (naam + rollen.KINDEREN[s["kind"]][2])[:60]}
                for s in rollen.sjabloon(r.get("rol"), open_, expliciet=r.get("bewaken") == 1)] if rollen.bewaakt(r) else []
    # zoals rollen.monitors: een NIEUWE rolmonitor alleen voor een actief toestel of een dat je zelf liet bewaken; 'wacht' = wat van het
    # voorstel nog niet bestaat, volgt pas als het toestel weer gezien wordt
    al = {m["id"] for m in mons}
    uit["wacht"] = not r.get("actief") and r.get("bewaken") != 1 and any(f"auto:rol-{r['id']}-{s['kind']}" not in al for s in voorstel)
    try:
        from .. import netwerk
        plek = netwerk.plek(ip=r.get("ip"), mac=r.get("mac")) if (r.get("ip") or r.get("mac")) else None
    except Exception:
        plek = None
    snmp = uit_js(r.get("snmp"), {}) or {}
    uit.update({"mac": r.get("mac") or "", "ip6": r.get("ip6") or "", "hostname": r.get("hostname") or "", "firmware": r.get("firmware") or "",
                "intf": r.get("intf") or "", "notitie": r.get("notitie") or "", "naam_eigen": r.get("naam_eigen") or "",
                "rol_eigen": r.get("rol_eigen") or "", "rol_redenen": uit_js(r.get("rol_redenen"), []) or [],
                "bronnen": uit_js(r.get("bronnen"), {}) or {}, "diensten": diensten, "monitors": mons, "voorstel": voorstel, "gebeurtenissen": geb,
                "plek": plek, "snmp": {"engine": bool(snmp.get("engine")), "fabrikant": snmp.get("fabrikant") or None}})
    return uit


# ---------------------------------------------------------------- schrijven
def _bool_of_none(v):
    if v is None or v == "" or (isinstance(v, str) and v.strip().lower() in ("null", "none", "auto", "rol")):
        return None
    if v in (True, 1, "1", "true", "ja", "aan"):
        return 1
    if v in (False, 0, "0", "false", "nee", "uit"):
        return 0
    raise ValueError("bewaken: true, false of null (volgens de rol)")


def toestel_zet(tid, velden, door="web"):
    """POST /api/inzicht/ontdekking/toestel: jouw rol ('' = automatisch), naam (≤ 64, '' = automatisch), bewaken (true/false/null) en
    notitie (≤ 300). Iets anders → ValueError. Geeft toestel_detail (+ 'melding' als de monitors zullen volgen)."""
    velden = dict(velden or {})
    vreemd = [k for k in velden if k not in VELDEN_ZET]
    if vreemd:
        raise ValueError(f"onbekend veld: {str(vreemd[0])[:30]} (alleen rol, naam, bewaken, notitie)")
    zet = {}
    if "rol" in velden:
        rol = str(velden["rol"] or "").strip().lower()
        if rol and rol not in ROLLEN:
            raise ValueError(f"rol: kies uit {', '.join(ROLLEN)} of leeg (automatisch)")
        zet["rol_eigen"] = rol or None
    if "naam" in velden:
        ruw = str(velden["naam"] or "").strip()
        if len(ruw) > 64:
            raise ValueError("naam: hoogstens 64 tekens")
        naam = passief.schone_naam(ruw) if ruw else None
        if ruw and not naam:
            raise ValueError("naam: een naam, geen MAC- of IP-adres")
        zet["naam_eigen"] = naam
    if "bewaken" in velden:
        zet["bewaken"] = _bool_of_none(velden["bewaken"])
    if "notitie" in velden:
        n = str(velden["notitie"] or "").strip()
        if len(n) > 300:
            raise ValueError("notitie: hoogstens 300 tekens")
        zet["notitie"] = passief._ONZICHTBAAR.sub("", n) or None
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            r = c.execute("SELECT * FROM ont_toestel WHERE id=?", (str(tid or ""),)).fetchone()
            if r is None:
                raise KeyError("onbekend toestel")
            r = dict(r)
            t = nu()
            if zet:
                if "naam_eigen" in zet and r.get("naam_eigen") and r["naam_eigen"] != zet["naam_eigen"]:
                    passief._onthoud(c, t, [r["naam_eigen"]])     # je vorige naam: oude detecties en prompts dragen die nog (export)
                c.execute(f"UPDATE ont_toestel SET {', '.join(k + '=?' for k in zet)}, ts=?, door=? WHERE id=?",
                          tuple(zet.values()) + (t, str(door)[:40], r["id"]))
                diensten = {d[0] for d in c.execute("SELECT poort FROM ont_dienst WHERE toestel=? AND open=1 AND proto='tcp'", (r["id"],))}
                passief._rol_en_staat(c, t, r["id"], dict(r, **zet), diensten)
                werkdb.beslis_log(c, "ontdekking", r["id"], "toestel bewaard", data={"door": door, "velden": sorted(zet)})
    finally:
        c.close()
    _wis_caches()
    uit = toestel_detail(tid)
    if "bewaken" in zet or "rol_eigen" in zet:
        uit["melding"] = ("monitors volgen zodra het toestel weer gezien wordt (of zet bewaken op ja)" if uit["wacht"]
                          else "monitors volgen bij de volgende bewakingsronde (binnen 5 min)")
    return uit


def scan_nu(net=None, door="web"):
    """POST /api/inzicht/ontdekking/scan: een ronde nu (hoogstens één per 10 min). De actieve scan zit niet in deze versie: de knop zet
    de passieve ronde in de wachtrij. ValueError: uit, een net dat niet bestaat, of te snel na de vorige."""
    if not actief():
        raise ValueError("de ontdekking staat uit (V5_ONTDEK=0)")
    if _actief.bereik() == "uit":
        raise ValueError("actief scannen staat uit (V5_ONTDEK_ACTIEF=uit)")
    if net:
        try:
            from .. import netwerk
            gekend = {str(n.get("cidr")) for n in netwerk.netten() if n.get("cidr")}
        except Exception:
            gekend = set()
        if str(net).strip() not in gekend:
            raise ValueError("net niet toegestaan")
    t = nu()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            vorig = werkdb.meta_lees(c, "ont_scan_laatst", {}) or {}
            if (vorig.get("ts") or 0) > t - SCAN_RUST_S:
                raise ValueError(f"net gescand om {_uur(vorig['ts'])}; opnieuw na {_uur(vorig['ts'] + SCAN_RUST_S)}")
            werkdb.meta_zet(c, "ont_scan_laatst", {"ts": t, "door": str(door)[:40]})
            werkdb.beslis_log(c, "ontdekking", "scan", "ronde gevraagd", data={"door": door})
    finally:
        c.close()
    from .. import wachtrij
    r = wachtrij.voeg_toe("ontdekking", {"forceer": True}, prio=5, sleutel="ontdekking:nu", bron=door, max_s=120, max_pogingen=1)
    uit = {"taken": 1 if r.get("nieuw") else 0, "netten": [], "melding": _actief.UITLEG}
    uit["werker"] = wachtrij.start()
    return uit


def kaart(alleen_staat=False):
    """GET /api/inzicht/kaart[?alleen=staat] (zie kaart.py)."""
    return _kaart.kaart(alleen_staat)


def monitors(bestaand):
    """Voor bewaking.automatisch(): (lijst rolmonitors, tellers). Alleen lezen. V5_ONTDEK=0 → geen rolmonitors."""
    if not actief():
        return [], {"gemaakt": 0, "niet_gemaakt": 0, "dubbel": 0, "ts": nu()}
    return rollen.monitors(bestaand)


# ---------------------------------------------------------------- de werker
_RONDE = threading.Lock()


def _slot(wacht_s=0):
    """Eén ronde tegelijk, ook tussen processen (flock op ontdekking.lock, zoals de prestaties)."""
    import os
    tot = time.time() + wacht_s
    while True:
        if _RONDE.acquire(blocking=False):
            f = None
            try:
                from .. import run as krun
                f = open(os.path.join(krun.data_map(), "ontdekking.lock"), "w")
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return f
            except OSError:
                if f is not None:
                    f.close()
                _RONDE.release()
        if time.time() >= tot:
            return None
        time.sleep(1)


def _vrij(f):
    try:
        fcntl.flock(f, fcntl.LOCK_UN)
        f.close()
    finally:
        _RONDE.release()


def _taak(taak, ctx):
    if not actief():
        return {"overgeslagen": "V5_ONTDEK=0"}
    a = taak.get("args") or {}
    slot = _slot(60 if a.get("forceer") else 0)
    if slot is None:
        return {"overgeslagen": "er loopt al een ronde"}
    try:
        r = passief.ronde(ctx=ctx)
    finally:
        _vrij(slot)
    _wis_caches()
    return r


def werk_handlers():
    return {"ontdekking": _taak, "ontdekking_scan": _actief.taak}


def werk_plan(nu_ts):
    """Eén passieve ronde per blok van V5_ONTDEK_INTERVAL_S (eenmalig per sleutel): prio 7, max 120 s."""
    if not actief():
        return []
    from .. import wachtrij
    blok = int(nu_ts // interval())
    r = wachtrij.voeg_toe("ontdekking", {}, sleutel=f"ontdekking:{blok}", prio=7, bron="timer", max_s=120, eenmalig=True, max_pogingen=1)
    return ["ontdekking"] if r["nieuw"] else []


def opruimen(nu_ts):
    """Bewaren: een toestel dat V5_ONTDEK_VERGEET_D dagen (180) niet gezien werd, een wisselend na 14 dagen (met jouw rol, naam, keuze of
    notitie ook pas na V5_ONTDEK_VERGEET_D); zijn diensten mee; gesloten diensten na 30 dagen. ont_scan en ont_gebeurtenis: 90 dagen
    (werkdb.BEWAAR). De passieve ronde maakt niet opnieuw aan wat hier al weg zou gaan."""
    t = int(nu_ts)
    jij = "(rol_eigen IS NOT NULL OR naam_eigen IS NOT NULL OR bewaken IS NOT NULL OR notitie IS NOT NULL)"
    waar = ((f"actief=0 AND COALESCE(laatst, eerst, 0) < ? AND (wisselend=0 OR {jij})", (t - vergeet_d() * 86400,)),
            (f"actief=0 AND COALESCE(laatst, eerst, 0) < ? AND wisselend=1 AND NOT {jij}", (t - passief.WISSEL_D * 86400,)))
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            # hun namen onthouden: een open detectie of een prompt draagt ze nog (de export maskeert ze, zie passief._onthoud)
            passief._onthoud(c, t, [n for w, a in waar for r in c.execute(f"SELECT naam, naam_eigen, hostname FROM ont_toestel WHERE {w}", a)
                                    for n in r])
            weg = sum(c.execute(f"DELETE FROM ont_toestel WHERE {w}", a).rowcount for w, a in waar)
            d = c.execute("DELETE FROM ont_dienst WHERE toestel NOT IN (SELECT id FROM ont_toestel)").rowcount
            d += c.execute("DELETE FROM ont_dienst WHERE open=0 AND COALESCE(laatst, 0) < ?", (t - 30 * 86400,)).rowcount
    finally:
        c.close()
    _wis_caches()
    return {"toestellen": weg, "diensten": d}


# ---------------------------------------------------------------- de analist
def voor_analist(waarde):
    """Voor het gereedschap 'inventaris': per toestel naam, rol (+ zekerheid), IP, VLAN, fabrikant, model, os, open diensten en de staat
    van zijn monitors — nooit een MAC. 'alles' (of leeg): de actieve toestellen; anders een naam, IP of rol. Hoogstens 25 toestellen."""
    w = str(waarde or "").strip().lower()
    o = overzicht()
    rij = o["toestellen"]
    if w in ("", "alles", "status"):
        rij = [x for x in rij if x["actief"]]
    elif w in ROLLEN or w in {v[0].lower() for v in ROLLEN.values()}:
        rol = w if w in ROLLEN else next(k for k, v in ROLLEN.items() if v[0].lower() == w)
        rij = [x for x in rij if x["rol"] == rol]
    else:
        rij = [x for x in rij if x["ip"] == w or w in x["naam"].lower()]
    c = rollen._lees()
    try:
        diensten = {}
        for d in c.execute("SELECT toestel, poort FROM ont_dienst WHERE open=1 ORDER BY poort"):
            diensten.setdefault(d["toestel"], []).append(str(d["poort"]))
    finally:
        c.close()
    feiten = []
    for x in rij[:25]:
        zeker = round(x["rol_zeker"] * 100)
        bron = "jouw keuze" if x["rol_bron"] == "jij" else f"zeker {zeker} %"
        d = [f"toestel {x['naam']}" + (f" ({x['ip']})" if x["ip"] and x["ip"] != x["naam"] else ""),
             f"rol {x['rol_naam']} ({bron})" if x["rol"] else "geen rol"]
        if x["vlan"] != "":
            d.append(f"VLAN {x['vlan']}")
        for k in ("fabrikant", "model", "os"):
            if x[k]:
                d.append(f"{k} {x[k]}")
        if diensten.get(x["id"]):
            d.append("open: " + ", ".join(diensten[x["id"]][:8]))
        d.append(f"monitors: {x['staat']}" if x["monitors"] else "geen monitors")
        if not x["actief"]:
            d.append("niet actief (laatst " + time.strftime("%d/%m", time.localtime(x["laatst"])) + ")" if x["laatst"] else "niet actief")
        feiten.append({"tekst": "; ".join(d)[:300], "ts": x["laatst"] or None})
    if not rij and w not in ("", "alles", "status"):
        # de waarde achteraan, nooit vlak vóór een ':' (een MAC daar ontsnapte aan de anonimisering)
        feiten.append({"tekst": f"geen toestel met die naam, dat IP of die rol in de inventaris: '{w[:60]}'"})
    t = o["tellers"]
    return {"samenvatting": f"{t['toestellen']} toestellen in de inventaris ({t['actief']} actief, {t['zonder_rol']} zonder rol); {len(rij)} gevonden"[:300],
            "feiten": feiten[:25]}


# ---------------------------------------------------------------- Stappenplan (fase U)
def _rij_sp(id_, tekst, stand, detail=None, link="#kaart"):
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
        return _rij_sp(id_, tekst, "onbekend", f"kon niet nagaan: {type(ex).__name__}: {ex}"[:200])


def stappen():
    """De rijen van fase U in het Stappenplan (_rij-vorm van kern/stappenplan.py), elk los van de andere."""
    if not actief():
        return [_rij_sp("u_ronde", "De ontdekking voegt elke 15 min samen wat het netwerk al weet", "nvt", "uit (V5_ONTDEK=0)")]

    def lees():
        c = rollen._lees()
        try:
            return (werkdb.meta_lees(c, "ont_laatste", {}) or {}, werkdb.meta_lees(c, "ont_mon", {}) or {},
                    c.execute("SELECT COUNT(*), SUM(actief), SUM(CASE WHEN actief=1 AND rol IS NULL THEN 1 ELSE 0 END) FROM ont_toestel").fetchone())
        finally:
            c.close()

    def ronde():
        tekst = "De ontdekking voegt elke 15 min samen wat het netwerk al weet"
        laatste, _, n = lees()
        ts = laatste.get("ts") or 0
        if not ts:
            return _rij_sp("u_ronde", tekst, "open", "nog geen ronde: de werker doet de eerste binnen 15 min na de installatie")
        oud = nu() - ts
        if oud > 3 * interval():
            return _rij_sp("u_ronde", tekst, "let_op", f"laatste ronde {oud // 60} min geleden: draait de werker (aiverslag-werker.timer)?")
        return _rij_sp("u_ronde", tekst, "ok", f"{n[0] or 0} toestellen, {n[1] or 0} actief; laatste ronde {_uur(ts)}"
                       + (f" — niet gelezen: {laatste['fout']}" if laatste.get("fout") else ""))

    def icmp():
        tekst = "ICMP mag (ping_group_range) voor de netwerkscan"
        return _rij_sp("u_icmp", tekst, "nvt", "uit (V5_ONTDEK_ACTIEF=uit)" if _actief.bereik() == "uit" else _actief.UITLEG)

    def scan():
        tekst = f"De netwerkscan liep (alleen {_actief.bereik()})"
        return _rij_sp("u_scan", tekst, "nvt", _actief.UITLEG + "; de firewall wordt niet overgestoken")

    def rol():
        tekst = "Elk actief toestel heeft een rol"
        _, _, n = lees()
        if not n[0]:
            return _rij_sp("u_rollen", tekst, "open", "nog geen toestellen: de eerste ronde volgt binnen 15 min")
        return _rij_sp("u_rollen", tekst, "ok", f"{n[2] or 0} zonder rol; geef ze er een in 🗺️ Kaart › Inventaris")

    def mon():
        tekst = "Bewaakte toestellen hebben hun monitors"
        _, m, _ = lees()
        if (m.get("niet_gemaakt") or 0) > 0:
            return _rij_sp("u_monitors", tekst, "let_op", f"{m.get('gemaakt', 0)} gemaakt, {m['niet_gemaakt']} niet gemaakt: V5_ONTDEK_MAX_MON "
                           f"({rollen.max_mon()}) is bereikt", "#instellingen")
        if not m.get("ts"):
            return _rij_sp("u_monitors", tekst, "open", "nog geen bewakingsronde sinds de ontdekking", "#bewaking")
        return _rij_sp("u_monitors", tekst, "ok", f"{m.get('gemaakt', 0)} rolmonitors", "#bewaking")

    return [_veilig("u_ronde", "De ontdekking voegt elke 15 min samen wat het netwerk al weet", ronde),
            _veilig("u_icmp", "ICMP mag (ping_group_range) voor de netwerkscan", icmp),
            _veilig("u_scan", "De netwerkscan liep", scan),
            _veilig("u_rollen", "Elk actief toestel heeft een rol", rol),
            _veilig("u_monitors", "Bewaakte toestellen hebben hun monitors", mon)]
