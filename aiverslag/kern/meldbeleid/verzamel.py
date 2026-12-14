# kern/meldbeleid/verzamel.py — ext59: per bron de open problemen lezen (alleen lezen: de producenten veranderen niet) en ze als
# signalen doorgeven, met de volledige set bekende sleutels bij verse gegevens (besluit 15). Elke verzamelaar geeft (lijst, sleutels):
# sleutels None = niet vers of fout, en dan opent of sluit de meldkern niets op basis van die ronde.
#   bewaking   mon_staat ⨝ mon_monitor: neer = open; onbereikbaar houdt een open melding open (de kinderen staan in de tekst van de
#              ouder); op/waarschuwing = opgelost; onderhoud/onbekend = geen uitspraak; uit = sluiten zonder opgelost-bericht (besluit 14).
#              Ernst uit de rol van het toestel (besluit 5).
#   prestaties prs_staat.drempels: actief = open, anders opgelost (de hysterese van ext54 blijft gelden).
#   netwerk    inzicht.db detectie (ro), soort IN netwerk.detect.TOESTAND: open (en vers) = open, opgelost = opgelost (besluit 2).
# configuratie en ai zijn berichtbronnen (besluit 3): geen verzamelaar; syslog en trap roept kern/passief zelf aan.
import ipaddress
import os
import sqlite3
from urllib.parse import urlsplit

from .. import E, EI, werkdb
from .model import schoon_uit

ROL_HOOG = ("router", "firewall", "switch", "ap")
ROL_MIDDEN = ("server", "nas", "hypervisor")
NET_ERNST = {"net_ap_weg": "hoog", "net_poort_weg": "hoog", "net_poe_budget": "midden", "net_rogue": "midden", "net_dubbel": "midden"}


def MB():
    from .. import meldbeleid
    return meldbeleid


def _vers(ts, interval, nu):
    return bool(ts) and ts >= nu - 3 * interval - 120   # zoals bewaking.detect.vers


def _ip(x):
    try:
        a = ipaddress.ip_address(str(x or "").strip("[]"))
        return str(getattr(a, "ipv4_mapped", None) or a)
    except ValueError:
        return None


def toestellen(c):
    """ont_toestel per IP en per naam (hostname, naam_eigen, naam; kleine letters): {sleutel: {ip, rol}}."""
    uit = {}
    try:
        rijen = c.execute("SELECT ip, hostname, naam, naam_eigen, rol, rol_eigen FROM ont_toestel WHERE COALESCE(actief, 1)=1").fetchall()
    except sqlite3.Error:
        return uit
    for r in rijen:
        v = {"ip": r["ip"], "rol": (r["rol_eigen"] or r["rol"] or "").lower() or None}
        for k in (r["ip"], r["hostname"], r["naam_eigen"], r["naam"]):
            if k:
                uit.setdefault(str(k).lower(), v)
    return uit


def _opn_host():
    try:
        return (urlsplit(E("OPN_URL", "") or "").hostname or "").lower()
    except ValueError:
        return ""


def ernst_rol(host, ont, opn=None):
    """Besluit 5: router/firewall/switch/ap en het doel van OPN_URL hoog; server/nas/hypervisor midden; camera en de rest laag;
    geen gekoppeld toestel midden. Geeft (ernst, rol)."""
    h = str(host or "").lower()
    if h and h == (opn if opn is not None else _opn_host()):
        return "hoog", (ont.get(h) or {}).get("rol") or "firewall"
    t = ont.get(h)
    if not t:
        return "midden", None
    rol = t.get("rol")
    if rol in ROL_HOOG:
        return "hoog", rol
    if rol in ROL_MIDDEN:
        return "midden", rol
    return "laag", rol


# ---------------------------------------------------------------- bewaking
def _hhmm(ts):
    import time as _t
    try:
        return _t.strftime("%d/%m %H:%M", _t.localtime(int(ts)))
    except (TypeError, ValueError, OverflowError):
        return "?"


def bewaking(c, nu):
    """ext63 (minder troep): een monitor die langer dan V5_BEWAKING_LANG_U plat ligt, sluit stil ('langdurig'; bewaking.lang_plat());
    monitors die binnen V5_BEWAKING_SAMEN_S na elkaar plat gingen (minstens V5_BEWAKING_SAMEN_N, zonder ouder die het al uitlegt) worden één
    melding 'n toestellen tegelijk plat' met sleutel samen:<eerste sinds>; hun eigen meldingen sluiten stil ('samengevoegd')."""
    from .. import bewaking as B
    if not B.actief():
        return [], None
    laatste = werkdb.meta_lees(c, "bw_laatste", {}) or {}
    if not _vers(laatste.get("ts"), B.interval(), nu):
        return [], None
    mons = [dict(r) for r in c.execute("SELECT m.*, s.staat, s.sinds, s.fout, s.reden FROM mon_monitor m LEFT JOIN mon_staat s"
                                       " ON s.monitor=m.id")]
    ont, opn = toestellen(c), _opn_host()
    open_rijen = {r["sleutel"] for r in c.execute("SELECT sleutel FROM mb_melding WHERE bron='bewaking' AND staat<>'opgelost'")}
    kinderen = {}
    for m in mons:
        if m.get("staat") == "onbereikbaar":
            ouder = m.get("ouder") if m.get("ouder") not in (None, "", "-") else m.get("ouder_auto")
            kinderen.setdefault(ouder, []).append(m.get("naam") or m["id"])
    mb = MB()
    lang = B.lang_u() * 3600
    # gelijktijdige uitval: de monitors die nu neer zijn (en nog niet langdurig), op volgorde van sinds, in groepjes waarin elke
    # volgende binnen samen_s na de vorige plat ging
    groep_van = {}
    if mb.samen_s():
        neer = sorted((m for m in mons if m.get("aan") and m.get("staat") == "neer" and m.get("sinds")
                       and not (lang and nu - int(m["sinds"]) > lang)), key=lambda m: int(m["sinds"]))
        groepjes, cur = [], []
        for m in neer:
            if cur and int(m["sinds"]) - int(cur[-1]["sinds"]) > mb.samen_s():
                groepjes.append(cur)
                cur = []
            cur.append(m)
        if cur:
            groepjes.append(cur)
        # een open groepsmelding houdt haar sleutel zolang er één van haar leden in de nieuwe groep zit (komt de eerste terug op,
        # dan verandert 'sinds' van de groep, maar het blijft dezelfde storing: geen tweede melding)
        bestaand = []
        for r in c.execute("SELECT sleutel, data FROM mb_melding WHERE bron='bewaking' AND staat<>'opgelost' AND sleutel LIKE 'samen:%'"):
            leden = set((werkdb.uit_js(r["data"], {}) or {}).get("leden") or [])
            bestaand.append((r["sleutel"], leden))
        for g in groepjes:
            if len(g) >= mb.samen_n():
                ids = {m["id"] for m in g}
                gs = next((sl for sl, leden in bestaand if leden & ids), None) or f"samen:{int(g[0]['sinds'])}"
                for m in g:
                    groep_van[m["id"]] = (gs, g)
    lijst, extra_sleutels, gemeld = [], [], set()
    for m in mons:
        mid, st = m["id"], m.get("staat")
        host = B.host_van(m)
        if not m.get("aan") or st == "uit":
            lijst.append({"sleutel": mid, "open_": False, "data": {"reden": "uitgezet"}})
            continue
        if st == "neer" and lang and m.get("sinds") and nu - int(m["sinds"]) > lang:
            dagen = (nu - int(m["sinds"])) / 86400
            lijst.append({"sleutel": mid, "open_": False, "data": {"reden": "langdurig", "notitie":
                          f"al {dagen:.0f} dagen plat: zet de monitor uit of pas de proef aan" if dagen >= 2 else
                          "al meer dan een dag plat: zet de monitor uit of pas de proef aan"}})
            continue
        if st == "neer" and mid in groep_van:
            gs, g = groep_van[mid]
            lijst.append({"sleutel": mid, "open_": False, "data": {"reden": "samengevoegd", "notitie": f"zie de melding {gs}"}})
            if gs in gemeld:
                continue
            gemeld.add(gs)
            extra_sleutels.append(gs)
            ernsten = [ernst_rol(B.host_van(x), ont, opn)[0] for x in g]
            ernst = "hoog" if "hoog" in ernsten else "midden" if "midden" in ernsten else "laag"
            namen = [x.get("naam") or x["id"] for x in g]
            groepen = sorted({x.get("groep") for x in g if x.get("groep")})
            hosts = sorted({x.get("ouder_auto") or x.get("ouder") for x in g if x.get("ouder_auto") or x.get("ouder")} - {"-"})
            tekst = (f"{len(g)} monitors gingen binnen {int(g[-1]['sinds']) - int(g[0]['sinds'])} s na elkaar plat: "
                     + ", ".join(namen[:12]) + (", …" if len(namen) > 12 else "")
                     + ("\nZelfde groep: " + ", ".join(groepen[:4]) if len(groepen) == 1 else "")
                     + "\nWaarschijnlijk één oorzaak (host, VLAN, switch of stroom): kijk eerst daar.")
            lijst.append({"sleutel": gs, "open_": True, "titel": f"{len(g)} toestellen tegelijk plat (sinds {_hhmm(g[0]['sinds'])})",
                          "tekst": tekst, "ernst": ernst, "toestel": None, "groep": groepen[0] if len(groepen) == 1 else None,
                          "rol": None, "link": "#bewaking", "data": {"samen": namen[:50], "leden": [x["id"] for x in g][:200],
                                                                   "host": hosts[0] if len(hosts) == 1 else None}})
            continue
        if st == "neer":
            ernst, rol = ernst_rol(host, ont, opn)
            kind = kinderen.get(mid) or []
            tekst = schoon_uit(m.get("fout") or m.get("reden") or "", 300)
            if kind:
                tekst += ("\n" if tekst else "") + f"+{len(kind)} monitors onbereikbaar: {', '.join(kind[:5])}" + (", …" if len(kind) > 5 else "")
            lijst.append({"sleutel": mid, "open_": True, "titel": f"{m.get('naam') or mid} ligt plat", "tekst": tekst, "ernst": ernst,
                          "toestel": (ont.get(host) or {}).get("ip") or host or None, "groep": m.get("groep"), "rol": rol, "link": "#bewaking",
                          "data": {"monitors_onbereikbaar": len(kind), "host": host}})
        elif st == "onbereikbaar" and mid in open_rijen:
            lijst.append({"sleutel": mid, "open_": True})
        elif st in ("op", "waarschuwing"):
            lijst.append({"sleutel": mid, "open_": False})
        # onderhoud, onbekend, onbereikbaar zonder open melding: geen uitspraak
    # een groepsmelding waarvan geen enkele monitor nog plat is: opgelost (met opgelost-bericht als het beleid dat wil)
    for sl in open_rijen:
        if str(sl).startswith("samen:") and sl not in gemeld:
            lijst.append({"sleutel": sl, "open_": False})
    return lijst, [m["id"] for m in mons] + extra_sleutels + [sl for sl in open_rijen if str(sl).startswith("samen:")]


# ---------------------------------------------------------------- prestaties
def _prs_titel(e, k, naam, eenh):
    """ext63: de piek staat in de titel (die verandert niet meer bij elke ronde); daalt de waarde al, dan staat 'nu …' erachter.
    Vroeger: "CPU op Proxmox: 30.8% (grens 90%)" — de dalende waarde van een drempel die nog in zijn hysterese zat."""
    w, piek = e.get("waarde"), e.get("piek")
    hoog = w
    try:
        if piek is not None and (w is None or float(piek) > float(w)):
            hoog = piek
    except (TypeError, ValueError):
        pass
    titel = f"{e.get('label') or k} op {naam}: {hoog}{eenh} (grens {e.get('grens')}{eenh})"
    try:
        if w is not None and float(w) < float(e.get("grens") or 0):
            titel += f", nu {w}{eenh} (zakt)"
    except (TypeError, ValueError):
        pass
    return titel


def prestaties(c, nu):
    from .. import prestaties as P
    if not P.actief():
        return [], None
    st = werkdb.meta_lees(c, "prs_laatste", {}) or {}
    if not _vers(st.get("ts"), P.interval(), nu):
        return [], None
    toestel = {r["id"]: dict(r) for r in c.execute("SELECT id, naam, adres, groep FROM prs_toestel")}
    lijst, sleutels = [], []
    for r in c.execute("SELECT toestel, drempels FROM prs_staat"):
        tid = r["toestel"]
        t = toestel.get(tid) or {}
        for k, e in (werkdb.uit_js(r["drempels"], {}) or {}).items():
            if not isinstance(e, dict):
                continue
            sl = f"{tid}:{k}"
            sleutels.append(sl)
            if not e.get("actief"):
                lijst.append({"sleutel": sl, "open_": False})
                continue
            eenh = "%" if e.get("soort") == "pct" else " fouten/min"
            ernst = "hoog" if k.startswith("schijf:") and (e.get("waarde") or 0) >= 95 else "midden"
            naam = t.get("naam") or tid
            lijst.append({"sleutel": sl, "open_": True, "ernst": ernst, "link": "#prestaties", "groep": t.get("groep"),
                          "titel": _prs_titel(e, k, naam, eenh),
                          "toestel": _ip(t.get("adres")) or naam, "data": {"host": naam}})
    return lijst, sleutels


# ---------------------------------------------------------------- netwerk (inzicht.db, alleen lezen)
def _inzicht():
    from .. import vroeg, OPSLAG
    p = os.path.join(vroeg("AIV_DATA") or OPSLAG, "inzicht.db")
    if not os.path.exists(p):
        raise FileNotFoundError("inzicht.db")
    c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
    c.row_factory = sqlite3.Row
    return c


def netwerk(c, nu):
    from ..netwerk import detect as D
    try:
        iv = max(60, EI("V5_NETWERK_INTERVAL_S", 300))
        ic = _inzicht()
    except FileNotFoundError:
        return [], None
    try:
        q = ",".join("?" * len(D.TOESTAND))
        rijen = ic.execute(f"SELECT sleutel, soort, dev, doel, titel, laatst, status FROM detectie WHERE soort IN ({q})", D.TOESTAND).fetchall()
    finally:
        ic.close()
    lijst, sleutels = [], []
    for r in rijen:
        sleutels.append(r["sleutel"])
        if r["status"] == "opgelost":
            lijst.append({"sleutel": r["sleutel"], "open_": False})
        elif r["status"] == "open" and _vers(r["laatst"], iv, nu):
            lijst.append({"sleutel": r["sleutel"], "open_": True, "titel": r["titel"] or r["soort"], "ernst": NET_ERNST.get(r["soort"], "laag"),
                          "toestel": _ip(r["dev"]) or r["dev"] or None, "link": "#netwerk", "data": {"soort": r["soort"], "host": r["dev"]}})
        # open maar niet vers: geen uitspraak (besluit 2)
    return lijst, sleutels


VERZAMELAARS = {"bewaking": bewaking, "prestaties": prestaties, "netwerk": netwerk}


def alles(nu):
    """Alle verzamelaars, elk apart (een fout zet bronnen[x].fout en laat de andere door). Geeft {bron: {vers, fout, n}}."""
    mb = MB()
    uit = {}
    aan_ = mb.bronnen_aan()
    for bron, f in VERZAMELAARS.items():
        if bron not in aan_:
            uit[bron] = {"vers": None, "fout": None, "n": 0, "aan": False}
            continue
        try:
            c = werkdb.verbind(schrijven=False)
            try:
                lijst, sleutels = f(c, nu)
            finally:
                c.close()
            if lijst or sleutels is not None:
                mb.signalen(bron, lijst, sleutels, nu=nu)
            uit[bron] = {"vers": sleutels is not None, "fout": None, "n": sum(1 for x in lijst if x.get("open_")), "aan": True}
        except Exception as ex:
            mb.log(f"bron {bron}:", type(ex).__name__)
            uit[bron] = {"vers": False, "fout": type(ex).__name__, "n": 0, "aan": True}
    return uit
