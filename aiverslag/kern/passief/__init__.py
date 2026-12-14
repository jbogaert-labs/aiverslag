# kern/passief — ext59: passieve monitors. Syslogregels (de bestanden in SYSLOG_DIR tegen ingebouwde en eigen regels) en een
# SNMP-trap-ontvanger (v1/v2c), beide in de residente meldwachter (aiverslag-meldwachter.service). Ze roepen alleen
# kern.meldbeleid.signaal()/signalen() en escalatie.tik() aan; naar toestellen, rsyslog of de firewall wordt nooit geschreven.
#   ingebouwd.py   puur: de ingebouwde syslog- en trapregels (§8.3, §9.5, besluiten 2, 7, 8, 52)
#   regeldef.py    puur: een regel valideren (JSON → dict of ValueError) en de ingebouwde regels met hun aanpassingen samenvoegen
#   regex.py       veilige regex: regex_risico + hoogstens één onbegrensde kwantor + een proef in een apart proces (besluit 34)
#   veilig.py      veilig_voorbeeld(): een logregel of varbindwaarde zonder geheimen of wachtwoorden (besluit 33)
#   syslog.py      de regelmotor: eigen cursor, lezen met ipanalyse.verzamel.lees_bestand(direct=True), tellen op regeltijd, herstel
#   trapnamen.py   puur: namen zonder MIB's, varbinds leesbaar
#   trap.py        de ontvanger: filter, grenzen, community, opslag (pas_trap), trapregels → signaal()
#   meldwachter.py de residente lus: trap (thread), syslog (10 s), escalatie (30 s), hartslag, nette stop op SIGTERM
#   eenheid.py     puur: de systemd-units (dienst en socket) en de poortproef voor de installer
#   __main__.py    python -m kern.passief meldwachter | proef | trap-test | trapproef | status
# Instellen: V5_PAS_SYSLOG, V5_TRAP en de rest in het register (groep 'meldbeleid'). Toestand in werk.db: pas_bron ('syslog', 'trap',
# 'meldwachter'), pas_regel (eigen regels en aanpassingen van ingebouwde), pas_treffer, pas_trap.
import os
import re
import sys
import ipaddress
import sqlite3

from .. import E, EI, aan, OPSLAG, werkdb
from ..werkdb import js, uit_js

VERSIE = "59.0"
TRAP_STANDAARDPOORT = 162
SYSLOG_TIP = ("De meldwachter moet SYSLOG_DIR kunnen lezen: de installer geeft aiverslag-meldwachter.service de groep adm als SYSLOG_DIR "
              "bestaat. Bestaat de map pas later, herinstalleer dan, of zet met sudo systemctl edit aiverslag-meldwachter.service onder "
              "[Service] de regel SupplementaryGroups=adm.")
TRAP_TIP = ("Zet V5_TRAP=1 en V5_TRAP_COMMUNITY in /etc/aiverslag.env en herinstalleer; laat je toestellen traps sturen naar deze server "
            "en laat UDP 162 door in de firewall. Het verslag past niets aan op je toestellen of je firewall.")
COMMUNITY_TIP = ("Zet V5_TRAP_COMMUNITY in /etc/aiverslag.env en herstart de meldwachter (sudo systemctl restart aiverslag-meldwachter): "
                 "zonder community is elke trap ongecontroleerd en opent of sluit hij nooit een melding.")
HERSTART_TIP = ("De meldwachter leest /etc/aiverslag.env alleen bij zijn start: sudo systemctl restart aiverslag-meldwachter (een herstart "
                "van aiverslag-web is niet genoeg).")
STOP_TIP = "Stoppen: sudo systemctl stop aiverslag-trap.socket aiverslag-meldwachter.service"
MAX_REGELS_ACTIEF = 50                 # ingebouwd + eigen, samen (§8.2)


def log(*a):
    print("kern.passief:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen (register, groep 'meldbeleid')
def _getal(k, d, lo, hi):
    return max(lo, min(hi, EI(k, d)))


def syslog_aan():
    return aan("V5_PAS_SYSLOG", True)


def syslog_s():
    return _getal("V5_PAS_SYSLOG_S", 10, 5, 300)


def syslog_max_regels():
    return _getal("V5_PAS_SYSLOG_MAX_REGELS", 50000, 1000, 1000000)


def bewaar_d():
    return _getal("V5_PAS_BEWAAR_D", 30, 7, 400)


def syslog_dir():
    return E("SYSLOG_DIR", "/var/log/remote") or "/var/log/remote"


def trap_aan():
    return aan("V5_TRAP", False)


def trap_poort():
    """V5_TRAP_POORT: 0 = alleen de systemd-socket; anders 1024–65535 (een bevoorrechte poort kan de dienst zelf niet binden)."""
    p = EI("V5_TRAP_POORT", 0)
    return p if 1024 <= p <= 65535 else 0


def trap_van():
    """V5_TRAP_VAN als netwerken (ongeldige stukken genegeerd); leeg = [] (dan alleen privé-adressen en loopback)."""
    uit = []
    for x in re.split(r"[,;\s]+", E("V5_TRAP_VAN", "") or ""):
        x = x.strip()
        if not x:
            continue
        try:
            n = ipaddress.ip_network(x, strict=False)
        except ValueError:
            continue
        if n.version == 6 and n.prefixlen >= 96 and n.network_address.ipv4_mapped:
            n = ipaddress.ip_network(f"{n.network_address.ipv4_mapped}/{n.prefixlen - 96}")
        uit.append(n)
    return uit


def trap_onbekend():
    w = (E("V5_TRAP_ONBEKEND", "tel") or "tel").strip().lower()
    return w if w in ("tel", "bewaar") else "tel"


def trap_per_min():
    return _getal("V5_TRAP_PER_MIN", 60, 1, 6000)


def trap_v1():
    return aan("V5_TRAP_V1", True)


def _communities():
    """De toegelaten communities als bytes (nooit loggen, nooit bewaren, nooit in een antwoord)."""
    return [x.strip().encode("utf-8") for x in (E("V5_TRAP_COMMUNITY", "") or "").split(",") if x.strip()]


def community_ingesteld():
    return bool(_communities())


def instellingen():
    """Voor de GUI en het Stappenplan: zonder community of adressen (V5_TRAP_VAN is gevoelig: alleen het aantal)."""
    return {"syslog": syslog_aan(), "syslog_s": syslog_s(), "syslog_max_regels": syslog_max_regels(), "bewaar_d": bewaar_d(),
            "trap": trap_aan(), "trap_poort": trap_poort(), "trap_van_n": len(trap_van()), "trap_onbekend": trap_onbekend(),
            "trap_per_min": trap_per_min(), "trap_v1": trap_v1(), "community": community_ingesteld()}


# ---------------------------------------------------------------- pas_bron
def bron_lees(c, id_):
    r = c.execute("SELECT * FROM pas_bron WHERE id=?", (id_,)).fetchone()
    if not r:
        return None
    d = dict(r)
    d["cursor"] = uit_js(d.get("cursor"), {}) or {}
    d["data"] = uit_js(d.get("data"), {}) or {}
    return d


def bron_zet(c, id_, status, ts, laatst_ok=None, fout=None, tip=None, cursor=None, data=None):
    """Eén upsert van pas_bron (de aanroeper kiest de transactie). laatst_ok None = de oude waarde houden."""
    c.execute("INSERT INTO pas_bron(id, ts, laatst_ok, status, fout, tip, cursor, data) VALUES(?,?,?,?,?,?,?,?) "
              "ON CONFLICT(id) DO UPDATE SET ts=excluded.ts, laatst_ok=COALESCE(excluded.laatst_ok, pas_bron.laatst_ok), "
              "status=excluded.status, fout=excluded.fout, tip=excluded.tip, cursor=COALESCE(excluded.cursor, pas_bron.cursor), "
              "data=excluded.data", (id_, int(ts), laatst_ok, status, fout, tip, js(cursor) if cursor is not None else None,
                                     js(data if data is not None else {})))


# ---------------------------------------------------------------- een bron die uitgezet werd (besluit 60)
BRON_UIT = "bron uit"


def bron_uit_lijst(bron, open_):
    """De signalen die de open sleutels van een uitgezette bron sluiten: alleen wat gemeld werd (een proefsleutel wordt alleen vergeten),
    met reden en opgelost_door 'bron uit' (GEEN_OPGELOST: geen opgelost-bericht)."""
    uit = []
    for sl, o in (open_ or {}).items():
        if not isinstance(o, dict) or not o.get("gemeld", True):
            continue
        d = {"opgelost_door": BRON_UIT, "reden": BRON_UIT, "regel": o.get("regel")}
        if o.get("host"):
            d["host"] = o["host"]
        if o.get("van"):
            d["van"] = o["van"]
        uit.append({"sleutel": sl, "open_": False, "data": d})
    return uit


def bron_uit_sluiten(bron, nu=None, c=None, status=None, tip=None):
    """De bron (syslog of trap) is bewust uitgezet (V5_PAS_SYSLOG=0, SYSLOG_DIR weg, V5_TRAP=0): de open meldingen sluiten met 'bron uit'
    in één oproep van meldbeleid.signalen, daarna de open toestand in pas_bron leeg (met status, als die gegeven is). Een verouderde bron
    (besluit 53) komt hier nooit. Alleen schrijven als er iets open stond (zuinig, besluit 59); een fout van de meldkern laat de toestand
    staan (de volgende ronde probeert opnieuw). Geeft het aantal gesloten meldingen."""
    nu = int(nu if nu is not None else werkdb.nu())
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        b = bron_lees(c, bron)
        data = dict((b or {}).get("data") or {})
        if not data.get("open"):
            return 0
        lijst = bron_uit_lijst(bron, data["open"])
        if lijst:
            from .. import meldbeleid as MB
            MB.signalen(bron, lijst, None, nu)
        data["open"] = {}
        if "gemeld" in data:
            data["gemeld"] = 0
        with werkdb.transactie(c):
            bron_zet(c, bron, status or b.get("status") or "nvt", nu, None, b.get("fout") if status is None else None,
                     b.get("tip") if status is None else tip, None, data)
        log(f"{bron}: bron uitgezet, {len(lijst)} open melding(en) gesloten")
        return len(lijst)
    finally:
        if eigen:
            c.close()


# ---------------------------------------------------------------- toestellen: hostnaam ↔ IP (besluit 54), gekende afzenders (besluit 51)
def _kaal(naam):
    s = str(naam or "").strip().lower()
    try:
        ipaddress.ip_address(s)
        return s
    except ValueError:
        return s.split(".", 1)[0]


def toestelkaart(c):
    """{'naam': {kale naam → {ip, naam, groep, rol}}, 'ip': {ip → {naam, groep, rol}}} uit ont_toestel (hostname, naam_eigen, naam),
    mon_monitor (doel; de groep) en V5_SNMP_TOESTELLEN. Alleen lezen; elke bron apart (een ontbrekende tabel slaat die over)."""
    namen, ips = {}, {}

    def zet(ip, naam=None, groep=None, rol=None, andere=()):
        try:
            ip = str(ipaddress.ip_address(str(ip).strip("[]")))
        except ValueError:
            return
        x = ips.setdefault(ip, {"naam": None, "groep": None, "rol": None})
        x["naam"] = x["naam"] or naam
        x["groep"] = x["groep"] or groep
        x["rol"] = x["rol"] or rol
        for n in (naam,) + tuple(andere):
            if n:
                namen.setdefault(_kaal(n), {"ip": ip, "naam": x["naam"]})
    try:
        for r in c.execute("SELECT ip, naam_eigen, naam, hostname, rol_eigen, rol FROM ont_toestel WHERE ip IS NOT NULL AND ip != '' "
                           "ORDER BY laatst DESC"):
            zet(r["ip"], r["naam_eigen"] or r["naam"] or r["hostname"], None, r["rol_eigen"] or r["rol"], (r["hostname"], r["naam"]))
    except sqlite3.Error:
        pass
    try:
        for r in c.execute("SELECT naam, doel, soort, groep FROM mon_monitor"):
            d = str(r["doel"] or "")
            if r["soort"] == "http":
                from urllib.parse import urlsplit
                try:
                    d = urlsplit(d).hostname or ""
                except ValueError:
                    d = ""
            d = d.strip("[]").lower()
            try:
                ipaddress.ip_address(d)
                zet(d, None, r["groep"])
            except ValueError:
                if d and _kaal(d) in namen:
                    x = ips.get(namen[_kaal(d)]["ip"])
                    if x is not None and not x["groep"]:
                        x["groep"] = r["groep"]
    except sqlite3.Error:
        pass
    try:
        from ..prestaties import snmp_toestellen
        for t in snmp_toestellen():
            if t.get("adres") and not t.get("fout"):
                zet(t["adres"], t["naam"])
    except Exception:
        pass
    return {"naam": namen, "ip": ips}


# ---------------------------------------------------------------- publieke functies voor de GUI (C), de werker (A) en het Stappenplan (D)
def _verbind():
    return werkdb.verbind(schrijven=False)


def bronstand(c=None):
    """De stand van de passieve bronnen uit pas_bron: [{id, naam, status, ts, laatst_ok, fout, tip, data}] voor syslog, trap en de
    meldwachter (ontbreekt een rij, dan status None). data is de vorm die syslog.py, trap.py en meldwachter.py schrijven, zonder de
    interne open-toestand."""
    eigen = c is None
    c = c or _verbind()
    try:
        uit = []
        for id_, naam in (("syslog", "Syslogregels"), ("trap", "SNMP-traps"), ("meldwachter", "Meldwachter")):
            try:
                b = bron_lees(c, id_)
            except sqlite3.Error:
                b = None
            b = b or {}
            data = {k: v for k, v in (b.get("data") or {}).items() if k not in ("open", "emmers", "gezien", "reeks")}
            uit.append({"id": id_, "naam": naam, "status": b.get("status"), "ts": b.get("ts"), "laatst_ok": b.get("laatst_ok"),
                        "fout": b.get("fout"), "tip": b.get("tip"), "data": data})
        return uit
    finally:
        if eigen:
            c.close()


def regels(c=None, soort=None):
    """Alle regels (ingebouwd met hun aanpassing, en eigen): [{id, soort, ingebouwd, actief, modus, def, treffers_24u, open, aangepast}]."""
    from . import regeldef
    eigen = c is None
    c = c or _verbind()
    try:
        lijst = regeldef.alle(c, soort)
        nu = werkdb.nu()
        tr, op = {}, {}
        try:
            for r in c.execute("SELECT regel, SUM(n) FROM pas_treffer WHERE blok >= ? GROUP BY regel", (nu - 86400,)):
                tr[r[0]] = int(r[1] or 0)
            for r in c.execute("SELECT regel, COUNT(*) FROM pas_trap WHERE ts >= ? AND regel IS NOT NULL GROUP BY regel", (nu - 86400,)):
                tr[r[0]] = tr.get(r[0], 0) + int(r[1] or 0)
        except sqlite3.Error:
            pass
        for b in ("syslog", "trap"):
            try:
                for st in ((bron_lees(c, b) or {}).get("data") or {}).get("open", {}).values():
                    if st.get("gemeld"):
                        op[st.get("regel")] = op.get(st.get("regel"), 0) + 1
            except (sqlite3.Error, AttributeError):
                pass
        for x in lijst:
            x["treffers_24u"] = tr.get(x["id"], 0)
            x["open"] = op.get(x["id"], 0)
        return lijst
    finally:
        if eigen:
            c.close()


def regel_bewaar(def_, id_=None, soort="syslog", door="gui", ip=None, ua=None):
    """Een eigen regel maken of wijzigen, of een ingebouwde aanpassen (alleen modus/actief, ernst, drempel, venster_min, herstel_min en
    hosts). Valideert (ValueError met een Nederlandse tekst, ook bij een onveilig patroon) en geeft {ok, regel, waarschuwingen}."""
    from . import regeldef
    c = werkdb.verbind()
    try:
        return regeldef.bewaar(c, def_, id_, soort, door, ip, ua)
    finally:
        c.close()


def regel_wis(id_, door="gui", ip=None, ua=None):
    """Een eigen regel wissen, of een ingebouwde terugzetten naar de standaard. Geeft {ok, teruggezet}; ValueError bij een onbekend id."""
    from . import regeldef
    c = werkdb.verbind()
    try:
        return regeldef.wis(c, id_, door, ip, ua)
    finally:
        c.close()


def proef(patroon, hosts=None, prog=None, hoofdletters=False):
    """POST meldbeleid/regel/proef: het patroon (veilig, §8.4) tegen de laatste ≤ 2000 regels per bestand (≤ 10 bestanden), in een apart
    proces met een harde grens van 3 s. Geeft {ok, fout?, treffers, bestanden, voorbeelden: [≤ 5]} (voorbeelden geredigeerd)."""
    from . import regex
    return regex.proef(patroon, hosts, prog, hoofdletters)


def traps(van=None, naam=None, n=50, offset=0, c=None):
    """GET meldbeleid/traps: de ontvangen traps, nieuwste eerst: {rijen: [{id, ts, van, toestel, versie, pdu, oid, naam, ernst, geldig,
    varbinds, regel}], meer}. van = exact afzender-IP, naam = deel van de trapnaam of OID."""
    n = max(1, min(200, int(n or 50)))
    offset = max(0, min(100000, int(offset or 0)))
    eigen = c is None
    c = c or _verbind()
    try:
        w, a = [], []
        if van:
            w.append("van=?")
            a.append(str(van)[:64])
        if naam:
            w.append("(naam LIKE ? ESCAPE '\\' OR oid LIKE ? ESCAPE '\\')")
            q = "%" + str(naam)[:64].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            a += [q, q]
        sql = "SELECT id, ts, van, toestel, versie, pdu, oid, naam, ernst, geldig, varbinds, regel FROM pas_trap"
        if w:
            sql += " WHERE " + " AND ".join(w)
        rijen = [dict(r) for r in c.execute(sql + " ORDER BY id DESC LIMIT ? OFFSET ?", a + [n + 1, offset])]
        for r in rijen:
            r["varbinds"] = uit_js(r["varbinds"], [])
        return {"rijen": rijen[:n], "meer": len(rijen) > n}
    except sqlite3.Error:
        return {"rijen": [], "meer": False}
    finally:
        if eigen:
            c.close()


def passief(c=None):
    """GET meldbeleid/passief (§12.3): {syslog: {status, tip, bestanden, leesbaar, achter, vers, regels}, trap: {status, tip, socket,
    poort, ontvangen_24u, afgewezen, community, regels}}."""
    eigen = c is None
    c = c or _verbind()
    try:
        st = {b["id"]: b for b in bronstand(c)}
        alle = regels(c)
        s, t = st["syslog"], st["trap"]
        sd, td = s.get("data") or {}, t.get("data") or {}
        n24 = 0
        try:
            n24 = c.execute("SELECT COUNT(*) FROM pas_trap WHERE ts >= ?", (werkdb.nu() - 86400,)).fetchone()[0]
        except sqlite3.Error:
            pass
        return {"syslog": {"status": s["status"] or ("uit" if not syslog_aan() else None), "tip": s["tip"], "fout": s["fout"],
                           "bestanden": sd.get("bestanden", 0), "leesbaar": sd.get("leesbaar", 0), "achter": bool(sd.get("achter")),
                           "vers": sd.get("vers"), "proef": sd.get("proef", {}), "traag_regels": sd.get("traag_regels", {}),
                           "regels": [x for x in alle if x["soort"] == "syslog"]},
                "trap": {"status": t["status"] or ("uit" if not trap_aan() else None), "tip": t["tip"] or (None if trap_aan() else TRAP_TIP),
                         "socket": td.get("socket"), "poort": td.get("poort"), "ontvangen_24u": n24, "afgewezen": td.get("afgewezen", {}),
                         "community": community_ingesteld(), "regels": [x for x in alle if x["soort"] == "trap"]}}
    finally:
        if eigen:
            c.close()


def syslog_ronde(nu=None, bron="werker"):
    """Eén syslogronde buiten de meldwachter (de werkertaak van de meldkern als de meldwachter stilligt). Neemt het slot
    <data>/passief-syslog.lock (nooit twee lezers); bezet → {'overgeslagen': 'slot'}."""
    from . import syslog
    return syslog.ronde(nu=nu, bron=bron)


def slotpad(naam):
    """Een slotbestand in de gegevensmap (passief-syslog.lock is van dit pakket; meldbeleid.lock van de meldkern)."""
    return os.path.join(OPSLAG, naam)
