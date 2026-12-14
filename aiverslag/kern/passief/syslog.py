# kern/passief/syslog.py — ext59: de syslogregels (§8, besluiten 22, 34, 52, 53, 54, 59). Eén ronde:
#   - slot <data>/passief-syslog.lock (nooit twee lezers: de meldwachter, of de werker als die stilligt);
#   - een EIGEN cursor in pas_bron('syslog').cursor = {"bestanden": {naam: fc}, "ronde": ts} (dezelfde vorm als ext57), los van ext14 en
#     ext57; lezen met ipanalyse.verzamel.lees_bestand(…, direct=True) (rotatie, inode, copytruncate, halve regel zoals ext57);
#   - eerste lezing = het einde van elk bestand (oude regels geven geen meldingen); een bestand dat later verschijnt, van het begin met
#     de ondergrens 'vorige ronde − 60 s';
#   - SYSLOG_NOISE (zoals ext14) vóór de regels; per regel host-globs en programma; zoeken op bericht[:1024]; een zoekactie die langer dan
#     50 ms duurt, telt niet en komt in data.traag_regels (de regel blijft aan);
#   - tellen op REGELTIJD: pas_treffer per (blok van 300 s, regel, host, sleutel); de drempel telt de blokken die volledig in het venster
#     liggen plus de treffers van deze ronde in het venster (nooit meer dan er echt waren: een achterstand geeft geen melding);
#   - modus 'proef' telt alleen ("zou N meldingen gegeven hebben" in data.proef) en roept nooit signaal() aan;
#   - herstel: het herstelpatroon met dezelfde sleutel meteen; op tijd alleen als de lezer bij is (niet achter, laatste regeltijd vers),
#     het bestand van die host leesbaar was en NA de laatste treffer gegroeid is, en de bron vers is (in 30 min groeide iets);
#   - signalen('syslog', …) in één oproep per ronde; pas_bron en pas_treffer alleen schrijven als er iets nieuws is.
import os
import re
import time
import fcntl
import hashlib
import sqlite3
from datetime import datetime

from .. import E, werkdb
from ..ipanalyse import regels as R
from ..ipanalyse import verzamel as V
from . import (log, bron_lees, bron_zet, bron_uit_sluiten, syslog_aan, syslog_dir, syslog_s, syslog_max_regels, toestelkaart, slotpad, SYSLOG_TIP)
from .regeldef import werkend, host_past, prog_past

SLOT = "passief-syslog.lock"
BLOK = 300
RONDE_S = 5.0                     # tijdslimiet per ronde; de rest volgt de volgende ronde (data.achter)
MAX_OPEN = 500                    # gemelde syslogmeldingen tegelijk; daarboven één melding per regel
VERS_S = 1800                     # niets gegroeid in 30 min = niet vers (besluit 53b)
MAX_TOETS = 1024                  # tekens van het bericht waarop gezocht wordt (besluit 34)
TRAAG_S = 0.05                    # een zoekactie die langer duurt, telt niet
MAX_TS_PER_SLEUTEL = 2000
NOISE_STANDAARD = r"systemd-resolved|NetworkManager.*dhcp|avahi|cron\[|CRON\[|pam_unix\(cron|rrdcached|pvestatd: status update time"
_IP = re.compile(r"(?<![\w.:])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])")
_CACHE = {}


class _Ronde:
    """Het kleine object dat lees_bestand verwacht (nu, tz, max_regels, tijd_op(), since())."""

    def __init__(self, nu, max_regels, budget=RONDE_S):
        self.nu = int(nu)
        self.tz = V.zone()
        self.max_regels = max_regels
        self.deadline = time.time() + budget

    def tijd_op(self):
        return time.time() >= self.deadline

    def since(self):
        return self.nu


class _Regel:
    __slots__ = ("id", "d", "p", "herstel", "uitsluiten", "modus", "hosts", "prog")

    def __init__(self, x):
        d = x["def"]
        vlag = 0 if d.get("hoofdletters") else re.I
        self.id, self.d, self.modus = x["id"], d, x["modus"]
        self.p = re.compile(d["patroon"], vlag)
        self.herstel = re.compile(d["herstel_patroon"], vlag) if d.get("herstel_patroon") else None
        self.uitsluiten = re.compile(d["uitsluiten"], vlag) if d.get("uitsluiten") else None
        self.hosts = d.get("hosts") or []
        self.prog = d.get("prog") or []


def _gecached(naam, s, maak):
    """Een waarde die hoogstens elke s seconden opnieuw gemaakt wordt (toestelkaart, geheimen)."""
    t, w = _CACHE.get(naam, (0, None))
    if w is None or time.monotonic() - t > s:
        w = maak()
        _CACHE[naam] = (time.monotonic(), w)
    return w


def _ruis():
    try:
        return re.compile(E("SYSLOG_NOISE", NOISE_STANDAARD) or NOISE_STANDAARD, re.I)
    except re.error:
        return re.compile(NOISE_STANDAARD, re.I)


def _eerste_ip(t):
    for m in _IP.finditer(t):
        a = R.adres(m.group(0))
        if a != R.ONBEKEND_VAN:
            return a
    return None


def _uu_mm(ts):
    try:
        from ..meldbeleid import tz_naam
        from zoneinfo import ZoneInfo
        return datetime.fromtimestamp(ts, ZoneInfo(tz_naam())).strftime("%H:%M")
    except Exception:
        return datetime.fromtimestamp(ts).strftime("%H:%M")


# ---------------------------------------------------------------- het slot
class Slot:
    """flock(LOCK_EX|LOCK_NB) op <data>/passief-syslog.lock; bezet → .ok False."""

    def __init__(self, naam=SLOT):
        self.pad, self.f, self.ok = slotpad(naam), None, False

    def __enter__(self):
        try:
            os.makedirs(os.path.dirname(self.pad) or ".", exist_ok=True)
            self.f = open(self.pad, "a")
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.ok = True
        except OSError:
            self.ok = False
        return self

    def __exit__(self, *a):
        if self.f:
            if self.ok:
                fcntl.flock(self.f, fcntl.LOCK_UN)
            self.f.close()


def ronde(nu=None, bron="meldwachter", c=None):
    """Eén syslogronde. Geeft {status, verwerkt, treffers, open, gesloten, proef, achter, …} of {'overgeslagen': reden}."""
    with Slot() as s:
        if not s.ok:
            return {"overgeslagen": "slot"}
        eigen = c is None
        c = c or werkdb.verbind()
        try:
            nu = int(nu if nu is not None else werkdb.nu())
            if not syslog_aan():
                # bewust uitgezet (besluit 60): de open meldingen sluiten met 'bron uit' (één keer; daarna is er niets meer open)
                n = bron_uit_sluiten("syslog", nu, c, status="uit")
                return {"overgeslagen": "uit", "gesloten": n} if n else {"overgeslagen": "uit"}
            return _ronde(c, nu, bron)
        finally:
            if eigen:
                c.close()


def _status(c, b, status, nu, fout=None, tip=None):
    """Alleen schrijven als de status verandert (zuinig schrijven, besluit 59)."""
    if (b or {}).get("status") == status and (b or {}).get("fout") == fout:
        return {"status": status}
    data = dict((b or {}).get("data") or {})
    with werkdb.transactie(c):
        bron_zet(c, "syslog", status, nu, None, fout, tip, (b or {}).get("cursor") or None, data)
    return {"status": status}


def _ronde(c, nu, bron):
    b = bron_lees(c, "syslog") or {}
    cur, data = dict(b.get("cursor") or {}), dict(b.get("data") or {})
    d = syslog_dir()
    if not os.path.isdir(d):
        if data.get("open"):                                 # SYSLOG_DIR weg = de bron uitgezet (besluit 60)
            n = bron_uit_sluiten("syslog", nu, c, status="nvt")
            return {"status": "nvt", "gesloten": n}
        return _status(c, b, "nvt", nu, None, None)
    try:
        namen = sorted(n for n in os.listdir(d) if n.endswith(".log") and os.path.isfile(os.path.join(d, n)))
    except PermissionError:
        return _status(c, b, "recht", nu, "syslog/lijst: PermissionError", SYSLOG_TIP)
    # werkend() slikt een leesfout en geeft dan alleen de standaardregels: dan zou _verlaten (en _beoordeel) eigen en aangepaste regels
    # als 'uit' of 'proef' zien. Eerst zelf lezen: een sqlite-fout breekt de ronde af zoals elke andere (de lus logt en wacht), niets
    # wordt gelezen of geschreven en de cursor blijft staan.
    c.execute("SELECT COUNT(*) FROM pas_regel").fetchone()
    regels = []
    for x in werkend(c, "syslog"):
        try:
            regels.append(_Regel(x))
        except (re.error, KeyError, TypeError):
            continue
    eerste = "bestanden" not in cur
    oude_best = dict(cur.get("bestanden") or {})
    bestanden, gegroeid = {}, dict(data.get("gegroeid") or {})
    r = _Ronde(nu, syslog_max_regels())
    info = {"fouten": 0}
    st = {"hits": {}, "herstel": {}, "traag": dict(data.get("traag_regels") or {}), "hoogste": None, "verwerkt": 0}
    ruis = _ruis()
    onleesbaar, leesbaar, nieuwste = set(), 0, None
    for naam in namen:
        pad, host = os.path.join(d, naam), naam[:-4]
        try:
            s = os.stat(pad)
        except OSError:
            continue
        nieuwste = max(nieuwste or 0, int(s.st_mtime))
        fc = oude_best.get(naam)
        if eerste:                                           # eerste lezing = het einde (besluit 22): geen oude regels
            vlen = min(256, s.st_size)
            try:
                vinger = V._vinger(pad, vlen) if vlen else None
                leesbaar += 1
            except PermissionError:
                onleesbaar.add(host)
                continue
            bestanden[naam] = {"off": s.st_size, "ino": s.st_ino, "vinger": vinger, "vlen": vlen, "grootte": s.st_size, "ts": None,
                               "vts": None}
            continue
        if r.tijd_op() or info.get("verwerkt", 0) >= r.max_regels:
            if fc:
                bestanden[naam] = dict(fc, achter=True)
            continue
        if fc and (s.st_size != fc.get("grootte") or s.st_ino != fc.get("ino")):
            gegroeid[host] = nu
        elif not fc:
            gegroeid[host] = nu
        toepasbaar = [x for x in regels if host_past(host, x.hosts)]
        houd = _houder(host, toepasbaar, ruis, st)
        try:
            sinds = None if fc else int(cur.get("ronde") or nu) - 60
            _, fc2 = V.lees_bestand(r, pad, fc or None, info, sinds=sinds, houd=houd, direct=True)
            bestanden[naam] = fc2
            leesbaar += 1
        except PermissionError:
            onleesbaar.add(host)
            if fc:
                bestanden[naam] = fc
        except OSError:
            info["fouten"] += 1
            if fc:
                bestanden[naam] = fc
    if namen and not leesbaar and onleesbaar:
        return _status(c, b, "recht", nu, "syslog/lezen: PermissionError", SYSLOG_TIP)
    hosts_nu = {n[:-4] for n in namen}
    gegroeid = {h: t for h, t in gegroeid.items() if h in hosts_nu}
    achter = bool(info.get("afgekapt")) or any((x or {}).get("achter") for x in bestanden.values())
    hoogste = st["hoogste"]
    bij = not achter and (hoogste is None or hoogste >= nu - 2 * syslog_s())
    laatst_groei = max([nieuwste or 0] + list(gegroeid.values()))
    vers = laatst_groei >= nu - VERS_S
    uitk = {"status": "ok", "verwerkt": info.get("verwerkt", 0), "achter": achter, "vers": vers, "bij": bij, "eerste": eerste}
    open_, proef = dict(data.get("open") or {}), dict(data.get("proef") or {})
    lijst, gewijzigd = [], False
    if st["hits"]:
        _treffers_bewaar(c, st["hits"])
    if vers:
        gewijzigd |= _beoordeel(c, nu, regels, st, open_, proef, lijst, uitk)
        gewijzigd |= _herstel(nu, regels, st, open_, lijst, gegroeid, onleesbaar, bij, uitk)
    gewijzigd |= _verlaten(regels, open_, lijst, uitk)
    if lijst:
        _meld(nu, lijst, open_)
    data.update(open=open_, proef=proef, gegroeid=gegroeid, nieuwste=nieuwste, bestanden=len(namen), leesbaar=leesbaar,
                onleesbaar=sorted(onleesbaar)[:20], achter=achter, vers=vers, traag_regels=st["traag"], fouten=info.get("fouten", 0),
                regels_aan=sum(1 for x in regels if x.modus == "aan"), regels_proef=sum(1 for x in regels if x.modus == "proef"),
                gemeld=sum(1 for x in open_.values() if x.get("gemeld")), bron=bron)
    if info.get("te_lang"):                                  # overgeslagen te lange regels: tellen, en de cursor moet mee
        data["te_lang"] = int(data.get("te_lang") or 0) + info["te_lang"]
    if not (eerste or uitk["verwerkt"] or st["hits"] or gewijzigd or info.get("te_lang") or b.get("status") != "ok"
            or data.get("achter") != (b.get("data") or {}).get("achter") or set(bestanden) != set(oude_best)):
        return uitk                                          # niets nieuws: niets schrijven (besluit 59)
    cursor = {"bestanden": bestanden, "ronde": nu}
    with werkdb.transactie(c):
        bron_zet(c, "syslog", "ok", nu, nu, None if not onleesbaar else "syslog/lezen: PermissionError",
                 SYSLOG_TIP if onleesbaar else None, cursor, data)
    uitk.update(treffers=sum(h["n"] for h in st["hits"].values()), open=data["gemeld"])
    return uitk


def _houder(host, regels, ruis, st):
    """houd(rec) voor lees_bestand: elke verwerkte regel meteen tegen de regels houden en niets bewaren (geheugen)."""
    progs = {}

    def houd(rec):
        if not rec.get("verwerk"):
            return False
        st["verwerkt"] += 1
        ts = rec["ts"]
        st["hoogste"] = ts if st["hoogste"] is None else max(st["hoogste"], ts)
        if not regels:
            return False
        prog, bericht = rec.get("prog"), rec["bericht"]
        kop = (f"{prog}[{rec['pid']}]: " if rec.get("pid") else f"{prog}: ") if prog else ""
        if ruis is not None and ruis.search(kop + bericht[:MAX_TOETS]):
            return False
        pr = progs.get(prog)
        if pr is None:
            pr = progs[prog] = [x for x in regels if prog_past(prog, x.prog)]
        toets = bericht[:MAX_TOETS]
        for x in pr:
            t0 = time.perf_counter()
            m = x.p.search(toets)
            if m is not None and x.uitsluiten is not None and x.uitsluiten.search(toets):
                m = None
            h = None
            if m is None and x.herstel is not None:
                h = x.herstel.search(toets)
            if time.perf_counter() - t0 > TRAAG_S:
                st["traag"][x.id] = st["traag"].get(x.id, 0) + 1
                continue
            if m is not None:
                _hit(st, x, host, m, toets, ts, prog)
            elif h is not None:
                sl = _sleutel(x, host, h, toets)
                st["herstel"][sl] = max(st["herstel"].get(sl, 0), ts)
        return False
    return houd


def _sleutel(x, host, m, toets):
    """<regel>:<host>[:<sub>] (≤ 160): host+ip = het eerste IP in de regel, host+groep = sha1 van de eerste vanggroep (besluit 38)."""
    s = x.d.get("sleutel") or "host"
    basis = f"{x.id}:{host}"
    if s == "host+ip":
        ip = _eerste_ip(toets)
        return (basis + ":" + ip if ip else basis)[:160]
    if s == "host+groep":
        g = (m.group(1) if m.re.groups else None) or ""
        g = R.schoon(g, 60).strip()
        return (basis + ":" + hashlib.sha1(g.encode("utf-8", "replace")).hexdigest()[:8] if g else basis)[:160]
    return basis[:160]


def _hit(st, x, host, m, toets, ts, prog):
    sl = _sleutel(x, host, m, toets)
    h = st["hits"].get(sl)
    if h is None:
        h = st["hits"][sl] = {"regel": x.id, "host": host, "n": 0, "ts": [], "eerst": ts, "laatst": ts, "voorbeeld": None, "prog": prog,
                              "groep": None, "ip": None}
        s = x.d.get("sleutel")
        if s == "host+groep" and m.re.groups:
            h["groep"] = R.schoon(m.group(1) or "", 60).strip() or None
        elif s == "host+ip":
            h["ip"] = _eerste_ip(toets)
    h["n"] += 1
    if len(h["ts"]) < MAX_TS_PER_SLEUTEL:
        h["ts"].append(ts)
    h["eerst"], h["laatst"] = min(h["eerst"], ts), max(h["laatst"], ts)
    if ts >= h["laatst"]:
        h["voorbeeld"], h["prog"] = toets, prog


def _veilig():
    from .veilig import Veilig
    return _gecached("veilig", 60, Veilig)


def _treffers_bewaar(c, hits):
    """pas_treffer: per (blok, regel, host, sleutel) optellen, met het veilige voorbeeld (≤ 200)."""
    v = _veilig()
    rijen = []
    for sl, h in hits.items():
        per = {}
        for ts in h["ts"]:
            b = ts - ts % BLOK
            x = per.setdefault(b, [0, ts, ts])
            x[0] += 1
            x[1], x[2] = min(x[1], ts), max(x[2], ts)
        rest = h["n"] - len(h["ts"])                         # boven MAX_TS_PER_SLEUTEL: in het blok van de laatste treffer
        if rest > 0:
            b = h["laatst"] - h["laatst"] % BLOK
            per.setdefault(b, [0, h["laatst"], h["laatst"]])[0] += rest
        h["voorbeeld_veilig"] = v.voorbeeld(h["voorbeeld"] or "", h["host"], h["prog"])
        for b, (n, e, l) in per.items():
            rijen.append((b, h["regel"], h["host"], sl, n, e, l, h["voorbeeld_veilig"]))
    with werkdb.transactie(c):
        c.executemany("INSERT INTO pas_treffer(blok, regel, host, sleutel, n, eerst, laatst, voorbeeld) VALUES(?,?,?,?,?,?,?,?) "
                      "ON CONFLICT(blok, regel, host, sleutel) DO UPDATE SET n=n+excluded.n, eerst=MIN(eerst, excluded.eerst), "
                      "laatst=MAX(laatst, excluded.laatst), voorbeeld=excluded.voorbeeld", rijen)


def _venster_n(c, sl, h, venster_s, nu):
    """Treffers in [nu − venster, nu] op regeltijd: de blokken die volledig in het venster liggen (pas_treffer, al met deze ronde erbij)
    plus de treffers van deze ronde in het deel-blok aan het begin van het venster."""
    w = nu - venster_s
    n = c.execute("SELECT COALESCE(SUM(n), 0) FROM pas_treffer WHERE regel=? AND host=? AND sleutel=? AND blok >= ?",
                  (h["regel"], h["host"], sl, w)).fetchone()[0]
    return int(n) + sum(1 for ts in h["ts"] if ts >= w and ts - ts % BLOK < w)


def _toestel(host):
    k = _gecached("kaart", 60, _kaart)
    t = k["naam"].get(host.lower()) or k["naam"].get(host.lower().split(".", 1)[0])
    if not t:
        return host, None, None
    x = k["ip"].get(t["ip"]) or {}
    return t["ip"], x.get("groep"), x.get("rol")


def _kaart():
    c = werkdb.verbind(schrijven=False)
    try:
        return toestelkaart(c)
    finally:
        c.close()


def _titel(x, host, n):
    t = f"{x.d['naam']} op {host}"
    if int(x.d.get("drempel") or 1) > 1:
        t += f" ({n}× in {x.d['venster_min']} min)"
    return t


def _beoordeel(c, nu, regels, st, open_, proef, lijst, uitk):
    """Drempels van de sleutels met treffers in deze ronde: openen (aan → signaal, proef → tellen) of verversen."""
    per_id = {x.id: x for x in regels}
    gemeld = sum(1 for o in open_.values() if o.get("gemeld"))
    proefsl = sum(1 for o in open_.values() if o.get("modus") == "proef")
    te_veel = set()
    gewijzigd = False
    for sl, h in st["hits"].items():
        x = per_id.get(h["regel"])
        if x is None:
            continue
        venster = int(x.d.get("venster_min") or 5) * 60
        if h["laatst"] < nu - venster:                       # alleen oude regels (achterstand): geen nieuwe drempel (besluit 22)
            continue
        n = _venster_n(c, sl, h, venster, nu)
        o = open_.get(sl)
        if n < int(x.d.get("drempel") or 1) and not (o and o.get("modus") == x.modus):
            continue
        if x.modus == "proef":
            if not o:
                proef[x.id] = proef.get(x.id, 0) + 1
                uitk["proef_nieuw"] = uitk.get("proef_nieuw", 0) + 1
                if proefsl >= MAX_OPEN:                     # begrensd: boven MAX_OPEN proefsleutels alleen tellen, niet onthouden
                    continue
                proefsl += 1
            open_[sl] = {"regel": x.id, "host": h["host"], "eerst": (o or {}).get("eerst", min(h["laatst"], nu)),
                         "laatst": min(h["laatst"], nu), "gezien": nu, "n": n, "gemeld": False, "modus": "proef"}
            gewijzigd = True
            continue
        if not (o and o.get("gemeld")) and gemeld >= MAX_OPEN:
            te_veel.add(x.id)
            continue
        if not (o and o.get("gemeld")):
            gemeld += 1
        open_[sl] = {"regel": x.id, "host": h["host"], "eerst": (o or {}).get("eerst", min(h["laatst"], nu)), "laatst": min(h["laatst"], nu),
                     "gezien": nu, "n": n, "gemeld": True, "modus": "aan", "melding": (o or {}).get("melding")}
        ip, groep, rol = _toestel(h["host"])
        data = {"regel": x.id, "host": h["host"], "n": n, "venster_min": x.d["venster_min"], "drempel": x.d["drempel"],
                "voorbeeld": h.get("voorbeeld_veilig"), "prog": h.get("prog")}
        if h.get("voorbeeld_veilig"):                       # data.ruw = de geredigeerde regel (e-mail alleen met V5_MB_RUW_EMAIL=1)
            data["ruw"] = h["voorbeeld_veilig"]
        if h.get("groep"):
            data["groep"] = h["groep"]
        if h.get("ip"):
            data["ip"] = h["ip"]
        lijst.append({"sleutel": sl, "open_": True, "titel": _titel(x, h["host"], n),
                      "tekst": f"{n}× in {x.d['venster_min']} min, laatst om {_uu_mm(h['laatst'])} ({h['host']}).",
                      "ernst": x.d.get("ernst", "midden"), "toestel": ip, "groep": groep, "rol": rol, "link": "#meldbeleid/passief",
                      "data": data})
        gewijzigd = True
    for rid in te_veel:
        sl = f"{rid}:te_veel"
        if not (open_.get(sl) or {}).get("gemeld"):
            open_[sl] = {"regel": rid, "host": "*", "eerst": nu, "laatst": nu, "n": 0, "gemeld": True, "modus": "aan"}
            lijst.append({"sleutel": sl, "open_": True, "titel": "Te veel syslogmeldingen", "ernst": per_id[rid].d.get("ernst", "midden"),
                          "tekst": f"Meer dan {MAX_OPEN} open syslogmeldingen: nieuwe treffers van {per_id[rid].d['naam']} worden alleen "
                                   "geteld.", "link": "#meldbeleid/passief", "data": {"regel": rid, "te_veel": True}})
            gewijzigd = True
        else:
            open_[sl]["laatst"] = nu
    return gewijzigd


def _herstel(nu, regels, st, open_, lijst, gegroeid, onleesbaar, bij, uitk):
    """Herstelpatroon (meteen) en herstel op tijd (alleen een verse lezer en een bestand dat na de laatste treffer groeide)."""
    per_id = {x.id: x for x in regels}
    gewijzigd = False
    for sl, o in list(open_.items()):
        x = per_id.get(o.get("regel"))
        hts = st["herstel"].get(sl)
        if x is None or (sl in st["hits"] and not (hts and hts > st["hits"][sl]["laatst"])):
            continue
        door = None
        if hts is not None and hts >= o.get("eerst", 0):
            door = "logregel"
        elif o.get("host") == "*":
            if nu - o.get("laatst", nu) >= int(x.d.get("herstel_min") or 60) * 60:
                door = "tijd"
        else:
            host = o.get("host")
            if not bij or host in onleesbaar or nu - o.get("laatst", nu) < int(x.d.get("herstel_min") or 60) * 60:
                continue
            # gegroeid = de rondetijd waarin het bestand groeide; 'gezien' = de ronde van de laatste treffer (die groei telt niet)
            if (gegroeid.get(host) or 0) <= o.get("gezien", o.get("laatst", 0)):
                if o.get("gemeld") and not o.get("stil_sinds"):
                    o["stil_sinds"] = gegroeid.get(host) or o.get("laatst")
                    uitk["notities"] = uitk.get("notities", []) + [f"geen syslog meer van {host} sinds {_uu_mm(o['stil_sinds'])}"]
                continue
            door = "tijd"
        del open_[sl]
        gewijzigd = True
        if o.get("gemeld"):
            lijst.append({"sleutel": sl, "open_": False, "data": {"opgelost_door": door, "regel": o.get("regel"), "host": o.get("host")}})
            uitk["gesloten"] = uitk.get("gesloten", 0) + 1
    return gewijzigd


def _verlaten(regels, open_, lijst, uitk):
    """Open sleutels van een regel die uit staat, gewist werd of niet meer 'aan' is: sluiten (gemeld) of vergeten (proef)."""
    per_id = {x.id: x for x in regels}
    gewijzigd = False
    for sl, o in list(open_.items()):
        x = per_id.get(o.get("regel"))
        if x is not None and x.modus == o.get("modus"):
            continue
        del open_[sl]
        gewijzigd = True
        if o.get("gemeld"):
            lijst.append({"sleutel": sl, "open_": False, "data": {"opgelost_door": "regel uit", "reden": "regel uit", "regel": o.get("regel")}})
    return gewijzigd


def _meld(nu, lijst, open_):
    """Eén oproep van meldbeleid.signalen per ronde (besluiten §19). Een fout in de meldkern stopt de ronde niet: de toestand blijft
    staan en de volgende treffer meldt opnieuw."""
    try:
        from .. import meldbeleid as MB
        ids = MB.signalen("syslog", lijst, None, nu)
    except Exception as ex:
        log("signalen(syslog):", type(ex).__name__)
        return
    for item, id_ in zip(lijst, ids or []):
        if item["open_"] and id_ is not None and item["sleutel"] in open_:
            open_[item["sleutel"]]["melding"] = id_
