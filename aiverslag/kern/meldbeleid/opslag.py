# kern/meldbeleid/opslag.py — ext59: de meldingen in werk.db (mb_melding, mb_code): signaal/signalen (openen, verversen, oplossen,
# heropenen binnen V5_MB_HEROPEN_MIN, verdwenen onderwerpen), bevestigen, stil, heropenen en de eenmalige codes (e = bevestigen,
# s = 1 u stil). Alle schrijfacties zijn voorwaardelijk (besluit 11): ze nemen geen slot en botsen nooit met een lopende verzending,
# want de claim van de tik kijkt naar staat, volgende en stil_tot.
import secrets

from .. import aan, werkdb
from . import beleid as BL
from .model import (ernst_max, ernst_of, schoon_uit, antw_al_bevestigd, antw_al_opgelost, antw_bevestigd, antw_stil, NIET_GEVONDEN)

PRODUCENT = {"bewaking": ("V5_BEWAKING_MELD", True), "prestaties": ("V5_PRESTATIES_MELD", False)}
# zo gesloten: zonder opgelost-bericht (besluiten 3, 14, 15; 'regel uit' = de syslog- of trapregel ging uit of werd
# gewist, kern.passief; 'bron uit' = de bron zelf werd uitgezet: V5_PAS_SYSLOG=0, SYSLOG_DIR weg of V5_TRAP=0, besluit 60)
# ext63: 'langdurig' = al langer dan V5_BEWAKING_LANG_U plat (geen nieuws meer), 'samengevoegd' = opgegaan in één melding voor een
# gelijktijdige storing (V5_BEWAKING_SAMEN_S/V5_BEWAKING_SAMEN_N)
GEEN_OPGELOST = ("uitgezet", "verdwenen", "gebeurtenis", "regel uit", "bron uit", "langdurig", "samengevoegd")


def MB():
    from .. import meldbeleid
    return meldbeleid


def rij(r):
    """Een mb_melding-rij als dict, met data als dict."""
    if r is None:
        return None
    d = dict(r)
    d["data"] = werkdb.uit_js(d.get("data"), {}) or {}
    return d


def lees(c, id_):
    try:
        return rij(c.execute("SELECT * FROM mb_melding WHERE id=?", (int(id_),)).fetchone())
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------- beleiden en toewijzen
def beleiden(c, alleen_actief=False):
    """De beleiden uit mb_beleid met een geldige def, in volgorde: [{id, naam, actief, volgorde, def, aan_ts}]."""
    uit = []
    for r in c.execute("SELECT * FROM mb_beleid ORDER BY volgorde, id"):
        try:
            d, _ = BL.valideer(r["def"])
        except ValueError:
            continue
        if alleen_actief and not r["actief"]:
            continue
        uit.append({"id": r["id"], "naam": r["naam"], "actief": bool(r["actief"]), "volgorde": r["volgorde"], "def": d,
                    "aan_ts": r["aan_ts"], "gewijzigd": r["gewijzigd"], "door": r["door"]})
    return uit


class Toewijzing:
    """Welk beleid een melding krijgt: het eerste actieve dat past; voor een overgenomen bron zonder passend beleid het terugvalbeleid
    (besluit 16); anders geen (alleen in de GUI)."""

    def __init__(self, c):
        mb = MB()
        self.beleiden = beleiden(c, alleen_actief=True)
        self.per_id = {b["id"]: b for b in self.beleiden}
        tv = [k for k in ("ntfy", "telegram", "webhook") if mb.kanaal_ingesteld(k)]
        self.terugval = BL.terugval(tv)
        self.overgenomen = overgenomen(self.beleiden)

    def kies(self, m):
        b = BL.kies(self.beleiden, m)
        if b:
            return b
        bron = m.get("bron")
        if self.terugval and bron in self.overgenomen and bron in ("bewaking", "prestaties", "configuratie", "ai"):
            k, d = PRODUCENT.get(bron, (None, True))
            if k is None or aan(k, d):                 # alleen wat de producent vandaag ook zelf zou versturen
                return self.terugval
        return None

    def def_van(self, bid):
        if bid == BL.TERUGVAL:
            return self.terugval["def"] if self.terugval else None
        b = self.per_id.get(bid)
        return b["def"] if b else None


def overgenomen(actieve):
    """De bronnen waarvan de meldkern het versturen overneemt (zonder de versheid van de tik): V5_MB en V5_MB_OVERNAME aan, de bron
    aan, en een actief beleid dekt ze met een ingesteld kanaal in stap 1 (besluiten 16 en 50a)."""
    mb = MB()
    if not (mb.actief() and mb.overname()):
        return set()
    uit = set()
    for b in actieve:
        ok, _ = BL.stap1_ingesteld(b["def"], mb.kanaal_ingesteld)
        if ok:
            uit |= {x for x in mb.bronnen_aan() if BL.dekt_bron(b["def"], x)}
    return uit


# ---------------------------------------------------------------- signaal
def _schoon_invoer(x):
    d = x.get("data")
    return {"titel": schoon_uit(x.get("titel"), 120) if x.get("titel") is not None else None,
            "tekst": schoon_uit(x.get("tekst"), 1000, regels=True) if x.get("tekst") is not None else None,
            "ernst": ernst_of(x.get("ernst"), None) if x.get("ernst") else None,
            "toestel": schoon_uit(x.get("toestel"), 120) or None if x.get("toestel") is not None else None,
            "groep": schoon_uit(x.get("groep"), 60) or None if x.get("groep") is not None else None,
            "rol": schoon_uit(x.get("rol"), 40).lower() or None if x.get("rol") is not None else None,
            "link": schoon_uit(x.get("link"), 200) or None if x.get("link") is not None else None,
            "data": d if isinstance(d, dict) else {}}


def _nieuw(c, bron, sl, v, nu, tw):
    m = {"bron": bron, "sleutel": sl, "staat": "open", "ernst": v["ernst"] or "midden", "titel": v["titel"] or sl, "tekst": v["tekst"],
         "toestel": v["toestel"], "groep": v["groep"], "rol": v["rol"], "link": v["link"], "eerst": nu, "laatst": nu, "data": v["data"],
         "stap": 0, "herhaald": 0, "beleid_ts": nu}
    b = tw.kies(m)
    volg = BL.volgende(m, b["def"], nu) if b else None
    cur = c.execute("INSERT INTO mb_melding(bron, sleutel, staat, ernst, titel, tekst, toestel, groep, rol, link, eerst, laatst, beleid,"
                    " beleid_ts, stap, volgende, data, gewijzigd) VALUES(?,?,'open',?,?,?,?,?,?,?,?,?,?,?,0,?,?,?)",
                    (bron, sl, m["ernst"], m["titel"], m["tekst"], m["toestel"], m["groep"], m["rol"], m["link"], nu, nu,
                     b["id"] if b else None, nu if b else None, volg, werkdb.js(m["data"]) if m["data"] else None, werkdb.stempel()))
    return cur.lastrowid


def _ververs(c, r, v, nu):
    data = dict(r["data"])
    data.update(v["data"])
    c.execute("UPDATE mb_melding SET laatst=?, n=n+1, ernst=?, titel=COALESCE(?, titel), tekst=COALESCE(?, tekst), toestel=COALESCE(?, toestel),"
              " groep=COALESCE(?, groep), rol=COALESCE(?, rol), link=COALESCE(?, link), data=?, gewijzigd=? WHERE id=?",
              (nu, ernst_max(r["ernst"], v["ernst"] or r["ernst"]), v["titel"], v["tekst"], v["toestel"], v["groep"], v["rol"], v["link"],
               werkdb.js(data) if data else None, werkdb.stempel(), r["id"]))
    return r["id"]


def _heropen_rij(c, bron, sl, v, nu, tw):
    """Besluit 13: komt het probleem terug zolang het opgelost-bericht nog niet weg is, dan gaat dezelfde rij weer open."""
    o = rij(c.execute("SELECT * FROM mb_melding WHERE bron=? AND sleutel=? AND staat='opgelost' AND volgende IS NOT NULL AND claim IS NULL"
                      " ORDER BY id DESC LIMIT 1", (bron, sl)).fetchone())
    if not o:
        return None
    data = dict(o["data"])
    data.update(v["data"])
    data["heropend"] = int(data.get("heropend") or 0) + 1
    data.pop("reden", None)
    staat = "bevestigd" if o.get("bevestigd_ts") else "open"
    m2 = dict(o, staat=staat, opgelost_ts=None)
    d = tw.def_van(o.get("beleid"))
    volg = BL.volgende(m2, d, nu) if d else None
    n = c.execute("UPDATE mb_melding SET staat=?, opgelost_ts=NULL, laatst=?, n=n+1, ernst=?, titel=COALESCE(?, titel), tekst=COALESCE(?, tekst),"
                  " volgende=?, data=?, gewijzigd=? WHERE id=? AND staat='opgelost' AND volgende IS NOT NULL AND claim IS NULL",
                  (staat, nu, ernst_max(o["ernst"], v["ernst"] or o["ernst"]), v["titel"], v["tekst"], volg, werkdb.js(data),
                   werkdb.stempel(), o["id"])).rowcount
    return o["id"] if n else None


def opgelost_nodig(c, r, d):
    """Is er straks een opgelost-bericht nodig? Het beleid wil het, en er ging iets uit (of er is iets onderweg)."""
    if not d or not d.get("opgelost"):
        return False
    if r.get("claim"):
        return True
    return c.execute("SELECT 1 FROM mb_verzending WHERE melding=? AND soort IN ('start','escalatie','herhaal') AND (ok=1 OR ok IS NULL)"
                     " LIMIT 1", (r["id"],)).fetchone() is not None


def sluit(c, r, nu, tw, reden=None, extra=None):
    """Lost een open of bevestigde melding op (besluit 13): volgende = opgelost_ts + V5_MB_HEROPEN_MIN als er een opgelost-bericht
    nodig is, anders NULL. Met een reden uit GEEN_OPGELOST nooit een opgelost-bericht."""
    data = dict(r["data"])
    data.update(extra or {})
    if reden:
        data["reden"] = reden
    nodig = reden not in GEEN_OPGELOST and opgelost_nodig(c, r, tw.def_van(r.get("beleid")))
    volg = nu + MB().heropen_min() * 60 if nodig else None
    return c.execute("UPDATE mb_melding SET staat='opgelost', opgelost_ts=?, laatst=?, volgende=?, data=?, gewijzigd=? WHERE id=? AND"
                     " staat<>'opgelost'", (nu, nu, volg, werkdb.js(data) if data else None, werkdb.stempel(), r["id"])).rowcount


def _een(c, bron, x, nu, tw):
    sl = schoon_uit(x.get("sleutel"), 160)
    if not sl:
        return None
    v = _schoon_invoer(x)
    r = rij(c.execute("SELECT * FROM mb_melding WHERE bron=? AND sleutel=? AND staat<>'opgelost'", (bron, sl)).fetchone())
    if x.get("open_"):
        if r:
            return _ververs(c, r, v, nu)
        return _heropen_rij(c, bron, sl, v, nu, tw) or _nieuw(c, bron, sl, v, nu, tw)
    if not r:
        return None
    sluit(c, r, nu, tw, reden=v["data"].get("reden"), extra=v["data"])
    return r["id"]


def _verdwenen(c, bron, sleutels, nu, tw):
    """Besluit 15: een open melding waarvan de sleutel niet meer in de volledige set van een verse ronde zit, is opgelost (verdwenen),
    zonder opgelost-bericht."""
    n = 0
    naam = MB().BRON_NAAM.get(bron, bron).lower()
    for r in [rij(x) for x in c.execute("SELECT * FROM mb_melding WHERE bron=? AND staat<>'opgelost'", (bron,)).fetchall()]:
        if r["sleutel"] not in sleutels:
            n += sluit(c, r, nu, tw, reden="verdwenen", extra={"notitie": f"verdwenen uit de {naam}"})
    return n


def signalen(bron, lijst, sleutels=None, nu=None):
    mb = MB()
    lijst = list(lijst or [])
    if bron not in mb.BRONNEN or not mb.actief() or bron not in mb.bronnen_aan():
        return [None for _ in lijst]
    nu = int(nu if nu is not None else werkdb.nu())
    c = werkdb.verbind()
    try:
        tw = Toewijzing(c)
        with werkdb.transactie(c):
            ids = [_een(c, bron, x, nu, tw) for x in lijst]
            if sleutels is not None and bron not in mb.BERICHTBRONNEN and bron not in ("syslog", "trap"):
                _verdwenen(c, bron, {schoon_uit(s, 160) for s in sleutels}, nu, tw)
        return ids
    finally:
        c.close()


def signaal(bron, sleutel, open_, nu=None, **kw):
    return signalen(bron, [dict(kw, sleutel=sleutel, open_=open_)], None, nu)[0]


# ---------------------------------------------------------------- bevestigen, stil, heropenen (besluit 11: voorwaardelijk)
def _antwoord(c, id_, ok, tekst):
    return {"ok": ok, "tekst": tekst, "melding": lees(c, id_)}


def _al(c, r):
    tz = MB().tz_naam()
    if r["staat"] == "opgelost":
        return _antwoord(c, r["id"], True, antw_al_opgelost(r["opgelost_ts"], tz))
    return _antwoord(c, r["id"], True, antw_al_bevestigd(r["bevestigd_ts"], tz))


def _def(c, r):
    return Toewijzing(c).def_van(r.get("beleid"))


def bevestig(id_, door="gui", ip=None, ua=None, notitie=None, nu=None):
    nu = int(nu if nu is not None else werkdb.nu())
    door = door if door in ("gui", "app", "knop") else "gui"
    c = werkdb.verbind()
    try:
        r = lees(c, id_)
        if not r:
            return {"ok": False, "tekst": NIET_GEVONDEN, "melding": None}
        if r["staat"] != "open":
            return _al(c, r)
        m2 = dict(r, staat="bevestigd")
        volg = BL.volgende(m2, _def(c, r), nu)
        with werkdb.transactie(c):
            n = c.execute("UPDATE mb_melding SET staat='bevestigd', bevestigd_ts=?, bevestigd_door=?, notitie=COALESCE(?, notitie), volgende=?,"
                          " gewijzigd=? WHERE id=? AND staat='open'",
                          (nu, door, schoon_uit(notitie, 300) or None if notitie else None, volg, werkdb.stempel(), r["id"])).rowcount
            if n:
                werkdb.beslis_log(c, "meldbeleid", f"melding:{r['id']}", "bevestig", ip, ua, data={"door": door})
        if not n:
            return _al(c, lees(c, id_))
        return _antwoord(c, r["id"], True, antw_bevestigd(r["titel"]))
    finally:
        c.close()


def stil(id_, minuten=60, door="gui", ip=None, ua=None, nu=None):
    nu = int(nu if nu is not None else werkdb.nu())
    try:
        minuten = int(minuten)
    except (TypeError, ValueError):
        raise ValueError("minuten: een geheel getal (15–1440)")
    if not 15 <= minuten <= 1440:
        raise ValueError("minuten: 15–1440")
    c = werkdb.verbind()
    try:
        r = lees(c, id_)
        if not r:
            return {"ok": False, "tekst": NIET_GEVONDEN, "melding": None}
        if r["staat"] == "opgelost":
            return _al(c, r)
        tot = nu + minuten * 60
        volg = BL.volgende(dict(r, stil_tot=tot), _def(c, r), nu)
        with werkdb.transactie(c):
            n = c.execute("UPDATE mb_melding SET stil_tot=?, volgende=?, gewijzigd=? WHERE id=? AND staat IN ('open','bevestigd')",
                          (tot, volg, werkdb.stempel(), r["id"])).rowcount
            if n:
                werkdb.beslis_log(c, "meldbeleid", f"melding:{r['id']}", "stil", ip, ua, data={"door": door, "minuten": minuten})
        if not n:
            return _al(c, lees(c, id_))
        tekst = antw_stil(r["titel"]) if minuten == 60 else f"🔕 {minuten} min stil: {r['titel']}. Daarna gaat de escalatie verder."
        return _antwoord(c, r["id"], True, tekst)
    finally:
        c.close()


def heropen(id_, door="gui", ip=None, ua=None, nu=None):
    nu = int(nu if nu is not None else werkdb.nu())
    c = werkdb.verbind()
    try:
        r = lees(c, id_)
        if not r:
            return {"ok": False, "tekst": NIET_GEVONDEN, "melding": None}
        if r["staat"] == "opgelost":
            return _al(c, r)
        if r["staat"] == "open":
            return _antwoord(c, r["id"], True, "Melding staat al open.")
        volg = BL.volgende(dict(r, staat="open"), _def(c, r), nu)
        with werkdb.transactie(c):
            n = c.execute("UPDATE mb_melding SET staat='open', bevestigd_ts=NULL, bevestigd_door=NULL, volgende=?, gewijzigd=? WHERE id=? AND"
                          " staat='bevestigd'", (volg, werkdb.stempel(), r["id"])).rowcount
            if n:
                werkdb.beslis_log(c, "meldbeleid", f"melding:{r['id']}", "heropen", ip, ua, data={"door": door})
        if not n:
            return _al(c, lees(c, id_))
        return _antwoord(c, r["id"], True, f"↩ Heropend: {r['titel']}. De escalatie gaat verder.")
    finally:
        c.close()


# ---------------------------------------------------------------- eenmalige codes (mb_code, besluiten 30 en 31)
CODE_LABEL = {"e": "✅ Bevestigen", "s": "🔕 1 u stil"}


def code_maak(c, soort, melding, kanaal, geldig_tot, nu):
    tok = secrets.token_urlsafe(16)
    c.execute("INSERT INTO mb_code(token, ts, soort, melding, kanaal, geldig_tot) VALUES(?,?,?,?,?,?)",
              (tok, int(nu), soort, int(melding), kanaal, int(geldig_tot)))
    return tok


def codes_open(c, melding, kanaal, nu):
    """De nog bruikbare codes van een melding voor een kanaal (de nieuwste per soort): [{token, titel, soort}]."""
    uit, gezien = [], set()
    for r in c.execute("SELECT token, soort FROM mb_code WHERE melding=? AND kanaal=? AND gebruikt IS NULL AND geldig_tot>? ORDER BY ts DESC,"
                       " rowid DESC", (int(melding), kanaal, int(nu))):
        if r["soort"] not in gezien:
            gezien.add(r["soort"])
            uit.append({"token": r["token"], "titel": CODE_LABEL.get(r["soort"], r["soort"]), "soort": r["soort"]})
    return sorted(uit, key=lambda a: a["soort"])


def code_doe(token, kanalen=("app", "webpush"), soorten=("e", "s"), ip=None, ua=None, nu=None):
    """Voert een code uit mb_code uit (atomaire claim zoals acties). None = geen code van deze soort/dit kanaal (de oproeper zegt dan
    'onbekende code'); anders (ok, tekst). Een al gebruikte code geeft het bewaarde resultaat (geen replay)."""
    nu = int(nu if nu is not None else werkdb.nu())
    tok = str(token or "")[:64]
    if len(tok) < 10:
        return None
    c = werkdb.verbind()
    try:
        r = c.execute("SELECT * FROM mb_code WHERE token=?", (tok,)).fetchone()
        if not r or r["kanaal"] not in kanalen or r["soort"] not in soorten:
            return None
        if r["gebruikt"] is not None:
            return True, r["resultaat"] or "al uitgevoerd"
        if r["geldig_tot"] <= nu:
            return False, "deze knop is verlopen"
        n = c.execute("UPDATE mb_code SET gebruikt=? WHERE token=? AND gebruikt IS NULL AND geldig_tot>?", (nu, tok, nu)).rowcount
        if n != 1:
            return False, "deze knop wordt al uitgevoerd"
    finally:
        c.close()
    door = "app" if r["kanaal"] == "app" else "knop"
    res = bevestig(r["melding"], door, ip, ua, nu=nu) if r["soort"] == "e" else stil(r["melding"], 60, door, ip, ua, nu=nu)
    c = werkdb.verbind()
    try:
        c.execute("UPDATE mb_code SET resultaat=? WHERE token=?", (str(res["tekst"])[:300], tok))
    finally:
        c.close()
    return bool(res["ok"]), res["tekst"]


def knop(token, ip=None, ua=None, nu=None):
    """De ntfy-knop (besluit 30): alleen een s-code die voor ntfy gemaakt werd. Elke andere code → ValueError('onbekende code')."""
    r = code_doe(token, kanalen=("ntfy",), soorten=("s",), ip=ip, ua=ua, nu=nu)
    if r is None:
        raise ValueError("onbekende code")
    return {"ok": r[0], "tekst": r[1]}
