# kern/meldbeleid/escalatie.py — ext59: de tik (§5.1 zoals besluiten 11, 12, 17, 18, 21, 23 hem herschrijven). Eén tik:
#   1. slot <data>/meldbeleid.lock (bezet = overslaan), zaad, hartslag mb_tik_ok aan het BEGIN
#   2. schema's: onderhoudsvensters één keer toepassen op de monitors en terugdraaien als het schema uit/gewist/gewijzigd is
#   3. verzamelen (verzamel.alles), gebeurtenismeldingen sluiten (data.auto_op), beleid opnieuw toewijzen als het beleid-id verandert
#   4. opruimen: verzendingen zonder uitkomst bij een claim > 180 s worden 'onbekend' (nooit opnieuw), webpush > 15 min 'web niet actief'
#   5. plannen (zonder te schrijven): welke meldingen en herkansingen zijn aan de beurt, per kanaal stilte/onderhoud, stroomonderbreker,
#      plafonds (per uur, per bron, app per dag) en of het kanaal bundelt (meer dan V5_MB_BUNDEL)
#   6. claimen: per melding één voorwaardelijke UPDATE (stap, staat, volgende, stil_tot, claim) en in dezelfde transactie de
#      mb_verzending-rijen (ok NULL = te versturen, -1 = bewust overgeslagen, 0 = herkansing later); rowcount 0 = niets versturen.
#      Webpush-rijen krijgen fout 'wacht' tot bundel en codes vastliggen; pas dan ziet de doorgever ze
#   7. versturen buiten de transactie, per kanaal; de eerste fout slaat dat kanaal de rest van de tik over (1/5/15/60 min terugval)
#   8. vastleggen: UPDATE … WHERE id=? AND ok IS NULL, daarna de claim vrijgeven (WHERE claim=:t)
#   9. samenvatting na een stilteperiode (sleutel in meta mb_samenvat_gedaan, gezet samen met de claim)
# Nooit dubbel: wat geclaimd is, gaat hoogstens één keer weg; een uitkomst die niet vastgelegd kon worden, wordt 'onbekend'.
import copy
import fcntl
import hashlib
import os
import sqlite3
import time
from datetime import datetime

from .. import EI, werkdb
from . import beleid as BL, schema as SC, opslag as OP, kanalen as KN
from .model import bericht, bundel as bundel_tekst, samenvatting as samen_tekst, ernst_max, rang

BUDGET_S = 60
CLAIM_OUD_S = 180
WEBPUSH_OUD_S = 900
MAX_PER_TIK = 200
TERUGVAL_S = (60, 300, 900, 3600)
OPGELOST_VERVALT_S = 86400
SAMENVAT_LAAT_S = 6 * 3600
BEWAAR_SLEUTEL_S = 15 * 86400
HART_S = 60
POGINGEN = 2                                          # hoogstens 2 herkansingen per verzending (besluit 17)
BRON_UUR = {"bewaking": ("V5_BEWAKING_MELD_UUR", 6), "prestaties": ("V5_PRESTATIES_MELD_UUR", 2), "configuratie": ("V5_CONFIG_MELD_UUR", 4)}
ECHTE_FOUT = ("timeout", "tls", "auth", "geweigerd", "verbinding", "ontvanger", "inhoud")
ZENDER = {"stuur": None}                              # tests: ZENDER["stuur"] = f(kanaal, bericht) → (ok, fout, extra)


def MB():
    from .. import meldbeleid
    return meldbeleid


def log(*a):
    MB().log("tik:", *a)


def _slot():
    from .. import run as krun
    f = open(os.path.join(krun.data_map(), "meldbeleid.lock"), "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError:
        f.close()
        return None


def _vrij(f):
    try:
        fcntl.flock(f, fcntl.LOCK_UN)
    finally:
        f.close()


# ---------------------------------------------------------------- de context van één tik
class Ctx:
    def __init__(self, c, nu):
        mb = MB()
        self.nu, self.tz = nu, mb.tz_naam()
        self.tw = OP.Toewijzing(c)
        self._ing = {}
        self.stand = werkdb.meta_lees(c, "mb_kanaal_stand", {}) or {}
        self.stand_oud = repr(self.stand)
        self.gefaald = {}
        self.monitor_ip, self.groep_ips = {}, {}
        from .. import bewaking as B
        for r in c.execute("SELECT id, soort, doel, groep FROM mon_monitor"):
            h = B.host_van(dict(r))
            self.monitor_ip[r["id"]] = h
            if r["groep"]:
                self.groep_ips.setdefault(r["groep"], set()).add(h)
        self.sc = {"monitor_ip": self.monitor_ip, "groep_ips": self.groep_ips}
        self.schemas = []
        for r in c.execute("SELECT * FROM mb_schema WHERE actief=1 ORDER BY id"):
            try:
                d, _ = SC.valideer(r["def"])
            except ValueError:
                continue
            self.schemas.append({"id": r["id"], "naam": r["naam"], "def": d, "venster": SC.venster_op(d, nu, self.tz)})
        self.app_rest = max(0, mb.app_dag() - KN.app_vandaag(nu))
        self.uur, self.uur_bron, self.uur_eind = {}, {}, {}
        for r in c.execute("SELECT v.kanaal, m.bron, COUNT(DISTINCT COALESCE(v.bundel, v.id)) n, MIN(v.ts) eerst FROM mb_verzending v"
                           " LEFT JOIN mb_melding m ON m.id=v.melding WHERE v.ok=1 AND v.ts>? AND v.soort<>'test' GROUP BY v.kanaal, m.bron",
                           (nu - 3600,)):
            self.uur[r["kanaal"]] = self.uur.get(r["kanaal"], 0) + r["n"]
            self.uur_bron[(r["kanaal"], r["bron"])] = r["n"]
            self.uur_eind[r["kanaal"]] = min(self.uur_eind.get(r["kanaal"], 10 ** 12), (r["eerst"] or nu) + 3600)

    def ingesteld(self, k):
        if k not in self._ing:
            self._ing[k] = MB().kanaal_ingesteld(k)
        return self._ing[k]

    def houdt_tegen(self, m, k, d):
        """('onderhoud'|'stilte', einde, schema-id) als een actief venster deze melding op dit kanaal tegenhoudt, anders None.
        Onderhoud houdt alles tegen; stilte niet bij door_stilte; bij meer stiltes telt het venster dat het laatst eindigt."""
        best = None
        for s in self.schemas:
            v = s["venster"]
            if not v or not SC.past(s["def"], m, self.sc):
                continue
            if s["def"]["soort"] == "onderhoud":
                return ("onderhoud", v[1], s["id"])
            if not (d or {}).get("door_stilte") and SC.kanaal_past(s["def"], k) and (best is None or v[1] > best[1]):
                best = ("stilte", v[1], s["id"])
        return best


def _uur_grens(bron):
    g = MB().max_uur()
    if bron in BRON_UUR:                              # besluit 55: nooit losser dan de eigen grens van de overgenomen bron
        g = min(g, max(1, EI(*BRON_UUR[bron])))
    return g


# ---------------------------------------------------------------- hartslag, zaad, gebeurtenissen, toewijzen, opruimen
def hartslag(c, nu, bronnen=None):
    oud = werkdb.meta_lees(c, "mb_tik_ok", {}) or {}
    if not isinstance(oud, dict):
        oud = {}
    nieuw = {"ts": nu, "bronnen": bronnen if bronnen is not None else oud.get("bronnen") or {}}
    if nu - int(oud.get("ts") or 0) >= HART_S or nieuw["bronnen"] != (oud.get("bronnen") or {}) or nu < int(oud.get("ts") or 0):
        with werkdb.transactie(c):
            werkdb.meta_zet(c, "mb_tik_ok", nieuw)


def _auto_op(c, nu, tw):
    """Gebeurtenismeldingen (berichtbronnen, traps met herstel_min=0): data.auto_op voorbij → opgelost zonder opgelost-bericht."""
    n = 0
    for r in [OP.rij(x) for x in c.execute("SELECT * FROM mb_melding WHERE staat<>'opgelost' AND data LIKE '%auto_op%'").fetchall()]:
        if int(r["data"].get("auto_op") or 10 ** 12) <= nu:
            with werkdb.transactie(c):
                n += OP.sluit(c, r, nu, tw, reden="gebeurtenis")
    return n


def _toewijzen(c, nu, tw):
    """Besluit 19 en §4.3: opnieuw toewijzen alleen als het beleid-id verandert; het nieuwe beleid start bij de eerste stap met een
    kanaal zonder ok=1 waarvan de tijd voorbij is (vanaf het oorspronkelijke beleid_ts); een melding die nog geen beleid had, telt
    vanaf het aanzetten van het beleid (beleid_ts = aan_ts)."""
    n = 0
    for r in [OP.rij(x) for x in c.execute("SELECT * FROM mb_melding WHERE staat IN ('open','bevestigd') AND claim IS NULL LIMIT 5000")]:
        b = tw.kies(r)
        bid = b["id"] if b else None
        if bid == r["beleid"]:
            continue
        if b is None:
            volg, bt, k = None, r["beleid_ts"], r["stap"]
        else:
            ok = {x[0] for x in c.execute("SELECT DISTINCT kanaal FROM mb_verzending WHERE melding=? AND ok=1", (r["id"],))}
            bt = r["beleid_ts"] if r["beleid"] else max(r["eerst"], int(b.get("aan_ts") or r["eerst"]))
            k = BL.startstap(b["def"], bt, nu, ok)
            volg = BL.volgende(dict(r, beleid_ts=bt, stap=k, herhaald=0), b["def"], nu)
        with werkdb.transactie(c):
            n += c.execute("UPDATE mb_melding SET beleid=?, beleid_ts=?, stap=?, herhaald=0, volgende=?, gewijzigd=? WHERE id=? AND beleid IS ?"
                           " AND claim IS NULL AND staat IN ('open','bevestigd')", (bid, bt, k, volg, werkdb.stempel(), r["id"], r["beleid"])).rowcount
    return n


def opruimen_claims(c, nu):
    """Besluit 11: rijen zonder uitkomst bij een claim van > 180 s krijgen ok=0 'onbekend' (geen herkansing); webpush zonder uitkomst na
    15 min 'web niet actief'. Daarna gaan de oude claims weg."""
    with werkdb.transactie(c):
        a = c.execute("UPDATE mb_verzending SET ok=0, fout='onbekend', opnieuw_na=NULL WHERE ok IS NULL AND kanaal<>'webpush' AND ts<?",
                      (nu - CLAIM_OUD_S,)).rowcount
        b = c.execute("UPDATE mb_verzending SET ok=0, fout='web niet actief', opnieuw_na=NULL WHERE ok IS NULL AND kanaal='webpush' AND ts<?",
                      (nu - WEBPUSH_OUD_S,)).rowcount
        oud = [x[0] for x in c.execute("SELECT id FROM mb_melding WHERE claim IS NOT NULL AND claim<?", (nu - CLAIM_OUD_S,))]
    for mid in oud:
        _geef_vrij(c, mid, None, None)
    return {"onbekend": a, "web_niet_actief": b, "claims": len(oud)}


def _geef_vrij(c, mid, t, msgid):
    kn = sorted({x[0] for x in c.execute("SELECT DISTINCT kanaal FROM mb_verzending WHERE melding=? AND ok=1", (mid,))})
    cond = "claim=?" if t is not None else "claim IS NOT NULL"
    with werkdb.transactie(c):
        c.execute(f"UPDATE mb_melding SET kanalen=?, msgid=COALESCE(msgid, ?), claim=NULL, gewijzigd=? WHERE id=? AND {cond}",
                  (werkdb.js(kn), msgid, werkdb.stempel(), mid) + ((t,) if t is not None else ()))


# ---------------------------------------------------------------- onderhoud uit schema's (besluit 21)
def _hash(s):
    return hashlib.sha1(werkdb.js([s["naam"], s["def"]]).encode()).hexdigest()[:12]


def onderhoud(c, nu, schemas=None):
    """Past actieve onderhoudsvensters die binnen V5_MB_VOORLOOP_S beginnen één keer toe (nooit korter maken) en zet de monitors terug
    als het schema uit, gewist of gewijzigd is terwijl het venster loopt. meta mb_onderhoud = {"<id>@<eind>": {naam, hash, tot,
    monitors: {id: [vorige onderhoud_tot, vorige reden]}}}."""
    from .. import bewaking as B
    mb = MB()
    tz, voor = mb.tz_naam(), mb.voorloop_s()
    if schemas is None:
        schemas = []
        for r in c.execute("SELECT * FROM mb_schema WHERE actief=1 AND soort='onderhoud'"):
            try:
                schemas.append({"id": r["id"], "naam": r["naam"], "def": SC.valideer(r["def"])[0]})
            except ValueError:
                continue
    gewenst = {}
    for s in schemas:
        if s["def"]["soort"] != "onderhoud":
            continue
        for van, tot in SC.vensters(s["def"], nu, tz, marge_d=2):
            if van <= nu + voor and tot > nu:
                gewenst[f"{s['id']}@{tot}"] = (s, tot)
    if not gewenst and not (werkdb.meta_lees(c, "mb_onderhoud", {}) or {}):
        return {}
    uit = {"toegepast": 0, "terug": 0}
    with werkdb.transactie(c):
        # binnen BEGIN IMMEDIATE lezen: werk_plan en de tik kunnen dit tegelijk doen; wie als tweede schrijft, ziet wat de eerste vastlegde
        meta = werkdb.meta_lees(c, "mb_onderhoud", {}) or {}
        oud_repr = repr(meta)
        for k in list(meta):
            e = meta[k]
            g = gewenst.get(k)
            if g and _hash(g[0]) == e.get("hash"):
                continue
            if int(e.get("tot") or 0) > nu:           # loopt nog: schema uit, gewist of gewijzigd → terugzetten
                reden = f"Schema: {e.get('naam')}"
                for mid, (vorig, vreden) in (e.get("monitors") or {}).items():
                    n = c.execute("UPDATE mon_monitor SET onderhoud_tot=?, onderhoud_reden=? WHERE id=? AND onderhoud_tot=? AND onderhoud_reden=?",
                                  (vorig, vreden, mid, e["tot"], reden)).rowcount
                    if n:
                        uit["terug"] += 1
                        B._gebeurtenis(c, nu, mid, "onderhoud", "onderhoud opgeheven (schema uit)", "info", {"schema": k.split("@")[0]})
                werkdb.beslis_log(c, "meldbeleid", "schema:" + k.split("@")[0], "onderhoud opgeheven", reden="schema uit, gewist of gewijzigd")
                del meta[k]
            elif int(e.get("tot") or 0) < nu - BEWAAR_SLEUTEL_S:
                del meta[k]
        mons = [dict(r) for r in c.execute("SELECT id, soort, doel, groep, onderhoud_tot, onderhoud_reden FROM mon_monitor")]
        for k, (s, tot) in gewenst.items():
            if k in meta:                             # één keer toepassen: handmatig opheffen blijft gelden
                continue
            reden, vorige = f"Schema: {s['naam']}"[:200], {}
            for m in mons:
                if not SC.monitor_past(s["def"], dict(m, host=B.host_van(m))):
                    continue
                n = c.execute("UPDATE mon_monitor SET onderhoud_tot=?, onderhoud_reden=? WHERE id=? AND COALESCE(onderhoud_tot, 0) < ?",
                              (tot, reden, m["id"], tot)).rowcount
                if n:
                    vorige[m["id"]] = [m["onderhoud_tot"], m["onderhoud_reden"]]
                    B._gebeurtenis(c, nu, m["id"], "onderhoud", f"onderhoud tot {datetime.fromtimestamp(tot, SC.zone(tz)).strftime('%d/%m %H:%M')} ({reden})",
                                   "info", {"schema": s["id"]})
            meta[k] = {"naam": s["naam"], "hash": _hash(s), "tot": tot, "monitors": vorige}
            uit["toegepast"] += len(vorige)
            werkdb.beslis_log(c, "meldbeleid", "schema:" + s["id"], "onderhoud", reden=reden, data={"tot": tot, "monitors": len(vorige)})
        if repr(meta) != oud_repr:
            werkdb.meta_zet(c, "mb_onderhoud", meta)
    return uit


# ---------------------------------------------------------------- plannen
def _beslis(ctx, m, d, k, soort, al_start):
    if not ctx.ingesteld(k):
        return ("niet ingesteld",)
    h = ctx.houdt_tegen(m, k, d)
    if h:
        return h
    if soort == "start" and k in al_start:            # elk kanaal hoogstens één startbericht (besluit 19)
        return ("dubbel",)
    if k == "app" and ctx.app_rest <= 0:
        return ("app plafond",)
    st = ctx.stand.get(k) or {}
    if int(st.get("tot") or 0) > ctx.nu:
        return ("breker", int(st["tot"]), st.get("fout") or "verbinding")
    return ("stuur",)


def _melding_plan(c, ctx, m):
    """Wat er voor één melding die aan de beurt is gebeurt: None (alleen volgende bijwerken, in uit['update']) of een plan."""
    nu = ctx.nu
    d = ctx.tw.def_van(m.get("beleid"))
    if m["staat"] == "opgelost":
        if nu - int(m.get("opgelost_ts") or nu) > OPGELOST_VERVALT_S:
            return {"update": None}
        kanalen = sorted({x[0] for x in c.execute("SELECT DISTINCT kanaal FROM mb_verzending WHERE melding=? AND ok=1 AND soort IN"
                                                  " ('start','escalatie','herhaal')", (m["id"],))})
        if not kanalen:
            return {"update": None}
        soort, k, stap2, herhaald2, volg2 = "opgelost", None, m["stap"], m["herhaald"], None
    else:
        if not d:
            return {"update": None}
        if m.get("stil_tot") and int(m["stil_tot"]) > nu:
            return {"update": int(m["stil_tot"])}
        k, soort = BL.doelstap(m, d, nu)
        if k is None:
            v = BL.volgende(m, d, nu)
            return {"update": v} if v != m.get("volgende") else None
        kanalen = d["stappen"][k]["kanalen"]
        if soort == "herhaal":
            stap2, herhaald2 = m["stap"], BL.herhaald_na(m, d, nu)
        else:
            stap2, herhaald2 = k + 1, m["herhaald"]
        volg2 = BL.volgende(dict(m, stap=stap2, herhaald=herhaald2), d, nu)
    al_start = {x[0] for x in c.execute("SELECT DISTINCT kanaal FROM mb_verzending WHERE melding=? AND ok=1 AND soort='start'", (m["id"],))}
    besl = {kn: _beslis(ctx, m, d, kn, soort, al_start) for kn in kanalen}
    ingesteld = [kn for kn, b in besl.items() if b[0] != "niet ingesteld"]
    gehouden = [kn for kn in ingesteld if besl[kn][0] in ("stilte", "onderhoud")]
    if ingesteld and len(gehouden) == len(ingesteld):  # besluit 18: alles tegengehouden → de stap schuift niet; wacht tot het einde
        data = copy.deepcopy(m["data"])      # diep: stil en stil_kanalen zijn zelf dicts
        for kn in gehouden:
            if besl[kn][0] == "stilte":
                # zonder rij 'stilte' onthoudt de melding welke kanalen de stilte tegenhield (voor de samenvatting, besluit 23);
                # alleen die van dit venster: een nieuw einde begint een nieuwe lijst
                if (data.get("stil") or {}).get(besl[kn][2]) != besl[kn][1]:
                    data.setdefault("stil_kanalen", {})[besl[kn][2]] = []
                data.setdefault("stil", {})[besl[kn][2]] = besl[kn][1]
                sk = data.setdefault("stil_kanalen", {}).setdefault(besl[kn][2], [])
                if kn not in sk:
                    sk.append(kn)
        return {"update": min(besl[kn][1] for kn in gehouden), "data": data}
    return {"m": m, "d": d, "soort": soort, "stap": k, "stap2": stap2, "herhaald2": herhaald2, "volg2": volg2, "besl": besl}


def _herkans_plan(c, ctx, v):
    nu = ctx.nu
    m = OP.lees(c, v["melding"]) if v["melding"] else None
    if m is None:
        return {"v": v, "besl": ("weg",)}
    d = ctx.tw.def_van(m.get("beleid"))
    stopt = (d or {}).get("bevestig_stopt", True)
    if v["soort"] == "opgelost":
        vervallen = m["staat"] != "opgelost" or nu - int(m.get("opgelost_ts") or nu) > OPGELOST_VERVALT_S
    else:
        # een gebeurtenis (overgenomen bericht, trap zonder herstel) die alleen door auto_op sloot, is geen opgelost probleem: haar
        # uitgestelde startbericht (plafond, kanaalfout) gaat alsnog weg (besluit 3: overname zonder verlies), tenzij ze bevestigd werd
        gebeurtenis = (v["soort"] == "start" and m["staat"] == "opgelost" and (m.get("data") or {}).get("reden") == "gebeurtenis"
                       and not (m.get("bevestigd_ts") and stopt))
        vervallen = (m["staat"] == "opgelost" and not gebeurtenis) or (m["staat"] == "bevestigd" and stopt)
    if vervallen:
        return {"v": v, "m": m, "besl": ("vervallen",)}
    if v["soort"] != "opgelost" and int(m.get("stil_tot") or 0) > nu:   # '1 u stil' geldt ook voor herkansingen
        return {"v": v, "m": m, "besl": ("later", int(m["stil_tot"]))}
    b = _beslis(ctx, m, d, v["kanaal"], v["soort"], ())
    if b[0] in ("stilte", "onderhoud", "breker"):
        return {"v": v, "m": m, "besl": ("later", b[1])}
    return {"v": v, "m": m, "d": d, "besl": b}


def _plafonds(ctx, plannen, herkans):
    """Per kanaal: bundelen bij meer dan V5_MB_BUNDEL (of een achterstand van herkansingen na een storing, besluit 17); dan het uurplafond
    (V5_MB_MAX_UUR, per overgenomen bron het strengste, besluit 55). Wat niet past, wordt een herkansing 'plafond' na het uur."""
    mb = MB()
    per = {}
    for p in plannen:
        for kn, b in p["besl"].items():
            if b[0] == "stuur":
                per.setdefault(kn, []).append(("m", p, kn))
    for h in herkans:
        if h["besl"][0] == "stuur":
            per.setdefault(h["v"]["kanaal"], []).append(("h", h, h["v"]["kanaal"]))
    bundel = {}
    for kn, items in per.items():
        n_h = sum(1 for x in items if x[0] == "h")
        bundel[kn] = len(items) > mb.bundel() or n_h > 1
        vrij = mb.max_uur() - ctx.uur.get(kn, 0)
        eind = ctx.uur_eind.get(kn) or ctx.nu + 3600
        bron_n = {}

        def past(bron):
            g = _uur_grens(bron)
            return ctx.uur_bron.get((kn, bron), 0) + bron_n.get(bron, 0) < g

        def neem(x):
            bron = (x[1]["m"] or {}).get("bron")
            bron_n[bron] = bron_n.get(bron, 0) + (0 if bundel[kn] and bron_n.get(bron) else 1)

        def zet_plafond(x):
            if x[0] == "m":
                x[1]["besl"][kn] = ("plafond", eind)
            else:
                x[1]["besl"] = ("plafond", eind)
            ctx.stand.setdefault(kn, {})["plafond_ts"] = ctx.nu

        items.sort(key=lambda x: (-rang((x[1]["m"] or {}).get("ernst")), (x[1]["m"] or {}).get("eerst") or 0))
        gebruikt = 0
        for x in items:
            bron = (x[1]["m"] or {}).get("bron")
            nodig = 0 if bundel[kn] and gebruikt else 1
            if kn == "app" and gebruikt + nodig > ctx.app_rest:   # het dagplafond van de app: overslaan, niet later (besluit 55)
                if x[0] == "m":
                    x[1]["besl"][kn] = ("app plafond",)
                else:
                    x[1]["besl"] = ("app plafond",)
                continue
            if gebruikt + nodig > vrij or not past(bron):
                zet_plafond(x)
                continue
            gebruikt += nodig
            neem(x)
    return bundel


# ---------------------------------------------------------------- claimen (besluit 11)
def _rij(c, nu, melding, soort, kanaal, stap, ok=None, fout=None, opnieuw_na=None, poging=0):
    return c.execute("INSERT INTO mb_verzending(ts, melding, soort, kanaal, stap, ok, fout, opnieuw_na, poging) VALUES(?,?,?,?,?,?,?,?,?)",
                     (nu, melding, soort, kanaal, stap, ok, fout, opnieuw_na, poging)).lastrowid


def _rijen_voor(c, nu, mid, soort, stap, besl, data):
    """De mb_verzending-rijen van één claim. Geeft [(kanaal, verzending-id)] voor wat verstuurd moet worden."""
    te = []
    for kn, b in besl.items():
        w = b[0]
        if w == "stuur":                              # webpush: 'wacht' tot bundel en codes vastliggen (de doorgever slaat hem over)
            te.append((kn, _rij(c, nu, mid, soort, kn, stap, None, "wacht" if kn == "webpush" else None)))
        elif w == "niet ingesteld":                  # één keer per melding (§5.1)
            if not c.execute("SELECT 1 FROM mb_verzending WHERE melding=? AND kanaal=? AND fout='niet ingesteld'", (mid, kn)).fetchone():
                _rij(c, nu, mid, soort, kn, stap, -1, "niet ingesteld")
        elif w in ("stilte", "onderhoud"):
            _rij(c, nu, mid, soort, kn, stap, -1, "stilte")
            if w == "stilte":
                data.setdefault("stil", {})[b[2]] = b[1]
        elif w == "app plafond":
            _rij(c, nu, mid, soort, kn, stap, -1, "plafond")
        elif w == "breker":
            _rij(c, nu, mid, soort, kn, stap, 0, b[2], b[1], 0)
        elif w == "plafond":
            _rij(c, nu, mid, soort, kn, stap, 0, "plafond", b[1], 0)
    return te


def claim(c, ctx, p, t):
    """Eén voorwaardelijke UPDATE + de rijen, in één BEGIN IMMEDIATE. Geeft [(kanaal, verzending-id)] of None (iemand anders, of de
    staat veranderde: niets versturen)."""
    m, nu = p["m"], ctx.nu
    data = copy.deepcopy(m["data"])          # diep: anders past _rijen_voor data.stil van m mee aan en lijkt er niets veranderd
    with werkdb.transactie(c):
        if p["soort"] == "opgelost":
            n = c.execute("UPDATE mb_melding SET claim=?, volgende=NULL WHERE id=? AND staat='opgelost' AND volgende=? AND (claim IS NULL OR claim<?)",
                          (t, m["id"], m["volgende"], nu - CLAIM_OUD_S)).rowcount
        else:
            n = c.execute("UPDATE mb_melding SET claim=?, stap=?, volgende=?, herhaald=? WHERE id=? AND stap=? AND staat=? AND volgende=?"
                          " AND (stil_tot IS NULL OR stil_tot<=?) AND (claim IS NULL OR claim<?)",
                          (t, p["stap2"], p["volg2"], p["herhaald2"], m["id"], m["stap"], m["staat"], m["volgende"], nu, nu - CLAIM_OUD_S)).rowcount
        if n != 1:
            return None
        stap = p["stap"] if p["soort"] != "herhaal" else len(p["d"]["stappen"]) + int(m["herhaald"] or 0)
        te = _rijen_voor(c, nu, m["id"], p["soort"], stap, p["besl"], data)
        if data != m["data"]:
            c.execute("UPDATE mb_melding SET data=? WHERE id=?", (werkdb.js(data), m["id"]))
        if not te:
            c.execute("UPDATE mb_melding SET claim=NULL WHERE id=? AND claim=?", (m["id"], t))
    p["te"] = te
    return te


def claim_herkans(c, ctx, h, t):
    v, b, nu = h["v"], h["besl"], ctx.nu
    with werkdb.transactie(c):
        if b[0] == "later":
            c.execute("UPDATE mb_verzending SET opnieuw_na=? WHERE id=? AND ok=0 AND opnieuw_na=?", (b[1], v["id"], v["opnieuw_na"]))
            return None
        n = c.execute("UPDATE mb_verzending SET opnieuw_na=NULL WHERE id=? AND ok=0 AND opnieuw_na=?", (v["id"], v["opnieuw_na"])).rowcount
        if n != 1 or b[0] == "weg":
            return None
        args = (c, nu, v["melding"], v["soort"], v["kanaal"], v["stap"])
        if b[0] == "vervallen":
            _rij(*args, -1, "vervallen", None, v["poging"])
            return None
        if b[0] == "app plafond":
            _rij(*args, -1, "plafond", None, v["poging"])
            return None
        if b[0] == "plafond":
            _rij(*args, 0, "plafond", b[1], v["poging"])
            return None
        if b[0] == "niet ingesteld":
            _rij(*args, -1, "niet ingesteld", None, v["poging"])
            return None
        vid = _rij(*args, None, "wacht" if v["kanaal"] == "webpush" else None, None, v["poging"])
    h["vid"] = vid
    return vid


# ---------------------------------------------------------------- versturen en vastleggen
def _stuur(kanaal, b):
    f = ZENDER["stuur"] or KN.stuur
    return f(kanaal, b)


def vastleggen(c, ids, ok, fout, opnieuw_na, poging, bundel=None):
    """Legt de uitkomst vast (alleen rijen die nog onderweg zijn). Tests vervangen dit om een mislukte schrijfactie na te bootsen."""
    with werkdb.transactie(c):
        for i in ids:
            c.execute("UPDATE mb_verzending SET ok=?, fout=?, opnieuw_na=?, poging=?, bundel=? WHERE id=? AND ok IS NULL",
                      (ok, fout, opnieuw_na, poging, bundel if len(ids) > 1 else None, i))


def _bericht(ctx, m, soort, stap, d):
    mb = MB()
    n = len(d["stappen"]) if d else 1
    b = bericht(m, soort, mb.BRON_NAAM.get(m["bron"], m["bron"]), ctx.tz, ctx.nu, k=(stap or 0) + 1, n=n)
    data = m.get("data") or {}
    ext = data.get("extern") if isinstance(data.get("extern"), dict) else None
    intern = data.get("titel_intern")
    if ext:
        e = bericht(dict(m, titel=ext.get("titel") or m["titel"], tekst=ext.get("tekst") or ""), soort,
                    mb.BRON_NAAM.get(m["bron"], m["bron"]), ctx.tz, ctx.nu, k=(stap or 0) + 1, n=n)
        b["extern"] = e
    elif isinstance(intern, str) and intern.strip() and intern != m["titel"]:
        # kern.passief (trap): de titel is al extern-veilig ("Poort 12 van sw-1 is down"); de interne (met ifName) staat in
        # data.titel_intern en gaat alleen naar e-mail, of naar iedereen met V5_MB_RUW_EXTERN=1 (besluit 38)
        e = b
        b = bericht(dict(m, titel=intern), soort, mb.BRON_NAAM.get(m["bron"], m["bron"]), ctx.tz, ctx.nu, k=(stap or 0) + 1, n=n)
        b["extern"] = e
    ruw = data.get("ruw")
    if ruw is True:                                   # oude vorm: de geredigeerde regel staat in data.voorbeeld
        ruw = data.get("voorbeeld")
    b.update(id=m["id"], ids=[m["id"]], bron=m["bron"], staat=m["staat"], ernst=m["ernst"], soort=soort, nu=ctx.nu, msgid=m.get("msgid"),
             ruw=ruw if isinstance(ruw, str) and ruw else None)
    return b


def _codes(c, ctx, kn, m, volg2):
    """Eenmalige codes (mb_code) voor app en webpush (e en s, 24 u) en ntfy (alleen s, tot het einde van de stap; besluit 30)."""
    nu = ctx.nu
    if kn in ("app", "webpush"):
        soorten, tot = ("e", "s"), nu + 86400
    elif kn == "ntfy" and MB().ntfy_knoppen():
        soorten, tot = ("s",), min(nu + 86400, int(volg2 or nu + 86400))
    else:
        return {}
    try:
        with werkdb.transactie(c):
            return {s: OP.code_maak(c, s, m["id"], kn, max(tot, nu + 60), nu) for s in soorten}
    except sqlite3.Error:
        return {}


def _uitslag(c, ctx, kn, ids, ok, fout, poging, bundel=None):
    nu = ctx.nu
    st = ctx.stand.setdefault(kn, {})
    if ok is None:
        return
    if ok:
        vastleggen(c, ids, 1, None, None, poging, bundel)
        st.update(fouten=0, tot=0, laatste_ok=nu)
        ctx.uur[kn] = ctx.uur.get(kn, 0) + 1
        return
    if fout == "niet ingesteld":
        vastleggen(c, ids, -1, fout, None, poging, bundel)
        return
    if fout == "onbekend":                            # misschien toch afgeleverd (e-mail na de totale grens): nooit opnieuw, geen breker
        vastleggen(c, ids, 0, fout, None, poging + 1, bundel)
        return
    p = poging + 1
    vastleggen(c, ids, 0, fout, nu + TERUGVAL_S[min(p, len(TERUGVAL_S)) - 1] if p <= POGINGEN else None, p, bundel)
    if fout in ECHTE_FOUT:                            # stroomonderbreker: de rest van de tik niet meer, daarna 1/5/15/60 min
        ctx.gefaald[kn] = fout
        f = int(st.get("fouten") or 0) + 1
        st.update(fouten=f, tot=nu + TERUGVAL_S[min(f, len(TERUGVAL_S)) - 1], fout=fout, laatste_fout=nu)


def verstuur(c, ctx, plannen, herkans, bundel, t):
    """Per kanaal: de berichten van deze tik (gebundeld of apart), buiten elke transactie; webpush wacht op de doorgever."""
    mb = MB()
    per = {}
    for p in plannen:
        for kn, vid in p.get("te") or []:
            per.setdefault(kn, []).append({"vid": vid, "m": p["m"], "soort": p["soort"], "stap": p["stap"], "d": p["d"], "volg2": p.get("volg2"),
                                           "poging": 0})
    for h in herkans:
        if h.get("vid"):
            v = h["v"]
            per.setdefault(v["kanaal"], []).append({"vid": h["vid"], "m": h["m"], "soort": v["soort"], "stap": v["stap"], "d": h.get("d"),
                                                    "poging": v["poging"], "volg2": (h["m"] or {}).get("volgende")})
    msgids = {}
    if per.get("webpush"):                            # eerst: de doorgever ziet de rijen pas als bundel en codes vastliggen
        items = per.pop("webpush")
        ids = [x["vid"] for x in items]
        try:
            if bundel.get("webpush") and len(items) > 1:
                vastleg_bundel(c, ids)
            else:
                for x in items:
                    _codes(c, ctx, "webpush", x["m"], x["volg2"])
            with werkdb.transactie(c):
                c.executemany("UPDATE mb_verzending SET fout=NULL WHERE id=? AND ok IS NULL AND fout='wacht'", [(i,) for i in ids])
        except sqlite3.Error as ex:                   # blijft 'wacht': na 15 min 'web niet actief' (nooit dubbel)
            log("webpush vrijgeven mislukt:", type(ex).__name__)
    for kn, items in per.items():
        bund = bundel.get(kn) and len(items) > 1
        if bund:
            groepen = [items]
        else:
            groepen = [[x] for x in items]
        for g in groepen:
            ids = [x["vid"] for x in g]
            poging = max(x["poging"] for x in g)
            if kn in ctx.gefaald:
                st = ctx.stand.get(kn) or {}
                vastleggen(c, ids, 0, ctx.gefaald[kn], int(st.get("tot") or ctx.nu + 60), poging, ids[0] if len(ids) > 1 else None)
                continue
            if len(g) > 1:
                berichten = [_bericht(ctx, x["m"], x["soort"], x["stap"], x["d"]) for x in g]
                b = bundel_tekst([KN.inhoud(y, kn)[0] for y in berichten], [y["ernst"] for y in berichten])
                b.update(bundel=True, ids=[x["m"]["id"] for x in g], id=None, soort="bundel", ernst=ernst_max(*[y["ernst"] for y in berichten]),
                         nu=ctx.nu)
            else:
                x = g[0]
                b = _bericht(ctx, x["m"], x["soort"], x["stap"], x["d"])
                b["codes"] = _codes(c, ctx, kn, x["m"], x["volg2"])
            try:
                ok, fout, extra = _stuur(kn, b)
            except Exception as ex:                   # een kanaal werpt nooit; voor de zekerheid
                ok, fout, extra = False, "verbinding", {}
                log(kn, type(ex).__name__)
            try:
                _uitslag(c, ctx, kn, ids, ok, fout, poging, ids[0] if len(ids) > 1 else None)
            except sqlite3.Error as ex:               # vastleggen mislukt: de claim blijft, na 180 s 'onbekend' (nooit dubbel)
                log("vastleggen mislukt:", type(ex).__name__)
                continue
            if ok and extra.get("msgid") and len(g) == 1:
                msgids[g[0]["m"]["id"]] = extra["msgid"]
    for p in plannen:
        if p.get("te"):
            try:
                if not c.execute("SELECT 1 FROM mb_verzending WHERE melding=? AND ok IS NULL AND kanaal<>'webpush' LIMIT 1", (p["m"]["id"],)).fetchone():
                    _geef_vrij(c, p["m"]["id"], t, msgids.get(p["m"]["id"]))
            except sqlite3.Error as ex:
                log("vrijgeven mislukt:", type(ex).__name__)
    if mb and repr(ctx.stand) != ctx.stand_oud:
        try:
            with werkdb.transactie(c):
                werkdb.meta_zet(c, "mb_kanaal_stand", ctx.stand)
        except sqlite3.Error:
            pass


def vastleg_bundel(c, ids):
    with werkdb.transactie(c):
        for i in ids:
            c.execute("UPDATE mb_verzending SET bundel=? WHERE id=? AND ok IS NULL AND fout='wacht'", (ids[0], i))


# ---------------------------------------------------------------- samenvatting na stilte (besluit 23)
def samenvattingen(c, ctx):
    nu, uit = ctx.nu, 0
    gedaan = werkdb.meta_lees(c, "mb_samenvat_gedaan", {}) or {}
    for s in ctx.schemas:
        d = s["def"]
        if d["soort"] != "stilte" or not d.get("samenvatting"):
            continue
        for van, tot in SC.vensters(d, nu, ctx.tz, marge_d=1):
            sl = f"{s['id']}@{tot}"
            if tot > nu or nu - tot > SAMENVAT_LAAT_S or sl in gedaan:
                continue
            rijen = [OP.rij(x) for x in c.execute("SELECT * FROM mb_melding WHERE eerst<? AND (opgelost_ts IS NULL OR opgelost_ts>=?)"
                                                  " AND data LIKE '%\"stil\"%'", (tot, van - 86400))]
            rijen = [m for m in rijen if int((m["data"].get("stil") or {}).get(s["id"]) or 0) == tot]
            kanalen = sorted({x[0] for x in c.execute(
                f"SELECT DISTINCT kanaal FROM mb_verzending WHERE fout='stilte' AND ts>=? AND ts<? AND melding IN ({','.join('?' * len(rijen))})",
                [van, tot] + [m["id"] for m in rijen])}) if rijen else []
            kanalen = sorted(set(kanalen) | {k for m in rijen for k in ((m["data"].get("stil_kanalen") or {}).get(s["id"]) or [])
                                             if isinstance(k, str)})
            kanalen = [k for k in kanalen if k != "webpush" and not any(
                o["id"] != s["id"] and o["venster"] and o["def"]["soort"] == "stilte" and SC.kanaal_past(o["def"], k) for o in ctx.schemas)]
            open_ = [m["titel"] for m in rijen if m["staat"] != "opgelost"]
            b = samen_tekst(s["naam"], sum(1 for m in rijen if van <= m["eerst"] < tot), sum(1 for m in rijen if m["staat"] == "opgelost"), open_)
            te = []
            with werkdb.transactie(c):
                g = werkdb.meta_lees(c, "mb_samenvat_gedaan", {}) or {}
                if sl in g:
                    continue
                g[sl] = nu
                g = {k: v for k, v in g.items() if int(k.rsplit("@", 1)[-1] or 0) > nu - BEWAAR_SLEUTEL_S}
                werkdb.meta_zet(c, "mb_samenvat_gedaan", g)
                gedaan = g
                for k in kanalen:
                    te.append((k, _rij(c, nu, None, "samenvatting", k, None)))
            for k, vid in te:
                b2 = dict(b, soort="samenvatting", ernst="info", id=None, ids=[m["id"] for m in rijen], bundel=True, nu=nu)
                ok, fout, _ = _stuur(k, b2)
                try:
                    vastleggen(c, [vid], 1 if ok else 0, None if ok else fout, None, 0 if ok else 1)
                except sqlite3.Error:
                    pass
                uit += 1
    return uit


# ---------------------------------------------------------------- de tik
def tik(nu=None, droog=False):
    """Eén tik (zie boven). Geeft een dict met wat er gebeurde. droog=True: alleen tonen wat aan de beurt is, niets schrijven of sturen."""
    mb = MB()
    nu = int(nu if nu is not None else werkdb.nu())
    if not mb.actief():
        return {"uit": True}
    if droog:
        return _droog(nu)
    f = _slot()
    if f is None:
        return {"overgeslagen": "er loopt al een tik"}
    t0 = time.monotonic()
    uit = {"nu": nu}
    try:
        c = werkdb.verbind()
        try:
            mb.zaai(c)
            hartslag(c, nu)
            uit["onderhoud"] = onderhoud(c, nu)
            uit["bronnen"] = __import__("kern.meldbeleid.verzamel", fromlist=["alles"]).alles(nu)
            ctx = Ctx(c, nu)
            uit["auto_op"] = _auto_op(c, nu, ctx.tw)
            uit["toegewezen"] = _toewijzen(c, nu, ctx.tw)
            uit["opruimen"] = opruimen_claims(c, nu)
            uit.update(_ronde(c, ctx, nu, t0))
            uit["samenvatting"] = samenvattingen(c, ctx)
            hartslag(c, nu, {k: {x: v.get(x) for x in ("vers", "fout", "n", "aan")} for k, v in uit["bronnen"].items()})
        finally:
            c.close()
    except sqlite3.OperationalError as ex:            # locked, disk full: de tik stopt; alle staat zit in werk.db
        log("gestopt:", type(ex).__name__, str(ex)[:60])
        uit["fout"] = str(ex)[:80]
    finally:
        _vrij(f)
    uit["duur_s"] = round(time.monotonic() - t0, 2)
    return uit


def _ronde(c, ctx, nu, t0):
    """Plannen, claimen, versturen, vastleggen."""
    plannen, herkans, n_upd = [], [], 0
    rijen = [OP.rij(x) for x in c.execute(
        "SELECT * FROM mb_melding WHERE staat IN ('open','bevestigd') AND volgende IS NOT NULL AND volgende<=? AND (claim IS NULL OR claim<?)"
        " ORDER BY volgende, id LIMIT ?", (nu, nu - CLAIM_OUD_S, MAX_PER_TIK))]
    rijen += [OP.rij(x) for x in c.execute(
        "SELECT * FROM mb_melding WHERE staat='opgelost' AND volgende IS NOT NULL AND volgende<=? AND (claim IS NULL OR claim<?)"
        " ORDER BY volgende, id LIMIT ?", (nu, nu - CLAIM_OUD_S, MAX_PER_TIK))]
    for m in rijen:
        if time.monotonic() - t0 > BUDGET_S:          # tijdsbudget: de rest blijft aan de beurt voor de volgende tik
            break
        p = _melding_plan(c, ctx, m)
        if p is None:
            continue
        if "update" in p:
            with werkdb.transactie(c):
                n_upd += c.execute("UPDATE mb_melding SET volgende=?, data=COALESCE(?, data) WHERE id=? AND volgende=? AND staat=? AND"
                                   " (claim IS NULL OR claim<?)", (p["update"], werkdb.js(p["data"]) if p.get("data") else None, m["id"],
                                                                   m["volgende"], m["staat"], nu - CLAIM_OUD_S)).rowcount
            continue
        plannen.append(p)
    for v in c.execute("SELECT * FROM mb_verzending WHERE ok=0 AND opnieuw_na IS NOT NULL AND opnieuw_na<=? ORDER BY id LIMIT ?",
                       (nu, MAX_PER_TIK)).fetchall():
        herkans.append(_herkans_plan(c, ctx, dict(v)))
    bundel = _plafonds(ctx, plannen, herkans)
    t = nu
    geclaimd = [p for p in plannen if claim(c, ctx, p, t) is not None]
    for h in herkans:
        claim_herkans(c, ctx, h, t)
    verstuur(c, ctx, geclaimd, herkans, bundel, t)
    return {"verstuurd": sum(len(p.get("te") or []) for p in geclaimd) + sum(1 for h in herkans if h.get("vid")), "geclaimd": len(geclaimd),
            "bijgewerkt": n_upd, "herkansingen": sum(1 for h in herkans if h.get("vid"))}


def _droog(nu):
    c = werkdb.verbind(schrijven=False)
    try:
        ctx = Ctx(c, nu)
        uit = []
        for m in [OP.rij(x) for x in c.execute("SELECT * FROM mb_melding WHERE volgende IS NOT NULL AND volgende<=? ORDER BY volgende LIMIT 50",
                                               (nu,))]:
            p = _melding_plan(c, ctx, m)
            if p and "besl" in p:
                uit.append({"id": m["id"], "titel": m["titel"], "soort": p["soort"], "kanalen": {k: b[0] for k, b in p["besl"].items()}})
        return {"droog": True, "aan_de_beurt": uit}
    finally:
        c.close()


def test(kanaal, nu=None):
    """Een testbericht naar één kanaal (POST meldbeleid/test, python -m kern.meldbeleid test <kanaal>): een mb_verzending-rij soort 'test'.
    Geeft {ok, fout}."""
    from .model import test as test_tekst
    mb = MB()
    nu = int(nu if nu is not None else werkdb.nu())
    if kanaal not in mb.KANALEN or kanaal == "gui":
        raise ValueError("onbekend kanaal")
    b = dict(test_tekst(mb.KANAAL_NAAM.get(kanaal, kanaal), mb.tz_naam(), nu), soort="test", ernst="info", id=None, ids=[], nu=nu)
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            vid = _rij(c, nu, None, "test", kanaal, None)
        if kanaal == "webpush":
            return {"ok": True, "fout": None, "wacht": True}
        ok, fout, _ = _stuur(kanaal, b) if mb.kanaal_ingesteld(kanaal) else (False, "niet ingesteld", {})
        vastleggen(c, [vid], 1 if ok else (-1 if fout == "niet ingesteld" else 0), None if ok else fout, None, 0)
        return {"ok": bool(ok), "fout": None if ok else fout}
    finally:
        c.close()
