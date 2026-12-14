# kern/meldbeleid/beheer.py — ext59: wat de API (ext59_meldbeleid) en het Stappenplan lezen en bewaren: het overzicht (§12.3), de
# meldingen en één melding met haar verzendingen, beleiden en schema's (lijst, bewaren met validatie, volgorde, wissen, proef), de
# webpush-outbox voor de doorgever (besluit 1) en het zaad van de voorbeelden (besluit 20: idempotent via meta mb_zaad, alle uit).
import secrets

from .. import werkdb
from . import beleid as BL, schema as SC, opslag as OP
from .model import schoon_uit, bericht, bundel as bundel_tekst

BELEID_VOORBEELD = (
    ("b_voorbeeld_escalatie", "Escalatie (voorbeeld)", 1,
     {"als": {"bronnen": ["bewaking", "netwerk", "ai", "syslog", "trap"], "ernst_min": "hoog"},
      "stappen": [{"na_min": 0, "kanalen": ["webpush", "ntfy"]}, {"na_min": 15, "kanalen": ["telegram", "email"]}],
      "herhaal_min": 0, "herhaal_max": 0, "opgelost": True, "bevestig_stopt": True, "door_stilte": False}),
    ("b_voorbeeld_rustig", "Alleen e-mail (voorbeeld)", 2,
     {"als": {"bronnen": ["prestaties", "configuratie"], "ernst_min": "midden"}, "stappen": [{"na_min": 0, "kanalen": ["email"]}],
      "herhaal_min": 0, "herhaal_max": 0, "opgelost": True, "bevestig_stopt": True, "door_stilte": False}),
)
SCHEMA_VOORBEELD = (
    ("s_voorbeeld_nacht", "Nacht (voorbeeld)",
     {"soort": "stilte", "wanneer": {"herhaling": "dag", "van": "23:00", "tot": "07:00"}, "bereik": {"kanalen": ["telegram", "email"]},
      "samenvatting": True}),
)


def MB():
    from .. import meldbeleid
    return meldbeleid


def zaai(c):
    """De voorbeelden één keer (alle uit): BEGIN IMMEDIATE, meta mb_zaad lezen; ontbreekt die, dan INSERT OR IGNORE en mb_zaad=1 in
    dezelfde transactie. Een gewist voorbeeld komt dus nooit terug. Geeft True als er gezaaid werd."""
    if werkdb.meta_lees(c, "mb_zaad"):
        return False
    with werkdb.transactie(c):
        if werkdb.meta_lees(c, "mb_zaad"):
            return False
        nu = werkdb.nu()
        for bid, naam, volg, d in BELEID_VOORBEELD:
            c.execute("INSERT OR IGNORE INTO mb_beleid(id, naam, actief, volgorde, def, gewijzigd, door) VALUES(?,?,0,?,?,?,'zaad')",
                      (bid, naam, volg, werkdb.js(BL.valideer(d)[0]), nu))
        for sid, naam, d in SCHEMA_VOORBEELD:
            c.execute("INSERT OR IGNORE INTO mb_schema(id, naam, actief, soort, def, gewijzigd, door) VALUES(?,?,0,?,?,?,'zaad')",
                      (sid, naam, d["soort"], werkdb.js(SC.valideer(d)[0]), nu))
        werkdb.meta_zet(c, "mb_zaad", 1)
    return True


# ---------------------------------------------------------------- beleiden
def _verbind(c):
    return (c, False) if c is not None else (werkdb.verbind(), True)


def beleid_lijst(c=None):
    """{beleid: [{id, naam, actief, volgorde, def, dekt_open, stap1_ingesteld, niet_ingesteld}], terugval: {…} | None}."""
    mb = MB()
    c, eigen = _verbind(c)
    try:
        bl = OP.beleiden(c)
        open_ = [OP.rij(r) for r in c.execute("SELECT * FROM mb_melding WHERE staat IN ('open','bevestigd')")]
        uit = []
        for b in bl:
            ok, niet = BL.stap1_ingesteld(b["def"], mb.kanaal_ingesteld)
            uit.append(dict(b, dekt_open=sum(1 for m in open_ if BL.past(b["def"], m)), stap1_ingesteld=ok,
                            niet_ingesteld=sorted({k for s in b["def"]["stappen"] for k in s["kanalen"] if not mb.kanaal_ingesteld(k)})))
        tw = OP.Toewijzing(c)
        return {"beleid": uit, "terugval": tw.terugval if tw.overgenomen else None, "overgenomen": sorted(tw.overgenomen)}
    finally:
        if eigen:
            c.close()


def beleid_bewaar(b, door="gui", nu=None):
    """{id?, naam, actief, def} → {ok, beleid, waarschuwingen}. Aanzetten met een stap 1 zonder ingesteld kanaal → ValueError (besluit
    50b); opslaan zonder aanzetten mag, met waarschuwing."""
    mb = MB()
    nu = int(nu if nu is not None else werkdb.nu())
    if not isinstance(b, dict):
        raise ValueError("beleid: een object verwacht")
    naam = schoon_uit(b.get("naam"), 60)
    if not naam:
        raise ValueError("naam: verplicht (hoogstens 60 tekens)")
    d, w = BL.valideer(b.get("def") or {}, mb.kanaal_ingesteld)
    actief = BL._bool(b.get("actief"), "actief", False)
    ok, niet = BL.stap1_ingesteld(d, mb.kanaal_ingesteld)
    if actief and not ok:
        raise ValueError(f"stap 1 heeft geen ingesteld kanaal: {BL.lijst_tekst([BL.NAAM_KORT.get(k, k) for k in niet])}")
    bid = str(b.get("id") or "").strip()
    if bid == BL.TERUGVAL:
        raise ValueError("het terugvalbeleid is niet bewerkbaar")
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            oud = c.execute("SELECT * FROM mb_beleid WHERE id=?", (bid,)).fetchone() if bid else None
            if bid and not oud:
                raise ValueError("onbekend beleid")
            if not oud:
                if c.execute("SELECT COUNT(*) FROM mb_beleid").fetchone()[0] >= BL.MAX_BELEID:
                    raise ValueError(f"hoogstens {BL.MAX_BELEID} beleiden")
                bid = "b_" + secrets.token_hex(4)
                volg = (c.execute("SELECT MAX(volgorde) FROM mb_beleid").fetchone()[0] or 0) + 1
            else:
                volg = oud["volgorde"]
            aan_ts = nu if actief and not (oud and oud["actief"]) else (oud["aan_ts"] if oud else None)
            c.execute("INSERT INTO mb_beleid(id, naam, actief, volgorde, def, aan_ts, gewijzigd, door) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO"
                      " UPDATE SET naam=excluded.naam, actief=excluded.actief, def=excluded.def, aan_ts=excluded.aan_ts,"
                      " gewijzigd=excluded.gewijzigd, door=excluded.door", (bid, naam, int(actief), volg, werkdb.js(d), aan_ts, nu, door))
            werkdb.beslis_log(c, "meldbeleid", f"beleid:{bid}", "bewaar", reden=naam, data={"actief": actief})
        open_ = [OP.rij(r) for r in c.execute("SELECT * FROM mb_melding WHERE staat IN ('open','bevestigd') AND beleid IS NULL")]
        n = sum(1 for m in open_ if BL.past(d, m))
        if actief and n:
            kn = BL.lijst_tekst([BL.NAAM_KORT.get(k, k) for k in d["stappen"][0]["kanalen"]])
            w.append(f"Dit beleid neemt {n} open meldingen over; die krijg je meteen via {kn}.")
        if actief:
            for bron in [x for x in ("bewaking", "prestaties", "configuratie", "ai") if BL.dekt_bron(d, x) and x in mb.bronnen_aan()]:
                w.append(f"{mb.BRON_NAAM[bron]}: de eigen meldingen zwijgen zolang dit beleid aan staat.")
        return {"ok": True, "beleid": {"id": bid, "naam": naam, "actief": actief, "volgorde": volg, "def": d}, "waarschuwingen": w}
    finally:
        c.close()


def beleid_volgorde(ids, door="gui"):
    ids = [str(x) for x in (ids or [])]
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            bestaand = [r[0] for r in c.execute("SELECT id FROM mb_beleid ORDER BY volgorde, id")]
            if sorted(ids) != sorted(bestaand):
                raise ValueError("ids: geef alle beleiden precies één keer")
            for i, bid in enumerate(ids, 1):
                c.execute("UPDATE mb_beleid SET volgorde=? WHERE id=?", (i, bid))
            werkdb.beslis_log(c, "meldbeleid", "beleid:volgorde", "volgorde", data={"ids": ids, "door": door})
        return {"ok": True}
    finally:
        c.close()


def beleid_wis(bid, door="gui"):
    """Wist een beleid; open meldingen krijgen bij de volgende tik opnieuw een beleid."""
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            n = c.execute("DELETE FROM mb_beleid WHERE id=?", (str(bid),)).rowcount
            if not n:
                raise ValueError("onbekend beleid")
            werkdb.beslis_log(c, "meldbeleid", f"beleid:{bid}", "wis", data={"door": door})
        return {"ok": True}
    finally:
        c.close()


# ---------------------------------------------------------------- schema's
def schema_lijst(nu=None, c=None):
    mb = MB()
    nu = int(nu if nu is not None else werkdb.nu())
    c, eigen = _verbind(c)
    try:
        uit = []
        for r in c.execute("SELECT * FROM mb_schema ORDER BY id"):
            try:
                d, _ = SC.valideer(r["def"])
            except ValueError:
                continue
            uit.append({"id": r["id"], "naam": r["naam"], "actief": bool(r["actief"]), "soort": d["soort"], "def": d,
                        "nu_actief": bool(r["actief"] and SC.venster_op(d, nu, mb.tz_naam())),
                        "volgende": SC.volgende_vensters(d, nu, mb.tz_naam(), 5)})
        return {"schemas": uit, "tz": mb.tz_naam()}
    finally:
        if eigen:
            c.close()


def schema_bewaar(s, door="gui", nu=None):
    nu = int(nu if nu is not None else werkdb.nu())
    if not isinstance(s, dict):
        raise ValueError("schema: een object verwacht")
    naam = schoon_uit(s.get("naam"), 60)
    if not naam:
        raise ValueError("naam: verplicht (hoogstens 60 tekens)")
    d, w = SC.valideer(s.get("def") or {})
    actief = BL._bool(s.get("actief"), "actief", False)
    sid = str(s.get("id") or "").strip()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            if sid and not c.execute("SELECT 1 FROM mb_schema WHERE id=?", (sid,)).fetchone():
                raise ValueError("onbekend schema")
            if not sid:
                if c.execute("SELECT COUNT(*) FROM mb_schema").fetchone()[0] >= SC.MAX_SCHEMA:
                    raise ValueError(f"hoogstens {SC.MAX_SCHEMA} schema's")
                sid = "s_" + secrets.token_hex(4)
            c.execute("INSERT INTO mb_schema(id, naam, actief, soort, def, gewijzigd, door) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET"
                      " naam=excluded.naam, actief=excluded.actief, soort=excluded.soort, def=excluded.def, gewijzigd=excluded.gewijzigd,"
                      " door=excluded.door", (sid, naam, int(actief), d["soort"], werkdb.js(d), nu, door))
            werkdb.beslis_log(c, "meldbeleid", f"schema:{sid}", "bewaar", reden=naam, data={"actief": actief})
        return {"ok": True, "schema": {"id": sid, "naam": naam, "actief": actief, "soort": d["soort"], "def": d}, "waarschuwingen": w}
    finally:
        c.close()


def schema_wis(sid, door="gui"):
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            n = c.execute("DELETE FROM mb_schema WHERE id=?", (str(sid),)).rowcount
            if not n:
                raise ValueError("onbekend schema")
            werkdb.beslis_log(c, "meldbeleid", f"schema:{sid}", "wis", data={"door": door})
        return {"ok": True}
    finally:
        c.close()


def schema_proef(d, nu=None):
    """De volgende 5 vensters van een schema zonder op te slaan: {vensters: [{van, tot, duur_min, dst}]}."""
    nu = int(nu if nu is not None else werkdb.nu())
    d, w = SC.valideer(d)
    return {"vensters": SC.volgende_vensters(d, nu, MB().tz_naam(), 5), "waarschuwingen": w}


# ---------------------------------------------------------------- meldingen
_LIJST = ("id", "bron", "sleutel", "staat", "ernst", "titel", "toestel", "eerst", "laatst", "opgelost_ts", "beleid", "stap", "volgende", "stil_tot",
          "bevestigd_ts", "bevestigd_door")


def _volgende_kanalen(m, defs):
    d = defs.get(m.get("beleid"))
    if not d or m.get("volgende") is None or m["staat"] == "opgelost":
        return []
    k = int(m.get("stap") or 0)
    return list(d["stappen"][min(k, len(d["stappen"]) - 1)]["kanalen"])


def meldingen(staat="open", bron=None, ernst=None, n=50, offset=0):
    """{rijen, totaal, meer}; staat 'open' = open of bevestigd, 'alle' = alles, of één staat."""
    mb = MB()
    n, offset = max(1, min(200, int(n or 50))), max(0, int(offset or 0))
    w, a = [], []
    if staat in ("open", None, ""):
        w.append("staat IN ('open','bevestigd')")
    elif staat in mb.STATEN:
        w.append("staat=?")
        a.append(staat)
    elif staat != "alle":
        raise ValueError("staat: open, bevestigd, opgelost of alle")
    if bron:
        if bron not in mb.BRONNEN:
            raise ValueError("onbekende bron")
        w.append("bron=?")
        a.append(bron)
    if ernst:
        if ernst not in mb.ERNST:
            raise ValueError("onbekende ernst")
        w.append("ernst=?")
        a.append(ernst)
    waar = (" WHERE " + " AND ".join(w)) if w else ""
    c = werkdb.verbind(schrijven=False)
    try:
        totaal = c.execute(f"SELECT COUNT(*) FROM mb_melding{waar}", a).fetchone()[0]
        tw = OP.Toewijzing(c)
        defs = {b["id"]: b["def"] for b in tw.beleiden}
        if tw.terugval:
            defs[BL.TERUGVAL] = tw.terugval["def"]
        rijen = []
        for r in c.execute(f"SELECT * FROM mb_melding{waar} ORDER BY (staat='opgelost'), id DESC LIMIT ? OFFSET ?", a + [n, offset]):
            m = dict(r)
            d = {k: m.get(k) for k in _LIJST}
            d["volgende_kanalen"] = _volgende_kanalen(m, defs)
            rijen.append(d)
        return {"rijen": rijen, "totaal": totaal, "meer": offset + len(rijen) < totaal}
    finally:
        c.close()


def melding(id_):
    c = werkdb.verbind(schrijven=False)
    try:
        m = OP.lees(c, id_)
        if not m:
            return None
        m.pop("claim", None)
        m["kanalen"] = werkdb.uit_js(m.get("kanalen"), []) or []
        m["verzendingen"] = [dict(r) for r in c.execute("SELECT id, ts, soort, kanaal, stap, ok, fout, bundel, poging, opnieuw_na FROM mb_verzending"
                                                       " WHERE melding=? ORDER BY ts DESC, id DESC LIMIT 100", (m["id"],))]
        return m
    finally:
        c.close()


# ---------------------------------------------------------------- overzicht (§12.3)
def overzicht(nu=None):
    mb = MB()
    nu = int(nu if nu is not None else werkdb.nu())
    c = werkdb.verbind(schrijven=False)
    try:
        hart = werkdb.meta_lees(c, "mb_tik_ok", {}) or {}
        mw = {"staat": "uit", "hart": None, "versie": None}
        try:
            r = c.execute("SELECT ts, status, data FROM pas_bron WHERE id='meldwachter'").fetchone()
            if r:
                d = werkdb.uit_js(r["data"], {}) or {}
                h = d.get("hart") or r["ts"]
                # gestopt (status 'uit': de meldwachter zelf bij SIGTERM, of de installer na het stoppen met meldwachter-uit): 'uit', hoe oud de laatste hartslag ook is; anders
                # zou een herinstallatie met > 120 s tussen stoppen en rooktest 'oud' geven en --v14 laten falen (en terugdraaien)
                if r["status"] == "uit":
                    staat = "uit"
                else:
                    staat = "actief" if h and nu - int(h) < 120 else "oud"
                mw = {"staat": staat, "hart": h, "versie": d.get("versie")}
        except Exception:
            pass
        stand = werkdb.meta_lees(c, "mb_kanaal_stand", {}) or {}
        kanalen = []
        for k in mb.KANALEN:
            r = c.execute("SELECT MAX(CASE WHEN ok=1 THEN ts END), MAX(CASE WHEN ok=0 THEN ts END), SUM(CASE WHEN ok=1 AND ts>? THEN 1 ELSE 0 END)"
                          " FROM mb_verzending WHERE kanaal=?", (nu - 3600, k)).fetchone()
            f = c.execute("SELECT fout FROM mb_verzending WHERE kanaal=? AND ok=0 ORDER BY id DESC LIMIT 1", (k,)).fetchone()
            kanalen.append({"id": k, "naam": mb.KANAAL_NAAM[k], "ingesteld": mb.kanaal_ingesteld(k), "laatste_ok": r[0], "laatste_fout": r[1],
                            "fout": f[0] if f else None, "uur_n": r[2] or 0, "plafond_ts": (stand.get(k) or {}).get("plafond_ts")})
        tw = OP.Toewijzing(c)
        bst = hart.get("bronnen") or {}
        open_per = {r[0]: r[1] for r in c.execute("SELECT bron, COUNT(*) FROM mb_melding WHERE staat<>'opgelost' GROUP BY bron")}
        tik_vers = nu - int(hart.get("ts") or 0) < max(3 * mb.tik_s(), 600)
        bronnen = []
        for b in mb.BRONNEN:
            s = bst.get(b) or {}
            bronnen.append({"id": b, "naam": mb.BRON_NAAM[b], "aan": b in mb.bronnen_aan(), "vers": s.get("vers"), "fout": s.get("fout"),
                            "open": open_per.get(b, 0), "beleid": [x["id"] for x in tw.beleiden if BL.dekt_bron(x["def"], b)],
                            "overname": b in tw.overgenomen and tik_vers})
        tel = c.execute("SELECT SUM(staat='open'), SUM(staat='bevestigd'), SUM(staat='opgelost' AND opgelost_ts>?) FROM mb_melding",
                        (nu - 86400,)).fetchone()
        verst = c.execute("SELECT COUNT(DISTINCT COALESCE(bundel, id)) FROM mb_verzending WHERE ok=1 AND ts>?", (nu - 86400,)).fetchone()[0]
        notities = []
        if not tw.beleiden:
            notities.append("Er staat nog geen beleid aan: meldingen staan alleen hier. Zet een beleid aan bij Beleid.")
        for x in tw.beleiden:
            ok, niet = BL.stap1_ingesteld(x["def"], mb.kanaal_ingesteld)
            if not ok:
                notities.append(f"{x['naam']}: overname uit: stap 1 heeft geen ingesteld kanaal ({BL.lijst_tekst(niet)}).")
        if tw.terugval and tw.overgenomen:
            notities.append("Terugval: wat geen beleid past, gaat zoals vroeger.")
        if not mb.tz_geldig():
            notities.append("V5_MB_TZ is geen geldige tijdzone: Europe/Brussels wordt gebruikt.")
        return {"versie": mb.VERSIE, "actief": mb.actief(), "meldwachter": mw, "kanalen": kanalen, "bronnen": bronnen,
                "tellers": {"open": tel[0] or 0, "bevestigd": tel[1] or 0, "opgelost_24u": tel[2] or 0, "verstuurd_24u": verst or 0},
                "tz": mb.tz_naam(), "tik": hart.get("ts"), "notities": notities}
    finally:
        c.close()


# ---------------------------------------------------------------- webpush-outbox (besluit 1)
def webpush_wachtend(n=20, nu=None):
    """De webpush-rijen die de doorgever mag nemen (ok IS NULL, fout IS NULL; van een bundel alleen de eerste rij):
    [{id, melding, titel, tekst, url, tag, acties: [{token, titel}]}]."""
    mb = MB()
    nu = int(nu if nu is not None else werkdb.nu())
    c = werkdb.verbind(schrijven=False)
    try:
        uit = []
        rijen = c.execute("SELECT * FROM mb_verzending WHERE kanaal='webpush' AND ok IS NULL AND fout IS NULL AND (bundel IS NULL OR bundel=id)"
                          " ORDER BY id LIMIT ?", (max(1, min(100, int(n))),)).fetchall()
        tz = mb.tz_naam()
        tw = OP.Toewijzing(c)
        for v in rijen:
            leden = [v] if v["bundel"] is None else c.execute("SELECT * FROM mb_verzending WHERE bundel=? ORDER BY id", (v["id"],)).fetchall()
            ms = [OP.lees(c, x["melding"]) for x in leden if x["melding"]]
            ms = [m for m in ms if m]
            if v["soort"] in ("test", "samenvatting") or not ms:
                t = {"titel": f"🧪 Test van aiverslag via {mb.KANAAL_NAAM['webpush']}", "tekst": "Als je dit leest, werkt webpush."}
                uit.append({"id": v["id"], "melding": None, "titel": t["titel"], "tekst": t["tekst"], "url": "/#meldbeleid/open",
                            "tag": f"mb-t{v['id']}", "acties": []})
                continue
            if len(leden) > 1:
                b = bundel_tekst([_extern_titel(m, x["soort"], tz, nu) for m, x in zip(ms, leden)], [m["ernst"] for m in ms])
                uit.append({"id": v["id"], "melding": None, "titel": b["titel"], "tekst": b["tekst"], "url": "/#meldbeleid/open",
                            "tag": f"mb-b{v['id']}", "acties": []})
                continue
            m = ms[0]
            d = tw.def_van(m.get("beleid"))
            t = _extern(m, v["soort"], tz, nu, v["stap"], len(d["stappen"]) if d else None)
            uit.append({"id": v["id"], "melding": m["id"], "titel": t["titel"], "tekst": t["tekst"][:1000], "url": f"/#meldbeleid/m/{m['id']}",
                        "tag": f"mb-{m['id']}", "acties": [{"token": a["token"], "titel": a["titel"]} for a in OP.codes_open(c, m["id"], "webpush", nu)]
                        if v["soort"] != "opgelost" else []})
        return uit
    finally:
        c.close()


def _extern(m, soort, tz, nu, stap=None, n=None):
    """Het bericht zoals een derde het krijgt (webpush: besluit 38, zonder ruwe inhoud tenzij V5_MB_RUW_EXTERN=1)."""
    mb = MB()
    ext = (m.get("data") or {}).get("extern")
    if isinstance(ext, dict) and not mb.ruw_extern():
        m = dict(m, titel=ext.get("titel") or m["titel"], tekst=ext.get("tekst") or "")
    k = min(int(stap or 0), 50) + 1
    return bericht(m, soort, mb.BRON_NAAM.get(m["bron"], m["bron"]), tz, nu, k=k, n=max(k, n or k))


def _extern_titel(m, soort, tz, nu):
    return _extern(m, soort, tz, nu)["titel"]


def webpush_neem(id_):
    """De voorwaardelijke claim van de doorgever: SET fout='bezig' WHERE id=? AND ok IS NULL AND fout IS NULL. Geeft True als hij van
    jou is."""
    c = werkdb.verbind()
    try:
        return c.execute("UPDATE mb_verzending SET fout='bezig' WHERE id=? AND kanaal='webpush' AND ok IS NULL AND fout IS NULL",
                         (int(id_),)).rowcount == 1
    finally:
        c.close()


def webpush_klaar(id_, ok, fout=None):
    """Legt de uitkomst vast voor de rij (en de leden van haar bundel) die nog onderweg zijn. Geeft True als er iets vastgelegd werd.
    Na een vastgelegde uitslag wordt een claim die alleen nog op webpush wachtte niet vastgehouden (de tik geeft hem al vrij)."""
    mb = MB()
    f = None if ok else (fout if fout in mb.FOUTEN else "geweigerd")
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            n = c.execute("UPDATE mb_verzending SET ok=?, fout=? WHERE kanaal='webpush' AND ok IS NULL AND (id=? OR bundel=?)",
                          (1 if ok else 0, f, int(id_), int(id_))).rowcount
            if n:
                for (mid,) in c.execute("SELECT DISTINCT melding FROM mb_verzending WHERE (id=? OR bundel=?) AND melding IS NOT NULL",
                                        (int(id_), int(id_))).fetchall():
                    kn = sorted({x[0] for x in c.execute("SELECT DISTINCT kanaal FROM mb_verzending WHERE melding=? AND ok=1", (mid,))})
                    c.execute("UPDATE mb_melding SET kanalen=?, gewijzigd=? WHERE id=?", (werkdb.js(kn), werkdb.stempel(), mid))
        return n > 0
    finally:
        c.close()
