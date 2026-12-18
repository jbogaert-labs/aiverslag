# kern/bewijs_extra.py — extern bewijs (ext43/ext44): nieuwe, echte waarnemingen van de AI-analist (via deterministische
# parsers van tooluitvoer), van packet capture en van de inspecteur, als bewijsstukken in inzicht.db. bewijs.Bron laadt ze,
# zodat run, timer, detecties en incidenten ze meenemen — het bewijsmodel beslist, niet de AI. Regels:
#   - alleen families voor echt nieuwe waarnemingen (pcap, netflow, vpn, opn, doh, ja3, banner, rdns, host), met een maximumgewicht;
#   - een canonieke ref per feit (ontdubbelen), geldig_tot (verval), claims (voor welke beweringen het telt);
#   - feiten die al in de normale bronnen zitten (lijsten, CTI, Zenarmor, Maltrail, fw-/DNS-log) worden NOOIT extern bewijs;
#   - nooit in het blokkade-advies (bewijs.extra_voor_blokkade) en de tekst wordt gecontroleerd op verzonnen adressen.
import re, time, json, hashlib, sqlite3

from . import E, EI, aan  # noqa: F401

SCHEMA = """
CREATE TABLE IF NOT EXISTS bewijs_extra(
  id TEXT PRIMARY KEY, ts INTEGER NOT NULL, geldig_tot INTEGER NOT NULL, bron TEXT NOT NULL, bron_id TEXT,
  fam TEXT NOT NULL, teken TEXT NOT NULL, w REAL NOT NULL, hard INTEGER NOT NULL DEFAULT 0, tekst TEXT NOT NULL, ref TEXT NOT NULL,
  ent_soort TEXT NOT NULL, ent TEXT NOT NULL, claims TEXT, incident TEXT, run TEXT,
  status TEXT NOT NULL DEFAULT 'actief', reden TEXT, UNIQUE(fam, teken, ref));
CREATE INDEX IF NOT EXISTS bewijs_extra_ent ON bewijs_extra(ent_soort, ent, status, geldig_tot);
"""
FAMILIES = {"pcap": 2.5, "netflow": 1.5, "vpn": 1.5, "opn": 1.5, "doh": 1.5, "ja3": 2.0, "banner": 1.2, "rdns": 0.0, "host": 3.0}
BRONNEN = {"analist": {"netflow", "vpn", "opn", "doh", "banner", "rdns", "ja3", "pcap"}, "pcap": {"pcap", "ja3", "doh"},
           "inspecteur": {"host"}}
REF_RE = re.compile(r"^(pcap|netflow|vpn|opn|doh|ja3|banner|rdns|host):[\w.:\-/@%>]{1,180}$")
_SCHEMA_OK = set()


def _db():
    from v2 import kern as k2
    c = k2.db()
    if k2.DB not in _SCHEMA_OK:
        c.executescript(SCHEMA)
        c.commit()
        _SCHEMA_OK.add(k2.DB)
    return c


def zorg_tabel(c):
    c.executescript(SCHEMA)


def _nu():
    from . import werkdb
    return werkdb.nu()


def voeg_toe(stuk, ent_soort, ent, bron, bron_id=None, claims=None, incident=None, run=None, geldig_s=None, feiten="", c=None):
    """Voegt een bewijsstuk toe (of werkt het bij: zelfde fam/teken/ref). Geeft de id. Werpt ValueError bij ongeldige invoer."""
    fam, teken = stuk.get("fam"), stuk.get("teken")
    if bron not in BRONNEN:
        raise ValueError(f"onbekende bron {bron}")
    if fam not in BRONNEN[bron]:
        raise ValueError(f"familie {fam} niet toegestaan voor {bron}")
    if teken not in ("+", "-", "0", "i"):
        raise ValueError("teken moet +, -, 0 of i zijn")
    if ent_soort not in ("dev", "ip", "dom"):
        raise ValueError("ent_soort moet dev, ip of dom zijn")
    ref = str(stuk.get("ref") or "")
    if not REF_RE.match(ref) or not ref.startswith(fam + ":"):
        raise ValueError(f"ongeldige ref {ref!r} (verwacht {fam}:…)")
    try:
        w = float(stuk.get("w") or 0)
    except (TypeError, ValueError):
        raise ValueError("gewicht is geen getal")
    w = max(0.0, min(FAMILIES.get(fam, 1.0), w))
    if teken == "i":
        w = 0.0
    tekst = re.sub(r"\s+", " ", str(stuk.get("tekst") or "")).strip()[:200]
    if not tekst:
        raise ValueError("tekst ontbreekt")
    if feiten is not None:
        try:
            from . import ioc
            onb = ioc.onbekend(tekst, (feiten or "") + " " + ref + " " + str(ent))
        except Exception:
            onb = []
        if onb:
            raise ValueError(f"tekst noemt iets dat niet in de waarnemingen staat: {', '.join(map(str, onb[:3]))}")
    ts = int(stuk.get("ts") or _nu())
    geldig = ts + int(geldig_s if geldig_s is not None else EI("V5_BEWIJS_GELDIG_U", 72) * 3600)
    bid = "X" + hashlib.sha1(f"{fam}|{teken}|{ref}".encode()).hexdigest()[:10]
    eigen = c is None
    c = c or _db()
    try:
        c.execute("INSERT INTO bewijs_extra(id, ts, geldig_tot, bron, bron_id, fam, teken, w, hard, tekst, ref, ent_soort, ent, claims, incident, run,"
                  " status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'actief') ON CONFLICT(fam, teken, ref) DO UPDATE SET ts=excluded.ts,"
                  " geldig_tot=excluded.geldig_tot, w=MAX(w, excluded.w), hard=MAX(hard, excluded.hard), tekst=excluded.tekst, bron_id=excluded.bron_id,"
                  " incident=COALESCE(excluded.incident, incident), run=excluded.run, status='actief', reden=NULL",
                  (bid, ts, geldig, bron, bron_id, fam, teken, w, 1 if stuk.get("hard") else 0, tekst, ref, ent_soort, str(ent),
                   json.dumps(list(claims)) if claims else None, incident, run))
        if eigen:
            c.commit()
    finally:
        if eigen:
            c.close()
    return bid


def trek_in(bid, door=None, reden=None, c=None):
    eigen = c is None
    c = c or _db()
    try:
        n = c.execute("UPDATE bewijs_extra SET status='ingetrokken', reden=? WHERE id=?", (f"{door or '?'}: {reden or ''}"[:300], bid)).rowcount
        if eigen:
            c.commit()
        return n > 0
    finally:
        if eigen:
            c.close()


def lijst(c=None, n=200, ent=None):
    eigen = c is None
    c = c or _db()
    try:
        q, par = "SELECT * FROM bewijs_extra", []
        if ent:
            q += " WHERE ent=?"
            par.append(ent)
        q += " ORDER BY ts DESC LIMIT ?"
        par.append(int(n))
        uit = []
        for r in c.execute(q, par):
            d = dict(r)
            d["claims"] = json.loads(d["claims"]) if d.get("claims") else []
            d["verlopen"] = d["geldig_tot"] < _nu()
            uit.append(d)
        return uit
    finally:
        if eigen:
            c.close()


def laad(c, nu=None):
    """Voor bewijs.Bron: {(ent_soort, ent): [stuk …]} met de actieve, niet-verlopen stukken."""
    if not aan("V5_BEWIJS_EXTRA", True):
        return {}
    nu = nu or _nu()
    uit = {}
    try:
        rijen = c.execute("SELECT * FROM bewijs_extra WHERE status='actief' AND geldig_tot >= ?", (nu,)).fetchall()
    except sqlite3.Error:
        return {}
    for r in rijen:
        st = {"fam": r["fam"], "teken": r["teken"], "w": round(float(r["w"]), 2), "tekst": r["tekst"], "ts": r["ts"], "hard": bool(r["hard"]),
              "ref": r["ref"], "_claims": json.loads(r["claims"]) if r["claims"] else []}
        uit.setdefault((r["ent_soort"], r["ent"]), []).append(st)
    return uit


def herbereken(max_wacht_s=90):
    """Laat het bewijsmodel (zonder AI) oordelen en incidenten opnieuw berekenen zoals de 10-minutentaak dat doet.
    Nooit tijdens de uurrun; wacht hoogstens max_wacht_s op het taak-slot. Geeft {'ok', 's'} of {'uitgesteld': reden}."""
    from . import werker
    reden = werker.run_actief()
    if reden:
        return {"ok": False, "uitgesteld": reden}
    from v2 import kern as k2
    t0 = time.time()
    while True:
        with k2.slot("taak", wacht=False) as ok:
            if ok:
                from v3 import analyse
                with k2.verbindingen() as (c, c1):
                    zorg_tabel(c)
                    analyse.analyse(c, c1)
                    c.commit()
                return {"ok": True, "s": round(time.time() - t0, 1)}
        if time.time() - t0 >= max_wacht_s:
            return {"ok": False, "uitgesteld": "10-minutentaak bezig; het bewijs telt mee in haar volgende ronde"}
        time.sleep(2)
