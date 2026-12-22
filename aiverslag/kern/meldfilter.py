# ext62 — 🔔 Rustige meldingen: belangrijk meteen, de rest gebundeld (Inzicht 62.0).
# Elk bericht dat AI-verslag zelf naar ntfy, Telegram of de webhook stuurt (ext7.notify: nieuwe items, dagrapport, weekrapport;
# kern.bewaking._stuur: bewaking, prestaties, configuratie, AI-wachter, schijf) passeert hier één keer, net vóór het versturen:
#   • ernst      kritiek (prio 5) · hoog (4) · midden (3) · laag (≤ 2); een herstelbericht (🟢, "terug", "weer in orde") is altijd laag,
#                een rapport (dagrapport, weekrapport, 📈-tip) is 'rapport', een test gaat altijd door
#   • direct     vanaf V5_MF_DIRECT (standaard hoog) meteen, met de ntfy-prioriteit van de ernst (kritiek 5, hoog 4)
#   • dubbel     hetzelfde bericht (titel en tekst, getallen en adressen genegeerd) binnen V5_MF_DUBBEL_MIN: niet opnieuw, alleen
#                geteld (×n). Een ernstiger bericht met dezelfde inhoud gaat wel door
#   • storm      meer dan V5_MF_STORM directe berichten in 10 min: de rest (behalve kritiek) wacht op één stormbericht
#   • stil       tijdens V5_MF_STIL (bv. 23-7) alleen kritiek meteen; hoog wacht tot het einde van de stilte
#   • bundel     al de rest: één samenvatting per V5_MF_BUNDEL_U uur (stil: ntfy-prioriteit 2), belangrijkste bovenaan, gelijke
#                berichten samengevoegd (×n). V5_MF_BUNDEL_U=0: geen samenvatting, alleen te zien in de lijst (API, Stappenplan)
# Alles staat in werk.db, tabel mf_bericht (zelf aangemaakt, additief; geen migratie). Bewaard: V5_MF_BEWAAR_D dagen.
# Zonder kanaal of met V5_MF_AAN=0 verandert er niets: elk bericht gaat zoals vroeger.
# Het meldingsbeleid van ext59 gaat voor: neemt een actief beleid een bron over, dan komt dat bericht hier niet langs.
import re, sys, time, hashlib, threading

from . import E, EI, aan, werkdb

VERSIE = "63.0"
ERNSTEN = ("laag", "midden", "hoog", "kritiek")
RANG = {"info": 0, "laag": 1, "midden": 2, "hoog": 3, "kritiek": 4, "rapport": 1, "test": 5}
ICOON = {"kritiek": "🔴", "hoog": "🟠", "midden": "🟡", "laag": "⚪", "rapport": "📄", "test": "🧪"}
NTFY_PRIO = {"kritiek": 5, "hoog": 4, "midden": 3, "laag": 2}
STORM_VENSTER_S = 600
UITSLAG_S = 300                 # zo lang mag een direct bericht zonder uitslag (ok) nog onderweg zijn
HERSTEL = re.compile(r"(?i)^\W*🟢|\bterug\b|weer (in orde|normaal|op)\b|\bopgelost\b|\bhersteld\b")
RAPPORT = re.compile(r"(?i)dagrapport|weekrapport|^\W*📈")
TEST = re.compile(r"(?i)\btest\b")

SQL = """
CREATE TABLE IF NOT EXISTS mf_bericht(id INTEGER PRIMARY KEY, eerst INTEGER NOT NULL, laatst INTEGER NOT NULL, bron TEXT NOT NULL,
  ernst TEXT NOT NULL, titel TEXT NOT NULL, tekst TEXT, sleutel TEXT NOT NULL, lot TEXT NOT NULL, n INTEGER NOT NULL DEFAULT 1,
  gebundeld INTEGER, ok INTEGER);
CREATE INDEX IF NOT EXISTS mf_bericht_sleutel ON mf_bericht(sleutel, laatst);
CREATE INDEX IF NOT EXISTS mf_bericht_wacht ON mf_bericht(lot, gebundeld);
CREATE INDEX IF NOT EXISTS mf_bericht_eerst ON mf_bericht(eerst)
"""
_KLAAR = set()
_LOCK = threading.Lock()
BRON_LINK = {"#bewaking": "bewaking", "#prestaties": "prestaties", "#configuratie": "configuratie", "#stappenplan": "systeem", "#taakbeheer": "systeem",
             "#meldingen": "meldingen"}


def log(*a):
    print("meldfilter:", *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- instellingen
def actief():
    return aan("V5_MF_AAN", True)


def direct_vanaf():
    v = str(E("V5_MF_DIRECT", "hoog") or "hoog").strip().lower()
    return v if v in ERNSTEN else "hoog"


def dubbel_s():
    return max(0, EI("V5_MF_DUBBEL_MIN", 60)) * 60


def bundel_s():
    return max(0, EI("V5_MF_BUNDEL_U", 6)) * 3600


def storm_max():
    return max(0, EI("V5_MF_STORM", 5))


def bewaar_d():
    return max(7, min(365, EI("V5_MF_BEWAAR_D", 30)))


def stil_venster():
    """(begin_uur, eind_uur) uit V5_MF_STIL ('23-7'), of None. Ongeldig = None (geen stilte)."""
    m = re.fullmatch(r"\s*(\d{1,2})(?::00)?\s*-\s*(\d{1,2})(?::00)?\s*", str(E("V5_MF_STIL", "") or ""))
    if not m:
        return None
    a, b = int(m.group(1)), int(m.group(2))
    if a > 23 or b > 24 or a == b % 24:
        return None
    return a, b % 24


def is_stil(t=None):
    v = stil_venster()
    if not v:
        return False
    u = time.localtime(t or werkdb.nu()).tm_hour
    a, b = v
    return a <= u < b if a < b else (u >= a or u < b)


# ---------------------------------------------------------------- inschatten
def ernst_van(titel, prio, tekst=""):
    """De ernst van een bericht: test, rapport, laag (herstel), of uit de prioriteit van de producent."""
    t = str(titel or "")
    if TEST.search(t) and len(t) < 80 and "meldingen werken" in str(tekst or "").lower():
        return "test"
    if RAPPORT.search(t):
        return "rapport"
    if HERSTEL.search(t):
        return "laag"
    try:
        p = int(prio)
    except (TypeError, ValueError):
        p = 3
    return "kritiek" if p >= 5 else "hoog" if p == 4 else "midden" if p == 3 else "laag"


_GETAL = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}|\d+(?:[.,]\d+)?")


def norm(s):
    s = _GETAL.sub("#", str(s or "").lower())
    return re.sub(r"\s+", " ", s).strip()


# ext63: in een titel zijn getallen vaak de naam van het onderwerp ("Plex-media1 (CT 181) ligt plat", "Intern apparaat 10.0.0.5"):
# die blijven staan. Alleen meetwaarden (86 %, 12,5 GB, 30.8, 120 ms) en tellers ("9 drempels", "3 toestellen") vallen weg, zodat
# "Schijf 86 % vol" en "Schijf 87 % vol" nog altijd hetzelfde bericht zijn, maar twee verschillende toestellen niet meer.
_MEETWAARDE = re.compile(r"(?i)(?<![\w.])\d+(?:[.,]\d+)?\s*(?:%|ms|s|sec|min|u|uur|dagen|dag|[kmgt]i?b(?:it)?(?:/s)?|°c|fouten(?:/min)?|x|×)"
                         r"(?![\w])|(?<![\w.:])\d+[.,]\d+(?![\w.])|"
                         r"(?<![\w.])\d+(?=\s+(?:drempels?|toestellen|monitors?|items?|meldingen|berichten|keer|nieuwe)\b)")


def norm_titel(s):
    s = _MEETWAARDE.sub("#", str(s or "").lower())
    return re.sub(r"\s+", " ", s).strip()


def sleutel(bron, titel, tekst):
    return hashlib.sha256(f"{bron}\x00{norm_titel(titel)}\x00{norm(tekst)[:2000]}".encode()).hexdigest()[:24]


def bron_van(link):
    return BRON_LINK.get("#" + str(link or "").lstrip("#/").split("/")[0], "overig")


# ---------------------------------------------------------------- opslag
def _db(timeout=10):
    c = werkdb.verbind(timeout=timeout)
    p = werkdb.pad()
    if p not in _KLAAR:
        with _LOCK:
            if p not in _KLAAR:
                for stuk in [s.strip() for s in SQL.split(";") if s.strip()]:
                    c.execute(stuk)
                _KLAAR.add(p)
    return c


# ---------------------------------------------------------------- het besluit
def besluit(bron, titel, tekst, prio, nu=None):
    """Wat er met een bericht gebeurt: {'lot': direct | dubbel | storm | stil | bundel, 'ernst', 'prio' (voor ntfy), 'id', 'n'}.
    Altijd 'direct' met de oorspronkelijke prio als de filter uit staat of de databank niet lukt (liever te veel dan niets)."""
    nu = int(nu or werkdb.nu())
    ernst = ernst_van(titel, prio, tekst)
    try:
        p0 = int(prio)
    except (TypeError, ValueError):
        p0 = 3
    if not actief():
        return {"lot": "direct", "ernst": ernst, "prio": p0}
    if ernst == "test":
        return {"lot": "direct", "ernst": ernst, "prio": p0}
    sl = sleutel(bron, titel, tekst)
    try:
        c = _db()
    except Exception as ex:
        log("databank:", type(ex).__name__)
        return {"lot": "direct", "ernst": ernst, "prio": p0}
    try:
        with werkdb.transactie(c):
            vorige = None
            if dubbel_s():
                vorige = c.execute("SELECT id, ernst, lot, ok, eerst FROM mf_bericht WHERE sleutel=? AND laatst>=? ORDER BY id DESC LIMIT 1",
                                   (sl, nu - dubbel_s())).fetchone()
            # niet aangekomen (ok=0), of al even zonder uitslag (het proces stierf tijdens het versturen): dan is dit een nieuwe poging
            opnieuw = vorige["id"] if vorige and vorige["lot"] == "direct" and (
                vorige["ok"] == 0 or (vorige["ok"] is None and nu - vorige["eerst"] >= UITSLAG_S)) else None
            if vorige and not opnieuw and RANG.get(ernst, 0) <= RANG.get(vorige["ernst"], 0):
                c.execute("UPDATE mf_bericht SET n=n+1, laatst=? WHERE id=?", (nu, vorige["id"]))
                n = c.execute("SELECT n FROM mf_bericht WHERE id=?", (vorige["id"],)).fetchone()[0]
                return {"lot": "dubbel", "ernst": ernst, "prio": p0, "id": vorige["id"], "n": n, "van": vorige["lot"]}
            if ernst == "rapport":
                lot, prio_uit = "direct", max(1, min(5, EI("V5_MF_RAPPORT_PRIO", 2)))
            elif RANG[ernst] >= RANG[direct_vanaf()]:
                lot, prio_uit = "direct", NTFY_PRIO.get(ernst, p0)
                if ernst != "kritiek":
                    if is_stil(nu):
                        lot = "stil"
                    elif storm_max():
                        n_recent = c.execute("SELECT COUNT(*) FROM mf_bericht WHERE lot='direct' AND ernst<>'rapport' AND eerst>=? "
                                             "AND COALESCE(ok, 1)<>0",
                                             (nu - STORM_VENSTER_S,)).fetchone()[0]
                        if n_recent >= storm_max():
                            lot = "storm"
            else:
                lot, prio_uit = "bundel", 2
            if opnieuw:
                c.execute("UPDATE mf_bericht SET eerst=?, laatst=?, ernst=?, titel=?, tekst=?, lot=?, ok=NULL WHERE id=?",
                          (nu, nu, ernst, str(titel or "")[:300], str(tekst or "")[:4000], lot, opnieuw))
                return {"lot": lot, "ernst": ernst, "prio": prio_uit, "id": opnieuw, "n": 1}
            cur = c.execute("INSERT INTO mf_bericht(eerst, laatst, bron, ernst, titel, tekst, sleutel, lot) VALUES(?,?,?,?,?,?,?,?)",
                            (nu, nu, bron, ernst, str(titel or "")[:300], str(tekst or "")[:4000], sl, lot))
            return {"lot": lot, "ernst": ernst, "prio": prio_uit, "id": cur.lastrowid, "n": 1}
    except Exception as ex:
        log("besluit:", type(ex).__name__, str(ex)[:120])
        return {"lot": "direct", "ernst": ernst, "prio": p0}
    finally:
        c.close()


def resultaat(mid, ok):
    """Bewaart of het directe bericht aankwam (voor de lijst)."""
    if not mid:
        return
    try:
        c = _db(timeout=5)
        try:
            c.execute("UPDATE mf_bericht SET ok=? WHERE id=?", (1 if ok else 0, mid))
        finally:
            c.close()
    except Exception:
        pass


# ---------------------------------------------------------------- samenvattingen (bundel, storm, na de stilte)
def _regel(r):
    n = f" ({r['n']}×)" if r["n"] > 1 else ""
    return f"{ICOON.get(r['ernst'], '•')} [{r['bron']}] {r['titel']}{n}"


def samenvatting(rijen, soort):
    """(titel, tekst, prio) voor een lijst wachtende berichten: belangrijkste bovenaan, gelijke titels samengevoegd."""
    groep = {}
    for r in rijen:
        k = (r["bron"], norm_titel(r["titel"]))
        g = groep.get(k)
        if g is None:
            groep[k] = {"bron": r["bron"], "titel": r["titel"], "ernst": r["ernst"], "n": r["n"], "laatst": r["laatst"]}
        else:
            g["n"] += r["n"]
            if RANG.get(r["ernst"], 0) > RANG.get(g["ernst"], 0):
                g["ernst"] = r["ernst"]
            if r["laatst"] >= g["laatst"]:
                g["titel"], g["laatst"] = r["titel"], r["laatst"]
    lijst = sorted(groep.values(), key=lambda g: (-RANG.get(g["ernst"], 0), -g["n"], -g["laatst"]))
    totaal = sum(r["n"] for r in rijen)
    hoogste = lijst[0]["ernst"] if lijst else "laag"
    regels = [_regel(g) for g in lijst[:25]]
    if len(lijst) > 25:
        regels.append(f"… en nog {len(lijst) - 25} andere")
    if soort == "storm":
        titel = f"🌪️ Veel meldingen tegelijk: {totaal} in de laatste minuten"
        prio = NTFY_PRIO.get(hoogste, 4)
    elif soort == "stil":
        titel = f"🌙 Na de stille uren: {totaal} melding(en)"
        prio = NTFY_PRIO.get(hoogste, 4)
    else:
        titel = f"📋 Samenvatting: {totaal} minder dringende melding(en)"
        prio = 2
    return titel, "\n".join(regels), prio


def tik(nu=None, versturen=None):
    """Verstuurt wat klaar is: het stormbericht (10 min na het eerste), de berichten van de stille uren (na de stilte) en de
    samenvatting (elke V5_MF_BUNDEL_U uur, alleen als er iets wacht). Eén proces tegelijk (claim met gebundeld = -nu).
    versturen(titel, tekst, prio) → bool; standaard de kanalen van de bewaking zonder filter."""
    if not actief():
        return []
    nu = int(nu or werkdb.nu())
    versturen = versturen or _versturen
    uit = []
    try:
        c = _db()
    except Exception as ex:
        log("tik:", type(ex).__name__)
        return uit
    try:
        plan = []
        with werkdb.transactie(c):
            # oude claims (> 15 min, een proces dat stierf) vrijgeven
            c.execute("UPDATE mf_bericht SET gebundeld=NULL WHERE gebundeld<0 AND -gebundeld<?", (nu - 900,))
            st = c.execute("SELECT MIN(eerst) FROM mf_bericht WHERE lot='storm' AND gebundeld IS NULL").fetchone()[0]
            if st is not None and nu - st >= STORM_VENSTER_S:
                plan.append("storm")
            if not is_stil(nu) and c.execute("SELECT 1 FROM mf_bericht WHERE lot='stil' AND gebundeld IS NULL LIMIT 1").fetchone():
                plan.append("stil")
            if bundel_s():
                laatst = werkdb.meta_lees(c, "mf_bundel_ts") or 0
                oudste = c.execute("SELECT MIN(eerst) FROM mf_bericht WHERE lot='bundel' AND gebundeld IS NULL").fetchone()[0]
                if oudste is not None and nu - max(float(laatst or 0), float(oudste)) >= bundel_s() and not is_stil(nu):
                    plan.append("bundel")
            for soort in plan:
                c.execute("UPDATE mf_bericht SET gebundeld=? WHERE lot=? AND gebundeld IS NULL", (-nu, soort))
            if "bundel" in plan:
                werkdb.meta_zet(c, "mf_bundel_ts", nu)
        for soort in plan:
            rijen = [dict(r) for r in c.execute("SELECT * FROM mf_bericht WHERE lot=? AND gebundeld=? ORDER BY id", (soort, -nu))]
            if not rijen:
                continue
            titel, tekst, prio = samenvatting(rijen, soort)
            try:
                ok = bool(versturen(titel, tekst, prio))
            except Exception as ex:
                log("versturen:", type(ex).__name__)
                ok = False
            with werkdb.transactie(c):
                if ok:
                    c.execute("UPDATE mf_bericht SET gebundeld=? WHERE lot=? AND gebundeld=?", (nu, soort, -nu))
                else:                                    # volgende tik opnieuw
                    c.execute("UPDATE mf_bericht SET gebundeld=NULL WHERE lot=? AND gebundeld=?", (soort, -nu))
                    if soort == "bundel":
                        werkdb.meta_zet(c, "mf_bundel_ts", 0)
            uit.append({"soort": soort, "n": len(rijen), "ok": ok, "titel": titel})
    except Exception as ex:
        log("tik:", type(ex).__name__, str(ex)[:120])
    finally:
        c.close()
    return uit


def _versturen(titel, tekst, prio):
    from . import bewaking
    if not bewaking.kanalen_eigen():
        return False
    return bewaking._stuur(titel, tekst, prio, link="#meldingen", filter=False)


# ---------------------------------------------------------------- werker (kern.werker MODULES): tik en opruimen
def werk_plan(nu=None):
    tik(nu)
    return []


def werk_naast(nu=None):
    tik(nu)


def opruimen(nu=None):
    nu = int(nu or werkdb.nu())
    c = _db()
    try:
        with werkdb.transactie(c):
            n = c.execute("DELETE FROM mf_bericht WHERE laatst<? AND (lot IN ('direct','dubbel') OR gebundeld>0)",
                          (nu - bewaar_d() * 86400,)).rowcount
        return {"mf_bericht": n}
    finally:
        c.close()


# ---------------------------------------------------------------- lijst en overzicht (API, Stappenplan)
LOT_NAAM = {"direct": "meteen verstuurd", "dubbel": "dubbel", "storm": "in het stormbericht", "stil": "na de stille uren",
            "bundel": "in de samenvatting"}


def overzicht(uren=24, n=100, nu=None):
    """De berichten van de laatste uren, belangrijkste bovenaan (ernst, dan nieuwste), met tellers per lot en wat nog wacht."""
    nu = int(nu or werkdb.nu())
    uren = max(1, min(24 * 30, int(uren or 24)))
    n = max(1, min(500, int(n or 100)))
    c = _db(timeout=5)
    try:
        rijen = [dict(r) for r in c.execute("SELECT id, eerst, laatst, bron, ernst, titel, lot, n, gebundeld, ok FROM mf_bericht "
                                             "WHERE laatst>=? ORDER BY id DESC LIMIT 2000", (nu - uren * 3600,))]
        laatste_bundel = werkdb.meta_lees(c, "mf_bundel_ts") or 0
    finally:
        c.close()
    tel = {"direct": 0, "dubbel": 0, "gebundeld": 0, "wacht": 0, "berichten": 0}
    for r in rijen:
        tel["berichten"] += r["n"]
        if r["lot"] == "direct":
            tel["direct"] += 1
            tel["dubbel"] += r["n"] - 1
        else:
            tel["dubbel"] += r["n"] - 1
            if r["gebundeld"] is None or r["gebundeld"] < 0:
                tel["wacht"] += 1
            else:
                tel["gebundeld"] += 1
        r["wacht"] = r["lot"] in ("bundel", "storm", "stil") and (r["gebundeld"] is None or r["gebundeld"] < 0)
        r["lot_naam"] = LOT_NAAM.get(r["lot"], r["lot"])
        r["belangrijk"] = RANG.get(r["ernst"], 0) >= RANG[direct_vanaf()] and r["ernst"] not in ("rapport", "test")
    rijen.sort(key=lambda r: (not r["belangrijk"], -RANG.get(r["ernst"], 0), -r["laatst"]))
    volgende = None
    if bundel_s() and tel["wacht"]:
        oudste = min((r["eerst"] for r in rijen if r["wacht"] and r["lot"] == "bundel"), default=None)
        if oudste is not None:
            volgende = int(max(float(laatste_bundel or 0), oudste) + bundel_s())
    return {"versie": VERSIE, "aan": actief(), "direct_vanaf": direct_vanaf(), "bundel_u": bundel_s() // 3600,
            "dubbel_min": dubbel_s() // 60, "storm": storm_max(), "stil": E("V5_MF_STIL", "") or "", "stil_nu": is_stil(nu),
            "uren": uren, "tellers": tel, "volgende_samenvatting": volgende, "laatste_samenvatting": int(laatste_bundel or 0) or None,
            "berichten": rijen[:n]}
