# kern/configuratie/detect.py — geschonden configuratieregels (ext56) als v3-detecties, soort 'cfg_regel', claim 'netwerk_beleid'
# (beleid, nooit een incident) en bewijsfamilie 'config' met gewicht 0 als bewijs bij een ander dossier. Eén detectie per rij van
# conf_regel_stand met ok = 0; opgelost zodra die rij ok/nvt is of verdwijnt — alleen na een verse configuratieronde (een stilgevallen
# werker mag een geschonden regel niet stil laten verdwijnen), of meteen als het configuratiebeheer of zijn detecties uit staan. Zonder
# meta conf_laatste (een verse installatie of na --terug: nog geen ronde) wordt niets geopend uit de bewaarde rijen: die kunnen van vóór
# --terug zijn, en een intussen herstelde regel kreeg anders een nieuwe detectie en een gebeurtenis in de tijdlijn.
# Titel en uitleg noemen de regel en de bron, nooit een detail of een waarde uit de configuratie.
import re
import time
import hashlib

from .. import aan, werkdb

SOORT = "cfg_regel"
DELTA = {"laag": -1, "midden": 0, "hoog": 2}


def actief():
    from . import actief as a
    return a() and aan("V5_CONFIG_DETECTIES", True)


def _slug(s):
    """[a-z0-9-], al de rest '-' (geen punten: een punt maakt van het doel een domein, met domeinbewijs)."""
    return re.sub(r"[^a-z0-9-]+", "-", str(s or "").lower())[:40].strip("-") or "x"


def doel(bron, regel):
    """Stabiel per bron en regel. Van een switch alleen 'sw' en de hash: de naam zit dan niet midden in een woord met streepjes, waar
    de anonimisering van de export hem niet ziet (de titel noemt hem wel, los, en daar vervangt de export hem)."""
    b = str(bron)
    deel = "sw" if b.startswith("sw:") else _slug(b)
    return f"cfg-{_slug(regel)}-{deel}-{hashlib.sha1(b.encode('utf-8')).hexdigest()[:6]}"


def _dag(ts):
    return time.strftime("%d/%m", time.localtime(ts)) if ts else "?"


def _vers(w, ts):
    """De laatste configuratieronde is recent genoeg om 'opgelost' te mogen besluiten."""
    from . import interval_s
    laatste = werkdb.meta_lees(w, "conf_laatste", {}) or {}
    t = laatste.get("ts") if isinstance(laatste, dict) else None
    return isinstance(t, (int, float)) and t >= ts - 3 * interval_s() - 120


def _maak_detector(c, c1, ts=None):
    from v3 import patroon, bewijs
    from . import R, regelstand

    class ConfigDetector(patroon.Detector):
        def __init__(self, c, c1, ts=None):
            super().__init__(c, c1, ts)
            self.w = werkdb.verbind(schrijven=False)
            self.cat = {r.id: r for r, _ in R.catalogus(regelstand(self.w))}
            self.bronnen = {r["id"]: dict(r) for r in self.w.execute("SELECT id, soort, naam, host FROM conf_bron")}
            self.rijen = [dict(r) for r in self.w.execute("SELECT bron, regel, sinds FROM conf_regel_stand WHERE ok=0 ORDER BY bron, regel")]
            self.vers = _vers(self.w, self.ts)
            if not werkdb.meta_lees(self.w, "conf_laatste", None):   # nog geen ronde sinds de installatie of --terug: de oude rijen
                self.rijen = []                                      # kunnen achterhaald zijn — niets openen (na de ronde wel)

        def sluit(self):
            try:
                self.w.close()
            except Exception:
                pass

        def regels(self):
            for r in self.rijen:
                g = self.cat.get(r["regel"])
                b = self.bronnen.get(r["bron"])
                if g is None or b is None:
                    continue
                naam = b.get("naam") or r["bron"]
                dev = (b.get("host") or "").strip() or "configuratie"
                ernst = g.ernst if g.ernst in DELTA else "midden"
                self.maak(SOORT, dev, doel(r["bron"], g.id), f"Regel geschonden: {g.titel} ({naam})",
                          f"{g.uitleg} Zie 🗂️ Configuratie › Regels.",
                          [bewijs.plus("config", 1.5, f"regel {g.id} geschonden sinds {_dag(r.get('sinds'))}", ts=r.get("sinds"),
                                       hard=ernst == "hoog", ref=f"cfgregel:{r['bron']}:{g.id}")],
                          {"delta": DELTA[ernst]})

        def alles(self):
            n0 = len(self.gevonden)
            try:
                self.regels()
                return {"regels": len(self.gevonden) - n0}
            except Exception as ex:
                from . import log
                log("detectie:", type(ex).__name__)
                return {"regels": f"fout: {type(ex).__name__}"}

    return ConfigDetector(c, c1, ts)


def _sluit_alles(c):
    n = c.execute("UPDATE detectie SET status='opgelost' WHERE status='open' AND soort=?", (SOORT,)).rowcount
    c.commit()
    return n


def bereken(c, c1):
    """Voor de 10-minutentaak (v4/taak.py, na de bewaking): de regeldetecties berekenen en bewaren. Staat het configuratiebeheer of
    V5_CONFIG_DETECTIES uit, dan worden de open regeldetecties opgelost (niemand houdt ze nog bij)."""
    if not actief():
        return {"overgeslagen": "uit", "opgelost": _sluit_alles(c)}
    try:
        w = werkdb.verbind(schrijven=False)
        try:
            heeft = w.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='conf_regel_stand'").fetchone() is not None
        finally:
            w.close()
    except Exception as ex:
        return {"overgeslagen": f"werk.db: {type(ex).__name__}"}
    if not heeft:
        return {"overgeslagen": "nog geen configuratietabellen"}
    from v3 import patroon
    D = _maak_detector(c, c1)
    try:
        stappen = D.alles()
    finally:
        D.sluit()
    nu_sleutels = {d["sleutel"] for d in D.gevonden}
    weer = set()
    if nu_sleutels:                                   # een opgeloste overtreding die terugkomt: opnieuw een gebeurtenis in de tijdlijn
        vraag = ",".join("?" * len(nu_sleutels))
        weer = {r[0] for r in c.execute(f"SELECT sleutel FROM detectie WHERE status='opgelost' AND sleutel IN ({vraag})", tuple(nu_sleutels))}
    nieuw = patroon.bewaar(c, D.gevonden, D.ts)
    if weer:
        from v2 import kern as k2
        for d in D.gevonden:
            if d["sleutel"] in weer:
                k2.gebeurtenis(c, "detectie", f"{d['sleutel']}|{k2.dag(D.ts)}|{D.ts}", f"{patroon.ICOON.get(d['soort'], '🧬')} {d['titel']}",
                               {"dev": d["dev"], "soort": d["soort"], "sleutel": d["sleutel"], "opnieuw": True}, D.ts)
    opgelost = 0
    if D.vers and "fout" not in str(stappen.get("regels")):
        for r in c.execute("SELECT sleutel FROM detectie WHERE status='open' AND soort=?", (SOORT,)).fetchall():
            if r["sleutel"] not in nu_sleutels:
                c.execute("UPDATE detectie SET status='opgelost' WHERE sleutel=?", (r["sleutel"],))
                opgelost += 1
    c.commit()
    return {"detecties": len(D.gevonden), "nieuw": len(nieuw), "opnieuw": len(weer), "opgelost": opgelost, "stappen": stappen, "vers": D.vers}
