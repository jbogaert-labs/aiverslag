# kern/bewaking/detect.py — detecties uit de bewaking (ext53), als v3-detecties met bewijsfamilie 'bewaking': het bewijsmodel geeft
# ernst, vertrouwen en prio, zoals bij elke andere detectie. Claim 'netwerk_storing' (werking van het netwerk, geen incident).
#  Toestanden (opgelost zodra ze verdwijnen, alleen na een verse ronde): monitor neer, traag, certificaat verloopt of is verlopen, en
#  (ext54) een verbinding met pakketverlies of jitter. Welke waarschuwing het is, staat in mon_staat.data['waarschuwing'] (traag,
#  verlies, jitter, cert); een rij van vóór ext54 heeft dat veld niet en blijft 'traag'.
#  Gebeurtenis (veroudert vanzelf): flapperen (vaak neer en terug in 6 u).
#  'Onbereikbaar' (de ouder ligt plat) en onderhoud geven geen detectie: één oorzaak, één detectie.
import re
import time

from .. import EI, aan, werkdb
from ..werkdb import uit_js

SOORTEN = ("bw_neer", "bw_traag", "bw_cert", "bw_flap", "bw_kwaliteit")
TOESTAND = ("bw_neer", "bw_traag", "bw_cert", "bw_kwaliteit")


def actief():
    from . import actief as a
    return aan("V5_BEWAKING_DETECTIES", True) and a()


def _slug(s):
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", str(s or ""))[:60].strip("-") or "x"


def _uur(ts):
    return time.strftime("%d/%m %H:%M", time.localtime(ts)) if ts else "?"


def _maak_detector(c, c1, ts=None):
    from v3 import patroon, bewijs
    from . import monitors, host_van, interval, _duur

    class BewakingDetector(patroon.Detector):
        def __init__(self, c, c1, ts=None):
            super().__init__(c, c1, ts)
            self.w = werkdb.verbind()
            self.ms = {m["id"]: m for m in monitors(self.w)}
            self.staat = {r["monitor"]: dict(r) for r in self.w.execute("SELECT * FROM mon_staat")}
            laatste = werkdb.meta_lees(self.w, "bw_laatste", {}) or {}
            self.vers = (laatste.get("ts") or 0) >= self.ts - 3 * interval() - 120
            self.duur = _duur

        def sluit(self):
            try:
                self.w.close()
            except Exception:
                pass

        def stuk(self, w, tekst, ts=None, hard=False):
            return bewijs.plus("bewaking", w, tekst, ts=ts or self.ts, hard=hard)

        def dev(self, m):
            return host_van(m) or "bewaking"

        def toestanden(self):
            for mid, s in self.staat.items():
                m = self.ms.get(mid)
                if not m or not m["aan"] or s.get("staat") in ("onderhoud", "onbereikbaar", "uit"):
                    continue
                dev, doel = self.dev(m), "bw-" + _slug(mid)
                if s["staat"] == "neer":
                    lang = self.ts - (s.get("sinds") or self.ts)
                    self.maak("bw_neer", dev, doel, f"{m['naam']} ligt plat",
                              f"De bewaking bereikt {m['naam']} ({dev}, {m['soort']}) niet meer sinds {_uur(s.get('sinds'))} "
                              f"({self.duur(lang)}): {s.get('fout') or 'geen antwoord'}. Na {s.get('fouten_na_elkaar') or '?'} mislukte controles na "
                              "elkaar; de ouder van deze monitor is wel bereikbaar, dus de oorzaak zit bij het toestel of de dienst zelf.",
                              [self.stuk(2.0 if lang < 3600 else 2.5, f"bewaking: {m['naam']} neer ({s.get('fout') or '?'})", s.get("ts"), hard=True)],
                              {"delta": 1 if lang >= 3600 else 0})
                elif s["staat"] == "waarschuwing" and m["soort"] != "tls":
                    data = uit_js(s.get("data"), {}) or {}
                    soort = data.get("waarschuwing") or "traag"
                    if soort == "traag":
                        self.maak("bw_traag", dev, doel, f"{m['naam']} antwoordt traag",
                                  f"{m['naam']} ({dev}) antwoordt al meerdere controles na elkaar trager dan {m.get('traag_ms') or '?'} ms "
                                  f"(laatst {s.get('ms') or '?'} ms). Druk op het toestel, de link of de dienst?",
                                  [self.stuk(1.0, f"bewaking: {m['naam']} {s.get('ms') or '?'} ms", s.get("ts"))])
                    elif soort in ("verlies", "jitter"):
                        self.kwaliteit(m, s, data, dev, doel, soort)
                if m["soort"] == "tls" and s.get("cert_tot"):
                    dagen = (s["cert_tot"] - self.ts) / 86400
                    grens = m.get("cert_dagen") or EI("CERT_WARN_DAYS", 30)
                    if dagen < grens:
                        verlopen = dagen <= 0
                        self.maak("bw_cert", dev, doel, f"Certificaat van {m['naam']} " + ("is verlopen" if verlopen else f"verloopt over {max(0, int(dagen))} dagen"),
                                  f"Het TLS-certificaat op {dev}:{m.get('poort') or 443} " + ("verliep" if verlopen else "verloopt") +
                                  f" op {time.strftime('%d/%m/%Y', time.localtime(s['cert_tot']))}. Vernieuw het, anders weigeren browsers en de app "
                                  "de verbinding.", [self.stuk(2.5 if verlopen or dagen < 7 else 1.5, f"bewaking: certificaat tot {_uur(s['cert_tot'])}",
                                                               s.get("ts"), hard=verlopen)], {"delta": 1 if dagen < 7 else 0})

        def kwaliteit(self, m, s, data, dev, doel, soort):
            """ext54: de monitor antwoordt, maar over de laatste rondes ging een deel van de echo's verloren of schommelde de RTT."""
            k = data.get("kwaliteit") if isinstance(data.get("kwaliteit"), dict) else {}
            v, j, n = k.get("verlies"), k.get("jitter"), k.get("rondes") or "?"
            titel = f"Verbinding met {m['naam']} verliest pakketten" if soort == "verlies" else f"Verbinding met {m['naam']} schommelt (jitter)"
            cijfers = ", ".join(x for x in ((f"{v:g} % verlies" if isinstance(v, (int, float)) else ""),
                                            (f"{j:g} ms jitter" if isinstance(j, (int, float)) else "")) if x) or "?"
            self.maak("bw_kwaliteit", dev, doel, titel,
                      f"{m['naam']} ({dev}) antwoordt op de ping, maar de verbinding is niet goed: {cijfers} over de laatste {n} rondes "
                      f"({s.get('reden') or soort}). Vaak een zwakke wifi-verbinding, een slechte kabel of poort, een overvolle link, of een "
                      "toestel dat ICMP achteraan zet.",
                      [self.stuk(1.0, f"bewaking: {m['naam']} {cijfers}", s.get("ts"))])

        def flap(self):
            n = {}
            for r in self.w.execute("SELECT monitor, COUNT(*) FROM mon_gebeurtenis WHERE soort='neer' AND ts>=? GROUP BY monitor", (self.ts - 6 * 3600,)):
                n[r[0]] = r[1]
            for mid, k in n.items():
                m = self.ms.get(mid)
                if not m or k < max(2, EI("V5_BEWAKING_FLAP_N", 3)):
                    continue
                self.maak("bw_flap", self.dev(m), "bw-" + _slug(mid), f"{m['naam']} valt telkens weg ({k}× in 6 u)",
                          f"{m['naam']} ({self.dev(m)}) lag de laatste 6 uur {k} keer plat en kwam telkens terug. Vaak een losse kabel, een "
                          "slechte wifi-verbinding, een toestel dat herstart of een voeding (PoE) die niet volstaat.",
                          [self.stuk(1.5, f"bewaking: {k}× neer in 6 u", self.ts)])

        def alles(self):
            stappen = {}
            for naam, fn in (("toestanden", self.toestanden), ("flap", self.flap)):
                n0 = len(self.gevonden)
                try:
                    fn()
                    stappen[naam] = len(self.gevonden) - n0
                except Exception as ex:
                    stappen[naam] = f"fout: {ex!r}"[:160]
                    from . import log
                    log(f"detectie {naam}:", repr(ex))
            return stappen

    return BewakingDetector(c, c1, ts)


def bereken(c, c1):
    """Voor de 10-minutentaak en de werker: de bewakingsdetecties berekenen en bewaren; verdwenen toestanden → 'opgelost' (alleen
    als de laatste ronde vers is: een stilgevallen werker mag een platte server niet stil laten verdwijnen)."""
    if not actief():
        # de bewaking of haar detecties staan uit: een toestand die niemand nog meet, blijft niet eeuwig open
        vraag = ",".join("?" * len(TOESTAND))
        n = c.execute(f"UPDATE detectie SET status='opgelost' WHERE status='open' AND soort IN ({vraag})", TOESTAND).rowcount
        c.commit()
        return {"overgeslagen": "uit", "opgelost": n}
    from v3 import patroon
    D = _maak_detector(c, c1)
    try:
        stappen = D.alles()
    finally:
        D.sluit()
    nu_sleutels = {d["sleutel"] for d in D.gevonden}
    weer = set()
    if nu_sleutels:                                   # een opgeloste storing die terugkomt: opnieuw een gebeurtenis in de tijdlijn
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
    if D.vers and "fout" not in str(stappen.get("toestanden")):
        vraag = ",".join("?" * len(TOESTAND))
        for r in c.execute(f"SELECT sleutel FROM detectie WHERE status='open' AND soort IN ({vraag})", TOESTAND).fetchall():
            if r["sleutel"] not in nu_sleutels:
                c.execute("UPDATE detectie SET status='opgelost' WHERE sleutel=?", (r["sleutel"],))
                opgelost += 1
    c.commit()
    return {"detecties": len(D.gevonden), "nieuw": len(nieuw), "opnieuw": len(weer), "opgelost": opgelost, "stappen": stappen, "vers": D.vers}


def na_ronde(max_wacht_s=20):
    """Na een ronde met een overgang: meteen detecteren, tenzij de 10-minutentaak het slot heeft (die neemt het mee)."""
    if not actief():
        return {"overgeslagen": "uit"}
    from v2 import kern as k2
    t0 = time.time()
    while True:
        with k2.slot("taak", wacht=False) as ok:
            if ok:
                with k2.verbindingen() as (c, c1):
                    return bereken(c, c1)
        if time.time() - t0 >= max_wacht_s:
            return {"uitgesteld": "10-minutentaak bezig: die berekent de bewakingsdetecties in haar ronde"}
        time.sleep(2)
