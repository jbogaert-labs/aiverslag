# kern/inspecteur/baseline.py — baselinevergelijking per host (ext44). De eerste geslaagde inspectie van een soort (poort, dienst,
# taak, gebruiker, startup, container, proces, login, vm) is de baseline ("leren"); daarna is elk nieuw item een verschil dat
# automatisch gemarkeerd wordt: als feit, in de GUI (Verschillen) en — voor de betekenisvolle soorten — als bewijsstuk (familie
# 'host', bescheiden gewicht) voor het bewijsmodel. Verdwenen items worden getoond, niet als bewijs gebruikt.
import json, hashlib

from .. import werkdb
from ..werkdb import nu

LEER = "__geleerd__"
# soort → (bewijsgewicht, claims, uitleg)   gewicht 0 = alleen tonen
GEWICHT = {"gebruiker": (2.0, ("dreiging", "config"), "nieuwe gebruiker"), "taak": (1.5, ("malware", "dreiging"), "nieuwe geplande taak"),
           "startup": (1.5, ("malware", "dreiging"), "nieuw opstartprogramma"), "poort": (1.0, ("dreiging", "kwetsbaar"), "nieuwe luisterende poort"),
           "dienst": (0.8, ("dreiging",), "nieuwe dienst"), "container": (0.8, ("dreiging",), "nieuwe container"),
           "login": (0.0, (), "login van een nieuwe plaats"), "proces": (0.0, (), "nieuw proces"), "vm": (0.0, (), "nieuwe VM"),
           "ct": (0.0, (), "nieuwe LXC-container")}
GEWICHT["timer"] = (1.5, ("malware", "dreiging"), "nieuwe systemd-timer")
GEWICHT["cron"] = (1.5, ("malware", "dreiging"), "nieuwe cronregel")


def _h(x):
    return hashlib.sha1(str(x).encode()).hexdigest()[:10]


def vergelijk(host, items, soorten_ok, c=None, leren_alleen=False):
    """items = [{soort, sleutel, data}] uit de geslaagde commando's; soorten_ok = de soorten waarvan het commando slaagde.
    Geeft {nieuw: [...], verdwenen: [...], geleerd: [soorten]}; werkt de baseline bij."""
    eigen = c is None
    c = c or werkdb.verbind()
    t = nu()
    uit = {"nieuw": [], "verdwenen": [], "geleerd": []}
    try:
        with werkdb.transactie(c):
            per = {}
            for it in items:
                per.setdefault(it["soort"], {})[str(it["sleutel"])[:200]] = it.get("data") or {}
            for soort in sorted(soorten_ok):
                gezien = per.get(soort, {})
                bestaand = {r["sleutel"]: r for r in c.execute("SELECT sleutel, n, laatst FROM baseline WHERE host=? AND soort=?", (host, soort))}
                geleerd = LEER in bestaand
                if not geleerd:
                    uit["geleerd"].append(soort)
                    c.execute("INSERT OR REPLACE INTO baseline(host, soort, sleutel, eerst, laatst, n, data) VALUES(?,?,?,?,?,1,NULL)", (host, soort, LEER, t, t))
                for sl, data in gezien.items():
                    if sl in bestaand:
                        c.execute("UPDATE baseline SET laatst=?, n=n+1, data=? WHERE host=? AND soort=? AND sleutel=?",
                                  (t, json.dumps(data, ensure_ascii=False)[:2000], host, soort, sl))
                    else:
                        c.execute("INSERT INTO baseline(host, soort, sleutel, eerst, laatst, n, data) VALUES(?,?,?,?,?,1,?)",
                                  (host, soort, sl, t, t, json.dumps(data, ensure_ascii=False)[:2000]))
                        if geleerd and not leren_alleen:
                            uit["nieuw"].append({"soort": soort, "sleutel": sl, "data": data})
                if geleerd:
                    for sl, r in bestaand.items():
                        if sl != LEER and sl not in gezien and r["laatst"] < t:
                            uit["verdwenen"].append({"soort": soort, "sleutel": sl, "laatst": r["laatst"]})
    finally:
        if eigen:
            c.close()
    return uit


def bewijs_voor(host_ip, naam, verschillen):
    """Bewijsvoorstellen (familie 'host') voor de nieuwe items van de soorten met een gewicht."""
    uit = []
    for v in verschillen.get("nieuw") or []:
        w, claims, uitleg = GEWICHT.get(v["soort"], (0.0, (), "nieuw item"))
        if w <= 0:
            continue
        if v["soort"] == "taak" and (v.get("data") or {}).get("microsoft"):
            continue                                  # Windows-onderhoudstaken veranderen met updates
        if v["soort"] == "poort" and str(v["sleutel"]).split("/")[1].startswith("lokaal"):
            continue
        tekst = f"inspectie {naam} ({host_ip}): {uitleg} {str(v['sleutel'])[:90]} (niet in de baseline)"
        uit.append({"ent_soort": "dev", "ent": host_ip, "claims": list(claims),
                    "stuk": {"fam": "host", "teken": "+", "w": w, "hard": False, "ts": None, "tekst": tekst[:200],
                             "ref": f"host:{host_ip}:nieuw:{v['soort']}:{_h(v['sleutel'])}"}})
    return uit[:20]


def lijst(host=None, n=200, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        q, par = "SELECT * FROM baseline WHERE sleutel<>?", [LEER]
        if host:
            q += " AND host=?"
            par.append(host)
        q += " ORDER BY eerst DESC LIMIT ?"
        par.append(int(n))
        return [dict(r) for r in c.execute(q, par)]
    finally:
        if eigen:
            c.close()


def tellingen(host, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return {r["soort"]: r["n"] for r in c.execute("SELECT soort, COUNT(*) AS n FROM baseline WHERE host=? AND sleutel<>? GROUP BY soort", (host, LEER))}
    finally:
        if eigen:
            c.close()


def wis(host, c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        return c.execute("DELETE FROM baseline WHERE host=?", (host,)).rowcount
    finally:
        if eigen:
            c.close()
