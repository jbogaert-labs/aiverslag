# kern/wachtrij.py — taakwachtrij in werk.db (ext42): export, analist, packet capture, bronnen, inspectie, onderhoud.
# Claimen in één korte transactie (BEGIN IMMEDIATE + UPDATE … RETURNING), hartslag, herstel na een crash, ontdubbelen per
# (soort, sleutel) zolang een taak wacht of loopt. Prioriteit: lager = eerder (pcap 1, knop 2–3, automatisch 6, onderhoud 9).
import os, socket

from . import werkdb
from .werkdb import nu, js, uit_js

STALE_S = 180


def _rij(r):
    if r is None:
        return None
    d = dict(r)
    d["args"] = uit_js(d.get("args"), {}) or {}
    d["voortgang"] = uit_js(d.get("voortgang"), None)
    d["resultaat"] = uit_js(d.get("resultaat"), None)
    return d


def voeg_toe(soort, args=None, prio=5, sleutel=None, bron="web", gpu=False, max_s=900, niet_voor=0, vervalt=None, max_pogingen=3,
             eenmalig=False):
    """Zet een taak in de wachtrij. Een wachtende/lopende taak met dezelfde (soort, sleutel) wordt niet verdubbeld; met
    eenmalig=True ook niet als er al een (afgewerkte) taak met die sleutel bestaat (periodieke taken per tijdblok)."""
    if not soort or len(soort) > 40:
        raise ValueError("ongeldige taaksoort")
    t = nu()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            if sleutel:
                r = c.execute("SELECT id FROM taak WHERE soort=? AND sleutel=?" + ("" if eenmalig else " AND status IN ('wacht','bezig')")
                              + " ORDER BY id DESC LIMIT 1", (soort, sleutel)).fetchone()
                if r:
                    return {"id": r["id"], "nieuw": False}
            cur = c.execute("INSERT INTO taak(soort, prio, sleutel, args, bron, gpu, max_s, aangemaakt, niet_voor, vervalt, max_pogingen,"
                            " gewijzigd) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                            (soort, int(prio), sleutel, js(args or {}), bron, 1 if gpu else 0, int(max_s), t, int(niet_voor or 0),
                             vervalt, int(max_pogingen), werkdb.stempel()))
            return {"id": cur.lastrowid, "nieuw": True}
    finally:
        c.close()


def werker_id():
    return f"{socket.gethostname()}:{os.getpid()}"


def claim(werker=None, gpu_mag=True, soorten=None):
    """De eerstvolgende taak (laagste prio, oudste eerst) op 'bezig' zetten en teruggeven; None als er niets klaarstaat."""
    werker = werker or werker_id()
    t = nu()
    extra, par = "", {"nu": t, "w": werker, "gpu": 1 if gpu_mag else 0, "st": werkdb.stempel()}
    if soorten:
        extra = " AND soort IN (" + ",".join(f":s{i}" for i in range(len(soorten))) + ")"
        par.update({f"s{i}": s for i, s in enumerate(soorten)})
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            r = c.execute("UPDATE taak SET status='bezig', gestart=:nu, hartslag=:nu, werker=:w, pogingen=pogingen+1, gewijzigd=:st"
                          " WHERE id = (SELECT id FROM taak WHERE status='wacht' AND niet_voor<=:nu AND (vervalt IS NULL OR vervalt>:nu)"
                          " AND (gpu=0 OR :gpu=1)" + extra + " ORDER BY prio, id LIMIT 1) RETURNING *", par).fetchone()
            return _rij(r)
    finally:
        c.close()


def hartslag(tid, werker=None, voortgang=None):
    werker = werker or werker_id()
    c = werkdb.verbind(timeout=5)
    try:
        if voortgang is None:
            n = c.execute("UPDATE taak SET hartslag=? WHERE id=? AND werker=? AND status='bezig'", (nu(), tid, werker)).rowcount
        else:
            n = c.execute("UPDATE taak SET hartslag=?, voortgang=?, gewijzigd=? WHERE id=? AND werker=? AND status='bezig'",
                          (nu(), js(voortgang), werkdb.stempel(), tid, werker)).rowcount
        return n > 0
    finally:
        c.close()


def _eind(tid, werker, status, resultaat=None, fout=None, niet_voor=None, poging_terug=False):
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            t = nu()
            if status == "wacht":
                c.execute("UPDATE taak SET status='wacht', werker=NULL, gestart=NULL, hartslag=NULL, niet_voor=?, fout=?, gewijzigd=?"
                          + (", pogingen=MAX(0, pogingen-1)" if poging_terug else "") + " WHERE id=?",
                          (niet_voor or t, (fout or "")[:500] or None, werkdb.stempel(), tid))
            else:
                c.execute("UPDATE taak SET status=?, klaar=?, resultaat=?, fout=?, gewijzigd=? WHERE id=?",
                          (status, t, js(resultaat) if resultaat is not None else None, (fout or "")[:2000] or None, werkdb.stempel(), tid))
    finally:
        c.close()


def klaar(tid, werker=None, resultaat=None):
    _eind(tid, werker, "klaar", resultaat=resultaat)


def mislukt(tid, werker=None, fout="", opnieuw=True):
    t = taak(tid) or {}
    if opnieuw and t.get("pogingen", 0) < t.get("max_pogingen", 3):
        _eind(tid, werker, "wacht", fout=fout, niet_voor=nu() + 60 * max(1, t.get("pogingen", 1)))
        return "wacht"
    _eind(tid, werker, "fout", fout=fout)
    return "fout"


def terug(tid, werker=None, reden="afgebroken"):
    """Na SIGTERM of een run die begint: de taak gaat terug in de wachtrij zonder dat de poging telt."""
    _eind(tid, werker, "wacht", fout=reden, niet_voor=nu() + 60, poging_terug=True)


def annuleer(tid):
    c = werkdb.verbind()
    try:
        return c.execute("UPDATE taak SET status='geannuleerd', klaar=?, gewijzigd=? WHERE id=? AND status='wacht'", (nu(), werkdb.stempel(), tid)).rowcount > 0
    finally:
        c.close()


def herstel():
    """Hangende taken (geen hartslag meer) terug naar 'wacht' of 'fout'; verlopen wachtende taken op 'verlopen'."""
    t = nu()
    c = werkdb.verbind()
    try:
        with werkdb.transactie(c):
            terug_n = c.execute("UPDATE taak SET status='wacht', werker=NULL, gestart=NULL, niet_voor=?+60*pogingen, gewijzigd=?,"
                                " fout='hartslag weg (werker gestopt?)' WHERE status='bezig' AND COALESCE(hartslag, gestart, 0) < ?"
                                " AND pogingen < max_pogingen", (t, werkdb.stempel(), t - STALE_S)).rowcount
            fout_n = c.execute("UPDATE taak SET status='fout', klaar=?, gewijzigd=?, fout='hartslag weg en geen pogingen meer'"
                               " WHERE status='bezig' AND COALESCE(hartslag, gestart, 0) < ?", (t, werkdb.stempel(), t - STALE_S)).rowcount
            verlopen = c.execute("UPDATE taak SET status='verlopen', klaar=?, gewijzigd=? WHERE status='wacht' AND vervalt IS NOT NULL"
                                 " AND vervalt <= ?", (t, werkdb.stempel(), t)).rowcount
        return {"terug": terug_n, "fout": fout_n, "verlopen": verlopen}
    finally:
        c.close()


def taak(tid):
    c = werkdb.verbind()
    try:
        return _rij(c.execute("SELECT * FROM taak WHERE id=?", (tid,)).fetchone())
    finally:
        c.close()


def lijst(status=None, soort=None, n=50):
    q, par = "SELECT * FROM taak WHERE 1=1", []
    if status:
        q += " AND status=?"
        par.append(status)
    if soort:
        q += " AND soort=?"
        par.append(soort)
    q += " ORDER BY id DESC LIMIT ?"
    par.append(int(n))
    c = werkdb.verbind()
    try:
        return [_rij(r) for r in c.execute(q, par)]
    finally:
        c.close()


def samenvatting(c=None):
    eigen = c is None
    c = c or werkdb.verbind()
    try:
        lopend = []
        for r in c.execute("SELECT id, soort, gestart, voortgang, args, prio FROM taak WHERE status='bezig' ORDER BY id"):
            v = uit_js(r["voortgang"], {}) or {}
            lopend.append({"id": r["id"], "soort": r["soort"], "fase": v.get("fase"), "pct": v.get("pct"), "sinds": r["gestart"],
                           "args": uit_js(r["args"], {})})
        wacht = {r[0]: r[1] for r in c.execute("SELECT soort, COUNT(*) FROM taak WHERE status='wacht' GROUP BY soort")}
        return {"lopend": lopend, "wacht": wacht, "ts": nu()}
    finally:
        if eigen:
            c.close()


def start():
    """Werker wekken (vlag/path-unit, systemctl of een eigen proces)."""
    try:
        from . import run as krun
        return krun.start_werker()
    except Exception as ex:
        return {"ok": False, "fout": f"{type(ex).__name__}: {ex}"[:200]}
