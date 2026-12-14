# kern/meldbeleid/kanalen.py — ext59: de kanalen (§7, besluiten 1, 9, 30, 32, 38). Elk kanaal geeft zijn eigen uitslag (ok, fout):
#   ntfy, telegram, webhook  dezelfde env-sleutels en dezelfde _post (harde grens, antwoord niet lezen, nooit de URL loggen) als
#                            bewaking._stuur, maar zonder _stuur zelf (geen lus met de haak); ntfy met de knop "🔕 1 u stil" (een s-code
#                            naar POST /api/meldbeleid/knop) als ntfy_knoppen() en er een link is
#   email                    smtp.py
#   app                      een push_log-rij alarm=2 (luid in de app, telt niet voor het dagbudget van de poortwachter) met alleen de
#                            externe tekst; de knoppen zijn mb_code-codes (mobiel.acties_bij)
#   webpush                  geen verzending hier: de outbox-rij (ok IS NULL) neemt de doorgever in de webdienst (ext59_meldbeleid)
#   gui                      altijd: het paneel toont alles
# Ruwe inhoud (een logregel, varbinds): met V5_MB_RUW_EXTERN=0 krijgen derden (ntfy, Telegram, webhook, webpush, push_log) de externe
# versie (data.extern) en nooit data.ruw; e-mail krijgt data.ruw alleen met V5_MB_RUW_EMAIL=1.
import os
import sqlite3
import time

from .. import E
from .model import schoon_uit

TG_API = "https://api.telegram.org"
GRENS_S = None                                        # None = bewaking.MELD_GRENS_S (20 s); tests mogen korter
PRIO = {"hoog": 4, "midden": 3, "laag": 2, "info": 1}
TAG = {"hoog": "rotating_light", "midden": "warning", "laag": "information_source", "info": "information_source"}
DERDEN = ("ntfy", "telegram", "webhook", "webpush", "app")
_TEL = {}


def MB():
    from .. import meldbeleid
    return meldbeleid


def log(*a):
    MB().log(*a)


# ---------------------------------------------------------------- ingesteld?
def vdb_pad():
    from .. import vroeg, OPSLAG
    return vroeg("DB") or os.path.join(OPSLAG, "verslag2.db")


def _tel(tabel):
    """Rijen in een tabel van verslag2.db (alleen lezen, 30 s in het geheugen); 0 als de tabel of het bestand er niet is."""
    p = vdb_pad()
    k = (p, tabel)
    oud = _TEL.get(k)
    if oud and time.time() - oud[0] < 30:
        return oud[1]
    n = 0
    try:
        c = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
        try:
            n = c.execute(f"SELECT COUNT(*) FROM {tabel}").fetchone()[0]
        finally:
            c.close()
    except sqlite3.Error:
        n = 0
    _TEL[k] = (time.time(), n)
    return n


def ingesteld(k):
    """Is kanaal k ingesteld? app: V5_MB_APP_DAG > 0 en een gekoppeld toestel; webpush: een abonnement; gui: altijd."""
    if k == "gui":
        return True
    if k == "ntfy":
        return bool(E("NTFY_URL"))
    if k == "telegram":
        return bool(E("TG_TOKEN") and E("TG_CHAT"))
    if k == "webhook":
        return bool(E("WEBHOOK_URL"))
    if k == "email":
        s = MB().smtp()
        return bool(s["host"] and s["aan"])
    if k == "webpush":
        return _tel("push_subs") > 0
    if k == "app":
        return MB().app_dag() > 0 and _tel("app_tokens") > 0
    return False


# ---------------------------------------------------------------- inhoud
def inhoud(b, kanaal):
    """De titel en tekst die dit kanaal mag krijgen (besluiten 33 en 38)."""
    mb = MB()
    titel, tekst = b["titel"], b["tekst"]
    if kanaal in DERDEN and b.get("extern") and not mb.ruw_extern():
        titel, tekst = b["extern"].get("titel") or titel, b["extern"].get("tekst") or tekst
    ruw = b.get("ruw")
    if ruw and ((kanaal == "email" and mb.ruw_email()) or (kanaal in DERDEN and mb.ruw_extern())):
        tekst = f"{tekst}\nLogregel: {ruw}"
    try:                                              # ext65: in de taal van de server (AIV_TAAL)
        from .. import taal
        titel, tekst = taal.uit(titel), taal.uit(tekst)
    except Exception:
        pass
    return schoon_uit(titel, 200), schoon_uit(tekst, 3800, regels=True)


def pad(b):
    return "/#meldbeleid/open" if b.get("bundel") or not b.get("id") else f"/#meldbeleid/m/{b['id']}"


def _fout(ex):
    n = type(ex).__name__
    if isinstance(ex, TimeoutError) or "Timeout" in n:
        return "timeout"
    if "SSL" in n:
        return "tls"
    return "verbinding"


def _post(url, **kw):
    from .. import bewaking
    return bewaking._post(url, grens=GRENS_S, **kw)


# ---------------------------------------------------------------- de kanalen
def _ntfy(b):
    u = E("NTFY_URL", "")
    base, topic = u.rstrip("/").rsplit("/", 1)
    titel, tekst = inhoud(b, "ntfy")
    e = b.get("ernst") or "midden"
    prio = 5 if b.get("soort") == "escalatie" and e == "hoog" else PRIO.get(e, 3)
    tags = ["white_check_mark"] if b.get("soort") == "opgelost" else [TAG.get(e, "information_source")]
    body = {"topic": topic, "title": titel, "message": tekst[:3800], "priority": 3 if b.get("soort") == "opgelost" else prio, "tags": tags}
    link = MB().link()
    if link:
        body["click"] = link + pad(b)
    tok = (b.get("codes") or {}).get("s")
    if tok and link and MB().ntfy_knoppen() and not b.get("bundel"):
        import json
        body["actions"] = [{"action": "http", "label": "🔕 1 u stil", "url": link + "/api/meldbeleid/knop", "method": "POST",
                            "headers": {"Content-Type": "application/json"}, "body": json.dumps({"token": tok}), "clear": True}]
    h = {"Authorization": "Bearer " + E("NTFY_TOKEN")} if E("NTFY_TOKEN") else {}
    return _post(base, json=body, headers=h)


def _telegram(b):
    titel, tekst = inhoud(b, "telegram")
    link = MB().link()
    staart = ""
    if link:                                          # besluit 9: zonder link geen regel "Bevestigen:"
        staart = f"\n\nOpen: {link}{pad(b)}" if b.get("bundel") or not b.get("id") else f"\n\nBevestigen: {link}{pad(b)}"
    return _post(f"{TG_API}/bot{E('TG_TOKEN')}/sendMessage", json={"chat_id": E("TG_CHAT"), "text": f"{titel}\n\n{tekst}"[:3900] + staart})


def _webhook(b):
    from .. import bewaking
    titel, tekst = inhoud(b, "webhook")
    g = bewaking._geen_vermelding
    body = {"content": f"**{titel}**\n{tekst}"[:1900], "allowed_mentions": {"parse": []}, "text": g(f"{titel}\n{tekst}"), "title": g(titel),
            "message": g(tekst)}
    if b.get("bundel"):
        body["meldingen"] = list(b.get("ids") or [])
    elif b.get("id"):
        body["melding"] = {"id": b["id"], "bron": b.get("bron"), "staat": b.get("staat"), "ernst": b.get("ernst")}
    return _post(E("WEBHOOK_URL"), json=body)


def _email(b):
    from . import smtp
    mb = MB()
    titel, tekst = inhoud(b, "email")
    link = mb.link()
    if link:
        tekst += f"\n\nOpen in het verslag: {link}{pad(b)}"
    import socket
    tekst += f"\n\n— aiverslag op {socket.gethostname()}. Je krijgt dit omdat V5_SMTP_AAN dit adres noemt."
    ok, fout, msgid = smtp.stuur(mb.smtp(), E("V5_SMTP_WACHTWOORD", ""), "[aiverslag] " + titel, tekst, melding=b.get("id"),
                                 antwoord_op=b.get("msgid"), nu=b.get("nu"))
    return ok, fout, {"msgid": msgid} if msgid else {}


def _app(b):
    """push_log alarm=2 (besluit 32: alleen de externe tekst; de ruwe inhoud haalt de app via de detailroute)."""
    import json
    titel, tekst = inhoud(b, "app")
    tekst = f"{tekst}\n{pad(b).lstrip('/')}"
    c = sqlite3.connect(vdb_pad(), timeout=10)       # rechtstreeks: ext17.db() kent zijn collect-module pas in de webdienst
    try:
        keys = [f"melding:{i}" for i in (b.get("ids") or [b.get("id")]) if i]
        c.execute("INSERT INTO push_log(ts, titel, tekst, status, keys, alarm, ack) VALUES(?,?,?,?,?,2,0)",
                  (int(b.get("nu") or time.time()), titel, tekst, "meldbeleid", json.dumps(keys)))
        c.execute("DELETE FROM push_log WHERE id NOT IN (SELECT id FROM push_log ORDER BY id DESC LIMIT 300)")
        c.commit()
    finally:
        c.close()
    return True


def app_vandaag(nu):
    """Hoeveel app-berichten (push_log alarm=2) in de laatste 24 u (het plafond V5_MB_APP_DAG, besluit 55)."""
    try:
        c = sqlite3.connect(f"file:{vdb_pad()}?mode=ro", uri=True, timeout=5)
        try:
            return c.execute("SELECT COUNT(*) FROM push_log WHERE alarm=2 AND ts>?", (int(nu) - 86400,)).fetchone()[0]
        finally:
            c.close()
    except sqlite3.Error:
        return 0


ZENDERS = {"ntfy": _ntfy, "telegram": _telegram, "webhook": _webhook, "email": _email, "app": _app}


def stuur(kanaal, b):
    """Verstuurt bericht b naar één kanaal. b = {titel, tekst, ernst, soort, id, ids, bron, staat, bundel, codes, msgid, extern, ruw, nu}.
    Geeft (ok, fout, extra); werpt nooit. webpush en gui versturen hier niets (ok None)."""
    if kanaal in ("webpush", "gui"):
        return None, None, {}
    if not ingesteld(kanaal):
        return False, "niet ingesteld", {}
    f = ZENDERS.get(kanaal)
    if f is None:
        return False, "niet ingesteld", {}
    try:
        r = f(b)
    except Exception as ex:
        log(kanaal + ":", type(ex).__name__)          # nooit de URL (Telegram-token) of de tekst van de server
        return False, _fout(ex), {}
    if isinstance(r, tuple):
        return r
    return (True, None, {}) if r else (False, "geweigerd", {})
