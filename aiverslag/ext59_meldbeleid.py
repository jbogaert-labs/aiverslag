# ext59 — 🚦 Meldingsbeleid (Inzicht 59.0): de API van het paneel, de knoproute van ntfy en de webpush-doorgever.
#  GET  /api/inzicht/meldbeleid                       het overzicht (meldwachter, kanalen, bronnen, tellers, notities) + SMTP gemaskeerd
#  GET  /api/inzicht/meldbeleid/meldingen             ?staat=open|bevestigd|opgelost|alle&bron=&ernst=&n=50&offset=0
#  GET  /api/inzicht/meldbeleid/melding?id=           één melding met tekst, data en verzendingen (≤ 100)
#  GET  /api/inzicht/meldbeleid/beleid                de beleiden (met dekt_open, niet ingestelde kanalen) en de keuzes van het formulier
#  GET  /api/inzicht/meldbeleid/schemas               de schema's met nu_actief en de volgende vensters
#  GET  /api/inzicht/meldbeleid/passief               syslog en traps: stand en regels (kern.passief)
#  GET  /api/inzicht/meldbeleid/traps                 ?van=&naam=&n=50&offset=
#  POST /api/inzicht/meldbeleid/bevestig|stil|heropen {id[, notitie | minuten]}
#  POST /api/inzicht/meldbeleid/beleid[/volgorde|/wis], schema[/wis|/proef], regel[/wis|/proef]
#  POST /api/inzicht/meldbeleid/test                  {kanaal} een testbericht; hoogstens één per kanaal per 30 s (429 "even wachten")
#  POST /api/inzicht/q/meldbeleid[/…]                 de spiegels van de GET's (X-Requested-With + X-Inzicht)
#  POST /api/meldbeleid/knop                          {token}: de knop "🔕 1 u stil" in een ntfy-bericht. Zonder guard en zonder
#                                                     same-origin (de ntfy-server of -app post, niet deze site): alleen een geldige code
#                                                     uit mb_code (kanaal ntfy, soort s) telt; WAN_VRIJ en ZONDER_KOP in kern/web.py
# Van buitenaf zonder de gekoppelde app: niets onder /api/inzicht/meldbeleid (kern/web.WAN_ZONDER_APP_NIET): syslogregels, trapinhoud,
# ontvangers. Geen geheim in een antwoord: geen SMTP-wachtwoord, community of token; ontvangers en afzender gemaskeerd, ntfy alleen de host.
# Webpush-doorgever (besluit 1): een daemon-thread in de webdienst neemt elke 5 s de webpush-rijen van de outbox (mb_verzending,
# kanaal webpush, ok NULL) met een voorwaardelijke claim en geeft ze aan ext17.send (tag mb-…, acties = de e/s-codes); één keer per proces.
# Heet niet ext59.py (zie ext56_configuratie.py); eigen vlag app.state.aiv_ext59_meldbeleid.
# Inhaken: onderaan app.py `import ext59_meldbeleid; ext59_meldbeleid.routes(app, guard)`.
import os
import sys
import time
import threading

VERSIE = "59.0"
MANIFEST = ".ext59-manifest.json"
ROUTES = {"meldbeleid": "g_overzicht", "meldbeleid/meldingen": "g_meldingen", "meldbeleid/melding": "g_melding",
          "meldbeleid/beleid": "g_beleid", "meldbeleid/schemas": "g_schemas", "meldbeleid/passief": "g_passief", "meldbeleid/traps": "g_traps"}
POSTS = {"meldbeleid/bevestig": "p_bevestig", "meldbeleid/stil": "p_stil", "meldbeleid/heropen": "p_heropen",
         "meldbeleid/beleid": "p_beleid", "meldbeleid/beleid/volgorde": "p_volgorde", "meldbeleid/beleid/wis": "p_beleid_wis",
         "meldbeleid/schema": "p_schema", "meldbeleid/schema/wis": "p_schema_wis", "meldbeleid/schema/proef": "p_schema_proef",
         "meldbeleid/regel": "p_regel", "meldbeleid/regel/wis": "p_regel_wis", "meldbeleid/regel/proef": "p_regel_proef"}
KNOP = "/api/meldbeleid/knop"
TEST = "/api/inzicht/meldbeleid/test"
TEST_RUST_S = 30
DOORGEEF_S = 5
WACHT_TEKST = "even wachten: hoogstens één test per kanaal per 30 s"
WAN = "🔒 Van buitenaf: alleen met de gekoppelde app."
_ST = {"routes": False, "doorgever": None, "test": {}, "lock": threading.Lock(), "rondes": 0, "fout": None, "verstuurd": 0}


def log(*a):
    print("ext59:", *a, file=sys.stderr, flush=True)


def MB():
    from kern import meldbeleid
    return meldbeleid


def _q(req, k, body=None, d=None):
    """Een parameter uit de body (POST-spiegel of POST) of de query (GET)."""
    if isinstance(body, dict) and body.get(k) not in (None, ""):
        return body.get(k)
    try:
        return req.query_params.get(k) or d
    except Exception:
        return d


def _herkomst(req):
    try:
        from kern import web as kw
        return kw.bron_ip(req) or None, (req.headers.get("user-agent") or "")[:200]
    except Exception:
        return None, ""


def _werkdb():
    """werk.db bestaat en is gemigreerd (migratie 10: mb_*, pas_*) vóór de meldkern leest."""
    from kern import werkdb
    werkdb.verbind(timeout=5).close()


def _api(fn, *a, **k):
    """ValueError blijft (400 met een leesbare tekst, zonder gegevens); elke andere fout wordt alleen haar soort (500): de tekst van een
    uitzondering kan een logregel of een adres bevatten."""
    try:
        return fn(*a, **k)
    except ValueError:
        raise
    except Exception as ex:
        log(getattr(fn, "__name__", "?"), type(ex).__name__)
        raise RuntimeError(f"meldbeleid: {type(ex).__name__}") from None


def _int(v, naam, lo=None, hi=None):
    try:
        x = int(str(v).strip())
    except (TypeError, ValueError):
        raise ValueError(f"{naam}: een geheel getal") from None
    if (lo is not None and x < lo) or (hi is not None and x > hi):
        raise ValueError(f"{naam}: tussen {lo} en {hi}")
    return x


def _id(req, body):
    v = _q(req, "id", body)
    if v in (None, ""):
        raise ValueError("id: het nummer van de melding")
    return _int(v, "id", 1)


# ---------------------------------------------------------------- maskeren (§12.3: geen ontvanger of afzender in klare tekst)
def maskeer(adres):
    """'beheer@example.com' → 'be…@…com'. Zonder @ alleen de eerste twee tekens."""
    a = str(adres or "").strip()
    if not a:
        return ""
    if "@" not in a:
        return a[:2] + "…"
    lokaal, dom = a.rsplit("@", 1)
    return f"{lokaal[:2]}…@…{dom.rsplit('.', 1)[-1][:6]}"


def _smtp():
    mb = MB()
    s = mb.smtp_instellingen()
    aan = s.get("aan") or []
    return {"host": s.get("host") or "", "poort": s.get("poort"), "tls": s.get("tls"), "van": maskeer(s.get("van")),
            "aan": (maskeer(aan[0]) + (f" ({len(aan)})" if len(aan) > 1 else "")) if aan else "", "n_aan": len(aan),
            "gebruiker": bool(s.get("gebruiker")), "wachtwoord": bool(s.get("wachtwoord")), "ca": bool(s.get("ca")),
            "routes": getattr(mb.smtp, "ROUTES", "")}


def _ntfy():
    from urllib.parse import urlsplit
    from kern import E
    mb = MB()
    try:
        host = urlsplit(str(E("NTFY_URL", "") or "")).hostname or ""
    except ValueError:
        host = ""
    return {"host": host, "knoppen": bool(mb.ntfy_knoppen())}


# ---------------------------------------------------------------- teksten voor het paneel (de GUI blijft klein: besluit 48)
DOOR = {"trap": "opgelost door een trap (niet geauthenticeerd)", "logregel": "opgelost door een logregel (niet geauthenticeerd)",
        "tijd": "opgelost: geen nieuwe treffer binnen de hersteltijd", "regel uit": "opgelost: de regel staat uit",
        "bron uit": "gesloten: bron uitgezet"}
REDEN = {"verdwenen": "verdwenen uit de bron", "uitgezet": "monitor uitgezet (geen opgelost-bericht)",
         "gebeurtenis": "gebeurtenis: vanzelf opgelost (geen opgelost-bericht)"}
OK_TEKEN = {1: "✓", 0: "✕", -1: "–"}
UITLEG = {"kop": "Eén melding per probleem, escalatie per beleid, stilte en onderhoud, bevestigen; syslogregels en SNMP-traps.",
          "beleid": "Eerste passend beleid wint. \"App\" is luid (sirene op volledig scherm), \"Webpush\" is stil. Een kanaal \"niet "
                    "ingesteld\" staat niet in /etc/aiverslag.env.",
          "schemas": "Tijdzone {tz}. Stilte houdt kanalen tegen (met een samenvatting achteraf); onderhoud zet de monitors op onderhoud en "
                     "houdt alles van die toestellen tegen.",
          "syslog": "Ingebouwde regels beginnen in proef: ze tellen alleen (\"zou N meldingen gegeven hebben\"). Zet een regel zelf op aan. "
                    "Patronen: hoogstens één onbegrensde herhaling; gebruik .{0,50} in plaats van .*.",
          "traps": "Alleen v1 en v2c met een community (V5_TRAP_COMMUNITY); een herstel-trap telt alleen van hetzelfde adres. De firewallregel "
                   "voor UDP 162 en het trapdoel op elk toestel zet je zelf.",
          "smtp": "E-mail is niet ingesteld (V5_SMTP_HOST). Routes: {routes}",
          "link_ja": "ja: Telegram en e-mail krijgen een link, ntfy de knop \"🔕 1 u stil\" (als de knoppen aan staan)",
          "link_nee": "geen WEB_URL: Telegram en e-mail krijgen geen link en ntfy geen knop; bevestigen kan via de app, webpush of hier",
          "kanalen": "De instellingen staan in /etc/aiverslag.env (groep meldbeleid in 🎛️ Instellingen); wachtwoorden, tokens en ontvangers "
                     "worden nooit (volledig) getoond. Hoogstens één test per kanaal per 30 s."}


def _nu():
    from kern import werkdb
    return int(werkdb.nu())


def tijd_tekst(ts, nu=None, tz=None):
    """'14:02' vandaag, anders '22/11 14:02' (de tijdzone van de meldkern)."""
    if not ts:
        return ""
    from kern.meldbeleid.model import _lokaal
    tz = tz or MB().tz_naam()
    d, n = _lokaal(ts, tz), _lokaal(nu if nu is not None else _nu(), tz)
    return d.strftime("%H:%M" if d.date() == n.date() else "%d/%m %H:%M")


def over_tekst(ts, nu):
    from kern.meldbeleid.model import duur
    return "nu" if ts - nu <= 30 else "over " + duur(ts - nu)


def _namen():
    """{beleid-id: naam} (met het terugvalbeleid)."""
    from kern import werkdb
    c = werkdb.verbind(schrijven=False)
    try:
        return dict({"b_terugval": "terugval"}, **{r[0]: r[1] for r in c.execute("SELECT id, naam FROM mb_beleid")})
    finally:
        c.close()


def info_tekst(x, namen, nu, tz=None):
    """De regel onder de titel van een melding: toestel · sinds · beleid · volgende stap (of stil, of opgelost)."""
    delen = [x.get("toestel") or "", "sinds " + tijd_tekst(x.get("eerst"), nu, tz),
             ("beleid " + namen.get(x.get("beleid"), x.get("beleid"))) if x.get("beleid") else "geen beleid"]
    if x.get("staat") == "opgelost":
        delen.append("opgelost " + tijd_tekst(x.get("opgelost_ts"), nu, tz))
    elif x.get("stil_tot") and x["stil_tot"] > nu:
        delen.append("🔕 stil tot " + tijd_tekst(x["stil_tot"], nu, tz))
    elif x.get("volgende") and x.get("volgende_kanalen"):
        from kern.meldbeleid.beleid import lijst_tekst, NAAM_KORT
        delen.append(f"⏫ {lijst_tekst([NAAM_KORT.get(k, k) for k in x['volgende_kanalen']])} {over_tekst(x['volgende'], nu)}")
    elif x.get("staat") == "bevestigd":
        delen.append("geen escalatie meer")
    return " · ".join(d for d in delen if d)


def kop_tekst(x):
    return f"{MB().PICTOGRAM.get(x.get('ernst'), '🔵')} {x.get('titel') or x.get('sleutel') or ''}"


def verzending_tekst(v, nu, tz=None):
    mb = MB()
    ok = v.get("ok")
    t = f"{tijd_tekst(v.get('ts'), nu, tz)} {mb.KANAAL_NAAM.get(v.get('kanaal'), v.get('kanaal'))} " + \
        (OK_TEKEN.get(ok, "…") + (f" {v.get('fout')}" if v.get("fout") and ok != 1 else ("" if ok is not None else " onderweg")))
    return t + f" · {v.get('soort')}" + (f" · poging {int(v['poging']) + 1}" if v.get("poging") else "")


def melding_regels(m, namen, nu, tz=None):
    """[[label, waarde]] voor het detail van één melding."""
    d = m.get("data") or {}
    opg = ""
    if m.get("opgelost_ts"):
        opg = " · ".join(x for x in (tijd_tekst(m["opgelost_ts"], nu, tz), DOOR.get(d.get("opgelost_door")), REDEN.get(d.get("reden"))) if x)
    r = [["bron", MB().BRON_NAAM.get(m.get("bron"), m.get("bron"))], ["ernst", m.get("ernst")], ["toestel", m.get("toestel")], ["host", d.get("host")],
         ["sleutel", m.get("sleutel")], ["sinds", tijd_tekst(m.get("eerst"), nu, tz)], ["laatst", tijd_tekst(m.get("laatst"), nu, tz)],
         ["opgelost", opg], ["heropend", f"{d['heropend']}×" if d.get("heropend") else ""],
         ["beleid", f"{namen.get(m['beleid'], m['beleid'])} · stap {int(m.get('stap') or 0) + 1}" if m.get("beleid") else ""],
         ["bevestigd", f"{tijd_tekst(m['bevestigd_ts'], nu, tz)} via {m.get('bevestigd_door')}" if m.get("bevestigd_ts") else ""],
         ["stil tot", tijd_tekst(m["stil_tot"], nu, tz) if m.get("stil_tot") and m["stil_tot"] > nu else ""]]
    return [x for x in r if x[1]]


def samenvatting(d):
    """'Bewaking, AI-model · ≥ hoog · ntfy, webpush → 15 min telegram en e-mail' voor de lijst van beleiden."""
    from kern.meldbeleid.beleid import lijst_tekst, NAAM_KORT
    mb = MB()
    als = d.get("als") or {}
    br = ", ".join(mb.BRON_NAAM.get(b, b) for b in als.get("bronnen") or []) or "alle bronnen"
    extra = [", ".join(als.get(k) or []) for k in ("rollen", "groepen", "toestellen") if als.get(k)]
    st = " → ".join((f"{s['na_min']} min " if i else "") + lijst_tekst([NAAM_KORT.get(k, k) for k in s["kanalen"]])
                    for i, s in enumerate(d.get("stappen") or []))
    her = f"herhaal elke {d['herhaal_min']} min" if d.get("herhaal_min") else ""
    return " · ".join(x for x in [br, *extra, ("≥ " + als["ernst_min"]) if als.get("ernst_min") else "", st, her] if x)


def venster_tekst(v, nu=None, tz=None):
    from kern.meldbeleid.model import duur
    return f"{tijd_tekst(v['van'], nu, tz)} – {tijd_tekst(v['tot'], nu, tz)} ({duur(v['tot'] - v['van'])})" + \
        (" · de klok verspringt" if v.get("dst") else "")


def kanaal_stand(k, nu, tz=None):
    delen = []
    if k.get("laatste_ok"):
        delen.append("ok " + tijd_tekst(k["laatste_ok"], nu, tz))
    if k.get("laatste_fout"):
        delen.append(f"fout {tijd_tekst(k['laatste_fout'], nu, tz)} ({k.get('fout') or '?'})")
    if k.get("uur_n"):
        delen.append(f"{k['uur_n']} dit uur")
    if k.get("plafond_ts"):
        delen.append("plafond geraakt " + tijd_tekst(k["plafond_ts"], nu, tz))
    return " · ".join(delen) or "nog niets verstuurd"


# ---------------------------------------------------------------- GET (en de POST-spiegels via registreer)
def g_overzicht(req, body):
    mb = MB()
    _werkdb()
    o = _api(mb.overzicht)
    nu, tz = _nu(), mb.tz_naam()
    for k in o.get("kanalen") or []:
        k["stand"] = kanaal_stand(k, nu, tz)
        k["ernst"] = "hoog" if k.get("laatste_fout") and k["laatste_fout"] > (k.get("laatste_ok") or 0) else ("" if k.get("ingesteld") else "laag")
    mw = o.get("meldwachter") or {}
    mw["tekst"] = (mw.get("staat") or "uit") + (f" · hartslag {tijd_tekst(mw['hart'], nu, tz)}" if mw.get("hart") else "") + \
        (f" · {mw['versie']}" if mw.get("versie") else "")
    o["smtp"] = _api(_smtp)
    o["ntfy"] = _api(_ntfy)
    o["link"] = bool(mb.link())
    o["instellingen"] = _api(mb.instellingen)
    u = dict(UITLEG, schemas=UITLEG["schemas"].format(tz=o.get("tz")), smtp=UITLEG["smtp"].format(routes=o["smtp"]["routes"]))
    u["link"] = u.pop("link_ja") if o["link"] else u.pop("link_nee")
    u.pop("link_ja", None), u.pop("link_nee", None)
    o["uitleg"] = u
    o["doorgever"] = {"actief": bool(_ST["doorgever"] and _ST["doorgever"].is_alive()), "rondes": _ST["rondes"], "verstuurd": _ST["verstuurd"],
                      "fout": _ST["fout"]}
    return o


def g_meldingen(req, body):
    mb = MB()
    _werkdb()
    r = _api(mb.meldingen, _q(req, "staat", body, "open"), _q(req, "bron", body), _q(req, "ernst", body),
             _int(_q(req, "n", body, 50), "n", 1, 200), _int(_q(req, "offset", body, 0), "offset", 0, 1000000))
    namen, nu, tz = _api(_namen), _nu(), mb.tz_naam()
    for x in r.get("rijen") or []:
        x["info"] = info_tekst(x, namen, nu, tz)
        x["kop"] = kop_tekst(x)
    return r


def g_melding(req, body):
    mb = MB()
    mid = _id(req, body)
    _werkdb()
    m = _api(mb.melding, mid)
    if not m:
        raise ValueError("Melding niet gevonden.")
    nu, tz = _nu(), mb.tz_naam()
    m["regels"] = melding_regels(m, _api(_namen), nu, tz)
    m["kop"] = kop_tekst(m)
    for v in m.get("verzendingen") or []:
        v["tekst"] = verzending_tekst(v, nu, tz)
    return m


def _keuzes():
    """De groepen (monitors) en rollen (toestellen) die er zijn, voor de suggesties in het formulier."""
    from kern import werkdb
    uit = {"groepen": [], "rollen": []}
    c = werkdb.verbind(schrijven=False)
    try:
        uit["groepen"] = sorted({r[0] for r in c.execute("SELECT DISTINCT groep FROM mon_monitor WHERE groep IS NOT NULL AND groep<>''")})[:50]
        uit["rollen"] = sorted({r[0] for r in c.execute("SELECT DISTINCT COALESCE(NULLIF(rol_eigen,''), rol) FROM ont_toestel") if r[0]})[:50]
    except Exception as ex:
        log("keuzes", type(ex).__name__)
    finally:
        c.close()
    return uit


def g_beleid(req, body):
    from kern.meldbeleid import beheer
    mb = MB()
    _werkdb()
    b = _api(beheer.beleid_lijst)
    for x in b.get("beleid") or []:
        x["samenvatting"] = samenvatting(x["def"])
    if b.get("terugval"):
        b["terugval"]["samenvatting"] = samenvatting(b["terugval"]["def"])
    b.update(_api(_keuzes))
    b["bronnen"] = [{"id": x, "naam": mb.BRON_NAAM[x], "aan": x in mb.bronnen_aan()} for x in mb.BRONNEN]
    b["kanalen"] = [{"id": k, "naam": mb.KANAAL_NAAM[k], "ingesteld": bool(mb.kanaal_ingesteld(k))} for k in mb.KANALEN if k != "gui"]
    b["ernst"] = list(mb.ERNST)
    return b


def g_schemas(req, body):
    from kern.meldbeleid import beheer
    _werkdb()
    s = _api(beheer.schema_lijst)
    nu = _nu()
    for x in s.get("schemas") or []:
        v = x.get("volgende") or []
        x["volgende_tekst"] = ("nu actief; " if x.get("nu_actief") else "") + ("volgende keer " + venster_tekst(v[0], nu, s.get("tz")) if v else "geen volgende keer")
    return s


def passief_chips(p):
    """De korte stand van syslog en traps als tekstjes voor het paneel."""
    s, t = p.get("syslog") or {}, p.get("trap") or {}
    s["chips"] = [f"{k} {v}" for k, v in (("bestanden", s.get("bestanden")), ("leesbaar", s.get("leesbaar")),
                                           ("achter", "ja" if s.get("achter") else None)) if v is not None]
    af = " · ".join(f"{k} {v}" for k, v in sorted((t.get("afgewezen") or {}).items()))
    t["chips"] = [f"{k} {v}" for k, v in (("socket", t.get("socket")), ("poort", t.get("poort")), ("24 u", t.get("ontvangen_24u")),
                                           ("community", "ingesteld" if t.get("community") else "leeg"), ("afgewezen:", af or None))
                  if v is not None]
    return p


def g_passief(req, body):
    from kern import passief as P
    _werkdb()
    return passief_chips(_api(P.passief))


def g_traps(req, body):
    from kern import passief as P
    _werkdb()
    r = _api(P.traps, _q(req, "van", body), _q(req, "naam", body), _int(_q(req, "n", body, 50), "n", 1, 200),
             _int(_q(req, "offset", body, 0), "offset", 0, 100000))
    nu = _nu()
    for x in r.get("rijen") or []:
        x["tijd"] = tijd_tekst(x.get("ts"), nu)
        x["wie"] = f"{x['toestel']} ({x.get('van')})" if x.get("toestel") and x.get("toestel") != x.get("van") else (x.get("van") or "")
    return r


# ---------------------------------------------------------------- POST: bevestigen, stil, heropenen (§11.3)
def _actie(fn, req, body, **k):
    mid = _id(req, body)
    ip, ua = _herkomst(req)
    _werkdb()
    r = _api(fn, mid, door="gui", ip=ip, ua=ua, **k)
    if not r.get("ok"):
        raise ValueError(r.get("tekst") or "Melding niet gevonden.")
    return r


def p_bevestig(req, body):
    notitie = _q(req, "notitie", body)
    return _actie(MB().bevestig, req, body, notitie=str(notitie)[:300] if notitie else None)


def p_stil(req, body):
    return _actie(MB().stil, req, body, minuten=_int(_q(req, "minuten", body, 60), "minuten", 15, 1440))


def p_heropen(req, body):
    return _actie(MB().heropen, req, body)


# ---------------------------------------------------------------- POST: beleid en schema's
def _door(req):
    ip, _ = _herkomst(req)
    return "gui" + (f" {ip}" if ip else "")


def _obj(body, *sleutels):
    return {k: body.get(k) for k in sleutels if k in (body or {})}


def p_beleid(req, body):
    from kern.meldbeleid import beheer
    _werkdb()
    return _api(beheer.beleid_bewaar, _obj(body, "id", "naam", "actief", "def"), door=_door(req))


def p_volgorde(req, body):
    from kern.meldbeleid import beheer
    ids = (body or {}).get("ids")
    if not isinstance(ids, list):
        raise ValueError("ids: een lijst met alle beleiden")
    _werkdb()
    return _api(beheer.beleid_volgorde, ids, door=_door(req))


def _verplicht_id(body):
    v = (body or {}).get("id")
    if not isinstance(v, str) or not v.strip():
        raise ValueError("id: verplicht")
    return v.strip()[:64]


def p_beleid_wis(req, body):
    from kern.meldbeleid import beheer
    bid = _verplicht_id(body)
    _werkdb()
    return _api(beheer.beleid_wis, bid, door=_door(req))


def p_schema(req, body):
    from kern.meldbeleid import beheer
    _werkdb()
    return _api(beheer.schema_bewaar, _obj(body, "id", "naam", "actief", "def"), door=_door(req))


def p_schema_wis(req, body):
    from kern.meldbeleid import beheer
    sid = _verplicht_id(body)
    _werkdb()
    return _api(beheer.schema_wis, sid, door=_door(req))


def p_schema_proef(req, body):
    from kern.meldbeleid import beheer
    if not isinstance((body or {}).get("def"), (dict, str)):
        raise ValueError("def: het schema (wanneer, soort, bereik)")
    r = _api(beheer.schema_proef, body["def"])
    nu = _nu()
    for v in r.get("vensters") or []:
        v["tekst"] = venster_tekst(v, nu)
    return r


# ---------------------------------------------------------------- POST: syslog- en trapregels (kern.passief)
def p_regel(req, body):
    from kern import passief as P
    b = body or {}
    soort = b.get("soort") or "syslog"
    if soort not in ("syslog", "trap"):
        raise ValueError("soort: syslog of trap")
    if not isinstance(b.get("def"), (dict, str)):
        raise ValueError("def: de regel")
    ip, ua = _herkomst(req)
    _werkdb()
    return _api(P.regel_bewaar, b["def"], b.get("id") or None, soort, "gui", ip, ua)


def p_regel_wis(req, body):
    from kern import passief as P
    rid = _verplicht_id(body)
    ip, ua = _herkomst(req)
    _werkdb()
    return _api(P.regel_wis, rid, "gui", ip, ua)


def p_regel_proef(req, body):
    from kern import passief as P
    b = body or {}
    patroon = b.get("patroon")
    if not isinstance(patroon, str) or not patroon.strip():
        raise ValueError("patroon: verplicht")
    r = _api(P.proef, patroon, b.get("hosts") or None, b.get("prog") or None, bool(b.get("hoofdletters")))
    if r.get("ok") is False and r.get("fout"):
        raise ValueError(str(r["fout"]))  # een giftig of ongeldig patroon: 400 met de uitleg van kern.passief
    r["tekst"] = f"{r.get('treffers') or 0} treffer(s) in {r.get('bestanden') or 0} bestand(en)" + (" · traag" if r.get("traag") else "")
    return r


# ---------------------------------------------------------------- eigen routes: test (429) en de ntfy-knop
def _json(x, code=200):
    from fastapi.responses import Response
    import json
    return Response(json.dumps(x, ensure_ascii=False, default=str), status_code=code, media_type="application/json",
                    headers={"Cache-Control": "no-store"})


def test_mag(kanaal, nu=None):
    """Hoogstens één test per kanaal per TEST_RUST_S (in dit proces). Geeft True en zet de tijd, of False."""
    nu = time.monotonic() if nu is None else nu
    with _ST["lock"]:
        t = _ST["test"].get(kanaal)
        if t is not None and nu - t < TEST_RUST_S:
            return False
        _ST["test"][kanaal] = nu
        return True


def test_route(guard):
    from fastapi import Request
    from starlette.concurrency import run_in_threadpool

    async def handler(r: Request):
        guard(r)
        if r.headers.get("x-inzicht") != "1":
            return _json({"fout": "kop X-Inzicht ontbreekt"}, 403)
        try:
            body = await r.json()
        except Exception:
            body = {}
        k = body.get("kanaal") if isinstance(body, dict) else None
        mb = MB()
        if k not in mb.KANALEN or k == "gui":
            return _json({"fout": "kanaal: " + ", ".join(x for x in mb.KANALEN if x != "gui")}, 400)
        if not test_mag(k):
            return _json({"fout": WACHT_TEKST}, 429)
        try:
            await run_in_threadpool(_werkdb)
            r = await run_in_threadpool(mb.test, k)
            r["tekst"] = ("Webpush staat klaar: de doorgever stuurt binnen 5 s" if r.get("wacht") else
                          f"Test verstuurd via {mb.KANAAL_NAAM[k]}" if r.get("ok") else f"{mb.KANAAL_NAAM[k]}: {r.get('fout')}")
            return _json(r)
        except ValueError as ex:
            return _json({"fout": str(ex)}, 400)
        except Exception as ex:
            log("test", type(ex).__name__)
            return _json({"fout": f"meldbeleid: {type(ex).__name__}"}, 500)
    handler.__name__ = "meldbeleid_test"
    return handler


def knop_route():
    """POST /api/meldbeleid/knop {token}: zonder guard (de ntfy-server of -app is geen pagina van deze site, besluit 30). Alleen een geldige
    ntfy-code uit mb_code ('🔕 1 u stil') doet iets; de rest is 400 'onbekende code'. Het beslislog krijgt ip en user-agent."""
    from fastapi import Request
    from starlette.concurrency import run_in_threadpool

    async def handler(r: Request):
        try:
            raw = await r.body()
        except Exception:
            raw = b""
        if len(raw) > 2048:
            return _json({"ok": False, "fout": "te groot"}, 413)
        import json
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        tok = body.get("token") if isinstance(body, dict) else None
        if not isinstance(tok, str) or not (8 <= len(tok) <= 128):
            return _json({"ok": False, "fout": "onbekende code"}, 400)
        ip, ua = _herkomst(r)
        try:
            await run_in_threadpool(_werkdb)
            uit = await run_in_threadpool(MB().knop, tok, ip, ua)
        except ValueError:
            return _json({"ok": False, "fout": "onbekende code"}, 400)
        except Exception as ex:
            log("knop", type(ex).__name__)
            return _json({"ok": False, "fout": f"meldbeleid: {type(ex).__name__}"}, 500)
        return _json({"ok": bool(uit.get("ok")), "tekst": uit.get("tekst") or ""})
    handler.__name__ = "meldbeleid_knop"
    return handler


# ---------------------------------------------------------------- webpush-doorgever (besluit 1)
def _foutwoord(err):
    e = str(err or "").lower()
    if "geen toestellen" in e or "pywebpush" in e:
        return "niet ingesteld"
    if "timeout" in e or "timed out" in e:
        return "timeout"
    return "geweigerd"


def _zender():
    """ext17.send als de webpush van ext17 in dit proces klaar staat (ext17.C gezet), anders None."""
    m = sys.modules.get("ext17")
    if m is None or getattr(m, "C", None) is None:
        return None
    return getattr(m, "send", None)


def doorgeef_ronde(send=None, n=20):
    """Eén ronde van de doorgever: neem elke wachtende webpush-rij (voorwaardelijk), stuur ze met send (standaard ext17.send) en leg de
    uitkomst vast. Zonder zender (ext17 niet geladen) wordt niets genomen: de rij wordt na 15 min 'web niet actief'. Geeft het aantal
    genomen rijen."""
    from kern import werkdb
    send = send or _zender()
    if send is None or not os.path.exists(werkdb.pad()):
        return 0
    mb = MB()
    n_ = 0
    for x in mb.webpush_wachtend(n):
        if not mb.webpush_neem(x["id"]):
            continue
        n_ += 1
        payload = {"title": x["titel"], "body": x["tekst"], "url": x["url"], "tag": x["tag"], "level": "mb", "acties": x.get("acties") or [],
                   "ts": int(time.time())}
        try:
            r = send(payload)
            aantal, err = (r if isinstance(r, tuple) else (r, ""))
            ok = bool(aantal)
        except Exception as ex:
            ok, err = False, type(ex).__name__
        mb.webpush_klaar(x["id"], ok, None if ok else _foutwoord(err))
        if ok:
            _ST["verstuurd"] += 1
    return n_


def _lus(stop):
    while not stop.wait(DOORGEEF_S):
        try:
            if MB().actief():
                doorgeef_ronde()
            _ST["rondes"] += 1
            _ST["fout"] = None
        except Exception as ex:
            if _ST["fout"] != type(ex).__name__:
                log("doorgever", type(ex).__name__)
            _ST["fout"] = type(ex).__name__


def start_doorgever():
    """Eén doorgever per proces (daemon-thread). Geeft de thread."""
    with _ST["lock"]:
        t = _ST["doorgever"]
        if t is not None and t.is_alive():
            return t
        stop = threading.Event()
        t = threading.Thread(target=_lus, args=(stop,), name="ext59-webpush", daemon=True)
        t.stop = stop
        _ST["doorgever"] = t
        t.start()
        return t


# ---------------------------------------------------------------- zelftest (ext19, groep Meldingen)
def t_meldbeleid():
    from kern import werkdb
    mb = MB()
    if not _ST["routes"]:
        return "let op", "de routes van ext59 zijn niet geladen", "Controleer de laatste regels van app.py (import ext59_meldbeleid)."
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    try:
        _werkdb()
        c = werkdb.verbind(schrijven=False)
        try:
            uv = c.execute("PRAGMA user_version").fetchone()[0]
        finally:
            c.close()
        if uv < 10:
            return "let op", f"werk.db zonder migratie 10 (versie {uv})", "Start de werker opnieuw: hij maakt de tabellen aan."
        o = mb.overzicht()
    except Exception as ex:
        return "let op", f"werk.db niet leesbaar ({type(ex).__name__})", "Zie Taakbeheer en Stappenplan › fase Z."
    if not mb.actief():
        return "ok", "uit (V5_MB=0)", ""
    delen, slecht, tip = [], [], ""
    aan = sum(1 for b in o.get("bronnen") or [] if b.get("beleid"))
    delen.append(f"{o['tellers']['open']} open, {aan} bron(nen) met een beleid")
    mw = o.get("meldwachter") or {}
    if mw.get("staat") == "actief":
        delen.append("meldwachter actief")
    elif mw.get("staat") == "oud":
        slecht.append(f"meldwachter: laatste hartslag {int((werkdb.nu() - int(mw.get('hart') or 0)) // 60)} min geleden")
        tip = "systemctl status aiverslag-meldwachter (de werker neemt over, ± 5 min nauwkeurig)."
    else:
        delen.append("meldwachter uit (de werker tikt)")
    s = mb.smtp_instellingen()
    if s.get("host"):
        if not s.get("aan"):
            slecht.append("e-mail: V5_SMTP_HOST zonder ontvangers (V5_SMTP_AAN)")
        elif s.get("tls") == "geen" and s.get("wachtwoord") and not mb.smtp.prive(s["host"]):
            slecht.append("e-mail: een wachtwoord zonder TLS naar een publiek adres wordt geweigerd")
        else:
            delen.append(f"e-mail via {s['host']}:{s['poort']} ({s['tls']})")
        tip = tip or mb.smtp.ROUTES
    try:
        from kern import passief as P
        if P.trap_aan():
            t = (P.passief().get("trap") or {})
            if t.get("status") not in ("ok", None):
                slecht.append(f"trap-ontvanger: {t.get('status')}")
                tip = tip or (t.get("tip") or P.TRAP_TIP)
            else:
                delen.append(f"trap-ontvanger: {t.get('socket') or 'socket'} poort {t.get('poort') or '?'}")
    except Exception as ex:
        slecht.append(f"passief niet leesbaar ({type(ex).__name__})")
    txt = "; ".join(slecht + delen)[:300]
    return ("let op", txt, tip or "Zie Stappenplan › fase Z en 🚦 Meldingsbeleid.") if slecht else ("ok", txt, "")


def _knop_zonder_login(app):
    """Met WEB_USER/WEB_PASS (ext7) stuurt de ntfy-app bij '🔕 1 u stil' geen login mee: voor POST op de knoproute zetten we de
    verwachte Authorization-kop zelf (zoals ext25.open_actie). De eenmalige ntfy-code uit mb_code blijft de beveiliging (besluit 30);
    elke andere route en elke andere methode blijft achter de login. Zonder WEB_USER/WEB_PASS verandert er niets.
    De middleware komt net buiten die van ext7 (niet buitenaan): kern/web (ext40, hostcontrole en schrijflog) ziet zo nog de echte
    koppen, en een knopdruk staat in de schrijflog niet als 'basic-login'."""
    from kern import E
    user, pw = E("WEB_USER", ""), E("WEB_PASS", "")
    if not (user and pw):
        return
    import base64
    from starlette.middleware import Middleware
    from starlette.middleware.base import BaseHTTPMiddleware
    want = ("Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()).encode()

    async def meldbeleid_knop_open(request, call_next):
        if request.url.path == KNOP and request.method == "POST":
            request.scope["headers"] = [h for h in request.scope["headers"] if h[0] != b"authorization"] + [(b"authorization", want)]
        return await call_next(request)

    lijst = app.user_middleware
    i = next((n for n, m in enumerate(lijst) if getattr(m, "kwargs", {}).get("dispatch") is not None
              and getattr(m.kwargs["dispatch"], "__module__", "") == "ext7" and m.kwargs["dispatch"].__name__ == "login"), None)
    if i is None or app.middleware_stack is not None:
        app.middleware("http")(meldbeleid_knop_open)      # geen ext7-login gevonden: buitenaan, zoals voorheen
    else:
        lijst.insert(i, Middleware(BaseHTTPMiddleware, dispatch=meldbeleid_knop_open))


def routes(app, guard):
    if getattr(app.state, "aiv_ext59_meldbeleid", False):
        return
    app.state.aiv_ext59_meldbeleid = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {k: g[v] for k, v in POSTS.items()})
    app.add_api_route(TEST, test_route(guard), methods=["POST"], include_in_schema=False)
    app.add_api_route(KNOP, knop_route(), methods=["POST"], include_in_schema=False)
    _knop_zonder_login(app)
    _ST["routes"] = True
    try:
        start_doorgever()
    except Exception as ex:
        log("doorgever:", type(ex).__name__)
    try:
        import ext19
        naam = "Meldingsbeleid (ext59)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("Meldingen", naam, t_meldbeleid))
    except Exception as ex:
        log("zelftest:", repr(ex))
