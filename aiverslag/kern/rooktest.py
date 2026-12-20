# kern/rooktest.py — rooktest tegen de ECHTE, draaiende webdienst (uvicorn achter systemd), voor de installers van ext40 en ext41.
#   python -m kern.rooktest http://127.0.0.1:8088 [--host naam] [--v2] [--v5] … [--v14]   → JSON met de uitslag; exitcode 0 = alles goed
#  Alleen de standaardbibliotheek (urllib): werkt met elke Python, ook als FastAPI in de venv kapot zou zijn.
#  Controleert: de startpagina laadt met de security-headers · /aiv-kop.js (de GUI-shim) · een schrijfactie zonder de kop
#  X-Requested-With krijgt 403 · een GET met Sec-Fetch-Site: same-origin mag (geen q/-spiegel nodig) · /api/state en de
#  Inzicht-API antwoorden · /api/beveiliging meldt dat de beveiligingslaag actief is · de schrijflog werkt (een geweigerde POST
#  staat er niet in, een toegelaten wel).
#  --v2 (ext41): GUI V2 op /v2 met de gehashte main-module van deze build (static/v2/build.json), assets onveranderlijk gecachet,
#  / toont V2 (of de klassieke interface als GUI=klassiek), /klassiek blijft, het manifest kent de build, de service worker heeft de
#  app-schil van deze build en de live-stroom (/api/events, Server-Sent Events) antwoordt meteen.
#  --v5 (ext42–ext44): de nieuwe API's (werk, export, voorstellen, analist, packet capture, playbooks, inspecteur) antwoorden 200
#  (same-origin), een POST zonder X-Inzicht wordt geweigerd, een download zonder same-origin wordt geweigerd, de wrapper van de
#  inspecteur wordt uit de allowlist gemaakt en de versie is 44.0.
#  --v6 (ext45–ext46): Netwerk / AP antwoordt (switches en Omada-status, nooit een wachtwoord), de app-routes vragen een app-token
#  (/api/app/start zonder token → 401) en de alarmstroom van de app (/api/events?soort=alarm) weigert een vreemde site.
#  --v7 (ext47): het instellingenoverzicht antwoordt (het hele register, zonder één geheime waarde uit de env), het Stappenplan
#  antwoordt met alle fasen, en afvinken vraagt X-Requested-With (zonder → 403; met, maar een onbekend punt → 400: niets gewijzigd).
#  --v8 (ext48): van buitenaf (Cloudflare-kop) is lezen toegelaten maar een schrijfactie met alle juiste koppen niet (403; met
#  WEB_WAN=open: 400 zoals thuis), de lijst app-tokens nooit, en /api/beveiliging toont de modus. Er wordt niets gewijzigd.
#  --v9 (ext53): de bewaking antwoordt (monitors en tellingen, nooit een geheime waarde uit de env), het rapport ook, een monitor
#  bewaren vraagt X-Requested-With (zonder → 403; met, maar een onbekende soort → 400: niets gewijzigd).
#  --v10 (ext54): de prestaties antwoorden (toestellen en tellingen, de top 10 van de cpu, het detail van deze server; nooit een
#  geheime waarde uit de env), drempels bewaren vraagt X-Requested-With (zonder → 403; met, maar een onbekend toestel → 400: niets
#  gewijzigd), en de geheimenscan van de export kent de SNMP-community (V5_SNMP_COMMUNITY). Een eerste ronde zonder tempo's is goed.
#  --v11 (ext55): de ontdekking (inventaris en tellers), de kaart (knopen en lijnen, en alleen de staat) en de AI-wachter antwoorden
#  (nooit een geheime waarde uit de env); een toestel bewaren en 'Nu proeven' vragen X-Requested-With (zonder → 403: er wordt niets
#  gewijzigd en niets geproefd); de anonimisering van de export maskeert een AP-id met een MAC ('ap:' + MAC). Nog niets ontdekt is goed.
#  --v12 (ext56): het configuratiebeheer antwoordt (bronnen met de firewall en Omada altijd erbij, de regelcatalogus, de versies van de
#  firewall: een lege lijst op een verse installatie is goed; nooit een geheime waarde uit de env); 'Nu ophalen' vraagt X-Requested-With
#  (zonder → 403: er wordt niets opgehaald); en lokaal, zonder werk.db (een vast zout): de redactie maakt van een wachtwoord en een token
#  in een URL een merkteken en de maskering van 📜 Wijzigingen verbergt een sleutel over meerdere regels.
#  --v13 (ext57): 🔎 IP-analyse antwoordt (de meta, de aanmeldingen en de verbindingen van elke bron, ook gegroepeerd per bron-IP; een
#  lege lijst op een verse installatie is goed; nooit een geheime waarde uit de env); sorteren op een onbekende kolom → 400; de CSV
#  (het laatste uur) met X-Real-IP 10.255.255.254 vanaf de server zelf → 200, text/csv, BOM en kopregel, als bijlage (ook met
#  V5_EXPORT_ALLEEN_LAN=1); zonder die kop 200 of 403 (V5_EXPORT_ALLEEN_LAN); de POST-spiegel zonder X-Requested-With → 403.
#  Elke CSV-download staat in het beslislog (soort csv, user-agent aiverslag-rooktest).
#  --v14 (ext59): 🚦 Meldingsbeleid antwoordt (overzicht, meldingen, beleid, schema's, passief, traps: de verwachte sleutels, nooit een
#  geheime waarde uit de env, ook geen SMTP-wachtwoord of community; een ontvanger of trapafzender mag er wel staan, besluit 45) en geen
#  ontvanger, afzender, SMTP-gebruiker of trapafzender in klare tekst in /api/inzicht/instellingen; bevestigen zonder X-Requested-With → 403; met de juiste koppen: een beleid zonder stappen, een
#  regel met een ReDoS-patroon, een schema met 25:00 en het bevestigen van een onbestaande melding → 400, en telkens is er niets
#  gewijzigd (GET vóór en na gelijk); de voorvertoning van een schema → 5 vensters; de meldwachter is 'actief' of 'uit' (niet 'oud');
#  van buitenaf zonder app geen meldbeleid en geen /api/push/info (403, behalve met WEB_WAN=open). Nooit een testbericht (geen POST
#  meldbeleid/test): de rooktest verstuurt niets.
import base64
import os
import sys
import json
import time
import socket
import urllib.error
import urllib.request

KOPPEN = ("x-frame-options", "x-content-type-options", "referrer-policy", "content-security-policy")


_LOGIN = []


def _login():
    """Basic-login uit WEB_USER/WEB_PASS (omgeving of /etc/aiverslag.env), zodat de rooktest ook achter de login draait. Leeg = geen."""
    if not _LOGIN:
        try:
            from .instellingen import lees_bestand
            bestand = lees_bestand().get("sleutels") or {}
        except Exception:
            bestand = {}
        user = os.environ.get("WEB_USER") or bestand.get("WEB_USER") or ""
        pw = os.environ.get("WEB_PASS") or bestand.get("WEB_PASS") or ""
        _LOGIN.append("Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode() if user and pw else "")
    return _LOGIN[0]


def _vraag(url, methode="GET", koppen=None, body=None, timeout=30):
    koppen = dict(koppen or {})
    if _login() and not any(k.lower() == "authorization" for k in koppen):
        koppen["Authorization"] = _login()
    req = urllib.request.Request(url, data=body, headers=koppen, method=methode)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as ex:
        return ex.code, {k.lower(): v for k, v in (ex.headers or {}).items()}, ex.read() if hasattr(ex, "read") else b""
    except Exception as ex:                                     # verbinding geweigerd, time-out …
        return 0, {}, repr(ex).encode()


def rooktest(basis, host=None, wacht_s=60, v2=False, v5=False, v6=False, v7=False, v8=False, v9=False, v10=False, v11=False, v12=False,
             v13=False, v14=False):
    basis = basis.rstrip("/")
    host = host or basis.split("://", 1)[-1].split("/", 1)[0]
    zelfde = {"Host": host, "Sec-Fetch-Site": "same-origin", "Referer": f"{basis}/"}
    uit = {"ok": False, "basis": basis, "stappen": []}

    def stap(naam, ok, info=""):
        uit["stappen"].append({"naam": naam, "ok": bool(ok), "info": str(info)[:300]})
        return bool(ok)
    t0 = time.time()
    code = 0
    while time.time() - t0 < wacht_s:
        code, kop, _ = _vraag(basis + "/", koppen={"Host": host})
        if code:
            break
        time.sleep(1)
    stap("startpagina antwoordt (200)", code == 200, code)
    ontbreekt = [k for k in KOPPEN if k not in kop]
    stap("security-headers aanwezig (" + ", ".join(KOPPEN) + ")", code == 200 and not ontbreekt, ontbreekt)
    code, kop, body = _vraag(basis + "/aiv-kop.js", koppen={"Host": host})
    stap("/aiv-kop.js (GUI stuurt X-Requested-With mee)", code == 200 and b"X-Requested-With" in body, code)
    code, _, _ = _vraag(basis + "/api/focus", "POST", {"Host": host, "Origin": basis, "Content-Type": "application/json"}, b'{"tekst":"rooktest"}')
    stap("POST zonder X-Requested-With → 403", code == 403, code)
    code, _, _ = _vraag(basis + "/api/focus", "POST", {"Host": host, "Origin": "https://aanval.example", "X-Requested-With": "aiverslag",
                                                        "Content-Type": "application/json"}, b'{"tekst":"rooktest"}')
    stap("POST van een andere website → 403", code == 403, code)
    code, _, body = _vraag(basis + "/api/state", koppen=zelfde)
    try:
        st = json.loads(body or b"{}")
    except ValueError:
        st = {}
    stap("GET /api/state (same-origin) → 200 met categorieën", code == 200 and isinstance(st.get("cats"), list), code)
    code, _, body = _vraag(basis + "/api/beveiliging", koppen=zelfde)
    try:
        bev = json.loads(body or b"{}")
    except ValueError:
        bev = {}
    stap("beveiligingslaag actief (ext40)", code == 200 and bev.get("actief") is True, bev if code == 200 else code)
    code, _, _ = _vraag(basis + "/api/inzicht/ping", koppen=zelfde)
    stap("Inzicht-API antwoordt", code == 200, code)
    code, _, body = _vraag(basis + "/api/schrijflog?n=20", koppen=zelfde)
    try:
        lg = json.loads(body or b"{}")
    except ValueError:
        lg = {}
    stap("schrijflog leesbaar", code == 200 and isinstance(lg.get("items"), list), code)
    if v2:
        _v2(basis, host, zelfde, stap)
    if v5:
        _v5(basis, host, zelfde, stap)
    if v6:
        _v6(basis, host, zelfde, stap)
    if v7:
        _v7(basis, host, zelfde, stap)
    if v8:
        _v8(basis, host, zelfde, stap)
    if v9:
        _v9(basis, host, zelfde, stap)
    if v10:
        _v10(basis, host, zelfde, stap)
    if v11:
        _v11(basis, host, zelfde, stap)
    if v12:
        _v12(basis, host, zelfde, stap)
    if v13:
        _v13(basis, host, zelfde, stap)
    if v14:
        _v14(basis, host, zelfde, stap)
    uit["ok"] = all(s["ok"] for s in uit["stappen"])
    return uit


def _build():
    try:
        return json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "static", "v2", "build.json")))
    except (OSError, ValueError):
        return {}


def _sse(basis, koppen, timeout=15):
    """Opent de live-stroom en leest tot het eerste 'hallo'-bericht. Geeft (code, content-type, ontvangen tekst)."""
    koppen = dict(koppen, Accept="text/event-stream")
    if _login() and not any(k.lower() == "authorization" for k in koppen):     # achter WEB_USER/WEB_PASS: anders altijd 401
        koppen["Authorization"] = _login()
    req = urllib.request.Request(basis + "/api/events", headers=koppen)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ct, gelezen, t0 = r.headers.get("Content-Type", ""), b"", time.time()
            while b"event: hallo" not in gelezen and time.time() - t0 < timeout:
                regel = r.readline()
                if not regel:
                    break
                gelezen += regel
            return r.status, ct, gelezen.decode("utf-8", "replace")
    except urllib.error.HTTPError as ex:
        return ex.code, "", ""
    except (OSError, socket.timeout) as ex:
        return 0, "", repr(ex)


def _v2(basis, host, zelfde, stap):
    b = _build()
    main, build = b.get("main") or "", b.get("build") or ""
    stap("GUI V2 gebouwd (static/v2/build.json met main-module)", bool(main and build), b or "build.json ontbreekt")
    code, kop, body = _vraag(basis + "/v2", koppen={"Host": host})
    stap("/v2 geeft GUI V2 met de main-module van deze build", code == 200 and main and main.encode() in body, code)
    code, kop, body = _vraag(basis + "/v2/assets/" + main, koppen={"Host": host})
    stap("/v2/assets: main-module, onveranderlijk gecachet", code == 200 and "immutable" in kop.get("cache-control", "")
         and "javascript" in kop.get("content-type", ""), (code, kop.get("cache-control"), kop.get("content-type")))
    code, _, body = _vraag(basis + "/api/gui/manifest", koppen=zelfde)
    try:
        man = json.loads(body or b"{}")
    except ValueError:
        man = {}
    stap("manifest kent deze build", code == 200 and man.get("build") == build and man.get("v2") is True, man if code == 200 else code)
    code, _, body = _vraag(basis + "/", koppen={"Host": host})
    klassiek = man.get("standaard") == "klassiek"
    stap("/ toont " + ("de klassieke interface (GUI=klassiek)" if klassiek else "GUI V2"),
         code == 200 and ((main.encode() not in body) if klassiek else (main.encode() in body)), code)
    code, _, body = _vraag(basis + "/klassiek", koppen={"Host": host})
    stap("/klassiek: de vorige interface blijft", code == 200 and b"<title" in body and (not main or main.encode() not in body), code)
    code, _, body = _vraag(basis + "/sw.js", koppen={"Host": host})
    stap("service worker: pushmeldingen + app-schil van deze build", code == 200 and f"AIV_V2 = '{build}'".encode() in body
         and b"addEventListener('push'" in body, code)
    code, ct, tekst = _sse(basis, zelfde)
    stap("live-stroom /api/events (Server-Sent Events) antwoordt", code == 200 and ct.startswith("text/event-stream") and "event: hallo" in tekst,
         (code, ct, tekst[-200:]))


def _v5(basis, host, zelfde, stap):
    for pad in ("werk", "export", "export/status", "voorstellen", "bijsturing", "analist", "analist/tools", "analist/bewijs", "analist/bronnen", "pcap",
                "playbooks", "inspecteur"):
        code, _, body = _vraag(basis + "/api/inzicht/" + pad, koppen=zelfde)
        try:
            ok = code == 200 and isinstance(json.loads(body or b"null"), dict)
        except ValueError:
            ok = False
        stap(f"GET /api/inzicht/{pad} → 200 (JSON)", ok, code)
    code, _, body = _vraag(basis + "/api/inzicht/playbooks", koppen=zelfde)
    try:
        n = len(json.loads(body or b"{}").get("playbooks") or [])
    except ValueError:
        n = 0
    stap("14 playbooks", n == 14, n)
    code, _, _ = _vraag(basis + "/api/inzicht/export/maak", "POST", dict(zelfde, Origin=basis, **{"X-Requested-With": "aiverslag", "Content-Type": "application/json"}), b"{}")
    stap("POST /api/inzicht/export/maak zonder X-Inzicht → 403", code == 403, code)
    code, _, _ = _vraag(basis + "/api/export/exp-19700101-000000/zip", koppen={"Host": host, "Sec-Fetch-Site": "cross-site"})
    stap("download van een andere website → geweigerd", code in (403, 404) and code != 200, code)
    code, _, body = _vraag(basis + "/api/inzicht/inspecteur/wrapper?os=linux", koppen=zelfde)
    try:
        w = json.loads(body or b"{}")
    except ValueError:
        w = {}
    stap("inspecteur: ForceCommand-wrapper uit de allowlist", code == 200 and "SSH_ORIGINAL_COMMAND" in (w.get("inhoud") or "") and "eval" not in (w.get("inhoud") or ""), code)
    code, _, body = _vraag(basis + "/api/inzicht/pcap", koppen=zelfde)
    try:
        pc = json.loads(body or b"{}")
    except ValueError:
        pc = {}
    g = pc.get("grenzen") or {}
    stap("packet capture: grenzen ≤ 30 s en ≤ 2 MB", code == 200 and g.get("max_s", 99) <= 30 and g.get("max_bytes", 1 << 30) <= 2 * 1048576, g)


def _v6(basis, host, zelfde, stap):
    code, _, body = _vraag(basis + "/api/inzicht/netwerk", koppen=zelfde)
    try:
        n = json.loads(body or b"{}")
    except ValueError:
        n = {}
    stap("GET /api/inzicht/netwerk → 200 (switches, Omada, poortkaart)", code == 200 and "switches" in n and "omada" in n, code)
    code2, _, body2 = _vraag(basis + "/api/inzicht/netwerk/instellingen", koppen=zelfde)
    tekst = ((body or b"") + (body2 or b"")).decode("utf-8", "replace").lower()
    try:                                     # de echte geheimen uit /etc/aiverslag.env (de rooktest draait als root): geen enkele mag erin staan
        from .export.geheimen import geheime_waarden
        lek = _n_geheim(tekst, geheime_waarden(), venster=False)
    except Exception:
        lek = 0
    stap("netwerk en instellingen: geen wachtwoord of secret in het antwoord (ook geen waarde uit de env)", code2 == 200 and not lek
         and "password" not in tekst and "secret\":" not in tekst and "client_secret" not in tekst, f"{lek} geheime waarde(n) in het antwoord" if lek else code2)
    code, _, _ = _vraag(basis + "/api/app/start", koppen=zelfde)
    stap("GET /api/app/start zonder app-token → 401", code == 401, code)
    code, _, _ = _vraag(basis + "/api/app/actie", "POST", dict(zelfde, Origin=basis, **{"X-Requested-With": "aiverslag", "Content-Type": "application/json"}),
                        b'{"gezien": 1}')
    stap("POST /api/app/actie zonder app-token → 401", code == 401, code)
    code, _, _ = _vraag(basis + "/api/events?soort=alarm", koppen={"Host": host, "Sec-Fetch-Site": "cross-site"}, timeout=10)
    stap("alarmstroom (/api/events?soort=alarm) vanaf een andere site → 403", code == 403, code)


def _v7(basis, host, zelfde, stap):
    code, _, body = _vraag(basis + "/api/inzicht/instellingen", koppen=zelfde)
    try:
        o = json.loads(body or b"{}")
    except ValueError:
        o = {}
    stap("GET /api/inzicht/instellingen → 200 (het register met de waarden die gelden)", code == 200 and len(o.get("opties") or []) >= 400,
         f"{code}, {len(o.get('opties') or [])} instellingen")
    tekst = (body or b"").decode("utf-8", "replace").lower()
    try:                                     # de echte geheimen uit /etc/aiverslag.env (de rooktest draait als root): geen enkele mag erin staan,
        from .instellingen import geheime_waarden_echt    # ook geen stuk ervan (elk venster van 12 tekens van de kern); een pad naar een
        lek = _n_geheim(tekst, geheime_waarden_echt())    # sleutelbestand (PUSH_KEYFILE) is zelf geen geheim
    except Exception:
        lek = 0
    met_waarde = [x.get("naam") for x in (o.get("opties") or []) if (x.get("geheim") or x.get("gevoelig")) and "waarde" in x]
    stap("instellingen: geen enkele geheime waarde (of een stuk ervan) in het antwoord", code == 200 and not lek and not met_waarde,
         f"{lek} geheime waarde(n), {len(met_waarde)} geheime/gevoelige optie(s) met een waarde" if (lek or met_waarde) else code)
    code, _, body = _vraag(basis + "/api/inzicht/stappenplan", koppen=zelfde)
    try:
        s = json.loads(body or b"{}")
    except ValueError:
        s = {}
    stap("GET /api/inzicht/stappenplan → 200 (alle fasen met de live stand)", code == 200 and len(s.get("fasen") or []) >= 8, code)
    # (een onbestaand punt: werkt de CSRF-bescherming ooit niet, dan vinkt de rooktest niets af — ze krijgt dan 400 i.p.v. 403)
    code, _, _ = _vraag(basis + "/api/inzicht/stappenplan/vink", "POST", dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "Content-Type": "application/json"}),
                        b'{"id": "rooktest-csrf", "aan": true}')
    stap("afvinken zonder X-Requested-With → 403", code == 403, code)
    code, _, _ = _vraag(basis + "/api/inzicht/stappenplan/vink", "POST",
                        dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "X-Requested-With": "aiverslag", "Content-Type": "application/json"}),
                        b'{"id": "rooktest-bestaat-niet", "aan": true}')
    stap("afvinken van een onbekend punt → 400 (niets gewijzigd)", code == 400, code)


def _v8(basis, host, zelfde, stap):
    code, _, body = _vraag(basis + "/api/beveiliging", koppen=zelfde)
    try:
        modus = (json.loads(body or b"{}").get("wan") or {}).get("modus")
    except (ValueError, AttributeError):
        modus = None
    stap("/api/beveiliging toont WEB_WAN (ext48)", code == 200 and modus in ("lezen", "app", "open"), modus or code)
    buiten = dict(zelfde, **{"CF-Connecting-IP": "203.0.113.48", "CF-Ray": "rooktest-ext48"})
    code, _, _ = _vraag(basis + "/api/state", koppen=buiten)
    if modus == "app":
        stap("van buitenaf zonder app: lezen → 403 (WEB_WAN=app)", code == 403, code)
    else:
        stap("van buitenaf: lezen → 200", code == 200, code)
    code, _, _ = _vraag(basis + "/api/inzicht/stappenplan/vink", "POST",
                        dict(buiten, Origin=basis, **{"X-Inzicht": "1", "X-Requested-With": "aiverslag", "Content-Type": "application/json"}),
                        b'{"id": "rooktest-bestaat-niet", "aan": true}')
    if modus == "open":
        stap("van buitenaf: schrijfactie zoals thuis (WEB_WAN=open) → 400", code == 400, code)
    else:
        stap("van buitenaf: schrijfactie met alle koppen maar zonder app → 403", code == 403, code)
    code, _, _ = _vraag(basis + "/api/app/tokens", koppen=buiten)
    stap("van buitenaf: lijst app-tokens → 403" + (" (WEB_WAN=open: 200)" if modus == "open" else ""), code == (200 if modus == "open" else 403), code)


def _v9(basis, host, zelfde, stap):
    code, _, body = _vraag(basis + "/api/inzicht/bewaking", koppen=zelfde)
    try:
        b = json.loads(body or b"{}")
    except ValueError:
        b = {}
    def lekken(body):
        tekst = (body or b"").decode("utf-8", "replace").lower()
        try:                                 # zoals --v7: de echte geheimen uit /etc/aiverslag.env, ook geen venster van 12 tekens ervan
            from .instellingen import geheime_waarden_echt
            return _n_geheim(tekst, geheime_waarden_echt())
        except Exception:
            return 0

    lek = lekken(body)
    stap("GET /api/inzicht/bewaking → 200 (monitors, tellingen; geen geheime waarde)",
         code == 200 and isinstance(b.get("monitors"), list) and isinstance(b.get("tellingen"), dict) and not lek,
         f"{lek} geheime waarde(n)" if lek else code)
    code, _, body = _vraag(basis + "/api/inzicht/bewaking/rapport?dagen=7", koppen=zelfde)
    lek = lekken(body)
    stap("GET /api/inzicht/bewaking/rapport → 200 (geen geheime waarde)", code == 200 and b'"monitors"' in (body or b"") and not lek,
         f"{lek} geheime waarde(n)" if lek else code)
    code, _, _ = _vraag(basis + "/api/inzicht/bewaking/monitor", "POST", dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "Content-Type": "application/json"}),
                        b'{"naam": "rooktest", "soort": "ping", "doel": "127.0.0.1"}')
    stap("monitor bewaren zonder X-Requested-With → 403", code == 403, code)
    code, _, _ = _vraag(basis + "/api/inzicht/bewaking/monitor", "POST",
                        dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "X-Requested-With": "aiverslag", "Content-Type": "application/json"}),
                        b'{"naam": "rooktest", "soort": "bestaat-niet", "doel": "127.0.0.1"}')
    stap("monitor met een onbekende soort → 400 (niets gewijzigd)", code == 400, code)


def _woord(w):
    """Een korte community van alleen letters ('netwerk', 'beheer') is niet te onderscheiden van gewone tekst: zo'n woord staat als los
    woord in de uitleg van /api/inzicht/instellingen of als bron in het meldbeleid. De rooktest draait een installatie terug op een lek, dus
    telt ze die niet; de exportscanner (met uitzonderingen) en het veilige voorbeeld (passief/veilig) blijven ze zoeken."""
    return w.isascii() and w.isalpha()


def _n_geheim(tekst, waarden, venster=True):
    """Hoeveel geheime waarden ({waarde: naam}) in tekst (kleine letters) staan: een waarde vanaf 6 tekens, of (venster) een stuk van 12
    tekens ervan; een community van een lijst apart, vanaf 4 tekens, een korte als los woord (ext59, zoals de exportscanner), behalve
    een korte van alleen letters (_woord)."""
    from .export.geheimen import vensters, komt_voor, is_community, KORT
    n = 0
    for w, naam in waarden.items():
        if is_community(naam) and len(w) < KORT:
            n += not _woord(w) and komt_voor(w, naam, tekst, hoofdletters=False)
        elif len(w) >= 6:
            lw = w.lower()
            n += lw in tekst or (venster and any(r in tekst for r in vensters([lw])))
    return n


def _lekken(body):
    """Hoeveel echte geheimen uit /etc/aiverslag.env (of een venster van 12 tekens ervan) in een antwoord staan, zoals --v7."""
    tekst = (body or b"").decode("utf-8", "replace").lower()
    try:
        from .instellingen import geheime_waarden_echt
        return _n_geheim(tekst, geheime_waarden_echt())
    except Exception:
        return 0


def _v10(basis, host, zelfde, stap):
    code, _, body = _vraag(basis + "/api/inzicht/prestaties", koppen=zelfde)
    try:
        p = json.loads(body or b"{}")
    except ValueError:
        p = {}
    lek = _lekken(body)
    stap("GET /api/inzicht/prestaties → 200 (toestellen, tellingen; geen geheime waarde)",
         code == 200 and isinstance(p.get("toestellen"), list) and isinstance(p.get("tellingen"), dict) and not lek,
         f"{lek} geheime waarde(n)" if lek else code)
    code, _, body = _vraag(basis + "/api/inzicht/prestaties/top?soort=cpu&uren=0", koppen=zelfde)
    try:
        top = json.loads(body or b"null")
    except ValueError:
        top = None
    rijen = top.get("rijen", top.get("top")) if isinstance(top, dict) else top
    stap("GET /api/inzicht/prestaties/top?soort=cpu&uren=0 → 200 (een lijst; leeg na de eerste ronde is goed)",
         code == 200 and isinstance(rijen, list) and not _lekken(body), code)
    code, _, body = _vraag(basis + "/api/inzicht/prestaties/toestel?id=auto:lokaal", koppen=zelfde)
    try:
        d = json.loads(body or b"{}")
    except ValueError:
        d = {}
    lek = _lekken(body)
    stap("GET /api/inzicht/prestaties/toestel?id=auto:lokaal → 200 (deze server; geen geheime waarde)",
         code == 200 and (d.get("toestel") or {}).get("id") == "auto:lokaal" and not lek, f"{lek} geheime waarde(n)" if lek else code)
    code, _, _ = _vraag(basis + "/api/inzicht/prestaties/toestel", "POST", dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "Content-Type": "application/json"}),
                        b'{"id": "auto:lokaal", "cpu_pct": 80}')
    stap("drempels bewaren zonder X-Requested-With → 403", code == 403, code)
    code, _, _ = _vraag(basis + "/api/inzicht/prestaties/toestel", "POST",
                        dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "X-Requested-With": "aiverslag", "Content-Type": "application/json"}),
                        b'{"id": "rooktest:bestaat-niet", "cpu_pct": 80}')
    stap("drempels van een onbekend toestel → 400 (niets gewijzigd)", code == 400, code)
    try:
        from .export.geheimen import GEHEIM_SLEUTEL, NIET_GEHEIM
        ok = all(GEHEIM_SLEUTEL.search(k) and k not in NIET_GEHEIM for k in ("V5_SNMP_COMMUNITY", "V5_SNMP_AUTHPASS", "V5_SNMP_PRIVPASS"))
        info = "" if ok else "V5_SNMP_COMMUNITY of een SNMPv3-wachtwoord valt buiten GEHEIM_SLEUTEL"
    except Exception as ex:
        ok, info = False, f"{type(ex).__name__}: {ex}"
    stap("geheimenscan van de export kent de SNMP-community en de SNMPv3-wachtwoorden", ok, info)


def _json(body, leeg=None):
    try:
        x = json.loads(body or b"null")
    except ValueError:
        return leeg
    return x if isinstance(x, dict) else leeg


def _v11(basis, host, zelfde, stap):
    code, _, body = _vraag(basis + "/api/inzicht/ontdekking", koppen=zelfde)
    o = _json(body, {})
    lek = _lekken(body)
    stap("GET /api/inzicht/ontdekking → 200 (stand, tellers, toestellen; geen geheime waarde)",
         code == 200 and isinstance(o.get("actief"), bool) and isinstance(o.get("stand"), dict) and isinstance(o.get("tellers"), dict)
         and isinstance(o.get("toestellen"), list) and not lek, f"{lek} geheime waarde(n)" if lek else code)
    code, _, body = _vraag(basis + "/api/inzicht/kaart", koppen=zelfde)
    k = _json(body, {})
    lek = _lekken(body)
    stap("GET /api/inzicht/kaart → 200 (knopen, lijnen, tellers; geen geheime waarde)",
         code == 200 and isinstance(k.get("knopen"), list) and isinstance(k.get("lijnen"), list) and isinstance(k.get("tellers"), dict)
         and not lek, f"{lek} geheime waarde(n)" if lek else code)
    code, _, body = _vraag(basis + "/api/inzicht/kaart?alleen=staat", koppen=zelfde)
    k = _json(body, {})
    stap("GET /api/inzicht/kaart?alleen=staat → 200 (alleen de staat per knoop)",
         code == 200 and isinstance(k.get("staat"), dict) and "knopen" not in k, code)
    code, _, body = _vraag(basis + "/api/inzicht/aiwachter", koppen=zelfde)
    a = _json(body, {})
    lek = _lekken(body)
    stap("GET /api/inzicht/aiwachter → 200 (aan, staat dicht of open, soorten; geen geheime waarde)",
         code == 200 and isinstance(a.get("aan"), bool) and a.get("staat") in ("dicht", "open") and isinstance(a.get("soorten"), dict)
         and not lek, (a.get("staat"), f"{lek} geheime waarde(n)") if lek else (code, a.get("staat")))
    zonder = dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "Content-Type": "application/json"})
    code, _, _ = _vraag(basis + "/api/inzicht/ontdekking/toestel", "POST", zonder, b'{"id": "rooktest", "notitie": "rooktest"}')
    stap("toestel bewaren (ontdekking) zonder X-Requested-With → 403", code == 403, code)
    code, _, _ = _vraag(basis + "/api/inzicht/aiwachter/proef", "POST", zonder, b"{}")
    stap("'Nu proeven' (AI-wachter) zonder X-Requested-With → 403 (er wordt niets geproefd)", code == 403, code)
    try:
        from .export import anoniem
        a = anoniem.Anonimiseerder(os.devnull)            # niets bewaard: alleen de vervanging in het geheugen
        uit, v6 = a.tekst("ap:02:00:5e:10:00:01"), a.tekst("fe80::aa:bb:cc:dd:ee:ff")
        ok = uit.startswith("ap:MAC_") and "02:00:5e" not in uit and "MAC_" not in v6
        info = "" if ok else f"{uit!r}, {v6!r}"
    except Exception as ex:
        ok, info = False, f"{type(ex).__name__}: {ex}"
    stap("de anonimisering van de export maskeert een AP-id met een MAC ('ap:' + MAC), niet de staart van een IPv6-adres", ok, info)


def _v12(basis, host, zelfde, stap):
    code, _, body = _vraag(basis + "/api/inzicht/configuratie", koppen=zelfde)
    o = _json(body, {})
    ids = [b.get("id") for b in o.get("bronnen") or [] if isinstance(b, dict)]
    lek = _lekken(body)
    stap("GET /api/inzicht/configuratie → 200 (bronnen met de firewall en Omada, regels, gebeurtenissen; geen geheime waarde)",
         code == 200 and isinstance(o.get("aan"), bool) and {"opnsense", "omada"} <= set(ids) and isinstance(o.get("regels"), dict)
         and isinstance(o.get("gebeurtenissen"), list) and not lek, f"{lek} geheime waarde(n)" if lek else (code, ids))
    code, _, body = _vraag(basis + "/api/inzicht/configuratie/regels", koppen=zelfde)
    r = _json(body, {})
    lek = _lekken(body)
    stap("GET /api/inzicht/configuratie/regels → 200 (de catalogus met de vaste regels, de stand, de beheercontext; geen geheime waarde)",
         code == 200 and len(r.get("catalogus") or []) >= 10 and isinstance(r.get("stand"), list) and isinstance(r.get("context"), dict)
         and not lek, f"{lek} geheime waarde(n)" if lek else code)
    code, _, body = _vraag(basis + "/api/inzicht/configuratie/versies?bron=opnsense", koppen=zelfde)
    v = _json(body, {})
    lek = _lekken(body)
    stap("GET /api/inzicht/configuratie/versies?bron=opnsense → 200 (de firewall is altijd een bron; nog geen versie is goed)",
         code == 200 and v.get("bron") == "opnsense" and isinstance(v.get("versies"), list) and not lek,
         f"{lek} geheime waarde(n)" if lek else (code, body[:200]))
    zonder = dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "Content-Type": "application/json"})
    code, _, _ = _vraag(basis + "/api/inzicht/configuratie/nu", "POST", zonder, b"{}")
    stap("'Nu ophalen' (configuratie) zonder X-Requested-With → 403 (er wordt niets opgehaald)", code == 403, code)
    try:
        from .configuratie import geheim as G             # zuiver: geen werk.db, een vast zout (ontwerp §15.1)
        red = G.Redactor(b"rooktest-zout")
        geheim, token = "Rooktest-Geheim-" + "0001", "RooktestTok" + "0001"
        w = red.waarde("opnsense", "system/user/password", "password", geheim)
        u = red.waarde("opnsense", "dyndnses/dyndns/updateurl", "updateurl", "https://dyn.example.org/nic/update?hostname=fw&token=" + token)
        n = red.waarde("opnsense", "system/hostname", "hostname", "fw-rooktest")
        ok = G.is_marker(w) and geheim not in w and token not in u and "«geheim·" in u and "dyn.example.org" in u and n == "fw-rooktest"
        info = "" if ok else "een geplant geheim bleef staan of een gewone waarde werd gemaskeerd"
        sleutel = "e3b0c44298fc1c149afbf4c8996fb924"
        diff = "\n".join(["@@ openvpn @@", "+  <tls>#", "+-----BEGIN OpenVPN Static key V1-----", "+" + sleutel, "+27ae41e4649b934ca495991b7852b855",
                          "+-----END OpenVPN Static key V1-----", "+</tls>", "+<description>vpn thuis</description>",
                          "-<password>" + geheim + "</password>"])
        m = G.maskeer_tekst(diff)
        ok2 = sleutel not in m and "27ae41e4" not in m and geheim not in m and "vpn thuis" in m and "***" in m
        ok, info = ok and ok2, info or ("" if ok2 else "maskeer_tekst liet een sleutel over meerdere regels of een wachtwoord staan")
    except Exception as ex:
        ok, info = False, type(ex).__name__
    stap("redactie (vast zout, zonder werk.db): wachtwoord en URL-token → merkteken; 📜 Wijzigingen maskeert een sleutel over meerdere regels",
         ok, info)


IPA = "/api/inzicht/ipanalyse"
CSV_BOM = b"\xef\xbb\xbf"
LAN_KOPPEN = {"X-Real-IP": "10.255.255.254", "User-Agent": "aiverslag-rooktest"}     # zoals nginx het zet: vanaf de server telt die kop


def _lijst(x, weergave, groep=None):
    """Een lijstantwoord van 🔎 IP-analyse: weergave, (groep,) kolommen, rijen en meer (een lege lijst is goed; totaal mag null zijn)."""
    return (isinstance(x, dict) and x.get("weergave") == weergave and isinstance(x.get("kolommen"), list) and x["kolommen"]
            and isinstance(x.get("rijen"), list) and isinstance(x.get("meer"), bool) and (groep is None or x.get("groep") == groep))


def _v13_lezen(basis, zelfde, stap):
    code, _, body = _vraag(basis + IPA, koppen=zelfde)
    m = _json(body, {})
    g, lek = m.get("groepen") or {}, _lekken(body)
    stap("GET /api/inzicht/ipanalyse → 200 (versie, groepen, de bronnen van aanmeldingen en verbindingen; geen geheime waarde)",
         code == 200 and bool(m.get("versie")) and isinstance(g.get("aanmeldingen"), list) and isinstance(g.get("verbindingen"), dict)
         and isinstance((m.get("aanmeldingen") or {}).get("bronnen"), list) and isinstance((m.get("verbindingen") or {}).get("bronnen"), list)
         and not lek, f"{lek} geheime waarde(n)" if lek else code)
    fout = []
    for pad, weergave, groep in (("/aanmeldingen", "aanmeldingen", None), ("/aanmeldingen?periode=7d&groep=van", "aanmeldingen", "van")):
        code, _, body = _vraag(basis + IPA + pad, koppen=zelfde)
        if code != 200 or not _lijst(_json(body), weergave, groep) or _lekken(body):
            fout.append((pad, code))
    stap("GET /api/inzicht/ipanalyse/aanmeldingen → 200, ook met periode=7d&groep=van (kolommen, rijen; leeg is goed; geen geheime waarde)",
         not fout, fout)
    fout = []
    for pad, groep in [("/verbindingen", None)] + [(f"/verbindingen?bron={b}&periode=7d&groep=van", "van")
                                                    for b in ("fw", "internet", "lan", "inkomend")]:
        code, _, body = _vraag(basis + IPA + pad, koppen=zelfde)
        if code != 200 or not _lijst(_json(body), "verbindingen", groep) or _lekken(body):
            fout.append((pad, code))
    stap("GET /api/inzicht/ipanalyse/verbindingen → 200 voor fw, internet, lan en inkomend, ook per bron-IP (leeg is goed; geen geheime "
         "waarde)", not fout, fout)
    code, _, body = _vraag(basis + IPA + "/aanmeldingen?sort=rooktest_bestaat_niet", koppen=zelfde)
    stap("GET /api/inzicht/ipanalyse/aanmeldingen?sort=<onbekende kolom> → 400 (sorteren alleen op een kolom van de groep)",
         code == 400 and bool(_json(body, {}).get("fout")), code)


def _csv(basis, koppen, pogingen=5):
    """De CSV van het laatste uur; een 429 (de vorige download geeft het slot nog vrij) wordt kort opnieuw geprobeerd."""
    for _ in range(pogingen):
        code, kop, body = _vraag(basis + IPA + "/aanmeldingen.csv?periode=1u", koppen=koppen, timeout=150)
        if code != 429:
            break
        time.sleep(1)
    return code, kop, body


def _v13(basis, host, zelfde, stap):
    _v13_lezen(basis, zelfde, stap)
    code, kop, body = _csv(basis, dict(zelfde, **LAN_KOPPEN))
    kopregel = body[len(CSV_BOM):].split(b"\r\n", 1)[0].decode("utf-8", "replace").split(";") if body.startswith(CSV_BOM) else []
    stap("CSV aanmeldingen (laatste uur, X-Real-IP 10.255.255.254 vanaf de server) → 200, text/csv, BOM en kopregel, als bijlage",
         code == 200 and kop.get("content-type", "").startswith("text/csv") and "Van" in kopregel
         and kop.get("content-disposition", "").startswith("attachment") and not _lekken(body),
         (code, kop.get("content-type"), kopregel[:4], body[:120] if code != 200 else ""))
    code, _, _ = _csv(basis, dict(zelfde, **{"User-Agent": LAN_KOPPEN["User-Agent"]}))
    stap("CSV aanmeldingen zonder X-Real-IP (vanaf de server zelf) → 200, of 403 met V5_EXPORT_ALLEEN_LAN=1", code in (200, 403), code)
    zonder = dict(zelfde, Origin=basis, **{"X-Inzicht": "1", "Content-Type": "application/json"})
    code, _, _ = _vraag(basis + "/api/inzicht/q/ipanalyse/aanmeldingen", "POST", zonder, b"{}")
    stap("POST-spiegel /api/inzicht/q/ipanalyse/aanmeldingen zonder X-Requested-With → 403", code == 403, code)


MB_API = "/api/inzicht/meldbeleid"
# ext59 (besluit 45): geen geheim, maar niet in klare tekst in /api/inzicht/instellingen (ontvangers, afzender, SMTP-gebruiker, trapafzenders)
MB_GEVOELIG = ("V5_SMTP_AAN", "V5_SMTP_VAN", "V5_SMTP_GEBRUIKER", "V5_TRAP_VAN")
# de geheimen van ext59, ook los van GEHEIM_SLEUTEL nagekeken (dubbel met _lekken, maar onafhankelijk van de naamherkenning)
MB_GEHEIM = ("V5_SMTP_WACHTWOORD", "V5_TRAP_COMMUNITY")
# GET-route → de sleutels die het antwoord minstens heeft (ontwerp §12.3)
MB_LEZEN = (("", ("versie", "actief", "meldwachter", "kanalen", "bronnen", "tellers", "tz", "notities")),
            ("/meldingen", ("rijen", "totaal", "meer")), ("/meldingen?staat=alle&n=5", ("rijen", "totaal", "meer")),
            ("/beleid", ("beleid",)), ("/schemas", ("schemas", "tz")), ("/passief", ("syslog", "trap")), ("/traps", ("rijen", "meer")))
# een geldig schema voor de voorvertoning (niets opgeslagen)
MB_SCHEMA = {"soort": "stilte", "wanneer": {"herhaling": "dag", "van": "23:00", "tot": "07:00"}, "bereik": {"alles": True}}
# (route, body, GET die niet mag veranderen, wat er van die GET vergeleken wordt, naam van de stap)
MB_WEIGER = (
    ("/beleid", {"naam": "rooktest", "actief": False, "def": {"als": {"bronnen": ["trap"]}, "stappen": []}}, "/beleid",
     lambda x: [(b.get("id"), b.get("actief"), json.dumps(b.get("def"), sort_keys=True)) for b in x.get("beleid") or []],
     "een beleid zonder stappen → 400 (niets gewijzigd)"),
    ("/regel", {"soort": "syslog", "def": {"naam": "rooktest", "patroon": "(a+)+$"}}, "/passief",
     lambda x: [(r.get("id"), r.get("modus"), json.dumps(r.get("def"), sort_keys=True)) for k in ("syslog", "trap")
                for r in (x.get(k) or {}).get("regels") or []],
     "een syslogregel met een ReDoS-patroon (a+)+$ → 400 met 'ReDoS' (niets gewijzigd)"),
    ("/schema", {"naam": "rooktest", "actief": False, "def": dict(MB_SCHEMA, wanneer={"herhaling": "dag", "van": "25:00", "tot": "07:00"})},
     "/schemas", lambda x: [(s.get("id"), s.get("actief"), json.dumps(s.get("def"), sort_keys=True)) for s in x.get("schemas") or []],
     "een schema met van 25:00 → 400 (niets gewijzigd)"),
    ("/bevestig", {"id": 2147483646}, "/meldingen?staat=alle&n=200",
     lambda x: [x.get("totaal")] + [(m.get("id"), m.get("staat"), m.get("bevestigd_ts")) for m in x.get("rijen") or []],
     "een onbestaande melding bevestigen → 400 (niets gewijzigd)"))


def _gevoelig(body, namen=MB_GEVOELIG):
    """Hoeveel waarden van deze instellingen (uit de omgeving of /etc/aiverslag.env; elk adres, net of community apart, ≥ 6 tekens) in een
    antwoord staan."""
    tekst = (body or b"").decode("utf-8", "replace").lower()
    waarden = set()
    try:
        from .instellingen import lees_bestand
        bestand = lees_bestand().get("sleutels") or {}
    except Exception:
        bestand = {}
    for n in namen:
        for bron in (os.environ.get(n), bestand.get(n)):
            for w in str(bron or "").replace(";", ",").split(","):
                w = w.strip()
                if len(w) < 6 or (n.endswith("COMMUNITY") and len(w) < 8 and _woord(w)):   # een kort woord: zie _woord (en _lekken)
                    continue
                waarden.add(w.lower())
    return sum(1 for w in waarden if w in tekst)


def _v14_lezen(basis, zelfde, stap):
    for pad, sleutels in MB_LEZEN:
        code, _, body = _vraag(basis + MB_API + pad, koppen=zelfde)
        x = _json(body, {})
        # alleen geheimen (ontwerp §13.2): MB_GEVOELIG hoort bij /api/inzicht/instellingen (besluit 45). Op deze routes staan afzender-IP's
        # (V5_TRAP_VAN) en adressen bedoeld in /traps, /meldingen en de syslogvoorbeelden; een gewone trap mag de installer niet terugdraaien
        lek = _lekken(body) + _gevoelig(body, MB_GEHEIM)
        mist = [k for k in sleutels if k not in x]
        stap(f"GET {MB_API}{pad} → 200 ({', '.join(sleutels)}; geen geheime waarde)", code == 200 and not mist and not lek,
             f"{lek} geheime waarde(n)" if lek else (code, mist))
        if pad == "":
            staat = (x.get("meldwachter") or {}).get("staat")
            # tijdens een installatie (AIV_TIJDENS_INSTALLATIE=1, gezet door de installer) staat de meldwachter stil tot na de rooktest:
            # kon de installer pas_bron('meldwachter') niet op 'uit' zetten (werk.db lang bezet), dan is 'oud' daar verwacht en mag de
            # installatie er niet op terugdraaien. Daarbuiten is 'oud' een meldwachter die stilviel.
            goed = ("actief", "uit", "oud") if os.environ.get("AIV_TIJDENS_INSTALLATIE") == "1" else ("actief", "uit")
            stap("meldwachter: 'actief' of 'uit' (niet 'oud': de installer start hem pas na de rooktest)", code == 200 and staat in goed,
                 staat if code == 200 else code)
    code, _, body = _vraag(basis + "/api/inzicht/instellingen", koppen=zelfde)
    gev = _gevoelig(body)
    stap("GET /api/inzicht/instellingen: geen ontvanger, afzender, SMTP-gebruiker of trapafzender in klare tekst (V5_SMTP_AAN …)",
         code == 200 and not gev, f"{gev} gevoelige waarde(n)" if gev else code)


def _v14(basis, host, zelfde, stap):
    _v14_lezen(basis, zelfde, stap)
    json_kop = {"X-Inzicht": "1", "Content-Type": "application/json"}
    zonder = dict(zelfde, Origin=basis, **json_kop)
    met = dict(zonder, **{"X-Requested-With": "aiverslag"})
    code, _, _ = _vraag(basis + MB_API + "/bevestig", "POST", zonder, b'{"id": 2147483646}')
    stap("bevestigen (meldbeleid) zonder X-Requested-With → 403", code == 403, code)
    for pad, body, lees, deel, naam in MB_WEIGER:
        c1, _, voor = _vraag(basis + MB_API + lees, koppen=zelfde)
        code, _, antw = _vraag(basis + MB_API + pad, "POST", met, json.dumps(body).encode())
        c2, _, na = _vraag(basis + MB_API + lees, koppen=zelfde)
        try:
            zelfde_stand = c1 == c2 == 200 and deel(_json(voor, {})) == deel(_json(na, {}))
        except Exception:
            zelfde_stand = False
        fout = str(_json(antw, {}).get("fout") or _json(antw, {}).get("detail") or "")
        ok = code == 400 and zelfde_stand and ("ReDoS" in fout if "ReDoS" in naam else True)
        stap(naam, ok, (code, fout[:120], "GET vóór/na gelijk" if zelfde_stand else f"GET vóór/na verschilt ({c1}, {c2})"))
    code, _, antw = _vraag(basis + MB_API + "/schema/proef", "POST", met, json.dumps({"def": MB_SCHEMA}).encode())
    v = _json(antw, {}).get("vensters")
    stap("voorvertoning van een schema (23:00–07:00 elke dag) → 200 met 5 vensters (niets opgeslagen)",
         code == 200 and isinstance(v, list) and len(v) == 5 and all(isinstance(w, dict) and w.get("tot", 0) > w.get("van", 0) for w in v),
         (code, (antw or b"")[:150]))
    code, _, body = _vraag(basis + "/api/beveiliging", koppen=zelfde)
    modus = ((_json(body, {}).get("wan") or {}).get("modus")) if code == 200 else None
    buiten = dict(zelfde, **{"CF-Connecting-IP": "203.0.113.59", "CF-Ray": "rooktest-ext59"})
    verwacht = 200 if modus == "open" else 403
    c1, _, _ = _vraag(basis + MB_API, koppen=buiten)
    c2, _, _ = _vraag(basis + "/api/push/info", koppen=buiten)
    stap(f"van buitenaf zonder app: {MB_API} en /api/push/info → {verwacht} (WEB_WAN={modus or '?'}; syslogregels, trapinhoud, ontvangers)",
         c1 == verwacht and c2 == verwacht, (c1, c2))


def main(argv=None):
    a = list(sys.argv[1:] if argv is None else argv)
    host = None
    v2 = "--v2" in a
    v5 = "--v5" in a
    v6 = "--v6" in a
    v7 = "--v7" in a
    v8 = "--v8" in a
    v9 = "--v9" in a
    v10 = "--v10" in a
    v11 = "--v11" in a
    v12 = "--v12" in a
    v13 = "--v13" in a
    v14 = "--v14" in a
    a = [x for x in a if x not in ("--v2", "--v5", "--v6", "--v7", "--v8", "--v9", "--v10", "--v11", "--v12", "--v13", "--v14")]
    if "--host" in a:
        i = a.index("--host")
        host = a[i + 1] if i + 1 < len(a) else None
        del a[i:i + 2]
    res = rooktest(a[0] if a else "http://127.0.0.1:8088", host, v2=v2, v5=v5, v6=v6, v7=v7, v8=v8, v9=v9, v10=v10, v11=v11, v12=v12,
                   v13=v13, v14=v14)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
