# kern/netwerk/omada.py — TP-Link Omada (Software Controller, bv. in Docker) via de Open API, Client-modus (client-id + secret,
# bij voorkeur een rol met alleen leesrechten). Leest: sites, AP's (status, uptime, CPU/geheugen, clients, firmware, radio's),
# clients (SSID, VLAN, AP, signaal, kanaal, verkeer, sinds), alarmen en gebeurtenissen, naburige/rogue AP's en SSID's.
# Schrijven (client blokkeren/deblokkeren) alleen via blokkeer(), en die wordt alleen aangeroepen met V5_OMADA_SCHRIJF=1 na jouw
# bevestiging (zie __init__); nooit door de AI.
# TLS: de controller heeft meestal een zelfondertekend certificaat. We controleren de vingerafdruk (SHA-256 van het certificaat)
# VÓÓR er een geheim verstuurd wordt: vast via V5_OMADA_PIN, of bij het eerste contact onthouden (TOFU) en daarna afgedwongen;
# of een echte CA-controle met V5_OMADA_CA=/pad/ca.pem. Geen proxy uit de omgeving (rechtstreekse verbinding op het LAN).
# Eindpunten (Open API v1/v2): POST /openapi/authorize/token?grant_type=client_credentials {omadacId, client_id, client_secret},
# kop "Authorization: AccessToken=<token>", GET /api/info (omadacId), /openapi/v1/{cid}/sites, POST /openapi/v2/{cid}/sites/{s}/clients,
# /openapi/v1/{cid}/sites/{s}/devices, …/logs/alerts, …/logs/events. Wat per controllerversie verschilt (radio's, rogue AP's,
# blokkeren) probeert een paar paden en onthoudt welke werkt; ontbreekt het, dan staat de functie op 'niet beschikbaar'.
import ssl
import json
import time
import hashlib
import http.client
import urllib.parse

UA = "AI-verslag/45"
MAX_BYTES = 8 * 1024 * 1024
TOKEN_VERLOPEN = {-44112, -44113, -44111, -44106}
GEEN_RECHT = {-1005, -1007, -44102, -44116, -1600}
RADIO = {0: "2,4 GHz", 1: "5 GHz", 2: "5 GHz (2)", 3: "6 GHz"}
NEE_GELDIG_S = 24 * 3600
# ext56 (Configuratiebeheer): de instellingen van de site, alleen GET. Per deel: (functie in werkt, kandidaat-paden na {sp}) —
# alles [te verifiëren] op de echte controller. De SSID-DETAILS worden nooit gelezen (daar staat de PSK in klare tekst).
CONFIG_DELEN = (("netwerken", "conf_netwerken", ("/lan-networks", "/setting/lan/networks")),
                ("profielen", "conf_profielen", ("/lan-profiles", "/setting/lan/profiles")),
                ("acl_eap", "conf_acl_eap", ("/acls/eap",)),
                ("acl_gateway", "conf_acl_gateway", ("/acls/gateway",)),
                ("acl_switch", "conf_acl_switch", ("/acls/switch",)))
CONFIG_MARGE_S = 20                   # een deel alleen als er nog minstens zoveel van V5_OMADA_MAX_S over is


class OmadaFout(Exception):
    soort = "fout"


class AuthFout(OmadaFout):
    soort = "login"


class PinFout(OmadaFout):
    soort = "certificaat"

    def __init__(self, msg, vingerafdruk=None):
        super().__init__(msg)
        self.vingerafdruk = vingerafdruk


class NetFout(OmadaFout):
    soort = "netwerk"


class ApiFout(OmadaFout):
    soort = "api"

    def __init__(self, msg, code=None, http=None):
        super().__init__(msg)
        self.code, self.http = code, http


def vingerafdruk(der):
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def norm_fp(s):
    """SHA-256-vingerafdruk → 'AB:CD:…' (64 hextekens). Aanvaardt ook de uitvoer van openssl ('sha256 Fingerprint=AB:CD…') en de
    vorm 'SHA256:<base64>'. Al het andere → None."""
    s = str(s or "").strip()
    if "=" in s and not s.upper().startswith("SHA256:"):
        s = s.split("=", 1)[1]
    if s.upper().startswith("SHA256:"):
        import base64
        import binascii
        try:
            ruw = base64.b64decode(s[7:] + "=" * (-len(s[7:]) % 4), validate=True)
        except (binascii.Error, ValueError):
            return None
        s = ruw.hex() if len(ruw) == 32 else ""
    kaal = s.replace(":", "").replace(" ", "")
    if len(kaal) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in kaal):
        return None
    h = kaal.upper()
    return ":".join(h[i:i + 2] for i in range(0, 64, 2))


def norm_mac(m):
    s = "".join(ch for ch in str(m or "").lower() if ch in "0123456789abcdef")
    return ":".join(s[i:i + 2] for i in range(0, 12, 2)) if len(s) == 12 else None


def omada_mac(m):
    n = norm_mac(m)
    return n.upper().replace(":", "-") if n else None


class _PinVerbinding(http.client.HTTPSConnection):
    """HTTPS-verbinding die de vingerafdruk bij ELKE (her)verbinding controleert. http.client verbindt zelf opnieuw (auto_open)
    na een antwoord met 'Connection: close': zonder deze controle ging het volgende verzoek — met het secret of de AccessToken —
    naar een verbinding met een ander certificaat."""

    def __init__(self, *a, controle=None, **k):
        super().__init__(*a, **k)
        self._controle = controle

    def connect(self):
        super().connect()
        if self._controle is not None:
            try:
                self._controle(vingerafdruk(self.sock.getpeercert(binary_form=True)))
            except BaseException:
                self.close()
                raise


class Omada:
    def __init__(self, url, client_id, secret, omadac_id=None, site=None, pin=None, ca=None, tofu=True, timeout=10.0, max_s=120.0):
        u = urllib.parse.urlsplit(str(url or "").strip())
        if u.scheme != "https" or not u.hostname:
            raise OmadaFout("V5_OMADA_URL moet https://<host>:<poort> zijn (de Open API werkt alleen over https)")
        self.host, self.poort = u.hostname, u.port or 443
        self.client_id, self._secret = client_id or "", secret or ""
        self.cid, self.site_wens = omadac_id or None, site or None
        self.pin, self.ca, self.tofu, self.timeout = norm_fp(pin), ca or None, bool(tofu), float(timeout)
        self.conn, self.fp, self.token, self.token_tot = None, None, None, 0
        self.oproepen, self.site, self.site_naam, self.versie = 0, None, None, None
        self.site_ruw = None                                # ext56: het item van de gekozen site uit de sitelijst
        self.ssid_ruw = None                                # ext56: WLAN's met hun ruwe SSID-lijstobjecten, alleen in het geheugen van deze beurt
        self.ssid_mislukt = []                              # ext56: namen van de WLAN's waarvan ssids() de SSID-lijst niet kon lezen
        self.werkt = {}                                     # functie → pad dat werkte (of False: niet beschikbaar)
        self.werkt_nee = {}                                 # functie → tijdstip van 'niet beschikbaar' (na 24 u opnieuw proberen)
        self.tot = time.monotonic() + max(float(max_s), self.timeout)    # één totale tijdslimiet per beurt

    # ------------------------------------------------------------ verbinding
    def _context(self):
        if self.ca:
            try:
                ctx = ssl.create_default_context(cafile=self.ca)
            except (OSError, ssl.SSLError, ValueError) as ex:     # ext47: niet langer "controller niet bereikbaar (FileNotFoundError)"
                raise NetFout(f"V5_OMADA_CA moet het pad van een PEM-bestand zijn; {self.ca!r} is niet te lezen ({type(ex).__name__})"[:200])
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE                 # vertrouwen komt van de vingerafdruk hieronder, niet van een CA
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _controle(self, fp):
        """Bij elke TLS-verbinding, vóór er iets verstuurd wordt. Zonder pin en met TOFU geldt de vingerafdruk van de eerste
        verbinding voor de rest van deze beurt (een herverbinding naar een ander certificaat → PinFout)."""
        if self.ca and not self.pin:                        # de CA-controle (keten + naam) deed de TLS-laag al
            self.fp = self.fp or fp
            return
        verwacht = self.pin or self.fp                      # ext47: een vaste pin geldt ook naast een CA
        if verwacht and fp != verwacht:
            raise PinFout("het certificaat van de controller is VERANDERD (vingerafdruk klopt niet met de gepinde): niets verstuurd. "
                          "Was dat jij (nieuw certificaat), bevestig dan de nieuwe vingerafdruk in Netwerk › Omada.", fp)
        if not verwacht and not self.tofu:
            raise PinFout("nog geen vingerafdruk bevestigd voor de controller: bevestig ze in Netwerk › Omada.", fp)
        self.fp = fp

    def verbind(self):
        """TLS-verbinding + vingerafdruk. Geeft de vingerafdruk. Werpt PinFout als ze niet klopt (dan is er niets verstuurd)."""
        self.sluit()
        try:
            c = _PinVerbinding(self.host, self.poort, context=self._context(), timeout=self.timeout, controle=self._controle)
            c.connect()
        except OmadaFout:
            raise
        except ssl.SSLError as ex:
            raise NetFout(f"TLS-fout met de controller: {ex.reason or ex}"[:200])
        except OSError as ex:
            raise NetFout(f"controller {self.host}:{self.poort} niet bereikbaar ({type(ex).__name__})")
        self.conn = c
        return self.fp

    def sluit(self):
        if self.conn is not None:
            try:
                self.conn.close()
            except Exception:
                pass
        self.conn = None

    def _vraag(self, methode, pad, body=None, auth=True, params=None, opnieuw=True):
        if self.conn is None:
            self.verbind()
        if params:
            pad += ("&" if "?" in pad else "?") + urllib.parse.urlencode(params)
        kop = {"Accept": "application/json", "User-Agent": UA}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            kop["Content-Type"] = "application/json"
        if auth:
            if not self.token:
                raise AuthFout("niet aangemeld")
            kop["Authorization"] = f"AccessToken={self.token}"
        if time.monotonic() > self.tot:
            raise NetFout("de controller antwoordt te traag (totale tijd van de beurt overschreden)")
        self.oproepen += 1
        try:
            self.conn.request(methode, pad, body=data, headers=kop)
            r = self.conn.getresponse()
            delen, n = [], 0
            while True:                                     # in stukken, met de totale tijdslimiet (timeout geldt per socketoperatie)
                if time.monotonic() > self.tot:
                    self.sluit()
                    raise NetFout("de controller antwoordt te traag (totale tijd van de beurt overschreden)")
                b = r.read1(65536)
                if not b:
                    break
                delen.append(b)
                n += len(b)
                if n > MAX_BYTES:
                    self.sluit()
                    raise ApiFout("antwoord te groot", http=r.status)
            ruw = b"".join(delen)
        except OmadaFout:
            raise
        except (http.client.HTTPException, OSError) as ex:
            self.sluit()
            if opnieuw:                                     # keep-alive gesloten door de controller: één keer opnieuw verbinden
                return self._vraag(methode, pad, body, auth, None, False)
            raise NetFout(f"verbinding met de controller verbroken ({type(ex).__name__})")
        if r.status >= 400:
            raise ApiFout(f"HTTP {r.status} op {pad.split('?')[0]}", http=r.status)
        try:
            j = json.loads(ruw.decode("utf-8", "replace") or "{}")
        except ValueError:
            raise ApiFout(f"geen JSON op {pad.split('?')[0]}", http=r.status)
        if isinstance(j, dict) and j.get("errorCode") not in (0, None):
            code = j.get("errorCode")
            raise ApiFout(f"{str(j.get('msg') or 'fout')[:150]} (code {code})", code=code, http=r.status)
        return j

    # ------------------------------------------------------------ aanmelden
    def info(self):
        j = self._vraag("GET", "/api/info", auth=False)
        res = (j or {}).get("result") or {}
        self.versie = res.get("controllerVer")
        if not self.cid and res.get("omadacId"):
            self.cid = res["omadacId"]
        return {"omadac_id": res.get("omadacId"), "versie": res.get("controllerVer"), "api": res.get("apiVer"), "soort": res.get("type")}

    def aanmelden(self):
        if not self.cid:
            self.info()
        if not self.cid:
            raise OmadaFout("geen omadacId (zet V5_OMADA_ID, te vinden in Open API › de app)")
        if not (self.client_id and self._secret):
            raise AuthFout("client-id of secret ontbreekt (V5_OMADA_CLIENT_ID / V5_OMADA_CLIENT_SECRET)")
        try:
            j = self._vraag("POST", "/openapi/authorize/token?grant_type=client_credentials",
                            {"omadacId": self.cid, "client_id": self.client_id, "client_secret": self._secret}, auth=False)
        except ApiFout as ex:
            raise AuthFout(f"aanmelden geweigerd: {ex}")
        res = (j or {}).get("result") or {}
        if not res.get("accessToken"):
            raise AuthFout("aanmelden mislukt: geen accessToken")
        self.token = res["accessToken"]
        self.token_tot = time.time() + int(res.get("expiresIn") or 3600)
        return True

    def get(self, pad, params=None, methode="GET", body=None):
        if not self.token or time.time() > self.token_tot - 60:
            self.aanmelden()
        try:
            return self._vraag(methode, pad, body, True, params)
        except ApiFout as ex:
            if ex.code in TOKEN_VERLOPEN:
                self.aanmelden()
                return self._vraag(methode, pad, body, True, params)
            raise

    def lijst(self, pad, params=None, methode="GET", body=None, max_rijen=2000, per=100):
        return self._lijst(pad, params, methode, body, max_rijen, per)[0]

    def _lijst(self, pad, params=None, methode="GET", body=None, max_rijen=2000, per=100):
        """(rijen, echt_een_lijst). ext56: een antwoord zonder lijst (een object, null) gaf altijd al [] — maar is geen bewijs dat dit
        eindpunt een lijst levert, dus _probeer onthoudt het dan niet als 'werkt'."""
        uit, pagina, is_lijst = [], 1, False
        while len(uit) < max_rijen:
            if methode == "GET":
                j = self.get(pad, dict(params or {}, page=pagina, pageSize=per))
            else:
                j = self.get(pad, None, methode, dict(body or {}, page=pagina, pageSize=per))
            res = (j or {}).get("result") or {}
            data = res.get("data") if isinstance(res, dict) else res
            if not isinstance(data, list):
                break
            is_lijst = True
            uit += data
            tot = _int(res.get("totalRows")) if isinstance(res, dict) else None
            if not data or len(data) < per or (tot is not None and len(uit) >= tot):
                break
            pagina += 1
        return uit[:max_rijen], is_lijst

    def _nee(self, functie):
        """'Niet beschikbaar' onthouden — met een tijdstip: na 24 u wordt het opnieuw geprobeerd (nieuwe firmware, andere rol)."""
        self.werkt[functie] = False
        self.werkt_nee[functie] = int(time.time())

    def _nog_nee(self, functie):
        return self.werkt.get(functie) is False and time.time() - (self.werkt_nee.get(functie) or 0) < NEE_GELDIG_S

    def _kandidaten(self, functie, paden):
        # ext56: alleen een onthouden pad dat nog een kandidaat IS (een pad van een andere site of van WLAN 1 nooit opnieuw)
        voorkeur = self.werkt.get(functie) or None
        voorkeur = voorkeur if voorkeur in paden else None
        return ([voorkeur] if voorkeur else []) + [p for p in paden if p != voorkeur]

    def _probeer(self, functie, paden, **k):
        """Probeert paden na elkaar (verschillen per controllerversie); onthoudt het eerste dat werkt. Alleen als ELK pad 'bestaat
        niet' (HTTP 404/405) of 'geen recht' gaf, is de functie 'niet beschikbaar' (en bij 'geen recht' volgt die fout); een
        tijdelijke fout (5xx, herstart) niet → None. ext56: 'geen recht' op één pad → het volgende pad (vroeger meteen opgegeven), en
        alleen een antwoord met een echte lijst telt als 'werkt'."""
        if self._nog_nee(functie):
            return None
        afwezig, recht = True, None
        for p in self._kandidaten(functie, paden):
            try:
                r, is_lijst = self._lijst(p, **k)
            except ApiFout as ex:
                if ex.code in GEEN_RECHT:
                    recht = ex
                elif ex.http not in (404, 405):
                    afwezig = False
                continue
            if not is_lijst:
                afwezig = False
                continue
            self.werkt[functie] = p
            self.werkt_nee.pop(functie, None)
            return r
        if afwezig:
            self._nee(functie)
            if recht is not None:
                raise recht
        return None

    def _probeer_een(self, functie, paden, params=None):
        """ext56: zoals _probeer, voor een eindpunt dat één object geeft (bv. de site zelf) — via get(), want lijst() zou er [] van
        maken. Succes alleen als 'result' een object is."""
        if self._nog_nee(functie):
            return None
        afwezig, recht = True, None
        for p in self._kandidaten(functie, paden):
            try:
                j = self.get(p, params)
            except ApiFout as ex:
                if ex.code in GEEN_RECHT:
                    recht = ex
                elif ex.http not in (404, 405):
                    afwezig = False
                continue
            res = j.get("result") if isinstance(j, dict) else None
            if not isinstance(res, dict):
                afwezig = False
                continue
            self.werkt[functie] = p
            self.werkt_nee.pop(functie, None)
            return res
        if afwezig:
            self._nee(functie)
            if recht is not None:
                raise recht
        return None

    # ------------------------------------------------------------ lezen
    def kies_site(self):
        if self.site:
            return self.site
        sites = self.lijst(f"/openapi/v1/{self.cid}/sites")
        if not sites:
            raise OmadaFout("de controller heeft geen sites (of de Open API-app ziet er geen)")
        w = (self.site_wens or "").strip().lower()
        s = next((x for x in sites if w and (str(x.get("siteId")).lower() == w or str(x.get("name") or "").lower() == w)), None) or sites[0]
        self.site, self.site_naam = s.get("siteId"), s.get("name")
        self.site_ruw = s if isinstance(s, dict) else None
        return self.site

    def _sp(self):
        return f"/openapi/v1/{self.cid}/sites/{self.kies_site()}"

    def apparaten(self):
        return self.lijst(self._sp() + "/devices", per=200)

    def clients(self):
        try:
            r = self.lijst(f"/openapi/v2/{self.cid}/sites/{self.kies_site()}/clients", methode="POST",
                           body={"filters": {"active": True}, "sorts": {}}, per=500)
            self.werkt["clients"] = "v2"
            return r
        except ApiFout as ex:
            if ex.code in GEEN_RECHT:
                raise
        self.werkt["clients"] = "v1"
        return self.lijst(self._sp() + "/clients", per=500)

    def ap_detail(self, mac):
        m = omada_mac(mac)
        if self._nog_nee("ap_detail") or not m:
            return None
        bekend = self.werkt.get("ap_detail") or None
        staarten = [bekend] if bekend else ["/", "/radios", "/radio"]
        afwezig = True
        for st in staarten:
            try:
                j = self.get(f"{self._sp()}/aps/{m}" + ("" if st == "/" else st))
                self.werkt["ap_detail"] = st
                self.werkt_nee.pop("ap_detail", None)
                res = (j or {}).get("result")
                return res if isinstance(res, dict) else {}
            except ApiFout as ex:
                if ex.code in GEEN_RECHT:
                    break
                if ex.http not in (404, 405):
                    afwezig = False
        if not bekend and afwezig:
            self._nee("ap_detail")
        return None

    def logboek(self, soort, sinds_s):
        """soort = alerts of events; sinds_s = epoch-seconden."""
        nu_ms = int(time.time() * 1000)
        return self._probeer(soort, [f"{self._sp()}/logs/{soort}"], params={"filters.timeStart": int(sinds_s * 1000), "filters.timeEnd": nu_ms},
                             max_rijen=300)

    def rogues(self):
        sp = self._sp()
        return self._probeer("rogues", [f"{sp}/insight/rogue-aps", f"{sp}/rogue-aps", f"{sp}/insight/rogueaps", f"{sp}/wireless/rogue-aps"], max_rijen=500)

    def _wlans_ruw(self):
        """{"wlans": [{id, naam, ssids: [ruwe SSID-lijstobjecten]}], "fout": ApiFout | None, "mislukt": [naam]}, of None als de
        WLAN-lijst er niet is. Eén keer per beurt (self.ssid_ruw), zodat config() de SSID's niet opnieuw leest. Elke WLAN met een eigen,
        rechtstreekse oproep in een eigen try (ext56: vroeger onthield _probeer('ssids') het pad MET de id van WLAN 1, en kreeg elke
        volgende WLAN de SSID's van WLAN 1). Een WLAN die intussen weg is (404) wordt overgeslagen; bij een andere fout staat de fout in
        'fout' en de naam van die WLAN in 'mislukt'. Alleen de LIJST per WLAN, nooit het detail van een SSID (daar staat de PSK in)."""
        if self.ssid_ruw is not None:
            return self.ssid_ruw
        sp = self._sp()
        wlans = self._probeer("wlans", [f"{sp}/wireless-network/wlans"])
        if wlans is None:
            return None
        uit, fout, mislukt = [], None, []
        for w in wlans[:20]:
            wid = w.get("wlanId") or w.get("id") if isinstance(w, dict) else None
            if not wid:
                continue
            try:
                ss = self.lijst(f"{sp}/wireless-network/wlans/{urllib.parse.quote(str(wid), safe='')}/ssids")
            except ApiFout as ex:
                if ex.http in (404, 405) and ex.code not in GEEN_RECHT:
                    continue
                fout = ex
                mislukt.append(w.get("name"))
                continue
            uit.append({"id": wid, "naam": w.get("name"), "ssids": [s for s in ss if isinstance(s, dict)]})
        self.ssid_ruw = {"wlans": uit, "fout": fout, "mislukt": mislukt}
        return self.ssid_ruw

    def ssids(self):
        """Per SSID {naam, vlan, gast, band, wlan}, van elke WLAN die gelezen kon worden. De namen van de WLAN's die mislukten (geen 404)
        staan daarna in self.ssid_mislukt: poll_omada houdt voor die WLAN's de vorige regels. Mislukte ELKE WLAN, dan de fout (de vorige
        lijst blijft dan helemaal staan). ext56: zo ook als de WLAN-LIJST zelf niet gelezen kon worden (5xx, een antwoord zonder lijst);
        alleen een WLAN-lijst die er niet is (onthouden als niet beschikbaar, zoals in config()) geeft []. ssid_mislukt noemt geen lege
        naam en geen naam van een WLAN die wel gelezen werd: poll_omada neemt de vorige regels op naam over, en zou anders ook de verse
        regels van die naam overnemen (de lijst groeide dan elk uur)."""
        self.ssid_mislukt = []
        r = self._wlans_ruw()
        if r is None:
            if self._nog_nee("wlans"):
                return []
            raise OmadaFout("WLAN-lijst niet gelezen")
        if r["fout"] is not None and not r["wlans"]:
            raise r["fout"]
        gelezen = {w["naam"] for w in r["wlans"]}
        self.ssid_mislukt = [n for n in (r.get("mislukt") or []) if n and n not in gelezen]
        uit = []
        for w in r["wlans"]:
            for s in w["ssids"]:
                uit.append({"naam": s.get("name") or s.get("ssid"), "vlan": _vlan(s), "gast": bool(s.get("guestNetEnable") or s.get("guest")),
                            "band": s.get("band"), "wlan": w["naam"]})
        return uit

    def config(self, marge_s=CONFIG_MARGE_S):
        """ext56 (Configuratiebeheer): de instellingen van de site voor kern.configuratie, met het token van deze beurt, alleen GET.
        Elk deel apart: een deel dat faalt, laat de andere en de leesbeurt ongemoeid. Geeft
          {site: dict|None, netwerken, profielen, acl_eap, acl_gateway, acl_switch: list|None,
           wlans: [{id, naam, ssids: [ruwe SSID-lijstobjecten]}]|None, fouten: [deel], afwezig: [deel], overgeslagen: [deel]}
        fouten = mislukt (tijdelijk, of de controller antwoordde anders dan verwacht; de vorige stand van dat deel geldt nog),
        afwezig = bestaat niet op deze controller of de app-rol mag het niet lezen (onthouden, na 24 u opnieuw geprobeerd),
        overgeslagen = minder dan marge_s seconden van de beurt over. De ruwe SSID-objecten kunnen een sleutel bevatten: kern.configuratie
        maskeert ze vóór er iets bewaard wordt; hier wordt niets gelogd of bewaard."""
        sp = self._sp()
        data = {"site": None, "netwerken": None, "profielen": None, "acl_eap": None, "acl_gateway": None, "acl_switch": None, "wlans": None,
                "fouten": [], "afwezig": [], "overgeslagen": []}

        def deel(naam, functie, fn):
            if self.tot - time.monotonic() < marge_s:
                data["overgeslagen"].append(naam)
                return
            try:
                r = fn()
            except Exception:                             # OmadaFout (en voor de zekerheid al de rest): dit deel, niet de beurt
                r = None
            if r is None:
                data["afwezig" if self._nog_nee(functie) else "fouten"].append(naam)
            else:
                data[naam] = r

        def site():
            try:
                d = self._probeer_een("conf_site", [sp])
            except ApiFout:
                if not self._nog_nee("conf_site"):
                    raise
                d = None
            if d is None and self._nog_nee("conf_site"):            # geen detail op deze controller: het item uit de sitelijst
                return dict(self.site_ruw) if isinstance(self.site_ruw, dict) else None
            return d

        def wlans():
            r = self._wlans_ruw()
            if r is None:
                return None
            if r["fout"] is not None:
                raise r["fout"]
            return [{"id": w["id"], "naam": w["naam"], "ssids": list(w["ssids"])} for w in r["wlans"]]

        deel("site", "conf_site", site)
        for naam, functie, staarten in CONFIG_DELEN:
            deel(naam, functie, lambda f=functie, s=staarten: self._probeer(f, [sp + x for x in s]))
        deel("wlans", "wlans", wlans)
        return data

    def blokkeer(self, mac, blokkeren=True):
        m = omada_mac(mac)
        if not m:
            raise OmadaFout("ongeldig MAC-adres")
        actie = "block" if blokkeren else "unblock"
        laatste = None
        for methode, p in (("POST", f"{self._sp()}/clients/{m}/{actie}"), ("PATCH", f"{self._sp()}/clients/{m}/{actie}")):
            try:
                self.get(p, None, methode, {})
                return True
            except ApiFout as ex:
                laatste = ex
                if ex.code in GEEN_RECHT:
                    raise OmadaFout("de Open API-app heeft geen schrijfrecht (alleen-lezen rol): maak een aparte app met beheerrechten "
                                    "als je vanuit het verslag wilt blokkeren")
        raise OmadaFout(f"blokkeren niet gelukt: {laatste}")


# ---------------------------------------------------------------- normaliseren (tolerant voor verschillen tussen versies)
def _int(x):
    try:
        return int(float(x))
    except (TypeError, ValueError):
        return None


def _vlan(d):
    for k in ("vid", "vlanId", "vlan", "vlanID"):
        v = _int(d.get(k))
        if v is not None and 0 < v < 4095:
            return v
    vs = d.get("vlanSetting") or {}
    if isinstance(vs, dict):
        for k in ("customConfig", "current"):
            x = vs.get(k)
            if isinstance(x, dict) and _int(x.get("vlanId")):
                return _int(x.get("vlanId"))
    return None


def _t(x, n):
    """Tekstveld uit de API (kan ook een getal, lijst of null zijn): begrensde tekst of None."""
    if x is None or isinstance(x, (dict, list)) or x == "":
        return None
    return str(x)[:n]


def _ts_s(x):
    v = _int(x)
    if v is None:
        return None
    return v // 1000 if v > 10 ** 11 else v


def client(d, nu=None):
    nu = nu or int(time.time())
    up = _int(d.get("uptime"))
    radio = _int(d.get("radioId"))
    rssi = _int(d.get("rssi"))
    if rssi is not None and rssi > 0:
        rssi = -rssi
    return {"mac": norm_mac(d.get("mac")), "naam": _t(d.get("name") or d.get("hostName"), 80), "ip": _t(d.get("ip"), 45),
            "draadloos": bool(d.get("wireless")) if "wireless" in d else bool(d.get("ssid")), "ssid": _t(d.get("ssid"), 64), "vlan": _vlan(d),
            "ap": _t(d.get("apName"), 80), "ap_mac": norm_mac(d.get("apMac")), "radio": RADIO.get(radio) if radio is not None else None,
            "kanaal": _int(d.get("channel")), "rssi": rssi, "signaal": _int(d.get("signalLevel")), "snr": _int(d.get("snr")),
            "rx_rate": _int(d.get("rxRate")), "tx_rate": _int(d.get("txRate")), "verkeer_in": _int(d.get("trafficDown")),
            "verkeer_uit": _int(d.get("trafficUp")), "sinds": nu - up if up is not None and up >= 0 else None, "gast": bool(d.get("guest")),
            "geblokkeerd": bool(d.get("block") or d.get("blocked")), "fabrikant": _t(d.get("vendor"), 60),
            "switch": _t(d.get("switchName"), 80), "switch_poort": _int(d.get("port")), "soort": _t(d.get("deviceType") or d.get("deviceCategory"), 40)}


def _online(d):
    sc = d.get("statusCategory")
    if sc is not None and _int(sc) is not None:
        return _int(sc) == 1
    s = d.get("status")
    if isinstance(s, str):
        s = s.lower()
        return "connect" in s and "disconnect" not in s or s in ("online", "ok")
    return _int(s) in (1, 11, 14)


def apparaat(d):
    up = _int(d.get("uptimeLong"))
    if up is None and isinstance(d.get("uptime"), (int, float)):
        up = int(d["uptime"])
    soort = str(d.get("type") or "").lower()
    return {"mac": norm_mac(d.get("mac")), "naam": _t(d.get("name") or d.get("mac"), 80) or "?", "soort": soort or None, "model": _t(d.get("model"), 60),
            "ip": _t(d.get("ip"), 45), "online": _online(d), "status": str(d.get("status"))[:20] if d.get("status") is not None else None,
            "uptime": up, "cpu": _int(d.get("cpuUtil")), "mem": _int(d.get("memUtil")), "clients": _int(d.get("clientNum")),
            "firmware": _t(d.get("firmwareVersion") or d.get("version"), 60), "update": bool(d.get("needUpgrade")), "laatst": _ts_s(d.get("lastSeen")),
            "uplink": norm_mac(d.get("uplinkDeviceMac"))}


def radios(det):
    """Kanaal en kanaalbelasting per radio uit het AP-detail (sleutels verschillen per versie: wp2g/wp5g, radioSetting2g …)."""
    uit = []
    if not isinstance(det, dict):
        return uit
    for band, lab in (("2g", "2,4 GHz"), ("5g", "5 GHz"), ("5g2", "5 GHz (2)"), ("6g", "6 GHz")):
        for k in (f"wp{band}", f"radioSetting{band}", f"radio{band}", f"radioTraffic{band}"):
            r = det.get(k)
            if not isinstance(r, dict):
                continue
            kanaal = _int(r.get("actualChannel") or r.get("channel"))
            bel = next((_int(r.get(x)) for x in ("channelUtil", "channelUtilization", "util", "busy", "chUtil") if _int(r.get(x)) is not None), None)
            if bel is None and any(_int(r.get(x)) is not None for x in ("txUtil", "rxUtil", "interUtil")):
                bel = sum(_int(r.get(x)) or 0 for x in ("txUtil", "rxUtil", "interUtil"))
            uit.append({"band": lab, "kanaal": kanaal, "belasting": min(100, bel) if bel is not None else None,
                        "breedte": r.get("bandWidth") or r.get("channelWidth"), "zend": r.get("txPower")})
            break
    return uit


def rogue(d):
    return {"bssid": norm_mac(d.get("bssid") or d.get("mac")), "ssid": _t(d.get("ssid"), 64) or "", "kanaal": _int(d.get("channel")),
            "rssi": _int(d.get("rssi") if d.get("rssi") is not None else d.get("signal")), "beveiliging": _t(d.get("security") or d.get("encryption"), 40),
            "fabrikant": _t(d.get("vendor"), 60), "laatst": _ts_s(d.get("lastSeen")), "eerst": _ts_s(d.get("firstSeen")),
            "gezien_door": _t(d.get("apName") or d.get("detectedBy"), 80)}


def logregel(d, soort):
    ts = _ts_s(d.get("time") or d.get("timestamp")) or int(time.time())
    tekst = str(d.get("content") or d.get("msg") or d.get("message") or "")[:300]
    rid = d.get("id") or d.get("logId") or hashlib.sha1(f"{ts}|{tekst}".encode()).hexdigest()[:16]
    niveau = str(d.get("level") or d.get("severity") or "").lower()
    return {"id": f"omada:{soort}:{rid}", "ts": ts, "soort": str(d.get("key") or d.get("type") or soort)[:60], "tekst": tekst,
            "ernst": "hoog" if niveau in ("error", "critical", "fatal", "0", "1") else "midden" if niveau in ("warning", "warn", "2") else "info",
            "mac": norm_mac(d.get("mac") or d.get("clientMac") or d.get("apMac")), "opgelost": bool(d.get("resolved"))}
