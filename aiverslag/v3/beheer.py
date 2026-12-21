# v3/beheer.py — ext58: beheertoestellen. Je eigen beheer- en monitoringdiensten (Zabbix-server, ClusterForge, Proxmox-nodes, deze
#  server) doen dingen die bij een gewoon toestel verdacht zijn: veel interne adressen aanspreken (Zabbix-agents, ontdekking),
#  nieuwe verbindingen naar andere VLAN's (ClusterForge-agents), rechtstreeks mailen (Proxmox-meldingen naar de MX van je
#  mailprovider). Zonder deze lijst werd daar telkens een incident van ernst 8 tot 10 van; in de export van 22/11 waren de meeste
#  open incidenten zulke eigen diensten.
#
#  Een beheertoestel krijgt voor de claims die bij zijn rol horen GEEN incidentsignaal meer; andere claims (C2, malware,
#  phishing, lijst-IP's, valstrik …) blijven gewoon tellen. Bronnen, samengevoegd:
#    V3_BEHEER           "10.0.0.14=scan_intern,lateraal; 10.0.0.15=scan_intern,lateraal; 10.0.5.0/24=gedrag"
#    V3_BEHEER_ALIASSEN  OPNsense-aliassen met hun claims: "Proxmox_nodes=spam,scan_intern,lateraal" (standaard; "geen" = uit). De inhoud komt via
#                        de API (alleen lezen, /api/firewall/alias_util/list/<naam>) en wordt V3_BEHEER_TTL_U uur bewaard; lukt
#                        het ophalen niet, dan blijft de vorige inhoud gelden.
#    V3_BEHEER_NAMEN     toestellen herkend aan hun naam (inventaris, alias of beschrijving): standaard krijgen reverse proxy's
#                        (nginx, HAProxy, Traefik, Caddy, NPM, "proxy") scan_intern en lateraal, want een proxy spreekt voor zijn werk
#                        veel interne backends aan. "nginx,proxy=scan_intern,lateraal; zabbix=scan_intern"; "geen" = uit.
#    deze server         scan_intern en lateraal (de ontdekking en de bewaking van ext53–ext55 spreken het hele netwerk aan),
#                        tenzij V3_BEHEER_ZELF=0.
#  Alleen claims uit MAG kunnen zo stilgezet worden: echte dreigingen nooit.
import ipaddress
import re

from v2 import kern

MAG = {"scan_intern": "interne scan", "lateraal": "nieuwe interne verbindingen", "spam": "rechtstreeks mailen (poort 25)",
       "exfiltratie": "grote upload", "gedrag": "gedragsverandering", "nieuwe_app": "nieuwe app", "beacon": "regelmatig contact"}
STANDAARD_ALIASSEN = "Proxmox_nodes=spam,scan_intern,lateraal"
STANDAARD_NAMEN = "nginx,haproxy,traefik,caddy,npm,proxy,reverseproxy=scan_intern,lateraal"
_NAAM = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def _claims(tekst):
    return {x.strip().lower() for x in re.split(r"[,\s]+", tekst or "") if x.strip().lower() in MAG}


def ontleed(tekst):
    """'a,b=claim,claim; c=claim' → [(netwerk, {claims})]. Fouten (geen adres, onbekende claim) worden overgeslagen."""
    uit = []
    for deel in re.split(r"[;\n]+", tekst or ""):
        if "=" not in deel:
            continue
        links, rechts = deel.split("=", 1)
        cl = _claims(rechts)
        if not cl:
            continue
        for a in re.split(r"[,\s]+", links.strip()):
            try:
                uit.append((ipaddress.ip_network(a.strip(), strict=False), cl))
            except ValueError:
                continue
    return uit


def ontleed_aliassen(tekst):
    """'Naam=claims; Naam2=claims' → [(naam, {claims})] (alleen geldige aliasnamen)."""
    uit = []
    for deel in re.split(r"[;\n]+", tekst or ""):
        if "=" not in deel:
            continue
        naam, rechts = (x.strip() for x in deel.split("=", 1))
        cl = _claims(rechts)
        if cl and _NAAM.match(naam):
            uit.append((naam, cl))
    return uit


def ontleed_namen(tekst):
    """'nginx,proxy=claims; zabbix=claims' → [({woorden}, {claims})]. Woorden: kleine letters, cijfers, '-' (één naamdeel)."""
    uit = []
    for deel in re.split(r"[;\n]+", tekst or ""):
        if "=" not in deel:
            continue
        links, rechts = deel.split("=", 1)
        cl = _claims(rechts)
        woorden = {w.strip().lower() for w in re.split(r"[,\s]+", links) if re.fullmatch(r"[A-Za-z0-9-]{2,40}", w.strip())}
        if cl and woorden:
            uit.append((woorden, cl))
    return uit


def naamdelen(d):
    """De woorden in de naam, alias en beschrijving van een toestel: 'nginx-extern (CT 245)' → {nginx, extern, ct, 245, nginx-extern}."""
    t = " ".join(str((d or {}).get(k) or "") for k in ("alias", "naam", "beschrijving")).lower()
    delen = set(re.findall(r"[a-z0-9]+", t))
    delen |= set(re.findall(r"[a-z0-9][a-z0-9-]*[a-z0-9]", t))
    return delen


def _app():
    """ip → toestel uit de inventaris van v1 (leeg als die er niet is)."""
    try:
        c1 = kern.v1()
    except Exception:
        return {}
    try:
        return kern.apparaten(c1)
    finally:
        c1.close()


def _verify():
    from kern import tls
    return tls.opn()                                    # 1.8.4: een onbestaand CA-pad is een fout, niet stil geen controle


def alias_inhoud(naam, timeout=8):
    """De adressen in een OPNsense-alias (lijst van tekst), of werpt. Alleen lezen."""
    import requests
    url = (kern.E("OPN_URL") or "").rstrip("/")
    key, secret = kern.E("OPN_KEY"), kern.E("OPN_SECRET")
    if not (url and key and secret):
        raise RuntimeError("geen OPNsense-API ingesteld")
    r = requests.get(f"{url}/api/firewall/alias_util/list/{naam}", params={"rowCount": -1}, auth=(key, secret),
                     verify=_verify(), timeout=timeout)
    r.raise_for_status()
    j = r.json()
    rijen = j.get("rows") if isinstance(j, dict) else None
    if not isinstance(rijen, list):
        raise RuntimeError("onverwacht antwoord van alias_util")
    return [str(x.get("ip") or "").strip() for x in rijen if isinstance(x, dict) and x.get("ip")]


def _aliassen(c, ophalen=True):
    """{naam: {"netten": [...], "claims": [...], "ts": .., "fout": ..}} uit de cache (meta beheer_alias), ververst indien oud."""
    cache = kern.mget(c, "beheer_alias") or {}
    gewenst = ontleed_aliassen(kern.E("V3_BEHEER_ALIASSEN", STANDAARD_ALIASSEN))
    ttl = max(1, kern.EI("V3_BEHEER_TTL_U", 6)) * 3600
    nu = kern.nu()
    nieuw, veranderd = {}, False
    for naam, cl in gewenst:
        oud = cache.get(naam) or {}
        x = {"netten": oud.get("netten") or [], "claims": sorted(cl), "ts": oud.get("ts"), "fout": oud.get("fout")}
        if ophalen and nu - (oud.get("poging") or 0) >= ttl:
            x["poging"] = nu
            try:
                netten = []
                for a in alias_inhoud(naam):
                    try:
                        netten.append(str(ipaddress.ip_network(a, strict=False)))
                    except ValueError:
                        continue                  # een geneste alias of een hostnaam: niet te gebruiken als adres
                x.update(netten=netten[:512], ts=nu, fout=None)
            except Exception as ex:
                x["fout"] = f"{type(ex).__name__}: {ex}"[:160]
            veranderd = True
        else:
            x["poging"] = oud.get("poging")
        nieuw[naam] = x
    if veranderd or set(nieuw) != set(cache):
        kern.mset(c, "beheer_alias", nieuw)
    return nieuw


def eigen_ips():
    if not kern.aan("V3_BEHEER_ZELF", True):
        return []
    uit = []
    try:
        import psutil, socket
        for adressen in psutil.net_if_addrs().values():
            for a in adressen:
                if a.family == socket.AF_INET and kern.privaat(a.address) and not a.address.startswith("127."):
                    uit.append(a.address)
    except Exception:
        pass
    return uit


class Beheer:
    """Wie welke claims mag. `mag(ip, claim)` → reden (tekst) of None."""

    def __init__(self, c=None, ophalen=True, regels=None, app=None):
        self.regels = []                          # [(netwerk, {claims}, reden)]
        if regels is not None:
            self.regels = list(regels)
            return
        for net, cl in ontleed(kern.E("V3_BEHEER", "")):
            self.regels.append((net, cl, "beheertoestel (V3_BEHEER)"))
        namen = ontleed_namen(kern.E("V3_BEHEER_NAMEN", STANDAARD_NAMEN))
        if namen:
            try:
                for ip, d in (app if app is not None else _app()).items():
                    if not kern.privaat(ip):
                        continue
                    delen = naamdelen(d)
                    for woorden, cl in namen:
                        raak = woorden & delen
                        if raak:
                            self.regels.append((ipaddress.ip_network(ip), cl, f"herkend aan de naam ({sorted(raak)[0]}, V3_BEHEER_NAMEN)"))
            except Exception:
                pass                              # zonder inventaris: geen naamregels
        if c is not None:
            try:
                for naam, x in _aliassen(c, ophalen).items():
                    for n in x.get("netten") or []:
                        try:
                            self.regels.append((ipaddress.ip_network(n, strict=False), set(x.get("claims") or []), f"in OPNsense-alias {naam}"))
                        except ValueError:
                            continue
            except Exception:
                pass                              # zonder aliassen: alleen V3_BEHEER en deze server
        for ip in eigen_ips():
            self.regels.append((ipaddress.ip_network(ip), {"scan_intern", "lateraal"}, "deze server (ontdekking en bewaking)"))

    def mag(self, ip, claim):
        if claim not in MAG or not ip:
            return None
        a = kern.ip_obj(ip)
        if a is None:
            return None
        for net, cl, reden in self.regels:
            if claim in cl and a.version == net.version and a in net:
                return reden
        return None

    def is_beheer(self, ip):
        """Reden als ip onder een beheerregel valt (welke claim ook), anders None: zo'n toestel krijgt nooit een quarantaineknop."""
        a = kern.ip_obj(ip) if ip else None
        if a is None:
            return None
        for net, cl, reden in self.regels:
            if a.version == net.version and a in net:
                return reden
        return None

    def __len__(self):
        return len(self.regels)


def overzicht(c):
    """Voor de zelftest en het Stappenplan: regels, aliassen met hun toestand, en wat de laatste berekening stilzette."""
    al = kern.mget(c, "beheer_alias") or {}
    stil = kern.mget(c, "beheer_stil") or {}
    return {"regels": [{"net": str(n), "claims": sorted(cl), "reden": r} for n, cl, r in Beheer(c, ophalen=False).regels][:200],
            "aliassen": {k: {"n": len(v.get("netten") or []), "claims": v.get("claims"), "ts": v.get("ts"), "fout": v.get("fout")}
                         for k, v in al.items()},
            "stil": stil}

