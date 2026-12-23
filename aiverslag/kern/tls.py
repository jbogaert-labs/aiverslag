# kern/tls.py — één plek voor de TLS-controle van de uitgaande API-verbindingen (OPNsense, Proxmox, Zabbix, CrowdSec, Maltrail).
#  Waarde van de instelling:
#   0                  geen controle (standaard)
#   1                  de CA's van het systeem
#   sha256:AB:CD:…     de vingerafdruk van het certificaat zelf, voor een zelfgetekend certificaat (ook op een IP-adres: de naam en de
#                      CA tellen dan niet). Tonen: python -m kern.tls
#   /pad/naar/ca.pem   een CA-bestand; de naam of het IP-adres moet dan ook in het certificaat staan
#  Een pad dat niet bestaat of een ongeldige vingerafdruk geeft een FOUT: wie controle vraagt, krijgt controle of een melding, nooit
#  stil niets. De vingerafdruk wordt bij elke verbinding gecontroleerd, vóór er een sleutel over de lijn gaat.
#   INZ_OPN_VERIFY   OPNsense (alle onderdelen, oud en nieuw)
#   PVE_VERIFY       Proxmox
#   ZBX_VERIFY       Zabbix
#   INZ_CS_VERIFY    CrowdSec-LAPI
#   INZ_MT_VERIFY    Maltrail
# One place for TLS verification of outgoing API calls: 0 = off (default), 1 = system CAs, sha256:… = pinned certificate, or a CA file.
import base64
import binascii
import hashlib
import os
import re
import shlex
import socket
import ssl
import sys
import threading
import warnings
from urllib.parse import urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.exceptions import InsecureRequestWarning

UIT = ("", "0", "nee", "false", "uit")
AAN = ("1", "ja", "true", "aan")
_STIL = set()
_LOCK = threading.Lock()


def pin(v):
    """'sha256:AB:CD:…' uit een SHA-256-vingerafdruk (met of zonder dubbele punten, de uitvoer van openssl, of SHA256:<base64>), of None."""
    v = str(v or "").strip()
    m = re.match(r"sha-?256(?:\s+fingerprint)?\s*[:=]\s*", v, re.I)
    rest = v[m.end():] if m else v
    kaal = re.sub(r"[:\s]", "", rest)
    if not re.fullmatch(r"[0-9A-Fa-f]{64}", kaal):
        if not m:
            return None
        try:
            ruw = base64.b64decode(rest + "=" * (-len(rest) % 4), validate=True)
        except (binascii.Error, ValueError):
            return None
        if len(ruw) != 32:
            return None
        kaal = ruw.hex()
    return "sha256:" + ":".join(kaal[i:i + 2] for i in range(0, 64, 2)).upper()


def _waarde(naam, standaard=False):
    v = (os.environ.get(naam) or "").strip()
    if not v:
        return standaard
    if v.lower() in UIT:
        return False
    if v.lower() in AAN:
        return True
    return pin(v) or v                            # een pad: bestaat het niet, dan faalt de verbinding met een duidelijke fout


def opn():
    return _waarde("INZ_OPN_VERIFY")


def pve():
    return _waarde("PVE_VERIFY")


def zbx():
    return _waarde("ZBX_VERIFY")


def cs(standaard=False):
    """CrowdSec-LAPI. Zonder INZ_CS_VERIFY geldt `standaard`: de uurlijkse analyse controleerde altijd met de CA's van het systeem, Inzicht
    nooit. Dat blijft zo tot de instelling gezet is; dan geldt ze overal."""
    return _waarde("INZ_CS_VERIFY", standaard)


def mt():
    return _waarde("INZ_MT_VERIFY")


def curl(controle):
    """De vlag voor een curl-voorbeeld. curl kan geen vingerafdruk van een certificaat controleren: dan blijft het -k."""
    if controle is True:
        return ""
    return "-k " if controle is False or pin(controle) else f"--cacert {shlex.quote(controle)} "


# ---------------------------------------------------------------- verbinden
def stil(url):
    """De waarschuwing 'Unverified HTTPS request' uitzetten voor één host waar de controle bewust uit staat, niet voor het hele proces."""
    host = urlsplit(url).hostname or ""
    with _LOCK:
        if host in _STIL:
            return
        _STIL.add(host)
        warnings.filterwarnings("ignore", message=r"Unverified HTTPS request is being made to host '\[?" + re.escape(host) + r"\]?'",
                                category=InsecureRequestWarning)


class _PinAdapter(HTTPAdapter):
    """Vergelijkt het certificaat met de vingerafdruk in plaats van met een CA en de hostnaam."""

    def __init__(self, vast):
        self._pin = vast
        super().__init__()

    def init_poolmanager(self, *a, **k):
        super().init_poolmanager(*a, assert_fingerprint=self._pin.split(":", 1)[1], **k)

    def proxy_manager_for(self, proxy, **k):
        return super().proxy_manager_for(proxy, assert_fingerprint=self._pin.split(":", 1)[1], **k)

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        try:
            return super().send(request, stream=stream, timeout=timeout, verify=False, cert=cert, proxies=proxies)
        except requests.exceptions.SSLError as ex:
            m = re.search(r'got "([0-9a-fA-F:]+)"', str(ex))
            if not m:
                raise
            raise requests.exceptions.SSLError(f"ander certificaat dan ingesteld: {urlsplit(request.url).hostname} biedt {pin(m.group(1)) or '?'} aan",
                                               request=request) from None


class _GeenHttp(HTTPAdapter):
    """Met een vingerafdruk gaat er niets onversleuteld weg (http:// in de instelling, of een doorverwijzing ernaar)."""

    def send(self, request, **k):
        raise requests.exceptions.SSLError(f"geen http:// naar {urlsplit(request.url).hostname}: er is een vingerafdruk ingesteld", request=request)


class Sessie(requests.Session):
    """requests.Session met de TLS-controle van één bron. Geef de waarde van opn(), pve(), … mee."""

    def __init__(self, controle):
        super().__init__()
        self.controle = controle
        self.verify = controle
        if isinstance(controle, str) and pin(controle):
            self.verify = False                   # de adapter vergelijkt de vingerafdruk
            self.mount("https://", _PinAdapter(pin(controle)))
            self.mount("http://", _GeenHttp())

    def request(self, method, url, **k):
        if k.get("verify") is None:
            k["verify"] = self.verify             # uitdrukkelijk, anders gaat REQUESTS_CA_BUNDLE voor op een sessie zonder controle
        if self.controle is False:
            stil(url)
        return super().request(method, url, **k)


def request(controle, methode, url, **k):
    """Zoals requests.request, met de TLS-controle van een bron: tls.request(tls.pve(), "GET", url, headers=…)."""
    with Sessie(controle) as s:
        return s.request(methode, url, **k)


def aangeboden(url, timeout=6):
    """(vingerafdruk, vertrouwd) van het certificaat dat de server nu toont; er gaat geen sleutel mee. vertrouwd = klopt volgens de CA's
    die requests gebruikt, met de naam erbij (dan volstaat 1)."""
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("geen https-adres")
    doel = (u.hostname, u.port or 443)

    def haal(ctx):
        with socket.create_connection(doel, timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=u.hostname) as t:
            return t.getpeercert(True)
    los = ssl.create_default_context()
    los.minimum_version = ssl.TLSVersion.TLSv1_2          # zoals requests: een oudere versie zou daar toch falen
    los.check_hostname = False
    los.verify_mode = ssl.CERT_NONE
    fp = pin(hashlib.sha256(haal(los)).hexdigest())
    cas = os.environ.get("REQUESTS_CA_BUNDLE") or requests.certs.where()
    try:
        streng = ssl.create_default_context(cafile=cas)
        streng.minimum_version = ssl.TLSVersion.TLSv1_2
        return fp, pin(hashlib.sha256(haal(streng)).hexdigest()) == fp
    except (ssl.SSLError, OSError):
        return fp, False


def leesbaar(url):
    """Gaat het verkeer naar deze URL onversleuteld over het netwerk? (http:// naar deze machine zelf telt niet.)"""
    u = urlsplit((url or "").strip())
    h = (u.hostname or "").lower()
    return u.scheme.lower() == "http" and not (h in ("localhost", "::1") or h.startswith("127."))


def stand():
    """Voor de zelftest: per bron (naam, instelling, waarde, ok, uitleg)."""
    uit = []
    for bron, naam in (("OPNsense", "INZ_OPN_VERIFY"), ("Proxmox", "PVE_VERIFY"), ("Zabbix", "ZBX_VERIFY"),
                       ("CrowdSec", "INZ_CS_VERIFY"), ("Maltrail", "INZ_MT_VERIFY")):
        v = _waarde(naam)
        if v is False:
            uit.append((bron, naam, "0", False, "geen certificaatcontrole"))
        elif v is True:
            uit.append((bron, naam, "1", True, "CA's van het systeem"))
        elif pin(v):
            uit.append((bron, naam, v, True, "vingerafdruk van het certificaat"))
        elif v.lower().startswith(("sha256", "sha-256")):
            uit.append((bron, naam, v, False, "vingerafdruk ongeldig"))
        else:
            uit.append((bron, naam, v, os.path.isfile(v), "CA-bestand" if os.path.isfile(v) else "CA-bestand bestaat niet"))
    return uit


def main(argv):
    """python -m kern.tls [--kort] [https://adres]: de vingerafdruk van de firewall (OPN_URL) en de regel voor /etc/aiverslag.env.
    --kort: alleen de waarde voor INZ_OPN_VERIFY (1 of sha256:…), voor install.sh."""
    kort = "--kort" in argv
    argv = [a for a in argv if a != "--kort"]
    if not argv:
        from v2 import kern
        argv = [kern.E("OPN_URL") or ""]
    try:
        fp, vertrouwd = aangeboden(argv[0])
    except (OSError, ValueError) as ex:
        print(f"No certificate read from {argv[0] or 'OPN_URL (not set)'}: {ex}", file=sys.stderr)
        return 1
    if kort:
        print("1" if vertrouwd else fp)
        return 0
    print(f"{argv[0]}\n  {fp}")
    if vertrouwd:
        print("  Trusted by the CAs of this system. In /etc/aiverslag.env:\n\nINZ_OPN_VERIFY=1")
    else:
        print("  Compare it with the certificate in OPNsense (System > Trust > Certificates). If it is the same, in /etc/aiverslag.env:\n\n"
              f"INZ_OPN_VERIFY={fp}")
    print("\nthen: systemctl restart aiverslag-web")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
