# kern/bewaking/controles.py — de controles van de bewaking (ext53): ping, tcp, http(s), dns en tls. Elke controle geeft één
# Uitslag (ok, ms, fout, data) en werpt nooit: een onbereikbaar toestel is een uitslag, geen fout van het verslag. Alleen lezen:
# een ping, een TCP-handdruk (die meteen weer sluit), één GET, één DNS-vraag, één TLS-handdruk.
#   ping   ICMP echo (datagram-socket zonder rechten, als root een raw socket); mag dat niet, dan een TCP-proef op 443/80/22:
#          ook een geweigerde verbinding (RST) bewijst dat het toestel leeft. Sinds ext54 n echo's per ping (V5_BEWAKING_PING_N):
#          data krijgt verzonden, ontvangen, min, max, verlies (%) en jitter (ms); de TCP-proef meet geen verlies of jitter. De RTT
#          komt uit de ontvangsttijd van de kernel; een ICMP-fout telt alleen als ze over een echo van deze ping gaat
#   tcp    verbinden met doel:poort; met 'bevat' ook de banner lezen (SSH-, 220 …) en vergelijken
#   http   GET op een URL; 'verwacht' = toegelaten statuscodes (200-399, 200,401 …), 'bevat' = tekst die in het antwoord moet staan
#   dns    één vraag (A, AAAA …) aan een DNS-server; 'verwacht' = een adres dat in het antwoord moet zitten
#   tls    TLS-handdruk: geldigheid en vervaldatum van het certificaat (ook zelfondertekend: de vervaldatum telt)
import os
import sys
import ssl
import time
import errno
import socket
import struct
import random
import warnings
import threading
import ipaddress
from collections import namedtuple
from urllib.parse import urlsplit

Uitslag = namedtuple("Uitslag", "ok ms fout data")
SOORTEN = {"ping": "ping (ICMP)", "tcp": "TCP-poort", "http": "webpagina (HTTP/HTTPS)", "dns": "DNS-vraag", "tls": "TLS-certificaat"}
MAX_LEES = 256 * 1024
MAX_DOORVERWIJZINGEN = 5
_STIL = []


def _ms(t0):
    return round((time.perf_counter() - t0) * 1000.0, 1)


def adres(host, poort=0, familie=0):
    """Het eerste adres van host (IP of naam). Werpt OSError."""
    info = socket.getaddrinfo(host, poort or None, familie, socket.SOCK_STREAM)
    return info[0][0], info[0][4][0]


def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


PING_TUSSEN_S = 0.1                                   # tijd tussen de echo's van één ping (ext54)
# ext54: de ontvangsttijd van de kernel (SO_TIMESTAMPNS, een struct timespec in de hulpgegevens van recvmsg) in plaats van de klok na
# recvfrom: een thread die terugkomt uit recv wacht nog op de GIL (tot 5 ms naast de andere controles van de ronde), en op het LAN is
# dat meer dan de RTT zelf. Python kent de naam niet: 35 op Linux. Elders (of als de kernel niets meegeeft): de klok bij ontvangst.
_TS = getattr(socket, "SO_TIMESTAMPNS", 35 if sys.platform.startswith("linux") else None)
_TIJDSPEC = struct.Struct("@ll")
# ICMP-foutberichten met de ingesloten kop van het origineel: onbereikbaar en (een routerlus) TTL verlopen
_FOUT_V4, _FOUT_V6 = (3, 11), (1, 3)


def _kwaliteit(n, rtt, methode="icmp"):
    """verzonden, ontvangen, min/max, verlies (%) en jitter (gemiddelde |Δ| van opeenvolgende RTT's, RFC 3550-achtig) van één ping.
    Op 0,01 ms: met de tijden van de kernel is een LAN-ping (onder 1 ms) echt te meten."""
    vals = [rtt[k] for k in sorted(rtt)]
    d = {"methode": methode, "verzonden": n, "ontvangen": len(vals), "verlies": round(100.0 * (n - len(vals)) / n, 1)}
    if vals:
        d.update(min=round(min(vals), 2), max=round(max(vals), 2))
    d["jitter"] = round(sum(abs(b - a) for a, b in zip(vals, vals[1:])) / (len(vals) - 1), 2) if len(vals) >= 2 else None
    return d


def ontleed(buf, fam, soort, ident):
    """Eén ontvangen ICMP-pakket: ("antwoord", seq), ("onbereikbaar", seq) of None (niet voor deze ping). Een foutbericht telt alleen
    als de ingesloten echo-kop (na de binnenste IP-kop) het id en volgnummer van deze ping draagt: een raw socket ziet de ICMP-fouten
    van elke ping en elke proef op de machine. Een datagram-socket herschrijft het id (de kernel kiest het): daar telt alleen het
    volgnummer, ook in het foutbericht."""
    v6 = fam == socket.AF_INET6
    if soort == socket.SOCK_RAW and not v6:
        if len(buf) < 20:
            return None
        buf = buf[(buf[0] & 0x0F) * 4:]               # IPv4-kop eraf (een raw ICMPv6-socket geeft hem niet)
    if len(buf) < 8:
        return None
    typ, _, _, rid, rseq = struct.unpack("!BBHHH", buf[:8])
    eigen = lambda i: soort == socket.SOCK_DGRAM or i == ident
    if typ == (129 if v6 else 0):
        return ("antwoord", rseq) if eigen(rid) else None
    if typ not in (_FOUT_V6 if v6 else _FOUT_V4):
        return None
    binnen = buf[8:]                                   # het origineel: IP-kop + minstens 8 bytes van onze echo
    if v6:
        if len(binnen) < 48 or binnen[0] >> 4 != 6 or binnen[6] != 58:
            return None
        echo = binnen[40:48]
    else:
        if len(binnen) < 28 or binnen[0] >> 4 != 4 or binnen[9] != 1:
            return None
        echo = binnen[(binnen[0] & 0x0F) * 4:][:8]
    if len(echo) < 8:
        return None
    etyp, _, _, eid, eseq = struct.unpack("!BBHHH", echo)
    return ("onbereikbaar", eseq) if etyp == (128 if v6 else 8) and eigen(eid) else None


def _kernelklok(s):
    """Ontvangsttijden van de kernel aanzetten; False als het niet kan (dan de klok bij ontvangst)."""
    if _TS is None or not hasattr(s, "recvmsg"):
        return False
    try:
        s.setsockopt(socket.SOL_SOCKET, _TS, 1)
        return True
    except OSError:
        return False


def _ontvang(s, kernel):
    """(pakket, afzender, ontvangsttijd in ns volgens de kernel of None)."""
    if not kernel:
        buf, van = s.recvfrom(2048)
        return buf, van, None
    buf, hulp, _, van = s.recvmsg(2048, socket.CMSG_SPACE(_TIJDSPEC.size))
    for niveau, soort, data in hulp:
        if niveau == socket.SOL_SOCKET and soort == _TS and len(data) >= _TIJDSPEC.size:
            sec, ns = _TIJDSPEC.unpack(data[:_TIJDSPEC.size])
            return buf, van, sec * 1_000_000_000 + ns
    return buf, van, None


def _icmp(ip, timeout, soort, n=1):
    """n echo's over één socket, PING_TUSSEN_S uit elkaar; daarna wachten tot 'timeout' na de laatste (of tot elke echo beantwoord is).
    Een antwoord telt per volgnummer (dubbele antwoorden niet). ok = minstens één antwoord; ms = de gemiddelde RTT. De RTT komt uit de
    ontvangsttijd van de kernel (data['klok'] = 'kernel'), anders uit de klok bij ontvangst ('proces')."""
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    proto = socket.IPPROTO_ICMPV6 if fam == socket.AF_INET6 else socket.IPPROTO_ICMP
    echo = 128 if fam == socket.AF_INET6 else 8
    n = max(1, min(10, int(n or 1)))
    s = socket.socket(fam, soort, proto)
    try:
        kernel = _kernelklok(s)
        ident, seq0 = random.randint(1, 0xFFFF), random.randint(1, 0xFFFF - n)
        data = b"aiverslag-bewaking" + os.urandom(6)
        gezonden, rtt, onbereikbaar, verloren, klok, fout = {}, {}, [], set(), set(), []

        def ontvang(tot):
            while len(rtt) + len(verloren) < len(gezonden):
                rest = tot - time.monotonic()
                if rest <= 0:
                    return
                s.settimeout(rest)
                try:
                    buf, van, kns = _ontvang(s, kernel)
                except socket.timeout:
                    return
                except OSError as ex:                     # bv. 'host onbereikbaar' op de socket zelf: wat al binnen is, blijft
                    fout.append(ex)
                    return
                t1 = time.perf_counter()
                x = ontleed(buf, fam, soort, ident)
                if x is None or x[1] not in gezonden or x[1] in rtt or x[1] in verloren:
                    continue
                if x[0] == "onbereikbaar":
                    if van[0] != ip:                      # 'onbereikbaar' van een router onderweg, voor een echo van deze ping
                        onbereikbaar.append(van[0])
                        verloren.add(x[1])
                    continue
                if van[0] != ip:
                    continue
                p0, w0 = gezonden[x[1]]
                proces = (t1 - p0) * 1000.0
                k = (kns - w0) / 1e6 if kns is not None else None
                # de kerneltijd ligt vóór het einde van recv: negatief of later dan de klok bij ontvangst = de wandklok versprong
                kern_ok = k is not None and 0 <= k <= proces + 1.0
                rtt[x[1]] = k if kern_ok else proces
                klok.add("kernel" if kern_ok else "proces")

        poging = 0                                         # echo's die echt vertrokken (of verloren gingen bij het zenden)
        for i in range(n):
            seq = seq0 + i
            kop = struct.pack("!BBHHH", echo, 0, 0, ident, seq)
            pakket = struct.pack("!BBHHH", echo, 0, _csum(kop + data) if fam == socket.AF_INET else 0, ident, seq) + data
            try:
                gezonden[seq] = (time.perf_counter(), time.time_ns())
                s.sendto(pakket, (ip, 0))
            except OSError:
                gezonden.pop(seq, None)
                if i == 0:
                    raise                                  # de eerste zending: dezelfde fouten als vroeger (rechten, netwerk)
                poging += 1
                continue                                   # een latere: telt als verloren
            poging += 1
            if i < n - 1:                                  # de echo's echt uit elkaar (ook als het antwoord er al is): geen salvo
                tot = time.monotonic() + PING_TUSSEN_S
                ontvang(tot)
                # de klok één keer lezen: tussen twee lezingen kan hij voorbij 'tot' lopen, en een negatieve sleep is een ValueError
                time.sleep(max(0.0, tot - time.monotonic()))
            if onbereikbaar and not rtt:
                break
        if not (onbereikbaar and not rtt):
            ontvang(time.monotonic() + timeout)
        kw = _kwaliteit(poging or n, rtt)                  # na een vroege stop (onbereikbaar) telt alleen wat vertrok
        if rtt:
            kw["klok"] = "kernel" if klok == {"kernel"} else "proces"
        if not rtt:
            if onbereikbaar:
                return Uitslag(False, None, f"onbereikbaar (gemeld door {onbereikbaar[0]})", kw)
            if fout:
                return Uitslag(False, None, _kort(fout[0]), kw)
            return Uitslag(False, None, "geen antwoord op de ping", kw)
        return Uitslag(True, round(sum(rtt.values()) / len(rtt), 2), None, kw)
    finally:
        s.close()


def _tcp_proef(ip, timeout, poorten=(443, 80, 22)):
    """Leeft het toestel? Een TCP-verbinding die lukt of geweigerd wordt (RST) zegt ja; alleen stilte zegt nee."""
    laatste = None
    for p in poorten:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((ip, p), timeout=timeout / len(poorten)):
                return Uitslag(True, _ms(t0), None, {"methode": f"tcp/{p}"})
        except ConnectionRefusedError:
            return Uitslag(True, _ms(t0), None, {"methode": f"tcp/{p} (geweigerd = leeft)"})
        except OSError as ex:
            laatste = ex
    return Uitslag(False, None, f"geen antwoord (geen ICMP toegestaan; TCP-proef: {_kort(laatste)})", {"methode": "tcp-proef"})


def ping(doel, timeout=3.0, n=1, **_):
    try:
        _, ip = adres(doel)
    except OSError as ex:
        return Uitslag(False, None, f"naam niet gevonden: {_kort(ex)}", None)
    for soort in (socket.SOCK_DGRAM, socket.SOCK_RAW):
        try:
            return _icmp(ip, timeout, soort, n)
        except PermissionError:
            continue
        except OSError as ex:
            if ex.errno in (errno.EPERM, errno.EACCES, errno.EPROTONOSUPPORT, errno.EAFNOSUPPORT):
                continue
            return Uitslag(False, None, _kort(ex), {"methode": "icmp"})
    return _tcp_proef(ip, timeout)


def tcp(doel, poort=None, timeout=3.0, bevat=None, **_):
    if not poort:
        return Uitslag(False, None, "geen poort ingesteld", None)
    t0 = time.perf_counter()
    try:
        with socket.create_connection((doel, int(poort)), timeout=timeout) as s:
            ms = _ms(t0)
            if not bevat:
                return Uitslag(True, ms, None, None)
            s.settimeout(timeout)
            try:
                banner = s.recv(512).decode("utf-8", "replace").strip()
            except socket.timeout:
                banner = ""
            if bevat.lower() in banner.lower():
                return Uitslag(True, ms, None, {"banner": banner[:120]})
            return Uitslag(False, ms, f"banner zonder '{bevat}'" + (f": {banner[:60]!r}" if banner else " (stil)"), {"banner": banner[:120]})
    except ConnectionRefusedError:
        return Uitslag(False, _ms(t0), "verbinding geweigerd (poort dicht)", None)
    except socket.timeout:
        return Uitslag(False, None, "time-out bij verbinden", None)
    except OSError as ex:
        return Uitslag(False, None, _kort(ex), None)


def codes_ok(code, verwacht):
    """'200-399' (standaard), '200', '200,401', '2xx,3xx' → staat code erin?"""
    for deel in str(verwacht or "200-399").replace(";", ",").split(","):
        d = deel.strip().lower()
        if not d:
            continue
        if d.endswith("xx") and d[:1].isdigit():
            if code // 100 == int(d[0]):
                return True
        elif "-" in d:
            a, _, b = d.partition("-")
            if a.strip().isdigit() and b.strip().isdigit() and int(a) <= code <= int(b):
                return True
        elif d.isdigit() and int(d) == code:
            return True
    return False


def http(doel, timeout=5.0, verwacht=None, bevat=None, tls_controle=False, **_):
    import requests
    import urllib3
    u = urlsplit(doel)
    if u.scheme not in ("http", "https") or not u.hostname:
        return Uitslag(False, None, "geen geldige http(s)-URL", None)
    if not tls_controle and not _STIL:
        # zonder certificaatcontrole (zelfondertekend thuis) zou elke controle een waarschuwing in het journaal zetten. Eén filter voor
        # het hele proces: catch_warnings() is niet veilig in de threads van een ronde.
        warnings.filterwarnings("ignore", category=urllib3.exceptions.InsecureRequestWarning)
        _STIL.append(True)
    t0 = time.perf_counter()
    te_traag = False
    try:
        with requests.Session() as sessie:
            sessie.max_redirects = MAX_DOORVERWIJZINGEN
            r = sessie.get(doel, timeout=timeout, verify=bool(tls_controle), allow_redirects=True, stream=True,
                           headers={"User-Agent": "aiverslag-bewaking/53"})
            try:
                inhoud = b""
                if bevat:
                    # de time-out van requests geldt per leesbeurt: een server die druppelt, mag de controle niet vasthouden. read1
                    # geeft wat er is (iter_content wacht tot 2048 bytes binnen zijn); stoppen zodra de tekst er staat
                    eind, zoek = time.perf_counter() + timeout * 2, bevat.lower()
                    lees = getattr(r.raw, "read1", None)
                    stukken = iter(lambda: lees(2048, decode_content=True), b"") if lees else r.iter_content(2048)
                    for stuk in stukken:
                        inhoud += stuk
                        if len(inhoud) >= MAX_LEES or zoek in inhoud.decode("utf-8", "replace").lower():
                            break
                        if time.perf_counter() > eind:
                            te_traag = True
                            break
                ms = _ms(t0)
            finally:
                r.close()
    except requests.exceptions.SSLError as ex:
        return Uitslag(False, None, "TLS-fout: " + _kort(ex), None)
    except requests.exceptions.Timeout:
        return Uitslag(False, None, "time-out", None)
    except requests.exceptions.TooManyRedirects:
        return Uitslag(False, None, f"meer dan {MAX_DOORVERWIJZINGEN} doorverwijzingen", None)
    except requests.exceptions.RequestException as ex:
        return Uitslag(False, None, _kort(ex), None)
    except urllib3.exceptions.HTTPError as ex:           # r.raw.read1 werpt de fouten van urllib3 zelf (time-out bij het lezen …)
        return Uitslag(False, None, "time-out" if isinstance(ex, urllib3.exceptions.ReadTimeoutError) else _kort(ex), None)
    data = {"code": r.status_code}
    if te_traag and bevat.lower() not in inhoud.decode("utf-8", "replace").lower():
        return Uitslag(False, ms, f"HTTP {r.status_code}, maar het antwoord kwam te traag binnen", data)
    if not codes_ok(r.status_code, verwacht):
        return Uitslag(False, ms, f"HTTP {r.status_code} (verwacht {verwacht or '200-399'})", data)
    if bevat and bevat.lower() not in inhoud.decode("utf-8", "replace").lower():
        return Uitslag(False, ms, f"HTTP {r.status_code}, maar zonder de tekst '{bevat[:40]}'", data)
    return Uitslag(True, ms, None, data)


def dns(doel, naam=None, timeout=3.0, verwacht=None, rtype="A", **_):
    import dns.message
    import dns.query
    import dns.rcode
    import dns.exception
    if not naam:
        return Uitslag(False, None, "geen naam om op te vragen", None)
    try:
        _, ip = adres(doel)
    except OSError as ex:
        return Uitslag(False, None, f"DNS-server niet gevonden: {_kort(ex)}", None)
    t0 = time.perf_counter()
    try:
        q = dns.message.make_query(naam, rtype or "A")
        r = dns.query.udp(q, ip, timeout=timeout)
    except dns.exception.Timeout:
        return Uitslag(False, None, "time-out (geen antwoord van de DNS-server)", None)
    except Exception as ex:
        return Uitslag(False, None, _kort(ex), None)
    ms = _ms(t0)
    rc = dns.rcode.to_text(r.rcode())
    adressen = sorted({str(x) for rr in r.answer for x in rr if hasattr(x, "address")})
    data = {"rcode": rc, "adressen": adressen[:8]}
    if rc != "NOERROR":
        return Uitslag(False, ms, f"antwoord {rc}", data)
    if not r.answer:
        return Uitslag(False, ms, "leeg antwoord", data)
    if verwacht and str(verwacht).strip() not in adressen:
        return Uitslag(False, ms, f"{verwacht} staat niet in het antwoord", data)
    return Uitslag(True, ms, None, data)


def tls(doel, poort=None, timeout=5.0, naam=None, **_):
    """TLS-handdruk zonder verificatie (een zelfondertekend certificaat van de switch of Proxmox telt ook): vervaldatum en uitgever.
    'ok' = het certificaat is nu geldig; hoe snel het verloopt, beoordeelt de bewaking (cert_dagen)."""
    from cryptography import x509
    poort = int(poort or 443)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    try:
        with socket.create_connection((doel, poort), timeout=timeout) as s:
            sni = naam or (None if _is_ip(doel) else doel)
            with ctx.wrap_socket(s, server_hostname=sni) as t:
                der = t.getpeercert(binary_form=True)
                ms = _ms(t0)
    except socket.timeout:
        return Uitslag(False, None, "time-out bij de TLS-handdruk", None)
    except (OSError, ssl.SSLError) as ex:
        return Uitslag(False, None, _kort(ex), None)
    if not der:
        return Uitslag(False, ms, "geen certificaat ontvangen", None)
    try:
        cert = x509.load_der_x509_certificate(der)
        tot = int(cert.not_valid_after_utc.timestamp())
        van = int(cert.not_valid_before_utc.timestamp())
        try:
            cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        except IndexError:
            cn = ""
        try:
            uitg = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
        except IndexError:
            uitg = ""
    except Exception as ex:
        return Uitslag(False, ms, f"certificaat niet te lezen: {_kort(ex)}", None)
    nu = time.time()
    data = {"cert_tot": tot, "cert_van": van, "cn": str(cn)[:120], "uitgever": str(uitg)[:120], "zelf": cert.subject == cert.issuer}
    if nu > tot:
        return Uitslag(False, ms, "certificaat verlopen op " + time.strftime("%d/%m/%Y", time.localtime(tot)), data)
    if nu < van:
        return Uitslag(False, ms, "certificaat nog niet geldig", data)
    return Uitslag(True, ms, None, data)


def _is_ip(x):
    try:
        ipaddress.ip_address(str(x))
        return True
    except ValueError:
        return False


def _kort(ex):
    if ex is None:
        return "?"
    s = str(ex) or type(ex).__name__
    for k, v in (("[Errno 111] Connection refused", "verbinding geweigerd"), ("[Errno 113] No route to host", "geen route naar het toestel"),
                 ("[Errno 101] Network is unreachable", "netwerk onbereikbaar"), ("timed out", "time-out"),
                 ("Name or service not known", "naam niet gevonden"), ("Temporary failure in name resolution", "naam (nu) niet op te zoeken")):
        if k in s:
            return v
    return s[:160]


CONTROLES = {"ping": ping, "tcp": tcp, "http": http, "dns": dns, "tls": tls}


def voer_uit(soort, timeout=3.0, **args):
    fn = CONTROLES.get(soort)
    if fn is None:
        return Uitslag(False, None, f"onbekende soort '{soort}'", None)
    try:
        return fn(timeout=timeout, **args)
    except Exception as ex:                              # een controle werpt nooit: de rest van de ronde gaat door
        return Uitslag(False, None, f"{type(ex).__name__}: {_kort(ex)}", None)


def grens_voor(timeout):
    """De harde grens op de hele controle (naam opzoeken, verbinden, doorverwijzingen, lezen): de time-out van een socket geldt
    per leesbeurt, dus zonder grens houdt een server die druppelt of een resolver die hangt de controle (en de ronde) vast."""
    return float(timeout) * 3 + 2


def voer_uit_grens(soort, timeout=3.0, grens=None, **args):
    """voer_uit met een harde grens op de totale duur. De controle loopt in een daemon-thread: hangt ze, dan krijgt de ronde na
    'grens' seconden een time-out als uitslag, en de thread houdt het afsluiten van de werker niet tegen."""
    grens = grens_voor(timeout) if grens is None else float(grens)
    uit = []
    th = threading.Thread(target=lambda: uit.append(voer_uit(soort, timeout=timeout, **args)), name="bewaking-controle", daemon=True)
    th.start()
    th.join(grens)
    if uit:
        return uit[0]
    return Uitslag(False, None, f"time-out: geen volledig antwoord binnen {grens:.0f} s", None)
