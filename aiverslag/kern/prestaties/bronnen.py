# kern/prestaties/bronnen.py — ext54: de lezers van de prestaties, één per bron, allemaal met dezelfde vorm:
#   lees_<bron>(toestel, cache, deadline) → een Lezing (zie _lezing): ok, fout en soort_fout, ms (het eerste verzoek), t (het echte
#   leesmoment van de tellers), onvolledig (deadline gehaald: wat er is, klopt), info, cpu/mem/gpu/vram/clients, schijven, poorten
#   (ruwe tellers: de tempo's rekent de kern), delen, cache (gaat naar prs_teller en komt de volgende ronde terug) en extra.
#   snmp      eigen SNMP-toestellen (kern.snmp, v2c of v3): systeemgroep, UCD of HOST-RESOURCES (cpu, geheugen, schijven), IF-MIB;
#             de vaste kolommen van de interfaces één keer per uur, de tellers elke ronde; SNMPv3: de engineID gepind
#   opnsense  de firewall via de API (kern.bronnen.opnsense.vraag, snake_case eerst): geheugen zonder de ZFS-ARC, schijven, CPU uit
#             de kop van top, bytes per interface, gateways (dpinger: vertraging, jitter, verlies)
#   pve       Proxmox: één GET /cluster/resources met PVE_TOKEN, pas na de controle van de vingerafdruk van het certificaat (V5_PVE_PIN
#             of bij het eerste contact onthouden); een geweigerd token wordt een uur (401) of een dag (403) niet opnieuw gestuurd
#   lokaal    deze server: CPU uit cgroup v2 (anders psutil), geheugen, echte partities, GPU (nvidia-smi via ext18), netwerkkaarten
#   omada     de AP's: de momentopname die de netwerkronde in net_apparaat schreef, zonder eigen verzoek
# Een lezer werpt nooit voor een fout van het toestel (dan ok False met een soort_fout); alleen een programmeerfout gaat door. Tekst van
# een toestel gaat altijd door schoon_tekst: geen regeleinden, besturings- of bidi-tekens in meldingen, logs en prompts. Geen community,
# wachtwoord of token in een fouttekst, in extra of in de cache.
import os
import re
import ssl
import json
import time
import socket
import shutil
import hashlib
import ipaddress
import http.client
import urllib.parse

from .. import E, EI, EF

VERSIE = "54.0"
UUR = 3600
UA = "AI-verslag/54"
MAX_BYTES = 8 * 1024 * 1024
MAX_SCHIJVEN = 64
MAX_DELEN = 500
MAX_NICS = 64
CGROUP = "/sys/fs/cgroup"
SOORTEN_FOUT = ("timeout", "onbereikbaar", "auth", "config", "protocol", "toestel", "recht")
_OVERSLAAN = re.compile(r"^(lo\d*|veth.*|docker.*|br-.*|virbr.*)$")
_SYSTEEM = ("/boot", "/run", "/dev", "/sys", "/proc", "/snap", "/tmp", "/var/lib/docker/")
_SYSTEEM_FS = {"tmpfs", "devtmpfs", "devfs", "proc", "sysfs", "overlay", "squashfs", "fdescfs", "procfs", "cgroup", "cgroup2"}


# ---------------------------------------------------------------- tekst en getallen van een toestel
_TABEL = {c: None for c in [*range(0x00, 0x20), 0x7F, *range(0x80, 0xA0), *range(0x200B, 0x2010), *range(0x202A, 0x202F),
                            *range(0x2066, 0x206A), 0x061C, 0x2060, 0xFEFF, *range(0xD800, 0xE000)]}
_TABEL.update({c: " " for c in (0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x1C, 0x1D, 0x1E, 0x1F, 0x85, 0x2028, 0x2029)})


def schoon_tekst(s, n=64):
    """Tekst van een toestel, veilig om te tonen, te loggen en te melden: bytes als UTF-8 (fouten vervangen); regeleinden en tabs
    worden een spatie; de andere besturingstekens (C0, C1), de onzichtbare en bidi-tekens (U+200B–U+200F, U+202A–U+202E, U+2060,
    U+2066–U+2069, U+FEFF) en losse surrogaten vallen weg; witruimte samengevoegd; hoogstens n tekens. None blijft None."""
    if s is None:
        return None
    if isinstance(s, (bytes, bytearray, memoryview)):
        s = bytes(s).decode("utf-8", "replace")
    s = " ".join(str(s).translate(_TABEL).split())
    return s[:max(0, int(n))].rstrip()


def _int(x):
    """Geheel getal uit een waarde van een toestel (int, float of tekst); bool, nan en de rest → None."""
    if isinstance(x, bool) or x is None:
        return None
    if isinstance(x, int):
        return x
    try:
        f = float(str(x).strip())
    except (TypeError, ValueError):
        return None
    return int(f) if f == f and abs(f) != float("inf") else None


def _num(x):
    """Getal uit een API-waarde: 12, 12.5, '12.5', '0.0 %', '1.2 ms'; al het andere (ook '~' van dpinger) → None."""
    if isinstance(x, bool) or x is None:
        return None
    if isinstance(x, (int, float)):
        return float(x) if x == x and abs(x) != float("inf") else None
    m = re.match(r"\s*(-?\d+(?:\.\d+)?)", str(x)[:40])
    return float(m.group(1)) if m else None


def _pct(v):
    """Een percentage, begrensd op 0–100 en afgerond; None blijft None."""
    return None if v is None else round(min(100.0, max(0.0, float(v))), 2)


def _deel(a, b):
    """a/b·100, alleen met b > 0 en a ≥ 0."""
    return _pct(a / b * 100.0) if a is not None and b and b > 0 and a >= 0 else None


def _bytes(s):
    """'28G', '4.2 GiB', '512M' → bytes (machten van 1024); een kaal getal is ambigu (blokken?) → None."""
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGTP])i?B?\s*", str(s or "")[:40], re.I)
    return int(float(m.group(1)) * 1024 ** ("KMGTP".index(m.group(2).upper()) + 1)) if m else None


def _systeem(mount, fs=""):
    """Een systeem-, boot- of RAM-schijf (data False): /boot*, /run*, /dev*, /sys*, /proc*, /snap*, /tmp*, /var/lib/docker/*, tmpfs …"""
    m = str(mount or "")
    return m.startswith(_SYSTEEM) or str(fs or "").lower() in _SYSTEEM_FS


def _lezing(**kw):
    """Een Lezing met alle sleutels; kw vult aan (info wordt samengevoegd)."""
    lz = {"ok": False, "fout": None, "soort_fout": None, "ms": None, "t": time.time(), "onvolledig": False,
          "info": {"descr": None, "naam": None, "soort": None, "uptime_s": None, "uptime_bron": None, "engine": None, "vingerafdruk": ""},
          "cpu": None, "mem": None, "mem_drempel": False, "gpu": None, "vram": None, "clients": None, "schijven": [], "poorten": [],
          "delen": [], "cache": {}, "extra": {}}
    info = kw.pop("info", None)
    lz.update(kw)
    if info:
        lz["info"].update(info)
    return lz


def _fout(soort, tekst, cache, **kw):
    """Een mislukte lezing. De cache gaat ongewijzigd terug: een pin (engineID, certificaat) of een terugval mag niet verloren gaan."""
    return _lezing(ok=False, soort_fout=soort if soort in SOORTEN_FOUT else "protocol", fout=schoon_tekst(tekst, 300), cache=cache, **kw)


def _poort(sleutel, naam, **kw):
    p = {"poort": sleutel, "idx": None, "naam": naam, "alias": None, "type": None, "status": "?", "mbit": None, "in_oct": None,
         "uit_oct": None, "bits": 64, "in_fout": None, "uit_fout": None, "in_weg": None, "uit_weg": None}
    p.update(kw)
    return p


def _deel_rij(deel, soort, naam, **kw):
    d = {"deel": deel, "soort": soort, "naam": naam, "status": None, "cpu": None, "mem": None, "schijf": None, "in_oct": None,
         "uit_oct": None, "ms": None, "jitter": None, "verlies": None, "belasting": None, "aantal": None}
    d.update(kw)
    return d


def _uniek(sleutel, gezien, idx):
    """Een sleutel die nog niet gebruikt is (twee poorten met dezelfde ifName: de tweede krijgt #ifIndex erbij)."""
    if sleutel in gezien:
        sleutel = f"{sleutel[:56]}#{idx}"
    gezien.add(sleutel)
    return sleutel


# ---------------------------------------------------------------- SNMP
SYSDESCR, SYSOBJECTID, SYSUPTIME, SYSNAME = "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"
HR_UPTIME = "1.3.6.1.2.1.25.1.1.0"
IFNUMBER = "1.3.6.1.2.1.2.1.0"
UCD = "1.3.6.1.4.1.2021"
UCD_IDLE, UCD_TOTAAL, UCD_VRIJ, UCD_BUFFER, UCD_CACHE = (UCD + s for s in (".11.11.0", ".4.5.0", ".4.6.0", ".4.14.0", ".4.15.0"))
SYSTEEMGROEP = [SYSDESCR, SYSOBJECTID, SYSUPTIME, SYSNAME, HR_UPTIME, IFNUMBER, UCD_IDLE, UCD_TOTAAL, UCD_VRIJ, UCD_BUFFER, UCD_CACHE]
HR_CPU = "1.3.6.1.2.1.25.3.3.1.2"
HR_OPSLAG = "1.3.6.1.2.1.25.2.3.1"                 # .2 type, .3 omschrijving, .4 eenheid, .5 grootte, .6 gebruikt
HR_RAM, HR_SCHIJF, HR_NETSCHIJF = "1.3.6.1.2.1.25.2.1.2", "1.3.6.1.2.1.25.2.1.4", "1.3.6.1.2.1.25.2.1.10"
IF, IFX = "1.3.6.1.2.1.2.2.1", "1.3.6.1.2.1.31.1.1.1"
VAST = (("descr", IF + ".2"), ("type", IF + ".3"), ("speed", IF + ".5"), ("naam", IFX + ".1"), ("hs", IFX + ".15"), ("alias", IFX + ".18"))
OPER = IF + ".8"
OCTETTEN = (("in_oct", IFX + ".6"), ("uit_oct", IFX + ".10"))
OCTETTEN_32 = (("in_oct", IF + ".10"), ("uit_oct", IF + ".16"))
FOUTTELLERS = (("in_fout", IF + ".14"), ("uit_fout", IF + ".20"), ("in_weg", IF + ".13"), ("uit_weg", IF + ".19"))
SNMP_SOORT = {"timeout": "timeout", "auth": "auth", "protocol": "protocol", "toestel": "protocol", "invoer": "config"}
OPER_STATUS = {1: "op", 2: "neer", 3: "test", 6: "neer", 7: "neer"}     # 6 notPresent, 7 lowerLayerDown; 4, 5 … → '?'
FABRIKANT = {"9": "cisco", "11": "hp", "311": "windows", "2636": "juniper", "4526": "netgear", "6574": "synology", "8072": "net-snmp",
             "11863": "tp-link", "14988": "mikrotik", "24681": "qnap", "41112": "ubiquiti"}
# een ZFS-systeem volgens sysDescr: TrueNAS SCALE ('…-production+truenas') en CORE ('TRUENAS'), FreeNAS, FreeBSD (ook OPNsense en
# pfSense; ZFS is daar de standaard) en een Proxmox-kernel ('6.8.12-4-pve'). De ARC staat in UCD noch in hrStorage bij de cache:
# ze telt als gebruikt geheugen en groeit tot bijna al het RAM, dus geen geheugendrempel (zoals bij lees_pve)
_ZFS = re.compile(r"truenas|freenas|freebsd|\d-pve\b", re.I)
_MAX32 = 4294967295


class _Instelling(Exception):
    """Een SNMP-instelling ontbreekt of klopt niet (soort 'config'); de tekst noemt alleen de naam van de instelling."""


def _u32(x):
    """hrStorageSize/Used zijn Integer32: boven 2^31 komen ze negatief binnen → ongetekend lezen."""
    v = _int(x)
    return v + 2 ** 32 if v is not None and v < 0 else v


def _snmp_doel(toestel, ip):
    from .. import snmp
    poort = _int(toestel.get("poort")) or 161
    if str(toestel.get("versie") or "2c").strip().lower().lstrip("v") != "3":
        com = E("V5_SNMP_COMMUNITY", "")
        if not com:
            raise _Instelling("community niet ingesteld (V5_SNMP_COMMUNITY)")
        return snmp.Doel(ip, poort, "2c", community=com)
    gebruiker = E("V5_SNMP_GEBRUIKER", "")
    if not gebruiker:
        raise _Instelling("SNMPv3-gebruiker niet ingesteld (V5_SNMP_GEBRUIKER)")
    ww_auth, ww_priv = E("V5_SNMP_AUTHPASS", ""), E("V5_SNMP_PRIVPASS", "")
    priv = str(E("V5_SNMP_PRIVPROT", "AES") or "").strip()
    if ww_priv and not ww_auth:
        raise _Instelling("V5_SNMP_PRIVPASS zonder V5_SNMP_AUTHPASS: privacy vraagt authenticatie (SNMPv3)")
    auth = E("V5_SNMP_AUTHPROT", "SHA") if ww_auth else None
    priv = priv if ww_priv and priv not in ("", "-") else None
    return snmp.Doel(ip, poort, "3", gebruiker=gebruiker, auth=auth, auth_wachtwoord=ww_auth or None, priv=priv,
                     priv_wachtwoord=ww_priv if priv else None)


def _los_op(adres, poort):
    """Het adres één keer per ronde opzoeken (het eerste resultaat); de sessie krijgt het IP, zodat een naam binnen een lezing niet
    van toestel kan wisselen. Werpt _Instelling of OSError."""
    a = str(adres or "").strip()
    if a.startswith("[") and a.endswith("]"):
        a = a[1:-1]
    if not a:
        raise _Instelling("geen adres (V5_SNMP_TOESTELLEN)")
    try:
        return str(ipaddress.ip_address(a))
    except ValueError:
        pass
    try:
        return socket.getaddrinfo(a, poort, 0, socket.SOCK_DGRAM)[0][4][0]
    except UnicodeError:
        raise _Instelling("ongeldig adres (V5_SNMP_TOESTELLEN)") from None


class _Snmp:
    """Eén SNMP-lezing onder een deadline: een stap alleen als er nog tijd is (geschat uit de traagste walk tot nu), en de timeout
    van de sessie nooit langer dan wat er rest. walk() kent zelf geen deadline: tussen de kolommen wordt gekeken. afgekapt telt de
    kolommen die niet tot het einde gelezen zijn: zo'n vaste kolom gaat niet voor een uur in de cache."""

    def __init__(self, s, deadline, timeout):
        self.s, self.deadline, self.timeout = s, deadline, timeout
        self.duur, self.reden, self.stop, self.fouten, self.afgekapt = 0.0, None, False, [], 0

    def tijd(self, uitwisselingen=1):
        """Nog tijd voor een stap? Zet dan de timeout zo dat `uitwisselingen` keer alle pogingen (plus de marge van get()) binnen de
        rest passen (SNMPv3 bij het eerste verzoek: de engine-ontdekking en het verzoek)."""
        if self.stop:
            return False
        rest = self.deadline - time.time()
        if rest < max(0.3, 1.5 * self.duur):
            self.stop, self.reden = True, self.reden or "deadline"
            return False
        self.s.timeout = max(0.2, min(self.timeout, rest / (uitwisselingen * self.s.pogingen + 1)))
        return True

    def kolom(self, wortel, max_rijen=2000):
        """{index: waarde} van één kolom (index = de laatste boog), {} als ze ontbreekt, None als er geen tijd meer is of de kolom
        een fout gaf. Een time-out of een auth-fout stopt de lezing; een fout van het toestel slaat alleen deze kolom over."""
        from .. import snmp
        if not self.tijd():
            return None
        t0 = time.time()
        try:
            rijen = self.s.walk(wortel, max_rijen=max_rijen, max_rep=25)
        except snmp.SnmpFout as ex:
            self.duur = max(self.duur, time.time() - t0)
            if ex.soort in ("timeout", "auth"):
                self.stop, self.reden = True, self.reden or ex.tekst
            else:
                self.fouten.append(ex.tekst)
            return None
        self.duur = max(self.duur, time.time() - t0)
        if self.s.afgekapt and len(rijen) < max_rijen:       # een time-out na de eerste rijen (niet de grens max_rijen)
            self.afgekapt += 1
            self.reden = self.reden or "een kolom is niet tot het einde gelezen"
        uit, n = {}, len(wortel) + 1
        for oid, w in rijen:
            i = _int(oid[n:]) if oid[n:].isdigit() else None
            if i is not None:
                uit[i] = w
        return uit

    # ---- HOST-RESOURCES: opslag (geheugen zonder UCD, schijven)
    def opslag(self, cache):
        """[(index, type, omschrijving, eenheid, grootte, gebruikt)] uit hrStorageTable, of None (geen tijd). Type, omschrijving en
        eenheid één keer per uur (of als de rijen veranderen); grootte en gebruikt elke ronde. Is een van die drie afgekapt, dan
        deze ronde de vorige rijen (zelfde indexen) of wat er is, met t 0: de volgende ronde leest ze opnieuw."""
        gebruikt = self.kolom(HR_OPSLAG + ".6")
        if not gebruikt:
            return None if gebruikt is None else []
        st, nu = cache.get("opslag"), time.time()
        oud = st if _rijen_ok(st, 4) and {r[0] for r in st["rijen"]} == set(gebruikt) else None
        if not (oud and nu - (_num(oud.get("t")) or 0) < UUR):
            n0 = self.afgekapt
            typ, descr, eenheid = (self.kolom(HR_OPSLAG + k) for k in (".2", ".3", ".4"))
            if typ is None or descr is None or eenheid is None:
                return None
            if self.afgekapt > n0 and oud:
                st = dict(oud, t=0)
            else:
                st = {"t": 0 if self.afgekapt > n0 else nu,
                      "rijen": [[i, str(typ.get(i) or ""), schoon_tekst(descr.get(i), 64) or f"opslag {i}", _int(eenheid.get(i))]
                                for i in sorted(gebruikt)]}
            cache["opslag"] = st
        grootte = self.kolom(HR_OPSLAG + ".5")
        if grootte is None:
            return None
        return [(i, t, d, e, _u32(grootte.get(i)), _u32(gebruikt.get(i))) for i, t, d, e in st["rijen"]]

    # ---- IF-MIB
    def poorten(self, cache, ifnummer, max_poorten):
        """(poorten, totaal na het filter, leesmoment) of None (geen tijd voor de vaste kolommen en nog geen cache). Is een vaste
        kolom afgekapt (een verloren GETBULK halverwege), dan deze ronde de vorige cache (zelfde ifNumber) of wat er is, met t 0: de
        volgende ronde leest opnieuw, en een poort wisselt niet een uur lang van sleutel (ifName → ifDescr)."""
        st, nu = cache.get("ifs"), time.time()
        if not _rijen_ok(st, 7):
            st = None
        if not (st and nu - (_num(st.get("t")) or 0) < UUR and st.get("n") == ifnummer):
            kol, n0 = {}, self.afgekapt
            for k, oid in VAST:
                kol[k] = self.kolom(oid)
                if self.stop:
                    break
            if not self.stop:
                if self.afgekapt > n0 and st and st.get("n") == ifnummer:
                    st = dict(st, t=0)
                else:
                    idx = sorted(set(kol["descr"] or {}) | set(kol["naam"] or {}))
                    g = lambda k, i: (kol[k] or {}).get(i)      # noqa: E731
                    st = {"t": 0 if self.afgekapt > n0 else nu, "n": ifnummer,
                          "rijen": [[i, schoon_tekst(g("descr", i), 64) or None, _int(g("type", i)), _int(g("speed", i)),
                                     schoon_tekst(g("naam", i), 64) or None, _int(g("hs", i)), schoon_tekst(g("alias", i), 64) or None]
                                    for i in idx]}
                cache["ifs"] = st
        if self.stop or not st:
            return None
        gekozen, gezien, pos = [], set(), 0
        for n, (i, descr, typ, speed, naam, hs, alias) in enumerate(st["rijen"]):
            nm = naam or descr or f"if{i}"
            if typ == 24 or _OVERSLAAN.match(nm):
                continue
            gekozen.append((i, _uniek(nm, gezien, i), descr, typ, speed, hs, alias))
            pos = n
        totaal = len(gekozen)
        gekozen = gekozen[:max_poorten]
        if not gekozen:
            return [], totaal, None
        if totaal > len(gekozen):
            pos = next(n for n, r in enumerate(st["rijen"]) if r[0] == gekozen[-1][0])
        grens = pos + 1 + 8                                   # rijen tot en met de laatste gekozen poort (plus wat speling)
        oper, bekend = self.kolom(OPER, grens), {r[0] for r in st["rijen"]}
        if oper is None and self.stop:
            return None                                       # geen enkele teller gelezen: liever geen poorten dan lege
        oper = oper or {}
        if any(i not in bekend for i in oper if i <= gekozen[-1][0]):
            st["t"] = 0                                       # een nieuwe interface met hetzelfde aantal: volgende ronde opnieuw
        t0 = time.time()
        w = {k: self.kolom(oid, grens) for k, oid in OCTETTEN}
        w32 = {}
        if any((w["in_oct"] or {}).get(r[0]) is None for r in gekozen) and not self.stop:
            w32 = {k: self.kolom(oid, grens) for k, oid in OCTETTEN_32}
        t1 = time.time()
        w.update({k: self.kolom(oid, grens) for k, oid in FOUTTELLERS})
        uit = []
        for i, sleutel, descr, typ, speed, hs, alias in gekozen:
            hc_in, hc_uit = (w["in_oct"] or {}).get(i), (w["uit_oct"] or {}).get(i)
            bits = 64
            if hc_in is None and hc_uit is None and ((w32.get("in_oct") or {}).get(i) is not None or (w32.get("uit_oct") or {}).get(i) is not None):
                hc_in, hc_uit, bits = (w32.get("in_oct") or {}).get(i), (w32.get("uit_oct") or {}).get(i), 32
            mbit = float(hs) if hs and hs > 0 else (speed / 1e6 if speed and 0 < speed < _MAX32 else None)
            uit.append(_poort(sleutel, descr or sleutel, idx=i, alias=alias, type=typ, status=OPER_STATUS.get(_int(oper.get(i)), "?"),
                              mbit=mbit, in_oct=_int(hc_in), uit_oct=_int(hc_uit), bits=bits,
                              **{k: _int((w[k] or {}).get(i)) for k, _ in FOUTTELLERS}))
        return uit, totaal, (t0 + t1) / 2


def _rijen_ok(st, n):
    """Is de vaste-kolommencache uit prs_teller bruikbaar ({"t", "rijen": [[index, …] × n]})? Anders opnieuw lezen."""
    return isinstance(st, dict) and isinstance(st.get("rijen"), list) and all(
        isinstance(r, list) and len(r) == n and isinstance(r[0], int) for r in st["rijen"])


def _engine_eerst(s):
    """SNMPv3: eerst alleen de engine-ontdekking (zonder gebruiker en zonder sleutel), zodat een toestel met een andere engineID
    geen enkel met de sleutel ondertekend verzoek krijgt. kern.snmp doet dat anders zelf bij het eerste get()."""
    s.ontdek()


def lees_snmp(toestel, cache, deadline):
    from .. import snmp
    cache = dict(cache or {})
    adres = str(toestel.get("adres") or "")
    versie = "3" if str(toestel.get("versie") or "2c").strip().lower().lstrip("v") == "3" else "2c"
    poort = _int(toestel.get("poort")) or 161
    try:
        ip = _los_op(adres, poort)
        doel = _snmp_doel(toestel, ip)
    except _Instelling as ex:
        return _fout("config", str(ex), cache)
    except snmp.SnmpFout as ex:
        return _fout(SNMP_SOORT.get(ex.soort, "protocol"), ex.tekst, cache)
    except OSError as ex:
        return _fout("onbereikbaar", f"naam {adres} niet op te zoeken ({type(ex).__name__})", cache)
    timeout = min(10.0, max(0.5, EF("V5_SNMP_TIMEOUT_S", 2.0)))
    max_poorten = max(1, min(512, EI("V5_SNMP_MAX_POORTEN", 128)))
    extra = {"niveau": doel.niveau if versie == "3" else "v2c"}
    if ip != adres.strip("[]"):
        extra["ip"] = ip
    s = snmp.Sessie(doel, timeout=timeout, pogingen=2)
    lz = _Snmp(s, deadline, timeout)
    try:
        if not lz.tijd(2 if versie == "3" else 1):
            return _fout("timeout", "geen tijd meer voor deze lezing", cache, extra=extra)
        try:
            pin = cache.get("engine")
            if versie == "3":
                _engine_eerst(s)
                if pin and (s.engine or {}).get("id") != pin:
                    return _fout("auth", "engineID veranderd (POST prestaties/koppel om opnieuw te koppelen)", cache,
                                 extra=dict(extra, engine=(s.engine or {}).get("id"), pin=pin))
            r = s.get(SYSTEEMGROEP)
        except snmp.SnmpFout as ex:
            tekst = ex.tekst + (" (SNMP uit, verkeerde community of firewall?)" if ex.soort == "timeout" and versie == "2c" else "")
            return _fout(SNMP_SOORT.get(ex.soort, "protocol"), tekst, cache, extra=extra)
        eid = (s.engine or {}).get("id") if versie == "3" else None
        if versie == "3":
            if pin and eid != pin:                            # de engine wisselde tijdens het verzoek (Report unknownEngineID)
                return _fout("auth", "engineID veranderd (POST prestaties/koppel om opnieuw te koppelen)", cache,
                             extra=dict(extra, engine=eid, pin=pin))
            cache["engine"] = pin or eid
        t, ms = time.time(), s.rtt_ms
        naam = schoon_tekst(r.get(SYSNAME), 64) or None
        oid = r.get(SYSOBJECTID) if isinstance(r.get(SYSOBJECTID), str) else ""
        hr_up, sys_up = _int(r.get(HR_UPTIME)), _int(r.get(SYSUPTIME))
        uptime, bron = (hr_up / 100.0, "host") if hr_up is not None else (sys_up / 100.0, "agent") if sys_up is not None else (None, None)
        uit = _lezing(ok=True, ms=ms, t=t, cache=cache, extra=extra,
                      info={"descr": schoon_tekst(r.get(SYSDESCR), 255) or None, "naam": naam,
                            "soort": FABRIKANT.get(oid.split(".")[6], "snmp") if oid.startswith("1.3.6.1.4.1.") and oid.count(".") >= 6 else "snmp",
                            "uptime_s": uptime, "uptime_bron": bron, "engine": eid, "vingerafdruk": f"{adres}|{versie}|{eid or naam or ''}"})
        # cpu: UCD ssCpuIdle, anders het gemiddelde van hrProcessorLoad
        idle = _int(r.get(UCD_IDLE))
        if idle is not None and 0 <= idle <= 100:
            uit["cpu"] = _pct(100 - idle)
        else:
            last = [v for v in (_int(x) for x in (lz.kolom(HR_CPU, 1024) or {}).values()) if v is not None and 0 <= v <= 100]
            uit["cpu"] = _pct(sum(last) / len(last)) if last else None
        # geheugen: UCD zonder buffers en cache; anders hrStorage RAM (min 'Cached memory' en 'Memory buffers' als die er zijn)
        tot, vrij, buf, cac = (_int(r.get(k)) for k in (UCD_TOTAAL, UCD_VRIJ, UCD_BUFFER, UCD_CACHE))
        if tot and tot > 0 and vrij is not None and vrij >= 0:
            uit["mem"] = _pct((tot - vrij - (buf or 0) - (cac or 0)) / tot * 100.0)
            uit["mem_drempel"] = buf is not None or cac is not None
        rijen = lz.opslag(cache)
        if rijen and uit["mem"] is None:
            ram = [x for x in rijen if x[1] == HR_RAM and x[3] and x[3] > 0 and x[4] and x[4] > 0 and x[5] is not None]
            if ram:
                _, _, _, e, grootte, gebruikt = ram[0]
                af = [x[3] * x[5] for x in rijen if str(x[2]).lower() in ("cached memory", "memory buffers") and x[3] and x[3] > 0
                      and x[5] is not None and x[5] >= 0]
                uit["mem"] = _pct((e * gebruikt - sum(af)) / (e * grootte) * 100.0)
                uit["mem_drempel"] = bool(af)
        if uit["mem_drempel"] and _ZFS.search(str(uit["info"]["descr"] or "")):
            uit["mem_drempel"], extra["mem_noot"] = False, "geheugen met de ZFS-ARC (telt als gebruikt), geen drempel"
        for i, typ, descr, e, grootte, gebruikt in rijen or []:
            if typ not in (HR_SCHIJF, HR_NETSCHIJF) or not grootte or grootte <= 0 or gebruikt is None or not 0 <= gebruikt <= grootte:
                continue
            if len(uit["schijven"]) < MAX_SCHIJVEN:
                uit["schijven"].append({"sleutel": _uniek(descr, {x["sleutel"] for x in uit["schijven"]}, i), "naam": descr,
                                        "pct": _pct(gebruikt / grootte * 100.0), "tot": grootte * e if e and e > 0 else None,
                                        "data": not _systeem(descr)})
        p = lz.poorten(cache, _int(r.get(IFNUMBER)), max_poorten)
        if p is not None:
            uit["poorten"], totaal, t_tel = p
            if t_tel:
                uit["t"] = t_tel
            if totaal > len(uit["poorten"]):
                extra["poorten_totaal"] = totaal
        if lz.reden:
            uit["onvolledig"], extra["onvolledig"] = True, schoon_tekst(lz.reden, 200)
        if lz.fouten:
            extra["fouten"] = [schoon_tekst(f, 120) for f in lz.fouten[:5]]
        return uit
    finally:
        s.sluit()


# ---------------------------------------------------------------- OPNsense (API)
# (naam, paden, recht): het recht zoals het in System › Access › Users heet (de ACL.xml van OPNsense 25.x: system_resources en
# system_disk onder 'Lobby: Dashboard', activity onder 'Diagnostics: System Activity', traffic onder 'Reporting: Traffic')
OPN_STAPPEN = (("bronnen", [("/api/diagnostics/system/system_resources", "/api/diagnostics/system/systemResources")], "Lobby: Dashboard"),
               ("activiteit", [("/api/diagnostics/activity/get_activity", "/api/diagnostics/activity/getActivity")],
                "Diagnostics: System Activity"),
               ("verkeer", ["/api/diagnostics/traffic/interface"], "Reporting: Traffic"),
               ("schijven", [("/api/diagnostics/system/system_disk", "/api/diagnostics/system/systemDisk")], "Lobby: Dashboard"),
               ("gateways", ["/api/routes/gateway/status"], "System: Gateways"))
_OPN_NIET = re.compile(r"^(lo|pflog|pfsync|enc)\d*$")


def _opn_bronnen(uit, d):
    mem = d.get("memory") if isinstance(d, dict) else None
    if isinstance(mem, dict):
        tot, used, arc = _num(mem.get("total")), _num(mem.get("used")), _num(mem.get("arc"))
        if tot and tot > 0 and used is not None:
            uit["mem"], uit["mem_drempel"] = _pct((used - (arc or 0)) / tot * 100.0), True


def _opn_activiteit(uit, d):
    kop = d.get("headers") if isinstance(d, dict) else None
    kop = " ".join(str(x) for x in kop[:12]) if isinstance(kop, list) else str(kop or "")
    m = re.search(r"([\d.]+)% idle", kop)
    if m and _num(m.group(1)) is not None:
        uit["cpu"] = _pct(100.0 - _num(m.group(1)))
    m = re.search(r"up (\d+)\+(\d+):(\d+):(\d+)", kop)
    if m:
        d_, h, mi, s = map(int, m.groups())
        uit["info"]["uptime_s"], uit["info"]["uptime_bron"] = float(((d_ * 24 + h) * 60 + mi) * 60 + s), "host"


def _opn_verkeer(uit, d):
    ifs = d.get("interfaces") if isinstance(d, dict) else None
    gezien = set()
    for k, v in sorted(ifs.items()) if isinstance(ifs, dict) else []:
        if not isinstance(v, dict) or len(uit["poorten"]) >= MAX_NICS:
            continue
        nm = schoon_tekst(v.get("device") or k, 64)
        if not nm or _OPN_NIET.match(nm) or _OVERSLAAN.match(nm):
            continue
        rx = tx = None
        for kk, w in v.items():                            # zoals ext2.col_traffic: elke 'byte'-sleutel per richting opgeteld
            lk, n = str(kk).lower(), _int(w)
            if "byte" not in lk or n is None:
                continue
            if "receiv" in lk or "input" in lk or lk.endswith(" in"):
                rx = (rx or 0) + n
            elif "transmit" in lk or "sent" in lk or "output" in lk or lk.endswith(" out"):
                tx = (tx or 0) + n
        st = str(v.get("status") or "").lower()
        uit["poorten"].append(_poort(_uniek(nm, gezien, k), nm, alias=schoon_tekst(v.get("name") or k, 64) or None,
                                     status="op" if st in ("up", "active") else "neer" if st in ("down", "no carrier") else "?",
                                     in_oct=rx, uit_oct=tx, bits=64))


def _opn_schijven(uit, d):
    rijen = d.get("devices") if isinstance(d, dict) else None
    for x in rijen if isinstance(rijen, list) else []:
        if not isinstance(x, dict) or len(uit["schijven"]) >= MAX_SCHIJVEN:
            continue
        mp, pct = schoon_tekst(x.get("mountpoint") or x.get("device"), 64), _num(x.get("used_pct"))
        if not mp or pct is None:
            continue
        uit["schijven"].append({"sleutel": _uniek(mp, {s["sleutel"] for s in uit["schijven"]}, x.get("device")), "naam": mp,
                                "pct": _pct(pct), "tot": _bytes(x.get("size") or x.get("blocks")),
                                "data": not (mp.startswith("/boot") or str(x.get("type") or "").lower() in ("tmpfs", "devfs"))})


def _opn_gateways(uit, d):
    items = d.get("items") if isinstance(d, dict) else None
    items = list(items.values()) if isinstance(items, dict) else items if isinstance(items, list) else []
    for g in items[:32]:
        if not isinstance(g, dict) or not g.get("name"):
            continue
        nm = schoon_tekst(g.get("name"), 64)
        uit["delen"].append(_deel_rij(f"gw:{nm}", "gateway", nm, status=schoon_tekst(g.get("status_translated") or g.get("status"), 32) or None,
                                      ms=_num(g.get("delay")), jitter=_num(g.get("stddev")), verlies=_num(g.get("loss"))))


_OPN_VERWERK = {"bronnen": _opn_bronnen, "activiteit": _opn_activiteit, "verkeer": _opn_verkeer, "schijven": _opn_schijven,
                "gateways": _opn_gateways}


def lees_opnsense(toestel, cache, deadline):
    cache = dict(cache or {})
    if not (E("OPN_URL") and E("OPN_KEY") and E("OPN_SECRET")):
        return _fout("config", "OPNsense-API niet ingesteld (OPN_URL, OPN_KEY en OPN_SECRET)", cache)
    from ..bronnen import opnsense as o
    adres = str(toestel.get("adres") or urllib.parse.urlsplit(E("OPN_URL", "")).hostname or "")
    uit = _lezing(cache=cache, info={"descr": "OPNsense", "soort": "opnsense", "vingerafdruk": f"{adres}||opnsense"})
    fouten, gelezen = {}, 0
    for naam, paden, recht in OPN_STAPPEN:
        rest = deadline - time.time()
        if rest < 1.0:
            uit["onvolledig"], uit["extra"]["onvolledig"] = True, "deadline"
            break
        t0 = time.time()
        try:
            a = o.vraag(paden, timeout=min(8.0, rest), recht=recht)
        except o.GeenRecht as ex:                          # 403: met de tip (welk recht, en waar het toe te voegen); 401 is de sleutel zelf
            fouten[naam] = ("recht", f"{ex}. {ex.tip}" if ex.tip and ex.http == 403 else str(ex))
            continue
        except o.Onbereikbaar as ex:                       # de firewall antwoordt niet: de volgende vier ook niet proberen
            fouten[naam] = ("onbereikbaar", str(ex))
            if time.time() >= deadline - 0.5:              # de time-out van deze oproep was de deadline zelf
                uit["onvolledig"], uit["extra"]["onvolledig"] = True, "deadline"
            break
        except o.BronFout as ex:
            fouten[naam] = ("protocol", str(ex))
            continue
        gelezen += 1
        if uit["ms"] is None:
            uit["ms"] = float(a.ms)
        if naam == "verkeer":
            uit["t"] = (t0 + time.time()) / 2
        _OPN_VERWERK[naam](uit, a.data)
    if fouten:
        uit["extra"]["fouten"] = {k: f"{s}: {schoon_tekst(v, 160)}" for k, (s, v) in fouten.items()}
    if not gelezen:
        soorten = [s for s, _ in fouten.values()]
        soort = next((s for s in ("onbereikbaar", "recht", "protocol") if s in soorten), "timeout")
        tekst = next((v for s, v in fouten.values() if s == soort), "geen tijd meer voor deze lezing")
        return _fout(soort, tekst, cache, extra=uit["extra"], onvolledig=uit["onvolledig"])
    uit["ok"] = True
    return uit


# ---------------------------------------------------------------- Proxmox (eigen client, certificaat gepind)
class _PinAnders(Exception):
    def __init__(self, fp):
        super().__init__("vingerafdruk anders")
        self.fp = fp


class _TeGroot(Exception):
    pass


def _pve_context():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                       # het vertrouwen komt van de vingerafdruk, niet van een CA (zoals Omada)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _pve_lees(r, tot):
    """De body in stukken, met de deadline en een grootte-grens (een socket-timeout geldt per leesbeurt, niet voor het geheel)."""
    delen, n = [], 0
    while True:
        if time.time() > tot:
            raise TimeoutError("deadline")
        b = r.read1(65536)
        if not b:
            return b"".join(delen)
        delen.append(b)
        n += len(b)
        if n > MAX_BYTES:
            raise _TeGroot()


def _pve_rij(x, eigen):
    soort, status = str(x.get("type") or ""), schoon_tekst(x.get("status"), 32) or None
    deel = schoon_tekst(x.get("id"), 80)
    if not deel:
        return None
    if soort == "node":
        return _deel_rij(deel, "node", schoon_tekst(x.get("node"), 64) or deel, status=status, cpu=eigen["cpu"], mem=eigen["mem"],
                         schijf=_deel(_num(x.get("disk")), _num(x.get("maxdisk"))))
    if soort in ("qemu", "lxc"):
        d = _deel_rij(deel, soort, schoon_tekst(x.get("name") or x.get("vmid"), 64) or deel, status=status)
        if str(x.get("status") or "") == "running":
            cpu = _num(x.get("cpu"))
            d.update(cpu=_pct(min(100.0, cpu * 100.0)) if cpu is not None and cpu >= 0 else None,
                     mem=_deel(_num(x.get("mem")), _num(x.get("maxmem"))),
                     schijf=None if soort == "qemu" else _deel(_num(x.get("disk")), _num(x.get("maxdisk"))),   # qemu: de API zegt altijd 0
                     in_oct=_int(x.get("netin")), uit_oct=_int(x.get("netout")))
        return d
    if soort == "storage":
        return _deel_rij(deel, "opslag", schoon_tekst(x.get("storage"), 64) or deel, status=status,
                         schijf=_deel(_num(x.get("disk")), _num(x.get("maxdisk"))))
    return None


def lees_pve(toestel, cache, deadline):
    from ..netwerk import omada
    cache = dict(cache or {})
    url, token = (E("PVE_URL", "") or "").strip().rstrip("/"), E("PVE_TOKEN", "") or ""
    if not (url and token):
        return _fout("config", "Proxmox niet ingesteld (PVE_URL en PVE_TOKEN)", cache)
    try:
        u = urllib.parse.urlsplit(url)
        host, poort = u.hostname, u.port or 443
    except ValueError:
        u, host, poort = None, None, None
    if u is None or u.scheme != "https" or not host:
        return _fout("config", "PVE_URL moet https://<host>:8006 zijn (het token gaat alleen over TLS)", cache)
    if not re.fullmatch(r"[\x21-\x7e]{1,512}", token):            # anders zet http.client het token in zijn foutmelding
        return _fout("config", "PVE_TOKEN bevat spaties of ongeldige tekens (verwacht gebruiker@realm!naam=geheim)", cache)
    vast = None
    if E("V5_PVE_PIN"):
        vast = omada.norm_fp(E("V5_PVE_PIN"))
        if not vast:
            return _fout("config", "V5_PVE_PIN is geen geldige SHA-256-vingerafdruk (AB:CD:… of SHA256:<base64>)", cache)
    merk = hashlib.sha256((url + token).encode()).hexdigest()[:12]
    tv, nu = cache.get("terugval"), time.time()
    if isinstance(tv, dict) and tv.get("merk") == merk and nu < (_num(tv.get("tot")) or 0):
        return _fout("auth", tv.get("fout") or "token geweigerd (zie Stappenplan)", cache,
                     extra={"terugval_tot": tv.get("tot"), "http": tv.get("http"), "pin": vast or cache.get("pin")})
    cache.pop("terugval", None)                            # verlopen, of een ander token of adres: opnieuw proberen
    if deadline - nu < 0.5:
        return _fout("timeout", "geen tijd meer voor deze lezing", cache)
    verwacht, gezien = vast or cache.get("pin"), {}

    def controle(fp):
        gezien["fp"] = fp
        if verwacht and fp != verwacht:
            raise _PinAnders(fp)

    extra = {"pin": verwacht, "pin_bron": "V5_PVE_PIN" if vast else "tofu"}
    c = omada._PinVerbinding(host, poort, context=_pve_context(), timeout=min(8.0, deadline - nu), controle=controle)
    try:
        c.connect()                                        # TLS en de vingerafdruk, vóór er een token over de lijn gaat
        if not verwacht:
            cache["pin"] = extra["pin"] = gezien["fp"]     # TOFU: het eerste contact geldt voortaan
        t0 = time.perf_counter()
        c.request("GET", (u.path or "").rstrip("/") + "/api2/json/cluster/resources",
                  headers={"Authorization": f"PVEAPIToken={token}", "Accept": "application/json", "User-Agent": UA})
        r = c.getresponse()
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        ruw = _pve_lees(r, deadline)
    except _PinAnders as ex:
        # de aangeboden vingerafdruk in de tekst: vergelijk ze met de webinterface van Proxmox (node › Systeem › Certificaten) vóór je
        # opnieuw koppelt; een vingerafdruk is geen geheim
        tekst = (f"certificaat van Proxmox klopt niet met V5_PVE_PIN (aangeboden SHA-256 {ex.fp})" if vast else
                 f"certificaat van Proxmox veranderd (POST prestaties/koppel): nieuw SHA-256 {ex.fp}; vergelijk met Proxmox › node › "
                 "Systeem › Certificaten vóór je opnieuw koppelt, of zet hem als V5_PVE_PIN")
        return _fout("auth", tekst, cache, extra=dict(extra, nieuw=ex.fp))
    except (socket.timeout, TimeoutError):
        return _fout("timeout", "Proxmox antwoordt niet op tijd", cache, extra=extra)
    except ssl.SSLError as ex:
        return _fout("protocol", f"TLS-fout met Proxmox ({ex.reason or type(ex).__name__})", cache, extra=extra)
    except _TeGroot:
        return _fout("protocol", f"antwoord van Proxmox groter dan {MAX_BYTES // 1048576} MB", cache, extra=extra)
    except (OSError, http.client.HTTPException) as ex:
        return _fout("onbereikbaar", f"Proxmox {host}:{poort} niet bereikbaar ({type(ex).__name__})", cache, extra=extra)
    finally:
        c.close()
    if r.status in (401, 403):
        tekst = "token geweigerd (zie Stappenplan)" if r.status == 401 else "token geweigerd: onvoldoende rechten (HTTP 403, zie Stappenplan)"
        tot = time.time() + (UUR if r.status == 401 else 24 * UUR)
        cache["terugval"] = {"tot": tot, "merk": merk, "http": r.status, "fout": tekst}
        return _fout("auth", tekst, cache, ms=ms, extra=dict(extra, terugval_tot=tot, http=r.status))
    if r.status >= 400:
        return _fout("protocol", f"HTTP {r.status} van Proxmox", cache, ms=ms, extra=extra)
    try:
        data = json.loads(ruw.decode("utf-8", "replace")).get("data")
    except (ValueError, AttributeError):
        data = None
    if not isinstance(data, list):
        return _fout("protocol", "onverwacht antwoord van Proxmox (geen data-lijst)", cache, ms=ms, extra=extra)
    rijen = sorted((x for x in data if isinstance(x, dict)), key=lambda x: str(x.get("id") or ""))
    # /cluster/resources mag elk token (nooit 403): zonder eigen rechten (Privilege Separation, de rol alleen op de gebruiker) komen
    # alleen de nodes terug, zonder cijfers (geen maxcpu/maxmem), en geen VM's, containers of opslag. Geen terugval: het recht kan
    # op hetzelfde token bijkomen. De tekst begint niet met 'token geweigerd' (dan raadt het Stappenplan een nieuw token aan).
    nodes = [x for x in rijen if x.get("type") == "node"]
    if nodes and not any("maxcpu" in x or "maxmem" in x for x in nodes) and not any(x.get("type") in ("qemu", "lxc", "storage") for x in rijen):
        return _fout("recht", "het token ziet geen cijfers (Sys.Audit/VM.Audit ontbreken): geef het token zelf de rol PVEAuditor op / "
                     "(Datacenter › Permissions › Add › API Token Permission) of maak het zonder Privilege Separation", cache, ms=ms, extra=extra)
    uit = _lezing(ok=True, ms=ms, cache=cache, extra=extra, mem_drempel=False,      # de ZFS-ARC telt bij Proxmox als gebruikt
                  info={"descr": "Proxmox VE", "soort": "proxmox", "vingerafdruk": f"{host}||pve"})
    eerste = True
    for x in rijen:
        eigen = {"cpu": None, "mem": None}
        if x.get("type") == "node":
            cpu = _num(x.get("cpu"))
            eigen = {"cpu": _pct(min(100.0, cpu * 100.0)) if cpu is not None and cpu >= 0 else None,
                     "mem": _deel(_num(x.get("mem")), _num(x.get("maxmem")))}
            if eerste:                                     # het toestel zelf: de eerste (of enige) node
                eerste = False
                naam = schoon_tekst(x.get("node"), 64) or None
                uit.update(cpu=eigen["cpu"], mem=eigen["mem"])
                uit["info"].update(naam=naam, uptime_s=_num(x.get("uptime")), uptime_bron="host" if _num(x.get("uptime")) is not None else None,
                                   vingerafdruk=f"{host}||{naam or ''}")
        d = _pve_rij(x, eigen)
        if d and len(uit["delen"]) < MAX_DELEN:
            uit["delen"].append(d)
    return uit


# ---------------------------------------------------------------- deze server
def _cgroup_cpu():
    """(usage_usec, aantal CPU's, bron) uit cgroup v2, of None. Het aantal is het kleinste van de toegewezen kernen ('kernen'), de
    begrenzing in cpu.max ('cpu.max') en V5_PRESTATIES_LOKAAL_CPU_N ('instelling'). In een Proxmox-CT staat de cpulimit op de
    buitenste cgroup (lxc/<vmid>), die de CT niet ziet: daar zegt cpu.max 'max', en alleen 'cores' (de kernen) of de instelling telt."""
    try:
        with open(os.path.join(CGROUP, "cpu.stat"), encoding="ascii", errors="replace") as f:
            usec = next(int(r.split()[1]) for r in f if r.startswith("usage_usec "))
    except (OSError, StopIteration, ValueError, IndexError):
        return None
    try:
        n = float(len(os.sched_getaffinity(0)))
    except (AttributeError, OSError):
        n = float(os.cpu_count() or 1)
    bron = "kernen"
    try:
        with open(os.path.join(CGROUP, "cpu.max"), encoding="ascii", errors="replace") as f:
            q, p = f.read().split()[:2]
        if q != "max" and int(p) > 0 and max(0.01, int(q) / int(p)) < n:
            n, bron = max(0.01, int(q) / int(p)), "cpu.max"
    except (OSError, ValueError):
        pass
    vast = EF("V5_PRESTATIES_LOKAAL_CPU_N", 0.0)
    if 0 < vast < n:
        n, bron = max(0.01, vast), "instelling"
    return usec, max(n, 0.01), bron


def _lokaal_cpu(cache, nu, extra):
    """CPU in % sinds de vorige ronde (cache['cpu']); de eerste ronde, of na een wissel van bron: None. Met cgroup v2 komt de deler
    in extra (cpu_n, cpu_n_bron)."""
    vorig = cache.get("cpu") if isinstance(cache.get("cpu"), dict) else {}
    dt = nu - (_num(vorig.get("t")) or nu)
    cg = _cgroup_cpu()
    if cg:
        usec, n, bron = cg
        extra.update(cpu_n=round(n, 2), cpu_n_bron=bron)
        cache["cpu"] = {"bron": "cgroup", "usec": usec, "t": nu}
        v = _num(vorig.get("usec"))
        if vorig.get("bron") == "cgroup" and dt > 0 and v is not None and usec >= v:
            return _pct((usec - v) / (dt * 1e6 * n) * 100.0)
        return None
    import psutil
    ct = psutil.cpu_times()._asdict()
    totaal = sum(ct.values()) - ct.get("guest", 0.0) - ct.get("guest_nice", 0.0)     # guest zit al in user/nice
    bezig = totaal - ct.get("idle", 0.0) - ct.get("iowait", 0.0)
    cache["cpu"] = {"bron": "psutil", "bezig": bezig, "totaal": totaal, "t": nu}
    vb, vt = _num(vorig.get("bezig")), _num(vorig.get("totaal"))
    if vorig.get("bron") == "psutil" and vb is not None and vt is not None and totaal > vt:
        return _pct((bezig - vb) / (totaal - vt) * 100.0)
    return None


def _gpu():
    """(belasting, VRAM %) van de eerste GPU via ext18.gpu() (nvidia-smi); zonder GPU of bij elke fout (None, None)."""
    if not shutil.which("nvidia-smi"):
        return None, None
    try:
        import ext18
        g = (ext18.gpu() or ([], {}))[0]
    except Exception:
        return None, None
    if not g or not isinstance(g[0], dict):
        return None, None
    return _pct(g[0].get("util")), _deel(g[0].get("mem_used"), g[0].get("mem_total"))


def _container():
    try:
        with open("/run/systemd/container", encoding="utf-8", errors="replace") as f:
            return schoon_tekst(f.read(), 20) or None
    except OSError:
        return None


def lees_lokaal(toestel, cache, deadline):
    cache = dict(cache or {})
    try:
        import psutil
    except ImportError:
        return _fout("config", "psutil ontbreekt (venv/bin/pip install psutil)", cache)
    nu = time.time()
    naam = schoon_tekst(socket.gethostname(), 64) or None
    uit = _lezing(ok=True, cache=cache, mem_drempel=True,
                  info={"descr": schoon_tekst(f"{os.uname().sysname} {os.uname().release}", 255), "naam": naam,
                        "soort": _container() or "server", "uptime_s": round(nu - psutil.boot_time(), 1), "uptime_bron": "host",
                        "vingerafdruk": f"lokaal||{naam or ''}"})
    uit["cpu"] = _lokaal_cpu(cache, nu, uit["extra"])
    vm = psutil.virtual_memory()
    uit["mem"] = _deel(vm.total - vm.available, vm.total)
    gezien = set()
    delen = sorted(((p.device, p.mountpoint, p.fstype) for p in psutil.disk_partitions(all=False)), key=lambda p: (len(p[1]), p[1]))
    if not any(p[1] == "/" for p in delen):                 # een LXC op ZFS: de rootfs is voor psutil geen 'echte' partitie
        delen.insert(0, ("rootfs", "/", ""))
    for dev, mp, fs in delen:
        if dev in gezien or len(uit["schijven"]) >= MAX_SCHIJVEN:
            continue
        gezien.add(dev)
        try:
            du = psutil.disk_usage(mp)
        except OSError:
            continue
        if du.total > 0:
            mpn = schoon_tekst(mp, 64)
            uit["schijven"].append({"sleutel": _uniek(mpn, {s["sleutel"] for s in uit["schijven"]}, dev), "naam": mpn,
                                    "pct": _pct(du.percent), "tot": int(du.total), "data": not _systeem(mp, fs)})
    if deadline - time.time() > 7:                         # ext18.gpu(): twee keer nvidia-smi, elk hoogstens 3 s
        uit["gpu"], uit["vram"] = _gpu()
    uit["t"] = time.time()
    tel, st = psutil.net_io_counters(pernic=True), psutil.net_if_stats()
    for nic in sorted(tel)[:MAX_NICS * 2]:
        nm = schoon_tekst(nic, 64)
        if not nm or _OVERSLAAN.match(nm) or len(uit["poorten"]) >= MAX_NICS:
            continue
        c, s = tel[nic], st.get(nic)
        uit["poorten"].append(_poort(nm, nm, status="op" if s and s.isup else "neer" if s else "?", in_oct=c.bytes_recv, uit_oct=c.bytes_sent,
                                     bits=64, in_fout=c.errin, uit_fout=c.errout, in_weg=c.dropin, uit_weg=c.dropout))
    return uit


# ---------------------------------------------------------------- Omada (momentopname uit werk.db)
RADIO_DEEL = {"2,4 GHz": "2g", "5 GHz": "5g", "5 GHz (2)": "5g2", "6 GHz": "6g"}


def _kaal(x):
    return re.sub(r"[^0-9a-z]", "", str(x or "").lower())


def _ap_rij(toestel, rijen):
    """De net_apparaat-rij van dit toestel: toestel['ap'] (het AP-id zelf), of het id 'auto:ap-<slug van ap:<mac>>' (ook zonder
    het tweede 'ap', of alleen de MAC)."""
    direct = toestel.get("ap") or toestel.get("ap_id")
    for r in rijen:
        if direct and r["id"] == direct:
            return r
    k = _kaal(str(toestel.get("id") or "").split(":", 1)[-1])
    kand = {x for x in (k, k[2:] if k.startswith("ap") else "", k[4:] if k.startswith("apap") else "") if x}
    for r in rijen:
        rk = _kaal(r["id"])
        if kand & {x for x in (rk, rk[2:] if rk.startswith("ap") else "", _kaal(r["mac"])) if x}:
            return r
    return None


def lees_omada(toestel, cache, deadline):
    import sqlite3
    from .. import werkdb
    cache = dict(cache or {})
    try:
        c = werkdb.verbind()
        try:
            rij = _ap_rij(toestel, [dict(r) for r in c.execute("SELECT id, naam, model, firmware, mac, online, ts, status, data"
                                                                " FROM net_apparaat WHERE soort='ap'")])
            per_radio = {}
            if rij and rij["mac"]:
                per_radio = {r[0]: r[1] for r in c.execute("SELECT radio, COUNT(*) FROM net_client WHERE actief=1 AND ap_mac=?"
                                                           " GROUP BY radio", (rij["mac"],))}
        finally:
            c.close()
    except sqlite3.Error as ex:
        return _fout("protocol", f"werk.db niet te lezen ({type(ex).__name__})", cache)
    if not rij:
        return _fout("config", "AP niet (meer) in de netwerkgegevens (Netwerk › Omada)", cache)
    d = werkdb.uit_js(rij["data"], {}) or {}
    d = d if isinstance(d, dict) else {}
    ts = _int(rij["ts"]) or 0
    up = _num(d.get("uptime"))
    info = {"descr": schoon_tekst(" ".join(str(x) for x in (rij["model"], rij["firmware"]) if x), 255) or None,
            "naam": schoon_tekst(rij["naam"], 64) or None, "soort": "ap", "uptime_s": up, "uptime_bron": "host" if up is not None else None,
            "vingerafdruk": f"{rij['id']}||omada"}
    # te oud (de controller wordt niet meer gelezen, of het AP staat er niet meer in): geen 'op' met cijfers van dagen geleden, en
    # ook bij de eerste lezing geen meting. 'config' → meteen 'onbekend' met de reden, geen storing; de cache blijft, een nieuwe
    # momentopname telt gewoon weer. Grens: drie netwerkrondes, minstens 15 min (net_apparaat.ts staat op de klok van werkdb.nu()).
    from .. import netwerk
    oud_s = werkdb.nu() - ts
    if not ts or oud_s > max(3 * netwerk.interval(), 900):
        from . import _duur
        tekst = f"momentopname van de Omada-controller is {_duur(oud_s)} oud" if ts else "momentopname van de Omada-controller zonder tijdstip"
        return _fout("config", tekst + " (zie Netwerk › Omada)", cache, t=float(ts or time.time()), info=info, extra={"oud": True})
    if ts <= (_int(cache.get("ts")) or 0):                # geen nieuwe momentopname: niets dubbel tellen (het vorige oordeel blijft)
        if cache.get("online") is False:
            return _fout("onbereikbaar", cache.get("fout") or "AP offline volgens de Omada-controller", cache, t=float(ts), info=info,
                         extra={"oud": True})
        return _lezing(ok=True, t=float(ts), info=info, cache=cache, extra={"oud": True})
    cache.update({"ts": ts, "online": bool(rij["online"])})
    if not rij["online"]:
        cache["fout"] = schoon_tekst(f"AP offline volgens de Omada-controller (status {rij['status'] or '?'})", 120)
        return _fout("onbereikbaar", cache["fout"], cache, t=float(ts), info=info)
    cache.pop("fout", None)
    uit = _lezing(ok=True, t=float(ts), info=info, cache=cache, cpu=_pct(_num(d.get("cpu"))), mem=_pct(_num(d.get("mem"))),
                  mem_drempel=False, clients=_int(d.get("clients")))
    bekend = sum(per_radio.values()) > 0 or uit["clients"] == 0
    for r in d.get("radios") if isinstance(d.get("radios"), list) else []:
        if not isinstance(r, dict) or r.get("band") not in RADIO_DEEL:
            continue
        k = _int(r.get("kanaal"))
        uit["delen"].append(_deel_rij(RADIO_DEEL[r["band"]], "radio", r["band"] + (f" (kanaal {k})" if k is not None else ""),
                                      belasting=_pct(_num(r.get("belasting"))), aantal=per_radio.get(r["band"], 0) if bekend else None))
    return uit


BRONNEN = {"snmp": lees_snmp, "opnsense": lees_opnsense, "pve": lees_pve, "lokaal": lees_lokaal, "omada": lees_omada}
