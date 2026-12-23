# v2/geo.py — land en netwerkeigenaar (ASN) van een IP-adres, volledig lokaal.
#  Bronnen (gratis, zonder sleutel):
#   - DB-IP "IP to Country Lite" (CC BY 4.0, maandelijks)  -> land
#   - iptoasn.com ip2asn-combined (PDDL, dagelijks; wij halen wekelijks) -> ASN + naam (+ land als reserve)
#  De CSV/TSV wordt één keer omgezet naar compacte binaire tabellen in feeds/geo/; opzoeken = binair zoeken.
import os, gzip, json, time, socket, bisect, functools, tempfile
from array import array

import requests

from . import kern

GEO = os.path.join(getattr(kern, "FEEDS", os.path.join(kern.BASE, "feeds")), "geo")      # ext40: bij de feeds (FEED_DIR/AIV_DATA)
LAND_URL = "https://download.db-ip.com/free/dbip-country-lite-{jaar}-{maand}.csv.gz"
ASN_URL = "https://iptoasn.com/data/ip2asn-combined.tsv.gz"
OPNIEUW_S = 3600                  # na een mislukte download: zo lang wachten (na een geslaagde 6 uur, ASN 12 uur)
MAX_BYTES = 120 * 1024 * 1024

NAMEN = {
    "BE": "België", "NL": "Nederland", "DE": "Duitsland", "FR": "Frankrijk", "LU": "Luxemburg", "GB": "Verenigd Koninkrijk",
    "IE": "Ierland", "US": "Verenigde Staten", "CA": "Canada", "ES": "Spanje", "PT": "Portugal", "IT": "Italië", "CH": "Zwitserland",
    "AT": "Oostenrijk", "PL": "Polen", "CZ": "Tsjechië", "SK": "Slowakije", "HU": "Hongarije", "RO": "Roemenië", "BG": "Bulgarije",
    "GR": "Griekenland", "SE": "Zweden", "NO": "Noorwegen", "DK": "Denemarken", "FI": "Finland", "IS": "IJsland", "EE": "Estland",
    "LV": "Letland", "LT": "Litouwen", "UA": "Oekraïne", "BY": "Belarus", "RU": "Rusland", "MD": "Moldavië", "RS": "Servië",
    "HR": "Kroatië", "SI": "Slovenië", "BA": "Bosnië en Herzegovina", "AL": "Albanië", "MK": "Noord-Macedonië", "TR": "Turkije",
    "CY": "Cyprus", "MT": "Malta", "IL": "Israël", "IR": "Iran", "IQ": "Irak", "SA": "Saoedi-Arabië", "AE": "Verenigde Arabische Emiraten",
    "QA": "Qatar", "EG": "Egypte", "MA": "Marokko", "DZ": "Algerije", "TN": "Tunesië", "NG": "Nigeria", "ZA": "Zuid-Afrika",
    "KE": "Kenia", "IN": "India", "PK": "Pakistan", "BD": "Bangladesh", "CN": "China", "HK": "Hongkong", "TW": "Taiwan",
    "JP": "Japan", "KR": "Zuid-Korea", "KP": "Noord-Korea", "SG": "Singapore", "MY": "Maleisië", "TH": "Thailand", "VN": "Vietnam",
    "ID": "Indonesië", "PH": "Filipijnen", "AU": "Australië", "NZ": "Nieuw-Zeeland", "BR": "Brazilië", "AR": "Argentinië",
    "CL": "Chili", "CO": "Colombia", "PE": "Peru", "MX": "Mexico", "VE": "Venezuela", "KZ": "Kazachstan", "GE": "Georgië",
    "AM": "Armenië", "AZ": "Azerbeidzjan", "SC": "Seychellen", "PA": "Panama", "BZ": "Belize", "VG": "Britse Maagdeneilanden",
    "EU": "Europa (algemeen)", "ZZ": "onbekend",
}


def naam(cc):
    return NAMEN.get((cc or "").upper(), cc or "?")


def vlag(cc):
    cc = (cc or "").upper()
    if len(cc) != 2 or not cc.isalpha() or cc in ("ZZ", "EU"):
        return "🌐"
    return chr(0x1F1E6 + ord(cc[0]) - 65) + chr(0x1F1E6 + ord(cc[1]) - 65)


def _pad(n):
    return os.path.join(GEO, n)


def _int(ip):
    """IP-tekst -> (versie, getal); IPv6 alleen de bovenste 64 bits (ruim nauwkeurig genoeg voor land/ASN)."""
    if ":" in ip:
        return 6, int.from_bytes(socket.inet_pton(socket.AF_INET6, ip.split("%")[0]), "big") >> 64
    return 4, int.from_bytes(socket.inet_aton(ip), "big")


# ---------------------------------------------------------------- downloaden en omzetten
def _download(url, doel):
    with requests.get(url, stream=True, timeout=(15, 120), headers={"User-Agent": "aiverslag-inzicht/" + kern.APPVERSIE}) as r:
        r.raise_for_status()
        n = 0
        with open(doel, "wb") as f:
            for blok in r.iter_content(1 << 16):
                n += len(blok)
                if n > MAX_BYTES:
                    raise ValueError("bestand te groot")
                f.write(blok)
    return n


def _schrijf(naam_, arr):
    tmp = _pad(naam_ + ".tmp")
    with open(tmp, "wb") as f:
        if isinstance(arr, (bytes, bytearray)):
            f.write(arr)
        else:
            arr.tofile(f)
    os.replace(tmp, _pad(naam_))


def _bouw_land(gz):
    s4, e4, c4, s6, e6, c6 = array("I"), array("I"), bytearray(), array("Q"), array("Q"), bytearray()
    with gzip.open(gz, "rt", encoding="utf-8", errors="replace") as f:
        for regel in f:
            delen = regel.strip().split(",")
            if len(delen) < 3:
                continue
            a, b, cc = delen[0].strip('"'), delen[1].strip('"'), delen[2].strip('"').upper()[:2]
            try:
                va, xa = _int(a)
                vb, xb = _int(b)
            except OSError:
                continue
            code = (cc if len(cc) == 2 else "ZZ").encode("ascii", "replace")
            if va == 4 and vb == 4:
                s4.append(xa); e4.append(xb); c4 += code
            elif va == 6 and vb == 6:
                s6.append(xa); e6.append(xb); c6 += code
    if len(s4) < 1000 and not kern.E("INZ_GEO_TEST"):
        raise ValueError(f"te weinig IPv4-bereiken ({len(s4)})")
    for n, a in (("land4_s", s4), ("land4_e", e4), ("land4_c", c4), ("land6_s", s6), ("land6_e", e6), ("land6_c", c6)):
        _schrijf(n + ".bin", a)
    return len(s4), len(s6)


def _bouw_asn(gz):
    s4, e4, n4, s6, e6, n6, l4, l6 = array("I"), array("I"), array("I"), array("Q"), array("Q"), array("I"), bytearray(), bytearray()
    namen = {}
    with gzip.open(gz, "rt", encoding="utf-8", errors="replace") as f:
        for regel in f:
            delen = regel.rstrip("\n").split("\t")
            if len(delen) < 5:
                continue
            try:
                asn = int(delen[2])
            except ValueError:
                continue
            if asn == 0:
                continue
            try:
                va, xa = _int(delen[0])
                vb, xb = _int(delen[1])
            except OSError:
                continue
            cc = (delen[3] or "").upper()[:2]
            code = (cc if len(cc) == 2 and cc.isalpha() else "ZZ").encode("ascii", "replace")
            if va == 4 and vb == 4:
                s4.append(xa); e4.append(xb); n4.append(asn); l4 += code
            elif va == 6 and vb == 6:
                if s6 and xa < s6[-1]:
                    continue
                s6.append(xa); e6.append(xb); n6.append(asn); l6 += code
            if asn not in namen:
                namen[asn] = delen[4][:80]
    if len(s4) < 1000 and not kern.E("INZ_GEO_TEST"):
        raise ValueError(f"te weinig ASN-bereiken ({len(s4)})")
    for n, a in (("asn4_s", s4), ("asn4_e", e4), ("asn4_n", n4), ("asn4_c", l4), ("asn6_s", s6), ("asn6_e", e6), ("asn6_n", n6), ("asn6_c", l6)):
        _schrijf(n + ".bin", a)
    tmp = _pad("asn_namen.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({str(k): v for k, v in namen.items()}, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, _pad("asn_namen.json"))
    return len(s4), len(s6)


def _status():
    try:
        with open(_pad("status.json"), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _bewaar_status(st):
    os.makedirs(GEO, exist_ok=True)
    tmp = _pad("status.json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, _pad("status.json"))


def bijwerken(force=False):
    """Haalt de databanken op als dat nodig is (land: nieuwe maand, ASN: ouder dan 7 dagen). Geeft de status terug, met in 'fout' wat nog
    niet gelukt is: dan is de stap niet gedaan."""
    if not kern.aan("INZ_GEO", True):
        return {"uit": True}
    os.makedirs(GEO, exist_ok=True)
    st = _status()
    nu_ = kern.nu()
    lt = time.localtime(nu_)
    maand = f"{lt.tm_year}-{lt.tm_mon:02d}"
    # land
    nodig = force or not os.path.exists(_pad("land4_s.bin")) or st.get("land_maand") != maand
    fout = []
    if nodig and (force or nu_ - st.get("land_poging", 0) > (OPNIEUW_S if st.get("land_fout") else 6 * 3600)):
        st["land_poging"] = nu_
        fouten = []
        jaar, mnd = lt.tm_year, lt.tm_mon
        for _ in range(2):
            url = kern.E("INZ_GEO_URL", LAND_URL).format(jaar=jaar, maand=f"{mnd:02d}")
            try:
                with tempfile.NamedTemporaryFile(dir=GEO, suffix=".gz", delete=False) as t:
                    tmp = t.name
                try:
                    _download(url, tmp)
                    n4, n6 = _bouw_land(tmp)
                finally:
                    try: os.unlink(tmp)
                    except OSError: pass
                st.update({"land_maand": maand, "land_bron": f"DB-IP Lite {jaar}-{mnd:02d}", "land_ts": nu_, "land_n": [n4, n6], "land_fout": ""})
                _herlaad()
                break
            except Exception as ex:
                fouten.append(f"{url.rsplit('/', 1)[-1]}: {type(ex).__name__}: {ex}"[:200])
                jaar, mnd = (jaar, mnd - 1) if mnd > 1 else (jaar - 1, 12)
        else:
            st["land_fout"] = "; ".join(fouten)
            kern.log("GeoIP land niet bijgewerkt:", st["land_fout"])
    if nodig and st.get("land_fout"):
        fout.append(st["land_fout"])
    # ASN
    nodig = force or not os.path.exists(_pad("asn4_s.bin")) or nu_ - st.get("asn_ts", 0) > 7 * 86400
    nodig = nodig and kern.aan("INZ_ASN", True)
    if nodig and (force or nu_ - st.get("asn_poging", 0) > (OPNIEUW_S if st.get("asn_fout") else 12 * 3600)):
        st["asn_poging"] = nu_
        url = kern.E("INZ_ASN_URL", ASN_URL)
        try:
            with tempfile.NamedTemporaryFile(dir=GEO, suffix=".gz", delete=False) as t:
                tmp = t.name
            try:
                _download(url, tmp)
                n4, n6 = _bouw_asn(tmp)
            finally:
                try: os.unlink(tmp)
                except OSError: pass
            st.update({"asn_ts": nu_, "asn_n": [n4, n6], "asn_fout": "", "asn_bron": "iptoasn.com"})
            _herlaad()
        except Exception as ex:
            st["asn_fout"] = f"{type(ex).__name__}: {ex}"[:200]
            kern.log("ASN-databank niet bijgewerkt:", st["asn_fout"])
    if nodig and st.get("asn_fout"):
        fout.append("ASN: " + st["asn_fout"])
    _bewaar_status(st)
    return {**st, "fout": "; ".join(fout)}


def status():
    st = _status()
    return {"land": st.get("land_bron") or "", "land_ts": st.get("land_ts") or 0, "land_fout": st.get("land_fout") or "",
            "asn": st.get("asn_bron") or "", "asn_ts": st.get("asn_ts") or 0, "asn_fout": st.get("asn_fout") or "",
            "geladen": bool(_T["land"] or _T["asn"])}


# ---------------------------------------------------------------- opzoeken
_T = {"land": None, "asn": None, "namen": None, "mtime": 0}


def _herlaad():
    _T.update({"land": None, "asn": None, "namen": None, "mtime": 0})
    land.cache_clear()
    asn.cache_clear()


def _lees(naam_, typ):
    a = array(typ)
    p = _pad(naam_ + ".bin")
    if os.path.exists(p):
        with open(p, "rb") as f:
            a.frombytes(f.read())
    return a


def _laad():
    try:
        m = os.path.getmtime(_pad("status.json"))
    except OSError:
        m = 0
    if m != _T["mtime"]:
        _herlaad()
        _T["mtime"] = m
    if _T["land"] is None:
        try:
            _T["land"] = {4: (_lees("land4_s", "I"), _lees("land4_e", "I"), _lees("land4_c", "B").tobytes()),
                          6: (_lees("land6_s", "Q"), _lees("land6_e", "Q"), _lees("land6_c", "B").tobytes())}
        except Exception:
            _T["land"] = {4: (array("I"), array("I"), b""), 6: (array("Q"), array("Q"), b"")}
    if _T["asn"] is None:
        try:
            _T["asn"] = {4: (_lees("asn4_s", "I"), _lees("asn4_e", "I"), _lees("asn4_n", "I"), _lees("asn4_c", "B").tobytes()),
                         6: (_lees("asn6_s", "Q"), _lees("asn6_e", "Q"), _lees("asn6_n", "I"), _lees("asn6_c", "B").tobytes())}
        except Exception:
            _T["asn"] = {4: (array("I"), array("I"), array("I"), b""), 6: (array("Q"), array("Q"), array("I"), b"")}


def _vind(s, e, x):
    i = bisect.bisect_right(s, x) - 1
    if i >= 0 and x <= e[i]:
        return i
    return -1


@functools.lru_cache(maxsize=1 << 16)
def land(ip):
    """Tweeletterige landcode of None (privé/onbekend)."""
    if not ip or not kern.publiek(ip):
        return None
    try:
        v, x = _int(ip)
    except (OSError, ValueError):
        return None
    _laad()
    s, e, c = _T["land"][v]
    i = _vind(s, e, x) if len(s) else -1
    if i >= 0:
        cc = c[2 * i: 2 * i + 2].decode("ascii", "replace")
        if cc != "ZZ":
            return cc
    a = _asn_rij(v, x)
    return a[2] if a and a[2] != "ZZ" else None


def _asn_rij(v, x):
    _laad()
    s, e, n, c = _T["asn"][v]
    i = _vind(s, e, x) if len(s) else -1
    if i < 0:
        return None
    return n[i], None, c[2 * i: 2 * i + 2].decode("ascii", "replace")


@functools.lru_cache(maxsize=1 << 16)
def asn(ip):
    """(ASN, naam) of None."""
    if not ip or not kern.publiek(ip):
        return None
    try:
        v, x = _int(ip)
    except (OSError, ValueError):
        return None
    r = _asn_rij(v, x)
    if not r:
        return None
    if _T["namen"] is None:
        try:
            with open(_pad("asn_namen.json"), encoding="utf-8") as f:
                _T["namen"] = json.load(f)
        except Exception:
            _T["namen"] = {}
    return r[0], _T["namen"].get(str(r[0]), "")
