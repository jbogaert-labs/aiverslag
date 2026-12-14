# kern/ioc.py — tekst normaliseren vóór de controle op verzonnen adressen (ext40, v5 fase 0).
#  Een AI-tekst kan een adres, domein of CVE schrijven in een vorm die de gewone regexen niet zien en zo door de controle glippen:
#   - andere streepjes: "CVE‑2024‑3400" met U+2011 (niet-afbrekend), U+2013 (en dash) of U+2212 (min) i.p.v. "-"
#   - "ontwapende" schrijfwijzen uit dreigingsrapporten: evil[.]com, 1.2.3[.]4, evil(.)com, evil[dot]com, hxxp://, hxxps[:]//
#   - volle-breedte-tekens (１.２.３.４) en andere Unicode-varianten (NFKC lost ze op)
#   - IPv6-adressen (werden vroeger helemaal niet gecontroleerd)
#  normaliseer() maakt van al die vormen de gewone; ipv4()/ipv6()/cves() halen de waarden eruit; onbekend() geeft wat in de tekst
#  staat maar niet in de feiten.
import re
import ipaddress
import unicodedata

STREEP = re.compile("[\u2010\u2011\u2012\u2013\u2014\u2015\u2212\u2043\ufe58\ufe63\uff0d]")
ONTWAPEN = (
    (re.compile(r"\[\s*(?:\.|dot|punt)\s*\]|\(\s*(?:\.|dot|punt)\s*\)|\{\s*(?:\.|dot|punt)\s*\}", re.I), "."),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*://\s*\]"), "://"),
    (re.compile(r"\b(h[xX]{2}p)(s?)(?=:|\[:\])", re.I), r"http\2"),
    (re.compile(r"\b(f[xX]p)(?=:|\[:\])", re.I), "ftp"),
)
IP4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?!\d)(?!\.\w)")
IP6_RE = re.compile(r"(?<![0-9a-f:.\w])\[?((?:[0-9a-f]{1,4}:){1,7}:?(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?(?:%\w+)?)\]?(?![0-9a-f:\w])", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def normaliseer(tekst):
    t = unicodedata.normalize("NFKC", str(tekst or ""))
    t = STREEP.sub("-", t)
    for rx, door in ONTWAPEN:
        t = rx.sub(door, t)
    return t


def ipv4(tekst, publiek=False):
    uit = set()
    for m in IP4_RE.findall(tekst or ""):
        try:
            a = ipaddress.IPv4Address(m)
        except ValueError:
            continue
        if not publiek or a.is_global:
            uit.add(str(a))
    return uit


def ipv6(tekst, publiek=False):
    """Geldige IPv6-adressen in canonieke vorm (2001:DB8:0:0::1 → 2001:db8::1). Tijden (10:30:00) en MAC-adressen vallen weg."""
    uit = set()
    for m in IP6_RE.findall(tekst or ""):
        w = m.split("%", 1)[0]
        if w.count(":") < 2:
            continue
        try:
            a = ipaddress.IPv6Address(w)
        except ValueError:
            continue
        if not publiek or a.is_global:
            uit.add(str(a))
    return uit


def cves(tekst):
    return {x.upper() for x in CVE_RE.findall(tekst or "")}


def onbekend(tekst, feiten, domeinen=None, basis=None, publiek=False):
    """Wat de tekst noemt maar de feiten niet: IPv4, IPv6, CVE's en (met de functie `domeinen`) domeinen. Beide kanten worden
    eerst genormaliseerd. Domeinen tellen als bekend als ze (of hun geregistreerd domein via `basis`) in de feitentekst staan."""
    t, f = normaliseer(tekst), normaliseer(feiten)
    uit = sorted((ipv4(t, publiek) - ipv4(f, publiek)) | (ipv6(t, publiek) - ipv6(f, publiek)) | (cves(t) - cves(f)))
    if domeinen is not None:
        fl = f.lower()
        for d in domeinen(t):
            if d not in fl and (basis is None or basis(d) not in fl):
                uit.append(d)
    return uit
