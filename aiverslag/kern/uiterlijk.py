# kern/uiterlijk.py — 🎨 eigen uiterlijk: accentkleur, achtergrond en logo, voor iedereen die deze installatie opent.
# Bewaard in AIV_DATA/uiterlijk/ (uiterlijk.json, logo, achtergrond), dus ook in de back-up. Zonder keuze is de stijl leeg en blijft
# alles zoals het thema het tekent. De kleur wordt per thema lichter of donkerder gemaakt tot tekst en links leesbaar zijn.
# Afbeeldingen: alleen PNG, JPEG en WebP, herkend aan de inhoud. Geen SVG: daar kan een script in zitten.
import base64
import binascii
import hashlib
import json
import os
import re
import threading

from kern import OPSLAG

STANDAARD = {"accent": None, "achtergrond_aan": False, "dekking": 70}
MAX = {"logo": 300_000, "achtergrond": 1_200_000}     # de browser verkleint eerst; nginx laat 2 MB per verzoek door
VLAK = {"donker": (22, 22, 22), "licht": (239, 239, 239)}      # --bg-flat van theme.css
CONTRAST = 4.5                                        # WCAG AA voor gewone tekst
_LOCK = threading.Lock()


def _map():
    p = os.path.join(OPSLAG, "uiterlijk")
    os.makedirs(p, exist_ok=True)
    return p


def soort(data):
    """Het MIME-type volgens de inhoud, of None."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def lees():
    try:
        with open(os.path.join(_map(), "uiterlijk.json"), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        d = {}
    return {k: d.get(k, v) for k, v in STANDAARD.items()} if isinstance(d, dict) else dict(STANDAARD)


def _schrijf(naam, data):
    p = os.path.join(_map(), naam)
    with open(p + ".tmp", "wb") as f:
        f.write(data)
    os.replace(p + ".tmp", p)


def beeld(naam):
    """(inhoud, MIME-type) van 'logo' of 'achtergrond', of None."""
    if naam not in MAX:
        return None
    try:
        with open(os.path.join(_map(), naam), "rb") as f:
            data = f.read()
    except OSError:
        return None
    return (data, soort(data)) if soort(data) else None


def info():
    d = lees()
    for naam in MAX:
        b = beeld(naam)
        d[naam] = hashlib.sha256(b[0]).hexdigest()[:12] if b else None      # versie van het beeld, voor de cache van de browser
    return d


def zet(body):
    """Alleen wat meekomt, verandert. logo/achtergrond: base64 van een afbeelding, of null = weg."""
    nieuw, beelden = {}, {}
    if "accent" in body:
        a = body["accent"]
        if a is not None and not (isinstance(a, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", a)):
            raise ValueError("de kleur moet eruitzien als #1f6fd1")
        nieuw["accent"] = a.lower() if a else None
    if "achtergrond_aan" in body:
        nieuw["achtergrond_aan"] = body["achtergrond_aan"] is True
    if "dekking" in body:
        d = body["dekking"]
        if isinstance(d, bool) or not isinstance(d, int) or not 0 <= d <= 95:
            raise ValueError("de dekking is een getal van 0 tot 95")
        nieuw["dekking"] = d
    for naam, maximum in MAX.items():
        if naam not in body:
            continue
        if body[naam] is None:
            beelden[naam] = None
            continue
        try:
            data = base64.b64decode(str(body[naam])[:maximum * 2], validate=True)
        except (binascii.Error, ValueError):
            raise ValueError("de afbeelding is beschadigd") from None
        if len(data) > maximum:
            raise ValueError(f"de afbeelding is te groot (hoogstens {maximum // 1000} kB)")
        if not soort(data):
            raise ValueError("alleen PNG, JPEG of WebP")
        beelden[naam] = data
    with _LOCK:
        for naam, data in beelden.items():
            if data is not None:
                _schrijf(naam, data)
            elif os.path.exists(os.path.join(_map(), naam)):
                os.remove(os.path.join(_map(), naam))
        _schrijf("uiterlijk.json", json.dumps(lees() | nieuw).encode())
    return info()


# ---------------------------------------------------------------- stijl
def _licht(rgb):
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in (x / 255 for x in rgb)]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast(a, b):
    x, y = sorted((_licht(a), _licht(b)), reverse=True)
    return (x + 0.05) / (y + 0.05)


def leesbaar(rgb, thema):
    """De kleur, stap voor stap naar wit (donker thema) of zwart (licht thema) tot hij genoeg afsteekt."""
    doel = 255 if thema == "donker" else 0
    for stap in range(21):
        k = tuple(round(c + (doel - c) * stap / 20) for c in rgb)
        if contrast(k, VLAK[thema]) >= CONTRAST:
            return k
    return k


def stijl():
    d, uit = info(), []
    if d["accent"]:
        rgb = tuple(int(d["accent"][i:i + 2], 16) for i in (1, 3, 5))
        for thema in VLAK:
            k = leesbaar(rgb, thema)
            uit.append(':root[data-thema="%s"]{--acc:#%02x%02x%02x;--acc-rgb:%d,%d,%d}' % (thema, *k, *k))
    if d["achtergrond"] and d["achtergrond_aan"]:
        for thema, v in VLAK.items():
            waas = "rgba(%d,%d,%d,%.2f)" % (*v, d["dekking"] / 100)
            uit.append(f':root[data-thema="{thema}"]{{--bg:linear-gradient({waas},{waas}),'
                       f'url("/api/inzicht/uiterlijk/achtergrond?v={d["achtergrond"]}") center/cover no-repeat fixed}}')
    if d["logo"]:
        uit.append(f'.brand .dots{{width:36px;height:36px;flex:none;background:url("/api/inzicht/uiterlijk/logo?v={d["logo"]}") center/contain no-repeat}}'
                   ".brand .dots i{display:none}")
    return "\n".join(uit) + "\n"
