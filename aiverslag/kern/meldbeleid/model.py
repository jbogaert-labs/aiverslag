# kern/meldbeleid/model.py — ext59: het meldmodel, **puur** (geen databank, geen netwerk, geen instellingen): ernst en de volgorde ervan,
# tekst schoonmaken voor alles wat naar buiten of naar het scherm gaat (besluit 37), duur en tijden, en de vaste teksten van §3.3 (start,
# escalatie, herhaling, opgelost, bundel, samenvatting na stilte, test, knopantwoorden). De validatie van beleid en schema staat in
# beleid.py en schema.py.
import hashlib
import unicodedata
from datetime import datetime
from zoneinfo import ZoneInfo

# Ernst van laag naar hoog (ontwerp §2): dezelfde woorden als in de rest van het verslag.
ERNST = ("info", "laag", "midden", "hoog")
ERNST_RANG = {e: i for i, e in enumerate(ERNST)}
PICTOGRAM = {"hoog": "🔴", "midden": "🟠", "laag": "🟡", "info": "🔵"}

# Unicode-categorieën die nooit in een titel, tekst, toestel, sleutel, varbindwaarde of voorbeeld blijven: controletekens (Cc),
# opmaaktekens zoals U+202E (Cf), regel- en alineascheiders U+2028/U+2029 (Zl, Zp), privégebruik (Co) en losse surrogaten (Cs).
_WEG = frozenset(("Cc", "Cf", "Zl", "Zp", "Co", "Cs"))


def rang(e):
    """De plaats van een ernst in ERNST (0 = info … 3 = hoog); een onbekend woord telt als info."""
    return ERNST_RANG.get(str(e or "").strip().lower(), 0)


def ernst_of(e, d="midden"):
    """Een geldig ernstwoord: e als het in ERNST staat (hoofdletters maken niet uit), anders d."""
    x = str(e or "").strip().lower()
    return x if x in ERNST_RANG else d


def ernst_max(*waarden):
    """De hoogste ernst van de gegeven (geldige) woorden; zonder geldig woord 'info'. Een open melding stijgt alleen (besluit 19)."""
    geldig = [ernst_of(e, None) for e in waarden]
    geldig = [e for e in geldig if e]
    return max(geldig, key=rang) if geldig else "info"


def ernst_min_ok(e, minimum):
    """Waar als ernst e minstens 'minimum' is (filter ernst_min van een beleid; leeg minimum = alles)."""
    return not minimum or rang(e) >= rang(minimum)


def schoon_uit(t, n, regels=False):
    """Tekst voor buiten of het scherm (besluit 37): NFKC, de categorieën van _WEG weg, tab → spatie, afgekapt op n tekens. Met
    regels=True blijven regeleinden (\\n; \\r\\n en \\r worden \\n) staan, voor de meerregelige tekst van een melding. None → ''."""
    if t is None:
        return ""
    s = unicodedata.normalize("NFKC", str(t))
    if regels:
        s = s.replace("\r\n", "\n").replace("\r", "\n")
    uit = []
    for ch in s:
        if ch == "\t":
            uit.append(" ")
        elif ch == "\n" and regels:
            uit.append(ch)
        elif unicodedata.category(ch) not in _WEG:
            uit.append(ch)
    s = "".join(uit).strip()
    return s[:max(0, int(n))]


# ---------------------------------------------------------------- duur en tijd (§3.3: "4 min", "1 u 20 min", "2 d 3 u"; tijden lokaal)
def duur(s):
    """Een duur in seconden als tekst: onder het uur in minuten (minstens 1), daarna uren en minuten, vanaf een dag dagen en uren."""
    m = max(0, int(s or 0)) // 60
    if m < 60:
        return f"{max(1, m)} min"
    u, m = divmod(m, 60)
    if u < 24:
        return f"{u} u" + (f" {m} min" if m else "")
    d, u = divmod(u, 24)
    return f"{d} d" + (f" {u} u" if u else "")


def _zone(tz):
    if tz:
        return ZoneInfo(tz)
    from .schema import systeemzone                          # schema gebruikt beleid, en dat gebruikt dit bestand
    return ZoneInfo(systeemzone())


def _lokaal(ts, tz):
    return datetime.fromtimestamp(int(ts or 0), _zone(tz))


def uu_mm(ts, tz):
    return _lokaal(ts, tz).strftime("%H:%M")


def datum_tijd(ts, tz):
    return _lokaal(ts, tz).strftime("%d/%m/%Y %H:%M")


def sleutel_hash(t, n=12):
    """Een korte, vaste vingerafdruk van een tekst voor een sleutel (bericht:…, de vanggroep van een syslogregel)."""
    return hashlib.sha1(str(t or "").encode("utf-8", "replace")).hexdigest()[:n]


# ---------------------------------------------------------------- de berichten (§3.3)
def titel_start(m, bronnaam):
    return schoon_uit(f"{PICTOGRAM.get(m.get('ernst'), '🔵')} {bronnaam}: {m.get('titel') or ''}", 200)


def _sinds(m, tz):
    toestel = f" ({m['toestel']})" if m.get("toestel") else ""
    return f"Sinds {uu_mm(m.get('eerst'), tz)}{toestel}. Melding #{m.get('id')}."


def tekst_start(m, tz):
    t = str(m.get("tekst") or "").strip()
    return (t + "\n" if t else "") + _sinds(m, tz)


# besluit 29(5): wie een melding van syslog of trap oploste (data.opgelost_door); een trap of logregel is niet geauthenticeerd
DOOR = {"trap": "Opgelost door een trap (niet geauthenticeerd).", "logregel": "Opgelost door een logregel (niet geauthenticeerd).",
        "tijd": "Opgelost: geen nieuwe treffer binnen de hersteltijd."}


def bericht(m, soort, bronnaam, tz, nu, k=None, n=None):
    """De titel en tekst van één bericht over melding m (dict met id, titel, tekst, ernst, toestel, eerst, opgelost_ts, bevestigd_ts,
    bevestigd_door). soort ∈ start, escalatie, herhaal, opgelost; k = de stap (1-gebaseerd) en n = het aantal stappen bij een escalatie."""
    start = titel_start(m, bronnaam)
    if soort == "escalatie":
        kop = f"Nog niet bevestigd na {duur(nu - (m.get('eerst') or nu))} — stap {k} van {n}."
        return {"titel": "⏫ " + start, "tekst": kop + "\n" + tekst_start(m, tz)}
    if soort == "herhaal":
        return {"titel": f"🔁 Nog altijd open: {m.get('titel')} (al {duur(nu - (m.get('eerst') or nu))})", "tekst": tekst_start(m, tz)}
    if soort == "opgelost":
        eind = m.get("opgelost_ts") or nu
        t = f"🟢 Opgelost: {m.get('titel')} na {duur(eind - (m.get('eerst') or eind))}"
        tekst = t
        d = m.get("data")
        door = DOOR.get(d.get("opgelost_door")) if isinstance(d, dict) else None
        if door:
            tekst += "\n" + door
        if m.get("bevestigd_ts"):
            tekst += f"\nBevestigd door {m.get('bevestigd_door') or 'gui'} om {uu_mm(m['bevestigd_ts'], tz)}."
        return {"titel": t, "tekst": tekst + f"\nMelding #{m.get('id')}."}
    return {"titel": start, "tekst": tekst_start(m, tz)}


BUNDEL_REGELS = 15


def bundel(regels, ernst):
    """Eén bericht voor meer dan V5_MB_BUNDEL meldingen naar hetzelfde kanaal in één tik (besluit 26: geen knoppen, geen codes).
    regels = de titels van de afzonderlijke berichten; ernst = de ernst van elk (voor het pictogram van de hoogste)."""
    n = len(regels)
    titel = f"{PICTOGRAM.get(ernst_max(*ernst), '🔵')} {n} nieuwe problemen"
    tekst = "\n".join(regels[:BUNDEL_REGELS])
    if n > BUNDEL_REGELS:
        tekst += f"\n… en {n - BUNDEL_REGELS} meer (zie Meldingsbeleid)"
    return {"titel": titel, "tekst": tekst}


def samenvatting(naam, nieuw, opgelost, open_titels):
    """Na een stilteperiode met samenvatting (besluit 23): tellers en hoogstens 10 open titels."""
    titel = f"🌙 Na de stilteperiode '{naam}': {nieuw} nieuw, {opgelost} opgelost, {len(open_titels)} nog open."
    return {"titel": titel, "tekst": "\n".join([titel] + [f"• {x}" for x in open_titels[:10]])}


def test(kanaal, tz, nu):
    return {"titel": f"🧪 Test van aiverslag via {kanaal}", "tekst": f"Als je dit leest, werkt {kanaal}. Verstuurd op {datum_tijd(nu, tz)}."}


# knopantwoorden (doe() → app, webpush; knop() → ntfy)
def antw_bevestigd(titel):
    return f"✅ Bevestigd: {titel}. Geen escalatie meer; je hoort nog wanneer het opgelost is."


def antw_stil(titel):
    return f"🔕 1 uur stil: {titel}. Daarna gaat de escalatie verder."


def antw_al_opgelost(ts, tz):
    return f"Al opgelost om {uu_mm(ts, tz)}."


def antw_al_bevestigd(ts, tz):
    return f"Al bevestigd om {uu_mm(ts, tz)}."


NIET_GEVONDEN = "Melding niet gevonden."
