# kern/aijson.py — ext48: robuuster omgaan met wat het model teruggeeft en met wat het te lezen krijgt.
#   lees(txt)                 JSON-object uit een modelantwoord: eerst gewoon, dan hersteld (codeblok, tekst rond het object,
#                             stuurtekens in een tekst, een afgekapt antwoord dichtgemaakt). Werpt ValueError als niets lukt.
#   herstel(txt)              de herstelde tekst (of None)
#   dossier(dos, budget)      het dossier als GELDIGE JSON van hoogstens `budget` tekens: het nieuwste resultaat eerst en elk
#                             resultaat een eerlijk deel van de ruimte. Vroeger: json.dumps(...)[:6000] → een nieuw toolresultaat
#                             viel achteraan weg en het model kreeg een afgekapte JSON-tekst.
#   data_deel(prompt)         alleen de tekst binnen de datatags (<item>, <dossier>, <data> …): daaruit halen de gateway (v3) en
#                             de dreigingsfeiten (v4) hun IP's en domeinen, niet uit de vaste netwerknotities bovenaan de prompt.
#   mislukt(c, getmeta, setmeta, sleutel, nu) / overslaan(...)   back-off voor een aanwijzing waarvan het AI-antwoord twee keer
#                             onbruikbaar was: niet elk uur opnieuw dezelfde dure prompt.
import re, json

_TAGS = ("aanwijzing", "item", "items", "dossier", "data", "vorig", "vraag", "resultaten", "antwoord", "open_items", "onderzoeken",
         "gesprek", "cijfers", "wijzigingen", "huidig", "samenvatting", "focus", "feedback", "geheugen", "gedaan")
_TAG_RE = re.compile(r"<(" + "|".join(_TAGS) + r")>(.*?)</\1>", re.S)
_FENCE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.I)


def _sluit(t):
    """Maak een afgekapte JSON-tekst dicht: open tekst, open lijsten en objecten. Geeft None als het geen object is."""
    stapel, in_tekst, esc = [], False, False
    laatste_ok = 0
    for i, ch in enumerate(t):
        if in_tekst:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_tekst = False
            continue
        if ch == '"':
            in_tekst = True
        elif ch in "{[":
            stapel.append("}" if ch == "{" else "]")
        elif ch in "}]":
            if not stapel or stapel[-1] != ch:
                return None
            stapel.pop()
            if not stapel:
                return t[:i + 1]
        if ch in ",{[":
            laatste_ok = i
    if not stapel:
        return t
    uit = t
    if in_tekst:
        if esc:
            uit = uit[:-1]
        uit += '"'
    uit = uit.rstrip()
    if uit.endswith((",", ":")):                                  # halve sleutel/waarde: terug tot het laatste scheidingsteken
        uit = t[:laatste_ok + (0 if t[laatste_ok] == "," else 1)].rstrip().rstrip(",")
    return uit + "".join(reversed(stapel))


def _aanhalingen(t):
    """Een aanhalingsteken midden in een tekst ("hij zei "ok" tegen") dat de tekst niet afsluit, wordt \\". Afsluitend telt
    alleen een aanhalingsteken gevolgd door , : } ] of het einde."""
    uit, in_tekst, esc = [], False, False
    for i, ch in enumerate(t):
        if in_tekst:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                rest = t[i + 1:].lstrip()
                if rest and rest[0] not in ",:}]":
                    uit.append('\\"')
                    continue
                in_tekst = False
        elif ch == '"':
            in_tekst = True
        uit.append(ch)
    return "".join(uit)


def herstel(txt):
    if not isinstance(txt, str):
        return None
    t = _FENCE.sub("", txt.strip())
    t = re.sub(r"<think>.*?</think>", "", t, flags=re.S).strip()
    i = t.find("{")
    if i < 0:
        return None
    t = t[i:]
    j = t.rfind("}")
    kandidaten = []
    if j > 0:
        kandidaten.append(t[:j + 1])
    dicht = _sluit(t)
    if dicht:
        kandidaten.append(dicht)
    q = _aanhalingen(t)
    if q != t:
        j2 = q.rfind("}")
        if j2 > 0:
            kandidaten.append(q[:j2 + 1])
        d2 = _sluit(q)
        if d2:
            kandidaten.append(d2)
    for k in kandidaten:
        try:
            json.loads(k, strict=False)
            return k
        except ValueError:
            continue
    return None


def lees(txt):
    """Het JSON-object (dict) uit een modelantwoord; een lijst geeft het eerste element."""
    try:
        o = json.loads(txt)
    except (ValueError, TypeError):
        h = herstel(txt)
        if h is None:
            raise ValueError("geen bruikbare JSON in het antwoord: " + repr((txt or "")[:120]))
        o = json.loads(h, strict=False)
    if isinstance(o, list):
        o = o[0] if o else {}
    return o if isinstance(o, dict) else {}


def _esc(x):
    return json.dumps(x, ensure_ascii=False).replace("<", "\\u003c")


def _clip(v, n):
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    s = " ".join(s.split())
    return s if len(s) <= n else s[:max(0, n - 1)] + "…"


def dossier(dos, budget=6000, minimum=160, nieuwst_eerst=True):
    """Geldige JSON (escaped zoals in de prompts) van het dossier binnen `budget` tekens."""
    items = list((dos or {}).items())
    if nieuwst_eerst:
        items.reverse()
    if not items:
        return "{}"
    per = max(minimum, budget // len(items))
    while True:
        d = {k: _clip(v, per) for k, v in items}
        uit = _esc(d)
        if len(uit) <= budget:
            return uit
        if per <= minimum:
            break
        per = max(minimum, int(per * 0.8))
    while items and len(_esc({k: _clip(v, per) for k, v in items})) > budget:   # te veel resultaten: de oudste vallen weg
        items.pop()
    return _esc({k: _clip(v, per) for k, v in items}) if items else "{}"


def data_deel(prompt):
    if not isinstance(prompt, str):
        return ""
    stukken = [m.group(2) for m in _TAG_RE.finditer(prompt)]
    return "\n".join(stukken) if stukken else prompt


# ---------------------------------------------------------------- back-off voor mislukte AI-antwoorden
def _lees_meta(getmeta, c, naam):
    try:
        d = json.loads(getmeta(c, naam) or "{}")
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def overslaan(c, getmeta, naam, sleutel, nu, wacht_s=6 * 3600):
    """True als deze sleutel recent twee keer een onbruikbaar antwoord gaf (wacht_s × het aantal keer, max. 4×)."""
    x = _lees_meta(getmeta, c, naam).get(sleutel)
    if not isinstance(x, dict):
        return False
    return nu - int(x.get("ts", 0)) < wacht_s * min(4, max(1, int(x.get("n", 1))))


def mislukt(c, getmeta, setmeta, naam, sleutel, nu, bewaar_s=7 * 86400):
    d = _lees_meta(getmeta, c, naam)
    d = {k: v for k, v in d.items() if isinstance(v, dict) and nu - int(v.get("ts", 0)) < bewaar_s}
    vorig = d.get(sleutel) or {}
    d[sleutel] = {"ts": int(nu), "n": int(vorig.get("n", 0)) + 1}
    if len(d) > 200:
        d = dict(sorted(d.items(), key=lambda kv: -kv[1]["ts"])[:200])
    setmeta(c, naam, json.dumps(d))
    return d[sleutel]["n"]


def gelukt(c, getmeta, setmeta, naam, sleutel):
    d = _lees_meta(getmeta, c, naam)
    if sleutel in d:
        d.pop(sleutel, None)
        setmeta(c, naam, json.dumps(d))
