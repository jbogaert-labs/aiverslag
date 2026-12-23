# kern/taal.py — ext65: de taal van de server (AIV_TAAL = nl | en). De bron van alle teksten blijft Nederlands; in het Engels
# vertaalt dit dezelfde catalogus als de GUI (gui2/app/src/taal/en.json, gebouwd naar static/v2/assets/taal-en-<hash>.json) op de
# plekken waar tekst de server verlaat: meldingen (ntfy, Telegram, webhook, e-mail, webpush) en de AI (die schrijft in de taal van
# de server). Wat op het scherm komt, vertaalt de browser zelf met dezelfde catalogus (core/vertaal.js), los van deze instelling.
# Volgorde per tekst, zoals in vertaal.js: exact → patroon met {0}… → bekende stukken die (bijna) alle letters dekken.
# Server language (AIV_TAAL). Same catalogue and algorithm as the GUI's runtime translator; used for notifications and the AI.
import os
import re
import json
import threading

from . import BASE, E

_LOCK = threading.Lock()
_CAT = {"pad": None, "mtime": None, "exact": {}, "pat": [], "stuk": None, "stuk_en": {}, "al_en": set()}

AI_EN = ("\n\nLANGUAGE: write every human-readable text in your answer in English (titles, explanations, advice, the story), "
         "even though the instructions above are in Dutch. Keep JSON keys, tool names, field values that are codes "
         "(such as hoog/midden/laag, block/pass) and quoted log text unchanged.")


def taal():
    """'en' of 'nl' (standaard nl: een bestaande server blijft Nederlands; een nieuwe installatie zet AIV_TAAL=en)."""
    t = (E("AIV_TAAL", "nl") or "nl").strip().lower()[:2]
    return "en" if t == "en" else "nl"


def engels():
    return taal() == "en"


def _catalogus_pad():
    """Het gehashte catalogusbestand uit static/v2/index.html (meta aiv-taal-en); zonder build: de bron in gui2/."""
    v2 = os.path.join(BASE, "static", "v2")
    try:
        html = open(os.path.join(v2, "index.html"), encoding="utf-8").read(8192)
        m = re.search(r'name="aiv-taal-en"\s+content="/v2/(assets/taal-en-[0-9A-Za-z]+\.json)"', html)
        if m and os.path.exists(os.path.join(v2, m.group(1))):
            return os.path.join(v2, m.group(1))
    except OSError:
        pass
    bron = os.path.join(os.path.dirname(BASE), "gui2", "app", "src", "taal", "en.json")
    return bron if os.path.exists(bron) else None


def _esc(s):
    return re.escape(s)


def _laad():
    pad = _catalogus_pad()
    if not pad:
        return _CAT
    try:
        mt = os.path.getmtime(pad)
    except OSError:
        return _CAT
    if _CAT["pad"] == pad and _CAT["mtime"] == mt:
        return _CAT
    with _LOCK:
        if _CAT["pad"] == pad and _CAT["mtime"] == mt:
            return _CAT
        try:
            cat = json.load(open(pad, encoding="utf-8"))
        except (OSError, ValueError):
            return _CAT
        exact = dict(cat.get("exact") or {})
        pat = []
        for nl, en in (cat.get("patronen") or {}).items():
            delen = re.split(r"\{(\d+)\}", nl)
            bron, volg = "^", []
            for i, d in enumerate(delen):
                if i % 2:
                    bron += "(.+?)"
                    volg.append(int(d))
                else:
                    bron += _esc(d)
            vast = [d for i, d in enumerate(delen) if not i % 2]
            stuk = max(vast, key=len) if vast else ""
            letters = sum(1 for c in "".join(vast) if c.isalpha())
            # 'ongeldig certificaat: {0}': de technische staart na de dubbelepunt (vaak een Engelse foutmelding) telt niet mee
            # voor de lettergrens; alleen met een vaste tekst vooraan van minstens 6 letters
            staart = len(delen) >= 3 and delen[-1] == "" and delen[-3].endswith(": ") and delen[0] != "" and \
                sum(1 for c in delen[0] if c.isalpha()) >= 6
            naam = len(delen) > 2 and delen[0] == "" and delen[2].startswith(": ")
            pat.append((re.compile(bron + "$", re.S), en, volg, stuk, letters, staart, naam))
        pat.sort(key=lambda p: -p[4])                         # het meest bepaalde patroon eerst ('laatste ronde {0} ok' voor 'laatste ronde {0}')
        stukken = sorted((k for k in exact if len(k) <= 120 and (len(k) >= 5 or " " in k) and re.search(r"[^\W\d_]{3}", k)),
                         key=len, reverse=True)
        stuk_en = {}                                          # 'Bewaard' → 'Saved' midden in een zin ('4 bewaard') is 'saved', zoals vertaal.js
        for k in stukken:
            e, klein = exact[k], k.lower()
            if k == klein or klein not in stuk_en:
                stuk_en[klein] = e[0].lower() + e[1:] if k[0] != klein[0] and re.match(r"[A-Z][a-z ]", e) else e
        _CAT.update(pad=pad, mtime=mt, exact=exact, pat=pat,
                    stuk=re.compile(r"(?<![\w])(" + "|".join(map(_esc, stukken)) + r")(?![\w])", re.I) if stukken else None,
                    stuk_en=stuk_en, al_en=set(exact.values()))
    return _CAT


NAAM = re.compile(r"\S*(?:[._/@]|\d)\S*")      # domeinen, paden, adressen en namen met een cijfer: geen woorden van een zin


def _letters(s):
    return sum(1 for c in s if c.isalpha())


def _bekend(x, diep, c):
    return x.strip() in c["al_en"] or vt(x, diep + 1) != x


def vt(tekst, diep=0):
    """Eén tekst naar het Engels volgens de catalogus (witruimte errond blijft). Niets gevonden: de tekst zelf."""
    if not tekst or not isinstance(tekst, str):
        return tekst
    m = re.match(r"^(\s*)([\s\S]*?)(\s*)$", tekst)
    kern_ = m.group(2)
    if not kern_ or not re.search(r"[^\W\d_]", kern_):
        return tekst
    c = _laad()
    if kern_ in c["al_en"]:
        return tekst
    en = c["exact"].get(kern_)
    if en is None and kern_.startswith("→ "):                             # een tip ('→ Zet …'): eerst zonder de pijl, anders slikt een kort
        zonder = vt(kern_[2:], diep)                                      # patroon als '{0} van {1}' ook de pijl en de rest van de zin in
        en = None if zonder == kern_[2:] else "→ " + zonder
    if en is None and diep == 0 and kern_.startswith("🎯 Ernst"):      # de oordeelregel: altijd zin per zin, anders slikt het patroon
        en = _opgesplitst(kern_, diep, c)                             # van de eerste zin de volgende zinnen in
    zinnen = re.search(r"[.!?] [A-ZÀ-Þ]", kern_) is not None
    if en is None and diep < 3:
        for rx, pen, volg, stuk, letters, staart, naam in c["pat"]:
            if stuk and stuk not in kern_:
                continue
            if letters < 10 and zinnen and pen.startswith("{0} "):                  # '{0} van {1}' hoort bij één zin; meer zinnen: elk apart (_opgesplitst)
                continue
            if " | " in kern_ and " | " not in pen:      # een lijst: elk deel apart (_opgesplitst), anders slikt '{0}: fout' de hele lijst in
                continue
            r = rx.match(kern_)
            if not r:
                continue
            if letters < 20:                             # zelfde regel als vertaal.js: bekende waarden en één naam vóór ': ' tellen niet mee
                lang = [(x, 0 if i == 0 and naam and not re.search(r"\s", x) else _letters(NAAM.sub("", x)))
                        for i, x in enumerate(r.groups()[:-1] if staart else r.groups())]
                if sum(n for _, n in lang) > letters and sum(0 if n and _bekend(x, diep, c) else n for x, n in lang) > letters:
                    continue
            en = re.sub(r"\{(\d+)\}", lambda x: vt(r.group(volg.index(int(x.group(1))) + 1), diep + 1)
                        if int(x.group(1)) in volg else x.group(0), pen)
            break
    if en is None and c["stuk"] is not None and len(kern_) <= 120 and " · " not in kern_:     # losse delen: _opgesplitst
        gedekt = [0]

        def vervang(w):
            e = c["stuk_en"].get(w.group(0).lower())
            if e is None:
                return w.group(0)
            gedekt[0] += _letters(w.group(0))
            s = w.group(0)
            return e[0].upper() + e[1:] if s[0] != s[0].lower() and e else e
        uit = c["stuk"].sub(vervang, kern_)
        if uit != kern_ and gedekt[0] >= _letters(kern_) - 4:
            en = uit
    if en is None and diep < 4:
        en = _opgesplitst(kern_, diep, c)
    return tekst if en is None else m.group(1) + en + m.group(3)


def _opgesplitst(tekst, diep, c):
    """Een regel uit losse zinnen of delen ('3 op · laatste ronde 12:07'): elk deel apart, zoals opgesplitst() in core/vertaal.js.
    Bij een komma of streepje moet minstens de helft van de letters vertaald raken."""
    rand = re.match(r"^((?:· )?)([\s\S]*?)((?: ·)?)$", tekst)
    if rand.group(1) or rand.group(3):
        e = vt(rand.group(2), diep + 1)
        return None if e == rand.group(2) else rand.group(1) + e + rand.group(3)
    for s in ("\n", None, " · ", " — ", "; ", " | ", ", "):           # None: per zin
        delen = re.split(r"(?<=[.!?]) (?=[A-ZÀ-Þ])", tekst) if s is None else tekst.split(s)
        if len(delen) < 2:
            continue
        en = [vt(d, diep + 1) for d in delen]
        gedekt = sum(_letters(d) for d, e in zip(delen, en) if e != d or d.strip() in c["al_en"])
        if en != delen and (s not in (" — ", ", ") or gedekt * 2 >= _letters(tekst)):
            return (s or " ").join(en)
    return None


def regels(tekst):
    """Een meerregelige tekst (melding, e-mail) per regel vertalen; eerst de hele tekst."""
    if not tekst or not isinstance(tekst, str):
        return tekst
    heel = vt(tekst)
    if heel != tekst:
        return heel
    return "\n".join(vt(r) for r in tekst.split("\n"))


def uit(tekst):
    """Tekst die de server verlaat (melding, e-mail): in het Engels vertaald, in het Nederlands ongewijzigd."""
    return regels(tekst) if engels() else tekst


def verzoek_taal(r):
    """De schermtaal van wie dit verzoek stuurt: de cookie aiv_taal (die zet de GUI), anders Accept-Language (nl → nl, de rest en; geen voorkeur = AIV_TAAL),
    zoals de GUI zelf kiest. Voor wat de server rechtstreeks aan een browser toont (foutpagina's, de koppelpagina van de app)."""
    try:
        c = (r.cookies.get("aiv_taal") or "").strip().lower()
        if c in ("en", "nl"):
            return c
        eerste = (r.headers.get("accept-language") or "").split(",")[0].strip().lower()
        if not eerste or eerste == "*":                      # geen voorkeur (curl, scripts): de taal van de server (AIV_TAAL)
            return taal()
        return "nl" if eerste.startswith("nl") else "en"
    except Exception:
        return taal()


def voor(r, tekst):
    """Tekst voor één verzoek: in het Engels vertaald als de browser Engels wil, anders ongewijzigd."""
    return regels(tekst) if verzoek_taal(r) == "en" else tekst


def ai_prompt(prompt):
    """De AI schrijft in de taal van de server: in het Engels een taalregel achteraan de prompt (en 'in het Nederlands' weg)."""
    if not engels() or not isinstance(prompt, str) or AI_EN.strip() in prompt:
        return prompt
    p = re.sub(r"\bin (gewoon |eenvoudig |helder )?(het )?Nederlands\b", "in plain English", prompt)
    p = re.sub(r"\(Nederlands\b", "(English", p)
    return p + AI_EN
