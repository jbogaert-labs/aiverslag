#!/usr/bin/env python3
"""Engelse catalogus van de interface (src/taal/en.json) nakijken. Check the English catalogue of the interface.

De panelen blijven in het Nederlands geschreven; core/vertaal.js vertaalt in de browser met src/taal/en.json. Dit hulpje zoekt de teksten
in panels/, ui/, core/ en main.js zoals ze op het scherm komen: 'a' + x + 'b' is één tekst 'a{0}b', net als een sjabloontekst met ${…}.
Elke tekst gaat door dezelfde regels als in de browser (kern/taal.vt is de Python-versie van vt() in core/vertaal.js), met een getal op
de plaats van elke {n}. Blijft er een Nederlands woord over, dan is hij niet (helemaal) vertaald.

    python3 gui2/app/taal.py --ontbreekt        teksten die in het Engels Nederlands blijven (exit 1 als er zijn)
    python3 gui2/app/taal.py --dekking          hoeveel van de teksten vertaald is
Nederlandse woorden = de woorden uit de Nederlandse kant van de catalogus die nergens aan de Engelse kant staan. Een los woord zonder
hoofdletter of spatie kan ook een sleutel in de code zijn: dat telt alleen mee op een plaats waar tekst hoort (of met --alles).
"""
import json
import os
import re
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HIER, "src")
CAT = os.path.join(SRC, "taal", "en.json")
sys.path.insert(0, os.path.join(HIER, "..", "..", "aiverslag"))
from kern import taal as servertaal  # noqa: E402

servertaal._catalogus_pad = lambda: CAT            # de bron, niet de laatst gebouwde versie
WOORD = re.compile(r"[^\W\d_]{3,}")
# geen schermtekst: selectors, CSS, paden, API-verzoeken, MIME-types, SVG ('modus: {0}' lijkt op CSS maar kan een label met een waarde zijn)
CODE = re.compile(r"^(/|\.|#|--|POST |GET |PUT |DELETE |https?:|application/|echo |\w+=|\w+[.#][\w.#-]+$|[MLmlz][\d ,.-]+)|var\(--|^\w+[\w-]*\[|px\b.*;|^[\w-]+:(?! \{\d+\}$)\s?[\w#(){}.%-]+;?$|=>|</?\w+")
# waar een los woord tekst is: h('span', {…}, 'woord'), h('span', h('i'), 'woord'), title: 'woord', { k: 'x', l: 'woord' }, knop('woord', …)
TEKSTPLEK = re.compile(r"(?:\b(?:title|placeholder|label|tekst|kop|naam|titel|sub|uitleg|leeg|hint|l|'aria-label')\s*:\s*|\b(?:tag|kpi|knop|card|toast|badge|pil)\([^()'\"`]*|\bh\('[^\n]*\),\s*)$")


VOOR_REGEX = set("(,=:[!&|?{};+") | {"return", "=>", "&&", "||", "??"}


def _tokens(code):
    """(soort, tekst, begin) van een JS-bestand: 'str' (aanhalingstekens weg, ${…} → \\0), 'x' (elk ander teken of woord)."""
    i, n, uit, vorig = 0, len(code), [], ""
    while i < n:
        c = code[i]
        if c.isspace():
            i += 1
        elif code.startswith("//", i):
            i = code.find("\n", i) if "\n" in code[i:] else n
        elif code.startswith("/*", i):
            i = code.index("*/", i) + 2
        elif c in "'\"":
            j = i + 1
            while code[j] != c:
                j += 2 if code[j] == "\\" else 1
            uit.append(("str", _onttsnap(code[i + 1:j]), i))
            i, vorig = j + 1, "x"
        elif c == "`":
            tekst, j, binnen = "", i + 1, []
            while code[j] != "`":
                if code[j] == "\\":
                    tekst += code[j:j + 2]
                    j += 2
                elif code.startswith("${", j):
                    k, diep = j + 2, 1
                    while diep:                      # de uitdrukking zelf ook uitlezen: daar zitten vaak teksten in
                        if code[k] in "'\"`":
                            k = _einde(code, k)
                            continue
                        diep += {"{": 1, "}": -1}.get(code[k], 0)
                        k += 1
                    binnen += [(s, t, b + j + 2) for s, t, b in _tokens(code[j + 2:k - 1])] + [("x", ";", k)]
                    tekst += "\0"
                    j = k
                else:
                    tekst += code[j]
                    j += 1
            uit.append(("str", _onttsnap(tekst), i))
            uit += [("binnen", binnen, i)] if binnen else []
            i, vorig = j + 1, "x"
        elif c == "/" and (not vorig or vorig in VOOR_REGEX):     # een reguliere expressie
            j, klasse = i + 1, False
            while code[j] != "/" or klasse:
                klasse = code[j] == "[" or (klasse and code[j] != "]")
                j += 2 if code[j] == "\\" else 1
            i, vorig = j + 1, "x"
            uit.append(("x", "re", i))
        else:
            m = re.compile(r"[\w$]+|=>|\?\?|\?\.|&&|\|\||\+\+|\+=|[=!]==?|.", re.S).match(code, i)
            vorig = m.group(0)
            uit.append(("x", vorig, i))
            i = m.end()
    return uit


def _einde(code, i):
    """Index na de string of sjabloontekst die op i begint."""
    q, j = code[i], i + 1
    while code[j] != q:
        if code[j] == "\\":
            j += 2
        elif q == "`" and code.startswith("${", j):
            j, diep = j + 2, 1
            while diep:
                if code[j] in "'\"`":
                    j = _einde(code, j)
                    continue
                diep += {"{": 1, "}": -1}.get(code[j], 0)
                j += 1
        else:
            j += 1
    return j + 1


def _onttsnap(s):
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": " "}.get(m.group(1), m.group(1)), re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s))


OPEN, DICHT = set("([{"), set(")]}")
STOP = {",", ";", "?", ":", "&&", "||", "??", "=", "=>", "===", "!==", "==", "!=", "<", ">", "return", "const", "let", "case", "+="}


def _ketens(tok):
    """[(tekst met \\0 per ingevulde waarde, plaats)]: strings die met + aan elkaar hangen zijn één tekst."""
    uit = []

    def lees(i):                       # één reeks tot een STOP of een sluithaakje; geeft de index erna
        delen, begin = [], None
        verse = True                   # staat hier een nieuwe operand?
        while i < len(tok):
            soort, t, b = tok[i]
            if soort == "binnen":
                uit.extend(_ketens(t))
                i += 1
            elif soort == "str":
                if verse:
                    delen.append(t)
                    begin = b if begin is None else begin
                    verse = False
                i += 1
            elif t in OPEN:
                i = groep(i + 1)
                if verse:
                    delen.append("\0")
                    verse = False
            elif t in DICHT or t in STOP:
                break
            elif t == "+":
                verse = True
                i += 1
            else:
                if verse:
                    delen.append("\0")
                    verse = False
                elif delen and delen[-1] != "\0":     # 'tekst'.repeat(…): geen gewone tekst meer
                    delen[-1] = delen[-1] if t in (".", "?.") or re.match(r"\w", t) else "\0"
                i += 1
        if begin is not None:
            uit.append(("".join(delen), begin))
        return i

    def groep(i):
        while i < len(tok):
            i = lees(i)
            if i >= len(tok):
                return i
            i += 1
            if tok[i - 1][1] in DICHT and tok[i - 1][0] == "x":
                return i
        return i
    i = 0
    while i < len(tok):
        i = lees(i) + 1
    return uit


def bestanden():
    yield "main.js"
    for map_ in ("core", "panels", "ui"):
        for naam in sorted(os.listdir(os.path.join(SRC, map_))):
            if naam.endswith(".js") and f"{map_}/{naam}" != "core/i18n.js":      # i18n.js heeft de schil in beide talen
                yield f"{map_}/{naam}"


def teksten(alles=False):
    """{tekst met {0}, {1} …: {bestanden}}"""
    uit = {}
    for rel in bestanden():
        code = open(os.path.join(SRC, rel), encoding="utf-8").read()
        for s, plaats in _ketens(_tokens(code)):
            n = iter(range(1000))
            s = re.sub("\0", lambda _: "{%d}" % next(n), s).strip()
            if not WOORD.search(s) or CODE.search(s):
                continue
            if re.fullmatch(r"[\w.:{}/-]+", s) and not re.match(r"[A-Z][a-zà-ÿ]|[A-Z]\w*-[a-z]{3}", s) and not alles and not TEKSTPLEK.search(code[max(0, plaats - 80):plaats]):
                continue
            if re.search(r"\bzoek:\s*$", code[max(0, plaats - 20):plaats]):       # zoekwoorden van het palet: niet op het scherm
                continue
            uit.setdefault(s, set()).add(rel)
    return uit


def nederlands(cat):
    """De woorden die alleen aan de Nederlandse kant van de catalogus staan."""
    alles = {**(cat.get("exact") or {}), **(cat.get("patronen") or {})}
    en = {w.lower() for v in alles.values() for w in WOORD.findall(v)}
    return {w.lower() for k, v in alles.items() if k != v for w in WOORD.findall(k)} - en


def onvertaald(tekst, nl):
    """De Nederlandse woorden die na het vertalen overblijven."""
    tekst = re.sub(r"^\{\d+\}(?=[^\W\d_])|(?<=[^\s(:/v])(?:\{\d+\})+(?=$| · )", "", tekst)       # vastgeplakt vooraan of achteraan: een stuk dat er soms bij komt
    en = "\n".join(servertaal.vt(r) for r in re.sub(r"\{\d+\}", "7", tekst).split("\n"))
    return [w for w in WOORD.findall(en) if w.lower() in nl]


def main(argv):
    nl = nederlands(json.load(open(CAT, encoding="utf-8")))
    t = {s: f for s, f in teksten("--alles" in argv).items() if any(w.lower() in nl for w in WOORD.findall(s))}
    mist = {s: f for s, f in t.items() if onvertaald(s, nl)}
    if "--dekking" in argv:
        print(f"{len(t) - len(mist)} van {len(t)} Nederlandse teksten vertaald ({100 * (len(t) - len(mist)) / max(len(t), 1):.1f} %)")
        return 0
    for s, f in sorted(mist.items(), key=lambda x: sorted(x[1])[0]):
        print(f"{', '.join(sorted(f))}\t{json.dumps(s, ensure_ascii=False)}\t[{', '.join(onvertaald(s, nl)[:6])}]")
    print(f"{len(mist)} tekst(en) niet of half vertaald", file=sys.stderr)
    return 1 if mist else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
