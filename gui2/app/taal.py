#!/usr/bin/env python3
"""Engelse catalogus van de panelen (src/taal/en.json) nakijken. Check the English catalogue of the panels.

De panelen blijven in het Nederlands geschreven; core/vertaal.js vertaalt in de browser met src/taal/en.json. Dit hulpje zoekt de
teksten in de code (letterlijke strings en sjabloonteksten, ${…} wordt {0}, {1} …) die er nog niet in staan.

    python3 gui2/app/taal.py --ontbreekt        nieuwe teksten zonder vertaling (exit 1 als er zijn)
    python3 gui2/app/taal.py --dekking          hoeveel van de teksten vertaald is
Benadering met reguliere expressies: CSS-waarden, sleutels en API-paden vallen weg; twijfel → liever te veel dan te weinig tonen.
"""
import json
import os
import re
import sys

HIER = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HIER, "src")
CAT = os.path.join(SRC, "taal", "en.json")
NL_WOORD = re.compile(r"\b(de|het|een|en|van|niet|geen|nog|naar|met|voor|als|zijn|wordt|alle|nieuw|eerst|laatste|toestel\w*|melding\w*|"
                      r"bewijs|ernst|vertrouwen|wissen|opslaan|bewaren|instell\w+|gezien|sinds|uit|aan|wat|waarom|hoe|bezig|mislukt|"
                      r"gekoppeld|verwijder\w*|toevoegen|bekijk\w*)\b", re.I)


def teksten():
    uit = {}
    lit = re.compile(r"'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`((?:[^`\\]|\\.)*)`", re.S)
    for map_ in ("panels", "ui"):
        for naam in sorted(os.listdir(os.path.join(SRC, map_))):
            if not naam.endswith(".js"):
                continue
            code = open(os.path.join(SRC, map_, naam), encoding="utf-8").read()
            code = re.sub(r"^\s*//.*$", "", code, flags=re.M)
            for m in lit.finditer(code):
                s = next(g for g in m.groups() if g is not None)
                if m.group(3) is not None:
                    n = iter(range(100))
                    s = re.sub(r"\$\{(?:[^{}]|\{[^{}]*\})*\}", lambda _: "{%d}" % next(n), s)
                s = re.sub(r"\\(['\"`\\])", r"\1", s).strip()
                if len(s) < 3 or re.fullmatch(r"[\w.-]+\.[\w.-]+", s) or not NL_WOORD.search(s) or s.startswith(("/api", "POST ", "GET ", "#")) or "var(--" in s:
                    continue
                uit.setdefault(s, set()).add(f"{map_}/{naam}")
    return uit


def main(argv):
    cat = json.load(open(CAT, encoding="utf-8"))
    bekend = set(cat.get("exact") or {}) | set(cat.get("patronen") or {})
    t = teksten()
    mist = {s: f for s, f in t.items() if s not in bekend}
    if "--dekking" in argv:
        print(f"{len(t) - len(mist)} van {len(t)} teksten met Nederlandse woorden vertaald ({100 * (len(t) - len(mist)) // max(len(t), 1)} %)")
        return 0
    for s, f in sorted(mist.items(), key=lambda x: sorted(x[1])[0]):
        print(f"{', '.join(sorted(f))}\t{s}")
    print(f"{len(mist)} tekst(en) zonder vertaling", file=sys.stderr)
    return 1 if mist else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
