#!/usr/bin/env python3
"""Contract van GUI V2 met de webdienst: welke API-oproepen doet de broncode (gui2/app/src) en bestaan ze allemaal?
   python3 gui2/app/contract.py              → schrijft gui2/app/endpoints.json (methode, pad, bestanden)
   python3 gui2/app/contract.py --routes F   → vergelijkt ook met een lijst routes ("METHODE /pad" per regel)
De test (test/test_gui2.py) haalt de echte routes uit de app en eist: elke oproep bestaat, en endpoints.json is actueel."""
import os, re, sys, json

HIER = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HIER, "src")
UIT = os.path.join(HIER, "endpoints.json")

# get('/api/x' …), post(`/api/fix/${cat}/${i}` …), del(…), oproep('GET', '/api/…'), fetch('/api/…'), new EventSource('/api/…')
METHODE = {"get": "GET", "post": "POST", "del": "DELETE", "fetch": "GET", "EventSource": "GET"}


def normaliseer(pad):
    pad = pad.split("?")[0]
    pad = re.sub(r"\$\{[^}]*\}", "{x}", pad)
    pad = re.sub(r"/+$", "", pad) if pad != "/" else pad
    return pad


# helpers in de panelen die een API-pad als eerste argument krijgen, met hun methode
HULP = {"vang": "GET", "lijstAsync": "GET", "doe": "POST", "achtergrond": "POST", "bestand": "GET"}
LETTERLIJK = re.compile(r"""(\b[A-Za-z_$][\w$]*)?\(\s*(?:'(GET|POST|DELETE|PUT)'\s*,\s*)?(['"`])(/api/[^'"`]*)\3(\s*\+)?""")
METHODE.update(HULP)


def scan():
    gevonden = {}
    for root, _, files in os.walk(SRC):
        for f in sorted(files):
            if not f.endswith(".js"):
                continue
            p = os.path.join(root, f)
            rel = os.path.relpath(p, SRC)
            tekst = open(p, encoding="utf-8").read()
            for m in LETTERLIJK.finditer(tekst):
                fn, expliciet, _, ruw, plus = m.groups()
                if fn not in METHODE and fn != "oproep":
                    continue                      # een pad als tekst (bv. de API-oproep in een bevestiging) is geen oproep
                methode = expliciet or METHODE.get(fn, "GET")
                pad = normaliseer(ruw)
                if ruw.split("?")[0].endswith("/") and plus:      # '/api/chat/' + id
                    pad = pad + "/{x}"
                gevonden.setdefault((methode, pad), set()).add(rel)
    return [{"methode": m, "pad": p, "bestanden": sorted(b)} for (m, p), b in sorted(gevonden.items(), key=lambda x: (x[0][1], x[0][0]))]


def past(roep, route):
    """Segment per segment: gelijk, of een van beide is een parameter ({x} in de oproep, {naam} in de route)."""
    a, b = roep.strip("/").split("/"), route.strip("/").split("/")
    return len(a) == len(b) and all(x == y or x.startswith("{") or y.startswith("{") for x, y in zip(a, b))


def vergelijk(lijst, routes):
    """routes: [(methode, pad)] van de app. Geeft (ontbrekend, ongebruikt)."""
    ontbrekend = [e for e in lijst if not any(m == e["methode"] and past(e["pad"], p) for m, p in routes)]
    ongebruikt = [(m, p) for m, p in routes if p.startswith("/api/") and not any(m == e["methode"] and past(e["pad"], p) for e in lijst)]
    return ontbrekend, ongebruikt


def main(argv):
    lijst = scan()
    json.dump({"bron": "gui2/app/src", "aantal": len(lijst), "oproepen": lijst}, open(UIT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"{len(lijst)} API-oproepen → {os.path.relpath(UIT)}")
    if "--routes" in argv:
        f = argv[argv.index("--routes") + 1]
        routes = [tuple(l.split()[:2]) for l in open(f, encoding="utf-8") if l.strip() and l.split()[0] in ("GET", "POST", "DELETE", "PUT")]
        ontbrekend, ongebruikt = vergelijk(lijst, routes)
        print("ontbrekend in de app:", json.dumps(ontbrekend, ensure_ascii=False, indent=1) if ontbrekend else "geen")
        print("routes zonder V2-oproep:", len(ongebruikt))
        for m, p in ongebruikt:
            print("  ", m, p)
        return 1 if ontbrekend else 0
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
