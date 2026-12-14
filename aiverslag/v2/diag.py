# v2/diag.py — diagnose van de koppeling met app.py (o.a. waarom /api/inzicht geweigerd wordt).
#   cd /opt/aiverslag && venv/bin/python -m v2.diag
# Leest alleen. Geheimen in de getoonde broncode worden gemaskeerd. Doet de verzoeken binnen het proces (ASGI),
# dus zonder netwerk, met en zonder de koppen die de pagina zelf meestuurt.
import os, re, sys, json, inspect, asyncio, traceback

from . import kern

GEHEIM = [(re.compile(r"""(['"])([^'"\n]{14,})\1"""), r"\1***\1"), (re.compile(r"\b[A-Za-z0-9+/=_-]{28,}\b"), "***")]


def maskeer(s, alleen_tokens=False):
    for i, (r, v) in enumerate(GEHEIM):
        if alleen_tokens and i == 0:
            continue
        s = r.sub(v, s)
    return s


def kop(t):
    print(f"\n=== {t}")


async def _asgi(app, methode, pad, koppen, client=("127.0.0.1", 50123)):
    pad_, _, qs = pad.partition("?")
    scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.3"}, "http_version": "1.1", "method": methode,
             "scheme": "http", "path": pad_, "raw_path": pad_.encode(), "query_string": qs.encode(), "root_path": "",
             "headers": [(k.lower().encode(), str(v).encode()) for k, v in koppen.items()], "client": client,
             "server": ("127.0.0.1", 8088)}
    berichten = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m):
        berichten.append(m)

    await asyncio.wait_for(app(scope, receive, send), 20)
    status = next((m["status"] for m in berichten if m["type"] == "http.response.start"), 0)
    body = b"".join(m.get("body", b"") for m in berichten if m["type"] == "http.response.body")
    return status, body.decode("utf-8", "replace")


def pagina_koppen(html):
    """Koppen die de functie call() in index.html meestuurt (letterlijke waarden; variabelen als naam)."""
    m = re.search(r"function\s+call\s*\((.|\n){0,1500}?\n\}", html) or re.search(r"function\s+call\s*\([^\n]*\n[^\n]*", html)
    bron = m.group(0) if m else ""
    koppen = {}
    for k, q, v in re.findall(r"""['"]([A-Za-z][\w-]*)['"]\s*:\s*(['"])([^'"]*)\2""", bron):
        if k.lower().startswith("x-") or k.lower() in ("authorization",):
            koppen[k] = v
    variabelen = re.findall(r"""['"]([Xx]-[\w-]+|Authorization)['"]\s*:\s*([A-Za-z_$][\w$.]*)""", bron)
    return bron, koppen, variabelen


def main(argv=None):
    kort = "--kort" in (argv or sys.argv[1:])
    kern.env_laden()
    os.chdir(kern.BASE)
    if kern.BASE not in sys.path:
        sys.path.insert(0, kern.BASE)
    kop(f"Inzicht {kern.APPVERSIE} — {kern.BASE}")
    try:
        import app as A
    except Exception:
        print("import app MISLUKT:")
        traceback.print_exc()
        return 1
    from . import web
    g = getattr(A, "guard", None)
    print("guard-modus (afgeleid):", web.GUARD_INFO)
    if g is not None:
        try:
            print("guard:", getattr(g, "__name__", repr(g)), str(inspect.signature(g)), "—", inspect.getsourcefile(g), "regel", inspect.getsourcelines(g)[1])
        except Exception as ex:
            print("guard:", repr(g), repr(ex))
        if not kort:
            try:
                kop("broncode van guard (geheimen gemaskeerd)")
                print(maskeer(inspect.getsource(g)).rstrip()[:3000])
            except Exception as ex:
                print("(broncode niet leesbaar)", repr(ex))
    else:
        print("geen 'guard' gevonden in app.py")
    try:
        mw = [getattr(m, "cls", m).__name__ if hasattr(getattr(m, "cls", m), "__name__") else repr(m) for m in A.app.user_middleware]
        print("middleware:", mw or "-")
    except Exception:
        pass
    voorbeelden = []
    for n in ("ext35", "ext34", "ext32", "ext28", "ext21", "ext20", "ext6"):
        mod = sys.modules.get(n)
        if mod and hasattr(mod, "routes"):
            try:
                regels = [r.strip() for r in inspect.getsource(mod.routes).splitlines() if "guard" in r]
                voorbeelden += [f"{n}: {maskeer(r)[:140]}" for r in regels[:3]]
            except Exception:
                pass
    if voorbeelden:
        kop("zo gebruiken andere extensies guard")
        print("\n".join(voorbeelden[:9]))
    html = ""
    try:
        with open(os.path.join(kern.BASE, "static", "index.html"), encoding="utf-8", errors="replace") as f:
            html = f.read()
    except OSError:
        pass
    bron, koppen, variabelen = pagina_koppen(html)
    kop("functie call() in index.html")
    print(maskeer(bron)[:900] or "(niet gevonden)")
    print("koppen die call() meestuurt:", {k: f"<{len(v)} tekens>" for k, v in koppen.items()} or "-",
          "| via variabelen:", [f"{k} = {v}" for k, v in variabelen] or "-")

    paden = []
    for p in ("/api/state", "/api/poortwachter", "/api/geheugen", "/api/inzicht/ping", "/api/inzicht/kort"):
        if any(getattr(r, "path", None) == p for r in A.app.routes):
            paden.append(p)
    sets = {"zonder koppen": {"host": "127.0.0.1:8088"},
            "browser in LAN via nginx": {"host": "192.168.1.10", "x-real-ip": "192.168.1.50", "x-forwarded-for": "192.168.1.50",
                                         "x-forwarded-proto": "https", "referer": "https://192.168.1.10/", "sec-fetch-site": "same-origin",
                                         "accept": "application/json"}}
    if koppen:
        sets["LAN + koppen van call()"] = dict(sets["browser in LAN via nginx"], **{k.lower(): v for k, v in koppen.items()})
    kop("proefverzoeken binnen het proces (status en begin van het antwoord)")
    uitslag = {}
    for naam, k in sets.items():
        for p in paden:
            try:
                st, body = asyncio.run(_asgi(A.app, "GET", p, k))
            except Exception as ex:
                st, body = -1, repr(ex)
            uitslag[(naam, p)] = st
            print(f"  {naam:<26} GET {p:<20} → {st}  {maskeer(body[:150], alleen_tokens=True).replace(chr(10), ' ')}")
    kop("conclusie")
    pag = [(n, p) for (n, p), st in uitslag.items() if p in ("/api/state", "/api/poortwachter", "/api/geheugen") and st == 200]
    inz = [(n, p) for (n, p), st in uitslag.items() if p == "/api/inzicht/kort" and st == 200]
    if inz:
        print("De Inzicht-API werkt binnen het proces met:", ", ".join(sorted({n for n, _ in inz})))
        print("Faalt het in de browser toch? Herlaad de pagina met Ctrl+F5 (nieuwe inzicht.js). Blijft het: dan ligt het aan nginx\n"
              "of aan iets wat de browser meestuurt; stuur dan ook: journalctl -u aiverslag-web --since -10min | grep 'guard weigert'")
    elif pag:
        print("De gewone pagina-API werkt, de Inzicht-API niet: stuur deze volledige uitvoer door.")
    else:
        print("Ook de gewone pagina-API weigert binnen het proces: de beveiliging steunt op iets wat hier niet nagebootst wordt "
              "(bv. login of cookie). Stuur deze uitvoer door.")
    sys.stdout.flush()
    os._exit(0)


if __name__ == "__main__":
    main()
