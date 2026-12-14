# ext57 — 🔎 IP-analyse (Inzicht 57.0): aanmeldingen en verbindingen per IP, sorteren, filteren (ook per intern IP), CSV.
#  GET  /api/inzicht/ipanalyse                        de stand van de bronnen, de groeperingen met hun kolommen, netten, poortnamen
#  GET  /api/inzicht/ipanalyse/aanmeldingen           de lijst (bij offset 0 ook samenvatting en grafiek), parameters: kern/ipanalyse/zoek.py
#  GET  /api/inzicht/ipanalyse/verbindingen           idem, met bron = fw | internet | lan | inkomend
#  POST /api/inzicht/q/ipanalyse[/…]                  de spiegels (zelfde parameters in de body; X-Requested-With + X-Inzicht)
#  GET  /api/inzicht/ipanalyse/aanmeldingen.csv       de CSV (GET en HEAD), eigen route met guard(r): zelfde filters zonder paging
#  GET  /api/inzicht/ipanalyse/verbindingen.csv
# Alleen lezen: geen schrijvende route; de CSV logt zichzelf in het beslislog. Van buitenaf zonder de gekoppelde app: niets
# (kern/web.WAN_ZONDER_APP_NIET); de CSV met V5_EXPORT_ALLEEN_LAN=1 alleen als kern.web.zeker_lan(r).
# Heet niet ext57.py: een ander programma kiest zelf het volgende vrije extNN.py (zie ext56_configuratie.py). Eigen vlag in app.state.
# Inhaken: onderaan app.py `import ext57_ipanalyse; ext57_ipanalyse.routes(app, guard)`.
import os
import sys
import json

VERSIE = "57.0"
MANIFEST = ".ext57-manifest.json"
ROUTES = {"ipanalyse": "g_meta", "ipanalyse/aanmeldingen": "g_aanmeldingen", "ipanalyse/verbindingen": "g_verbindingen"}
CSV = ("aanmeldingen", "verbindingen")
LAN_TEKST = "download alleen vanaf het eigen netwerk (V5_EXPORT_ALLEEN_LAN=1)"
_ST = {"routes": False}


def log(*a):
    print("ext57:", *a, file=sys.stderr, flush=True)


def parameters(req, body=None):
    """De parameters van een lijstvraag uit de body (POST-spiegel) of de query; lijstparameters mogen herhaald worden (komma's)."""
    from kern.ipanalyse import zoek
    p = {}
    for k in zoek.SLEUTELS:
        w = body.get(k) if isinstance(body, dict) else None
        if w not in (None, ""):
            if isinstance(w, (list, tuple)):
                w = ",".join(str(x) for x in w)
            elif isinstance(w, dict):
                w = json.dumps(w)
            p[k] = str(w)
            continue
        try:
            waarden = [x for x in req.query_params.getlist(k) if x != ""]
        except Exception:
            waarden = []
        if waarden:
            p[k] = ",".join(waarden) if k in zoek.LIJST_PARAMETERS else waarden[0]
    return p


def _api(fn, *a, **k):
    """ValueError blijft (400 met een leesbare tekst, zonder gegevens); elke andere fout wordt alleen haar soort (500)."""
    try:
        return fn(*a, **k)
    except ValueError:
        raise
    except Exception as ex:
        log(getattr(fn, "__name__", "?"), type(ex).__name__)
        raise RuntimeError(f"ipanalyse: {type(ex).__name__}") from None


# ---------------------------------------------------------------- GET (en de POST-spiegels via registreer)
def g_meta(req, body):
    from kern.ipanalyse import zoek
    return _api(zoek.meta)


def g_aanmeldingen(req, body):
    from kern.ipanalyse import zoek
    return _api(zoek.lijst, "aanmeldingen", parameters(req, body))


def g_verbindingen(req, body):
    from kern.ipanalyse import zoek
    return _api(zoek.lijst, "verbindingen", parameters(req, body))


# ---------------------------------------------------------------- CSV
def _json(x, code):
    from fastapi.responses import Response
    return Response(json.dumps(x, ensure_ascii=False), status_code=code, media_type="application/json",
                    headers={"Cache-Control": "no-store"})


def _herkomst(r):
    try:
        from kern import web as kw
        return kw.bron_ip(r) or None, (r.headers.get("user-agent") or "")[:200]
    except Exception:
        return None, ""


def csv_route(weergave, guard):
    from fastapi import Request
    from fastapi.responses import Response

    def handler(r: Request):
        guard(r)
        from kern import aan, web as kw
        from kern.ipanalyse import zoek, uitvoer
        if aan("V5_EXPORT_ALLEEN_LAN", False) and not kw.zeker_lan(r):     # eerst de herkomst: geen werk voor wie niet mag
            return _json({"fout": LAN_TEKST, "detail": LAN_TEKST}, 403)
        try:
            v = zoek.csv_vraag(weergave, parameters(r))
        except ValueError as ex:
            return _json({"fout": str(ex)}, 400)
        except Exception as ex:
            log("csv", type(ex).__name__)
            return _json({"fout": f"ipanalyse: {type(ex).__name__}"}, 500)
        try:
            if (r.method or "GET").upper() == "HEAD":
                v.sluit()
                return Response(status_code=200, media_type=uitvoer.MEDIA, headers=uitvoer.koppen(weergave))
            ip, ua = _herkomst(r)
            return uitvoer.antwoord(v, ip, ua)
        except uitvoer.Bezet as ex:
            return _json({"fout": str(ex)}, 429)
        except Exception as ex:
            v.sluit()
            log("csv", type(ex).__name__)
            return _json({"fout": f"ipanalyse: {type(ex).__name__}"}, 500)
    handler.__name__ = f"ipanalyse_csv_{weergave}"
    return handler


# ---------------------------------------------------------------- zelftest (ext19, groep Netwerk)
def t_ipanalyse():
    from kern import ipanalyse as I, werkdb
    from kern.ipanalyse import zoek
    if not _ST["routes"]:
        return "let op", "de routes van ext57 zijn niet geladen", "Controleer de laatste regels van app.py (import ext57_ipanalyse)."
    if not I.actief():
        return "ok", "scherm actief; aanmeldingen verzamelen staat uit (V5_AANM=0)", ""
    if not os.path.exists(werkdb.pad()):
        return "ok", "nog geen werkdatabank", ""
    try:
        c = zoek.werk_ro()
        try:
            uv = c.execute("PRAGMA user_version").fetchone()[0]
            bronnen = zoek._bronstand(c)
        finally:
            c.close()
    except Exception as ex:
        return "let op", f"werk.db niet leesbaar ({type(ex).__name__})", "Zie Taakbeheer en Stappenplan › fase X."
    if uv < 9:
        return "let op", f"werk.db zonder migratie 9 (versie {uv})", "Start de werker opnieuw: hij maakt de tabellen aan."
    tel = {}
    for b in bronnen:
        tel.setdefault(b["status"], []).append(b["id"])
    txt = ", ".join(f"{st}: {len(ids)}" for st, ids in sorted(tel.items()))
    slecht = [b for b in bronnen if b["status"] in ("recht", "fout")]
    syslog = os.environ.get("SYSLOG_DIR") or "/var/log/remote"
    try:
        from kern import E
        syslog = E("SYSLOG_DIR") or syslog
    except Exception:
        pass
    if "syslog" in I.bronnen_aan() and os.path.isdir(syslog) and not os.access(syslog, os.R_OK | os.X_OK):
        return "let op", f"bronnen {txt}; SYSLOG_DIR is niet leesbaar", I.BRON_TIP.get("syslog", "")
    if slecht:
        b = slecht[0]
        return "let op", (f"bronnen {txt}; {b['naam']}: {b['status']}" + (f" ({b['fout']})" if b.get("fout") else ""))[:300], \
            (b.get("tip") or I.BRON_TIP.get(b["id"]) or "Zie Stappenplan › fase X.")
    if not any(b["status"] == "ok" for b in bronnen):
        return "ok", f"nog geen ronde van de verzamelaar (elke {I.interval_min()} min); bronnen {txt}", ""
    return "ok", f"bronnen {txt}", ""


def routes(app, guard):
    if getattr(app.state, "aiv_ext57_ipanalyse", False):
        return
    app.state.aiv_ext57_ipanalyse = True
    from v2 import web as w2
    g = globals()
    w2.registreer(app, guard, {k: g[v] for k, v in ROUTES.items()}, {})
    for weergave in CSV:
        app.add_api_route(f"/api/inzicht/ipanalyse/{weergave}.csv", csv_route(weergave, guard), methods=["GET", "HEAD"],
                          include_in_schema=False)
    _ST["routes"] = True
    try:
        import ext19
        naam = "IP-analyse (ext57)"
        if not any(n == naam for _, n, _ in ext19.CHECKS):
            ext19.CHECKS.append(("Netwerk", naam, t_ipanalyse))
    except Exception as ex:
        log("zelftest:", repr(ex))
