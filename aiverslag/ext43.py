# ext43 — AI-verslag V5 fase 2: de AI-firewallanalist. Bronadapters (Insight/Netflow, Unbound, WireGuard, OpenVPN, IPsec,
# IPv6, pf_statistics, pfTop, routes, CARP, swap, mbuf, auth-audit, HAProxy, ACME, nginx, Caddy, syslog, packet capture),
# verrijkingen (DoH, ASN/geo, reverse DNS, JA3, risicoscore, servicebanners), packet capture met goedkeuring, extern bewijs voor
# het bewijsmodel, de analist (hypothese → gereedschap → bewijs → bewijsmodel → oordeel → verhaal → playbook) met budget en
# hallucinatiecontrole, en 14 playbooks. De AI verzamelt en legt uit; alleen het bewijsmodel beslist.
# Inhaken: onderaan app.py `ext43.routes(app, guard)`. Het bewijsmodel laadt extern bewijs zelf (v3/bewijs.py, Bron-haak).
import os, sys, time

ROUTES = {"analist": "ext43:g_overzicht", "analist/run": "ext43:g_run", "analist/incident": "ext43:g_incident",
          "analist/tools": "ext43:g_tools", "analist/bewijs": "ext43:g_bewijs", "analist/kosten": "ext43:g_kosten", "analist/tijd": "ext43:g_tijd",
          "analist/hypothesen": "ext43:g_hypothesen", "analist/bronnen": "ext43:g_bronnen", "playbooks": "ext43:g_playbooks", "pcap": "ext43:g_pcap"}
POSTS = {"analist/start": "ext43:p_start", "analist/bewijs/intrekken": "ext43:p_intrekken", "analist/bronnen/test": "ext43:p_bronnen_test",
         "pcap/aanvragen": "ext43:p_pcap_aanvragen", "pcap/beslis": "ext43:p_pcap_beslis"}


def log(*a):
    print("ext43:", *a, file=sys.stderr, flush=True)


def _q(req, k, d=None):
    try:
        return req.query_params.get(k) or d
    except Exception:
        return d


def _ip(req):
    try:
        from kern.export import web as ew
        return ew._ip(req)
    except Exception:
        return None


def _ua(req):
    try:
        return (req.headers.get("user-agent") or "")[:200]
    except Exception:
        return None


def _int(x, d, lo, hi):
    try:
        v = int(x)
    except (TypeError, ValueError):
        return d
    return max(lo, min(hi, v))


# ---------------------------------------------------------------- GET
def g_overzicht(req, body):
    from kern import analist
    return analist.overzicht()


def g_run(req, body):
    from kern import analist
    rid = _q(req, "id")
    return (analist.run(rid) or {}) if rid else {}


def g_incident(req, body):
    from kern import analist
    return analist.voor_incident(_q(req, "id"))


def g_tools(req, body):
    from kern import analist, gereedschap
    return dict(analist.tools_stats(_int(_q(req, "dagen"), 7, 1, 90)), catalogus=gereedschap.catalogus())


def g_bewijs(req, body):
    from kern import bewijs_extra
    return {"bewijs": bewijs_extra.lijst(n=_int(_q(req, "n"), 200, 1, 1000)), "families": bewijs_extra.FAMILIES}


def g_kosten(req, body):
    from kern import analist
    return analist.kosten(_int(_q(req, "dagen"), 30, 1, 365))


def g_tijd(req, body):
    from kern import analist
    return analist.tijd(_int(_q(req, "dagen"), 30, 1, 365))


def g_hypothesen(req, body):
    from kern import analist
    return analist.hypothesen(_int(_q(req, "n"), 50, 1, 500))


def g_bronnen(req, body):
    from kern import bronnen
    return {"bronnen": bronnen.alle_status()}


def g_playbooks(req, body):
    from kern import playbooks
    return {"playbooks": playbooks.catalogus()}


def g_pcap(req, body):
    from kern import pcap
    return pcap.overzicht(_int(_q(req, "n"), 50, 1, 500))


# ---------------------------------------------------------------- POST
def p_start(req, body):
    from kern import analist
    b = body or {}
    for soort in ("incident", "key", "ip"):
        if b.get(soort):
            r = analist.start(soort, b[soort], trigger="knop", door=_ip(req) or "gebruiker")
            from kern import werkdb
            c = werkdb.verbind()
            try:
                werkdb.beslis_log(c, "analist", r["run"], "gestart", ip=_ip(req), ua=_ua(req), data={soort: str(b[soort])[:200]})
            finally:
                c.close()
            return r
    raise ValueError("geef een incident, key of ip")


def p_intrekken(req, body):
    from kern import bewijs_extra, werkdb
    b = body or {}
    bid = str(b.get("id") or "")
    if not bid.startswith("X") or len(bid) != 11:
        raise ValueError("ongeldige bewijs-id")
    reden = str(b.get("reden") or "").strip()[:300]
    if len(reden) < 3:
        raise ValueError("geef een reden")
    if not bewijs_extra.trek_in(bid, door="gebruiker", reden=reden):
        raise ValueError("onbekend bewijsstuk")
    c = werkdb.verbind()
    try:
        werkdb.beslis_log(c, "bewijs", bid, "ingetrokken", ip=_ip(req), ua=_ua(req), reden=reden)
    finally:
        c.close()
    return {"ok": True, "uitleg": "het bewijsstuk telt niet meer mee vanaf de volgende ronde van het bewijsmodel (10-minutentaak)"}


def p_bronnen_test(req, body):
    from kern import wachtrij
    r = wachtrij.voeg_toe("bronnen", sleutel="bronnen:test", prio=3, bron="web", max_s=300)
    try:
        wachtrij.start()
    except Exception:
        pass
    return {"ok": True, "taak": r["id"], "nieuw": r["nieuw"]}


def p_pcap_aanvragen(req, body):
    from kern import pcap
    b = body or {}
    r = pcap.aanvragen(b.get("host"), b.get("poort"), b.get("proto"), reden=b.get("reden") or "", aanvrager="gebruiker",
                       incident=(str(b.get("incident"))[:60] if b.get("incident") else None), dev=b.get("dev"), interface=b.get("interface"),
                       door="gebruiker", bevestigd=True, ip=_ip(req), ua=_ua(req))
    return {"ok": r.get("status") not in ("rejected",), "id": r["id"], "status": r["status"], "fout": r.get("fout"), "nieuw": r.get("nieuw")}


def p_pcap_beslis(req, body):
    from kern import pcap
    b = body or {}
    r = pcap.beslis(str(b.get("id") or ""), str(b.get("besluit") or ""), door="gebruiker", ip=_ip(req), ua=_ua(req))
    return {"ok": True, "id": r["id"], "status": r["status"]}


# ---------------------------------------------------------------- inhaken
def _fn(spec):
    import importlib
    mod, naam = spec.split(":")
    if mod == "ext43":
        return globals()[naam]
    return getattr(importlib.import_module(mod), naam)


def routes(app, guard):
    if getattr(app.state, "aiv_ext43", False):
        return
    app.state.aiv_ext43 = True
    from v2 import web as w2
    get, post = {}, {}
    for naam, spec in ROUTES.items():
        try:
            get[naam] = _fn(spec)
        except Exception as ex:
            log(f"route {naam} niet beschikbaar:", repr(ex))
    for naam, spec in POSTS.items():
        try:
            post[naam] = _fn(spec)
        except Exception as ex:
            log(f"route {naam} niet beschikbaar:", repr(ex))
    w2.registreer(app, guard, get, post)
    _download(app, guard)


def _download(app, guard):
    from fastapi import Request, HTTPException
    from fastapi.responses import FileResponse

    @app.get("/api/pcap/{pid}/pcap", include_in_schema=False)
    def pcap_bestand(pid: str, r: Request):
        guard(r)
        from kern import pcap
        try:
            p = pcap.bestand(pid)
        except ValueError:
            raise HTTPException(404, "opname niet gevonden")
        if not p:
            raise HTTPException(404, "opname niet gevonden (of al opgeruimd)")
        pcap.log_download(pid, _ip(r), _ua(r))
        return FileResponse(p, media_type="application/vnd.tcpdump.pcap", filename=f"{pid}.pcap", headers={"Cache-Control": "no-store"})
