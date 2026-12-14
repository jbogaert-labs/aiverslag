# v2/context.py — gemeten feiten uit Inzicht als context voor de AI (achteraan de prompt, samen met de vakkennis).
#  Alleen ONAFHANKELIJK bewijs (wat de firewall zelf mat): P2P-gedrag, gedragsverandering, contacten met abuse.ch/
#  Spamhaus/ET-lijsten, nieuwe landen en nieuwe interne verbindingen; voor externe IP's: land, netwerkeigenaar en lijsten.
#  Bewust NIET de risicoscore: die bevat eerdere AI-oordelen en zou een zelfversterkende lus maken.
#  Lost o.a. op: Plex-media2 'hoog/mogelijke C2' naast Plex-media3 'normaal P2P' (beide krijgen nu 'gemeten P2P-toestel').
import time, json

from . import kern, geo, feeds

_C = {"t": 0, "d": None}


def _laad():
    if _C["d"] is not None and time.time() - _C["t"] < 120:
        return _C["d"]
    d = {"risico": {}, "dreiging": {}, "landen": {}, "paren": {}, "p2p": set(), "namen": {}, "eigen": set(), "ok": False}
    try:
        c = kern.db()
        try:
            t0 = kern.nu() - 30 * 86400
            for r in c.execute("SELECT dev, gedrag, gedrag_tekst, p2p FROM risico"):
                d["risico"][r["dev"]] = dict(r)
            for r in c.execute("SELECT dev, ip, lijst, richting, poort, laatst FROM dreiging_contact WHERE laatst>=? ORDER BY laatst DESC", (t0,)):
                d["dreiging"].setdefault(r["dev"], []).append(dict(r))
            leer = (kern.mget(c, "eerste_meting") or kern.nu()) + kern.EI("INZ_LEER_DAGEN", 7) * 86400
            for r in c.execute("SELECT dev, land FROM dev_land WHERE eerst>=? AND eerst>=?", (t0, leer)):
                d["landen"].setdefault(r["dev"], []).append(r["land"])
            for r in c.execute("SELECT src, dst, poort, proto FROM paar WHERE status='nieuw' AND eerst>=?", (t0,)):
                d["paren"].setdefault(r["src"], []).append(f"{r['dst']}:{r['poort'] or 'dyn'}")
            d0 = kern.dag_plus(kern.dag(), -7)
            d["p2p"] = {r[0] for r in c.execute("SELECT dev FROM p2p WHERE dag>=? GROUP BY dev HAVING SUM(metingen)>=2", (d0,))}
            d["eigen"] = {r[0] for r in c.execute("SELECT waarde FROM eigen")}
            d["ok"] = bool(c.execute("SELECT 1 FROM steekproef WHERE fout IS NULL LIMIT 1").fetchone())
        finally:
            c.close()
        try:
            c1 = kern.v1()
            try:
                d["namen"] = {ip: kern.kortnaam(ip, a) for a in [kern.apparaten(c1)] for ip in a}
            finally:
                c1.close()
        except Exception:
            pass
    except Exception as ex:
        kern.log("context laden:", repr(ex))
    _C.update(t=time.time(), d=d)
    return d


def _toestel(ip, d):
    delen = []
    if ip in d["p2p"] or (d["risico"].get(ip) or {}).get("p2p"):
        delen.append("gemeten P2P/BitTorrent-toestel (veel peers op hoge poorten: contacten met thuis-IP's op blocklists zijn daar normaal)")
    r = d["risico"].get(ip)
    if r is not None:
        g = r.get("gedrag") or 0
        if g >= 5:
            delen.append(f"gedrag sterk afwijkend ({kern.getal(g, 1)}/10: {kern.clip((r.get('gedrag_tekst') or '').split(';')[0], 90)})")
        elif g >= 2:
            delen.append(f"gedrag licht afwijkend ({kern.getal(g, 1)}/10)")
        else:
            delen.append("gedrag zoals gewoonlijk")
    dr = d["dreiging"].get(ip) or []
    uit = [x for x in dr if x["richting"] == "uit"]
    inn = [x for x in dr if x["richting"] == "in"]
    if uit:
        x = uit[0]
        delen.append(f"maakte zelf verbinding met {len(uit)} IP('s) op abuse.ch/Spamhaus/ET-lijsten (o.a. {x['ip']}:{x['poort']}, {feeds.label((x['lijst'] or '').split(','))}, "
                     f"{kern.tijdstip(x['laatst'])})")
    elif d["ok"]:
        delen.append("geen eigen verbindingen met IP's op abuse.ch/Spamhaus/ET-lijsten (30 d)")
    if inn:
        delen.append(f"{len(inn)} lijst-IP('s) kwamen binnen via een port-forward naar dit toestel")
    if d["landen"].get(ip):
        delen.append("nieuwe landen: " + ", ".join(sorted(set(d["landen"][ip]))[:5]))
    if d["paren"].get(ip):
        p = d["paren"][ip]
        delen.append(f"{len(p)} nieuwe verbinding(en) naar andere VLAN's (o.a. {', '.join(p[:2])})")
    if not delen:
        return None
    naam = d["namen"].get(ip)
    return kern.clip(f"- {ip}{f' ({naam})' if naam and naam != ip else ''}: " + "; ".join(delen), 330)


def _extern(ip, d):
    if ip in d["eigen"]:
        return None
    cc, a = geo.land(ip), geo.asn(ip)
    lijsten = feeds.zoek(ip)
    delen = []
    if cc or a:
        delen.append(", ".join(x for x in (geo.naam(cc) if cc else "", f"AS{a[0]} {a[1]}" if a else "") if x))
    delen.append(f"OP DREIGINGSLIJST: {feeds.label(lijsten)}" if lijsten else "niet op abuse.ch/Spamhaus/ET-lijsten")
    return f"- {ip}: " + "; ".join(delen)


def blok(tekst, max_tekens=None):
    """Context-tekst voor achteraan een prompt, of '' als er niets zinnigs te melden is."""
    if not tekst or not kern.aan("CONTEXT_IN_PROMPT", True):
        return ""
    intern = kern.interne_ips(tekst)[:4]
    extern = []
    for ip in kern.IPRE.findall(tekst):
        if kern.publiek(ip) and ip not in extern:
            extern.append(ip)
    extern = extern[:3]
    if not intern and not extern:
        return ""
    d = _laad()
    if not d["ok"] and not d["risico"]:
        return ""
    regels = [x for x in [_toestel(ip, d) for ip in intern] + [_extern(ip, d) for ip in extern] if x]
    if not regels:
        return ""
    out = "\nINZICHT (gemeten door de firewall zelf, onafhankelijk van eerdere AI-oordelen):\n" + "\n".join(regels)
    max_tekens = max_tekens or kern.EI("CONTEXT_MAX_TEKENS", 1100)
    if len(out) > max_tekens:
        out = out[:max_tekens].rsplit("\n", 1)[0]
    return out


def vergeet_cache():
    _C["t"] = 0
