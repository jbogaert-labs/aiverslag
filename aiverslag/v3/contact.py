# v3/contact.py — bestemmingen per toestel uit elke pf-statemeting (wordt aangeroepen vanuit v2/stroom.meet).
#  Bewaart per (toestel, bestemming, poort, richting): eerst/laatst gezien, aantal metingen, bytes, land, netwerkeigenaar en app.
#  Basis voor de attack graph, beacon-herkenning ("altijd verbonden met een zeldzame bestemming"), app-profielen en
#  detecties (SMTP naar buiten, scans naar internet, uploadpieken). P2P-peers (hoge poorten aan beide kanten) van
#  P2P-toestellen worden niet per IP bewaard, tenzij het IP op een dreigingslijst staat.
from collections import defaultdict

from v2 import kern, geo, feeds
from . import appid

UUR_MIN = 1_000_000          # vanaf zoveel upload in één meting onthouden we de bestemming per uur (contact_uur, voor uploadpieken)
GEWOON_HOOG = {1194, 1935, 3074, 3478, 3479, 3480, 3481, 4070, 4500, 5222, 5223, 5228, 8080, 8443, 8883, 9000, 51820}


def verwerk(c, ts, flows, p2p, topo=None, app_namen=None):
    """flows: (proto, dev, devpoort, ext, extpoort) -> [dev, devpoort, ext, extpoort, proto, inkomend, up, down, wanpoort]."""
    zidx = appid.zen_index(c)
    agg = {}
    apps = defaultdict(lambda: [0, 0])
    per_uur = {}
    for (proto, dev, dport, eip, eport), (_, _, _, _, _, inkomend, up, down, wanpoort) in flows.items():
        if ":" in dev:
            continue
        if up:                                    # ook P2P-peers en inkomende sessies: dev_uur.up telt die mee
            x = per_uur.setdefault((dev, eip), [0, 0, 0])
            x[0] += up
            if up > x[1]:
                x[1], x[2] = up, int((wanpoort or dport or 0) if inkomend else (eport or 0))
        hoog = proto in ("tcp", "udp") and (eport or 0) >= 1024 and (dport or 0) >= 1024 and eport not in GEWOON_HOOG
        if dev in p2p and hoog and not feeds.zoek(eip):
            apps[(dev, "BitTorrent/P2P")][0] += 1
            apps[(dev, "BitTorrent/P2P")][1] += (up or 0) + (down or 0)
            continue
        richting = "in" if inkomend else "uit"
        poort = (wanpoort or dport or 0) if inkomend else (eport or 0)
        k = (dev, eip, int(poort or 0), proto, richting)
        a = agg.get(k)
        if a is None:
            agg[k] = [up or 0, down or 0]
        else:
            a[0] += up or 0
            a[1] += down or 0
    n_nieuw = 0
    vandaag = kern.dag(ts)
    for (dev, ip), (up, _, poort) in per_uur.items():
        if up < UUR_MIN:
            continue
        a = geo.asn(ip)
        c.execute("""INSERT INTO contact_uur(dev, dag, uur, ip, poort, up, land, asn) VALUES(?,?,?,?,?,?,?,?)
                     ON CONFLICT(dev, dag, uur, ip) DO UPDATE SET up=up+excluded.up""",
                  (dev, vandaag, kern.uur(ts), ip, poort, int(up), geo.land(ip) or "", a[0] if a else None))
    for (dev, ip, poort, proto, richting), (up, down) in agg.items():
        z = zidx.get((dev, ip)) or zidx.get((None, ip))
        app = appid.classificeer(ip, poort, proto, z) if richting == "uit" else f"Inkomend · {appid.poort_app(poort, proto) or proto + '/' + str(poort)}"
        a = geo.asn(ip)
        c.execute("""INSERT INTO contact(dev, ip, poort, proto, richting, eerst, laatst, n, up, down, land, asn, app) VALUES(?,?,?,?,?,?,?,1,?,?,?,?,?)
                           ON CONFLICT(dev, ip, poort, proto, richting) DO UPDATE SET laatst=excluded.laatst, n=n+1, up=up+excluded.up,
                           down=down+excluded.down, app=excluded.app""",
                        (dev, ip, poort, proto, richting, ts, ts, int(up), int(down), geo.land(ip) or "", a[0] if a else None, app))
        if richting == "uit":
            apps[(dev, app)][0] += 1
            apps[(dev, app)][1] += int(up) + int(down)
    for (dev, app), (n, b) in apps.items():
        c.execute("""INSERT INTO app_dag(dag, dev, app, flows, bytes) VALUES(?,?,?,?,?)
                     ON CONFLICT(dag, dev, app) DO UPDATE SET flows=flows+excluded.flows, bytes=bytes+excluded.bytes""", (vandaag, dev, app, n, b))
        r = c.execute("SELECT eerst FROM app_eerst WHERE dev=? AND app=?", (dev, app)).fetchone()
        if r is None:
            c.execute("INSERT INTO app_eerst(dev, app, eerst, laatst) VALUES(?,?,?,?)", (dev, app, ts, ts))
            n_nieuw += 1
            leer = (kern.mget(c, "eerste_meting") or ts) + kern.EI("INZ_LEER_DAGEN", 7) * 86400
            if ts >= leer and dev not in p2p and n >= 1:
                naam = kern.toon(dev, app_namen or {})
                kern.gebeurtenis(c, "app_nieuw", f"{dev}|{app}", f"{naam}: gebruikt voor het eerst {app}", {"dev": dev, "app": app}, ts)
        else:
            c.execute("UPDATE app_eerst SET laatst=? WHERE dev=? AND app=?", (ts, dev, app))
    return {"contacten": len(agg), "apps_nieuw": n_nieuw}


def recent(c, dev, uren=24, limiet=60):
    """Recente bestemmingen van een toestel (voor de graaf en de tijdlijn)."""
    return [dict(r) for r in c.execute("SELECT * FROM contact WHERE dev=? AND laatst>=? ORDER BY up+down DESC LIMIT ?",
                                       (dev, kern.nu() - uren * 3600, limiet))]
