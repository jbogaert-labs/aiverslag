# v2/stroom.py — verkeersstalen uit de pf-statetabel van OPNsense (1 API-oproep per meting, standaard elke 10 min).
#  Per meting: wie praat met wie (toestel <-> internet met land/ASN, inkomend per port-forward, verkeer tussen VLAN's,
#  DNS via de firewall of erlangs), bytes sinds de vorige meting, dreigingslijst-contacten en P2P-gedrag.
#  Richting is altijd expliciet: 'uit' = toestel begon, 'in' = internet begon (port-forward), 'intern' = tussen VLAN's.
import os, json, time
from collections import Counter, defaultdict

from . import kern, geo, feeds, cfgxml, opn as opnmod

BT = {51413, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 6969}
GEWOON_HOOG = {1194, 1935, 3074, 3478, 3479, 3480, 3481, 4070, 4500, 5222, 5223, 5228, 8080, 8443, 8883, 9000, 51820}
DOH4 = {"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",
        "9.9.9.11", "149.112.112.11", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15", "94.140.14.140",
        "185.228.168.9", "185.228.169.9", "76.76.2.0", "76.76.10.0", "194.242.2.2", "193.110.81.0", "185.253.5.0"}
DOH6 = {"2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe",
        "2620:fe::9", "2620:119:35::35", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"}
PREV = "stroom_prev.json"


def interval_min():
    return max(1, kern.EI("INZ_INTERVAL", 10))


def leren_tot(c):
    """Tijdstip tot wanneer het systeem 'leert' (nieuwe paren/landen gelden dan als normaal)."""
    eerste = kern.mget(c, "eerste_meting") or kern.nu()
    return eerste + kern.EI("INZ_LEER_DAGEN", 7) * 86400


def p2p_toestellen(c, dagen=7):
    d0 = kern.dag_plus(kern.dag(), -dagen)
    return {r[0] for r in c.execute("SELECT dev FROM p2p WHERE dag>=? GROUP BY dev HAVING SUM(metingen)>=2", (d0,))}


def _dns_soort(ip, poort):
    if poort == 53:
        return "dns"
    if poort == 853:
        return "dot"
    if poort == 443 and (ip in DOH4 or ip in DOH6 or ip.startswith(("45.90.28.", "45.90.30."))):
        return "doh"
    return None


def _eigen_dns():
    return {x.strip() for x in (kern.E("OWN_DNS", "") or "").replace(";", ",").split(",") if x.strip()}


def _laad_prev():
    try:
        with open(os.path.join(kern.DATA, PREV), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _bewaar_prev(ts, s):
    os.makedirs(kern.DATA, exist_ok=True)
    p = os.path.join(kern.DATA, PREV)
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump({"_ts": ts, "s": s}, f, separators=(",", ":"))
    os.replace(p + ".tmp", p)


class _Fwd:
    """Zoekt bij inkomend verkeer de bijhorende port-forward (of WAN-regel/VPN)."""

    def __init__(self, topo):
        self.f = topo.forwards
        self.w = [("wan", r["proto"], r["poort"], r.get("beschrijving", "")) for r in topo.wanregels] + \
                 [("vpn", v["proto"], v["poort"], v.get("soort", "")) for v in topo.vpn]
        self.cache = {}

    def forward(self, proto, wanpoort, doel, doelpoort):
        k = (proto, wanpoort, doel, doelpoort)
        if k in self.cache:
            return self.cache[k]
        beste = None
        for f in self.f:
            if f["proto"] not in (proto, "any"):
                continue
            if f.get("doel") == doel and cfgxml.in_bereik(doelpoort, f.get("doelpoort") or f.get("poort")):
                beste = f"fwd:{f['proto']}/{f['poort']}"
                break
            if beste is None and cfgxml.in_bereik(wanpoort, f.get("poort")):
                beste = f"fwd:{f['proto']}/{f['poort']}"
        if beste is None:
            beste = f"onbekend:{proto}/{wanpoort}>{doel}"
        self.cache[k] = beste
        return beste

    def naar_firewall(self, proto, poort):
        for soort, p, poorten, _ in self.w:
            if p in (proto, "any") and cfgxml.in_bereik(poort, poorten):
                return f"{soort}:{p}/{poorten}"
        return None


def meet(c, c1, topo, client):
    """Eén meting. Geeft een korte samenvatting terug; fouten worden vastgelegd in 'steekproef'."""
    t0 = time.time()
    ts = kern.nu()
    d, u = kern.dag(ts), kern.uur(ts)
    try:
        rows, totaal = client.states(kern.EI("INZ_STATES_MAX", 8000))
    except Exception as ex:
        fout = f"{type(ex).__name__}: {ex}"[:300]
        c.execute("INSERT OR REPLACE INTO steekproef(ts, states, totaal, flows, duur_ms, fout) VALUES(?,?,?,?,?,?)",
                  (ts, 0, 0, 0, int((time.time() - t0) * 1000), fout))
        c.commit()
        return {"fout": fout}
    t_api = time.time() - t0

    if not kern.mget(c, "eerste_meting"):
        kern.mset(c, "eerste_meting", ts)
    lerend = ts < leren_tot(c)
    app = kern.apparaten(c1)
    mac2ip = {v["mac"]: ip for ip, v in app.items() if v.get("mac") and ":" not in ip}
    eigen_dns = _eigen_dns()
    p2p_bekend = p2p_toestellen(c)
    fwd = _Fwd(topo)

    prev = _laad_prev()
    gap_ok = bool(prev.get("_ts")) and 0 < ts - prev["_ts"] <= 3 * interval_min() * 60
    pv = prev.get("s", {}) if gap_ok else {}
    nieuw_prev = {}

    def devkey(ip):
        if ":" not in ip:
            return ip
        mac = topo.ndp.get(ip)
        return mac2ip.get(mac) if mac else None

    flows = {}            # (proto, dev, devpoort, ext, extpoort) -> [dev, devpoort, ext, extpoort, proto, inkomend, up, down, wanpoort]
    intern = {}           # (proto, src, sport, dst, dport) -> [src, dst, dport, proto]
    fw_dns = Counter()
    fw_in = Counter()     # inkomend naar de firewall zelf (VPN/WAN-regel)
    wan_tel = Counter()
    fw_ext = 0
    for r in rows:
        proto, src, sp, dst, dp, nat, np_, b0, b1, sid = opnmod.norm(r)
        if not src or not dst or proto not in ("tcp", "udp", "icmp", "ipv6-icmp", "icmp6", "sctp", "esp", "gre"):
            continue
        d0, d1 = b0, b1
        if sid:
            p = pv.get(sid)
            if p and b0 >= p[0] and b1 >= p[1]:
                d0, d1 = b0 - p[0], b1 - p[1]
            nieuw_prev[sid] = (b0, b1)
        rs, rd = topo.rol(src), topo.rol(dst)
        rn = topo.rol(nat) if nat else None
        kand = [(src, sp, rs), (dst, dp, rd)] + ([(nat, np_, rn)] if nat else [])
        lan = [k for k in kand if k[2] == "lan"]
        ext = [k for k in kand if k[2] == "ext"]
        if lan and ext:
            dev = devkey(lan[0][0])
            if dev is None:
                continue
            inkomend = rs == "ext"
            if rs == "wan" and rn == "lan":
                wan_tel[src] += 1
            wanpoort = next((k[1] for k in kand if k[2] == "wan"), lan[0][1]) if inkomend else None
            key = (proto, dev, lan[0][1], ext[0][0], ext[0][1])
            up, down = (d1, d0) if inkomend else (d0, d1)
            f = flows.get(key)
            if f is None:
                flows[key] = [dev, lan[0][1], ext[0][0], ext[0][1], proto, inkomend, up, down, wanpoort]
            else:
                f[6], f[7] = max(f[6], up), max(f[7], down)
                if inkomend and any(k[2] == "wan" for k in kand):
                    f[8] = wanpoort
        elif rs == "lan" and rd == "lan":
            a, b = devkey(src), devkey(dst)
            if a and b and a != b:
                intern.setdefault((proto, a, sp, b, dp), [a, b, dp, proto])
        elif rs == "lan" and rd == "fw":
            a = devkey(src)
            if a and dp in (53, 853):
                fw_dns[a] += 1
        elif rs in ("wan", "fw") and rd == "ext":
            fw_ext += 1
        elif rs == "ext" and rd in ("wan", "fw"):
            k = fwd.naar_firewall(proto, dp)
            if k:
                fw_in[(k, src)] += 1

    # ------------------------------------------------ per toestel samenvatten
    agg = defaultdict(lambda: {"flows": 0, "ext": set(), "dns": 0, "dns_ext": 0, "lan": set(), "landen": set(), "p2p": set(),
                               "in": 0, "up": 0, "down": 0, "bt": False})
    land_n = defaultdict(lambda: [0, set(), 0])          # (land, richting) -> [flows, ips, bytes]
    land_dev = defaultdict(set)
    dev_land_n = Counter()
    dev_asn_n = Counter()
    asn_naam = {}
    fwd_n = defaultdict(lambda: [0, set(), set(), 0])     # fwd -> [flows, bronnen, dreigingbronnen, bytes]
    in_bron = {}
    dreiging = {}
    dnsx = Counter()
    p2p_min = kern.EI("P2P_MIN_PEERS", 25)
    voor = defaultdict(set)
    bt_dev = set()
    for (proto, dev, dport, eip, eport) in flows:
        if proto in ("tcp", "udp") and eport and dport and eport >= 1024 and dport >= 1024 and eport not in GEWOON_HOOG:
            voor[dev].add(eip)
        if eport in BT or dport in BT:
            bt_dev.add(dev)
    p2p_nu = {d for d, s in voor.items() if len(s) >= p2p_min} | bt_dev
    for (proto, dev, dport, eip, eport), (_, _, _, _, _, inkomend, up, down, wanpoort) in flows.items():
        a = agg[dev]
        a["flows"] += 1
        a["ext"].add(eip)
        a["up"] += up
        a["down"] += down
        cc = geo.land(eip) or "??"
        a["landen"].add(cc)
        richting = "in" if inkomend else ("uit_p2p" if (dev in p2p_nu or dev in p2p_bekend) else "uit")
        ln = land_n[(cc, richting)]
        ln[0] += 1; ln[1].add(eip); ln[2] += up + down
        land_dev[cc].add(dev)
        dev_land_n[(dev, cc)] += 1
        hits = feeds.zoek(eip)
        if hits:
            dreiging[(dev, eip, "in" if inkomend else "uit")] = (",".join(hits), wanpoort if inkomend else eport, cc)
        if inkomend:
            a["in"] += 1
            fid = fwd.forward(proto, wanpoort, dev, dport)
            fn = fwd_n[fid]
            fn[0] += 1; fn[1].add(eip); fn[3] += up + down
            if hits:
                fn[2].add(eip)
            in_bron[(fid, eip)] = (cc, ",".join(hits))
        else:
            ds = _dns_soort(eip, eport) if proto in ("tcp", "udp") else None
            if ds and eip not in eigen_dns:
                a["dns_ext"] += 1
                dnsx[(dev, eip, ds)] += 1
            if eport in BT or dport in BT:
                a["bt"] = True
        if proto in ("tcp", "udp") and eport and dport and eport >= 1024 and dport >= 1024 and eport not in GEWOON_HOOG:
            a["p2p"].add(eip)
        if not inkomend:
            an = geo.asn(eip)
            if an:
                dev_asn_n[(dev, an[0])] += 1
                asn_naam[an[0]] = an[1]
    paren = {}
    for (proto, src, sp, dst, dp), (a_, b_, poort, _) in intern.items():
        agg[src]["lan"].add(dst)
        na, nb = topo.net(src), topo.net(dst)
        if not na or not nb or na[0] == nb[0]:
            continue
        p = 0 if (poort is None or poort >= 49152) else int(poort)
        k = (src, dst, p, proto)
        x = paren.setdefault(k, [na[2] if na else "?", nb[2] if nb else "?", 0])
        x[2] += 1
    for dev, n in fw_dns.items():
        agg[dev]["dns"] += n

    # ------------------------------------------------ wegschrijven
    for dev, a in agg.items():
        is_p2p = dev in p2p_nu
        c.execute("""INSERT INTO dev_uur(dev, dag, uur, n, flows, ext, dns, dns_ext, lan, landen, p2p, inkomend, up, down)
                     VALUES(?,?,?,1,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(dev, dag, uur) DO UPDATE SET n=n+1, flows=flows+excluded.flows, ext=ext+excluded.ext,
                       dns=dns+excluded.dns, dns_ext=dns_ext+excluded.dns_ext, lan=lan+excluded.lan, landen=landen+excluded.landen,
                       p2p=p2p+excluded.p2p, inkomend=inkomend+excluded.inkomend, up=up+excluded.up, down=down+excluded.down""",
                  (dev, d, u, a["flows"], len(a["ext"]), a["dns"], a["dns_ext"], len(a["lan"]), len(a["landen"] - {"??"}),
                   len(a["p2p"]), a["in"], a["up"], a["down"]))
        if is_p2p:
            c.execute("INSERT INTO p2p(dev, dag, metingen) VALUES(?,?,1) ON CONFLICT(dev, dag) DO UPDATE SET metingen=metingen+1", (dev, d))

    eerste_dev = {r[0]: r[1] for r in c.execute("SELECT dev, MIN(dag) FROM dev_uur GROUP BY dev")}
    dev_oud = lambda dev: (eerste_dev.get(dev) or d) <= kern.dag_plus(d, -kern.EI("INZ_LEER_DAGEN", 7))
    nieuw = {"landen": [], "dev_landen": [], "paren": [], "scans": []}
    for (cc, richting), (n, ips, b) in land_n.items():
        c.execute("""INSERT INTO land_dag(dag, land, richting, flows, ips, bytes) VALUES(?,?,?,?,?,?)
                     ON CONFLICT(dag, land, richting) DO UPDATE SET flows=flows+excluded.flows, ips=MAX(ips, excluded.ips),
                     bytes=bytes+excluded.bytes""", (d, cc, richting, n, len(ips), b))
    for cc, devs in land_dev.items():
        if cc == "??":
            continue
        r = c.execute("SELECT devs FROM land_eerst WHERE land=?", (cc,)).fetchone()
        if r is None:
            c.execute("INSERT INTO land_eerst(land, eerst, laatst, flows, devs) VALUES(?,?,?,?,?)",
                      (cc, ts, ts, sum(land_n[(cc, x)][0] for x in ("uit", "uit_p2p", "in")), kern.jd(sorted(devs)[:10])))
            if not lerend:
                nieuw["landen"].append(cc)
                wie = ", ".join(kern.kortnaam(x, app) for x in sorted(devs)[:4])
                p2p_alleen = all(x in p2p_bekend or x in p2p_nu for x in devs)
                kern.gebeurtenis(c, "land_nieuw", cc, f"Eerste verkeer ooit met {geo.naam(cc)} ({wie})" + (" — via P2P" if p2p_alleen else ""),
                                 {"land": cc, "devs": sorted(devs)[:10], "p2p": p2p_alleen}, ts)
        else:
            oud = set(json.loads(r[0] or "[]"))
            c.execute("UPDATE land_eerst SET laatst=?, flows=flows+?, devs=? WHERE land=?",
                      (ts, sum(land_n[(cc, x)][0] for x in ("uit", "uit_p2p", "in")), kern.jd(sorted(oud | devs)[:10]), cc))
    for (dev, cc), n in dev_land_n.items():
        if cc == "??":
            continue
        r = c.execute("SELECT laatste_dag FROM dev_land WHERE dev=? AND land=?", (dev, cc)).fetchone()
        if r is None:
            c.execute("INSERT INTO dev_land(dev, land, eerst, laatst, flows, dagen, laatste_dag) VALUES(?,?,?,?,?,1,?)", (dev, cc, ts, ts, n, d))
            if not lerend and dev_oud(dev) and dev not in p2p_bekend and dev not in p2p_nu:
                nieuw["dev_landen"].append((dev, cc))
                kern.gebeurtenis(c, "dev_land_nieuw", f"{dev}|{cc}", f"{kern.toon(dev, app)}: eerste keer verkeer met {geo.naam(cc)}",
                                 {"dev": dev, "land": cc}, ts)
        else:
            c.execute("UPDATE dev_land SET laatst=?, flows=flows+?, dagen=dagen+(CASE WHEN laatste_dag=? THEN 0 ELSE 1 END), laatste_dag=? "
                      "WHERE dev=? AND land=?", (ts, n, d, d, dev, cc))
    for (dev, asn), n in dev_asn_n.items():
        if dev in p2p_nu or dev in p2p_bekend:
            continue
        c.execute("""INSERT INTO dev_asn(dev, asn, naam, eerst, laatst, flows) VALUES(?,?,?,?,?,?)
                     ON CONFLICT(dev, asn) DO UPDATE SET laatst=excluded.laatst, flows=flows+excluded.flows""",
                  (dev, asn, asn_naam.get(asn, ""), ts, ts, n))
    for (src, dst, poort, proto), (na, nb, n) in paren.items():
        r = c.execute("SELECT status, laatste_dag FROM paar WHERE src=? AND dst=? AND poort=? AND proto=?", (src, dst, poort, proto)).fetchone()
        if r is None:
            status = "geleerd" if lerend else "nieuw"
            c.execute("INSERT INTO paar(src, dst, poort, proto, src_net, dst_net, eerst, laatst, n, dagen, laatste_dag, status) "
                      "VALUES(?,?,?,?,?,?,?,?,?,1,?,?)", (src, dst, poort, proto, na, nb, ts, ts, n, d, status))
            if status == "nieuw":
                nieuw["paren"].append((src, dst, poort, proto))
                kern.gebeurtenis(c, "paar_nieuw", f"{src}>{dst}:{poort}/{proto}",
                                 f"Nieuw intern verkeer: {kern.toon(src, app)} [{na}] → {kern.toon(dst, app)} [{nb}] "
                                 f"{proto}/{poort or 'dynamisch'}", {"src": src, "dst": dst, "poort": poort, "proto": proto}, ts)
        else:
            c.execute("UPDATE paar SET laatst=?, n=n+?, dagen=dagen+(CASE WHEN laatste_dag=? THEN 0 ELSE 1 END), laatste_dag=? "
                      "WHERE src=? AND dst=? AND poort=? AND proto=?", (ts, n, d, d, src, dst, poort, proto))
    # interne scan: één toestel naar veel interne doelen/poorten in andere VLAN's
    doelen, poorten_ = defaultdict(set), defaultdict(set)
    for (src, dst, poort, proto) in paren:
        doelen[src].add(dst)
        poorten_[src].add((dst, poort))
    for src in doelen:
        if len(doelen[src]) >= kern.EI("INZ_SCAN_DOELEN", 12) or len(poorten_[src]) >= kern.EI("INZ_SCAN_POORTEN", 25):
            nieuw["scans"].append(src)
            kern.gebeurtenis(c, "scan_intern", f"{src}|{d}|{u}",
                             f"{kern.toon(src, app)} maakte verbinding met {len(doelen[src])} interne adressen / {len(poorten_[src])} poorten "
                             f"in andere VLAN's binnen één meting (mogelijke scan)", {"src": src, "doelen": len(doelen[src])}, ts)
    for fid, (n, bronnen, slecht, b) in fwd_n.items():
        c.execute("""INSERT INTO inkomend(fwd, dag, flows, bronnen, dreiging, bytes) VALUES(?,?,?,?,?,?)
                     ON CONFLICT(fwd, dag) DO UPDATE SET flows=flows+excluded.flows, bronnen=MAX(bronnen, excluded.bronnen),
                     dreiging=dreiging+excluded.dreiging, bytes=bytes+excluded.bytes""", (fid, d, n, len(bronnen), len(slecht), b))
    for (k, src), n in fw_in.items():
        cc = geo.land(src) or "??"
        hits = feeds.zoek(src)
        c.execute("""INSERT INTO inkomend(fwd, dag, flows, bronnen, dreiging, bytes) VALUES(?,?,?,1,?,0)
                     ON CONFLICT(fwd, dag) DO UPDATE SET flows=flows+excluded.flows, dreiging=dreiging+excluded.dreiging""",
                  (k, d, n, 1 if hits else 0))
        in_bron[(k, src)] = (cc, ",".join(hits))
    for (fid, ip), (cc, hits) in in_bron.items():
        c.execute("""INSERT INTO in_bron(fwd, ip, land, eerst, laatst, n, dreiging) VALUES(?,?,?,?,?,1,?)
                     ON CONFLICT(fwd, ip) DO UPDATE SET laatst=excluded.laatst, n=n+1, dreiging=excluded.dreiging""",
                  (fid, ip, cc, ts, ts, hits or None))
    for (dev, ip, richting), (lijst, poort, cc) in dreiging.items():
        c.execute("""INSERT INTO dreiging_contact(dev, ip, lijst, richting, poort, land, eerst, laatst, n) VALUES(?,?,?,?,?,?,?,?,1)
                     ON CONFLICT(dev, ip, richting) DO UPDATE SET laatst=excluded.laatst, n=n+1, lijst=excluded.lijst""",
                  (dev, ip, lijst, richting, poort, cc, ts, ts))
    for (dev, server, soort), n in dnsx.items():
        c.execute("""INSERT INTO dns_ext(dev, server, soort, eerst, laatst, n) VALUES(?,?,?,?,?,?)
                     ON CONFLICT(dev, server, soort) DO UPDATE SET laatst=excluded.laatst, n=n+excluded.n""", (dev, server, soort, ts, ts, n))
    if wan_tel:
        kern.mset(c, "wan_states", {"ts": ts, "ips": [ip for ip, _ in wan_tel.most_common(2)]})
    v3res = None
    try:                                   # v3: bestemmingen en apps per toestel (alleen als v3 geïnstalleerd is)
        from v3 import contact as _v3c
        v3res = _v3c.verwerk(c, ts, flows, p2p_nu | p2p_bekend, topo, app)
    except ImportError:
        pass
    except Exception as ex:
        kern.log("v3 contact:", repr(ex))
    duur_ms = int((time.time() - t0) * 1000)
    c.execute("INSERT OR REPLACE INTO steekproef(ts, states, totaal, flows, duur_ms, fout) VALUES(?,?,?,?,?,?)",
              (ts, len(rows), totaal, len(flows) + len(intern), duur_ms, None))
    kern.meting(c, "stroom.states", totaal, ts)
    c.commit()
    _bewaar_prev(ts, nieuw_prev)
    return {"states": len(rows), "totaal": totaal, "flows": len(flows), "intern": len(intern), "toestellen": len(agg),
            "api_s": round(t_api, 2), "duur_ms": duur_ms, "fw_ext": fw_ext, "lerend": lerend, "nieuw": nieuw, "v3": v3res}
