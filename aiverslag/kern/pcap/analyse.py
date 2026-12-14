# kern/pcap/analyse.py — van een opname naar feiten en extern bewijs (ext43). Deterministisch, zonder AI:
#   - feiten P<id>.<n> (flows, DNS-vragen, TLS-SNI + JA3, HTTP-hosts, QUIC) met het tijdstip van het pakket;
#   - elke SNI/DNS-vraag/HTTP-host tegen de dreigingsfeeds (v4.intel.domein), elk extern IP tegen v4.intel.ip, elke JA3 tegen de
#     JA3-lijst, DoH/DoT/rechtstreekse DNS tegen de DoH-lijst;
#   - treffers → bewijs_extra (bron 'pcap'; families pcap/ja3/doh; c2/malware 2,5 hard, phishing 2,0, overig 0,8; ja3 2,0; doh ≤ 1,5);
#   - niets verdachts in ≥ 20 pakketten → één 'niets'-stuk (telt licht tegen een dreigingsclaim, alleen in de groepen van DREIGING).
import ipaddress

from . import ontleed

CAT_W = {"c2": (2.5, True), "malware": (2.5, True), "phishing": (2.0, False)}


def _privaat(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not a.is_global and not a.is_multicast and not a.is_unspecified


def _publiek(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _fw_adressen():
    try:
        from v2 import kern as k2
        c = k2.db()
        try:
            t = k2.mget(c, "topo_api") or {}
        finally:
            c.close()
        return set(t.get("fw") or []) | set(t.get("wan") or [])
    except Exception:
        return set()


def _ref_deel(x):
    import re
    return re.sub(r"[^\w.:\-/@%>]", "_", str(x))[:80]


def feiten_van(pid, res):
    """De feiten P<pid>.<n> uit een ontleding (voor de hallucinatiecontrole en de GUI)."""
    feiten, n = [], 0

    def f(tekst, ts, soort):
        nonlocal n
        n += 1
        feiten.append({"id": f"P{pid}.{n}", "tekst": tekst[:300], "ts": int(ts) if ts else None, "bron": "pcap", "soort": soort})
    for fl in res.get("flows", [])[:12]:
        poort = f":{fl['dport']}" if fl.get("dport") is not None else ""
        f(f"flow {fl['proto']} {fl['src']} → {fl['dst']}{poort}: {fl['pakketten']} pakketten, {fl['bytes']} bytes", fl.get("eerst"), "flow")
    gezien = set()
    for q in res.get("dns", []):
        if q.get("richting") != "vraag" or (q["client"], q["vraag"]) in gezien or len(gezien) >= 25:
            continue
        gezien.add((q["client"], q["vraag"]))
        f(f"DNS {q.get('type')} {q['vraag']} gevraagd door {q['client']} aan {q.get('server')}", q.get("ts"), "dns")
    for t in res.get("tls", [])[:25]:
        f(f"TLS ClientHello {t['src']} → {t['dst']}:{t.get('dport')} SNI {t.get('sni') or '(geen)'} {t.get('versie') or ''} JA3 {t.get('ja3_md5')}",
          t.get("ts"), "tls")
    for h in res.get("http", [])[:10]:
        f(f"HTTP {h.get('methode')} {h.get('host') or h.get('dst')}{h.get('pad') or ''} van {h['src']} (UA {(h.get('ua') or '?')[:60]})", h.get("ts"), "http")
    for q in res.get("quic", [])[:5]:
        f(f"QUIC {q['src']} → {q['dst']}:443", q.get("ts"), "quic")
    return feiten


def _intel_dom(dom):
    try:
        from v4 import intel
        return intel.domein(dom) or []
    except Exception:
        return []


def _intel_ip(ip):
    try:
        from v4 import intel
        return intel.ip(ip) or []
    except Exception:
        return []


def treffers_van(res, host, dev=None):
    """Treffers (deterministisch) met per treffer een voorstel voor een bewijsstuk."""
    from ..verrijk import doh as vdoh, tls as vtls
    fw = _fw_adressen()
    eigen_dns = vdoh.eigen_dns() | fw
    uit = []

    def toestel(*kandidaten):
        for k in kandidaten:
            if k and _privaat(k) and k not in fw:
                return k
        return dev if dev else None
    # domeinen: DNS-vragen, SNI, HTTP-host
    doms = {}
    for q in res.get("dns", []):
        if q.get("richting") == "vraag" and q.get("vraag"):
            doms.setdefault(q["vraag"].lower().strip("."), (q["client"], q.get("ts"), "DNS-vraag"))
    for t in res.get("tls", []):
        if t.get("sni"):
            doms.setdefault(t["sni"].lower().strip("."), (t["src"], t.get("ts"), "TLS-SNI"))
    for h in res.get("http", []):
        if h.get("host"):
            doms.setdefault(str(h["host"]).split(":")[0].lower().strip("."), (h["src"], h.get("ts"), "HTTP-host"))
    for dom, (wie, ts, hoe) in list(doms.items())[:300]:
        for t in _intel_dom(dom)[:3]:
            w, hard = CAT_W.get(t.get("cat"), (0.8, False))
            d = toestel(wie)
            uit.append({"soort": "domein", "waarde": dom, "toestel": d, "ts": ts, "cat": t.get("cat"), "lijst": t.get("label"),
                        "stuk": {"fam": "pcap", "teken": "+", "w": w, "hard": hard, "ts": ts,
                                 "tekst": f"{d or wie} {hoe} {dom} staat op {t.get('label')} ({t.get('cat_label') or t.get('cat')}) — gezien in packet capture",
                                 "ref": f"pcap:{_ref_deel(d or wie)}>{_ref_deel(dom)}"}})
            break
    # externe IP's in de flows
    ips = {}
    for fl in res.get("flows", []):
        for a, b in ((fl["src"], fl["dst"]), (fl["dst"], fl["src"])):
            if _publiek(b) and b not in fw:
                ips.setdefault(b, (a, fl.get("eerst"), fl.get("dport")))
    for ip, (wie, ts, poort) in list(ips.items())[:300]:
        for t in _intel_ip(ip)[:3]:
            w, hard = CAT_W.get(t.get("cat"), (0.8, False))
            d = toestel(wie)
            uit.append({"soort": "ip", "waarde": ip, "toestel": d, "ts": ts, "cat": t.get("cat"), "lijst": t.get("label"),
                        "stuk": {"fam": "pcap", "teken": "+", "w": w, "hard": hard, "ts": ts,
                                 "tekst": f"{d or wie} had verkeer met {ip} (op {t.get('label')}, {t.get('cat_label') or t.get('cat')}) — gezien in packet capture",
                                 "ref": f"pcap:{_ref_deel(d or wie)}>{ip}"}})
            break
    # JA3
    per_dev = {}
    for t in res.get("tls", []):
        per_dev.setdefault((t["src"], t.get("ja3_md5")), 0)
        per_dev[(t["src"], t.get("ja3_md5"))] += 1
    for t in res.get("tls", []):
        b = vtls.beoordeel(t, per_dev.get((t["src"], t.get("ja3_md5")), 0))
        if b.get("bekend_slecht"):
            d = toestel(t["src"])
            uit.append({"soort": "ja3", "waarde": t.get("ja3_md5"), "toestel": d, "ts": t.get("ts"), "cat": "malware", "lijst": b.get("label"),
                        "stuk": {"fam": "ja3", "teken": "+", "w": 2.0, "hard": False, "ts": t.get("ts"),
                                 "tekst": f"{d or t['src']} gebruikt een TLS-client met een gekende kwaadaardige JA3 ({t.get('ja3_md5')}, {b.get('label') or 'lijst'})",
                                 "ref": f"ja3:{_ref_deel(d or t['src'])}:{t.get('ja3_md5')}"}})
    # DNS-omzeiling: DoH-SNI, DoH-IP op 443, DoT 853, rechtstreekse DNS naar buiten
    omz = {}
    for t in res.get("tls", []):
        if vdoh.is_doh_dom(t.get("sni")) or (t.get("dport") == 443 and vdoh.is_doh_ip(t["dst"])):
            omz.setdefault((t["src"], t.get("sni") or t["dst"]), ("DNS-over-HTTPS", 1.5, t.get("ts")))
    for fl in res.get("flows", []):
        if fl["proto"] == "tcp" and fl.get("dport") == 853 and _publiek(fl["dst"]) and fl["dst"] not in eigen_dns:
            omz.setdefault((fl["src"], fl["dst"]), ("DNS-over-TLS (853)", 1.2, fl.get("eerst")))
        if fl.get("dport") == 53 and _publiek(fl["dst"]) and fl["dst"] not in eigen_dns and _privaat(fl["src"]):
            omz.setdefault((fl["src"], fl["dst"]), ("rechtstreekse DNS (53)", 0.8, fl.get("eerst")))
    for (wie, server), (hoe, w, ts) in list(omz.items())[:10]:
        d = toestel(wie)
        if not d:
            continue
        uit.append({"soort": "doh", "waarde": server, "toestel": d, "ts": ts, "cat": "dns_omzeil", "lijst": hoe,
                    "stuk": {"fam": "doh", "teken": "+", "w": w, "hard": False, "ts": ts,
                             "tekst": f"{d} gebruikt {hoe} via {server}, langs de eigen resolver om — gezien in packet capture",
                             "ref": f"doh:{_ref_deel(d)}:{_ref_deel(server)}"}})
    return uit


def analyseer_bestand(pid, pad, aanvraag, met_bewijs=True):
    """Ontleedt het bestand en legt de treffers vast als extern bewijs. Geeft het analyseresultaat (voor pcap.analyse)."""
    res = ontleed.ontleed(pad)
    return verwerk(pid, res, aanvraag, met_bewijs=met_bewijs)


def verwerk(pid, res, aanvraag, met_bewijs=True):
    host = aanvraag.get("host")
    dev = host if host and _privaat(host) else None
    feiten = feiten_van(pid, res)
    tr = treffers_van(res, host, dev)
    feitentekst = " ".join(f["tekst"] for f in feiten) + " " + " ".join(t["stuk"]["tekst"] for t in tr)
    bewijs, fouten = [], []
    if met_bewijs:
        from .. import bewijs_extra
        for t in tr:
            d = t.get("toestel")
            if t["soort"] in ("domein", "ip") and not d:
                ent_soort, ent = ("ip", t["waarde"]) if t["soort"] == "ip" else ("dom", t["waarde"])
            else:
                ent_soort, ent = "dev", d
            if not ent:
                continue
            claims = ["dns_omzeil"] if t["stuk"]["fam"] == "doh" else ["dreiging"]
            try:
                bewijs.append(bewijs_extra.voeg_toe(t["stuk"], ent_soort, ent, bron="pcap", bron_id=pid, claims=claims,
                                                    incident=aanvraag.get("incident"), run=aanvraag.get("run"), feiten=feitentekst))
            except ValueError as ex:
                fouten.append(str(ex)[:200])
        n = (res.get("tellers") or {}).get("pakketten", 0)
        if not tr and n >= 20 and dev:
            try:
                bewijs.append(bewijs_extra.voeg_toe(
                    {"fam": "pcap", "teken": "0", "w": 0.5, "ts": (res.get("periode") or {}).get("laatst"),
                     "tekst": f"packet capture van {dev} ({n} pakketten): geen verkeer naar gekende kwaadaardige bestemmingen",
                     "ref": f"pcap:{_ref_deel(dev)}:schoon:{pid}"}, "dev", dev, bron="pcap", bron_id=pid, claims=["dreiging"],
                    incident=aanvraag.get("incident"), run=aanvraag.get("run"), feiten=feitentekst))
            except ValueError as ex:
                fouten.append(str(ex)[:200])
    t = res.get("tellers") or {}
    sni = sorted({x.get("sni") for x in res.get("tls", []) if x.get("sni")})
    vragen = sorted({x.get("vraag") for x in res.get("dns", []) if x.get("richting") == "vraag" and x.get("vraag")})
    sam = (f"{t.get('pakketten', 0)} pakketten, {len(res.get('flows', []))} flows, {len(vragen)} DNS-namen, {len(sni)} TLS-namen"
           + (f"; {len(tr)} treffer(s): " + ", ".join(f"{x['waarde']} ({x.get('lijst') or x.get('cat')})" for x in tr[:4]) if tr else "; geen treffers op de dreigingslijsten"))
    return {"samenvatting": sam, "tellers": t, "periode": res.get("periode"), "feiten": feiten, "treffers": [{k: v for k, v in x.items() if k != "stuk"} for x in tr],
            "bewijs": bewijs, "bewijs_fouten": fouten, "flows": res.get("flows", [])[:50], "dns": res.get("dns", [])[:200],
            "tls": res.get("tls", [])[:100], "http": res.get("http", [])[:50], "quic": res.get("quic", [])[:20], "icmp": res.get("icmp")}
