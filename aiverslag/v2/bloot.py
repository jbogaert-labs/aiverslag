# v2/bloot.py — 🪞 externe blootstellingskaart: wat is er van buitenaf bereikbaar, sinds wanneer, en wordt het gebruikt?
#  Combineert: port-forwards + WAN-regels + VPN uit config.xml, Shodan InternetDB (dagelijks, gratis, zonder sleutel),
#  het werkelijke inkomende verkeer (stroom) en dreigingslijst-bronnen. Dagelijkse momentopname -> verschil met gisteren.
#  Geen poortscan van binnenuit: die liegt door hairpin-NAT.
import json

import requests

from . import kern, cfgxml

SHODAN_URL = "https://internetdb.shodan.io/{ip}"
BEHEER = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 8006: "Proxmox", 8007: "Proxmox Backup", 9090: "Cockpit",
          445: "SMB", 139: "NetBIOS", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 2375: "Docker", 9200: "Elasticsearch",
          5985: "WinRM", 5986: "WinRM", 1433: "MSSQL", 27017: "MongoDB", 11211: "Memcached", 161: "SNMP"}
GEKEND = {80: "HTTP", 443: "HTTPS", 32400: "Plex", 51820: "WireGuard", 1194: "OpenVPN", 500: "IPsec", 4500: "IPsec",
          21115: "RustDesk", 21116: "RustDesk", 21117: "RustDesk", 21118: "RustDesk", 21119: "RustDesk", 25: "SMTP", 8443: "HTTPS-alt"}


def shodan(c, wan_ip, force=False):
    """Shodan InternetDB voor het WAN-adres, max. één keer per dag (resultaat in meta)."""
    oud = kern.mget(c, "shodan") or {}
    if not wan_ip or not kern.aan("INZ_SHODAN", True):
        return oud
    if not force and oud.get("ip") == wan_ip and kern.nu() - oud.get("ts", 0) < 20 * 3600:
        return oud
    nieuw = {"ip": wan_ip, "ts": kern.nu(), "ports": [], "vulns": [], "tags": [], "hostnames": [], "cpes": [], "fout": ""}
    try:
        r = requests.get(kern.E("INZ_SHODAN_URL", SHODAN_URL).format(ip=wan_ip), timeout=15,
                         headers={"User-Agent": "aiverslag-inzicht/" + kern.APPVERSIE})
        if r.status_code == 404:
            pass                                    # "No information available": niets gezien
        else:
            r.raise_for_status()
            j = r.json()
            for k in ("ports", "vulns", "tags", "hostnames", "cpes"):
                nieuw[k] = j.get(k) or []
    except Exception as ex:
        if oud.get("ip") == wan_ip:
            oud["fout"] = f"{type(ex).__name__}: {ex}"[:200]
            kern.mset(c, "shodan", oud)
            return oud
        nieuw["fout"] = f"{type(ex).__name__}: {ex}"[:200]
    kern.mset(c, "shodan", nieuw)
    c.commit()
    return nieuw


def _gebruik(c, fid, dagen):
    d0 = kern.dag_plus(kern.dag(), -dagen)
    r = c.execute("SELECT SUM(flows), MAX(bronnen), SUM(dreiging), SUM(bytes), COUNT(*) FROM inkomend WHERE fwd=? AND dag>=?", (fid, d0)).fetchone()
    return {"flows": r[0] or 0, "bronnen": r[1] or 0, "dreiging": r[2] or 0, "bytes": r[3] or 0, "dagen": r[4] or 0}


def _bronnen(c, fid, dagen=30):
    t0 = kern.nu() - dagen * 86400
    landen = {}
    slecht = []
    for r in c.execute("SELECT ip, land, n, dreiging, laatst FROM in_bron WHERE fwd=? AND laatst>=? ORDER BY n DESC", (fid, t0)):
        landen[r["land"] or "??"] = landen.get(r["land"] or "??", 0) + 1
        if r["dreiging"]:
            slecht.append({"ip": r["ip"], "lijst": r["dreiging"], "land": r["land"], "laatst": r["laatst"]})
    return sorted(landen.items(), key=lambda x: -x[1])[:8], slecht[:10]


def bereken(c, c1, topo):
    """Bouwt de kaart, bewaart de momentopname van vandaag en legt verschillen met de vorige dag vast."""
    ts = kern.nu()
    vandaag = kern.dag(ts)
    meetdagen = (ts - (kern.mget(c, "eerste_meting") or ts)) / 86400.0
    wan4 = sorted(w for w in topo.wan if ":" not in w)
    wan_ip = wan4[0] if wan4 else None
    sh = shodan(c, wan_ip)
    sh_poorten = set(int(p) for p in sh.get("ports") or [] if str(p).isdigit())
    items, verklaard = [], set()

    def item(i):
        i.setdefault("vlaggen", [])
        items.append(i)

    for f in topo.forwards:
        fid = f"fwd:{f['proto']}/{f['poort']}"
        bereiken = cfgxml.poort_bereiken(f["poort"])
        for lo, hi in bereiken:
            verklaard |= set(range(lo, min(hi, lo + 200) + 1))
        item({"id": fid, "soort": "Port-forward", "proto": f["proto"], "poort": f["poort"], "doel": f"{f['doel']}:{f.get('doelpoort') or f['poort']}",
              "doel_ip": f["doel"], "beschrijving": f.get("beschrijving") or "", "bron": f.get("bron") or "any"})
    for r in topo.wanregels:
        fid = f"wan:{r['proto']}/{r['poort']}"
        for lo, hi in cfgxml.poort_bereiken(r["poort"]):
            verklaard |= set(range(lo, min(hi, lo + 200) + 1))
        item({"id": fid, "soort": "WAN-regel", "proto": r["proto"], "poort": r["poort"] or "alle", "doel": "firewall",
              "beschrijving": r.get("beschrijving") or "", "bron": r.get("bron") or "any"})
    for v in topo.vpn:
        fid = f"vpn:{v['proto']}/{v['poort']}"
        if any(x["id"] == f"wan:{v['proto']}/{v['poort']}" for x in items):
            for x in items:
                if x["id"] == f"wan:{v['proto']}/{v['poort']}":
                    x["beschrijving"] = x["beschrijving"] or v["soort"]
            continue
        for lo, hi in cfgxml.poort_bereiken(v["poort"]):
            verklaard |= set(range(lo, hi + 1))
        item({"id": fid, "soort": v["soort"], "proto": v["proto"], "poort": v["poort"], "doel": "firewall", "beschrijving": v.get("naam") or "",
              "bron": "any"})
    if topo.d.get("cloudflared"):
        item({"id": "tunnel:cloudflared", "soort": "Cloudflare-tunnel", "proto": "-", "poort": "-", "doel": "via Cloudflare",
              "beschrijving": "uitgaande tunnel; hostnamen staan in je Cloudflare-dashboard", "bron": "Cloudflare"})
    for p in sorted(sh_poorten - verklaard):
        item({"id": f"shodan:{p}", "soort": "Alleen gezien door Shodan", "proto": "tcp", "poort": str(p), "doel": "?",
              "beschrijving": GEKEND.get(p, BEHEER.get(p, "")), "bron": "-"})
    # onverklaard inkomend verkeer (geen forward gevonden: UPnP of handmatig?)
    for r in c.execute("SELECT fwd, SUM(flows) AS n FROM inkomend WHERE fwd LIKE 'onbekend:%' AND dag>=? GROUP BY fwd",
                       (kern.dag_plus(vandaag, -7),)):
        item({"id": r["fwd"], "soort": "Inkomend zonder forward", "proto": r["fwd"].split(":")[1].split("/")[0],
              "poort": r["fwd"].split("/")[1].split(">")[0], "doel": r["fwd"].split(">")[-1], "beschrijving": "UPnP of onbekende regel?",
              "bron": "any"})

    for i in items:
        g7, g30 = _gebruik(c, i["id"], 7), _gebruik(c, i["id"], 30)
        landen, slecht = _bronnen(c, i["id"])
        i.update({"gebruik7": g7, "gebruik30": g30, "landen": landen, "slechte_bronnen": slecht})
        poorten = set()
        for lo, hi in cfgxml.poort_bereiken(i.get("poort") or ""):
            poorten |= set(range(lo, min(hi, lo + 200) + 1))
        i["shodan"] = bool(poorten & sh_poorten)
        v = i["vlaggen"]
        beheer = sorted(BEHEER[p] for p in poorten if p in BEHEER)
        if beheer and i["soort"] in ("Port-forward", "WAN-regel", "Alleen gezien door Shodan") and i.get("bron") in ("any", "-", ""):
            v.append({"ernst": "hoog", "k": "beheer", "tekst": f"Beheerpoort ({', '.join(beheer)}) open voor heel internet — beter via VPN"})
        if i["soort"] in ("Port-forward", "WAN-regel") and not i.get("beschrijving"):
            v.append({"ernst": "laag", "k": "naam", "tekst": "Geen beschrijving: waarvoor dient dit?"})
        if i["soort"] == "Port-forward" and topo.d.get("cloudflared") and poorten & {80, 443}:
            v.append({"ernst": "midden", "k": "tunnel", "tekst": "Webdiensten lopen ook via de Cloudflare-tunnel: is deze forward nog nodig?"})
        if i["soort"] in ("Port-forward", "WAN-regel") and meetdagen >= 14 and g30["flows"] == 0 and kern.aan("INZ_STROOM", True):
            v.append({"ernst": "midden", "k": "ongebruikt", "tekst": f"Geen inkomend verkeer gezien in {min(30, int(meetdagen))} dagen — sluiten?"})
        if slecht:
            v.append({"ernst": "midden", "k": "dreiging", "tekst": f"{len(slecht)} bron(nen) van een dreigingslijst bereikten deze dienst (30 d)"})
        if i["soort"] == "Alleen gezien door Shodan":
            v.append({"ernst": "midden", "k": "onverklaard", "tekst": "Shodan ziet deze poort open, maar er is geen forward of regel voor gevonden"})
        if i["soort"] == "Inkomend zonder forward":
            v.append({"ernst": "midden", "k": "onverklaard", "tekst": "Inkomend verkeer naar een intern toestel zonder bekende port-forward"})

    if topo.d.get("upnp"):
        items.append({"id": "upnp", "soort": "UPnP", "proto": "-", "poort": "dynamisch", "doel": "toestellen zelf", "bron": "any",
                      "beschrijving": "Toestellen mogen zelf poorten openzetten",
                      "vlaggen": [{"ernst": "midden", "k": "upnp", "tekst": "UPnP staat aan: toestellen kunnen ongemerkt poorten openen"}],
                      "gebruik7": {}, "gebruik30": {}, "landen": [], "slechte_bronnen": [], "shodan": False})

    # momentopname + verschil met de vorige dag
    kern_items = [{"id": i["id"], "soort": i["soort"], "poort": i.get("poort"), "doel": i.get("doel"), "beschrijving": i.get("beschrijving")}
                  for i in items if not i["id"].startswith(("onbekend:",))]
    vorige = c.execute("SELECT dag, data FROM bloot_dag WHERE dag<? ORDER BY dag DESC LIMIT 1", (vandaag,)).fetchone()
    c.execute("INSERT OR REPLACE INTO bloot_dag(dag, ts, data) VALUES(?,?,?)", (vandaag, ts, kern.jd(kern_items)))
    wijz = []
    if vorige:
        oud = {x["id"]: x for x in json.loads(vorige["data"] or "[]")}
        nu_ = {x["id"]: x for x in kern_items}
        for k in sorted(set(nu_) - set(oud)):
            x = nu_[k]
            tekst = f"Nieuw publiek bereikbaar sinds {vorige['dag']}: {x['soort']} {x.get('poort')} → {x.get('doel')}" + \
                    (f" ({x['beschrijving']})" if x.get("beschrijving") else "")
            wijz.append({"soort": "+", "id": k, "tekst": tekst})
            kern.gebeurtenis(c, "bloot", f"{vandaag}:+{k}", tekst, x, ts)
        for k in sorted(set(oud) - set(nu_)):
            x = oud[k]
            tekst = f"Niet meer publiek: {x['soort']} {x.get('poort')} → {x.get('doel')}"
            wijz.append({"soort": "-", "id": k, "tekst": tekst})
            kern.gebeurtenis(c, "bloot", f"{vandaag}:-{k}", tekst, x, ts)
        for k in sorted(set(nu_) & set(oud)):
            if nu_[k].get("doel") != oud[k].get("doel"):
                tekst = f"Doel gewijzigd: {nu_[k]['soort']} {nu_[k].get('poort')}: {oud[k].get('doel')} → {nu_[k].get('doel')}"
                wijz.append({"soort": "~", "id": k, "tekst": tekst})
                kern.gebeurtenis(c, "bloot", f"{vandaag}:~{k}:{nu_[k].get('doel')}", tekst, nu_[k], ts)
    c.commit()
    res = {"ts": ts, "wan": sorted(topo.wan, key=lambda x: (":" in x, x)), "items": items, "shodan": sh, "wijzigingen": wijz, "meetdagen": round(meetdagen, 1),
           "bron": topo.d.get("bron"), "config_ts": topo.d.get("cfg_ts")}
    kern.mset(c, "bloot_laatst", res)
    c.commit()
    return res


def historiek(c, dagen=60):
    t0 = kern.nu() - dagen * 86400
    return [dict(r) for r in c.execute("SELECT ts, tekst FROM gebeurtenis WHERE soort='bloot' AND ts>=? ORDER BY ts DESC LIMIT 50", (t0,))]
