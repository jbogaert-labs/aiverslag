# v3/oorzaak.py — 🧩 root-cause-engine: één oorzaak in plaats van tien meldingen.
#  1) Symptomen verzamelen: open v1-items, foutmeldingen van de verzamelaars (status-tabel), meetwaarden (CPU, SERVFAIL,
#     schijf) en de bronnen van v3.
#  2) Kandidaat-oorzaken: elk symptoom zelf + alles wat het volgens de afhankelijkheidsgraaf kan veroorzaken
#     (WAN → Unbound → cloudflared/CrowdSec …, corosync@node → node 'offline' + API 401 …) + gezamenlijke oorzaken
#     (meerdere Proxmox-nodes tegelijk onbereikbaar → netwerkpad; overal 401 → token; ZFS-pool ontbreekt → opslagdefinitie).
#  3) Score per kandidaat: verklaarde symptomen, zelf waargenomen of niet, tijdsvolgorde (de oorzaak komt eerst),
#     tegenbewijs (de node stuurt nog syslog = draait wel) en geleerde verbanden uit de geschiedenis.
#  4) Greedy set-cover: de beste oorzaak neemt zijn gevolgen mee, tot alles verklaard is.
import re, json, hashlib
from collections import defaultdict

from kern import tls
from v2 import kern
from . import verbanden

# (patroon, functie(m) -> (comp, node, soort, param), gewicht)
M = [
    (r"Proxmox-node (\S+) is offline", lambda m: ("pve-node", m[1], "offline", {}), 1.0),
    (r"\[([\w.-]+)\] corosync(-qdevice)?", lambda m: ("corosync", m[1], "fout", {}), 1.0),
    (r"\[([\w.-]+)\] (pmxcfs|pve-cluster)", lambda m: ("pmxcfs", m[1], "fout", {}), 0.9),
    (r"proxmox ([\w.-]+)/\w+: 401", lambda m: ("pve-api", m[1], "401", {}), 0.8),
    (r"proxmox ([\w.-]+)/\w+: (antwoordt niet|time-?out|Connection|Max retries|niet bereikbaar)", lambda m: ("pve-api", m[1], "timeout", {}), 0.8),
    (r"\[([\w.-]+)\] pvestatd.*zfs error: cannot open '([^']+)': no such pool", lambda m: ("zfs", m[1], "pool-ontbreekt", {"pool": m[2]}), 0.7),
    (r"\[([\w.-]+)\] pve-firewall", lambda m: ("pve-firewall", m[1], "fout", {}), 0.6),
    (r"cloudflared.*(SRV|resolve|lookup)", lambda m: ("cloudflared", "", "dns-fout", {}), 0.7),
    (r"cloudflared.*(connection|tunnel).*(fail|lost|error|terminated|unregistered)", lambda m: ("cloudflared", "", "verbinding", {}), 0.8),
    (r"configd(?:\.py)?:? action (\S+) not found", lambda m: ("configd", "", "actie-ontbreekt", {"actie": m[1]}), 0.6),
    (r"\[configd\] actie '([^']+)' mislukt", lambda m: ("configd", "", "actie-mislukt", {"actie": m[1]}), 0.4),
    (r"Fouten/drops op interface (\S+)", lambda m: ("interface", m[1], "fouten", {}), 0.6),
    (r"\b(unbound|resolver)\b.*\b(SERVFAIL [1-9]\d?|niet actief|stopped|crash|fatal|gestopt)", lambda m: ("unbound", "", "fout", {}), 1.0),
    (r"gateway[s]? .*?(\S+?):? (Offline|down|verlies [1-9])", lambda m: ("wan", "", "down", {"gw": m[1]}), 1.0),
    (r"CrowdSec.*(LAPI|bouncer).*(onbereikbaar|niet bereikbaar|down|draait niet|weg)", lambda m: ("crowdsec", "", "onbereikbaar", {}), 1.0),
    (r"Zenarmor.*(engine|service).*(Stopped|stopped|niet actief|down|gestopt)", lambda m: ("zenarmor", "", "gestopt", {}), 1.0),
    (r"\bNTP\b.*\b(0 van|geen peers|niet gesynchroniseerd)", lambda m: ("ntp", "", "fout", {}), 0.7),
    (r"\b(ollama|LLM|model)\b.*\b(timeout|time-out|niet bereikbaar|error)\b", lambda m: ("ollama", "", "fout", {}), 0.8),
]
M = [(re.compile(p, re.I), f, w) for p, f, w in M]
DIENST = {"unbound": "unbound", "crowdsec": "crowdsec", "sensei": "zenarmor", "zenarmor": "zenarmor", "cloudflared": "cloudflared",
          "configd": "configd", "kea-dhcp4": "dhcp", "dhcpd": "dhcp", "ntpd": "ntp", "dnscrypt-proxy": "dnscrypt"}
NODE_COMPS = {"pve-node", "corosync", "pmxcfs", "pve-api", "zfs", "pve-firewall", "interface"}
# (oorzaak, gevolg, soorten van het gevolg (None = alle), uitleg)
REGELS = [
    ("corosync", "pve-node", None, "zonder quorum toont het cluster de node als offline"),
    ("corosync", "pve-api", {"401", "500"}, "zonder quorum is /etc/pve alleen-lezen: de API weigert het token"),
    ("pmxcfs", "pve-api", None, "pmxcfs hapert: de API kan /etc/pve niet lezen"),
    ("pmxcfs", "pve-node", None, "pmxcfs hapert: het cluster ziet de node niet meer"),
    ("pve-node", "pve-api", {"timeout"}, "een node die uit ligt, antwoordt niet op de API"),
    ("unbound", "cloudflared", {"dns-fout"}, "cloudflared zoekt de Cloudflare-servers via DNS"),
    ("unbound", "crowdsec", None, "CrowdSec heeft DNS nodig voor hub en lijsten"),
    ("unbound", "ntp", None, "NTP-servers worden via DNS gevonden"),
    ("wan", "unbound", None, "Unbound heeft internet nodig voor recursie"),
    ("wan", "cloudflared", None, "de tunnel loopt over internet"),
    ("wan", "crowdsec", None, "CrowdSec-lijsten komen van internet"),
    ("wan", "zenarmor", None, "Zenarmor-cloud via internet"),
    ("fw-cpu", "opnsense-api", None, "een overbelaste firewall antwoordt traag"),
    ("fw-cpu", "unbound", None, "DNS wordt traag als de CPU vol zit"),
    ("fw-cpu", "zenarmor", None, "Zenarmor loopt achter bij volle CPU"),
    ("fw-schijf", "crowdsec", None, "CrowdSec-databank op een volle schijf"),
    ("fw-schijf", "zenarmor", None, "Zenarmor-databank op een volle schijf"),
    ("fw-schijf", "unbound", None, "Unbound-statistiek op een volle schijf"),
]
INFO = {
    "corosync": ("{n} zit niet (goed) in het Proxmox-cluster: corosync/qdevice faalt",
                 "Op {n}: pvecm status; systemctl status corosync corosync-qdevice pve-cluster; zo nodig systemctl restart corosync."),
    "pmxcfs": ("Het clusterbestandssysteem (pmxcfs) op {n} hapert", "Op {n}: systemctl status pve-cluster; journalctl -u pve-cluster."),
    "pve-node": ("Proxmox-node {n} ligt plat", "Controleer of {n} aanstaat en bereikbaar is (stroom, netwerk)."),
    "pve-api": ("De Proxmox-API van {n} antwoordt niet", "Op {n}: systemctl status pveproxy; vanaf de AI-server: curl -k https://{n}:8006."),
    "netwerkpad-pve": ("De AI-server bereikt de Proxmox-API van {lijst} niet (tegelijk)",
                       "Vanaf de AI-server: curl -k https://<node>:8006. Kijk naar firewallregels tussen de VLAN's en of pveproxy draait. "
                       "Mist het cluster quorum (zie corosync), los dat eerst op."),
    "pve-token": ("Het Proxmox-API-token wordt geweigerd ({lijst})",
                  "Datacenter › Permissions › API Tokens: token en rol (Sys.Audit, Sys.Syslog, VM.Audit, Datastore.Audit op /)."),
    "opslagdefinitie": ("ZFS-opslag '{pool}' is clusterbreed gedefinieerd maar bestaat niet op {lijst}",
                        "Datacenter › Storage › (die opslag) › Nodes: beperken tot de nodes die de pool echt hebben."),
    "pve-clusternet": ("Clusternetwerk van Proxmox hapert ({lijst})", "pvecm status op elke node; corosync-netwerk (link0) nakijken."),
    "zfs": ("ZFS-pool ontbreekt op {n}", "Datacenter › Storage: de opslag beperken tot de nodes die de pool hebben."),
    "pve-firewall": ("pve-firewall op {n} kan zijn regels niet laden", "pve-firewall compile; op een Pi iptables-legacy of pve-firewall uit."),
    "unbound": ("Unbound (DNS op de firewall) werkt niet goed", "Services › Unbound DNS › Log; herstart Unbound en kijk naar blocklists/DNSSEC."),
    "wan": ("De internetverbinding (WAN) hapert", "System › Gateways: status en verlies; modem en provider nakijken."),
    "cloudflared": ("cloudflared (Cloudflare-tunnel) heeft problemen", "Op de firewall: drill SRV _v2-origintunneld._tcp.argotunnel.com @127.0.0.1."),
    "configd": ("configd kent of voert een actie niet uit ({actie})", "service configd restart; test met configctl {actie}; anders de cron-taak aanpassen."),
    "fw-cpu": ("De firewall is zwaar belast (CPU)", "Diagnostics › Activity: welk proces? Vaak Zenarmor, een DNS-blocklist of een lus."),
    "fw-schijf": ("De schijf van de firewall loopt vol", "System › Diagnostics › Disk; logs en Zenarmor-retentie verkleinen."),
    "crowdsec": ("CrowdSec is niet bereikbaar", "Services › CrowdSec: status; herstart crowdsec en de bouncer."),
    "zenarmor": ("Zenarmor is gestopt", "Zenarmor › Dashboard: engine herstarten; kijk naar geheugen/licentie."),
    "interface": ("Fouten/drops op {n}", "Interfaces › Overview: foutentellers; kabel, switchpoort, duplex/MTU nakijken."),
    "ollama": ("De AI (Ollama) op de AI-server hapert", "systemctl status ollama; nvidia-smi; journalctl -u ollama."),
    "ntp": ("Tijdsynchronisatie (NTP) hapert", "Services › Network Time: peers en bereikbaarheid nakijken."),
    "opnsense-api": ("De OPNsense-API antwoordt niet", "API-sleutel, rechten en de belasting van de firewall nakijken."),
    "dhcp": ("DHCP (Kea) draait niet", "Services › Kea DHCP: status en log."),
    "dnscrypt": ("dnscrypt-proxy draait niet", "Services › DNSCrypt-Proxy: status en log."),
}
VERONDERSTELD = {"netwerkpad-pve", "pve-token", "opslagdefinitie", "pve-clusternet"}


def _sid(*a):
    return hashlib.md5("|".join(str(x) for x in a).encode()).hexdigest()[:10]


def symptomen(c, c1, items=None):
    items = items if items is not None else kern.v1_items(c1)
    S = []
    alive = set()
    recent = max([int(it.get("last_seen") or 0) for it in items] or [0]) - kern.EI("V3_SYMPTOOM_UUR", 3) * 3600
    for it in items:
        key, titel, uitleg = it.get("key") or "", it.get("titel") or "", it.get("uitleg") or ""
        if int(it.get("last_seen") or 0) < recent:
            continue                       # niet meer gezien in de laatste runs: geen actief symptoom
        if titel.startswith("Syslog:"):
            alive |= set(re.findall(r"([\w.-]+) \(\d+x\)", uitleg))
        if titel.startswith("Services:") and "Niet actief:" in uitleg:
            namen = re.split(r"[,;]\s*", uitleg.split("Niet actief:", 1)[1].strip().rstrip("."))
            for n in namen:
                n = n.strip().lower()
                if n and n not in ("geen",):
                    S.append({"id": f"{key}:{n}", "key": key, "comp": DIENST.get(n, f"dienst:{n}"), "node": "", "soort": "gestopt", "param": {},
                              "titel": f"Dienst {n} draait niet", "eerst": it.get("first_seen"), "laatst": it.get("last_seen"), "gewicht": 1.0,
                              "bron": "v1", "sev": it.get("severity")})
            continue
        t = f"{titel} {key}"
        for rx, f, w in M:
            m = rx.search(t)
            if m:
                comp, node, soort, param = f(m)
                S.append({"id": key, "key": key, "comp": comp, "node": node, "soort": soort, "param": param, "titel": titel,
                          "eerst": it.get("first_seen"), "laatst": it.get("last_seen"), "gewicht": w, "bron": "v1", "sev": it.get("severity")})
                break
    # foutmeldingen van de verzamelaars (status-tabel van v1)
    if c1 is not None:
        try:
            for r in c1.execute("SELECT cat, ts, err FROM status WHERE err IS NOT NULL AND err<>''"):
                for deel in re.split(r"\s*\|\s*", re.sub(r"^\s*fouten:\s*", "", r["err"] or "")):
                    for rx, f, w in M:
                        m = rx.search(deel)
                        if m:
                            comp, node, soort, param = f(m)
                            S.append({"id": "err:" + _sid(comp, node, soort), "key": None, "comp": comp, "node": node, "soort": soort,
                                      "param": param, "titel": kern.clip(deel, 160), "eerst": r["ts"], "laatst": r["ts"], "gewicht": w,
                                      "bron": "status", "sev": "midden"})
                            break
        except Exception:
            pass
    # meetwaarden
    def laatste(m, n=3):
        return [r[0] for r in c.execute("SELECT v FROM meting WHERE m=? ORDER BY ts DESC LIMIT ?", (m, n))]
    cpu = laatste("fw.cpu_idle")
    if len(cpu) >= 2 and sum(1 for x in cpu if x < kern.EF("V3_CPU_IDLE_MIN", 8)) >= 2:
        S.append({"id": "met:fw-cpu", "key": None, "comp": "fw-cpu", "node": "", "soort": "hoog", "param": {},
                  "titel": f"Firewall-CPU nog maar {cpu[0]:g} % vrij", "eerst": None, "laatst": kern.nu(), "gewicht": 0.8, "bron": "meting", "sev": "midden"})
    sf = laatste("dns.servfail_pct", 2)
    if sf and min(sf) >= kern.EF("V3_SERVFAIL_MAX", 5):
        S.append({"id": "met:servfail", "key": None, "comp": "unbound", "node": "", "soort": "servfail", "param": {},
                  "titel": f"Unbound: {sf[0]:g} % SERVFAIL", "eerst": None, "laatst": kern.nu(), "gewicht": 0.9, "bron": "meting", "sev": "midden"})
    sch = laatste("fw.schijf:/", 1)
    if sch and sch[0] >= 90:
        S.append({"id": "met:schijf", "key": None, "comp": "fw-schijf", "node": "", "soort": "vol", "param": {},
                  "titel": f"Firewall-schijf {sch[0]:g} % vol", "eerst": None, "laatst": kern.nu(), "gewicht": 1.0, "bron": "meting", "sev": "hoog"})
    st = c.execute("SELECT fout FROM steekproef ORDER BY ts DESC LIMIT 3").fetchall()
    if len(st) >= 2 and all(r[0] and re.search(r"time-?out|Connection|refused|Max retries", r[0], re.I) for r in st[:2]):
        S.append({"id": "met:opnapi", "key": None, "comp": "opnsense-api", "node": "", "soort": "timeout", "param": {},
                  "titel": "OPNsense-API antwoordt niet (verkeersmeting)", "eerst": None, "laatst": kern.nu(), "gewicht": 0.7, "bron": "v3", "sev": "midden"})
    # dubbels weg (zelfde comp/node/soort uit item en statusfout: één symptoom)
    uniek, gezien = [], set()
    for s in S:
        k = (s["comp"], s["node"], s["soort"])
        if k in gezien and s["bron"] == "status":
            continue
        gezien.add(k)
        uniek.append(s)
    return uniek, alive


def _verklaart(comp, node, s, regels=REGELS):
    """Kan (comp, node) symptoom s verklaren? Geeft de uitleg of None."""
    if s["comp"] == comp and s["node"] == node:
        return "zelf"
    if comp == "netwerkpad-pve":
        return "meerdere nodes tegelijk onbereikbaar" if s["comp"] == "pve-api" and s["soort"] == "timeout" else None
    if comp == "pve-token":
        return "het token wordt overal geweigerd" if s["comp"] == "pve-api" and s["soort"] == "401" else None
    if comp == "opslagdefinitie":
        return "opslag clusterbreed gedefinieerd" if s["comp"] == "zfs" else None
    if comp == "pve-clusternet":
        return "clusternetwerk" if s["comp"] in ("corosync", "pmxcfs") else None
    for oc, gc, soorten, uitleg in regels:
        if oc == comp and gc == s["comp"] and (soorten is None or s["soort"] in soorten):
            if oc in NODE_COMPS and gc in NODE_COMPS and s["node"] != node:
                continue
            return uitleg
    return None


def _bonus(comp, node, obs, alive):
    b = 0.5 if obs else -0.6
    if comp == "opslagdefinitie":
        b = 0.6                      # gekende diagnose zodra 'no such pool' in een cluster opduikt
    if comp == "pve-node" and node in alive:
        b -= 1.2                     # tegenbewijs: de node stuurt nog syslog
    return b


def bereken(c, c1, items=None):
    S, alive = symptomen(c, c1, items)
    if not S:
        return []
    per_id = {s["id"]: s for s in S}
    kand = {}
    for s in S:
        kand.setdefault((s["comp"], s["node"]), {"obs": []})["obs"].append(s)
        for oc, gc, soorten, _ in REGELS:
            if gc == s["comp"] and (soorten is None or s["soort"] in soorten):
                node = s["node"] if (oc in NODE_COMPS and gc in NODE_COMPS) else ""
                kand.setdefault((oc, node), {"obs": []})
    tel = defaultdict(set)
    for s in S:
        if s["comp"] == "pve-api":
            tel["pve-api:" + s["soort"]].add(s["node"])
        if s["comp"] in ("corosync", "pmxcfs"):
            tel["cluster"].add(s["node"])
        if s["comp"] == "zfs":
            tel["zfs"].add(s["node"])
    if len(tel["pve-api:timeout"]) >= 2:
        kand[("netwerkpad-pve", "")] = {"obs": []}
    if len(tel["pve-api:401"]) >= 2:
        kand[("pve-token", "")] = {"obs": []}
    if tel["zfs"]:
        kand[("opslagdefinitie", "")] = {"obs": []}
    if len(tel["cluster"]) >= 2:
        kand[("pve-clusternet", "")] = {"obs": []}
    geleerd = verbanden.voor_paren(c, [s["key"] for s in S if s["key"]])
    pijlen = defaultdict(list)
    for v in geleerd:
        pijlen[v["a"]].append(v)
    sc = {}
    for (comp, node), k in kand.items():
        E = {}
        for s in S:
            u = _verklaart(comp, node, s)
            if u:
                E[s["id"]] = u
        for o in k["obs"]:
            for v in pijlen.get(o["key"] or "", []):
                b = next((s for s in S if s["key"] == v["b"]), None)
                if b and b["id"] not in E:
                    E[b["id"]] = f"geleerd: komt telkens na '{kern.clip(o['titel'], 50)}' ({v['samen']}× samen)"
        if not E:
            continue
        score = sum(per_id[i]["gewicht"] for i in E) + _bonus(comp, node, k["obs"], alive)
        bewijs_ = []
        if k["obs"]:
            bewijs_.append("zelf waargenomen: " + "; ".join(kern.clip(o["titel"], 70) for o in k["obs"][:2]))
        elif comp in VERONDERSTELD:
            bewijs_.append(f"{len(E)} meldingen met hetzelfde patroon tegelijk (afgeleid, niet rechtstreeks waargenomen)")
        if comp == "pve-node" and node in alive:
            bewijs_.append(f"{node} stuurt nog syslog: de node draait wel")
        t_c = min([o["eerst"] for o in k["obs"] if o.get("eerst")] or [0])
        t_e = min([per_id[i]["eerst"] for i in E if per_id[i].get("eerst") and i not in {o["id"] for o in k["obs"]}] or [0])
        if t_c and t_e and t_c > t_e + 3600:
            score -= 0.4
            bewijs_.append("kwam later dan zijn gevolgen")
        elif t_c and t_e:
            bewijs_.append("kwam eerst (of tegelijk)")
        if any(u.startswith("geleerd") for u in E.values()):
            score += 0.3
            bewijs_.append("bevestigd door geleerde verbanden")
        sc[(comp, node)] = {"comp": comp, "node": node, "E": E, "score": round(score, 2), "obs": k["obs"], "bewijs": bewijs_}
    gedekt, groepen = set(), []
    while True:
        best = None
        for k, x in sc.items():
            rest = {i: u for i, u in x["E"].items() if i not in gedekt}
            need = 2 if not x["obs"] or x["comp"] not in INFO else 1
            if x["comp"] in VERONDERSTELD:
                need = 1 if x["comp"] == "opslagdefinitie" else 2
            if len(rest) < need:
                continue
            s_rest = sum(per_id[i]["gewicht"] for i in rest) + _bonus(x["comp"], x["node"], x["obs"], alive)
            if best is None or s_rest > best[0]:
                best = (s_rest, k, rest)
        if best is None:
            break
        s_rest, k, rest = best
        x = sc[k]
        gedekt |= set(rest)
        groepen.append(_groep(x, rest, per_id, alive))
    return groepen


def _groep(x, rest, per_id, alive):
    comp, node = x["comp"], x["node"]
    gev = [per_id[i] for i in rest]
    nodes = sorted({s["node"] for s in gev if s["node"]})
    pool = next((s["param"].get("pool") for s in gev if s["param"].get("pool")), "?")
    actie = next((s["param"].get("actie") for s in gev if s["param"].get("actie")), "?")
    label_t, fix_t = INFO.get(comp, (f"{comp} {node}".strip(), ""))
    fmt = {"n": node or (nodes[0] if nodes else "?"), "lijst": ", ".join(nodes) or "?", "pool": pool, "actie": actie}
    label, fix = label_t.format(**fmt), fix_t.format(**fmt).replace("curl -k ", "curl " + tls.curl(tls.pve()))
    obs_ids = {o["id"] for o in x["obs"]}
    oorzaak_item = next((o for o in x["obs"] if o.get("key")), None)
    n_gev = len([i for i in rest if i not in obs_ids])
    v = 4.0 + min(3.0, 1.0 * max(0, len(rest) - 1)) + (1.5 if x["obs"] else 0.0) + \
        (1.0 if "kwam eerst (of tegelijk)" in x["bewijs"] else 0.0) + (0.5 if "bevestigd door geleerde verbanden" in x["bewijs"] else 0.0) - \
        (2.0 if comp == "pve-node" and node in alive else 0.0)
    eerst = min([s["eerst"] for s in gev if s.get("eerst")] or [0]) or None
    return {"id": _sid(comp, node), "comp": comp, "node": node, "label": label, "oplossing": fix,
            "status": "bevestigd" if x["obs"] else "vermoedelijk", "vertrouwen": round(max(1.0, min(10.0, v)), 1),
            "oorzaak": {"key": oorzaak_item["key"], "titel": oorzaak_item["titel"]} if oorzaak_item else None,
            "gevolgen": [{"id": s["id"], "key": s["key"], "titel": s["titel"], "comp": s["comp"], "node": s["node"], "rel": rest[s["id"]],
                          "bron": s["bron"], "zelf": s["id"] in obs_ids} for s in gev],
            "n_gevolgen": n_gev, "eerst": eerst, "bewijs": x["bewijs"], "score": x["score"]}


def per_key(groepen):
    """key -> {'rol', 'label', 'regel'} voor het terugschrijven in de v1-items."""
    out = {}
    for g in groepen:
        if len(g["gevolgen"]) < 2 and g["comp"] not in VERONDERSTELD:
            continue
        oorzaak_key = (g.get("oorzaak") or {}).get("key")
        for s in g["gevolgen"]:
            if not s["key"]:
                continue
            if s["key"] == oorzaak_key:
                andere = [x["titel"] for x in g["gevolgen"] if x["key"] != oorzaak_key]
                out[s["key"]] = {"rol": "oorzaak", "label": g["label"], "groep": g["id"],
                                 "regel": kern.clip(f"⟶ Oorzaak van {len(andere)} melding(en): " + "; ".join(kern.clip(t, 60) for t in andere[:3])
                                                    + f". Oplossing: {g['oplossing']}", 400)}
            else:
                out[s["key"]] = {"rol": "gevolg", "label": g["label"], "groep": g["id"],
                                 "regel": kern.clip(f"↳ Gevolg van: {g['label']} ({g['status']}, vertrouwen {g['vertrouwen']:g}/10) — {s['rel']}. "
                                                    f"Oplossing: {g['oplossing']}", 400)}
    return out


def bewaar(c, groepen):
    ts = kern.nu()
    ids = set()
    for g in groepen:
        ids.add(g["id"])
        r = c.execute("SELECT eerst FROM oorzaak WHERE id=?", (g["id"],)).fetchone()
        c.execute("""INSERT OR REPLACE INTO oorzaak(id, ts, eerst, comp, label, status, vertrouwen, gevolgen, oplossing, bewijs, actief)
                     VALUES(?,?,?,?,?,?,?,?,?,?,1)""",
                  (g["id"], ts, (r["eerst"] if r and r["eerst"] else g.get("eerst") or ts), g["comp"], g["label"], g["status"], g["vertrouwen"],
                   kern.jd(g["gevolgen"]), g["oplossing"], kern.jd({"bewijs": g["bewijs"], "oorzaak": g.get("oorzaak"), "node": g["node"],
                                                                     "n_gevolgen": g["n_gevolgen"]})))
    if ids:
        c.execute(f"UPDATE oorzaak SET actief=0 WHERE id NOT IN ({','.join('?' * len(ids))})", tuple(ids))
    else:
        c.execute("UPDATE oorzaak SET actief=0")
    c.commit()


def lijst(c, ook_oud=False):
    out = []
    q = "SELECT * FROM oorzaak" + ("" if ook_oud else " WHERE actief=1") + " ORDER BY actief DESC, vertrouwen DESC, ts DESC LIMIT 60"
    for r in c.execute(q):
        x = dict(r)
        x["gevolgen"] = json.loads(x["gevolgen"] or "[]")
        b = json.loads(x["bewijs"] or "{}")
        x["bewijs"], x["oorzaak"], x["node"], x["n_gevolgen"] = b.get("bewijs", []), b.get("oorzaak"), b.get("node"), b.get("n_gevolgen", 0)
        out.append(x)
    return out
