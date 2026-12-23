# ext16: Suricata volledig eruit, DNS-omzeiling = 1 item zonder jacht, extra Zenarmor-data, snelheid.
#  - Suricata: geen tool, geen tekst, geen prompt-vermelding meer. Alle verwijzingen (ook in de vaste prompts van
#    hunt/investigate/triage/chat) worden vlak voor het model herschreven naar Zenarmor; tool 'suricata' = 'zenarmor'.
#    Het item 'Zenarmor: dreigingsdetectie (IPS) staat uit' verdwijnt (dat endpoint meldt of Suricata draait).
#  - DNS-omzeiling: alle apparaten (ook DoH/DoT, ook 1.1.1.1) in 1 item 'laag', geen jacht/verkenning/opvolging meer
#    over DNS-omzeiling; bestaande losse items en hypotheses worden elke run opgeruimd.
#  - DNS-tunnel: geen meldingen meer voor bekende CDN's/diensten (epicgames, cloudfront, ...).
#  - Zenarmor-extra's (vanuit zen_extra.py op de firewall): beaconing (regelmatig 'naar huis bellen'), grote uploads,
#    toegelaten inkomend verkeer, risicopoorten, DNS-tunnels (ook via externe DNS), downloads van programma's over HTTP,
#    script-user-agents, TLS zonder SNI/oude TLS, nieuwe landen per apparaat, welke DNS-server elk apparaat gebruikt.
#  - Proxmox: 403 (rechten) en offline nodes worden 1x gemeld en niet elke run opnieuw geprobeerd.
#  - Fasetijden ook voor 'diensten' en 'opndiensten'; statusachtige feiten gaan zonder model het verslag in.
# Laden:  onderaan collect.py (na ext15):  import ext16; ext16.install(sys.modules[__name__])
import os, re, sys, json, time, collections
from kern import komma_uit

E = os.environ.get
C = None
Counter, defaultdict = collections.Counter, collections.defaultdict

# ---------- Suricata -> Zenarmor ----------
SCRUB = [
    (r"\s*Suricata (?:is |staat )?bewust uit(?:geschakeld)?[^.;\n]*[.;]", " "),
    (r"Suricata staat uit en is vervangen door Zenarmor:\s*", ""),
    (r"Suricata staat uit, (?:zoekt|toont)", "Zenarmor:"),
    (r"Nu Suricata uit staat, is er dan geen inbraakdetectie\.", ""),
    (r"Suricata staat uit, dus er is (?:dan |mogelijk )?geen L7/IPS-inspectie", "Dan is er geen L7-inspectie"),
    (r"\s*Zenarmor-data is lokaal binnengehaald en geen Suricata\.", " Zenarmor-data is lokaal binnengehaald."),
    (r"Geen Suricata-alerts[^.\n]*\.", "Geen Zenarmor-events."),
    (r"\(\s*Suricata uit,\s*", "("), (r"bv\. Suricata uit,\s*", "bv. "), (r"Suricata uit,\s*", ""), (r",\s*Suricata uit", ""),
    (r"\s*\((?:vervangen door Zenarmor|vervangt Suricata)\)", ""),
    (r"Inbraakdetectie \(Suricata\)", "Zenarmor"), (r"Intrusion detection \(Suricata\)", "Zenarmor"),
    (r"Suricata-alerts?|Suricata-logs?|Suricata-events?", "Zenarmor-events"),
    (r"Suricata/Zenarmor|Zenarmor/Suricata", "Zenarmor"),
    (r"\bSuricata\b", "Zenarmor"), (r"\bsuricata\(", "zenarmor("), (r"\bsuricata\b", "zenarmor"),
    (r"Zenarmor, Zenarmor", "Zenarmor"), (r"Zenarmor en Zenarmor", "Zenarmor"),
]
SCRUB = [(re.compile(a), b) for a, b in SCRUB]

def scrub(t):
    if not isinstance(t, str) or "uricata" not in t: return t
    for rx, rep in SCRUB: t = rx.sub(rep, t)
    return t

# ---------- DNS-omzeiling ----------
DNSBYP = re.compile(r"omzeil\w*\s.{0,40}(DNS|Unbound|resolver)|extern\w* DNS|DNS-(?:server|resolver)s? (?:van|als|zoals) (?:Cloudflare|Google|Quad9)|"
                    r"\bDo[HT]\b|DNS-over-(?:HTTPS|TLS)|versleutelde? DNS|secure DNS|\b(?:1\.1\.1\.1|1\.0\.0\.1|8\.8\.8\.8|8\.8\.4\.4|9\.9\.9\.9)\b.{0,40}DNS", re.I)
SQL_BYP = ("key LIKE 'jacht:dnsbypass:%' OR titel LIKE '%omzeilt de lokale DNS%' OR titel LIKE '%omzeilt je DNS%' OR titel LIKE '%externe DNS%' "
           "OR titel LIKE '%DNS-over-%' OR titel LIKE '%versleutelde DNS%' OR titel LIKE '%lokale DNS%' "
           "OR titel LIKE '%Unbound omzeil%'")
NOTE = (" Apparaten met een vast IP die zelf een externe DNS-server gebruiken (1.1.1.1, 8.8.8.8, Quad9, provider) of DoH/DoT, zijn bekend en normaal "
        "in dit netwerk: dat staat al in 1 samengevat item; onderzoek of meld DNS-omzeiling niet opnieuw.")

def is_byp(*txt): return bool(DNSBYP.search(" ".join(str(t or "") for t in txt)))

# ---------- Zenarmor-extra's ----------
ZX_H = komma_uit("ZX_H", 6)
UP_MB = komma_uit("ZX_UP_MB", 300)
RISK_CTY = [x.strip().lower() for x in E("ZX_RISK_CTY", "russia,russian federation,china,north korea,iran,belarus").split(",") if x.strip()]
CTY_LEARN_D = komma_uit("ZX_CTY_LEARN_D", 3)
RISKY_IN = {21, 22, 23, 25, 445, 1433, 2323, 3306, 3389, 5432, 5900, 6379, 8291, 9200, 27017}
BAD_OUT = {23, 2323, 445, 1080, 1433, 3306, 3389, 4444, 5432, 5900, 6379, 6667, 9001, 9050, 27017, 31337}
SCRIPT_UA = re.compile(r"powershell|certutil|bitsadmin|wget|curl|python-requests|python-urllib|go-http-client|libwww|winhttp|nmap|masscan|zgrab", re.I)
HARD_UA = re.compile(r"powershell|certutil|bitsadmin|nmap|masscan|zgrab", re.I)
CLOUD = re.compile(E("ZX_UP_OK", r"(backblaze|b2|wasabi|amazonaws|s3\.|googleapis|drive\.google|icloud|apple|onedrive|sharepoint|dropbox|"
                     r"pcloud|mega\.|synology|plex|youtube|googlevideo|nflx|netflix|twitch|steam|valve|microsoft|windowsupdate|proxmox|"
                     r"ubuntu|debian|docker|github|cloudflare|tailscale|zerotier)"), re.I)
_X = {"t": 0, "v": None}


def xmerged(hours=None):
    import ext5
    ps = ext5.pushes(hours or ZX_H)
    k = (round(ext5._P["t"]), hours)
    if _X["v"] is not None and _X["t"] == k: return _X["v"]
    m = {"np": 0, "beacon": {}, "up": Counter(), "uphost": {}, "inb": {}, "ports": defaultdict(Counter), "tun": {}, "dl": {}, "ua": {},
         "nosni": Counter(), "nosni_dst": defaultdict(Counter), "oldtls": Counter(), "blk": defaultdict(Counter), "cty": defaultdict(Counter),
         "res": defaultdict(Counter), "phish": [], "err": [], "cols": {}}
    for _, p in ps:
        x = p.get("x")
        if not isinstance(x, dict): continue
        m["np"] += 1; m["err"] += x.get("err") or []
        if x.get("cols"): m["cols"] = x["cols"]
        for b in x.get("beacon") or []:
            kk = (b["src"], b["dst"], b.get("port"))
            if kk not in m["beacon"] or b["n"] > m["beacon"][kk]["n"]: m["beacon"][kk] = b
        for u in x.get("up") or []:
            kk = (u["src"], u.get("host") or u["dst"]); m["up"][kk] += u["bytes"]; m["uphost"][kk] = u
        for a in x.get("inb") or []:
            kk = (a["dst"], a.get("port")); y = m["inb"].setdefault(kk, {"n": 0, "srcs": Counter(), "cty": Counter(), "app": a.get("app", "")})
            y["n"] += a["n"]; ext5.addc(y["srcs"], a.get("srcs")); ext5.addc(y["cty"], a.get("cty"))
        for ip, pl in (x.get("ports") or {}).items(): ext5.addc(m["ports"][ip], [[int(a), n] for a, n in pl])
        for t in x.get("tun") or []:
            kk = (t["src"], t["base"])
            if kk not in m["tun"] or t["uniq"] > m["tun"][kk]["uniq"]: m["tun"][kk] = t
        for d in x.get("dl") or []: m["dl"][(d["src"], d.get("host"), d.get("uri"))] = d
        seen_ph = {(p["src"], p["host"]): p for p in m["phish"]}
        for p in x.get("phish") or []:
            q = seen_ph.get((p["src"], p["host"]))
            if q: q["n"] += p.get("n", 1); q["blk"] = q.get("blk") and p.get("blk")
            else: m["phish"].append(dict(p)); seen_ph[(p["src"], p["host"])] = m["phish"][-1]
        for u in x.get("ua") or []:
            kk = (u["src"], u["ua"]); y = m["ua"].setdefault(kk, dict(u, n=0)); y["n"] += u.get("n", 1)
        for ip, d in (x.get("nosni") or {}).items():
            m["nosni"][ip] += d.get("n", 0); ext5.addc(m["nosni_dst"][ip], d.get("dst"))
        for ip, n in (x.get("oldtls") or {}).items(): m["oldtls"][ip] += n
        for ip, pl in (x.get("blk") or {}).items(): ext5.addc(m["blk"][ip], pl)
        for ip, pl in (x.get("cty") or {}).items(): ext5.addc(m["cty"][ip], pl)
        for ip, pl in (x.get("res") or {}).items(): ext5.addc(m["res"][ip], pl)
    _X.update(t=k, v=m)
    return m


def gb(b): return f"{b / 1e9:.1f} GB" if b >= 1e9 else f"{b / 1e6:.0f} MB"


def col_zx(c, since):
    import ext5, ext6, ext13
    now = time.time(); out = []
    m = xmerged(max(1.0, (now - since) / 3600 + 0.2))
    if not m["np"]:
        if not xmerged(48)["np"]:
            out.append(C.F("ov:zx", "laag", "Zenarmor-extra's: nog niet ontvangen",
                           "Op de firewall is zen_extra.py nog niet geïnstalleerd of de push bevat nog geen extra's (beaconing, uploads, inkomend verkeer, DNS-servers)."))
        return out
    try: ban = ext6.banned()
    except Exception: ban = set()
    ben = lambda h: bool(h) and bool(ext13.BENIGN.search(str(h)))
    nm = lambda ip: ext5.merged(48)["dev"].get(ip, {}).get("name") or ""
    lab = lambda ip: f"{ip} ({nm(ip)})" if nm(ip) else ip

    # beaconing
    nb = 0
    for (src, dst, port), b in sorted(m["beacon"].items(), key=lambda kv: -kv[1]["n"]):
        if ben(b.get("host")) or nb >= 6: continue
        hit = dst in ban; nb += 1
        out.append(C.F(f"zx:beacon:{src}:{dst}:{port}", "hoog" if hit else "midden",
                       f"{lab(src)} contacteert {b.get('host') or dst} heel regelmatig (elke ~{b['iv']}s)",
                       f"{b['n']} verbindingen naar {dst}:{port} ({b.get('app') or '?'}, {b.get('cty') or '?'}) met bijna vaste tussentijd {b['iv']}s "
                       f"(spreiding {b['cv']}). Regelmatig 'naar huis bellen' is typisch voor malware (C2), maar ook voor "
                       "updaters, slimme toestellen en monitoring." + (" Dit IP staat op de CrowdSec-blocklist!" if hit else ""), b["n"],
                       actie="Herken je deze dienst (app, slim toestel, monitoring)? Zo niet: onderzoek het apparaat en blokkeer de bestemming."))
    # grote uploads
    for (src, host), byt in m["up"].most_common(8):
        if byt < UP_MB * 1e6: break
        u = m["uphost"][(src, host)]
        ok = bool(CLOUD.search(str(host)))
        out.append(C.F(f"zx:upload:{src}:{host}", "laag" if ok else "midden", f"{lab(src)} uploadde {gb(byt)} naar {host}",
                       f"Uitgaand naar {u['dst']} ({u.get('app') or '?'}, {u.get('cty') or '?'}). " +
                       ("Bekende cloud/back-updienst." if ok else "Grote uploads naar een onbekende bestemming kunnen datalekken zijn (of back-ups/streams)."), 1,
                       actie=None if ok else "Is dit een back-up of stream die je kent? Zo niet: onderzoek dit apparaat."))
    # toegelaten inkomend verkeer van internet
    for (dst, port), y in sorted(m["inb"].items(), key=lambda kv: -kv[1]["n"])[:10]:
        bad = [s for s in y["srcs"] if s in ban]
        sev = "hoog" if bad else ("midden" if port in RISKY_IN else "laag")
        out.append(C.F(f"zx:inb:{dst}:{port}", sev, f"Inkomend vanaf internet toegelaten naar {lab(dst)} poort {port}",
                       f"{y['n']} verbindingen van {len(y['srcs'])} bronnen (top {C.top(y['srcs'], 3)}), landen {C.top(y['cty'], 4)}, app {y['app'] or '?'}. "
                       + (f"{len(bad)} bron(nen) staan op de CrowdSec-blocklist en kwamen tóch binnen: {', '.join(bad[:4])}. " if bad else "")
                       + "Dit is een port-forward/open dienst; alles wat hier binnenkomt bereikt je interne toestel.", y["n"],
                       actie=("Controleer of deze port-forward nodig is; beperk de bronnen (GeoIP-alias) of zet de dienst achter VPN."
                              if sev != "laag" else None)))
    # risicopoorten naar buiten
    for ip, cn in m["ports"].items():
        bad = {p: n for p, n in cn.items() if p in BAD_OUT}
        if bad:
            out.append(C.F(f"zx:poort:{ip}", "midden", f"{lab(ip)} maakt toegelaten verbindingen naar risicopoorten",
                           f"Poorten {C.top(Counter(bad), 5)} (bv. 445=SMB, 3389=RDP, 4444/6667/31337=backdoor/IRC, 9050=Tor). Overige ongewone poorten: {C.top(cn, 5)}.",
                           sum(bad.values()), actie="Blokkeer uitgaand verkeer naar deze poorten voor dit VLAN, tenzij je de dienst kent."))
    # DNS-tunnel (ook via externe DNS, die Unbound niet ziet)
    for (src, base), t in m["tun"].items():
        if ben(base): continue
        out.append(C.F(f"zx:tunnel:{src}:{base}", "midden", f"{lab(src)}: mogelijke DNS-tunnel naar {base} (Zenarmor)",
                       f"{t['uniq']} unieke subdomeinen, gemiddeld {t['avg']} tekens, {t.get('txt', 0)} TXT-queries, {t.get('n', 0)} queries via DNS-server(s) {t.get('res') or '?'}.", t["uniq"]))
    # programma's gedownload via onversleuteld HTTP
    dls = defaultdict(list)
    for (src, host, uri), d in m["dl"].items(): dls[src].append(d)
    for src, L in dls.items():
        iphost = any(re.match(r"^\d+\.\d+\.\d+\.\d+(:\d+)?$", str(d.get("host"))) for d in L)
        out.append(C.F(f"zx:dl:{src}", "hoog" if iphost else "midden", f"{lab(src)} downloadde programma's via onversleuteld HTTP",
                       "; ".join(f"{d.get('host')}{d.get('uri')} ({d.get('n', 1)}x)" for d in L[:4]) +
                       (". Download rechtstreeks van een IP-adres: typisch voor malware-droppers." if iphost else ". Kan een gewone updater zijn."), len(L),
                       actie="Controleer of deze download verwacht was; scan het apparaat."))
    # phishing-pagina's die Zenarmor herkende (RTAP: pagina die zich voordoet als een merk)
    phs = defaultdict(list)
    for p in m["phish"]: phs[p["src"]].append(p)
    for src, L in phs.items():
        open_ = [p for p in L if not p.get("blk")]
        out.append(C.F(f"zx:phish:{src}", "hoog" if open_ else "laag", f"{lab(src)} bezocht een phishingpagina" + (" (NIET geblokkeerd)" if open_ else " (geblokkeerd)"),
                       "; ".join(f"{p['host']}{p.get('uri', '')} doet zich voor als {p['brand']} ({p['n']}x{', geblokkeerd' if p.get('blk') else ''})" for p in L[:4]) +
                       (". Als er gegevens werden ingevuld: wachtwoord van dat account meteen wijzigen." if open_ else ". Zenarmor hield het tegen."), sum(p["n"] for p in L),
                       actie="Vraag na wie dit apparaat gebruikte en of er iets werd ingevuld; wijzig dan dat wachtwoord en zet 2FA aan." if open_ else None))
    # script-user-agents
    ua = defaultdict(list)
    for (src, u), d in m["ua"].items(): ua[src].append(d)
    for src, L in ua.items():
        hard = [d for d in L if HARD_UA.search(d["ua"])]
        out.append(C.F(f"zx:ua:{src}", "midden" if hard else "laag", f"{lab(src)} gebruikt script-tools op het web ({L[0]['ua'][:30]})",
                       "; ".join(f"{d['ua'][:50]} -> {d.get('host')} ({d['n']}x)" for d in L[:4]) +
                       (". PowerShell/certutil/bitsadmin-downloads zijn een klassiek aanvalspatroon." if hard else ". Normaal voor servers, scripts en containers."),
                       sum(d["n"] for d in L)))
    # TLS zonder SNI / oude TLS
    for ip, n in m["nosni"].items():
        if n >= 30:
            out.append(C.F(f"zx:nosni:{ip}", "laag", f"{lab(ip)}: {n} TLS-verbindingen zonder servernaam",
                           f"Naar IP-adressen zonder SNI (top {C.top(m['nosni_dst'][ip], 4)}). Gebruikelijk voor sommige apps/VPN's, maar ook voor malware die DNS mijdt.", n))
    for ip, n in m["oldtls"].items():
        if n >= 5:
            out.append(C.F(f"zx:oldtls:{ip}", "laag", f"{lab(ip)} gebruikt verouderde TLS (1.0/1.1)", f"{n} verbindingen; vaak oude firmware of software.", n,
                           actie="Update de firmware/software van dit apparaat."))
    # nieuwe landen per apparaat (na leerperiode)
    try: seen = json.loads(C.getmeta(c, "zx_cty") or "{}")
    except Exception: seen = {}
    t0 = float(C.getmeta(c, "zx_cty_t0") or 0) or now
    learning = now - t0 < CTY_LEARN_D * 86400
    for ip, cn in m["cty"].items():
        old = set(seen.get(ip, []))
        new = [k for k in cn if k and k not in old]
        if new and not learning and old:
            risk = [k for k in new if k.lower() in RISK_CTY]
            out.append(C.F(f"zx:land:{ip}", "midden" if risk else "laag", f"{lab(ip)} praat voor het eerst met {', '.join(new[:4])}",
                           f"Nieuwe landen: {C.top(Counter({k: cn[k] for k in new}), 5)}. Eerder gekend: {len(old)} landen.", sum(cn[k] for k in new)))
        seen[ip] = sorted(old | set(cn))              # niet afkappen: een weggevallen land leek de volgende run weer nieuw
    C.setmeta(c, "zx_cty", json.dumps(seen)); C.setmeta(c, "zx_cty_t0", str(t0))
    out.append(C.F("ov:zx", "laag", f"Zenarmor-extra's: {len(m['beacon'])} regelmatige verbindingen, {len(m['inb'])} inkomende diensten, "
                   f"{sum(1 for v in m['up'].values() if v >= UP_MB * 1e6)} grote uploads",
                   ("Externe DNS-servers per apparaat: " + ("; ".join(f"{ip}: {C.top(Counter({k: v for k, v in cn.items() if k and not C.priv(k)}), 2)}"
                                                                     for ip, cn in m["res"].items() if any(k and not C.priv(k) for k in cn))[:400] or "geen")) +
                   (f" Fouten op de firewall: {'; '.join(m['err'][:2])}" if m["err"] else "")))
    return out


def dev_extra(ip):
    m = xmerged(ZX_H)
    if not m["np"]: return ""
    b = []
    bc = [v for (s, _, _), v in m["beacon"].items() if s == ip or v["dst"] == ip]
    if bc: b.append("regelmatig: " + ", ".join(f"{v.get('host') or v['dst']}:{v.get('port')} elke {v['iv']}s ({v['n']}x)" for v in bc[:3]))
    up = [(h, n) for (s, h), n in m["up"].items() if s == ip]
    if up: b.append("uploads: " + ", ".join(f"{h} {gb(n)}" for h, n in sorted(up, key=lambda x: -x[1])[:3]))
    inb = [(p, v) for (d, p), v in m["inb"].items() if d == ip]
    if inb: b.append("inkomend toegelaten: " + ", ".join(f"poort {p} ({v['n']}x, {C.top(v['cty'], 2)})" for p, v in inb[:3]))
    if m["ports"].get(ip): b.append(f"ongewone poorten {C.top(m['ports'][ip], 5)}")
    if m["res"].get(ip): b.append(f"DNS-servers {C.top(m['res'][ip], 3)}")
    if m["blk"].get(ip): b.append(f"geblokkeerd door beleid {C.top(m['blk'][ip], 3)}")
    if m["cty"].get(ip): b.append(f"landen {C.top(m['cty'][ip], 5)}")
    ua = [u["ua"][:40] for (s, _), u in m["ua"].items() if s == ip]
    if ua: b.append("script-UA " + ", ".join(ua[:2]))
    if m["nosni"].get(ip): b.append(f"{m['nosni'][ip]}x TLS zonder SNI")
    return " | extra: " + "; ".join(b) if b else ""


def f_zenx(s, a, arg):
    ip = str(arg or "").strip()
    m = xmerged(ZX_H)
    if not m["np"]: return "Nog geen Zenarmor-extra's ontvangen (zen_extra.py op de firewall)."
    if ip: return (f"Zenarmor-extra's {ip}:" + (dev_extra(ip)[9:] or " niets bijzonders"))[:900]
    return ("Regelmatige verbindingen: " + ", ".join(f"{s}->{v.get('host') or d} elke {v['iv']}s" for (s, d, _), v in list(m["beacon"].items())[:5]) +
            ". Inkomend: " + ", ".join(f"{d}:{p} ({v['n']}x)" for (d, p), v in list(m["inb"].items())[:5]) +
            ". Grootste uploads: " + ", ".join(f"{s}->{h} {gb(n)}" for (s, h), n in m["up"].most_common(4)) + ".")[:900]


# ---------- installatie ----------
def install(mod):
    global C
    if C is not None: return
    C = mod
    import requests, chat, hunt, triage, investigate as I, ext, ext5, ext7, ext12, ext13  # noqa: F401

    # 1. Suricata eruit
    C.CRIT = set(C.CRIT) - {"suricata"} if hasattr(C, "CRIT") else set()
    if hasattr(C, "START_ORDER"):
        try: C.START_ORDER.remove("suricata")
        except ValueError: pass
    C.CATS.pop("ids", None); C.OV.pop("ids", None); C.COLL.pop("ids", None)
    I.TOOLS = tuple(t for t in I.TOOLS if t != "suricata")
    chat.IPTOOLS = tuple(t for t in chat.IPTOOLS if t != "suricata")
    chat.FUNCS["suricata"] = lambda s, a, arg: s.tool("zenarmor", arg)
    chat.FUNCS["ids"] = chat.FUNCS.get("zen_top") or chat.FUNCS.get("ids")
    chat.HELP = "\n".join(l for l in chat.HELP.split("\n") if not re.match(r"^(suricata|ids) \{", l))
    chat.HELP = scrub(chat.HELP)
    oct = I.Ctx.tool
    I.Ctx.tool = lambda s, name, arg: oct(s, "zenarmor" if name == "suricata" else name, arg)
    for nm_ in ("pre_int", "pre_ext"):
        of = getattr(hunt, nm_)
        setattr(hunt, nm_, (lambda of: lambda ip: [("zenarmor" if t == "suricata" else t, a) for t, a in of(ip)])(of))
    ozt = I.Ctx.t_zenarmor
    I.Ctx.t_zenarmor = lambda s, ip: (ozt(s, ip) + dev_extra(str(ip).strip()))[:1200]
    onotes = I.notes
    I.notes = lambda c: scrub(onotes(c)) + NOTE
    # elke prompt naar het model: Suricata-vermeldingen herschrijven
    _post = requests.post
    def post(url, *a, **k):
        j = k.get("json")
        if isinstance(j, dict):
            if isinstance(j.get("prompt"), str): j["prompt"] = scrub(j["prompt"])
            for msg in j.get("messages") or []:
                if isinstance(msg, dict) and isinstance(msg.get("content"), str): msg["content"] = scrub(msg["content"])
        return _post(url, *a, **k)
    requests.post = post
    # facts: zen:ips weg, teksten zonder Suricata
    ozen = C.COLL["zenarmor"]
    def zen(c, since):
        out = [f for f in ozen(c, since) if f["key"] != "zen:ips"]
        t0 = time.time()
        try: out += col_zx(c, since)
        except Exception as ex: C.ERRORS.append(f"zenarmor-extra: {ex!r}"[:100]); print("ext16 zx", repr(ex), file=sys.stderr)
        ext7.tick("verzamelen zenarmor-extra", t0)
        return [dict(f, titel=scrub(f["titel"]), feiten=scrub(f["feiten"]), actie=scrub(f.get("actie"))) for f in out]
    C.COLL["zenarmor"] = zen
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    chat.FUNCS["zenx"] = f_zenx
    chat.HELP += 'zenx {"ip":".."}: Zenarmor-extra\'s: regelmatige verbindingen (beaconing), uploads, inkomend verkeer, poorten, DNS-servers, landen\n'
    try: ext12.HUNT_TOOLS.update({"zenx"})
    except Exception: pass

    # 2. DNS-omzeiling: 1 item, laag, geen jacht
    og = C.COLL["gedrag"]
    def gedrag(c, since):
        out = []
        for f in og(c, since):
            k = f["key"]
            if k.startswith("gedrag:dnstunnel:") and ext13.BENIGN.search(k.split(":", 3)[-1]): continue
            if k == "gedrag:dnsbypass":
                n = f["titel"].split(" ")[0]
                try: res = xmerged(ZX_H)["res"]
                except Exception: res = {}
                ext_ = {ip: Counter({k: v for k, v in cn.items() if k and not C.priv(k)}) for ip, cn in res.items()}
                ext_ = {ip: cn for ip, cn in ext_.items() if cn}
                zx = ("; Zenarmor ziet als externe DNS-server: " + "; ".join(f"{ip} {C.top(cn, 2)}" for ip, cn in list(ext_.items())[:10])) if ext_ else ""
                f = dict(f, sev="laag", titel=f"{n} apparaten gebruiken een eigen DNS-server (1.1.1.1, provider, DoH)",
                         feiten=C.clip(f["feiten"].split(". Zij ontwijken")[0] + zx + ". Meestal is dat een vaste DNS-instelling of een browser, geen besmetting; "
                                       "deze apparaten ontwijken wel de Unbound-blocklist.", 500),
                         actie="Optioneel: NAT-regel die poort 53 naar de firewall stuurt en uitgaand 853 blokkeert, als je dit wilt afdwingen.")
            out.append(f)
        return out
    C.COLL["gedrag"] = gedrag
    oleads = hunt.leads
    def leads(s, now):
        out = [l for l in oleads(s, now)
               if not l["key"].startswith("jacht:dnsbypass:") and not is_byp(l.get("titel"), l.get("feiten"))
               and not (l["key"].startswith("jacht:dnstunnel:") and ext13.BENIGN.search(l["key"].split(":", 3)[-1]))]
        try:   # regelmatige verbindingen (beaconing) uit Zenarmor als aanwijzing voor de AI-jacht
            m = xmerged(ZX_H); k = 0
            for (src, dst, port), b in sorted(m["beacon"].items(), key=lambda kv: -kv[1]["n"]):
                if k >= 2 or ext13.BENIGN.search(str(b.get("host") or "")): continue
                k += 1
                out.append(hunt.L(f"jacht:beacon:{src}:{dst}", f"Beaconing? {src} -> {b.get('host') or dst}:{port} elke ~{b['iv']}s", src, 65,
                                  f"{b['n']} verbindingen met bijna vaste tussentijd {b['iv']}s (spreiding {b['cv']}), app {b.get('app') or '?'}, land {b.get('cty') or '?'}.",
                                  hunt.pre_int(src)[:2] + [("zenx", {"ip": src})] + hunt.pre_ext(dst)[:3]))
        except Exception as ex: print("ext16 beacon-leads:", repr(ex), file=sys.stderr)
        return out
    hunt.leads = leads

    def clean(c):
        n = 0
        for t, q in (("hypotheses", SQL_BYP), ("f_onderzoek", SQL_BYP), ("f_gedrag", "key LIKE 'gedrag:dnsbypass:%'"),
                     ("f_zenarmor", "key='zen:ips'"), ("f_onderzoek", "key LIKE 'jacht:dnstunnel:%epicgames%'"), ("f_gedrag", "key LIKE 'gedrag:dnstunnel:%epicgames%'")):
            try: n += c.execute(f"DELETE FROM {t} WHERE {q}").rowcount
            except Exception: pass
        try:   # verkenningen/onderzoeken/hypotheses die enkel over DNS-omzeiling gaan
            for r in c.execute("SELECT key, titel FROM hypotheses").fetchall():
                if is_byp(r["titel"]): n += c.execute("DELETE FROM hypotheses WHERE key=?", (r["key"],)).rowcount
            for r in c.execute("SELECT key, titel, uitleg FROM f_onderzoek").fetchall():
                if is_byp(r["titel"]) or (is_byp(r["uitleg"]) and not re.search(r"kwaadaardig|malware|blocklist|CrowdSec-ban|C2", str(r["uitleg"]), re.I)):
                    n += c.execute("DELETE FROM f_onderzoek WHERE key=?", (r["key"],)).rowcount
        except Exception: pass
        try:
            for t in C.CATS:
                c.execute(f"UPDATE f_{t} SET uitleg=REPLACE(REPLACE(uitleg,'Suricata-logs','Zenarmor-events'),'Suricata','Zenarmor'), "
                          f"titel=REPLACE(titel,'Suricata','Zenarmor') WHERE uitleg LIKE '%Suricata%' OR titel LIKE '%Suricata%'")
        except Exception: pass
        c.commit()
        return n
    orun = hunt.run
    def hrun(C_, c, s, now, t0):
        clean(c)
        try: return orun(C_, c, s, now, t0)
        finally:
            n = clean(c)
            if n: print(f"ext16: {n} DNS-omzeilingsonderzoeken opgeruimd", file=sys.stderr)
    hunt.run = hrun
    try:
        c = C.db(); n = clean(c); c.close()
        if n: print(f"ext16: {n} oude items opgeruimd", file=sys.stderr)
    except Exception as ex: print("ext16 opruimen:", repr(ex), file=sys.stderr)

    # 3. Proxmox: 403/offline niet elke run opnieuw
    try:
        import ext14
        opve = ext14.pve
        BAD = {}
        def pve(path):
            m_ = re.match(r"^/nodes/([^/]+)/(\w+)", path)
            k = m_.group(1) + "/" + m_.group(2) if m_ else path
            if BAD.get(k, 0) > time.time(): return None
            n0 = len(C.ERRORS); r = opve(path)
            if r is None and len(C.ERRORS) > n0:
                err = C.ERRORS[-1]
                if "403" in err or "595" in err or "timed out" in err.lower() or "500" in err:
                    BAD[k] = time.time() + (86400 if "403" in err else 3600)
                    if "403" in err:
                        C.ERRORS[-1] = f"proxmox: token mist rechten voor {k} (1x per dag gemeld)"
            return r
        ext14.pve = pve
        ocp = ext14.col_pve
        def col_pve(c, since):
            if not (ext14.PVE_URL and ext14.PVE_TOKEN):      # ext52: zonder Proxmox geen oproep (vroeger elke run 'Invalid URL')
                return ocp(c, since)
            res = ext14.pve("/cluster/resources") or []
            for n_ in res:
                if n_.get("type") == "node" and n_.get("status") != "online":
                    BAD[n_.get("node") + "/syslog"] = time.time() + 3600
            out = ocp(c, since)
            if res and not any(r.get("type") in ("qemu", "lxc") for r in res):
                out.append(C.F("pve:rechten", "midden", "Proxmox-token ziet geen VM's/containers",
                               "Het token krijgt enkel de nodes te zien (0 VM's, CPU 0%): het mist de rechten VM.Audit/Sys.Audit, of het is een "
                               "'privilege separated' token zonder eigen rechten.", 1,
                               actie="Op Proxmox: rol 'AIverslag' (Sys.Audit, Sys.Syslog, VM.Audit, Datastore.Audit) op '/' toekennen aan het token."))
            return out
        ext14.col_pve = col_pve
    except Exception as ex: print("ext16 proxmox:", repr(ex), file=sys.stderr)

    # 4. fasetijden voor de nieuwere categorieën
    for cat in ("diensten", "opndiensten"):
        if cat in C.COLL: C.COLL[cat] = ext7.timed(f"verzamelen {cat}", C.COLL[cat])
