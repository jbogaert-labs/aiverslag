# ext13: minder ruis, snellere jacht.
#  - tools: elk tool-resultaat wordt binnen een run onthouden (zelfde tool + zelfde argument = geen 2e API-call)
#    en de tijd per tool staat in de fasetijden ("tool states 40s"), zodat trage tools zichtbaar worden
#  - categorie-analyse: het model herbeoordeelt max. 5 bestaande items per batch i.p.v. 20 (veel minder tekst schrijven)
#  - DNS-omzeiling: 1 samengevat item i.p.v. 1 per apparaat; gewone DNS naar je provider = laag en geen jacht;
#    alleen DoH/DoT (versleuteld, ontwijkt elk filter) gaat nog naar de AI-jacht
#  - DNS-meldingen: geen 'willekeurige domeinen' meer voor gewone namen met streepjes of bekende CDN's
#    (epicgames, cloudfront...), geen meldingen voor de firewall zelf (localhost), en reverse-DNS-lookups
#    (in-addr.arpa, typisch Zabbix/monitoring) zijn 'laag' met de juiste uitleg
#  - CrowdSec: je eigen bans via de Fix-knop (scenario 'aiverslag: ...') komen niet terug als dreiging
#  - verkenning standaard om de 6 runs (EXPLORE_EVERY), tenzij je zelf iets instelt
#  - eenmalig: de oude losse DNS-omzeilingsitems en -onderzoeken opruimen
# Laden:  onderaan collect.py (na ext12):  import ext13; ext13.install(sys.modules[__name__])
import os, re, sys, json, time, threading
from kern import getal_uit

E = os.environ.get
C = None
TLS = threading.local()
BENIGN = re.compile(E("DGA_BENIGN", r"(epicgames|cloudfront|akamai|amazonaws|googlevideo|gvt1|googleusercontent|microsoft|msedge|windowsupdate|"
                      r"apple|icloud|steam|valve|riot|ea\.com|xbox|playstation|nintendo|azureedge|fastly|cdn|tiktok|bytedance|fbcdn|"
                      r"whatsapp|spotify|netflix|nflx|plex|ubuntu|debian|zabbix|github|docker)"), re.I)
SELF = {"localhost", "127.0.0.1", "::1"}


def tool_key(name, a): return "tool:" + name + json.dumps(a, sort_keys=True, default=str)

def dga_benign(text):
    doms = re.findall(r"[a-z0-9.-]+\.[a-z]{2,}", text.lower())
    doms = [d for d in doms if not d.endswith("in-addr.arpa")]
    if not doms: return False
    return all(BENIGN.search(d) or "-" in d.split(".")[0] for d in doms)


def install(mod):
    global C
    if C is not None: return
    C = mod
    import chat, investigate as I, ext7, ext10, ext12  # noqa: F401

    # --- tools: memo per run + tijd per tool ---
    ocall = chat.call
    def call(s, name, a):
        k = tool_key(name, a if isinstance(a, dict) else {})
        if k in C._CACHE: return C._CACHE[k]
        t0 = time.time(); TLS.in_call = True
        try: r = ocall(s, name, a)
        finally:
            TLS.in_call = False; ext7.tick(f"tool {name}", t0)
        C._CACHE[k] = r
        return r
    chat.call = call
    otool = I.Ctx.tool
    def tool(s, name, arg):
        if getattr(TLS, "in_call", False): return otool(s, name, arg)
        k = tool_key(name, {"arg": str(arg)})
        if k in C._CACHE: return C._CACHE[k]
        t0 = time.time()
        try: r = otool(s, name, arg)
        finally: ext7.tick(f"tool {name}", t0)
        C._CACHE[k] = r
        return r
    I.Ctx.tool = tool

    # --- categorie-analyse: minder bestaande items herbeoordelen ---
    oab = C.analyse_batch
    C.analyse_batch = lambda cat, facts, existing: oab(cat, facts, list(existing)[:getal_uit("ANALYSE_EXISTING", 5)])

    # --- verkenning minder vaak (tenzij zelf ingesteld) ---
    if not E("EXPLORE_EVERY"): ext12.EXPLORE_EVERY = 6

    # --- DNS-omzeiling samenvatten ---
    og = C.COLL["gedrag"]
    def gedrag(c, since):
        out, byp = [], []
        for f in og(c, since):
            (byp if f["key"].startswith("gedrag:dnsbypass:") else out).append(f)
        if byp:
            enc = [f for f in byp if re.search(r"\b(DoH|DoT)\b", f["feiten"])]
            regel = "; ".join(f"{f['titel'].split(' omzeilt')[0]}: {f['feiten'].split(': ', 1)[-1].split('. ')[0]}" for f in byp[:10])
            out.append(C.F("gedrag:dnsbypass", "midden" if enc else "laag",
                           f"{len(byp)} apparaten gebruiken een externe DNS-server" + (f" ({len(enc)} versleuteld via DoH/DoT)" if enc else ""),
                           f"{regel}. Zij ontwijken Unbound en je blocklist. Gewone DNS naar je provider (195.130.130.2/195.130.131.2) of 1.1.1.1 is meestal "
                           "een vast ingesteld adres (printer, Proxmox, VM); DoH/DoT is versleuteld en vaak de browser.", sum(f["n"] for f in byp),
                           actie="Eén regel lost dit voor alle apparaten op: Firewall > NAT > Port Forward, per LAN/VLAN: TCP/UDP, bestemming NIET 'This Firewall', "
                                 "poort 53, doorsturen naar 127.0.0.1 poort 53. Blokkeer daarnaast uitgaand TCP/UDP 853."))
        return out
    C.COLL["gedrag"] = gedrag
    import hunt
    oleads = hunt.leads
    def leads(s, now):
        return [l for l in oleads(s, now)
                if not l["key"].startswith("jacht:dnsbypass:") or re.search(r"\b(DoH|DoT)\b", l.get("feiten", ""))]
    hunt.leads = leads

    # --- DNS-meldingen opschonen ---
    od = C.COLL["dns"]
    def dns(c, since):
        out = []
        for f in od(c, since):
            k = f["key"]; who = k.split(":")[2] if k.count(":") >= 2 else ""
            if who in SELF or f["titel"].startswith(("localhost", "127.0.0.1")): continue
            if k.startswith("dnsq:dga:") and dga_benign(f["feiten"]): continue
            if k.startswith("dnsq:nx:") and f["feiten"].count("in-addr.arpa") >= 3:
                f = dict(f, sev="laag", titel=f"{who}: veel mislukte reverse-DNS-opzoekingen (in-addr.arpa)",
                         feiten=C.clip(f"{f['titel']}. Dit apparaat zoekt de naam van veel interne IP's op (typisch voor monitoring zoals Zabbix of een netwerkscanner). "
                                       "Ze mislukken omdat Unbound geen PTR-records heeft voor die adressen; geen teken van malware.", 500),
                         actie="Optioneel: Services > Unbound DNS > General: 'Register DHCP static mappings' aanzetten, of host overrides toevoegen.")
            out.append(f)
        return out
    C.COLL["dns"] = dns

    # --- eigen CrowdSec-bans niet als dreiging melden ---
    ocs = C.COLL["crowdsec"]
    C.COLL["crowdsec"] = lambda c, since: [f for f in ocs(c, since) if not f["titel"].startswith("CrowdSec: aiverslag")]

    # --- eenmalig opruimen ---
    try:
        c = C.db()
        if not C.getmeta(c, "ext13_clean"):
            n = 0
            for t, q in (("f_gedrag", "key LIKE 'gedrag:dnsbypass:%'"), ("f_onderzoek", "key LIKE 'jacht:dnsbypass:%'"),
                         ("hypotheses", "key LIKE 'jacht:dnsbypass:%'"), ("f_dns", "key LIKE 'dnsq:%:localhost' OR titel LIKE 'localhost%'"),
                         ("f_crowdsec", "titel LIKE 'CrowdSec: aiverslag%'")):
                try: n += c.execute(f"DELETE FROM {t} WHERE {q}").rowcount
                except Exception: pass
            C.setmeta(c, "ext13_clean", "1"); c.commit()
            print(f"ext13: {n} oude items opgeruimd", file=sys.stderr)
        c.close()
    except Exception as ex: print("ext13 opruimen:", repr(ex), file=sys.stderr)
