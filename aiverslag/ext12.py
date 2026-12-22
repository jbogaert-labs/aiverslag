# ext12: efficienter en meetbaar.
#  - meet elke AI-call (Ollama): aantal, prompt-tokens, laadtijd, schrijftijd en of de prompt groter was dan het
#    contextvenster (dan knipt Ollama het BEGIN af = instructies kwijt). Per fase zichtbaar in de fasetijden-regel.
#  - tool-help voor de AI compacter: 12 extensies hadden dubbele tool-beschrijvingen toegevoegd (= duizenden
#    tokens extra per AI-stap in jacht en chat)
#  - jacht: lopende onderzoeken worden alleen opnieuw bekeken als het IP sinds de vorige controle nog actief was
#    (of na JACHT_HERCHECK_H uur), niet blind elke run
#  - verkenning (3 vrije onderzoeksvragen) en het leren van lessen draaien niet meer elke run
#  - CrowdSec-blocklist: lidmaatschap via de LAPI-stream van ext2 (al in geheugen) in plaats van 76.000 adressen
#    opnieuw uit de pf-tabel te halen; de pf-tabelgrootte voor crash-detectie komt uit 1 rij (veld 'total')
#  - categorie 'Configuratie' (ext6) weg: ext2 meldt wijzigingen al; de chattool 'config' gebruikt de ext2-inventaris
#  - parallel ophalen (ext7) haalt nu precies de calls op die ext2/ext3 doen (zelfde parameters = cache-treffers)
# Laden:  onderaan collect.py (na ext11):  import ext12; ext12.install(sys.modules[__name__])
import os, re, sys, json, time, traceback, collections
from kern import getal_uit, komma_uit
from kern import tls as _tlsv  # 1.8.4 (AV-08): INZ_OPN_VERIFY / PVE_VERIFY / ZBX_VERIFY
import requests

E = os.environ.get
C = None
HERCHECK_H = komma_uit("JACHT_HERCHECK_H", 6)
EXPLORE_EVERY = getal_uit("EXPLORE_EVERY", 2)
LEARN_EVERY = getal_uit("LEARN_EVERY", 4)
HUNT_TOOLS = set(E("HUNT_TOOLS", "fw,fw_ip,fw_zoek,states,dns,dnsq,crowdsec,cs_alerts,zenarmor,zen,hostinfo,apparaat,dhcp,arp,rdns,"
                     "history,log,cti,cti_lookup,sql,risico").split(","))
LLM_CTX = getal_uit("LLM_CTX", 12288)       # geldt voor ALLE AI-calls (anders herlaadt Ollama het model bij elke wissel 8192 ↔ 12288 van
                                         # de analist); ext48: standaard 12288 i.p.v. 0, ook ruimte voor prompt + dubbele num_predict. 0 = uit
INV_SKIP = tuple(x for x in E("INV_SKIP", "hd:,ntp:,cert:,up:,cpu:,inv:,aud:cfg,svc:,csx:,disk:,mem,temp:,fw:,gw,sys:,zen:svc,zen:engine,zen:node,exp:wan,tbl:,dnsq:blk,boot:,ifdown:").split(",") if x)
STATS = collections.defaultdict(lambda: {"calls": 0, "prompt_tok": 0, "gen_tok": 0, "laden_s": 0.0, "prompt_s": 0.0, "gen_s": 0.0, "afgekapt": 0, "max_prompt": 0})
SKIPS = {"jacht": 0}
PHASE = [("explore_run", "verkenning"), ("verify", "verkenning"), ("focus_run", "focus"), ("hunt_one", "jacht"),
         ("analyse_batch", "categorie-analyse"), ("dagrapport", "dagrapport"), ("auto", "cti-keuze"), ("summarize", "samenvatting"),
         ("learn", "geheugen"), ("investigate", "onderzoek-knop"), ("ask", "onderzoek-knop")]


def phase():
    names = [(f.name, os.path.basename(f.filename)) for f in traceback.extract_stack(limit=40)]
    for fn, label in PHASE:
        if any(n == fn for n, _ in names): return label
    if any(f == "triage.py" for _, f in names): return "triage"
    if any(n == "run" and f == "chat.py" for n, f in names): return "chat"
    return "overig"

_post = requests.post
def post(url, *a, **k):
    if LLM_CTX and "/api/generate" in str(url) and isinstance(k.get("json"), dict) and isinstance(k["json"].get("options"), dict):
        k["json"]["options"]["num_ctx"] = LLM_CTX
    r = _post(url, *a, **k)
    try:
        if "/api/generate" in str(url) and isinstance(k.get("json"), dict) and k["json"].get("prompt"):
            j = r.json(); s = STATS[phase()]; ctx = int(((k["json"].get("options") or {}).get("num_ctx")) or 2048)
            pt = int(j.get("prompt_eval_count") or 0)
            s["calls"] += 1; s["prompt_tok"] += pt; s["gen_tok"] += int(j.get("eval_count") or 0)
            s["laden_s"] += (j.get("load_duration") or 0) / 1e9; s["prompt_s"] += (j.get("prompt_eval_duration") or 0) / 1e9
            s["gen_s"] += (j.get("eval_duration") or 0) / 1e9
            est = len(k["json"]["prompt"]) / 3.2
            s["max_prompt"] = max(s["max_prompt"], pt, int(est))
            if pt >= ctx - 32 or est > ctx: s["afgekapt"] += 1
    except Exception: pass
    return r


def compact_help(h):
    """Dubbele tool-beschrijvingen weg: per tool blijft de laatste (meest recente) beschrijving."""
    lines = h.split("\n"); last = {}
    for i, l in enumerate(lines):
        m = re.match(r"^([a-z_]+) \{", l)
        if m: last[m.group(1)] = i
    out, seen = [], set()
    for i, l in enumerate(lines):
        m = re.match(r"^([a-z_]+) \{", l)
        if m and last[m.group(1)] != i: continue
        if l.strip() and l in seen: continue
        seen.add(l); out.append(l)
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out))


def install(mod):
    global C
    if C is not None: return
    C = mod
    import chat, hunt, investigate as I, ext2, ext6, ext7, ext9
    requests.post = post

    # --- run-teller, AI-statistieken in de fasetijden ---
    orun = C.run
    def run():
        STATS.clear(); SKIPS["jacht"] = 0
        c = C.db()
        try: n = int(C.getmeta(c, "run_n") or 0) + 1; C.setmeta(c, "run_n", n)
        finally: c.close()
        orun()
        c = C.db()
        try:
            st = {k: {kk: (round(vv, 1) if isinstance(vv, float) else vv) for kk, vv in v.items()} for k, v in STATS.items()}
            C.setmeta(c, "llm_stats", json.dumps(st))
            try: t = json.loads(C.getmeta(c, "tijden") or "{}")
            except Exception: t = {}
            if t.get("fasen") and st:
                f = t["fasen"]; tot = lambda k: round(sum(v[k] for v in STATS.values()))
                f["AI model laden"] = tot("laden_s"); f["AI prompts lezen"] = tot("prompt_s"); f["AI schrijven"] = tot("gen_s")
                t["ai"] = {"calls": sum(v["calls"] for v in STATS.values()), "afgekapt": sum(v["afgekapt"] for v in STATS.values()),
                           "per_fase": {k: v["calls"] for k, v in STATS.items()}, "jacht_overgeslagen": SKIPS["jacht"]}
                C.setmeta(c, "tijden", json.dumps(t))
            print("ai-stats:", json.dumps(st), file=sys.stderr, flush=True)
        finally: c.close()
    C.run = run

    def run_n(c):
        try: return int(C.getmeta(c, "run_n") or 0)
        except Exception: return 0

    # --- jacht: alleen herbekijken bij nieuwe activiteit ---
    oh = hunt.hunt_one
    def hunt_one(s, c, now, l, hyp, deadline):
        if hyp and hyp.get("last_checked") and now - hyp["last_checked"] < HERCHECK_H * 3600:
            ent = str(l.get("ent") or "")
            if I.isip(ent):
                lc = hyp["last_checked"]
                active = any((e.get("src") == ent or e.get("dst") == ent) and (I.ts_of(e) or now) > lc for e in s.fw)
                if not active:
                    SKIPS["jacht"] += 1; return "overgeslagen"   # ext52: niet None, anders telt het als mislukt AI-antwoord
        return oh(s, c, now, l, hyp, deadline)
    hunt.hunt_one = hunt_one

    # --- verkenning en lessen niet elke run ---
    oe = hunt.explore_run
    def explore_run(Cm, c, now, deadline):
        if EXPLORE_EVERY > 1 and run_n(c) % EXPLORE_EVERY: return None
        return oe(Cm, c, now, deadline)
    hunt.explore_run = explore_run
    ol = I.learn
    def learn(Cm, c, now):
        if LEARN_EVERY > 1 and run_n(c) % LEARN_EVERY: return None
        return ol(Cm, c, now)
    I.learn = learn

    # --- CrowdSec-blocklist: LAPI-stream van ext2 hergebruiken, pf-grootte via 'total' ---
    obanned = ext6.banned; BC = {"ts": None, "v": None}
    def banned():
        try:
            if E("CS_KEY") and E("CS_URL") and ext2.ban_load() and ext2._BAN["ips"]:
                if BC["ts"] != ext2._BAN["ts"]:
                    b = ext6.BanSet(ext2._BAN["ips"]); b.nets = tuple(n for n, _ in ext2._BAN["nets"][:5000])
                    BC.update(ts=ext2._BAN["ts"], v=b)
                return BC["v"]
        except Exception as ex: print("ext12 banned:", repr(ex), file=sys.stderr)
        return obanned()
    ext6.banned = banned; ext6.ext.cs_banned = banned
    obl = ext9.bl_size
    def bl_size():
        tot, ok = 0, False
        for al in ext6.CS_ALIASES:
            r = ext6.qapi(f"/api/firewall/alias_util/list/{al}", {"current": 1, "rowCount": 1, "searchPhrase": ""}, cache=False)
            if isinstance(r, dict) and "total" in r: tot += int(C.num(r.get("total"))); ok = True
        return tot if ok else obl()
    ext9.bl_size = bl_size

    # --- categorie Configuratie (ext6) weg: ext2 meldt wijzigingen al ---
    C.CATS.pop("config", None); C.COLL.pop("config", None); C.OV.pop("config", None)
    chat.FUNCS["config"] = lambda s, a, arg: ext2.f_inv(s, a, str(a.get("zoek") or arg or ""))
    chat.HELP = chat.HELP.replace("config {}: aantallen regels, port forwards, gebruikers en recente configuratiewijzigingen",
                                  'config {"zoek":"Firewallregels|Port forwards|Gebruikers|..."}: huidige configuratie-inventaris (ext2)')

    # --- prefetch afstemmen op wat ext2/ext3 echt opvragen ---
    ext7.QALL = []
    INV = {"current": 1, "rowCount": 2000, "searchPhrase": ""}
    extra = [(p, INV) for p in ("/api/firewall/filter/searchRule", "/api/firewall/d_nat/searchRule", "/api/firewall/source_nat/searchRule",
                                 "/api/firewall/alias/searchItem", "/api/auth/user/search", "/api/cron/settings/searchJobs",
                                 "/api/interfaces/vlan_settings/searchItem", "/api/kea/dhcpv4/searchReservation")]
    extra += [("/api/unbound/overview/searchQueries", {"current": 1, "rowCount": 5000, "searchPhrase": ""}),
              ("/api/diagnostics/firewall/stats", None), ("/api/diagnostics/activity/getActivity", None),
              ("/api/diagnostics/traffic/interface", None), ("/api/zenarmor/status", None), ("/api/zenarmor/widget", None)]
    opf = ext7.prefetch
    def prefetch():
        opf()
        import concurrent.futures as cf
        def one(job):
            p, b = job; k = "q:" + p + json.dumps(b, sort_keys=True)
            if k in C._CACHE: return
            try:
                r = requests.request("POST" if b is not None else "GET", C.BASE + p, json=b, auth=C.AUTH, verify=_tlsv.opn(), timeout=30)
                C._CACHE[k] = r.json() if r.status_code == 200 else None
            except Exception: C._CACHE[k] = None
        with cf.ThreadPoolExecutor(ext7.PREFETCH_N) as ex: list(ex.map(one, extra))
    ext7.prefetch = prefetch

    # --- LOG_MODULES uit /etc/aiverslag.env respecteren (ext6 overschreef die) ---
    if not E("LOG_MODULES_EXTRA") and E("LOG_MODULES"):
        C.LOG_MODULES = [x.strip() for x in E("LOG_MODULES").split(",") if x.strip()]

    # --- automatisch onderzoek (INV_AUTO) niet verspillen aan status-items zonder dreiging ---
    ocand = I.Ctx.candidates
    I.Ctx.candidates = lambda s: [r for r in ocand(s) if not str(r.get("key", "")).startswith(INV_SKIP)]

    # --- ext10 upload-detector: bytes per apparaat uit de Zenarmor-samenvatting van ext5 ---
    try:
        import ext5, statistics
        def upload(c, since):
            out = []
            try: m = ext5.merged(max(1.0, (time.time() - since) / 3600))
            except Exception: return out
            hrs = max(0.5, (time.time() - since) / 3600); now = int(time.time())
            for ip, d in (m.get("dev") or {}).items():
                mb = (d.get("out") or 0) / 1e6 / hrs; mt = f"gedrag:up:{ip}"
                prev = [r[0] for r in c.execute("SELECT value FROM stats WHERE metric=? ORDER BY ts DESC LIMIT 48", (mt,))]
                c.execute("INSERT INTO stats VALUES(?,?,?)", (mt, now, mb))
                if len(prev) >= 6:
                    med = statistics.median(prev)
                    if mb >= 200 and mb > 5 * max(med, 10):
                        nm = d.get("name") or d.get("vendor") or "?"
                        out.append(C.F(f"gedrag:upload:{ip}", "midden", f"{ip} ({nm}) uploadt {mb:.0f} MB/u (normaal ~{med:.0f})",
                                       f"Volgens Zenarmor: apps {d.get('apps')}, bestemmingen {d.get('hosts')}, landen {d.get('cty')}. "
                                       "Kan een back-up of cloud-sync zijn, maar ook data die naar buiten gaat.", int(mb)))
            c.commit()
            return out
        if "gedrag" in C.COLL:
            og = C.COLL["gedrag"]
            C.COLL["gedrag"] = lambda c, since: og(c, since) + ext2.safe(upload)(c, since)
    except Exception as ex: print("ext12 gedrag:", repr(ex), file=sys.stderr)

    # --- compacte tool-help (moet als laatste) ---
    before = len(chat.HELP)
    chat.HELP = compact_help(chat.HELP)
    def hunt_help():
        keep = []
        for l in chat.HELP.split("\n"):
            m = re.match(r"^([a-z_]+) \{", l)
            if m and m.group(1) not in HUNT_TOOLS: continue
            keep.append(l)
        return "\n".join(keep)
    HH = {"src": None, "v": ""}
    print(f"ext12: tool-help {before} -> {len(chat.HELP)} tekens, jacht {len(hunt_help())}", file=sys.stderr)

    # jacht krijgt alleen de tools die ze echt gebruikt (elke stap leest de hele prompt opnieuw)
    oh2 = hunt.hunt_one
    def hunt_one_small(*a, **k):
        if HH["src"] != chat.HELP: HH.update(src=chat.HELP, v=hunt_help())
        full = chat.HELP; chat.HELP = HH["v"]
        try: return oh2(*a, **k)
        finally: chat.HELP = full
    hunt.hunt_one = hunt_one_small

    # model te kort gegeven (num_predict) -> 1x opnieuw met dubbele ruimte i.p.v. de stap te verliezen
    import llm
    ollm = llm.llm
    def llm_retry(model, prompt, schema=None, ctx=8192, predict=800, temp=0.3, think=False, keep="10m", **kw):   # **kw: rol/timeout (ext40)
        try: return ollm(model, prompt, schema, ctx, predict, temp, think, keep, **kw)
        except ValueError as ex:
            if "afgekapt" not in str(ex): raise
            print(f"ext12: num_predict {predict} te laag, opnieuw met {predict * 2}", file=sys.stderr)
            return ollm(model, prompt, schema, ctx, predict * 2, temp, think, keep, **kw)
    llm.llm = llm_retry
