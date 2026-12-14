# ext11: compatibiliteit ext2-5 <-> ext6-10.
#  - Zenarmor: herstelt de collectors van ext.py, ext3 (engine/nodes) en ext5 (alerts, tags, DNS-dreiging uit zen_push.py),
#    de overzichten van ext3/ext5 en de tools zen/zen_top/zenarmor(ip) van ext5. Van ext6 blijven alleen de unieke delen:
#    IPS-status en 'Zenarmor-dreiging die CrowdSec nog niet blokkeert' (met Fix-knop).
#  - ext6.zen_events leest nu het samenvattingsformaat van zen_push.py (alerts/tags), zodat de koppeling
#    CrowdSec <-> Zenarmor (cslink) echte data gebruikt.
#  - dubbele meldingen weg: per categorie wint de oudste bron (ext2-5), ext6-meldingen die hetzelfde zeggen vallen weg.
#  - configuratiewijzigingen en certificaten: alleen nog ext2 (inv:, cert:); ext6 houdt de snapshot voor de chattool 'config'.
# Laden:  onderaan collect.py (na ext10):  import ext11; ext11.install(sys.modules[__name__])
import sys, time, json, collections

C = None
# meldingen van ext6/ext10 die al door ext2-5 gedekt worden
DROP = {
    "systeem": ("boot:", "ntp:sync#dup"),          # ext2 up:reboot, ext4 ntp:sync (zelfde key: oudste wint)
    "netwerk": ("hd:",),                          # ext4 hd:new
    "crowdsec": ("csx:bstale", "cs:p:"),          # ext6/ext9 csx:bouncer is strenger; ext4 csx:alerts dekt de plugin-alerts
    "dns": (),                                    # dnsq:nx/dga/blk van ext3 winnen via 'oudste wint'
}
KEEP = {"hd:new"}                                 # ext52: ext4 wint; alleen de ext6-meldingen hd:<mac> vallen weg (vroeger ook hd:new)

def dedup(cat, fn):
    pre = tuple(p for p in DROP.get(cat, ()) if "#" not in p)
    def run(c, since):
        out, seen = [], set()
        for f in fn(c, since):
            k = f["key"]
            if k in seen or (pre and k.startswith(pre) and k not in KEEP): continue
            seen.add(k); out.append(f)
        return out
    run.__name__ = getattr(fn, "__name__", cat)
    return run

def zen_events_ext5(c, since):
    import ext5
    try: m = ext5.merged(max(1.0, (time.time() - since) / 3600 + 0.2))
    except Exception: return []
    out = []
    for a in m.get("al") or []:
        e = {"bron": "alert", "ts": None, "src": str(a.get("src") or ""), "dst": str(a.get("dst") or ""), "port": str(a.get("port") or ""),
             "host": str(a.get("dc") or ""), "app": "", "cat": str(a.get("cat") or ""), "msg": str(a.get("sig") or ""), "act": "block" if a.get("blk") else "pass"}
        out += [e] * max(1, min(20, int(a.get("n") or 1)))
    for t in m.get("tg") or []:
        e = {"bron": "alert", "ts": None, "src": str(t.get("src") or ""), "dst": str(t.get("dst") or ""), "port": "",
             "host": str(t.get("host") or ""), "app": "", "cat": str(t.get("tag") or ""), "msg": str(t.get("tag") or ""), "act": "block" if t.get("blk") else "pass"}
        out += [e] * max(1, min(20, int(t.get("n") or 1)))
    return out

def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext, ext2, ext3, ext5, ext6, ext7, chat, investigate as I
    sf = ext2.safe

    # --- Zenarmor terug zoals in ext.py + ext3 + ext5, plus de unieke stukken van ext6 ---
    ext6.zen_events = zen_events_ext5
    def zen_ext6_uniek(c, since):
        return [f for f in ext6.col_zen2(c, since) if f["key"].startswith(("zenp:ext:", "zen:ips"))]
    base = C._wrap("zenarmor", ext.col_zen)
    def zenarmor(c, since):
        return base(c, since) + sf(ext3.col_zen2)(c, since) + sf(ext5.col_zs)(c, since) + sf(zen_ext6_uniek)(c, since)
    C.OV["zenarmor"] = ext5.ov_zs(ext3.ov_zen2)
    C.COLL["zenarmor"] = ext7.timed("verzamelen zenarmor", dedup("zenarmor", zenarmor))
    I.Ctx.t_zenarmor = ext5.dev_info
    I.Ctx.t_suricata = lambda s, ip: "Suricata staat uit (vervangen door Zenarmor). " + ext5.dev_info(s, ip)
    chat.FUNCS.update({"zen": ext5.f_zen, "zen_top": ext5.f_zen_top,
                       "ids": lambda s, a, arg: ext5.f_zen_top(s, a, arg)})
    chat.HELP = (chat.HELP
        .replace('zen {"zoek":"ip/app/categorie","uren":3,"dreiging":false}: Zenarmor-events (verbindingen, blokkades, dreigingen)\n', "")
        .replace('zen_top {}: Zenarmor-dashboard: top blokkades, apps, webcategorieen en lokale hosts\n', "")
        .replace('ids {"zoek":"..."}: Suricata staat uit, zoekt in Zenarmor-events', 'ids {}: Suricata staat uit, toont de Zenarmor-toplijsten'))

    # --- configuratie & certificaten: alleen ext2 meldt, ext6 houdt de snapshot voor de tool 'config' ---
    def config(c, since):
        return [f for f in ext6.col_config(c, since) if not f["key"].startswith("cfg:")]
    C.COLL["config"] = ext7.timed("verzamelen config", C._wrap("config", config))

    # --- CrowdSec-overzicht: herkomst van de blocklist uit ext2 terug ---
    try: C.OV["crowdsec"] = ext2.ov_cs(C.OV["crowdsec"])
    except Exception as ex: print("ext11 ov_cs:", repr(ex), file=sys.stderr)

    # --- dubbele meldingen per categorie weg (oudste bron wint) ---
    for cat in ("systeem", "netwerk", "crowdsec", "dns", "logs"):
        if cat in C.COLL: C.COLL[cat] = dedup(cat, C.COLL[cat])
    if "gedrag" in C.COLL:   # ext10: mislukte logins van buiten meldt ext2 al (aud:fail); interne blijven
        og = C.COLL["gedrag"]
        def gedrag(c, since):
            return [f for f in og(c, since) if not (f["key"].startswith("gedrag:login:") and not C.priv(f["key"].split(":", 2)[2]))]
        C.COLL["gedrag"] = gedrag
