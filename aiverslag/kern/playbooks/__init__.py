# kern/playbooks — playbooks van de AI-analist (ext43): deterministische keuze uit het incident, vaste controles en
# tegencontroles, en actieknoppen met de exacte bestaande API-oproep. De analist voert nooit een actie uit; jij beslist in de GUI.
import re, copy

from .catalogus import PLAYBOOKS, STANDAARD

VOLGORDE = ("c2", "ransomware", "laterale_beweging", "dns_tunneling", "doh_bypass", "datalek", "phishing", "arp_spoofing", "exploit",
            "kwetsbare_dienst", "besmet_toestel", "privilege_escalation", "vpn_anomalie", "rogue_device")
CLAIM_NAAR = {}
for _n, _p in PLAYBOOKS.items():
    for _c in _p["claims"]:
        CLAIM_NAAR.setdefault(_c, _n)


def namen():
    return list(PLAYBOOKS)


def _privaat(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(str(ip))
        return not a.is_global
    except ValueError:
        return False


def _publiek(ip):
    import ipaddress
    try:
        return ipaddress.ip_address(str(ip)).is_global
    except ValueError:
        return False


def context(inc):
    """{dev, doel, dom, incident, ip} uit een incident (v3.incident.lees)."""
    inc = inc or {}
    sig = inc.get("signalen") or []
    ent = inc.get("ent")
    dev = ent if ent and _privaat(ent) else next((s.get("dev") for s in sig if s.get("dev") and _privaat(s.get("dev"))), None)
    doel = ent if ent and _publiek(ent) else next((s.get("doel") for s in sig if s.get("doel") and _publiek(s.get("doel"))), None)
    dom = None
    try:
        from v3 import bewijs
        for s in sig:
            d = bewijs.domeinen(s.get("titel") or "")
            if d:
                dom = d[0]
                break
    except Exception:
        pass
    return {"dev": dev, "doel": doel, "dom": dom, "incident": inc.get("id"), "ip": ent}


def kies(inc):
    """Het playbook voor dit incident, deterministisch: eerst de hoofdclaim, dan de andere signalen."""
    inc = inc or {}
    sig = inc.get("signalen") or []
    soorten = [inc.get("claim")] + [s.get("soort") for s in sig]
    detsoorten = {str(s.get("detsoort") or "") for s in sig}
    titels = " ".join(str(s.get("titel") or "") for s in sig).lower()
    if {"lateraal", "scan_intern"} & set(soorten) and (re.search(r"\b445\b", titels) or "smb" in titels):
        return "ransomware"
    for s in soorten:
        if s in CLAIM_NAAR:
            return CLAIM_NAAR[s]
    if "vpn" in titels or any(d.startswith("vpn") for d in detsoorten):
        return "vpn_anomalie"
    if "nieuw toestel" in titels or "onbekend toestel" in titels or "nieuw_toestel" in detsoorten:
        return "rogue_device"
    if "audit" in titels or "gebruiker" in titels and "toegevoegd" in titels:
        return "privilege_escalation"
    return "besmet_toestel" if inc.get("soort") == "toestel" or _privaat(inc.get("ent")) else "exploit"


def _vul(x, ctx):
    if isinstance(x, str):
        def vervang(m):
            v = ctx.get(m.group(1))
            return "" if v is None else str(v)
        return re.sub(r"\{(\w+)\}", vervang, x)
    if isinstance(x, dict):
        return {k: _vul(v, ctx) for k, v in x.items()}
    if isinstance(x, list):
        return [_vul(v, ctx) for v in x]
    return x


def _heeft(args, ctx):
    """Alle sjabloonvariabelen in de argumenten zijn bekend."""
    for v in args.values():
        for var in re.findall(r"\{(\w+)\}", str(v)):
            if not ctx.get(var):
                return False
    return True


def stappen(naam, ctx):
    """De verplichte controles + tegencontroles (tool + ingevulde args) waarvoor de context volstaat."""
    p = PLAYBOOKS.get(naam)
    if not p:
        raise ValueError(f"onbekend playbook {naam}")
    uit, gezien = [], set()
    for soort, lijst in (("controle", p["controles"]), ("tegencontrole", p["tegencontroles"])):
        for st in lijst:
            if not _heeft(st.get("args") or {}, ctx):
                continue
            args = _vul(st.get("args") or {}, ctx)
            k = (st["tool"], tuple(sorted(args.items())))
            if k in gezien:
                continue
            gezien.add(k)
            uit.append({"tool": st["tool"], "args": args, "soort": soort, "waarom": st.get("waarom")})
    return uit


def acties(naam, ctx, host_bekend=False):
    """Actieknoppen met de exacte API-oproep; alleen die waarvan de voorwaarde vervuld is. Plus 'zelf' en de hercontrole."""
    p = PLAYBOOKS.get(naam)
    if not p:
        raise ValueError(f"onbekend playbook {naam}")
    c = dict(ctx, titel=p["titel"])
    knoppen = []
    for a in list(p["acties"]) + list(STANDAARD):
        v = a.get("voorwaarde")
        if v == "host":
            if not (ctx.get("dev") and host_bekend):
                continue
        elif v and not ctx.get(v):
            continue
        k = copy.deepcopy(a)
        k["body"] = _vul(k.get("body") or {}, c)
        k["titel"] = _vul(k["titel"], c)
        knoppen.append(k)
    return {"playbook": naam, "titel": p["titel"], "uitleg": p["uitleg"], "knoppen": knoppen, "zelf": list(p["zelf"]), "hercontrole_u": p["hercontrole_u"]}


def catalogus():
    return [{"naam": n, "titel": p["titel"], "uitleg": p["uitleg"], "claims": p["claims"],
             "controles": [s["tool"] for s in p["controles"]], "tegencontroles": [s["tool"] for s in p["tegencontroles"]],
             "acties": [{"id": a["id"], "titel": a["titel"], "methode": a["methode"], "pad": a["pad"], "gevaar": a["gevaar"]} for a in p["acties"]],
             "zelf": p["zelf"], "hercontrole_u": p["hercontrole_u"]} for n, p in PLAYBOOKS.items()]
