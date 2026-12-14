# v3/gateway.py — 🧭 AI-gateway: herkent WIE de AI aanroept en geeft de juiste, gecontroleerde context mee.
#  Werkt via de bestaande inwikkeling van llm.llm (v2/aikoppel): achteraan de prompt (prefix blijft gelijk → KV-cache).
#   samenvatting  → oorzaken (root-cause) + incidenten met ernst/vertrouwen + wat de bewijscontrole aanpaste + urgentieregel
#   poortwachter  → incidenten en oordelen met ernst/vertrouwen; "score ≥ 8 alleen bij ernst ≥ 8 én vertrouwen ≥ 7"
#   onderzoek/jacht/triage → per IP: bewijs (✓/✗/○), eigen bans (telt niet), incidenten en het incidentgeheugen
#   categorie     → alleen eigen-ban-waarschuwingen (kort: die prompts zijn al groot)
#   chat/vraag    → bij vragen over incidenten/oorzaken een korte stand van zaken
#   + overal waar het IP in de prompt staat: "VRIJGEGEVEN" (door de gebruiker uit een blokkade gehaald → niet opnieuw blokkeren zonder
#     nieuw, sterk bewijs) en, in de samenvatting, welke eigen toestellen nu geblokkeerd zijn en of dat volgens het bewijs terecht is
#  v3's eigen oproepen (herbeoordeling, verhalen) krijgen niets extra (rol 'v3').
import re, sys, json, time, contextlib, contextvars

from v2 import kern
from . import bewijs

_ROL = contextvars.ContextVar("v3_rol", default=None)
_CACHE = {"t": 0, "d": None}
_S = {"per_rol": {}, "fout": ""}


@contextlib.contextmanager
def als(rolnaam):
    tok = _ROL.set(rolnaam)
    try:
        yield
    finally:
        _ROL.reset(tok)


def rol():
    r = _ROL.get()
    if r:
        return r
    try:                                       # ext40: de rol die kern.hooks.llm / llm.llm(rol=…) meegaf (één AI-pad)
        from kern import hooks
        r = hooks.huidige_rol()
        if r:
            return r
    except ImportError:
        pass
    f = sys._getframe(1)                       # vangnet voor oude aanroepers: rol afleiden uit de aanroepstapel
    d, collect = 0, False
    while f is not None and d < 80:
        mod = f.f_globals.get("__name__", "") or ""
        fn = f.f_code.co_name
        if mod.startswith("ext34"):
            return "poortwachter"
        if mod == "investigate":
            return "samenvatting" if fn in ("summarize", "samenvatting") else "onderzoek"
        if mod == "hunt":
            return "jacht"
        if mod == "triage":
            return "triage"
        if mod == "chat":
            return "chat"
        if mod == "ext28":
            return "vraag"
        if mod == "ext36":
            return "bewijscontrole"
        if mod in ("collect", "__main__"):
            collect = True
        f = f.f_back
        d += 1
    return "categorie" if collect else "web"


def _data():
    if _CACHE["d"] is not None and time.time() - _CACHE["t"] < 60:
        return _CACHE["d"]
    d = {"oorzaken": [], "incidenten": [], "oordelen": {}, "zelf": {}, "verlaagd": [], "vrij": {}, "blok": [], "ok": False}
    try:
        c = kern.db()
        try:
            for r in c.execute("SELECT label, status, vertrouwen, gevolgen, oplossing FROM oorzaak WHERE actief=1 ORDER BY vertrouwen DESC LIMIT 6"):
                g = json.loads(r["gevolgen"] or "[]")
                if len(g) >= 2:
                    d["oorzaken"].append({"label": r["label"], "status": r["status"], "v": r["vertrouwen"], "gevolgen": [x["titel"] for x in g][:4],
                                          "oplossing": r["oplossing"]})
            for r in c.execute("SELECT id, ent, titel, ernst, vertrouwen, prio, graad, bewijs, fasen, geheugen, status FROM incident "
                               "WHERE status IN ('open','stil') ORDER BY prio DESC LIMIT 8"):
                b = json.loads(r["bewijs"] or "[]")
                d["incidenten"].append({"ent": r["ent"], "titel": r["titel"], "e": r["ernst"], "v": r["vertrouwen"], "p": r["prio"], "g": r["graad"],
                                        "bronnen": ", ".join(bewijs.FAM.get(f, f) for f in bewijs.onafhankelijk(b)) or "geen onafhankelijke",
                                        "geheugen": json.loads(r["geheugen"] or "[]"), "status": r["status"]})
            for r in c.execute("SELECT key, titel, claim, ernst, vertrouwen, prio, graad, sev_ai, sev_nieuw, entiteiten, bewijs, oorzaak FROM oordeel"):
                x = dict(r)
                x["entiteiten"] = json.loads(x["entiteiten"] or "{}")
                x["bewijs"] = json.loads(x["bewijs"] or "[]")
                x["oorzaak"] = json.loads(x["oorzaak"]) if x["oorzaak"] else None
                d["oordelen"][x["key"]] = x
                if x["sev_nieuw"] != x["sev_ai"] and ("laag", "midden", "hoog").index(x["sev_nieuw"]) < ("laag", "midden", "hoog").index(x["sev_ai"]):
                    d["verlaagd"].append(x)
                for b in x["bewijs"]:
                    if b["fam"] == "zelf":
                        for ip in x["entiteiten"].get("extern", []):
                            if ip in b["tekst"] or len(x["entiteiten"].get("extern", [])) == 1:
                                d["zelf"][ip] = b["tekst"]
            for r in c.execute("SELECT ip, scenario FROM cs_alert WHERE eigen=1"):
                d["zelf"].setdefault(r["ip"], f"CrowdSec-ban door het AI-verslag zelf ({r['scenario']})")
            for r in c.execute("SELECT sleutel, ts, notitie FROM label WHERE soort='vrijgegeven'"):
                try:
                    n = json.loads(r["notitie"] or "{}")
                except Exception:
                    n = {}
                if not n.get("tot") or n["tot"] >= kern.nu():
                    d["vrij"][r["sleutel"][5:]] = {"ts": r["ts"], "reden": n.get("reden") or ""}
            for r in c.execute("SELECT ip, toestand, advies, data FROM blokkade WHERE toestand IN ('volledig','mogelijk')"):
                try:
                    x = json.loads(r["data"] or "{}")
                except Exception:
                    x = {}
                d["blok"].append({"ip": r["ip"], "naam": x.get("naam") or r["ip"], "toestand": r["toestand"], "advies": r["advies"],
                                  "door": ", ".join(m.get("label", "") for m in (x.get("mechanismen") or [])[:2]), "v": x.get("vertrouwen")})
            d["ok"] = bool(d["oordelen"] or d["incidenten"] or d["oorzaken"] or d["vrij"] or d["blok"])
        finally:
            c.close()
    except Exception as ex:
        _S["fout"] = repr(ex)[:200]
    _CACHE.update(t=time.time(), d=d)
    return d


def vergeet():
    _CACHE["t"] = 0


REGEL_URGENT = ("REGELS: gebruik 'urgent', 'dringend' of 'direct' alleen bij een incident met ernst ≥ 8 én vertrouwen ≥ 7. "
                "Storingen van Proxmox-nodes of servers zijn nooit urgent voor de beveiliging. Noem bij een oorzaak niet elk gevolg apart. "
                "Een CrowdSec-ban die het AI-verslag zelf maakte is geen bewijs.")


def blok_samenvatting(d):
    """Volgorde naar belang (incidenten, geblokkeerde eigen toestellen, oorzaken, bewijscontrole); elk deel heeft een eigen budget,
    zodat een lange oorzakenlijst de rest niet wegdrukt."""
    budget = max(400, kern.EI("V3_GATEWAY_MAX", 1600) - len(REGEL_URGENT) - 1)
    kop = "\nINZICHT – GECONTROLEERD (op bewijs getoetst; gebruik dit en spreek het niet tegen):"
    blokken = []
    inc = [i for i in d["incidenten"] if i["status"] == "open"]
    if inc:
        blokken.append(["INCIDENTEN (ernst = hoe erg als het klopt, vertrouwen = hoe zeker het bewijs het maakt):"] +
                       [kern.clip(f"- {kern.clip(i['titel'], 80)} — ernst {i['e']:g}/10, vertrouwen {i['v']:g}/10 (bewijsgraad {i['g']}: {i['bronnen']})", 190)
                        for i in inc[:3]])
    else:
        blokken.append(["INCIDENTEN: geen enkel incident met voldoende onafhankelijk bewijs."])
    if d["blok"]:
        on = [b for b in d["blok"] if b["advies"] == "vrijgeven"]
        blokken.append([kern.clip(f"GEBLOKKEERDE EIGEN TOESTELLEN: {len(d['blok'])}"
                                  + (f", waarvan {len(on)} volgens het bewijs waarschijnlijk onterecht (vals alarm van een blokkeerlijst)" if on else "") + ": "
                                  + "; ".join(f"{b['naam']} ({b['door']}; advies {b['advies']})" for b in d["blok"][:4]) + ".", 330)])
    if d["oorzaken"]:
        blokken.append(["OORZAKEN (één oorzaak, meerdere meldingen):"] +
                       [kern.clip(f"- {o['label']} ({o['status']}, vertrouwen {o['v']:g}/10) → verklaart: " + "; ".join(kern.clip(t, 50) for t in o["gevolgen"][:3]), 200)
                        for o in d["oorzaken"][:3]])
    if d["verlaagd"]:
        vb = sorted(d["verlaagd"], key=lambda x: x["vertrouwen"])[:3]
        blokken.append([kern.clip(f"BEWIJSCONTROLE: {len(d['verlaagd'])} item(s) lager gezet omdat het bewijs de AI-conclusie niet droeg, o.a. "
                                  + "; ".join(f"'{kern.clip(x['titel'], 50)}' (vertrouwen {x['vertrouwen']:g}/10)" for x in vb) + ".", 260)])
    regels = [kop]
    over = budget - len(kop)
    for blok in blokken:                         # hele regels toevoegen zolang ze passen; de rest van een deel valt weg
        for r in blok:
            if len(r) + 1 > over:
                break
            regels.append(r)
            over -= len(r) + 1
    return "\n".join(regels) + "\n" + REGEL_URGENT


def blok_vrij(d, prompt):
    """Toestellen die de gebruiker vrijgaf en die in deze prompt voorkomen: niet opnieuw blokkeren zonder nieuw, sterk bewijs."""
    if not d["vrij"] or not prompt:
        return ""
    ips = [ip for ip in d["vrij"] if re.search(r"(?<![\d.])" + re.escape(ip) + r"(?!\d)(?!\.\w)", prompt)]
    if not ips:
        return ""
    regels = [f"- {ip}: door de gebruiker VRIJGEGEVEN uit een blokkade ({kern.tijdstip(d['vrij'][ip]['ts'])})"
              + (f" — {kern.clip(d['vrij'][ip]['reden'], 60)}" if d["vrij"][ip].get("reden") else "") for ip in ips[:4]]
    return ("\nINZICHT – VRIJGEGEVEN TOESTELLEN:\n" + "\n".join(regels) +
            "\nREGEL: stel voor deze toestellen GEEN ban, quarantaine of blokkade voor tenzij er nieuw, sterk bewijs is "
            "(ernst ≥ 8 én vertrouwen ≥ 7). Een melding van een blokkeerlijst of een reputatielijst alleen is geen reden.")


def blok_poortwachter(d, prompt):
    delen = ["\nINZICHT – ERNST EN VERTROUWEN (op bewijs getoetst):"]
    inc = [i for i in d["incidenten"] if i["status"] == "open"]
    for i in inc[:4]:
        delen.append(f"- incident {kern.clip(i['titel'], 80)}: ernst {i['e']:g}, vertrouwen {i['v']:g}, prioriteit {i['p']:g}/10 ({i['bronnen']})")
    for o in d["oordelen"].values():
        if o["titel"] and o["titel"][:40] in prompt:
            stuk = f"- '{kern.clip(o['titel'], 70)}': ernst {o['ernst']:g}, vertrouwen {o['vertrouwen']:g}, prioriteit {o['prio']:g}/10"
            if o.get("oorzaak") and o["oorzaak"].get("rol") == "gevolg":
                stuk += f" — gevolg van: {kern.clip(o['oorzaak']['label'], 60)}"
            delen.append(stuk)
        if len(delen) > 10:
            break
    if len(delen) == 1:
        return ""
    regel = "REGEL: geef een score ≥ 8 alleen aan iets met ernst ≥ 8 én vertrouwen ≥ 7. Prioriteit < 4 of 'gevolg van' → score ≤ 5."
    return kern.clip("\n".join(delen), 1200 - len(regel) - 1) + "\n" + regel


def blok_entiteit(d, prompt, kort=False):
    ips = []
    try:                                                   # ext48: alleen de IP's uit de data (<item>, <dossier> …), niet uit de
        from kern import aijson                            # vaste netwerknotities en aliassen bovenaan de prompt
        bron = aijson.data_deel(prompt or "")
    except Exception:
        bron = prompt or ""
    for ip in kern.IPRE.findall(bron):
        if ip not in ips:
            ips.append(ip)
    delen = []
    for ip in ips[:6]:
        if ip in d["zelf"]:
            delen.append(f"- {ip}: {d['zelf'][ip]} — NIET als bewijs gebruiken (cirkelredenering).")
    if not kort:
        for i in d["incidenten"]:
            if i["ent"] in ips:
                g = "; ".join(f"{x['dag']}: {x['label']}" for x in i["geheugen"][:2])
                delen.append(f"- incident {kern.clip(i['titel'], 70)}: ernst {i['e']:g}, vertrouwen {i['v']:g} ({i['bronnen']})" + (f"; eerder: {g}" if g else ""))
        gezien = set()
        for o in d["oordelen"].values():
            ent = o["entiteiten"]
            if not set(ips) & set(ent.get("intern", []) + ent.get("extern", [])) or o["claim"] == "ruis":
                continue
            k = bewijs.kort(o["bewijs"], 4)
            if k in gezien:
                continue
            gezien.add(k)
            delen.append(f"- bewijs bij '{kern.clip(o['titel'], 60)}': {k} → vertrouwen {o['vertrouwen']:g}/10")
            if len(delen) >= 8:
                break
    if not delen:
        return ""
    return kern.clip("\nINZICHT – BEWIJS PER ADRES (✓ steunt, ✗ spreekt tegen, ○ niets gevonden):\n" + "\n".join(delen), 600 if kort else 1100)


CHAT_RE = re.compile(r"\b(incident\w*|aanval\w*|oorza\w*|waarom|wat (is|gebeurt) er|hack\w*|besmet\w*|probleem\w*|status|veilig|gevaar\w*|verslag|"
                     r"geblokkeerd|blokkade|blokkeer\w*|vrijgeven|internet werkt niet)\b", re.I)


def blok_chat(d, prompt):
    if not CHAT_RE.search(prompt or ""):
        return ""
    delen = ["\nINZICHT – STAND VAN ZAKEN (op bewijs getoetst):"]
    inc = [i for i in d["incidenten"] if i["status"] == "open"]
    delen += [f"- incident: {kern.clip(i['titel'], 80)} (ernst {i['e']:g}, vertrouwen {i['v']:g})" for i in inc[:3]] or ["- geen open incidenten"]
    delen += [f"- oorzaak: {kern.clip(o['label'], 90)} → {len(o['gevolgen'])} meldingen" for o in d["oorzaken"][:3]]
    delen += [f"- geblokkeerd: {b['naam']} ({b['door']}; advies {b['advies']})" for b in d["blok"][:3]]
    return kern.clip("\n".join(delen), 700)


def extra(prompt, rol_=None):
    """Extra tekst voor achteraan een prompt (of '')."""
    if not kern.aan("V3_GATEWAY", True):
        return ""
    try:
        r = rol_ or rol()
        if r in ("v3", "bewijscontrole"):
            return ""
        d = _data()
        if not d["ok"]:
            return ""
        if r == "samenvatting":
            x = blok_samenvatting(d)
        elif r == "poortwachter":
            x = blok_poortwachter(d, prompt) + blok_vrij(d, prompt)
        elif r in ("onderzoek", "jacht", "triage"):
            x = blok_entiteit(d, prompt) + blok_vrij(d, prompt)
        elif r == "categorie":
            x = blok_entiteit(d, prompt, kort=True) + blok_vrij(d, prompt)
        elif r in ("chat", "vraag", "web"):
            x = blok_chat(d, prompt)
        else:
            x = ""
        if x:
            _S["per_rol"][r] = _S["per_rol"].get(r, 0) + 1
        return x
    except Exception as ex:
        _S["fout"] = repr(ex)[:200]
        return ""


def roep(prompt, schema=None, predict=400, temp=0.1, timeout=None, ctx=None):
    """Eigen AI-oproep van v3 (herbeoordeling, verhaal) via llm.llm van v1. Geeft (tekst, seconden).
    timeout: tijdslimiet van deze ene oproep (ext40; anders LLM_TIMEOUT) — de briefing stopt zo echt na zijn limiet.
    ctx: num_ctx (ext55; anders 8192 zoals llm.llm)."""
    import llm
    model = kern.E("V3_MODEL") or getattr(llm, "MODEL", None) or getattr(llm, "FAST", None)
    t0 = time.time()
    with als("v3"):
        try:
            from kern import hooks
            rol = hooks.als("v3", timeout)
        except ImportError:
            rol = contextlib.nullcontext()
        with rol:                                  # (eigen naam: 'ctx' is de num_ctx van deze oproep, geen contextmanager)
            tekst = llm.llm(model, prompt, schema, ctx=ctx or 8192, predict=predict, temp=temp, keep=kern.E("LLM_KEEP", "65m"))
    return tekst, round(time.time() - t0, 1)


def stats():
    return {"per_rol": dict(_S["per_rol"]), "fout": _S["fout"]}
