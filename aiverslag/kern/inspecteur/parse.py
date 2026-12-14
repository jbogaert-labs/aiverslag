# kern/inspecteur/parse.py — deterministische parsers van de inspecteur (ext44): uitvoer van een vast commando → items (voor de
# baselinevergelijking), feiten (voor de analist en de GUI) en bewijsvoorstellen (familie 'host', alleen voor echte waarnemingen:
# een Defender-detectie, een verbinding van een proces naar een lijst-IP, een uitvoerbaar bestand in /tmp …). Nooit een uitzondering
# naar buiten: kapotte uitvoer geeft gewoon minder items.
import re, json, ipaddress, hashlib, time

GEEN_SHELL = ("nologin", "false", "sync", "halt", "shutdown")
UDP_DIENSTEN_HOOG = {51820, 51821, 41641, 60000, 34197}    # WireGuard, Tailscale, mosh, …: hoge UDP-poorten die wél luisteren
VERDACHTE_MAP = re.compile(r"^(/tmp/|/dev/shm/|/var/tmp/|/run/user/\d+/)")
WIN_VERDACHT = re.compile(r"\\(appdata\\local\\temp|users\\public|windows\\temp|programdata\\[^\\]+\.exe$|\$recycle\.bin)", re.I)
PS_VERDACHT = re.compile(r"(invoke-expression|\biex\b|downloadstring|downloadfile|frombase64string|-enc(odedcommand)?\b|net\.webclient|invoke-webrequest.*\|\s*iex|bitsadmin|certutil.*-urlcache)", re.I)


def _h(x):
    return hashlib.sha1(str(x).encode()).hexdigest()[:8]


def _json(t):
    t = (t or "").strip().lstrip("﻿").strip()             # Windows PowerShell kan een BOM voor de uitvoer zetten
    if not t:
        return []
    try:
        d = json.loads(t)
    except ValueError:
        return []
    if isinstance(d, dict) and not any(isinstance(v, (list, dict)) for v in d.values()):
        return [d]
    return d


def _lijst(d):
    if isinstance(d, list):
        return [x for x in d if isinstance(x, dict)]
    if isinstance(d, dict):
        return [d]
    return []


def _publiek(ip):
    try:
        return ipaddress.ip_address(str(ip).strip("[]")).is_global
    except ValueError:
        return False


def _lokaal(adres):
    a = str(adres or "").strip("[]")
    return a.startswith("127.") or a in ("::1", "localhost") or a.startswith("::ffff:127.")


def _adres_poort(x):
    x = str(x or "")
    if x.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\S+)$", x)
        return (m.group(1), m.group(2)) if m else (x, "")
    if x.count(":") > 1:                         # IPv6 zonder haken (ss): laatste ':' is de poort
        a, _, p = x.rpartition(":")
        return a, p
    a, _, p = x.partition(":")
    return a, p


def _proces(x):
    m = re.search(r'users:\(\("([^"]+)"', x or "")
    return m.group(1) if m else None


def _intel_ip(ip):
    try:
        from v4 import intel
        return intel.ip(ip) or []
    except Exception:
        return []


def _intel_dom(d):
    try:
        from v4 import intel
        return intel.domein(d) or []
    except Exception:
        return []


def leeg():
    return {"items": [], "feiten": [], "bewijs": []}


def _bewijs(host_ip, naam, tekst, w, ref_deel, claims=("dreiging",), hard=False, ts=None):
    return {"ent_soort": "dev", "ent": host_ip, "claims": list(claims),
            "stuk": {"fam": "host", "teken": "+", "w": w, "hard": hard, "ts": ts, "tekst": tekst[:200], "ref": f"host:{host_ip}:{ref_deel}"[:185]}}


# ---------------------------------------------------------------- Linux
def p_ping(t, ctx):
    return {"items": [], "feiten": [{"tekst": f"{ctx['naam']}: {t.strip()[:100]}"}], "bewijs": []}


def p_ss_listen(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        d = r.split()
        if len(d) < 5 or d[0] not in ("tcp", "udp") or d[1] not in ("LISTEN", "UNCONN"):
            continue
        adres, poort = _adres_poort(d[4])
        if not poort.isdigit():
            continue
        if d[0] == "udp" and d[1] == "UNCONN" and int(poort) > 32767 and int(poort) not in UDP_DIENSTEN_HOOG:
            continue                                   # tijdelijke UDP-poorten van clients (behalve bekende diensten zoals WireGuard)
        bereik = "lokaal" if _lokaal(adres) else "netwerk"
        proc = _proces(r) or "?"
        uit["items"].append({"soort": "poort", "sleutel": f"{d[0]}/{bereik}:{poort}", "data": {"adres": adres, "proces": proc}})
        if bereik == "netwerk":
            uit["feiten"].append({"tekst": f"{ctx['naam']} luistert op {d[0]} {adres}:{poort} ({proc})"})
    return uit


def p_ss(t, ctx):
    uit = leeg()
    n = 0
    gezien = set()
    for r in t.splitlines():
        d = r.split()
        if len(d) < 6 or d[0] not in ("tcp", "udp") or d[1] != "ESTAB":
            continue
        la, lp = _adres_poort(d[4])
        ra, rp = _adres_poort(d[5])
        proc = _proces(r) or "?"
        n += 1
        if (proc, ra, rp) in gezien:
            continue
        gezien.add((proc, ra, rp))
        if _publiek(ra):
            if len(uit["feiten"]) < 25:
                uit["feiten"].append({"tekst": f"{ctx['naam']}: {proc} heeft een verbinding met {ra}:{rp}"})
            for x in _intel_ip(ra)[:1]:
                tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): proces {proc} heeft een open verbinding met {ra}:{rp}, dat op {x.get('label')} staat"
                uit["feiten"].append({"tekst": tekst})
                uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.5, f"verb:{proc}>{ra}", claims=("dreiging",), hard=x.get("cat") in ("c2", "malware")))
    uit["feiten"].insert(0, {"tekst": f"{ctx['naam']}: {n} actieve verbindingen"})
    return uit


def p_ps(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        d = r.split(None, 4)
        if len(d) < 5:
            continue
        cmd = d[4].strip()
        if cmd.startswith("["):
            continue                                   # kernelthreads
        exe = cmd.split()[0]
        naam = exe.rsplit("/", 1)[-1][:60]
        uit["items"].append({"soort": "proces", "sleutel": f"{d[2]}:{naam}", "data": {"cmd": cmd[:200]}})
        if VERDACHTE_MAP.match(exe):
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): proces {naam} (gebruiker {d[2]}) draait vanuit {exe.rsplit('/', 1)[0]}"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.0, f"proc:{_h(exe)}", claims=("malware", "dreiging")))
    uit["feiten"].insert(0, {"tekst": f"{ctx['naam']}: {len(uit['items'])} processen"})
    return uit


def p_last(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        d = r.split()
        if len(d) < 3 or d[0] in ("reboot", "wtmp", "shutdown") or r.startswith("wtmp"):
            continue
        van = d[2] if len(d) > 2 and (re.match(r"^[\d.:a-f]+$", d[2]) or "." in d[2]) else "lokaal"
        uit["items"].append({"soort": "login", "sleutel": f"{d[0]}@{van}", "data": {"regel": r[:160]}})
        if len(uit["feiten"]) < 15:
            uit["feiten"].append({"tekst": f"{ctx['naam']}: login {d[0]} vanaf {van}"})
    return uit


def p_who(t, ctx):
    regels = [r for r in t.splitlines() if r.strip()]
    return {"items": [], "feiten": [{"tekst": f"{ctx['naam']}: ingelogd: {r.strip()[:120]}"} for r in regels[:10]]
            or [{"tekst": f"{ctx['naam']}: niemand ingelogd"}], "bewijs": []}


def p_failed(t, ctx):
    regels = [r.split()[0] for r in t.splitlines() if r.strip() and r.split()[0].endswith((".service", ".timer", ".mount", ".socket"))]
    return {"items": [], "feiten": [{"tekst": f"{ctx['naam']}: gefaalde unit {u}"} for u in regels[:15]]
            or [{"tekst": f"{ctx['naam']}: geen gefaalde units"}], "bewijs": []}


def p_services(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        d = r.split()
        if d and d[0].endswith(".service"):
            uit["items"].append({"soort": "dienst", "sleutel": d[0][:100], "data": {}})
    uit["feiten"].append({"tekst": f"{ctx['naam']}: {len(uit['items'])} draaiende diensten"})
    return uit


def p_timers(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        m = re.search(r"(\S+\.timer)\s+(\S+\.service|\S+)?\s*$", r)
        if m:
            uit["items"].append({"soort": "taak", "sleutel": f"timer:{m.group(1)}", "data": {"activeert": m.group(2)}})
    return uit


def p_cron(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        r = r.strip()
        if not r or r.startswith("#") or re.match(r"^\w+=", r):
            continue
        uit["items"].append({"soort": "taak", "sleutel": f"cron:{_h(r)}", "data": {"regel": r[:200]}})
        if re.search(r"(curl|wget)\b.*\|\s*(ba)?sh|/tmp/|/dev/shm/|base64\s+-d", r):
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): verdachte cronregel: {r[:120]}"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.0, f"cron:{_h(r)}", claims=("malware", "dreiging")))
    return uit


def p_passwd(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        d = r.split(":")
        if len(d) < 7:
            continue
        naam, uid, shell = d[0], d[2], d[6].strip()
        try:
            uid_i = int(uid)
        except ValueError:
            continue
        if uid_i == 0 or shell.rsplit("/", 1)[-1] not in GEEN_SHELL:
            uit["items"].append({"soort": "gebruiker", "sleutel": f"{naam}:{uid}", "data": {"shell": shell}})
            if uid_i == 0 and naam != "root":
                tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): gebruiker {naam} heeft UID 0 (root-rechten)"
                uit["feiten"].append({"tekst": tekst})
                uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.5, f"uid0:{naam}", claims=("dreiging", "config")))
    uit["feiten"].append({"tekst": f"{ctx['naam']}: {len(uit['items'])} gebruikers met een shell of UID 0/≥1000"})
    return uit


def p_docker(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        d = r.split("|")
        if len(d) >= 3:
            uit["items"].append({"soort": "container", "sleutel": f"{d[1]} {d[2]}"[:120], "data": {"status": d[3] if len(d) > 3 else ""}})
    return uit


def p_journal(t, ctx):
    regels = [r for r in t.splitlines() if r.strip() and not r.startswith("-- ")]
    return {"items": [], "feiten": [{"tekst": f"{ctx['naam']} journal: {r[:200]}"} for r in regels[-15:]], "bewijs": []}


def p_tmp(t, ctx):
    uit = leeg()
    for r in t.splitlines():
        d = r.split("|")
        if len(d) < 5:
            continue
        ts_txt, mode, user, grootte, pad = d[0], d[1], d[2], d[3], d[4]
        try:
            uitvoerbaar = int(mode, 8) & 0o111
        except ValueError:
            uitvoerbaar = 0
        if uitvoerbaar and len(uit["bewijs"]) < 5:
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): nieuw uitvoerbaar bestand {pad[:100]} ({grootte} bytes, gebruiker {user})"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 1.5, f"tmp:{_h(pad)}", claims=("malware", "dreiging")))
        elif len(uit["feiten"]) < 20:
            uit["feiten"].append({"tekst": f"{ctx['naam']}: nieuw bestand {pad[:100]} ({grootte} bytes)"})
    return uit


# ---------------------------------------------------------------- Proxmox
def p_pve_tasks(t, ctx):
    uit = leeg()
    for x in _lijst(_json(t))[:200]:
        st = str(x.get("status") or "")
        if st and st != "OK":
            uit["feiten"].append({"tekst": f"{ctx['naam']}: taak {x.get('type')} {x.get('id') or ''} door {x.get('user')} → {st[:80]}",
                                  "ts": int(x.get("endtime") or x.get("starttime") or 0) or None})
    if not uit["feiten"]:
        uit["feiten"].append({"tekst": f"{ctx['naam']}: geen mislukte Proxmox-taken"})
    return uit


def p_pve_lijst(t, ctx):
    """qm list (VMID NAME STATUS MEM BOOTDISK PID) of pct list (VMID Status Lock Name): sleutel = id + naam — nooit de PID of de
    status, anders is elke herstart of elke gestopte VM een 'nieuw' item in de baseline."""
    uit = leeg()
    regels = t.splitlines()
    kop = regels[0].split() if regels else []
    naam_eerst = len(kop) > 1 and kop[1].upper() == "NAME"
    actief = 0
    for r in regels[1:]:
        d = r.split()
        if len(d) < 2 or not d[0].isdigit():
            continue
        if naam_eerst:
            naam, status = d[1], (d[2] if len(d) > 2 else "")
        else:
            status, naam = d[1], (d[-1] if len(d) > 2 else "")
        actief += status == "running"
        uit["items"].append({"soort": "vm", "sleutel": f"{d[0]} {naam}".strip()[:80], "data": {"status": status, "regel": r[:160]}})
    uit["feiten"].append({"tekst": f"{ctx['naam']}: {len(uit['items'])} {'VM' if naam_eerst else 'container'}(s), {actief} actief"})
    return uit


# ---------------------------------------------------------------- Windows
def p_win_tcp(t, ctx):
    uit = leeg()
    gezien = set()
    for x in _lijst(_json(t)):
        st = str(x.get("State") or "")
        la, lp, ra, rp, proc = x.get("LocalAddress"), x.get("LocalPort"), x.get("RemoteAddress"), x.get("RemotePort"), x.get("Proces") or "?"
        if st in ("Listen", "2"):
            bereik = "lokaal" if _lokaal(la) else "netwerk"
            uit["items"].append({"soort": "poort", "sleutel": f"tcp/{bereik}:{lp}", "data": {"adres": la, "proces": proc}})
        elif st in ("Established", "5") and _publiek(ra) and (proc, ra, rp) not in gezien:
            gezien.add((proc, ra, rp))
            if len(uit["feiten"]) < 25:
                uit["feiten"].append({"tekst": f"{ctx['naam']}: {proc} heeft een verbinding met {ra}:{rp}"})
            for y in _intel_ip(ra)[:1]:
                tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): proces {proc} heeft een open verbinding met {ra}:{rp}, dat op {y.get('label')} staat"
                uit["feiten"].append({"tekst": tekst})
                uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.5, f"verb:{proc}>{ra}", hard=y.get("cat") in ("c2", "malware")))
    return uit


def p_win_proc(t, ctx):
    uit = leeg()
    for x in _lijst(_json(t)):
        naam = str(x.get("ProcessName") or "")[:60]
        pad = str(x.get("Path") or "")
        if not naam:
            continue
        uit["items"].append({"soort": "proces", "sleutel": naam.lower(), "data": {"pad": pad[:200]}})
        if pad and WIN_VERDACHT.search(pad):
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): proces {naam} draait vanuit een verdachte map ({pad[:100]})"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.0, f"proc:{_h(pad.lower())}", claims=("malware", "dreiging")))
    uit["feiten"].insert(0, {"tekst": f"{ctx['naam']}: {len(uit['items'])} processen"})
    return uit


def _ts_iso(x):
    try:
        from ..bewering import ts_van
        v = ts_van(x)
        return int(v) if v else None
    except Exception:
        return None


def p_win_events(t, ctx):
    uit = leeg()
    tel = {}
    for x in _lijst(_json(t)):
        eid = int(x.get("Id") or 0)
        tel[eid] = tel.get(eid, 0) + 1
        if eid == 4720:
            m = re.search(r"(?:Account Name|Accountnaam):\s*(\S+)", str(x.get("Tekst") or ""))
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): nieuwe lokale gebruiker aangemaakt{(' (' + m.group(1)[:40] + ')') if m else ''} (gebeurtenis 4720)"
            uit["feiten"].append({"tekst": tekst, "ts": _ts_iso(x.get("Tijd"))})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.0, f"4720:{_h(x.get('Tijd'))}", claims=("dreiging", "config"), ts=_ts_iso(x.get("Tijd"))))
    namen = {4624: "geslaagde logins", 4625: "mislukte logins", 4688: "nieuwe processen", 4720: "nieuwe gebruikers"}
    for eid, n in sorted(tel.items()):
        uit["feiten"].append({"tekst": f"{ctx['naam']}: {n} {namen.get(eid, str(eid))} (gebeurtenis {eid})"})
    if tel.get(4625, 0) >= 20:
        tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): {tel[4625]} mislukte logins (4625) in de gevraagde periode"
        uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 1.2, f"4625:{time.strftime('%Y%m%d')}", claims=("dreiging", "intern")))
    return uit


def p_win_defender(t, ctx):
    uit = leeg()
    d = _json(t)
    d = d if isinstance(d, dict) else (d[0] if isinstance(d, list) and d and isinstance(d[0], dict) else {})
    st = d.get("status") or {}
    if isinstance(st, dict):
        if st.get("RealTimeProtectionEnabled") is False or st.get("AntivirusEnabled") is False:
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): Microsoft Defender staat (gedeeltelijk) uit"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 1.5, "defender:uit", claims=("bescherming", "dreiging")))
        else:
            uit["feiten"].append({"tekst": f"{ctx['naam']}: Defender actief, handtekeningen van {str(st.get('Handtekeningen') or '?')[:10]}"})
    grens = time.time() - 7 * 86400
    for x in _lijst(d.get("detecties"))[:20]:
        ts = _ts_iso(x.get("Tijd"))
        tekst = (f"inspectie {ctx['naam']} ({ctx['ip']}): Defender detecteerde dreiging {x.get('ThreatID')} in {str(x.get('ProcessName') or '?')[:60]}"
                 f" ({'verwijderd' if x.get('ActionSuccess') else 'NIET verwijderd'})")
        uit["feiten"].append({"tekst": tekst, "ts": ts})
        if ts and ts >= grens:
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 3.0, f"defender:{x.get('ThreatID')}:{_h(x.get('Tijd'))}", claims=("malware", "dreiging"),
                                         hard=True, ts=ts))
    return uit


def p_win_tasks(t, ctx):
    uit = leeg()
    for x in _lijst(_json(t)):
        pad = f"{x.get('TaskPath') or ''}{x.get('TaskName') or ''}"[:160]
        if not pad:
            continue
        uit["items"].append({"soort": "taak", "sleutel": pad, "data": {"actie": str(x.get("Actie") or "")[:200], "auteur": str(x.get("Author") or "")[:60],
                                                                     "microsoft": pad.lower().startswith("\\microsoft\\")}})
        act = str(x.get("Actie") or "")
        if PS_VERDACHT.search(act) or WIN_VERDACHT.search(act):
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): geplande taak {pad[:80]} voert iets verdachts uit"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.0, f"taak:{_h(pad)}", claims=("malware", "dreiging")))
    return uit


def p_win_startup(t, ctx):
    uit = leeg()
    for x in _lijst(_json(t)):
        sleutel = f"{x.get('Name') or '?'}|{x.get('Command') or ''}"[:200]
        uit["items"].append({"soort": "startup", "sleutel": sleutel, "data": {"plaats": x.get("Location"), "gebruiker": x.get("User")}})
    return uit


def p_win_users(t, ctx):
    uit = leeg()
    for x in _lijst(_json(t)):
        if x.get("Name"):
            uit["items"].append({"soort": "gebruiker", "sleutel": str(x["Name"])[:60], "data": {"aan": x.get("Enabled")}})
    return uit


def p_win_firewall(t, ctx):
    uit = leeg()
    for x in _lijst(_json(t)):
        if x.get("Enabled") in (False, 0, "False"):
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): Windows Firewall-profiel {x.get('Name')} staat uit"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 1.2, f"fw:{x.get('Name')}", claims=("bescherming",)))
    if not uit["feiten"]:
        uit["feiten"].append({"tekst": f"{ctx['naam']}: alle firewallprofielen staan aan"})
    return uit


def p_win_dns(t, ctx):
    uit = leeg()
    gezien = set()
    for x in _lijst(_json(t)):
        d = str(x.get("Entry") or "").lower().strip(".")
        if not d or d in gezien:
            continue
        gezien.add(d)
        for y in _intel_dom(d)[:1]:
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): de DNS-cache bevat {d}, dat op {y.get('label')} staat"
            uit["feiten"].append({"tekst": tekst})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.0, f"dns:{_h(d)}", hard=y.get("cat") in ("c2", "malware")))
    uit["feiten"].append({"tekst": f"{ctx['naam']}: {len(gezien)} namen in de DNS-cache"})
    return uit


def p_win_4104(t, ctx):
    uit = leeg()
    for x in _lijst(_json(t)):
        tekst_ps = str(x.get("Tekst") or "")
        if PS_VERDACHT.search(tekst_ps) and len(uit["bewijs"]) < 3:
            m = PS_VERDACHT.search(tekst_ps)
            tekst = f"inspectie {ctx['naam']} ({ctx['ip']}): PowerShell-scriptblok met {m.group(1)[:30]} (gebeurtenis 4104)"
            uit["feiten"].append({"tekst": tekst, "ts": _ts_iso(x.get("Tijd"))})
            uit["bewijs"].append(_bewijs(ctx["ip"], ctx["naam"], tekst, 2.0, f"4104:{_h(tekst_ps[:200])}", claims=("malware", "dreiging"), ts=_ts_iso(x.get("Tijd"))))
    return uit


PARSERS = {k[2:]: v for k, v in globals().items() if k.startswith("p_") and callable(v)}


def ontleed(parser, uitvoer, ctx):
    fn = PARSERS.get(parser)
    if fn is None:
        return leeg()
    try:
        r = fn(uitvoer or "", ctx)
    except Exception as ex:
        r = {"items": [], "feiten": [{"tekst": f"{ctx.get('naam')}: uitvoer van {parser} niet te lezen ({type(ex).__name__})"}], "bewijs": []}
    for k in ("items", "feiten", "bewijs"):
        r.setdefault(k, [])
    r["items"] = r["items"][:3000]
    r["feiten"] = r["feiten"][:40]
    return r
