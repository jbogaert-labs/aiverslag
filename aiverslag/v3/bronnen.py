# v3/bronnen.py — extra bronnen voor de patroonherkenning, alleen-lezen en elk met eigen interval en status:
#  - DNS-querylog van Unbound (OPNsense-API, Status › DNS Overview)         → dns_q (3 dagen), dns_dom, dns_dag
#  - firewall-log (OPNsense-API, Firewall › Log Files › Live View)          → fw_log (per uur samengevat, 14 dagen)
#  - CrowdSec-alerts en -beslissingen (LAPI met CS_MACHINE/CS_PASSWORD/CS_KEY) → cs_alert (eigen bans apart gemarkeerd)
#  - Zenarmor-records uit zen_push van v1 (structuur-onafhankelijk ingelezen)  → zen_rec
#  Elke bron schrijft zijn status in meta 'bron:<naam>' (ok, records, laatste fout + wat eraan te doen) voor 🔭 › Patronen › Bronnen.
import os, re, json, time, hashlib, datetime
from collections import defaultdict, Counter

import requests

from v2 import kern, geo, feeds
from . import bewijs

try:
    import urllib3
    urllib3.disable_warnings()
except Exception:
    pass


# ---------------------------------------------------------------- hulp
def status(c, naam, ok, **kw):
    st = kern.mget(c, "bron:" + naam) or {}
    if "nooit" not in kw:
        st.pop("nooit", None)
    st.update(kw)
    st["ok"], st["ts"] = bool(ok), kern.nu()
    if ok:
        st["laatst_ok"] = st["ts"]
        st.pop("fout", None)
        st.pop("tip", None)
    kern.mset(c, "bron:" + naam, st)
    c.commit()
    return st


def alle_status(c):
    return {k: kern.mget(c, "bron:" + k) or {"ok": False, "nooit": True} for k in ("dns", "fwlog", "crowdsec", "zen", "maltrail", "pftabel")}


def tijd(x):
    """Unix-tijd uit een getal (s of ms) of een ISO-tekst; None als het niet lukt."""
    if x is None or x == "":
        return None
    if isinstance(x, (int, float)):
        v = float(x)
        return int(v / 1000) if v > 1e12 else int(v)
    s = str(x).strip()
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return tijd(float(s))
    try:
        s2 = s.replace("Z", "+00:00")
        if re.match(r"^\d{4}-\d\d-\d\d \d", s2):
            s2 = s2.replace(" ", "T", 1)
        d = datetime.datetime.fromisoformat(s2)
        if d.tzinfo is None:
            kern.env_laden()
            return int(time.mktime(d.timetuple()))
        return int(d.timestamp())
    except ValueError:
        return None


def _fout_tekst(ex):
    if isinstance(ex, requests.HTTPError) and ex.response is not None:
        return f"HTTP {ex.response.status_code}"
    if isinstance(ex, requests.Timeout):
        return "ConnectionError: time-out (geen antwoord binnen de tijd)"
    if isinstance(ex, requests.ConnectionError):
        m = re.search(r"host='([^']+)', port=(\d+)", str(ex))
        waar = f"{m.group(1)}:{m.group(2)} " if m else ""
        t = str(ex).lower()
        reden = "verbinding geweigerd" if "refused" in t or "errno 111" in t else "naam onbekend" if "name or service" in t or "nodename" in t \
            else "niet bereikbaar"
        return f"ConnectionError: {waar}{reden}"
    return f"{type(ex).__name__}: {str(ex)[:160]}"


def _dev(ip, topo, mac2ip):
    """Toestel (intern IPv4) voor een bron-IP, 'firewall' voor de firewall zelf, None voor de rest."""
    if not ip:
        return None
    ip = str(ip).split("%")[0]
    if ip in ("127.0.0.1", "::1", "localhost"):
        return "firewall"
    if topo is not None and ip in topo.fw:
        return "firewall"
    if ":" in ip:
        mac = topo.ndp.get(ip) if topo is not None else None
        return mac2ip.get(mac) if mac else None
    return ip if kern.privaat(ip) else None


def _mac2ip(c1):
    return {v["mac"]: ip for ip, v in kern.apparaten(c1).items() if v.get("mac") and ":" not in ip}


# ---------------------------------------------------------------- DNS-log
DNS_PADEN = [("POST", "/api/unbound/overview/search_queries"), ("GET", "/api/unbound/overview/search_queries"),
             ("POST", "/api/unbound/overview/searchQueries"), ("GET", "/api/unbound/overview/searchQueries")]


def _dns_pagina(client, methode, pad, n, pagina):
    if methode == "POST":
        j = client.post(pad, {"current": pagina, "rowCount": int(n), "sort": {"time": "desc"}, "searchPhrase": ""}, timeout=60)
    else:
        j = client.get(pad, params={"current": pagina, "rowCount": int(n), "sort[time]": "desc"}, timeout=60)
    return j.get("rows") if isinstance(j, dict) else j if isinstance(j, list) else None


def _dns_ophalen(client, n, voorkeur, tot_ts=0, paginas=1):
    """Nieuwste queries eerst; bladert verder (pagina 2, 3 …) zolang de oudste rij nog nieuwer is dan de vorige lezing,
    zodat een druk netwerk (meer dan n queries per 10 min) niets verliest."""
    volgorde = ([tuple(voorkeur)] if voorkeur else []) + [p for p in DNS_PADEN if not voorkeur or p != tuple(voorkeur)]
    fouten = []
    for methode, pad in volgorde:
        try:
            rows = _dns_pagina(client, methode, pad, n, 1)
            if not isinstance(rows, list):
                fouten.append(f"{pad}: onverwacht antwoord")
                continue
        except Exception as ex:
            fouten.append(f"{methode} {pad}: {_fout_tekst(ex)}")
            if isinstance(ex, requests.HTTPError) and ex.response is not None and ex.response.status_code in (401, 403):
                raise PermissionError(fouten[-1])
            continue
        alle, vorige = list(rows), rows
        for pagina in range(2, max(1, paginas) + 1):
            if len(vorige) < n or not tot_ts:
                break
            oudste = min((_dns_rij(r)[0] or 0 for r in vorige if isinstance(r, dict)), default=0)
            if not oudste or oudste <= tot_ts:
                break
            try:
                extra = _dns_pagina(client, methode, pad, n, pagina)
            except Exception:
                break
            if not isinstance(extra, list) or not extra or (isinstance(extra[0], dict) and extra[0] == vorige[0]):
                break                                   # API negeert 'current': niet eindeloos dezelfde pagina lezen
            alle.extend(extra)
            vorige = extra
        return alle, [methode, pad]
    raise RuntimeError("; ".join(fouten)[:300])


def _dns_rij(r):
    ts = tijd(r.get("time") if r.get("time") is not None else r.get("timestamp", r.get("ts")))
    client = str(r.get("client") or r.get("client_ip") or r.get("src") or "").strip()
    dom = str(r.get("domain") or r.get("query") or r.get("qname") or "").strip().lower().rstrip(".")
    typ = str(r.get("type") or r.get("qtype") or "").upper()[:10]
    rcode = str(r.get("rcode") or r.get("response") or r.get("result") or "").upper()[:12]
    actie = str(r.get("action") or "").lower()
    blok = actie in ("block", "blocked", "drop", "deny", "reject") or bool(r.get("blocklist") and actie != "pass")
    return ts, client, dom, typ, rcode, int(blok)


def dnslog(c, c1, topo, client):
    """Nieuwe DNS-queries sinds de vorige keer inlezen. Geeft een korte samenvatting."""
    if client is None:
        return status(c, "dns", False, fout="geen OPN_URL/OPN_KEY", tip="")
    st = kern.mget(c, "bron:dns") or {}
    n = kern.EI("V3_DNS_LIMIET", 3000)
    paginas = kern.EI("V3_DNS_PAGINAS", 6)
    try:
        rows, pad = _dns_ophalen(client, n, st.get("pad"), (kern.mget(c, "dns_cursor") or {}).get("ts") or 0, paginas)
    except PermissionError as ex:
        status(c, "dns", False, fout=str(ex), tip="Geef de API-gebruiker het recht 'Status: DNS Overview' (System › Access › Users).")
        return {"fout": str(ex)}
    except Exception as ex:
        status(c, "dns", False, fout=str(ex)[:300], tip="Staan de statistieken van Unbound aan (Services › Unbound DNS › Advanced › Enable statistics)? Die vullen Status › DNS Overview.")
        return {"fout": str(ex)}
    cur = kern.mget(c, "dns_cursor") or {}
    c_ts, c_h = cur.get("ts") or 0, set(cur.get("h") or [])
    mac2ip = _mac2ip(c1)
    nieuw, max_ts, h_max = [], c_ts, set(c_h)
    for r in rows:
        if not isinstance(r, dict):
            continue
        ts, cl, dom, typ, rcode, blok = _dns_rij(r)
        if not ts or not dom:
            continue
        h = hashlib.md5(f"{ts}|{cl}|{dom}|{typ}|{rcode}".encode()).hexdigest()[:10]
        if ts < c_ts or (ts == c_ts and h in c_h):
            continue
        nieuw.append((ts, cl, dom, typ, rcode, blok))
        if ts > max_ts:
            max_ts, h_max = ts, {h}
        elif ts == max_ts:
            h_max.add(h)
    afgekapt = bool(c_ts) and len(rows) >= n * paginas and all(_dns_rij(r)[0] and _dns_rij(r)[0] > c_ts for r in rows[-3:] if isinstance(r, dict))
    nieuw.sort()
    vandaag = kern.dag()
    per_dom = defaultdict(lambda: {"n": 0, "nx": 0, "blok": 0, "eerst": None, "laatst": 0, "devs": set()})
    per_dev = defaultdict(lambda: [0, 0, 0])
    q_rows, alle, servfail, nx = [], 0, 0, 0
    for ts, cl, dom, typ, rcode, blok in nieuw:
        dev = _dev(cl, topo, mac2ip)
        alle += 1
        servfail += rcode == "SERVFAIL"
        isnx = rcode == "NXDOMAIN"
        nx += isnx
        d = per_dom[dom]
        d["n"] += 1; d["nx"] += isnx; d["blok"] += blok
        d["eerst"] = ts if d["eerst"] is None else min(d["eerst"], ts)
        d["laatst"] = max(d["laatst"], ts)
        if dev:
            d["devs"].add(dev)
        if dev and dev != "firewall":
            q_rows.append((ts, dev, dom, typ, rcode, blok))
            pd = per_dev[dev]
            pd[0] += 1; pd[1] += isnx; pd[2] += blok
    c.executemany("INSERT INTO dns_q(ts, dev, dom, typ, rcode, blok) VALUES(?,?,?,?,?,?)", q_rows)
    nieuwe_dom = Counter()
    for dom, d in per_dom.items():
        r = c.execute("SELECT devs, laatste_dag FROM dns_dom WHERE dom=?", (dom,)).fetchone()
        if r is None:
            devs = sorted(d["devs"])[:20]
            c.execute("INSERT INTO dns_dom(dom, basis, eerst, laatst, n, nx, blok, devs, ndevs, dagen, laatste_dag) VALUES(?,?,?,?,?,?,?,?,?,1,?)",
                      (dom, bewijs.basis(dom), d["eerst"], d["laatst"], d["n"], d["nx"], d["blok"], kern.jd(devs), len(devs), kern.dag(d["laatst"])))
            for dv in d["devs"]:
                nieuwe_dom[dv] += 1
        else:
            devs = sorted(set(json.loads(r["devs"] or "[]")) | d["devs"])[:20]
            dg = kern.dag(d["laatst"])
            c.execute("UPDATE dns_dom SET laatst=MAX(laatst, ?), n=n+?, nx=nx+?, blok=blok+?, devs=?, ndevs=?, "
                      "dagen=dagen+(CASE WHEN laatste_dag=? THEN 0 ELSE 1 END), laatste_dag=? WHERE dom=?",
                      (d["laatst"], d["n"], d["nx"], d["blok"], kern.jd(devs), len(devs), dg, dg, dom))
    for dev, (nq, nnx, nb) in per_dev.items():
        c.execute("""INSERT INTO dns_dag(dag, dev, n, nx, blok, nieuw) VALUES(?,?,?,?,?,?)
                     ON CONFLICT(dag, dev) DO UPDATE SET n=n+excluded.n, nx=nx+excluded.nx, blok=blok+excluded.blok, nieuw=nieuw+excluded.nieuw""",
                  (vandaag, dev, nq, nnx, nb, nieuwe_dom.get(dev, 0)))
    if alle >= 20:
        kern.meting(c, "dns.servfail_pct", round(100.0 * servfail / alle, 2))
        kern.meting(c, "dns.nx_pct", round(100.0 * nx / alle, 2))
    kern.mset(c, "dns_cursor", {"ts": max_ts, "h": sorted(h_max)[:200]})
    c.commit()
    res = {"rijen": len(rows), "nieuw": len(nieuw), "toestellen": len(per_dev), "domeinen": len(per_dom),
           "nieuwe_domeinen": sum(nieuwe_dom.values()), "servfail": servfail, "afgekapt": afgekapt}
    status(c, "dns", True, pad=pad, laatste=res, totaal=(st.get("totaal") or 0) + len(nieuw),
           waarschuwing=("Meer queries dan opgehaald: verhoog V3_DNS_LIMIET of V3_DNS_PAGINAS, of zet V3_DNS_MIN lager" if afgekapt else ""))
    return res


# ---------------------------------------------------------------- firewall-log
FW_PADEN = ["/api/diagnostics/firewall/log", "/api/diagnostics/firewall/log/"]


def _fw_rij(r):
    ts = tijd(r.get("__timestamp__") or r.get("timestamp") or r.get("time"))
    actie = str(r.get("action") or r.get("act") or "").lower()
    if actie.startswith("pass"):
        actie = "pass"
    elif actie.startswith(("block", "drop", "reject")):
        actie = "block"
    try:
        dport = int(r.get("dstport") or r.get("dst_port") or 0)
    except (TypeError, ValueError):
        dport = 0
    return (ts, str(r.get("src") or "").split("%")[0], str(r.get("dst") or "").split("%")[0], dport,
            str(r.get("protoname") or r.get("proto") or "").lower()[:8], actie, str(r.get("dir") or r.get("direction") or "")[:4],
            str(r.get("interface") or r.get("if") or "")[:20], str(r.get("label") or r.get("rid") or "")[:80], str(r.get("__digest__") or ""))


def fwlog(c, c1, topo, client):
    if client is None:
        return status(c, "fwlog", False, fout="geen OPN_URL/OPN_KEY")
    st = kern.mget(c, "bron:fwlog") or {}
    cur = kern.mget(c, "fw_cursor") or {}
    limiet = kern.EI("V3_FWLOG_LIMIET", 1500)
    rows, fouten = None, []
    for pad in ([st["pad"]] if st.get("pad") else []) + [p for p in FW_PADEN if p != st.get("pad")]:
        try:
            params = {"limit": limiet}
            if cur.get("digest"):
                params["digest"] = cur["digest"]
            j = client.get(pad, params=params, timeout=90)
            rows = j if isinstance(j, list) else (j.get("rows") or j.get("data")) if isinstance(j, dict) else None
            if isinstance(rows, list):
                st["pad"] = pad
                break
            fouten.append(f"{pad}: onverwacht antwoord")
            rows = None
        except Exception as ex:
            fouten.append(f"{pad}: {_fout_tekst(ex)}")
            if isinstance(ex, requests.HTTPError) and ex.response is not None and ex.response.status_code in (401, 403):
                status(c, "fwlog", False, fout=fouten[-1], tip="Geef de API-gebruiker het recht 'Diagnostics: Logs: Firewall: Live View'.")
                return {"fout": fouten[-1]}
    if rows is None:
        status(c, "fwlog", False, fout="; ".join(fouten)[:300])
        return {"fout": fouten}
    c_ts = cur.get("ts") or 0
    agg = defaultdict(lambda: [0, None, 0, "", "", ""])
    max_ts, digest, n_nieuw, min_ts = c_ts, cur.get("digest"), 0, None
    for r in rows:
        if not isinstance(r, dict):
            continue
        ts, src, dst, dport, proto, actie, richting, intf, label, dg = _fw_rij(r)
        if ts:
            min_ts = ts if min_ts is None else min(min_ts, ts)
        if not ts or not src or not dst or actie not in ("pass", "block"):
            continue
        if ts < c_ts - 1:
            continue
        n_nieuw += 1
        if ts >= max_ts:
            max_ts, digest = ts, dg or digest
        # inkomende internetruis samenvatten per land (behalve dreigingslijst-IP's)
        if kern.publiek(src) and not (topo is not None and src in topo.wan) and actie == "block":
            if not feeds.zoek(src):
                src = "ext:" + (geo.land(src) or "??")
        k = (ts // 3600 * 3600, src, dst if not str(src).startswith("ext:") else "wan", dport, proto, actie)
        a = agg[k]
        a[0] += 1
        a[1] = ts if a[1] is None else min(a[1], ts)
        a[2] = max(a[2], ts)
        a[3], a[4], a[5] = richting, intf, label
    for (uur, src, dst, dport, proto, actie), (n, eerst, laatst, richting, intf, label) in agg.items():
        c.execute("""INSERT INTO fw_log(uur, src, dst, dport, proto, actie, richting, intf, label, n, eerst, laatst) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(uur, src, dst, dport, proto, actie) DO UPDATE SET n=n+excluded.n, eerst=MIN(eerst, excluded.eerst),
                     laatst=MAX(laatst, excluded.laatst)""", (uur, src, dst, dport, proto, actie, richting, intf, label, n, eerst, laatst))
    kern.mset(c, "fw_cursor", {"ts": max_ts, "digest": digest})
    c.commit()
    # ext40: afgekapt? De API gaf de volle limiet terug en de oudste regel is nieuwer dan de vorige ronde: er zit een gat tussen
    # (vroeger stil). Dan een waarschuwing en de volgende ronde sneller (v3.taak: interval V3_FWLOG_MIN_AFGEKAPT, standaard 10 min).
    afgekapt = bool(c_ts) and len(rows) >= limiet and min_ts is not None and min_ts > c_ts
    res = {"rijen": len(rows), "nieuw": n_nieuw, "groepen": len(agg), "afgekapt": afgekapt}
    status(c, "fwlog", True, pad=st.get("pad"), laatste=res, totaal=(st.get("totaal") or 0) + n_nieuw, afgekapt=afgekapt,
           afgekapt_n=(st.get("afgekapt_n") or 0) + int(afgekapt),
           waarschuwing=(f"Meer firewall-logregels dan opgehaald ({len(rows)}): verhoog V3_FWLOG_LIMIET of zet V3_FWLOG_MIN lager"
                         if afgekapt else ""))
    return res


# ---------------------------------------------------------------- CrowdSec
def _cs_sessie():
    url = (kern.E("CS_URL") or "").rstrip("/")
    s = requests.Session()
    s.verify = kern.E("INZ_CS_VERIFY", "0") == "1"
    s.headers["User-Agent"] = "aiverslag-inzicht/" + kern.APPVERSIE
    return url, s


def cs_soort(scenario, herkomst, bericht=""):
    """'eigen' (door het AI-verslag zelf), 'lijst' (community/CAPI/blocklists) of 'lokaal' (CrowdSec zag het zelf)."""
    sc, hk, b = (scenario or "").lower(), (herkomst or "").lower(), (bericht or "").lower()
    if sc.startswith("aiverslag") or "aiverslag" in sc or ("cscli" in hk and ("aiverslag" in b or "zenarmor-dreiging" in sc)):
        return "eigen"
    if sc.startswith("lists:") or "lists" in hk or "capi" in hk or "community" in hk:
        return "lijst"
    if "cscli" in hk:
        return "eigen" if "aiverslag" in (b + sc) else "handmatig"
    return "lokaal"


def _cs_alert_bewaar(c, a):
    """Eén alert (LAPI- of cscli-JSON, ook afgevlakte rijen van de OPNsense-plugin) in cs_alert. Geeft True als bewaard."""
    bron = a.get("source") if isinstance(a.get("source"), dict) else {}
    ruw = bron.get("ip") or bron.get("value") or a.get("source_ip") or a.get("ip") or a.get("value") or \
        (a.get("source") if isinstance(a.get("source"), str) else "")
    m = kern.IPRE.search(str(ruw or ""))
    ip = m.group(0) if m else ""
    if not kern.is_ip(ip):
        return False
    besl = a.get("decisions") if isinstance(a.get("decisions"), list) else []
    herkomst = ",".join(sorted({str(d.get("origin") or "") for d in besl if isinstance(d, dict)} | ({str(a["origin"])} if a.get("origin") else set())))
    sc = str(a.get("scenario") or a.get("reason") or "")
    bericht = str(a.get("message") or "")
    soort = cs_soort(sc, herkomst, bericht)
    ts = tijd(a.get("created_at") or a.get("createdAt") or a.get("start_at") or a.get("created") or a.get("stop_at")) or kern.nu()
    aid = a.get("id") or hashlib.md5(f"{ip}|{sc}|{ts}".encode()).hexdigest()[:12]
    c.execute("""INSERT INTO cs_alert(id, ts, scenario, ip, land, asn, n, beslissing, eigen, bericht) VALUES(?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(id) DO UPDATE SET n=excluded.n, beslissing=excluded.beslissing, eigen=excluded.eigen""",
              (f"a:{aid}", ts, sc, ip, bron.get("cn") or a.get("country") or geo.land(ip) or "", str(bron.get("as_name") or a.get("as_name") or ""),
               int(a.get("events_count") or a.get("events") or 0), f"alert:{soort}:{herkomst}", int(soort == "eigen"), kern.clip(bericht, 200)))
    return True


def _duur_s(d):
    """'3h59m12.5s' / '167h' / '-1s' → seconden (negatief = verlopen of verwijderd)."""
    t = str(d or "").strip()
    if not t:
        return None
    teken = -1 if t.startswith("-") else 1
    tot = 0.0
    for n, e in re.findall(r"(\d+(?:\.\d+)?)(ms|h|m|s)", t):
        tot += float(n) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[e]
    return int(teken * tot)


def _cs_besl_bewaar(c, ip, d, via, alert=None):
    """Eén actieve beslissing: in cs_besluit (met het ID, nodig om ze op te heffen) en, voor het bewijs, als rij in cs_alert."""
    sc = str(d.get("scenario") or d.get("reason") or (alert or {}).get("scenario") or "")
    hk = str(d.get("origin") or (d.get("source") if isinstance(d.get("source"), str) else "") or "")
    duur = str(d.get("duration") or d.get("expiration") or "")
    sec = _duur_s(duur)
    if sec is not None and sec < 0:
        return False                                   # verlopen of al verwijderd
    soort = cs_soort(sc, hk, str((alert or {}).get("message") or ""))
    did = str(d.get("id") or "")
    if did:
        c.execute("""INSERT INTO cs_besluit(id, ip, origin, scenario, type, duur, tot, ts, alert_id, via, gezien) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(id) DO UPDATE SET duur=excluded.duur, tot=excluded.tot, gezien=excluded.gezien""",
                  (f"{via}:{did}", ip, hk, sc, str(d.get("type") or d.get("action") or "ban"), duur, kern.nu() + sec if sec else None,
                   kern.nu(), str(d.get("alert_id") or (alert or {}).get("id") or ""), via, kern.nu()))
    # ext40: de tijd van de beslissing zelf (of van de alert erachter) en bij een volgende ronde NIET opnieuw 'nu': vroeger
    # sprong elke actieve ban elke 30 min naar het heden en leek zo een vers alarm
    a = alert or {}
    ts0 = tijd(d.get("created_at") or d.get("start_at") or a.get("created_at") or a.get("start_at")) or kern.nu()
    c.execute("""INSERT INTO cs_alert(id, ts, scenario, ip, land, asn, n, beslissing, eigen, bericht) VALUES(?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(id) DO UPDATE SET beslissing=excluded.beslissing, eigen=excluded.eigen, bericht=excluded.bericht""",
              (f"d:{ip}:{hk}:{sc}"[:200], min(ts0, kern.nu()), sc, ip, geo.land(ip) or "", "", 1, f"beslissing:{soort}:{hk}",
               int(soort == "eigen"), kern.clip(f"{d.get('type') or d.get('action')} {duur}", 80)))
    return True


def _cs_ip(x):
    src = x.get("source") if isinstance(x.get("source"), dict) else {}
    m = kern.IPRE.search(str(x.get("value") or x.get("scope_value") or x.get("ip") or src.get("ip") or src.get("value") or ""))
    return m.group(0) if m else ""


def _crowdsec_lapi(c, url, s, extra_ips, netten=()):
    """Rechtstreeks via de CrowdSec-LAPI: machine-login voor alerts (en voor actieve beslissingen op je eigen netwerken, met hun ID),
    bouncer-sleutel voor beslissingen per extern IP."""
    m, p, key = kern.E("CS_MACHINE"), kern.E("CS_PASSWORD"), kern.E("CS_KEY")
    res, fout = {"alerts": 0, "beslissingen": 0, "intern": 0}, []
    if m and p:
        try:
            r = s.post(url + "/v1/watchers/login", json={"machine_id": m, "password": p, "scenarios": []}, timeout=15)
            r.raise_for_status()
            tok = (r.json() or {}).get("token")
            if not tok:
                raise RuntimeError("geen token")
            kop = {"Authorization": f"Bearer {tok}"}
            laatst = (kern.mget(c, "cs_cursor") or {}).get("ts") or 0
            since = "3h" if kern.nu() - laatst < 2 * 3600 else "72h"
            r = s.get(url + "/v1/alerts", params={"since": since, "limit": 500, "include_capi": "false"}, headers=kop, timeout=30)
            r.raise_for_status()
            alerts = r.json() or []
            for a in alerts if isinstance(alerts, list) else []:
                if isinstance(a, dict) and _cs_alert_bewaar(c, a):
                    res["alerts"] += 1
            kern.mset(c, "cs_cursor", {"ts": kern.nu()})
            # actieve beslissingen op eigen toestellen (een ban van een intern toestel = dat toestel ligt plat)
            for net in list(netten or ())[:8]:
                # contains=false: beslissingen die BINNEN dit bereik vallen (standaard zoekt de LAPI bereiken die het bevatten)
                r = s.get(url + "/v1/alerts", params={"range": net, "contains": "false", "has_active_decision": "true",
                                                      "include_capi": "false", "limit": 200}, headers=kop, timeout=30)
                r.raise_for_status()
                for a in r.json() or []:
                    if not isinstance(a, dict):
                        continue
                    _cs_alert_bewaar(c, a)
                    for d in a.get("decisions") or []:
                        ip = _cs_ip(d) or _cs_ip(a)
                        if isinstance(d, dict) and kern.privaat(ip) and _cs_besl_bewaar(c, ip, d, "lapi", a):
                            res["intern"] += 1
            if netten:
                res["_intern_volledig"] = True
        except Exception as ex:
            fout.append("alerts: " + _fout_tekst(ex))
    else:
        fout.append("alerts: CS_MACHINE/CS_PASSWORD ontbreken")
    if key and extra_ips:
        cache = kern.mget(c, "cs_dec_ts") or {}
        for ip in list(extra_ips)[:25]:
            if kern.nu() - (cache.get(ip) or 0) < 6 * 3600:
                continue
            try:
                r = s.get(url + "/v1/decisions", params={"ip": ip}, headers={"X-Api-Key": key}, timeout=10)
                r.raise_for_status()
                lijst = r.json() or []
                for d in lijst if isinstance(lijst, list) else []:
                    if isinstance(d, dict) and _cs_besl_bewaar(c, ip, d, "lapi"):
                        res["beslissingen"] += 1
                cache[ip] = kern.nu()
            except Exception as ex:
                fout.append(f"beslissingen {ip}: " + _fout_tekst(ex))
                break
        kern.mset(c, "cs_dec_ts", {k: v for k, v in cache.items() if kern.nu() - v < 7 * 86400})
    return res, fout


# os-crowdsec (1.0.x): alerts/search en decisions/search (bootgrid-rijen), decisions/del/<id>; oudere versies: …/get met cscli-JSON
CS_OPN = {"alerts": [("POST", "/api/crowdsec/alerts/search"), ("GET", "/api/crowdsec/alerts/search"), ("GET", "/api/crowdsec/alerts/get")],
          "decisions": [("POST", "/api/crowdsec/decisions/search"), ("GET", "/api/crowdsec/decisions/search"), ("GET", "/api/crowdsec/decisions/get")]}


def _cs_opn_lijst(client, soort, voorkeur=None):
    volgorde = ([tuple(voorkeur)] if voorkeur else []) + [p for p in CS_OPN[soort] if not voorkeur or p != tuple(voorkeur)]
    fouten = []
    for methode, pad in volgorde:
        try:
            j = client.post(pad, {"current": 1, "rowCount": -1, "searchPhrase": ""}, timeout=60) if methode == "POST" else \
                client.get(pad, params={"current": 1, "rowCount": -1}, timeout=60)
        except Exception as ex:
            fouten.append(f"{pad}: {_fout_tekst(ex)}")
            if isinstance(ex, requests.HTTPError) and ex.response is not None and ex.response.status_code in (401, 403):
                raise PermissionError(fouten[-1])
            continue
        rows = j if isinstance(j, list) else next((j[k] for k in ("rows", "data", "items", soort) if isinstance(j.get(k), list)), None) \
            if isinstance(j, dict) else None
        if isinstance(rows, list):
            return rows, [methode, pad]
        fouten.append(f"{pad}: onverwacht antwoord")
    if fouten and all("HTTP 404" in f or "HTTP 405" in f for f in fouten):
        raise LookupError("de CrowdSec-plugin antwoordt niet op de API (HTTP 404)")
    raise RuntimeError("; ".join(fouten)[:300])


def _crowdsec_opn(c, client, extra_ips):
    """Via de OPNsense-API van de CrowdSec-plugin (zelfde sleutel als de rest; recht 'CrowdSec')."""
    st = kern.mget(c, "bron:crowdsec") or {}
    res, fout = {"alerts": 0, "beslissingen": 0, "intern": 0}, []
    rows, pad = _cs_opn_lijst(client, "alerts", st.get("pad_alerts"))
    for a in rows[:2000]:
        if isinstance(a, dict) and _cs_alert_bewaar(c, a):
            res["alerts"] += 1
    paden = {"pad_alerts": pad}
    gezocht = set(extra_ips or ())
    try:
        rows, pad = _cs_opn_lijst(client, "decisions", st.get("pad_decisions"))
        paden["pad_decisions"] = pad
        for r in rows[:20000]:
            if not isinstance(r, dict):
                continue
            # bootgrid-rij = één beslissing; cscli-JSON = alert met beslissingen erin
            for d in (r.get("decisions") if isinstance(r.get("decisions"), list) else [r]):
                if not isinstance(d, dict):
                    continue
                ip = _cs_ip(d) or _cs_ip(r)
                hk = str(d.get("origin") or (d.get("source") if isinstance(d.get("source"), str) else "") or "").lower()
                if ip and (kern.privaat(ip) or ip in gezocht or "cscli" in hk):
                    if _cs_besl_bewaar(c, ip, d, "opn", r if r is not d else None):
                        res["intern" if kern.privaat(ip) else "beslissingen"] += 1
        res["_intern_volledig"] = True
    except Exception as ex:
        fout.append("beslissingen: " + (f"{ex}" if isinstance(ex, PermissionError) else _fout_tekst(ex)))
    return res, fout, paden


def crowdsec(c, c1, extra_ips=(), client=None, netten=()):
    """Alerts en beslissingen van CrowdSec: via de LAPI als CS_URL ingesteld is, anders (of als dat mislukt) via de OPNsense-API.
    Actieve beslissingen op eigen toestellen komen in cs_besluit (met ID, voor 🔓 vrijgeven); wat niet meer actief is, verdwijnt."""
    url, s = _cs_sessie()
    t0 = kern.nu()
    fouten, tip = [], "Geef de API-gebruiker het recht 'CrowdSec' (System › Access › Users), of zet CS_URL, CS_MACHINE, CS_PASSWORD en CS_KEY in /etc/aiverslag.env."

    def klaar(res, via, extra=None):
        v = "lapi" if via == "LAPI" else "opn"
        if res.pop("_intern_volledig", False):
            # alleen als de lijst van interne beslissingen volledig gelezen werd: wat er niet meer in staat, is opgeheven of verlopen
            oud = [r["id"] for r in c.execute("SELECT id, ip FROM cs_besluit WHERE via=? AND (gezien IS NULL OR gezien<?)", (v, t0))
                   if kern.privaat(r["ip"] or "")]
            c.executemany("DELETE FROM cs_besluit WHERE id=?", [(i,) for i in oud])
        c.execute("DELETE FROM cs_besluit WHERE tot IS NOT NULL AND tot<?", (kern.nu(),))
        c.commit()
        status(c, "crowdsec", True, laatste=res, via=via, **(extra or {}))
        return res

    if url:
        res, fout = _crowdsec_lapi(c, url, s, extra_ips, netten)
        c.commit()
        if res["alerts"] or res["beslissingen"] or res["intern"] or not fout:
            return klaar(res, "LAPI", {"waarschuwing": "; ".join(fout)[:200]})
        fouten += ["LAPI " + x for x in fout]
        tip = "Controleer CS_URL, CS_MACHINE en CS_PASSWORD (machine) en CS_KEY (bouncer) in /etc/aiverslag.env."
    if client is not None:
        try:
            res, fout, paden = _crowdsec_opn(c, client, extra_ips)
            c.commit()
            return klaar(res, "OPNsense-API", dict(paden, waarschuwing="; ".join(fouten + fout)[:200]))
        except PermissionError as ex:
            fouten.append(f"OPNsense-API: {ex}")
        except LookupError as ex:
            fouten.append(f"OPNsense-API: {ex}")
            tip = ("Is de CrowdSec-plugin (os-crowdsec) geïnstalleerd? Anders: zet CS_URL, CS_MACHINE, CS_PASSWORD en CS_KEY in "
                   "/etc/aiverslag.env om rechtstreeks met de CrowdSec-LAPI te praten.")
        except Exception as ex:
            fouten.append(f"OPNsense-API: {_fout_tekst(ex)}"[:200])
    elif not url:
        fouten.append("geen CS_URL en geen OPNsense-API")
    status(c, "crowdsec", False, fout="; ".join(fouten)[:300], tip=tip)
    return {"fout": fouten}


# ---------------------------------------------------------------- Maltrail (server op de firewall, poort 8338)
#  Inloggen met de beheerder-hash: MALTRAIL_PASSWORD (of MALTRAIL_HASH = sha256 van het wachtwoord), anders de hash uit de
#  OPNsense-configuratie (/api/maltrail/general/get, recht 'Services: Maltrail'). Gebeurtenissen per dag via /events?date=…
#  met een Range-kop (alleen wat nieuw is). Bewaard: alles met een eigen toestel als bron of doel, per uur samengevat.
#  f2b = de regel valt onder FAIL2BAN_REGEX van de plugin → de bron staat tot middernacht op de alias BlocklistMaltrail.
MT_F2B = r'attacker|reputation|potential[^"]*(web scan|directory traversal|injection|remote code)|spammer|mass scanner'
MT_VELDEN = ("time", "sensor", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "type", "trail", "info", "reference")


def mt_velden(regel):
    """De elf velden van een Maltrail-logregel (tekst met aanhalingstekens of JSON), of None."""
    regel = regel.rstrip("\r\n")
    if not regel:
        return None
    if regel[:1] == "{":
        try:
            o = json.loads(regel)
        except Exception:
            return None
        if not isinstance(o, dict):
            return None
        out = [o.get(k) if o.get(k) is not None else (o.get("timestamp") if k == "time" else None) for k in MT_VELDEN]
        return None if any(v is None for v in out) else [str(v) for v in out]
    velden, deel, quoted, i = [], [], False, 0
    while i < len(regel):
        ch = regel[i]
        if quoted:
            if ch == '"':
                if regel[i + 1:i + 2] == '"':
                    deel.append('"')
                    i += 2
                    continue
                quoted = False
            else:
                deel.append(ch)
        elif ch == '"':
            quoted = True
        elif ch == " ":
            velden.append("".join(deel))
            deel = []
        else:
            deel.append(ch)
        i += 1
    velden.append("".join(deel))
    return velden[:11] if len(velden) >= 11 else None


def _mt_config(client):
    """(url, gebruiker, opgeslagen hash, info) — uit de omgeving of uit de OPNsense-configuratie van de plugin."""
    info = {}
    url = (kern.E("MALTRAIL_URL") or "").rstrip("/")
    gebruiker = kern.E("MALTRAIL_USER", "admin")
    hsh = (kern.E("MALTRAIL_HASH") or "").strip().lower()
    pw = kern.E("MALTRAIL_PASSWORD")
    if pw and not hsh:
        hsh = hashlib.sha256(pw.encode()).hexdigest()
    if client is not None:
        try:
            srv = (client.get("/api/maltrail/server/get", timeout=20) or {}).get("server") or {}
            info["server_aan"] = str(srv.get("enabled")) == "1"
            info["alias"] = str(srv.get("addblocklistalias")) == "1"
            info["luister"] = srv.get("listenaddress")
            poort = srv.get("listenport") or "8338"
            if not url:
                host = re.sub(r"^https?://", "", kern.E("OPN_URL") or "").split("/")[0].split(":")[0]
                if host:
                    url = f"http://{host}:{poort}"
            if not hsh:
                gen = (client.get("/api/maltrail/general/get", timeout=20) or {}).get("general") or {}
                hsh = str(gen.get("adminpassword") or "").strip().lower()
                info["hash_uit"] = "OPNsense-configuratie"
        except Exception as ex:
            info["api_fout"] = _fout_tekst(ex)
            if isinstance(ex, requests.HTTPError) and ex.response is not None and ex.response.status_code == 404:
                info["niet_geinstalleerd"] = True
    return url, gebruiker, hsh, info


def _mt_login(s, url, gebruiker, hsh):
    nonce = hashlib.sha256(os.urandom(16)).hexdigest()[:32]
    r = s.post(url + "/login", data={"username": gebruiker, "nonce": nonce, "hash": hashlib.sha256((hsh + nonce).encode()).hexdigest()}, timeout=(5, 15))
    if r.status_code != 200:
        raise PermissionError(f"Maltrail-login geweigerd (HTTP {r.status_code})")
    return True


def maltrail(c, c1, client, topo=None):
    if not kern.aan("V3_MALTRAIL", True):
        return status(c, "maltrail", False, nooit=True, fout="uitgezet (V3_MALTRAIL=0)")
    url, gebruiker, hsh, info = _mt_config(client)
    if info.get("niet_geinstalleerd") and not kern.E("MALTRAIL_URL"):
        st = kern.mget(c, "bron:maltrail") or {}
        st.update(ok=False, nooit=True, ts=kern.nu(), fout="Maltrail-plugin niet gevonden op de firewall", tip="")
        kern.mset(c, "bron:maltrail", st)
        c.commit()
        return {"fout": "niet geïnstalleerd"}
    if not url or not hsh:
        return status(c, "maltrail", False, fout=info.get("api_fout") or "geen Maltrail-server of wachtwoord-hash gevonden",
                      tip="Geef de API-gebruiker het recht 'Services: Maltrail', of zet MALTRAIL_URL en MALTRAIL_PASSWORD in /etc/aiverslag.env.")
    if info.get("server_aan") is False:
        return status(c, "maltrail", False, fout="de Maltrail-server staat uit",
                      tip="Services › Maltrail › Server: Enabled aan (de sensor alleen schrijft geen gebeurtenissen die we kunnen lezen).")
    f2b = re.compile(kern.E("V3_MALTRAIL_F2B", MT_F2B), re.I)
    cur = kern.mget(c, "mt_cursor") or {}
    vandaag = kern.dag()
    dagen = [kern.dag_plus(vandaag, -1), vandaag] if cur.get(kern.dag_plus(vandaag, -1), {}).get("klaar") is not True else [vandaag]
    res = {"regels": 0, "nieuw": 0, "intern": 0, "f2b": 0, "bytes": 0}
    BLOK = 8_000_000
    try:
        agg = {}
        for dg in dagen:
            # per dag een eigen sessie: de server onthoudt per sessie één open logbestand (bij een vervolgstuk zou hij de vorige dag lezen)
            s = requests.Session()
            s.verify = kern.E("INZ_MT_VERIFY", "0") == "1"
            s.headers["User-Agent"] = "aiverslag-inzicht/" + kern.APPVERSIE
            _mt_login(s, url, gebruiker, hsh)
            pos = int((cur.get(dg) or {}).get("pos") or 0)
            r = s.get(url + "/events", params={"date": dg}, headers={"Range": f"bytes={pos}-{pos + BLOK - 1}"}, timeout=(5, 60))
            if r.status_code == 416 or r.status_code == 404:
                cur[dg] = {"pos": pos, "klaar": dg != vandaag}
                continue
            r.raise_for_status()
            data = r.content
            if r.status_code == 200 and pos:
                data = data[pos:]                       # oude server negeert Range: zelf overslaan
            totaal = None
            m_ = re.search(r"/(\d+)\s*$", r.headers.get("Content-Range") or "")
            if m_:
                totaal = int(m_.group(1))
            elif r.status_code == 200:
                totaal = pos + len(data)
            laatste_nl = data.rfind(b"\n")
            bruikbaar = data[:laatste_nl + 1] if laatste_nl >= 0 else b""
            nieuw_pos = pos + len(bruikbaar)
            # een vorige dag is pas klaar als we echt aan het einde van het bestand zitten (niet als een stuk toevallig op een regel eindigt)
            klaar = dg != vandaag and (nieuw_pos >= totaal if totaal is not None else len(data) < BLOK and len(bruikbaar) == len(data))
            cur[dg] = {"pos": nieuw_pos, "klaar": klaar}
            res["bytes"] += len(bruikbaar)
            for regel in bruikbaar.decode("utf8", "replace").splitlines():
                v = mt_velden(regel)
                res["regels"] += 1
                if not v:
                    continue
                tijdstip, _, src, sport, dst, dport, proto, ttype, trail, inf, ref = v
                if not (kern.privaat(src) or kern.privaat(dst)):
                    continue
                ts = tijd(tijdstip[:19]) or kern.nu()
                k = (ts // 3600 * 3600, src, dst, trail[:200])
                a = agg.get(k)
                vlag = int(bool(f2b.search(regel)) and kern.privaat(src))
                if a is None:
                    try:
                        dp = int(dport)
                    except ValueError:
                        dp = 0
                    agg[k] = [dp, proto[:8], ttype[:8], inf[:120], ref[:120], 1, ts, ts, vlag]
                else:
                    a[5] += 1
                    a[6], a[7] = min(a[6], ts), max(a[7], ts)
                    a[8] = max(a[8], vlag)
                res["intern"] += 1
                res["f2b"] += vlag
        for (uur, src, dst, trail), (dp, proto, ttype, inf, ref, n, e, l, vlag) in agg.items():
            c.execute("""INSERT INTO mt_event(uur, src, dst, dport, proto, ttype, trail, info, ref, n, eerst, laatst, f2b) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(uur, src, dst, trail) DO UPDATE SET n=n+excluded.n, laatst=MAX(laatst, excluded.laatst),
                         eerst=MIN(eerst, excluded.eerst), f2b=MAX(f2b, excluded.f2b)""",
                      (uur, src, dst, dp, proto, ttype, trail, inf, ref, n, e, l, vlag))
            res["nieuw"] += 1
        kern.mset(c, "mt_cursor", {k: v for k, v in cur.items() if k >= kern.dag_plus(vandaag, -3)})
        c.commit()
    except PermissionError as ex:
        return status(c, "maltrail", False, fout=str(ex),
                      tip="Klopt het wachtwoord? Zet MALTRAIL_PASSWORD in /etc/aiverslag.env, of geef de API-gebruiker het recht 'Services: Maltrail'.")
    except Exception as ex:
        lokaal = str(info.get("luister") or "") in ("127.0.0.1", "::1")
        return status(c, "maltrail", False, fout=_fout_tekst(ex),
                      tip=("De Maltrail-server luistert alleen op 127.0.0.1: zet Services › Maltrail › Server › Listen address op het LAN-adres."
                           if lokaal else f"Is {url} bereikbaar vanaf deze server (firewallregel naar poort 8338)?"))
    return status(c, "maltrail", True, laatste=res, url=url, alias=info.get("alias"), hash_uit=info.get("hash_uit") or "omgeving")


# ---------------------------------------------------------------- Zenarmor (zen_push van v1)
SRC_K = ("src", "src_ip", "srcip", "ip_src", "client", "client_ip", "local", "lan_ip", "device_ip", "device", "ip")
DST_K = ("dst", "dst_ip", "dstip", "ip_dst", "remote", "remote_ip", "server", "server_ip", "dest", "destination", "dst_addr", "peer")
PORT_K = ("po", "port", "dport", "dst_port", "dstport", "remote_port", "server_port")
APP_K = ("app", "app_name", "appname", "application", "app_proto")
HOST_K = ("host", "hostname", "sni", "domain", "server_name", "dst_hostname", "query", "fqdn", "url")
CAT_K = ("cat", "category", "web_category", "app_category", "categorie", "threat", "reason", "type")
BLOK_K = ("blocked", "is_blocked", "action", "verdict", "blok")
BYTES_K = ("bytes", "nbytes", "dst_nbytes", "src_nbytes", "up", "upload", "out", "uit", "mb")
N_K = ("n", "count", "cnt", "hits", "conns", "connections", "aantal")
DREIG_RE = re.compile(r"malware|botnet|\bc2\b|command|phish|spyware|ransom|hacking|crypto ?min|cryptojack|exploit|threat|dreiging|"
                      r"newly registered|parked|\bdga\b|spam|compromis|trojan|virus", re.I)


def _eerste(d, sleutels):
    for k in sleutels:
        if k in d and d[k] not in (None, "", [], {}):
            return d[k]
    return None


def _zen_rec(d, soort):
    src = _eerste(d, SRC_K)
    dst = _eerste(d, DST_K)
    host = _eerste(d, HOST_K)
    src = str(src).split("%")[0] if src is not None else ""
    dst = str(dst).split("%")[0] if dst is not None else ""
    if not kern.is_ip(src):
        return None
    if not (kern.is_ip(dst) or host):
        return None
    if not kern.privaat(src):
        if kern.is_ip(dst) and kern.privaat(dst):
            src, dst = dst, src            # inkomend: toestel = bestemming
        else:
            return None
    if isinstance(host, str) and "://" in host:
        host = re.sub(r"^\w+://", "", host).split("/")[0].split(":")[0]
    poort = _eerste(d, PORT_K)
    try:
        poort = int(poort) if poort is not None else 0
    except (TypeError, ValueError):
        poort = 0
    cat = _eerste(d, CAT_K)
    app = _eerste(d, APP_K)
    blok = _eerste(d, BLOK_K)
    blok = (str(blok).lower() in ("1", "true", "block", "blocked", "drop", "deny", "reject")) if blok is not None else soort in ("blocked", "geblokkeerd")
    nb = _eerste(d, tuple(k for k in BYTES_K if k != "mb"))
    try:
        nb = float(nb) if nb is not None else float(d.get("mb")) * 1e6 if d.get("mb") not in (None, "") else 0.0
    except (TypeError, ValueError):
        nb = 0.0
    n = _eerste(d, N_K)
    try:
        n = int(n) if n is not None else 1
    except (TypeError, ValueError):
        n = 1
    tekst = " ".join(str(x) for x in (cat, soort, d.get("tags"), d.get("label"), d.get("desc")) if x)
    return {"soort": soort, "dev": src, "dst": dst if kern.is_ip(dst) else "",
            "poort": poort, "app": str(app)[:40] if app else "", "host": str(host).lower()[:120] if host else "",
            "cat": str(cat)[:60] if cat else "", "blok": int(blok), "dreiging": int(bool(DREIG_RE.search(tekst)) or soort in ("phish", "phishing", "malware", "threat", "alerts", "alert")),
            "n": max(1, n), "bytes": int(nb)}


def _loop(x, soort, out, diepte=0):
    if diepte > 6 or len(out) > 5000:
        return
    if isinstance(x, dict):
        rec = _zen_rec(x, soort)
        if rec:
            out.append(rec)
        for k, v in x.items():
            if isinstance(v, (dict, list)):
                _loop(v, str(k).lower()[:20] if not isinstance(v, dict) or not _zen_rec(v, soort) else soort, out, diepte + 1)
    elif isinstance(x, list):
        for v in x[:2000]:
            _loop(v, soort, out, diepte + 1)


def zen(c, c1):
    if c1 is None:
        return status(c, "zen", False, fout="verslag2.db niet gevonden")
    laatst = kern.mget(c, "zen_laatst_id") or 0
    try:
        rows = c1.execute("SELECT id, ts, data FROM zen_push WHERE id>? ORDER BY id LIMIT 400", (laatst,)).fetchall()
    except Exception as ex:
        return status(c, "zen", False, fout=f"zen_push niet leesbaar: {ex}")
    sleutels = Counter()
    agg = {}
    for r in rows:
        try:
            data = json.loads(r["data"] or "{}")
        except Exception:
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                sleutels[k] += 1
                if isinstance(v, dict):
                    for k2 in v:
                        sleutels[f"{k}.{k2}"] += 1
        recs = []
        _loop(data, "zen", recs)
        ts = int(r["ts"] or kern.nu())
        dg = kern.dag(ts)
        for x in recs:
            k = (dg, x["soort"], x["dev"], x["dst"], x["poort"], x["host"])
            a = agg.get(k)
            if a is None:
                agg[k] = dict(x, eerst=ts, laatst=ts)
            else:
                a["n"] += x["n"]; a["bytes"] += x["bytes"]; a["laatst"] = max(a["laatst"], ts)
                a["blok"] = max(a["blok"], x["blok"]); a["dreiging"] = max(a["dreiging"], x["dreiging"])
                a["app"] = a["app"] or x["app"]; a["cat"] = a["cat"] or x["cat"]
        laatst = max(laatst, r["id"])
    for (dg, soort, dev, dst, poort, host), x in agg.items():
        c.execute("""INSERT INTO zen_rec(dag, soort, dev, dst, poort, app, host, cat, blok, dreiging, n, bytes, eerst, laatst) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(dag, soort, dev, dst, poort, host) DO UPDATE SET n=n+excluded.n, bytes=bytes+excluded.bytes,
                     laatst=MAX(laatst, excluded.laatst), blok=MAX(blok, excluded.blok), dreiging=MAX(dreiging, excluded.dreiging),
                     app=COALESCE(NULLIF(app,''), excluded.app), cat=COALESCE(NULLIF(cat,''), excluded.cat)""",
                  (dg, soort, dev, dst, poort, x["app"], host, x["cat"], x["blok"], x["dreiging"], x["n"], x["bytes"], x["eerst"], x["laatst"]))
    kern.mset(c, "zen_laatst_id", laatst)
    c.commit()
    res = {"pushes": len(rows), "records": len(agg)}
    st = kern.mget(c, "bron:zen") or {}
    if rows and not agg:
        status(c, "zen", False, laatste=res, sleutels=[k for k, _ in sleutels.most_common(15)],
               fout="Zenarmor-gegevens gevonden, maar geen verbindingen met bron/bestemming herkend (structuur onbekend)")
    else:
        status(c, "zen", bool(rows) or bool(st.get("ok")), laatste=res,
               sleutels=[k for k, _ in sleutels.most_common(15)] or st.get("sleutels", []),
               fout=None if rows or st.get("ok") else "nog geen Zenarmor-pushes (zen_push leeg)")
    return res
