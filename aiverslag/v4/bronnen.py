# v4/bronnen.py — extra bronnen voor v4, alleen-lezen: ARP-tabel en systeemlog van OPNsense (spoofing), firmware en
#  'pkg audit' (kwetsbare pakketten op de firewall), en publieke DNS van je eigen domein(en): SPF/DMARC (e-mailspoofing)
#  en geregistreerde lookalike-domeinen (typosquatting). Alles faalt zacht: een bron die niet werkt krijgt een status.
import re, json, time, hashlib

import requests

from v2 import kern
from . import intel

MAC_RE = r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
LOG_RE = [
    ("verhuisd", re.compile(rf"arp: (\S+) moved from ({MAC_RE}) to ({MAC_RE}) on (\S+)", re.I)),
    ("mijn_ip", re.compile(rf"arp: ({MAC_RE}) is using my IP address (\S+) on (\S+)", re.I)),
    ("vaste", re.compile(rf"arp: .*?modify permanent entry for (\S+) by ({MAC_RE}) on (\S+)", re.I)),
    ("verkeerd_if", re.compile(rf"arp: (\S+) is on (\S+) but got reply from ({MAC_RE}) on (\S+)", re.I)),
]
DOH = "https://cloudflare-dns.com/dns-query"


def _rijen(j):
    if isinstance(j, list):
        return [x for x in j if isinstance(x, dict)]
    if isinstance(j, dict):
        for k in ("rows", "arp", "data"):
            if isinstance(j.get(k), list):
                return [x for x in j[k] if isinstance(x, dict)]
    return []


def status(c, naam, ok, fout=None, **extra):
    st = intel.mget(c, "bron:" + naam) or {}
    st.update({"ts": kern.nu(), "ok": bool(ok), "fout": (str(fout)[:240] if fout else None)}, **extra)
    if ok:
        st["laatst_ok"] = kern.nu()
    intel.mset(c, "bron:" + naam, st)
    c.commit()
    return st


def eigen_domeinen():
    return [d.strip().lower() for d in (kern.E("V4_DOMEINEN") or kern.E("DOMEINEN") or "").split(",") if intel.norm_dom(d)]


# ---------------------------------------------------------------- ARP
def arp(client, ts=None):
    """Leest de ARP-tabel, bewaart (ip, mac) met eerst/laatst en noteert wissels van MAC per IP."""
    ts = ts or kern.nu()
    c = intel.db()
    try:
        try:
            try:
                rijen = _rijen(client.get("/api/diagnostics/interface/getArp"))
            except requests.HTTPError:
                rijen = _rijen(client.get("/api/diagnostics/interface/get_arp"))
        except Exception as ex:
            return status(c, "arp", False, f"{type(ex).__name__}: {ex} (recht 'Diagnostics: ARP Table')")
        wissels = 0
        nu_ip = {}
        for r in rijen:
            ip_, mac = str(r.get("ip") or "").strip(), str(r.get("mac") or "").strip().lower()
            if not kern.is_ip(ip_) or not re.fullmatch(MAC_RE, mac) or str(r.get("permanent") or "").lower() in ("1", "true", "yes"):
                continue
            if r.get("expired") in (True, 1, "1", "true"):
                continue
            nu_ip[ip_] = (mac, str(r.get("intf") or r.get("intf_description") or ""))
        huidig = intel.mget(c, "arp_nu") or {}          # ip -> [mac, ts] van de vorige lezing
        for ip_, (mac, intf) in nu_ip.items():
            vorige = huidig.get(ip_)
            c.execute("""INSERT INTO arp(ip, mac, intf, eerst, laatst, n) VALUES(?,?,?,?,?,1) ON CONFLICT(ip, mac) DO UPDATE SET
                         laatst=excluded.laatst, intf=excluded.intf, n=n+1""", (ip_, mac, intf, ts, ts))
            if vorige and vorige[0] != mac and ts - (vorige[1] or 0) <= kern.EI("V4_ARP_VENSTER_S", 7200):
                wissels += 1
                gid = f"arpw:{ip_}:{vorige[0]}>{mac}:{ts // 60}"
                c.execute("INSERT OR IGNORE INTO gebeur(id, ts, soort, tekst, data) VALUES(?,?,?,?,?)",
                          (gid, ts, "arp_wissel", f"{ip_} wisselde van MAC {vorige[0]} naar {mac} ({intf})",
                           kern.jd({"ip": ip_, "oud": vorige[0], "nieuw": mac, "intf": intf})))
            huidig[ip_] = [mac, ts]
        for ip_ in [i for i, (_, t_) in huidig.items() if ts - (t_ or 0) > 7 * 86400]:
            del huidig[ip_]
        intel.mset(c, "arp_nu", huidig)
        # één MAC met veel IP's tegelijk (ARP-vergiftiging claimt adressen van anderen)
        per_mac = {}
        for ip_, (mac, intf) in nu_ip.items():
            if kern.ip_obj(ip_) and kern.ip_obj(ip_).version == 4:
                per_mac.setdefault(mac, []).append(ip_)
        veel = {m: sorted(i) for m, i in per_mac.items() if len(i) >= kern.EI("V4_ARP_MAX_IPS", 4)}
        intel.mset(c, "arp_veel", {"ts": ts, "macs": veel})
        c.execute("DELETE FROM arp WHERE laatst < ?", (ts - 120 * 86400,))
        return status(c, "arp", True, rijen=len(rijen), wissels=wissels, veel=len(veel))
    finally:
        c.close()


def syslog(client, ts=None):
    """Kernelmeldingen over ARP uit het systeemlog van OPNsense ('moved from', 'is using my IP address' …)."""
    ts = ts or kern.nu()
    c = intel.db()
    try:
        try:
            j = client.post("/api/diagnostics/log/core/system", {"current": 1, "rowCount": kern.EI("V4_SYSLOG_RIJEN", 400), "searchPhrase": "arp"})
        except Exception as ex:
            return status(c, "syslog", False, f"{type(ex).__name__}: {ex} (recht 'Diagnostics: Log Files')")
        n = 0
        for r in _rijen(j):
            regel = str(r.get("line") or r.get("message") or r.get("msg") or "")
            if "arp" not in regel.lower():
                continue
            t = r.get("__timestamp__") or r.get("timestamp") or r.get("time") or ""
            try:
                t_ = int(float(t))
            except (TypeError, ValueError):
                try:
                    t_ = int(time.mktime(time.strptime(str(t)[:19], "%Y-%m-%dT%H:%M:%S")))
                except Exception:
                    t_ = ts
            for soort, rx in LOG_RE:
                m = rx.search(regel)
                if not m:
                    continue
                g = m.groups()
                data = {"soort": soort, "regel": kern.clip(regel, 300)}
                if soort == "verhuisd":
                    data.update(ip=g[0], oud=g[1].lower(), nieuw=g[2].lower(), intf=g[3])
                elif soort == "mijn_ip":
                    data.update(mac=g[0].lower(), ip=g[1], intf=g[2])
                elif soort == "vaste":
                    data.update(ip=g[0], mac=g[1].lower(), intf=g[2])
                else:
                    data.update(ip=g[0], intf=g[1], mac=g[2].lower(), intf2=g[3])
                gid = "arpl:" + hashlib.sha1(f"{t_}|{regel}".encode()).hexdigest()[:16]
                n += c.execute("INSERT OR IGNORE INTO gebeur(id, ts, soort, tekst, data) VALUES(?,?,?,?,?)",
                               (gid, t_, "arp_log", kern.clip(regel, 240), kern.jd(data))).rowcount
                break
        c.execute("DELETE FROM gebeur WHERE ts < ?", (ts - 90 * 86400,))
        return status(c, "syslog", True, nieuw=n)
    finally:
        c.close()


# ---------------------------------------------------------------- firmware en pkg audit
AUDIT_PKG = re.compile(r"^(\S+?)-(\d[\w.,_+~-]*) is vulnerable:", re.M)


def parse_audit(tekst):
    """Uitvoer van 'pkg audit' -> [{pkg, versie, titel, cves}]."""
    uit = []
    blokken = re.split(r"\n(?=\S+-\d[\w.,_+~-]* is vulnerable:)", "\n" + (tekst or ""))
    for b in blokken:
        m = AUDIT_PKG.search(b)
        if not m:
            continue
        regels = [r.strip() for r in b[m.end():].splitlines() if r.strip()]
        titel = next((r for r in regels if not r.startswith(("CVE:", "WWW:")) and "problem(s)" not in r), "")
        cves = sorted({x.upper() for x in intel.CVE_RE.findall(b)})
        uit.append({"pkg": m.group(1), "versie": m.group(2), "titel": kern.clip(titel, 160), "cves": cves})
    return uit


def firmware(client, ts=None):
    """Versie en beschikbare updates (GET /api/core/firmware/status, dezelfde oproep als de categorie 'updates' van v1)."""
    ts = ts or kern.nu()
    c = intel.db()
    try:
        try:
            j = client.get("/api/core/firmware/status")
        except Exception as ex:
            return status(c, "firmware", False, f"{type(ex).__name__}: {ex} (recht 'System: Firmware')")
        prod = j.get("product") if isinstance(j.get("product"), dict) else {}
        n_upd = len(j.get("upgrade_packages") or []) + len(j.get("new_packages") or []) + len(j.get("reinstall_packages") or [])
        fw = {"ts": ts, "versie": prod.get("product_version") or j.get("product_version"), "laatste": prod.get("product_latest"),
              "status": j.get("status"), "melding": kern.clip(j.get("status_msg"), 300), "updates": n_upd,
              "herstart": str(j.get("needs_reboot")) == "1", "laatste_check": prod.get("product_check", {}).get("updates") if isinstance(prod.get("product_check"), dict) else None}
        intel.mset(c, "firmware", fw)
        return status(c, "firmware", True, versie=fw["versie"], updates=n_upd)
    finally:
        c.close()


ANDERE_ACTIE = re.compile(r"GOT REQUEST TO (?!AUDIT SECURITY)[A-Z ]+\*\*\*", re.I)


def audit(client, ts=None):
    """'pkg audit' op de firewall, zoals de knop System › Firmware › Audit › Security: controleert, wijzigt niets.
    Alleen als er geen andere firmware-actie loopt; de uitvoer moet herkenbaar die van de audit zijn."""
    ts = ts or kern.nu()
    c = intel.db()
    try:
        return _audit(c, client, ts)
    finally:
        c.close()


def _audit(c, client, ts):
    try:
        voor = client.get("/api/core/firmware/upgradestatus")
        if str((voor or {}).get("status") or "") == "running":
            raise RuntimeError("er loopt al een firmware-actie op de firewall; volgende nacht opnieuw")
        client.post("/api/core/firmware/audit", {})
        tekst, klaar = "", False
        for _ in range(kern.EI("V4_AUDIT_WACHT_S", 90) // 3):
            time.sleep(3)
            s = client.get("/api/core/firmware/upgradestatus")
            tekst = str(s.get("log") or "")
            if str(s.get("status") or "") in ("done", "error", "reboot"):
                klaar = True
                break
        if not klaar:
            raise TimeoutError("pkg audit duurde te lang")
        if ANDERE_ACTIE.search(tekst) or not re.search(r"AUDIT SECURITY|is vulnerable|problem\(s\)|vulnxml|vuln\.xml", tekst, re.I):
            raise ValueError("de firmware-log is niet die van de audit (andere actie tegelijk?); niets bewaard")
        pk = parse_audit(tekst)
        res = {"ts": ts, "ok": True, "pakketten": pk, "geen": "0 problem(s)" in tekst or (not pk and "is vulnerable" not in tekst)}
        intel.mset(c, "audit", res)
        c.commit()
        status(c, "audit", True, kwetsbaar=len(pk))
        return {"ok": True, "kwetsbaar": len(pk)}
    except Exception as ex:
        res = intel.mget(c, "audit") or {}
        res.update(fout=f"{type(ex).__name__}: {ex}"[:200], fout_ts=ts)
        intel.mset(c, "audit", res)
        c.commit()
        status(c, "audit", False, res["fout"])
        return {"ok": False, "fout": res["fout"]}


# ---------------------------------------------------------------- publieke DNS (eigen domein)
class DNSStatus(ValueError):
    """Een DNS-antwoord met een foutstatus (2 = SERVFAIL, 5 = REFUSED …): de resolver antwoordde, er is geen netwerkfout."""
    def __init__(self, status):
        super().__init__(f"DNS-status {status}")
        self.status = status


def doh(naam, soort, s=None):
    """[(type, data)] via DNS-over-HTTPS (Cloudflare, JSON). Leeg bij NXDOMAIN; werpt bij een netwerkfout."""
    s = s or requests
    r = s.get(kern.E("V4_DOH_URL") or DOH, params={"name": naam, "type": soort}, headers={"accept": "application/dns-json"}, timeout=8)
    r.raise_for_status()
    j = r.json()
    if j.get("Status") not in (0, 3):
        raise DNSStatus(j.get("Status"))
    return [str(a.get("data") or "").strip('"').replace('" "', "") for a in (j.get("Answer") or []) if a.get("type") in (1, 15, 16, 28)]


def mail(ts=None):
    """SPF en DMARC van je eigen domeinen (vatbaarheid voor e-mailspoofing)."""
    ts = ts or kern.nu()
    s = requests.Session()
    uit = {}
    try:
        for d in eigen_domeinen():
            try:
                txt = doh(d, "TXT", s)
                spf = next((t for t in txt if t.lower().startswith("v=spf1")), None)
                dm = next((t for t in doh("_dmarc." + d, "TXT", s) if t.lower().startswith("v=dmarc1")), None)
                mx = doh(d, "MX", s)
            except Exception as ex:
                uit[d] = {"fout": f"{type(ex).__name__}: {ex}"[:160]}
                continue
            p = None
            if dm:
                m = re.search(r"\bp=(\w+)", dm, re.I)
                p = m.group(1).lower() if m else None
            alles = None
            if spf:
                m = re.search(r"([~?+-])all\b", spf)
                alles = m.group(1) if m else "geen"
            uit[d] = {"spf": spf, "spf_all": alles, "dmarc": dm, "dmarc_p": p, "mx": mx, "ts": ts}
    finally:
        s.close()
    c = intel.db()
    try:
        intel.mset(c, "mail", uit)
        return status(c, "mail", not any("fout" in v for v in uit.values()), domeinen=len(uit))
    finally:
        c.close()


# ---------------------------------------------------------------- lookalike-domeinen
QWERTY = {"a": "qwsz", "b": "vghn", "c": "xdfv", "d": "serfcx", "e": "wsdr", "f": "drtgvc", "g": "ftyhbv", "h": "gyujnb", "i": "ujko",
          "j": "huikmn", "k": "jiolm", "l": "kop", "m": "njk", "n": "bhjm", "o": "iklp", "p": "ol", "q": "wa", "r": "edft", "s": "awedxz",
          "t": "rfgy", "u": "yhji", "v": "cfgb", "w": "qase", "x": "zsdc", "y": "tghu", "z": "asx"}
GLYF = {"o": ["0"], "l": ["1", "i"], "i": ["1", "l"], "e": ["3"], "a": ["4"], "s": ["5"], "m": ["rn", "nn"], "w": ["vv"], "g": ["q"], "b": ["d"],
        "rn": ["m"]}
TLDS = ["be", "com", "net", "org", "eu", "nl", "info", "co", "io", "online", "site", "shop", "xyz", "app", "store"]
WOORDEN = ["login", "secure", "mail", "webmail", "account", "support", "verify", "portal"]


def varianten(dom, max_n=None):
    """Typosquat-varianten van dom (zoals dnstwist): weglating, dubbel, verwisseling, toetsenbord, homoglief, TLD, woorden."""
    max_n = max_n or kern.EI("V4_LOOKALIKE_MAX", 220)
    if "." not in dom:
        return []
    naam, tld = dom.rsplit(".", 1)
    if "." in naam:                          # subdomein of tweedelige TLD: alleen het laatste label variëren
        voor, naam = naam.rsplit(".", 1)
        voor += "."
    else:
        voor = ""
    var = {}

    def voeg(n, t, techniek):
        kandidaat = f"{voor}{n}.{t}"
        if n and kandidaat != dom and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", n):
            var.setdefault(kandidaat, techniek)
    for i in range(len(naam)):
        voeg(naam[:i] + naam[i + 1:], tld, "weglating")
        voeg(naam[:i] + naam[i] + naam[i:], tld, "dubbele letter")
        if i < len(naam) - 1:
            voeg(naam[:i] + naam[i + 1] + naam[i] + naam[i + 2:], tld, "verwisseling")
        for k in QWERTY.get(naam[i], ""):
            voeg(naam[:i] + k + naam[i + 1:], tld, "toetsenbord")
        for k, vs in GLYF.items():
            if naam.startswith(k, i):
                for v in vs:
                    voeg(naam[:i] + v + naam[i + len(k):], tld, "homoglief")
        if 0 < i < len(naam):
            voeg(naam[:i] + "-" + naam[i:], tld, "koppelteken")
    for t in TLDS:
        if t != tld:
            voeg(naam, t, "andere extensie")
    for w in WOORDEN:
        voeg(f"{naam}-{w}", tld, "woord erbij")
        voeg(f"{w}-{naam}", tld, "woord erbij")
    volg = sorted(var.items(), key=lambda kv: ({"andere extensie": 0, "homoglief": 1, "weglating": 2, "verwisseling": 3,
                                                "dubbele letter": 4, "woord erbij": 5, "koppelteken": 6, "toetsenbord": 7}[kv[1]], kv[0]))
    return volg[:max_n]


def lookalike(ts=None):
    """Welke varianten van je domeinen bestaan echt (A- of MX-record)? Nieuw gevonden = mogelijke phishing op je naam."""
    ts = ts or kern.nu()
    s = requests.Session()
    gevonden, gevraagd, fout, servfail = 0, 0, None, 0
    actief_nu, rijen = set(), []
    t0, max_s = time.time(), kern.EI("V4_LOOKALIKE_MAX_S", 240)
    try:
        for d in eigen_domeinen():
            for var, techniek in varianten(d):
                if time.time() - t0 > max_s:
                    fout = f"tijdslimiet ({max_s} s) bereikt na {gevraagd} varianten"
                    break
                try:
                    a = doh(var, "A", s)
                    mx = doh(var, "MX", s) if a or techniek in ("andere extensie", "homoglief") else []
                except DNSStatus:
                    # ext58: SERVFAIL e.d. voor één variant (kapotte DNSSEC, dode naamserver) is geen reden om de hele controle te
                    # stoppen: die variant telt als 'geen antwoord'. Vroeger brak de eerste SERVFAIL elke controle af.
                    servfail += 1
                    gevraagd += 1
                    continue
                except Exception as ex:
                    fout = f"{type(ex).__name__}: {ex}"[:160]
                    break
                gevraagd += 1
                if not (a or mx):
                    continue
                gevonden += 1
                actief_nu.add(var)
                rijen.append((var, d, techniek, ts, ts, kern.jd(a[:4]), kern.jd(mx[:4])))
            if fout:
                break
    finally:
        s.close()
    if not fout and gevraagd and servfail == gevraagd:
        fout = f"alle {gevraagd} varianten gaven een DNS-fout (SERVFAIL): resolver {kern.E('V4_DOH_URL') or DOH} nakijken"
    c = intel.db()
    try:
        c.executemany("""INSERT INTO lookalike(dom, voor, techniek, eerst, laatst, a, mx, actief) VALUES(?,?,?,?,?,?,?,1)
                         ON CONFLICT(dom) DO UPDATE SET laatst=excluded.laatst, a=excluded.a, mx=excluded.mx, actief=1""", rijen)
        if not fout:
            for r in c.execute("SELECT dom FROM lookalike WHERE actief=1").fetchall():
                if r["dom"] not in actief_nu:
                    c.execute("UPDATE lookalike SET actief=0 WHERE dom=?", (r["dom"],))
        c.commit()
        return status(c, "lookalike", fout is None, fout, gevraagd=gevraagd, gevonden=gevonden, servfail=servfail)
    finally:
        c.close()


def alle_status():
    if not intel.bestaat():
        return {}
    c = intel.db()
    try:
        return {k: intel.mget(c, "bron:" + k) or {"nooit": True} for k in ("arp", "syslog", "firmware", "audit", "mail", "lookalike")}
    finally:
        c.close()

