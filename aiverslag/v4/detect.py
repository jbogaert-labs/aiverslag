# v4/detect.py — 🛰️ detecties op basis van gesynchroniseerde dreigingsinformatie (v4), als v3-detecties met ernst,
#  vertrouwen, bewijsgraad en bewijs (zelfde tabel 'detectie', zelfde incidenten en risicoscore).
#  phishing_dns  · een toestel vroeg een domein op dat op OpenPhish/Phishing Army staat
#  merk_phish    · nieuw domein dat zich voordoet als een bank, bpost, itsme … (zonder lijst, heuristiek)
#  c2_dns/c2_ip  · DNS of verbinding naar ThreatFox/Feodo C2  · malware_dns · domein dat malware verspreidt (URLhaus/ThreatFox)
#  kwetsbaar_wan · een CVE die Shodan voor je WAN-adres ziet is actief misbruikt (KEV), heeft een publieke exploit of hoge EPSS
#  kwetsbaar_fw  · pkg audit vindt kwetsbare pakketten op de firewall  · exploit_poging · CrowdSec zag een exploitpoging (CVE)
#  kev_merk      · nieuw actief misbruikt lek bij een merk van netwerkapparatuur in je netwerk
#  datalek       · datalek (Have I Been Pwned) bij een dienst die je toestellen gebruiken, of bij je eigen domein
#  onversleuteld · login zonder versleuteling (Telnet, FTP, POP3, IMAP, MQTT, VNC …) naar internet of via een port-forward
#  arp_spoof     · ARP-spoofing (iemand gebruikt het IP van de firewall, MAC-wissels, kernelmeldingen)  · ip_spoof · antispoof-regel
#  mail_spoof    · je domein heeft geen (strikte) SPF/DMARC: anderen kunnen mail versturen in jouw naam
#  lookalike     · nieuw geregistreerd lookalike-domein van je eigen domein (of een toestel bezocht er een)
import re, json

from v2 import kern
from v3 import patroon, bewijs
from . import intel, bronnen

ONVEILIG = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 1883: "MQTT", 5900: "VNC", 161: "SNMP", 389: "LDAP", 512: "rexec",
            513: "rlogin", 514: "rsh", 69: "TFTP"}
ONVEILIG_IN = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 1883: "MQTT", 5900: "VNC", 80: "HTTP", 8080: "HTTP", 8000: "HTTP"}
NETWERKMERKEN = {"tp-link", "tplink", "d-link", "dlink", "zyxel", "netgear", "hikvision", "dahua", "ubiquiti", "mikrotik", "qnap",
                 "synology", "western digital", "reolink", "tenda", "linksys", "asus", "fortinet", "ivanti", "cisco", "draytek",
                 "sonicwall", "juniper", "palo alto", "citrix", "f5", "avm", "huawei", "xiaomi", "tuya", "espressif", "shelly",
                 "teltonika", "grandstream", "buffalo", "netis", "totolink", "edimax", "openwrt", "proxmox", "home assistant"}
MERKEN = {
    "bpost": {"bpost.be", "bpost.cloud", "bpostbank.be", "bpost.com"}, "itsme": {"itsme.be", "itsme-id.com", "itsme.app"},
    "kbc": {"kbc.be", "kbc.com", "kbcbrussels.be", "cbc.be"}, "belfius": {"belfius.be", "belfius.com"}, "argenta": {"argenta.be", "argenta.eu"},
    "bnpparibas": {"bnpparibasfortis.be", "bnpparibas.com", "bnpparibas.be", "bnpparibas"}, "fortis": {"bnpparibasfortis.be", "fortis.be"},
    "beobank": {"beobank.be"}, "crelan": {"crelan.be"}, "keytrade": {"keytradebank.be", "keytrade.com"}, "axabank": {"axa.be", "axabank.be"},
    "proximus": {"proximus.be", "proximus.com", "proximus.net"}, "telenet": {"telenet.be", "telenet-ops.be"}, "fluvius": {"fluvius.be"},
    "myminfin": {"minfin.fgov.be", "myminfin.be", "fgov.be", "belgium.be"}, "minfin": {"minfin.fgov.be", "fgov.be", "belgium.be"},
    "doccle": {"doccle.be"}, "bancontact": {"bancontact.com", "bancontactpayconiq.com", "bancontact.net"},
    "payconiq": {"payconiq.be", "payconiq.com", "bancontactpayconiq.com"}, "paypal": {"paypal.com", "paypal.me", "paypalobjects.com", "paypal.be"},
    "netflix": {"netflix.com", "netflix.net", "nflxvideo.net", "nflxext.com", "nflximg.net", "nflxso.net"},
    "postnl": {"postnl.nl", "postnl.be", "postnl.com"}, "dhl": {"dhl.com", "dhl.be", "dhl.de", "dhl.nl", "dhlparcel.be", "dhlparcel.nl"},
    "fedex": {"fedex.com"}, "booking": {"booking.com", "bstatic.com", "booking.be"}, "coinbase": {"coinbase.com"}, "binance": {"binance.com"},
    "vinted": {"vinted.be", "vinted.com", "vinted.nl", "vinted.fr"}, "2dehands": {"2dehands.be", "2dehands.nl"},
}
VERDACHT_WOORD = re.compile(r"login|log-in|signin|verif|secure|update|account|konto|support|confirm|bevestig|betaal|payment|pay-|"
                            r"track|pakket|levering|delivery|parcel|refund|terugbetal|claim|bonus|premie|beveilig|unlock|auth|portal|"
                            r"klant|client|helpdesk|wallet|-id\b|ident", re.I)
RISICO_TLD = {"top", "xyz", "shop", "click", "live", "icu", "buzz", "rest", "cfd", "sbs", "monster", "cyou", "bond", "online", "site", "info",
              "support", "help", "app", "link", "work", "fun", "best", "tk", "ml", "ga", "cf", "gq", "pw", "cc", "ru", "cn", "su", "zip", "mov",
              "lol", "quest", "beauty", "hair", "skin", "makeup", "autos", "boats", "homes", "motorcycles", "yachts"}
V4_SOORTEN = {"phishing_dns", "merk_phish", "c2_dns", "c2_ip", "malware_dns", "kwetsbaar_wan", "kwetsbaar_fw", "exploit_poging", "kev_merk",
              "datalek", "onversleuteld", "arp_spoof", "ip_spoof", "mail_spoof", "lookalike", "lookalike_dns"}
MET_DOEL = {"phishing_dns", "merk_phish", "c2_dns", "c2_ip", "malware_dns", "exploit_poging", "lookalike_dns"}
SPOOF_LABEL = re.compile(r"spoof|bogon|private network|block private", re.I)


def _cve_bronnen(c, ci, ts):
    """(shodan, vulns, fw_cves, cs_alerts, cs_cves): de CVE's die de detecties bekijken (WAN via Shodan, pkg audit, CrowdSec)."""
    sh = kern.mget(c, "shodan") or {}
    vulns = [v.upper() for v in (sh.get("vulns") or []) if intel.CVE_RE.fullmatch(str(v))]
    audit = intel.mget(ci, "audit") or {}
    fw_cves = sorted({x for p in audit.get("pakketten") or [] for x in p.get("cves") or []})
    cs = [dict(r) for r in c.execute("SELECT * FROM cs_alert WHERE ts>=? AND eigen=0", (ts - 72 * 3600,))]
    cs_cves = {}
    for a in cs:
        for x in intel.CVE_RE.findall(f"{a.get('scenario') or ''} {a.get('bericht') or ''}"):
            cs_cves.setdefault(x.upper(), []).append(a)
    return sh, vulns, fw_cves, cs, cs_cves


def cves_voor_epss(c):
    """Alle CVE's waarvoor de detecties EPSS nodig hebben (voor de aparte EPSS-stap van de 10-minutentaak)."""
    ci = intel.db()
    try:
        _, vulns, fw_cves, _, cs_cves = _cve_bronnen(c, ci, kern.nu())
    finally:
        ci.close()
    return set(vulns) | set(fw_cves) | set(cs_cves)


def _merk_treffer(m, d):
    """'grens' als de merknaam als eigen woord in het domein staat (bpost.x, bpost-track, kbc24 …), 'deel' als ze er alleen
    middenin zit (adhl…, facebooking …), anders None. ext40: vroeger telde elk deel ('booking' in 'facebooking')."""
    s = d.replace(".", "-")
    if m not in s:
        return None
    if re.search(rf"(?:^|-|\d){re.escape(m)}(?:-|$|\d)", s):
        return "grens"
    return "deel"


def merk(dom):
    """(merk, reden) als dom zich voordoet als een gekend merk zonder er een te zijn, anders None.
    Een merknaam middenin een ander woord telt alleen met een risicovolle extensie én een verdacht woord."""
    d = dom.lower()
    a = intel.apex(d)
    for m, officieel in MERKEN.items():
        soort = _merk_treffer(m, d)
        if not soort:
            continue
        if a in officieel or any(d == o or d.endswith("." + o) for o in officieel):
            return None
        tld = d.rsplit(".", 1)[-1]
        redenen = []
        if VERDACHT_WOORD.search(d):
            redenen.append("verdacht woord")
        if tld in RISICO_TLD:
            redenen.append(f"risicovolle extensie .{tld}")
        if soort == "grens" and re.search(rf"{m}[0-9]|[0-9]{m}|{m}-|-{m}", d):
            redenen.append("merknaam met koppelteken of cijfers")
        if soort == "deel" and not (VERDACHT_WOORD.search(d) and tld in RISICO_TLD):
            continue
        if redenen:
            return m, ", ".join(redenen)
    return None


class IntelDetector(patroon.Detector):
    def __init__(self, c, c1, ts=None):
        super().__init__(c, c1, ts)
        self.ci = intel.db()
        self.v3_doms = {r[0] for r in c.execute("SELECT doel FROM detectie WHERE soort IN ('urlhaus_dns','mt_malware','dga') AND laatst>=?",
                                                (self.ts - 7 * 86400,))}
        self.stappen = {}

    def maak(self, soort, dev, doel, titel, uitleg, eigen_bewijs, ctx=None, doel_bewijs=None):
        """Zoals v3, maar het doel (domein/IP) levert alleen bewijs waar dat over hetzelfde gaat (niet bij datalek, SPF, CVE …)."""
        if doel_bewijs is None:
            doel_bewijs = soort in MET_DOEL
        if doel_bewijs:
            return super().maak(soort, dev, doel, titel, uitleg, eigen_bewijs, ctx)
        # ext40: ref op de échte sleutel (met doel), zodat toestel() deze detectie later herkent als hetzelfde feit
        ref_d = bewijs.det_ref({"soort": soort, "dev": dev, "doel": doel, "sleutel": f"{soort}:{dev}:{doel or ''}"[:200]})
        for b in eigen_bewijs:
            if not b.get("ref"):
                b["ref"] = ref_d
        d = super().maak(soort, dev, None, titel, uitleg, eigen_bewijs, ctx)
        d["doel"] = doel or ""
        d["sleutel"] = f"{soort}:{dev}:{doel or ''}"[:200]
        return d

    def sluit(self):
        try:
            self.ci.close()
        except Exception:
            pass

    def _devs(self, r, max_n=3):
        try:
            devs = json.loads(r["devs"] or "[]")
        except (TypeError, ValueError):
            devs = []
        return [d for d in devs if kern.is_ip(str(d))][:max_n] or [""]

    # -------------------------------------------------------------- DNS: phishing, C2, malware, merken, lookalikes
    def dns(self):
        venster = self.ts - kern.EI("V4_DNS_UUR", 24) * 3600
        eigen = set(bronnen.eigen_domeinen())
        look = {r["dom"]: dict(r) for r in self.ci.execute("SELECT * FROM lookalike")}
        gezien = set()

        def nieuw_(dev, soort, dom):
            """Eén detectie per toestel en site: www.x.top en x.top zijn hetzelfde (behalve op gedeelde platformen)."""
            a = intel.apex(dom)
            k = (dev, soort, dom if (a in intel.KLANT_SUB or a in intel.PLATFORM) else a)
            if k in gezien:
                return False
            gezien.add(k)
            return True
        for r in self.c.execute("SELECT * FROM dns_dom WHERE laatst>=? ORDER BY laatst DESC LIMIT 5000", (venster,)):
            dom = r["dom"]
            if any(dom == e or dom.endswith("." + e) for e in eigen):
                continue
            tegen = bool(r["blok"]) and (r["blok"] or 0) >= (r["n"] or 0)
            treffers = intel.domein(dom)
            cats = {t["cat"] for t in treffers if t.get("soort") != "host" or t["cat"] == "phishing"}
            if any(t.get("soort") == "host" and t["cat"] in ("c2", "malware") for t in treffers):
                cats.add("malware")             # een kwaadaardige URL op dit domein: geen C2-domein, wel malware-verspreiding
            if dom in look or intel.apex(dom) in look:
                lk = look.get(dom) or look.get(intel.apex(dom))
                for dev in self._devs(r):
                    self.maak("lookalike_dns", dev, dom, f"{self.naam(dev) if dev else 'Een toestel'} bezocht lookalike-domein {dom} van {lk['voor']}",
                              f"{dom} lijkt op je eigen domein {lk['voor']} ({lk['techniek']}). Wie dit opzoekt, kreeg wellicht een "
                              f"phishingmail of -link in jouw naam. Gezien {r['n']}× sinds {kern.tijdstip(r['eerst'])}.",
                              [bewijs.plus("dns", 1.5, f"{dom} opgevraagd ({r['n']}×)", ts=r["laatst"]),
                               bewijs.plus("merk", 1.5, f"{dom} is een {lk['techniek']}-variant van {lk['voor']}")],
                              {"tegengehouden": tegen})
                continue
            if "phishing" in cats:
                t = next(t for t in treffers if t["cat"] == "phishing")
                for dev in [d_ for d_ in self._devs(r) if nieuw_(d_, "phishing_dns", dom)]:
                    self.maak("phishing_dns", dev, dom, f"{self.naam(dev) if dev else 'Een toestel'} vroeg phishingdomein {dom} op",
                              f"{dom} staat op {t['label']}" + (f" (sinds {kern.tijdstip(t['eerst'])})" if t.get("eerst") else "") +
                              f". Opgevraagd {r['n']}× tussen {kern.tijdstip(r['eerst'])} en {kern.tijdstip(r['laatst'])}" +
                              (", maar elke keer tegengehouden door de DNS-blokkering." if tegen else ". Was het een klik op een link in een "
                               "mail of sms? Verander dan het wachtwoord van wat er gevraagd werd."),
                              [bewijs.plus("dns", 0.6, f"{dom} opgevraagd ({r['n']}×)", ts=r["laatst"])], {"tegengehouden": tegen})
            elif "c2" in cats:
                t = next(t for t in treffers if t["cat"] == "c2" and t.get("soort") != "host")
                mw = (t.get("extra") or {}).get("malware") or ""
                for dev in [d_ for d_ in self._devs(r) if nieuw_(d_, "c2_dns", dom)]:
                    self.maak("c2_dns", dev, dom, f"{self.naam(dev) if dev else 'Een toestel'} zocht C2-server {dom} op" + (f" ({mw})" if mw else ""),
                              f"{dom} is volgens {t['label']} een command-and-control-server" + (f" van {mw}" if mw else "") +
                              f". Opgevraagd {r['n']}× (laatst {kern.tijdstip(r['laatst'])})" + (", tegengehouden." if tegen else "."),
                              [bewijs.plus("dns", 0.8, f"{dom} opgevraagd ({r['n']}×)", ts=r["laatst"])], {"tegengehouden": tegen})
            elif "malware" in cats and dom not in self.v3_doms:
                t = next((t for t in treffers if t["cat"] == "malware" and t.get("soort") != "host"), None)
                url = None
                if t is None:
                    t = next(t for t in treffers if t["cat"] in ("c2", "malware"))
                    url = (t.get("extra") or {}).get("url") or ""
                for dev in [d_ for d_ in self._devs(r) if nieuw_(d_, "malware_dns", dom)]:
                    if url is None:
                        titel, uitleg = f"{self.naam(dev) if dev else 'Een toestel'} zocht malwaredomein {dom} op", f"{dom} verspreidt volgens {t['label']} malware"
                    else:
                        titel = f"{self.naam(dev) if dev else 'Een toestel'} bezocht {dom}, waar een kwaadaardige link op staat"
                        uitleg = (f"{t['label']} kent een kwaadaardige URL op {dom} ({kern.clip(url, 90)}). De site zelf kan legitiem of gehackt "
                                  f"zijn; alleen wie die link opende, liep risico")
                    self.maak("malware_dns", dev, dom, titel, uitleg + f". Opgevraagd {r['n']}× (laatst {kern.tijdstip(r['laatst'])})"
                              + (", tegengehouden." if tegen else "."),
                              [bewijs.plus("dns", 0.6 if url is None else 0.3, f"{dom} opgevraagd ({r['n']}×)", ts=r["laatst"])],
                              {"tegengehouden": tegen, "delta": 0 if url is None else -2})
            elif not treffers and (r["eerst"] or 0) >= self.ts - 48 * 3600 and (r["ndevs"] or 0) <= 2:
                m = merk(dom)
                if m:
                    for dev in self._devs(r, 2):
                        self.maak("merk_phish", dev, dom, f"Mogelijke phishing: {dom} doet zich voor als {m[0]}",
                                  f"{dom} gebruikt de naam '{m[0]}' maar is niet van dat merk ({m[1]}). Voor het eerst gezien "
                                  f"{kern.tijdstip(r['eerst'])}, {r['n']}× opgevraagd. Staat (nog) op geen enkele lijst: kijk na wat er geopend werd.",
                                  [bewijs.plus("merk", 0.9, f"'{m[0]}' in een domein dat niet van {m[0]} is ({m[1]})"),
                                   bewijs.plus("dns", 0.4, f"{dom}: nieuw domein ({kern.tijdstip(r['eerst'])})", ts=r["eerst"])],
                                  {"tegengehouden": tegen})

    # -------------------------------------------------------------- verbindingen naar C2 (ThreatFox/Feodo-IP's)
    def c2_ip(self):
        venster = self.ts - 72 * 3600
        for r in self.c.execute("""SELECT dev, ip, poort, proto, SUM(n) AS n, MAX(laatst) AS laatst, SUM(up) AS up, SUM(down) AS down
                                   FROM contact WHERE richting='uit' AND laatst>=? GROUP BY dev, ip ORDER BY laatst DESC LIMIT 4000""", (venster,)):
            if not kern.publiek(r["ip"]):
                continue
            t = [x for x in intel.ip(r["ip"]) if x["cat"] == "c2"]
            if not t or intel.cdn(r["ip"]):
                continue
            mw = (t[0].get("extra") or {}).get("malware") or ""
            self.maak("c2_ip", r["dev"], r["ip"], f"{self.naam(r['dev'])} maakte verbinding met C2-server {r['ip']}" + (f" ({mw})" if mw else ""),
                      f"{r['ip']} staat op {t[0]['label']}" + (f" als C2 van {mw}" if mw else "") + f". {r['n']} meting(en), poort {r['poort']}/{r['proto']}, "
                      f"laatst {kern.tijdstip(r['laatst'])}, {kern.fmt_bytes(r['up'])} verstuurd.",
                      [bewijs.plus("pf", 1.2, f"{self.naam(r['dev'])} → {r['ip']}:{r['poort']} ({r['n']}×)", ts=r["laatst"])])

    # -------------------------------------------------------------- kwetsbaarheden en exploits
    def exploits(self):
        sh, vulns, fw_cves, cs, cs_cves = _cve_bronnen(self.c, self.ci, self.ts)
        audit = intel.mget(self.ci, "audit") or {}
        geband = {r[0] for r in self.c.execute("SELECT DISTINCT ip FROM cs_besluit")}
        geband |= {a["ip"] for a in cs if str(a.get("beslissing") or "").startswith(("beslissing:", "ban", "decision"))}
        alle = set(vulns) | set(fw_cves) | set(cs_cves)
        info = intel.cves(alle)                   # ext40: EPSS komt uit een eigen stap (v4.taak.epss_stap), niet meer hier
        grens = kern.EF("V4_EPSS_GRENS", 0.3)
        # a) WAN: wat Shodan van buitenaf ziet
        belangrijk = []
        for v in vulns:
            x = info.get(v) or {}
            if x.get("kev") or x.get("exploit") or (x.get("epss") or 0) >= grens:
                belangrijk.append((v, x))
        if belangrijk:
            belangrijk.sort(key=lambda vx: (-(vx[1].get("kev") or 0), -(vx[1].get("epss") or 0)))
            kev = [v for v, x in belangrijk if x.get("kev")]
            doelwit = self._wan_doel(sh)
            v0, x0 = belangrijk[0]
            B = [bewijs.plus("shodan", 0.8, f"Shodan InternetDB ziet {len(vulns)} CVE('s) voor {sh.get('ip')} op poort(en) "
                             f"{', '.join(map(str, (sh.get('ports') or [])[:8]))} (afgeleid uit de softwareversie)")]
            for v, x in belangrijk[:5]:
                B.append(bewijs.info("kev" if x.get("kev") else "epss", f"{v}: {intel.cve_label(x)}"))
            self.maak("kwetsbaar_wan", doelwit or "", "", f"Kwetsbare dienst bereikbaar vanaf internet: {v0}" + (f" (+{len(belangrijk) - 1})" if len(belangrijk) > 1 else ""),
                      f"{v0}: {intel.cve_label(x0)}. " + (f"{len(kev)} van deze CVE's worden actief misbruikt (CISA KEV). " if kev else "") +
                      "Shodan leidt dit af uit de versie die je dienst toont; controleer de versie en werk bij, of sluit de port-forward.",
                      B, {"delta": (1 if kev else 0) + (1 if any(x.get("ransomware") for _, x in belangrijk) else 0)})
        # b) firewall: pkg audit
        fw_ip = self._fw_ip()
        for p in (audit.get("pakketten") or [])[:20]:
            xs = [(v, info.get(v) or {}) for v in p.get("cves") or []]
            kev = [v for v, x in xs if x.get("kev")]
            hoog = [v for v, x in xs if x.get("kev") or x.get("exploit") or (x.get("epss") or 0) >= grens]
            B = [bewijs.plus("audit", 2.5, f"pkg audit: {p['pkg']}-{p['versie']} is kwetsbaar ({', '.join(p.get('cves')[:4]) or p.get('titel')})", hard=True)]
            for v, x in xs[:4]:
                if intel.cve_label(x):
                    B.append(bewijs.info("kev" if x.get("kev") else "epss", f"{v}: {intel.cve_label(x)}"))
            self.maak("kwetsbaar_fw", fw_ip, p["pkg"], f"Kwetsbaar pakket op de firewall: {p['pkg']} {p['versie']}" + (" (actief misbruikt)" if kev else ""),
                      f"{p.get('titel') or 'Bekende kwetsbaarheid'}. CVE's: {', '.join(p.get('cves') or []) or '-'}. Oplossing: System › Firmware › "
                      f"Updates (of 'pkg upgrade {p['pkg']}' als het een plugin is).", B,
                      {"delta": (1 if kev else 0) + (0 if hoog else -2)})
        # c) exploitpogingen van buitenaf (CrowdSec)
        for v, lijst in cs_cves.items():
            x = info.get(v) or {}
            for a in [a for a in lijst if not str(a.get("beslissing") or "").startswith("beslissing:")][:3] or lijst[:1]:
                beslist = a["ip"] in geband
                self.maak("exploit_poging", "", a["ip"], f"Exploitpoging {v} van {a['ip']}" + (f" ({a.get('land')})" if a.get("land") else ""),
                          f"CrowdSec zag {a.get('scenario')} ({a.get('n') or 1}×, {kern.tijdstip(a.get('ts'))}). {v}: {intel.cve_label(x) or 'geen extra info'}."
                          + (" Daarna tegengehouden: CrowdSec bande het IP. Kijk wel na of de dienst achter de port-forward bijgewerkt is." if beslist else
                             " CrowdSec bande het IP niet: kijk na of de dienst achter de port-forward bijgewerkt is."),
                          [bewijs.info("kev" if x.get("kev") else "epss", f"{v}: {intel.cve_label(x)}")] if intel.cve_label(x) else [],
                          {"tegengehouden": beslist, "delta": 1 if x.get("kev") else 0})
        # d) nieuwe KEV's bij merken van netwerkapparatuur die in je netwerk zitten
        merken = {}
        for ip_, d in self.app.items():
            v = (d.get("vendor") or "").lower()
            for m in NETWERKMERKEN:
                if m in v.replace(",", " "):
                    merken.setdefault(m, []).append(ip_)
        if merken:
            dag = kern.dag_plus(kern.dag(self.ts), -kern.EI("V4_KEV_DAGEN", 30))
            for r in self.ci.execute("SELECT * FROM cve WHERE kev=1 AND kev_datum>=? ORDER BY kev_datum DESC", (dag,)):
                vp = (r["vendor"] or "").lower()
                m = next((m for m in merken if m in vp or vp in m), None)
                if not m:
                    continue
                toestellen = ", ".join(kern.kortnaam(i, self.app) for i in merken[m][:4])
                self.maak("kev_merk", "", f"{m}:{r['id']}", f"Actief misbruikt lek bij {r['vendor']}: {r['id']} ({kern.clip(r['product'], 40)})",
                          f"{r['naam'] or r['id']} — op de CISA KEV-lijst sinds {r['kev_datum']}. In je netwerk: {toestellen}. Controleer of dit "
                          f"product erbij is en werk de firmware bij. {kern.clip(r['actie'] or '', 160)}",
                          [bewijs.plus("kev", 2.0, f"{r['id']} staat op CISA KEV ({r['kev_datum']})", hard=True),
                           bewijs.plus("meting", 0.6, f"{len(merken[m])} toestel(len) van {r['vendor']} in je netwerk")],
                          {"delta": 1 if r["ransomware"] else 0})

    def _wan_doel(self, sh):
        """Het toestel achter de port-forward(s) die Shodan ziet, als dat er precies één is."""
        b = kern.mget(self.c, "bloot_laatst") or {}
        poorten = {int(p) for p in sh.get("ports") or [] if str(p).isdigit()}
        doelen = set()
        for it in b.get("items") or []:
            ps = {int(x) for x in re.findall(r"\d+", str(it.get("poort") or ""))[:1]}
            m = kern.IPRE.search(str(it.get("doel") or ""))
            if m and ps & poorten:
                doelen.add(m.group(0))
        return doelen.pop() if len(doelen) == 1 else None

    def _fw_ip(self):
        m = kern.IPRE.search(kern.E("OPN_URL") or "")
        return m.group(0) if m and kern.privaat(m.group(0)) else ""

    # -------------------------------------------------------------- datalekken (HIBP)
    def datalekken(self):
        venster = self.ts - 30 * 86400
        gebruik = {}
        for r in self.c.execute("SELECT basis, dom, devs, ndevs, n FROM dns_dom WHERE laatst>=?", (venster,)):
            b = intel.norm_dom(r["basis"] or intel.apex(r["dom"]))
            if not b:
                continue
            g = gebruik.setdefault(b, {"n": 0, "devs": set()})
            g["n"] += r["n"] or 0
            g["devs"].update(d for d in self._devs(r, 10) if d)
        eigen = set(bronnen.eigen_domeinen())
        grens = kern.dag_plus(kern.dag(self.ts), -kern.EI("V4_LEK_DAGEN", 120))
        for b in intel.breaches_voor(list(gebruik) + list(eigen)):
            if b.get("spam"):
                continue
            recent = (b.get("toegevoegd") or "") >= grens or (b.get("datum") or "") >= grens
            is_eigen = b["domein"] in eigen
            if not (recent or is_eigen):
                continue
            g = gebruik.get(b["domein"], {"n": 0, "devs": set()})
            kl = b.get("klassen") or []
            ww = any("password" in str(k).lower() for k in kl)
            devs = ", ".join(kern.kortnaam(d, self.app) for d in sorted(g["devs"])[:4]) or "-"
            B = [bewijs.plus("hibp", 3.0, f"Have I Been Pwned: '{b['titel']}' ({b.get('datum')}, {kern.getal(b['aantal'] or 0)} accounts; "
                             f"gelekt: {', '.join(kl[:5])})", hard=bool(b.get("geverifieerd")))]
            if g["n"]:
                B.append(bewijs.plus("dns", 0.5, f"{b['domein']} wordt gebruikt in je netwerk ({g['n']} opvragingen in 30 dagen; {devs})"))
            self.maak("datalek", "", b["domein"], f"Datalek bij {b['titel']}" + (" (je eigen domein)" if is_eigen else ""),
                      f"{b['titel']} ({b['domein']}) lekte gegevens ({b.get('datum')}, bekend sinds {b.get('toegevoegd')}): {', '.join(kl[:8])}. "
                      + (f"Toestellen die de dienst gebruiken: {devs}. " if g["n"] else "")
                      + ("Verander het wachtwoord daar en overal waar je hetzelfde gebruikte; zet tweestapsverificatie aan." if ww else
                         "Wees alert op gerichte phishing met die gegevens."),
                      B, {"delta": (2 if ww else 0) + (1 if is_eigen else 0) - (0 if b.get("geverifieerd") else 1)})

    # -------------------------------------------------------------- onversleutelde logins
    def onversleuteld(self):
        venster = self.ts - 7 * 86400
        per = {}
        for r in self.c.execute("SELECT dev, ip, poort, proto, n, laatst, up FROM contact WHERE richting='uit' AND laatst>=?", (venster,)):
            p = int(r["poort"] or 0)
            if p not in ONVEILIG or not kern.publiek(r["ip"]) or (p == 161 and r["proto"] != "udp"):
                continue
            k = (r["dev"], p)
            x = per.setdefault(k, {"ips": [], "n": 0, "laatst": 0})
            if r["ip"] not in x["ips"]:
                x["ips"].append(r["ip"])
            x["n"] += r["n"] or 0
            x["laatst"] = max(x["laatst"], r["laatst"] or 0)
        for (dev, p), x in per.items():
            self.maak("onversleuteld", dev, f"{ONVEILIG[p]}:{x['ips'][0]}", f"{self.naam(dev)} gebruikt {ONVEILIG[p]} zonder versleuteling naar internet",
                      f"{ONVEILIG[p]} (poort {p}) stuurt gebruikersnaam en wachtwoord leesbaar over het internet: naar {', '.join(x['ips'][:4])}, "
                      f"{x['n']} meting(en), laatst {kern.tijdstip(x['laatst'])}. Gebruik de versleutelde variant (SFTP/FTPS, SSH, POP3S/IMAPS, MQTT over TLS) "
                      f"of blokkeer poort {p} uitgaand.", [bewijs.plus("pf", 2.0, f"{self.naam(dev)} → poort {p} ({ONVEILIG[p]}) op {x['ips'][0]}", ts=x["laatst"])],
                      {"delta": 1 if p in (23, 5900, 1883) else 0})
        b = kern.mget(self.c, "bloot_laatst") or {}
        met_https = set()
        for it in b.get("items") or []:
            m = kern.IPRE.search(str(it.get("doel") or ""))
            if m and re.findall(r"\d+", str(it.get("poort") or ""))[:1] == ["443"]:
                met_https.add(m.group(0))
        for it in b.get("items") or []:
            ps = [int(x) for x in re.findall(r"\d+", str(it.get("poort") or ""))[:1]]
            if not ps or ps[0] not in ONVEILIG_IN:
                continue
            m = kern.IPRE.search(str(it.get("doel") or ""))
            dev = m.group(0) if m else ""
            p = ps[0]
            if p in (80, 8080, 8000) and dev in met_https:
                continue                      # HTTP naast HTTPS naar hetzelfde toestel: meestal omleiding + Let's Encrypt
            self.maak("onversleuteld", dev, f"in:{p}", f"{ONVEILIG_IN[p]} zonder versleuteling bereikbaar vanaf internet (poort {p} → {self.naam(dev) if dev else '?'})",
                      f"Een port-forward zet {ONVEILIG_IN[p]} open naar {self.naam(dev) if dev else 'een toestel'}: wie meekijkt of zich voordoet als je "
                      f"dienst, ziet wachtwoorden. Zet de dienst achter HTTPS/VPN (je Cloudflare-tunnel) en verwijder de forward.",
                      [bewijs.plus("config", 2.0, f"port-forward {it.get('poort')} → {it.get('doel')}")], {"delta": 2 if p not in (80, 8080, 8000) else 0})

    # -------------------------------------------------------------- spoofing
    @staticmethod
    def _ha_vip(ip_, levend, mac_ips):
        """ext58: een gedeeld HA-adres (keepalived/VRRP, CARP) wisselt tussen twee toestellen die elk ook hun EIGEN adres hebben.
        Dat is failover, geen spoofing: in de export van 22/11 waren alle 20 ARP-spoofing-incidenten zulke VIP's van je
        Proxmox-containers (bv. NPM en Authentik). Ook altijd als het adres in V4_ARP_VIP staat. Wat zo herkend wordt, staat
        in intel-meta arp_vip (zelftest)."""
        if ip_ in IntelDetector._vaste_vips():
            return True
        if not kern.aan("V4_ARP_VIP_AUTO", True) or not levend:
            return False
        macs = {m for p in levend for m in p if m}
        # zelfde fabrikant (OUI) voor alle MAC's: twee VM's/containers van hetzelfde platform. Een aanvaller met een eigen adres op
        # een ander soort toestel blijft zo ARP-spoofing.
        oui = {m.lower().replace("-", ":")[:8] for m in macs}
        return len(macs) >= 2 and len(oui) == 1 and all(mac_ips.get(m, set()) - {ip_} for m in macs)

    @staticmethod
    def _vaste_vips():
        return {x.strip() for x in (kern.E("V4_ARP_VIP") or "").split(",") if x.strip()}

    def spoofing(self):
        t24 = self.ts - 24 * 3600
        ev = [dict(r) | {"data": json.loads(r["data"] or "{}")} for r in
              self.ci.execute("SELECT * FROM gebeur WHERE soort IN ('arp_log','arp_wissel') AND ts>=? ORDER BY ts", (t24,))]
        mac_ip = {(d.get("mac") or ""): ip_ for ip_, d in self.app.items() if d.get("mac")}
        per_ip = {}
        for e in ev:
            d = e["data"]
            ip_ = d.get("ip") or ""
            per_ip.setdefault(ip_, []).append(e)
        veel = (intel.mget(self.ci, "arp_veel") or {}).get("macs") or {}
        vips, mac_ips, vaste_vips = {}, {}, self._vaste_vips()
        for ip2, d2 in self.app.items():
            if d2.get("mac"):
                mac_ips.setdefault(d2["mac"], set()).add(ip2)
        for r in self.ci.execute("SELECT mac, ip FROM arp WHERE laatst>=?", (t24,)):
            if r["mac"] and r["ip"]:
                mac_ips.setdefault(r["mac"], set()).add(r["ip"])
        # MAC's die in 24 u voor 3+ IP's antwoordden (repeater met MAC-NAT, bridge, router): wissels daarheen zijn roamen
        proxy = set(veel) | {r[0] for r in self.ci.execute("SELECT mac FROM arp WHERE laatst>=? GROUP BY mac HAVING COUNT(DISTINCT ip) >= 3", (t24,))}
        for ip_, lijst in per_ip.items():
            if not kern.is_ip(ip_):
                continue
            if ip_ in vaste_vips:             # opgegeven failover-adres: ook de kernelmelding "is using my IP address" hoort bij de wissel
                vips[ip_] = {"macs": sorted({m for e in lijst for m in (e["data"].get("oud"), e["data"].get("nieuw") or e["data"].get("mac")) if m})[:4],
                             "n": len(lijst), "laatst": lijst[-1]["ts"]}
                continue
            mijn = [e for e in lijst if e["data"].get("soort") in ("mijn_ip", "vaste")]
            wissels, laatste = [], {}
            for e in lijst:                     # dezelfde wissel uit de ARP-tabel én de kernel telt één keer (binnen 30 min)
                d = e["data"]
                if not (e["soort"] == "arp_wissel" or d.get("soort") == "verhuisd"):
                    continue
                oud, nieuw = (d.get("oud") or ""), (d.get("nieuw") or "")
                if oud in proxy or nieuw in proxy:
                    continue                    # een repeater/MAC-NAT antwoordt voor veel toestellen: roamen, geen spoofing
                k = (oud, nieuw)
                if k in laatste and e["ts"] - laatste[k] <= 1800:
                    continue
                laatste[k] = e["ts"]
                wissels.append(e)
            # ext40: alleen wissels tussen MAC's die TEGELIJK leven (ergens heen én terug binnen V4_ARP_SAMEN_S): een nieuw toestel op
            # een hergebruikt DHCP-adres (korte leases, gastnetwerk) wisselt één keer en is geen spoofing. Voor zo'n levend paar
            # tellen al zijn wissels (ook een kernelmelding van eerder).
            samen = kern.EI("V4_ARP_SAMEN_S", 3600)
            paren = [((e["data"].get("oud") or ""), (e["data"].get("nieuw") or ""), e["ts"]) for e in wissels]
            levend = {frozenset((o, n)) for o, n, t in paren if any(o2 == n and n2 == o and abs(t2 - t) <= samen for o2, n2, t2 in paren)}
            wissels = [e for e, (o, n, t) in zip(wissels, paren) if frozenset((o, n)) in levend]
            if not mijn and len(wissels) < kern.EI("V4_ARP_FLAP", 3):
                continue
            if not mijn and wissels and self._ha_vip(ip_, levend, mac_ips):
                vips[ip_] = {"macs": sorted({m for p in levend for m in p})[:4], "n": len(wissels), "laatst": wissels[-1]["ts"]}
                continue
            macs = sorted({e["data"].get("mac") or e["data"].get("nieuw") for e in lijst if e["data"].get("mac") or e["data"].get("nieuw")})
            dader = next((mac_ip.get(m) for m in macs if mac_ip.get(m) and mac_ip.get(m) != ip_), "")
            B = []
            for e in mijn[:2]:
                B.append(bewijs.plus("arp", 3.0, f"kernel: {e['tekst']}", ts=e["ts"], hard=True))
            if wissels:
                B.append(bewijs.plus("arp", 1.5 if len(wissels) >= 5 else 1.0, f"{len(wissels)} MAC-wissel(s) voor {ip_} in 24 u: "
                                     + "; ".join(e["tekst"] for e in wissels[-2:]), ts=wissels[-1]["ts"]))
            for m in macs:
                if m in veel and mijn:
                    B.append(bewijs.plus("pf", 0.8, f"MAC {m} antwoordt voor {len(veel[m])} IP-adressen: {', '.join(veel[m][:5])}"))
            self.maak("arp_spoof", dader or "", ip_, f"ARP-spoofing van {ip_}" + (f" door {self.naam(dader)}" if dader else ""),
                      (f"Een ander toestel claimt het adres van de firewall ({ip_}): verkeer kan omgeleid en afgeluisterd worden. " if mijn else
                       f"Het MAC-adres achter {ip_} wisselt telkens ({len(wissels)}× in 24 u). ") +
                      f"MAC-adressen: {', '.join(macs[:4]) or '-'}. Zoek het toestel (Apparaten › MAC) en haal het van het netwerk.",
                      B, {"delta": 1 if mijn else -1, "server": True if mijn else None})
        try:
            intel.mset(self.ci, "arp_vip", {"ts": self.ts, "vips": vips})
        except Exception:
            pass
        tapi = kern.mget(self.c, "topo_api") or {}
        wan_if = {str(x) for x in tapi.get("wan_if") or []}          # ext40: rol uit topo_api (interface met een publiek adres)
        intern_if = {str(x[1]) for x in tapi.get("subnets") or [] if len(x) >= 3 and str(x[1]) not in wan_if
                     and (wan_if or "wan" not in str(x[2]).lower())}
        for r in self.c.execute("""SELECT src, intf, label, SUM(n) AS n, MAX(laatst) AS laatst FROM fw_log WHERE laatst>=? AND label IS NOT NULL
                                   GROUP BY src, intf, label""", (t24,)):
            if not SPOOF_LABEL.search(r["label"] or "") or not kern.privaat(r["src"] or "") or (r["n"] or 0) < kern.EI("V4_SPOOF_MIN", 5):
                continue
            if str(r["intf"] or "") in wan_if or re.search(r"\bwan\b|pppoe|internet", f"{r['intf'] or ''} {r['label'] or ''}", re.I):
                continue
            if intern_if and str(r["intf"] or "") not in intern_if:
                continue                        # niet een van je LAN/VLAN-interfaces (bv. de WAN-kant met een privé-adres van de modem)
            self.maak("ip_spoof", r["src"], r["intf"] or "", f"{self.naam(r['src'])} stuurt verkeer met een vals bronadres ({r['intf']})",
                      f"De firewall hield {r['n']} pakket(ten) tegen met regel '{r['label']}' op {r['intf']}: het bronadres hoort niet bij dat "
                      f"netwerk. Verkeerd ingesteld toestel (vast IP in het verkeerde VLAN) of spoofing.",
                      [bewijs.plus("fwlog", 1.5, f"{r['n']}× '{r['label']}' van {r['src']} op {r['intf']}", ts=r["laatst"])], {"tegengehouden": True})

    # -------------------------------------------------------------- eigen domein: e-mailspoofing en lookalikes
    def domein_eigen(self):
        for dom, x in (intel.mget(self.ci, "mail") or {}).items():
            if not isinstance(x, dict) or x.get("fout"):
                continue
            prob = []
            if not x.get("spf"):
                prob.append("geen SPF-record")
            elif x.get("spf_all") in ("+", "?", "geen"):
                prob.append(f"SPF eindigt op '{x.get('spf_all')}all' (te ruim)")
            if not x.get("dmarc"):
                prob.append("geen DMARC-record")
            elif x.get("dmarc_p") in (None, "none"):
                prob.append("DMARC staat op p=none (alleen rapporteren)")
            if not prob:
                continue
            advies = ("Verstuur je geen mail vanaf dit domein: zet 'v=spf1 -all' en '_dmarc TXT \"v=DMARC1; p=reject\"'." if not x.get("mx") else
                      "Zet SPF op '-all' (of '~all') met je mailserver erin en DMARC op p=quarantine of p=reject.")
            self.maak("mail_spoof", "", dom, f"E-mail in naam van {dom} is te vervalsen", f"{dom}: {'; '.join(prob)}. {advies}",
                      [bewijs.plus("dnspub", 3.0, f"{dom}: {'; '.join(prob)}", hard=True)], {"delta": 1 if len(prob) >= 2 else 0})
        basis = intel.mget(self.ci, "lookalike_basis")
        for r in self.ci.execute("SELECT * FROM lookalike WHERE actief=1"):
            if basis and (r["eerst"] or 0) <= basis:
                continue                       # bestond al bij de eerste controle: geen nieuws (tenzij een toestel het bezoekt, zie dns())
            mx = json.loads(r["mx"] or "[]")
            self.maak("lookalike", "", r["dom"], f"Nieuw lookalike-domein van {r['voor']}: {r['dom']}",
                      f"{r['dom']} ({r['techniek']}) is sinds {kern.tijdstip(r['eerst'])} geregistreerd en actief" + (" met een mailserver (MX)" if mx else "")
                      + ". Dit is vaak de voorbereiding van phishing in jouw naam. Overweeg een melding bij de registrar of DNS Belgium.",
                      [bewijs.plus("dnspub", 1.5, f"{r['dom']} heeft " + ("A- en MX-records" if mx else "een A-record")),
                       bewijs.plus("merk", 1.0, f"{r['techniek']}-variant van {r['voor']}")], {"delta": 1 if mx else 0})

    def alles(self):
        for naam, fn in (("dns", self.dns), ("c2_ip", self.c2_ip), ("exploits", self.exploits), ("datalekken", self.datalekken),
                         ("onversleuteld", self.onversleuteld), ("spoofing", self.spoofing), ("eigen_domein", self.domein_eigen)):
            n0 = len(self.gevonden)
            try:
                fn()
                self.stappen[naam] = len(self.gevonden) - n0
            except Exception as ex:
                self.stappen[naam] = f"fout: {ex!r}"[:160]
                kern.log(f"v4 detectie {naam}:", repr(ex))
        return self.stappen


def bereken(c, c1):
    D = IntelDetector(c, c1)
    try:
        stappen = D.alles()
    finally:
        D.sluit()
    nieuw = patroon.bewaar(c, D.gevonden, D.ts)
    return {"detecties": len(D.gevonden), "nieuw": len(nieuw), "stappen": stappen}


def lijst(c, c1=None, dagen=14, ook_normaal=False):
    return [d for d in patroon.lijst(c, c1, dagen=dagen, ook_normaal=ook_normaal) if d["soort"] in V4_SOORTEN]
