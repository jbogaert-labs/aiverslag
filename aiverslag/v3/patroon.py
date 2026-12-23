# v3/patroon.py — 🧬 patroonherkenning (next-gen-firewalllaag). Elke detectie heeft een vaste sleutel (soort:toestel:doel),
#  ernst, vertrouwen (uit het bewijsmodel), bewijs en eerst/laatst gezien. Alleen-lezen t.o.v. OPNsense: v3 blokkeert niets.
#  Detecties: DGA en NXDOMAIN-golven, URLhaus-domeinen, DNS-tunnels, periodieke DNS (beacon), uitgaand SMTP, scans naar
#  internet (worm), uploadpieken naar zeldzame bestemmingen (exfiltratie), geblokkeerde laterale pogingen (firewall-log),
#  "altijd verbonden" met een zeldzame bestemming, Zenarmor-dreigingen, CrowdSec-detecties van interne toestellen,
#  Tor, nieuwe risicovolle apps en Maltrail-meldingen (malware/C2-trails).
import json, re
from collections import defaultdict

from v2 import kern, geo, feeds, stroom
from . import bewijs, dga, appid


def _gedeeld(dom):
    """ext60: een URLhaus-host op een gedeeld platform of CDN (cdn.jsdelivr.net) zegt niets over wie het opvraagt."""
    try:
        from v4 import intel
        return intel.gedeeld(dom)
    except Exception:
        return False

CLAIM = {"dga": "dga", "nx_golf": "dga", "urlhaus_dns": "download", "tunnel": "tunnel", "beacon_dns": "beacon", "beacon_pf": "beacon",
         "smtp": "spam", "scan_uit": "scan_uit", "exfiltratie": "exfiltratie", "lateraal_fw": "lateraal", "zen_dreiging": "malware",
         "nieuwe_app": "nieuwe_app", "cs_intern": "scan_intern", "tor": "beacon", "mt_malware": "malware", "mt_verdacht": "blocklist",
         # v4 (ext39)
         "phishing_dns": "phishing", "merk_phish": "phishing", "lookalike_dns": "phishing", "c2_dns": "c2", "c2_ip": "c2",
         "malware_dns": "download", "kwetsbaar_wan": "kwetsbaar", "kwetsbaar_fw": "kwetsbaar", "exploit_poging": "exploit",
         "kev_merk": "kev_merk", "datalek": "datalek", "onversleuteld": "onversleuteld", "arp_spoof": "spoofing", "ip_spoof": "spoofing",
         "mail_spoof": "mailspoof", "lookalike": "lookalike",
         # v5 (ext45): fysieke laag (kern/netwerk/detect.py)
         "net_nieuw_draadloos": "nieuw_toestel", "net_rol": "netwerk_beleid", "net_ap_weg": "netwerk_storing", "net_ap_herstart": "netwerk_storing",
         "net_rogue": "rogue_ap", "net_poort_onbekend": "netwerk_beleid", "net_poort_weg": "netwerk_storing", "net_poort_fouten": "netwerk_storing",
         "net_poe_weg": "netwerk_storing", "net_poe_budget": "netwerk_storing", "net_lus": "netwerk_storing", "net_vlan": "netwerk_beleid",
         "net_dubbel": "netwerk_beleid",
         # ext53: bewaking (kern/bewaking/detect.py)
         "bw_neer": "netwerk_storing", "bw_traag": "netwerk_storing", "bw_cert": "netwerk_storing", "bw_flap": "netwerk_storing",
         "bw_kwaliteit": "netwerk_storing",
         # ext56: configuratiebeheer (kern/configuratie/detect.py): een geschonden regel is beleid, geen incident
         "cfg_regel": "netwerk_beleid"}
ICOON = {"dga": "🎲", "nx_golf": "❓", "urlhaus_dns": "☣️", "tunnel": "🕳️", "beacon_dns": "📡", "beacon_pf": "📡", "smtp": "📧",
         "scan_uit": "🐛", "exfiltratie": "📤", "lateraal_fw": "↔️", "zen_dreiging": "🛡️", "nieuwe_app": "🆕", "cs_intern": "🛡️", "tor": "🧅",
         "mt_malware": "🧿", "mt_verdacht": "🧿",
         "phishing_dns": "🎣", "merk_phish": "🎣", "lookalike_dns": "👯", "c2_dns": "📡", "c2_ip": "📡", "malware_dns": "☣️",
         "kwetsbaar_wan": "🩹", "kwetsbaar_fw": "🩹", "exploit_poging": "💥", "kev_merk": "🏷️", "datalek": "💧", "onversleuteld": "🔓",
         "arp_spoof": "🎭", "ip_spoof": "🎭", "mail_spoof": "✉️", "lookalike": "👯",
         "net_nieuw_draadloos": "📶", "net_rol": "🧱", "net_ap_weg": "📴", "net_ap_herstart": "🔄", "net_rogue": "👿", "net_poort_onbekend": "🔌",
         "net_poort_weg": "🔌", "net_poort_fouten": "⚡", "net_poe_weg": "🔋", "net_poe_budget": "🔋", "net_lus": "🔁", "net_vlan": "🧱",
         "net_dubbel": "🔀", "bw_neer": "🔴", "bw_traag": "🐢", "bw_cert": "📜", "bw_flap": "〰️",
         "bw_kwaliteit": "📉", "cfg_regel": "🗂️"}
DNSBL = ("spamhaus.org", "spamcop.net", "surbl.org", "uribl.com", "sorbs.net", "barracudacentral.org", "mailspike.net", "dnswl.org",
         "sophosxl.net", "mcafee.com", "avqs.mcafee.com", "trendmicro.com", "e5.sk", "senderscore.com", "abuseat.org")
BT = {51413, 6881, 6882, 6883, 6884, 6885, 6886, 6887, 6888, 6889, 6969}
STIL = {1900, 5353, 137, 138, 5355, 3702, 67, 68, 123, 0, 7680, 1124}


class Detector:
    def __init__(self, c, c1, ts=None):
        self.c, self.c1 = c, c1
        self.ts = ts or kern.nu()
        self.app = kern.apparaten(c1)
        self.p2p = stroom.p2p_toestellen(c)
        self.bron = bewijs.Bron(c, c1, self.ts)
        self.labels = {r["sleutel"]: r["label"] for r in c.execute("SELECT sleutel, label FROM label WHERE soort='detectie'")}
        self.gevonden = []

    def naam(self, ip):
        return kern.toon(ip, self.app)

    def maak(self, soort, dev, doel, titel, uitleg, eigen_bewijs, ctx=None):
        claim = CLAIM.get(soort, "ruis")
        sleutel = f"{soort}:{dev}:{doel or ''}"[:200]
        # ext40: een detectie is één feit — haar eigen stukken zonder ref krijgen de ref van de detectie, dezelfde die toestel()
        # gebruikt als ze later als "andere detectie van dit toestel" terugkomt (dan telt ze niet dubbel in het incident)
        ref_d = bewijs.det_ref({"soort": soort, "dev": dev, "doel": doel, "sleutel": sleutel})
        for b in eigen_bewijs:
            if not b.get("ref"):
                b["ref"] = ref_d
        B = list(eigen_bewijs)
        andere = [d for d in self.bron.det.get(dev, []) if d["sleutel"] != sleutel and d["soort"] != soort]
        bewaar_det = self.bron.det.get(dev, [])
        self.bron.det[dev] = andere                   # een detectie telt niet als bewijs voor zichzelf
        try:
            if dev and kern.privaat(dev):
                B += self.bron.toestel(dev, claim)
            if doel and kern.is_ip(doel) and kern.publiek(doel):
                B += self.bron.extern(doel, claim)
            elif doel and "." in doel and not kern.is_ip(doel):
                B += self.bron.domein(doel, claim)
        finally:
            self.bron.det[dev] = bewaar_det
        B = bewijs.samenvoegen(B)
        v, _ = bewijs.vertrouwen(claim, B)
        e = bewijs.ernst(claim, dict(ctx or {}, server=self.bron.is_server(dev)))
        d = {"sleutel": sleutel, "soort": soort, "dev": dev, "doel": doel or "", "ernst": e, "vertrouwen": v,
             "titel": kern.clip(titel, 200), "uitleg": kern.clip(uitleg, 600), "bewijs": bewijs.nummer(B), "claim": claim,
             "graad": bewijs.graad(B)}
        self.gevonden.append(d)
        return d

    # -------------------------------------------------------------- DNS
    def dns(self):
        rows = self.c.execute("SELECT ts, dev, dom, typ, rcode FROM dns_q WHERE ts>=?", (self.ts - 3600,)).fetchall()
        if not rows:
            return
        per_dev = defaultdict(list)
        for r in rows:
            per_dev[r["dev"]].append(r)
        urlhaus = feeds.domeinen()
        for dev, rs in per_dev.items():
            basis_rc = defaultdict(set)
            for r in rs:
                basis_rc[bewijs.basis(r["dom"])].add(r["rcode"] or "")
            # DGA
            dga_doms = [b for b in basis_rc if dga.is_dga(b, self.c)]
            nx_dga = [b for b in dga_doms if "NXDOMAIN" in basis_rc[b]]
            ok_dga = [b for b in dga_doms if "NOERROR" in basis_rc[b] or "" in basis_rc[b]]
            if len(dga_doms) >= kern.EI("V3_DGA_MIN", 6) and len(nx_dga) >= 0.5 * len(dga_doms):
                vb = ", ".join(sorted(dga_doms)[:4])
                self.maak("dga", dev, "", f"{self.naam(dev)}: {len(dga_doms)} willekeurig ogende domeinen in 1 uur (DGA-patroon)",
                          f"{len(nx_dga)} daarvan bestaan niet (NXDOMAIN), typisch voor malware die zijn C2-server zoekt. Voorbeelden: {vb}."
                          + (f" Wel bestaand: {', '.join(ok_dga[:3])} — mogelijk de C2-server." if ok_dga else ""),
                          [bewijs.plus("dns", 2.5, f"{len(dga_doms)} DGA-achtige domeinen, {len(nx_dga)} NXDOMAIN (o.a. {vb})", ts=self.ts)])
            else:
                nx_alle = [b for b, rc in basis_rc.items() if "NXDOMAIN" in rc]
                if len(nx_alle) >= kern.EI("V3_NX_MIN", 25) and len(rs) >= 40 and len(nx_alle) >= 0.3 * len(basis_rc):
                    self.maak("nx_golf", dev, "", f"{self.naam(dev)}: {len(nx_alle)} niet-bestaande domeinen in 1 uur",
                              "Veel NXDOMAIN-antwoorden: een fout ingesteld programma of malware die domeinen probeert.",
                              [bewijs.plus("dns", 1.0, f"{len(nx_alle)} verschillende NXDOMAIN-domeinen in 1 uur")])
            # URLhaus
            for b in basis_rc:
                doms = [r["dom"] for r in rs if bewijs.basis(r["dom"]) == b]
                hit = next((d for d in [b] + doms if d in urlhaus and not _gedeeld(d)), None)
                if hit:
                    self.maak("urlhaus_dns", dev, hit, f"{self.naam(dev)} vroeg {hit} op (URLhaus: malware-verspreiding)",
                              "Dit domein staat op URLhaus (abuse.ch) als bron van malware-downloads.", [])
            # DNS-tunnel
            per_basis = defaultdict(lambda: {"sub": set(), "len": 0, "n": 0, "txt": 0})
            for r in rs:
                b = bewijs.basis(r["dom"])
                if b in dga.INFRA or b.endswith(DNSBL) or r["dom"] == b:
                    continue
                x = per_basis[b]
                sub = r["dom"][: -len(b) - 1]
                x["sub"].add(sub)
                x["len"] += len(sub.split(".")[0])
                x["n"] += 1
                x["txt"] += (r["typ"] or "") in ("TXT", "NULL", "ANY")
            for b, x in per_basis.items():
                gem = x["len"] / max(1, x["n"])
                if (len(x["sub"]) >= kern.EI("V3_TUNNEL_UNIEK", 150) and gem >= 20) or (x["txt"] >= 0.5 * x["n"] and len(x["sub"]) >= 40):
                    self.maak("tunnel", dev, b, f"{self.naam(dev)}: {len(x['sub'])} unieke subdomeinen van {b} in 1 uur (DNS-tunnel?)",
                              f"Gemiddeld {gem:.0f} tekens per label, {x['txt']} TXT-opvragingen: zo kan data via DNS naar buiten.",
                              [bewijs.plus("dns", 2.5, f"{len(x['sub'])} unieke subdomeinen, gem. {gem:.0f} tekens, {x['txt']}× TXT")])

    def dns_lerend(self):
        """De eerste dagen is elk domein 'nieuw': patronen die daarop steunen wachten tot de leerperiode voorbij is."""
        st = kern.mget(self.c, "dns_eerste") or 0
        if not st:
            r = self.c.execute("SELECT MIN(ts) FROM dns_q").fetchone()[0]
            if r:
                kern.mset(self.c, "dns_eerste", r)
                st = r
        return not st or self.ts < st + kern.EI("V3_DNS_LEER_DAGEN", 7) * 86400

    def dns_beacon(self):
        if self.dns_lerend():
            return
        rows = self.c.execute("SELECT dev, dom, ts FROM dns_q WHERE ts>=? ORDER BY dev, dom, ts", (self.ts - 6 * 3600,)).fetchall()
        groep, vorige = [], None
        for r in rows + [None]:
            k = (r["dev"], r["dom"]) if r else None
            if k != vorige and groep:
                self._beacon_reeks(vorige, groep)
                groep = []
            if r is None:
                break
            if not groep or r["ts"] - groep[-1] >= 2:
                groep.append(r["ts"])
            vorige = k

    def _beacon_reeks(self, k, tss):
        dev, dom = k
        if len(tss) < 8:
            return
        delta = [b - a for a, b in zip(tss, tss[1:])]
        med = kern.mediaan(delta)
        if not med or med < 30 or med > 3600:
            return
        mad = kern.mad(delta, med) or 0
        rcv = 1.4826 * mad / med
        if rcv > 0.2 or tss[-1] - tss[0] < 4 * med:
            return
        b = bewijs.basis(dom)
        if b in dga.INFRA or self.bron.eigen_dom.get(b) or dom.endswith(".arpa"):
            return
        di = self.bron.dom_info(dom) or {}
        if (di.get("ndevs") or 1) > 1 or (di.get("eerst") or self.ts) < self.ts - 7 * 86400:
            return
        self.maak("beacon_dns", dev, dom, f"{self.naam(dev)} vraagt {dom} op als een klok (elke ~{int(med)} s)",
                  f"{len(tss)} opvragingen in 6 uur met een vaste tussentijd (spreiding {rcv:.0%}); enkel dit toestel kent dit domein, "
                  f"sinds {kern.tijdstip(di.get('eerst'))}. Kan een update-check zijn, of malware die naar huis belt.",
                  [bewijs.plus("dns", 1.2, f"periodiek elke ~{int(med)} s ({len(tss)}×), alleen dit toestel, nieuw domein")])

    # -------------------------------------------------------------- verkeer (contact)
    def verkeer(self):
        c, ts = self.c, self.ts
        # SMTP naar buiten
        mail = {x.strip() for x in (kern.E("V3_MAILSERVERS", "") or "").split(",") if x.strip()}
        for r in c.execute("SELECT dev, COUNT(DISTINCT ip) AS ips, SUM(n) AS n, MAX(laatst) AS laatst, MIN(ip) AS vb FROM contact "
                           "WHERE poort=25 AND richting='uit' AND laatst>=? GROUP BY +dev", (ts - 24 * 3600,)):
            if r["dev"] in mail:
                continue
            self.maak("smtp", r["dev"], "", f"{self.naam(r['dev'])} verstuurt mail rechtstreeks (poort 25) naar {r['ips']} server(s)",
                      "Gewone toestellen versturen mail via hun provider (poort 587/465), nooit rechtstreeks op poort 25. "
                      "Dit is het klassieke patroon van een spambot. Is dit een eigen mailserver, zet hem dan in V3_MAILSERVERS.",
                      [bewijs.plus("pf", 2.0, f"{r['n']} metingen met SMTP naar {r['ips']} adres(sen), o.a. {r['vb']}", ts=r["laatst"])])
        # scan naar internet (worm): veel nieuwe bestemmingen op dezelfde poort
        for r in c.execute("SELECT dev, poort, COUNT(DISTINCT ip) AS ips FROM contact WHERE richting='uit' AND eerst>=? GROUP BY dev, poort "
                           "HAVING ips>=?", (ts - 1800, kern.EI("V3_SCAN_UIT", 40))):
            p = r["poort"] or 0
            if p in (80, 443, 53, 853, 123, 8080, 8443) or p in BT or (r["dev"] in self.p2p and p >= 1024) or 3478 <= p <= 3481:
                continue
            self.maak("scan_uit", r["dev"], str(p), f"{self.naam(r['dev'])} maakte verbinding met {r['ips']} nieuwe internetadressen op poort {p} (30 min)",
                      "Veel verschillende bestemmingen op dezelfde poort = scannen, zoals een worm of botnet (Mirai) doet.",
                      [bewijs.plus("pf", 2.5, f"{r['ips']} nieuwe bestemmingen op poort {p} in 30 min")])
        # Tor
        for r in c.execute("SELECT dev, COUNT(DISTINCT ip) AS ips, MAX(laatst) AS laatst, SUM(poort<>9001) AS zeker FROM contact WHERE richting='uit' "
                           "AND proto='tcp' AND poort IN (9001, 9030, 9050, 9150) AND laatst>=? GROUP BY dev HAVING ips>=2 OR zeker>0", (ts - 24 * 3600,)):
            if r["dev"] in self.p2p:
                continue
            self.maak("tor", r["dev"], "", f"{self.naam(r['dev'])} praat met {r['ips']} Tor-knooppunt(en)",
                      "Tor-poorten (9001/9030/9050): een Tor-browser, of malware die zich via Tor verbergt.",
                      [bewijs.plus("pf", 1.0, f"verbindingen naar Tor-poorten ({r['ips']} adressen)", ts=r["laatst"])])
        # 'altijd verbonden' met een zeldzame, nieuwe bestemming
        n24 = c.execute("SELECT COUNT(*) FROM steekproef WHERE ts>=? AND fout IS NULL", (ts - 24 * 3600,)).fetchone()[0] or 0
        if n24 >= 36:
            for r in c.execute("""SELECT dev, ip, poort, n, up, down, eerst, asn FROM contact WHERE richting='uit' AND laatst>=? AND eerst>=?
                                  AND n>=? AND (SELECT COUNT(DISTINCT dev) FROM contact c2 WHERE c2.ip=contact.ip)=1""",
                               (ts - 3600, ts - 3 * 86400, int(0.6 * n24))):
                if r["dev"] in self.p2p or (r["asn"] in bewijs.GROTE_AS) or self.bron.eigen(r["ip"]) or r["poort"] in (5223, 5228, 5229, 5230):
                    continue
                if ((r["up"] or 0) + (r["down"] or 0)) / max(1, r["n"]) > 200000:
                    continue
                self.maak("beacon_pf", r["dev"], r["ip"], f"{self.naam(r['dev'])} is voortdurend verbonden met {r['ip']}:{r['poort']}",
                          f"In {r['n']} van de {n24} metingen (24 u) een verbinding, weinig data per keer, en enkel dit toestel praat ermee "
                          f"(sinds {kern.tijdstip(r['eerst'])}). Patroon van een keep-alive/C2-kanaal; kan ook een app-cloud zijn.",
                          [bewijs.plus("pf", 1.0, f"in {r['n']}/{n24} metingen verbonden, zeldzame bestemming")])

    def exfiltratie(self):
        c, ts = self.c, self.ts
        d, u = kern.dag(ts), kern.uur(ts)
        uren = [(d, u), (kern.dag(ts - 3600), kern.uur(ts - 3600))]
        for dag_, uur_ in uren:
            for r in c.execute("SELECT dev, up FROM dev_uur WHERE dag=? AND uur=? AND up>=?", (dag_, uur_, kern.EF("V3_EXFIL_MB", 50) * 1e6)):
                dev = r["dev"]
                hist = [x[0] for x in c.execute("SELECT up FROM dev_uur WHERE dev=? AND dag>=? AND NOT (dag=? AND uur=?)",
                                                (dev, kern.dag_plus(d, -7), dag_, uur_))]
                if len(hist) < 24:
                    continue
                med = kern.mediaan(hist) or 0
                mad = kern.mad(hist, med) or 0
                if r["up"] < med + 8 * max(mad, 1e6) or r["up"] < 3 * med:
                    continue
                # de bestemmingen van dát uur; `contact` telt over de hele bewaartijd en wijst dus de grootste ooit aan
                doelen = [dict(x) for x in c.execute("SELECT ip, poort, up, land, asn FROM contact_uur WHERE dev=? AND dag=? AND uur=? ORDER BY up DESC",
                                                     (dev, dag_, uur_))]
                eigen = sum(x["up"] for x in doelen if self.bron.eigen(x["ip"]))
                rest = r["up"] - eigen
                if eigen and (rest < kern.EF("V3_EXFIL_MB", 50) * 1e6 or rest < 3 * med):
                    continue                      # de piek ging naar eigen infrastructuur
                titel = f"{self.naam(dev)} uploadde {kern.fmt_bytes(r['up'])} in één uur (normaal {kern.fmt_bytes(med)})"
                top = next((x for x in doelen if not self.bron.eigen(x["ip"])), None)
                if not top:
                    self.maak("exfiltratie", dev, "", titel,
                              "De bestemming van dit uur is niet gemeten. Kan een back-up of upload zijn — of gegevens die weggesluisd worden.",
                              [bewijs.plus("pf", 0.8, f"{kern.fmt_bytes(r['up'])} upload in 1 uur (mediaan {kern.fmt_bytes(med)}), bestemming niet gemeten")])
                    continue
                zeldzaam = c.execute("SELECT COUNT(DISTINCT dev) FROM contact WHERE ip=?", (top["ip"],)).fetchone()[0] <= 1
                groot = top["asn"] in bewijs.GROTE_AS
                if groot and not zeldzaam:
                    continue
                wie = f"Grootste bestemming in dat uur ({kern.fmt_bytes(top['up'])}): "
                self.maak("exfiltratie", dev, top["ip"], titel,
                          f"{wie}{top['ip']}:{top['poort']} ({geo.naam(top['land']) if top['land'] else '?'}"
                          f"{', AS' + str(top['asn']) if top['asn'] else ''}){', een zeldzame bestemming' if zeldzaam else ''}. "
                          "Kan een back-up of upload zijn — of gegevens die weggesluisd worden.",
                          [bewijs.plus("pf", 1.6 if zeldzaam and not groot else 0.8,
                                       f"{kern.fmt_bytes(r['up'])} upload in 1 uur (mediaan {kern.fmt_bytes(med)}), "
                                       f"waarvan {kern.fmt_bytes(top['up'])} naar {top['ip']}")])

    def lateraal(self):
        c, ts = self.c, self.ts
        per = defaultdict(lambda: {"dst": set(), "poorten": set(), "n": 0, "laatst": 0})
        for r in c.execute("SELECT src, dst, dport, n, laatst FROM fw_log WHERE actie='block' AND uur>=?", (ts - 2 * 3600 - 3599,)):
            if not (kern.privaat(r["src"] or "") and kern.privaat(r["dst"] or "")) or (r["dport"] or 0) in STIL:
                continue
            if (r["dst"] or "").endswith(".255"):
                continue
            x = per[r["src"]]
            x["dst"].add(r["dst"]); x["poorten"].add(r["dport"]); x["n"] += r["n"] or 0; x["laatst"] = max(x["laatst"], r["laatst"] or 0)
        for src, x in per.items():
            gevoelig = sorted(p for p in x["poorten"] if p in bewijs.GEVOELIG)
            if len(x["dst"]) >= 4 or (x["n"] >= 20 and gevoelig):
                self.maak("lateraal_fw", src, "", f"{self.naam(src)}: {x['n']} geblokkeerde pogingen naar {len(x['dst'])} interne adressen",
                          f"Poorten: {', '.join(str(p) for p in sorted(x['poorten'])[:8])}. De firewall hield ze tegen; zo'n patroon past bij "
                          "een besmet toestel dat het netwerk verkent." + (f" Gevoelige poorten: {', '.join(map(str, gevoelig))}." if gevoelig else ""),
                          [bewijs.plus("fwlog", 1.5, f"{x['n']} geblokkeerde pogingen naar {len(x['dst'])} interne adressen", ts=x["laatst"])],
                          {"tegengehouden": True})

    def zenarmor(self):
        for r in self.c.execute("SELECT dev, dst, host, cat, app, blok, SUM(n) AS n, MAX(laatst) AS laatst FROM zen_rec WHERE dreiging=1 AND laatst>=? "
                                "GROUP BY dev, dst, host", (self.ts - 24 * 3600,)):
            doel = r["host"] or r["dst"]
            self.maak("zen_dreiging", r["dev"], doel, f"Zenarmor: {self.naam(r['dev'])} → {doel} ({r['cat'] or 'dreiging'})"
                      + (" — geblokkeerd" if r["blok"] else ""),
                      f"Zenarmor rekent deze bestemming tot '{r['cat'] or 'dreiging'}'{(' (app ' + r['app'] + ')') if r['app'] else ''}; {r['n']}× gezien.",
                      [bewijs.plus("zenarmor", 2.5, f"Zenarmor: {r['cat'] or 'dreiging'} ({doel})", ts=r["laatst"], hard=True)],
                      {"tegengehouden": bool(r["blok"])})

    def apps(self):
        for r in self.c.execute("SELECT ts, data FROM gebeurtenis WHERE soort='app_nieuw' AND ts>=?", (self.ts - 24 * 3600,)):
            try:
                d = json.loads(r["data"] or "{}")
            except Exception:
                continue
            if d.get("app") in appid.RISICO_APP and d.get("dev"):
                self.maak("nieuwe_app", d["dev"], d["app"], f"{self.naam(d['dev'])} gebruikt voor het eerst {d['app']}",
                          "Een nieuwe, gevoelige dienst voor dit toestel (beheer op afstand, bestandsdeling, mail of anonimisering).",
                          [bewijs.plus("pf", 0.8, f"eerste keer {d['app']} ({kern.tijdstip(r['ts'])})", ts=r["ts"])])

    def crowdsec(self):
        # brute force en poortscans zijn sterk; HTTP-scenario's (probing, crawl, bad user-agent) slaan bij eigen servers vaak vals aan
        # alleen echte detecties van CrowdSec zelf: geen gespiegelde beslissingen (id 'd:…'), geen handmatige of lijst-bans (cirkelredenering)
        for r in self.c.execute("SELECT ip, scenario, MAX(ts) AS ts, COUNT(*) AS n FROM cs_alert WHERE ts>=? AND eigen=0 AND id LIKE 'a:%' "
                                "AND beslissing LIKE 'alert:lokaal%' GROUP BY ip, scenario", (self.ts - 24 * 3600,)):
            if kern.privaat(r["ip"] or ""):
                sc = (r["scenario"] or "").lower()
                w = 1.2 if re.search(r"http|crawl|user-agent|bad-user|probing|sensitive", sc) else 2.0
                self.maak("cs_intern", r["ip"], r["scenario"], f"CrowdSec: {self.naam(r['ip'])} — {r['scenario']}",
                          "CrowdSec herkende dit gedrag bij een intern toestel (bv. brute force of scannen)."
                          + (" HTTP-scenario's slaan bij eigen servers (bv. Home Assistant, Plex) soms vals aan." if w < 2 else ""),
                          [bewijs.plus("crowdsec_lokaal", w, f"CrowdSec-scenario {r['scenario']} ({r['n']}×)", ts=r["ts"])])

    def maltrail(self):
        """Maltrail-meldingen met een eigen toestel als bron (24 u): malware/C2-trails altijd; heuristiek ('potential', 'suspicious')
        en reputatie ('known attacker', 'mass scanner') alleen bij ≥ 3 verschillende trails en niet voor een P2P-toestel."""
        per = defaultdict(list)
        for r in self.c.execute("SELECT src, dst, dport, proto, ttype, trail, info, ref, SUM(n) AS n, MIN(eerst) AS eerst, MAX(laatst) AS laatst, "
                                "MAX(f2b) AS f2b FROM mt_event WHERE laatst>=? GROUP BY src, dst, trail", (self.ts - 24 * 3600,)):
            if kern.privaat(r["src"] or "") and r["trail"]:
                per[r["src"]].append(dict(r))
        for dev, ev in per.items():
            zwaar = [(bewijs.mt_gewicht(e), e) for e in ev]
            p2p_achtig = dev in self.p2p or self.c.execute(
                "SELECT COUNT(DISTINCT ip) FROM contact WHERE dev=? AND richting='uit' AND laatst>=?", (dev, self.ts - 86400)).fetchone()[0] \
                >= kern.EI("P2P_MIN_PEERS", 25)
            for (w, soort, hard), e in zwaar:
                if soort == "malware":
                    self.maak("mt_malware", dev, e["trail"], f"Maltrail: {self.naam(dev)} → {e['trail']} ({e['info']})",
                              f"Maltrail herkende '{e['trail']}' als {e['info']}{' (' + e['ref'] + ')' if e.get('ref') else ''}: "
                              f"{e['n']}× vanaf dit toestel, laatst {kern.tijdstip(e['laatst'])}. Een malware- of C2-trail is een sterke aanwijzing "
                              "voor een besmetting.", [bewijs.mt_bewijs(e, self.naam(dev))])
            licht = [e for (w, soort, hard), e in zwaar if soort == "verdacht" or (soort == "reputatie" and not p2p_achtig)]
            trails = sorted({e["trail"] for e in licht})
            if len(trails) >= 3:
                e0 = max(licht, key=lambda e: e["n"] or 0)
                self.maak("mt_verdacht", dev, "", f"Maltrail: {self.naam(dev)} contacteerde {len(trails)} verdachte bestemmingen",
                          "Bestemmingen met een slechte reputatie of een verdacht patroon: " + ", ".join(f"{t}" for t in trails[:5])
                          + ". Elk afzonderlijk is zwak bewijs; samen kan het op adware of een besmetting wijzen.",
                          [bewijs.mt_bewijs(e0, self.naam(dev), 0.8)] + [bewijs.plus("maltrail", 0.6, f"Maltrail: {len(trails)} verschillende verdachte trails in 24 u")])

    # -------------------------------------------------------------- alles
    def alles(self):
        stappen = {}
        for naam, fn in (("dns", self.dns), ("dns_beacon", self.dns_beacon), ("verkeer", self.verkeer), ("exfiltratie", self.exfiltratie),
                         ("lateraal", self.lateraal), ("zenarmor", self.zenarmor), ("apps", self.apps), ("crowdsec", self.crowdsec),
                         ("maltrail", self.maltrail)):
            n0 = len(self.gevonden)
            try:
                fn()
                stappen[naam] = len(self.gevonden) - n0
            except Exception as ex:
                stappen[naam] = f"fout: {ex!r}"[:160]
                kern.log(f"patroon {naam}:", repr(ex))
        return stappen


def bewaar(c, dets, ts=None):
    ts = ts or kern.nu()
    labels = {r["sleutel"]: r["label"] for r in c.execute("SELECT sleutel, label FROM label WHERE soort='detectie'")}
    nieuw = []
    for d in dets:
        r = c.execute("SELECT status, n FROM detectie WHERE sleutel=?", (d["sleutel"],)).fetchone()
        status_ = "normaal" if labels.get(d["sleutel"]) == "normaal" else (r["status"] if r and r["status"] in ("normaal",) else "open")
        if r is None:
            c.execute("INSERT INTO detectie(sleutel, soort, dev, doel, ernst, vertrouwen, titel, uitleg, bewijs, eerst, laatst, n, status) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?)",
                      (d["sleutel"], d["soort"], d["dev"], d["doel"], d["ernst"], d["vertrouwen"], d["titel"], d["uitleg"], kern.jd(d["bewijs"]),
                       ts, ts, status_))
            if status_ == "open":
                nieuw.append(d)
                kern.gebeurtenis(c, "detectie", f"{d['sleutel']}|{kern.dag(ts)}", f"{ICOON.get(d['soort'], '🧬')} {d['titel']}",
                                 {"dev": d["dev"], "soort": d["soort"], "sleutel": d["sleutel"]}, ts)
        else:
            c.execute("UPDATE detectie SET ernst=?, vertrouwen=?, titel=?, uitleg=?, bewijs=?, laatst=?, n=n+1, status=? WHERE sleutel=?",
                      (d["ernst"], d["vertrouwen"], d["titel"], d["uitleg"], kern.jd(d["bewijs"]), ts, status_, d["sleutel"]))
    c.commit()
    return nieuw


def bereken(c, c1):
    D = Detector(c, c1)
    stappen = D.alles()
    nieuw = bewaar(c, D.gevonden, D.ts)
    return {"detecties": len(D.gevonden), "nieuw": len(nieuw), "stappen": stappen}


def lijst(c, c1=None, dagen=7, ook_normaal=False):
    app = kern.apparaten(c1)
    q = "SELECT * FROM detectie WHERE laatst>=?" + ("" if ook_normaal else " AND status='open'") + " ORDER BY ernst*vertrouwen DESC, laatst DESC"
    out = []
    for r in c.execute(q, (kern.nu() - dagen * 86400,)):
        x = dict(r)
        x["bewijs"] = json.loads(x["bewijs"] or "[]")
        x["naam"] = kern.kortnaam(x["dev"], app) if x["dev"] else ""
        x["icoon"] = ICOON.get(x["soort"], "🧬")
        x["prio"] = bewijs.prio(x["ernst"] or 0, x["vertrouwen"] or 0)
        x["claim"] = CLAIM.get(x["soort"], "ruis")
        x["graad"] = bewijs.graad(x["bewijs"])
        out.append(x)
    return out
