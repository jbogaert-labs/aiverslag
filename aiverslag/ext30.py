# ext30: 🔏 Domein & certificaten bewaken (je eigen domeinen, DOMEINEN)
#  - Certificate Transparency (crt.sh): elk nieuw certificaat dat ergens ter wereld voor jouw domein wordt uitgegeven;
#    een uitgever die je niet kent (niet Let's Encrypt/ZeroSSL/...) = mogelijke misbruik/kaping
#  - TLS-controle van al je (sub)domeinen: vervaldatum, geldigheid, naam klopt; waarschuwing 14 / 3 dagen vooraf
#  - DNS-records via publieke DNS (1.1.1.1 en 8.8.8.8): A, AAAA, MX, NS, TXT, CAA en _dmarc; elke wijziging wordt gemeld,
#    NS-wijziging = hoog (domeinkaping); A-record dat niet naar je WAN-IP wijst = melding
#  - domeinvervaldatum via RDAP (als de registry die geeft)
#  Instellen (optioneel) in /etc/aiverslag.env:  DOMEINEN=example.org   CERT_UITGEVERS=Let's Encrypt,ZeroSSL,Google Trust Services
# Laden:  onderaan collect.py (na ext29): import ext30; ext30.install(sys.modules[__name__])
#         onderaan app.py (na ext29):     import ext30; ext30.routes(app, guard)
import os, json, time, ssl, socket, datetime
from kern import komma_uit
import requests

E = os.environ.get
C = None
DOMS = [d.strip().lower() for d in E("DOMEINEN", "").split(",") if d.strip()]
OK_ISSUERS = [x.strip().lower() for x in E("CERT_UITGEVERS", "Let's Encrypt,ZeroSSL,Google Trust Services,Sectigo,DigiCert,Cloudflare").split(",") if x.strip()]
CHECK_H = komma_uit("DOMEIN_H", 12)
RES = ["1.1.1.1", "8.8.8.8"]
RTYPES = ["A", "AAAA", "MX", "NS", "TXT", "CAA"]


def dns(name, rtype):
    try:
        import dns.resolver
        r = dns.resolver.Resolver(configure=False); r.nameservers = RES; r.lifetime = 6
        try: return sorted(str(x).rstrip(".").lower() if rtype != "TXT" else str(x) for x in r.resolve(name, rtype))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN): return []
    except ImportError:
        try:   # zonder dnspython: DNS-over-HTTPS bij Cloudflare
            j = requests.get("https://cloudflare-dns.com/dns-query", params={"name": name, "type": rtype}, headers={"accept": "application/dns-json"}, timeout=8).json()
            return sorted(str(a.get("data", "")).rstrip(".").lower() if rtype != "TXT" else str(a.get("data", "")) for a in j.get("Answer") or [])
        except Exception: return None
    except Exception: return None


def ct_hosts(dom):
    """Certificate Transparency: [{id, naam, uitgever, van, tot}] (laatste 200)"""
    r = requests.get("https://crt.sh/", params={"q": f"%.{dom}", "output": "json", "exclude": "expired"}, timeout=40)
    r.raise_for_status()
    out = []
    for x in r.json()[:400]:
        for n in str(x.get("name_value", "")).split("\n"):
            out.append({"id": x.get("id"), "naam": n.strip().lower().lstrip("*."), "uitgever": str(x.get("issuer_name", "")), "van": x.get("not_before"), "tot": x.get("not_after")})
    return out


def tls(host, port=443):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=6) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                c = t.getpeercert()
        end = datetime.datetime.strptime(c["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
        iss = dict(x[0] for x in c.get("issuer", ())).get("organizationName", "?")
        return {"ok": True, "tot": int(end.timestamp()), "uitgever": iss}
    except ssl.SSLCertVerificationError as ex: return {"ok": False, "fout": f"ongeldig certificaat: {ex.verify_message}"}
    except Exception as ex: return {"ok": None, "fout": f"{type(ex).__name__}: {str(ex)[:80]}"}


def rdap(dom):
    try:
        j = requests.get(f"https://rdap.org/domain/{dom}", timeout=15).json()
        for e in j.get("events") or []:
            if e.get("eventAction") == "expiration": return e.get("eventDate")
    except Exception: pass
    return None


def col_domein(c, since):
    now = int(time.time()); out = []
    try: st = json.loads(C.getmeta(c, "dom_state") or "{}")
    except Exception: st = {}
    fresh = now - st.get("ts", 0) < CHECK_H * 3600
    try:
        import ext23; wan = set(ext23.wan_ips())
    except Exception: wan = set()
    for dom in DOMS:
        d = st.setdefault(dom, {"dns": {}, "ct": [], "hosts": [], "tls": {}})
        if not fresh:
            # 1. DNS
            new = {}
            for name in (dom, f"_dmarc.{dom}", f"www.{dom}"):
                for t in (RTYPES if name == dom else ["TXT"] if name.startswith("_dmarc") else ["A", "CNAME"]):
                    v = dns(name, t)
                    if v is not None: new[f"{name} {t}"] = v
            for k, v in new.items():
                old = d["dns"].get(k)
                if old is not None and old != v:
                    t = k.split()[-1]
                    sev = "hoog" if t in ("NS", "CAA") else ("laag" if t in ("A", "AAAA") and set(v) & wan else "midden")
                    out.append(C.F(f"dom:dns:{k.replace(' ', ':')}:{now // 3600}", sev, f"DNS-record gewijzigd: {k}",
                                   f"Was: {', '.join(old) or '(leeg)'}. Nu: {', '.join(v) or '(leeg)'}." + (" Een NS-wijziging betekent dat iemand anders je domein kan beheren." if t == "NS" else "")
                                   + (" Wijst naar je huidige WAN-IP (dynamisch IP gewijzigd?)." if sev == "laag" else ""), 1,
                                   actie="Deed jij dit (of je DNS-provider)? Zo niet: log meteen in bij je registrar, wijzig het wachtwoord en zet 2FA aan."))
            d["dns"] = {**d["dns"], **new}
            # 2. Certificate Transparency
            try:
                L = ct_hosts(dom); known = set(d["ct"])
                newc = [x for x in L if x["id"] not in known]
                if d["ct"]:
                    for x in {x["id"]: x for x in newc}.values():
                        iss = x["uitgever"].lower(); okiss = any(o in iss for o in OK_ISSUERS)
                        out.append(C.F(f"dom:ct:{x['id']}", "laag" if okiss else "hoog", f"Nieuw certificaat voor {x['naam']} ({'gekende' if okiss else 'ONBEKENDE'} uitgever)",
                                       f"Uitgegeven door {x['uitgever'][:120]}, geldig {x['van']} → {x['tot']}." +
                                       ("" if okiss else " Een onbekende uitgever kan betekenen dat iemand anders een certificaat voor jouw domein kreeg (kaping/phishing)."), 1,
                                       actie=None if okiss else "Ga na wie dit aanvroeg; zet een CAA-record dat alleen jouw uitgever toelaat."))
                d["ct"] = sorted({x["id"] for x in L})[-600:]
                d["hosts"] = sorted({x["naam"] for x in L if x["naam"].endswith(dom)})[:60]
            except Exception as ex: C.ERRORS.append(f"crt.sh {dom}: {ex!r}"[:90])
            # 3. TLS per host
            d["tls"] = {h: tls(h) for h in (d["hosts"] or [dom])[:25]}
            d["vervalt"] = rdap(dom)
        # meldingen op basis van de (bewaarde) toestand
        for h, r in d["tls"].items():
            if r.get("ok") is False:
                out.append(C.F(f"dom:tls:{h}", "hoog", f"Ongeldig certificaat op {h}", r.get("fout", ""), 1, actie="Controleer de proxy host in NPM (certificaat vernieuwen of juiste host)."))
            elif r.get("ok") and r["tot"] - now < 14 * 86400:
                days = (r["tot"] - now) / 86400
                out.append(C.F(f"dom:tls:{h}", "hoog" if days < 3 else "midden", f"Certificaat van {h} vervalt over {max(0, days):.0f} dag(en)",
                               f"Uitgever {r['uitgever']}, geldig tot {time.strftime('%d/%m/%Y', time.localtime(r['tot']))}. Let's Encrypt vernieuwt normaal 30 dagen vooraf: dan loopt er iets mis.", 1,
                               actie="NPM > SSL Certificates: vernieuwen en de log bekijken (DNS-challenge/poort 80 bereikbaar?)."))
        a = d["dns"].get(f"{dom} A") or []
        if a and wan and not set(a) & wan:
            out.append(C.F(f"dom:wan:{dom}", "midden", f"{dom} wijst naar {', '.join(a)}, niet naar je WAN-IP ({', '.join(sorted(wan))})",
                           "Als je diensten via je eigen verbinding aanbiedt, zijn ze dan onbereikbaar of wijzen ze naar iemand anders.", 1,
                           actie="Klopt je dynamische DNS-update? Of host je bewust elders (Cloudflare-proxy)? Dan mag je dit als normaal markeren."))
        if d.get("vervalt"):
            try:
                ts = datetime.datetime.fromisoformat(d["vervalt"].replace("Z", "+00:00")).timestamp()
                if ts - now < 30 * 86400:
                    out.append(C.F(f"dom:verloopt:{dom}", "hoog" if ts - now < 7 * 86400 else "midden", f"Domein {dom} vervalt op {time.strftime('%d/%m/%Y', time.localtime(ts))}",
                                   "Verlengt je registrar automatisch? Een vervallen domein kan door iemand anders opgekocht worden.", 1))
            except Exception: pass
        ok = [h for h, r in d["tls"].items() if r.get("ok")]
        soon = min([r["tot"] for r in d["tls"].values() if r.get("ok")] or [0])
        out.append(C.F(f"ov:dom:{dom}", "laag", f"{dom}: {len(d['hosts'])} hostnamen, {len(ok)} met geldig certificaat",
                       f"Eerstvolgende vervaldatum: {time.strftime('%d/%m/%Y', time.localtime(soon)) if soon else '-'}. NS: {', '.join(d['dns'].get(f'{dom} NS') or ['?'])}. "
                       f"A: {', '.join(d['dns'].get(f'{dom} A') or ['?'])}. MX: {', '.join(d['dns'].get(f'{dom} MX') or ['-'])}. "
                       f"CAA: {', '.join(d['dns'].get(f'{dom} CAA') or ['geen'])}. Domein vervalt: {d.get('vervalt') or 'onbekend'}."))
        if not d["dns"].get(f"{dom} CAA") and d["dns"]:
            out.append(C.F(f"dom:caa:{dom}", "laag", f"{dom} heeft geen CAA-record",
                           "Met een CAA-record bepaal je welke uitgevers certificaten voor jouw domein mogen maken (bv. alleen Let's Encrypt).", 1,
                           actie=f"Voeg bij je DNS-provider toe: {dom} CAA 0 issue \"letsencrypt.org\""))
    if not fresh: st["ts"] = now
    C.setmeta(c, "dom_state", json.dumps(st)); c.commit()
    return out


def install(mod):
    global C
    if C is not None: return
    C = mod
    import ext, triage  # noqa: F401
    new = {}
    for k, v in C.CATS.items():
        new[k] = v
        if k == "dreiging": new["domein"] = "Domein & certificaten"
    if "domein" not in new: new["domein"] = "Domein & certificaten"
    C.CATS.clear(); C.CATS.update(new)
    C.COLL["domein"] = C._wrap("domein", col_domein)
    try:
        import ext7; C.COLL["domein"] = ext7.timed("verzamelen domein", C.COLL["domein"])
    except Exception: pass
    try:
        import ext20; f0 = C.COLL["domein"]; C.COLL["domein"] = lambda c, s: ext20.apply_facts("domein", f0(c, s), c)
    except Exception: pass
    # prefixen (STATE_PREFIX, DIRECT, KEEP): sinds ext52 in collect.py, ext.py en triage.py
    try:
        import ext17
        if not any(r[0] == "domein" for r in ext17.RULES):
            ext17.RULES.insert(3, ("domein", "Domeinkaping: NS/CAA gewijzigd of certificaat van onbekende uitgever", "ramp", ("dom:dns", "dom:ct")))
            ext17.DEFAULT["rules"]["domein"] = True
    except Exception: pass


def routes(app, guard):
    import collect
    install(collect)
    try:
        import ext19
        def t_dom():
            c = collect.db()
            try: st = json.loads(collect.getmeta(c, "dom_state") or "{}")
            finally: c.close()
            if not st.get("ts"): return ext19.LATER, "nog niet gecontroleerd (gebeurt bij de volgende analyse)", ""
            bad = [h for d in DOMS for h, r in (st.get(d) or {}).get("tls", {}).items() if r.get("ok") is False]
            return ("let op" if bad else "ok"), f"{', '.join(DOMS)}: laatste controle {time.strftime('%d/%m %H:%M', time.localtime(st['ts']))}" + \
                   (f"; probleem met: {', '.join(bad[:5])}" if bad else ""), ""
        if not any(n == "Domein & certificaten" for _, n, _ in ext19.CHECKS): ext19.CHECKS.append(("Extra", "Domein & certificaten", t_dom))
    except Exception: pass
