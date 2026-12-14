# v3/beleid.py — 🧱 beleidsvoorstellen (next-gen firewall: micro-segmentatie en uitgaand filteren).
#  Elk voorstel: waarom (gemeten bewijs), hoe (exacte OPNsense-stappen) en voor welke toestellen. v3 voert niets uit:
#  de API-sleutel is alleen-lezen en de keuze blijft bij jou. "Negeren" bewaart het in de label-tabel.
import json, re
from collections import defaultdict

from v2 import kern, geo, stroom, feeds
from . import appid, bewijs

IOT_RE = re.compile(r"\b(tv|cast|chromecast|cam|camera|p1|esp|shelly|sonos|hue|printer|tuya|tapo|plug|thermostat|nest|alexa|echo|"
                    r"iot|meter|vacuum|roborock|ring|doorbell|speaker|lg|samsung|bravia|roku|firestick)\b", re.I)


def _negeer(c):
    return {r["sleutel"] for r in c.execute("SELECT sleutel FROM label WHERE soort='beleid' AND label='negeer'")}


def voorstellen(c, c1, topo=None):
    ts = kern.nu()
    app = kern.apparaten(c1)
    p2p = stroom.p2p_toestellen(c)
    uit = _negeer(c)
    V = []

    def voorstel(vid, titel, waarom, hoe, ernst="laag", toestellen=(), bron="", dringend=0):
        if vid in uit:
            return
        V.append({"id": vid, "titel": titel, "waarom": waarom, "hoe": hoe, "ernst": ernst, "dringend": dringend,
                  "toestellen": [kern.toon(t, app) for t in toestellen][:12], "bron": bron})

    # 1) DNS afdwingen
    dnsx = defaultdict(set)
    for r in c.execute("SELECT dev, server, soort FROM dns_ext WHERE laatst>=?", (ts - 7 * 86400,)):
        dnsx[r["dev"]].add(f"{r['server']} ({r['soort'].upper()})")
    if dnsx:
        voorstel("dns-afdwingen", f"DNS afdwingen voor {len(dnsx)} toestel(len)",
                 "Deze toestellen gebruiken een eigen DNS-server en ontsnappen zo aan je Unbound-blocklists en aan de DNS-analyse "
                 f"(DGA, tunnels, beacons): {', '.join(kern.kortnaam(d, app) + ' → ' + sorted(s)[0] for d, s in list(dnsx.items())[:4])}.",
                 ["Firewall › NAT › Port Forward › +: interface = je LAN/VLAN's, protocol TCP/UDP, bestemming = 'This Firewall' NIET (vink 'Invert' aan), poort 53.",
                  "Redirect target IP 127.0.0.1, poort 53; beschrijving 'DNS afdwingen'.",
                  "Firewall › Rules › (VLAN) › +: block TCP/UDP naar any poort 853 (DNS-over-TLS).",
                  "Optioneel: alias met DoH-servers (1.1.1.1, 8.8.8.8, 9.9.9.9 …) en TCP 443 daarheen blokkeren; Android 'Privé-DNS' op Automatisch zetten."],
                 "laag", list(dnsx), "verkeersmetingen")

    # 2) SMTP naar buiten blokkeren
    smtp = [r[0] for r in c.execute("SELECT DISTINCT dev FROM contact WHERE poort=25 AND richting='uit' AND laatst>=?", (ts - 14 * 86400,))]
    mail = {x.strip() for x in (kern.E("V3_MAILSERVERS", "") or "").split(",") if x.strip()}
    smtp = [d for d in smtp if d not in mail]
    voorstel("smtp-blok", "Uitgaand SMTP (poort 25) blokkeren" + (f" — {len(smtp)} toestel(len) gebruiken het" if smtp else ""),
             ("Gewone toestellen sturen mail via hun provider (587/465). Poort 25 naar buiten is vooral nuttig voor spambots. "
              + (f"Nu gezien bij: {', '.join(kern.kortnaam(d, app) for d in smtp[:5])}." if smtp else "Geen enkel toestel gebruikte het de voorbije 14 dagen: veilig dicht te zetten.")),
             ["Firewall › Rules › Floating (of per VLAN) › +: block, direction out, interface WAN, protocol TCP, bestemmingspoort 25.",
              "Uitzondering nodig voor een eigen mailserver? Zet die regel erboven met 'pass' voor dat ene adres."],
             "midden" if smtp else "laag", smtp, "verkeersmetingen")

    # 3) IoT beperken tot gekende netwerken
    d14 = kern.dag_plus(kern.dag(), -13)
    meetdagen = {r[0]: r[1] for r in c.execute("SELECT dev, COUNT(DISTINCT dag) FROM app_dag WHERE dag>=? GROUP BY dev", (d14,))}
    for dev, ndag in meetdagen.items():
        if ndag < 7 or dev in p2p:
            continue
        d = app.get(dev) or {}
        tekst = f"{d.get('naam', '')} {d.get('alias', '')} {d.get('vendor', '')} {d.get('intf', '')}"
        if not IOT_RE.search(tekst) and "iot" not in (topo.netnaam(dev).lower() if topo else ""):
            continue
        asns = [dict(r) for r in c.execute("SELECT asn, MIN(ip) AS vb, COUNT(DISTINCT ip) AS ips, SUM(up+down) AS b, MIN(eerst) AS eerst, "
                                           "GROUP_CONCAT(DISTINCT ip) AS alle FROM contact WHERE dev=? AND richting='uit' AND laatst>=? AND asn IS NOT NULL "
                                           "GROUP BY asn ORDER BY b DESC", (dev, ts - 14 * 86400))]
        if not asns:
            continue
        # nooit een netwerk op de allowlist zetten dat pas recent opdook of waar een lijst-IP in zit (bv. de C2-server van een besmetting)
        goed, weg = [], []
        for a in asns:
            n = appid.ASN_APP.get(a["asn"])
            if not n:
                g = geo.asn(a["vb"])
                n = g[1] if g else f"AS{a['asn']}"
            a["naam"] = n
            lijst = any(feeds.zoek(ip) for ip in (a["alle"] or "").split(",")[:40])
            if lijst:
                weg.append(f"{n} (dreigingslijst)")
            elif (a["eerst"] or 0) >= ts - 3 * 86400:
                weg.append(f"{n} (pas sinds {kern.tijdstip(a['eerst'])})")
            else:
                goed.append(a)
        if not goed or len(goed) > 8:
            continue
        inc_open = c.execute("SELECT COUNT(*) FROM incident WHERE ent=? AND status='open'", (dev,)).fetchone()[0]
        voorstel(f"iot-allowlist:{dev}", f"{kern.kortnaam(dev, app)} enkel laten praten met zijn {len(goed)} gekende netwerken",
                 f"In {ndag} dagen gebruikte dit IoT-toestel vast: {', '.join(dict.fromkeys(a['naam'] for a in goed))}. Alles daarbuiten is verdacht; "
                 "een allowlist maakt een besmetting veel minder schadelijk."
                 + (f" Bewust níet opgenomen: {', '.join(weg[:4])}." if weg else "")
                 + (" Er loopt een incident op dit toestel: eerst opkuisen, dan pas de allowlist." if inc_open else ""),
                 [f"Firewall › Aliases › +: type 'Network(s)' of 'GeoIP/ASN', naam IOT_{re.sub(r'[^A-Za-z0-9]', '_', kern.kortnaam(dev, app))[:20]}, met de netwerken van "
                  + ", ".join(f"AS{a['asn']} ({a['naam']})" for a in goed[:8]) + ".",
                  f"Firewall › Rules › ({topo.netnaam(dev) if topo else 'VLAN'}) › +: pass van {dev} naar die alias; daaronder: block van {dev} naar any (log aan).",
                  "Eerst een week 'log' zonder 'block' (regel op pass + log) om te zien of er iets ontbreekt."],
                 "laag", [dev], "verkeersmetingen (14 dagen)")

    # 0) toestel met een open incident van hoge prioriteit: eerst afzonderen
    quar = set()
    if c1 is not None:
        try:
            quar = {r[0] for r in c1.execute("SELECT ip FROM quarantaine WHERE actief=1")}
        except Exception:
            quar = set()
    for r in c.execute("SELECT id, ent, titel, prio, vertrouwen FROM incident WHERE status='open' AND soort='toestel' AND prio>=? ORDER BY prio DESC LIMIT 3",
                       (kern.EF("V3_HOOG_PRIO", 5.6),)):
        if r["ent"] in quar:
            continue
        voorstel(f"quarantaine:{r['ent']}", f"{kern.kortnaam(r['ent'], app)} afzonderen (quarantaine)",
                 f"Open incident: {r['titel']} (prioriteit {kern.getal(r['prio'], 1)}, vertrouwen {kern.getal(r['vertrouwen'], 0)}/10). "
                 "Afzonderen stopt de communicatie met de C2-server en verdere laterale beweging terwijl je het toestel nakijkt.",
                 ["Verslag › 🚧 Quarantaine: zet het toestel in quarantaine (blokkeert alles behalve DNS naar de firewall).",
                  "Of: Firewall › Aliases › je quarantaine-alias › voeg het IP-adres toe en pas toe.",
                  "Reset het toestel (fabrieksinstellingen/firmware-update), verander wachtwoorden die erop stonden en haal het pas daarna uit quarantaine.",
                  "Markeer het incident daarna als ✔ Opgelost in 🔭 Inzicht › Incidenten."],
                 "hoog", [r["ent"]], "incident", dringend=10)

    # 4) gevoelige poorten tussen VLAN's: per bronnetwerk één voorstel
    gev = [dict(r) for r in c.execute("SELECT * FROM paar WHERE poort IN (%s) AND laatst>=?" % ",".join(str(p) for p in sorted(bewijs.GEVOELIG)),
                                      (ts - 14 * 86400,))]
    per_src = defaultdict(list)
    for p in gev:
        per_src[p["src_net"]].append(p)
    for sn, ps in sorted(per_src.items(), key=lambda kv: -len(kv[1]))[:4]:
        poorten = sorted({p["poort"] for p in ps})
        bronnen_ = sorted({p["src"] for p in ps})
        per_dst = defaultdict(int)
        for p in ps:
            per_dst[p["dst_net"]] += 1
        dsts = [d for d, _ in sorted(per_dst.items(), key=lambda kv: -kv[1])]
        hoofd = max(bronnen_, key=lambda s: sum(1 for p in ps if p["src"] == s))
        aandeel = sum(1 for p in ps if p["src"] == hoofd) / len(ps)
        voorstel(f"vlan:{sn}", f"{sn} → {', '.join(dsts[:4])}{' …' if len(dsts) > 4 else ''}: gevoelige poorten dichtzetten",
                 f"{len(ps)} verbinding(en) van {sn} naar {len(dsts)} ander(e) netwerk(en) ({', '.join(f'{d} {n}×' for d, n in sorted(per_dst.items(), key=lambda kv: -kv[1])[:5])}) "
                 f"op poorten die laterale beweging gebruikt ({', '.join(map(str, poorten[:8]))}: SMB, RDP, SSH, Proxmox …)"
                 + (f"; {round(100 * aandeel)} % daarvan komt van {kern.kortnaam(hoofd, app)}." if len(bronnen_) > 1 and aandeel >= 0.6 else
                    f", alles van {kern.kortnaam(hoofd, app)}." if len(bronnen_) == 1 else "."),
                 [f"Firewall › Aliases › +: 'INTERNE_NETTEN' (type Network) met je eigen netwerken (bv. 192.168.0.0/16).",
                  f"Firewall › Rules › {sn} › bovenaan: block van '{sn} net' naar INTERNE_NETTEN op poorten {', '.join(map(str, poorten[:8]))} (log aan).",
                  "Is er verkeer dat wél moet (bv. de NAS-share), zet daar een pass-regel voor dat ene adres en die ene poort bóven.",
                  "Gewenst verkeer kun je ook als normaal markeren in 🔭 Inzicht › Verkeer (✓ Normaal)."],
                 "hoog" if aandeel >= 0.8 and len(ps) >= 10 else "midden", bronnen_, "verkeersmetingen")

    # 5) gast-VLAN naar intern
    gast = [dict(r) for r in c.execute("SELECT * FROM paar WHERE (LOWER(src_net) LIKE '%gast%' OR LOWER(src_net) LIKE '%guest%') AND laatst>=?",
                                       (ts - 14 * 86400,))]
    if gast:
        voorstel("gast-isoleren", "Gast-VLAN volledig afschermen van je eigen netwerken",
                 f"{len(gast)} verbinding(en) van het gastnetwerk naar interne adressen gezien (o.a. {gast[0]['dst']}:{gast[0]['poort']}).",
                 ["Firewall › Rules › Gast: bovenaan block van 'Gast net' naar een alias met al je interne netwerken (RFC1918).",
                  "Daaronder pass naar any (internet) en naar de firewall voor DNS (53) en DHCP."], "midden", [g["src"] for g in gast], "verkeersmetingen")

    # 6) NTP omleiden voor toestellen die geblokkeerd worden op udp/123
    ntp = [r[0] for r in c.execute("SELECT DISTINCT src FROM fw_log WHERE dport=123 AND actie='block' AND uur>=?", (ts - 7 * 86400,))
           if kern.privaat(r[0] or "")]
    if ntp:
        voorstel("ntp-omleiden", f"NTP omleiden naar de firewall ({len(ntp)} toestel(len))",
                 f"Deze toestellen proberen de tijd op te halen bij een NTP-server op internet en worden tegengehouden: {', '.join(kern.kortnaam(d, app) for d in ntp[:5])}. "
                 "Hun klok loopt dan uit (certificaten, logs).",
                 ["Firewall › NAT › Port Forward › +: interface (dat VLAN), protocol UDP, bestemming NIET 'This Firewall', poort 123.",
                  "Redirect target 127.0.0.1 poort 123 (de firewall is NTP-server: Services › Network Time)."], "laag", ntp, "firewall-log")

    # 7) ongebruikte port-forwards (uit de blootstellingskaart)
    b = kern.mget(c, "bloot_laatst") or {}
    ong = [i for i in b.get("items", []) if any(v.get("k") == "ongebruikt" for v in i.get("vlaggen", []))]
    if ong:
        voorstel("forwards-dicht", f"{len(ong)} ongebruikte port-forward(s) sluiten",
                 "Al minstens 14 dagen geen verbinding van buitenaf: " + ", ".join(f"{i['proto']}/{i['poort']} → {i.get('doel')}" for i in ong[:5]) + ".",
                 ["Firewall › NAT › Port Forward: zet de regel uit (niet meteen verwijderen) en kijk een week of iets mist."], "midden", [], "blootstellingskaart")

    # 8) Tor/IRC/Telnet naar buiten
    risk = [dict(r) for r in c.execute("SELECT DISTINCT dev, app FROM app_dag WHERE dag>=? AND app IN ('Tor','IRC','Telnet','PPTP')", (d14,))]
    if risk:
        voorstel("risico-apps", "Tor/IRC/Telnet naar buiten blokkeren",
                 "Gezien: " + ", ".join(f"{kern.kortnaam(r['dev'], app)} ({r['app']})" for r in risk[:6]) + ". Zelden nodig thuis, wel geliefd bij malware.",
                 ["Firewall › Rules › Floating › +: block out op WAN naar poorten 23, 2323, 6660-6669, 6697, 9001, 9030, 9050, 9150, 1723."],
                 "midden", [r["dev"] for r in risk], "app-herkenning")
    volg = {"hoog": 0, "midden": 1, "laag": 2}
    V.sort(key=lambda v: (volg.get(v["ernst"], 3), -v["dringend"], v["titel"]))
    return V
