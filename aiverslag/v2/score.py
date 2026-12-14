# v2/score.py — 🎮 netwerkscore 0–100 met minpunten en per minpunt de oplossing.
#  Bedoeld als dagelijkse thermometer: "Netwerkscore 96/100 — 1 verlopen certificaat, 2 onbekende apparaten, ...".
#  Elk onderdeel heeft een maximum aan minpunten, zodat één probleem de score niet helemaal kan drukken.
import json

from . import kern


def bereken(c, c1, topo):
    ts = kern.nu()
    app = kern.apparaten(c1)
    items = kern.v1_items(c1)
    M = []

    def minpunt(k, punten, titel, uitleg, oplossing, tab="", ernst="midden"):
        if punten > 0:
            M.append({"k": k, "p": round(punten, 1), "titel": titel, "uitleg": uitleg, "oplossing": oplossing, "tab": tab, "ernst": ernst})

    # 0) v3: open incidenten (bewijs-gebaseerd) en oorzaken; hoog-items die al in een incident zitten tellen niet dubbel
    inc_keys = set()
    try:
        inc = [dict(r) for r in c.execute("SELECT titel, prio, ernst, vertrouwen, keys FROM incident WHERE status='open' ORDER BY prio DESC")]
        for i in inc:
            inc_keys |= set(json.loads(i["keys"] or "[]"))
        _h, _m = kern.EF("V3_HOOG_PRIO", 5.6), kern.EF("V3_MIDDEN_PRIO", 2.5)     # ext42: drempels (bijsturing)
        hoog_i = [i for i in inc if i["prio"] >= _h]
        mid_i = [i for i in inc if _m <= i["prio"] < _h]
        minpunt("incident", min(24, 12 * len(hoog_i)) + min(6, 2 * len(mid_i)), f"{len(hoog_i) + len(mid_i)} open incident(en)",
                "; ".join(f"{kern.clip(i['titel'], 60)} (ernst {i['ernst']:g}, vertrouwen {i['vertrouwen']:g})" for i in inc[:2]),
                "Open 🔭 Inzicht › Incidenten: bekijk de attack graph en markeer terecht of vals alarm.", "incidenten", "hoog" if hoog_i else "midden")
        for o in c.execute("SELECT label, oplossing, gevolgen, vertrouwen FROM oorzaak WHERE actief=1 ORDER BY vertrouwen DESC LIMIT 4"):
            n = len(json.loads(o["gevolgen"] or "[]"))
            if n >= 2:
                minpunt(f"oorzaak:{o['label'][:40]}", 2, f"Oorzaak van {n} meldingen: {o['label']}", f"vertrouwen {o['vertrouwen']:g}/10",
                        o["oplossing"] or "Zie 🔭 Inzicht › Oorzaken.", "oorzaken", "midden")
    except Exception:
        pass

    # 1) open bevindingen van v1 (wat de kennisbank lager begrenst, telt als 'waarschijnlijk overschat')
    from . import kennis
    hoog, overschat = [], []
    for i in items:
        if kern.sev_num(i.get("severity")) != 2 or i.get("key") in inc_keys:
            continue
        grens = kennis.ernst_grens(f"{i.get('titel') or ''}\n{i.get('uitleg') or ''}")
        (overschat if grens in ("laag", "midden") else hoog).append(i)
    minpunt("hoog", min(20, 5 * len(hoog)), f"{len(hoog)} ernstige bevinding(en) open",
            "; ".join(kern.clip(i.get("titel"), 80) for i in hoog[:3]), "Bekijk ze in het verslag: onderzoek, oplossen of als normaal markeren.",
            "", "hoog")
    minpunt("overschat", min(6, 2 * len(overschat)), f"{len(overschat)} 'hoog'-item(s) die de kennisbank lager inschat",
            "; ".join(kern.clip(i.get("titel"), 80) for i in overschat[:3]),
            "Zie 🔭 Inzicht › Kennis › 'Toegepast op het huidige verslag'; vanaf de volgende run krijgt de AI deze kennis mee.", "kennis", "midden")
    oud_actie = [i for i in items if int(i.get("actie_nodig") or 0) and (i.get("first_seen") or ts) < ts - 3 * 86400]
    minpunt("actie", min(8, len(oud_actie)), f"{len(oud_actie)} item(s) met 'actie nodig' al langer dan 3 dagen open",
            "; ".join(kern.clip(i.get("titel"), 60) for i in oud_actie[:3]), "Werk ze af of markeer ze als normaal (🧠).")

    # 2) toestellen
    risk = [dict(r) for r in c.execute("SELECT dev, score FROM risico WHERE score>=30 ORDER BY score DESC")]
    hoog_r = [r for r in risk if r["score"] >= 60]
    mid_r = [r for r in risk if r["score"] < 60]
    minpunt("risico", min(12, 4 * len(hoog_r)) + min(4, len(mid_r)), f"{len(risk)} toestel(len) met verhoogd risico",
            ", ".join(f"{kern.kortnaam(r['dev'], app)} ({round(r['score'])})" for r in risk[:4]),
            "Open 🔭 Inzicht › Toestellen en bekijk waar de punten vandaan komen.", "toestellen", "hoog" if hoog_r else "midden")
    gedrag = [dict(r) for r in c.execute("SELECT dev, gedrag FROM risico WHERE gedrag>=7")]
    minpunt("gedrag", min(9, 3 * len(gedrag)), f"{len(gedrag)} toestel(len) gedragen zich sterk anders dan normaal",
            ", ".join(kern.kortnaam(r["dev"], app) for r in gedrag[:4]), "Bekijk de gedragsverandering per toestel.", "toestellen")
    nieuw_onbekend = [v for v in app.values() if ":" not in v["ip"] and not v.get("bekend") and (v.get("eerst") or 0) >= ts - 7 * 86400]
    minpunt("onbekend", min(4, len(nieuw_onbekend)), f"{len(nieuw_onbekend)} nieuw(e) onbekend(e) toestel(len) deze week",
            ", ".join(kern.toon(v["ip"], app) for v in nieuw_onbekend[:4]), "🖥️ Apparaten: geef een naam en markeer als bekend.", "", "laag")
    ongemarkeerd = [v for v in app.values() if ":" not in v["ip"] and not v.get("bekend")]
    if len(ongemarkeerd) >= 5 and len(ongemarkeerd) > 0.5 * max(1, len([v for v in app.values() if ":" not in v["ip"]])):
        minpunt("inventaris", 2, f"{len(ongemarkeerd)} toestellen nog niet als 'bekend' gemarkeerd",
                "Zonder inventaris valt een nieuw of vreemd toestel minder op.", "🖥️ Apparaten: markeer je eigen toestellen als bekend.", "", "laag")

    # 3) intern verkeer en DNS
    paren = [dict(r) for r in c.execute("SELECT src, dst, poort, proto FROM paar WHERE status='nieuw' AND eerst>=?", (ts - 7 * 86400,))]
    zwaar = [p for p in paren if p["poort"] in (22, 23, 135, 139, 445, 3389, 5900, 5985, 8006, 3306, 5432, 6379, 2375)]
    minpunt("lateraal", min(9, 3 * len(zwaar) + 0.5 * (len(paren) - len(zwaar))), f"{len(paren)} nieuwe verbinding(en) tussen VLAN's deze week",
            ", ".join(f"{kern.kortnaam(p['src'], app)} → {kern.kortnaam(p['dst'], app)}:{p['poort'] or 'dyn'}" for p in paren[:4]),
            "🔭 Inzicht › Verkeer: bevestig wat normaal is (✓), onderzoek de rest.", "verkeer", "hoog" if zwaar else "midden")
    dnsx = [r[0] for r in c.execute("SELECT DISTINCT dev FROM dns_ext WHERE laatst>=?", (ts - 7 * 86400,))]
    minpunt("dns", min(2, 0.5 * len(dnsx)), f"{len(dnsx)} toestel(len) gebruiken DNS buiten je firewall om",
            ", ".join(kern.kortnaam(d, app) for d in dnsx[:5]), "Optioneel: NAT-regel die poort 53 naar de firewall omleidt + uitgaand 853 blokkeren.",
            "verkeer", "laag")

    # 4) blootstelling
    b = kern.mget(c, "bloot_laatst") or {}
    for i in b.get("items", []):
        for v in i.get("vlaggen", []):
            p = {"beheer": 8, "tunnel": 2, "ongebruikt": 1, "dreiging": 2, "onverklaard": 2, "upnp": 3, "naam": 0.5}.get(v["k"], 1)
            minpunt(f"bloot:{i['id']}:{v['k']}", p, f"{i['soort']} {i.get('poort')} → {i.get('doel')}", v["tekst"],
                    {"beheer": "Sluit de poort en gebruik WireGuard.", "tunnel": "Verwijder de forward als alles via de tunnel loopt.",
                     "ongebruikt": "Sluit de forward (Firewall › NAT › Port Forward).", "dreiging": "Beperk de bron (GeoIP-alias) of zet CrowdSec ervoor.",
                     "onverklaard": "Zoek uit wat deze poort openzet (UPnP? modem?).", "upnp": "Zet UPnP uit, of beperk het tot één VLAN.",
                     "naam": "Geef de regel een beschrijving."}.get(v["k"], ""), "blootstelling", v["ernst"])

    # 5) onderhoud en configuratie
    tekst = " ".join(f"{i.get('titel') or ''} {i.get('uitleg') or ''}" for i in items)
    if "Firmware-status: none" in tekst or "requires to check for update" in tekst:
        minpunt("firmware", 1, "Updatecontrole van OPNsense nooit uitgevoerd", "De firewall weet niet of er beveiligingsupdates zijn.",
                "System › Firmware › Status › Check for updates (of een wekelijkse cron-taak).", "", "laag")
    upd = [i for i in items if i.get("cat") == "updates" and kern.sev_num(i.get("severity")) >= 1]
    minpunt("updates", 3 if upd else 0, "Updates beschikbaar voor de firewall", "; ".join(kern.clip(i.get("titel"), 80) for i in upd[:2]),
            "Maak een snapshot en installeer de updates.")
    zfs = c.execute("SELECT v FROM meting WHERE m='fw.zfs_leeftijd_d' ORDER BY ts DESC LIMIT 1").fetchone()
    if zfs and zfs[0] > 14:
        minpunt("snapshot", 1, f"Nieuwste ZFS-snapshot is {round(zfs[0])} dagen oud", "Bij een mislukte update kun je dan niet snel terug.",
                "System › Snapshots: maak er een (zeker vóór een update).", "vooruitblik", "laag")
    if not kern.E("BACKUP_WACHTWOORD") or not (kern.E("BACKUP_KOPIE") or kern.E("BACKUP_SCP")):
        minpunt("backup", 2, "Back-up van het AI-verslag niet volledig ingesteld", "Geen wachtwoord of geen kopie buiten deze machine.",
                "Zet BACKUP_WACHTWOORD en BACKUP_KOPIE (of BACKUP_SCP) in /etc/aiverslag.env.", "", "laag")
    if c1 is not None:
        try:
            if not c1.execute("SELECT COUNT(*) FROM vlan_net WHERE rol IS NOT NULL AND rol<>''").fetchone()[0]:
                minpunt("vlan", 2, "VLAN-beleid nog niet ingesteld", "Zonder rollen (IoT, Gast, ...) kan niet gecontroleerd worden of VLAN's gescheiden zijn.",
                        "🧱 VLAN-beleid: geef elk netwerk een rol.", "", "laag")
        except Exception:
            pass
    if not topo.d.get("quarantaine_alias") and topo.d.get("bron") == "config":
        minpunt("quarantaine", 1, "Quarantaine nog niet ingesteld in OPNsense", "Alias AI_Quarantaine ontbreekt: een besmet toestel kan niet met één klik afgezonderd worden.",
                "🚧 Quarantaine › Instellen in OPNsense.", "", "laag")
    caa = [i for i in items if str(i.get("key") or "").startswith("dom:caa")]
    minpunt("caa", 1 if caa else 0, "Geen CAA-record voor je domein", "Iedere CA mag certificaten voor je domein uitgeven.",
            "Bij je DNS-provider: CAA 0 issue \"letsencrypt.org\".", "", "laag")
    cert = [i for i in items if i.get("cat") == "domein" and kern.sev_num(i.get("severity")) >= 1 and "caa" not in str(i.get("key"))]
    minpunt("cert", min(4, 2 * len(cert)), "Certificaat- of domeinprobleem", "; ".join(kern.clip(i.get("titel"), 80) for i in cert[:2]),
            "Bekijk 🔏 Domein & certificaten.")
    trend = (kern.mget(c, "trend_laatst") or {}).get("items", [])
    snel = [t for t in trend if t.get("eta_dagen") is not None and t["eta_dagen"] <= 14]
    minpunt("vooruitblik", min(6, 3 * len(snel)), f"{len(snel)} grens(en) binnen 14 dagen bereikt", "; ".join(t.get("zin") or t["tekst"] for t in snel[:2]),
            "Zie 🔭 Inzicht › Vooruitblik.", "vooruitblik")
    nu_al = [t for t in trend if t.get("waarschuwing") and t.get("eta_dagen") is None and t.get("soort") != "nu"]
    minpunt("grens", min(6, 3 * len(nu_al)), f"{len(nu_al)} meetwaarde(n) nu al boven de grens", "; ".join(t.get("zin") or t["tekst"] for t in nu_al[:2]),
            "Zie 🔭 Inzicht › Vooruitblik.", "vooruitblik")
    uit = [i for i in items if (i.get("titel") or "").startswith("Services:") and "Niet actief: geen" not in (i.get("uitleg") or "")]
    minpunt("diensten", 4 if uit else 0, "Niet alle diensten op de firewall draaien", "; ".join(kern.clip(i.get("uitleg"), 100) for i in uit[:1]),
            "System › Diagnostics › Services.", "", "hoog")
    beschermd = [i for i in items if i.get("cat") in ("crowdsec", "zenarmor") and kern.sev_num(i.get("severity")) == 2
                 and any(w in (i.get("titel") or "").lower() for w in ("draait niet", "niet actief", "weg", "gestopt", "down"))]
    minpunt("bescherming", 10 if beschermd else 0, "Een beschermingslaag (CrowdSec/Zenarmor) is uitgevallen",
            "; ".join(kern.clip(i.get("titel"), 80) for i in beschermd[:2]), "Herstart de dienst op de firewall.", "", "hoog")
    pve = [i for i in items if i.get("cat") == "diensten" and ("offline" in (i.get("titel") or "") or "corosync" in (i.get("titel") or ""))]
    minpunt("infra", 2 if pve else 0, "Proxmox-cluster niet gezond", "; ".join(kern.clip(i.get("titel"), 80) for i in pve[:2]),
            "Zie 📘 Kennis: corosync/qdevice; pvecm status op de node.", "", "midden")

    M.sort(key=lambda m: -m["p"])
    totaal = max(0, round(100 - sum(m["p"] for m in M)))
    vandaag = kern.dag(ts)
    data = {"score": totaal, "minpunten": M, "ts": ts}
    c.execute("INSERT OR REPLACE INTO score_dag(dag, ts, score, data) VALUES(?,?,?,?)", (vandaag, ts, totaal, kern.jd(data)))
    c.commit()
    return data


def laatste(c):
    r = c.execute("SELECT dag, data FROM score_dag ORDER BY dag DESC LIMIT 1").fetchone()
    if not r:
        return None
    d = json.loads(r["data"])
    d["dag"] = r["dag"]
    vorige = c.execute("SELECT score FROM score_dag WHERE dag<? ORDER BY dag DESC LIMIT 1", (r["dag"],)).fetchone()
    d["gisteren"] = vorige["score"] if vorige else None
    d["reeks"] = [[x["dag"], x["score"]] for x in c.execute("SELECT dag, score FROM score_dag ORDER BY dag DESC LIMIT 30")][::-1]
    beste = c.execute("SELECT MAX(score) FROM score_dag WHERE dag>=?", (kern.dag_plus(r["dag"], -30),)).fetchone()
    d["beste30"] = beste[0] if beste else None
    return d
