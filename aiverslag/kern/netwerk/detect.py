# kern/netwerk/detect.py — detecties uit de fysieke laag (ext45), als v3-detecties met bewijsfamilie 'netwerk': het bewijsmodel geeft
# ernst, vertrouwen en prio, zoals bij elke andere detectie. Bron: wat de werker in werk.db zette (switchpoorten, PoE, Omada-AP's en
# -clients, rogue AP's) + jouw poortkaart + de netwerken en rollen uit 🧱 VLAN-beleid. Niets hier blokkeert of wijzigt iets.
#  Toestanden (opgelost zodra ze verdwijnen): AP offline, gekoppelde poort zonder link, link op een poort zonder koppeling, PoE-budget,
#  VLAN-verschil, toestel tegelijk bedraad en draadloos, verkeerde SSID/VLAN voor de rol, rogue AP met jouw SSID.
#  Gebeurtenissen (verouderen vanzelf): nieuw draadloos toestel op IoT/Gast, AP herstart, PoE-toestel weggevallen, foute pakketten
#  of flapping, mogelijke lus (broadcaststorm).
import re
import time
from collections import defaultdict

from .. import EI, EF, aan, werkdb
from ..werkdb import uit_js

SOORTEN = ("net_nieuw_draadloos", "net_rol", "net_ap_weg", "net_ap_herstart", "net_rogue", "net_poort_onbekend", "net_poort_weg",
           "net_poort_fouten", "net_poe_weg", "net_poe_budget", "net_lus", "net_vlan", "net_dubbel")
TOESTAND = ("net_ap_weg", "net_poort_onbekend", "net_poort_weg", "net_poe_budget", "net_vlan", "net_dubbel", "net_rol", "net_rogue")
# Een toestand wordt alleen 'opgelost' als haar bron in deze ronde vers en zonder fout gelezen werd: een switch die bezet blijft of een
# onbereikbare controller mag een uitgetrokken kabel of een evil twin niet stil laten verdwijnen.
BRON = {"net_ap_weg": ("omada",), "net_rol": ("omada",), "net_rogue": ("omada",), "net_poort_onbekend": ("switch",),
        "net_poort_weg": ("switch",), "net_poe_budget": ("switch",), "net_vlan": ("switch",), "net_dubbel": ("switch", "omada")}
STAP_SOORTEN = {"ap": ("net_ap_weg",), "clients": ("net_rol",), "rogue": ("net_rogue",), "poorten": ("net_poort_onbekend", "net_poort_weg"),
                "switch": ("net_poe_budget", "net_vlan"), "dubbel": ("net_dubbel",)}
IOT_FABRIKANT = re.compile(r"espressif|tuya|shelly|allterco|sonoff|itead|wyze|ring llc|meross|govee|broadlink|aqara|lumi united|yeelight|lifx|"
                           r"netatmo|tado|ecovacs|roborock|dreame|wiz connected|signify|philips lighting", re.I)
CAMERA_FABRIKANT = re.compile(r"hikvision|dahua|reolink|ezviz|imou|axis communications|amcrest|foscam|uniview", re.I)
RANG = {"gast": 0, "iot": 1, "camera": 1, "aangepast": 2, "servers": 3, "vertrouwd": 4, "beheer": 5}


def actief():
    from . import actief as a
    return aan("V5_NETWERK_DETECTIES", True) and a()


def _slug(s):
    return re.sub(r"[^A-Za-z0-9_-]+", "-", str(s or ""))[:40].strip("-") or "x"


def _poortdoel(sid, nr):
    return f"{_slug(sid.split(':', 1)[-1])}-p{int(nr)}"


def _uur(ts):
    return time.strftime("%d/%m %H:%M", time.localtime(ts)) if ts else "?"


def _maak_detector(c, c1, ts=None):
    from v3 import patroon, bewijs

    class NetwerkDetector(patroon.Detector):
        def __init__(self, c, c1, ts=None):
            super().__init__(c, c1, ts)
            from . import netten, poortkaart, interval, switches, omada_cfg
            self.w = werkdb.verbind()
            self.nn = netten()
            self.kaart = poortkaart(self.w)
            self.app_rij = {r["id"]: dict(r) for r in self.w.execute("SELECT * FROM net_apparaat")}
            self.stappen = {}
            self.interval = interval()
            self.grens = self.ts - 3 * self.interval - 120               # 'vers' = gelezen binnen drie leesbeurten
            ingesteld = [x["id"] for x in switches() if x.get("id") and not x.get("fout")]
            self.ingesteld = set(ingesteld)
            self.vers = {"switch": all(((self.app_rij.get(sid) or {}).get("laatst_ok") or 0) >= self.grens for sid in ingesteld)}
            st = werkdb.meta_lees(self.w, "net_omada_stand", {}) or {}
            self.vers["omada"] = not omada_cfg()["url"] or bool(st.get("ok") and (st.get("laatst_ok") or 0) >= self.grens)

        def kort(self, waarde):
            from . import kort
            return kort(self.w, waarde)

        def sluit(self):
            try:
                self.w.close()
            except Exception:
                pass

        def stuk(self, w, tekst, ts=None, hard=False):
            return bewijs.plus("netwerk", w, tekst, ts=ts or self.ts, hard=hard)

        def net(self, ip):
            from . import net_van
            return net_van(ip, self.nn) if ip else None

        def sw_naam(self, sid):
            return (self.app_rij.get(sid) or {}).get("naam") or sid.split(":", 1)[-1]

        def sw_ip(self, sid):
            return (self.app_rij.get(sid) or {}).get("host") or ""

        def k_naam(self, k, ip=None):
            return (k or {}).get("naam") or (self.naam(ip) if ip else None) or "?"

        # ---------------------------------------------------------- Omada
        def ap(self):
            for a in self.app_rij.values():
                if a["soort"] != "ap":
                    continue
                ip = a.get("host") or ""
                if not a["online"] and (a["ts"] or 0) >= self.ts - 3 * 3600:
                    sinds = a.get("laatst_ok")
                    self.maak("net_ap_weg", ip, "ap", f"Access point {a['naam']} is offline",
                              f"De Omada-controller meldt {a['naam']} ({a['model'] or 'AP'}) als offline" + (f" sinds {_uur(sinds)}" if sinds else "")
                              + ". Draadloze toestellen vallen terug op een ander AP of verliezen hun verbinding. Kijk de PoE-voeding en de kabel na.",
                              [self.stuk(2.5, f"Omada: {a['naam']} offline (status {a['status']})", a["ts"], hard=True)], {"delta": 1})
            for g in self.w.execute("SELECT * FROM net_gebeurtenis WHERE soort='ap_herstart' AND ts>=?", (self.ts - 1800,)):
                a = self.app_rij.get(g["apparaat"]) or {}
                self.maak("net_ap_herstart", a.get("host") or "", "herstart", f"Access point {a.get('naam') or '?'} is herstart",
                          f"{g['tekst']} ({_uur(g['ts'])}). Eén herstart is meestal een firmware-update of stroomonderbreking; herhaald wijst op "
                          "een voedingsprobleem (PoE-budget, kabel) of een fout in de firmware.", [self.stuk(1.0, g["tekst"], g["ts"])])

        def clients(self):
            bekend = {ip for ip, d in self.app.items() if d.get("bekend")}
            for r in self.w.execute("SELECT h.ts, h.naar, c.* FROM net_client_hist h JOIN net_client c ON c.mac=h.mac "
                                    "WHERE h.soort='nieuw' AND h.ts>=? AND c.draadloos=1", (self.ts - 2 * 3600,)):
                ip = r["ip"]
                if not ip or ip in bekend:
                    continue
                n = self.net(ip) or {}
                rol = n.get("rol")
                ssid = r["ssid"] or ""
                if rol not in ("iot", "gast") and not (rol is None and re.search(r"(?i)iot|gast|guest|smart", ssid)):
                    continue
                naam = r["naam"] or r["mac"]
                self.maak("net_nieuw_draadloos", ip, "ssid-" + self.kort(ssid), f"Nieuw draadloos toestel op {n.get('naam') or ssid}: {naam}",
                          f"{naam} ({r['fabrikant'] or 'fabrikant onbekend'}, {r['mac']}) verbond op {_uur(r['ts'])} voor het eerst met SSID {ssid}"
                          + (f" (VLAN {r['vlan']})" if r["vlan"] else "") + f" via {r['ap'] or 'een AP'}"
                          + (f", {r['rssi']} dBm" if r["rssi"] is not None else "") + ". Ken je het? Markeer het als bekend in de toestelkaart.",
                          [self.stuk(1.5, f"Omada: nieuw toestel {r['mac']} op SSID {ssid}", r["ts"])])
            # rol: IoT/camera-fabrikant op een netwerk met meer rechten, of verhuisd naar een netwerk met meer rechten
            gezien = set()
            for r in self.w.execute("SELECT * FROM net_client WHERE actief=1 AND draadloos=1 AND ip IS NOT NULL"):
                n = self.net(r["ip"]) or {}
                rol = n.get("rol")
                if not rol:
                    continue
                fab = f"{r['fabrikant'] or ''} {(self.app.get(r['ip']) or {}).get('vendor') or ''}"
                soort = "camera" if CAMERA_FABRIKANT.search(fab) else "iot" if IOT_FABRIKANT.search(fab) else None
                if soort and RANG.get(rol, 2) >= 3:
                    gezien.add(r["ip"])
                    self.maak("net_rol", r["ip"], f"vlan{n.get('tag') or 0}", f"{r['naam'] or r['mac']} ({soort}) zit op {n.get('naam') or rol}",
                              f"{r['naam'] or r['mac']} lijkt een {('camera' if soort == 'camera' else 'IoT-toestel')} ({fab.strip()}) maar zit via SSID "
                              f"{r['ssid'] or '?'} op {n.get('naam') or n.get('cidr')} (rol {rol}). Zo'n toestel hoort op het IoT-/camera-netwerk, "
                              "waar het niet bij je pc's en servers kan.", [self.stuk(1.5, f"Omada: {r['mac']} op SSID {r['ssid']} (VLAN {r['vlan'] or '?'})", r["laatst"])])
            for h in self.w.execute("SELECT h.*, c.ip, c.naam, c.ssid AS nu_ssid FROM net_client_hist h JOIN net_client c ON c.mac=h.mac "
                                    "WHERE h.soort='vlan' AND h.ts>=? AND c.actief=1", (self.ts - 24 * 3600,)):
                if not h["ip"] or h["ip"] in gezien:
                    continue
                van = next((x for x in self.nn if str(x.get("tag")) == str(h["van"])), None) or {}
                naar = next((x for x in self.nn if str(x.get("tag")) == str(h["naar"])), None) or {}
                if van.get("rol") and naar.get("rol") and RANG.get(naar["rol"], 2) > RANG.get(van["rol"], 2):
                    gezien.add(h["ip"])
                    self.maak("net_rol", h["ip"], f"vlan{h['naar']}", f"{h['naam'] or h['mac']} verhuisde naar een netwerk met meer rechten",
                              f"{h['naam'] or h['mac']} zat op VLAN {h['van']} ({van.get('naam') or van['rol']}) en verbindt sinds {_uur(h['ts'])} met "
                              f"VLAN {h['naar']} ({naar.get('naam') or naar['rol']}) via SSID {h['nu_ssid'] or '?'}. Was dat de bedoeling?",
                              [self.stuk(1.5, f"Omada: {h['mac']} VLAN {h['van']} → {h['naar']}", h["ts"])])

        def rogue(self):
            aps = [a for a in self.app_rij.values() if a["soort"] == "ap"]
            for r in self.w.execute("SELECT * FROM net_rogue WHERE kloon=1 AND bekend=0 AND laatst>=?", (self.ts - 3600,)):
                ap = next((a for a in aps if a["naam"] == r["gezien_door"]), aps[0] if aps else {})
                sterk = r["rssi"] is not None and r["rssi"] >= -70
                self.maak("net_rogue", ap.get("host") or "", "rogue-" + self.kort(r["bssid"]),
                          f"Vreemd access point met jouw SSID '{r['ssid']}'",
                          f"{r['bssid']} ({r['fabrikant'] or 'fabrikant onbekend'}) zendt '{r['ssid']}' uit op kanaal {r['kanaal'] or '?'} "
                          f"({r['rssi'] if r['rssi'] is not None else '?'} dBm, {r['beveiliging'] or 'beveiliging onbekend'}), gezien door "
                          f"{r['gezien_door'] or 'je AP'} sinds {_uur(r['eerst'])}. Een SSID-kloon (evil twin) lokt toestellen naar een vals netwerk. "
                          "Is het een buur met toevallig dezelfde naam, markeer hem dan als bekend in Netwerk › Rogue AP's.",
                          [self.stuk(2.5 if sterk else 1.5, f"Omada: rogue AP {r['bssid']} met SSID {r['ssid']} ({r['rssi']} dBm)", r["laatst"], hard=sterk)],
                          {"delta": 1 if sterk else 0})

        # ---------------------------------------------------------- switches
        def poorten(self):
            drempel_u = EI("V5_NET_FOUT_UUR", 50)
            flap_n = EI("V5_NET_FLAP_N", 3)
            per = defaultdict(list)
            for r in self.w.execute("SELECT * FROM net_poort"):
                per[r["switch"]].append(dict(r))
            for sid, pp in per.items():
                a = self.app_rij.get(sid) or {}
                if a.get("soort") != "switch" or sid not in self.ingesteld or (a.get("laatst_ok") or 0) < self.grens:
                    continue                                          # niet (meer) ingesteld of niet recent uitgelezen: geen uitspraken
                swip, swn = self.sw_ip(sid), self.sw_naam(sid)
                kaart = self.kaart.get(sid) or {}
                heeft_kaart = bool(kaart)
                for p in pp:
                    k = kaart.get(p["poort"])
                    rol = (k or {}).get("rol")
                    dev = (k or {}).get("ip") or swip
                    doel = _poortdoel(sid, p["poort"])
                    wie = f" ({k['naam']})" if k and k.get("naam") else ""
                    if p["link"] and (not k or rol == "leeg"):
                        nieuw_op = self.w.execute("SELECT ts FROM net_gebeurtenis WHERE apparaat=? AND poort=? AND soort='link_op' AND ts>=? "
                                                  "ORDER BY ts DESC LIMIT 1", (sid, p["poort"], self.ts - 6 * 3600)).fetchone()
                        if heeft_kaart or nieuw_op or rol == "leeg":
                            self.maak("net_poort_onbekend", swip, doel, f"Link op {swn} poort {p['poort']} zonder koppeling" if rol != "leeg"
                                      else f"Link op {swn} poort {p['poort']} die leeg zou moeten zijn",
                                      f"Poort {p['poort']} van {swn} heeft link ({p['snelheid']})" + (f" sinds {_uur(p['link_sinds'])}" if p.get("link_sinds") else "")
                                      + ", maar in jouw poortkaart staat " + ("dat ze leeg hoort te zijn" if rol == "leeg" else "geen toestel op deze poort")
                                      + ". Een Easy Smart-switch toont niet wélk toestel het is: koppel het in Netwerk › poortkaart (of in de toestelkaart).",
                                      [self.stuk(1.2, f"{swn}: link op poort {p['poort']} ({p['snelheid']})", p["ts"])])
                    if k and rol in ("toestel", "ap", "uplink") and not p["link"]:
                        bewaakt = bool((self.app.get(dev) or {}).get("bewaken")) if dev else False
                        self.maak("net_poort_weg", dev, doel, f"{self.k_naam(k, dev)}: {swn} poort {p['poort']} zonder link",
                                  f"Poort {p['poort']} van {swn}{wie} heeft geen link" + (f" sinds {_uur(p['link_sinds'])}" if p.get("link_sinds") else "")
                                  + ". Volgens jouw poortkaart zit daar " + ("de uplink" if rol == "uplink" else "het access point" if rol == "ap" else
                                                                           (k.get("naam") or "een toestel")) + ": staat het uit, of is de kabel los?",
                                  [self.stuk(2.0, f"{swn}: geen link op poort {p['poort']}{wie} sinds {_uur(p.get('link_sinds'))}", p["ts"], hard=True)],
                                  {"delta": 1 if rol in ("uplink", "ap") or bewaakt else (-1 if rol == "toestel" else 0)})
                    # foute pakketten en flapping (laatste uur)
                    m = self.w.execute("SELECT ts, link, rx_fout, tx_fout, snelheid FROM net_meting WHERE switch=? AND poort=? AND ts>=? ORDER BY ts",
                                       (sid, p["poort"], self.ts - 3600)).fetchall()
                    if len(m) >= 2:
                        fout, wissels = 0, 0
                        for x, y in zip(m, m[1:]):
                            if None not in (x["rx_fout"], y["rx_fout"], x["tx_fout"], y["tx_fout"]):
                                d = (y["rx_fout"] - x["rx_fout"]) + (y["tx_fout"] - x["tx_fout"])
                                fout += d if d >= 0 else (y["rx_fout"] + y["tx_fout"])
                            wissels += 1 if x["link"] != y["link"] else 0
                        if fout >= drempel_u or wissels >= flap_n:
                            delen = []
                            if fout >= drempel_u:
                                delen.append(f"+{fout} foute pakketten in het laatste uur")
                            if wissels >= flap_n:
                                delen.append(f"{wissels}× link weg/terug in het laatste uur (flapping)")
                            self.maak("net_poort_fouten", dev, doel, f"{swn} poort {p['poort']}{wie}: " + " en ".join(delen),
                                      f"Op poort {p['poort']} van {swn}{wie}: " + "; ".join(delen) + ". Typisch een slechte kabel of connector, een "
                                      "beschadigde poort, of (bij flapping) een toestel dat steeds herstart. Een kabeltest kan uitsluitsel geven.",
                                      [self.stuk(1.5, f"{swn} poort {p['poort']}: " + ", ".join(delen), p["ts"])])
                    if p.get("poe_fout"):
                        self.maak("net_poe_weg", dev, doel, f"{swn} poort {p['poort']}{wie}: PoE {p['poe_status']}",
                                  f"De switch meldt PoE-status '{p['poe_status']}' op poort {p['poort']}{wie}: het toestel krijgt geen (correcte) stroom.",
                                  [self.stuk(2.0, f"{swn}: PoE {p['poe_status']} op poort {p['poort']}", p["ts"], hard=True)], {"delta": 1})
            for g in self.w.execute("SELECT * FROM net_gebeurtenis WHERE soort='poe_weg' AND ts>=?", (self.ts - 1800,)):
                k = (self.kaart.get(g["apparaat"]) or {}).get(g["poort"])
                dev = (k or {}).get("ip") or self.sw_ip(g["apparaat"])
                self.maak("net_poe_weg", dev, _poortdoel(g["apparaat"], g["poort"]), f"PoE-toestel weggevallen: {self.k_naam(k, dev)}",
                          f"{g['tekst']} ({_uur(g['ts'])}). Het toestel is uitgevallen, losgekoppeld of trekt geen stroom meer.",
                          [self.stuk(2.0, g["tekst"], g["ts"], hard=True)])

        def switch_breed(self):
            from . import vlan_vergelijking, overzicht_switches_kort
            pct_grens = EF("V5_NET_POE_BUDGET_PCT", 85)
            lus_pps = EF("V5_NET_LUS_PPS", 20000)
            for sid, a in self.app_rij.items():
                if a["soort"] != "switch" or sid not in self.ingesteld or (a.get("laatst_ok") or 0) < self.grens:
                    continue
                d = uit_js(a.get("data"), {}) or {}
                b = (d.get("poe") or {}).get("budget") or {}
                if b.get("pct") is not None and b["pct"] >= pct_grens:
                    self.maak("net_poe_budget", a.get("host") or "", "poe", f"{a['naam']}: PoE-budget {b['pct']:.0f} % gebruikt",
                              f"De PoE-toestellen op {a['naam']} trekken {b.get('verbruik_w')} W van {b.get('limiet_w')} W ({b['pct']:.0f} %). Boven "
                              "100 % schakelt de switch poorten met de laagste prioriteit uit; een extra camera of AP kan de druppel zijn.",
                              [self.stuk(1.5, f"{a['naam']}: PoE {b.get('verbruik_w')} W / {b.get('limiet_w')} W", a["ts"])])
                # broadcaststorm/lus: ≥ 2 poorten tegelijk met een pakketsnelheid ver boven hun normaal
                rij = self.w.execute("SELECT MAX(ts) FROM net_meting WHERE switch=?", (sid,)).fetchone()
                t1 = rij[0] if rij else None
                if not t1:
                    continue
                vorig = self.w.execute("SELECT MAX(ts) FROM net_meting WHERE switch=? AND ts<?", (sid, t1)).fetchone()[0]
                if not vorig or t1 - vorig <= 0:
                    continue
                nu_ = {r["poort"]: r for r in self.w.execute("SELECT poort, rx_goed, tx_goed FROM net_meting WHERE switch=? AND ts=?", (sid, t1))}
                oud = {r["poort"]: r for r in self.w.execute("SELECT poort, rx_goed, tx_goed FROM net_meting WHERE switch=? AND ts=?", (sid, vorig))}
                storm = []
                for nr, x in nu_.items():
                    y = oud.get(nr)
                    if not y or None in (x["rx_goed"], y["rx_goed"]) or x["rx_goed"] < y["rx_goed"]:
                        continue
                    pps = (x["rx_goed"] - y["rx_goed"]) / (t1 - vorig)
                    if pps >= lus_pps:
                        storm.append((nr, int(pps)))
                if len(storm) >= 2:
                    tekst = ", ".join(f"poort {nr}: {pps:,} pakketten/s".replace(",", " ") for nr, pps in storm[:6])
                    self.maak("net_lus", a.get("host") or "", "lus", f"{a['naam']}: mogelijke lus of broadcaststorm",
                              f"Op {a['naam']} ontvangen {len(storm)} poorten tegelijk uitzonderlijk veel pakketten ({tekst}). Dat is het typische "
                              "beeld van een lus (twee poorten met elkaar verbonden, ook via een andere switch of AP). Lusbeveiliging staat "
                              + ({True: "aan", False: "UIT", None: "op onbekend"}[(d.get("lus") or {}).get("aan")]) + ".",
                              [self.stuk(2.0, f"{a['naam']}: {tekst}", t1, hard=True)], {"delta": 2})
            try:
                vv = vlan_vergelijking(overzicht_switches_kort(), self.nn)
            except Exception:
                vv = {"verschillen": []}
            for v in vv.get("verschillen") or []:
                if v.get("info"):
                    continue
                dev = v.get("ip") or self.sw_ip(v.get("switch") or "")
                self.maak("net_vlan", dev, f"vlan{v.get('vid') or 0}-" + (_poortdoel(v["switch"], v["poort"]) if v.get("poort") else _slug(v.get("switch"))),
                          "VLAN-verschil: " + v["tekst"][:150], v["tekst"] + ". De switch en OPNsense moeten hetzelfde VLAN-plan volgen, anders "
                          "belandt een toestel in het verkeerde netwerk (en geldt het verkeerde 🧱 VLAN-beleid).",
                          [self.stuk(1.5, v["tekst"])])

        def dubbel(self):
            for sid, poorten in self.kaart.items():
                for nr, k in poorten.items():
                    mac = (k.get("mac") or "").lower()
                    if not mac or k.get("rol") not in ("toestel",):
                        continue
                    p = self.w.execute("SELECT link FROM net_poort WHERE switch=? AND poort=?", (sid, nr)).fetchone()
                    cl = self.w.execute("SELECT * FROM net_client WHERE mac=? AND actief=1 AND draadloos=1", (mac,)).fetchone()
                    if p and p["link"] and cl:
                        dev = cl["ip"] or k.get("ip") or ""
                        self.maak("net_dubbel", dev, "mac-" + self.kort(mac), f"{k.get('naam') or mac} tegelijk bedraad én draadloos",
                                  f"{k.get('naam') or mac} ({mac}) heeft link op {self.sw_naam(sid)} poort {nr} (jouw poortkaart) en is tegelijk draadloos "
                                  f"verbonden met SSID {cl['ssid'] or '?'} via {cl['ap'] or 'een AP'}. Een laptop in een dock kan dat; anders kan het "
                                  "wijzen op een gekloond MAC-adres of een toestel dat het netwerk overbrugt.",
                                  [self.stuk(1.0, f"{mac}: link op poort {nr} én draadloos op {cl['ssid'] or '?'}", cl["laatst"])])

        def alles(self):
            for naam, fn in (("ap", self.ap), ("clients", self.clients), ("rogue", self.rogue), ("poorten", self.poorten),
                             ("switch", self.switch_breed), ("dubbel", self.dubbel)):
                n0 = len(self.gevonden)
                try:
                    fn()
                    self.stappen[naam] = len(self.gevonden) - n0
                except Exception as ex:
                    self.stappen[naam] = f"fout: {ex!r}"[:160]
                    from . import log
                    log(f"detectie {naam}:", repr(ex))
            return self.stappen

    return NetwerkDetector(c, c1, ts)


def bereken(c, c1):
    """Voor de 10-minutentaak en de werker: de netwerkdetecties berekenen en bewaren; toestanden die verdwenen zijn → 'opgelost'."""
    if not actief():
        return {"overgeslagen": "niets ingesteld"}
    from v3 import patroon
    from v2 import kern as k2
    D = _maak_detector(c, c1)
    try:
        stappen = D.alles()
    finally:
        D.sluit()
    nu_sleutels = {d["sleutel"] for d in D.gevonden}
    weer = set()
    if nu_sleutels:                                   # een opgeloste toestand die terugkomt: opnieuw een gebeurtenis in de tijdlijn
        vraag = ",".join("?" * len(nu_sleutels))
        weer = {r[0] for r in c.execute(f"SELECT sleutel FROM detectie WHERE status='opgelost' AND sleutel IN ({vraag})", tuple(nu_sleutels))}
    nieuw = patroon.bewaar(c, D.gevonden, D.ts)
    for d in D.gevonden:
        if d["sleutel"] in weer:
            k2.gebeurtenis(c, "detectie", f"{d['sleutel']}|{k2.dag(D.ts)}|{D.ts}", f"{patroon.ICOON.get(d['soort'], '🧬')} {d['titel']}",
                           {"dev": d["dev"], "soort": d["soort"], "sleutel": d["sleutel"], "opnieuw": True}, D.ts)
    # wat deze ronde NIET mag oplossen: soorten van een stap die faalde, of waarvan de bron niet vers gelezen werd
    behoud = {x for stap, v in stappen.items() if isinstance(v, str) for x in STAP_SOORTEN.get(stap, ())}
    behoud |= {x for x, bronnen in BRON.items() if not all(D.vers.get(b, True) for b in bronnen)}
    opgelost = 0
    vraag = ",".join("?" * len(TOESTAND))
    for r in c.execute(f"SELECT sleutel, soort FROM detectie WHERE status='open' AND soort IN ({vraag})", TOESTAND).fetchall():
        if r["sleutel"] not in nu_sleutels and r["soort"] not in behoud:
            c.execute("UPDATE detectie SET status='opgelost' WHERE sleutel=?", (r["sleutel"],))
            opgelost += 1
    c.commit()
    return {"detecties": len(D.gevonden), "nieuw": len(nieuw), "opgelost": opgelost, "stappen": stappen,
            "behouden": sorted(behoud), "vers": D.vers}


def na_poll(max_wacht_s=20):
    """Na een leesbeurt van de werker: meteen detecteren (binnen de 5 min), tenzij de 10-minutentaak het slot heeft — die neemt het
    dan mee in haar eigen ronde."""
    if not actief():
        return {"overgeslagen": "niets ingesteld"}
    from v2 import kern as k2
    t0 = time.time()
    while True:
        with k2.slot("taak", wacht=False) as ok:
            if ok:
                with k2.verbindingen() as (c, c1):
                    return bereken(c, c1)
        if time.time() - t0 >= max_wacht_s:
            return {"uitgesteld": "10-minutentaak bezig: die berekent de netwerkdetecties in haar ronde"}
        time.sleep(2)


def open_detecties(dagen=7):
    from v2 import kern as k2
    from v3 import patroon
    with k2.verbindingen() as (c, c1):
        return [d for d in patroon.lijst(c, c1, dagen=dagen) if str(d.get("soort") or "").startswith("net_")]
