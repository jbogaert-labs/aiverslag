# kern/werkdb.py — werk.db (ext42, V5 fase 3): de databank van de V5-modules — taakwachtrij, prestaties, AI-oproeplog,
# exportgeschiedenis, bijsturing (voorstellen, wijzigingen, versies), bronstatus, (ext43/44) analist, packet capture en
# inspecteur, (ext45, migratie 4) het netwerk: switches/AP's, poorten, metingen, Omada-clients, gebeurtenissen, rogue AP's en
# jouw poortkaart, (ext53, migratie 5) de bewaking: monitors, staat, metingen en beschikbaarheid per uur, en (ext54, migratie 6)
# de prestaties: toestellen, poorten, delen, metingen en een samenvatting per uur, (ext55, migratie 7) de ontdekking: de
# inventaris van de toestellen met hun rol, hun diensten, de rondes en de gebeurtenissen, en (ext56, migratie 8) het
# configuratiebeheer: de bronnen, hun versies (zonder geheimen), de stand van de regels en de gebeurtenissen, en (ext57, migratie 9)
# de IP-analyse: aanmeldingen per uur (aanm) en de stand per bron (aanm_bron), en (ext59, migratie 10) het meldingsbeleid
# (mb_*: meldingen, verzendingen, beleid, schema's, eenmalige codes) en de passieve monitors (pas_*: syslogregels, traps). Een eigen bestand
# naast inzicht.db: korte transacties (geen wachten op de 10-minutentaak die inzicht.db tijdens HTTP-oproepen vasthoudt), eigen
# migraties via PRAGMA user_version, en een eenvoudige --terug (de tabellen zijn additief: een oudere versie negeert ze).
import os, json, time, sqlite3, threading, contextlib

from . import OPSLAG, E, EI

SQL_1 = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS taak(
  id INTEGER PRIMARY KEY, soort TEXT NOT NULL, prio INTEGER NOT NULL DEFAULT 5,
  status TEXT NOT NULL DEFAULT 'wacht',
  sleutel TEXT, args TEXT NOT NULL DEFAULT '{}', bron TEXT, gpu INTEGER NOT NULL DEFAULT 0, max_s INTEGER NOT NULL DEFAULT 900,
  aangemaakt INTEGER NOT NULL, niet_voor INTEGER NOT NULL DEFAULT 0, vervalt INTEGER, gestart INTEGER, hartslag INTEGER,
  klaar INTEGER, werker TEXT, pogingen INTEGER NOT NULL DEFAULT 0, max_pogingen INTEGER NOT NULL DEFAULT 3,
  voortgang TEXT, resultaat TEXT, fout TEXT, gewijzigd INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS taak_open ON taak(status, prio, niet_voor, id);
CREATE UNIQUE INDEX IF NOT EXISTS taak_uniek ON taak(soort, sleutel) WHERE sleutel IS NOT NULL AND status IN ('wacht','bezig');
CREATE INDEX IF NOT EXISTS taak_gewijzigd ON taak(gewijzigd);
CREATE TABLE IF NOT EXISTS prestatie(ts INTEGER NOT NULL, bron TEXT NOT NULL, soort TEXT NOT NULL, naam TEXT NOT NULL,
  n INTEGER NOT NULL DEFAULT 1, s REAL, p50 REAL, p95 REAL, max REAL, fouten INTEGER NOT NULL DEFAULT 0, extra TEXT);
CREATE INDEX IF NOT EXISTS prestatie_ts ON prestatie(ts, bron, soort);
CREATE TABLE IF NOT EXISTS promptlog(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, proces TEXT, rol TEXT, fase TEXT, model TEXT, model_echt TEXT,
  ms_wand INTEGER, ms_totaal INTEGER, ms_laden INTEGER, ms_prompt INTEGER, ms_gen INTEGER, tok_prompt INTEGER, tok_gen INTEGER,
  tekens_prompt INTEGER, tekens_antwoord INTEGER, num_ctx INTEGER, num_predict INTEGER, temp REAL, formaat TEXT,
  done_reason TEXT, ok INTEGER, fout TEXT, bijsturing TEXT, run TEXT, prompt TEXT, antwoord TEXT);
CREATE INDEX IF NOT EXISTS promptlog_ts ON promptlog(ts);
CREATE INDEX IF NOT EXISTS promptlog_rol ON promptlog(rol, ts);
CREATE TABLE IF NOT EXISTS export(id TEXT PRIMARY KEY, ts INTEGER, dagen INTEGER, anoniem INTEGER, prompts INTEGER,
  status TEXT, taak INTEGER, bestand TEXT, bytes INTEGER, sha256 TEXT, tellingen TEXT, scan TEXT, fout TEXT, door TEXT,
  klaar INTEGER, duur_s REAL);
CREATE TABLE IF NOT EXISTS export_download(ts INTEGER, export TEXT, ip TEXT, ua TEXT);
CREATE TABLE IF NOT EXISTS bijsturing(id TEXT PRIMARY KEY, ts INTEGER, naam TEXT, sha256 TEXT, status TEXT,
  door TEXT, versie TEXT, samenvatting TEXT, ruw TEXT);
CREATE TABLE IF NOT EXISTS wijziging(id TEXT PRIMARY KEY, voorstel TEXT NOT NULL, volgnr INTEGER, soort TEXT, sleutel TEXT,
  oud TEXT, nieuw TEXT, reason TEXT, expected_improvement TEXT, confidence REAL, impact TEXT, status TEXT,
  fout TEXT, ts_beslist INTEGER, door TEXT, versie TEXT);
CREATE INDEX IF NOT EXISTS wijziging_voorstel ON wijziging(voorstel, volgnr);
CREATE TABLE IF NOT EXISTS versie(versie TEXT PRIMARY KEY, ts INTEGER, soort TEXT, voorstel TEXT, basis TEXT, n INTEGER,
  door TEXT, reden TEXT, actief INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS beslislog(ts INTEGER, soort TEXT, sleutel TEXT, actie TEXT, ip TEXT, ua TEXT, reden TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS beslislog_ts ON beslislog(ts);
CREATE TABLE IF NOT EXISTS bron(naam TEXT PRIMARY KEY, ts INTEGER, ok INTEGER, nooit INTEGER, soort_fout TEXT, fout TEXT, tip TEXT,
  recht TEXT, pad TEXT, http INTEGER, ms INTEGER, laatste TEXT, totaal INTEGER DEFAULT 0, laatst_ok INTEGER);
"""

SQL_2 = """
CREATE TABLE IF NOT EXISTS analist_run(id TEXT PRIMARY KEY, ts INTEGER, onderwerp_soort TEXT, onderwerp TEXT, incident TEXT,
  playbook TEXT, playbook_ai TEXT, status TEXT, taak INTEGER, trigger TEXT, budget TEXT, gebruikt TEXT, hypothesen TEXT,
  voor TEXT, na TEXT, verhaal TEXT, acties TEXT, fout TEXT, klaar INTEGER, model TEXT, bijsturing TEXT);
CREATE INDEX IF NOT EXISTS analist_run_inc ON analist_run(incident, ts);
CREATE TABLE IF NOT EXISTS analist_actie(id TEXT PRIMARY KEY, run TEXT NOT NULL, stap INTEGER, ts INTEGER, soort TEXT,
  tool TEXT, args TEXT, ms INTEGER, tok_in INTEGER, tok_uit INTEGER, api INTEGER, ok INTEGER, samenvatting TEXT, feiten TEXT,
  bewijs TEXT, hash TEXT, fout TEXT);
CREATE INDEX IF NOT EXISTS analist_actie_run ON analist_actie(run, stap);
CREATE INDEX IF NOT EXISTS analist_actie_ts ON analist_actie(ts);
CREATE TABLE IF NOT EXISTS analist_bewering(id TEXT PRIMARY KEY, run TEXT NOT NULL, volgnr INTEGER, tekst TEXT, bron TEXT,
  ts_bewijs INTEGER, bewijs TEXT, status TEXT, reden TEXT);
CREATE INDEX IF NOT EXISTS analist_bewering_run ON analist_bewering(run, volgnr);
CREATE TABLE IF NOT EXISTS pcap(id TEXT PRIMARY KEY, ts INTEGER, aanvrager TEXT, run TEXT, incident TEXT, reden TEXT,
  host TEXT, poort INTEGER, proto TEXT, interface TEXT, max_s INTEGER, max_bytes INTEGER, status TEXT, modus TEXT,
  goedgekeurd_door TEXT, ts_besluit INTEGER, ts_start INTEGER, ts_klaar INTEGER, bytes INTEGER, pakketten INTEGER,
  bestand TEXT, sha256 TEXT, analyse TEXT, fout TEXT, taak INTEGER, gewijzigd INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS pcap_status ON pcap(status, ts);
CREATE TABLE IF NOT EXISTS verrijk_cache(sleutel TEXT PRIMARY KEY, ts INTEGER, geldig_tot INTEGER, data TEXT);
CREATE TABLE IF NOT EXISTS budget_dag(dag TEXT, soort TEXT, n INTEGER, PRIMARY KEY(dag, soort)) WITHOUT ROWID;
"""

SQL_3 = """
CREATE TABLE IF NOT EXISTS host(id TEXT PRIMARY KEY, hostname TEXT, ip TEXT, mac TEXT, os TEXT, transport TEXT, gebruiker TEXT,
  poort INTEGER DEFAULT 22, allowed_commands TEXT, ssh_key TEXT, fingerprint TEXT, aan INTEGER NOT NULL DEFAULT 1,
  notitie TEXT, ts INTEGER, laatst INTEGER, laatst_ok INTEGER, status TEXT, fout TEXT);
CREATE TABLE IF NOT EXISTS inspectie(id TEXT PRIMARY KEY, host TEXT NOT NULL, ts INTEGER, trigger TEXT, door TEXT, incident TEXT,
  run TEXT, status TEXT, sets TEXT, duur_ms INTEGER, samenvatting TEXT, verschillen TEXT, bewijs TEXT, fout TEXT);
CREATE INDEX IF NOT EXISTS inspectie_host ON inspectie(host, ts);
CREATE TABLE IF NOT EXISTS inspectie_log(id INTEGER PRIMARY KEY, inspectie TEXT, host TEXT, ts INTEGER, commando TEXT, args TEXT,
  rc INTEGER, ms INTEGER, bytes INTEGER, sha256 TEXT, ok INTEGER, fout TEXT, uitvoer TEXT);
CREATE INDEX IF NOT EXISTS inspectie_log_ins ON inspectie_log(inspectie, id);
CREATE INDEX IF NOT EXISTS inspectie_log_ts ON inspectie_log(ts);
CREATE TABLE IF NOT EXISTS baseline(host TEXT NOT NULL, soort TEXT NOT NULL, sleutel TEXT NOT NULL, eerst INTEGER, laatst INTEGER,
  n INTEGER DEFAULT 1, data TEXT, PRIMARY KEY(host, soort, sleutel)) WITHOUT ROWID;
"""

# ext45 (V5 fase 5): switches (Easy Smart), de Omada-controller en hun AP's/clients, de poortkaart en wat er gebeurde
SQL_4 = """
CREATE TABLE IF NOT EXISTS net_apparaat(id TEXT PRIMARY KEY, soort TEXT NOT NULL, naam TEXT, host TEXT, model TEXT, firmware TEXT, mac TEXT,
  poorten INTEGER, poe INTEGER NOT NULL DEFAULT 0, online INTEGER, ts INTEGER, laatst_ok INTEGER, status TEXT, fout TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS net_poort(switch TEXT NOT NULL, poort INTEGER NOT NULL, ts INTEGER, aan INTEGER, link INTEGER, snelheid TEXT,
  mbit INTEGER, half INTEGER, tx_goed INTEGER, tx_fout INTEGER, rx_goed INTEGER, rx_fout INTEGER, pvid INTEGER,
  poe_aan INTEGER, poe_w REAL, poe_ma INTEGER, poe_v REAL, poe_klasse TEXT, poe_status TEXT, poe_fout INTEGER,
  link_sinds INTEGER, fout_delta INTEGER, poe_max_w REAL, PRIMARY KEY(switch, poort)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS net_meting(ts INTEGER NOT NULL, switch TEXT NOT NULL, poort INTEGER NOT NULL, link INTEGER, snelheid TEXT,
  tx_goed INTEGER, tx_fout INTEGER, rx_goed INTEGER, rx_fout INTEGER, poe_w REAL, poe_status TEXT);
CREATE INDEX IF NOT EXISTS net_meting_poort ON net_meting(switch, poort, ts);
CREATE INDEX IF NOT EXISTS net_meting_ts ON net_meting(ts);
CREATE TABLE IF NOT EXISTS net_client(mac TEXT PRIMARY KEY, naam TEXT, ip TEXT, draadloos INTEGER, ssid TEXT, vlan INTEGER, ap TEXT, ap_mac TEXT,
  radio TEXT, kanaal INTEGER, rssi INTEGER, signaal INTEGER, snr INTEGER, rx_rate INTEGER, tx_rate INTEGER, verkeer_in INTEGER,
  verkeer_uit INTEGER, sinds INTEGER, eerst INTEGER, laatst INTEGER, actief INTEGER NOT NULL DEFAULT 1, gast INTEGER, geblokkeerd INTEGER DEFAULT 0,
  fabrikant TEXT, switch TEXT, switch_poort INTEGER, roams INTEGER NOT NULL DEFAULT 0, data TEXT);
CREATE TABLE IF NOT EXISTS net_client_hist(ts INTEGER NOT NULL, mac TEXT NOT NULL, soort TEXT, van TEXT, naar TEXT);
CREATE INDEX IF NOT EXISTS net_client_hist_mac ON net_client_hist(mac, ts);
CREATE INDEX IF NOT EXISTS net_client_hist_ts ON net_client_hist(ts);
CREATE TABLE IF NOT EXISTS net_gebeurtenis(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, bron TEXT, soort TEXT, ernst TEXT, tekst TEXT,
  apparaat TEXT, poort INTEGER, mac TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS net_gebeurtenis_ts ON net_gebeurtenis(ts);
CREATE TABLE IF NOT EXISTS net_rogue(bssid TEXT PRIMARY KEY, ssid TEXT, kanaal INTEGER, rssi INTEGER, beveiliging TEXT, fabrikant TEXT,
  eerst INTEGER, laatst INTEGER, gezien_door TEXT, kloon INTEGER NOT NULL DEFAULT 0, bekend INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS poortkaart(switch TEXT NOT NULL, poort INTEGER NOT NULL, rol TEXT NOT NULL DEFAULT 'toestel', toestel TEXT,
  naam TEXT, ip TEXT, mac TEXT, notitie TEXT, ts INTEGER, door TEXT, PRIMARY KEY(switch, poort)) WITHOUT ROWID;
"""

# ext53: de bewaking — monitors (ping, tcp, http, dns, tls), hun huidige staat, elke meting (14 d), een samenvatting per uur voor de
# beschikbaarheid (400 d) en de overgangen (neer, terug, onderhoud …)
SQL_5 = """
CREATE TABLE IF NOT EXISTS mon_monitor(id TEXT PRIMARY KEY, naam TEXT, soort TEXT, doel TEXT, poort INTEGER, vraag TEXT, verwacht TEXT,
  bevat TEXT, interval_s INTEGER, ouder TEXT, ouder_eigen INTEGER NOT NULL DEFAULT 0, ouder_auto TEXT, groep TEXT,
  aan INTEGER NOT NULL DEFAULT 1, bron TEXT NOT NULL DEFAULT 'jij', traag_ms INTEGER, cert_dagen INTEGER,
  tls_controle INTEGER NOT NULL DEFAULT 0, notitie TEXT, ts INTEGER, door TEXT, onderhoud_tot INTEGER, onderhoud_reden TEXT);
CREATE TABLE IF NOT EXISTS mon_staat(monitor TEXT PRIMARY KEY, staat TEXT, sinds INTEGER, ts INTEGER, ok INTEGER, ms REAL, fout TEXT,
  reden TEXT, fouten_na_elkaar INTEGER NOT NULL DEFAULT 0, oks_na_elkaar INTEGER NOT NULL DEFAULT 0, cert_tot INTEGER, gemeld INTEGER,
  data TEXT);
CREATE TABLE IF NOT EXISTS mon_meting(ts INTEGER NOT NULL, monitor TEXT NOT NULL, ok INTEGER, ms REAL, fout TEXT);
CREATE INDEX IF NOT EXISTS mon_meting_mon ON mon_meting(monitor, ts);
CREATE INDEX IF NOT EXISTS mon_meting_ts ON mon_meting(ts);
CREATE TABLE IF NOT EXISTS mon_uur(monitor TEXT NOT NULL, uur INTEGER NOT NULL, n INTEGER NOT NULL DEFAULT 0, ok INTEGER NOT NULL DEFAULT 0,
  buiten INTEGER NOT NULL DEFAULT 0, ms_som REAL NOT NULL DEFAULT 0, ms_n INTEGER NOT NULL DEFAULT 0, ms_max REAL,
  PRIMARY KEY(monitor, uur)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS mon_gebeurtenis(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, monitor TEXT, soort TEXT, ernst TEXT, tekst TEXT,
  data TEXT);
CREATE INDEX IF NOT EXISTS mon_gebeurtenis_ts ON mon_gebeurtenis(ts);
CREATE INDEX IF NOT EXISTS mon_gebeurtenis_mon ON mon_gebeurtenis(monitor, ts);
"""

# ext54: prestaties — toestellen (SNMP, OPNsense, Proxmox, deze server, Omada-AP's), hun staat, metingen per ronde (14 d) van het
# toestel, de poorten en de delen (VM's, opslag, gateways, radio's), een gewogen samenvatting per uur (400 d) en de gebeurtenissen.
# De nieuwe kolommen van de bewaking (verlies, jitter, drempels) komen er via KOLOMMEN bij (idempotent, nullable: de INSERTs van
# ext53 noemen hun kolommen, dus na --terug blijven die geldig).
SQL_6 = """
CREATE TABLE IF NOT EXISTS prs_toestel(id TEXT PRIMARY KEY, naam TEXT, bron TEXT NOT NULL, adres TEXT, poort INTEGER, versie TEXT,
  aan INTEGER NOT NULL DEFAULT 1, groep TEXT, notitie TEXT, ts INTEGER, door TEXT, cpu_pct INTEGER, mem_pct INTEGER, schijf_pct INTEGER,
  poort_pct INTEGER, fout_pm INTEGER);
CREATE TABLE IF NOT EXISTS prs_staat(toestel TEXT PRIMARY KEY, staat TEXT, sinds INTEGER, ts INTEGER, ok INTEGER, ms REAL, fout TEXT,
  reden TEXT, fouten_na_elkaar INTEGER NOT NULL DEFAULT 0, info TEXT, drempels TEXT);
CREATE TABLE IF NOT EXISTS prs_teller(toestel TEXT PRIMARY KEY, ts REAL, vingerafdruk TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS prs_meting(ts INTEGER NOT NULL, toestel TEXT NOT NULL, cpu REAL, mem REAL, schijf REAL, gpu REAL, vram REAL,
  clients INTEGER);
CREATE INDEX IF NOT EXISTS prs_meting_t ON prs_meting(toestel, ts);
CREATE INDEX IF NOT EXISTS prs_meting_ts ON prs_meting(ts);
CREATE TABLE IF NOT EXISTS prs_poort(toestel TEXT NOT NULL, poort TEXT NOT NULL, idx INTEGER, naam TEXT, alias TEXT, status TEXT, mbit REAL,
  ts INTEGER, in_bps REAL, uit_bps REAL, pct REAL, fout_pm REAL, weg_pm REAL, bits INTEGER, zeker INTEGER, PRIMARY KEY(toestel, poort))
  WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS prs_poort_meting(ts INTEGER NOT NULL, toestel TEXT NOT NULL, poort TEXT NOT NULL, in_bps REAL, uit_bps REAL,
  pct REAL, fout_pm REAL, weg_pm REAL);
CREATE INDEX IF NOT EXISTS prs_poort_meting_p ON prs_poort_meting(toestel, poort, ts);
CREATE INDEX IF NOT EXISTS prs_poort_meting_ts ON prs_poort_meting(ts);
CREATE TABLE IF NOT EXISTS prs_deel(toestel TEXT NOT NULL, deel TEXT NOT NULL, soort TEXT, naam TEXT, status TEXT, ts INTEGER, cpu REAL,
  mem REAL, schijf REAL, in_bps REAL, uit_bps REAL, ms REAL, jitter REAL, verlies REAL, belasting REAL, aantal INTEGER,
  PRIMARY KEY(toestel, deel)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS prs_deel_meting(ts INTEGER NOT NULL, toestel TEXT NOT NULL, deel TEXT NOT NULL, cpu REAL, mem REAL, schijf REAL,
  in_bps REAL, uit_bps REAL, ms REAL, jitter REAL, verlies REAL, belasting REAL, aantal INTEGER);
CREATE INDEX IF NOT EXISTS prs_deel_meting_d ON prs_deel_meting(toestel, deel, ts);
CREATE INDEX IF NOT EXISTS prs_deel_meting_ts ON prs_deel_meting(ts);
CREATE TABLE IF NOT EXISTS prs_uur(toestel TEXT NOT NULL, sleutel TEXT NOT NULL, uur INTEGER NOT NULL, w REAL NOT NULL DEFAULT 0,
  som REAL NOT NULL DEFAULT 0, max REAL, PRIMARY KEY(toestel, sleutel, uur)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS prs_uur_uur ON prs_uur(uur);
CREATE TABLE IF NOT EXISTS prs_gebeurtenis(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, toestel TEXT, soort TEXT, ernst TEXT, tekst TEXT,
  data TEXT);
CREATE INDEX IF NOT EXISTS prs_gebeurtenis_ts ON prs_gebeurtenis(ts);
CREATE INDEX IF NOT EXISTS prs_gebeurtenis_t ON prs_gebeurtenis(toestel, ts);
"""
# ext55: de ontdekking — één inventaris van de toestellen (samengevoegd uit wat het verslag al weet), hun diensten, de rondes en wat er
# gebeurde. Geen commentaar in de SQL zelf: _migreer knipt op ';'. De kolommen:
#   ont_toestel.id     't' + netwerk.kort(c, mac), of 'i' + kort(c, 'ip:' + ip) zonder MAC — nooit een MAC (komt in sleutels en ids)
#   rol_bron           'auto' (de regels) of 'jij' (rol_eigen gezet); rol_redenen = JSON [{rol, w, reden}]; rol_zeker 0..1
#   rol_eigen          jouw rol (wint altijd); NULL = automatisch. naam_eigen idem voor de naam
#   bewaken            NULL = volgens de rol, 0/1 = jouw keuze
#   wisselend          een lokaal beheerd (willekeurig) MAC-adres: niet vanzelf monitors (jouw keuze wint); zonder jouw rol,
#                      naam, keuze of notitie korter bewaard (14 d)
#   ap / switch        het id van het AP ('ap:' + MAC) of de switch ('sw:<naam>') uit net_apparaat (in de API alleen gehasht)
#   bronnen            JSON {veld: bron}: waar elke waarde vandaan komt ("fabrikant volgens OPNsense")
#   data               JSON: alias, signalen voor de rollen (eigen server, Proxmox, inspecteur …)
#   ont_gebeurtenis.soort  toestel_nieuw, ip_wissel, rol_wissel, dienst_nieuw, weg, terug (tekst: namen en IP's, nooit een MAC)
SQL_7 = """
CREATE TABLE IF NOT EXISTS ont_toestel(id TEXT PRIMARY KEY, mac TEXT, ip TEXT, ip6 TEXT, vlan INTEGER, net TEXT, intf TEXT,
  naam TEXT, hostname TEXT, fabrikant TEXT, model TEXT, firmware TEXT, os TEXT,
  rol TEXT, rol_bron TEXT, rol_zeker REAL, rol_redenen TEXT, rol_eigen TEXT, naam_eigen TEXT, notitie TEXT, bewaken INTEGER,
  wisselend INTEGER NOT NULL DEFAULT 0, draadloos INTEGER, ap TEXT, switch TEXT, switch_poort TEXT,
  eerst INTEGER, laatst INTEGER, actief INTEGER NOT NULL DEFAULT 1, bronnen TEXT, snmp TEXT, data TEXT, ts INTEGER, door TEXT);
CREATE INDEX IF NOT EXISTS ont_toestel_ip ON ont_toestel(ip);
CREATE INDEX IF NOT EXISTS ont_toestel_mac ON ont_toestel(mac);
CREATE TABLE IF NOT EXISTS ont_dienst(toestel TEXT NOT NULL, proto TEXT NOT NULL, poort INTEGER NOT NULL, open INTEGER,
  product TEXT, versie TEXT, eerst INTEGER, laatst INTEGER, PRIMARY KEY(toestel, proto, poort)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ont_scan(id TEXT PRIMARY KEY, ts INTEGER NOT NULL, net TEXT, soort TEXT, doelen INTEGER, levend INTEGER,
  nieuw INTEGER, duur_ms INTEGER, fout TEXT, door TEXT);
CREATE INDEX IF NOT EXISTS ont_scan_ts ON ont_scan(ts);
CREATE TABLE IF NOT EXISTS ont_gebeurtenis(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, toestel TEXT, soort TEXT,
  tekst TEXT);
CREATE INDEX IF NOT EXISTS ont_gebeurtenis_ts ON ont_gebeurtenis(ts);
"""
# ext56 (migratie 8): configuratiebeheer. Prefix conf_ (cfg_ is van v1/ext6/ext24). Geen commentaar of ';' in de SQL zelf
# (_migreer knipt op ';'); de uitleg staat hier:
#   conf_bron         één rij per bron: 'opnsense', 'omada', 'sw:<naam>' (zelfde id als net_apparaat); status uit / niet ingesteld / weg /
#                     fout / ok; data = JSON zonder geheimen of ruwe waarden (namen, extra pagina's al geredigeerd, tijdstippen)
#   conf_versie       inhoud = zlib van de canonieke tekst (UTF-8, geheimen al merktekens); hash = sha256 van die tekst; canon =
#                     '<CANON_VERSIE>:<scope>'; wijz = JSON {plus, min, secties, eerste, formaat, migratie} t.o.v. de vorige versie;
#                     behouden = vastgezet (hoogstens 20 per bron); gebruiker/besch/revisie_ts uit de <revision> van config.xml
#   conf_regel_stand  per (bron, regel) op de nieuwste versie: ok 1 / 0 / NULL (nvt), sinds, gemeld (0 te melden, 1 gemeld/niets,
#                     2 stil, 3 opgelost te melden), detail ≤ 300 (nooit een geheim; nooit in een melding, detectie of feit)
#   conf_gebeurtenis  eerste, gewijzigd, formaat, migratie, fout, ok, regel_fout, regel_ok, regel_weer, melding, opgeschoond, weg —
#                     tellingen, kale sectienamen, regeltitels en bronnamen, nooit waarden (180 dagen bewaard)
SQL_8 = """
CREATE TABLE IF NOT EXISTS conf_bron(id TEXT PRIMARY KEY, soort TEXT, naam TEXT, host TEXT, ts INTEGER, laatst_ok INTEGER, status TEXT,
  fout TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS conf_versie(id INTEGER PRIMARY KEY AUTOINCREMENT, bron TEXT, ts INTEGER, hash TEXT, canon TEXT, regels INTEGER,
  grootte INTEGER, inhoud BLOB, gebruiker TEXT, besch TEXT, revisie_ts INTEGER, wijz TEXT, behouden INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS conf_versie_bron ON conf_versie(bron, ts);
CREATE TABLE IF NOT EXISTS conf_regel_stand(bron TEXT, regel TEXT, ts INTEGER, ok INTEGER, versie INTEGER, detail TEXT, sinds INTEGER,
  gemeld INTEGER DEFAULT 0, PRIMARY KEY(bron, regel));
CREATE TABLE IF NOT EXISTS conf_gebeurtenis(id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, bron TEXT, soort TEXT, ernst TEXT,
  tekst TEXT, versie INTEGER, data TEXT);
CREATE INDEX IF NOT EXISTS conf_gebeurtenis_ts ON conf_gebeurtenis(ts)
"""
# (tabel, kolom, type): kolommen die na de eerste uitrol van een tabel bijkwamen; idempotent bij elke migratie (PRAGMA table_info)
KOLOMMEN = [("mon_meting", "verlies", "REAL"), ("mon_meting", "jitter", "REAL"),
            ("mon_uur", "ms_min", "REAL"), ("mon_uur", "verzonden", "INTEGER"), ("mon_uur", "ontvangen", "INTEGER"),
            ("mon_uur", "jitter_som", "REAL"), ("mon_uur", "jitter_n", "INTEGER"),
            ("mon_monitor", "verlies_pct", "INTEGER"), ("mon_monitor", "jitter_ms", "INTEGER")]

# ext57 (IP-analyse), additief. Geen commentaar in de SQL zelf (_migreer knipt op ';'); de kolommen:
#   aanm.uur         begin van het uur (UTC-epoch, zoals fw_log.uur); eerst/laatst = epoch van de eerste/laatste poging in dat uur
#   aanm.van         bron-IP in canonieke vorm, '?' zonder adres, 'lokaal' voor een console, '(meer adressen)' boven de grens
#   aanm.gebruiker   na het beleid van kern.ipanalyse.regels (mislukte namen die op een geheim lijken: «geheim·xxxx»); onbekend = ''
#   aanm.doel        label van de machine (firewall, syslogbestand, Proxmox-node, inspecteurhost, 'deze server'); doel_ip haar adres
#   aanm.voorbeeld   één ruwe regel (≤ 200 tekens) met de naam vervangen zoals in gebruiker; leeg als dat niet zeker kan
#   aanm_bron        één rij per bron; fout = alleen '<bron>/<stap>: <soort>', tip = vaste tekst, cursor en data = JSON (tellingen)
SQL_9 = """
CREATE TABLE IF NOT EXISTS aanm(uur INTEGER NOT NULL, bron TEXT NOT NULL, van TEXT NOT NULL, gebruiker TEXT NOT NULL, doel TEXT NOT NULL,
  dienst TEXT NOT NULL, methode TEXT NOT NULL, resultaat TEXT NOT NULL, n INTEGER NOT NULL, eerst INTEGER, laatst INTEGER, doel_ip TEXT,
  voorbeeld TEXT, PRIMARY KEY(uur, bron, van, gebruiker, doel, dienst, methode, resultaat)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS aanm_van ON aanm(van, uur);
CREATE INDEX IF NOT EXISTS aanm_doel ON aanm(doel, uur);
CREATE TABLE IF NOT EXISTS aanm_bron(id TEXT PRIMARY KEY, ts INTEGER, laatst_ok INTEGER, status TEXT, fout TEXT, tip TEXT, cursor TEXT,
  data TEXT);
"""

# ext59 (meldingsbeleid en passieve monitors), additief en alleen DDL (CREATE … IF NOT EXISTS, dus herhaalbaar); het zaad (voorbeelden)
# komt uit kern.meldbeleid.zaai(), nooit uit de migratie. Geen commentaar in de SQL zelf (_migreer knipt op ';'); de kolommen:
#   mb_melding     één probleem (bron, sleutel) met begin en einde; staat open / bevestigd / opgelost; ernst info / laag / midden / hoog;
#                  stap = index van de volgende stap, volgende = epoch waarop die mag (NULL = niets meer); claim = epoch van de lopende
#                  verzending (CAS); kanalen = JSON-lijst (alleen voor de GUI); data = JSON per bron, nooit geheimen. De gedeeltelijke
#                  unieke index houdt één niet-opgeloste rij per (bron, sleutel)
#   mb_verzending  de outbox: ok NULL = onderweg, 1 ok, 0 fout, -1 bewust overgeslagen; fout = een vast foutwoord; opnieuw_na/poging =
#                  herkansing (eigen gedeeltelijke indexen; mb_verzending_herkans zonder kanaal voor de tik); bundel = id van de eerste
#                  rij van een gebundeld bericht. mb_melding_claim en mb_verzending_ok_ts: de tik (oude claims, uurtelling) zonder volledige scan
#   mb_beleid      beleid (def = JSON), volgorde, aan_ts = laatste keer aangezet; mb_schema: stilte- en onderhoudsschema's (def = JSON)
#   mb_code        eenmalige codes voor bevestigen (e) en 1 u stil (s) buiten de GUI; gebruikt = epoch van de atomaire claim
#   pas_regel      eigen syslog- en trapregels en aanpassingen van ingebouwde (ingebouwd=1); def = JSON met o.a. modus proef / aan / uit
#   pas_treffer    syslogtreffers per blok van 300 s (regeltijd), regel, host en sleutel; voorbeeld ≤ 200 tekens, al geredigeerd
#   pas_trap       ontvangen traps; geldig = ok / ongecontroleerd / community / onbekend / te_veel / stuk; nooit de community zelf
#   pas_bron       stand per passieve bron (syslog, trap) en de meldwachter (data.hart, pid, versie, start)
SQL_10 = """
CREATE TABLE IF NOT EXISTS mb_melding(id INTEGER PRIMARY KEY, bron TEXT NOT NULL, sleutel TEXT NOT NULL, staat TEXT NOT NULL,
  ernst TEXT NOT NULL, titel TEXT NOT NULL, tekst TEXT, toestel TEXT, groep TEXT, rol TEXT, link TEXT, eerst INTEGER NOT NULL,
  laatst INTEGER NOT NULL, opgelost_ts INTEGER, n INTEGER NOT NULL DEFAULT 1, beleid TEXT, beleid_ts INTEGER, stap INTEGER NOT NULL DEFAULT 0,
  volgende INTEGER, herhaald INTEGER NOT NULL DEFAULT 0, stil_tot INTEGER, bevestigd_ts INTEGER, bevestigd_door TEXT, notitie TEXT,
  kanalen TEXT, claim INTEGER, msgid TEXT, data TEXT, gewijzigd INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS mb_melding_open ON mb_melding(bron, sleutel) WHERE staat <> 'opgelost';
CREATE INDEX IF NOT EXISTS mb_melding_staat ON mb_melding(staat, volgende);
CREATE INDEX IF NOT EXISTS mb_melding_eerst ON mb_melding(eerst);
CREATE INDEX IF NOT EXISTS mb_melding_opgelost ON mb_melding(opgelost_ts) WHERE opgelost_ts IS NOT NULL;
CREATE INDEX IF NOT EXISTS mb_melding_claim ON mb_melding(claim) WHERE claim IS NOT NULL;
CREATE TABLE IF NOT EXISTS mb_verzending(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, melding INTEGER, soort TEXT NOT NULL,
  kanaal TEXT NOT NULL, stap INTEGER, ok INTEGER, fout TEXT, bundel INTEGER, opnieuw_na INTEGER, poging INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS mb_verzending_melding ON mb_verzending(melding, ts);
CREATE INDEX IF NOT EXISTS mb_verzending_kanaal ON mb_verzending(kanaal, ts);
CREATE INDEX IF NOT EXISTS mb_verzending_opnieuw ON mb_verzending(kanaal, opnieuw_na) WHERE ok=0 AND opnieuw_na IS NOT NULL;
CREATE INDEX IF NOT EXISTS mb_verzending_onderweg ON mb_verzending(kanaal, id) WHERE ok IS NULL;
CREATE INDEX IF NOT EXISTS mb_verzending_herkans ON mb_verzending(opnieuw_na) WHERE ok=0 AND opnieuw_na IS NOT NULL;
CREATE INDEX IF NOT EXISTS mb_verzending_ok_ts ON mb_verzending(ts) WHERE ok=1;
CREATE TABLE IF NOT EXISTS mb_beleid(id TEXT PRIMARY KEY, naam TEXT NOT NULL, actief INTEGER NOT NULL DEFAULT 0, volgorde INTEGER NOT NULL,
  def TEXT NOT NULL, aan_ts INTEGER, gewijzigd INTEGER, door TEXT);
CREATE TABLE IF NOT EXISTS mb_schema(id TEXT PRIMARY KEY, naam TEXT NOT NULL, actief INTEGER NOT NULL DEFAULT 0, soort TEXT NOT NULL,
  def TEXT NOT NULL, gewijzigd INTEGER, door TEXT);
CREATE TABLE IF NOT EXISTS mb_code(token TEXT PRIMARY KEY, ts INTEGER NOT NULL, soort TEXT NOT NULL, melding INTEGER NOT NULL, kanaal TEXT,
  geldig_tot INTEGER NOT NULL, gebruikt INTEGER, resultaat TEXT);
CREATE INDEX IF NOT EXISTS mb_code_melding ON mb_code(melding, ts);
CREATE TABLE IF NOT EXISTS pas_regel(id TEXT PRIMARY KEY, soort TEXT NOT NULL, ingebouwd INTEGER NOT NULL DEFAULT 0, actief INTEGER NOT NULL DEFAULT 1,
  def TEXT NOT NULL, gewijzigd INTEGER, door TEXT);
CREATE TABLE IF NOT EXISTS pas_treffer(blok INTEGER NOT NULL, regel TEXT NOT NULL, host TEXT NOT NULL, sleutel TEXT NOT NULL, n INTEGER NOT NULL,
  eerst INTEGER, laatst INTEGER, voorbeeld TEXT, PRIMARY KEY(blok, regel, host, sleutel)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS pas_treffer_regel ON pas_treffer(regel, blok);
CREATE TABLE IF NOT EXISTS pas_trap(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, van TEXT NOT NULL, toestel TEXT, versie TEXT, pdu TEXT,
  oid TEXT, naam TEXT, ernst TEXT, geldig TEXT NOT NULL, gebruiker TEXT, varbinds TEXT, regel TEXT);
CREATE INDEX IF NOT EXISTS pas_trap_ts ON pas_trap(ts);
CREATE INDEX IF NOT EXISTS pas_trap_van ON pas_trap(van, ts);
CREATE TABLE IF NOT EXISTS pas_bron(id TEXT PRIMARY KEY, ts INTEGER, laatst_ok INTEGER, status TEXT, fout TEXT, tip TEXT, cursor TEXT, data TEXT)
"""

# wachtrij.voeg_toe(eenmalig=True) zoekt ook afgewerkte taken, dus zonder status: de gedeeltelijke index taak_uniek helpt daar niet
SQL_11 = "CREATE INDEX IF NOT EXISTS taak_sleutel ON taak(soort, sleutel)"

MIGRATIES = [(1, SQL_1), (2, SQL_2), (3, SQL_3), (4, SQL_4), (5, SQL_5), (6, SQL_6), (7, SQL_7), (8, SQL_8), (9, SQL_9), (10, SQL_10), (11, SQL_11)]
_KLAAR = set()
_LOCK = threading.Lock()


def pad():
    return E("WERK_DB") or os.path.join(OPSLAG, "werk.db")


def nu():
    v = os.environ.get("INZ_NU")                      # alleen tests: gesimuleerde tijd (zelfde als v2.kern.nu)
    return int(float(v)) if v else int(time.time())


def stempel():
    """Wijzigingsstempel (µs, echte tijd, stijgend): voor 'gewijzigd'-kolommen die de SSE-bron volgt. Niet nu(): met een
    bevroren testtijd of twee wijzigingen in dezelfde seconde zou de bron een wijziging missen."""
    global _LAATSTE_STEMPEL
    with _LOCK:
        t = max(time.time_ns() // 1000, _LAATSTE_STEMPEL + 1)
        _LAATSTE_STEMPEL = t
    return t


_LAATSTE_STEMPEL = 0


def _factory():
    try:
        from . import meet
        return meet.factory()
    except Exception:
        return sqlite3.Connection


def verbind(timeout=10, schrijven=True):
    """Verbinding met werk.db: autocommit (expliciete transacties met transactie()), Row, WAL, migraties één keer per proces."""
    p = pad()
    if schrijven:
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    c = sqlite3.connect(p, timeout=timeout, isolation_level=None, factory=_factory(), check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
    if p not in _KLAAR:
        with _LOCK:
            if p not in _KLAAR:
                _migreer(c)
                _KLAAR.add(p)
    c.execute("PRAGMA synchronous=NORMAL")
    return c


def _wal(c, wacht_s=30.0):
    """Zet WAL aan. De omschakeling van een rollback-journal naar WAL wacht niet op de busy-timeout: start een tweede proces
    (werker, webdienst, meldwachter) op hetzelfde moment, dan geeft SQLite meteen 'database is locked'. Daarom zelf opnieuw
    proberen, tot wacht_s; daarna de fout zoals voorheen."""
    eind = time.monotonic() + wacht_s
    pauze = 0.02
    while True:
        try:
            c.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError as e:
            if "locked" not in str(e) and "busy" not in str(e) or time.monotonic() >= eind:
                raise
            time.sleep(pauze)
            pauze = min(pauze * 2, 0.5)


def _migreer(c):
    _wal(c)
    v = c.execute("PRAGMA user_version").fetchone()[0]
    for nr, sql in MIGRATIES:
        if v < nr:
            c.execute("BEGIN IMMEDIATE")
            try:
                v = c.execute("PRAGMA user_version").fetchone()[0]   # binnen het slot opnieuw: een ander proces kan net gemigreerd hebben
                if v < nr:
                    for stuk in [s.strip() for s in sql.split(";") if s.strip()]:
                        c.execute(stuk)
                    c.execute(f"PRAGMA user_version={nr}")
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
            v = max(v, nr)
    try:                                               # kolom die na de eerste uitrol bijkwam (additief)
        kol = {r[1] for r in c.execute("PRAGMA table_info(pcap)")}
        if kol and "gewijzigd" not in kol:
            c.execute("ALTER TABLE pcap ADD COLUMN gewijzigd INTEGER NOT NULL DEFAULT 0")
    except sqlite3.Error:
        pass
    _kolommen(c)


def _kolommen(c):
    """KOLOMMEN toevoegen waar ze ontbreken (ext54). Eén keer per proces, in één transactie; een kolom die er al staat, wordt
    overgeslagen (een tweede ALTER … ADD zou 'duplicate column name' werpen en elke verbinding laten falen)."""
    try:
        bestaand = {}
        for tabel in {t for t, _, _ in KOLOMMEN}:
            bestaand[tabel] = {r[1] for r in c.execute(f"PRAGMA table_info({tabel})")}
        nodig = [(t, k, ty) for t, k, ty in KOLOMMEN if bestaand.get(t) and k not in bestaand[t]]
        if not nodig:
            return
        c.execute("BEGIN IMMEDIATE")
        try:
            for t, k, ty in nodig:
                if k not in {r[1] for r in c.execute(f"PRAGMA table_info({t})")}:
                    c.execute(f"ALTER TABLE {t} ADD COLUMN {k} {ty}")
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
    except sqlite3.Error as ex:
        print("kern.werkdb: kolommen toevoegen mislukt:", ex, file=__import__("sys").stderr, flush=True)


@contextlib.contextmanager
def transactie(c):
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
    except BaseException:
        c.execute("ROLLBACK")
        raise
    else:
        c.execute("COMMIT")


@contextlib.contextmanager
def open_db(timeout=10):
    c = verbind(timeout)
    try:
        yield c
    finally:
        c.close()


def js(x):
    return json.dumps(x, ensure_ascii=False, separators=(",", ":"), default=str)


def uit_js(s, d=None):
    if s is None or s == "":
        return d
    try:
        return json.loads(s)
    except (TypeError, ValueError):
        return d


def meta_lees(c, k, d=None):
    r = c.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
    return uit_js(r[0], d) if r else d


def meta_zet(c, k, v):
    c.execute("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, js(v)))


def beslis_log(c, soort, sleutel, actie, ip=None, ua=None, reden=None, data=None):
    c.execute("INSERT INTO beslislog(ts, soort, sleutel, actie, ip, ua, reden, data) VALUES(?,?,?,?,?,?,?,?)",
              (nu(), soort, str(sleutel), actie, ip, (ua or "")[:200] or None, (reden or "")[:500] or None,
               js(data) if data is not None else None))


def grootte():
    tot = 0
    for ext in ("", "-wal", "-shm"):
        try:
            tot += os.path.getsize(pad() + ext)
        except OSError:
            pass
    return tot


def tellingen(c):
    uit = {}
    for (naam,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
        try:
            uit[naam] = c.execute(f'SELECT COUNT(*) FROM "{naam}"').fetchone()[0]
        except sqlite3.Error:
            pass
    return uit


BEWAAR = {"promptlog": ("V5_PROMPTLOG_DAGEN", 30, "ts"), "prestatie": ("V5_PRESTATIE_DAGEN", 90, "ts"),
          "export_download": ("V5_WACHTRIJ_DAGEN", 90, "ts"), "beslislog": (None, 365, "ts"),
          "analist_actie": ("V5_ANALIST_BEWAAR_D", 90, "ts"), "analist_bewering": (None, 90, None), "analist_run": ("V5_ANALIST_BEWAAR_D", 90, "ts"),
          "pcap": (None, 90, "ts"), "inspectie_log": (None, 180, "ts"), "inspectie": (None, 365, "ts"),
          "net_meting": ("V5_NETWERK_METING_D", 14, "ts"), "net_client_hist": (None, 90, "ts"), "net_gebeurtenis": (None, 180, "ts"),
          "ont_scan": (None, 90, "ts"), "ont_gebeurtenis": (None, 90, "ts"), "conf_gebeurtenis": (None, 180, "ts"),
          "aanm": ("V5_AANM_BEWAAR_D", 90, "uur"),
          "mb_melding": ("V5_MB_BEWAAR_D", 180, "opgelost_ts"), "mb_verzending": (None, 90, "ts"), "mb_code": (None, 30, "ts"),
          "pas_treffer": ("V5_PAS_BEWAAR_D", 30, "blok"), "pas_trap": ("V5_PAS_BEWAAR_D", 30, "ts")}
# Het bereik van een instelbare bewaartermijn (zelfde als het register en het scherm): 0 of een te kleine waarde is de ondergrens, nooit
# 'niet opruimen'. mb_melding: alleen opgeloste rijen (opgelost_ts NULL valt nooit onder '<'). Het plafond van pas_trap (50 000 rijen)
# houden de ontvanger en meldbeleid.opruimen bij, niet de tijd.
BEWAAR_BEREIK = {"aanm": (7, 400), "mb_melding": (30, 730), "pas_treffer": (7, 400), "pas_trap": (7, 400)}


def opruimen(c, ts=None):
    """Bewaarbeleid van werk.db. Geeft {tabel: verwijderd}."""
    t = ts or nu()
    uit = {}
    tabellen = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for tabel, (opt, d, kol) in BEWAAR.items():
        if tabel not in tabellen or kol is None:
            continue
        dagen = EI(opt, d) if opt else d                    # ext47: EI — een ongeldige waarde breekt het onderhoud niet meer
        if tabel in BEWAAR_BEREIK:                          # ext57/59: hetzelfde bereik als het pakket (ipanalyse.bewaar_d(), meldbeleid.bewaar_d());
            lo, hi = BEWAAR_BEREIK[tabel]                   # 0 is hier dus de ondergrens, nooit 'niet opruimen' (geen import: werkt ook zonder het pakket)
            dagen = max(lo, min(hi, dagen))
        if dagen <= 0:                                      # 0 of minder = niet opruimen (vroeger: alles gewist)
            continue
        uit[tabel] = c.execute(f"DELETE FROM {tabel} WHERE {kol} < ?", (t - dagen * 86400,)).rowcount
    if "analist_bewering" in tabellen and "analist_run" in tabellen:
        uit["analist_bewering"] = c.execute("DELETE FROM analist_bewering WHERE run NOT IN (SELECT id FROM analist_run)").rowcount
    dagen = EI("V5_WACHTRIJ_DAGEN", 30)
    uit["taak"] = 0 if dagen <= 0 else c.execute("DELETE FROM taak WHERE status NOT IN ('wacht','bezig') AND COALESCE(klaar, gewijzigd, aangemaakt) < ?",
                            (t - dagen * 86400,)).rowcount
    if "verrijk_cache" in tabellen:
        uit["verrijk_cache"] = c.execute("DELETE FROM verrijk_cache WHERE geldig_tot < ?", (t - 86400,)).rowcount
    if "budget_dag" in tabellen:
        uit["budget_dag"] = c.execute("DELETE FROM budget_dag WHERE dag < ?", (time.strftime("%Y-%m-%d", time.localtime(t - 40 * 86400)),)).rowcount
    try:
        c.execute("PRAGMA optimize")
    except sqlite3.Error:
        pass
    return uit
