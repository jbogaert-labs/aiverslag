# AI-verslag — alle instellingen (/etc/aiverslag.env)

*Gemaakt met `python -m kern.instellingen --lijst` (Inzicht 67.0). 643 instellingen. Bron: `aiverslag/kern/instellingen_lijst.py`. Geheim = de waarde komt nooit in de webinterface of een export. English: [settings.md](settings.md).*


## OPNsense: API, sleutels, aliassen en logs

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `OPN_URL` | url | `—` | Adres van de OPNsense-API, bv. https://192.168.1.1 (eventueel met poort). Verplicht: zonder deze sleutel starten de uurlijkse analyse en de webdienst niet. *(verplicht)* |
| `OPN_KEY` | tekst · geheim | `—` | Key-helft van de OPNsense-API-sleutel om te lezen (dashboards, logs, diagnose). Verplicht. Inzicht valt erop terug om te schrijven en voor firmware als daar geen aparte sleutel voor is. *(verplicht)* |
| `OPN_SECRET` | tekst · geheim | `—` | Secret-helft bij OPN_KEY. Verplicht, net als OPN_KEY. *(verplicht)* |
| `OPN_KEY_RW` | tekst · geheim | `<OPN_KEY>` | Key van een aparte API-gebruiker die mag schrijven: knoppen van Inzicht (aliassen, regels, CrowdSec, Maltrail) en de v1-knoppen als OPN_WKEY ontbreekt. Leeg = de leessleutel. |
| `OPN_SECRET_RW` | tekst · geheim | `<OPN_SECRET>` | Secret-helft bij OPN_KEY_RW; alleen samen met OPN_KEY_RW gebruikt. |
| `OPN_WKEY` | tekst · geheim | `<OPN_KEY_RW>` | Schrijfsleutel (key) voor de v1-knoppen: Fix (IP blokkeren, dienst starten), quarantaine, valstrik en CrowdSec-unban. Zonder OPN_WKEY/OPN_WSECRET neemt v1 OPN_KEY_RW/OPN_SECRET_RW. |
| `OPN_WSECRET` | tekst · geheim | `<OPN_SECRET_RW>` | Secret-helft bij OPN_WKEY; ontbreekt een van beide, dan geldt het paar OPN_KEY_RW/OPN_SECRET_RW. |
| `OPN_KEY_FW` | tekst · geheim | `<OPN_KEY>` | Key van een aparte API-gebruiker met het recht System: Firmware (versie, updates en 's nachts pkg audit). Leeg = de leessleutel, die dan dat recht nodig heeft. |
| `OPN_SECRET_FW` | tekst · geheim | `<OPN_SECRET>` | Secret-helft bij OPN_KEY_FW; alleen samen met OPN_KEY_FW gebruikt. |
| `OPN_API_USER` | tekst | `aiverslag` | Naam (begin van de naam) van de OPNsense-API-gebruiker van het AI-verslag: diens configuratiewijzigingen tellen als eigen werk (laag). Let op: v1 neemt één naam, v3 leest een komma-lijst. |
| `CFG_USERS` | lijst | `—` | Gekende beheerders (OPNsense-gebruikersnamen, komma-gescheiden). Na de leerperiode van 7 dagen is een configuratiewijziging door een onbekende gebruiker verdacht; door deze namen nooit. |
| `API_CACHE_S` | kommagetal (s) | `30` | Hoelang de webdienst een antwoord van de OPNsense-API hergebruikt voor hij het opnieuw vraagt; tijdens een analyse-run vervalt niets. 0 = telkens opnieuw vragen. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `WAN_IP` | lijst | `<uit OPNsense>` | Je publieke WAN-adres(sen), komma-gescheiden; leeg = gelezen uit de WAN-interface. Voor Shodan, eigen diensten en topologie. Let op: zonder waarde gebruikt de CTI-poortwachter een vast adres uit de code (ext8). |
| `BLOCK_ALIAS` | tekst | `AI_Blocklist` | OPNsense-alias waarin de Fix-knop ‘IP blokkeren’ (en de blokkeerknop in de noodmelding) externe adressen zet. Er moet een blokkeerregel met deze alias bestaan. |
| `PROTECT_IPS` | lijst | `—` | Publieke IP-adressen (exact) die nooit geblokkeerd worden: niet door de Fix-knop en (sinds ext47) niet door de knop ⛔ Blokkeer in een noodmelding of de app. Ook geen CTI-opzoeking of Zenarmor-banvoorstel. |
| `QUAR_ALIAS` | tekst | `AI_Quarantaine` | OPNsense-alias voor toestellen in quarantaine. ‘Instellen’ maakt hem aan met zwevende regels die alleen DNS en DHCP naar de firewall toelaten en de rest blokkeren. |
| `QUAR_H` | kommagetal (u) | `4` | Duur van een quarantaine via de knop in de noodmelding of de app; ook de voorkeuze in het paneel Quarantaine. 0 = tot je ze zelf opheft. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HP_ALIAS` | tekst | `AI_Valstrik` | OPNsense-alias met de lokaasadressen van de valstrik (één ongebruikt IP per netwerk); ‘Instellen’ maakt hem aan met een zwevende regel die alles daarheen blokkeert en logt. |
| `LOG_LIMIT` | getal (regels) | `20000` | Aantal recentste firewall-logregels dat per run uit OPNsense gehaald wordt; hoger = meer zicht bij veel verkeer, maar trager. Sommige controles kappen af op 20000. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `LOG_MODULES` | lijst | `<LOG_MODULES_EXTRA>` | OPNsense-logmodules (core) die elke run nagekeken worden op fouten en waarschuwingen. Wordt alleen gebruikt als LOG_MODULES_EXTRA leeg is. |
| `LOG_MODULES_EXTRA` | lijst | `system,audit,configd,lighttpd,crowdsec` | Zelfde als LOG_MODULES, maar gaat voor. Alleen system, audit, resolver, filter, routing, dhcpd, ntpd, configd, lighttpd, portalauth, pkg, dnsmasq, kea en crowdsec tellen. |
| `LOG_CANDIDATES` | lijst | `squid/access,squid/cache,clamav/clamd,clamav/freshclam,ci…` | Logbronnen van plugins (module/naam, bv. squid/access) die dagelijks getest worden; van wie data geeft, leest elke run de nieuwe regels (Squid, ClamAV, C-ICAP, VPN, Monit …). |
| `INZ_OPN_VERIFY` | tekst | `0` | TLS-controle van de OPNsense-API voor alle onderdelen: 0 = geen, 1 = systeem-CA's, of het pad naar een CA-bestand (bv. het certificaat van de firewall). Een onbestaand pad geeft een fout (1.8.4). |
| `INZ_API_TIMEOUT` | getal (s) | `30` | Time-out per OPNsense-API-oproep van Inzicht en de nieuwere onderdelen (v3–V5); de pf-statetabel krijgt minstens 60 s. De uurlijkse analyse heeft eigen vaste time-outs. |
| `V3_DNS_MIN` | getal (min) | `10` | Om de hoeveel minuten Inzicht de DNS-querylog van Unbound (Status › DNS Overview) ophaalt. De taak loopt om de 10 min, dus de waarde wordt naar boven afgerond op een veelvoud van 10. |
| `V3_DNS_LIMIET` | getal (queries) | `3000` | Aantal DNS-queries per opgevraagde pagina; met V3_DNS_PAGINAS het maximum per ronde. Komt er meer binnen, dan meldt de bronstatus dat de lezing afgekapt is. |
| `V3_DNS_PAGINAS` | getal (pagina's) | `6` | Hoeveel pagina's DNS-queries per ronde hoogstens gelezen worden. Verder bladeren gebeurt alleen zolang de oudste query nog nieuwer is dan de vorige lezing. |
| `V3_DNS_DAGEN` | getal (d) | `3` | Hoeveel dagen de losse DNS-queries van je toestellen bewaard blijven (nachtelijk onderhoud). De samenvattingen per domein en per dag blijven langer staan. |
| `V3_FWLOG_MIN` | getal (min) | `20` | Om de hoeveel minuten de firewall-log (Live View) opgehaald wordt; naar boven afgerond op een veelvoud van 10 min. |
| `V3_FWLOG_MIN_AFGEKAPT` | getal (min) | `10` | Interval voor de volgende ronde als de vorige lezing van de firewall-log afgekapt was (volle limiet en een gat met de ronde ervoor). Telt alleen als het kleiner is dan V3_FWLOG_MIN. |
| `V3_FWLOG_LIMIET` | getal (regels) | `1500` | Hoeveel firewall-logregels per ronde opgevraagd worden. Zijn er meer nieuwe regels, dan ontstaat een gat: waarschuwing in de bronstatus en de volgende ronde sneller. |
| `V3_FWLOG_DAGEN` | getal (d) | `14` | Hoeveel dagen de firewall-log (per uur samengevat per bron, bestemming, poort en actie) bewaard blijft. |

## AI-model (Ollama), prompts en context

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `NETWORK_NOTES` | tekst | `<ingebouwde netwerkbeschrijving>` | Beschrijving van je netwerk die de AI in elke v1-prompt als context krijgt; vervangt de ingebouwde tekst (LAN 192.168.1.0/24, Plex, BitTorrent, tunnels …). Je kennisregels komen er altijd bij. |
| `OLLAMA` | url | `http://127.0.0.1:11434` | Adres van de Ollama-server voor alle AI-oproepen, de zelftest, Taakbeheer en de controle van het kleine model. Zonder / op het einde. |
| `MODEL` | tekst | `qwen3.5:9b` | Groot AI-model in Ollama voor de uurlijkse analyse, en voor onderzoek, jacht en chat als INV_MODEL en CHAT_MODEL leeg zijn. Let op: de standaard verschilt (qwen2.5:7b voor jacht, onderzoek, samenvatting en chat). |
| `MODEL_KLEIN` | tekst | `qwen3.5:4b` | Klein model voor eenvoudige fasen (MODEL_KLEIN_FASES); geeft het geen bruikbaar antwoord, dan opnieuw met het grote model. Leeg = uit. Let op: zonder deze sleutel neemt de AI-analist MODEL. |
| `MODEL_KLEIN_FASES` | lijst | `categorie-analyse,triage,cti-keuze,dagrapport,geheugen` | Fasen die naar het kleine model gaan. Leeg = geen enkele. Let op: triage wordt als ‘samenvatting’ herkend, dus ‘triage’ in deze lijst doet niets. |
| `MODEL_KLEIN_PLAKT` | lijst | `triage,cti-keuze,dagrapport,geheugen` | Fasen die toch op het grote model blijven als dat al geladen is en het kleine niet, om een modelwissel (10 à 16 s) te sparen. Leeg = altijd wisselen. |
| `ANALYSE_BATCH_KLEIN` | getal (items) | `5` | Hoogstens zoveel bevindingen per oproep als de categorie-analyse op het kleine model draait (ext48): lange antwoorden doen het kleine model vaker falen, en dan gaat de hele vraag opnieuw naar het grote model. 0 = ANALYSE_BATCH volgen. |
| `MODEL_KLEIN_FORCE` | aan | `0` | 1 = het kleine model nooit automatisch uitzetten. Anders zet de analyse het blijvend uit zodra het na 6+ oproepen niet duidelijk sneller blijkt dan het grote model. *(alleen 1 = aan)* |
| `INV_MODEL` | tekst | `<MODEL>` | Model voor onderzoek, jacht, statussamenvatting en chat (tenzij CHAT_MODEL), en het grote model van de AI-analist (tenzij V5_ANALIST_MODEL). Leeg = MODEL. |
| `CHAT_MODEL` | tekst | `<INV_MODEL, anders MODEL>` | Model voor de chat en voor de focus- en verkenningsvragen van de jacht. Leeg = INV_MODEL, en als dat ook leeg is MODEL. |
| `CHAT_STEPS` | getal (stappen) | `6` | Maximaal aantal stappen (tool-opvragingen plus antwoord) per chatvraag, ook voor focus- en verkenningsvragen; in de laatste stap moet de AI antwoorden. Minstens 1. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `LLM_TIMEOUT` | kommagetal (s) | `300` | Tijdslimiet voor één AI-oproep naar Ollama, tenzij de aanroeper zelf een limiet meegeeft (bv. de briefing). Moet groter dan 0 zijn: 0 laat elke AI-oproep mislukken. |
| `LLM_KEEP` | tekst | `65m` | Hoe lang Ollama het model geladen houdt na een oproep (Ollama-duur, bv. 65m of 2h); kortere waarden van oproepen worden hiertoe verlengd, zodat het model warm blijft tussen de runs. 0 = uit. |
| `LLM_UNLOAD` | aan | `0` | 1 = het model na elke uurlijkse run en na een rapport op vraag uit het GPU-geheugen halen (gedrag van vóór ext40). 0 = laten staan (zie LLM_KEEP). Alleen 1 = aan. |
| `LLM_CTX` | getal (tokens) | `12288` | Vast contextvenster (num_ctx) voor elke Ollama-oproep, zodat Ollama het model niet herlaadt bij wisselende groottes en een prompt met dubbele num_predict nog past. 0 = elke oproep kiest zelf (meestal 8192). Standaard 12288 sinds ext48. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `KENNIS_IN_PROMPT` | aan | `1` | Vakkennis uit de kennisbank en je eigen infrastructuur achteraan elke AI-prompt (uurrun en webdienst) waarin een gekend patroon of eigen adres voorkomt. 0 = uit. |
| `KENNIS_MAX_TEKENS` | getal (tekens) | `1400` | Maximale lengte van dat kennisblok in de prompt; langer wordt afgekapt op een hele regel. |
| `CONTEXT_IN_PROMPT` | aan | `1` | Gemeten Inzicht-feiten over de IP's in een AI-prompt (P2P, gedragsverandering, contact met dreigingslijsten, nieuwe landen, land en ASN van externe IP's) achteraan die prompt. 0 = uit. |
| `CONTEXT_MAX_TEKENS` | getal (tekens) | `1100` | Maximale lengte van dat Inzicht-contextblok in de prompt; langer wordt afgekapt op een hele regel. |
| `L_MAX_TEKENS` | getal (tekens) | `1200` | Maximale lengte van de leercontext in de prompts van de uurrun: weggeklikte items, je focus en het AI-geheugen (de focus gaat altijd mee). 0 = geen grens. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `V3_GATEWAY` | aan | `1` | Zet de op bewijs getoetste Inzicht-context (incidenten, oorzaken, geblokkeerde en vrijgegeven toestellen) achteraan de prompts van samenvatting, Poortwachter, onderzoek, jacht, triage en chat. 0 = niets toevoegen. |
| `V3_GATEWAY_MAX` | getal (tekens) | `1600` | Maximale lengte van het Inzicht-blok achteraan de samenvattingsprompt, inclusief de vaste urgentieregel (± 290 tekens); regels die niet passen vallen weg. Zonder die regel blijft er minstens 400. |
| `V3_MODEL` | tekst | `<MODEL>` | Ollama-model voor de eigen AI-oproepen van Inzicht: herbeoordeling van conflicten, incidentverhalen, uitleg bij blokkades en de dreigingsbriefing (v4). Leeg = het algemene MODEL. |
| `V3_HERBEOORDEEL` | aan | `1` | In de uurlijkse run gaan conflicten die het bewijs niet beslist in één AI-oproep opnieuw naar de AI; die moet bewijs citeren en mag vertrouwen en ernst maar beperkt bijsturen. 0 = geen herbeoordeling. |
| `V3_HERBEOORDEEL_MAX` | getal (per run) | `4` | Hoeveel conflicten (de ernstigste eerst) hoogstens in die ene herbeoordeling per run gaan. Hoger = langere prompt en meer AI-tijd. |
| `V3_VERHAAL` | aan | `1` | Op het einde van de uurlijkse run schrijft de AI een kort verhaal bij nieuwe of gewijzigde incidenten (gecontroleerd op verzonnen adressen). 0 = uit; let op: dan valt ook de AI-uitleg bij blokkades weg. |
| `V3_VERHAAL_PRIO` | kommagetal | `4.0` | Alleen open incidenten met minstens deze prioriteit (ernst × vertrouwen / 10) krijgen een AI-verhaal. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_VERHAAL_MAX` | getal (per run) | `2` | Hoeveel incidentverhalen de AI per run hoogstens schrijft (één AI-oproep per verhaal). Meer dan 6 heeft geen effect: er worden maar 6 incidenten bekeken. |
| `V3_BLOK_VERHAAL` | aan | `1` | Op het einde van de run legt de AI in 2 à 3 zinnen uit waarom een eigen toestel geblokkeerd is en wat je best doet, alleen als toestand of reden veranderde. Werkt alleen met V3_VERHAAL aan. |
| `V3_BLOK_VERHAAL_MAX` | getal (per run) | `1` | Hoeveel geblokkeerde toestellen per run hoogstens een nieuwe AI-uitleg krijgen. |
| `V3_EXT36` | aan | `0` | 1 = de oudere bewijscontrole van ext36 (een extra AI-vraag per run over de hoog-items) blijft actief. Standaard uit: de bewijsoordelen van Inzicht vervangen ze. |
| `V5_ROL_TRIAGE` | aan | `1` | Triage (het opruimen van open bevindingen in de uurrun, met AI voor twijfelgevallen) krijgt een eigen AI-rol ‘triage’ i.p.v. ‘samenvatting’: eigen context, promptlog en bijsturingsfragment. 0 = uit. |
| `AI_WACHTER` | aan | `1` | AI-wachter (ext55): elke uurrun proeft eerst of het AI-model antwoordt; zonder antwoord gaat de run verder zonder AI en slaan alle processen het model over tot het terug is. 0 = uit (het oude gedrag). |
| `AI_BREKER_TTL_S` | getal (s) | `900` | Zo lang slaan webdienst, werker en briefing het model over na een mislukte proef of een CUDA-fout; daarna proeft de eerste die het nodig heeft opnieuw (één proces tegelijk). De uurrun proeft altijd bij haar start. |
| `AI_PROBE_S` | getal (s) | `60` | Tijdslimiet van de proef van de AI-wachter: een kleine vraag aan het grote model (met de echte num_ctx), plus /api/version en /api/ps. Geen antwoord binnen deze tijd = het model antwoordt niet. |
| `AI_MIN_TPS` | kommagetal (tok/s) | `8` | Trager dan zoveel tokens per seconde in de proef = 'te traag' (of 'draait op de CPU' als het model ook niet volledig in het GPU-geheugen staat): de AI-wachter zet het model uit. 0 = de snelheid niet nagaan. |
| `AI_MIN_VRAM_PCT` | getal (%) | `90` | Staat minder van het model in het GPU-geheugen (/api/ps), dan draait het deels op de CPU: alleen een waarschuwing in het Stappenplan, behalve samen met een te lage snelheid (AI_MIN_TPS). |
| `AI_MELD` | aan | `1` | De AI-wachter meldt via ntfy, Telegram en webhook als het model wegvalt (met de reden), één keer ter herinnering en als het terug is. 0 = alleen in Taakbeheer. Met een actief meldingsbeleid voor deze bron neemt ext59 het versturen over (V5_MB_OVERNAME). |
| `AI_MELD_HERINNER_U` | getal (u) | `12` | Eén herinnering als het AI-model na zoveel uur nog altijd uit staat. 0 = geen herinnering. |
| `AI_MELD_PUSH` | aan | `1` | Meldingen van de AI-wachter en de schijfwachter ook als pushmelding naar de toestellen die in 🔔 Meldingen ingeschreven zijn, naast ntfy/Telegram/webhook. 0 = niet (ext60). |

## Uurlijkse analyse: onderzoek, jacht, triage en bewaren

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `INTERNAL_IGNORE` | lijst | `—` | Interne IP's of subnetten (CIDR, komma-gescheiden) die de v1-detecties negeren: interne scans, correlatie, risicoscore per toestel, jacht en de gedragsdetectoren. |
| `BEWAAR_TRIAGE_D` | getal (d) | `120` | Dagen dat het triagelogboek (welke items opgeruimd, verlaagd of geëscaleerd werden) bewaard blijft. Dagelijks opgeruimd door de 10-minutentaak (vanaf 3 u); 0 = nooit. |
| `BEWAAR_ACTIONS_D` | getal (d) | `365` | Dagen dat het logboek van uitgevoerde acties (Fix-knoppen, CrowdSec-unban) bewaard blijft; 0 = nooit opruimen. |
| `BEWAAR_STATS_D` | getal (d) | `180` | Dagen dat de meetreeksen van v1 (tellingen per run voor trends en normale niveaus) bewaard blijven; 0 = nooit opruimen. |
| `BEWAAR_CTI_D` | getal (d) | `180` | Dagen dat het logboek van CTI-opzoekingen bewaard blijft; 0 = nooit. Houd minstens 31: het maandbudget van CTI wordt in dit logboek geteld. |
| `BEWAAR_SCHRIJFLOG_D` | getal (d) | `365` | Dagen dat de schrijflog van de webdienst (elke schrijfactie met IP en user-agent) bewaard blijft; 0 = nooit opruimen. Een ongeldige waarde = 365. |
| `RUN_TARGET_MIN` | kommagetal (min) | `12` | Streefduur van de uurlijkse analyse (ext50: standaard 12 i.p.v. 10). De werkfactor (ADAPT) stuurt het AI-werk naar dit doel, en de verdieping gebruikt de tijd die tot hier overblijft. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `RUN_MAX_MIN` | kommagetal (min) | `15` | Plafond van de uurlijkse analyse (ext50): jacht, verkenning, onderzoek en verdieping beginnen niets meer na dit plafond min RUN_RESERVE_S; de zelftest waarschuwt erboven. 0 = geen plafond. Nooit lager dan RUN_TARGET_MIN. |
| `RUN_NALOOP_S` | getal (s) | `120` | Harde grens van de uurlijkse analyse (ext55): na het plafond (RUN_MAX_MIN) mag een AI-oproep van de run nog zoveel seconden lopen, daarna geen enkele meer; de run gaat verder zonder AI. |
| `AI_RUN_TIMEOUT_S` | getal (s) | `180` | Tijdslimiet van één AI-oproep in de uurlijkse analyse (ext55), naast LLM_TIMEOUT: de kleinste geldt. 0 = alleen LLM_TIMEOUT en de harde grens (RUN_MAX_MIN + RUN_NALOOP_S). Buiten de analyse geldt ze niet. |
| `RUN_RESERVE_S` | getal (s) | `120` | Tijd die vóór het plafond (RUN_MAX_MIN) en het doel vrij blijft voor de samenvatting, het geheugen en de taken na de run (ext50). |
| `RUN_GROEI_MAX` | kommagetal | `2` | Hoe ver de werkfactor boven 1 mag groeien na korte runs (ext50): jachtaanwijzingen, opvolging, verkenning, het aantal onderzoeken en hun tijdsbudget tot zoveel keer de ingestelde waarde. 1 = nooit meer dan ingesteld; hoogstens 3. |
| `ADAPT` | aan | `1` | Werkfactor (ext50; vroeger alleen een rem): na een run korter dan 0,85× RUN_TARGET_MIN groeit het AI-werk (jacht, verkenning, onderzoek) tot RUN_GROEI_MAX, na een run langer dan 1,15× krimpt het (tot 25%). Alleen 1 = aan; anders gelden de ingestelde waarden. *(alleen 1 = aan)* |
| `RUN_VERVAL_MIN` | getal (min) | `60` | Na zoveel minuten telt een achtergebleven markering ‘analyse loopt’ (na een crash) niet meer, zodat de knoppen en de werker niet blijven wachten. |
| `FIRST_WINDOW_H` | getal (u) | `1` | Hoeveel uur de allereerste analyse terugkijkt. Daarna kijkt elke run terug tot de vorige geslaagde run, met een maximum van 3 uur. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `PREFETCH_THREADS` | getal (verbindingen) | `6` | Aantal parallelle verbindingen waarmee de run bij de start alle OPNsense-gegevens tegelijk ophaalt. Hoger = sneller, maar zwaarder voor de firewall. Minstens 1. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `ANALYSE_BATCH` | getal (items) | `10` | Aantal bevindingen per AI-oproep in de categorie-analyse (hoogstens 25 per categorie). Hoger = minder oproepen, maar langere prompts. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `ANALYSE_EXISTING` | getal (items) | `5` | Hoeveel bestaande open items van de categorie (de belangrijkste eerst, hoogstens 20) de AI per oproep meekrijgt om eventueel te herbeoordelen. 0 = geen. |
| `ANALYSE_SKIP_STABIEL` | aan | `1` | Stabiele laag-items (zelfde titel, al uitgelegd, de laatste 26 uur nog gezien) niet elke run opnieuw door de AI laten beoordelen. Alleen 1 = aan. *(alleen 1 = aan)* |
| `CAP` | getal (items) | `20` | Maximaal aantal items per categorie; daarboven vallen de minst belangrijke weg (ernst, actie nodig, nieuw, recent gezien, aantal). Minstens 1: 0 wist elke run alles. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT` | aan | `1` | AI-jacht in elke uurlijkse run: zelf aanwijzingen zoeken (nieuwe poorten, vaste ritmes, risicopoorten …) en onderzoeken. Uit stopt ook de focusvragen en de verkenning. Alleen 1 = aan. *(alleen 1 = aan)* |
| `HUNT_BUDGET_S` | getal (s) | `1500` | Tijdsbudget voor de jacht per run (vanaf het begin van de onderzoeksfase); daarna geen nieuwe aanwijzingen meer en moet een lopend onderzoek besluiten. Minimum 300; de werkfactor (ADAPT) schaalt het mee. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT_LEADS` | getal (per run) | `5` | Hoeveel nieuwe aanwijzingen de jacht per run onderzoekt (hoogste score eerst). Minimum 2; de werkfactor (ADAPT) schaalt het mee. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT_FOLLOW` | getal (per run) | `4` | Hoeveel lopende jachtonderzoeken (open of bevestigd) per run opnieuw bekeken worden. Minimum 2; de werkfactor (ADAPT) schaalt het mee. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT_STEPS` | getal (stappen) | `5` | Maximaal aantal AI-stappen per aanwijzing (een tool-opvraging of de conclusie); in de laatste stap moet de AI besluiten. Minstens 1. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT_MISLUKT_S` | getal (s) | `21600` | Wachttijd voor een jachtaanwijzing waarvan het AI-antwoord twee keer onbruikbaar was (ext48), vermenigvuldigd met het aantal keer (hoogstens 4×). Daarna probeert de jacht ze opnieuw. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT_ONVERANDERD_S` | getal (s) | `21600` | Een open jachthypothese waarvan de feiten niet wezenlijk veranderden (getallen in dezelfde grootteorde, dezelfde poorten), gaat pas na zoveel seconden opnieuw naar het model (ext49). 0 = elk uur, zoals vóór ext49. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT_WINDOW_H` | kommagetal (u) | `2` | Hoeveel uur firewalllog de jacht doorzoekt naar aanwijzingen (nieuwe poorten, vaste ritmes, risicopoorten, toegelaten inkomend verkeer). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `HUNT_THINK` | aan | `0` | 1 = bij de verplichte slotconclusie van een jachtonderzoek mag een qwen3-model eerst ‘denken’ (tot 2500 i.p.v. 800 tokens). Trager. Alleen 1 = aan. *(alleen 1 = aan)* |
| `HUNT_TOOLS` | lijst | `fw,fw_ip,fw_zoek,states,dns,dnsq,crowdsec,cs_alerts,zenar…` | Tools die de AI in de jacht beschreven krijgt (kortere prompt); geen blokkade. Extensies voegen er zelf syslog, proxmox, zabbix, dienstlog, squid, zenx, toestel en dreiging aan toe. Zonder spaties. |
| `JACHT_HERCHECK_H` | kommagetal (u) | `6` | Een lopend jachtonderzoek over een IP wordt binnen zoveel uur na de vorige controle alleen herbekeken als dat IP intussen weer in de firewalllog opdook. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `EXPLORE_EVERY` | getal (runs) | `6` | De verkenning (de AI bedenkt zelf onderzoeksvragen en zoekt ze uit) loopt om de zoveel runs; 1 = elke run. Let op: de standaard verschilt (de code noemt eerst 2, maar zonder eigen waarde geldt 6). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `EXPLORE_N` | getal (vragen) | `3` | Hoeveel van de (hoogstens 6) bedachte vragen de verkenning per beurt uitzoekt. De werkfactor (ADAPT) schaalt het mee (hoogstens 6). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `LEARN_EVERY` | getal (runs) | `4` | Het AI-geheugen (lessen over wat normaal is, terugkerende patronen en besluiten) wordt om de zoveel runs bijgewerkt; 1 = elke run. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INV_AUTO` | aan | `0` | 1 = de uurlijkse analyse onderzoekt open items na de jacht ook automatisch met de AI (tot INV_MAX, binnen INV_BUDGET_S). Anders alleen via de knop Onderzoek. Alleen 1 = aan. *(alleen 1 = aan)* |
| `INV_MAX` | getal (per run) | `8` | Maximaal aantal onderzoeken van open items per run bij INV_AUTO=1. Sinds ext50 telt de jacht niet meer mee; de werkfactor (ADAPT) schaalt het mee. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INV_BUDGET_S` | getal (s) | `1500` | Tijdsbudget voor het automatisch onderzoek per run, gerekend vanaf het begin van de onderzoeksfase (jacht inbegrepen); de werkfactor (ADAPT) schaalt het mee en RUN_MAX_MIN begrenst het. Bij de knop Onderzoek: na deze tijd moet de volgende ronde oordelen. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `VERDIEPING` | aan | `1` | Na jacht en onderzoek gaat de tijd tot het doel (RUN_TARGET_MIN) naar een tweede mening op nieuwe zware oordelen en een verbandanalyse (ext50). Een taak begint alleen als ze nog vóór het doel past. Alleen 1 = aan. *(alleen 1 = aan)* |
| `VERDIEP_TWEEDE_MAX` | getal (per run) | `4` | Hoeveel nieuwe zware oordelen (hoog, of midden met actie nodig) per run een tweede mening krijgen: een kritische tweede analist (met ‘denken’) die het oordeel mag bevestigen of één trap afzwakken, nooit verzwaren. 0 = geen. |
| `VERDIEP_TWEEDE_H` | getal (u) | `6` | Een item krijgt hoogstens één tweede mening per zoveel uur. |
| `VERDIEP_DENKEN` | aan | `0` | De tweede mening met ‘denken’ (qwen3): grondiger maar ~3.000 tokens per oproep (5 à 6 min per run op 21/11). Alleen 1 = aan; standaard uit (ext60). *(alleen 1 = aan)* |
| `VERKEN_MAX_H` | getal (u) | `6` | De verkenning (zelf bedachte onderzoeksvragen) draait alleen als de open items veranderden sinds de vorige verkenning, of als die ouder is dan zoveel uur (ext60). |
| `VERDIEP_VERBANDEN` | aan | `1` | Eén AI-vraag per run over alle open zware bevindingen en jachthypotheses samen: welke horen bij hetzelfde voorval? Elk verband wordt een item in Onderzoek & verbanden, nooit zwaarder dan zijn zwaarste lid; overgeslagen als niets veranderde. Alleen 1 = aan. *(alleen 1 = aan)* |
| `VERDIEP_RONDGANG_MAX` | getal (per run) | `6` | Blijft er na tweede mening en verbanden tijd tot het doel (RUN_TARGET_MIN), dan krijgen zoveel oudere open zware bevindingen per run een tweede mening, de langst niet herbekeken eerst. Een item zakt zo hoogstens één keer. 0 = geen. |
| `VERDIEP_RONDGANG_H` | getal (u) | `24` | In de rondgang wordt een item hoogstens één keer per zoveel uur herbekeken. |
| `INV_ROUNDS` | getal (rondes) | `3` | Maximaal aantal AI-rondes per onderzoek; per ronde mag de AI tot 3 extra opzoekingen vragen, in de laatste ronde moet ze oordelen. Minstens 1. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INV_PREDICT` | getal (tokens) | `1500` | Hoeveel tokens het model per onderzoeksantwoord mag schrijven. Te laag = afgekapt (dan één keer opnieuw met het dubbele). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INV_COOLDOWN_H` | getal (u) | `3` | Een item wordt pas na zoveel uur opnieuw automatisch onderzocht (dubbel voor laag), tenzij het aantal gebeurtenissen intussen verdubbelde. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INV_SKIP` | lijst | `hd:,ntp:,cert:,up:,cpu:,inv:,aud:cfg,svc:,csx:,disk:,mem,…` | Begin van itemsleutels die het automatisch onderzoek overslaat (status-items zonder dreiging, zoals svc:, disk:, sys:). Zonder spaties; leeg = niets overslaan. |
| `TRIAGE_LAAG_H` | kommagetal (u) | `2` | De triage wist laag-items zonder ‘actie nodig’ zodra ze zoveel uur bestaan, tenzij het onderzoek ze verdacht of kwaadaardig vond. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `TRIAGE_MID_H` | kommagetal (u) | `4` | Midden-items zonder ‘actie nodig’, ouder dan zoveel uur en met minder dan TRIAGE_MID_EV gebeurtenissen in de laatste run, verlaagt de triage naar laag. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `TRIAGE_MID_EV` | getal (gebeurtenissen) | `20` | Grens voor die verlaging: alleen midden-items met minder gebeurtenissen dan dit in de laatste run worden laag. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `TRIAGE_LLM_N` | getal (per run) | `8` | Hoeveel twijfelgevallen de triage per run aan de AI voorlegt (wissen, houden of escaleren). 0 = geen AI-triage. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `TRIAGE_LEER_N` | getal | `3` | Geleerde ruis: een item dat de opruiming zoveel keer wiste of verlaagde (en nooit escaleerde), wordt voortaan meteen opgeruimd. 0 = uit (ext63). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `TRIAGE_LEER_D` | getal (dagen) | `14` | Over hoeveel dagen opruimgeschiedenis de geleerde ruis telt (ext63). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `TRIAGE_LEER_SUPPRESS_H` | getal (u) | `168` | Zo lang blijft een item dat als geleerde ruis gewist werd, weg (ext63). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `TRIAGE_SUPPRESS_H` | getal (u) | `24` | Een item dat de triage wist, komt zoveel uur niet terug. Een goedgekeurde bijsturing kan dit tussen 1 en 72 zetten. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `SUPPRESS_H` | getal (u) | `6` | Een item dat je wegklikt, komt zoveel uur niet terug; klik je hetzelfde niet-hoge item opnieuw weg, dan telkens 4× langer (max. 7 dagen). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `STALE_LAAG_H` | getal (u) | `3` | Een laag-item verdwijnt zoveel uur nadat het laatst gezien werd (dubbel bij ‘actie nodig’). Alleen gehele uren. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `STALE_MIDDEN_H` | getal (u) | `12` | Een midden-item verdwijnt zoveel uur nadat het laatst gezien werd (dubbel bij ‘actie nodig’), maar ten laatste na STALE_H. Alleen gehele uren. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `STALE_HOOG_H` | getal (u) | `48` | Een hoog-item verdwijnt zoveel uur nadat het laatst gezien werd (dubbel bij ‘actie nodig’); ook de bovengrens voor elk open item. Let op: de standaard verschilt (48 per ernst, 72 als bovengrens). Gehele uren. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `STALE_H` | kommagetal (u) | `24` | Bovengrens voor open items die niet hoog zijn (vooral jachtresultaten): weg zoveel uur na de laatste keer gezien. Laag- en midden-items verdwijnen meestal eerder via STALE_LAAG_H en STALE_MIDDEN_H. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `BEWIJS` | aan | `1` | Oude bewijscontrole: de AI toetst elk hoog-item aan de ruwe feiten, niet gestaafd = midden. Sinds Inzicht 38 vervangen door de v3-oordelen: werkt alleen nog met V3_EXT36=1. Alleen 1 = aan. *(alleen 1 = aan)* |
| `BEWIJS_MAX` | getal (per run) | `10` | Hoeveel hoog-items die oude bewijscontrole per run hoogstens nakijkt (in één AI-oproep). Alleen van belang met V3_EXT36=1. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `RISK_MIN` | getal (punten) | `15` | Risicoscore per intern toestel over alle open meldingen (hoog 10, midden 4, laag 1, +3 bij actie nodig): vanaf deze score en minstens 2 meldingen volgt ‘Risico-apparaat’ (vanaf 30 hoog). Alleen de top 5. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |

## Detecties: verkeer, DNS, toestellen en gedrag

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `OWN_DNS` | lijst | `—` | IP-adressen van je eigen DNS-servers: verkeer daarheen telt niet als DNS-omzeiling, en reverse DNS (PTR) vraagt deze servers (max. 3) i.p.v. de systeemresolver. |
| `VLAN_BEHEER_POORTEN` | lijst | `22,80,443,8443,4443` | Poorten op de firewall zelf die in het VLAN-beleid als beheer (GUI/SSH) tellen; verkeer ernaartoe vanuit een netwerk zonder beheerrecht is een schending. |
| `VLAN_STATES_MAX` | getal (per run) | `8000` | Maximum aantal actieve verbindingen (pf-states) dat de VLAN-controle per run ophaalt; hoger = vollediger bij veel verkeer. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `MIN_BLOCKS` | getal (blokkades) | `20` | Een extern IP krijgt pas een eigen firewall-item (blokkades of poortscan) vanaf zoveel geblokkeerde logregels in het analysevenster; voor interne toestellen geldt 5. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `AGG_MIN` | getal (IP's) | `3` | Vanaf zoveel externe IP's met geblokkeerd verkeer (poortscan of veel blokkades) worden hun items samengevoegd tot één item ‘Externe scans’. Minder = elk IP apart. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `DNS_MAL_RE` | regex | `mal\|phish\|threat\|abuse\|ransom\|botnet\|c2\|urlhaus\|s…` | Patroon (hoofdletterongevoelig) op de naam van de Unbound-blocklist: een geblokkeerde query van zo'n lijst telt als malware/phishing (vanaf 5 queries hoog). Leeg = elke blocklist telt mee. |
| `DNSQ_NX` | getal (domeinen) | `20` | Vanaf zoveel verschillende domeinen met antwoord NXDOMAIN (bestaat niet) per toestel in één run volgt een melding: foute instelling of DGA-malware. Reverse-DNS (in-addr.arpa) wordt laag. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `DNSQ_RND` | getal (domeinen) | `5` | Vanaf zoveel willekeurig ogende domeinnamen (eerste deel ≥ 14 tekens, met cijfers, hoge entropie) per toestel in één run volgt de melding ‘willekeurig ogende domeinnamen’ (DGA). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `DGA_BENIGN` | regex | `(epicgames\|cloudfront\|akamai\|amazonaws\|googlevideo\|g…` | Bekende diensten en CDN's (hoofdletterongevoelig): geen DGA- of DNS-tunnelmelding en geen Zenarmor-beaconing voor deze namen. Leeg = alles telt als bekend. |
| `DNS_TOP_DELTA` | getal (queries) | `300` | Stijgt het aantal queries naar een domein uit de Unbound-top-10 sinds de vorige run met minstens zoveel, dan volgt een melding (laag): mogelijk een toestel dat in een lus vraagt. |
| `DNS_TOP_FACTOR` | getal | `3` | Een domein dat altijd veel gevraagd wordt, is na 3 runs gewoon: het komt alleen terug als het zoveel keer meer is dan zijn gewone niveau (ext63). |
| `INTBLK_MIN` | getal | `5` | Vanaf zoveel blokkades van één intern toestel per run komt er een item 'Intern apparaat wordt geblokkeerd' (laag) (ext63). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INTBLK_POORTEN` | getal | `10` | Vanaf zoveel verschillende poorten is dat item midden: het toestel zoekt of scant, in plaats van je VLAN-regels die gewoon werken (ext63). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INTBLK_DOELEN` | getal | `15` | Vanaf zoveel verschillende doelen is het item 'Intern apparaat wordt geblokkeerd' midden (ext63). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `DNS_TUNNEL_SUBS` | getal (subdomeinen) | `30` | Vanaf zoveel unieke subdomeinen (gemiddeld ≥ 20 tekens) naar één domein per toestel in één run volgt ‘mogelijke DNS-tunnel’; 20 TXT-queries volstaan ook. Namen uit DGA_BENIGN vallen weg. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `DOH_IPS` | lijst | `1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,2…` | IP's van publieke DoH-resolvers: toegelaten verkeer naar poort 443 hiervan telt als DNS-omzeiling (DoT en externe poort 53 tellen altijd). Inzicht gebruikt een eigen vaste lijst. |
| `BEACON_SKIP` | regex | `(apple\|icloud\|google\|gstatic\|googleapis\|microsoft\|w…` | Domeinen (hoofdletterongevoelig) die nooit als DNS-beaconing (opvragen met vast ritme) naar de AI-jacht gaan, bv. tijd-, update- en clouddiensten. Leeg = geen enkele beaconing-aanwijzing meer. |
| `NEWDOM_MIN` | getal (domeinen) | `25` | Vraagt een gekend toestel in één run minstens zoveel domeinen die het nooit eerder vroeg, dan krijgt de AI-jacht een aanwijzing (geen melding). Pas na de leerperiode GEDRAG_LEER_DAGEN. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `GEDRAG_LEER_DAGEN` | getal (d) | `3` | Leerperiode voor ‘nieuwe domeinen’: een toestel geeft pas zo'n aanwijzing als zijn DNS-geschiedenis ouder is dan dit. Nachtactiviteit gebruikt vast 7 dagen. Niet hetzelfde als INZ_GEDRAG_LEER_DAGEN. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `LAT_MIN_DST` | getal (adressen) | `10` | Laterale beweging: vanaf zoveel interne adressen (ander /24-net of beheerpoort zoals SSH, SMB, RDP) die één intern toestel in één run probeert, volgt een melding; ook bij ≥ 10 pogingen op beheerpoorten naar ≥ 3 adressen. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `NIGHT_MIN_CONN` | getal (verbindingen) | `30` | Is een toestel (minstens 7 dagen gekend) tussen 23 en 6 u actief op een uur waarop het nooit eerder actief was, met minstens zoveel verbindingen naar internet, dan krijgt de AI-jacht een aanwijzing. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `AUTH_FAIL_MIN` | getal (pogingen) | `5` | Vanaf zoveel mislukte logins (GUI/SSH, uit de OPNsense-logs) vanaf één IP in één run volgt een melding; hoog als het IP intern is of bij 20 of meer. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `P2P_MIN` | getal (IP's) | `5` | Contacteert een toestel in één run minstens zoveel verschillende IP's van de CrowdSec-blocklist, zonder treffer op een malware/C2-lijst, dan geldt het als P2P/BitTorrent: hooguit midden, 30 dagen onthouden. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `P2P_DEVS` | lijst | `—` | Interne IP-adressen die altijd als P2P/BitTorrent-toestel gelden: hun contact met IP's van de CrowdSec-blocklist blijft hooguit midden. Leeg = alleen automatisch herkend (P2P_MIN). |
| `APP_LEER_DAGEN` | kommagetal (d) | `7` | Zoveel dagen uurprofiel heeft een toestel nodig vóór ‘actief op een ongewoon uur’ en ‘veel meer upload dan normaal’. Alleen de laatste 3 weken tellen: boven ± 21 komen die meldingen nooit. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `APP_UUR_MIN` | getal (verbindingen) | `150` | Minimum aantal verbindingen in één uur voor ‘actief op een ongewoon uur’ (een uur waarop het toestel de voorbije 3 weken op hooguit 10 % van de dagen actief was). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `APP_UP_MIN_MB` | kommagetal (MB) | `500` | Vanaf zoveel upload van één toestel sinds de vorige run kijkt de analyse naar ‘veel meer upload dan normaal’; een melding volgt pas bij meer dan 10× zijn normale upload over die uren (mediaan van 3 weken). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `APP_BEWAAK_H` | kommagetal (u) | `2` | Een toestel dat je in Apparaten op ‘bewaken’ zette en zolang niet meer gezien is, krijgt een melding ‘offline’ (midden). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `APP_NIEUW_MIN` | getal (keer) | `5` | Een app (volgens Zenarmor) telt pas als ‘nieuwe app’ voor een toestel als Zenarmor ze sinds de vorige run minstens zo vaak zag; alleen voor toestellen waarvan de apps al 3 dagen gevolgd worden. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `ZX_H` | kommagetal (u) | `6` | Hoeveel uur Zenarmor-extra's (beaconing, uploads, inkomend verkeer, DNS-servers) de AI-tools, de jacht-aanwijzingen en het DNS-omzeilingsitem bekijken. De meldingen zelf kijken alleen sinds de vorige run. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `ZX_UP_MB` | kommagetal (MB) | `300` | Vanaf zoveel upload van één toestel naar één bestemming sinds de vorige run volgt de melding ‘grote upload’: midden, of laag voor bekende diensten (ZX_UP_OK). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `ZX_UP_OK` | regex | `(backblaze\|b2\|wasabi\|amazonaws\|s3\.\|googleapis\|driv…` | Bestemmingen (hostnaam, hoofdletterongevoelig) die als bekende cloud-, back-up- of streamingdienst gelden: een grote upload daarheen wordt laag, zonder actie. Leeg = elke bestemming telt als bekend. |
| `ZX_RISK_CTY` | lijst | `russia,russian federation,china,north korea,iran,belarus` | Landen (Engelse namen zoals Zenarmor ze geeft; hoofdletters maken niet uit): praat een toestel voor het eerst met zo'n land, dan wordt dat midden in plaats van laag. Leeg = altijd laag. |
| `ZX_CTY_LEARN_D` | kommagetal (d) | `3` | Leerperiode vanaf de eerste run voor ‘praat voor het eerst met land X’: zolang worden landen per toestel alleen onthouden, zonder meldingen. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `V3_DGA_GRENS` | kommagetal | `0.62` | Vanaf welke willekeurigheidsscore (0–1) een domeinnaam als DGA-achtig telt. Lager = meer domeinen verdacht (meer vals alarm), hoger = strenger. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_DGA_MIN` | getal (per uur) | `6` | Minimum aantal DGA-achtige domeinen van één toestel in 1 uur (waarvan minstens de helft NXDOMAIN) voor een DGA-detectie. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_NX_MIN` | getal (per uur) | `25` | Minimum aantal verschillende NXDOMAIN-domeinen van één toestel in 1 uur voor een NXDOMAIN-golf (ook ≥ 40 queries en ≥ 30 % van zijn domeinen). Kan door een bijsturing (ext42) overschreven worden. |
| `V3_TUNNEL_UNIEK` | getal (per uur) | `150` | Minimum aantal unieke subdomeinen van één domein per toestel in 1 uur (gemiddeld ≥ 20 tekens) voor een DNS-tunneldetectie. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_DNS_LEER_DAGEN` | getal (d) | `7` | Leerperiode vanaf de eerste bewaarde DNS-query: zo lang zoekt Inzicht nog niet naar periodieke DNS-opvragingen (beacons), want in het begin is elk domein nieuw. |
| `V3_MAILSERVERS` | lijst | `—` | IP-adressen van eigen mailservers (komma-gescheiden) die rechtstreeks op poort 25 mogen mailen: geen spambot-detectie en niet meegeteld in het voorstel om uitgaand SMTP te blokkeren. |
| `V3_SCAN_UIT` | getal (adressen) | `40` | Vanaf zoveel nieuwe internetadressen op dezelfde poort binnen 30 min meldt Inzicht dat een toestel het internet scant (worm). Web, DNS, NTP en P2P tellen niet. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_EXFIL_MB` | kommagetal (MB) | `50` | Upload in één uur vanaf waar een toestel op exfiltratie nagekeken wordt; de upload moet ook ver boven zijn normale uurverbruik liggen. Kan door een bijsturing (ext42) overschreven worden. |

## Bewijs, incidenten en blokkades (v3)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V3_HOOG_PRIO` | kommagetal | `5.6` | Prioriteit (ernst × vertrouwen / 10) vanaf waar iets hoog is: verslagitems (mits ernst ≥ 7), incidenten (netwerkscore, maandrapport, quarantainevoorstel) en blokkade-advies ‘laten’. Bijsturing (ext42) kan dit overschrijven. |
| `V3_MIDDEN_PRIO` | kommagetal | `2.5` | Prioriteit vanaf waar iets midden is (verslagitems ook bij ernst ≥ 8 en vertrouwen ≥ 4; incidenten in netwerkscore en maandrapport). Hou het onder V3_HOOG_PRIO. Bijsturing (ext42) kan dit overschrijven. |
| `V3_VERHOGEN` | aan | `1` | De bewijscontrole mag de ernst van een verslagitem verhogen (naar midden: vertrouwen ≥ 6; naar hoog: ≥ 8 en 2 onafhankelijke bronnen). 0 = niet verhogen, behalve laag → midden als het bewijs hoog aangeeft. |
| `V3_STABIEL` | aan | `1` | Stabiele ernst (ext51): staat een item nog op de ernst die de bewijscontrole er zelf terugschreef, dan rekent ze verder met de vorige basis-ernst (van de AI of de verzamelaar). Zonder dit sprong de ernst bij sommige items elke run heen en weer. |
| `V3_HYSTERESE` | getal (punten) | `0.8` | Een uitkomst van de bewijscontrole die net op de grens ligt (V3_HOOG_PRIO, V3_MIDDEN_PRIO) blijft staan tot de prioriteit (ernst × vertrouwen / 10) er zoveel punten voorbij is. 0 = geen hysterese. |
| `V3_ACTIE` | aan | `1` | Zet de bewijscontrole in de AI-run een verslagitem terug naar laag met vertrouwen ≤ 3, dan gaat ook de markering ‘actie nodig’ uit. 0 = die markering blijft staan. |
| `V3_BEWIJS_MAX` | getal (stukken) | `30` | Hoeveel bewijsstukken per oordeel bewaard (en getoond) worden; eerst het sterkste stuk van elke bron, hooguit 4 per bron. Hoger = vollediger, maar een grotere databank. |
| `V3_SIGNAAL_PRIO` | kommagetal | `2.0` | Minimum prioriteit waarmee een beoordeeld verslagitem met een dreigingsclaim als signaal voor een incident telt; detecties hebben 75 % hiervan nodig. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_INCIDENT_PRIO` | kommagetal | `3.0` | Een incident ontstaat als de signalen van een toestel deze prioriteit halen én V3_INCIDENT_VERTROUWEN (of bij ≥ 2 aanvalsfasen met vertrouwen ≥ 3). Kan door een bijsturing (ext42) overschreven worden. |
| `V3_INCIDENT_VERTROUWEN` | kommagetal | `4.0` | Minimum vertrouwen (0–10) dat de signalen van een toestel samen met V3_INCIDENT_PRIO moeten halen voor een incident. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_TOEGANG_PRIO` | kommagetal | `4.5` | Een incident met alleen de fase toegang (binnengekomen, zonder vervolg) vraagt minstens deze prioriteit; daaronder is het achtergrondruis van scanners. Kan door een bijsturing (ext42) overschreven worden. |
| `V3_SYMPTOOM_UUR` | getal (u) | `3` | Verslagitems die langer dan zoveel uur niet meer gezien werden (t.o.v. het recentste item) tellen niet meer als actief symptoom in de oorzakenanalyse. |
| `V3_CPU_IDLE_MIN` | kommagetal (%) | `8` | Heeft de firewall-CPU in 2 van de laatste 3 metingen minder vrije capaciteit dan dit percentage, dan wordt overbelasting een symptoom in de oorzakenanalyse. |
| `V3_SERVFAIL_MAX` | kommagetal (%) | `5` | Is het aandeel SERVFAIL-antwoorden van Unbound in de laatste 2 metingen minstens dit percentage, dan wordt dat een symptoom in de oorzakenanalyse. |
| `V3_BLOKKADES` | aan | `1` | Zoekt in de 10-minutentaak welke eigen toestellen geblokkeerd zijn (pf-tabellen, CrowdSec, Maltrail, quarantaine, regels), met waarom en advies. 0 = uit: de lijst Geblokkeerd wordt niet meer bijgewerkt. |
| `V3_BLOK_MIN` | getal (min) | `10` | Om de hoeveel minuten de pf-tabellen (blokkeerlijsten) via de OPNsense-API op eigen toestellen nagekeken worden; naar boven afgerond op een veelvoud van 10 min. |
| `V3_BLOK_MIN_POGINGEN` | getal (pogingen) | `20` | Een eigen toestel komt als gedeeltelijk geblokkeerd in de lijst als één firewallregel in 24 u minstens zoveel verbindingen ervan tegenhield. Lager = meer toestellen in de lijst. |
| `V3_REGELS_LEZEN` | aan | `1` | Leest de firewallregels live via de API (hoogstens elk uur) om te zien welke blokkeerlijst een toestel echt tegenhoudt. 0 = alleen uit de nieuwste config-back-up. |
| `V3_ACTIES` | aan | `1` | Knoppen om een eigen toestel vrij te geven (uit een pf-tabel halen, CrowdSec-ban opheffen, uitzondering in Maltrail) via de OPNsense-API. 0 = noodrem: alle knoppen en het vrijhouden uit; je ziet nog waarom. |
| `V3_REGELS` | aan | `0` | 1 = Inzicht mag met een knop een blokkeerregel uitschakelen of een pass-regel als uitzondering maken. Vraagt ook V3_ACTIES=1 en een API-sleutel met het recht Firewall: Rules. |
| `V3_VRIJ_DAGEN` | getal (d) | `30` | Zo lang geldt een vrijgave: de AI hoort dat ze het toestel niet opnieuw mag laten blokkeren zonder nieuw, sterk bewijs, en Inzicht houdt het uit BlocklistMaltrail. |
| `V3_VRIJHOUDEN` | aan | `1` | Lus in de webdienst die vrijgegeven toestellen telkens weer uit BlocklistMaltrail haalt (Maltrail zet ze er tot middernacht terug), tenzij het bewijs ‘laten’ zegt. Vraagt ook V3_ACTIES=1. |
| `V3_VRIJHOUDEN_S` | getal (s) | `60` | Om de hoeveel seconden de vrijhoudlus vrijgegeven toestellen opnieuw uit BlocklistMaltrail haalt (minimum 20 s). |
| `V3_BEHEER_AAN` | aan | `1` | Beheertoestellen (je Proxmox-nodes, Zabbix, ClusterForge, deze server) krijgen voor de claims die bij hun rol horen geen incidentsignaal meer; C2, malware, phishing en lijst-IP's blijven tellen. 0 = uit (ext58). |
| `V3_BEHEER` | tekst | `—` | Eigen beheertoestellen met hun toegestane claims: "10.0.0.14=scan_intern,lateraal; 10.0.5.0/24=gedrag". Claims: scan_intern, lateraal, spam, exfiltratie, gedrag, nieuwe_app, beacon (ext58). |
| `V3_BEHEER_ALIASSEN` | tekst | `Proxmox_nodes=spam,scan_intern,lateraal` | OPNsense-aliassen waarvan de adressen beheertoestellen zijn, met hun claims; alleen lezen via de API. "geen" = geen aliassen (ext58). |
| `V3_BEHEER_NAMEN` | tekst | `nginx,haproxy,traefik,caddy,npm,proxy,reverseproxy=scan_i…` | Toestellen herkend aan een woord in naam, alias of beschrijving, met hun claims. Standaard: reverse proxy's spreken veel interne backends aan en geven geen interne-scan- of laterale-bewegingsincident meer; C2, malware en lijst-IP's tellen wel. "geen" = uit. |
| `V3_BEHEER_TTL_U` | getal (u) | `6` | Om de hoeveel uur de inhoud van die aliassen opnieuw opgehaald wordt; lukt het niet, dan blijft de vorige inhoud gelden (ext58). |
| `V3_BEHEER_ZELF` | aan | `1` | Deze server zelf mag intern scannen en nieuwe interne verbindingen maken (ontdekking, bewaking). 0 = ook deze server telt gewoon (ext58). |
| `V3_BEHEERDERS` | lijst | `—` | Gebruikersnamen van beheerders (komma-gescheiden) naast root, aiverslag en OPN_API_USER: hun aanmeldingen en wijzigingen tellen als eigen beheer, niet als verdacht. |

## Inzicht: de 10-minutentaak, verrijking en scans (v2)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `INZ_STROOM` | aan | `1` | Laat de 10-minutentaak de OPNsense-API gebruiken. 0 = geen verkeersmetingen (pf-states) en ook geen DNS-/firewall-log, ARP of pf-tabellen via de API; de blootstellingskaart meldt dan geen ongebruikte forwards. |
| `INZ_INTERVAL` | getal (min) | `10` | Minuten tussen twee verkeersmetingen. De timer draait elke 10 min: hoger slaat rondes over, lager heeft geen effect. Dient ook om upload per uur te berekenen; minimum 1. |
| `INZ_STATES_MAX` | getal (states) | `8000` | Maximum aantal pf-states (verbindingen) dat Inzicht per meting ophaalt; zijn er meer, dan wordt de rest niet bekeken. Hoger = vollediger, maar zwaarder voor firewall en taak. |
| `INZ_DEADLINE_S` | kommagetal (s) | `600` | Zachte deadline per ronde van de 10-minutentaak: daarna lopen alleen nog de essentiële stappen, de rest (geo, v4-feeds, vooruitblik, onderhoud …) schuift naar de volgende ronde. 0 = geen deadline. |
| `INZ_LEER_DAGEN` | getal (d) | `7` | Leerperiode vanaf de eerste meting: nieuwe landen, interne verbindingen en apps gelden zolang als normaal. Een toestel moet ook zolang gekend zijn voor ‘eerste keer verkeer met land X’. |
| `INZ_GEDRAG_LEER_DAGEN` | getal (d) | `4` | Zoveel dagen geschiedenis heeft een toestel nodig voor Inzicht een gedragsverandering-score berekent (tot dan: leert). Niet hetzelfde als GEDRAG_LEER_DAGEN. |
| `P2P_MIN_PEERS` | getal (peers) | `25` | Vanaf zoveel externe peers op hoge poorten in één meting (of bij BitTorrent-poorten) geldt een toestel als P2P: geen ‘nieuw land/netwerk’, gedempt in de risicoscore. Maltrail: zoveel uitgaande IP's in 24 u. |
| `INZ_SCAN_DOELEN` | getal (adressen) | `12` | Interne scan: maakt één toestel binnen één meting verbinding met minstens zoveel interne adressen in andere VLAN's, dan noteert Inzicht een mogelijke scan (ook via INZ_SCAN_POORTEN). |
| `INZ_SCAN_POORTEN` | getal (poorten) | `25` | Interne scan: vanaf zoveel verschillende combinaties adres + poort in andere VLAN's binnen één meting noteert Inzicht een mogelijke scan (ook via INZ_SCAN_DOELEN). |
| `RISICO_HALF_DAGEN` | kommagetal (d) | `7` | Halfwaardetijd van het bewijs in de risicoscore per toestel (0–100, laatste 30 dagen): na zoveel dagen telt een gebeurtenis nog half. Lager = oude zaken sneller vergeten. |
| `INZ_VOORSPEL_DAGEN` | getal (d) | `60` | Vooruitblik: dreigt een meetwaarde (schijf, states …) binnen zoveel dagen haar grens te bereiken, dan verschijnt een voorspelling (binnen 30 dagen als waarschuwing). |
| `INZ_DIGEST_UUR` | getal (uur van de dag) | `7` | Uur waarop ‘Wat veranderde vandaag?’ wordt vastgelegd; het overzicht loopt over de 24 uur tot dit uur. Alleen in het venster, geen melding. |
| `INZ_CONFIG` | pad | `<nieuwste config.xml uit de config-back-ups>` | Vast pad naar een OPNsense-config.xml die Inzicht leest (forwards, WAN-regels, VPN, subnetten) in plaats van de nieuwste dagelijkse kopie. Bestaat het bestand niet, dan toch de nieuwste kopie. |
| `INZ_GEO` | aan | `1` | Lokale land- en ASN-databanken bijhouden (DB-IP Lite maandelijks, iptoasn wekelijks; gratis, zonder sleutel). 0 = niets meer downloaden; wat er al staat, blijft gebruikt. |
| `INZ_GEO_URL` | url | `https://download.db-ip.com/free/dbip-country-lite-{jaar}-…` | Downloadadres van de landendatabank; {jaar} en {maand} worden ingevuld (lukt het niet, dan de vorige maand). Moet een gz-CSV in het DB-IP-formaat zijn. |
| `INZ_ASN` | aan | `1` | De ASN-databank (netwerkeigenaar per IP, iptoasn.com) wekelijks bijwerken. 0 = niet meer downloaden. Werkt alleen als INZ_GEO aan staat. |
| `INZ_ASN_URL` | url | `https://iptoasn.com/data/ip2asn-combined.tsv.gz` | Downloadadres van de ASN-databank (gz-TSV in het ip2asn-formaat). |
| `INZ_SHODAN` | aan | `1` | Blootstellingskaart: hooguit om de 20 uur (of bij een nieuw WAN-IP) Shodan InternetDB vragen wat internet op je WAN-IP ziet. 0 = niet meer vragen; het vorige resultaat blijft gebruikt. |
| `INZ_SHODAN_URL` | url | `https://internetdb.shodan.io/{ip}` | Adres voor de Shodan-opvraging van Inzicht; {ip} wordt vervangen door je WAN-IP. |
| `V3_RUN_JONG_S` | getal (s) | `600` | Analyseerde de AI-run minder dan zoveel seconden geleden, dan slaat de 10-minutentaak haar eigen analyse (oorzaken, oordelen, conflicten, incidenten) over. Tijdens de run zelf altijd. |
| `V3_RUN_BESCHERM_S` | getal (s) | `3900` | Zo lang overschrijft de 10-minutentaak de oordelen en herbeoordeelde conflicten van de laatste AI-run niet (die gebruikten de ruwe feiten en de AI). 3900 s = 65 min, tot de volgende run. |
| `V3_CONTACT_DAGEN` | getal (d) | `30` | Hoeveel dagen de bestemmingen per toestel uit de verkeersmetingen (IP, poort, bytes) bewaard blijven na de laatste keer gezien. Basis voor beacon-, SMTP-, scan- en uploaddetectie. |

## Dreigingsinfo en v4-detecties: feeds, ARP, briefing, audit

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `FEED_H` | kommagetal (u) | `6` | Hoe oud een dreigingslijst (abuse.ch, Spamhaus DROP, ET) mag zijn voor de uurlijkse analyse ze opnieuw downloadt; Inzicht gebruikt dezelfde bestanden. ‘Nu verversen’ haalt altijd meteen op. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `SHODAN_H` | kommagetal (u) | `12` | Om de hoeveel uur de uurlijkse analyse Shodan InternetDB opnieuw vraagt wat internet op je WAN-IP ziet (‘Nu verversen’ kan altijd). Inzicht vraagt dat apart, hooguit om de 20 uur (INZ_SHODAN). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `V4` | aan | `1` | Hoofdschakelaar voor de v4-stappen van de 10-minutentaak: ARP, firmware, audit, domeincontroles, feeds, EPSS, briefing en de v4-detecties (ook die van switch/AP). 0 = al die stappen vallen weg. |
| `V4_INTEL` | aan | `1` | Dreigingsfeeds (KEV, abuse.ch, OpenPhish, Spamhaus, HIBP …) synchroniseren en opzoeken in het bewijsmodel. 0 = niets meer downloaden; de v4-detecties en AI-prompts gebruiken wel nog wat al in intel.db staat. |
| `V4_FEED_*` | aan | `1` | Eén dreigingsfeed aan/uit; 0 = niet meer synchroniseren (wat al in intel.db staat, blijft meetellen). * = KEV, EXPLOITDB, URLHAUS, THREATFOX, FEODO, OPENPHISH, PHISHINGARMY, DROP, ET, TOR, HIBP of SSLBL. |
| `V4_URL_*` | url | `<ingebouwde URL van die feed>` | Andere download-URL voor één feed, met hetzelfde formaat; leeg = de ingebouwde bron. * = KEV, EXPLOITDB, URLHAUS, THREATFOX, FEODO, OPENPHISH, PHISHINGARMY, DROP, ET, TOR, HIBP of SSLBL (EPSS: zie V4_URL_EPSS). |
| `V4_BEWAAR_*` | kommagetal (d) | `<THREATFOX 30, OPENPHISH 14, andere 0>` | Dagen dat een IOC blijft staan nadat hij uit de feed verdween; 0 = bij elke sync alles vervangen. * = URLHAUS, THREATFOX, FEODO, OPENPHISH, PHISHINGARMY, ET, TOR of SSLBL (netwerkblokken, zoals DROP, altijd vervangen). |
| `V4_INTEL_FACTOR` | kommagetal | `1` | Vermenigvuldigt het bijwerkinterval van elke feed (6 u tot 7 d, per feed vast): 2 = half zo vaak, 0.5 = dubbel zo vaak, 0 = elke ronde. Na een mislukte download geldt een eigen, kortere wachttijd. |
| `V4_INTEL_MAX_S` | getal (s) | `240` | Tijdsbudget voor één synchronisatieronde van de feeds; wat daarna nog aan de beurt is, schuift door naar de volgende ronde van de 10-minutentaak. |
| `V4_INTEL_FEED_MAX_S` | getal (s) | `180` | Maximale duur van de download van één feed; langer = afgebroken als fout (de vorige gegevens blijven staan, later volgt een nieuwe poging). |
| `V4_INTEL_TIMEOUT` | getal (s) | `90` | Hoe lang een feedserver tijdens een download mag zwijgen voor die als fout stopt (leestime-out; verbinden heeft vast 15 s). |
| `V4_INTEL_MAX_MB` | getal (MB) | `60` | Maximale grootte van één feed-download; groter = afgebroken als fout (vorige gegevens blijven). Exploit-DB heeft een eigen grens van 90 MB; uitgepakt mag een feed 4× zo groot zijn. |
| `V4_EPSS` | aan | `1` | EPSS-scores (kans op misbruik volgens FIRST.org) ophalen voor de CVE's die de detecties zien (Shodan, pkg audit, CrowdSec), hoogstens elk uur, en bij het opzoeken van een CVE. 0 = geen EPSS. |
| `V4_URL_EPSS` | url | `https://api.first.org/data/v1/epss` | Andere URL voor de EPSS-API; moet hetzelfde JSON-antwoord geven op ?cve=…. Leeg = FIRST.org. |
| `V4_EPSS_GRENS` | kommagetal | `0.3` | EPSS-kans (0–1) vanaf wanneer een CVE als belangrijk telt (WAN-CVE's van Shodan, kwetsbare firewallpakketten), naast KEV en publieke exploit. Lager = meer meldingen. De bijsturing kan dit overschrijven. |
| `V4_KEV_DAGEN` | getal (d) | `30` | Hoeveel dagen terug een nieuw lek op de CISA KEV-lijst gemeld wordt als het een merk van netwerkapparatuur in je netwerk raakt (TP-Link, Synology …). De bijsturing kan dit overschrijven. |
| `V4_LEK_DAGEN` | getal (d) | `120` | Een datalek (HIBP) bij een dienst die je toestellen gebruiken, telt als het lek of de bekendmaking hoogstens zoveel dagen oud is; een lek bij je eigen domein altijd. De bijsturing kan dit overschrijven. |
| `V4_DNS_UUR` | getal (u) | `24` | Hoeveel uur DNS-opvragingen de v4-detecties terugkijken (phishing, C2, malware, merkphishing, bezochte lookalikes). Hoger = verder terug. |
| `V4_SLOT_WACHT_S` | getal (s) | `240` | Alleen bij ‘python -m v4.taak --detecties’ (handmatig, of de knop ‘bronnen bijwerken’ zonder systemd): hoe lang gewacht wordt op een lopende 10-minutentaak; daarna worden de detecties overgeslagen. |
| `V4_ARP` | aan | `1` | Elke ronde van de 10-minutentaak de ARP-tabel en de ARP-meldingen uit het systeemlog van OPNsense lezen (MAC-wissels, iemand die het firewall-IP claimt). 0 = uit: geen nieuwe gegevens voor de ARP-spoofingdetectie. |
| `V4_SYSLOG_RIJEN` | getal (regels) | `400` | Hoeveel recente regels van het systeemlog (zoekterm ‘arp’) elke ronde opgehaald worden voor de ARP-kernelmeldingen. |
| `V4_ARP_VENSTER_S` | getal (s) | `7200` | Een MAC-wissel van een IP in de ARP-tabel telt alleen als dat IP hoogstens zoveel seconden eerder nog met het oude MAC-adres gezien werd. |
| `V4_ARP_SAMEN_S` | getal (s) | `3600` | MAC-wissels tellen alleen tussen twee MAC-adressen die binnen deze tijd over en weer wisselen (beide tegelijk actief); een nieuw toestel op een hergebruikt DHCP-adres is zo geen spoofing. |
| `V4_ARP_FLAP` | getal (wissels) | `3` | Minimum aantal MAC-wissels in 24 u voor een ARP-spoofingdetectie van een IP; een kernelmelding dat iemand het firewall-IP gebruikt, telt altijd. De bijsturing kan dit overschrijven. |
| `V4_ARP_MAX_IPS` | getal (IP's) | `4` | Een MAC-adres dat in de ARP-tabel voor zoveel IPv4-adressen of meer tegelijk staat, wordt genoteerd: wissels ervan gelden als roamen (repeater/bridge) en het is extra bewijs bij spoofing van het firewall-IP. |
| `V4_ARP_VIP` | lijst | `—` | IP-adressen die bewust tussen twee MAC-adressen wisselen (keepalived/CARP-VIP's): wissels ervan zijn nooit ARP-spoofing (ext58). |
| `V4_ARP_VIP_AUTO` | aan | `1` | Herken een HA-VIP vanzelf: alle MAC's van hetzelfde merk (OUI) en elk heeft ook een eigen adres. Zo'n wissel wordt overgeslagen in plaats van gemeld als spoofing. 0 = alleen V4_ARP_VIP (ext58). |
| `V4_SPOOF_MIN` | getal (pakketten) | `5` | Minimum aantal pakketten in 24 u dat de firewall tegenhield met een antispoof- of bogonregel, van een privé-bronadres op een LAN/VLAN, voor een IP-spoofingdetectie. De bijsturing kan dit overschrijven. |
| `V4_FIRMWARE` | aan | `1` | Elke 12 u de firmwarestatus van OPNsense lezen (versie, beschikbare updates, herstart nodig) voor de startpagina. 0 = uit; dan loopt ook de nachtelijke pkg audit niet. |
| `V4_AUDIT` | aan | `1` | Elke nacht (tussen 2:00 en 6:00) ‘pkg audit’ laten lopen op de firewall, zoals System › Firmware › Audit (wijzigt niets): detectie van kwetsbare pakketten. Werkt alleen als V4_FIRMWARE aan staat. |
| `V4_AUDIT_WACHT_S` | getal (s) | `90` | Hoe lang gewacht wordt tot pkg audit op de firewall klaar is (controle elke 3 s); daarna geldt de audit als mislukt en volgt de volgende nacht een nieuwe poging. |
| `V4_DOMEINEN` | lijst | `<DOMEINEN>` | Je eigen domein(en), komma-gescheiden, voor de SPF/DMARC- en lookalike-controle en datalekken; DNS naar je eigen domein telt niet als dreiging. Leeg = DOMEINEN. Ook de anonieme export gebruikt ze. |
| `V4_DOMEIN` | aan | `1` | Dagelijks SPF en DMARC van je eigen domein(en) nakijken via DNS-over-HTTPS (detectie: e-mail in jouw naam is te vervalsen). 0 = uit. |
| `V4_DOH_URL` | url | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS-server met JSON-antwoord (application/dns-json, zoals Cloudflare) voor de SPF/DMARC- en lookalike-controle. Leeg = Cloudflare. |
| `V4_LOOKALIKE` | aan | `1` | Dagelijks (tussen 1:00 en 7:00) nagaan welke typosquat-varianten van je eigen domein(en) echt bestaan (A- of MX-record); nieuwe varianten worden een detectie. 0 = uit. |
| `V4_LOOKALIKE_MAX` | getal (varianten) | `220` | Hoeveel varianten per eigen domein hoogstens gecontroleerd worden (eerst andere extensie, homoglief, weglating …). Hoger = grondiger, maar meer DNS-vragen en tijd. |
| `V4_LOOKALIKE_MAX_S` | getal (s) | `240` | Tijdslimiet voor de hele lookalike-controle; daarna stopt ze met een fout en worden eerder gevonden domeinen niet als verdwenen gemarkeerd. |
| `V4_AI` | aan | `1` | Achteraan elke AI-prompt de feiten uit de dreigingsfeeds over de domeinen, IP's en CVE's die erin staan (samenvatting en Poortwachter ook de open v4-detecties). 0 = geen dreigingsblok. Los van V4 en V4_INTEL. |
| `V4_AI_MAX_TEKENS` | getal (tekens) | `900` | Maximale lengte van dat dreigingsblok per prompt; feiten die niet meer passen, vallen weg. Onder ± 300 blijft alleen de kop over. |
| `V4_BRIEFING` | aan | `1` | Dagelijkse dreigingsbriefing (max. 5 punten) door de AI uit de feiten van de laatste 24 u, gecontroleerd op verzonnen CVE's, domeinen en IP's; op de startpagina en in Dreiging. 0 = uit, ook via de knop. |
| `V4_BRIEFING_UUR` | getal (uur van de dag) | `7` | Vroegste uur (lokale tijd) waarop de dagelijkse briefing gemaakt wordt; loopt de uurlijkse AI-run, dan schuift ze een ronde op. |
| `V4_BRIEFING_PREDICT` | getal (tokens) | `900` | Maximaal aantal tokens dat de AI voor de briefing mag schrijven (num_predict). Te laag = afgekapt antwoord en een mislukte poging. |
| `V4_BRIEFING_MAX_S` | getal (s) | `240` | Tijdslimiet voor het AI-antwoord van de briefing; daarna geldt de poging als mislukt en gaat de 10-minutentaak verder. |
| `V4_BRIEFING_OPNIEUW_S` | getal (s) | `10800` | Wachttijd na een mislukte briefing voor een nieuwe poging; hoogstens 3 pogingen per dag. De knop ‘briefing nu’ omzeilt dit. |

## CrowdSec en CTI

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `CS_URL` | url | `—` | Adres van de CrowdSec Local API (LAPI) op de firewall, bv. http://192.168.1.1:8080. Zonder (of als de LAPI faalt) lezen v1 en Inzicht CrowdSec via de OPNsense-API. |
| `CS_KEY` | tekst · geheim | `—` | Bouncer-sleutel voor de LAPI (cscli bouncers add aiverslag-ro): haalt de volledige blocklist en de beslissingen per extern IP op. Werkt alleen met CS_URL. |
| `CS_MACHINE` | tekst · geheim | `—` | Machine-ID (watcher) om in te loggen op de LAPI: alerts lezen, bannen via de Fix-knop en bans opheffen. Telt zelf niet mee in de heartbeat-controle van de agents. |
| `CS_PASSWORD` | tekst · geheim | `—` | Wachtwoord van de LAPI-machine CS_MACHINE; zonder CS_URL, CS_MACHINE en CS_PASSWORD samen geen LAPI-login. |
| `CS_ALIASES` | lijst | `crowdsec_blocklists,crowdsec6_blocklists` | OPNsense-aliassen (pf-tabellen) met de CrowdSec-blocklist: het verkeer wordt ermee vergeleken en hun grootte wordt bewaakt. |
| `CS_WANT` | lijst | `crowdsecurity/opnsense,crowdsecurity/sshd,crowdsecurity/h…` | Aanbevolen CrowdSec-collecties (hubnamen); ontbreekt er een of staat ze uit, dan volgt een melding met de cscli-opdracht. (ext.py leest dit ook, met crowdsecurity/linux, zonder effect.) |
| `CS_STALE_MIN` | getal (min) | `15` | Na zoveel minuten zonder contact van de firewall-bouncer (dan worden nieuwe bans niet toegepast) of zonder heartbeat van de CrowdSec-agents volgt een melding. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `CS_BL_DROP` | kommagetal | `0.5` | Melding (hoog) als de CrowdSec-blocklist onder deze fractie van haar normale grootte zakt (mediaan van vorige runs, vanaf 100 adressen); 0.5 = onder de helft. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `CS_BAN_DURATION` | tekst | `24h` | Duur van een CrowdSec-ban die de Fix-knop via de LAPI zet (Zenarmor-dreiging of kwaadaardig volgens CTI), ook in de voorgestelde cscli-opdracht. Notatie zoals 4h, 24h, 168h. |
| `CS_CTI_KEY` | tekst · geheim | `—` | API-sleutel voor CrowdSec CTI (reputatie van externe IP's). Zonder sleutel geen nieuwe opzoekingen; wat al in de cache zit, blijft gebruikt. |
| `CTI_AUTO` | aan | `1` | Na elke run kiest het AI-model zelf hoogstens 2 verdachte externe IP's voor een CTI-opzoeking, binnen het budget. Let op: alleen de waarde 1 zet dit aan (ja of true niet). *(alleen 1 = aan)* |
| `CTI_MONTH_MAX` | getal (per maand) | `100` | Maximum aantal CTI-opzoekingen per kalendermaand (gratis tier: 120); de poortwachter spreidt ze over de maand. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `CTI_DAY_MAX` | getal (per dag) | `6` | Maximum aantal CTI-opzoekingen per dag; prio hoog mag er CTI_RESERVE bij. Let op: ext7 leest dezelfde sleutel met standaard 30, maar die opzoeking is vervangen en telt niet. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `CTI_RESERVE` | getal (per dag) | `10` | Extra opzoekingen per dag bovenop CTI_DAY_MAX, alleen voor prio hoog (intern toestel betrokken); het maandmaximum blijft gelden. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `CTI_RUN_MAX` | getal (per run) | `3` | Maximum aantal echte CTI-opzoekingen per analyse-run (automatische keuze en jacht); de chat en de opzoekknop in de webpagina tellen niet mee. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INZ_CS_VERIFY` | aan | `0` | Het TLS-certificaat van de CrowdSec-LAPI (CS_URL) controleren (systeem-CA's) wanneer Inzicht alerts en beslissingen ophaalt. Alleen 1 zet de controle aan; elke andere waarde = geen controle. *(alleen 1 = aan)* |
| `V3_CROWDSEC` | aan | `1` | Haalt CrowdSec-alerts en actieve beslissingen (ook bans van eigen toestellen) op: via de LAPI als CS_URL ingesteld is, anders of bij een fout via de OPNsense-API. 0 = niet ophalen. |
| `V3_CS_MIN` | getal (min) | `30` | Om de hoeveel minuten CrowdSec gelezen wordt; naar boven afgerond op een veelvoud van 10 min. |

## Maltrail, Zenarmor, Proxmox, Zabbix, syslog, certificaten

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `ABUSECH_KEY` | tekst · geheim | `—` | Auth-Key van abuse.ch (gratis via auth.abuse.ch) voor URLhaus, ThreatFox, Feodo Tracker en SSLBL. Zonder sleutel staan URLhaus en ThreatFox uit en kan abuse.ch andere downloads weigeren. |
| `ZEN_TOKEN` | tekst · geheim | `—` | Gedeeld geheim dat het pushscript op de firewall (zenpush.py) meestuurt als kop X-Token. Zonder ZEN_TOKEN weigert de webdienst elke Zenarmor-push. |
| `ZEN_AAN` | aan | `1` | Zenarmor in gebruik. 0 = de Zenarmor-controles (dienst, push, extra's) worden overgeslagen in plaats van een storing te melden omdat er nooit een push komt (ext61). |
| `ZEN_MAX_EVENTS` | getal (per run) | `30000` | Maximum aantal Zenarmor-events (push en API) dat per run verwerkt wordt; hoger = vollediger maar trager. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `ZEN_BAN_MIN` | getal (events) | `5` | Vanaf zoveel Zenarmor-dreigingsevents met eenzelfde extern IP dat CrowdSec niet blokkeert, volgt een melding met een ban- of blokkeervoorstel (Fix-knop). *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `MALTRAIL_URL` | url | `<host van OPN_URL, poort uit de plugin>` | Adres van de Maltrail-server, bv. http://192.168.1.1:8338. Leeg = host van OPN_URL met de poort uit de pluginconfiguratie in OPNsense (8338 als die ontbreekt). |
| `MALTRAIL_USER` | tekst · geheim | `admin` | Gebruikersnaam waarmee Inzicht inlogt op de Maltrail-server om de gebeurtenissen te lezen. |
| `MALTRAIL_PASSWORD` | tekst · geheim | `—` | Wachtwoord van die Maltrail-gebruiker; alleen gebruikt als MALTRAIL_HASH leeg is. Zonder beide leest Inzicht de hash uit OPNsense (API-recht Services: Maltrail). |
| `MALTRAIL_HASH` | tekst · geheim | `<sha256 van MALTRAIL_PASSWORD, anders uit OPNsense>` | SHA-256-hash van het Maltrail-wachtwoord, zoals in de Maltrail-configuratie. Leeg = berekend uit MALTRAIL_PASSWORD, anders gelezen uit de pluginconfiguratie in OPNsense. |
| `PVE_URL` | url | `—` | Adres van de Proxmox-API, bv. https://192.168.1.5:8006. Met PVE_TOKEN komen nodes, VM's, mislukte taken en mislukte logins in de categorie Andere diensten. |
| `PVE_TOKEN` | tekst · geheim | `—` | Proxmox-API-token als gebruiker@realm!tokennaam=geheim, met leesrechten (Sys.Audit, Sys.Syslog, VM.Audit, Datastore.Audit). |
| `PVE_VERIFY` | tekst | `0` | TLS-controle van de Proxmox-API: 0 = geen, 1 = systeem-CA's, of het pad naar een CA-bestand (bv. /etc/pve/pve-root-ca.pem gekopieerd). Een onbestaand pad geeft een fout (1.8.4). |
| `ZBX_URL` | url | `—` | Adres van de Zabbix-API (…/zabbix/api_jsonrpc.php). Met ZBX_TOKEN komen de open Zabbix-problemen (ernst waarschuwing of hoger) in de analyse. |
| `ZBX_TOKEN` | tekst · geheim | `—` | API-token van een alleen-lezen Zabbix-gebruiker; zonder token blijft Zabbix uit de analyse. |
| `ZBX_VERIFY` | tekst | `0` | TLS-controle van de Zabbix-API: 0 = geen, 1 = systeem-CA's, of het pad naar een CA-bestand. Een onbestaand pad geeft een fout (1.8.4). |
| `SYSLOG_DIR` | pad | `/var/log/remote` | Map waarin rsyslog per toestel een .log-bestand schrijft; elke run leest de nieuwe regels op fouten en mislukte logins. Geen bestanden = uit. |
| `SYSLOG_MAX_BYTES` | getal (B) | `20000000` | Hoogstens zoveel bytes per syslog-bestand per run lezen; kwam er meer bij, dan wordt alleen het nieuwste deel gelezen. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `SYSLOG_NOISE` | regex | `systemd-resolved\|NetworkManager.*dhcp\|avahi\|cron\[\|CR…` | Reguliere expressie (hoofdletterongevoelig) voor syslog-regels die als ruis genegeerd worden. |
| `CERT_WARN_DAYS` | getal (d) | `30` | Melding als een certificaat of CA in OPNsense (System › Trust) binnen zoveel dagen verloopt; onder 7 dagen = hoog. Verlopen certificaten blijven nog 30 dagen gemeld. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `CERT_UITGEVERS` | lijst | `Let's Encrypt,ZeroSSL,Google Trust Services,Sectigo,DigiC…` | Gekende certificaatuitgevers (een deel van de naam volstaat). Een nieuw certificaat voor je domein (DOMEINEN, via Certificate Transparency) van een andere uitgever = hoog. |
| `ZS_H` | kommagetal (u) | `6` | Hoeveel uur Zenarmor-samenvattingen (de push vanaf de firewall) het overzichtsitem en de AI-tools zen, zen_top en zenarmor bekijken. Hoger = langere periode. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `DOMEINEN` | lijst | `—` | Je eigen domeinen: bewaakt op nieuwe certificaten (CT), TLS, DNS-records en vervaldatum; ook voor lookalikes en SPF/DMARC (als V4_DOMEINEN leeg is) en anonimisering in de export. Let op: de export heeft geen standaard. |
| `DOMEIN_H` | kommagetal (u) | `12` | Om de hoeveel uur de domeinbewaking alles opnieuw opvraagt (DNS-records, crt.sh, TLS per host, vervaldatum); tussendoor meldt ze op basis van de laatst bewaarde toestand. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `INZ_MT_VERIFY` | aan | `0` | Het TLS-certificaat van de Maltrail-server controleren (systeem-CA's) wanneer Inzicht de gebeurtenissen ophaalt. Alleen 1 zet de controle aan; elke andere waarde = geen controle. *(alleen 1 = aan)* |
| `V3_MALTRAIL` | aan | `1` | Leest de meldingen van de Maltrail-server op de firewall (poort 8338) voor de patronen en het overzicht Geblokkeerd. 0 = uit. Niet geïnstalleerd: om de 6 u opnieuw kijken; onbereikbaar: om het uur. |
| `V3_MALTRAIL_MIN` | getal (min) | `10` | Om de hoeveel minuten Maltrail gelezen wordt; naar boven afgerond op een veelvoud van 10 min. |
| `V3_MALTRAIL_F2B` | regex | `attacker\|reputation\|potential[^"]*(web scan\|directory …` | Herkent welke Maltrail-meldingen de bron tot middernacht op BlocklistMaltrail zetten (zoals FAIL2BAN_REGEX van de plugin); hoofdletters tellen niet. Pas aan als je die regex in Maltrail wijzigde. |
| `V3_MALTRAIL_DAGEN` | getal (d) | `30` | Hoeveel dagen Maltrail-meldingen (per uur samengevat) bewaard blijven na de laatste keer gezien. |

## Meldingen en rapporten: push, ntfy, Telegram, webhook

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `PUSH_LEVEL` | keuze | `ramp` | Startniveau van de noodmeldingen (push en app): ramp = alleen aanval of besmetting, kritiek = ook uitval van CrowdSec/Zenarmor of de firewall zelf, uit = geen. Geldt tot je in Meldingen iets bewaart. Keuzes: ramp, kritiek, uit. |
| `MELD_MAX_DAG` | getal (per dag) | `1` | Poortwachter: maximum noodmeldingen per 24 uur; score 10 mag er één boven. 0 = alleen nog score 10 als er nog geen was. De bijsturing (V5) kan deze waarde overschrijven. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `MELD_MIN_SCORE` | getal | `8` | Poortwachter: minimale score (0–10) die de AI een kandidaat moet geven voor een noodmelding. Lager = sneller melden. De bijsturing (V5) kan deze waarde overschrijven. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `MELD_DEDUP_DAGEN` | kommagetal (d) | `7` | Poortwachter: hetzelfde incident (zelfde regel en toestel) krijgt zoveel dagen geen nieuwe noodmelding. De bijsturing (V5) kan deze waarde overschrijven. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `MELD_HERBEKIJK_U` | kommagetal (u) | `12` | Poortwachter: een item dat al beoordeeld of weggefilterd werd, komt pas na zoveel uur opnieuw in aanmerking. De bijsturing (V5) kan deze waarde overschrijven. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `MELD_STIL` | aan | `0` | 1 = ook alarm als het AI-verslag al uren niet analyseert (bij niveau kritiek, na PUSH_STALE_H). Alleen 1 telt, en maar één keer: bij de eerste start van de poortwachter; daarna via Meldingen. *(alleen 1 = aan)* |
| `PUSH_STALE_H` | kommagetal (u) | `4` | Na zoveel uur zonder geslaagde analyse stuurt de webdienst ‘AI-verslag draait niet meer’ (niveau kritiek, regel ‘stil’ aan). Startwaarde: geldt tot je in Meldingen iets bewaart. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `PUSH_KEYFILE` | pad · intern | `/opt/aiverslag/vapid_private.pem` | Bestand met de geheime VAPID-sleutel voor browser-push; wordt aangemaakt (rechten 600) als het ontbreekt. De installer zet dit bij het verhuizen van de gegevens naar AIV_DATA. |
| `PUSH_SUB` | tekst | `mailto:aiverslag@example.com` | Contactadres (mailto: of https:) dat als VAPID-‘sub’ met elke browser-push naar de pushdienst gaat. Geen abonnement en geen geheim. |
| `PUSH_AI` | aan | `1` | Doet niets meer sinds de poortwachter (die beslist zelf met de AI). Vroeger: de AI keek eerst of een noodmelding echt nodig was. *(alleen 1 = aan)* |
| `PUSH_MAX_DAY` | getal (per dag) | `6` | Doet niets meer sinds de poortwachter: het dagmaximum komt uit MELD_MAX_DAG (die ook het veld in Meldingen invult). Vroeger: maximum noodmeldingen per 24 uur. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `PUSH_BURST` | getal (items) | `6` | Doet niets meer: de regel ‘ineens veel nieuwe ernstige meldingen’ (vanaf zoveel nieuwe hoog-items in 2 uur) staat sinds de poortwachter uit en wordt door hem altijd weggefilterd. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `NTFY_URL` | url · geheim | `—` | Volledige ntfy-URL met topic (bv. https://ntfy.sh/jouw-topic): nieuwe meldingen, dag- en weekrapport gaan erheen. Leeg = geen ntfy. Het topic is het geheim. Een actief meldingsbeleid neemt het versturen per bron over (ext59, V5_MB_OVERNAME). |
| `NTFY_TOKEN` | tekst · geheim | `—` | Toegangstoken voor een beveiligd ntfy-topic (meegestuurd als Bearer). Leeg = zonder token. |
| `TG_TOKEN` | tekst · geheim | `—` | Token van je Telegram-bot; samen met TG_CHAT gaan nieuwe meldingen, dag- en weekrapport naar Telegram. Leeg = geen Telegram. Een actief meldingsbeleid neemt het versturen per bron over (ext59, V5_MB_OVERNAME). |
| `TG_CHAT` | tekst · geheim | `—` | Chat-id waarnaar de Telegram-bot (TG_TOKEN) stuurt. Beide zijn nodig. |
| `WEBHOOK_URL` | url · geheim | `—` | Webhook (Discord, Slack, Home Assistant …) die nieuwe meldingen, dag- en weekrapport als JSON krijgt (velden content, text, title, message). Leeg = geen webhook. Een actief meldingsbeleid neemt het versturen per bron over (ext59, V5_MB_OVERNAME). |
| `NOTIFY_MIN` | keuze | `hoog` | Welke nieuwe meldingen naar ntfy, Telegram en webhook gaan: hoog = alleen ernst hoog, midden = ook midden met actie nodig. Dit loopt buiten de poortwachter om. Andere waarde = hoog. Keuzes: hoog, midden. |
| `NOTIFY_DAG` | aan | `1` | Het dagrapport ook naar ntfy, Telegram en webhook sturen. Alleen 1 = aan (ook leeg = uit). Het weekrapport gaat altijd mee. *(alleen 1 = aan)* |
| `DAGRAPPORT_UUR` | getal (uur van de dag) | `7` | Vanaf dit uur maakt de eerstvolgende analyse het dagrapport (AI-samenvatting van de laatste 24 uur), één keer per dag. Via de webinterface kan het ook altijd meteen. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `WEEK_UUR` | getal (uur van de dag) | `8` | Op maandag vanaf dit uur schrijft de eerstvolgende analyse het weekrapport (AI) en stuurt het naar ntfy, Telegram of webhook als die ingesteld zijn. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |

## Webdienst en beveiliging

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `WEB_URL` | url | `—` | Adres van je AI-verslag, bv. https://verslag.voorbeeld.be: link in de meldingen (ntfy, Telegram, webhook). De hostnaam mag door de hostcontrole en geldt als eigen domein in een geanonimiseerde export. |
| `PUBLIEK_URL` | url | `—` | Alternatief voor WEB_URL zonder link in meldingen: de hostnaam wordt toegelaten door de hostcontrole en geldt als eigen domein in een geanonimiseerde export. |
| `AIV_URL` | url | `—` | Zelfde als PUBLIEK_URL: de hostnaam wordt toegelaten door de hostcontrole en geldt als eigen domein in een geanonimiseerde export. |
| `WEB_HOSTS` | lijst | `—` | Extra hostnamen voor de webdienst; *.domein mag, * = geen hostcontrole. localhost, de eigen hostnaam, nginx-namen, WEB_URL en IP-adressen mogen altijd; een andere naam krijgt 421. |
| `WEB_USER` | tekst · geheim | `—` | Gebruikersnaam voor een HTTP-login (Basic) op de hele webdienst, alleen samen met WEB_PASS. Service worker, manifest, meldingsknoppen, gekoppelde app en Zenarmor-push blijven werken. |
| `WEB_PASS` | tekst · geheim | `—` | Wachtwoord bij WEB_USER; leeg = geen login. |
| `WEB_LOGIN_MAX_FOUT` | getal | `10` | Na zoveel mislukte aanmeldingen in 5 minuten krijgt dat adres 429 tot het rustiger wordt (minimum 3; 1.8.4). |
| `WEB_CSRF_KOP` | aan | `1` | Eist bij elke schrijfactie de kop X-Requested-With: aiverslag (bescherming tegen CSRF zonder login). 0 = niet eisen; de same-origin-controle blijft. |
| `WEB_CSP` | tekst | `<ingebouwde CSP>` | Eigen Content-Security-Policy voor alle antwoorden van de webdienst. Leeg = de ingebouwde strikte policy (alleen de klassieke interface mag inline scripts), 0 = geen CSP-kop. |
| `WEB_WAN` | keuze | `lezen` | Wat een bezoeker van buitenaf (Cloudflare, publiek adres of via een niet-aangegeven proxy) mag. lezen = lezen, schrijven alleen met de app · app = alles alleen met de app · open = alles. Standaard lezen met weblogin, app zonder (1.8.4). Keuzes: lezen, app, open. |
| `WEB_LAN_NETTEN` | lijst | `—` | Extra netten (CIDR) die als eigen netwerk tellen voor WEB_WAN, bv. een publiek IPv6-prefix van je LAN. Privé-adressen, 100.64.0.0/10 (VPN) en de server zelf tellen altijd als eigen netwerk. |
| `WEB_WAN_IPS` | lijst | `—` | Adressen of netten (CIDR) die altijd als buiten tellen voor WEB_WAN, bv. een proxy op het LAN die publiek verkeer doorgeeft zonder Cloudflare-kop. |
| `WEB_AUTHENTIK` | aan | `1` | Van buitenaf ook binnen na Authentik: de kop van WEB_AUTHENTIK_KOP telt als toegang (zoals de app), maar alleen van een adres in WEB_PROXY_IPS en niet op paden die NPM zonder Authentik doorlaat of samen met een app-sleutel. 0 = uit (ext61). |
| `WEB_AUTHENTIK_KOP` | tekst | `X-authentik-username` | De kop waarin NPM (forward-auth) de Authentik-gebruiker meegeeft (ext61). |
| `WEB_AUTHENTIK_GEHEIM` | tekst · geheim | `—` | Lange willekeurige waarde die de proxy alleen na de Authentik-controle meestuurt (kop WEB_AUTHENTIK_GEHEIM_KOP). Gezet = de Authentik-kop telt alleen met dit geheim. Zie docs/reverse-proxy.md (1.8.4). |
| `WEB_AUTHENTIK_GEHEIM_KOP` | tekst | `X-Aiverslag-Proxy-Secret` | De kop waarin de proxy WEB_AUTHENTIK_GEHEIM meestuurt (1.8.4). |
| `WEB_PROXY_IPS` | lijst | `—` | Adressen van je reverse proxy's (NPM, Traefik), geen heel netwerk. Hun X-Forwarded-For telt als adres van de bezoeker en hun Authentik-kop wordt vertrouwd. Ander doorgestuurd verkeer, of zonder adres van de bezoeker, telt als buiten. |
| `WEB_SCHRIJFLOG` | aan | `1` | Logt elke schrijfactie (POST, PUT, DELETE …) met bron-IP, herkomst en user-agent in de schrijflog (verslag2.db). 0 = niet loggen. |
| `GUI` | keuze | `v2` | Welke interface op / staat: v2 (de nieuwe, standaard) of klassiek (de vorige). De andere blijft bereikbaar op /v2 of /klassiek. De schakelaar rechtsboven (⇄ V1 / ⇄ GUI V2) onthoudt per browser een eigen keuze die hiervoor gaat. Keuzes: v2, klassiek. |
| `SSE_INTERVAL_S` | kommagetal (s) | `2` | Hoe vaak de live-stroom van de webinterface (/api/events) naar wijzigingen kijkt; begrensd tot 0.5–30, een ongeldige waarde = 2. |
| `V4_START_CACHE_S` | getal (s) | `20` | Hoe lang de webdienst de gegevens van de startpagina (SOC-dashboard, ook het dreigingsniveau voor de app) in het geheugen houdt. 0 = elke keer opnieuw berekenen. |

## Android-app en koppeling

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `APP_ORIGINS` | lijst | `—` | Origins (bv. capacitor://localhost) die CORS met inloggegevens krijgen op de webdienst. Leeg = geen CORS (standaard sinds ext40; de Android-app heeft het niet nodig). |
| `CA_FILE` | pad | `/etc/ssl/aiverslag/ca.crt` | Je eigen CA-certificaat (van https_setup.sh); de app-API en het paneel App tonen er de SHA-256-vingerafdruk van, zodat je die bij het koppelen kunt nakijken. |
| `APP_TOKEN_DAGEN` | kommagetal (d) | `90` | Een gekoppelde app die zoveel dagen niet met de webdienst sprak, verliest zijn token en moet opnieuw koppelen (ext49). Sinds ext48 is dat token het enige schrijfrecht van buitenaf. 0 = nooit verlopen. |
| `APK_DIR` | pad | `/opt/aiverslag/app` | Map met de gebouwde Android-app (aiverslag.apk en apk.json): de webdienst biedt ze aan op /aiverslag.apk en de installer bouwt de nieuwe APK hierin. |
| `V5_APP_SSE_S` | getal (s) | `2` | Hoe vaak de lichte gebeurtenissenstroom van de Android-app nieuwe alarmen nakijkt. Begrensd tot 1–10 s; wordt pas na een herstart van de webdienst opnieuw gelezen. |
| `V5_APP_PING_S` | getal (s) | `20` | Hartslag op de open verbinding van de app als er niets gebeurt; telkens wordt ook nagekeken of het app-token nog geldig is. De app rekent op 20 s. Begrensd tot 1–60 s; na herstart van de webdienst. |
| `V5_APP_NIVEAU_S` | getal (s) | `60` | Hoe vaak de stroom van de app het dreigingsniveau opnieuw berekent; alleen een wijziging wordt doorgestuurd. Minimaal 10 s. |

## Export en bijsturing (V5)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_EXPORT_MAP` | pad | `<AIV_DATA>/export` | Map voor de exportpakketten (zip), de anonimiseringssleutel export.map en de ‘geen geheim’-uitzonderingen (rechten 0700). Downloaden gaat alleen uit deze map. |
| `V5_EXPORT_DAGEN_MAX` | getal (d) | `30` | Langste periode die je voor één export kunt kiezen (1 tot deze waarde); de GUI biedt 7, 14 en 30 dagen aan voor zover ze eronder vallen. |
| `V5_EXPORT_PROMPTS` | getal (prompts) | `50` | Standaard aantal volledige AI-oproepen (prompt en antwoord uit de promptlog-steekproef, verdeeld over de rollen) in een exportpakket; per export kies je 0–1000. |
| `V5_EXPORT_MAX_MB` | kommagetal (MB) | `20` | Maximale grootte van een exportpakket (zip). Te groot = automatisch ingekort (minder regels en prompts, tot 4 pogingen), anders mislukt de export. Groter dan 0; ongeldig of 0 = 20. |
| `V5_EXPORT_BEWAAR` | getal (pakketten) | `10` | Hoeveel exportpakketten het dagelijkse onderhoud van de werker bewaart (de nieuwste); ouder dan 30 dagen gaat sowieso weg. 0 = alles weg. |
| `V5_EXPORT_ALLEEN_LAN` | aan | `0` | 1 = exportpakketten alleen downloaden vanaf een privé-adres in je eigen netwerk (via de Cloudflare-tunnel telt het echte bron-IP; localhost/proxy wordt geweigerd). Sinds ext47 werken ook ja/aan/true. |
| `V5_IMPORT_MAX_KB` | getal (KB) | `1024` | Maximale grootte van een geïmporteerd bijsturingsbestand (bijsturing.json); groter wordt geweigerd. |
| `V5_FRAGMENT_MAX_TEKENS` | getal (tekens) | `600` | Maximale lengte van een promptfragment per AI-rol uit de bijsturing: langer wordt bij het importeren geweigerd en bij gebruik afgekapt. |
| `V5_PROMPTLOG` | aan | `1` | AI-oproeplog in werk.db: per Ollama-oproep rol, model, tokens, duur en fout, plus een steekproef met de volledige tekst (o.a. voor de export). 0 = niets loggen; de AI-oproep zelf werkt gewoon. |
| `V5_PROMPTLOG_KANS` | kommagetal | `0.2` | Kans (0–1) dat een geslaagde AI-oproep met volledige prompt en antwoord bewaard wordt; fouten en afgekapte antwoorden altijd. 0 = alleen die. |
| `V5_PROMPTLOG_MAX_DAG_ROL` | getal (per rol per dag) | `30` | Hoeveel AI-oproepen per rol per dag hoogstens via de steekproef met volledige tekst bewaard worden (fouten en afgekapte antwoorden altijd). |
| `V5_PROMPTLOG_MAX_TEKENS` | getal (tekens) | `20000` | Prompt en antwoord worden in de promptlog elk tot zoveel tekens ingekort. |
| `V5_PROMPTLOG_DAGEN` | getal (d) | `30` | Hoeveel dagen de AI-oproeplog (promptlog in werk.db) bewaard blijft; ouder wordt bij het dagelijkse onderhoud van de werker gewist. 0 = niet opruimen. |

## AI-analist, bronnen en verrijking (V5)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_ANALIST` | aan | `1` | Hoofdschakelaar van de AI-analist. 0 = geen runs meer: niet via de knop, niet automatisch, geen nazorg na een opname, en (sinds ext47) ook geen taak die al in de wachtrij stond. |
| `V5_ANALIST_AUTO` | aan | `1` | Laat de werker zelf runs starten voor open incidenten met prio vanaf V5_ANALIST_PRIO, binnen het uurbudget (V5_ANALIST_PER_UUR, V5_ANALIST_UUR_S). 0 = alleen runs via de knop, hercontroles en nazorg. |
| `V5_ANALIST_PRIO` | kommagetal | `6.0` | Vanaf welke incidentprio (schaal 0-10) de analist automatisch start. Lager = meer incidenten geanalyseerd. Ook via bijsturing aan te passen (2-8); die waarde gaat dan voor. |
| `V5_ANALIST_HERHAAL_U` | getal (u) | `12` | Een incident wordt pas opnieuw automatisch geanalyseerd als zijn laatste run (klaar, bezig of wachtend) ouder is dan dit aantal uur. |
| `V5_ANALIST_PER_UUR` | getal (per uur) | `3` | Maximum aantal automatische runs per uur. 0 = geen automatische runs. Runs via de knop tellen hier niet mee. |
| `V5_ANALIST_UUR_S` | getal (s) | `900` | Uurbudget aan AI-rekentijd: hebben alle analist-runs van het laatste uur samen zoveel seconden AI gebruikt, dan start er geen automatische run meer. Runs via de knop worden niet tegengehouden. |
| `V5_ANALIST_MAX_S` | getal (s) | `300` | Tijdsbudget per run, begrensd tussen 30 en 330 s. Na 75 % stopt het bewijs verzamelen; de rest blijft voor het eindverhaal. |
| `V5_ANALIST_MAX_TOKENS` | getal (tokens) | `24000` | Tokenbudget per run (vraag + antwoord van alle AI-oproepen samen), minstens 2000. Na 75 % stopt het verzamelen; is het helemaal op, dan komt er geen eindverhaal. |
| `V5_ANALIST_MAX_API` | getal (oproepen) | `40` | Maximum aantal OPNsense-API-oproepen per run (live gereedschap zoals states, insight, vpn, pcap), minstens 1. Na 75 % stopt het verzamelen; gereedschap dat erover zou gaan, wordt geweigerd. |
| `V5_ANALIST_STAPPEN` | getal (stappen) | `6` | Hoeveel keer de AI per run zelf gereedschap mag kiezen, na de verplichte controles van het playbook. Begrensd tussen 0 en 12; 0 = alleen de playbookcontroles. |
| `V5_ANALIST_MODEL_KLEIN` | tekst | `<MODEL_KLEIN, anders MODEL, anders qwen3.5:9b>` | Ollama-model voor de hypothesen en de keuze van het gereedschap. Leeg = MODEL_KLEIN, anders MODEL, anders qwen3.5:9b. |
| `V5_ANALIST_MODEL` | tekst | `<INV_MODEL, anders MODEL, anders het kleine analistmodel>` | Ollama-model voor het eindverhaal (beweringen met bewijs en de samenvatting). Leeg = INV_MODEL, anders MODEL, anders het kleine analistmodel. |
| `V5_ANALIST_CTX` | getal (tokens) | `12288` | Contextvenster (num_ctx) dat Ollama krijgt bij elke AI-oproep van de analist. Groter = er past meer tekst in, maar het vraagt meer GPU-geheugen. |
| `V5_ANALIST_PREDICT_KLEIN` | getal (tokens) | `700` | Maximale lengte van het AI-antwoord (num_predict) bij het opstellen van de hypothesen. Te laag = het antwoord wordt afgekapt en de run gaat verder zonder hypothesen. |
| `V5_ANALIST_PREDICT_STAP` | getal (tokens) | `400` | Maximale lengte van het AI-antwoord bij elke keuze van het volgende gereedschap (sinds ext52 400, en de uitleg hoogstens 240 tekens). Te laag = het antwoord wordt afgekapt en de AI-stappen stoppen. |
| `V5_ANALIST_DUBBEL_MAX` | getal (keer) | `2` | Kiest de AI zoveel keer na elkaar een stap die in deze run al gedaan was, dan stoppen de AI-stappen en volgt het verhaal. Na de eerste herhaling krijgt ze te horen wat al gedaan is. Minstens 1. |
| `V5_ANALIST_PREDICT_GROOT` | getal (tokens) | `1200` | Maximale lengte van het eindverhaal (groot model). Te laag = het antwoord wordt afgekapt en de run eindigt zonder verhaal. |
| `V5_ANALIST_TOOLS` | lijst | `—` | Allowlist van gereedschap, komma-gescheiden (bv. incident,contact,intel), namen exact zoals in AI-analist › Toolgebruik. Leeg = al het gereedschap. Geldt ook voor de verplichte controles van het playbook. |
| `V5_ANALIST_TOOLS_UIT` | lijst | `—` | Gereedschap dat de analist niet mag gebruiken, komma-gescheiden (bv. pcap,banner). Leeg = niets uit. Gaat voor op V5_ANALIST_TOOLS. |
| `V5_ANALIST_BEWAAR_D` | getal (d) | `90` | Analist-runs (met hun stappen en beweringen) ouder dan dit aantal dagen worden bij het dagelijkse onderhoud gewist. |
| `V5_BRONNEN` | aan | `1` | Periodieke controle van de OPNsense-bronnen van de analist (Insight, Unbound, VPN, pf, ACME …): werkt elke bron, of ontbreekt een recht of plugin. 0 = niet automatisch; de knop ‘Test alle bronnen nu’ werkt wel. |
| `V5_BRONNEN_INTERVAL_U` | getal (u) | `6` | Om de hoeveel uur die bronnencontrole automatisch loopt; minstens 1 (een kleinere waarde telt als 1). |
| `V5_EXFIL_MB` | getal (MB) | `200` | Gereedschap ‘insight’: pas exfiltratiebewijs als een eigen toestel in het venster (standaard 24 u) minstens zoveel MB naar één publieke bestemming stuurde, geen CDN of groot netwerk. Los van V3_EXFIL_MB. |
| `V5_RDNS` | aan | `1` | Reverse DNS (PTR-opzoeking) voor het gereedschap ‘rdns’, met cache (24 u gevonden, 6 u niet gevonden). 0 = geen opzoeking; het gereedschap meldt dan dat er geen PTR-record is. |
| `V5_RDNS_POORT` | getal | `—` | Poort van je eigen DNS-server (OWN_DNS) voor die PTR-opzoekingen; alleen gebruikt als OWN_DNS gezet is. Leeg = poort 53. Geen geldig getal = geen PTR (6 u in de cache). |
| `V5_BANNERS` | aan | `1` | Gereedschap ‘banner’: de analist leest de eerste bytes, de HTTP Server-kop of het TLS-certificaat van een dienst, alleen op je eigen netwerk en je eigen WAN-adres. 0 = uit. |
| `V5_ACTIEF_EXTERN` | aan | `0` | 1 = het gereedschap ‘banner’ mag ook een publiek adres buiten je eigen WAN contacteren. Standaard niet: contact maken met een verdachte host is geen passieve actie meer. |
| `V5_ABUSEIPDB_KEY` | tekst · geheim | `—` | API-sleutel van AbuseIPDB. Gezet = de risicoscore (gereedschap ‘risico’) vraagt ook AbuseIPDB op: tot +40 punten, cache 24 u, dagbudget V5_RISICO_BUDGET_DAG. Leeg = geen AbuseIPDB. |
| `V5_ABUSEIPDB_URL` | url · intern | `https://api.abuseipdb.com/api/v2/check` | Adres van de AbuseIPDB-API voor de risicoscore. Alleen nodig om naar een andere server te wijzen; de tests zetten hier een nepserver. |
| `V5_GREYNOISE` | aan | `0` | 1 = de risicoscore vraagt ook GreyNoise (community-API) op: goedaardig -20, kwaadaardig +20, scanner +5 punten. Cache 24 u, dagbudget V5_RISICO_BUDGET_DAG; een sleutel is optioneel. |
| `V5_GREYNOISE_KEY` | tekst · geheim | `—` | Optionele API-sleutel voor GreyNoise, meegestuurd bij elke opzoeking. Leeg = zonder sleutel. Doet alleen iets met V5_GREYNOISE=1. |
| `V5_GREYNOISE_URL` | url · intern | `https://api.greynoise.io/v3/community/` | Adres van de GreyNoise-API; het IP-adres wordt er rechtstreeks achter geplakt (dus eindigen op /). Alleen nodig om naar een andere server te wijzen; de tests zetten hier een nepserver. |
| `V5_RISICO_BUDGET_DAG` | getal (per dag) | `50` | Maximum aantal echte opzoekingen per dag, apart voor AbuseIPDB en voor GreyNoise (antwoorden uit de cache tellen niet). Is het op, dan slaat de risicoscore die bron over; 0 = nooit opzoeken. |
| `V5_BEWIJS_EXTRA` | aan | `1` | Extern bewijs (nieuwe waarnemingen van de analist, packet capture en de inspecteur) telt mee in het bewijsmodel voor oordelen en incidenten. 0 = het wordt nog bewaard, maar telt niet mee. |
| `V5_BEWIJS_EXTRA_BLOKKADE` | aan | `0` | 1 = dat externe bewijs telt ook mee in het blokkade-advies over geblokkeerde toestellen. Standaard niet: de AI mag nooit onrechtstreeks blokkeren. Werkt alleen met V5_BEWIJS_EXTRA aan. |
| `V5_BEWIJS_GELDIG_U` | getal (u) | `72` | Hoe lang een nieuw extern bewijsstuk meetelt, gerekend vanaf de waarneming. Daarna vervalt het, tenzij dezelfde waarneming opnieuw gedaan wordt. |

## Packet capture (V5)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_PCAP` | aan | `1` | Hoofdschakelaar voor packet capture. 0 = uit, net als PCAP_APPROVAL_MODE=disabled: elke aanvraag (ook die van jou) wordt geweigerd. |
| `PCAP_APPROVAL_MODE` | keuze | `confirm` | Wie opnames goedkeurt die de analist aanvraagt: confirm = jij (zonder besluit vervalt ze), auto = meteen uitvoeren binnen de grenzen, disabled = alles weigeren. Onbekende waarde = confirm. Keuzes: auto, confirm, disabled. |
| `V5_PCAP_MAX_S` | getal (s) | `30` | Maximale duur van één opname, begrensd tussen 5 en 30 s. OPNsense kent zelf geen duur: AI-verslag stopt de opname na deze tijd (of eerder als het maximum aantal pakketten bereikt is). |
| `V5_PCAP_MAX_MB` | kommagetal (MB) | `2` | Maximale grootte van één opname, begrensd tussen 0.25 en 2 MB; samen met V5_PCAP_SNAPLEN bepaalt dit het aantal pakketten. Schrijf een punt (0.5); een ongeldige waarde = 2. |
| `V5_PCAP_SNAPLEN` | getal (B) | `1600` | Hoeveel bytes per pakket bewaard worden (snaplen), begrensd tussen 128 en 9216. Hoger = meer inhoud per pakket, maar minder pakketten binnen V5_PCAP_MAX_MB. |
| `V5_PCAP_PER_UUR` | getal (per uur) | `6` | Maximum aantal opnames per uur (aanvragen van het laatste uur, zonder de geweigerde en vervallen). Daarboven wordt een nieuwe aanvraag geweigerd, ook die van jou. |
| `V5_PCAP_MAX_OPEN` | getal (aanvragen) | `5` | Maximum aantal aanvragen dat tegelijk openstaat (wacht op goedkeuring of uitvoering). Daarboven wordt een nieuwe aanvraag geweigerd tot over de vorige beslist is. |
| `V5_PCAP_GOEDKEUR_MIN` | getal (min) | `30` | Hoe lang een aanvraag in de modus confirm op jouw besluit wacht. Zonder besluit binnen deze tijd vervalt ze (expired). |
| `V5_PCAP_INTERFACE` | tekst | `—` | Vaste interface voor elke opname (apparaatnaam in OPNsense, bv. igc1). Leeg = automatisch: die van het subnet van het adres of het betrokken toestel, anders de WAN-interface. Ongeldige naam = elke aanvraag faalt. |
| `V5_PCAP_PROMISC` | aan | `0` | 1 = de interface gaat tijdens de opname in promiscuous mode (ook frames die niet aan de firewall gericht zijn). Standaard niet, ook beter naast de netmap-modus van Zenarmor. |
| `V5_PCAP_SLEUTEL` | keuze | `schrijven` | Welke OPNsense-API-sleutel de opname gebruikt: schrijven = OPN_KEY_RW (anders OPN_KEY), lezen = OPN_KEY, firmware = OPN_KEY_FW (anders OPN_KEY). Die gebruiker heeft het recht Diagnostics: Packet Capture nodig. Keuzes: schrijven, lezen, firmware. |
| `V5_PCAP_BEWAAR_D` | getal (d) | `7` | Na hoeveel dagen de opnamebestanden (.pcap) bij het dagelijkse onderhoud gewist worden. De gegevens over de aanvraag zelf blijven 90 dagen staan. |

## Inspecteur (V5)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_INSPECTEUR` | aan | `1` | Hoofdschakelaar van de inspecteur (alleen-lezen SSH-controle van je hosts). 0 = geen enkele verbinding met een host: geen inspecties (knop, planner, playbook, AI-analist), geen verbindingstest, niet koppelen. |
| `V5_INSPECTEUR_DAGELIJKS` | aan | `1` | Elke gekoppelde host die meer dan 20 u niet geïnspecteerd werd, krijgt vanzelf een inspectie; zo blijft de baseline vers. 0 = alleen inspecties op vraag of bij een incident. |
| `V5_INSPECTEUR_AUTO` | aan | `1` | Start vanzelf een inspectie als een open incident met prio ≥ V5_INSPECTEUR_PRIO over het IP van een gekoppelde host gaat (per host hoogstens één per 6 u). 0 = niet bij incidenten. |
| `V5_INSPECTEUR_PRIO` | kommagetal | `7.0` | Vanaf welke incidentprio (0–10) de automatische inspectie start. Hoger = alleen bij de zwaarste incidenten, lager = vaker. |
| `V5_INSPECTEUR_PER_UUR` | getal (per ronde) | `4` | Hoeveel automatische inspecties de planner hoogstens in één ronde start. Ondanks de naam telt de code per ronde van de werker (elke ± 5 min), niet per uur; per host blijft het bij één per 6 u. |
| `V5_INSPECTEUR_CONNECT_S` | getal (s) | `5` | Hoe lang SSH wacht op de verbinding met de host voor het opgeeft. Begrensd tot 2–10 s; elk commando heeft daarnaast een vaste time-out van 20 s. |
| `V5_INSPECTEUR_PARALLEL` | getal | `4` | Hoeveel commando's van één inspectie tegelijk lopen, elk over een eigen SSH-verbinding. Begrensd tot 1–8; lager = minder belasting voor de host, maar trager. |
| `V5_INSPECTEUR_MAX_S` | getal (s) | `55` | Totale wachttijd voor alle commando's van één inspectie samen; wat dan nog niet klaar is, telt als mislukt. Begrensd tot 25–120 s. |
| `V5_INSPECTEUR_UITVOER_KB` | getal (KB) | `64` | Hoeveel van de uitvoer per commando in het inspectielog bewaard wordt; de analyse gebruikt altijd alles. 0 = niets bewaren. Boven 256 geen effect: de uitvoer is al op 256 KB begrensd. |
| `V5_INSPECTEUR_UITVOER_D` | getal (d) | `30` | Na zoveel dagen wist het dagelijkse onderhoud de bewaarde commando-uitvoer uit het inspectielog. De logregels zelf (commando, resultaat, sha256) blijven langer staan. |
| `V5_INSPECTEUR_LOG_D` | getal (d) | `365` | Na zoveel dagen worden de regels van het inspectielog gewist. Let op: het onderhoud van de werkdatabank wist ze sowieso na 180 dagen, dus boven 180 heeft dit geen effect. |

## Switch en AP (V5)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_NETWERK` | aan | `1` | Hoofdschakelaar voor switch en AP. 0 = geen leesbeurten, geen netwerkdetecties, geen plek in de toestelkaart, geen kabeltest en niet blokkeren in Omada. Doet pas iets als V5_SWITCHES of V5_OMADA_URL ingevuld is. |
| `V5_SWITCH_INTERVAL_S` | getal (s) | `<V5_NETWERK_INTERVAL_S of 300>` | Tijd tussen twee leesbeurten van de switches én de Omada-controller, minstens 60 s. Gaat voor V5_NETWERK_INTERVAL_S. De werker draait elke 5 min, dus lager dan 300 helpt weinig. |
| `V5_NETWERK_INTERVAL_S` | getal (s) | `300` | Tweede naam voor het leesinterval van switches en controller (minstens 60 s); geldt alleen als V5_SWITCH_INTERVAL_S leeg is. |
| `V5_NETWERK_DETECTIES` | aan | `1` | Detecties uit de fysieke laag voor het bewijsmodel (poort zonder link, PoE, rogue AP, VLAN-verschil, lus …), na elke leesbeurt en in de 10-minutentaak. 0 = wel lezen, geen detecties. |
| `V5_NETWERK_METING_D` | getal (d) | `14` | Hoeveel dagen de metingen per switchpoort (link, fouten, PoE) bewaard blijven, voor de detecties, de 24-uurstellers en het poortdetail. 0 = niet opruimen. |
| `V5_SWITCHES` | lijst | `—` | Je Easy Smart-switches als naam@ip of naam@ip:poort, gescheiden door komma's (max. 8). Alleen privé-IP-adressen, geen hostnamen, en nooit een wachtwoord hierin. Leeg = geen switches lezen. |
| `V5_SWITCH_USER` | tekst | `admin` | Gebruikersnaam waarmee het verslag inlogt op de webinterface van de switches; dezelfde voor alle switches. |
| `V5_SWITCH_PASS` | tekst · geheim | `—` | Wachtwoord van de switches (gaat in klare HTTP over het LAN). Zonder wachtwoord wordt een switch niet gelezen; na een geweigerde login stopt het lezen tot het wachtwoord verandert of je ‘opnieuw proberen’ kiest. |
| `V5_SWITCH_PASS_*` | tekst · geheim | `<V5_SWITCH_PASS>` | Wachtwoord voor één switch; gaat voor V5_SWITCH_PASS. Achter PASS_ komt de switchnaam in hoofdletters, met elk teken buiten A-Z en 0-9 als _, bv. V5_SWITCH_PASS_TL_SG1016PE. |
| `V5_SWITCH_TIMEOUT_S` | kommagetal (s) | `8.0` | Hoe lang op één antwoord van een switch gewacht wordt (verbinden of lezen) voor de leesbeurt als onbereikbaar mislukt. |
| `V5_SWITCH_MAX_S` | kommagetal (s) | `45.0` | Totale tijd voor één leesbeurt van één switch (inloggen, alle pagina's, uitloggen); daarna breekt ze af. Nooit korter dan V5_SWITCH_TIMEOUT_S. Geldt ook voor de kabeltest. |
| `V5_SWITCH_KABELTEST` | aan | `1` | Laat een kabeltest op een switchpoort toe vanuit het paneel: de enige handeling die meer doet dan lezen (de link valt even weg). Nooit tijdens een pauze. 0 = uit. |
| `V5_NET_FOUT_DREMPEL` | getal (pakketten) | `20` | Zoveel nieuwe foute pakketten op een poort sinds de vorige leesbeurt geven één gebeurtenis ‘fouten’ in het netwerklogboek. De poortkleur in het paneel gebruikt vast 20. |
| `V5_NET_FOUT_UUR` | getal (per uur) | `50` | Detectie ‘foute pakketten’: zoveel foute pakketten (in + uit) op één poort in het laatste uur. Hoger = minder gevoelig. |
| `V5_NET_FLAP_N` | getal (per uur) | `3` | Detectie ‘flapping’: zoveel keer link weg of terug op één poort in het laatste uur. Alleen wissels tussen twee leesbeurten tellen; snelle wissels daartussen zie je niet. |
| `V5_NET_POE_BUDGET_PCT` | kommagetal (%) | `85` | Vanaf welk deel van het PoE-budget van een switch er een gebeurtenis en een detectie komt. De balk in het paneel gebruikt wel altijd 85 %. |
| `V5_NET_LUS_PPS` | kommagetal (pakketten/s) | `20000` | Detectie ‘mogelijke lus of broadcaststorm’: minstens twee poorten ontvangen tegelijk zoveel pakketten per seconde, gemiddeld tussen de laatste twee leesbeurten. Hoger = minder gevoelig. |
| `V5_OMADA_URL` | url | `—` | Adres van de Omada-controller, bv. https://<docker-host>:8043 (alleen https; alleen host en poort tellen). Vereist ook client-id en secret. Leeg = geen AP's en clients lezen. |
| `V5_OMADA_CLIENT_ID` | tekst · geheim | `—` | Client-id van de Open API-app in Omada (Client-modus, liefst een rol met alleen leesrechten). Nodig samen met het secret zodra V5_OMADA_URL ingevuld is. |
| `V5_OMADA_CLIENT_SECRET` | tekst · geheim | `—` | Secret van die Open API-app. Wordt pas verstuurd na de certificaatcontrole (pin, eerste contact of V5_OMADA_CA). |
| `V5_OMADA_ID` | tekst | `—` | De omadacId van je controller. Leeg = automatisch opgevraagd bij de controller; vul hem in als dat niet lukt (te vinden bij de app in Open API). |
| `V5_OMADA_SITE` | tekst | `—` | Welke Omada-site gelezen wordt: naam of siteId, hoofdletters maken niet uit. Leeg of niet gevonden = de eerste site die de controller geeft. |
| `V5_OMADA_PIN` | tekst | `—` | Vaste SHA-256-vingerafdruk van het controllercertificaat (64 hextekens, met of zonder dubbelpunten); gaat voor de bewaarde pin. Ongeldig = niet verbinden. Leeg = pin uit het paneel of van het eerste contact. |
| `V5_OMADA_TOFU` | aan | `1` | Zonder pin het certificaat van het eerste contact onthouden en daarna afdwingen. 0 = eerst zelf de vingerafdruk bevestigen in Netwerk › Omada voor het secret verstuurd wordt. |
| `V5_OMADA_CA` | pad | `—` | Pad naar een CA-bestand (PEM) voor een gewone certificaatcontrole, ook van de hostnaam uit V5_OMADA_URL. Met V5_OMADA_PIN erbij geldt (sinds ext47) ook de pin. Leeg = alleen pinnen. |
| `V5_OMADA_TIMEOUT_S` | kommagetal (s) | `10.0` | Hoe lang op één antwoord van de Omada-controller gewacht wordt (per verbinding of leesactie). |
| `V5_OMADA_MAX_S` | kommagetal (s) | `90.0` | Totale tijd voor één leesbeurt van de controller (alle API-oproepen samen); daarna breekt ze af. Nooit korter dan V5_OMADA_TIMEOUT_S. Blokkeren heeft een vaste limiet van 60 s. |
| `V5_OMADA_SCHRIJF` | aan | `0` | Laat toe dat je vanuit het paneel een client blokkeert of deblokkeert in Omada, met een bevestigingstekst en een regel in het beslislog; de AI doet dit nooit. 0 = alleen lezen. |
| `V5_OMADA_SCHRIJF_CLIENT_ID` | tekst · geheim | `—` | Client-id van een aparte Open API-app met schrijfrecht, alleen gebruikt om te blokkeren. Werkt pas samen met het bijbehorende secret; anders blokkeert het verslag via de lees-app. |
| `V5_OMADA_SCHRIJF_CLIENT_SECRET` | tekst · geheim | `—` | Secret van die aparte schrijf-app (samen met V5_OMADA_SCHRIJF_CLIENT_ID). Zo blijft het token van elke gewone leesbeurt alleen-lezen. |

## Bewaking: monitors, beschikbaarheid en meldingen (ext53)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_BEWAKING` | aan | `1` | Hoofdschakelaar van de bewaking (paneel 🟢 Bewaking): ping-, TCP-, HTTP-, DNS- en TLS-monitors, beschikbaarheid en meldingen bij neer en terug. 0 = geen controles meer; de gegevens blijven. |
| `V5_BEWAKING_AUTO` | aan | `1` | Automatische monitors voor wat het verslag al kent: firewall (ping, web, certificaat, DNS), internet, switches, Omada en zijn AP's, Proxmox, de hosts van de inspecteur en Ollama. 0 = alleen je eigen monitors (de automatische verdwijnen). |
| `V5_BEWAKING_INTERVAL_S` | getal (s) | `300` | Tijd tussen twee controles van een monitor, minstens 60 s; een monitor kan een langer eigen interval hebben. De werker draait elke 5 min, dus lager dan 300 helpt weinig. |
| `V5_BEWAKING_TIMEOUT_S` | kommagetal (s) | `3.0` | Hoe lang één controle op een antwoord wacht (HTTP en TLS het dubbele), 0,5 tot 30 s. Langer = minder vals 'neer' over wifi, maar een ronde duurt langer. |
| `V5_BEWAKING_PARALLEL` | getal | `16` | Zoveel controles tegelijk (1 tot 32). Alles is netwerkwachten, geen GPU of veel CPU. |
| `V5_BEWAKING_NEER_N` | getal (controles) | `2` | Een monitor is pas 'neer' na zoveel mislukte controles na elkaar (1 tot 10): één verloren ping geeft geen melding. |
| `V5_BEWAKING_SLA` | kommagetal (%) | `99.5` | Doel voor de beschikbaarheid in het rapport (procent); een monitor eronder staat in het rood. Onderhoud en 'onbereikbaar achter de ouder' tellen niet mee. |
| `V5_BEWAKING_MELD` | aan | `1` | Meldingen van de bewaking (neer, terug op, herinnering) naar ntfy, Telegram en webhook, gebundeld per ronde. 0 = alleen in het paneel en als detectie. Met een actief meldingsbeleid voor deze bron neemt ext59 het versturen over (V5_MB_OVERNAME). |
| `V5_BEWAKING_MELD_UUR` | getal (per uur) | `6` | Hoogstens zoveel berichten van de bewaking per uur; daarboven blijft het bij het paneel. |
| `V5_BEWAKING_HERINNER_MIN` | getal (min) | `60` | Ligt een monitor zo lang plat, dan volgt één herinnering. 0 = geen herinnering. |
| `V5_BEWAKING_LANG_U` | getal (u) | `24` | Ligt een monitor langer plat, dan is dat geen nieuws meer: de melding sluit stil en de monitor staat in 'Al lang plat' (opnieuw testen of uit dienst nemen). 0 = uit (ext63). |
| `V5_BEWAKING_METING_D` | getal (d) | `14` | Hoeveel dagen elke afzonderlijke meting bewaard blijft (voor de grafiek per monitor). De samenvatting per uur voor de beschikbaarheid blijft 400 dagen. 0 = niet opruimen. |
| `V5_BEWAKING_MAX` | getal | `100` | Maximum aantal automatische monitors; je eigen monitors mogen er nog 40 bovenop. |
| `V5_BEWAKING_INTERNET` | lijst | `1.1.1.1` | Publieke adressen die als 'Internet' gepingd worden (max. 3, komma-gescheiden), met de firewall als ouder. Leeg = geen internetmonitor. |
| `V5_BEWAKING_DNS_NAAM` | tekst | `one.one.one.one` | De naam die de automatische DNS-monitor aan de firewall vraagt (test de resolver én de verbinding naar buiten). |
| `V5_BEWAKING_DETECTIES` | aan | `1` | Detecties uit de bewaking voor het bewijsmodel (monitor neer, traag, certificaat verloopt, flapperen). 0 = wel bewaken, geen detecties. |
| `V5_BEWAKING_FLAP_N` | getal (keer) | `3` | Vanaf zoveel keer 'neer' in 6 uur volgt de detectie 'valt telkens weg' (minstens 2). |
| `V5_BEWAKING_PING_N` | getal (echo's) | `3` | Zoveel echo's per ping-controle (1 tot 10), 100 ms uit elkaar: daaruit komen het pakketverlies en de jitter. 1 = één echo zoals in ext53 (geen verlies of jitter). |
| `V5_BEWAKING_VERLIES_PCT` | getal (%) | `0` | Algemene grens voor pakketverlies van een ping-monitor, over de laatste 4 rondes samen; erboven staat de monitor op 'waarschuwing'. Een monitor kan een eigen grens hebben. 0 = uit. |
| `V5_BEWAKING_JITTER_MS` | getal (ms) | `0` | Algemene grens voor de jitter (gemiddeld verschil tussen opeenvolgende antwoordtijden) van een ping-monitor, over de laatste 4 rondes; erboven 'waarschuwing'. Een monitor kan een eigen grens hebben. 0 = uit. |
| `V5_BEWAKING_SAMEN_S` | getal (s) | `120` | Monitors die binnen zoveel seconden na elkaar plat gaan, horen bij één storing (host, VLAN, stroom) en worden één melding. 0 = uit (ext63). |
| `V5_BEWAKING_SAMEN_N` | getal | `3` | Vanaf zoveel monitors tegelijk plat: één melding 'n toestellen tegelijk plat' in plaats van één per toestel (ext63). |

## Prestaties: cpu, geheugen, schijf en poorten van je toestellen, SNMP en drempels (ext54)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_PRESTATIES` | aan | `1` | Hoofdschakelaar van de prestaties (paneel 📈 Prestaties): cpu, geheugen, schijf en het verkeer per poort van deze server, de firewall, Proxmox, de AP's en je SNMP-toestellen, met drempels. 0 = niets meer lezen; de gegevens blijven. |
| `V5_PRESTATIES_INTERVAL_S` | getal (s) | `300` | Tijd tussen twee rondes (300 tot 3600 s). De werker draait elke 5 min, dus korter kan niet; de tempo's (bit/s, fouten per minuut) rekenen met de echte tijd tussen twee lezingen. |
| `V5_PRESTATIES_PARALLEL` | getal | `8` | Zoveel toestellen tegelijk lezen (1 tot 16). Alles is netwerkwachten, geen GPU. |
| `V5_PRESTATIES_TOESTEL_S` | getal (s) | `30` | Harde grens voor de lezing van één toestel (5 tot 120 s); wat er dan is, telt (onvolledig), de rest volgt de volgende ronde. |
| `V5_PRESTATIES_LOKAAL_CPU_N` | kommagetal | `0` | Aantal CPU's van deze server voor de CPU-% van 'Deze server' (de cpulimit van een Proxmox-container is van binnen niet te zien); telt alleen als het lager is dan de toegewezen kernen of cpu.max. 0 = automatisch. |
| `V5_PRESTATIES_CPU_PCT` | getal (%) | `90` | Algemene drempel voor de cpu van een toestel; een toestel kan een eigen drempel hebben (paneel › Toestellen › Drempels). Niet voor deze server terwijl de AI-run loopt. 0 = uit. |
| `V5_PRESTATIES_MEM_PCT` | getal (%) | `95` | Algemene drempel voor het geheugen; alleen waar cache en ZFS-ARC eruit gehaald kunnen worden (niet voor Proxmox en de AP's). 0 = uit. |
| `V5_PRESTATIES_SCHIJF_PCT` | getal (%) | `90` | Algemene drempel voor de bezetting van een datavolume (geen /boot, /run, tmpfs …). 0 = uit. |
| `V5_PRESTATIES_POORT_PCT` | getal (%) | `0` | Algemene drempel voor de belasting van een poort (in of uit, tegenover de lijnsnelheid); alleen voor fysieke poorten met een bekende snelheid en een betrouwbaar tempo. 0 = uit. |
| `V5_PRESTATIES_FOUT_PM` | getal (per min) | `10` | Algemene drempel voor fouten op een poort (in + uit, per minuut); weer normaal na 2 rondes onder de helft. 0 = uit. |
| `V5_PRESTATIES_DREMPEL_N` | getal (rondes) | `3` | Een drempel gaat pas af na zoveel rondes na elkaar erboven (1 tot 20); weer normaal na 2 rondes onder de grens min 5 procentpunt. |
| `V5_PRESTATIES_MELD` | aan | `0` | Drempels (en weer normaal) ook melden via ntfy, Telegram en webhook, de kanalen van de bewaking: één bericht per ronde. 0 = alleen in het paneel en het logboek. |
| `V5_PRESTATIES_MELD_UUR` | getal (per uur) | `2` | Hoogstens zoveel berichten van de prestaties per uur. Een eigen teller: de meldingen van de bewaking tellen niet mee en worden er nooit door tegengehouden. |
| `V5_PRESTATIES_METING_D` | getal (d) | `14` | Hoeveel dagen elke afzonderlijke meting (toestel, poort, deel) bewaard blijft; de samenvatting per uur blijft 400 dagen. 0 = niet opruimen. |
| `V5_PRESTATIES_OPNSENSE` | aan | `1` | De firewall automatisch meten via de OPNsense-API (geheugen zonder ARC, schijven, cpu, bytes per interface, gateways met vertraging, jitter en verlies). Vraagt OPN_URL en OPN_KEY. 0 = niet. |
| `V5_PRESTATIES_PVE` | aan | `1` | Proxmox automatisch meten (nodes, VM's, containers en opslag) met één verzoek per ronde, met PVE_URL en PVE_TOKEN. 0 = niet. |
| `V5_PRESTATIES_OMADA` | aan | `1` | De AP's van de Omada-controller meten (cpu, geheugen, clients, kanaalbelasting per radio) uit de momentopname van de netwerkronde, zonder extra verzoek. 0 = niet. |
| `V5_PVE_PIN` | tekst | `—` | Vaste SHA-256-vingerafdruk van het Proxmox-certificaat (AB:CD:… of SHA256:<base64>). Ongeldig = niet verbinden. Leeg = het certificaat van het eerste contact onthouden en daarna afdwingen (het token gaat pas na die controle weg). |
| `V5_SNMP_TOESTELLEN` | lijst | `—` | Je SNMP-toestellen als naam@adres[:poort][/v3], gescheiden door komma's of spaties (max. 30), bv. nas-noord@192.168.1.40,switch-kelder@10.0.0.2/v3. Adres: IPv4, [IPv6] of een hostnaam; v2c tenzij /v3. Nooit een community of wachtwoord hierin. |
| `V5_SNMP_COMMUNITY` | tekst · geheim | `—` | Community voor de v2c-toestellen (dezelfde voor alle). Leeg = een v2c-toestel wordt niet gelezen ('community niet ingesteld'). Gaat in klare tekst over het netwerk: liever v3, en nooit 'public' of 'private'. |
| `V5_SNMP_GEBRUIKER` | tekst | `—` | SNMPv3-gebruiker (USM) voor de toestellen met /v3, dezelfde voor alle. Geen geheim, maar de export maskeert hem. |
| `V5_SNMP_AUTHPROT` | keuze | `SHA` | Authenticatieprotocol van SNMPv3 (alleen met V5_SNMP_AUTHPASS). SHA is SHA-1. Keuzes: MD5, SHA, SHA224, SHA256, SHA384, SHA512. |
| `V5_SNMP_AUTHPASS` | tekst · geheim | `—` | Wachtwoord voor de SNMPv3-authenticatie (minstens 8 tekens). Leeg = noAuthNoPriv. |
| `V5_SNMP_PRIVPROT` | keuze | `AES` | Versleuteling van SNMPv3 (alleen met V5_SNMP_PRIVPASS): AES (AES-128), DES (verouderd) of - (geen). Keuzes: AES, DES, -. |
| `V5_SNMP_PRIVPASS` | tekst · geheim | `—` | Wachtwoord voor de SNMPv3-versleuteling (authPriv; vraagt ook V5_SNMP_AUTHPASS). Leeg = authNoPriv. |
| `V5_SNMP_TIMEOUT_S` | kommagetal (s) | `2.0` | Hoe lang op één SNMP-antwoord gewacht wordt (0,5 tot 10 s); elk verzoek wordt één keer herhaald. |
| `V5_SNMP_MAX_POORTEN` | getal | `128` | Hoogstens zoveel poorten per SNMP-toestel (lo, veth, docker en bridges tellen niet); over alle toestellen samen hoogstens 512. |

## Ontdekking, rollen en kaart (ext55)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_ONTDEK` | aan | `1` | Hoofdschakelaar van de ontdekking (paneel 🗺️ Kaart): elke ronde één inventaris uit wat het verslag al weet (ARP, Omada, switches en AP's, inspecteur, SNMP, deze server), een rol per toestel en monitors per rol. 0 = uit. |
| `V5_ONTDEK_INTERVAL_S` | getal (s) | `900` | Tijd tussen twee rondes van de ontdekking in de werker (300 tot 86400 s). 'Nu ontdekken' in 🗺️ Kaart kan hoogstens één keer per 10 min. |
| `V5_ONTDEK_ACTIEF` | tekst | `eigen` | Bereik van de actieve netwerkscan: eigen (de netten van deze server), uit, of een komma-lijst van CIDR's of VLAN-nummers. De scan zit niet in deze versie: alleen getoond; uit weigert ook 'Nu scannen'. |
| `V5_ONTDEK_BEWAAK_ROLLEN` | lijst | `server,nas,camera` | Rollen die standaard bewaakt worden (vanaf zekerheid 0,6), met monitors volgens de rol (ping, SSH, SMB, HTTPS, RTSP, IPP); nieuwe alleen als het toestel de laatste 24 u gezien werd. Per toestel aan of uit in 🗺️ Kaart; niet vanzelf voor een wisselend MAC-adres. |
| `V5_ONTDEK_MAX_MON` | getal | `60` | Hoogstens zoveel rolmonitors in de bewaking (0 tot 300); wat erboven valt, staat als 'niet gemaakt' in het Stappenplan (fase U). 0 = geen rolmonitors. |
| `V5_ONTDEK_VERGEET_D` | getal (d) | `180` | Een toestel dat zoveel dagen niet gezien werd, verdwijnt uit de inventaris (7 tot 3650); een toestel met een wisselend MAC-adres al na 14 dagen, tenzij je het een rol, naam, keuze of notitie gaf. |
| `V5_KAART_GROEP_N` | getal | `25` | Meer dan zoveel losse toestellen in één net worden op de kaart groepen per rol (5 tot 500); toestellen met een wisselend MAC-adres staan altijd samen in één groep. |

## Configuratiebeheer: versies, verschillen en regels (ext56)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_CONFIG` | aan | `1` | Hoofdschakelaar van het configuratiebeheer (paneel 🗂️ Configuratie): versies van config.xml, de switches en Omada, met het verschil en de regels. Alleen lezen, geheimen worden nooit bewaard. 0 = uit. |
| `V5_CONFIG_INTERVAL_MIN` | getal (min) | `60` | Hoe vaak config.xml gedownload wordt en de extra switchpagina's en de Omada-instellingen gelezen worden (15 tot 1440 min). |
| `V5_CONFIG_OPNSENSE` | aan | `1` | Versies van config.xml van de firewall bijhouden. De API-gebruiker heeft het recht 'Diagnostics: Configuration History' nodig. 0 = niet. |
| `V5_CONFIG_SWITCH` | aan | `1` | Versies van de Easy Smart-switches bijhouden, uit de gewone netwerkleesbeurt (geen extra login). 0 = niet. |
| `V5_CONFIG_SWITCH_EXTRA` | aan | `1` | Ook de extra configuratiepagina's van de switch lezen (IP, IGMP, LAG, spiegelpoort, QoS, bandbreedte, storm, MTU-VLAN, poort-VLAN), één keer per interval. 0 = alleen de gewone pagina's. |
| `V5_CONFIG_OMADA` | aan | `1` | Versies van de Omada-controller bijhouden (site, netwerken, profielen, ACL's, WLAN's en SSID's, apparatenlijst), uit de gewone leesbeurt. 0 = niet. |
| `V5_CONFIG_VERSIES` | getal | `100` | Hoogstens zoveel versies per bron (10 tot 1000); de nieuwste, een vastgezette en een die een regelstand nog noemt, blijven altijd. |
| `V5_CONFIG_BEWAAR_D` | getal (d) | `365` | Een versie die ouder is dan zoveel dagen, wordt bij het dagelijkse onderhoud gewist (30 tot 3650), behalve de nieuwste en een vastgezette. |
| `V5_CONFIG_DETECTIES` | aan | `1` | Een geschonden regel wordt een detectie (claim netwerk_beleid, gewicht 0: nooit een incident). 0 = geen detecties. |
| `V5_CONFIG_MELD` | aan | `1` | Eén melding (push, ntfy, webhook) als een regel geschonden wordt, en één als het weer in orde is. 0 = geen meldingen. Met een actief meldingsbeleid voor deze bron neemt ext59 het versturen over (V5_MB_OVERNAME). |
| `V5_CONFIG_MELD_WIJZIGING` | aan | `0` | Ook melden als de configuratie van een switch of van Omada wijzigt (de firewall meldt ext24 al). 1 = aan. |
| `V5_CONFIG_MELD_UUR` | getal | `4` | Hoogstens zoveel meldingen van het configuratiebeheer per uur (1 tot 60); de rest volgt in één bericht zodra het mag. |
| `V5_CONFIG_BEHEER_IF` | lijst | `—` | Interfaces van de firewall die als beheer tellen (sleutel zoals lan of opt3, of de beschrijving), komma-gescheiden. Leeg = de netten met de rol 'beheer' in VLAN-beleid. |
| `V5_CONFIG_MAX_MB` | getal (MB) | `16` | Grootste config.xml die gedownload wordt (1 tot 32 MB); groter = fout 'config.xml groter dan V5_CONFIG_MAX_MB'. |
| `OPN_KEY_CONFIG` | tekst · geheim | `—` | Optionele aparte OPNsense-API-sleutel (key) om config.xml te downloaden, met alleen het recht 'Diagnostics: Configuration History' en 'System: Deny config write'. Leeg = OPN_KEY. |
| `OPN_SECRET_CONFIG` | tekst · geheim | `—` | Secret-helft bij OPN_KEY_CONFIG; alleen samen met OPN_KEY_CONFIG gebruikt (anders OPN_KEY en OPN_SECRET). |

## IP-analyse: aanmeldingen en verbindingen per IP, CSV (ext57)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_AANM` | aan | `1` | Hoofdschakelaar van het verzamelen van aanmeldingen voor 🔎 IP-analyse (werkertaak 'aanmeldingen'): de logs alleen lezen en per uur tellen in werk.db. 0 = uit; het tabblad Verbindingen blijft werken. |
| `V5_AANM_INTERVAL_MIN` | getal (min) | `10` | Hoe vaak de aanmeldingen verzameld worden (5 tot 60 min); elke ronde leest per bron alleen wat er sinds de vorige ronde bijkwam. |
| `V5_AANM_BEWAAR_D` | getal (d) | `90` | Hoeveel dagen de getelde aanmeldingen (tabel aanm in werk.db, per uur) bewaard blijven (7 tot 400); ouder wordt bij het dagelijkse onderhoud gewist. |
| `V5_AANM_TERUG_D` | getal (d) | `7` | Hoe ver de eerste lezing van een bron terugkijkt, waar de bron dat toelaat (0 tot 30 dagen); 0 = alleen wat er vanaf de installatie bijkomt. |
| `V5_AANM_BRONNEN` | lijst | `—` | Welke bronnen gelezen worden, komma-gescheiden uit opnsense, openvpn, portaal, wireguard, server, proxmox, syslog, inspecteur en app. Leeg = alle; een onbekende naam wordt genegeerd. |
| `V5_AANM_SYSLOG_MB` | getal (MB) | `50` | De eerste lezing van een bestand van het remote syslog (SYSLOG_DIR) begint hoogstens zoveel MB voor het einde (1 tot 500); daarna wordt alleen het nieuwe stuk gelezen. |
| `V5_AANM_MAX_REGELS` | getal | `200000` | Hoogstens zoveel logregels per bron en per ronde (1000 tot 2000000); de rest volgt in de volgende ronde, de bron zegt dan 'afgekapt'. |
| `V5_ANALYSE_TIJD_S` | getal (s) | `10` | Hoe lang één vraag van 🔎 IP-analyse (lijst, samenvatting, grafiek) mag duren (2 tot 60 s); daarna de vraag om een kortere periode of een filter. |
| `V5_ANALYSE_CSV_MAX` | getal | `100000` | Hoogstens zoveel rijen in een CSV van 🔎 IP-analyse (1000 tot 1000000); daarna een slotregel 'afgekapt'. Met V5_EXPORT_ALLEEN_LAN=1 alleen vanaf het eigen netwerk. |

## Meldingsbeleid: escalatie, schema's, e-mail, syslogregels en SNMP-traps (ext59)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_MB` | aan | `1` | Hoofdschakelaar van de meldkern van 🚦 Meldingsbeleid (ext59). 0 = geen beleid, geen schema's en geen overname; de bestaande meldingen (ntfy, Telegram, webhook) blijven zoals vroeger. |
| `V5_MB_OVERNAME` | aan | `1` | Een bron die door een actief beleid gedekt is (met een ingesteld kanaal in stap 1), stuurt zelf niets meer naar ntfy, Telegram of webhook. 0 = beide versturen (dubbel). |
| `V5_MB_BRONNEN` | lijst | `—` | Welke bronnen meldingen maken, komma-gescheiden uit bewaking, prestaties, netwerk, configuratie, ai, syslog, trap en verslag. Leeg = alle; een onbekende naam wordt genegeerd. |
| `V5_MB_TIK_S` | getal (s) | `30` | Hoe vaak de meldwachter de escalatie nakijkt (10 tot 300 s): volgende stap, herhaling, uitgesteld opgelost-bericht. |
| `V5_MB_BUNDEL` | getal | `3` | Komen er in één tik meer dan zoveel meldingen naar hetzelfde kanaal (1 tot 20), dan gaat er één gebundeld bericht. |
| `V5_MB_MAX_UUR` | getal (per uur) | `6` | Plafond per kanaal per uur (1 tot 200). Voor een overgenomen bron geldt het strengste van dit plafond en dat van de bron zelf (bv. V5_BEWAKING_MELD_UUR). |
| `V5_MB_APP_DAG` | getal (per 24 u) | `3` | Plafond voor het luide kanaal app (alarm in de Android-app) per 24 u (0 tot 50); 0 = kanaal app uit. |
| `V5_MB_HEROPEN_MIN` | getal (min) | `15` | Komt een probleem binnen zoveel minuten na het oplossen terug (0 tot 240), dan gaat dezelfde melding weer open en volgt er geen nieuw bericht; het opgelost-bericht wacht zo lang. |
| `V5_MB_TZ` | tekst | `Europe/Brussels` | Tijdzone (IANA-naam) van de schema's voor stilte en onderhoud. Ongeldig = Europe/Brussels, met een let op in het Stappenplan. |
| `V5_MB_VOORLOOP_S` | getal (s) | `300` | Zoveel seconden vroeger (0 tot 600) zet een onderhoudsschema de betrokken monitors van de bewaking op onderhoud. |
| `V5_MB_LINK` | url | `<WEB_URL>` | Adres van het verslag in de berichten (link naar de melding) en voor de ntfy-knop. Leeg en geen WEB_URL = geen linkregels en geen ntfy-knoppen. |
| `V5_MB_NTFY_KNOPPEN` | keuze | `auto` | ntfy-knop 🔕 1 u stil (eenmalige code). auto = alleen als NTFY_URL naar een privé-adres wijst of NTFY_TOKEN gezet is; aan; uit. Bevestigen gaat alleen via de app, webpush of de GUI. Keuzes: auto, aan, uit. |
| `V5_MB_RUW_EXTERN` | aan | `0` | Ook logregels en trapwaarden naar ntfy, Telegram, webhook, webpush en push_log (derden). 0 = alleen regelnaam, host, aantal en tijd; de inhoud staat in de GUI en de app. |
| `V5_MB_RUW_EMAIL` | aan | `0` | Ook de (geredigeerde) logregel in de e-mail. 0 = de e-mail noemt alleen regelnaam, host, aantal en tijd. |
| `V5_MB_BEWAAR_D` | getal (d) | `180` | Hoeveel dagen opgeloste meldingen (mb_melding in werk.db) bewaard blijven (30 tot 730); de verzendingen 90 dagen. |
| `V5_SMTP_HOST` | tekst | `—` | SMTP-server voor het kanaal e-mail (provider, relay van een Proxmox-node of Microsoft 365). Leeg = geen e-mail ('niet ingesteld'). |
| `V5_SMTP_POORT` | getal | `587` | Poort van de SMTP-server (1 tot 65535): 587 met starttls, 465 met ssl, 25 voor een relay op het eigen netwerk. |
| `V5_SMTP_TLS` | keuze | `starttls` | Versleuteling naar de SMTP-server: starttls, ssl of geen. geen alleen naar een privé-adres en zonder wachtwoord. Keuzes: starttls, ssl, geen. |
| `V5_SMTP_GEBRUIKER` | tekst | `—` | Gebruikersnaam om aan te melden bij de SMTP-server. Leeg = niet aanmelden. |
| `V5_SMTP_WACHTWOORD` | tekst · geheim | `—` | Wachtwoord (bv. een app-wachtwoord) bij V5_SMTP_GEBRUIKER; nooit over een onversleutelde verbinding. |
| `V5_SMTP_VAN` | tekst | `<V5_SMTP_GEBRUIKER>` | Afzender (From) van de e-mails. Leeg = V5_SMTP_GEBRUIKER. |
| `V5_SMTP_AAN` | lijst | `—` | Ontvangers van de e-mails, komma-gescheiden (1 tot 5 adressen, één bericht voor allen). Leeg = geen e-mail. In de API alleen 'ingesteld' en het aantal. |
| `V5_SMTP_TIMEOUT_S` | getal (s) | `15` | Time-out per verbinding met de SMTP-server (3 tot 60 s); daarna fout 'timeout' en een nieuwe poging later. |
| `V5_SMTP_CA` | pad | `—` | Eigen CA (PEM-bestand) om het certificaat van een interne mailserver te controleren. Leeg = de CA's van het systeem. |
| `V5_PAS_SYSLOG` | aan | `1` | Syslogregels in de meldwachter: de bestanden in SYSLOG_DIR lezen en tegen de ingebouwde en eigen regels houden. 0 = uit. |
| `V5_PAS_SYSLOG_S` | getal (s) | `10` | Hoe vaak de meldwachter de syslogbestanden leest (5 tot 300 s). |
| `V5_PAS_SYSLOG_MAX_REGELS` | getal (regels) | `50000` | Hoogstens zoveel syslogregels per ronde (1000 tot 1000000); de rest volgt in de volgende ronde. |
| `V5_PAS_BEWAAR_D` | getal (d) | `30` | Hoeveel dagen treffers van syslogregels en ontvangen traps bewaard blijven (7 tot 400); van de traps ook hoogstens 50 000 rijen. |
| `V5_TRAP` | aan | `0` | SNMP-trap-ontvanger (v1 en v2c) op UDP 162. De installer zet de socket alleen bij 1; zet ook V5_TRAP_COMMUNITY en herinstalleer. 0 = uit. |
| `V5_TRAP_POORT` | getal | `0` | Eigen UDP-poort (1024 tot 65535) als de systemd-socket op 162 er niet is; de toestellen sturen dan naar die poort. 0 = alleen de socket. |
| `V5_TRAP_VAN` | lijst | `—` | Toegelaten afzenders van traps (IP's of CIDR's, komma-gescheiden). Leeg = alleen privé-adressen, en alleen gekende toestellen openen dan een melding. |
| `V5_TRAP_ONBEKEND` | keuze | `tel` | Traps van een toegelaten maar onbekende afzender (niet in V5_SNMP_TOESTELLEN, ontdekking of bewaking): tel = alleen tellen; bewaar = gewoon verwerken. Zonder V5_TRAP_VAN opent een onbekende afzender nooit een melding. Keuzes: tel, bewaar. |
| `V5_TRAP_PER_MIN` | getal (per minuut) | `60` | Hoogstens zoveel traps per afzender per minuut (1 tot 6000); samen hoogstens 600. Daarboven worden ze alleen geteld. |
| `V5_TRAP_V1` | aan | `1` | SNMPv1-traps aanvaarden (vertaald volgens RFC 3584). 0 = alleen v2c. |
| `V5_TRAP_COMMUNITY` | lijst · geheim | `—` | Community('s) die een trap moet dragen, komma-gescheiden. Leeg = elke trap is ongecontroleerd en opent of sluit nooit een melding. |
| `V5_MF_AAN` | aan | `1` | Meldfilter (ext62): belangrijke berichten meteen naar ntfy, Telegram en webhook, dubbele niet opnieuw, de rest in één samenvatting. 0 = elk bericht meteen, zoals vroeger. |
| `V5_MF_DIRECT` | keuze | `hoog` | Vanaf welke ernst een bericht meteen vertrekt (ext62). kritiek = prio 5, hoog = 4, midden = 3, laag = de rest; herstelberichten (🟢, terug) zijn laag. Keuzes: kritiek, hoog, midden, laag. |
| `V5_MF_BUNDEL_U` | getal (u) | `6` | Om de hoeveel uur de samenvatting van de minder dringende berichten vertrekt (stil, ntfy-prioriteit 2), alleen als er iets wacht. 0 = geen samenvatting, alleen in de lijst (ext62). |
| `V5_MF_DUBBEL_MIN` | getal (min) | `60` | Hetzelfde bericht (getallen en adressen niet meegeteld) binnen zoveel minuten wordt niet opnieuw verstuurd, alleen geteld. Een ernstiger versie gaat wel. 0 = uit (ext62). |
| `V5_MF_STORM` | getal | `5` | Meer dan zoveel directe berichten in 10 min = storm: de volgende (behalve kritiek) komen samen in één stormbericht. 0 = uit (ext62). |
| `V5_MF_STIL` | tekst | `—` | Stille uren, bv. 23-7: dan alleen kritieke berichten meteen, de rest na de stilte in één bericht. Leeg = geen stille uren (ext62). |
| `V5_MF_RAPPORT_PRIO` | getal | `2` | ntfy-prioriteit van het dag- en weekrapport (1 tot 5; 2 = zonder geluid) (ext62). |
| `V5_MF_ACTIE` | aan | `0` | 1 = een nieuw item met ernst hoog maar zonder 'actie nodig' gaat in de samenvatting in plaats van meteen; hoog met actie nodig blijft meteen (ext62). *(alleen 1 = aan)* |
| `V5_MF_BEWAAR_D` | getal (dagen) | `30` | Hoe lang de lijst van de meldfilter bewaard blijft (7 tot 365 dagen) (ext62). |

## Over & updates: versie, zelf bijwerken, ClusterForge, Buy Me a Coffee (ext64)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `AIV_UPDATE_REPO` | tekst | `jbogaert-labs/aiverslag` | GitHub-repo (eigenaar/naam) waar ℹ️ Over & updates naar nieuwe vrijgaven kijkt en de installer van een vrijgave downloadt (aiverslag_install.sh + .sha256). |
| `AIV_TAAL` | keuze | `nl` | Taal van meldingen (ntfy, Telegram, webhook, e-mail, webpush) en van wat de AI schrijft: nl of en. De schermtaal kies je per browser in ℹ️ Over & updates. Een nieuwe installatie zet en (nl bij een Nederlandse systeemtaal). Keuzes: nl, en. |
| `AIV_SECURITY_CONTACT` | tekst | `—` | Contact in /.well-known/security.txt (mailto:… of https://…). Leeg = privé melden via de GitHub-repo van AIV_UPDATE_REPO. |
| `AIV_STATUS_DIR` | pad · intern | `/var/log/aiverslag` | Map van root met de stand van de zelfupdate en van de TLS-back-up (de webdienst leest alleen). Alleen voor tests (1.8.4). |
| `AIV_UPDATE_AUTO` | aan | `0` | 1 = de werker kijkt één keer per dag bij GitHub of er een nieuwere vrijgave is (alleen kijken, nooit zelf installeren). Standaard uit: alleen controleren als je op de knop drukt. *(alleen 1 = aan)* |
| `AIV_BMC_URL` | url | `—` | Link naar Buy Me a Coffee (https://buymeacoffee.com/<naam>) in ℹ️ Over & updates. Leeg = de ingebouwde link (of geen knop). |
| `AIV_BEHEERD_DOOR` | tekst | `—` | clusterforge = deze installatie wordt door ClusterForge bijgewerkt: zelf bijwerken staat dan uit en ℹ️ Over toont de stappen in ClusterForge. Ook het bestand /etc/aiverslag.clusterforge doet dat. |

## Werker, wachtrij en metingen (V5)

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `V5_WERKER` | aan | `1` | De werker die de takenwachtrij afwerkt (export, AI-analist, packet capture, bronnen, inspectie, netwerk, onderhoud). 0 = uit: hij stopt meteen en taken blijven in de wachtrij staan. |
| `V5_WERKER_DEADLINE_S` | getal (s) | `1500` | Maximale duur van één werkerbeurt: daarna neemt hij geen nieuwe taak meer (de timer start hem elke 5 min opnieuw). Meer dan 1800 heeft geen zin: systemd stopt de dienst na 30 min. |
| `V5_WACHTRIJ_DAGEN` | getal (d) | `30` | Hoeveel dagen afgewerkte taken in de wachtrij (werk.db) en het downloadlog van exports bewaard blijven; 0 = niet opruimen. Let op: de standaard verschilt (30 voor de taken, 90 voor het downloadlog). |
| `V5_MEET` | aan | `1` | Prestatiemetingen: duur van OPNsense-, Ollama- en feed-oproepen, databankquery's, webroutes en taken, samengevat in werk.db (prestaties in de GUI en de export). 0 = niets meten. |
| `V5_MEET_DB` | aan | `1` | Ook elke databankquery (SQLite) timen; alleen als V5_MEET aan staat. 0 = minder overhead, geen querytijden. |
| `V5_MEET_FLUSH_S` | kommagetal (s) | `300` | Hoe vaak de webdienst zijn metingen naar werk.db schrijft (minimaal 10 s; ongeldig = 300); andere processen schrijven aan het einde van hun run of taak. |
| `V5_PRESTATIE_DAGEN` | getal (d) | `90` | Hoeveel dagen de prestatiemetingen (tabel prestatie in werk.db) bewaard blijven; ouder wordt bij het dagelijkse onderhoud van de werker gewist. 0 = niet opruimen. |
| `V5_TEST_RUN_ACTIEF` | keuze · intern | `—` | Testhaak: 1 = de werker doet alsof de uurrun loopt (geen GPU-taken), 0 = alsof ze niet loopt; leeg = echte controle (systemd, meta, voortgang). Keuzes: 0, 1. |
| `V5_TEST_VOLGENDE_RUN` | kommagetal · intern | `—` | Testhaak: tijdstip (epoch-seconden) van de volgende uurrun voor de werker i.p.v. de systemd-timer; GPU-taken starten alleen als die meer dan 10 min weg is. Leeg = echte timer. |

## Back-ups

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `BACKUP_DIR` | pad | `/opt/aiverslag/backups` | Map voor de nachtelijke back-ups van het AI-verslag (code, databanken, env, units, nginx, certificaten). De installer zet ze bij het verhuizen naar AIV_DATA. |
| `BACKUP_UUR` | getal (uur van de dag) | `3` | De eerste analyse-run op of na dit uur maakt de back-up van de dag; is de laatste ouder dan 36 u, dan meteen. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `BACKUP_HOUDEN` | getal | `14` | Aantal back-ups dat bewaard blijft, lokaal en in BACKUP_KOPIE; oudere worden gewist. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |
| `BACKUP_TEST_DAGEN` | kommagetal (d) | `7` | Zo vaak leest de uurrun de nieuwste back-up terug in een tijdelijke map (ontsleutelen, uitpakken, herstel.sh, integrity_check van elke databank) om te bewijzen dat hij terug te zetten is (ext49). Er wordt niets teruggezet. 0 = uit. |
| `BACKUP_WACHTWOORD` | tekst · geheim | `—` | Versleutelt elke back-up met AES-256 (openssl, .enc); je hebt het nodig om terug te zetten. Leeg = onversleuteld (kost punten in de veiligheidsscore). |
| `BACKUP_KOPIE` | pad | `—` | Map (bv. een NAS-koppeling) waarnaar elke back-up en herstel.sh gekopieerd worden; ook daar blijven er BACKUP_HOUDEN. Leeg = geen kopie. |
| `BACKUP_SCP` | tekst | `—` | Extra kopie via scp naar gebruiker@host:/pad, zonder wachtwoordvraag (SSH-sleutel nodig). Leeg = geen scp. |
| `CFG_BACKUP_DIR` | pad | `/opt/aiverslag/config_backups` | Map voor de dagelijkse kopie van config.xml van OPNsense (volledig, ook geheimen; bestanden 0600). Inzicht leest de nieuwste kopie en zoekt ook in <AIV_DATA>/config_backups. |
| `CFG_BACKUP_KEEP` | getal | `30` | Aantal config.xml-kopieën dat bewaard blijft; oudere worden gewist. *(leeg = fout bij het opstarten; ongeldig = fout bij het opstarten)* |

## Paden, dienst en interne hulpvariabelen

| Instelling | Type | Standaard | Uitleg |
|---|---|---|---|
| `TZ` | tekst | `<tijdzone van het systeem>` | Tijdzone van de tijden in het verslag, bv. Europe/Brussels; elke dienst neemt ze bij zijn start over. |
| `SCHIJF_WACHTER` | aan | `1` | Schijfwachter: één melding als de schijf met de gegevens bijna vol is, en geen packet capture of export meer als ze vol dreigt te lopen. 0 = uit (ext60). |
| `SCHIJF_WAARSCHUW_PCT` | getal (%) | `85` | Vanaf deze bezetting van de schijf met de gegevens komt er één melding (ext60). |
| `SCHIJF_STOP_PCT` | getal (%) | `92` | Vanaf deze bezetting starten packet capture en export niet meer (ext60). |
| `SCHIJF_MELD_U` | getal (u) | `12` | Zolang de schijf boven de grens blijft, hoogstens één melding per zoveel uur (ext60). |
| `AIV_DATA` | pad | `<AIV_DIR>` | Map voor de gegevens (databanken, inzicht.d, feeds, back-ups), los van de code; de installer zet ze bij het verhuizen (bv. /var/lib/aiverslag). Leeg = alles in de codemap. |
| `DB` | pad | `/opt/aiverslag/verslag2.db` | Pad van verslag2.db, de databank van de uurlijkse analyse; de installer zet het bij het verhuizen. Let op: de standaard verschilt (Inzicht: <AIV_DATA>/verslag2.db). |
| `WERK_DB` | pad | `<AIV_DATA>/werk.db` | Pad van werk.db (V5: wachtrij, metingen, promptlog, export, bijsturing, analist, pcap, netwerk). Een pad buiten AIV_DATA is onder de systemd-afscherming niet schrijfbaar. |
| `FEED_DIR` | pad | `<AIV_DATA>/feeds` | Map met de gedownloade dreigingslijsten en geo-gegevens; de installer zet ze bij het verhuizen. Let op: de v1-lijsten (ext23) gebruiken zonder waarde /opt/aiverslag/feeds. |
| `AIV_DIR` | pad · intern | `/opt/aiverslag` | Map van de code; alleen voor installer en tests, niet in het env-bestand. Let op: kern/ neemt zonder waarde de map waarin de code staat. |
| `AIV_ENV` | pad · intern | `/etc/aiverslag.env` | Pad van het instellingenbestand zelf; alleen zinvol als omgevingsvariabele (installer, tests), niet in het bestand. |
| `AIV_NGINX` | pad · intern | `/etc/nginx` | Map van de nginx-configuratie; server_name-regels van de AI-verslagsite gelden als toegelaten hostnamen. Gezet door installer en tests. |
| `AIV_SYSTEMCTL` | tekst · intern | `systemctl` | Commando waarmee webdienst en werker de systemd-diensten starten of opvragen; testhaak. |
| `AIV_GH_STAAT` | pad · intern | `/var/lib/aiverslag-github` | Staatsmap van github_sync.sh (laatste.json); het Stappenplan en de zelftest lezen er de laatste momentopname uit als de dienstgebruiker de map mag lezen. Gezet door tests. |
| `AIV_TIJDENS_INSTALLATIE` | aan · intern | `0` | 1 = de rooktest loopt tijdens een installatie (gezet door de installer van ext59): de meldwachter staat dan stil, dus --v14 aanvaardt ook 'oud'. Niet in het env-bestand. *(alleen 1 = aan)* |
| `AIV_SS` | tekst · intern | `ss` | Commando waarmee de meldwachter (ext59) nagaat wie UDP-poort 162 al gebruikt (ss -lunp); testhaak. |
| `AIV_SYSTEMD` | pad · intern | `/etc/systemd/system` | Map waarin (naast /lib en /usr/lib/systemd/system) gekeken wordt of een systemd-unit bestaat; testhaak. |
| `AIV_SYSTEMD_RUN` | pad · intern | `/run/systemd/system` | Bestaat deze map, dan draait systemd en start de webdienst runs, 10-minutentaak en werker via systemd; anders als eigen proces. Testhaak. |
| `AIV_MEET_BRON` | tekst · intern | `?` | Procesnaam in de prestatiemetingen voor processen die zichzelf geen naam geven (web, run, werker en cli doen dat wel). |
| `INZ_NU` | getal · intern | `<echte tijd>` | Testhaak: een vaste Unix-tijd (seconden) die Inzicht en de V5-wachtrij als ‘nu’ gebruiken. Leeg = de echte klok. Nooit zetten op de echte server. |
| `INZ_GEO_TEST` | tekst · intern | `—` | Testhaak: elke niet-lege waarde (ook 0) laat land- en ASN-bestanden met minder dan 1000 IPv4-bereiken toe, die anders als fout geweigerd worden. |
