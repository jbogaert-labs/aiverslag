// panels/index.js — alle panelen: navigatie (groep, icoon, naam) en lui laden (elk paneel is een eigen module die pas geladen wordt
// als je hem opent). Niets van de vorige interface verdwijnt: elk klassiek venster en elk tabblad van 🔭 Inzicht heeft hier een paneel.
import { paneelNaam } from '../core/i18n.js';

// Zes categorieën (bovenaan in de categoriebalk); links staan alleen de tabbladen van de gekozen categorie.
export const GROEPEN = [
  ['Overzicht', [['soc', '🛰️', 'SOC'], ['verslag', '📋', 'Verslag'], ['incidenten', '🚨', 'Incidenten'], ['dreiging', '📡', 'Dreiging'],
    ['geblokkeerd', '🚫', 'Geblokkeerd'], ['oorzaken', '🧩', 'Oorzaken']]],
  ['Analyse', [['patronen', '🧬', 'Patronen'], ['toestellen', '🖥️', 'Toestellen'], ['verkeer', '🌍', 'Verkeer'], ['ipanalyse', '🔎', 'IP-analyse'], ['blootstelling', '🔭', 'Blootstelling'],
    ['vooruitblik', '🔮', 'Vooruitblik'], ['inspecteur', '🕵️', 'Inspecteur'], ['rapporten', '📈', 'Rapporten']]],
  ['Netwerk', [['bewaking', '🟢', 'Bewaking'], ['prestaties', '📈', 'Prestaties'], ['netwerk', '📶', 'Netwerk / AP'], ['kaart', '🗺️', 'Kaart'], ['configuratie', '🗂️', 'Configuratie'],
    ['vlan', '🧱', 'VLAN-beleid']]],
  ['Beheer', [['quarantaine', '🚧', 'Quarantaine'], ['valstrik', '🪤', 'Valstrik'], ['crowdsec', '🛡️', 'CrowdSec & CTI'], ['aliassen', '🏷️', 'Aliassen'], ['normaal', '🧠', 'Normaal / geleerd'],
    ['wijzigingen', '📜', 'Wijzigingen'], ['meldingen', '🔔', 'Meldingen'], ['meldbeleid', '🚦', 'Meldingsbeleid']]],
  ['AI', [['chat', '💬', 'Chat'], ['analist', '🧪', 'AI-analist'], ['controle', '⚖️', 'AI-controle'], ['labels', '🎯', 'Labelsprint'], ['kennis', '📚', 'Kennis'], ['voorstellen', '🧭', 'Voorstellen']]],
  ['Systeem', [['taakbeheer', '📊', 'Taakbeheer'], ['zelftest', '🩺', 'Zelftest'], ['systeem', '⚙️', 'Systeem'], ['instellingen', '🎛️', 'Instellingen'], ['updates', '🔄', 'Updates'],
    ['crash', '🐞', 'Crashrapporten'], ['app', '📱', 'App koppelen'], ['export', '📦', 'Export'], ['backup', '💾', 'Back-up'],
    ['over', 'ℹ️', 'Over & updates']]],
];
/** Paneel → categorie (ook de detailpanelen incident en toestel, die bij hun lijst horen). */
export const GROEP_VAN = Object.fromEntries(GROEPEN.flatMap(([g, l]) => l.map(([id]) => [id, g])));
GROEP_VAN.incident = 'Overzicht'; GROEP_VAN.toestel = 'Analyse'; GROEP_VAN.stappenplan = 'Systeem';   // de bouwlijst staat niet in het menu; #stappenplan werkt nog
export const GEPLAND = new Set();
export const ONDER = [['soc', '🛰️', 'SOC'], ['verslag', '📋', 'Verslag'], ['incidenten', '🚨', 'Incident'], ['toestellen', '🖥️', 'Toestel'], ['meer', '☰', 'Meer']];

export const PANELEN = {
  soc: () => import('./soc.js'), verslag: () => import('./verslag.js'), incidenten: () => import('./incidenten.js'), incident: () => import('./incident.js'),
  dreiging: () => import('./dreiging.js'), geblokkeerd: () => import('./geblokkeerd.js'), oorzaken: () => import('./oorzaken.js'),
  patronen: () => import('./patronen.js'), toestellen: () => import('./toestellen.js'), toestel: () => import('./toestel.js'), verkeer: () => import('./verkeer.js'),
  blootstelling: () => import('./blootstelling.js'), vooruitblik: () => import('./vooruitblik.js'), controle: () => import('./controle.js'), labels: () => import('./labels.js'), kennis: () => import('./kennis.js'),
  rapporten: () => import('./rapporten.js'),
  vlan: () => import('./vlan.js'), quarantaine: () => import('./quarantaine.js'), valstrik: () => import('./valstrik.js'), wijzigingen: () => import('./wijzigingen.js'),
  crowdsec: () => import('./crowdsec.js'), meldingen: () => import('./meldingen.js'), aliassen: () => import('./aliassen.js'), normaal: () => import('./normaal.js'),
  backup: () => import('./backup.js'),
  chat: () => import('./chat.js'), taakbeheer: () => import('./taakbeheer.js'), zelftest: () => import('./zelftest.js'), systeem: () => import('./systeem.js'),
  app: () => import('./app.js'), instellingen: () => import('./instellingen.js'),
  analist: () => import('./analist.js'), inspecteur: () => import('./inspecteur.js'), export: () => import('./export.js'), voorstellen: () => import('./voorstellen.js'),
  netwerk: () => import('./netwerk.js'), stappenplan: () => import('./stappenplan.js'), bewaking: () => import('./bewaking.js'),
  prestaties: () => import('./prestaties.js'), kaart: () => import('./netkaart.js'), configuratie: () => import('./configuratie.js'),
  ipanalyse: () => import('./ipanalyse.js'), meldbeleid: () => import('./meldbeleid.js'),
  over: () => import('./over.js'),                                  // ext64
  updates: () => import('./updates.js'), crash: () => import('./crash.js'),   // ext66
};

/** Oude deep-links van 🔭 Inzicht (#inzicht/<tab>, #inzicht/toestel/<ip>, #inzicht/incident/<id>) en synoniemen; "paneel/subtab" opent
 *  meteen het juiste tabblad (bv. #week = Rapporten › Week, #inzicht/vandaag = Rapporten › Vandaag). */
export const ALIAS = { overzicht: 'soc', start: 'soc', home: 'soc', blokkades: 'geblokkeerd', blokkade: 'geblokkeerd', bloot: 'blootstelling', vooruit: 'vooruitblik',
  vandaag: 'rapporten/vandaag', maand: 'rapporten/maand', week: 'rapporten/week', dagrapport: 'rapporten/dagrapport', apparaten: 'toestellen', apparaat: 'toestel',
  cti: 'crowdsec/cti', push: 'meldingen', poortwachter: 'meldingen/poortwachter', taak: 'taakbeheer', geleerd: 'normaal', dns: 'patronen/dns', apps: 'patronen/apps',
  beleid: 'patronen/beleid', bronnen: 'patronen/bronnen', landen: 'verkeer', lateraal: 'verkeer', honeypot: 'valstrik', schrijflog: 'systeem/beveiliging',
  beveiliging: 'systeem/beveiliging', tijdlijn: 'toestel', vraag: 'chat', focus: 'verslag', alias: 'aliassen', koppelen: 'app', android: 'app', wan: 'dreiging',
  capture: 'analist/capture', pcap: 'analist/capture', switch: 'netwerk/switches', ap: 'netwerk', omada: 'netwerk', poortkaart: 'netwerk/switches',
  clients: 'netwerk/clients', wifi: 'netwerk/clients', playbooks: 'analist/playbooks', bijsturing: 'voorstellen', hosts: 'inspecteur', inspectie: 'inspecteur/inspecties', env: 'instellingen', server: 'instellingen',
  monitors: 'bewaking/monitors', monitor: 'bewaking/monitors', uptime: 'bewaking', beschikbaarheid: 'bewaking/rapport', sla: 'bewaking/rapport', whatsupgold: 'bewaking',
  snmp: 'prestaties', prestatie: 'prestaties', top10: 'prestaties', bandbreedte: 'prestaties',
  map: 'kaart', topologie: 'kaart', inventaris: 'kaart/inventaris', ontdek: 'kaart', ontdekking: 'kaart',
  config: 'configuratie', configuratiebeheer: 'configuratie', versies: 'configuratie/versies', naleving: 'configuratie/regels', compliance: 'configuratie/regels',
  aanmeldingen: 'ipanalyse/aanmeldingen', logins: 'ipanalyse/aanmeldingen', verbindingen: 'ipanalyse/verbindingen', ipzoek: 'ipanalyse', csv: 'ipanalyse',
  escalatie: 'meldbeleid/beleid', blackout: 'meldbeleid/schemas', stilte: 'meldbeleid/schemas', schema: 'meldbeleid/schemas', traps: 'meldbeleid/passief',
  syslogregels: 'meldbeleid/passief',
  about: 'over', update: 'updates', changelog: 'updates', zelfupdate: 'updates', sponsor: 'updates', versie: 'over',
  crashes: 'crash', crashrapport: 'crash', crashrapporten: 'crash', bug: 'crash', bugs: 'crash', fouten: 'crash', meldfilter: 'meldingen/meldfilter', licentie: 'over', taal: 'over', language: 'over',
  roadmap: 'stappenplan', plan: 'stappenplan', labelsprint: 'labels', sprint: 'labels', testset: 'labels' };

export function naamVan(id) {
  for (const [, links] of GROEPEN) for (const [i, ic, lab] of links) if (i === id) return { icoon: ic, naam: paneelNaam(lab) };
  return id === 'incident' ? { icoon: '🚨', naam: paneelNaam('Incident') } : id === 'toestel' ? { icoon: '🖥️', naam: paneelNaam('Toestel') } : id === 'stappenplan' ? { icoon: '🗺️', naam: paneelNaam('Stappenplan') } : { icoon: '•', naam: id };
}
