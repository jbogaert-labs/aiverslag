// core/i18n.js — ext64: talen EN/NL. Standaard Engels; een browser in het Nederlands krijgt Nederlands (voorkeur 'taal': auto|en|nl,
// te kiezen in ℹ️ Over & updates). t(sleutel, vars) geeft de vertaling; ontbreekt die, dan de Engelse tekst, dan de sleutel zelf.
// De schil en ℹ️ Over gebruiken t(); de panelen worden in de browser vertaald door core/vertaal.js met src/taal/en.json (ext65).
import * as prefs from './prefs.js';

const NL = {
  'grp.Overzicht': 'Overzicht', 'grp.Analyse': 'Analyse', 'grp.Netwerk': 'Netwerk & bewaking', 'grp.Beheer': 'Beheer', 'grp.AI': 'AI', 'grp.Systeem': 'Systeem', 'grp.V5': 'V5', 'grp.Ook': 'Ook',
  'run.start': 'Nu analyseren', 'run.bezig': 'bezig', 'run.zonderAI': 'zonder AI', 'live.live': 'live', 'live.verbinden': 'verbinden…',
  'live.weg': 'geen stroom', 'live.offline': 'offline', 'menu.titel': 'alle panelen', 'menu.klassiek': 'Klassieke interface',
  'over.titel': 'Over & updates',
  'over.uitleg': 'Welke versie draait er, is er een nieuwere, en zelf bijwerken. AI-verslag stuurt nooit gebruiksgegevens (geen telemetrie).',
  'over.versie': 'Versie', 'over.licentie': 'Licentie', 'over.bron': 'Broncode', 'over.beheer': 'Bijgewerkt door',
  'over.beheer.zelf': 'deze server zelf', 'over.beheer.cf': 'ClusterForge',
  'over.controleer': 'Controleer op updates', 'over.bijwerken': 'Nu bijwerken naar v{v}', 'over.laatste': 'Laatste vrijgave: v{v}',
  'over.actueel': 'Je hebt de nieuwste versie.', 'over.nieuw': 'Er is een nieuwere versie: v{v}.', 'over.nooit': 'Nog niet gecontroleerd.',
  'over.fout': 'Controle mislukt: {f}', 'over.geenvrijgave': 'Nog geen publieke vrijgave op github.com/{r}: je hebt de nieuwste versie die er is. Een andere bron kies je met AIV_UPDATE_REPO.', 'over.gecontroleerd': 'gecontroleerd {t}', 'over.notities': 'Wat is er nieuw',
  'over.cf.titel': 'Beheerd door ClusterForge',
  'over.cf.uitleg': 'Zelf bijwerken staat uit: ClusterForge zou de versie bij de volgende ronde terugzetten. Werk bij in ClusterForge:',
  'over.bevestig': 'De installer van v{v} wordt gedownload, gecontroleerd (sha256) en uitgevoerd. Hij maakt eerst een back-up en zet bij een fout alles terug. De interface is daarna even weg.',
  'over.gevraagd': 'Update gevraagd: de server begint zo meteen.', 'over.status': 'Update: {s}',
  'over.auto': 'Dagelijks automatisch controleren: {a} (AIV_UPDATE_AUTO)', 'over.aan': 'aan', 'over.uit': 'uit',
  'over.privacy': 'Een updatecontrole is één gewone aanvraag naar GitHub, zonder ID of gegevens over je netwerk.',
  'over.koffie': 'Koop me een koffie als je updates, nieuwe features en projecten wil blijven ontvangen',
  'over.taal': 'Taal', 'over.taal.auto': 'automatisch (browser)', 'over.taal.en': 'English', 'over.taal.nl': 'Nederlands',
  'over.taal.later': 'Dit kiest de taal van het scherm in deze browser. Meldingen en wat de AI schrijft volgen de taal van de server (AIV_TAAL).',
};
const EN = {
  'grp.Overzicht': 'Overview', 'grp.Analyse': 'Analysis', 'grp.Netwerk': 'Network & monitoring', 'grp.Beheer': 'Manage', 'grp.AI': 'AI', 'grp.Systeem': 'System', 'grp.V5': 'Monitoring', 'grp.Ook': 'Also',
  'run.start': 'Analyse now', 'run.bezig': 'running', 'run.zonderAI': 'without AI', 'live.live': 'live', 'live.verbinden': 'connecting…',
  'live.weg': 'no stream', 'live.offline': 'offline', 'menu.titel': 'all panels', 'menu.klassiek': 'Classic interface',
  'over.titel': 'About & updates',
  'over.uitleg': 'Which version is running, is there a newer one, and update it yourself. AI-verslag never sends usage data (no telemetry).',
  'over.versie': 'Version', 'over.licentie': 'Licence', 'over.bron': 'Source code', 'over.beheer': 'Updated by',
  'over.beheer.zelf': 'this server itself', 'over.beheer.cf': 'ClusterForge',
  'over.controleer': 'Check for updates', 'over.bijwerken': 'Update now to v{v}', 'over.laatste': 'Latest release: v{v}',
  'over.actueel': 'You are on the latest version.', 'over.nieuw': 'A newer version is available: v{v}.', 'over.nooit': 'Not checked yet.',
  'over.fout': 'Check failed: {f}', 'over.geenvrijgave': 'No public release on github.com/{r} yet: you have the latest version there is. Choose another source with AIV_UPDATE_REPO.', 'over.gecontroleerd': 'checked {t}', 'over.notities': "What's new",
  'over.cf.titel': 'Managed by ClusterForge',
  'over.cf.uitleg': 'Self-update is disabled: ClusterForge would roll the version back on its next run. Update in ClusterForge:',
  'over.bevestig': 'The v{v} installer will be downloaded, verified (sha256) and run. It makes a backup first and rolls everything back on failure. The interface will be away for a moment.',
  'over.gevraagd': 'Update requested: the server starts shortly.', 'over.status': 'Update: {s}',
  'over.auto': 'Check automatically every day: {a} (AIV_UPDATE_AUTO)', 'over.aan': 'on', 'over.uit': 'off',
  'over.privacy': 'An update check is a single plain request to GitHub, with no ID and no data about your network.',
  'over.koffie': 'Buy me a coffee if you want to keep receiving updates, new features and projects',
  'over.taal': 'Language', 'over.taal.auto': 'automatic (browser)', 'over.taal.en': 'English', 'over.taal.nl': 'Nederlands',
  'over.taal.later': 'This sets the screen language in this browser. Notifications and what the AI writes follow the language of the server (AIV_TAAL).',
};
// paneelnamen in de navigatie (Nederlandse naam → Engelse); in het Nederlands blijft de naam zoals in panels/index.js
const PANEEL_EN = {
  SOC: 'SOC', Verslag: 'Report', Incidenten: 'Incidents', Incident: 'Incident', Dreiging: 'Threats', Geblokkeerd: 'Blocked', Oorzaken: 'Causes',
  Patronen: 'Patterns', Toestellen: 'Devices', Toestel: 'Device', Verkeer: 'Traffic', 'IP-analyse': 'IP analysis', Blootstelling: 'Exposure',
  Vooruitblik: 'Outlook', 'AI-controle': 'AI review', Labelsprint: 'Label sprint', Kennis: 'Knowledge', Rapporten: 'Reports',
  'VLAN-beleid': 'VLAN policy', Quarantaine: 'Quarantine', Valstrik: 'Honeypot', Wijzigingen: 'Changes', 'CrowdSec & CTI': 'CrowdSec & CTI',
  Meldingen: 'Notifications', Meldingsbeleid: 'Alert policy', Aliassen: 'Aliases', 'Normaal / geleerd': 'Baseline / learned', 'Back-up': 'Backup',
  Chat: 'Chat', Taakbeheer: 'Task manager', Zelftest: 'Self-test', Systeem: 'System', 'App koppelen': 'Pair app', Instellingen: 'Settings',
  Bewaking: 'Uptime', Prestaties: 'Performance', 'Netwerk / AP': 'Network / AP', Kaart: 'Map', Configuratie: 'Configuration',
  'AI-analist': 'AI analyst', Inspecteur: 'Inspector', Export: 'Export', Voorstellen: 'Suggestions', Stappenplan: 'Roadmap',
  'Over & updates': 'About & updates', Updates: 'Updates', Crashrapporten: 'Crash reports', Meer: 'More',
};
const TALEN = { nl: NL, en: EN };
/** Alle Engelse teksten van de schil (core/vertaal.js vertaalt die niet nog eens). */
export const engelseTeksten = () => [...Object.values(EN), ...Object.values(PANEEL_EN)];

/** De actieve taal: 'en' of 'nl'. Voorkeur 'auto' (standaard) volgt de browser: Nederlands → nl, al het andere → en. */
export function taal() {
  const v = prefs.lees('taal');
  if (v === 'en' || v === 'nl') return v;
  const nav = (navigator.languages && navigator.languages[0]) || navigator.language || 'en';
  return /^nl\b/i.test(nav) ? 'nl' : 'en';
}

export function t(k, vars) {
  const s = (TALEN[taal()] || EN)[k] ?? EN[k] ?? k;
  return vars ? s.replace(/\{(\w+)\}/g, (m, n) => (vars[n] ?? m)) : s;
}

/** Naam van een paneel (zoals in panels/index.js) in de actieve taal. */
export const paneelNaam = naam => (taal() === 'en' ? PANEEL_EN[naam] || naam : naam);
export const groepNaam = grp => t('grp.' + grp);

export function zetTaal(v) {
  prefs.zet('taal', ['auto', 'en', 'nl'].includes(v) ? v : 'auto');
  document.documentElement.lang = taal();
  try { document.cookie = 'aiv_taal=' + taal() + '; path=/; max-age=31536000; SameSite=Lax'; } catch { /* geen cookies */ }
}
