// ui/inzicht.js — gedeelde bouwstenen voor de Inzicht-gegevens (v2/v3/v4): namen van bronfamilies, fasen, detectiesoorten,
// bewijschips (✓ ✗ ○ ⓘ), bewijslijst, statuslabels, incidentrij en fasenstrip. Zelfde betekenis en teksten als 🔭 Inzicht.
import { h } from '../core/dom.js';
import { tijd, dagTijd, rel, decimaal } from '../core/fmt.js';
import { prio, badge, graad as graadEl, tag } from './kaart.js';
import { rich, isIntern } from './entiteit.js';
import { post } from '../core/api.js';
import { toast } from './toast.js';

export const FAMS = { abusech: 'abuse.ch', spamhaus: 'Spamhaus', et: 'Emerging Threats', lijst: 'andere dreigingslijst', crowdsec_lokaal: 'CrowdSec (eigen detectie)',
  crowdsec_lijst: 'CrowdSec-lijst (community)', cti: 'CrowdSec CTI', zenarmor: 'Zenarmor', dns: 'DNS', pf: 'firewall-metingen', fwlog: 'firewall-log',
  gedrag: 'gedragsprofiel', valstrik: 'valstrik', av: 'antivirus', config: 'configuratiegeschiedenis', syslog: 'syslog', proxmox: 'Proxmox-API', meting: 'meting',
  asn: 'netwerkeigenaar', p2p: 'gemeten P2P', eigen: 'eigen infrastructuur', normaal: 'geleerd normaal', label: 'jouw beoordeling', onderzoek: 'AI-onderzoek',
  kennis: 'vakkennis', zelf: 'eigen ban (telt niet)', v1: 'ruwe feiten', sessie: 'gemeten sessie', maltrail: 'Maltrail',
  phishlijst: 'phishinglijst', kev: 'CISA KEV', epss: 'EPSS', exploitdb: 'Exploit-DB', shodan: 'Shodan', hibp: 'Have I Been Pwned', arp: 'ARP/kernel',
  merk: 'merkherkenning', dnspub: 'publieke DNS', audit: 'pkg audit', tor: 'Tor-lijst', intel: 'dreigingsfeed',
  pcap: 'packet capture', netflow: 'Insight/netflow', vpn: 'VPN-sessies', opn: 'OPNsense-toestand', doh: 'DNS-omzeiling', ja3: 'TLS-vingerafdruk',
  banner: 'servicebanner', rdns: 'reverse DNS', host: 'hostinspectie', netwerk: 'switch/AP (fysieke laag)' };
const FAM_SERVER = {};
/** De server stuurt bij incident, controle, blokkades en dreiging zijn eigen namen mee (`fam`); die gaan voor. */
export const zetFam = m => { if (m && typeof m === 'object') Object.assign(FAM_SERVER, m); };
export const famNaam = f => FAM_SERVER[f] || FAMS[f] || f;

export const GRAAD = { A: '≥ 3 onafhankelijke bronnen, waarvan één hard bewijs', B: '2 onafhankelijke bronnen', C: '1 onafhankelijke bron', D: 'alleen tekst of AI-oordeel' };
export const FASEN = [['toegang', '🚪', 'Toegang'], ['uitvoering', '⚙️', 'Uitvoering'], ['c2', '📡', 'Command & control'], ['verkenning', '🔍', 'Verkenning'],
  ['lateraal', '↔️', 'Laterale beweging'], ['exfiltratie', '📤', 'Exfiltratie'], ['impact', '💥', 'Impact'], ['verdediging', '🛡️', 'Verdediging']];
export const faseNaam = f => (FASEN.find(x => x[0] === f) || [f, '•', f]);

export const DETNAAM = { dga: ['DGA-domeinen', 'veel willekeurig ogende domeinen: malware zoekt zijn server'], nx_golf: ['NXDOMAIN-golf', 'plots veel niet-bestaande domeinen'],
  urlhaus_dns: ['Malware-domein', 'domein van een malware-verspreider (URLhaus)'], tunnel: ['DNS-tunnel', 'lange, unieke subdomeinen: gegevens verstopt in DNS'],
  beacon_dns: ['DNS-beacon', 'een domein dat als een klok wordt opgevraagd'], beacon_pf: ['Beacon', 'een verbinding die als een klok terugkomt'],
  smtp: ['Mail naar buiten', 'toestel verstuurt zelf mail via poort 25'], scan_uit: ['Scant internet', 'toestel probeert veel adressen op internet'],
  tor: ['Tor', 'verbindingen met het Tor-netwerk'], exfiltratie: ['Grote upload', 'veel meer upload dan normaal voor dit toestel'],
  lateraal_fw: ['Laterale pogingen', 'geblokkeerde pogingen naar andere interne toestellen'], zen_dreiging: ['Zenarmor-dreiging', 'Zenarmor meldt malware, phishing of C2'],
  nieuwe_app: ['Risicovolle app', 'nieuwe toepassing zoals Tor, IRC of Telnet'], cs_intern: ['CrowdSec intern', 'CrowdSec ziet een intern toestel aanvallen'],
  mt_malware: ['Maltrail: malware', 'Maltrail herkent een malware- of C2-bestemming'], mt_verdacht: ['Maltrail: verdacht', 'meerdere bestemmingen met een slechte reputatie'],
  phishing_dns: ['Phishingdomein', 'een toestel zocht een domein op van OpenPhish of Phishing Army'], merk_phish: ['Merk-phishing', 'nieuw domein dat zich voordoet als je bank, bpost, itsme …'],
  lookalike_dns: ['Lookalike bezocht', 'een toestel bezocht een namaakversie van je eigen domein'], c2_dns: ['C2-domein', 'DNS naar een command-and-control-server (ThreatFox)'],
  c2_ip: ['C2-verbinding', 'verbinding met een C2-server (Feodo Tracker, ThreatFox)'], malware_dns: ['Malwaredomein', 'domein dat malware verspreidt (URLhaus, ThreatFox)'],
  kwetsbaar_wan: ['Kwetsbaar van buitenaf', 'CVE op je WAN-adres die actief misbruikt wordt of een exploit heeft'], kwetsbaar_fw: ['Kwetsbaar pakket', 'pkg audit op de firewall vindt een lek'],
  exploit_poging: ['Exploitpoging', 'CrowdSec zag een aanval op een gekende kwetsbaarheid'], kev_merk: ['KEV bij je merk', 'nieuw actief misbruikt lek bij een merk in je netwerk'],
  datalek: ['Datalek', 'een dienst die je gebruikt lekte gegevens (Have I Been Pwned)'], onversleuteld: ['Onversleutelde login', 'Telnet, FTP, POP3, IMAP, MQTT of VNC zonder TLS'],
  arp_spoof: ['ARP-spoofing', 'iemand claimt het adres van een ander toestel of de firewall'], ip_spoof: ['IP-spoofing', 'verkeer met een vals bronadres (antispoof-regel)'],
  mail_spoof: ['E-mailspoofing', 'je domein mist een strikte SPF/DMARC'], lookalike: ['Lookalike-domein', 'nieuw geregistreerde namaakversie van je domein'],
  net_nieuw_draadloos: ['Nieuw draadloos toestel', 'voor het eerst gezien op het IoT- of gastnetwerk (Omada)'], net_rol: ['Verkeerd netwerk', 'SSID/VLAN past niet bij het soort toestel'],
  net_ap_weg: ['AP offline', 'de Omada-controller meldt het access point offline'], net_ap_herstart: ['AP herstart', 'het access point startte opnieuw op'],
  net_rogue: ['Rogue AP', 'een vreemd access point zendt jouw SSID uit (evil twin)'], net_poort_onbekend: ['Onbekende poort', 'link op een switchpoort zonder koppeling in de poortkaart'],
  net_poort_weg: ['Poort zonder link', 'de gekoppelde switchpoort heeft geen link (toestel uit of kabel los)'], net_poort_fouten: ['Poortfouten', 'oplopende foute pakketten of flapping'],
  net_poe_weg: ['PoE weggevallen', 'een PoE-toestel trekt geen stroom meer of de poort meldt een fout'], net_poe_budget: ['PoE-budget', 'het PoE-verbruik nadert het maximum van de switch'],
  net_lus: ['Lus', 'meerdere poorten tegelijk overspoeld: lus of broadcaststorm'], net_vlan: ['VLAN-verschil', 'VLAN op de switch ≠ VLAN in OPNsense'],
  net_dubbel: ['Bedraad én draadloos', 'hetzelfde MAC-adres op een switchpoort en draadloos'] };
export const DETICOON = { dga: '🎲', nx_golf: '❓', urlhaus_dns: '☣️', tunnel: '🕳️', beacon_dns: '📡', beacon_pf: '📡', smtp: '📧', scan_uit: '🐛', exfiltratie: '📤',
  lateraal_fw: '↔️', zen_dreiging: '🛡️', nieuwe_app: '🆕', cs_intern: '🛡️', tor: '🧅', mt_malware: '🧿', mt_verdacht: '🧿',
  phishing_dns: '🎣', merk_phish: '🎣', lookalike_dns: '👯', c2_dns: '📡', c2_ip: '📡', malware_dns: '☣️', kwetsbaar_wan: '🩹', kwetsbaar_fw: '🩹',
  exploit_poging: '💥', kev_merk: '🏷️', datalek: '💧', onversleuteld: '🔓', arp_spoof: '🎭', ip_spoof: '🎭', mail_spoof: '✉️', lookalike: '👯',
  net_nieuw_draadloos: '📶', net_rol: '🧱', net_ap_weg: '📴', net_ap_herstart: '🔄', net_rogue: '👿', net_poort_onbekend: '🔌', net_poort_weg: '🔌',
  net_poort_fouten: '⚡', net_poe_weg: '🔋', net_poe_budget: '🔋', net_lus: '🔁', net_vlan: '🧱', net_dubbel: '🔀' };
export const zetIconen = m => { if (m && typeof m === 'object') Object.assign(DETICOON, m); };

export const BRONNAAM = { dns: 'DNS-log', fwlog: 'Firewall-log', crowdsec: 'CrowdSec', zen: 'Zenarmor', maltrail: 'Maltrail', pftabel: 'pf-tabellen' };
export const BRONINFO = { dns: ['🧭 DNS-log (Unbound)', 'Elke opgevraagde domeinnaam per toestel: DGA, NXDOMAIN-golven, tunnels, beacons en malware-domeinen.'],
  fwlog: ['🧱 Firewall-log', 'Geblokkeerde en doorgelaten verbindingen: laterale pogingen, scans, wat de regels tegenhielden.'],
  crowdsec: ['🛡️ CrowdSec', 'Alerts en beslissingen; bans die het verslag zelf zette, worden apart gehouden en tellen nooit als bewijs.'],
  zen: ['🧠 Zenarmor', 'Herkende toepassingen en dreigingen (malware, phishing, C2) per toestel.'],
  maltrail: ['🧿 Maltrail', 'Meldingen van de Maltrail-sensor per toestel (malware-, C2- en reputatie-trails) — en waarom een toestel op BlocklistMaltrail staat.'],
  pftabel: ['🚫 pf-tabellen en regels', 'Welke eigen toestellen in een blokkeerlijst staan (BlocklistMaltrail, CrowdSec, quarantaine, lockout, eigen lijsten) en welke regel die lijst gebruikt.'] };
export const EVNAAM = { app_nieuw: 'nieuwe apps', detectie: 'patroon-detecties', dev_land_nieuw: 'toestel naar een nieuw land', gedrag: 'gedragsveranderingen', land_nieuw: 'nieuwe landen',
  paar_nieuw: "nieuw verkeer tussen VLAN's", scan_intern: 'interne scans', herstart: 'herstarts', bloot: 'blootstelling gewijzigd', dns_ext: 'DNS buiten de firewall',
  geblokkeerd: 'eigen toestel geblokkeerd', vrijgegeven: 'vrijgeef-acties', vrijgeven_mislukt: 'vrijgeven mislukt' };
export const TOESTAND = { volledig: ['geblokkeerd', 'warn'], mogelijk: ['mogelijk geblokkeerd', 'mid'], gedeeltelijk: ['gedeeltelijk tegengehouden', 'acc'], vrij: ['niet geblokkeerd', 'ok'] };
export const ADVIES = { vrijgeven: ['✅', 'Waarschijnlijk onterecht — vrijgeven', 'ok'], laten: ['⛔', 'Terecht geblokkeerd — laten staan', 'err'],
  nakijken: ['🔍', 'Nakijken voor je vrijgeeft', 'mid'], beleid: ['ℹ️', 'Eigen beleid', ''] };
export const BEREIK = { alles: ['blokkeert alles', 'warn'], deel: ['blokkeert een deel', 'acc'], onzeker: ['onzeker', 'mid'] };
export const ACTIENAAM = { alles_vrij: 'vrijgegeven', tabel_vrij: 'uit de tabel gehaald', crowdsec_vrij: 'CrowdSec-ban opgeheven', maltrail_toestel: 'uitgezonderd in Maltrail',
  maltrail_toestel_weg: 'uitzondering in Maltrail weggehaald', maltrail_uitzondering: 'bestemming uitgezonderd in Maltrail', regel_uit: 'regel uitgeschakeld',
  regel_uitzondering: 'uitzonderingsregel gemaakt', ai_uitzondering: 'vrijgegeven voor LabSentry', ai_uitzondering_weg: 'vrijgave ingetrokken',
  vrijhouden: 'opnieuw uit BlocklistMaltrail gehaald' };
export const ipId = ip => String(ip).replace(/[^0-9a-f]/gi, '-');

const VOLG = { '+': 0, '-': 1, i: 2, '0': 3 };
const SYM = { '+': '✓', '-': '✗', '0': '○', i: 'ⓘ' };
const EVK = { '+': 'p', '-': 'm', '0': 'o', i: 'i' };
const sorteer = B => (B || []).slice().sort((a, b) => (VOLG[a.teken] ?? 4) - (VOLG[b.teken] ?? 4) || (b.w || 0) - (a.w || 0));

export const evChip = b => h('span.ev', { class: EVK[b.teken] || 'o', title: b.tekst || '' }, (SYM[b.teken] || '•') + ' ' + famNaam(b.fam));

/** Eén chip per bronfamilie en teken (sterkste eerst), max `max`; ⓘ alleen voor 'zelf' (eigen ban, telt niet). */
export function evChips(B, max = 6) {
  const gezien = new Set(), uit = [];
  for (const b of sorteer(B).filter(b => b.teken !== 'i' || b.fam === 'zelf')) {
    const k = b.fam + b.teken;
    if (gezien.has(k)) continue;
    gezien.add(k); uit.push(evChip(b));
    if (uit.length >= max) break;
  }
  return h('span.evs', uit);
}

/** "✓ abuse.ch · ✗ gemeten P2P" (bewijs_kort van de server) → chips. */
export const evKort = s => h('span.evs', String(s || '').split(' · ').filter(Boolean).map(x => {
  const t = x.trim();
  return h('span.ev', { class: { '✓': 'p', '✗': 'm', '○': 'o', 'ⓘ': 'i' }[t[0]] || 'o' }, t);
}));

export function bewijsLijst(B) {
  if (!(B || []).length) return h('.empty', 'Geen bewijs verzameld.');
  return h('ul.bewijs', sorteer(B).map(b => h('li', { class: EVK[b.teken] || 'o' },
    h('span.sym', { 'aria-hidden': 'true' }, SYM[b.teken] || '•'),
    h('div', h('b', famNaam(b.fam)), b.hard ? h('span.tag.hard', { style: { marginLeft: '6px' } }, 'hard bewijs') : null,
      b.id ? h('span.dim', { style: { marginLeft: '6px', fontSize: 'max(10.5px,var(--klein))' } }, b.id) : null,
      b.w != null ? h('span.dim', { style: { marginLeft: '6px', fontSize: 'max(10.5px,var(--klein))' } }, (b.teken === '-' ? '−' : b.teken === '+' ? '+' : '') + decimaal(Number(b.w).toFixed(1))) : null,
      h('.uitleg', rich(b.tekst || ''))))));
}

export function statusTag(status, label) {
  if (label === 'vals') return tag('vals alarm', 'ok');
  if (label === 'terecht') return tag('terecht', 'warn');
  if (label === 'opgelost') return tag('opgelost', 'ok');
  if (status === 'open') return tag('open', 'mid');
  if (status === 'stil') return tag('stil (24 u niets nieuws)', '');
  return tag(status || '—', '');
}

export const graadTag = g => g ? h('span.graad', { class: g, title: 'Bewijsgraad ' + g + ': ' + (GRAAD[g] || '') }, 'bewijsgraad ' + g) : null;

/** Fasenstrip: de acht fasen, gezien = rood. Groot = met namen; klein = alleen iconen (titel = naam). */
export function fasen(actief, groot = false) {
  const a = new Set(actief || []);
  return h('.phases', { class: groot ? 'groot' : 'klein', role: 'list', 'aria-label': 'aanvalsfasen: ' + ([...a].map(f => faseNaam(f)[2]).join(', ') || 'geen') },
    FASEN.map(([id, ic, naam]) => h('span', { role: 'listitem', class: a.has(id) ? 'on' : '', title: naam + (a.has(id) ? ' — gezien' : '') },
      h('span', { 'aria-hidden': 'true' }, ic), groot ? ' ' + naam : null)));
}

/** Incidentrij (lijst, SOC, toestel, maand): prio, titel, status, graad, tijd, bewijs en fasen. Klik = incident openen. */
export function incRij(i, kort = false) {
  const ga = () => { location.hash = '#incident/' + i.id; };
  return h('li.click.incrij', { tabindex: 0, role: 'link', 'aria-label': 'incident: ' + i.titel, onclick: ga, onkeydown: e => { if (e.key === 'Enter') ga(); } },
    prio(i.prio, i.ernst, i.vertrouwen),
    h('.g',
      h('b', rich(i.titel)),
      h('span.row', { style: { gap: '6px', marginTop: '3px' } }, statusTag(i.status, i.label), graadTag(i.graad), badge(i.ernst, i.vertrouwen),
        h('span.muted', tijd(i.eerst) === tijd(i.laatst) ? dagTijd(i.laatst) : `${dagTijd(i.eerst)} → ${dagTijd(i.laatst)}`),
        (i.geheugen || []).length ? h('span.tag.ai', { title: 'Dit patroon of dit toestel kwam al eerder voor' }, '🧠 eerder gezien') : null),
      !kort && i.bewijs_kort ? h('span', { style: { marginTop: '4px' } }, evKort(i.bewijs_kort)) : null,
      fasen(i.fasen)),
    h('span.muted', { 'aria-hidden': 'true' }, '›'));
}

export const ernstTag = (e, tekst) => tag(tekst || e || '—', e === 'hoog' ? 'warn' : e === 'midden' ? 'mid' : e === 'laag' ? 'acc' : e === 'ok' ? 'ok' : '');

export function apparaatIcoon(naam = '', vendor = '') {
  const s = (naam + ' ' + vendor).toLowerCase();
  if (/\btv\b|cast|bravia|chromecast|roku|shield/.test(s)) return '📺';
  if (/phone|redmi|pixel|iphone|galaxy|samsung-sm|oneplus|xiaomi|android/.test(s)) return '📱';
  if (/nas|server|proxmox|plex|synology|qnap|truenas|pve/.test(s)) return '🖥️';
  if (/printer|brother|epson|canon|hp-/.test(s)) return '🖨️';
  if (/cam|camera|reolink|hikvision|dahua/.test(s)) return '📷';
  return '💻';
}

/** Tijdreeks [[dag, waarde]] of [{dag, score}] → waarden. */
export const reeks = (r, k = 1) => (r || []).map(x => Array.isArray(x) ? Number(x[k]) : Number(x?.score ?? x?.v ?? x)).filter(v => isFinite(v));
export { rel };

/** Detectierij (patronen, dreiging): icoon, titel, soort, bewijsgraad, periode, uitleg, bewijschips, ernst · vertrouwen en
 *  "✓ Normaal" / "Toch weer melden" (POST /api/inzicht/detectie/normaal) plus een link naar het toestel. na() na een wijziging. */
export function detectieRij(x, na) {
  const normaal = x.status === 'normaal';
  const knop = h('button.mini', { type: 'button', class: normaal ? '' : 'g', title: normaal ? 'Weer melden als het opnieuw gebeurt' : 'Dit is normaal voor dit toestel: niet meer melden',
    onclick: async () => {
      knop.disabled = true;
      try { await post('/api/inzicht/detectie/normaal', { sleutel: x.sleutel, normaal: !normaal }); toast(normaal ? 'Wordt weer gemeld' : 'Normaal: wordt niet meer gemeld', 'ok'); na?.(); }
      catch (e) { toast('Mislukt: ' + e.message, 'err'); knop.disabled = false; }
    } }, normaal ? 'Toch weer melden' : '✓ Normaal');
  const [dn, du] = DETNAAM[x.soort] || [x.soort, ''];
  return h('article.item.det', { class: niveau(x.prio, x.ernst, x.vertrouwen) },
    h('.ih', h('span', { 'aria-hidden': 'true' }, DETICOON[x.soort] || x.icoon || '🧬'), h('b', rich(x.titel)), badge(x.ernst, x.vertrouwen),
      h('span.tag', { title: du }, dn), graadTag(x.graad), normaal ? tag('normaal', 'ok') : null),
    x.uitleg ? h('.ex', rich(x.uitleg)) : null,
    (x.bewijs || []).length ? h('div', { style: { marginTop: '4px' } }, evChips(x.bewijs, 6)) : null,
    h('.if', h('span', `${dagTijd(x.eerst)} → ${dagTijd(x.laatst)} · ${x.n || 1}×`), h('.bt', knop,
      x.dev && isIntern(x.dev) ? h('a.mini', { href: '#toestel/' + x.dev }, (x.naam || x.dev) + ' →') : null)));
}
const niveau = (p, e, v) => { const q = p != null ? +p : (+e || 0) * (+v || 0) / 10; return q >= 5.6 ? 'hoog' : q >= 2.5 ? 'midden' : 'laag'; };
