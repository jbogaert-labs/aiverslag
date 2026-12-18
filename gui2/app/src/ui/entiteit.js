// ui/entiteit.js — IP-adressen, domeinen en CVE's in elke tekst klikbaar; het kaartje toont wat de bronnen erover weten
// (dreigingslijsten, KEV/EPSS/exploit, land/ASN, gezien in je netwerk) met knoppen naar het toestel of de dreigingspagina.
import { h } from '../core/dom.js';
import { get, qs } from '../core/api.js';
import { dialog, sluit } from './dialoog.js';
import { dagTijd, getal } from '../core/fmt.js';
import { nietVertalen, vt, naLaden, geladen } from '../core/vertaal.js';
import { taal } from '../core/i18n.js';

const GEEN_TLD = new Set(['py', 'js', 'mjs', 'html', 'htm', 'json', 'db', 'txt', 'sh', 'log', 'conf', 'css', 'md', 'gz', 'tgz', 'zip', 'png', 'jpg', 'svg', 'pem', 'key', 'service', 'timer', 'path', 'env', 'lock', 'tmp', 'd']);
const RE = /\b((?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?|CVE-\d{4}-\d{4,7}|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,12})\b/gi;

export function isIntern(ip) {
  const m = String(ip).match(/^(\d+)\.(\d+)\./);
  if (!m) return false;
  const a = +m[1], b = +m[2];
  return a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || a === 127;
}

function echteEntiteit(p) {
  if (/^cve-/i.test(p)) return true;
  if (/^(\d{1,3}\.){3}\d{1,3}/.test(p)) return p.split('/')[0].split('.').every(x => +x <= 255);
  const tld = p.split('.').pop().toLowerCase();
  return !GEEN_TLD.has(tld) && /[a-z]/i.test(p.split('.').slice(0, -1).join('.'));
}

/** Tekst met klikbare entiteiten. In het Engels eerst als geheel door de catalogus (vaste servertekst zoals 'Nieuw apparaat {0}');
 *  vrije tekst van de AI blijft ongemoeid. Is de catalogus er nog niet, dan een <span> die zich na het laden opnieuw tekent. */
export function rich(tekst) {
  const s = String(tekst ?? '');
  if (geladen() || taal() !== 'en' || !/\p{L}/u.test(s)) return richRuw(vt(s));
  const sp = h('span.rich', richRuw(s));
  naLaden(() => { const v = vt(s); if (v !== s) sp.replaceChildren(richRuw(v)); });
  return sp;
}

function richRuw(s) {
  const f = document.createDocumentFragment();
  let laatst = 0;
  for (const m of s.matchAll(RE)) {
    const p = m[0];
    if (!echteEntiteit(p)) continue;
    if (m.index > laatst) f.append(s.slice(laatst, m.index));
    f.append(h('span.ent', { tabindex: 0, role: 'button', 'aria-label': 'opzoeken: ' + p, onclick: e => { e.stopPropagation(); entiteit(p); },
      onkeydown: e => { if (e.key === 'Enter') { e.stopPropagation(); entiteit(p); } } }, p));
    laatst = m.index + p.length;
  }
  if (laatst < s.length) f.append(s.slice(laatst));
  return nietVertalen(f);           // tekst van de server of de AI: de Engelse catalogus raakt ze niet aan
}

export async function entiteit(v) {
  v = String(v).trim();
  const body = h('div', h('.empty', 'opzoeken…'));
  dialog('opzoeken ' + v, body, { smal: true });
  if (isIntern(v)) {
    body.replaceChildren(h('p', 'Intern adres ', h('b.hl', v), '.'), h('.row', h('a.btn.sm', { href: '#toestel/' + v, onclick: () => sluit() }, '🖥️ Open toestelkaart')));
    return;
  }
  let d;
  try { d = await get('/api/inzicht/opzoeken' + qs({ q: v.toUpperCase().startsWith('CVE-') ? v.toUpperCase() : v })); }
  catch (e) { body.replaceChildren(h('.callout.err', '⚠ ' + e.message)); return; }
  const kv = [];
  const rij = (k, w) => { if (w != null && w !== '' && !(Array.isArray(w) && !w.length)) kv.push(h('dt', k), h('dd', w)); };
  if (d.soort === 'cve') {
    rij('CVE', h('b.hl', d.id || v));
    rij('KEV', d.kev ? '✓ actief misbruikt' + (d.kev_datum ? ' sinds ' + d.kev_datum : '') + (d.ransomware ? ' · ransomware' : '') : 'niet in KEV');
    rij('EPSS', d.epss != null ? getal(d.epss, 3) + (d.epss_pct != null ? ` (percentiel ${getal(d.epss_pct * 100, 0)})` : '') : null);
    rij('Exploit-DB', d.exploit_n ? d.exploit_n + ' exploit(s)' : 'geen gekend');
    rij('Omschrijving', d.titel || d.beschrijving);
  } else {
    rij(d.soort === 'domein' ? 'Domein' : 'Adres', h('b.hl', d.q || v));
    rij('Land', [d.vlag, d.land_naam || d.land].filter(Boolean).join(' '));
    rij('Netwerk', d.asn ? `AS${d.asn} ${d.asn_naam || ''}` : null);
    if (d.merk) rij('Lijkt op', typeof d.merk === 'string' ? d.merk : d.merk.merk || JSON.stringify(d.merk));
    if (d.gezien) rij('In je netwerk', `${d.gezien.n || 0}× opgevraagd, laatst ${dagTijd(d.gezien.laatst)}` + ((d.gezien.toestellen || []).length ? ' · ' + d.gezien.toestellen.join(', ') : ''));
  }
  const lijsten = d.lijsten || [];
  body.replaceChildren(
    h('dl.kv', kv),
    lijsten.length
      ? h('div', { style: { marginTop: '10px' } }, h('.muted', `Op ${lijsten.length} dreigingslijst(en):`),
        h('ul.lst', lijsten.map(l => h('li', h('span.dot.err'), h('.g', h('b', l.label), h('span', [l.cat, l.sinds ? 'sinds ' + l.sinds : ''].filter(Boolean).join(' · ')))))))
      : d.soort !== 'cve' ? h('.callout.ok', { style: { marginTop: '10px' } }, 'Op geen enkele dreigingslijst.') : null,
    (d.datalek || []).length ? h('.callout.mid', { style: { marginTop: '10px' } }, 'Datalekken: ' + d.datalek.map(b => b.titel + (b.datum ? ' (' + b.datum + ')' : '')).join(', ')) : null,
    h('.row', { style: { marginTop: '12px' } },
      h('a.btn.sm.alt', { href: '#dreiging', onclick: () => sluit() }, '🛰️ Dreiging'),
      d.soort === 'ip' ? h('a.btn.sm.alt', { href: '#crowdsec', onclick: () => sluit() }, '🔎 CTI') : null));
}
