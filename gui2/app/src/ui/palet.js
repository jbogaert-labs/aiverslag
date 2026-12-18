// ui/palet.js — commandopalet (Ctrl K, /): zoekt meteen door toestellen, IP's, domeinen, CVE's, incidenten, panelen, acties en
// instellingen. Combobox volgens ARIA (pijltjes, Enter, Esc), recente zoekopdrachten, resultaten direct navigeerbaar.
import { h, $ } from '../core/dom.js';
import { get } from '../core/api.js';
import { GROEPEN } from '../panels/index.js';
import { openLaag, sluitLaag, ga, navigeer } from './laag.js';
import { entiteit, isIntern } from './entiteit.js';
import * as prefs from '../core/prefs.js';
import { groepNaam } from '../core/i18n.js';

let acties = [];                    // [{ic, t, k, go, zoek}] — van main.js (run, live-stroom, thema …)
export const zetActies = a => { acties = a; };

const cache = { toestellen: null, incidenten: null, t: 0 };
async function laadBronnen() {
  if (Date.now() - cache.t < 60000 && cache.toestellen) return;
  cache.t = Date.now();
  try { cache.toestellen = (await get('/api/inzicht/toestellen')).toestellen || []; } catch { cache.toestellen = cache.toestellen || []; }
  try { cache.incidenten = (await get('/api/inzicht/incidenten?dagen=30')).incidenten || []; } catch { cache.incidenten = cache.incidenten || []; }
}

function score(tekst, q) {
  const t = String(tekst || '').toLowerCase();
  if (!q) return 1;
  const i = t.indexOf(q);
  if (i < 0) { const delen = q.split(/\s+/).filter(Boolean); return delen.length > 1 && delen.every(d => t.includes(d)) ? 0.4 : 0; }
  return i === 0 ? 3 : /[\s·/(:-]/.test(t[i - 1]) ? 2 : 1;
}

function resultaten(v) {
  const q = v.trim().toLowerCase(), uit = [];
  if (q) {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(q)) {
      const t = (cache.toestellen || []).find(x => x.ip === q);
      uit.push(t || isIntern(q) ? { ic: '🖥️', t: (t ? t.naam + ' · ' : '') + q, k: 'toestel', nav: '#toestel/' + q }
        : { ic: '🌐', t: 'Zoek ' + q + ' in de dreigingsinformatie', k: 'opzoeken', go: () => entiteit(q) });
    } else if (/^cve-\d{4}-\d{3,}$/i.test(q)) uit.push({ ic: '🧨', t: 'Zoek ' + q.toUpperCase() + ' (KEV, EPSS, Exploit-DB)', k: 'opzoeken', go: () => entiteit(q.toUpperCase()) });
    else if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(q) && /[a-z]/.test(q.split('.').pop())) uit.push({ ic: '🌐', t: 'Zoek domein ' + q, k: 'opzoeken', go: () => entiteit(q) });
    const ts = (cache.toestellen || []).map(t => ({ t, s: Math.max(score(t.naam, q), score(t.ip, q), score(t.mac, q) * .8, score(t.vendor, q) * .5) })).filter(x => x.s > 0)
      .sort((a, b) => b.s - a.s || (b.t.score || 0) - (a.t.score || 0)).slice(0, 6);
    ts.forEach(({ t }) => uit.push({ ic: '🖥️', t: `${t.naam} · ${t.ip}`, sub: [t.vendor, t.vlan, t.score ? 'risico ' + Math.round(t.score) : ''].filter(Boolean).join(' · '), k: 'toestel', nav: '#toestel/' + t.ip }));
    const is = (cache.incidenten || []).map(i => ({ i, s: Math.max(score(i.titel, q), score(i.id, q), score(i.ent, q)) })).filter(x => x.s > 0).sort((a, b) => b.s - a.s || (b.i.prio || 0) - (a.i.prio || 0)).slice(0, 5);
    is.forEach(({ i }) => uit.push({ ic: '🚨', t: i.titel, sub: `prio ${(i.prio || 0).toFixed(1)} · ${i.status}`, k: 'incident', nav: '#incident/' + i.id }));
  }
  for (const a of acties) if (!q || score(a.t + ' ' + (a.zoek || ''), q)) uit.push({ ...a, k: a.k || 'actie' });
  for (const [groep, links] of GROEPEN) for (const [id, ic, lab] of links) {
    if (!q || score(lab, q) || score(id, q) || (score(groep, q) > 1 || score(groepNaam(groep), q) > 1)) uit.push({ ic, t: lab, sub: groepNaam(groep), k: 'paneel', nav: '#' + id });
  }
  if (!q) {
    const recent = prefs.lees('recent') || [];
    if (recent.length) uit.unshift(...recent.slice(0, 4).map(r => ({ ic: '🕘', t: r, k: 'recent', vul: r })));
  }
  return uit.slice(0, 16);
}

export function palet(open = true) {
  const p = $('#pal'), q = $('#palq'), ul = $('#pallist');
  if (!open) { sluitLaag(p); return; }
  if (p.classList.contains('on')) { q.focus(); q.select(); return; }
  let lijst = [], actief = 0;
  const teken = () => {
    lijst = resultaten(q.value);
    actief = Math.min(actief, Math.max(0, lijst.length - 1));
    ul.replaceChildren(...lijst.map((o, i) => h('li', { id: 'pal-o' + i, role: 'option', 'aria-selected': i === actief ? 'true' : 'false', class: i === actief ? 'on' : '',
      onpointermove: () => { if (actief !== i) { actief = i; markeer(); } }, onclick: () => kies(i) },
    h('span.pi', { 'aria-hidden': 'true' }, o.ic), h('span.pt', o.t, o.sub ? h('small', o.sub) : null), h('span.k', o.k))));
    if (!lijst.length) ul.append(h('li.leeg', { role: 'option', 'aria-disabled': 'true' }, 'Niets gevonden — probeer een IP, domein, CVE of toestelnaam.'));
    markeer();
  };
  const markeer = () => {
    [...ul.children].forEach((li, i) => { li.classList.toggle('on', i === actief); li.setAttribute('aria-selected', i === actief ? 'true' : 'false'); });
    q.setAttribute('aria-activedescendant', lijst.length ? 'pal-o' + actief : '');
    ul.children[actief]?.scrollIntoView({ block: 'nearest' });
  };
  const kies = i => {
    const o = lijst[i];
    if (!o) return;
    if (o.vul != null) { q.value = o.vul; actief = 0; teken(); return; }
    const v = q.value.trim();
    if (v && o.k !== 'paneel' && o.k !== 'actie') prefs.zet('recent', [v, ...(prefs.lees('recent') || []).filter(x => x !== v)].slice(0, 8));
    if (o.nav) navigeer(o.nav);                       // alle lagen dicht, dan pas navigeren (nette geschiedenis)
    else { sluitLaag(p); ga(o.go); }                   // actie of kaartje: na de terugstap van het palet
  };
  q.value = '';
  q.oninput = () => { actief = 0; teken(); };
  q.onkeydown = e => {
    if (e.key === 'ArrowDown') { e.preventDefault(); actief = (actief + 1) % Math.max(1, lijst.length); markeer(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); actief = (actief - 1 + lijst.length) % Math.max(1, lijst.length); markeer(); }
    else if (e.key === 'Enter') { e.preventDefault(); kies(actief); }
  };
  p.onclick = e => { if (e.target === p) sluitLaag(p); };
  openLaag(p, { focus: '#palq' });
  teken();
  laadBronnen().then(() => { if (p.classList.contains('on')) teken(); });
}
