// ui/schil.js — de vaste delen: navigatierail (met badges), statusstrip (prompt, dreigingsniveau, zoeken, run met voortgang,
// live-stroom, live-stip), live-gebeurtenissen rechts (of als lade), onderbalk + "Meer" op gsm, offline-banner. Alles werkt
// zichzelf bij uit de store (alleen wat veranderde; geen volledige hertekening).
import { h, $, telOp } from '../core/dom.js';
import { store } from '../core/store.js';
import { GROEPEN, GROEP_VAN, GEPLAND, ONDER } from '../panels/index.js';
import { post, get } from '../core/api.js';
import { tijd, rel, datum } from '../core/fmt.js';
import { dialog, sluit } from './dialoog.js';
import { toast } from './toast.js';
import { rich } from './entiteit.js';
import { openLaag, sluitLaag, navigeer, bovenste } from './laag.js';
import { alarmFlits, bolt } from '../core/fx.js';
import * as prefs from '../core/prefs.js';
import { t, paneelNaam, groepNaam, taal as taalNu } from '../core/i18n.js';

const BRONNEN = { verslag: '📋', incident: '🚨', dns: '🌐', firewall: '🧱', crowdsec: '🛡️', maltrail: '🧿', zenarmor: '🛰️', intel: '🛰️', taak: '⏱️',
  ai: '🤖', melding: '🔔', blokkade: '🚫', wijziging: '✎', export: '📦', analist: '🧪', capture: '📼', inspecteur: '🕵️', configuratie: '🗂️' };

// ------------------------------------------------------------------ navigatie
// Bovenaan de categorieën (één per groep), links alleen de tabbladen van de gekozen categorie. Alle tabbladen staan wel in de DOM
// (de andere verborgen), zodat badges overal bijgewerkt blijven; een categorie toont de som van de badges van haar tabbladen.
// Een klik op een categorie opent het tabblad dat je daar het laatst open had (anders het eerste).
let toonGroep = null;
const badges = new Map();          // paneel-id → [n, cls]

function renderNav() {
  const nav = $('#nav');
  nav.replaceChildren();
  for (const [grp, links] of GROEPEN) {
    nav.append(h('div.navgrp', { dataset: { g: grp }, role: 'group', 'aria-label': groepNaam(grp), hidden: true },
      h('.grp', { role: 'presentation' }, groepNaam(grp)),
      links.map(([id, ic, lab]) => h('a', { href: '#' + id, dataset: { r: id } }, h('i.ic', { 'aria-hidden': 'true' }, ic), h('span.lab', paneelNaam(lab)),
        h('span.b', { dataset: { b: id }, hidden: true }), GEPLAND.has(id) ? h('span.b.plan', 'V5') : null))));
  }
  const cats = $('#cats');
  cats.replaceChildren(...GROEPEN.map(([grp, links]) => h('a.cat', { href: '#' + links[0][0], dataset: { g: grp },
    onclick: e => { if (e.ctrlKey || e.metaKey || e.shiftKey || e.button) return; e.preventDefault(); kiesGroep(grp); } },
    h('span', groepNaam(grp)), h('span.b', { dataset: { bg: grp }, hidden: true }))));
  const bot = $('#bottom');
  bot.replaceChildren(...ONDER.map(([id, ic, lab]) => h('a', { href: id === 'meer' ? '#' : '#' + id, dataset: { r: id }, onclick: id === 'meer' ? e => { e.preventDefault(); menu(); } : null },
    h('i.ic', { 'aria-hidden': 'true' }, ic), h('span', paneelNaam(lab)), id === 'incidenten' ? h('span.b', { dataset: { b: 'incidenten' }, hidden: true }) : null)));
}

function laatsteVan(grp) {
  const l = prefs.lees('laatste') || {};
  const links = GROEPEN.find(([g]) => g === grp)?.[1] || [];
  return links.some(([id]) => id === l[grp]) ? l[grp] : links[0]?.[0];
}

function kiesGroep(grp) {
  const doel = laatsteVan(grp);
  if (!doel || doel === store.state.route) toonGroepNu(grp); else location.hash = '#' + doel;
}

function toonGroepNu(grp) {
  toonGroep = grp;
  for (const d of document.querySelectorAll('#nav .navgrp')) d.hidden = d.dataset.g !== grp;
  for (const a of document.querySelectorAll('#cats .cat')) {
    const aan = a.dataset.g === grp;
    a.classList.toggle('on', aan);
    if (aan) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
    a.href = '#' + (laatsteVan(a.dataset.g) || '');
  }
}

function actief() {
  const r = store.state.route;
  const r2 = r === 'incident' ? 'incidenten' : r === 'toestel' ? 'toestellen' : r;
  for (const a of document.querySelectorAll('#nav a, #bottom a')) {
    const id = a.dataset.r;
    const aan = id === 'meer' ? !['soc', 'verslag', 'incidenten', 'toestellen'].includes(r2) : id === r2;
    a.classList.toggle('on', aan);
    if (aan && id !== 'meer') a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  const grp = GROEP_VAN[r2] || GROEP_VAN[r] || toonGroep || GROEPEN[0][0];
  if (GROEP_VAN[r2]) { const l = prefs.lees('laatste') || {}; if (l[grp] !== r2) prefs.zet('laatste', { ...l, [grp]: r2 }); }
  toonGroepNu(grp);
}

function groepBadges() {
  for (const [grp, links] of GROEPEN) {
    let n = 0, err = false;
    for (const [id] of links) { const [m, cls] = badges.get(id) || [0]; if (m > 0) { n += m; err ||= cls === 'err'; } }
    for (const b of document.querySelectorAll(`[data-bg="${grp}"]`)) {
      b.hidden = !(n > 0);
      b.className = 'b ' + (n > 0 ? (err ? 'err' : 'mid') : '');
      if (n > 0) b.textContent = n;
    }
  }
}

function zetBadge(id, n, cls = 'err') {
  badges.set(id, [n, cls]);
  queueMicrotask(groepBadges);
  for (const b of document.querySelectorAll(`[data-b="${id}"]`)) {
    const toon = n > 0;
    b.hidden = !toon;
    b.className = 'b ' + (toon ? cls : '');
    if (toon && b.textContent !== String(n)) { b.textContent = n; b.classList.remove('pop'); void b.offsetWidth; b.classList.add('pop'); }
  }
}

function menu() {
  const body = h('div.menu');
  for (const [grp, links] of GROEPEN) {
    body.append(h('.grp', groepNaam(grp)), h('.menu-rij', links.map(([id, ic, lab]) => h('a.menu-knop', { href: '#' + id, onclick: () => sluit() }, h('span', { 'aria-hidden': 'true' }, ic), paneelNaam(lab)))));
  }
  body.append(h('.grp', groepNaam('Ook')), h('.menu-rij', h('a.menu-knop', { href: '/gui/klassiek' }, h('span', '🗂️'), t('menu.klassiek'))));
  dialog(t('menu.titel'), body);
}

// ------------------------------------------------------------------ statusstrip
function niveau() {
  const n = store.state.niveau;
  const el = $('#level');
  if (!n || !n.niveau) return;
  el.className = 'level ' + n.niveau;
  const naam = n.niveau === 'onbekend' ? 'geen gegevens' : n.niveau;       // nog niets gekoppeld of gemeten: grijs, nooit groen
  el.querySelector('span').textContent = naam;
  el.title = 'Dreigingsniveau: ' + (n.redenen || []).join(' · ');
  el.setAttribute('aria-label', 'Dreigingsniveau ' + naam + ((n.redenen || []).length ? ': ' + n.redenen.join(', ') : ''));
  zetBadge('incidenten', n.incidenten || 0);
}

function run() {
  const r = store.state.run || {};
  const knop = $('#runbtn');
  $('#runbar').classList.toggle('on', !!r.bezig);
  knop.classList.toggle('bezig', !!r.bezig);
  const ai = r.bezig && r.ai ? ' · ' + t('run.zonderAI') : '';           // ext55: de AI-wachter zette het model uit (reden in de titel)
  knop.querySelector('.lab').textContent = r.bezig ? t('run.bezig') + (r.fase ? ': ' + r.fase : '') + (r.pct ? ' · ' + r.pct + ' %' : '') + ai : t('run.start');
  knop.style.setProperty('--pct', (r.pct || 0) + '%');
  knop.title = r.bezig ? `AI-run bezig sinds ${tijd(r.sinds)}` + (r.verwacht_s ? ` (vorige duurde ${Math.round(r.verwacht_s / 60)} min)` : '') + (ai && ai + ': ' + (r.ai.reden || r.ai.soort || '')) : 'Analyse nu starten (r)';
}

export async function startRun() {
  if (store.state.run?.bezig) { toast('Er loopt al een analyse' + (store.state.run.fase ? ' (' + store.state.run.fase + ')' : '')); return; }
  try {
    const r = await post('/api/run');
    toast('Analyse gestart' + (r?.via === 'vlag' ? ' (via de dienst aiverslag-run)' : ''), 'ok');
    store.set({ run: { ...store.state.run, bezig: true, sinds: Math.floor(Date.now() / 1000), fase: 'start' } });
    bolt();
  } catch (e) { toast('Analyse starten mislukt: ' + e.message, 'err'); }
}

function live() {
  const l = store.state.live, el = $('#live');
  const off = store.state.offline;
  el.className = 'live ' + (l === 'live' && !off ? '' : l === 'verbinden' ? 'wacht' : 'off');
  el.querySelector('span').textContent = t(off ? 'live.offline' : l === 'live' ? 'live.live' : l === 'verbinden' ? 'live.verbinden' : 'live.weg');
  el.title = off ? 'Server onbereikbaar: gegevens uit de cache' : l === 'live' ? 'Realtime verbonden (SSE)' : 'Realtime verbinding weg — de pagina ververst elke 20 s';
  const b = $('#offline');
  const weg = !!off || l === 'weg';
  b.hidden = !weg;
  if (weg) b.replaceChildren(h('b', off ? '⚠ Server onbereikbaar' : '⚠ Realtime verbinding weg'), ' — ',
    off ? `je ziet de laatste gegevens${off !== 'onbekend' && datum(off) ? ' van ' + rel(off) : ''}. Acties wachten tot de server terug is.` : 'de gegevens worden elke 20 s ververst; de verbinding herstelt vanzelf.');
}

// ------------------------------------------------------------------ live-gebeurtenissen
const feedEls = new Map();
let feedFilter = { bron: '', belangrijk: false };
function feed() {
  const ul = $('#feedlist');
  if (!ul) return;
  const evs = store.state.events.filter(e => (!feedFilter.bron || e.bron === feedFilter.bron) && (!feedFilter.belangrijk || ['hoog', 'midden'].includes(e.ernst)));
  const zicht = evs.slice(0, 120);
  const nieuwHoog = [];
  const lis = zicht.map(e => {
    let li = feedEls.get(e.k);
    if (!li) {
      li = h('li', { class: (e.ernst || 'laag') + (e.nieuw ? ' nieuw' : ''), tabindex: e.link ? 0 : null, role: e.link ? 'link' : null,
        onclick: e.link ? () => navigeer(e.link) : null, onkeydown: e.link ? ev => { if (ev.key === 'Enter') navigeer(e.link); } : null },
      h('span.t', tijd(e.ts) + ' '), h('span.src', (BRONNEN[e.bron] || '•') + ' ' + e.bron + ' '), rich(e.tekst));
      feedEls.set(e.k, li);
      if (e.nieuw) { setTimeout(() => li.classList.remove('nieuw'), 2500); if (e.ernst === 'hoog') nieuwHoog.push(e); }
    }
    return li;
  });
  ul.replaceChildren(...lis);
  if (feedEls.size > 400) for (const k of [...feedEls.keys()].slice(0, 200)) if (!zicht.some(e => e.k === k)) feedEls.delete(k);
  $('#feedn').textContent = store.state.events.length;
  if (nieuwHoog.length) alarmFlits();
}

function zetFeed(open) {
  store.set({ feedOpen: open });
  prefs.zet('feed', open);
  const app = $('#app');
  app.classList.toggle('feed-open', open);
  $('#feedbtn').setAttribute('aria-pressed', String(open));
  const smal = innerWidth < 1440;
  app.classList.toggle('feed-force', open && smal);
  const f = $('#feed');
  if (open && smal && !f.classList.contains('on')) openLaag(f, { onSluit: () => { store.set({ feedOpen: false }); app.classList.remove('feed-open', 'feed-force'); $('#feedbtn').setAttribute('aria-pressed', 'false'); } });
  else if (!open && f.classList.contains('on')) sluitLaag(f);
}
export const wisselFeed = () => zetFeed(!store.state.feedOpen);

// ------------------------------------------------------------------ opstart
export function startSchil() {
  document.documentElement.lang = taalNu();
  renderNav();
  store.on('route', actief); actief();
  store.on('niveau', niveau);
  store.on('run', run); run();
  store.on(['live', 'offline'], live); live();
  store.on('events', feed);
  store.on('v1', s => { zetBadge('verslag', s.v1?.n_hoog || 0); });
  store.on('werk', s => {
    const w = s.werk || {};
    zetBadge('analist', w.capture_wacht || 0, 'mid');
    zetBadge('export', (w.lopend || []).filter(x => x.soort === 'export').length, 'mid');
    zetBadge('inspecteur', (w.lopend || []).filter(x => x.soort === 'inspectie').length, 'mid');
  });
  $('#qbtn').onclick = () => import('./palet.js').then(m => m.palet(true));
  $('#runbtn').onclick = startRun;
  $('#feedbtn').onclick = wisselFeed;
  $('#feedsluit').onclick = () => zetFeed(false);
  document.addEventListener('pointerdown', e => { const f = $('#feed'); if (bovenste() === f && !f.contains(e.target)) zetFeed(false); });     // naast de lade
  $('#feedpause').onclick = () => {
    const p = !store.state.feedPauze;
    store.set({ feedPauze: p });
    $('#feedpause').textContent = p ? '▶ Hervat' : '⏸ Pauze';
    $('#feedpause').setAttribute('aria-pressed', String(p));
  };
  $('#feedclear').onclick = () => { store.set({ events: [] }); feedEls.clear(); };
  $('#feedbron').onchange = e => { feedFilter.bron = e.target.value; feed(); };
  $('#feedbelang').onchange = e => { feedFilter.belangrijk = e.target.checked; feed(); };
  const breed = innerWidth >= 1440;
  zetFeed(prefs.lees('feed') && breed);
  addEventListener('resize', () => {
    if (!store.state.feedOpen) return;
    const f = $('#feed');
    if (innerWidth >= 1440 && f.classList.contains('on')) { sluitLaag(f); zetFeed(true); }          // het venster werd breed: van lade naar vaste kolom
    else $('#app').classList.toggle('feed-force', innerWidth < 1440);
  });
  const klok = () => { $('#railclock').textContent = tijd(Date.now()); };
  klok(); setInterval(klok, 15000);
  // eerste toestand zonder op de stroom te wachten
  get('/api/inzicht/start').then(s => {
    if (!store.state.niveau && s?.niveau) store.set({ niveau: { ...s.niveau, score: s.score?.score, incidenten: s.incidenten_n } });
  }).catch(() => {});
  return { telOp };
}
