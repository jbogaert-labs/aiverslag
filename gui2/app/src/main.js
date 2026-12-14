// main.js — opstart van GUI V2: thema, schil, router, realtime-stroom, noodmeldingen, effecten, sneltoetsen, service worker.
import './theme.css';
import { h } from './core/dom.js';
import { store } from './core/store.js';
import * as prefs from './core/prefs.js';
import * as sse from './core/sse.js';
import * as fx from './core/fx.js';
import { startRouter, route } from './core/router.js';
import { startSchil, startRun, wisselFeed } from './ui/schil.js';
import { startAlarm } from './ui/alarm.js';
import { palet, zetActies } from './ui/palet.js';
import { dialog } from './ui/dialoog.js';
import { bovenste } from './ui/laag.js';
import { toast } from './ui/toast.js';
import { startVertaling } from './core/vertaal.js';

prefs.pasToe();

function sneltoetsen() {
  dialog('sneltoetsen', h('dl.kv',
    h('dt', h('kbd', 'Ctrl K'), ' / ', h('kbd', '/')), h('dd', 'zoeken: toestel, IP, domein, CVE, incident, paneel, actie'),
    h('dt', h('kbd', 'r')), h('dd', 'analyse nu starten'),
    h('dt', h('kbd', 'l')), h('dd', 'live-stroom open/dicht'),
    h('dt', h('kbd', 'g'), ' ', h('kbd', 's')), h('dd', 'naar SOC (g v = verslag, g i = incidenten, g t = toestellen, g d = dreiging)'),
    h('dt', h('kbd', 'g'), ' ', h('kbd', 'a')), h('dd', 'AI-analist (g e = export, g p = voorstellen, g n = inspecteur)'),
    h('dt', h('kbd', 'Esc')), h('dd', 'sluiten (ook de terugknop op Android)'),
    h('dt', h('kbd', '?')), h('dd', 'deze lijst')), { smal: true });
}

const GA = { s: 'soc', v: 'verslag', i: 'incidenten', t: 'toestellen', d: 'dreiging', b: 'geblokkeerd', c: 'chat', y: 'systeem', a: 'analist', e: 'export', p: 'voorstellen', n: 'inspecteur' };
let gWacht = 0;
function toetsen(e) {
  const tag = (e.target.tagName || '').toLowerCase();
  const typt = tag === 'input' || tag === 'textarea' || tag === 'select' || e.target.isContentEditable;
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); palet(true); return; }
  if (typt || e.ctrlKey || e.metaKey || e.altKey || bovenste()) return;
  if (e.key === '/') { e.preventDefault(); palet(true); }
  else if (e.key === '?') sneltoetsen();
  else if (e.key === 'r') startRun();
  else if (e.key === 'l') wisselFeed();
  else if (e.key === 'g') gWacht = Date.now();
  else if (Date.now() - gWacht < 1200 && GA[e.key]) { gWacht = 0; location.hash = '#' + GA[e.key]; }
}

function ripple(e) {
  const b = e.target.closest?.('.btn,.mini,.tb,.kpi');
  if (!b || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const r = b.getBoundingClientRect();
  const s = h('span.rip', { style: { left: (e.clientX - r.left) + 'px', top: (e.clientY - r.top) + 'px' } });
  b.append(s);
  setTimeout(() => s.remove(), 650);
}

function acties() {
  zetActies([
    { ic: '▶', t: 'Nu analyseren', zoek: 'run analyse start', go: startRun },
    { ic: '⚡', t: 'Live-stroom open/dicht', zoek: 'feed gebeurtenissen sse', go: wisselFeed },
    { ic: '🌓', t: 'Thema: licht / donker wisselen', zoek: 'thema licht donker kleur', go: () => { prefs.zet('thema', document.documentElement.dataset.thema === 'licht' ? 'donker' : 'licht'); fx.ververs(); } },
    { ic: '✨', t: 'Effecten aan/uit', zoek: 'effecten sterren bliksem animatie', go: () => { prefs.zet('effecten', prefs.lees('effecten') === 'uit' ? 'aan' : 'uit'); fx.ververs(); toast('Effecten ' + prefs.lees('effecten')); } },
    { ic: '🎛️', t: 'Instellingen', zoek: 'voorkeuren', go: () => { location.hash = '#instellingen'; } },
    { ic: '🗂️', t: 'Klassieke interface', zoek: 'oud vorige klassiek', go: () => { location.href = '/klassiek'; } },
    { ic: '⌨️', t: 'Sneltoetsen', zoek: 'toetsen help', go: sneltoetsen },
  ]);
}

function serviceWorker() {
  if (!('serviceWorker' in navigator) || !window.isSecureContext) return;
  navigator.serviceWorker.register('/sw.js').catch(() => {});
  navigator.serviceWorker.addEventListener?.('message', e => { if (e.data?.type === 'alarm') import('./ui/alarm.js').then(m => m.kijkAlarm()); });
}

function start() {
  startVertaling();                 // ext65: in het Engels de catalogus ophalen en alles wat getekend wordt vertalen
  startSchil();
  acties();
  document.addEventListener('keydown', toetsen);
  document.addEventListener('pointerdown', ripple, { passive: true });
  fx.start();
  startRouter();
  sse.start();
  startAlarm();
  serviceWorker();
  // een paneel mag zich vernieuwen als het tabblad lang verborgen was (de SSE-stroom vult de rest aan)
  let weg = 0;
  document.addEventListener('visibilitychange', () => { if (document.hidden) weg = Date.now(); else if (weg && Date.now() - weg > 10 * 60000) route(); });
  store.on('offline', s => document.documentElement.classList.toggle('is-offline', !!s.offline));
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
