// ui/alarm.js — noodmelding (zoals de klassieke interface, ext17 + ext25): alertdialog met alle open alarmen, de eenmalige
// actieknoppen (🚧 quarantaine, ⛔ blokkeer) die bij het alarm horen, alarmgeluid (sirene, piep of gong, volume per toestel),
// knipperende paginatitel, "Gezien" (POST /api/push/ack), "Geluid stil" en "Later". Nieuwe alarmen komen via de SSE-stroom;
// zonder stroom wordt elke 30 s gekeken (en bij terugkeer naar het tabblad).
import { h, $ } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { store } from '../core/store.js';
import { openLaag, sluitLaag } from './laag.js';
import { toast } from './toast.js';
import { flits, schud } from '../core/fx.js';
import * as prefs from '../core/prefs.js';
import { dagTijd } from '../core/fmt.js';
import { vt } from '../core/vertaal.js';

let ac = null, master = null, lusT = null, stopT = null, titelT = null, getoond = [], titel0 = '';
const noodTitel = () => vt('🚨 NOODMELDING');

function audio() {
  try {
    ac = ac || new (window.AudioContext || window.webkitAudioContext)();
    if (ac.state === 'suspended') ac.resume().catch(() => {});
    return ac;
  } catch { return null; }
}
addEventListener('pointerdown', () => { if (ac?.state === 'suspended') ac.resume().catch(() => {}); }, { passive: true });
addEventListener('keydown', () => { if (ac?.state === 'suspended') ac.resume().catch(() => {}); });

function toon(soort) {
  const c = audio();
  if (!c) return 1000;
  master = c.createGain(); master.gain.value = (prefs.lees('volume') ?? .7) * .35; master.connect(c.destination);
  const t0 = c.currentTime;
  if (soort === 'piep') {
    for (let i = 0; i < 3; i++) { const o = c.createOscillator(), g = c.createGain(); o.type = 'square'; o.frequency.value = 1040; g.gain.setValueAtTime(1, t0 + i * .22); g.gain.setValueAtTime(0, t0 + i * .22 + .14); o.connect(g).connect(master); o.start(t0 + i * .22); o.stop(t0 + i * .22 + .15); }
    return 1400;
  }
  if (soort === 'gong') {
    [[196, 1], [392, .5], [588, .28], [784, .15]].forEach(([f, gw]) => { const o = c.createOscillator(), g = c.createGain(); o.type = 'sine'; o.frequency.value = f; g.gain.setValueAtTime(gw, t0); g.gain.exponentialRampToValueAtTime(.0001, t0 + 2.6); o.connect(g).connect(master); o.start(t0); o.stop(t0 + 2.7); });
    return 3200;
  }
  const o = c.createOscillator(); o.type = 'sawtooth';             // sirene: 620 → 1250 → 620 Hz in 1,2 s, twee keer
  for (let i = 0; i < 2; i++) { o.frequency.setValueAtTime(620, t0 + i * 1.2); o.frequency.linearRampToValueAtTime(1250, t0 + i * 1.2 + .6); o.frequency.linearRampToValueAtTime(620, t0 + i * 1.2 + 1.2); }
  o.connect(master); o.start(t0); o.stop(t0 + 2.4);
  return 2600;
}

/** Alarmgeluid voor `sec` seconden (herhaald), als dat op dit toestel aan staat. */
export function speelAlarm(sec = 10) {
  stopAlarm();
  if (prefs.lees('geluid_aan') === false) return;
  const soort = prefs.lees('geluidSoort') || 'sirene';
  const tot = Date.now() + sec * 1000;
  const lus = () => { if (Date.now() > tot) return; const ms = toon(soort); lusT = setTimeout(lus, ms); };
  lus();
  stopT = setTimeout(stopAlarm, sec * 1000 + 50);
}
export function stopAlarm() {
  clearTimeout(lusT); clearTimeout(stopT); lusT = stopT = null;
  try { master?.disconnect(); } catch { /* */ }
  master = null;
}

function knipperTitel(aan) {
  clearInterval(titelT); titelT = null;
  if (document.title === noodTitel()) document.title = titel0;
  if (!aan) return;
  titelT = setInterval(() => {
    if (document.title === noodTitel()) { document.title = titel0; return; }
    titel0 = document.title;                  // telkens opnieuw: intussen kan een ander paneel geopend zijn
    document.title = noodTitel();
  }, 1000);
}

function verberg() {
  const el = $('#alarm');
  stopAlarm(); knipperTitel(false); getoond = [];
  if (el.classList.contains('on')) sluitLaag(el);
}

async function acties(lijst, vakken) {
  let rec;
  try { rec = await get('/api/acties/recent', { vers: true }); } catch { return; }
  if (!Array.isArray(rec)) return;
  lijst.forEach((a, i) => {
    const bij = rec.filter(x => Math.abs((x.ts || 0) - (a.ts || 0)) <= 180).slice(0, 2);
    vakken[i]?.replaceChildren(...bij.map(x => {
      const b = h('button.btn.sm', { type: 'button', class: x.gebruikt ? 'alt' : 'danger', disabled: !!x.gebruikt || !x.token }, x.gebruikt ? '✓ ' + (x.resultaat || x.label) : x.label);
      b.onclick = async () => {
        b.disabled = true;
        try { const r = await post('/api/actie', { token: x.token }); b.textContent = (r?.ok ? '✓ ' : '✕ ') + (r?.tekst || ''); toast(r?.tekst || 'Uitgevoerd', r?.ok ? 'ok' : 'err'); }
        catch (e) { b.textContent = '✕ ' + e.message; }
      };
      return b;
    }));
  });
}

export function toonAlarm(a, { geluid = true, voorbeeld = false } = {}) {
  const el = $('#alarm');
  const lijst = [].concat(a).filter(Boolean).sort((x, y) => (y.id || 0) - (x.id || 0));
  if (!lijst.length) { verberg(); return; }
  if (prefs.lees('popup') === false && !voorbeeld) { if (geluid) speelAlarm(10); return; }
  getoond = lijst;
  const mx = Math.max(...lijst.map(x => x.id || 0));
  const vakken = lijst.map(() => h('.row', { style: { marginTop: '6px' } }));
  const ack = async () => {
    if (!voorbeeld) {
      try { await Promise.all(lijst.filter(x => x.id).map(x => post('/api/push/ack', { id: x.id }))); toast('Gemarkeerd als gezien', 'ok'); }
      catch (e) { toast('Gezien markeren mislukt: ' + e.message, 'err'); }
    }
    verberg();
  };
  const later = () => { if (!voorbeeld) prefs.zet('p_later', mx); verberg(); };
  const tik = ac?.state === 'suspended' || !ac ? h('button.btn.sm.alt', { type: 'button', onclick: e => { audio(); speelAlarm(120); e.currentTarget.remove(); } }, '🔊 Tik hier om het alarmgeluid te horen') : null;
  el.replaceChildren(h('.card', { role: 'document' },
    h('.bar', h('.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('span.ttl', 'root@labsentry:~# ', h('b', 'noodmelding'))),
    h('.body',
      h('h2.err', { id: 'alarm-t', style: { fontSize: '19px' } }, '🚨 Noodmelding'),
      h('p', { style: { margin: '6px 0 10px' } }, 'Er is iets ernstigs gebeurd in je netwerk. Bekijk het verslag en neem actie.'),
      lijst.map((x, i) => h('.callout.err', { style: { marginBottom: '8px' } }, h('b', x.titel || 'Noodmelding'), h('br'), h('span.muted', dagTijd(x.ts) + ' — '), x.tekst || '', vakken[i])),
      h('.row', { style: { marginTop: '6px' } },
        h('button.btn', { type: 'button', onclick: ack }, '✓ Gezien'),
        h('button.btn.alt', { type: 'button', onclick: () => stopAlarm() }, '🔇 Geluid stil'),
        h('button.btn.alt', { type: 'button', onclick: later }, 'Later'),
        h('a.btn.alt', { href: '#incidenten', onclick: () => later() }, '🚨 Incidenten'),
        tik))));
  el.setAttribute('aria-labelledby', 'alarm-t');
  el.onclick = e => { if (e.target === el) later(); };
  if (!el.classList.contains('on')) openLaag(el, { focus: '.btn', onSluit: () => { stopAlarm(); knipperTitel(false); } });
  if (geluid) speelAlarm(120);
  knipperTitel(true);
  flits('rgba(229,139,139,.45)'); schud();
  if (!voorbeeld) acties(lijst, vakken);
}

export function toonVoorbeeld() {
  toonAlarm([{ id: 0, ts: Date.now() / 1000, titel: 'Voorbeeld: PCbureau belt elke minuut naar een blocklist-IP', tekst: 'Isoleer 192.168.1.50 en onderzoek het.' }], { voorbeeld: true });
}

/** Open alarmen ophalen en beslissen (zelfde regels als de klassieke pagina: nieuw = geluid; "Later" verbergt tot er een nieuwer is). */
export async function kijkAlarm() { return kijk(); }
async function kijk() {
  let d;
  try { d = await get('/api/push/alarm', { vers: true }); } catch { return; }
  const lijst = d?.alarms || [];
  if (!lijst.length) { if (getoond.length) verberg(); return; }
  const mx = Math.max(...lijst.map(x => x.id || 0));
  const gehoord = +(prefs.lees('p_heard') || 0), later = +(prefs.lees('p_later') || 0);
  const nieuw = mx > gehoord;
  prefs.zet('p_heard', mx);
  const zichtbaar = $('#alarm').classList.contains('on');
  if ((nieuw || !zichtbaar) && (nieuw || later < mx)) toonAlarm(lijst, { geluid: nieuw });
}

export async function startAlarm() {
  store.on('alarm', s => { if (s.alarm && !s.alarm.herhaald) kijk(); });
  setTimeout(kijk, 1200);
  setInterval(() => { if (!document.hidden && store.state.live !== 'live') kijk(); }, 30000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) kijk(); });
}
