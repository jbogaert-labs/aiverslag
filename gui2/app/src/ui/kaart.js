// ui/kaart.js — bouwstenen: kaart met titelbalk (root@labsentry:~#), KPI-tegel met tellende cijfers, badge ernst·vertrouwen·graad,
// tags, kop, sectie, leeg, skelet (laden), prio-blok, stip, meter, callout.
import { h, telOp } from '../core/dom.js';
import { niveauVan } from '../core/fmt.js';

const dots = () => h('.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i'));

export function card(titel, body, o = {}) {
  const kop = h('.bar', dots(), h('span.ttl', 'root@labsentry:~# ', h('b', titel)), h('span.sp'), o.rechts || null);
  const c = h('section.card', { class: [o.cls, o.plan ? 'plan' : '', o.accent ? 'accent-' + o.accent : ''].filter(Boolean).join(' '), 'aria-label': titel, id: o.id || null },
    kop, h('.body', { class: o.tight ? 'tight' : '' }, body), o.foot ? h('.foot', o.foot) : null);
  if (o.plan) c.append(h('span.ribbon', 'V5 · gepland'));
  return c;
}

export const hd = (titel, uitleg, ...rechts) => h('.hd', h('div', h('h2', titel), uitleg ? h('p', uitleg) : null), h('.sp'), ...rechts);

export const section = (titel, ...kids) => h('.sectie', h('.sectie-t', titel), ...kids);

export function kpi(label, waarde, o = {}) {
  const v = h('span.getal.num', String(waarde ?? '—'));
  if (typeof waarde === 'number') v.dataset.waarde = waarde;
  const el = h(o.href ? 'a.kpi' : '.kpi', { class: o.cls || '', href: o.href || null, title: o.title || null },
    h('.l', label), h('.v', v, o.klein ? h('small', o.klein) : null), o.d ? h('.d', o.d) : null, o.spark || null);
  el.zet = (nieuw, cls) => {
    if (typeof nieuw === 'number') telOp(v, nieuw); else v.textContent = String(nieuw ?? '—');
    if (cls !== undefined) { el.classList.remove('err', 'mid', 'ok'); if (cls) el.classList.add(cls); }
  };
  return el;
}

const balk = (pct, col) => h('i', { style: { '--w': Math.max(0, Math.min(100, pct)) + '%', '--col': col } });
export function badge(ernst, vertrouwen, graad) {
  const e = Number(ernst || 0), v = Number(vertrouwen || 0);
  return h('span.badge', { title: 'ernst · vertrouwen · bewijsgraad', 'aria-label': `ernst ${e} van 10, vertrouwen ${v} van 10${graad ? ', bewijsgraad ' + graad : ''}` },
    'ernst ' + fmt1(e), balk(e * 10, e >= 7 ? 'var(--err)' : e >= 4 ? 'var(--mid)' : 'var(--ok)'),
    'vertr. ' + fmt1(v), balk(v * 10, v >= 7 ? 'var(--ok)' : v >= 4 ? 'var(--mid)' : 'var(--err)'),
    graad ? h('span.graad', { class: graad }, graad) : null);
}
const fmt1 = x => Number.isInteger(x) ? String(x) : x.toFixed(1).replace('.', ',');

export const tag = (tekst, cls = '') => h('span.tag', { class: cls }, tekst);
export const dot = cls => h('span.dot', { class: cls || '', 'aria-hidden': 'true' });
export const meter = (pct, col) => h('span.meter', { style: { '--w': Math.max(0, Math.min(100, pct)) + '%', '--col': col || 'var(--acc)' }, 'aria-hidden': 'true' });
export const empty = tekst => h('.empty', tekst);
export function callout(cls, ...kids) {
  const a = kids[0] && typeof kids[0] === 'object' && !(kids[0] instanceof Node) && !Array.isArray(kids[0]) ? kids.shift() : {};
  return h('.callout', { ...a, class: [cls, a.class].filter(Boolean).join(' ') }, ...kids);
}

export function prio(waarde, ernst, vertrouwen, groot = false) {
  const n = niveauVan(ernst, vertrouwen, waarde);
  return h('.prio', { class: n + (groot ? ' groot' : ''), title: 'prioriteit = ernst × vertrouwen / 10' }, h('b', (Number(waarde) || 0).toFixed(1).replace('.', ',')), h('small', 'prio'));
}

export const graad = g => g ? h('span.graad', { class: g, title: 'bewijsgraad (A = sterk, onafhankelijke bronnen … D = zwak)' }, g) : null;

/** Laden: grijze rijen met een glans, in de vorm van een paneel (geen springende layout). */
export function skelet(titel) {
  return h('div', { 'aria-label': (titel || 'paneel') + ' wordt geladen' },
    h('.hd', h('div', h('h2.skel', { style: { width: '220px' } }, ' '), h('p.skel', { style: { width: '420px', maxWidth: '80vw' } }, ' '))),
    h('.kpis', [1, 2, 3, 4].map(() => h('.kpi.skel-blok', h('.l.skel', ' '), h('.v.skel', ' ')))),
    h('.grid', { style: { marginTop: '14px' } }, [7, 5].map(s => h('.card.s' + s, h('.body', [80, 60, 90, 40].map(w => h('.skel.regel', { style: { width: w + '%' } }, ' ')))))));
}

export function fout(e, opnieuw) {
  return h('.callout.err', { role: 'alert' }, h('b', '⚠ ' + (e?.status === 0 ? 'Geen verbinding met de server' : 'Gegevens laden mislukt')), ' — ', String(e?.message || e),
    opnieuw ? h('button.mini', { type: 'button', style: { marginLeft: '8px' }, onclick: opnieuw }, '↻ Opnieuw') : null);
}

/** Link naar de klassieke weergave (zolang een paneel daar meer kan). */
export const klassiek = (hash, tekst = 'Klassieke weergave ↗') => h('a.mini', { href: '/klassiek' + (hash ? '#' + hash : ''), title: 'Open dit in de vorige interface' }, tekst);
