// ui/grafiek.js — SVG-grafieken in de thema-tokens: sparkline, staven, gestapelde staven, lijn, horizontale staven, heatmap (7×24),
// meter, spreiding (ernst × vertrouwen), aanvalsgraaf (kolommen uit incident.graaf, rode paden geanimeerd) en een donut.
// Tooltip via één gedeeld element (#tip); elke grafiek heeft role=img + aria-label (en een tekstalternatief waar zinvol).
import { h, svg, esc } from '../core/dom.js';
import { notatie } from '../core/fmt.js';

export const REEKS = ['var(--c1)', 'var(--c2)', 'var(--c3)', 'var(--c4)', 'var(--c5)', 'var(--c6)'];
const tipEl = () => document.getElementById('tip');
export function toonTip(e, html) {
  const t = tipEl(); if (!t) return;
  t.innerHTML = html; t.style.display = 'block'; verplaats(e);
}
function verplaats(e) {
  const t = tipEl(); if (!t) return;
  const w = t.offsetWidth, hh = t.offsetHeight;
  let x = e.clientX + 14, y = e.clientY + 14;
  if (x + w > innerWidth - 8) x = e.clientX - w - 10;
  if (y + hh > innerHeight - 8) y = e.clientY - hh - 10;
  t.style.left = x + 'px'; t.style.top = y + 'px';
}
export const verbergTip = () => { const t = tipEl(); if (t) t.style.display = 'none'; };
const tip = (el, html) => { el.addEventListener('pointermove', e => toonTip(e, typeof html === 'function' ? html() : html)); el.addEventListener('pointerleave', verbergTip); return el; };
const nl = v => (typeof v === 'number' ? v.toLocaleString(notatie(), { maximumFractionDigits: 1 }) : esc(v));

export function sparkline(waarden, o = {}) {
  const vals = (waarden || []).map(Number).filter(v => isFinite(v));
  const W = o.w || 120, H = o.h || 32, p = 2;
  if (vals.length < 2) return svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, width: W, height: H, 'aria-hidden': 'true' });
  const mn = o.min ?? Math.min(...vals), mx = o.max ?? Math.max(...vals);
  const sx = i => p + i * (W - 2 * p) / (vals.length - 1), sy = v => H - p - (mx === mn ? (H - 2 * p) / 2 : (v - mn) / (mx - mn) * (H - 2 * p));
  const d = vals.map((v, i) => (i ? 'L' : 'M') + sx(i).toFixed(1) + ' ' + sy(v).toFixed(1)).join(' ');
  const col = o.col || 'var(--acc)';
  return svg('svg', { class: 'chart spark', viewBox: `0 0 ${W} ${H}`, width: o.vol ? null : W, height: o.vol ? null : H, preserveAspectRatio: 'none', role: 'img', 'aria-label': o.label || `verloop: ${vals.join(', ')}` },
    svg('path', { d: d + ` L${sx(vals.length - 1).toFixed(1)} ${H} L${sx(0)} ${H} Z`, fill: col, opacity: .12 }),
    svg('path', { class: 'lijn-teken', d, fill: 'none', stroke: col, 'stroke-width': 1.6, 'stroke-linejoin': 'round', 'vector-effect': 'non-scaling-stroke' }),
    svg('circle', { cx: sx(vals.length - 1), cy: sy(vals[vals.length - 1]), r: 2.6, fill: col }));
}

export function bars(waarden, labels, o = {}) {
  const W = o.w || 600, H = o.h || 150, L = 30, B = 22, T = 8;
  const mx = Math.max(1, ...waarden), bw = (W - L - 6) / Math.max(1, waarden.length);
  const g = svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': o.label || 'staafdiagram' });
  [0, .5, 1].forEach(f => { const y = T + (H - T - B) * (1 - f); g.append(svg('line', { class: 'gl', x1: L, x2: W - 4, y1: y, y2: y }), svg('text', { x: L - 6, y: y + 3, 'text-anchor': 'end' }, nl(Math.round(mx * f)))); });
  waarden.forEach((v, i) => {
    const hh = v / mx * (H - T - B), x = L + i * bw;
    const r = svg('rect', { class: 'staaf', x: x + 2, y: H - B - hh, width: Math.max(1, bw - 4), height: Math.max(0, hh), fill: typeof o.col === 'function' ? o.col(v, i) : o.col || 'var(--c1)', rx: 2, style: `--i:${i}` });
    tip(r, `<b>${esc(labels[i])}</b><br>${nl(v)}${o.eenheid ? ' ' + esc(o.eenheid) : ''}`);
    g.append(r);
    if (waarden.length <= 14 || i % Math.ceil(waarden.length / 12) === 0) g.append(svg('text', { x: x + bw / 2, y: H - 6, 'text-anchor': 'middle' }, labels[i]));
  });
  return g;
}

export function stackedBars(rijen, sleutels, labels, o = {}) {
  const W = o.w || 640, H = o.h || 170, L = 30, B = 22, T = 8;
  const tot = rijen.map(r => sleutels.reduce((s, k) => s + (r[k] || 0), 0));
  const mx = Math.max(1, ...tot), bw = (W - L - 6) / Math.max(1, rijen.length);
  const g = svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': o.label || 'gestapeld staafdiagram' });
  [0, .5, 1].forEach(f => { const y = T + (H - T - B) * (1 - f); g.append(svg('line', { class: 'gl', x1: L, x2: W - 4, y1: y, y2: y }), svg('text', { x: L - 6, y: y + 3, 'text-anchor': 'end' }, nl(Math.round(mx * f)))); });
  rijen.forEach((r, i) => {
    let y = H - B; const x = L + i * bw;
    sleutels.forEach((k, j) => { const hh = (r[k] || 0) / mx * (H - T - B); if (hh > 0) { g.append(svg('rect', { class: 'staaf', x: x + 1, y: y - hh, width: Math.max(1, bw - 3), height: Math.max(0, hh - 1), fill: REEKS[j % 6], rx: 1, style: `--i:${i}` })); y -= hh; } });
    g.append(tip(svg('rect', { class: 'hit', x, y: T, width: bw, height: H - T - B }), () => `<b>${esc(o.x ? o.x(r) : i)}</b><br>` + sleutels.map((k, j) => `<span style="color:${REEKS[j % 6]}">■</span> ${esc(labels[j])}: ${nl(r[k] || 0)}`).join('<br>') + `<br>totaal ${nl(tot[i])}`));
    if (i % Math.max(1, Math.ceil(rijen.length / 8)) === 0) g.append(svg('text', { x: x + bw / 2, y: H - 6, 'text-anchor': 'middle' }, o.x ? o.x(r) : i));
  });
  return h('div', g, legenda(labels));
}

export const legenda = labels => h('.legend', labels.map((l, j) => h('span', h('i', { style: { background: REEKS[j % 6] } }), l)));

/** o.extra: [{v, col, naam}] = meer reeksen op dezelfde punten (zelfde lengte, zelfde schaal; een lijn zonder punten, in de tooltip). */
export function line(waarden, labels, o = {}) {
  const vals = waarden.map(Number), ex = (o.extra || []).map(x => ({ ...x, v: x.v.map(Number) }));
  const W = o.w || 600, H = o.h || 150, L = 30, B = 20, T = 10;
  if (vals.length < 2) return h('.empty', 'Nog te weinig meetpunten voor een verloop.');
  const alle = ex.length ? vals.concat(...ex.map(x => x.v)) : vals;
  const mn = o.min ?? Math.min(...alle), mx = o.max ?? Math.max(...alle);
  const sx = i => L + i * (W - L - 8) / (vals.length - 1), sy = v => T + (H - T - B) * (1 - (v - mn) / ((mx - mn) || 1));
  const col = o.col || 'var(--acc)';
  const g = svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': o.label || 'lijndiagram' });
  [0, .5, 1].forEach(f => { const y = T + (H - T - B) * (1 - f); g.append(svg('line', { class: 'gl', x1: L, x2: W - 4, y1: y, y2: y }), svg('text', { x: L - 6, y: y + 3, 'text-anchor': 'end' }, nl(Math.round(mn + (mx - mn) * f)))); });
  const pad = vs => vs.map((v, i) => (i ? 'L' : 'M') + sx(i).toFixed(1) + ' ' + sy(v).toFixed(1)).join(' ');
  const d = pad(vals);
  g.append(svg('path', { d: d + ` L${sx(vals.length - 1)} ${H - B} L${sx(0)} ${H - B} Z`, fill: col, opacity: .1 }), svg('path', { class: 'lijn-teken', d, fill: 'none', stroke: col, 'stroke-width': 2, 'stroke-linejoin': 'round' }));
  ex.forEach(x => g.append(svg('path', { class: 'lijn-teken', d: pad(x.v), fill: 'none', stroke: x.col, 'stroke-width': 1.6, 'stroke-linejoin': 'round' })));
  if (o.band != null) g.append(svg('line', { x1: L, x2: W - 4, y1: sy(o.band), y2: sy(o.band), stroke: 'var(--err)', 'stroke-dasharray': '3 3', opacity: .6 }));
  vals.forEach((v, i) => {
    g.append(svg('circle', { cx: sx(i), cy: sy(v), r: i === vals.length - 1 ? 3.5 : 2.5, fill: col }));
    g.append(tip(svg('rect', { class: 'hit', x: sx(i) - 10, y: T, width: 20, height: H - T - B }), `<b>${esc(labels[i])}</b><br>${o.naam ? esc(o.naam) + ': ' : ''}${nl(v)}${esc(o.eenheid || '')}` +
      ex.map(x => `<br>${esc(x.naam)}: ${nl(x.v[i])}${esc(o.eenheid || '')}`).join('')));
    if (i % Math.ceil(vals.length / 7) === 0 || i === vals.length - 1) g.append(svg('text', { x: sx(i), y: H - 5, 'text-anchor': 'middle' }, labels[i]));
  });
  return g;
}

/** rijen: [naam, waarde, kleur?, link?]; o.max = vaste schaal */
export function hbars(rijen, o = {}) {
  const mx = o.max || Math.max(1, ...rijen.map(r => Number(r[1]) || 0));          // o.max: vaste schaal (bv. 100 voor %)
  if (!rijen.length) return h('.empty', o.leeg || 'Niets om te tonen.');
  return h('div', { role: 'list' }, rijen.map((r, i) => h(r[3] ? 'a.hbar' : '.hbar', { role: 'listitem', href: r[3] || null, title: r[0] + ': ' + r[1] },
    h('span.n', r[0]), h('span.b', h('i', { style: { '--w': ((Number(r[1]) || 0) / mx * 100).toFixed(1) + '%', '--col': r[2] || 'var(--c1)', '--i': i } })),
    h('span.v.num', o.fmt ? o.fmt(r[1]) : nl(r[1])))));
}

/** matrix 7×24 (ma…zo × uur) */
export function heat(matrix, o = {}) {
  const mx = Math.max(1, ...matrix.flat());
  const DAG = ['ma', 'di', 'wo', 'do', 'vr', 'za', 'zo'];
  const g = h('.heat', { role: 'img', 'aria-label': o.label || 'activiteit per uur en dag', style: { gridTemplateColumns: '28px repeat(24,minmax(0,1fr))' } });
  g.append(h('i.lab', ''));
  for (let u = 0; u < 24; u++) g.append(h('i.lab', u % 6 === 0 ? u + 'u' : ''));
  matrix.forEach((rij, d) => {
    g.append(h('i.lab', o.dagen?.[d] || DAG[d]));
    rij.forEach((v, u) => g.append(tip(h('i', { style: { '--o': (0.06 + v / mx * .85).toFixed(2) } }), `<b>${esc(o.dagen?.[d] || DAG[d])} ${u}:00</b><br>${nl(v)} ${esc(o.eenheid || 'verbindingen')}`)));
  });
  return g;
}

export function gauge(v, o = {}) {             // v = null: nog geen waarde (grijs streepje in plaats van 0)
  const w = Number(v) || 0;
  const R = 44, cx = 52, cy = 52;
  const ang = a => [cx + R * Math.cos(Math.PI * (1 - a)), cy - R * Math.sin(Math.PI * (1 - a))];
  const boog = (a, b) => { const [x1, y1] = ang(a), [x2, y2] = ang(b); return `M${x1.toFixed(1)} ${y1.toFixed(1)} A${R} ${R} 0 0 1 ${x2.toFixed(1)} ${y2.toFixed(1)}`; };
  const goed = o.hoogIsGoed !== false;      // netwerkscore: hoog = goed; risico: hoog = slecht
  const s = goed ? 100 - w : w;
  const col = s >= 80 ? 'var(--err)' : s >= 60 ? 'var(--mid)' : s >= 40 ? 'var(--waak)' : 'var(--ok)';
  const W = o.w || 150;
  return svg('svg', { class: 'meter-svg', viewBox: '0 0 104 66', width: W, height: W * 66 / 104, role: 'img', 'aria-label': v == null ? `${o.lab || 'meter'}: geen gegevens` : `${o.lab || 'meter'}: ${Math.round(w)} van 100` },
    svg('path', { d: boog(0, 1), fill: 'none', stroke: 'var(--s2)', 'stroke-width': 9, 'stroke-linecap': 'round' }),
    v == null ? null : svg('path', { class: 'meter-boog', d: boog(0, Math.max(.01, Math.min(1, w / 100))), fill: 'none', stroke: col, 'stroke-width': 9, 'stroke-linecap': 'round', pathLength: 100 }),
    svg('text', { x: cx, y: cy - 4, 'text-anchor': 'middle', fill: 'var(--text-h)', 'font-size': '20', 'font-weight': '700' }, v == null ? '—' : String(Math.round(w))),
    svg('text', { x: cx, y: cy + 9, 'text-anchor': 'middle', fill: 'var(--muted)', 'font-size': '8.5' }, o.lab || ''));
}

/** punten: {e, v, t, col, r, href} */
export function scatter(pts, o = {}) {
  const W = o.w || 420, H = o.h || 260, L = 30, B = 26, T = 10, R = 10;
  const sx = v => L + (v / 10) * (W - L - R), sy = v => T + (H - T - B) * (1 - v / 10);
  const g = svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: pts.some(p => p.href) ? 'group' : 'img', 'aria-label': o.label || 'ernst tegenover vertrouwen' });
  g.append(svg('rect', { x: sx(8), y: T, width: W - R - sx(8), height: sy(7) - T, fill: 'var(--err)', opacity: .07 }));
  [0, 2, 4, 6, 8, 10].forEach(v => g.append(svg('line', { class: 'gl', x1: L, x2: W - R, y1: sy(v), y2: sy(v) }), svg('text', { x: L - 6, y: sy(v) + 3, 'text-anchor': 'end' }, v),
    svg('line', { class: 'gl', y1: T, y2: H - B, x1: sx(v), x2: sx(v) }), svg('text', { x: sx(v), y: H - 8, 'text-anchor': 'middle' }, v)));
  g.append(svg('text', { x: W - R, y: H - 8, 'text-anchor': 'end', fill: 'var(--muted)' }, 'ernst →'), svg('text', { x: L + 4, y: T + 10 }, 'vertrouwen ↑'),
    svg('text', { x: sx(9), y: sy(9.4), 'text-anchor': 'middle', fill: 'var(--err)', 'font-size': '9' }, 'melden'));
  pts.forEach(p => {
    const c = svg('circle', { class: 'punt', cx: sx(Math.min(10, p.e)), cy: sy(Math.min(10, p.v)), r: p.r || 6, fill: p.col || 'var(--acc)', opacity: .85, stroke: 'var(--bg-flat)', 'stroke-width': 1.5, tabindex: p.href ? 0 : null, role: p.href ? 'link' : null, 'aria-label': p.t });
    tip(c, `<b>${esc(p.t)}</b><br>ernst ${nl(p.e)} · vertrouwen ${nl(p.v)}`);
    if (p.href) { c.style.cursor = 'pointer'; c.addEventListener('click', () => { location.hash = p.href; }); c.addEventListener('keydown', e => { if (e.key === 'Enter') location.hash = p.href; }); }
    g.append(c);
  });
  return g;
}

export function donut(delen, o = {}) {      // delen: [label, waarde, kleur?]
  const tot = delen.reduce((s, d) => s + (Number(d[1]) || 0), 0) || 1;
  const R = 34, C = 2 * Math.PI * R;
  let off = 0;
  const g = svg('svg', { viewBox: '0 0 90 90', width: o.w || 110, height: o.w || 110, role: 'img', 'aria-label': o.label || delen.map(d => d[0] + ' ' + d[1]).join(', ') },
    svg('circle', { cx: 45, cy: 45, r: R, fill: 'none', stroke: 'var(--s2)', 'stroke-width': 12 }));
  delen.forEach((d, i) => {
    const l = (Number(d[1]) || 0) / tot * C;
    if (l <= 0) return;
    g.append(tip(svg('circle', { class: 'donut-deel', cx: 45, cy: 45, r: R, fill: 'none', stroke: d[2] || REEKS[i % 6], 'stroke-width': 12, 'stroke-dasharray': `${l} ${C - l}`, 'stroke-dashoffset': -off, transform: 'rotate(-90 45 45)' }), `<b>${esc(d[0])}</b><br>${nl(d[1])} (${Math.round((Number(d[1]) || 0) / tot * 100)} %)`));
    off += l;
  });
  g.append(svg('text', { x: 45, y: 49, 'text-anchor': 'middle', fill: 'var(--text-h)', 'font-size': '15', 'font-weight': '700' }, o.midden ?? nl(tot)));
  return g;
}

/** Aanvalsgraaf uit incident.graaf: {kolommen[], knopen[{id, soort, label, sub, kolom, kleur, badges[], detail[]}], lijnen[{van, naar, soort, label, kleur, gestreept}]}.
 *  Kolommen Bron · Toestel · DNS · Bestemming · Detectie & verdediging; volgorde binnen een kolom volgt de buren (minder kruisende lijnen).
 *  Lijnkleur volgt de soort (C2/upload/binnen rood, verkenning/lateraal oranje, DNS blauw, detectie paars, verdediging groen); rood loopt.
 *  Klik of Enter op een knoop: de knoop licht op, niet-verbonden lijnen worden vaag en o.klik(knoop, lijnen) toont de details. */
export const KNOOPICOON = { domein: '🌐', extern: '🌍', intern: '🖥️', detectie: '🛡️', verdediging: '🧱', activiteit: '⚡' };
const ROOD = new Set(['c2', 'exfiltratie', 'inkomend', 'uitvoering', 'impact', 'toegang']);
export const lijnKleur = l => l.kleur === 'hoog' ? 'var(--err)' : l.kleur === 'ok' ? 'var(--ok)' : ROOD.has(l.soort) ? 'var(--err)'
  : l.soort === 'lateraal' || l.soort === 'verkenning' ? 'var(--mid)' : l.soort === 'dns' ? 'var(--acc)' : l.soort === 'detectie' ? 'var(--ai)'
    : l.soort === 'verdediging' ? 'var(--ok)' : 'var(--line-h)';
export const knoopKleur = k => k === 'hoog' ? 'var(--err)' : k === 'midden' ? 'var(--mid)' : k === 'ok' ? 'var(--ok)' : k === 'detectie' ? 'var(--ai)' : k === 'laag' ? 'var(--acc)' : 'var(--line-h)';
const STIL_LABEL = /^(op de lijst|herkend|gezien|afwijking)$/i, DNS_LABEL = /^(DNS|DNS-opvragingen)$/i;
const knip = (s, n) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };

export function aanvalsgraaf(gr, o = {}) {
  const knopen = gr?.knopen || [], lijnen = gr?.lijnen || [];
  if (!knopen.length) return h('.empty', 'Geen aanvalspad (nog geen verbindingen tussen de signalen).');
  const kol = gr.kolommen || [];
  const gebruikt = [...new Set(knopen.map(n => n.kolom ?? 0))].sort((a, b) => a - b);
  const perKol = new Map(gebruikt.map(k => [k, knopen.filter(n => (n.kolom ?? 0) === k)]));
  // volgorde per kolom: gemiddelde positie van de buren (een paar rondes, zoals 🔭 Inzicht)
  const plek = () => { const m = new Map(); for (const [, ns] of perKol) ns.forEach((n, i) => m.set(n.id, i - (ns.length - 1) / 2)); return m; };
  for (const k of [3, 4, 2, 0, 3, 4]) {
    if (!perKol.has(k)) continue;
    const p = plek();
    const bary = n => { const bs = lijnen.filter(l => l.van === n.id || l.naar === n.id).map(l => p.get(l.van === n.id ? l.naar : l.van)).filter(v => v != null); return bs.length ? bs.reduce((a, b) => a + b, 0) / bs.length : p.get(n.id); };
    perKol.get(k).sort((a, b) => bary(a) - bary(b));
  }
  const NW = 176, NH = 54, kw = NW + 44, rijH = NH + 18;
  const W = Math.max(gebruikt.length * kw, 380);
  const maxRij = Math.max(...[...perKol.values()].map(x => x.length), 1);
  const H = maxRij * rijH + 40;
  const pos = new Map();
  gebruikt.forEach((k, ci) => {
    const ns = perKol.get(k), top = 30 + (H - 30 - ns.length * rijH) / 2;
    ns.forEach((n, ri) => pos.set(n.id, [ci * kw + kw / 2, top + ri * rijH + rijH / 2, ci]));
  });
  const g = svg('svg', { class: 'graph', viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': o.label || 'aanvalspad: ' + lijnen.map(l => `${l.van} → ${l.naar}`).join(', '), style: `min-width:${Math.min(W, 620)}px` });
  const kleuren = [...new Set(lijnen.map(lijnKleur))];
  g.append(svg('defs', null, kleuren.map((c, i) => svg('marker', { id: 'pijl-' + i, viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '6', markerHeight: '6', orient: 'auto-start-reverse' }, svg('path', { d: 'M0 0L10 5L0 10z', fill: c })))));
  gebruikt.forEach((k, ci) => g.append(svg('text', { class: 'kolkop', x: ci * kw + kw / 2, y: 14, 'text-anchor': 'middle' }, kol[k] || '')));
  const lijnEls = [];
  for (const l of lijnen) {
    const a = pos.get(l.van), b = pos.get(l.naar);
    if (!a || !b) continue;
    const c = lijnKleur(l), rood = c === 'var(--err)';
    let d, lx, ly;
    if (a[2] === b[2]) {                                   // binnen één kolom: lus aan de rechterkant
      const x = a[0] + NW / 2;
      d = `M${x} ${a[1]} C${x + 46} ${a[1]} ${x + 46} ${b[1]} ${x} ${b[1]}`; lx = x + 30; ly = (a[1] + b[1]) / 2;
    } else {
      const vooruit = b[2] > a[2];
      const x1 = a[0] + (vooruit ? NW / 2 : -NW / 2), x2 = b[0] + (vooruit ? -NW / 2 : NW / 2), mx = (x1 + x2) / 2;
      d = `M${x1} ${a[1]} C${mx} ${a[1]} ${mx} ${b[1]} ${x2} ${b[1]}`; lx = x2 + (vooruit ? -24 : 24); ly = b[1] - 9;
    }
    const pad = svg('path', { class: 'e' + (rood ? ' bad' : '') + (l.gestreept ? ' plan' : ''), d, stroke: c, 'stroke-width': l.kleur === 'hoog' ? 2.4 : 1.6,
      'marker-end': `url(#pijl-${kleuren.indexOf(c)})`, 'stroke-dasharray': l.gestreept && !rood ? '5 4' : null });
    const grp = svg('g', { class: 'lijn' }, pad);
    const toonLabel = l.label && l.soort !== 'lateraal' && l.soort !== 'verdediging' && !(l.soort === 'detectie' && STIL_LABEL.test(l.label)) && !(l.soort === 'dns' && DNS_LABEL.test(l.label));
    if (toonLabel) {
      const t = knip(l.label, 22), tw = t.length * 5.6 + 10;
      grp.append(svg('rect', { x: lx - tw / 2, y: ly - 8, width: tw, height: 13, rx: 6.5, fill: 'var(--bg-flat)', stroke: c, 'stroke-opacity': .5, opacity: .95 }),
        svg('text', { x: lx, y: ly + 2, 'text-anchor': 'middle', fill: rood ? 'var(--err)' : 'var(--muted)', 'font-size': '8.5' }, t));
    }
    grp.append(svg('title', null, `${l.soort || ''}${l.label ? ' · ' + l.label : ''}`));
    lijnEls.push({ l, el: grp });
    g.append(grp);
  }
  const knoopEls = new Map();
  const kies = n => {
    for (const [id, el] of knoopEls) el.classList.toggle('sel', id === n.id);
    const buur = lijnEls.filter(x => x.l.van === n.id || x.l.naar === n.id);
    for (const x of lijnEls) x.el.classList.toggle('vaag', !buur.includes(x));
    o.klik?.(n, buur.map(x => x.l));
  };
  for (const n of knopen) {
    const [x, y] = pos.get(n.id);
    const c = knoopKleur(n.kleur);
    const ic = n.soort === 'toestel' ? (o.icoon?.(n) || '💻') : KNOOPICOON[n.soort] || '•';
    const badges = (n.badges || []).slice(0, 2);
    const gr2 = svg('g', { class: 'n ' + (n.soort || ''), transform: `translate(${x - NW / 2} ${y - NH / 2})`, tabindex: 0, role: 'button', 'aria-label': `${n.label || n.id} ${n.sub || ''}` },
      svg('rect', { width: NW, height: NH, rx: 11, stroke: c, fill: c, 'fill-opacity': .09 }),
      svg('text', { x: 10, y: 21, class: 'ni' }, ic),
      svg('text', { x: 30, y: 21, class: 'nl' }, knip(n.label || n.id, 22)),
      n.sub ? svg('text', { x: 30, y: 35, class: 'ns' }, knip(n.sub, 29)) : null,
      badges.length ? svg('text', { x: NW - 8, y: 48, 'text-anchor': 'end', class: 'nb' }, badges.map(b => knip(b, 14)).join(' · ')) : null);
    tip(gr2, `<b>${esc(n.label || n.id)}</b>${n.sub ? '<br>' + esc(n.sub) : ''}${(n.badges || []).map(b => '<br>🏷 ' + esc(b)).join('')}${(n.detail || []).map(d => '<br>' + esc(d)).join('')}`);
    gr2.style.cursor = 'pointer';
    gr2.addEventListener('click', () => kies(n));
    gr2.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); kies(n); } });
    knoopEls.set(n.id, gr2);
    g.append(gr2);
  }
  const wrap = h('.graafwrap', g);
  wrap.kies = id => { const n = knopen.find(k => k.id === id); if (n) kies(n); };
  return wrap;
}
