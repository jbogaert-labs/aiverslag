// panels/controle.js — ⚖️ AI-controle (v3): hoe betrouwbaar is het oordeel van de AI? Elke melding wordt getoetst aan het bewijs
// (ernst tegenover vertrouwen), bijgestelde oordelen met reden, tegenstrijdigheden en hoe ze opgelost werden, bewijsgraden, per
// soort melding, en waar jouw labels anders zijn. Labels geven (✓ terecht / ✗ vals alarm) leert het model.
import { h, svg, esc } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd, getal } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { toonTip, verbergTip } from '../ui/grafiek.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { zetFam, bewijsLijst, graadTag, GRAAD, ernstTag } from '../ui/inzicht.js';

export const titel = 'AI-controle';
const POL = { dreiging: ['dreiging', 'warn'], onschuldig: ['onschuldig', 'ok'], gemengd: ['gemengd', 'mid'] };
const STATUS = { open: ['wacht op herbeoordeling', 'mid'], opgelost: ['opgelost door het bewijs', 'ok'], herbeoordeeld: ['herbeoordeeld door de AI', 'acc'] };

function spreiding(punten) {
  const W = 560, H = 320, L = 34, B = 30, T = 10, R = 10;
  const sx = v => L + v / 10 * (W - L - R), sy = v => T + (H - T - B) * (1 - v / 10);
  const g = svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'ernst tegenover vertrouwen van alle getoetste meldingen' });
  g.append(svg('rect', { x: sx(6), y: T, width: W - R - sx(6), height: sy(6) - T, fill: 'var(--err)', opacity: .08 }), svg('rect', { x: L, y: T, width: sx(4) - L, height: sy(6) - T, fill: 'var(--mid)', opacity: .08 }),
    svg('text', { x: W - R - 4, y: T + 12, 'text-anchor': 'end', fill: 'var(--err)', 'font-size': '9' }, 'ernstig én bewezen: actie'), svg('text', { x: L + 4, y: T + 12, fill: 'var(--mid)', 'font-size': '9' }, 'ernstig maar onbewezen: nakijken'));
  [0, 2, 4, 6, 8, 10].forEach(v => g.append(svg('line', { class: 'gl', x1: L, x2: W - R, y1: sy(v), y2: sy(v) }), svg('text', { x: L - 6, y: sy(v) + 3, 'text-anchor': 'end' }, v),
    svg('line', { class: 'gl', y1: T, y2: H - B, x1: sx(v), x2: sx(v) }), svg('text', { x: sx(v), y: H - 12, 'text-anchor': 'middle' }, v)));
  g.append(svg('text', { x: W - R, y: H - 1, 'text-anchor': 'end', fill: 'var(--muted)' }, 'vertrouwen →'), svg('text', { x: L + 2, y: H - 1 }, '↑ ernst'));
  const hash = s => { let x = 0; for (const c of String(s)) x = (x * 31 + c.charCodeAt(0)) | 0; return (x % 1000) / 1000 - .5; };
  for (const p of punten) {
    const bij = p.sev_ai && p.sev_ai !== p.sev;
    const c = svg('circle', { class: 'punt', cx: sx(Math.min(10, (p.vertrouwen || 0) + hash(p.key) * .4)), cy: sy(Math.min(10, (p.ernst || 0) + hash(p.key + 'e') * .4)), r: bij ? 6.5 : 5,
      fill: p.sev === 'hoog' ? 'var(--err)' : p.sev === 'midden' ? 'var(--mid)' : 'var(--c1)', stroke: bij ? 'var(--text-h)' : 'var(--bg-flat)', 'stroke-width': bij ? 2.2 : 1.2, opacity: .9, tabindex: 0, 'aria-label': p.titel });
    c.addEventListener('pointermove', e => toonTip(e, `<b>${esc(p.titel)}</b><br>ernst ${getal(p.ernst, 1)}, vertrouwen ${getal(p.vertrouwen, 1)}<br>AI ${esc(p.sev_ai || '?')} → ${esc(p.sev || '?')}`));
    c.addEventListener('pointerleave', verbergTip);
    g.append(c);
  }
  return h('div', g, h('.legend', h('span', h('i', { style: { background: 'var(--err)' } }), 'hoog'), h('span', h('i', { style: { background: 'var(--mid)' } }), 'midden'), h('span', h('i', { style: { background: 'var(--c1)' } }), 'laag'), h('span', '◯ dikke rand = bijgesteld t.o.v. de AI')));
}

export default async function controle(params, ctx) {
  let d;
  try { d = await get('/api/inzicht/controle', { vers: true }); zetFam(d.fam); } catch (e) { return h('div', hd('AI-controle'), fout(e, () => location.reload())); }
  const r = d.run || d.timer || {};
  const conf = (d.conflicten_lijst || []).filter(c => c.status !== 'verdwenen');
  const open = conf.filter(c => c.status === 'open').length;
  const lab = d.labels || {};
  const eens = (lab.eens || 0) + (lab.oneens || 0) ? Math.round(100 * (lab.eens || 0) / ((lab.eens || 0) + (lab.oneens || 0))) : 0;
  const ord = d.oordelen || [];
  const bij = ord.filter(o => o.sev_ai && o.sev_nieuw && o.sev_ai !== o.sev_nieuw), gelijk = ord.filter(o => !(o.sev_ai && o.sev_nieuw && o.sev_ai !== o.sev_nieuw));

  const labelKnop = (o, l, t) => h('button.mini', { type: 'button', class: l === 'terecht' ? '' : 'x', onclick: async e => {
    const b = e.currentTarget; b.disabled = true;
    try { await post('/api/inzicht/item/label', { key: o.key, label: l }); toast(l === 'terecht' ? 'Bewaard als terecht' : 'Bewaard als vals alarm', 'ok'); b.classList.add('on'); }
    catch (x) { toast(x.message, 'err'); b.disabled = false; }
  } }, t);
  const oordeelRij = o => h('details.more.oordeelrij', h('summary', h('b', rich(o.titel)), ' ', o.sev_ai ? ernstTag(o.sev_ai) : null, o.sev_ai && o.sev_nieuw && o.sev_ai !== o.sev_nieuw ? [' → ', ernstTag(o.sev_nieuw)] : null,
    ' ', h('span.muted', `${o.claim_label || o.claim || ''} · E ${getal(o.ernst, 0)} · V ${getal(o.vertrouwen, 1)}`), ' ', graadTag(o.graad)),
  h('div', { style: { padding: '4px 0 8px' } }, o.regel ? h('p', { style: { margin: '0 0 4px', fontSize: '12px' } }, rich(o.regel)) : null,
    o.reden && o.reden !== 'ongewijzigd' ? h('p.muted', { style: { margin: '0 0 6px', fontSize: '12px' } }, 'Waarom: ', rich(o.reden)) : null,
    bewijsLijst(o.bewijs), h('.row', { style: { marginTop: '6px' } }, labelKnop(o, 'terecht', '✓ Terecht'), labelKnop(o, 'vals', '✗ Vals alarm'))));
  const graad = d.graad || {}, gtot = Object.values(graad).reduce((s, v) => s + v, 0) || 1;
  const reeks = d.reeks || [], rmx = Math.max(1, ...reeks.flatMap(x => [x.verlaagd || 0, x.verhoogd || 0]));

  return h('div',
    hd('AI-controle', 'Hoe betrouwbaar is het oordeel van de AI? Elke melding wordt getoetst aan het bewijs: "Ernst 9/10 · Vertrouwen 2/10" wordt dus geen alarm, "Ernst 7/10 · Vertrouwen 10/10" wel.'),
    h('.kpis', { style: { marginBottom: '12px' } },
      kpi('getoetst aan het bewijs', r.oordelen || ord.length), kpi('lager gezet', d.verlaagd_nu || 0, { d: 'te weinig bewijs' }), kpi('hoger gezet', d.verhoogd_nu || 0, { cls: d.verhoogd_nu ? 'mid' : '', d: 'sterk bewijs' }),
      kpi('"hoog" zonder bewijs', d.hoog_zonder_bewijs || 0, { cls: d.hoog_zonder_bewijs ? 'mid' : '', d: 'van de AI' }), kpi('tegenstrijdigheden', conf.length, { cls: open ? 'mid' : '', d: open + ' open' }),
      kpi('eens met jouw labels', eens + ' %', { d: `${lab.eens || 0} eens · ${lab.oneens || 0} oneens` })),
    h('.grid',
      d.bijsturing ? card('bijsturing (ext42)', h('div', h('dl.kv', h('dt', 'Actieve versie'), h('dd', h('b', d.bijsturing.versie || 'v000'), d.bijsturing.versie && d.bijsturing.versie !== 'v000' ? '' : ' (standaard)'),
        h('dt', 'Actieve wijzigingen'), h('dd', String(d.bijsturing.n || 0)), h('dt', 'Drempels'), h('dd', Object.entries(d.bijsturing.drempels || {}).map(([k, v]) => `${k} = ${v}`).join(' · ') || 'standaard')),
        h('.row', { style: { marginTop: '6px' } }, h('a.mini', { href: '#voorstellen/versies' }, 'versies en terugdraaien →'), h('a.mini', { href: '#export' }, 'nieuwe export →'))), { cls: 's12' }) : null,
      card('ernst tegenover vertrouwen', (d.punten || []).length ? spreiding(d.punten) : empty('Nog geen getoetste meldingen.'), { cls: 's7' }),
      card('bewijsgraad', h('div',
        h('.graadbalk', { role: 'img', 'aria-label': Object.entries(graad).map(([k, v]) => `${k}: ${v}`).join(', ') }, ['A', 'B', 'C', 'D'].filter(k => graad[k]).map(k => h('span', { class: 'g' + k, style: { flex: graad[k] } }, k))),
        h('ul.klein-lijst', ['A', 'B', 'C', 'D'].map(k => h('li', h('b', k), ` ${graad[k] || 0} — ${GRAAD[k]}`))),
        h('.muted.klein-kop', 'verloop (30 dagen)'),
        reeks.some(x => x.verlaagd || x.verhoogd) ? h('.duostaaf', reeks.map(x => h('span', { title: `${x.dag}: ${x.verlaagd || 0} lager, ${x.verhoogd || 0} hoger` },
          h('i.l', { style: { height: (100 * (x.verlaagd || 0) / rmx) + '%' } }), h('i.h', { style: { height: (100 * (x.verhoogd || 0) / rmx) + '%' } }))))
          : empty('Nog geen bijstellingen.'),
        h('.legend', h('span', h('i', { style: { background: 'var(--c1)' } }), 'lager gezet'), h('span', h('i', { style: { background: 'var(--err)' } }), 'hoger gezet'))), { cls: 's5' }),
      card(`⚡ tegenstrijdigheden (${conf.length})`, conf.length ? h('div', conf.map(c => {
        const zelfde = c.a?.key && c.a.key === c.b?.key;
        const kol = (x, kop) => x ? h('div.kolom', h('.muted.klein-kop', kop), zelfde && kop !== 'Zegt' ? null : h('b', rich(x.titel || '')), h('.row', { style: { margin: '4px 0' } }, x.sev ? tag('ernst ' + x.sev) : null, x.oordeel && x.oordeel !== 'neutraal' ? tag(...(POL[x.oordeel] || [x.oordeel])) : null), x.tekst ? h('p.muted', { style: { margin: 0, fontSize: '12px' } }, rich(x.tekst)) : null) : null;
        const o = c.oplossing;
        return h('.item', { class: c.status === 'open' ? 'midden' : 'laag' },
          h('.ih', h('b.err', '⚡ CONFLICT'), h('b', rich(c.label || '')), tag(...(STATUS[c.status] || [c.status])), h('span.dim', dagTijd(c.ts))),
          c.waarom ? h('.ex', rich(c.waarom)) : null,
          h('.grid', { style: { gap: '10px', marginTop: '8px' } }, h('.s6', kol(c.a, zelfde ? 'Zegt' : 'Analyse A')), h('.s6', kol(c.b, zelfde ? 'Maar' : 'Analyse B'))),
          o ? callout(o.door === 'bewijs' ? 'ok' : 'ai', { style: { marginTop: '8px' } }, h('b', o.door === 'bewijs' ? 'Het bewijs beslist: ' : 'AI-herbeoordeling: '), `${o.oordeel || ''} · ernst ${getal(o.ernst, 0)} · vertrouwen ${getal(o.vertrouwen, 1)}/10`,
            (o.bewijs || []).length ? h('div', { style: { marginTop: '4px' } }, 'Geciteerd bewijs: ', o.bewijs.map(b => h('span.ev.r', b))) : null, o.tekst ? h('p', { style: { margin: '4px 0 0' } }, rich(o.tekst)) : null,
            o.items ? h('p.muted', { style: { margin: '4px 0 0', fontSize: 'max(11.5px,var(--klein))' } }, 'Nu in het verslag: ' + Object.entries(o.items).map(([k, v]) => `${k} → ${v}`).join(' · ')) : null)
            : c.status === 'open' ? h('p.muted', { style: { fontSize: '12px', margin: '8px 0 0' } }, 'Wordt bij de volgende AI-run opnieuw beoordeeld (met verplichte verwijzing naar het bewijs).') : null);
      })) : empty('Geen tegenstrijdige oordelen gevonden.'), { cls: 's12' }),
      card(`bijgestelde oordelen (${bij.length})`, bij.length ? h('div', bij.map(oordeelRij)) : empty('De AI en het bewijs waren het overal eens.'), { cls: 's7' }),
      card('per soort melding', table([{ k: 'label', l: 'Soort', f: x => x.label || x.claim }, { k: 'n', l: 'Aantal', r: true }, { k: 'gem_vertrouwen', l: 'Gem. vertrouwen', r: true, f: x => getal(x.gem_vertrouwen, 1) },
        { k: 'bij', l: 'Bijgesteld', v: x => (x.verlaagd || 0) + (x.verhoogd || 0), f: x => h('span', x.verlaagd ? h('span.info', '↓ ' + x.verlaagd + ' ') : null, x.verhoogd ? h('span.err', '↑ ' + x.verhoogd) : null, !x.verlaagd && !x.verhoogd ? '—' : null) },
        { k: 'hoog_zonder_bewijs', l: 'Hoog zonder bewijs', r: true, f: x => x.hoog_ai ? `${x.hoog_zonder_bewijs} / ${x.hoog_ai}` : '–' }], d.claims || [], { sort: 'n', label: 'per soort', min: '520px' }), { cls: 's5' }),
      card(`ongewijzigde oordelen (${gelijk.length})`, h('details.more', h('summary', 'Tonen'), gelijk.length ? h('div', gelijk.map(oordeelRij)) : empty('Geen.')), { cls: 's6' }),
      card('waar jouw labels anders zijn', (lab.voorbeelden || []).length ? h('ul.lst', lab.voorbeelden.map(v => h('li', h('.g', h('b', h('code', v.key)), h('span', `jij ${v.label}, AI ${v.sev_ai} → ${v.sev_nieuw}`)))))
        : empty('Nog geen verschillen met jouw labels.'), { cls: 's6' })));
}
