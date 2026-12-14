// panels/oorzaken.js — één oorzaak in plaats van tien meldingen (v3 root-cause): actieve oorzaken met hun gevolgen als boom,
// losse problemen, geleerde verbanden (wat samen voorkomt en wat eerst komt), eerder deze maand en de vaste afhankelijkheden.
import { h } from '../core/dom.js';
import { get } from '../core/api.js';
import { dagTijd, getal } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, meter, callout } from '../ui/kaart.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Oorzaken';

export default async function oorzaken(params, ctx) {
  let d;
  try { d = await get('/api/inzicht/oorzaken', { vers: true }); } catch (e) { return h('div', hd('Oorzaken'), fout(e, () => location.reload())); }
  const gr = d.groepen || [], los = d.los || [], vroeger = d.vroeger || [], ver = d.verbanden || [], regels = d.regels || [];
  const statusTag = s => tag(s, s === 'bevestigd' ? 'warn' : 'mid');
  const groep = o => card(o.label, h('div',
    h('.row', statusTag(o.status), tag(`vertrouwen ${getal(o.vertrouwen, 0)}/10`), h('span.muted', `verklaart ${o.n_gevolgen ?? (o.gevolgen || []).length} melding(en) · sinds ${dagTijd(o.eerst)}`)),
    h('.oorzaak-boom',
      h('.wortel', { class: o.status === 'bevestigd' ? 'bevestigd' : '' }, h('b', '⟶ ', rich(o.label)),
        o.oorzaak ? h('small', '⚑ waargenomen: ', rich(o.oorzaak.titel), (o.gevolgen || []).filter(g => g.zelf).length > 1 ? ` (+${(o.gevolgen || []).filter(g => g.zelf).length - 1} gelijkaardige melding(en))` : '')
          : h('small', 'Zelf geen melding: afgeleid omdat dit de enige verklaring is voor al deze meldingen samen.')),
      h('ul.takken', (o.gevolgen || []).filter(g => !g.zelf).map(g => h('li', h('span.dim', '↳ ' + (g.rel || 'gevolg') + ' '), h('b', rich(g.titel)), h('small.dim', [g.comp, g.node].filter(Boolean).join(' · ')))))),
    o.oplossing ? callout('ok', { style: { marginTop: '10px' } }, '🔧 ', rich(o.oplossing)) : null,
    (o.bewijs || []).length ? h('details.more', h('summary', 'Waarom deze oorzaak?'), h('ul.klein-lijst', o.bewijs.map(b => h('li', rich(b))))) : null), { cls: gr.length > 1 ? 's6' : 's12', accent: o.status === 'bevestigd' ? 'err' : 'mid' });

  return h('div',
    hd('Oorzaken', 'Eén oorzaak in plaats van tien meldingen: een afhankelijkheidsgraaf, de tijdsvolgorde en geleerde verbanden. In het verslag staan de gevolgen op laag met "↳ Gevolg van …"; de oorzaak krijgt "⟶ Oorzaak van N meldingen".'),
    h('.kpis', { style: { marginBottom: '12px' } }, kpi('actieve oorzaken', gr.length, { cls: gr.length ? 'mid' : 'ok' }), kpi('verklaarde meldingen', gr.reduce((s, o) => s + (o.n_gevolgen ?? (o.gevolgen || []).length), 0)),
      kpi('losse problemen', los.length), kpi('geleerde verbanden', ver.length), kpi('eerder deze maand', vroeger.length)),
    h('.grid',
      gr.length ? gr.map(groep) : card('🧩 oorzaken', empty('Geen storing die meerdere meldingen tegelijk verklaart.'), { cls: 's12' }),
      los.length ? card(`losse problemen (${los.length})`, h('ul.lst', los.map(o => h('li', h('.g', h('b', rich(o.label)), o.oplossing ? h('span', '→ ', rich(o.oplossing)) : null), statusTag(o.status)))), { cls: 's6' }) : null,
      card('🧠 geleerde verbanden', ver.length ? h('ul.lst', ver.slice(0, 12).map(v => h('li', h('.g', h('b', rich(v.ta)), h('span', '→ ', rich(v.tb)),
        h('span.dim', `${v.samen}× samen · ${getal(v.lift, 1)}× vaker dan toeval · ` + ((v.voor ?? 0) >= .6 ? 'de eerste komt meestal eerst' : 'beginnen meestal tegelijk'))), meter(100 * (v.sterkte || 0), 'var(--ai)'))))
        : empty('Nog geen verbanden: die groeien uit de geschiedenis van de verslagen (minstens 6 runs).'), { cls: 's6' }),
      vroeger.length ? card(`eerder deze maand (${vroeger.length})`, h('ul.lst', vroeger.map(o => h('li', h('.g', h('b', rich(o.label)), h('span', `${o.n_gevolgen ?? (o.gevolgen || []).length} melding(en) · ${dagTijd(o.eerst)} → ${dagTijd(o.ts)}`)), tag('voorbij', 'ok')))), { cls: 's6' }) : null,
      card('📐 vaste afhankelijkheden', h('details.more', h('summary', `${regels.length} regels tonen`), h('ul.lst', regels.map(r => h('li', h('.g', h('b', { style: { whiteSpace: 'normal' } }, `${r.oorzaak} → ${r.gevolg}`), h('span', r.uitleg)))))), { cls: 's6' })));
}
