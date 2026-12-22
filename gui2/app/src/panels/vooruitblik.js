// panels/vooruitblik.js — 🔮 vooruitblik (v2): trends op de meetwaarden (Mann–Kendall, p < 0,05) met een geschatte datum waarop
// een grens bereikt wordt, herstarts van diensten en het AI-verslag zelf (duur van de runs, AI-tijd, prompts, model geladen).
import { h } from '../core/dom.js';
import { get } from '../core/api.js';
import { dagTijd, getal, duur } from '../core/fmt.js';
import { card, hd, kpi, empty, fout, tag } from '../ui/kaart.js';
import { sparkline, line } from '../ui/grafiek.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Vooruitblik';

export default async function vooruitblik(params, ctx) {
  let d;
  try { d = await get('/api/inzicht/vooruitblik', { vers: true }); } catch (e) { return h('div', hd('Vooruitblik'), fout(e, () => location.reload())); }
  const items = d.items || [];
  const dreig = items.filter(i => i.waarschuwing || (i.eta_dagen != null && i.eta_dagen <= 60)), rest = items.filter(i => !dreig.includes(i));
  const rij = i => h('li', { style: { alignItems: 'center' } }, h('.g', h('b', i.label, ' ', h('span.muted', `${getal(i.laatste, 2)} ${i.eenheid || ''}`), i.waarschuwing ? tag('let op', 'warn') : null),
    h('span', rich(i.zin || i.tekst || '')), i.eta_datum ? h('span.mid', `grens bereikt rond ${i.eta_datum} (over ${getal(i.eta_dagen, 0)} dagen)`) : null),
  (i.reeks || []).length > 1 ? sparkline(i.reeks.map(x => Array.isArray(x) ? x[1] : x), { w: 120, h: 30, col: i.waarschuwing ? 'var(--err)' : 'var(--acc)', label: i.label + ' verloop' }) : null);
  const runs = d.runs || [], ai = d.ai_run;
  return h('div',
    hd('Vooruitblik', 'Wat gaat er binnenkort mis als de trend doorzet? Een voorspelling vraagt minstens 5 dagen metingen en een duidelijke trend (Mann–Kendall, p < 0,05).'),
    h('.kpis', { style: { marginBottom: '12px' } }, kpi('grenzen in zicht', dreig.length, { cls: dreig.length ? 'mid' : 'ok' }), kpi('meetwaarden', items.length), kpi('herstarts', (d.herstarts || []).length, { cls: (d.herstarts || []).length ? 'mid' : '' }),
      kpi('laatste run', ai ? duur(ai.run_s) : '—', { d: ai ? `AI ${duur(ai.ai_s)} · ${ai.ai_calls ?? 0} oproepen` : 'nog geen run gemeten' })),
    h('.grid',
      card('wat gaat binnenkort mis?', dreig.length ? h('ul.lst', dreig.map(rij)) : h('div', empty('Geen grenzen in zicht.'), h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))', textAlign: 'center' } }, 'Een voorspelling vraagt minstens 5 dagen metingen en een duidelijke trend (Mann–Kendall, p < 0,05).')), { cls: 's7' }),
      card('herstarts', (d.herstarts || []).length ? h('ul.tl', d.herstarts.map(x => h('li', { class: 'midden' }, h('span.t', dagTijd(x.ts)), h('br'), '🔁 ', rich(x.tekst)))) : empty('Geen herstarts gezien.'), { cls: 's5' }),
      card('AI-verslag zelf', h('div',
        runs.length > 1 ? h('div', h('.muted.klein-kop', 'duur laatste runs'), line(runs.map(r => (r.v || 0) / 60), runs.map(r => dagTijd(r.ts)), { h: 120, eenheid: ' min', label: 'duur van de runs in minuten' })) : null,
        ai ? h('dl.kv', h('dt', 'Laatste run'), h('dd', `${dagTijd(ai.ts)}: ${getal(ai.run_s, 0)} s, waarvan AI ${getal(ai.ai_s, 0)} s (${ai.ai_calls ?? 0} oproepen)`),
          h('dt', 'Prompts'), h('dd', `${ai.kennis_prompts ?? 0} met vakkennis · ${ai.context_prompts ?? 0} met gemeten context`), h('dt', 'Model geladen'), h('dd', ai.keep ? `ja (${ai.keep})` : 'nee')) : empty('Nog geen run gemeten sinds de installatie.')), { cls: 's5' }),
      card('alle meetwaarden', rest.length ? h('ul.lst', rest.map(rij)) : empty('Nog geen meetwaarden.'), { cls: 's7' })));
}
