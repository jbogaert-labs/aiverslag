// panels/blootstelling.js — 🔭 blootstelling (v2): wat is van buitenaf bereikbaar (port-forwards, WAN-regels, VPN, tunnels, UPnP,
// wat alleen Shodan ziet), hoeveel het gebruikt wordt (7 en 30 dagen, bronnen, landen), aandachtspunten per item en wat er bijkwam
// of verdween. Plus het WAN-adres volgens Shodan.
import { h } from '../core/dom.js';
import { get } from '../core/api.js';
import { dagTijd, rel, getal } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout } from '../ui/kaart.js';
import { rich } from '../ui/entiteit.js';
import { ernstTag } from '../ui/inzicht.js';

export const titel = 'Blootstelling';

export default async function blootstelling(params, ctx) {
  let d;
  try { d = await get('/api/inzicht/blootstelling', { vers: true }); } catch (e) { return h('div', hd('Blootstelling'), fout(e, () => location.reload())); }
  if (!d.items) return h('div', hd('Blootstelling'), empty('Nog geen blootstellingskaart: die wordt bij de eerste meting gemaakt.'));
  const s = d.shodan || {}, items = d.items || [], hist = d.historiek || [];
  const vlaggen = items.reduce((n, i) => n + (i.vlaggen || []).length, 0);
  return h('div',
    hd('Blootstelling', 'Wat van buitenaf bereikbaar is, hoeveel het gebruikt wordt en wat er bijkwam of verdween. "Ongebruikt" wordt pas gemeld na 14 dagen metingen.'),
    h('.kpis', { style: { marginBottom: '12px' } }, kpi('publiek bereikbaar', items.length, { cls: items.length ? 'mid' : 'ok' }), kpi('aandachtspunten', vlaggen, { cls: vlaggen ? 'mid' : 'ok' }),
      kpi('open poorten (Shodan)', s.ts ? (s.ports || []).length : '—'), kpi('kwetsbaarheden', s.ts ? (s.vulns || []).length : '—', { cls: !s.ts ? '' : (s.vulns || []).length ? 'err' : 'ok' }), kpi('meetdagen', getal(d.meetdagen, 1))),
    h('.grid',
      card('van buitenaf', h('dl.kv',
        h('dt', 'WAN-adres'), h('dd', (d.wan || []).join(', ') || '—'),
        h('dt', `Shodan (${s.ts ? rel(s.ts) : 'nooit'})`), h('dd', (s.ports || []).length ? s.ports.join(', ') : s.ts ? 'geen open poorten gezien' : 'niet gevraagd: zet INZ_SHODAN=1 om dit te zien'),
        h('dt', 'Kwetsbaarheden'), h('dd', (s.vulns || []).length ? h('span.err', rich(s.vulns.slice(0, 6).join(', '))) : s.ts ? 'geen' : '—'),
        h('dt', 'Labels'), h('dd', (s.tags || []).join(', ') || '—'), h('dt', 'Software'), h('dd', (s.cpes || []).join(', ') || '—'),
        s.fout ? [h('dt', 'Fout'), h('dd.err', s.fout)] : null),
      { cls: 's5', foot: [h('span', 'Shodan ziet je WAN-adres van buitenaf; je eigen verbindingen naar je WAN-adres (hairpin-NAT) tellen niet mee.')] }),
      card('wijzigingen', hist.length ? h('ul.tl', hist.slice(0, 12).map(x => h('li', h('span.t', dagTijd(x.ts)), h('br'), rich(x.tekst))))
        : empty((d.meetdagen || 0) < 1.5 ? 'Eerste dag: vanaf morgen zie je hier wat er bijkwam of verdween.' : 'Niets bijgekomen of verdwenen de voorbije 60 dagen.'), { cls: 's7' }),
      card(`publiek bereikbaar (${items.length})`, items.length ? h('ul.lst', items.map(i => h('li', { style: { alignItems: 'flex-start' } },
        h('.bloot-poort', h('b.hl', `${i.proto || ''}/${i.poort || '?'}`), h('small.muted', i.soort)),
        h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, '→ ', rich(i.doel || '?'), i.beschrijving ? h('span.muted', ' · ' + i.beschrijving) : null),
          h('span', `gebruik: ${getal(i.gebruik7?.flows ?? 0)} verb. (7 d) · ${getal(i.gebruik30?.flows ?? 0)} (30 d) · max. ${getal(i.gebruik7?.bronnen ?? 0)} bronnen tegelijk` +
            ((i.landen || []).length ? ' · ' + i.landen.slice(0, 6).map(l => Array.isArray(l) ? l[0] : l).join(' ') : '') + ` · Shodan: ${i.shodan ? 'ziet open' : '–'}`),
          (i.vlaggen || []).length ? h('span.row', { style: { gap: '6px', marginTop: '4px' } }, i.vlaggen.map(v => h('span', ernstTag(v.ernst), ' ', rich(v.tekst)))) : null,
          (i.slechte_bronnen || []).length ? h('span.err', '⚠️ bronnen op een dreigingslijst: ' + i.slechte_bronnen.slice(0, 5).map(b => (b && typeof b === 'object') ? [b.ip, b.lijst ? '(' + b.lijst + ')' : ''].filter(Boolean).join(' ') : String(b)).join(', ')) : null)))) : empty('Niets publiek bereikbaar.'), { cls: 's12' })));
}
