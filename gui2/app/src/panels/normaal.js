// panels/normaal.js — 🧠 wat het AI-verslag geleerd heeft (ext20): regels die jij maakte met 🧠 Normaal (per item, per soort +
// toestel of overal; verbergen of altijd laag) en items die je met ✓ OK goedkeurde. Verwijder een regel als iets toch weer gemeld
// moet worden, of zet een goedgekeurd item terug.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Normaal / geleerd';
const BEREIK = { item: 'dit item', apparaat: 'soort + apparaat', soort: 'soort overal' };

export default async function normaal(params, ctx) {
  let d;
  const laad = async () => { d = await get('/api/normaal', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Normaal / geleerd'), fout(e, () => location.reload())); }
  const wortel = h('div');
  let filt = '';
  function teken() {
    const q = filt.toLowerCase();
    const rg = (d.regels || []).filter(r => !q || JSON.stringify(r).toLowerCase().includes(q)), ok = (d.goedgekeurd || []).filter(r => !q || JSON.stringify(r).toLowerCase().includes(q));
    wortel.replaceChildren(
      hd('Normaal / geleerd', 'Regels die jij maakte met 🧠 Normaal, en items die je met ✓ OK goedkeurde. Verwijder een regel als iets toch weer gemeld moet worden.'),
      h('.kpis', { style: { marginBottom: '12px' } }, kpi('regels', (d.regels || []).length), kpi('keer toegepast', (d.regels || []).reduce((s, r) => s + (r.hits || 0), 0)), kpi('goedgekeurd', (d.goedgekeurd || []).length)),
      h('.row', { style: { marginBottom: '10px' } }, h('div', { style: { flex: 1, minWidth: '200px' } }, h('input.inp', { type: 'search', placeholder: 'Zoeken in regels en goedgekeurde items…', value: filt, 'aria-label': 'Zoeken',
        oninput: e => { filt = e.target.value; const pos = e.target.selectionStart; teken(); const n = wortel.querySelector('input[type=search]'); n.focus(); n.setSelectionRange(pos, pos); } }))),
      h('.grid',
        card(`regels (${rg.length})`, rg.length ? h('ul.lst', rg.map(r => h('li', h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(r.bereik === 'item' ? r.titel : r.soort + (r.ent ? ' · ' + r.ent : ''))),
          h('span', `${BEREIK[r.bereik] || r.bereik} · ${r.actie === 'laag' ? 'ernst laag' : 'verbergen'} · ${r.hits || 0} keer toegepast${r.last_hit ? ` (laatst ${dagTijd(r.last_hit)})` : ''} · sinds ${dagTijd(r.ts)}` + (r.reden ? ` · “${r.reden}”` : '')),
          h('span.dim', (d.cats || {})[r.cat] || r.cat)),
        h('button.mini.x', { type: 'button', title: 'Regel verwijderen', 'aria-label': 'Regel verwijderen', onclick: async () => {
          if (!(await bevestig({ titel: 'regel verwijderen', tekst: 'Deze regel verwijderen? Wat ze verborg, wordt bij de volgende run weer gemeld.', api: `POST /api/normaal/weg/${r.id}`, knop: 'Verwijderen', reden: false }))) return;
          try { await post(`/api/normaal/weg/${r.id}`, {}); toast('Regel verwijderd', 'ok'); await laad(); teken(); } catch (x) { toast('Verwijderen mislukt: ' + x.message, 'err'); }
        } }, '✕')))) : empty('Nog geen regels. Gebruik 🧠 Normaal bij een item in het verslag.'), { cls: 's6' }),
        card(`goedgekeurd met ✓ OK (${ok.length})`, ok.length ? h('ul.lst', ok.map(r => h('li', h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(r.titel || r.key)), h('span', `${(d.cats || {})[r.cat] || r.cat} · ${dagTijd(r.ts)}`), h('span.dim', { style: { overflowWrap: 'anywhere' } }, r.key)),
          h('button.mini', { type: 'button', title: 'Weer laten melden', onclick: async () => {
            try { await post('/api/normaal/terug', { cat: r.cat, key: r.key }); toast('Teruggezet: wordt weer gemeld', 'ok'); await laad(); teken(); } catch (x) { toast(x.message, 'err'); }
          } }, '↺ terugzetten')))) : empty('Geen.'), { cls: 's6', foot: [h('span', 'Ook items die een "verberg"-regel opruimde en toestellen die je als "bekend" markeerde staan hier.')] })));
  }
  teken();
  return wortel;
}
