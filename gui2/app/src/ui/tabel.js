// ui/tabel.js — sorteerbare tabel (kolomkoppen zijn knoppen, aria-sort), rijen klikbaar met muis of Enter, en onder 700 px
// automatisch een kaartweergave. Lange lijsten: eerst `stap` rijen, daarna "toon meer".
// ext57: o.server = {sort(k, asc), meer() → rijen|null (ook als belofte: de hele lijst na het toevoegen), totaal() → n|null,
// heeftMeer() → bool}: de server sorteert en pagineert. Dan sorteert de tabel niet zelf, toont ze alle geladen rijen en staat
// "toon meer (N over)" er alleen als heeftMeer(). Zonder o.server verandert er niets.
import { h } from '../core/dom.js';

export function table(kolommen, rijen, o = {}) {
  let sorteer = o.sort ?? kolommen[0].k, op = o.asc ?? false, toon = o.stap || 60;
  const S = o.server;
  const wrap = h('div.tabel', { role: 'region', 'aria-label': o.label || 'tabel' });
  const waarde = (r, c) => c.v ? c.v(r) : r[c.k];
  const cel = (r, c) => { const x = c.f ? c.f(r) : r[c.k]; return x == null || x === '' ? '—' : x; };
  const teken = () => {
    const rs = S ? rijen : [...rijen].sort((a, b) => {
      const kol = kolommen.find(c => c.k === sorteer) || kolommen[0];
      const x = waarde(a, kol), y = waarde(b, kol);
      const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x ?? '').localeCompare(String(y ?? ''), 'nl', { numeric: true });
      return op ? c : -c;
    });
    const zicht = S ? rs : rs.slice(0, toon);
    const klik = r => o.ga ? { class: 'click', tabindex: 0, role: 'link', onclick: () => o.ga(r), onkeydown: e => { if (e.key === 'Enter') o.ga(r); } } : {};
    const kop = h('thead', h('tr', kolommen.map(c => h('th', { scope: 'col', class: (c.r ? 'r' : ''), 'aria-sort': c.k === sorteer ? (op ? 'ascending' : 'descending') : 'none' },
      c.vast ? c.l : h('button.th', { type: 'button', onclick: () => { if (sorteer === c.k) op = !op; else { sorteer = c.k; op = !!c.oplopend; } if (S) S.sort(sorteer, op); teken(); } },
        c.l, c.k === sorteer ? (op ? ' ▴' : ' ▾') : '')))));
    const tabel = h('table.tbl', { style: o.min ? { minWidth: o.min } : null }, o.caption ? h('caption.sr', o.caption) : null, kop,
      h('tbody', zicht.map(r => h('tr', klik(r), kolommen.map(c => h('td', { class: [c.r ? 'r num' : '', c.wrap ? 'wrap' : ''].join(' ') }, cel(r, c)))))));
    const kaarten = h('.cards', zicht.map(r => h('.crow', klik(r), h('b', cel(r, kolommen[0])),
      h('dl.kv', kolommen.slice(1).filter(c => !c.zonderKaart).flatMap(c => [h('dt', c.l), h('dd', cel(r, c))])))));
    const tot = S && S.totaal(), rest = S ? (tot != null ? tot - rs.length : null) : rs.length - toon;
    const verder = e => { if (!S) { toon += o.stap || 60; teken(); return; }
      e.target.disabled = true; Promise.resolve(S.meer()).then(r => { if (r) rijen = r; teken(); }, () => teken()); };
    const meer = (S ? S.heeftMeer() : rs.length > toon) ? h('.row', { style: { justifyContent: 'center', marginTop: '8px' } },
      h('button.mini', { type: 'button', onclick: verder }, rest != null && rest > 0 ? `toon meer (${rest} over)` : 'toon meer')) : null;
    wrap.replaceChildren(rijen.length ? h('.twrap', tabel) : null, rijen.length ? kaarten : h('.empty', o.leeg || 'Niets om te tonen.'), meer);
  };
  teken();
  wrap.update = nieuw => { rijen = nieuw; teken(); };
  return wrap;
}
