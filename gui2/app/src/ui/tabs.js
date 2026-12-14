// ui/tabs.js — tabbladen met role=tablist, pijltjestoetsen, en een inhoud die pas getekend wordt als je het tabblad opent.
import { h } from '../core/dom.js';

let n = 0;
export function tabs(defs, start, opKies) {
  const id = 'tabs-' + (++n);
  let cur = defs.some(d => d[0] === start) ? start : defs[0][0];
  const balk = h('.tabs', { role: 'tablist' });
  const body = h('div', { role: 'tabpanel', id: id + '-p', tabindex: 0 });
  const knoppen = defs.map(([k, label]) => h('button', { type: 'button', role: 'tab', id: `${id}-${k}`, 'aria-controls': id + '-p', onclick: () => kies(k),
    onkeydown: e => {
      const i = defs.findIndex(d => d[0] === k);
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const j = (i + (e.key === 'ArrowRight' ? 1 : -1) + defs.length) % defs.length;
        kies(defs[j][0]); knoppen[j].focus();
      }
    } }, label));
  balk.append(...knoppen);
  async function kies(k) {
    cur = k;
    defs.forEach((d, i) => { const aan = d[0] === k; knoppen[i].classList.toggle('on', aan); knoppen[i].setAttribute('aria-selected', aan); knoppen[i].tabIndex = aan ? 0 : -1; });
    body.setAttribute('aria-labelledby', `${id}-${k}`);
    const d = defs.find(x => x[0] === k);
    body.replaceChildren(h('.empty', 'laden…'));
    try { const inhoud = await d[2](); if (cur === k) body.replaceChildren(inhoud); }
    catch (e) { if (cur === k) body.replaceChildren(h('.callout.err', '⚠ ' + (e?.message || e))); }
    opKies?.(k);
  }
  kies(cur);
  const el = h('div', balk, body);
  el.kies = kies;
  return el;
}
