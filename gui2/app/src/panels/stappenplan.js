// panels/stappenplan.js — 🗺️ Stappenplan V5 met de LIVE stand (ext47; vroeger een vaste lijst die alles op "klaar" zette). Per fase:
// gebouwd, op de server (welke build van de installer) en wat er nog open staat — gemeten op de server zelf (export gemaakt?
// bijsturing toegepast? bronnen in orde? labels? hosts gekoppeld? switch en controller gelezen? app verbonden?). Wat alleen jij
// kunt nagaan (testalarm met het scherm uit, na een herstart van de gsm …) vink je hier af: een gewone schrijfactie, gelogd.
import { h } from '../core/dom.js';
import { get, post, vergeet } from '../core/api.js';
import { card, hd, tag, fout } from '../ui/kaart.js';
import { hbars } from '../ui/grafiek.js';
import { toast } from '../ui/toast.js';

export const titel = 'Stappenplan';
const STAND = { ok: ['✓', 'ok', 'in orde'], open: ['○', '', 'open'], let_op: ['!', 'warn', 'let op'], onbekend: ['?', 'mid', 'onbekend'], nvt: ['–', '', 'n.v.t.'] };
const FASE = { klaar: ['klaar', 'ok'], 'op de server': ['op de server', 'acc'], 'niet op de server': ['niet op de server', 'mid'] };
const NA_V5 = ['N', 'O', 'P', 'Q', 'R'];              // ext48 … ext52
const soort = f => f.id === 'D' ? 'doorlopend' : NA_V5.includes(f.id) ? 'na V5' : 'fase ' + f.id;

export default async function stappenplan() {
  let S;
  const wrap = h('div');
  const laad = async () => { S = await get('/api/inzicht/stappenplan', { vers: true, timeout: 45000 }); };
  try { await laad(); } catch (e) { return h('div', hd('Stappenplan V5'), fout(e, () => location.reload())); }

  async function vink(c, aan, knop) {
    knop.disabled = true;
    try { await post('/api/inzicht/stappenplan/vink', { id: c.id, aan }); vergeet(); await laad(); teken(); toast(aan ? 'Afgevinkt: ' + c.tekst : 'Weer open: ' + c.tekst, 'ok'); }
    catch (e) { toast(e.message, 'err'); knop.disabled = false; }
  }

  function controle(c) {
    const [ic, cls, label] = STAND[c.stand] || ['?', 'mid', c.stand];
    return h('li', { class: c.stand, 'data-id': c.id },
      h('span.ic', { class: cls ? 'tag ' + cls : '', title: label, 'aria-label': label }, ic),
      h('.g', h('b', c.tekst), c.detail ? h('span', c.detail) : null),
      c.handmatig ? h('button.mini', { type: 'button', onclick: e => vink(c, c.stand !== 'ok', e.currentTarget) }, c.stand === 'ok' ? '↺ weer open' : '✓ afvinken') : null,
      c.link ? h('a.mini', { href: c.link }, 'open ↗') : null);
  }

  function teken() {
    const fasen = S.fasen || [];
    const balken = fasen.map(f => {
      const n = f.controles.length || 1, ok = f.tellers.ok + f.tellers.nvt;
      return [soort(f) + ' ' + f.naam, Math.round(100 * ok / n), f.status === 'klaar' ? 'var(--ok)' : f.tellers.let_op ? 'var(--mid)' : 'var(--acc)'];
    });
    wrap.replaceChildren(
      hd('Stappenplan V5', 'Wat gebouwd is, wat op de server staat en wat er nog open staat — live gemeten. Wat alleen jij kunt nagaan, vink je hier af.',
        tag(S.samenvatting || '', S.open ? 'mid' : 'ok'), h('button.btn.sm', { type: 'button', onclick: async () => { try { vergeet(); await laad(); teken(); } catch (e) { toast(e.message, 'err'); } } }, '↻ Vernieuwen')),
      h('.grid',
        card('voortgang per fase (% van de punten in orde)', h('div', hbars(balken, { fmt: v => v + ' %', max: 100 }),
          h('.muted', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '8px' } }, 'Volgorde van bouwen: 0 → 1 → 3 → 2 → 4 → 5 en 6 (samen) → doorlopend · volledige tekst: claude/aiverslag-v5-plan.md')), { cls: 's12' }),
        fasen.map(f => {
          const [fl, fc] = FASE[f.status] || [f.status, ''];
          const m = f.manifest;
          return card(soort(f) + ' · ' + f.naam + ' (ext' + f.ext + ')', h('div',
            h('.row', tag(fl, fc), m ? tag('build ' + (m.versie || '?') + ' · ' + (m.gebouwd || '?'), '') : tag('installer nog niet gedraaid', 'mid'),
              f.tellers.open + f.tellers.let_op ? tag((f.tellers.open + f.tellers.let_op) + ' open', f.tellers.let_op ? 'mid' : '') : tag('niets open', 'ok')),
            h('ul.stap-c', f.controles.map(controle)),
            h('details', { style: { marginTop: '6px' } }, h('summary.muted', { style: { fontSize: 'max(11.5px,var(--klein))', cursor: 'pointer' } }, 'wat erin zit (gebouwd)'),
              h('ul.lst', f.punten.map(p => h('li', h('.g', h('span', p))))))), { cls: f.id === 'D' || NA_V5.includes(f.id) ? 's12' : 's6' });
        })));
  }
  teken();
  return wrap;
}
