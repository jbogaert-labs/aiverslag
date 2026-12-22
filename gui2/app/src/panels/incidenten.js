// panels/incidenten.js — alle incidenten (v3): één verhaal per toestel of extern adres. Open, stil (24 u niets nieuws) en
// afgehandeld; ernst × vertrouwen in één beeld; de kill-chain van wat open staat. Zoeken, periode, status; live bij elk incident.
import { h } from '../core/dom.js';
import { get, qs } from '../core/api.js';
import { card, hd, kpi, empty, fout } from '../ui/kaart.js';
import { scatter } from '../ui/grafiek.js';
import { incRij, fasen, FASEN, statusTag } from '../ui/inzicht.js';
import { dagTijd } from '../core/fmt.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Incidenten';
const keuze = { dagen: 30, status: 'alle', q: '' };

export default async function incidenten(params, ctx) {
  let d;
  const laad = async (vers = false) => (d = await get('/api/inzicht/incidenten' + qs({ dagen: keuze.dagen }), { vers }));
  try { await laad(true); } catch (e) { return h('div', hd('Incidenten'), fout(e, () => location.reload())); }

  const kOpen = kpi('open', 0, { cls: 'err' }), kHoog = kpi('hoge prioriteit', 0, { cls: 'err', d: 'prio ≥ 5,6' }), kStil = kpi('stil', 0, { d: '24 u niets nieuws' }),
    kAf = kpi('afgehandeld', 0), kLab = kpi('jouw labels', 0, { d: 'terecht · vals' });
  const lijstBody = h('div'), stilBody = h('div'), afBody = h('div'), scatBody = h('div'), keten = h('div');
  const afDet = h('details.card.cat', h('summary.cat-kop', h('span.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('b.hl', 'Afgehandeld of gesloten'), h('span.muted.af-n'), h('span.sp'), h('span.dim', 'tonen')), h('.body', afBody));
  const stilKaart = card('🔕 stil — 24 uur niets nieuws', stilBody, { cls: 's12' });

  const past = i => {
    const q = keuze.q.trim().toLowerCase();
    if (q && !`${i.titel} ${i.ent} ${i.id} ${i.claim}`.toLowerCase().includes(q)) return false;
    if (keuze.status === 'open') return i.status === 'open';
    if (keuze.status === 'stil') return i.status === 'stil';
    if (keuze.status === 'af') return !['open', 'stil'].includes(i.status);
    if (keuze.status === 'hoog') return (i.prio || 0) >= 5.6;
    return true;
  };

  function teken() {
    const alle = d.incidenten || [];
    const zicht = alle.filter(past);
    const open = zicht.filter(i => i.status === 'open'), stil = zicht.filter(i => i.status === 'stil'), af = zicht.filter(i => !['open', 'stil'].includes(i.status));
    kOpen.zet(alle.filter(i => i.status === 'open').length, alle.some(i => i.status === 'open') ? 'err' : 'ok');
    const hoog = alle.filter(i => i.status === 'open' && (i.prio || 0) >= 5.6).length;
    kHoog.zet(hoog, hoog ? 'err' : 'ok');
    kStil.zet(alle.filter(i => i.status === 'stil').length, '');
    kAf.zet(alle.filter(i => !['open', 'stil'].includes(i.status)).length, '');
    kLab.zet(`${alle.filter(i => i.label === 'terecht').length} · ${alle.filter(i => i.label === 'vals').length}`);
    lijstBody.replaceChildren(open.length ? h('ul.lst', open.map(i => incRij(i))) : empty(keuze.q || keuze.status !== 'alle' ? 'Geen open incidenten voor deze filter.' : '✅ Geen open incidenten: geen toestel toont een samenhangend aanvalspatroon.'));
    stilBody.replaceChildren(stil.length ? h('ul.lst', stil.map(i => incRij(i))) : empty('Geen stille incidenten.'));
    stilKaart.hidden = !stil.length;
    afBody.replaceChildren(af.length ? h('ul.lst', af.map(i => incRij(i, true))) : empty('Niets afgehandeld in deze periode.'));
    afDet.querySelector('.af-n').textContent = `(${af.length})`;
    afDet.hidden = !af.length && keuze.status !== 'af';
    const pts = zicht.map(i => ({ e: i.ernst || 0, v: i.vertrouwen || 0, t: i.titel, href: '#incident/' + i.id, r: i.status === 'open' ? 7 : 5,
      col: i.status === 'open' ? ((i.prio || 0) >= 5.6 ? 'var(--err)' : (i.prio || 0) >= 2.5 ? 'var(--mid)' : 'var(--c1)') : 'var(--dim)' }));
    scatBody.replaceChildren(pts.length ? scatter(pts, { w: 420, h: 250, label: 'incidenten: ernst tegenover vertrouwen' }) : empty('Geen incidenten in deze periode.'),
      h('.muted', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '6px' } }, 'Prioriteit = ernst × vertrouwen ÷ 10. Rood vlak = ernstig én bewezen (ernst ≥ 8, vertrouwen ≥ 7). Klik een punt om het incident te openen.'));
    keten.replaceChildren(open.length ? h('div', open.slice(0, 12).map(i => h('a.keten-rij', { href: '#incident/' + i.id },
      h('.ih', h('b', rich(i.titel)), statusTag(i.status, i.label), h('span.muted', dagTijd(i.laatst))), fasen(i.fasen, true)))) : empty('Niets open.'));
  }

  const zoek = h('input.inp', { type: 'search', placeholder: 'Zoek op titel, IP of soort…', value: keuze.q, 'aria-label': 'Incidenten zoeken', oninput: e => { keuze.q = e.target.value; teken(); } });
  const statusKn = [['alle', 'Alle'], ['open', 'Open'], ['hoog', 'Hoge prio'], ['stil', 'Stil'], ['af', 'Afgehandeld']].map(([k, l]) =>
    h('button.mini', { type: 'button', class: keuze.status === k ? 'on' : '', 'aria-pressed': String(keuze.status === k), onclick: e => {
      keuze.status = k; statusKn.forEach(b => { b.classList.toggle('on', b === e.currentTarget); b.setAttribute('aria-pressed', String(b === e.currentTarget)); }); teken();
    } }, l));
  const periode = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Periode', onchange: async e => { keuze.dagen = +e.target.value; try { await laad(true); teken(); } catch (x) { lijstBody.replaceChildren(fout(x)); } } },
    [[7, '7 dagen'], [30, '30 dagen'], [90, '90 dagen']].map(([v, l]) => h('option', { value: v, selected: keuze.dagen === v }, l)));

  let t = null;
  const live = () => { clearTimeout(t); t = setTimeout(async () => { if (!ctx.actueel()) return; try { await laad(true); teken(); } catch { /* */ } }, 1500); };
  ctx.op('incident', live);
  ctx.opruimen.push(() => clearTimeout(t));
  teken();

  return h('div',
    hd('Incidenten', 'Eén verhaal per toestel of extern adres: fasen, tijdlijn, aanvalspad, bewijs en wat je kunt doen. Markeer terecht of vals alarm: bij hetzelfde patroon weegt dat later mee.',
      h('.row', periode)),
    h('.kpis', { style: { marginBottom: '12px' } }, kOpen, kHoog, kStil, kAf, kLab),
    h('.row', { style: { marginBottom: '12px' } }, h('div', { style: { flex: 1, minWidth: '200px' } }, zoek), h('.row', { role: 'group', 'aria-label': 'Status' }, statusKn)),
    h('.grid',
      card('🚨 open incidenten', lijstBody, { cls: 's7', foot: [h('span', 'gesorteerd op prioriteit · klik voor het hele verhaal')] }),
      card('ernst × vertrouwen', scatBody, { cls: 's5' }),
      stilKaart,
      h('.s12', afDet),
      card('kill-chain · open incidenten', keten, { cls: 's12' }),
      card('hoe een incident ontstaat', h('div',
        h('p', { style: { margin: '0 0 8px', fontSize: '12.5px', lineHeight: 1.6 } }, 'Signalen van het verslag, de patroonherkenning en de metingen worden per toestel (of extern adres) samengebracht als ze in tijd en inhoud bij elkaar horen. Elk signaal krijgt een fase in de aanvalsketen; het bewijs telt één stem per onafhankelijke bronfamilie. ',
          h('b', 'Prioriteit = ernst × vertrouwen ÷ 10.'), ' Markeer een incident als terecht of vals alarm: bij hetzelfde patroon weegt dat later mee.'),
        h('.legend', FASEN.map(([, ic, n]) => h('span', ic + ' ' + n)))), { cls: 's12' })));
}
