// panels/labels.js — ext48: labelsprint. Eén incident tegelijk zonder jouw label: ✓ terecht · ✗ vals alarm · overslaan. Zo haal je
// snel de 50 labels die de AI-analist nodig heeft om zijn kwaliteit te meten (Stappenplan › testset) en die de bijsturing gebruikt.
// Toetsen: T = terecht, V = vals alarm, S of → = overslaan. Een label is hetzelfde als op de incidentpagina (POST incident/label).
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd } from '../core/fmt.js';
import { card, hd, kpi, empty, fout, badge, prio, meter } from '../ui/kaart.js';
import { evKort, statusTag, zetFam } from '../ui/inzicht.js';
import { rich } from '../ui/entiteit.js';
import { toast } from '../ui/toast.js';

export const titel = 'Labelsprint';
const DOEL = 50;
const DAGEN = 90;

export default async function labels(params, ctx) {
  let alle = [];
  const overgeslagen = new Set();
  const laad = async () => {
    const d = await get('/api/inzicht/incidenten' + qs({ dagen: DAGEN }), { vers: true });
    alle = d.incidenten || [];
    zetFam(d.fam);
  };
  try { await laad(); } catch (e) { return h('div', hd('Labelsprint'), fout(e, () => location.reload())); }

  const kTot = kpi('gelabeld', 0, { d: `doel ${DOEL} (terecht of vals)` }), kTer = kpi('terecht', 0), kVals = kpi('vals alarm', 0),
    kRest = kpi('nog zonder label', 0, { d: `laatste ${DAGEN} dagen` });
  const voortgang = h('div', { style: { margin: '4px 0 14px' } });
  const kaartBody = h('div', { 'aria-live': 'polite' });
  let bezig = false;

  const gelabeld = () => alle.filter(i => i.label === 'terecht' || i.label === 'vals');
  const wachtrij = () => alle.filter(i => !i.label && !overgeslagen.has(i.id));

  function telling() {
    const n = gelabeld().length;
    kTot.zet(n, n >= DOEL ? 'ok' : '');
    kTer.zet(alle.filter(i => i.label === 'terecht').length, '');
    kVals.zet(alle.filter(i => i.label === 'vals').length, '');
    kRest.zet(alle.filter(i => !i.label).length, '');
    voortgang.replaceChildren(h('.row', meter(Math.round(Math.min(1, n / DOEL) * 100), n >= DOEL ? 'var(--ok)' : null),
      h('span.muted', n >= DOEL ? `✅ ${n} labels: genoeg om de kwaliteit van de analist te meten` : `${n} van ${DOEL}`)));
  }

  async function zet(i, l, knop) {
    if (bezig) return;
    bezig = true;
    knop && (knop.disabled = true);
    try {
      await post('/api/inzicht/incident/label', { id: i.id, label: l });
      i.label = l;
      vergeet();
      toast(l === 'terecht' ? '✓ Terecht' : '✗ Vals alarm', 'ok');
    } catch (e) {
      toast('Label bewaren mislukt: ' + e.message, 'err');
    } finally {
      bezig = false;
      teken();
    }
  }

  function overslaan(i) {
    overgeslagen.add(i.id);
    teken();
  }

  function teken() {
    telling();
    const rij = wachtrij();
    if (!rij.length) {
      kaartBody.replaceChildren(empty(overgeslagen.size
        ? `Alles bekeken. ${overgeslagen.size} overgeslagen — herlaad de pagina om ze opnieuw te zien.`
        : `Geen incidenten zonder label in de laatste ${DAGEN} dagen.`));
      return;
    }
    const i = rij[0];
    const knop = (l, tekst, cls, title) => h('button.btn', { type: 'button', class: cls, title, onclick: e => zet(i, l, e.currentTarget) }, tekst);
    kaartBody.replaceChildren(h('div',
      h('.row', { style: { alignItems: 'flex-start', gap: '14px', flexWrap: 'wrap' } },
        prio(i.prio, i.ernst, i.vertrouwen, true),
        h('div', { style: { flex: 1, minWidth: '220px' } },
          h('.row', statusTag(i.status, i.label), h('span.tag.dim', i.id)),
          h('h3', { style: { fontSize: '16px', margin: '6px 0' } }, rich(i.titel)),
          h('.row', badge(i.ernst, i.vertrouwen, i.graad), h('span.muted', `eerst ${dagTijd(i.eerst)} · laatst ${dagTijd(i.laatst)}`)),
          h('div', { style: { margin: '8px 0' } }, h('span.muted', 'Gebaseerd op: '), i.bewijs_kort ? evKort(i.bewijs_kort) : '–'),
          h('a.mini', { href: '#incident/' + i.id }, 'Volledig incident bekijken ›'))),
      h('.row', { style: { marginTop: '14px', gap: '10px' } },
        knop('terecht', '✓ Terecht (T)', '', 'Echt een probleem: onthouden voor dit patroon'),
        knop('vals', '✗ Vals alarm (V)', 'alt', 'Onterecht: hetzelfde patroon later lager inschatten'),
        h('button.btn.alt', { type: 'button', title: 'Weet ik niet: later', onclick: () => overslaan(i) }, 'Overslaan (S)')),
      h('p.dim', { style: { margin: '10px 0 0', fontSize: 'max(11.5px,var(--klein))' } }, `nog ${rij.length} in de rij`)));
  }

  const toetsen = e => {
    if (!document.body.contains(kaartBody)) { document.removeEventListener('keydown', toetsen); return; }
    if (e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    const i = wachtrij()[0];
    if (!i) return;
    const k = e.key.toLowerCase();
    if (k === 't') { e.preventDefault(); zet(i, 'terecht'); }
    else if (k === 'v') { e.preventDefault(); zet(i, 'vals'); }
    else if (k === 's' || k === 'arrowright') { e.preventDefault(); overslaan(i); }
  };
  document.addEventListener('keydown', toetsen);
  ctx?.opruimen?.push(() => document.removeEventListener('keydown', toetsen));

  teken();
  return h('div',
    hd('Labelsprint', 'Eén incident tegelijk: terecht of vals alarm. Met 50 labels kan de AI-analist zijn kwaliteit meten en kan de bijsturing leren.'),
    h('.kpis', kTot, kTer, kVals, kRest),
    voortgang,
    card('label dit incident', kaartBody, { cls: 's12' }));
}
