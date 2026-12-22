// panels/verslag.js — het AI-verslag (v1): alle bevindingen per categorie uit de laatste run, met oordeel (ernst · vertrouwen ·
// bewijsgraad uit de 🎯-regel), onderzoek door de AI, fix (exacte API-oproep + terminal), 🧠 normaal (leert), ✓ OK en ✕.
// Bovenaan: samenvatting, fasetijden van de vorige run, dagrapport, focus voor de volgende runs en Clear all.
// Live: de SSE-stroom meldt wijzigingen (state/busy/run); alleen de items die echt veranderden worden opnieuw getekend.
import { h, midden, wacht } from '../core/dom.js';
import { get, post, vergeet } from '../core/api.js';
import { store } from '../core/store.js';
import { dagTijd, dag, rel, tijd, getal } from '../core/fmt.js';
import { card, hd, kpi, badge, tag, empty, fout, callout } from '../ui/kaart.js';
import { dialog, sluit, bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { serverTekst } from '../core/vertaal.js';
import { evKort } from '../ui/inzicht.js';
import { startRun } from '../ui/schil.js';
import * as fx from '../core/fx.js';
import * as prefs from '../core/prefs.js';

export const titel = 'Verslag';
const filter = { q: '', actie: false, hoog: false, nieuw: false };        // blijft zolang de pagina open is
const EERST = 6;                                                           // per categorie eerst zoveel items, dan "toon alle"

/** De laatste regels van de uitleg die v3 toevoegt: 🎯 oordeel, ↳ gevolg van, ⟶ oorzaak van. */
export function ontleed(uitleg) {
  const tekst = [], uit = { oordeel: null, gevolg: null, oorzaak: null };
  for (const r of String(uitleg || '').split('\n')) {
    const t = r.trim();
    if (t.startsWith('🎯 Ernst')) uit.oordeel = oordeel(t);
    else if (t.startsWith('↳ Gevolg van')) uit.gevolg = t;
    else if (t.startsWith('⟶ Oorzaak van')) uit.oorzaak = t;
    else tekst.push(r);
  }
  uit.tekst = tekst.join('\n').trim();
  return uit;
}
function oordeel(t) {
  const m = t.match(/^🎯 Ernst (\d+)\/10 · Vertrouwen (\d+)\/10 \(bewijsgraad ([A-D])\)\s*(?:—\s*)?/);
  if (!m) return { raw: t };
  let rest = t.slice(m[0].length);
  const o = { e: +m[1], v: +m[2], g: m[3], raw: t };
  const inz = rest.match(/\s*Inzicht: (\w+) → (\w+)\.\s*$/);
  if (inz) { o.van = inz[1]; o.naar = inz[2]; rest = rest.slice(0, inz.index); }
  const i = rest.indexOf('Gebaseerd op: ');
  if (i >= 0) {
    o.conclusie = rest.slice(0, i).trim();
    const na = rest.slice(i + 14), eind = na.search(/\.(\s|$)/);
    o.bewijs = (eind >= 0 ? na.slice(0, eind) : na).trim();
    o.extra = eind >= 0 ? na.slice(eind + 1).trim() : '';
  } else o.conclusie = rest.trim();
  return o;
}

const kortDuur = s => s >= 60 ? Math.round(s / 60) + 'm' : Math.round(s) + 's';

export default async function verslag(params, ctx) {
  let D, RI = {}, CTI = null, FOCUS = [];
  try {
    [D, RI, CTI, FOCUS] = await Promise.all([get('/api/state', { vers: true }), get('/api/runinfo').catch(() => ({})), get('/api/cti').catch(() => null), get('/api/focus').catch(() => [])]);
  } catch (e) { return h('div', hd('Verslag'), fout(e, () => location.reload())); }
  const dicht = prefs.lees('dicht') || {};
  const alles = new Set();
  const bezig = () => new Set([...(D.busy || []), ...(store.state.busy || [])]);
  const lokaalBezig = new Set();

  // -------------------------------------------------------------- acties op een item
  const na = (ms = 0) => setTimeout(() => { if (ctx.actueel()) herlaad(); }, ms);

  async function onderzoek(cat, it, knop) {
    knop.disabled = true; knop.textContent = '⏳ bezig…';
    try {
      await post(`/api/investigate/${cat}/${it.id}`);
      lokaalBezig.add(cat + ':' + it.id);
      toast('Onderzoek gestart: de AI bouwt een dossier (states, DNS, intel, geo)…');
      fx.vonk(...midden(knop));
    } catch (e) {
      toast(e.status === 409 ? e.message : 'Onderzoek starten mislukt: ' + e.message, 'err');
      knop.disabled = false; knop.textContent = it.ond ? '🔎 Opnieuw' : '🔎 Onderzoek';
    }
  }
  async function goedkeuren(cat, it, el) {
    const [x, y] = midden(el);
    fx.vonk(x, y); el.classList.add('zap');
    try { await post(`/api/approve/${cat}/${it.id}`); toast('Goedgekeurd: ' + it.titel.slice(0, 60), 'ok'); }
    catch (e) { el.classList.remove('zap'); toast('Goedkeuren mislukt: ' + e.message, 'err'); return; }
    na(380);
  }
  async function wis(cat, it, el) {
    const [x, y] = midden(el);
    fx.bolt(x, y); fx.flits('rgba(190,220,255,.6)');
    setTimeout(() => { el.classList.add('zap'); fx.schud(); fx.vonk(x, y); }, 170);
    try { await post(`/api/delete/${cat}/${it.id}`); }
    catch (e) { el.classList.remove('zap'); toast('Wissen mislukt: ' + e.message, 'err'); return; }
    na(520);
  }

  // -------------------------------------------------------------- tekenen (keyed: alleen wat veranderde)
  const items = new Map();          // key → {el, sig}
  const cats = new Map();           // cat → {el, lijst, kop, fout}
  const lijstEl = h('div.verslag-lijst');
  let eerste = true;

  function itemEl(cat, it, isBezig) {
    const u = ontleed(it.uitleg);
    const nieuw = Date.now() / 1000 - (it.first || 0) < 10800;
    const tr = it.pv && it.ev > it.pv ? ' ▲' : it.pv && it.ev < it.pv ? ' ▼' : '';
    const ond = h('button.mini', { type: 'button', disabled: isBezig, title: 'De AI onderzoekt dit item met extra metingen (states, DNS, dreigingsinfo)', onclick: () => onderzoek(cat, it, ond) },
      isBezig ? '⏳ bezig…' : it.ond ? '🔎 Opnieuw' : '🔎 Onderzoek');
    const el = h('article.item', { class: it.sev, dataset: { k: cat + ':' + it.id }, id: `item-${cat}-${it.id}`, 'aria-label': `${it.sev}: ${it.titel}` },
      h('.ih', h('span.sev', it.sev), h('b', rich(it.titel)),
        u.oordeel?.e != null ? badge(u.oordeel.e, u.oordeel.v, u.oordeel.g) : null,
        it.actie_nodig ? tag('actie nodig', 'warn') : tag('info'),
        it.status && it.status !== 'open' ? tag(it.status, it.status === 'fix uitgevoerd' ? 'ok' : 'mid') : null,
        nieuw ? tag('nieuw', 'acc') : null,
        u.oorzaak ? h('a.tag.mid', { href: '#oorzaken', title: u.oorzaak }, '⟶ oorzaak') : null,
        u.gevolg ? h('a.tag', { href: '#oorzaken', title: u.gevolg }, '↳ gevolg') : null,
        u.oordeel?.van ? h('span.tag.ai', { title: 'Het bewijs zette de ernst van de AI bij' }, `AI ${u.oordeel.van} → ${u.oordeel.naar}`) : null),
      u.tekst ? h('.ex', rich(u.tekst)) : null,
      it.actie ? h('.ac', '👉 ', rich(it.actie)) : null,
      u.oordeel ? h('.oordeel', u.oordeel.e != null
        ? [h('span', '🎯 ' + (u.oordeel.conclusie || '')), u.oordeel.bewijs ? h('span', ' Gebaseerd op: ', evKort(u.oordeel.bewijs)) : null, u.oordeel.extra ? h('span.dim', ' ' + u.oordeel.extra) : null]
        : rich(u.oordeel.raw)) : null,
      u.gevolg || u.oorzaak ? h('.oordeel.dim', rich(u.oorzaak || u.gevolg)) : null,
      it.ond ? h('details.more', h('summary', '🔍 Onderzoek van de AI'), h('pre', serverTekst(it.ond))) : null,
      h('.if',
        h('span', `${dagTijd(it.last)} · laatste run ${it.ev || 0}×${tr} · totaal ${it.tot || 0}× · ${it.count || 1} run${(it.count || 1) === 1 ? '' : 's'} sinds ${dag(it.first)}` +
          (it.vervalt ? ` · verdwijnt ${rel(it.vervalt)}` : '')),
        h('.bt', ond,
          it.fix ? h('button.mini', { type: 'button', onclick: () => fixDialoog(cat, it, () => na(300)) }, '🔧 Fix') : null,
          h('button.mini', { type: 'button', title: 'Vals alarm / dit is normaal: het verslag leert dit', onclick: () => normaalDialoog(cat, it, el, () => na(500)) }, '🧠 Normaal'),
          h('button.mini.g', { type: 'button', title: 'Goedkeuren: wissen en niet meer meenemen tot je alles wist', onclick: () => goedkeuren(cat, it, el) }, '✓ OK'),
          h('button.mini.x', { type: 'button', title: 'Opgelost, wissen', 'aria-label': 'Wissen: ' + it.titel, onclick: () => wis(cat, it, el) }, '✕'))));
    return el;
  }

  const past = it => {
    const q = filter.q.trim().toLowerCase();
    return (!filter.actie || it.actie_nodig) && (!filter.hoog || it.sev === 'hoog') && (!filter.nieuw || Date.now() / 1000 - (it.first || 0) < 10800) &&
      (!q || `${it.titel} ${it.uitleg} ${it.actie} ${it.ond}`.toLowerCase().includes(q));
  };
  const filterAan = () => !!(filter.q.trim() || filter.actie || filter.hoog || filter.nieuw);

  function catKaart(c) {
    let x = cats.get(c.id);
    if (!x) {
      const kop = h('summary.cat-kop');
      const lijst = h('div.cat-items');
      const el = h('details.card.cat', { dataset: { cat: c.id }, ontoggle: e => { if (filterAan()) return; dicht[c.id] = !e.target.open; prefs.zet('dicht', dicht); } }, kop, h('.body.tight', lijst));
      x = { el, kop, lijst };
      cats.set(c.id, x);
    }
    return x;
  }

  function teken() {
    const nu = bezig();
    const gezien = new Set();
    const kaarten = [];
    const fl = filterAan();
    for (const c of D.cats || []) {
      const its = (c.items || []).filter(past);
      if (fl && !its.length) continue;
      const x = catKaart(c);
      const hoog = its.filter(i => i.sev === 'hoog').length, actie = its.filter(i => i.actie_nodig).length;
      x.kop.replaceChildren(h('span.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')),
        h('b.hl', c.label), h('span.muted', `${its.length}${fl ? ' van ' + c.items.length : ''}`),
        hoog ? h('span.tag.warn', hoog + ' hoog') : null, actie ? h('span.tag.mid', actie + ' actie') : null,
        h('span.sp'), h('span.dim.cat-model', c.model ? `model ${c.model} · ${c.n_facts ?? '?'} feiten` : 'nog niet gedraaid'));
      x.el.open = fl || !dicht[c.id];
      const els = [];
      if (c.err) els.push(h('.callout.err.klein', { style: { margin: '4px 0 8px' } }, 'fouten: ' + c.err));
      if (!its.length) els.push(h('.empty', 'Geen items.'));
      const toon = alles.has(c.id) || fl ? its : its.slice(0, EERST);
      for (const it of toon) {
        const k = c.id + ':' + it.id, isB = nu.has(k);
        const sig = JSON.stringify(it) + isB;
        gezien.add(k);
        let r = items.get(k);
        if (!r || r.sig !== sig) {
          const el = itemEl(c.id, it, isB);
          if (!r && !eerste) el.classList.add('in');
          r = { el, sig };
          items.set(k, r);
        }
        els.push(r.el);
      }
      if (its.length > toon.length) els.push(h('button.mini.meer', { type: 'button', onclick: () => { alles.add(c.id); teken(); } }, `toon alle ${its.length} (${its.length - toon.length} meer)`));
      x.lijst.replaceChildren(...els);
      kaarten.push(x.el);
    }
    for (const k of [...items.keys()]) if (!gezien.has(k)) items.delete(k);
    lijstEl.replaceChildren(...(kaarten.length ? kaarten : [h('.empty', fl ? 'Geen items die aan de filter voldoen.' : 'Geen bevindingen. 🎉')]));
    tekenKpi();
    tekenMeta();
    eerste = false;
  }

  // -------------------------------------------------------------- kop, kpi's, meta, samenvatting
  const alleItems = () => (D.cats || []).flatMap(c => c.items || []);
  const kItems = kpi('bevindingen', 0, { title: 'Alle items in het verslag' });
  const kHoog = kpi('hoog', 0, { cls: 'err', title: 'Klik: alleen hoog tonen' });
  const kActie = kpi('actie nodig', 0, { cls: 'mid', title: 'Klik: alleen items met actie nodig' });
  const kNieuw = kpi('nieuw (3 u)', 0, { title: 'Klik: alleen items van de laatste 3 uur' });
  const kRun = kpi('laatste run', '—', { title: 'Wanneer de laatste volledige analyse klaar was' });
  const kpiKlik = (el, k) => { el.tabIndex = 0; el.setAttribute('role', 'button'); const f = () => { filter[k] = !filter[k]; zetFilterUI(); teken(); }; el.onclick = f; el.onkeydown = e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); f(); } }; };
  kpiKlik(kHoog, 'hoog'); kpiKlik(kActie, 'actie'); kpiKlik(kNieuw, 'nieuw');
  function tekenKpi() {
    const a = alleItems();
    kItems.zet(a.length);
    const hg = a.filter(i => i.sev === 'hoog').length, ac = a.filter(i => i.actie_nodig).length, nw = a.filter(i => Date.now() / 1000 - (i.first || 0) < 10800).length;
    kHoog.zet(hg, hg ? 'err' : 'ok'); kActie.zet(ac, ac ? 'mid' : 'ok'); kNieuw.zet(nw, '');
    kRun.zet(D.last ? tijd(+D.last) : '—');
    kRun.querySelector('.d')?.remove();
    kRun.append(h('.d', D.running || store.state.run?.bezig ? 'analyse bezig…' : D.last ? dag(+D.last) : 'nog geen run'));
    for (const [el, k] of [[kHoog, 'hoog'], [kActie, 'actie'], [kNieuw, 'nieuw']]) { el.classList.toggle('aan', filter[k]); el.setAttribute('aria-pressed', String(filter[k])); }
  }

  const metaEl = h('.muted.klein.verslag-meta');
  function tekenMeta() {
    const t = RI?.tijden || {}, f = t.fasen || {};
    const delen = [];
    if (f.totaal) {
      delen.push(h('span', 'Vorige run ', h('b.hl', kortDuur(f.totaal)), ': ' + Object.entries(f).filter(([k, v]) => k !== 'totaal' && v >= 5).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([k, v]) => k + ' ' + kortDuur(v)).join(' · ') +
        (t.werkfactor != null && t.werkfactor !== 1 ? ` · werkfactor ×${t.werkfactor} (jacht ${t.jacht?.leads ?? 0} leads, verkenning ${t.jacht?.verkenning ?? 0})`
          : t.werkfactor == null && t.rem ? ` · rem ${t.rem}/3 (jacht ${t.jacht?.leads ?? 0} leads, verkenning ${t.jacht?.verkenning ?? 0})` : '') +
        (t.verdieping && (t.verdieping.bevestigd || t.verdieping.afgezwakt || t.verdieping.onzeker || t.verdieping.verbanden)
          ? ` · tweede mening ${(t.verdieping.bevestigd || 0) + (t.verdieping.afgezwakt || 0) + (t.verdieping.onzeker || 0)} (${t.verdieping.afgezwakt || 0} afgezwakt${t.verdieping.rondgang ? ', ' + t.verdieping.rondgang + ' in de rondgang' : ''}), verbanden ${t.verdieping.verbanden || 0}` : '')));
    }
    if (CTI?.actief) delen.push(h('span', `CrowdSec CTI ${CTI.maand}/${CTI.max} deze maand (${CTI.vandaag} vandaag, ${CTI.cache} in cache)`));
    if ((t.traagst || []).length) delen.push(h('span.dim', 'traagst: ' + t.traagst.map(([c, s]) => `${c} ${kortDuur(s)}`).join(', ')));
    metaEl.replaceChildren(...delen.flatMap((d, i) => i ? [h('span.dim', ' · '), d] : [d]));
  }

  const samEl = h('div');
  const tekenSam = () => samEl.replaceChildren(D.sam ? callout('', { style: { marginBottom: '12px' } }, h('b.hl', 'Samenvatting: '), rich(D.sam)) : '');
  tekenSam();

  // -------------------------------------------------------------- dagrapport
  const dagBody = h('div');
  const dagKaart = h('details.card.cat.dagrapport', { open: prefs.lees('dicht')?.__dag === false || null, ontoggle: e => { dicht.__dag = !e.target.open; prefs.zet('dicht', dicht); } },
    h('summary.cat-kop', h('span.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('b.hl', '📅 Dagrapport'), h('span.muted.dag-datum'), h('span.sp'), h('span.dim', 'samenvatting van de dag door de AI')),
    h('.body', dagBody));
  function tekenDag() {
    const r = RI?.dagrapport || {};
    dagKaart.querySelector('.dag-datum').textContent = r.datum ? r.datum.split('-').reverse().join('/') + (r.ts ? ' · ' + tijd(r.ts) : '') : 'nog geen';
    dagBody.replaceChildren(
      r.tekst ? h('.ex', { style: { marginTop: 0 } }, rich(r.tekst)) : h('p.muted', { style: { margin: 0 } }, 'Nog geen dagrapport. Het wordt elke ochtend na de eerste run gemaakt, of nu met de knop hieronder (duurt ongeveer een minuut).'),
      h('.row', { style: { marginTop: '10px' } }, h('button.mini', { type: 'button', onclick: async e => {
        const b = e.currentTarget; b.disabled = true;
        try { await post('/api/dagrapport/nu'); toast('Dagrapport wordt gemaakt (± 1 minuut)…'); b.textContent = '⏳ wordt gemaakt…'; setTimeout(async () => { if (!ctx.actueel()) return; RI = await get('/api/runinfo', { vers: true }).catch(() => RI); tekenDag(); toast('Dagrapport bijgewerkt', 'ok'); }, 60000); }
        catch (x) { b.disabled = false; toast('Dagrapport maken mislukt: ' + x.message, 'err'); }
      } }, r.tekst ? '↻ Opnieuw maken' : '📅 Nu maken')));
  }
  tekenDag();

  // -------------------------------------------------------------- focus
  const focusBody = h('div');
  const fIn = h('input.inp', { type: 'text', maxlength: 300, placeholder: 'Waar moet de AI de komende runs op letten? bv. "nieuwe toestellen in VLAN 10"', 'aria-label': 'Nieuwe focus' });
  const fRuns = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Aantal runs' }, [3, 6, 12, 24].map(n => h('option', { value: n }, n + ' runs')));
  async function laadFocus() { try { FOCUS = await get('/api/focus', { vers: true }); } catch { /* */ } tekenFocus(); }
  const voegFocus = async () => {
    const t = fIn.value.trim();
    if (!t) { fIn.focus(); return; }
    try { await post('/api/focus', { tekst: t, runs: +fRuns.value }); fIn.value = ''; toast('Focus toegevoegd voor ' + fRuns.value + ' runs', 'ok'); fx.vonk(...midden(fIn)); laadFocus(); }
    catch (e) { toast('Focus toevoegen mislukt: ' + e.message, 'err'); }
  };
  fIn.addEventListener('keydown', e => { if (e.key === 'Enter') voegFocus(); });
  function tekenFocus() {
    focusBody.replaceChildren(
      (FOCUS || []).length ? h('.row', FOCUS.map(f => h('span.chip', f.tekst, h('span.dim', ` · nog ${f.runs_left} run${f.runs_left === 1 ? '' : 's'}`),
        h('button', { type: 'button', 'aria-label': 'Focus verwijderen: ' + f.tekst, onclick: async () => { try { await post(`/api/focus/${f.id}/delete`); laadFocus(); } catch (e) { toast(e.message, 'err'); } } }, '✕'))))
        : h('p.muted', { style: { margin: 0 } }, 'Geen focus: de AI kijkt naar alles. Een focus geeft een onderwerp extra aandacht in de volgende runs.'),
      h('.row', { style: { marginTop: '10px' } }, h('div', { style: { flex: 1, minWidth: '200px' } }, fIn), fRuns, h('button.btn.sm', { type: 'button', onclick: voegFocus }, 'Toevoegen')));
    const n = (FOCUS || []).length;
    focusKaart.querySelector('.ttl b').textContent = '🎯 focus' + (n ? ` (${n})` : '');
  }
  const focusKaart = card('🎯 focus', focusBody, { cls: 's12' });
  tekenFocus();

  // -------------------------------------------------------------- filter
  const qIn = h('input.inp', { type: 'search', placeholder: 'Filter op IP, naam of tekst…', value: filter.q, 'aria-label': 'Filter de bevindingen', oninput: e => { filter.q = e.target.value; teken(); } });
  const cA = h('input', { type: 'checkbox', checked: filter.actie, onchange: e => { filter.actie = e.target.checked; teken(); } });
  const cH = h('input', { type: 'checkbox', checked: filter.hoog, onchange: e => { filter.hoog = e.target.checked; teken(); } });
  const cN = h('input', { type: 'checkbox', checked: filter.nieuw, onchange: e => { filter.nieuw = e.target.checked; teken(); } });
  const zetFilterUI = () => { cA.checked = filter.actie; cH.checked = filter.hoog; cN.checked = filter.nieuw; };
  const alleOpen = open => { for (const c of D.cats || []) dicht[c.id] = !open; prefs.zet('dicht', dicht); teken(); };

  // -------------------------------------------------------------- live
  let herT = null, bezigVoor = bezig();
  async function herlaad() {
    clearTimeout(herT);
    herT = setTimeout(async () => {
      if (!ctx.actueel()) return;
      try { D = await get('/api/state', { vers: true }); } catch { return; }
      tekenSam(); teken();
    }, 250);
  }
  ctx.bij('v1', () => herlaad());
  ctx.bij('busy', () => {
    const nu = bezig();
    const klaar = [...bezigVoor, ...lokaalBezig].filter(k => !nu.has(k));
    if (klaar.length) { klaar.forEach(k => lokaalBezig.delete(k)); toast('Onderzoek klaar', 'ok'); herlaad(); } else teken();
    bezigVoor = nu;
  });
  let runVoor = !!store.state.run?.bezig;
  ctx.bij('run', st => {
    const b = !!st.run?.bezig;
    if (runVoor && !b) { herlaad(); get('/api/runinfo', { vers: true }).then(r => { RI = r; tekenMeta(); tekenDag(); }).catch(() => {}); }
    runVoor = b; tekenKpi();
  });
  ctx.opruimen.push(() => clearTimeout(herT));

  // naar een item springen (#verslag/<cat>/<id>, ook vanuit de live-stroom)
  const [pc, pi] = params;
  if (pc && pi) {
    requestAnimationFrame(() => {
      const it = (D.cats || []).find(c => c.id === pc)?.items?.find(x => String(x.id) === String(pi));
      if (it && !past(it)) { Object.assign(filter, { q: '', actie: false, hoog: false, nieuw: false }); qIn.value = ''; zetFilterUI(); }
      dicht[pc] = false; alles.add(pc); teken();
      const el = document.getElementById(`item-${pc}-${pi}`);
      if (el) { el.scrollIntoView({ block: 'center' }); el.classList.add('gezocht'); setTimeout(() => el.classList.remove('gezocht'), 2600); }
    });
  }

  teken();
  const runKnop = h('button.btn', { type: 'button', onclick: startRun }, '▶ Nu analyseren');
  ctx.bij('run', st => { runKnop.disabled = !!st.run?.bezig; runKnop.textContent = st.run?.bezig ? '⏳ analyse bezig…' : '▶ Nu analyseren'; });
  runKnop.disabled = !!(D.running || store.state.run?.bezig);
  if (runKnop.disabled) runKnop.textContent = '⏳ analyse bezig…';

  return h('div',
    hd('Verslag', 'Alle bevindingen per categorie uit de laatste AI-run, met oordeel (ernst · vertrouwen · bewijsgraad) en wat je kunt doen.',
      h('.row', runKnop,
        h('button.btn.alt.danger', { type: 'button', onclick: async e => {
          const [x, y] = midden(e.currentTarget);
          const r = await bevestig({ titel: 'alles wissen', tekst: 'Wis alle bevindingen, goedgekeurde items en statistiek en start meteen een nieuwe run. Dit is niet terug te draaien.', api: 'POST /api/clearall', knop: '💣 Wis alles', gevaar: true, reden: false, tweede: 'Ja, alles wissen en opnieuw analyseren' });
          if (!r) return;
          fx.explodeer(x, y, 1.6);
          for (let i = 0; i < 4; i++) setTimeout(() => fx.bolt(Math.random() * innerWidth, innerHeight * (.3 + Math.random() * .5)), i * 120);
          fx.flits('radial-gradient(circle at 50% 40%,rgba(255,150,40,.55),transparent 70%)'); fx.schud();
          try { await post('/api/clearall'); toast('Alles gewist — nieuwe analyse gestart'); store.set({ run: { ...store.state.run, bezig: true, fase: 'start', sinds: Math.floor(Date.now() / 1000) } }); }
          catch (x2) { toast('Alles wissen mislukt: ' + x2.message, 'err'); }
          na(900);
        } }, '💣 Alles wissen'),
        h('a.btn.alt', { href: '#chat' }, '💬 Chat'),
        h('a.btn.alt', { href: '#normaal', title: 'Wat het verslag geleerd heeft (🧠 Normaal en ✓ OK)' }, '🧠 Geleerd'))),
    h('.kpis', { style: { marginBottom: '12px' } }, kItems, kHoog, kActie, kNieuw, kRun),
    samEl,
    h('.row.verslag-filter', { style: { marginBottom: '8px' } },
      h('div', { style: { flex: 1, minWidth: '200px' } }, qIn),
      h('label.chk', cA, 'alleen actie nodig'), h('label.chk', cH, 'alleen hoog'), h('label.chk', cN, 'nieuw (3 u)'),
      h('button.mini', { type: 'button', onclick: () => alleOpen(true), title: 'Alle categorieën openklappen' }, '▾ alles open'),
      h('button.mini', { type: 'button', onclick: () => alleOpen(false), title: 'Alle categorieën dichtklappen' }, '▸ alles dicht')),
    h('div', { style: { marginBottom: '10px' } }, metaEl),
    lijstEl,
    h('.grid', { style: { marginTop: '14px' } }, h('.s12', dagKaart), focusKaart));
}

// ------------------------------------------------------------------ fix: exacte oproep, dan uitvoeren in een terminal
export async function fixDialoog(cat, it, klaar) {
  let f;
  try { f = await get(`/api/fix/${cat}/${it.id}`, { vers: true }); }
  catch (e) { toast('Fix niet beschikbaar (meer): ' + e.message, 'err'); return; }
  const term = h('.term', { role: 'log', 'aria-live': 'polite', hidden: true });
  const schrijf = (cls, t) => { term.append(h('span', { class: cls }, t + '\n')); term.scrollTop = term.scrollHeight; };
  const annuleer = h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer');
  const go = h('button.btn.danger', { type: 'button', disabled: !(f.call && f.can_run), onclick: async () => {
    go.disabled = true; annuleer.disabled = true; term.hidden = false; term.replaceChildren();
    schrijf('c', 'root@aiverslag:~# ' + (f.curl || '(handmatige stap)'));
    await wacht(350); schrijf('d', 'verbinden met OPNsense…');
    let t = '', goed = false;
    try { const r = await post(`/api/fix/${cat}/${it.id}/run`); t = r?.result || ''; goed = /^HTTP 2/.test(t) && !/fail|error/i.test(t); }
    catch (e) { t = e.message; }
    await wacht(250);
    t.split('\n').forEach(l => schrijf(goed ? 'o' : 'e', l));
    schrijf('d', goed ? '# klaar' : '# mislukt');
    const [x, y] = midden(go);
    if (goed) { for (let i = 0; i < 3; i++) setTimeout(() => fx.bolt(x + (Math.random() - .5) * 80, y), i * 140); setTimeout(() => { fx.vonk(x, y); fx.schud(); }, 200); toast('Fix uitgevoerd', 'ok'); }
    else { fx.flits('rgba(229,139,139,.45)'); toast('Fix mislukt — zie de uitvoer', 'err'); }
    annuleer.disabled = false; annuleer.textContent = 'Sluiten';
    klaar?.();
  } }, '⚡ Uitvoeren');
  dialog('fix · ' + String(it.titel).slice(0, 48), h('div',
    h('p.hl', { style: { margin: '0 0 8px', fontWeight: 600 } }, rich(f.titel || it.titel)),
    h('dl.kv', h('dt', 'Soort'), h('dd', f.soort || '—'), f.waarom ? [h('dt', 'Waarom'), h('dd', rich(f.waarom))] : null),
    h('.muted.klein-kop', 'Commando'), h('pre', f.curl || '(geen commando, handmatige stap)'),
    h('.muted.klein-kop', 'API-oproep'), h('pre', f.call ? JSON.stringify(f.call, null, 2) : 'Geen automatische API-call.'),
    f.note ? h('p.muted', { style: { fontSize: '12px' } }, f.note) : null,
    f.call && !f.can_run ? h('.callout.mid', { style: { marginTop: '8px' } }, 'Geen schrijf-key ingesteld in /etc/aiverslag.env (OPN_WKEY/OPN_WSECRET): uitvoeren via de knop kan niet. Je kunt het commando hierboven zelf uitvoeren.') : null,
    term,
    h('.row', { style: { justifyContent: 'flex-end', marginTop: '12px' } }, annuleer, f.call ? go : null)), { focus: '.btn.alt' });
}

// ------------------------------------------------------------------ 🧠 dit is normaal (ext20)
export async function normaalDialoog(cat, it, el, klaar) {
  const body = h('div', h('.empty', 'laden…'));
  dialog('🧠 dit is normaal', body, { smal: true });
  let j;
  try { j = await get(`/api/normaal/opties/${cat}/${it.id}`, { vers: true }); }
  catch (e) { body.replaceChildren(h('.callout.err', e.message || 'Mislukt')); return; }
  let keuze = 0;
  const opts = (j.opties || []).map((o, i) => h('label.optie', h('input', { type: 'radio', name: 'nbereik', checked: i === 0, onchange: () => { keuze = i; } }),
    h('span', o.label, h('small', o.uitleg))));
  const reden = h('input.inp#dlg-nreden', { type: 'text', maxlength: 200, placeholder: 'Waarom is dit normaal? bv. "eigen RustDesk-server", "printer met vaste DNS", "Plex-cluster"' });
  const actie = h('select.inp', h('option', { value: 'verberg' }, 'Verbergen: niet meer tonen of melden'), h('option', { value: 'laag' }, 'Wel tonen, maar altijd als laag en zonder actie'));
  const msg = h('span.muted', { role: 'status', style: { fontSize: '12px' } });
  const knop = h('button.btn', { type: 'button', onclick: async () => {
    const o = j.opties[keuze];
    knop.disabled = true; msg.textContent = 'opslaan…';
    try {
      const r = await post(`/api/normaal/${cat}/${it.id}`, { bereik: o.bereik, ent: o.ent || '', reden: reden.value, actie: actie.value });
      msg.textContent = (r?.aangepast ?? 0) + ' item(s) aangepast';
      toast(`Geleerd als normaal: ${(r?.aangepast ?? 0)} item(s) aangepast`, 'ok');
      fx.vonk(...midden(knop));
      if (el) { el.style.transition = 'opacity .4s'; el.style.opacity = '.25'; }
      setTimeout(() => { sluit(); klaar?.(); }, 600);
    } catch (e) { msg.textContent = e.message || 'Mislukt'; knop.disabled = false; }
  } }, '🧠 Opslaan');
  body.replaceChildren(
    h('p.hl', { style: { margin: '0 0 2px', fontWeight: 600 } }, j.titel),
    h('p.dim', { style: { margin: '0 0 8px', fontSize: 'max(11px,var(--klein))', overflowWrap: 'anywhere' } }, j.sleutel),
    h('.muted.klein-kop', 'Voor wat geldt dit?'), ...opts,
    h('.muted.klein-kop', 'Reden (de AI leert hiervan)'), reden,
    h('.muted.klein-kop', 'Wat moet er gebeuren?'), actie,
    h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, msg, h('span.sp', { style: { flex: 1 } }), h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'), knop));
  reden.focus();
}
