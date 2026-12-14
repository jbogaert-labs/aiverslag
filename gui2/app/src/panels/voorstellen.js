// panels/voorstellen.js — 🧭 Voorstellen (ext42, V5 fase 3): een bijsturing.json van een externe AI importeren, elke wijziging bekijken
// (oud · nieuw · verschil · impact op de laatste 30 dagen), per wijziging goedkeuren of weigeren, toepassen als nieuwe versie
// (config_versions/v001, v002, …) en terugdraaien naar elke eerdere versie. Niets wordt actief zonder jouw goedkeuring.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd, getal } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';

export const titel = 'Voorstellen';
const SOORT = { kennisregel: '📚 kennisregel', normaal: '🧠 normaal-regel', gewicht: '⚖️ gewicht', drempel: '🎚️ drempel', promptfragment: '💬 promptfragment', poortwachter: '🧭 poortwachter' };
const STAT = { open: ['open', 'mid'], deels: ['deels toegepast', 'acc'], toegepast: ['toegepast', 'ok'], goedgekeurd: ['goedgekeurd', 'ok'], geweigerd: ['geweigerd', 'warn'],
  ongeldig: ['ongeldig', 'warn'], teruggedraaid: ['teruggedraaid', ''] };
const stTag = s => tag((STAT[s] || [s])[0], (STAT[s] || [, ''])[1]);

function verschil(v) {
  if (!v) return h('span.muted', '—');
  if (v.soort === 'getal') {
    const d = v.delta;
    return h('span', h('code', v.oud == null ? '(standaard)' : getal(v.oud, 2)), ' → ', h('code', getal(v.nieuw, 2)),
      d != null ? h('span', { class: d > 0 ? 'mid' : 'ok', style: { marginLeft: '6px' } }, (d > 0 ? '+' : '') + getal(d, 2)) : null);
  }
  const r = v.regels || [];
  if (!r.length) return h('span.muted', 'geen tekstverschil');
  return h('.term', { style: { maxHeight: '220px' } }, r.map(l => h('span', { class: l.startsWith('+') ? 'o' : l.startsWith('-') ? 'e' : l.startsWith('@@') ? 'd' : '' }, l + '\n')));
}

function impact(i) {
  if (!i) return h('span.muted', 'geen impactberekening voor deze soort');
  if (i.fout) return h('span.err', i.fout);
  const regels = [];
  if (i.n_veranderd) for (const [k, n] of Object.entries(i.n_veranderd)) regels.push(`${k}: ${n} veranderd van ${(i.bekeken || {})[k] ?? '?'}`);
  if (i.oordelen_geraakt != null) regels.push(`${i.oordelen_geraakt} oordelen geraakt, ${i.begrensd || 0} in ernst begrensd`);
  if (i.items != null) regels.push(`${i.items} items zouden als normaal gelden`);
  if (i.tokens_per_oproep != null) regels.push(`+${i.tokens_per_oproep} tokens per oproep (${i.oproepen_per_dag}/dag, rol ${i.rol})`);
  if (i.gedempt != null) regels.push(`${i.gedempt} van ${i.kandidaten ?? i.beslissingen} poortwachterbeslissingen gedempt`);
  return h('div', h('ul.lst', regels.map(r => h('li', h('.g', h('span', r))))),
    (i.voorbeelden || []).length ? h('details', h('summary.muted', `voorbeelden (${i.voorbeelden.length})`), h('pre', { style: { maxHeight: '180px', overflow: 'auto' } }, JSON.stringify(i.voorbeelden.slice(0, 10), null, 1))) : null);
}

export default async function voorstellen(params, ctx) {
  let L;
  const laad = async () => { L = await get('/api/inzicht/voorstellen', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Voorstellen'), fout(e, () => location.reload())); }
  let huidig = params[0] || ((L.voorstellen || []).some(v => ['open', 'deels'].includes(v.status)) ? 'voorstellen' : 'importeren');
  let gekozen = params[0] === 'voorstellen' ? params[1] : null;
  let t;
  const wortel = h('div');
  const ververs = async (tab) => { try { await laad(); if (tab) huidig = tab; t.kies(huidig); } catch (e) { toast(e.message, 'err'); } };

  function importeren() {
    const tekst = h('textarea.inp', { rows: 12, placeholder: '{"knowledge_rules": [], "normal_rules": [], "weights": {}, "thresholds": {}, "prompt_fragments": [], "gatekeeper_rules": []}',
      'aria-label': 'bijsturing.json', spellcheck: 'false', style: { fontFamily: 'var(--mono, monospace)', fontSize: '12px' } });
    const bestandIn = h('input', { type: 'file', accept: '.json,application/json', 'aria-label': 'bijsturing.json kiezen' });
    let naam = 'bijsturing.json';
    bestandIn.addEventListener('change', async () => {
      const f = bestandIn.files?.[0];
      if (!f) return;
      if (f.size > 2 * 1024 * 1024) { toast('Bestand te groot (max 2 MB)', 'err'); return; }
      naam = f.name; tekst.value = await f.text();
    });
    const uitslag = h('div');
    const go = async e => {
      const b = e.currentTarget; b.disabled = true;
      try {
        const r = await post('/api/inzicht/voorstellen/import', { tekst: tekst.value, naam }, { timeout: 120000 });
        uitslag.replaceChildren(callout(r.ongeldig ? 'mid' : 'ok', h('b', `Voorstel ${r.id}: `), `${r.n} wijziging(en), ${r.ongeldig} ongeldig. `, h('a', { href: '#voorstellen/voorstellen/' + r.id, onclick: () => { gekozen = r.id; setTimeout(() => ververs('voorstellen')); } }, 'bekijken →')),
          (r.fouten || []).length ? table([{ k: 'volgnr', l: '#', r: true }, { k: 'soort', l: 'Soort' }, { k: 'sleutel', l: 'Sleutel' }, { k: 'fout', l: 'Waarom ongeldig', wrap: true }], r.fouten, { label: 'ongeldige wijzigingen' }) : null);
        gekozen = r.id; await laad();
      } catch (x) { uitslag.replaceChildren(callout('err', x.message)); } finally { b.disabled = false; }
    };
    return h('.grid',
      card('bijsturing.json importeren', h('div', h('.row', bestandIn), h('div', { style: { marginTop: '8px' } }, tekst),
        h('.row', { style: { marginTop: '8px' } }, h('button.btn', { type: 'button', onclick: go }, '📥 Importeren en controleren'), h('span.muted', 'Er wordt nog niets toegepast.')), uitslag), { cls: 's7' }),
      card('wat er gecontroleerd wordt', h('ul.lst', [['Whitelist', 'alleen bekende drempels (met bereik), gewichten binnen grenzen, rollen voor promptfragmenten'],
        ['Veiligheid', 'regex zonder catastrofale backtracking; poortwachterregels kunnen alleen dempen, nooit verhogen; ingebouwde kennis alleen aan/uit'],
        ['Pseudoniemen', 'HOST_001, 192.0.2.x … uit een geanonimiseerde export worden met export.map teruggezet'],
        ['Per wijziging', 'reason, expected_improvement en confidence (0–1) zijn verplicht']].map(x => h('li', h('.g', h('b', x[0]), h('span', x[1]))))), { cls: 's5' }));
  }

  async function lijst() {
    const vs = L.voorstellen || [];
    if (!vs.length) return empty('Nog geen voorstellen. Importeer een bijsturing.json.');
    gekozen = gekozen || vs.find(v => ['open', 'deels'].includes(v.status))?.id || vs[0].id;
    const detail = h('div');
    const kiesV = async id => {
      gekozen = id;
      detail.replaceChildren(h('.empty', 'laden…'));
      try { detail.replaceChildren(await toonVoorstel(id)); } catch (e) { detail.replaceChildren(callout('err', e.message)); }
    };
    const rijen = table([{ k: 'id', l: 'Voorstel', f: r => h('span', h('b.hl', r.id), h('br'), h('span.muted', r.naam || '')) }, { k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) },
      { k: 'status', l: 'Status', f: r => stTag(r.status) }, { k: 'n', l: 'Wijzigingen', r: true, v: r => r.samenvatting?.n || 0, f: r => `${r.samenvatting?.n || 0}${r.open ? ` (${r.open} open)` : ''}` },
      { k: 'versie', l: 'Versie' }], vs, { sort: 'ts', label: 'voorstellen', ga: r => kiesV(r.id) });
    kiesV(gekozen);
    return h('div', rijen, h('div', { style: { marginTop: '14px' } }, detail));
  }

  async function toonVoorstel(id) {
    const V = await get('/api/inzicht/voorstel?id=' + encodeURIComponent(id), { vers: true });
    const v = V.voorstel, ws = V.wijzigingen || [];
    const besluit = {};
    const bewerkbaar = ['open', 'deels'].includes(v.status);
    const kaarten = ws.map(w => {
      const keuze = w.status === 'open' || w.status === 'goedgekeurd' || w.status === 'geweigerd'
        ? h('.row', ['goedgekeurd', 'geweigerd', 'open'].map(b => h('label.chk', h('input', { type: 'radio', name: 'w-' + w.id, value: b, checked: w.status === b, disabled: !bewerkbaar,
          onchange: () => { besluit[w.id] = b; } }), b === 'goedgekeurd' ? '✅ goedkeuren' : b === 'geweigerd' ? '🙅 weigeren' : 'later')))
        : null;
      return card(`${w.volgnr}. ${SOORT[w.soort] || w.soort} · ${w.sleutel}`, h('div',
        h('.row', stTag(w.status), w.confidence != null ? tag('zekerheid ' + Math.round(w.confidence * 100) + ' %', 'ai') : null, w.versie ? tag(w.versie) : null),
        w.fout ? callout('err', { style: { marginTop: '8px' } }, w.fout) : null,
        h('dl.kv', { style: { marginTop: '8px' } }, h('dt', 'Waarom'), h('dd', w.reason || '—'), h('dt', 'Verwachte verbetering'), h('dd', w.expected_improvement || '—')),
        h('.grid', { style: { marginTop: '8px' } },
          h('div', { class: 's4' }, h('.muted.klein-kop', 'oud'), h('pre', { style: { maxHeight: '160px', overflow: 'auto' } }, w.oud == null ? '(niets / standaard)' : JSON.stringify(w.oud, null, 1))),
          h('div', { class: 's4' }, h('.muted.klein-kop', 'nieuw'), h('pre', { style: { maxHeight: '160px', overflow: 'auto' } }, w.nieuw == null ? '(verwijderen)' : JSON.stringify(w.nieuw, null, 1))),
          h('div', { class: 's4' }, h('.muted.klein-kop', 'verschil'), verschil(w.verschil))),
        h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', 'impact (laatste 30 dagen, wat-als)'), impact(w.impact)), keuze), { cls: 's12' });
    });
    const opslaan = async () => {
      if (!Object.keys(besluit).length) { toast('Kies eerst goedkeuren of weigeren', 'err'); return; }
      try { const r = await post('/api/inzicht/voorstellen/beslis', { id, besluiten: besluit }); toast(`${r.n} besluit(en) opgeslagen`, 'ok'); await ververs('voorstellen'); } catch (e) { toast(e.message, 'err'); }
    };
    const toepassen = async () => {
      const n = ws.filter(w => (besluit[w.id] || w.status) === 'goedgekeurd').length;
      if (Object.keys(besluit).length) { try { await post('/api/inzicht/voorstellen/beslis', { id, besluiten: besluit }); } catch (e) { toast(e.message, 'err'); return; } }
      const r = await bevestig({ titel: 'bijsturing toepassen', tekst: `${n} goedgekeurde wijziging(en) van ${id} toepassen als nieuwe versie. Terugdraaien kan altijd (Versies).`, gevaar: true, tweede: true,
        knop: '✅ Toepassen', api: `POST /api/inzicht/voorstellen/toepassen {"id":"${id}"}` });
      if (!r) return;
      try { const x = await post('/api/inzicht/voorstellen/toepassen', { id, reden: r.reden }); toast(`Versie ${x.versie} actief (${x.n} wijzigingen)`, 'ok'); await ververs('versies'); } catch (e) { toast(e.message, 'err'); }
    };
    return h('div', h('.hd', h('div', h('h2', `${v.id} · ${v.naam || ''}`), h('p', `${dagTijd(v.ts)} · ${ws.length} wijziging(en) · ${v.status}${v.versie ? ' · ' + v.versie : ''}`)), h('.sp'),
      bewerkbaar ? h('.row', h('button.btn.alt', { type: 'button', onclick: opslaan }, '💾 Besluiten opslaan'), h('button.btn', { type: 'button', onclick: toepassen }, '✅ Toepassen')) : null),
    h('.grid', kaarten));
  }

  function versies() {
    const vs = L.versies || [], act = L.actief || {};
    return h('div',
      h('.kpis', { style: { marginBottom: '12px' } }, kpi('actieve versie', act.versie || 'v000', { cls: 'ok', d: act.ts ? dagTijd(act.ts) : 'standaardinstellingen' }), kpi('wijzigingen actief', act.n || 0),
        kpi('drempels', Object.keys(act.drempels || {}).length), kpi('poortwachterregels', act.poortwachter || 0)),
      vs.length ? table([{ k: 'versie', l: 'Versie', f: r => h('span', h('b.hl', r.versie), r.actief ? h('span', ' ', tag('actief', 'ok')) : null) }, { k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) },
        { k: 'soort', l: 'Soort' }, { k: 'voorstel', l: 'Voorstel' }, { k: 'basis', l: 'Basis' }, { k: 'n', l: 'n', r: true }, { k: 'reden', l: 'Reden', wrap: true },
        { k: 'x', l: '', vast: true, f: r => r.actief ? '' : h('button.mini', { type: 'button', onclick: async () => {
          const b = await bevestig({ titel: 'terugdraaien', tekst: `Terug naar ${r.versie}? Er komt een nieuwe versie met exact die instellingen (kennis, normaal-regels, drempels, gewichten, fragmenten, poortwachter).`,
            gevaar: true, tweede: true, knop: '↩ Terugdraaien', api: `POST /api/inzicht/voorstellen/terug {"versie":"${r.versie}"}` });
          if (!b) return;
          try { const x = await post('/api/inzicht/voorstellen/terug', { versie: r.versie, reden: b.reden }); toast(`Teruggedraaid: nu ${x.versie} (= ${x.terug_naar})`, 'ok'); await ververs('versies'); } catch (e) { toast(e.message, 'err'); }
        } }, '↩ terug naar ' + r.versie) }], vs, { sort: 'versie', label: 'versies' })
        : empty('Nog geen versies: de standaardinstellingen (v000) zijn actief.'),
      h('.row', { style: { marginTop: '10px' } }, (L.versies || []).length ? h('button.mini', { type: 'button', onclick: async () => {
        const b = await bevestig({ titel: 'alles terug', tekst: 'Terug naar de standaardinstellingen (v000)?', gevaar: true, tweede: true, knop: '↩ Naar v000', api: 'POST /api/inzicht/voorstellen/terug {"versie":"v000"}' });
        if (!b) return;
        try { const x = await post('/api/inzicht/voorstellen/terug', { versie: 'v000', reden: b.reden }); toast(`Standaard actief (${x.versie})`, 'ok'); await ververs('versies'); } catch (e) { toast(e.message, 'err'); }
      } }, '↩ naar de standaard (v000)') : null));
  }

  async function geschiedenis() {
    const b = await get('/api/inzicht/bijsturing', { vers: true });
    return h('.grid',
      card('actief', h('dl.kv', h('dt', 'Versie'), h('dd', b.versie || 'v000'), h('dt', 'Drempels'), h('dd', Object.entries(b.drempels || {}).map(([k, v]) => `${k} = ${v}`).join(' · ') || '—'),
        h('dt', 'Gewichten'), h('dd', Object.keys(b.gewichten || {}).length ? JSON.stringify(b.gewichten) : '—'), h('dt', 'Promptfragmenten'), h('dd', Object.entries(b.fragmenten || {}).map(([k, v]) => `${k} (${v} tekens)`).join(' · ') || '—'),
        h('dt', 'Kennis / normaal / poortwachter'), h('dd', `${b.kennis || 0} / ${b.normaal || 0} / ${b.poortwachter || 0}`)), { cls: 's5' }),
      card('beslissingen', (L.geschiedenis || []).length ? table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'soort', l: 'Soort' }, { k: 'sleutel', l: 'Wat' }, { k: 'actie', l: 'Actie' },
        { k: 'ip', l: 'Door' }, { k: 'reden', l: 'Reden', wrap: true }], L.geschiedenis, { sort: 'ts', label: 'beslissingen', stap: 30 }) : empty('Nog geen beslissingen.'), { cls: 's7' }));
  }

  t = tabs([['importeren', 'Importeren', importeren], ['voorstellen', 'Diff bekijken & goedkeuren', lijst], ['versies', 'Versies & terugdraaien', versies], ['geschiedenis', 'Geschiedenis', geschiedenis]],
    huidig, k => { huidig = k; });
  wortel.append(hd('Voorstellen', 'Bijsturing van een externe AI (na een export): kennisregels, normaal-regels, gewichten, drempels, promptfragmenten en poortwachterregels. Jij keurt goed; elke toepassing is een versie die je kunt terugdraaien.', tag('ext42', 'ai')), t);
  return wortel;
}
