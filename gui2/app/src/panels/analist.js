// panels/analist.js — 🧪 AI-analist (ext43, V5 fase 2). De analist verzamelt bewijs met gereedschap (alleen lezen), vormt
// hypothesen en legt uit; hij beslist niets: het bewijsmodel oordeelt, playbooks stellen acties voor die jij uitvoert.
// Tabbladen: Overzicht · Runs · Toolgebruik · Bewijs · Kosten · Tijd · Hypothesen · Capture · Bronnen · Playbooks.
import { h } from '../core/dom.js';
import { get, post, bestand } from '../core/api.js';
import { dagTijd, tijd, duur, getal, bytes } from '../core/fmt.js';
import { store } from '../core/store.js';
import { card, hd, kpi, tag, empty, fout, callout, dot } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { hbars, bars, line } from '../ui/grafiek.js';
import { bevestig, dialog } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { famNaam } from '../ui/inzicht.js';

export const titel = 'AI-analist';
const STAP = { context: '📄 context', hypothese: '💡 hypothesen', controle: '🔎 controle', tegencontrole: '⚖️ tegencontrole', ai_keuze: '🤖 keuze', ai_stap: '🧰 gereedschap',
  bewijsmodel: '🧮 bewijsmodel', verhaal: '📝 verhaal' };
const RUNST = { wacht: ['wacht', 'mid'], bezig: ['bezig', 'acc'], klaar: ['klaar', 'ok'], afgebroken: ['afgebroken (uurrun)', 'mid'], fout: ['fout', 'warn'], samengevoegd: ['samengevoegd', ''] };
const PCAPST = { queued: ['wacht op jou', 'mid'], approved: ['goedgekeurd', 'acc'], executed: ['opgenomen', 'acc'], logged: ['opgeslagen', 'acc'], analysed: ['geanalyseerd', 'ok'],
  rejected: ['geweigerd', 'warn'], expired: ['verlopen', ''], failed: ['mislukt', 'warn'] };
const LEVEN = ['queued', 'approved', 'executed', 'logged', 'analysed'];
const tg = (m, s) => tag((m[s] || [s])[0], (m[s] || [, ''])[1]);
const toestand = x => x ? `ernst ${getal(x.ernst, 1)} · vertrouwen ${getal(x.vertrouwen, 1)} · graad ${x.graad || '—'} · prio ${getal(x.prio, 1)}` : '—';

/** Een playbookknop: eerst de exacte API-oproep tonen, dan pas uitvoeren (de analist voert zelf nooit iets uit). */
export function actieKnop(k, na) {
  return h('button.mini', { type: 'button', class: k.gevaar === 'hoog' ? 'danger' : '', title: k.uitleg || '', onclick: async () => {
    const r = await bevestig({ titel: k.titel, tekst: k.uitleg || k.titel, gevaar: k.gevaar === 'hoog', tweede: k.gevaar === 'hoog' ? 'Ik weet wat deze actie doet' : false,
      knop: k.titel, api: `${k.methode} ${k.pad} ${JSON.stringify(k.body)}` });
    if (!r) return;
    const body = { ...k.body };
    if (r.reden && 'reden' in body) body.reden = `${body.reden} — ${r.reden}`.slice(0, 200);
    try { const x = await post(k.pad, body); toast(x?.tekst || x?.melding || 'Uitgevoerd', 'ok'); na?.(); }
    catch (e) { toast(e.message, 'err'); }
  } }, k.titel);
}

export function runKaart(run, o = {}) {
  const v = run.verhaal || {}, a = run.acties || {};
  const stappen = (run.stappen || []).map(s => h('li', { class: s.ok ? 'done' : '' },
    h('div', h('b.hl', STAP[s.soort] || s.soort), s.tool ? h('span', ' ', tag(s.tool, s.ok ? 'ai' : 'warn')) : null, s.ms ? h('span.muted', ` ${getal(s.ms / 1000, 1)} s`) : null,
      s.tok_in || s.tok_uit ? h('span.muted', ` · ${(s.tok_in || 0) + (s.tok_uit || 0)} tokens`) : null, h('br'),
      h('span', { class: s.ok ? '' : 'err' }, rich(s.samenvatting || s.fout || '')),
      (s.bewijs || []).length ? h('div', h('span.muted', 'nieuw bewijs: '), s.bewijs.map(b => tag(b, 'ok'))) : null,
      (s.feiten || []).length && s.soort !== 'context' ? h('details', h('summary.muted', `${s.feiten.length} feit(en)`), h('ul.lst', s.feiten.map(f => h('li', h('.g', h('span', h('code', f.id || ''), ' ', rich(f.tekst || ''))))))) : null)));
  const bew = (run.beweringen || v.beweringen || []).map(b => h('li', h('.g', h('b', { class: b.status === 'BEWEZEN' ? 'ok' : 'err' }, b.status === 'BEWEZEN' ? '✓ BEWEZEN' : '⚠ ONBEWEZEN'),
    h('span', rich(b.tekst)), h('span.muted', `bron ${b.bron || '—'} · ${(Array.isArray(b.bewijs) ? b.bewijs : []).join(', ') || 'geen id'}${b.reden ? ' · ' + b.reden : ''}`))));
  return card(`${run.incident || run.onderwerp} · ${run.id}`, h('div',
    h('.row', tg(RUNST, run.status), tag(run.trigger || ''), run.playbook ? tag('playbook ' + run.playbook, 'ai') : null, h('span.muted', dagTijd(run.ts)),
      run.gebruikt ? h('span.muted', `${getal(run.gebruikt.s, 1)} s · ${run.gebruikt.tokens} tokens · ${run.gebruikt.api} API`) : null),
    run.voor ? h('dl.kv', { style: { marginTop: '8px' } }, h('dt', 'voor (bewijsmodel)'), h('dd', toestand(run.voor)), h('dt', 'na (bewijsmodel)'), h('dd', toestand(run.na))) : null,
    callout('ai', { style: { marginTop: '8px' } }, 'De analist verzamelt en legt uit; ernst, vertrouwen, prioriteit en status komen uitsluitend van het bewijsmodel.'),
    (run.hypothesen || []).length ? h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', 'hypothesen'), h('ul.lst', run.hypothesen.map(x => h('li', h('.g', h('b', x.id + ' '), h('span', rich(x.tekst)),
      h('span.muted', `toetst: ${(x.toets || []).join(', ') || '—'} · weerlegt: ${(x.weerlegt || []).join(', ') || '—'}${(x.onbekend || []).length ? ' · noemt onbekend: ' + x.onbekend.join(', ') : ''}`)))))) : null,
    stappen.length ? h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', 'wat de analist deed'), h('ol.steps', stappen)) : null,
    v.samenvatting ? h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', 'samenvatting'), h('p', rich(v.samenvatting))) : null,
    bew.length ? h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', `beweringen (${v.bewezen ?? '?'} bewezen, ${v.onbewezen ?? '?'} onbewezen)`), h('ul.lst', bew)) : null,
    (run.bewijs || []).length ? h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', 'nieuw extern bewijs'), h('ul.lst', run.bewijs.map(b => h('li', dot(b.teken === '+' ? 'err' : 'ok'),
      h('.g', h('b', `${b.id} · ${famNaam(b.fam)} (${b.w})`), h('span', rich(b.tekst)), h('span.muted', `${b.ref} · ${b.status}`)))))) : null,
    (a.knoppen || []).length ? h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', `playbook: ${a.titel || run.playbook}`), h('p.muted', a.uitleg || ''),
      h('.row', { style: { flexWrap: 'wrap' } }, a.knoppen.map(k => actieKnop(k, o.na))),
      (a.zelf || []).length ? h('ul.lst', { style: { marginTop: '6px' } }, a.zelf.map(z => h('li', dot('mid'), h('.g', h('span', z))))) : null,
      a.hercontrole_gepland ? h('p.muted', `Hercontrole gepland rond ${dagTijd(a.hercontrole_gepland)}.`) : null) : null,
    run.fout ? callout('err', { style: { marginTop: '8px' } }, run.fout) : null), { cls: o.cls || 's12' });
}

export default async function analist(params, ctx) {
  let O;
  const laad = async () => { O = await get('/api/inzicht/analist', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('AI-analist'), fout(e, () => location.reload())); }
  let huidig = params[0] || 'overzicht', t;
  const wortel = h('div');
  const ververs = async tab => { try { await laad(); if (tab) huidig = tab; t.kies(huidig); } catch (e) { toast(e.message, 'err'); } };
  ctx.op('werk_klaar', d => { if (['analist', 'pcap', 'bronnen'].includes(d?.soort)) ververs(); });

  function overzicht() {
    const b = O.budget || {}, pct = b.uur_s ? Math.min(100, 100 * (b.gebruikt_s || 0) / b.uur_s) : 0;
    const inc = h('input.inp', { type: 'text', placeholder: 'incident-id (inc-…) of IP-adres', 'aria-label': 'onderwerp', value: params[1] || '' });
    const start = async () => {
      const v = inc.value.trim();
      if (!v) { inc.focus(); return; }
      const body = v.startsWith('inc-') ? { incident: v } : { ip: v };
      const r = await bevestig({ titel: 'analyse starten', tekst: `De analist onderzoekt ${v}: hypothesen, gereedschap (alleen lezen), bewijs, verhaal en playbook. Hij beslist niets.`, reden: false,
        knop: '🧪 Start', api: `POST /api/inzicht/analist/start ${JSON.stringify(body)}` });
      if (!r) return;
      try { const x = await post('/api/inzicht/analist/start', body); toast(`Analyse ${x.run} ${x.nieuw === false ? 'loopt al' : 'gestart'}`, 'ok'); ververs('overzicht'); } catch (e) { toast(e.message, 'err'); }
    };
    return h('.grid',
      h('.kpis', { style: { gridColumn: '1 / -1' } }, kpi('runs dit uur', b.runs_uur ?? 0, { d: `automatisch ${b.auto_uur ?? 0} van ${b.max_runs ?? '?'}` }),
        kpi('AI-seconden dit uur', Math.round(b.gebruikt_s || 0), { d: `budget ${b.uur_s} s` }), kpi('wachtrij', O.wachtrij ?? 0, { cls: O.wachtrij ? 'mid' : '' }),
        kpi('capture wacht', O.capture_wacht ?? 0, { cls: O.capture_wacht ? 'mid' : 'ok', href: '#analist/capture' }), kpi('bronnen ok', `${O.bronnen?.ok ?? 0}/${(O.bronnen?.ok ?? 0) + (O.bronnen?.fout ?? 0) + (O.bronnen?.nooit ?? 0) + (O.bronnen?.onbekend ?? 0)}`, { href: '#analist/bronnen' })),
      card('uurbudget', h('div', h('.progress', h('i', { style: { '--w': pct.toFixed(0) + '%', '--col': pct > 85 ? 'var(--err)' : 'var(--ai)' } })),
        h('dl.kv', { style: { marginTop: '8px' } }, h('dt', 'Per run'), h('dd', `≤ ${b.per_run?.max_s} s · ≤ ${b.per_run?.max_tokens} tokens · ≤ ${b.per_run?.max_api} API-oproepen · ${b.per_run?.stappen} AI-stappen`),
          h('dt', 'Automatisch'), h('dd', O.auto ? `aan voor open incidenten met prio ≥ ${O.prio}` : 'uit'), h('dt', 'Modellen'), h('dd', `${O.modellen?.klein} (stappen) · ${O.modellen?.groot} (verhaal)`),
          h('dt', 'Packet capture'), h('dd', `modus ${O.modus_pcap}`), h('dt', 'Regel'), h('dd', 'nooit tijdens de uurrun (GPU); de AI beslist niets'))), { cls: 's5' }),
      card('analyse starten', h('div', h('.row', inc, h('button.btn', { type: 'button', onclick: start }, '🧪 Start analyse')),
        (O.lopend || []).length ? h('div', { style: { marginTop: '10px' } }, O.lopend.map(r => h('div', h('b', r.incident || r.onderwerp), ' ', h('span.muted', r.voortgang?.fase || 'bezig'),
          h('.progress.anim', { style: { marginTop: '4px' } }, h('i', { style: { '--w': (r.voortgang?.pct || 10) + '%' } }))))) : h('p.muted', { style: { marginTop: '8px' } }, 'Er loopt nu geen analyse.')), { cls: 's7' }),
      card('hoe de analist werkt', h('ol.steps', [['Hypothese', 'Wat verklaart de signalen? Minstens één onschuldige verklaring.'], ['Toolselectie', 'Eerst de vaste (tegen)controles van het playbook, daarna kiest de AI uit een vaste lijst.'],
        ['Bewijsverzameling', 'Alleen-lezen gereedschap; nieuwe waarnemingen worden via vaste regels bewijs (nooit AI-tekst).'], ['Bewijsmodel', 'Herberekent ernst, vertrouwen, graad en prioriteit.'],
        ['Oordeel', 'Komt van het bewijsmodel — niet van de AI.'], ['Verhaal', 'Elke bewering met bron, tijdstip en bewijs-id; anders ONBEWEZEN.'], ['Playbook', 'Acties met de exacte API-oproep; jij beslist.']]
        .map(([a, u]) => h('li', h('div', h('b.hl', a), h('br'), h('span.muted', u))))), { cls: 's7' }),
      card('laatste runs', (O.runs || []).length ? h('ul.lst', O.runs.slice(0, 8).map(r => h('li.click', { tabindex: 0, role: 'button', onclick: () => { params[1] = r.id; ververs('runs'); }, onkeydown: e => { if (e.key === 'Enter') { params[1] = r.id; ververs('runs'); } } },
        dot(r.status === 'klaar' ? 'ok' : r.status === 'fout' ? 'err' : 'mid'), h('.g', h('b', (r.incident || r.onderwerp) + ' · ' + (r.playbook || '')),
          h('span', `${dagTijd(r.ts)} · ${(RUNST[r.status] || [r.status])[0]}${r.verhaal ? ` · ${r.verhaal.bewezen ?? 0} bewezen / ${r.verhaal.onbewezen ?? 0} onbewezen` : ''}`))))) : empty('Nog geen runs.'), { cls: 's5' }));
  }

  async function runs() {
    const lijst = O.runs || [];
    if (!lijst.length) return empty('Nog geen runs. Start een analyse in het Overzicht of met 🧪 Analyseer op een incident.');
    const detail = h('div');
    const kies = async id => {
      detail.replaceChildren(h('.empty', 'laden…'));
      try { const r = await get('/api/inzicht/analist/run?id=' + encodeURIComponent(id), { vers: true }); detail.replaceChildren(runKaart(r, { na: () => ververs('runs') })); }
      catch (e) { detail.replaceChildren(callout('err', e.message)); }
    };
    const tab = table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'onderwerp', l: 'Onderwerp', f: r => h('b.hl', r.incident || r.onderwerp) }, { k: 'playbook', l: 'Playbook' },
      { k: 'status', l: 'Status', f: r => tg(RUNST, r.status) }, { k: 'trigger', l: 'Trigger' }, { k: 's', l: 'Duur', r: true, v: r => r.gebruikt?.s || 0, f: r => r.gebruikt ? getal(r.gebruikt.s, 1) + ' s' : '—' },
      { k: 'bew', l: 'Bewezen / onbewezen', v: r => r.verhaal?.bewezen || 0, f: r => r.verhaal ? `${r.verhaal.bewezen ?? 0} / ${r.verhaal.onbewezen ?? 0}` : '—' }], lijst, { sort: 'ts', label: 'runs', ga: r => kies(r.id) });
    kies(params[0] === 'runs' && params[1] ? params[1] : lijst[0].id);
    return h('div', tab, h('div', { style: { marginTop: '14px' } }, detail));
  }

  async function tools() {
    const T = await get('/api/inzicht/analist/tools', { vers: true });
    const rijen = (T.tools || []).filter(x => x.n);
    return h('.grid',
      card('gebruik per tool (7 dagen)', hbars(rijen.map(x => [x.tool, x.n, x.fouten ? 'var(--mid)' : 'var(--ai)'])), { cls: 's5' }),
      card('details', table([{ k: 'tool', l: 'Tool', f: r => h('span', h('b.hl', r.tool), h('br'), h('span.muted', r.uitleg || '')) }, { k: 'n', l: 'n', r: true }, { k: 'ok', l: 'ok', r: true },
        { k: 'fouten', l: 'fout', r: true }, { k: 'geweigerd', l: 'geweigerd', r: true }, { k: 'ms_p50', l: 'p50 ms', r: true }, { k: 'ms_p95', l: 'p95 ms', r: true }, { k: 'api', l: 'API', r: true }],
        T.tools || [], { sort: 'n', label: 'tools' }), { cls: 's7' }),
      card('allowlist (gereedschap)', table([{ k: 'naam', l: 'Tool' }, { k: 'uitleg', l: 'Wat', wrap: true }, { k: 'args', l: 'Argumenten', f: r => Object.entries(r.args || {}).map(([k, v]) => `${k}: ${v}`).join(', ') || '—' },
        { k: 'api', l: 'API', r: true }, { k: 'aan', l: 'Aan', f: r => r.aan ? tag('ja', 'ok') : tag('uit') }], T.catalogus || [], { sort: 'naam', asc: true, label: 'catalogus' }), { cls: 's12' }));
  }

  async function bewijs() {
    const B = await get('/api/inzicht/analist/bewijs', { vers: true });
    const lijst = B.bewijs || [];
    if (!lijst.length) return empty('Nog geen extern bewijs: het komt uit packet captures, gereedschap van de analist en de inspecteur.');
    return h('div', callout('ai', { style: { marginBottom: '10px' } }, 'Extern bewijs = nieuwe, echte waarnemingen (packet capture, netflow, VPN, inspecteur …) via vaste regels. Het bewijsmodel weegt ze; intrekken kan altijd.'),
      table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'fam', l: 'Familie', f: r => tag(famNaam(r.fam), 'ai') }, { k: 'w', l: 'Gewicht', r: true, f: r => `${r.teken} ${r.w}${r.hard ? ' hard' : ''}` },
        { k: 'ent', l: 'Voor' }, { k: 'tekst', l: 'Waarneming', wrap: true, f: r => rich(r.tekst) }, { k: 'bron', l: 'Bron', f: r => `${r.bron} ${r.bron_id || ''}` },
        { k: 'status', l: 'Status', f: r => r.status === 'actief' ? (r.verlopen ? tag('verlopen') : tag('actief', 'ok')) : tag(r.status, 'warn') },
        { k: 'x', l: '', vast: true, f: r => r.status === 'actief' ? h('button.mini', { type: 'button', onclick: async () => {
          const b = await bevestig({ titel: 'bewijs intrekken', tekst: `Bewijsstuk ${r.id} intrekken? Het telt niet meer mee vanaf de volgende ronde van het bewijsmodel.`, knop: '⊘ Intrekken', redenHint: 'waarom (verplicht)',
            api: `POST /api/inzicht/analist/bewijs/intrekken {"id":"${r.id}"}` });
          if (!b) return;
          try { await post('/api/inzicht/analist/bewijs/intrekken', { id: r.id, reden: b.reden || 'door jou ingetrokken' }); toast('Ingetrokken', 'ok'); ververs('bewijs'); } catch (e) { toast(e.message, 'err'); }
        } }, '⊘ intrekken') : '' }], lijst, { sort: 'ts', label: 'extern bewijs', stap: 40 }));
  }

  async function kosten() {
    const K = await get('/api/inzicht/analist/kosten', { vers: true });
    const d = K.per_dag || [], tot = K.totaal || {};
    return h('.grid',
      h('.kpis', { style: { gridColumn: '1 / -1' } }, kpi('runs (30 d)', tot.runs || 0), kpi('tokens', tot.tokens || 0), kpi('AI-seconden', Math.round(tot.ai_s || 0)), kpi('API-oproepen', tot.api || 0)),
      card('tokens per dag', d.length ? bars(d.map(x => x.tokens), d.map(x => x.dag.slice(5)), { eenheid: 'tokens', label: 'tokens per dag' }) : empty('Nog geen gegevens.'), { cls: 's6' }),
      card('AI-seconden per dag', d.length ? bars(d.map(x => Math.round(x.ai_s)), d.map(x => x.dag.slice(5)), { eenheid: 's', col: 'var(--ai)', label: 'AI-seconden per dag' }) : empty('Nog geen gegevens.'), { cls: 's6' }),
      card('per run', table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'run', l: 'Run' }, { k: 'trigger', l: 'Trigger' }, { k: 'tokens', l: 'Tokens', r: true }, { k: 'ai_s', l: 'AI-s', r: true },
        { k: 'api', l: 'API', r: true }, { k: 's', l: 'Duur (s)', r: true }, { k: 'model', l: 'Model' }], K.per_run || [], { sort: 'ts', label: 'kosten per run', stap: 30 }), { cls: 's12' }));
  }

  async function tijd_() {
    const T = await get('/api/inzicht/analist/tijd', { vers: true });
    const r = (T.runs || []).filter(x => x.s != null);
    return h('.grid',
      card('duur per run (s)', r.length >= 2 ? line(r.map(x => x.s), r.map(x => tijd(x.ts)), { eenheid: ' s', band: 360, label: 'duur per run' }) : empty('Nog te weinig runs.'), { cls: 's7' }),
      card('per stapsoort', table([{ k: 'soort', l: 'Stap', f: x => STAP[x.soort] || x.soort }, { k: 'n', l: 'n', r: true }, { k: 'ms_p50', l: 'p50 ms', r: true }, { k: 'ms_p95', l: 'p95 ms', r: true },
        { k: 'ms_tot', l: 'totaal (s)', r: true, f: x => getal((x.ms_tot || 0) / 1000, 1) }], T.per_soort || [], { sort: 'ms_tot', label: 'tijd per stap' }), { cls: 's5' }),
      callout('mid', { style: { gridColumn: '1 / -1' } }, 'Doel: een run duurt hoogstens 6 minuten (harde grens V5_ANALIST_MAX_S ≤ 330 s plus het opstarten van het model).'));
  }

  async function hypothesen() {
    const H = await get('/api/inzicht/analist/hypothesen', { vers: true });
    const l = H.hypothesen || [];
    if (!l.length) return empty('Nog geen hypothesen.');
    return table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'incident', l: 'Incident' }, { k: 'id', l: '' }, { k: 'tekst', l: 'Hypothese', wrap: true, f: r => rich(r.tekst) },
      { k: 'toets', l: 'Toetst met', f: r => (r.toets || []).join(', ') }, { k: 'weerlegt', l: 'Weerlegt met', f: r => (r.weerlegt || []).join(', ') },
      { k: 'playbook', l: 'Playbook', f: r => r.playbook + (r.playbook_ai && r.playbook_ai !== r.playbook ? ` (AI: ${r.playbook_ai})` : '') }], l, { sort: 'ts', label: 'hypothesen', stap: 40 });
  }

  async function capture() {
    const P = await get('/api/inzicht/pcap', { vers: true });
    const g = P.grenzen || {};
    const host = h('input.inp', { type: 'text', placeholder: 'IP (eigen toestel of extern)', 'aria-label': 'host', style: { maxWidth: '200px' } });
    const poort = h('input.inp', { type: 'number', min: 1, max: 65535, placeholder: 'poort', 'aria-label': 'poort', style: { maxWidth: '100px' } });
    const proto = h('select.inp', { 'aria-label': 'protocol', style: { width: 'auto' } }, ['any', 'tcp', 'udp', 'icmp'].map(p => h('option', { value: p }, p)));
    const reden = h('input.inp', { type: 'text', placeholder: 'reden (≥ 8 tekens)', maxlength: 300, 'aria-label': 'reden' });
    const vraag = async () => {
      const body = { host: host.value.trim(), poort: poort.value ? Number(poort.value) : null, proto: proto.value, reden: reden.value.trim() };
      if (!body.host || body.reden.length < 8) { toast('Geef een host en een reden van minstens 8 tekens', 'err'); return; }
      const r = await bevestig({ titel: 'packet capture', tekst: `Opname op de firewall: ${body.host}${body.poort ? ':' + body.poort : ''} (${body.proto}), hoogstens ${g.max_s} s en ${bytes(g.max_bytes)}. Daarna ontleding en extern bewijs.`,
        reden: false, knop: '📼 Opnemen', api: `POST /api/inzicht/pcap/aanvragen ${JSON.stringify(body)}` });
      if (!r) return;
      try { const x = await post('/api/inzicht/pcap/aanvragen', body); toast(`Capture ${x.id}: ${(PCAPST[x.status] || [x.status])[0]}`, x.status === 'rejected' ? 'err' : 'ok'); ververs('capture'); } catch (e) { toast(e.message, 'err'); }
    };
    const beslis = async (x, besluit) => {
      const r = await bevestig({ titel: besluit === 'goedkeuren' ? 'capture goedkeuren' : 'capture weigeren', tekst: `${x.aanvrager} vraagt een opname van ${x.host}${x.poort ? ':' + x.poort : ''} (${x.proto}) op ${x.interface || '?'}: "${x.reden}".`,
        reden: false, gevaar: besluit === 'goedkeuren', tweede: besluit === 'goedkeuren' ? 'Ik keur deze opname op de firewall goed' : false, knop: besluit === 'goedkeuren' ? '✅ Goedkeuren' : '🙅 Weigeren',
        api: `POST /api/inzicht/pcap/beslis {"id":"${x.id}","besluit":"${besluit}"}` });
      if (!r) return;
      try { const y = await post('/api/inzicht/pcap/beslis', { id: x.id, besluit }); toast(`Capture ${y.id}: ${(PCAPST[y.status] || [y.status])[0]}`, 'ok'); ververs('capture'); } catch (e) { toast(e.message, 'err'); }
    };
    const levensloop = x => h('.row', { style: { gap: '4px', flexWrap: 'wrap' } }, LEVEN.map(s => { const i = LEVEN.indexOf(x.status), j = LEVEN.indexOf(s);
      return tag((PCAPST[s] || [s])[0], i >= j && i >= 0 ? 'ok' : ''); }), ['rejected', 'expired', 'failed'].includes(x.status) ? tg(PCAPST, x.status) : null);
    const resultaat = x => {
      const a = x.analyse;
      if (!a) return null;
      return h('details', { style: { marginTop: '6px' } }, h('summary', a.samenvatting || 'resultaat'),
        (a.treffers || []).length ? h('ul.lst', a.treffers.map(t => h('li', dot('err'), h('.g', h('b', `${t.waarde} (${t.lijst || t.cat})`), h('span', `${t.soort} · toestel ${t.toestel || '—'}`))))) : null,
        (a.tls || []).length ? h('div', h('.muted.klein-kop', 'TLS (SNI · JA3)'), table([{ k: 'src', l: 'Van' }, { k: 'dst', l: 'Naar' }, { k: 'sni', l: 'SNI' }, { k: 'versie', l: 'Versie' }, { k: 'ja3_md5', l: 'JA3' }], a.tls, { label: 'tls', stap: 10 })) : null,
        (a.dns || []).length ? h('div', h('.muted.klein-kop', 'DNS'), table([{ k: 'client', l: 'Client' }, { k: 'vraag', l: 'Vraag' }, { k: 'type', l: 'Type' }, { k: 'richting', l: '' }], a.dns.filter(q => q.richting === 'vraag'), { label: 'dns', stap: 10 })) : null,
        (a.http || []).length ? h('div', h('.muted.klein-kop', 'HTTP'), table([{ k: 'src', l: 'Van' }, { k: 'host', l: 'Host' }, { k: 'pad', l: 'Pad' }, { k: 'ua', l: 'User-Agent', wrap: true }], a.http, { label: 'http', stap: 10 })) : null,
        (a.flows || []).length ? h('div', h('.muted.klein-kop', 'flows'), table([{ k: 'proto', l: 'Proto' }, { k: 'src', l: 'Van' }, { k: 'dst', l: 'Naar' }, { k: 'dport', l: 'Poort', r: true },
          { k: 'pakketten', l: 'Pakketten', r: true }, { k: 'bytes', l: 'Bytes', r: true }], a.flows, { sort: 'bytes', label: 'flows', stap: 10 })) : null);
    };
    const lijst = P.aanvragen || [];
    return h('.grid',
      card('modus en grenzen', h('dl.kv', h('dt', 'PCAP_APPROVAL_MODE'), h('dd', h('b', P.modus), ' — ', P.uitleg), h('dt', 'Grenzen'), h('dd', `≤ ${g.max_s} s · ≤ ${bytes(g.max_bytes)} · snaplen ${g.snaplen} · ≤ ${g.count} pakketten · ≤ ${g.per_uur} per uur`),
        h('dt', 'Bewaren'), h('dd', `${g.bewaar_d} dagen (0600, alleen voor deze dienst)`), h('dt', 'Goedkeuren'), h('dd', `binnen ${g.goedkeur_min} min, anders verlopen`)), { cls: 's5' }),
      card('zelf een opname aanvragen', h('div', h('.row', host, poort, proto), h('.row', { style: { marginTop: '6px' } }, h('div', { style: { flex: 1 } }, reden), h('button.btn', { type: 'button', onclick: vraag, disabled: P.modus === 'disabled' }, '📼 Opnemen')),
        P.modus === 'disabled' ? callout('mid', { style: { marginTop: '8px' } }, 'Packet capture staat uit (PCAP_APPROVAL_MODE=disabled).') : null), { cls: 's7' }),
      lijst.length ? lijst.map(x => card(`${x.id} · ${x.host}${x.poort ? ':' + x.poort : ''}`, h('div', h('.row', tg(PCAPST, x.status), tag(x.proto), tag(x.aanvrager), x.interface ? tag(x.interface) : null, h('span.muted', dagTijd(x.ts)),
        x.bytes ? h('span.muted', `${bytes(x.bytes)} · ${x.pakketten} pakketten`) : null, h('span.sp'),
        x.status === 'queued' ? [h('button.mini', { type: 'button', onclick: () => beslis(x, 'goedkeuren') }, '✅ Goedkeuren'), h('button.mini', { type: 'button', onclick: () => beslis(x, 'weigeren') }, '🙅 Weigeren')] : null,
        x.heeft_bestand ? h('a.mini', { href: bestand(`/api/pcap/${x.id}/pcap`), download: x.id + '.pcap' }, '⬇ .pcap') : null),
      h('p.muted', { style: { margin: '6px 0' } }, x.reden || ''), levensloop(x), x.fout ? callout('err', { style: { marginTop: '6px' } }, x.fout) : null, resultaat(x)), { cls: 's12' }))
        : card('aanvragen', empty('Nog geen opnames.'), { cls: 's12' }));
  }

  async function bronnen() {
    const B = await get('/api/inzicht/analist/bronnen', { vers: true });
    const test = async e => {
      const b = e.currentTarget; b.disabled = true;
      try { const x = await post('/api/inzicht/analist/bronnen/test', {}); toast(`Controle van de bronnen gestart (taak ${x.taak})`, 'ok'); } catch (x) { toast(x.message, 'err'); } finally { b.disabled = false; }
    };
    return h('div', h('.row', { style: { marginBottom: '10px' } }, h('button.btn', { type: 'button', onclick: test }, '↻ Test alle bronnen nu'), h('span.muted', 'Alleen lezen; elke bron vraagt een eigen recht in OPNsense.')),
      table([{ k: 'titel', l: 'Bron', f: r => h('span', h('b.hl', r.titel), h('br'), h('span.muted', r.uitleg || '')) }, { k: 'ok', l: 'Status', v: r => r.ok === true ? 2 : r.ok === false ? 0 : 1,
        f: r => r.ok === true ? tag('ok', 'ok') : r.nooit ? tag('plugin ontbreekt') : r.ok === false ? tag(r.soort_fout === 'recht' ? 'recht ontbreekt' : r.soort_fout || 'fout', 'warn') : tag('nog niet getest') },
        { k: 'recht', l: 'Recht (OPNsense)', wrap: true }, { k: 'tip', l: 'Tip', wrap: true, f: r => r.tip || r.fout || '' }, { k: 'ms', l: 'ms', r: true }, { k: 'ts', l: 'Laatst', f: r => r.ts ? dagTijd(r.ts) : '—' }],
      B.bronnen || [], { sort: 'ok', label: 'bronnen' }));
  }

  async function playbooks() {
    const P = await get('/api/inzicht/playbooks', { vers: true });
    return h('.grid', (P.playbooks || []).map(p => card(p.titel, h('div', h('p', p.uitleg), h('dl.kv', h('dt', 'Claims'), h('dd', (p.claims || []).join(', ') || '(op signalen)'),
      h('dt', 'Controles'), h('dd', (p.controles || []).join(', ')), h('dt', 'Tegencontroles'), h('dd', (p.tegencontroles || []).join(', ') || '—'),
      h('dt', 'Acties'), h('dd', (p.acties || []).map(a => `${a.titel} (${a.methode} ${a.pad})`).join(' · ') || 'alleen labels'), h('dt', 'Hercontrole'), h('dd', `na ${p.hercontrole_u} u`)),
      h('ul.lst', (p.zelf || []).map(z => h('li', dot('mid'), h('.g', h('span', z)))))), { cls: 's6' })));
  }

  t = tabs([['overzicht', 'Overzicht', overzicht], ['runs', 'Runs', runs], ['tools', 'Toolgebruik', tools], ['bewijs', 'Bewijs', bewijs], ['kosten', 'Kosten', kosten], ['tijd', 'Tijd', tijd_],
    ['hypothesen', 'Hypothesen', hypothesen], ['capture', 'Capture', capture], ['bronnen', 'Bronnen', bronnen], ['playbooks', 'Playbooks', playbooks]], huidig, k => { huidig = k; });
  wortel.append(hd('AI-analist', 'De AI verzamelt bewijs met alleen-lezen gereedschap en legt uit; alleen het bewijsmodel beslist. Elke bewering hangt aan een bron, een tijdstip en een bewijs-id.', tag('ext43', 'ai')), t);
  return wortel;
}
