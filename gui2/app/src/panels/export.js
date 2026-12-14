// panels/export.js — 📦 Export (ext42, V5 fase 3): een exportpakket van de laatste 7 of 30 dagen voor een externe AI (Claude, …):
// items, oordelen, incidenten, detecties, blokkades, bewijsmodel, analist-acties, prompts, statistiek, prestaties, config en schema.
// Optioneel geanonimiseerd (publieke IP's → RFC 5737, namen/MAC's/domeinen → pseudoniemen; de sleutel export.map blijft hier, 0600).
// Een geheimenscanner blokkeert het pakket bij een treffer. Tabbladen: Export maken · Download · Geschiedenis · Status.
import { h } from '../core/dom.js';
import { get, post, bestand } from '../core/api.js';
import { dagTijd, bytes, rel, duur } from '../core/fmt.js';
import { store } from '../core/store.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';

export const titel = 'Export';
const STATUS = { wacht: ['in de wachtrij', 'mid'], bezig: ['bezig', 'acc'], klaar: ['klaar', 'ok'], geblokkeerd: ['GEBLOKKEERD (geheim gevonden)', 'warn'], fout: ['mislukt', 'warn'] };
const st = s => tag((STATUS[s] || [s])[0], (STATUS[s] || [, ''])[1]);
const BESTANDEN = [['items.jsonl', 'v1-items van de periode'], ['oordelen.jsonl', 'oordelen van het bewijsmodel'], ['incidenten.jsonl', 'incidenten met fasen en bewijs'],
  ['detecties.jsonl', 'detecties (DGA, tunnel, beacon, …)'], ['blokkades.jsonl', 'blokkades met advies'], ['bewijsmodel.jsonl', 'bewijs, bron, gewicht, REL-score, tegenbewijs, tijdstip'],
  ['analist_acties.jsonl', 'tool, tokens, looptijd, resultaat'], ['prompts/prompt_NNN.json', 'AI-oproepen (steekproef)'], ['stats.json', 'tellingen en verdelingen'],
  ['performance.json', 'API-latenties, AI-tijden, wachtrij, scheduler, DB-querytijden'], ['config.json', 'instellingen zonder geheimen'], ['schema.json', 'JSON-schema van elk bestand'],
  ['README.md', 'uitleg + opdracht voor de externe AI']];

export default async function exporteer(params, ctx) {
  let L;
  const laad = async () => { L = await get('/api/inzicht/export', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Export'), fout(e, () => location.reload())); }
  const wortel = h('div');
  let huidig = params[0] || 'maken', t;
  const ververs = async () => { try { await laad(); t?.kies(huidig); } catch (e) { toast(e.message, 'err'); } };
  ctx.op('werk_klaar', d => { if (d?.soort === 'export') ververs(); });

  function maken() {
    const ins = L.instellingen || {};
    const dagen = h('select.inp', { 'aria-label': 'periode', style: { width: 'auto' } }, [7, 14, 30].filter(d => d <= (ins.dagen_max || 30)).map(d => h('option', { value: d }, `laatste ${d} dagen`)));
    const anoniem = h('input', { type: 'checkbox', id: 'exp-anoniem' });
    const prompts = h('input.inp', { type: 'number', min: 0, max: 1000, value: ins.prompts ?? 50, 'aria-label': 'aantal prompts', style: { maxWidth: '110px' } });
    const start = async e => {
      const b = e.currentTarget;   // nu lezen: na de await van bevestig() is e.currentTarget null (en faalde de knop stil)
      const body = { dagen: Number(dagen.value), anoniem: anoniem.checked, prompts: Number(prompts.value) };
      const r = await bevestig({ titel: 'export maken', tekst: `Export van de laatste ${body.dagen} dagen${body.anoniem ? ', geanonimiseerd' : ''} met ${body.prompts} prompts. De werker bouwt het pakket; een geheimenscan blokkeert het bij een treffer.`,
        reden: false, knop: '📦 Export maken', api: `POST /api/inzicht/export/maak ${JSON.stringify(body)}` });
      if (!r) return;
      b.disabled = true;
      try { const x = await post('/api/inzicht/export/maak', body); toast(x.melding || 'Export gestart', x.ok === false ? 'err' : 'ok'); await ververs(); }
      catch (x) { toast(x.message, 'err'); } finally { b.disabled = false; }
    };
    const bezig = (L.exports || []).filter(x => ['wacht', 'bezig'].includes(x.status));
    const w = store.state.werk || {};
    return h('.grid',
      card('nieuwe export', h('div',
        h('.row', dagen, h('label.chk', { for: 'exp-anoniem' }, anoniem, 'geanonimiseerd'), h('label.chk', 'prompts ', prompts),
          h('button.btn', { type: 'button', onclick: start, disabled: bezig.length > 0 }, '📦 Export maken')),
        bezig.length ? callout('mid', { style: { marginTop: '10px' } }, `Er loopt een export (${bezig.map(x => x.id).join(', ')}); ${(w.lopend || []).filter(x => x.soort === 'export').map(x => x.voortgang?.fase).filter(Boolean).join(', ') || 'even geduld'}.`) : null,
        h('p.muted', { style: { fontSize: '12px', marginTop: '10px' } }, `Grootte ≤ ${ins.max_mb || 20} MB (anders minder prompts en rijen). Bewaard: de laatste ${ins.bewaar || 10} exports.`
          + (ins.alleen_lan ? ' Downloaden kan alleen vanaf het eigen netwerk.' : ''))), { cls: 's7' }),
      card('anonimisering', h('ul.lst', [['Publieke IP-adressen', 'consistent naar documentatieadressen (RFC 5737: 192.0.2.x, 198.51.100.x, 203.0.113.x; IPv6 2001:db8::)'],
        ['Toestellen, gebruikers, MAC-adressen, domeinen', 'consistente pseudoniemen: HOST_001, USER_001, MAC_001, DOMAIN_001.tld'],
        ['Sleutel (export.map)', 'blijft op deze server (rechten 0600) en zit nooit in het pakket; voorstellen met pseudoniemen worden bij het importeren teruggezet']]
        .map(x => h('li', h('.g', h('b', x[0]), h('span', x[1]))))), { cls: 's5' }),
      card('wat zit erin', h('ul.lst', BESTANDEN.map(([n, u]) => h('li', h('.g', h('b.hl', n), h('span', u))))), { cls: 's6' }),
      card('opdracht voor de externe AI', h('div', h('p.muted', { style: { fontSize: '12px' } }, 'Staat ook in README.md van het pakket. Het antwoord (bijsturing.json) importeer je in Voorstellen.'),
        h('pre', { style: { maxHeight: '260px', overflow: 'auto', whiteSpace: 'pre-wrap' } }, L.sjabloon || ''),
        h('.row', h('button.mini', { type: 'button', onclick: () => navigator.clipboard?.writeText(L.sjabloon || '').then(() => toast('Gekopieerd', 'ok')) }, '📋 Kopieer opdracht'),
          h('button.mini', { type: 'button', onclick: () => dialog('sjabloon bijsturing.json', h('pre', L.bijsturing_sjabloon ? JSON.stringify(L.bijsturing_sjabloon, null, 1) : '')) }, 'formaat bijsturing.json'),
          h('a.mini', { href: '#voorstellen/importeren' }, '→ Voorstellen'))), { cls: 's6' }));
  }

  function download() {
    const klaar = (L.exports || []).filter(x => x.status === 'klaar' && x.download);
    if (!klaar.length) return empty('Nog geen export om te downloaden. Maak er een in het tabblad "Export maken".');
    return table([
      { k: 'naam', l: 'Pakket', f: r => h('span', h('b.hl', r.naam || r.id), h('br'), h('span.muted', dagTijd(r.ts))) },
      { k: 'dagen', l: 'Periode', f: r => `${r.dagen} d` }, { k: 'anoniem', l: 'Anoniem', f: r => r.anoniem ? tag('ja', 'ok') : tag('nee') },
      { k: 'bytes', l: 'Grootte', r: true, f: r => bytes(r.bytes) }, { k: 'downloads', l: 'Downloads', r: true },
      { k: 'x', l: '', vast: true, f: r => h('a.btn', { href: bestand(`/api/export/${r.id}/zip`), download: r.naam || '' }, '⬇ Download') }], klaar, { sort: 'naam', label: 'exports om te downloaden' });
  }

  function geschiedenis() {
    const lijst = L.exports || [];
    if (!lijst.length) return empty('Nog geen exports.');
    return h('div', lijst.map(x => card(`${x.id}`, h('div',
      h('.row', st(x.status), tag(`${x.dagen} d`), x.anoniem ? tag('geanonimiseerd', 'ok') : null, x.bytes ? tag(bytes(x.bytes)) : null, h('span.muted', dagTijd(x.ts) + (x.duur_s ? ' · ' + duur(x.duur_s) : '')),
        h('span.sp'), x.download ? h('a.mini', { href: bestand(`/api/export/${x.id}/zip`), download: x.naam || '' }, '⬇') : null,
        !['wacht', 'bezig'].includes(x.status) ? h('button.mini', { type: 'button', onclick: async () => {
          const r = await bevestig({ titel: 'export verwijderen', tekst: `Export ${x.id} en het zip-bestand verwijderen?`, reden: false, gevaar: true, knop: '🗑 Verwijderen', api: `POST /api/inzicht/export/weg {"id":"${x.id}"}` });
          if (!r) return;
          try { await post('/api/inzicht/export/weg', { id: x.id }); toast('Verwijderd', 'ok'); ververs(); } catch (e) { toast(e.message, 'err'); }
        } }, '🗑') : null),
      x.fout ? callout('err', { style: { marginTop: '8px' } }, x.fout) : null,
      x.scan ? h('div', { style: { marginTop: '8px' } }, h('.muted.klein-kop', 'geheimenscan'),
        x.scan.ok ? h('p.ok', '✓ geen geheimen gevonden') : h('div', h('p.err', `✗ ${x.scan.n} treffer(s) — pakket geblokkeerd. De waarden zelf worden nooit getoond.`),
          table([{ k: 'bestand', l: 'Bestand' }, { k: 'regel', l: 'Regel', r: true }, { k: 'soort', l: 'Soort' }, { k: 'lengte', l: 'Lengte', r: true },
            { k: 'voorvertoning', l: 'Voorvertoning', f: r => h('code', r.voorvertoning || '') },
            { k: 'x', l: '', vast: true, f: r => h('button.mini', { type: 'button', onclick: async () => {
              const b = await bevestig({ titel: 'geen geheim', tekst: `De treffer ${r.sha256_kort} (${r.soort}) is geen geheim en mag voortaan in een export.`, knop: 'Uitzondering opslaan',
                api: `POST /api/inzicht/export/uitzondering {"export":"${x.id}","sha":"${r.sha256_kort}"}` });
              if (!b) return;
              try { await post('/api/inzicht/export/uitzondering', { export: x.id, sha: r.sha256_kort, reden: b.reden || 'geen geheim' }); toast('Uitzondering opgeslagen', 'ok'); } catch (e) { toast(e.message, 'err'); }
            } }, 'geen geheim') }], x.scan.bevindingen || [], { label: 'treffers', stap: 20 }))) : null,
      x.tellingen && Object.keys(x.tellingen).length ? h('.row', { style: { marginTop: '8px', flexWrap: 'wrap' } }, Object.entries(x.tellingen).map(([k, v]) => tag(`${k}: ${v}`))) : null), { cls: 's12' })));
  }

  async function status() {
    const [s, w] = await Promise.all([get('/api/inzicht/export/status', { vers: true }), get('/api/inzicht/werk', { vers: true })]);
    const tab = (s.werkdb?.tabellen) || {};
    return h('.grid',
      h('.kpis', { style: { gridColumn: '1 / -1' } }, kpi('wachtrij', w.wacht ?? 0, { cls: w.wacht ? 'mid' : 'ok' }), kpi('lopend', (w.lopend || []).length), kpi('werk.db', bytes(s.werkdb?.bytes)),
        kpi('laatste scan', s.scan_laatst ? (s.scan_laatst.ok ? 'schoon' : `${s.scan_laatst.n} treffer(s)`) : '—', { cls: s.scan_laatst && !s.scan_laatst.ok ? 'err' : 'ok' }),
        kpi('export.map', s.map?.bestaat ? 'aanwezig' : 'nog niet', { d: s.map?.n ? Object.entries(s.map.n).map(([k, v]) => `${k} ${v}`).join(' · ') : '' })),
      card('werker en wachtrij', h('div', h('dl.kv', h('dt', 'Werker'), h('dd', s.werker?.aan ? 'aan' : 'uit (V5_WERKER=0)'), h('dt', 'Laatste zelftest'), h('dd', s.werker?.laatst ? String(s.werker.laatst).slice(0, 120) : '—'),
        h('dt', 'Deadline per beurt'), h('dd', duur(s.werker?.deadline_s))),
        table([{ k: 'id', l: '#', r: true }, { k: 'soort', l: 'Soort' }, { k: 'status', l: 'Status', f: r => tag(r.status, r.status === 'klaar' ? 'ok' : r.status === 'fout' ? 'warn' : 'mid') },
          { k: 'aangemaakt', l: 'Aangemaakt', f: r => dagTijd(r.aangemaakt) }, { k: 'fout', l: 'Fout', wrap: true }], s.taken || [], { sort: 'id', label: 'taken', stap: 15 })), { cls: 's7' }),
      card('werk.db', h('dl.kv', Object.entries(tab).flatMap(([k, v]) => [h('dt', k), h('dd.num', String(v))])), { cls: 's5' }),
      card('prestaties (24 u)', h('div', Object.entries(s.prestaties || {}).map(([soort, rijen]) => h('div', { style: { marginBottom: '10px' } }, h('.muted.klein-kop', soort),
        table([{ k: 'naam', l: 'Wat', wrap: true }, { k: 'n', l: 'n', r: true }, { k: 'p50', l: 'p50 (s)', r: true }, { k: 'p95', l: 'p95 (s)', r: true }, { k: 'totaal_s', l: 'totaal (s)', r: true }],
          rijen, { sort: 'totaal_s', label: soort, stap: 8 })))), { cls: 's12' }));
  }

  t = tabs([['maken', 'Export maken', maken], ['download', 'Download', download], ['geschiedenis', 'Geschiedenis', geschiedenis], ['status', 'Status', status]], huidig,
    k => { huidig = k; });
  wortel.append(hd('Export', 'Pakket voor een externe AI: alles wat AIverslag zag en besliste, met het bewijsmodel. Geheimen blokkeren de export; anonimiseren is optioneel.', tag('ext42', 'ai')), t);
  return wortel;
}
