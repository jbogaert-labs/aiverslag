// panels/taakbeheer.js — 📊 taakbeheer (ext18): live CPU per kern, geheugen, swap, uptime, GPU, geladen Ollama-modellen en de
// diensten van deze server; en de processen (sorteren, filteren, aantal) — ook van de firewall zelf (OPNsense-activiteit).
// Ververst elke 2,5 s (server) of 5 s (firewall) zolang het tabblad zichtbaar is; pauzeren kan.
// ext55: de kaart AI-wachter (antwoordt het AI-model, de laatste proef, en bij een storing de reden en wat te doen; 'Nu proeven').
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { getal, duur, tijd } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, meter, empty, fout, callout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { sparkline } from '../ui/grafiek.js';
import { toast } from '../ui/toast.js';
import * as prefs from '../core/prefs.js';

export const titel = 'Taakbeheer';
const keuze = { tab: 'lokaal', q: '', lim: 60, pauze: false };
const mb = v => v == null ? '—' : v >= 1024 ? getal(v / 1024, 2) + ' GB' : getal(v, 0) + ' MB';
const gb = b => b == null ? '—' : getal(b / 1073741824, 1) + ' GB';
const kl = p => p >= 90 ? 'var(--err)' : p >= 70 ? 'var(--mid)' : 'var(--muted)';
const PK = '🧪 Nu proeven';

/** ext55: de kaart AI-wachter. Eén vaste kaart (de kop hiernaast wordt elke 2,5 s opnieuw getekend: dezelfde knoop schuift mee, dus
 *  de knop blijft bezig tijdens een proef). GET bij het openen; 'Nu proeven' kan tot ± 75 s duren (+ meldingen): time-out 150 s.
 *  Mislukt de POST (een fout, een time-out van de proxy), dan opnieuw GET: de kaart toont nooit een verouderde staat. */
function aiWachter() {
  const body = h('div', h('.empty', 'laden…')), knop = h('button.btn.sm', { type: 'button' }, PK);
  const teken = A => {
    const open = A.staat === 'open', p = A.proef || {}, L = A.laatste_run || {}, f3 = (A.fouten || {}).u3 || {};
    const tps = p.tps == null ? '? tok/s' : getal(p.tps, 0) + ' tok/s', vram = p.vram_pct == null ? '?' : getal(p.vram_pct, 0) + ' %';
    body.replaceChildren(
      h('.row', !A.aan ? tag('uit (AI_WACHTER=0)') : open ? tag(`✗ uit (${(A.soorten || {})[A.soort] || A.soort || '?'}) sinds ${tijd(A.sinds)}`, 'warn') : tag('✓ het model antwoordt', 'ok'),
        open && A.verlopen ? h('span.muted', 'de volgende AI-oproep proeft opnieuw') : null, h('span.sp', { style: { flex: 1 } }), A.aan ? knop : null),
      h('dl.kv', { style: { marginTop: '8px' } },
        h('dt', 'laatste proef'), h('dd', p.ts ? `${tijd(p.ts)} · ${p.ok ? 'ok' : p.bezig ? 'onbeslist' : 'mislukt'} · ${tps} · VRAM ${vram}` + (p.ms != null ? ` · ${getal(p.ms / 1000, 1)} s` : '') : 'nog geen: de volgende uurrun proeft'),
        h('dt', 'laatste uurrun'), h('dd', L.run_ts ? `${tijd(L.run_ts)} · ${L.ok ? 'met AI' : 'zonder AI' + (L.soort ? ' (' + L.soort + ')' : '')}` : '—'),
        h('dt', 'AI-oproepen (3 u)'), h('dd', f3.n ? `${f3.fout || 0} van ${f3.n} mislukt` + (f3.timeout ? `, ${f3.timeout} time-out` : '') : 'geen')),
      open && A.reden ? callout('err', { style: { marginTop: '8px' } }, A.reden) : !p.ok && p.fout ? callout('mid', { style: { marginTop: '8px' } }, p.fout) : null,
      p.waarschuwing ? callout('mid', { style: { marginTop: '8px' } }, p.waarschuwing) : null,
      open && A.advies ? h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, A.advies) : null);
  };
  const vernieuw = () => get('/api/inzicht/aiwachter', { vers: true }).then(teken).catch(() => {});
  knop.onclick = async () => {
    knop.disabled = true; knop.textContent = '⏳ proeven…'; body.setAttribute('aria-busy', 'true');
    try {
      const A = await post('/api/inzicht/aiwachter/proef', {}, { timeout: 150000 });
      const p = A.proef || {};
      toast(A.staat === 'open' ? 'Het AI-model antwoordt niet: ' + (A.reden || A.soort || '?') : p.ok ? `Het AI-model antwoordt (${p.tps == null ? '?' : getal(p.tps, 0)} tok/s)` : 'Proef onbeslist: ' + (p.fout || '?'),
        A.staat === 'open' ? 'err' : 'ok');
      teken(A);
    } catch (e) {
      // bv. een 504 van de proxy terwijl de proef op de server nog afloopt: de kaart opnieuw ophalen, nu en als de proef klaar is
      toast(e.message, 'err'); vernieuw(); setTimeout(vernieuw, 8000);
    } finally { knop.disabled = false; knop.textContent = PK; body.removeAttribute('aria-busy'); }
  };
  get('/api/inzicht/aiwachter', { vers: true }).then(teken).catch(e => body.replaceChildren(fout(e)));
  return card('AI-wachter', body, { cls: 's12' });
}

export default async function taakbeheer(params, ctx) {
  if (params[0] === 'firewall') keuze.tab = 'firewall';
  const wortel = h('div'), kop = h('div'), info = h('span.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } });
  const hist = { cpu: [], mem: [] };
  let tbl = null, data = null, timer = null;
  const aiKaart = aiWachter();
  const KOL = {
    lokaal: [{ k: 'pid', l: 'PID', r: true }, { k: 'naam', l: 'Naam' }, { k: 'user', l: 'Gebruiker' }, { k: 'cpu', l: 'CPU %', r: true, f: r => h('span', { class: r.cpu >= 80 ? 'err' : r.cpu >= 30 ? 'mid' : '' }, getal(r.cpu, 1)) },
      { k: 'mem', l: 'RAM %', r: true, f: r => getal(r.mem, 1) }, { k: 'rss', l: 'RAM', r: true, f: r => mb(r.rss) }, { k: 'gpu', l: 'GPU-geh.', r: true, v: r => r.gpu ?? -1, f: r => r.gpu != null ? mb(r.gpu) : '—' },
      { k: 'thr', l: 'Thr', r: true }, { k: 'status', l: 'Status' }, { k: 'cmd', l: 'Opdracht', wrap: true, f: r => h('span.cmd', { title: r.cmd }, r.cmd) }],
    firewall: [{ k: 'pid', l: 'PID', r: true }, { k: 'naam', l: 'Naam' }, { k: 'user', l: 'Gebruiker' }, { k: 'cpu', l: 'CPU %', r: true, f: r => h('span', { class: r.cpu >= 80 ? 'err' : r.cpu >= 30 ? 'mid' : '' }, getal(r.cpu, 1)) },
      { k: 'rss', l: 'RAM', r: true, f: r => mb(r.rss) }, { k: 'virt', l: 'Virt.', r: true, f: r => mb(r.virt) }, { k: 'thr', l: 'Thr', r: true }, { k: 'status', l: 'Status' }, { k: 'tijd', l: 'Tijd' }],
  };
  const zicht = () => { const q = keuze.q.toLowerCase(); return (data?.procs || []).filter(p => !q || `${p.naam} ${p.user} ${p.cmd || ''}`.toLowerCase().includes(q)); };
  function tekenKop() {
    const d = data;
    if (!d) return;
    if (d.fout && !d.procs?.length && keuze.tab === 'firewall') { kop.replaceChildren(fout({ message: d.fout })); return; }
    if (keuze.tab === 'firewall') {
      kop.replaceChildren(h('.grid', card('firewall', h('div', (d.kop || []).length ? h('pre', { style: { maxHeight: '180px' } }, d.kop.join('\n')) : null,
        d.mem?.total ? h('p', { style: { margin: '8px 0 0' } }, `RAM ${mb(d.mem.used)} / ${mb(d.mem.total)} `, meter(100 * d.mem.used / d.mem.total, kl(100 * d.mem.used / d.mem.total))) : null,
        d.fout ? h('p.err', d.fout) : null), { cls: 's12' })));
      return;
    }
    hist.cpu.push(d.cpu || 0); hist.mem.push(d.mem?.pct || 0);
    if (hist.cpu.length > 60) { hist.cpu.shift(); hist.mem.shift(); }
    kop.replaceChildren(h('.grid',
      card(`CPU · ${d.kernen} kernen`, h('div', h('.row', h('b.niveau-groot', { style: { fontSize: '20px', color: kl(d.cpu) } }, getal(d.cpu, 0) + '%'), h('span.muted', 'load ' + (d.load || []).map(x => getal(x, 2)).join(' '))),
        sparkline(hist.cpu, { w: 300, h: 34, min: 0, max: 100, vol: true, col: kl(d.cpu) === 'var(--muted)' ? 'var(--acc)' : kl(d.cpu), label: 'CPU-gebruik' }),
        h('.kernen', (d.per || []).map((p, i) => h('span', { title: `kern ${i}: ${getal(p, 0)}%` }, h('small', '#' + i), h('i', { style: { '--w': p + '%', '--col': kl(p) === 'var(--muted)' ? 'var(--acc)' : kl(p) } }))))), { cls: 's4' }),
      card('geheugen', h('dl.kv', h('dt', 'RAM'), h('dd', `${gb(d.mem?.used)} / ${gb(d.mem?.total)} (${getal(d.mem?.pct, 0)}%) `, meter(d.mem?.pct || 0, kl(d.mem?.pct || 0))),
        h('dt', 'Swap'), h('dd', `${gb(d.swap?.used)} / ${gb(d.swap?.total)} `, meter(d.swap?.pct || 0, kl(d.swap?.pct || 0))), h('dt', 'Cache'), h('dd', gb(d.mem?.cache)), h('dt', 'Uptime'), h('dd', duur(d.uptime))), { cls: 's4' }),
      card('diensten', h('ul.lst', Object.entries(d.diensten || {}).map(([u, s]) => h('li', dot(s === 'active' ? 'ok' : s === 'inactive' ? 'off' : 'err'), h('.g', h('b', { style: { fontWeight: 400 } }, u)), h('span.muted', s)))), { cls: 's4' }),
      (d.gpu || []).length ? d.gpu.map(g => card('GPU · ' + g.naam, h('dl.kv', h('dt', 'Belasting'), h('dd', `${getal(g.util, 0)}% · ${getal(g.temp, 0)} °C · ${getal(g.power, 0)}/${getal(g.power_max, 0)} W `, meter(g.util, kl(g.util))),
        h('dt', 'VRAM'), h('dd', `${mb(g.mem_used)} / ${mb(g.mem_total)} `, meter(100 * g.mem_used / (g.mem_total || 1), kl(100 * g.mem_used / (g.mem_total || 1))))), { cls: 's6' })) : card('GPU', empty('nvidia-smi gaf geen gegevens'), { cls: 's6' }),
      card('Ollama', (d.ollama || []).length ? h('ul.lst', d.ollama.map(m => h('li', h('.g', h('b', m.naam), h('span', `${m.vram != null ? gb(m.vram) + ' in VRAM' : ''}` + (m.grootte && m.vram != null && m.grootte > m.vram ? ` (${gb(m.grootte - m.vram)} op CPU!)` : '') + (m.ctx ? ` · ctx ${getal(m.ctx)}` : '')))))) : empty('geen model geladen'), { cls: 's6' }),
      aiKaart));
  }
  function tekenTabel() {
    const rijen = zicht();
    if (!tbl || tbl.dataset.tab !== keuze.tab) {
      const s = prefs.lees('tb_sort') || 'cpu';
      tbl = table(KOL[keuze.tab], rijen, { sort: KOL[keuze.tab].some(c => c.k === s) ? s : 'cpu', stap: keuze.lim, label: 'processen', min: keuze.tab === 'lokaal' ? '980px' : '760px', leeg: 'Geen processen.' });
      tbl.dataset.tab = keuze.tab;
      tbl.addEventListener('click', e => { const th = e.target.closest('th'); if (th) { const i = [...th.parentNode.children].indexOf(th); if (KOL[keuze.tab][i]) prefs.zet('tb_sort', KOL[keuze.tab][i].k); } });
      tabelVak.replaceChildren(tbl);
    } else tbl.update(rijen);
    info.textContent = `${(data?.procs || []).length} processen · ${tijd(data?.ts || Date.now() / 1000)}:${String(new Date((data?.ts || Date.now() / 1000) * 1000).getSeconds()).padStart(2, '0')}` + (keuze.pauze ? ' · gepauzeerd' : '');
  }
  const tabelVak = h('div');
  async function laad() {
    if (keuze.pauze || document.hidden || !ctx.actueel()) return;
    const tab = keuze.tab;
    try {
      const d = await get('/api/taak/' + tab, { vers: true, timeout: 8000 });
      if (tab !== keuze.tab || !ctx.actueel()) return;              // intussen een ander tabblad: dit antwoord hoort er niet meer bij
      data = d; tekenKop(); tekenTabel();
    } catch (e) { if (tab === keuze.tab) kop.replaceChildren(fout(e)); }
  }
  const plan = () => { clearInterval(timer); timer = setInterval(laad, keuze.tab === 'lokaal' ? 2500 : 5000); };
  ctx.opruimen.push(() => clearInterval(timer));
  const tabKn = [['lokaal', '🖥️ Deze server'], ['firewall', '🧱 Firewall']].map(([k, l]) => h('button', { type: 'button', role: 'tab', 'aria-selected': String(keuze.tab === k), class: keuze.tab === k ? 'on' : '', onclick: () => {
    keuze.tab = k; tabKn.forEach(b => { const aan = b.textContent === l; b.classList.toggle('on', aan); b.setAttribute('aria-selected', String(aan)); }); data = null; tbl = null; kop.replaceChildren(h('.empty', 'laden…')); laad(); plan();
  } }, l));
  const snel = [['Meeste CPU', 'cpu'], ['Meeste RAM', 'rss'], ['GPU', 'gpu']].map(([l, k]) => h('button.mini', { type: 'button', onclick: () => { prefs.zet('tb_sort', k); tbl = null; tekenTabel(); } }, l));
  const pauze = h('button.mini', { type: 'button', 'aria-pressed': 'false', onclick: () => { keuze.pauze = !keuze.pauze; pauze.textContent = keuze.pauze ? '▶ Verder' : '⏸ Pauze'; pauze.setAttribute('aria-pressed', String(keuze.pauze)); if (!keuze.pauze) laad(); else tekenTabel(); } }, '⏸ Pauze');
  const lim = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Aantal rijen', onchange: e => { keuze.lim = +e.target.value; tbl = null; tekenTabel(); } }, [[30, '30'], [60, '60'], [150, '150'], [100000, 'alle']].map(([v, l]) => h('option', { value: v, selected: keuze.lim === v }, l + ' rijen')));
  const zoek = h('input.inp', { type: 'search', placeholder: 'filter op naam, gebruiker of opdracht…', value: keuze.q, 'aria-label': 'Processen filteren', oninput: e => { keuze.q = e.target.value; tekenTabel(); } });
  kop.replaceChildren(h('.empty', 'laden…'));
  wortel.append(hd('Taakbeheer', 'Live: processor, geheugen, GPU, AI-modellen en diensten van deze server, en de processen — ook van de firewall.'),
    h('.tabs', { role: 'tablist' }, tabKn), kop,
    h('.row', { style: { margin: '14px 0 8px' } }, h('div', { style: { flex: 1, minWidth: '200px' } }, zoek), snel, lim, pauze, info), tabelVak);
  laad(); plan();
  return wortel;
}
