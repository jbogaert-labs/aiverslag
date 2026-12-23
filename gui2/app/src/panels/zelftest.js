// panels/zelftest.js — 🩺 zelftest (ext19): alle koppelingen en voorwaarden in één keer nagekeken (OPNsense-API en rechten, CrowdSec,
// Zenarmor, AI en GPU, analyse, opslag, meldingen, extra bronnen, webbeveiliging), per groep met wat je moet doen. Optioneel met een
// AI-snelheidstest (tot een minuut). Kopieer als tekst om ergens te plakken.
import { h } from '../core/dom.js';
import { get, qs } from '../core/api.js';
import { dagTijd, tijd, notatie } from '../core/fmt.js';
import { card, hd, kpi, dot, empty, fout } from '../ui/kaart.js';
import { toast } from '../ui/toast.js';
import { dialog } from '../ui/dialoog.js';

export const titel = 'Zelftest';
const VOLG = { fout: 0, 'let op': 1, ok: 2, 'nog niet gebeurd': 3, 'niet ingesteld': 4, 'niet van toepassing': 5 };
const DOT = { ok: 'ok', 'let op': 'mid', fout: 'err', 'niet ingesteld': 'off', 'nog niet gebeurd': 'off', 'niet van toepassing': 'off' };

export default async function zelftest(params, ctx) {
  const wortel = h('div'), lijst = h('div'), status = h('span.muted', { role: 'status' }), sam = h('.kpis', { style: { marginBottom: '12px' } });
  let d = null, bezig = false;
  async function draai(ai) {
    if (bezig) return;
    bezig = true; status.textContent = ai ? 'bezig, inclusief AI-snelheidstest (tot 1 min)…' : 'bezig…'; lijst.style.opacity = '.5';
    try { d = await get('/api/zelftest' + qs({ ai: ai ? 1 : 0 }), { vers: true, timeout: 120000 }); teken(); status.textContent = 'klaar om ' + tijd(Date.now() / 1000); }
    catch (e) { status.textContent = 'fout: ' + e.message; }
    lijst.style.opacity = ''; bezig = false;
  }
  function teken() {
    const a = d.aantal || {};
    sam.replaceChildren(kpi('ok', a.ok || 0, { cls: 'ok' }), kpi('let op', a['let op'] || 0, { cls: a['let op'] ? 'mid' : '' }), kpi('fout', a.fout || 0, { cls: a.fout ? 'err' : 'ok' }), kpi('niet ingesteld', a['niet ingesteld'] || 0),
      ...[a['nog niet gebeurd'] ? kpi('nog niet gebeurd', a['nog niet gebeurd'], { d: 'komt vanzelf' }) : null, a['niet van toepassing'] ? kpi('niet van toepassing', a['niet van toepassing']) : null].filter(Boolean));
    const groepen = [];
    for (const c of d.checks || []) { let g = groepen.find(x => x[0] === c.groep); if (!g) { g = [c.groep, []]; groepen.push(g); } g[1].push(c); }
    lijst.replaceChildren(h('.grid', groepen.map(([g, cs]) => card(g, h('ul.lst', cs.sort((x, y) => (VOLG[x.status] ?? 4) - (VOLG[y.status] ?? 4)).map(c => h('li', { style: { alignItems: 'flex-start' } },
      h('span', { title: c.status, style: { marginTop: '4px' } }, dot(DOT[c.status] || 'off')), h('.g', h('b', c.naam), ['nog niet gebeurd', 'niet van toepassing'].includes(c.status) ? h('span.muted', c.status) : null, h('span', c.detail || ''), c.tip ? h('span.mid', '→ ' + c.tip) : null), h('span.dim.num', c.ms != null ? c.ms + ' ms' : '')))),
    { cls: 's6', accent: cs.some(c => c.status === 'fout') ? 'err' : cs.some(c => c.status === 'let op') ? 'mid' : '' }))));
  }
  const tekst = () => 'Zelftest LabSentry ' + new Date((d?.ts || Date.now() / 1000) * 1000).toLocaleString(notatie()) + '\n' + (d?.checks || []).map(c => `[${c.status}] ${c.groep} / ${c.naam}: ${c.detail || ''}${c.tip ? ' -> ' + c.tip : ''}`).join('\n');
  wortel.append(
    hd('Zelftest', 'Alle koppelingen en voorwaarden in één keer nagekeken, per groep met wat je moet doen.',
      h('.row', h('button.btn', { type: 'button', onclick: () => draai(false) }, '↻ Opnieuw'), h('button.btn.alt', { type: 'button', onclick: () => draai(true) }, '⚡ Met AI-snelheidstest'),
        h('button.btn.alt', { type: 'button', onclick: async () => {
          if (!d) return;
          try { await navigator.clipboard.writeText(tekst()); toast('Gekopieerd', 'ok'); }
          catch { const ta = h('textarea.inp', { rows: 14, readonly: true }, tekst()); dialog('zelftest als tekst', ta); requestAnimationFrame(() => ta.select()); }
        } }, '📋 Kopieer als tekst'))),
    sam, h('div', { style: { marginBottom: '10px' } }, status), lijst);
  draai(false);
  return wortel;
}
