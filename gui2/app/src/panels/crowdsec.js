// panels/crowdsec.js — 🛡️ CrowdSec & CTI (ext9 + ext8): dienst, blocklist, firewall-bouncer, alerts en lokale bans (met unban),
// bouncers en agents, de hub, en CrowdSec CTI: budget, zelf een IP opzoeken (kost 1 van je budget), resultaten in cache en het
// logboek (ook geweigerde aanvragen).
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { getal, rel, kort, notatie } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { tabs } from '../ui/tabs.js';
import { hbars, sparkline } from '../ui/grafiek.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'CrowdSec & CTI';
let tab = 'ov';
const ago = x => { if (!x) return '-'; const t = typeof x === 'number' ? x : Date.parse(String(x).replace(' ', 'T')) / 1000; return isFinite(t) ? rel(t) : String(x); };

export default async function crowdsec(params, ctx) {
  let d;
  const laad = async () => { d = await get('/api/crowdsec/overzicht', { vers: true, timeout: 45000 }); };
  try { await laad(); } catch (e) { return h('div', hd('CrowdSec & CTI'), fout(e, () => location.reload())); }

  function overzicht() {
    const fwb = (d.bouncers || []).filter(b => /firewall/i.test((b.type || '') + (b.naam || '')));
    const top = d.top24 || {}, cti = d.cti || {};
    return h('div',
      h('.kpis', { style: { marginBottom: '12px' } },
        kpi('service', d.status || '?', { cls: d.status === 'running' ? 'ok' : 'err' }),
        kpi('blocklist', getal(d.blocklist), { cls: (d.blocklist || 0) < 100 ? 'err' : '', d: "IP's in de pf-tabellen", spark: (d.blocklist_hist || []).length > 1 ? sparkline(d.blocklist_hist, { w: 70, h: 22 }) : null }),
        kpi('firewall-bouncer', fwb.length ? (fwb.some(b => b.oud) ? 'haalt niet op' : 'actief') : '?', { cls: fwb.some(b => b.oud) ? 'err' : fwb.length ? 'ok' : '', d: fwb.map(b => `${b.versie || ''} · ${ago(b.laatst)}`).join(' · ') }),
        kpi('alerts 24 u', top.n ?? 0, { d: (top.scenarios || []).slice(0, 2).map(([s, n]) => `${String(s).split('/').pop()} ${n}`).join(' · ') }),
        kpi('tegengehouden', d.fw_hits?.n != null ? kort(d.fw_hits.n) : '-', { d: d.fw_hits?.n != null ? `pakketten van ${getal(d.fw_hits.src)} bronnen (${d.fw_hits.uren} u)` : 'na de volgende run' }),
        kpi('lokale bans', (d.decisions || []).length, { d: 'door je eigen CrowdSec' }),
        cti.actief && cti.budget ? kpi('CTI-budget', `${cti.budget.maand}/${cti.budget.max}`, { d: `${cti.budget.vandaag} vandaag · ${(cti.cache || []).length} in cache` }) : null),
      h('.grid',
        card('bouncers & agents', table([{ k: 'naam', l: 'Naam', f: r => h('span', r.naam, r.agent ? tag('agent') : null) }, { k: 'versie', l: 'Versie' }, { k: 'laatst', l: 'Laatst contact', f: r => h('span', { class: r.oud ? 'err' : '' }, ago(r.laatst)) }],
          [...(d.bouncers || []), ...(d.agents || []).map(a => ({ ...a, agent: true }))], { sort: 'naam', asc: true, label: 'bouncers en agents', leeg: 'Geen gegevens.', min: '420px' }), { cls: 's7' }),
        card('hub (collecties)', (d.hub || []).length ? h('ul.klein-lijst', d.hub.map(x => h('li', x))) : empty('Nog geen hub-gegevens (volgt na een run).'), { cls: 's5' })));
  }

  function alerts() {
    const top = d.top24 || {};
    return h('.grid',
      card("top 24 u · scenario's", (top.scenarios || []).length ? hbars(top.scenarios.map(([s, n]) => [String(s).split('/').pop(), n, 'var(--c2)'])) : empty('-'), { cls: 's6' }),
      card('top 24 u · landen', (top.landen || []).length ? hbars(top.landen.map(([l, n]) => [l, n, 'var(--c1)'])) : empty('-'), { cls: 's6' }),
      card('laatste alerts', table([{ k: 'tijd', l: 'Tijd', f: r => ago(r.tijd) }, { k: 'ip', l: 'IP', f: r => rich(r.ip) }, { k: 'scenario', l: 'Scenario', wrap: true }, { k: 'land', l: 'Land' }, { k: 'as', l: 'AS', wrap: true },
        { k: 'ban', l: 'Ban', f: r => r.ban ? tag('ja', 'warn') : 'nee' }], d.alerts || [], { sort: 'tijd', label: 'alerts', leeg: 'Geen gegevens.', min: '640px' }), { cls: 's12' }),
      card('lokale bans (eigen beslissingen)', table([{ k: 'waarde', l: 'IP / waarde', f: r => rich(r.waarde) }, { k: 'type', l: 'Type' }, { k: 'reden', l: 'Reden', wrap: true }, { k: 'tot', l: 'Tot' },
        { k: 'x', l: '', vast: true, f: r => r.id ? h('button.mini.x', { type: 'button', onclick: async () => {
          if (!(await bevestig({ titel: 'unban', tekst: `Ban van ${r.waarde} opheffen?`, api: `POST /api/crowdsec/unban/${r.id}`, knop: 'Unban', reden: false }))) return;
          try { const x = await post('/api/crowdsec/unban/' + encodeURIComponent(r.id)); toast(x?.result || 'Gedaan', /^HTTP 2/.test(x?.result || '') ? 'ok' : 'err'); await laad(); t.kies('al'); } catch (e) { toast(e.message, 'err'); }
        } }, 'Unban') : '' }], d.decisions || [], { sort: 'tot', label: 'lokale bans', leeg: 'Geen gegevens.', min: '560px' }), { cls: 's12' }));
  }

  async function ctiTab() {
    const c = await get('/api/cti', { vers: true });
    if (!c.actief) return callout('mid', 'CrowdSec CTI staat uit: zet CS_CTI_KEY in /etc/aiverslag.env en herstart aiverslag-web.');
    const pct = Math.min(100, (c.maand || 0) / (c.max || 1) * 100);
    const cache = d.cti?.cache || [], log = d.cti?.log || [];
    const ip = h('input.inp', { type: 'text', placeholder: 'IP-adres', style: { maxWidth: '200px' }, 'aria-label': 'IP-adres om op te zoeken' });
    const reden = h('input.inp', { type: 'text', placeholder: 'Reden (bv. mijn NAS praat ermee)', 'aria-label': 'Reden' });
    const res = h('p.hl', { style: { margin: '6px 0 0', fontSize: '12.5px' }, 'aria-live': 'polite' });
    const zoek = async () => {
      const v = ip.value.trim();
      if (!v) return;
      const c2 = cache.find(x => x.ip === v);
      if (c2) { res.textContent = 'Uit cache (gratis): ' + (c2.tekst || c2.oordeel); return; }
      if (!(await bevestig({ titel: 'CTI opzoeken', tekst: `Dit kost 1 van je CTI-budget (${c.maand}/${c.max}). Doorgaan?`, api: `POST /api/cti/lookup {"ip":"${v}","reden":"…"}`, knop: 'Opzoeken', reden: false }))) return;
      res.textContent = 'Bezig...';
      try { const r = await post('/api/cti/lookup', { ip: v, reden: reden.value.trim() || 'handmatig via de webpagina' }); res.textContent = r?.tekst || r?.status || 'Klaar'; await laad(); }
      catch (e) { res.textContent = e.status === 429 ? 'Te veel opzoekingen na elkaar (6 per minuut).' : e.message; }
    };
    const filt = h('input.inp', { type: 'search', placeholder: 'Zoeken in cache en logboek...', 'aria-label': 'Zoeken in cache en logboek' });
    const tCache = table([{ k: 'ip', l: 'IP', f: r => rich(r.ip) }, { k: 'oordeel', l: 'Oordeel', f: r => h('span', { class: r.oordeel === 'kwaadaardig' ? 'err' : r.oordeel === 'verdacht' ? 'mid' : 'muted' }, r.oordeel + (r.score != null ? ` (${r.score}/5)` : '')) },
      { k: 'ts', l: 'Wanneer', f: r => ago(r.ts) }, { k: 'tekst', l: 'Details', wrap: true }], cache, { sort: 'ts', label: 'CTI-cache', leeg: 'Geen gegevens.', min: '560px' });
    const tLog = table([{ k: 'ts', l: 'Wanneer', f: r => ago(r.ts) }, { k: 'ip', l: 'IP' }, { k: 'bron', l: 'Door' }, { k: 'prio', l: 'Prio' }, { k: 'status', l: 'Status', f: r => h('span', { class: /geweigerd|fout/.test(r.status || '') ? 'muted' : '' }, r.status) }, { k: 'reden', l: 'Reden', wrap: true }],
      log, { sort: 'ts', label: 'CTI-logboek', leeg: 'Geen gegevens.', min: '640px' });
    filt.oninput = () => { const q = filt.value.toLowerCase(); tCache.update(cache.filter(x => JSON.stringify(x).toLowerCase().includes(q))); tLog.update(log.filter(x => JSON.stringify(x).toLowerCase().includes(q))); };
    return h('.grid',
      card('budget deze maand', h('div', h('p', { style: { margin: '0 0 6px' } }, `${c.maand} van ${c.max} gebruikt · ${c.vandaag} vandaag (max ${c.dagmax}) · nu vrij: ${c.normaal_vrij} normaal / ${c.hoog_vrij} prio hoog`),
        h('.progress', h('i', { style: { '--w': pct + '%', '--col': pct > 90 ? 'var(--err)' : pct > 70 ? 'var(--mid)' : 'var(--ok)' } })),
        c.geblokkeerd_tot ? h('p.mid', { style: { fontSize: '12px' } }, 'Opzoekingen gepauzeerd tot ' + new Date(c.geblokkeerd_tot * 1000).toLocaleString(notatie())) : null), { cls: 's6' }),
      card('zelf opzoeken', h('div', h('.row', ip, h('div', { style: { flex: 1, minWidth: '160px' } }, reden), h('button.btn.sm', { type: 'button', onclick: zoek }, 'Opzoeken')), res,
        h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '6px 0 0' } }, 'Alleen publieke adressen, niet je WAN-adres, niet wat al op de blocklist staat; de reden moet minstens 8 tekens hebben.')), { cls: 's6' }),
      h('.s12', filt),
      card('resultaten in cache', tCache, { cls: 's12' }),
      card('logboek (ook geweigerde aanvragen)', tLog, { cls: 's12' }));
  }

  const t = tabs([['ov', 'Overzicht', async () => overzicht()], ['al', 'Alerts & bans', async () => alerts()], ['cti', 'CTI', ctiTab]], params[0] || tab, k => { tab = k; });
  ctx.op('gebeurtenis', g => { if (g?.bron === 'crowdsec' && tab !== 'cti') laad().then(() => { if (ctx.actueel()) t.kies(tab); }).catch(() => {}); });
  return h('div', hd('CrowdSec & CTI', 'Je eigen CrowdSec (alerts, bans, blocklist, bouncers) en CrowdSec CTI om een publiek IP-adres op te zoeken.'), t);
}
