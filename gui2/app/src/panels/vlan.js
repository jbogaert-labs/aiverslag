// panels/vlan.js — 🧱 VLAN-beleid (ext22): rij = van, kolom = naar; klik een cel: – (niet controleren) → ✓ (mag) → ✕ (mag niet).
// Een rol vult de rij in. Opslaan, en nu controleren tegen de verbindingen, het firewall-log en de regels: schendingen knipperen
// rood, regels die verboden verkeer toelaten krijgen een oranje rand.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd, getal } from '../core/fmt.js';
import { card, hd, tag, empty, fout, callout } from '../ui/kaart.js';
import { toast } from '../ui/toast.js';
import * as fx from '../core/fx.js';

export const titel = 'VLAN-beleid';
const DOEL = [['internet', '🌐 Internet', 'internet'], ['beheer', '🔐 Firewall-beheer', 'GUI/SSH (22, 80, 443, 8443, 4443)']];
const VOLG = { '': 'ja', ja: 'nee', nee: '' };

export default async function vlan(params, ctx) {
  let d;
  try { d = await get('/api/vlan', { vers: true }); } catch (e) { return h('div', hd('VLAN-beleid'), fout(e, () => location.reload())); }
  const nets = (d.nets || []).map(n => ({ ...n }));
  const beleid = { ...(d.beleid || {}) };
  let laatste = d.laatste || {}, vuil = false;
  const wortel = h('div');
  const naam = id => id === 'internet' ? 'internet' : id === 'beheer' ? 'firewall-beheer' : nets.find(n => n.id === id)?.naam || id;
  const ROL = d.rollen || {};
  const preset = (rol, van) => {
    const doelen = [...nets.map(n => n.id), 'internet', 'beheer'].filter(x => x !== van);
    for (const t of doelen) {
      let v = beleid[`${van}|${t}`] || '';
      if (rol === 'vertrouwd' || rol === 'beheer') v = 'ja';
      else if (rol === 'servers') v = t === 'internet' ? 'ja' : t === 'beheer' ? 'nee' : '';
      else if (rol === 'iot' || rol === 'gast') v = t === 'internet' ? 'ja' : 'nee';
      else if (rol === 'camera') v = 'nee';
      beleid[`${van}|${t}`] = v;
    }
  };

  async function opslaan(stil) {
    try { await post('/api/vlan', { nets: nets.map(n => ({ id: n.id, naam: n.naam, rol: n.rol || '' })), beleid }); vuil = false; if (!stil) { toast('Opgeslagen ✓ (wordt elke run gecontroleerd)', 'ok'); fx.vonk(); } return true; }
    catch (e) { toast('Opslaan mislukt: ' + e.message, 'err'); return false; }
  }
  async function controleer(knop) {
    knop.disabled = true;
    if (vuil && !(await opslaan(true))) { knop.disabled = false; return; }
    toast('Controleren… (verbindingen, firewall-log en regels)');
    try { laatste = await post('/api/vlan/check', {}, { timeout: 120000 }) || {}; toast('Gecontroleerd om ' + dagTijd(laatste.ts), 'ok'); teken(); }
    catch (e) { toast('Controle mislukt: ' + e.message, 'err'); }
    knop.disabled = false;
  }

  function teken() {
    if (!nets.length) { wortel.replaceChildren(hd('VLAN-beleid'), callout('mid', 'Geen netwerken met een privé-subnet gevonden via de OPNsense-API.')); return; }
    const sch = new Map((laatste.schendingen || []).map(s => [`${s.van}|${s.naar}`, s]));
    const rf = new Map((laatste.regelfouten || []).map(r => [`${r.van}|${r.naar}`, r]));
    const doelen = [...nets.map(n => [n.id, n.naam, n.cidr]), ...DOEL];
    const tbl = h('table.matrix', { role: 'grid', 'aria-label': 'VLAN-beleid: rij = van, kolom = naar' },
      h('thead', h('tr', h('th', { scope: 'col' }, h('span.dim', 'van ↓  naar →')), doelen.map(([id, n, t]) => h('th.kol', { scope: 'col', title: t }, h('span', n))))),
      h('tbody', nets.map(van => h('tr',
        h('th', { scope: 'row' }, h('.row', { style: { gap: '4px', flexWrap: 'nowrap' } },
          h('input.inp', { type: 'text', value: van.naam, maxlength: 40, 'aria-label': 'naam van ' + van.cidr, style: { width: '120px', padding: '4px 7px' }, oninput: e => { van.naam = e.target.value; vuil = true; } }),
          h('select.inp', { 'aria-label': 'rol van ' + van.naam, style: { width: '120px', padding: '4px 7px' }, onchange: e => { van.rol = e.target.value; vuil = true; if (van.rol && van.rol !== 'aangepast') preset(van.rol, van.id); teken(); } },
            h('option', { value: '' }, 'rol…'), Object.entries(ROL).map(([k, l]) => h('option', { value: k, selected: van.rol === k }, l)))),
          h('small.dim', `${van.cidr} · ${van.descr || ''}`)),
        doelen.map(([id]) => {
          if (id === van.id) return h('td.diag', { 'aria-disabled': 'true' }, '·');
          const k = `${van.id}|${id}`, v = beleid[k] || '', s = sch.get(k), r = rf.get(k);
          const n = laatste.paren?.[k] ?? laatste.paren?.[`${van.id}|${id}`];
          return h('td', { class: [v, s ? 'schending' : '', r && !s ? 'regelfout' : ''].join(' '), tabindex: 0, role: 'gridcell', 'aria-label': `${van.naam} → ${naam(id)}: ${v === 'ja' ? 'mag' : v === 'nee' ? 'mag niet' : 'niet gecontroleerd'}`,
            title: (s ? `${s.n} verbinding(en) gezien bij laatste controle` : n ? `${n} verbinding(en) gezien` : 'geen verkeer gezien') + (r ? ' · een firewallregel laat dit toe' : ''),
            onclick: () => { beleid[k] = VOLG[v]; vuil = true; if (van.rol && van.rol !== 'aangepast') van.rol = 'aangepast'; teken(); requestAnimationFrame(() => wortel.querySelector(`td[data-k="${k}"]`)?.focus()); },
            onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.currentTarget.click(); } }, dataset: { k } }, v === 'ja' ? '✓' : v === 'nee' ? '✕' : '–');
        })))));
    const res = !laatste.ts ? empty('Nog niet gecontroleerd.') : h('div',
      h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, `Laatste controle ${dagTijd(laatste.ts)}: ${getal(laatste.states)} actieve verbindingen, ${getal(laatste.flows)} stromen en ${getal(laatste.regels)} firewallregels bekeken.`),
      (laatste.schendingen || []).length || (laatste.regelfouten || []).length ? h('ul.lst',
        (laatste.schendingen || []).map(s => h('li', tag('schending', 'warn'), h('.g', h('b', `${naam(s.van)} → ${naam(s.naar)}: ${s.n} verbinding(en)`), h('span', (s.vb || []).map(([t, c]) => t + (c > 1 ? ` (${c}x)` : '')).join(' · '))))),
        (laatste.regelfouten || []).map(r => h('li', tag('regel', 'mid'), h('.g', h('b', `'${r.regel}' laat ${naam(r.van)} → ${naam(r.naar)} toe`), h('span', `bron ${r.bron}, bestemming ${r.doel}` + (r.zeker ? '' : ' (alias niet uitgelezen)'))))))
        : callout('ok', 'Geen schendingen en geen riskante regels gevonden voor wat je instelde.'));
    const knopC = h('button.btn', { type: 'button', onclick: e => controleer(e.currentTarget) }, 'Opslaan en nu controleren');
    wortel.replaceChildren(
      hd('VLAN-beleid', 'Rij = van, kolom = naar. Klik een cel: – (niet controleren) → ✓ (mag) → ✕ (mag niet). Een rol vult de rij in. Rood knipperend = verboden verkeer gezien.',
        h('.row', h('button.btn.alt', { type: 'button', onclick: () => opslaan() }, 'Opslaan'), knopC)),
      h('.grid',
        card('matrix', h('div', h('.scrollx', tbl), h('.legend', h('span', '✓ mag'), h('span', '✕ mag niet'), h('span', '– niet gecontroleerd'), h('span.err', '✕ knippert: schending gezien'), h('span.mid', 'oranje rand: een regel laat het toe'))),
          { cls: 's12', foot: [h('span', vuil ? '● niet opgeslagen wijzigingen' : laatste.ts ? 'laatste controle ' + dagTijd(laatste.ts) : 'nog niet gecontroleerd')] }),
        card('resultaat van de controle', res, { cls: 's12' })));
  }
  teken();
  ctx.opruimen.push(() => { if (vuil) toast('Wijzigingen aan het VLAN-beleid niet opgeslagen', 'err'); });
  return wortel;
}
