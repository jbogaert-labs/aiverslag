// panels/inspecteur.js — 🕵️ Inspecteur (ext44, V5 fase 4): kijken óp een host (Linux, Proxmox, Windows) met vaste, gevalideerde
// commando's over SSH (ForceCommand-wrapper, gepinde hostsleutel, geen doorgifte), met sha256 en auditlog per commando en een
// baselinevergelijking (nieuwe dienst, taak, gebruiker, poort, proces → gemarkeerd). Alleen lezen; het bewijsmodel weegt.
// Tabbladen: Hosts · Sessies · Inspecties · Verschillen.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd, getal, bytes } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout, dot } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Inspecteur';
const HST = { 'niet gekoppeld': ['niet gekoppeld', 'mid'], 'te bevestigen': ['vingerafdruk bevestigen', 'mid'], gekoppeld: ['gekoppeld', 'ok'], ok: ['ok', 'ok'], deels: ['deels', 'mid'], fout: ['fout', 'warn'] };
const hst = s => tag((HST[s] || [s || '—'])[0], (HST[s] || [, ''])[1]);
const OSN = { linux: '🐧 Linux', proxmox: '🧊 Proxmox', windows: '🪟 Windows' };

export default async function inspecteur(params, ctx) {
  let O;
  const laad = async () => { O = await get('/api/inzicht/inspecteur', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Inspecteur'), fout(e, () => location.reload())); }
  let huidig = params[0] || 'hosts', t;
  const wortel = h('div');
  const ververs = async tab => { try { await laad(); if (tab) huidig = tab; t.kies(huidig); } catch (e) { toast(e.message, 'err'); } };
  ctx.op('werk_klaar', d => { if (d?.soort === 'inspectie') ververs(); });

  function formulier(hst0 = {}) {
    const os = h('select.inp', { 'aria-label': 'besturingssysteem' }, ['linux', 'proxmox', 'windows'].map(o => h('option', { value: o, selected: (hst0.os || 'linux') === o }, OSN[o])));
    const naam = h('input.inp', { type: 'text', value: hst0.hostname || '', placeholder: 'hostnaam', 'aria-label': 'hostnaam' });
    const ip = h('input.inp', { type: 'text', value: hst0.ip || '', placeholder: '192.168.x.y', 'aria-label': 'IP-adres' });
    const gebr = h('input.inp', { type: 'text', value: hst0.gebruiker || 'aiv-inspect', 'aria-label': 'gebruiker' });
    const poort = h('input.inp', { type: 'number', min: 1, max: 65535, value: hst0.poort || 22, 'aria-label': 'poort', style: { maxWidth: '100px' } });
    const cmds = h('div');
    const tekenCmds = () => {
      const o = os.value, gekozen = new Set(hst0.allowed_commands?.length ? hst0.allowed_commands : (O.standaard || {})[o] || []);
      cmds.replaceChildren(h('.muted.klein-kop', 'toegestane commando\'s (allowlist van deze host)'), h('div', { style: { columns: '2 260px' } },
        (O.catalogus || []).filter(c => c.os.includes(o)).map(c => h('label.chk', { style: { display: 'flex' } }, h('input', { type: 'checkbox', value: c.id, checked: gekozen.has(c.id) || c.id === 'ping', disabled: c.id === 'ping' }),
          h('span', h('code', c.id), ' ', h('span.muted', c.titel))))));
    };
    os.addEventListener('change', () => { hst0.allowed_commands = null; tekenCmds(); });
    tekenCmds();
    const bewaar = async () => {
      const body = { id: hst0.id || undefined, hostname: naam.value.trim(), ip: ip.value.trim(), os: os.value, gebruiker: gebr.value.trim(), poort: Number(poort.value),
        allowed_commands: [...cmds.querySelectorAll('input[type=checkbox]:checked')].map(x => x.value) };
      try { const r = await post('/api/inzicht/inspecteur/host/bewaar', body); toast(`Host ${r.host.hostname} bewaard`, 'ok'); sluit(); ververs('hosts'); } catch (e) { toast(e.message, 'err'); }
    };
    dialog(hst0.id ? 'host bewerken' : 'host toevoegen', h('div', h('.row', naam, ip), h('.row', { style: { marginTop: '6px' } }, os, gebr, poort), h('div', { style: { marginTop: '10px' } }, cmds),
      callout('mid', { style: { marginTop: '10px' } }, 'Een nieuw IP of een nieuwe poort maakt de koppeling ongedaan: daarna opnieuw Koppelen en de vingerafdruk bevestigen.'),
      h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'), h('button.btn', { type: 'button', onclick: bewaar }, '💾 Bewaren'))), { breed: true });
  }

  async function koppel(x) {
    try {
      const k = await post('/api/inzicht/inspecteur/koppel', { id: x.id }, { timeout: 30000 });
      const r = await bevestig({ titel: 'hostsleutel bevestigen', tekst: h('div', h('p', `${x.hostname} (${x.ip}:${x.poort}) toont deze ${k.type}-sleutel:`), h('pre', k.vingerafdruk),
        h('p.muted', 'Controleer op de host zelf met: ', h('code', k.controle), '. Alleen als de vingerafdrukken gelijk zijn, bevestig je. Daarna is de sleutel gepind (StrictHostKeyChecking).')),
        reden: false, tweede: 'De vingerafdruk is dezelfde als op de host', knop: '📌 Bevestigen en pinnen', api: `POST /api/inzicht/inspecteur/bevestig {"id":"${x.id}","vingerafdruk":"${k.vingerafdruk}"}` });
      if (!r) return;
      await post('/api/inzicht/inspecteur/bevestig', { id: x.id, vingerafdruk: k.vingerafdruk }, { timeout: 30000 });
      toast(`${x.hostname} is gekoppeld`, 'ok'); ververs('hosts');
    } catch (e) { toast(e.message, 'err'); }
  }

  async function wrapperDialoog(os) {
    try {
      const w = await get('/api/inzicht/inspecteur/wrapper?os=' + encodeURIComponent(os), { vers: true });
      dialog(`wrapper voor ${OSN[os] || os}`, h('div', h('ol.steps', (w.installatie || []).map(s => h('li', h('div', h('span', s))))),
        h('.muted.klein-kop', { style: { marginTop: '10px' } }, w.naam), h('pre', { style: { maxHeight: '320px', overflow: 'auto' } }, w.inhoud),
        h('.row', h('button.mini', { type: 'button', onclick: () => navigator.clipboard?.writeText(w.inhoud).then(() => toast('Gekopieerd', 'ok')) }, '📋 Kopieer de wrapper'))), { breed: true });
    } catch (e) { toast(e.message, 'err'); }
  }

  async function hostDetail(x) {
    try {
      const d = await get('/api/inzicht/inspecteur/host?id=' + encodeURIComponent(x.id), { vers: true });
      dialog(`${d.hostname} (${d.ip})`, h('div', h('dl.kv', h('dt', 'OS'), h('dd', OSN[d.os] || d.os), h('dt', 'Transport'), h('dd', d.transport), h('dt', 'Gebruiker'), h('dd', `${d.gebruiker}@${d.ip}:${d.poort}`),
        h('dt', 'Hostsleutel'), h('dd', d.fingerprint ? h('code', d.fingerprint) : 'niet gepind'), h('dt', 'Allowlist'), h('dd', (d.allowed_commands || []).join(', ')),
        h('dt', 'Baseline'), h('dd', Object.entries(d.baseline || {}).map(([k, v]) => `${k} ${v}`).join(' · ') || 'nog niet geleerd')),
        h('.muted.klein-kop', { style: { marginTop: '10px' } }, 'installatie op de host'), h('ol.steps', (d.installatie || []).map(s => h('li', h('div', h('span', s))))),
        (d.inspecties || []).length ? h('div', h('.muted.klein-kop', 'laatste inspecties'), h('ul.lst', d.inspecties.slice(0, 8).map(i => h('li', dot(i.status === 'klaar' ? 'ok' : 'mid'),
          h('.g', h('b', i.id), h('span', `${dagTijd(i.ts)} · ${i.samenvatting || i.status}`)))))) : null), { breed: true });
    } catch (e) { toast(e.message, 'err'); }
  }

  function hosts() {
    const lijst = O.hosts || [];
    const knoppen = x => h('.row', { style: { gap: '4px', flexWrap: 'wrap' } },
      !x.gepind ? h('button.mini', { type: 'button', onclick: () => koppel(x) }, '🔑 Koppelen') : null,
      x.gepind ? h('button.mini', { type: 'button', onclick: async () => {
        try { const r = await post('/api/inzicht/inspecteur/test', { id: x.id }, { timeout: 40000 }); toast(r.ok ? `${x.hostname}: ${r.uitvoer} (${r.ms} ms)` : `${x.hostname}: ${r.fout}`, r.ok ? 'ok' : 'err'); ververs('hosts'); } catch (e) { toast(e.message, 'err'); }
      } }, '🔌 Test') : null,
      x.gepind ? h('button.mini', { type: 'button', onclick: async () => {
        const r = await bevestig({ titel: 'inspecteren', tekst: `${x.hostname} nu inspecteren met ${x.allowed_commands.length} vaste commando's (alleen lezen, ≤ 20 s per commando).`, reden: false, knop: '🕵️ Inspecteer',
          api: `POST /api/inzicht/inspecteur/start {"id":"${x.id}"}` });
        if (!r) return;
        try { const y = await post('/api/inzicht/inspecteur/start', { id: x.id }); toast(`Inspectie ${y.inspectie} ${y.nieuw === false ? 'loopt al' : 'gestart'}`, 'ok'); ververs('inspecties'); } catch (e) { toast(e.message, 'err'); }
      } }, '🕵️ Inspecteer') : null,
      h('button.mini', { type: 'button', onclick: () => hostDetail(x) }, 'ℹ'),
      h('button.mini', { type: 'button', onclick: () => formulier({ ...x }) }, '✎'),
      h('button.mini', { type: 'button', title: 'baseline opnieuw leren', onclick: async () => {
        const r = await bevestig({ titel: 'baseline wissen', tekst: `De baseline van ${x.hostname} wissen? De volgende inspectie leert ze opnieuw (zonder markeringen).`, reden: false, knop: 'Wissen', api: `POST /api/inzicht/inspecteur/baseline/wis {"id":"${x.id}"}` });
        if (!r) return;
        try { const y = await post('/api/inzicht/inspecteur/baseline/wis', { id: x.id }); toast(`${y.gewist} baseline-items gewist`, 'ok'); ververs('hosts'); } catch (e) { toast(e.message, 'err'); }
      } }, '⟲'),
      h('button.mini', { type: 'button', title: 'verwijderen', onclick: async () => {
        const r = await bevestig({ titel: 'host verwijderen', tekst: `Profiel, gepinde sleutel en baseline van ${x.hostname} verwijderen?`, reden: false, gevaar: true, knop: '🗑 Verwijderen', api: `POST /api/inzicht/inspecteur/host/weg {"id":"${x.id}"}` });
        if (!r) return;
        try { await post('/api/inzicht/inspecteur/host/weg', { id: x.id }); toast('Verwijderd', 'ok'); ververs('hosts'); } catch (e) { toast(e.message, 'err'); }
      } }, '🗑'));
    const s = O.sleutel || {};
    return h('.grid',
      h('.kpis', { style: { gridColumn: '1 / -1' } }, kpi('hosts', lijst.length), kpi('gekoppeld', lijst.filter(x => x.gepind).length, { cls: 'ok' }),
        kpi('inspecties (30 d)', (O.inspecties || []).length), kpi('gemarkeerde verschillen', (O.verschillen || []).filter(v => v.gemarkeerd).length, { cls: (O.verschillen || []).some(v => v.gemarkeerd) ? 'mid' : 'ok', href: '#inspecteur/verschillen' })),
      card('hosts', h('div', lijst.length ? table([{ k: 'hostname', l: 'Host', f: r => h('span', h('b.hl', r.hostname), h('br'), h('span.muted', `${r.ip} · ${OSN[r.os] || r.os}`)) },
        { k: 'gebruiker', l: 'Gebruiker', f: r => `${r.gebruiker}:${r.poort}` }, { k: 'status', l: 'Status', f: r => r.aan ? hst(r.status) : tag('uit') },
        { k: 'fingerprint', l: 'Hostsleutel', f: r => r.fingerprint ? h('code', r.fingerprint.slice(0, 18) + '…') : '—' }, { k: 'laatst', l: 'Laatst', f: r => r.laatst ? dagTijd(r.laatst) : '—' },
        { k: 'base', l: 'Baseline', v: r => Object.values(r.baseline || {}).reduce((a, b) => a + b, 0), f: r => Object.values(r.baseline || {}).reduce((a, b) => a + b, 0) || '—' },
        { k: 'x', l: '', vast: true, f: knoppen }], lijst, { sort: 'hostname', asc: true, label: 'hosts' }) : empty('Nog geen hosts. Voeg er een toe (eerst de wrapper en de sleutel op de host zetten).'),
        h('.row', { style: { marginTop: '10px' } }, h('button.btn', { type: 'button', onclick: () => formulier() }, '➕ Host toevoegen'),
          ['linux', 'windows'].map(o => h('button.mini', { type: 'button', onclick: () => wrapperDialoog(o) }, `wrapper ${OSN[o]}`)))), { cls: 's12' }),
      card('sleutel van de inspecteur', h('div', s.publiek ? h('div', h('pre', { style: { whiteSpace: 'pre-wrap', wordBreak: 'break-all' } }, s.publiek), h('p.muted', `vingerafdruk ${s.vingerafdruk}`),
        h('button.mini', { type: 'button', onclick: () => navigator.clipboard?.writeText(s.publiek).then(() => toast('Gekopieerd', 'ok')) }, '📋 Kopieer publieke sleutel'))
        : h('div', h('p.muted', 'Nog geen sleutel. Hij wordt hier gemaakt (ed25519, 0600) en verlaat deze server nooit; alleen de publieke sleutel zet je op de hosts.'),
          h('button.btn', { type: 'button', onclick: async () => { try { await post('/api/inzicht/inspecteur/sleutel', {}); toast('Sleutel aangemaakt', 'ok'); ververs('hosts'); } catch (e) { toast(e.message, 'err'); } } }, '🔑 Sleutel aanmaken'))), { cls: 's6' }),
      card('verharding', h('ul.lst', (O.verharding || []).map(v => h('li', dot('ok'), h('.g', h('span', v))))), { cls: 's6' }));
  }

  async function sessies() {
    const S = await get('/api/inzicht/inspecteur/sessies', { vers: true });
    const l = S.sessies || [];
    if (!l.length) return empty('Nog geen SSH-sessies.');
    return h('div', callout('ai', { style: { marginBottom: '10px' } }, 'Elke SSH-sessie voert precies één commando uit de allowlist uit. De sha256 van de uitvoer staat in het auditlog.'),
      table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'hostname', l: 'Host', f: r => `${r.hostname || r.host} (${r.ip || '?'})` }, { k: 'commando', l: 'Commando', f: r => h('code', r.commando) },
        { k: 'args', l: 'Over SSH', f: r => h('code', r.args || '') }, { k: 'rc', l: 'rc', r: true }, { k: 'ms', l: 'ms', r: true }, { k: 'bytes', l: 'Bytes', r: true },
        { k: 'sha256', l: 'sha256', f: r => r.sha256 ? h('code', { title: r.sha256 }, r.sha256.slice(0, 12)) : '—' }, { k: 'ok', l: '', f: r => r.ok ? tag('ok', 'ok') : tag('fout', 'warn') },
        { k: 'fout', l: 'Fout', wrap: true }], l, { sort: 'ts', label: 'sessies', stap: 50 }));
  }

  async function inspecties() {
    const l = O.inspecties || [];
    if (!l.length) return empty('Nog geen inspecties.');
    const detail = h('div');
    const kies = async id => {
      detail.replaceChildren(h('.empty', 'laden…'));
      try {
        const d = await get('/api/inzicht/inspecteur/inspectie?id=' + encodeURIComponent(id), { vers: true });
        const v = d.verschillen || {};
        detail.replaceChildren(card(`${d.hostname} · ${d.id}`, h('div',
          h('.row', tag(d.status, d.status === 'klaar' ? 'ok' : d.status === 'fout' ? 'warn' : 'mid'), tag(d.trigger || ''), h('span.muted', dagTijd(d.ts)), d.duur_ms ? h('span.muted', getal(d.duur_ms / 1000, 1) + ' s') : null),
          h('p', d.samenvatting || d.fout || ''),
          (v.nieuw || []).length ? h('div', h('.muted.klein-kop', 'nieuw t.o.v. de baseline'), h('ul.lst', v.nieuw.map(x => h('li', dot('mid'), h('.g', h('b', x.soort), h('span', String(x.sleutel))))))) : null,
          (v.verdwenen || []).length ? h('details', h('summary.muted', `${v.verdwenen.length} verdwenen`), h('ul.lst', v.verdwenen.map(x => h('li', h('.g', h('b', x.soort), h('span', String(x.sleutel))))))) : null,
          (v.feiten || []).length ? h('details', { open: true }, h('summary.muted', `${v.feiten.length} feiten`), h('ul.lst', v.feiten.map(f => h('li', h('.g', h('span', rich(f.tekst)), h('span.muted', f.commando || '')))))) : null,
          (d.bewijs || []).length ? h('p', h('span.muted', 'extern bewijs: '), d.bewijs.map(b => tag(b, 'ok'))) : null,
          h('.muted.klein-kop', { style: { marginTop: '8px' } }, 'commando\'s'),
          h('div', (d.log || []).map(x => h('details', h('summary', h('code', x.commando), ' ', x.ok ? tag('ok', 'ok') : tag('fout', 'warn'), h('span.muted', ` rc ${x.rc ?? '—'} · ${x.ms} ms · ${bytes(x.bytes)} · sha256 ${String(x.sha256 || '').slice(0, 16)}`)),
            x.fout ? callout('err', x.fout) : null, h('.term', { style: { maxHeight: '240px' } }, x.uitvoer || '(geen uitvoer)'))))), { cls: 's12' }));
      } catch (e) { detail.replaceChildren(callout('err', e.message)); }
    };
    const tab = table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'hostname', l: 'Host' }, { k: 'trigger', l: 'Trigger' }, { k: 'status', l: 'Status', f: r => tag(r.status, r.status === 'klaar' ? 'ok' : r.status === 'fout' ? 'warn' : 'mid') },
      { k: 'nieuw', l: 'Nieuw', r: true, v: r => r.verschillen?.nieuw || 0, f: r => r.verschillen?.nieuw || 0 }, { k: 'bewijs', l: 'Bewijs', r: true, v: r => (r.bewijs || []).length, f: r => (r.bewijs || []).length },
      { k: 'duur_ms', l: 'Duur', r: true, f: r => r.duur_ms ? getal(r.duur_ms / 1000, 1) + ' s' : '—' }], l, { sort: 'ts', label: 'inspecties', ga: r => kies(r.id) });
    kies(params[0] === 'inspecties' && params[1] ? params[1] : l[0].id);
    return h('div', tab, h('div', { style: { marginTop: '14px' } }, detail));
  }

  async function verschillen() {
    const V = await get('/api/inzicht/inspecteur/verschillen?dagen=30', { vers: true });
    const l = V.verschillen || [];
    if (!l.length) return empty('Geen verschillen t.o.v. de baselines (of nog geen tweede inspectie).');
    return h('div', callout('mid', { style: { marginBottom: '10px' } }, 'Gemarkeerd = een nieuwe gebruiker, geplande taak, opstartprogramma, luisterende poort, dienst of container: dat wordt ook extern bewijs voor het bewijsmodel.'),
      table([{ k: 'ts', l: 'Wanneer', f: r => dagTijd(r.ts) }, { k: 'hostname', l: 'Host', f: r => `${r.hostname} (${r.ip})` }, { k: 'wat', l: '', f: r => tag(r.wat, r.wat === 'nieuw' ? 'mid' : '') },
        { k: 'soort', l: 'Soort' }, { k: 'sleutel', l: 'Item', wrap: true, f: r => h('code', String(r.sleutel)) }, { k: 'gemarkeerd', l: 'Gemarkeerd', f: r => r.gemarkeerd ? tag('gemarkeerd', 'warn') : '' }],
      l, { sort: 'ts', label: 'verschillen', stap: 50 }));
  }

  t = tabs([['hosts', 'Hosts', hosts], ['sessies', 'Sessies', sessies], ['inspecties', 'Inspecties', inspecties], ['verschillen', 'Verschillen', verschillen]], huidig, k => { huidig = k; });
  wortel.append(hd('Inspecteur', 'Op de host zelf kijken — alleen vaste, gevalideerde alleen-lezen commando\'s over SSH. Nieuwe zaken t.o.v. de baseline worden gemarkeerd; het bewijsmodel beslist.', tag('ext44', 'ai')), t);
  return wortel;
}
