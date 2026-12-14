// panels/netkaart.js — 🗺️ Kaart (ext55, WhatsUp Gold fase 3): welke toestellen staan er op je netwerk, wat zijn ze (router, switch, AP,
// server, NAS, camera …) en waar hangen ze, met de staat van hun monitors. Tabbladen: Kaart (firewall → netten → switches → AP's →
// toestellen of groepen; zonder bibliotheek getekend in vaste kolommen, rechte hoeken, op de gsm scrollen binnen de kaart) · Inventaris
// (tabel met een tekstfilter en 'zonder rol') · Scans (de rondes en 'Nu scannen'). Een knoop of rij opent het toestel: rol met de
// redenen, diensten, monitors, en jouw rol, naam, bewaken en notitie. Live: na een bewakingsronde alleen de staat van de knopen (geen
// hertekening: de scrollpositie blijft); na een ronde van de ontdekking alles opnieuw. #kaart/<toestel-id> opent dat toestel en zet de
// adresbalk meteen weer op #kaart. Zuinig geschreven (eigen chunk ≤ 16 kB), zoals prestaties.js; geen ?. (chrome90 schrijft dat lang uit).
import { h, svg } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, empty, fout, callout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';

export const titel = 'Kaart';
// staat van de monitors → [tekst, klasse, teken]: kleur én teken (ook leesbaar zonder kleur, bv. forced-colors)
const ST = { neer: ['neer', 'err', '✗'], onbereikbaar: ['onbereikbaar', 'mid', '!'], waarschuwing: ['waarschuwing', 'mid', '!'], onderhoud: ['onderhoud', 'off', '·'],
  onbekend: ['onbekend', 'off', '·'], op: ['op', 'ok', '✓'], uit: ['uit', 'off', '·'], geen: ['geen monitors', 'off', '·'] };
const ORDE = Object.keys(ST), PROB = ORDE.slice(0, 3), TC = { err: 'warn', mid: 'mid', ok: 'ok', off: '' };
const st = s => ST[s] || ST.geen;
const stTag = s => tag(st(s)[0], TC[st(s)[1]]);
const KOL = { fw: 0, net: 1, switch: 2, ap: 3 };            // toestellen en groepen: de laatste kolom
const NW = 172, NH = 38, KB = 212, RH = 46;
const knip = (s, n) => { s = String(s == null ? '—' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
const m = v => ({ style: { margin: v } });
const btn = (cls, tekst, fn) => h('button.' + cls, { type: 'button', onclick: fn }, tekst);
const kk = t => h('.muted.klein-kop', m('10px 0 4px'), t);
const mu = (...k) => h('p.muted', ...k);
const voet = (...k) => h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, ...k);
const kies = (label, opties, w) => h('select.inp', { 'aria-label': label, style: { width: 'auto' } }, opties.map(([v, l]) => h('option', { value: v, selected: v === w }, l)));
const kv = rijen => h('dl.kv', m('10px 0 0'), rijen.filter(x => x[1] != null && x[1] !== '').flatMap(([k, v]) => [h('dt', k), h('dd', String(v))]));
const oei = e => toast(e.message, 'err'), VERS = { vers: true };
const NIETS = 'Nog niets ontdekt: de eerste ronde volgt binnen 15 min na de installatie.';
const BEREIK = { eigen: 'alleen het eigen subnet van deze server: de firewall wordt niet overgestoken', uit: 'actief scannen staat uit (V5_ONTDEK_ACTIEF=uit)',
  lijst: 'de netten uit V5_ONTDEK_ACTIEF' };

/** De kaart als SVG: vaste kolommen per soort, elke knoop een eigen rij onder zijn ouder (een ouder in het midden van zijn kinderen),
 *  lijnen met rechte hoeken. wrap.zet({id: staat}) kleurt alleen bij (Map id → <g>). */
function teken(kn, klik) {
  const per = new Map(kn.map(k => [k.id, k])), kids = new Map(), pos = new Map(), els = new Map();
  for (const k of kn) if (k.ouder != null && per.has(k.ouder)) (kids.get(k.ouder) || kids.set(k.ouder, []).get(k.ouder)).push(k);
  const kol = k => k.soort in KOL ? KOL[k.soort] : 4, kols = [...new Set(kn.map(kol))].sort((a, b) => a - b), x = k => kols.indexOf(kol(k)) * KB + 6;
  let rij = 0;
  const plaats = k => {                                     // eerst de kinderen; een ouder komt tussen zijn eerste en laatste kind
    if (pos.has(k.id)) return;
    pos.set(k.id, 0);
    const c = (kids.get(k.id) || []).sort((a, b) => kol(a) - kol(b) || String(a.label).localeCompare(String(b.label), 'nl', { numeric: true }));
    c.forEach(plaats);
    pos.set(k.id, c.length ? (pos.get(c[0].id) + pos.get(c[c.length - 1].id)) / 2 : 8 + RH * rij++);
  };
  kn.filter(k => k.ouder == null || !per.has(k.ouder)).forEach(plaats);
  const W = kols.length * KB, H = rij * RH + 4;
  const g = svg('svg', { class: 'graph', viewBox: `0 0 ${W} ${H}`, role: 'group', 'aria-label': `netwerkkaart: ${kn.length} knopen, ${kn.filter(k => PROB.includes(k.staat)).length} met een probleem` });
  g.style.minWidth = W + 'px';
  g.style.maxWidth = Math.round(W * 1.25) + 'px';
  for (const k of kn) {
    const o = per.get(k.ouder);
    if (!o || !pos.has(k.ouder)) continue;
    const x1 = x(o) + NW, y1 = pos.get(o.id) + NH / 2, x2 = x(k), y2 = pos.get(k.id) + NH / 2;
    g.append(svg('path', { class: 'e' + (k.lijn === 'draadloos' ? ' draad' : ''), d: `M${x1} ${y1}H${x2 - 20}V${y2}H${x2}` }, k.lijnLabel ? svg('title', null, k.lijnLabel) : null));
  }
  for (const k of kn) {
    const s = st(k.staat), groep = k.soort === 'groep';
    const sub = groep ? Object.entries(k.rollen || {}).map(([r, n]) => n + ' ' + r).join(' · ') : [k.ip, k.vlan !== '' && k.vlan != null ? 'VLAN ' + k.vlan : '', k.nieuw ? 'nieuw' : ''].filter(Boolean).join(' · ');
    const naam = (k.label == null ? '—' : k.label) + (k.ip ? ', ' + k.ip : '');
    const el = svg('g', { class: `n st-${s[1]}` + (groep ? ' grp' : ''), transform: `translate(${x(k)} ${pos.get(k.id)})`, tabindex: 0, role: 'button', 'aria-label': naam + ', ' + s[0],
      'data-naam': naam, onclick: () => klik(k), onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); klik(k); } } },
      svg('title', null, naam + (k.monitors ? ` · ${k.monitors} monitors` : '')),
      svg('rect', { width: NW, height: NH, rx: 7 }), svg('text', { x: 7, y: 24, class: 'ni' }, k.icoon || '❔'),
      svg('text', { x: 29, y: 16, class: 'nl' }, knip(k.label, 21)), svg('text', { x: 29, y: 29, class: 'ns' }, knip(sub || k.soort, 28)),
      svg('text', { x: NW - 7, y: 16, class: 'sg', 'text-anchor': 'end' }, s[2]));
    els.set(k.id, el);
    g.append(el);
  }
  const wrap = h('div', h('.graafwrap', g), h('.legend', [['✓', 'op'], ['!', 'waarschuwing of onbereikbaar'], ['✗', 'neer'], ['·', 'geen monitors of onbekend'], ['┄', 'draadloos']]
    .map(([t, l]) => h('span', h('b', t), ' ' + l))));
  wrap.zet = staat => {
    for (const [id, s] of Object.entries(staat || {})) {
      const el = els.get(id), t = st(s);
      if (!el) continue;
      per.get(id).staat = s;
      el.setAttribute('class', el.getAttribute('class').replace(/st-\w+/, 'st-' + t[1]));
      el.querySelector('.sg').textContent = t[2];
      el.setAttribute('aria-label', el.dataset.naam + ', ' + t[0]);
    }
  };
  return wrap;
}

export default async function netkaart(params, ctx) {
  let O, K, kaartEl = null;
  const laad = async () => { [O, K] = await Promise.all([get('/api/inzicht/ontdekking', VERS), get('/api/inzicht/kaart', VERS)]); };
  try { await laad(); } catch (e) { return h('div', hd(titel), fout(e, () => location.reload())); }
  const TABS = ['kaart', 'inventaris', 'scans'], f = { prob: false, rol: '', q: '', zonder: false };
  let huidig = TABS.includes(params[0]) ? params[0] : 'kaart', t;
  const ververs = async tab => { try { vergeet(); await laad(); if (tab) huidig = tab; t && t.kies(huidig); kop.replaceChildren(...kopInhoud()); } catch (e) { oei(e); } };
  ctx.op('werk_klaar', d => {
    const s = (d || {}).soort;
    if (s === 'ontdekking' || s === 'ontdekking_scan') ververs();
    else if (s === 'bewaking' && kaartEl) get('/api/inzicht/kaart' + qs({ alleen: 'staat' }), VERS).then(x => kaartEl && kaartEl.zet(x.staat)).catch(() => {});
  });
  const RN = () => Object.fromEntries((O.rollen || []).map(r => [r.id, r]));
  const lijst = () => O.toestellen || [];
  const T = () => O.tellers || {};
  const kopInhoud = () => [hd(titel, 'Wat er op je netwerk staat, wat het is en waar het hangt, met de staat van zijn monitors; elke 15 min samengevoegd uit wat het verslag al weet.',
    O.actief ? tag(`${T().toestellen || 0} toestellen`) : tag('uit (V5_ONTDEK=0)', 'warn'))];
  const kop = h('div', ...kopInhoud());

  // ------------------------------------------------------------ toestel: rol met redenen, diensten, monitors; jouw rol, naam, bewaken, notitie
  async function detail(id) {
    let D;
    try { D = await get('/api/inzicht/ontdekking/toestel' + qs({ id }), VERS); } catch (e) { oei(e); return; }
    const rn = RN(), p = D.plek || {}, w = p.draadloos, b = p.bedraad, mon = D.monitors || [], geb = D.gebeurtenissen || [];
    const rol = kies('rol', [['', 'rol: automatisch' + (D.rol && D.rol_bron !== 'jij' ? ` (${D.rol_naam})` : '')], ...(O.rollen || []).map(r => [r.id, r.icoon + ' ' + r.naam])], D.rol_eigen || '');
    const bew = kies('bewaken', [['', 'bewaken: volgens de rol'], ['1', 'bewaken: ja'], ['0', 'bewaken: nee']], D.bewaken_eigen ? (D.bewaken ? '1' : '0') : '');
    const inp = (l, v, ml) => h('input.inp', { type: 'text', value: v || '', maxlength: ml, 'aria-label': l, placeholder: l });
    const naam = inp('naam (leeg = automatisch)', D.naam_eigen, 64), noti = inp('notitie', D.notitie, 300);
    const bewaar = async () => {
      const x = { id }, nb = { '': null, 1: true, 0: false }[bew.value];
      if (rol.value !== (D.rol_eigen || '')) x.rol = rol.value;
      if (naam.value.trim() !== (D.naam_eigen || '')) x.naam = naam.value.trim();
      if (nb !== (D.bewaken_eigen ? D.bewaken : null)) x.bewaken = nb;
      if (noti.value.trim() !== (D.notitie || '')) x.notitie = noti.value.trim();
      if (Object.keys(x).length < 2) { sluit(); return; }
      try { const r = await post('/api/inzicht/ontdekking/toestel', x); toast('Bewaard' + (r.melding ? ': ' + r.melding : ''), 'ok'); sluit(); ververs(); } catch (e) { oei(e); }
    };
    const plek = w ? `📶 ${w.ap || '?'}${w.ssid ? ' · ' + w.ssid : ''}` : b ? `🔌 ${b.switch_naam || '?'} poort ${b.poort}` : null;
    dialog((rn[D.rol] || {}).icoon ? rn[D.rol].icoon + ' ' + D.naam : D.naam || id, h('div',
      h('.row', stTag(D.staat), D.rol ? tag(D.rol_naam + (D.rol_bron === 'jij' ? ' (jouw keuze)' : ` (${Math.round((D.rol_zeker || 0) * 100)} % zeker)`), 'acc') : tag('geen rol'),
        D.vlan !== '' ? tag('VLAN ' + D.vlan) : null, D.nieuw ? tag('nieuw', 'acc') : null, D.wisselend ? tag('wisselend MAC') : null,
        D.actief ? null : tag('weg sinds ' + dagTijd(D.laatst), 'mid'), D.bewaken ? tag('bewaakt', 'ok') : null),
      kv([['IP', D.ip], ['IPv6', D.ip6], ['MAC', D.mac], ['hostnaam', D.hostname], ['fabrikant', D.fabrikant], ['model', D.model], ['besturingssysteem', D.os],
        ['firmware', D.firmware], ['plek', plek], ['eerst gezien', D.eerst ? dagTijd(D.eerst) : null], ['laatst gezien', D.laatst ? rel(D.laatst) : null],
        ['bronnen', Object.entries(D.bronnen || {}).map(([k, v]) => k + ': ' + v).join(' · ')]]),
      (D.rol_redenen || []).length ? h('div', kk('waarom deze rol'), h('ul', m('0'), D.rol_redenen.map(r => h('li', `${(rn[r.rol] || {}).naam || r.rol} · ${Math.round((r.w || 0) * 100)} % · ${r.reden || '—'}`)))) : null,
      (D.diensten || []).length ? h('div', kk('diensten'), mu(m('0'), D.diensten.map(d => `${d.proto}/${d.poort}${d.product ? ' ' + d.product : ''}${d.open ? '' : ' (dicht)'}`).join(' · '))) : null,
      h('div', kk('monitors'), mon.length ? h('ul.lst', mon.map(x => h('li', dot(st(x.staat)[1]), h('.g', h('b', x.naam || x.id), h('span.muted', x.soort)), stTag(x.staat), x.ms != null ? h('span.muted', Math.round(x.ms) + ' ms') : null)))
        : mu(m('0'), (D.voorstel || []).length ? (D.wacht ? 'Volgt zodra het toestel weer gezien wordt (of zet bewaken: ja): ' : 'Volgt bij de volgende bewakingsronde: ')
          + D.voorstel.map(v => v.naam).join(', ') : 'Geen monitors (deze rol wordt niet bewaakt of je zette bewaken uit).')),
      geb.length ? h('div', kk('gebeurtenissen'), h('ul.tl', geb.slice(0, 8).map(e => h('li', h('span.t', dagTijd(e.ts) + ' · ' + e.soort), h('br'), e.tekst || '—')))) : null,
      kk('jouw keuze'), h('.row', rol, bew), h('.row', m('6px 0 0'), naam, noti),
      D.melding ? mu(D.melding) : null,
      voet(D.ip ? h('a.btn.alt', { href: '#toestel/' + D.ip, onclick: () => sluit() }, '🖥️ Toestel') : null, h('a.btn.alt', { href: '#bewaking', onclick: () => sluit() }, '🟢 Bewaking'),
        h('a.btn.alt', { href: '#prestaties', onclick: () => sluit() }, '📈 Prestaties'), btn('btn', '💾 Bewaren', bewaar))), { breed: true });
  }

  // een knoop: een toestel → het toestel; een groep → zijn leden; firewall, net, switch, AP → kort met de links
  function klik(k) {
    if (k.soort === 'toestel') return detail(k.toestel || k.id);
    if (k.soort === 'groep') {                              // de leden zoals de server ze groepeerde (ook onder de firewall: geen net)
      const ids = new Set(k.leden || []), leden = lijst().filter(x => ids.has(x.id)), net = String(k.ouder || '').replace(/^net:/, '');
      dialog(k.label || 'groep', h('div', h('.row', stTag(k.staat), tag(net || '—')),
        h('ul.lst', m('8px 0 0'), leden.map(x => h('li.click', { role: 'button', tabindex: 0, onclick: () => detail(x.id), onkeydown: e => { if (e.key === 'Enter') detail(x.id); } },
          h('.g', h('b', x.naam || '—'), h('span.muted', [x.ip, x.fabrikant].filter(Boolean).join(' · '))), stTag(x.staat))))), { smal: true });
      return;
    }
    dialog((k.icoon || '') + ' ' + (k.label || k.id), h('div', h('.row', stTag(k.staat), k.ip ? tag(k.ip) : null, k.vlan !== '' ? tag('VLAN ' + k.vlan) : null,
      tag(`${k.monitors || 0} monitors` + (k.neer ? `, ${k.neer} neer` : ''))),
      voet(k.ip ? h('a.btn.alt', { href: '#toestel/' + k.ip, onclick: () => sluit() }, '🖥️ Toestel') : null,
        h('a.btn.alt', { href: k.soort === 'switch' ? '#netwerk/switches' : '#netwerk', onclick: () => sluit() }, '📶 Netwerk'),
        h('a.btn.alt', { href: '#bewaking', onclick: () => sluit() }, '🟢 Bewaking'))), { smal: true });
  }

  // ------------------------------------------------------------ kaart: tegels, filters, de tekening
  function kaartTab() {
    kaartEl = null;
    if (!lijst().length) return h('div', callout('ai', h('b', NIETS)));
    const tel = T(), neer = (K.tellers || {}).neer || 0, vak = h('div');
    const zicht = () => {
      const kn = K.knopen || [], per = new Map(kn.map(k => [k.id, k])), hou = new Set();
      if (!f.prob && !f.rol) return kn;
      for (const k of kn) if ((!f.prob || PROB.includes(k.staat)) && (!f.rol || k.rol === f.rol || (k.rollen || {})[f.rol]))
        for (let x = k; x && !hou.has(x.id); x = per.get(x.ouder)) hou.add(x.id);
      return kn.filter(k => hou.has(k.id));
    };
    const lijn = new Map((K.lijnen || []).map(l => [l.naar, l]));
    for (const k of K.knopen || []) { const l = lijn.get(k.id); if (l) { k.lijn = l.soort; k.lijnLabel = l.label; } }
    const opnieuw = () => { const kn = zicht(); kaartEl = kn.length > 1 ? teken(kn, klik) : null; vak.replaceChildren(kaartEl || empty('Geen knopen voor dit filter.')); };
    const prob = h('input', { type: 'checkbox', checked: f.prob, 'aria-label': 'alleen problemen', onchange: e => { f.prob = e.target.checked; opnieuw(); } });
    const rol = kies('rol', [['', 'alle rollen'], ...(O.rollen || []).map(r => [r.id, r.icoon + ' ' + r.naam])], f.rol);
    rol.onchange = () => { f.rol = rol.value; opnieuw(); };
    opnieuw();
    return h('div', h('.kpis', kpi('toestellen', tel.toestellen || 0, { d: `${tel.actief || 0} actief` }), kpi('zonder rol', tel.zonder_rol || 0, { cls: tel.zonder_rol ? 'mid' : '' }),
      kpi('bewaakt', tel.bewaakt || 0, { d: `${tel.monitors || 0} rolmonitors` }), kpi('nieuw (7 d)', tel.nieuw_7d || 0), kpi('neer', neer, { cls: neer ? 'err' : 'ok' })),
      h('.grid', m('12px 0 0'), card('kaart (firewall › net › switch › AP › toestel)', h('div', h('.row', m('0 0 8px'), h('label.chk', prob, ' alleen problemen'), rol), vak),
        { cls: 's12' })));
  }

  function inventaris() {
    const rn = RN();
    const kol = [{ k: 'naam', l: 'toestel', f: r => h('span', (rn[r.rol] || {}).icoon || '❔', ' ', r.naam || '—', r.nieuw ? ' · nieuw' : '', r.actief ? '' : ' · weg') },
      { k: 'rol', l: 'rol', v: r => r.rol_naam || '~', f: r => r.rol ? r.rol_naam + (r.rol_bron === 'jij' ? ' (jij)' : ` (${Math.round((r.rol_zeker || 0) * 100)} %)`) : 'geen' },
      { k: 'ip', l: 'IP' }, { k: 'vlan', l: 'VLAN', r: true }, { k: 'fabrikant', l: 'fabrikant / model', f: r => [r.fabrikant, r.model].filter(Boolean).join(' · ') },
      { k: 'staat', l: 'staat', v: r => -ORDE.indexOf(r.staat), f: r => stTag(r.staat) },
      { k: 'bewaken', l: 'bewaakt', v: r => r.bewaken ? 1 : 0, f: r => r.bewaken ? '✓' + (r.monitors ? ' ' + r.monitors : '') : null },
      { k: 'laatst', l: 'laatst', f: r => r.laatst ? rel(r.laatst) : null }];
    const past = r => (!f.zonder || !r.rol) && (!f.q || [r.naam, r.ip, r.fabrikant, r.model, r.os, r.rol_naam].join(' ').toLowerCase().includes(f.q));
    const tbl = table(kol, lijst().filter(past), { sort: 'staat', label: 'inventaris', ga: r => detail(r.id), leeg: lijst().length ? 'Geen toestel voor dit filter.' : NIETS });
    const zoek = h('input.inp', { type: 'search', value: f.q, placeholder: 'filter op naam, IP, fabrikant, model of os…', 'aria-label': 'inventaris filteren',
      oninput: e => { f.q = e.target.value.trim().toLowerCase(); tbl.update(lijst().filter(past)); } });
    const zonder = h('input', { type: 'checkbox', checked: f.zonder, 'aria-label': 'zonder rol', onchange: e => { f.zonder = e.target.checked; tbl.update(lijst().filter(past)); } });
    return h('.grid', card(`inventaris (${lijst().length})`, h('div', h('.row', m('0 0 8px'), h('div', { style: { flex: 1, minWidth: '200px' } }, zoek),
      h('label.chk', zonder, ` zonder rol (${T().zonder_rol || 0})`)), tbl), { cls: 's12' }));
  }

  function scans() {
    const s = O.stand || {};
    const scan = async e => {
      const knop = e.currentTarget;
      const ok = await bevestig({ titel: 'nu scannen', tekst: `Een ronde van de ontdekking nu (hoogstens één per 10 min); bereik: ${BEREIK[s.bereik] || s.bereik || '—'}.`, reden: false,
        knop: '🔎 Nu scannen', api: 'POST /api/inzicht/ontdekking/scan {}' });
      if (!ok) return;
      knop.disabled = true;
      try { const r = await post('/api/inzicht/ontdekking/scan', {}); toast((r.taken ? 'Ronde gevraagd: de werker voegt samen (± 1 min)' : 'Er wacht al een ronde') + (r.melding ? '. ' + r.melding : ''), 'ok', 6000); } catch (x) { oei(x); }
      finally { setTimeout(() => { knop.disabled = false; }, 4000); }
    };
    const kol = [{ k: 'ts', l: 'wanneer', v: r => r.ts, f: r => dagTijd(r.ts) }, { k: 'soort', l: 'soort' }, { k: 'net', l: 'net' }, { k: 'doelen', l: 'toestellen', r: true },
      { k: 'levend', l: 'actief', r: true }, { k: 'nieuw', l: 'nieuw', r: true }, { k: 'duur_ms', l: 'duur', r: true, f: r => r.duur_ms == null ? null : r.duur_ms + ' ms' },
      { k: 'fout', l: 'fout', wrap: true }, { k: 'door', l: 'door' }];
    return h('.grid',
      card('bereik', h('div', kv([['bereik', BEREIK[s.bereik] || s.bereik], ['ICMP', s.icmp === true ? 'mag (ping_group_range)' : s.icmp === false ? 'mag niet: sysctl net.ipv4.ping_group_range' : 'niet nagegaan'],
        ['laatste ronde', s.laatste_ronde ? rel(s.laatste_ronde) : 'nog geen'], ['laatste scan', s.laatste_scan ? rel(s.laatste_scan) : 'nog geen']]),
        s.reden ? mu(m('8px 0 0'), s.reden) : null,
        voet(O.actief && s.bereik !== 'uit' ? btn('btn.sm', '🔎 Nu scannen', scan) : tag(O.actief ? 'uit (V5_ONTDEK_ACTIEF=uit)' : 'uit (V5_ONTDEK=0)', 'warn'))), { cls: 's12' }),
      card('laatste rondes', table(kol, O.scans || [], { sort: 'ts', label: 'rondes', leeg: 'Nog geen rondes.' }), { cls: 's12' }));
  }

  const wortel = h('div', kop);
  t = tabs([['kaart', '🗺️ Kaart', async () => kaartTab()], ['inventaris', '📋 Inventaris', async () => inventaris()], ['scans', '🔎 Scans', async () => scans()]],
    huidig, k => { huidig = k; });
  wortel.append(t);
  if (params[0] && !TABS.includes(params[0]) && ctx.actueel()) {   // #kaart/<toestel-id>: meteen dat toestel, de adresbalk weer op #kaart
    history.replaceState(history.state, '', '#kaart');
    setTimeout(() => detail(params[0]));
  }
  return wortel;
}
