// panels/netwerk.js — 📶 Netwerk / AP (ext45, V5 fase 5): de fysieke laag. De EAP650 via de Omada-controller (Open API), de
// TL-SG116E en straks de TL-SG1016PE via hun webinterface (inloggen, lezen, meteen uitloggen — elke 5 min). Een Easy Smart-switch
// toont niet wélk toestel op een poort zit: dat is jouw poortkaart (klik op een poort). Alles hier is alleen lezen; detecties gaan
// naar het bewijsmodel (familie 'netwerk'). Tabbladen: Overzicht · Switches · Clients · Gebeurtenissen · Instellen.
import { h, svg } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel, bytes, duur, getal } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, empty, fout, callout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { hbars, sparkline } from '../ui/grafiek.js';
import { rich } from '../ui/entiteit.js';
import { detectieRij } from '../ui/inzicht.js';

export const titel = 'Netwerk / AP';
const ST = { ok: ['ok', 'ok'], fout: ['fout', 'warn'], netwerk: ['onbereikbaar', 'warn'], login: ['login geweigerd', 'warn'], gestopt: ['gestopt (breaker)', 'warn'],
  bezet: ['bezet', 'mid'], protocol: ['onverwacht antwoord', 'warn'], niet_ondersteund: ['niet ondersteund', 'warn'], certificaat: ['certificaat gewijzigd', 'warn'],
  api: ['API-fout', 'warn'], offline: ['offline', 'warn'] };
const stTag = s => s ? tag((ST[s] || [s])[0], (ST[s] || [, 'mid'])[1]) : tag('nog niet gelezen', 'mid');
const ROLNAAM = { toestel: 'toestel', uplink: 'uplink', ap: 'access point', wissel: 'wisselend', leeg: 'bewust leeg' };
const dbm = r => r == null ? '—' : r + ' dBm';
const dbmKlasse = r => r == null ? '' : r >= -60 ? 'ok' : r >= -70 ? 'mid' : 'err';
const W = x => x == null ? '—' : String(Math.round(x * 10) / 10).replace('.', ',') + ' W';

function poortStaat(p, heeftKaart) {
  const k = p.kaart, rol = k?.rol;
  if (rol === 'wissel') return p.link ? 'ok' : 'leeg';
  if (p.poe_fout || (p.fout_delta || 0) >= 20) return 'fout';
  if (!p.link && k && rol !== 'leeg') return 'weg';
  if (p.link && (rol === 'leeg' || (!k && heeftKaart))) return 'onbekend';
  return p.link ? 'ok' : 'leeg';
}

export default async function netwerk(params, ctx) {
  let O, APP = null;
  const laad = async () => { O = await get('/api/inzicht/netwerk', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Netwerk / AP'), fout(e, () => location.reload())); }
  let huidig = params[0] || 'overzicht', t;
  const ververs = async tab => { try { vergeet(); await laad(); if (tab) huidig = tab; t?.kies(huidig); kop.replaceChildren(...kopInhoud()); } catch (e) { toast(e.message, 'err'); } };
  ctx.op('werk_klaar', d => { if (['netwerk', 'netwerk_kabeltest'].includes(d?.soort)) ververs(); });
  const apparaten = async () => { if (!APP) APP = (await get('/api/apparaten').catch(() => null))?.apparaten || []; return APP; };

  const nuLezen = async e => {
    const b = e.currentTarget; b.disabled = true;
    try { await post('/api/inzicht/netwerk/nu', {}); toast('Leesbeurt gevraagd: de werker leest de switches en de controller (± 10 s)', 'ok'); }
    catch (x) { toast(x.message, 'err'); } finally { setTimeout(() => { b.disabled = false; }, 4000); }
  };
  const kopInhoud = () => {
    const sws = O.switches || [], om = O.omada || {};
    return [hd('Netwerk / AP', 'De fysieke laag onder de firewall: switchpoorten (link, snelheid, foute pakketten, PoE), het access point en zijn clients, rogue AP\'s en VLAN-verschillen. Alleen lezen; het bewijsmodel weegt wat hier gebeurt.',
      O.pauze ? tag('gepauzeerd tot ' + dagTijd(O.pauze.tot), 'mid') : null, ...sws.map(s => h('span', { title: s.fout || '' }, tag(s.naam + ': ' + ((ST[s.status] || [s.status || 'nog niet gelezen'])[0]), (ST[s.status] || [, 'mid'])[1]))),
      om.ingesteld || om.config_fout ? h('span', { title: om.fout || om.config_fout || '' }, tag('Omada: ' + (om.config_fout ? 'instelling fout' : (ST[om.status] || [om.status || 'nog niet gelezen'])[0]), om.status === 'ok' ? 'ok' : 'mid')) : null,
      O.actief ? h('button.btn.sm', { type: 'button', onclick: nuLezen }, '↻ Nu lezen') : null)];
  };
  const kop = h('div', ...kopInhoud());

  // ------------------------------------------------------------ topologie
  function topologie() {
    const sws = O.switches || [], aps = O.aps || [], cl = O.clients || [], rg = (O.rogues || []).filter(r => r.kloon && !r.bekend);
    const kol = Math.max(3, sws.length + aps.length + 1), Wd = Math.max(760, kol * 210), H = 330;
    const g = svg('svg', { class: 'graph', viewBox: `0 0 ${Wd} ${H}`, role: 'img', 'aria-label': 'netwerktopologie' });
    const knoop = (x, y, tt, sub, cls, href) => {
      const w = Math.min(230, Math.max(110, Math.max(tt.length * 7.2, sub.length * 5.6) + 18));
      const n = svg('g', { class: 'n ' + cls, transform: `translate(${x - w / 2} ${y - 16})`, tabindex: href ? 0 : null, role: href ? 'link' : null,
        onclick: href ? () => { location.hash = href; } : null, onkeydown: href ? e => { if (e.key === 'Enter') location.hash = href; } : null },
        svg('title', {}, tt + (sub ? ' — ' + sub : '')), svg('rect', { width: w, height: 32, rx: 7 }),
        svg('text', { x: w / 2, y: 13, 'text-anchor': 'middle', 'font-weight': '700' }, tt.slice(0, 32)),
        svg('text', { x: w / 2, y: 26, 'text-anchor': 'middle', fill: 'var(--muted)', 'font-size': '9' }, sub.slice(0, 44)));
      g.append(n);
      return [x, y];
    };
    const lijn = (a, b, tt, cls) => {
      g.append(svg('path', { class: 'e' + (cls ? ' ' + cls : ''), d: `M${a[0]} ${a[1] + 16} C${a[0]} ${(a[1] + b[1]) / 2} ${b[0]} ${(a[1] + b[1]) / 2} ${b[0]} ${b[1] - 16}` }));
      if (tt) g.append(svg('text', { x: (a[0] + b[0]) / 2, y: (a[1] + b[1]) / 2 + 3, 'text-anchor': 'middle', fill: cls === 'bad' ? 'var(--err)' : 'var(--muted)', 'font-size': '9' }, tt));
    };
    const fw = knoop(Wd / 2, 26, 'OPNsense', 'gateway · firewall', 'fw');
    const n2 = Math.max(1, sws.length), stap = Wd / (n2 + 1);
    const swPos = {};
    sws.forEach((s, i) => {
      const linkN = (s.poorten || []).filter(p => p.link).length;
      const pos = knoop(stap * (i + 1), 110, s.naam, (s.status === 'ok' ? `${linkN}/${(s.poorten || []).length || '?'} link` : (ST[s.status] || [s.status || 'nog niet gelezen'])[0]) + (s.poe ? ' · PoE' : ''),
        s.status === 'ok' ? 'fw' : 'ext');
      swPos[s.id] = pos;
      const up = (s.poorten || []).find(p => p.kaart?.rol === 'uplink');
      lijn(fw, pos, up ? 'poort ' + up.poort + (up.link ? '' : ' · GEEN link') : '', up && !up.link ? 'bad' : '');
      const weg = (s.poorten || []).filter(p => p.kaart && ['toestel', 'ap'].includes(p.kaart.rol) && !p.link);
      const ok = (s.poorten || []).filter(p => p.kaart && p.kaart.rol === 'toestel' && p.link);
      if (ok.length) lijn(pos, knoop(stap * (i + 1) - 70, 200, ok.slice(0, 3).map(p => p.kaart.naam || 'poort ' + p.poort).join(', ') + (ok.length > 3 ? ' …' : ''), `${ok.length} toestel(len) bedraad`, 'dev'));
      if (weg.length) lijn(pos, knoop(stap * (i + 1) + 80, 200, weg.map(p => p.kaart.naam || 'poort ' + p.poort).slice(0, 2).join(', '), `poort ${weg.map(p => p.poort).join(', ')} · geen link`, 'ext'), 'link weg', 'bad');
    });
    const apStap = Wd / (aps.length + 1);
    aps.forEach((a, i) => {
      let bron = fw, label = '', klasse = '';
      for (const s of sws) {
        const p = (s.poorten || []).find(p => p.kaart?.rol === 'ap' && (p.kaart.ip === a.ip || p.kaart.mac === a.mac));
        if (p) { bron = swPos[s.id]; label = 'poort ' + p.poort; klasse = p.link ? '' : 'bad'; }
      }
      const x = apStap * (i + 1), pos = knoop(x, 200 + (sws.length ? 0 : -60), a.naam, a.online ? `${a.clients ?? 0} clients · Omada` : 'OFFLINE', a.online ? 'dev' : 'ext');
      lijn(bron, pos, label, klasse || (a.online ? '' : 'bad'));
      const per = {};
      cl.filter(c => c.ap === a.naam).forEach(c => { per[c.ssid || '?'] = (per[c.ssid || '?'] || 0) + 1; });
      const ss = Object.entries(per);
      if (ss.length) lijn(pos, knoop(x - 60, 292, ss.map(([s, n]) => `${s} (${n})`).join(' · ').slice(0, 40), 'SSID\'s · clients', 'dev'));
      if (rg.length && i === 0) lijn(pos, knoop(x + 110, 292, '⚠ ' + (rg[0].ssid || 'rogue'), `${rg[0].bssid} · ${dbm(rg[0].rssi)}`, 'ext', '#netwerk/clients'), 'rogue?', 'bad');
    });
    return h('div', h('.graafwrap', g), h('.legend', h('span', h('i', { style: { background: 'var(--ok)' } }), 'firewall/switch ok'), h('span', h('i', { style: { background: 'var(--acc)' } }), 'AP/toestellen'),
      h('span', h('i', { style: { background: 'var(--err)' } }), 'storing/verdacht')));
  }

  // ------------------------------------------------------------ poortraster + poortdialoog
  function poortraster(s) {
    const heeftKaart = (s.poorten || []).some(p => p.kaart);
    return h('.ports', (s.poorten || []).map(p => {
      const st = poortStaat(p, heeftKaart), k = p.kaart;
      const tip = `poort ${p.poort}: ${p.link ? p.snelheid : 'geen link'}${k ? ' · ' + (k.naam || ROLNAAM[k.rol]) : ''}${p.fout_delta ? ' · +' + p.fout_delta + ' fout' : ''}${p.poe_w != null ? ' · PoE ' + W(p.poe_w) : ''}`;
      return h('.port', { class: st, role: 'button', tabindex: 0, title: tip, 'aria-label': tip, onclick: () => poortDialoog(s, p), onkeydown: e => { if (e.key === 'Enter') poortDialoog(s, p); } },
        h('.pn', h('b', p.poort), dot(st === 'ok' ? 'ok' : st === 'leeg' ? 'off' : st === 'weg' ? 'err' : 'mid')), h('.ps', p.link ? (p.snelheid || '') + (p.half ? ' half' : '') : '—'),
        h('.pt', k ? (k.naam || ROLNAAM[k.rol]) : (p.link ? '? niet gekoppeld' : '')), p.poe_w > 0.1 ? h('.ps', '⚡ ' + W(p.poe_w)) : null,
        (p.fout_delta || 0) > 0 ? h('.pb', '+' + p.fout_delta + ' fout') : null);
    }));
  }

  async function poortDialoog(s, p) {
    let D;
    try { D = await get('/api/inzicht/netwerk/poort' + qs({ switch: s.id, poort: p.poort }), { vers: true }); } catch (e) { toast(e.message, 'err'); return; }
    const lijst = await apparaten();
    const k = D.kaart || {};
    const rol = h('select.inp', { 'aria-label': 'rol' }, Object.entries(O.rollen || ROLNAAM).map(([v, l]) => h('option', { value: v, selected: (k.rol || 'toestel') === v }, l)));
    const toestel = h('select.inp', { 'aria-label': 'toestel' }, h('option', { value: '' }, '— kies een toestel —'),
      lijst.slice().sort((a, b) => String(a.naam || a.ip).localeCompare(String(b.naam || b.ip), 'nl')).map(a => h('option', { value: a.sleutel, selected: k.toestel === a.sleutel },
        `${a.alias || a.naam || '?'} · ${a.ip || ''}${a.mac ? ' · ' + a.mac : ''}`)));
    const naam = h('input.inp', { type: 'text', value: k.naam || '', maxlength: 60, placeholder: 'naam (optioneel als je een toestel kiest)', 'aria-label': 'naam' });
    const notitie = h('input.inp', { type: 'text', value: k.notitie || '', maxlength: 200, placeholder: 'notitie (optioneel)', 'aria-label': 'notitie' });
    const m = D.metingen || [];
    const fouten = m.slice(1).map((x, i) => Math.max(0, ((x.rx_fout ?? 0) + (x.tx_fout ?? 0)) - ((m[i].rx_fout ?? 0) + (m[i].tx_fout ?? 0))));
    const pp = D.poort || {};
    const bewaar = async () => {
      try { await post('/api/inzicht/netwerk/poortkaart', { switch: s.id, poort: p.poort, rol: rol.value, toestel: toestel.value || null, naam: naam.value.trim() || null, notitie: notitie.value.trim() || null });
        toast(`Poort ${p.poort} gekoppeld`, 'ok'); sluit(); ververs(); } catch (e) { toast(e.message, 'err'); }
    };
    const wis = async () => { try { await post('/api/inzicht/netwerk/poortkaart', { switch: s.id, poort: p.poort, wis: true }); toast('Koppeling gewist', 'ok'); sluit(); ververs(); } catch (e) { toast(e.message, 'err'); } };
    const kabel = async () => {
      const r = await bevestig({ titel: 'kabeltest', tekst: `Kabeltest op ${s.naam} poort ${p.poort}. De link op deze poort kan even wegvallen. De uitvoer is ruw (nog niet op een echte switch bevestigd).`,
        reden: false, knop: '🔧 Kabeltest', tweede: 'De link op deze poort mag even wegvallen', api: `POST /api/inzicht/netwerk/kabeltest {"switch":"${s.id}","poort":${p.poort},"bevestig":true}` });
      if (!r) return;
      try { await post('/api/inzicht/netwerk/kabeltest', { switch: s.id, poort: p.poort, bevestig: true }); toast('Kabeltest gevraagd: het resultaat verschijnt bij de gebeurtenissen', 'ok'); } catch (e) { toast(e.message, 'err'); }
    };
    dialog(`${s.naam} · poort ${p.poort}`, h('div',
      h('.row', tag(p.link ? 'link ' + (p.snelheid || '') : 'geen link', p.link ? 'ok' : 'warn'), p.link_sinds ? tag((p.link ? 'sinds ' : 'weg sinds ') + dagTijd(p.link_sinds)) : null,
        pp.pvid ? tag('PVID ' + pp.pvid) : null, pp.poe_status ? tag('PoE ' + pp.poe_status + (pp.poe_w != null ? ' · ' + W(pp.poe_w) : ''), pp.poe_fout ? 'warn' : 'acc') : null,
        p.fouten_24u ? tag(getal(p.fouten_24u) + ' foute pakketten / 24 u', 'mid') : null),
      pp.poe_status ? h('p.muted', { style: { fontSize: '12px' } }, `PoE: ${W(pp.poe_w)} · ${pp.poe_ma ?? '—'} mA · ${pp.poe_v != null ? String(pp.poe_v).replace('.', ',') + ' V' : '—'} · klasse ${pp.poe_klasse ?? '—'} · piek ${W(pp.poe_max_w)}`) : null,
      fouten.length > 1 ? h('div', h('.muted.klein-kop', 'foute pakketten per meting (24 u)'), sparkline(fouten, { h: 40, col: 'var(--mid)' })) : null,
      (D.gebeurtenissen || []).length ? h('div', h('.muted.klein-kop', 'gebeurtenissen'), h('ul.tl', D.gebeurtenissen.slice(0, 8).map(e => h('li', { class: e.ernst === 'hoog' ? 'hoog' : e.ernst === 'midden' ? 'midden' : '' },
        h('span.t', dagTijd(e.ts)), h('br'), e.tekst)))) : null,
      h('.muted.klein-kop', { style: { marginTop: '12px' } }, 'poortkaart (jouw koppeling)'),
      h('.row', rol, toestel), h('.row', { style: { marginTop: '6px' } }, naam, notitie),
      h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, 'Een Easy Smart-switch toont niet wélk toestel op een poort zit. Met deze koppeling weet het verslag het wel: "poort 2 zonder link" bevestigt dan dat dat toestel uit is, en een link op een poort zonder koppeling wordt gemeld.'),
      h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, O.kabeltest !== false && !O.pauze ? h('button.btn.alt', { type: 'button', onclick: kabel }, '🔧 Kabeltest') : null,
        k.rol ? h('button.btn.alt', { type: 'button', onclick: wis }, '🗑 Wis koppeling') : null, h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'),
        h('button.btn', { type: 'button', onclick: bewaar }, '💾 Koppelen'))), { breed: true });
  }

  function switchKaart(s, cls = 's12') {
    const b = s.poe_budget || {};
    const voet = [h('span.muted', s.ts ? `gelezen ${rel(s.ts)}${s.duur_ms != null ? ' in ' + duur(s.duur_ms / 1000) : ''}${s.uitgelogd ? ' · uitgelogd ✓' : ''}` : 'nog niet gelezen'), h('span.sp'),
      s.breaker ? h('button.mini', { type: 'button', onclick: async () => { try { await post('/api/inzicht/netwerk/breaker', { switch: s.id }); toast('Opnieuw proberen bij de volgende leesbeurt', 'ok'); ververs(); } catch (e) { toast(e.message, 'err'); } } }, '↻ Opnieuw proberen') : null];
    return card(`${s.naam}${s.model ? ' · ' + s.model : ''}`, h('div',
      s.config_fout ? callout('err', { style: { marginBottom: '10px' } }, '⚠ ' + s.config_fout) : null,
      s.fout && s.status !== 'ok' ? callout(s.status === 'gestopt' || s.status === 'login' ? 'err' : 'mid', { style: { marginBottom: '10px' } }, rich(s.fout)) : null,
      (s.poorten || []).length ? poortraster(s) : empty('Nog geen poorten gelezen.'),
      h('.row', { style: { marginTop: '10px' } }, tag((s.poorten || []).filter(p => p.link).length + ' met link', 'ok'),
        s.vlan ? tag('802.1Q ' + (s.vlan.aan ? 'aan · ' + (s.vlan.vlans || []).length + ' VLAN\'s' : 'uit')) : null,
        s.lus ? tag('lusbeveiliging ' + (s.lus.aan === true ? 'aan' : s.lus.aan === false ? 'UIT' : '?'), s.lus.aan === false ? 'warn' : '') : null,
        s.firmware ? tag('firmware ' + s.firmware) : null),
      s.poe ? h('div', { style: { marginTop: '10px' } }, h('.muted.klein-kop', 'PoE-budget'), h('.progress', h('i', { style: { '--w': Math.min(100, b.pct || 0) + '%', '--col': (b.pct || 0) >= 85 ? 'var(--err)' : 'var(--ok)' } })),
        h('.muted', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '4px' } }, `${W(b.verbruik_w)} van ${W(b.limiet_w)}${b.pct != null ? ' (' + String(b.pct).replace('.', ',') + ' %)' : ''} · melding boven 85 %`),
        hbars((s.poorten || []).filter(p => p.poe_w > 0.1).map(p => [(p.kaart?.naam || 'poort ' + p.poort), p.poe_w, 'var(--ai)']), { fmt: v => W(v) })) : null), { cls, foot: voet });
  }

  function apKaart(a, cls = 's6') {
    return card(`${a.naam} · ${a.model || 'AP'}`, h('div',
      h('.kpis', kpi('clients', a.clients ?? '—'), kpi('uptime', a.uptime != null ? duur(a.uptime) : '—'), kpi('CPU', a.cpu != null ? a.cpu + ' %' : '—'), kpi('geheugen', a.mem != null ? a.mem + ' %' : '—')),
      (a.radios || []).length ? h('div', h('.muted.klein-kop', "radio's · kanaalbelasting"), hbars(a.radios.map(r => [`${r.band} · kanaal ${r.kanaal ?? '?'}${r.breedte ? ' · ' + r.breedte : ''}`, r.belasting ?? 0, 'var(--c1)']), { fmt: v => v + ' %' })) : null,
      h('.row', { style: { marginTop: '8px' } }, tag(a.online ? 'online' : 'OFFLINE', a.online ? 'ok' : 'warn'), a.firmware ? tag('firmware ' + a.firmware) : null, a.update ? tag('update beschikbaar', 'mid') : null,
        a.ip ? tag(a.ip) : null)), { cls });
  }

  // ------------------------------------------------------------ tabbladen
  function overzicht() {
    if (!O.actief) return instellenHulp(true);
    const dets = O.detecties || [];
    const rg = (O.rogues || []).filter(r => r.kloon);
    return h('.grid',
      card('topologie', topologie(), { cls: 's12' }),
      ...(O.switches || []).map(s => switchKaart(s, (O.switches || []).length > 1 ? 's6' : 's12')),
      ...(O.aps || []).map(a => apKaart(a)),
      card('detecties uit de fysieke laag', dets.length ? h('div', dets.slice(0, 12).map(x => detectieRij(x, () => ververs()))) : empty('Geen open detecties: alles wat gekoppeld is heeft link, geen rogue AP, geen VLAN-verschil.'), { cls: 's12' }),
      rg.length ? card('rogue AP met jouw SSID', h('ul.lst', rg.map(r => h('li', dot(r.bekend ? 'off' : 'err'), h('.g', h('b', `${r.ssid} · ${r.bssid}`), h('span', `kanaal ${r.kanaal ?? '?'} · ${dbm(r.rssi)} · ${r.beveiliging || '?'} · gezien door ${r.gezien_door || '?'} · laatst ${rel(r.laatst)}`)),
        h('button.mini', { type: 'button', onclick: async () => { try { await post('/api/inzicht/netwerk/rogue', { bssid: r.bssid, bekend: !r.bekend }); toast(r.bekend ? 'Weer melden' : 'Gemarkeerd als bekend (buur)', 'ok'); ververs(); } catch (e) { toast(e.message, 'err'); } } },
          r.bekend ? 'Weer melden' : '✓ Bekend (buur)')))), { cls: 's12' }) : null,
      vlanKaart());
  }

  function vlanKaart() {
    const v = O.vlan || {}, ver = (v.verschillen || []);
    return card('VLAN: switch ↔ OPNsense', h('div',
      h('.row', tag('OPNsense: ' + ((v.opnsense || []).join(', ') || '—')), ...Object.entries(v.switches || {}).map(([n, l]) => tag(n + ': ' + l.join(', ')))),
      ver.length ? h('ul.lst', { style: { marginTop: '8px' } }, ver.map(x => h('li', dot(x.info ? 'off' : 'mid'), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, x.tekst)))))
        : h('p.muted', { style: { fontSize: '12px' } }, v.fout ? 'Vergelijking mislukt: ' + v.fout : 'Geen verschillen gevonden (of nog geen switch met 802.1Q uitgelezen).'),
      h('p.muted', { style: { fontSize: 'max(11px,var(--klein))' } }, 'De VLAN-rollen komen uit 🧱 VLAN-beleid; de VLAN-tags uit OPNsense. Markeer de poort naar de firewall als "uplink" in de poortkaart, dan wordt ook gecontroleerd of ze alle VLAN\'s getagd draagt.')),
      { cls: 's12' });
  }

  function switches() {
    if (!(O.switches || []).length) return instellenHulp(false);
    return h('.grid', ...(O.switches || []).map(s => switchKaart(s, 's12')));
  }

  function clients() {
    const cl = O.clients || [];
    const kol = [{ k: 'naam', l: 'toestel', f: c => h('span', h('b', c.naam || c.mac), c.fabrikant ? h('small.muted', { style: { display: 'block' } }, c.fabrikant) : null) },
      { k: 'ip', l: 'IP' }, { k: 'ssid', l: 'SSID', f: c => c.draadloos ? (c.ssid || '?') : '🔌 bedraad' }, { k: 'vlan', l: 'VLAN', r: true }, { k: 'ap', l: 'AP' },
      { k: 'kanaal', l: 'radio', f: c => c.draadloos ? `${c.radio || ''} · ${c.kanaal ?? '?'}` : '—' },
      { k: 'rssi', l: 'signaal', r: true, v: c => c.rssi ?? -999, f: c => c.draadloos ? h('span', dot(dbmKlasse(c.rssi)), ' ' + dbm(c.rssi)) : '—' },
      { k: 'sinds', l: 'verbonden', v: c => -(c.sinds || 0), f: c => c.sinds ? rel(c.sinds) : '—' }, { k: 'roams', l: 'roams', r: true }];
    const tabel = cl.length ? table(kol, cl, { sort: 'ap', asc: true, label: 'Omada-clients', ga: c => clientDialoog(c) }) : null;
    const alle = h('button.mini', { type: 'button', onclick: async e => {
      const b = e.currentTarget; b.disabled = true;
      try { const r = await get('/api/inzicht/netwerk/clients' + qs({ alle: 1 }), { vers: true }); tabel?.update(r.clients || []); b.textContent = `alle bekende clients (${(r.clients || []).length})`; }
      catch (x) { toast(x.message, 'err'); b.disabled = false; }
    } }, 'ook niet-verbonden tonen');
    return h('.grid', card(`clients (${O.clients_n ?? cl.length})`, tabel || empty(O.omada?.ingesteld ? 'Nog geen clients gelezen.' : 'Omada is niet ingesteld (Instellen).'),
      { cls: 's12', foot: tabel ? [alle, h('span.sp'), h('span.muted', 'klik op een client voor details' + (O.omada?.schrijf ? ' en blokkeren' : ''))] : null }),
    card('rogue / naburige AP\'s', (O.rogues || []).length ? h('ul.lst', O.rogues.map(r => h('li', dot(r.kloon && !r.bekend ? 'err' : 'off'), h('.g', h('b', (r.ssid || '(verborgen)') + ' · ' + r.bssid),
      h('span', `kanaal ${r.kanaal ?? '?'} · ${dbm(r.rssi)} · ${r.fabrikant || r.beveiliging || ''} · laatst ${rel(r.laatst)}`)), r.kloon ? tag(r.bekend ? 'kloon (bekend)' : 'SSID-kloon', r.bekend ? '' : 'warn') : null)))
      : empty(O.omada?.werkt?.rogues === false ? 'Deze controller toont geen rogue AP\'s (of de functie staat uit in Omada).' : 'Geen naburige AP\'s gezien.'), { cls: 's12' }));
  }

  function clientDialoog(c) {
    const om = O.omada || {};
    const blok = async blokkeren => {
      const woord = (blokkeren ? 'BLOKKEER ' : 'DEBLOKKEER ') + String(c.mac).toUpperCase();
      const r = await bevestig({ titel: blokkeren ? 'client blokkeren in Omada' : 'client deblokkeren', tekst: `${c.naam || c.mac} ${blokkeren ? 'blokkeren' : 'deblokkeren'} in de Omada-controller. Dit is jouw beslissing (het verslag doet dit nooit zelf) en komt in het beslislog.`,
        reden: false, tweede: 'Ja, ' + woord.toLowerCase(), gevaar: blokkeren, knop: blokkeren ? '⛔ Blokkeren' : '✓ Deblokkeren',
        api: `POST /api/inzicht/netwerk/omada/blokkeer {"mac":"${c.mac}","blokkeren":${blokkeren},"bevestiging":"${woord}"}` });
      if (!r) return;
      try { const x = await post('/api/inzicht/netwerk/omada/blokkeer', { mac: c.mac, blokkeren, bevestiging: woord }); toast(x.tekst, 'ok'); sluit(); ververs('clients'); } catch (e) { toast(e.message, 'err'); }
    };
    dialog(c.naam || c.mac, h('div', h('dl.kv', ...[['MAC', c.mac], ['IP', c.ip], ['fabrikant', c.fabrikant], ['SSID', c.ssid], ['VLAN', c.vlan], ['AP', c.ap], ['radio', c.radio], ['kanaal', c.kanaal],
      ['signaal', dbm(c.rssi) + (c.signaal != null ? ` (${c.signaal} %)` : '')], ['SNR', c.snr], ['snelheid', c.rx_rate ? `${Math.round(c.rx_rate / 1000)} / ${Math.round((c.tx_rate || 0) / 1000)} Mbit/s` : null],
      ['verkeer', c.verkeer_in != null ? `↓ ${bytes(c.verkeer_in)} · ↑ ${bytes(c.verkeer_uit)}` : null], ['verbonden', c.sinds ? dagTijd(c.sinds) : null], ['eerst gezien', dagTijd(c.eerst)],
      ['roams', c.roams]].filter(x => x[1] != null && x[1] !== '').flatMap(([k, v]) => [h('dt', k), h('dd', String(v))])),
      h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, c.ip ? h('a.btn.alt', { href: '#toestel/' + c.ip, onclick: () => sluit() }, '🖥️ Toestelkaart →') : null,
        om.schrijf ? h('button.btn.alt', { type: 'button', onclick: () => blok(!c.geblokkeerd) }, c.geblokkeerd ? '✓ Deblokkeren' : '⛔ Blokkeren in Omada') : null)), { smal: true });
  }

  function logboek() {
    const g = O.gebeurtenissen || [];
    return h('.grid', card('gebeurtenissen (switch, AP, controller)', g.length ? h('ul.tl', g.map(e => h('li', { class: e.ernst === 'hoog' ? 'hoog' : e.ernst === 'midden' ? 'midden' : '' },
      h('span.t', dagTijd(e.ts) + ' · ' + e.soort), h('br'), rich(e.tekst)))) : empty('Nog niets gebeurd.'), { cls: 's12' }));
  }

  function instellenHulp(volledig) {
    return h('.grid', callout('ai', { style: { gridColumn: '1 / -1' } }, h('b', 'Nog niets ingesteld. '), 'Zet de switch(es) en/of de Omada-controller in /etc/aiverslag.env (zie Instellen); de werker leest ze daarna elke 5 minuten.'),
      volledig ? instellen() : null);
  }

  function instellen() {
    const om = O.omada || {};
    const pauze = h('select.inp', { 'aria-label': 'pauze', style: { width: 'auto' } }, [[15, '15 min'], [60, '1 uur'], [240, '4 uur'], [1440, '24 uur']].map(([v, l]) => h('option', { value: v }, l)));
    const zetPauze = async m => { try { await post('/api/inzicht/netwerk/pauze', { minuten: m }); toast(m ? 'Lezen gepauzeerd' : 'Pauze opgeheven', 'ok'); ververs('instellen'); } catch (e) { toast(e.message, 'err'); } };
    const pin = async fp => {
      const r = await bevestig({ titel: 'certificaat van de controller', tekst: h('div', h('p', 'Nieuwe vingerafdruk (SHA-256) van de Omada-controller:'), h('pre', fp),
        h('p.muted', 'Vergelijk met het certificaat dat je browser toont op https://' + (om.url_host || 'controller') + ':8043 (slotje › certificaat › SHA-256). Alleen als ze gelijk is, bevestig je.')),
        reden: false, tweede: 'De vingerafdruk is dezelfde', knop: '📌 Bevestigen en pinnen', api: `POST /api/inzicht/netwerk/pin {"vingerafdruk":"${fp}"}` });
      if (!r) return;
      try { await post('/api/inzicht/netwerk/pin', { vingerafdruk: fp }); toast('Certificaat gepind', 'ok'); ververs('instellen'); } catch (e) { toast(e.message, 'err'); }
    };
    return h('.grid',
      card('lezen', h('div', h('p', { style: { margin: '0 0 8px' } }, `Elke ${Math.round((O.interval_s || 300) / 60)} min leest de werker de switches (inloggen, lezen, meteen uitloggen) en de controller.`),
        O.pauze ? callout('mid', 'Gepauzeerd tot ' + dagTijd(O.pauze.tot) + (O.pauze.reden ? ' — ' + O.pauze.reden : '')) : null,
        h('.row', { style: { marginTop: '8px' } }, pauze, h('button.btn.alt', { type: 'button', onclick: () => zetPauze(Number(pauze.value)) }, '⏸ Pauzeer'),
          O.pauze ? h('button.btn.alt', { type: 'button', onclick: () => zetPauze(0) }, '▶ Hervat') : null, O.actief ? h('button.btn', { type: 'button', onclick: nuLezen }, '↻ Nu lezen') : null),
        h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, 'Pauzeer als je zelf in de webinterface van de switch wilt werken: een Easy Smart-switch laat maar een paar sessies tegelijk toe.')), { cls: 's6' }),
      card('switches', (O.switches || []).length ? h('ul.lst', O.switches.map(s => h('li', dot(s.config_fout ? 'err' : s.status === 'ok' ? 'ok' : 'mid'), h('.g', h('b', s.naam + ' · ' + s.host),
        h('span', s.config_fout || s.fout || (s.ts ? 'gelezen ' + rel(s.ts) : 'nog niet gelezen'))), stTag(s.config_fout ? 'fout' : s.status))))
        : h('p.muted', 'Geen switch ingesteld (V5_SWITCHES).'), { cls: 's6' }),
      card('Omada-controller', h('div', om.config_fout ? callout('err', om.config_fout) : null,
        h('dl.kv', ...[['controller', om.url_host], ['status', om.status ? (ST[om.status] || [om.status])[0] : (om.ingesteld ? 'nog niet gelezen' : 'niet ingesteld')], ['versie', om.versie], ['site', om.site],
          ['gelezen', om.ts ? rel(om.ts) : null], ['certificaat', om.pin ? `${om.pin.slice(0, 23)}… (${om.pin_bron === 'env' ? 'V5_OMADA_PIN' : om.pin_bron === 'bevestigd' ? 'door jou bevestigd' : 'gepind bij het eerste contact'})` : null],
          ['schrijven', om.schrijf ? 'AAN (V5_OMADA_SCHRIJF=1): blokkeren kan, met bevestiging' + (om.schrijf_app ? ', via een aparte app met schrijfrecht' : ' — liefst met een aparte app (V5_OMADA_SCHRIJF_CLIENT_ID/_SECRET), zodat het leestoken alleen-lezen blijft') : 'uit (alleen lezen)']].filter(x => x[1]).flatMap(([k, v]) => [h('dt', k), h('dd', String(v))])),
        om.fout ? callout(om.status === 'certificaat' ? 'err' : 'mid', { style: { marginTop: '8px' } }, rich(om.fout)) : null,
        om.fp_nieuw ? h('.row', { style: { marginTop: '8px' } }, h('button.btn', { type: 'button', onclick: () => pin(om.fp_nieuw) }, '📌 Nieuwe vingerafdruk bevestigen')) : null,
        Object.keys(om.werkt || {}).length ? h('p.muted', { style: { fontSize: 'max(11px,var(--klein))' } }, 'Eindpunten: ' + Object.entries(om.werkt).map(([k, v]) => `${k} ${v === false ? '✗' : '✓'}`).join(' · ')) : null), { cls: 's6' }),
      card('wat je instelt', h('ol.steps', [['Omada (Docker)', 'Global View › Settings › Platform Integration › Open API › Add New App: Client-modus, een rol met alleen leesrechten → V5_OMADA_URL=https://<docker-host>:8043, V5_OMADA_CLIENT_ID, V5_OMADA_CLIENT_SECRET (en eventueel V5_OMADA_ID = omadacId, V5_OMADA_SITE).'],
        ['Switch', 'vast IP voor de TL-SG116E (en straks de TL-SG1016PE): V5_SWITCHES=TL-SG116E@192.168.x.y,TL-SG1016PE@192.168.x.z en V5_SWITCH_PASS=<admin-wachtwoord> (nooit in V5_SWITCHES zelf). HTTP zonder TLS: alleen privé-adressen. De kabeltest (de enige handeling die meer doet dan lezen) zet je uit met V5_SWITCH_KABELTEST=0.'],
        ['Poortkaart', 'klik op elke poort met link (Switches) en kies het toestel; de poort naar OPNsense krijgt de rol "uplink", die naar de EAP650 "access point".'],
        ['Herstart', 'systemctl restart aiverslag-web (nieuwe instellingen); de werker leest binnen 5 min.']].map(([a, b]) => h('li', h('div', h('b.hl', a), h('br'), h('span.muted', b))))), { cls: 's6' }));
  }

  const wortel = h('div', kop);
  t = tabs([['overzicht', '📶 Overzicht', async () => overzicht()], ['switches', '🔌 Switches', async () => switches()], ['clients', '📱 Clients', async () => clients()],
    ['logboek', '🕒 Gebeurtenissen', async () => logboek()], ['instellen', '⚙️ Instellen', async () => instellen()]], huidig, k => { huidig = k; });
  wortel.append(t);
  return wortel;
}
