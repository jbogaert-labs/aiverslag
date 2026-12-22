// panels/prestaties.js — 📈 Prestaties (ext54, WhatsUp Gold fase 2): hoe druk is elk toestel (cpu, geheugen, schijf), hoeveel verkeer en
// hoeveel fouten gaan er over elke poort, en hoe gaat het met wat erachter zit (VM's en containers, de gateways, de radio's van de AP's)?
// Automatisch voor deze server, de firewall, Proxmox en de AP's, plus je SNMP-toestellen (V5_SNMP_TOESTELLEN in /etc/aiverslag.env, nooit
// hier). Alleen lezen. Tabbladen: Overzicht · Toestellen · Logboek; #prestaties/<id> opent het detail (grafieken, poorten, delen, live)
// en zet de adresbalk meteen weer op #prestaties.
// Zuinig geschreven (eigen chunk ≤ 12 kB): kleine helpers voor knoppen, marges en getalkolommen; geen ?. (esbuild schrijft dat voor
// chrome90 lang uit), wel (x || {}).y.
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel, duur, getal, bits } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, empty, fout, callout, meter } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { sparkline, line, hbars, legenda } from '../ui/grafiek.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Prestaties';
const ST = { op: ['op', 'ok', 'ok'], waarschuwing: ['boven een drempel', 'mid', 'mid'], fout: ['geen antwoord', 'warn', 'err'], onbekend: ['onbekend', '', 'off'], uit: ['uit', '', 'off'] };
const LIVE = ['snmp', 'opnsense', 'lokaal'];
const DR = [['cpu_pct', 'cpu (%)'], ['mem_pct', 'geheugen (%)'], ['schijf_pct', 'schijf (%)'], ['poort_pct', 'poort (% van de lijnsnelheid)'], ['fout_pm', 'fouten per minuut']];
const stTag = s => tag((ST[s] || [s])[0], (ST[s] || [, ''])[1]);
const getal1 = (e, g = 10) => x => x == null ? '—' : getal(x, x < g ? 1 : 0) + e;
const pct = getal1(' %'), ms = getal1(' ms'), pm = getal1('/min', 100);
// kleur tegen de grens: rood erboven, oranje binnen 15 punten (grens 0 = uit: oranje vanaf 90 %), anders groen
const kleur = (x, g) => x == null ? 'var(--dim)' : g && x >= g ? 'var(--err)' : x >= (g || 105) - 15 ? 'var(--mid)' : 'var(--ok)';
const m = v => ({ style: { margin: v } });
const btn = (cls, tekst, fn) => h('button.' + cls, { type: 'button', onclick: fn }, tekst);
const mini = (tekst, fn) => h('button.mini', { type: 'button', onclick: e => { e.stopPropagation(); fn(); }, onkeydown: e => e.stopPropagation() }, tekst);
const num = (k, l, f = pct) => ({ k, l, r: true, v: x => x[k] ?? -1, f: x => x[k] == null ? null : f(x[k]) });
const kk = t => h('.muted.klein-kop', t);
const voet = (...k) => h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, ...k);
const CMS = [num('cpu', 'cpu'), num('mem', 'geheugen'), num('schijf', 'schijf')], IO = [num('in_bps', 'in', bits), num('uit_bps', 'uit', bits)];
const PNAAM = { k: 'naam', l: 'poort', f: p => p.naam || p.poort };
const tl = xs => xs.map(x => dagTijd(x[0]));
// twee reeksen [[ts, v]] op dezelfde punten: de tweede alleen als ze elk tijdstip van de eerste heeft
const paar = (a = [], b) => { const w = new Map((b || []).map(x => [x[0], x[1]])); return [a, b && a.every(x => w.has(x[0])) ? a.map(x => w.get(x[0])) : null]; };
const tijdlijn = g => h('ul.tl', g.map(e => h('li', { class: e.ernst === 'midden' || e.ernst === 'hoog' ? e.ernst : '' }, h('span.t', dagTijd(e.ts) + ' · ' + e.soort), h('br'), rich(e.tekst))));
const kies = (label, opties, w, fn) => h('select.inp', { 'aria-label': label, style: { width: 'auto' }, onchange: e => fn(e.target.value) }, opties.map(([v, l]) => h('option', { value: v, selected: v === w }, l)));
const PER = [[1, '1 uur'], [24, '24 uur'], [168, '7 dagen']], VOL = { gridColumn: '1 / -1' }, KP = '🔗 Opnieuw koppelen', DK = '⚙ Drempels';
const punt = x => (x || []).join(' · '), oei = e => toast(e.message, 'err'), mu = (...k) => h('p.muted', ...k), VERS = { vers: true };

export default async function prestaties(params, ctx) {
  let O;
  const laad = async () => { O = await get('/api/inzicht/prestaties', VERS); };
  try { await laad(); } catch (e) { return h('div', hd(titel), fout(e, () => location.reload())); }
  const TABS = ['overzicht', 'toestellen', 'logboek'];
  let huidig = TABS.includes(params[0]) ? params[0] : 'overzicht', t, topUren = 0;
  const ververs = async tab => { try { vergeet(); await laad(); if (tab) huidig = tab; t && t.kies(huidig); kop.replaceChildren(...kopInhoud()); } catch (e) { oei(e); } };
  ctx.op('werk_klaar', d => { if ((d || {}).soort === 'prestaties') ververs(); });
  const S = () => O.standaard || {};
  // kan die drempel bij dit toestel afgaan? Zegt de server het (drempelbaar), dan dat; anders zoals de ronde rekent: niets bij een AP
  // (een momentopname van de controller), geen geheugen bij Proxmox (de ZFS-ARC telt als gebruikt)
  const kan = (r, k) => r.drempelbaar ? r.drempelbaar.includes(k) : r.bron !== 'omada' && (k !== 'mem_pct' || r.bron !== 'pve');
  const grens = (r, k) => kan(r, k) ? (r.drempels || {})[k] ?? S()[k] : 0;   // 0 = geen: neutrale meter, geen grenslijn
  const lijst = () => O.toestellen || [];
  const bron = r => (O.bronnen || {})[r.bron] || r.bron;      // de naam van de bron zoals de server ze noemt
  const open = id => detail(lijst().find(x => x.id === id) || { id, naam: id });

  const nu = async e => {
    const b = e.currentTarget; b.disabled = true;
    try { await post('/api/inzicht/prestaties/nu', {}); toast('Lezen gevraagd (± 30 s)', 'ok'); }
    catch (x) { oei(x); } finally { setTimeout(() => { b.disabled = false; }, 4000); }
  };
  const kopInhoud = () => {
    return [hd(titel, `Cpu, geheugen, schijf, verkeer en fouten per poort: elke ${Math.round((O.interval || 300) / 60)} min gelezen, alleen lezen.`,
      O.actief ? btn('btn.sm', '↻ Nu lezen', nu) : tag('uit (V5_PRESTATIES=0)', 'warn'))];
  };
  const kop = h('div', ...kopInhoud());

  // ------------------------------------------------------------ overzicht: tegels, een kaart per toestel, top 5 (nu of over een periode)
  const kaart = r => {
    const sp = ((r.spark || {}).cpu || []).filter(x => x != null), ak = r.actief || [], l24 = 'cpu, 24 u';
    const rij = [...CMS.map(c => [c.l, r[c.k], c.k + '_pct']), ['GPU', r.gpu]].filter((x, i) => i < 3 || x[1] != null);   // cpu_pct, mem_pct, schijf_pct
    return card(r.naam, h('.click', { role: 'button', tabindex: 0, onclick: () => detail(r), onkeydown: e => { if (e.key === 'Enter') detail(r); } },
      h('.row', stTag(r.staat), tag(bron(r)), r.ts ? h('span.muted', rel(r.ts)) : null),
      // de reden, behalve als ze de actieve drempels zelf noemt (die staan eronder); een fout of '1e fout: …' blijft staan
      r.reden && r.staat !== 'op' && !ak.some(a => r.reden.includes(a)) ? mu(m('6px 0'), r.reden) : null, ak.length ? callout('mid', m('6px 0'), punt(ak)) : null,
      h('dl.kv', m('8px 0 0'), rij.flatMap(([l, v, k]) => [h('dt', l), h('dd', v == null ? '—' : [meter(v, kleur(v, k && grens(r, k))), pct(v)])]),
        r.clients != null ? [h('dt', 'clients'), h('dd', String(r.clients))] : null),
      sp.length > 1 ? h('div', m('6px 0 0'), kk(l24), sparkline(sp, { w: 220, h: 26, min: 0, max: 100, label: l24 })) : null), { cls: 's4' });
  };
  const SOORT = [['poort', 'drukste poorten', bits], ['cpu', 'hoogste cpu', pct], ['fouten', DR[4][1], pm]];
  // een balk naar #prestaties/<id> opent het paneel zelf: zonder hashwissel werkt ook een tweede balk met dezelfde link (alle poorten
  // of VM's van één toestel) en blijft de gekozen periode staan. #netwerk/#bewaking, ctrl-, ⌘- en shift-klik navigeren gewoon.
  const topVak = h('.grid', { style: VOL, onclick: e => {
    const a = e.target.closest('a[href^="#prestaties/"]');
    if (!a || e.defaultPrevented || e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault(); open(decodeURIComponent(a.hash.slice(12)));
  } });
  const tekenTop = async uren => {
    topUren = uren;
    let T = O.top || {};
    if (uren) {                                   // gemiddelde (en hoogste) over de periode
      try { T = Object.fromEntries(await Promise.all(SOORT.map(async ([k]) => [k, (await get('/api/inzicht/prestaties/top' + qs({ soort: k, uren, n: 5 }))).rijen]))); }
      catch (e) { if (uren === topUren) oei(e); return; }
      if (uren !== topUren) return;               // intussen een andere periode gekozen: dit antwoord komt te laat
    }
    topVak.replaceChildren(...SOORT.map(([k, l, f]) => card(l,
      hbars((T[k] || []).map(x => [x.label || x.naam, x.waarde, k === 'fouten' && 'var(--err)', x.link]),
        { fmt: f, max: k === 'cpu' ? 100 : 0, leeg: 'Nog geen metingen.' }), { cls: 's4 hbar-breed' })));
  };

  function overzicht() {
    const tel = O.tellingen || {}, L = O.laatste || {}, aan = lijst().filter(r => r.aan), sf = (O.snmp || {}).fouten || [];
    tekenTop(topUren);
    return h('div',
      h('.kpis', kpi('op', tel.op || 0, { cls: 'ok' }), kpi('boven een drempel', tel.waarschuwing || 0, { cls: tel.waarschuwing ? 'mid' : '' }),
        kpi('geen antwoord', tel.fout || 0, { cls: tel.fout ? 'err' : '' }), kpi('onbekend', tel.onbekend || 0),
        kpi('laatste ronde', L.ts ? rel(L.ts) : '—', { d: L.ts ? `${L.ok || 0} ok · ${L.fout || 0} fout` : 'nog geen ronde' })),
      sf.length ? callout('mid', m('12px 0'), h('b', 'V5_SNMP_TOESTELLEN: '), punt(sf)) : null,
      h('.grid', m('12px 0 0'), aan.map(kaart), h('.row', { style: VOL }, kk('top 5'),
        kies('periode', [[0, 'nu'], ...PER], topUren, v => tekenTop(Number(v)))), topVak));
  }

  // ------------------------------------------------------------ toestellen: tabel, drempels, opnieuw koppelen
  function toestellen() {
    const kol = [{ k: 'naam', l: 'toestel', f: r => h('span', dot((ST[r.staat] || [, , 'off'])[2]), ' ', r.naam) }, { k: 'bron', l: 'bron', f: bron },
      { k: 'staat', l: 'staat', f: r => stTag(r.staat) }, { k: 'reden', l: 'reden', wrap: true, f: r => punt(r.actief) || r.reden },
      ...CMS, { k: 'groep', l: 'groep' },
      { k: 'x', l: '', vast: true, f: r => h('span.row', { style: { gap: '4px', flexWrap: 'nowrap' } }, mini(DK, () => drempels(r)),
        ['snmp', 'pve'].includes(r.bron) ? mini(KP, () => koppel(r)) : null) }];
    return h('.grid',
      card(`toestellen (${lijst().length})`, table(kol, lijst(), { sort: 'staat', asc: true, label: 'toestellen', ga: detail, leeg: 'Nog geen toestellen.' }), { cls: 's12' }),
      // één instelling per regel, uitleg op een eigen #-regel: systemd (EnvironmentFile) neemt de rest van een regel mee in de waarde
      card('SNMP-toestel toevoegen', h('div', h('p', m('0 0 8px'), 'In /etc/aiverslag.env, nooit hier (geen community of wachtwoord in het paneel); daarna sudo systemctl restart aiverslag-web.'),
        h('pre', 'V5_SNMP_TOESTELLEN=switch-kelder@192.168.1.3,nas-noord@192.168.1.40/v3\n# v2c\nV5_SNMP_COMMUNITY=…\n# v3\nV5_SNMP_GEBRUIKER=…\nV5_SNMP_AUTHPASS=…\nV5_SNMP_PRIVPASS=…')), { cls: 's12' }));
  }

  function drempels(r) {
    // alleen de drempels die bij dit toestel kunnen afgaan; de andere velden gaan niet mee (de server laat ze dan zoals ze zijn)
    const s = S(), d = r.drempels || {}, ja = DR.filter(([k]) => kan(r, k)), kort = l => l.split(' (')[0];
    const inp = (k, l, ph, ml) => h('input.inp', { type: ml ? 'text' : 'number', value: (ml ? r[k] : d[k]) ?? '', placeholder: ph, 'aria-label': l, min: 0, maxlength: ml, max: ml ? null : k === 'fout_pm' ? 100000 : 100 });
    const velden = ja.map(([k, l]) => inp(k, 'drempel ' + l, kort(l) + ': algemeen ' + (s[k] ? (k === 'fout_pm' ? pm : pct)(s[k]) : 'uit')));
    const groep = inp('groep', 'groep', 'groep, bv. kelder', 40), notitie = inp('notitie', 'notitie', 'notitie (optioneel)', 200);
    const aanv = h('input', { type: 'checkbox', checked: !!r.aan, 'aria-label': 'aan' });
    const bewaar = async () => {
      const b = { id: r.id, aan: aanv.checked ? 1 : 0, groep: groep.value.trim() || null, notitie: notitie.value.trim() || null };
      ja.forEach(([k], i) => { const v = velden[i].value.trim(); b[k] = v === '' ? null : Number(v); });
      try { await post('/api/inzicht/prestaties/toestel', b); toast('Bewaard', 'ok'); sluit(); ververs('toestellen'); } catch (e) { oei(e); }
    };
    const nee = DR.filter(x => !ja.includes(x)).map(x => kort(x[1])).join(', ');
    dialog('drempels: ' + r.naam, h('div', h('.row', velden.slice(0, 3)), h('.row', m('6px 0 0'), velden.slice(3)),
      h('.row', m('6px 0 0'), groep, notitie),
      h('label.chk', m('8px 0 0'), aanv, ' aan'),
      mu({ style: { fontSize: 'max(11.5px,var(--klein))' } }, (nee ? 'Geen drempel voor ' + nee + (r.bron === 'omada' ? ' (een AP: een momentopname van de controller). ' : ' bij dit toestel. ') : '') + `Leeg = algemeen, 0 = uit. Af na ${s.drempel_n || 3} rondes erboven, weer normaal onder de grens − 5 (fouten: de helft).`),
      voet(btn('btn.alt', 'Annuleer', () => sluit()), btn('btn', '💾 Bewaren', bewaar))), { breed: true });
  }

  async function koppel(r) {
    const ok = await bevestig({ titel: 'opnieuw koppelen', tekst: `${r.naam}: ${r.bron === 'snmp' ? 'de gepinde engineID' : 'het gepinde certificaat en de wachttijd na een geweigerd token'} vergeten? De volgende ronde koppelt opnieuw.`,
      reden: false, knop: KP, api: `POST /api/inzicht/prestaties/koppel {"id":"${r.id}"}` });
    if (!ok) return;
    try { await post('/api/inzicht/prestaties/koppel', { id: r.id }); toast('Vergeten', 'ok'); ververs('toestellen'); } catch (e) { oei(e); }
  }

  // ------------------------------------------------------------ detail: grafieken, poorten, delen, gebeurtenissen, live
  async function detail(r, uren = 24) {
    let D;
    try { D = await get('/api/inzicht/prestaties/toestel' + qs({ id: r.id, uren }), VERS); } catch (e) { oei(e); return; }
    const T = D.toestel || r, R = D.reeksen || {}, P = D.poorten || [], De = D.delen || [], PR = D.poort_reeksen || {}, pk = Object.keys(PR), i = T.info || {};
    // de periode die de server gaf (van buitenaf zonder de app hoogstens 7 dagen), niet de gevraagde
    const u = D.uren || uren, per = u >= 168 ? Math.round(u / 24) + ' d' : u + ' u', cpu = (R.cpu || []).length > 1, G = D.gebeurtenissen || [];
    const [a, b] = paar(R[cpu ? 'cpu' : 'mem'], cpu && R.mem), nm = cpu ? 'cpu' : 'geheugen';
    const pnaam = k => { const p = P.find(x => x.poort === k); return p ? (p.naam || k) + (p.alias ? ` (${p.alias})` : '') : k; };
    const pVak = h('div');
    const tekenPoort = k => { const q = PR[k] || {}, [x, y] = paar(q.in, q.uit); pVak.replaceChildren(line(x.map(v => v[1] / 1e6), tl(x), { h: 130, min: 0, eenheid: ' Mbit/s', naam: 'in',
      col: 'var(--c1)', extra: y ? [{ v: y.map(v => v / 1e6), col: 'var(--c2)', naam: 'uit' }] : [], label: 'verkeer van ' + pnaam(k) + ' in Mbit/s' }), legenda(['in', 'uit'])); };
    if (pk.length) tekenPoort(pk[0]);
    const pKol = [PNAAM, { k: 'alias', l: 'alias', wrap: true }, { k: 'status', l: 'status', f: p => p.status && tag(p.status, p.status === 'op' ? 'ok' : '') },
      num('mbit', 'snelheid', v => bits(v * 1e6)), ...IO, num('pct', '%'), num('fout_pm', 'fouten/min', pm), num('weg_pm', 'weg/min', pm)];
    const dKol = [{ k: 'naam', l: 'naam', f: x => x.naam || x.deel }, { k: 'soort', l: 'soort' }, { k: 'status', l: 'status' },
      ...CMS, ...IO, { k: 'ms', l: 'meer', vast: true, f: x => x.soort === 'gateway' ? `${ms(x.ms)} · jitter ${ms(x.jitter)} · verlies ${pct(x.verlies)}` : x.soort === 'radio' ? `${pct(x.belasting)} bezet · ${x.aantal ?? 0} clients` : null }];
    // live: elke 5 s zolang de dialoog open is, hoogstens 10 min; stopt ook bij wegnavigeren
    let timer = null, eind = 0, live = LIVE.includes(T.bron);
    const LV = '▶ Live', liveVak = h('div'), liveKnop = btn('btn.alt', LV, () => timer ? stop() : start());
    const stop = x => { clearInterval(timer); timer = null; liveKnop.textContent = LV; if (x) liveVak.replaceChildren(x); };
    const beurt = async () => {
      if (Date.now() > eind) return stop(mu('Live gestopt na 10 minuten.'));
      try {
        const L = await get('/api/inzicht/prestaties/live' + qs({ id: r.id }), VERS);
        if (!timer) return;
        if (L.live === false) return stop(callout('mid', L.reden));
        liveVak.replaceChildren(h('.row', m('8px 0'), tag(L.cache ? 'vorige lezing' : 'live · ' + dagTijd(L.ts), L.cache ? '' : 'ok'), L.basis ? h('span.muted', 'eerste lezing') : null, L.cpu != null ? tag('cpu ' + pct(L.cpu)) : null),
        L.fout ? callout('err', L.fout) : null,
        table([PNAAM, ...IO, pKol[6]], (L.poorten || []).slice(0, 16),
          { sort: 'in_bps', label: 'live poortverkeer', leeg: 'Geen poorten.' }));
      } catch (e) { stop(callout('err', e.message)); }
    };
    const start = () => { eind = Date.now() + 600000; timer = setInterval(beurt, 5000); liveKnop.textContent = '■ Stop live'; beurt(); };
    ctx.opruimen.push(stop);
    dialog(T.naam || r.naam, h('div',
      h('.row', stTag(T.staat), tag(bron(T)), T.adres ? tag(T.adres + (T.versie ? ' · v' + T.versie : '')) : null,
        i.uptime_s ? tag('aan sinds ' + (i.uptime_s >= 172800 ? Math.floor(i.uptime_s / 86400) + ' dagen' : duur(i.uptime_s))) : null, T.ts ? tag('gelezen ' + rel(T.ts)) : null,
        T.ms != null ? tag('antwoord ' + ms(T.ms)) : null, kies('periode', [...PER, [744, '31 dagen']], D.uren, v => detail(r, Number(v)))),
      i.descr ? mu(m('8px 0 0'), i.descr) : null,
      T.fout ? callout(T.staat === 'fout' ? 'err' : 'mid', m('10px 0 0'), T.fout) : null, punt(T.actief) ? callout('mid', m('10px 0 0'), punt(T.actief)) : null,
      h('.kpis', m('10px 0 0'), CMS.map(c => kpi(c.l, pct(T[c.k]))), T.gpu != null ? kpi('GPU', pct(T.gpu), { d: 'VRAM ' + pct(T.vram) }) : null,
        T.clients != null ? kpi('clients', T.clients) : null),
      a.length > 1 ? h('div', kk((b ? 'cpu en geheugen' : nm) + ` (%, ${per})`), line(a.map(x => x[1]), tl(a), { h: 130, min: 0, max: 100, eenheid: ' %', naam: nm,
        col: 'var(--c1)', band: grens(T, cpu ? 'cpu_pct' : 'mem_pct') || null, extra: b ? [{ v: b, col: 'var(--c2)', naam: 'geheugen' }] : [], label: 'cpu en geheugen in procent' }),
      b ? legenda(['cpu', 'geheugen']) : null) : null,
      pk.length ? h('div', h('.row', m('8px 0 0'), kk(`verkeer per poort (Mbit/s, ${per})`), pk.length > 1 ? kies('poort', pk.map(k => [k, pnaam(k)]), pk[0], tekenPoort) : null), pVak) : null,
      P.length ? h('div', kk('poorten'), table(pKol, P, { sort: 'in_bps', label: 'poorten', stap: 30 })) : null,
      De.length ? h('div', kk('VM\'s, containers, opslag, gateways, radio\'s'), table(dKol, De, { sort: 'naam', asc: true, label: 'delen' })) : null,
      live ? liveVak : null,
      G.length ? h('div', kk('gebeurtenissen'), tijdlijn(G.slice(0, 10))) : null,
      T.notitie ? mu(T.notitie) : null,
      voet(live ? liveKnop : null, btn('btn', DK, () => { sluit(); drempels(T); }))),
    { breed: true, onSluit: stop });
  }

  function logboek() {
    const g = O.gebeurtenissen || [], per = Object.fromEntries(lijst().map(r => [r.id, r.naam]));
    return h('.grid', card('gebeurtenissen', g.length ? tijdlijn(g.map(e => ({ ...e, soort: e.soort + (per[e.toestel] ? ' · ' + per[e.toestel] : '') }))) : empty('Nog niets gebeurd.'), { cls: 's12' }));
  }

  const wortel = h('div', kop);
  t = tabs([['overzicht', '📈 Overzicht', async () => overzicht()], ['toestellen', '📋 Toestellen', async () => toestellen()], ['logboek', '🕒 Logboek', async () => logboek()]],
    huidig, k => { huidig = k; });
  wortel.append(t);
  if (params[0] && !TABS.includes(params[0]) && ctx.actueel()) {  // #prestaties/<id>: meteen het detail van dat toestel
    // en de adresbalk weer op #prestaties: anders opent F5 (of route() na 10 min verborgen) het gesloten detail opnieuw, en doet
    // dezelfde link daarna niets meer (geen hashchange)
    history.replaceState(history.state, '', '#prestaties');
    setTimeout(() => open(params[0]));
  }
  return wortel;
}
