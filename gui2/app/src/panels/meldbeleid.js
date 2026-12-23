// panels/meldbeleid.js — 🚦 Meldingsbeleid (ext59): één melding per probleem, beleid met escalatiestappen, schema's (stilte en
// onderhoud), bevestigen, syslogregels en SNMP-traps, en de kanalen met hun test. Tabbladen: Open · Beleid · Schema's · Passief ·
// Kanalen; #meldbeleid/<tab> en #meldbeleid/m/<id> (één melding met haar verzendingen). Van buitenaf alleen met de gekoppelde app
// (403 {wan:true}). Een 400 staat als tekst van de server bij het formulier; tijdens het typen gaat er niets naar de server (proef en
// voorvertoning alleen op de knop). Zuinig (besluit 48: lui stuk ≤ 14 kB): de server levert de teksten (info, regels, samenvatting,
// volgende_tekst, stand); geen ?. of ?? (chrome90 schrijft dat lang uit).
// De oproepen gaan als A + pad (A = '/api/inzicht/meldbeleid', zo blijft het stuk klein); voor het contract (contract.py, endpoints.json)
// staan ze hier letterlijk, en de GUI-test (v5_meldbeleid) controleert dat het paneel elk ervan echt doet:
//   get('/api/inzicht/meldbeleid') get('/api/inzicht/meldbeleid/meldingen') get('/api/inzicht/meldbeleid/melding')
//   get('/api/inzicht/meldbeleid/beleid') get('/api/inzicht/meldbeleid/schemas') get('/api/inzicht/meldbeleid/passief')
//   get('/api/inzicht/meldbeleid/traps') post('/api/inzicht/meldbeleid/bevestig') post('/api/inzicht/meldbeleid/stil')
//   post('/api/inzicht/meldbeleid/heropen') post('/api/inzicht/meldbeleid/beleid') post('/api/inzicht/meldbeleid/beleid/volgorde')
//   post('/api/inzicht/meldbeleid/beleid/wis') post('/api/inzicht/meldbeleid/schema') post('/api/inzicht/meldbeleid/schema/wis')
//   post('/api/inzicht/meldbeleid/schema/proef') post('/api/inzicht/meldbeleid/regel') post('/api/inzicht/meldbeleid/regel/wis')
//   post('/api/inzicht/meldbeleid/regel/proef') post('/api/inzicht/meldbeleid/test')
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { hd, kpi, tag, empty, fout, callout, card } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';

export const titel = 'Meldingsbeleid';
const A = '/api/inzicht/meldbeleid', V = { vers: true }, E = ['info', 'laag', 'midden', 'hoog'], D = ['ma', 'di', 'wo', 'do', 'vr', 'za', 'zo'].map((x, i) => [i + 1, x]);
const ST = { open: 'warn', bevestigd: 'acc', opgelost: 'ok' };
const m = v => ({ style: { margin: v } });
const btn = (c, t, f) => h('button.' + c, { type: 'button', onclick: e => { e.stopPropagation(); f(e.currentTarget); } }, t);
const sel = (l, o, w, f) => h('select.inp', { 'aria-label': l, style: { width: 'auto' }, onchange: f ? e => f(e.target.value) : null },
  o.map(x => { const [v, t] = Array.isArray(x) ? x : [x, x]; return h('option', { value: v, selected: String(v) === String(w) }, t); }));
const inp = (l, w, o) => h('input.inp', Object.assign({ type: 'text', 'aria-label': l, placeholder: l, value: w == null ? '' : String(w) }, o));
const num = (l, w) => inp(l, w, { type: 'number', min: 0, style: { width: '96px' } });
const chk = (t, a, f) => h('label.chk', h('input', { type: 'checkbox', checked: !!a, onchange: e => f(e.target.checked) }), t);
const veld = (l, ...k) => h('div', m('8px 0 0'), h('.muted.klein-kop', l), ...k);
const mu = (...k) => h('p.muted', m('6px 0 0'), ...k);
const rij = (...k) => h('.row', m('8px 0 0'), ...k);
const oei = e => toast(e.message, 'err');
const L = v => String(v || '').split(',').map(x => x.trim()).filter(Boolean);
const vink = (o, g) => { const s = new Set(g || []); return [h('.row', o.map(([v, t]) => chk(t, s.has(v), a => { if (a) s.add(v); else s.delete(v); }))), () => [...s]]; };
const vlag = (o, w) => h('.row', m('10px 0 0'), o.map(([k, t]) => chk(t, w[k], a => { w[k] = a; })));
const foutVak = () => { const f = h('div', { role: 'alert' }); f.zet = e => f.replaceChildren(e ? callout('err', m('8px 0 0'), e.message || e) : ''); return f; };
const ttag = x => tag(x.staat, ST[x.staat]);
const pre = x => h('pre', x.map(v => Array.isArray(v) ? v.join(' = ') : JSON.stringify(v)).join('\n'));

export default async function meldbeleid(params, ctx) {
  let O, B, t, f = { staat: 'open', bron: '', ernst: '' };
  const laad = async () => { O = await get(A, V); };
  try { await laad(); } catch (e) {
    return h('div', hd(titel), e.status === 403 && e.data && e.data.wan ? callout('mid', '🔒 Van buitenaf: alleen met de gekoppelde app.') : fout(e, () => location.reload()));
  }
  const BR = {}, U = O.uitleg;
  (O.bronnen || []).forEach(b => { BR[b.id] = b.naam; });
  let huidig = ['open', 'beleid', 'schemas', 'passief', 'kanalen'].indexOf(params[0]) > 0 ? params[0] : 'open';
  const bezig = () => { const a = document.activeElement; return !!a && wortel.contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName); };
  const ververs = async tab => { vergeet(); try { await laad(); if (tab || !bezig()) t.kies(tab || huidig); } catch (e) { oei(e); } };
  ctx.op('werk_klaar', d => { if ((d || {}).soort === 'meldbeleid' && huidig === 'open') ververs(); });
  const klok = setInterval(() => { if (huidig === 'open' && !document.querySelector('#dlg.on')) ververs(); }, 30000);
  ctx.opruimen.push(() => clearInterval(klok));
  const zend = (pad, body, tab, vak) => post(A + pad, body).then(r => { (r.waarschuwingen || []).forEach(w => toast(w, 'mid', 9000)); toast(r.tekst || 'Bewaard', 'ok'); if (vak) sluit(); ververs(tab); },
    e => { if (vak) vak.zet(e); else { oei(e); ververs(tab); } });   // zonder formulier: opnieuw tekenen, zodat een vinkje of keuze de stand van de server toont
  const wis = (soort, x, tab) => bevestig({ titel: soort + ' wissen', tekst: `'${x.naam}' wissen?`, reden: false, knop: '✕ Wissen' })
    .then(ok => ok && zend(`/${soort}/wis`, { id: x.id }, tab));

  // ------------------------------------------------------------ Open: KPI's, filter, kaarten; detail met de verzendingen
  const knoppen = x => rij([['bevestig', '✅ Bevestigen', 'open'], ['stil', '🔕 1 u stil', 'open bevestigd'], ['heropen', '↩ Heropenen', 'bevestigd']]
    .map(([p, l, s], i) => s.indexOf(x.staat) < 0 ? null : btn(i ? 'btn.alt.sm' : 'btn.sm', l, () => zend('/' + p, { id: x.id, minuten: 60 }, 'open'))));
  const kaart = x => h('article.item.click', { class: x.ernst, tabindex: 0, 'data-mb': x.id, onclick: () => detail(x.id), onkeydown: e => { if (e.key === 'Enter' && e.target === e.currentTarget) detail(x.id); } },
    h('.ih', h('b', x.kop), ttag(x), tag(BR[x.bron] || x.bron)), h('.muted', m('4px 0 0'), x.info), knoppen(x));
  async function open() {
    const T = O.tellers || {}, vak = h('div'), R = await get(A + '/meldingen' + qs(f), V);
    const toon = () => vak.replaceChildren(R.rijen.length ? R.rijen.map(kaart) : empty(f.staat === 'open' ? 'Geen open meldingen.' : 'Geen meldingen.'),
      R.meer ? btn('mini', 'toon meer', () => get(A + '/meldingen' + qs(Object.assign({ offset: R.rijen.length }, f)), V)
        .then(M => { R.rijen = R.rijen.concat(M.rijen); R.meer = M.meer; toon(); }, oei)) : null);
    toon();
    const s = (k, o) => sel(k, o, f[k], v => { f[k] = v; t.kies('open'); });
    return h('div', (O.notities || []).map(n => callout('mid', m('0 0 10px'), n)),
      h('.kpis', [['open', 'open'], ['bevestigd', 'bevestigd'], ['opgelost_24u', 'opgelost 24 u'], ['verstuurd_24u', 'verstuurd 24 u']].map(([k, l], i) => kpi(l, T[k] || 0, { cls: i ? '' : T[k] ? 'err' : 'ok' }))),
      h('.row', m('12px 0'), s('staat', [['open', 'open + bevestigd'], 'bevestigd', 'opgelost', 'alle']), s('bron', [['', 'alle bronnen']].concat(Object.entries(BR))),
        s('ernst', [['', 'elke ernst']].concat(E))), vak);
  }
  async function detail(id) {
    let X;
    try { X = await get(A + '/melding' + qs({ id }), V); } catch (e) { oei(e); return; }
    const d = X.data || {}, vb = d.voorbeeld || d.ruw, vz = X.verzendingen || [];
    dialog('melding #' + X.id, h('div', h('h3', m('0 0 8px'), X.kop), ttag(X),
      h('dl.kv', m('8px 0'), X.regels.map(([k, v]) => [h('dt', k), h('dd', String(v))])),
      X.tekst ? h('p', { style: { whiteSpace: 'pre-wrap' } }, X.tekst) : null, typeof vb === 'string' ? h('pre', vb) : null,
      (d.varbinds || []).length ? h('details', h('summary', d.varbinds.length + ' varbinds'), pre(d.varbinds)) : null,
      veld('verzendingen', vz.length ? h('ul.tl', vz.map(v => h('li', { class: v.ok === 1 ? 'ok' : v.ok === 0 ? 'hoog' : '' }, v.tekst))) : empty('Nog niets verstuurd.')),
      knoppen(X)), { breed: true });
  }

  // ------------------------------------------------------------ Beleid: lijst, aan/uit, volgorde, formulier
  async function beleid() {
    B = await get(A + '/beleid', V);
    const lijst = B.beleid || [], ids = lijst.map(b => b.id);
    const ruil = (i, j) => { const n = ids.slice(); n[i] = ids[j]; n[j] = ids[i]; zend('/beleid/volgorde', { ids: n }, 'beleid'); };
    return h('div', lijst.length ? null : empty('Nog geen beleid.'),
      lijst.map((b, i) => h('article.item', { class: b.actief ? 'hoog' : 'laag', 'data-beleid': b.id },
        h('.ih', chk(b.actief ? 'aan' : 'uit', b.actief, a => zend('/beleid', { id: b.id, naam: b.naam, actief: a, def: b.def }, 'beleid')), h('b', b.naam),
          b.dekt_open ? tag(`dekt ${b.dekt_open} open`) : null, b.niet_ingesteld.length ? tag('niet ingesteld: ' + b.niet_ingesteld.join(', '), 'mid') : null),
        h('.muted', m('4px 0'), b.samenvatting),
        h('.row', i ? btn('mini', '↑', () => ruil(i, i - 1)) : null, i < ids.length - 1 ? btn('mini', '↓', () => ruil(i, i + 1)) : null,
          btn('mini', '✎ Bewerk', () => vormB(b)), btn('mini.x', '✕ Wis', () => wis('beleid', b, 'beleid'))))),
      B.terugval ? callout('', m('10px 0'), 'Terugval: wat geen beleid past, gaat zoals vroeger (' + B.terugval.samenvatting + ').') : null,
      rij(btn('btn', '＋ Nieuw beleid', () => vormB())),
      mu(U.beleid));
  }
  function vormB(b) {
    const d = b ? b.def : { als: { ernst_min: 'hoog' }, stappen: [{ na_min: 0, kanalen: [] }], opgelost: true, bevestig_stopt: true }, a = d.als;
    const ko = B.kanalen.map(k => [k.id, k.naam + (k.ingesteld ? '' : ' (niet ingesteld)')]), vak = foutVak(), stv = h('div');
    const naam = inp('naam', b ? b.naam : ''), [bron, bronV] = vink(B.bronnen.map(x => [x.id, x.naam]), a.bronnen), ernst = sel('ernst', [['', 'elke ernst']].concat(E), a.ernst_min || '');
    const tv = k => inp(k, (a[k] || []).join(', ')), rol = tv('rollen'), grp = tv('groepen'), toe = tv('toestellen'), tk = inp('tekst bevat', a.tekst);
    const S = d.stappen.map(s => ({ na: s.na_min, k: s.kanalen }));
    // de vinkjes en minuten van het scherm terug in S, vóór elke wijziging van de stappen en vóór het bewaren
    const vast = () => { stv.querySelectorAll('input[type=number]').forEach((x, i) => { S[i + 1].na = x.value; }); S.forEach(s => { s.k = s.w(); }); };
    const teken = () => stv.replaceChildren(S.map((s, i) => { const [v, w] = vink(ko, s.k); s.w = w;
      return h('.item', m('6px 0'), h('.row', h('b', `stap ${i + 1}`), i ? [num('na minuten', s.na), 'min',
        btn('mini.x', '✕', () => { vast(); S.splice(i, 1); teken(); })] : 'meteen'), v); }), S.length < 5 ? btn('mini', '＋ stap', () => { vast(); S.push({ na: 15 * S.length, k: [] }); teken(); }) : null);
    teken();
    const hm = num('herhaal na min', d.herhaal_min || 0), hx = num('hoe vaak', d.herhaal_max || 0);
    const w = { opgelost: d.opgelost, bevestig_stopt: d.bevestig_stopt, door_stilte: d.door_stilte, actief: b && b.actief };
    dialog(b ? 'beleid bewerken' : 'nieuw beleid', h('div', veld('naam', naam), veld('bronnen', bron), veld('ernst minstens', ernst),
      veld('rollen, groepen, toestellen (leeg = alles)', rol, grp, toe, tk), veld('stappen', stv),
      veld('herhaal na min (0 = niet) · hoe vaak', h('.row', hm, hx)),
      vlag([['opgelost', 'opgelost melden'], ['bevestig_stopt', 'bevestigen stopt'], ['door_stilte', 'door stilte heen'], ['actief', 'aan']], w), vak,
      rij(btn('btn', '💾 Bewaar', () => { vast();
        zend('/beleid', { id: b && b.id, naam: naam.value.trim(), actief: !!w.actief, def: { als: { bronnen: bronV(), ernst_min: ernst.value, rollen: L(rol.value), groepen: L(grp.value),
          toestellen: L(toe.value), tekst: tk.value.trim() }, stappen: S.map(s => ({ na_min: +s.na || 0, kanalen: s.k })), herhaal_min: +hm.value || 0,
        herhaal_max: +hx.value || 0, opgelost: !!w.opgelost, bevestig_stopt: !!w.bevestig_stopt, door_stilte: !!w.door_stilte } }, 'beleid', vak); }))), { breed: true });
  }

  // ------------------------------------------------------------ Schema's: lijst, formulier met voorvertoning (de server rekent)
  async function schemas() {
    const S = await get(A + '/schemas', V);
    return h('div', S.schemas.length ? null : empty('Nog geen schema.'),
      S.schemas.map(s => h('article.item', { 'data-schema': s.id }, h('.ih', chk(s.actief ? 'aan' : 'uit', s.actief, a => zend('/schema', { id: s.id, naam: s.naam, actief: a, def: s.def }, 'schemas')),
        h('b', s.naam), tag(s.soort, s.nu_actief ? 'warn' : '')),
      h('.muted', m('4px 0'), s.volgende_tekst), h('.row', btn('mini', '✎ Bewerk', () => vormS(s)), btn('mini.x', '✕ Wis', () => wis('schema', s, 'schemas'))))),
      rij(btn('btn', '＋ Nieuw schema', () => vormS())),
      mu(U.schemas));
  }
  function vormS(s) {
    const d = s ? s.def : { soort: 'stilte', wanneer: { herhaling: 'dag', van: '23:00', tot: '07:00' }, bereik: {}, samenvatting: true };
    const w = d.wanneer, br = d.bereik, nd = w.nde || {}, vak = foutVak(), pv = h('div');
    const naam = inp('naam', s ? s.naam : ''), soort = sel('soort', ['stilte', 'onderhoud'], d.soort), her = sel('herhaling', ['dag', 'week', 'maand', 'eenmalig'], w.herhaling);
    const van = inp('van', w.van, { type: 'time' }), tot = inp('tot', w.tot, { type: 'time' }), [dg, dgV] = vink(D, w.dagen);
    const md = inp('maanddagen, bv. 1, 15', (w.maanddagen || []).join(', ')), nw = sel('de hoeveelste', [['', '—'], [1, 'eerste'], [2, 'tweede'], [3, 'derde'], [4, 'vierde'], [-1, 'laatste']], nd.week || '');
    const ndg = sel('welke dag', D, nd.dag || 7), vd = inp('van', w.van_datum, { type: 'datetime-local' }), td = inp('tot', w.tot_datum, { type: 'datetime-local' });
    const [kan, kanV] = vink(O.kanalen.filter(k => k.id !== 'gui').map(k => [k.id, k.naam]), br.kanalen), [bro, broV] = vink(Object.entries(BR), br.bronnen);
    const tv = k => inp(k, (br[k] || []).join(', ')), grp = tv('groepen'), mon = tv('monitors'), toe = tv('toestellen');
    const x = { alles: br.alles, samenvatting: d.samenvatting, actief: s && s.actief };
    const def = () => { const hr = her.value, wa = { herhaling: hr };
      if (hr === 'eenmalig') { wa.van_datum = vd.value; wa.tot_datum = td.value; } else { wa.van = van.value; wa.tot = tot.value; }
      if (hr === 'week') wa.dagen = dgV();
      if (hr === 'maand') { if (nw.value) wa.nde = { week: +nw.value, dag: +ndg.value }; else wa.maanddagen = L(md.value).map(Number); }
      return { soort: soort.value, wanneer: wa, samenvatting: !!x.samenvatting,
        bereik: { kanalen: kanV(), bronnen: broV(), groepen: L(grp.value), monitors: L(mon.value), toestellen: L(toe.value), alles: !!x.alles } }; };
    const deel = { dag: veld('van – tot', h('.row', van, tot)), week: veld('dagen', dg), maand: veld('maanddagen of de hoeveelste dag', md, h('.row', m('6px 0 0'), nw, ndg)),
      eenmalig: veld('van – tot', h('.row', vd, td)) };
    const toon = () => { const hr = her.value; deel.dag.hidden = hr === 'eenmalig'; deel.week.hidden = hr !== 'week'; deel.maand.hidden = hr !== 'maand'; deel.eenmalig.hidden = hr !== 'eenmalig'; };
    her.addEventListener('change', toon); toon();
    const proef = () => post(A + '/schema/proef', { def: def() }).then(r => { vak.zet(null);
      pv.replaceChildren(veld('de volgende vensters', h('ul.tl', r.vensters.map(v => h('li', { class: v.dst ? 'midden' : '' }, v.tekst)))), r.waarschuwingen.map(t => callout('mid', m('6px 0 0'), t))); }, vak.zet);
    dialog(s ? 'schema bewerken' : 'nieuw schema', h('div', veld('naam', naam), rij(soort, her), deel.dag, deel.week, deel.maand, deel.eenmalig,
      veld('kanalen (stilte; leeg = alle)', kan), veld('bronnen', bro), veld('groepen, monitors, toestellen (komma\'s)', grp, mon, toe),
      vlag([['alles', 'alles'], ['samenvatting', 'samenvatting na de stilte'], ['actief', 'aan']], x), vak, pv,
      rij(btn('btn.alt', '👁 Voorvertoning', proef), btn('btn', '💾 Bewaar', () => zend('/schema', { id: s && s.id, naam: naam.value.trim(), actief: !!x.actief, def: def() }, 'schemas', vak)))), { breed: true });
  }

  // ------------------------------------------------------------ Passief: syslog en traps (kern.passief)
  const regels = (R, soort, pf) => table([{ k: 'naam', l: 'regel', wrap: true, vast: true, f: r => h('div', h('b', r.def.naam), ' ', tag(r.ingebouwd ? 'ingebouwd' : 'eigen'),
    r.def.uitleg ? h('.muted', r.def.uitleg) : null, r.modus === 'proef' && pf[r.id] ? h('.muted', `zou ${pf[r.id]} melding(en) gegeven hebben`) : null) },
  { k: 'ernst', l: 'ernst', v: r => E.indexOf(r.def.ernst), f: r => r.def.ernst }, { k: 'treffers_24u', l: '24 u', r: true }, { k: 'open', l: 'open', r: true },
  { k: 'modus', l: 'modus', vast: true, f: r => sel('modus van de regel: ' + r.def.naam, ['proef', 'aan', 'uit'], r.modus,
    v => zend('/regel', { id: r.id, soort, def: r.ingebouwd ? { modus: v } : Object.assign({}, r.def, { modus: v }) }, 'passief')) },
  { k: 'x', l: '', vast: true, f: r => !r.ingebouwd || r.aangepast ? btn('mini.x', r.ingebouwd ? '↺ standaard' : '✕ Wis', () => r.ingebouwd ? zend('/regel/wis', { id: r.id }, 'passief') : wis('regel', { id: r.id, naam: r.def.naam }, 'passief')) : null }],
  R, { sort: 'treffers_24u', label: 'regels ' + soort });
  const stand = x => h('.row', tag(x.status || '—', x.status === 'ok' ? 'ok' : 'warn'), x.chips.map(z => tag(z)));
  async function passief() {
    const [P, T] = await Promise.all([get(A + '/passief', V), get(A + '/traps', V)]), s = P.syslog, tr = P.trap, vak = foutVak(), uit = h('div');
    const n = inp('naam'), pt = inp('patroon (regex, .{0,50} in plaats van .*)', '', { maxlength: 200 }), ho = inp('hosts (*, pve*)', '*'), pg = inp('programma, bv. sshd');
    const dr = num('drempel', 1), vm = num('venster min', 5), hm = num('herstel min', 60), er = sel('ernst', E, 'midden');
    const proef = () => post(A + '/regel/proef', { patroon: pt.value, hosts: ho.value, prog: pg.value }).then(r => { vak.zet(null);
      uit.replaceChildren(callout('', m('8px 0 0'), r.tekst, r.voorbeelden.map(v => h('pre', v.host + ': ' + v.regel)))); }, e => { uit.replaceChildren(); vak.zet(e); });
    return h('div',
      card('syslog', h('div', stand(s), s.tip ? callout('mid', m('8px 0'), s.tip) : null,
        regels(s.regels, 'syslog', s.proef || {}), veld('eigen regel', n, pt, h('.row', m('6px 0 0'), ho, pg, er, dr, vm, hm)), vak, uit,
        rij(btn('btn.alt', '🧪 Proef', proef), btn('btn', '💾 Bewaar', () => zend('/regel', { soort: 'syslog', def: { naam: n.value.trim(), patroon: pt.value, hosts: L(ho.value),
          prog: L(pg.value), ernst: er.value, drempel: +dr.value, venster_min: +vm.value, herstel_min: +hm.value } }, 'passief', vak))),
        mu(U.syslog))),
      card('SNMP-traps', h('div', stand(tr), tr.tip ? callout('mid', m('8px 0'), tr.tip) : null, regels(tr.regels, 'trap', {}),
        veld('laatste traps', table([{ k: 'ts', l: 'tijd', f: x => x.tijd }, { k: 'van', l: 'van', f: x => x.wie },
          { k: 'naam', l: 'trap', wrap: true, f: x => x.naam || h('code', x.oid) },
          { k: 'v', l: 'varbinds', vast: true, f: x => x.varbinds.length ? h('details', h('summary', String(x.varbinds.length)), pre(x.varbinds)) : '' }], T.rijen,
        { sort: 'ts', label: 'traps', leeg: 'Nog geen traps ontvangen.' })),
        mu(U.traps)), { cls: 'mt' }));
  }

  // ------------------------------------------------------------ Kanalen: stand en test, SMTP gemaskeerd, meldwachter, link
  async function kanalen() {
    const S = O.smtp || {}, N = O.ntfy || {}, kv = r => h('dl.kv', r.map(([k, v]) => [h('dt', k), h('dd', v || '—')]));
    // ook na een mislukte test opnieuw lezen ({ok: false, fout} komt als fout binnen): de stand toont dan de fout
    const test = (k, b) => { b.disabled = true; post(A + '/test', { kanaal: k.id }).then(r => toast(r.tekst, r.ok ? 'ok' : 'err'), oei)
      .then(() => { b.disabled = false; ververs('kanalen'); }); };
    return h('div', O.kanalen.map(k => h('article.item', { class: k.ernst, 'data-kanaal': k.id },
      h('.ih', h('b', k.naam), tag(k.ingesteld ? 'ingesteld' : 'niet ingesteld', k.ingesteld ? 'ok' : ''), k.id === 'gui' ? null : btn('mini', 'Stuur test', b => test(k, b))),
      h('.muted', m('4px 0 0'), k.stand))),
    card('e-mail (SMTP)', S.host ? kv([['server', `${S.host}:${S.poort} (${S.tls})`], ['van', S.van], ['aan', S.aan], ['aanmelden', S.wachtwoord ? 'met wachtwoord' : 'zonder']])
      : mu(U.smtp)),
    card('meldwachter en link', kv([['meldwachter', O.meldwachter.tekst], ['link (WEB_URL)', U.link],
      ['ntfy', N.host ? `${N.host} · knop ${N.knoppen ? 'aan' : 'uit'}` : ''], ['tijdzone', O.tz]])),
    mu(U.kanalen));
  }

  const wortel = h('div', hd(titel, U.kop,
    O.actief ? null : tag('uit (V5_MB=0)', 'warn')));
  t = tabs([['open', '🚦 Open', open], ['beleid', '📐 Beleid', beleid], ['schemas', "🌙 Schema's", schemas], ['passief', '📜 Passief', passief],
    ['kanalen', '📨 Kanalen', kanalen]], huidig, k => { huidig = k; });
  wortel.append(t);
  if (params[0] === 'm' && params[1]) detail(params[1]);
  return wortel;
}
