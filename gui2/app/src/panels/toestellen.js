// panels/toestellen.js — alle toestellen in één lijst: de inventaris (🖥️ Apparaten: naam/alias, MAC, interface, fabrikant, OS,
// eerst/laatst gezien, verbindingen en upload 24 u, meldingen) samen met de risicoscore van 🔭 Inzicht (rang, onderdelen,
// gedrag, P2P, trend t.o.v. vorige week). Zoeken, filters, sorteren (onthouden), en onder 700 px een kaartweergave.
import { h } from '../core/dom.js';
import { get } from '../core/api.js';
import { card, hd, kpi, tag, dot, meter, empty, fout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { hbars, bars } from '../ui/grafiek.js';
import { dagTijd, tijd, bytes, getal, rel } from '../core/fmt.js';
import { apparaatIcoon } from '../ui/inzicht.js';
import * as prefs from '../core/prefs.js';

export const titel = 'Toestellen';
const FILTERS = [['alle', 'Alle'], ['online', 'Online'], ['nieuw', 'Nieuw (7 d)'], ['onbekend', 'Niet bekend'], ['bewaakt', 'Bewaakt'], ['meldingen', 'Met meldingen'], ['risico', 'Met risicopunten'], ['p2p', 'P2P']];
const keuze = { q: '', filter: null };
const niveauKleur = n => n === 'hoog' ? 'var(--err)' : n === 'midden' ? 'var(--mid)' : n === 'laag' ? 'var(--c1)' : 'var(--dim)';

/** Inventaris (ext21) en risico (Inzicht) samenvoegen per IP; toestellen zonder IP blijven op hun sleutel (MAC). */
export function samen(app, risk) {
  const per = new Map();
  for (const a of app?.apparaten || []) per.set(a.ip || a.sleutel, { ...a, k: a.ip || a.sleutel });
  for (const r of risk?.toestellen || []) {
    const x = per.get(r.ip) || { k: r.ip, ip: r.ip, naam: r.naam, mac: r.mac, vendor: r.vendor, bekend: r.bekend ? 1 : 0, alleenInzicht: true };
    Object.assign(x, { score: r.score, niveau: r.niveau, rang: r.rang, delen: r.delen, gedrag: r.gedrag, gedrag_tekst: r.gedrag_tekst, p2p: r.p2p, vorige_week: r.vorige_week,
      vlan: r.vlan, actief: r.actief, koploper_dagen: r.koploper_dagen, inzichtNaam: r.naam });
    if (!x.naam) x.naam = r.naam;
    if (!x.mac) x.mac = r.mac;
    if (!x.vendor) x.vendor = r.vendor;
    per.set(r.ip, x);
  }
  return [...per.values()];
}

export default async function toestellen(params, ctx) {
  let app, risk;
  try { [app, risk] = await Promise.all([get('/api/apparaten').catch(e => ({ fout: e })), get('/api/inzicht/toestellen').catch(e => ({ fout: e }))]); }
  catch (e) { return h('div', hd('Toestellen'), fout(e, () => location.reload())); }
  if (app.fout && risk.fout) return h('div', hd('Toestellen'), fout(app.fout, () => location.reload()));
  if (keuze.filter == null) keuze.filter = prefs.lees('t_filter') || 'alle';
  let rijen = samen(app, risk);
  const st = risk.status || {};

  const naam = r => r.alias || r.naam || r.inzichtNaam || '(geen naam)';
  const heeftPunten = r => (r.score || 0) >= 1 || (r.gedrag || 0) >= 1;
  const past = r => {
    const q = keuze.q.trim().toLowerCase();
    if (q && ![r.alias, r.naam, r.ip, r.mac, r.vendor, r.os, r.soort, r.intf, r.vlan, r.notitie].join(' ').toLowerCase().includes(q)) return false;
    switch (keuze.filter) {
      case 'online': return !!r.online || !!r.actief;
      case 'nieuw': return !!r.nieuw;
      case 'onbekend': return !r.bekend;
      case 'bewaakt': return !!r.bewaken;
      case 'meldingen': return (r.risico || 0) > 0 || (r.items || 0) > 0;
      case 'risico': return heeftPunten(r);
      case 'p2p': return !!r.p2p;
      default: return true;
    }
  };

  const ga = r => { location.hash = '#toestel/' + encodeURIComponent(r.ip || r.sleutel); };
  const trend = r => r.vorige_week == null || r.score == null ? null : r.score - r.vorige_week >= 5 ? h('span.err', { title: 'hoger dan vorige week' }, ' ▲') : r.vorige_week - r.score >= 5 ? h('span.ok', { title: 'lager dan vorige week' }, ' ▼') : null;
  const kolommen = [
    { k: 'naam', l: 'Toestel', v: r => naam(r).toLowerCase(), f: r => h('span.tnaam', dot(r.online || r.actief ? 'ok' : 'off'), h('span', { 'aria-hidden': 'true' }, apparaatIcoon(naam(r), r.vendor)),
      h('span', h('b.hl', naam(r)), r.nieuw ? tag('nieuw', 'mid') : null, !r.bekend ? tag('onbekend', 'warn') : null, r.bewaken ? tag('bewaakt', 'ok') : null, r.p2p ? tag('P2P', 'acc') : null,
        h('br'), h('span.muted', [r.ip, r.vendor].filter(Boolean).join(' · ')))) },
    { k: 'score', l: 'Risico', r: true, v: r => r.score ?? -1, f: r => r.score == null ? '—' : h('span', meter(r.score, niveauKleur(r.niveau)), h('b', { style: { color: r.score >= 10 ? niveauKleur(r.niveau) : null } }, getal(r.score, 0)), trend(r), r.rang ? h('span.dim', ' #' + r.rang) : null) },
    { k: 'gedrag', l: 'Gedrag', r: true, v: r => r.gedrag ?? -1, f: r => r.gedrag == null ? '—' : r.gedrag >= 5 ? tag(getal(r.gedrag, 1) + '/10', r.gedrag >= 7 ? 'warn' : 'mid') : getal(r.gedrag, 1) },
    { k: 'vlan', l: 'Netwerk', v: r => r.vlan || r.intf || '', f: r => [r.vlan, r.intf].filter(Boolean).join(' · ') || '—' },
    { k: 'os', l: 'OS / type', f: r => [r.os, r.soort].filter(Boolean).join(' · ') || '—' },
    { k: 'eerst', l: 'Eerst gezien', r: true, v: r => r.eerst || 0, f: r => r.eerst ? dagTijd(r.eerst) : '—' },
    { k: 'laatst', l: 'Laatst gezien', r: true, v: r => r.laatst || 0, f: r => r.laatst ? rel(r.laatst) : '—' },
    { k: 'conns24', l: 'Verb. 24 u', r: true, v: r => r.conns24 ?? -1, f: r => r.conns24 == null ? '—' : getal(r.conns24) },
    { k: 'uit24', l: 'Upload 24 u', r: true, v: r => r.uit24 ?? -1, f: r => r.uit24 == null ? '—' : bytes(r.uit24) },
    { k: 'risico', l: 'Meldingen', r: true, v: r => (r.risico || 0) * 1000 + (r.items || 0), f: r => !(r.risico || r.items) ? '0' : h('span', { class: (r.risico || 0) >= 15 ? 'err' : (r.risico || 0) >= 5 ? 'mid' : '' }, (r.risico ? r.risico + ' ' : '') + `(${r.items || 0})`) },
  ];
  const sort = prefs.lees('t_sort') || 'score';
  const tbl = table(kolommen, rijen.filter(past), { sort, ga, label: 'toestellen', caption: 'Toestellen met risico en inventaris', stap: 80, min: '980px', leeg: 'Geen toestellen voor deze filter.' });

  // ------------------------------------------------------------ KPI's en grafieken
  const k = {
    totaal: kpi('toestellen', rijen.length), online: kpi('online', 0, { cls: 'ok', d: 'laatst gezien < 90 min' }), nieuw: kpi('nieuw (7 d)', 0),
    onbekend: kpi('niet bekend', 0), risico: kpi('met risicopunten', 0), meld: kpi('met meldingen', 0),
  };
  const kpiFilter = { online: 'online', nieuw: 'nieuw', onbekend: 'onbekend', risico: 'risico', meld: 'meldingen' };
  for (const [n, f] of Object.entries(kpiFilter)) { const el = k[n]; el.tabIndex = 0; el.setAttribute('role', 'button'); el.onclick = () => kiesFilter(f); el.onkeydown = e => { if (e.key === 'Enter') kiesFilter(f); }; }
  const vlanBody = h('div'), risBody = h('div'), topBody = h('div');
  function tekenRest() {
    k.totaal.zet(rijen.length);
    k.online.zet(rijen.filter(r => r.online || r.actief).length);
    k.nieuw.zet(rijen.filter(r => r.nieuw).length, rijen.some(r => r.nieuw) ? 'mid' : '');
    k.onbekend.zet(rijen.filter(r => !r.bekend).length, rijen.some(r => !r.bekend) ? 'mid' : '');
    k.risico.zet(rijen.filter(heeftPunten).length);
    k.meld.zet(rijen.filter(r => (r.risico || 0) > 0 || (r.items || 0) > 0).length);
    const perNet = new Map();
    for (const r of rijen) { const n = r.vlan || r.intf || 'onbekend'; perNet.set(n, (perNet.get(n) || 0) + 1); }
    vlanBody.replaceChildren(hbars([...perNet.entries()].sort((a, b) => b[1] - a[1]).map(([n, v]) => [n, v, 'var(--c1)']), { leeg: 'Geen netwerken.' }));
    const sc = rijen.filter(r => r.score != null);
    risBody.replaceChildren(sc.length ? bars([sc.filter(r => r.score < 10).length, sc.filter(r => r.score >= 10 && r.score < 30).length, sc.filter(r => r.score >= 30 && r.score < 60).length, sc.filter(r => r.score >= 60).length],
      ['minimaal', 'laag 10–29', 'midden 30–59', 'hoog 60+'], { h: 140, col: (v, i) => ['var(--dim)', 'var(--c1)', 'var(--mid)', 'var(--err)'][i], label: 'toestellen per risiconiveau', eenheid: 'toestellen' }) : empty('Nog geen risicoscores.'));
    const top = rijen.filter(r => (r.score || 0) >= 1).sort((a, b) => (a.rang || 99) - (b.rang || 99)).slice(0, 6);
    topBody.replaceChildren(top.length ? h('ul.lst', top.map(r => h('li.click', { tabindex: 0, role: 'link', onclick: () => ga(r), onkeydown: e => { if (e.key === 'Enter') ga(r); } },
      h('span.rang', r.rang || '•'), h('.g', h('b', naam(r), r.p2p ? tag('P2P', 'acc') : null), h('span', (r.delen || []).slice(0, 3).map(d => d.label).join(' · ') || r.gedrag_tekst || '')),
      meter(r.score, niveauKleur(r.niveau)), h('b.num', { style: { color: niveauKleur(r.niveau) } }, getal(r.score, 0))))) : empty('Nog geen toestellen met risicopunten.'),
    top[0]?.koploper_dagen > 1 ? h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))', margin: '8px 0 0' } }, `⏱️ ${naam(top[0])} is al ${top[0].koploper_dagen} dagen het meest verdachte toestel.`) : null);
  }

  const zoek = h('input.inp', { type: 'search', placeholder: 'Zoek op naam, IP, MAC, fabrikant, interface…', value: keuze.q, 'aria-label': 'Toestellen zoeken', oninput: e => { keuze.q = e.target.value; tbl.update(rijen.filter(past)); info(); } });
  const chips = FILTERS.map(([f, l]) => h('button.mini', { type: 'button', class: f === keuze.filter ? 'on' : '', 'aria-pressed': String(f === keuze.filter), dataset: { f }, onclick: () => kiesFilter(f) }, l));
  function kiesFilter(f) {
    keuze.filter = keuze.filter === f && f !== 'alle' ? 'alle' : f;
    prefs.zet('t_filter', keuze.filter);
    chips.forEach(c => { c.classList.toggle('on', c.dataset.f === keuze.filter); c.setAttribute('aria-pressed', String(c.dataset.f === keuze.filter)); });
    tbl.update(rijen.filter(past)); info();
  }
  const infoEl = h('span.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } });
  const info = () => {
    const n = rijen.filter(past).length;
    const delen = [`${n} van ${rijen.length} toestellen`];
    if (app.leer_dagen_over > 0) delen.push(`leerperiode normaal gedrag: nog ${getal(app.leer_dagen_over, 1)} d`);
    if (st.lerend) delen.push(`Inzicht leert nog (${getal(st.meetdagen, 1)}/${st.leer_dagen} dagen)`);
    if (st.meting?.ts) delen.push(`laatste meting ${tijd(st.meting.ts)}` + (st.meting.totaal ? ` · ${getal(st.meting.totaal)} verbindingen` : ''));
    else if (st.versie) delen.push('nog geen verkeersmeting');
    if (st.meting?.fout) delen.push('⚠️ ' + String(st.meting.fout).slice(0, 80));
    infoEl.textContent = delen.join(' · ');
  };
  info(); tekenRest();

  // live: elke 10-minutentaak verandert risico's; herladen als de taak klaar is
  let t = null;
  const herlaad = () => {
    clearTimeout(t);
    t = setTimeout(async () => {
      if (!ctx.actueel()) return;
      try { const [a2, r2] = await Promise.all([get('/api/apparaten', { vers: true }), get('/api/inzicht/toestellen', { vers: true })]); app = a2; risk = r2; rijen = samen(app, risk); tbl.update(rijen.filter(past)); info(); tekenRest(); } catch { /* */ }
    }, 2000);
  };
  ctx.op('gebeurtenis', g => { if (g?.bron === 'taak') herlaad(); });
  // ext55: een ronde van de ontdekking komt niet in de feed (STIL_FEED), wel als werk_klaar
  ctx.op('werk_klaar', d => { if (d?.soort === 'ontdekking') herlaad(); });
  ctx.opruimen.push(() => clearTimeout(t));
  // sorteervoorkeur onthouden: de tabel meldt het niet, dus kijken we naar de kop na een klik
  tbl.addEventListener('click', e => { const th = e.target.closest('th'); if (!th) return; const i = [...th.parentNode.children].indexOf(th); if (kolommen[i]) prefs.zet('t_sort', kolommen[i].k); });

  return h('div',
    hd('Toestellen', 'Alle toestellen met risicoscore (30 dagen, recent weegt zwaarder), netwerk, fabrikant, activiteit en meldingen. Klik een toestel voor de uitleg per onderdeel, de tijdlijn en instellingen.'),
    h('.kpis', { style: { marginBottom: '12px' } }, Object.values(k)),
    h('.row', { style: { marginBottom: '8px' } }, h('div', { style: { flex: 1, minWidth: '220px' } }, zoek), h('.row', { role: 'group', 'aria-label': 'Filter' }, chips)),
    h('.row', { style: { marginBottom: '10px' } }, infoEl),
    tbl,
    h('.grid', { style: { marginTop: '14px' } },
      card('meest verdachte toestellen', topBody, { cls: 's5', foot: [h('span', 'Score 0–100 uit de laatste 30 dagen (halfwaardetijd 7 dagen).')] }),
      card('risicoverdeling', risBody, { cls: 's4' }),
      card('toestellen per netwerk', vlanBody, { cls: 's3' })));
}
