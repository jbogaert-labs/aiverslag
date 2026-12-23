// panels/rapporten.js — 📈 rapporten: het dagoverzicht van Inzicht (live of een vorige dag, met wat ongewoon was), het maandrapport,
// de week (ext27: weekrapport van de AI, KPI's t.o.v. de vorige periode en de grafieken) en het dagrapport van het verslag.
import { h } from '../core/dom.js';
import { get, post, qs } from '../core/api.js';
import { dagTijd, tijd, getal, kort, duur, datum, notatie } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, prio } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { bars, stackedBars, hbars, line, sparkline, REEKS } from '../ui/grafiek.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { DETNAAM, DETICOON, EVNAAM, statusTag, ernstTag } from '../ui/inzicht.js';

export const titel = 'Rapporten';
const keuze = { tab: 'vandaag', dag: '', maand: '', week: 7 };
const dagLabel = iso => { const d = datum(iso); return d ? d.toLocaleDateString(notatie(), { weekday: 'short', day: 'numeric', month: 'short' }) : iso; };
const maandLabel = m => { const [j, mm] = String(m).split('-'); return new Date(+j, +mm - 1, 1).toLocaleDateString(notatie(), { month: 'long', year: 'numeric' }); };

export default async function rapporten(params, ctx) {
  const ALIAS = { vandaag: 'vandaag', dag: 'vandaag', maand: 'maand', week: 'week', dagrapport: 'dagrapport' };
  const start = ALIAS[params[0]] || ALIAS[ctx?.route] || keuze.tab;

  async function vandaag(doos) {
    const v = await get('/api/inzicht/vandaag' + qs({ dag: keuze.dag }), { vers: true });
    const tel = v.tellers || [];
    const knoppen = h('.row', { role: 'group', 'aria-label': 'Dag' },
      h('button.mini', { type: 'button', class: !keuze.dag ? 'on' : '', 'aria-pressed': String(!keuze.dag), onclick: () => { keuze.dag = ''; t.kies('vandaag'); } }, 'Live' + (v.live && v.van ? ` (sinds ${tijd(v.van)})` : '')),
      (v.dagen || []).map(dg => h('button.mini', { type: 'button', class: keuze.dag === dg ? 'on' : '', 'aria-pressed': String(keuze.dag === dg), onclick: () => { keuze.dag = dg; t.kies('vandaag'); } }, dagLabel(dg))));
    const det = new Map();
    const tegels = h('.kpis', tel.map(x => {
      const el = kpi(x.label, x.n, { cls: x.afwijkend ? 'mid' : x.n ? '' : 'nul', d: (x.gem != null ? 'gem. ' + getal(x.gem, 1) : '') + (x.afwijkend ? ' · ongewoon' : '') });
      el.tabIndex = 0; el.setAttribute('role', 'button');
      const ga = () => { const dt = det.get(x.k); if (dt) { dt.open = true; dt.scrollIntoView({ behavior: 'smooth', block: 'center' }); } else toast('Geen details voor dit getal'); };
      el.onclick = ga; el.onkeydown = e => { if (e.key === 'Enter') ga(); };
      return el;
    }));
    const details = tel.filter(x => (x.items || []).length && x.n).map(x => { const dt = h('details.more', { open: x.ernst === 'hoog' || null }, h('summary', x.label, ' ', tag(String(x.n), x.ernst === 'hoog' ? 'warn' : x.ernst === 'midden' ? 'mid' : '')),
      h('ul.klein-lijst', x.items.map(i => h('li', rich(typeof i === 'string' ? i : i.tekst || JSON.stringify(i)))))); det.set(x.k, dt); return dt; });
    return h('div', knoppen, h('.grid', { style: { marginTop: '12px' } },
      card(`${v.live ? 'Sinds' : 'Overzicht'} ${dagTijd(v.van)} → ${v.live ? 'nu' : dagTijd(v.tot)}`, h('div', v.samenvatting ? h('p.hl', { style: { margin: '0 0 10px', fontWeight: 600 } }, rich(v.samenvatting)) : null, tegels), { cls: 's12' }),
      card('details', details.length ? h('div', details) : empty('Niets bijzonders.'), { cls: 's8' }),
      card('risico en score', h('div', h('p', { style: { margin: '0 0 6px' } }, 'Netwerkscore ', h('b.hl', String(v.score ?? '—')), v.score_gisteren != null ? h('span.muted', ` (gisteren ${v.score_gisteren})`) : null),
        h('.muted.klein-kop', 'Top-toestellen'), (v.risico_top || []).length ? h('ul.klein-lijst', v.risico_top.map(x => h('li', rich(x)))) : h('p.muted', 'Geen toestellen met risicopunten.')), { cls: 's4' })),
    h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '10px' } }, 'Elke ochtend om 07:00 wordt het overzicht van de vorige dag vastgelegd; oranje = ongewoon veel (minstens twee keer het gemiddelde van de vorige 7 dagen).'));
  }

  async function maand() {
    const m = await get('/api/inzicht/maand' + qs({ m: keuze.maand }), { vers: true });
    const sc = m.score || {}, inc = m.incidenten || {};
    const knoppen = (m.maanden || []).length > 1 ? h('.row', { role: 'group', 'aria-label': 'Maand' }, m.maanden.map(mm => h('button.mini', { type: 'button', class: (keuze.maand || m.maand) === mm ? 'on' : '', onclick: () => { keuze.maand = mm; t.kies('maand'); } }, maandLabel(mm)))) : null;
    const scKl = g => g >= 90 ? 'var(--ok)' : g >= 75 ? 'var(--c3)' : g >= 50 ? 'var(--mid)' : 'var(--err)';
    const verschil = sc.vorige_gem != null ? sc.gem - sc.vorige_gem : null;
    return h('div', knoppen, h('.grid', { style: { marginTop: knoppen ? '12px' : 0 } },
      card(`📅 ${maandLabel(m.maand)}`, h('div', m.live ? tag('loopt nog', 'mid') : null, m.samenvatting ? h('p', { style: { margin: '8px 0 0', fontSize: '12.5px', lineHeight: 1.6 } }, rich(m.samenvatting)) : null), { cls: 's12' }),
      card('netwerkscore', h('div', h('.niveau-groot', { style: { color: scKl(sc.gem || 0) } }, getal(sc.gem, 1)), h('p.muted', { style: { margin: '2px 0' } }, `laagste ${sc.min ?? '—'} · hoogste ${sc.max ?? '—'}`),
        verschil != null ? h('p', { class: verschil >= 0 ? 'ok' : 'err', style: { margin: '0 0 6px' } }, `${verschil >= 0 ? '▲ +' : '▼ '}${getal(verschil, 1)} t.o.v. vorige maand`) : null,
        (sc.reeks || []).length > 1 ? sparkline(sc.reeks.map(x => x[1]), { w: 260, h: 44, vol: true, label: 'netwerkscore per dag' }) : null), { cls: 's4' }),
      card(`incidenten (${inc.n || 0})`, h('div', (inc.top || []).length ? h('ul.lst', inc.top.map(i => h('li.click', { tabindex: 0, role: 'link', onclick: () => { location.hash = '#incident/' + i.id; }, onkeydown: e => { if (e.key === 'Enter') location.hash = '#incident/' + i.id; } },
        prio(i.prio, i.ernst, i.vertrouwen), h('.g', h('b', rich(i.titel)), h('span', `${dagTijd(i.eerst)} → ${dagTijd(i.laatst)}`)), statusTag(i.status, i.label)))) : empty('Geen incidenten deze maand.'),
      inc.terecht || inc.vals ? h('p.muted', { style: { fontSize: '12px', margin: '6px 0 0' } }, `Door jou beoordeeld: ${inc.terecht || 0} terecht, ${inc.vals || 0} vals alarm.`) : null), { cls: 's8' }),
      card('🧩 oorzaken', (m.oorzaken || []).length ? h('ul.lst', m.oorzaken.map(o => h('li', h('.g', h('b', rich(o.label)), h('span', `${o.n} meldingen · sinds ${dagTijd(o.eerst)}`)), tag(o.status, o.status === 'bevestigd' ? 'warn' : 'mid')))) : empty('Geen.'), { cls: 's4' }),
      card('🎯 hoogste risico', (m.toestellen || []).length ? hbars(m.toestellen.map(x => [x.naam || x.dev, Math.round(x.max), x.max >= 60 ? 'var(--err)' : x.max >= 30 ? 'var(--mid)' : 'var(--c1)', '#toestel/' + x.dev])) : empty('Geen.'), { cls: 's4' }),
      card('🧬 patronen en gebeurtenissen', h('div', Object.keys(m.detecties || {}).length ? h('ul.klein-lijst', Object.entries(m.detecties).sort((a, b) => b[1] - a[1]).map(([k, n]) => h('li', `${DETICOON[k] || '🧬'} ${(DETNAAM[k] || [k])[0]}: ${n}`))) : null,
        h('.muted.klein-kop', 'Gebeurtenissen'), h('ul.klein-lijst', Object.entries(m.gebeurtenissen || {}).map(([k, n]) => h('li', `${EVNAAM[k] || k}: ${n}`)))), { cls: 's4' }),
      card('🆕 nieuw deze maand', h('dl.kv', h('dt', 'Domeinen'), h('dd', getal(m.nieuwe_domeinen)), h('dt', 'Toepassingen'), h('dd', getal(m.nieuwe_apps)),
        h('dt', 'Landen'), h('dd', (m.nieuwe_landen || []).map(l => `${l.vlag || ''} ${l.naam || l.land}`).join(', ') || '—'), h('dt', 'Herstarts'), h('dd', String((m.herstarts || []).length)),
        h('dt', 'AI lager gezet'), h('dd', getal(m.aanpassingen?.verlaagd ?? 0)), h('dt', 'AI hoger gezet'), h('dd', getal(m.aanpassingen?.verhoogd ?? 0)), h('dt', 'Tegenstrijdigheden'), h('dd', getal(m.conflicten)),
        h('dt', 'Meldingen naar je telefoon'), h('dd', getal(m.meldingen))), { cls: 's8' })),
    h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '10px' } }, 'Op de 1e van elke maand wordt de vorige maand vastgelegd; de lopende maand is altijd live.'));
  }

  async function week() {
    const w = await get('/api/week' + qs({ dagen: keuze.week }), { vers: true });
    const dg = (w.dagen || []).map(d => { const x = datum(d); return x ? x.toLocaleDateString(notatie(), { weekday: 'short' }) + ' ' + x.getDate() + '/' + (x.getMonth() + 1) : d; });
    const s = w.series || {}, K = w.kpi || {};
    const tegel = (k, label, lager, fmtv = kort) => {
      const x = K[k] || {}; const nu = x.nu || 0, vg = x.vorige || 0;
      let d;
      if (!nu && !vg) d = 'geen gegevens vorige periode';
      else if (!vg) d = 'nieuw t.o.v. vorige periode';
      else { const p = Math.round((nu - vg) / vg * 100); d = (p > 0 ? '▲ +' + p : p < 0 ? '▼ ' + p : '= 0') + '% t.o.v. vorige ' + keuze.week + ' d' + (lager && p ? (p < 0 ? ' (beter)' : ' (slechter)') : ''); }
      return kpi(label, fmtv(nu), { d, cls: lager && vg && nu > vg ? 'mid' : '' });
    };
    const rap = w.rapport || {};
    const maak = h('button.btn.sm', { type: 'button', disabled: !!w.bezig, onclick: async () => {
      maak.disabled = true; maak.textContent = '⏳ wordt gemaakt…';
      try { await post('/api/week/rapport'); toast('Weekrapport wordt gemaakt (± 1 min)'); setTimeout(() => { if (ctx.actueel() && keuze.tab === 'week') t.kies('week'); }, 60000); } catch (e) { toast(e.message, 'err'); maak.disabled = false; }
    } }, w.bezig ? '⏳ wordt gemaakt…' : 'Weekrapport nu maken (± 1 min)');
    const runs = w.runs || [];
    const leeg = 'geen gegevens in deze periode';
    return h('div',
      h('.row', { role: 'group', 'aria-label': 'Periode' }, [[7, '7 dagen'], [28, '28 dagen']].map(([v, l]) => h('button.mini', { type: 'button', class: keuze.week === v ? 'on' : '', 'aria-pressed': String(keuze.week === v), onclick: () => { keuze.week = v; t.kies('week'); } }, l))),
      h('.grid', { style: { marginTop: '12px' } },
        card(rap.tekst ? '🗒️ ' + (rap.titel || 'weekrapport') : 'weekrapport', h('div', rap.tekst ? [h('p.dim', { style: { margin: '0 0 6px', fontSize: 'max(11px,var(--klein))' } }, 'weekrapport van ' + (datum(rap.ts)?.toLocaleString(notatie(), { weekday: 'long', day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }) || '')),
          h('p', { style: { margin: '0 0 6px', fontSize: '12.5px', lineHeight: 1.6, whiteSpace: 'pre-line' } }, rich(rap.tekst)), (rap.tips || []).length ? h('ul.klein-lijst', rap.tips.map(x => h('li', rich(x)))) : null]
          : h('p.muted', { style: { margin: 0 } }, 'Nog geen weekrapport. Het wordt elke maandagochtend gemaakt, of nu met de knop hieronder.'), h('.row', { style: { marginTop: '10px' } }, maak)), { cls: 's12' }),
        h('.s12', h('.kpis', tegel('fw_blok', 'Blokkades (firewall)'), tegel('cs_alerts', 'CrowdSec-alerts'), tegel('nieuw', 'Nieuwe meldingen', true, v => getal(v, 0)), tegel('alarmen', 'Noodmeldingen', true, v => getal(v, 0)),
          tegel('zen_blk', 'Zenarmor-blokkades'), tegel('run_s', 'Gem. run-duur', true, v => getal(v / 60, 1) + ' min'))),
        card('blokkades door de firewall per dag', h('div', bars(s.fw_blok || [], dg, { h: 150, label: 'firewallblokkades per dag', eenheid: 'blokkades' }), h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '4px 0 0' } }, 'toegelaten verkeer telt niet mee')), { cls: 's6' }),
        card('open meldingen per ernst', h('div', stackedBars(dg.map((x, i) => ({ dag: x, laag: (s.open_laag || [])[i] || 0, midden: (s.open_midden || [])[i] || 0, hoog: (s.open_hoog || [])[i] || 0 })), ['laag', 'midden', 'hoog'], ['laag', 'midden', 'hoog'], { h: 150, x: r => r.dag, label: 'open meldingen per ernst' }),
          h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '4px 0 0' } }, 'stand na de laatste run van elke dag')), { cls: 's6' }),
        card('CrowdSec-alerts per dag', h('div', bars(s.cs_alerts || [], dg, { h: 140, col: 'var(--c2)', label: 'CrowdSec-alerts per dag' }), h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '4px 0 0' } }, 'lokale detecties (aanvallen op je firewall)')), { cls: 's6' }),
        card('aanvallers per land', (w.landen || []).length ? hbars(w.landen.map(([l, n]) => [String(l).slice(0, 24), n, 'var(--c2)'])) : empty(leeg), { cls: 's6' }),
        card('Zenarmor: verbindingen per dag', bars(s.zen_conn || [], dg, { h: 140, col: 'var(--c3)', label: 'Zenarmor-verbindingen per dag' }), { cls: 's6' }),
        card('Zenarmor: geblokkeerd per dag', bars(s.zen_blk || [], dg, { h: 140, col: 'var(--c4)', label: 'Zenarmor-blokkades per dag' }), { cls: 's6' }),
        card("meest voorkomende aanvalstypes", (w.scen || []).length ? hbars(w.scen.map(([n, v]) => [String(n).split('/').pop().slice(0, 24), v, 'var(--c5)'])) : empty(leeg), { cls: 's6' }),
        card('risicoscore per toestel', (w.risico || []).length ? hbars(w.risico.map(r => [r.naam || r.ip, Math.round(r.nu), r.nu >= 60 ? 'var(--err)' : r.nu >= 30 ? 'var(--mid)' : 'var(--c1)', '#toestel/' + r.ip]), { fmt: v => String(v) }) : empty(leeg),
          { cls: 's6', foot: [h('span', 'hoogste score in deze periode')] }),
        card('duur van elke analyse', runs.length > 1 ? line(runs.map(r => (r[1] || 0) / 60), runs.map(r => dagTijd(r[0])), { h: 150, eenheid: ' min', label: 'duur van elke analyse in minuten' }) : empty('nog geen gegevens'), { cls: 's6' }),
        card('nieuwe meldingen per dag', bars(s.nieuw || [], dg, { h: 140, col: 'var(--c6)', label: 'nieuwe meldingen per dag' }), { cls: 's6' })),
      h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '10px' } }, 'Cijfers worden na elke run bijgewerkt; de eerste dagen zijn nog onvolledig.'));
  }

  async function dagrapport() {
    const ri = await get('/api/runinfo', { vers: true });
    const r = ri.dagrapport || {};
    const knop = h('button.btn.sm', { type: 'button', onclick: async () => {
      knop.disabled = true; knop.textContent = '⏳ wordt gemaakt…';
      try { await post('/api/dagrapport/nu'); toast('Dagrapport wordt gemaakt (± 1 minuut)…'); setTimeout(() => { if (ctx.actueel() && keuze.tab === 'dagrapport') t.kies('dagrapport'); }, 60000); }
      catch (e) { toast(e.message, 'err'); knop.disabled = false; knop.textContent = '📅 Nu maken'; }
    } }, r.tekst ? '↻ Opnieuw maken' : '📅 Nu maken');
    return card('📅 dagrapport' + (r.datum ? ' · ' + r.datum.split('-').reverse().join('/') : ''), h('div',
      r.tekst ? h('.ex', { style: { marginTop: 0 } }, rich(r.tekst)) : h('p.muted', { style: { margin: 0 } }, 'Nog geen dagrapport. Het wordt elke ochtend na de eerste run gemaakt, of nu met de knop hieronder (duurt ongeveer een minuut).'),
      h('.row', { style: { marginTop: '10px' } }, knop, r.ts ? h('span.dim', 'gemaakt ' + dagTijd(r.ts)) : null)), { cls: 's12' });
  }

  const t = tabs([['vandaag', '🌅 Vandaag', vandaag], ['maand', '📅 Maand', maand], ['week', '📈 Week', week], ['dagrapport', '📋 Dagrapport', dagrapport]], start, k => { keuze.tab = k; });
  return h('div', hd('Rapporten', 'Het dagoverzicht van Inzicht, het maandrapport, de week met grafieken en het dagrapport van de AI.'), t);
}
