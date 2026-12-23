// panels/patronen.js — 🧬 patroonherkenning (v3): detecties van 7 dagen (DGA, beacons, tunnels, C2, exfiltratie …) met bewijs en
// "✓ normaal", wat er herkend wordt, DNS (nieuwe domeinen op willekeur, per toestel, meest opgevraagd), toepassingen in je netwerk,
// beleidsvoorstellen voor je firewallregels en de bronnen waaruit alles komt (met wat er nodig is als een bron niet werkt).
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel, getal, bytes } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, meter, empty, fout, callout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { tabs } from '../ui/tabs.js';
import { donut, REEKS } from '../ui/grafiek.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { DETNAAM, DETICOON, BRONINFO, BRONNAAM, zetIconen, detectieRij, ernstTag } from '../ui/inzicht.js';

export const titel = 'Patronen';
let sub = 'detecties', dagen = 7;

export default async function patronen(params, ctx) {
  let P = null, DNS = null, BR = null;
  const laadP = async (vers = false) => { P = await get('/api/inzicht/patronen' + qs({ dagen }), { vers }); zetIconen(P.iconen); return P; };
  try { await laadP(true); } catch (e) { return h('div', hd('Patronen'), fout(e, () => location.reload())); }

  const her = async () => { vergeet(); try { await laadP(true); t.kies(sub); } catch { /* */ } };

  function detecties() {
    const det = P.detecties || [], nor = P.normaal || [];
    const fouten = Object.entries(P.bronnen || {}).filter(([, b]) => b && !b.ok && !b.nooit);
    const per = {};
    for (const x of det) per[x.soort] = (per[x.soort] || 0) + 1;
    const top = Object.entries(per).sort((a, b) => b[1] - a[1]);
    return h('div',
      fouten.length ? callout('err', { style: { marginBottom: '12px' } }, '⚠️ Niet elke bron werkt: ', fouten.map(([k, b], i) => [i ? ', ' : '', BRONNAAM[k] || k, ' (', String(b.fout || '').slice(0, 90), ')']), '. ',
        h('button.mini', { type: 'button', onclick: () => t.kies('bronnen') }, 'Wat moet ik doen?')) : null,
      h('.grid',
        card(`🧬 gedetecteerd — ${dagen} dagen (${det.length})`, det.length ? h('div', det.map(x => detectieRij(x, her))) : empty(`Geen afwijkende patronen in ${dagen} dagen.`), { cls: 's8' }),
        h('.s4', { style: { display: 'flex', flexDirection: 'column', gap: '14px' } },
          card('per soort', top.length ? h('div', { style: { display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '8px' } },
            donut(top.map(([k, n], i) => [(DETNAAM[k] || [k])[0], n, REEKS[i % 6]]), { label: 'detecties per soort', midden: String(det.length) }),
            h('ul.klein-lijst', top.slice(0, 8).map(([k, n]) => h('li', `${DETICOON[k] || '🧬'} ${(DETNAAM[k] || [k])[0]}: ${n}`)))) : empty('—')),
          card('wat wordt herkend', h('ul.lst.herkend', Object.entries(DETNAAM).map(([k, [n, u]]) => h('li', h('span', { 'aria-hidden': 'true' }, DETICOON[k] || '🧬'), h('.g', h('b', n), h('span', u)), per[k] ? tag(per[k] + '×', 'mid') : null))),
            { foot: [h('span', `DGA-model: ${P.dga?.bron || '?'} · grens ${P.dga?.grens ?? '?'} · DNS-beacons worden pas na 7 dagen leren gemeld.`)] })),
        nor.length ? h('.s12', h('details.card.cat', h('summary.cat-kop', h('span.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('b.hl', `✓ als normaal gemarkeerd (${nor.length})`), h('span.sp'), h('span.dim', 'tonen')),
          h('.body', nor.map(x => detectieRij(x, her))))) : null));
  }

  async function dns() {
    DNS = await get('/api/inzicht/dns', { vers: true });
    const b = DNS.bron || {}, g = DNS.dga?.grens ?? .62;
    const kleur = w => w >= g ? 'var(--err)' : w >= g - .12 ? 'var(--mid)' : 'var(--ok)';
    return h('div',
      !b.ok && !(DNS.top || []).length ? callout('err', { style: { marginBottom: '12px' } }, h('b', 'De DNS-log wordt (nog) niet gelezen. '), b.fout || 'Nog geen meting.', b.tip ? h('div', { style: { marginTop: '4px' } }, '👉 ', b.tip) : null) : null,
      h('.grid',
        card('🆕 nieuwe domeinen (24 u) — meest willekeurig eerst', table([
          { k: 'dom', l: 'Domein', f: r => rich(r.dom) }, { k: 'willekeur', l: 'Willekeur (DGA)', r: true, f: r => h('span', meter(100 * (r.willekeur || 0), kleur(r.willekeur || 0)), getal(r.willekeur, 2)) },
          { k: 'n', l: 'Opvragingen', r: true, f: r => getal(r.n) + (r.nx ? ` (${r.nx} NX)` : '') }, { k: 't', l: 'Toestel', f: r => (r.toestellen || []).join(', ') }], DNS.nieuw || [], { sort: 'willekeur', label: 'nieuwe domeinen', leeg: 'Geen nieuwe domeinen.', min: '520px' }),
        { cls: 's7', foot: [h('span', `Willekeur boven ${getal(g, 2)} (rood) lijkt op een door malware gegenereerde naam (DGA). Eén zo'n domein is nog geen alarm; een reeks wel.`)] }),
        card('📱 per toestel (2 dagen)', (DNS.per_toestel || []).length ? h('ul.lst', DNS.per_toestel.map(x => { const pct = x.n ? 100 * (x.nx || 0) / x.n : 0; return h('li.click', { tabindex: 0, role: 'link', onclick: () => { location.hash = '#toestel/' + x.dev; }, onkeydown: e => { if (e.key === 'Enter') location.hash = '#toestel/' + x.dev; } },
          h('.g', h('b', x.naam || x.dev), h('span', `${getal(x.n)} opvragingen · ${getal(x.nieuw)} nieuwe domeinen · ${getal(x.nx)} NXDOMAIN · ${getal(x.blok)} geblokkeerd`)), h('span.num', { class: pct > 25 ? 'err' : 'muted' }, getal(pct, 0) + '% NX')); })) : empty('Nog geen gegevens.'), { cls: 's5' }),
        card('🔝 meest opgevraagd (24 u)', table([{ k: 'dom', l: 'Domein', f: r => rich(r.dom) }, { k: 'n', l: 'Opvragingen', r: true, f: r => getal(r.n) }, { k: 'devs', l: 'Toestellen', r: true },
          { k: 'nx', l: 'NX / blok', r: true, f: r => h('span', r.nx ? getal(r.nx) + ' NX ' : '', r.blok ? tag(getal(r.blok) + ' geblokkeerd', 'mid') : null) }], DNS.top || [], { sort: 'n', label: 'meest opgevraagd', leeg: 'Nog geen gegevens.', min: '480px' }), { cls: 's12' })),
      h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '10px' } }, `DNS-log: ${b.ok ? 'werkt' : 'fout'} · laatst ${rel(b.laatst_ok || b.ts)}` + (b.laatste?.rijen != null ? ` · ${getal(b.laatste.rijen)} regels in de laatste lezing` : '') + (b.totaal != null ? ` · ${getal(b.totaal)} in totaal` : ''),
        b.waarschuwing ? h('span.mid', ' · ' + b.waarschuwing) : null));
  }

  function apps() {
    const a = P.apps || [], mx = Math.max(1, ...a.map(x => x.pct_bytes || 0));
    return h('.grid',
      card('📦 toepassingen in je netwerk (7 dagen)', table([{ k: 'app', l: 'Toepassing', f: r => (r.risico ? '⚠️ ' : '') + r.app }, { k: 'toestellen', l: 'Toestellen', r: true }, { k: 'flows', l: 'Metingen', r: true, f: r => getal(r.flows) },
        { k: 'bytes', l: 'Data', r: true, f: r => bytes(r.bytes) }, { k: 'pct_bytes', l: 'Aandeel data', r: true, f: r => h('span', meter(100 * (r.pct_bytes || 0) / mx, r.risico ? 'var(--err)' : 'var(--acc)'), getal(r.pct_bytes, 1) + '%') }],
      a, { sort: 'bytes', label: 'toepassingen', leeg: 'Nog geen app-herkenning: die groeit met elke meting.', min: '560px' }), { cls: 's8' }),
      card('hoe de herkenning werkt', h('p', { style: { margin: 0, fontSize: '12.5px', lineHeight: 1.6 } }, 'Elke verbinding wordt aan een toepassing gekoppeld via de bestemming (bekende netwerken en domeinen van diensten), de poort en wat Zenarmor herkent. Risicovolle toepassingen (Tor, IRC, Telnet, onbekende P2P) krijgen ⚠️ en kunnen een detectie geven.'), { cls: 's4' }));
  }

  function beleid() {
    const bl = P.beleid || [];
    return card(`🧱 voorstellen voor je firewallregels (${bl.length})`, h('div',
      h('p.muted', { style: { margin: '0 0 10px', fontSize: '12px' } }, 'Uit het verkeer van de laatste dagen: welke regels zouden je netwerk veiliger maken zonder iets te breken. Er wordt niets automatisch ingesteld: de API-sleutel is alleen-lezen en de keuze blijft bij jou.'),
      bl.length ? bl.map(v => h('details.more.voorstel', { open: v.ernst === 'hoog' || null }, h('summary', ernstTag(v.ernst), ' ', h('b.hl', v.titel), v.dringend ? h('span.dim', ' · dringend ' + v.dringend) : null),
        h('div', { style: { padding: '4px 0 10px 4px' } }, h('p', { style: { margin: '0 0 6px', fontSize: '12.5px' } }, rich(v.waarom)),
          (v.hoe || []).length ? h('ol.steps', v.hoe.map(s => h('li', rich(s)))) : null,
          (v.toestellen || []).length ? h('.row', { style: { marginTop: '6px' } }, h('span.muted', 'Toestellen:'), v.toestellen.map(x => tag(x))) : null,
          v.bron ? h('p.dim', { style: { margin: '6px 0', fontSize: 'max(11px,var(--klein))' } }, 'Gebaseerd op: ' + v.bron) : null,
          h('button.mini', { type: 'button', onclick: async () => { try { await post('/api/inzicht/beleid/negeer', { id: v.id }); toast('Voorstel verborgen', 'ok'); her(); } catch (e) { toast(e.message, 'err'); } } }, 'Niet nodig — verbergen')))) : empty('Geen voorstellen: je regels sluiten mooi aan bij het verkeer.')), { cls: 's12' });
  }

  async function bronnen() {
    BR = await get('/api/inzicht/bronnen', { vers: true });
    const b = BR.bronnen || {};
    const analyse = (x, kop) => h('div', { style: { marginBottom: '10px' } }, h('.muted.klein-kop', kop), x ? h('p', { style: { margin: 0, fontSize: '12px' } },
      `${getal(x.oordelen)} meldingen getoetst · ${getal(x.verlaagd)} lager · ${getal(x.verhoogd)} hoger · ${getal(x.conflicten)} tegenstrijdigheden (${getal(x.herbeoordeeld)} herbeoordeeld) · ${getal(x.oorzaken)} oorzaken · ${getal(x.incidenten)} incidenten · ${getal(x.s_totaal ?? x.s, 1)} s`)
      : h('p.muted', { style: { margin: 0 } }, 'Nog geen analyse gedaan.'));
    return h('.grid',
      card('🔌 bronnen voor de patroonherkenning', h('ul.lst', ['dns', 'fwlog', 'crowdsec', 'maltrail', 'pftabel', 'zen'].filter(k => b[k]).map(k => {
        const x = b[k], [naam, uitleg] = BRONINFO[k] || [k, ''];
        const lz = x.laatste ? Object.entries(x.laatste).filter(([, v]) => typeof v === 'number').map(([kk, v]) => `${kk.replace(/_/g, ' ')} ${getal(v)}`).join(' · ') : '';
        return h('li', { style: { alignItems: 'flex-start' } }, dot(x.nooit ? 'off' : x.ok ? 'ok' : 'err'), h('.g', h('b', naam, ' ', tag(x.nooit ? 'nog niet gelezen' : x.ok ? 'werkt' : 'fout', x.nooit ? '' : x.ok ? 'ok' : 'warn')),
          h('span', `laatst ${rel(x.ts)} · laatst gelukt ${rel(x.laatst_ok || (x.ok ? x.ts : null))}`), h('span', uitleg),
          lz ? h('span.dim', 'Laatste lezing — ' + lz + (x.totaal != null ? ` · totaal ${getal(x.totaal)}` : '')) : null,
          x.waarschuwing ? h('span.mid', '⚠️ ' + x.waarschuwing) : null, x.fout ? h('span.err', String(x.fout)) : null, x.tip ? h('span.ok', '→ ' + x.tip) : null,
          k === 'pftabel' && x.regels ? h('span.dim', 'firewallregels gelezen via ' + (x.regels === 'api' ? 'de API' : 'de dagelijkse config-kopie')) : null,
          x.regels_fout ? h('span.mid', x.regels_fout + ' (recht: Firewall: Rules [new])') : null, x.via ? h('span.dim', 'gelezen via ' + x.via) : null));
      })), { cls: 's8', foot: [h('span', 'Rechten van de API-gebruiker: Diagnostics (log, ARP, pf-tabellen), Firewall: Rules en Alias (lezen), CrowdSec, Zenarmor.')] }),
      card('⚙️ laatste analyse', h('div', analyse(BR.run, 'In de AI-run'), analyse(BR.timer, 'Tussendoor (elke 10 min)')), { cls: 's4' }));
  }

  const t = tabs([['detecties', '🧬 Detecties', async () => detecties()], ['dns', '🧭 DNS', dns], ['apps', '📦 Apps', async () => apps()], ['beleid', '🧱 Beleidsvoorstellen', async () => beleid()], ['bronnen', '🔌 Bronnen', bronnen]],
    params[0] || sub, k => { sub = k; });
  const periode = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Periode', onchange: async e => { dagen = +e.target.value; await her(); } }, [[1, '24 uur'], [7, '7 dagen'], [14, '14 dagen'], [30, '30 dagen']].map(([v, l]) => h('option', { value: v, selected: v === dagen }, l)));
  const det = P.detecties || [];
  let tm = null;
  ctx.op('gebeurtenis', g => { if (g?.bron !== 'taak') return; clearTimeout(tm); tm = setTimeout(() => { if (ctx.actueel() && sub !== 'dns' && sub !== 'bronnen') her(); }, 2500); });
  ctx.opruimen.push(() => clearTimeout(tm));
  return h('div',
    hd('Patronen', 'Patroonherkenning op DNS, firewall-log, CrowdSec, Zenarmor en Maltrail: wat afwijkt, met het bewijs per bron. Markeer wat normaal is voor een toestel.', h('.row', periode)),
    h('.kpis', { style: { marginBottom: '12px' } }, kpi('open detecties', det.length, { cls: det.length ? 'mid' : 'ok' }), kpi('hoge prioriteit', det.filter(x => (x.prio || 0) >= 5.6).length, { cls: det.some(x => (x.prio || 0) >= 5.6) ? 'err' : '' }),
      kpi('als normaal', (P.normaal || []).length), kpi('beleidsvoorstellen', (P.beleid || []).length), kpi('toepassingen', (P.apps || []).length),
      kpi('bronnen ok', `${Object.values(P.bronnen || {}).filter(b => b?.ok).length}/${Object.keys(P.bronnen || {}).length}`)),
    t);
}
