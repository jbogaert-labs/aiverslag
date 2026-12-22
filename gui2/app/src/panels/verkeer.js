// panels/verkeer.js — 🌍 verkeer (v2): uitgaand en inkomend verkeer per land (met of zonder P2P), landen die voor het eerst
// opduiken, DNS buiten de firewall om en verkeer tussen VLAN's (nieuw sinds de leerperiode, interne scans, gekend verkeer) met
// "✓ normaal" per paar. GeoIP: DB-IP.
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, getal } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout } from '../ui/kaart.js';
import { hbars } from '../ui/grafiek.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Verkeer';
const keuze = { dagen: 7, p2p: false };

export default async function verkeer(params, ctx) {
  let L, X;
  const laad = async () => { [L, X] = await Promise.all([get('/api/inzicht/landen' + qs({ dagen: keuze.dagen, p2p: keuze.p2p ? 1 : null }), { vers: true }), get('/api/inzicht/lateraal', { vers: true })]); };
  try { await laad(); } catch (e) { return h('div', hd('Verkeer'), fout(e, () => location.reload())); }
  const wortel = h('div');
  const pct = v => getal(v, v < 1 ? 2 : 1) + ' %';
  const paarRij = p => h('li', h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, h('b.hl', rich(p.src_naam || p.src)), h('span.dim', ` [${p.src_net}]`), ' → ', h('b.hl', rich(p.dst_naam || p.dst)), h('span.dim', ` [${p.dst_net}]`)),
    h('span', `${p.proto}/${p.poort || 'dynamisch'} · ${getal(p.n)}× · ${getal(p.dagen ?? 1)} dag(en) · eerst ${dagTijd(p.eerst)}`, (p.gewicht || 0) >= 3 ? h('span.err', ' · gevoelige poort') : null)),
  p.status === 'nieuw' ? h('button.mini.g', { type: 'button', onclick: async e => {
    const b = e.currentTarget; b.disabled = true;
    try { await post('/api/inzicht/lateraal/ok', { src: p.src, dst: p.dst, poort: Number(p.poort) || 0, proto: p.proto, ok: true }); toast('Gemarkeerd als normaal', 'ok'); vergeet(); await laad(); teken(); }
    catch (x) { toast(x.message, 'err'); b.disabled = false; }
  } }, '✓ Normaal') : tag(p.status, p.status === 'ok' ? 'ok' : ''));

  function teken() {
    const uit = L.uit || [], inn = L.in || [], nieuw = L.nieuw || [], paren = X.paren || [];
    const nieuwP = paren.filter(p => p.status === 'nieuw'), gekend = paren.filter(p => p.status !== 'nieuw');
    const periode = h('.row', { role: 'group', 'aria-label': 'Periode' }, [[1, 'Vandaag'], [7, '7 dagen'], [30, '30 dagen']].map(([v, l]) => h('button.mini', { type: 'button', class: keuze.dagen === v ? 'on' : '', 'aria-pressed': String(keuze.dagen === v),
      onclick: async () => { keuze.dagen = v; try { await laad(); teken(); } catch (x) { toast(x.message, 'err'); } } }, l)),
    h('label.chk', { title: 'P2P-toestellen praten met de hele wereld' }, h('input', { type: 'checkbox', checked: keuze.p2p, onchange: async e => { keuze.p2p = e.target.checked; try { await laad(); teken(); } catch (x) { toast(x.message, 'err'); } } }),
      `P2P meetellen (${getal(L.p2p_aandeel, 0)} % van het verkeer)`));
    const geo = L.geo || {};
    wortel.replaceChildren(
      hd('Verkeer', "Met welke landen je netwerk praat, wat er voor het eerst opdook, DNS buiten de firewall om en verkeer tussen je VLAN's.", periode),
      h('.kpis', { style: { marginBottom: '12px' } }, kpi('landen uitgaand', uit.length), kpi('landen inkomend', inn.length), kpi('nieuwe landen (30 d)', nieuw.length, { cls: nieuw.length ? 'mid' : '' }),
        kpi("nieuw tussen VLAN's", nieuwP.length, { cls: nieuwP.length ? 'mid' : 'ok' }), kpi('interne scans', (X.scans || []).length, { cls: (X.scans || []).length ? 'err' : 'ok' }), kpi('DNS buiten de firewall', (X.dns || []).length, { cls: (X.dns || []).length ? 'mid' : 'ok' })),
      h('.grid',
        card('🌍 uitgaand verkeer per land', uit.length ? h('div', hbars(uit.slice(0, 14).map(l => [`${l.vlag || ''} ${l.naam || l.land}`, l.pct, 'var(--c1)']), { fmt: pct }),
          uit.length > 14 ? h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '6px 0 0' } }, `+ ${uit.length - 14} andere landen`) : null) : empty(L.lerend ? 'Leerperiode: nog geen verkeer per land.' : 'Nog geen verkeer gemeten.'),
        { cls: 's6', foot: [h('span', `Aandeel in verbindingen, ${L.met_p2p ? 'inclusief' : 'zonder'} P2P-toestellen` + ((L.p2p || []).length ? ` (${L.p2p.join(', ')})` : '') + '.')] }),
        card('inkomend (port-forwards)', inn.length ? hbars(inn.slice(0, 8).map(l => [`${l.vlag || ''} ${l.naam || l.land}`, l.pct, 'var(--c2)']), { fmt: pct }) : empty('Geen inkomende verbindingen gezien.'), { cls: 's6' }),
        card('eerste keer ooit', nieuw.length ? h('ul.lst', nieuw.map(n => h('li', h('span', n.vlag || '🌐'), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(n.tekst))), h('span.dim', dagTijd(n.ts)))))
          : empty(L.lerend ? 'Leerperiode: de eerste dagen is alles nieuw en wordt niets gemeld.' : 'Geen nieuwe landen in 30 dagen.'), { cls: 's6' }),
        card('🧭 DNS buiten de firewall om (7 dagen)', (X.dns || []).length ? h('ul.lst', X.dns.map(x => h('li', h('.g', h('b', { style: { fontWeight: 400 } }, rich(`${x.naam || x.dev} → ${x.server}`)), h('span', `${String(x.soort).toUpperCase()} · laatst ${dagTijd(x.laatst)}`)), h('span.num.muted', getal(x.n) + '×'))))
          : empty('Alle toestellen gebruiken je firewall voor DNS.'), { cls: 's6' }),
        card("🤝 verkeer tussen VLAN's", h('div',
          X.lerend ? h('p', tag('leert nog tot ' + dagTijd(X.leren_tot), 'mid')) : null,
          h('.muted.klein-kop', `Nieuw sinds de leerperiode (${nieuwP.length})`), nieuwP.length ? h('ul.lst', nieuwP.map(paarRij)) : h('p.muted', { style: { margin: '0 0 8px' } }, 'Geen nieuwe interne verbindingen.'),
          (X.scans || []).length ? [h('.muted.klein-kop', 'Mogelijke interne scans'), h('ul.lst', X.scans.map(s => h('li', h('.g', h('b.err', { style: { fontWeight: 400, whiteSpace: 'normal' } }, '🚨 ', rich(s.tekst))), h('span.dim', dagTijd(s.ts)))))] : null,
          h('details.more', h('summary', `Gekend verkeer (${gekend.length})`), gekend.length ? h('ul.lst', gekend.map(paarRij)) : empty('Nog niets.'))), { cls: 's12' })),
      h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '10px' } }, geo.geladen ? [`GeoIP: ${geo.land || '?'} · ASN: ${geo.asn || '?'} · `, h('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'IP Geolocation by DB-IP')] : `GeoIP-databank nog niet geladen: ${geo.land_fout || '?'}`));
  }
  teken();
  return wortel;
}
