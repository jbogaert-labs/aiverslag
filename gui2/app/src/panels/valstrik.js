// panels/valstrik.js — 🪤 valstrik (ext29): per netwerk een ongebruikt lokaas-adres op de firewall. Geen enkel normaal toestel komt
// daar; wie het aanraakt, scant je netwerk. Zeer weinig vals alarm, dus dit geeft een noodmelding. Instellen, eigen scanners
// uitzonderen en zien wie de valstrik aanraakte.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout } from '../ui/kaart.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Valstrik';

export default async function valstrik(params, ctx) {
  let d;
  const laad = async () => { d = await get('/api/valstrik', { vers: true, timeout: 45000 }); };
  try { await laad(); } catch (e) { return h('div', hd('Valstrik'), fout(e, () => location.reload())); }
  const wortel = h('div');
  function teken() {
    const st = d.status || {}, lokaas = Object.entries(d.lokaas || {}), klaar = st.alias && st.regel && lokaas.length;
    const uitz = h('input.inp', { type: 'text', value: (d.uitzonderingen || []).join(', '), placeholder: 'bv. 192.168.1.10 (eigen scanner, Zabbix-discovery)', 'aria-label': 'Uitzonderingen' });
    wortel.replaceChildren(
      hd('Valstrik', 'Per netwerk een ongebruikt lokaas-adres op de firewall. Geen enkel normaal toestel komt daar; wie het aanraakt, scant je netwerk. Zeer weinig vals alarm, dus dit geeft een noodmelding.'),
      h('.kpis', { style: { marginBottom: '12px' } }, kpi('lokaas-adressen', lokaas.length, { cls: lokaas.length ? 'ok' : 'mid' }), kpi('ingesteld', klaar ? 'ja' : 'nee', { cls: klaar ? 'ok' : 'mid' }),
        kpi('aangeraakt (recent)', (d.items || []).length, { cls: (d.items || []).length ? 'err' : 'ok' }), kpi('uitzonderingen', (d.uitzonderingen || []).length)),
      h('.grid',
        card('instelling in OPNsense', h('div', h('dl.kv',
          h('dt', 'Lokaas-adressen'), h('dd', { class: (st.vips || []).length ? 'ok' : 'err' }, (st.vips || []).length ? `${st.vips.length} actief (IP-alias per VLAN)` : 'nog niet'),
          h('dt', 'Alias + zwevende block/log-regel'), h('dd', { class: st.alias && st.regel ? 'ok' : 'err' }, st.alias && st.regel ? 'actief' : 'nog niet'),
          st.fout ? [h('dt', 'Fout'), h('dd.err', st.fout)] : null,
          lokaas.map(([intf, ip]) => [h('dt', intf), h('dd', h('b.hl', ip))])),
        st.sleutel ? h('.row', { style: { marginTop: '10px' } }, h('button.btn', { type: 'button', class: klaar ? 'alt' : '', onclick: async e => {
          const b = e.currentTarget; b.disabled = true; toast('Bezig… (kiest vrije adressen buiten de DHCP-pool)');
          try { const r = await post('/api/valstrik/instellen', {}, { timeout: 120000 }); toast((r?.gedaan || []).join(' · ') || 'Alles stond al klaar', 'ok'); await laad(); teken(); } catch (x) { toast(x.message, 'err'); b.disabled = false; }
        } }, klaar ? "Opnieuw controleren / nieuwe VLAN's toevoegen" : 'Instellen in OPNsense')) : h('p.muted', { style: { fontSize: '12px' } }, 'Schrijf-key nodig (OPN_WKEY/OPN_WSECRET).')), { cls: 's6' }),
        card('uitzonderingen (eigen scanners)', h('div', h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, 'Toestellen die mogen scannen (eigen monitoring, Zabbix-discovery): die geven geen melding.'),
          h('.row', h('div', { style: { flex: 1, minWidth: '200px' } }, uitz), h('button.btn.sm', { type: 'button', onclick: async () => {
            try { const r = await post('/api/valstrik/uitzonderingen', { ips: uitz.value.split(/[ ,;]+/).filter(Boolean) }); toast('Uitzonderingen opgeslagen: ' + ((r?.ips || []).join(', ') || 'geen'), 'ok'); } catch (x) { toast(x.message, 'err'); }
          } }, 'Opslaan'))), { cls: 's6' }),
        card('wie raakte de valstrik aan', (d.items || []).length ? h('ul.lst', d.items.map(i => h('li', h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(i.titel)), h('span', rich(i.uitleg || ''))), h('span.dim', dagTijd(i.last_seen)))))
          : empty('Niemand. 👍'), { cls: 's12' })));
  }
  teken();
  return wortel;
}
