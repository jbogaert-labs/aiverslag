// panels/quarantaine.js — 🚧 quarantaine (ext25): een toestel in quarantaine krijgt alleen nog DNS en DHCP van de firewall; al de
// rest wordt geblokkeerd en lopende verbindingen worden afgebroken. Instellen in OPNsense (alias + 3 zwevende regels), toestellen
// erin zetten (1 u, 4 u, 24 u of tot opheffen) en vrijgeven. Ook de eenmalige actieknoppen uit noodmeldingen staan hier.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { quarantaineKlaar } from '../ui/acties.js';
import * as fx from '../core/fx.js';

export const titel = 'Quarantaine';

export default async function quarantaine(params, ctx) {
  let q, acties = [];
  const laad = async () => { [q, acties] = await Promise.all([get('/api/quarantaine', { vers: true, timeout: 45000 }), get('/api/acties/recent', { vers: true }).catch(() => [])]); };
  try { await laad(); } catch (e) { return h('div', hd('Quarantaine'), fout(e, () => location.reload())); }
  const wortel = h('div');
  const her = async () => { try { await laad(); teken(); } catch (e) { toast(e.message, 'err'); } };

  function teken() {
    const st = q.status || {}, klaar = quarantaineKlaar(q);
    const actief = (q.lijst || []).filter(x => x.actief), eerder = (q.lijst || []).filter(x => !x.actief).slice(0, 10);
    const ipIn = h('input.inp', { type: 'text', placeholder: '192.168.x.y', value: params[0] || '', 'aria-label': 'IP-adres van het toestel', style: { maxWidth: '180px' } });
    const uren = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Hoe lang' }, [['1', '1 uur'], ['4', '4 uur'], ['24', '24 uur'], ['0', 'tot ik het ophef']].map(([v, l]) => h('option', { value: v, selected: v === String(q.standaard_uren ?? 4) }, l)));
    const reden = h('input.inp', { type: 'text', placeholder: 'reden (optioneel)', maxlength: 200, 'aria-label': 'reden' });
    const zet = async () => {
      const ip = ipIn.value.trim();
      if (!ip) { ipIn.focus(); return; }
      const r = await bevestig({ titel: 'quarantaine', tekst: `${ip} in quarantaine zetten (${uren.selectedOptions[0].textContent})? Het toestel krijgt dan alleen nog DNS en DHCP van de firewall.`, reden: false, gevaar: true, knop: '🚧 In quarantaine',
        api: `POST /api/quarantaine ${JSON.stringify({ ip, uren: uren.value, reden: reden.value })}` });
      if (!r) return;
      try { const x = await post('/api/quarantaine', { ip, uren: uren.value, reden: reden.value }); toast(x?.tekst || ip + ' zit in quarantaine', 'ok'); fx.bolt(); fx.schud(); her(); }
      catch (e) { toast(e.message, 'err'); }
    };
    const vrij = async x => {
      try { const r = await post('/api/quarantaine', { ip: x.ip, vrij: true }); toast(r?.tekst || x.ip + ' is vrijgegeven', 'ok'); fx.vonk(); her(); } catch (e) { toast(e.message, 'err'); }
    };
    wortel.replaceChildren(
      hd('Quarantaine', 'Een toestel in quarantaine krijgt alleen nog DNS en DHCP van de firewall; al de rest wordt geblokkeerd en lopende verbindingen worden afgebroken.'),
      h('.kpis', { style: { marginBottom: '12px' } }, kpi('in quarantaine', actief.length, { cls: actief.length ? 'mid' : 'ok' }), kpi('ingesteld', klaar ? 'ja' : 'nee', { cls: klaar ? 'ok' : 'mid', d: `alias ${q.alias || 'AI_Quarantaine'}` }),
        kpi('eerder', (q.lijst || []).filter(x => !x.actief).length), kpi('actieknoppen (12 u)', acties.length, { d: 'uit noodmeldingen' })),
      h('.grid',
        card('instelling in OPNsense', h('div', h('dl.kv',
          h('dt', 'Schrijf-key'), h('dd', { class: st.sleutel ? 'ok' : 'err' }, st.sleutel ? 'aanwezig' : 'ontbreekt (OPN_WKEY/OPN_WSECRET)'),
          h('dt', 'Alias ' + (q.alias || 'AI_Quarantaine')), h('dd', { class: st.alias ? 'ok' : 'err' }, st.alias ? 'bestaat' : 'nog niet'),
          h('dt', 'Zwevende regels'), h('dd', { class: (st.regels || 0) >= 3 ? 'ok' : 'err' }, `${st.regels || 0} van 3 (DNS, DHCP, rest blokkeren)`),
          st.fout ? [h('dt', 'Fout'), h('dd.err', st.fout)] : null),
        !klaar && st.sleutel ? h('.row', { style: { marginTop: '10px' } }, h('button.btn', { type: 'button', onclick: async e => {
          const b = e.currentTarget; b.disabled = true;
          try { const r = await post('/api/quarantaine/instellen', {}, { timeout: 120000 }); toast((r?.gedaan || []).join(' · ') || 'Ingesteld', 'ok'); her(); } catch (x) { toast(x.message, 'err'); b.disabled = false; }
        } }, 'Instellen in OPNsense')) : null), { cls: 's5' }),
        card('toestellen in quarantaine', h('div',
          actief.length ? h('ul.lst', actief.map(x => h('li', h('.g', h('b', (x.naam ? x.naam + ' · ' : '') + x.ip), h('span', `sinds ${dagTijd(x.sinds)} · ${x.tot ? 'tot ' + dagTijd(x.tot) : 'tot opheffen'} · ${x.reden || x.door || ''}`)),
            h('a.mini', { href: '#toestel/' + x.ip }, 'toestel'), h('button.mini.g', { type: 'button', onclick: () => vrij(x) }, '🔓 Vrijgeven')))) : empty('Geen toestellen in quarantaine.'),
          klaar ? h('div', { style: { marginTop: '12px' } }, h('.muted.klein-kop', 'Toestel in quarantaine zetten'), h('.row', ipIn, uren, h('div', { style: { flex: 1, minWidth: '160px' } }, reden), h('button.btn.danger', { type: 'button', onclick: zet }, '🚧 In quarantaine')))
            : h('p.muted', { style: { fontSize: '12px', marginTop: '10px' } }, 'Eerst instellen in OPNsense (links).')), { cls: 's7' }),
        card('eerder', eerder.length ? h('ul.lst', eerder.map(x => h('li', h('.g', h('b', (x.naam ? x.naam + ' · ' : '') + x.ip), h('span', `${dagTijd(x.sinds)} · ${x.door || ''}`)), tag('voorbij')))) : empty('Nog niets.'), { cls: 's6' }),
        card('eenmalige actieknoppen (laatste 12 uur)', acties.length ? h('ul.lst', acties.map(a => h('li', h('.g', h('b', a.label), h('span', dagTijd(a.ts) + (a.resultaat ? ' · ' + a.resultaat : ''))), tag(a.gebruikt ? 'gebruikt' : 'open', a.gebruikt ? 'ok' : 'mid'))))
          : empty('Geen: die komen met een noodmelding (🚧 quarantaine 4 u, ⛔ blokkeer).'), { cls: 's6', foot: [h('span', 'Een knop werkt één keer en hooguit 24 uur; je vindt ze ook in de noodmelding en in de pushmelding.')] })));
  }
  teken();
  return wortel;
}
