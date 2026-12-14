// ui/acties.js — acties die op meerdere plaatsen terugkomen (toestel, incident, geblokkeerd): quarantaine zetten of opheffen.
// Elke actie toont eerst wat er gebeurt en welke oproep het is; het resultaat komt als melding terug.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dialog, sluit } from './dialoog.js';
import { toast } from './toast.js';
import { dagTijd } from '../core/fmt.js';
import * as fx from '../core/fx.js';

export const quarantaineKlaar = q => !!(q?.status?.sleutel && q?.status?.alias && (q?.status?.regels || 0) >= 3);

/** Quarantaine voor een intern toestel (ext25): alleen nog DNS en DHCP van de firewall, de rest geblokkeerd. */
export async function quarantaineDialoog(ip, naam, klaar) {
  const body = h('div', h('.empty', 'quarantaine nakijken…'));
  dialog('🚧 quarantaine ' + ip, body, { smal: true });
  let q;
  try { q = await get('/api/quarantaine', { vers: true }); } catch (e) { body.replaceChildren(h('.callout.err', e.message)); return; }
  const actief = (q.lijst || []).find(x => x.ip === ip && x.actief);
  if (!quarantaineKlaar(q)) {
    body.replaceChildren(h('p', { style: { margin: '0 0 10px' } }, 'Quarantaine is nog niet ingesteld in OPNsense (alias en drie zwevende regels).'),
      h('.row', h('a.btn.sm', { href: '#quarantaine', onclick: () => sluit() }, '🚧 Naar Quarantaine → Instellen')));
    return;
  }
  if (actief) {
    body.replaceChildren(h('p', { style: { margin: '0 0 6px' } }, h('b.hl', (naam ? naam + ' · ' : '') + ip), ' zit in quarantaine sinds ', dagTijd(actief.sinds), actief.tot ? ' tot ' + dagTijd(actief.tot) : ' (tot opheffen)', '.'),
      actief.reden ? h('p.muted', { style: { margin: '0 0 10px', fontSize: '12px' } }, 'Reden: ' + actief.reden) : null,
      h('.muted.klein-kop', 'API-oproep'), h('pre', `POST /api/quarantaine {"ip":"${ip}","vrij":true}`),
      h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'),
        h('button.btn', { type: 'button', onclick: async e => {
          const b = e.currentTarget; b.disabled = true;
          try { const r = await post('/api/quarantaine', { ip, vrij: true }); toast(r?.tekst || ip + ' is vrijgegeven', 'ok'); fx.vonk(); sluit(); klaar?.(); }
          catch (x) { toast('Vrijgeven mislukt: ' + x.message, 'err'); b.disabled = false; }
        } }, '🔓 Vrijgeven')));
    return;
  }
  const uren = h('select.inp', { 'aria-label': 'Hoe lang' }, [['1', '1 uur'], ['4', '4 uur'], ['24', '24 uur'], ['0', 'tot ik het ophef']].map(([v, l]) => h('option', { value: v, selected: v === '4' }, l)));
  const reden = h('input.inp', { type: 'text', maxlength: 200, placeholder: 'reden (optioneel), bv. C2-contact' });
  const api = h('pre');
  const zetApi = () => { api.textContent = `POST /api/quarantaine {"ip":"${ip}","uren":"${uren.value}","reden":${JSON.stringify(reden.value || '')}}\n→ OPNsense: alias ${q.alias || 'AI_Quarantaine'} + states van ${ip} afbreken`; };
  uren.onchange = zetApi; reden.oninput = zetApi; zetApi();
  body.replaceChildren(
    h('p', { style: { margin: '0 0 8px' } }, h('b.hl', (naam ? naam + ' · ' : '') + ip), ' krijgt dan alleen nog DNS en DHCP van de firewall; al de rest wordt geblokkeerd en lopende verbindingen worden afgebroken.'),
    h('.row', h('div', { style: { flex: 1 } }, uren)), h('div', { style: { marginTop: '8px' } }, reden),
    h('.muted.klein-kop', 'API-oproep'), api,
    h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'),
      h('button.btn.danger', { type: 'button', onclick: async e => {
        const b = e.currentTarget; b.disabled = true;
        try { const r = await post('/api/quarantaine', { ip, uren: uren.value, reden: reden.value || 'via GUI V2' }); toast(r?.tekst || ip + ' zit in quarantaine', 'ok'); fx.bolt(); fx.schud(); sluit(); klaar?.(); }
        catch (x) { toast('Quarantaine mislukt: ' + x.message, 'err'); b.disabled = false; }
      } }, '🚧 In quarantaine')));
}
