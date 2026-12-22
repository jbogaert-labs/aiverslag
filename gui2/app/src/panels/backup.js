// panels/backup.js — 💾 back-up (ext31): elke nacht code, database, instellingen, certificaten en firewallconfig-kopieën; versleuteld
// als BACKUP_WACHTWOORD gezet is, met een kopie naar een NAS-map en/of via scp. Nu een back-up maken; terugzetten op de server.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd, bytes } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { toast } from '../ui/toast.js';
import * as fx from '../core/fx.js';
import { serverTekst } from '../core/vertaal.js';

export const titel = 'Back-up';

export default async function backup(params, ctx) {
  let d;
  const laad = async () => { d = await get('/api/backup', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Back-up'), fout(e, () => location.reload())); }
  const wortel = h('div');
  function teken() {
    const l = d.lijst || [], laatste = d.laatste || {};
    const knop = h('button.btn', { type: 'button', onclick: async () => {
      knop.disabled = true; knop.textContent = '⏳ bezig…';
      try {
        const r = await post('/api/backup/nu', {}, { timeout: 600000 });
        toast(`Klaar: ${bytes(r?.grootte)}` + (r?.kopie ? ' · NAS: ' + r.kopie : '') + (r?.scp ? ' · scp: ' + r.scp : ''), 'ok'); fx.vonk();
        await laad(); teken();
      } catch (e) { toast('Back-up mislukt: ' + e.message, 'err'); knop.disabled = false; knop.textContent = 'Nu back-up maken'; }
    } }, 'Nu back-up maken');
    wortel.replaceChildren(
      hd('Back-up', `Elke nacht om ${d.uur ?? 3}:00: code, database, instellingen, certificaten en firewallconfig-kopieën. ${d.houden ?? 14} back-ups bewaard in ${d.map || '?'}.`, h('.row', knop)),
      h('.kpis', { style: { marginBottom: '12px' } }, kpi('back-ups', l.length), kpi('laatste', l[0] ? dagTijd(l[0].ts) : '—', { d: l[0] ? bytes(l[0].grootte) : 'nog geen' }),
        kpi('versleuteld', d.versleuteld ? 'ja' : 'nee', { cls: d.versleuteld ? 'ok' : 'mid', d: d.versleuteld ? 'AES-256' : 'zet BACKUP_WACHTWOORD' }), kpi('kopie elders', d.kopie || d.scp ? 'ja' : 'nee', { cls: d.kopie || d.scp ? 'ok' : 'mid' })),
      h('.grid',
        card('instellingen', h('div', h('dl.kv',
          h('dt', 'Versleuteld'), h('dd', { class: d.versleuteld ? 'ok' : 'mid' }, d.versleuteld ? 'ja (AES-256)' : 'nee: zet BACKUP_WACHTWOORD in /etc/aiverslag.env'),
          h('dt', 'Kopie naar NAS-map'), h('dd', d.kopie || 'niet ingesteld (BACKUP_KOPIE)'), h('dt', 'Kopie via scp'), h('dd', d.scp || 'niet ingesteld (BACKUP_SCP)')),
        laatste.fout ? callout('err', { style: { marginTop: '8px' } }, `Laatste poging mislukt${laatste.ts ? ' (' + dagTijd(laatste.ts) + ')' : ''}: ${laatste.fout}`) : null,
        (laatste.overgeslagen || []).length ? h('p.mid', { style: { fontSize: '12px' } }, 'Overgeslagen: ' + laatste.overgeslagen.join(', ')) : null,
        h('.muted.klein-kop', 'Terugzetten'), h('p', { style: { margin: '0 0 4px', fontSize: '12px' } }, 'Op de server:'), h('pre', serverTekst(`bash ${d.herstel} ${d.map}/<bestand>`))), { cls: 's5' }),
        card(`back-ups (${l.length})`, table([{ k: 'naam', l: 'Bestand', wrap: true }, { k: 'ts', l: 'Gemaakt', r: true, f: r => dagTijd(r.ts) }, { k: 'grootte', l: 'Grootte', r: true, f: r => bytes(r.grootte) },
          { k: 'versleuteld', l: 'Versleuteld', f: r => r.versleuteld ? tag('ja', 'ok') : tag('nee') }], l, { sort: 'ts', label: 'back-ups', leeg: 'Nog geen.', min: '480px' }), { cls: 's7' })));
  }
  teken();
  return wortel;
}
