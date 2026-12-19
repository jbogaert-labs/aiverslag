// panels/over.js — ℹ️ Over & updates (ext64): versie, licentie, broncode, sponsorknoppen, taal (EN/NL) en een korte updatestand.
// Bijwerken zelf, de changelog en het live logboek staan sinds ext66 in ⚙️ Systeem › 🔄 Updates (panels/updates.js); de knop hier
// blijft voor wie dit paneel gewend is. Beheerd door ClusterForge: geen knop, wel de stappen in ClusterForge.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { rel } from '../core/fmt.js';
import { card, hd, tag, fout, callout } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { t, taal, zetTaal } from '../core/i18n.js';
import * as prefs from '../core/prefs.js';
import { sponsorKnoppen } from './updates.js';

export const titel = 'Over & updates';

export default async function overPaneel() {
  let d;
  const laad = async () => { d = await get('/api/inzicht/over', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd(t('over.titel')), fout(e, () => location.reload())); }
  const wortel = h('div');
  let peil = null;

  function rij(k, ...v) { return h('li', h('.g', h('b', k), h('span', ...v))); }

  function teken() {
    const c = d.controle;
    const cf = d.beheer === 'clusterforge';
    const en = taal() === 'en';
    const st = d.update;
    const controle = h('div');
    if (!c) controle.append(h('p.muted', t('over.nooit')));
    else if (!c.ok && c.geen_vrijgave) controle.append(h('p.muted', t('over.geenvrijgave', { r: c.repo || '?' }), ' ', h('span.muted', '· ' + t('over.gecontroleerd', { t: rel(c.ts) }))));
    else if (!c.ok) controle.append(h('p.mid', t('over.fout', { f: c.fout || '?' })));
    else {
      controle.append(h('p', c.nieuwer ? h('b', t('over.nieuw', { v: c.laatste })) : t('over.actueel'), ' ',
        h('span.muted', '· ' + t('over.laatste', { v: c.laatste }) + ' · ' + t('over.gecontroleerd', { t: rel(c.ts) }))));
      if (c.nieuwer && c.notities) controle.append(h('details', h('summary', t('over.notities')), h('pre', { style: { whiteSpace: 'pre-wrap' } }, c.notities)));
    }
    const knoppen = h('.row', { style: { gap: '8px', flexWrap: 'wrap' } },
      h('button.btn.sm', { type: 'button', onclick: async e => {
        e.currentTarget.disabled = true;
        try { await post('/api/inzicht/over/controleer'); await laad(); teken(); } catch (x) { toast(x.message, 'err'); e.currentTarget.disabled = false; }
      } }, '↻ ' + t('over.controleer')),
      !cf && c?.ok && c.nieuwer && c.installer ? h('button.btn.sm', { type: 'button', onclick: async () => {
        if (!(await bevestig({ titel: t('over.titel'), tekst: t('over.bevestig', { v: c.laatste }), api: 'POST /api/inzicht/over/bijwerken', knop: t('over.bijwerken', { v: c.laatste }), reden: false }))) return;
        try { await post('/api/inzicht/over/bijwerken'); toast(t('over.gevraagd'), 'ok'); await laad(); teken(); volg(); } catch (x) { toast(x.message, 'err'); }
      } }, '⬆ ' + t('over.bijwerken', { v: c.laatste })) : null);
    const kiesTaal = h('select.inp#over-taal', { 'aria-label': t('over.taal'), onchange: e => { zetTaal(e.target.value); location.reload(); } },
      ['auto', 'en', 'nl'].map(v => h('option', { value: v, selected: prefs.lees('taal') === v }, t('over.taal.' + v))));
    wortel.replaceChildren(
      hd(t('over.titel'), t('over.uitleg')),
      h('.grid',
        card(t('over.versie'), h('ul.lst',
          rij(t('over.versie'), 'v' + d.versie, h('span.muted', ` · Inzicht ${d.inzicht}`)),
          rij(t('over.licentie'), d.licentie),
          d.bron ? rij(t('over.bron'), h('a', { href: d.bron, target: '_blank', rel: 'noopener' }, d.bron.replace('https://', ''))) : null,
          rij(t('over.beheer'), cf ? tag(t('over.beheer.cf'), 'mid') : t('over.beheer.zelf'))), { cls: 's6' }),
        card('updates', h('div',
          cf ? callout('', {}, h('b', t('over.cf.titel')), h('p', t('over.cf.uitleg')), h('ol.steps', (en ? d.cf_stappen_en : d.cf_stappen).map(s => h('li', h('div', s))))) : null,
          controle,
          st ? h('p', tag(t('over.status', { s: st.tekst || st.stand }), st.stand === 'fout' ? 'err' : st.stand === 'klaar' ? 'ok' : 'mid')) : null,
          d.aanvraag ? h('p.muted', t('over.gevraagd')) : null,
          knoppen,
          h('p', { style: { margin: '8px 0 0' } }, h('a', { href: '#updates' }, '🔄 Changelog, live updatelog en ClusterForge-stappen → Updates')),
          h('p.muted', { style: { fontSize: '12px', marginTop: '8px' } }, t('over.auto', { a: t(d.auto ? 'over.aan' : 'over.uit') }), h('br'), t('over.privacy'))), { cls: 's6' }),
        card(t('over.taal'), h('div', kiesTaal, h('p.muted', { style: { fontSize: '12px' } }, t('over.taal.later'))), { cls: 's6' }),
        card('💖', h('div', h('p', { style: { margin: '0 0 8px' } }, t('over.koffie')), sponsorKnoppen(d)), { cls: 's6' })));
  }

  // tijdens een update: elke 5 s de stand opvragen (de server kan even weg zijn; dan gewoon opnieuw)
  function volg() {
    clearInterval(peil);
    peil = setInterval(async () => {
      if (!wortel.isConnected) { clearInterval(peil); return; }
      try { await laad(); teken(); if (!d.aanvraag && !(d.update && d.update.bezig)) clearInterval(peil); } catch { /* server herstart */ }
    }, 5000);
  }
  teken();
  if (d.aanvraag || d.update?.bezig) volg();
  return wortel;
}
