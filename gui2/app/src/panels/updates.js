// panels/updates.js — 🔄 Updates (ext66): huidige en nieuwe versie, de changelog van elke vrijgave die je nog niet hebt, zelf bijwerken
// met het live logboek van de installer, de stappen voor wie ClusterForge gebruikt, en de twee sponsorknoppen.
// Bijwerken = een aanvraag (/api/inzicht/over/bijwerken); de server voert de installer als root uit via aiverslag-update.path en
// schrijft mee in /var/log/aiverslag/zelfupdate.log, dat dit paneel elke 1,5 s aanvult (/api/inzicht/over/log?van=…).
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { rel, volledig } from '../core/fmt.js';
import { card, hd, tag, fout, callout, kpi } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { nietVertalen } from '../core/vertaal.js';
import { taal } from '../core/i18n.js';

export const titel = 'Updates';

const kopieer = (tekst, wat = 'Gekopieerd') => navigator.clipboard?.writeText(tekst).then(() => toast(wat, 'ok'), () => toast('Kopiëren lukte niet', 'err'));
const cmd = (t, wat) => h('.row', { style: { gap: '6px', margin: '4px 0', flexWrap: 'nowrap' } }, h('code', { style: { overflowWrap: 'anywhere', flex: '1' } }, t),
  h('button.mini', { type: 'button', 'aria-label': 'Kopieer: ' + wat, onclick: () => kopieer(t) }, '📋'));

/** Release-notities (Markdown van GitHub) als eenvoudige opmaak: koppen, opsommingen, vet en code. Geen HTML uit de tekst. */
function notities(md) {
  const uit = h('.notities', { style: { fontSize: '12.5px', lineHeight: '1.55' } });
  let lijst = null;
  const inline = s => {
    const delen = [];
    const re = /(\*\*[^*]+\*\*|\x60[^\x60]+\x60)/g;
    let i = 0, m;
    while ((m = re.exec(s))) {
      if (m.index > i) delen.push(s.slice(i, m.index));
      delen.push(m[0][0] === '*' ? h('b', m[0].slice(2, -2)) : h('code', m[0].slice(1, -1)));
      i = m.index + m[0].length;
    }
    if (i < s.length) delen.push(s.slice(i));
    return delen;
  };
  for (const regel of String(md || '').replace(/\r/g, '').split('\n')) {
    const r = regel.trimEnd();
    const kop = r.match(/^#{1,6}\s+(.*)/);
    const punt = r.match(/^\s*[-*]\s+(.*)/);
    if (punt) { if (!lijst) { lijst = h('ul', { style: { margin: '4px 0 8px', paddingLeft: '18px' } }); uit.append(lijst); } lijst.append(h('li', inline(punt[1]))); continue; }
    if (lijst && /^\s{2,}\S/.test(r)) { lijst.lastChild?.append(' ', ...inline(r.trim())); continue; }
    lijst = null;
    if (kop) uit.append(h('div', { style: { fontWeight: 700, margin: '10px 0 2px' } }, inline(kop[1])));
    else if (r) uit.append(h('p', { style: { margin: '4px 0' } }, inline(r)));
  }
  return nietVertalen(uit);
}

export function sponsorKnoppen(d) {
  return h('.row', { style: { gap: '8px', flexWrap: 'wrap' } },
    h('a.btn.sm', { href: d.sponsor || 'https://github.com/sponsors/Jonasz1996', target: '_blank', rel: 'noopener' }, '💖 Sponsor op GitHub'),
    d.bmc ? h('a.btn.sm.alt', { href: d.bmc, target: '_blank', rel: 'noopener' }, '☕ Trakteer op een koffie') : null);
}

export default async function updatesPaneel() {
  let d;
  const laad = async () => { d = await get('/api/inzicht/over', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Updates'), fout(e, () => location.reload())); }
  const wortel = h('div');

  // ---- live logboek: blijft staan tussen hertekeningen (het paneel tekent opnieuw na elke stand)
  const term = h('pre.term', { role: 'log', 'aria-live': 'polite', style: { maxHeight: '420px', minHeight: '120px', overflow: 'auto', whiteSpace: 'pre-wrap', margin: 0, fontSize: '12px' } });
  nietVertalen(term);
  const logStand = h('span.muted', { style: { fontSize: '12px' } });
  let van = 0, peil = null, volgen = true;
  term.addEventListener('scroll', () => { volgen = term.scrollTop + term.clientHeight >= term.scrollHeight - 24; });
  async function leesLog() {
    try {
      const r = await get('/api/inzicht/over/log?van=' + van, { vers: true, timeout: 8000 });
      term.hidden = !r.bestaat;
      if (!r.bestaat) { logStand.textContent = 'Nog geen logboek: het verschijnt hier zodra je een update start.'; return r; }
      if (r.opnieuw || van === 0) term.textContent = '';
      if (r.tekst) { term.append(document.createTextNode(r.tekst)); if (volgen) term.scrollTop = term.scrollHeight; }
      van = r.volgende;
      logStand.textContent = `laatst geschreven ${rel(r.gewijzigd)}`;
      return r;
    } catch { logStand.textContent = 'server even onbereikbaar (de installer herstart de webdienst) — ik probeer opnieuw…'; return null; }
  }
  function volg() {
    clearInterval(peil);
    let rondes = 0;
    peil = setInterval(async () => {
      if (!wortel.isConnected) { clearInterval(peil); return; }
      await leesLog();
      if (++rondes % 3 === 0) {          // elke ~4,5 s ook de stand (bezig/klaar/fout)
        try { await laad(); teken(); } catch { /* server herstart */ }
        if (!d.aanvraag && !(d.update && d.update.bezig)) { clearInterval(peil); await leesLog(); }
      }
    }, 1500);
  }

  function teken() {
    const c = d.controle;
    const cf = d.beheer === 'clusterforge';
    const st = d.update;
    const bezig = !!(d.aanvraag || st?.bezig);
    const nieuw = c?.ok && c.nieuwer;

    const stand = !c ? tag('nog niet gecontroleerd', '')
      : !c.ok && c.geen_vrijgave ? tag('geen publieke vrijgave', '')
        : !c.ok ? tag('controle mislukt', 'warn')
          : nieuw ? tag(`v${c.laatste} beschikbaar`, 'mid') : tag('je bent bij', 'ok');

    const knoppen = h('.row', { style: { gap: '8px', flexWrap: 'wrap', marginTop: '10px' } },
      h('button.btn.sm', { type: 'button', disabled: bezig, onclick: async e => {
        e.currentTarget.disabled = true;
        try { await post('/api/inzicht/over/controleer'); await laad(); teken(); toast(d.controle?.ok ? (d.controle.nieuwer ? 'Nieuwe versie gevonden' : 'Je hebt de nieuwste versie') : 'Controle mislukt', d.controle?.ok ? 'ok' : 'err'); }
        catch (x) { toast(x.message, 'err'); e.currentTarget.disabled = false; }
      } }, '↻ Controleer op updates'),
      !cf && nieuw && c.installer ? h('button.btn.sm', { type: 'button', disabled: bezig, onclick: async () => {
        if (!(await bevestig({ titel: `Bijwerken naar v${c.laatste}`,
          tekst: `De installer van v${c.laatste} wordt gedownload, gecontroleerd (sha256) en uitgevoerd. Hij maakt eerst een back-up en zet bij een fout alles terug. De interface is daarna even weg; het logboek hieronder loopt mee.`,
          api: 'POST /api/inzicht/over/bijwerken', knop: `⬆ Nu bijwerken naar v${c.laatste}`, reden: false }))) return;
        try { await post('/api/inzicht/over/bijwerken'); toast('Update gevraagd: de server begint zo meteen.', 'ok'); van = 0; term.textContent = ''; term.hidden = false; await laad(); teken(); volg(); }
        catch (x) { toast(x.message, 'err'); }
      } }, `⬆ Nu bijwerken naar v${c.laatste}`) : null,
      cf && nieuw ? tag('bijwerken via ClusterForge (zie hieronder)', 'mid') : null,
      nieuw && !c.installer && !cf ? tag('deze vrijgave heeft geen installer', 'warn') : null,
      d.changelog ? h('a.btn.sm.alt', { href: d.changelog, target: '_blank', rel: 'noopener' }, '📜 Volledige changelog ↗') : null);

    const versies = card('versie', h('div',
      h('.kpis', kpi('nu geïnstalleerd', 'v' + d.versie, { d: 'Inzicht ' + d.inzicht }),
        kpi('nieuwste', c?.ok ? 'v' + c.laatste : '—', { cls: nieuw ? 'mid' : c?.ok ? 'ok' : '', d: c?.gepubliceerd ? volledig(c.gepubliceerd) : (c ? `gecontroleerd ${rel(c.ts)}` : '') })),
      h('p', { style: { margin: '10px 0 0' } }, stand, ' ', c ? h('span.muted', `gecontroleerd ${rel(c.ts)}`) : null,
        c && !c.ok && !c.geen_vrijgave ? h('span.muted', ' · ' + (c.fout || '?')) : null),
      st ? h('p', { style: { margin: '6px 0 0' } }, tag(`update: ${st.tekst || st.stand}`, st.stand === 'fout' ? 'err' : st.stand === 'klaar' ? 'ok' : 'mid'), ' ', h('span.muted', rel(st.ts))) : null,
      d.aanvraag ? callout('mid', { style: { marginTop: '8px' } }, `Update naar v${d.aanvraag.versie} gevraagd: de server begint zo meteen.`) : null,
      knoppen,
      h('p.muted', { style: { fontSize: '12px', margin: '10px 0 0' } }, `Dagelijks automatisch controleren: ${d.auto ? 'aan' : 'uit'} (AIV_UPDATE_AUTO). `,
        'Een updatecontrole is één gewone aanvraag naar GitHub, zonder ID of gegevens over je netwerk. Bijgewerkt door: ',
        cf ? tag('ClusterForge', 'mid') : 'deze server zelf', '.')), { cls: 's6' });

    // ClusterForge: altijd zichtbaar, want wie het gebruikt en niet gemarkeerd heeft, zou anders hier bijwerken
    const en = taal() === 'en';
    const stappen = (en ? d.cf_stappen_en : d.cf_stappen) || [];
    const clusterforge = card('ClusterForge', h('div',
      cf ? callout('mid', h('b', 'Deze installatie wordt beheerd door ClusterForge. '), 'Zelf bijwerken staat uit: ClusterForge zou de versie bij de volgende ronde terugzetten, en twee beheerders op dezelfde app kunnen je cluster in een halve toestand achterlaten.')
        : h('p', { style: { margin: '0 0 6px' } }, h('b', 'Draait aiverslag via ClusterForge? Werk dan niet hier bij. '),
          'ClusterForge houdt zelf bij welke versie er hoort te draaien: een update buiten ClusterForge om wordt bij de volgende ronde teruggedraaid, of laat de nodes van je cluster met verschillende versies achter.'),
      h('ol.steps', { style: { margin: '8px 0' } }, stappen.map(s => h('li', h('div', s)))),
      cf ? null : h('div',
        h('p.muted', { style: { fontSize: '12px', margin: '8px 0 4px' } }, 'Markeer de server als beheerd door ClusterForge, dan blokkeert aiverslag deze knop (één van beide, als root):'),
        cmd(`sudo touch ${d.cf_merkteken || '/etc/aiverslag.clusterforge'}`, 'merkteken'),
        cmd("echo 'AIV_BEHEERD_DOOR=clusterforge' | sudo tee -a /etc/aiverslag.env && sudo systemctl restart aiverslag-web", 'instelling'))), { cls: 's6' });

    const vg = (c?.vrijgaven || []).length ? c.vrijgaven : (c?.ok && c.notities ? [{ versie: c.laatste, notities: c.notities, url: c.url, datum: c.gepubliceerd }] : []);
    const changelog = card('changelog', vg.length ? h('div', vg.map((v, i) => {
      const huidig = v.versie === d.versie;
      return h('details', { open: !huidig && i < 3, style: { borderTop: i ? '1px solid var(--line)' : '', padding: '6px 0' } },
        h('summary', { style: { cursor: 'pointer' } }, h('b', 'v' + v.versie), ' ', huidig ? tag('nu geïnstalleerd', 'ok') : tag('nieuw', 'mid'),
          v.datum ? h('span.muted', ' · ' + volledig(v.datum)) : null,
          v.url ? h('a.mini', { href: v.url, target: '_blank', rel: 'noopener', style: { marginLeft: '8px' }, onclick: e => e.stopPropagation() }, 'GitHub ↗') : null),
        v.notities ? notities(v.notities) : h('p.muted', 'Geen notities bij deze vrijgave.'));
    })) : h('p.muted', c?.ok ? 'Je hebt de nieuwste versie; de notities staan op GitHub.' : 'Druk op "Controleer op updates" om de changelog op te halen.'), { cls: 's12' });

    const logkaart = card('live updatelog', h('div', term, h('.row', { style: { marginTop: '6px', gap: '8px' } }, logStand, h('span.sp'),
      h('button.mini', { type: 'button', onclick: () => { van = 0; leesLog(); } }, '↻ Vernieuw'),
      h('button.mini', { type: 'button', onclick: () => kopieer(term.textContent, 'Logboek gekopieerd') }, '📋 Kopieer'))),
    { cls: 's12', foot: [h('span', bezig ? 'De update loopt: het logboek vult zichzelf aan. De webdienst herstart halverwege; even geen verbinding is normaal.' : 'Het logboek van de laatste update. Het volledige logboek staat als root in /opt/aiverslag/backups/zelfupdate-<tijd>.log.')] });

    const steun = card('steun', h('div',
      h('p', { style: { margin: '0 0 8px' } }, 'AI-verslag is gratis. Heb je er iets aan, steun dan de verdere ontwikkeling: zo blijven de updates, nieuwe features en projecten komen.'),
      sponsorKnoppen(d)), { cls: 's6' });

    wortel.replaceChildren(hd('Updates', 'Welke versie draait er, wat is er nieuw, en zelf bijwerken met het live logboek van de installer.'),
      h('.grid', versies, clusterforge, changelog, logkaart, steun));
  }
  teken();
  await leesLog();
  if (d.aanvraag || d.update?.bezig) volg();
  return wortel;
}
