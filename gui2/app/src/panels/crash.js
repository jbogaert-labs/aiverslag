// panels/crash.js — 🐞 Crashrapporten (ext66): fouten van de webdienst, de werker en deze interface die anders alleen in journalctl of
// de console van je browser staan. Aan/uit, per fout de stacktrace, exporteren als .md en een bug melden op GitHub (een vooraf
// ingevuld issue; het volledige rapport voeg je zelf toe). Niets verlaat de server zonder dat jij op een knop drukt.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { rel, volledig, datum } from '../core/fmt.js';
import { card, hd, tag, fout, callout, kpi, empty } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { nietVertalen } from '../core/vertaal.js';

export const titel = 'Crashrapporten';

const BRON = { web: ['webdienst', 'warn'], 'web-thread': ['webdienst (achtergrond)', 'warn'], werker: ['werker', 'mid'], browser: ['interface (browser)', 'acc'] };
const kopieer = (tekst, wat = 'Gekopieerd') => navigator.clipboard?.writeText(tekst).then(() => toast(wat, 'ok'), () => toast('Kopiëren lukte niet', 'err'));

function download(naam, tekst) {
  const url = URL.createObjectURL(new Blob([tekst], { type: 'text/markdown;charset=utf-8' }));
  const a = h('a', { href: url, download: naam });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

/** Een vooraf ingevuld GitHub-issue, altijd in het Engels (de taal van de publieke repo, ook bij een Nederlandse interface).
 *  De URL blijft kort (± 6000 tekens): de volledige stacktraces horen in het geëxporteerde bestand. */
export function issueUrl(repo, sys, fouten = []) {
  const f = fouten[0];
  const titel = f ? `Crash: ${f.soort}: ${String(f.tekst || '').slice(0, 90)}` : 'Bug: ';
  const tb = f ? String(f.tb || '').split('\n').slice(-14).join('\n') : '';
  const body = [
    '### What happened?', '', '<!-- Describe what you did and what you expected. -->', '',
    '### Environment', '', `- aiverslag: v${sys.versie}`, `- Python: ${sys.python}`, `- system: ${sys.os} (${sys.machine})`, `- updated by: ${sys.beheer}`, '',
    f ? '### Error' : '', f ? '' : null, f ? `- source: ${f.bron}${f.plek ? ' · ' + f.plek : ''} · ${f.n}× · last ${(datum(f.laatst) || new Date()).toISOString().slice(0, 16).replace('T', ' ')} UTC` : null,
    f ? '' : null, f ? '```' : null, f ? tb.slice(-3500) : null, f ? '```' : null, '',
    fouten.length > 1 ? `${fouten.length - 1} more error(s): see the attached crash report.` : null,
    '<!-- Drag the exported crash report (.md) into this window to attach it. -->',
  ].filter(x => x !== null).join('\n');
  return `https://github.com/${repo || 'jbogaert-labs/aiverslag'}/issues/new?` + new URLSearchParams({ title: titel, body, labels: 'bug' }).toString();
}

export default async function crashPaneel() {
  let d;
  const laad = async () => { d = await get('/api/inzicht/crash', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Crashrapporten'), fout(e, () => location.reload())); }
  const wortel = h('div');
  const her = async () => { try { await laad(); teken(); } catch (x) { toast(x.message, 'err'); } };

  async function exporteer(ids) {
    try {
      const r = await get('/api/inzicht/crash/rapport' + (ids ? '?ids=' + encodeURIComponent(ids.join(',')) : ''), { vers: true });
      const stempel = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
      download(`aiverslag-crashrapport-v${d.systeem.versie}-${stempel}.md`, r.rapport);
      toast('Crashrapport gedownload', 'ok');
    } catch (x) { toast(x.message, 'err'); }
  }

  function foutRij(f) {
    const [bn, bc] = BRON[f.bron] || [f.bron, ''];
    const pre = nietVertalen(h('pre', { style: { whiteSpace: 'pre-wrap', fontSize: 'max(11.5px,var(--klein))', maxHeight: '320px', overflow: 'auto', margin: '6px 0' } }, f.tb || f.tekst));
    return h('details', { style: { borderTop: '1px solid var(--line)', padding: '6px 0' } },
      h('summary', { style: { cursor: 'pointer' } }, tag(bn, bc), ' ', h('b', f.soort), ': ', nietVertalen(h('span', String(f.tekst || '').slice(0, 160))),
        ' ', h('span.muted', `· ${f.n}× · laatst ${rel(f.laatst)}`)),
      h('p.muted', { style: { fontSize: '12px', margin: '6px 0 0' } }, `eerst ${volledig(f.eerst)} · versie ${f.versie}`, f.plek ? ' · ' : '', f.plek ? nietVertalen(h('code', f.plek)) : null),
      pre,
      h('.row', { style: { gap: '6px' } },
        h('button.mini', { type: 'button', onclick: () => kopieer(`${f.soort}: ${f.tekst}\n${f.tb || ''}`, 'Stacktrace gekopieerd') }, '📋 Kopieer'),
        h('button.mini', { type: 'button', onclick: () => exporteer([f.id]) }, '⬇ Exporteer deze'),
        h('a.mini', { href: issueUrl(d.repo, d.systeem, [f]), target: '_blank', rel: 'noopener' }, '🐛 Meld deze op GitHub ↗')));
  }

  function teken() {
    const s = d.systeem || {};
    const fouten = d.fouten || [];
    const schakel = h('input', { type: 'checkbox', checked: d.aan, onchange: async e => {
      try { await post('/api/inzicht/crash/instelling', { aan: e.target.checked }); toast('Crashrapporten ' + (e.target.checked ? 'aan' : 'uit'), 'ok'); her(); }
      catch (x) { toast(x.message, 'err'); e.target.checked = !e.target.checked; }
    } });
    const recent = fouten.filter(f => Date.now() / 1000 - f.laatst < 86400).length;
    wortel.replaceChildren(
      hd('Crashrapporten', 'Fouten van de webdienst, de werker en deze interface, lokaal bijgehouden. Exporteer ze of meld een bug op GitHub: niets verlaat de server zonder jouw klik.'),
      h('.grid',
        card('instelling', h('div',
          h('label.optie', schakel, h('span', 'Crashrapporten bijhouden', h('small', 'Onopgevangen fouten met hun stacktrace opslaan in AIV_DATA/crash/ (hoogstens 200 verschillende; dezelfde fout telt op). Geheimen uit de omgeving worden *** vóór ze op schijf komen.'))),
          d.aan ? null : callout('mid', { style: { marginTop: '8px' } }, 'Staat uit: nieuwe fouten worden niet meer bijgehouden. De bestaande lijst blijft staan tot je ze wist.'),
          h('.kpis', { style: { marginTop: '10px' } }, kpi('verschillende fouten', fouten.length, { cls: fouten.length ? 'mid' : 'ok' }), kpi('keer in totaal', d.aantal || 0),
            kpi('laatste 24 u', recent, { cls: recent ? 'err' : 'ok' }))), { cls: 's6' }),
        card('exporteren en melden', h('div',
          h('p', { style: { margin: '0 0 8px' } }, 'Een bug gevonden? Exporteer het rapport, open een issue en sleep het bestand erin. Het issue krijgt de versie en de laatste fout al mee.'),
          h('.row', { style: { gap: '8px', flexWrap: 'wrap' } },
            h('button.btn.sm', { type: 'button', disabled: !fouten.length, onclick: () => exporteer() }, '⬇ Exporteer rapport (.md)'),
            h('a.btn.sm', { href: issueUrl(d.repo, s, fouten), target: '_blank', rel: 'noopener' }, '🐛 Meld een bug op GitHub ↗'),
            h('button.btn.sm.alt', { type: 'button', disabled: !fouten.length, onclick: async () => {
              if (!(await bevestig({ titel: 'Crashrapporten wissen', tekst: `De ${fouten.length} bijgehouden fout(en) verdwijnen. Exporteer ze eerst als je ze wil bewaren.`, knop: 'Wissen', reden: false }))) return;
              try { await post('/api/inzicht/crash/wis'); toast('Gewist', 'ok'); her(); } catch (x) { toast(x.message, 'err'); }
            } }, '🗑 Wis lijst')),
          h('ul.lst', { style: { marginTop: '10px', fontSize: '12px' } },
            h('li', h('.g', h('b', 'versie'), h('span', 'v' + s.versie))), h('li', h('.g', h('b', 'Python'), h('span', s.python))),
            h('li', h('.g', h('b', 'systeem'), h('span', `${s.os} (${s.machine})`))),
            h('li', h('.g', h('b', 'issues'), h('a', { href: `https://github.com/${d.repo}/issues`, target: '_blank', rel: 'noopener' }, `github.com/${d.repo}/issues`))))), { cls: 's6' }),
        card(`fouten (${fouten.length})`, fouten.length ? h('div', fouten.map(foutRij)) : empty(d.aan ? 'Geen fouten bijgehouden. Zo hoort het.' : 'Geen fouten (bijhouden staat uit).'),
          { cls: 's12', rechts: h('button.mini', { type: 'button', onclick: her }, '↻') })));
  }
  teken();
  return wortel;
}
