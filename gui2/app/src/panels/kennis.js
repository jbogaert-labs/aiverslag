// panels/kennis.js — 📚 kennis (v2): je eigen infrastructuur (adressen, netwerken, domeinen van jezelf: nooit als dreiging zien),
// de vakkennis die de AI meekrijgt (regels aan/uit, eigen regels), waar die regels nu op toegepast worden, hoe de AI een tekst ziet
// (welke kennis en metingen ze meekrijgt) en patronen die terugkeren.
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, getal, duur } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { ernstTag } from '../ui/inzicht.js';

export const titel = 'Kennis';

export default async function kennis(params, ctx) {
  let d;
  const laad = async () => { d = await get('/api/inzicht/kennis', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Kennis'), fout(e, () => location.reload())); }
  const wortel = h('div');
  const her = async () => { vergeet(); try { await laad(); teken(); } catch (e) { toast(e.message, 'err'); } };
  const doe = async (pad, body, ok) => { try { await post(pad, body); if (ok) toast(ok, 'ok'); await her(); return true; } catch (e) { toast('⚠️ ' + e.message, 'err'); return false; } };

  function teken() {
    const regels = d.regels || [], eigen = d.eigen || [], vs = d.voorstellen || [], toep = d.toepassing || [], terug = d.terugkerend || [];
    const wIn = h('input.inp', { type: 'text', placeholder: 'IP, netwerk of domein', required: true, 'aria-label': 'waarde' });
    const lIn = h('input.inp', { type: 'text', placeholder: 'omschrijving (bv. RustDesk-server)', 'aria-label': 'omschrijving' });
    const eigenForm = h('form.row', { style: { marginTop: '10px' }, onsubmit: async e => { e.preventDefault(); if (!wIn.value.trim()) return; if (await doe('/api/inzicht/eigen', { waarde: wIn.value.trim(), label: lIn.value.trim() }, 'Toegevoegd')) { wIn.value = ''; lIn.value = ''; } } },
      h('div', { style: { flex: 1, minWidth: '150px' } }, wIn), h('div', { style: { flex: 1, minWidth: '150px' } }, lIn), h('button.btn.sm', { type: 'submit' }, 'Toevoegen'));
    const nieuw = { titel: h('input.inp', { type: 'text', required: true, placeholder: 'titel, bv. "Eigen backup-server naar Hetzner"' }), patroon: h('input.inp', { type: 'text', required: true, placeholder: 'patroon (reguliere expressie), bv. 5\\.9\\.12\\.\\d+|backup\\.example' }),
      uitleg: h('textarea.inp', { required: true, placeholder: 'uitleg voor de AI: wat is dit, en waarom is het (on)gevaarlijk?' }), actie: h('input.inp', { type: 'text', placeholder: 'actie (optioneel): wat moet je doen als het voorkomt?' }),
      ernst: h('select.inp', { 'aria-label': 'Hoogste ernst' }, h('option', { value: '' }, 'ernst: geen grens'), ['laag', 'midden', 'hoog'].map(v => h('option', { value: v }, 'hooguit ' + v))) };
    const regelForm = h('form', { onsubmit: async e => { e.preventDefault();
      if (await doe('/api/inzicht/kennis/regel', { titel: nieuw.titel.value.trim(), patroon: nieuw.patroon.value.trim(), uitleg: nieuw.uitleg.value.trim(), actie: nieuw.actie.value.trim(), ernst_max: nieuw.ernst.value }, 'Regel bewaard')) Object.values(nieuw).forEach(x => { x.value = ''; });
    } }, nieuw.titel, h('div', { style: { margin: '6px 0' } }, nieuw.patroon), nieuw.uitleg, h('div', { style: { margin: '6px 0' } }, nieuw.actie), h('.row', h('div', { style: { minWidth: '180px' } }, nieuw.ernst), h('button.btn.sm', { type: 'submit' }, 'Regel bewaren')));
    const vb = h('textarea.inp', { rows: 3, 'aria-label': 'voorbeeldtekst' }, toep[0]?.titel || 'Intern apparaat 192.168.1.82 contacteert IP\'s van de CrowdSec-blocklist');
    const vbUit = h('pre', { hidden: true });
    const r = d.ai_run;
    wortel.replaceChildren(
      hd('Kennis', 'Wat de AI weet over jouw netwerk: je eigen infrastructuur (nooit als dreiging zien) en de vakkennis die bij elke melding meegaat.'),
      h('.kpis', { style: { marginBottom: '12px' } }, kpi('vakkennisregels', regels.length, { d: regels.filter(x => x.aan).length + ' aan' }), kpi('eigen regels', regels.filter(x => x.eigen).length),
        kpi('eigen infrastructuur', eigen.length), kpi('toegepast nu', toep.length), kpi('terugkerend (90 d)', terug.length)),
      h('.grid',
        card('🏠 eigen infrastructuur', h('div',
          h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, 'Adressen, netwerken of domeinen van jezelf (bv. je RustDesk-server): het verslag ziet verkeer ernaartoe nooit als dreiging.'),
          eigen.length ? h('ul.lst', eigen.map(x => h('li', h('.g', h('b', x.waarde), h('span', x.label || '')), tag(x.soort, x.soort === 'vertrouwd' ? 'ok' : ''),
            h('button.mini.x', { type: 'button', 'aria-label': 'Verwijderen: ' + x.waarde, onclick: () => doe('/api/inzicht/eigen/weg', { id: Number(x.id) }, 'Verwijderd') }, '✕')))) : h('p.muted', 'Nog niets toegevoegd.'),
          vs.length ? [h('.muted.klein-kop', 'Voorstellen'), h('ul.lst', vs.map(v => h('li', h('.g', h('b', v.waarde), h('span', [v.label, v.reden].filter(Boolean).join(' · '))),
            h('button.mini', { type: 'button', onclick: () => doe('/api/inzicht/eigen', { waarde: v.waarde, label: v.label }, 'Toegevoegd aan eigen infrastructuur') }, '+ Toevoegen'))))] : null,
          eigenForm), { cls: 's6' }),
        card('toegepast op het huidige verslag', toep.length ? h('ul.lst', toep.map(x => h('li', { style: { alignItems: 'flex-start' } }, ernstTag(x.ernst), h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(x.titel)),
          h('span', '📘 ' + (x.regels || []).map(r2 => r2.titel).join(' · ')), x.te_hoog ? h('span.mid', `— de AI schatte dit hoger in dan de kennis toelaat (hooguit ${x.grens})`) : null))))
          : empty('Geen huidige items waarop een regel van toepassing is.'), { cls: 's6' }),
        card('📘 vakkennis voor de AI', h('div',
          r ? h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, `Laatste AI-run ${dagTijd(r.ts)}: ${getal(r.kennis_prompts ?? 0)} prompts met vakkennis, ${getal(r.context_prompts ?? 0)} met gemeten context, ${duur(r.ai_s ?? 0)} AI-tijd.`) : null,
          regels.map(x => h('details.more.regel', h('summary', h('b.hl', x.titel), ' ', x.eigen ? tag('eigen', 'ai') : null, x.ernst_max ? tag('hooguit ' + x.ernst_max, 'mid') : null, h('span.dim', ` ${getal(x.hits)}× gebruikt`), !x.aan ? tag('uit', '') : null),
            h('div', { style: { padding: '4px 0 10px 4px', fontSize: '12.5px' } },
              h('label.chk', h('input', { type: 'checkbox', checked: !!x.aan, onchange: async e => { const cb = e.target; if (!(await doe('/api/inzicht/kennis/aan', { id: x.id, aan: cb.checked }, cb.checked ? 'Regel staat aan' : 'Regel staat uit'))) cb.checked = !cb.checked; } }), 'regel gebruiken'),
              h('p', { style: { margin: '6px 0' } }, rich(x.uitleg)), x.actie ? h('p.ok', { style: { margin: '0 0 6px' } }, '👉 ', rich(x.actie)) : null,
              h('p.dim', { style: { margin: 0, fontSize: 'max(11px,var(--klein))' } }, 'patroon: ', h('code', x.patroon), x.laatst ? ' · laatst ' + dagTijd(x.laatst) : ''),
              x.eigen ? h('button.mini.x', { type: 'button', style: { marginTop: '6px' }, onclick: async () => { if (await bevestig({ titel: 'Regel verwijderen?', tekst: 'Deze eigen regel uit de vakkennis verwijderen?', knop: 'Verwijderen', gevaar: true, reden: false, api: `POST /api/inzicht/kennis/weg {"id":"${x.id}"}` })) doe('/api/inzicht/kennis/weg', { id: x.id }, 'Regel verwijderd'); } }, 'Verwijderen') : null))),
          h('details.more', h('summary', '+ Eigen regel toevoegen'), regelForm)), { cls: 's7' }),
        card('🔍 zo ziet de AI het', h('div', h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, 'Plak een melding: je ziet welke vakkennis en metingen de AI erbij krijgt.'), vb,
          h('.row', { style: { marginTop: '8px' } }, h('button.btn.sm', { type: 'button', onclick: async () => {
            try { const x = await get('/api/inzicht/voorbeeld' + qs({ tekst: vb.value.slice(0, 4000) }), { vers: true }); vbUit.hidden = false; vbUit.textContent = ((x.kennis || '') + '\n' + (x.context || '')).trim() || 'Geen vakkennis of metingen van toepassing op deze tekst.'; }
            catch (e) { toast(e.message, 'err'); }
          } }, 'Bekijken')), vbUit), { cls: 's5' }),
        card('🧠 patronen die terugkeren (90 dagen)', terug.length ? h('ul.lst', terug.map(x => h('li', h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(x.titel)), h('span', `${x.keren}× teruggekeerd: ${(x.dagen || []).slice(-6).join(', ')}`)))))
          : empty('Nog geen terugkerende patronen (dit groeit met de weken).'), { cls: 's12' })));
  }
  teken();
  return wortel;
}
