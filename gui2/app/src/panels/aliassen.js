// panels/aliassen.js — 🏷️ aliassen (ext6): geef IP's, subnetten, VLAN's of MAC's een naam. De AI gebruikt die namen in het
// verslag, de chat en elk onderzoek (bv. 10.0.30.0/24 = IoT-VLAN, vlan014 = Gasten). Voorstellen uit OPNsense (subnetten,
// interfaces, DHCP), bewerken, verwijderen, zoeken.
import { h } from '../core/dom.js';
import { get, post } from '../core/api.js';
import { dagTijd } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import * as fx from '../core/fx.js';

export const titel = 'Aliassen';

export default async function aliassen(params, ctx) {
  let L = [], S = [];
  const laad = async () => { [L, S] = await Promise.all([get('/api/aliassen', { vers: true }), get('/api/aliassen/voorstellen', { vers: true }).catch(() => [])]); };
  try { await laad(); } catch (e) { return h('div', hd('Aliassen'), fout(e, () => location.reload())); }
  let bewerk = null, filt = '';
  const naam = h('input.inp#al-naam', { type: 'text', maxlength: 60, placeholder: 'Naam, bv. NAS' });
  const waarde = h('input.inp', { type: 'text', maxlength: 100, placeholder: 'IP, subnet, VLAN of MAC', list: 'al-voorstel' });
  const besch = h('input.inp', { type: 'text', maxlength: 300, placeholder: 'Korte beschrijving (optioneel), bv. Synology voor backups' });
  const dl = h('datalist#al-voorstel');
  const msg = h('p', { role: 'status', style: { margin: '6px 0 0', fontSize: '12px', minHeight: '18px' } });
  const knop = h('button.btn.sm', { type: 'submit' }, 'Toevoegen');
  const annuleer = h('button.btn.sm.alt', { type: 'button', hidden: true, onclick: () => zetBewerk(null) }, 'Bewerken annuleren');
  const lijst = h('div');
  waarde.addEventListener('change', () => { const s = S.find(x => x.waarde === waarde.value); if (s && !naam.value) naam.value = s.naam || ''; });
  function zetBewerk(a) {
    bewerk = a; naam.value = a?.naam || ''; waarde.value = a?.waarde || ''; besch.value = a?.beschrijving || '';
    knop.textContent = a ? 'Opslaan' : 'Toevoegen'; annuleer.hidden = !a; msg.textContent = ''; teken(); naam.focus();
  }
  const opslaan = async e => {
    e.preventDefault();
    if (!naam.value.trim() || !waarde.value.trim()) { msg.className = 'err'; msg.textContent = 'Naam en waarde zijn verplicht.'; return; }
    knop.disabled = true;
    try {
      const r = await post('/api/aliassen', { id: bewerk?.id ?? null, naam: naam.value.trim(), waarde: waarde.value.trim(), beschrijving: besch.value.trim() });
      msg.className = 'ok'; msg.textContent = `Opgeslagen: ${r.waarde} = ${r.naam} (${r.soort})`; toast('Alias opgeslagen', 'ok'); fx.vonk();
      bewerk = null; naam.value = waarde.value = besch.value = ''; knop.textContent = 'Toevoegen'; annuleer.hidden = true;
      await laad(); teken(); naam.focus();
    } catch (x) { msg.className = 'err'; msg.textContent = x.message || 'Opslaan mislukt'; }
    knop.disabled = false;
  };
  function teken() {
    dl.replaceChildren(...S.map(s => h('option', { value: s.waarde, label: s.label })));
    const q = filt.toLowerCase();
    const zicht = L.filter(a => !q || `${a.naam} ${a.waarde} ${a.beschrijving} ${a.soort}`.toLowerCase().includes(q));
    lijst.replaceChildren(zicht.length ? h('ul.lst', zicht.map(a => h('li', { class: bewerk?.id === a.id ? 'bewerkt' : '' }, h('.g', h('b', a.naam, ' ', h('code', a.waarde), ' ', tag(a.soort)), h('span', a.beschrijving || '')),
      h('button.mini', { type: 'button', onclick: () => zetBewerk(a) }, '✎ Bewerk'),
      h('button.mini.x', { type: 'button', title: 'Verwijderen', 'aria-label': 'Verwijderen: ' + a.naam, onclick: async () => {
        if (!(await bevestig({ titel: 'alias verwijderen', tekst: `Alias "${a.naam}" (${a.waarde}) verwijderen?`, api: `POST /api/aliassen/${a.id}/delete`, knop: 'Verwijderen', gevaar: true, reden: false }))) return;
        try { await post(`/api/aliassen/${a.id}/delete`); toast('Verwijderd: ' + a.naam, 'ok'); await laad(); teken(); } catch (x) { toast('Verwijderen mislukt: ' + x.message, 'err'); }
      } }, '✕')))) : empty(L.length ? 'Geen treffers.' : 'Nog geen aliassen. Voeg er hierboven een toe.'));
    kAantal.zet(L.length);
  }
  const kAantal = kpi('aliassen', L.length);
  teken();
  return h('div',
    hd('Aliassen', "Geef IP's, subnetten, VLAN's of MAC's een naam. De AI gebruikt die namen in het verslag, de chat en elk onderzoek (bv. 10.0.30.0/24 = IoT-VLAN, vlan014 = Gasten)."),
    h('.kpis', { style: { marginBottom: '12px' } }, kAantal, kpi('voorstellen', S.length, { d: 'uit OPNsense (subnetten, interfaces, DHCP)' })),
    h('.grid',
      card('toevoegen of bewerken', h('form', { onsubmit: opslaan }, naam, h('div', { style: { margin: '6px 0' } }, waarde, dl), besch, h('.row', { style: { marginTop: '10px' } }, knop, annuleer), msg,
        h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '4px 0 0' } }, 'Ook in de chat: "alias: 10.0.30.0/24 = IoT-VLAN, alle slimme stekkers". Namen bij toestellen en VLAN\'s worden ook een alias.')), { cls: 's5' }),
      card('opgeslagen', h('div', h('input.inp', { type: 'search', placeholder: 'Zoeken in aliassen...', 'aria-label': 'Zoeken in aliassen', oninput: e => { filt = e.target.value; teken(); } }), h('div', { style: { marginTop: '8px' } }, lijst)), { cls: 's7' })));
}
