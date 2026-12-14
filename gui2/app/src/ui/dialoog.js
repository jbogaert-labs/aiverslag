// ui/dialoog.js — dialoog (titelbalk zoals een terminalvenster), bevestiging die eerst de exacte API-oproep toont (met reden en,
// bij risico, een tweede bevestiging) en een terminalvenster dat stap voor stap uitvoer toont.
import { h, $ } from '../core/dom.js';
import { openLaag, sluitLaag } from './laag.js';

let teller = 0;
let huidigeSluit = null;          // onSluit van de dialoog die nu open staat (een nieuwe dialoog vervangt de vorige)

export function dialog(titel, body, o = {}) {
  const ov = $('#dlg');
  const id = 'dlg-t-' + (++teller);
  const card = h('.card.rim', { class: o.breed ? 'wide' : o.smal ? 'narrow' : '', role: 'document' },
    h('.bar', h('.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('span.ttl', { id }, 'root@aiverslag:~# ', h('b', titel)),
      h('button.x', { type: 'button', 'aria-label': 'Sluiten', onclick: () => sluit() }, '✕')),
    h('.body', body), o.foot ? h('.foot', o.foot) : null);
  const wasOpen = ov.classList.contains('on');
  if (wasOpen) { const oud = huidigeSluit; huidigeSluit = null; try { oud?.(); } catch (e) { console.error(e); } }
  huidigeSluit = o.onSluit || null;
  ov.replaceChildren(card);
  ov.setAttribute('aria-labelledby', id);
  ov.onclick = e => { if (e.target === ov) sluit(); };
  if (!wasOpen) openLaag(ov, { onSluit: () => { ov.replaceChildren(); const f = huidigeSluit; huidigeSluit = null; f?.(); }, focus: o.focus });
  else requestAnimationFrame(() => (o.focus ? card.querySelector(o.focus) : card.querySelector('input,select,textarea,button:not(.x)') || card.querySelector('.x'))?.focus());
  return card;
}

export function sluit() { sluitLaag($('#dlg')); }

/** Bevestigen met de exacte API-oproep. Geeft {reden} of null. */
export function bevestig(o) {
  return new Promise(klaar => {
    let gekozen = null;
    const reden = o.reden === false ? null : h('input.inp#dlg-reden', { type: 'text', placeholder: o.redenHint || 'bv. eigen toestel, vals alarm', maxlength: 200, autocomplete: 'off' });
    const zeker = o.tweede ? h('input', { type: 'checkbox', id: 'dlg-zeker' }) : null;
    const knop = h('button.btn', { type: 'button', class: o.gevaar ? 'danger' : '', disabled: !!o.tweede, onclick: () => { gekozen = { reden: reden?.value || '' }; sluit(); } }, o.knop || '⚡ Uitvoeren');
    if (zeker) zeker.addEventListener('change', () => { knop.disabled = !zeker.checked; });
    const body = h('div',
      h('p', { style: { margin: '0 0 10px' } }, o.tekst),
      o.api ? h('div', h('.muted.klein-kop', 'API-oproep'), h('pre', o.api)) : null,
      o.waarschuwing ? h('.callout.err', { style: { marginTop: '10px' } }, o.waarschuwing) : null,
      reden ? h('div', { style: { marginTop: '10px' } }, h('label.chk', { for: 'dlg-reden' }, 'Reden (komt in de geschiedenis)'), reden) : null,
      zeker ? h('label.chk', { style: { marginTop: '10px', display: 'flex' } }, zeker, o.tweede === true ? 'Ik weet het zeker' : o.tweede) : null,
      h('.row', { style: { marginTop: '14px', justifyContent: 'flex-end' } }, h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'), knop));
    dialog(o.titel || 'bevestigen', body, { smal: true, focus: reden ? '#dlg-reden' : '.btn.alt', onSluit: () => klaar(gekozen) });
  });
}

/** Terminalvenster: regels [klasse, tekst] verschijnen één voor één; lijnen() kan later nog regels toevoegen. */
export function terminal(titel, regels = []) {
  const term = h('.term', { role: 'log', 'aria-live': 'polite' });
  dialog(titel, h('div', term), { smal: true });
  const schrijf = (cls, tekst) => { term.append(h('span', { class: cls }, tekst + '\n')); term.scrollTop = term.scrollHeight; };
  let i = 0;
  const stap = () => { if (i < regels.length) { schrijf(...regels[i++]); setTimeout(stap, 180 + Math.random() * 200); } };
  stap();
  return { schrijf, term };
}
