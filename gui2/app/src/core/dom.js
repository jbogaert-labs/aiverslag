// core/dom.js — DOM bouwen zonder innerHTML met ruwe data. h('tag.klasse#id', attrs, ...kinderen); strings worden tekst.
const SVGNS = 'http://www.w3.org/2000/svg';

// replaceChildren/append zonder verrassingen: null, undefined en booleans worden weggelaten (in plaats van de tekst "null") en
// geneste lijsten worden plat gemaakt — zoals h() met kinderen omgaat. Bewust één keer centraal, zodat elk paneel `cond ? x : null` mag doorgeven.
for (const P of [Element.prototype, DocumentFragment.prototype]) {
  for (const m of ['replaceChildren', 'append', 'prepend']) {
    const orig = P[m];
    if (!orig || orig.__veilig) continue;
    const veilig = function (...k) { return orig.apply(this, k.flat(Infinity).filter(x => x != null && x !== false && x !== true)); };
    veilig.__veilig = true;
    P[m] = veilig;
  }
}

export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];
export const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function zetAttrs(el, attrs) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.setAttribute('class', ((el.getAttribute('class') || '') + ' ' + v).trim());
    else if (k === 'style' && typeof v === 'object') {
      for (const [sk, sv] of Object.entries(v)) {
        if (sv == null) continue;
        if (sk.startsWith('--')) el.style.setProperty(sk, sv); else el.style[sk] = sv;
      }
    } else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'value' && 'value' in el) el.value = v;
    else if (k === 'checked' && 'checked' in el) el.checked = !!v;
    else if (k === 'ref' && typeof v === 'function') v(el);
    else el.setAttribute(k, v === true ? '' : v);
  }
}

function voegToe(el, k) {
  if (k == null || k === false || k === true) return;
  if (Array.isArray(k)) { k.forEach(x => voegToe(el, x)); return; }
  el.append(k instanceof Node ? k : document.createTextNode(String(k)));
}

export function h(sel, attrs, ...kids) {
  if (attrs != null && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) { kids.unshift(attrs); attrs = null; }
  const m = sel.match(/^([a-z0-9-]+)?((?:[.#][\w-]+)*)$/i) || [];
  const el = document.createElement(m[1] || 'div');
  (m[2] || '').match(/[.#][\w-]+/g)?.forEach(t => t[0] === '.' ? el.classList.add(t.slice(1)) : (el.id = t.slice(1)));
  zetAttrs(el, attrs);
  kids.forEach(k => voegToe(el, k));
  // rijen die een knop of link zijn, zijn geen lijstitems: dan is het voor een schermlezer een groep, geen lijst
  if (el.tagName === 'UL' && !el.hasAttribute('role') && [...el.children].some(c => /^(button|link)$/.test(c.getAttribute('role')))) el.setAttribute('role', 'group');
  return el;
}

export function svg(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  kids.flat(Infinity).forEach(k => k != null && el.append(k instanceof Node ? k : document.createTextNode(k)));
  return el;
}

export const frag = (...kids) => { const f = document.createDocumentFragment(); kids.flat(Infinity).forEach(k => k != null && f.append(k instanceof Node ? k : document.createTextNode(String(k)))); return f; };

/** Vervangt de kinderen van `doel` door `nieuw` zonder de focus te verliezen als die erin stond. */
export function vervang(doel, ...nieuw) {
  const actief = document.activeElement;
  const id = actief && doel.contains(actief) ? actief.id : null;
  doel.replaceChildren(...nieuw.flat().filter(x => x != null));
  if (id) document.getElementById(id)?.focus();
}

/** Middelpunt van een element op het scherm (voor effecten op de plek van een knop of item). */
export const midden = el => { const r = el?.getBoundingClientRect?.(); return r ? [r.left + r.width / 2, r.top + r.height / 2] : [innerWidth / 2, innerHeight / 2]; };

/** Wacht ms milliseconden. */
export const wacht = ms => new Promise(r => setTimeout(r, ms));

/** Kleine animatie bij een getal dat verandert (KPI's, badges): telt op van oud naar nieuw. */
export function telOp(el, naar, { duur = 600, fmt = v => String(Math.round(v)) } = {}) {
  const van = Number(el.dataset.waarde ?? naar);
  el.dataset.waarde = naar;
  if (!isFinite(van) || !isFinite(naar) || van === naar || matchMedia('(prefers-reduced-motion: reduce)').matches) { el.textContent = fmt(naar); return; }
  const t0 = performance.now();
  const stap = t => {
    const f = Math.min(1, (t - t0) / duur), e = 1 - Math.pow(1 - f, 3);
    el.textContent = fmt(van + (naar - van) * e);
    if (f < 1) requestAnimationFrame(stap);
  };
  requestAnimationFrame(stap);
  el.classList.remove('flits'); void el.offsetWidth; el.classList.add('flits');
}
