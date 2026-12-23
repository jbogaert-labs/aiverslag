// ui/laag.js — overlagen (dialoog, palet, alarm, menu, live-lade op gsm): modaal met focus-trap, Escape, klik ernaast, en de
// terugknop (Android-app: web.goBack() = history.back()) sluit de bovenste laag in plaats van weg te navigeren.
//
// Geschiedenis: elke open laag heeft precies één eigen stap (pushState). Sluiten met Escape/✕ draait die stap terug met
// history.go(-n); dat is asynchroon. Zolang zo'n terugstap onderweg is, wachten navigaties (ga/navigeer) en de stap van een
// nieuwe laag tot de popstate binnen is — anders maakt de late terugstap de nieuwe route of de nieuwe laag weer ongedaan.
import { $ } from '../core/dom.js';

const open = [];          // [{el, onSluit, vorige}]
let eigen = 0;            // geschiedenisstappen van lagen boven de pagina (zoals wij ze bijhouden)
let terug = 0;            // eigen terugstappen die nog onderweg zijn
let daarna = [];          // wat wacht op het einde van die terugstap
let vangnet = 0;
const FOCUSBAAR = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])';

/** Alles achter de bovenste laag is onbruikbaar. Een laag binnen #app (de live-lade) blijft zelf wel bruikbaar: dan alleen de rest van #app. */
function achtergrond() {
  const app = $('#app'), boven = bovenste(), binnen = !!boven && app.contains(boven);
  app.inert = !!boven && !binnen;
  for (const deel of app.children) deel.inert = binnen && !deel.contains(boven);
  for (const x of open) if (!app.contains(x.el)) x.el.inert = x.el !== boven;
}

function synchroon() { while (eigen < open.length) history.pushState({ laag: ++eigen }, ''); }

function klaar() {
  synchroon();
  const taken = daarna; daarna = [];
  for (const f of taken) { try { f(); } catch (e) { console.error(e); } }
}

function terugStap(n) {
  if (n <= 0) return;
  terug++; eigen -= n;
  history.go(-n);
  clearTimeout(vangnet);
  vangnet = setTimeout(() => { if (terug) { terug = 0; klaar(); } }, 900);     // geen popstate gekregen: niet blijven wachten
}

/** Voert f uit (of navigeert naar een #route) zodra er geen eigen terugstap meer onderweg is. */
export function ga(doel) {
  const f = typeof doel === 'function' ? doel : () => { location.hash = doel; };
  if (terug) daarna.push(f); else f();
}

/** Sluit alle lagen en gaat dan naar `doel` (#route of functie): één nette stap in de geschiedenis. */
export function navigeer(doel) { sluitAlles(); ga(doel); }

export function openLaag(el, { onSluit, focus } = {}) {
  const item = { el, onSluit, vorige: document.activeElement };
  open.push(item);
  el.classList.add('on');
  el.inert = false;
  achtergrond();
  if (!terug) synchroon();                          // anders krijgt de laag haar stap na de lopende terugstap
  const doel = () => (focus ? el.querySelector(focus) : el.querySelector('[autofocus]') || el.querySelector(FOCUSBAAR)) || el;
  doel().focus?.({ preventScroll: true });          // meteen: wie direct begint te typen, typt in het veld
  requestAnimationFrame(() => { if (el.classList.contains('on') && !el.contains(document.activeElement)) doel().focus?.({ preventScroll: true }); });
  return () => sluitLaag(el);
}

export function sluitLaag(el, viaGeschiedenis = false) {
  const i = open.findIndex(x => x.el === el);
  if (i < 0) return;
  const [item] = open.splice(i, 1);
  el.classList.remove('on');
  el.inert = false;
  achtergrond();
  try { item.onSluit?.(); } catch (e) { console.error(e); }
  if (!viaGeschiedenis) terugStap(eigen - open.length);
  try { item.vorige?.focus?.({ preventScroll: true }); } catch { /* */ }
}

export const bovenste = () => open[open.length - 1]?.el || null;
export const sluitBovenste = () => { const el = bovenste(); if (el) { sluitLaag(el); return true; } return false; };
export function sluitAlles(viaGeschiedenis = false) {
  while (open.length) sluitLaag(open[open.length - 1].el, true);
  if (!viaGeschiedenis) terugStap(eigen);
}
/** Voor tests en diagnose. */
export const geschiedenis = () => ({ open: open.length, eigen, terug, wacht: daarna.length });

addEventListener('popstate', () => {
  if (terug) { if (--terug === 0) { clearTimeout(vangnet); klaar(); } return; }
  // terugknop (of vooruit): de stand van de geschiedenis beslist hoeveel lagen open blijven
  const k = history.state?.laag || 0;
  eigen = k;
  while (open.length > k) sluitLaag(open[open.length - 1].el, true);
  if (k > open.length) terugStap(k - open.length);  // vooruit naar de stap van een laag die al dicht is: overslaan
});
addEventListener('hashchange', () => { if (open.length) sluitAlles(true); if (!terug) eigen = history.state?.laag || 0; });

// Een #-link in een laag (menu, toestelkaartje, alarm): eerst de laag netjes sluiten, dan pas navigeren.
document.addEventListener('click', e => {
  if (e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
  const a = e.target.closest?.('a[href^="#"]');
  const href = a?.getAttribute('href');
  if (!a || href === '#' || a.target || a.hasAttribute('download')) return;
  if (!terug && !open.some(x => x.el.contains(a))) return;
  e.preventDefault();
  navigeer(href);
}, true);

document.addEventListener('keydown', e => {
  const el = bovenste();
  if (!el) return;
  if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); sluitLaag(el); return; }
  if (e.key !== 'Tab') return;
  const f = [...el.querySelectorAll(FOCUSBAAR)].filter(x => x.offsetParent !== null || x === document.activeElement);
  if (!f.length) { e.preventDefault(); return; }
  const eerste = f[0], laatste = f[f.length - 1];
  if (e.shiftKey && (document.activeElement === eerste || !el.contains(document.activeElement))) { e.preventDefault(); laatste.focus(); }
  else if (!e.shiftKey && (document.activeElement === laatste || !el.contains(document.activeElement))) { e.preventDefault(); eerste.focus(); }
}, true);
