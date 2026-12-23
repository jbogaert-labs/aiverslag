// core/router.js — hash-router #<paneel>[/<param>…]. Panelen laden lui (dynamic import); een paneel krijgt een context met
// signaal (afbreken bij wegnavigeren) en `op()` voor SSE-luisteraars die vanzelf opgeruimd worden. Oude links blijven werken.
import { store, op as busOp } from './store.js';
import { PANELEN, ALIAS, GEPLAND, naamVan } from '../panels/index.js';
import { h } from './dom.js';
import { skelet } from '../ui/kaart.js';
import * as prefs from './prefs.js';

let huidig = null;        // { token, ctl, opruimen: [] }
let token = 0;

/** decodeURIComponent, maar een los %-teken in een getypte of ingekorte link geeft de tekst zelf in plaats van een fout. */
const ontcijfer = s => { try { return decodeURIComponent(s); } catch { return s; } };

export function parse(hash = location.hash) {
  let pad = ontcijfer(hash.replace(/^#/, '')).replace(/^\/+/, '') || 'soc';
  if (pad.startsWith('inzicht/')) pad = pad.slice(8) || 'soc';
  if (pad === 'inzicht') pad = 'soc';
  let [naam, ...params] = pad.split('/');
  naam = (naam || 'soc').toLowerCase();
  if (ALIAS[naam]) { const [n, ...sub] = ALIAS[naam].split('/'); naam = n; params = [...sub, ...params]; }
  if (!PANELEN[naam] && PANELEN[naam.replace(/s$/, '')]) naam = naam.replace(/s$/, '');
  if (!PANELEN[naam]) { params = [naam, ...params]; naam = 'soc'; }
  return { naam, params: params.filter(Boolean) };
}

export const ga = r => { location.hash = '#' + r.replace(/^#/, ''); };

/** Een link uit de backend (#inzicht/…) of een paneelnaam → hash voor V2. */
export function link(x) {
  if (!x) return '#soc';
  const { naam, params } = parse(String(x).startsWith('#') ? x : '#' + x);
  return '#' + [naam, ...params].join('/');
}

/** Na een update bestaan de bestanden van de vorige versie niet meer: laad de pagina dan één keer opnieuw. Geeft true als dat gebeurt. */
async function nieuweVersie() {
  const hoofd = document.querySelector('script[type=module][src]')?.getAttribute('src');
  try {
    if (!hoofd || Date.now() - (+sessionStorage.getItem('aiv.herladen') || 0) < 60000) return false;
    const r = await fetch('/', { cache: 'no-store', credentials: 'same-origin' });
    if (!r.ok || (await r.text()).includes(hoofd)) return false;
    sessionStorage.setItem('aiv.herladen', String(Date.now()));
  } catch { return false; }
  location.reload();
  return true;
}

export async function route() {
  const { naam, params } = parse();
  const mijn = ++token;
  if (huidig) { huidig.ctl.abort(); huidig.opruimen.forEach(f => { try { f(); } catch { /* */ } }); }
  const ctl = new AbortController();
  const ctx = {
    params, signal: ctl.signal, opruimen: [],
    op(soort, fn) { this.opruimen.push(busOp(soort, fn)); },
    bij(keys, fn) { this.opruimen.push(store.on(keys, fn)); },
    actueel: () => mijn === token,
  };
  huidig = { ctl, opruimen: ctx.opruimen };
  store.set({ route: naam, params });
  const view = document.getElementById('view');
  const nm = naamVan(naam);
  document.getElementById('crumb').textContent = (GEPLAND.has(naam) ? 'v5/' : '') + naam + (params.length ? '/' + params.join('/') : '');
  document.title = (GEPLAND.has(naam) ? 'V5 · ' : '') + nm.naam + ' — LabSentry';
  view.setAttribute('aria-busy', 'true');
  const laden = setTimeout(() => { if (mijn === token) view.replaceChildren(skelet(nm.naam)); }, 120);
  let node, geladen = false;
  try {
    const mod = await PANELEN[naam]();
    geladen = true;
    if (mijn !== token) return;
    node = await mod.default(params, ctx);
  } catch (e) {
    if (mijn !== token || e?.name === 'AbortError') return;
    console.error(e);
    if (!geladen && await nieuweVersie()) return;
    if (mijn !== token) return;
    node = h('.card', h('.body', h('h2.err', '⚠ Dit paneel kon niet geladen worden'), h('p.muted', String(e?.message || e)),
      h('.row', h('button.btn.sm', { type: 'button', onclick: () => (geladen ? route() : location.reload()) }, '↻ Opnieuw'), h('a.btn.sm.alt', { href: '/klassiek' }, 'Klassieke weergave'))));
  } finally {
    clearTimeout(laden);
  }
  if (mijn !== token) return;
  view.replaceChildren(node);
  view.removeAttribute('aria-busy');
  try { performance.mark('aiv:paneel:' + naam); } catch { /* geen User Timing */ }
  view.classList.remove('in'); void view.offsetWidth; view.classList.add('in');
  document.getElementById('hoofd').scrollTop = 0;
  const ak = document.getElementById('aankondiging');
  if (ak) ak.replaceChildren(h('span', nm.naam), (params.length ? ' ' + params.join(' ') : '') + ' ', h('span', 'geladen'));
  // schermlezers: de nieuwe paneeltitel als focuspunt (zonder te scrollen)
  const kop = view.querySelector('h2');
  if (kop && document.activeElement?.closest?.('#nav,.bottom,#pal')) { kop.setAttribute('tabindex', '-1'); kop.focus({ preventScroll: true }); }
}

export function startRouter() {
  addEventListener('hashchange', route);
  if (!location.hash) history.replaceState(null, '', '#' + (PANELEN[prefs.lees('start')] ? prefs.lees('start') : 'soc'));
  route();
}
