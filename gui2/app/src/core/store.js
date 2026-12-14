// core/store.js — één bron van waarheid voor de schil: route, live-toestand, run, busy, badges, gebeurtenissen, voorkeuren.
// set(patch) meldt alleen de sleutels die echt veranderden; on(sleutels, fn) luistert naar een deel (geen volledige hertekening).
const gelijk = (a, b) => a === b || (a && b && typeof a === 'object' && JSON.stringify(a) === JSON.stringify(b));

export const store = {
  state: {
    route: 'soc', params: [], live: 'verbinden', offline: null, run: { bezig: false }, busy: [], niveau: null, v1: null,
    events: [], feedOpen: false, feedPauze: false, alarm: null, badges: {}, werk: null,
  },
  subs: new Set(),
  set(patch) {
    const gewijzigd = [];
    for (const [k, v] of Object.entries(patch)) {
      if (!gelijk(this.state[k], v)) { this.state[k] = v; gewijzigd.push(k); }
    }
    if (gewijzigd.length) for (const s of this.subs) if (!s.keys || s.keys.some(k => gewijzigd.includes(k))) s.fn(this.state, gewijzigd);
    return gewijzigd;
  },
  on(keys, fn) {
    if (typeof keys === 'function') { fn = keys; keys = null; }
    const s = { keys: keys ? [].concat(keys) : null, fn };
    this.subs.add(s);
    return () => this.subs.delete(s);
  },
};

/** Kleine event-bus voor SSE-gebeurtenissen per soort (panelen luisteren en werken zichzelf bij). */
const bus = new Map();
export function op(soort, fn) {
  if (!bus.has(soort)) bus.set(soort, new Set());
  bus.get(soort).add(fn);
  return () => bus.get(soort)?.delete(fn);
}
export function zend(soort, data) {
  for (const fn of bus.get(soort) || []) { try { fn(data); } catch (e) { console.error('handler', soort, e); } }
  for (const fn of bus.get('*') || []) { try { fn(soort, data); } catch (e) { console.error('handler *', e); } }
}
