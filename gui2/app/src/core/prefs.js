// core/prefs.js — voorkeuren per browser (localStorage, prefix gui2.): thema, effecten, dichtheid, live-stroom, dichtgeklapt.
// Elke toegang in try/catch: privévenster of geblokkeerde opslag mag de GUI niet breken.
const P = 'gui2.';
const STANDAARD = { taal: 'auto', thema: 'donker', effecten: 'aan', dichtheid: 'compact', feed: true, dicht: {}, recent: [], start: 'soc',
  popup: true, geluid_aan: true, geluidSoort: 'sirene', volume: 0.7, p_heard: 0, p_later: 0, geen_login_ok: false, t_filter: 'alle', t_sort: 'score' };

export function lees(k) {
  try {
    const v = localStorage.getItem(P + k);
    return v == null ? structuredClone(STANDAARD[k]) : JSON.parse(v);
  } catch { return structuredClone(STANDAARD[k]); }
}
export function zet(k, v) {
  try { localStorage.setItem(P + k, JSON.stringify(v)); } catch { /* geen opslag: alleen voor deze sessie */ }
  if (k === 'thema' || k === 'dichtheid' || k === 'effecten') pasToe();
}

/** Thema, dichtheid en effecten op <html>: data-thema = donker | licht (auto volgt het systeem). */
export function pasToe() {
  const t = lees('thema');
  const licht = t === 'licht' || (t === 'auto' && matchMedia('(prefers-color-scheme: light)').matches);
  const r = document.documentElement;
  r.dataset.thema = licht ? 'licht' : 'donker';
  r.dataset.dichtheid = lees('dichtheid');
  r.dataset.effecten = lees('effecten');
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', licht ? '#efefef' : '#141414');
}
matchMedia('(prefers-color-scheme: light)').addEventListener?.('change', pasToe);

export const effectenAan = () => lees('effecten') !== 'uit' && !matchMedia('(prefers-reduced-motion: reduce)').matches;
