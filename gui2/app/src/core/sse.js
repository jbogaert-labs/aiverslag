// core/sse.js — één EventSource op /api/events. Herverbinden met back-off (de server houdt een ringbuffer bij: wat je miste komt
// alsnog); geen bericht in 50 s = halfdode verbinding → opnieuw. Zolang de stroom weg is: polling als vangnet (state + niveau).
import { store, zend } from './store.js';
import { get } from './api.js';

const SOORTEN = ['hallo', 'state', 'run', 'busy', 'niveau', 'gebeurtenis', 'alarm', 'incident', 'blokkade', 'feed', 'chat', 'ping', 'werk', 'werk_klaar'];
let es = null, pogingen = 0, laatsteId = '', laatst = 0, herT = null, pollT = null;
let gezien = new Set();

export function start() {
  verbind();
  setInterval(() => {                                   // waakhond
    if (store.state.live === 'live' && Date.now() - laatst > 50000) herverbind(0);
  }, 10000);
  document.addEventListener('visibilitychange', () => { if (!document.hidden && store.state.live !== 'live') herverbind(0); });
  addEventListener('online', () => herverbind(0));
}

function verbind() {
  clearTimeout(herT);
  if (es) { es.close(); es = null; }
  store.set({ live: 'verbinden' });
  try {
    es = new EventSource('/api/events' + (laatsteId ? '?laatste=' + encodeURIComponent(laatsteId) : ''));
  } catch { herverbind(); return; }
  es.onopen = () => { pogingen = 0; laatst = Date.now(); store.set({ live: 'live' }); stopPolling(); };
  es.onerror = () => {
    store.set({ live: 'weg' });
    startPolling();
    if (es && es.readyState === EventSource.CLOSED) herverbind();      // anders herverbindt de browser zelf (retry: 3 s)
  };
  for (const s of SOORTEN) es.addEventListener(s, e => ontvang(s, e));
}

function herverbind(ms) {
  clearTimeout(herT);
  const wacht = ms ?? Math.min(30000, 1000 * 2 ** Math.min(pogingen++, 5));
  herT = setTimeout(verbind, wacht);
}

function ontvang(soort, e) {
  laatst = Date.now();
  if (e.lastEventId) laatsteId = e.lastEventId;
  if (store.state.live !== 'live') store.set({ live: 'live' });
  let d;
  try { d = JSON.parse(e.data); } catch { return; }
  switch (soort) {
    case 'state': store.set({ v1: d }); break;
    case 'run': store.set({ run: d }); break;
    case 'busy': store.set({ busy: d.jobs || [] }); break;
    case 'niveau': store.set({ niveau: d }); break;
    case 'gebeurtenis': gebeurtenis(d); break;
    case 'werk': store.set({ werk: d }); break;
    case 'alarm': if (!d.herhaald) store.set({ alarm: d }); break;
    default: break;
  }
  zend(soort, d);
}

function gebeurtenis(d) {
  const k = d.k || `${d.ts}|${d.bron}|${d.tekst}`;
  if (gezien.has(k)) return;
  gezien.add(k);
  if (gezien.size > 3000) gezien = new Set([...gezien].slice(-1500));
  const ev = { ...d, k, nieuw: !d.herhaald && !store.state.feedPauze };
  if (store.state.feedPauze && !d.herhaald) { store.state.gemist = (store.state.gemist || 0) + 1; }
  const lijst = [ev, ...store.state.events].sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, 250);
  store.set({ events: lijst });
}

/** Vangnet zonder stroom: elke 20 s de kern van de toestand (zichtbaar tabblad). */
function startPolling() {
  if (pollT) return;
  const tik = async () => {
    if (document.hidden) return;
    try {
      const st = await get('/api/state', { vers: true, timeout: 15000 });
      const cats = {};
      let n = 0, hoog = 0, actie = 0;
      for (const c of st.cats || []) {
        const it = c.items || [];
        cats[c.id] = { n: it.length, hoog: it.filter(i => i.sev === 'hoog').length, actie: it.filter(i => i.actie_nodig).length };
        n += it.length; hoog += cats[c.id].hoog; actie += cats[c.id].actie;
      }
      store.set({ v1: { cats, n, n_hoog: hoog, n_actie: actie, laatste: st.last, sam: (st.sam || '').length }, run: { ...store.state.run, bezig: !!st.running }, busy: st.busy || [] });
    } catch { /* offline: de banner zegt het al */ }
  };
  tik();
  pollT = setInterval(tik, 20000);
}
function stopPolling() { clearInterval(pollT); pollT = null; }
