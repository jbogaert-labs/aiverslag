// core/api.js — alle oproepen naar de webdienst. Schrijfacties krijgen zelf de koppen die de beveiligingslaag (ext40) vraagt:
// X-Requested-With: aiverslag (alle schrijfacties) en X-Inzicht: 1 (POST onder /api/inzicht/). Geen fetch-overrides.
// Fouten komen uniform terug als ApiFout {status, melding}. Komt een antwoord uit de cache van de service worker (server even
// onbereikbaar), dan staat store.offline op het tijdstip van die gegevens.
import { store } from './store.js';

export class ApiFout extends Error {
  constructor(status, melding, data) { super(melding); this.status = status; this.data = data; }
}

const GEDEELD = new Map();          // lopende GET's delen (twee panelen vragen hetzelfde = één oproep)
const KORT = new Map();             // heel korte cache (ms) per URL: dubbele tekenbeurten vermijden
let ronde = 0;                      // telt op bij elke schrijfactie: wat daarvoor gevraagd is, kan verouderd zijn

function koppen(methode, url, extra) {
  const k = { Accept: 'application/json', ...extra };
  if (methode !== 'GET' && methode !== 'HEAD') {
    k['X-Requested-With'] = 'aiverslag';
    if (url.startsWith('/api/inzicht/')) k['X-Inzicht'] = '1';
  }
  return k;
}

async function lees(resp) {
  const tekst = await resp.text();
  if (!tekst) return null;
  try { return JSON.parse(tekst); } catch { return tekst; }
}

function melding(data, status) {
  if (data && typeof data === 'object') return data.fout || data.error || data.detail || data.melding || `HTTP ${status}`;
  if (typeof data === 'string' && data.length < 300 && !/^\s*</.test(data)) return data;       // geen HTML van een proxy
  return status === 0 ? 'geen verbinding met de server' : `HTTP ${status}`;
}

export async function oproep(methode, url, body, { timeout = 30000, koppen: extra } = {}) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeout);
  let resp, data;
  try {
    resp = await fetch(url, {
      method: methode, credentials: 'same-origin', cache: 'no-store', signal: ctl.signal,
      headers: koppen(methode, url, body !== undefined ? { 'Content-Type': 'application/json', ...extra } : extra),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    data = await lees(resp);                 // ook het lezen valt onder de time-out: een verbinding kan halverwege stilvallen
  } catch (e) {
    throw new ApiFout(0, ctl.signal.aborted ? 'de server antwoordt niet (time-out)' : 'geen verbinding met de server');
  } finally {
    clearTimeout(t);
  }
  const offline = resp.headers.get('X-AIV-Offline');
  if (methode === 'GET') store.set({ offline: offline != null ? (offline || 'onbekend') : null });
  if (!resp.ok) throw new ApiFout(resp.status, melding(data, resp.status), data);
  if (data && typeof data === 'object' && !Array.isArray(data) && data.fout && data.ok === false) throw new ApiFout(resp.status, data.fout, data);
  return data;
}

export function get(url, { vers = false, ttl = 1500, timeout } = {}) {
  const nu = Date.now();
  const k = KORT.get(url);
  if (!vers && k && nu - k.t < ttl) return Promise.resolve(k.v);
  if (GEDEELD.has(url)) return GEDEELD.get(url);
  const mijn = ronde;
  const p = oproep('GET', url, undefined, { timeout }).then(v => { if (mijn === ronde) bewaar(url, v); return v; })
    .finally(() => { if (GEDEELD.get(url) === p) GEDEELD.delete(url); });
  GEDEELD.set(url, p);
  return p;
}

function bewaar(url, v) {
  const nu = Date.now();
  if (KORT.size > 50) for (const [u, k] of KORT) if (nu - k.t > 60000) KORT.delete(u);
  KORT.set(url, { t: nu, v });
}

export const vergeet = () => { ronde++; KORT.clear(); GEDEELD.clear(); };
// voor en na: ook wat tijdens de schrijfactie gevraagd werd, kan nog de oude toestand zijn
const schrijf = (methode, url, body, o) => { vergeet(); return oproep(methode, url, body, o).finally(vergeet); };
export const post = (url, body = {}, o) => schrijf('POST', url, body, o);
export const del = (url, o) => schrijf('DELETE', url, undefined, o);

/** Downloadlink (href) naar een API-pad: geen fetch, maar het contract (contract.py) telt hem als GET-oproep. */
export const bestand = url => url;

/** Querystring zonder lege waarden. */
export const qs = o => { const p = new URLSearchParams(); for (const [k, v] of Object.entries(o || {})) if (v != null && v !== '') p.set(k, v); const s = p.toString(); return s ? '?' + s : ''; };
