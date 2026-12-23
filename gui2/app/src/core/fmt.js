// core/fmt.js — tijden, datums en getallen in de schermtaal.
import { taal } from './i18n.js';
const en = () => taal() === 'en';
/** Notatie van getallen en datums in de schermtaal: 10.234,5 in het Nederlands, 10,234.5 in het Engels. */
export const notatie = () => (en() ? 'en-GB' : 'nl-BE');
/** Een getal dat al tekst is ('99.5') met het decimaalteken van de schermtaal. */
export const decimaal = x => (en() ? String(x) : String(x).replace('.', ','));

/** epoch-seconden, epoch-ms, ISO-tekst of Date → Date (of null). */
export function datum(x) {
  if (x == null || x === '') return null;
  if (x instanceof Date) return isNaN(x) ? null : x;
  if (typeof x === 'number') return new Date(x < 1e12 ? x * 1000 : x);
  if (/^\d+(\.\d+)?$/.test(String(x))) return datum(Number(x));
  const d = new Date(x);
  return isNaN(d) ? null : d;
}

export function rel(x, nu = Date.now()) {
  const d = datum(x);
  if (!d) return '—';
  const s = Math.round((nu - d.getTime()) / 1000);
  const a = Math.abs(s), toek = s < 0;
  const E = en();
  const t = a < 45 ? 'nu' : a < 3600 ? Math.round(a / 60) + ' min' : a < 86400 ? Math.round(a / 3600) + (E ? ' h' : ' u') : Math.round(a / 86400) + ' d';
  if (E) return t === 'nu' ? 'now' : toek ? 'in ' + t : t + ' ago';
  return t === 'nu' ? 'nu' : toek ? 'over ' + t : t + ' geleden';
}

const p2 = n => String(n).padStart(2, '0');
export function tijd(x) { const d = datum(x); return d ? p2(d.getHours()) + ':' + p2(d.getMinutes()) : '—'; }
export function dag(x) { const d = datum(x); return d ? p2(d.getDate()) + '/' + p2(d.getMonth() + 1) : '—'; }
export function dagTijd(x) {
  const d = datum(x);
  if (!d) return '—';
  const vandaag = new Date();
  return d.toDateString() === vandaag.toDateString() ? (en() ? 'today ' : 'vandaag ') + tijd(d) : dag(d) + ' ' + tijd(d);
}
export function volledig(x) { const d = datum(x); return d ? d.toLocaleString(notatie(), { dateStyle: 'medium', timeStyle: 'short' }) : '—'; }

export function getal(x, dec = 0) {
  if (x == null || x === '' || isNaN(Number(x))) return '—';
  return Number(x).toLocaleString(notatie(), { minimumFractionDigits: dec, maximumFractionDigits: dec });
}
export function kort(x) {
  const n = Number(x);
  if (!isFinite(n)) return '—';
  if (Math.abs(n) >= 1e6) return getal(n / 1e6, 1) + ' M';
  if (Math.abs(n) >= 1e4) return getal(n / 1e3, 0) + ' k';
  return getal(n);
}
export function bytes(x) {
  const n = Number(x);
  if (!isFinite(n)) return '—';
  const e = ['B', 'kB', 'MB', 'GB', 'TB'];
  let i = 0, v = n;
  while (v >= 1024 && i < e.length - 1) { v /= 1024; i++; }
  return getal(v, i && v < 10 ? 1 : 0) + ' ' + e[i];
}
/** bit/s → '12,3 Mbit/s' (decimale stappen van 1000, zoals een netwerkmonitor; leeg = '—'). */
export function bits(x) {
  const n = Number(x);
  if (x == null || x === '' || !isFinite(n)) return '—';
  const e = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s'];
  let i = 0, v = n;
  while (Math.abs(v) >= 1000 && i < e.length - 1) { v /= 1000; i++; }
  return getal(v, i && Math.abs(v) < 100 && Math.round(v * 10) % 10 ? 1 : 0) + ' ' + e[i];   // 1 Gbit/s, 1,5 Gbit/s, 120 Mbit/s
}
export function duur(s) {
  const n = Number(s);
  if (!isFinite(n)) return '—';
  if (n < 60) return Math.round(n) + ' s';
  if (n < 3600) return Math.floor(n / 60) + ' min ' + p2(Math.round(n % 60)) + ' s';
  return Math.floor(n / 3600) + (en() ? ' h ' : ' u ') + p2(Math.round((n % 3600) / 60)) + ' min';
}

/** ernst × vertrouwen → hoog / midden / laag (zelfde grenzen als het bewijsmodel: prio = e·v/10). */
export function niveauVan(ernst, vertrouwen, prio) {
  const p = prio != null ? Number(prio) : Number(ernst || 0) * Number(vertrouwen || 0) / 10;
  return p >= 5.6 ? 'hoog' : p >= 2.5 ? 'midden' : 'laag';
}
export const kleurVan = s => s === 'hoog' ? 'var(--err)' : s === 'midden' ? 'var(--mid)' : s === 'ok' ? 'var(--ok)' : s === 'info' ? 'var(--info)' : 'var(--dim)';
