// core/vertaal.js — ext65: de panelen in het Engels zonder elk paneel te herschrijven. De teksten in de code blijven Nederlands (de bron);
// in het Engels haalt dit één catalogus op (assets/taal-en-<hash>.json, gemaakt door bouw.py uit src/taal/en.json) en vertaalt elke
// tekst die in de pagina komt: tekstknopen en de attributen title, placeholder en aria-label. Een MutationObserver vangt alles wat
// panelen later tekenen. Volgorde per tekst: exact → patroon met {0}… (sjabloontekst) → bekende stukken in een langere tekst.
// Tekst van de server via rich() (titels, uitleg en acties van bevindingen, oorzaken …) gaat in zijn geheel door vt() vóór de
// entiteiten klikbaar worden: vaste servertekst vertaalt zo mee, vrije tekst van de AI blijft wat hij is (de AI schrijft in de taal
// van de server). Komt de catalogus pas binnen na het tekenen, dan vertaalt naLaden() die stukken alsnog.
// Panels stay Dutch in source; in English this translates rendered text from one catalogue (exact, pattern, known fragments).
import { taal, engelseTeksten } from './i18n.js';

const ATTR = ['title', 'placeholder', 'aria-label'];
const OVERSLAAN = new Set(['SCRIPT', 'STYLE', 'TEXTAREA', 'PRE', 'CODE']);
let EXACT = null;          // Map: Nederlands → Engels
let PAT = [];              // [{re, en, stuk}]: sjabloonteksten met (.+?) voor elke {n}
let STUK = null;           // RegExp: alle bekende stukken (langste eerst), voor teksten die uit stukken samengesteld zijn
let STUK_EN = null;        // Map voor STUK (kleine letters → Engels)
let AL_EN = new Set();     // teksten die al Engels zijn (vertalingen en de schil): niet nog eens vertalen
let bezig = false;
let WACHT = [];            // naLaden(): wat getekend werd voor de catalogus er was
const GEEN = new WeakSet();   // tekstknopen met tekst van de server/AI (rich): nooit vertalen
/** Deze tekstknoop (of elke tekstknoop in dit fragment) niet vertalen: tekst van de server of de AI. */
export function nietVertalen(n) {
  if (n?.nodeType === 3) GEEN.add(n);
  else if (n?.childNodes) n.childNodes.forEach(c => (c.nodeType === 3 ? GEEN.add(c) : nietVertalen(c)));
  return n;
}

const NAAM = /\S*(?:[._/@]|\d)\S*/g;      // domeinen, paden, adressen en namen met een cijfer: geen woorden van een zin
const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export function laad(cat) {
  EXACT = new Map(Object.entries(cat.exact || {}));
  AL_EN = new Set([...Object.values(cat.exact || {}), ...engelseTeksten()]);
  PAT = Object.entries(cat.patronen || {}).map(([nl, en]) => {
    const delen = nl.split(/\{(\d+)\}/);
    let bron = '^';
    const volg = [];
    delen.forEach((d, i) => { if (i % 2) { bron += '(.+?)'; volg.push(+d); } else bron += escRe(d); });
    const stuk = delen.filter((d, i) => !(i % 2)).sort((a, b) => b.length - a.length)[0] || '';
    const letters = (delen.filter((d, i) => !(i % 2)).join('').match(/\p{L}/gu) || []).length;
    // 'ongeldig certificaat: {0}': de technische staart na de dubbelepunt (vaak een Engelse foutmelding) telt niet mee voor de
    // lettergrens; alleen met een vaste tekst vooraan van minstens 6 letters (zelfde regel als kern/taal.py)
    const staart = delen.length >= 3 && delen[delen.length - 1] === '' && delen[delen.length - 3].endsWith(': ') && delen[0] !== '' &&
      (delen[0].match(/\p{L}/gu) || []).length >= 6;
    return { re: new RegExp(bron + '$', 's'), en, volg, stuk, letters, staart, naam: delen[0] === '' && delen.length > 2 && delen[2].startsWith(': ') };
  }).sort((a, b) => b.letters - a.letters);      // het meest bepaalde patroon eerst ('laatste ronde {0} ok' voor 'laatste ronde {0}')
  const stukken = Object.keys(cat.exact || {}).filter(k => k.length <= 120 && (k.length >= 5 || k.includes(' ')) && /\p{L}{3}/u.test(k)).sort((a, b) => b.length - a.length);
  // 'Bewaard' → 'Saved' midden in een zin ('4 bewaard') is 'saved'; staat het woord ook klein in de catalogus, dan wint dat
  STUK_EN = new Map();
  for (const k of stukken) {
    const e = cat.exact[k], klein = k.toLowerCase();
    if (k === klein || !STUK_EN.has(klein)) STUK_EN.set(klein, k[0] !== klein[0] && /^\p{Lu}[\p{Ll} ]/u.test(e) ? e[0].toLowerCase() + e.slice(1) : e);
  }
  STUK = stukken.length ? new RegExp('(?<![\\p{L}\\p{N}])(' + stukken.map(escRe).join('|') + ')(?![\\p{L}\\p{N}])', 'giu') : null;
}

/** True als vt() nu kan vertalen (Engels en de catalogus is geladen). */
export const geladen = () => EXACT != null;

/** fn() zodra de catalogus geladen is (true als dat al zo is: dan niets onthouden). In het Nederlands: nooit. */
export function naLaden(fn) {
  if (EXACT) return true;
  if (taal() === 'en' && WACHT) WACHT.push(fn);
  return false;
}

/** Een meerregelige tekst per regel vertalen (zoals kern/taal.regels): eerst de hele tekst. */
export function vtRegels(tekst) {
  if (!EXACT || !tekst) return tekst;
  const heel = vt(tekst);
  return heel !== tekst ? heel : String(tekst).split('\n').map(vt).join('\n');
}

/** Tekstknoop met servertekst (bv. in een <pre>, dat de MutationObserver overslaat): per regel vertaald, ook als de catalogus later komt. */
export function serverTekst(tekst) {
  const t = String(tekst ?? '');
  const n = document.createTextNode(vtRegels(t));
  GEEN.add(n);
  naLaden(() => { n.data = vtRegels(t); });
  return n;
}

const som = l => l.reduce((a, b) => a + b, 0);
const bekend = (x, diep) => AL_EN.has(x.trim()) || (diep < 3 && vt(x, diep + 1) !== x);

/** Eén tekst vertalen (zonder de witruimte errond). Niets gevonden: de tekst zelf. */
export function vt(tekst, diep = 0) {
  if (!EXACT || !tekst) return tekst;
  const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(tekst);
  const kern = m[2];
  if (!kern || !/\p{L}/u.test(kern) || AL_EN.has(kern)) return tekst;
  let en = EXACT.get(kern);
  if (en == null && kern.startsWith('→ ')) {      // een tip ('→ Zet …'): eerst zonder de pijl, anders slikt een kort patroon als '{0} van {1}' die mee in
    const zonder = vt(kern.slice(2), diep);
    if (zonder !== kern.slice(2)) en = '→ ' + zonder;
  }
  if (en == null) {
    const zinnen = ZIN.test(kern);
    for (const p of PAT) {
      if (p.stuk && !kern.includes(p.stuk)) continue;
      if (p.letters < 10 && zinnen && p.en.startsWith('{0} ')) continue;                              // '{0} van {1}' hoort bij één zin; meer zinnen: elk apart (opgesplitst)
      if (kern.includes(' | ') && !p.en.includes(' | ')) continue;      // een lijst: elk deel apart (opgesplitst), anders slikt '{0}: fout' de hele lijst in
      const r = p.re.exec(kern);
      // de ingevulde waarden mogen niet meer letters hebben dan de vaste tekst: '{0} van {1}' vertaalt geen hele zin van de server
      // (een vaste tekst van 20 letters of meer is eigen genoeg: daar mogen de waarden, zoals toestelnamen, langer zijn);
      // een waarde die zelf te vertalen of al Engels is telt niet mee, en ook niet de ene naam vóór een dubbelepunt ('camera-tuin: …')
      if (r && p.letters < 20) {
        const lang = r.slice(1, p.staart ? -1 : undefined).map((x, i) => i === 0 && p.naam && !/\s/.test(x) ? 0 : (x.replace(NAAM, '').match(/\p{L}/gu) || []).length);
        if (som(lang) > p.letters && som(lang.map((n, i) => n && bekend(r[i + 1], diep) ? 0 : n)) > p.letters) continue;
      }
      if (r) { en = p.en.replace(/\{(\d+)\}/g, (x, n) => { const i = p.volg.indexOf(+n); return i < 0 ? x : vt(r[i + 1], diep + 1); }); break; }
    }
  }
  if (en == null && STUK && kern.length <= 120 && !kern.includes(' · ')) {      // losse delen: opgesplitst()
    // alleen als de bekende stukken (bijna) alle letters dekken (samengestelde labels zoals 'Goedgekeurd: 3');
    // een zin van de server met toevallig één bekend stuk blijft liever helemaal Nederlands dan half vertaald
    const letters = s => (s.match(/\p{L}/gu) || []).length;
    let gedekt = 0;
    const uit = kern.replace(STUK, w => {
      const e = STUK_EN.get(w.toLowerCase());
      if (e == null) return w;
      gedekt += letters(w);
      return w[0] !== w[0].toLowerCase() && e[0] ? e[0].toUpperCase() + e.slice(1) : e;   // hoofdletter vooraan behouden
    });
    if (uit !== kern && gedekt >= letters(kern) - 4) en = uit;     // (bijna) alles gedekt: anders liever niets dan half
  }
  if (en == null && diep < 4) en = opgesplitst(kern, diep);
  return en == null ? tekst : m[1] + en + m[3];
}

const ZIN = /(?<=[.!?]) (?=\p{Lu})/u;
const LOS = new Set(['\n', ZIN, ' · ', ' | ', '; ']);              // echt losse delen: ook goed als maar één deel bekend is (de rest schreef de AI)
const SCHEIDING = ['\n', ZIN, ' · ', ' — ', '; ', ' | ', ', '];
/** Een regel uit losse zinnen of delen ('3 op · laatste ronde 12:07'): elk deel apart. Bij een komma of streepje moet minstens de helft van de letters vertaald raken. */
function opgesplitst(kern, diep) {
  const letters = s => (s.match(/\p{L}/gu) || []).length;
  const rand = /^((?:· )?)([\s\S]*?)((?: ·)?)$/.exec(kern);       // 'meting elke 10 min · GeoIP: … ·': de regel loopt door in een ander element
  if (rand[1] || rand[3]) { const e = vt(rand[2], diep + 1); return e === rand[2] ? null : rand[1] + e + rand[3]; }
  for (const s of SCHEIDING) {
    const delen = kern.split(s);
    if (delen.length < 2) continue;
    let gedekt = 0;
    const uit = delen.map(d => { const e = vt(d, diep + 1); if (e !== d || AL_EN.has(d.trim())) gedekt += letters(d); return e; }).join(s === ZIN ? ' ' : s);
    if (uit !== kern && (LOS.has(s) || gedekt * 2 >= letters(kern))) return uit;
  }
  return null;
}

function knoop(n) {
  if (n.nodeType === 3) {
    const p = n.parentNode;
    if (!p || GEEN.has(n) || OVERSLAAN.has(p.nodeName) || p.closest?.('[data-geen-vertaling],.md,.geen-vertaling')) return;
    const v = vt(n.data);
    if (v !== n.data) n.data = v;
    return;
  }
  if (n.nodeType !== 1 || n.closest?.('[data-geen-vertaling],.md,.geen-vertaling')) return;
  for (const a of ATTR) {
    const w = n.getAttribute(a);
    if (w) { const v = vt(w); if (v !== w) n.setAttribute(a, v); }
  }
  if (n.nodeName === 'INPUT' && (n.type === 'button' || n.type === 'submit') && n.value) n.value = vt(n.value);
  if (OVERSLAAN.has(n.nodeName)) return;
  for (let c = n.firstChild; c; c = c.nextSibling) knoop(c);
}

/** Alles onder root vertalen (eenmalig). */
export const vertaalBoom = (root = document.body) => { if (EXACT && root) knoop(root); };

/** In het Engels: de catalogus ophalen en vanaf dan elke nieuwe tekst vertalen. Nederlands: niets. */
export async function startVertaling() {
  try { return await vertaling(); } finally { document.documentElement.classList.remove('taal-wacht'); }      // vooraf.js verborg de pagina tot nu
}
async function vertaling() {
  // de schermtaal ook als cookie: wat de server zelf aan de browser toont (foutpagina's, kern/taal.verzoek_taal) volgt ze dan
  try { document.cookie = 'aiv_taal=' + taal() + '; path=/; max-age=31536000; SameSite=Lax'; } catch { /* geen cookies */ }
  if (bezig || taal() !== 'en') return false;
  bezig = true;
  const url = document.querySelector('meta[name="aiv-taal-en"]')?.content;
  if (!url) return false;
  try {
    const r = await fetch(url, { credentials: 'same-origin' });
    if (!r.ok) return false;
    laad(await r.json());
  } catch { return false; }
  const wacht = WACHT; WACHT = null;
  for (const fn of wacht || []) { try { fn(); } catch { /* één stuk mag de rest niet tegenhouden */ } }
  vertaalBoom(document.body);
  const titel = vt(document.title); if (titel !== document.title) document.title = titel;
  new MutationObserver(lijst => {
    for (const m of lijst) {
      if (m.type === 'childList') m.addedNodes.forEach(knoop);
      else if (m.type === 'characterData') knoop(m.target);
      else if (m.type === 'attributes') {
        const w = m.target.getAttribute(m.attributeName);
        if (w) { const v = vt(w); if (v !== w) m.target.setAttribute(m.attributeName, v); }
      }
    }
  }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTR });
  return true;
}
