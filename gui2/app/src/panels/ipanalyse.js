// panels/ipanalyse.js — 🔎 IP-analyse (ext57): aanmeldingen (werk.db aanm: wie meldde zich aan, vanaf welk adres, op welke machine,
// geslaagd of mislukt, per uur geteld door de verzamelaar) en verbindingen (inzicht.db: het firewall-log, internet, tussen VLAN's,
// inkomend) per IP. De server filtert, groepeert, sorteert en pagineert (kern/ipanalyse/zoek.py); dit paneel bouwt de vraag, toont het
// antwoord en geeft de CSV (dezelfde filters). Tabbladen Aanmeldingen · Verbindingen, elk met een eigen filterstand in deze closure
// (blijft bij een tabwissel). #ipanalyse/<aanmeldingen|verbindingen>[/<veld>/<waarde>…] zet filters (van, naar, gebruiker, poort,
// groep, periode, bron, sort, asc). Per tabblad hoogstens één lijstvraag tegelijk; de laatste wint. Typen stuurt pas een vraag als de
// invoer af is (een adres, net, VLAN, trefwoord …); een toestelnaam pas na Enter of als je het veld verlaat: zo lokt gewoon typen geen
// 400 uit. Van buitenaf alleen met de gekoppelde app (403). Zuinig geschreven (eigen chunk ≤ 24 kB), alleen textContent (h()).
import { h, svg } from '../core/dom.js';
import { get, qs, bestand } from '../core/api.js';
import { dagTijd, getal, bytes, rel } from '../core/fmt.js';
import { hd, tag, dot, callout, fout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { isIntern } from '../ui/entiteit.js';
import * as prefs from '../core/prefs.js';

export const titel = 'IP-analyse';
const W = ['aanmeldingen', 'verbindingen'], N = 200, VERS = { vers: true };
const LINK = ['van', 'naar', 'gebruiker', 'poort', 'groep', 'periode', 'bron', 'sort', 'asc'];
// status van een bron → [tekst, tagklasse, stip]
const ST = { ok: ['ok', 'ok', 'ok'], fout: ['fout', 'warn', 'err'], recht: ['geen recht', 'warn', 'err'], nvt: ['niet van toepassing', '', 'off'],
  uit: ['uit', '', 'off'], nog: ['nog niet gelezen', 'mid', 'mid'] };
const PER = { '1u': '1 u', '6u': '6 u', '24u': '24 u', '7d': '7 d', '14d': '14 d', '30d': '30 d', '90d': '90 d', alles: 'alles', eigen: 'eigen…' };
const VLAG = { crowdsec: '🛡️ CrowdSec', dreiging: '📡 dreiging', geblokkeerd: '🚫' };
const KW = ['intern', 'extern', 'firewall', 'wan', '?', 'lokaal', '(meer adressen)'];
const APP = /AIverslagApp\//.test(navigator.userAgent);
const kies = (label, opties, w, fn) => h('select.inp', { 'aria-label': label, style: { width: 'auto' }, onchange: e => fn(e.target.value) },
  opties.map(([v, l]) => h('option', { value: v, selected: String(v) === String(w) }, l)));
const mini = (tekst, fn, label) => h('button.mini', { type: 'button', 'aria-label': label || null, onclick: fn }, tekst);
const klein = (t, kl) => h('small', { style: { display: 'block', color: kl || 'var(--muted)', fontSize: 'max(11.5px,var(--klein))' } }, t);
const leeg = v => v === '' ? '(leeg)' : String(v);
// een epoch als waarde van input[type=datetime-local] (lokale tijd)
const dtl = t => t ? new Date(t * 1000 - new Date(t * 1000).getTimezoneOffset() * 60000).toISOString().slice(0, 16) : '';
const v6 = x => { try { new URL('http://[' + x + ']'); return true; } catch { return false; } };
// de dimensies van een groepering staan vooraan in haar kolommen (meta kan ze ook zelf geven: g.dims)
const nDims = (w, b, g) => g === 'poging' ? 5 : g === 'poort' ? 2 : g === 'geen' ? (w === W[0] ? 8 : 9) : g === 'verbinding' ? ({ lan: 4, inkomend: 2 }[b] || 5) : 1;
// de lijst en de CSV: letterlijke paden (contract.py)
const lijst = (w, p, ms) => w === W[0] ? get('/api/inzicht/ipanalyse/aanmeldingen' + qs(p), { vers: true, timeout: ms })
  : get('/api/inzicht/ipanalyse/verbindingen' + qs(p), { vers: true, timeout: ms });
const csvPad = (w, p) => w === W[0] ? bestand('/api/inzicht/ipanalyse/aanmeldingen.csv' + qs(p)) : bestand('/api/inzicht/ipanalyse/verbindingen.csv' + qs(p));

export default async function ipanalyse(params, ctx) {
  let M;
  const laadMeta = async () => { M = await get('/api/inzicht/ipanalyse', VERS); };
  try { await laadMeta(); } catch (e) {
    return h('div', hd(titel), e.status === 403 ? callout('mid', h('b', '🔒 Van buitenaf: '), 'alleen met de gekoppelde app.') : fout(e, () => location.reload()));
  }
  const P = prefs.lees('ipanalyse') || {}, V = {}, tm = {}, MS = ((M.tijd_s || 10) * 2 + 15) * 1000;
  let huidig = W.includes(params[0]) ? params[0] : W.includes(P.tab) ? P.tab : W[0], wortel;
  const bezig = () => { const a = document.activeElement; return !!a && !!wortel && wortel.contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName); };
  const bewaar = () => {
    const p = { tab: huidig };
    for (const w of W) if (V[w]) { const S = V[w].S; p[w] = { periode: S.periode === 'eigen' ? (P[w] || {}).periode : S.periode, groep: S.groep, sort: S.sort, asc: S.asc, bron: S.bron }; }
    prefs.zet('ipanalyse', Object.assign({}, P, p));
  };
  const sig = w => { const A = M.aanmeldingen || {}; return JSON.stringify(w === W[0] ? [A.rijen, A.nieuwste] : ((M.verbindingen || {}).bronnen || []).map(b => [b.nieuwste, b.rijen])); };
  // §17.D1/D4: op de live-stroom eerst alleen meta; de lijst alleen als ze veranderde (zie nieuw())
  const ververs = async w => {
    try { await laadMeta(); } catch { return; }
    W.forEach(x => V[x] && V[x].kop());
    if (V[w]) V[w].nieuw(sig(w));
  };
  const sse = w => { clearTimeout(tm[w]); tm[w] = setTimeout(() => ververs(w), 2500); };
  ctx.op('werk_klaar', d => { if ((d || {}).soort === 'aanmeldingen') sse(W[0]); });
  ctx.op('gebeurtenis', g => { if ((g || {}).bron === 'taak') sse(W[1]); });
  ctx.opruimen.push(() => W.forEach(w => clearTimeout(tm[w])));

  // ------------------------------------------------------------ een tabblad: filterbalk, samenvatting, grafiek, tabel, detail
  function maak(w) {
    const a = w === W[0], p0 = P[w] || {};
    const S = { periode: PER[p0.periode] && p0.periode !== 'eigen' ? p0.periode : '24u', vanaf: null, tot: null, van: '', naar: '', gebruiker: '', poort: '',
      resultaat: '', dienst: '', actie: '', richting: '', bron: p0.bron || (a ? '' : 'fw'), groep: p0.groep || '', sort: p0.sort || '', asc: !!p0.asc, vast: {} };
    if (params[0] === w) for (let i = 1; i + 1 < params.length; i += 2) if (LINK.includes(params[i])) S[params[i]] = params[i + 1];
    S.asc = S.asc === true || S.asc === '1';
    if (!PER[S.periode] || S.periode === 'eigen') S.periode = '24u';
    let R = null, rijen = [], loopt = null, wacht = null, laatst = '', tmr = 0, bron = null, mijnSig = sig(w), extra = false, open = false;
    const groepen = () => a ? M.groepen.aanmeldingen : (M.groepen.verbindingen[S.bron] || []);
    const groep = () => groepen().find(g => g.id === S.groep) || groepen()[0] || { id: '', kolommen: [] };
    const dims = g => g.dims || g.kolommen.slice(0, nDims(w, S.bron, g.id)).map(c => c.k);
    const pk = () => S.periode === 'eigen' ? `${S.vanaf}-${S.tot}` : S.periode;
    const pag = () => R && R.pk === pk() ? { vanaf: R.periode.vanaf, tot: R.periode.tot } : null;
    const schoon = () => {           // groep, sortering en vast passen bij de gekozen bron en groepering
      if (!groepen().some(g => g.id === S.groep)) S.groep = (groepen()[0] || {}).id || '';
      const g = groep(), d = dims(g);
      if (S.sort && !g.kolommen.some(c => c.k === S.sort)) { S.sort = ''; S.asc = false; }
      for (const k of Object.keys(S.vast)) if (!d.includes(k)) delete S.vast[k];
    };
    if (a ? S.bron && !(M.logbronnen || []).some(b => b.id === S.bron) : !M.groepen.verbindingen[S.bron]) S.bron = a ? '' : 'fw';
    schoon();
    // de parameters van een lijstvraag en de CSV (toon meer en het detail gaan verder op de vraag van de getoonde lijst: R.p)
    const vraagP = (venster) => {
      const p = { van: S.van, naar: S.naar, groep: S.groep, sort: S.sort, asc: S.sort ? (S.asc ? 1 : 0) : null, bron: S.bron,
        vast: Object.keys(S.vast).length ? JSON.stringify(S.vast) : null };
      const v = venster && pag();         // §17.C6: toon meer en de CSV met het venster van de eerste pagina
      if (v) Object.assign(p, v); else if (S.periode === 'eigen') Object.assign(p, { vanaf: S.vanaf, tot: S.tot }); else p.periode = S.periode;
      return Object.assign(p, a ? { gebruiker: S.gebruiker, resultaat: S.resultaat, dienst: S.dienst }
        : { poort: S.poort, actie: S.bron === 'fw' ? S.actie : null, richting: S.bron === 'internet' ? S.richting : null });
    };

    // -------------------------------------------------------- hoogstens één vraag tegelijk; een wachtende vraag wordt vervangen.
    // Een lijstvraag (een nieuw filter) wint altijd: een detail of 'toon meer' op de oude tabel verdringt haar niet, en terwijl ze loopt
    // of wacht vertrekken die niet (de rij hoort bij een tabel die toch vervangen wordt).
    const lijstBezig = () => (loopt && loopt.soort === 'lijst') || (wacht && wacht.soort === 'lijst');
    const vraag = (soort = 'lijst', extraP, forceer) => new Promise(klaar => {
      if (soort !== 'lijst' && lijstBezig()) { klaar(null); return; }
      if (wacht) wacht.klaar(null);
      wacht = { soort, extraP, forceer, klaar };
      volgende();
    });
    async function volgende() {
      if (loopt || !wacht) return;
      const o = loopt = wacht, l = o.soort === 'lijst';
      wacht = null;
      // §17.C6: toon meer en het detail met het venster van de eerste pagina (vanaf/tot), niet opnieuw 'de laatste 24 u'
      const p = l ? Object.assign(vraagP(), { n: N }) : Object.assign({}, R.p, { periode: null, vanaf: R.periode.vanaf, tot: R.periode.tot }, o.extraP), url = qs(p);
      if (l && url === laatst && !o.forceer) {      // de getoonde lijst hoort al bij deze filters: elke veldfout is achterhaald
        Object.values(fouten).forEach(f => f.replaceChildren()); alg.replaceChildren();
        loopt = null; o.klaar(null); volgende(); return;
      }
      stand.textContent = 'laden…';
      let r = null;
      try {
        r = await lijst(w, p, MS);
        if (wacht && wacht.soort === 'lijst') r = null;   // een nieuwere lijstvraag wacht: dit antwoord weg (de laatste wint)
        else if (o.soort === 'meer') r = erbij(r);
        else if (l) { laatst = url; r = teken(r, p); }
      } catch (e) {                               // het detail toont zijn fout in de kaart zelf, de rest boven de tabel of onder het veld
        r = o.soort === 'detail' && !(wacht && wacht.soort === 'lijst') ? { fout: e } : null;
        if (!r && !wacht) toonFout(e, o.soort);
      }
      stand.textContent = '';
      loopt = null;
      o.klaar(r);
      volgende();
    }
    const nu = (veld, forceer) => { clearTimeout(tmr); tmr = 0; bron = veld; detail.replaceChildren(); open = false; return vraag('lijst', null, forceer); };

    // -------------------------------------------------------- filterbalk
    const fouten = {}, uitleg = {}, alg = h('div');
    // een term is af als de server ze zeker aanvaardt (zoek.py): een lege term laat de server vallen, maar na '!' geeft ze een 400;
    // een poortbereik van laag naar hoog tot 65535; hoogstens 64 tekens; geen Object.hasOwn (pas vanaf Chrome 93 / Safari 15.4)
    const okTerm = (k, t) => {
      const ruw = t.trim(), uit = ruw.startsWith('!'), x = ruw.replace(/^!\s*/, '').toLowerCase();
      if (!x) return !uit;
      if (x.length > 64) return false;
      if (k === 'gebruiker') return true;
      if (k === 'poort') { const m = x.match(/^(\d{1,5})(?:-(\d{1,5}))?$/); return m ? +m[1] <= +(m[2] || m[1]) && +(m[2] || m[1]) <= 65535 : Object.prototype.hasOwnProperty.call(M.poortnamen || {}, x); }
      if (KW.includes(x) || /^(land|ext):([a-z]{2}|\?\?)$|^(fwd|wan|vpn|onbekend):/.test(x)) return true;
      if ((M.netten || []).some(n => [String(n.naam).toLowerCase(), 'vlan:' + String(n.naam).toLowerCase(), n.tag != null ? 'vlan:' + n.tag : null].includes(x))) return true;
      const [ad, m, r] = x.split('/'), v = ad.includes(':');
      if (r != null || (m != null && !(/^\d{1,3}$/.test(m) && +m <= (v ? 128 : 32)))) return false;
      if (v) return v6(ad);
      return (/^\d{1,3}(\.\d{1,3}){3}$/.test(ad) || (m == null && /^\d{1,3}(\.\d{1,3}){0,2}(\.\*?)?$/.test(ad))) && ad.split('.').every(o => o === '' || o === '*' || +o < 256);
    };
    const veld = (k, l, ph) => {
      const inp = h('input.inp', { type: 'search', value: S[k], placeholder: ph, 'aria-label': l, autocomplete: 'off', spellcheck: 'false',
        oninput: () => { S[k] = inp.value.trim(); clearTimeout(tmr); tmr = 0; bron = k;
          const ts = S[k].split(','); if (ts.filter(t => t.trim()).length <= 20 && ts.every(t => okTerm(k, t))) tmr = setTimeout(() => nu(k), 400); },
        onchange: () => { S[k] = inp.value.trim(); nu(k); } });        // Enter of het veld verlaten: altijd vragen
      fouten[k] = klein('', 'var(--err)'); uitleg[k] = klein('');
      return h('label', { style: { flex: '1 1 150px', minWidth: 0 } }, h('.klein-kop', l), inp, uitleg[k], fouten[k]);
    };
    const toonFout = (e, soort) => {
      const doel = soort === 'lijst' && fouten[bron] ? fouten[bron] : alg;
      doel.replaceChildren(e.status === 403 ? callout('mid', h('b', '🔒 '), e.message) : doel === alg ? callout('err', '⚠ ' + e.message) : e.message);
    };
    const opnieuw = (fn) => v => { fn(v); schoon(); bewaar(); balk(); nu(null); };
    const perSel = kies('periode', M.periodes.map(p => [p, PER[p] || p]).concat([['eigen', PER.eigen]]), S.periode, opnieuw(v => {
      const x = pag(); S.periode = v; if (v === 'eigen') { S.vanaf = x ? x.vanaf : null; S.tot = x ? x.tot : null; } }));
    const tijdIn = k => h('input.inp', { type: 'datetime-local', 'aria-label': k === 'vanaf' ? 'vanaf' : 'tot', style: { width: 'auto' },
      onchange: e => { S[k] = e.target.value ? Math.floor(new Date(e.target.value).getTime() / 1000) : null; nu(null); } });
    const vIn = tijdIn('vanaf'), tIn = tijdIn('tot'), eigen = h('span.row', vIn, '–', tIn);
    const chips = h('.row'), selecties = h('span', { style: { display: 'contents' } }), ascKnop = mini('↓', () => { S.sort = S.sort || (R ? R.sort : groep().sort); S.asc = !S.asc; bewaar(); balk(); nu(null); }, 'volgorde omkeren');
    const csvTip = h('div'), csv = h('a.btn.sm.alt', { href: '#', download: '', title: M.csv_alleen_lan ? 'alleen vanaf het eigen netwerk (V5_EXPORT_ALLEEN_LAN=1)' : 'dezelfde filters als de tabel, hoogstens ' + getal(M.csv_max) + ' rijen',
      onclick: e => {
        if (APP) { e.preventDefault(); csvTip.replaceChildren(callout('mid', h('b', '📱 In de app: '), 'de app kan geen bestanden bewaren. Open dit scherm in een browser op het eigen netwerk om de CSV te downloaden.')); return; }
        if (tmr) nu(bron);           // §17.D6: eerst de wachtende vraag, dan de link met wat er nu in de velden staat
        csv.href = csvPad(w, vraagP(true));
      } }, '⬇ CSV');
    function balk() {               // de selects (hangen af van bron en groepering) en de chips van 'vast'; de focus blijft op dezelfde select
      const f = selecties.contains(document.activeElement) ? document.activeElement.getAttribute('aria-label') : null, g = groep(), ks = [...g.kolommen].sort((x, y) => (/ip|doel/.test(y.soort) ? 1 : 0) - (/ip|doel/.test(x.soort) ? 1 : 0));
      perSel.value = S.periode; eigen.style.display = S.periode === 'eigen' ? '' : 'none'; vIn.value = dtl(S.vanaf); tIn.value = dtl(S.tot);
      ascKnop.textContent = S.asc ? '↑' : '↓';
      selecties.replaceChildren(
        a ? [kies('resultaat', [['', 'alle resultaten'], ['ok', 'geslaagd'], ['mislukt', 'mislukt']], S.resultaat, opnieuw(v => { S.resultaat = v; })),
          kies('bron', [['', 'alle bronnen']].concat((M.logbronnen || []).map(b => [b.id, b.naam])), S.bron, opnieuw(v => { S.bron = v; })),
          kies('dienst', [['', 'alle diensten']].concat((M.diensten || []).map(d => [d, d])), S.dienst, opnieuw(v => { S.dienst = v; }))]
          : [kies('bron', ((M.verbindingen || {}).bronnen || []).map(b => [b.id, b.naam]), S.bron, opnieuw(v => { S.bron = v; })),
            S.bron === 'fw' ? kies('actie', [['', 'alles'], ['pass', 'toegelaten'], ['block', 'geblokkeerd']], S.actie, opnieuw(v => { S.actie = v; })) : null,
            S.bron === 'internet' ? kies('richting', [['', 'beide richtingen'], ['uit', 'uitgaand'], ['in', 'inkomend']], S.richting, opnieuw(v => { S.richting = v; })) : null],
        kies('groeperen', groepen().map(x => [x.id, x.naam]), g.id, opnieuw(v => { S.groep = v; S.sort = ''; S.asc = false; })),
        kies('sorteren', ks.map(c => [c.k, '↕ ' + c.l]), S.sort || g.sort, opnieuw(v => { S.sort = v; S.asc = !!(g.kolommen.find(c => c.k === v) || {}).oplopend; })),
        ascKnop, csv);
      if (f) (selecties.querySelector(`[aria-label="${f}"]`) || {}).focus?.();
      chips.replaceChildren(Object.entries(S.vast).map(([k, v]) => h('span.chip', `${k} = ${leeg(v)}`,
        h('button', { type: 'button', 'aria-label': 'vast filter weg: ' + k, onclick: () => { delete S.vast[k]; balk(); nu(null); } }, '×'))));
    }
    const velden = h('.row', { style: { alignItems: 'flex-start' } }, veld('van', 'Van', 'IP, net, VLAN, toestel, intern …'),
      veld('naar', a ? 'Naar (machine)' : 'Naar', 'IP, net, VLAN, toestel, firewall …'),
      a ? veld('gebruiker', 'Gebruiker', 'naam of een deel, ! sluit uit') : veld('poort', 'Poort', '22, 8000-8100, ssh …'));

    // -------------------------------------------------------- antwoord: samenvatting, grafiek, waarschuwingen, tabel
    const kopEl = h('div'), stand = h('span.muted'), samen = h('p', { style: { margin: '10px 0 4px' } }), graf = h('div'), waar = h('div'),
      tabEl = h('div', { dataset: { ipa: 'lijst' } }), detail = h('div', { dataset: { ipa: 'detail' } }), nieuwKnop = h('span');
    const ipCel = (r, c) => {
      const v = r[c.k], x = s => r[c.k + '_' + s], ip = c.ip ? r[c.ip] : null, info = [x('naam'), x('vlan'), x('land'), x('asn')].filter(Boolean);
      return v == null || v === '' ? null : h('span', v, ip && ip !== v ? klein(ip) : null, info.length ? klein(info.join(' · ')) : null,
        (x('vlag') || []).map(f => tag(VLAG[f.split(':')[0]] ? VLAG[f.split(':')[0]] + (f.includes(':') ? ' ' + f.split(':')[1] : '') : f, 'warn')));
    };
    const cel = c => r => {
      const v = r[c.k];
      if (c.soort === 'ip' || c.soort === 'doel') return ipCel(r, c);
      if (v == null || v === '') return null;
      if (c.soort === 'tijd') return dagTijd(v);
      if (c.soort === 'bytes') return bytes(v);
      if (c.soort === 'getal') return c.k === 'poort' || c.k === 'asn' ? String(v) : getal(v);
      if (Array.isArray(v)) return v.join(', ');
      return c.k === 'resultaat' || c.k === 'actie' ? tag(v === 'block' ? 'geblokkeerd' : v === 'pass' ? 'toegelaten' : v, v === 'ok' || v === 'pass' ? 'ok' : 'warn') : String(v);
    };
    const kolommen = ks => ks.map(c => ({ k: c.k, l: c.l, title: c.title, r: c.r, oplopend: c.oplopend, wrap: c.soort === 'lijst' || c.k === 'voorbeeld', f: cel(c) }));
    function samenvatting(r) {
      const s = r.samenvatting, p = r.periode || {}, t = `${dagTijd(p.vanaf)} – ${dagTijd(p.tot)}`;
      const n = r.totaal == null ? 'meer dan ' + getal(rijen.length) : getal(r.totaal);    // §17.D8
      if (!s) return [`${n} rijen · ${t}`];
      const tekst = a ? `${getal(s.n)} aanmeldingen, ${getal(s.mislukt)} mislukt, van ${getal(s.bronnen)} adressen naar ${getal(s.doelen)} machines`
        : S.bron === 'fw' ? `${getal(s.n)} logregels, ${getal(s.toegelaten)} toegelaten, ${getal(s.geblokkeerd)} geblokkeerd, van ${getal(s.bronnen)} adressen naar ${getal(s.bestemmingen)} bestemmingen`
          : s.tekst || `${getal(s.rijen)} rijen`;
      const bij = a ? [s.onbekend ? `${getal(s.onbekend)} zonder adres (?)` : '', s.meer_namen ? `${getal(s.meer_namen)} onder '(meer namen)'` : '',
        s.meer_adressen ? `${getal(s.meer_adressen)} onder '(meer adressen)'` : ''].filter(Boolean) : [];
      return [h('b', tekst), ` · ${t} · ${n} rijen`, bij.length ? klein(bij.join(' · ')) : null];
    }
    function grafiek(G) {           // gestapelde balkjes (a onderaan, b erboven); klik = die periode (vanaf = t, tot = t_eind)
      if (!G) return null;
      const pt = G.punten || [];
      if (!pt.length) return G.reden ? klein('Grafiek: ' + G.reden) : null;
      const Wd = 600, H = 70, mx = Math.max(1, ...pt.map(p => p.a + p.b)), bw = Wd / pt.length, lb = G.labels || {};
      return h('div', svg('svg', { class: 'chart', viewBox: `0 0 ${Wd} ${H}`, role: 'img', 'aria-label': `${lb.a} en ${lb.b} per ${G.stap}`, preserveAspectRatio: 'none', style: 'width:100%;height:70px' },
        pt.map((p, i) => {
          const ha = p.a / mx * H, hb = p.b / mx * H;
          return svg('g', { class: 'balk', style: 'cursor:pointer', onclick: () => { S.periode = 'eigen'; S.vanaf = p.t; S.tot = p.t_eind; balk(); nu(null); } },
            svg('title', null, `${dagTijd(p.t)}: ${getal(p.a)} ${lb.a}, ${getal(p.b)} ${lb.b}`), svg('rect', { x: i * bw, y: 0, width: bw, height: H, fill: 'transparent' }),
            ha ? svg('rect', { x: i * bw + 1, y: H - ha, width: Math.max(1, bw - 2), height: ha, fill: 'var(--ok)' }) : null,
            hb ? svg('rect', { x: i * bw + 1, y: H - ha - hb, width: Math.max(1, bw - 2), height: hb, fill: 'var(--err)' }) : null);
        })), h('.legend', h('span', h('i', { style: { background: 'var(--ok)' } }), lb.a), h('span', h('i', { style: { background: 'var(--err)' } }), lb.b),
        h('span.muted', 'klik op een balk voor ' + (G.stap === 'dag' ? 'die dag' : 'dat uur'))));
    }
    const sleutel = r => JSON.stringify(dims(groep()).map(k => r[k]));
    function erbij(r) {             // toon meer: toevoegen, ontdubbeld op de dimensies (het venster schuift niet: vanaf/tot van pagina 1)
      const gezien = new Set(rijen.map(sleutel));
      rijen = rijen.concat(r.rijen.filter(x => !gezien.has(sleutel(x))));
      R.meer = r.meer; if (r.totaal != null) R.totaal = r.totaal; extra = true;
      return rijen;
    }
    function teken(r, p) {
      R = r; R.pk = pk(); R.p = p; rijen = r.rijen || []; extra = false; mijnSig = sig(w); nieuwKnop.replaceChildren();
      Object.values(fouten).forEach(f => f.replaceChildren()); alg.replaceChildren();
      for (const k in uitleg) uitleg[k].textContent = (r.uitleg || {})[k] ? '→ ' + r.uitleg[k] : '';
      samen.replaceChildren(...samenvatting(r));
      if (r.grafiek !== undefined) graf.replaceChildren(grafiek(r.grafiek));
      const alt = r.alternatief;
      waar.replaceChildren((r.waarschuwingen || []).length || alt ? callout('mid', { style: { margin: '8px 0' } }, (r.waarschuwingen || []).map(x => h('div', x)),
        alt ? mini('→ toon het in Internet (inkomend)', () => { S.bron = alt.bron; S.richting = alt.richting; S.naar = alt.naar || S.naar; velden.querySelectorAll('input')[1].value = S.naar; schoon(); balk(); nu(null); }) : null) : null);
      tabEl.replaceChildren(table(kolommen(r.kolommen), rijen, { sort: r.sort, asc: r.asc, label: a ? 'aanmeldingen' : 'verbindingen', ga: rij => toonDetail(rij),
        leeg: a ? (M.aanmeldingen && M.aanmeldingen.rijen === 0 ? 'Nog geen aanmeldingen verzameld.' : 'Geen aanmeldingen met deze filters in deze periode.') : 'Geen verbindingen met deze filters in deze periode.',
        server: { sort: (k, asc) => { S.sort = k; S.asc = asc; bewaar(); balk(); nu(null); }, meer: () => vraag('meer', { n: N, offset: rijen.length, grafiek: 0 }),
          totaal: () => R.totaal, heeftMeer: () => !!R.meer } }));
      return r;
    }
    // -------------------------------------------------------- detail van een rij: dezelfde lijst met vast + groep geen/verbinding
    async function toonDetail(rij) {
      if (tmr) { nu(bron); return; }   // een getypt filter wacht nog: eerst de nieuwe lijst (de rij hoort bij de oude)
      if (lijstBezig()) return;
      const g = groep(), d = dims(g), vast = Object.assign({}, S.vast), uurtabel = a || S.bron === 'fw';
      d.forEach(k => { vast[k] = rij[k]; });
      const ips = g.kolommen.filter(c => d.includes(c.k) && (c.soort === 'ip' || c.ip)).map(c => rij[c.ip || c.k]).filter(x => x && (/^[\d.]+$/.test(x) || v6(x)));
      const ander = W[1 - W.indexOf(w)], ip = ips[0];
      open = true;
      const kop = h('.row', h('b', 'Detail'), d.map(k => tag(`${k} = ${leeg(rij[k])}`)), h('span', { style: { flex: 1 } }),
        mini('filter hierop', () => { S.vast = {}; d.forEach(k => { S.vast[k] = rij[k]; }); balk(); nu(null); }), mini('✕', () => { detail.replaceChildren(); open = false; }, 'detail sluiten'));
      const links = h('.row', { style: { margin: '6px 0' } }, ips.filter(isIntern).map(x => h('a.mini', { href: '#toestel/' + x }, '🖥️ ' + x)),
        ip ? mini(a ? `🔗 verbindingen van ${ip}` : `🔑 aanmeldingen van ${ip}`, () => { V[ander] || (V[ander] = maak(ander)); V[ander].zet('van', ip); t.kies(ander); }) : null);
      // de kaart staat onder de hele lijst: in beeld schuiven en de focus erop (anders lijkt een tik op een rij niets te doen)
      const inhoud = h('div', h('p.muted', 'laden…')), vak = h('.card', { tabindex: -1, role: 'region', 'aria-label': 'Detail', style: { marginTop: '12px' } }, h('.body', kop, links, inhoud));
      detail.replaceChildren(vak);
      vak.focus({ preventScroll: true }); vak.scrollIntoView({ block: 'start', behavior: 'smooth' });
      const r = await vraag('detail', { groep: uurtabel ? 'geen' : 'verbinding', vast: JSON.stringify(vast), sort: null, asc: null, n: N, grafiek: 0 });
      if (!open || !vak.isConnected) return;
      if (!r || r.fout) {                  // mislukt (of verdrongen): de fout in de kaart, niet ver erboven
        inhoud.replaceChildren(!r ? klein('niet geladen') : r.fout.status === 403 ? callout('mid', h('b', '🔒 '), r.fout.message) : callout('err', '⚠ ' + r.fout.message));
        return;
      }
      const som = r.samenvatting ? r.samenvatting.n : r.rijen.reduce((s, x) => s + (x.n || 0), 0);
      inhoud.replaceChildren(h('p.muted', { dataset: { som: String(som) } }, `samen ${getal(som)} ${a ? 'pogingen' : S.bron === 'fw' ? 'logregels' : 'metingen'} in ${getal(r.totaal)} rij(en)`
        + (uurtabel ? ', per uur' : ' (geen uurverdeling: de statetabel bewaart alleen eerst en laatst)')),
        table(kolommen(r.kolommen), r.rijen, { sort: r.sort, asc: r.asc, label: 'detail', leeg: 'Niets in deze periode.' }));
    }

    // -------------------------------------------------------- de kop van het tabblad: de stand van de bronnen (meta)
    function kop() {
      const A = M.aanmeldingen || {}, B = A.bronnen || [], fw = ((M.verbindingen || {}).bronnen || []).find(b => b.id === 'fw') || {};
      const st = b => ST[b.status] || [b.status || '—', '', 'off'];
      const mf = (M.fouten || []).filter(f => f.startsWith(a ? 'aanmeldingen' : 'verbindingen'));
      kopEl.replaceChildren(mf.length ? callout('err', { style: { margin: '6px 0' } }, `⚠ De stand van de bronnen kon niet gelezen worden (${mf.join(', ')}); de tabel hieronder is wel actueel.`) : null, a ? [
        A.actief === false ? callout('mid', 'Aanmeldingen verzamelen staat uit (V5_AANM=0 in /etc/aiverslag.env).')
          : M.aanmeldingen && !A.rijen ? callout('mid', h('b', 'Nog geen aanmeldingen verzameld. '), `De eerste ronde loopt binnen ${A.interval_min || 10} minuten na de installatie; hieronder per bron hoe ver ze staat.`) : null,
        h('.row', { style: { margin: '8px 0' } }, B.map(b => h('span.chip', { title: (b.ts ? 'gelezen ' + rel(b.ts) : 'nog niet gelezen') + (b.fout ? ' · ' + b.fout : '') },
          dot(st(b)[2]), b.naam, tag(st(b)[0], st(b)[1])))),
        B.filter(b => (b.status === 'fout' || b.status === 'recht') && (b.tip || b.fout)).map(b => callout('mid', { style: { margin: '6px 0' } }, h('b', `${b.naam}: `), b.tip || '', b.fout ? klein(b.fout) : null)),
        B.filter(b => b.afgekapt).map(b => callout('mid', { style: { margin: '6px 0' } }, `${b.naam}: de laatste ronde las niet alles (${typeof b.afgekapt === 'string' ? b.afgekapt : 'afgekapt'}); de volgende ronde gaat verder.`)),
        (A.notities || []).length ? h('ul.muted', { style: { margin: '4px 0', paddingLeft: '18px', fontSize: '12px' } }, A.notities.map(x => h('li', x))) : null]
        : [fw.afgekapt ? callout('mid', { style: { margin: '6px 0' } }, `Het firewall-log werd afgekapt${fw.afgekapt_n ? ` (${getal(fw.afgekapt_n)} regels niet gelezen)` : ''}: de tellingen zijn een ondergrens.`) : null,
          fw.toegelaten_gelogd === false ? klein('Het firewall-log bevat de laatste 24 u alleen geblokkeerd verkeer: zet "Log" aan op de pass-regels om ook toegelaten verbindingen te zien.') : null]);
    }
    // -------------------------------------------------------- live: alleen als niemand er iets mee doet, anders een knop
    const nieuw = s => {
      if (s === mijnSig) return;
      if (huidig === w && !extra && !open && S.periode !== 'eigen' && !bezig() && !loopt) { mijnSig = s; nu(null, true); return; }
      nieuwKnop.replaceChildren(mini('↻ nieuwe gegevens', () => { mijnSig = s; nu(null, true); }));
    };
    const zet = (k, v) => { S[k] = v; S.vast = {}; const i = { van: 0, naar: 1 }[k]; if (i != null) velden.querySelectorAll('input')[i].value = v; balk(); nu(k); };
    kop(); balk();
    const el = h('div', kopEl, velden, h('.row', { style: { margin: '8px 0' } }, perSel, eigen, selecties), chips, csvTip, alg,
      h('.row', samen, h('span', { style: { flex: 1 } }), nieuwKnop, stand), graf, waar, tabEl, detail);
    const eerste = nu(null);
    return { S, el, kop, nieuw, zet, eerste, sig: () => mijnSig };
  }

  const toon = w => {
    huidig = w;
    if (!V[w]) V[w] = maak(w); else V[w].nieuw(sig(w));
    return V[w].eerste.then(() => V[w].el);
  };
  V[huidig] = maak(huidig);
  await V[huidig].eerste;
  const t = tabs(W.map(w => [w, w === W[0] ? '🔑 Aanmeldingen' : '🔗 Verbindingen', () => toon(w)]), huidig, k => { huidig = k; bewaar(); });
  wortel = h('div', hd(titel, 'Aanmeldingen en verbindingen per IP-adres: hoeveel, wanneer, naar welke machine. Filter op een adres, net, VLAN of '
    + 'toestel, sorteer op de server en neem dezelfde selectie mee als CSV. Alleen lezen.'), t);
  return wortel;
}
