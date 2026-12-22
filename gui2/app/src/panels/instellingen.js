// panels/instellingen.js — 🎛️ Instellingen. Tabblad Server (ext47): alle instellingen van /etc/aiverslag.env met type, standaard en
// uitleg, de waarde die geldt en waar ze vandaan komt (bestand · omgeving · bijsturing · standaard), en de controle van het bestand
// (fouten die de analyse of de webdienst doen falen, schakelaars die alleen 1 kennen, onbekende sleutels …). ALLEEN LEZEN: de
// server instellen gebeurt in het bestand zelf (de commando's staan erbij). Geheime waarden komen
// hier nooit binnen — alleen "ingesteld". Tabblad Deze browser: thema, effecten, startpaneel en het alarm op dit toestel.
import { h } from '../core/dom.js';
import { get, post, vergeet } from '../core/api.js';
import { rel } from '../core/fmt.js';
import { card, hd, tag, callout, fout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { toast } from '../ui/toast.js';
import * as prefs from '../core/prefs.js';
import * as fx from '../core/fx.js';
import { speelAlarm, stopAlarm, toonVoorbeeld } from '../ui/alarm.js';
import { GROEPEN } from './index.js';

export const titel = 'Instellingen';

const BRON = { bestand: ['bestand', 'acc'], omgeving: ['omgeving', 'mid'], bijsturing: ['bijsturing', 'ai'], standaard: ['standaard', ''] };
const NIV = { fout: ['✗', 'hoog', 'warn'], waarschuwing: ['!', 'midden', 'mid'], info: ['·', 'info', ''] };
const LEZING = { V: 'verplicht', L: 'leeg = de analyse en de webdienst starten niet', F: 'ongeldig = de analyse en de webdienst starten niet',
  f: 'ongeldig = fout zodra het gebruikt wordt', I: 'alleen gehele getallen', 1: 'alleen 1 = aan', 0: 'alleen 0 = uit', A: '0/nee/uit/false/off = uit',
  M: 'de webdienst leest dit bij het opstarten' };
const kopieer = (tekst, wat = 'Gekopieerd') => navigator.clipboard?.writeText(tekst).then(() => toast(wat, 'ok'), () => toast('Kopiëren lukte niet', 'err'));

function keuze(label, uitleg, k, opties, na) {
  const huidig = prefs.lees(k);
  const naam = 'pref-' + k;
  return h('fieldset.pref', h('legend', label), uitleg ? h('p.muted', uitleg) : null,
    h('.row', { role: 'radiogroup', 'aria-label': label }, opties.map(([v, l]) => h('label.optie.klein', h('input', { type: 'radio', name: naam, value: v, checked: String(huidig) === String(v),
      onchange: () => { prefs.zet(k, v); na?.(v); toast(label + ': ' + l, 'ok'); } }), h('span', l)))));
}
function schakel(label, uitleg, k, na) {
  const aan = !!prefs.lees(k);
  const cb = h('input', { type: 'checkbox', checked: aan, onchange: () => { prefs.zet(k, cb.checked); na?.(cb.checked); toast(label + ': ' + (cb.checked ? 'aan' : 'uit'), 'ok'); } });
  return h('label.optie', cb, h('span', label, uitleg ? h('small', uitleg) : null));
}

// ------------------------------------------------------------------ tabblad Deze browser (zoals vóór ext47)
function browser() {
  const panelen = GROEPEN.flatMap(([g, l]) => l.map(([id, ic, n]) => [id, `${ic} ${n}`, g]));
  const start = h('select.inp', { 'aria-label': 'Startpaneel', onchange: e => { prefs.zet('start', e.target.value); toast('Startpaneel: ' + e.target.selectedOptions[0].textContent, 'ok'); } },
    panelen.map(([id, n]) => h('option', { value: id, selected: (prefs.lees('start') || 'soc') === id }, n)));
  const vol = h('input', { type: 'range', min: 0, max: 1, step: .05, value: prefs.lees('volume') ?? .7, 'aria-label': 'Volume', oninput: e => prefs.zet('volume', +e.target.value) });
  return h('.grid',
    card('weergave', h('div',
      keuze('Thema', 'Hetzelfde terminal-thema in donker of licht; "automatisch" volgt je systeem.', 'thema', [['donker', '🌙 donker'], ['licht', '☀️ licht'], ['auto', '🌓 automatisch']], () => fx.ververs()),
      keuze('Effecten', 'Sterrenveld, bliksem en vonken bij acties. Staat altijd uit als je systeem "minder beweging" vraagt.', 'effecten', [['aan', '✨ aan'], ['uit', 'uit']], () => fx.ververs()),
      keuze('Dichtheid', null, 'dichtheid', [['compact', 'compact'], ['ruim', 'ruim (groter)']]),
      h('fieldset.pref', h('legend', 'Startpaneel'), h('p.muted', 'Wat je ziet als je de pagina opent zonder link.'), start),
      schakel('Live-stroom standaard open', 'Op brede schermen (≥ 1440 px) staat rechts de stroom met gebeurtenissen.', 'feed')), { cls: 's6' }),
    card('noodmeldingen op dit toestel', h('div',
      h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, 'Deze instellingen gelden alleen voor deze browser op dit toestel. Pushmeldingen en de regels stel je in bij 🔔 Meldingen.'),
      schakel('Popup tonen bij een noodmelding', 'zolang deze pagina open staat', 'popup'),
      schakel('Alarmgeluid afspelen', 'browsers spelen pas geluid af na de eerste klik op de pagina', 'geluid_aan'),
      keuze('Soort geluid', null, 'geluidSoort', [['sirene', 'sirene'], ['piep', 'piep'], ['gong', 'gong']]),
      h('fieldset.pref', h('legend', 'Volume'), vol),
      h('.row', { style: { marginTop: '10px' } }, h('button.mini', { type: 'button', onclick: () => { speelAlarm(3); } }, '▶ Geluid 3 s'), h('button.mini', { type: 'button', onclick: stopAlarm }, '🔇 Stop'),
        h('button.mini', { type: 'button', onclick: toonVoorbeeld }, 'Voorbeeld popup + geluid'))), { cls: 's6' }),
    card('in de interface beheerd', h('div',
      h('p', { style: { margin: '0 0 8px', fontSize: '12.5px' } }, 'Naast /etc/aiverslag.env (tabblad Server) beheer je dit in de panelen zelf:'),
      h('ul.lst', [['#meldingen', '🔔 Meldingen', 'niveau, regels, vertrouwde verbindingen, pushmeldingen per toestel, app koppelen'],
        ['#vlan', '🧱 VLAN-beleid', 'wat welk netwerk mag, met controle'], ['#quarantaine', '🚧 Quarantaine', 'alias en zwevende regels instellen'],
        ['#valstrik', '🪤 Valstrik', 'lokaas-adressen en uitzonderingen'], ['#aliassen', '🏷️ Aliassen', 'namen voor IP\'s, subnetten en MAC\'s'],
        ['#kennis', '📚 Kennis', 'eigen infrastructuur en vakkennis voor de AI'], ['#normaal', '🧠 Normaal / geleerd', 'wat het verslag als normaal leerde'],
        ['#voorstellen', '🧭 Voorstellen', 'bijsturing van drempels en gewichten (geversioneerd)'], ['#netwerk/instellen', '📶 Netwerk / AP', 'pauze, pin van de controller, breaker'],
        ['#updates', '🔄 Updates', 'huidige en nieuwe versie, changelog, zelf bijwerken met live logboek, ClusterForge'],
        ['#crash', '🐞 Crashrapporten', 'fouten bijhouden (aan/uit), exporteren en een bug melden op GitHub']]
        .map(([href, t, u]) => h('li.click', { onclick: () => { location.hash = href; } }, h('.g', h('b', h('a', { href }, t)), h('span', u)))))), { cls: 's12' }));
}

// ------------------------------------------------------------------ tabblad Uiterlijk
const KLEUREN = [['#9fd0ff', 'blauw'], ['#2dd4bf', 'turkoois'], ['#4ade80', 'groen'], ['#facc15', 'geel'], ['#fb923c', 'oranje'], ['#f87171', 'rood'], ['#f472b6', 'roze'], ['#a78bfa', 'paars']];
const themaKeuze = () => keuze('Licht of donker', 'Geldt voor deze browser; "automatisch" volgt je systeem.', 'thema', [['donker', '🌙 donker'], ['licht', '☀️ licht'], ['auto', '🌓 automatisch']], () => fx.ververs());

/** Verkleint een afbeelding in de browser tot ze klein genoeg is om te bewaren; geeft base64 terug. */
async function verklein(bestand, zijde, maximum, soorten) {
  let beeld;
  try { beeld = await createImageBitmap(bestand); } catch { throw new Error('Deze afbeelding kan de browser niet lezen: kies PNG, JPEG of WebP.'); }
  const cv = document.createElement('canvas');
  for (let z = zijde; z >= 64; z = Math.round(z * .75)) {
    const f = Math.min(1, z / Math.max(beeld.width, beeld.height));
    cv.width = Math.max(1, Math.round(beeld.width * f)); cv.height = Math.max(1, Math.round(beeld.height * f));
    cv.getContext('2d').drawImage(beeld, 0, 0, cv.width, cv.height);
    for (const [soort, kwaliteit] of soorten) {
      const blob = await new Promise(ok => cv.toBlob(ok, soort, kwaliteit));
      if (!blob || blob.type !== soort || blob.size > maximum) continue;
      const url = await new Promise(ok => { const l = new FileReader(); l.onload = () => ok(l.result); l.readAsDataURL(blob); });
      return url.slice(url.indexOf(',') + 1);
    }
  }
  throw new Error('Deze afbeelding is te groot.');
}

async function uiterlijk() {
  let U;
  try { U = await get('/api/inzicht/uiterlijk', { vers: true }); } catch (e) { return fout(e, () => location.reload()); }
  const wortel = h('.grid');
  const bewaar = async (wijziging, wat) => {
    try { U = await post('/api/inzicht/uiterlijk/zet', wijziging); } catch (e) { toast(e.message, 'err'); teken(); return; }
    // de nieuwe stijl naast de oude laden en dan pas wisselen: geen flits
    const oud = document.getElementById('eigen-stijl'), nieuw = oud.cloneNode();
    nieuw.href = '/api/inzicht/uiterlijk/stijl.css?' + Date.now();
    nieuw.onload = nieuw.onerror = () => oud.remove();
    oud.after(nieuw);
    toast(wat, 'ok');
    teken();
  };
  const kies = (label, naam, ...maat) => {
    const inp = h('input', { type: 'file', accept: 'image/png,image/jpeg,image/webp', hidden: true, onchange: async () => {
      const f = inp.files[0];
      if (!f) return;
      try { await bewaar({ [naam]: await verklein(f, ...maat), ...(naam === 'achtergrond' ? { achtergrond_aan: true } : {}) }, 'Bewaard'); } catch (e) { toast(e.message, 'err'); }
    } });
    return [inp, h('button.mini', { type: 'button', onclick: () => inp.click() }, label)];
  };
  const voorbeeld = (naam, stijl) => U[naam] ? h('img', { src: `/api/inzicht/uiterlijk/${naam}?v=${U[naam]}`, alt: '', style: { display: 'block', marginBottom: '8px', borderRadius: '8px', ...stijl } }) : null;
  function teken() {
    const kleur = h('input', { type: 'color', value: U.accent || '#9fd0ff', 'aria-label': 'Eigen kleur kiezen', style: { width: '56px', height: '32px', padding: 0, border: 0, background: 'none', cursor: 'pointer' },
      onchange: e => bewaar({ accent: e.target.value }, 'Kleur bewaard') });
    const aan = h('input', { type: 'checkbox', checked: U.achtergrond_aan && !!U.achtergrond, disabled: !U.achtergrond, onchange: () => bewaar({ achtergrond_aan: aan.checked }, aan.checked ? 'Achtergrond aan' : 'Achtergrond uit') });
    const dek = h('input', { type: 'range', min: 0, max: 95, step: 5, value: U.dekking, 'aria-label': 'Achtergrond dimmen', onchange: e => bewaar({ dekking: +e.target.value }, 'Bewaard') });
    wortel.replaceChildren(
      card('kleur en thema', h('div',
        themaKeuze(),
        h('fieldset.pref', h('legend', 'Accentkleur'), h('p.muted', 'De kleur van links, knoppen en de actieve pagina. Ze wordt per thema wat lichter of donkerder gemaakt als ze anders slecht leesbaar is.'),
          h('.row', { style: { gap: '8px', flexWrap: 'wrap', alignItems: 'center' } },
            KLEUREN.map(([k, n]) => h('button', { type: 'button', title: n, 'aria-label': n, 'aria-pressed': String(U.accent === k), onclick: () => bewaar({ accent: k }, 'Kleur bewaard'),
              style: { width: '28px', height: '28px', borderRadius: '50%', cursor: 'pointer', background: k, border: U.accent === k ? '3px solid var(--text-h)' : '1px solid var(--line-h)' } })),
            h('label.row', { style: { gap: '6px', alignItems: 'center' } }, kleur, h('span', 'Eigen kleur')),
            U.accent ? h('button.mini', { type: 'button', onclick: () => bewaar({ accent: null }, 'Standaardkleur') }, 'Standaardkleur') : null))), { cls: 's6' }),
      card('achtergrond', h('div',
        h('p.muted', { style: { margin: '0 0 8px' } }, 'Een eigen afbeelding achter alle pagina\'s. Uit: de achtergrond van het thema; je afbeelding blijft bewaard.'),
        voorbeeld('achtergrond', { width: '100%', maxHeight: '140px', objectFit: 'cover' }),
        h('label.optie', aan, h('span', 'Eigen achtergrond tonen')),
        U.achtergrond && U.achtergrond_aan ? h('fieldset.pref', h('legend', 'Dimmen'), h('p.muted', 'Hoger = rustiger en beter leesbaar.'), dek) : null,
        h('.row', { style: { gap: '8px', marginTop: '8px' } }, kies(U.achtergrond ? 'Andere afbeelding' : 'Afbeelding kiezen', 'achtergrond', 2560, 1_150_000, [['image/webp', .82], ['image/jpeg', .8]]),
          U.achtergrond ? h('button.mini', { type: 'button', onclick: () => bewaar({ achtergrond: null, achtergrond_aan: false }, 'Achtergrond verwijderd') }, 'Verwijderen') : null)), { cls: 's6' }),
      card('logo', h('div',
        h('p.muted', { style: { margin: '0 0 8px' } }, 'Komt linksboven, naast de naam. Het liefst vierkant met een doorzichtige achtergrond.'),
        voorbeeld('logo', { width: '64px', height: '64px', objectFit: 'contain' }),
        h('.row', { style: { gap: '8px' } }, kies(U.logo ? 'Ander logo' : 'Logo kiezen', 'logo', 256, 290_000, [['image/png'], ['image/webp', .9]]),
          U.logo ? h('button.mini', { type: 'button', onclick: () => bewaar({ logo: null }, 'Logo verwijderd') }, 'Verwijderen') : null)), { cls: 's6' }));
  }
  teken();
  return h('div', h('p.muted', { style: { margin: '0 0 10px' } }, 'Kleur, achtergrond en logo gelden voor iedereen die deze LabSentry opent.'), wortel);
}

// ------------------------------------------------------------------ tabblad Server
/** Een letterlijke waarde uit het bestand (lezen, uit …): die wordt niet vertaald; een omschrijving (<tijdzone van het systeem>) wel. */
const waarde = t => /^<.* .*>$/.test(t) ? h('span', t) : h('span', { 'data-geen-vertaling': '' }, t);
function waardeVan(o) {
  if (o.geheim) return h('span', { title: 'geheim: de waarde komt nooit in de webinterface' }, o.ingesteld ? '🔒 ingesteld' : '🔒 niet ingesteld');
  if (o.gevoelig) return h('span', { title: 'gevoelig (gebruikersnamen, id\'s, uitzonderingen van de detecties): niet getoond in de webinterface' },
    o.ingesteld ? `🔐 ingesteld${o.aantal > 1 ? ' (' + o.aantal + ' waarden)' : ''} · niet getoond` : '🔐 niet ingesteld');
  if (o.bron === 'standaard') return o.standaard ? h('span.muted', h('span', 'standaard:'), ' ', waarde(o.standaard)) : h('span.muted', '— (niet ingesteld)');
  return o.waarde === '' ? h('span.muted', '(leeg)') : h('code', { style: { overflowWrap: 'anywhere' } }, o.waarde);
}

function optieRij(o, groepNaam) {
  const m = o.meldingen || [];
  const ergst = m.some(x => x[0] === 'fout') ? 'hoog' : m.some(x => x[0] === 'waarschuwing') ? 'midden' : o.bron !== 'standaard' ? 'info' : '';
  const [bl, bc] = BRON[o.bron] || [o.bron, ''];
  const typ = o.type + (o.eenheid ? ' · ' + o.eenheid : '');
  const meer = [];
  if (o.keuzes?.length) meer.push(['keuzes', waarde(o.keuzes.join(' · '))]);
  if (o.bereik) meer.push(['bereik', `${o.bereik[0] ?? '…'} – ${o.bereik[1] ?? '…'}`]);
  if (o.bijsturing) meer.push(['bijsturing', `een bijsturing mag dit tussen ${o.bijsturing[0]} en ${o.bijsturing[1]} zetten`]);
  if (o.lezing) meer.push(['hoe gelezen', [...o.lezing].map(c => LEZING[c]).filter(Boolean).join(' · ')]);
  if (o.waar?.length) meer.push(['gelezen in', waarde(o.waar.join(', '))]);
  if (o.regel) meer.push(['regel', String(o.regel) + ' in het bestand']);
  if (o.standaard && o.bron !== 'standaard') meer.push(['standaard', waarde(o.standaard)]);
  // de regel om te plakken: nooit iets verborgen of gemaskeerd (geheim, gevoelig, «…» of ***): dan alleen NAAM=
  const verborgen = o.geheim || o.gevoelig || /«|\*\*\*|…/.test(o.waarde ?? '');
  const regel = o.naam.endsWith('*') ? null : `${o.naam}=${verborgen ? '' : (o.waarde ?? (o.standaard && !o.standaard.startsWith('<') ? o.standaard : ''))}`;
  return h('.item.opt', { class: ergst, id: 'opt-' + o.naam, 'data-naam': o.naam },
    h('.row', { style: { gap: '6px' } },
      h('code.opt-naam', o.naam), h('span.sp'), tag(bl, bc), o.nieuw ? tag('na herstart', 'mid') : null, o.intern ? tag('intern', '') : null, o.extern ? tag('systeem', '') : null,
      h('small.muted', typ)),
    h('.opt-w', waardeVan(o)),
    h('p.opt-u', o.uitleg),
    m.length ? h('ul.opt-m', m.map(([niv, t]) => h('li', { class: (NIV[niv] || [])[2] || '' }, (NIV[niv] || ['?'])[0] + ' ' + t))) : null,
    h('details.opt-d', h('summary', 'meer'), h('dl.kv', meer.flatMap(([a, b]) => [h('dt', a), h('dd', b)])),
      regel ? h('.row', { style: { marginTop: '6px' } }, h('button.mini', { type: 'button', onclick: () => kopieer(regel, 'Regel gekopieerd: plak ze in ' + (groepNaam || '/etc/aiverslag.env')) }, '📋 Kopieer de regel')) : null));
}

async function server() {
  let O;
  try { O = await get('/api/inzicht/instellingen', { vers: true, timeout: 45000 }); }
  catch (e) { return fout(e, () => { vergeet(); location.reload(); }); }
  const B = O.bestand || {}, T = O.tellers || {};
  const groepNaam = Object.fromEntries((O.groepen || []).map(([g, l]) => [g, l]));
  const zoek = h('input.inp', { type: 'search', placeholder: 'zoek op naam, uitleg of waarde (bv. HUNT, model, pcap)…', 'aria-label': 'Zoek een instelling' });
  const groepKeuze = h('select.inp', { 'aria-label': 'Groep', style: { maxWidth: '320px' } },
    h('option', { value: '' }, 'alle groepen'), (O.groepen || []).map(([g, l]) => h('option', { value: g }, `${l} (${O.opties.filter(o => o.groep === g).length})`)));
  const alleenIngesteld = h('input', { type: 'checkbox' });
  const alleenMeldingen = h('input', { type: 'checkbox' });
  const toonIntern = h('input', { type: 'checkbox' });
  const lijst = h('div');

  const bevindingen = [];
  for (const o of O.opties) for (const [niv, t] of o.meldingen || []) if (niv !== 'info') bevindingen.push([niv, o.naam, t]);
  for (const x of O.onbekend || []) bevindingen.push(['waarschuwing', x.naam, 'onbekende sleutel (regel ' + (x.regel ?? '?') + ')' + (x.suggestie ? ' — bedoel je ' + x.suggestie + '?' : ' — tikfout of een oude instelling?')]);
  for (const x of O.regelfouten || []) bevindingen.push(['waarschuwing', 'regel ' + x.regel, x.tekst]);
  bevindingen.sort((a, b) => (a[0] === 'fout' ? 0 : 1) - (b[0] === 'fout' ? 0 : 1) || a[1].localeCompare(b[1]));

  function teken() {
    const q = zoek.value.trim().toLowerCase(), g = groepKeuze.value;
    const zicht = O.opties.filter(o => (!g || o.groep === g) && (toonIntern.checked || !o.intern || o.bron !== 'standaard')
      && (!alleenIngesteld.checked || o.bron !== 'standaard') && (!alleenMeldingen.checked || (o.meldingen || []).some(m => m[0] !== 'info'))
      && (!q || o.naam.toLowerCase().includes(q) || (o.uitleg || '').toLowerCase().includes(q) || String(o.waarde ?? '').toLowerCase().includes(q)));
    const per = new Map();
    for (const o of zicht) { if (!per.has(o.groep)) per.set(o.groep, []); per.get(o.groep).push(o); }
    const open = !!(q || g || alleenMeldingen.checked || zicht.length <= 25);
    lijst.replaceChildren(zicht.length ? h('div', [...per.entries()].map(([gr, rij]) => {
      const n = rij.filter(o => o.bron !== 'standaard').length, mf = rij.filter(o => (o.meldingen || []).some(m => m[0] !== 'info')).length;
      return h('details.card.cat', { open: open || mf > 0 },
        h('summary.cat-kop', h('b', groepNaam[gr] || gr), h('span.sp'), mf ? tag(mf + ' te bekijken', 'mid') : null, tag(`${n} ingesteld · ${rij.length}`, n ? 'acc' : '')),
        h('.body', rij.map(o => optieRij(o, B.pad))));
    })) : h('.empty', 'Geen instelling past bij je zoekopdracht.'));
  }
  let wacht;
  zoek.addEventListener('input', () => { clearTimeout(wacht); wacht = setTimeout(teken, 120); });
  [groepKeuze, alleenIngesteld, alleenMeldingen, toonIntern].forEach(x => x.addEventListener('change', teken));
  teken();

  const hoe = O.hoe || {};
  const cmd = (t, wat) => h('.row', { style: { gap: '6px', margin: '4px 0' } }, h('code', { style: { overflowWrap: 'anywhere' } }, t), h('button.mini', { type: 'button', 'aria-label': 'Kopieer: ' + wat, onclick: () => kopieer(t) }, '📋'));
  return h('div',
    h('.grid',
      card('/etc/aiverslag.env', h('div',
        B.leesbaar
          ? h('p', { style: { margin: '0 0 8px' } }, `${B.sleutels} sleutels in het bestand, ${T.ingesteld} van de ${T.totaal} instellingen ingesteld`, B.gewijzigd ? ` · gewijzigd ${rel(B.gewijzigd)}` : '')
          : callout('err', h('b', '⚠ Het bestand is niet te lezen: '), B.fout || '?', ' — de lijst toont dan wat de webdienst zelf kreeg.'),
        h('.row', tag(`${T.fout || 0} fout(en)`, T.fout ? 'warn' : 'ok'), tag(`${T.waarschuwing || 0} waarschuwing(en)`, T.waarschuwing ? 'mid' : 'ok'),
          O.bijsturing ? tag('bijsturing ' + (O.bijsturing.versie || '?') + ': ' + O.bijsturing.sleutels.length + ' drempel(s)', 'ai') : null),
        O.herstart?.length ? callout('mid', { style: { marginTop: '8px' } }, h('b', 'Gewijzigd sinds de webdienst startte: '), O.herstart.slice(0, 8).join(', ') + (O.herstart.length > 8 ? ' …' : ''),
          '. De analyse, de 10-minutentaak en de werker nemen het bij hun volgende start mee; de webdienst pas na een herstart.') : null), { cls: 's6' }),
      card('wijzigen (in het bestand, als root)', h('div',
        h('p.muted', { style: { margin: '0 0 6px', fontSize: '12px' } }, [].concat(hoe.uitleg || []).map(z => h('span', z)).flatMap((z, i) => i ? [' ', z] : [z])),
        cmd(hoe.bewerken || 'sudo nano /etc/aiverslag.env', 'bewerken'), cmd(hoe.controle || '', 'controle'), cmd(hoe.herstart || 'sudo systemctl restart aiverslag-web', 'herstart')), { cls: 's6' }),
      bevindingen.length ? card(`te bekijken (${bevindingen.length})`, h('ul.lst', bevindingen.slice(0, 60).map(([niv, naam, t]) => h('li.click', {
        onclick: () => { zoek.value = naam.startsWith('regel ') ? '' : naam; groepKeuze.value = ''; teken(); document.getElementById('opt-' + naam)?.scrollIntoView({ block: 'center' }); } },
        tag(niv === 'fout' ? 'fout' : 'let op', niv === 'fout' ? 'warn' : 'mid'), h('.g', h('b', naam), h('span', t))))), { cls: 's12' }) : null),
    h('.row', { style: { margin: '12px 0 8px', gap: '10px' } }, h('div', { style: { flex: '1 1 260px' } }, zoek), groepKeuze,
      h('label.optie.klein', alleenIngesteld, h('span', 'alleen ingesteld')), h('label.optie.klein', alleenMeldingen, h('span', 'alleen te bekijken')),
      h('label.optie.klein', toonIntern, h('span', 'ook interne'))),
    lijst);
}

export default async function instellingen(params) {
  const t = tabs([['server', '🖧 Server (/etc/aiverslag.env)', server], ['uiterlijk', '🎨 Uiterlijk', uiterlijk], ['browser', '🖥️ Deze browser', async () => browser()]], ['browser', 'uiterlijk'].includes(params?.[0]) ? params[0] : 'server');
  return h('div',
    hd('Instellingen', 'Alle instellingen van de server met hun uitleg en de controle van /etc/aiverslag.env (alleen lezen: wijzigen gebeurt in het bestand), en de voorkeuren van deze browser.'),
    t);
}
