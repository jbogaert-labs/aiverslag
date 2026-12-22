// panels/configuratie.js — 🗂️ Configuratie (ext56, WhatsUp Gold fase 4): versies van de firewallconfiguratie (config.xml van OPNsense),
// van de Easy Smart-switches en van Omada, het verschil tussen twee versies (bij de firewall met de AI-uitleg van 📜 Wijzigingen) en
// regels ('geen telnet vanaf WAN', 'SSH alleen op het beheer-VLAN', jouw eigen 'moet/mag niet bevatten'). Alleen lezen en bewaren,
// nooit terugzetten; geheimen staan er als «geheim·xxxx» in. Tabbladen: Overzicht · Versies · Regels; #configuratie/versies/<bron>
// opent de versies van die bron. Van buitenaf alleen met de gekoppelde app (de server weigert anders met 403).
// Zuinig geschreven (eigen chunk ≤ 24 kB), zoals prestaties.js; geen ?. (chrome90 schrijft dat lang uit).
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, empty, fout, callout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { ernstTag } from '../ui/inzicht.js';

export const titel = 'Configuratie';
// status van een bron → [tekst, tagklasse, stip]
const ST = { ok: ['ok', 'ok', 'ok'], fout: ['fout', 'warn', 'err'], wacht: ['nog niet gelezen', 'mid', 'mid'], uit: ['uit', '', 'off'],
  'niet ingesteld': ['niet ingesteld', '', 'off'], weg: ['niet meer ingesteld', '', 'off'] };
const SOORT = { opnsense: '🧱 firewall', switch: '🔀 switch', omada: '📶 Omada', alle: 'alle bronnen' };
const ORDE = ['opnsense', 'switch', 'omada', 'alle'], ERNST = { hoog: 3, midden: 2, laag: 1 };
const WAN = 'Alleen via het eigen netwerk of met de app-sleutel: de versies tonen namen, adressen en de opbouw van je netwerk.';
const st = s => ST[s] || [s || '—', '', 'off'];
const stTag = s => tag(st(s)[0], st(s)[1]);
const m = v => ({ style: { margin: v } });
const btn = (cls, tekst, fn) => h('button.' + cls, { type: 'button', onclick: fn }, tekst);
const mini = (tekst, fn, label) => h('button.mini', { type: 'button', 'aria-label': label || null, onclick: e => { e.stopPropagation(); fn(); },
  onkeydown: e => e.stopPropagation() }, tekst);
const kies = (label, opties, w, fn) => h('select.inp', { 'aria-label': label, style: { width: 'auto' }, onchange: fn ? e => fn(e.target.value) : null },
  opties.map(([v, l]) => h('option', { value: v, selected: String(v) === String(w) }, l)));
const kk = t => h('.muted.klein-kop', t);
const mu = (...k) => h('p.muted', ...k);
const rechts = (...k) => h('.row', { style: { marginTop: '10px', justifyContent: 'flex-end' } }, ...k);
const oei = e => toast(e.message, 'err'), VERS = { vers: true };
const sec = w => ((w || {}).secties || []).map(s => s[0]).join(', ');
const wTekst = w => !w ? '—' : w.eerste ? 'eerste versie' : w.formaat ? 'andere opslagvorm' : w.migratie ? 'alleen versienummers' : `+${w.plus || 0} −${w.min || 0}`;
const vNaam = v => `#${v.id} · ${dagTijd(v.ts)}`;
const vlak = f => String(f || '').replace(/[^\w.-]+/g, '-');

export default async function configuratie(params, ctx) {
  let O;
  const laad = async () => { O = await get('/api/inzicht/configuratie', VERS); };
  try { await laad(); } catch (e) {
    return h('div', hd(titel), e.status === 403 ? callout('mid', h('b', '🔒 Van buitenaf: '), WAN) : fout(e, () => location.reload()));
  }
  const TABS = ['overzicht', 'versies', 'regels'];
  const keuze = { bron: params[0] === 'versies' && params[1] ? params[1] : null, a: null, b: null };
  let huidig = TABS.includes(params[0]) ? params[0] : 'overzicht', t, netSt = null, eind = 0, klok = null;
  const bezig = () => { const a = document.activeElement; return !!a && wortel.contains(a) && /^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName); };
  // wat Versies en Regels tonen: een netwerkleesbeurt (elke 5 min) zonder nieuwe versie verandert dit niet
  const sig = () => JSON.stringify([(O.bronnen || []).map(b => [b.id, b.status, b.versies, (b.laatste || {}).id, b.geschonden, b.fout]), O.regels,
    (O.gebeurtenissen || [])[0]]);
  const ververs = async (tab, soort) => {
    try {
      const oud = sig(); vergeet(); await laad(); if (tab) huidig = tab;
      if (O.nu_rust_s > 0) rust(O.nu_rust_s);
      kop.replaceChildren(...kopInhoud());
      // op de achtergrond (werk_klaar) niet midden in jouw eigen regel of filter, en Versies en Regels alleen als er iets veranderde:
      // anders springt een lang verschil elke 5 min terug naar boven. Regels wel na elke taak 'configuratie' (uurlijks of na een
      // wijziging van de regels): de nieuwe stand van een regel (ok, nvt) verandert het overzicht niet
      if (tab || (!bezig() && (huidig === 'overzicht' || (huidig === 'regels' && soort === 'configuratie') || sig() !== oud))) t.kies(huidig);
    } catch (e) { oei(e); }
  };
  ctx.op('werk_klaar', d => { const s = (d || {}).soort; if (s === 'configuratie' || s === 'netwerk') ververs(null, s); });

  // ------------------------------------------------------------ 'Nu ophalen' met de rust van de server (2 min)
  const NU = '⟳ Nu ophalen', nuKnop = btn('btn.sm', NU, () => nu());
  const tik = () => {
    const r = Math.ceil((eind - Date.now()) / 1000);
    nuKnop.disabled = r > 0 || !O.aan;
    nuKnop.textContent = r > 0 ? `${NU} (${Math.floor(r / 60)}:${String(r % 60).padStart(2, '0')})` : NU;
    if (r <= 0 && klok) { clearInterval(klok); klok = null; }
  };
  const rust = s => { eind = Date.now() + Math.max(0, Number(s) || 0) * 1000; if (!klok && s > 0) klok = setInterval(tik, 1000); tik(); };
  ctx.opruimen.push(() => clearInterval(klok));
  rust(O.nu_rust_s);
  const nu = async () => {
    nuKnop.disabled = true;
    try {
      const r = await post('/api/inzicht/configuratie/nu', {});
      if (!r.ok) toast(`Net gevraagd: opnieuw over ${r.rust_s} s`);
      else {
        netSt = r.netwerk;
        toast(netSt === 'gepauzeerd' ? 'Firewall gevraagd; de netwerkleesbeurt is gepauzeerd (switch en Omada volgen na de pauze)'
          : 'Ophalen gevraagd: firewall' + (netSt === 'gepland' ? ', switches en Omada' : '') + ' (± 1 min)', 'ok');
      }
      rust(r.rust_s); kop.replaceChildren(...kopInhoud());
    } catch (e) { oei(e); tik(); }
  };
  const kopInhoud = () => [hd(titel, 'Versies van de firewall (config.xml), de switches en Omada, het verschil en regels. Alleen lezen en bewaren, '
    + 'nooit terugzetten; geheimen staan er als «geheim·…» in.', netSt === 'gepauzeerd' ? tag('netwerk gepauzeerd', 'mid') : null,
  O.aan ? nuKnop : tag('uit (V5_CONFIG=0)', 'warn'))];
  const kop = h('div', ...kopInhoud());
  const naarVersies = bid => { keuze.bron = bid; keuze.a = keuze.b = null; huidig = 'versies'; t.kies('versies'); };

  // ------------------------------------------------------------ overzicht: tegels, een kaart per bron, gebeurtenissen
  const kaart = b => {
    const L = b.laatste, w = (L || {}).wijz;
    return card(b.naam, h('div',
      h('.row', dot(st(b.status)[2]), stTag(b.status), tag(SOORT[b.soort] || b.soort), b.geschonden ? tag(`${b.geschonden} regel(s) geschonden`, 'warn') : null),
      h('dl.kv', m('8px 0 0'), h('dt', 'gelezen'), h('dd', b.laatst_ok ? rel(b.laatst_ok) : 'nog niet'), h('dt', 'versies'), h('dd', String(b.versies || 0)),
        L ? [h('dt', 'laatste wijziging'), h('dd', `${dagTijd(L.ts)} · ${wTekst(w)}` + (sec(w) ? ` (${sec(w)})` : '') + (L.gebruiker ? ' · door ' + L.gebruiker : ''))] : null),
      b.fout ? callout(b.status === 'fout' ? 'err' : 'mid', m('8px 0 0'), b.fout) : null,
      b.status === 'weg' ? mu(m('8px 0 0'), 'Staat niet meer in de instellingen; de versies blijven bewaard.') : null,
      b.versies ? rechts(btn('btn.alt.sm', '⇄ Vergelijk', () => naarVersies(b.id))) : null), { cls: 's4' });
  };
  function overzicht() {
    const B = O.bronnen || [], R = O.regels || {}, G = O.gebeurtenissen || [], lr = O.laatste_run || {};
    const ing = B.filter(b => !['uit', 'niet ingesteld', 'weg'].includes(b.status)), ok = ing.filter(b => b.status === 'ok').length;
    const L = B.map(b => b.laatste).filter(Boolean).sort((x, y) => y.ts - x.ts)[0];
    return h('div',
      !O.aan ? callout('mid', m('0 0 12px'), 'Configuratiebeheer staat uit (V5_CONFIG=0 in /etc/aiverslag.env).')
        : !ing.length ? callout('mid', m('0 0 12px'), h('b', 'Nog niets om te bewaren. '), 'Zet de firewall (OPN_URL, met een API-sleutel die het recht '
          + '\'Diagnostics: Configuration History\' heeft), je switches (V5_SWITCHES) of Omada (V5_OMADA_URL) in /etc/aiverslag.env.') : null,
      h('.kpis', kpi('bronnen ok', `${ok}/${ing.length}`, { cls: ing.length && ok < ing.length ? 'mid' : ok ? 'ok' : '' }),
        kpi('versies', B.reduce((s, b) => s + (b.versies || 0), 0)),
        kpi('geschonden regels', R.geschonden || 0, { cls: R.geschonden ? 'err' : 'ok', d: `${R.aan || 0} van ${R.totaal || 0} regels aan` }),
        kpi('laatste wijziging', L ? rel(L.ts) : '—', { d: lr.ts ? 'laatste ronde ' + rel(lr.ts) : 'nog geen ronde' })),
      h('.grid', m('12px 0 0'), B.map(kaart),
        card('gebeurtenissen', G.length ? h('ul.tl', G.map(e => h('li', { class: e.soort === 'regel_fout' || e.soort === 'fout' ? 'hoog' : e.soort === 'regel_ok' || e.soort === 'ok' ? 'ok' : '' },
          h('span.t', `${dagTijd(e.ts)} · ${e.soort.replace('_', ' ')}${e.naam ? ' · ' + e.naam : ''}`), h('br'), e.tekst)))
          : empty('Nog niets gebeurd: de eerste versies volgen na de eerste ronde.'), { cls: 's12' })));
  }

  // ------------------------------------------------------------ versies: tabel, A en B kiezen, het verschil, bekijken
  async function versies() {
    const B = O.bronnen || [], met = B.filter(b => b.versies);
    if (!keuze.bron || !B.some(b => b.id === keuze.bron)) keuze.bron = (met[0] || B[0] || {}).id || null;
    if (!keuze.bron) return empty('Nog geen bronnen.');
    const V = await get('/api/inzicht/configuratie/versies' + qs({ bron: keuze.bron, n: 200 }), VERS), lijst = V.versies || [];
    // vast_ouder: vastgezet maar ouder dan de 200 nieuwste (V5_CONFIG_VERSIES > 200); 'de versie ervoor' blijft uit lijst
    const alle = lijst.concat(V.vast_ouder || []), nVast = V.vastgezet != null ? V.vastgezet : alle.filter(v => v.behouden).length;
    if (!alle.some(v => String(v.id) === String(keuze.b))) { keuze.b = lijst.length ? lijst[0].id : null; keuze.a = null; }
    const vak = h('div', m('12px 0 0')), ids = lijst.map(v => String(v.id));
    const ouder = id => { const i = ids.indexOf(String(id)); return i >= 0 && i + 1 < lijst.length ? lijst[i + 1].id : ''; };
    if (keuze.a == null) keuze.a = keuze.b ? ouder(keuze.b) : '';
    const opties = leeg => [['', leeg], ...alle.map(v => [v.id, vNaam(v)])];
    const selA = kies('versie A (ouder)', opties('A: de versie ervoor'), keuze.a, v => { keuze.a = v; toon(); });
    const selB = kies('versie B (nieuwer)', opties('B: de nieuwste'), keuze.b, v => { keuze.b = v || (lijst[0] || {}).id; keuze.a = ouder(keuze.b); selA.value = String(keuze.a); toon(); });
    const toon = async () => {
      if (!keuze.b) { vak.replaceChildren(empty('Nog geen versie van deze bron: de eerste volgt na de eerste ronde.')); return; }
      vak.replaceChildren(empty('laden…'));
      try { vak.replaceChildren(verschil(await get('/api/inzicht/configuratie/verschil' + qs({ bron: keuze.bron, b: keuze.b, a: keuze.a }), VERS))); }
      catch (e) { vak.replaceChildren(callout('err', e.message)); }
    };
    const kol = [{ k: 'ts', l: 'tijd', f: v => dagTijd(v.ts) }, { k: 'gebruiker', l: 'door' }, { k: 'besch', l: 'beschrijving', wrap: true },
      { k: 'plus', l: 'wijziging', v: v => (v.wijz || {}).plus || 0, f: v => wTekst(v.wijz) }, { k: 'secties', l: 'secties', wrap: true, f: v => sec(v.wijz) },
      { k: 'x', l: '', vast: true, f: v => h('span.row', { style: { gap: '4px', flexWrap: 'nowrap' } },
        mini(v.behouden ? '📌 vast' : '📍 vastzetten', () => pin(v), (v.behouden ? 'losmaken: versie ' : 'vastzetten: versie ') + v.id),
        mini('👁 Bekijk', () => bekijk(v), 'bekijk versie ' + v.id)) }];
    const ga = v => { keuze.b = v.id; keuze.a = ouder(v.id); selB.value = String(v.id); selA.value = String(keuze.a); toon().then(() => vak.scrollIntoView({ block: 'nearest' })); };
    toon();
    return h('.grid',
      card(`versies van ${V.naam || keuze.bron} (${alle.length})`, h('div',
        h('.row', m('0 0 10px'), kies('bron', B.map(b => [b.id, `${SOORT[b.soort] || b.soort}: ${b.naam} (${b.versies || 0})`]), keuze.bron, bid => naarVersies(bid)),
          stTag(V.status), h('span.sp'), nVast ? tag(`${nVast}/20 vastgezet`) : null),
        table(kol, alle, { sort: 'ts', label: 'versies', ga, leeg: 'Nog geen versies van deze bron.', stap: 30 }),
        mu(m('8px 0 0'), 'Klik een versie om haar met de vorige te vergelijken. Vastgezette versies ruimt het verslag nooit op (hoogstens 20 per bron).')), { cls: 's12' }),
      card('verschil', h('div', h('.row', selA, '→', selB), vak), { cls: 's12' }));
  }

  const verschil = D => {
    if (D.leeg) return empty('Nog geen versie van deze bron.');
    const hk = D.hunks || [];
    return h('div',
      h('.row', D.a ? tag('A ' + vNaam(D.a)) : null, D.a ? '→' : null, tag('B ' + vNaam(D.b), 'acc'), D.eerste ? null : tag(`+${D.plus} −${D.min}`, D.plus || D.min ? 'mid' : 'ok'),
        (D.secties || []).length && !D.eerste ? h('span.muted', D.secties.map(s => `${s[0]} (${s[1]})`).join(' · ')) : null),
      D.eerste ? callout('', m('8px 0'), `Eerste versie van ${D.naam || D.bron}: er is niets om mee te vergelijken (${D.plus} regels). Bekijk de versie zelf.`) : null,
      D.migratie ? callout('', m('8px 0'), 'Alleen versienummers (@version) gewijzigd: een migratie na een update.') : null,
      D.afgekapt ? callout('mid', m('8px 0'), 'Het verschil is ingekort (meer dan 4000 regels): vergelijk versies die dichter bij elkaar liggen of bekijk ze zelf.') : null,
      !D.eerste && !hk.length ? empty('Geen verschil tussen deze twee versies.') : null,
      hk.length ? h('.diff', m('8px 0 0'), hk.map(x => [h('div.info', '@@ ' + x.sectie), (x.regels || []).map(r => h('div', { class: r[0] === '+' ? 'p' : r[0] === '-' ? 'm' : '' },
        (r[0] === ' ' ? '  ' : r[0] + ' ') + r[1]))])) : null,
      D.bron === 'opnsense' && !D.eerste ? uitleg(D.uitleg || []) : null);
  };
  const uitleg = U => h('div', m('14px 0 0'), kk('uitleg van 📜 Wijzigingen (AI) tussen deze twee versies'),
    U.length ? U.map(u => h('article.item', { class: u.verdacht || u.risico === 'hoog' ? 'hoog' : u.risico === 'midden' ? 'midden' : 'laag' },
      h('.ih', ernstTag(u.risico), h('b', `${dagTijd(u.ts)} · ${u.gebruiker || '?'}`), h('span.muted', u.besch || ''), u.verdacht ? tag('verdacht', 'warn') : null),
      u.samenvatting ? h('.ex', rich(u.samenvatting)) : null))
      : mu(m('0'), 'Geen uitleg van 📜 Wijzigingen in deze periode (die volgt de geschiedenis van OPNsense bij de uurrun).'),
    h('a.mini', { href: '#wijzigingen' }, '📜 alle wijzigingen'));

  async function pin(v) {
    try {
      await post('/api/inzicht/configuratie/behoud', { id: v.id, behouden: !v.behouden });
      toast(v.behouden ? `Versie #${v.id} losgemaakt` : `Versie #${v.id} vastgezet: die ruimt het verslag nooit op`, 'ok');
      ververs('versies');
    } catch (e) { oei(e); }
  }

  async function bekijk(v) {
    let X;
    try { X = await get('/api/inzicht/configuratie/versie' + qs({ id: v.id }), VERS); } catch (e) { oei(e); return; }
    const regels = String(X.tekst || '').split('\n'), tel = h('span.muted');
    const pre = h('pre', { style: { maxHeight: '60vh' }, tabindex: 0, 'aria-label': 'tekst van versie ' + X.id });
    const filter = q => {
      q = q.trim().toLowerCase();
      const r = q ? regels.filter(l => l.toLowerCase().includes(q)) : regels;
      pre.textContent = r.join('\n') || '—';
      tel.textContent = `${r.length} van ${regels.length} regels`;
    };
    const download = () => {
      const a = h('a', { href: URL.createObjectURL(new Blob([X.tekst || ''], { type: 'text/plain;charset=utf-8' })), download: `configuratie-${vlak(X.bron)}-${X.id}.txt` });
      document.body.append(a); a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
    };
    filter('');
    dialog(`${X.naam || X.bron} · versie #${X.id}`, h('div',
      h('.row', tag(dagTijd(X.ts)), X.gebruiker ? tag('door ' + X.gebruiker) : null, X.besch ? tag(X.besch) : null, tag(`${X.regels} regels`),
        X.behouden ? tag('📌 vast', 'acc') : null),
      callout('mid', m('8px 0'), '⚠ ' + (X.let_op || '')),
      X.afgekapt ? callout('mid', m('0 0 8px'), 'Ingekort tot 2 MB (op een hele regel): download geeft hetzelfde stuk.') : null,
      h('.row', m('0 0 6px'), h('div', { style: { flex: 1, minWidth: '180px' } }, h('input.inp', { type: 'search', placeholder: 'filter, bv. ssh of filter/rule',
        'aria-label': 'versie filteren', oninput: e => filter(e.target.value) })), tel),
      pre,
      rechts(btn('btn.alt', '⬇ Download .txt', download), btn('btn', 'Sluiten', () => sluit()))), { breed: true });
  }

  // ------------------------------------------------------------ regels: per soort aan/uit en de stand per bron; jouw eigen regels
  const rvak = h('div');
  const titel_ = h('input.inp', { type: 'text', maxlength: 80, placeholder: 'titel, bv. geen telnet', 'aria-label': 'titel van de eigen regel' });
  const patroon = h('input.inp', { type: 'text', maxlength: 200, placeholder: 'patroon, bv. telnet of ssh*wan', 'aria-label': 'patroon' });
  const soort = kies('soort', ORDE.map(s => [s, SOORT[s]]), 'alle'), moet = kies('moet', [['bevat_niet', 'mag niet bevatten'], ['bevat', 'moet bevatten']], 'bevat_niet');
  const ernst = kies('ernst', [['laag', 'ernst laag'], ['midden', 'ernst midden'], ['hoog', 'ernst hoog']], 'midden');
  const voeg = async () => {
    if (await zet({ eigen: { soort: soort.value, titel: titel_.value.trim(), patroon: patroon.value.trim(), moet: moet.value, ernst: ernst.value } },
      'Jouw regel is bewaard: hij wordt meteen nagekeken')) { titel_.value = ''; patroon.value = ''; }
  };
  async function regels() { teken(await get('/api/inzicht/configuratie/regels', VERS)); return rvak; }
  const zet = async (body, ok) => {
    try { teken(await post('/api/inzicht/configuratie/regels', body)); toast(ok || 'Bewaard: de regels worden opnieuw nagekeken', 'ok'); return true; }
    catch (e) { oei(e); return false; }
  };
  const chip = s => s.nagaan === false ? h('span', tag('? ' + s.naam), h('span.muted', ' kon niet nagaan'))
    : s.ok === 1 ? tag('✓ ' + s.naam, 'ok') : s.ok === 0 ? h('span', tag('✗ ' + s.naam, 'warn'), s.detail ? h('span.muted', ' ' + s.detail) : null)
      : h('span', { title: s.detail || 'niet van toepassing' }, tag('– ' + s.naam));
  function teken(G) {
    const per = {}, C = G.context || {}, cat = G.catalogus || [];
    (G.stand || []).forEach(s => { (per[s.regel] = per[s.regel] || []).push(s); });
    const kol = [{ k: 'titel', l: 'regel', wrap: true, f: r => h('div', h('b', r.titel), h('div.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, r.uitleg),
      r.eigen ? h('div.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, `${r.moet === 'bevat_niet' ? 'mag niet bevatten' : 'moet bevatten'}: `, h('code', r.patroon)) : null) },
    { k: 'ernst', l: 'ernst', v: r => ERNST[r.ernst] || 0, f: r => ernstTag(r.ernst) },
    { k: 'aan', l: 'aan', vast: true, f: r => h('label.chk', h('input', { type: 'checkbox', checked: r.aan, 'aria-label': 'regel aan: ' + r.titel,
      onchange: e => zet({ aan: { [r.id]: e.target.checked } }, `${r.titel}: ${e.target.checked ? 'aan' : 'uit'}`) }), r.aan ? 'aan' : 'uit') },
    { k: 'stand', l: 'stand per bron', vast: true, wrap: true, f: r => (per[r.id] || []).length ? h('div', (per[r.id] || []).map(s => h('div', chip(s))))
      : h('span.muted', r.aan ? 'nog niet nagekeken' : '—') },
    { k: 'x', l: '', vast: true, f: r => r.eigen ? mini('✕', () => weg(r), 'eigen regel verwijderen: ' + r.titel) : null }];
    const bi = C.beheer_if || [], nt = C.netten || [];
    rvak.replaceChildren(
      callout(C.ok === false ? 'mid' : '', m('0 0 12px'), h('b', 'Beheer-VLAN: '),
        bi.length ? bi.join(', ') + (C.bron === 'instelling' ? ' (V5_CONFIG_BEHEER_IF)' : ' (uit de VLAN-rollen: rol beheer)')
          : 'nog niet bekend — geef een net de rol \'beheer\' in 🧱 VLAN-beleid of zet V5_CONFIG_BEHEER_IF; tot dan staan de beheerregels op \'–\'',
        nt.length ? ' · netten ' + nt.join(', ') : '', C.ok === false ? ' · de VLAN-rollen waren niet leesbaar' : ''),
      h('.grid', ORDE.filter(s => cat.some(r => r.soort === s)).map(s => card(SOORT[s] + (s === 'alle' ? ' (jouw regels)' : ''),
        table(kol, cat.filter(r => r.soort === s), { sort: 'ernst', label: 'regels ' + s }), { cls: 's12' })),
      card('eigen regel', h('div',
        h('.row', soort, h('div', { style: { flex: 1, minWidth: '160px' } }, titel_), h('div', { style: { flex: 2, minWidth: '200px' } }, patroon), moet, ernst,
          btn('btn', '➕ Toevoegen', voeg)),
        mu(m('8px 0 0'), 'Gezocht in elke regel \'pad = waarde\' van de configuratie; hoofdletters tellen niet. * = willekeurige tekst, ? = één teken; '
          + 'geen reguliere expressies. Geheimen staan er als «geheim·…» in, dus een wachtwoord zoeken kan niet. Hoogstens 50 eigen regels.')), { cls: 's12' })));
  }
  async function weg(r) {
    const ok = await bevestig({ titel: 'eigen regel verwijderen', tekst: `'${r.titel}' verwijderen? De stand en de detecties ervan verdwijnen.`, reden: false,
      knop: '✕ Verwijderen', api: `POST /api/inzicht/configuratie/regels {"eigen_weg":"${r.id}"}` });
    if (ok) zet({ eigen_weg: r.id }, 'Verwijderd');
  }

  const wortel = h('div', kop);
  t = tabs([['overzicht', '🗂️ Overzicht', async () => overzicht()], ['versies', '🕒 Versies', versies], ['regels', '✅ Regels', regels]], huidig, k => { huidig = k; });
  wortel.append(t);
  return wortel;
}
