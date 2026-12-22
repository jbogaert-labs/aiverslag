// panels/geblokkeerd.js — welke eigen toestellen liggen (gedeeltelijk) plat, door wie (pf-tabel, CrowdSec, Maltrail, quarantaine,
// lockout, regel), waarom, en is dat terecht (advies + bewijs). Elke knop toont eerst de exacte API-oproep; als het bewijs zegt
// "terecht geblokkeerd" vraagt de server een tweede, expliciete bevestiging (forceer). Live nakijken in de firewall per toestel.
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel, getal } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, empty, fout, callout } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { zetFam, evKort, bewijsLijst, TOESTAND, ADVIES, BEREIK, ACTIENAAM, ipId, apparaatIcoon } from '../ui/inzicht.js';
import * as fx from '../core/fx.js';

export const titel = 'Geblokkeerd';
const KNOP = new Set(['tabel_vrij', 'crowdsec_vrij', 'maltrail_toestel', 'maltrail_uitzondering', 'regel_uit', 'regel_uitzondering']);
let melding = null;          // resultaat van de laatste actie (bovenaan getoond tot je van paneel wisselt)

const maltrailTabel = mt => h('.scrollx', h('table.tbl',
  h('thead', h('tr', ['Tijd', 'Bestemming', 'Trail', 'Wat', ''].map(x => h('th', x)))),
  h('tbody', mt.map(m => h('tr',
    h('td', dagTijd(m.laatst || m.eerst)),
    h('td', rich(`${m.dst}${m.dport ? ':' + m.dport : ''} ${m.proto || ''}`)),
    h('td', rich(m.trail || '')),
    h('td.wrap', [m.info, m.ref, m.n ? m.n + '×' : ''].filter(Boolean).join(' · ')),
    h('td', m.f2b ? tag('→ blocklist', 'warn') : ''))))));

export default async function geblokkeerd(params, ctx) {
  let d;
  const laad = async () => { d = await get('/api/inzicht/blokkades', { vers: true }); zetFam(d.fam); };
  try { await laad(); } catch (e) { return h('div', hd('Geblokkeerd'), fout(e, () => location.reload())); }
  melding = null;
  const wortel = h('div');
  const naamVan = ip => (d.toestellen || []).find(t => t.ip === ip)?.naam || ip;

  async function actie(t, f) {
    const v1 = (t.mechanismen || []).some(m => m.v1);
    let tekst, titel = f.label || 'Uitvoeren?', knop = 'Uitvoeren';
    if (f.actie === 'alles_vrij') {
      const tabellen = (t.mechanismen || []).flatMap(m => (m.fix || []).filter(x => x.actie === 'tabel_vrij' && !m.v1).map(x => x.doel));
      const cs = (t.mechanismen || []).some(m => (m.fix || []).some(x => x.actie === 'crowdsec_vrij'));
      titel = `${t.naam} vrijgeven?`; knop = 'Vrijgeven';
      tekst = h('span', h('b', `${t.naam} (${t.ip})`), ': ' + ([...tabellen.map(x => `uit ${x} halen`), cs ? 'de CrowdSec-ban opheffen' : ''].filter(Boolean).join(', ') || 'alle blokkades met een knop opheffen') + '. Het AI-verslag krijgt 30 dagen mee dat jij dit toestel vrijgaf.' +
        ((t.mechanismen || []).some(m => m.soort === 'maltrail') ? ' Maltrail zet het toestel tot middernacht terug op zijn lijst: Inzicht haalt het er dan elke minuut weer uit. Blijvend: zie "Oplossen" bij Maltrail.' : '') +
        (v1 ? ' De quarantaine van het verslag geef je vrij in 🚧 Quarantaine.' : ''));
    } else if (f.actie === 'ai_uitzondering') {
      titel = 'Niet opnieuw laten blokkeren?'; knop = 'Bewaren';
      tekst = `${t.naam} (${t.ip}): het AI-verslag krijgt 30 dagen mee dat jij dit toestel vrijgaf. Het stelt dan geen ban of quarantaine meer voor zonder nieuw, sterk bewijs.`;
    } else if (f.actie === 'ai_uitzondering_weg') {
      titel = 'Vrijgave intrekken?'; knop = 'Intrekken';
      tekst = `${t.naam} (${t.ip}) wordt weer gewoon beoordeeld (en niet meer uit BlocklistMaltrail gehouden).`;
    } else tekst = `${f.label} voor ${t.naam} (${t.ip}).` + (f.let_op ? ' ' + f.let_op : '');
    const laten = t.advies === 'laten' && f.actie !== 'ai_uitzondering_weg';
    const api = `POST /api/inzicht/blokkade/actie ${JSON.stringify({ ip: t.ip, actie: f.actie, doel: f.doel || '' })}` + (f.api ? '\n→ ' + f.api : '') + (f.cli ? '\n$ ' + f.cli : '');
    const r = await bevestig({ titel, tekst, api, knop, gevaar: laten, waarschuwing: laten ? '⛔ ' + t.advies_tekst : null, redenHint: 'reden (komt in de geschiedenis), bv. eigen RustDesk-server' });
    if (!r) return;
    const body = { ip: t.ip, actie: f.actie, doel: f.doel || '', notitie: r.reden || undefined };
    let res;
    try {
      res = await post('/api/inzicht/blokkade/actie', body);
      if (res?.bevestigen) {
        const r2 = await bevestig({ titel: 'Het bewijs zegt: terecht geblokkeerd', tekst: res.melding, knop: 'Toch uitvoeren', gevaar: true, reden: false, tweede: 'Ik begrijp het risico' });
        if (!r2) return;
        res = await post('/api/inzicht/blokkade/actie', { ...body, forceer: true });
      }
    } catch (e) { toast('⚠️ ' + e.message, 'err'); return; }
    melding = { ok: !!res?.ok, tekst: res?.melding || '', stappen: res?.stappen || [], api: res?.api || '', ip: t.ip, naam: t.naam, geweigerd: !!res?.geweigerd };
    if (res?.ok) { toast('✓ Gedaan', 'ok'); fx.vonk(); } else { toast('⚠️ Niet gelukt — zie bovenaan', 'err'); fx.flits('rgba(229,139,139,.35)'); }
    vergeet(); try { await laad(); } catch { /* */ } teken(); document.getElementById('hoofd')?.scrollTo({ top: 0, behavior: 'smooth' });
  }

  async function nakijken(t, slot, knop) {
    knop.disabled = true; slot.replaceChildren(h('p.muted', 'Firewall bevragen…'));
    try {
      const r = await get('/api/inzicht/blokkade' + qs({ ip: t.ip, live: 1 }), { vers: true, timeout: 45000 });
      if (r.live == null) slot.replaceChildren(callout('err', 'Live nakijken lukte niet: ' + (r.live_fout || '?')));
      else slot.replaceChildren(h('p', { style: { margin: '6px 0' } }, 'Nu (live) in de firewall: ',
        r.live.length ? r.live.map(x => tag(x.tabel, x.blok ? 'warn' : '')) : h('b', 'in geen enkele pf-tabel'), h('span.dim', ' (rood = blokkeerlijst)'),
        !r.blokkade ? h('span.ok', ' — volgens Inzicht is het toestel niet (meer) geblokkeerd.') : null));
    } catch (e) { slot.replaceChildren(callout('err', 'Live nakijken lukte niet: ' + e.message)); }
    knop.disabled = false;
  }

  const fixEl = (t, f) => {
    const uit = !d.acties;
    if (KNOP.has(f.actie)) return h('li.fix', h('button.mini', { type: 'button', disabled: uit, title: uit ? 'Knoppen staan uit (V3_ACTIES=0)' : '', onclick: () => actie(t, f) }, f.label),
      f.let_op ? h('span.muted', { style: { fontSize: 'max(11.5px,var(--klein))', marginLeft: '6px' } }, f.let_op) : null,
      f.api || f.cli ? h('details.more', h('summary', f.api ? 'API-oproep' : 'Opdracht'), h('pre', f.api || f.cli)) : null);
    if (f.actie === 'v1_quarantaine') return h('li.fix', h('a.mini', { href: '#quarantaine' }, '🚧 ' + (f.label || 'Quarantaine van het verslag')), f.let_op ? h('span.muted', { style: { fontSize: 'max(11.5px,var(--klein))', marginLeft: '6px' } }, f.let_op) : null);
    return h('li.fix', h('details.more', h('summary', f.label || 'Hoe'), (f.stappen || []).length ? h('ol.steps', f.stappen.map(s => h('li', rich(s)))) : null,
      f.api ? [h('.muted.klein-kop', 'API-oproep'), h('pre', f.api)] : null, f.cli ? [h('.muted.klein-kop', 'Opdracht'), h('pre', f.cli)] : null));
  };

  const gedeeltelijkEl = (t, g) => h('div.mech', h('h4', `${g.icoon || '🧱'} ${g.label}`, ' ', tag(`${getal(g.n)}× in 24 u`, 'acc'), g.laatst ? h('span.dim', ' laatst ' + rel(g.laatst)) : null),
    (g.waarom || []).length ? h('ul.klein-lijst', g.waarom.map(w => h('li', rich(w)))) : null,
    (g.fix || []).length ? h('ul.fixes', g.fix.map(f => fixEl(t, f))) : null);

  function toestelKaart(t) {
    const [aic, alab, acls] = ADVIES[t.advies] || ['•', t.advies, ''];
    const [tlab, tcls] = TOESTAND[t.toestand] || [t.toestand, ''];
    const slot = h('div');
    const kijk = h('button.btn.sm.alt', { type: 'button', onclick: () => nakijken(t, slot, kijk) }, '🔎 Nu nakijken');
    const uit = !d.acties;
    const knoppen = [];
    if (t.kan_alles_vrij) knoppen.push(h('button.btn.sm', { type: 'button', class: t.advies === 'laten' ? 'danger' : t.advies === 'vrijgeven' ? 'goed' : '', disabled: uit, title: uit ? 'Knoppen staan uit (V3_ACTIES=0)' : '',
      onclick: () => actie(t, { actie: 'alles_vrij', label: 'Vrijgeven' }) }, t.advies === 'laten' ? '🔓 Toch vrijgeven…' : '🔓 Vrijgeven'));
    knoppen.push(t.vrijgegeven ? h('button.btn.sm.alt', { type: 'button', disabled: uit, onclick: () => actie(t, { actie: 'ai_uitzondering_weg', label: 'Vrijgave intrekken' }) }, 'Vrijgave intrekken')
      : h('button.btn.sm.alt', { type: 'button', disabled: uit, title: 'Het AI-verslag stelt 30 dagen geen ban of quarantaine voor zonder nieuw, sterk bewijs', onclick: () => actie(t, { actie: 'ai_uitzondering', label: 'Niet opnieuw laten blokkeren' }) }, '🤖 Niet opnieuw laten blokkeren'));
    knoppen.push(kijk, h('a.btn.sm.alt', { href: '#toestel/' + t.ip }, 'Toestel →'));
    const mt = t.maltrail || [];
    return h('section.card.blokkaart', { id: 'blok-' + ipId(t.ip), class: 'toestand-' + t.toestand, 'aria-label': `${t.naam} ${tlab}` },
      h('.bar', h('.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('span.ttl', 'root@aiverslag:~# ', h('b', `${apparaatIcoon(t.naam)} ${t.naam}`), h('span.dim', ' ' + t.ip))),
      h('.body',
        h('.row', tag(tlab, tcls), t.sinds ? h('span.muted', 'sinds ' + dagTijd(t.sinds)) : null, t.p2p ? tag('P2P', 'acc') : null, t.vrijgegeven ? tag('vrijgegeven ' + dagTijd(t.vrijgegeven.ts), 'ok') : null,
          (t.mechanismen || []).map(m => tag(`${m.icoon || '•'} ${m.label}`, ''))),
        callout(acls, { style: { margin: '10px 0' } }, h('b', `${aic} ${alab}`), h('br'), rich(t.advies_tekst || ''),
          t.verhaal ? h('blockquote.verhaal', { style: { margin: '8px 0 0' } }, rich(t.verhaal), h('footer', 'Uitleg door de AI, nagekeken: noemt alleen adressen uit de feiten.')) : null,
          h('div', { style: { marginTop: '6px', fontSize: '12px' } }, 'Bewijs voor een besmetting: ', t.bewijs_kort ? evKort(t.bewijs_kort) : h('span.muted', 'geen'), ' → vertrouwen dat het toestel besmet is ', h('b', getal(t.vertrouwen, 0) + '/10')),
          t.incident ? h('div', { style: { marginTop: '4px', fontSize: '12px' } }, '🚨 ', h('a', { href: '#incident/' + t.incident.id }, rich(t.incident.titel)), ` · prioriteit ${getal(t.incident.prio, 1)}`) : null),
        h('.row', knoppen), slot,
        (t.mechanismen || []).map(m => h('div.mech',
          h('h4', `${m.icoon || '•'} ${m.label} `, m.tabel ? h('code', m.tabel) : null, ' ', m.bereik ? tag(...(BEREIK[m.bereik] || [m.bereik])) : null,
            h('span.dim', ' ' + (m.sinds ? (m.tabel ? 'gezien sinds ' : 'sinds ') + dagTijd(m.sinds) : ''))),
          (m.waarom || []).length ? [h('.muted.klein-kop', 'Waarom'), h('ul.klein-lijst', m.waarom.map(w => h('li', rich(w))))] : null,
          (m.fix || []).length ? [h('.muted.klein-kop', 'Oplossen'), h('ul.fixes', m.fix.map(f => fixEl(t, f)))] : null)),
        (t.gedeeltelijk || []).length ? h('details.more', { open: !(t.mechanismen || []).length || null }, h('summary', `Gedeeltelijk tegengehouden (${t.gedeeltelijk.length})`), t.gedeeltelijk.map(g => gedeeltelijkEl(t, g))) : null,
        mt.length ? h('details.more', h('summary', `🧿 Maltrail-meldingen vandaag (${mt.length})`), maltrailTabel(mt)) : null,
        (t.info || []).map(i => h('p.muted', { style: { fontSize: '12px', margin: '4px 0' } }, 'ⓘ ', rich(i))),
        (t.bewijs || []).length ? h('details.more', h('summary', `Bewijs over het toestel (${t.bewijs.length})`), bewijsLijst(t.bewijs)) : null));
  }

  function teken() {
    const ts = d.toestellen || [], tel = d.tel || {};
    const met = ts.filter(t => (t.mechanismen || []).length), zonder = ts.filter(t => !(t.mechanismen || []).length);
    const b = d.bronnen || {};
    const bronFout = ['pftabel', 'maltrail', 'crowdsec'].filter(k => b[k] && !b[k].ok && !b[k].nooit && (b[k].fout || b[k].tip));
    const NAAM = { pftabel: 'pf-tabellen', maltrail: 'Maltrail', crowdsec: 'CrowdSec' };
    const mel = melding ? callout(melding.ok ? 'ok' : 'err', { style: { marginBottom: '14px' }, role: 'status' },
      h('b', `${melding.ok ? '✅' : melding.geweigerd ? '✋' : '⚠️'} ${melding.naam}: `), rich(melding.tekst),
      melding.stappen.length > 1 ? h('ul.klein-lijst', melding.stappen.map(s => h('li', `${s.ok ? '✓' : '✗'} ${ACTIENAAM[s.actie] || s.actie} `, s.doel ? h('code', s.doel) : null, ': ', rich(s.melding || '')))) : null,
      melding.api ? h('pre', { style: { marginTop: '6px' } }, melding.api) : null) : null;
    const kop = card('🚫 geblokkeerde eigen toestellen', h('div',
      h('.kpis', kpi('volledig geblokkeerd', tel.volledig || 0, { cls: tel.volledig ? 'mid' : 'ok' }), kpi('mogelijk geblokkeerd', tel.mogelijk || 0),
        kpi('waarschijnlijk onterecht', tel.onterecht || 0, { cls: tel.onterecht ? 'mid' : 'ok', d: 'vals alarm' }), kpi('gedeeltelijk tegengehouden', tel.gedeeltelijk || 0)),
      h('p.muted', { style: { fontSize: '12px', margin: '10px 0 0' } }, 'Wie blokkeert, waarom, en is dat terecht? Inzicht kijkt in alle blokkeerlijsten (pf-tabellen, CrowdSec, Maltrail, quarantaine, lockout) en weegt het bewijs: een reputatietreffer bij P2P-peers is geen besmetting.'),
      bronFout.map(k => callout('err', { style: { marginTop: '8px' } }, h('b', NAAM[k] + ': '), [b[k].fout, b[k].tip].filter(Boolean).join(' — '))),
      d.acties === false ? callout('mid', { style: { marginTop: '8px' } }, 'Knoppen staan uit (V3_ACTIES=0 in /etc/aiverslag.env): je ziet wel waarom en welke API-oproep het zou zijn.') : null),
    { cls: 's12', foot: [...[['pftabel', 'pf-tabellen'], ['maltrail', 'Maltrail'], ['crowdsec', 'CrowdSec']].map(([k, n]) => h('span', { title: b[k]?.fout || b[k]?.tip || '' }, dot(!b[k] || b[k].nooit ? 'off' : b[k].ok ? 'ok' : 'err'), ' ' + n + (b[k]?.fout ? ' ⚠️' : ''))),
      h('span', `${(d.tabellen || []).length} blokkeerlijsten nagekeken${b.pftabel?.ts ? ', ' + rel(b.pftabel.ts) : ''}`),
      h('span', 'regels: ' + (d.regels?.bron === 'api' ? 'live via de API' : d.regels?.bron === 'config' ? 'uit de config-kopie' : 'onbekend')),
      h('span', d.schrijfsleutel ? 'schrijven met ' + d.schrijfsleutel : '— (geen API-sleutel)'),
      d.lus ? h('span', { title: d.lus.fout || '' }, 'vrijhoud-lus ' + (d.lus.draait ? 'draait' : 'staat stil') + (d.lus.laatst ? ' · ' + rel(d.lus.laatst) : '')) : null] });
    const gesch = d.geschiedenis || [];
    wortel.replaceChildren(
      hd('Geblokkeerd', 'Welke eigen toestellen liggen (gedeeltelijk) plat, door wie, waarom, en is het terecht. Elke knop toont eerst de exacte API-oproep.'),
      mel,
      h('.grid', kop,
        met.length ? met.map(t => h('.s12', toestelKaart(t))) : h('.s12', callout('ok', '✅ Geen enkel eigen toestel is geblokkeerd.')),
        zonder.length ? card(`🧱 gedeeltelijk tegengehouden — je eigen beleid (${zonder.length})`, h('div',
          h('p.muted', { style: { fontSize: '12px', margin: '0 0 8px' } }, 'Deze toestellen werken, maar je firewallregels houden een deel van hun verkeer tegen (24 uur). Dat is meestal precies de bedoeling.'),
          zonder.map(t => h('details.more.blokdet', { id: 'blok-' + ipId(t.ip) }, h('summary', h('b.hl', t.naam), ' ', h('span.dim', t.ip), ' ', tag(getal((t.gedeeltelijk || []).reduce((s, g) => s + (g.n || 0), 0)) + '×', 'acc'), ' ',
            h('span.muted', (t.gedeeltelijk || []).slice(0, 2).map(g => g.label).join(' · '))),
          (t.gedeeltelijk || []).map(g => gedeeltelijkEl(t, g)), h('a.mini', { href: '#toestel/' + t.ip }, 'Toestel →')))), { cls: 's12' }) : null,
        card(`📜 geschiedenis (${gesch.length})`, gesch.length ? h('ul.lst.scroll', gesch.map(x => h('li', h('span.muted.num', { style: { minWidth: '92px' } }, dagTijd(x.ts)), h('span', x.ok ? '✅' : '⚠️'),
          h('.g', h('b', { style: { whiteSpace: 'normal' } }, `${naamVan(x.ip)} — ${ACTIENAAM[x.actie] || x.actie}`, x.doel ? h('code', { style: { marginLeft: '6px' } }, String(x.doel).slice(0, 60)) : null),
            h('span', rich(x.resultaat || '')), x.api ? h('code.dim', { style: { fontSize: 'max(10.5px,var(--klein))' } }, x.api) : null)))) : empty('Nog niets vrijgegeven of aangepast.'), { cls: 's6' }),
        card('hoe werkt het?', h('div', { style: { fontSize: '12.5px', lineHeight: 1.6 } },
          h('p', { style: { margin: '0 0 6px' } }, 'Vrijgeven haalt het toestel uit de pf-tabel(len) en heft de CrowdSec-ban op. Maltrail zet een toestel tot middernacht terug: de vrijhoud-lus haalt het er dan elke minuut weer uit zolang het bewijs niet "laten" zegt.'),
          h('p', { style: { margin: '0 0 6px' } }, '"Niet opnieuw laten blokkeren" onthoudt 30 dagen dat jij dit toestel vrijgaf; het verslag stelt dan geen ban of quarantaine voor zonder nieuw, sterk bewijs.'),
          h('p', { style: { margin: 0 } }, 'Rechten van de API-sleutel: Firewall: Alias: Edit (tabellen), CrowdSec: Decisions (bans) en voor regels Firewall: Rules [new]. Regels aan- of uitzetten via de knop: ', tag(d.regels_knop ? 'staat aan' : 'staat uit', d.regels_knop ? 'mid' : ''), ' (V3_REGELS=1).')), { cls: 's6' })));
    const doel = params[0];
    if (doel && !gesprongen) gesprongen = true, requestAnimationFrame(() => { const el = document.getElementById('blok-' + ipId(doel)); if (el) { if (el.tagName === 'DETAILS') el.open = true; el.scrollIntoView({ behavior: 'smooth', block: 'start' }); el.classList.add('gezocht'); setTimeout(() => el.classList.remove('gezocht'), 2600); } });
  }

  let t = null, gesprongen = false;
  ctx.op('blokkade', () => { clearTimeout(t); t = setTimeout(async () => { if (!ctx.actueel()) return; try { await laad(); teken(); } catch { /* */ } }, 1500); });
  ctx.opruimen.push(() => clearTimeout(t));
  teken();
  return wortel;
}
