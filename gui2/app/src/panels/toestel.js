// panels/toestel.js — één toestel (#toestel/<ip>): risico en waar de punten vandaan komen, incidenten, patronen, toepassingen,
// bestemmingen, DNS, gedrag, de laatste 48 uur, activiteit per uur, Zenarmor, landen/ASN, VLAN-verkeer, meldingen, bevindingen
// en de volledige tijdlijn. Instellen (naam = alias, notitie, bekend, bewaken), quarantaine en de blokkadestatus staan bovenaan.
import { h, svg } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, tijd, dag, bytes, getal, rel, datum, notatie } from '../core/fmt.js';
import { card, hd, tag, dot, meter, empty, fout, callout } from '../ui/kaart.js';
import { gauge, line, bars, hbars, sparkline } from '../ui/grafiek.js';
import { dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { rich, entiteit } from '../ui/entiteit.js';
import { quarantaineDialoog, quarantaineKlaar } from '../ui/acties.js';
import { incRij, evChips, DETNAAM, DETICOON, TOESTAND, ADVIES, apparaatIcoon, ipId, ernstTag } from '../ui/inzicht.js';
import * as fx from '../core/fx.js';

export const titel = 'Toestel';
const niveauKleur = n => n === 'hoog' ? 'var(--err)' : n === 'midden' ? 'var(--mid)' : n === 'laag' ? 'var(--c1)' : 'var(--dim)';
const SEV = ['laag', 'midden', 'hoog'];
const isIp = s => /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || /^[0-9a-f:]+:[0-9a-f:]*$/i.test(s) && s.includes('::');

export default async function toestel(params, ctx) {
  const sleutelOfIp = decodeURIComponent(params[0] || '');
  if (!sleutelOfIp) { location.hash = '#toestellen'; return h('div'); }
  const ip = isIp(sleutelOfIp) ? sleutelOfIp : null;
  let T = null, T3 = null, APP = null, PROF = null, Q = null, TL = null, PLEK = null;
  async function laad() {
    const lijst = await get('/api/apparaten').catch(() => null);
    APP = (lijst?.apparaten || []).find(a => (ip && a.ip === ip) || a.sleutel === sleutelOfIp) || null;
    const ipx = ip || APP?.ip;
    [T, T3, PROF, Q] = await Promise.all([
      ipx ? get('/api/inzicht/toestel' + qs({ ip: ipx }), { vers: true }).catch(e => ({ fout: e })) : null,
      ipx ? get('/api/inzicht/toestel3' + qs({ ip: ipx }), { vers: true }).catch(() => null) : null,
      APP ? get('/api/apparaat' + qs({ k: APP.sleutel }), { vers: true }).catch(() => null) : null,
      get('/api/quarantaine').catch(() => null)]);
    // ext45: waar zit het toestel (AP/SSID/signaal of switchpoort uit de poortkaart) — stil als de netwerkmodule er niet is
    PLEK = (ipx || APP?.sleutel) ? await get('/api/inzicht/netwerk/plek' + qs(ipx ? { ip: ipx } : { k: APP.sleutel }), { vers: true }).catch(() => null) : null;
    if (T?.fout && !APP) throw T.fout;
  }
  try { await laad(); } catch (e) { return h('div', h('.hd', h('a', { href: '#toestellen' }, '‹ toestellen')), fout(e, () => location.reload())); }
  const IP = ip || APP?.ip || '';

  const wortel = h('div');
  const tlBody = h('div', h('.empty', 'tijdlijn laden…'));
  async function laadTijdlijn() {
    try { TL = await get('/api/tijdlijn' + qs({ q: IP || sleutelOfIp }), { vers: true }); } catch (e) { tlBody.replaceChildren(e.status === 404 ? empty('Nog niets bekend over dit toestel.') : fout(e)); return; }
    tekenTijdlijn();
  }
  let tlFilter = '';
  function tekenTijdlijn() {
    const ev = TL?.events || [];
    const bronnen = [...new Set(ev.map(e => e.bron))];
    const zicht = ev.filter(e => !tlFilter || e.bron === tlFilter);
    const perDag = new Map();
    for (const e of zicht.slice(0, 300)) { const k = datum(e.ts)?.toDateString() || '?'; if (!perDag.has(k)) perDag.set(k, []); perDag.get(k).push(e); }
    tlBody.replaceChildren(
      h('.row', { style: { marginBottom: '8px' } }, ['', ...bronnen].map(b => h('button.mini', { type: 'button', class: tlFilter === b ? 'on' : '', 'aria-pressed': String(tlFilter === b), onclick: () => { tlFilter = b; tekenTijdlijn(); } }, b || 'alles'))),
      zicht.length ? h('div.tijdlijn-dagen', [...perDag.entries()].map(([d, es]) => h('div',
        h('.sectie-t', datum(es[0].ts)?.toLocaleDateString(notatie(), { weekday: 'long', day: 'numeric', month: 'long' }) || d),
        h('ul.tl', es.map(e => h('li', { class: e.sev === 'hoog' ? 'hoog' : e.sev === 'midden' ? 'midden' : '' },
          e.extra ? h('details.more', h('summary', h('span.t', tijd(e.ts) + ' · ' + e.bron + ' '), rich(e.tekst)), h('pre', e.extra))
            : [h('span.t', tijd(e.ts) + ' · ' + e.bron), h('br'), rich(e.tekst)])))))) : empty('Nog niets bekend over dit toestel.'),
      h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '6px 0 0' } }, `${ev.length} gebeurtenissen` + (TL?.mac ? ` · ${TL.mac}` : '')));
  }

  function instellen() {
    if (!APP) { toast('Dit toestel staat (nog) niet in de inventaris: instellen kan pas na de volgende analyse.', 'err'); return; }
    const t = PROF?.toestel || APP;
    const naamIn = h('input.inp#t-naam', { type: 'text', value: t.alias || '', placeholder: t.naam || 'bv. Tv woonkamer', maxlength: 60 });
    const notIn = h('textarea.inp', { placeholder: 'notitie / beschrijving (optioneel)', maxlength: 300 }, t.notitie || '');
    const bek = h('input', { type: 'checkbox', checked: !!t.bekend }), bew = h('input', { type: 'checkbox', checked: !!t.bewaken });
    const msg = h('span.muted', { role: 'status', style: { fontSize: '12px' } });
    // ext45: poortkaart — op welke switchpoort zit dit toestel (een Easy Smart-switch weet dat zelf niet)
    const bd = PLEK?.bedraad;
    const swSel = h('select.inp', { 'aria-label': 'switch', style: { width: 'auto' } }, h('option', { value: '' }, '— geen switchpoort —'));
    const poortIn = h('input.inp', { type: 'number', min: 1, max: 64, value: bd?.poort || '', placeholder: 'poort', 'aria-label': 'poort', style: { maxWidth: '90px' } });
    const poortRij = h('div', { style: { marginTop: '10px', display: 'none' } }, h('label.chk', 'Switchpoort (poortkaart)'), h('.row', swSel, poortIn));
    get('/api/inzicht/netwerk/instellingen').then(ins => {
      const sws = (ins?.switches || []).filter(x => x.id);
      if (!sws.length) return;
      sws.forEach(x => swSel.append(h('option', { value: x.id, selected: bd?.switch === x.id }, x.naam)));
      poortRij.style.display = '';
    }).catch(() => null);
    dialog('toestel ' + (t.ip || t.sleutel), h('div',
      h('label.chk', { for: 't-naam' }, 'Naam (wordt een alias, ook voor de AI)'), naamIn,
      h('div', { style: { marginTop: '8px' } }, notIn),
      h('label.chk', { style: { display: 'flex', marginTop: '8px' } }, bek, 'Bekend toestel (keurt de melding "nieuw apparaat" goed)'),
      h('label.chk', { style: { display: 'flex', marginTop: '4px' } }, bew, 'Waarschuw als het langer dan 2 u offline is'),
      poortRij,
      h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, msg, h('span', { style: { flex: 1 } }), h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'),
        h('button.btn', { type: 'button', onclick: async e => {
          const b = e.currentTarget; b.disabled = true; msg.textContent = 'opslaan…';
          try {
            await post('/api/apparaat', { k: t.sleutel, naam: naamIn.value.trim(), notitie: notIn.value.trim(), bekend: bek.checked, bewaken: bew.checked });
            const sw = swSel.value, pt = Number(poortIn.value);
            if (sw && pt && (sw !== bd?.switch || pt !== bd?.poort)) {
              if (bd?.switch) await post('/api/inzicht/netwerk/poortkaart', { switch: bd.switch, poort: bd.poort, wis: true });
              await post('/api/inzicht/netwerk/poortkaart', { switch: sw, poort: pt, rol: 'toestel', toestel: t.sleutel });
            } else if (!sw && bd?.switch) await post('/api/inzicht/netwerk/poortkaart', { switch: bd.switch, poort: bd.poort, wis: true });
            toast('Opgeslagen', 'ok'); fx.vonk(); sluit(); vergeet(); await laad(); teken();
          } catch (x) { msg.textContent = x.message || 'mislukt'; b.disabled = false; }
        } }, 'Opslaan'))), { smal: true, focus: '#t-naam' });
  }

  function teken() {
    const t = PROF?.toestel || APP || {};
    const info = T?.info || {};
    const naam = t.alias || T?.naam || t.naam || info.naam || IP;
    const r = T?.risico;
    const actQ = (Q?.lijst || []).find(x => x.ip === IP && x.actief);
    const online = APP ? APP.online : null;
    const kop = h('section.card.rim', { 'aria-label': 'toestel' }, h('.body', { style: { display: 'flex', gap: '16px', flexWrap: 'wrap', alignItems: 'center' } },
      r ? gauge(r.score, { lab: 'risico', w: 130, hoogIsGoed: false }) : h('.prio', { style: { width: '64px', height: '64px', fontSize: '30px' } }, apparaatIcoon(naam, t.vendor || info.vendor)),
      h('div', { style: { flex: 1, minWidth: '240px' } },
        h('h2', { style: { fontSize: '18px' } }, apparaatIcoon(naam, t.vendor || info.vendor) + ' ' + naam),
        h('.row', { style: { margin: '4px 0' } }, IP ? tag(IP) : null, (t.mac || info.mac) ? tag(t.mac || info.mac) : null, T?.vlan ? tag('netwerk ' + T.vlan) : t.intf ? tag(t.intf) : null,
          online != null ? tag(online ? 'online' : 'offline', online ? 'ok' : '') : null, T?.p2p ? tag('P2P (gemeten)', 'acc') : null,
          (t.bekend ?? info.bekend) ? tag('bekend', 'ok') : tag('niet als bekend gemarkeerd', 'mid'), t.nieuw || APP?.nieuw ? tag('nieuw', 'mid') : null, t.bewaken ? tag('bewaakt', 'ai') : null,
          actQ ? tag('🚧 in quarantaine', 'warn') : null,
          PLEK?.draadloos ? h('a', { href: '#netwerk/clients', title: 'Omada: AP · SSID · signaal' }, tag(`📶 ${PLEK.draadloos.ap || 'AP'} · ${PLEK.draadloos.ssid || '?'}`
            + (PLEK.draadloos.rssi != null ? ` · ${PLEK.draadloos.rssi} dBm` : '') + (PLEK.draadloos.actief ? '' : ' (nu niet verbonden)'), PLEK.draadloos.actief ? 'acc' : '')) : null,
          PLEK?.bedraad ? h('a', { href: '#netwerk/switches', title: 'switchpoort uit jouw poortkaart' }, tag(`🔌 ${PLEK.bedraad.switch_naam} poort ${PLEK.bedraad.poort} (jouw koppeling)`
            + (PLEK.bedraad.link === false ? ' · geen link' : PLEK.bedraad.snelheid ? ' · ' + PLEK.bedraad.snelheid : ''), PLEK.bedraad.link === false ? 'warn' : 'acc')) : null),
        h('.muted', [t.vendor || info.vendor, [t.os, t.soort].filter(Boolean).join(' · '), t.eerst || info.eerst ? 'eerst gezien ' + dagTijd(t.eerst || info.eerst) : '', t.laatst || info.laatst ? 'laatst ' + rel(t.laatst || info.laatst) : ''].filter(Boolean).join(' · ')),
        t.notitie ? h('p', { style: { margin: '4px 0 0', fontSize: '12px' } }, '📝 ' + t.notitie) : null,
        r ? h('p.muted', { style: { margin: '4px 0 0', fontSize: '12px' } }, `risico ${r.niveau} · plaats ${r.rang ?? '—'} · laatste 30 dagen`) : null),
      h('.row', { style: { alignSelf: 'flex-start' } },
        h('button.btn.sm.alt', { type: 'button', onclick: instellen }, '✎ Instellen'),
        IP ? h('button.btn.sm.alt', { type: 'button', onclick: () => quarantaineDialoog(IP, naam, async () => { vergeet(); await laad(); teken(); }) }, actQ ? '🔓 Quarantaine opheffen' : '🚧 Quarantaine…') : null,
        h('a.btn.sm.alt', { href: '#toestel-tijdlijn', onclick: e => { e.preventDefault(); document.getElementById('toestel-tijdlijn')?.scrollIntoView({ behavior: 'smooth' }); } }, '🕒 Tijdlijn'),
        // ext57: 🔎 IP-analyse met dit adres als filter (aanmeldingen op dit toestel, verbindingen vanaf dit toestel)
        IP ? [h('a.btn.sm.alt', { href: '#ipanalyse/aanmeldingen/naar/' + IP }, '🔑 Aanmeldingen'), h('a.btn.sm.alt', { href: '#ipanalyse/verbindingen/van/' + IP }, '🔗 Verbindingen')] : null)));

    const blok = T3?.blokkade;
    const blokBanner = blok ? h('.callout', { class: (ADVIES[blok.advies] || [])[2] || 'mid', style: { marginTop: '12px' } },
      h('b', `🚫 ${(TOESTAND[blok.toestand] || [blok.toestand])[0]}${(blok.door || []).length ? ' door ' + blok.door.join(', ') : ''}`), h('br'), rich(blok.advies_tekst || ''),
      h('.row', { style: { marginTop: '8px' } }, h('a.btn.sm', { href: '#geblokkeerd/' + IP }, 'Waarom, en vrijgeven →'))) : null;

    const kaarten = [];
    // risico
    const rr = T?.risico_reeks || [];
    kaarten.push(card('risico · 30 dagen', rr.length > 1 ? line(rr.map(x => x.score), rr.map(x => x.dag.slice(8) + '/' + x.dag.slice(5, 7)), { h: 150, col: niveauKleur(r?.niveau), min: 0, max: 100, band: 60, label: 'risicoscore per dag' })
      : h('div', r ? h('p', { style: { margin: '0 0 6px' } }, 'Score vandaag ', h('b', getal(r.score, 1)), '.') : null, empty('Nog te weinig dagen voor een verloop.')), { cls: 's7' }));
    kaarten.push(card('waar de punten vandaan komen', (r?.delen || []).length ? h('ul.lst', r.delen.map(d => h('li', h('.g', h('b', d.label), h('span', rich(d.tekst || ''))),
      meter(100 * (d.p || 0) / (d.max || 1), 'var(--mid)'), h('span.num', `${getal(d.p, 1)} / ${d.max}`)))) : empty('Geen risicopunten.'), { cls: 's5' }));
    // incidenten
    if ((T3?.incidenten || []).length) kaarten.push(card(`🚨 incidenten (${T3.incidenten.length})`, h('ul.lst', T3.incidenten.map(i => incRij(i))), { cls: 's12' }));
    // patronen
    const det = T3?.detecties || [];
    kaarten.push(card(`🧬 patronen (30 dagen, ${det.length})`, det.length ? h('ul.lst', det.map(x => h('li', h('span', { 'aria-hidden': 'true', style: { fontSize: '16px' } }, DETICOON[x.soort] || x.icoon || '🧬'),
      h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(x.titel)), h('span', `${dagTijd(x.eerst)} → ${dagTijd(x.laatst)} · ernst ${getal(x.ernst, 0)} · vertrouwen ${getal(x.vertrouwen, 1)}${x.status === 'normaal' ? ' · als normaal gemarkeerd' : ''}`),
        h('span', evChips(x.bewijs, 4)))))) : empty('Geen afwijkende patronen.'), { cls: 's6', foot: [h('a', { href: '#patronen' }, 'alle patronen ›')] }));
    // toepassingen
    const apps = T3?.apps?.apps || [], nieuwApps = T3?.apps?.nieuw || [];
    const maxPct = Math.max(1, ...apps.map(a => a.pct_bytes || 0));
    kaarten.push(card('📦 toepassingen (7 dagen)', apps.length ? h('div', h('ul.lst', apps.slice(0, 10).map(a => h('li', h('.g', h('b', (a.risico ? '⚠️ ' : '') + a.app), h('span', `${bytes(a.bytes)} · ${getal(a.flows)} metingen`)),
      meter(100 * (a.pct_bytes || 0) / maxPct, a.risico ? 'var(--err)' : 'var(--acc)'), h('span.num', getal(a.pct_bytes, 1) + '%')))),
    nieuwApps.length ? h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))', margin: '6px 0 0' } }, 'Nieuw: ' + nieuwApps.slice(0, 6).map(n => `${n.app} (${dagTijd(n.eerst)})`).join(', ')) : null)
      : empty('Nog geen app-herkenning voor dit toestel.'), { cls: 's6' }));
    // bestemmingen
    const con = T3?.contacten || [];
    kaarten.push(card('🌐 belangrijkste bestemmingen (7 dagen)', con.length ? h('ul.lst', con.slice(0, 12).map(c => h('li', h('span', { 'aria-hidden': 'true' }, c.vlag || '🌐'),
      h('.g', h('b', rich(c.ip + (c.poort ? ':' + c.poort : '')), c.app ? h('span.dim', ' ' + c.app) : null, c.lijsten ? tag(c.lijsten, 'warn') : null),
        h('span', `↑ ${bytes(c.up)} ↓ ${bytes(c.down)} · ${getal(c.n)}× · ${c.richting === 'in' ? 'inkomend' : 'uitgaand'} · laatst ${dagTijd(c.laatst)}`))))) : empty('Nog geen bestemmingen gemeten.'), { cls: 's6' }));
    // DNS
    const dns = T3?.dns || [];
    kaarten.push(card('🧭 DNS (24 uur)', dns.length ? h('ul.lst', dns.map(x => h('li', h('.g', h('b', { style: { fontWeight: 400 } }, rich(x.dom))), x.nx ? tag(x.nx + ' NX', x.nx === x.n ? 'mid' : '') : null, h('span.num.muted', getal(x.n)))))
      : empty('Geen DNS-opvragingen gezien (of de DNS-log wordt niet gelezen).'), { cls: 's6' }));
    // gedrag
    const g = T?.gedrag || {};
    kaarten.push(card('gedragsverandering (laatste 2 uur)', g.status === 'leert' ? h('p.muted', `Leert nog: ${g.dagen}/${g.nodig} dagen metingen.`)
      : g.status !== 'ok' ? h('p.muted', 'Geen recente metingen van dit toestel.')
        : h('div', h('.niveau-groot', { style: { color: g.score >= 7 ? 'var(--err)' : g.score >= 4 ? 'var(--mid)' : 'var(--ok)' } }, getal(g.score, 1) + '/10'),
          (g.afwijkingen || []).length ? h('ul.klein-lijst', g.afwijkingen.map(a => h('li', rich(a.tekst)))) : h('p.muted', 'Gedraagt zich zoals gewoonlijk.'),
          (g.nieuw || []).map(n => h('p.muted', { style: { margin: '2px 0', fontSize: '12px' } }, rich(n)))), { cls: 's6' }));
    // laatste 48 uur
    const re = T?.reeks || [], nm = T?.normaal || {};
    const mini = (k, lab, col, fmtv = getal) => re.length ? h('div', { style: { marginBottom: '8px' } }, h('.muted.klein-kop', lab),
      bars(re.map(x => x[k] || 0), re.map(x => tijd(x.t)), { h: 70, col, label: lab, eenheid: '' }),
      h('.dim', { style: { fontSize: 'max(11px,var(--klein))' } }, `nu ${fmtv(re[re.length - 1]?.[k] || 0)}` + (nm[k]?.tekst ? ' · normaal ' + nm[k].tekst : ''))) : null;
    kaarten.push(card('laatste 48 uur', re.length ? h('div', mini('flows', 'verbindingen per meting', 'var(--acc)'), mini('dns', 'DNS-opvragingen per meting', 'var(--c3)'), mini('up', 'upload per uur', 'var(--mid)', bytes))
      : empty('Nog geen verkeersmetingen voor dit toestel.'), { cls: 's6' }));
    // activiteit per uur (inventaris)
    if (PROF?.profiel) kaarten.push(card(`activiteit per uur (verbindingen)`, uurProfiel(PROF.profiel), { cls: 's6', foot: [h('span', `grijs = gemiddeld per uur (${PROF.profiel.dagen} d) · licht = vandaag · rood = veel meer dan normaal`)] }));
    // Zenarmor
    const z = PROF?.zen;
    if (z) kaarten.push(card(`Zenarmor (48 u): ${getal(z.n)} verb., ${bytes(z.uit)} uit`, h('.grid', { style: { gap: '10px' } },
      h('.s6', h('.muted.klein-kop', 'Apps'), (z.apps || []).length ? hbars(z.apps.map(([n, v]) => [n, v, 'var(--c1)'])) : h('.dim', '-')),
      h('.s6', h('.muted.klein-kop', 'Landen'), (z.landen || []).length ? hbars(z.landen.map(([n, v]) => [n, v, 'var(--c2)'])) : h('.dim', '-')),
      h('.s12', h('.muted.klein-kop', 'Bestemmingen'), (z.hosts || []).length ? hbars(z.hosts.map(([n, v]) => [n, v, 'var(--c3)'])) : h('.dim', '-'), PROF.extra ? h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))', whiteSpace: 'pre-line' } }, rich(PROF.extra)) : null)),
    { cls: 's6' }));
    // landen en netwerken
    if (T && !T.fout) kaarten.push(card('landen en netwerken', h('div',
      h('p', { style: { margin: '0 0 6px' } }, (T.landen || []).length ? T.landen.slice(0, 12).map(l => `${l.vlag || ''} ${l.naam || l.land} (${getal(l.flows)})`).join(' · ') : h('span.muted', 'nog geen')),
      h('.muted.klein-kop', 'Netwerken (ASN)'), (T.asn || []).length ? h('p', { style: { margin: 0, fontSize: '12px' } }, T.asn.slice(0, 10).map(a => `AS${a.asn} ${a.naam || ''} (${getal(a.flows)})`).join(' · ')) : h('.dim', '—'),
      h('.muted.klein-kop', 'DNS buiten de firewall om'), (T.dns || []).length ? h('ul.klein-lijst', T.dns.map(x => h('li', rich(`${x.server} (${String(x.soort).toUpperCase()}, ${x.n}×)`)))) : h('.dim', 'geen'),
      h('.muted.klein-kop', 'Dreigingslijsten'), (T.dreiging || []).length ? h('ul.klein-lijst', T.dreiging.map(x => h('li', '⚠️ ', rich(`${x.ip} · ${x.lijst} · ${x.richting === 'in' ? 'inkomend' : 'uitgaand'} · poort ${x.poort} · ${x.n}×`), h('span.dim', ' ' + dagTijd(x.laatst))))) : h('.dim', 'geen')), { cls: 's6' }));
    // VLAN-verkeer
    if (T && !T.fout) kaarten.push(card("verkeer met andere VLAN's", (T.paren || []).length ? h('ul.lst', T.paren.map(p => h('li', h('.g', h('b', { style: { fontWeight: 400 } }, rich(`${p.src_naam || p.src} [${p.src_net}] → ${p.dst_naam || p.dst} [${p.dst_net}]`)), h('span', `${p.proto}/${p.poort || 'dyn'} · ${getal(p.n)}×`)),
      tag(p.status, p.status === 'nieuw' ? 'mid' : p.status === 'ok' ? 'ok' : '')))) : empty("Geen verkeer met andere VLAN's gezien."), { cls: 's6' }));
    // open meldingen (verslag)
    const its = PROF?.items || [];
    kaarten.push(card(`open meldingen (${its.length})`, its.length ? h('ul.lst', its.map(i => h('li', h('span.sev', { class: i.sev }, i.sev), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(i.titel))), h('span.dim', i.cat))))
      : empty('Geen open meldingen in het verslag.'), { cls: 's6', foot: [h('a', { href: '#verslag' }, 'naar het verslag ›')] }));
    // bevindingen
    const bev = T?.bevindingen || [];
    kaarten.push(card('bevindingen (30 dagen)', bev.length ? h('ul.lst', bev.slice(0, 25).map(b => h('li', h('span.muted.num', { style: { minWidth: '48px' } }, b.dag ? b.dag.slice(8) + '/' + b.dag.slice(5, 7) : ''), ernstTag(SEV[b.sev] || 'laag'),
      h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(b.titel))), h('span.dim', (b.ev || 0) + '×')))) : empty('Geen bevindingen in 30 dagen.'), { cls: 's6' }));
    if ((T?.gebeurtenissen || []).length) kaarten.push(card('gebeurtenissen', h('ul.tl', T.gebeurtenissen.map(e => h('li', h('span.t', dagTijd(e.ts) + ' · ' + e.soort), h('br'), rich(e.tekst)))), { cls: 's6' }));
    kaarten.push(h('section.card.s12', { id: 'toestel-tijdlijn', 'aria-label': 'tijdlijn' }, h('.bar', h('.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('span.ttl', 'root@labsentry:~# ', h('b', '🕒 tijdlijn')), h('span.sp'), h('span.dim', 'alles over dit toestel, chronologisch')), h('.body', tlBody)));

    wortel.replaceChildren(h('.hd', h('a', { href: '#toestellen' }, '‹ toestellen')), kop, blokBanner, T?.fout ? h('.callout.mid', { style: { marginTop: '12px' } }, 'Inzicht kent dit toestel (nog) niet: ' + (T.fout.message || T.fout)) : null,
      h('.grid', { style: { marginTop: '14px' } }, kaarten));
  }
  teken();
  laadTijdlijn();

  let t = null;
  ctx.op('gebeurtenis', g => {
    if (!IP || !String(g?.tekst || '').includes(IP) && g?.bron !== 'taak') return;
    clearTimeout(t);
    t = setTimeout(async () => { if (!ctx.actueel()) return; try { vergeet(); await laad(); teken(); laadTijdlijn(); } catch { /* */ } }, 2500);
  });
  ctx.opruimen.push(() => clearTimeout(t));
  return wortel;
}

/** 24 uurvakken: grijs = gemiddeld, smaller = vandaag (tot het huidige uur; rood als veel meer dan normaal). */
function uurProfiel(p) {
  const W = 600, H = 120, L = 26, B = 18, T = 6;
  const gem = p.gem || [], vd = p.vandaag || [];
  const mx = Math.max(10, ...gem, ...vd);
  const bw = (W - L - 4) / 24, nu = new Date().getHours();
  const g = svg('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'verbindingen per uur: gemiddeld en vandaag' });
  [0, .5, 1].forEach(f => { const y = T + (H - T - B) * (1 - f); g.append(svg('line', { class: 'gl', x1: L, x2: W - 2, y1: y, y2: y }), svg('text', { x: L - 4, y: y + 3, 'text-anchor': 'end' }, String(Math.round(mx * f)))); });
  for (let u = 0; u < 24; u++) {
    const x = L + u * bw, hg = (gem[u] || 0) / mx * (H - T - B);
    g.append(svg('rect', { class: 'staaf', x: x + 2, y: H - B - hg, width: bw - 4, height: hg, fill: 'var(--muted)', opacity: .35, rx: 2, style: `--i:${u}` }, svg('title', null, `${u}u gemiddeld ${Math.round(gem[u] || 0)}`)));
    if (u <= nu) {
      const v = vd[u] || 0, hv = v / mx * (H - T - B), hoog = v > 3 * Math.max(gem[u] || 0, 5);
      g.append(svg('rect', { class: 'staaf', x: x + bw * .3, y: H - B - hv, width: bw * .4, height: hv, fill: hoog ? 'var(--err)' : 'var(--text)', opacity: hoog ? .95 : .7, rx: 1.5, style: `--i:${u}` }, svg('title', null, `${u}u vandaag ${v}`)));
    }
    if (u % 3 === 0) g.append(svg('text', { x: x + bw / 2, y: H - 4, 'text-anchor': 'middle' }, u + 'u'));
  }
  return g;
}
