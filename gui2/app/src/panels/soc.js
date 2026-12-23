// panels/soc.js — SOC-overzicht: dreigingsniveau + netwerkscore, KPI's die live meetellen, nu belangrijk, next-gen firewall 24 u,
// open incidenten, briefing, risico per toestel, bronnen en de laatste gebeurtenissen. Bronnen: /api/inzicht/start (v4),
// de SSE-toestand (verslag, run, niveau) en /api/runinfo. Bij een incident- of blokkadegebeurtenis wordt alleen herladen wat nodig is.
import { h } from '../core/dom.js';
import { get, vergeet } from '../core/api.js';
import { store } from '../core/store.js';
import { lees, zet } from '../core/prefs.js';
import { link } from '../core/router.js';
import { tijd, rel, getal, kort, duur, dagTijd } from '../core/fmt.js';
import { card, hd, kpi, badge, prio, graad, dot, tag, empty, fout, callout } from '../ui/kaart.js';
import { gauge, sparkline, hbars, donut, REEKS } from '../ui/grafiek.js';
import { rich } from '../ui/entiteit.js';
import { faseNaam } from '../ui/inzicht.js';
import { startRun } from '../ui/schil.js';

const CLAIM = { c2: 'C2', phishing: 'phishing', exploit: 'exploit', kwetsbaar: 'kwetsbaar', spoofing: 'spoofing', onversleuteld: 'onversleuteld', datalek: 'datalek',
  download: 'malware-download', mailspoof: 'mail-spoofing', lookalike: 'lookalike', scan: 'scan', exfiltratie: 'exfiltratie', beacon: 'beacon', tor: 'Tor' };
const BRONNAAM = { dns: 'DNS-log (Unbound)', fwlog: 'firewall-log', crowdsec: 'CrowdSec', zen: 'Zenarmor-push', maltrail: 'Maltrail', pftabel: 'pf-tabellen',
  arp: 'ARP-tabel', syslog: 'systeemlog', firmware: 'firmware', audit: 'pkg audit', mail: 'mail (SPF/DMARC)', lookalike: 'lookalikes' };

export const titel = 'SOC';

export default async function soc(params, ctx) {
  let s, ri;
  try { [s, ri] = await Promise.all([get('/api/inzicht/start'), get('/api/runinfo').catch(() => ({}))]); }
  catch (e) { return h('div', hd('SOC-overzicht'), fout(e, () => location.reload())); }

  // overzicht (v2: minpunten, wat veranderde, vooruitblik, terugkerend) en soc (v3: oorzaken, AI-controle, stil) komen erbij
  const extra = Promise.all([get('/api/inzicht/overzicht').catch(() => null), get('/api/inzicht/soc').catch(() => null)]);

  // ------------------------------------------------------------ run (live)
  const runVak = h('div');
  const tekenRun = () => {
    const r = store.state.run || {};
    runVak.replaceChildren(r.bezig ? callout('ai', { style: { marginBottom: '14px' } },
      h('b', 'AI-run bezig' + (r.fase ? ': ' + r.fase : '')), h('span.muted', ` · sinds ${tijd(r.sinds)}` + (r.verwacht_s ? ` · vorige duurde ${duur(r.verwacht_s)}` : '')),
      r.ai ? h('span', { title: r.ai.reden || r.ai.soort || '' }, ' · zonder AI') : null,     // ext55: de AI-wachter zette het model uit
      h('.progress' + (r.pct ? '' : '.anim'), { style: { marginTop: '6px' }, role: 'progressbar', 'aria-valuenow': r.pct || 0, 'aria-valuemin': 0, 'aria-valuemax': 100 }, h('i', { style: { '--w': (r.pct || 100) + '%' } }))) : '');
  };
  tekenRun();
  ctx.bij('run', tekenRun);

  // ------------------------------------------------------------ niveau + score
  // nog niets gekoppeld of gemeten: geen groen en geen score, wel wat er te doen staat
  const leeg = s.niveau?.niveau === 'onbekend';
  const ok = leeg ? '' : 'ok';
  const leegVak = !leeg ? null : callout('mid', { style: { marginBottom: '14px' } }, s.leeg === 'sleutel'
    ? [h('b', 'Nog niet gekoppeld.'), ' ', h('span', 'LabSentry kreeg nog geen gegevens. Zet de API-sleutel van OPNsense in /etc/aiverslag.env en herstart aiverslag-web; de zelftest toont wat er ontbreekt.')]
    : [h('b', 'Nog geen gegevens.'), ' ', h('span', 'De eerste meting komt binnen 10 minuten. Duurt het langer, dan toont de zelftest wat er ontbreekt.')],
  h('.row', { style: { marginTop: '8px' } }, h('a.btn.alt', { href: '#zelftest' }, '🩺 Zelftest')));
  // installaties van vóór 1.8.4 konden zonder login blijven staan: melden tot er een login is of tot je het op dit toestel wegklikt
  const loginVak = s.weblogin !== false || lees('geen_login_ok') ? null : callout('mid', { style: { marginBottom: '14px' } },
    h('b', 'Geen weblogin.'), ' ', h('span', 'Iedereen op je netwerk die deze server bereikt, kan LabSentry openen: zet WEB_USER en WEB_PASS in /etc/aiverslag.env en herstart aiverslag-web.'),
    h('.row', { style: { marginTop: '8px' } }, h('button.btn.alt', { type: 'button', onclick: () => { zet('geen_login_ok', true); loginVak.remove(); } }, 'Niet meer tonen')));
  const nivTekst = h('.niveau-groot'), redenen = h('ul', { style: { margin: '4px 0 0', paddingLeft: '16px', fontSize: '12px' } });
  const nivKaart = h('section.card', { style: { marginBottom: '14px' }, 'aria-label': 'dreigingsniveau' }, h('.body', { style: { display: 'flex', gap: '16px', alignItems: 'center', flexWrap: 'wrap' } },
    h('.gauge', gauge(leeg ? null : s.score?.score ?? 0, { lab: 'netwerkscore', w: 150 }),
      h('div', h('.muted.klein-kop', 'dreigingsniveau'), nivTekst, redenen)),
    h('div', { style: { flex: 1, minWidth: '220px' } },
      h('.muted.klein-kop', 'netwerkscore ' + (s.score?.reeks?.length === 1 ? '1 dag' : `${s.score?.reeks?.length || 0} dagen`) + (s.score?.gisteren != null ? ` (gisteren ${s.score.gisteren})` : '')),
      sparkline(s.score?.reeks || [], { w: 420, h: 54, col: 'var(--acc)', min: 0, max: 100, vol: true, label: 'netwerkscore per dag' }),
      h('.muted', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '4px' } },
        'Laatste AI-run ' + (ri?.tijden?.ts ? `${dagTijd(ri.tijden.ts)} (${duur(ri.tijden.fasen?.totaal)})` : '—') +
        ' · 10-minutentaak ' + (s.run?.taak ? `${rel(s.run.taak)}` + (s.run.taak_s ? ` (${duur(s.run.taak_s)})` : '') : '—'))),
    h('.row', h('button.btn', { type: 'button', onclick: startRun }, '▶ Nu analyseren'), h('a.btn.alt', { href: '#dreiging' }, '🛰️ Briefing'), h('a.btn.alt', { href: '#verslag' }, '📋 Verslag'))));
  const tekenNiveau = (n = s.niveau) => {
    if (!n) return;
    nivTekst.className = 'niveau-groot ' + (n.niveau || '');
    nivTekst.textContent = n.niveau === 'onbekend' ? 'geen gegevens' : n.niveau || '—';
    redenen.replaceChildren(...(n.redenen || []).map(r => h('li', rich(r))));
    nivKaart.className = 'card niveau-' + (n.niveau || 'normaal');
  };
  tekenNiveau();
  ctx.bij('niveau', st => { if (st.niveau?.niveau) tekenNiveau(st.niveau); kInc.zet(st.niveau?.incidenten ?? s.incidenten_n, (st.niveau?.incidenten ?? 0) ? 'err' : ok); });

  // ------------------------------------------------------------ KPI's
  const v1 = store.state.v1;
  const blok = s.blokkades || {};
  const nBlok = (blok.volledig || 0) + (blok.mogelijk || 0) + (blok.gedeeltelijk || 0);
  const feeds = s.feeds || {};
  const bronFout = Object.values(s.bronnen?.v3 || {}).filter(b => b && b.ok === false && !b.nooit).length + Object.values(s.bronnen?.v4 || {}).filter(b => b && b.ok === false).length;
  const hoogPrio = (s.incidenten || []).filter(i => (i.prio || 0) >= 5.6).length;
  const kInc = kpi('open incidenten', s.incidenten_n ?? 0, { cls: s.incidenten_n ? 'err' : ok, d: hoogPrio + ' met hoge prioriteit', href: '#incidenten' });
  const kVer = kpi('hoog in verslag', v1?.n_hoog ?? '—', { cls: v1?.n_hoog ? 'err' : ok, d: (v1?.n_actie ?? '—') + ' met actie nodig', href: '#verslag' });
  const kOorz = kpi('oorzaken', '—', { d: 'één oorzaak, meerdere meldingen', href: '#oorzaken' });
  const kAi = kpi('AI bijgesteld', '—', { d: 'oordelen bijgesteld door bewijs', href: '#controle' });
  const topClaims = Object.entries(s.dreiging?.per_claim || {}).sort((a, b) => b[1] - a[1]).slice(0, 2).map(([k, n]) => `${n} ${CLAIM[k] || k}`).join(' · ');
  const kpis = h('.kpis', { style: { marginBottom: '14px' } },
    kInc, kVer,
    kpi('geblokkeerd', nBlok, { cls: blok.volledig ? 'err' : nBlok ? 'mid' : ok, d: (blok.onterecht || 0) + ' waarschijnlijk onterecht', href: '#geblokkeerd' }),
    kpi('detecties 48 u', s.dreiging?.detecties ?? 0, { cls: s.dreiging?.detecties ? 'mid' : ok, d: topClaims || 'geen', href: '#patronen' }),
    kpi('bronnen', `${feeds.ok ?? 0}/${feeds.aan ?? 0}`, { cls: feeds.fout || bronFout ? 'mid' : ok, d: (feeds.fout ? feeds.fout + ' feed(s) met fout · ' : '') + (bronFout ? bronFout + ' bron(nen) met fout' : 'feeds ok'), href: '#dreiging' }),
    kpi('firewall 24 u', kort(s.ngfw?.firewall?.blok ?? 0), { klein: 'geblokkeerd', d: `in ${kort(s.ngfw?.firewall?.blok_in ?? 0)} · uit ${kort(s.ngfw?.firewall?.blok_uit ?? 0)}`, href: '#patronen' }),
    kOorz, kAi);
  ctx.bij('v1', st => { kVer.zet(st.v1?.n_hoog ?? 0, st.v1?.n_hoog ? 'err' : ok); kVer.querySelector('.d').textContent = (st.v1?.n_actie ?? 0) + ' met actie nodig'; });

  // ------------------------------------------------------------ kaarten
  const nuBody = h('div');
  const tekenNu = lijst => nuBody.replaceChildren(lijst?.length ? h('ul.lst', lijst.map(n => h('li.click', { tabindex: 0, role: 'link', onclick: () => { location.hash = link(n.link); }, onkeydown: e => { if (e.key === 'Enter') location.hash = link(n.link); } },
    h('span', { 'aria-hidden': 'true', style: { fontSize: '16px' } }, n.icoon || '•'),
    h('.g', h('b', n.titel), h('span', n.ernst != null ? badge(n.ernst, n.vertrouwen, n.graad) : n.tekst || '')), h('span.muted', '›')))) : empty(leeg ? 'Nog geen gegevens.' : 'Niets dringend. 🎉'));
  tekenNu(s.nu);

  const ngfw = s.ngfw || {};
  const ngRijen = [
    ['DNS geblokkeerd', ngfw.dns?.blok, REEKS[0]], ['DNS nieuwe domeinen', ngfw.dns?.nieuw, REEKS[0]], ['DNS NXDOMAIN', ngfw.dns?.nx, REEKS[0]],
    ['firewall in (blok)', ngfw.firewall?.blok_in, REEKS[1]], ['firewall uit (blok)', ngfw.firewall?.blok_uit, REEKS[1]],
    ['CrowdSec-alerts', ngfw.crowdsec?.alerts, REEKS[2]], ['CrowdSec-bans', ngfw.crowdsec?.bans, REEKS[2]],
    ['Maltrail', ngfw.maltrail?.n, REEKS[3]], ['Zenarmor dreiging', ngfw.zenarmor?.dreiging, REEKS[4]], ['Zenarmor blok', ngfw.zenarmor?.blok, REEKS[4]],
  ].filter(r => r[1] != null);
  const claims = Object.entries(s.dreiging?.per_claim || {}).sort((a, b) => b[1] - a[1]);
  const ngfwKaart = card('next-gen firewall · 24 u', h('.grid', { style: { gap: '10px' } },
    h('.s8', hbars(ngRijen.map(r => [r[0], r[1] || 0, r[2]]), { fmt: kort })),
    h('.s4', { style: { display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '6px' } },
      claims.length ? donut(claims.map(([k, n], i) => [CLAIM[k] || k, n, REEKS[i % 6]]), { label: 'detecties per soort', midden: String(s.dreiging?.detecties ?? 0) }) : empty('geen detecties'),
      h('.muted', { style: { fontSize: 'max(10.5px,var(--klein))', textAlign: 'center' } }, 'open detecties per soort (48 u)'))),
  { cls: 's7', foot: [h('span', `${getal(ngfw.dns?.n)} DNS-opvragingen · ${getal(ngfw.detecties)} detecties`), h('span.sp'), h('a', { href: '#patronen' }, 'alle patronen ›')] });

  const incBody = h('div');
  const tekenInc = lijst => incBody.replaceChildren(lijst?.length ? h('ul.lst', lijst.map(i => h('li.click', { tabindex: 0, role: 'link', onclick: () => { location.hash = '#incident/' + i.id; }, onkeydown: e => { if (e.key === 'Enter') location.hash = '#incident/' + i.id; } },
    prio(i.prio, i.ernst, i.vertrouwen), h('.g', h('b', rich(i.titel)), h('span', ...(i.fasen || []).flatMap((f, n) => [n ? ' → ' : '', h('span', faseNaam(f)[2])]), ' · ' + rel(i.laatst))), h('span.muted', '›')))) : empty('Geen open incidenten.'));
  tekenInc(s.incidenten);
  const incKaart = card('open incidenten', incBody, { cls: 's5', foot: [h('a', { href: '#incidenten' }, 'alle incidenten ›')] });

  const nuKaart = card('nu belangrijk', nuBody, { cls: 's7', foot: [h('span', 'gesorteerd op prioriteit · zonder dubbels met incidenten')] });

  const b = s.briefing;
  const punten = (b?.punten || []).map(p => Array.isArray(p) ? { ernst: p[0], titel: p[1], tekst: p[2], actie: p[3] } : p);
  const briefKaart = card('dagelijkse briefing' + (b?.dag ? ' · ' + b.dag : ''), b?.samenvatting || punten.length
    ? h('div', b.samenvatting ? h('p.hl', { style: { margin: '0 0 8px', fontWeight: 600 } }, rich(b.samenvatting)) : null,
      h('ul.lst', punten.slice(0, 4).map(p => h('li', tag(p.ernst || '•', p.ernst === 'hoog' ? 'warn' : p.ernst === 'midden' ? 'mid' : ''), h('.g', h('b', rich(p.titel || '')), p.tekst ? h('span', rich(p.tekst)) : null, p.actie ? h('span.ok', '→ ' + p.actie) : null)))))
    : empty(b?.fout ? 'Briefing mislukt: ' + b.fout : 'Nog geen briefing vandaag (de AI maakt ze na het ochtenduur).'), { cls: 's5', foot: [h('a', { href: '#dreiging' }, 'dreiging en briefing ›')] });

  const risico = (s.risico || []).map(t => [t.naam || t.ip, Math.round(t.score || 0), t.score >= 70 ? 'var(--err)' : t.score >= 40 ? 'var(--mid)' : 'var(--c1)', '#toestel/' + t.ip]);
  const riscoKaart = card('risico per toestel', hbars(risico, { leeg: 'Nog geen risicoscores.' }), { cls: 's4', foot: [h('a', { href: '#toestellen' }, 'alle toestellen ›')] });

  const bronnen = [...Object.entries(s.bronnen?.v3 || {}), ...Object.entries(s.bronnen?.v4 || {})];
  const bronKaart = card('bronnen', h('ul.lst', bronnen.map(([k, v]) => h('li', dot(v?.nooit ? 'off' : v?.ok ? 'ok' : 'err'),
    h('.g', h('b', BRONNAAM[k] || k), h('span', v?.nooit ? 'nog nooit gemeten (niet ingesteld?)' : v?.ok ? 'ok' + (v.ts ? ' · ' + rel(v.ts) : '') : (v?.fout || 'fout').slice(0, 120))))),
  h('li', dot(feeds.fout ? 'mid' : feeds.ok ? 'ok' : 'off'), h('.g', h('b', 'dreigingsfeeds (intel.db)'), h('span', `${feeds.ok ?? 0} van ${feeds.aan ?? 0} ok` + (feeds.laatst ? ' · ' + rel(feeds.laatst) : ''))))), { cls: 's4', tight: true });

  const evBody = h('div');
  const tekenEv = () => {
    const evs = store.state.events.slice(0, 8);
    evBody.replaceChildren(evs.length ? h('ul.lst', evs.map(e => h('li', { class: e.link ? 'click' : '', onclick: e.link ? () => { location.hash = e.link; } : null },
      dot(e.ernst === 'hoog' ? 'err' : e.ernst === 'midden' ? 'mid' : e.ernst === 'ai' ? '' : 'ok'), h('.g', h('b', { style: { fontWeight: 400 } }, rich(e.tekst)), h('span', tijd(e.ts) + ' · ' + e.bron))))) : empty('Nog geen gebeurtenissen ontvangen.'));
  };
  tekenEv();
  ctx.bij('events', tekenEv);
  const evKaart = card('laatste gebeurtenissen · live', evBody, { cls: 's4', foot: [h('button.mini', { type: 'button', onclick: () => import('../ui/schil.js').then(m => { if (!store.state.feedOpen) m.wisselFeed(); }) }, '⚡ live-stroom openen')] });

  // ------------------------------------------------------------ live: incident/blokkade → herladen (de server cachet 20 s)
  let tik = null;
  const herlaad = () => {
    clearTimeout(tik);
    tik = setTimeout(async () => {
      if (!ctx.actueel()) return;
      vergeet();
      try {
        const n = await get('/api/inzicht/start', { vers: true });
        s = n;
        tekenNu(n.nu); tekenInc(n.incidenten); tekenNiveau(n.niveau);
        kInc.zet(n.incidenten_n ?? 0, n.incidenten_n ? 'err' : ok);
      } catch { /* volgende keer */ }
    }, 2500);
  };
  ctx.op('incident', herlaad);
  ctx.op('blokkade', herlaad);
  ctx.opruimen.push(() => clearTimeout(tik));

  const minBody = h('div', h('.empty', 'laden…')), veranderBody = h('div'), vooruitBody = h('div'), oorzBody = h('div');
  const veranderKaart = card('wat veranderde vandaag', veranderBody, { cls: 's7', foot: [h('a', { href: '#rapporten/vandaag' }, 'dagoverzicht ›')] });
  const minKaart = card('minpunten van de netwerkscore', minBody, { cls: 's5' });
  const vooruitKaart = card('vooruitblik', vooruitBody, { cls: 's6', foot: [h('a', { href: '#vooruitblik' }, 'alle trends ›')] });
  const oorzKaart = card('🧩 één oorzaak, meerdere meldingen', oorzBody, { cls: 's6', foot: [h('a', { href: '#oorzaken' }, 'oorzaken ›')] });
  const voet = h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '12px' } });
  const TAB = { blootstelling: '#blootstelling', bloot: '#blootstelling', vooruitblik: '#vooruitblik', vooruit: '#vooruitblik', toestellen: '#toestellen', incidenten: '#incidenten', patronen: '#patronen', kennis: '#kennis', verkeer: '#verkeer' };
  extra.then(([ov, so]) => {
    if (!ctx.actueel()) return;
    const mp = ov?.score?.minpunten || [];
    minBody.replaceChildren(mp.length ? h('ul.lst', mp.slice(0, 7).map(m => h('li', { style: { alignItems: 'flex-start' } }, h('b.err.num', { style: { minWidth: '34px' } }, '−' + getal(m.p, 0)),
      h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(m.titel)), m.uitleg ? h('span', rich(m.uitleg)) : null, m.oplossing ? h('span.ok', '→ ', rich(m.oplossing)) : null),
      m.tab && TAB[m.tab] ? h('a.mini', { href: TAB[m.tab] }, 'bekijken') : null))) : empty(leeg ? 'Nog geen gegevens.' : ov ? 'Geen minpunten — knap!' : 'Niet beschikbaar.'),
    mp.length > 7 ? h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '6px 0 0' } }, `+ ${mp.length - 7} kleinere minpunten`) : null,
    ov?.score?.beste30 != null ? h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '6px 0 0' } }, `beste score (30 d): ${ov.score.beste30}`) : null);
    const KS = ['toestellen', 'landen', 'intern', 'regels', 'blootstelling', 'certificaten', 'hoog', 'meldingen'];
    const tel = (ov?.vandaag?.tellers || []).filter(t => KS.includes(t.k) || String(t.k).startsWith('ent:')).slice(0, 8);
    veranderKaart.querySelector('.ttl b').textContent = 'wat veranderde sinds ' + (ov?.vandaag?.van ? tijd(ov.vandaag.van) : 'vanochtend');
    veranderBody.replaceChildren(tel.length && !leeg ? h('div', ov.vandaag.samenvatting ? h('p', { style: { margin: '0 0 8px', fontSize: '12.5px' } }, rich(ov.vandaag.samenvatting)) : null,
      h('.kpis', tel.map(t => kpi(t.label, t.n, { cls: t.afwijkend ? 'mid' : t.n ? '' : 'nul', d: t.gem != null ? 'gem. ' + getal(t.gem, 1) : '', href: '#rapporten/vandaag' })))) : empty(leeg ? 'Nog geen gegevens.' : 'Nog geen dagoverzicht.'));
    const vb = ov?.vooruitblik || [], tk = ov?.terugkerend || [];
    vooruitBody.replaceChildren(vb.length ? h('ul.lst', vb.map(v => h('li', h('span', v.waarschuwing ? '⚠️' : '🔮'), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(v.zin || v.tekst)))))) : empty(leeg ? 'Nog geen gegevens.' : 'Geen problemen in zicht.'),
      tk.length ? [h('.muted.klein-kop', 'patronen die terugkeren'), h('ul.klein-lijst', tk.map(t => h('li', `${t.titel} — ${t.keren}× teruggekeerd`)))] : null);
    const oz = so?.oorzaken || [];
    oorzBody.replaceChildren(oz.length ? h('ul.lst', oz.slice(0, 4).map(o => h('li.click', { tabindex: 0, role: 'link', onclick: () => { location.hash = '#oorzaken'; }, onkeydown: e => { if (e.key === 'Enter') location.hash = '#oorzaken'; } },
      h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(o.label)), h('span', `verklaart ${o.n} melding(en) · ${o.status} · vertrouwen ${getal(o.vertrouwen, 0)}/10`)), h('span.muted', '›')))) : empty(leeg ? 'Nog geen gegevens.' : 'Geen storing die meerdere meldingen tegelijk verklaart.'));
    if (so) {
      kOorz.zet(oz.length, oz.length ? 'mid' : 'ok');
      const c = so.controle || {}, open = Object.entries(c.conflicten || {}).filter(([k]) => k === 'open').reduce((a, [, n]) => a + n, 0);
      kAi.zet((c.verlaagd || 0) + (c.verhoogd || 0), open ? 'mid' : '');
      kAi.querySelector('.d').textContent = `${c.verlaagd || 0} lager, ${c.verhoogd || 0} hoger` + (open ? ` · ${open} tegenstrijdig` : '');
      if (so.stil) kInc.querySelector('.d').textContent += ` · ${so.stil} stil`;
    }
    const st = ov?.status || {};
    voet.replaceChildren(`Inzicht ${st.versie || s.versie || ''}` + (st.interval_min ? ` · meting elke ${st.interval_min} min` : '') + (st.meting?.duur_ms ? ` (${getal(st.meting.duur_ms / 1000, 1)} s)` : '') +
      ` · GeoIP: ${st.geo?.geladen ? st.geo.land || '?' : 'nog niet geladen'}` + (st.ai_run ? ` · AI-run ${tijd(st.ai_run.ts)}: ${getal(st.ai_run.run_s, 0)} s, ${st.ai_run.kennis_prompts ?? 0} prompts met vakkennis` + (st.ai_run.keep ? ', model blijft geladen' : '') : '') + ' · ',
    st.geo?.geladen ? h('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'IP Geolocation by DB-IP') : null);
  });

  return h('div',
    hd('SOC-overzicht', 'Wat nu telt: dreigingsniveau, open incidenten en wat de next-gen firewall de laatste 24 uur zag. Alles telt live mee.'),
    runVak, loginVak, leegVak, nivKaart, kpis,
    h('.grid', nuKaart, incKaart, ngfwKaart, briefKaart, riscoKaart, bronKaart, evKaart, veranderKaart, minKaart, vooruitKaart, oorzKaart),
    voet);
}
