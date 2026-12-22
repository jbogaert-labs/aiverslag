// panels/bewaking.js — 🟢 Bewaking (ext53, WhatsUp Gold fase 1): is elk toestel en elke dienst bereikbaar, hoe snel antwoordt het,
// en hoeveel van de tijd was het er? Monitors (ping, TCP-poort, HTTP(S), DNS, TLS-certificaat), automatisch voor wat het verslag al
// kent plus je eigen. Afhankelijkheden: ligt de ouder plat, dan is het kind 'onbereikbaar' (geen alarmstorm). Onderhoud telt niet
// mee in de beschikbaarheid. Tabbladen: Overzicht · Monitors · Rapport · Gebeurtenissen.
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel, duur } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, empty, fout, callout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { table } from '../ui/tabel.js';
import { bevestig, dialog, sluit } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';
import { sparkline, line, bars } from '../ui/grafiek.js';
import { rich } from '../ui/entiteit.js';

export const titel = 'Bewaking';
const ST = { op: ['op', 'ok', 'ok'], waarschuwing: ['waarschuwing', 'mid', 'mid'], neer: ['neer', 'warn', 'err'], onbereikbaar: ['onbereikbaar', 'mid', 'mid'],
  onderhoud: ['onderhoud', 'acc', 'off'], onbekend: ['nog niet gecontroleerd', '', 'off'], uit: ['uit', '', 'off'] };
const stTag = s => tag((ST[s] || [s])[0], (ST[s] || [, ''])[1]);
const stDot = s => dot((ST[s] || [, , 'off'])[2]);
const pct = x => x == null ? '—' : (x >= 99.995 ? '100' : x.toFixed(x >= 99 ? 2 : 1)).replace('.', ',') + ' %';
const pctKlasse = (x, sla) => x == null ? '' : x >= sla ? 'ok' : x >= sla - 2 ? 'mid' : 'err';
const ms = x => x == null ? '—' : (x < 10 ? String(Math.round(x * 10) / 10).replace('.', ',') : Math.round(x)) + ' ms';
// ext54: pakketverlies en jitter van een ping-monitor (het glijdende venster van de laatste rondes); leeg zolang er geen ICMP-ronde is
const kwal = k => k && (k.verlies != null || k.jitter != null) ? `verlies ${pct(k.verlies)} · jitter ${ms(k.jitter)}` : null;
const SOORTHULP = { ping: 'IP-adres of hostnaam', tcp: 'IP-adres of hostnaam + poort', http: 'volledige URL, bv. https://192.168.1.20:5001/',
  dns: 'de DNS-server (IP), + de naam om op te vragen', tls: 'IP-adres of hostnaam + poort (standaard 443)' };

export default async function bewaking(params, ctx) {
  let O;
  const laad = async () => { O = await get('/api/inzicht/bewaking', { vers: true }); };
  try { await laad(); } catch (e) { return h('div', hd('Bewaking'), fout(e, () => location.reload())); }
  let huidig = params[0] || 'overzicht', t, rapDagen = 30;                // rapDagen: de gekozen periode blijft bij het verversen
  const ververs = async tab => { try { vergeet(); await laad(); if (tab) huidig = tab; t?.kies(huidig); kop.replaceChildren(...kopInhoud()); } catch (e) { toast(e.message, 'err'); } };
  ctx.op('werk_klaar', d => { if (d?.soort === 'bewaking') ververs(); });
  const perId = () => Object.fromEntries((O.monitors || []).map(m => [m.id, m]));

  const nu = async e => {
    const b = e?.currentTarget; if (b) b.disabled = true;
    try { await post('/api/inzicht/bewaking/nu', {}); toast('Controle gevraagd: de werker controleert alle monitors (± 10 s)', 'ok'); }
    catch (x) { toast(x.message, 'err'); } finally { if (b) setTimeout(() => { b.disabled = false; }, 4000); }
  };
  const kopInhoud = () => {
    const tel = O.tellingen || {};
    return [hd('Bewaking', 'Elk toestel en elke dienst, elke ' + Math.round((O.interval_s || 300) / 60) + ' min gecontroleerd: bereikbaar, hoe snel, en hoeveel van de tijd. Ligt een ouder plat (de firewall, een switch), dan staan de toestellen erachter op "onbereikbaar" en krijg je één melding.',
      O.actief ? null : tag('uit (V5_BEWAKING=0)', 'warn'), O.onderhoud ? tag('onderhoud tot ' + dagTijd(O.onderhoud.tot), 'acc') : null,
      tel.neer ? tag(tel.neer + ' neer', 'warn') : null, tel.onbereikbaar ? tag(tel.onbereikbaar + ' onbereikbaar', 'mid') : null,
      O.actief ? h('button.btn.sm', { type: 'button', onclick: nu }, '↻ Nu controleren') : null,
      h('button.btn.sm', { type: 'button', onclick: () => bewerk(null) }, '＋ Monitor'))];
  };
  const kop = h('div', ...kopInhoud());

  // ------------------------------------------------------------ overzicht
  function overzicht() {
    const ms_ = (O.monitors || []).filter(m => m.aan), tel = O.tellingen || {};
    const slecht = ms_.filter(m => ['neer', 'onbereikbaar', 'waarschuwing'].includes(m.staat));
    const groepen = {};
    ms_.forEach(m => { (groepen[m.groep || 'overige'] ||= []).push(m); });
    const volgorde = ['kern', 'internet', 'netwerk', 'servers', 'certificaten'];
    const namen = Object.keys(groepen).sort((a, b) => ((volgorde.indexOf(a) + 1) || 99) - ((volgorde.indexOf(b) + 1) || 99) || a.localeCompare(b, 'nl'));
    if (!ms_.length) return h('.grid', callout('ai', { style: { gridColumn: '1 / -1' } }, h('b', 'Nog geen monitors. '),
      O.auto ? 'De werker maakt bij zijn eerste ronde (binnen 5 min) de automatische monitors aan: firewall, internet, switches, Omada, Proxmox, Ollama. ' : 'Automatische monitors staan uit (V5_BEWAKING_AUTO=0). ',
      'Voeg je eigen toestellen toe met ＋ Monitor.'));
    return h('div',
      h('.kpis', kpi('op', tel.op || 0, { cls: 'ok' }), kpi('neer', tel.neer || 0, { cls: tel.neer ? 'err' : '' }), kpi('onbereikbaar', tel.onbereikbaar || 0, { cls: tel.onbereikbaar ? 'mid' : '' }),
        kpi('waarschuwing', tel.waarschuwing || 0, { cls: tel.waarschuwing ? 'mid' : '' }),
        kpi('beschikbaar 7 d', pct(O.gemiddeld7), { cls: pctKlasse(O.gemiddeld7, O.sla), d: 'gemiddeld · doel ' + pct(O.sla) }),
        kpi('laatste ronde', O.laatste?.ts ? rel(O.laatste.ts) : '—', { d: O.laatste?.gecontroleerd != null ? O.laatste.gecontroleerd + ' gecontroleerd' : null })),
      langPlat(),
      slecht.length ? callout(slecht.some(m => m.staat === 'neer') ? 'err' : 'mid', { style: { margin: '12px 0' } }, h('b', 'Aandacht: '),
        ...slecht.slice(0, 8).flatMap((m, i) => [i ? ' · ' : '', h('a', { href: '#', onclick: e => { e.preventDefault(); detail(m); } }, m.naam), ' ', stTag(m.staat)])) : null,
      !(O.kanalen || []).length && O.melden ? callout('mid', { style: { margin: '12px 0' } }, 'Geen meldingskanaal: zet NTFY_URL, TG_TOKEN + TG_CHAT of WEBHOOK_URL in /etc/aiverslag.env om een bericht te krijgen als iets plat ligt.') : null,
      h('.grid', { style: { marginTop: '12px' } }, ...namen.map(g => card(g + ` (${groepen[g].length})`, h('ul.lst', groepen[g].map(m => h('li.click', { tabindex: 0, role: 'button', onclick: () => detail(m), onkeydown: e => { if (e.key === 'Enter') detail(m); } },
        stDot(m.staat), h('.g', h('b', m.naam), h('span', `${m.soort} · ${m.host}` + (m.reden && m.staat !== 'op' ? ' · ' + m.reden : m.staat === 'op' && m.ms != null ? ' · ' + ms(m.ms) : '') + (kwal(m.kwaliteit) ? ' · ' + kwal(m.kwaliteit) : ''))),
        m.spark?.length > 2 ? sparkline(m.spark.map(x => x ?? 0), { w: 70, h: 22, col: m.staat === 'neer' ? 'var(--err)' : 'var(--acc)' }) : null,
        h('span.num', { title: 'beschikbaar 24 u', class: pctKlasse(m.b24, O.sla) }, pct(m.b24)), stTag(m.staat)))), { cls: 's6' }))));
  }

  // ------------------------------------------------------------ ext63: al lang plat — opnieuw testen en uit dienst nemen
  // Een toestel dat al dagen plat ligt, is meestal weg (gedecommissioneerd) of de proef past niet (firewall tussen VLAN's). Het meldt
  // niet meer (de melding sloot stil na V5_BEWAKING_LANG_U), maar staat hier tot je kiest: opnieuw testen, of uit dienst nemen.
  function langPlat() {
    const vak = h('div', { 'data-langplat': '' });
    const ACTIE = { wissen: 'wordt gewist', inventaris: 'uit de inventaris-bewaking', uitzetten: 'wordt uitgezet (komt uit je instellingen)' };
    const teken = async (uitslag) => {
      let L;
      try { L = await get('/api/inzicht/bewaking/langplat', { vers: true }); } catch { vak.replaceChildren(); return; }
      const lijst = L.monitors || [];
      if (!lijst.length) { vak.replaceChildren(); return; }
      const gekozen = new Set(lijst.map(m => m.id));
      const res = Object.fromEntries(((uitslag || {}).resultaten || []).map(r => [r.id, r]));
      const kies = () => [...gekozen];
      const rijen = lijst.map(m => {
        const r = res[m.id];
        return h('li', h('label.chk', h('input', { type: 'checkbox', checked: true, onchange: e => { if (e.target.checked) gekozen.add(m.id); else gekozen.delete(m.id); } }),
          h('b', m.naam)), h('span.muted', ` ${m.doel || ''} · al ${String(m.dagen).replace('.', ',')} d plat · ${ACTIE[m.actie] || ''}`),
          r ? tag(r.ok ? 'antwoordt weer' : 'nog altijd weg', r.ok ? 'ok' : 'warn') : null);
      });
      const hertest = async e => {
        const b = e.currentTarget; b.disabled = true;
        try { const u = await post('/api/inzicht/bewaking/hertest', { ids: kies() }); toast(`${u.ok_n} antwoorden weer, ${u.neer_n} nog altijd weg`, u.neer_n ? 'mid' : 'ok'); teken(u); }
        catch (x) { toast(x.message, 'err'); b.disabled = false; }
      };
      const weg = async () => {
        const ids = kies();
        if (!ids.length) return;
        if (!await bevestig({ titel: 'Uit dienst nemen', tekst: `${ids.length} toestel(len) uit de bewaking halen? Eigen monitors worden gewist, ontdekte toestellen gaan uit de inventaris-bewaking, automatische monitors gaan uit.`, reden: false, knop: '🗑 Uit dienst' })) return;
        try {
          const r = await post('/api/inzicht/bewaking/uitdienst', { ids });
          toast(`Uit dienst: ${r.gewist.length} gewist, ${r.inventaris.length} uit de inventaris, ${r.uitgezet.length} uitgezet`, 'ok');
          ververs();
        } catch (x) { toast(x.message, 'err'); }
      };
      vak.replaceChildren(callout('mid', { style: { margin: '12px 0' } },
        h('b', `Al lang plat (${lijst.length}) `), h('span.muted', `— langer dan ${L.lang_u} u, er komt geen melding meer voor. Weg (gedecommissioneerd)? Neem ze uit dienst. Past de proef niet? Pas de monitor aan.`),
        h('ul.lst', { style: { margin: '8px 0' } }, rijen),
        h('.row', h('button.btn.sm.alt', { type: 'button', onclick: hertest }, '↻ Opnieuw testen'), h('button.btn.sm', { type: 'button', onclick: weg }, '🗑 Geselecteerde uit dienst nemen'))));
    };
    teken();
    return vak;
  }

  // ------------------------------------------------------------ detail en bewerken
  async function detail(m) {
    let D;
    try { D = await get('/api/inzicht/bewaking/monitor' + qs({ id: m.id, uren: 24 }), { vers: true }); } catch (e) { toast(e.message, 'err'); return; }
    const me = (D.metingen || []).filter(x => x.ms != null);
    const s = D.staat || {}, mon = D.monitor || m;
    const ouder = perId()[m.ouder_effectief];
    const test = async () => { try { const r = await post('/api/inzicht/bewaking/test', { id: m.id }); toast(r.ok ? `OK · ${ms(r.ms)}` : 'Niet ok: ' + r.fout, r.ok ? 'ok' : 'err', 6000); } catch (e) { toast(e.message, 'err'); } };
    const onderhoud = async min => { try { await post('/api/inzicht/bewaking/onderhoud', { monitor: m.id, minuten: min }); toast(min ? 'Onderhoud ingesteld' : 'Onderhoud opgeheven', 'ok'); sluit(); ververs(); } catch (e) { toast(e.message, 'err'); } };
    dialog(m.naam, h('div',
      h('.row', stTag(m.staat), s.sinds ? tag('sinds ' + dagTijd(s.sinds)) : null, tag(m.soort + ' · ' + m.host), ouder ? tag('ouder: ' + ouder.naam, 'acc') : tag('geen ouder'),
        mon.bron === 'auto' ? tag('automatisch', 'ai') : null, s.cert_tot ? tag('certificaat tot ' + dagTijd(s.cert_tot), (s.cert_tot - Date.now() / 1000) < 30 * 86400 ? 'mid' : '') : null),
      s.fout ? callout(m.staat === 'neer' ? 'err' : 'mid', { style: { marginTop: '10px' } }, rich(s.fout)) : null,
      h('.kpis', { style: { marginTop: '10px' } }, kpi('24 u', pct(D.b24), { cls: pctKlasse(D.b24, O.sla) }), kpi('7 dagen', pct(D.b7), { cls: pctKlasse(D.b7, O.sla) }),
        kpi('30 dagen', pct(D.b30), { cls: pctKlasse(D.b30, O.sla) }), kpi('laatste', ms(s.ms)),
        ...(m.soort === 'ping' && s.data?.kwaliteit ? [kpi('pakketverlies', pct(s.data.kwaliteit.verlies), { cls: m.kwaliteit?.verlies_grens && s.data.kwaliteit.verlies >= m.kwaliteit.verlies_grens ? 'mid' : '', d: m.kwaliteit?.verlies_grens ? 'grens ' + m.kwaliteit.verlies_grens + ' %' : 'laatste ' + (s.data.kwaliteit.rondes || 0) + ' rondes' }),
          kpi('jitter', ms(s.data.kwaliteit.jitter), { cls: m.kwaliteit?.jitter_grens && s.data.kwaliteit.jitter >= m.kwaliteit.jitter_grens ? 'mid' : '', d: m.kwaliteit?.jitter_grens ? 'grens ' + m.kwaliteit.jitter_grens + ' ms' : null })] : [])),
      me.length > 1 ? h('div', h('.muted.klein-kop', 'antwoordtijd (24 u)'), line(me.map(x => x.ms), me.map(x => dagTijd(x.ts)), { h: 130, eenheid: ' ms', label: 'antwoordtijd in ms', band: mon.traag_ms || null })) : null,
      (D.gebeurtenissen || []).length ? h('div', h('.muted.klein-kop', 'gebeurtenissen'), h('ul.tl', D.gebeurtenissen.slice(0, 10).map(e => h('li', { class: e.ernst === 'hoog' ? 'hoog' : e.ernst === 'midden' ? 'midden' : '' },
        h('span.t', dagTijd(e.ts) + ' · ' + e.soort), h('br'), e.tekst)))) : null,
      mon.notitie ? h('p.muted', mon.notitie) : null,
      h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, h('button.btn.alt', { type: 'button', onclick: test }, '🧪 Test nu'),
        m.onderhoud ? h('button.btn.alt', { type: 'button', onclick: () => onderhoud(0) }, '▶ Onderhoud opheffen') : h('button.btn.alt', { type: 'button', onclick: () => onderhoud(60) }, '🔧 1 u onderhoud'),
        h('button.btn', { type: 'button', onclick: () => { sluit(); bewerk(m); } }, '✏️ Bewerken'))), { breed: true });
  }

  async function bewerk(m) {
    const auto = m?.bron === 'auto';
    const apps = await get('/api/apparaten').catch(() => null);
    const lijst = h('datalist#bw-toestellen', (apps?.apparaten || []).filter(a => a.ip).map(a => h('option', { value: a.ip }, `${a.alias || a.naam || ''}`)));
    const inp = (k, o = {}) => h('input.inp', { type: o.type || 'text', value: m?.[k] ?? o.std ?? '', placeholder: o.ph || '', maxlength: o.max || 300, disabled: auto && !o.auto, list: o.list || null,
      'aria-label': o.l || k, min: o.min, max: o.maxw, style: o.w ? { width: o.w } : null });
    const soort = h('select.inp', { 'aria-label': 'soort', disabled: auto }, Object.entries(O.soorten || {}).map(([v, l]) => h('option', { value: v, selected: (m?.soort || 'ping') === v }, l)));
    const naam = inp('naam', { ph: 'naam, bv. NAS of Printer bureau', max: 60, l: 'naam' });
    const doel = inp('doel', { ph: SOORTHULP[m?.soort || 'ping'], list: 'bw-toestellen', l: 'doel (IP-adres, hostnaam of URL)' });
    const poort = inp('poort', { type: 'number', ph: 'poort', min: 1, maxw: 65535, w: '110px', l: 'poort' });
    const vraag = inp('vraag', { ph: 'naam om op te vragen (DNS) of SNI (TLS)', max: 253, l: 'naam om op te vragen of SNI' });
    const verwacht = inp('verwacht', { ph: 'verwacht: 200-399 (HTTP) of een IP (DNS)', max: 60, l: 'verwacht antwoord' });
    const bevat = inp('bevat', { ph: 'tekst die in het antwoord moet staan (HTTP, banner bij TCP)', max: 120, l: 'tekst die in het antwoord moet staan' });
    const interval = inp('interval_s', { type: 'number', ph: `interval (s, standaard ${O.interval_s})`, min: 60, maxw: 86400, auto: true, w: '200px', l: 'interval in seconden' });
    const traag = inp('traag_ms', { type: 'number', ph: 'traag vanaf (ms)', min: 1, maxw: 60000, auto: true, w: '160px', l: 'traag vanaf (ms)' });
    const verlies = inp('verlies_pct', { type: 'number', ph: 'verlies vanaf (%), leeg = algemeen', min: 0, maxw: 100, auto: true, w: '230px', l: 'pakketverlies vanaf (%)' });
    const jitter = inp('jitter_ms', { type: 'number', ph: 'jitter vanaf (ms), leeg = algemeen', min: 0, maxw: 10000, auto: true, w: '230px', l: 'jitter vanaf (ms)' });
    const certd = inp('cert_dagen', { type: 'number', ph: 'cert. waarschuwing (dagen)', min: 1, maxw: 365, auto: true, w: '200px', l: 'certificaatwaarschuwing (dagen)' });
    const groep = inp('groep', { ph: 'groep, bv. servers of camera\'s', max: 40, auto: true, l: 'groep' });
    const notitie = inp('notitie', { ph: 'notitie (optioneel)', max: 200, auto: true, l: 'notitie' });
    const ouder = h('select.inp', { 'aria-label': 'ouder' }, h('option', { value: '', selected: !m?.ouder }, 'ouder: automatisch'), h('option', { value: '-', selected: m?.ouder === '-' }, 'ouder: geen'),
      (O.monitors || []).filter(x => x.id !== m?.id).map(x => h('option', { value: x.id, selected: m?.ouder === x.id }, 'ouder: ' + x.naam)));
    const ouderStart = ouder.value;          // wat de keuzelijst toont (een ouder die niet meer bestaat, toont 'automatisch')
    const aanv = h('input', { type: 'checkbox', checked: m ? !!m.aan : true, 'aria-label': 'aan' }),
      tlsc = h('input', { type: 'checkbox', checked: !!m?.tls_controle, disabled: auto, 'aria-label': 'TLS-certificaat controleren' });
    const uitslag = h('div', { style: { minHeight: '22px', marginTop: '8px' } });
    const zichtbaar = () => {
      const s = soort.value;
      poort.style.display = ['tcp', 'tls'].includes(s) ? '' : 'none';
      vraag.style.display = ['dns', 'tls'].includes(s) ? '' : 'none';
      verwacht.style.display = ['http', 'dns'].includes(s) ? '' : 'none';
      bevat.style.display = ['http', 'tcp'].includes(s) ? '' : 'none';
      certd.style.display = s === 'tls' ? '' : 'none';
      verlies.style.display = jitter.style.display = s === 'ping' ? '' : 'none';
      tlsc.parentElement && (tlsc.parentElement.style.display = s === 'http' ? '' : 'none');
      doel.placeholder = SOORTHULP[s];
    };
    soort.addEventListener('change', zichtbaar);
    const waarden = () => {
      // een veld dat bij deze soort verborgen is, gaat leeg mee (anders blijft een oude poort of tekst stil in de monitor staan)
      const g = el => el.style.display === 'none' || el.value.trim() === '' ? null : el.value.trim();
      const s = soort.value;
      const b = { soort: s, naam: g(naam), doel: g(doel), poort: g(poort), vraag: g(vraag), verwacht: g(verwacht), bevat: g(bevat), interval_s: g(interval),
        traag_ms: g(traag), cert_dagen: g(certd), verlies_pct: g(verlies), jitter_ms: g(jitter), groep: g(groep), notitie: g(notitie), aan: aanv.checked ? 1 : 0, tls_controle: s === 'http' && tlsc.checked ? 1 : 0 };
      // de ouder alleen als je ze koos: anders volgt een automatische monitor de ouder die de bewaking zelf bepaalt
      if (!m || ouder.value !== ouderStart) b.ouder = ouder.value || null;
      if (m?.id) b.id = m.id;
      return b;
    };
    const test = async () => {
      uitslag.replaceChildren(h('span.muted', 'testen…'));
      try { const r = await post('/api/inzicht/bewaking/test', m?.id && auto ? { id: m.id } : waarden());
        uitslag.replaceChildren(r.ok ? tag(`✓ OK · ${ms(r.ms)}` + (r.data?.code ? ' · HTTP ' + r.data.code : ''), 'ok') : tag('✗ ' + r.fout, 'warn')); }
      catch (e) { uitslag.replaceChildren(tag('✗ ' + e.message, 'warn')); }
    };
    const bewaar = async () => { try { await post('/api/inzicht/bewaking/monitor', waarden()); toast(m ? 'Monitor bewaard' : 'Monitor toegevoegd: de volgende ronde controleert hem', 'ok'); sluit(); ververs('monitors'); } catch (e) { toast(e.message, 'err'); } };
    const wis = async () => {
      const r = await bevestig({ titel: 'monitor wissen', tekst: `${m.naam} wissen? De metingen en de beschikbaarheid van deze monitor verdwijnen mee.`, reden: false, knop: '🗑 Wissen', gevaar: true,
        api: `POST /api/inzicht/bewaking/wis {"id":"${m.id}"}` });
      if (!r) return;
      try { await post('/api/inzicht/bewaking/wis', { id: m.id }); toast('Monitor gewist', 'ok'); ververs('monitors'); } catch (e) { toast(e.message, 'err'); }
    };
    const vak = dialog(m ? 'monitor: ' + m.naam : 'nieuwe monitor', h('div', lijst,
      auto ? callout('ai', { style: { marginBottom: '10px' } }, 'Automatische monitor: soort en doel komen uit je instellingen (OPN_URL, V5_SWITCHES, PVE_URL …). Hier kies je aan/uit, interval, ouder, drempels, groep en notitie.') : null,
      h('.row', soort, naam), h('.row', { style: { marginTop: '6px' } }, doel, poort), h('.row', { style: { marginTop: '6px' } }, vraag, verwacht), h('.row', { style: { marginTop: '6px' } }, bevat),
      h('.row', { style: { marginTop: '6px' } }, interval, traag, certd), h('.row', { style: { marginTop: '6px' } }, verlies, jitter), h('.row', { style: { marginTop: '6px' } }, ouder, groep), h('.row', { style: { marginTop: '6px' } }, notitie),
      h('.row', { style: { marginTop: '8px' } }, h('label.chk', aanv, ' aan'), h('label.chk', tlsc, ' TLS-certificaat controleren (alleen voor een geldig, publiek certificaat)')),
      uitslag,
      h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, 'Ouder automatisch = de ping van hetzelfde toestel, anders de switch uit je poortkaart, anders de firewall. Een monitor is pas "neer" na ' + (O.neer_n || 2) + ' mislukte controles na elkaar.'),
      h('.row', { style: { marginTop: '12px', justifyContent: 'flex-end' } }, m && !auto ? h('button.btn.alt', { type: 'button', onclick: () => { sluit(); wis(); } }, '🗑 Wissen') : null,
        h('button.btn.alt', { type: 'button', onclick: test }, '🧪 Test'), h('button.btn.alt', { type: 'button', onclick: () => sluit() }, 'Annuleer'),
        h('button.btn', { type: 'button', onclick: bewaar }, m ? '💾 Bewaren' : '＋ Toevoegen'))), { breed: true });
    zichtbaar();
    return vak;
  }

  // ------------------------------------------------------------ monitors (tabel) en onderhoud voor alles
  function monitors() {
    const pi = perId();
    const kol = [{ k: 'naam', l: 'monitor', f: r => h('span', stDot(r.staat), ' ', r.naam) }, { k: 'staat', l: 'staat', f: r => stTag(r.staat) },
      { k: 'soort', l: 'soort' }, { k: 'host', l: 'doel', f: r => r.soort === 'http' ? r.doel : r.host + (r.poort ? ':' + r.poort : '') },
      { k: 'ms', l: 'laatste', r: true, f: r => ms(r.ms) }, { k: 'kwaliteit', l: 'verlies · jitter', v: r => r.kwaliteit?.verlies ?? -1, f: r => kwal(r.kwaliteit) }, { k: 'b7', l: '7 d', r: true, v: r => r.b7 ?? -1, f: r => h('span', { class: pctKlasse(r.b7, O.sla) }, pct(r.b7)) },
      { k: 'ouder_effectief', l: 'ouder', f: r => pi[r.ouder_effectief]?.naam || '—' }, { k: 'groep', l: 'groep' }, { k: 'bron', l: 'bron', f: r => r.bron === 'auto' ? 'automatisch' : 'jij' }];
    const keuze = h('select.inp', { 'aria-label': 'onderhoud', style: { width: 'auto' } }, [[30, '30 min'], [60, '1 uur'], [240, '4 uur'], [1440, '24 uur']].map(([v, l]) => h('option', { value: v }, l)));
    const reden = h('input.inp', { type: 'text', placeholder: 'reden, bv. firmware-update', maxlength: 200, 'aria-label': 'reden' });
    const zet = async min => { try { await post('/api/inzicht/bewaking/onderhoud', { minuten: min, reden: reden.value.trim() || null }); toast(min ? 'Onderhoud voor alles ingesteld' : 'Onderhoud opgeheven', 'ok'); ververs('monitors'); } catch (e) { toast(e.message, 'err'); } };
    return h('.grid',
      card(`monitors (${(O.monitors || []).length})`, table(kol, O.monitors || [], { sort: 'staat', asc: true, label: 'monitors', ga: r => bewerk(r), leeg: 'Nog geen monitors.' }), { cls: 's12',
        rechts: h('button.mini', { type: 'button', onclick: () => bewerk(null) }, '＋ Monitor') }),
      card('onderhoud voor alles', h('div', h('p', { style: { margin: '0 0 8px' } }, 'Tijdens onderhoud geen meldingen en geen detecties, en het telt niet mee in de beschikbaarheid. Voor één monitor: open hem in het overzicht.'),
        O.onderhoud ? callout('acc', 'Onderhoud tot ' + dagTijd(O.onderhoud.tot) + (O.onderhoud.reden ? ' — ' + O.onderhoud.reden : '')) : null,
        h('.row', { style: { marginTop: '8px' } }, keuze, reden, h('button.btn.alt', { type: 'button', onclick: () => zet(Number(keuze.value)) }, '🔧 Onderhoud'),
          O.onderhoud ? h('button.btn.alt', { type: 'button', onclick: () => zet(0) }, '▶ Opheffen') : null)), { cls: 's6' }),
      card('instellingen', h('dl.kv', ...[['interval', Math.round((O.interval_s || 300) / 60) + ' min (V5_BEWAKING_INTERVAL_S)'], ['neer na', (O.neer_n || 2) + ' fouten na elkaar (V5_BEWAKING_NEER_N)'],
        ['doel beschikbaarheid', pct(O.sla) + ' (V5_BEWAKING_SLA)'], ['automatische monitors', O.auto ? 'aan (V5_BEWAKING_AUTO)' : 'uit'],
        ['meldingen', O.melden ? ((O.kanalen || []).length ? 'via ' + O.kanalen.join(', ') : 'geen kanaal ingesteld') : 'uit (V5_BEWAKING_MELD=0)']].flatMap(([k, v]) => [h('dt', k), h('dd', v)])), { cls: 's6' }));
  }

  // ------------------------------------------------------------ rapport (beschikbaarheid / SLA)
  async function rapport(dagen = rapDagen) {
    const R = await get('/api/inzicht/bewaking/rapport' + qs({ dagen }), { vers: true });
    const kies = h('select.inp', { 'aria-label': 'periode', style: { width: 'auto' }, onchange: async () => { rapDagen = Number(kies.value); const nieuw = await rapport(rapDagen); wrap.replaceWith(nieuw); } },
      [[1, '24 uur'], [7, '7 dagen'], [30, '30 dagen'], [90, '90 dagen'], [365, '1 jaar']].map(([v, l]) => h('option', { value: v, selected: v === dagen }, l)));
    const kol = [{ k: 'naam', l: 'monitor' }, { k: 'beschikbaarheid', l: 'beschikbaar', r: true, v: r => r.beschikbaarheid ?? -1, f: r => h('b', { class: pctKlasse(r.beschikbaarheid, R.sla) }, pct(r.beschikbaarheid)) },
      { k: 'uitval_s', l: 'uitval (≈)', r: true, f: r => r.uitval_s ? duur(r.uitval_s) : '—' }, { k: 'storingen', l: 'storingen', r: true },
      { k: 'gem_ms', l: 'gem.', r: true, f: r => ms(r.gem_ms) }, { k: 'max_ms', l: 'max', r: true, f: r => ms(r.max_ms) },
      { k: 'per_dag', l: 'per dag', vast: true, zonderKaart: true, f: r => r.per_dag.length > 1 ? sparkline(r.per_dag.map(d => d.pct ?? 0), { w: 90, h: 22, min: Math.min(90, ...r.per_dag.map(d => d.pct ?? 100)), max: 100, col: r.sla_ok === false ? 'var(--err)' : 'var(--ok)' }) : '—' }];
    const dagen_ = {};
    R.monitors.forEach(m => m.per_dag.forEach(d => { if (d.pct != null) (dagen_[d.dag] ||= []).push(d.pct); }));
    const dg = Object.keys(dagen_).sort();
    const wrap = h('.grid',
      h('.kpis', { style: { gridColumn: '1 / -1' } }, kpi('gemiddeld', pct(R.gemiddeld), { cls: pctKlasse(R.gemiddeld, R.sla), d: 'doel ' + pct(R.sla) }), kpi('onder het doel', R.onder_sla, { cls: R.onder_sla ? 'err' : 'ok' }),
        kpi('monitors', R.monitors.length), h('div', { style: { alignSelf: 'center' } }, kies)),
      dg.length > 1 ? card('gemiddelde beschikbaarheid per dag', bars(dg.map(d => Math.round(dagen_[d].reduce((a, b) => a + b, 0) / dagen_[d].length * 100) / 100), dg.map(d => d.slice(8, 10) + '/' + d.slice(5, 7)),
        { h: 140, eenheid: '%', label: 'beschikbaarheid per dag', col: v => v >= R.sla ? 'var(--ok)' : v >= R.sla - 2 ? 'var(--mid)' : 'var(--err)' }), { cls: 's12' }) : null,
      card(`beschikbaarheid (${dagen === 1 ? '24 uur' : dagen + ' dagen'})`, table(kol, R.monitors, { sort: 'beschikbaarheid', asc: true, label: 'beschikbaarheid per monitor', leeg: 'Nog geen metingen.' }), { cls: 's12',
        foot: h('span.muted', 'Onderhoud en "onbereikbaar achter de ouder" tellen niet mee. Uitval ≈ aantal mislukte controles × interval.') }));
    return wrap;
  }

  function logboek() {
    const g = O.gebeurtenissen || [], pi = perId();
    return h('.grid', card('gebeurtenissen (neer, terug, onderhoud, meldingen)', g.length ? h('ul.tl', g.map(e => h('li', { class: e.ernst === 'hoog' ? 'hoog' : e.ernst === 'midden' ? 'midden' : '' },
      h('span.t', dagTijd(e.ts) + ' · ' + e.soort + (pi[e.monitor] ? ' · ' + pi[e.monitor].naam : '')), h('br'), rich(e.tekst)))) : empty('Nog niets gebeurd.'), { cls: 's12' }));
  }

  const wortel = h('div', kop);
  t = tabs([['overzicht', '🟢 Overzicht', async () => overzicht()], ['monitors', '📋 Monitors', async () => monitors()], ['rapport', '📈 Rapport', async () => rapport()],
    ['logboek', '🕒 Gebeurtenissen', async () => logboek()]], huidig, k => { huidig = k; });
  wortel.append(t);
  return wortel;
}
