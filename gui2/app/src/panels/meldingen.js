// panels/meldingen.js — 🔔 noodmeldingen (ext17 + ext25 + ext33 + ext34): pushmeldingen op dit toestel aan/uit (in 5 stappen, met
// duidelijke fouten), testmelding en testalarm, ingeschreven toestellen, het niveau en de regels (rampen, kritieke storingen), de
// beslissing (AI-controle, maxima), vertrouwde regelmatige verbindingen, de geschiedenis en de Poortwachter die streng beslist wat je
// telefoon haalt. Geluid en popup per toestel staan in 🎛️ Instellingen. Tabblad Meldfilter (ext62/ext66): wat er met elk bericht
// naar ntfy, Telegram en webhook gebeurde (meteen, dubbel, gebundeld in de samenvatting, wacht nog).
import { h } from '../core/dom.js';
import { get, post, vergeet } from '../core/api.js';
import { dagTijd, getal, rel } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout, callout } from '../ui/kaart.js';
import { tabs } from '../ui/tabs.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { kijkAlarm } from '../ui/alarm.js';
import * as prefs from '../core/prefs.js';

export const titel = 'Meldingen';
let tab = 'status', stap = '';
const ondersteund = () => 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
const app = () => /AIverslagApp\//.test(navigator.userAgent);
const metTijd = (p, ms, wat) => Promise.race([p, new Promise((_, nee) => setTimeout(() => nee(new Error(wat + ': geen antwoord binnen ' + Math.round(ms / 1000) + ' s')), ms))]);
const b64 = s => { const p = '='.repeat((4 - s.length % 4) % 4), r = atob((s + p).replace(/-/g, '+').replace(/_/g, '/')); return Uint8Array.from(r, c => c.charCodeAt(0)); };
const toestelNaam = () => { const u = navigator.userAgent; const os = /Android/.test(u) ? 'Android' : /iPhone|iPad/.test(u) ? 'iOS' : /Windows/.test(u) ? 'Windows' : /Mac/.test(u) ? 'Mac' : /Linux/.test(u) ? 'Linux' : 'Toestel';
  const br = /Edg\//.test(u) ? 'Edge' : /Firefox/.test(u) ? 'Firefox' : /Chrome/.test(u) ? 'Chrome' : /Safari/.test(u) ? 'Safari' : 'browser'; return `${os} · ${br}`; };

async function eigenAbonnement() {
  if (!ondersteund()) return null;
  try { const r = await navigator.serviceWorker.getRegistration('/'); return r ? await r.pushManager.getSubscription() : null; } catch { return null; }
}

/** Inschrijven in vijf stappen; elke stap met een eigen tijdslimiet en een uitleg als het misloopt. */
async function inschrijven(meld) {
  if (app()) throw new Error('In de Android-app komen de meldingen van de app zelf; browser-push is hier niet nodig.');
  if (!ondersteund()) throw new Error('Deze browser ondersteunt geen pushmeldingen (popup en geluid in de open pagina werken wel).');
  if (!isSecureContext) throw new Error('Pushmeldingen werken alleen via https:// (of op localhost).');
  meld('1/5 toestemming vragen');
  const wachtT = setTimeout(() => meld('1/5 wacht op jou: klik op het belletje 🔔 rechts in de adresbalk en kies "Toestaan"'), 3000);
  let perm;
  try { perm = await metTijd(Notification.requestPermission(), 120000, 'toestemming'); } finally { clearTimeout(wachtT); }
  if (perm !== 'granted') throw new Error('Meldingen staan geblokkeerd voor deze site. Klik op het slotje naast het adres en zet Meldingen op "Toestaan".');
  meld('2/5 service worker registreren');
  const reg = await metTijd(navigator.serviceWorker.register('/sw.js', { scope: '/' }), 15000, 'service worker');
  await metTijd(navigator.serviceWorker.ready, 8000, 'service worker activeren');
  meld('3/5 sleutel ophalen bij de server');
  const info = await metTijd(get('/api/push/info', { vers: true }), 15000, 'sleutel');
  if (!info.publicKey) throw new Error(info.fout || 'Server mist de sleutel (pywebpush?).');
  meld('4/5 inschrijven bij de pushdienst van de browser');
  let sub = await reg.pushManager.getSubscription();
  if (sub && prefs.lees('pushkey') && prefs.lees('pushkey') !== info.publicKey) { await sub.unsubscribe().catch(() => {}); sub = null; }
  try { sub = sub || await metTijd(reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64(info.publicKey) }), 25000, 'pushdienst'); }
  catch (e) { throw new Error(e.message + ' — de pushdienst van je browser (FCM, Mozilla of *.notify.windows.com) is niet bereikbaar: kijk of Zenarmor of Unbound hem blokkeert, of je in een privévenster zit.'); }
  meld('5/5 toestel registreren in het AI-verslag');
  try { await metTijd(post('/api/push/subscribe', { sub: sub.toJSON(), naam: toestelNaam() }), 15000, 'registreren'); }
  catch (e) { throw new Error(e.status === 403 ? 'De server weigerde (Origin-controle): open het verslag via exact hetzelfde adres als altijd.' : e.message); }
  prefs.zet('pushkey', info.publicKey);
  meld('Ingeschreven ✓');
}

const LOT = { direct: ['meteen verstuurd', 'warn'], bundel: ['in de samenvatting', 'acc'], storm: ['storm: gebundeld', 'mid'], stil: ['stille uren', ''] };
const ERNST = { kritiek: 'warn', hoog: 'warn', midden: 'mid', laag: 'acc', info: '', rapport: '', test: '' };
let mfUren = 24;

/** 🔕 Meldfilter (ext62): wat er met elk bericht naar ntfy, Telegram en webhook gebeurde. */
async function meldfilter() {
  const wortel = h('div');
  const teken = async () => {
    let m;
    try { m = await get('/api/inzicht/meldfilter?uren=' + mfUren + '&n=200', { vers: true }); }
    catch (e) { wortel.replaceChildren(fout(e, teken)); return; }
    const T = m.tellers || {};
    const keuze = h('select.inp', { 'aria-label': 'Periode', style: { width: 'auto' }, onchange: e => { mfUren = +e.target.value; teken(); } },
      [[6, '6 uur'], [24, '24 uur'], [72, '3 dagen'], [168, '7 dagen']].map(([v, l]) => h('option', { value: v, selected: v === mfUren }, l)));
    const rij = b => h('li', h('span.muted.num', { style: { minWidth: '92px' } }, dagTijd(b.laatst)),
      h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(b.titel || '')), h('span', tag(b.ernst, ERNST[b.ernst] || ''), ' ', tag(b.lot_naam || (LOT[b.lot] || [b.lot])[0], (LOT[b.lot] || ['', ''])[1]),
        b.wacht ? tag('wacht', 'mid') : null, b.n > 1 ? h('span.muted', ` · ${b.n}× (dubbel niet opnieuw)`) : null, b.bron ? h('span.muted', ' · ' + b.bron) : null)));
    wortel.replaceChildren(h('.grid',
      card('meldfilter', h('div',
        h('.row', { style: { gap: '6px', marginBottom: '10px', flexWrap: 'nowrap' } }, keuze, h('button.mini', { type: 'button', onclick: teken, 'aria-label': 'Vernieuw' }, '↻')),
        m.aan ? null : callout('mid', 'De meldfilter staat uit: elk bericht gaat meteen naar ntfy, Telegram en webhook.'),
        h('.kpis', kpi('berichten', T.berichten ?? 0, { d: 'laatste ' + mfUren + ' u' }), kpi('meteen', T.direct ?? 0, { d: 'vanaf ' + (m.direct_vanaf || '?') }),
          kpi('dubbel', T.dubbel ?? 0, { d: 'niet opnieuw binnen ' + (m.dubbel_min ?? '?') + ' min' }), kpi('gebundeld', T.gebundeld ?? 0), kpi('wacht', T.wacht ?? 0, { cls: T.wacht ? 'mid' : '' })),
        h('p.muted', { style: { fontSize: '12px', margin: '10px 0 0' } },
          `Samenvatting elke ${m.bundel_u ?? '?'} u`, m.volgende_samenvatting ? ` · volgende ${rel(m.volgende_samenvatting)}` : '',
          m.laatste_samenvatting ? ` · laatste ${rel(m.laatste_samenvatting)}` : '', m.stil ? ` · stille uren ${m.stil}${m.stil_nu ? ' (nu)' : ''}` : '',
          ` · storm vanaf ${m.storm ?? '?'} berichten`)), { cls: 's12' }),
      card('berichten', (m.berichten || []).length ? h('ul.lst', m.berichten.map(rij)) : empty('Geen berichten in deze periode.'), { cls: 's12',
        foot: [h('span', 'Belangrijkste bovenaan. Instellen met V5_MF_* in /etc/aiverslag.env (🎛️ Instellingen › Server, zoek "meldfilter").')] })));
  };
  await teken();
  return wortel;
}

export default async function meldingen(params, ctx) {
  let info, cfg, pw;
  const laad = async () => { [info, cfg, pw] = await Promise.all([get('/api/push/info', { vers: true }), get('/api/push/cfg', { vers: true }), get('/api/poortwachter', { vers: true }).catch(() => null)]); };
  try { await laad(); } catch (e) { return h('div', hd('Meldingen'), fout(e, () => location.reload())); }
  const stapEl = h('span', stap || '—');
  const meld = s => { stap = s; stapEl.textContent = s; };
  const her = async k => { vergeet(); try { await laad(); } catch { /* */ } t.kies(k || tab); };
  const doe = async (fn, k) => { try { await fn(); } catch (e) { meld('FOUT: ' + e.message); toast(e.message, 'err'); } her(k); };

  async function status() {
    const sub = await eigenAbonnement();
    const eind = sub?.endpoint?.slice(-24);
    const ditToestel = !!eind && (info.subs || []).some(s => s.endpoint_end === eind);
    const perm = 'Notification' in window ? Notification.permission : 'onbekend';
    const lijn = (k, ok, tekst) => [h('dt', k), h('dd', { class: ok === true ? 'ok' : ok === false ? 'err' : '' }, (ok === true ? '✓ ' : ok === false ? '✗ ' : '') + tekst)];
    if (app()) {
      const N = window.AiNative; let s = {};
      try { s = JSON.parse(N?.status?.() || '{}'); } catch { /* */ }
      return h('.grid', card('meldingen via de Android-app', h('div', h('dl.kv', lijn('Meldingen', !!(N ? s.meldingen : true), N ? (s.meldingen ? 'actief' : 'uit: tik op Android-meldingsinstellingen') : 'actief (update de app voor de knoppen hieronder)'),
        lijn('Hoe', null, 'de app vraagt elke ~15 min nieuwe noodmeldingen op, ook als ze dicht is'), lijn('Laatste contact', null, s.laatst ? dagTijd(s.laatst) : '—'), lijn('Dit toestel', null, s.naam || '—')),
      h('.row', { style: { marginTop: '10px' } }, h('button.btn.sm', { type: 'button', onclick: () => { if (!N?.test) return toast('Update de app voor deze knop'); const r = JSON.parse(N.test() || '{}'); toast(r.ok ? 'Testmelding verstuurd' : r.fout || 'Mislukt', r.ok ? 'ok' : 'err'); } }, 'Testmelding op deze telefoon'),
        h('button.btn.sm.alt', { type: 'button', onclick: () => N?.rechten?.() }, 'Android-meldingsinstellingen'),
        h('button.btn.sm.alt', { type: 'button', onclick: () => doe(async () => { await post('/api/push/testalarm'); prefs.zet('p_heard', 0); setTimeout(kijkAlarm, 300); setTimeout(() => N?.poll?.(), 1500); }) }, 'Test alarm via de server'))), { cls: 's12' }));
    }
    return h('.grid',
      card('status', h('div', h('dl.kv',
        lijn('Popup + geluid in deze pagina', true, 'werkt altijd zolang de pagina open staat'), lijn('Pushmeldingen in deze browser', ondersteund(), ondersteund() ? 'ondersteund' : 'niet ondersteund'),
        lijn('Verbinding', isSecureContext, isSecureContext ? 'veilig (https)' : 'NIET veilig: push vereist https://'),
        ondersteund() ? lijn('Toestemming', perm === 'granted' ? true : perm === 'denied' ? false : null, perm === 'granted' ? 'toegestaan' : perm === 'denied' ? 'geweigerd (slotje naast het adres)' : 'nog niet gevraagd') : null,
        lijn('Dit toestel', ditToestel, ditToestel ? 'ontvangt pushmeldingen' : 'ontvangt geen pushmeldingen'),
        info.fout ? lijn('Server', false, info.fout) : null, [h('dt', 'Laatste stap'), h('dd', stapEl)]),
      h('.row', { style: { marginTop: '12px' } },
        ditToestel ? h('button.btn.sm.alt', { type: 'button', onclick: () => doe(async () => { await post('/api/push/remove', { endpoint: sub.endpoint }); await sub.unsubscribe(); meld('Uitgeschreven'); toast('Push staat uit op dit toestel', 'ok'); }) }, 'Push uitzetten op dit toestel')
          : h('button.btn.sm', { type: 'button', onclick: () => doe(async () => { await inschrijven(meld); toast('Push staat aan op dit toestel', 'ok'); }) }, '🔔 Push aanzetten op dit toestel'),
        h('button.btn.sm.alt', { type: 'button', onclick: () => doe(async () => { const r = await post('/api/push/test', { endpoint: sub?.endpoint || null }); if (!r?.ok) throw new Error(r?.fout === 'geen toestellen ingeschreven' ? 'Dit toestel is nog niet ingeschreven: druk eerst op "Push aanzetten op dit toestel".' : r?.fout || 'Mislukt'); toast(`Testmelding verstuurd naar ${r.n} toestel(len)`, 'ok'); }) }, '📨 Testmelding (push)'),
        h('button.btn.sm.alt', { type: 'button', onclick: () => doe(async () => { await post('/api/push/testalarm'); prefs.zet('p_heard', 0); setTimeout(kijkAlarm, 300); }) }, "🚨 Test alarm (alle open pagina's)"))), { cls: 's6' }),
      card(`toestellen met pushmeldingen (${(info.subs || []).length})`, (info.subs || []).length ? h('ul.lst', info.subs.map(s => h('li', h('.g', h('b', (s.naam || 'toestel ' + s.id) + (s.endpoint_end === eind ? ' (dit toestel)' : '')),
        h('span', `sinds ${dagTijd(s.created)} · laatst ${dagTijd(s.last_ok)} · ${s.fails || 0} fouten`)), h('button.mini.x', { type: 'button', 'aria-label': 'Verwijderen', onclick: () => doe(async () => { await post('/api/push/remove', { id: s.id }); toast('Verwijderd', 'ok'); }) }, '✕'))))
        : empty('nog geen'), { cls: 's6', foot: [h('a', { href: '#app' }, '📱 Android-app koppelen ›'), h('span.sp'), h('a', { href: '#instellingen' }, '🎛️ geluid en popup op dit toestel ›')] }));
  }

  function instellingen() {
    const c = cfg.cfg || {}, regels = cfg.regels || [];
    const zet = async (patch, msg) => { try { const r = await post('/api/push/cfg', patch); cfg.cfg = r?.cfg || { ...c, ...patch }; toast(msg || 'Opgeslagen', 'ok'); } catch (e) { toast(e.message, 'err'); } };
    const niveau = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Niveau', onchange: e => zet({ level: e.target.value }, 'Niveau: ' + e.target.selectedOptions[0].textContent).then(() => t.kies('instellingen')) },
      [['ramp', 'Alleen rampen'], ['kritiek', 'Rampen + kritieke storingen'], ['uit', 'Uit']].map(([v, l]) => h('option', { value: v, selected: c.level === v }, l)));
    const regelEl = r => h('label.optie', { style: { opacity: c.level === 'uit' || (r.niveau === 'kritiek' && c.level !== 'kritiek') ? .45 : 1 } },
      h('input', { type: 'checkbox', checked: c.rules?.[r.id] !== false, onchange: e => zet({ rules: { [r.id]: e.target.checked } }, (e.target.checked ? 'Aan: ' : 'Uit: ') + r.tekst) }), h('span', r.tekst, h('small', r.id)));
    const num = (k, label, step = 1) => h('label.chk', { style: { display: 'flex', gap: '8px', margin: '6px 0' } }, h('input.inp', { type: 'number', step, value: c[k], style: { width: '90px' }, onchange: e => zet({ [k]: +e.target.value }) }), label);
    const trust = c.trust || [];
    const nieuwT = h('input.inp', { type: 'text', placeholder: 'bv. 78.22.252.176:21116 of rustdesk', 'aria-label': 'Vertrouwde verbinding toevoegen' });
    const zetTrust = (lijst, msg) => zet({ trust: lijst }, msg).then(() => t.kies('instellingen'));
    return h('.grid',
      card('niveau (voor iedereen)', h('div', niveau, h('p.muted', { style: { fontSize: '12px', margin: '8px 0 0' } }, 'Rampen: virus, besmetting, inbraak, phishing, beacon … Kritieke storingen: bescherming of infrastructuur die wegvalt, het verslag dat stilvalt.')), { cls: 's4' }),
      card('beslissing', h('div', h('label.optie', h('input', { type: 'checkbox', checked: !!c.ai, onchange: e => zet({ ai: e.target.checked }) }), h('span', 'AI controleert eerst of het echt nu actie vraagt', h('small', 'virus en bevestigde besmetting gaan altijd door'))),
        num('max_day', 'Maximum noodmeldingen per 24 uur'), num('burst', '"Veel nieuwe meldingen" vanaf (hoog-items in 2 uur)'), num('stale_h', '"AI-verslag draait niet" na (uren)', .5),
        pw ? h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '8px 0 0' } }, `De Poortwachter beslist uiteindelijk: hooguit ${pw.max_dag} per dag, vanaf score ${pw.min_score}/10, zelfde incident niet binnen ${pw.dedup_dagen} dagen.`) : null), { cls: 's8' }),
      card('rampen', h('div', regels.filter(r => r.niveau === 'ramp').map(regelEl)), { cls: 's6' }),
      card('kritieke storingen (enkel bij niveau "Rampen + kritieke storingen")', h('div', regels.filter(r => r.niveau === 'kritiek').map(regelEl)), { cls: 's6' }),
      card('vertrouwde regelmatige verbindingen', h('div', h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, 'Verbindingen die als een klok terugkomen (beacons) en die je kent, bv. je eigen RustDesk-server: die geven geen noodmelding.'),
        (cfg.suggesties || []).length ? h('ul.lst', cfg.suggesties.map(s => h('li', h('.g', h('b', s.waarde), h('span', rich(s.uitleg))), h('button.mini', { type: 'button', class: s.vertrouwd || trust.includes(s.waarde) ? 'on' : '',
          onclick: () => zetTrust(trust.includes(s.waarde) ? trust.filter(x => x !== s.waarde) : [...trust, s.waarde], trust.includes(s.waarde) ? 'Niet meer vertrouwd' : 'Vertrouwd') }, s.vertrouwd || trust.includes(s.waarde) ? 'Vertrouwd ✓' : 'Vertrouwen')))) : h('p.muted', 'Nu geen regelmatige verbindingen gezien.'),
        trust.length ? h('.row', { style: { marginTop: '8px' } }, trust.map(x => h('span.chip', h('span.ok', 'vertrouwd '), x, h('button', { type: 'button', 'aria-label': 'Verwijderen: ' + x, onclick: () => zetTrust(trust.filter(y => y !== x), 'Verwijderd') }, '✕')))) : null,
        h('.row', { style: { marginTop: '8px' } }, h('div', { style: { flex: 1, minWidth: '200px' } }, nieuwT), h('button.btn.sm', { type: 'button', onclick: () => { const v = nieuwT.value.trim(); if (v) zetTrust([...new Set([...trust, v])], 'Toegevoegd'); } }, 'Toevoegen'))), { cls: 's12' }));
  }

  function geschiedenis() {
    const log = info.log || [];
    const open = log.some(x => x.alarm && !x.ack);
    return card('geschiedenis', h('div', log.length ? h('ul.lst', log.map(x => h('li', h('span.muted.num', { style: { minWidth: '92px' } }, dagTijd(x.ts)), h('.g', h('b', { style: { whiteSpace: 'normal' }, title: x.tekst }, (x.alarm ? '🚨 ' : '') + x.titel), x.tekst ? h('span', rich(x.tekst)) : null),
      h('span.muted', { style: { fontSize: 'max(11px,var(--klein))', textAlign: 'right' } }, x.status, x.alarm ? h('span', { class: x.ack ? 'ok' : 'err' }, x.ack ? ' · gezien' : ' · open') : null)))) : empty('nog geen meldingen (gelukkig)'),
    open ? h('.row', { style: { marginTop: '10px' } }, h('button.btn.sm', { type: 'button', onclick: () => doe(async () => { await post('/api/push/ack', { alle: true }); toast('Alles als gezien gemarkeerd', 'ok'); }, 'geschiedenis') }, 'Alles als gezien markeren')) : null), { cls: 's12' });
  }

  function poortwachter() {
    if (!pw) return empty('Poortwachter niet beschikbaar.');
    return h('.grid', card('🧭 poortwachter', h('div',
      h('.kpis', kpi('vandaag verstuurd', pw.vandaag_verstuurd, { cls: pw.vandaag_verstuurd ? 'err' : '' }), kpi('max per dag', pw.max_dag), kpi('drempel', pw.min_score, { klein: '/10' }), kpi('zelfde incident', `${pw.dedup_dagen} d`, { d: 'niet opnieuw binnen' })),
      (pw.laatste || []).length ? h('ul.tl', { style: { marginTop: '12px' } }, pw.laatste.map(x => h('li', { class: x.verstuurd ? 'hoog' : 'ok' }, h('span.t', `${dagTijd(x.ts)} · ${x.kandidaten} kandida(a)t(en)` + (x.ai && typeof x.ai === 'object' ? ` · score ${x.ai.score}` : '')), h('br'),
        x.verstuurd ? 'verstuurd' : 'niet verstuurd', x.ai?.reden ? h('span.muted', ' — ', rich(x.ai.reden)) : null,
        (x.weggefilterd || []).length ? h('div.dim', { style: { fontSize: 'max(11px,var(--klein))' } }, 'weggefilterd: ' + x.weggefilterd.map(([t2, r]) => `${t2} (${r})`).join(' · ')) : null))) : empty('Nog geen beslissingen.')),
    { cls: 's12', foot: [h('span', 'Alleen ernstige aanvallen of firewallproblemen; wat al tegengehouden is of vanzelf herstelt, gaat niet naar je telefoon.')] }));
  }

  const t = tabs([['status', 'Status', status], ['instellingen', 'Instellingen', async () => instellingen()], ['geschiedenis', 'Geschiedenis', async () => geschiedenis()], ['poortwachter', '🧭 Poortwachter', async () => poortwachter()],
    ['meldfilter', '🔕 Meldfilter', meldfilter]],
    params[0] || tab, k => { tab = k; });
  ctx.op('alarm', () => { if (tab === 'geschiedenis') her('geschiedenis'); });
  const log = info.log || [];
  return h('div', hd('Meldingen', 'Noodmeldingen (webpush, Android-app, ntfy/Telegram) en de Poortwachter die streng beslist wat je telefoon haalt.'),
    h('.kpis', { style: { marginBottom: '12px' } }, kpi('niveau', { ramp: 'rampen', kritiek: 'rampen + kritiek', uit: 'uit' }[cfg.cfg?.level] || cfg.cfg?.level || '?', { cls: cfg.cfg?.level === 'uit' ? 'mid' : 'ok' }),
      kpi('toestellen', (info.subs || []).length, { d: 'met pushmeldingen' }), kpi('open alarmen', log.filter(x => x.alarm && !x.ack).length, { cls: log.some(x => x.alarm && !x.ack) ? 'err' : 'ok' }),
      kpi('vandaag verstuurd', pw?.vandaag_verstuurd ?? '—')), t);
}
