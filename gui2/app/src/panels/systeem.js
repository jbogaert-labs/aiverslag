// panels/systeem.js — hoe het AI-verslag zelf draait: runs en fasetijden, de 10-minutentaak van Inzicht (stappen, topologie,
// tabellen), webbeveiliging (ext40: hosts, CSRF-kop, headers, geweigerd), het schrijflogboek, de realtime stroom (SSE) en de
// GUI-build, AI-gebruik en optimalisatie, de Poortwachter, het geheugen en de triage-besluiten. Plus: nu meten, meldingen testen.
import { h } from '../core/dom.js';
import { get, post, qs } from '../core/api.js';
import { dagTijd, rel, getal, duur, tijd } from '../core/fmt.js';
import { card, hd, kpi, tag, dot, empty, fout, callout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { tabs } from '../ui/tabs.js';
import { hbars } from '../ui/grafiek.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { store } from '../core/store.js';

// namen voor de tabellen van de Inzicht-databank
const TABEL = { dev_uur: 'toestel per uur', land_dag: 'land per dag', paar: 'toestelparen', bev: 'bevindingen', meting: 'metingen', gebeurtenis: 'gebeurtenissen', risico: 'risicoscores',
  dreiging_contact: 'dreigingscontacten', in_bron: 'inkomende bronnen' };

export const titel = 'Systeem';
let tab = 'status';

export default async function systeem(params, ctx) {
  const vang = p => get(p, { vers: true }).catch(e => ({ __fout: e }));
  let [ri, st, man, sse, kort] = await Promise.all([vang('/api/runinfo'), vang('/api/inzicht/status'), vang('/api/gui/manifest'), vang('/api/gui/sse'), vang('/api/inzicht/kort')]);
  const mis = x => x?.__fout ? fout(x.__fout) : null;

  // ---------------------------------------------------------------- status
  function status() {
    const f = ri?.tijden?.fasen || {};
    const fasen = Object.entries(f).filter(([k]) => k !== 'totaal').sort((a, b) => b[1] - a[1]);
    const r = store.state.run || {};
    const nuKnop = h('button.btn.sm.alt', { type: 'button', onclick: async e => {
      const b = e.currentTarget; b.disabled = true;
      try { const x = await post('/api/inzicht/nu'); toast(x?.melding || 'Meting gestart', x?.ok ? 'ok' : ''); } catch (x) { toast(x.message, 'err'); }
      setTimeout(() => { b.disabled = false; }, 30000);
    } }, '↻ Inzicht nu meten');
    const testKnop = h('button.btn.sm.alt', { type: 'button', disabled: !ri?.notify, title: ri?.notify ? 'Stuurt "OPNsense AI-verslag: test" naar ntfy, Telegram of webhook' : 'Geen NTFY_URL, TG_TOKEN/TG_CHAT of WEBHOOK_URL ingesteld', onclick: async e => {
      const b = e.currentTarget; b.disabled = true;
      try { const x = await post('/api/notify/test'); toast(x?.ok ? 'Testbericht verstuurd ✓' : 'Geen enkel kanaal nam het bericht aan', x?.ok ? 'ok' : 'err'); } catch (x) { toast(x.message, 'err'); }
      b.disabled = false;
    } }, '📨 Kanalen testen');
    const taak = st?.taak || {};
    return h('.grid',
      card('AI-run', h('div', mis(ri),
        h('.kpis', kpi('status', r.bezig ? 'bezig' : 'klaar', { cls: r.bezig ? 'mid' : 'ok', d: r.bezig ? (r.fase || '') + (r.pct ? ' · ' + r.pct + ' %' : '') : 'wacht op de timer' }),
          kpi('vorige duur', f.totaal ? duur(f.totaal) : '—', { d: ri?.tijden?.ts ? dagTijd(ri.tijden.ts) : 'nog geen run' }),
          ri?.tijden?.werkfactor != null
            ? kpi('werkfactor', '×' + ri.tijden.werkfactor, { cls: ri.tijden.werkfactor < 1 ? 'mid' : '', d: ri.tijden.jacht ? `jacht ${ri.tijden.jacht.leads ?? 0} leads · ${ri.tijden.jacht.verkenning ?? 0} verkenning · ${ri.tijden.jacht.onderzoek ?? 0} onderzoek` : 'volgt het doel van de run' })
            : kpi('rem', ri?.tijden?.rem ? ri.tijden.rem + '/3' : '0/3', { d: ri?.tijden?.jacht ? `jacht ${ri.tijden.jacht.leads ?? 0} leads · ${ri.tijden.jacht.verkenning ?? 0} verkenning` : 'automatische rem' })),
        fasen.length ? h('div', { style: { marginTop: '10px' } }, hbars(fasen.slice(0, 14).map(([k, v]) => [k, Math.round(v), 'var(--c1)']), { fmt: v => duur(v) })) : empty('Nog geen fasetijden.'),
        (ri?.tijden?.traagst || []).length ? h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, 'Traagste verzamelaars: ' + ri.tijden.traagst.map(([c, s]) => `${c} ${duur(s)}`).join(', ')) : null),
      { cls: 's7', foot: [testKnop, h('span', ri?.cti ? 'CrowdSec CTI ingesteld' : 'geen CrowdSec CTI-sleutel')] }),
      card('Inzicht · 10-minutentaak', h('div', mis(st),
        h('dl.kv', h('dt', 'Versie'), h('dd', st?.versie || '—'), h('dt', 'Laatste taak'), h('dd', taak.ts ? `${dagTijd(taak.ts)} (${rel(taak.ts)})` + (taak.stappen?.totaal_s ? ` · ${duur(taak.stappen.totaal_s)}` : '') : '—'),
          h('dt', 'Meting'), h('dd', st?.meting ? `${dagTijd(st.meting.ts)} · ${getal(st.meting.totaal)} verbindingen · ${getal(st.meting.duur_ms)} ms` + (st.meting.fout ? ' · ⚠️ ' + st.meting.fout : '') : 'nog geen verkeersmeting'),
          h('dt', 'Leren'), h('dd', st?.lerend ? `leert nog (${getal(st.meetdagen, 1)}/${st.leer_dagen} dagen)` : `${getal(st?.meetdagen, 1)} meetdagen`),
          h('dt', 'GeoIP'), h('dd', st?.geo?.geladen ? `${st.geo.land || '?'} · ASN ${st.geo.asn || '?'}` : 'nog niet geladen' + (st?.geo?.land_fout ? ': ' + st.geo.land_fout : '')),
          h('dt', 'Interval'), h('dd', st?.interval_min ? `elke ${st.interval_min} min` : '—'),
          h('dt', 'Toegang'), h('dd', st?.guard ? `${st.guard.modus} (${st.guard.bron})` : '—')),
        taak.afgebroken ? callout('err', { style: { marginTop: '8px' } }, 'De vorige taak werd afgebroken' + (taak.deadline ? ' (deadline ' + taak.deadline + ' s)' : '') + '.') : null),
      { cls: 's5', foot: [nuKnop, kort && !kort.__fout ? h('span', `netwerkscore ${kort.score ?? '—'} · ${kort.vandaag || ''}`) : null] }),
      card('stappen van de taak', Object.keys(taak.stappen || {}).length ? table([{ k: 'naam', l: 'Stap' }, { k: 's', l: 'Duur', r: true, f: r => duur(r.s) }, { k: 'ok', l: 'Status', f: r => r.ok ? tag('ok', 'ok') : tag('fout', 'warn') }, { k: 'fout', l: 'Fout', wrap: true }],
        Object.entries(taak.stappen).filter(([k, v]) => v && typeof v === 'object').map(([naam, v]) => ({ naam, ...v })), { sort: 's', label: 'stappen', min: '420px' }) : empty('Nog geen taak gedraaid.'), { cls: 's7' }),
      card('topologie', st?.topologie ? h('div', h('dl.kv', h('dt', 'Bron'), h('dd', st.topologie.bron || '—'), h('dt', 'WAN'), h('dd', (st.topologie.wan || []).join(', ') || '—'),
        h('dt', 'Port-forwards'), h('dd', String(st.topologie.forwards ?? 0)), h('dt', 'WAN-regels'), h('dd', String(st.topologie.wanregels ?? 0)), h('dt', 'VPN'), h('dd', String(st.topologie.vpn ?? 0)),
        h('dt', 'Cloudflared'), h('dd', st.topologie.cloudflared ? 'ja' : 'nee'), h('dt', 'UPnP'), h('dd', st.topologie.upnp ? 'ja' : 'nee'), h('dt', 'Quarantaine-alias'), h('dd', st.topologie.quarantaine_alias ? 'ja' : 'nee')),
        h('.muted.klein-kop', 'Subnetten'), h('ul.klein-lijst', (st.topologie.subnetten || []).map(s => h('li', `${s.naam} · ${s.net} (${s.id})`))),
        h('.muted.klein-kop', 'Tabellen (rijen)'), h('p', { style: { margin: 0, fontSize: '12px' } }, Object.entries(st.tabellen || {}).map(([k, v]) => `${TABEL[k] || k}: ${getal(v)}`).join(' · '))) : empty('Geen topologie.'), { cls: 's5' }));
  }

  // ---------------------------------------------------------------- beveiliging + schrijflog
  async function beveiliging() {
    const b = await get('/api/beveiliging', { vers: true });
    const gw = Object.entries(b.geweigerd || {});
    return h('.grid',
      card('webbeveiliging (ext40)', h('div', h('dl.kv',
        h('dt', 'Actief'), h('dd', b.actief ? h('span.ok', '✓ ja') : h('span.err', 'nee')), h('dt', 'Versie'), h('dd', b.versie || '—'),
        h('dt', 'Hostcontrole'), h('dd', b.hostcontrole ? 'aan' : 'uit (WEB_HOSTS=*)'), h('dt', 'Toegelaten hosts'), h('dd', (b.hosts || []).join(', ') || '—'),
        h('dt', 'Schrijfacties'), h('dd', b.kop_verplicht ? `same-origin + kop ${b.kop}` : 'same-origin (kop niet verplicht: WEB_CSRF_KOP=0)'),
        h('dt', 'Zonder kop'), h('dd', (b.zonder_kop || []).join(', ') || '—'), h('dt', 'Schrijflog'), h('dd', b.schrijflog ? 'aan' : 'uit') ,
        h('dt', 'Headers'), h('dd', (b.headers || []).map(x => tag(x, 'ok'))),
        b.log_fout ? [h('dt', 'Logfout'), h('dd.err', b.log_fout)] : null)), { cls: 's7' }),
      card('geweigerd (sinds de start)', gw.length ? hbars(gw.sort((a, c) => c[1] - a[1]).map(([k, v]) => [k, v, 'var(--err)'])) : empty('Niets geweigerd. 👍'), { cls: 's5' }),
      card('schrijflogboek', h('div', schrijflogEl()), { cls: 's12' }));
  }
  function schrijflogEl() {
    const doos = h('div', h('.empty', 'laden…'));
    const ipIn = h('input.inp', { type: 'search', placeholder: 'filter op IP', style: { maxWidth: '180px' } });
    const padIn = h('input.inp', { type: 'search', placeholder: 'filter op pad (bv. /api/run)', style: { maxWidth: '260px' } });
    const n = h('select.inp', { style: { width: 'auto' } }, [100, 300, 1000].map(v => h('option', { value: v }, v + ' regels')));
    const laad = async () => {
      try {
        const r = await get('/api/schrijflog' + qs({ n: n.value, ip: ipIn.value.trim(), pad: padIn.value.trim() }), { vers: true });
        doos.replaceChildren(h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))', margin: '0 0 6px' } }, `${getal(r.totaal)} schrijfacties in totaal · bewaard ${r.bewaar_dagen} dagen`),
          table([{ k: 'ts', l: 'Tijd', f: x => dagTijd(x.ts) }, { k: 'methode', l: 'Methode' }, { k: 'pad', l: 'Pad', wrap: true }, { k: 'status', l: 'Status', r: true, f: x => h('span', { class: x.status >= 400 ? 'err' : 'ok' }, x.status) },
            { k: 'ip', l: 'IP' }, { k: 'herkomst', l: 'Herkomst', wrap: true }, { k: 'duur_ms', l: 'ms', r: true }], r.items || [], { sort: 'ts', label: 'schrijflog', min: '760px', leeg: 'Nog geen schrijfacties gelogd.' }));
      } catch (e) { doos.replaceChildren(fout(e)); }
    };
    let t = null;
    const later = () => { clearTimeout(t); t = setTimeout(laad, 350); };
    ipIn.oninput = later; padIn.oninput = later; n.onchange = laad;
    laad();
    return h('div', h('.row', { style: { marginBottom: '8px' } }, ipIn, padIn, n, h('button.mini', { type: 'button', onclick: laad }, '↻')), doos);
  }

  // ---------------------------------------------------------------- realtime + GUI
  async function realtime() {
    sse = await get('/api/gui/sse', { vers: true }).catch(e => ({ __fout: e }));
    return h('.grid',
      card('realtime stroom (SSE)', h('div', mis(sse), sse && !sse.__fout ? h('dl.kv',
        h('dt', 'Verbonden nu'), h('dd', `${sse.klanten} (max ${sse.klanten_max})`), h('dt', 'Verbindingen'), h('dd', getal(sse.verbindingen)), h('dt', 'Verstuurd'), h('dd', getal(sse.verstuurd)),
        h('dt', 'Losgelaten (te traag)'), h('dd', getal(sse.losgelaten)), h('dt', 'Peilingen'), h('dd', `${getal(sse.polls)} · elke ${sse.poll_s} s`), h('dt', 'Bezig'), h('dd', sse.poller ? 'ja' : 'nee (geen klanten)'),
        h('dt', 'Ringbuffer'), h('dd', `${sse.ring} gebeurtenissen · epoch ${sse.epoch}`), h('dt', 'Sinds'), h('dd', dagTijd(sse.sinds)),
        sse.poll_fout ? [h('dt', 'Fout'), h('dd.err', sse.poll_fout)] : null,
        Object.keys(sse.bronnen_fout || {}).length ? [h('dt', 'Bronnen met fout'), h('dd.err', Object.entries(sse.bronnen_fout).map(([k, v]) => k + ': ' + v).join(' · '))] : null) : null,
      h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, 'Deze pagina: ' + (store.state.live === 'live' ? 'live verbonden' : store.state.live) + (store.state.offline ? ' · offline (cache)' : ''))), { cls: 's6' }),
      card('GUI V2', h('div', mis(man), man && !man.__fout ? h('dl.kv', h('dt', 'Versie'), h('dd', man.versie), h('dt', 'Build'), h('dd', man.build ? `${man.build} (${man.gebouwd})` : 'niet gebouwd'),
        h('dt', 'Standaard'), h('dd', man.standaard), h('dt', 'Klassiek'), h('dd', h('a', { href: man.klassiek || '/klassiek' }, man.klassiek || '/klassiek')), h('dt', 'Webdienst'), h('dd', man.app_versie)) : null,
      h('.row', { style: { marginTop: '10px' } }, h('button.mini', { type: 'button', onclick: async () => {
        if ('serviceWorker' in navigator) { const rs = await navigator.serviceWorker.getRegistrations(); await Promise.all(rs.map(r => r.update().catch(() => {}))); }
        if (window.caches) { const ks = await caches.keys(); await Promise.all(ks.filter(k => k.startsWith('aiv-v2')).map(k => caches.delete(k))); }
        toast('Cache van de app gewist — de pagina laadt opnieuw', 'ok'); setTimeout(() => location.reload(), 800);
      } }, '🧹 App-cache wissen en herladen'), h('a.mini', { href: '/klassiek' }, '🗂️ Klassieke interface'))), { cls: 's6' }));
  }

  // ---------------------------------------------------------------- AI, poortwachter, geheugen, triage
  async function ai() {
    const [opt, pw, info] = await Promise.all([vang('/api/optimalisatie'), vang('/api/poortwachter'), vang('/api/app/info')]);
    const llm = Object.entries(opt?.llm || {});
    const l = opt?.laatste || {};
    return h('.grid',
      card('AI-gebruik per model', h('div', mis(opt), llm.length ? table([{ k: 'model', l: 'Model' }, { k: 'calls', l: 'Oproepen', r: true }, { k: 'tok', l: 'tok/s', r: true, v: r => r.gen_ms ? r.gen_tok / (r.gen_ms / 1000) : 0, f: r => r.gen_ms ? getal(r.gen_tok / (r.gen_ms / 1000), 1) : '—' },
      { k: 'gen_tok', l: 'Gegenereerd', r: true, f: r => getal(r.gen_tok) }, { k: 'prompt_tok', l: 'Prompt', r: true, f: r => getal(r.prompt_tok) }, { k: 'loads', l: 'Geladen', r: true }, { k: 'herladen_zelfde', l: 'Opnieuw geladen', r: true }],
      llm.map(([model, v]) => ({ model, ...v })), { sort: 'calls', label: 'modellen', min: '640px' }) : empty('Nog geen AI-oproepen gemeten.'),
      opt?.klein_uit?.ts ? callout('mid', { style: { marginTop: '8px' } }, `Klein model uitgeschakeld ${dagTijd(opt.klein_uit.ts)}: ${opt.klein_uit.reden}`) : null), { cls: 's7' }),
      card('ruisfilter & opschoning (laatste run)', l.ts ? h('div', h('dl.kv', ['samengevoegd', 'gekalibreerd', 'geforceerd', 'eigen_dienst', 'dubbel', 'verouderd', 'begrensd', 'ai_overgeslagen', 'eigen_wijziging'].filter(k => l[k] != null).flatMap(k => [h('dt', k.replace('_', ' ')), h('dd', getal(l[k]))])),
        (l.voorbeelden || []).length ? h('details.more', h('summary', 'voorbeelden'), h('ul.klein-lijst', l.voorbeelden.map(v => h('li', rich(typeof v === 'string' ? v : JSON.stringify(v)))))) : null) : empty('Nog geen gegevens.'), { cls: 's5', foot: [h('span', `verouderd na ${opt?.stale_h ?? '?'} u (hoog: ${opt?.stale_hoog_h ?? '?'} u)`)] }),
      card('🧭 Poortwachter (noodmeldingen)', h('div', mis(pw), pw && !pw.__fout ? h('div',
        h('p.muted', { style: { fontSize: '12px', margin: '0 0 8px' } }, `Hooguit ${pw.max_dag} per dag · vanaf score ${pw.min_score}/10 · hetzelfde incident niet opnieuw binnen ${pw.dedup_dagen} dagen · vandaag verstuurd: ${pw.vandaag_verstuurd}`),
        (pw.laatste || []).length ? h('ul.lst', pw.laatste.map(x => h('li', h('span.muted.num', { style: { minWidth: '92px' } }, dagTijd(x.ts)), h('.g', h('b', { style: { whiteSpace: 'normal', fontWeight: 400 } },
          `${x.kandidaten} kandida(a)t(en)` + (x.ai && typeof x.ai === 'object' ? ` · score ${x.ai.score}${x.ai.opgelost ? ' · opgelost' : ''}` : x.ai === 'mislukt' ? ' · AI mislukt' : '') + (x.verstuurd ? ' · verstuurd' : ' · niet verstuurd')),
          x.ai?.reden ? h('span', rich(x.ai.reden)) : null, (x.weggefilterd || []).length ? h('span.dim', 'weggefilterd: ' + x.weggefilterd.map(([t, r]) => `${t} (${r})`).join(' · ')) : null)))) : empty('Nog geen beslissingen.')) : null), { cls: 's7' }),
      card('app-informatie', h('div', mis(info), info && !info.__fout ? h('dl.kv', Object.entries(info).filter(([, v]) => typeof v !== 'object').flatMap(([k, v]) => [h('dt', k), h('dd', String(v))])) : null), { cls: 's5' }),
      card('geheugen van het verslag', lijstAsync('/api/geheugen', x => h('li', h('span.muted.num', { style: { minWidth: '92px' } }, dagTijd(x.ts)), tag(x.soort || ''), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(x.tekst || JSON.stringify(x)))))), { cls: 's6' }),
      card('triage-besluiten (laatste 100)', lijstAsync('/api/triage', x => h('li', h('span.muted.num', { style: { minWidth: '92px' } }, dagTijd(x.ts)), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(x.titel || x.key || '')), h('span', rich([x.besluit, x.reden].filter(Boolean).join(' · ') || JSON.stringify(x).slice(0, 200)))))), { cls: 's6' }));
  }
  function lijstAsync(pad, rij) {
    const d = h('div', h('.empty', 'laden…'));
    get(pad, { vers: true }).then(l => d.replaceChildren((l || []).length ? h('ul.lst.scroll', l.map(rij)) : empty('Nog niets.'))).catch(e => d.replaceChildren(fout(e)));
    return d;
  }

  const t = tabs([['status', '⚙️ Status', async () => status()], ['beveiliging', '🔐 Beveiliging & schrijflog', beveiliging], ['realtime', '⚡ Realtime & GUI', realtime], ['ai', '🤖 AI, Poortwachter & geheugen', ai]],
    params[0] || tab, k => { tab = k; });
  let wasBezig = !!store.state.run?.bezig;
  ctx.bij('run', async s => {
    const b = !!s.run?.bezig;
    if (b === wasBezig) return;
    wasBezig = b;
    if (!b) ri = await vang('/api/runinfo');
    if (tab === 'status' && ctx.actueel()) t.kies('status');
  });
  return h('div', hd('Systeem', 'Hoe het AI-verslag zelf draait: runs, de 10-minutentaak, webbeveiliging, de realtime stroom, AI-gebruik en de Poortwachter.',
    h('.row', h('a.btn.alt', { href: '#zelftest' }, '🩺 Zelftest'), h('a.btn.alt', { href: '#taakbeheer' }, '📊 Taakbeheer'), h('a.btn.alt', { href: '#backup' }, '💾 Back-up'))), t);
}
