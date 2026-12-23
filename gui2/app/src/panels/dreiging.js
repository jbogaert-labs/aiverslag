// panels/dreiging.js — dreigingsinformatie (v4) en WAN-controle (ext23): de dagelijkse briefing, opzoeken (IP, domein, CVE,
// certificaat), detecties per groep (phishing, C2, kwetsbaar, lekken, spoofing), de bronnen in intel.db, je WAN-adres volgens
// Shodan (poorten verklaard door port-forwards en verwachte poorten), de firewall (versie, updates, pkg audit), je eigen domein
// (SPF/DMARC, lookalikes), nieuw op CISA KEV en ARP-meldingen. Bijwerken en briefing maken draaien op de achtergrond.
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, rel, getal, dag, notatie } from '../core/fmt.js';
import { card, hd, tag, dot, empty, fout, callout } from '../ui/kaart.js';
import { table } from '../ui/tabel.js';
import { toast } from '../ui/toast.js';
import { rich, entiteit, isIntern } from '../ui/entiteit.js';
import { zetFam, detectieRij, ernstTag } from '../ui/inzicht.js';
import * as fx from '../core/fx.js';

export const titel = 'Dreiging';
const BRON = { arp: 'ARP-tabel', syslog: 'Systeemlog (ARP-meldingen)', firmware: 'Firmware', audit: "pkg audit ('s nachts)", mail: 'SPF/DMARC van je domein', lookalike: 'Lookalike-domeinen' };
const VB = ['185.220.101.4', 'kbc-secure-login.top', 'CVE-2024-3400'];
let dagen = 14;

export default async function dreiging(params, ctx) {
  let d, v1;
  const laad = async () => {
    [d, v1] = await Promise.all([get('/api/inzicht/dreiging' + qs({ dagen }), { vers: true }), get('/api/dreiging', { vers: true }).catch(() => null)]);
    zetFam(d.fam);
  };
  try { await laad(); } catch (e) { return h('div', hd('Dreiging'), fout(e, () => location.reload())); }
  const wortel = h('div');
  const na = () => setTimeout(async () => { if (!ctx.actueel()) return; vergeet(); try { await laad(); teken(); } catch { /* */ } }, 300);

  async function achtergrond(pad, knop, opnieuw) {
    knop.disabled = true;
    try {
      const r = await post(pad);
      toast(r?.melding || 'Gestart', r?.ok ? 'ok' : '');
      if (r?.ok) { fx.vonk(); if (opnieuw) setTimeout(() => { if (ctx.actueel()) na(); }, opnieuw); }
    } catch (e) { toast('Mislukt: ' + e.message, 'err'); }
    setTimeout(() => { knop.disabled = false; }, 4000);
  }

  // ---------------------------------------------------------------- opzoeken (inline resultaat)
  const zoekIn = h('input.inp', { type: 'search', placeholder: 'bv. 185.220.101.4, evil-login.top of CVE-2024-3400', 'aria-label': 'IP, domein, CVE of certificaat opzoeken',
    onkeydown: e => { if (e.key === 'Enter') zoek(); } });
  const zoekRes = h('div', { style: { marginTop: '10px' }, 'aria-live': 'polite' });
  async function zoek(v) {
    const q = (v ?? zoekIn.value).trim();
    if (!q) return;
    zoekIn.value = q;
    if (isIntern(q)) { location.hash = '#toestel/' + q; return; }
    zoekRes.replaceChildren(h('.empty', 'opzoeken…'));
    let r;
    try { r = await get('/api/inzicht/opzoeken' + qs({ q: /^cve-/i.test(q) ? q.toUpperCase() : q })); }
    catch (e) { zoekRes.replaceChildren(callout('err', e.message)); return; }
    zoekRes.replaceChildren(resultaat(r));
  }
  function resultaat(r) {
    const lijsten = r.lijsten || [];
    if (r.soort === 'cve') {
      const c = r.cve;
      return h('div', h('b.hl', r.q), c ? h('.row', { style: { margin: '6px 0' } }, c.kev ? tag('CISA KEV' + (c.kev_datum ? ' sinds ' + c.kev_datum : ''), 'warn') : tag('niet in KEV'), c.ransomware ? tag('ransomware', 'warn') : null,
        c.exploit ? tag('publieke exploit', 'mid') : null, c.epss != null ? tag(`EPSS ${getal(c.epss * 100, 1)} %`, c.epss >= .3 ? 'mid' : '') : null) : null,
      c?.naam || c?.vendor ? h('p', { style: { margin: '4px 0' } }, [c.vendor, c.product, c.naam].filter(Boolean).join(' · ')) : null,
      r.uitleg ? h('p.muted', { style: { fontSize: '12px', margin: 0 } }, rich(r.uitleg)) : null);
    }
    if (r.soort === 'certificaat') return h('div', h('b.hl', 'certificaat ' + (r.sha1 || r.q)), lijsten.length ? h('ul.lst', lijsten.map(l => h('li', dot('err'), h('.g', h('b', l.label), h('span', [l.cat, l.malware, l.sinds ? 'sinds ' + l.sinds : ''].filter(Boolean).join(' · ')))))) : callout('ok', 'Op geen enkele lijst.'),
      r.uitleg ? h('p.muted', { style: { fontSize: '12px' } }, r.uitleg) : null);
    return h('div', h('.row', h('b.hl', r.domein || r.q), r.vlag ? h('span', r.vlag) : null, r.land_naam || r.land ? h('span.muted', r.land_naam || r.land) : null, r.asn ? h('span.muted', `AS${r.asn} ${r.asn_naam || ''}`) : null),
      lijsten.length ? h('div', h('.muted', { style: { margin: '6px 0 2px' } }, `Op ${lijsten.length} lijst(en):`), h('ul.lst', lijsten.map(l => h('li', dot('err'), h('.g', h('b', l.label), h('span', [l.cat, l.sinds ? 'sinds ' + l.sinds : ''].filter(Boolean).join(' · '))))))) : callout('ok', { style: { marginTop: '6px' } }, 'Op geen enkele dreigingslijst.'),
      r.merk ? callout('mid', { style: { marginTop: '6px' } }, `Doet zich voor als ${Array.isArray(r.merk) ? r.merk[0] + ' (' + r.merk[1] + ')' : r.merk}`) : null,
      r.gezien ? h('p', { style: { margin: '6px 0 0', fontSize: '12px' } }, `In je netwerk: ${r.gezien.n || 0}× opgevraagd${r.gezien.blok ? `, ${r.gezien.blok}× geblokkeerd` : ''} · laatst ${dagTijd(r.gezien.laatst)}` + ((r.gezien.toestellen || []).length ? ' · ' + r.gezien.toestellen.join(', ') : ''))
        : r.soort === 'domein' ? h('p.muted', { style: { margin: '6px 0 0', fontSize: '12px' } }, 'Nog nooit opgevraagd in je netwerk.') : null,
      (r.datalek || []).length ? callout('mid', { style: { marginTop: '6px' } }, 'Datalek: ' + r.datalek.map(b => `${b.titel}${b.datum ? ' (' + b.datum + ')' : ''}${(b.klassen || []).length ? ': ' + b.klassen.join(', ') : ''}`).join(' · ')) : null);
  }

  // ---------------------------------------------------------------- WAN (ext23): poorten verklaard
  function wanV1() {
    if (!v1) return null;
    const ips = Object.entries(v1.wan?.ips || {});
    const knop = v1.shodan_aan === false ? '⟳ Nu verversen (lijsten)' : '⟳ Nu verversen (lijsten + Shodan)';
    const fw = v1.forwards || {}, verw = new Set((v1.verwacht || []).map(String)), risky = v1.risky || {};
    const verwIn = h('input.inp', { type: 'text', value: (v1.verwacht || []).join(', '), placeholder: 'bv. 51820, 443', 'aria-label': 'Verwachte open poorten' });
    const blok = ips.length ? ips.map(([ip, x]) => h('div', { style: { marginBottom: '10px' } },
      h('.ih', h('b', 'WAN ' + ip), h('span.muted', 'volgens Shodan · ' + dagTijd(v1.wan.ts))),
      x.fout ? callout('err', 'fout: ' + x.fout) : h('div',
        (x.ports || []).length ? h('.row', { style: { margin: '6px 0' } }, x.ports.map(p => {
          const k = String(p), verklaard = fw[k] || verw.has(k);
          return h('span.tag', { class: verklaard ? 'ok' : risky[k] ? 'warn' : 'mid', title: verklaard ? 'verklaard' : 'niet verklaard: geen port-forward en niet verwacht' },
            k + (risky[k] ? ' ' + risky[k] : '') + (fw[k] ? ' → ' + fw[k] : verw.has(k) ? ' (verwacht)' : ''));
        })) : h('p.muted', x.leeg ? 'Shodan ziet geen open poorten 👍' : 'geen poorten'),
        h('dl.kv', h('dt', 'Kwetsbaarheden'), h('dd', (x.vulns || []).length ? h('span.err', rich(x.vulns.join(', '))) : 'geen'), h('dt', 'Tags'), h('dd', (x.tags || []).join(', ') || '-'),
          h('dt', 'Hostnamen'), h('dd', (x.hostnames || []).slice(0, 3).join(', ') || '-'), h('dt', 'Software (cpe)'), h('dd', (x.cpes || []).slice(0, 3).join(', ') || '-')))))
      : [h('p.muted', { style: { margin: '0 0 8px' } }, v1.shodan_aan === false ? 'Shodan staat uit: je WAN-adres wordt niet opgevraagd. Zet INZ_SHODAN=1 om dit te zien.' : 'Nog niet gecontroleerd (gebeurt bij de volgende analyse of met "Nu verversen").')];
    const zoekV1 = h('input.inp', { type: 'search', placeholder: 'IP of domein opzoeken in de lijsten…', 'aria-label': 'Opzoeken in de dreigingslijsten van het verslag' });
    const zoekV1Res = h('div.muted', { style: { fontSize: '12px', marginTop: '4px' } });
    zoekV1.onkeydown = async e => {
      if (e.key !== 'Enter' || !zoekV1.value.trim()) return;
      try { const r = await get('/api/dreiging/zoek' + qs({ q: zoekV1.value.trim() })); zoekV1Res.replaceChildren((r.treffers || []).length ? r.treffers.map(t => t.bron + ': ' + t.info).join(' · ') : 'staat op geen enkele lijst'); }
      catch (x) { zoekV1Res.textContent = x.message; }
    };
    return card('🌍 WAN-poorten en dreigingslijsten (verslag)', h('div',
      blok,
      h('.muted.klein-kop', 'Port-forwards en verwachte poorten'),
      Object.keys(fw).length ? h('dl.kv', Object.entries(fw).map(([p, ds]) => [h('dt', 'poort ' + p), h('dd', ds)])) : h('p.muted', { style: { margin: '0 0 6px' } }, 'geen port-forwards gevonden'),
      h('p.muted', { style: { fontSize: '12px', margin: '8px 0 4px' } }, 'Bewust open zonder port-forward (VPN op de firewall, ...):'),
      h('.row', h('div', { style: { flex: 1, minWidth: '160px' } }, verwIn), h('button.btn.sm', { type: 'button', onclick: async () => {
        try { const r = await post('/api/dreiging/verwacht', { poorten: verwIn.value.split(/[ ,;]+/).filter(Boolean) }); toast('Verwachte poorten opgeslagen: ' + ((r?.poorten || []).join(', ') || 'geen'), 'ok'); na(); }
        catch (x) { toast('Opslaan mislukt: ' + x.message, 'err'); }
      } }, 'Opslaan')),
      h('.muted.klein-kop', 'Dreigingslijsten van het verslag' + (v1.sleutel ? '' : ' · zonder abuse.ch-sleutel')),
      h('dl.kv', (v1.feeds || []).map(f => [h('dt', f.naam), h('dd', { class: f.fout ? 'mid' : '' }, f.ts ? `${getal(f.n)} · ${dagTijd(f.ts)}` : (f.fout || 'nog niet geladen'))])),
      !v1.sleutel ? h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, 'ThreatFox (en mogelijk URLhaus) vragen een gratis Auth-Key: maak er een op auth.abuse.ch en zet ABUSECH_KEY=... in /etc/aiverslag.env.') : null,
      h('div', { style: { marginTop: '8px' } }, zoekV1, zoekV1Res),
      (v1.items || []).length ? [h('.muted.klein-kop', `Recente treffers (${v1.items.length})`), h('ul.lst', v1.items.slice(0, 12).map(i => h('li', ernstTag(i.severity), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(i.titel))), h('span.dim', dagTijd(i.last_seen)))))] : null),
    { cls: 's7', foot: [h('button.mini', { type: 'button', onclick: async e => {
      const b = e.currentTarget; b.disabled = true; b.textContent = 'bezig… (tot 1 min)';
      try { const r = await post('/api/dreiging/ververs', {}, { timeout: 120000 }); toast(r?.shodan_aan === false ? 'Lijsten ververst' : 'Lijsten en Shodan ververst', 'ok'); na(); } catch (x) { toast('Verversen mislukt: ' + x.message, 'err'); }
      b.disabled = false; b.textContent = knop;
    } }, knop), h('span', v1.shodan_aan === false ? 'tijdens de runs: lijsten elke 6 u; Shodan staat uit' : 'tijdens de runs: lijsten elke 6 u, Shodan elke 12 u')] });
  }

  function teken() {
    const b = d.briefing;
    const punten = (b?.punten || []).map(p => Array.isArray(p) ? { ernst: p[0], titel: p[1], tekst: p[2], actie: p[3] } : p);
    const briefKnop = h('button.mini', { type: 'button', onclick: e => achtergrond('/api/inzicht/dreiging/briefing', e.currentTarget, 45000) }, '🔄 Briefing nu maken');
    const brief = card('📰 dreigingsbriefing' + (b?.dag ? ' · ' + new Date(b.dag).toLocaleDateString(notatie(), { weekday: 'short', day: 'numeric', month: 'long' }) : ''),
      b?.samenvatting || punten.length ? h('div', b.samenvatting ? h('p.hl', { style: { margin: '0 0 8px', fontWeight: 600 } }, rich(b.samenvatting)) : null,
        h('ul.lst', punten.map(p => h('li', ernstTag(p.ernst), h('.g', h('b', { style: { whiteSpace: 'normal' } }, rich(p.titel || '')), p.tekst ? h('span', rich(p.tekst)) : null, p.actie ? h('span.ok', '👉 ', rich(p.actie)) : null)))),
        h('p.muted', { style: { fontSize: 'max(11px,var(--klein))', margin: '8px 0 0' } }, b.ai ? `Geschreven door de AI uit ${b.feiten || 0} feiten en gecontroleerd op verzonnen CVE's, domeinen en IP-adressen${(b.geweigerd || []).length ? ` (${b.geweigerd.length} punt(en) geweigerd)` : ''}.` : 'Samengesteld zonder AI.'))
        : empty(b?.fout ? 'De briefing mislukte: ' + b.fout : 'Nog geen briefing vandaag (elke ochtend na 7 u, als de AI vrij is).'),
      { cls: 's7', foot: [briefKnop, b?.ts ? h('span', 'laatste ' + dagTijd(b.ts)) : null] });

    const zoekKaart = card('🔎 opzoeken', h('div',
      h('p.muted', { style: { margin: '0 0 8px', fontSize: '12px' } }, 'Staat het op een lijst, werd het in je netwerk gebruikt, is het actief misbruikt?'),
      h('.row', h('div', { style: { flex: 1, minWidth: '180px' } }, zoekIn), h('button.btn.sm', { type: 'button', onclick: () => zoek() }, 'Zoek')),
      h('.row', { style: { marginTop: '8px' } }, VB.map(v => h('button.mini', { type: 'button', onclick: () => zoek(v) }, v)), h('button.mini', { type: 'button', title: 'Open het kaartje', onclick: () => zoekIn.value.trim() && entiteit(zoekIn.value.trim()) }, '↗ kaartje')),
      zoekRes), { cls: 's5' });

    const groepen = (d.groepen || []).map(g => card(`${g.naam} (${g.n_open})`, (g.detecties || []).length ? h('div', g.detecties.map(x => detectieRij(x, na))) : empty(`Niets gevonden in ${dagen} dagen.`), { cls: 's6' }));

    const it = d.intel || {};
    const feedStatus = f => !f.aan ? ['uit', ''] : f.nooit ? ['nog niet', ''] : f.fout ? ['fout', 'warn'] : f.oud ? ['verouderd', 'mid'] : ['actueel', 'ok'];
    const syncKnop = h('button.mini', { type: 'button', onclick: e => achtergrond('/api/inzicht/dreiging/sync', e.currentTarget, 120000) }, '⬇️ Nu bijwerken');
    const tel = it.tellers || {};
    const bronnen = card(`🔌 dreigingsbronnen (${it.ok ?? 0}/${it.aan ?? 0} actueel)`, h('div',
      table([
        { k: 'label', l: 'Bron', f: r => h('span', h('b', { style: { fontWeight: 500 } }, r.label || r.naam), r.sleutel && !r.ok ? h('br') : null, r.sleutel && !r.ok ? h('span.mid', { style: { fontSize: 'max(11px,var(--klein))' } }, `sleutel ${r.sleutel} niet ingesteld`) : r.fout ? h('br') : null, r.fout ? h('span.err', { style: { fontSize: 'max(11px,var(--klein))' } }, String(r.fout).slice(0, 140)) : null) },
        { k: 'st', l: 'Status', v: r => feedStatus(r)[0], f: r => tag(...feedStatus(r)) },
        { k: 'n', l: 'Items', r: true, f: r => h('span', getal(r.n), r.nieuw ? h('span.ok', ` (+${getal(r.nieuw)})`) : null) },
        { k: 'ts', l: 'Bijgewerkt', r: true, v: r => r.ts || 0, f: r => r.ts ? rel(r.ts) : '—' },
        { k: 'uur', l: 'Ritme', r: true, f: r => r.uur ? (r.uur >= 24 ? Math.round(r.uur / 24) + ' d' : r.uur + ' u') : '—' }], it.feeds || [], { sort: 'n', label: 'dreigingsfeeds', min: '520px' }),
      h('ul.lst', { style: { marginTop: '8px' } }, Object.entries(d.bronnen || {}).map(([k, v]) => h('li', dot(v?.nooit ? 'off' : v?.ok ? 'ok' : 'err'),
        h('.g', h('b', BRON[k] || k), h('span', v?.nooit ? 'nog niet' : v?.ok ? 'werkt' + (v.ts ? ' · ' + rel(v.ts) : '') + (k === 'firmware' && v.versie ? ` · ${v.versie}${v.updates ? ', ' + v.updates + ' updates' : ''}` : '') : 'fout: ' + (v?.fout || '?')))))),
      h('p.muted', { style: { fontSize: 'max(11.5px,var(--klein))', margin: '8px 0 0' } }, `${getal(tel.kev ?? 0)} actief misbruikte kwetsbaarheden (KEV) · ${getal(tel.exploits ?? 0)} CVE's met een publieke exploit · ${getal(tel.datalekken ?? 0)} gekende datalekken` +
        (tel.cat ? ' · ' + Object.entries(tel.cat).map(([k, n]) => `${getal(n)} ${k}`).join(' · ') : ''))),
    { cls: 's7', foot: [syncKnop, h('span', it.laatst?.ts ? 'laatste synchronisatie ' + rel(it.laatst.ts) : 'nog niet gesynchroniseerd')] });

    const w = d.wan || {};
    const cveRij = c => h('li', h('.g', h('b', rich(c.id)), h('span', [c.vendor, c.product].filter(Boolean).join(' ') || ''), c.uitleg ? h('span.dim', c.uitleg) : null),
      h('.row', { style: { gap: '4px' } }, c.kev ? tag('CISA KEV', 'warn') : null, c.ransomware ? tag('ransomware', 'warn') : null, c.exploit ? tag('publieke exploit', 'mid') : null, c.epss != null ? tag(`EPSS ${getal(c.epss * 100, 1)} %`, c.epss >= .3 ? 'mid' : '') : null));
    const wan = card('🌍 je WAN-adres volgens Shodan', w.ip ? h('div', h('p', { style: { margin: '0 0 6px' } }, h('b.hl', w.ip), ' · poorten ', (w.poorten || []).join(', ') || '—', w.ts ? h('span.dim', ' · ' + rel(w.ts)) : null),
      (w.cves || []).length ? h('ul.lst', w.cves.slice(0, 12).map(cveRij)) : empty(`Geen CVE's gemeld voor ${w.ip} (poorten: ${(w.poorten || []).join(', ') || 'geen'}).`)) : empty('Nog geen Shodan-gegevens.'), { cls: 's5' });

    const fwm = d.firmware || {}, au = d.audit || {};
    const firewall = card('🧱 firewall (OPNsense)', h('div', h('dl.kv', h('dt', 'Versie'), h('dd', (fwm.versie || '—') + (fwm.laatste && fwm.laatste !== fwm.versie ? ' → ' + fwm.laatste + ' beschikbaar' : '')),
      h('dt', 'Updates klaar'), h('dd', String(fwm.updates ?? '—')), h('dt', 'Herstart nodig'), h('dd', fwm.herstart ? h('span.mid', 'ja') : 'nee'),
      h('dt', 'pkg audit'), h('dd', au.ts ? dagTijd(au.ts) : 'nog niet')),
    au.fout ? callout('err', { style: { marginTop: '8px' } }, 'pkg audit: ' + au.fout) : null,
    h('.muted.klein-kop', 'Kwetsbare pakketten'),
    (au.pakketten || []).length ? h('ul.lst', au.pakketten.map(p => h('li', h('.g', h('b', `${p.pkg} ${p.versie || ''}`), h('span', p.titel || '')), h('.row', { style: { gap: '4px' } }, (p.cves || []).slice(0, 4).map(c => h('span.tag.warn', rich(c)))))))
      : h('p.muted', { style: { margin: 0 } }, 'Geen kwetsbare pakketten bij de laatste audit.')), { cls: 's5', foot: fwm.melding ? [h('span', fwm.melding)] : null });

    const mail = d.mail || {};
    const look = d.lookalikes || [];
    const domein = card('✉️ je eigen domein', h('div',
      Object.keys(mail).length ? h('ul.lst', Object.entries(mail).map(([dom, m]) => h('li', h('.g', h('b', dom), m.fout ? h('span.err', m.fout) : h('span.row', { style: { gap: '6px' } },
        m.spf ? tag('SPF ' + (m.spf_all || '?') + 'all', ['-', '~'].includes(m.spf_all) ? 'ok' : 'mid') : tag('SPF ontbreekt', 'warn'),
        m.dmarc ? tag('DMARC p=' + (m.dmarc_p || '?'), ['reject', 'quarantine'].includes(m.dmarc_p) ? 'ok' : 'mid') : tag('DMARC ontbreekt', 'warn'),
        h('span.muted', (m.mx || []).length ? 'mailserver: ' + m.mx.join(', ') : 'geen mailserver')))))) : h('p.muted', 'Nog niet gecontroleerd.'),
      h('.muted.klein-kop', 'Lookalike-domeinen die bestaan'),
      look.length ? h('ul.lst', look.map(l => h('li', h('.g', h('b', rich(l.dom), l.nieuw ? tag('nieuw', 'warn') : null, (l.mx || []).length ? tag('mailserver', 'mid') : null),
        h('span', `${l.techniek || ''} van ${l.voor || ''} · sinds ${dagTijd(l.eerst)}`))))) : h('p.muted', { style: { margin: 0 } }, 'Geen (of nog niet gecontroleerd; elke nacht).'),
      (d.domeinen || []).length ? h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '8px 0 0' } }, 'Domeinen: ' + d.domeinen.join(', ')) : null), { cls: 's6' });

    const kev = card('🆕 nieuw op CISA KEV', (d.kev || []).length ? h('ul.lst', d.kev.map(k => h('li.click', { tabindex: 0, role: 'button', onclick: () => entiteit(k.id), onkeydown: e => { if (e.key === 'Enter') entiteit(k.id); } },
      dot(k.ransomware ? 'err' : k.exploit ? 'mid' : 'ok'), h('.g', h('b', `${k.id} · ${k.vendor || ''} ${k.product || ''}`), h('span', [k.naam, k.kev_datum ? 'toegevoegd ' + dag(k.kev_datum) : '', k.ransomware ? 'ransomware' : '', k.epss != null ? `EPSS ${getal(k.epss * 100, 1)} %` : ''].filter(Boolean).join(' · '))), h('span.muted', '›'))))
      : empty('Nog niet gesynchroniseerd.'), { cls: 's6' });
    const arp = card('🎭 ARP-meldingen', (d.arp || []).length ? h('ul.tl', d.arp.map(a => h('li', { class: a.soort === 'arp_wissel' || /using my IP/.test(a.tekst) ? 'hoog' : 'midden' }, h('span.t', dagTijd(a.ts) + ' · ' + a.soort), h('br'), rich(a.tekst))))
      : empty('Geen MAC-wissels of ARP-meldingen van de firewall.'), { cls: 's6' });

    const periode = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Periode van de detecties', onchange: async e => { dagen = +e.target.value; try { await laad(); teken(); } catch (x) { toast(x.message, 'err'); } } },
      [[7, '7 dagen'], [14, '14 dagen'], [30, '30 dagen'], [90, '90 dagen']].map(([v, l]) => h('option', { value: v, selected: dagen === v }, l)));
    const nDet = (d.groepen || []).reduce((s, g) => s + (g.n_open || 0), 0);
    wortel.replaceChildren(
      hd('Dreiging', `Dreigingsinformatie uit ${it.aan ?? 0} bronnen in intel.db, ${nDet} open detecties, de dagelijkse briefing, je WAN-adres en je eigen domein.`, h('.row', periode)),
      h('.grid', brief, zoekKaart, ...groepen, bronnen, wan, wanV1(), firewall, domein, kev, arp),
      h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', marginTop: '12px' } }, `Dreigingsinformatie: v4 · ${it.laatst?.ts ? 'laatste synchronisatie ' + rel(it.laatst.ts) : 'nog niet gesynchroniseerd'} · AI-prompts met dreigingsinfo: ${d.ai?.blokken ?? 0} (deze webdienst)` + (d.ai?.fout ? ' · ⚠️ ' + d.ai.fout : '')));
  }
  let t = null;
  ctx.op('feed', () => { clearTimeout(t); t = setTimeout(() => { if (ctx.actueel()) na(); }, 3000); });
  ctx.opruimen.push(() => clearTimeout(t));
  teken();
  return wortel;
}
