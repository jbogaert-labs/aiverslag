// panels/incident.js — één incident (#incident/<id>): oordeel (prio, ernst · vertrouwen, bewijsgraad, conclusie) met jouw label,
// het verloop (fasen, AI-verhaal, eerder gezien), het aanvalspad (keten + volledige graaf met knoopdetails), tijdlijn, bewijs en signalen.
import { h } from '../core/dom.js';
import { get, post, qs, vergeet } from '../core/api.js';
import { dagTijd, tijd, getal } from '../core/fmt.js';
import { card, hd, prio, badge, tag, empty, fout, callout } from '../ui/kaart.js';
import { aanvalsgraaf, knoopKleur, lijnKleur, KNOOPICOON } from '../ui/grafiek.js';
import { rich, entiteit, isIntern } from '../ui/entiteit.js';
import { toast } from '../ui/toast.js';
import { quarantaineDialoog } from '../ui/acties.js';
import { zetFam, evKort, bewijsLijst, statusTag, graadTag, GRAAD, fasen, faseNaam, apparaatIcoon } from '../ui/inzicht.js';
import * as fx from '../core/fx.js';

export const titel = 'Incident';
const DREIG = /Feodo|ThreatFox|URLhaus|Malware|DGA|gedrag|Spamhaus|ET$/i;
const BRONLABEL = { v1: 'AI-melding', detectie: 'patroon', meting: 'meting' };
const faseKlasse = f => ['c2', 'exfiltratie', 'toegang', 'uitvoering'].includes(f) ? 'hoog' : ['verkenning', 'lateraal'].includes(f) ? 'midden' : 'info';
const LABELTOAST = { vals: 'Vals alarm: onthouden voor dit patroon', terecht: 'Terecht: onthouden voor dit patroon', opgelost: 'Opgelost', '': 'Label gewist' };

export default async function incident(params, ctx) {
  const id = params[0];
  if (!id) { location.hash = '#incidenten'; return h('div'); }
  let d;
  const laad = async () => { d = await get('/api/inzicht/incident' + qs({ id }), { vers: true }); zetFam(d.fam); };
  try { await laad(); } catch (e) { return h('div', h('.hd', h('a', { href: '#incidenten' }, '‹ alle incidenten')), fout(e, () => location.reload())); }

  const wortel = h('div');
  const teken = () => wortel.replaceChildren(...inhoud());

  async function label(l, knop) {
    knop && (knop.disabled = true);
    try {
      await post('/api/inzicht/incident/label', { id, label: l, notitie: notitie.value.trim() || undefined });
      toast(LABELTOAST[l] || 'Label bewaard', 'ok');
      if (l === 'terecht') fx.bolt(); else fx.vonk(...(knop ? [knop.getBoundingClientRect().left + 20, knop.getBoundingClientRect().top + 10] : []));
      vergeet(); await laad(); teken();
    } catch (e) { toast('Label bewaren mislukt: ' + e.message, 'err'); knop && (knop.disabled = false); }
  }
  const notitie = h('input.inp', { type: 'text', maxlength: 200, placeholder: 'notitie bij je label (optioneel)', 'aria-label': 'Notitie bij je label' });

  function inhoud() {
    const isDev = d.soort === 'toestel';
    const G = d.graaf || {};
    const devKnoop = (G.knopen || []).find(n => n.id === 'dev');
    const naam = devKnoop?.label || d.ent;
    const kop = h('section.card.rim.incident-kop', { class: d.status === 'open' ? 'accent-err' : '', 'aria-label': 'incident' }, h('.body', { style: { display: 'flex', gap: '14px', flexWrap: 'wrap', alignItems: 'flex-start' } },
      prio(d.prio, d.ernst, d.vertrouwen, true),
      h('div', { style: { flex: 1, minWidth: '240px' } },
        h('.row', statusTag(d.status, d.label), tag(isDev ? 'toestel' : 'extern adres'), d.claim_label ? tag(d.claim_label, 'ai') : null, h('span.tag.dim', d.id)),
        h('h2', { style: { fontSize: '17px', margin: '6px 0' } }, rich(d.titel)),
        h('.row', badge(d.ernst, d.vertrouwen, d.graad), h('span.muted', `eerst ${dagTijd(d.eerst)} · laatst ${dagTijd(d.laatst)}`))),
      h('.row', { style: { alignSelf: 'flex-start' } },
        isDev ? h('a.btn.sm', { href: '#toestel/' + d.ent }, '🖥️ Toestel bekijken') : h('button.btn.sm.alt', { type: 'button', onclick: () => entiteit(d.ent) }, '🔎 Opzoeken'),
        isDev && isIntern(d.ent) ? h('button.btn.sm.alt', { type: 'button', onclick: () => quarantaineDialoog(d.ent, naam) }, '🚧 Quarantaine…') : null,
        h('button.btn.sm.alt', { type: 'button', title: 'De AI-analist verzamelt bewijs en legt uit; hij beslist niets', onclick: analyseer }, '🧪 Analyseer'))));

    const knoppen = [['terecht', '✓ Terecht', 'Echt een probleem: onthouden voor dit patroon'], ['vals', '✗ Vals alarm', 'Onterecht: hetzelfde patroon later lager inschatten'], ['opgelost', '✔ Opgelost', 'Afgehandeld']]
      .map(([l, t, title]) => h('button.btn.sm.alt', { type: 'button', title, class: d.label === l ? 'aan' : '', 'aria-pressed': String(d.label === l), onclick: e => label(l, e.currentTarget) }, t));
    if (d.label) knoppen.push(h('button.btn.sm.alt', { type: 'button', onclick: e => label('', e.currentTarget) }, 'Label wissen'));
    const oordeelKaart = card('oordeel', h('div',
      h('p.hl', { style: { margin: '0 0 6px', fontWeight: 600 } }, rich(d.conclusie || '')),
      h('.row', { style: { marginBottom: '6px' } }, graadTag(d.graad), h('span.muted', { style: { fontSize: 'max(11.5px,var(--klein))' } }, GRAAD[d.graad] || '')),
      h('div', { style: { marginBottom: '6px' } }, h('span.muted', 'Gebaseerd op: '), d.bewijs_kort ? evKort(d.bewijs_kort) : '–'),
      (d.bronnen || []).length ? h('p.muted', { style: { margin: '0 0 10px', fontSize: '12px' } }, `${d.bronnen.length} onafhankelijke bron${d.bronnen.length === 1 ? '' : 'nen'}: ${d.bronnen.join(', ')}`) : null,
      h('.muted.klein-kop', 'Jouw beoordeling'),
      h('.row', knoppen), h('div', { style: { marginTop: '8px' } }, notitie),
      d.label_ts ? h('p.dim', { style: { margin: '6px 0 0', fontSize: 'max(11px,var(--klein))' } }, 'label gezet ' + dagTijd(d.label_ts)) : null), { cls: 's5' });

    const gm = d.geheugen || [];
    const verloop = card('verloop', h('div',
      fasen(d.fasen, true),
      d.verhaal ? h('blockquote.verhaal', rich(d.verhaal), h('footer', `Samenvatting door de AI (${dagTijd(d.verhaal_ts)}), nagekeken: noemt alleen adressen en domeinen die in de feiten staan.`))
        : h('p.muted', { style: { fontSize: '12px' } }, 'Nog geen samenvatting in gewone taal: die schrijft de AI bij de volgende uurlijkse run (voor incidenten met prioriteit 4 of meer).'),
      gm.length ? h('div', h('.muted.klein-kop', '🧠 Eerder gezien'), h('ul.lst', gm.map(g => h('li', h('.g', h('span', (g.zelfde === 'toestel' ? 'Zelfde toestel' : 'Zelfde patroon') + ' op ' + g.dag + ': '),
        h('b', h('a', { href: '#incident/' + g.id }, rich(g.titel)))), g.label ? statusTag('', g.label) : null)))) : null),
    { cls: 's7', foot: [h('span', `${isDev ? 'Toestel' : 'Extern adres'} ${d.ent} · eerste signaal ${dagTijd(d.eerst)} · laatste ${dagTijd(d.laatst)}`)] });

    // aanvalspad: keten + volledige graaf + knoopdetail
    const detail = h('.graaf-detail', { role: 'region', 'aria-live': 'polite', 'aria-label': 'details van de gekozen knoop' }, h('p.muted', { style: { margin: 0, fontSize: '12px' } }, 'Tik op een knoop (of een stap) voor details.'));
    const icoon = n => apparaatIcoon(n.label, n.sub);
    const graaf = aanvalsgraaf(G, { icoon, klik: (n, lijnen) => toonKnoop(n, lijnen) });
    const K = new Map((G.knopen || []).map(n => [n.id, n]));
    function toonKnoop(n, lijnen) {
      for (const s of ketenEl.querySelectorAll('.stap')) s.classList.toggle('sel', s.dataset.id === n.id);
      const ip = (String(n.sub || '').match(/^(\d{1,3}\.){3}\d{1,3}/) || [])[0];
      detail.replaceChildren(
        h('.ih', h('span', { 'aria-hidden': 'true' }, n.soort === 'toestel' ? icoon(n) : KNOOPICOON[n.soort] || '•'), h('b', rich(n.label || n.id)), n.sub ? h('span.muted', rich(n.sub)) : null),
        (n.badges || []).length ? h('.row', { style: { margin: '6px 0' } }, n.badges.map(b => tag(b, DREIG.test(b) ? 'warn' : /geblokkeerd|eigen/i.test(b) ? 'ok' : ''))) : null,
        (n.detail || []).length ? h('ul.klein-lijst', n.detail.map(x => h('li', rich(x)))) : null,
        lijnen.length ? h('ul.klein-lijst', lijnen.map(l => { const ander = K.get(l.van === n.id ? l.naar : l.van); return h('li', h('span', { style: { color: lijnKleur(l) } }, l.van === n.id ? '→ ' : '← '), rich(ander?.label || ''), h('span.dim', `  ${l.soort || ''}${l.label ? ' · ' + l.label : ''}${l.ts ? ' · ' + dagTijd(l.ts) : ''}`)); })) : null,
        (n.soort === 'intern' || n.soort === 'toestel') && ip ? h('a.mini', { href: '#toestel/' + ip, style: { display: 'inline-block', marginTop: '6px' } }, 'Toestel bekijken →') : null,
        n.soort === 'extern' || n.soort === 'domein' ? h('button.mini', { type: 'button', style: { marginTop: '6px' }, onclick: () => entiteit(n.soort === 'domein' ? n.label : (n.label || '').split(' ')[0]) }, '🔎 Opzoeken') : null);
      if (matchMedia('(max-width:700px)').matches) detail.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
    const ketenEl = keten(G, idk => graaf.kies(idk), icoon);
    const breed = matchMedia('(min-width:701px)').matches;
    const pad = card('🕸️ aanvalspad', h('div',
      ketenEl,
      h('details.more.graaf-det', { open: breed || null }, h('summary', `Volledige attack graph · ${(G.knopen || []).length} knopen · ${(G.lijnen || []).length} verbanden`),
        !breed ? h('p.dim', { style: { fontSize: 'max(11px,var(--klein))', margin: '4px 0' } }, '← schuif om de hele graaf te zien →') : null,
        graaf,
        h('.legend', h('span', h('i', { style: { background: 'var(--err)' } }), 'C2 / upload / binnen'), h('span', h('i', { style: { background: 'var(--mid)' } }), 'verkenning / lateraal'),
          h('span', h('i', { style: { background: 'var(--acc)' } }), 'DNS'), h('span', h('i', { style: { background: 'var(--ai)' } }), 'detectie'), h('span', h('i', { style: { background: 'var(--ok)' } }), 'verdediging'))),
      detail), { cls: 's12' });

    const tl = d.tijdlijn || [];
    const tijdlijn = card(`tijdlijn (${tl.length})`, tl.length ? h('ul.tl.scroll', tl.map(x => { const [, ic, fn] = x.fase ? faseNaam(x.fase) : [null, '•', '']; return h('li', { class: faseKlasse(x.fase) },
      h('span.t', `${dagTijd(x.ts)}${x.fase ? ' · ' + ic + ' ' + fn : ''} · ${BRONLABEL[x.bron] || x.bron || ''}`), h('br'), rich(x.tekst)); })) : empty('Geen tijdlijn.'), { cls: 's6' });
    const bewijs = card(`bewijs (${(d.bewijs || []).length})`, h('div.scroll', bewijsLijst(d.bewijs)), { cls: 's6', foot: [h('span', 'Eén stem per onafhankelijke bronfamilie · eigen bans en de blokkade zelf tellen nooit.')] });
    const sig = (d.signalen || []).slice().sort((a, b) => (b.ts || 0) - (a.ts || 0));
    const signalen = h('details.card.cat.s12', h('summary.cat-kop', h('span.dots', { 'aria-hidden': 'true' }, h('i'), h('i'), h('i')), h('b.hl', `signalen (${sig.length})`), h('span.sp'), h('span.dim', 'alle signalen tonen')),
      h('.body', sig.length ? h('ul.lst', sig.map(s => h('li', h('span.muted.num', { style: { minWidth: '92px' } }, dagTijd(s.ts)), tag(BRONLABEL[s.bron] || s.bron),
        h('span', { title: s.fase ? faseNaam(s.fase)[2] : '' }, s.fase ? faseNaam(s.fase)[1] : '•'), h('.g', h('b', { style: { fontWeight: 400, whiteSpace: 'normal' } }, rich(s.titel))),
        s.samengevat ? null : h('span.muted.num', `${getal(s.ernst, 0)} · ${getal(s.vertrouwen, 1)}`)))) : empty('Geen signalen.')));
    return [h('.hd', h('a', { href: '#incidenten' }, '‹ alle incidenten')), kop, h('.grid', { style: { marginTop: '14px' } }, oordeelKaart, verloop, analistVak, pad, tijdlijn, bewijs, signalen)];
  }

  // ext43: wat de AI-analist deed (laatste run voor dit incident) + 🧪 Analyseer
  const analistVak = h('div', { class: 's12' });
  async function analistLaden() {
    try {
      const r = await get('/api/inzicht/analist/incident' + qs({ id }), { vers: true });
      if (!r || !r.id) { analistVak.replaceChildren(card('wat de analist deed', h('p.muted', { style: { margin: 0 } }, 'Nog geen analyse voor dit incident. Klik op 🧪 Analyseer: de analist verzamelt bewijs met alleen-lezen gereedschap; het bewijsmodel beslist.'), { cls: 's12' })); return; }
      const m = await import('./analist.js');
      analistVak.replaceChildren(m.runKaart(r, { cls: 's12', na: analistLaden }));
    } catch (e) { analistVak.replaceChildren(callout('err', 'analist: ' + e.message)); }
  }
  async function analyseer(e) {
    const b = e.currentTarget; b.disabled = true;
    try { const r = await post('/api/inzicht/analist/start', { incident: id }); toast(`Analyse ${r.run} ${r.nieuw === false ? 'loopt al' : 'gestart'} — het resultaat verschijnt hier`, 'ok'); }
    catch (x) { toast(x.message, 'err'); } finally { b.disabled = false; }
  }
  ctx.op('werk_klaar', x => { if (x?.soort === 'analist' && ctx.actueel()) { analistLaden(); laad().then(teken).catch(() => {}); } });
  analistLaden();

  let t = null;
  ctx.op('incident', x => { if (x?.id && x.id !== id) return; clearTimeout(t); t = setTimeout(async () => { if (!ctx.actueel()) return; try { await laad(); teken(); } catch { /* */ } }, 1200); });
  ctx.opruimen.push(() => clearTimeout(t));
  teken();
  return wortel;
}

/** De keten van het aanvalspad zoals 🔭 Inzicht hem leest: bron → toestel → domein → bestemming → intern → gezien door. */
function keten(G, kies, icoon) {
  const kn = G.knopen || [], L = G.lijnen || [];
  const K = new Map(kn.map(n => [n.id, n]));
  const dev = K.get('dev');
  if (!dev) return h('div');
  const stappen = [];
  const stap = (n, extra, cls) => h('.stap', { class: cls || '', dataset: { id: n.id }, tabindex: 0, role: 'button', style: { '--kl': knoopKleur(n.kleur) },
    onclick: () => kies(n.id), onkeydown: e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); kies(n.id); } } },
    h('b', (n.soort === 'toestel' ? icoon(n) : KNOOPICOON[n.soort] || '•') + ' ', rich(n.label || n.id)), n.sub ? h('small', rich(n.sub)) : null,
    (n.badges || []).length ? h('span.row', { style: { gap: '4px', marginTop: '4px' } }, n.badges.slice(0, 2).map(b => tag(b, DREIG.test(b) ? 'warn' : ''))) : null, extra || null);
  const pijl = t => h('.pijl', { 'aria-hidden': 'true' }, h('small', t || ''), h('span', '→'));
  const inkomend = L.find(l => l.soort === 'inkomend' && l.naar === 'dev');
  if (inkomend && K.get(inkomend.van)) stappen.push(stap(K.get(inkomend.van)), pijl('via port-forward'));
  stappen.push(stap(dev, null, 'dev'));
  const hoofd = L.filter(l => l.van === 'dev' && ['c2', 'exfiltratie', 'impact', 'uitvoering'].includes(l.soort) && K.get(l.naar)?.soort === 'extern').sort((a, b) => (b.kleur === 'hoog') - (a.kleur === 'hoog'))[0];
  const doel = hoofd ? K.get(hoofd.naar) : kn.find(n => n.soort === 'activiteit');
  const doms = kn.filter(n => n.soort === 'domein' && n.id !== 'dns:dga');
  let dom = doel ? K.get(L.find(l => l.soort === 'resolutie' && l.naar === doel.id)?.van) : null;
  if (!dom) dom = doms.find(n => (n.badges || []).length) || doms[0];
  if (dom) {
    const dga = K.get('dns:dga');
    const ook = doms.filter(n => n !== dom && (n.badges || []).length).slice(0, 2);
    stappen.push(pijl('vroeg op'), stap(dom, h('small.dim', [dga ? 'tussen ' + dga.label : '', ...ook.map(n => `ook ${n.label} (${n.badges[0]})`)].filter(Boolean).join(' · '))));
  }
  if (doel) stappen.push(pijl(hoofd?.label || 'verbinding'), stap(doel, null, 'doel'));
  const intern = kn.filter(n => n.soort === 'intern');
  if (intern.length) {
    const rest = K.get('int:rest');
    const extraN = rest ? +((String(rest.label).match(/\d+/) || [0])[0]) : 0;
    const naar = L.filter(l => l.van === 'dev' && K.get(l.naar)?.soort === 'intern');
    const geblok = naar.filter(l => /geblok/i.test(l.label || '') || l.kleur === 'ok').length;
    stappen.push(pijl('daarna intern'), h('.stap', { dataset: { id: intern[0].id }, tabindex: 0, role: 'button', onclick: () => kies(intern[0].id), onkeydown: e => { if (e.key === 'Enter') kies(intern[0].id); } },
      h('b', `↔️ ${intern.filter(n => n.id !== 'int:rest').length + extraN} interne adressen`), h('small', intern.filter(n => n.id !== 'int:rest').slice(0, 4).map(n => n.label).join(', ')),
      h('small.dim', `${naar.length - geblok} toegestaan · ${geblok} (ook) geblokkeerd`)));
  }
  const det = kn.filter(n => n.soort === 'detectie'), ver = kn.filter(n => n.soort === 'verdediging');
  const eerste = det[0] || ver[0];
  stappen.push(pijl('gezien door'), h('.stap.gezien', { dataset: { id: eerste?.id || '' }, tabindex: eerste ? 0 : -1, role: eerste ? 'button' : null, onclick: () => eerste && kies(eerste.id) },
    h('b', '🛡️ ' + (det.map(n => n.label).join(', ') || 'Firewall')), h('small', ver.length ? ver.map(n => n.label + (n.sub ? ': ' + n.sub : '')).join(' · ') : 'nog niets tegengehouden')));
  return h('.keten', { role: 'list', 'aria-label': 'aanvalspad in stappen' }, stappen);
}
