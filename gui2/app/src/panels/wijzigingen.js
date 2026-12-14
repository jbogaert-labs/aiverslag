// panels/wijzigingen.js — 📜 firewall-wijzigingen (ext24): elke wijziging aan de OPNsense-configuratie, uitgelegd door de AI, met
// risico, of ze verdacht is en waarom, en het verschil zelf (wachtwoorden en sleutels gemaskeerd). Zoeken en filteren op risico.
import { h } from '../core/dom.js';
import { get } from '../core/api.js';
import { dagTijd } from '../core/fmt.js';
import { card, hd, kpi, tag, empty, fout } from '../ui/kaart.js';
import { rich } from '../ui/entiteit.js';
import { ernstTag } from '../ui/inzicht.js';

export const titel = 'Wijzigingen';
const keuze = { q: '', risico: '' };

export default async function wijzigingen(params, ctx) {
  let d;
  try { d = await get('/api/wijzigingen', { vers: true }); } catch (e) { return h('div', hd('Wijzigingen'), fout(e, () => location.reload())); }
  const items = d.items || [];
  const lijst = h('div');
  const diff = t => h('.diff', String(t || '').split('\n').map(l => h('div', { class: l.startsWith('+') ? 'p' : l.startsWith('-') ? 'm' : l.startsWith('@@') ? 'info' : '' }, l || ' ')));
  const teken = () => {
    const q = keuze.q.trim().toLowerCase();
    const zicht = items.filter(i => (!keuze.risico || (keuze.risico === 'verdacht' ? i.verdacht : i.risico === keuze.risico)) && (!q || `${i.besch} ${i.samenvatting} ${i.gebruiker} ${i.diff}`.toLowerCase().includes(q)));
    lijst.replaceChildren(...(zicht.length ? zicht.map(i => h('article.item', { class: i.verdacht ? 'hoog' : i.risico === 'hoog' ? 'hoog' : i.risico === 'midden' ? 'midden' : 'laag' },
      h('.ih', ernstTag(i.risico), h('b', `${dagTijd(i.ts)} · ${i.gebruiker || '?'}`), h('span.muted', i.besch || ''), i.verdacht ? tag('verdacht', 'warn') : null),
      i.samenvatting ? h('.ex', rich(i.samenvatting)) : null,
      i.verdacht ? h('.ac.err', '⚠ Verdacht: ', rich(i.reden || '')) : null,
      h('details.more', h('summary', `verschil bekijken (${i.bron || 'geschiedenis'})`), diff(i.diff)))) : [empty(items.length ? 'Geen wijzigingen voor deze filter.' : 'Nog geen wijzigingen geregistreerd (verschijnen na de volgende analyse).')]));
  };
  const zoek = h('input.inp', { type: 'search', placeholder: 'Zoek in pagina, gebruiker, uitleg of verschil…', 'aria-label': 'Wijzigingen zoeken', oninput: e => { keuze.q = e.target.value; teken(); } });
  const filt = h('select.inp', { style: { width: 'auto' }, 'aria-label': 'Risico', onchange: e => { keuze.risico = e.target.value; teken(); } }, [['', 'alle'], ['verdacht', 'verdacht'], ['hoog', 'risico hoog'], ['midden', 'risico midden'], ['laag', 'risico laag']].map(([v, l]) => h('option', { value: v }, l)));
  teken();
  return h('div',
    hd('Wijzigingen', `Elke wijziging aan de OPNsense-configuratie, uitgelegd door de AI. Wachtwoorden en sleutels zijn gemaskeerd. Kopieën van config.xml: ${d.kopieen ?? 0} (laatste ${d.laatste || '-'}) in ${d.map || '?'} op de server.`),
    h('.kpis', { style: { marginBottom: '12px' } }, kpi('wijzigingen (90 d)', items.length), kpi('verdacht', items.filter(i => i.verdacht).length, { cls: items.some(i => i.verdacht) ? 'err' : 'ok' }),
      kpi('risico hoog', items.filter(i => i.risico === 'hoog').length, { cls: items.some(i => i.risico === 'hoog') ? 'mid' : '' }), kpi('config-kopieën', d.kopieen ?? 0)),
    h('.row', { style: { marginBottom: '10px' } }, h('div', { style: { flex: 1, minWidth: '200px' } }, zoek), filt),
    card('📜 firewall-wijzigingen', lijst, { cls: 's12' }));
}
