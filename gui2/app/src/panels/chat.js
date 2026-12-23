// panels/chat.js — vraag het aan je netwerk: de AI zoekt het uit met de metingen (toestellen, DNS, firewall, dreigingsinfo) en
// toont elke stap. Een IP, MAC of toestelnaam opent meteen de tijdlijn van dat toestel. "alias: <waarde> = <naam>" maakt een alias.
import { h, wacht } from '../core/dom.js';
import { get, post, qs } from '../core/api.js';
import { card, hd } from '../ui/kaart.js';
import { toast } from '../ui/toast.js';
import { rich } from '../ui/entiteit.js';
import { tijd } from '../core/fmt.js';

export const titel = 'Chat';
const GESPREK = [];           // [{rol:'u'|'a'|'stap'|'fout', tekst, ts}] — blijft zolang de pagina open is
const VOORBEELD = ['Wat deed de tv gisteravond?', 'Welke toestellen zijn deze week nieuw?', 'Waarom is mijn meest verdachte toestel verdacht?', 'Welke landen contacteert mijn netwerk het meest?',
  'Is er iets geblokkeerd dat niet geblokkeerd moet zijn?', 'alias: 10.0.30.0/24 = IoT-VLAN, alle slimme stekkers'];
let bezig = false;
let scherm = null;             // het paneel zoals het nu open staat: een antwoord dat later komt, landt daar (ook na weggaan en terugkomen)

export default async function chat(params, ctx) {
  const log = h('.chatlog', { role: 'log', 'aria-live': 'polite', 'aria-label': 'gesprek' });
  const invoer = h('textarea.inp#chat-in', { rows: 2, maxlength: 800, placeholder: 'Vraag aan je netwerk ("wat deed de tv gisteravond?") of zoek een toestel (IP, naam, MAC)…', 'aria-label': 'Je vraag' });
  const stuur = h('button.btn', { type: 'button', onclick: () => vraag() }, 'Vraag');
  const sugg = h('ul.chat-sugg', { role: 'listbox', hidden: true, 'aria-label': 'toestellen' });
  let suggT = null, suggLijst = [], suggI = -1;

  const wachtRij = h('.msg.step.typend', 'Bezig met uitzoeken');
  const toonBezig = () => {
    stuur.disabled = bezig; stuur.textContent = bezig ? '⏳ bezig…' : 'Vraag';
    if (bezig) { log.append(wachtRij); log.scrollTop = log.scrollHeight; } else wachtRij.remove();
  };
  const bericht = (m, nieuw = true) => {
    const el = m.rol === 'stap' ? h('.msg.step', '🔎 ' + m.tekst) : m.rol === 'fout' ? h('.msg.step.err', '⚠ ' + m.tekst)
      : h('.msg', { class: m.rol }, m.rol === 'a' ? rich(m.tekst) : m.tekst, h('span.dim', { style: { display: 'block', fontSize: 'max(10px,var(--klein))', marginTop: '4px' } }, tijd(m.ts)));
    if (nieuw) el.classList.add('in');
    log.append(el);
    if (bezig) log.append(wachtRij);
    log.scrollTop = log.scrollHeight;
  };
  const tekenAlles = () => {
    log.replaceChildren();
    if (!GESPREK.length) log.append(h('.empty', 'Stel een vraag over je netwerk. De AI gebruikt de metingen, het verslag en de dreigingsinfo, en toont welke stappen ze zet.'));
    GESPREK.forEach(m => bericht(m, false));
    toonBezig();
  };
  scherm = { bericht, toonBezig, ctx, invoer };

  async function vraag(tekst) {
    const q = (tekst ?? invoer.value).trim();
    if (!q || bezig) return;
    verbergSugg();
    // een IP of MAC: meteen de tijdlijn van dat toestel
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(q) || /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(q)) { invoer.value = ''; location.hash = '#toestel/' + encodeURIComponent(q); return; }
    if (q.split(/\s+/).length <= 2) {
      try { const z = await get('/api/tijdlijn/zoek' + qs({ q })); if (z.exact && (z.suggesties || [])[0]?.ip) { invoer.value = ''; location.hash = '#toestel/' + z.suggesties[0].ip; return; } } catch { /* gewoon vragen */ }
    }
    invoer.value = '';
    if (GESPREK.length === 0) log.replaceChildren();
    const um = { rol: 'u', tekst: q, ts: Date.now() / 1000 };
    const zeg = m => { GESPREK.push(m); scherm.bericht(m); };
    bezig = true; zeg(um); toonBezig();
    try {
      const hist = GESPREK.filter(m => m.rol === 'u' || m.rol === 'a').slice(0, -1).slice(-6).map(m => ({ role: m.rol, text: m.rol === 'a' ? m.tekst.slice(0, 600) : m.tekst }));
      const { id } = await post('/api/chat', { question: q, history: hist });
      let gezien = 0, mis = 0, p;
      for (let i = 0; i < 400; i++) {
        await wacht(1500);
        try { p = await get('/api/chat/' + id, { vers: true, timeout: 10000 }); mis = 0; } catch (e) {
          if (e.status === 404 || ++mis > 20) throw e;          // de verbinding was even weg: het antwoord staat klaar op de server
          continue;
        }
        for (const s of (p.steps || []).slice(gezien)) zeg({ rol: 'stap', tekst: String(s).slice(0, 160) });
        gezien = (p.steps || []).length;
        if (p.done) break;
      }
      const m = p?.error ? { rol: 'fout', tekst: 'Fout: ' + p.error } : { rol: 'a', tekst: p?.answer || '(geen antwoord)', ts: Date.now() / 1000 };
      zeg(m);
      if (/^\s*alias\s*[:,]/i.test(q) && !p?.error) toast('Alias verwerkt — zie 🏷️ Aliassen', 'ok');
    } catch (e) {
      const m = { rol: 'fout', tekst: e.status === 429 ? 'Te veel vragen na elkaar (hooguit 6 per minuut). Wacht even en probeer opnieuw.' : 'Fout: ' + e.message };
      zeg(m);
    }
    bezig = false; scherm.toonBezig();
    if (scherm.ctx.actueel()) scherm.invoer.focus();
  }

  // toestellen voorstellen terwijl je typt (zoals de vraagbalk van het verslag)
  const verbergSugg = () => { sugg.hidden = true; suggI = -1; };
  const tekenSugg = () => {
    sugg.replaceChildren(...suggLijst.map((s, i) => h('li', { role: 'option', class: i === suggI ? 'on' : '', 'aria-selected': String(i === suggI), onmousedown: e => { e.preventDefault(); kies(s); } },
      h('b', s.naam || '(geen naam)'), ' · ' + s.ip, h('small', '🕒 tijdlijn · ' + (s.vendor || s.mac || '')))));
    sugg.hidden = !suggLijst.length;
  };
  const kies = s => { invoer.value = ''; verbergSugg(); location.hash = '#toestel/' + s.ip; };
  invoer.addEventListener('input', () => {
    clearTimeout(suggT);
    const v = invoer.value.trim();
    if (v.length < 2 || v.split(/\s+/).length >= 3) { verbergSugg(); return; }
    suggT = setTimeout(async () => { try { const z = await get('/api/tijdlijn/zoek' + qs({ q: v })); suggLijst = (z.suggesties || []).slice(0, 8); suggI = -1; tekenSugg(); } catch { verbergSugg(); } }, 250);
  });
  invoer.addEventListener('keydown', e => {
    if (!sugg.hidden && suggLijst.length && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { e.preventDefault(); suggI = (suggI + (e.key === 'ArrowDown' ? 1 : -1) + suggLijst.length) % suggLijst.length; tekenSugg(); return; }
    if (e.key === 'Escape' && !sugg.hidden) { e.stopPropagation(); verbergSugg(); return; }
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); if (!sugg.hidden && suggI >= 0) kies(suggLijst[suggI]); else vraag(); }
  });
  invoer.addEventListener('blur', () => setTimeout(verbergSugg, 150));
  invoer.setAttribute('aria-autocomplete', 'list');

  tekenAlles();
  if (params[0]) {
    history.replaceState(history.state, '', '#chat');          // één keer vragen, niet opnieuw bij elke hertekening van het paneel
    vraag(params.join('/'));
  }
  requestAnimationFrame(() => invoer.focus({ preventScroll: true }));
  return h('div',
    hd('Chat', 'Vraag het aan je netwerk. De AI zoekt het uit met de metingen en toont elke stap. Een IP, MAC of toestelnaam opent meteen de tijdlijn van dat toestel.'),
    h('.grid',
      card('💬 vraag aan je netwerk', h('div', log, h('.chatform', h('div', { style: { flex: 1, position: 'relative' } }, invoer, sugg), stuur),
        h('.row', { style: { marginTop: '8px' } }, VOORBEELD.map(v => h('button.mini', { type: 'button', onclick: () => { invoer.value = v; if (!v.startsWith('alias')) vraag(v); else invoer.focus(); } }, v)))),
      { cls: 's12', foot: [h('span', 'Enter = vragen · Shift+Enter = nieuwe regel · de laatste 6 berichten gaan mee als context'), h('span.sp'),
        h('button.mini', { type: 'button', onclick: () => { GESPREK.length = 0; tekenAlles(); } }, 'Gesprek wissen')] })));
}
