/* 🛰️ Startpagina — AI-verslag v4 (Inzicht 39). Geladen via <script src="/start.js" defer> na /inzicht.js.
   Maakt van de startpagina een SOC-dashboard zonder het bestaande verslag te wijzigen:
   - band bovenaan: dreigingsniveau met reden, netwerkscore, incidenten, geblokkeerde eigen toestellen, dreigingen (48 u),
     bronnen/feeds, firewall; "Nu belangrijk" (incidenten, detecties, onterechte blokkades) en de next-gen-firewall van de laatste 24 u;
     de dagelijkse dreigingsbriefing;
   - in elk item van het verslag: een badge met ernst · vertrouwen · bewijsgraad (uit de 🎯-regel), interne IP's als link naar het
     toestel in 🔭 Inzicht en externe IP's, domeinen en CVE's met een kaartje (lijsten, land, netwerkeigenaar, KEV/EPSS);
   - zuiniger: het verslag ververst niet meer op de achtergrond als de pagina of de app niet zichtbaar is. */
(() => {
  'use strict';
  if (window.__start4) return;
  window.__start4 = true;

  const API = '/api/inzicht/';
  const OPSLAG = 'start4.';
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const NF = new Intl.NumberFormat('nl-BE', { maximumFractionDigits: 1 });
  const getal = (n) => (n === null || n === undefined || Number.isNaN(Number(n))) ? '–' : NF.format(n);
  const pad = (x) => String(x).padStart(2, '0');
  const uur = (ts) => { if (!ts) return '–'; const d = new Date(ts * 1000); return pad(d.getHours()) + ':' + pad(d.getMinutes()); };
  const geleden = (ts) => {
    if (!ts) return 'nooit';
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 90) return 'net';
    if (s < 5400) return Math.round(s / 60) + ' min geleden';
    if (s < 172800) return Math.round(s / 3600) + ' u geleden';
    return Math.round(s / 86400) + ' dagen geleden';
  };
  const lees = (k, d) => { try { const v = localStorage.getItem(OPSLAG + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } };
  const bewaar = (k, v) => { try { localStorage.setItem(OPSLAG + k, JSON.stringify(v)); } catch (e) { /* geen opslag */ } };
  const NIVEAU = { kritiek: ['KRITIEK', 'var(--err)'], verhoogd: ['VERHOOGD', 'var(--mid)'], waakzaam: ['WAAKZAAM', '#cfc77a'], normaal: ['NORMAAL', 'var(--ok)'], onbekend: ['GEEN GEGEVENS', 'var(--muted,#999)'] };
  const CLAIM = { phishing: '🎣 phishing', c2: '📡 C2', download: '☣️ malware', kwetsbaar: '🩹 kwetsbaar', exploit: '💥 exploit', spoofing: '🎭 spoofing',
    lookalike: '👯 lookalike', datalek: '💧 datalek', onversleuteld: '🔓 onversleuteld', mailspoof: '✉️ e-mailspoofing', kev_merk: '🏷️ KEV' };

  // ---------------------------------------------------------------- API (zelfde beveiliging als 🔭 Inzicht)
  let viaPost = false;
  async function haal(pad_) {
    const url = API + (viaPost ? 'q/' : '') + pad_;
    const opties = viaPost ? { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Inzicht': '1' } }
      : { headers: { Accept: 'application/json' } };
    const r = await fetch(url, Object.assign({ credentials: 'same-origin' }, opties));
    if ((r.status === 401 || r.status === 403) && !viaPost) { viaPost = true; return haal(pad_); }
    let j = null;
    try { j = await r.json(); } catch (e) { /* geen json */ }
    if (!r.ok) throw new Error((j && (j.fout || j.detail)) || ('HTTP ' + r.status));
    return j;
  }

  // ---------------------------------------------------------------- stijl (sluit aan bij de terminal-look van de pagina)
  const CSS = `
  #s4{margin:0 0 16px;padding:12px 12px 8px;border:1px solid rgba(255,255,255,.1);border-radius:12px;background:rgba(255,255,255,.03)}
  #s4 .s4-kop{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
  #s4 .s4-niv{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:99px;border:1px solid currentColor;font-weight:700;letter-spacing:.1em;font-size:12.5px;white-space:nowrap}
  #s4 .s4-niv small{font-weight:400;letter-spacing:.04em;color:var(--muted);text-transform:lowercase}
  #s4 .s4-dot{width:9px;height:9px;border-radius:50%;background:currentColor;box-shadow:0 0 10px currentColor;animation:s4p 2.2s ease-in-out infinite}
  @keyframes s4p{50%{opacity:.3}}
  #s4 .s4-red{flex:1;min-width:180px;color:var(--muted);font-size:12.5px;line-height:1.5}
  #s4 .s4-knoppen{display:flex;gap:6px;flex-wrap:wrap}
  #s4 .kgrid{grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin-top:10px}
  #s4 .kpi{cursor:pointer;text-align:left;font:inherit;color:inherit}
  #s4 .kpi:hover{border-color:rgba(255,255,255,.3)}
  #s4 .kpi.mid{border-color:var(--mid)}#s4 .kpi.mid b{color:var(--mid)}
  #s4 .kpi svg{display:block;margin-top:4px}
  #s4 .s4-twee{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:10px;margin-top:10px}
  @media(max-width:760px){#s4 .s4-twee{grid-template-columns:minmax(0,1fr)}}
  #s4 .s4-vak{border:1px solid rgba(255,255,255,.07);border-radius:10px;padding:8px 10px;background:rgba(0,0,0,.18);min-width:0}
  #s4 .s4-vak>.lbl{margin:2px 0 6px}
  #s4 .s4-it{display:flex;gap:10px;align-items:flex-start;width:100%;text-align:left;font:inherit;color:inherit;padding:8px 10px;margin:0 0 6px;border-radius:8px;
    background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.06);border-left:3px solid #666;cursor:pointer}
  #s4 .s4-it:hover{background:rgba(255,255,255,.08)}
  #s4 .s4-it.p3{border-left-color:var(--err)}#s4 .s4-it.p2{border-left-color:var(--mid)}
  #s4 .s4-it .s4-ic{font-size:16px;line-height:1.2}
  #s4 .s4-it b{display:block;font-size:13px;color:var(--text-h);overflow-wrap:anywhere}
  #s4 .s4-it span.s4-t{display:block;font-size:12px;color:#aaa;line-height:1.45;margin-top:2px;overflow-wrap:anywhere}
  #s4 .s4-r{display:flex;justify-content:space-between;gap:10px;padding:5px 2px;border-bottom:1px solid rgba(255,255,255,.05);font-size:12.5px}
  #s4 .s4-r:last-child{border-bottom:0}#s4 .s4-r b{color:var(--text-h);font-weight:600;white-space:nowrap}
  #s4 .s4-r .slecht{color:var(--err)}#s4 .s4-r .let{color:var(--mid)}#s4 .s4-r .ok{color:var(--ok)}
  #s4 details.s4-brief{margin-top:10px}#s4 details.s4-brief>summary{cursor:pointer;color:var(--text);font-size:13px;padding:4px 2px}
  #s4 .s4-punt{padding:6px 10px;margin:6px 0;border-left:3px solid #666;background:rgba(255,255,255,.03);border-radius:6px;font-size:12.5px;line-height:1.5}
  #s4 .s4-punt.hoog{border-left-color:var(--err)}#s4 .s4-punt.midden{border-left-color:var(--mid)}
  #s4 .s4-punt b{color:var(--text-h)}#s4 .s4-punt i{display:block;font-style:normal;color:var(--ok);margin-top:2px}
  #s4 .s4-voet{display:flex;flex-wrap:wrap;gap:4px 14px;margin-top:8px;font-size:11.5px;color:#777}
  #s4 .s4-leeg{color:var(--muted);font-size:12.5px;padding:4px 2px}
  #s4.dicht .s4-in{display:none}
  @media(max-width:560px){#s4{padding:10px 8px 6px}#s4 .kgrid{grid-template-columns:repeat(2,minmax(0,1fr));gap:6px}#s4 .kpi{padding:8px 9px}
    #s4 .kpi b{font-size:16px}#s4 .kpi small{font-size:11px;line-height:1.35}#s4 .kpi svg{display:none}#s4 .s4-red{order:3;min-width:100%;font-size:12px}
    #s4 .s4-knoppen .mini{padding:5px 8px;font-size:12px}#s4 .s4-it{padding:7px 8px}}
  .s4-ev{font-size:11px;padding:1px 7px;border-radius:99px;border:1px solid rgba(255,255,255,.18);color:var(--muted);white-space:nowrap}
  .s4-ev.p3{color:var(--err);border-color:var(--err)}.s4-ev.p2{color:var(--mid);border-color:var(--mid)}
  .s4-ent{border-bottom:1px dotted rgba(255,255,255,.45);cursor:pointer;color:inherit;text-decoration:none}
  .s4-ent:hover,.s4-ent:focus-visible{color:#fff;border-bottom-color:#fff;outline:none}
  .s4-ent.slecht{border-bottom:1px solid var(--err);color:var(--err)}
  #s4-pop{position:absolute;z-index:66;width:min(360px,92vw);padding:10px 12px;border-radius:10px;background:rgba(18,18,18,.97);border:1px solid rgba(255,255,255,.2);
    box-shadow:0 20px 50px rgba(0,0,0,.6);font-size:12.5px;line-height:1.55;color:var(--text)}
  #s4-pop b{color:var(--text-h)}#s4-pop .slecht{color:var(--err)}#s4-pop .ok{color:var(--ok)}#s4-pop .zacht{color:var(--muted)}
  #s4-pop ul{margin:4px 0 0;padding-left:18px}`;

  // ---------------------------------------------------------------- kleine grafiek
  function spark(vals, w = 110, h = 22, kleur = 'var(--ok)') {
    const v = (vals || []).filter((x) => x !== null && x !== undefined);
    if (v.length < 2) return '';
    const min = Math.min(...v), max = Math.max(...v), span = (max - min) || 1;
    const p = v.map((x, i) => (1 + i * (w - 2) / (v.length - 1)).toFixed(1) + ',' + (h - 2 - (x - min) / span * (h - 4)).toFixed(1)).join(' ');
    return `<svg viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" aria-hidden="true"><polyline fill="none" stroke="${kleur}" stroke-width="1.6" points="${p}"/></svg>`;
  }
  const prioKlas = (p) => p >= 5.6 ? 'p3' : p >= 2.5 ? 'p2' : 'p1';

  // ---------------------------------------------------------------- band bovenaan
  let band = null;
  let data = null;
  function maakBand() {
    if (band && document.body.contains(band)) return band;
    if (!document.getElementById('s4-css')) {
      const st = document.createElement('style');
      st.id = 's4-css';
      st.textContent = CSS;
      document.head.appendChild(st);
    }
    band = document.createElement('section');
    band.id = 's4';
    band.setAttribute('aria-label', 'Beveiligingsoverzicht');
    if (lees('dicht', false)) band.classList.add('dicht');
    const meta = document.getElementById('meta');
    const lijf = document.querySelector('#wrap .card .body') || document.querySelector('main') || document.body;
    if (meta && meta.parentNode) meta.insertAdjacentElement('afterend', band);
    else lijf.insertBefore(band, lijf.firstChild);
    band.addEventListener('click', klikBand);
    return band;
  }

  function openInzicht(link) {
    const m = /^#inzicht\/(?:(toestel|incident)\/([^/]+)|([\w-]+))/.exec(link || '');
    if (window.Inzicht && typeof window.Inzicht.openen === 'function' && m) {
      if (m[1] === 'toestel') window.Inzicht.openen('toestellen', m[2]);
      else if (m[1] === 'incident') window.Inzicht.openen('incidenten', null, m[2]);
      else window.Inzicht.openen(m[3]);
    } else if (link) {
      location.hash = link;
    }
  }

  function klikBand(e) {
    const el = e.target.closest('[data-s4]');
    if (!el) return;
    e.preventDefault();
    const a = el.dataset.s4;
    if (a === 'open') openInzicht(el.dataset.link);
    else if (a === 'dicht') { band.classList.toggle('dicht'); bewaar('dicht', band.classList.contains('dicht')); el.textContent = band.classList.contains('dicht') ? '▾ Toon' : '▴ Verberg'; }
    else if (a === 'ververs') ververs(true);
  }

  function rij(lbl, waarde, klas = '') { return `<div class="s4-r"><span>${lbl}</span><b class="${klas}">${waarde}</b></div>`; }

  function teken(d) {
    const b = maakBand();
    const N = (d.niveau && d.niveau.niveau) || 'normaal';
    const [nNaam, nKleur] = NIVEAU[N] || NIVEAU.normaal;
    const sc = d.score || {};
    const delta = (sc.score != null && sc.gisteren != null) ? sc.score - sc.gisteren : null;
    const bl = d.blokkades || {};
    const dr = d.dreiging || {};
    const fe = d.feeds || {};
    const fw = d.firewall || {};
    const pc = Object.entries(dr.per_claim || {}).sort((a, b) => b[1] - a[1]).slice(0, 3).map(([k, n]) => `${CLAIM[k] || k} ${n}`).join(' · ');
    const kpi = (link, titel, waarde, onder, klas = '', extra = '') => `<button class="kpi ${klas}" data-s4="open" data-link="${esc(link)}">
      <small>${titel}</small><b>${waarde}</b><small>${onder}</small>${extra}</button>`;
    const kpis = [
      kpi('#inzicht/overzicht', 'Netwerkscore', sc.score != null ? esc(sc.score) + '<span style="font-size:12px;color:var(--muted)">/100</span>' : '–',
        delta === null ? 'nog geen vergelijking' : delta === 0 ? 'gelijk aan gisteren' : (delta > 0 ? '▲ +' : '▼ ') + delta + ' t.o.v. gisteren',
        sc.score != null && sc.score < 50 ? 'bad' : sc.score != null && sc.score < 75 ? 'mid' : 'ok', spark(sc.reeks)),
      kpi('#inzicht/incidenten', 'Incidenten', esc(d.incidenten_n || 0), d.incidenten_n ? esc((d.incidenten[0] || {}).titel || '') : 'geen open incidenten',
        d.incidenten_n ? 'bad' : 'ok'),
      kpi('#inzicht/blokkades', 'Eigen toestellen geblokkeerd', esc((bl.volledig || 0) + (bl.mogelijk || 0)),
        bl.onterecht ? esc(bl.onterecht) + ' waarschijnlijk onterecht' : bl.gedeeltelijk ? esc(bl.gedeeltelijk) + ' gedeeltelijk' : 'niets geblokkeerd',
        bl.onterecht ? 'mid' : ''),
      kpi('#inzicht/dreiging', 'Dreigingen (48 u)', esc(dr.detecties || 0), pc || 'phishing, C2, exploits, spoofing, lekken', dr.detecties ? 'mid' : 'ok'),
      kpi('#inzicht/dreiging', 'Dreigingsbronnen', `${esc(fe.ok || 0)}<span style="font-size:12px;color:var(--muted)">/${esc(fe.aan || 0)}</span>`,
        fe.fout ? esc(fe.fout) + ' met een fout' : fe.nooit ? 'eerste synchronisatie loopt' : 'bijgewerkt ' + geleden(fe.laatst), fe.fout ? 'mid' : 'ok'),
      kpi('#inzicht/dreiging', 'Firewall', fw.versie ? esc(String(fw.versie).split(/[_ ]/)[0]) : '–',
        fw.kwetsbaar ? esc(fw.kwetsbaar) + ' kwetsbaar pakket' + (fw.kwetsbaar > 1 ? 'ten' : '') : fw.updates ? esc(fw.updates) + ' update(s) klaar' : fw.herstart ? 'herstart nodig' : 'geen bekende lekken',
        fw.kwetsbaar ? 'bad' : fw.updates || fw.herstart ? 'mid' : ''),
    ].join('');
    const nu = (d.nu || []).map((x) => `<button class="s4-it ${prioKlas(x.prio || 0)}" data-s4="open" data-link="${esc(x.link)}">
      <span class="s4-ic" aria-hidden="true">${esc(x.icoon || '•')}</span><span style="min-width:0"><b>${esc(x.titel)}</b><span class="s4-t">${esc(x.tekst || '')}</span></span></button>`).join('');
    const g = d.ngfw || {};
    const ng = [];
    if (g.dns) ng.push(rij('🧭 DNS (vandaag)', `${getal(g.dns.n)} opvragingen · ${getal(g.dns.blok)} geblokkeerd`, g.dns.blok ? 'let' : ''));
    if (g.dns && g.dns.nx) ng.push(rij('❓ Niet-bestaande domeinen', getal(g.dns.nx), g.dns.n && g.dns.nx / g.dns.n > 0.25 ? 'slecht' : ''));
    if (g.firewall) ng.push(rij('🧱 Firewall-log', `${getal(g.firewall.blok_in)} in · ${getal(g.firewall.blok_uit)} uit geblokkeerd`));
    if (g.crowdsec) ng.push(rij('🛡️ CrowdSec', `${getal(g.crowdsec.alerts)} alerts · ${getal(g.crowdsec.bans)} bans`, g.crowdsec.alerts ? 'let' : ''));
    if (g.maltrail) ng.push(rij('🧿 Maltrail', `${getal(g.maltrail.n)} meldingen` + (g.maltrail.toestellen ? ` · ${getal(g.maltrail.toestellen)} toestel(len)` : ''), g.maltrail.n ? 'let' : ''));
    if (g.zenarmor) ng.push(rij('🛡️ Zenarmor', `${getal(g.zenarmor.dreiging)} dreigingen · ${getal(g.zenarmor.blok)} geblokkeerd`, g.zenarmor.dreiging ? 'slecht' : ''));
    if (g.detecties != null) ng.push(rij('🧬 Detecties (open)', getal(g.detecties), g.detecties ? 'let' : 'ok'));
    const br = d.briefing;
    const brief = br && (br.samenvatting || (br.punten || []).length) ? `<details class="s4-brief" ${lees('brief', true) ? 'open' : ''}>
      <summary>📰 Dreigingsbriefing ${br.dag ? 'van ' + esc(br.dag.split('-').reverse().join('/')) : ''}${br.samenvatting ? ' — ' + esc(br.samenvatting) : ''}</summary>
      ${(br.punten || []).map((p) => `<div class="s4-punt ${esc(p.ernst)}"><b>${esc(p.titel)}</b> — ${esc(p.tekst)}${p.actie ? `<i>👉 ${esc(p.actie)}</i>` : ''}</div>`).join('')}
      </details>` : '';
    const red = (d.niveau && d.niveau.redenen) || [];
    b.innerHTML = `<div class="s4-kop"><span class="s4-niv" style="color:${nKleur}"><span class="s4-dot"></span>${nNaam} <small>dreigingsniveau</small></span>
        <span class="s4-red">${red.map(esc).join(' · ')}</span>
        <span class="s4-knoppen"><button class="mini" data-s4="open" data-link="#inzicht/overzicht">🔭 Inzicht</button>
        <button class="mini" data-s4="open" data-link="#inzicht/dreiging">🛰️ Dreiging</button>
        <button class="mini" data-s4="dicht" aria-expanded="${!b.classList.contains('dicht')}">${b.classList.contains('dicht') ? '▾ Toon' : '▴ Verberg'}</button></span></div>
      <div class="s4-in"><div class="kgrid">${kpis}</div>
      <div class="s4-twee"><div class="s4-vak"><div class="lbl">Nu belangrijk</div>${nu || '<div class="s4-leeg">Niets dat nu je aandacht vraagt.</div>'}</div>
        <div class="s4-vak"><div class="lbl">Next-gen firewall · 24 u</div>${ng.join('') || '<div class="s4-leeg">Nog geen metingen.</div>'}</div></div>
      ${brief}
      <div class="s4-voet"><span>Inzicht ${esc(d.versie || '')}</span><span>bijgewerkt ${uur(d.ts)}</span>
        ${d.run && d.run.taak ? `<span>meting ${geleden(d.run.taak)}</span>` : ''}${fe.tellers ? `<span>${getal(fe.tellers.kev)} KEV · ${getal(fe.tellers.datalekken)} datalekken bekend</span>` : ''}
        <a href="#" data-s4="ververs" style="color:inherit">↻ ververs</a></div></div>`;
    const det = b.querySelector('details.s4-brief');
    if (det) det.addEventListener('toggle', () => bewaar('brief', det.open));
  }

  function fout(e) {
    const b = maakBand();
    if (!data) b.innerHTML = `<div class="s4-leeg">🛰️ Overzicht niet beschikbaar (${esc(e.message || e)}). Wordt opnieuw geprobeerd.</div>`;
  }

  let wacht = null;
  async function ververs(nu_) {
    if (document.hidden && !nu_) return;
    try {
      data = await haal('start');
      teken(data);
    } catch (e) { fout(e); }
  }

  // ---------------------------------------------------------------- items van het verslag verrijken
  const EV = /🎯\s*Ernst\s*(\d+(?:[.,]\d+)?)\s*\/\s*10\s*·\s*Vertrouwen\s*(\d+(?:[.,]\d+)?)\s*\/\s*10(?:\s*\(bewijsgraad\s*([A-D])\))?/;
  const ENT = /(\bCVE-\d{4}-\d{4,7}\b)|((?:\d{1,3}\.){3}\d{1,3})|(\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|be|nl|eu|de|fr|uk|io|info|biz|xyz|top|shop|click|online|site|app|dev|ru|cn|su|tk|cc|co|me|tv|live|icu|buzz|cfd|sbs|monster|cyou|bond|lol|zip|mov|link|work|support|help)\b)/gi;
  const priv = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.)/.test(ip);
  const geldigIp = (ip) => ip.split('.').every((x) => +x <= 255);

  function verrijkTekst(node) {
    const walker = document.createTreeWalker(node, NodeFilter.SHOW_TEXT, {
      acceptNode: (t) => (t.parentElement && t.parentElement.closest('button, a, .s4-ent, .s4-ev')) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT });
    const lijst = [];
    while (walker.nextNode()) lijst.push(walker.currentNode);
    for (const t of lijst) {
      const s = t.nodeValue;
      if (!s || s.length < 7) continue;
      ENT.lastIndex = 0;
      let m, laatste = 0;
      const frag = document.createDocumentFragment();
      let gewijzigd = false;
      while ((m = ENT.exec(s))) {
        const w = m[0];
        const voor = s[m.index - 1] || '', na = s[m.index + w.length] || '';
        if (m[2] && (/[\d.]/.test(voor) || /\d/.test(na) || (na === '.' && /\d/.test(s[m.index + w.length + 1] || '')) || !geldigIp(w))) continue;
        if (m[3] && /[@/\w-]/.test(voor)) continue;
        frag.appendChild(document.createTextNode(s.slice(laatste, m.index)));
        let el;
        if (m[2] && priv(w)) {
          el = document.createElement('a');
          el.href = '#inzicht/toestel/' + w;
          el.className = 's4-ent';
          el.title = 'Toestel openen in 🔭 Inzicht';
          el.addEventListener('click', (e) => { e.preventDefault(); e.stopPropagation(); openInzicht('#inzicht/toestel/' + w); });
        } else {
          el = document.createElement('span');
          el.className = 's4-ent';
          el.tabIndex = 0;
          el.setAttribute('role', 'button');
          el.dataset.q = w;
          el.title = 'Opzoeken in de dreigingsbronnen';
        }
        el.textContent = w;
        frag.appendChild(el);
        laatste = m.index + w.length;
        gewijzigd = true;
      }
      if (!gewijzigd) continue;
      frag.appendChild(document.createTextNode(s.slice(laatste)));
      t.parentNode.replaceChild(frag, t);
    }
  }

  function verrijkItem(it) {
    if (it.dataset.s4) return;
    it.dataset.s4 = '1';
    const ex = it.querySelector('.ex');
    const kop = it.querySelector('.ih');
    if (ex && kop) {
      const m = EV.exec(ex.textContent || '');
      if (m) {
        const e = parseFloat(m[1].replace(',', '.')), v = parseFloat(m[2].replace(',', '.'));
        const p = e * v / 10;
        const tag = document.createElement('span');
        tag.className = 's4-ev ' + prioKlas(p);
        tag.textContent = `ernst ${Math.round(e)} · vertrouwen ${Math.round(v)}` + (m[3] ? ' · ' + m[3] : '');
        tag.title = 'Volgens het bewijsmodel: ernst als het klopt, vertrouwen dat het klopt' + (m[3] ? ', bewijsgraad ' + m[3] : '');
        const titel = kop.querySelector('b');
        if (titel && titel.nextSibling) kop.insertBefore(tag, titel.nextSibling); else kop.appendChild(tag);
      }
    }
    if (ex) verrijkTekst(ex);
    const t = kop && kop.querySelector('b');
    if (t) verrijkTekst(t);
  }

  let plan = null;
  function verrijkAlles() {
    plan = null;
    document.querySelectorAll('#cats .item').forEach((it) => { try { verrijkItem(it); } catch (e) { /* item overslaan */ } });
  }
  function volg() {
    const cats = document.getElementById('cats');
    if (!cats) return;
    new MutationObserver(() => { if (!plan) plan = setTimeout(verrijkAlles, 60); }).observe(cats, { childList: true, subtree: true });
    verrijkAlles();
  }

  // ---------------------------------------------------------------- kaartje bij een IP, domein of CVE
  const KENNIS = new Map();
  let pop = null;
  function sluitPop() { if (pop) { pop.remove(); pop = null; } }
  function plaats(doel) {
    const r = doel.getBoundingClientRect();
    const breed = Math.min(360, innerWidth * 0.92);
    pop.style.left = Math.max(8, Math.min(r.left + scrollX, scrollX + innerWidth - breed - 8)) + 'px';
    pop.style.top = (r.bottom + scrollY + 6) + 'px';
  }
  function kaartHtml(x) {
    if (!x) return '';
    if (x.fout) return `<span class="slecht">${esc(x.fout)}</span>`;
    if (x.soort === 'cve') {
      const c = x.cve || {};
      return `<b>${esc(x.q.toUpperCase())}</b>${c.vendor ? ` <span class="zacht">${esc(c.vendor)} ${esc(c.product || '')}</span>` : ''}<br>
        <span class="${c.kev ? 'slecht' : ''}">${esc(x.uitleg)}</span>${c.naam ? `<br><span class="zacht">${esc(c.naam)}</span>` : ''}`;
    }
    if (x.soort === 'certificaat') {           // ext40: SSLBL (SHA1 van een TLS-certificaat)
      const l = x.lijsten || [];
      return `<b>Certificaat</b> <span class="zacht">${esc(x.sha1 || x.q)}</span><br>${l.length
        ? `<span class="slecht">${l.map((y) => esc(y.label) + (y.malware ? ' — ' + esc(y.malware) : '')).join('<br>')}</span>`
        : '<span class="ok">Niet op SSLBL (abuse.ch).</span>'}`;
    }
    if (x.soort === 'ip' && x.intern) {
      return `<b>${esc(x.naam || x.q)}</b> <span class="zacht">${esc(x.q)}${x.vendor ? ' · ' + esc(x.vendor) : ''}</span>
        ${x.risico ? `<br>risicoscore <b>${getal(x.risico.score)}</b>${x.risico.gedrag_tekst ? ' · ' + esc(x.risico.gedrag_tekst) : ''}` : ''}
        ${(x.detecties || []).length ? `<ul>${x.detecties.map((d) => `<li>${esc(d.icoon)} ${esc(d.titel)}</li>`).join('')}</ul>` : ''}`;
    }
    if (x.soort === 'ip') {
      const l = x.lijsten || [];
      return `<b>${esc(x.q)}</b> ${x.vlag || ''} <span class="zacht">${esc(x.land_naam || '')}${x.asn ? ' · AS' + esc(x.asn) + ' ' + esc(x.asn_naam || '') : ''}</span><br>
        ${l.length ? `<span class="slecht">Op ${l.length} lijst(en):</span><ul>${l.map((y) => `<li>${esc(y.label)} <span class="zacht">(${esc(y.cat)})</span></li>`).join('')}</ul>`
        : '<span class="ok">Op geen enkele dreigingslijst.</span>'}`;
    }
    const l = x.lijsten || [];
    const g = x.gezien;
    return `<b>${esc(x.domein || x.q)}</b><br>${l.length ? `<span class="slecht">Op ${l.length} lijst(en):</span><ul>${l.map((y) => `<li>${esc(y.label)} <span class="zacht">(${esc(y.cat)})</span></li>`).join('')}</ul>`
      : '<span class="ok">Op geen enkele dreigingslijst.</span>'}
      ${x.merk ? `<br><span class="slecht">Doet zich voor als ${esc(x.merk[0])} (${esc(x.merk[1])})</span>` : ''}
      ${g ? `<br><span class="zacht">In je netwerk: ${getal(g.n)}× opgevraagd${g.blok ? ', ' + getal(g.blok) + '× geblokkeerd' : ''}${(g.toestellen || []).length ? ' door ' + esc(g.toestellen.join(', ')) : ''}</span>` : ''}
      ${(x.datalek || []).length ? `<br><span class="let">Datalek: ${x.datalek.map((b) => esc(b.titel) + ' (' + esc(b.datum) + ')').join(', ')}</span>` : ''}`;
  }
  async function toonKaart(doel) {
    const q = doel.dataset.q;
    sluitPop();
    pop = document.createElement('div');
    pop.id = 's4-pop';
    pop.setAttribute('role', 'dialog');
    pop.innerHTML = '<span class="zacht">Opzoeken…</span>';
    document.body.appendChild(pop);
    plaats(doel);
    try {
      if (!KENNIS.has(q)) KENNIS.set(q, await haal('opzoeken?q=' + encodeURIComponent(q)));
    } catch (e) { KENNIS.set(q, { fout: e.message || String(e) }); }
    if (!pop) return;
    const x = KENNIS.get(q);
    pop.innerHTML = kaartHtml(x);
    if ((x.lijsten || []).length || (x.cve && x.cve.kev)) doel.classList.add('slecht');
    plaats(doel);
  }
  document.addEventListener('click', (e) => {
    const ent = e.target.closest && e.target.closest('.s4-ent[data-q]');
    if (ent) { e.preventDefault(); e.stopPropagation(); toonKaart(ent); return; }
    if (pop && !e.target.closest('#s4-pop')) sluitPop();
  }, true);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') sluitPop();
    const ent = e.target.closest && e.target.closest('.s4-ent[data-q]');
    if (ent && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); toonKaart(ent); }
  });
  addEventListener('resize', sluitPop);

  // ---------------------------------------------------------------- zuinig verversen (pagina of app niet zichtbaar)
  function zuinig(naam, metForce) {
    const f = window[naam];
    if (typeof f !== 'function' || f.__s4) return;
    const w = function (force) {
      if (document.hidden && !(metForce && force)) return Promise.resolve();
      return f.apply(this, arguments);
    };
    w.__s4 = true;
    try { window[naam] = w; } catch (e) { /* niet overschrijfbaar */ }
  }
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) return;
    try { if (typeof window.load === 'function') window.load(true); } catch (e) { /* */ }
    ververs(true);
  });

  function start() {
    maakBand();
    zuinig('load', true);
    zuinig('loadInfo', false);
    zuinig('loadFocus', false);
    volg();
    ververs(true);
    clearInterval(wacht);
    wacht = setInterval(() => ververs(false), 60000);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
  window.Start4 = { ververs: () => ververs(true) };
})();
