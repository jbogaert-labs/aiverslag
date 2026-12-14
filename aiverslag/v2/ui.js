/* 🔭 Inzicht — venster van AI-verslag (v2). Wordt geladen via <script src="/inzicht.js" defer> in index.html.
   Voegt één knop toe naast het bestaande menu en opent een eigen venster; raakt de rest van de pagina niet aan.
   Werkt ook in de Android-app (WebView): terugknop sluit het venster. Directe link: #inzicht/<tab> of #inzicht/toestel/<ip>. */
(() => {
  'use strict';
  if (window.__inzicht) return;
  window.__inzicht = true;

  const API = '/api/inzicht/';
  const TABS = [
    ['overzicht', '🏠', 'Overzicht'], ['toestellen', '🎯', 'Toestellen'], ['vandaag', '🌅', 'Vandaag'],
    ['verkeer', '🌎', 'Verkeer'], ['bloot', '🪞', 'Blootstelling'], ['vooruit', '🔮', 'Vooruitblik'], ['kennis', '📘', 'Kennis'],
  ];
  const S = { open: false, tab: 'overzicht', dev: null, pushed: false, landenDagen: 7, dag: '', filter: '', alles: false, laden: 0 };
  const opslag = {
    get(k, d) { try { const v = localStorage.getItem('inzicht.' + k); return v === null ? d : JSON.parse(v); } catch (e) { return d; } },
    set(k, v) { try { localStorage.setItem('inzicht.' + k, JSON.stringify(v)); } catch (e) { /* geen opslag */ } },
  };

  // ------------------------------------------------------------------ hulpjes
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const NF = (d) => new Intl.NumberFormat('nl-BE', { maximumFractionDigits: d });
  const getal = (n, d = 0) => (n === null || n === undefined || Number.isNaN(n)) ? '–' : NF(d).format(n);
  const bytes = (n) => {
    n = Number(n || 0); const e = ['B', 'kB', 'MB', 'GB', 'TB']; let i = 0;
    while (Math.abs(n) >= 1000 && i < e.length - 1) { n /= 1000; i++; }
    return getal(n, n >= 100 || i === 0 ? 0 : 1) + ' ' + e[i];
  };
  const pad = (x) => String(x).padStart(2, '0');
  const tijd = (ts, metDag = true) => {
    if (!ts) return '–';
    const d = new Date(ts * 1000);
    return (metDag ? `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ` : '') + `${pad(d.getHours())}:${pad(d.getMinutes())}`;
  };
  const dagNaam = (iso) => {
    if (!iso) return '';
    const d = new Date(iso + 'T12:00:00');
    return d.toLocaleDateString('nl-BE', { weekday: 'short', day: 'numeric', month: 'short' });
  };
  const geleden = (ts) => {
    if (!ts) return 'nooit';
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 90) return 'net';
    if (s < 5400) return `${Math.round(s / 60)} min geleden`;
    if (s < 172800) return `${Math.round(s / 3600)} u geleden`;
    return `${Math.round(s / 86400)} dagen geleden`;
  };
  const niveauKleur = (n) => ({ hoog: 'var(--slecht)', midden: 'var(--let)', laag: 'var(--accent)', minimaal: 'var(--zacht)' }[n] || 'var(--zacht)');
  const ernstKlas = (e) => ({ hoog: 'inz-e-hoog', midden: 'inz-e-mid', laag: 'inz-e-laag' }[e] || 'inz-e-info');
  const scoreKleur = (s) => s >= 90 ? 'var(--ok)' : s >= 75 ? 'var(--goed)' : s >= 50 ? 'var(--let)' : 'var(--slecht)';

  // ---- toegang: dezelfde koppen meesturen als de pagina zelf (bv. een CSRF- of sessiekop die guard verwacht)
  const AUTH = { koppen: {}, gezien: false, gelokt: false };
  const NIET = /^(content-type|accept|content-length|cache-control|pragma|if-none-match|if-modified-since)$/i;
  const oFetch = window.fetch.bind(window);
  function leer(url, koppen) {
    try {
      const u = new URL(url, location.href);
      if (u.origin !== location.origin || !u.pathname.startsWith('/api/') || u.pathname.startsWith('/api/inzicht')) return;
      AUTH.gezien = true;
      if (!koppen) return;
      const lijst = koppen instanceof Headers ? [...koppen.entries()] : Array.isArray(koppen) ? koppen : Object.entries(koppen);
      for (const [k, v] of lijst) if (!NIET.test(k) && typeof v === 'string') AUTH.koppen[k] = v;
    } catch (e) { /* negeren */ }
  }
  window.fetch = function (invoer, init) {
    try {
      const url = typeof invoer === 'string' ? invoer : (invoer && invoer.url) || String(invoer);
      leer(url, (init && init.headers) || (invoer && typeof invoer === 'object' && invoer.headers) || null);
    } catch (e) { /* negeren */ }
    return oFetch(invoer, init);
  };
  try {
    const X = XMLHttpRequest.prototype, oOpen = X.open, oKop = X.setRequestHeader, oSend = X.send;
    X.open = function (m, url) { this.__inz = { url, koppen: {} }; return oOpen.apply(this, arguments); };
    X.setRequestHeader = function (k, v) { try { if (this.__inz) this.__inz.koppen[k] = v; } catch (e) { /* */ } return oKop.apply(this, arguments); };
    X.send = function () { try { if (this.__inz) leer(this.__inz.url, this.__inz.koppen); } catch (e) { /* */ } return oSend.apply(this, arguments); };
  } catch (e) { /* geen XHR */ }
  function uitCallBron() {
    try {
      if (typeof window.call !== 'function') return;
      const bron = Function.prototype.toString.call(window.call);
      const re = /['"]([A-Za-z][\w-]*)['"]\s*:\s*(['"])([^'"]*)\2/g;
      let m;
      while ((m = re.exec(bron))) if (/^(x-|authorization$)/i.test(m[1]) && !(m[1] in AUTH.koppen)) AUTH.koppen[m[1]] = m[3];
    } catch (e) { /* */ }
  }
  async function lokPagina() {
    if (AUTH.gelokt) return;
    AUTH.gelokt = true;
    uitCallBron();
    for (let i = 0; i < 6 && !AUTH.gezien; i++) await new Promise((r) => setTimeout(r, 250));
    if (!AUTH.gezien) {
      try { if (typeof window.load === 'function') await Promise.resolve(window.load()); } catch (e) { /* */ }
      for (let i = 0; i < 8 && !AUTH.gezien; i++) await new Promise((r) => setTimeout(r, 250));
    }
    if (!('X-Requested-With' in AUTH.koppen)) AUTH.koppen['X-Requested-With'] = 'XMLHttpRequest';
  }
  async function vraag(pad_, opties = {}, poging = 0) {
    if (AUTH.viaPost && !opties.method && poging === 0) {
      opties = { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json', 'X-Inzicht': '1' } };
      pad_ = 'q/' + pad_;
      poging = 2;
    }
    const koppen = Object.assign({}, AUTH.koppen, { Accept: 'application/json' }, opties.headers || {});
    const r = await oFetch(API + pad_, Object.assign({ credentials: 'same-origin' }, opties, { headers: koppen }));
    let j = null;
    try { j = await r.json(); } catch (e) { /* geen json */ }
    if ((r.status === 401 || r.status === 403) && poging === 0) { await lokPagina(); return vraag(pad_, opties, 1); }
    if ((r.status === 401 || r.status === 403) && poging === 1 && !opties.method) {
      // laatste poging: dezelfde gegevens via POST (de browser stuurt dan een Origin-kop mee)
      const via = await vraag('q/' + pad_, { method: 'POST', body: '{}', headers: { 'Content-Type': 'application/json', 'X-Inzicht': '1' } }, 2).catch((e) => e);
      if (!(via instanceof Error)) { AUTH.viaPost = true; return via; }
    }
    if (r.status === 401 || r.status === 403) {
      const fout = new Error((j && (j.fout || j.detail || j.error)) || 'geweigerd');
      fout.toegang = r.status;
      throw fout;
    }
    if (!r.ok) throw new Error((j && (j.fout || j.detail)) || `Fout ${r.status}`);
    return j;
  }
  const post = (pad_, body) => vraag(pad_, {
    method: 'POST', body: JSON.stringify(body || {}),
    headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-Inzicht': '1' },
  });

  function spark(vals, w = 120, h = 28, kleur = 'var(--accent)', vul = false) {
    const v = vals.filter((x) => x !== null && x !== undefined);
    if (v.length < 2) return '<span class="inz-zacht">–</span>';
    const min = Math.min(...v), max = Math.max(...v), span = (max - min) || 1;
    const pts = [];
    vals.forEach((x, i) => { if (x !== null && x !== undefined) pts.push([1 + i * (w - 2) / (vals.length - 1), h - 2 - (x - min) / span * (h - 4)]); });
    const p = pts.map((q) => q[0].toFixed(1) + ',' + q[1].toFixed(1)).join(' ');
    const vlak = vul ? `<polygon fill="${kleur}" opacity=".12" points="${pts[0][0].toFixed(1)},${h} ${p} ${pts[pts.length - 1][0].toFixed(1)},${h}"/>` : '';
    return `<svg class="inz-spark" viewBox="0 0 ${w} ${h}" width="${w}" height="${h}" preserveAspectRatio="none" aria-hidden="true">${vlak}<polyline fill="none" stroke="${kleur}" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" points="${p}"/></svg>`;
  }
  function staafjes(vals, w = 240, h = 46, kleur = 'var(--accent)') {
    if (!vals.length) return '<span class="inz-zacht">nog geen metingen</span>';
    const max = Math.max(...vals, 1), bw = w / vals.length;
    return `<svg class="inz-staaf" viewBox="0 0 ${w} ${h}" width="100%" height="${h}" preserveAspectRatio="none" aria-hidden="true">` +
      vals.map((x, i) => { const hh = Math.max(x > 0 ? 1.5 : 0, (x / max) * (h - 2)); return `<rect x="${(i * bw + 0.5).toFixed(1)}" y="${(h - hh).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${hh.toFixed(1)}" rx="1" fill="${kleur}"/>`; }).join('') + '</svg>';
  }
  function meter(score, size = 132, kleur = null) {
    const r = 52, C = 2 * Math.PI * r, p = Math.max(0, Math.min(100, score || 0)) / 100;
    kleur = kleur || scoreKleur(score);
    return `<svg viewBox="0 0 120 120" width="${size}" height="${size}" class="inz-meter" role="img" aria-label="Netwerkscore ${score} van 100">
      <circle cx="60" cy="60" r="${r}" fill="none" stroke="var(--lijn)" stroke-width="11"/>
      <circle cx="60" cy="60" r="${r}" fill="none" stroke="${kleur}" stroke-width="11" stroke-linecap="round" stroke-dasharray="${(C * p).toFixed(1)} ${C.toFixed(1)}" transform="rotate(-90 60 60)"/>
      <text x="60" y="62" text-anchor="middle" class="inz-meter-getal">${score ?? '–'}</text><text x="60" y="82" text-anchor="middle" class="inz-meter-sub">van 100</text></svg>`;
  }
  const balk = (pct, kleur) => `<span class="inz-balk"><i style="width:${Math.max(0, Math.min(100, pct)).toFixed(1)}%;background:${kleur}"></i></span>`;
  const chip = (tekst, klas = '') => `<span class="inz-chip ${klas}">${esc(tekst)}</span>`;
  const leeg = (tekst) => `<div class="inz-leeg">${esc(tekst)}</div>`;
  const kaart = (titel, inhoud, extra = '') => `<section class="inz-kaart ${extra}">${titel ? `<h3>${titel}</h3>` : ''}${inhoud}</section>`;

  // ------------------------------------------------------------------ stijl
  const CSS = `
#inz-root{--bg:#fff;--bg2:#f4f6f9;--bg3:#eaeef4;--fg:#1b2130;--fg2:#5a6576;--zacht:#8a94a6;--lijn:#e1e6ee;--accent:#2f6fde;--ok:#1f9d55;--goed:#6aa52f;--let:#c47f00;--slecht:#d64545;--schaduw:0 18px 60px rgba(15,23,42,.28);
  position:fixed;inset:0;z-index:2147483000;display:flex;align-items:center;justify-content:center;background:rgba(10,14,22,.55);backdrop-filter:blur(2px);
  font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif;color:var(--fg);-webkit-text-size-adjust:100%}
#inz-root.inz-donker{--bg:#151a23;--bg2:#1c2330;--bg3:#253041;--fg:#e7ecf4;--fg2:#a3afc2;--zacht:#7d8aa0;--lijn:#2b3546;--accent:#6ea0ff;--ok:#3ccf7e;--goed:#9ad04d;--let:#f0b429;--slecht:#ff6b6b;--schaduw:0 18px 60px rgba(0,0,0,.6)}
#inz-root *{box-sizing:border-box}
#inz-root .inz-paneel{background:var(--bg);width:min(1180px,96vw);height:min(92vh,980px);border-radius:16px;box-shadow:var(--schaduw);display:flex;flex-direction:column;overflow:hidden;border:1px solid var(--lijn)}
#inz-root .inz-kop{display:flex;align-items:center;gap:12px;padding:12px 16px;border-bottom:1px solid var(--lijn)}
#inz-root .inz-titel{flex:1;min-width:0;display:flex;flex-direction:column}
#inz-root .inz-titel b{font-size:17px;letter-spacing:.2px}
#inz-root .inz-titel small{color:var(--fg2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#inz-root button,#inz-root input,#inz-root select,#inz-root textarea{font:inherit;color:inherit}
#inz-root .inz-knop{background:var(--bg2);border:1px solid var(--lijn);border-radius:9px;padding:6px 11px;cursor:pointer;line-height:1.2;min-height:32px}
#inz-root .inz-knop:hover{background:var(--bg3)}
#inz-root .inz-knop.inz-primair{background:var(--accent);border-color:var(--accent);color:#fff}
#inz-root .inz-knop.inz-klein{padding:3px 8px;min-height:26px;font-size:12.5px}
#inz-root .inz-tabs{display:flex;gap:4px;padding:8px 12px;border-bottom:1px solid var(--lijn);overflow-x:auto;scrollbar-width:none}
#inz-root .inz-tabs::-webkit-scrollbar{display:none}
#inz-root .inz-tab{border:0;background:none;padding:7px 12px;border-radius:999px;cursor:pointer;white-space:nowrap;color:var(--fg2)}
#inz-root .inz-tab[aria-selected=true]{background:var(--accent);color:#fff}
#inz-root .inz-tab:not([aria-selected=true]):hover{background:var(--bg2);color:var(--fg)}
#inz-root .inz-inhoud{flex:1;overflow:auto;padding:16px;background:var(--bg2);-webkit-overflow-scrolling:touch}
#inz-root .inz-raster{display:grid;gap:14px;grid-template-columns:repeat(12,1fr)}
#inz-root .inz-raster>*{grid-column:span 12}
@media(min-width:860px){#inz-root .s4{grid-column:span 4}#inz-root .s5{grid-column:span 5}#inz-root .s6{grid-column:span 6}#inz-root .s7{grid-column:span 7}#inz-root .s8{grid-column:span 8}}
#inz-root .inz-kaart{background:var(--bg);border:1px solid var(--lijn);border-radius:14px;padding:14px 16px;min-width:0}
#inz-root .inz-kaart h3{margin:0 0 10px;font-size:13px;font-weight:650;text-transform:uppercase;letter-spacing:.6px;color:var(--fg2)}
#inz-root .inz-kaart h4{margin:12px 0 6px;font-size:13.5px}
#inz-root .inz-zacht{color:var(--zacht)}
#inz-root .inz-klein{font-size:12.5px}
#inz-root .inz-leeg{color:var(--zacht);padding:10px 0}
#inz-root .inz-rij{display:flex;align-items:center;gap:10px;padding:8px 0;border-top:1px solid var(--lijn);min-width:0}
#inz-root .inz-rij:first-of-type{border-top:0}
#inz-root .inz-rij.inz-klik{cursor:pointer;border-radius:8px;padding-left:6px;padding-right:6px;margin:0 -6px}
#inz-root .inz-rij.inz-klik:hover{background:var(--bg2)}
#inz-root .inz-groei{flex:1;min-width:0}
#inz-root .inz-ellips{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#inz-root .inz-chip{display:inline-flex;align-items:center;gap:4px;font-size:11.5px;padding:1px 7px;border-radius:999px;background:var(--bg3);color:var(--fg2);white-space:nowrap;vertical-align:1px}
#inz-root .inz-e-hoog{background:color-mix(in srgb,var(--slecht) 16%,transparent);color:var(--slecht)}
#inz-root .inz-e-mid{background:color-mix(in srgb,var(--let) 18%,transparent);color:var(--let)}
#inz-root .inz-e-laag{background:color-mix(in srgb,var(--accent) 14%,transparent);color:var(--accent)}
#inz-root .inz-e-ok{background:color-mix(in srgb,var(--ok) 16%,transparent);color:var(--ok)}
#inz-root .inz-balk{display:inline-block;height:8px;width:100%;background:var(--bg3);border-radius:99px;overflow:hidden;vertical-align:middle}
#inz-root .inz-balk i{display:block;height:100%;border-radius:99px}
#inz-root .inz-score{display:flex;gap:16px;align-items:center;flex-wrap:wrap}
#inz-root .inz-meter-getal{font-size:34px;font-weight:700;fill:var(--fg)}
#inz-root .inz-meter-sub{font-size:11px;fill:var(--zacht)}
#inz-root .inz-groot{font-size:28px;font-weight:700;line-height:1.1}
#inz-root .inz-tegels{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px}
#inz-root .inz-tegel{background:var(--bg2);border:1px solid var(--lijn);border-radius:12px;padding:10px 12px;cursor:pointer;text-align:left;min-height:74px}
#inz-root .inz-tegel b{display:block;font-size:24px;line-height:1.15}
#inz-root .inz-tegel span{color:var(--fg2);font-size:12.5px}
#inz-root .inz-tegel.inz-afwijk{border-color:var(--let);box-shadow:0 0 0 1px var(--let) inset}
#inz-root .inz-tegel.inz-nul b{color:var(--zacht)}
#inz-root .inz-min{display:grid;grid-template-columns:auto 1fr;gap:4px 12px;padding:10px 0;border-top:1px solid var(--lijn)}
#inz-root .inz-min:first-of-type{border-top:0}
#inz-root .inz-min .inz-p{font-weight:700;color:var(--slecht);min-width:42px;text-align:right}
#inz-root .inz-oplossing{color:var(--fg2);font-size:12.5px}
#inz-root .inz-oplossing:before{content:"→ ";color:var(--accent)}
#inz-root .inz-rang{width:26px;height:26px;border-radius:50%;display:inline-flex;align-items:center;justify-content:center;font-size:12px;font-weight:700;background:var(--bg3);flex:none}
#inz-root .inz-num{font-variant-numeric:tabular-nums;font-weight:650;min-width:34px;text-align:right}
#inz-root .inz-sub{display:flex;gap:6px;flex-wrap:wrap;margin:0 0 12px}
#inz-root .inz-sub button[aria-pressed=true]{background:var(--accent);color:#fff;border-color:var(--accent)}
#inz-root .inz-veld{background:var(--bg);border:1px solid var(--lijn);border-radius:9px;padding:7px 10px;min-height:34px;width:100%}
#inz-root .inz-form{display:grid;gap:8px;grid-template-columns:1fr 1fr;margin-top:10px}
#inz-root .inz-form .vol{grid-column:1/-1}
#inz-root code{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--bg3);padding:1px 5px;border-radius:5px;word-break:break-all}
#inz-root details{border-top:1px solid var(--lijn);padding:8px 0}
#inz-root details summary{cursor:pointer;list-style:none;display:flex;gap:8px;align-items:center}
#inz-root details summary::-webkit-details-marker{display:none}
#inz-root details summary:before{content:"▸";color:var(--zacht);transition:transform .15s}
#inz-root details[open] summary:before{transform:rotate(90deg)}
#inz-root .inz-laden{display:flex;align-items:center;gap:10px;color:var(--fg2);padding:30px 4px}
#inz-root .inz-laden:before{content:"";width:16px;height:16px;border:2px solid var(--lijn);border-top-color:var(--accent);border-radius:50%;animation:inz-draai .8s linear infinite}
@keyframes inz-draai{to{transform:rotate(360deg)}}
#inz-root .inz-fout{background:color-mix(in srgb,var(--slecht) 12%,var(--bg));border:1px solid color-mix(in srgb,var(--slecht) 40%,transparent);border-radius:12px;padding:12px 14px;color:var(--fg)}
#inz-root .inz-melding{position:absolute;left:50%;bottom:22px;transform:translateX(-50%);background:var(--fg);color:var(--bg);padding:8px 14px;border-radius:10px;font-size:13px;opacity:0;transition:opacity .2s;pointer-events:none}
#inz-root .inz-melding.inz-zicht{opacity:.95}
#inz-root .inz-voet{color:var(--zacht);font-size:12px;margin-top:14px;display:flex;gap:10px;flex-wrap:wrap}
#inz-root .inz-uitleg{color:var(--fg2);font-size:12.5px;margin:2px 0 0}
#inz-root .inz-twee{display:grid;grid-template-columns:1fr auto;gap:2px 12px;align-items:center}
#inz-root .inz-twee>*{min-width:0;overflow-wrap:anywhere}
#inz-root .inz-lijst{margin:4px 0 0;padding-left:18px}
#inz-root .inz-lijst li{margin:3px 0}
#inz-root .inz-kopregel{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:12px}
#inz-root .inz-kopregel h2{margin:0;font-size:20px}
#inz-root a.inz-link{color:var(--accent);text-decoration:none;cursor:pointer}
@media(max-width:700px){#inz-root{align-items:stretch}#inz-root .inz-paneel{width:100vw;height:100%;border-radius:0;border:0}#inz-root .inz-inhoud{padding:12px}#inz-root .inz-form{grid-template-columns:1fr}#inz-root .inz-verberg-smal{display:none}}
#inz-knop.inz-zwevend{position:fixed;left:14px;bottom:14px;z-index:2147482000;border-radius:999px;padding:10px 14px;border:1px solid rgba(0,0,0,.15);background:#2f6fde;color:#fff;font:600 14px system-ui,sans-serif;box-shadow:0 6px 20px rgba(0,0,0,.25);cursor:pointer}
`;

  // ------------------------------------------------------------------ knop in het menu
  function knop() {
    if (document.getElementById('inz-knop')) return;
    const kandidaten = [...document.querySelectorAll('button, a')].filter((b) => !b.closest('#inz-root') &&
      /Geleerd|Zelftest|Taakbeheer|Meldingen|Back-up|📱 App/.test(b.textContent || ''));
    const zichtbaar = kandidaten.filter((b) => b.offsetParent !== null);
    const lijst = zichtbaar.length ? zichtbaar : kandidaten;
    const ref = lijst.find((b) => /Geleerd/.test(b.textContent)) || lijst[lijst.length - 1];
    const k = document.createElement(ref && ref.tagName === 'A' ? 'a' : 'button');
    k.id = 'inz-knop';
    if (k.tagName === 'BUTTON') k.type = 'button';
    k.textContent = '🔭 Inzicht';
    k.title = 'Inzicht: netwerkscore, risico per toestel, wat veranderde vandaag, vooruitblik';
    if (ref) {
      k.className = ref.className;
      if (ref.getAttribute('style')) k.setAttribute('style', ref.getAttribute('style'));
      ref.after(k);
      if (ref.nextSibling !== k) ref.parentNode.insertBefore(k, ref.nextSibling);
    } else {
      k.className = 'inz-zwevend';
      document.body.appendChild(k);
    }
    k.addEventListener('click', (e) => { e.preventDefault(); e.stopPropagation(); openen(opslag.get('tab', 'overzicht')); });
  }

  // ------------------------------------------------------------------ venster
  let root = null, inhoud = null, sub = null, melding = null;

  function bouw() {
    if (root) return;
    if (!document.getElementById('inz-css')) {
      const st = document.createElement('style'); st.id = 'inz-css'; st.textContent = CSS; document.head.appendChild(st);
    }
    root = document.createElement('div');
    root.id = 'inz-root';
    root.setAttribute('role', 'dialog');
    root.setAttribute('aria-modal', 'true');
    root.setAttribute('aria-label', 'Inzicht');
    root.innerHTML = `<div class="inz-paneel" tabindex="-1">
      <header class="inz-kop"><div class="inz-titel"><b>🔭 Inzicht</b><small id="inz-sub">laden…</small></div>
        <button class="inz-knop" data-a="instellingen" title="Instellingen" aria-label="Instellingen">⚙️</button>
        <button class="inz-knop" data-a="nu" title="Nu een meting doen">↻ <span class="inz-verberg-smal">Nu meten</span></button>
        <button class="inz-knop" data-a="sluit" aria-label="Sluiten">✕</button></header>
      <nav class="inz-tabs" role="tablist">${TABS.map(([id, ic, n]) => `<button class="inz-tab" role="tab" data-tab="${id}" aria-selected="false">${ic} ${n}</button>`).join('')}</nav>
      <main class="inz-inhoud" id="inz-inhoud"></main><div class="inz-melding" id="inz-melding"></div></div>`;
    document.body.appendChild(root);
    inhoud = root.querySelector('#inz-inhoud');
    sub = root.querySelector('#inz-sub');
    melding = root.querySelector('#inz-melding');
    root.addEventListener('click', klik);
    root.addEventListener('change', wijzig);
    root.addEventListener('submit', verzend);
    root.addEventListener('mousedown', (e) => { if (e.target === root) root.dataset.buiten = '1'; });
    root.addEventListener('mouseup', (e) => { if (e.target === root && root.dataset.buiten) sluiten(); delete root.dataset.buiten; });
  }

  function thema() {
    let donker = window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches;
    try {
      const kleur = getComputedStyle(document.body).backgroundColor || '';
      const m = kleur.match(/[\d.]+/g);
      if (m && m.length >= 3 && (m.length < 4 || Number(m[3]) > 0.3)) {
        const [r, g, b] = m.map(Number);
        donker = (0.2126 * r + 0.7152 * g + 0.0722 * b) < 128;
      }
    } catch (e) { /* standaard */ }
    root.classList.toggle('inz-donker', donker);
  }

  function toon(tekst) {
    melding.textContent = tekst;
    melding.classList.add('inz-zicht');
    clearTimeout(toon.t);
    toon.t = setTimeout(() => melding.classList.remove('inz-zicht'), 2800);
  }

  function openen(tab, dev) {
    bouw();
    thema();
    S.open = true;
    root.style.display = 'flex';
    document.documentElement.dataset.inzOverflow = document.documentElement.style.overflow || '';
    document.documentElement.style.overflow = 'hidden';
    if (!location.hash.startsWith('#inzicht')) {
      history.pushState({ inzicht: 1 }, '', '#inzicht/' + (tab || 'overzicht'));
      S.pushed = true;
    }
    kiesTab(tab || 'overzicht', dev);
    root.querySelector('.inz-paneel').focus({ preventScroll: true });
  }

  function sluiten(vanGeschiedenis) {
    if (!S.open) return;
    S.open = false;
    if (root) root.style.display = 'none';
    document.documentElement.style.overflow = document.documentElement.dataset.inzOverflow || '';
    if (!vanGeschiedenis && location.hash.startsWith('#inzicht')) {
      if (S.pushed) { S.pushed = false; history.back(); } else history.replaceState(null, '', location.pathname + location.search);
    }
    S.pushed = false;
  }

  function kiesTab(tab, dev) {
    if (!TABS.some((t) => t[0] === tab)) tab = 'overzicht';
    S.tab = tab;
    S.dev = tab === 'toestellen' ? (dev || null) : null;
    opslag.set('tab', tab);
    root.querySelectorAll('.inz-tab').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === tab)));
    const hash = '#inzicht/' + (S.dev ? 'toestel/' + S.dev : tab);
    if (location.hash !== hash) history.replaceState(history.state, '', hash);
    teken();
  }

  async function teken() {
    const nr = ++S.laden;
    inhoud.innerHTML = '<div class="inz-laden">Gegevens ophalen…</div>';
    try {
      let html;
      if (S.tab === 'toestellen' && S.dev) html = await tToestel(S.dev);
      else html = await ({ overzicht: tOverzicht, toestellen: tToestellen, vandaag: tVandaag, verkeer: tVerkeer, bloot: tBloot, vooruit: tVooruit, kennis: tKennis }[S.tab])();
      if (nr !== S.laden) return;
      inhoud.innerHTML = html;
      inhoud.scrollTop = 0;
    } catch (e) {
      if (nr !== S.laden) return;
      inhoud.innerHTML = e.toegang ? `<div class="inz-fout"><b>De Inzicht-API wordt geweigerd (${e.toegang}: ${esc(e.message)}).</b><br>
        De beveiliging van je verslag (<code>guard</code> in app.py) laat dit verzoek niet door, terwijl de pagina zelf wel werkt.
        Draai op de server en stuur me de uitvoer:<br><code style="display:inline-block;margin:8px 0">cd /opt/aiverslag && venv/bin/python -m v2.diag</code><br>
        <button class="inz-knop" data-a="opnieuw">Opnieuw proberen</button></div>` :
        `<div class="inz-fout"><b>Kon de gegevens niet ophalen.</b><br>${esc(e.message || e)}<br><br>
        <button class="inz-knop" data-a="opnieuw">Opnieuw proberen</button></div>`;
    }
  }

  function zetSub(st) {
    if (!st) return;
    const m = st.meting || {};
    const delen = [];
    if (st.laatste_goede_meting) delen.push('laatste meting ' + tijd(st.laatste_goede_meting, false));
    else delen.push('nog geen verkeersmeting');
    if (m.totaal) delen.push(getal(m.totaal) + ' verbindingen');
    if (st.lerend) delen.push(`leert nog (${getal(st.meetdagen, 1)}/${st.leer_dagen} dagen)`);
    if (m.fout) delen.push('⚠️ ' + m.fout.slice(0, 80));
    sub.textContent = delen.join(' · ');
  }

  // ------------------------------------------------------------------ tabbladen
  async function tOverzicht() {
    const d = await vraag('overzicht');
    zetSub(d.status);
    const sc = d.score || {};
    const delta = (sc.score != null && sc.gisteren != null) ? sc.score - sc.gisteren : null;
    const reeks = (sc.reeks || []).map((x) => x[1]);
    const oordeel = sc.score == null ? 'nog geen score' : sc.score >= 90 ? 'uitstekend' : sc.score >= 75 ? 'goed' : sc.score >= 50 ? 'aandacht nodig' : 'werk aan de winkel';
    const scoreKaart = kaart('Netwerkscore', `<div class="inz-score">${meter(sc.score ?? '–')}
      <div><div style="font-size:18px;font-weight:650;color:${scoreKleur(sc.score)}">${esc(oordeel)}</div>
        <div class="inz-zacht">${delta === null ? 'eerste meting vandaag' : delta === 0 ? 'gelijk aan gisteren' : (delta > 0 ? '▲ +' : '▼ ') + delta + ' t.o.v. gisteren'}</div>
        ${sc.beste30 != null ? `<div class="inz-zacht inz-klein">beste score (30 d): ${sc.beste30}</div>` : ''}
        <div style="margin-top:6px">${spark(reeks, 150, 30, scoreKleur(sc.score), true)}</div></div></div>`, 's5');
    const v = d.vandaag || { tellers: [] };
    const tegels = v.tellers.filter((t) => ['toestellen', 'landen', 'intern', 'regels', 'blootstelling', 'certificaten', 'hoog', 'meldingen'].includes(t.k) || t.k.startsWith('ent:')).slice(0, 8);
    const vandaagKaart = kaart(`Wat veranderde sinds ${tijd(v.van, false)}`, `<div class="inz-tegels">${tegels.map((t) => `
      <button class="inz-tegel ${t.afwijkend ? 'inz-afwijk' : ''} ${t.n ? '' : 'inz-nul'}" data-a="tab" data-tab="vandaag">
        <b>${getal(t.n)}</b><span>${esc(t.label)}${t.gem != null ? ` · gem. ${getal(t.gem, 1)}` : ''}</span></button>`).join('')}</div>`, 's7');
    const mp = (sc.minpunten || []);
    const minKaart = kaart(`Minpunten${mp.length ? ` (${mp.length})` : ''}`, mp.length ? mp.slice(0, 8).map((m) => `
      <div class="inz-min"><div class="inz-p">−${getal(m.p, 1)}</div><div><div><b>${esc(m.titel)}</b> ${chip(m.ernst, ernstKlas(m.ernst))}</div>
      ${m.uitleg ? `<div class="inz-uitleg">${esc(m.uitleg)}</div>` : ''}<div class="inz-oplossing">${esc(m.oplossing)}
      ${m.tab ? ` <a class="inz-link" data-a="tab" data-tab="${esc({ blootstelling: 'bloot', vooruitblik: 'vooruit' }[m.tab] || m.tab)}">bekijken</a>` : ''}</div></div></div>`).join('') +
      (mp.length > 8 ? `<div class="inz-zacht inz-klein">+ ${mp.length - 8} kleinere minpunten</div>` : '') : leeg('Geen minpunten — knap!'), 's7');
    const top = d.top || [];
    const topKaart = kaart('Meest verdachte toestellen', top.length ? top.map((x) => `
      <div class="inz-rij inz-klik" data-a="toestel" data-ip="${esc(x.ip)}"><span class="inz-rang">${x.rang}</span>
        <div class="inz-groei"><div class="inz-ellips"><b>${esc(x.naam)}</b> <span class="inz-zacht">${esc(x.ip)}</span> ${x.p2p ? chip('P2P') : ''}</div>
        <div class="inz-zacht inz-klein inz-ellips">${esc(x.delen.slice(0, 3).map((p) => p.label).join(' · ') || x.gedrag_tekst || '')}</div></div>
        <div style="width:90px">${balk(x.score, niveauKleur(x.niveau))}</div><span class="inz-num">${getal(x.score)}</span></div>`).join('') +
      (top[0] && top[0].koploper_dagen > 1 ? `<div class="inz-uitleg" style="margin-top:8px">⏱️ <b>${esc(top[0].naam)}</b> is al ${top[0].koploper_dagen} dagen het meest verdachte toestel.</div>` : '')
      : leeg('Nog geen toestellen met risicopunten.'), 's5');
    const vb = d.vooruitblik || [];
    const vbKaart = kaart('Vooruitblik', vb.length ? vb.map((x) => `<div class="inz-rij"><span>${x.waarschuwing ? '⚠️' : '🔮'}</span><div class="inz-groei">${esc(x.zin || x.tekst)}</div></div>`).join('')
      : leeg('Geen problemen in zicht.') + `<div class="inz-zacht inz-klein">Voorspellingen hebben minstens 5 dagen metingen nodig.</div>`, 's6');
    const b = d.bloot || {};
    const blootKaart = kaart('Blootstelling', `<div class="inz-twee"><span>Publiek bereikbaar</span><b>${getal(b.items)}</b><span>Aandachtspunten</span><b>${getal(b.vlaggen)}</b></div>
      ${(b.wijzigingen || []).length ? `<h4>Sinds gisteren</h4><ul class="inz-lijst">${b.wijzigingen.map((w) => `<li>${esc(w.tekst)}</li>`).join('')}</ul>` : '<div class="inz-uitleg">Geen wijzigingen sinds gisteren.</div>'}
      <div style="margin-top:8px"><a class="inz-link" data-a="tab" data-tab="bloot">Volledige kaart →</a></div>`, 's6');
    const tk = d.terugkerend || [];
    const tkKaart = tk.length ? kaart('Patronen die terugkeren', tk.map((x) => `<div class="inz-rij"><div class="inz-groei"><div class="inz-ellips">${esc(x.titel)}</div>
      <div class="inz-zacht inz-klein">${x.keren}× teruggekeerd · ${x.dagen.slice(-4).map(dagNaam).join(', ')}</div></div></div>`).join('')) : '';
    return `<div class="inz-raster">${scoreKaart}${vandaagKaart}${minKaart}${topKaart}${vbKaart}${blootKaart}${tkKaart}</div>${voet(d.status)}`;
  }

  function voet(st) {
    if (!st) return '';
    const g = st.geo || {};
    const ai = st.ai_run || {};
    return `<div class="inz-voet"><span>Inzicht ${esc(st.versie)}</span>
      <span>meting elke ${st.interval_min} min${st.meting && st.meting.duur_ms ? ` (${getal(st.meting.duur_ms / 1000, 1)} s)` : ''}</span>
      <span>${g.land ? 'GeoIP: ' + esc(g.land) : 'GeoIP: nog niet geladen'}</span>
      ${ai.ts ? `<span>AI-run ${tijd(ai.ts, false)}: ${getal(ai.run_s)} s, ${getal(ai.kennis_prompts)} prompts met vakkennis${ai.keep ? ', model blijft geladen' : ''}</span>` : ''}
      ${g.land ? '<span><a class="inz-link" href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a></span>' : ''}</div>`;
  }

  async function tToestellen() {
    const d = await vraag('toestellen');
    zetSub(d.status);
    S.cacheToestellen = d.toestellen || [];
    return `<div class="inz-kopregel"><input class="inz-veld" style="max-width:320px" id="inz-filter" placeholder="Zoek op naam of IP…" value="${esc(S.filter)}">
      <label class="inz-klein"><input type="checkbox" id="inz-alles" ${S.alles ? 'checked' : ''}> ook toestellen zonder punten</label></div>
      <div class="inz-kaart" id="inz-lijst">${lijstToestellen()}</div>
      <p class="inz-uitleg">Score 0–100 uit de laatste 30 dagen (recent weegt zwaarder, halfwaardetijd 7 dagen). Klik een toestel voor de uitleg per onderdeel.</p>`;
  }

  function lijstToestellen() {
    const f = S.filter.toLowerCase();
    const rijen = (S.cacheToestellen || []).filter((x) => (S.alles || x.score >= 1 || x.gedrag >= 1) &&
      (!f || (x.naam + ' ' + x.ip + ' ' + (x.vendor || '')).toLowerCase().includes(f)));
    if (!rijen.length) return leeg(S.alles ? 'Geen toestellen gevonden.' : 'Geen toestellen met risicopunten. Vink "ook toestellen zonder punten" aan om alles te zien.');
    return rijen.map((x) => {
      const trend = x.vorige_week == null ? '' : x.score - x.vorige_week >= 5 ? '<span title="hoger dan vorige week" style="color:var(--slecht)">▲</span>' :
        x.vorige_week - x.score >= 5 ? '<span title="lager dan vorige week" style="color:var(--ok)">▼</span>' : '';
      const badges = [x.p2p ? chip('P2P') : '', !x.bekend ? chip('onbekend') : '', x.gedrag >= 5 ? chip(`gedrag ${getal(x.gedrag, 1)}/10`, x.gedrag >= 7 ? 'inz-e-hoog' : 'inz-e-mid') : ''].join(' ');
      return `<div class="inz-rij inz-klik" data-a="toestel" data-ip="${esc(x.ip)}"><span class="inz-rang">${x.rang}</span>
        <div class="inz-groei"><div class="inz-ellips"><b>${esc(x.naam)}</b> <span class="inz-zacht">${esc(x.ip)}${x.vlan ? ' · ' + esc(x.vlan) : ''}</span> ${badges}</div>
        <div class="inz-zacht inz-klein inz-ellips">${esc(x.delen.slice(0, 2).map((p) => p.label).join(' · ') || 'geen bijzonderheden')}</div></div>
        <div style="width:110px" class="inz-verberg-smal">${balk(x.score, niveauKleur(x.niveau))}</div>${trend}<span class="inz-num" style="color:${x.score >= 10 ? niveauKleur(x.niveau) : 'inherit'}">${getal(x.score)}</span></div>`;
    }).join('');
  }

  async function tToestel(ip) {
    const d = await vraag('toestel?ip=' + encodeURIComponent(ip));
    const r = d.risico || { score: 0, delen: [], niveau: 'minimaal' };
    const g = d.gedrag || {};
    const info = d.info || {};
    const reeks = d.reeks || [];
    const delen = r.delen.length ? r.delen.map((p) => `<div class="inz-rij"><div class="inz-groei"><div><b>${esc(p.label)}</b> <span class="inz-zacht">${getal(p.p, 1)} / ${p.max}</span></div>
      <div class="inz-uitleg">${esc(p.tekst)}</div></div><div style="width:120px">${balk(100 * p.p / p.max, niveauKleur(r.niveau))}</div></div>`).join('') : leeg('Geen risicopunten.');
    const gedragHtml = g.status === 'leert' ? leeg(`Leert nog: ${g.dagen}/${g.nodig} dagen metingen.`) : g.status !== 'ok' ? leeg('Geen recente metingen van dit toestel.') :
      `<div class="inz-score"><div class="inz-groot" style="color:${g.score >= 7 ? 'var(--slecht)' : g.score >= 4 ? 'var(--let)' : 'var(--ok)'}">${getal(g.score, 1)}<span class="inz-zacht" style="font-size:15px">/10</span></div>
       <div class="inz-groei">${(g.afwijkingen || []).length ? `<ul class="inz-lijst">${g.afwijkingen.map((a) => `<li>${esc(a.tekst)}</li>`).join('')}</ul>` : '<span class="inz-zacht">Gedraagt zich zoals gewoonlijk.</span>'}
       ${(g.nieuw || []).length ? `<div class="inz-uitleg">${g.nieuw.map(esc).join('<br>')}</div>` : ''}</div></div>`;
    const grafiek = (k, label, kleur, fmt) => `<div style="margin:8px 0 2px" class="inz-twee"><span class="inz-klein">${label}</span><span class="inz-zacht inz-klein">nu ${fmt(reeks.length ? reeks[reeks.length - 1][k] : 0)} · normaal ${d.normaal && d.normaal[k] ? esc(d.normaal[k].tekst) : '–'}</span></div>${staafjes(reeks.map((x) => x[k] || 0), 480, 40, kleur)}`;
    const landen = d.landen.length ? d.landen.slice(0, 12).map((x) => `${x.vlag} ${esc(x.naam)} <span class="inz-zacht">(${getal(x.flows)})</span>`).join(' · ') : '<span class="inz-zacht">nog geen</span>';
    const paren = d.paren.length ? d.paren.map((p) => `<div class="inz-rij"><div class="inz-groei inz-klein">${esc(p.src_naam)} <span class="inz-zacht">[${esc(p.src_net)}]</span> → ${esc(p.dst_naam)} <span class="inz-zacht">[${esc(p.dst_net)}]</span> ${esc(p.proto)}/${p.poort || 'dyn'}</div>
      ${chip(p.status, p.status === 'nieuw' ? 'inz-e-mid' : p.status === 'ok' ? 'inz-e-ok' : '')}</div>`).join('') : leeg('Geen verkeer met andere VLAN\'s gezien.');
    const bev = d.bevindingen.length ? d.bevindingen.slice(0, 25).map((b) => `<div class="inz-rij inz-klein"><span class="inz-zacht" style="min-width:74px">${dagNaam(b.dag)}</span>
      ${chip(['laag', 'midden', 'hoog'][b.sev] || 'laag', ernstKlas(['laag', 'midden', 'hoog'][b.sev]))}<div class="inz-groei inz-ellips">${esc(b.titel)}</div><span class="inz-zacht">${getal(b.ev)}×</span></div>`).join('') : leeg('Geen bevindingen in 30 dagen.');
    const dreiging = d.dreiging.length ? d.dreiging.map((x) => `<div class="inz-rij inz-klein">⚠️ <div class="inz-groei">${esc(x.ip)} <span class="inz-zacht">${esc(x.lijst)} · ${x.richting === 'uit' ? 'uitgaand' : 'inkomend'} · poort ${esc(x.poort)} · ${x.n}×</span></div><span class="inz-zacht">${tijd(x.laatst)}</span></div>`).join('') : '';
    const dns = d.dns.length ? d.dns.map((x) => `${esc(x.server)} (${esc(x.soort.toUpperCase())}, ${getal(x.n)}×)`).join(', ') : '';
    return `<div class="inz-kopregel"><button class="inz-knop" data-a="terug">← Alle toestellen</button>
      <h2>${esc(d.naam)}</h2><span class="inz-zacht">${esc(d.ip)}${info.mac ? ' · ' + esc(info.mac) : ''}${info.vendor ? ' · ' + esc(info.vendor) : ''}${d.vlan ? ' · ' + esc(d.vlan) : ''}</span>
      ${d.p2p ? chip('P2P-toestel') : ''} ${info.bekend ? chip('bekend', 'inz-e-ok') : chip('niet als bekend gemarkeerd')}</div>
      <div class="inz-raster">
      ${kaart('Risico', `<div class="inz-score">${meter(Math.round(r.score), 110, niveauKleur(r.niveau))}<div class="inz-groei"><div><b style="color:${niveauKleur(r.niveau)}">${esc(r.niveau)}</b>${r.rang ? ` · plaats ${r.rang}` : ''}</div>
        <div class="inz-zacht inz-klein">laatste 30 dagen</div><div style="margin-top:6px">${spark(d.risico_reeks.map((x) => x.score), 160, 30, niveauKleur(r.niveau), true)}</div></div></div>`, 's4')}
      ${kaart('Waar de punten vandaan komen', delen, 's8')}
      ${kaart('Gedragsverandering (laatste 2 uur)', gedragHtml, 's6')}
      ${kaart('Laatste 48 uur', reeks.length ? grafiek('flows', 'Verbindingen per meting', 'var(--accent)', (x) => getal(x, 1)) + grafiek('dns', 'DNS-opvragingen per meting', 'var(--goed)', (x) => getal(x, 1)) + grafiek('up', 'Upload per uur', 'var(--let)', bytes) : leeg('Nog geen verkeersmetingen voor dit toestel.'), 's6')}
      ${kaart('Landen en netwerken', `<div class="inz-klein">${landen}</div>${d.asn.length ? `<h4>Netwerken (ASN)</h4><div class="inz-klein">${d.asn.slice(0, 10).map((a) => `AS${a.asn} ${esc(a.naam)} <span class="inz-zacht">(${getal(a.flows)})</span>`).join(' · ')}</div>` : ''}
        ${dns ? `<h4>DNS buiten de firewall om</h4><div class="inz-klein">${dns}</div>` : ''}${dreiging ? `<h4>Dreigingslijsten</h4>${dreiging}` : ''}`, 's6')}
      ${kaart('Verkeer met andere VLAN\'s', paren, 's6')}
      ${kaart('Bevindingen (30 dagen)', bev)}
      ${d.gebeurtenissen.length ? kaart('Gebeurtenissen', d.gebeurtenissen.map((x) => `<div class="inz-rij inz-klein"><span class="inz-zacht" style="min-width:84px">${tijd(x.ts)}</span><div class="inz-groei">${esc(x.tekst)}</div></div>`).join('')) : ''}
      </div>`;
  }

  async function tVandaag() {
    const d = await vraag('vandaag' + (S.dag ? '?dag=' + encodeURIComponent(S.dag) : ''));
    const keuze = `<div class="inz-sub"><button class="inz-knop inz-klein" data-a="dag" data-dag="" aria-pressed="${!S.dag}">Live (sinds ${tijd(d.van, false)})</button>
      ${(d.dagen || []).map((x) => `<button class="inz-knop inz-klein" data-a="dag" data-dag="${esc(x)}" aria-pressed="${S.dag === x}">${esc(dagNaam(x))}</button>`).join('')}</div>`;
    const tellers = d.tellers || [];
    const tegels = tellers.map((t) => `<button class="inz-tegel ${t.afwijkend ? 'inz-afwijk' : ''} ${t.n ? '' : 'inz-nul'}" data-a="toon-items" data-k="${esc(t.k)}">
      <b>${getal(t.n)}</b><span>${esc(t.label)}${t.gem != null ? ` · gem. ${getal(t.gem, 1)}` : ''}${t.afwijkend ? ' · <b style="display:inline;font-size:inherit;color:var(--let)">ongewoon</b>' : ''}</span></button>`).join('');
    const details = tellers.filter((t) => t.items && t.items.length && t.n).map((t) => `<details data-k="${esc(t.k)}" ${t.ernst === 'hoog' ? 'open' : ''}><summary><b>${esc(t.label)}</b> ${chip(getal(t.n), ernstKlas(t.ernst))}</summary>
      <ul class="inz-lijst">${t.items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></details>`).join('');
    const sc = d.score != null ? `<div class="inz-twee"><span>Netwerkscore</span><b>${d.score}${d.score_gisteren != null ? ` <span class="inz-zacht" style="font-weight:400">(gisteren ${d.score_gisteren})</span>` : ''}</b></div>` : '';
    return `${keuze}<div class="inz-raster">${kaart(`${d.live ? 'Sinds' : 'Overzicht'} ${tijd(d.van)} → ${d.live ? 'nu' : tijd(d.tot)}`,
      `<div class="inz-uitleg" style="margin-bottom:10px">${esc(d.samenvatting || '')}</div><div class="inz-tegels" id="inz-tegels">${tegels}</div>`)}
      ${kaart('Details', details || leeg('Niets bijzonders.'), 's8')}
      ${kaart('Risico en score', (sc || '') + ((d.risico_top || []).length ? `<h4>Top-toestellen</h4><ul class="inz-lijst">${d.risico_top.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : leeg('Geen toestellen met risicopunten.')), 's4')}</div>
      <p class="inz-uitleg">Elke ochtend om 07:00 wordt het overzicht van de voorbije 24 uur vastgelegd. "gem." = gemiddelde van de vorige 7 overzichten; oranje = ongewoon veel.</p>`;
  }

  async function tVerkeer() {
    const [l, p] = await Promise.all([vraag('landen?dagen=' + S.landenDagen + (S.metP2P ? '&p2p=1' : '')), vraag('lateraal')]);
    const keuze = `<div class="inz-sub">${[1, 7, 30].map((n) => `<button class="inz-knop inz-klein" data-a="landen" data-n="${n}" aria-pressed="${S.landenDagen === n}">${n === 1 ? 'Vandaag' : n + ' dagen'}</button>`).join('')}
      <button class="inz-knop inz-klein" data-a="p2p" aria-pressed="${!!S.metP2P}" title="P2P-toestellen praten met de hele wereld">P2P meetellen${l.p2p_aandeel ? ` (${getal(l.p2p_aandeel, 0)} % van het verkeer)` : ''}</button></div>`;
    const landRij = (x) => `<div class="inz-rij" style="padding:6px 0"><span style="font-size:17px;width:22px;text-align:center">${x.vlag}</span>
      <span class="inz-ellips" style="width:150px">${esc(x.naam)}</span><div class="inz-groei">${balk(x.pct, 'var(--accent)')}</div>
      <span class="inz-num" style="min-width:52px">${getal(x.pct, x.pct < 1 ? 2 : 1)}%</span></div>`;
    const uit = l.uit.length ? l.uit.slice(0, 14).map(landRij).join('') + (l.uit.length > 14 ? `<div class="inz-zacht inz-klein">+ ${l.uit.length - 14} andere landen</div>` : '') : leeg('Nog geen metingen.');
    const inn = l.in.length ? l.in.slice(0, 8).map(landRij).join('') : leeg('Geen inkomende verbindingen gezien.');
    const nieuw = l.nieuw.length ? l.nieuw.map((x) => `<div class="inz-rij inz-klein">${x.vlag || '🌐'}<div class="inz-groei">${esc(x.tekst)}</div><span class="inz-zacht">${tijd(x.ts)}</span></div>`).join('')
      : leeg(l.lerend ? 'Leerperiode: de eerste dagen is alles nieuw en wordt niets gemeld.' : 'Geen nieuwe landen in 30 dagen.');
    const nieuwPaar = p.paren.filter((x) => x.status === 'nieuw');
    const rest = p.paren.filter((x) => x.status !== 'nieuw');
    const paarRij = (x) => `<div class="inz-rij"><div class="inz-groei"><div class="inz-ellips"><b>${esc(x.src_naam)}</b> <span class="inz-zacht">[${esc(x.src_net)}]</span> → <b>${esc(x.dst_naam)}</b> <span class="inz-zacht">[${esc(x.dst_net)}]</span></div>
      <div class="inz-zacht inz-klein">${esc(x.proto)}/${x.poort || 'dynamisch'} · ${getal(x.n)}× · ${x.dagen} dag(en) · eerst ${tijd(x.eerst)}${x.gewicht >= 3 ? ' · <b style="color:var(--slecht)">gevoelige poort</b>' : ''}</div></div>
      ${x.status === 'nieuw' ? `<button class="inz-knop inz-klein" data-a="paar-ok" data-src="${esc(x.src)}" data-dst="${esc(x.dst)}" data-poort="${x.poort}" data-proto="${esc(x.proto)}">✓ Normaal</button>` :
        chip(x.status, x.status === 'ok' ? 'inz-e-ok' : '')}</div>`;
    const dns = p.dns.length ? p.dns.map((x) => `<div class="inz-rij inz-klein"><div class="inz-groei">${esc(x.naam)} → ${esc(x.server)} ${chip(x.soort.toUpperCase())}</div><span class="inz-zacht">${getal(x.n)}×</span></div>`).join('') : leeg('Alle toestellen gebruiken je firewall voor DNS.');
    return `${keuze}<div class="inz-raster">
      ${kaart(`🌎 Uitgaand verkeer per land`, uit + `<div class="inz-uitleg">Aandeel in verbindingen${l.p2p.length ? (l.met_p2p ? ', inclusief' : ', zonder') + ' P2P-toestellen (' + esc(l.p2p.join(', ')) + ')' : ''}.</div>`, 's6')}
      ${kaart('Inkomend (port-forwards)', inn, 's6')}
      ${kaart('Eerste keer ooit', nieuw, 's6')}
      ${kaart('🧭 DNS buiten de firewall om (7 dagen)', dns, 's6')}
      ${kaart(`🤝 Verkeer tussen VLAN's ${p.lerend ? chip('leert nog tot ' + tijd(p.leren_tot)) : ''}`,
        `<h4>Nieuw sinds de leerperiode (${nieuwPaar.length})</h4>${nieuwPaar.length ? nieuwPaar.map(paarRij).join('') : leeg('Geen nieuwe interne verbindingen.')}
         ${p.scans.length ? `<h4>Mogelijke interne scans</h4>${p.scans.map((x) => `<div class="inz-rij inz-klein">🚨 <div class="inz-groei">${esc(x.tekst)}</div><span class="inz-zacht">${tijd(x.ts)}</span></div>`).join('')}` : ''}
         <details><summary>Gekend verkeer (${rest.length})</summary>${rest.map(paarRij).join('') || leeg('–')}</details>
         <p class="inz-uitleg">Alleen verkeer dat door de firewall gaat (tussen VLAN's) is zichtbaar; binnen hetzelfde VLAN niet. Geblokkeerde pogingen staan in het verslag zelf.</p>`)}
      </div>${l.geo && l.geo.land ? `<div class="inz-voet"><span>${esc(l.geo.land)}${l.geo.asn ? ' · ASN: ' + esc(l.geo.asn) : ''}</span><a class="inz-link" href="https://db-ip.com" target="_blank" rel="noopener">IP Geolocation by DB-IP</a></div>` :
        `<div class="inz-voet">GeoIP-databank nog niet geladen${l.geo && l.geo.land_fout ? ': ' + esc(l.geo.land_fout) : ''}</div>`}`;
  }

  async function tBloot() {
    const d = await vraag('blootstelling');
    if (!d.items) return leeg('Nog geen blootstellingskaart: die wordt bij de eerste meting gemaakt.');
    const sh = d.shodan || {};
    const vlaggen = (i) => (i.vlaggen || []).map((v) => `<div class="inz-klein" style="margin-top:3px">${chip(v.ernst, ernstKlas(v.ernst))} ${esc(v.tekst)}</div>`).join('');
    const rij = (i) => {
      const g7 = i.gebruik7 || {}, g30 = i.gebruik30 || {};
      return `<div class="inz-rij" style="align-items:flex-start"><div style="min-width:118px"><b>${esc(i.proto)}/${esc(i.poort)}</b><div class="inz-zacht inz-klein">${esc(i.soort)}</div></div>
        <div class="inz-groei"><div>→ ${esc(i.doel)} ${i.beschrijving ? `<span class="inz-zacht">· ${esc(i.beschrijving)}</span>` : ''}</div>
        <div class="inz-zacht inz-klein">gebruik: ${getal(g7.flows || 0)} verb. (7 d) · ${getal(g30.flows || 0)} (30 d)${g30.bronnen ? ` · max. ${getal(g30.bronnen)} bronnen tegelijk` : ''}
        ${(i.landen || []).length ? ' · ' + i.landen.slice(0, 5).map((x) => esc(x[0])).join(' ') : ''} · Shodan: ${i.shodan ? 'ziet open' : '–'}</div>${vlaggen(i)}</div></div>`;
    };
    return `<div class="inz-raster">
      ${kaart('Van buitenaf', `<div class="inz-twee"><span>WAN-adres</span><b>${esc((d.wan || []).join(', ') || '?')}</b>
        <span>Shodan (${sh.ts ? tijd(sh.ts) : 'nooit'})</span><b>${(sh.ports || []).length ? esc(sh.ports.join(', ')) : 'geen open poorten gezien'}</b>
        ${(sh.vulns || []).length ? `<span>Kwetsbaarheden (Shodan)</span><b style="color:var(--slecht)">${esc(sh.vulns.slice(0, 6).join(', '))}</b>` : ''}
        ${(sh.tags || []).length ? `<span>Labels</span><b>${esc(sh.tags.join(', '))}</b>` : ''}</div>
        ${sh.fout ? `<div class="inz-uitleg">Shodan: ${esc(sh.fout)}</div>` : ''}
        <p class="inz-uitleg">Shodan scant niet elke dag; "niet gezien" betekent niet dat een poort dicht is. Een scan van binnenuit zou liegen (hairpin-NAT), daarom gebruiken we je configuratie + het werkelijke verkeer.</p>`, 's5')}
      ${kaart('Wijzigingen', (d.historiek || []).length ? d.historiek.slice(0, 12).map((x) => `<div class="inz-rij inz-klein"><span class="inz-zacht" style="min-width:84px">${tijd(x.ts)}</span><div class="inz-groei">${esc(x.tekst)}</div></div>`).join('') :
        leeg(d.meetdagen < 1 ? 'Eerste dag: vanaf morgen zie je hier wat er bijkwam of verdween.' : 'Niets bijgekomen of verdwenen de voorbije 60 dagen.'), 's7')}
      ${kaart(`Publiek bereikbaar (${d.items.length})`, d.items.map(rij).join('') || leeg('Niets publiek bereikbaar.') +
        (d.meetdagen < 14 ? `<p class="inz-uitleg">"Ongebruikt" wordt pas gemeld na 14 dagen metingen (nu ${getal(d.meetdagen, 1)}).</p>` : ''))}</div>`;
  }

  async function tVooruit() {
    const d = await vraag('vooruitblik');
    const items = d.items || [];
    const waarsch = items.filter((x) => x.waarschuwing || (x.eta_dagen != null && x.eta_dagen <= 60));
    const rest = items.filter((x) => !waarsch.includes(x));
    const rij = (x) => `<div class="inz-rij"><div class="inz-groei"><div class="inz-ellips"><b>${esc(x.label)}</b> <span class="inz-zacht">${getal(x.laatste, 2)} ${esc(x.eenheid)}</span></div>
      <div class="inz-uitleg">${esc(x.tekst)}</div></div><div class="inz-verberg-smal">${spark((x.reeks || []).map((r) => r[1]), 130, 28, x.waarschuwing ? 'var(--slecht)' : 'var(--accent)')}</div></div>`;
    const runs = (d.runs || []).map((x) => x.v);
    const ai = d.ai_run || {};
    return `<div class="inz-raster">
      ${kaart('Wat gaat binnenkort mis?', waarsch.length ? waarsch.map(rij).join('') : leeg('Geen grenzen in zicht.') + '<div class="inz-uitleg">Een voorspelling vraagt minstens 5 dagen metingen en een duidelijke trend (Mann–Kendall, p < 0,05).</div>', 's7')}
      ${kaart('Herstarts', (d.herstarts || []).length ? d.herstarts.map((x) => `<div class="inz-rij inz-klein">🔁 <div class="inz-groei">${esc(x.tekst)}</div></div>`).join('') : leeg('Geen herstarts gezien.'), 's5')}
      ${kaart('AI-verslag zelf', `<div class="inz-twee"><span>Duur laatste runs</span><span>${spark(runs, 160, 30, 'var(--accent)', true)}</span>
        ${ai.ts ? `<span>Laatste run (${tijd(ai.ts)})</span><b>${getal(ai.run_s)} s, waarvan AI ${getal(ai.ai_s)} s (${getal(ai.ai_calls)} oproepen)</b>
        <span>Prompts met vakkennis / gemeten context</span><b>${getal(ai.kennis_prompts)} / ${getal(ai.context_prompts || 0)}</b><span>Model tussen runs geladen</span><b>${ai.keep ? 'ja (' + esc(ai.keep) + ')' : 'nee'}</b>` : '<span class="inz-zacht">Nog geen run gemeten sinds de installatie.</span><span></span>'}</div>`, 's5')}
      ${kaart('Alle meetwaarden', rest.length ? rest.map(rij).join('') : leeg('Nog geen meetwaarden.'), 's7')}</div>`;
  }

  async function tKennis() {
    const d = await vraag('kennis');
    const eigen = d.eigen.length ? d.eigen.map((e) => `<div class="inz-rij"><div class="inz-groei"><b>${esc(e.waarde)}</b> <span class="inz-zacht">${esc(e.label)}</span> ${chip(e.soort)}</div>
      <button class="inz-knop inz-klein" data-a="eigen-weg" data-id="${e.id}" aria-label="Verwijderen">✕</button></div>`).join('') : leeg('Nog niets toegevoegd.');
    const voorstel = d.voorstellen.length ? `<h4>Voorstellen</h4>` + d.voorstellen.map((v) => `<div class="inz-rij"><div class="inz-groei"><b>${esc(v.waarde)}</b> <span class="inz-zacht">${esc(v.label)}</span>
      <div class="inz-uitleg">${esc(v.reden)}</div></div><button class="inz-knop inz-klein inz-primair" data-a="eigen-voorstel" data-waarde="${esc(v.waarde)}" data-label="${esc(v.label)}">+ Toevoegen</button></div>`).join('') : '';
    const toep = d.toepassing.length ? d.toepassing.map((t) => `<div class="inz-rij"><div class="inz-groei"><div class="inz-ellips">${chip(t.ernst, ernstKlas(t.ernst))} ${esc(t.titel)}</div>
      <div class="inz-uitleg">📘 ${t.regels.map((r) => esc(r.titel)).join(' · ')}${t.te_hoog ? ` — <b style="color:var(--let)">de AI schatte dit hoger in dan de kennis toelaat (hooguit ${esc(t.grens)})</b>` : ''}</div></div></div>`).join('') : leeg('Geen huidige items waarop een regel van toepassing is.');
    const regels = d.regels.map((r) => `<details><summary><span class="inz-groei"><b>${esc(r.titel)}</b> ${r.eigen ? chip('eigen', 'inz-e-laag') : ''} ${r.ernst_max ? chip('hooguit ' + r.ernst_max) : ''}
      ${r.hits ? `<span class="inz-zacht inz-klein">${getal(r.hits)}× gebruikt</span>` : ''}</span>
      ${r.aan ? '' : chip('uit')}</summary>
      <div class="inz-klein" style="padding:6px 0 4px 18px"><label><input type="checkbox" data-a="regel-aan" data-id="${esc(r.id)}" ${r.aan ? 'checked' : ''}> regel gebruiken</label><div>${esc(r.uitleg)}</div>${r.actie ? `<div class="inz-oplossing">${esc(r.actie)}</div>` : ''}
      <div style="margin-top:4px">patroon: <code>${esc(r.patroon)}</code></div>${r.eigen ? `<div style="margin-top:6px"><button class="inz-knop inz-klein" data-a="regel-weg" data-id="${esc(r.id)}">Verwijderen</button></div>` : ''}</div></details>`).join('');
    const ai = d.ai_run || {};
    const tk = (d.terugkerend || []).length ? d.terugkerend.map((x) => `<div class="inz-rij inz-klein"><div class="inz-groei"><div class="inz-ellips">${esc(x.titel)}</div>
      <div class="inz-zacht">${x.keren}× teruggekeerd: ${x.dagen.map(dagNaam).join(', ')}</div></div></div>`).join('') : leeg('Nog geen terugkerende patronen (dit groeit met de weken).');
    return `<div class="inz-raster">
      ${kaart('🏠 Eigen infrastructuur', `<div class="inz-uitleg" style="margin-bottom:8px">Adressen, netwerken of domeinen van jezelf (bv. je RustDesk-server). De AI behandelt ze nooit als dreiging en verspilt er geen CTI-budget aan.</div>
        ${eigen}${voorstel}<form class="inz-form" data-form="eigen"><input class="inz-veld" name="waarde" placeholder="IP, netwerk of domein" required>
        <input class="inz-veld" name="label" placeholder="omschrijving (bv. RustDesk-server)"><button class="inz-knop inz-primair vol" type="submit">Toevoegen</button></form>`, 's6')}
      ${kaart('Toegepast op het huidige verslag', toep, 's6')}
      ${kaart('📘 Vakkennis voor de AI', `<div class="inz-uitleg" style="margin-bottom:6px">Deze regels gaan automatisch mee in elke AI-prompt waarin het patroon voorkomt.
        ${ai.ts ? `Laatste run: ${getal(ai.kennis_prompts)} van ${getal(ai.ai_calls)} prompts kregen vakkennis mee, ${getal(ai.context_prompts || 0)} gemeten context.` : 'Na de volgende AI-run zie je hier hoeveel prompts vakkennis en gemeten context kregen.'}</div>${regels}
        <details><summary><b>+ Eigen regel toevoegen</b></summary><form class="inz-form" data-form="regel">
          <input class="inz-veld" name="titel" placeholder="titel" required><input class="inz-veld" name="patroon" placeholder="patroon (reguliere expressie)" required>
          <textarea class="inz-veld vol" name="uitleg" rows="3" placeholder="wat betekent dit echt?" required></textarea>
          <input class="inz-veld" name="actie" placeholder="juiste actie (optioneel)">
          <select class="inz-veld" name="ernst_max"><option value="">ernst: geen grens</option><option value="laag">hooguit laag</option><option value="midden">hooguit midden</option><option value="hoog">hooguit hoog</option></select>
          <button class="inz-knop inz-primair vol" type="submit">Regel bewaren</button></form></details>`)}
      ${kaart('🔍 Zo ziet de AI het', `<div class="inz-uitleg">Plak een stuk tekst of een titel uit het verslag: je ziet wat de AI er automatisch bij krijgt.</div>
        <form class="inz-form" data-form="voorbeeld"><textarea class="inz-veld vol" name="tekst" rows="3">${esc((d.toepassing[0] || {}).titel || 'Intern apparaat 192.168.1.82 contacteert IP\'s van de CrowdSec-blocklist')}</textarea>
        <button class="inz-knop inz-primair vol" type="submit">Toon wat de AI meekrijgt</button></form><pre id="inz-voorbeeld" class="inz-klein" style="white-space:pre-wrap;margin:10px 0 0;font:12px/1.45 ui-monospace,Menlo,Consolas,monospace"></pre>`)}
      ${kaart('🧠 Patronen die terugkeren (90 dagen)', tk)}</div>`;
  }

  // ------------------------------------------------------------------ acties
  async function klik(e) {
    const el = e.target.closest('[data-a],[data-tab]');
    if (!el || !root.contains(el)) return;
    const a = el.dataset.a;
    if (!a && el.dataset.tab) { kiesTab(el.dataset.tab); return; }
    if (el.tagName === 'INPUT') return;
    e.preventDefault();
    try {
      if (a === 'sluit') sluiten();
      else if (a === 'tab') kiesTab(el.dataset.tab);
      else if (a === 'opnieuw') teken();
      else if (a === 'toestel') kiesTab('toestellen', el.dataset.ip);
      else if (a === 'terug') kiesTab('toestellen');
      else if (a === 'dag') { S.dag = el.dataset.dag; teken(); }
      else if (a === 'landen') { S.landenDagen = Number(el.dataset.n); teken(); }
      else if (a === 'p2p') { S.metP2P = !S.metP2P; teken(); }
      else if (a === 'toon-items') {
        const d = [...inhoud.querySelectorAll('details[data-k]')].find((x) => x.dataset.k === el.dataset.k);
        if (d) { d.open = true; d.scrollIntoView({ behavior: 'smooth', block: 'center' }); } else toon('Geen details voor dit getal');
      } else if (a === 'instellingen') {
        const aan = opslag.get('vraagbalk', 'verberg') === 'toon';
        opslag.set('vraagbalk', aan ? 'verberg' : 'toon');
        vraagbalk();
        toon(aan ? 'Vraagbalk op de hoofdpagina verborgen (💬 Chat blijft)' : 'Vraagbalk op de hoofdpagina weer zichtbaar');
      } else if (a === 'nu') {
        const r = await post('nu'); toon(r.melding || 'Gestart');
        if (r.ok) setTimeout(() => { if (S.open) teken(); }, 30000);
      } else if (a === 'paar-ok') {
        await post('lateraal/ok', { src: el.dataset.src, dst: el.dataset.dst, poort: Number(el.dataset.poort), proto: el.dataset.proto, ok: true });
        toon('Gemarkeerd als normaal'); teken();
      } else if (a === 'eigen-weg') {
        await post('eigen/weg', { id: Number(el.dataset.id) }); toon('Verwijderd'); teken();
      } else if (a === 'eigen-voorstel') {
        await post('eigen', { waarde: el.dataset.waarde, label: el.dataset.label }); toon('Toegevoegd aan eigen infrastructuur'); teken();
      } else if (a === 'regel-weg') {
        if (!confirm('Deze regel verwijderen?')) return;
        await post('kennis/weg', { id: el.dataset.id }); toon('Regel verwijderd'); teken();
      }
    } catch (err) { toon('⚠️ ' + (err.message || err)); }
  }

  async function wijzig(e) {
    const el = e.target;
    if (el.id === 'inz-filter') return;
    if (el.id === 'inz-alles') { S.alles = el.checked; const l = inhoud.querySelector('#inz-lijst'); if (l) l.innerHTML = lijstToestellen(); return; }
    if (el.dataset && el.dataset.a === 'regel-aan') {
      try { await post('kennis/aan', { id: el.dataset.id, aan: el.checked }); toon(el.checked ? 'Regel staat aan' : 'Regel staat uit'); } catch (err) { toon('⚠️ ' + err.message); el.checked = !el.checked; }
    }
  }

  async function verzend(e) {
    const f = e.target.closest('form[data-form]');
    if (!f) return;
    e.preventDefault();
    const data = Object.fromEntries(new FormData(f).entries());
    try {
      if (f.dataset.form === 'voorbeeld') {
        const r = await vraag('voorbeeld?tekst=' + encodeURIComponent(data.tekst || ''));
        const pre = inhoud.querySelector('#inz-voorbeeld');
        if (pre) pre.textContent = ((r.kennis || '') + (r.context || '')).trim() || 'Geen vakkennis of metingen van toepassing op deze tekst.';
        return;
      }
      if (f.dataset.form === 'eigen') { await post('eigen', data); toon('Toegevoegd'); }
      else if (f.dataset.form === 'regel') { await post('kennis/regel', data); toon('Regel bewaard'); }
      teken();
    } catch (err) { toon('⚠️ ' + (err.message || err)); }
  }

  document.addEventListener('input', (e) => {
    if (e.target && e.target.id === 'inz-filter') {
      S.filter = e.target.value;
      const l = inhoud && inhoud.querySelector('#inz-lijst');
      if (l) l.innerHTML = lijstToestellen();
    }
  });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && S.open) { e.preventDefault(); sluiten(); } });

  function volgHash() {
    const h = location.hash || '';
    if (!h.startsWith('#inzicht')) { if (S.open) sluiten(true); return; }
    const delen = h.slice(1).split('/');
    if (delen[1] === 'toestel' && delen[2]) { if (!S.open) openen('toestellen', decodeURIComponent(delen[2])); else if (S.dev !== delen[2]) kiesTab('toestellen', decodeURIComponent(delen[2])); }
    else if (!S.open) openen(delen[1] || 'overzicht');
    else if (delen[1] && delen[1] !== S.tab) kiesTab(delen[1]);
  }
  window.addEventListener('popstate', volgHash);
  window.addEventListener('hashchange', volgHash);

  function vraagbalk() {
    const inp = document.querySelector('input[placeholder*="Vraag aan je netwerk"]');
    if (!inp) return;
    const verberg = opslag.get('vraagbalk', 'verberg') !== 'toon';
    let doel = null, el = inp;
    for (let i = 0; i < 4 && el.parentElement && el.parentElement !== document.body; i++) {
      el = el.parentElement;
      const knoppen = [...el.querySelectorAll('button')];
      if (knoppen.some((b) => /^\s*Vraag\s*$/.test(b.textContent || ''))) {
        if (el.querySelectorAll('input').length === 1 && knoppen.length <= 3) doel = el;
        break;
      }
    }
    const items = doel ? [doel] : [inp, ...[...document.querySelectorAll('button')].filter((b) => /^\s*Vraag\s*$/.test(b.textContent || ''))];
    for (const x of items) {
      if (verberg) { if (!x.dataset.inzVerborgen) { x.dataset.inzVerborgen = x.style.display || '-'; x.style.display = 'none'; } }
      else if (x.dataset.inzVerborgen) { x.style.display = x.dataset.inzVerborgen === '-' ? '' : x.dataset.inzVerborgen; delete x.dataset.inzVerborgen; }
    }
  }

  function start() {
    knop();
    vraagbalk();
    let wacht = null;
    new MutationObserver(() => {
      if (wacht) return;
      wacht = setTimeout(() => { wacht = null; if (!document.getElementById('inz-knop')) knop(); vraagbalk(); }, 300);
    }).observe(document.body, { childList: true, subtree: true });
    if (location.hash.startsWith('#inzicht')) volgHash();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
  window.Inzicht = { openen, sluiten };
})();
