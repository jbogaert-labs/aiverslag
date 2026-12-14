/* 🔭 Inzicht — venster van het AI-verslag (Inzicht 38: oordeel, oorzaken, incidenten, patronen). Geladen via <script src="/inzicht.js" defer>.
   Voegt één knop toe naast het bestaande menu en opent een eigen venster; raakt de rest van de pagina niet aan.
   Werkt ook in de Android-app (WebView): terugknop sluit het venster. Directe link: #inzicht/<tab>, #inzicht/toestel/<ip>, #inzicht/incident/<id>. */
(() => {
  'use strict';
  if (window.__inzicht) return;
  window.__inzicht = true;

  const API = '/api/inzicht/';
  const TABS = [
    ['overzicht', '🏠', 'Overzicht'], ['incidenten', '🚨', 'Incidenten'], ['dreiging', '🛰️', 'Dreiging'], ['blokkades', '🚫', 'Geblokkeerd'], ['oorzaken', '🧩', 'Oorzaken'], ['patronen', '🧬', 'Patronen'],
    ['toestellen', '🎯', 'Toestellen'], ['vandaag', '🌅', 'Vandaag'], ['verkeer', '🌎', 'Verkeer'], ['bloot', '🪞', 'Blootstelling'],
    ['vooruit', '🔮', 'Vooruitblik'], ['controle', '⚖️', 'AI-controle'], ['kennis', '📘', 'Kennis'],
  ];
  const S = { open: false, tab: 'overzicht', dev: null, inc: null, pushed: false, landenDagen: 7, dag: '', filter: '', alles: false, laden: 0,
    ptab: 'detecties', vmodus: 'dag', maand: '', fam: {}, graaf: null, blokData: {}, blokMelding: null, blokFocus: null };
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

  // ------------------------------------------------------------------ v3: bewijs, ernst/vertrouwen, fasen
  const SYM = { '+': '✓', '-': '✗', '0': '○', i: 'ⓘ' };
  const EVK = { '+': 'p', '-': 'm', '0': 'o', i: 'i' };
  const FAMS = { abusech: 'abuse.ch', spamhaus: 'Spamhaus', et: 'Emerging Threats', lijst: 'andere dreigingslijst', crowdsec_lokaal: 'CrowdSec (eigen detectie)',
    crowdsec_lijst: 'CrowdSec-lijst (community)', cti: 'CrowdSec CTI', zenarmor: 'Zenarmor', dns: 'DNS', pf: 'firewall-metingen', fwlog: 'firewall-log',
    gedrag: 'gedragsprofiel', valstrik: 'valstrik', av: 'antivirus', config: 'configuratiegeschiedenis', syslog: 'syslog', proxmox: 'Proxmox-API', meting: 'meting',
    asn: 'netwerkeigenaar', p2p: 'gemeten P2P', eigen: 'eigen infrastructuur', normaal: 'geleerd normaal', label: 'jouw beoordeling', onderzoek: 'AI-onderzoek',
    kennis: 'vakkennis', zelf: 'eigen ban (telt niet)', v1: 'ruwe feiten', sessie: 'gemeten sessie', maltrail: 'Maltrail',
    phishlijst: 'phishinglijst', kev: 'CISA KEV', epss: 'EPSS', exploitdb: 'Exploit-DB', shodan: 'Shodan', hibp: 'Have I Been Pwned', arp: 'ARP/kernel',
    merk: 'merkherkenning', dnspub: 'publieke DNS', audit: 'pkg audit', tor: 'Tor-lijst', intel: 'dreigingsfeed' };
  const famNaam = (f) => S.fam[f] || FAMS[f] || f;
  const evChip = (b) => `<span class="inz-ev inz-ev-${EVK[b.teken] || 'o'}" title="${esc(b.tekst)}">${SYM[b.teken] || '•'} ${esc(famNaam(b.fam))}</span>`;
  function evChips(B, max = 6) {
    const volg = (B || []).filter((b) => b.teken !== 'i' || b.fam === 'zelf').slice()
      .sort((a, b) => ({ '+': 0, '-': 1, i: 2, '0': 3 }[a.teken] - { '+': 0, '-': 1, i: 2, '0': 3 }[b.teken]) || (b.w - a.w));
    const gezien = new Set(), out = [];
    for (const b of volg) { const k = b.fam + b.teken; if (gezien.has(k)) continue; gezien.add(k); out.push(evChip(b)); if (out.length >= max) break; }
    return out.join(' ');
  }
  const evKort = (s) => (s || '').split(' · ').filter(Boolean).map((x) => {
    const t = x.trim(); return `<span class="inz-ev inz-ev-${{ '✓': 'p', '✗': 'm', '○': 'o', 'ⓘ': 'i' }[t[0]] || 'o'}">${esc(t)}</span>`;
  }).join(' ');
  function bewijsLijst(B) {
    if (!(B || []).length) return leeg('Geen bewijs verzameld.');
    const volg = B.slice().sort((a, b) => ({ '+': 0, '-': 1, i: 2, '0': 3 }[a.teken] - { '+': 0, '-': 1, i: 2, '0': 3 }[b.teken]) || (b.w - a.w));
    return `<ul class="inz-bewijs">${volg.map((b) => `<li class="inz-ev-${EVK[b.teken] || 'o'}"><span class="inz-ev-sym">${SYM[b.teken] || '•'}</span>
      <div><b>${esc(famNaam(b.fam))}</b>${b.hard ? ' ' + chip('hard bewijs', 'inz-hard') : ''}${b.id ? ` <span class="inz-zacht inz-klein">${esc(b.id)}</span>` : ''}
      <div class="inz-uitleg">${esc(b.tekst)}</div></div></li>`).join('')}</ul>`;
  }
  const prioKleur = (p) => p >= 5.6 ? 'var(--slecht)' : p >= 2.5 ? 'var(--let)' : 'var(--accent)';
  const ernstKleur = (e) => e >= 8 ? 'var(--slecht)' : e >= 5 ? 'var(--let)' : 'var(--accent)';
  const vertrKleur = (v) => v >= 7 ? 'var(--ok)' : v >= 4 ? 'var(--let)' : 'var(--zacht)';
  function ev2(e, v, groot = false) {
    const rij = (lbl, x, kl) => `<div class="inz-ev2-rij"><span>${lbl}</span><span class="inz-balk"><i style="width:${(10 * (x || 0)).toFixed(0)}%;background:${kl}"></i></span>
      <b>${getal(Math.round(x || 0))}<span class="inz-zacht">/10</span></b></div>`;
    return `<div class="inz-ev2 ${groot ? 'inz-ev2-groot' : ''}">${rij('Ernst', e, ernstKleur(e))}${rij('Vertrouwen', v, vertrKleur(v))}</div>`;
  }
  const GRAAD = { A: '≥ 3 onafhankelijke bronnen, waarvan één hard bewijs', B: '2 onafhankelijke bronnen', C: '1 onafhankelijke bron', D: 'alleen tekst of AI-oordeel' };
  const graadChip = (g) => `<span class="inz-chip inz-graad inz-graad-${esc(g)}" title="Bewijsgraad ${esc(g)}: ${esc(GRAAD[g] || '')}">bewijsgraad ${esc(g)}</span>`;
  const FASEN = [['toegang', '🚪', 'Toegang'], ['uitvoering', '⚙️', 'Uitvoering'], ['c2', '📡', 'Command & control'], ['verkenning', '🔍', 'Verkenning'],
    ['lateraal', '↔️', 'Laterale beweging'], ['exfiltratie', '📤', 'Exfiltratie'], ['impact', '💥', 'Impact'], ['verdediging', '🛡️', 'Verdediging']];
  function fasenStrip(actief, groot = false) {
    const a = new Set(actief || []);
    return `<div class="inz-fasen ${groot ? 'inz-fasen-groot' : ''}" role="list">${FASEN.map(([id, ic, n]) =>
      `<span class="inz-fase ${a.has(id) ? 'aan' : ''}" role="listitem" title="${esc(n)}${a.has(id) ? ' — gezien' : ''}">${ic}${groot ? `<small>${esc(n)}</small>` : ''}</span>`).join('')}</div>`;
  }
  const statusChip = (st, lbl) => lbl === 'vals' ? chip('vals alarm', 'inz-e-ok') : lbl === 'terecht' ? chip('terecht', 'inz-e-hoog') : lbl === 'opgelost' ? chip('opgelost', 'inz-e-ok') :
    chip(st === 'open' ? 'open' : st === 'stil' ? 'stil (24 u niets nieuws)' : st, st === 'open' ? 'inz-e-mid' : '');

  // ------------------------------------------------------------------ v3: attack graph (SVG, zonder bibliotheken)
  const KICOON = { toestel: '💻', domein: '🌐', extern: '🌍', intern: '🖥️', detectie: '🛡️', verdediging: '🧱', activiteit: '⚡' };
  const LKLEUR = { c2: 'var(--slecht)', exfiltratie: 'var(--slecht)', inkomend: 'var(--slecht)', lateraal: 'var(--let)', verkenning: 'var(--let)', dns: 'var(--accent)',
    resolutie: 'var(--zacht)', detectie: '#9b6bff', verdediging: 'var(--ok)', uitvoering: 'var(--slecht)', impact: 'var(--slecht)', toegang: 'var(--slecht)' };
  function knoopIcoon(k) {
    if (k.soort === 'toestel') {
      const t = (k.label + ' ' + k.sub).toLowerCase();
      return /tv|cast|bravia|lg /.test(t) ? '📺' : /phone|redmi|poco|iphone|pixel|galaxy/.test(t) ? '📱' : /nas|server|proxmox|plex|web|rustdesk|homeassistant/.test(t) ? '🖥️' : '💻';
    }
    return KICOON[k.soort] || '•';
  }
  function graafSVG(g) {
    if (!g || !(g.knopen || []).length) return leeg('Nog geen graaf: er zijn te weinig gekoppelde gegevens.');
    const W = 188, H = 54, GX = 96, GY = 16, TOP = 30;
    const per = [0, 1, 2, 3, 4].map((k) => g.knopen.filter((n) => n.kolom === k));
    const zicht = [0, 1, 2, 3, 4].filter((k) => per[k].length);
    const X = {};
    zicht.forEach((k, i) => { X[k] = 8 + i * (W + GX); });
    const maxN = Math.max(...per.map((p) => p.length));
    const hoogte = TOP + maxN * (H + GY) + 6;
    const breedte = 8 + zicht.length * (W + GX) - GX + 8;
    const pos = {};
    const plaats = () => zicht.forEach((k) => {
      const n = per[k].length, off = TOP + (maxN - n) * (H + GY) / 2;
      per[k].forEach((nd, i) => { pos[nd.id] = { x: X[k], y: off + i * (H + GY) }; });
    });
    // volgorde per kolom: zwaartepunt van de buren (minder kruisende lijnen), twee rondes
    const buren = {};
    (g.lijnen || []).forEach((l) => { (buren[l.van] = buren[l.van] || []).push(l.naar); (buren[l.naar] = buren[l.naar] || []).push(l.van); });
    const zwaartepunt = (nd, i) => { const ys = (buren[nd.id] || []).map((id) => pos[id] && pos[id].y).filter((y) => y != null); return ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length + i * 0.01 : 1e6 + i; };
    plaats();
    for (const k of [3, 4, 2, 0, 3, 4]) {
      if (per[k].length < 2) continue;
      const z = new Map(per[k].map((nd, i) => [nd, zwaartepunt(nd, i)]));
      per[k] = per[k].slice().sort((a, b) => z.get(a) - z.get(b));
      plaats();
    }
    const kols = (g.kolommen || []);
    let svg = `<svg class="inz-graaf" viewBox="0 0 ${breedte} ${hoogte}" width="${breedte}" height="${hoogte}" role="img" aria-label="Attack graph">
      <defs>${Object.entries({ x: 'var(--fg2)', r: 'var(--slecht)', o: 'var(--let)', b: 'var(--accent)', p: '#9b6bff', g: 'var(--ok)' }).map(([k, c]) =>
        `<marker id="inz-pijl-${k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="${c}"/></marker>`).join('')}</defs>`;
    zicht.forEach((k) => { svg += `<text x="${X[k] + W / 2}" y="16" text-anchor="middle" class="inz-g-kop">${esc(kols[k] || '')}</text>`; });
    const pijlVan = (kl) => ({ 'var(--slecht)': 'r', 'var(--let)': 'o', 'var(--accent)': 'b', '#9b6bff': 'p', 'var(--ok)': 'g' }[kl] || 'x');
    const bez = (p, t) => { const u = 1 - t; return u * u * u * p[0] + 3 * u * u * t * p[1] + 3 * u * t * t * p[2] + t * t * t * p[3]; };
    let labels = '';
    (g.lijnen || []).forEach((l) => {
      const a = pos[l.van], b = pos[l.naar];
      if (!a || !b) return;
      let x1, y1, x2, y2, cx1, cx2;
      if (a.x < b.x) { x1 = a.x + W; x2 = b.x; cx1 = x1 + (x2 - x1) / 2; cx2 = x2 - (x2 - x1) / 2; }
      else if (a.x > b.x) { x1 = a.x; x2 = b.x + W; cx1 = x1 - (x1 - x2) / 2; cx2 = x2 + (x1 - x2) / 2; }
      else { x1 = a.x + W; x2 = b.x + W; cx1 = x1 + 40; cx2 = x2 + 40; }
      y1 = a.y + H / 2; y2 = b.y + H / 2;
      const d = `M${x1},${y1} C${cx1},${y1} ${cx2},${y2} ${x2},${y2}`;
      const kl = l.kleur === 'hoog' ? 'var(--slecht)' : l.kleur === 'ok' ? 'var(--ok)' : (LKLEUR[l.soort] || 'var(--fg2)');
      svg += `<g class="inz-gl" data-van="${esc(l.van)}" data-naar="${esc(l.naar)}"><path d="${d}" fill="none" stroke="${kl}" stroke-width="${l.kleur === 'hoog' ? 2.4 : 1.6}"
        ${l.gestreept ? 'stroke-dasharray="5 4"' : ''} marker-end="url(#inz-pijl-${pijlVan(kl)})" opacity=".85"/></g>`;
      // labels die de knoop zelf al toont (toegestaan/geblokkeerd/op de lijst) weglaten; de rest in de laatste tussenruimte vóór het doel
      const overbodig = l.soort === 'lateraal' || l.soort === 'verdediging' || (l.soort === 'detectie' && /^(op de lijst|herkend|gezien|afwijking)$/.test(l.label || '')) ||
        (l.soort === 'dns' && /^DNS(-opvragingen)?$/.test(l.label || ''));
      if (l.label && !overbodig) {
        const doelX = a.x < b.x ? x2 - GX / 2 : a.x > b.x ? x2 + GX / 2 : x2 + 30;
        let lo = 0, hi = 1;
        for (let i = 0; i < 18; i++) { const m = (lo + hi) / 2; if ((bez([x1, cx1, cx2, x2], m) - doelX) * (x2 >= x1 ? 1 : -1) < 0) lo = m; else hi = m; }
        const t = (lo + hi) / 2, mx = doelX, my = bez([y1, y1, y2, y2], t);
        const tekst = l.label.length > 22 ? l.label.slice(0, 21) + '…' : l.label, tw = Math.min(GX + 40, 5.6 * tekst.length + 12);
        labels += `<g class="inz-gl inz-gl-lbl" data-van="${esc(l.van)}" data-naar="${esc(l.naar)}"><rect x="${(mx - tw / 2).toFixed(1)}" y="${(my - 8).toFixed(1)}" width="${tw.toFixed(1)}" height="15" rx="7" class="inz-g-lblbg" style="stroke:${kl}"/>
          <text x="${mx.toFixed(1)}" y="${(my + 3).toFixed(1)}" text-anchor="middle" class="inz-g-lbl">${esc(tekst)}</text></g>`;
      }
    });
    g.knopen.forEach((k) => {
      const p = pos[k.id];
      if (!p) return;
      const kl = { hoog: 'var(--slecht)', midden: 'var(--let)', laag: 'var(--accent)', detectie: '#9b6bff', ok: 'var(--ok)' }[k.kleur] || 'var(--fg2)';
      const badge = (k.badges || []).slice(0, 2).map((b) => esc(b)).join(' · ');
      svg += `<g class="inz-gk" data-a="gk" data-k="${esc(k.id)}" tabindex="0" role="button" aria-label="${esc(k.label)}">
        <rect x="${p.x}" y="${p.y}" width="${W}" height="${H}" rx="11" class="inz-g-knoop" style="stroke:${kl};fill:color-mix(in srgb, ${kl} 9%, var(--bg))"/>
        <text x="${p.x + 12}" y="${p.y + 22}" class="inz-g-ic">${knoopIcoon(k)}</text>
        <text x="${p.x + 34}" y="${p.y + 21}" class="inz-g-lab">${esc(k.label.length > 22 ? k.label.slice(0, 21) + '…' : k.label)}</text>
        <text x="${p.x + 34}" y="${p.y + 37}" class="inz-g-sub">${esc((k.sub || '').length > 29 ? k.sub.slice(0, 28) + '…' : (k.sub || ''))}</text>
        ${badge ? `<text x="${p.x + W - 8}" y="${p.y + 49}" text-anchor="end" class="inz-g-badge" style="fill:${kl}">${badge}</text>` : ''}</g>`;
    });
    return `${svg}${labels}</svg>`;
  }
  // het hoofdpad uit de graaf, als ketting: Toestel → DNS → kwaadaardige host → activiteit → detectie (leesbaar op elke schermbreedte)
  function aanvalspad(g) {
    if (!g || !(g.knopen || []).length) return '';
    const K = Object.fromEntries(g.knopen.map((k) => [k.id, k]));
    const L = g.lijnen || [];
    const uit = (id, soorten) => L.filter((l) => l.van === id && (!soorten || soorten.includes(l.soort)));
    const stap = (k, extra = '') => `<div class="inz-pad-stap" data-a="gk" data-k="${esc(k.id)}" role="button" tabindex="0"><span class="inz-pad-ic">${knoopIcoon(k)}</span>
      <div style="min-width:0"><b>${esc(k.label)}</b>${(k.badges || []).length ? ' ' + k.badges.slice(0, 2).map((b) => chip(b, /Feodo|ThreatFox|URLhaus|Malware|DGA|gedrag|Spamhaus|ET$/i.test(b) ? 'inz-e-hoog' : '')).join(' ') : ''}
      <div class="inz-zacht inz-klein">${esc(k.sub || '')}${extra ? ` · ${extra}` : ''}</div></div></div>`;
    const pijl = (tekst) => `<div class="inz-pad-pijl"><span class="h">→</span><span class="v">↓</span>${tekst ? ` <small>${esc(tekst)}</small>` : ''}</div>`;
    const delen = [];
    const inkomend = L.filter((l) => l.naar === 'dev' && l.soort === 'inkomend').map((l) => K[l.van]).filter(Boolean);
    inkomend.slice(0, 1).forEach((k) => { delen.push(stap(k)); delen.push(pijl('via port-forward')); });
    if (K.dev) delen.push(stap(K.dev));
    const ext = uit('dev', ['c2', 'exfiltratie', 'impact', 'uitvoering']).map((l) => ({ l, k: K[l.naar] })).filter((x) => x.k && x.k.soort === 'extern')
      .sort((a, b) => (b.l.kleur === 'hoog') - (a.l.kleur === 'hoog'));
    const doel = ext[0];
    const doms = uit('dev', ['dns']).map((l) => K[l.naar]).filter(Boolean);
    let dom = doel ? doms.find((d) => L.some((l) => l.van === d.id && l.naar === doel.k.id && l.soort === 'resolutie')) : null;
    if (!dom) dom = doms.find((d) => (d.badges || []).length && d.id !== 'dns:dga');
    const dga = doms.find((d) => d.id === 'dns:dga');
    const ander = doms.filter((d) => d !== dom && d !== dga && (d.badges || []).length);
    if (dom || dga) {
      delen.push(pijl('vroeg op'));
      delen.push(stap(dom || dga, [dom && dga ? 'tussen ' + dga.label : '', ...ander.slice(0, 2).map((d) => `ook ${d.label}${d.badges.length ? ' (' + d.badges[0] + ')' : ''}`)].filter(Boolean).map(esc).join(' · ')));
    }
    if (doel) { delen.push(pijl(doel.l.label || 'verbinding')); delen.push(stap(doel.k)); }
    else uit('dev', ['c2', 'exfiltratie', 'impact']).map((l) => K[l.naar]).filter((k) => k && k.soort === 'activiteit').slice(0, 1)
      .forEach((k) => { delen.push(pijl('')); delen.push(stap(k)); });
    const intern = uit('dev', ['lateraal', 'verkenning']).map((l) => K[l.naar]).filter((k) => k && k.id !== 'int:rest');
    const rest = K['int:rest'];
    if (intern.length) {
      const extraN = rest ? Number((rest.label.match(/\d+/) || [0])[0]) : 0;
      const toe = intern.filter((k) => (k.badges || []).includes('toegestaan')).length, blok = intern.filter((k) => (k.badges || []).includes('geblokkeerd')).length;
      delen.push(pijl('daarna intern'));
      delen.push(`<div class="inz-pad-stap"><span class="inz-pad-ic">↔️</span><div style="min-width:0"><b>${intern.length + extraN} interne adressen</b>
        <div class="inz-zacht inz-klein">${esc(intern.slice(0, 4).map((k) => k.label).join(', '))}${intern.length > 4 || extraN ? ' …' : ''}${toe ? ` · ${toe} toegestaan` : ''}${blok ? ` · ${blok} (ook) geblokkeerd` : ''}</div></div></div>`);
    }
    const det = g.knopen.filter((k) => k.soort === 'detectie'), verd = g.knopen.filter((k) => k.soort === 'verdediging');
    if (det.length || verd.length) {
      delen.push(pijl('gezien door'));
      delen.push(`<div class="inz-pad-stap inz-pad-det"><span class="inz-pad-ic">🛡️</span><div style="min-width:0"><b>${esc(det.map((k) => k.label).join(' · ') || 'Firewall')}</b>
        <div class="inz-zacht inz-klein">${verd.length ? esc(verd.map((k) => `${k.label}: ${k.sub}`).join(' · ')) : 'nog niets tegengehouden'}</div></div></div>`);
    }
    return delen.length > 1 ? `<div class="inz-pad">${delen.join('')}</div>` : '';
  }
  const GLEGENDE = `<div class="inz-legende"><span><i style="background:var(--slecht)"></i>C2 / upload / binnen</span><span><i style="background:var(--let)"></i>verkenning / lateraal</span>
    <span><i style="background:var(--accent)"></i>DNS</span><span><i class="gestreept" style="border-color:#9b6bff"></i>detectie</span><span><i class="gestreept" style="border-color:var(--ok)"></i>verdediging</span>
    <span class="inz-zacht">Tik op een knoop voor details.</span></div>`;
  function knoopDetail(id) {
    const g = S.graaf;
    const vak = inhoud && inhoud.querySelector('#inz-gdetail');
    if (!g || !vak) return;
    const k = g.knopen.find((x) => x.id === id);
    if (!k) return;
    inhoud.querySelectorAll('.inz-pad-stap').forEach((n) => n.classList.toggle('inz-sel', n.dataset.k === id));
    const svg = inhoud.querySelector('svg.inz-graaf');
    if (svg) {
      svg.classList.add('inz-focus');
      svg.querySelectorAll('.inz-gl').forEach((l) => l.classList.toggle('inz-aan', l.dataset.van === id || l.dataset.naar === id));
      svg.querySelectorAll('.inz-gk').forEach((n) => n.classList.toggle('inz-sel', n.dataset.k === id));
    }
    const lijnen = (g.lijnen || []).filter((l) => l.van === id || l.naar === id).map((l) => {
      const ander = g.knopen.find((x) => x.id === (l.van === id ? l.naar : l.van)) || {};
      return `<li>${l.van === id ? '→' : '←'} ${esc(ander.label || '?')} <span class="inz-zacht">${esc(l.soort)}${l.label ? ' · ' + esc(l.label) : ''}${l.ts ? ' · ' + tijd(l.ts) : ''}</span></li>`;
    }).join('');
    vak.innerHTML = `<div class="inz-gdetail"><b>${knoopIcoon(k)} ${esc(k.label)}</b> <span class="inz-zacht">${esc(k.sub || '')}</span>
      ${(k.badges || []).map((b) => chip(b, /Feodo|ThreatFox|URLhaus|Malware|DGA|gedrag|Spamhaus|ET$/i.test(b) ? 'inz-e-hoog' : /geblokkeerd|eigen/i.test(b) ? 'inz-e-ok' : '')).join(' ')}
      ${(k.detail || []).length ? `<ul class="inz-lijst">${k.detail.map((d) => `<li>${esc(d)}</li>`).join('')}</ul>` : ''}
      ${lijnen ? `<ul class="inz-lijst inz-klein">${lijnen}</ul>` : ''}
      ${k.soort === 'intern' || k.soort === 'toestel' ? (() => { const ip = (k.sub || '').split(' ')[0]; return /^\d+\.\d+\.\d+\.\d+$/.test(ip) ? `<a class="inz-link" data-a="toestel" data-ip="${esc(ip)}">Toestel bekijken →</a>` : ''; })() : ''}</div>`;
  }

  // ------------------------------------------------------------------ stijl
  const CSS = `
#inz-root{--bg:#fff;--bg2:#f4f6f9;--bg3:#eaeef4;--fg:#1b2130;--fg2:#5a6576;--zacht:#8a94a6;--lijn:#e1e6ee;--accent:#2f6fde;--ok:#1f9d55;--goed:#6aa52f;--let:#c47f00;--slecht:#d64545;--schaduw:0 18px 60px rgba(15,23,42,.28);
  position:fixed;inset:0;z-index:2147483000;display:flex;align-items:center;justify-content:center;background:rgba(10,14,22,.55);backdrop-filter:blur(2px);
  font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif;color:var(--fg);-webkit-text-size-adjust:100%}
#inz-root.inz-donker{--bg:#151a23;--bg2:#1c2330;--bg3:#253041;--fg:#e7ecf4;--fg2:#a3afc2;--zacht:#7d8aa0;--lijn:#2b3546;--accent:#6ea0ff;--ok:#3ccf7e;--goed:#9ad04d;--let:#f0b429;--slecht:#ff6b6b;--schaduw:0 18px 60px rgba(0,0,0,.6)}
#inz-root *{box-sizing:border-box}
#inz-root.inz-donker .inz-knop.inz-primair,#inz-root.inz-donker .inz-tab[aria-selected=true],#inz-root.inz-donker .inz-sub button[aria-pressed=true],#inz-root.inz-donker .inz-knop[aria-pressed=true],#inz-root.inz-donker .inz-knop.inz-ok{color:#0d1420}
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
#inz-root .inz-ev{display:inline-flex;align-items:center;gap:3px;font-size:11.5px;padding:1px 7px;border-radius:999px;white-space:nowrap;border:1px solid transparent;margin:1px 0}
#inz-root .inz-ev-p{background:color-mix(in srgb,var(--ok) 13%,transparent);color:var(--ok)}
#inz-root .inz-ev-m{background:color-mix(in srgb,var(--slecht) 12%,transparent);color:var(--slecht)}
#inz-root .inz-ev-o{background:transparent;color:var(--zacht);border-color:var(--lijn)}
#inz-root .inz-ev-i{background:color-mix(in srgb,#9b6bff 13%,transparent);color:#9b6bff}
#inz-root .inz-bewijs{list-style:none;margin:0;padding:0}
#inz-root .inz-bewijs li{display:grid;grid-template-columns:22px 1fr;gap:6px;padding:7px 0;border-top:1px solid var(--lijn);background:none;color:var(--fg)}
#inz-root .inz-bewijs li:first-child{border-top:0}
#inz-root .inz-ev-sym{font-weight:700;text-align:center}
#inz-root .inz-hard{background:var(--fg);color:var(--bg);font-weight:650}
#inz-root .inz-bewijs li.inz-ev-p .inz-ev-sym{color:var(--ok)} #inz-root .inz-bewijs li.inz-ev-m .inz-ev-sym{color:var(--slecht)}
#inz-root .inz-bewijs li.inz-ev-o .inz-ev-sym{color:var(--zacht)} #inz-root .inz-bewijs li.inz-ev-i .inz-ev-sym{color:#9b6bff}
#inz-root .inz-ev2{display:grid;gap:3px;min-width:170px}
#inz-root .inz-ev2-rij{display:grid;grid-template-columns:74px 1fr 40px;align-items:center;gap:8px;font-size:12px;color:var(--fg2)}
#inz-root .inz-ev2-rij b{color:var(--fg);text-align:right;font-variant-numeric:tabular-nums}
#inz-root .inz-ev2-groot .inz-ev2-rij{grid-template-columns:96px 1fr 56px;font-size:14px}
#inz-root .inz-ev2-groot .inz-ev2-rij b{font-size:20px}
#inz-root .inz-ev2-groot .inz-balk{height:12px}
#inz-root .inz-prio{display:inline-flex;align-items:center;justify-content:center;min-width:44px;height:44px;border-radius:12px;font-weight:750;font-size:17px;color:#fff;flex:none}
#inz-root .inz-graad{font-weight:650}
#inz-root .inz-graad-A{background:color-mix(in srgb,var(--ok) 18%,transparent);color:var(--ok)}
#inz-root .inz-graad-B{background:color-mix(in srgb,var(--goed) 18%,transparent);color:var(--goed)}
#inz-root .inz-graad-C{background:color-mix(in srgb,var(--let) 18%,transparent);color:var(--let)}
#inz-root .inz-graad-D{background:var(--bg3);color:var(--zacht)}
#inz-root .inz-fasen{display:flex;gap:3px;flex-wrap:nowrap}
#inz-root .inz-fase{display:inline-flex;align-items:center;justify-content:center;min-width:24px;height:22px;border-radius:6px;background:var(--bg3);opacity:.35;font-size:13px;filter:grayscale(1)}
#inz-root .inz-fase.aan{opacity:1;filter:none;background:color-mix(in srgb,var(--slecht) 18%,var(--bg));box-shadow:0 0 0 1px color-mix(in srgb,var(--slecht) 45%,transparent) inset}
#inz-root .inz-fasen-groot{flex-wrap:wrap;gap:6px}
#inz-root .inz-fasen-groot .inz-fase{height:auto;padding:6px 9px;gap:6px;font-size:15px}
#inz-root .inz-fasen-groot .inz-fase small{font-size:12px;color:var(--fg)}
#inz-root .inz-inc{display:grid;grid-template-columns:auto 1fr auto;gap:12px;align-items:center;padding:12px 6px;border-top:1px solid var(--lijn);cursor:pointer;border-radius:10px;margin:0 -6px}
#inz-root .inz-inc:first-of-type{border-top:0}
#inz-root .inz-inc:hover{background:var(--bg2)}
#inz-root .inz-graaf-wrap{overflow:auto;-webkit-overflow-scrolling:touch;border:1px solid var(--lijn);border-radius:12px;background:var(--bg2);padding:6px}
#inz-root svg.inz-graaf{display:block;max-width:none}
#inz-root .inz-g-kop{font-size:11px;font-weight:650;fill:var(--fg2);text-transform:uppercase;letter-spacing:.6px}
#inz-root .inz-g-knoop{stroke-width:1.6;transition:stroke-width .15s}
#inz-root .inz-gk{cursor:pointer;outline:none}
#inz-root .inz-gk:hover .inz-g-knoop,#inz-root .inz-gk:focus .inz-g-knoop,#inz-root .inz-gk.inz-sel .inz-g-knoop{stroke-width:3}
#inz-root .inz-g-ic{font-size:15px}
#inz-root .inz-g-lab{font-size:12.5px;font-weight:650;fill:var(--fg)}
#inz-root .inz-g-sub{font-size:10.5px;fill:var(--fg2)}
#inz-root .inz-g-badge{font-size:9.5px;font-weight:700}
#inz-root .inz-g-lbl{font-size:9.5px;fill:var(--fg2)}
#inz-root .inz-g-lblbg{fill:var(--bg);opacity:.95;stroke-width:.8;stroke-opacity:.6}
#inz-root svg.inz-focus .inz-gl{opacity:.18;transition:opacity .15s}
#inz-root svg.inz-focus .inz-gl.inz-aan{opacity:1}
#inz-root .inz-gdetail{margin-top:10px;padding:10px 12px;border:1px solid var(--lijn);border-radius:10px;background:var(--bg)}
#inz-root .inz-pad{display:flex;flex-wrap:wrap;align-items:center;gap:6px 4px;margin-bottom:10px}
#inz-root .inz-pad-stap{display:flex;gap:8px;align-items:flex-start;border:1.5px solid var(--lijn);border-radius:12px;padding:8px 10px;background:var(--bg2);max-width:290px;min-width:0;cursor:pointer}
#inz-root .inz-pad-stap:hover,#inz-root .inz-pad-stap.inz-sel{border-color:var(--accent)}
#inz-root .inz-pad-stap b{overflow-wrap:anywhere}
#inz-root .inz-pad-det{border-color:color-mix(in srgb,#9b6bff 55%,var(--lijn));background:color-mix(in srgb,#9b6bff 7%,var(--bg))}
#inz-root .inz-pad-ic{font-size:18px;line-height:1.2}
#inz-root .inz-pad-pijl{color:var(--fg2);font-weight:700;display:flex;flex-direction:column;align-items:center;font-size:16px;padding:0 2px;max-width:110px;text-align:center}
#inz-root .inz-pad-pijl small{font-size:10.5px;font-weight:500;line-height:1.2}
#inz-root .inz-pad-pijl .v{display:none}
#inz-root details.inz-graaf-det{border-top:0;padding:4px 0 0}
#inz-root .inz-legende{display:flex;flex-wrap:wrap;gap:10px 16px;font-size:12px;color:var(--fg2);margin:8px 2px 0}
#inz-root .inz-legende i{display:inline-block;width:16px;height:3px;border-radius:2px;vertical-align:middle;margin-right:5px}
#inz-root .inz-legende i.gestreept{height:0;border-top:2px dashed;background:none}
#inz-root .inz-tijdlijn{list-style:none;margin:0;padding:0 0 0 14px;border-left:2px solid var(--lijn)}
#inz-root .inz-tijdlijn li{position:relative;padding:6px 0 6px 10px}
#inz-root .inz-tijdlijn li:before{content:"";position:absolute;left:-20px;top:12px;width:10px;height:10px;border-radius:50%;background:var(--bg);border:2px solid var(--accent)}
#inz-root .inz-tijdlijn li.f-c2:before,#inz-root .inz-tijdlijn li.f-exfiltratie:before,#inz-root .inz-tijdlijn li.f-toegang:before,#inz-root .inz-tijdlijn li.f-uitvoering:before{border-color:var(--slecht)}
#inz-root .inz-tijdlijn li.f-verkenning:before,#inz-root .inz-tijdlijn li.f-lateraal:before{border-color:var(--let)}
#inz-root .inz-ab{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:8px 0}
#inz-root .inz-ab>div{border:1px solid var(--lijn);border-radius:10px;padding:8px 10px;background:var(--bg2);min-width:0}
#inz-root .inz-ab b{display:block;font-size:12px;color:var(--fg2);text-transform:uppercase;letter-spacing:.5px}
#inz-root .inz-conflict{display:inline-block;font-weight:800;letter-spacing:1px;color:var(--slecht);font-size:12px}
#inz-root .inz-oplossing2{border-left:3px solid var(--ok);padding:6px 10px;background:color-mix(in srgb,var(--ok) 8%,transparent);border-radius:0 8px 8px 0;font-size:13px}
#inz-root .inz-boom{display:block;width:100%;height:auto;max-width:720px}
#inz-root .inz-boom text{font-size:12px;fill:var(--fg)}
#inz-root .inz-boom .zacht{fill:var(--fg2);font-size:10.5px}
#inz-root .inz-verhaal{font-size:14.5px;line-height:1.55;border-left:3px solid #9b6bff;padding:4px 12px;margin:0}
#inz-root .inz-stap{counter-increment:stap;position:relative;padding-left:26px;margin:6px 0}
#inz-root .inz-stap:before{content:counter(stap);position:absolute;left:0;top:0;width:19px;height:19px;border-radius:50%;background:var(--accent);color:#fff;font-size:11px;display:flex;align-items:center;justify-content:center}
#inz-root .inz-stappen{counter-reset:stap}
#inz-root .inz-bron{display:grid;grid-template-columns:auto 1fr;gap:4px 10px;align-items:start}
#inz-root .inz-stip{width:10px;height:10px;border-radius:50%;display:inline-block;margin-top:5px}
#inz-root table.inz-tabel{width:100%;border-collapse:collapse;font-size:13px}
#inz-root table.inz-tabel th{text-align:left;color:var(--fg2);font-weight:600;font-size:12px;padding:4px 6px;border-bottom:1px solid var(--lijn)}
#inz-root table.inz-tabel td{padding:6px;border-bottom:1px solid var(--lijn);vertical-align:top}
#inz-root .inz-tabel-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch}
#inz-root .inz-regel{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
#inz-root .inz-knoppen{display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}
#inz-root .inz-knop[aria-pressed=true]{background:var(--accent);border-color:var(--accent);color:#fff}
#inz-root .inz-alleen-smal{display:none}
#inz-root .inz-scroll{max-height:560px;overflow:auto;-webkit-overflow-scrolling:touch;padding-right:4px}
#inz-root .inz-prio-groot{min-width:58px;height:58px;font-size:22px;border-radius:14px}
#inz-root .inz-det-ic{font-size:19px;width:28px;text-align:center;flex:none}
#inz-root .inz-bronnen{gap:6px 16px;margin-top:12px}
#inz-root .inz-tegel-vast{cursor:default}
#inz-root .inz-inc:focus-visible,#inz-root .inz-gk:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
#inz-root .inz-boom-wortel{border:1.5px solid var(--let);background:color-mix(in srgb,var(--let) 8%,var(--bg));border-radius:12px;padding:10px 12px;overflow-wrap:anywhere}
#inz-root .inz-boom-wortel.inz-st-bevestigd{border-color:var(--slecht);background:color-mix(in srgb,var(--slecht) 7%,var(--bg))}
#inz-root .inz-boom-takken{margin-left:16px;border-left:2px solid var(--lijn)}
#inz-root .inz-boom-tak{position:relative;margin:10px 0 0 18px;padding:8px 10px;border:1px solid var(--lijn);border-radius:10px;background:var(--bg2);min-width:0}
#inz-root .inz-boom-tak:before{content:"";position:absolute;left:-21px;top:19px;width:20px;border-top:2px solid var(--lijn)}
#inz-root .inz-boom-tak:last-child:after{content:"";position:absolute;left:-22px;top:21px;bottom:-2px;border-left:4px solid var(--bg)}
#inz-root .inz-boom-rel{font-size:11.5px;color:var(--fg2);margin-bottom:2px}
#inz-root .inz-gbalk{display:flex;height:24px;border-radius:8px;overflow:hidden;background:var(--bg3)}
#inz-root .inz-gbalk i{display:flex;align-items:center;justify-content:center;font-style:normal;font-size:12px;font-weight:700;min-width:18px}
#inz-root .inz-cf{border-top:1px solid var(--lijn);padding:12px 0}
#inz-root .inz-cf:first-of-type{border-top:0;padding-top:0}
#inz-root svg.inz-spreiding{display:block;max-width:600px;height:auto}
#inz-root .inz-sp-raster{stroke:var(--lijn);stroke-width:1}
#inz-root .inz-sp-as{font-size:10.5px;fill:var(--zacht)}
#inz-root .inz-sp-titel{font-size:11.5px;fill:var(--fg2);font-weight:600}
#inz-root .inz-sp-zone{font-size:10.5px;fill:var(--fg2);font-style:italic}
#inz-root .inz-paneel{position:relative}
#inz-root .inz-blok{border-left:4px solid var(--slecht)}
#inz-root .inz-blok.t-mogelijk{border-left-color:var(--let)}
#inz-root .inz-blok.t-gedeeltelijk{border-left-color:var(--accent)}
#inz-root .inz-blok.inz-focus-kaart{box-shadow:0 0 0 2px var(--accent)}
#inz-root .inz-advies{border-radius:12px;padding:10px 12px;margin:8px 0;border:1px solid var(--lijn);background:var(--bg2)}
#inz-root .inz-advies.a-vrijgeven{background:color-mix(in srgb,var(--ok) 9%,var(--bg));border-color:color-mix(in srgb,var(--ok) 40%,transparent)}
#inz-root .inz-advies.a-laten{background:color-mix(in srgb,var(--slecht) 8%,var(--bg));border-color:color-mix(in srgb,var(--slecht) 40%,transparent)}
#inz-root .inz-advies.a-nakijken{background:color-mix(in srgb,var(--let) 9%,var(--bg));border-color:color-mix(in srgb,var(--let) 40%,transparent)}
#inz-root .inz-advies.a-beleid{background:color-mix(in srgb,var(--accent) 7%,var(--bg));border-color:color-mix(in srgb,var(--accent) 35%,transparent)}
#inz-root .inz-advies b.kop{display:block;font-size:14.5px;margin-bottom:3px}
#inz-root .inz-mech{border-top:1px solid var(--lijn);padding:10px 0 4px}
#inz-root .inz-mech h4{margin:0 0 4px;display:flex;gap:6px;align-items:center;flex-wrap:wrap}
#inz-root .inz-fix{display:flex;gap:10px;align-items:flex-start;padding:6px 0;flex-wrap:wrap}
#inz-root .inz-fix>.inz-knop{flex:none;max-width:100%;white-space:normal;text-align:left}
#inz-root .inz-fix-tekst{flex:1;min-width:220px}
#inz-root details.inz-fix-adv,#inz-root details.inz-api-det{border-top:0;padding:4px 0}
#inz-root code.inz-api{display:block;white-space:pre-wrap;word-break:break-all;margin-top:4px;padding:4px 7px}
#inz-root .inz-knop.inz-gevaar{background:color-mix(in srgb,var(--slecht) 12%,var(--bg));border-color:color-mix(in srgb,var(--slecht) 45%,transparent);color:var(--slecht)}
#inz-root .inz-knop.inz-ok{background:var(--ok);border-color:var(--ok);color:#fff;font-weight:650}
#inz-root .inz-knop:disabled{opacity:.5;cursor:not-allowed}
#inz-root .inz-resultaat{border-radius:12px;padding:10px 14px;margin-bottom:12px;border:1px solid var(--lijn);background:var(--bg)}
#inz-root .inz-resultaat.ok{border-color:color-mix(in srgb,var(--ok) 45%,transparent);background:color-mix(in srgb,var(--ok) 8%,var(--bg))}
#inz-root .inz-resultaat.fout{border-color:color-mix(in srgb,var(--slecht) 45%,transparent);background:color-mix(in srgb,var(--slecht) 8%,var(--bg))}
#inz-root .inz-dialoog{position:absolute;inset:0;background:rgba(10,14,22,.5);display:flex;align-items:center;justify-content:center;z-index:5;padding:16px}
#inz-root .inz-dialoog-vak{background:var(--bg);border:1px solid var(--lijn);border-radius:14px;padding:16px 18px;max-width:560px;width:100%;box-shadow:var(--schaduw);max-height:90%;overflow:auto}
#inz-root .inz-dialoog-vak>b{font-size:16px;display:block;margin-bottom:6px}
#inz-root .inz-dialoog-vak p{margin:6px 0}
@media(max-width:700px){#inz-root .inz-ab{grid-template-columns:1fr}#inz-root .inz-inc{grid-template-columns:auto 1fr}#inz-root .inz-inc .inz-verberg-smal{display:none}
  #inz-root .inz-alleen-smal{display:inline}#inz-root div.inz-alleen-smal{display:block}#inz-root .inz-scroll{max-height:none}
  #inz-root .inz-pad{flex-direction:column;align-items:stretch}#inz-root .inz-pad-stap{max-width:none}
  #inz-root .inz-pad-pijl{flex-direction:row;gap:8px;max-width:none;justify-content:flex-start;padding-left:14px}#inz-root .inz-pad-pijl .h{display:none}#inz-root .inz-pad-pijl .v{display:inline}}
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
    k.title = 'Inzicht: incidenten, oorzaken, patronen, risico per toestel, AI-controle en vooruitblik';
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

  // bevestigen binnen het venster (window.confirm werkt niet in elke WebView); tekst = reeds ge-escapete HTML
  function bevestig(titel, tekst, ja = 'Ja', gevaar = false) {
    return new Promise((klaar) => {
      const d = document.createElement('div');
      d.className = 'inz-dialoog';
      d.innerHTML = `<div class="inz-dialoog-vak" role="alertdialog" aria-modal="true" aria-label="${esc(titel)}"><b>${esc(titel)}</b><div>${tekst}</div>
        <div class="inz-knoppen" style="justify-content:flex-end"><button class="inz-knop" data-d="nee">Annuleren</button>
        <button class="inz-knop ${gevaar ? 'inz-gevaar' : 'inz-primair'}" data-d="ja">${esc(ja)}</button></div></div>`;
      const sluit = (v) => { d.remove(); S.dialoog = null; klaar(v); };
      d.addEventListener('click', (e) => {
        e.stopPropagation();
        const b = e.target.closest('[data-d]');
        if (b) { e.preventDefault(); sluit(b.dataset.d === 'ja'); } else if (e.target === d) sluit(false);
      });
      S.dialoog = () => sluit(false);
      root.querySelector('.inz-paneel').appendChild(d);
      d.querySelector('[data-d="ja"]').focus();
    });
  }

  function openen(tab, dev, inc) {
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
    kiesTab(tab || 'overzicht', dev, inc);
    root.querySelector('.inz-paneel').focus({ preventScroll: true });
  }

  function sluiten(vanGeschiedenis) {
    if (!S.open) return;
    S.open = false;
    if (root) root.style.display = 'none';
    document.documentElement.style.overflow = document.documentElement.dataset.inzOverflow || '';
    if (!vanGeschiedenis && location.hash.startsWith('#inzicht')) {
      // alleen terug in de geschiedenis als de huidige stap van ons is (anders zou 'terug' een vorige #inzicht-link heropenen)
      if (S.pushed && history.state && history.state.inzicht) { S.pushed = false; history.back(); }
      else history.replaceState(null, '', location.pathname + location.search);
    }
    S.pushed = false;
  }

  function kiesTab(tab, dev, inc) {
    if (!TABS.some((t) => t[0] === tab)) tab = 'overzicht';
    if (tab !== S.tab) S.blokMelding = null;
    S.tab = tab;
    S.dev = tab === 'toestellen' ? (dev || null) : null;
    S.inc = tab === 'incidenten' ? (inc || null) : null;
    opslag.set('tab', tab);
    root.querySelectorAll('.inz-tab').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === tab)));
    const hash = '#inzicht/' + (S.dev ? 'toestel/' + S.dev : S.inc ? 'incident/' + S.inc : tab);
    if (location.hash !== hash) history.replaceState(history.state, '', hash);
    const knopTab = root.querySelector(`.inz-tab[data-tab="${tab}"]`);
    if (knopTab && knopTab.scrollIntoView) knopTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    teken();
  }

  const TEKEN = { overzicht: () => tOverzicht(), incidenten: () => tIncidenten(), oorzaken: () => tOorzaken(), patronen: () => tPatronen(),
    toestellen: () => tToestellen(), vandaag: () => tVandaag(), verkeer: () => tVerkeer(), bloot: () => tBloot(), vooruit: () => tVooruit(),
    controle: () => tControle(), kennis: () => tKennis(), blokkades: () => tBlokkades(), dreiging: () => tDreiging() };

  async function teken() {
    const nr = ++S.laden;
    inhoud.innerHTML = '<div class="inz-laden">Gegevens ophalen…</div>';
    try {
      let html;
      if (S.tab === 'toestellen' && S.dev) html = await tToestel(S.dev);
      else if (S.tab === 'incidenten' && S.inc) html = await tIncident(S.inc);
      else html = await (TEKEN[S.tab] || TEKEN.overzicht)();
      if (nr !== S.laden) return;
      inhoud.innerHTML = html;
      inhoud.scrollTop = 0;
      if (sub && sub.textContent === 'laden…') sub.textContent = 'bijgewerkt ' + tijd(Math.floor(Date.now() / 1000), false);  // rechtstreeks geopend tabblad
      if (S.tab === 'blokkades' && S.blokFocus) {
        const k = inhoud.querySelector('#inz-blok-' + S.blokFocus.replace(/[^0-9a-f]/gi, '-'));
        S.blokFocus = null;
        if (k) { k.classList.add('inz-focus-kaart'); k.scrollIntoView({ block: 'start' }); }
      }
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
    const [d, soc] = await Promise.all([vraag('overzicht'), vraag('soc').catch(() => null)]);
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
    return `<div class="inz-raster">${socKaart(soc)}${scoreKaart}${vandaagKaart}${minKaart}${topKaart}${vbKaart}${blootKaart}${tkKaart}</div>${voet(d.status)}`;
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

  function toestelExtra(x) {
    if (!x) return '';
    const inc = x.incidenten || [], det = x.detecties || [], ap = (x.apps || {}).apps || [], nieuwApp = (x.apps || {}).nieuw || [];
    const cont = x.contacten || [], dns = x.dns || [];
    const ic = DETICOON;
    const maxA = Math.max(1, ...ap.map((a) => a.pct_bytes || 0));
    return `${inc.length ? kaart(`🚨 Incidenten (${inc.length})`, inc.map((i) => incRij(i)).join('')) : ''}
      ${kaart(`🧬 Patronen (30 dagen, ${det.length})`, det.length ? det.map((d) => `<div class="inz-rij inz-klein" style="align-items:flex-start"><span class="inz-det-ic">${ic[d.soort] || '🧬'}</span>
        <div class="inz-groei"><b>${esc(d.titel)}</b><div class="inz-zacht">${tijd(d.eerst)} → ${tijd(d.laatst)} · ernst ${getal(d.ernst)} · vertrouwen ${getal(d.vertrouwen, 1)}${d.status === 'normaal' ? ' · als normaal gemarkeerd' : ''}</div>
        <div style="margin-top:3px">${evChips(d.bewijs, 4)}</div></div></div>`).join('') : leeg('Geen afwijkende patronen.'), 's6')}
      ${kaart('📦 Toepassingen (7 dagen)', ap.length ? ap.slice(0, 10).map((a) => `<div class="inz-rij inz-klein"><div class="inz-groei inz-ellips">${a.risico ? '⚠️ ' : ''}<b>${esc(a.app)}</b>
        <span class="inz-zacht">${bytes(a.bytes)} · ${getal(a.flows)} metingen</span></div><div style="width:110px">${balk(100 * (a.pct_bytes || 0) / maxA, a.risico ? 'var(--slecht)' : 'var(--accent)')}</div>
        <span class="inz-num">${getal(a.pct_bytes, 0)}%</span></div>`).join('') + (nieuwApp.length ? `<div class="inz-uitleg" style="margin-top:6px">Nieuw: ${nieuwApp.slice(0, 6).map((n) => `${esc(n.app)} (${tijd(n.eerst)})`).join(', ')}</div>` : '')
        : leeg('Nog geen app-herkenning voor dit toestel.'), 's6')}
      ${kaart('🌐 Belangrijkste bestemmingen (7 dagen)', cont.length ? cont.slice(0, 12).map((c) => `<div class="inz-rij inz-klein"><span style="width:20px">${c.vlag || '🌐'}</span>
        <div class="inz-groei"><div class="inz-ellips"><b>${esc(c.ip)}</b>:${esc(c.poort)} <span class="inz-zacht">${esc(c.app || '')}</span> ${c.lijsten ? chip(c.lijsten, 'inz-e-hoog') : ''}</div>
        <div class="inz-zacht">↑ ${bytes(c.up)} ↓ ${bytes(c.down)} · ${getal(c.n)}× · ${c.richting === 'in' ? 'inkomend' : 'uitgaand'} · laatst ${tijd(c.laatst)}</div></div></div>`).join('') : leeg('Nog geen bestemmingen gemeten.'), 's6')}
      ${kaart('🧭 DNS (24 uur)', dns.length ? dns.map((q) => `<div class="inz-rij inz-klein"><div class="inz-groei inz-ellips"><code>${esc(q.dom)}</code></div>
        ${q.nx ? chip(getal(q.nx) + ' NX', q.nx === q.n ? 'inz-e-mid' : '') : ''}<span class="inz-num">${getal(q.n)}</span></div>`).join('') : leeg('Geen DNS-opvragingen gezien (of de DNS-log wordt niet gelezen).'), 's6')}`;
  }

  async function tToestel(ip) {
    const [d, x3] = await Promise.all([vraag('toestel?ip=' + encodeURIComponent(ip)), vraag('toestel3?ip=' + encodeURIComponent(ip)).catch(() => null)]);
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
      ${x3 && x3.blokkade ? `<div class="inz-advies a-${esc(x3.blokkade.advies)}" style="margin:0 0 12px"><b class="kop">🚫 ${esc((TOESTAND[x3.blokkade.toestand] || [x3.blokkade.toestand])[0])}${(x3.blokkade.door || []).length ? ' door ' + esc(x3.blokkade.door.join(', ')) : ''}</b>
        <div>${esc(x3.blokkade.advies_tekst)}</div><div class="inz-knoppen"><button class="inz-knop inz-klein" data-a="blok-ga" data-ip="${esc(d.ip)}">Waarom, en vrijgeven →</button></div></div>` : ''}
      <div class="inz-raster">
      ${kaart('Risico', `<div class="inz-score">${meter(Math.round(r.score), 110, niveauKleur(r.niveau))}<div class="inz-groei"><div><b style="color:${niveauKleur(r.niveau)}">${esc(r.niveau)}</b>${r.rang ? ` · plaats ${r.rang}` : ''}</div>
        <div class="inz-zacht inz-klein">laatste 30 dagen</div><div style="margin-top:6px">${spark(d.risico_reeks.map((x) => x.score), 160, 30, niveauKleur(r.niveau), true)}</div></div></div>`, 's4')}
      ${kaart('Waar de punten vandaan komen', delen, 's8')}
      ${toestelExtra(x3)}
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
    const modus = `<div class="inz-sub"><button class="inz-knop inz-klein" data-a="vmodus" data-m="dag" aria-pressed="${S.vmodus !== 'maand'}">🌅 Per dag</button>
      <button class="inz-knop inz-klein" data-a="vmodus" data-m="maand" aria-pressed="${S.vmodus === 'maand'}">📅 Maandrapport</button></div>`;
    return modus + (S.vmodus === 'maand' ? await tMaand() : await tDag());
  }

  async function tDag() {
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

  // ------------------------------------------------------------------ v3: beveiligingsbeeld (bovenaan het overzicht)
  const BRONNAAM = { dns: 'DNS-log', fwlog: 'Firewall-log', crowdsec: 'CrowdSec', zen: 'Zenarmor', maltrail: 'Maltrail', pftabel: 'pf-tabellen' };
  const bronKleur = (b) => !b || b.nooit ? 'var(--zacht)' : b.ok ? 'var(--ok)' : 'var(--slecht)';
  const BRON_LBL = { v1: 'AI-melding', detectie: 'patroon', meting: 'meting' };
  function incRij(i, kort = false) {
    const p = i.prio || 0;
    return `<div class="inz-inc" data-a="incident" data-id="${esc(i.id)}" role="button" tabindex="0" aria-label="${esc(i.titel)}">
      <span class="inz-prio" style="background:${prioKleur(p)}" title="Prioriteit = ernst × vertrouwen ÷ 10">${getal(p, p >= 10 ? 0 : 1)}</span>
      <div style="min-width:0"><div class="inz-ellips"><b>${esc(i.titel)}</b></div>
        <div class="inz-zacht inz-klein inz-regel">${statusChip(i.status, i.label)} ${graadChip(i.graad)}
          <span class="inz-alleen-smal">E ${getal(i.ernst)} · V ${getal(i.vertrouwen)}</span><span>${tijd(i.eerst)} → ${tijd(i.laatst)}</span>${(i.geheugen || []).length ? '<span title="Dit patroon of dit toestel kwam al eerder voor">🧠 eerder gezien</span>' : ''}</div>
        ${kort || !i.bewijs_kort ? '' : `<div style="margin-top:5px">${evKort(i.bewijs_kort)}</div>`}
        <div style="margin-top:6px">${fasenStrip(i.fasen)}</div></div>
      <div class="inz-verberg-smal">${ev2(i.ernst, i.vertrouwen)}</div></div>`;
  }
  function socKaart(s) {
    if (!s) return '';
    const c = s.controle || {};
    const openC = (c.conflicten || {}).open || 0;
    const tegel = (n, label, tab, kl = '', sub = '') => `<button class="inz-tegel ${kl} ${n ? '' : 'inz-nul'}" data-a="tab" data-tab="${tab}"><b>${getal(n)}</b><span>${esc(label)}${sub ? ' · ' + esc(sub) : ''}</span></button>`;
    const inc = (s.incidenten || []).slice(0, 3);
    const oorz = s.oorzaken || [];
    const bl = s.blokkades || {};
    const bronnen = Object.entries(s.bronnen || {}).map(([k, b]) => `<span title="${esc((b && b.fout) || (b && b.ok ? 'werkt' : 'nog niet ingesteld of gelezen'))}"><i class="inz-stip" style="background:${bronKleur(b)};margin:0 5px -1px 0"></i>${esc(BRONNAAM[k] || k)}</span>`).join('');
    return kaart('🛡️ Beveiligingsbeeld', `<div class="inz-tegels">
        ${tegel(s.incidenten_n || 0, 'open incident(en)', 'incidenten', s.incidenten_n ? 'inz-afwijk' : '', s.stil ? s.stil + ' stil' : '')}
        ${tegel((bl.volledig || 0) + (bl.mogelijk || 0), 'eigen toestel(len) geblokkeerd', 'blokkades', bl.volledig ? 'inz-afwijk' : '', bl.onterecht ? bl.onterecht + ' waarschijnlijk onterecht' : '')}
        ${tegel(oorz.length, 'oorzaak achter meerdere meldingen', 'oorzaken')}
        ${tegel(s.detecties_24u || 0, 'patroon-detecties (24 u)', 'patronen')}
        ${tegel((c.verlaagd || 0) + (c.verhoogd || 0), 'AI-oordelen bijgesteld door bewijs', 'controle', openC ? 'inz-afwijk' : '', `${c.verlaagd || 0} lager, ${c.verhoogd || 0} hoger`)}</div>
      ${inc.length ? `<div style="margin-top:8px">${inc.map((i) => incRij(i, true)).join('')}</div>` : '<div class="inz-uitleg" style="margin-top:10px">✅ Geen open incidenten: geen toestel toont een samenhangend aanvalspatroon.</div>'}
      ${oorz.length ? `<h4>🧩 Eén oorzaak, meerdere meldingen</h4>${oorz.slice(0, 3).map((o) => `<div class="inz-rij inz-klik" data-a="tab" data-tab="oorzaken"><div class="inz-groei">
        <div class="inz-ellips"><b>${esc(o.label)}</b></div><div class="inz-zacht inz-klein">verklaart ${o.n} melding(en) · ${esc(o.status)} · vertrouwen ${getal(o.vertrouwen, 1)}/10</div></div></div>`).join('')}` : ''}
      <div class="inz-voet inz-bronnen">${bronnen}${openC ? `<span style="color:var(--let)">⚖️ ${openC} tegenstrijdigheid wacht op herbeoordeling</span>` : ''}</div>`);
  }

  // ------------------------------------------------------------------ v3: incidenten
  async function tIncidenten() {
    const d = await vraag('incidenten?dagen=30');
    const L = d.incidenten || [];
    const open = L.filter((i) => i.status === 'open'), stil = L.filter((i) => i.status === 'stil');
    const rest = L.filter((i) => i.status !== 'open' && i.status !== 'stil');
    return `<div class="inz-raster">
      ${kaart(`🚨 Open incidenten (${open.length})`, open.length ? open.map((i) => incRij(i)).join('') : leeg('Geen open incidenten.'))}
      ${stil.length ? kaart(`🔕 Stil — 24 uur niets nieuws (${stil.length})`, stil.map((i) => incRij(i)).join('')) : ''}
      ${rest.length ? kaart(`Afgehandeld of gesloten (${rest.length})`, `<details><summary>Tonen</summary>${rest.map((i) => incRij(i)).join('')}</details>`) : ''}
      ${kaart('Hoe een incident ontstaat', `<div class="inz-uitleg">Een incident bundelt alle signalen van één toestel tot één verhaal: meldingen uit het verslag (na de bewijscontrole),
        patroon-detecties (DNS, beacons, uploads, scans), nieuw intern verkeer op gevoelige poorten en contact met dreigingslijsten.
        <b>Prioriteit = ernst × vertrouwen ÷ 10.</b> Het vertrouwen komt uit onafhankelijke bronnen; een ban die het verslag zelf zette, telt nooit mee.
        Markeer een incident als terecht of vals alarm: bij hetzelfde patroon weegt dat later mee.</div>
        <div class="inz-klein" style="margin-top:8px;display:flex;gap:4px 14px;flex-wrap:wrap">${FASEN.map(([, ic, n]) => `<span>${ic} ${esc(n)}</span>`).join('')}</div>`)}</div>`;
  }

  async function tIncident(id) {
    const d = await vraag('incident?id=' + encodeURIComponent(id));
    if (d.fam) S.fam = Object.assign({}, S.fam, d.fam);
    S.graaf = d.graaf || null;
    const lbl = d.label || '';
    const FI = Object.fromEntries(FASEN.map(([f, ic, n]) => [f, [ic, n]]));
    const lk = (l, tekst, titel) => `<button class="inz-knop inz-klein" data-a="inc-label" data-id="${esc(d.id)}" data-l="${l}" aria-pressed="${lbl === l}" title="${esc(titel)}">${tekst}</button>`;
    const tl = (d.tijdlijn || []).map((e) => `<li class="f-${esc(e.fase || 'x')}"><div class="inz-zacht inz-klein">${tijd(e.ts)}${e.fase && FI[e.fase] ? ` · ${FI[e.fase][0]} ${esc(FI[e.fase][1])}` : ''}${e.bron ? ' · ' + esc(BRON_LBL[e.bron] || e.bron) : ''}</div>
      <div>${esc(e.tekst)}</div></li>`).join('');
    const geh = (d.geheugen || []).map((g) => `<li>${g.zelfde === 'patroon' ? 'Zelfde patroon' : 'Zelfde toestel'} op ${esc(dagNaam(g.dag))}: ${statusChip('', g.label)}
      <a class="inz-link" data-a="incident" data-id="${esc(g.id)}">${esc(g.titel)}</a></li>`).join('');
    const sig = (d.signalen || []).slice().sort((a, b) => (b.ts || 0) - (a.ts || 0)).map((s) => `<div class="inz-rij inz-klein" style="align-items:flex-start">
      <span class="inz-zacht" style="min-width:84px">${tijd(s.ts)}</span><div class="inz-groei">${chip(BRON_LBL[s.bron] || s.bron)} ${s.fase && FI[s.fase] ? FI[s.fase][0] : ''} ${esc(s.titel)}</div>
      ${s.samengevat ? '' : `<span class="inz-zacht" title="ernst · vertrouwen">${getal(s.ernst)} · ${getal(s.vertrouwen, 1)}</span>`}</div>`).join('');
    const isDev = d.soort === 'toestel';
    return `<div class="inz-kopregel"><button class="inz-knop" data-a="inc-terug">← Alle incidenten</button>
        <h2 style="min-width:0;overflow-wrap:anywhere">${esc(d.titel)}</h2>${statusChip(d.status, d.label)}</div>
      <div class="inz-raster">
      ${kaart('Oordeel', `<div style="display:flex;gap:14px;align-items:center"><span class="inz-prio inz-prio-groot" style="background:${prioKleur(d.prio)}" title="Prioriteit = ernst × vertrouwen ÷ 10">${getal(d.prio, d.prio >= 10 ? 0 : 1)}</span>
          <div class="inz-groei">${ev2(d.ernst, d.vertrouwen, true)}</div></div>
        <div style="margin:12px 0 6px"><b>${esc(d.conclusie || '')}</b></div>
        <div>${graadChip(d.graad)} <span class="inz-zacht inz-klein">${esc(GRAAD[d.graad] || '')}</span></div>
        <div style="margin-top:8px" class="inz-klein">Gebaseerd op: ${evKort(d.bewijs_kort) || '<span class="inz-zacht">–</span>'}</div>
        ${(d.bronnen || []).length ? `<div class="inz-uitleg">${d.bronnen.length} onafhankelijke bron(nen): ${esc(d.bronnen.join(', '))}</div>` : ''}
        <div class="inz-knoppen">${lk('terecht', '✓ Terecht', 'Echt een probleem: onthouden voor dit patroon')}${lk('vals', '✗ Vals alarm', 'Onterecht: hetzelfde patroon later lager inschatten')}${lk('opgelost', '✔ Opgelost', 'Afgehandeld')}
          ${lbl ? `<button class="inz-knop inz-klein" data-a="inc-label" data-id="${esc(d.id)}" data-l="">Label wissen</button>` : ''}
          ${isDev ? `<button class="inz-knop inz-klein" data-a="toestel" data-ip="${esc(d.ent)}">Toestel bekijken →</button>` : ''}</div>`, 's5')}
      ${kaart('Verloop', `${fasenStrip(d.fasen, true)}
        ${d.verhaal ? `<blockquote class="inz-verhaal" style="margin-top:12px">${esc(d.verhaal)}</blockquote><div class="inz-zacht inz-klein" style="margin-top:4px">Samenvatting door de AI${d.verhaal_ts ? ' (' + tijd(d.verhaal_ts) + ')' : ''}, nagekeken: noemt alleen adressen en domeinen die in de feiten staan.</div>` :
          '<div class="inz-uitleg" style="margin-top:10px">Nog geen samenvatting in gewone taal: die schrijft de AI bij de volgende uurlijkse run (voor incidenten met prioriteit 4 of meer).</div>'}
        ${geh ? `<h4>🧠 Eerder gezien</h4><ul class="inz-lijst inz-klein">${geh}</ul>` : ''}
        <div class="inz-zacht inz-klein" style="margin-top:10px">${isDev ? 'Toestel' : 'Extern adres'} ${esc(d.ent)} · eerste signaal ${tijd(d.eerst)} · laatste ${tijd(d.laatst)}</div>`, 's7')}
      ${kaart('🕸️ Aanvalspad', `${aanvalspad(d.graaf)}
        <details class="inz-graaf-det" ${window.matchMedia && matchMedia('(max-width:700px)').matches ? '' : 'open'}><summary><b>Volledige attack graph</b>
          <span class="inz-zacht inz-klein">${(d.graaf && d.graaf.knopen || []).length} knopen · ${(d.graaf && d.graaf.lijnen || []).length} verbanden</span></summary>
          <div class="inz-zacht inz-klein inz-alleen-smal" style="margin:4px 0">← schuif om de hele graaf te zien →</div>
          <div class="inz-graaf-wrap">${graafSVG(d.graaf)}</div>${GLEGENDE}</details><div id="inz-gdetail"></div>`)}
      ${kaart(`Tijdlijn (${(d.tijdlijn || []).length})`, tl ? `<div class="inz-scroll"><ul class="inz-tijdlijn">${tl}</ul></div>` : leeg('Geen tijdlijn.'), 's6')}
      ${kaart(`Bewijs (${(d.bewijs || []).length})`, `<div class="inz-scroll">${bewijsLijst(d.bewijs)}</div>`, 's6')}
      ${kaart(`Signalen (${(d.signalen || []).length})`, sig ? `<details><summary>Alle signalen tonen</summary>${sig}</details>` : leeg('Geen signalen.'))}</div>`;
  }

  // ------------------------------------------------------------------ v3: oorzaken (root cause)
  function boom(o) {
    const g = o.gevolgen || [];
    const zelf = g.filter((x) => x.zelf), takken = g.filter((x) => !x.zelf);
    const wortel = o.oorzaak ? `<div class="inz-klein" style="margin-top:3px">⚑ waargenomen: ${esc(o.oorzaak.titel)}${zelf.length > 1 ? ` <span class="inz-zacht">(+${zelf.length - 1} gelijkaardige melding${zelf.length > 2 ? 'en' : ''})</span>` : ''}</div>`
      : '<div class="inz-klein inz-zacht" style="margin-top:3px">Zelf geen melding: afgeleid omdat dit de enige verklaring is voor al deze meldingen samen.</div>';
    return `<div class="inz-boom2"><div class="inz-boom-wortel inz-st-${esc(o.status)}"><b>⟶ ${esc(o.label)}</b>${wortel}</div>
      ${takken.length ? `<div class="inz-boom-takken">${takken.map((x) => `<div class="inz-boom-tak"><div class="inz-boom-rel">↳ ${esc(x.rel)}</div>
        <div style="overflow-wrap:anywhere"><b>${esc(x.titel)}</b></div>${x.node || x.comp ? `<div class="inz-zacht inz-klein">${esc([x.comp, x.node].filter(Boolean).join(' · '))}</div>` : ''}</div>`).join('')}</div>` : ''}</div>`;
  }
  async function tOorzaken() {
    const d = await vraag('oorzaken');
    const G = d.groepen || [], los = d.los || [], vb = d.verbanden || [], oud = d.vroeger || [];
    const groep = (o) => kaart('', `<div class="inz-regel" style="margin-bottom:8px">${chip(o.status === 'bevestigd' ? 'bevestigd' : 'vermoedelijk', o.status === 'bevestigd' ? 'inz-e-hoog' : 'inz-e-mid')}
        ${chip('vertrouwen ' + getal(o.vertrouwen, 1) + '/10')}<span class="inz-zacht inz-klein">verklaart ${(o.gevolgen || []).length} melding(en) · sinds ${tijd(o.eerst)}</span></div>
      ${boom(o)}${o.oplossing ? `<div class="inz-oplossing2" style="margin-top:10px">🔧 ${esc(o.oplossing)}</div>` : ''}
      ${(o.bewijs || []).length ? `<details><summary class="inz-klein">Waarom deze oorzaak?</summary><ul class="inz-lijst inz-klein">${o.bewijs.map((b) => `<li>${esc(b)}</li>`).join('')}</ul></details>` : ''}`, G.length > 1 ? 's6' : '');
    const vbRij = (v) => `<div class="inz-rij"><div class="inz-groei"><div class="inz-ellips"><b>${esc(v.ta)}</b></div><div class="inz-ellips">→ ${esc(v.tb)}</div>
      <div class="inz-zacht inz-klein">${getal(v.samen)}× samen · ${getal(v.lift, 1)}× vaker dan toeval · ${v.voor >= 0.6 ? 'de eerste komt meestal eerst' : 'beginnen meestal tegelijk'}</div></div>
      <div style="width:80px" title="sterkte">${balk(100 * (v.sterkte || 0), 'var(--accent)')}</div></div>`;
    return `<p class="inz-uitleg" style="margin:0 0 12px">Eén oorzaak in plaats van tien meldingen: per groep meldingen wordt gezocht welke storing de rest verklaart, met vaste
      afhankelijkheden (bv. zonder Unbound geen DNS voor cloudflared) en verbanden die uit 30 dagen verslagen geleerd zijn. In het verslag staan de gevolgen op laag
      met "↳ Gevolg van …"; de oorzaak krijgt "⟶ Oorzaak van N meldingen".</p>
      <div class="inz-raster">${G.length ? G.map(groep).join('') : kaart('🧩 Oorzaken', leeg('Geen storing die meerdere meldingen tegelijk verklaart.'))}
      ${los.length ? kaart(`Losse problemen (${los.length})`, los.map((o) => `<div class="inz-rij"><div class="inz-groei"><div><b>${esc(o.label)}</b> ${chip(o.status)}</div>
        ${o.oplossing ? `<div class="inz-oplossing">${esc(o.oplossing)}</div>` : ''}</div></div>`).join(''), 's6') : ''}
      ${kaart('🧠 Geleerde verbanden', vb.length ? vb.slice(0, 12).map(vbRij).join('') : leeg('Nog geen verbanden: die groeien uit de geschiedenis van de verslagen (minstens 6 runs).'), los.length ? 's6' : '')}
      ${oud.length ? kaart(`Eerder deze maand (${oud.length})`, oud.map((o) => `<div class="inz-rij inz-klein"><div class="inz-groei"><b>${esc(o.label)}</b>
        <div class="inz-zacht">${(o.gevolgen || []).length} melding(en) · ${tijd(o.eerst)} → ${tijd(o.ts)}</div></div>${chip('voorbij', 'inz-e-ok')}</div>`).join(''), 's6') : ''}
      ${kaart('📐 Vaste afhankelijkheden', `<details><summary>${(d.regels || []).length} regels tonen</summary><ul class="inz-lijst inz-klein">${(d.regels || []).map((r) =>
        `<li><b>${esc(r.oorzaak)}</b> → <b>${esc(r.gevolg)}</b>: ${esc(r.uitleg)}</li>`).join('')}</ul></details>`, oud.length ? 's6' : '')}</div>`;
  }

  // ------------------------------------------------------------------ v3: patronen (next-gen firewall)
  const DETNAAM = { dga: ['DGA-domeinen', 'veel willekeurig ogende domeinen: malware zoekt zijn server'], nx_golf: ['NXDOMAIN-golf', 'plots veel niet-bestaande domeinen'],
    urlhaus_dns: ['Malware-domein', 'domein van een malware-verspreider (URLhaus)'], tunnel: ['DNS-tunnel', 'lange, unieke subdomeinen: gegevens verstopt in DNS'],
    beacon_dns: ['DNS-beacon', 'een domein dat als een klok wordt opgevraagd'], beacon_pf: ['Beacon', 'een verbinding die als een klok terugkomt'],
    smtp: ['Mail naar buiten', 'toestel verstuurt zelf mail via poort 25'], scan_uit: ['Scant internet', 'toestel probeert veel adressen op internet'],
    tor: ['Tor', 'verbindingen met het Tor-netwerk'], exfiltratie: ['Grote upload', 'veel meer upload dan normaal voor dit toestel'],
    lateraal_fw: ['Laterale pogingen', 'geblokkeerde pogingen naar andere interne toestellen'], zen_dreiging: ['Zenarmor-dreiging', 'Zenarmor meldt malware, phishing of C2'],
    nieuwe_app: ['Risicovolle app', 'nieuwe toepassing zoals Tor, IRC of Telnet'], cs_intern: ['CrowdSec intern', 'CrowdSec ziet een intern toestel aanvallen'],
    mt_malware: ['Maltrail: malware', 'Maltrail herkent een malware- of C2-bestemming'], mt_verdacht: ['Maltrail: verdacht', 'meerdere bestemmingen met een slechte reputatie'],
    phishing_dns: ['Phishingdomein', 'een toestel zocht een domein op van OpenPhish of Phishing Army'], merk_phish: ['Merk-phishing', 'nieuw domein dat zich voordoet als je bank, bpost, itsme …'],
    lookalike_dns: ['Lookalike bezocht', 'een toestel bezocht een namaakversie van je eigen domein'], c2_dns: ['C2-domein', 'DNS naar een command-and-control-server (ThreatFox)'],
    c2_ip: ['C2-verbinding', 'verbinding met een C2-server (Feodo Tracker, ThreatFox)'], malware_dns: ['Malwaredomein', 'domein dat malware verspreidt (URLhaus, ThreatFox)'],
    kwetsbaar_wan: ['Kwetsbaar van buitenaf', 'CVE op je WAN-adres die actief misbruikt wordt of een exploit heeft'], kwetsbaar_fw: ['Kwetsbaar pakket', 'pkg audit op de firewall vindt een lek'],
    exploit_poging: ['Exploitpoging', 'CrowdSec zag een aanval op een gekende kwetsbaarheid'], kev_merk: ['KEV bij je merk', 'nieuw actief misbruikt lek bij een merk in je netwerk'],
    datalek: ['Datalek', 'een dienst die je gebruikt lekte gegevens (Have I Been Pwned)'], onversleuteld: ['Onversleutelde login', 'Telnet, FTP, POP3, IMAP, MQTT of VNC zonder TLS'],
    arp_spoof: ['ARP-spoofing', 'iemand claimt het adres van een ander toestel of de firewall'], ip_spoof: ['IP-spoofing', 'verkeer met een vals bronadres (antispoof-regel)'],
    mail_spoof: ['E-mailspoofing', 'je domein mist een strikte SPF/DMARC'], lookalike: ['Lookalike-domein', 'nieuw geregistreerde namaakversie van je domein'] };
  const DETICOON = { dga: '🎲', nx_golf: '❓', urlhaus_dns: '☣️', tunnel: '🕳️', beacon_dns: '📡', beacon_pf: '📡', smtp: '📧', scan_uit: '🐛', exfiltratie: '📤',
    lateraal_fw: '↔️', zen_dreiging: '🛡️', nieuwe_app: '🆕', cs_intern: '🛡️', tor: '🧅', mt_malware: '🧿', mt_verdacht: '🧿',
    phishing_dns: '🎣', merk_phish: '🎣', lookalike_dns: '👯', c2_dns: '📡', c2_ip: '📡', malware_dns: '☣️', kwetsbaar_wan: '🩹', kwetsbaar_fw: '🩹',
    exploit_poging: '💥', kev_merk: '🏷️', datalek: '💧', onversleuteld: '🔓', arp_spoof: '🎭', ip_spoof: '🎭', mail_spoof: '✉️', lookalike: '👯' };
  const PTABS = [['detecties', '🧬 Detecties'], ['dns', '🧭 DNS'], ['apps', '📦 Apps'], ['beleid', '🧱 Beleidsvoorstellen'], ['bronnen', '🔌 Bronnen']];
  const tabel = (kop, rijen) => `<div class="inz-tabel-wrap"><table class="inz-tabel"><thead><tr>${kop.map((k) => `<th>${k}</th>`).join('')}</tr></thead><tbody>${rijen}</tbody></table></div>`;
  function detRij(x, ic) {
    return `<div class="inz-rij" style="align-items:flex-start"><span class="inz-det-ic">${ic[x.soort] || '🧬'}</span>
      <div class="inz-groei"><div style="overflow-wrap:anywhere"><b>${esc(x.titel)}</b></div>
        <div class="inz-zacht inz-klein inz-regel">${chip((DETNAAM[x.soort] || [x.soort])[0])} ${graadChip(x.graad)}<span class="inz-alleen-smal">E ${getal(x.ernst)} · V ${getal(x.vertrouwen)}</span>
          <span>${tijd(x.eerst)} → ${tijd(x.laatst)} · ${getal(x.n)}×</span>${x.status === 'normaal' ? chip('normaal', 'inz-e-ok') : ''}</div>
        ${x.uitleg ? `<div class="inz-uitleg">${esc(x.uitleg)}</div>` : ''}
        <div style="margin-top:5px">${evChips(x.bewijs, 6)}</div>
        <div class="inz-knoppen">${x.status === 'normaal' ? `<button class="inz-knop inz-klein" data-a="det-normaal" data-s="${esc(x.sleutel)}" data-n="0">Toch weer melden</button>` :
          `<button class="inz-knop inz-klein" data-a="det-normaal" data-s="${esc(x.sleutel)}" data-n="1" title="Dit is normaal voor dit toestel: niet meer melden">✓ Normaal</button>`}
          ${x.dev ? `<button class="inz-knop inz-klein" data-a="toestel" data-ip="${esc(x.dev)}">${esc(x.naam || x.dev)} →</button>` : ''}</div></div>
      <div class="inz-verberg-smal">${ev2(x.ernst, x.vertrouwen)}</div></div>`;
  }
  async function tPatronen() {
    const nav = `<div class="inz-sub" role="tablist">${PTABS.map(([id, n]) => `<button class="inz-knop inz-klein" data-a="ptab" data-p="${id}" aria-pressed="${S.ptab === id}">${n}</button>`).join('')}</div>`;
    if (S.ptab === 'dns') return nav + await pDns();
    if (S.ptab === 'bronnen') return nav + pBronnen(await vraag('bronnen'));
    const d = await vraag('patronen');
    const ic = Object.assign({}, DETICOON, d.iconen || {});
    if (S.ptab === 'apps') return nav + pApps(d);
    if (S.ptab === 'beleid') return nav + pBeleid(d);
    const L = d.detecties || [];
    const tel = {};
    L.forEach((x) => { tel[x.soort] = (tel[x.soort] || 0) + 1; });
    const fout = Object.entries(d.bronnen || {}).filter(([, b]) => b && !b.ok && !b.nooit);
    return nav + `<div class="inz-raster">
      ${fout.length ? `<div class="inz-fout inz-klein">⚠️ Niet elke bron werkt: ${fout.map(([k, b]) => `<b>${esc(BRONNAAM[k] || k)}</b> (${esc((b.fout || '').slice(0, 90))})`).join(', ')}.
        <a class="inz-link" data-a="ptab" data-p="bronnen">Wat moet ik doen?</a></div>` : ''}
      ${kaart(`🧬 Gedetecteerd — 7 dagen (${L.length})`, L.length ? L.map((x) => detRij(x, ic)).join('') : leeg('Geen afwijkende patronen in 7 dagen.'), 's8')}
      ${kaart('Wat wordt herkend', Object.keys(DETNAAM).map((k) => `<div class="inz-rij inz-klein"><span style="width:22px;text-align:center">${ic[k] || '🧬'}</span>
        <div class="inz-groei"><b>${esc(DETNAAM[k][0])}</b><div class="inz-zacht">${esc(DETNAAM[k][1])}</div></div>${tel[k] ? chip(tel[k] + '×', 'inz-e-mid') : ''}</div>`).join('') +
        `<div class="inz-uitleg" style="margin-top:8px">DGA-model: ${esc((d.dga && d.dga.bron) || '')} · grens ${getal(d.dga && d.dga.grens, 2)}. DNS-beacons worden pas na 7 dagen leren gemeld.</div>`, 's4')}
      ${(d.normaal || []).length ? kaart(`✓ Als normaal gemarkeerd (${d.normaal.length})`, `<details><summary>Tonen</summary>${d.normaal.map((x) => detRij(x, ic)).join('')}</details>`) : ''}</div>`;
  }
  async function pDns() {
    const d = await vraag('dns');
    const grens = (d.dga && d.dga.grens) || 0.62;
    const b = d.bron || {};
    const wk = (w) => w >= grens ? 'var(--slecht)' : w >= grens - 0.12 ? 'var(--let)' : 'var(--ok)';
    const nieuw = (d.nieuw || []).map((x) => `<tr><td style="max-width:300px;overflow-wrap:anywhere"><code>${esc(x.dom)}</code></td>
      <td style="white-space:nowrap"><span style="display:inline-block;width:76px;vertical-align:middle">${balk(100 * x.willekeur, wk(x.willekeur))}</span> <span class="inz-klein" style="color:${wk(x.willekeur)}">${getal(x.willekeur, 2)}</span></td>
      <td>${getal(x.n)}${x.nx ? ` <span class="inz-zacht">(${getal(x.nx)} NX)</span>` : ''}</td><td class="inz-klein">${esc((x.toestellen || []).join(', '))}</td></tr>`).join('');
    const top = (d.top || []).map((x) => `<tr><td style="overflow-wrap:anywhere"><code>${esc(x.dom)}</code></td><td>${getal(x.n)}</td><td>${getal(x.devs)}</td>
      <td>${x.nx ? getal(x.nx) : ''}${x.blok ? ' ' + chip(getal(x.blok) + ' geblokkeerd') : ''}</td></tr>`).join('');
    const pd = (d.per_toestel || []).map((x) => `<div class="inz-rij inz-klik" data-a="toestel" data-ip="${esc(x.dev)}"><div class="inz-groei"><b>${esc(x.naam)}</b>
      <div class="inz-zacht inz-klein">${getal(x.n)} opvragingen · ${getal(x.nieuw)} nieuwe domeinen${x.nx ? ` · ${getal(x.nx)} NXDOMAIN` : ''}${x.blok ? ` · ${getal(x.blok)} geblokkeerd` : ''}</div></div>
      ${x.n ? `<span class="inz-num" title="aandeel NXDOMAIN" style="color:${x.nx / x.n > 0.25 ? 'var(--slecht)' : 'inherit'}">${getal(100 * x.nx / x.n, 0)}%</span>` : ''}</div>`).join('');
    if (!b.ok && !(d.top || []).length) return `<div class="inz-fout"><b>De DNS-log wordt (nog) niet gelezen.</b><br>${esc(b.fout || 'Nog geen meting.')}${b.tip ? `<br>👉 ${esc(b.tip)}` : ''}</div>`;
    return `<div class="inz-raster">
      ${kaart('🆕 Nieuwe domeinen (24 u) — meest willekeurig eerst', nieuw ? tabel(['Domein', 'Willekeur (DGA)', 'Opvragingen', 'Toestel'], nieuw) +
        `<div class="inz-uitleg" style="margin-top:6px">Willekeur boven ${getal(grens, 2)} (rood) lijkt op een door malware gegenereerde naam (DGA). Eén zo'n domein is nog geen alarm; een reeks wel.</div>` : leeg('Geen nieuwe domeinen.'), 's7')}
      ${kaart('📱 Per toestel (2 dagen)', pd || leeg('Nog geen gegevens.'), 's5')}
      ${kaart('🔝 Meest opgevraagd (24 u)', top ? tabel(['Domein', 'Opvragingen', 'Toestellen', 'NX / blok'], top) : leeg('Nog geen gegevens.'))}</div>
      <div class="inz-voet"><span>DNS-log: ${b.ok ? 'werkt' : 'fout'} · laatst ${geleden(b.ts)}</span>${b.laatste ? `<span>${getal(b.laatste.rijen)} regels in de laatste lezing</span>` : ''}${b.totaal ? `<span>${getal(b.totaal)} in totaal</span>` : ''}${b.waarschuwing ? `<span style="color:var(--let)">${esc(b.waarschuwing)}</span>` : ''}</div>`;
  }
  function pApps(d) {
    const A = d.apps || [];
    const max = Math.max(1, ...A.map((a) => a.pct_bytes || 0));
    const rijen = A.map((a) => `<tr><td>${a.risico ? '⚠️ ' : ''}<b>${esc(a.app)}</b></td><td>${getal(a.toestellen)}</td><td>${getal(a.flows)}</td><td>${bytes(a.bytes)}</td>
      <td style="white-space:nowrap"><span style="display:inline-block;width:90px;vertical-align:middle">${balk(100 * (a.pct_bytes || 0) / max, a.risico ? 'var(--slecht)' : 'var(--accent)')}</span> <span class="inz-zacht inz-klein">${getal(a.pct_bytes, 1)}%</span></td></tr>`).join('');
    return `<div class="inz-raster">${kaart('📦 Toepassingen in je netwerk', rijen ? tabel(['Toepassing', 'Toestellen', 'Metingen', 'Data', 'Aandeel data'], rijen) : leeg('Nog geen app-herkenning: die groeit met elke meting.'), 's8')}
      ${kaart('Hoe de herkenning werkt', `<div class="inz-uitleg">Eerst wat Zenarmor zelf herkende, anders de poort (bv. 853 → DNS-over-TLS, 3389 → Remote Desktop), anders de eigenaar van het netwerk
        (bv. Google, Netflix, Microsoft). Nieuwe, risicovolle toepassingen (Tor, IRC, Telnet, PPTP) worden na de leerperiode gemeld als patroon.
        Per toestel staat het volledige profiel bij 🎯 Toestellen.</div>`, 's4')}</div>`;
  }
  function pBeleid(d) {
    const V = d.beleid || [];
    return `<div class="inz-raster">${kaart(`🧱 Voorstellen voor je firewallregels (${V.length})`, `<div class="inz-uitleg" style="margin-bottom:6px">Afgeleid uit wat er werkelijk over je netwerk gaat.
      Er wordt niets automatisch ingesteld: de API-sleutel is alleen-lezen en de keuze blijft bij jou.</div>` + (V.length ? V.map((v) => `<details ${v.ernst === 'hoog' ? 'open' : ''}>
      <summary><span class="inz-groei">${chip(v.ernst, ernstKlas(v.ernst))} <b>${esc(v.titel)}</b></span></summary>
      <div style="padding:6px 0 4px 18px"><div>${esc(v.waarom)}</div>
        <ol class="inz-stappen" style="padding:0;margin:8px 0;list-style:none">${(v.hoe || []).map((h) => `<li class="inz-stap">${esc(h)}</li>`).join('')}</ol>
        ${(v.toestellen || []).length ? `<div class="inz-klein">Toestellen: ${v.toestellen.map((t) => chip(t)).join(' ')}</div>` : ''}
        <div class="inz-zacht inz-klein" style="margin-top:6px">Gebaseerd op: ${esc(v.bron)}</div>
        <div class="inz-knoppen"><button class="inz-knop inz-klein" data-a="beleid-negeer" data-id="${esc(v.id)}">Niet nodig — verbergen</button></div></div></details>`).join('')
      : leeg('Geen voorstellen: je regels sluiten mooi aan bij het verkeer.')))}</div>`;
  }
  const BRONINFO = { dns: ['🧭 DNS-log (Unbound)', 'Elke opgevraagde domeinnaam per toestel: DGA, NXDOMAIN-golven, tunnels, beacons en malware-domeinen.'],
    fwlog: ['🧱 Firewall-log', 'Geblokkeerde en doorgelaten verbindingen: laterale pogingen, scans, wat de regels tegenhielden.'],
    crowdsec: ['🛡️ CrowdSec', 'Alerts en beslissingen; bans die het verslag zelf zette, worden apart gehouden en tellen nooit als bewijs.'],
    zen: ['🧠 Zenarmor', 'Herkende toepassingen en dreigingen (malware, phishing, C2) per toestel.'],
    maltrail: ['🧿 Maltrail', 'Meldingen van de Maltrail-sensor per toestel (malware-, C2- en reputatie-trails) — en waarom een toestel op BlocklistMaltrail staat.'],
    pftabel: ['🚫 pf-tabellen en regels', 'Welke eigen toestellen in een blokkeerlijst staan (BlocklistMaltrail, CrowdSec, quarantaine, lockout, eigen lijsten) en welke regel die lijst gebruikt.'] };
  function pBronnen(d) {
    const B = d.bronnen || {};
    const rij = (k) => {
      const b = B[k] || { nooit: true };
      const [naam, uitleg] = BRONINFO[k] || [k, ''];
      const st = b.nooit ? 'nog niet gelezen' : b.ok ? 'werkt' : 'fout';
      const laatste = b.laatste ? Object.entries(b.laatste).filter(([, v]) => typeof v === 'number').map(([kk, v]) => `${esc(kk.replace(/_/g, ' '))}: ${getal(v)}`).join(' · ') : '';
      return `<div class="inz-rij" style="align-items:flex-start"><i class="inz-stip" style="background:${bronKleur(b)}"></i><div class="inz-groei">
        <div><b>${naam}</b> ${chip(st, b.nooit ? '' : b.ok ? 'inz-e-ok' : 'inz-e-hoog')} <span class="inz-zacht inz-klein">${b.ts ? 'laatst ' + geleden(b.ts) : ''}${b.laatst_ok && !b.ok ? ' · laatst gelukt ' + geleden(b.laatst_ok) : ''}</span></div>
        <div class="inz-uitleg">${esc(uitleg)}</div>
        ${laatste ? `<div class="inz-klein" style="margin-top:3px">Laatste lezing — ${laatste}${b.totaal ? ` · totaal ${getal(b.totaal)}` : ''}</div>` : ''}
        ${b.waarschuwing ? `<div class="inz-klein" style="color:var(--let)">⚠️ ${esc(b.waarschuwing)}</div>` : ''}
        ${b.fout ? `<div class="inz-klein" style="color:var(--slecht);overflow-wrap:anywhere">${esc(b.fout)}</div>` : ''}
        ${b.tip ? `<div class="inz-oplossing">${esc(b.tip)}</div>` : ''}
        ${k === 'crowdsec' && b.nooit ? '<div class="inz-oplossing">Wordt gelezen via de OPNsense-API (recht <b>CrowdSec</b>) of rechtstreeks via de LAPI (CS_URL, CS_MACHINE, CS_PASSWORD, CS_KEY in /etc/aiverslag.env).</div>' : ''}
        ${k === 'maltrail' && b.nooit && !b.fout ? '<div class="inz-oplossing">Wordt gelezen via de Maltrail-server op de firewall (poort 8338) met het wachtwoord uit de plugin (recht <b>Services: Maltrail</b>) of MALTRAIL_URL/MALTRAIL_PASSWORD in /etc/aiverslag.env.</div>' : ''}
        ${k === 'pftabel' && b.regels ? `<div class="inz-zacht inz-klein">firewallregels gelezen via ${b.regels === 'api' ? 'de API' : 'de dagelijkse config-kopie'}${b.regels_fout ? ` (API: ${esc(b.regels_fout)} — recht <b>Firewall: Rules [new]</b>)` : ''}</div>` : ''}
        ${b.via ? `<div class="inz-zacht inz-klein">gelezen via ${esc(b.via)}</div>` : ''}</div></div>`;
    };
    const runTekst = (r, naam) => r ? `<div class="inz-rij inz-klein"><div class="inz-groei"><b>${naam}</b> <span class="inz-zacht">${tijd(r.ts)}</span>
      <div>${getal(r.oordelen)} meldingen getoetst · ${getal(r.verlaagd)} lager · ${getal(r.verhoogd)} hoger · ${getal(r.conflicten)} tegenstrijdigheden${r.herbeoordeeld ? ` (${getal(r.herbeoordeeld)} herbeoordeeld)` : ''} ·
        ${getal(r.oorzaken)} oorzaken · ${getal(r.incidenten)} incidenten · ${getal(r.s_totaal || r.s, 2)} s</div>
      ${r.gateway && r.gateway.per_rol ? `<div class="inz-zacht">AI-oproepen met extra context: ${Object.entries(r.gateway.per_rol).map(([k, v]) => `${esc(k)} ${v}`).join(', ') || 'geen'}</div>` : ''}</div></div>` : '';
    return `<div class="inz-raster">${kaart('🔌 Bronnen voor de patroonherkenning', ['dns', 'fwlog', 'crowdsec', 'maltrail', 'pftabel', 'zen'].map(rij).join('') +
      '<div class="inz-uitleg" style="margin-top:8px">Alles alleen-lezen. De API-gebruiker van OPNsense heeft daarvoor de rechten <b>Status: DNS Overview</b>, <b>Diagnostics: Logs: Firewall: Live View</b>, <b>CrowdSec</b>, <b>Services: Maltrail</b> en <b>Diagnostics: PF Table IP addresses</b> nodig.</div>', 's8')}
      ${kaart('⚙️ Laatste analyse', (runTekst(d.run, 'In de AI-run') + runTekst(d.timer, 'Tussendoor (elke 10 min)')) || leeg('Nog geen analyse gedaan.'), 's4')}</div>`;
  }

  // ------------------------------------------------------------------ v3: AI-controle
  function spreiding(P) {
    const W = 560, H = 320, L = 44, R = 14, T = 14, B = 40;
    const x = (v) => L + (W - L - R) * Math.max(0, Math.min(10, v)) / 10, y = (e) => T + (H - T - B) * (1 - Math.max(0, Math.min(10, e)) / 10);
    const jit = (s, k) => { let h = 7; for (const ch of String(s)) h = (h * 31 + ch.charCodeAt(0)) | 0; return (Math.abs(h >> k) % 100) / 100 * 0.4 - 0.2; };
    let s = `<svg class="inz-spreiding" viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Ernst tegenover vertrouwen per melding">
      <rect x="${x(6)}" y="${y(10)}" width="${x(10) - x(6)}" height="${y(6) - y(10)}" fill="var(--slecht)" opacity=".08"/>
      <rect x="${x(0)}" y="${y(10)}" width="${x(4) - x(0)}" height="${y(6) - y(10)}" fill="var(--let)" opacity=".1"/>`;
    for (let i = 0; i <= 10; i += 2) {
      s += `<line x1="${x(i)}" y1="${y(0)}" x2="${x(i)}" y2="${y(10)}" class="inz-sp-raster"/><text x="${x(i)}" y="${y(0) + 15}" text-anchor="middle" class="inz-sp-as">${i}</text>
        <line x1="${x(0)}" y1="${y(i)}" x2="${x(10)}" y2="${y(i)}" class="inz-sp-raster"/><text x="${x(0) - 7}" y="${y(i) + 4}" text-anchor="end" class="inz-sp-as">${i}</text>`;
    }
    s += `<text x="${(x(0) + x(10)) / 2}" y="${H - 5}" text-anchor="middle" class="inz-sp-titel">Vertrouwen (hoe goed bewezen) →</text>
      <text transform="translate(13 ${(y(0) + y(10)) / 2}) rotate(-90)" text-anchor="middle" class="inz-sp-titel">Ernst →</text>
      <text x="${x(10) - 5}" y="${y(10) + 13}" text-anchor="end" class="inz-sp-zone">ernstig én bewezen: actie</text>
      <text x="${x(0) + 5}" y="${y(10) + 13}" class="inz-sp-zone">ernstig maar onbewezen: nakijken</text>`;
    (P || []).forEach((p) => {
      const cx = x((p.vertrouwen || 0) + jit(p.key, 3)), cy = y((p.ernst || 0) + jit(p.key, 11));
      const kl = { hoog: 'var(--slecht)', midden: 'var(--let)', laag: 'var(--accent)' }[p.sev] || 'var(--zacht)';
      const anders = p.sev_ai && p.sev_ai !== p.sev;
      s += `<circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${anders ? 6.5 : 5}" fill="${kl}" fill-opacity=".8" stroke="${anders ? 'var(--fg)' : 'var(--bg)'}" stroke-width="${anders ? 1.8 : 1}">
        <title>${esc(p.titel)} — ernst ${getal(p.ernst)}, vertrouwen ${getal(p.vertrouwen, 1)}${anders ? `, AI ${esc(p.sev_ai)} → ${esc(p.sev)}` : ', ' + esc(p.sev)}</title></circle>`;
    });
    return s + '</svg>';
  }
  function duoStaaf(reeks, w = 480, h = 56) {
    if (!(reeks || []).length) return '<span class="inz-zacht">Nog geen bijstellingen.</span>';
    const max = Math.max(1, ...reeks.map((r) => Math.max(r.verlaagd || 0, r.verhoogd || 0))), bw = w / reeks.length;
    return `<svg class="inz-staaf" viewBox="0 0 ${w} ${h}" width="100%" height="${h}" preserveAspectRatio="none" role="img" aria-label="Bijstellingen per dag">${reeks.map((r, i) => {
      const a = ((r.verlaagd || 0) / max) * (h - 2), b = ((r.verhoogd || 0) / max) * (h - 2), sw = Math.max(1, bw / 2 - 1);
      return `<rect x="${(i * bw + 0.5).toFixed(1)}" y="${(h - a).toFixed(1)}" width="${sw.toFixed(1)}" height="${a.toFixed(1)}" rx="1" fill="var(--accent)"><title>${esc(r.dag)}: ${r.verlaagd || 0} lager gezet</title></rect>
        <rect x="${(i * bw + bw / 2).toFixed(1)}" y="${(h - b).toFixed(1)}" width="${sw.toFixed(1)}" height="${b.toFixed(1)}" rx="1" fill="var(--slecht)"><title>${esc(r.dag)}: ${r.verhoogd || 0} hoger gezet</title></rect>`;
    }).join('')}</svg>`;
  }
  const CFSTATUS = { open: ['wacht op herbeoordeling', 'inz-e-mid'], opgelost: ['opgelost door het bewijs', 'inz-e-ok'], herbeoordeeld: ['herbeoordeeld door de AI', 'inz-e-laag'],
    verdwenen: ['niet meer van toepassing', ''] };
  function conflictBlok(cf) {
    const st = CFSTATUS[cf.status] || [cf.status, ''];
    const zelfde = cf.a && cf.b && cf.a.key === cf.b.key;
    const kant = (k, naam) => k ? `<div><b>${naam}</b>${zelfde ? '' : `<div class="inz-klein" style="overflow-wrap:anywhere;margin:2px 0">${esc(k.titel)}</div>`}
      <div class="inz-klein">${chip('ernst ' + k.sev, ernstKlas(k.sev))} ${k.oordeel && k.oordeel !== 'neutraal' ? chip(k.oordeel, k.oordeel === 'dreiging' ? 'inz-e-hoog' : k.oordeel === 'onschuldig' ? 'inz-e-ok' : '') : ''}</div>
      <div class="inz-uitleg">${esc(k.tekst || '–')}</div></div>` : '';
    const o = cf.oplossing;
    const items = o && o.items ? Object.entries(o.items).map(([k, v]) => `${zelfde || !cf.b ? '' : (k === cf.a.key ? 'A' : 'B') + ' → '}${esc(v)}`).join(' · ') : '';
    const opl = o ? `<div class="inz-oplossing2"><b>${o.door === 'bewijs' ? 'Het bewijs beslist' : 'AI-herbeoordeling'}:</b> ${esc(o.oordeel || '')}${o.vertrouwen != null ? ` · ernst ${getal(o.ernst)} · vertrouwen ${getal(o.vertrouwen)}/10` : ''}
        ${(o.bewijs || []).length ? `<div class="inz-klein" style="margin-top:3px">Geciteerd bewijs: ${o.bewijs.map((b) => chip(b)).join(' ')}</div>` : ''}
        ${o.tekst ? `<div class="inz-klein" style="margin-top:3px">${esc(o.tekst)}</div>` : ''}${items ? `<div class="inz-klein inz-zacht" style="margin-top:3px">Nu in het verslag: ${items}</div>` : ''}</div>`
      : cf.status === 'open' ? '<div class="inz-uitleg">Wordt bij de volgende AI-run opnieuw beoordeeld (met verplichte verwijzing naar het bewijs).</div>' : '';
    return `<div class="inz-cf"><div class="inz-regel"><span class="inz-conflict">⚡ CONFLICT</span><b>${esc(cf.label)}</b>${chip(st[0], st[1])}<span class="inz-zacht inz-klein">${tijd(cf.ts)}</span></div>
      ${zelfde ? `<div style="margin-top:4px;overflow-wrap:anywhere"><b>${esc(cf.a.titel)}</b></div>` : ''}<div class="inz-uitleg">${esc(cf.waarom)}</div>
      <div class="inz-ab">${kant(cf.a, zelfde ? 'Zegt' : 'Analyse A')}${kant(cf.b, zelfde ? 'Maar' : 'Analyse B')}</div>${opl}</div>`;
  }
  function oordeelRij(o) {
    const ver = o.sev_ai !== o.sev_nieuw;
    return `<details><summary><div class="inz-groei" style="min-width:0"><div class="inz-ellips"><b>${esc(o.titel)}</b></div>
      <div class="inz-klein inz-regel" style="margin-top:2px">${chip(o.sev_ai, ernstKlas(o.sev_ai))}${ver ? `<span>→</span>${chip(o.sev_nieuw, ernstKlas(o.sev_nieuw))}` : ''}
        <span class="inz-zacht">${esc(o.claim_label || o.claim)}</span><span>E ${getal(o.ernst)} · V ${getal(o.vertrouwen, 1)}</span>${graadChip(o.graad)}</div></div></summary>
      <div style="padding:6px 0 2px 18px">${o.regel ? `<div class="inz-klein">${esc(o.regel)}</div>` : ''}${o.reden && o.reden !== 'ongewijzigd' ? `<div class="inz-uitleg">Waarom: ${esc(o.reden)}</div>` : ''}
        ${bewijsLijst(o.bewijs)}
        <div class="inz-knoppen"><button class="inz-knop inz-klein" data-a="item-label" data-key="${esc(o.key)}" data-l="terecht">✓ Terecht</button>
          <button class="inz-knop inz-klein" data-a="item-label" data-key="${esc(o.key)}" data-l="vals">✗ Vals alarm</button></div></div></details>`;
  }
  async function tControle() {
    const d = await vraag('controle');
    if (d.fam) S.fam = Object.assign({}, S.fam, d.fam);
    const r = d.run || d.timer || {};
    const gr = d.graad || {}, totG = ['A', 'B', 'C', 'D'].reduce((s, g) => s + (gr[g] || 0), 0);
    const CF = (d.conflicten_lijst || []).filter((x) => x.status !== 'verdwenen');
    const openC = CF.filter((x) => x.status === 'open').length;
    const lab = d.labels || {};
    const tegel = (n, label, kl = '') => `<div class="inz-tegel inz-tegel-vast ${kl} ${n ? '' : 'inz-nul'}"><b>${getal(n)}</b><span>${esc(label)}</span></div>`;
    const claims = (d.claims || []).map((x) => `<tr><td>${esc(x.label)}</td><td>${getal(x.n)}</td><td>${getal(x.gem_vertrouwen, 1)}</td>
      <td>${x.verlaagd ? `<span style="color:var(--accent)">↓ ${x.verlaagd}</span> ` : ''}${x.verhoogd ? `<span style="color:var(--slecht)">↑ ${x.verhoogd}</span>` : ''}</td>
      <td>${x.hoog_ai ? `${x.hoog_zonder_bewijs} / ${x.hoog_ai}` : '–'}</td></tr>`).join('');
    const ord = d.oordelen || [];
    const bijgesteld = ord.filter((o) => o.sev_ai !== o.sev_nieuw), rest = ord.filter((o) => o.sev_ai === o.sev_nieuw);
    return `<div class="inz-raster">
      ${kaart('⚖️ Hoe betrouwbaar is het AI-oordeel?', `<div class="inz-tegels">${tegel(r.oordelen || ord.length, 'meldingen getoetst aan het bewijs')}
        ${tegel(d.verlaagd_nu, 'lager gezet: te weinig bewijs')}${tegel(d.verhoogd_nu, 'hoger gezet: sterk bewijs', d.verhoogd_nu ? 'inz-afwijk' : '')}
        ${tegel(d.hoog_zonder_bewijs, 'keer "hoog" zonder bewijs van de AI', d.hoog_zonder_bewijs ? 'inz-afwijk' : '')}
        ${tegel(CF.length, `tegenstrijdigheden${openC ? ` (${openC} open)` : ''}`, openC ? 'inz-afwijk' : '')}
        ${tegel((lab.eens || 0) + (lab.oneens || 0) ? Math.round(100 * (lab.eens || 0) / ((lab.eens || 0) + (lab.oneens || 0))) : 0, '% eens met jouw labels')}</div>
        <div class="inz-uitleg" style="margin-top:10px">Elke melding krijgt naast een <b>ernst</b> (hoe erg als het klopt) een <b>vertrouwen</b> (hoe goed het bewezen is, uit onafhankelijke bronnen).
        De ernst in het verslag wordt daaraan begrensd: "Ernst 9/10 · Vertrouwen 2/10" wordt dus geen alarm, "Ernst 7/10 · Vertrouwen 10/10" wel.</div>`)}
      ${kaart('Ernst tegenover vertrouwen', `${spreiding(d.punten)}<div class="inz-legende"><span><i style="background:var(--slecht)"></i>hoog in het verslag</span><span><i style="background:var(--let)"></i>midden</span>
        <span><i style="background:var(--accent)"></i>laag</span><span>◯ dikke rand = bijgesteld t.o.v. de AI</span></div>`, 's7')}
      ${kaart('Bewijsgraad', `${totG ? `<div class="inz-gbalk">${['A', 'B', 'C', 'D'].map((g) => gr[g] ? `<i class="inz-graad-${g}" style="width:${(100 * gr[g] / totG).toFixed(1)}%" title="${g}: ${gr[g]}">${g}</i>` : '').join('')}</div>` : ''}
        <ul class="inz-lijst inz-klein" style="list-style:none;padding:0;margin-top:10px">${['A', 'B', 'C', 'D'].map((g) => `<li>${graadChip(g)} <b>${getal(gr[g] || 0)}</b> — ${esc(GRAAD[g])}</li>`).join('')}</ul>
        <h4>Verloop (30 dagen)</h4>${duoStaaf(d.reeks)}<div class="inz-legende"><span><i style="background:var(--accent)"></i>lager gezet</span><span><i style="background:var(--slecht)"></i>hoger gezet</span></div>`, 's5')}
      ${kaart(`⚡ Tegenstrijdigheden (${CF.length})`, CF.length ? CF.map(conflictBlok).join('') : leeg('Geen tegenstrijdige oordelen gevonden.'))}
      ${kaart(`Bijgestelde oordelen (${bijgesteld.length})`, bijgesteld.length ? bijgesteld.map(oordeelRij).join('') : leeg('De AI en het bewijs waren het overal eens.'), 's7')}
      ${kaart('Per soort melding', claims ? tabel(['Soort', 'Aantal', 'Gem. vertrouwen', 'Bijgesteld', 'Hoog zonder bewijs'], claims) : leeg('Nog geen oordelen.'), 's5')}
      ${rest.length ? kaart(`Ongewijzigde oordelen (${rest.length})`, `<details><summary>Tonen</summary>${rest.map(oordeelRij).join('')}</details>`) : ''}
      ${(lab.voorbeelden || []).length ? kaart('Waar jouw labels anders zijn', `<ul class="inz-lijst inz-klein">${lab.voorbeelden.map((v) => `<li><code>${esc(v.key)}</code>: jij ${esc(v.label)}, AI ${esc(v.sev_ai)} → ${esc(v.sev_nieuw)}</li>`).join('')}</ul>`) : ''}</div>`;
  }

  // ------------------------------------------------------------------ v3: maandrapport
  const EVNAAM = { app_nieuw: 'nieuwe apps', detectie: 'patroon-detecties', dev_land_nieuw: 'toestel naar een nieuw land', gedrag: 'gedragsveranderingen', land_nieuw: 'nieuwe landen',
    paar_nieuw: "nieuw verkeer tussen VLAN's", scan_intern: 'interne scans', herstart: 'herstarts', bloot: 'blootstelling gewijzigd', dns_ext: 'DNS buiten de firewall',
    geblokkeerd: 'eigen toestel geblokkeerd', vrijgegeven: 'vrijgeef-acties', vrijgeven_mislukt: 'vrijgeven mislukt' };
  async function tMaand() {
    const d = await vraag('maand' + (S.maand ? '?m=' + encodeURIComponent(S.maand) : ''));
    const mn = (m) => { const [j, mm] = String(m).split('-').map(Number); return new Date(j, mm - 1, 15).toLocaleDateString('nl-BE', { month: 'long', year: 'numeric' }); };
    const keuze = (d.maanden || []).length > 1 ? `<div class="inz-sub">${d.maanden.map((m) => `<button class="inz-knop inz-klein" data-a="maand" data-m="${esc(m)}" aria-pressed="${d.maand === m}">${esc(mn(m))}</button>`).join('')}</div>` : '';
    const sc = d.score || {}, inc = d.incidenten || {};
    const delta = sc.gem != null && sc.vorige_gem != null ? Math.round((sc.gem - sc.vorige_gem) * 10) / 10 : null;
    const telLijst = (o, namen, ic) => Object.entries(o || {}).sort((a, b) => b[1] - a[1]).map(([k, v]) => {
      const nm = namen[k];
      return `<div class="inz-twee inz-klein"><span>${ic && ic[k] ? ic[k] + ' ' : ''}${esc(Array.isArray(nm) ? nm[0] : (nm || k))}</span><b>${getal(v)}</b></div>`;
    }).join('');
    return keuze + `<div class="inz-raster">
      ${kaart(`📅 ${esc(mn(d.maand))}${d.live ? ' ' + chip('loopt nog', 'inz-e-laag') : ''}`, `<div style="font-size:15px">${esc(d.samenvatting || '')}</div>`)}
      ${kaart('Netwerkscore', `<div class="inz-score"><div><div class="inz-groot" style="color:${scoreKleur(sc.gem)}">${sc.gem != null ? getal(sc.gem, 1) : '–'}</div><div class="inz-zacht inz-klein">gemiddeld</div></div>
        <div class="inz-groei inz-klein"><div>laagste ${sc.min ?? '–'} · hoogste ${sc.max ?? '–'}</div>${delta != null ? `<div style="color:${delta >= 0 ? 'var(--ok)' : 'var(--slecht)'}">${delta >= 0 ? '▲ +' : '▼ '}${getal(delta, 1)} t.o.v. vorige maand</div>` : ''}
        <div style="margin-top:6px">${spark((sc.reeks || []).map((x) => x[1]), 160, 30, scoreKleur(sc.gem), true)}</div></div></div>`, 's4')}
      ${kaart(`Incidenten (${getal(inc.n || 0)})`, `${(inc.top || []).length ? inc.top.map((i) => `<div class="inz-rij inz-klik" data-a="incident" data-id="${esc(i.id)}"><span class="inz-prio" style="background:${prioKleur(i.prio)};min-width:34px;height:34px;font-size:14px">${getal(i.prio, i.prio >= 10 ? 0 : 1)}</span>
        <div class="inz-groei"><div class="inz-ellips"><b>${esc(i.titel)}</b></div><div class="inz-zacht inz-klein">${tijd(i.eerst)} → ${tijd(i.laatst)} ${statusChip(i.status, i.label)}</div></div></div>`).join('') : leeg('Geen incidenten deze maand.')}
        ${(inc.vals || inc.terecht) ? `<div class="inz-uitleg">Door jou beoordeeld: ${getal(inc.terecht || 0)} terecht, ${getal(inc.vals || 0)} vals alarm.</div>` : ''}`, 's8')}
      ${kaart('🧩 Oorzaken', (d.oorzaken || []).length ? d.oorzaken.map((o) => `<div class="inz-rij inz-klein"><div class="inz-groei"><b>${esc(o.label)}</b><div class="inz-zacht">${getal(o.n)} meldingen · sinds ${tijd(o.eerst)}</div></div>${chip(o.status)}</div>`).join('') : leeg('Geen storingen met meerdere gevolgen.'), 's6')}
      ${kaart('🎯 Hoogste risico', (d.toestellen || []).length ? d.toestellen.map((t) => `<div class="inz-rij inz-klik" data-a="toestel" data-ip="${esc(t.dev)}"><div class="inz-groei"><b>${esc(t.naam)}</b>
        <div class="inz-zacht inz-klein">gemiddeld ${getal(t.gem, 0)}</div></div><div style="width:90px">${balk(t.max, t.max >= 60 ? 'var(--slecht)' : t.max >= 30 ? 'var(--let)' : 'var(--accent)')}</div><span class="inz-num">${getal(t.max)}</span></div>`).join('') : leeg('Geen toestellen met risicopunten.'), 's6')}
      ${kaart('🧬 Patronen en gebeurtenissen', `${telLijst(d.detecties, DETNAAM, DETICOON) || '<div class="inz-zacht inz-klein">Geen patroon-detecties.</div>'}<h4>Gebeurtenissen</h4>${telLijst(d.gebeurtenissen, EVNAAM) || '<div class="inz-zacht inz-klein">Geen.</div>'}`, 's6')}
      ${kaart('🆕 Nieuw deze maand', `<div class="inz-twee inz-klein"><span>Nieuwe domeinen</span><b>${getal(d.nieuwe_domeinen || 0)}</b><span>Nieuwe toepassingen</span><b>${getal(d.nieuwe_apps || 0)}</b>
        <span>Nieuwe landen</span><b>${(d.nieuwe_landen || []).length ? d.nieuwe_landen.map((l) => `<span title="${esc(l.naam)}">${l.vlag}</span>`).join(' ') : '0'}</b><span>Herstarts</span><b>${getal((d.herstarts || []).length)}</b></div>
        <h4>AI-controle</h4><div class="inz-twee inz-klein"><span>Oordelen lager gezet</span><b>${getal((d.aanpassingen || {}).verlaagd || 0)}</b><span>Oordelen hoger gezet</span><b>${getal((d.aanpassingen || {}).verhoogd || 0)}</b>
        <span>Tegenstrijdigheden</span><b>${getal(d.conflicten || 0)}</b><span>Meldingen naar je telefoon</span><b>${getal(d.meldingen || 0)}</b></div>`, 's6')}</div>
      <p class="inz-uitleg">Op de 1e van elke maand wordt de vorige maand vastgelegd; de lopende maand is altijd live.</p>`;
  }

  // ------------------------------------------------------------------ v3: geblokkeerde eigen toestellen
  const TOESTAND = { volledig: ['geblokkeerd', 'inz-e-hoog'], mogelijk: ['mogelijk geblokkeerd', 'inz-e-mid'], gedeeltelijk: ['gedeeltelijk tegengehouden', 'inz-e-laag'],
    vrij: ['niet geblokkeerd', 'inz-e-ok'] };
  const ADVIES = { vrijgeven: ['✅', 'Waarschijnlijk onterecht — vrijgeven'], laten: ['⛔', 'Terecht geblokkeerd — laten staan'],
    nakijken: ['🔍', 'Nakijken voor je vrijgeeft'], beleid: ['ℹ️', 'Eigen beleid'] };
  const BEREIK = { alles: ['blokkeert alles', 'inz-e-hoog'], deel: ['blokkeert een deel', 'inz-e-laag'], onzeker: ['onzeker', 'inz-e-mid'] };
  const KNOPACTIE = new Set(['tabel_vrij', 'crowdsec_vrij', 'maltrail_toestel', 'maltrail_uitzondering', 'regel_uit', 'regel_uitzondering']);
  const ACTIENAAM = { alles_vrij: 'vrijgegeven', tabel_vrij: 'uit de tabel gehaald', crowdsec_vrij: 'CrowdSec-ban opgeheven', maltrail_toestel: 'uitgezonderd in Maltrail',
    maltrail_toestel_weg: 'uitzondering in Maltrail weggehaald', maltrail_uitzondering: 'bestemming uitgezonderd in Maltrail', regel_uit: 'regel uitgeschakeld',
    regel_uitzondering: 'uitzonderingsregel gemaakt', ai_uitzondering: 'vrijgegeven voor het AI-verslag', ai_uitzondering_weg: 'vrijgave ingetrokken',
    vrijhouden: 'opnieuw uit BlocklistMaltrail gehaald' };
  const ipId = (ip) => String(ip).replace(/[^0-9a-f]/gi, '-');
  function fixHtml(x, f, attrs, acties) {
    const code = (t) => `<code class="inz-api">${esc(t)}</code>`;
    if (KNOPACTIE.has(f.actie)) {
      const api = f.api || f.cli ? `<details class="inz-api-det"><summary class="inz-klein inz-zacht">${f.api ? 'API-oproep' : 'Opdracht'}${f.api && f.cli ? ' en opdracht' : ''}</summary>${f.api ? code(f.api) : ''}${f.cli ? code(f.cli) : ''}</details>` : '';
      return `<div class="inz-fix"><button class="inz-knop inz-klein" data-a="blok" data-ip="${esc(x.ip)}" ${attrs} ${acties ? '' : 'disabled title="Knoppen staan uit (V3_ACTIES=0)"'}>${esc(f.label)}</button>
        <div class="inz-fix-tekst">${f.let_op ? `<div class="inz-uitleg" style="margin:0">${esc(f.let_op)}</div>` : ''}${api}</div></div>`;
    }
    if (f.actie === 'v1_quarantaine') {
      return `<div class="inz-fix"><button class="inz-knop inz-klein" data-a="v1-quarantaine">${esc(f.label)}</button>
        <div class="inz-fix-tekst">${f.let_op ? `<div class="inz-uitleg" style="margin:0">${esc(f.let_op)}</div>` : ''}</div></div>`;
    }
    return `<details class="inz-fix-adv"><summary><span class="inz-klein"><b>${esc(f.label)}</b></span></summary><div style="padding:4px 0 2px 18px">
      ${(f.stappen || []).length ? `<ol class="inz-stappen" style="padding:0;margin:6px 0;list-style:none">${f.stappen.map((t) => `<li class="inz-stap inz-klein">${esc(t)}</li>`).join('')}</ol>` : ''}
      ${f.api ? `<div class="inz-klein inz-zacht">API-oproep:</div>${code(f.api)}` : ''}${f.cli ? `<div class="inz-klein inz-zacht">Opdracht:</div>${code(f.cli)}` : ''}</div></details>`;
  }
  function deelHtml(x, acties) {
    return (x.gedeeltelijk || []).map((g, gi) => `<div class="inz-mech"><h4><span>${esc(g.icoon || '🧱')}</span> ${esc(g.label)} ${g.n ? chip(getal(g.n) + '× in 24 u') : ''}</h4>
      <ul class="inz-lijst inz-klein">${(g.waarom || []).map((w) => `<li>${esc(w)}</li>`).join('')}</ul>
      ${(g.fix || []).map((f, fi) => fixHtml(x, f, `data-g="${gi}" data-f="${fi}"`, acties)).join('')}</div>`).join('');
  }
  function blokKaart(x, d) {
    const [tl, tk] = TOESTAND[x.toestand] || [x.toestand, ''];
    const [ai, at] = ADVIES[x.advies] || ['🔍', x.advies];
    const acties = d.acties !== false;
    const M = x.mechanismen || [];
    const mech = M.map((m, mi) => `<div class="inz-mech"><h4><span>${esc(m.icoon || '🚫')}</span> ${esc(m.label)} ${m.tabel ? `<code>${esc(m.tabel)}</code>` : ''}
        ${m.bereik ? chip(...(BEREIK[m.bereik] || [m.bereik, ''])) : ''}${m.sinds ? `<span class="inz-zacht inz-klein">${m.tabel ? 'gezien sinds' : 'sinds'} ${tijd(m.sinds)}</span>` : ''}</h4>
      <div class="inz-zacht inz-klein">Waarom:</div><ul class="inz-lijst inz-klein">${(m.waarom || []).map((w) => `<li>${esc(w)}</li>`).join('')}</ul>
      ${(m.fix || []).length ? `<div class="inz-zacht inz-klein" style="margin-top:6px">Oplossen:</div>${m.fix.map((f, fi) => fixHtml(x, f, `data-m="${mi}" data-f="${fi}"`, acties)).join('')}` : ''}</div>`).join('');
    const G = x.gedeeltelijk || [];
    const delen = G.length ? `<details ${M.length ? '' : 'open'}><summary><b>Gedeeltelijk tegengehouden (${G.length})</b> <span class="inz-zacht inz-klein">${esc(G.slice(0, 3).map((g) => g.label).join(' · '))}</span></summary>${deelHtml(x, acties)}</details>` : '';
    const mt = x.maltrail || [];
    const mtHtml = mt.length ? `<details><summary><b>🧿 Maltrail-meldingen vandaag (${mt.length})</b></summary>${tabel(['Tijd', 'Bestemming', 'Trail', 'Wat', ''], mt.map((e) =>
      `<tr><td class="inz-klein">${tijd(e.laatst)}</td><td class="inz-klein"><code>${esc(e.dst)}:${esc(e.dport)}</code> ${esc(e.proto)}</td><td style="overflow-wrap:anywhere"><code>${esc(e.trail)}</code></td>
      <td class="inz-klein">${esc(e.info)}${e.ref ? ' · ' + esc(e.ref) : ''}${e.n > 1 ? ' · ' + getal(e.n) + '×' : ''}</td><td>${e.f2b ? chip('→ blocklist', 'inz-e-hoog') : ''}</td></tr>`).join(''))}</details>` : '';
    const vrij = x.vrijgegeven;
    const kn = [];
    if (x.kan_alles_vrij) {
      kn.push(`<button class="inz-knop ${x.advies === 'laten' ? 'inz-gevaar' : x.advies === 'vrijgeven' ? 'inz-ok' : ''}" data-a="blok" data-ip="${esc(x.ip)}" data-actie="alles_vrij" ${acties ? '' : 'disabled title="Knoppen staan uit (V3_ACTIES=0)"'}
        title="Uit alle blokkeerlijsten halen die een knop hebben, en het AI-verslag zeggen dat je dit toestel vrijgaf">🔓 ${x.advies === 'laten' ? 'Toch vrijgeven…' : 'Vrijgeven'}</button>`);
    }
    if (vrij) kn.push(`<button class="inz-knop inz-klein" data-a="blok" data-ip="${esc(x.ip)}" data-actie="ai_uitzondering_weg" ${acties ? '' : 'disabled'}>Vrijgave intrekken</button>`);
    else if (M.length) {
      kn.push(`<button class="inz-knop inz-klein" data-a="blok" data-ip="${esc(x.ip)}" data-actie="ai_uitzondering" ${acties ? '' : 'disabled'}
        title="Het AI-verslag krijgt 30 dagen mee dat jij dit toestel vrijgaf (geen nieuwe ban of quarantaine zonder nieuw, sterk bewijs)">🤖 Niet opnieuw laten blokkeren</button>`);
    }
    kn.push(`<button class="inz-knop inz-klein" data-a="blok-live" data-ip="${esc(x.ip)}" title="Nu aan de firewall vragen in welke tabellen dit adres zit">🔎 Nu nakijken</button>`);
    kn.push(`<button class="inz-knop inz-klein" data-a="toestel" data-ip="${esc(x.ip)}">Toestel →</button>`);
    return `<section class="inz-kaart inz-blok t-${esc(x.toestand)}" id="inz-blok-${ipId(x.ip)}">
      <div class="inz-kopregel" style="margin-bottom:4px;flex-wrap:nowrap"><span style="font-size:22px">${knoopIcoon({ soort: 'toestel', label: x.naam || '', sub: '' })}</span>
        <div class="inz-groei" style="min-width:0"><div class="inz-ellips"><b style="font-size:16px">${esc(x.naam)}</b> <span class="inz-zacht">${esc(x.ip)}</span></div>
        <div class="inz-regel inz-klein">${chip(tl, tk)}${x.sinds ? `<span class="inz-zacht">sinds ${tijd(x.sinds)}</span>` : ''}${x.p2p ? chip('P2P') : ''}
          ${vrij ? chip('vrijgegeven ' + tijd(vrij.ts), 'inz-e-ok') : ''}${M.map((m) => chip((m.icoon || '') + ' ' + m.label)).join('')}</div></div></div>
      <div class="inz-advies a-${esc(x.advies)}"><b class="kop">${ai} ${esc(at)}</b><div>${esc(x.advies_tekst)}</div>
        ${x.verhaal ? `<blockquote class="inz-verhaal" style="margin:8px 0 2px">${esc(x.verhaal)}</blockquote><div class="inz-zacht inz-klein">Uitleg door de AI, nagekeken: noemt alleen adressen uit de feiten.</div>` : ''}
        <div class="inz-klein" style="margin-top:6px">Bewijs voor een besmetting: ${evKort(x.bewijs_kort) || '<span class="inz-zacht">geen</span>'} → vertrouwen dat het toestel besmet is <b>${getal(x.vertrouwen, 0)}/10</b></div>
        ${x.incident ? `<div class="inz-klein" style="margin-top:4px">🚨 <a class="inz-link" data-a="incident" data-id="${esc(x.incident.id)}">${esc(x.incident.titel)}</a> · prioriteit ${getal(x.incident.prio, 1)}</div>` : ''}
        <div class="inz-knoppen">${kn.join('')}</div></div>
      <div id="inz-live-${ipId(x.ip)}"></div>
      ${mech}${delen}${mtHtml}
      ${(x.info || []).length ? `<div class="inz-uitleg" style="margin-top:6px">${x.info.map((t) => 'ⓘ ' + esc(t)).join('<br>')}</div>` : ''}
      <details><summary class="inz-klein">Bewijs over het toestel (${(x.bewijs || []).length})</summary>${bewijsLijst(x.bewijs)}</details></section>`;
  }
  async function tBlokkades() {
    const d = await vraag('blokkades');
    if (d.fam) S.fam = Object.assign({}, S.fam, d.fam);
    const L = d.toestellen || [];
    S.blokData = Object.fromEntries(L.map((x) => [x.ip, x]));
    const vol = L.filter((x) => (x.mechanismen || []).length);
    const deel = L.filter((x) => !(x.mechanismen || []).length);
    const t = d.tel || {}, B = d.bronnen || {};
    const r = S.blokMelding;
    const res = r ? `<div class="inz-resultaat ${r.ok ? 'ok' : 'fout'}" role="status"><b>${r.ok ? '✅' : r.geweigerd ? '✋' : '⚠️'} ${esc(r.naam || r.ip)}: ${esc(r.tekst || '')}</b>
      ${(r.stappen || []).length > 1 ? `<ul class="inz-lijst inz-klein">${r.stappen.map((x) => `<li>${x.ok ? '✓' : '✗'} ${esc(ACTIENAAM[x.actie] || x.actie)}${x.doel ? ' ' + esc(x.doel) : ''}: ${esc(x.melding)}</li>`).join('')}</ul>` : ''}
      ${r.api ? `<code class="inz-api inz-zacht">${esc(r.api)}</code>` : ''}</div>` : '';
    const bron = (k, naam) => {
      const b = B[k] || { nooit: true };
      return `<span title="${esc(b.fout || b.tip || (b.ok ? 'werkt' : 'nog niet gelezen'))}"><i class="inz-stip" style="background:${bronKleur(b)};margin:0 5px -1px 0"></i>${esc(naam)}${b.fout ? ' ⚠️' : ''}</span>`;
    };
    const fouten = ['pftabel', 'maltrail', 'crowdsec'].map((k) => [k, B[k]]).filter(([, b]) => b && !b.ok && !b.nooit && (b.fout || b.tip));
    const tegel = (n, label, kl = '') => `<div class="inz-tegel inz-tegel-vast ${kl} ${n ? '' : 'inz-nul'}"><b>${getal(n)}</b><span>${esc(label)}</span></div>`;
    const kop = kaart('🚫 Geblokkeerde eigen toestellen', `<div class="inz-tegels">${tegel(t.volledig, 'volledig geblokkeerd', t.volledig ? 'inz-afwijk' : '')}
        ${tegel(t.mogelijk, 'mogelijk geblokkeerd')}${tegel(t.onterecht, 'waarschijnlijk onterecht (vals alarm)', t.onterecht ? 'inz-afwijk' : '')}${tegel(t.gedeeltelijk, 'gedeeltelijk tegengehouden')}</div>
      <div class="inz-uitleg" style="margin-top:10px">Wie blokkeert, waarom, en is dat terecht? Het advies komt uit het bewijs over het toestel zelf (abuse.ch, Zenarmor, DNS, gedrag, P2P, Maltrail-malware,
        incidenten) — de blokkade zelf telt nooit als bewijs. Elke knop toont eerst wat hij doet en welke API-oproep; alles komt in de geschiedenis hieronder.</div>
      ${fouten.length ? `<div class="inz-fout inz-klein" style="margin-top:8px">${fouten.map(([k, b]) => `<div><b>${esc(BRONNAAM[k] || k)}</b>: ${esc(b.fout || '')}${b.tip ? ` — ${esc(b.tip)}` : ''}</div>`).join('')}</div>` : ''}
      ${d.acties === false ? '<div class="inz-uitleg" style="color:var(--let)">Knoppen staan uit (V3_ACTIES=0 in /etc/aiverslag.env): je ziet wel waarom en welke API-oproep het zou zijn.</div>' : ''}
      <div class="inz-voet inz-bronnen">${bron('pftabel', 'pf-tabellen')}${bron('maltrail', 'Maltrail')}${bron('crowdsec', 'CrowdSec')}
        <span>${getal((d.tabellen || []).length)} blokkeerlijsten nagekeken${B.pftabel && B.pftabel.ts ? ', ' + geleden(B.pftabel.ts) : ''}</span>
        <span>regels: ${d.regels && d.regels.bron === 'api' ? 'live via de API' : d.regels && d.regels.bron === 'config' ? 'uit de config-kopie' : 'onbekend'}</span>
        <span>schrijven met ${d.schrijfsleutel ? esc(d.schrijfsleutel) : '— (geen API-sleutel)'}</span></div>`);
    const deelKaart = deel.length ? kaart(`🧱 Gedeeltelijk tegengehouden — je eigen beleid (${deel.length})`, `<div class="inz-uitleg" style="margin-bottom:6px">Deze toestellen werken, maar je
        firewallregels houden een deel van hun verkeer tegen (24 uur). Meestal is dat bewust, bv. IoT zonder toegang tot je LAN.</div>` +
      deel.map((x) => `<details id="inz-blok-${ipId(x.ip)}"><summary><span class="inz-groei" style="min-width:0"><b>${esc(x.naam)}</b> <span class="inz-zacht">${esc(x.ip)}</span>
        ${chip(getal((x.gedeeltelijk || []).reduce((a, g) => a + (g.n || 0), 0)) + '×')} <span class="inz-zacht inz-klein">${esc((x.gedeeltelijk || []).slice(0, 2).map((g) => g.label).join(' · '))}</span></span></summary>
        ${deelHtml(x, d.acties !== false)}<div class="inz-knoppen"><button class="inz-knop inz-klein" data-a="toestel" data-ip="${esc(x.ip)}">Toestel →</button></div></details>`).join('')) : '';
    const Gs = d.geschiedenis || [];
    const gesch = kaart(`📜 Geschiedenis (${Gs.length})`, Gs.length ? `<div class="inz-scroll">${Gs.map((g) => `<div class="inz-rij inz-klein" style="align-items:flex-start">
        <span class="inz-zacht" style="min-width:84px">${tijd(g.ts)}</span><span>${g.ok ? '✅' : '⚠️'}</span><div class="inz-groei" style="min-width:0">
        <b>${esc((S.blokData[g.ip] || {}).naam || g.ip)}</b> — ${esc(ACTIENAAM[g.actie] || g.actie)}${g.doel ? ` <code>${esc(String(g.doel).slice(0, 60))}</code>` : ''}
        <div class="inz-uitleg">${esc(g.resultaat || '')}</div>${g.api ? `<code class="inz-api inz-zacht">${esc(g.api)}</code>` : ''}</div></div>`).join('')}</div>`
      : leeg('Nog niets vrijgegeven of aangepast.'), 's6');
    const uitleg = kaart('Hoe werkt het?', `<ul class="inz-lijst inz-klein">
        <li><b>pf-tabellen</b> (elke 10 min): in welke blokkeerlijst staat een eigen toestel — BlocklistMaltrail, crowdsec_blacklists, AI_Quarantaine, sshlockout, virusprot of een eigen lijst — en welke regel die lijst gebruikt.</li>
        <li><b>Maltrail</b>: de meldingen zelf (bestemming, trail, bron). Maltrail zet de bron van elke reputatie-melding tot middernacht op BlocklistMaltrail, ook een eigen toestel.</li>
        <li><b>CrowdSec</b>: actieve beslissingen op je eigen netwerk, ook de bans die het AI-verslag zelf zette.</li>
        <li><b>Vrijgeven</b> haalt het adres uit de tabel of heft de beslissing op, en zegt het AI-verslag 30 dagen het toestel niet opnieuw te blokkeren zonder nieuw, sterk bewijs.
          Zet Maltrail het terug, dan haalt Inzicht het er elke minuut weer uit tot de oorzaak weg is (vrijhouden).</li></ul>
      <div class="inz-uitleg">Rechten van de API-gebruiker: <b>Diagnostics: PF Table IP addresses</b> (lezen en uit een tabel halen), <b>CrowdSec</b>, <b>Services: Maltrail</b>,
        <b>Firewall: Rules [new]</b> (regels lezen). Een aparte sleutel om te schrijven kan met OPN_KEY_RW/OPN_SECRET_RW. Regels aanpassen of maken met een knop alleen met
        V3_REGELS=1 ${d.regels_knop ? chip('staat aan', 'inz-e-mid') : chip('staat uit')}.</div>`, 's6');
    return res + `<div class="inz-raster">${kop}${vol.length ? vol.map((x) => blokKaart(x, d)).join('') : kaart('', leeg('✅ Geen enkel eigen toestel is geblokkeerd.'))}
      ${deelKaart}${gesch}${uitleg}</div>`;
  }
  async function blokActie(el) {
    const ip = el.dataset.ip, x = S.blokData[ip] || { ip, naam: ip, mechanismen: [], gedeeltelijk: [] };
    let f;
    if (el.dataset.actie) f = { actie: el.dataset.actie, doel: '' };
    else if (el.dataset.g !== undefined) f = ((x.gedeeltelijk || [])[+el.dataset.g] || {}).fix[+el.dataset.f];
    else f = ((x.mechanismen || [])[+el.dataset.m] || {}).fix[+el.dataset.f];
    if (!f) return;
    const wie = `<b>${esc(x.naam || ip)}</b> (${esc(ip)})`;
    let titel, tekst, ja;
    if (f.actie === 'alles_vrij') {
      const wat = [];
      (x.mechanismen || []).forEach((m) => (m.fix || []).forEach((g) => {
        if (g.actie === 'tabel_vrij' && !m.v1) wat.push(`uit <code>${esc(g.doel)}</code> halen`);
        if (g.actie === 'crowdsec_vrij') wat.push('de CrowdSec-ban opheffen');
      }));
      titel = `${x.naam || ip} vrijgeven?`;
      ja = 'Vrijgeven';
      tekst = `<p>${wie}: ${[...new Set(wat)].join(', ') || 'alle blokkades met een knop opheffen'}.</p><p class="inz-uitleg">Het AI-verslag krijgt 30 dagen mee dat jij dit toestel vrijgaf.
        ${(x.mechanismen || []).some((m) => m.soort === 'maltrail') ? 'Maltrail zet het toestel tot middernacht terug op zijn lijst: Inzicht haalt het er dan elke minuut weer uit. Blijvend: zie "Oplossen" bij Maltrail.' : ''}
        ${(x.mechanismen || []).some((m) => m.v1) ? 'De quarantaine van het verslag geef je vrij in 🚧 Quarantaine.' : ''}</p>`;
    } else if (f.actie === 'ai_uitzondering') {
      titel = 'Niet opnieuw laten blokkeren?'; ja = 'Bewaren';
      tekst = `<p>${wie}: het AI-verslag krijgt 30 dagen mee dat jij dit toestel vrijgaf. Het stelt dan geen ban of quarantaine meer voor zonder nieuw, sterk bewijs.</p>`;
    } else if (f.actie === 'ai_uitzondering_weg') {
      titel = 'Vrijgave intrekken?'; ja = 'Intrekken';
      tekst = `<p>${wie} wordt weer gewoon beoordeeld (en niet meer uit BlocklistMaltrail gehouden).</p>`;
    } else {
      titel = f.label || 'Uitvoeren?'; ja = 'Uitvoeren';
      tekst = `<p>${esc(f.label)} voor ${wie}.</p>${f.let_op ? `<p class="inz-uitleg">${esc(f.let_op)}</p>` : ''}${f.api ? `<div class="inz-klein inz-zacht">API-oproep:</div><code class="inz-api">${esc(f.api)}</code>` : ''}`;
    }
    if (x.advies === 'laten' && f.actie !== 'ai_uitzondering_weg') tekst += `<p class="inz-uitleg" style="color:var(--slecht)">⛔ ${esc(x.advies_tekst)}</p>`;
    if (!await bevestig(titel, tekst, ja, x.advies === 'laten')) return;
    el.disabled = true;
    try {
      let r = await post('blokkade/actie', { ip, actie: f.actie, doel: f.doel || '' });
      if (r.bevestigen) {
        if (!await bevestig('Het bewijs zegt: terecht geblokkeerd', `<p>${esc(r.melding)}</p>`, 'Toch uitvoeren', true)) return;
        r = await post('blokkade/actie', { ip, actie: f.actie, doel: f.doel || '', forceer: true });
      }
      S.blokMelding = { ok: !!r.ok, tekst: r.melding, stappen: r.stappen || [], api: r.api || '', ip, naam: x.naam || ip, geweigerd: !!r.geweigerd };
      toon(r.ok ? '✓ Gedaan' : '⚠️ Niet gelukt — zie bovenaan');
      S.blokFocus = null;
      await teken();
    } finally { el.disabled = false; }
  }
  async function blokLive(el) {
    const ip = el.dataset.ip, vak = inhoud.querySelector('#inz-live-' + ipId(ip));
    if (vak) vak.innerHTML = '<div class="inz-laden" style="padding:6px 0">Firewall bevragen…</div>';
    const r = await vraag('blokkade?ip=' + encodeURIComponent(ip) + '&live=1');
    if (!vak) return;
    vak.innerHTML = r.live ? `<div class="inz-uitleg">Nu (live) in de firewall: ${r.live.length ? r.live.map((x) => chip(x.tabel, x.blok ? 'inz-e-hoog' : '')).join(' ') +
      ' <span class="inz-zacht">(rood = blokkeerlijst)</span>' : '<b>in geen enkele pf-tabel</b>'}${r.blokkade ? '' : ' — volgens Inzicht is het toestel niet (meer) geblokkeerd.'}</div>`
      : `<div class="inz-fout inz-klein">Live nakijken lukte niet: ${esc(r.live_fout || '?')}</div>`;
  }

  // ------------------------------------------------------------------ v4: 🛰️ dreigingsinformatie (ext39)
  const V4BRON = { arp: 'ARP-tabel', syslog: 'Systeemlog (ARP-meldingen)', firmware: 'Firmware (versie, updates)', audit: 'pkg audit (\'s nachts)',
    mail: 'SPF/DMARC van je domein', lookalike: 'Lookalike-domeinen' };
  const feedChip = (f) => !f.aan ? chip('uit') : f.nooit ? chip('nog niet') : f.ok && !f.oud ? chip('actueel', 'inz-e-ok') : f.oud ? chip('verouderd', 'inz-e-mid') : chip('fout', 'inz-e-hoog');
  function cveRij(x) {
    return `<div class="inz-rij"><div class="inz-groei"><div><b>${esc(x.id)}</b> ${x.kev ? chip('CISA KEV', 'inz-e-hoog') : ''}${x.ransomware ? chip('ransomware', 'inz-e-hoog') : ''}
      ${x.exploit ? chip('publieke exploit', 'inz-e-mid') : ''}${x.epss != null ? chip('EPSS ' + getal(100 * x.epss, 1) + ' %', x.epss >= 0.3 ? 'inz-e-mid' : '') : ''}</div>
      ${x.vendor ? `<div class="inz-zacht inz-klein">${esc(x.vendor)} ${esc(x.product || '')}</div>` : ''}${x.naam ? `<div class="inz-uitleg">${esc(x.naam)}</div>` : ''}</div></div>`;
  }
  function v4Resultaat(r) {
    if (!r) return '';
    const lijsten = (r.lijsten || []).length ? `<ul class="inz-lijst">${r.lijsten.map((l) => `<li><b>${esc(l.label)}</b> <span class="inz-zacht">(${esc(l.cat)})</span></li>`).join('')}</ul>`
      : `<div class="inz-uitleg" style="color:var(--ok)">Op geen enkele dreigingslijst.</div>`;
    if (r.soort === 'cve') return cveRij(Object.assign({ id: r.q.toUpperCase() }, r.cve || {})) + `<div class="inz-uitleg">${esc(r.uitleg)}</div>`;
    if (r.soort === 'ip' && r.intern) return `<div class="inz-rij inz-klik" data-a="toestel" data-ip="${esc(r.q)}"><div class="inz-groei"><b>${esc(r.naam || r.q)}</b>
      <div class="inz-zacht inz-klein">${esc(r.q)}${r.vendor ? ' · ' + esc(r.vendor) : ''}${r.risico ? ' · risicoscore ' + getal(r.risico.score) : ''}</div></div><span>→</span></div>`;
    if (r.soort === 'ip') return `<div><b>${esc(r.q)}</b> ${r.vlag || ''} <span class="inz-zacht">${esc(r.land_naam || '')}${r.asn ? ' · AS' + esc(r.asn) + ' ' + esc(r.asn_naam || '') : ''}</span></div>` + lijsten;
    const g = r.gezien;
    return `<div><b>${esc(r.domein)}</b></div>${lijsten}${r.merk ? `<div class="inz-fout inz-klein">Doet zich voor als ${esc(r.merk[0])} (${esc(r.merk[1])}).</div>` : ''}
      ${g ? `<div class="inz-uitleg">In je netwerk: ${getal(g.n)}× opgevraagd (${tijd(g.eerst)} → ${tijd(g.laatst)})${g.blok ? `, ${getal(g.blok)}× geblokkeerd` : ''}${(g.toestellen || []).length ? ' door ' + esc(g.toestellen.join(', ')) : ''}.</div>` : '<div class="inz-uitleg">Nog nooit opgevraagd in je netwerk.</div>'}
      ${(r.datalek || []).length ? `<div class="inz-uitleg">💧 Datalek: ${r.datalek.map((b) => `<b>${esc(b.titel)}</b> (${esc(b.datum)}: ${esc((b.klassen || []).join(', '))})`).join('; ')}</div>` : ''}`;
  }
  async function v4Zoek() {
    const inp = inhoud.querySelector('#inz-v4-q');
    const vak = inhoud.querySelector('#inz-v4-res');
    if (!inp || !vak) return;
    const q = inp.value.trim();
    if (!q) return;
    vak.innerHTML = '<div class="inz-laden">Opzoeken…</div>';
    try { vak.innerHTML = v4Resultaat(await vraag('opzoeken?q=' + encodeURIComponent(q))); } catch (e) { vak.innerHTML = `<div class="inz-fout">${esc(e.message || e)}</div>`; }
  }
  async function tDreiging() {
    const d = await vraag('dreiging');
    Object.assign(S.fam, d.fam || {});
    const ic = Object.assign({}, DETICOON);
    const I = d.intel || { feeds: [], tellers: {} };
    const b = d.briefing || {};
    const briefKaart = kaart('📰 Dreigingsbriefing' + (b.dag ? ' · ' + esc(dagNaam(b.dag)) : ''), ((b.samenvatting || (b.punten || []).length) ?
      `${b.samenvatting ? `<p class="inz-uitleg" style="margin:0 0 8px"><b>${esc(b.samenvatting)}</b></p>` : ''}${(b.punten || []).map((p) => `<div class="inz-rij" style="align-items:flex-start">
        ${chip(p.ernst, ernstKlas(p.ernst))}<div class="inz-groei"><b>${esc(p.titel)}</b><div class="inz-uitleg">${esc(p.tekst)}</div>
        ${p.actie ? `<div class="inz-oplossing">${esc(p.actie)}</div>` : ''}</div></div>`).join('')}
        <div class="inz-zacht inz-klein" style="margin-top:6px">${b.ai ? `Geschreven door de AI uit ${getal(b.feiten)} feiten en gecontroleerd op verzonnen CVE's, domeinen en IP-adressen` +
          ((b.geweigerd || []).length ? ` (${getal(b.geweigerd.length)} punt(en) geweigerd)` : '') + '.' : 'Samengesteld zonder AI.'}</div>`
      : leeg(b.fout ? 'De briefing mislukte: ' + b.fout : 'Nog geen briefing vandaag (elke ochtend na 7 u, als de AI vrij is).')) +
      `<div class="inz-knoppen" style="margin-top:8px"><button class="inz-knop inz-klein" data-a="v4-briefing">🔄 Briefing nu maken</button></div>`, 's7');
    const zoekKaart = kaart('🔎 Opzoeken', `<div class="inz-uitleg" style="margin:0 0 8px">Een IP-adres, domein of CVE: staat het op een lijst, werd het in je netwerk gebruikt, is het actief misbruikt?</div>
      <div style="display:flex;gap:6px"><input id="inz-v4-q" class="inz-veld" style="flex:1;min-width:0" placeholder="bv. 185.220.101.4, evil-login.top of CVE-2024-3400" autocomplete="off">
      <button class="inz-knop" data-a="v4-zoek">Zoek</button></div><div id="inz-v4-res" style="margin-top:8px"></div>`, 's5');
    const groepen = (d.groepen || []).map((g) => kaart(`${g.naam}${g.n_open ? ` (${g.n_open})` : ''}`,
      (g.detecties || []).length ? g.detecties.map((x) => detRij(x, ic)).join('') : leeg('Niets gevonden in 14 dagen.'), 's6')).join('');
    const feeds = (I.feeds || []).map((f) => `<tr><td><b>${esc(f.label)}</b>${f.sleutel ? `<div class="inz-zacht inz-klein">sleutel ${esc(f.sleutel)} niet ingesteld</div>` : ''}
      ${f.fout && !f.ok ? `<div class="inz-klein" style="color:var(--slecht)">${esc(f.fout.slice(0, 140))}</div>` : ''}</td><td>${feedChip(f)}</td>
      <td class="inz-num">${getal(f.n)}${f.nieuw ? ` <span class="inz-zacht">(+${getal(f.nieuw)})</span>` : ''}</td><td class="inz-klein">${f.gewijzigd ? geleden(f.gewijzigd) : '–'}</td></tr>`).join('');
    const bron4 = Object.entries(d.bronnen || {}).map(([k, x]) => `<tr><td>${esc(V4BRON[k] || k)}${x && x.fout ? `<div class="inz-klein" style="color:var(--slecht)">${esc(String(x.fout).slice(0, 140))}</div>` : ''}</td>
      <td>${!x || x.nooit ? chip('nog niet') : x.ok ? chip('werkt', 'inz-e-ok') : chip('fout', 'inz-e-hoog')}</td><td colspan="2" class="inz-klein">${x && x.ts ? geleden(x.ts) : ''}</td></tr>`).join('');
    const T = I.tellers || {};
    const bronKaart = kaart(`🔌 Dreigingsbronnen (${getal(I.ok)}/${getal(I.aan)} actueel)`, tabel(['Bron', 'Status', 'Items', 'Bijgewerkt'], feeds + bron4) +
      `<div class="inz-uitleg" style="margin-top:6px">${getal(T.kev)} actief misbruikte kwetsbaarheden (KEV) · ${getal(T.exploits)} CVE's met een publieke exploit ·
        ${getal(T.datalekken)} gekende datalekken · ${Object.entries(T.cat || {}).map(([k, n]) => getal(n) + ' ' + esc(k)).join(' · ')}</div>
      <div class="inz-knoppen" style="margin-top:8px"><button class="inz-knop inz-klein" data-a="v4-sync">⬇️ Nu bijwerken</button></div>`, 's7');
    const w = d.wan || {};
    const wanKaart = kaart('🌍 Je WAN-adres volgens Shodan', (w.cves || []).length ? `<div class="inz-uitleg" style="margin:0 0 6px">${esc(w.ip || '')} · poorten ${esc((w.poorten || []).join(', ') || '–')}.
      Shodan leidt CVE's af uit de softwareversie die je dienst toont; KEV en publieke exploits wegen het zwaarst.</div>${w.cves.slice(0, 12).map(cveRij).join('')}`
      : leeg(w.ip ? `Geen CVE's gemeld voor ${w.ip} (poorten: ${(w.poorten || []).join(', ') || 'geen'}).` : 'Nog geen Shodan-gegevens.'), 's5');
    const fw = d.firmware || {}, au = d.audit || {};
    const fwKaart = kaart('🧱 Firewall (OPNsense)', `<div class="inz-twee"><span>Versie</span><b>${esc(fw.versie || '–')}</b><span>Updates klaar</span><b>${getal(fw.updates || 0)}</b>
      <span>Herstart nodig</span><b>${fw.herstart ? 'ja' : 'nee'}</b><span>pkg audit</span><b>${au.ts ? tijd(au.ts) : 'nog niet'}</b></div>
      ${(au.pakketten || []).length ? `<h4>Kwetsbare pakketten</h4>${au.pakketten.map((p) => `<div class="inz-rij"><div class="inz-groei"><b>${esc(p.pkg)} ${esc(p.versie)}</b>
        <div class="inz-zacht inz-klein">${esc(p.titel || '')} ${(p.cves || []).slice(0, 4).map((x) => chip(x)).join(' ')}</div></div></div>`).join('')}`
      : au.ts ? '<div class="inz-uitleg" style="color:var(--ok)">Geen kwetsbare pakketten bij de laatste audit.</div>' : ''}
      ${au.fout ? `<div class="inz-fout inz-klein">pkg audit: ${esc(au.fout)}</div>` : ''}`, 's5');
    const mails = Object.entries(d.mail || {}).map(([dom, x]) => `<div class="inz-rij"><div class="inz-groei"><b>${esc(dom)}</b>
      <div class="inz-zacht inz-klein">${x.fout ? esc(x.fout) : `SPF ${x.spf ? chip(x.spf_all + 'all', ['-', '~'].includes(x.spf_all) ? 'inz-e-ok' : 'inz-e-mid') : chip('ontbreekt', 'inz-e-hoog')} ·
        DMARC ${x.dmarc ? chip('p=' + (x.dmarc_p || '?'), ['reject', 'quarantine'].includes(x.dmarc_p) ? 'inz-e-ok' : 'inz-e-mid') : chip('ontbreekt', 'inz-e-hoog')} ·
        ${(x.mx || []).length ? 'mailserver: ' + esc(x.mx.slice(0, 2).join(', ')) : 'geen mailserver'}`}</div></div></div>`).join('');
    const looks = (d.lookalikes || []).map((x) => `<div class="inz-rij inz-klein"><div class="inz-groei"><code>${esc(x.dom)}</code> ${x.nieuw ? chip('nieuw', 'inz-e-hoog') : ''}
      ${(x.mx || []).length ? chip('mailserver', 'inz-e-mid') : ''}<div class="inz-zacht">${esc(x.techniek)} van ${esc(x.voor)} · sinds ${tijd(x.eerst)}</div></div></div>`).join('');
    const domKaart = kaart('✉️ Je eigen domein', (mails || leeg('Nog niet gecontroleerd.')) + `<h4>Lookalike-domeinen die bestaan</h4>` +
      (looks || leeg('Geen (of nog niet gecontroleerd; elke nacht).')) +
      `<div class="inz-uitleg" style="margin-top:6px">Domeinen: ${esc((d.domeinen || []).join(', '))} (instelling DOMEINEN). Lookalikes die er al waren bij de eerste controle staan er zonder 'nieuw'.</div>`, 's6');
    const kev = (d.kev || []).map((x) => `<div class="inz-rij inz-klein"><div class="inz-groei"><b>${esc(x.id)}</b> ${x.ransomware ? chip('ransomware', 'inz-e-hoog') : ''}
      <span class="inz-zacht">${esc(x.vendor)} ${esc(x.product)} · ${esc(x.kev_datum)}</span><div class="inz-uitleg">${esc(x.naam || '')}</div></div></div>`).join('');
    const kevKaart = kaart('🆕 Nieuw op CISA KEV', kev || leeg('Nog niet gesynchroniseerd.'), 's6');
    const arp = (d.arp || []).map((e) => `<div class="inz-rij inz-klein"><span class="inz-zacht" style="white-space:nowrap">${tijd(e.ts)}</span><div class="inz-groei" style="overflow-wrap:anywhere">${esc(e.tekst)}</div></div>`).join('');
    const arpKaart = kaart('🎭 ARP-meldingen', arp || leeg('Geen MAC-wissels of ARP-meldingen van de firewall.'), 's6');
    return `<div class="inz-raster">${briefKaart}${zoekKaart}${groepen}${bronKaart}${wanKaart}${fwKaart}${domKaart}${kevKaart}${arpKaart}</div>
      <div class="inz-voet"><span>Dreigingsinformatie: v4</span><span>${I.laatst && I.laatst.ts ? 'laatste synchronisatie ' + geleden(I.laatst.ts) : 'nog niet gesynchroniseerd'}</span>
      <span>AI-prompts met dreigingsinfo: ${getal((d.ai || {}).blokken || 0)} (deze webdienst)</span></div>`;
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
      else if (a === 'incident') kiesTab('incidenten', null, el.dataset.id);
      else if (a === 'inc-terug') kiesTab('incidenten');
      else if (a === 'blok') await blokActie(el);
      else if (a === 'blok-live') await blokLive(el);
      else if (a === 'blok-ga') { S.blokFocus = el.dataset.ip; kiesTab('blokkades'); }
      else if (a === 'v1-quarantaine') {
        const b = [...document.querySelectorAll('button, a')].find((x) => !x.closest('#inz-root') && /Quarantaine/.test(x.textContent || ''));
        if (!b) { toon('Knop 🚧 Quarantaine niet gevonden in het verslag'); return; }
        sluiten();
        setTimeout(() => b.click(), 120);
      }
      else if (a === 'gk') {
        knoopDetail(el.dataset.k);
        const vak = inhoud.querySelector('#inz-gdetail');
        if (vak && el.classList.contains('inz-pad-stap')) vak.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
      else if (a === 'ptab') { S.ptab = el.dataset.p; teken(); }
      else if (a === 'vmodus') { S.vmodus = el.dataset.m; teken(); }
      else if (a === 'maand') { S.maand = el.dataset.m; teken(); }
      else if (a === 'inc-label') {
        const l = el.dataset.l;
        await post('incident/label', { id: el.dataset.id, label: l });
        toon(l === 'vals' ? 'Vals alarm: onthouden voor dit patroon' : l === 'terecht' ? 'Terecht: onthouden voor dit patroon' : l === 'opgelost' ? 'Opgelost' : 'Label gewist');
        teken();
      } else if (a === 'det-normaal') {
        const aan = el.dataset.n !== '0';
        await post('detectie/normaal', { sleutel: el.dataset.s, normaal: aan });
        toon(aan ? 'Normaal: wordt niet meer gemeld' : 'Wordt weer gemeld'); teken();
      } else if (a === 'beleid-negeer') {
        await post('beleid/negeer', { id: el.dataset.id }); toon('Voorstel verborgen'); teken();
      } else if (a === 'item-label') {
        await post('item/label', { key: el.dataset.key, label: el.dataset.l });
        toon(el.dataset.l === 'vals' ? 'Bewaard als vals alarm' : 'Bewaard als terecht');
      }
      else if (a === 'v4-zoek') await v4Zoek();
      else if (a === 'v4-sync') { const r = await post('dreiging/sync'); toon(r.melding || 'Gestart'); }
      else if (a === 'v4-briefing') { const r = await post('dreiging/briefing'); toon(r.melding || 'Gestart'); if (r.ok) setTimeout(() => { if (S.open && S.tab === 'dreiging') teken(); }, 45000); }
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
        if (!await bevestig('Regel verwijderen?', '<p>Deze eigen regel uit de vakkennis verwijderen?</p>', 'Verwijderen', true)) return;
        await post('kennis/weg', { id: el.dataset.id }); toon('Regel verwijderd'); teken();
      }
    } catch (err) { toon('⚠️ ' + (err.message || err)); }
  }

  async function wijzig(e) {
    const el = e.target;
    if (el.id === 'inz-filter') return;
    if (el.id === 'inz-v4-q') { v4Zoek(); return; }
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
  document.addEventListener('keydown', (e) => {
    if (!S.open) return;
    if (e.key === 'Escape' && S.dialoog) { e.preventDefault(); S.dialoog(); return; }
    if (e.key === 'Escape') { e.preventDefault(); sluiten(); return; }
    const t = e.target;
    if ((e.key === 'Enter' || e.key === ' ') && t && t.matches && t.matches('#inz-root [role=button][data-a]') && t.tagName !== 'BUTTON') {
      e.preventDefault();
      t.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    }
  });

  function volgHash() {
    const h = location.hash || '';
    if (!h.startsWith('#inzicht')) { if (S.open) sluiten(true); return; }
    const delen = h.slice(1).split('/');
    const id = delen[2] ? decodeURIComponent(delen[2]) : '';
    if (delen[1] === 'toestel' && id) { if (!S.open) openen('toestellen', id); else if (S.dev !== id) kiesTab('toestellen', id); }
    else if (delen[1] === 'incident' && id) { if (!S.open) openen('incidenten', null, id); else if (S.inc !== id) kiesTab('incidenten', null, id); }
    else if (!S.open) openen(delen[1] || 'overzicht');
    else if (delen[1] && (delen[1] !== S.tab || S.dev || S.inc)) kiesTab(delen[1]);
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
