// core/fx.js — effecten van de terminal-identiteit: sterrenveld (0/1-glyphs, verbindingslijnen, muisafstoting), bliksem bij
// blokkeren/fixen, vuur + oranje flits bij Clear all, blauwe vonken bij ✓, flits en schudden. Pauzeert bij een verborgen tabblad en na 30 s zonder invoer,
// staat uit bij prefers-reduced-motion of als de gebruiker effecten uitzet. Kleur volgt het thema (--fx-rgb).
import { effectenAan } from './prefs.js';

let bg, top, fl, c, t, W = 0, H = 0, P = [], bolts = [], vuur = [], ringen = [], raf = 0, lus = false, aan = false, rgb = '220,220,220';
let laatst = 0;                       // tijdstip van de laatste invoer: na 30 s zonder staat het sterrenveld stil
const RUST_MS = 30000;
const muis = { x: -1e4, y: -1e4 };

function kleur() { rgb = getComputedStyle(document.documentElement).getPropertyValue('--fx-rgb').trim() || '220,220,220'; }

function maat() {
  const dpr = Math.min(2, devicePixelRatio || 1);
  W = innerWidth; H = innerHeight;
  for (const cv of [bg, top]) { cv.width = W * dpr; cv.height = H * dpr; cv.getContext('2d').setTransform(dpr, 0, 0, dpr, 0, 0); }
  const n = Math.min(90, Math.floor(W * H / 18000));
  P = Array.from({ length: n }, (_, i) => ({ x: Math.random() * W, y: Math.random() * H, vx: (Math.random() - .5) * .3, vy: (Math.random() - .5) * .3,
    r: .6 + Math.random() * 1.4, g: i % 4 === 0 ? (Math.random() < .5 ? '0' : '1') : null, t: Math.random() * 120 }));
}

function net() {
  if (!aan || document.hidden || performance.now() - laatst > RUST_MS) { raf = 0; return; }
  c.clearRect(0, 0, W, H);
  for (const p of P) {
    p.x += p.vx; p.y += p.vy;
    if (p.x < 0 || p.x > W) p.vx *= -1;
    if (p.y < 0 || p.y > H) p.vy *= -1;
    const dx = p.x - muis.x, dy = p.y - muis.y, d = Math.hypot(dx, dy);
    if (d < 130 && d > 0) { p.x += dx / d * 1.2; p.y += dy / d * 1.2; }
    if (p.g) { if (++p.t > 120) { p.t = 0; p.g = p.g === '0' ? '1' : '0'; } c.fillStyle = `rgba(${rgb},.3)`; c.font = '11px monospace'; c.fillText(p.g, p.x, p.y); }
    else { c.beginPath(); c.arc(p.x, p.y, p.r, 0, 7); c.fillStyle = `rgba(${rgb},.5)`; c.fill(); }
  }
  for (let i = 0; i < P.length; i++) for (let j = i + 1; j < P.length; j++) {
    const a = P[i], b = P[j], d = Math.hypot(a.x - b.x, a.y - b.y);
    if (d < 120) { c.strokeStyle = `rgba(${rgb},${(1 - d / 120) * .2})`; c.lineWidth = 1; c.beginPath(); c.moveTo(a.x, a.y); c.lineTo(b.x, b.y); c.stroke(); }
  }
  for (const p of P) {
    const d = Math.hypot(p.x - muis.x, p.y - muis.y);
    if (d < 170) { c.strokeStyle = `rgba(${rgb},${(1 - d / 170) * .45})`; c.beginPath(); c.moveTo(p.x, p.y); c.lineTo(muis.x, muis.y); c.stroke(); }
  }
  raf = requestAnimationFrame(net);
}

function zigzag(x1, y1, x2, y2, d, uit) {
  if (d < 3) { uit.push([x2, y2]); return; }
  const mx = (x1 + x2) / 2 + (Math.random() - .5) * d * .35, my = (y1 + y2) / 2 + (Math.random() - .5) * d * .35;
  zigzag(x1, y1, mx, my, d / 2, uit); zigzag(mx, my, x2, y2, d / 2, uit);
}

function fxlus() {
  if (lus) return;
  lus = true;
  const f = () => {
    t.clearRect(0, 0, W, H);
    t.globalCompositeOperation = 'lighter';
    bolts = bolts.filter(b => b.life > 0);
    for (const b of bolts) {
      if (Math.random() < .25) { const [x, y] = b.pts[b.pts.length - 1]; const pts = [b.pts[0]]; zigzag(b.pts[0][0], b.pts[0][1], x, y, Math.hypot(x - b.pts[0][0], y - b.pts[0][1]), pts); b.pts = pts; }
      for (const [w, col, blur] of [[7, `rgba(120,170,255,${b.life * .35})`, 28], [2.2, `rgba(255,255,255,${b.life})`, 0]]) {
        t.strokeStyle = col; t.lineWidth = w; t.shadowBlur = blur; t.shadowColor = '#8fb8ff'; t.beginPath();
        b.pts.forEach((p, i) => i ? t.lineTo(p[0], p[1]) : t.moveTo(p[0], p[1])); t.stroke();
      }
      t.shadowBlur = 0; b.life -= .045;
    }
    vuur = vuur.filter(p => p.life > 0);
    for (const p of vuur) { p.x += p.vx; p.y += p.vy; p.vy += .08; p.life -= .025; t.fillStyle = `hsla(${p.hue},100%,60%,${Math.max(0, p.life)})`; t.beginPath(); t.arc(p.x, p.y, Math.max(0, p.r * p.life), 0, 7); t.fill(); }
    ringen = ringen.filter(r => r.life > 0);
    for (const r of ringen) { r.r += 7; r.life -= .03; t.strokeStyle = r.blauw ? `rgba(150,190,255,${r.life})` : `rgba(255,180,90,${r.life})`; t.lineWidth = 2; t.beginPath(); t.arc(r.x, r.y, r.r, 0, 7); t.stroke(); }
    if (bolts.length || vuur.length || ringen.length) requestAnimationFrame(f); else { lus = false; t.clearRect(0, 0, W, H); }
  };
  requestAnimationFrame(f);
}

export function bolt(x, y) {
  if (!aan) return;
  x = x ?? W * (.2 + Math.random() * .6); y = y ?? H * (.3 + Math.random() * .4);
  const x0 = x + (Math.random() - .5) * 300, pts = [[x0, -10]];
  zigzag(x0, -10, x, y, Math.hypot(x - x0, y + 10), pts);
  bolts.push({ pts, life: 1 });
  flits('rgba(190,220,255,.55)');
  fxlus();
}
export function explodeer(x, y, k = 1) {
  if (!aan) return;
  x = x ?? W / 2; y = y ?? H / 2;
  for (let i = 0; i < 110 * k; i++) vuur.push({ x, y, vx: (Math.random() - .5) * 9, vy: (Math.random() - .9) * 9, r: 2 + Math.random() * 4, hue: 5 + Math.random() * 45, life: 1 });
  ringen.push({ x, y, r: 4, life: 1 });
  fxlus();
}
export function vonk(x, y) {
  if (!aan) return;
  x = x ?? W / 2; y = y ?? H / 2;
  for (let i = 0; i < 50; i++) vuur.push({ x, y, vx: (Math.random() - .5) * 6, vy: (Math.random() - .5) * 6, r: 1 + Math.random() * 2.5, hue: 210, life: 1 });
  ringen.push({ x, y, r: 4, life: 1, blauw: true });
  fxlus();
}
export function flits(col = 'rgba(190,220,255,.4)') {
  if (!aan || !fl) return;
  fl.style.background = col; fl.style.transition = 'none'; fl.style.opacity = '1';
  requestAnimationFrame(() => { fl.style.transition = 'opacity .45s'; fl.style.opacity = '0'; });
}
export function schud() {
  if (!aan) return;
  const a = document.getElementById('app');
  a.classList.remove('shk'); void a.offsetWidth; a.classList.add('shk');
}
/** Een kort rood signaal voor een nieuwe hoge gebeurtenis (niet bij elke: hooguit 1× per 8 s). */
let laatsteAlarmFlits = 0;
export function alarmFlits() {
  if (!aan || Date.now() - laatsteAlarmFlits < 8000) return;
  laatsteAlarmFlits = Date.now();
  flits('rgba(229,139,139,.18)');
}

/** Er is invoer: het sterrenveld (weer) laten bewegen. */
function wakker() {
  laatst = performance.now();
  if (aan && !raf) raf = requestAnimationFrame(net);
}

export function start() {
  bg = document.getElementById('bg'); top = document.getElementById('top'); fl = document.getElementById('flash');
  c = bg.getContext('2d'); t = top.getContext('2d');
  addEventListener('resize', () => { if (aan) maat(); });
  addEventListener('pointermove', e => { muis.x = e.clientX; muis.y = e.clientY; wakker(); }, { passive: true });
  for (const n of ['pointerdown', 'keydown', 'wheel', 'touchmove']) addEventListener(n, wakker, { passive: true });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) wakker(); });
  ververs();
}
/** Opnieuw nagaan of effecten aan moeten (voorkeur, reduced motion) en de kleur van het thema nemen. */
export function ververs() {
  kleur();
  const moet = effectenAan();
  bg.style.display = top.style.display = moet ? '' : 'none';
  if (moet && !aan) { aan = true; maat(); wakker(); }
  else if (!moet && aan) { aan = false; cancelAnimationFrame(raf); raf = 0; c.clearRect(0, 0, W, H); }
}
