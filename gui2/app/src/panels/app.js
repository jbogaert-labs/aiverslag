// panels/app.js — 📱 app koppelen (ext32 + ext33): de Android-app of een browser op je telefoon koppelen met een eenmalige code
// (15 minuten, QR-code of link), de Android-app downloaden, de CA-vingerafdruk, en de gekoppelde toestellen (ontkoppelen).
import { h } from '../core/dom.js';
import { get, post, del } from '../core/api.js';
import { dagTijd, getal } from '../core/fmt.js';
import { card, hd, tag, empty, fout, callout } from '../ui/kaart.js';
import { bevestig } from '../ui/dialoog.js';
import { toast } from '../ui/toast.js';

export const titel = 'App koppelen';
let qrLib = null;
const laadQr = () => qrLib || (qrLib = new Promise((ja, nee) => {
  if (window.QRCode) return ja(window.QRCode);
  const s = document.createElement('script');
  s.src = 'https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js';
  s.onload = () => ja(window.QRCode); s.onerror = () => { qrLib = null; nee(new Error('QR-bibliotheek niet geladen: gebruik de link.')); };
  document.head.append(s);
}));
async function qr(doos, tekst, maat = 220) {
  doos.replaceChildren();
  try { const Q = await laadQr(); new Q(doos, { text: tekst, width: maat, height: maat, correctLevel: Q.CorrectLevel.M }); doos.classList.add('qr'); }
  catch (e) { doos.replaceChildren(h('p.mid', e.message)); }
}

export default async function appPaneel(params, ctx) {
  let d, apk;
  const laad = async () => { [d, apk] = await Promise.all([get('/api/app/tokens', { vers: true }), get('/api/app/apk', { vers: true }).catch(() => null)]); };
  try { await laad(); } catch (e) { return h('div', hd('App koppelen'), fout(e, () => location.reload())); }
  const wortel = h('div');
  function teken() {
    const naam = h('input.inp', { type: 'text', maxlength: 40, placeholder: 'naam toestel, bv. Pixel 8', 'aria-label': 'Naam van het toestel' });
    const uit = h('div'), uitApp = h('div');
    const maak = async (knop, android) => {
      knop.disabled = true;
      try {
        const r = await post('/api/app/tokens', { naam: naam.value.trim() || (android ? 'Android-app' : '') });
        const doos = h('div');
        if (android) {
          const uri = `aiverslag://pair?server=${encodeURIComponent(r.server)}&code=${encodeURIComponent(r.code)}` + (d.ca?.sha256 ? `&ca=${encodeURIComponent(d.ca.sha256)}` : '');
          uitApp.replaceChildren(h('.qrvak', doos, h('div', h('p', h('a', { href: uri }, 'koppel de app'), h('span.muted', ' — 15 minuten geldig, 1× bruikbaar')), h('.muted.klein-kop', 'Handmatig in de app'), h('pre', `${r.server}  ·  ${r.code}`))));
          qr(doos, uri, 240);
        } else {
          uit.replaceChildren(h('.qrvak', doos, h('div', h('.muted.klein-kop', 'Link'), h('pre', r.link), h('p.muted', { style: { fontSize: '12px' } }, 'of open deze link op het toestel (15 minuten geldig, 1× bruikbaar)'),
            h('.muted.klein-kop', 'Code voor een eigen app'), h('pre', `POST /api/app/pair {"code":"${r.code}"} → token`))));
          qr(doos, r.link);
        }
        toast('Koppelcode gemaakt (15 min geldig)', 'ok');
        setTimeout(async () => { try { await laad(); tekenLijst(); } catch { /* */ } }, 800);
      } catch (e) { toast(e.message, 'err'); }
      knop.disabled = false;
    };
    const lijst = h('div');
    const tekenLijst = () => lijst.replaceChildren((d.tokens || []).length ? h('ul.lst', d.tokens.map(t => h('li', h('.g', h('b', t.naam), h('span', `gekoppeld ${dagTijd(t.ts)} · laatst ${dagTijd(t.laatst)} · ${t.ip || '?'}`)),
      h('button.mini.x', { type: 'button', onclick: async () => {
        if (!(await bevestig({ titel: 'ontkoppelen', tekst: `Toestel ${t.naam} ontkoppelen?`, api: `DELETE /api/app/tokens/${t.id}`, knop: 'Ontkoppelen', gevaar: true, reden: false }))) return;
        try { await del('/api/app/tokens/' + t.id); toast('Ontkoppeld', 'ok'); await laad(); tekenLijst(); } catch (e) { toast(e.message, 'err'); }
      } }, 'Ontkoppelen')))) : empty('Nog geen.'));
    tekenLijst();
    wortel.replaceChildren(
      hd('App koppelen', 'Koppel je telefoon: de Android-app (meldingen ook als ze dicht is) of de browser (installeren als app). Een koppelcode is 15 minuten geldig en werkt één keer.'),
      h('.grid',
        card('stappen op Android', h('div', h('ol.steps',
          h('li', h('div', 'Installeer het CA-certificaat: ', h('a', { href: d.ca?.url || '/aiverslag-ca.crt' }, 'aiverslag-ca.crt'), h('br'), h('span.muted', 'Instellingen › Beveiliging › Versleuteling › Certificaat installeren › CA-certificaat'))),
          h('li', h('div', 'Maak hieronder een koppelcode en scan de QR-code (15 min, 1× bruikbaar).')),
          h('li', h('div', 'Chrome opent ingelogd; menu ⋮ → "App installeren".')),
          h('li', h('div', 'In de app: 🔔 Meldingen → aanzetten.'))),
        d.ca?.sha256 ? h('p', { style: { margin: '8px 0 0', fontSize: '12px' } }, 'Vingerafdruk CA (SHA-256): ', h('code', d.ca.sha256.slice(0, 23) + '…'), h('span.muted', ' — controleer dit bij het installeren')) : null,
        !d.login ? callout('', { style: { marginTop: '10px' } }, 'Geen login (bewuste keuze): schrijfacties zijn beschermd met de same-origin- en CSRF-controle en worden gelogd (⚙️ Systeem › Beveiliging). Een gekoppeld toestel gebruikt een eigen sleutel.') : null), { cls: 's6' }),
        card('nieuw toestel (browser)', h('div', h('.row', h('div', { style: { flex: 1, minWidth: '180px' } }, naam), h('button.btn.sm', { type: 'button', onclick: e => maak(e.currentTarget, false) }, 'Koppelcode maken')), uit), { cls: 's6' }),
        card('Android-app', h('div',
          apk && !apk.fout ? h('p', { style: { margin: '0 0 8px' } }, `versie ${apk.naam} (${apk.code}) · ${getal((apk.grootte || 0) / 1048576, 1)} MB · gebouwd ${dagTijd(apk.ts)} · `, h('a', { href: '/aiverslag.apk', download: 'aiverslag.apk' }, 'aiverslag.apk'))
            : h('p.muted', { style: { margin: '0 0 8px' } }, 'nog niet gebouwd: bash /root/android_build.sh op de server'),
          h('p.muted', { style: { fontSize: '12px', margin: '0 0 8px' } }, 'De app vraagt elke ~15 minuten nieuwe noodmeldingen op, ook als ze dicht is, en toont ze met geluid en actieknoppen.'),
          h('button.btn.sm', { type: 'button', onclick: e => maak(e.currentTarget, true) }, 'Android-app koppelen'), uitApp), { cls: 's6' }),
        card(`gekoppelde toestellen (${(d.tokens || []).length})`, lijst, { cls: 's6' })));
  }
  teken();
  return wortel;
}
