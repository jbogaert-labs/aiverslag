// vooraf.js — klein, blokkerend in <head>: het gekozen thema en de taal staan al vóór de eerste tekening (geen flits).
(function () {
  var t = 'donker', d = 'compact', e = 'aan', l = 'auto', r = document.documentElement;
  try { t = JSON.parse(localStorage.getItem('gui2.thema') || '"donker"'); d = JSON.parse(localStorage.getItem('gui2.dichtheid') || '"compact"');
    e = JSON.parse(localStorage.getItem('gui2.effecten') || '"aan"'); l = JSON.parse(localStorage.getItem('gui2.taal') || '"auto"'); } catch (e) { /* geen opslag */ }
  var licht = t === 'licht' || (t === 'auto' && window.matchMedia && matchMedia('(prefers-color-scheme: light)').matches);
  r.setAttribute('data-thema', licht ? 'licht' : 'donker');
  r.setAttribute('data-dichtheid', d);
  r.setAttribute('data-effecten', e);
  // Engels (zelfde regel als core/i18n.js): de vertaling meteen ophalen en de pagina pas tonen als ze er is, hoogstens 1,5 s wachten.
  // core/vertaal.js haalt de klasse weg; daarna staat er nooit eerst even Nederlands.
  var nav = (navigator.languages && navigator.languages[0]) || navigator.language || 'en';
  var m = document.querySelector('meta[name="aiv-taal-en"]');
  if ((l === 'en' || (l !== 'nl' && !/^nl\b/i.test(nav))) && m) {
    var p = document.createElement('link');
    p.rel = 'preload'; p.as = 'fetch'; p.crossOrigin = 'anonymous'; p.href = m.content;
    document.head.appendChild(p);
    r.lang = 'en';
    r.classList.add('taal-wacht');
    setTimeout(function () { r.classList.remove('taal-wacht'); }, 1500);
  }
})();
