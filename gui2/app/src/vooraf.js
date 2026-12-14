// vooraf.js — klein, blokkerend in <head>: het gekozen thema staat al vóór de eerste tekening (geen witte of zwarte flits).
(function () {
  var t = 'donker', d = 'compact';
  try { t = JSON.parse(localStorage.getItem('gui2.thema') || '"donker"'); d = JSON.parse(localStorage.getItem('gui2.dichtheid') || '"compact"'); } catch (e) { /* geen opslag */ }
  var licht = t === 'licht' || (t === 'auto' && window.matchMedia && matchMedia('(prefers-color-scheme: light)').matches);
  document.documentElement.setAttribute('data-thema', licht ? 'licht' : 'donker');
  document.documentElement.setAttribute('data-dichtheid', d);
})();
