// Checks behaviour of the interface that a screenshot does not show: the live drawer, damaged links, a new version, a connection that
// stalls, and the width on a phone. Prints every check; fails when one does.
//   node tests/interface.mjs http://127.0.0.1:8088
import http from 'node:http';
import { chromium } from 'playwright-core';

const base = process.argv[2];
const browser = await chromium.launch({ channel: process.env.CHROMIUM ? undefined : 'chrome', executablePath: process.env.CHROMIUM });
let failed = 0;

async function check(name, fn, options = {}) {
  const context = await browser.newContext({ locale: 'nl-BE', viewport: { width: 1366, height: 768 }, serviceWorkers: 'block', ...options });
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  let result = 'ok';
  try {
    const wrong = await fn(page);
    if (wrong) result = wrong;
    if (errors.length) result = errors.join(' | ');
  } catch (e) { result = e.message.split('\n')[0]; }
  if (result !== 'ok') failed++;
  console.log(`${result === 'ok' ? 'ok  ' : 'FAIL'} ${name}${result === 'ok' ? '' : ': ' + result}`);
  await context.close();
}
const open = async (page, hash = '#soc') => { await page.goto(base + '/' + hash); await page.waitForSelector('#view h2'); };
const drawer = page => page.evaluate(() => document.querySelector('#feed').classList.contains('on'));

for (const width of [390, 1366]) {
  await check(`live drawer can be used at ${width} px`, async page => {
    await open(page);
    await page.click('#feedbtn');
    await page.click('#feedpause');
    if (await page.getAttribute('#feedpause', 'aria-pressed') !== 'true') return 'the pause button does nothing';
    if (!await page.evaluate(() => document.querySelector('#hoofd').inert)) return 'the page behind the drawer can still be reached';
    await page.click('#feedsluit');
    if (await drawer(page)) return 'the close button does nothing';
    if (await page.evaluate(() => document.querySelector('#app').inert || document.querySelector('#hoofd').inert)) return 'the page stays blocked';
  }, { viewport: { width, height: 800 } });
}
await check('a click beside the live drawer closes it', async page => {
  await open(page);
  await page.click('#feedbtn');
  await page.mouse.click(300, 400);
  if (await drawer(page)) return 'still open';
});
await check('live drawer becomes a column when the window grows', async page => {
  await open(page);
  await page.click('#feedbtn');
  await page.setViewportSize({ width: 1600, height: 900 });
  await page.waitForFunction(() => !document.querySelector('#app').inert && !document.querySelector('#hoofd').inert);
  if (!await page.isVisible('#feedlist')) return 'the column is gone';
});

for (const hash of ['#verslag/%', '#%E0%A4%A', '#toestellen/50%']) {
  await check(`damaged link ${hash} opens a screen`, async page => { await open(page, hash); });
}

await check('a new version reloads the page once when a file of the old one is gone', async page => {
  await open(page);
  let loads = 0;
  page.on('framenavigated', f => { if (f === page.mainFrame()) loads++; });
  await page.route('**/v2/assets/c-*.js', r => r.fulfill({ status: 404, body: '' }));
  await page.route(base + '/', async r => {
    const response = await r.fetch();
    await r.fulfill({ response, body: (await response.text()).replace(/main-\w+\.js/g, 'main-NEW.js') });
  });
  await page.evaluate(() => { window.old = true; });
  await page.evaluate(() => { location.hash = '#kennis'; });
  await page.waitForFunction(() => !window.old);
  await page.waitForTimeout(1000);
  if (loads > 3) return `${loads} loads`;
});
await check('a missing file without a new version shows a message', async page => {
  await open(page);
  await page.route('**/v2/assets/c-*.js', r => r.fulfill({ status: 404, body: '' }));
  await page.evaluate(() => { window.old = true; location.hash = '#kennis'; });
  await page.waitForSelector('#view .err');
  if (!await page.evaluate(() => window.old)) return 'the page reloaded for nothing';
});

await check('an answer that stalls halfway ends in a message', async page => {
  // the clock of the page runs ahead, so the test does not wait for the real time limit
  await page.addInitScript(() => {
    const timeout = window.setTimeout;
    window.setTimeout = (f, ms, ...a) => timeout(f, ms >= 10000 ? 1500 : ms, ...a);
    const real = window.fetch;
    window.fetch = (url, o = {}) => String(url).includes('/api/focus') || String(url).includes('/api/aliassen')
      ? Promise.resolve(new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('[')); o.signal?.addEventListener('abort', () => c.error(new DOMException('stop', 'AbortError'))); } })))
      : real(url, o);
  });
  await page.goto(base + '/#aliassen');
  await page.getByText('de server antwoordt niet').first().waitFor();
});

await check('a chat answer arrives after a short interruption and after leaving the screen', async page => {
  let polls = 0, asked = 0;
  await page.route('**/api/chat', r => { asked++; r.fulfill({ json: { id: 'abc' } }); });
  await page.route('**/api/chat/abc', r => (++polls === 1 ? r.fulfill({ status: 502, body: '<html>Bad gateway</html>' })
    : r.fulfill({ json: { steps: ['step one'], answer: polls > 3 ? 'the answer is 42' : null, done: polls > 3, error: null } })));
  await open(page, '#chat/' + encodeURIComponent('waarom staat de cpu nu op 100% ?'));
  await page.locator('.chatlog').getByText('op 100% ?').waitFor();
  await page.evaluate(() => { location.hash = '#aliassen'; });
  await page.waitForTimeout(500);
  await page.evaluate(() => { location.hash = '#chat'; });
  if (!await page.locator('.chatform button').isDisabled()) return 'the button suggests that nothing is running';
  await page.getByText('the answer is 42').waitFor({ timeout: 12000 });
  if (await page.locator('.chatform button').isDisabled()) return 'the button stays disabled';
  if (asked !== 1) return `asked ${asked} times`;
});

await check('the title comes back after an emergency alert', async page => {
  await page.route('**/api/push/alarm', r => r.fulfill({ json: { alarms: [{ id: 1, ts: Date.now() / 1000, titel: 'Test', tekst: 'Test' }] } }));
  await page.route('**/api/push/ack', r => r.fulfill({ json: { ok: true } }));
  await open(page);
  const title = await page.title();
  await page.waitForFunction(t => document.title !== t, title);
  await page.click('#alarm .btn');
  await page.waitForTimeout(1200);
  if (await page.title() !== title) return await page.title();
});

// a reverse proxy in front of the web service, as nginx: while the service restarts the proxy answers 502 itself
let down = false;
const proxy = http.createServer((req, res) => {
  if (down) { res.writeHead(502, { 'Content-Type': 'text/html' }); res.end('<h1>502 Bad Gateway</h1>'); return; }
  req.pipe(http.request(base + req.url, { method: req.method, headers: req.headers }, r => { res.writeHead(r.statusCode, r.headers); r.pipe(res); }).on('error', () => res.destroy()));
}).listen(0, '127.0.0.1');
await new Promise(r => proxy.once('listening', r));
await check('the interface and the last data stay available while the service restarts', async page => {
  const url = `http://127.0.0.1:${proxy.address().port}/#verslag`;
  await page.goto(url);
  await page.evaluate(() => navigator.serviceWorker.ready);
  await page.reload();
  await page.waitForSelector('#view h2');
  await page.waitForFunction(async () => (await (await caches.open('aiv-v2-api')).keys()).some(r => r.url.endsWith('/api/state')));
  down = true;
  await page.reload();
  await page.waitForSelector('#view h2');
  const [status, offline] = await page.evaluate(async () => { const r = await fetch('/api/state'); return [r.status, r.headers.get('X-AIV-Offline')]; });
  if (status !== 200 || !offline) return `the data is gone (${status})`;
  down = false;
}, { serviceWorkers: 'allow' });
proxy.closeAllConnections();
proxy.close();

for (const screen of ['soc', 'verslag', 'toestellen', 'instellingen', 'kennis', 'chat', 'updates']) {
  await check(`${screen} fits on a phone`, async page => {
    await open(page, '#' + screen);
    await page.waitForTimeout(700);
    await page.evaluate(() => document.querySelectorAll('#view details').forEach(d => { d.open = true; }));
    const [content, width] = await page.evaluate(() => { const m = document.querySelector('#hoofd'); return [m.scrollWidth, m.clientWidth]; });
    if (content > width + 2) return `${content} px wide in ${width} px`;
  }, { viewport: { width: 375, height: 740 }, isMobile: true, hasTouch: true });
}

await browser.close();
if (failed) console.error(`${failed} checks failed`);
process.exit(failed ? 1 : 0);          // the proxy may still hold the live stream of a closed page
