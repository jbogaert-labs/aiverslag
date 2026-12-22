// Opens every screen of the interface in English and writes its visible text to <out>/<screen>.txt, so the language check can
// find text that never went through the catalogue. Fails on a JavaScript error or on a screen that stays empty.
//   node tests/screens.mjs http://127.0.0.1:8088 english-screens
import { mkdirSync, writeFileSync } from 'node:fs';
import { chromium } from 'playwright-core';

const [base, out] = process.argv.slice(2);
const LOADING = 1500;              // ms after opening a screen; the self-test measures for a while
const SLOW = { zelftest: 8000 };
mkdirSync(out, { recursive: true });
const browser = await chromium.launch({ channel: process.env.CHROMIUM ? undefined : 'chrome', executablePath: process.env.CHROMIUM });
const context = await browser.newContext({ locale: 'en-US', viewport: { width: 1366, height: 768 } });
const errors = [];

async function open() {
  const page = await context.newPage();
  page.on('pageerror', e => errors.push(`${page.url()}: ${e.message}`));
  await page.goto(`${base}/#soc`);
  await page.waitForTimeout(LOADING);
  return page;
}

const first = await open();
const screens = await first.$$eval('a[href^="#"]', links => [...new Set(links.map(a => a.getAttribute('href').slice(1)))].filter(id => /^[a-z]+$/.test(id)));
if (screens.length < 30) throw new Error(`only ${screens.length} screens in the menu: ${screens}`);
const queue = [...screens];
await Promise.all([first, await open(), await open()].map(async page => {
  for (let id; (id = queue.shift());) {
    await page.evaluate(hash => { location.hash = hash; }, id);
    await page.waitForTimeout(SLOW[id] || LOADING);
    await page.evaluate(() => document.querySelectorAll('#view details').forEach(d => { d.open = true; }));
    const text = await page.evaluate(() => document.body.innerText);
    if (text.length < 200) errors.push(`${id}: empty screen`);
    writeFileSync(`${out}/${id}.txt`, text);
  }
}));
await browser.close();
console.log(`${screens.length} screens written to ${out}`);
if (errors.length) { console.error(errors.join('\n')); process.exit(1); }
