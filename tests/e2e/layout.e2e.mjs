// Visual + overflow audit of MXPass across devices.
import { launch, DIST, OUT } from './lib.mjs';
import { devices } from 'playwright-core';
import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { extname, join } from 'node:path';

const SHOTDIR = join(OUT, 'layout');
await mkdir(SHOTDIR, { recursive: true });
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.webmanifest': 'application/manifest+json' };
const server = createServer(async (req, res) => {
  let p = decodeURIComponent(req.url.split('?')[0]); if (p === '/cloud') p = '/cloud.html';
  p = join(DIST, p.replace(/\/$/, '/index.html'));
  try { const b = await readFile(p); res.writeHead(200, { 'content-type': MIME[extname(p)] || 'application/octet-stream' }); res.end(b); } catch { res.writeHead(404); res.end(); }
}).listen(4800);
const ORIGIN = 'http://localhost:4800';
const only = process.argv[2];
const DEVICES = [
  ['galaxy-fold-280', { viewport: { width: 280, height: 653 }, deviceScaleFactor: 3, isMobile: true, hasTouch: true, userAgent: devices['Pixel 7'].userAgent }],
  ['iphone-se', devices['iPhone SE']],
  ['pixel-7', devices['Pixel 7']],
  ['iphone-15-pro-max', devices['iPhone 15 Pro Max']],
  ['pixel-7-landscape', devices['Pixel 7 landscape']],
  ['ipad-mini', devices['iPad Mini']],
  ['ipad-pro-11-landscape', devices['iPad Pro 11 landscape']],
  ['laptop-1280', { viewport: { width: 1280, height: 800 } }],
  ['desktop-1920', { viewport: { width: 1920, height: 1080 } }],
  ['desktop-2560', { viewport: { width: 2560, height: 1440 } }],
].filter(([n]) => !only || n.includes(only));

const browser = await launch();
const problems = [];
async function overflow(page, where) {
  const r = await page.evaluate(() => {
    const W = innerWidth, out = [];
    if (document.documentElement.scrollWidth > W + 1) out.push(`page scrolls sideways (${document.documentElement.scrollWidth} > ${W})`);
    for (const el of document.querySelectorAll('.topbar *, .detail *, .list *, .modal *, .menu *, .welcome-card *, .toast')) {
      const cs = getComputedStyle(el);
      if (cs.visibility === 'hidden' || cs.display === 'none' || !el.getClientRects().length) continue;
      if (el.closest('.table-wrap, .sidebar, .vault[data-view=list] .detail, .vault[data-view=detail] .list')) continue;
      const b = el.getBoundingClientRect();
      if (b.width && (b.right > W + 1 || b.left < -1)) out.push(`${el.tagName.toLowerCase()}.${[...el.classList].join('.')} [${Math.round(b.left)}..${Math.round(b.right)}] "${(el.textContent || '').trim().slice(0, 24)}"`);
    }
    return [...new Set(out)].slice(0, 6);
  });
  if (r.length) problems.push(`${where}: ${r.join(' | ')}`);
}
for (const [name, dev] of DEVICES) {
  const ctx = await browser.newContext({ ...dev });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => problems.push(`${name}: ${e}`));
  await page.goto(`${ORIGIN}/`);
  await page.waitForSelector('.welcome-card h1');
  await overflow(page, `${name} welcome`);
  await page.screenshot({ path: `${SHOTDIR}/${name}-0-welcome.png` });
  await page.getByRole('button', { name: 'Demo' }).click();
  await page.waitForSelector('.vault .entry');
  await page.waitForTimeout(300);
  await overflow(page, `${name} list`);
  await page.screenshot({ path: `${SHOTDIR}/${name}-1-list.png` });
  await page.locator('.entry').filter({ hasText: 'GitHub' }).first().click();
  await page.waitForSelector('.detail .kv');
  await page.waitForTimeout(250);
  await overflow(page, `${name} entry`);
  await page.screenshot({ path: `${SHOTDIR}/${name}-2-entry.png` });
  await page.screenshot({ path: `${SHOTDIR}/${name}-2b-entry-full.png`, fullPage: false });
  await page.locator('.detail').evaluate((d) => d.scrollTo(0, d.scrollHeight));
  await page.waitForTimeout(150);
  await page.screenshot({ path: `${SHOTDIR}/${name}-2c-entry-bottom.png` });
  await page.getByRole('button', { name: 'Edit', exact: true }).click();
  await page.waitForSelector('.editor');
  await page.waitForTimeout(250);
  await overflow(page, `${name} editor`);
  await page.screenshot({ path: `${SHOTDIR}/${name}-3-editor.png` });
  await page.keyboard.press('Escape');
  const cancel = page.locator('.editor').getByRole('button', { name: 'Cancel' });
  if (await cancel.count()) await cancel.first().click();
  await page.getByTitle('Menu', { exact: true }).click();
  await page.waitForSelector('.menu');
  await overflow(page, `${name} menu`);
  await page.screenshot({ path: `${SHOTDIR}/${name}-4-menu.png` });
  await page.mouse.click(5, 5);
  await page.locator('.menu').waitFor({ state: 'detached' }).catch(() => {});
  if ((dev.viewport?.width || 1000) < 1100) {
    await page.locator('.nav-toggle').click();
    await page.waitForTimeout(300);
    await page.screenshot({ path: `${SHOTDIR}/${name}-5-drawer.png` });
    await page.locator('.drawer-scrim').click({ position: { x: (dev.viewport.width) - 10, y: 200 } });
  }
  await page.evaluate(() => document.querySelector('.welcome-top, .topbar') && 0);
  await page.keyboard.press('Control+g').catch(() => {});
  if (!(await page.locator('.modal').count())) await page.evaluate(() => { const b = [...document.querySelectorAll('button')].find((x) => x.title?.startsWith('Password generator')); b?.click(); });
  await page.waitForSelector('.modal', { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(250);
  await overflow(page, `${name} generator`);
  await page.screenshot({ path: `${SHOTDIR}/${name}-6-generator.png` });
  await ctx.close();
  console.log('done', name);
}
console.log(problems.length ? `PROBLEMS:\n${problems.join('\n')}` : 'NO OVERFLOW PROBLEMS');
await browser.close(); server.close();
