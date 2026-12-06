import { launch, DIST, OUT } from './lib.mjs';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
const server = createServer(async (req, res) => { const p = join(DIST, decodeURIComponent(req.url.split('?')[0]).replace(/\/$/, '/index.html')); try { const body = await readFile(/\/cloud$/.test(p) ? `${p}.html` : p); res.writeHead(200, { 'content-type': /\/cloud$/.test(p) ? 'text/html' : MIME[extname(p)] || 'application/octet-stream' }); res.end(body); } catch { res.writeHead(404); res.end(); } }).listen(4792);
const browser = await launch();
const page = await browser.newPage();
const errors = []; page.on('pageerror', (e) => errors.push(String(e)));
await page.goto('http://localhost:4792/');
await page.getByRole('button', { name: 'New', exact: true }).click();
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill('Fast-Reload-Pass-2026!'); await pws.nth(1).fill('Fast-Reload-Pass-2026!');
await page.locator('.modal label').filter({ hasText: 'Encryption strength' }).locator('select').selectOption('strong');
await page.locator('.modal label').filter({ hasText: 'Save to' }).locator('select').selectOption('device');
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 30000 });
for (const t of ['One', 'Two', 'Three']) {
  await page.locator('.new-entry').click();
  await page.locator('.editor input').nth(0).fill(t);
  await page.getByRole('button', { name: 'Save entry' }).click();
  await page.waitForTimeout(250); // reload almost immediately after the last edit
}
const t0 = Date.now();
await page.reload();
await page.waitForSelector('.vault', { timeout: 20000 });
console.log('reopened in', Date.now() - t0, 'ms; entries:', (await page.locator('.entry-title').allTextContents()).join(', '), '| unsaved marker:', (await page.locator('.db-title').textContent()).startsWith('●'));
await page.getByTitle('Menu', { exact: true }).click(); await page.getByText('Database settings…').click();
const kdf = await page.locator('.modal select').nth(3).inputValue();
const mem = await page.locator('.modal input[type=number]').nth(2).inputValue();
console.log('security after restore:', kdf, mem + ' MiB (expected argon2id 256)');
console.log('errors:', errors.length ? errors : 'none');
await browser.close(); server.close();
