import { launch, DIST, OUT } from './lib.mjs';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join } from 'node:path';
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
const server = createServer(async (req, res) => {
  const p = join(DIST, decodeURIComponent(req.url.split('?')[0]).replace(/\/$/, '/index.html'));
  try { const body = await readFile(/\/cloud$/.test(p) ? `${p}.html` : p); res.writeHead(200, { 'content-type': /\/cloud$/.test(p) ? 'text/html' : MIME[extname(p)] || 'application/octet-stream' }); res.end(body); } catch { res.writeHead(404); res.end(); }
}).listen(4791);
const URL0 = 'http://localhost:4791/';
const MASTER = 'Quick-Unlock-Master-2026!', SECRET = 'Sup3r-Secret-Pa55!';
const browser = await launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 820 } });
const page = await ctx.newPage();
const errors = [];
page.on('pageerror', (e) => errors.push(String(e)));
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
await ctx.addInitScript(() => {
  const mk = (name) => ({ name, kind: 'file', async getFile() { return new File([], name, { lastModified: 1 }); }, async createWritable() { return { write: async () => {}, close: async () => {} }; }, async requestPermission() { return 'granted'; }, async queryPermission() { return 'granted'; } });
  window.showSaveFilePicker = async ({ suggestedName }) => mk(suggestedName);
});
await page.goto(URL0);
await page.getByRole('button', { name: 'New', exact: true }).click();
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill(MASTER); await pws.nth(1).fill(MASTER);
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 20000 });
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('GitHub');
await page.locator('.editor .pw-wrap input').fill(SECRET);
await page.getByRole('button', { name: 'Save entry' }).click();
await page.locator('.entry').filter({ hasText: 'GitHub' }).click();
await page.waitForTimeout(3500);

// 1) what is stored? (nothing readable)
const audit = await page.evaluate(async ([MASTER, SECRET]) => {
  const db = await new Promise((r) => { const q = indexedDB.open('mxpass-session'); q.onsuccess = () => r(q.result); });
  const all = await new Promise((r) => { const t = db.transaction('kv'); const q = t.objectStore('kv').getAll(); q.onsuccess = () => r(q.result); });
  // also check the device store: vaults there must be encrypted KDBX
  const ddb = await new Promise((r) => { const q = indexedDB.open('mxpass-device'); q.onsuccess = () => r(q.result); });
  const files = ddb.objectStoreNames.contains('files') ? await new Promise((r) => { const q = ddb.transaction('files').objectStore('files').getAll(); q.onsuccess = () => r(q.result); }) : [];
  const devDump = files.map((f) => [...new Uint8Array(f.data)].map((b) => String.fromCharCode(b)).join('')).join('');
  const keyRec = all.find((x) => x instanceof CryptoKey);
  const rec = all.find((x) => x && (x.sealed || x.vault));
  let exportable = true; try { await crypto.subtle.exportKey('raw', keyRec); } catch { exportable = false; }
  const dump = [...new Uint8Array(rec.sealed)].map((b) => String.fromCharCode(b)).join('');
  const ss = JSON.stringify(sessionStorage), ls = JSON.stringify(localStorage);
  return { exportable, extractableFlag: keyRec.extractable, sealedBytes: dump.length,
    masterFound: [dump, ss, ls, devDump].some((x) => x.includes(MASTER)), secretFound: [dump, ss, ls, devDump].some((x) => x.includes(SECRET)) || dump.includes('GitHub') || devDump.includes('GitHub'), deviceFiles: files.length,
    expiresInMin: Math.round((rec.expiresAt - Date.now()) / 60000) };
}, [MASTER, SECRET]);
console.log('stored:', JSON.stringify(audit));

// 2) refresh → reopened, same entry, no password prompt
await page.reload();
await page.waitForSelector('.vault', { timeout: 20000 });
console.log('after refresh: vault open =', await page.locator('.vault').count() === 1, '| entry shown =', await page.locator('.detail-title h2').textContent(), '| toast =', (await page.locator('.toast').allTextContents()).join(' / '));
await page.locator('.kv').filter({ hasText: 'Password' }).first().getByTitle('Copy').click().catch(() => {});

// 3) a new tab does NOT get in
const p2 = await ctx.newPage();
await p2.goto(URL0);
await p2.waitForTimeout(1500);
console.log('new tab: welcome screen =', await p2.locator('.welcome-card h1').count() === 1, '| vault =', await p2.locator('.vault').count());
await p2.close();

// 4) Lock → refresh asks for the password
await page.keyboard.press('Control+l');
await page.waitForSelector('text=Vault locked');
await page.reload();
await page.waitForTimeout(1500);
console.log('after Lock + refresh: vault =', await page.locator('.vault').count(), '| welcome =', await page.locator('.welcome-card h1').count());
const left = await page.evaluate(async () => { const db = await new Promise((r) => { const q = indexedDB.open('mxpass-session'); q.onsuccess = () => r(q.result); }); return new Promise((r) => { const q = db.transaction('kv').objectStore('kv').getAllKeys(); q.onsuccess = () => r(q.result.filter((k) => String(k).startsWith('s:')).length); }); });
console.log('saved sessions left after Lock:', left);

// 5) expiry: reopen, then fake the clock past auto-lock
await page.evaluate(() => {});
await page.getByRole('button', { name: 'New', exact: true }).click().catch(() => {});
await pws.nth(0).fill(MASTER); await pws.nth(1).fill(MASTER);
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 20000 });
await page.waitForTimeout(2500);
await page.evaluate(async () => {
  const db = await new Promise((r) => { const q = indexedDB.open('mxpass-session'); q.onsuccess = () => r(q.result); });
  const t = db.transaction('kv', 'readwrite'); const s = t.objectStore('kv');
  await new Promise((r) => { const q = s.getAllKeys(); q.onsuccess = () => { for (const k of q.result) if (String(k).startsWith('s:')) { const g = s.get(k); g.onsuccess = () => { g.result.expiresAt = Date.now() - 1000; s.put(g.result, k); }; } r(); }; });
  await new Promise((r) => (t.oncomplete = r));
});
await page.reload();
await page.waitForTimeout(1500);
console.log('after expiry + refresh: vault =', await page.locator('.vault').count(), '| welcome =', await page.locator('.welcome-card h1').count());

// 6) setting off → no restore
await page.getByRole('button', { name: 'New', exact: true }).click();
await pws.nth(0).fill(MASTER); await pws.nth(1).fill(MASTER);
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 20000 });
await page.getByTitle('Menu', { exact: true }).click(); await page.getByRole('button', { name: 'Settings…', exact: true }).click();
await page.locator('.modal label').filter({ hasText: 'Stay unlocked' }).locator('input').uncheck();
await page.screenshot({ path: join(OUT, 'quick-unlock-settings.png') });
await page.keyboard.press('Escape');
await page.reload();
await page.waitForTimeout(1500);
console.log('setting off + refresh: vault =', await page.locator('.vault').count());
console.log('errors:', errors.length ? errors : 'none');
await browser.close(); server.close();
