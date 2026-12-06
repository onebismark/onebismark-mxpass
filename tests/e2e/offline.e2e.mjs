// Offline-first: service worker, offline reload restores the vault, cold offline start, no outside requests.
import { launch, serve, OUT } from './lib.mjs';
import { join } from 'node:path';
const srv = await serve();
const browser = await launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 820 } });
const page = await ctx.newPage();
const errors = [], reqs = [];
page.on('pageerror', (e) => errors.push(String(e)));
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
ctx.on('requestfinished', async (r) => { const res = await r.response(); if (!res?.fromServiceWorker()) reqs.push(r.url()); });
await page.addInitScript(() => {
  window.__disk = {};
  const mk = (name) => ({ name, kind: 'file', async getFile() { return new File([window.__disk[name] || new ArrayBuffer(0)], name, { lastModified: (window.__mt ||= {})[name] || 1 }); },
    async createWritable() { const c = []; return { write: async (d) => c.push(d), close: async () => { window.__disk[name] = await new Blob(c).arrayBuffer(); (window.__mt ||= {})[name] = Date.now(); } }; },
    async requestPermission() { return 'granted'; }, async queryPermission() { return 'granted'; } });
  window.showSaveFilePicker = async ({ suggestedName }) => mk(suggestedName);
});
const URL0 = `${srv.origin}/`;
const res = await page.goto(URL0);
console.log('CSP connect-src:', /connect-src 'none'/.test(res.headers()['content-security-policy']));
console.log('standalone (no site nav):', (await page.locator('.site-nav').count()) === 0, '| MXPass welcome:', await page.locator('.welcome-card h1').textContent());
await page.waitForFunction(() => navigator.serviceWorker.controller !== null, null, { timeout: 20000 });
await page.waitForSelector('.pill.ok', { timeout: 10000 });
console.log('SW controls page; status pill:', await page.locator('.net-row').textContent());
const cdp = await ctx.newCDPSession(page);
const inst = await cdp.send('Page.getInstallabilityErrors');
console.log('installability errors:', inst.installabilityErrors.length ? inst.installabilityErrors.map((e) => e.errorId) : 'none (installable)');
const cached = await page.evaluate(async () => { const ks = await caches.keys(); const c = await caches.open(ks[0]); return [ks, (await c.keys()).map((r) => new URL(r.url).pathname)]; });
console.log('cache:', cached[0], cached[1].length, 'files');
// privacy: from now on, using MXPass must make zero network requests
reqs.length = 0;
await page.getByRole('button', { name: 'New', exact: true }).click();
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill('Offline-Test-Pass-2026!'); await pws.nth(1).fill('Offline-Test-Pass-2026!');
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 20000 });
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Bank');
await page.locator('.editor .pw-wrap input').fill('Very-Secret-Bank-Pass!9');
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForSelector('.kv');
await page.getByTitle('Password generator').click(); await page.keyboard.press('Escape');
await page.getByTitle('Password health').click(); await page.keyboard.press('Escape');
console.log('network requests while using the vault:', reqs.length ? reqs : 0);
// go fully offline and reload
const peekNow = await page.evaluate(async () => {
  const db = await new Promise((r) => { const q = indexedDB.open('mxpass-session'); q.onsuccess = () => r(q.result); });
  const all = await new Promise((r) => { const q = db.transaction('kv').objectStore('kv').getAll(); q.onsuccess = () => r(q.result); });
  const key = all.find((x) => x instanceof CryptoKey); const recs = all.filter((x) => x && x.vault);
  const out = []; for (const rec of recs) { const xml = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv2 }, key, rec.vault)); out.push((xml.match(/<Key>Title<\/Key>/g) || []).length); }
  return { tab: sessionStorage.getItem('mxpass.session'), titles: out, sel: sessionStorage.getItem('mxpass.sel') };
});
console.log('DEBUG before offline:', JSON.stringify(peekNow));
await ctx.setOffline(true);
await page.reload();
await page.waitForSelector('.vault', { timeout: 15000 });
await page.waitForTimeout(500);
console.log('DEBUG list:', await page.locator('.list-head').textContent(), '| groups active:', await page.locator('.group.active').allTextContents(), '| detail:', (await page.locator('.detail').textContent()).slice(0, 80));
await page.screenshot({ path: join(OUT, 'debug-offline-restore.png') });
console.log('offline reload ok: vault reopened without password, entry:', await page.locator('.entry').first().textContent());
await page.getByTitle('Menu', { exact: true }).click(); await page.getByRole('button', { name: /^Close (vault|all vaults)/ }).click();
const discard = page.getByRole('button', { name: /without saving|Discard/i });
if (await discard.count()) await discard.click();
await page.getByRole('button', { name: 'New', exact: true }).click();
await pws.nth(0).fill('Offline-Test-Pass-2026!'); await pws.nth(1).fill('Offline-Test-Pass-2026!');
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 20000 });
console.log('created + encrypted a vault while offline: ok; top bar:', await page.locator('.top-net').textContent());
await page.screenshot({ path: join(OUT, 'offline-vault.png') });
await page.getByTitle('Menu', { exact: true }).click(); await page.getByRole('button', { name: 'Settings…', exact: true }).click(); await page.waitForTimeout(300);
await page.screenshot({ path: join(OUT, 'offline-settings.png') });
// new tab, offline, cold navigation
const p2 = await ctx.newPage();
await p2.goto(URL0);
await p2.waitForSelector('.welcome-card', { timeout: 15000 });
console.log('cold offline open in new tab: ok');
console.log('errors:', errors.length ? errors : 'none');
await browser.close();
srv.close();
