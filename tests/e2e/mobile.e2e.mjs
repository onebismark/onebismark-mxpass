// MXPass on phones: the picker shows every file, vaults are recognised by content, and the
// installed app accepts .kdbx files shared from the Files app (Web Share Target).
import { launch, DIST, OUT } from './lib.mjs';
import { devices } from 'playwright-core';
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { makeVault } from './kdbx-node.mjs';
import { extname, join } from 'node:path';

const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.webmanifest': 'application/manifest+json' };
const server = createServer(async (req, res) => {
  let p = decodeURIComponent(req.url.split('?')[0]);
  if (p === '/cloud') p = '/cloud.html';
  p = join(DIST, p.replace(/\/$/, '/index.html'));
  try { const b = await readFile(p); res.writeHead(200, { 'content-type': MIME[extname(p)] || 'application/octet-stream' }); res.end(b); } catch { res.writeHead(404); res.end(); }
}).listen(4798);
const ORIGIN = 'http://localhost:4798';
// Stand-in for the Android share sheet: a page elsewhere that POSTs the file to the share target.
const share = createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/html' }); res.end(`<form method="post" enctype="multipart/form-data" action="${ORIGIN}/?share-target"><input type="file" name="file"><button>Share</button></form>`); }).listen(4799);

const VAULT = await makeVault('Tr0ub4dor&3-horse-battery', [['GitHub', 'me'], ['Mail', 'me']]);
const PW = 'Tr0ub4dor&3-horse-battery';
const browser = await launch();
const errors = [];
const step = (s) => console.log('ok -', s);

async function phone(fsa = false) {
  const ctx = await browser.newContext({ ...devices['Pixel 7'] });
  // Android Chrome has no File System Access picker: the app falls back to <input type=file>.
  if (!fsa) await ctx.addInitScript(() => { delete window.showOpenFilePicker; delete window.showSaveFilePicker; });
  const page = await ctx.newPage();
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  await page.goto(`${ORIGIN}/`);
  await page.waitForSelector('.welcome-card h1');
  return { ctx, page };
}
async function pick(page, file) {
  const [fc] = await Promise.all([page.waitForEvent('filechooser'), page.getByRole('button', { name: 'Open file' }).click()]);
  const accept = await fc.element().getAttribute('accept');
  await fc.setFiles(file);
  return accept;
}

// 1. Picker shows all files; a vault with no extension is recognised and opens
let { ctx, page } = await phone();
const accept = await pick(page, { name: 'document_1234', mimeType: 'application/octet-stream', buffer: VAULT });
if (accept) throw new Error(`mobile picker still filters: accept="${accept}"`);
await page.waitForSelector('.unlock');
const pill = await page.locator('.file-pill').textContent();
if (!pill.includes('document_1234.kdbx')) throw new Error(`name not fixed: ${pill}`);
await page.locator('.unlock .pw-wrap input').fill(PW);
await page.getByRole('button', { name: 'Open vault' }).click();
await page.waitForSelector('.vault');
step('phone picker shows every file; "document_1234" recognised as a vault and opened as document_1234.kdbx');
await page.screenshot({ path: join(OUT, 'mobile-vault.png') });
await page.locator('.entry').first().click(); await page.waitForSelector('.detail .kv'); await page.screenshot({ path: join(OUT, 'mobile-entry.png') });
await ctx.close();

// 2. ".kdbx.bin" from a download and a renamed vault also work; non-vault files are refused clearly
({ ctx, page } = await phone());
await pick(page, { name: 'Passwords.kdbx.bin', mimeType: 'application/octet-stream', buffer: VAULT });
await page.waitForSelector('.unlock');
if (!(await page.locator('.file-pill').textContent()).includes('Passwords.kdbx')) throw new Error('bin name');
await page.getByRole('button', { name: 'Back' }).click();
await pick(page, { name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('hello world') });
await page.waitForSelector(".toast >> text=isn't a KeePass database");
step('"Passwords.kdbx.bin" opens; a random file gets a clear message');

// 3. CSV export without an extension goes to import
await pick(page, { name: 'export', mimeType: 'text/plain', buffer: Buffer.from('name,url,username,password\nGitHub,https://github.com,me,pw1\n') });
await page.waitForSelector('.modal >> text=Import export.csv');
step('extension-less CSV export recognised and offered for import');
await ctx.close();

// 4. Phone browsers that do have a file picker API: no type filter either
({ ctx, page } = await phone(true));
const opts = await page.evaluate(() => new Promise((resolve) => { window.showOpenFilePicker = async (o) => { resolve(o); throw new DOMException('cancel', 'AbortError'); }; document.querySelector('.welcome-actions .btn').click(); }));
if (opts.types) throw new Error('FSA picker still filtered on mobile');
step('file picker API (where present) is not filtered on phones');
await ctx.close();

// 5. Share a .kdbx to the installed app
({ ctx, page } = await phone());
await page.waitForFunction(() => navigator.serviceWorker.controller !== null, null, { timeout: 20000 });
const sharer = await ctx.newPage();
await sharer.goto('http://localhost:4799/');
await sharer.locator('input[type=file]').setInputFiles({ name: 'Family.kdbx', mimeType: 'application/octet-stream', buffer: VAULT });
await sharer.getByRole('button', { name: 'Share' }).click();
await sharer.waitForSelector('.unlock', { timeout: 20000 });
if (!(await sharer.locator('.file-pill').textContent()).includes('Family.kdbx')) throw new Error('shared file not opened');
if (sharer.url().includes('shared=')) throw new Error('share param not cleared');
const left = await sharer.evaluate(async () => (await (await caches.open('mxshare')).keys()).length);
if (left) throw new Error('shared file left in cache');
await sharer.locator('.unlock .pw-wrap input').fill(PW);
await sharer.getByRole('button', { name: 'Open vault' }).click();
await sharer.waitForSelector('.vault');
step('file shared to MXPass opens on the unlock screen; the temporary copy is deleted');
await ctx.close();

// 5b. Phone navigation: list ⇄ entry, system Back, drawer
({ ctx, page } = await phone());
await page.getByRole('button', { name: 'Demo' }).click();
await page.waitForSelector('.vault[data-view=list] .entry');
const view = () => page.locator('.vault').getAttribute('data-view');
await page.locator('.entry').filter({ hasText: 'GitHub' }).first().click();
if ((await view()) !== 'detail' || !(await page.locator('.detail .kv').first().isVisible()) || await page.locator('.list .entry').first().isVisible()) throw new Error('entry not shown full-screen');
await page.goBack();
await page.waitForSelector('.vault[data-view=list]');
if (!(await page.locator('.list .entry').first().isVisible())) throw new Error('list not visible after Back');
if (!page.url().startsWith('http://localhost:4798/')) throw new Error('Back left the app');
await page.locator('.entry').filter({ hasText: 'GitHub' }).first().click();
await page.getByRole('button', { name: 'Edit', exact: true }).click();
await page.waitForSelector('.editor');
await page.goBack();
await page.waitForSelector('.detail .kv');
if ((await view()) !== 'detail') throw new Error('Back from editor should return to the entry');
await page.locator('.detail .back-btn').click();
await page.waitForSelector('.vault[data-view=list]');
await page.locator('.nav-toggle').click();
await page.waitForSelector('.vault[data-drawer=open]');
await page.locator('.sidebar .group').filter({ hasText: 'Banking' }).click();
await page.waitForSelector('.vault:not([data-drawer])');
if (!(await page.locator('.list-head').textContent()).includes('Banking')) throw new Error('drawer group pick failed');
await page.locator('.new-entry').click();
await page.waitForSelector('.vault[data-view=detail] .editor');
await page.locator('.editor .back-btn').click();
await page.waitForSelector('.vault[data-view=list]');
if ((await page.locator('.list .entry').count()) !== 1) throw new Error('cancelled new entry was kept');
step('phone: entry opens full-screen; Back gesture/button returns (editor → entry → list); drawer picks a group');
await ctx.close();

// 6. Desktop keeps the .kdbx filter
const dctx = await browser.newContext();
await dctx.addInitScript(() => { delete window.showOpenFilePicker; });
const dp = await dctx.newPage();
await dp.goto(`${ORIGIN}/`);
await dp.waitForSelector('.welcome-card h1');
const [dfc] = await Promise.all([dp.waitForEvent('filechooser'), dp.getByRole('button', { name: 'Open file' }).click()]);
const dacc = await dfc.element().getAttribute('accept');
if (dacc !== '.kdbx,.kdb,.xml,.csv,.json,.1pux') throw new Error(`desktop filter changed: ${dacc}`);
step('desktop picker still filters to .kdbx/.kdb/.xml/.csv');

console.log('errors:', errors.length ? errors : 'none');
await browser.close(); server.close(); share.close();
if (errors.length) process.exit(1);
console.log('MOBILE E2E PASSED');
