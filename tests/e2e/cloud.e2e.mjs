// MXPass optional cloud storage, end to end, with fake Dropbox and WebDAV servers (no real network).
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { execSync } from 'node:child_process';
import { serve, launch, errorWatch, step as okStep, OUT, hasKeepassxc } from './lib.mjs';
import { addEntry, titles } from './kdbx-node.mjs';

const srv = await serve();
const ORIGIN = srv.origin;
const CLOUDP = '/cloud';
const SHOTS = OUT;
const tmp = (n) => join(OUT, n);
if (!hasKeepassxc) console.log('note: keepassxc-cli not installed; KeePassXC cross-checks are skipped');
const kpxc = (cmd) => execSync(cmd).toString();

// ---------- fake WebDAV (CORS-enabled, Basic auth) ----------
const dav = new Map(); // path -> { data, modified }
const DAV = 'http://localhost:4797';
const davServer = createServer((req, res) => {
  const cors = { 'access-control-allow-origin': ORIGIN, 'access-control-allow-headers': 'authorization, depth, content-type', 'access-control-allow-methods': 'GET, HEAD, PUT, PROPFIND, OPTIONS', 'access-control-expose-headers': 'last-modified, content-length' };
  if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
  if (req.headers.authorization !== `Basic ${Buffer.from('alice:dav-pass').toString('base64')}`) { res.writeHead(401, cors); return res.end(); }
  const path = decodeURIComponent(req.url.split('?')[0]);
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    if (req.method === 'PROPFIND') {
      const items = [...dav.entries()].filter(([p]) => p.startsWith(path));
      const xml = `<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>${path}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response>${items.map(([p, f]) => `<d:response><d:href>${encodeURI(p)}</d:href><d:propstat><d:prop><d:getlastmodified>${new Date(f.modified).toUTCString()}</d:getlastmodified><d:getcontentlength>${f.data.length}</d:getcontentlength><d:resourcetype/></d:prop></d:propstat></d:response>`).join('')}</d:multistatus>`;
      res.writeHead(207, { ...cors, 'content-type': 'application/xml' }); return res.end(xml);
    }
    const f = dav.get(path);
    if (req.method === 'PUT') { dav.set(path, { data: Buffer.concat(chunks), modified: Date.now() }); res.writeHead(201, cors); return res.end(); }
    if (!f) { res.writeHead(404, cors); return res.end(); }
    res.writeHead(200, { ...cors, 'last-modified': new Date(f.modified).toUTCString(), 'content-length': f.data.length });
    res.end(req.method === 'HEAD' ? undefined : f.data);
  });
}).listen(4797);

// ---------- fake Dropbox (via request interception) ----------
const dbx = new Map(); // id -> { name, path, data, modified }
let dbxSeq = 0;
let dbxDown = false;
let revSeq = 100;
const meta = (id) => { const f = dbx.get(id); return { '.tag': 'file', id, name: f.name, path_display: f.path, server_modified: new Date(f.modified).toISOString(), rev: `r${f.rev}`, size: f.data.length }; };
let conflicts = 0;
let fail503 = 0;
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': '*' };
const external = [];

const browser = await launch();
const ctx = await browser.newContext({ viewport: { width: 1400, height: 880 } });
await ctx.route(/^https:\/\/(www\.dropbox\.com|api\.dropboxapi\.com|content\.dropboxapi\.com)\//, async (route) => {
  const req = route.request();
  const url = new URL(req.url());
  const fromCloudPage = new URL(req.frame()?.url() || 'about:blank').pathname === CLOUDP;
  external.push({ url: url.origin + url.pathname, fromCloudPage, nav: req.isNavigationRequest() });
  if (req.method() === 'OPTIONS') return route.fulfill({ status: 204, headers: CORS });
  if (dbxDown) return route.abort('internetdisconnected');
  if (url.host === 'www.dropbox.com') {
    // authorize → straight back to the redirect URI with a code
    const p = url.searchParams;
    if (p.get('client_id') !== 'test-app-key' || p.get('code_challenge_method') !== 'S256') return route.fulfill({ status: 400, body: 'bad request' });
    return route.fulfill({ status: 302, headers: { location: `${p.get('redirect_uri')}?code=CODE123&state=${p.get('state')}` } });
  }
  const json = (o) => route.fulfill({ status: 200, headers: { ...CORS, 'content-type': 'application/json' }, body: JSON.stringify(o) });
  const auth = req.headers().authorization;
  if (url.pathname === '/oauth2/token') {
    const b = new URLSearchParams(req.postData());
    if (b.get('code') !== 'CODE123' || !b.get('code_verifier')) return route.fulfill({ status: 400, headers: CORS, body: 'bad code' });
    return json({ access_token: 'AT1', refresh_token: 'RT1', expires_in: 14400 });
  }
  if (auth !== 'Bearer AT1') return route.fulfill({ status: 401, headers: CORS, body: 'unauthorized' });
  const arg = req.headers()['dropbox-api-arg'] ? JSON.parse(req.headers()['dropbox-api-arg']) : null;
  if (url.pathname === '/2/users/get_current_account') return json({ email: 'alice@example.com' });
  if (url.pathname === '/2/files/list_folder') return json({ entries: [...dbx.keys()].map(meta), has_more: false });
  if (url.pathname === '/2/files/get_metadata') return json(meta(JSON.parse(req.postData()).path));
  if (url.pathname === '/2/files/download') {
    const f = dbx.get(arg.path);
    return route.fulfill({ status: 200, headers: { ...CORS, 'content-type': 'application/octet-stream' }, body: f.data });
  }
  if (url.pathname === '/2/files/upload' && fail503 > 0) { fail503--; return route.fulfill({ status: 503, headers: CORS, body: 'busy' }); }
  if (url.pathname === '/2/files/upload') {
    const data = req.postDataBuffer();
    let id = arg.path;
    if (arg.mode === 'add') { id = `id:${++dbxSeq}`; dbx.set(id, { name: arg.path.slice(1), path: arg.path, data, modified: Date.now(), rev: ++revSeq }); }
    else {
      if (arg.mode['.tag'] === 'update' && arg.mode.update !== `r${dbx.get(id).rev}`) { conflicts++; return route.fulfill({ status: 409, headers: { ...CORS, 'content-type': 'application/json' }, body: JSON.stringify({ error_summary: 'path/conflict/file/..', error: { '.tag': 'path', reason: { '.tag': 'conflict' } } }) }); }
      Object.assign(dbx.get(id), { data, modified: Date.now(), rev: ++revSeq });
    }
    return json(meta(id));
  }
  return route.fulfill({ status: 404, headers: CORS, body: 'nope' });
});

const page = await ctx.newPage();
const errors = [];
const watch = (p) => { p.on('pageerror', (e) => errors.push(String(e))); p.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource|ERR_INTERNET_DISCONNECTED|Framing '.*\/cloud'|frame-src 'none'/.test(m.text())) errors.push(m.text()); }); };
watch(page);
ctx.on('page', watch);
const step = okStep;
const shot = (n, p = page) => p.screenshot({ path: `${SHOTS}/${n}.png` });
const P = 'Cloud-Vault-Pass-2026!';
const settings = async () => { await page.getByTitle('Menu', { exact: true }).click(); await page.getByRole('button', { name: /^Settings/ }).click(); await page.waitForSelector('.modal'); };

// 1. Off by default: no cloud UI, frames forbidden for the page's lifetime
await page.goto(`${ORIGIN}/`);
await page.waitForSelector('.welcome-card h1');
if (await page.getByRole('button', { name: 'Open from cloud' }).count()) throw new Error('cloud button visible while off');
const lockMeta = await page.evaluate(() => [...document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]')].map((m) => m.content).join(' | '));
if (!lockMeta.includes("frame-src 'none'")) throw new Error('lockdown meta missing');
const blocked = await page.evaluate((src) => new Promise((resolve) => {
  document.addEventListener('securitypolicyviolation', (e) => resolve(e.violatedDirective), { once: true });
  const f = document.createElement('iframe'); f.src = src; document.body.appendChild(f);
  setTimeout(() => resolve('not blocked'), 2000);
}), CLOUDP);
if (!/frame-src|child-src/.test(blocked)) throw new Error(`cloud frame not blocked while off: ${blocked}`);
const swOk = await page.evaluate(() => navigator.serviceWorker.ready.then(() => true));
if (!swOk) throw new Error('service worker blocked');
step(`off by default: no cloud UI; the page can't load the connector (${blocked} blocked); offline worker still runs`);

// 2. Turn it on in Settings (needs a vault open for the menu → use the demo)
await page.getByRole('button', { name: 'Demo' }).click();
await page.waitForSelector('.vault');
await settings();
await page.locator('.modal').getByText('Use cloud storage (optional)').click();
await page.getByRole('button', { name: 'Turn on' }).click();
await page.getByRole('button', { name: 'Reload now' }).click();
await page.waitForSelector('.welcome-card h1, .vault');
if (await page.locator('.vault').count()) { await page.getByTitle('Menu', { exact: true }).click(); await page.getByRole('button', { name: /^Close (vault|all vaults)/ }).click(); const d = page.getByRole('button', { name: /without saving|Discard/i }); if (await d.count()) await d.click(); }
await page.waitForSelector('text=Open from cloud');
const metaOn = await page.evaluate(() => [...document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]')].map((m) => m.content).join(' | '));
if (metaOn.includes("frame-src 'none'")) throw new Error('still locked after enabling');
step('turned on (with confirmation + reload): "Open from cloud" shown');

// 3. Connect Dropbox with an app key via the popup
await page.getByRole('button', { name: 'Open from cloud' }).click();
await page.waitForSelector('.modal >> text=No cloud account is connected yet');
const dbxBtn = page.locator('.modal').getByRole('button', { name: 'Dropbox' });
if (!(await dbxBtn.isDisabled())) throw new Error('Dropbox should need an app key');
await page.keyboard.press('Escape');
await page.evaluate(() => localStorage.setItem('mxpass.cloud.keys', JSON.stringify({ dropbox: 'test-app-key' })));
await page.getByRole('button', { name: 'Open from cloud' }).click();
const [popup] = await Promise.all([ctx.waitForEvent('page'), page.locator('.modal').getByRole('button', { name: 'Dropbox' }).click()]);
await page.waitForSelector('.toast >> text=Dropbox connected: alice@example.com', { timeout: 15000 });
await popup.waitForEvent('close', { timeout: 5000 }).catch(() => {});
step('Dropbox connected through the sign-in window (PKCE), app never sees the token');
await page.waitForSelector('.modal >> text=No .kdbx files found here');
await page.keyboard.press('Escape');

// 4. Create a vault saved to Dropbox
await page.getByRole('button', { name: 'New', exact: true }).click();
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill(P); await pws.nth(1).fill(P);
const saveTo = page.locator('.modal label').filter({ hasText: 'Save to' }).locator('select');
await page.waitForFunction(() => [...document.querySelectorAll('.modal option')].some((o) => o.value.startsWith('cloud:dropbox')));
await saveTo.selectOption({ label: 'Dropbox · alice@example.com' });
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault');
await page.waitForSelector('.toast >> text=saved to Dropbox');
if (dbx.size !== 1) throw new Error('vault not uploaded');
step(`vault created in Dropbox: ${[...dbx.values()][0].path}`);

// 5. Add an entry → auto-save uploads it
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Cloud Bank');
await page.locator('.editor .pw-wrap input').fill('Bank-Pass-9!');
await page.getByRole('button', { name: 'Save entry' }).click();
const before = [...dbx.values()][0].modified;
await page.waitForFunction(() => !document.querySelector('[data-file-dirty]:not([hidden])'), null, { timeout: 15000, polling: 250 });
if ([...dbx.values()][0].modified === before) throw new Error('auto-save did not upload');
await writeFile(tmp('dropbox.kdbx'), [...dbx.values()][0].data);
if (!(await titles([...dbx.values()][0].data, P)).includes('Cloud Bank')) throw new Error('entry missing in the uploaded file');
if (hasKeepassxc && !kpxc(`echo '${P}' | keepassxc-cli ls -R ${tmp('dropbox.kdbx')} 2>/dev/null`).includes('Cloud Bank')) throw new Error('KeePassXC can\'t see the entry');
step('auto-save uploaded the change; KeePassXC opens the Dropbox copy');
await shot('01-vault-dropbox');

// 6. Changed on another device → saving merges automatically, nothing lost
const remote = [...dbx.values()][0];
const bumped = remote.rev;
Object.assign(remote, { data: await addEntry(remote.data, P, 'From phone', 'phone-user'), modified: Date.now(), rev: ++revSeq });
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Second');
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForSelector('.toast >> text=Merged changes made on another device', { timeout: 20000 });
for (let i = 0; i < 40 && remote.rev === bumped + 1; i++) await page.waitForTimeout(250);
if (await page.locator('.modal').count()) throw new Error('a dialog interrupted the save');
const merged = (await titles(remote.data, P)).join(' | ');
if (!merged.includes('From phone') || !merged.includes('Second') || !merged.includes('Cloud Bank')) throw new Error(`merge lost data: ${merged}`);
if (hasKeepassxc) { await writeFile(tmp('merged.kdbx'), remote.data); if (!kpxc(`echo '${P}' | keepassxc-cli ls -R ${tmp('merged.kdbx')} 2>/dev/null`).includes('From phone')) throw new Error('KeePassXC can\'t read the merged file'); }
await page.waitForSelector('.entry >> text=From phone');
step(`changed on another device: upload refused (${conflicts}), merged automatically and re-uploaded with both changes, no dialog`);

// 6b. Manual Save button on an unchanged vault: just saves
await page.locator('.entry').filter({ hasText: 'Second' }).first().click();
await page.getByRole('button', { name: 'Edit', exact: true }).click();
await page.locator('.editor input').nth(0).fill('Second (edited)');
await page.getByRole('button', { name: 'Save entry' }).click();
fail503 = 2;
await page.keyboard.press('Control+s');
await page.waitForSelector('.toast >> text=/^Saved to Dropbox$/', { timeout: 20000 });
if (fail503 !== 0) { console.log('DBG', await page.locator('.toast').allTextContents(), await page.locator('[data-file-dirty]').evaluateAll((n) => n.map((x) => x.hidden))); throw new Error('retries not used'); }
step('Ctrl+S uploads to Dropbox; two "server busy" errors were retried automatically');

// 6c. Sync status + Sync now pulls changes made on another device (no local edits)
await page.setViewportSize({ width: 1400, height: 880 });
const pill = page.locator('.sync-pill');
await page.waitForFunction(() => /Synced/.test(document.querySelector('.sync-pill')?.textContent || ''));
Object.assign(remote, { data: await addEntry(remote.data, P, 'From tablet'), modified: Date.now(), rev: ++revSeq });
await pill.click();
await page.waitForSelector('.toast >> text=Updated with changes from another device');
await page.waitForSelector('.entry >> text=From tablet');
if (!/Synced just now/.test(await pill.textContent())) throw new Error(`pill: ${await pill.textContent()}`);
await pill.click();
await page.waitForSelector('.toast >> text=is up to date');
step('sync status shows "Synced just now"; Sync now pulled an entry added on another device');

// 7. Offline: save stays on the device, uploads when back online
dbxDown = true;
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Offline entry');
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForSelector('.toast >> text=Saved on this device', { timeout: 15000 });
await page.waitForTimeout(300);
if (!/Offline|Waiting|problem/.test(await page.locator('.sync-pill').textContent())) throw new Error(`pill while offline: ${await page.locator('.sync-pill').textContent()}`);
step('cloud unreachable: changes kept on this device');
dbxDown = false;
const upBefore = [...dbx.values()][0].modified;
await page.evaluate(() => window.dispatchEvent(new Event('online')));
for (let i = 0; i < 60 && [...dbx.values()][0].modified === upBefore; i++) await page.waitForTimeout(250);
let dirtyShown = 1;
for (let i = 0; i < 20 && (dirtyShown = await page.locator('[data-file-dirty]:not([hidden])').count()); i++) await page.waitForTimeout(250);
if (dirtyShown) { console.log('DBG', await page.locator('.modal h2').allTextContents(), await page.locator('.toast').allTextContents(), [...dbx.values()][0].modified, upBefore); await shot('fail-online'); throw new Error('still marked unsaved after upload'); }
if ([...dbx.values()][0].modified === upBefore) throw new Error('did not upload after coming online');
step('back online: pending changes uploaded');

// 8. Close and reopen from "Your vaults"
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /^Close (vault|all vaults)/ }).click();
await page.waitForSelector('.recent-item');
const row = page.locator('.recent-open').filter({ hasText: 'My Vault' }).first();
if (!(await row.textContent()).includes('Dropbox')) throw new Error('cloud row missing');
await row.click();
await page.locator('.unlock .pw-wrap input').fill(P);
await page.getByRole('button', { name: 'Open vault' }).click();
await page.waitForSelector('.entry >> text=Offline entry');
step('reopened from the Dropbox entry in "Your vaults"');

// 9. Offline open falls back to the offline copy
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /^Close (vault|all vaults)/ }).click();
dbxDown = true;
await page.locator('.recent-open').filter({ hasText: 'My Vault' }).first().click();
await page.waitForSelector('.toast >> text=Opening the offline copy');
await page.locator('.unlock .pw-wrap input').fill(P);
await page.getByRole('button', { name: 'Open vault' }).click();
await page.waitForSelector('.entry >> text=Cloud Bank');
dbxDown = false;
step('cloud unreachable on open → offline copy opened (still linked to Dropbox)');
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /^Close (vault|all vaults)/ }).click();

// 10. WebDAV: add a server, save a copy there, list it
await page.waitForSelector('text=Open from cloud');
await page.getByRole('button', { name: 'Demo' }).click();
await page.waitForSelector('.vault');
await settings();
await page.waitForSelector('.modal >> text=Add server');
await page.getByRole('button', { name: 'Add server' }).click();
const wd = page.locator('.modal').last();
await wd.locator('input[type=url]').fill(`${DAV}/dav/vaults/`);
await wd.locator('label').filter({ hasText: 'Username' }).locator('input').fill('alice');
await wd.locator('.pw-wrap input').fill('dav-pass');
await wd.getByRole('button', { name: 'Connect' }).click();
await page.waitForSelector('.toast >> text=Connected to alice @ localhost:4797');
await shot('02-settings-cloud');
await page.keyboard.press('Escape');
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Save to cloud…' }).click();
await page.getByRole('button', { name: /WebDAV · alice/ }).click();
await page.waitForSelector('.toast >> text=Saved to WebDAV');
if (!dav.has('/dav/vaults/Demo.kdbx')) throw new Error(`webdav upload missing: ${[...dav.keys()]}`);
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Open from cloud…' }).click();
await page.locator('.modal .chip').filter({ hasText: 'WebDAV' }).click();
await page.waitForSelector('.modal .cloud-file >> text=Demo.kdbx');
await shot('03-open-from-cloud');
await page.keyboard.press('Escape');
step('WebDAV server added; demo saved there and listed');

// 11. Every outside request came from the connector page, never from the vault app
const fromApp = external.filter((r) => !r.fromCloudPage && !r.nav);
if (fromApp.length) throw new Error(`requests from the app page: ${JSON.stringify(fromApp)}`);
step(`${external.length} cloud requests, all made by the connector page (0 by the vault app)`);

// 12. Turn off again → back to fully blocked
await settings();
await page.locator('.modal').getByText('Use cloud storage (optional)').click();
await page.getByRole('button', { name: 'Reload now' }).click();
await page.waitForSelector('.welcome-card h1, .vault');
const offMeta = await page.evaluate(() => [...document.querySelectorAll('meta[http-equiv="Content-Security-Policy"]')].map((m) => m.content).join(' | '));
if (!offMeta.includes("frame-src 'none'")) throw new Error('not locked after turning off');
if (await page.getByRole('button', { name: 'Open from cloud' }).count()) throw new Error('cloud UI still visible');
step('turned off: cloud UI gone and the connector is blocked again');

console.log('errors:', errors.length ? errors : 'none');
await browser.close(); srv.close(); davServer.close();
if (errors.length) process.exit(1);
console.log('CLOUD E2E PASSED');
