// MXPass v1.2 end-to-end: KeeWeb-style file handling + features, in headless Chrome with the production CSP.
import { launch, DIST, OUT } from './lib.mjs';
import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { extname, join } from 'node:path';

const SHOTS = join(OUT, 'v12');
await mkdir(SHOTS, { recursive: true });
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.webmanifest': 'application/manifest+json' };
const server = createServer(async (req, res) => { const p = join(DIST, decodeURIComponent(req.url.split('?')[0]).replace(/\/$/, '/index.html')); try { const body = await readFile(/\/cloud$/.test(p) ? `${p}.html` : p); res.writeHead(200, { 'content-type': /\/cloud$/.test(p) ? 'text/html' : MIME[extname(p)] || 'application/octet-stream' }); res.end(body); } catch { res.writeHead(404); res.end(); } }).listen(4794);
const ORIGIN = 'http://localhost:4794';

const browser = await launch();
const ctx = await browser.newContext({ viewport: { width: 1400, height: 880 }, acceptDownloads: true });
await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: ORIGIN });
const page = await ctx.newPage();
const errors = [], external = [];
const watch = (p) => {
  p.on('pageerror', (e) => errors.push(String(e)));
  p.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
};
watch(page);
ctx.on('request', (r) => { if (!r.url().startsWith(ORIGIN) && !r.url().startsWith('data:') && !r.url().startsWith('blob:')) external.push(r.url()); });
const step = (s) => console.log('ok -', s);
const shot = (n, p = page) => p.screenshot({ path: `${SHOTS}/${n}.png` });
const P1 = 'Personal-Vault-Pass-2026!';
const fileBlock = (name, p = page) => p.locator('.file-block').filter({ has: p.locator('.file-name', { hasText: name }) });

await page.goto(`${ORIGIN}/`);
await page.evaluate(() => localStorage.clear());
await page.reload();

// 1) create a vault stored on this device, choosing auto-lock 30 min
await page.getByRole('button', { name: 'New', exact: true }).click();
await page.locator('.modal input').first().fill('Personal');
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill(P1); await pws.nth(1).fill(P1);
await page.locator('.modal label').filter({ hasText: 'Save to' }).locator('select').selectOption('device');
await page.locator('.modal label').filter({ hasText: 'Lock automatically after' }).locator('select').selectOption('30');
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 30000 });
const autoLock = await page.evaluate(() => JSON.parse(localStorage.getItem('mxpass.settings')).autoLockMin);
if (autoLock !== 30) throw new Error('autolock ' + autoLock);
step('vault created on this device, auto-lock = 30 min');

// 2) add an entry
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Bank login');
await page.locator('.editor .pw-wrap input').fill('B4nk-Login-Secret!');
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForTimeout(1200);
step('entry added + auto-saved to device');

// 3) open the demo alongside (two files)
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Your vaults' }).click();
await page.getByRole('button', { name: 'Demo' }).click();
await page.waitForSelector('.vault');
const blocks = await page.locator('.file-block').count();
await page.locator('.group').filter({ hasText: 'All items' }).first().click();
const allCount = await page.locator('.entry').count();
if (blocks !== 2 || allCount !== 7) throw new Error(`blocks ${blocks} all ${allCount}`);
await page.getByPlaceholder(/Search all open vaults/).fill('git');
if ((await page.locator('.entry').count()) !== 1) throw new Error('cross-file search');
await page.getByPlaceholder(/Search all open vaults/).fill('');
step('two vaults open; All items = 7; search spans both files');
await shot('01-two-files');

// 4) drag an entry from Demo into Personal
await page.locator('.entry').filter({ hasText: 'Visa card' }).dragTo(fileBlock('Personal').locator('.group').first());
await page.waitForTimeout(500);
await fileBlock('Personal').locator('.group').first().click();
const personal = await page.locator('.entry-title').allTextContents();
if (!personal.includes('Visa card') || !personal.includes('Bank login')) throw new Error('cross-file move ' + personal);
step('dragged "Visa card" from Demo into Personal');

// 5) colors + 6) table view
await page.locator('.group').filter({ hasText: 'All items' }).first().click();
await page.locator('.color-chip').first().click();
const colored = await page.locator('.entry').count();
await page.getByTitle('Sort and view').click();
await page.getByRole('button', { name: 'Table view' }).click();
const rows = await page.locator('.entry-table tbody tr').count();
await shot('02-table-view');
await page.getByTitle('Sort and view').click();
await page.getByRole('button', { name: 'Table view' }).click();
if (colored < 1 || rows < 1) throw new Error('colors/table');
step(`colour filter (${colored}) and table view (${rows} rows)`);

// 7) attachment preview
await page.locator('.group').filter({ hasText: 'All items' }).first().click();
await page.locator('.entry').filter({ hasText: 'Recovery codes' }).click();
await page.getByTitle('Preview').click();
const pv = await page.locator('.preview-text').textContent();
if (!pv.includes('1111-2222')) throw new Error('preview');
await page.keyboard.press('Escape');
step('attachment preview');

// 8) generator presets
await page.getByTitle(/Password generator/).click();
await page.locator('.chip', { hasText: 'PIN 6' }).click();
const pin = await page.locator('.gen-out').textContent();
await page.locator('.chip', { hasText: 'MAC address' }).click();
const mac = await page.locator('.gen-out').textContent();
await page.locator('.chip', { hasText: 'Pronounceable' }).click();
await shot('03-generator');
await page.keyboard.press('Escape');
if (!/^\d{6}$/.test(pin) || !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac)) throw new Error(`presets ${pin} ${mac}`);
step(`generator presets: PIN ${pin}, MAC ${mac}`);

// 9) shortcuts + 10) keyboard navigation and copy
await page.locator('.entry').first().click();
const first = await page.locator('.entry.active .entry-title').textContent();
await page.keyboard.press('ArrowDown');
const second = await page.locator('.entry.active .entry-title').textContent();
await page.keyboard.press('Control+c');
const clip = await page.evaluate(() => navigator.clipboard.readText());
await page.keyboard.press('Shift+?');
await page.waitForSelector('.kbd-table');
await page.keyboard.press('Escape');
if (first === second || !clip) throw new Error('keyboard');
step(`keyboard: ↓ ${first} → ${second}, Ctrl+C copied, ? shows shortcuts`);

// 11) import a Bitwarden-style CSV into Personal
await fileBlock('Personal').getByTitle('Vault menu').click();
const csv = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nSocial,,login,Twitter,note1,"PIN: 1234",0,https://x.com,me@x.com,Tw1tter-Pass!,JBSWY3DPEHPK3PXP\n,,login,Netflix,,,0,https://netflix.com,me,N3tflix!,\n';
const [fc] = await Promise.all([page.waitForEvent('filechooser'), page.getByRole('button', { name: 'Import from another app…' }).click()]);
await fc.setFiles({ name: 'bitwarden_export.csv', mimeType: 'text/csv', buffer: Buffer.from(csv) });
await page.getByRole('button', { name: 'Import', exact: true }).click();
await page.waitForTimeout(500);
await page.getByPlaceholder(/Search all open vaults/).fill('twitter');
await page.locator('.entry').first().click();
const tw = await page.locator('.detail').textContent();
await page.getByPlaceholder(/Search all open vaults/).fill('');
if (!tw.includes('me@x.com') || !tw.includes('2FA code') || !tw.includes('PIN')) throw new Error('import ' + tw.slice(0, 200));
step('imported Bitwarden CSV (folder, 2FA, custom field)');

// 12) export CSV (download stays local)
await fileBlock('Personal').getByTitle('Vault menu').click();
await page.getByRole('button', { name: 'Export…' }).click();
await page.locator('.modal input[type=checkbox]').check();
const [dl] = await Promise.all([page.waitForEvent('download'), page.locator('.export-opt', { hasText: 'CSV spreadsheet' }).click()]);
const csvOut = await (await import('node:fs/promises')).readFile(await dl.path(), 'utf8');
await page.keyboard.press('Escape');
if (!csvOut.includes('Bank login') || !csvOut.includes('Twitter')) throw new Error('export');
step(`exported CSV (${dl.suggestedFilename()})`);
await page.waitForTimeout(1200);

// 13) lock all → unlock Personal (auto-lock picker shown) → Demo still locked → unlock it
await page.keyboard.press('Control+l');
await page.waitForSelector('text=Vault locked');
const picker = await page.locator('label').filter({ hasText: 'Lock automatically after' }).locator('select').inputValue();
await shot('04-locked');
await page.locator('.pw-wrap input').fill(page.url().includes('x') ? '' : (await page.locator('.file-pill').textContent()).includes('Demo') ? 'demo' : P1);
await page.getByRole('button', { name: 'Unlock' }).click();
await page.waitForSelector('.vault', { timeout: 30000 });
const lockedBtn = page.locator('.file-block.locked').getByRole('button', { name: 'Unlock' });
await lockedBtn.click();
await page.locator('.pw-wrap input').fill((await page.locator('.file-pill').textContent()).includes('Demo') ? 'demo' : P1);
await page.getByRole('button', { name: 'Unlock' }).click();
await page.waitForSelector('.vault', { timeout: 30000 });
if ((await page.locator('.file-block.locked').count()) !== 0) throw new Error('unlock both');
step(`lock all, picker shows ${picker} min, unlocked both files one by one`);

// 14) save Personal, close everything, reopen from "Your vaults" (device storage)
await fileBlock('Personal').getByTitle('Vault menu').click();
await page.getByRole('button', { name: 'Save', exact: true }).click();
await page.waitForTimeout(800);
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /Close all vaults/ }).click();
const discard = page.getByRole('button', { name: 'Close without saving' });
if (await discard.count()) await discard.click();
await page.waitForSelector('.recent-open');
const listed = await page.locator('.recent-open').allTextContents();
await shot('05-your-vaults');
await page.locator('.recent-open', { hasText: 'Personal' }).click();
await page.locator('.pw-wrap input').fill(P1);
await page.getByRole('button', { name: 'Open vault' }).click();
await page.waitForSelector('.vault', { timeout: 30000 });
const titles = await page.locator('.entry-title').allTextContents();
if (!['Bank login', 'Visa card', 'Twitter', 'Netflix'].every((t) => titles.includes(t))) throw new Error('persisted ' + titles);
step(`reopened from device storage: ${titles.join(', ')}`);

// 15) another tab saves the same vault → this tab merges on save
const p2 = await ctx.newPage(); watch(p2);
await p2.goto(`${ORIGIN}/`);
await p2.locator('.recent-open', { hasText: 'Personal' }).click();
await p2.locator('.pw-wrap input').fill(P1);
await p2.getByRole('button', { name: 'Open vault' }).click();
await p2.waitForSelector('.vault', { timeout: 30000 });
await p2.locator('.new-entry').click();
await p2.locator('.editor input').nth(0).fill('From other tab');
await p2.getByRole('button', { name: 'Save entry' }).click();
await p2.waitForTimeout(1500);
await page.bringToFront();
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('From this tab');
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForSelector('text=File changed elsewhere', { timeout: 10000 });
await shot('06-conflict');
await page.getByRole('button', { name: 'Merge & save' }).click();
await page.waitForTimeout(1500);
const merged = await page.locator('.entry-title').allTextContents();
if (!merged.includes('From other tab') || !merged.includes('From this tab')) throw new Error('merge ' + merged);
await p2.close();
step('other tab warned + changed file merged on save');

// 16) backups list
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Database settings…' }).click();
await page.waitForTimeout(500);
const backups = await page.locator('.modal .att-row').count();
await page.keyboard.press('Escape');
if (backups < 1) throw new Error('backups');
step(`${backups} local backup(s) listed`);

// 17) refresh keeps the vault open (quick unlock)
await page.waitForTimeout(800);
await page.reload();
await page.waitForSelector('.vault', { timeout: 20000 });
step('refresh reopened the vault without the password');

// dark screenshot
await page.evaluate(() => { const s = JSON.parse(localStorage.getItem('mxpass.settings')); s.theme = 'dark'; localStorage.setItem('mxpass.settings', JSON.stringify(s)); });
await page.reload();
await page.waitForSelector('.vault', { timeout: 20000 });
await page.locator('.entry').first().click();
await shot('07-dark');

console.log('external requests:', external.length ? external : 'none');
console.log('errors:', errors.length ? errors : 'none');
await browser.close(); server.close();
if (errors.length || external.length) process.exit(1);
console.log('E2E v1.2 PASSED');
