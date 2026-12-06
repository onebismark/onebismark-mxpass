// End-to-end test of MXPass v1.1 (KeePassDX feature set + themes) in headless Chrome, production CSP.
import { launch, DIST, OUT } from './lib.mjs';
import { createServer } from 'node:http';
import { readFile, writeFile } from 'node:fs/promises';
import { extname, join } from 'node:path';

const SHOTS = join(OUT, 'v11');
await (await import('node:fs/promises')).mkdir(SHOTS, { recursive: true });
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.webmanifest': 'application/manifest+json' };
const server = createServer(async (req, res) => {
  const p = join(DIST, decodeURIComponent(req.url.split('?')[0]).replace(/\/$/, '/index.html'));
  try { const body = await readFile(/\/cloud$/.test(p) ? `${p}.html` : p); res.writeHead(200, { 'content-type': /\/cloud$/.test(p) ? 'text/html' : MIME[extname(p)] || 'application/octet-stream' }); res.end(body); }
  catch { res.writeHead(404); res.end(); }
}).listen(4790);

const browser = await launch();
const ctx = await browser.newContext({ viewport: { width: 1360, height: 860 } });
await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: 'http://localhost:4790' });
const page = await ctx.newPage();
const errors = [];
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
page.on('pageerror', (e) => errors.push(String(e)));
await page.addInitScript(() => {
  window.__disk = {};
  const mk = (name) => ({
    name, kind: 'file',
    async getFile() { return new File([window.__disk[name] || new ArrayBuffer(0)], name, { lastModified: (window.__mt ||= {})[name] || 1 }); },
    async createWritable() { const c = []; return { write: async (d) => c.push(d), close: async () => { window.__disk[name] = await new Blob(c).arrayBuffer(); (window.__mt ||= {})[name] = Date.now(); } }; },
    async requestPermission() { return 'granted'; }, async queryPermission() { return 'granted'; },
  });
  window.showSaveFilePicker = async ({ suggestedName }) => mk(suggestedName);
  window.showOpenFilePicker = async () => [mk(window.__openName)];
});
const step = (s) => console.log('step:', s);
const shot = (n) => page.screenshot({ path: `${SHOTS}/${n}.png` });
const PW = 'Tr0ub4dor&3-horse-battery';
const pickFile = async (clickFn, name, buffer, mimeType = 'application/octet-stream') => {
  const [fc] = await Promise.all([page.waitForEvent('filechooser'), clickFn()]);
  await fc.setFiles({ name, mimeType, buffer });
};

await page.goto('http://localhost:4790/');
// theme toggle
await page.evaluate(() => localStorage.clear());
await page.reload();
const t0 = await page.evaluate(() => document.documentElement.dataset.theme);
await page.locator('.theme-toggle').click();
const t1 = await page.evaluate(() => document.documentElement.dataset.theme);
if (t0 === t1) throw new Error('theme did not toggle');
await page.evaluate(() => { const s = JSON.parse(localStorage.getItem('mxpass.settings')); s.theme = 'light'; localStorage.setItem('mxpass.settings', JSON.stringify(s)); });
await page.reload();
if ((await page.evaluate(() => document.documentElement.dataset.theme)) !== 'light') throw new Error('theme not persisted');
const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
step(`theme toggle ok (${t0}→${t1}), off-white bg ${bg}`);
await shot('01-welcome-light');

// create db
await page.getByRole('button', { name: 'New', exact: true }).click();
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill(PW); await pws.nth(1).fill(PW);
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault', { timeout: 20000 });
step('vault created');

// login entry with TOTP via setup modal
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('GitHub');
await page.locator('.editor input').nth(1).fill('bismark@example.com');
await page.locator('.editor .pw-wrap input').fill('Sup3r-Secret-Pa55!');
await page.getByPlaceholder('https://').fill('https://github.com');
await page.locator('.otp-summary button').click();
await page.locator('.modal input.mono').first().fill('JBSWY3DPEHPK3PXP');
await page.locator('.modal').getByRole('button', { name: 'Save', exact: true }).click();
await page.locator('.editor summary').click();
await page.getByPlaceholder('https://').press('Tab');
await page.locator('.editor input[placeholder=""], .editor details input').first();
await page.locator('.editor details input').nth(0).fill('dev, work'); // tags
await pickFile(() => page.getByRole('button', { name: /Attach file/ }).click(), 'recovery-codes.txt', Buffer.from('1111-2222\n3333-4444'));
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForSelector('.otp-code');
await page.waitForTimeout(1100);
const code = await page.locator('.otp-code').textContent();
if (!/^\d{3} \d{3}$/.test(code)) throw new Error('otp ' + code);
if (!(await page.locator('.card-title').filter({ hasText: 'Attachments (1)' }).count())) throw new Error('attachment missing');
step('login + TOTP + tags + attachment ok: ' + code);
await shot('02-entry-light');

// QR show
await page.getByTitle('Show QR code').click();
await page.waitForSelector('.qr-box svg');
await shot('03-qr');
await page.keyboard.press('Escape');

// edit twice → history
await page.getByRole('button', { name: 'Edit', exact: true }).click();
await page.locator('.editor .pw-wrap input').fill('Second-Version-Pass!1');
await page.getByRole('button', { name: 'Save entry' }).click();
await page.getByTitle(/History/).click();
const hist = await page.locator('.hist-item').count();
if (hist !== 1) throw new Error('history count ' + hist);
await page.locator('.hist-item').getByRole('button', { name: 'Restore' }).click();
await page.getByRole('button', { name: 'Restore' }).last().click();
await page.waitForTimeout(300);
console.log('modals open:', await page.locator('.overlay').count(), 'toasts:', await page.locator('.toast').allTextContents());
await page.keyboard.press('Escape');
await page.locator('.kv').filter({ hasText: 'Password' }).first().getByTitle('Copy').click();
const clipNow = await page.evaluate(() => navigator.clipboard.readText());
if (clipNow !== 'Sup3r-Secret-Pa55!') { await shot('debug-restore'); throw new Error('restore failed: ' + clipNow); }
step('history + restore ok');

// duplicate
await page.getByTitle('Duplicate').click();
await page.waitForSelector('.entry:has-text("GitHub - Copy")');
step('duplicate ok');

// template: credit card
await page.getByTitle('New entry from template').click();
await page.locator('.tpl').filter({ hasText: 'Debit / credit card' }).click();
await page.locator('.editor input').nth(0).fill('Visa');
const cardRow = page.locator('.custom-row').nth(1);
await cardRow.locator('input').nth(1).fill('4111111111111111');
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForSelector('.kv:has-text("Card number")');
const masked = await page.locator('.kv').filter({ hasText: 'Card number' }).locator('.val').textContent();
if (!masked.includes('•')) throw new Error('card number not hidden');
step('template (card) ok, hidden field masked');

// HOTP + Steam
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Counter token');
await page.locator('.otp-summary button').click();
await page.locator('.seg-btn').filter({ hasText: 'HOTP' }).click();
await page.locator('.modal input.mono').first().fill('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
await page.locator('.modal').getByRole('button', { name: 'Save', exact: true }).click();
await page.getByRole('button', { name: 'Save entry' }).click();
await page.waitForTimeout(400);
const h0 = await page.locator('.otp-code').textContent();
await page.getByTitle('Next code').click();
await page.waitForTimeout(400);
const h1 = await page.locator('.otp-code').textContent();
if (h0 !== '755 224' || h1 !== '287 082') throw new Error(`hotp ${h0} ${h1}`);
step('HOTP counter ok');

// icon picker + color
await page.getByRole('button', { name: 'Edit', exact: true }).click();
await page.locator('.editor .icon-pick').click();
await page.locator('.icon-cell').nth(37).click();
await page.getByRole('button', { name: 'Save entry' }).click();
step('icon picker ok');

// sort + filter + tag
await page.locator('.side-head').filter({ hasText: 'Filters' }).waitFor();
await page.locator('.group').filter({ hasText: '2FA codes' }).click();
const otpCount = await page.locator('.entry').count();
if (otpCount !== 3) throw new Error('2FA filter ' + otpCount);
await page.locator('.tag-btn').filter({ hasText: 'dev' }).first().click();
if ((await page.locator('.entry').count()) !== 2) throw new Error('tag filter');
step('filters + tags ok');

// search options: regex
await page.getByPlaceholder(/Search/).fill('^git');
if ((await page.locator('.entry').count()) !== 0) throw new Error('regex should be off');
await page.getByTitle('Search options').click();
await page.locator('.modal label').filter({ hasText: 'Regular expression' }).locator('input').check();
await page.keyboard.press('Escape');
if ((await page.locator('.entry').count()) !== 2) throw new Error('regex search');
await page.getByPlaceholder(/Search/).fill('');
step('regex search ok');

// db settings: switch to Argon2d + AES + description
await page.getByTitle('Menu', { exact: true }).click();
await page.getByText('Database settings…').click();
await page.locator('.modal textarea').fill('Personal vault');
await page.locator('.modal select').nth(1).selectOption('aes');
await page.locator('.modal select').nth(3).selectOption('argon2d');
await shot('04-db-settings');
await page.getByRole('button', { name: 'Apply' }).click();
step('db settings ok');

// group create via modal + drag entry into it
await page.getByTitle('New group').click();
await page.locator('.modal input').first().fill('Finance');
await page.getByRole('button', { name: 'Create', exact: true }).click();
await page.locator('.group').filter({ hasText: 'My Vault' }).first().click();
await page.locator('.entry').filter({ hasText: 'Visa' }).dragTo(page.locator('.group').filter({ hasText: 'Finance' }));
await page.locator('.group').filter({ hasText: 'Finance' }).click();
if ((await page.locator('.entry').count()) !== 1) throw new Error('drag move failed');
step('group + drag-drop ok');

await page.keyboard.press('Control+s');
await page.waitForTimeout(800);
const saved = await page.evaluate(() => Object.keys(window.__disk));
const vaultBytes = await page.evaluate((n) => Array.from(new Uint8Array(window.__disk[n])), saved[0]);
await writeFile(join(OUT, 'v11-vault.kdbx'), Buffer.from(vaultBytes));
step('saved ' + saved);

// dark theme screenshot of vault
await page.locator('.group').filter({ hasText: 'My Vault' }).first().click();
await page.locator('.entry').filter({ hasText: /^GGitHub/ }).first().click().catch(() => page.locator('.entry').first().click());
await page.locator('.topbar .theme-toggle').click();
await shot('05-vault-dark');
await page.locator('.topbar .theme-toggle').click();
await shot('06-vault-light');

// generator passphrase
await page.getByTitle('Password generator').click();
await page.locator('.chip').filter({ hasText: 'Passphrase' }).click();
const phrase = await page.locator('.gen-out').textContent();
if (phrase.split('-').length < 3) throw new Error('passphrase ' + phrase);
await shot('07-generator');
await page.keyboard.press('Escape');
step('passphrase ok: ' + phrase);

// read-only reopen
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Close vault' }).click();
await page.evaluate((n) => (window.__openName = n), saved[0]);
await page.getByRole('button', { name: 'Open file' }).click();
await page.locator('.pw-wrap input').fill(PW);
await page.locator('label').filter({ hasText: 'read-only' }).locator('input').check();
await page.getByRole('button', { name: 'Open vault' }).click();
await page.waitForSelector('.ro-badge');
if (await page.locator('.new-entry').count()) throw new Error('read-only shows New');
step('read-only ok');

// XSS check
console.log('errors:', errors.length ? errors : 'none');
await browser.close();
server.close();
if (errors.length) process.exit(1);
console.log('E2E v1.1 PASSED');
