// Emergency kit (printed key file really opens the vault) + encrypted Bitwarden import flow.
import { createHash, pbkdf2Sync, createHmac, createCipheriv, randomBytes, randomUUID } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { serve, launch, errorWatch, step, OUT } from './lib.mjs';

const srv = await serve();
const browser = await launch();
const { errors, watch } = errorWatch();
const ctx = await browser.newContext({ viewport: { width: 1300, height: 860 } });
const page = await ctx.newPage();
watch(page);
const P = 'Kit-Vault-Pass-2026!';

// A random binary key file (KeePass accepts any file); the kit must rebuild an equivalent XML key file.
const keyBytes = randomBytes(1000);
await page.goto(`${srv.origin}/`);
await page.addInitScript(() => { window.print = () => { window.__printed = (window.__printed || 0) + 1; }; });
await page.evaluate(() => { window.print = () => { window.__printed = (window.__printed || 0) + 1; }; });
await page.getByRole('button', { name: 'New', exact: true }).click();
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill(P); await pws.nth(1).fill(P);
const [fc] = await Promise.all([page.waitForEvent('filechooser'), page.evaluate(() => { delete window.showOpenFilePicker; }).then(() => page.locator('.modal select').filter({ has: page.locator('option[value=existing]') }).selectOption('existing'))]);
await fc.setFiles({ name: 'random.key', mimeType: 'application/octet-stream', buffer: keyBytes });
await page.locator('.modal label').filter({ hasText: 'Save to' }).locator('select').selectOption('device');
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault');

await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Emergency kit…' }).click();
await page.locator('.modal').getByText('Include a backup of the key file').click();
await page.getByRole('button', { name: 'Print or save as PDF' }).click();
await page.waitForFunction(() => window.__printed === 1);
const kitText = await page.locator('#print-root').innerText();
for (const want of ['Emergency kit', 'My Vault.kdbx', 'Master password', 'Key file backup', 'the master password and the key file']) if (!kitText.includes(want)) throw new Error(`kit misses "${want}"`);
if (kitText.includes(P)) throw new Error('master password printed!');
if (!(await page.locator('#print-root .kit-qr svg').count())) throw new Error('no QR code');
const xml = await page.locator('#print-root pre').innerText();
await page.emulateMedia({ media: 'print' });
await page.pdf({ path: join(OUT, 'emergency-kit.pdf'), format: 'A4' });
await page.emulateMedia({ media: 'screen' });
step('emergency kit printed: vault, location, blank password box, key file QR + text; master password not printed');

// The printed key file must open the vault (instead of the original random file)
await page.keyboard.press('Control+l');
await page.waitForSelector('.unlock');
await page.locator('.unlock .pw-wrap input').fill(P);
const [kfc] = await Promise.all([page.waitForEvent('filechooser'), page.getByRole('button', { name: 'Key file…' }).click()]);
await kfc.setFiles({ name: 'key.keyx', mimeType: 'application/xml', buffer: Buffer.from(xml) });
await page.getByRole('button', { name: 'Unlock', exact: true }).click();
await page.waitForSelector('.vault');
await writeFile(join(OUT, 'kit-key.keyx'), xml);
step('key file rebuilt from the printed kit unlocks the vault (original was a random binary file)');

// Encrypted Bitwarden export: password prompt, wrong then right
const salt = 'c2FsdA==';
const key = pbkdf2Sync('bw-export', salt, 5000, 32, 'sha256');
const enc = createHmac('sha256', key).update(Buffer.from('enc\x01')).digest();
const mac = createHmac('sha256', key).update(Buffer.from('mac\x01')).digest();
const encStr = (t) => { const iv = randomBytes(16); const c = createCipheriv('aes-256-cbc', enc, iv); const ct = Buffer.concat([c.update(t, 'utf8'), c.final()]); return `2.${iv.toString('base64')}|${ct.toString('base64')}|${createHmac('sha256', mac).update(Buffer.concat([iv, ct])).digest('base64')}`; };
const plain = { encrypted: false, folders: [], items: [{ id: '1', type: 1, name: 'From Bitwarden', login: { username: 'bw', password: 'pw', uris: [{ uri: 'https://bw.example' }] } }] };
const exportJson = JSON.stringify({ encrypted: true, passwordProtected: true, salt, kdfType: 0, kdfIterations: 5000, encKeyValidation_DO_NOT_EDIT: encStr(randomUUID()), data: encStr(JSON.stringify(plain)) });
await page.getByTitle('Menu', { exact: true }).click();
const [ifc] = await Promise.all([page.waitForEvent('filechooser'), page.getByRole('button', { name: 'Import from another app…' }).click()]);
await ifc.setFiles({ name: 'bitwarden_encrypted_export.json', mimeType: 'application/json', buffer: Buffer.from(exportJson) });
await page.waitForSelector('.modal >> text=password protected');
await page.locator('.modal .pw-wrap input').fill('wrong');
await page.getByRole('button', { name: 'Decrypt' }).click();
await page.waitForSelector('.modal >> text=Wrong export password');
await page.locator('.modal .pw-wrap input').fill('bw-export');
await page.getByRole('button', { name: 'Decrypt' }).click();
await page.waitForSelector('.modal >> text=Bitwarden export: 1 entries');
await page.getByRole('button', { name: 'Import', exact: true }).click();
await page.waitForSelector('.entry >> text=From Bitwarden');
step('password-protected Bitwarden export: wrong password refused, right one imports');

console.log('errors:', errors.length ? errors : 'none');
await browser.close(); srv.close();
if (errors.length) process.exit(1);
console.log('FEATURES E2E PASSED');
