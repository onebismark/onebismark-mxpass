// Optional breach check (Have I Been Pwned k-anonymity), with a fake API.
import { createHash } from 'node:crypto';
import { serve, launch, errorWatch, step } from './lib.mjs';

const srv = await serve();
const browser = await launch();
const { errors, watch } = errorWatch();
const ctx = await browser.newContext({ viewport: { width: 1300, height: 860 } });
const sha1 = (s) => createHash('sha1').update(s).digest('hex').toUpperCase();
const LEAKED = 'password1';
const H = sha1(LEAKED);
const requests = [];
await ctx.route('https://api.pwnedpasswords.com/**', (route) => {
  const req = route.request();
  const prefix = new URL(req.url()).pathname.split('/').pop();
  requests.push({ prefix, padding: req.headers()['add-padding'], fromConnector: new URL(req.frame()?.url() || 'about:blank').pathname === '/cloud' });
  let body = Array.from({ length: 20 }, (_, i) => `${String(i).padStart(35, 'F')}:0`).join('\r\n'); // padding rows
  if (prefix === H.slice(0, 5)) body = `${H.slice(5)}:2413945\r\n${body}`;
  route.fulfill({ status: 200, headers: { 'access-control-allow-origin': '*', 'content-type': 'text/plain' }, body });
});
const page = await ctx.newPage();
watch(page);
await page.goto(`${srv.origin}/`);
await page.getByRole('button', { name: 'Demo' }).click();
await page.waitForSelector('.vault .entry');

// Off by default: Password health offers to turn it on, nothing is sent
await page.getByTitle('Password health').click();
await page.waitForSelector('.modal >> text=Data breaches');
if (await page.locator('.modal').getByRole('button', { name: 'Check now' }).count()) throw new Error('check offered while off');
await page.keyboard.press('Escape');
step('off by default: Password health explains it and sends nothing');

// Add a leaked password, turn the check on, reload, run it
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Old shop');
await page.locator('.editor .pw-wrap input').fill(LEAKED);
await page.getByRole('button', { name: 'Save entry' }).click();
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /^Settings/ }).click();
await page.locator('.modal').getByText('Check passwords against known data breaches (optional)').click();
await page.getByRole('button', { name: 'Turn on' }).click();
if (!(await page.getByRole('button', { name: 'Reload now' }).isVisible())) throw new Error('no reload prompt');
await page.keyboard.press('Escape');
// Unsaved demo changes would be lost on reload; check the unsaved demo in this session instead:
// the setting takes effect for the connector after reload, so reload with the demo reopened.
await page.reload();
await page.getByRole('button', { name: 'Demo' }).click();
await page.waitForSelector('.vault .entry');
await page.locator('.new-entry').click();
await page.locator('.editor input').nth(0).fill('Old shop');
await page.locator('.editor .pw-wrap input').fill(LEAKED);
await page.getByRole('button', { name: 'Save entry' }).click();
if (requests.length) throw new Error('requests before the check was started');
await page.getByTitle('Password health').click();
await page.locator('.modal').getByRole('button', { name: 'Check now' }).click();
await page.waitForSelector('.modal >> text=seen 2,413,945×', { timeout: 20000 });
const rows = await page.locator('.modal .health-item').filter({ hasText: 'seen 2,413,945×' }).allTextContents();
if (!rows.some((r) => r.includes('Old shop'))) throw new Error(`entry not flagged: ${rows}`);
step('leaked password found and the right entry flagged (seen 2,413,945×)');

if (!requests.every((r) => /^[0-9A-F]{5}$/.test(r.prefix))) throw new Error(`more than a 5-char prefix sent: ${JSON.stringify(requests)}`);
if (!requests.every((r) => r.padding === 'true')) throw new Error('padding not requested');
if (!requests.every((r) => r.fromConnector)) throw new Error('request made by the vault app instead of the connector');
step(`${requests.length} range requests, each only a 5-character hash prefix, all from the connector page`);

// Clicking a result opens the entry
await page.locator('.modal .health-item').filter({ hasText: 'Old shop' }).first().click();
await page.waitForSelector('.detail h2 >> text=Old shop');
step('clicking a result opens the entry to change it');

console.log('errors:', errors.length ? errors : 'none');
await browser.close(); srv.close();
if (errors.length) process.exit(1);
console.log('BREACH E2E PASSED');
