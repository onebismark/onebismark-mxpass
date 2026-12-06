// Fingerprint / face unlock with a virtual platform authenticator (WebAuthn + PRF).
import { serve, launch, errorWatch, step } from './lib.mjs';

const srv = await serve();
const browser = await launch();
const { errors, watch } = errorWatch();
const ctx = await browser.newContext();
const page = await ctx.newPage();
watch(page);
const cdp = await ctx.newCDPSession(page);
await cdp.send('WebAuthn.enable', { enableUI: false });
const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
  protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
  isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
} });
const P = 'Bio-Vault-Pass-2026!';

await page.goto(`${srv.origin}/`);
await page.waitForSelector('.welcome-card h1');
await page.getByRole('button', { name: 'New', exact: true }).click();
const pws = page.locator('.modal .pw-wrap input');
await pws.nth(0).fill(P); await pws.nth(1).fill(P);
await page.locator('.modal label').filter({ hasText: 'Save to' }).locator('select').selectOption('device');
await page.getByRole('button', { name: 'Create & save' }).click();
await page.waitForSelector('.vault');

// Turn it on from the menu
await page.waitForFunction(() => document.querySelector('.vault') && true);
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Fingerprint / face unlock…' }).click();
await page.getByRole('button', { name: 'Turn on' }).click();
await page.waitForSelector('.toast >> text=Fingerprint unlock is on');
const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
if (credentials.length !== 1) throw new Error('no passkey created');
step('fingerprint unlock turned on (passkey with PRF created on the device authenticator)');

// Lock → unlock with the fingerprint button, no password
await page.keyboard.press('Control+l');
await page.waitForSelector('.unlock .bio-btn:not([hidden])');
await page.locator('.unlock .bio-btn').click();
await page.waitForSelector('.vault');
step('locked vault unlocked with fingerprint/face, no password typed');

// Reload, open from "Your vaults" → fingerprint again
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /^Close (vault|all vaults)/ }).click();
await page.locator('.recent-open').filter({ hasText: 'My Vault' }).first().click();
await page.locator('.unlock .bio-btn:not([hidden])').click();
await page.waitForSelector('.vault');
step('vault reopened from "Your vaults" with fingerprint');

// Failed check (user not verified) → stays on the unlock screen with the password option
await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: false });
await page.keyboard.press('Control+l');
await page.locator('.unlock .bio-btn:not([hidden])').click();
await page.waitForTimeout(1500);
if (await page.locator('.vault').count()) throw new Error('opened without verification');
await cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: true });
await page.locator('.unlock .pw-wrap input').fill(P);
await page.getByRole('button', { name: 'Unlock', exact: true }).click();
await page.waitForSelector('.vault');
step('failed fingerprint check doesn\'t open the vault; password still works');

// Turn off
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Fingerprint / face unlock…' }).click();
await page.getByRole('button', { name: 'Turn off' }).click();
await page.keyboard.press('Control+l');
await page.waitForSelector('.unlock');
await page.waitForTimeout(500);
if (await page.locator('.unlock .bio-btn:not([hidden])').count()) throw new Error('still offered after turning off');
step('turned off: only the password is offered');

console.log('errors:', errors.length ? errors : 'none');
await browser.close(); srv.close();
if (errors.length) process.exit(1);
console.log('BIOMETRIC E2E PASSED');
