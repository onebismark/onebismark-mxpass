// Fingerprint / face unlock with a virtual platform authenticator (WebAuthn + PRF).
// Runs twice:
//  - chrome: the authenticator returns the PRF key when the passkey is made (Chrome, Edge, Windows Hello).
//  - safari: like Safari on iPhone/iPad/Mac. Each prompt is only allowed straight from a tap (the
//    tap is used up by the first prompt, and is gone after any wait), and the PRF key is NOT returned
//    when the passkey is made, so turning it on takes a second "Confirm" tap.
import { serve, launch, errorWatch, step } from './lib.mjs';

const SAFARI = () => {
  let active = false;
  const arm = () => { active = true; setTimeout(() => { active = false; }, 0); };
  addEventListener('click', arm, true);
  const c = navigator.credentials;
  const oc = c.create.bind(c);
  const og = c.get.bind(c);
  const gate = () => {
    if (!active) { window.__blocked = (window.__blocked || 0) + 1; throw new DOMException('The document is not focused or the request needs a user gesture.', 'NotAllowedError'); }
    active = false;
  };
  c.create = (o) => {
    try { gate(); } catch (e) { return Promise.reject(e); }
    return oc(o).then((cred) => {
      // iOS/Safari reports nothing about PRF at creation, even when it supports it; the key only
      // comes on the next assertion. (This is what broke on real iPhones.)
      const r = cred.getClientExtensionResults();
      cred.getClientExtensionResults = () => { const x = { ...r }; delete x.prf; return x; };
      return cred;
    });
  };
  c.get = (o) => { try { gate(); } catch (e) { return Promise.reject(e); } return og(o); };
};

const srv = await serve();
const browser = await launch();
const { errors, watch } = errorWatch();

for (const mode of ['chrome', 'safari', 'ios17']) {
const ctx = await browser.newContext();
if (mode === 'safari' || mode === 'ios17') await ctx.addInitScript(SAFARI);
const page = await ctx.newPage();
watch(page);
const cdp = await ctx.newCDPSession(page);
await cdp.send('WebAuthn.enable', { enableUI: false });
const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
  protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
  isUserVerified: true, automaticPresenceSimulation: true,
  hasPrf: mode !== 'ios17', hasLargeBlob: mode === 'ios17',
} });
const tag = `[${mode}] `;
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
if (mode !== 'chrome') {
  // Passkey made, key not handed out yet (iOS/Safari): one more tap confirms it.
  await page.getByRole('button', { name: 'Confirm' }).click();
}
await page.waitForSelector('.toast >> text=Fingerprint unlock is on');
const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
if (credentials.length !== 1) throw new Error('no passkey created');
step(`${tag}fingerprint unlock turned on (passkey created; ${mode === 'ios17' ? 'largeBlob' : 'PRF'})`);

// Lock → unlock with the fingerprint button, no password
await page.keyboard.press('Control+l');
await page.waitForSelector('.unlock .bio-btn:not([hidden])');
await page.locator('.unlock .bio-btn').click();
await page.waitForSelector('.vault');
step(tag + 'locked vault unlocked with fingerprint/face, no password typed');

// Reload, open from "Your vaults" → fingerprint again
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: /^Close (vault|all vaults)/ }).click();
await page.locator('.recent-open').filter({ hasText: 'My Vault' }).first().click();
await page.locator('.unlock .bio-btn:not([hidden])').click();
await page.waitForSelector('.vault');
step(tag + 'vault reopened from "Your vaults" with fingerprint');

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
step(tag + 'failed fingerprint check doesn\'t open the vault; password still works');

// Turn off
await page.getByTitle('Menu', { exact: true }).click();
await page.getByRole('button', { name: 'Fingerprint / face unlock…' }).click();
await page.getByRole('button', { name: 'Turn off' }).click();
await page.keyboard.press('Control+l');
await page.waitForSelector('.unlock');
await page.waitForTimeout(500);
if (await page.locator('.unlock .bio-btn:not([hidden])').count()) throw new Error('still offered after turning off');
step(tag + 'turned off: only the password is offered');

const blocked = await page.evaluate(() => window.__blocked || 0);
if (blocked) throw new Error(`${blocked} fingerprint/face prompt(s) were started outside a tap (Safari would block them)`);
if (mode === 'safari') step(tag + 'every prompt started straight from a tap, as Safari requires');
await ctx.close();
}

console.log('errors:', errors.length ? errors : 'none');
await browser.close(); srv.close();
if (errors.length) process.exit(1);
console.log('BIOMETRIC E2E PASSED');
