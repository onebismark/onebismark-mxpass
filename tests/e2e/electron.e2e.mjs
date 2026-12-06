// Launch the real Electron main process (Linux build of the same code) and verify
// hardening + the native IPC save path.

import { _electron as electron } from 'playwright-core';
import { ROOT, OUT as RESULTS } from './lib.mjs';
import { readFile, rm, stat } from 'node:fs/promises';

const OUT = `${RESULTS}/mx-electron-test.kdbx`;
await rm(OUT, { force: true });

const app = await electron.launch({
  executablePath: `${ROOT}/node_modules/electron/dist/electron`,
  args: [ROOT, '--no-sandbox'],
  cwd: ROOT,
});
// Replace native dialogs with fixed paths so the test is unattended.
await app.evaluate(({ dialog }, out) => {
  dialog.showSaveDialog = async () => ({ canceled: false, filePath: out });
  dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [out] });
}, OUT);

const win = await app.firstWindow();
const errors = [];
const isProbe = (t) => t.includes('example.com');
win.on('pageerror', (e) => errors.push(String(e)));
win.on('console', (m) => { if (m.type() === 'error' && !isProbe(m.text())) errors.push(m.text()); });
await win.waitForSelector('.welcome-card h1');

const probe = await win.evaluate(async () => {
  const r = {};
  r.node = typeof require !== 'undefined' || typeof process !== 'undefined';
  r.bridge = Object.keys(window.mxpassNative || {});
  try { await window.mxpassNative.openRecent('/etc/passwd'); r.recentArbitrary = 'ALLOWED'; } catch { r.recentArbitrary = 'blocked'; }
  try { await fetch('https://example.com'); r.net = 'allowed'; } catch { r.net = 'blocked'; }
  r.backendIsNative = !!window.mxpassNative;
  try { await window.mxpassNative.saveDatabase('/etc/passwd', new Uint8Array([1])); r.arbitraryWrite = 'ALLOWED'; } catch (e) { r.arbitraryWrite = 'blocked'; }
  return r;
});
console.log('probe:', probe);
if (probe.node) throw new Error('Node exposed to renderer');
if (probe.net !== 'blocked') throw new Error('network not blocked');
if (probe.arbitraryWrite !== 'blocked') throw new Error('arbitrary write allowed');
if (probe.recentArbitrary !== 'blocked') throw new Error('recent arbitrary open allowed');

await win.getByRole('button', { name: 'New', exact: true }).click();
const pws = win.locator('.modal .pw-wrap input');
await pws.nth(0).fill('Electron-Test-Pass-2026!');
await pws.nth(1).fill('Electron-Test-Pass-2026!');
await win.getByRole('button', { name: 'Create & save' }).click();
await win.waitForSelector('.vault', { timeout: 20000 });
await win.locator('.new-entry').click();
await win.locator('.editor input').nth(0).fill('Bank');
await win.locator('.editor .pw-wrap input').fill('x9!Kq-Long-Bank-Pass');
await win.getByRole('button', { name: 'Save entry' }).click();
await win.waitForTimeout(1500); // auto-save
const size1 = (await stat(OUT)).size;
console.log('saved file bytes:', size1);
await win.screenshot({ path: `${RESULTS}/07-electron.png` });

// reopen via the recent-files list
await win.getByTitle('Menu', { exact: true }).click();
await win.getByRole('button', { name: 'Close vault' }).click();
await win.waitForSelector('.recent-open');
console.log('recent list:', await win.locator('.recent-open').allTextContents());
await win.locator('.recent-open').first().click();
await win.locator('.pw-wrap input').fill('Electron-Test-Pass-2026!');
await win.getByRole('button', { name: 'Open vault' }).click();
await win.waitForSelector('.entry:has-text("Bank")', { timeout: 20000 });
console.log('reopened with entry: ok');
const head = (await readFile(OUT)).subarray(0, 8).toString('hex');
console.log('kdbx magic:', head);
if (!head.startsWith('03d9a29a67fb4bb5')) throw new Error('not a kdbx file');
console.log('errors:', errors.length ? errors : 'none');
await app.close();
console.log(errors.length ? 'ELECTRON FAILED' : 'ELECTRON PASSED');
