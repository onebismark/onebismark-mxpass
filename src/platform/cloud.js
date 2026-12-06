// Vault-app side of the optional cloud storage. The app itself never touches the network: it asks
// the cloud bridge page (a hidden same-origin iframe, loaded only when cloud storage is turned on)
// to move encrypted .kdbx bytes. Cloud file handles look like
//   { cloud: 'dropbox' | 'gdrive' | 'onedrive' | 'webdav', acct, id, path, name }
import { cloudAvailable, cloudUrl, handleKeyFor, PROVIDERS } from '../cloud/config.js';
import { S } from '../ui/common.js';

export { PROVIDERS, cloudAvailable, cloudUrl };

export const enabled = () => cloudAvailable() && !!S.settings.cloud;
/** The connector page is needed for cloud storage or the breach check (both optional, both off by default). */
export const connectorOn = () => cloudAvailable() && !!(S.settings.cloud || S.settings.breachCheck);
export const isCloud = (h) => !!(h && typeof h === 'object' && h.cloud);
export const keyFor = handleKeyFor;
export const providerName = (p) => PROVIDERS[p]?.name || p;

/** While cloud storage is off, forbid frames for the rest of this page's life (defence in depth). */
export function lockdownIfDisabled() {
  if (connectorOn()) return;
  const m = document.createElement('meta');
  m.httpEquiv = 'Content-Security-Policy';
  m.content = "frame-src 'none'"; // frames only: the offline service worker must still register
  document.head.appendChild(m);
}

// ---------- RPC to the bridge ----------
let frame = null;
let ready = null;
const pending = new Map();
let seq = 0;

function bridge() {
  if (!connectorOn()) return Promise.reject(Object.assign(new Error('This needs an optional network feature that is turned off. Turn it on in Settings.'), { code: 'off' }));
  if (ready) return ready;
  ready = new Promise((resolve, reject) => {
    const timer = setTimeout(() => { ready = null; frame?.remove(); frame = null; reject(new Error('The cloud connector did not load. Reload the page and try again.')); }, 15000);
    const onMsg = (e) => {
      if (e.origin !== location.origin || e.source !== frame?.contentWindow) return;
      if (e.data?.ready) { clearTimeout(timer); resolve(); return; }
      const p = pending.get(e.data?.id);
      if (!p) return;
      pending.delete(e.data.id);
      clearTimeout(p.timer);
      if (e.data.ok) p.resolve(e.data.result);
      else p.reject(Object.assign(new Error(e.data.error?.message || 'Cloud error'), { code: e.data.error?.code }));
    };
    window.addEventListener('message', onMsg);
    frame = document.createElement('iframe');
    frame.src = cloudUrl();
    frame.hidden = true;
    frame.title = 'MXPass cloud connector';
    frame.setAttribute('aria-hidden', 'true');
    document.body.appendChild(frame);
  });
  return ready;
}

async function call(method, ...args) {
  await bridge();
  const id = `c${++seq}`;
  const transfer = args.filter((a) => a instanceof ArrayBuffer);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('The cloud request timed out.')); }, 120000);
    pending.set(id, { resolve, reject, timer });
    frame.contentWindow.postMessage({ id, method, args }, location.origin, transfer);
  });
}
const copy = (data) => (data instanceof ArrayBuffer ? data.slice(0) : data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength));

export const status = () => call('status');
/** Have I Been Pwned range lookups: only 5-character SHA-1 prefixes are sent. */
export const pwnedRanges = (prefixes) => call('pwned', prefixes);
export const list = (provider, acct) => call('list', provider, acct);
export const disconnect = (provider, acct = 'default') => call('disconnect', provider, acct);
export const disconnectAll = () => call('disconnectAll');
export const addWebdav = (cfg) => call('addWebdav', cfg);
export const webdavPassword = (acct, pass) => call('webdavPassword', acct, pass);

// rev = the provider's revision of the file we last read or wrote; uploads only replace that revision.
const handleOf = (provider, acct, m) => ({ cloud: provider, acct, id: m.id, path: m.path || m.name, name: m.name, rev: m.rev || null });

export async function read(h) {
  const { data, meta } = await call('read', h.cloud, h.acct, h.id);
  return { name: meta?.name || h.name, data, handle: meta ? handleOf(h.cloud, h.acct, meta) : h, mtime: meta?.modified ?? null };
}
export async function mtime(h) {
  return (await call('stat', h.cloud, h.acct, h.id)).modified ?? null;
}
/** Current revision and modification time of a cloud file (one small request). */
export async function stat(h) {
  const m = await call('stat', h.cloud, h.acct, h.id);
  return { rev: m.rev || null, modified: m.modified ?? null };
}
/** Upload. With a known revision this fails with code 'conflict' if the file changed elsewhere. */
export async function write(h, data, { force = false } = {}) {
  const m = await call('write', h.cloud, h.acct, h.id, copy(data), force ? null : h.rev || null);
  return { handle: handleOf(h.cloud, h.acct, m), mtime: m.modified ?? null };
}
export async function create(provider, acct, name, data) {
  const m = await call('create', provider, acct, name, copy(data));
  return { handle: handleOf(provider, acct, m), mtime: m.modified ?? null };
}

/** Sign in with a popup. Must be called straight from a click. Resolves with { provider, label }. */
export function connect(provider) {
  const popup = window.open(`${cloudUrl()}?connect=${encodeURIComponent(provider)}`, 'mxpass-cloud', 'popup,width=520,height=720');
  if (!popup) return Promise.reject(new Error('The sign-in window was blocked. Allow pop-ups for this site and try again.'));
  return new Promise((resolve, reject) => {
    const bc = new BroadcastChannel('mxpass-cloud');
    const end = () => { bc.close(); clearTimeout(timer); };
    const timer = setTimeout(() => { end(); reject(new Error('Sign-in timed out.')); }, 10 * 60000);
    bc.onmessage = (e) => {
      if (e.data?.type === 'connected') { end(); resolve(e.data); }
      if (e.data?.type === 'failed') { end(); reject(new Error(e.data.message || 'Sign-in failed')); }
    };
    connect.cancel = () => { end(); reject(Object.assign(new Error('cancelled'), { code: 'cancelled' })); };
  });
}

// ---------- recently used cloud files (locations only) ----------
const RECENT = 'mxpass.cloud.recent';
export function recentList() {
  try { return JSON.parse(localStorage.getItem(RECENT) || '[]'); } catch { return []; }
}
export function recentAdd(h) {
  if (!isCloud(h)) return;
  const key = keyFor(h);
  const rows = [{ ...h, at: Date.now() }, ...recentList().filter((r) => keyFor(r) !== key)].slice(0, 12);
  try { localStorage.setItem(RECENT, JSON.stringify(rows)); } catch { /* unavailable */ }
}
export function recentRemove(h) {
  const key = keyFor(h);
  try { localStorage.setItem(RECENT, JSON.stringify(recentList().filter((r) => keyFor(r) !== key))); } catch { /* unavailable */ }
}
export function recentClear() {
  try { localStorage.removeItem(RECENT); } catch { /* unavailable */ }
}
