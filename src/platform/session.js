// "Stay unlocked across refreshes" (like KeePassDX quick unlock), designed so nothing readable
// is ever stored:
//  - Saved: the open vault's contents plus one-way hashes of the master password / key file
//    (never the password itself) and its security settings, sealed together with AES-256-GCM.
//    (Sealing is near-instant, so the saved copy is always up to date: no slow Argon2 run per change.)
//  - The sealing key is a non-extractable WebCrypto key: the browser can use it but nobody can
//    read it out, including MXPass.
//  - It's tied to this browser tab (sessionStorage id) and expires when the vault would have
//    auto-locked. Lock, Close, auto-lock or closing the tab end it; expired leftovers are deleted.
// Everything stays on this device. Nothing is sent anywhere.
import { kdbxweb, ProtectedValue, getSecurity, setSecurity } from '../core/vault.js';

const DB_NAME = 'mxpass-session';
const STORE = 'kv';
const TAB_KEY = 'mxpass.session';
const MAX_MS = 8 * 3600 * 1000; // hard cap when auto-lock is off

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function op(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => { db.close(); resolve(req?.result); };
    t.onerror = () => { db.close(); reject(t.error); };
    t.onabort = () => { db.close(); reject(t.error); };
  });
}
const get = (k) => op('readonly', (s) => s.get(k));
const put = (k, v) => op('readwrite', (s) => s.put(v, k));
const del = (k) => op('readwrite', (s) => s.delete(k));

export const supported = typeof indexedDB !== 'undefined' && typeof sessionStorage !== 'undefined' && !!globalThis.crypto?.subtle;

function tabId() {
  try { return sessionStorage.getItem(TAB_KEY); } catch { return null; }
}

async function sealingKey(create) {
  let key = await get('key');
  if (!key && create) {
    key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await put('key', key);
  }
  return key || null;
}

export function expiryFrom(lastActivity, autoLockMin) {
  return lastActivity + (autoLockMin > 0 ? autoLockMin * 60000 : MAX_MS);
}

/** Save the open vault so a refresh of this tab can reopen it. */
export async function store({ db, meta, expiresAt }) {
  if (!supported) return;
  let id = tabId();
  if (!id) {
    id = crypto.randomUUID();
    try { sessionStorage.setItem(TAB_KEY, id); } catch { return; }
  }
  const c = db.credentials;
  const { handleObj = null, ...plainMeta } = meta;
  const payload = {
    v: 1,
    pw: c.passwordHash ? Array.from(c.passwordHash.getBinary()) : null,
    kf: c.keyFileHash ? Array.from(c.keyFileHash.getBinary()) : null,
    meta: plainMeta,
    security: getSecurity(db),
  };
  const xml = await db.saveXml();
  const key = await sealingKey(true);
  const iv1 = crypto.getRandomValues(new Uint8Array(12));
  const iv2 = crypto.getRandomValues(new Uint8Array(12));
  const secret = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv1 }, key, new TextEncoder().encode(JSON.stringify(payload)));
  const vault = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv2 }, key, new TextEncoder().encode(xml));
  payload.pw?.fill(0); payload.kf?.fill(0);
  const rec = { iv1, secret, iv2, vault, handle: handleObj, expiresAt };
  try {
    await put(`s:${id}`, rec);
  } catch {
    // File handle not storable here: keep the session; saving will just ask for a location again.
    rec.handle = null;
    await put(`s:${id}`, rec);
  }
}

/** Push the expiry forward while the user is active (cheap: doesn't re-encrypt). */
export async function touch(expiresAt) {
  const id = tabId();
  if (!id || !supported) return;
  try {
    const rec = await get(`s:${id}`);
    if (rec) { rec.expiresAt = expiresAt; await put(`s:${id}`, rec); }
  } catch { /* ignore */ }
}

/** Reopen the vault saved for this tab, if any and not expired. Returns { db, meta, handle } or null. */
export async function restore() {
  if (!supported) return null;
  await purgeExpired();
  const id = tabId();
  if (!id) return null;
  const rec = await get(`s:${id}`).catch(() => null);
  if (!rec) return null;
  if (Date.now() > rec.expiresAt) { await clear(); return null; }
  const key = await sealingKey(false);
  if (!key) { await clear(); return null; }
  try {
    const payload = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv1 }, key, rec.secret)));
    const xml = new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv2 }, key, rec.vault));
    const credentials = new kdbxweb.Credentials(null, null);
    if (payload.pw) credentials.passwordHash = ProtectedValue.fromBinary(new Uint8Array(payload.pw));
    if (payload.kf) credentials.keyFileHash = ProtectedValue.fromBinary(new Uint8Array(payload.kf));
    const db = await kdbxweb.Kdbx.loadXml(xml, credentials);
    // Re-apply the file's own encryption settings (loading from XML resets them to weak defaults).
    if (payload.security) setSecurity(db, payload.security);
    return { db, meta: payload.meta, handle: rec.handle };
  } catch {
    await clear();
    return null;
  }
}

/** Forget the saved vault for this tab (Lock / Close / auto-lock). */
export async function clear() {
  const id = tabId();
  try { sessionStorage.removeItem(TAB_KEY); } catch { /* ignore */ }
  if (id && supported) await del(`s:${id}`).catch(() => {});
}

/** Delete saved vaults from tabs that have expired (e.g. closed tabs). */
export async function purgeExpired() {
  if (!supported) return;
  try {
    const keys = await op('readonly', (s) => s.getAllKeys());
    const now = Date.now();
    for (const k of keys) {
      if (typeof k !== 'string' || !k.startsWith('s:')) continue;
      const rec = await get(k);
      if (!rec || now > rec.expiresAt) await del(k);
    }
  } catch { /* ignore */ }
}
