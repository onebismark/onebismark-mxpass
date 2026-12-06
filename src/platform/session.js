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
// The KeePass engine is loaded on demand (it's already loaded whenever there's a vault to store).
const engine = () => import('../core/vault.js');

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

/** Save the open vaults so a refresh of this tab can reopen them. files: [{ db, meta }] */
export async function store({ files, expiresAt }) {
  const { getSecurity } = await engine();
  if (!supported) return;
  let id = tabId();
  if (!id) {
    id = crypto.randomUUID();
    try { sessionStorage.setItem(TAB_KEY, id); } catch { return; }
  }
  const handles = [];
  const parts = [];
  for (const { db, meta } of files) {
    const c = db.credentials;
    const { handleObj = null, ...plainMeta } = meta;
    handles.push(handleObj);
    parts.push({
      pw: c.passwordHash ? Array.from(c.passwordHash.getBinary()) : null,
      kf: c.keyFileHash ? Array.from(c.keyFileHash.getBinary()) : null,
      meta: plainMeta,
      security: getSecurity(db),
      xml: await db.saveXml(),
    });
  }
  const key = await sealingKey(true);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify({ v: 2, parts })));
  const rec = { iv, sealed, handles, expiresAt };
  try {
    await put(`s:${id}`, rec);
  } catch {
    // Some file handles can't be stored: keep the session; saving will just ask for a location again.
    rec.handles = handles.map((h) => (h && typeof h === 'object' && h.device ? h : typeof h === 'string' ? h : null));
    try { await put(`s:${id}`, rec); } catch { rec.handles = handles.map(() => null); await put(`s:${id}`, rec); }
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

/** Reopen the vaults saved for this tab, if any and not expired. Returns [{ db, meta, handle }] or null. */
export async function restore() {
  if (!supported) return null;
  await purgeExpired();
  const id = tabId();
  if (!id) return null;
  const rec = await get(`s:${id}`).catch(() => null);
  if (!rec || !rec.sealed) return null;
  if (Date.now() > rec.expiresAt) { await clear(); return null; }
  const key = await sealingKey(false);
  if (!key) { await clear(); return null; }
  try {
    const { kdbxweb, ProtectedValue, setSecurity } = await engine();
    const { parts } = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, key, rec.sealed)));
    const out = [];
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      const credentials = new kdbxweb.Credentials(null, null);
      if (p.pw) credentials.passwordHash = ProtectedValue.fromBinary(new Uint8Array(p.pw));
      if (p.kf) credentials.keyFileHash = ProtectedValue.fromBinary(new Uint8Array(p.kf));
      const db = await kdbxweb.Kdbx.loadXml(p.xml, credentials);
      // Re-apply the file's own encryption settings (loading from XML resets them to weak defaults).
      if (p.security) setSecurity(db, p.security);
      // A vault protected by a YubiKey keeps needing it to save (desktop apps).
      if (p.meta?.ykSlot) await import('./yubikey-host.js').then((y) => credentials.setChallengeResponse(y.challengeFn(p.meta.ykSlot))).catch(() => {});
      out.push({ db, meta: p.meta, handle: rec.handles?.[i] ?? null });
    }
    return out;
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
