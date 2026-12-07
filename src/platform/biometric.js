// Fingerprint / face unlock (Windows Hello, Touch ID, Android biometrics) via WebAuthn + the PRF
// extension. When turned on for a vault, its master key (the password hash and key file hash, never the
// password itself) is encrypted with a key that only this device's authenticator can produce after a
// successful fingerprint/face check. Nothing leaves the device. Turning it off deletes the sealed key.

import { isAndroidApp } from './android.js';
import { bio as androidBio } from './android-extra.js';

const DB = 'mxpass-bio';
const SALT_INFO = new TextEncoder().encode('mxpass-bio-v1');

function idb() {
  return new Promise((resolve, reject) => {
    const q = indexedDB.open(DB, 1);
    q.onupgradeneeded = () => q.result.createObjectStore('keys', { keyPath: 'key' });
    q.onsuccess = () => resolve(q.result);
    q.onerror = () => reject(q.error);
  });
}
async function tx(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const t = db.transaction('keys', mode);
    const r = fn(t.objectStore('keys'));
    t.oncomplete = () => resolve(r?.result);
    t.onerror = () => reject(t.error);
  });
}

// Browsers (Safari above all, on iPhone, iPad and Mac) only allow a fingerprint/face prompt straight
// after a tap, and an await before navigator.credentials.* can use that tap up. So every prompt
// below starts synchronously from the click: records are read ahead of time, and nothing is
// awaited before the browser call.

let avail = null;
let availNow = false; // the last answer, for synchronous checks inside a tap
/** True when this device has a built-in fingerprint/face/PIN authenticator that can do PRF. */
export function available() {
  if (avail) return avail;
  if (isAndroidApp) return (avail = androidBio.available().then((v) => (availNow = !!v)));
  avail = (async () => {
    if (!window.isSecureContext || !window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) return false;
    // Whether PRF actually works is decided when turning it on (the real test is an assertion),
    // not from getClientCapabilities, which some devices (iOS included) report inaccurately.
    try { return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch { return false; }
  })().then((v) => (availNow = v));
  return avail;
}

const recs = new Map(); // vault key → stored record, read ahead so a tap can prompt at once
export async function has(key) {
  if (!key || !(await available())) return false;
  if (isAndroidApp) return androidBio.has(key);
  const rec = await tx('readonly', (s) => s.get(key)).catch(() => null);
  if (rec) recs.set(key, rec); else recs.delete(key);
  return !!rec;
}
export const remove = (key) => { recs.delete(key); return isAndroidApp ? androidBio.remove(key) : tx('readwrite', (s) => s.delete(key)); };
export const removeAll = () => { recs.clear(); return isAndroidApp ? androidBio.removeAll() : tx('readwrite', (s) => s.clear()); };

async function aesKey(prfOutput) {
  const base = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: SALT_INFO }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const rpName = 'MXPass';
const NO_PRF = 'This browser or device can\'t do the encryption MXPass needs for fingerprint/face unlock (WebAuthn PRF). On iPhone and iPad it needs iOS 18 or newer with passkeys saved in iCloud Keychain (Passwords); on Android, an up-to-date Chrome with Google Password Manager.';
function friendly(err) {
  if (err?.name === 'NotAllowedError') return Object.assign(new Error('Cancelled, or the fingerprint/face check didn\'t succeed.'), { code: 'cancelled' });
  if (err?.name === 'InvalidStateError') return new Error('This device already has a passkey for this vault. Try again.');
  if (err?.name === 'SecurityError') return new Error('Fingerprint/face unlock needs MXPass to be opened over https.');
  if (err?.name === 'NotSupportedError') return new Error(NO_PRF);
  return err instanceof Error ? err : new Error(String(err));
}

/** Evaluate the PRF for a credential. Prompts for fingerprint/face. Call straight from a tap. */
function prf(credId, salt) {
  let call;
  try {
    call = navigator.credentials.get({ publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      allowCredentials: [{ type: 'public-key', id: credId }],
      userVerification: 'required',
      timeout: 120000,
      extensions: { prf: { eval: { first: salt } } },
    } });
  } catch (e) { return Promise.reject(friendly(e)); }
  return call.then((a) => {
    const out = a.getClientExtensionResults()?.prf?.results?.first;
    if (!out) throw new Error(NO_PRF);
    return out;
  }, (e) => { throw friendly(e); });
}

async function seal(key, name, credId, salt, out, secrets) {
  const k = await aesKey(out);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const payload = new TextEncoder().encode(JSON.stringify({ v: 1, pw: secrets.pw ? [...secrets.pw] : null, kf: secrets.kf ? [...secrets.kf] : null }));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, payload);
  payload.fill(0);
  const rec = { key, name, credId, salt, iv, sealed, created: Date.now() };
  await tx('readwrite', (s) => s.put(rec));
  recs.set(key, rec);
}

/**
 * Turn on fingerprint/face unlock for a vault. Call straight from a tap.
 * Resolves with null when done, or with { confirm } when the device made the passkey but needs a
 * second fingerprint/face check (Safari, some Android phones): call confirm() from the next tap.
 * @param key      the vault's file key
 * @param name     shown in the device's passkey list
 * @param secrets  { pw: Uint8Array|null, kf: Uint8Array|null } master key parts (hashes)
 */
export function enable(key, name, secrets) {
  if (isAndroidApp) return androidBio.enable(key, secrets).then(() => null);
  const salt = crypto.getRandomValues(new Uint8Array(32));
  let call;
  try {
    call = navigator.credentials.create({ publicKey: {
      rp: { name: rpName },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: `MXPass · ${name}`, displayName: `MXPass · ${name}` },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'preferred' },
      timeout: 120000,
      extensions: { prf: { eval: { first: salt } } },
    } });
  } catch (e) { return Promise.reject(friendly(e)); }
  return call.then(async (cred) => {
    const ext = cred.getClientExtensionResults()?.prf;
    const credId = new Uint8Array(cred.rawId);
    // Chrome/Edge/Windows Hello hand back the PRF key right here.
    if (ext?.results?.first) { await seal(key, name, credId, salt, ext.results.first, secrets); return null; }
    // Only an explicit "no" rules PRF out. iOS/Safari usually reports nothing about PRF at creation
    // even when it fully supports it, and only produces the key on the next assertion — so the real
    // test is a get(). On Safari that get() must start from a fresh tap, which is why the dialog then
    // asks the user to Confirm. prf() throws the "not supported" message if the key never comes.
    if (ext?.enabled === false) throw new Error(NO_PRF);
    return { confirm: () => prf(credId, salt).then((out) => seal(key, name, credId, salt, out, secrets)).then(() => null) };
  }, (e) => { throw friendly(e); });
}

/** Fingerprint/face check → the vault's master key parts { pw, kf } (Uint8Array|null). Call straight from a tap. */
export function unlock(key) {
  if (isAndroidApp) return androidBio.unlock(key);
  const rec = recs.get(key);
  const run = (r) => {
    if (!r) throw new Error('Fingerprint unlock isn\'t set up for this vault on this device.');
    return prf(r.credId, r.salt).then(async (out) => {
      let plain;
      try { plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: r.iv }, await aesKey(out), r.sealed); } catch {
        throw new Error('The fingerprint/face key no longer matches. Unlock with your master password and turn fingerprint unlock on again.');
      }
      const j = JSON.parse(new TextDecoder().decode(plain));
      return { pw: j.pw ? new Uint8Array(j.pw) : null, kf: j.kf ? new Uint8Array(j.kf) : null };
    });
  };
  // Read ahead by has(): prompt right away. Otherwise read first (may need a second tap on Safari).
  return rec ? run(rec) : tx('readonly', (s) => s.get(key)).then(run);
}

/** Synchronous: was fingerprint unlock found available (for decisions inside a tap)? */
export const availableNow = () => availNow;
