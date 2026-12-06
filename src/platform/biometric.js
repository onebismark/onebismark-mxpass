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

let avail = null;
/** True when this device has a built-in fingerprint/face/PIN authenticator. */
export function available() {
  if (avail) return avail;
  if (isAndroidApp) return (avail = androidBio.available());
  avail = (async () => {
    if (!window.isSecureContext || !window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) return false;
    try { return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(); } catch { return false; }
  })();
  return avail;
}

export async function has(key) {
  if (!key || !(await available())) return false;
  if (isAndroidApp) return androidBio.has(key);
  return !!(await tx('readonly', (s) => s.get(key)).catch(() => null));
}
export const remove = (key) => (isAndroidApp ? androidBio.remove(key) : tx('readwrite', (s) => s.delete(key)));
export const removeAll = () => (isAndroidApp ? androidBio.removeAll() : tx('readwrite', (s) => s.clear()));

async function aesKey(prfOutput) {
  const base = await crypto.subtle.importKey('raw', prfOutput, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: SALT_INFO }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const rpName = 'MXPass';
function friendly(err) {
  if (err?.name === 'NotAllowedError') return Object.assign(new Error('Cancelled, or the fingerprint/face check didn\'t succeed.'), { code: 'cancelled' });
  if (err?.name === 'InvalidStateError') return new Error('This device already has a passkey for this vault. Try again.');
  return err instanceof Error ? err : new Error(String(err));
}

/** Evaluate the PRF for a credential. Prompts for fingerprint/face. */
async function prf(credId, salt) {
  let a;
  try {
    a = await navigator.credentials.get({ publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      allowCredentials: [{ type: 'public-key', id: credId }],
      userVerification: 'required',
      timeout: 120000,
      extensions: { prf: { eval: { first: salt } } },
    } });
  } catch (e) { throw friendly(e); }
  const out = a.getClientExtensionResults()?.prf?.results?.first;
  if (!out) throw new Error('This device\'s fingerprint/face unlock doesn\'t support the encryption MXPass needs (WebAuthn PRF). Try an up-to-date Chrome, Edge or Safari.');
  return out;
}

/**
 * Turn on fingerprint/face unlock for a vault.
 * @param key      the vault's file key
 * @param name     shown in the device's passkey list
 * @param secrets  { pw: Uint8Array|null, kf: Uint8Array|null } master key parts (hashes)
 */
export async function enable(key, name, secrets) {
  if (isAndroidApp) return androidBio.enable(key, secrets);
  if (!(await available())) throw new Error('This device has no fingerprint, face or PIN unlock that browsers can use.');
  const salt = crypto.getRandomValues(new Uint8Array(32));
  let cred;
  try {
    cred = await navigator.credentials.create({ publicKey: {
      rp: { name: rpName },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: `MXPass · ${name}`, displayName: `MXPass · ${name}` },
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
      timeout: 120000,
      extensions: { prf: { eval: { first: salt } } },
    } });
  } catch (e) { throw friendly(e); }
  const ext = cred.getClientExtensionResults()?.prf;
  if (ext && ext.enabled === false) throw new Error('This device\'s fingerprint/face unlock doesn\'t support the encryption MXPass needs (WebAuthn PRF).');
  const credId = new Uint8Array(cred.rawId);
  // Some authenticators return the PRF result at creation; otherwise ask once more.
  const out = ext?.results?.first || await prf(credId, salt);
  const k = await aesKey(out);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const payload = new TextEncoder().encode(JSON.stringify({ v: 1, pw: secrets.pw ? [...secrets.pw] : null, kf: secrets.kf ? [...secrets.kf] : null }));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, payload);
  payload.fill(0);
  await tx('readwrite', (s) => s.put({ key, name, credId, salt, iv, sealed, created: Date.now() }));
}

/** Fingerprint/face check → the vault's master key parts { pw, kf } (Uint8Array|null). */
export async function unlock(key) {
  if (isAndroidApp) return androidBio.unlock(key);
  const rec = await tx('readonly', (s) => s.get(key));
  if (!rec) throw new Error('Fingerprint unlock isn\'t set up for this vault on this device.');
  const out = await prf(rec.credId, rec.salt);
  let plain;
  try { plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: rec.iv }, await aesKey(out), rec.sealed); } catch {
    throw new Error('The fingerprint/face key no longer matches. Unlock with your master password and turn fingerprint unlock on again.');
  }
  const j = JSON.parse(new TextDecoder().decode(plain));
  return { pw: j.pw ? new Uint8Array(j.pw) : null, kf: j.kf ? new Uint8Array(j.kf) : null };
}
