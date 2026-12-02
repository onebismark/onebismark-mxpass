// MXPass vault core: KeePass KDBX 4 read/write via kdbxweb, Argon2 via hash-wasm.
// Everything happens locally. Nothing in this module touches the network.
import * as kdbxNs from 'kdbxweb';

const kdbxweb = kdbxNs.Kdbx ? kdbxNs : kdbxNs.default;
import { argon2d, argon2id } from 'hash-wasm';

kdbxweb.CryptoEngine.setArgon2Impl(
  async (password, salt, memory, iterations, length, parallelism, type, version) => {
    if (version !== 0x13) {
      throw new Error('This database uses Argon2 v1.0, which MXPass does not support. Re-save it in KeePass with Argon2 v1.3.');
    }
    const fn = type === kdbxweb.CryptoEngine.Argon2TypeArgon2id ? argon2id : argon2d;
    const out = await fn({
      password: new Uint8Array(password),
      salt: new Uint8Array(salt),
      parallelism,
      iterations,
      memorySize: memory, // KiB
      hashLength: length,
      outputType: 'binary',
    });
    return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength);
  }
);

export { kdbxweb };
export const ProtectedValue = kdbxweb.ProtectedValue;

/** Key-derivation presets. Argon2id is the current recommendation (RFC 9106). */
export const KDF_PRESETS = {
  standard: { label: 'Standard (Argon2id, 64 MiB)', memory: 64 * 1024 * 1024, iterations: 4, parallelism: 2 },
  strong: { label: 'Strong (Argon2id, 256 MiB, slower unlock)', memory: 256 * 1024 * 1024, iterations: 5, parallelism: 2 },
};

export function makeCredentials(password, keyFileBytes) {
  const pv = password ? ProtectedValue.fromString(password) : null;
  return new kdbxweb.Credentials(pv, keyFileBytes || null);
}

function applyKdf(db, presetName = 'standard') {
  const p = KDF_PRESETS[presetName] || KDF_PRESETS.standard;
  db.header.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  const VT = kdbxweb.VarDictionary.ValueType || { UInt32: 4, UInt64: 5 };
  db.header.kdfParameters.set('M', VT.UInt64, kdbxweb.Int64.from(p.memory));
  db.header.kdfParameters.set('I', VT.UInt64, kdbxweb.Int64.from(p.iterations));
  db.header.kdfParameters.set('P', VT.UInt32, p.parallelism);
  db.header.dataCipherUuid = new kdbxweb.KdbxUuid(kdbxweb.Consts.CipherId.ChaCha20);
}

export function createDatabase(name, credentials, preset = 'standard') {
  const db = kdbxweb.Kdbx.create(credentials, name || 'MXPass Vault');
  applyKdf(db, preset);
  db.meta.generator = 'MXPass';
  db.meta.memoryProtection.password = true;
  db.meta.historyMaxItems = 10;
  const root = db.getDefaultGroup();
  root.name = name || 'MXPass Vault';
  for (const g of ['General', 'Email', 'Banking', 'Social']) db.createGroup(root, g);
  return db;
}

export async function openDatabase(data, credentials) {
  const db = await kdbxweb.Kdbx.load(data, credentials);
  return db;
}

export async function saveDatabase(db) {
  db.meta.generator = 'MXPass';
  return db.save();
}

export async function changeMasterKey(db, password, keyFileBytes) {
  await db.credentials.setPassword(password ? ProtectedValue.fromString(password) : null);
  await db.credentials.setKeyFile(keyFileBytes || null);
  // fresh salt for the new key
  const VT = kdbxweb.VarDictionary.ValueType || { Bytes: 66 };
  if (db.header.kdfParameters) {
    db.header.kdfParameters.set('S', VT.Bytes, kdbxweb.CryptoEngine.random(32));
  }
  db.meta.keyChanged = new Date();
}

export function generateKeyFile() {
  return kdbxweb.Credentials.createRandomKeyFile(2); // KeePass 2.x XML key file (v2.0)
}

/** Read a field as plain string (unprotects ProtectedValue). */
export function getField(entry, name) {
  const v = entry.fields.get(name);
  if (v == null) return '';
  return v instanceof ProtectedValue ? v.getText() : String(v);
}

const PROTECTED_DEFAULT = new Set(['Password', 'otp']);

export function setField(entry, name, value, protect) {
  const shouldProtect = protect ?? PROTECTED_DEFAULT.has(name);
  if (value === '' && !['Title', 'UserName', 'Password', 'URL', 'Notes'].includes(name)) {
    entry.fields.delete(name);
    return;
  }
  entry.fields.set(name, shouldProtect ? ProtectedValue.fromString(value) : value);
}

export function isProtected(entry, name) {
  return entry.fields.get(name) instanceof ProtectedValue;
}

export const STANDARD_FIELDS = ['Title', 'UserName', 'Password', 'URL', 'Notes'];
const HIDDEN_FIELDS = new Set([...STANDARD_FIELDS, 'otp', 'TimeOtp-Secret-Base32', 'TimeOtp-Secret', 'TimeOtp-Secret-Hex', 'TimeOtp-Length', 'TimeOtp-Period', 'TimeOtp-Algorithm', 'TOTP Seed', 'TOTP Settings']);

export function customFieldNames(entry) {
  return [...entry.fields.keys()].filter((k) => !HIDDEN_FIELDS.has(k));
}

export function recycleBin(db) {
  const id = db.meta.recycleBinUuid;
  if (!id) return null;
  return db.getGroup(id) || null;
}

export function isInRecycleBin(db, item) {
  const bin = recycleBin(db);
  if (!bin) return false;
  for (let g = item.parentGroup; g; g = g.parentGroup) if (g === bin) return true;
  return item === bin;
}

export function touch(entryOrGroup) {
  entryOrGroup.times.update();
}

/** Snapshot entry into history before an edit session, as KeePass does. */
export function beginEdit(entry) {
  entry.pushHistory();
}
