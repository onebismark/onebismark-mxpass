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
import { KDF_PRESETS } from './kdf.js';

export { KDF_PRESETS };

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

export function createDatabase(name, credentials, preset = 'standard', { defaultGroups = true } = {}) {
  const db = kdbxweb.Kdbx.create(credentials, name || 'MXPass Vault');
  applyKdf(db, preset);
  db.meta.generator = 'MXPass';
  db.meta.memoryProtection.password = true;
  db.meta.historyMaxItems = 10;
  const root = db.getDefaultGroup();
  root.name = name || 'MXPass Vault';
  if (defaultGroups) {
    const icons = { General: 48, Email: 19, Banking: 37, Social: 5 };
    for (const g of Object.keys(icons)) db.createGroup(root, g).icon = icons[g];
  }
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
export const PASSKEY_FIELDS = ['KPEX_PASSKEY_USERNAME', 'KPEX_PASSKEY_RELYING_PARTY', 'KPEX_PASSKEY_CREDENTIAL_ID', 'KPEX_PASSKEY_PRIVATE_KEY_PEM', 'KPEX_PASSKEY_USER_HANDLE', 'KPEX_PASSKEY_FLAG_BE', 'KPEX_PASSKEY_FLAG_BS'];
const HIDDEN_FIELDS = new Set([...STANDARD_FIELDS, ...PASSKEY_FIELDS, 'otp', 'TimeOtp-Secret-Base32', 'TimeOtp-Secret', 'TimeOtp-Secret-Hex', 'TimeOtp-Length', 'TimeOtp-Period', 'TimeOtp-Algorithm', 'HmacOtp-Secret-Base32', 'HmacOtp-Secret', 'HmacOtp-Secret-Hex', 'HmacOtp-Counter', 'TOTP Seed', 'TOTP Settings']);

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

// ---------- passkeys (KeePassXC / KeePassDX format) ----------
export function entryPasskey(entry) {
  const rp = getField(entry, 'KPEX_PASSKEY_RELYING_PARTY');
  if (!rp) return null;
  return {
    relyingParty: rp,
    username: getField(entry, 'KPEX_PASSKEY_USERNAME'),
    credentialId: getField(entry, 'KPEX_PASSKEY_CREDENTIAL_ID'),
    hasPrivateKey: !!getField(entry, 'KPEX_PASSKEY_PRIVATE_KEY_PEM'),
  };
}

// ---------- attachments ----------
export function binaryBytes(b) {
  let v = b && b.value !== undefined && !(b instanceof ArrayBuffer) && !(b instanceof ProtectedValue) ? b.value : b;
  if (v instanceof ProtectedValue) v = v.getBinary();
  if (v instanceof Uint8Array) return v;
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  return new Uint8Array(0);
}

export async function addAttachment(db, entry, name, buffer) {
  let n = name, i = 1;
  while (entry.binaries.has(n)) n = name.replace(/(\.[^.]*)?$/, ` (${i++})$1`);
  const ref = await db.createBinary(ProtectedValue.fromBinary(buffer));
  entry.binaries.set(n, ref);
  return n;
}

// ---------- entries ----------
export function duplicateEntry(db, entry, { suffix = ' - Copy', withHistory = false } = {}) {
  const copy = db.createEntry(entry.parentGroup);
  const uuid = copy.uuid;
  copy.copyFrom(entry);
  copy.uuid = uuid;
  copy.fields = new Map(entry.fields);
  copy.binaries = new Map(entry.binaries);
  copy.tags = [...entry.tags];
  if (!withHistory) copy.history = [];
  setField(copy, 'Title', getField(entry, 'Title') + suffix);
  const now = new Date();
  copy.times.creationTime = now;
  copy.times.lastModTime = now;
  return copy;
}

export function isExpired(item, now = Date.now()) {
  return !!(item.times.expires && item.times.expiryTime && item.times.expiryTime.getTime() <= now);
}
export function expiresSoon(item, days = 14, now = Date.now()) {
  return !!(item.times.expires && item.times.expiryTime && !isExpired(item, now) && item.times.expiryTime.getTime() - now < days * 86400000);
}

// ---------- database settings ----------
const VTYPE = { UInt32: 4, UInt64: 5, Bytes: 66 };
const num = (v) => (v == null ? undefined : typeof v === 'number' ? v : v.value ?? Number(v));

export function getSecurity(db) {
  const h = db.header;
  const cipher = h.dataCipherUuid?.toString() === kdbxweb.Consts.CipherId.ChaCha20 ? 'chacha20' : 'aes';
  const p = h.kdfParameters;
  let kdf = 'aes', memory = 0, iterations = 0, parallelism = 0, rounds = 0;
  if (p) {
    const uuid = kdbxweb.ByteUtils.bytesToBase64(p.get('$UUID'));
    if (uuid === kdbxweb.Consts.KdfId.Argon2id) kdf = 'argon2id';
    else if (uuid === kdbxweb.Consts.KdfId.Argon2d) kdf = 'argon2d';
    memory = num(p.get('M')) || 0;
    iterations = num(p.get('I')) || 0;
    parallelism = num(p.get('P')) || 0;
    rounds = num(p.get('R')) || 0;
  } else {
    rounds = h.keyEncryptionRounds || 0;
  }
  return {
    version: `${h.versionMajor}.${h.versionMinor}`,
    cipher,
    compression: h.compression === kdbxweb.Consts.CompressionAlgorithm.GZip ? 'gzip' : 'none',
    kdf, memoryMiB: Math.round(memory / 1048576), iterations, parallelism, rounds,
  };
}

export function setSecurity(db, s) {
  const h = db.header;
  h.dataCipherUuid = new kdbxweb.KdbxUuid(s.cipher === 'chacha20' ? kdbxweb.Consts.CipherId.ChaCha20 : kdbxweb.Consts.CipherId.Aes);
  h.compression = s.compression === 'gzip' ? kdbxweb.Consts.CompressionAlgorithm.GZip : kdbxweb.Consts.CompressionAlgorithm.None;
  if (h.versionMajor < 4) db.upgrade();
  if (s.kdf === 'aes') {
    h.setKdf(kdbxweb.Consts.KdfId.Aes);
    h.kdfParameters.set('R', VTYPE.UInt64, kdbxweb.Int64.from(Math.max(1000, s.rounds | 0)));
  } else {
    h.setKdf(s.kdf === 'argon2d' ? kdbxweb.Consts.KdfId.Argon2d : kdbxweb.Consts.KdfId.Argon2id);
    h.kdfParameters.set('M', VTYPE.UInt64, kdbxweb.Int64.from(Math.max(1, Math.min(4096, s.memoryMiB | 0)) * 1048576));
    h.kdfParameters.set('I', VTYPE.UInt64, kdbxweb.Int64.from(Math.max(1, s.iterations | 0)));
    h.kdfParameters.set('P', VTYPE.UInt32, Math.max(1, Math.min(16, s.parallelism | 0)));
  }
}

/** Merge another database: same lineage → KeePass-style merge; otherwise import as a group. */
export function mergeDatabases(db, other, label = 'Imported') {
  const same = db.getDefaultGroup().uuid.equals(other.getDefaultGroup().uuid);
  if (same) {
    db.merge(other);
    return { mode: 'merge' };
  }
  const target = db.createGroup(db.getDefaultGroup(), label);
  const otherBin = recycleBin(other);
  let count = 0;
  const copyGroup = (src, dst) => {
    for (const e of src.entries) {
      const ne = db.createEntry(dst);
      const id = ne.uuid;
      ne.copyFrom(e);
      ne.uuid = id;
      ne.fields = new Map(e.fields);
      ne.binaries = new Map();
      ne.history = [];
      count++;
    }
    for (const g of src.groups) {
      if (g === otherBin) continue;
      const ng = db.createGroup(dst, g.name);
      ng.icon = g.icon;
      copyGroup(g, ng);
    }
  };
  copyGroup(other.getDefaultGroup(), target);
  return { mode: 'import', count, group: target };
}

/** Master key parts (password hash, key file hash) of an open vault, for device-bound unlock methods. */
export function credentialParts(db) {
  const c = db.credentials;
  return { pw: c.passwordHash ? c.passwordHash.getBinary() : null, kf: c.keyFileHash ? c.keyFileHash.getBinary() : null, chalResp: !!c._challengeResponse };
}
/** Credentials rebuilt from those parts (no password needed). */
export function credentialsFromParts({ pw, kf }) {
  const c = new kdbxweb.Credentials(null, null);
  if (pw) c.passwordHash = ProtectedValue.fromBinary(pw);
  if (kf) c.keyFileHash = ProtectedValue.fromBinary(kf);
  return c;
}
