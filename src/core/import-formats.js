// More importers (loaded only when such a file is imported). All decoding happens on this device.
//  - Bitwarden JSON export, plain or "password protected" (encrypted with an export password)
//  - 1Password .1pux export (zip: export.data + files), including attachments and 2FA codes
// Each returns normalised records:
//   { title, username, password, url, urls[], notes, totp, group, tags[], fields: [[name, value, protected]], files: [[name, ArrayBuffer]], created?, modified? }
import { argon2id } from 'hash-wasm';

const te = new TextEncoder();
const td = new TextDecoder();

// ---------- Bitwarden ----------
export function isBitwarden(json) {
  return json && typeof json === 'object' && (Array.isArray(json.items) || json.encrypted === true);
}
export const bitwardenNeedsPassword = (json) => json.encrypted === true && json.passwordProtected === true;

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

/** Bitwarden "EncString" type 2: AES-256-CBC + HMAC-SHA256. */
async function decEncString(s, encKey, macKey) {
  const m = /^2\.([^|]+)\|([^|]+)\|([^|]+)$/.exec(s || '');
  if (!m) throw new Error('This encrypted Bitwarden export uses a format MXPass doesn\'t support.');
  const [iv, ct, mac] = [b64(m[1]), b64(m[2]), b64(m[3])];
  const want = await hmac(macKey, concat(iv, ct));
  if (want.length !== mac.length || want.some((b, i) => b !== mac[i])) throw Object.assign(new Error('Wrong export password.'), { code: 'BadPassword' });
  const k = await crypto.subtle.importKey('raw', encKey, 'AES-CBC', false, ['decrypt']);
  return td.decode(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, k, ct));
}

/** Decrypt a password-protected Bitwarden export → the plain export object. */
export async function decryptBitwarden(json, password) {
  if (!bitwardenNeedsPassword(json)) {
    if (json.encrypted) throw new Error('This Bitwarden export is encrypted with your Bitwarden account key, so only Bitwarden can read it. Export again as "Password protected" or as plain JSON.');
    return json;
  }
  let key;
  if (json.kdfType === 1) {
    const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(json.salt)));
    key = await argon2id({ password, salt, iterations: json.kdfIterations, memorySize: json.kdfMemory * 1024, parallelism: json.kdfParallelism, hashLength: 32, outputType: 'binary' });
  } else {
    const base = await crypto.subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveBits']);
    key = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: te.encode(json.salt), iterations: json.kdfIterations }, base, 256));
  }
  // HKDF-Expand (no extract) into the encryption and MAC keys
  const encKey = await hmac(key, concat(te.encode('enc'), new Uint8Array([1])));
  const macKey = await hmac(key, concat(te.encode('mac'), new Uint8Array([1])));
  await decEncString(json.encKeyValidation_DO_NOT_EDIT, encKey, macKey); // throws BadPassword
  return JSON.parse(await decEncString(json.data, encKey, macKey));
}

export function bitwardenRecords(exp) {
  const folders = new Map((exp.folders || []).map((f) => [f.id, f.name]));
  const collections = new Map((exp.collections || []).map((c) => [c.id, c.name]));
  const out = [];
  for (const it of exp.items || []) {
    if (it.deletedDate) continue;
    const r = { title: it.name || 'Imported entry', username: '', password: '', url: '', urls: [], notes: it.notes || '', totp: '', group: folders.get(it.folderId) || collections.get((it.collectionIds || [])[0]) || '', tags: it.favorite ? ['favorite'] : [], fields: [], files: [] };
    if (it.login) {
      r.username = it.login.username || '';
      r.password = it.login.password || '';
      r.totp = it.login.totp || '';
      r.urls = (it.login.uris || []).map((u) => u.uri).filter(Boolean);
      r.url = r.urls[0] || '';
      if (it.login.fido2Credentials?.length) r.fields.push(['Passkey', 'Passkey stored in Bitwarden (passkeys can\'t be exported)', false]);
    }
    if (it.card) {
      const c = it.card;
      for (const [k, v, p] of [['Card holder', c.cardholderName], ['Card brand', c.brand], ['Card number', c.number, true], ['Expiry date', c.expMonth || c.expYear ? `${String(c.expMonth || '').padStart(2, '0')}/${c.expYear || ''}` : ''], ['CVV', c.code, true]]) if (v) r.fields.push([k, String(v), !!p]);
    }
    if (it.identity) {
      for (const [k, v] of Object.entries(it.identity)) if (v) r.fields.push([k.replace(/([A-Z])/g, ' $1').replace(/^./, (x) => x.toUpperCase()), String(v), /ssn|passport|license/i.test(k)]);
    }
    if (it.sshKey) {
      if (it.sshKey.privateKey) r.fields.push(['Private key', it.sshKey.privateKey, true]);
      if (it.sshKey.publicKey) r.fields.push(['Public key', it.sshKey.publicKey, false]);
      if (it.sshKey.keyFingerprint) r.fields.push(['Fingerprint', it.sshKey.keyFingerprint, false]);
    }
    for (const f of it.fields || []) if (f.name || f.value) r.fields.push([f.name || 'Field', f.type === 2 ? (f.value === 'true' ? 'Yes' : 'No') : String(f.value ?? ''), f.type === 1]);
    if (it.creationDate) r.created = new Date(it.creationDate);
    if (it.revisionDate) r.modified = new Date(it.revisionDate);
    out.push(r);
  }
  return out;
}

// ---------- zip (read only, for .1pux) ----------
export const isZip = (bytes) => bytes.length > 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;

async function inflateRaw(data) {
  const s = new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
  return new Uint8Array(await new Response(s).arrayBuffer());
}
/** Minimal zip reader (stored + deflate) → Map(name → () => Promise<Uint8Array>). */
export function readZip(bytes) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) if (v.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('This file isn\'t a valid zip archive.');
  const count = v.getUint16(eocd + 10, true);
  let p = v.getUint32(eocd + 16, true);
  const files = new Map();
  for (let n = 0; n < count; n++) {
    if (v.getUint32(p, true) !== 0x02014b50) throw new Error('Damaged zip archive.');
    const method = v.getUint16(p + 10, true);
    const csize = v.getUint32(p + 20, true);
    const nameLen = v.getUint16(p + 28, true), extraLen = v.getUint16(p + 30, true), commentLen = v.getUint16(p + 32, true);
    const local = v.getUint32(p + 42, true);
    const name = td.decode(bytes.subarray(p + 46, p + 46 + nameLen));
    p += 46 + nameLen + extraLen + commentLen;
    const start = local + 30 + v.getUint16(local + 26, true) + v.getUint16(local + 28, true);
    const raw = bytes.subarray(start, start + csize);
    files.set(name, () => (method === 0 ? Promise.resolve(raw.slice()) : method === 8 ? inflateRaw(raw) : Promise.reject(new Error(`Unsupported zip compression (${method})`))));
  }
  return files;
}

// ---------- 1Password (.1pux) ----------
const OP_CATEGORY = { '001': 'Login', '002': 'Credit Card', '003': 'Secure Note', '004': 'Identity', '005': 'Password', '006': 'Document', 100: 'Software License', 101: 'Bank Account', 102: 'Database', 103: 'Driver License', 104: 'Outdoor License', 105: 'Membership', 106: 'Passport', 107: 'Reward Program', 108: 'Social Security Number', 109: 'Wireless Router', 110: 'Server', 111: 'Email Account', 112: 'API Credential', 113: 'Medical Record', 114: 'SSH Key', 115: 'Crypto Wallet' };

function opValue(v) {
  if (!v || typeof v !== 'object') return ['', false, null];
  const [[k, val]] = Object.entries(v).length ? Object.entries(v) : [['', '']];
  switch (k) {
    case 'concealed': case 'creditCardNumber': return [String(val ?? ''), true, null];
    case 'totp': return [String(val ?? ''), true, 'totp'];
    case 'email': return [typeof val === 'object' ? val?.email_address || '' : String(val ?? ''), false, null];
    case 'date': return [val ? new Date(val * 1000).toISOString().slice(0, 10) : '', false, null];
    case 'monthYear': return [val ? `${String(val).slice(4, 6)}/${String(val).slice(0, 4)}` : '', false, null];
    case 'address': return [val ? [val.street, val.city, val.state, val.zip, val.country].filter(Boolean).join(', ') : '', false, null];
    case 'sshKey': return [typeof val === 'object' ? val?.privateKey || '' : String(val ?? ''), true, null];
    case 'file': return ['', false, null];
    default: return [val == null ? '' : typeof val === 'object' ? JSON.stringify(val) : String(val), false, null];
  }
}

export async function onePuxRecords(bytes) {
  const zip = readZip(bytes);
  const dataFile = zip.get('export.data');
  if (!dataFile) throw new Error('This isn\'t a 1Password .1pux export (export.data is missing).');
  const exp = JSON.parse(td.decode(await dataFile()));
  const fileByDoc = new Map();
  for (const name of zip.keys()) {
    const m = /^files\/([^_/]+)__(.+)$/.exec(name);
    if (m) fileByDoc.set(m[1], [m[2], zip.get(name)]);
  }
  const out = [];
  for (const acct of exp.accounts || []) {
    for (const vault of acct.vaults || []) {
      for (const it of vault.items || []) {
        if (it.state === 'archived' || it.trashed) continue;
        const d = it.details || {}, o = it.overview || {};
        const r = { title: o.title || 'Imported entry', username: '', password: '', url: o.url || '', urls: (o.urls || []).map((u) => u.url).filter(Boolean), notes: d.notesPlain || '', totp: '', group: vault.attrs?.name || '', tags: o.tags || [], fields: [], files: [] };
        if (!r.url && r.urls.length) r.url = r.urls[0];
        for (const f of d.loginFields || []) {
          if (f.designation === 'username' && !r.username) r.username = f.value || '';
          else if (f.designation === 'password' && !r.password) r.password = f.value || '';
          else if (f.value && f.fieldType !== 'B' && f.fieldType !== 'C') r.fields.push([f.name || 'Field', f.value, f.fieldType === 'P']);
        }
        if (d.password && !r.password) r.password = d.password;
        for (const sec of d.sections || []) {
          for (const f of sec.fields || []) {
            const [val, prot, kind] = opValue(f.value);
            if (!val) continue;
            if (kind === 'totp' && !r.totp) { r.totp = val; continue; }
            const label = [sec.title, f.title].filter(Boolean).join(' · ') || 'Field';
            r.fields.push([label, val, prot || !!f.guarded]);
          }
        }
        const cat = OP_CATEGORY[it.categoryUuid];
        if (cat && !['Login', 'Password'].includes(cat)) r.tags = [...r.tags, cat];
        if (d.documentAttributes?.documentId) {
          const f = fileByDoc.get(d.documentAttributes.documentId);
          if (f) r.files.push([d.documentAttributes.fileName || f[0], (await f[1]()).buffer]);
        }
        for (const sec of d.sections || []) for (const f of sec.fields || []) {
          const att = f.value?.file;
          if (att?.documentId && fileByDoc.has(att.documentId)) {
            const [fname, read] = fileByDoc.get(att.documentId);
            r.files.push([att.fileName || fname, (await read()).buffer]);
          }
        }
        if (it.createdAt) r.created = new Date(it.createdAt * 1000);
        if (it.updatedAt) r.modified = new Date(it.updatedAt * 1000);
        out.push(r);
      }
    }
  }
  return out;
}
