// KeePass 1.x (.kdb) reader. Opens legacy databases and converts them to KDBX 4,
// as KeePassDX does when you upgrade a .kdb file. AES (Rijndael) databases only.
import aesjs from 'aes-js';
import { kdbxweb, createDatabase, makeCredentials, setField } from './vault.js';

const SIG1 = 0x9aa2d903;
const SIG2_KDB = 0xb54bfb65;
const FLAG_RIJNDAEL = 2;
const FLAG_TWOFISH = 8;

export function isKdb(buf) {
  if (buf.byteLength < 124) return false;
  const v = new DataView(buf);
  return v.getUint32(0, true) === SIG1 && v.getUint32(4, true) === SIG2_KDB;
}

const sha256 = async (data) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));

function concat(...arrs) {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}

async function keyFileKey(bytes) {
  if (bytes.length === 32) return bytes;
  if (bytes.length === 64) {
    const s = new TextDecoder().decode(bytes);
    if (/^[0-9a-fA-F]{64}$/.test(s)) return Uint8Array.from(s.match(/../g).map((x) => parseInt(x, 16)));
  }
  return sha256(bytes);
}

function latin1(str) {
  return Uint8Array.from([...str].map((c) => { const n = c.charCodeAt(0); return n < 256 ? n : 63; }));
}

async function compositeKey(password, keyFile, encoder) {
  const pw = password ? await sha256(encoder(password)) : null;
  const kf = keyFile ? await keyFileKey(keyFile) : null;
  if (pw && kf) return sha256(concat(pw, kf));
  if (pw) return pw;
  if (kf) return kf;
  throw new Error('A password or key file is required.');
}

function readTime(b, o) {
  const y = (b[o] << 6) | (b[o + 1] >> 2);
  const mo = ((b[o + 1] & 3) << 2) | (b[o + 2] >> 6);
  const d = (b[o + 2] >> 1) & 31;
  const h = ((b[o + 2] & 1) << 4) | (b[o + 3] >> 4);
  const mi = ((b[o + 3] & 15) << 2) | (b[o + 4] >> 6);
  const s = b[o + 4] & 63;
  if (y >= 2999) return null; // "never expires"
  return new Date(Date.UTC(y, Math.max(0, mo - 1), d || 1, h, mi, s));
}

function readStr(b, o, n) {
  let end = o + n;
  while (end > o && b[end - 1] === 0) end--;
  return new TextDecoder().decode(b.subarray(o, end));
}

async function decrypt(buf, password, keyFile, encoder) {
  const v = new DataView(buf);
  const flags = v.getUint32(8, true);
  if (flags & FLAG_TWOFISH) throw new Error('This .kdb uses Twofish encryption, which MXPass can\'t open. Convert it in KeePass 1.x to AES first.');
  if (!(flags & FLAG_RIJNDAEL)) throw new Error('Unsupported .kdb encryption.');
  const b = new Uint8Array(buf);
  const finalSeed = b.slice(16, 32);
  const iv = b.slice(32, 48);
  const numGroups = v.getUint32(48, true);
  const numEntries = v.getUint32(52, true);
  const contentsHash = b.slice(56, 88);
  const transfSeed = b.slice(88, 120);
  const rounds = v.getUint32(120, true);

  let key = await compositeKey(password, keyFile, encoder);
  const ecb = new aesjs.ModeOfOperation.ecb(transfSeed);
  let k = Uint8Array.from(key);
  for (let i = 0; i < rounds; i++) k = ecb.encrypt(k);
  const transformed = await sha256(k);
  const finalKey = await sha256(concat(finalSeed, transformed));
  const ck = await crypto.subtle.importKey('raw', finalKey, { name: 'AES-CBC' }, false, ['decrypt']);
  let plain;
  try {
    plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, ck, b.slice(124)));
  } catch {
    return null; // bad padding → wrong key
  }
  const hash = await sha256(plain);
  if (hash.some((x, i) => x !== contentsHash[i])) return null;
  return { plain, numGroups, numEntries };
}

/** Parse a .kdb into plain JS objects. Throws { code: 'InvalidKey' } on a wrong key. */
export async function readKdb(buf, password, keyFile) {
  // KeePass 1.x hashed the password in the system ANSI code page. Try UTF-8 first, then Latin-1.
  let res = await decrypt(buf, password, keyFile, (s) => new TextEncoder().encode(s));
  if (!res && password && /[^\x00-\x7f]/.test(password)) res = await decrypt(buf, password, keyFile, latin1);
  if (!res) { const e = new Error('Wrong master password or key file.'); e.code = 'InvalidKey'; throw e; }
  const { plain: b, numGroups, numEntries } = res;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let o = 0;
  const groups = [], entries = [];
  for (let gi = 0; gi < numGroups; gi++) {
    const g = { id: 0, name: '', icon: 48, level: 0, created: null, modified: null, expires: null };
    for (;;) {
      const type = dv.getUint16(o, true), size = dv.getUint32(o + 2, true);
      o += 6;
      if (type === 0x0001) g.id = dv.getUint32(o, true);
      else if (type === 0x0002) g.name = readStr(b, o, size);
      else if (type === 0x0003) g.created = readTime(b, o);
      else if (type === 0x0004) g.modified = readTime(b, o);
      else if (type === 0x0006) g.expires = readTime(b, o);
      else if (type === 0x0007) g.icon = dv.getUint32(o, true);
      else if (type === 0x0008) g.level = dv.getUint16(o, true);
      o += size;
      if (type === 0xffff) break;
    }
    groups.push(g);
  }
  for (let ei = 0; ei < numEntries; ei++) {
    const e = { groupId: 0, icon: 0, title: '', url: '', username: '', password: '', notes: '', created: null, modified: null, expires: null, binaryDesc: '', binary: null };
    for (;;) {
      const type = dv.getUint16(o, true), size = dv.getUint32(o + 2, true);
      o += 6;
      switch (type) {
        case 0x0002: e.groupId = dv.getUint32(o, true); break;
        case 0x0003: e.icon = dv.getUint32(o, true); break;
        case 0x0004: e.title = readStr(b, o, size); break;
        case 0x0005: e.url = readStr(b, o, size); break;
        case 0x0006: e.username = readStr(b, o, size); break;
        case 0x0007: e.password = readStr(b, o, size); break;
        case 0x0008: e.notes = readStr(b, o, size); break;
        case 0x0009: e.created = readTime(b, o); break;
        case 0x000a: e.modified = readTime(b, o); break;
        case 0x000c: e.expires = readTime(b, o); break;
        case 0x000d: e.binaryDesc = readStr(b, o, size); break;
        case 0x000e: e.binary = size ? b.slice(o, o + size) : null; break;
        default: break;
      }
      o += size;
      if (type === 0xffff) break;
    }
    const isMeta = e.title === 'Meta-Info' && e.username === 'SYSTEM' && e.url === '$' && e.binaryDesc === 'bin-stream';
    if (!isMeta) entries.push(e);
  }
  return { groups, entries };
}

/** Open a .kdb and return an equivalent KDBX 4 database using the same master key. */
export async function convertKdb(buf, password, keyFile, name = 'Imported') {
  const { groups, entries } = await readKdb(buf, password, keyFile);
  const db = createDatabase(name, makeCredentials(password, keyFile), 'standard', { defaultGroups: false });
  const root = db.getDefaultGroup();
  const byId = new Map();
  const stack = [root];
  for (const g of groups) {
    const parent = stack[Math.min(g.level, stack.length - 1)] || root;
    const ng = db.createGroup(parent, g.name || 'Group');
    ng.icon = g.icon;
    if (g.created) ng.times.creationTime = g.created;
    if (g.modified) ng.times.lastModTime = g.modified;
    if (g.expires) { ng.times.expires = true; ng.times.expiryTime = g.expires; }
    stack[g.level + 1] = ng;
    stack.length = g.level + 2;
    byId.set(g.id, ng);
  }
  for (const e of entries) {
    const parent = byId.get(e.groupId) || root;
    const ne = db.createEntry(parent);
    setField(ne, 'Title', e.title);
    setField(ne, 'UserName', e.username);
    setField(ne, 'Password', e.password);
    setField(ne, 'URL', e.url);
    setField(ne, 'Notes', e.notes);
    ne.icon = e.icon;
    if (e.created) ne.times.creationTime = e.created;
    if (e.modified) ne.times.lastModTime = e.modified;
    if (e.expires) { ne.times.expires = true; ne.times.expiryTime = e.expires; }
    if (e.binary && e.binaryDesc) {
      const ref = await db.createBinary(kdbxweb.ProtectedValue.fromBinary(e.binary.buffer));
      ne.binaries.set(e.binaryDesc, ref);
    }
  }
  return db;
}
