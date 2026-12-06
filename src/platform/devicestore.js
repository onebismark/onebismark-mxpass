// "On this device" storage (IndexedDB). Everything here stays in this browser on this device:
// nothing is uploaded, and there is no server involved at all.
//  - files:    vaults stored on the device, as normal encrypted .kdbx bytes
//              ids: "dev:<uuid>" = a vault that lives here, "cache:<key>" = offline copy of an opened file
//  - backups:  older encrypted versions of each database (KeeWeb-style local backups)
//  - keyfiles: key files the user chose to remember (opt-in)
const DB_NAME = 'mxpass-device';
const VERSION = 1;

export const supported = typeof indexedDB !== 'undefined';

let dbp = null;
function idb() {
  if (!dbp) {
    dbp = new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, VERSION);
      req.onupgradeneeded = () => {
        const d = req.result;
        if (!d.objectStoreNames.contains('files')) d.createObjectStore('files', { keyPath: 'id' });
        if (!d.objectStoreNames.contains('backups')) {
          const b = d.createObjectStore('backups', { keyPath: 'id', autoIncrement: true });
          b.createIndex('key', 'key');
        }
        if (!d.objectStoreNames.contains('keyfiles')) d.createObjectStore('keyfiles', { keyPath: 'key' });
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => { dbp = null; reject(req.error); };
    });
  }
  return dbp;
}
async function tx(store, mode, fn) {
  const d = await idb();
  return new Promise((resolve, reject) => {
    const t = d.transaction(store, mode);
    const req = fn(t.objectStore(store));
    t.oncomplete = () => resolve(req?.result);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error || new Error('Storage transaction aborted (device storage may be full).'));
  });
}

// ---------- vault files ----------
export async function listFiles() {
  if (!supported) return [];
  const all = (await tx('files', 'readonly', (s) => s.getAll())) || [];
  return all.map(({ data, ...meta }) => ({ ...meta, size: data?.byteLength || 0 })).sort((a, b) => (b.lastOpened || b.modified) - (a.lastOpened || a.modified));
}
export async function getFile(id) {
  return tx('files', 'readonly', (s) => s.get(id));
}
export async function putFile(rec) {
  const now = Date.now();
  const prev = await getFile(rec.id).catch(() => null);
  const full = { created: prev?.created || now, ...prev, ...rec, modified: rec.modified || now };
  await tx('files', 'readwrite', (s) => s.put(full));
  return full;
}
export async function touchOpened(id) {
  const rec = await getFile(id);
  if (rec) { rec.lastOpened = Date.now(); await tx('files', 'readwrite', (s) => s.put(rec)); }
}
export async function deleteFile(id) {
  await tx('files', 'readwrite', (s) => s.delete(id));
}
export function newDeviceId() {
  return `dev:${crypto.randomUUID()}`;
}
export function cacheIdFor(sourceKey) {
  return `cache:${sourceKey}`;
}

// ---------- backups ----------
/** Keep an encrypted copy of this save. Throttled to one per `minGapMs` per database; keeps the newest `keep`. */
export async function addBackup(key, name, data, { keep = 10, minGapMs = 10 * 60 * 1000 } = {}) {
  if (!supported || keep <= 0) return false;
  const list = await listBackups(key);
  if (list[0] && Date.now() - list[0].at < minGapMs) return false;
  await tx('backups', 'readwrite', (s) => s.add({ key, name, at: Date.now(), size: data.byteLength, data }));
  const after = await listBackups(key);
  for (const old of after.slice(keep)) await tx('backups', 'readwrite', (s) => s.delete(old.id));
  return true;
}
export async function listBackups(key) {
  if (!supported) return [];
  const all = (await tx('backups', 'readonly', (s) => s.index('key').getAll(key))) || [];
  return all.map(({ data, ...m }) => m).sort((a, b) => b.at - a.at);
}
export async function getBackup(id) {
  return tx('backups', 'readonly', (s) => s.get(id));
}
export async function deleteBackup(id) {
  await tx('backups', 'readwrite', (s) => s.delete(id));
}

// ---------- remembered key files (opt-in) ----------
export async function rememberKeyFile(key, name, data) {
  await tx('keyfiles', 'readwrite', (s) => s.put({ key, name, data }));
}
export async function getKeyFile(key) {
  if (!supported) return null;
  return tx('keyfiles', 'readonly', (s) => s.get(key)).catch(() => null);
}
export async function forgetKeyFile(key) {
  await tx('keyfiles', 'readwrite', (s) => s.delete(key));
}
export async function forgetAllKeyFiles() {
  await tx('keyfiles', 'readwrite', (s) => s.clear());
}

// ---------- usage ----------
export async function usage() {
  const files = await listFiles().catch(() => []);
  const backups = supported ? ((await tx('backups', 'readonly', (s) => s.getAll())) || []) : [];
  let est = null;
  try { est = await navigator.storage?.estimate?.(); } catch { /* unsupported */ }
  return {
    vaults: files.filter((f) => f.id.startsWith('dev:')).length,
    copies: files.filter((f) => f.id.startsWith('cache:')).length,
    backups: backups.length,
    bytes: files.reduce((n, f) => n + f.size, 0) + backups.reduce((n, b) => n + (b.size || 0), 0),
    usage: est?.usage ?? null,
    quota: est?.quota ?? null,
  };
}

/** Remove everything MXPass keeps on this device (vaults, copies, backups, key files). */
export async function wipeAll() {
  dbp?.then((d) => d.close()).catch(() => {});
  dbp = null;
  await new Promise((resolve) => { const r = indexedDB.deleteDatabase(DB_NAME); r.onsuccess = r.onerror = r.onblocked = () => resolve(); });
}
