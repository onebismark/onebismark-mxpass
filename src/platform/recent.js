// Recently opened databases (like KeePassDX's file list). Stores only file references
// (a browser file handle or a desktop path), never passwords or contents. Can be turned off.
import { android } from './android.js';

const native = typeof window !== 'undefined' ? window.mxpassNative || android || undefined : undefined;
const DB = 'mxpass';
const STORE = 'recent';
const MAX = 8;

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE, { keyPath: 'id' });
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function tx(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const out = fn(t.objectStore(STORE));
    t.oncomplete = () => resolve(out?.result ?? out);
    t.onerror = () => reject(t.error);
  });
}

export const supported = !!native || (typeof window !== 'undefined' && 'showOpenFilePicker' in window && 'indexedDB' in window);

export async function list() {
  try {
    if (native) return await native.recentList();
    if (!supported) return [];
    const rows = await tx('readonly', (s) => s.getAll());
    return rows.sort((a, b) => b.at - a.at);
  } catch { return []; }
}

export async function add(handle, name) {
  try {
    if (native || !supported || !handle || typeof handle === 'string' || !handle.kind) return; // native: main process tracks it
    const rows = await list();
    for (const r of rows) if (r.name === name && (await r.handle.isSameEntry?.(handle))) await tx('readwrite', (s) => s.delete(r.id));
    await tx('readwrite', (s) => s.put({ id: crypto.randomUUID(), name, handle, at: Date.now() }));
    const all = await list();
    for (const r of all.slice(MAX)) await tx('readwrite', (s) => s.delete(r.id));
  } catch { /* ignore */ }
}

export async function remove(item) {
  try {
    if (native) return native.recentRemove(item.path);
    await tx('readwrite', (s) => s.delete(item.id));
  } catch { /* ignore */ }
}

export async function clearAll() {
  try {
    if (native) return native.recentClear();
    if (supported) await tx('readwrite', (s) => s.clear());
  } catch { /* ignore */ }
}

/** Re-open a recent item. Returns { name, data, handle } or null. */
export async function open(item) {
  if (native) return native.openRecent(item.path);
  const h = item.handle;
  if (h.queryPermission && (await h.queryPermission({ mode: 'readwrite' })) !== 'granted') {
    if ((await h.requestPermission({ mode: 'readwrite' })) !== 'granted') return null;
  }
  const f = await h.getFile();
  return { name: f.name, data: await f.arrayBuffer(), handle: h };
}

export function setEnabled(on) {
  if (native) native.recentSetEnabled(!!on);
  if (!on) clearAll();
}
