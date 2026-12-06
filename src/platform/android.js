// MXPass Android app (Tauri). Talks to the `mxandroid` plugin (src-tauri/plugins/mxandroid):
//  - files: the Storage Access Framework. Only files the user picks, read and saved in place.
//    A file is referred to by its content:// address (a string, like a desktop path).
// Autofill and fingerprint unlock live in android-extra.js, loaded only inside the Android app.
// Everywhere else this module is inert (and tiny).

const tauri = typeof window !== 'undefined' ? window.__TAURI__ : undefined;
export const isAndroidApp = !!tauri?.core && typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent || '');

export const call = (cmd, args) => tauri.core.invoke(`plugin:mxandroid|${cmd}`, args || {});

export function toB64(data) {
  const u8 = data instanceof Uint8Array ? data : new Uint8Array(data);
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
export function fromB64(b64) {
  const s = atob(b64);
  const u8 = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) u8[i] = s.charCodeAt(i);
  return u8;
}

// ---- recent files (content:// addresses and names only, on this phone) ----
const RECENT = 'mxpass.android.recent';
const NAMES = 'mxpass.android.names';
const load = (k, d) => { try { return JSON.parse(localStorage.getItem(k) || '') ?? d; } catch { return d; } };
const keep = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* full */ } };
let recentOn = load('mxpass.android.recentOn', true) !== false;
function remember(uri, name) {
  const names = load(NAMES, {});
  names[uri] = name;
  keep(NAMES, names);
  if (!recentOn) return;
  const list = load(RECENT, []).filter((r) => r.path !== uri);
  list.unshift({ path: uri, name, at: Date.now() });
  keep(RECENT, list.slice(0, 8));
}
export const nameOf = (uri) => load(NAMES, {})[uri] || null;

/** Same shape as the Electron bridge (window.mxpassNative), so storage.js and recent.js can use it. */
export const android = isAndroidApp ? {
  async openDatabase() {
    const r = await call('open_document');
    if (!r || r.cancelled) return null;
    remember(r.uri, r.name);
    return { name: r.name, data: fromB64(r.data).buffer, path: r.uri, handle: r.uri, mtime: r.mtime ?? null };
  },
  async saveDatabase(uri, data) {
    await call('write_document', { uri, data: toB64(data) });
  },
  async saveAs(name, data, kind = 'kdbx') {
    const mime = kind === 'key' ? 'application/xml' : 'application/octet-stream';
    const r = await call('create_document', { name, data: toB64(data), mime });
    if (!r || r.cancelled) return null;
    if (kind === 'kdbx') remember(r.uri, r.name);
    return r.uri;
  },
  /** A one-off pick (import, key file, attachment): read it, keep no access afterwards. */
  async pickOnce() {
    const r = await call('open_document', { persist: false });
    if (!r || r.cancelled) return null;
    return { name: r.name, data: fromB64(r.data).buffer, handle: null, mtime: r.mtime ?? null };
  },
  async stat(uri) { return (await call('stat_document', { uri })).mtime ?? null; },
  async read(uri) { return fromB64((await call('read_document', { uri })).data).buffer; },
  openExternal(url) { return tauri.core.invoke('plugin:opener|open_url', { url }); },
  async recentList() { return recentOn ? load(RECENT, []) : []; },
  async openRecent(uri) {
    const r = await call('read_document', { uri });
    remember(uri, r.name);
    return { name: r.name, data: fromB64(r.data).buffer, path: uri, handle: uri, mtime: r.mtime ?? null };
  },
  async recentRemove(uri) {
    keep(RECENT, load(RECENT, []).filter((r) => r.path !== uri));
    call('release_document', { uri }).catch(() => {});
  },
  async recentClear() { keep(RECENT, []); },
  recentSetEnabled(on) { recentOn = !!on; keep('mxpass.android.recentOn', recentOn); if (!on) keep(RECENT, []); },
} : null;

