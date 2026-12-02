// File access adapter. Three backends, picked at runtime:
//  1. Electron desktop: window.mxpassNative (minimal IPC bridge, atomic writes on disk)
//  2. File System Access API (Chrome/Edge/WebView2/Tauri): save back to the same file
//  3. Fallback (Firefox/Safari): open with <input>, save by downloading
// Database bytes are always encrypted here; plaintext never reaches disk.

const native = typeof window !== 'undefined' ? window.mxpassNative : undefined;
const hasFsa = typeof window !== 'undefined' && 'showOpenFilePicker' in window;

export const backend = native ? 'native' : hasFsa ? 'fsa' : 'download';

const KDBX_TYPES = [{ description: 'KeePass database', accept: { 'application/octet-stream': ['.kdbx'] } }];

function pickWithInput(accept) {
  return new Promise((resolve) => {
    const input = document.createElement('input');
    input.type = 'file';
    if (accept) input.accept = accept;
    input.addEventListener('change', async () => {
      const f = input.files?.[0];
      if (!f) return resolve(null);
      resolve({ name: f.name, data: await f.arrayBuffer(), handle: null });
    });
    input.addEventListener('cancel', () => resolve(null));
    input.click();
  });
}

function download(name, data, mime = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([data], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function isAbort(e) {
  return e && (e.name === 'AbortError' || /aborted|cancel/i.test(e.message || ''));
}

/** Open a .kdbx. Returns { name, data: ArrayBuffer, handle } or null if cancelled. */
export async function openDatabaseFile() {
  if (native) return native.openDatabase();
  if (hasFsa) {
    try {
      const [handle] = await window.showOpenFilePicker({ types: KDBX_TYPES, excludeAcceptAllOption: false, multiple: false });
      const f = await handle.getFile();
      return { name: f.name, data: await f.arrayBuffer(), handle };
    } catch (e) {
      if (isAbort(e)) return null;
      throw e;
    }
  }
  return pickWithInput('.kdbx');
}

/** Read a key file (any file type is valid as a KeePass key file). */
export async function openKeyFile() {
  return pickWithInput('');
}

/** Save to an existing handle. Returns the (possibly new) handle. */
export async function saveToHandle(handle, name, data) {
  if (native && handle) {
    await native.saveDatabase(handle, data);
    return handle;
  }
  if (hasFsa && handle && handle.createWritable) {
    if (handle.requestPermission) {
      const perm = await handle.requestPermission({ mode: 'readwrite' });
      if (perm !== 'granted') throw new Error('Permission to save the file was denied.');
    }
    const w = await handle.createWritable();
    await w.write(data);
    await w.close();
    return handle;
  }
  return saveAs(name, data);
}

/** Ask where to save. Returns handle or null if cancelled. Download backend returns a marker. */
export async function saveAs(suggestedName, data, kind = 'kdbx') {
  const isKey = kind === 'key';
  const isAny = kind === 'any';
  if (native) return native.saveAs(suggestedName, data, kind);
  if (hasFsa) {
    try {
      const handle = await window.showSaveFilePicker({
        suggestedName,
        ...(isAny ? {} : { types: isKey ? [{ description: 'KeePass key file', accept: { 'application/xml': ['.keyx'] } }] : KDBX_TYPES }),
      });
      const w = await handle.createWritable();
      await w.write(data);
      await w.close();
      return handle;
    } catch (e) {
      if (isAbort(e)) return null;
      throw e;
    }
  }
  download(suggestedName, data, isKey ? 'application/xml' : 'application/octet-stream');
  void isAny;
  return { download: true, name: suggestedName };
}

export function handleName(handle, fallback) {
  if (!handle) return fallback;
  if (typeof handle === 'string') return handle.split(/[\\/]/).pop();
  return handle.name || fallback;
}

export function openExternal(url) {
  if (!/^https?:\/\//i.test(url)) return;
  if (native) return native.openExternal(url);
  if (window.__TAURI__?.core) return window.__TAURI__.core.invoke('plugin:opener|open_url', { url });
  window.open(url, '_blank', 'noopener,noreferrer');
}

export const isDesktop = !!native || !!window.__TAURI__;
