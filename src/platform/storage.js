// File access adapter. Handles can be: a browser file handle, a desktop path (string),
// { device: id, name } for vaults kept in this device's browser storage, { cloud, acct, id, name }
// for files in the user's own cloud storage (optional, off by default; see platform/cloud.js), or a download marker.
// Three backends, picked at runtime:
//  1. Electron desktop: window.mxpassNative (minimal IPC bridge, atomic writes on disk);
//     Android app: the same interface over the Storage Access Framework (platform/android.js)
//  2. File System Access API (Chrome/Edge/WebView2/Tauri): save back to the same file
//  3. Fallback (Firefox/Safari): open with <input>, save by downloading
// Database bytes are always encrypted here; plaintext never reaches disk.

import * as device from './devicestore.js';
import * as cloud from './cloud.js';
import { android, isAndroidApp, nameOf } from './android.js';

const native = typeof window !== 'undefined' ? window.mxpassNative || android || undefined : undefined;
const hasFsa = !isAndroidApp && typeof window !== 'undefined' && 'showOpenFilePicker' in window;

export const backend = native ? 'native' : hasFsa ? 'fsa' : 'download';

const KDBX_TYPES = [{ description: 'KeePass database', accept: { 'application/octet-stream': ['.kdbx'] } }];

// Phones and tablets filter pickers by file type, and they have no type for .kdbx, so KeePass files
// show up greyed out or not at all. There we show every file and recognise vaults by their contents.
const ua = typeof navigator !== 'undefined' ? navigator.userAgent || '' : '';
export const isMobile = isAndroidApp || typeof navigator !== 'undefined' && (navigator.userAgentData?.mobile === true
  || /Android|iPhone|iPad|iPod|Mobile|Silk|Kindle/i.test(ua)
  || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1)); // iPadOS reports itself as a Mac

function pickWithInput(accept) {
  return new Promise((resolve) => {
    const input = document.createElement('input');
    input.type = 'file';
    // On phones keep only MIME filters (e.g. image/*), which work there; drop extension filters like .kdbx.
    const filter = isMobile ? (accept || '').split(',').map((x) => x.trim()).filter((x) => x.includes('/')).join(',') : accept;
    if (filter) input.accept = filter;
    input.addEventListener('change', async () => {
      const f = input.files?.[0];
      if (!f) return resolve(null);
      resolve({ name: f.name, data: await f.arrayBuffer(), handle: null, mtime: f.lastModified });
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
export async function openDatabaseFile(accept = '.kdbx,.kdb') {
  if (native) return native.openDatabase();
  if (hasFsa) {
    try {
      const [handle] = await window.showOpenFilePicker(isMobile ? { multiple: false } : { types: KDBX_TYPES, excludeAcceptAllOption: false, multiple: false });
      const f = await handle.getFile();
      return { name: f.name, data: await f.arrayBuffer(), handle, mtime: f.lastModified };
    } catch (e) {
      if (isAbort(e)) return null;
      throw e;
    }
  }
  return pickWithInput(accept);
}

/** Pick any file (import sources, attachments, icons). */
export async function openAnyFile(accept = '') {
  if (isAndroidApp) return android.pickOnce();
  return pickWithInput(accept);
}

/** Read a key file (any file type is valid as a KeePass key file). */
export async function openKeyFile() {
  if (isAndroidApp) return android.pickOnce();
  return pickWithInput('');
}

/** Save to an existing handle. Returns the (possibly new) handle. */
export async function saveToHandle(handle, name, data) {
  if (cloud.isCloud(handle)) return (await cloud.write(handle, data)).handle;
  if (isDevice(handle)) {
    await device.putFile({ id: handle.device, name: handle.name || name, data, origin: handle.device.startsWith('cache:') ? 'cache' : 'device' });
    return handle;
  }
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
export async function saveAs(suggestedName, data, kind = 'kdbx', { target } = {}) {
  const isKey = kind === 'key';
  const isAny = kind === 'any';
  if (kind === 'kdbx' && (target === 'device' || (!target && backend === 'download' && device.supported))) {
    const handle = { device: device.newDeviceId(), name: suggestedName };
    await device.putFile({ id: handle.device, name: suggestedName, data, origin: 'device' });
    return handle;
  }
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

export const isCloud = cloud.isCloud;

export function isDevice(handle) {
  return !!(handle && typeof handle === 'object' && handle.device);
}

/** Last-modified time of the stored file (to detect changes made elsewhere), or null if unknown. */
export async function currentMtime(handle) {
  try {
    if (isDevice(handle)) return (await device.getFile(handle.device))?.modified ?? null;
    if (cloud.isCloud(handle)) return await cloud.mtime(handle);
    if (native && typeof handle === 'string') return await native.stat(handle);
    if (handle?.getFile) return (await handle.getFile()).lastModified;
  } catch { /* unavailable */ }
  return null;
}

/** Read the stored bytes again (used to merge changes made elsewhere). */
export async function readHandle(handle) {
  if (isDevice(handle)) return (await device.getFile(handle.device))?.data ?? null;
  if (cloud.isCloud(handle)) return (await cloud.read(handle)).data;
  if (native && typeof handle === 'string') return native.read(handle);
  if (handle?.getFile) return (await handle.getFile()).arrayBuffer();
  return null;
}

/** A stable key for a file location (offline copies, remembered key files, other-tab detection). */
export function handleKey(handle, name) {
  if (isDevice(handle)) return handle.device.replace(/^cache:/, '');
  if (cloud.isCloud(handle)) return cloud.keyFor(handle);
  if (typeof handle === 'string') return `path:${handle}`;
  return `name:${name || handle?.name || ''}`;
}

export function downloadFile(name, data, mime = 'application/octet-stream') {
  download(name, data, mime);
}

export function handleName(handle, fallback) {
  if (!handle) return fallback;
  if (isDevice(handle)) return handle.name || fallback;
  if (typeof handle === 'string') return (isAndroidApp && nameOf(handle)) || handle.split(/[\\/]/).pop();
  return handle.name || fallback;
}

export function openExternal(url) {
  if (!/^https?:\/\//i.test(url)) return;
  if (native) return native.openExternal(url);
  if (window.__TAURI__?.core) return window.__TAURI__.core.invoke('plugin:opener|open_url', { url });
  window.open(url, '_blank', 'noopener,noreferrer');
}

export const isDesktop = (!!window.mxpassNative || !!window.__TAURI__) && !isAndroidApp;
export const isAndroid = isAndroidApp;
