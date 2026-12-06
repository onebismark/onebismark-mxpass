// Offline support for the web app (hosted builds only; desktop builds are offline by nature).
//  - Registers the offline-first service worker (scoped to where MXPass is hosted)
//  - Tells the user once MXPass is ready to work offline
//  - Offers updates without interrupting an open vault
//  - "Install app" (PWA) and "Keep offline copy" (persistent storage, so the browser
//    doesn't clear the offline copy or the recent-files list when space runs low)
// Nothing here sends data anywhere: the worker only caches MXPass's own files.
/* global __MX_SW__ */
import * as storage from './storage.js';

const listeners = new Set();
export const state = {
  supported: typeof navigator !== 'undefined' && 'serviceWorker' in navigator && window.isSecureContext && /^https?:$/.test(location.protocol) && !storage.isDesktop && !window.__TAURI__,
  ready: false, // app files cached: works with no connection
  updateReady: false,
  online: navigator.onLine,
  canInstall: false,
  installed: matchMedia?.('(display-mode: standalone)').matches || navigator.standalone === true,
  persisted: false,
};
let reg = null;
let installEvent = null;

function emit() { for (const fn of listeners) fn(state); }
export function onChange(fn) { listeners.add(fn); return () => listeners.delete(fn); }

export async function init({ notify } = {}) {
  window.addEventListener('online', () => { state.online = true; emit(); });
  window.addEventListener('offline', () => { state.online = false; emit(); });
  window.addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); installEvent = e; state.canInstall = true; emit(); });
  window.addEventListener('appinstalled', () => { installEvent = null; state.canInstall = false; state.installed = true; emit(); requestPersist(); });
  try { state.persisted = (await navigator.storage?.persisted?.()) || false; } catch { /* unsupported */ }
  if (!state.supported) { emit(); return; }
  try {
    reg = await navigator.serviceWorker.register(__MX_SW__.url, { scope: __MX_SW__.scope, updateViaCache: 'none' });
  } catch {
    state.supported = false; emit(); return;
  }
  const markReady = () => {
    if (state.ready) return;
    state.ready = true;
    emit();
    try {
      if (!localStorage.getItem('mxpass.offlineReady')) {
        localStorage.setItem('mxpass.offlineReady', '1');
        notify?.('MXPass is ready to work offline', 'ok');
      }
    } catch { /* ignore */ }
  };
  const watchWaiting = () => {
    if (reg.waiting && navigator.serviceWorker.controller) { state.updateReady = true; emit(); }
  };
  if (reg.active) markReady();
  watchWaiting();
  reg.addEventListener('updatefound', () => {
    const w = reg.installing;
    w?.addEventListener('statechange', () => {
      if (w.state === 'installed') {
        if (navigator.serviceWorker.controller) { state.updateReady = true; emit(); }
        else markReady();
      }
      if (w.state === 'activated') markReady();
    });
  });
  navigator.serviceWorker.ready.then(markReady);
  // Check for a new version now and then (only fetches MXPass's own small worker file).
  setInterval(() => reg.update().catch(() => {}), 60 * 60 * 1000);
  if (state.installed) requestPersist();
}

/** Apply a downloaded update (reloads the page). */
export function applyUpdate() {
  if (!reg?.waiting) return location.reload();
  navigator.serviceWorker.addEventListener('controllerchange', () => location.reload(), { once: true });
  reg.waiting.postMessage('SKIP_WAITING');
}

export async function install() {
  if (!installEvent) return false;
  installEvent.prompt();
  const r = await installEvent.userChoice.catch(() => null);
  installEvent = null;
  state.canInstall = false;
  emit();
  return r?.outcome === 'accepted';
}

/** Ask the browser not to evict MXPass's offline copy and recent-files list. */
export async function requestPersist() {
  try {
    if (!navigator.storage?.persist) return false;
    state.persisted = await navigator.storage.persist();
    emit();
    return state.persisted;
  } catch { return false; }
}
