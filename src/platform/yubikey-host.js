// YubiKey access for the desktop apps (Electron: node-hid; Tauri: hidapi). Browsers can't reach the
// YubiKey's challenge-response interface, so the web app doesn't offer it.
import { challengeResponse } from '../core/yubikey.js';

function host() {
  const yk = window.mxpassNative?.yk;
  if (yk) return { list: () => yk.list(), send: (id, r) => yk.send(id, r), get: async (id) => new Uint8Array(await yk.get(id)) };
  const invoke = window.__TAURI__?.core?.invoke;
  if (invoke && window.__TAURI__?.yk !== false) {
    return {
      list: () => invoke('yk_list'),
      send: (id, r) => invoke('yk_send', { id, report: Array.from(r) }),
      get: async (id) => new Uint8Array(await invoke('yk_get', { id })),
    };
  }
  return null;
}

export const supported = () => !!host();

// Which slot each vault uses on this computer (vault key → 1 | 2), so it's preselected next time.
const MEM = 'mxpass.yk';
const mem = () => { try { return JSON.parse(localStorage.getItem(MEM) || '{}'); } catch { return {}; } };
export const slotFor = (key) => mem()[key] || 0;
export function rememberSlot(key, slot) {
  const m = mem();
  if (slot) m[key] = slot; else delete m[key];
  try { localStorage.setItem(MEM, JSON.stringify(m)); } catch { /* unavailable */ }
}

/**
 * The challenge-response function kdbxweb calls (with the KDF seed) when opening or saving.
 * onTouch: shown when the key blinks and waits for a touch.
 */
export function challengeFn(slot, { onTouch } = {}) {
  const fn = async (challenge) => {
    const h = host();
    if (!h) throw new Error('YubiKey support isn\'t available here.');
    const devices = await h.list();
    if (!devices.length) throw Object.assign(new Error('Plug in your YubiKey, then try again.'), { code: 'no-yubikey' });
    const id = devices[0].id;
    const t = { send: (r) => h.send(id, r), get: () => h.get(id) };
    return challengeResponse(t, slot, new Uint8Array(challenge), { onTouch: () => (fn.onTouch || onTouch)?.() });
  };
  fn.mxYubiKeySlot = slot;
  return fn;
}
