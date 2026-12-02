// Shared UI state + widgets.
import { h, clear, icon } from './dom.js';
import { strength } from '../core/health.js';
import { glyphFor } from '../core/icons.js';

export const VERSION = '1.1.0';
/* global __MX_SITE__ */
export const SITE = typeof __MX_SITE__ !== 'undefined' && __MX_SITE__;

/** Where pop-ups (modals, menus, toasts) are attached: inside the scoped MXPass root. */
export function overlayRoot() {
  return document.getElementById('mxp') || document.body;
}

// ---------- settings (non-secret, stored locally) ----------
export const DEFAULT_SETTINGS = {
  theme: 'system', // 'light' (off-white) | 'dark' | 'system'
  autoLockMin: 5, clipboardSec: 20, lockOnHide: false, autoSave: true, rememberRecent: true,
  maskPasswords: true, showUsernames: true,
  sort: 'title', sortDesc: false,
  search: { title: true, username: true, url: true, notes: true, custom: true, tags: true, caseSensitive: false, regex: false, currentGroup: false, includeBin: false },
};
function loadSettings() {
  try {
    const s = JSON.parse(localStorage.getItem('mxpass.settings') || '{}');
    return { ...DEFAULT_SETTINGS, ...s, search: { ...DEFAULT_SETTINGS.search, ...(s.search || {}) } };
  } catch { return structuredClone(DEFAULT_SETTINGS); }
}
export function storeSettings() {
  try { localStorage.setItem('mxpass.settings', JSON.stringify(S.settings)); } catch { /* unavailable */ }
}

// ---------- app state ----------
export const S = {
  screen: 'welcome',
  db: null, fileName: '', handle: null, dirty: false, readOnly: false, convertedFrom: null,
  lockedBlob: null,
  group: null, filter: null, entry: null, editing: false, search: '',
  settings: loadSettings(),
  lastActivity: Date.now(),
};

/** Late-bound actions registered by main.js (avoids circular imports). */
export const actions = {};

// ---------- theme ----------
// Standalone: MXPass's own setting. On lordbismark.me: the site's setting (localStorage "theme"),
// so toggling in MXPass or in the site nav changes both.
const media = window.matchMedia?.('(prefers-color-scheme: light)');
function siteSaved() {
  try { const t = localStorage.getItem('theme'); return t === 'light' || t === 'dark' ? t : null; } catch { return null; }
}
export function themeSetting() {
  return SITE ? siteSaved() || 'system' : S.settings.theme;
}
export function setThemeSetting(v) {
  if (SITE) {
    try { if (v === 'light' || v === 'dark') localStorage.setItem('theme', v); else localStorage.removeItem('theme'); } catch { /* private mode */ }
  } else {
    S.settings.theme = v;
    storeSettings();
  }
  applyTheme();
}
export function effectiveTheme() {
  const t = themeSetting();
  if (t === 'light' || t === 'dark') return t;
  return media?.matches ? 'light' : 'dark';
}
export function applyTheme() {
  const t = effectiveTheme();
  document.documentElement.dataset.theme = t;
  const meta = document.getElementById('meta-theme-color') || document.querySelector('meta[name="theme-color"]');
  if (meta) meta.content = meta.getAttribute(`data-${t}`) || (SITE ? (t === 'light' ? '#f5f3ee' : '#09090e') : (t === 'light' ? '#f6f3ec' : '#0b0e17'));
  for (const b of document.querySelectorAll('.theme-toggle')) {
    clear(b).appendChild(icon(t === 'light' ? 'moon' : 'sun'));
    b.title = t === 'light' ? 'Switch to dark mode' : 'Switch to off-white mode';
  }
}
export function toggleTheme() {
  setThemeSetting(effectiveTheme() === 'light' ? 'dark' : 'light');
}
media?.addEventListener?.('change', () => { if (themeSetting() === 'system') applyTheme(); });
export function themeToggle() {
  const b = h('button', { class: 'icon-btn theme-toggle', onclick: toggleTheme });
  queueMicrotask(applyTheme);
  return b;
}

// ---------- toasts ----------
const toastBox = h('div', { class: 'toasts', 'aria-live': 'polite' });
overlayRoot().appendChild(toastBox);
export function toast(msg, kind = 'info') {
  for (const old of [...toastBox.children]) if (old.textContent === msg) old.remove();
  while (toastBox.children.length >= 3) toastBox.firstChild.remove();
  const t = h('div', { class: `toast ${kind}` }, msg);
  toastBox.appendChild(t);
  setTimeout(() => t.classList.add('out'), 2600);
  setTimeout(() => t.remove(), 3000);
}

// ---------- clipboard with auto-clear ----------
let clipTimer = null;
export async function copy(text, label) {
  if (!text) return toast(`${label} is empty`, 'warn');
  try { await navigator.clipboard.writeText(text); } catch { return toast('Clipboard is not available here', 'error'); }
  const secs = S.settings.clipboardSec;
  toast(secs ? `${label} copied. Clears in ${secs}s` : `${label} copied`);
  clearTimeout(clipTimer);
  if (secs) clipTimer = setTimeout(clearClipboard, secs * 1000);
}
export function clearClipboard() {
  clearTimeout(clipTimer);
  clipTimer = null;
  navigator.clipboard?.writeText('').catch(() => {});
}

// ---------- modal stack ----------
const stack = [];
export function closeModal() {
  stack[stack.length - 1]?.close();
}
export function closeAllModals() {
  while (stack.length) closeModal();
}
export function topModal() {
  return stack[stack.length - 1]?.el || null;
}
export function modal(title, body, { wide = false, onClose } = {}) {
  const entry = {};
  // close(): programmatic close (no onClose). dismiss(): user cancelled (X, backdrop, Escape) → onClose.
  const close = () => { const i = stack.indexOf(entry); if (i >= 0) { stack.splice(i, 1); entry.el.remove(); return true; } return false; };
  const dismiss = () => { if (close()) onClose?.(); };
  entry.close = close;
  entry.dismiss = dismiss;
  entry.el = h('div', { class: 'overlay', onmousedown: (e) => { if (e.target === entry.el) dismiss(); } },
    h('div', { class: `modal ${wide ? 'wide' : ''}`, role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { class: 'modal-head' }, h('h2', null, title), h('button', { class: 'icon-btn', title: 'Close', onclick: dismiss }, icon('x'))),
      body));
  stack.push(entry);
  overlayRoot().appendChild(entry.el);
  entry.el.querySelector('input:not([type=checkbox]):not([type=color]),select,textarea,button.primary')?.focus();
  return close;
}
export function escapeTop() {
  const m = stack[stack.length - 1];
  if (m) { m.dismiss(); return true; }
  return false;
}

export function confirmBox(title, message, okLabel = 'Confirm', danger = false) {
  return new Promise((resolve) => {
    let close;
    const done = (v) => { close(); resolve(v); };
    close = modal(title, h('div', null,
      h('p', { class: 'muted' }, message),
      h('div', { class: 'row end' },
        h('button', { class: 'btn', onclick: () => done(false) }, 'Cancel'),
        h('button', { class: `btn ${danger ? 'danger' : 'primary'}`, onclick: () => done(true) }, okLabel))),
    { onClose: () => resolve(false) });
  });
}
export function promptBox(title, label, initial = '') {
  return new Promise((resolve) => {
    let input, close;
    const done = (v) => { close(); resolve(v); };
    close = modal(title, h('form', { onsubmit: (e) => { e.preventDefault(); done(input.value.trim() || null); } },
      h('label', { class: 'field' }, h('span', null, label),
        h('input', { value: initial, ref: (el) => (input = el), autocomplete: 'off', spellcheck: 'false' })),
      h('div', { class: 'row end' },
        h('button', { type: 'button', class: 'btn', onclick: () => done(null) }, 'Cancel'),
        h('button', { type: 'submit', class: 'btn primary' }, 'OK'))),
    { onClose: () => resolve(null) });
    input.select();
  });
}

// ---------- widgets ----------
export function passwordInput({ value = '', placeholder = '', onInput, ref, autofocus, id, masked = true } = {}) {
  let input;
  const toggle = h('button', {
    type: 'button', class: 'icon-btn inset', title: 'Show / hide',
    onclick: () => {
      input.type = input.type === 'password' ? 'text' : 'password';
      clear(toggle).appendChild(icon(input.type === 'password' ? 'eye' : 'eyeOff'));
    },
  }, icon(masked ? 'eye' : 'eyeOff'));
  input = h('input', {
    type: masked ? 'password' : 'text', value, placeholder, id, autocomplete: 'new-password', spellcheck: 'false',
    autocapitalize: 'off', class: 'mono', autofocus,
    oninput: (e) => onInput?.(e.target.value),
    ref: (el) => ref?.(el),
  });
  return h('div', { class: 'pw-wrap' }, input, toggle);
}

export function strengthMeter() {
  const bar = h('div', { class: 'meter-fill' });
  const label = h('span', { class: 'meter-label' }, '');
  const el = h('div', { class: 'meter' }, h('div', { class: 'meter-track' }, bar), label);
  el.update = (pw) => {
    const s = strength(pw);
    bar.className = `meter-fill s${s.score}`;
    bar.style.width = pw ? `${Math.max(8, (s.score + 1) * 20)}%` : '0';
    label.textContent = pw ? `${s.label} · ~${s.bits} bits${s.issues.length ? ' · ' + s.issues[0] : ''}` : '';
  };
  return el;
}

export function footer() {
  return h('div', { class: 'credit' }, `MXPass v${VERSION} · Made by `, h('strong', null, 'Markmix Digital'));
}

export function put(el, ...kids) {
  el.append(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}

export function fmtDate(d, withTime = false) {
  if (!d) return '—';
  const dt = d instanceof Date ? d : new Date(d);
  return withTime
    ? dt.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
    : dt.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
export function hostOf(url) {
  try { return new URL(url).host; } catch { return ''; }
}

// ---------- icons for entries/groups (standard + custom) ----------
const customIconCache = new Map();
function sniffMime(b) {
  if (b[0] === 0x89 && b[1] === 0x50) return 'image/png';
  if (b[0] === 0xff && b[1] === 0xd8) return 'image/jpeg';
  if (b[0] === 0x47 && b[1] === 0x49) return 'image/gif';
  if (b[0] === 0x00 && b[1] === 0x00 && b[2] === 0x01) return 'image/x-icon';
  if (b[0] === 0x52 && b[1] === 0x49) return 'image/webp';
  return 'image/png'; // SVG is not accepted for custom icons (could carry script)
}
export function customIconUrl(db, uuid) {
  if (!uuid) return null;
  const id = uuid.id || String(uuid);
  const ic = db.meta.customIcons.get(id);
  if (!ic) return null;
  const key = `${id}:${ic.data.byteLength}`;
  if (!customIconCache.has(key)) {
    const bytes = new Uint8Array(ic.data);
    customIconCache.set(key, URL.createObjectURL(new Blob([bytes], { type: sniffMime(bytes) })));
  }
  return customIconCache.get(key);
}

export function glyph(path, size = 18) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  for (const [k, v] of Object.entries({ viewBox: '0 0 24 24', width: size, height: size, fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(k, v);
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', path);
  svg.appendChild(p);
  return svg;
}

/** Icon tile for an entry or group. */
export function itemIcon(db, item, { size = 34, big = false } = {}) {
  const el = h('span', { class: `avatar ${big ? 'big' : ''}` });
  const url = customIconUrl(db, item.customIcon);
  if (url) {
    el.classList.add('custom');
    el.appendChild(h('img', { src: url, alt: '', width: Math.round(size * 0.7), height: Math.round(size * 0.7) }));
  } else {
    el.appendChild(glyph(glyphFor(item.icon ?? 0), Math.round(size * 0.55)));
  }
  if (item.bgColor && /^#[0-9a-f]{6}$/i.test(item.bgColor)) el.style.background = item.bgColor;
  if (item.fgColor && /^#[0-9a-f]{6}$/i.test(item.fgColor)) el.style.color = item.fgColor;
  return el;
}

export function download(name, bytes, mime = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([bytes], { type: mime }));
  const a = h('a', { href: url, download: name });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function humanSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}
