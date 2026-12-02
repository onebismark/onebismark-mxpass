import './style.css';
import 'mxpass:site-css';
import { h, clear, icon, logo } from './ui/dom.js';
import {
  S, actions, toast, modal, closeModal, closeAllModals, confirmBox, passwordInput, strengthMeter, footer, put,
  clearClipboard, applyTheme, themeToggle, escapeTop, topModal, toggleTheme, SITE,
} from './ui/common.js';
import { renderVault, stopTimers } from './ui/vault.js';
import { createDatabase, openDatabase, saveDatabase, makeCredentials, generateKeyFile, KDF_PRESETS } from './core/vault.js';
import { isKdb, convertKdb } from './core/kdb.js';
import { strength } from './core/health.js';
import { generatePassphrase } from './core/generator.js';
import * as storage from './platform/storage.js';
import * as recent from './platform/recent.js';

const app = document.getElementById('app');
applyTheme();

// On lordbismark.me the site's own scripts don't run on this page (strict CSP), so MXPass
// does their small jobs here: the nav theme toggle, the mobile menu and the page-view count.
if (SITE) {
  document.querySelectorAll('[data-theme-toggle]').forEach((b) => b.addEventListener('click', toggleTheme));
  const nav = document.querySelector('.site-nav');
  const menuBtn = document.querySelector('[data-menu-toggle]');
  if (nav && menuBtn) {
    menuBtn.addEventListener('click', () => {
      const open = nav.dataset.open !== 'true';
      nav.dataset.open = String(open);
      menuBtn.setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && nav.dataset.open === 'true') { nav.dataset.open = 'false'; menuBtn.setAttribute('aria-expanded', 'false'); }
    });
  }
  // Privacy-friendly page view (path + referring site only; no cookies), same as the rest of the site.
  try {
    const ref = document.referrer ? new URL(document.referrer).hostname : '';
    const body = JSON.stringify({ path: location.pathname, ref: ref === location.hostname ? '' : ref });
    if (!(navigator.sendBeacon && navigator.sendBeacon('/api/hit', new Blob([body], { type: 'application/json' })))) {
      fetch('/api/hit', { method: 'POST', body, keepalive: true, headers: { 'Content-Type': 'application/json' } }).catch(() => {});
    }
  } catch { /* ignore */ }
}

// ---------- welcome ----------
async function renderWelcome() {
  S.screen = 'welcome';
  document.title = 'MXPass';
  const recentBox = h('div', { class: 'recent' });
  clear(app).appendChild(
    h('main', { class: 'welcome' },
      h('div', { class: 'welcome-top' }, themeToggle()),
      // eslint-disable-next-line no-undef
      __MX_SITE__ ? h('a', { class: 'back-link', href: '/tools' }, '← All tools') : null,
      h('div', { class: 'welcome-card' },
        logo(72),
        h('h1', null, 'MXPass'),
        h('p', { class: 'tagline' }, 'Private, offline password manager. Your vault never leaves your device.'),
        h('div', { class: 'welcome-actions' },
          h('button', { class: 'btn primary big', onclick: openFlow }, icon('open'), 'Open database'),
          h('button', { class: 'btn big', onclick: createFlow }, icon('plus'), 'Create new database')),
        recentBox,
        h('ul', { class: 'facts' },
          h('li', null, icon('shield', 16), 'KeePass KDBX & .kdb files, works with KeePass, KeePassXC and KeePassDX'),
          h('li', null, icon('key', 16), 'Argon2id key derivation + ChaCha20 / AES-256 encryption'),
          h('li', null, icon('lock', 16), 'No accounts, no cloud, no tracking, no network access')),
        storage.backend === 'download'
          ? h('p', { class: 'note' }, 'This browser can\'t save over files directly, so saving downloads a new copy of your .kdbx. Chrome, Edge or the desktop app can save in place.')
          : null),
      footer()));
  if (S.settings.rememberRecent && recent.supported) {
    const items = await recent.list();
    if (items.length && S.screen === 'welcome') {
      put(recentBox, h('div', { class: 'recent-head' }, 'Recent'),
        items.map((it) => h('div', { class: 'recent-item' },
          h('button', { class: 'recent-open', title: it.path || it.name, onclick: async () => {
            try {
              const f = await recent.open(it);
              if (f) renderUnlock({ name: f.name, data: f.data, handle: f.handle ?? f.path ?? null });
            } catch (e) {
              toast(`Can't open ${it.name}: ${e.message}`, 'error');
            }
          } }, icon('database', 16), h('span', { class: 'gname' }, it.name), it.path ? h('span', { class: 'muted small path' }, it.path) : null),
          h('button', { class: 'icon-btn small', title: 'Remove from list', onclick: async () => { await recent.remove(it); renderWelcome(); } }, icon('x', 14)))));
    }
  }
}

async function openFlow() {
  let file;
  try { file = await storage.openDatabaseFile(); } catch (e) { return toast(e.message, 'error'); }
  if (!file) return;
  renderUnlock({ name: file.name, data: file.data, handle: file.handle ?? file.path ?? null });
}

// ---------- unlock ----------
function renderUnlock({ name, data, handle, fromLock = false }) {
  S.screen = 'locked';
  const legacy = !fromLock && isKdb(data);
  let pwEl, keyFile = null, busy = false, readOnly = fromLock ? S.readOnly : false;
  const keyLabel = h('span', { class: 'muted small' }, 'No key file');
  const err = h('p', { class: 'error-text' });
  const btn = h('button', { type: 'submit', class: 'btn primary big wide' }, icon('unlock'), h('span', null, fromLock ? 'Unlock' : 'Open vault'));
  const submit = async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = true;
    err.textContent = '';
    btn.disabled = true;
    btn.lastChild.textContent = 'Unlocking…';
    try {
      const db = legacy
        ? await convertKdb(data, pwEl.value, keyFile, name.replace(/\.kdb$/i, ''))
        : await openDatabase(data, makeCredentials(pwEl.value, keyFile));
      pwEl.value = '';
      S.db = db;
      if (!fromLock) {
        S.readOnly = readOnly;
        S.convertedFrom = legacy ? name : null;
        S.fileName = legacy ? name.replace(/\.kdb$/i, '.kdbx') : name;
        S.handle = legacy ? null : handle;
        S.dirty = legacy;
        if (handle && !legacy && S.settings.rememberRecent) recent.add(handle, name);
      }
      S.lockedBlob = null;
      S.group = db.getDefaultGroup();
      S.filter = null;
      S.entry = null;
      S.editing = false;
      S.search = '';
      S.lastActivity = Date.now();
      renderVault(app);
      if (legacy) toast('KeePass 1.x database converted. Save it to create the .kdbx file', 'warn');
      else if (readOnly && !fromLock) toast('Opened read-only');
    } catch (ex) {
      const code = ex?.code || '';
      err.textContent = code === 'InvalidKey' ? 'Wrong master password or key file.' : `Could not open: ${ex.message || ex}`;
      btn.disabled = false;
      btn.lastChild.textContent = fromLock ? 'Unlock' : 'Open vault';
      pwEl.select();
    } finally {
      busy = false;
    }
  };
  clear(app).appendChild(
    h('main', { class: 'welcome' },
      h('div', { class: 'welcome-top' }, themeToggle()),
      h('form', { class: 'welcome-card unlock', onsubmit: submit },
        logo(56),
        h('h1', { class: 'small-h' }, fromLock ? 'Vault locked' : 'Unlock database'),
        h('p', { class: 'file-pill' }, icon('folder', 15), name),
        legacy ? h('p', { class: 'note' }, 'This is a KeePass 1.x (.kdb) file. MXPass opens it and saves it as a new KDBX 4 file. Your original file isn\'t changed.') : null,
        h('label', { class: 'field' }, h('span', null, 'Master password'),
          passwordInput({ ref: (el) => (pwEl = el), autofocus: true, placeholder: 'Enter master password' })),
        h('div', { class: 'row between keyrow' },
          keyLabel,
          h('button', {
            type: 'button', class: 'btn small',
            onclick: async () => {
              const f = await storage.openKeyFile();
              if (f) { keyFile = new Uint8Array(f.data); keyLabel.textContent = `Key file: ${f.name}`; }
            },
          }, icon('key', 15), 'Key file…')),
        fromLock || legacy ? null : h('label', { class: 'check small' }, h('input', { type: 'checkbox', onchange: (e) => (readOnly = e.target.checked) }), 'Open read-only (no changes can be saved)'),
        err,
        btn,
        h('button', {
          type: 'button', class: 'btn ghost wide',
          onclick: async () => {
            if (fromLock && S.dirty && !(await confirmBox('Discard unsaved changes?', 'This vault has changes that were not saved to the file. Closing will lose them.', 'Discard', true))) return;
            closeVault();
          },
        }, fromLock ? 'Close vault' : 'Back')),
      footer()));
  setTimeout(() => pwEl?.focus(), 30);
}

// ---------- create ----------
function createFlow() {
  let name = 'My Vault', pw = '', pw2 = '', keyMode = 'none', keyFile = null, preset = 'standard';
  const meter = strengthMeter();
  const err = h('p', { class: 'error-text' });
  const keyInfo = h('span', { class: 'muted small' });
  let formEl;
  const submit = async (e) => {
    e.preventDefault();
    err.textContent = '';
    if (pw !== pw2) return (err.textContent = 'Passwords do not match.');
    if (!pw && keyMode === 'none') return (err.textContent = 'Set a master password, a key file, or both.');
    if (pw && strength(pw).score < 2 && !(await confirmBox('Weak master password', 'This master password is easy to guess. Use it anyway?', 'Use anyway', true))) return;
    try {
      if (keyMode === 'generate') {
        keyFile = await generateKeyFile();
        toast('Save your key file somewhere safe. Without it the vault cannot be opened.', 'warn');
        const kh = await storage.saveAs(`${name.replace(/[^\w\- ]/g, '') || 'vault'}.keyx`, keyFile, 'key');
        if (!kh) return (err.textContent = 'Key file was not saved, so the vault was not created.');
      }
      if (keyMode === 'existing' && !keyFile) return (err.textContent = 'Choose a key file first.');
      const db = createDatabase(name.trim() || 'My Vault', makeCredentials(pw, keyMode === 'none' ? null : keyFile), preset);
      closeModal();
      toast('Encrypting vault…');
      const blob = await saveDatabase(db);
      const fname = `${name.replace(/[^\w\- ]/g, '') || 'vault'}.kdbx`;
      const handle = await storage.saveAs(fname, blob, 'kdbx');
      Object.assign(S, {
        db, fileName: storage.handleName(handle, fname), handle: handle && !handle.download ? handle : null, dirty: !handle,
        readOnly: false, convertedFrom: null, group: db.getDefaultGroup(), filter: null, entry: null, search: '', lastActivity: Date.now(),
      });
      if (S.handle && S.settings.rememberRecent) recent.add(S.handle, S.fileName);
      renderVault(app);
      toast(handle ? 'Vault created and saved' : 'Vault created. Remember to save it', handle ? 'ok' : 'warn');
    } catch (ex) {
      err.textContent = ex.message || String(ex);
    }
  };
  const fillGenerated = (g) => {
    pw = pw2 = g;
    formEl.querySelectorAll('.pw-wrap input').forEach((i) => { i.value = g; i.type = 'text'; });
    meter.update(g);
    toast('Generated. Write it down or store it safely before continuing', 'warn');
  };
  modal('Create new database', formEl = h('form', { onsubmit: submit, class: 'stack' },
    h('label', { class: 'field' }, h('span', null, 'Database name'),
      h('input', { value: name, oninput: (e) => (name = e.target.value), autocomplete: 'off' })),
    h('label', { class: 'field' }, h('span', null, 'Master password'),
      passwordInput({ placeholder: 'Long and unique: a passphrase works well', onInput: (v) => { pw = v; meter.update(v); } })),
    meter,
    h('label', { class: 'field' }, h('span', null, 'Confirm master password'),
      passwordInput({ onInput: (v) => (pw2 = v) })),
    h('div', { class: 'row gap' },
      h('button', { type: 'button', class: 'btn small', onclick: () => fillGenerated(generatePassphrase({ words: 6, case: 'title', addNumber: true })) }, icon('dice', 15), 'Suggest a passphrase')),
    h('label', { class: 'field' }, h('span', null, 'Key file (optional second factor)'),
      h('select', { onchange: async (e) => {
        keyMode = e.target.value;
        keyInfo.textContent = '';
        if (keyMode === 'existing') {
          const f = await storage.openKeyFile();
          if (f) { keyFile = new Uint8Array(f.data); keyInfo.textContent = `Using ${f.name}`; }
          else { e.target.value = keyMode = 'none'; }
        }
        if (keyMode === 'generate') keyInfo.textContent = 'A new .keyx file will be created. You\'ll be asked where to save it.';
      } },
      h('option', { value: 'none' }, 'None (password only)'),
      h('option', { value: 'generate' }, 'Generate a new key file'),
      h('option', { value: 'existing' }, 'Use an existing file…'))),
    keyInfo,
    h('label', { class: 'field' }, h('span', null, 'Encryption strength'),
      h('select', { onchange: (e) => (preset = e.target.value) },
        Object.entries(KDF_PRESETS).map(([k, v]) => h('option', { value: k }, v.label)))),
    err,
    h('div', { class: 'row end' },
      h('button', { type: 'button', class: 'btn', onclick: closeModal }, 'Cancel'),
      h('button', { type: 'submit', class: 'btn primary' }, 'Create & save'))));
}

// ---------- save / lock / close ----------
let autoSaveTimer = null;
function canAutoSave() {
  return S.settings.autoSave && !S.readOnly && S.handle && !S.handle.download;
}
function markDirty() {
  if (S.readOnly) return;
  S.dirty = true;
  actions.updateHeader?.();
  if (canAutoSave()) {
    clearTimeout(autoSaveTimer);
    autoSaveTimer = setTimeout(() => { if (S.db && S.dirty) save(false, true); }, 400);
  }
}

async function save(as = false, quiet = false) {
  if (!S.db) return false;
  if (S.readOnly && !as) { toast('Opened read-only. Use "Save a copy as…" instead', 'warn'); return false; }
  try {
    const blob = await saveDatabase(S.db);
    let handle;
    if (as || !S.handle) handle = await storage.saveAs(S.fileName || 'vault.kdbx', blob, 'kdbx');
    else handle = await storage.saveToHandle(S.handle, S.fileName, blob);
    if (!handle) return false;
    if (S.readOnly) { toast('Copy saved', 'ok'); return true; }
    if (!handle.download) {
      S.handle = handle;
      S.fileName = storage.handleName(handle, S.fileName);
      if (S.settings.rememberRecent) recent.add(handle, S.fileName);
    }
    S.dirty = false;
    S.convertedFrom = null;
    actions.updateHeader?.();
    if (!quiet) toast(handle.download ? 'Downloaded encrypted copy' : 'Saved', 'ok');
    return true;
  } catch (e) {
    toast(`Save failed: ${e.message}`, 'error');
    return false;
  }
}

async function lock() {
  if (!S.db) return;
  stopTimers();
  closeAllModals();
  document.querySelector('.menu')?.remove();
  clearClipboard();
  if (autoSaveTimer && S.dirty && canAutoSave()) { clearTimeout(autoSaveTimer); await save(false, true); }
  try {
    S.lockedBlob = await saveDatabase(S.db); // encrypted with the current master key
  } catch (e) {
    toast(`Lock failed: ${e.message}`, 'error');
    return;
  }
  S.db = null; S.entry = null; S.group = null; S.editing = false;
  renderUnlock({ name: S.fileName, data: S.lockedBlob, handle: S.handle, fromLock: true });
}

function closeVault() {
  stopTimers();
  clearClipboard();
  closeAllModals();
  Object.assign(S, { db: null, fileName: '', handle: null, dirty: false, readOnly: false, convertedFrom: null, lockedBlob: null, group: null, filter: null, entry: null, editing: false, search: '' });
  renderWelcome();
}

Object.assign(actions, { save, lock, closeVault, markDirty, canAutoSave });

// ---------- global security behaviour ----------
for (const ev of ['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel']) {
  window.addEventListener(ev, () => (S.lastActivity = Date.now()), { passive: true });
}
setInterval(() => {
  const m = S.settings.autoLockMin;
  if (S.db && m > 0 && Date.now() - S.lastActivity > m * 60000) lock();
}, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden && S.db && S.settings.lockOnHide) lock();
});
window.addEventListener('keydown', (e) => {
  const mod = e.ctrlKey || e.metaKey;
  if (e.key === 'Escape') {
    const menu = document.querySelector('.menu');
    if (menu) { menu.remove(); return; }
    if (escapeTop()) return;
  }
  if (!mod || !S.db) return;
  const k = e.key.toLowerCase();
  if (k === 's') { e.preventDefault(); save(e.shiftKey); }
  else if (k === 'l') { e.preventDefault(); lock(); }
  else if (k === 'f') { e.preventDefault(); actions.focusSearch?.(); }
  else if (k === 'n' && !topModal()) { e.preventDefault(); actions.addEntry?.(); }
});
window.addEventListener('beforeunload', (e) => {
  if (S.dirty && !S.readOnly) { e.preventDefault(); e.returnValue = ''; }
});
// Block drag-and-drop navigation; allow dropping a .kdbx/.kdb on the welcome screen.
window.addEventListener('dragover', (e) => { if (e.dataTransfer?.types?.includes('Files')) e.preventDefault(); });
window.addEventListener('drop', async (e) => {
  if (!e.dataTransfer?.files?.length) return;
  e.preventDefault();
  if (S.screen !== 'welcome') return;
  const f = e.dataTransfer.files[0];
  renderUnlock({ name: f.name, data: await f.arrayBuffer(), handle: null });
});

// Offline support for the hosted web app (no-op in desktop builds).
/* global __MX_SW__, __MX_SITE__ */
if ('serviceWorker' in navigator && location.protocol === 'https:' && !storage.isDesktop) {
  navigator.serviceWorker.register(__MX_SW__.url, { scope: __MX_SW__.scope }).catch(() => {});
}

renderWelcome();
