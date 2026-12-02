import './style.css';
import { h, clear, icon, logo } from './ui/dom.js';
import {
  createDatabase, openDatabase, saveDatabase, makeCredentials, generateKeyFile, changeMasterKey,
  getField, setField, isProtected, customFieldNames, recycleBin, isInRecycleBin, KDF_PRESETS,
} from './core/vault.js';
import { parseOtp, entryOtp, toOtpUri, totpAt, secondsLeft } from './core/totp.js';
import { generatePassword, poolEntropyBits } from './core/generator.js';
import { strength, auditVault } from './core/health.js';
import * as storage from './platform/storage.js';

const VERSION = '1.0.0';
const app = document.getElementById('app');

// ---------- settings (non-secret, stored locally) ----------
const DEFAULT_SETTINGS = { autoLockMin: 5, clipboardSec: 20, lockOnHide: false, autoSave: true };
function loadSettings() {
  try { return { ...DEFAULT_SETTINGS, ...JSON.parse(localStorage.getItem('mxpass.settings') || '{}') }; }
  catch { return { ...DEFAULT_SETTINGS }; }
}
function storeSettings() {
  try { localStorage.setItem('mxpass.settings', JSON.stringify(S.settings)); } catch { /* storage unavailable */ }
}

// ---------- state ----------
const S = {
  db: null,
  fileName: '',
  handle: null,
  dirty: false,
  lockedBlob: null, // encrypted snapshot while locked (never plaintext)
  group: null,
  entry: null,
  editing: false,
  search: '',
  settings: loadSettings(),
  lastActivity: Date.now(),
};

// ---------- toasts ----------
const toastBox = h('div', { class: 'toasts', 'aria-live': 'polite' });
document.body.appendChild(toastBox);
function toast(msg, kind = 'info') {
  for (const old of toastBox.children) if (old.textContent === msg) old.remove();
  while (toastBox.children.length >= 3) toastBox.firstChild.remove();
  const t = h('div', { class: `toast ${kind}` }, msg);
  toastBox.appendChild(t);
  setTimeout(() => t.classList.add('out'), 2600);
  setTimeout(() => t.remove(), 3000);
}

// ---------- clipboard with auto-clear ----------
let clipTimer = null;
async function copy(text, label) {
  if (!text) return toast(`${label} is empty`, 'warn');
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    return toast('Clipboard is not available here', 'error');
  }
  const secs = S.settings.clipboardSec;
  toast(secs ? `${label} copied. Clears in ${secs}s` : `${label} copied`);
  clearTimeout(clipTimer);
  if (secs) clipTimer = setTimeout(clearClipboard, secs * 1000);
}
function clearClipboard() {
  clearTimeout(clipTimer);
  clipTimer = null;
  navigator.clipboard?.writeText('').catch(() => {});
}

// ---------- modal ----------
let modalEl = null;
function closeModal() {
  modalEl?.remove();
  modalEl = null;
}
function modal(title, body, { wide = false, onClose } = {}) {
  closeModal();
  const close = () => { closeModal(); onClose?.(); };
  modalEl = h('div', { class: 'overlay', onmousedown: (e) => { if (e.target === modalEl) close(); } },
    h('div', { class: `modal ${wide ? 'wide' : ''}`, role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
      h('div', { class: 'modal-head' },
        h('h2', null, title),
        h('button', { class: 'icon-btn', title: 'Close', onclick: close }, icon('x'))),
      body));
  document.body.appendChild(modalEl);
  modalEl.querySelector('input,select,textarea,button.primary')?.focus();
  return close;
}
function confirmBox(title, message, okLabel = 'Confirm', danger = false) {
  return new Promise((resolve) => {
    const done = (v) => { closeModal(); resolve(v); };
    modal(title, h('div', null,
      h('p', { class: 'muted' }, message),
      h('div', { class: 'row end' },
        h('button', { class: 'btn', onclick: () => done(false) }, 'Cancel'),
        h('button', { class: `btn ${danger ? 'danger' : 'primary'}`, onclick: () => done(true) }, okLabel))),
    { onClose: () => resolve(false) });
  });
}
function promptBox(title, label, initial = '') {
  return new Promise((resolve) => {
    let input;
    const done = (v) => { closeModal(); resolve(v); };
    modal(title, h('form', { onsubmit: (e) => { e.preventDefault(); done(input.value.trim() || null); } },
      h('label', { class: 'field' }, h('span', null, label),
        h('input', { value: initial, ref: (el) => (input = el), autocomplete: 'off', spellcheck: 'false' })),
      h('div', { class: 'row end' },
        h('button', { type: 'button', class: 'btn', onclick: () => done(null) }, 'Cancel'),
        h('button', { type: 'submit', class: 'btn primary' }, 'OK'))),
    { onClose: () => resolve(null) });
    input.select();
  });
}

// ---------- shared widgets ----------
function passwordInput({ value = '', placeholder = '', onInput, ref, autofocus, id } = {}) {
  let input;
  const toggle = h('button', {
    type: 'button', class: 'icon-btn inset', title: 'Show / hide',
    onclick: () => {
      input.type = input.type === 'password' ? 'text' : 'password';
      clear(toggle).appendChild(icon(input.type === 'password' ? 'eye' : 'eyeOff'));
    },
  }, icon('eye'));
  input = h('input', {
    type: 'password', value, placeholder, id, autocomplete: 'new-password', spellcheck: 'false',
    autocapitalize: 'off', class: 'mono', autofocus,
    oninput: (e) => onInput?.(e.target.value),
    ref: (el) => ref?.(el),
  });
  return h('div', { class: 'pw-wrap' }, input, toggle);
}

function strengthMeter() {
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

function footer() {
  return h('div', { class: 'credit' }, `MXPass v${VERSION} · Made by `, h('strong', null, 'Markmix Digital'));
}

// ---------- screens ----------
function renderWelcome() {
  S.screen = 'welcome';
  clear(app).appendChild(
    h('main', { class: 'welcome' },
      h('div', { class: 'welcome-card' },
        logo(72),
        h('h1', null, 'MXPass'),
        h('p', { class: 'tagline' }, 'Private, offline password manager. Your vault never leaves your device.'),
        h('div', { class: 'welcome-actions' },
          h('button', { class: 'btn primary big', onclick: openFlow }, icon('open'), 'Open database'),
          h('button', { class: 'btn big', onclick: createFlow }, icon('plus'), 'Create new database')),
        h('ul', { class: 'facts' },
          h('li', null, icon('shield', 16), 'KeePass KDBX 4 format, works with KeePass, KeePassXC and KeePassDX'),
          h('li', null, icon('key', 16), 'Argon2id key derivation + ChaCha20 encryption'),
          h('li', null, icon('lock', 16), 'No accounts, no cloud, no tracking, no network access')),
        storage.backend === 'download'
          ? h('p', { class: 'note' }, 'This browser can\'t save over files directly, so saving downloads a new copy of your .kdbx. Chrome, Edge or the desktop app can save in place.')
          : null),
      footer()));
}

async function openFlow() {
  let file;
  try { file = await storage.openDatabaseFile(); } catch (e) { return toast(e.message, 'error'); }
  if (!file) return;
  renderUnlock({ name: file.name, data: file.data, handle: file.handle ?? file.path ?? null });
}

function renderUnlock({ name, data, handle, fromLock = false }) {
  S.screen = 'locked';
  let pwEl, keyFile = null, busy = false;
  const keyLabel = h('span', { class: 'muted small' }, 'No key file');
  const err = h('p', { class: 'error-text' });
  const btn = h('button', { type: 'submit', class: 'btn primary big wide' }, icon('unlock'), fromLock ? 'Unlock' : 'Open vault');
  const submit = async (e) => {
    e.preventDefault();
    if (busy) return;
    busy = true;
    err.textContent = '';
    btn.disabled = true;
    btn.lastChild.textContent = 'Unlocking…';
    try {
      const db = await openDatabase(data, makeCredentials(pwEl.value, keyFile));
      pwEl.value = '';
      S.db = db;
      S.fileName = name;
      S.handle = handle;
      if (!fromLock) S.dirty = false;
      S.lockedBlob = null;
      S.group = db.getDefaultGroup();
      S.entry = null;
      S.editing = false;
      S.search = '';
      S.lastActivity = Date.now();
      renderVault();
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
      h('form', { class: 'welcome-card unlock', onsubmit: submit },
        logo(56),
        h('h1', { class: 'small-h' }, fromLock ? 'Vault locked' : 'Unlock database'),
        h('p', { class: 'file-pill' }, icon('folder', 15), name),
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

function createFlow() {
  let name = 'My Vault', pw = '', pw2 = '', keyMode = 'none', keyFile = null, preset = 'standard';
  const meter = strengthMeter();
  const err = h('p', { class: 'error-text' });
  const keyInfo = h('span', { class: 'muted small' });
  const submit = async (e) => {
    e.preventDefault();
    err.textContent = '';
    if (pw !== pw2) return (err.textContent = 'Passwords do not match.');
    if (!pw && keyMode === 'none') return (err.textContent = 'Set a master password, a key file, or both.');
    if (pw && strength(pw).score < 2 && !(await confirmBox('Weak master password', 'This master password is easy to guess. Use it anyway?', 'Use anyway', true))) return createFlow();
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
      S.db = db;
      S.fileName = storage.handleName(handle, fname);
      S.handle = handle && !handle.download ? handle : null;
      S.dirty = !handle;
      S.group = db.getDefaultGroup();
      S.entry = null;
      S.search = '';
      S.lastActivity = Date.now();
      renderVault();
      toast(handle ? 'Vault created and saved' : 'Vault created. Remember to save it', handle ? 'ok' : 'warn');
    } catch (ex) {
      err.textContent = ex.message || String(ex);
    }
  };
  modal('Create new database', h('form', { onsubmit: submit, class: 'stack' },
    h('label', { class: 'field' }, h('span', null, 'Database name'),
      h('input', { value: name, oninput: (e) => (name = e.target.value), autocomplete: 'off' })),
    h('label', { class: 'field' }, h('span', null, 'Master password'),
      passwordInput({ placeholder: 'Long and unique: a passphrase works well', onInput: (v) => { pw = v; meter.update(v); } })),
    meter,
    h('label', { class: 'field' }, h('span', null, 'Confirm master password'),
      passwordInput({ onInput: (v) => (pw2 = v) })),
    h('div', { class: 'row gap' },
      h('button', { type: 'button', class: 'btn small', onclick: () => {
        const g = generatePassword({ length: 24 });
        pw = pw2 = g;
        modalEl.querySelectorAll('.pw-wrap input').forEach((i) => { i.value = g; i.type = 'text'; });
        meter.update(g);
        toast('Generated. Write it down or store it safely before continuing', 'warn');
      } }, icon('dice', 15), 'Generate strong password')),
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

// ---------- vault ----------
let totpTimer = null;

let autoSaveTimer = null;
function canAutoSave() {
  return S.settings.autoSave && S.handle && !S.handle.download;
}
function markDirty() {
  S.dirty = true;
  updateSaveBtn();
  if (canAutoSave()) {
    clearTimeout(autoSaveTimer);
    autoSaveTimer = setTimeout(() => { if (S.db && S.dirty) save(false, true); }, 400);
  }
}

let saveBtnEl = null, titleEl = null;
function updateSaveBtn() {
  if (!saveBtnEl) return;
  saveBtnEl.classList.toggle('dirty', S.dirty);
  saveBtnEl.title = S.dirty ? 'Save changes (Ctrl+S)' : 'All changes saved';
  if (titleEl) titleEl.textContent = `${S.dirty ? '● ' : ''}${S.fileName}`;
  document.title = `${S.dirty ? '* ' : ''}${S.fileName} · MXPass`;
}

async function save(as = false, quiet = false) {
  if (!S.db) return;
  try {
    const blob = await saveDatabase(S.db);
    let handle;
    if (as || !S.handle) handle = await storage.saveAs(S.fileName || 'vault.kdbx', blob, 'kdbx');
    else handle = await storage.saveToHandle(S.handle, S.fileName, blob);
    if (!handle) return false;
    if (!handle.download) {
      S.handle = handle;
      S.fileName = storage.handleName(handle, S.fileName);
    }
    S.dirty = false;
    updateSaveBtn();
    if (!quiet) toast(handle.download ? 'Downloaded encrypted copy' : 'Saved', 'ok');
    return true;
  } catch (e) {
    toast(`Save failed: ${e.message}`, 'error');
    return false;
  }
}

async function lock() {
  if (!S.db) return;
  clearInterval(totpTimer);
  closeModal();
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
  clearInterval(totpTimer);
  clearClipboard();
  Object.assign(S, { db: null, fileName: '', handle: null, dirty: false, lockedBlob: null, group: null, entry: null, editing: false, search: '' });
  document.title = 'MXPass';
  renderWelcome();
}

function renderVault() {
  S.screen = 'vault';
  clearInterval(totpTimer);
  const db = S.db;
  const searchInput = h('input', {
    class: 'search', type: 'search', placeholder: 'Search all entries (Ctrl+F)', value: S.search,
    autocomplete: 'off', spellcheck: 'false',
    oninput: (e) => { S.search = e.target.value; renderList(); },
  });
  titleEl = h('span', { class: 'db-title' });
  saveBtnEl = h('button', { class: 'icon-btn save-btn', onclick: () => save() }, icon('save'));
  const top = h('header', { class: 'topbar' },
    h('div', { class: 'brand' }, logo(26), titleEl),
    h('div', { class: 'search-wrap' }, icon('search', 16), searchInput),
    h('div', { class: 'top-actions' },
      saveBtnEl,
      h('button', { class: 'icon-btn', title: 'Password generator', onclick: () => generatorModal() }, icon('dice')),
      h('button', { class: 'icon-btn', title: 'Password health', onclick: healthModal }, icon('shield')),
      h('button', { class: 'icon-btn', title: 'Settings', onclick: settingsModal }, icon('gear')),
      h('button', { class: 'icon-btn', title: 'Lock (Ctrl+L)', onclick: lock }, icon('lock')),
      menuButton()));
  const sidebar = h('aside', { class: 'sidebar' });
  const list = h('section', { class: 'list' });
  const detail = h('section', { class: 'detail' });
  clear(app).appendChild(h('div', { class: 'vault' }, top, h('div', { class: 'panes' }, sidebar, list, detail)));
  updateSaveBtn();

  function renderTree() {
    clear(sidebar);
    const bin = recycleBin(db);
    const node = (g, depth) => {
      if (g === bin) return null;
      const count = g.entries.length;
      return [
        h('button', {
          class: `group ${S.group === g && !S.search ? 'active' : ''}`,
          style: null,
          dataset: { depth: String(Math.min(depth, 6)) },
          onclick: () => { S.group = g; S.entry = null; S.editing = false; S.search = ''; searchInput.value = ''; renderAll(); },
        }, icon('folder', 16), h('span', { class: 'gname' }, g.name || '(unnamed)'), count ? h('span', { class: 'count' }, count) : null),
        ...g.groups.map((c) => node(c, depth + 1)),
      ];
    };
    put(sidebar, 
      h('div', { class: 'side-head' },
        h('span', null, 'Groups'),
        h('div', null,
          h('button', { class: 'icon-btn small', title: 'New group', onclick: addGroup }, icon('plus', 16)),
          h('button', { class: 'icon-btn small', title: 'Rename group', onclick: renameGroup }, icon('edit', 16)),
          h('button', { class: 'icon-btn small', title: 'Delete group', onclick: deleteGroup }, icon('trash', 16)))),
      h('nav', { class: 'tree' }, node(db.getDefaultGroup(), 0)),
      bin ? h('button', {
        class: `group bin ${S.group === bin && !S.search ? 'active' : ''}`,
        onclick: () => { S.group = bin; S.entry = null; S.search = ''; searchInput.value = ''; renderAll(); },
      }, icon('trash', 16), h('span', { class: 'gname' }, 'Recycle Bin'), bin.entries.length ? h('span', { class: 'count' }, bin.entries.length) : null) : null,
    );
  }

  function visibleEntries() {
    const q = S.search.trim().toLowerCase();
    if (!q) return [...S.group.entries];
    const out = [];
    for (const e of db.getDefaultGroup().allEntries()) {
      if (isInRecycleBin(db, e)) continue;
      const hay = [getField(e, 'Title'), getField(e, 'UserName'), getField(e, 'URL'), getField(e, 'Notes'), e.tags.join(' ')].join('\n').toLowerCase();
      if (hay.includes(q)) out.push(e);
    }
    return out;
  }

  function renderList() {
    clear(list);
    const entries = visibleEntries().sort((a, b) => getField(a, 'Title').localeCompare(getField(b, 'Title')));
    const inBin = S.group === recycleBin(db) && !S.search;
    put(list, h('div', { class: 'list-head' },
      h('span', null, S.search ? `Results (${entries.length})` : `${S.group.name || ''} (${entries.length})`),
      inBin
        ? (entries.length || S.group.groups.length ? h('button', { class: 'btn small danger', onclick: emptyBin }, 'Empty bin') : null)
        : h('button', { class: 'btn small primary', onclick: addEntry, title: 'New entry (Ctrl+N)' }, icon('plus', 15), 'New')));
    if (!entries.length) {
      put(list, h('div', { class: 'empty' }, S.search ? 'No matches.' : inBin ? 'Recycle bin is empty.' : 'No entries yet. Click New to add one.'));
      return;
    }
    const ul = h('div', { class: 'entries', role: 'listbox' });
    for (const e of entries) {
      const title = getField(e, 'Title') || '(untitled)';
      ul.append(h('button', {
        class: `entry ${S.entry === e ? 'active' : ''}`, role: 'option',
        onclick: () => { S.entry = e; S.editing = false; renderList(); renderDetail(); },
        ondblclick: () => copy(getField(e, 'Password'), 'Password'),
      },
      h('span', { class: 'avatar' }, title.trim()[0]?.toUpperCase() || '•'),
      h('span', { class: 'entry-text' },
        h('span', { class: 'entry-title' }, title),
        h('span', { class: 'entry-sub' }, getField(e, 'UserName') || hostOf(getField(e, 'URL')) || '')),
      entryOtp(e) ? h('span', { class: 'badge', title: 'Has 2FA code' }, '2FA') : null));
    }
    put(list, ul);
  }

  function renderDetail() {
    clearInterval(totpTimer);
    clear(detail);
    const e = S.entry;
    if (!e) {
      put(detail, h('div', { class: 'empty detail-empty' }, logo(56), h('p', null, 'Select an entry to view it'), h('p', { class: 'muted small' }, 'Shortcuts: Ctrl+N new · Ctrl+S save · Ctrl+L lock · Ctrl+F search')));
      return;
    }
    if (S.editing) return renderEditor(e);
    const inBin = isInRecycleBin(db, e);
    const row = (label, value, opts = {}) => {
      if (!value && !opts.always) return null;
      const valEl = h('span', { class: `val ${opts.mono ? 'mono' : ''} ${opts.secret ? 'masked' : ''}` }, opts.secret ? '••••••••••••' : value);
      let shown = false;
      return h('div', { class: 'kv' },
        h('span', { class: 'k' }, label),
        valEl,
        h('span', { class: 'kv-actions' },
          opts.secret ? h('button', { class: 'icon-btn small', title: 'Show / hide', onclick: (ev) => {
            shown = !shown;
            valEl.textContent = shown ? value : '••••••••••••';
            valEl.classList.toggle('masked', !shown);
            clear(ev.currentTarget).appendChild(icon(shown ? 'eyeOff' : 'eye', 16));
          } }, icon('eye', 16)) : null,
          opts.link ? h('button', { class: 'icon-btn small', title: 'Open link', onclick: () => storage.openExternal(value) }, icon('link', 16)) : null,
          opts.copy !== false ? h('button', { class: 'icon-btn small', title: 'Copy', onclick: () => copy(value, label) }, icon('copy', 16)) : null));
    };
    const pw = getField(e, 'Password');
    const s = strength(pw);
    const otp = entryOtp(e);
    const otpCode = h('span', { class: 'val mono otp-code' }, '······');
    const otpRing = h('span', { class: 'otp-time' });
    const url = getField(e, 'URL');
    put(detail, 
      h('div', { class: 'detail-head' },
        h('span', { class: 'avatar big' }, (getField(e, 'Title') || '•').trim()[0]?.toUpperCase() || '•'),
        h('div', { class: 'detail-title' },
          h('h2', null, getField(e, 'Title') || '(untitled)'),
          h('span', { class: 'muted small' }, e.parentGroup?.name || '')),
        h('div', { class: 'detail-actions' },
          inBin
            ? h('button', { class: 'btn small', onclick: () => restoreEntry(e) }, 'Restore')
            : h('button', { class: 'btn small', onclick: () => { S.editing = true; renderDetail(); } }, icon('edit', 15), 'Edit'),
          h('button', { class: 'icon-btn', title: inBin ? 'Delete permanently' : 'Move to recycle bin', onclick: () => deleteEntry(e) }, icon('trash')))),
      h('div', { class: 'card' },
        row('Username', getField(e, 'UserName')),
        row('Password', pw, { secret: true, mono: true, always: true }),
        pw ? h('div', { class: 'kv' }, h('span', { class: 'k' }, ''), h('span', { class: `strength-chip s${s.score}` }, s.label)) : null,
        otp ? h('div', { class: 'kv' },
          h('span', { class: 'k' }, '2FA code'),
          otpCode, h('span', { class: 'kv-actions' }, otpRing,
            h('button', { class: 'icon-btn small', title: 'Copy code', onclick: async () => copy(await totpAt(otp), '2FA code') }, icon('copy', 16)))) : null,
        row('Website', url, { link: /^https?:\/\//i.test(url) }),
        ...customFieldNames(e).map((k) => row(k, getField(e, k), { secret: isProtected(e, k), mono: isProtected(e, k) })),
        e.tags.length ? h('div', { class: 'kv' }, h('span', { class: 'k' }, 'Tags'), h('span', { class: 'val tags' }, e.tags.map((t) => h('span', { class: 'tag' }, t)))) : null),
      getField(e, 'Notes') ? h('div', { class: 'card notes' }, h('span', { class: 'k' }, 'Notes'), h('pre', { class: 'notes-text' }, getField(e, 'Notes'))) : null,
      h('p', { class: 'muted small meta' },
        `Created ${fmtDate(e.times.creationTime)} · Modified ${fmtDate(e.times.lastModTime)}${e.history.length ? ` · ${e.history.length} previous version${e.history.length > 1 ? 's' : ''}` : ''}`));
    if (otp) {
      const tick = async () => {
        try {
          otpCode.textContent = (await totpAt(otp)).replace(/(\d{3})(?=\d)/g, '$1 ');
          const left = secondsLeft(otp);
          otpRing.textContent = `${left}s`;
          otpRing.classList.toggle('low', left <= 5);
        } catch { otpCode.textContent = 'invalid secret'; }
      };
      tick();
      totpTimer = setInterval(tick, 1000);
    }
  }

  function renderEditor(e) {
    const isNew = !getField(e, 'Title') && !getField(e, 'Password') && e.history.length === 0 && e._mxNew;
    const f = {
      Title: getField(e, 'Title'), UserName: getField(e, 'UserName'), Password: getField(e, 'Password'),
      URL: getField(e, 'URL'), Notes: getField(e, 'Notes'), otp: '', tags: e.tags.join(', '),
    };
    const existingOtp = entryOtp(e);
    f.otp = getField(e, 'otp') || (existingOtp ? toOtpUri(existingOtp, f.Title || 'MXPass') : '');
    const custom = customFieldNames(e).map((k) => ({ k, v: getField(e, k), p: isProtected(e, k) }));
    const meter = strengthMeter();
    const err = h('p', { class: 'error-text' });
    let pwInputEl;
    const groups = [];
    const bin = recycleBin(db);
    const walk = (g, d) => { if (g === bin) return; groups.push([g, d]); g.groups.forEach((c) => walk(c, d + 1)); };
    walk(db.getDefaultGroup(), 0);
    let targetGroup = e.parentGroup;
    const customBox = h('div', { class: 'stack' });
    const renderCustom = () => {
      clear(customBox);
      custom.forEach((c, i) => customBox.append(h('div', { class: 'custom-row' },
        h('input', { value: c.k, placeholder: 'Field name', oninput: (ev) => (c.k = ev.target.value) }),
        h('input', { value: c.v, placeholder: 'Value', class: c.p ? 'mono' : '', type: c.p ? 'password' : 'text', autocomplete: 'off', oninput: (ev) => (c.v = ev.target.value) }),
        h('label', { class: 'check small', title: 'Protect (hide and encrypt in memory)' }, h('input', { type: 'checkbox', checked: c.p, onchange: (ev) => { c.p = ev.target.checked; renderCustom(); } }), 'Hidden'),
        h('button', { type: 'button', class: 'icon-btn small', title: 'Remove field', onclick: () => { custom.splice(i, 1); renderCustom(); } }, icon('x', 16)))));
    };
    renderCustom();
    const submit = (ev) => {
      ev.preventDefault();
      err.textContent = '';
      if (f.otp.trim()) {
        try { parseOtp(f.otp); } catch (x) { return (err.textContent = `2FA: ${x.message}`); }
      }
      const names = custom.map((c) => c.k.trim()).filter(Boolean);
      if (new Set(names).size !== names.length) return (err.textContent = 'Custom field names must be unique.');
      if (names.some((n) => ['Title', 'UserName', 'Password', 'URL', 'Notes', 'otp'].includes(n))) return (err.textContent = 'That custom field name is reserved.');
      if (!e._mxNew) e.pushHistory();
      for (const k of ['Title', 'UserName', 'Password', 'URL', 'Notes']) setField(e, k, f[k]);
      if (f.otp.trim()) {
        const cfg = parseOtp(f.otp);
        setField(e, 'otp', f.otp.trim().toLowerCase().startsWith('otpauth://') ? f.otp.trim() : toOtpUri(cfg, f.Title || 'MXPass'), true);
      } else e.fields.delete('otp');
      for (const k of customFieldNames(e)) e.fields.delete(k);
      for (const c of custom) if (c.k.trim()) setField(e, c.k.trim(), c.v, c.p);
      e.tags = f.tags.split(',').map((t) => t.trim()).filter(Boolean);
      e.times.update();
      if (targetGroup && targetGroup !== e.parentGroup) db.move(e, targetGroup);
      delete e._mxNew;
      S.editing = false;
      markDirty();
      renderAll();
      toast(canAutoSave() ? 'Entry saved' : 'Entry saved. Press Ctrl+S to write the file', 'ok');
    };
    const cancel = () => {
      if (e._mxNew) { db.move(e, null); S.entry = null; }
      S.editing = false;
      renderAll();
    };
    put(detail, h('form', { class: 'editor stack', onsubmit: submit },
      h('div', { class: 'detail-head' }, h('h2', null, isNew || e._mxNew ? 'New entry' : 'Edit entry')),
      h('label', { class: 'field' }, h('span', null, 'Title'), h('input', { value: f.Title, oninput: (ev) => (f.Title = ev.target.value), autocomplete: 'off', required: true })),
      h('label', { class: 'field' }, h('span', null, 'Username'), h('input', { value: f.UserName, oninput: (ev) => (f.UserName = ev.target.value), autocomplete: 'off', spellcheck: 'false' })),
      h('div', { class: 'field' }, h('span', null, 'Password'),
        h('div', { class: 'row gap' },
          passwordInput({ value: f.Password, ref: (el) => (pwInputEl = el), onInput: (v) => { f.Password = v; meter.update(v); } }),
          h('button', { type: 'button', class: 'btn', title: 'Generate', onclick: () => generatorModal((pw) => { f.Password = pw; pwInputEl.value = pw; pwInputEl.type = 'text'; meter.update(pw); }) }, icon('dice', 16)))),
      meter,
      h('label', { class: 'field' }, h('span', null, 'Website'), h('input', { value: f.URL, placeholder: 'https://', oninput: (ev) => (f.URL = ev.target.value), autocomplete: 'off', spellcheck: 'false' })),
      h('label', { class: 'field' }, h('span', null, '2FA secret or otpauth:// link (optional)'),
        h('input', { value: f.otp, class: 'mono', placeholder: 'JBSWY3DPEHPK3PXP or otpauth://totp/…', oninput: (ev) => (f.otp = ev.target.value), autocomplete: 'off', spellcheck: 'false' })),
      h('label', { class: 'field' }, h('span', null, 'Group'),
        h('select', { onchange: (ev) => (targetGroup = groups[+ev.target.value][0]) },
          groups.map(([g, d], i) => h('option', { value: i, selected: g === e.parentGroup }, `${' '.repeat(d)}${g.name || '(unnamed)'}`)))),
      h('label', { class: 'field' }, h('span', null, 'Tags (comma separated)'), h('input', { value: f.tags, oninput: (ev) => (f.tags = ev.target.value), autocomplete: 'off' })),
      h('label', { class: 'field' }, h('span', null, 'Notes'), h('textarea', { rows: 4, oninput: (ev) => (f.Notes = ev.target.value) }, f.Notes)),
      h('div', { class: 'field' }, h('div', { class: 'row between' }, h('span', null, 'Custom fields'),
        h('button', { type: 'button', class: 'btn small', onclick: () => { custom.push({ k: '', v: '', p: false }); renderCustom(); } }, icon('plus', 14), 'Add field')), customBox),
      err,
      h('div', { class: 'row end sticky-actions' },
        h('button', { type: 'button', class: 'btn', onclick: cancel }, 'Cancel'),
        h('button', { type: 'submit', class: 'btn primary' }, 'Save entry'))));
    meter.update(f.Password);
    detail.querySelector('input')?.focus();
  }

  function renderAll() { renderTree(); renderList(); renderDetail(); }

  function addEntry() {
    if (S.group === recycleBin(db)) S.group = db.getDefaultGroup();
    const target = S.search ? db.getDefaultGroup() : S.group;
    const e = db.createEntry(target);
    e._mxNew = true;
    S.entry = e;
    S.editing = true;
    S.search = '';
    searchInput.value = '';
    renderAll();
  }

  async function deleteEntry(e) {
    const inBin = isInRecycleBin(db, e);
    const title = getField(e, 'Title') || 'this entry';
    if (inBin) {
      if (!(await confirmBox('Delete permanently?', `"${title}" will be removed for good.`, 'Delete', true))) return;
      db.move(e, null);
    } else {
      db.remove(e); // to recycle bin
    }
    S.entry = null;
    markDirty();
    renderAll();
    toast(inBin ? 'Entry deleted' : 'Moved to recycle bin');
  }

  function restoreEntry(e) {
    const target = db.getGroup(e.previousParentGroup) || db.getDefaultGroup();
    db.move(e, isInRecycleBin(db, target) ? db.getDefaultGroup() : target);
    markDirty();
    S.entry = null;
    renderAll();
    toast('Entry restored');
  }

  async function emptyBin() {
    const bin = recycleBin(db);
    if (!bin || !(await confirmBox('Empty recycle bin?', 'Everything in the recycle bin will be permanently deleted.', 'Empty', true))) return;
    [...bin.entries].forEach((e) => db.move(e, null));
    [...bin.groups].forEach((g) => db.move(g, null));
    S.entry = null;
    markDirty();
    renderAll();
  }

  async function addGroup() {
    const parent = S.group === recycleBin(db) ? db.getDefaultGroup() : S.group;
    const name = await promptBox('New group', `Name (inside "${parent.name}")`);
    if (!name) return;
    S.group = db.createGroup(parent, name);
    S.entry = null;
    markDirty();
    renderAll();
  }
  async function renameGroup() {
    const g = S.group;
    if (!g || g === recycleBin(db)) return;
    const name = await promptBox('Rename group', 'Name', g.name || '');
    if (!name) return;
    g.name = name;
    g.times.update();
    if (g === db.getDefaultGroup()) db.meta.name = name;
    markDirty();
    renderAll();
  }
  async function deleteGroup() {
    const g = S.group;
    if (!g || g === db.getDefaultGroup() || g === recycleBin(db)) return toast('This group can\'t be deleted', 'warn');
    if (!(await confirmBox('Delete group?', `"${g.name}" and everything in it will move to the recycle bin.`, 'Delete', true))) return;
    S.group = g.parentGroup || db.getDefaultGroup();
    db.remove(g);
    S.entry = null;
    markDirty();
    renderAll();
  }

  vaultApi.renderAll = renderAll;
  vaultApi.addEntry = addEntry;
  vaultApi.focusSearch = () => searchInput.focus();
  vaultApi.select = (e) => { S.entry = e; S.group = e.parentGroup; S.search = ''; searchInput.value = ''; S.editing = false; renderAll(); };
  renderAll();
}
const vaultApi = {};

function menuButton() {
  const btn = h('button', { class: 'icon-btn', title: 'More' }, icon('menu'));
  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    document.querySelector('.menu')?.remove();
    const item = (label, fn) => h('button', { class: 'menu-item', onclick: () => { menu.remove(); fn(); } }, label);
    const menu = h('div', { class: 'menu' },
      item('Save as…', () => save(true)),
      item('Change master key…', changeKeyModal),
      item('About MXPass', aboutModal),
      h('hr'),
      item('Close database', async () => {
        if (S.dirty && !(await confirmBox('Unsaved changes', 'Close without saving? Your changes will be lost.', 'Close without saving', true))) return;
        closeVault();
      }));
    const r = btn.getBoundingClientRect();
    menu.style.top = `${r.bottom + 6}px`;
    menu.style.right = `${window.innerWidth - r.right}px`;
    document.body.appendChild(menu);
    setTimeout(() => document.addEventListener('click', () => menu.remove(), { once: true }));
  });
  return btn;
}

// ---------- modals ----------
function generatorModal(onUse) {
  const o = { length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: true };
  try { Object.assign(o, JSON.parse(localStorage.getItem('mxpass.gen') || '{}')); } catch { /* ignore */ }
  const out = h('div', { class: 'gen-out mono' });
  const bits = h('span', { class: 'muted small' });
  const lenLabel = h('span', null);
  let current = '';
  const regen = () => {
    try { current = generatePassword(o); } catch (x) { current = ''; out.textContent = x.message; return; }
    out.textContent = current;
    bits.textContent = `~${poolEntropyBits(o)} bits of entropy`;
    lenLabel.textContent = `Length: ${o.length}`;
    try { localStorage.setItem('mxpass.gen', JSON.stringify(o)); } catch { /* ignore */ }
  };
  const chk = (k, label) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: o[k], onchange: (e) => { o[k] = e.target.checked; regen(); } }), label);
  modal('Password generator', h('div', { class: 'stack' },
    out,
    h('div', { class: 'row between' }, bits,
      h('div', { class: 'row gap' },
        h('button', { class: 'btn small', onclick: regen }, icon('dice', 15), 'New'),
        h('button', { class: 'btn small', onclick: () => copy(current, 'Password') }, icon('copy', 15), 'Copy'))),
    h('label', { class: 'field' }, lenLabel,
      h('input', { type: 'range', min: 8, max: 64, value: o.length, oninput: (e) => { o.length = +e.target.value; regen(); } })),
    h('div', { class: 'checks' }, chk('lower', 'a–z'), chk('upper', 'A–Z'), chk('digits', '0–9'), chk('symbols', '!@#$'), chk('excludeAmbiguous', 'Avoid look-alikes (l, 1, O, 0)')),
    onUse ? h('div', { class: 'row end' }, h('button', { class: 'btn primary', onclick: () => { onUse(current); closeModal(); } }, 'Use this password')) : null));
  regen();
}

function healthModal() {
  const r = auditVault(S.db);
  const item = (e, extra) => h('button', { class: 'health-item', onclick: () => { closeModal(); vaultApi.select(e); } },
    h('span', { class: 'entry-title' }, getField(e, 'Title') || '(untitled)'),
    h('span', { class: 'muted small' }, extra));
  const section = (title, items, desc) => items.length ? h('div', { class: 'health-sec' }, h('h3', null, `${title} (${items.length})`), h('p', { class: 'muted small' }, desc), items) : null;
  const grade = r.scorePct >= 90 ? 'good' : r.scorePct >= 60 ? 'fair' : 'bad';
  modal('Password health', h('div', { class: 'stack' },
    h('div', { class: `health-score ${grade}` }, h('strong', null, `${r.scorePct}%`), h('span', null, `${r.total} entries checked on this device. Nothing is sent anywhere.`)),
    section('Weak', r.weak.map((x) => item(x.entry, x.s.label)), 'Easy to guess. Replace them with generated passwords.'),
    section('Reused', r.reused.map((x) => item(x.entry, `used ${x.count}×`)), 'If one site is breached, the others are exposed too.'),
    section('Empty', r.empty.map((e) => item(e, 'no password')), 'Entries without a password.'),
    section('Old', r.old.map((e) => item(e, `last changed ${fmtDate(e.times.lastModTime)}`)), 'Not changed in over a year.'),
    !r.weak.length && !r.reused.length && !r.empty.length ? h('p', { class: 'ok-text' }, 'No weak or reused passwords found.') : null), { wide: true });
}

function settingsModal() {
  const s = S.settings;
  const num = (k, label, min, max, hint) => h('label', { class: 'field' }, h('span', null, label),
    h('input', { type: 'number', min, max, value: s[k], onchange: (e) => { s[k] = Math.max(min, Math.min(max, +e.target.value || 0)); storeSettings(); } }),
    h('small', { class: 'muted' }, hint));
  modal('Settings', h('div', { class: 'stack' },
    num('autoLockMin', 'Auto-lock after inactivity (minutes)', 0, 240, '0 turns auto-lock off. Locking keeps unsaved changes encrypted in memory.'),
    num('clipboardSec', 'Clear clipboard after (seconds)', 0, 600, '0 keeps copied values in the clipboard.'),
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s.autoSave, onchange: (e) => { s.autoSave = e.target.checked; storeSettings(); } }), 'Auto-save changes to the file (when the file can be saved in place)'),
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s.lockOnHide, onchange: (e) => { s.lockOnHide = e.target.checked; storeSettings(); } }), 'Lock when the window is minimized or hidden'),
    h('p', { class: 'muted small' }, `Storage: ${storage.backend === 'native' ? 'desktop app (saves directly to disk)' : storage.backend === 'fsa' ? 'saves directly to your file' : 'downloads a new encrypted copy on each save'}`)));
}

function aboutModal() {
  modal('About MXPass', h('div', { class: 'stack about' },
    h('div', { class: 'row gap' }, logo(48), h('div', null, h('h3', null, `MXPass ${VERSION}`), h('p', { class: 'muted' }, 'Made by Markmix Digital'))),
    h('ul', { class: 'facts' },
      h('li', null, 'Fully offline. The app never contacts a server, and its Content Security Policy blocks connections to any outside address.'),
      h('li', null, 'Standard KeePass KDBX 4 files. Open them in KeePass, KeePassXC or KeePassDX any time, so you\'re never locked in.'),
      h('li', null, 'Argon2id key derivation, ChaCha20 encryption, HMAC-SHA256 integrity check.'),
      h('li', null, 'Passwords stay XOR-protected in memory, the clipboard auto-clears, and the vault auto-locks.'),
      h('li', null, 'No telemetry, accounts or analytics.')),
    h('p', { class: 'muted small' }, 'Uses kdbxweb (MIT) and hash-wasm (MIT).')));
}

function changeKeyModal() {
  let pw = '', pw2 = '', keyFile = null;
  const meter = strengthMeter();
  const err = h('p', { class: 'error-text' });
  const keyInfo = h('span', { class: 'muted small' }, 'No key file');
  modal('Change master key', h('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    if (pw !== pw2) return (err.textContent = 'Passwords do not match.');
    if (!pw && !keyFile) return (err.textContent = 'Set a password, a key file, or both.');
    await changeMasterKey(S.db, pw, keyFile);
    closeModal();
    markDirty();
    await save();
    toast('Master key changed', 'ok');
  } },
    h('p', { class: 'muted small' }, 'The vault is re-encrypted with the new key when you save.'),
    h('label', { class: 'field' }, h('span', null, 'New master password'), passwordInput({ onInput: (v) => { pw = v; meter.update(v); } })),
    meter,
    h('label', { class: 'field' }, h('span', null, 'Confirm'), passwordInput({ onInput: (v) => (pw2 = v) })),
    h('div', { class: 'row between' }, keyInfo,
      h('div', { class: 'row gap' },
        h('button', { type: 'button', class: 'btn small', onclick: async () => { const f = await storage.openKeyFile(); if (f) { keyFile = new Uint8Array(f.data); keyInfo.textContent = f.name; } } }, 'Use key file…'),
        h('button', { type: 'button', class: 'btn small', onclick: async () => {
          const kf = await generateKeyFile();
          const hnd = await storage.saveAs('mxpass.keyx', kf, 'key');
          if (hnd) { keyFile = kf; keyInfo.textContent = 'New key file (saved)'; }
        } }, 'Generate…'))),
    err,
    h('div', { class: 'row end' }, h('button', { type: 'button', class: 'btn', onclick: closeModal }, 'Cancel'), h('button', { type: 'submit', class: 'btn primary' }, 'Change & save'))));
}

// ---------- helpers ----------
function put(el, ...kids) {
  el.append(...kids.flat(Infinity).filter((k) => k != null && k !== false));
}
function fmtDate(d) {
  if (!d) return '—';
  const dt = d instanceof Date ? d : new Date(d);
  return dt.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}
function hostOf(url) {
  try { return new URL(url).host; } catch { return ''; }
}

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
  if (e.key === 'Escape' && modalEl) { closeModal(); return; }
  if (!mod || !S.db) return;
  const k = e.key.toLowerCase();
  if (k === 's') { e.preventDefault(); save(e.shiftKey); }
  else if (k === 'l') { e.preventDefault(); lock(); }
  else if (k === 'f') { e.preventDefault(); vaultApi.focusSearch?.(); }
  else if (k === 'n' && !modalEl) { e.preventDefault(); vaultApi.addEntry?.(); }
});
window.addEventListener('beforeunload', (e) => {
  if (S.dirty) { e.preventDefault(); e.returnValue = ''; }
});
// Block drag-and-drop navigation; allow dropping a .kdbx on the welcome screen.
window.addEventListener('dragover', (e) => e.preventDefault());
window.addEventListener('drop', async (e) => {
  e.preventDefault();
  if (S.screen !== 'welcome') return;
  const f = e.dataTransfer?.files?.[0];
  if (f) renderUnlock({ name: f.name, data: await f.arrayBuffer(), handle: null });
});

// Offline support for the hosted web app (no-op in desktop builds).
if ('serviceWorker' in navigator && location.protocol === 'https:' && !storage.isDesktop) {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}

renderWelcome();
