/* global __MX_SITE__ */
import './style.css';
import { h, clear, icon, logo } from './ui/dom.js';
import {
  S, actions, toast, modal, closeModal, closeAllModals, confirmBox, passwordInput, strengthMeter, footer, put,
  clearClipboard, applyTheme, themeToggle, escapeTop, topModal, newFileRec, unlockedFiles, setActiveFile,
  AUTOLOCK_CHOICES, clampAutoLock, storeSettings, applyFontSize, fmtDate, humanSize, overlayRoot, previewWithPassword,
} from './ui/common.js';
import { KDF_PRESETS } from './core/kdf.js';
import { loadLanguage, t } from './i18n/i18n.js';
import { isKdb, convertKdb, sniffFile } from './core/kdb-detect.js';
import { strength } from './core/strength.js';
import { generatePassphrase, ensureWords } from './core/generator.js';
import * as storage from './platform/storage.js';
import * as recent from './platform/recent.js';
import * as offline from './platform/offline.js';
import * as session from './platform/session.js';
import * as device from './platform/devicestore.js';
import * as cloud from './platform/cloud.js';
import { isAndroidApp } from './platform/android.js';

// ---------- fast start ----------
// The start and unlock screens need almost no code. The KeePass engine (kdbxweb + Argon2) and the
// vault screens are loaded separately: in idle time right after the first paint (from the offline
// cache on repeat visits), and anything that needs them awaits ready() first.
let E = null; // core/vault.js
let V = null; // ui/vault.js
let ready$ = null;
function ready() {
  return (ready$ ||= Promise.all([import('./core/vault.js'), import('./ui/vault.js')])
    .then(([e, v]) => { E = e; V = v; })
    .catch((err) => { ready$ = null; throw err; }));
}
// Start loading right after the first frame is on screen (doesn't delay it, and it's ready before a click).
const warmUp = () => requestAnimationFrame(() => setTimeout(() => {
  ready().catch(() => {});
  // Is fingerprint/face unlock possible here? (tiny module; decides whether its menu item shows)
  if ('PublicKeyCredential' in window || isAndroidApp) import('./platform/biometric.js').then((b) => b.available()).then((v) => { S.bioAvailable = v; }, () => {});
}, 0));
const openDatabase = async (...a) => (await ready(), E.openDatabase(...a));
const saveDatabase = async (...a) => (await ready(), E.saveDatabase(...a));
const generateKeyFile = async (...a) => (await ready(), E.generateKeyFile(...a));
const makeCredentials = (...a) => E.makeCredentials(...a); // callers await ready() first
const createDatabase = (...a) => E.createDatabase(...a); // callers await ready() first
const getField = (...a) => E.getField(...a);
const stopTimers = () => V?.stopTimers();
function renderVault(el) {
  if (V) { autofillSync(); return V.renderVault(el); }
  return ready().then(() => { autofillSync(); V.renderVault(el); }, (e) => toast(`Couldn't load MXPass: ${e.message}`, 'error'));
}
/** Android app: hand the unlocked vaults' logins to the autofill service (memory only); none open → cleared. */
function autofillSync() {
  if (!isAndroidApp) return;
  import('./platform/android-extra.js').then((a) => {
    if (!S.settings.androidAutofill || !E || !S.files.some((f) => f.db)) a.clearIndex();
    else a.syncIndex(S.files, E);
  });
}

const app = document.getElementById('app');
cloud.lockdownIfDisabled(); // cloud storage off → no frames, so nothing on this page can reach the network
applyTheme();
applyFontSize();
const SITE = typeof __MX_SITE__ !== 'undefined' && __MX_SITE__;

// ---------- offline status (open screen + top bar) ----------
let welcomeNet = null;
function netPills() {
  const st = offline.state;
  return [
    !st.online ? h('span', { class: 'pill offline', title: 'No internet connection. MXPass keeps working.' }, icon('wifi', 13), 'Offline') : null,
    st.supported && st.ready && st.online ? h('span', { class: 'pill ok', title: 'MXPass is saved on this device and works without internet.' }, icon('check', 13), 'Works offline') : null,
    st.updateReady ? h('button', { class: 'pill update', title: 'A new version is ready', onclick: () => {
      if (S.files.some((f) => f.dirty)) return toast('Save your vaults first, then update', 'warn');
      offline.applyUpdate();
    } }, icon('refresh', 13), 'Update ready: reload') : null,
    st.canInstall ? h('button', { class: 'pill', title: 'Install MXPass as an app on this device', onclick: () => offline.install() }, icon('download', 13), 'Install app') : null,
  ];
}
function renderNetPills() {
  for (const el of [welcomeNet, document.querySelector('.top-net')]) {
    if (!el || !el.isConnected) continue;
    clear(el);
    put(el, netPills());
  }
}
actions.renderNetPills = renderNetPills;

// ---------- other tabs (warn when the same database is open twice) ----------
const TAB = crypto.randomUUID();
const channel = typeof BroadcastChannel !== 'undefined' ? new BroadcastChannel('mxpass') : null;
const warnedKeys = new Set();
channel?.addEventListener('message', ({ data }) => {
  if (!data || data.tab === TAB) return;
  const mine = S.files.find((f) => f.key === data.key);
  if (data.t === 'open' && mine) channel.postMessage({ t: 'here', key: data.key, tab: TAB });
  if (data.t === 'here' && mine && !warnedKeys.has(data.key)) {
    warnedKeys.add(data.key);
    toast(`${mine.name} is also open in another MXPass tab. MXPass will merge if both are saved.`, 'warn');
  }
  if (data.t === 'saved' && mine) toast(`${mine.name} was saved in another tab. Your next save will merge the changes.`, 'warn');
});
const announce = (t, key) => channel?.postMessage({ t, key, tab: TAB });

// ---------- open screen ----------
/** YubiKey slot remembered for a vault on this computer (0 = none). */
function ykMemory(key) {
  try { return JSON.parse(localStorage.getItem('mxpass.yk') || '{}')[key] || 0; } catch { return 0; }
}
/** "YubiKey: not used / slot 1 / slot 2" (desktop apps). */
function ykSelect(value, onChange) {
  return h('label', { class: 'field yk-field' }, h('span', null, 'YubiKey (challenge-response)'),
    h('select', { onchange: (e) => onChange(+e.target.value) },
      [[0, 'Not used'], [1, 'Slot 1'], [2, 'Slot 2']].map(([v, l]) => h('option', { value: v, selected: v === value }, l))),
    h('small', { class: 'muted' }, 'HMAC-SHA1 challenge-response, compatible with KeePassXC and KeeWeb.'));
}

/** Top row of the start and unlock screens: "All tools" (on lordbismark.me) and the theme switch. */
function welcomeBar() {
  return h('div', { class: 'welcome-bar' },
    SITE ? h('a', { class: 'back-link', href: '/tools' }, icon('back', 16), 'All tools') : h('span'),
    h('div', { class: 'welcome-top' }, themeToggle()));
}

async function renderWelcome() {
  S.screen = 'welcome';
  autofillSync();
  document.title = 'MXPass';
  const listBox = h('div', { class: 'recent' });
  const haveOpen = S.files.length > 0;
  clear(app).appendChild(
    h('main', { class: 'welcome' },
      welcomeBar(),
      h('div', { class: 'welcome-card' },
        logo(72),
        h('h1', null, 'MX', h('em', null, 'Pass')),
        h('p', { class: 'tagline' }, cloud.enabled() ? 'Private, offline-first password manager. Vaults stay encrypted on your device or in your own cloud.' : 'Private, offline password manager. Your vaults never leave your device.'),
        h('div', { class: 'welcome-actions' },
          haveOpen ? h('button', { class: 'btn primary big', onclick: () => renderVault(app) }, icon('back'), `Back to ${S.files.length > 1 ? 'your vaults' : S.files[0].name}`) : null,
          h('button', { class: `btn ${haveOpen ? '' : 'primary '}big`, onclick: openFlow }, icon('open'), 'Open file'),
          cloud.enabled() ? h('button', { class: 'btn big', onclick: openCloudFlow }, icon('cloud'), 'Open from cloud') : null,
          h('div', { class: 'row gap two' },
            h('button', { class: 'btn big', onclick: () => createFlow() }, icon('plus'), 'New'),
            h('button', { class: 'btn big', title: 'Explore MXPass with a sample vault (password: demo)', onclick: openDemo }, icon('play'), 'Demo'))),
        listBox,
        h('div', { class: 'net-row', ref: (el) => (welcomeNet = el) }),
        h('ul', { class: 'facts' },
          h('li', null, icon('shield', 16), 'KeePass .kdbx and .kdb files, plus KeePass XML and CSV import. Works with KeePass, KeePassXC and KeePassDX'),
          h('li', null, icon('database', 16), 'Keep vaults on this device: encrypted in your browser, never on a server'),
          cloud.enabled()
            ? h('li', null, icon('cloud', 16), 'Cloud storage is on: only the encrypted vault file goes to the accounts you connect. No tracking')
            : h('li', null, icon('lock', 16), 'No accounts, no tracking. The app is blocked from the network (cloud storage is optional and off)'))),
      footer()));
  renderNetPills();
  renderVaultList(listBox);
}

async function renderVaultList(box) {
  const [recents, devs] = await Promise.all([
    S.settings.rememberRecent && recent.supported ? recent.list() : [],
    device.listFiles().catch(() => []),
  ]);
  if (S.screen !== 'welcome') return;
  const cacheById = new Map(devs.filter((d) => d.id.startsWith('cache:')).map((d) => [d.id, d]));
  const usedCache = new Set();
  const rows = [];
  for (const r of recents) {
    const cid = device.cacheIdFor(storage.handleKey(r.path || r.handle, r.name));
    const cache = cacheById.get(cid);
    if (cache) usedCache.add(cid);
    rows.push({ kind: 'recent', name: r.name, sub: r.path || 'File on this computer', item: r, cache });
  }
  if (cloud.enabled()) {
    for (const r of cloud.recentList()) {
      const cid = device.cacheIdFor(cloud.keyFor(r));
      const cache = cacheById.get(cid);
      if (cache) usedCache.add(cid);
      rows.push({ kind: 'cloud', name: r.name, sub: `${cloud.providerName(r.cloud)} · ${(r.path || r.name).replace(/^\/+/, '')}`, item: r, cache });
    }
  }
  for (const d of devs) {
    if (d.id.startsWith('dev:')) rows.push({ kind: 'device', name: d.name, sub: `On this device · ${humanSize(d.size)} · ${fmtDate(d.modified)}`, item: d });
    else if (!usedCache.has(d.id)) rows.push({ kind: 'copy', name: d.name, sub: `Offline copy · ${fmtDate(d.modified)}`, item: d });
  }
  if (!rows.length) return;
  put(box, h('div', { class: 'recent-head' }, 'Your vaults'), rows.map((row) => h('div', { class: 'recent-item' },
    h('button', { class: 'recent-open', title: row.sub, onclick: () => openRow(row) },
      icon(row.kind === 'recent' ? 'folder' : row.kind === 'cloud' ? 'cloud' : 'database', 16),
      h('span', { class: 'gname' }, row.name),
      row.cache ? h('span', { class: 'pill tiny', title: 'An encrypted copy is kept on this device for offline use' }, 'offline') : null,
      h('span', { class: 'muted small path' }, row.sub)),
    h('button', { class: 'icon-btn small', title: 'More', onclick: (e) => rowMenu(e.currentTarget, row) }, icon('menu', 14)))));
}

async function openRow(row) {
  try {
    if (row.kind === 'recent') {
      let f = null;
      try { f = await recent.open(row.item); } catch (e) { if (!row.cache) throw e; }
      if (f) return renderUnlock({ name: f.name, data: f.data, handle: f.handle ?? f.path ?? null, mtime: f.mtime });
      if (row.cache) {
        toast('Original file not available. Opening the offline copy', 'warn');
        return openDevice(row.cache.id);
      }
      return;
    }
    if (row.kind === 'cloud') {
      let f = null;
      try { f = await cloud.read(row.item); } catch (e) {
        if (!row.cache) throw e;
        toast(`Couldn't reach ${cloud.providerName(row.item.cloud)}${e.code === 'offline' ? '' : ` (${e.message})`}. Opening the offline copy; changes will upload when it's back`, 'warn');
        const c = await device.getFile(row.cache.id);
        return renderUnlock({ name: c.name, data: c.data, handle: row.item, mtime: c.remoteMtime ?? -1 });
      }
      return renderUnlock(f);
    }
    return openDevice(row.item.id);
  } catch (e) {
    toast(`Can't open ${row.name}: ${e.message}`, 'error');
  }
}

async function openDevice(id) {
  const rec = await device.getFile(id);
  if (!rec) return toast('That vault is no longer on this device', 'error');
  device.touchOpened(id);
  renderUnlock({ name: rec.name, data: rec.data, handle: { device: id, name: rec.name }, mtime: rec.modified });
}

function rowMenu(btn, row) {
  document.querySelector('.menu')?.remove();
  const item = (label, fn) => h('button', { class: 'menu-item', onclick: async () => { menu.remove(); await fn(); } }, label);
  const devRec = row.kind === 'recent' ? row.cache : row.item;
  const menu = h('div', { class: 'menu' },
    item('Open', () => openRow(row)),
    devRec ? item('Download a copy', async () => { const r = await device.getFile(devRec.id); if (r) storage.downloadFile(r.name, r.data); }) : null,
    row.kind === 'recent' ? item('Remove from list', async () => { await recent.remove(row.item); renderWelcome(); }) : null,
    row.kind === 'cloud' ? item('Remove from list', async () => { cloud.recentRemove(row.item); renderWelcome(); }) : null,
    devRec ? item(row.kind === 'device' ? 'Delete from this device…' : 'Delete offline copy', async () => {
      const msg = row.kind === 'device'
        ? `"${row.name}" will be permanently deleted from this device. Download a copy first if you might need it.`
        : 'The offline copy on this device will be deleted. The original file is not affected.';
      if (!(await confirmBox('Delete from this device?', msg, 'Delete', true))) return;
      await device.deleteFile(devRec.id);
      renderWelcome();
    }) : null);
  const r = btn.getBoundingClientRect();
  menu.style.top = `${r.bottom + 6}px`;
  menu.style.right = `${Math.max(8, window.innerWidth - r.right)}px`;
  overlayRoot().appendChild(menu);
  setTimeout(() => document.addEventListener('click', () => menu.remove(), { once: true }));
}

async function openCloudFlow() {
  const { openFromCloudModal } = await import('./ui/cloudui.js');
  const f = await openFromCloudModal();
  if (f) renderUnlock(f);
}

async function openFlow() {
  let file;
  try { file = await storage.openDatabaseFile('.kdbx,.kdb,.xml,.csv,.json,.1pux'); } catch (e) { return toast(e.message, 'error'); }
  if (!file) return;
  openPicked(file);
}
function openPicked(file) {
  const kind = sniffFile(file.name, file.data);
  if (!kind) {
    return toast(`${file.name || 'That file'} isn't a KeePass database (.kdbx or .kdb), KeePass XML or CSV export`, 'error');
  }
  // Phones sometimes drop or change the extension ("vault", "vault.kdbx.bin"): give it back.
  let name = file.name || 'vault';
  if (kind === 'kdbx' && !/\.kdbx$/i.test(name)) name = `${name.replace(/\.(bin|dat|tmp)$/i, '')}.kdbx`;
  if (kind === 'xml' && !/\.xml$/i.test(name)) name = `${name}.xml`;
  if (kind === 'csv' && !/\.csv$/i.test(name)) name = `${name}.csv`;
  if (kind === 'json' && !/\.json$/i.test(name)) name = `${name}.json`;
  if (kind === 'zip' && !/\.(1pux|zip)$/i.test(name)) name = `${name}.1pux`;
  if (['xml', 'csv', 'json', 'zip'].includes(kind)) return importAsNewVault({ ...file, name });
  renderUnlock({ name, data: file.data, handle: file.handle ?? file.path ?? null, mtime: file.mtime });
}

async function importAsNewVault(file) {
  const io = await import('./core/io.js');
  let preview;
  try { preview = await previewWithPassword(io, file); } catch (e) { return toast(e.message, 'error'); }
  if (!preview) return;
  toast(`${preview.count} entries found in ${file.name} (${preview.label}). Choose a master password for the new vault`);
  createFlow({ name: file.name.replace(/\.(xml|csv|json|1pux)$/i, ''), importFile: { ...file, prepared: preview.prepared } });
}

async function openDemo() {
  const io = await import('./core/io.js');
  const db = await io.demoDatabase();
  addFile(newFileRec({ db, name: 'Demo.kdbx', handle: null, demo: true }));
  toast('Demo vault (password: demo). Changes are not saved unless you use Save as', 'ok');
}

// ---------- unlock ----------
function autoLockSelect() {
  return h('label', { class: 'field' }, h('span', null, 'Lock automatically after'),
    h('select', { onchange: (e) => { S.settings.autoLockMin = clampAutoLock(e.target.value); storeSettings(); } },
      AUTOLOCK_CHOICES.map((m) => h('option', { value: m, selected: S.settings.autoLockMin === m }, m === 60 ? '1 hour of inactivity' : `${m} minutes of inactivity`))));
}

async function renderUnlock({ name, data, handle, mtime = null, lockedFile = null }) {
  autofillSync();
  ready().catch(() => {}); // load the engine while the password is typed
  S.screen = 'locked';
  const fromLock = !!lockedFile;
  const legacy = !fromLock && isKdb(data);
  const key = storage.handleKey(handle, name);
  let pwEl, keyFile = null, keyName = '', busy = false, readOnly = fromLock ? lockedFile.readOnly : false;
  let rememberKey = S.settings.rememberKeyFiles;
  const keyLabel = h('span', { class: 'muted small' }, 'No key file');
  const forgetBtn = h('button', { type: 'button', class: 'btn small ghost', hidden: true, onclick: async () => {
    await device.forgetKeyFile(key).catch(() => {});
    keyFile = null; keyLabel.textContent = t('No key file'); forgetBtn.hidden = true;
    toast('Key file forgotten on this device');
  } }, 'Forget');
  const err = h('p', { class: 'error-text' });
  const info = h('p', { class: 'note small', hidden: true });
  const btn = h('button', { type: 'submit', class: 'btn primary big wide' }, icon('unlock'), h('span', null, fromLock ? 'Unlock' : 'Open vault'));
  const others = S.files.length > 0;
  // YubiKey (desktop apps): which slot, remembered per vault on this computer
  let ykSlot = fromLock ? lockedFile.ykSlot || 0 : ykMemory(key);
  const ykRow = storage.isDesktop && !legacy ? ykSelect(ykSlot, (v) => (ykSlot = v)) : null;
  async function credentialsFor(pw, kf) {
    const c = makeCredentials(pw, kf);
    if (ykSlot) {
      const yk = await import('./platform/yubikey-host.js');
      await c.setChallengeResponse(yk.challengeFn(ykSlot, { onTouch: () => { info.hidden = false; info.textContent = t('Touch your YubiKey (it\'s blinking).'); } }));
    }
    return c;
  }
  const submit = (e) => {
    e.preventDefault();
    return openWith(async () => {
      const db = legacy
        ? await convertKdb(data, pwEl.value, keyFile, name.replace(/\.kdb$/i, ''))
        : await ready().then(async () => openDatabase(data, await credentialsFor(pwEl.value, keyFile)));
      pwEl.value = '';
      info.hidden = true;
      if (!legacy) import('./platform/yubikey-host.js').then((y) => y.rememberSlot(key, ykSlot)).catch(() => {});
      if (keyFile && rememberKey && S.settings.rememberKeyFiles) device.rememberKeyFile(key, keyName, keyFile).catch(() => {});
      return db;
    });
  };
  // Fingerprint / face unlock (when turned on for this vault on this device). The prompt must start
  // in the tap itself (Safari/iPhone blocks it after any wait), so the module is loaded beforehand.
  let bioMod = null;
  const bioBtn = h('button', { type: 'button', class: 'btn big wide bio-btn', hidden: true, onclick: () => {
    if (busy || !bioMod) return;
    const bio = bioMod;
    const asked = bio.unlock(key);
    asked.catch(() => {}); // handled in openWith
    openWith(async () => {
      const parts = await asked;
      await ready();
      try { return await openDatabase(data, E.credentialsFromParts(parts)); } catch (ex) {
        if (ex?.code === 'InvalidKey') { await bio.remove(key).catch(() => {}); bioBtn.hidden = true; throw new Error('The master key was changed, so fingerprint unlock was turned off for this vault. Use your master password.'); }
        throw ex;
      }
    }, bioBtn);
  } }, icon('finger'), h('span', null, 'Unlock with fingerprint or face'));
  if (!legacy && ('PublicKeyCredential' in window || isAndroidApp)) {
    import('./platform/biometric.js').then((bio) => { bioMod = bio; return bio.has(key); }).then((on) => {
      if (!on) return;
      bioBtn.hidden = false;
      bioBtn.focus();
    }, () => {});
  }
  /** Runs an unlock attempt and then opens the vault. */
  async function openWith(getDb, button = btn) {
    if (busy) return;
    busy = true;
    err.textContent = '';
    button.disabled = true;
    const label = button.lastChild.textContent;
    button.lastChild.textContent = t('Unlocking…');
    try {
      const db = await getDb();
      S.lastActivity = Date.now();
      if (fromLock) {
        lockedFile.ykSlot = ykSlot;
        lockedFile.db = db;
        lockedFile.lockedBlob = null;
        setActiveFile(lockedFile);
        S.group = db.getDefaultGroup(); S.entry = null; S.filter = 'all'; S.search = ''; S.editing = false;
        renderVault(app);
        snapshotSession();
      } else {
        let h2 = legacy ? null : handle;
        // Files picked without a saveable location (e.g. Firefox, Safari, phones) are kept on this device.
        if (!legacy && !h2 && device.supported && (S.settings.cacheOpened || storage.backend === 'download')) h2 = { device: device.cacheIdFor(key), name };
        const rec = newFileRec({
          db, name: legacy ? name.replace(/\.kdb$/i, '.kdbx') : name, handle: h2, mtime, readOnly, dirty: legacy,
          convertedFrom: legacy ? name : null, key, ykSlot: legacy ? 0 : ykSlot,
        });
        addFile(rec);
        afterOpen(rec, data);
        if (legacy) toast('KeePass 1.x database converted. Save it to create the .kdbx file', 'warn');
        else if (readOnly) toast('Opened read-only');
      }
    } catch (ex) {
      const code = ex?.code || '';
      info.hidden = true;
      if (code !== 'cancelled') err.textContent = t(code === 'InvalidKey' ? `Wrong master password${ykSlot ? ', key file or YubiKey' : ' or key file'}.` : code === 'no-yubikey' || code === 'timeout' ? ex.message : `Could not open: ${ex.message || ex}`);
      button.disabled = false;
      button.lastChild.textContent = label;
      if (button === btn) pwEl.select();
    } finally {
      busy = false;
    }
  }
  clear(app).appendChild(
    h('main', { class: 'welcome' },
      welcomeBar(),
      h('form', { class: 'welcome-card unlock', onsubmit: submit },
        logo(56),
        h('h1', { class: 'small-h' }, fromLock ? 'Vault ' : 'Unlock ', h('em', null, fromLock ? 'locked' : 'database')),
        h('p', { class: 'file-pill' }, icon(storage.isDevice(handle) ? 'database' : storage.isCloud(handle) ? 'cloud' : 'folder', 15), name, storage.isCloud(handle) ? h('span', { class: 'muted small' }, ` · ${cloud.providerName(handle.cloud)}`) : null),
        bioBtn,
        legacy ? h('p', { class: 'note' }, 'This is a KeePass 1.x (.kdb) file. MXPass opens it and saves it as a new KDBX 4 file. Your original file isn\'t changed.') : null,
        h('label', { class: 'field' }, h('span', null, 'Master password'),
          passwordInput({ ref: (el) => (pwEl = el), autofocus: true, placeholder: 'Enter master password' })),
        h('div', { class: 'row between keyrow' },
          h('span', { class: 'row gap' }, keyLabel, forgetBtn),
          h('button', {
            type: 'button', class: 'btn small',
            onclick: async () => {
              const f = await storage.openKeyFile();
              if (f) { keyFile = new Uint8Array(f.data); keyName = f.name; keyLabel.textContent = t(`Key file: ${f.name}`); }
            },
          }, icon('key', 15), 'Key file…')),
        S.settings.rememberKeyFiles ? h('label', { class: 'check small' }, h('input', { type: 'checkbox', checked: rememberKey, onchange: (e) => (rememberKey = e.target.checked) }), 'Remember the key file on this device') : null,
        ykRow,
        autoLockSelect(),
        fromLock || legacy ? null : h('label', { class: 'check small' }, h('input', { type: 'checkbox', onchange: (e) => (readOnly = e.target.checked) }), 'Open read-only (no changes can be saved)'),
        info,
        err,
        btn,
        h('button', {
          type: 'button', class: 'btn ghost wide',
          onclick: async () => {
            if (fromLock && lockedFile.dirty && !(await confirmBox('Discard unsaved changes?', `${lockedFile.name} has changes that were not saved. Closing it will lose them.`, 'Discard', true))) return;
            if (fromLock) return closeFile(lockedFile, { force: true });
            if (unlockedFiles().length) renderVault(app); else renderWelcome();
          },
        }, fromLock ? `Close ${lockedFile.name}` : others && unlockedFiles().length ? 'Back to vaults' : 'Back')),
      footer()));
  setTimeout(() => pwEl?.focus(), 30);
  if (S.settings.rememberKeyFiles && device.supported) {
    const kf = await device.getKeyFile(key).catch(() => null);
    if (kf && !keyFile) {
      keyFile = new Uint8Array(kf.data); keyName = kf.name;
      keyLabel.textContent = t(`Key file: ${kf.name} (remembered)`);
      forgetBtn.hidden = false;
    }
  }
}

// ---------- create (new, or from an imported XML/CSV) ----------
function createFlow({ name: initialName = 'My Vault', importFile = null } = {}) {
  let name = initialName, pw = '', pw2 = '', keyMode = 'none', keyFile = null, preset = 'standard', ykSlot = 0;
  const canPickFile = storage.backend !== 'download';
  let target = canPickFile ? 'file' : 'device';
  const meter = strengthMeter();
  const err = h('p', { class: 'error-text' });
  const keyInfo = h('span', { class: 'muted small' });
  let formEl;
  const submit = async (e) => {
    e.preventDefault();
    err.textContent = '';
    if (pw !== pw2) return (err.textContent = t('Passwords do not match.'));
    if (!pw && keyMode === 'none') return (err.textContent = t('Set a master password, a key file, or both.'));
    if (pw && strength(pw).score < 2 && !(await confirmBox('Weak master password', 'This master password is easy to guess. Use it anyway?', 'Use anyway', true))) return;
    try {
      if (keyMode === 'generate') {
        keyFile = await generateKeyFile();
        toast('Save your key file somewhere safe. Without it the vault cannot be opened.', 'warn');
        const kh = await storage.saveAs(`${name.replace(/[^\w\- ]/g, '') || 'vault'}.keyx`, keyFile, 'key');
        if (!kh) return (err.textContent = t('Key file was not saved, so the vault was not created.'));
      }
      if (keyMode === 'existing' && !keyFile) return (err.textContent = t('Choose a key file first.'));
      await ready();
      const creds = makeCredentials(pw, keyMode === 'none' ? null : keyFile);
      if (ykSlot) {
        const yk = await import('./platform/yubikey-host.js');
        await creds.setChallengeResponse(yk.challengeFn(ykSlot, { onTouch: () => toast('Touch your YubiKey (it\'s blinking)') }));
      }
      const db = createDatabase(name.trim() || 'My Vault', creds, preset, { defaultGroups: !importFile });
      let imported = 0;
      if (importFile) {
        const io = await import('./core/io.js');
        imported = await io.importInto(db, importFile.name, importFile.data, undefined, importFile.prepared);
      }
      closeModal();
      toast('Encrypting vault…');
      const blob = await saveDatabase(db);
      const fname = `${name.replace(/[^\w\- ]/g, '') || 'vault'}.kdbx`;
      let handle, mtime = null;
      if (target.startsWith('cloud:')) {
        const [, provider, ...acctParts] = target.split(':');
        toast(`Uploading to ${cloud.providerName(provider)}…`);
        ({ handle, mtime } = await cloud.create(provider, acctParts.join(':'), fname, blob));
      } else {
        handle = await storage.saveAs(fname, blob, 'kdbx', { target });
        mtime = handle ? await storage.currentMtime(handle) : null;
      }
      const rec = newFileRec({
        db, name: storage.handleName(handle, fname), handle: handle && !handle.download ? handle : null, dirty: !handle,
        mtime, ykSlot,
      });
      if (ykSlot) import('./platform/yubikey-host.js').then((y) => y.rememberSlot(rec.key, ykSlot)).catch(() => {});
      rec.key = storage.handleKey(rec.handle, rec.name);
      addFile(rec);
      afterOpen(rec, blob);
      if (imported) toast(`Imported ${imported} entries`, 'ok');
      else toast(handle ? (storage.isDevice(handle) ? 'Vault created and saved on this device' : storage.isCloud(handle) ? `Vault created and saved to ${cloud.providerName(handle.cloud)}` : 'Vault created and saved') : 'Vault created. Remember to save it', handle ? 'ok' : 'warn');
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
  modal(importFile ? `Import ${importFile.name}` : 'Create new database', formEl = h('form', { onsubmit: submit, class: 'stack' },
    importFile ? h('p', { class: 'note' }, 'Imported files are unencrypted. After the vault is created, delete the original export file.') : null,
    h('label', { class: 'field' }, h('span', null, 'Database name'),
      h('input', { value: name, oninput: (e) => (name = e.target.value), autocomplete: 'off' })),
    h('label', { class: 'field' }, h('span', null, 'Master password'),
      passwordInput({ placeholder: 'Long and unique: a passphrase works well', onInput: (v) => { pw = v; meter.update(v); } })),
    meter,
    h('label', { class: 'field' }, h('span', null, 'Confirm master password'),
      passwordInput({ onInput: (v) => (pw2 = v) })),
    h('div', { class: 'row gap' },
      h('button', { type: 'button', class: 'btn small', onclick: async () => { await ensureWords(); fillGenerated(generatePassphrase({ words: 6, case: 'title', addNumber: true })); } }, icon('dice', 15), 'Suggest a passphrase')),
    h('label', { class: 'field' }, h('span', null, 'Save to'),
      h('select', { onchange: (e) => (target = e.target.value), ref: (el) => {
        // Connected cloud accounts are added as extra choices (only when cloud storage is on).
        if (cloud.enabled()) cloud.status().then((all) => { for (const a of all) if (!a.needsPassword) el.append(h('option', { value: `cloud:${a.provider}:${a.acct}` }, `${cloud.providerName(a.provider)} · ${a.label}`)); }, () => {});
      } },
        canPickFile ? h('option', { value: 'file', selected: target === 'file' }, 'A file I choose (.kdbx)') : null,
        device.supported ? h('option', { value: 'device', selected: target === 'device' }, 'This device (encrypted in browser storage)') : null)),
    storage.isDesktop ? ykSelect(0, (v) => (ykSlot = v)) : null,
    h('label', { class: 'field' }, h('span', null, 'Key file (optional second factor)'),
      h('select', { onchange: async (e) => {
        keyMode = e.target.value;
        keyInfo.textContent = '';
        if (keyMode === 'existing') {
          const f = await storage.openKeyFile();
          if (f) { keyFile = new Uint8Array(f.data); keyInfo.textContent = t(`Using ${f.name}`); }
          else { e.target.value = keyMode = 'none'; }
        }
        if (keyMode === 'generate') keyInfo.textContent = t('A new .keyx file will be created. You\'ll be asked where to save it.');
      } },
      h('option', { value: 'none' }, 'None (password only)'),
      h('option', { value: 'generate' }, 'Generate a new key file'),
      h('option', { value: 'existing' }, 'Use an existing file…'))),
    keyInfo,
    h('label', { class: 'field' }, h('span', null, 'Encryption strength'),
      h('select', { onchange: (e) => (preset = e.target.value) },
        Object.entries(KDF_PRESETS).map(([k, v]) => h('option', { value: k }, v.label)))),
    autoLockSelect(),
    err,
    h('div', { class: 'row end' },
      h('button', { type: 'button', class: 'btn', onclick: closeModal }, 'Cancel'),
      h('button', { type: 'submit', class: 'btn primary' }, importFile ? 'Import & save' : 'Create & save'))));
}

// ---------- workspace ----------
function addFile(rec) {
  S.files.push(rec);
  setActiveFile(rec);
  S.group = rec.db.getDefaultGroup();
  S.entry = null; S.filter = 'all'; S.search = ''; S.editing = false; // open on "All items", like KeeWeb
  S.lastActivity = Date.now();
  renderVault(app);
  snapshotSession();
}

// Warm up the passphrase word list in idle time once a vault is open (it's a local, precached chunk).
let wordsWarm = false;
function warmWords() {
  if (wordsWarm) return; wordsWarm = true;
  const go = () => import('./core/generator.js').then((m) => m.ensureWords()).catch(() => { wordsWarm = false; });
  (window.requestIdleCallback || ((f) => setTimeout(f, 1500)))(go);
}

/** After a file is opened or created: recent list, offline copy, other-tab check. */
async function afterOpen(rec, originalBytes) {
  warmWords();
  if (storage.isCloud(rec.handle)) {
    rec.lastSync = Date.now();
    rec.syncState = 'synced';
    setTimeout(() => syncNow(rec), 1500); // confirms it's current (or shows Offline if opened from the offline copy)
  }
  if (rec.handle && !storage.isDevice(rec.handle) && S.settings.rememberRecent) {
    if (storage.isCloud(rec.handle)) cloud.recentAdd(rec.handle); else recent.add(rec.handle, rec.name);
  }
  if (S.settings.cacheOpened && device.supported && rec.handle && !storage.isDevice(rec.handle) && originalBytes && rec.mtime !== -1) {
    device.putFile({ id: device.cacheIdFor(rec.key), name: rec.name, data: originalBytes, origin: 'cache', remoteMtime: rec.mtime ?? null }).catch(() => {});
  }
  if (storage.isDevice(rec.handle) && originalBytes && !(await device.getFile(rec.handle.device).catch(() => null))) {
    await device.putFile({ id: rec.handle.device, name: rec.name, data: originalBytes, origin: rec.handle.device.startsWith('cache:') ? 'cache' : 'device' }).catch(() => {});
    rec.mtime = (await device.getFile(rec.handle.device).catch(() => null))?.modified ?? null;
  }
  announce('open', rec.key);
}

async function closeFile(f, { force = false } = {}) {
  if (!force && f.dirty && !f.readOnly && !(await confirmBox('Unsaved changes', `Close ${f.name} without saving? Your changes will be lost.`, 'Close without saving', true))) return;
  S.files = S.files.filter((x) => x !== f);
  if (S.file === f) S.file = unlockedFiles()[0] || S.files[0] || null;
  S.entry = null; S.editing = false; S.filter = null;
  if (!S.files.length) return closeVault();
  if (!S.file.db) return renderUnlock({ name: S.file.name, data: S.file.lockedBlob, handle: S.file.handle, lockedFile: S.file });
  S.group = S.file.db.getDefaultGroup();
  renderVault(app);
  snapshotSession();
}

function closeVault() {
  endSession();
  stopTimers();
  clearClipboard();
  closeAllModals();
  S.files = []; S.file = null;
  Object.assign(S, { group: null, filter: null, entry: null, editing: false, search: '' });
  renderWelcome();
}

// ---------- stay unlocked across refreshes ----------
let sessionTimer = null;
let sessionFresh = false;
function sessionEnabled() {
  return S.settings.stayUnlocked && session.supported;
}
let snapRunning = false;
let snapAgain = false;
async function snapshotSession() {
  clearTimeout(sessionTimer);
  const files = unlockedFiles().filter((f) => !f.demo);
  if (!files.length || !sessionEnabled()) return;
  if (S.files.some((f) => !f.db)) return; // something is locked: don't keep anything
  if (snapRunning) { snapAgain = true; return; }
  snapRunning = true;
  try {
    do {
      snapAgain = false;
      sessionFresh = false;
      await session.store({
        files: unlockedFiles().filter((f) => !f.demo).map((f) => ({ db: f.db, meta: { fileName: f.name, readOnly: f.readOnly, dirty: f.dirty, convertedFrom: f.convertedFrom, mtime: f.mtime, key: f.key, active: f === S.file, handleObj: f.handle, ykSlot: f.ykSlot || 0 } })),
        expiresAt: session.expiryFrom(S.lastActivity, S.settings.autoLockMin),
      });
      sessionFresh = !snapAgain;
    } while (snapAgain && unlockedFiles().length && sessionEnabled());
  } catch {
    sessionFresh = false;
  } finally {
    snapRunning = false;
  }
}
function scheduleSnapshot() {
  sessionFresh = false;
  if (!sessionEnabled()) return;
  clearTimeout(sessionTimer);
  sessionTimer = setTimeout(snapshotSession, 0);
}
async function endSession() {
  clearTimeout(sessionTimer);
  sessionFresh = false;
  try { sessionStorage.removeItem('mxpass.sel'); } catch { /* ignore */ }
  await session.clear();
}
actions.sessionSetting = (on) => { if (on) snapshotSession(); else endSession(); };
actions.sessionTouch = () => {
  if (!S.db || !sessionEnabled()) return;
  try { sessionStorage.setItem('mxpass.sel', JSON.stringify({ f: S.file?.key || null, g: S.group?.uuid?.id || null, e: S.entry?.uuid?.id || null })); } catch { /* ignore */ }
};

async function tryRestore() {
  if (!sessionEnabled()) { session.purgeExpired(); return false; }
  const saved = await session.restore().catch(() => null);
  if (!saved?.length) return false;
  await ready();
  clear(app).appendChild(h('main', { class: 'welcome' }, h('div', { class: 'welcome-card' }, logo(56), h('p', { class: 'muted' }, 'Reopening your vaults…'))));
  try {
    let active = null;
    for (const { db, meta: m = {}, handle } of saved) {
      const rec = newFileRec({ db, name: m.fileName || 'vault.kdbx', handle: handle ?? null, readOnly: !!m.readOnly, dirty: !!m.dirty, convertedFrom: m.convertedFrom || null, mtime: m.mtime ?? null, key: m.key || storage.handleKey(handle, m.fileName), ykSlot: m.ykSlot || 0 });
      S.files.push(rec);
      if (m.active) active = rec;
    }
    setActiveFile(active || S.files[0]);
    let sel = null;
    try { sel = JSON.parse(sessionStorage.getItem('mxpass.sel') || 'null'); } catch { /* ignore */ }
    if (sel?.f) setActiveFile(S.files.find((f) => f.key === sel.f) || S.file);
    const db = S.db;
    S.group = (sel?.g && db.getGroup(new E.kdbxweb.KdbxUuid(sel.g))) || db.getDefaultGroup();
    S.entry = sel?.e ? [...db.getDefaultGroup().allEntries()].find((e) => e.uuid.id === sel.e) || null : null;
    Object.assign(S, { filter: null, search: '', editing: false, lastActivity: Date.now() });
    renderVault(app);
    toast(S.entry ? `Reopened: ${getField(S.entry, 'Title') || 'entry'}` : S.files.length > 1 ? `${S.files.length} vaults reopened` : 'Vault reopened', 'ok');
    snapshotSession();
    return true;
  } catch {
    S.files = []; S.file = null;
    await endSession();
    return false;
  }
}

// ---------- save / lock ----------
const autoSaveTimers = new Map();
function canAutoSave(f = S.file) {
  return !!(f && S.settings.autoSave && !f.readOnly && !f.demo && f.handle && !f.handle.download);
}
function markDirty(f = S.file) {
  if (!f || f.readOnly) return;
  f.dirty = true;
  autofillSync();
  actions.updateHeader?.();
  scheduleSnapshot();
  if (canAutoSave(f)) {
    clearTimeout(autoSaveTimers.get(f));
    autoSaveTimers.set(f, setTimeout(() => { if (f.db && f.dirty) save(false, true, f); }, storage.isCloud(f.handle) ? 2500 : 400));
  }
}

/** The file changed on disk / in another tab since we opened it: merge, overwrite or cancel. */
function askConflict(f, canMerge = true) {
  return new Promise((resolve) => {
    let close;
    const done = (v) => { close(); resolve(v); };
    close = modal('File changed elsewhere', h('div', { class: 'stack' },
      h('p', { class: 'muted' }, canMerge
        ? `${f.name} was changed by another app, device or tab since you opened it. Merging keeps both sets of changes (the newest version of each entry wins).`
        : `${f.name} was changed elsewhere, and that version can't be opened with your current master key (it may have been changed there), so the two can't be merged. Overwrite it with your version, or cancel and use "Save as" to keep both.`),
      h('div', { class: 'row end wrap' },
        h('button', { class: 'btn', onclick: () => done('cancel') }, 'Cancel'),
        h('button', { class: `btn ${canMerge ? 'danger' : 'primary'}`, onclick: () => done('overwrite') }, 'Overwrite'),
        canMerge ? h('button', { class: 'btn primary', onclick: () => done('merge') }, 'Merge & save') : null)), { onClose: () => resolve('cancel') });
  });
}

/** Saves of one vault never overlap: a save requested while another is running waits for it, then runs once. */
async function save(as = false, quiet = false, f = S.file) {
  if (!f) return false;
  if (as) return saveNow(true, quiet, f);
  if (f.saving) {
    f.saveQueued = f.saveQueued || f.saving.then(() => { f.saveQueued = null; return f.dirty || f.pendingUpload ? save(false, quiet, f) : true; });
    return f.saveQueued;
  }
  f.saving = saveNow(false, quiet, f).finally(() => { f.saving = null; });
  return f.saving;
}
async function saveNow(as, quiet, f) {
  if (!f?.db) return false;
  if (f.readOnly && !as) { toast('Opened read-only. Use "Save a copy as…" instead', 'warn'); return false; }
  try {
    // Cloud files are checked by the upload itself (see uploadToCloud), local files here.
    if (!as && f.handle && !f.handle.download && f.mtime && !storage.isCloud(f.handle)) {
      const cur = await storage.currentMtime(f.handle);
      if (cur && Math.abs(cur - f.mtime) > 1) {
        const choice = await askConflict(f);
        if (choice === 'cancel') return false;
        if (choice === 'merge') {
          const remoteBytes = await storage.readHandle(f.handle);
          const remote = await openDatabase(remoteBytes, f.db.credentials).catch(() => null);
          if (!remote) { toast('The changed file can\'t be opened with this master key, so it can\'t be merged', 'error'); return false; }
          if (!remote.getDefaultGroup().uuid.equals(f.db.getDefaultGroup().uuid)) { toast('The file on disk is a different database. Use Overwrite or Save as', 'error'); return false; }
          f.db.merge(remote);
          actions.rerender?.();
          toast('Merged changes from the other copy', 'ok');
        }
      }
    }
    let blob = await saveDatabase(f.db);
    let handle;
    if (as || !f.handle) handle = await storage.saveAs(f.name || 'vault.kdbx', blob, 'kdbx');
    else if (storage.isCloud(f.handle)) {
      try {
        setSync(f, 'syncing');
        const r = await uploadToCloud(f, blob, quiet);
        if (!r) { setSync(f, f.dirty ? 'pending' : 'synced'); return false; }
        handle = r.handle;
        blob = r.blob;
        f.lastSync = Date.now();
        f.syncState = 'synced';
        f.pendingUpload = false;
        if (S.settings.cacheOpened && device.supported) device.putFile({ id: device.cacheIdFor(f.key), name: f.name, data: blob, origin: 'cache', remoteMtime: r.mtime }).catch(() => {});
        f.mtime = r.mtime;
      } catch (e) {
        // Couldn't reach the cloud: keep the changes safe on this device and upload later.
        if (device.supported) await device.putFile({ id: device.cacheIdFor(f.key), name: f.name, data: blob, origin: 'cache', remoteMtime: f.mtime ?? null }).catch(() => {});
        f.pendingUpload = true;
        setSync(f, e.code === 'auth' ? 'auth' : e.code === 'offline' ? 'offline' : 'error');
        if (e.code === 'auth') cloudReconnectToast(f, e.message);
        else if (!quiet || !cloudOfflineWarned) toast(e.code === 'offline' ? `Saved on this device. Couldn't reach ${cloud.providerName(f.handle.cloud)}, so it will upload when you're back online` : `Saved on this device. ${e.message}`, 'warn');
        cloudOfflineWarned = true;
        return false;
      }
    } else handle = await storage.saveToHandle(f.handle, f.name, blob);
    if (!handle) return false;
    cloudOfflineWarned = false;
    if (f.readOnly) { toast('Copy saved', 'ok'); return true; }
    if (!handle.download) {
      f.handle = handle;
      f.name = storage.handleName(handle, f.name);
      f.key = storage.handleKey(handle, f.name);
      if (storage.isCloud(handle)) {
        if (S.settings.rememberRecent) cloud.recentAdd(handle);
      } else {
        f.mtime = await storage.currentMtime(handle);
        if (!storage.isDevice(handle) && S.settings.rememberRecent) recent.add(handle, f.name);
        if (!storage.isDevice(handle) && S.settings.cacheOpened && device.supported) device.putFile({ id: device.cacheIdFor(f.key), name: f.name, data: blob, origin: 'cache' }).catch(() => {});
      }
      f.demo = false;
    }
    if (device.supported && S.settings.backupsKeep > 0) device.addBackup(f.db.getDefaultGroup().uuid.id, f.name, blob, { keep: S.settings.backupsKeep }).catch(() => {});
    f.dirty = false;
    f.convertedFrom = null;
    actions.updateHeader?.();
    scheduleSnapshot();
    announce('saved', f.key);
    if (!quiet) toast(handle.download ? 'Downloaded encrypted copy' : storage.isDevice(handle) ? 'Saved on this device' : storage.isCloud(handle) ? `Saved to ${cloud.providerName(handle.cloud)}` : 'Saved', 'ok');
    return true;
  } catch (e) {
    toast(`Save failed: ${e.message}`, 'error');
    return false;
  }
}
let cloudOfflineWarned = false;

// ---------- cloud sync ----------
function setSync(f, state) {
  f.syncState = state;
  if (f === S.file) actions.updateHeader?.();
}
/**
 * Bring a cloud vault up to date in both directions: one cheap metadata request; if the cloud copy
 * changed (edited on another device), pull it and merge it in; if there are local changes, upload them.
 * Runs on "Sync now", when MXPass comes back to the foreground, and every few minutes while open.
 */
async function syncNow(f = S.file, { manual = false } = {}) {
  if (!f?.db || !storage.isCloud(f.handle) || f.readOnly) return;
  if (f.syncing) return f.syncing;
  f.syncing = (async () => {
    // Don't merge under someone's fingers: wait until the entry editor is closed.
    if (!manual && S.editing && f === S.file) return;
    if (f.dirty || f.pendingUpload) { await save(false, !manual, f); return; } // the upload merges remote changes itself
    setSync(f, 'syncing');
    try {
      const st = await cloud.stat(f.handle);
      if (st.rev && st.rev !== f.handle.rev) {
        const remote = await cloud.read(f.handle);
        const other = await openDatabase(remote.data, f.db.credentials).catch(() => null);
        if (!other || !other.getDefaultGroup().uuid.equals(f.db.getDefaultGroup().uuid)) {
          setSync(f, 'error');
          if (manual) toast('The cloud copy can\'t be opened with this master key (was it changed on another device?). Close and reopen the vault', 'warn');
          return;
        }
        f.db.merge(other);
        f.handle = { ...f.handle, rev: remote.handle.rev };
        if (S.settings.cacheOpened && device.supported) device.putFile({ id: device.cacheIdFor(f.key), name: f.name, data: remote.data, origin: 'cache', remoteMtime: remote.mtime }).catch(() => {});
        actions.rerender?.();
        scheduleSnapshot();
        toast(`Updated with changes from another device (${f.name})`, 'ok');
      } else if (manual) toast(`${f.name} is up to date`, 'ok');
      f.lastSync = Date.now();
      setSync(f, 'synced');
    } catch (e) {
      setSync(f, e.code === 'auth' ? 'auth' : e.code === 'offline' ? 'offline' : 'error');
      if (e.code === 'auth' && manual) cloudReconnectToast(f, e.message);
      else if (manual) toast(e.code === 'offline' ? 'You\'re offline. Changes stay on this device until you\'re back online' : `Sync failed: ${e.message}`, 'warn');
    }
  })().finally(() => { f.syncing = null; });
  return f.syncing;
}
let lastAutoSync = 0;
function autoSync() {
  if (document.visibilityState !== 'visible' || !navigator.onLine) return;
  if (Date.now() - lastAutoSync < 30000) return;
  lastAutoSync = Date.now();
  for (const f of unlockedFiles()) if (storage.isCloud(f.handle)) syncNow(f);
}
document.addEventListener('visibilitychange', autoSync);
setInterval(autoSync, 3 * 60000);

/** Fingerprint / face unlock for one vault on this device: show its state, turn it on or off. */
async function biometricModal(f = S.file) {
  if (!f?.db) return;
  const bio = await import('./platform/biometric.js');
  if (!(await bio.available())) return toast('This device has no fingerprint, face or PIN unlock that MXPass can use', 'warn');
  const on = await bio.has(f.key);
  const parts = E.credentialParts(f.db);
  let close;
  // Turning on: the first tap creates the passkey. Some devices (Safari on iPhone/iPad/Mac, some
  // Android phones) then need a second check, which the browser only allows from a new tap, so the
  // button becomes "Confirm". Every browser prompt starts inside the click handler, with no waiting.
  let step = null;
  const label = h('span', null, 'Turn on');
  const hint = h('p', { class: 'note', hidden: true, role: 'status' });
  const setLabel = (s) => { label.textContent = t(s); };
  const done = () => { close(); toast(`Fingerprint unlock is on for ${f.name}`, 'ok'); };
  const fail = (ex) => {
    turnOn.disabled = false;
    setLabel(step ? 'Confirm' : 'Turn on');
    if (ex?.code === 'cancelled') {
      if (step) hint.textContent = t('Tap Confirm and check your fingerprint or face once more to finish.');
      return;
    }
    step = null;
    hint.hidden = true;
    toast(ex?.message || String(ex), 'error');
  };
  const turnOn = h('button', { class: 'btn primary', disabled: parts.chalResp, onclick: () => {
    if (turnOn.disabled) return;
    turnOn.disabled = true;
    setLabel('Waiting for your fingerprint or face…');
    if (step) { step.confirm().then(done, fail); return; }
    bio.enable(f.key, f.name, parts).then((next) => {
      if (!next) return done();
      step = next;
      turnOn.disabled = false;
      setLabel('Confirm');
      hint.hidden = false;
      hint.textContent = t('Almost done: tap Confirm and check your fingerprint or face once more.');
      turnOn.focus();
    }, fail);
  } }, icon('finger', 16), label);
  close = modal('Fingerprint / face unlock', h('div', { class: 'stack' },
    h('p', { class: 'muted' }, on
      ? `On for ${f.name} on this device. You can still unlock with your master password at any time.`
      : `Unlock ${f.name} on this device with your fingerprint, face or device PIN (Windows Hello, Touch ID, Android). Your master key is encrypted with a key only this device's secure hardware can produce after a successful check. Nothing leaves the device.`),
    on ? null : h('p', { class: 'note small' }, 'Anyone who can unlock this device with their fingerprint or face will be able to open this vault. Keep your master password: you still need it on other devices, and if the master key changes.'),
    parts.chalResp ? h('p', { class: 'error-text' }, 'This vault uses a YubiKey, which fingerprint unlock can\'t replace.') : null,
    hint,
    h('div', { class: 'row end wrap' },
      h('button', { class: 'btn', onclick: () => close() }, 'Close'),
      on
        ? h('button', { class: 'btn danger', onclick: async () => { await bio.remove(f.key); close(); toast('Fingerprint unlock turned off for this vault'); } }, 'Turn off')
        : turnOn)));
}

/**
 * Upload a vault to its cloud file without fuss. The upload only replaces the revision we last saw;
 * if someone changed the file elsewhere in the meantime (another device, another app), we download
 * their version, merge it into ours automatically (KeePass merge: newest version of each entry wins,
 * history is kept, nothing is lost) and upload the result. Brief network errors are retried in the
 * connector. If the sign-in expired and the user just clicked Save, the sign-in window opens straight away.
 * Resolves with { handle, mtime, blob } or null (cancelled); throws on errors (caller keeps a local copy).
 */
async function uploadToCloud(f, blob, quiet) {
  let mergedFrom = 0;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const r = await cloud.write(f.handle, blob);
      if (mergedFrom) toast(`Merged changes made on another device and saved to ${cloud.providerName(f.handle.cloud)}`, 'ok');
      return { ...r, blob };
    } catch (e) {
      if (e.code === 'conflict') {
        const remote = await cloud.read(f.handle);
        const other = await openDatabase(remote.data, f.db.credentials).catch(() => null);
        if (other && other.getDefaultGroup().uuid.equals(f.db.getDefaultGroup().uuid)) {
          f.db.merge(other);
          f.handle = { ...f.handle, rev: remote.handle.rev };
          blob = await saveDatabase(f.db);
          mergedFrom++;
          actions.rerender?.();
          continue;
        }
        // Can't merge (master key changed elsewhere, or a different database): ask once.
        const choice = await askConflict(f, false);
        if (choice !== 'overwrite') return null;
        return { ...(await cloud.write(f.handle, blob, { force: true })), blob };
      }
      if (e.code === 'auth' && attempt === 0 && !quiet && navigator.userActivation?.isActive) {
        const { connectFlow } = await import('./ui/cloudui.js');
        await connectFlow(f.handle.cloud).catch(() => { throw e; });
        continue;
      }
      throw e;
    }
  }
  throw new Error('The file keeps changing elsewhere. Try saving again in a moment.');
}
/** Cloud sign-in expired: offer a one-click reconnect (needs a click to open the sign-in window). */
function cloudReconnectToast(f, message) {
  document.querySelector('.cloud-reconnect')?.remove();
  const bar = h('div', { class: 'toast warn cloud-reconnect' }, `${message} `,
    h('button', { class: 'btn small', onclick: async () => {
      bar.remove();
      const { connectFlow } = await import('./ui/cloudui.js');
      connectFlow(f.handle.cloud).then(() => save(false, false, f), () => {});
    } }, 'Reconnect'));
  overlayRoot().appendChild(bar);
  setTimeout(() => bar.remove(), 20000);
}
/** Save a copy of a vault into a connected cloud account and keep working on that copy. */
async function saveToCloud(f = S.file) {
  if (!f?.db) return;
  const { chooseCloudAccount } = await import('./ui/cloudui.js');
  const a = await chooseCloudAccount();
  if (!a) return;
  try {
    const blob = await saveDatabase(f.db);
    toast(`Uploading to ${cloud.providerName(a.provider)}…`);
    const { handle, mtime } = await cloud.create(a.provider, a.acct, f.name.endsWith('.kdbx') ? f.name : `${f.name}.kdbx`, blob);
    Object.assign(f, { handle, name: handle.name, key: storage.handleKey(handle, handle.name), mtime, dirty: false, readOnly: false, demo: false, convertedFrom: null });
    if (S.settings.rememberRecent) cloud.recentAdd(handle);
    if (S.settings.cacheOpened && device.supported) device.putFile({ id: device.cacheIdFor(f.key), name: f.name, data: blob, origin: 'cache', remoteMtime: mtime }).catch(() => {});
    actions.updateHeader?.();
    actions.rerender?.();
    scheduleSnapshot();
    toast(`Saved to ${cloud.providerName(a.provider)}: ${handle.path || handle.name}`, 'ok');
  } catch (e) {
    toast(`Upload failed: ${e.message}`, 'error');
  }
}
// Back online: upload cloud vaults that were saved only on this device meanwhile.
window.addEventListener('online', () => {
  for (const f of unlockedFiles()) if (storage.isCloud(f.handle) && (f.pendingUpload || f.dirty) && !f.readOnly) save(false, true, f);
});

async function saveAll() {
  for (const f of unlockedFiles()) if (f.dirty && !f.readOnly) await save(false, true, f);
  toast('All vaults saved', 'ok');
}
function downloadCopy(f = S.file) {
  if (!f?.db) return;
  saveDatabase(f.db).then((blob) => storage.downloadFile(f.name.endsWith('.kdbx') ? f.name : `${f.name}.kdbx`, blob));
}

/** KeeWeb-style: lock every open file at once. */
async function lock() {
  if (!unlockedFiles().length) return;
  stopTimers();
  closeAllModals();
  document.querySelector('.menu')?.remove();
  clearClipboard();
  await endSession();
  for (const f of unlockedFiles()) {
    if (autoSaveTimers.has(f) && f.dirty && canAutoSave(f)) { clearTimeout(autoSaveTimers.get(f)); await save(false, true, f); }
    try {
      f.lockedBlob = await saveDatabase(f.db); // encrypted with that file's master key
      f.db = null;
    } catch (e) {
      toast(`Lock failed for ${f.name}: ${e.message}`, 'error');
    }
  }
  S.entry = null; S.group = null; S.editing = false;
  autofillSync();
  const f = S.file && !S.file.db ? S.file : S.files.find((x) => !x.db);
  if (f) renderUnlock({ name: f.name, data: f.lockedBlob, handle: f.handle, lockedFile: f });
}
function unlockFile(f) {
  setActiveFile(f);
  renderUnlock({ name: f.name, data: f.lockedBlob, handle: f.handle, lockedFile: f });
}

Object.assign(actions, {
  save, saveAll, lock, closeVault, closeFile, markDirty, canAutoSave, downloadCopy, unlockFile, saveToCloud, openCloud: openCloudFlow, cloudOn: () => cloud.enabled(),
  biometric: biometricModal, bioOn: () => !!S.bioAvailable, syncNow, autofillSync,
  // Switch language without reloading: rebuild the current screen in the new language.
  relocalize: async () => {
    await loadLanguage(S.settings.lang);
    closeAllModals();
    if (unlockedFiles().length && S.screen !== 'locked') renderVault(app); else renderWelcome();
    toast(t('Language changed'), 'ok');
  },
  emergencyKit: async (f = S.file) => { if (f?.db) (await import('./ui/emergency.js')).emergencyKitModal(f, E.credentialParts(f.db)); },
  openAnother: openFlow, newDatabase: () => createFlow(), openDemo, showOpenScreen: renderWelcome,
});

// ---------- global security behaviour ----------
let lastTouch = 0;
for (const ev of ['mousemove', 'mousedown', 'keydown', 'touchstart', 'wheel']) {
  window.addEventListener(ev, () => {
    S.lastActivity = Date.now();
    if (unlockedFiles().length && sessionEnabled() && S.lastActivity - lastTouch > 30000) {
      lastTouch = S.lastActivity;
      session.touch(session.expiryFrom(S.lastActivity, S.settings.autoLockMin));
    }
  }, { passive: true });
}
setInterval(() => {
  if (unlockedFiles().length && Date.now() - S.lastActivity > clampAutoLock(S.settings.autoLockMin) * 60000) lock();
}, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden && unlockedFiles().length && S.settings.lockOnHide) lock();
});
window.addEventListener('keydown', (e) => {
  const mod = e.ctrlKey || e.metaKey;
  if (e.key === 'Escape') {
    const menu = document.querySelector('.menu');
    if (menu) { menu.remove(); return; }
    if (escapeTop()) return;
  }
  if (mod && e.key.toLowerCase() === 'o' && !topModal()) { e.preventDefault(); openFlow(); return; }
  if (!S.db) return;
  if (mod) {
    const k = e.key.toLowerCase();
    if (k === 's') { e.preventDefault(); if (e.shiftKey) saveAll(); else save(); return; }
    if (k === 'l') { e.preventDefault(); lock(); return; }
    if (k === 'f') { e.preventDefault(); actions.focusSearch?.(); return; }
    if (k === 'n' && !topModal()) { e.preventDefault(); actions.addEntry?.(); return; }
  }
  actions.keyCommand?.(e);
});
// Switching apps / closing the tab: write pending auto-saves now instead of waiting for the timer
// (phones often freeze background tabs, which would leave the change unsaved).
function flushAutoSaves() {
  for (const [f, t] of autoSaveTimers) {
    clearTimeout(t);
    autoSaveTimers.delete(f);
    if (f.db && f.dirty && canAutoSave(f)) save(false, true, f);
  }
}
document.addEventListener('visibilitychange', () => { if (document.visibilityState === 'hidden') flushAutoSaves(); });
window.addEventListener('pagehide', flushAutoSaves);

// Phones: the system Back button/gesture closes an open entry and returns to the list.
window.addEventListener('popstate', () => actions.mobileBack?.());
window.addEventListener('beforeunload', (e) => {
  const unsaved = S.files.some((f) => f.dirty && !f.readOnly && !f.demo);
  if (unsaved && !(sessionEnabled() && sessionFresh)) { e.preventDefault(); e.returnValue = ''; }
});
// Drop .kdbx / .kdb / .xml / .csv files onto the open screen.
window.addEventListener('dragover', (e) => { if (e.dataTransfer?.types?.includes('Files')) e.preventDefault(); });
window.addEventListener('drop', async (e) => {
  if (!e.dataTransfer?.files?.length) return;
  e.preventDefault();
  if (S.screen !== 'welcome') return;
  const f = e.dataTransfer.files[0];
  openPicked({ name: f.name, data: await f.arrayBuffer(), handle: null, mtime: f.lastModified });
});

// Installed app: open .kdbx files from the operating system ("Open with MXPass").
if ('launchQueue' in window) {
  window.launchQueue.setConsumer(async (params) => {
    const fh = params.files?.[0];
    if (!fh) return;
    try {
      const f = await fh.getFile();
      openPicked({ name: f.name, data: await f.arrayBuffer(), handle: fh, mtime: f.lastModified });
    } catch (err) { toast(`Can't open that file: ${err.message}`, 'error'); }
  });
}

// Offline support for the hosted web app (no-op in desktop builds).
offline.init({ notify: toast });
offline.onChange(renderNetPills);

// App shortcuts from the installed app's menu (?action=new | generator | open).
const startParams = new URLSearchParams(location.search);
const startAction = startParams.get('action') || (startParams.has('shared') ? 'shared' : null);

/** A file shared to the installed app (Android share sheet). The offline worker parks it briefly in
 *  this device's cache; read it once, then delete it. */
async function openShared() {
  if (!('caches' in window)) return;
  const c = await caches.open('mxshare');
  const keys = await c.keys();
  let opened = false;
  for (const k of keys) {
    const r = await c.match(k);
    await c.delete(k);
    if (!r || opened) continue;
    opened = true;
    openPicked({ name: decodeURIComponent(r.headers.get('x-name') || 'vault.kdbx'), data: await r.arrayBuffer(), handle: null, mtime: +r.headers.get('x-mtime') || Date.now() });
  }
  if (!opened) toast('Nothing was shared. Share a .kdbx file to MXPass from your Files app', 'warn');
}

loadLanguage(S.settings.lang).catch(() => {}).then(() => tryRestore()).then(async (ok) => {
  if (!ok) await renderWelcome();
  warmUp();
  if (startAction === 'shared') await openShared().catch((e) => toast(`Couldn't open the shared file: ${e.message}`, 'error'));
  else if (startAction === 'new') createFlow();
  else if (startAction === 'open') openFlow();
  else if (startAction === 'generator') (await import('./ui/dialogs.js')).generatorModal();
  if (startAction) history.replaceState(null, '', location.pathname);
});
