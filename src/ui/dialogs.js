import qrcode from 'qrcode-generator';
import jsQR from 'jsqr';
import { h, clear, icon, logo } from './dom.js';
import {
  S, actions, VERSION, modal, closeModal, confirmBox, toast, copy, passwordInput, strengthMeter, put,
  fmtDate, storeSettings, applyTheme, glyph, customIconUrl, itemIcon,
} from './common.js';
import {
  kdbxweb, getField, setField, changeMasterKey, generateKeyFile, getSecurity, setSecurity, recycleBin,
  openDatabase, makeCredentials, mergeDatabases, binaryBytes,
} from '../core/vault.js';
import { SETS, DEFAULT_PW_OPTS, DEFAULT_PHRASE_OPTS, generatePassword, generatePassphrase, poolEntropyBits, passphraseEntropyBits } from '../core/generator.js';
import { auditVault } from '../core/health.js';
import { parseOtp, toOtpUri, randomSecret } from '../core/otp.js';
import { STANDARD_ICONS, GLYPHS } from '../core/icons.js';
import { allTemplates, templatesGroup, ensureTemplatesGroup } from '../core/templates.js';
import { isKdb, convertKdb } from '../core/kdb.js';
import * as storage from '../platform/storage.js';
import * as recent from '../platform/recent.js';
import * as offline from '../platform/offline.js';

// ---------- password / passphrase generator ----------
export function generatorModal(onUse) {
  let mode = 'password';
  const o = { ...DEFAULT_PW_OPTS };
  const p = { ...DEFAULT_PHRASE_OPTS };
  try {
    const saved = JSON.parse(localStorage.getItem('mxpass.gen2') || '{}');
    Object.assign(o, saved.o || {}); Object.assign(p, saved.p || {}); mode = saved.mode || mode;
  } catch { /* ignore */ }
  const out = h('div', { class: 'gen-out mono' });
  const bits = h('span', { class: 'muted small' });
  const opts = h('div', { class: 'stack' });
  let current = '';
  const persist = () => { try { localStorage.setItem('mxpass.gen2', JSON.stringify({ o, p, mode })); } catch { /* ignore */ } };
  const regen = () => {
    try { current = mode === 'password' ? generatePassword(o) : generatePassphrase(p); } catch (x) { current = ''; out.textContent = x.message; return; }
    out.textContent = current;
    bits.textContent = `~${mode === 'password' ? poolEntropyBits(o) : passphraseEntropyBits(p)} bits of entropy`;
    persist();
  };
  const tabs = h('div', { class: 'seg' });
  const renderOpts = () => {
    clear(tabs);
    for (const [k, label] of [['password', 'Password'], ['passphrase', 'Passphrase']]) {
      tabs.append(h('button', { class: `seg-btn ${mode === k ? 'on' : ''}`, onclick: () => { mode = k; renderOpts(); regen(); } }, label));
    }
    clear(opts);
    if (mode === 'password') {
      const lenLabel = h('span', null, `Length: ${o.length}`);
      put(opts,
        h('label', { class: 'field' }, lenLabel,
          h('input', { type: 'range', min: 4, max: 128, value: o.length, oninput: (e) => { o.length = +e.target.value; lenLabel.textContent = `Length: ${o.length}`; regen(); } })),
        h('div', { class: 'checks' }, Object.entries(SETS).map(([k, v]) =>
          h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: o[k], onchange: (e) => { o[k] = e.target.checked; regen(); } }), v.label))),
        h('div', { class: 'checks' },
          h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: o.excludeAmbiguous, onchange: (e) => { o.excludeAmbiguous = e.target.checked; regen(); } }), 'Avoid look-alikes (l 1 O 0)'),
          h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: o.atLeastOne, onchange: (e) => { o.atLeastOne = e.target.checked; regen(); } }), 'At least one of each type')),
        h('div', { class: 'grid2' },
          h('label', { class: 'field' }, h('span', null, 'Also include'), h('input', { value: o.custom, placeholder: 'e.g. €£', oninput: (e) => { o.custom = e.target.value; regen(); } })),
          h('label', { class: 'field' }, h('span', null, 'Exclude characters'), h('input', { value: o.exclude, placeholder: 'e.g. %&', oninput: (e) => { o.exclude = e.target.value; regen(); } }))));
    } else {
      const wl = h('span', null, `Words: ${p.words}`);
      put(opts,
        h('label', { class: 'field' }, wl,
          h('input', { type: 'range', min: 3, max: 12, value: p.words, oninput: (e) => { p.words = +e.target.value; wl.textContent = `Words: ${p.words}`; regen(); } })),
        h('div', { class: 'grid2' },
          h('label', { class: 'field' }, h('span', null, 'Separator'), h('input', { value: p.separator, maxlength: 3, oninput: (e) => { p.separator = e.target.value; regen(); } })),
          h('label', { class: 'field' }, h('span', null, 'Case'),
            h('select', { onchange: (e) => { p.case = e.target.value; regen(); } },
              [['lower', 'lowercase'], ['title', 'Title Case'], ['upper', 'UPPERCASE']].map(([v, l]) => h('option', { value: v, selected: p.case === v }, l))))),
        h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: p.addNumber, onchange: (e) => { p.addNumber = e.target.checked; regen(); } }), 'Add a digit'),
        h('p', { class: 'muted small' }, 'Uses the EFF long wordlist (7,776 words).'));
    }
  };
  modal('Generator', h('div', { class: 'stack' },
    tabs, out,
    h('div', { class: 'row between' }, bits,
      h('div', { class: 'row gap' },
        h('button', { class: 'btn small', onclick: regen }, icon('refresh', 15), 'New'),
        h('button', { class: 'btn small', onclick: () => copy(current, 'Password') }, icon('copy', 15), 'Copy'))),
    opts,
    onUse ? h('div', { class: 'row end' }, h('button', { class: 'btn primary', onclick: () => { onUse(current); closeModal(); } }, 'Use this')) : null));
  renderOpts();
  regen();
}

// ---------- password health ----------
export function healthModal() {
  const r = auditVault(S.db);
  const item = (e, extra) => h('button', { class: 'health-item', onclick: () => { closeModal(); actions.selectEntry(e); } },
    h('span', { class: 'entry-title' }, getField(e, 'Title') || '(untitled)'), h('span', { class: 'muted small' }, extra));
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

// ---------- app settings ----------
export function settingsModal() {
  const s = S.settings;
  const num = (k, label, min, max, hint) => h('label', { class: 'field' }, h('span', null, label),
    h('input', { type: 'number', min, max, value: s[k], onchange: (e) => { s[k] = Math.max(min, Math.min(max, +e.target.value || 0)); storeSettings(); } }),
    h('small', { class: 'muted' }, hint));
  const chk = (k, label, after) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s[k], onchange: (e) => { s[k] = e.target.checked; storeSettings(); after?.(e.target.checked); } }), label);
  modal('Settings', h('div', { class: 'stack' },
    h('h3', { class: 'sec-title' }, 'Appearance'),
    h('label', { class: 'field' }, h('span', null, 'Theme'),
      h('select', { onchange: (e) => { s.theme = e.target.value; storeSettings(); applyTheme(); } },
        [['light', 'Off-white'], ['dark', 'Dark'], ['system', 'Match system']].map(([v, l]) => h('option', { value: v, selected: s.theme === v }, l)))),
    chk('maskPasswords', 'Hide passwords by default', () => actions.rerender?.()),
    chk('showUsernames', 'Show usernames in the entry list', () => actions.rerender?.()),
    h('h3', { class: 'sec-title' }, 'Security'),
    num('autoLockMin', 'Auto-lock after inactivity (minutes)', 0, 240, '0 turns auto-lock off. Locking keeps unsaved changes encrypted in memory.'),
    num('clipboardSec', 'Clear clipboard after (seconds)', 0, 600, '0 keeps copied values in the clipboard.'),
    chk('lockOnHide', 'Lock when the window is minimized or hidden'),
    chk('stayUnlocked', 'Stay unlocked when the page is refreshed (until auto-lock)', (on) => actions.sessionSetting?.(on)),
    h('small', { class: 'muted' }, 'Keeps the open vault sealed with AES-256 on this device, for this browser tab only. Your master password is never stored, and nothing is sent anywhere. Lock or Close ends it.'),
    offline.state.supported ? [
      h('h3', { class: 'sec-title' }, 'Offline'),
      h('p', { class: 'muted small' }, offline.state.ready
        ? 'MXPass is stored on this device and opens without internet. Your vault files stay wherever you keep them. Nothing is uploaded.'
        : 'Getting MXPass ready to work offline…'),
      h('div', { class: 'row gap wrap' },
        offline.state.persisted
          ? h('span', { class: 'pill ok' }, icon('check', 13), 'Offline copy kept permanently')
          : h('button', { class: 'btn small', onclick: async (e) => {
            const ok = await offline.requestPersist();
            toast(ok ? 'Offline copy will be kept' : 'Your browser decides when to keep it. Installing MXPass as an app helps', ok ? 'ok' : 'warn');
            if (ok) e.target.replaceWith(h('span', { class: 'pill ok' }, icon('check', 13), 'Offline copy kept permanently'));
          } }, 'Keep offline copy permanently'),
        offline.state.canInstall ? h('button', { class: 'btn small', onclick: () => offline.install() }, icon('download', 14), 'Install as app') : null,
        offline.state.installed ? h('span', { class: 'pill ok' }, icon('check', 13), 'Installed') : null),
    ] : null,
    h('h3', { class: 'sec-title' }, 'Files'),
    chk('autoSave', 'Auto-save changes to the file (when it can be saved in place)'),
    recent.supported ? chk('rememberRecent', 'Remember recently opened databases (file locations only)', (on) => recent.setEnabled(on)) : null,
    h('p', { class: 'muted small' }, `Storage: ${storage.backend === 'native' ? 'desktop app (saves directly to disk)' : storage.backend === 'fsa' ? 'saves directly to your file' : 'downloads a new encrypted copy on each save'}`)));
}

// ---------- about ----------
export function aboutModal() {
  modal('About MXPass', h('div', { class: 'stack about' },
    h('div', { class: 'row gap' }, logo(48), h('div', null, h('h3', null, `MXPass ${VERSION}`), h('p', { class: 'muted' }, 'Made by Markmix Digital'))),
    h('ul', { class: 'facts' },
      h('li', null, 'Fully offline. The app never contacts a server, and its Content Security Policy blocks connections to any outside address.'),
      h('li', null, 'Opens KeePass KDBX 3.1 / 4.x and KeePass 1.x (.kdb) files, and saves KDBX 4, the same format KeePass, KeePassXC and KeePassDX use.'),
      h('li', null, 'Argon2id / Argon2d / AES-KDF, ChaCha20 or AES-256, HMAC-SHA256 integrity.'),
      h('li', null, 'Passwords stay XOR-protected in memory, the clipboard auto-clears, and the vault auto-locks.'),
      h('li', null, 'No telemetry, accounts or analytics. After it loads, the app is blocked from making any network request at all.'),
      h('li', null, 'Works offline: the app is cached on your device; your vault files are never cached, copied or uploaded.')),
    h('p', { class: 'muted small' }, 'Open-source components: kdbxweb, hash-wasm, aes-js, jsQR, qrcode-generator, EFF wordlist.')));
}

// ---------- change master key ----------
export function changeKeyModal() {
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
    actions.markDirty();
    await actions.save();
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

// ---------- database settings (KeePassDX "Database settings") ----------
export function dbSettingsModal() {
  const db = S.db;
  const m = db.meta;
  const sec = getSecurity(db);
  const st = {
    name: m.name || db.getDefaultGroup().name || '', desc: m.desc || '', defaultUser: m.defaultUser || '', color: m.color || '',
    recycle: !!m.recycleBinEnabled, historyMaxItems: m.historyMaxItems ?? 10, historyMaxSizeMiB: Math.round(((m.historyMaxSize ?? 6291456) / 1048576) * 10) / 10,
    ...sec,
  };
  const groups = [];
  const walk = (g, d) => { groups.push([g, d]); g.groups.forEach((c) => walk(c, d + 1)); };
  walk(db.getDefaultGroup(), 0);
  const tg = templatesGroup(db);
  let tplSel = tg ? groups.findIndex(([g]) => g === tg) : -1;
  const kdfBox = h('div', { class: 'stack' });
  const renderKdf = () => {
    clear(kdfBox);
    if (st.kdf === 'aes') {
      put(kdfBox, h('label', { class: 'field' }, h('span', null, 'Transformation rounds'),
        h('input', { type: 'number', min: 1000, value: st.rounds || 600000, onchange: (e) => (st.rounds = +e.target.value) })),
      h('p', { class: 'muted small' }, 'AES-KDF is the legacy option. Argon2id resists GPU cracking far better.'));
    } else {
      if (!st.memoryMiB) Object.assign(st, { memoryMiB: 64, iterations: 4, parallelism: 2 });
      put(kdfBox, h('div', { class: 'grid3' },
        h('label', { class: 'field' }, h('span', null, 'Memory (MiB)'), h('input', { type: 'number', min: 1, max: 4096, value: st.memoryMiB, onchange: (e) => (st.memoryMiB = +e.target.value) })),
        h('label', { class: 'field' }, h('span', null, 'Iterations'), h('input', { type: 'number', min: 1, max: 1000, value: st.iterations, onchange: (e) => (st.iterations = +e.target.value) })),
        h('label', { class: 'field' }, h('span', null, 'Parallelism'), h('input', { type: 'number', min: 1, max: 16, value: st.parallelism, onchange: (e) => (st.parallelism = +e.target.value) }))));
    }
  };
  renderKdf();
  const ro = S.readOnly;
  const close = modal('Database settings', h('form', { class: 'stack', onsubmit: (e) => {
    e.preventDefault();
    if (ro) return close();
    m.name = st.name.trim() || 'Vault';
    db.getDefaultGroup().name = m.name;
    m.desc = st.desc;
    m.defaultUser = st.defaultUser;
    m.color = st.color || undefined;
    m.recycleBinEnabled = st.recycle;
    m.historyMaxItems = Math.max(-1, st.historyMaxItems | 0);
    m.historyMaxSize = Math.max(0, Math.round(st.historyMaxSizeMiB * 1048576));
    m.entryTemplatesGroup = tplSel >= 0 ? groups[tplSel][0].uuid : new kdbxweb.KdbxUuid();
    m.entryTemplatesGroupChanged = new Date();
    try { setSecurity(db, st); } catch (x) { return toast(x.message, 'error'); }
    close();
    actions.markDirty();
    actions.rerender();
    toast('Database settings updated', 'ok');
  } },
    h('h3', { class: 'sec-title' }, 'General'),
    h('label', { class: 'field' }, h('span', null, 'Name'), h('input', { value: st.name, oninput: (e) => (st.name = e.target.value) })),
    h('label', { class: 'field' }, h('span', null, 'Description'), h('textarea', { rows: 2, oninput: (e) => (st.desc = e.target.value) }, st.desc)),
    h('div', { class: 'grid2' },
      h('label', { class: 'field' }, h('span', null, 'Default username'), h('input', { value: st.defaultUser, oninput: (e) => (st.defaultUser = e.target.value) })),
      h('label', { class: 'field' }, h('span', null, 'Database colour'),
        h('div', { class: 'row gap' },
          h('input', { type: 'color', value: st.color || '#7c5cff', oninput: (e) => (st.color = e.target.value) }),
          h('button', { type: 'button', class: 'btn small', onclick: () => (st.color = '') }, 'None')))),
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: st.recycle, onchange: (e) => (st.recycle = e.target.checked) }), 'Use a recycle bin (deleted items can be restored)'),
    h('label', { class: 'field' }, h('span', null, 'Templates group'),
      h('select', { onchange: (e) => (tplSel = +e.target.value) },
        h('option', { value: -1, selected: tplSel < 0 }, 'None'),
        groups.map(([g, d], i) => h('option', { value: i, selected: i === tplSel }, `${' '.repeat(d)}${g.name}`)))),
    h('h3', { class: 'sec-title' }, 'History'),
    h('div', { class: 'grid2' },
      h('label', { class: 'field' }, h('span', null, 'Max versions per entry'), h('input', { type: 'number', min: -1, value: st.historyMaxItems, onchange: (e) => (st.historyMaxItems = +e.target.value) }), h('small', { class: 'muted' }, '-1 = unlimited')),
      h('label', { class: 'field' }, h('span', null, 'Max history size (MiB)'), h('input', { type: 'number', min: 0, step: 0.5, value: st.historyMaxSizeMiB, onchange: (e) => (st.historyMaxSizeMiB = +e.target.value) }))),
    h('h3', { class: 'sec-title' }, 'Security'),
    h('p', { class: 'muted small' }, `File format: KDBX ${sec.version}${sec.version.startsWith('3') ? ' (saved as KDBX 4 when you change security settings)' : ''}`),
    h('div', { class: 'grid2' },
      h('label', { class: 'field' }, h('span', null, 'Encryption'),
        h('select', { onchange: (e) => (st.cipher = e.target.value) },
          h('option', { value: 'chacha20', selected: st.cipher === 'chacha20' }, 'ChaCha20 (256-bit)'),
          h('option', { value: 'aes', selected: st.cipher === 'aes' }, 'AES (256-bit)'))),
      h('label', { class: 'field' }, h('span', null, 'Compression'),
        h('select', { onchange: (e) => (st.compression = e.target.value) },
          h('option', { value: 'gzip', selected: st.compression === 'gzip' }, 'GZip'),
          h('option', { value: 'none', selected: st.compression === 'none' }, 'None')))),
    h('label', { class: 'field' }, h('span', null, 'Key derivation'),
      h('select', { onchange: (e) => { st.kdf = e.target.value; renderKdf(); } },
        h('option', { value: 'argon2id', selected: st.kdf === 'argon2id' }, 'Argon2id (recommended)'),
        h('option', { value: 'argon2d', selected: st.kdf === 'argon2d' }, 'Argon2d'),
        h('option', { value: 'aes', selected: st.kdf === 'aes' }, 'AES-KDF (legacy)'))),
    kdfBox,
    h('p', { class: 'muted small' }, 'Twofish is not available in MXPass. Databases encrypted with Twofish must be converted in KeePass or KeePassXC first.'),
    h('div', { class: 'row end sticky-actions' },
      h('button', { type: 'button', class: 'btn', onclick: () => close() }, ro ? 'Close' : 'Cancel'),
      ro ? null : h('button', { type: 'submit', class: 'btn primary' }, 'Apply'))), { wide: true });
}

// ---------- icon picker ----------
export function iconPicker(item, onPick) {
  const db = S.db;
  const grid = h('div', { class: 'icon-grid' });
  STANDARD_ICONS.forEach(([name, g], i) => grid.append(h('button', {
    type: 'button', class: `icon-cell ${!item.customIcon && (item.icon ?? 0) === i ? 'on' : ''}`, title: name,
    onclick: () => { onPick({ icon: i, customIcon: undefined }); closeModal(); },
  }, glyph(GLYPHS[g], 22))));
  const custom = h('div', { class: 'icon-grid' });
  for (const [id] of db.meta.customIcons) {
    const url = customIconUrl(db, new kdbxweb.KdbxUuid(id));
    custom.append(h('button', {
      type: 'button', class: `icon-cell ${item.customIcon?.id === id ? 'on' : ''}`,
      onclick: () => { onPick({ customIcon: new kdbxweb.KdbxUuid(id) }); closeModal(); },
    }, h('img', { src: url, alt: '', width: 22, height: 22 })));
  }
  modal('Choose icon', h('div', { class: 'stack' },
    grid,
    h('div', { class: 'row between' }, h('h3', { class: 'sec-title' }, 'Custom icons'),
      S.readOnly ? null : h('button', { type: 'button', class: 'btn small', onclick: async () => {
        const f = await storage.openKeyFile();
        if (!f) return;
        if (f.data.byteLength > 512 * 1024) return toast('Icon is too large (max 512 KB)', 'warn');
        const bytes = new Uint8Array(f.data);
        const isImg = (bytes[0] === 0x89 && bytes[1] === 0x50) || (bytes[0] === 0xff && bytes[1] === 0xd8) || (bytes[0] === 0x47 && bytes[1] === 0x49) || (bytes[0] === 0 && bytes[2] === 1) || (bytes[0] === 0x52 && bytes[1] === 0x49);
        if (!isImg) return toast('Use a PNG, JPEG, GIF, WebP or ICO image', 'warn');
        const id = kdbxweb.KdbxUuid.random();
        db.meta.customIcons.set(id.id, { data: f.data, name: f.name.replace(/\.[^.]+$/, ''), lastModified: new Date() });
        onPick({ customIcon: id });
        closeModal();
      } }, icon('upload', 15), 'Upload image…')),
    custom.childElementCount ? custom : h('p', { class: 'muted small' }, 'No custom icons in this database.')), { wide: true });
}

// ---------- QR helpers ----------
function qrSvg(text, size = 220) {
  const qr = qrcode(0, 'M');
  qr.addData(text);
  qr.make();
  const n = qr.getModuleCount();
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `-2 -2 ${n + 4} ${n + 4}`);
  svg.setAttribute('width', size);
  svg.setAttribute('height', size);
  svg.setAttribute('shape-rendering', 'crispEdges');
  const bg = document.createElementNS(ns, 'rect');
  for (const [k, v] of Object.entries({ x: -2, y: -2, width: n + 4, height: n + 4, fill: '#ffffff' })) bg.setAttribute(k, v);
  svg.appendChild(bg);
  let d = '';
  for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
  const p = document.createElementNS(ns, 'path');
  p.setAttribute('d', d);
  p.setAttribute('fill', '#000000');
  svg.appendChild(p);
  return svg;
}

async function decodeQrBlob(blob) {
  const bmp = await createImageBitmap(blob);
  const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
  const c = document.createElement('canvas');
  c.width = Math.round(bmp.width * scale);
  c.height = Math.round(bmp.height * scale);
  const ctx = c.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bmp, 0, 0, c.width, c.height);
  const img = ctx.getImageData(0, 0, c.width, c.height);
  return jsQR(img.data, img.width, img.height, { inversionAttempts: 'attemptBoth' })?.data || null;
}

export function showQrModal(uri, title = 'Scan with your phone') {
  modal(title, h('div', { class: 'stack center' },
    h('div', { class: 'qr-box' }, qrSvg(uri)),
    h('p', { class: 'muted small' }, 'This QR code contains the 2FA secret. Only show it to a device you trust.')));
}

// ---------- OTP setup (TOTP / HOTP / Steam) ----------
export function otpSetupModal(current, title, onSave) {
  let cfg = null;
  try { cfg = current ? parseOtp(current) : null; } catch { cfg = null; }
  const st = cfg ? { ...cfg } : { type: 'totp', secret: '', digits: 6, period: 30, counter: 0, algorithm: 'SHA1', issuer: '', label: title || '' };
  const err = h('p', { class: 'error-text' });
  const form = h('div', { class: 'stack' });
  const render = () => {
    clear(form);
    put(form,
      h('div', { class: 'seg' }, [['totp', 'TOTP (time)'], ['hotp', 'HOTP (counter)'], ['steam', 'Steam']].map(([v, l]) =>
        h('button', { type: 'button', class: `seg-btn ${st.type === v ? 'on' : ''}`, onclick: () => { st.type = v; if (v === 'steam') { st.digits = 5; st.period = 30; st.algorithm = 'SHA1'; st.issuer = st.issuer || 'Steam'; } else if (st.digits === 5) st.digits = 6; render(); } }, l))),
      h('label', { class: 'field' }, h('span', null, 'Secret (Base32)'),
        h('div', { class: 'row gap' },
          h('input', { class: 'mono', value: st.secret, placeholder: 'JBSWY3DPEHPK3PXP', autocomplete: 'off', spellcheck: 'false', oninput: (e) => (st.secret = e.target.value.replace(/\s/g, '')) }),
          h('button', { type: 'button', class: 'btn small', title: 'Generate a new random secret', onclick: () => { st.secret = randomSecret(); render(); } }, icon('dice', 15)))),
      h('label', { class: 'field' }, h('span', null, 'Issuer (optional)'), h('input', { value: st.issuer, oninput: (e) => (st.issuer = e.target.value) })),
      st.type === 'steam' ? null : h('div', { class: 'grid3' },
        h('label', { class: 'field' }, h('span', null, 'Algorithm'),
          h('select', { onchange: (e) => (st.algorithm = e.target.value) }, ['SHA1', 'SHA256', 'SHA512'].map((a) => h('option', { value: a, selected: st.algorithm === a }, a)))),
        h('label', { class: 'field' }, h('span', null, 'Digits'), h('input', { type: 'number', min: 4, max: 10, value: st.digits, onchange: (e) => (st.digits = +e.target.value) })),
        st.type === 'totp'
          ? h('label', { class: 'field' }, h('span', null, 'Period (s)'), h('input', { type: 'number', min: 1, max: 900, value: st.period, onchange: (e) => (st.period = +e.target.value) }))
          : h('label', { class: 'field' }, h('span', null, 'Counter'), h('input', { type: 'number', min: 0, value: st.counter, onchange: (e) => (st.counter = +e.target.value) }))));
  };
  render();
  const fill = (text) => {
    try {
      const c = parseOtp(text);
      Object.assign(st, c);
      render();
      toast('2FA settings imported', 'ok');
    } catch (x) { err.textContent = x.message; }
  };
  const fromImage = async (blob) => {
    err.textContent = '';
    try {
      const data = await decodeQrBlob(blob);
      if (!data) return (err.textContent = 'No QR code found in that image.');
      fill(data);
    } catch (x) { err.textContent = `Could not read image: ${x.message}`; }
  };
  const onPaste = (e) => {
    const item = [...(e.clipboardData?.items || [])].find((i) => i.type.startsWith('image/'));
    if (item) { e.preventDefault(); fromImage(item.getAsFile()); return; }
    const text = e.clipboardData?.getData('text') || '';
    if (/^otpauth:\/\/|^steam:\/\//i.test(text.trim())) { e.preventDefault(); fill(text.trim()); }
  };
  document.addEventListener('paste', onPaste);
  const finish = () => { document.removeEventListener('paste', onPaste); close(); };
  const close = modal('Set up 2FA code', h('div', { class: 'stack' },
    h('div', { class: 'dropzone' },
      icon('qr', 28),
      h('div', null,
        h('strong', null, 'Import from a QR code'),
        h('p', { class: 'muted small' }, 'Choose a screenshot of the QR code, or paste an image or otpauth:// link (Ctrl+V).')),
      h('button', { type: 'button', class: 'btn small', onclick: async () => {
        const f = await storage.openKeyFile();
        if (f) fromImage(new Blob([f.data]));
      } }, 'Choose image…')),
    form, err,
    h('div', { class: 'row between' },
      cfg ? h('button', { type: 'button', class: 'btn small danger', onclick: () => { onSave(''); finish(); } }, 'Remove 2FA') : h('span'),
      h('div', { class: 'row gap' },
        h('button', { type: 'button', class: 'btn', onclick: () => finish() }, 'Cancel'),
        h('button', { type: 'button', class: 'btn primary', onclick: () => {
          try {
            const uri = toOtpUri(st, title || 'MXPass');
            parseOtp(uri);
            onSave(uri);
            finish();
          } catch (x) { err.textContent = x.message; }
        } }, 'Save')))), { onClose: () => document.removeEventListener('paste', onPaste) });
}

// ---------- entry history ----------
export function historyModal(entry) {
  const list = h('div', { class: 'stack' });
  const render = () => {
    clear(list);
    if (!entry.history.length) return put(list, h('p', { class: 'muted' }, 'No previous versions.'));
    [...entry.history].map((v, i) => [v, i]).reverse().forEach(([v, i]) => {
      let shown = false;
      const pw = h('span', { class: 'mono masked' }, '••••••••');
      list.append(h('div', { class: 'hist-item' },
        h('div', { class: 'hist-main' },
          h('strong', null, getField(v, 'Title') || '(untitled)'),
          h('span', { class: 'muted small' }, fmtDate(v.times.lastModTime, true)),
          h('span', { class: 'small' }, getField(v, 'UserName') || ''),
          h('span', { class: 'row gap small' }, pw,
            h('button', { class: 'icon-btn small', title: 'Show', onclick: () => { shown = !shown; pw.textContent = shown ? getField(v, 'Password') : '••••••••'; } }, icon('eye', 14)),
            h('button', { class: 'icon-btn small', title: 'Copy password', onclick: () => copy(getField(v, 'Password'), 'Old password') }, icon('copy', 14)))),
        S.readOnly ? null : h('div', { class: 'row gap' },
          h('button', { class: 'btn small', onclick: async () => {
            if (!(await confirmBox('Restore this version?', 'The current version will be kept in history.', 'Restore'))) return;
            entry.pushHistory();
            const keepUuid = entry.uuid, hist = entry.history, parent = entry.parentGroup;
            entry.copyFrom(v);
            entry.uuid = keepUuid; entry.history = hist; entry.parentGroup = parent;
            entry.fields = new Map(v.fields); entry.binaries = new Map(v.binaries);
            entry.times.update();
            actions.markDirty(); actions.rerender(); render();
            toast('Version restored', 'ok');
          } }, 'Restore'),
          h('button', { class: 'icon-btn small', title: 'Delete this version', onclick: () => { entry.removeHistory(i, 1); actions.markDirty(); render(); actions.rerender(); } }, icon('trash', 15)))));
    });
  };
  render();
  modal(`History: ${getField(entry, 'Title') || 'entry'}`, list, { wide: true });
}

// ---------- template picker ----------
export function templatePicker(onPick) {
  const tpls = allTemplates(S.db);
  const close = modal('New entry from template', h('div', { class: 'stack' },
    h('div', { class: 'tpl-grid' }, tpls.map((t) => h('button', { class: 'tpl', onclick: () => { close(); onPick(t); } },
      itemIcon(S.db, { icon: t.icon }), h('span', null, t.name), t.entry ? h('span', { class: 'muted small' }, 'your template') : null))),
    h('p', { class: 'muted small' }, 'Tip: use "Save as template" on any entry to add your own templates.')), { wide: true });
}

export function saveAsTemplate(entry) {
  const g = ensureTemplatesGroup(S.db);
  const t = S.db.createEntry(g);
  const id = t.uuid;
  t.copyFrom(entry);
  t.uuid = id;
  t.fields = new Map(entry.fields);
  for (const k of ['UserName', 'Password', 'URL', 'otp']) if (t.fields.has(k)) setField(t, k, '');
  for (const [k, v] of t.fields) if (!['Title', 'Notes'].includes(k) && v) setField(t, k, '', v instanceof kdbxweb.ProtectedValue);
  t.binaries = new Map();
  t.history = [];
  actions.markDirty();
  actions.rerender();
  toast(`Template "${getField(t, 'Title')}" saved`, 'ok');
}

// ---------- group editor ----------
export function groupModal(group, { isNew = false, parent = null } = {}) {
  const db = S.db;
  const st = { name: isNew ? '' : group?.name || '', notes: isNew ? '' : group?.notes || '', icon: isNew ? 48 : group?.icon ?? 48, customIcon: isNew ? undefined : group?.customIcon };
  const groups = [];
  const bin = recycleBin(db);
  const walk = (g, d) => { if (g === bin || (!isNew && g === group)) return; groups.push([g, d]); g.groups.forEach((c) => walk(c, d + 1)); };
  walk(db.getDefaultGroup(), 0);
  let parentIdx = groups.findIndex(([g]) => g === (isNew ? parent : group.parentGroup));
  const iconBtn = h('button', { type: 'button', class: 'icon-pick', title: 'Change icon', onclick: () => iconPicker(st, (p) => { Object.assign(st, p); clear(iconBtn).append(itemIcon(db, st)); }) }, itemIcon(db, st));
  const isRoot = !isNew && group === db.getDefaultGroup();
  const close = modal(isNew ? 'New group' : 'Edit group', h('form', { class: 'stack', onsubmit: (e) => {
    e.preventDefault();
    if (!st.name.trim()) return;
    let g = group;
    if (isNew) g = db.createGroup(groups[parentIdx]?.[0] || db.getDefaultGroup(), st.name.trim());
    g.name = st.name.trim();
    g.notes = st.notes;
    g.icon = st.icon;
    g.customIcon = st.customIcon;
    g.times.update();
    if (isRoot) db.meta.name = g.name;
    if (!isNew && !isRoot && groups[parentIdx] && groups[parentIdx][0] !== g.parentGroup) db.move(g, groups[parentIdx][0]);
    close();
    actions.markDirty();
    actions.selectGroup(g);
  } },
    h('div', { class: 'row gap' }, iconBtn,
      h('label', { class: 'field grow' }, h('span', null, 'Name'), h('input', { value: st.name, required: true, oninput: (e) => (st.name = e.target.value) }))),
    isRoot ? null : h('label', { class: 'field' }, h('span', null, 'Inside'),
      h('select', { onchange: (e) => (parentIdx = +e.target.value) }, groups.map(([g, d], i) => h('option', { value: i, selected: i === parentIdx }, `${' '.repeat(d)}${g.name}`)))),
    h('label', { class: 'field' }, h('span', null, 'Notes'), h('textarea', { rows: 3, oninput: (e) => (st.notes = e.target.value) }, st.notes)),
    h('div', { class: 'row end' }, h('button', { type: 'button', class: 'btn', onclick: () => close() }, 'Cancel'), h('button', { type: 'submit', class: 'btn primary' }, isNew ? 'Create' : 'Save'))));
}

// ---------- merge another database ----------
export async function mergeFlow() {
  let file;
  try { file = await storage.openDatabaseFile(); } catch (e) { return toast(e.message, 'error'); }
  if (!file) return;
  let pwEl, keyFile = null;
  const err = h('p', { class: 'error-text' });
  const keyLabel = h('span', { class: 'muted small' }, 'No key file');
  const close = modal('Merge database', h('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    try {
      const other = isKdb(file.data)
        ? await convertKdb(file.data, pwEl.value, keyFile, file.name)
        : await openDatabase(file.data, makeCredentials(pwEl.value, keyFile));
      const r = mergeDatabases(S.db, other, file.name.replace(/\.kdbx?$/i, ''));
      close();
      actions.markDirty();
      actions.rerender();
      toast(r.mode === 'merge' ? 'Databases merged (newest changes kept)' : `Imported ${r.count} entries into "${r.group.name}"`, 'ok');
    } catch (x) {
      err.textContent = x?.code === 'InvalidKey' ? 'Wrong master password or key file.' : x.message;
    }
  } },
    h('p', { class: 'file-pill' }, icon('database', 15), file.name),
    h('p', { class: 'muted small' }, 'Copies of the same database are merged entry by entry, and the newest version of each entry wins. A different database is imported as a new group.'),
    h('label', { class: 'field' }, h('span', null, 'Its master password'), passwordInput({ ref: (el) => (pwEl = el) })),
    h('div', { class: 'row between' }, keyLabel, h('button', { type: 'button', class: 'btn small', onclick: async () => { const f = await storage.openKeyFile(); if (f) { keyFile = new Uint8Array(f.data); keyLabel.textContent = f.name; } } }, icon('key', 15), 'Key file…')),
    err,
    h('div', { class: 'row end' }, h('button', { type: 'button', class: 'btn', onclick: () => close() }, 'Cancel'), h('button', { type: 'submit', class: 'btn primary' }, 'Merge'))));
}

// ---------- search options ----------
export function searchOptionsModal(onChange) {
  const s = S.settings.search;
  const chk = (k, label) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s[k], onchange: (e) => { s[k] = e.target.checked; storeSettings(); onChange(); } }), label);
  modal('Search options', h('div', { class: 'stack' },
    h('h3', { class: 'sec-title' }, 'Search in'),
    h('div', { class: 'checks' }, chk('title', 'Title'), chk('username', 'Username'), chk('url', 'URL'), chk('notes', 'Notes'), chk('custom', 'Custom fields'), chk('tags', 'Tags')),
    h('h3', { class: 'sec-title' }, 'Options'),
    h('div', { class: 'checks col' }, chk('caseSensitive', 'Case sensitive'), chk('regex', 'Regular expression'), chk('currentGroup', 'Only in the selected group'), chk('includeBin', 'Include recycle bin and templates'))));
}

export { binaryBytes };
