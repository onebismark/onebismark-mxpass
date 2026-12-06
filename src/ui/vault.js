import { h, clear, icon, logo, raw } from './dom.js';
import { t } from '../i18n/i18n.js';
import {
  S, actions, toast, copy, confirmBox, passwordInput, strengthMeter, put, fmtDate, hostOf, itemIcon,
  storeSettings, themeToggle, download, humanSize, closeAllModals, overlayRoot, fileOf, setActiveFile, unlockedFiles, topModal, promptBox,
} from './common.js';
import {
  getField, setField, isProtected, customFieldNames, recycleBin, isInRecycleBin, entryPasskey,
  binaryBytes, addAttachment, duplicateEntry, isExpired, expiresSoon,
} from '../core/vault.js';
import { parseOtp, entryOtp, toOtpUri, otpCode, secondsLeft, nextHotp, formatCode } from '../core/otp.js';
import { strength } from '../core/health.js';
import { templatesGroup } from '../core/templates.js';
import { renderMarkdown } from './markdown.js';
import * as storage from '../platform/storage.js';
import {
  generatorModal, healthModal, settingsModal, aboutModal, changeKeyModal, dbSettingsModal, iconPicker,
  otpSetupModal, showQrModal, historyModal, templatePicker, saveAsTemplate, groupModal, mergeFlow, searchOptionsModal,
  attachmentPreview, exportModal, importIntoFlow, shortcutsModal,
} from './dialogs.js';

let totpTimer = null;
let syncTimer = null;
export function stopTimers() { clearInterval(totpTimer); clearInterval(syncTimer); }

/** "Synced 2 min ago"-style label for a cloud vault's sync state. */
export function syncLabel(f) {
  const ago = (t) => {
    const s = Math.round((Date.now() - t) / 1000);
    if (s < 45) return 'just now';
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return new Date(t).toLocaleDateString();
  };
  switch (f.syncState) {
    case 'syncing': return { cls: 'busy', text: 'Syncing…', short: 'Syncing' };
    case 'pending': return { cls: 'warn', text: 'Waiting to upload', short: 'Pending' };
    case 'offline': return { cls: 'warn', text: 'Offline · changes saved on this device', short: 'Offline' };
    case 'auth': return { cls: 'bad', text: 'Sign in again to sync', short: 'Sign in' };
    case 'error': return { cls: 'bad', text: 'Sync problem · tap to retry', short: 'Retry' };
    default: return { cls: 'ok', text: f.lastSync ? `Synced ${ago(f.lastSync)}` : 'Synced', short: 'Synced' };
  }
}

const SORTS = [['title', 'Title'], ['username', 'Username'], ['url', 'URL'], ['created', 'Date created'], ['modified', 'Date modified'], ['expires', 'Expiry date']];
const FILTERS = [
  ['otp', '2FA codes', 'clock'],
  ['passkey', 'Passkeys', 'passkey'],
  ['attachments', 'With attachments', 'paperclip'],
  ['expired', 'Expired / expiring', 'calendar'],
];
/** KeeWeb-style colour tags (stored as the entry's background colour, which KeePass apps show too). */
export const COLORS = [['red', '#ef4444'], ['orange', '#f97316'], ['yellow', '#eab308'], ['green', '#22c55e'], ['blue', '#3b82f6'], ['violet', '#8b5cf6']];
export function colorName(hex) {
  if (!hex || !/^#[0-9a-f]{6}$/i.test(hex)) return null;
  const rgb = (x) => [1, 3, 5].map((i) => parseInt(x.slice(i, i + 2), 16));
  const [r, g, b] = rgb(hex);
  let best = null, bd = Infinity;
  for (const [n, c] of COLORS) { const [r2, g2, b2] = rgb(c); const d = (r - r2) ** 2 + (g - g2) ** 2 + (b - b2) ** 2; if (d < bd) { bd = d; best = n; } }
  return best;
}

/** Resolve KeePass field references like {REF:P@I:<uuid hex>} for display/copy. */
function resolveRefs(db, value, depth = 0) {
  if (!value || depth > 3 || !value.includes('{REF:')) return value;
  return value.replace(/\{REF:([TUPAN])@I:([0-9a-fA-F]{32})\}/g, (m, f, hex) => {
    const bytes = new Uint8Array(hex.match(/../g).map((x) => parseInt(x, 16)));
    const id = btoa(String.fromCharCode(...bytes));
    const target = [...db.getDefaultGroup().allEntries()].find((x) => x.uuid.id === id);
    if (!target) return m;
    const field = { T: 'Title', U: 'UserName', P: 'Password', A: 'URL', N: 'Notes' }[f];
    return resolveRefs(db, getField(target, field), depth + 1);
  });
}

export function renderVault(app) {
  S.screen = 'vault';
  stopTimers();
  if (!S.db) { const f = unlockedFiles()[0]; if (f) setActiveFile(f); }
  if (!S.db) return actions.showOpenScreen?.();
  let db = S.db;
  let ro = S.readOnly;
  if (!S.group && !S.filter) S.group = db.getDefaultGroup();
  const searchInput = h('input', {
    class: 'search', type: 'search', placeholder: `${unlockedFiles().length > 1 ? 'Search all open vaults' : 'Search'}${matchMedia('(pointer: coarse)').matches ? '' : ' (Ctrl+F)'}`, value: S.search, autocomplete: 'off', spellcheck: 'false',
    oninput: (e) => { S.search = e.target.value; renderList(); },
  });
  const titleEl = h('span', { class: 'db-title' });
  const roBadge = h('span', { class: 'ro-badge', title: 'Opened read-only. Changes cannot be saved.' }, icon('readonly', 13), 'Read-only');
  const saveBtnEl = h('button', { class: 'icon-btn save-btn', onclick: () => actions.save() }, icon('save'));
  const colorDot = h('span', { class: 'db-dot' });
  // Cloud vaults: sync state; click = sync now.
  const syncEl = h('button', { class: 'sync-pill', hidden: true, onclick: () => actions.syncNow?.(S.file, { manual: true }) },
    icon('cloud', 15), h('span', { class: 'sync-text' }));
  const top = h('header', { class: 'topbar' },
    h('button', { class: 'icon-btn nav-toggle', title: 'Vaults and groups', 'aria-label': 'Vaults and groups', onclick: () => toggleDrawer() }, icon('list')),
    h('div', { class: 'brand' }, logo(26), colorDot, titleEl, roBadge),
    h('div', { class: 'search-wrap' }, icon('search', 16), searchInput,
      h('button', { class: 'icon-btn small search-opts', title: 'Search options', onclick: () => searchOptionsModal(renderList) }, icon('filter', 15))),
    h('div', { class: 'top-actions' },
      h('span', { class: 'top-net' }),
      syncEl,
      saveBtnEl,
      h('button', { class: 'icon-btn top-extra', title: 'Password generator (Ctrl+G)', onclick: () => generatorModal() }, icon('dice')),
      h('button', { class: 'icon-btn top-extra', title: 'Password health', onclick: healthModal }, icon('shield')),
      h('span', { class: 'top-extra' }, themeToggle()),
      h('button', { class: 'icon-btn lock-top', title: 'Lock all (Ctrl+L)', onclick: () => actions.lock() }, icon('lock')),
      menuButton()));
  const sidebar = h('aside', { class: 'sidebar', 'aria-label': 'Vaults and groups' });
  const list = h('section', { class: 'list', 'aria-label': 'Entries' });
  const detail = h('section', { class: 'detail', 'aria-label': 'Entry' });
  const scrim = h('div', { class: 'drawer-scrim', onclick: () => toggleDrawer(false) });
  const vaultEl = h('div', { class: 'vault', dataset: { view: S.entry ? 'detail' : 'list' } }, top, h('div', { class: 'panes' }, sidebar, scrim, list, detail));
  clear(app).appendChild(vaultEl);

  // ---------- adaptive layout ----------
  // Phones show one pane at a time (list ⇄ entry); tablets and small laptops show list + entry with the
  // groups in a slide-out drawer; desktops show all three. CSS does the layout; this keeps track of
  // which pane is in front and makes the system Back button/gesture return to the list.
  const phone = () => window.matchMedia('(max-width: 759px)').matches;
  function toggleDrawer(open = vaultEl.dataset.drawer !== 'open') {
    if (open) vaultEl.dataset.drawer = 'open'; else delete vaultEl.dataset.drawer;
    if (open) sidebar.querySelector('.group.active, .group, button')?.focus({ preventScroll: true });
  }
  function setView(v) {
    const was = vaultEl.dataset.view;
    vaultEl.dataset.view = v;
    if (v === 'detail' && was !== 'detail' && phone() && !history.state?.mxEntry) history.pushState({ mxEntry: true }, '');
    if (v === 'detail' && was !== 'detail') detail.scrollTop = 0;
  }
  /** Back from the entry pane: leave the editor first, then go back to the list. */
  function goBack(fromHistory = false) {
    if (S.editing && S.entry) {
      if (S.entry._mxNew) { db.move(S.entry, null); S.entry = null; }
      S.editing = false;
      if (S.entry && fromHistory && phone()) history.pushState({ mxEntry: true }, '');
      renderAll();
      return;
    }
    S.entry = null;
    renderList();
    renderDetail();
    updateHeader();
  }
  const backBtn = () => h('button', { type: 'button', class: 'icon-btn back-btn', title: 'Back', 'aria-label': 'Back', onclick: () => (history.state?.mxEntry ? history.back() : goBack()) }, icon('back'));
  actions.mobileBack = () => { if (vaultEl.isConnected && vaultEl.dataset.view === 'detail') goBack(true); };
  actions.renderNetPills?.();

  /** Make the file that owns `item` the active one (multi-file workspace). */
  function activate(item) {
    const f = item ? fileOf(item) : null;
    if (f && f !== S.file) setActiveFile(f);
    db = S.db;
    ro = S.readOnly;
  }

  function updateHeader() {
    if (!S.file) return;
    saveBtnEl.hidden = ro;
    roBadge.hidden = !ro;
    saveBtnEl.classList.toggle('dirty', S.dirty);
    saveBtnEl.title = S.file.pendingUpload ? `Saved on this device; waiting to upload to the cloud. Click to retry (Ctrl+S)` : S.dirty ? `Save ${S.fileName} (Ctrl+S)` : 'All changes saved';
    titleEl.textContent = `${S.dirty ? '● ' : ''}${S.fileName}`;
    const anyDirty = S.files.some((f) => f.dirty);
    document.title = `${anyDirty ? '* ' : ''}${S.fileName} · MXPass`;
    const c = S.files.length > 1 ? S.file.color : db?.meta.color;
    colorDot.style.background = c && /^#[0-9a-f]{6}$/i.test(c) ? c : 'transparent';
    colorDot.hidden = !c;
    for (const el of sidebar.querySelectorAll('[data-file-dirty]')) {
      const f = S.files.find((x) => x.id === el.dataset.fileDirty);
      el.hidden = !f?.dirty;
    }
    const cloudFile = storage.isCloud(S.file.handle);
    syncEl.hidden = !cloudFile;
    if (cloudFile) {
      const l = syncLabel(S.file);
      syncEl.className = `sync-pill ${l.cls}`;
      syncEl.lastChild.textContent = t(l.text);
      syncEl.title = `${l.text}. Click to sync now`;
      syncEl.setAttribute('aria-label', syncEl.title);
    }
  }
  // keep "Synced 2 min ago" current
  clearInterval(syncTimer);
  syncTimer = setInterval(() => { if (document.visibilityState === 'visible' && storage.isCloud(S.file?.handle)) updateHeader(); }, 30000);
  actions.updateHeader = updateHeader;

  // ---------- moving across files ----------
  function copyGroupInto(srcDb, g, dstDb, dstParent) {
    const ng = dstDb.createGroup(dstParent, g.name);
    ng.icon = g.icon; ng.notes = g.notes;
    for (const e of g.entries) dstDb.importEntry(e, ng, srcDb);
    for (const c of g.groups) copyGroupInto(srcDb, c, dstDb, ng);
    return ng;
  }
  function moveItem(item, target) {
    const src = fileOf(item), dst = fileOf(target);
    if (!src || !dst) return null;
    if (src.readOnly || dst.readOnly) { toast('A read-only vault can\'t be changed', 'warn'); return null; }
    if (src === dst) {
      if (target === recycleBin(dst.db)) src.db.remove(item); else src.db.move(item, target);
      actions.markDirty(src);
      return item;
    }
    // Different file: copy (with attachments, icons and history) then remove from the source.
    let moved;
    if (item.fields) moved = dst.db.importEntry(item, target, src.db);
    else moved = copyGroupInto(src.db, item, dst.db, target);
    src.db.move(item, null);
    actions.markDirty(src);
    actions.markDirty(dst);
    return moved;
  }

  // ---------- drag & drop (entries/groups onto groups, also into another open file) ----------
  let dragItem = null;
  const dropTarget = (g) => ({
    ondragover: (e) => { if (dragItem && dragItem !== g) { e.preventDefault(); e.currentTarget.classList.add('drop'); } },
    ondragleave: (e) => e.currentTarget.classList.remove('drop'),
    ondrop: (e) => {
      e.preventDefault();
      e.stopPropagation();
      e.currentTarget.classList.remove('drop');
      const item = dragItem;
      dragItem = null;
      if (!item) return;
      for (let p = g; p; p = p.parentGroup) if (p === item) return toast('Can\'t move a group into itself', 'warn');
      if (item.parentGroup === g) return;
      const crossFile = fileOf(item) !== fileOf(g);
      const moved = moveItem(item, g);
      if (!moved) return;
      if (S.entry === item) S.entry = moved.fields ? moved : null;
      renderAll();
      toast(g === recycleBin(fileOf(g).db) ? 'Moved to recycle bin' : crossFile ? `Moved to ${fileOf(g).name} › ${g.name}` : `Moved to ${g.name}`);
    },
  });

  function fileMenu(btn, f) {
    document.querySelector('.menu')?.remove();
    const run = (fn) => () => { menu.remove(); setActiveFile(f); db = S.db; ro = S.readOnly; fn(); };
    const item = (label, fn, ic) => h('button', { class: 'menu-item', onclick: run(fn) }, ic ? icon(ic, 15) : null, label);
    const menu = h('div', { class: 'menu' },
      f.readOnly || f.demo ? null : item('Save', () => actions.save(false, false, f), 'save'),
      item(f.readOnly ? 'Save a copy as…' : 'Save as…', () => actions.save(true, false, f), 'download'),
      actions.cloudOn?.() ? item('Save to cloud…', () => actions.saveToCloud(f), 'cloud') : null,
      item('Download a copy', () => actions.downloadCopy(f), 'download'),
      actions.bioOn?.() ? item('Fingerprint / face unlock…', () => actions.biometric(f), 'finger') : null,
      item('Emergency kit…', () => actions.emergencyKit(f), 'key'),
      h('hr'),
      item('Database settings…', dbSettingsModal, 'database'),
      f.readOnly ? null : item('Change master key…', changeKeyModal, 'key'),
      f.readOnly ? null : item('Import from another app…', () => importIntoFlow(f), 'upload'),
      f.readOnly ? null : item('Merge another database…', mergeFlow, 'merge'),
      item('Export…', () => exportModal(f), 'upload'),
      h('hr'),
      item(`Close ${f.name}`, () => actions.closeFile(f), 'x'));
    placeMenu(menu, btn);
  }

  function renderTree() {
    clear(sidebar);
    const all = liveEntries();
    const tags = new Map(), colors = new Map();
    for (const e of all) {
      for (const t of e.tags) tags.set(t, (tags.get(t) || 0) + 1);
      const c = colorName(e.bgColor);
      if (c) colors.set(c, (colors.get(c) || 0) + 1);
    }
    const multi = S.files.length > 1;
    put(sidebar,
      h('nav', { class: 'tree' },
        h('button', { class: `group ${S.filter === 'all' ? 'active' : ''}`, onclick: () => selectFilter('all') }, icon('list', 16), h('span', { class: 'gname' }, multi ? 'All items (all vaults)' : 'All items'), h('span', { class: 'count' }, all.length))),
      S.files.map((f) => renderFileTree(f, multi)),
      h('div', { class: 'side-head' }, h('span', null, 'Filters')),
      h('nav', { class: 'tree' }, FILTERS.map(([k, label, ic]) => {
        const n = countFilter(k, all);
        if (!n) return null;
        return h('button', { class: `group ${S.filter === k ? 'active' : ''}`, onclick: () => selectFilter(k) }, icon(ic, 16), h('span', { class: 'gname' }, label), h('span', { class: 'count' }, n));
      })),
      colors.size ? [h('div', { class: 'side-head' }, h('span', null, 'Colors')),
        h('div', { class: 'color-row' }, COLORS.filter(([n]) => colors.has(n)).map(([n, c]) =>
          h('button', { class: `color-chip ${S.filter === `color:${n}` ? 'on' : ''}`, title: `${n} (${colors.get(n)})`, onclick: () => selectFilter(`color:${n}`), ref: (el) => (el.style.background = c) })))] : null,
      tags.size ? [h('div', { class: 'side-head' }, h('span', null, 'Tags')),
        h('div', { class: 'tag-cloud' }, [...tags].sort((a, b) => a[0].localeCompare(b[0])).map(([t, n]) =>
          h('button', { class: `tag tag-btn ${S.filter === `tag:${t}` ? 'on' : ''}`, onclick: () => selectFilter(`tag:${t}`), oncontextmenu: (ev) => { ev.preventDefault(); actions.tagMenu?.(ev.currentTarget, t); } }, raw(`${t} · ${n}`))))] : null);
  }

  function renderFileTree(f, multi) {
    const head = h('div', { class: `file-head ${f === S.file ? 'current' : ''}` },
      h('span', { class: 'file-dot', ref: (el) => (el.style.background = f.color) }),
      h('button', { class: 'file-name', title: `${f.name}${storage.isDevice(f.handle) ? ' (stored on this device)' : storage.isCloud(f.handle) ? ` (${f.handle.path || f.name}${f.pendingUpload ? ', waiting to upload' : ''})` : ''}`, onclick: () => (f.db ? selectGroup(f.db.getDefaultGroup()) : actions.unlockFile(f)) },
        storage.isCloud(f.handle) ? icon('cloud', 12) : null, raw(f.name), h('span', { class: 'dirty-dot', dataset: { fileDirty: f.id }, hidden: !f.dirty }, ' ●')),
      f.db ? h('button', { class: 'icon-btn small', title: 'Vault menu', onclick: (e) => fileMenu(e.currentTarget, f) }, icon('menu', 15))
        : h('button', { class: 'btn small', onclick: () => actions.unlockFile(f) }, icon('lock', 13), 'Unlock'));
    if (!f.db) return h('div', { class: 'file-block locked' }, head);
    const fdb = f.db;
    const bin = recycleBin(fdb);
    const tg = templatesGroup(fdb);
    const fro = f.readOnly;
    const node = (g, depth) => {
      if (g === bin) return null;
      const active = S.group === g && !S.search && !S.filter;
      return [
        h('button', {
          class: `group ${active ? 'active' : ''} ${g === tg ? 'tpl-group' : ''}`,
          dataset: { depth: String(Math.min(depth, 6)) },
          draggable: !fro && depth > 0 ? 'true' : null,
          ondragstart: () => (dragItem = g),
          ...dropTarget(g),
          onclick: () => selectGroup(g),
          ondblclick: () => { if (!fro) { activate(g); groupModal(g); } },
        }, itemIcon(fdb, g, { size: 22 }), h('span', { class: 'gname' }, depth === 0 && multi ? 'All groups' : g.name ? raw(g.name) : '(unnamed)'), g.entries.length ? h('span', { class: 'count' }, g.entries.length) : null),
        ...g.groups.map((c) => node(c, depth + 1)),
      ];
    };
    return h('div', { class: 'file-block' },
      multi || true ? head : null,
      fro ? null : h('div', { class: 'side-tools' },
        h('button', { class: 'icon-btn small', title: 'New group', onclick: () => { activate(fdb.getDefaultGroup()); groupModal(null, { isNew: true, parent: S.group && fileOf(S.group) === f && S.group !== bin ? S.group : fdb.getDefaultGroup() }); } }, icon('plus', 15)),
        h('button', { class: 'icon-btn small', title: 'Edit group', onclick: () => { if (S.group && fileOf(S.group) === f && S.group !== bin) { activate(S.group); groupModal(S.group); } } }, icon('edit', 15)),
        h('button', { class: 'icon-btn small', title: 'Delete group', onclick: () => { if (S.group && fileOf(S.group) === f) deleteGroup(); } }, icon('trash', 15))),
      h('nav', { class: 'tree' }, node(fdb.getDefaultGroup(), 0)),
      bin ? h('button', {
        class: `group bin ${S.group === bin && !S.search && !S.filter ? 'active' : ''}`, ...dropTarget(bin),
        onclick: () => selectGroup(bin),
      }, icon('trash', 16), h('span', { class: 'gname' }, 'Recycle Bin'), bin.entries.length + bin.groups.length ? h('span', { class: 'count' }, bin.entries.length + bin.groups.length) : null) : null);
  }

  function inTemplates(fdb, e) {
    const tg = templatesGroup(fdb);
    if (!tg) return false;
    for (let p = e.parentGroup; p; p = p.parentGroup) if (p === tg) return true;
    return false;
  }
  /** Entries across every unlocked file (KeeWeb "All items"). */
  function liveEntries({ includeBin = false } = {}) {
    const out = [];
    for (const f of unlockedFiles()) {
      for (const e of f.db.getDefaultGroup().allEntries()) {
        if (!includeBin && (isInRecycleBin(f.db, e) || inTemplates(f.db, e))) continue;
        out.push(e);
      }
    }
    return out;
  }
  function matchesFilter(e, k) {
    if (k === 'all') return true;
    if (k === 'otp') return !!entryOtp(e);
    if (k === 'passkey') return !!entryPasskey(e);
    if (k === 'attachments') return e.binaries.size > 0;
    if (k === 'expired') return isExpired(e) || expiresSoon(e);
    if (k.startsWith('tag:')) return e.tags.includes(k.slice(4));
    if (k.startsWith('color:')) return colorName(e.bgColor) === k.slice(6);
    return true;
  }
  function countFilter(k, all = liveEntries()) { return all.filter((e) => matchesFilter(e, k)).length; }

  function searchMatcher() {
    const so = S.settings.search;
    const q = S.search.trim();
    if (!q) return null;
    let test;
    if (so.regex) {
      try { const re = new RegExp(q, so.caseSensitive ? '' : 'i'); test = (x) => re.test(x); } catch { return () => false; }
    } else {
      const needle = so.caseSensitive ? q : q.toLowerCase();
      test = (x) => (so.caseSensitive ? x : x.toLowerCase()).includes(needle);
    }
    const fieldsOf = (e) => {
      const parts = [];
      if (so.title) parts.push(getField(e, 'Title'));
      if (so.username) parts.push(getField(e, 'UserName'));
      if (so.url) parts.push(getField(e, 'URL'));
      if (so.notes) parts.push(getField(e, 'Notes'));
      if (so.password) parts.push(getField(e, 'Password'));
      if (so.custom) for (const k of customFieldNames(e)) if (!isProtected(e, k) || so.password) parts.push(getField(e, k));
      if (so.tags) parts.push(e.tags.join(' '));
      return parts;
    };
    return (e) => fieldsOf(e).some((p) => p && test(p)) || (so.history && e.history.some((v) => fieldsOf(v).some((p) => p && test(p))));
  }

  function visibleEntries() {
    const m = searchMatcher();
    if (m) {
      const so = S.settings.search;
      let pool = liveEntries({ includeBin: so.includeBin });
      if (so.currentGroup && S.group) pool = pool.filter((e) => { for (let p = e.parentGroup; p; p = p.parentGroup) if (p === S.group) return true; return false; });
      return pool.filter(m);
    }
    if (S.filter) return liveEntries().filter((e) => matchesFilter(e, S.filter));
    if (!S.group) return [];
    if (S.settings.showSubgroups && S.group !== recycleBin(db)) {
      const bin = recycleBin(db);
      return [...S.group.allEntries()].filter((e) => !isInRecycleBin(db, e) || S.group === bin);
    }
    return [...S.group.entries];
  }

  function sortEntries(arr) {
    const k = S.settings.sort;
    const key = {
      title: (e) => getField(e, 'Title').toLowerCase(),
      username: (e) => getField(e, 'UserName').toLowerCase(),
      url: (e) => hostOf(getField(e, 'URL')) || getField(e, 'URL').toLowerCase(),
      created: (e) => e.times.creationTime?.getTime() || 0,
      modified: (e) => e.times.lastModTime?.getTime() || 0,
      expires: (e) => (e.times.expires && e.times.expiryTime ? e.times.expiryTime.getTime() : Infinity),
    }[k] || ((e) => getField(e, 'Title').toLowerCase());
    arr.sort((a, b) => { const x = key(a), y = key(b); return x < y ? -1 : x > y ? 1 : 0; });
    if (S.settings.sortDesc) arr.reverse();
    return arr;
  }

  function sortMenu(btn) {
    document.querySelector('.menu')?.remove();
    const toggle = (k, label) => h('button', { class: `menu-item ${S.settings[k] ? 'checked' : ''}`, onclick: () => { S.settings[k] = !S.settings[k]; storeSettings(); menu.remove(); renderList(); } }, label);
    const menu = h('div', { class: 'menu' },
      SORTS.map(([k, l]) => h('button', { class: `menu-item ${S.settings.sort === k ? 'checked' : ''}`, onclick: () => { S.settings.sort = k; storeSettings(); menu.remove(); renderList(); } }, l)),
      h('button', { class: `menu-item ${S.settings.sortDesc ? 'checked' : ''}`, onclick: () => { S.settings.sortDesc = !S.settings.sortDesc; storeSettings(); menu.remove(); renderList(); } }, 'Descending order'),
      h('hr'),
      toggle('tableView', 'Table view'),
      toggle('showSubgroups', 'Show entries from subgroups'));
    placeMenu(menu, btn);
  }

  function listTitle(count) {
    if (S.search) return `Results (${count})`;
    if (S.filter) {
      if (S.filter === 'all') return `All items (${count})`;
      if (S.filter.startsWith('tag:')) return `#${S.filter.slice(4)} (${count})`;
      if (S.filter.startsWith('color:')) return `${S.filter.slice(6)} (${count})`;
      return `${FILTERS.find(([k]) => k === S.filter)?.[1] || ''} (${count})`;
    }
    return `${S.group?.name || ''} (${count})`;
  }

  let currentList = [];
  function selectEntry(e, { edit = false } = {}) {
    activate(e);
    S.entry = e;
    S.editing = edit;
    renderList();
    renderDetail();
    updateHeader();
    actions.sessionTouch?.();
  }

  function renderList() {
    clear(list);
    const entries = sortEntries(visibleEntries());
    currentList = entries;
    const binView = S.group && !S.search && !S.filter && S.group === recycleBin(fileOf(S.group)?.db || db);
    const multi = unlockedFiles().length > 1;
    const canAdd = !(S.files.length && unlockedFiles().every((f) => f.readOnly));
    put(list, h('div', { class: 'list-head' },
      h('span', { class: 'list-title' }, listTitle(entries.length)),
      h('div', { class: 'row gap' },
        h('button', { class: 'icon-btn small', title: 'Sort and view', onclick: (e) => sortMenu(e.currentTarget) }, icon('sort', 16)),
        binView
          ? (!ro && (entries.length || S.group.groups.length) ? h('button', { class: 'btn small danger', onclick: emptyBin }, 'Empty bin') : null)
          : canAdd ? [h('button', { class: 'icon-btn small', title: 'New entry from template', onclick: () => templatePicker((t) => addEntry(t)) }, icon('template', 16)),
            h('button', { class: 'btn small primary new-entry', onclick: () => addEntry(), title: 'New entry (Ctrl+N)' }, icon('plus', 15), 'New')] : null)));
    if (binView && S.group.groups.length) {
      put(list, h('div', { class: 'entries' }, S.group.groups.map((g) => h('div', { class: 'entry bin-group' },
        itemIcon(db, g), h('span', { class: 'entry-text' }, h('span', { class: 'entry-title' }, raw(g.name)), h('span', { class: 'entry-sub' }, 'Group')),
        ro ? null : h('button', { class: 'btn small', onclick: () => { db.move(g, db.getDefaultGroup()); actions.markDirty(); renderAll(); } }, 'Restore')))));
    }
    if (!entries.length) {
      put(list, h('div', { class: 'empty' }, S.search ? 'No matches.' : binView ? 'Recycle bin is empty.' : S.filter ? 'Nothing here.' : 'No entries yet. Click New to add one.'));
      return;
    }
    if (S.settings.tableView) return put(list, renderTable(entries, multi));
    const ul = h('div', { class: 'entries', role: 'listbox' });
    for (const e of entries) {
      const title = getField(e, 'Title') || '(untitled)';
      const sub = S.settings.showUsernames ? getField(e, 'UserName') || hostOf(getField(e, 'URL')) || '' : hostOf(getField(e, 'URL'));
      const expired = isExpired(e), soon = expiresSoon(e);
      const ef = fileOf(e);
      const where = (S.search || S.filter || S.settings.showSubgroups) && e.parentGroup ? `${multi ? `${ef?.name} › ` : ''}${e.parentGroup.name}` : '';
      const color = colorName(e.bgColor);
      const row = h('button', {
        class: `entry ${S.entry === e ? 'active' : ''} ${expired ? 'expired' : ''}`, role: 'option',
        draggable: ef?.readOnly ? null : 'true',
        ondragstart: () => (dragItem = e),
        onclick: () => selectEntry(e),
        ondblclick: () => copy(resolveRefs(ef.db, getField(e, 'Password')), 'Password'),
      },
      itemIcon(ef?.db || db, e),
      h('span', { class: 'entry-text' },
        h('span', { class: 'entry-title' }, title === '(untitled)' ? title : raw(title)),
        h('span', { class: 'entry-sub' }, raw([sub, where].filter(Boolean).join(' · ')))),
      h('span', { class: 'badges' },
        multi ? h('span', { class: 'file-dot sm', title: ef?.name, ref: (el) => (el.style.background = ef?.color || 'transparent') }) : null,
        color ? h('span', { class: 'color-dot', title: color, ref: (el) => (el.style.background = COLORS.find(([n]) => n === color)[1]) }) : null,
        expired ? h('span', { class: 'badge bad', title: 'Expired' }, 'EXP') : soon ? h('span', { class: 'badge warn', title: 'Expires soon' }, 'SOON') : null,
        e.binaries.size ? h('span', { class: 'badge-ic', title: `${e.binaries.size} attachment(s)` }, icon('paperclip', 13)) : null,
        entryPasskey(e) ? h('span', { class: 'badge', title: 'Passkey' }, 'KEY') : null,
        entryOtp(e) ? h('span', { class: 'badge', title: 'Has 2FA code' }, '2FA') : null));
      if (e.fgColor && /^#[0-9a-f]{6}$/i.test(e.fgColor)) row.querySelector('.entry-title').style.color = e.fgColor;
      ul.append(row);
    }
    put(list, ul);
    list.querySelector('.entry.active')?.scrollIntoView({ block: 'nearest' });
  }

  function renderTable(entries, multi) {
    const cols = [['title', 'Title'], ['username', 'Username'], ['url', 'Website'], ['modified', 'Modified']];
    const th = ([k, label]) => h('th', null, h('button', { class: `th-btn ${S.settings.sort === k ? 'on' : ''}`, onclick: () => {
      if (S.settings.sort === k) S.settings.sortDesc = !S.settings.sortDesc; else { S.settings.sort = k; S.settings.sortDesc = false; }
      storeSettings(); renderList();
    } }, label, S.settings.sort === k ? (S.settings.sortDesc ? ' ↓' : ' ↑') : ''));
    return h('div', { class: 'table-wrap' }, h('table', { class: 'entry-table' },
      h('thead', null, h('tr', null, cols.map(th), multi ? h('th', null, 'Vault') : null)),
      h('tbody', null, entries.map((e) => h('tr', {
        class: S.entry === e ? 'active' : '', tabindex: 0, draggable: 'true', ondragstart: () => (dragItem = e),
        onclick: () => selectEntry(e), ondblclick: () => copy(getField(e, 'Password'), 'Password'),
        onkeydown: (ev) => { if (ev.key === 'Enter') selectEntry(e); },
      },
      h('td', { class: 'td-title' }, itemIcon(fileOf(e)?.db || db, e, { size: 24 }), h('span', null, getField(e, 'Title') ? raw(getField(e, 'Title')) : '(untitled)')),
      h('td', null, getField(e, 'UserName')),
      h('td', null, hostOf(getField(e, 'URL'))),
      h('td', { class: 'mono small' }, fmtDate(e.times.lastModTime)),
      multi ? h('td', { class: 'small' }, fileOf(e)?.name || '') : null)))));
  }

  // ---------- entry detail ----------
  function renderDetail() {
    stopTimers();
    clear(detail);
    const e = S.entry;
    if (e) activate(e);
    setView(e ? 'detail' : 'list');
    if (!e) {
      if (history.state?.mxEntry) history.replaceState(null, '');
      put(detail, h('div', { class: 'empty detail-empty' }, logo(56), h('p', null, 'Select an entry to view it'),
        h('p', { class: 'muted small' }, 'Ctrl+N new · Ctrl+S save · Ctrl+L lock · Ctrl+F search · drag entries onto groups to move them')));
      return;
    }
    if (S.editing && !ro) return renderEditor(e);
    const inBin = isInRecycleBin(db, e);
    const masked = S.settings.maskPasswords;
    const row = (label, value, opts = {}) => {
      if (!value && !opts.always) return null;
      const hidden = opts.secret && masked;
      const valEl = h('span', { class: `val ${opts.mono ? 'mono' : ''} ${hidden ? 'masked' : ''}` }, hidden ? '••••••••••••' : raw(value));
      let shown = !hidden;
      return h('div', { class: 'kv' },
        h('span', { class: 'k' }, label),
        valEl,
        h('span', { class: 'kv-actions' },
          opts.secret ? h('button', { class: 'icon-btn small', title: 'Show / hide', onclick: (ev) => {
            shown = !shown;
            valEl.textContent = shown ? value : '••••••••••••';
            valEl.classList.toggle('masked', !shown);
            clear(ev.currentTarget).appendChild(icon(shown ? 'eyeOff' : 'eye', 16));
          } }, icon(hidden ? 'eye' : 'eyeOff', 16)) : null,
          opts.link ? h('button', { class: 'icon-btn small', title: 'Open link', onclick: () => storage.openExternal(value) }, icon('link', 16)) : null,
          opts.copy !== false ? h('button', { class: 'icon-btn small', title: 'Copy', onclick: () => copy(value, label) }, icon('copy', 16)) : null));
    };
    const pw = resolveRefs(db, getField(e, 'Password'));
    const s = strength(pw);
    let otp = entryOtp(e);
    const otpCodeEl = h('span', { class: 'val mono otp-code' }, '······');
    const otpRing = h('span', { class: 'otp-time' });
    const url = resolveRefs(db, getField(e, 'URL'));
    const pk = entryPasskey(e);
    const expired = isExpired(e);
    const atts = [...e.binaries.entries()];
    put(detail,
      h('div', { class: 'detail-head' },
        backBtn(),
        itemIcon(db, e, { size: 52, big: true }),
        h('div', { class: 'detail-title' },
          h('h2', null, getField(e, 'Title') ? raw(getField(e, 'Title')) : '(untitled)'),
          h('span', { class: 'muted small' }, e.parentGroup?.name || '')),
        h('div', { class: 'detail-actions' },
          ro ? null : inBin
            ? h('button', { class: 'btn small', onclick: () => restoreEntry(e) }, 'Restore')
            : h('button', { class: 'btn small', onclick: () => { S.editing = true; renderDetail(); } }, icon('edit', 15), 'Edit'),
          h('button', { class: 'icon-btn', title: `History (${e.history.length})`, onclick: () => historyModal(e) }, icon('history')),
          ro || inBin ? null : h('button', { class: 'icon-btn', title: 'Duplicate', onclick: () => { const d = duplicateEntry(db, e); actions.markDirty(); S.entry = d; renderAll(); toast('Entry duplicated'); } }, icon('duplicate')),
          entryMoreButton(e, inBin))),
      expired ? h('div', { class: 'alert bad' }, icon('calendar', 16), `Expired on ${fmtDate(e.times.expiryTime, true)}`)
        : expiresSoon(e) ? h('div', { class: 'alert warn' }, icon('calendar', 16), `Expires on ${fmtDate(e.times.expiryTime, true)}`) : null,
      cardIfAny(
        row('Username', resolveRefs(db, getField(e, 'UserName'))),
        row('Password', pw, { secret: true, mono: true, always: !!pw }),
        pw ? h('div', { class: 'kv' }, h('span', { class: 'k' }, ''), h('span', { class: `strength-chip s${s.score}` }, s.label)) : null,
        otp ? h('div', { class: 'kv' },
          h('span', { class: 'k' }, otp.type === 'hotp' ? '2FA (HOTP)' : otp.type === 'steam' ? 'Steam Guard' : '2FA code'),
          otpCodeEl,
          h('span', { class: 'kv-actions' },
            otp.type === 'hotp'
              ? (ro ? null : h('button', { class: 'icon-btn small', title: 'Next code', onclick: async () => { otp = nextHotp(e); actions.markDirty(); tick(); } }, icon('refresh', 16)))
              : otpRing,
            h('button', { class: 'icon-btn small', title: 'Show QR code', onclick: () => showQrModal(toOtpUri(otp, getField(e, 'Title') || 'MXPass')) }, icon('qr', 16)),
            h('button', { class: 'icon-btn small', title: 'Copy code', onclick: async () => copy(await otpCode(otp), '2FA code') }, icon('copy', 16)))) : null,
        row('Website', url, { link: /^https?:\/\//i.test(url) }),
        ...customFieldNames(e).map((k) => row(k, getField(e, k), { secret: isProtected(e, k), mono: isProtected(e, k) })),
        e.times.expires && e.times.expiryTime ? h('div', { class: 'kv' }, h('span', { class: 'k' }, 'Expires'), h('span', { class: `val ${expired ? 'bad-text' : ''}` }, fmtDate(e.times.expiryTime, true))) : null,
        e.tags.length ? h('div', { class: 'kv' }, h('span', { class: 'k' }, 'Tags'), h('span', { class: 'val tags' }, e.tags.map((t) => h('button', { class: 'tag tag-btn', onclick: () => selectFilter(`tag:${t}`) }, raw(t))))) : null),
      pk ? h('div', { class: 'card' },
        h('div', { class: 'kv' }, h('span', { class: 'k' }, 'Passkey'), h('span', { class: 'val' }, icon('passkey', 15), ' ', raw(pk.relyingParty))),
        row('Passkey user', pk.username),
        h('p', { class: 'muted small pad' }, 'Passkeys saved by KeePassXC or KeePassDX are kept intact. Signing in with them happens in those apps or their browser integration.')) : null,
      atts.length ? h('div', { class: 'card' },
        h('div', { class: 'card-title' }, icon('paperclip', 15), `Attachments (${atts.length})`),
        atts.map(([name, b]) => {
          const bytes = binaryBytes(b);
          return h('div', { class: 'kv att' },
            h('span', { class: 'val' }, raw(name)), h('span', { class: 'muted small' }, humanSize(bytes.length)),
            h('span', { class: 'kv-actions' },
              /\.(png|jpe?g|gif|webp|bmp|ico|avif|txt|md|log|csv|json|xml|ini|conf|cfg|pem|pub|asc|key|yaml|yml)$/i.test(name)
                ? h('button', { class: 'icon-btn small', title: 'Preview', onclick: () => attachmentPreview(name, binaryBytes(b)) }, icon('eye', 16)) : null,
              h('button', { class: 'icon-btn small', title: 'Save to disk', onclick: async () => { await storage.saveAs(name, binaryBytes(b), 'any'); } }, icon('download', 16))));
        })) : null,
      getField(e, 'Notes') ? h('div', { class: 'card notes' }, h('span', { class: 'k' }, 'Notes'),
        S.settings.markdownNotes ? renderMarkdown(getField(e, 'Notes'), (u) => storage.openExternal(u)) : h('pre', { class: 'notes-text' }, getField(e, 'Notes'))) : null,
      h('p', { class: 'muted small meta' },
        `Created ${fmtDate(e.times.creationTime)} · Modified ${fmtDate(e.times.lastModTime)}${e.history.length ? ` · ${e.history.length} previous version${e.history.length > 1 ? 's' : ''}` : ''}`));
    async function tick() {
      if (!otp) return;
      try {
        otpCodeEl.textContent = formatCode(await otpCode(otp));
        if (otp.type !== 'hotp') {
          const left = secondsLeft(otp);
          otpRing.textContent = t(`${left}s`);
          otpRing.classList.toggle('low', left <= 5);
        }
      } catch { otpCodeEl.textContent = t('invalid secret'); }
    }
    if (otp) { tick(); if (otp.type !== 'hotp') totpTimer = setInterval(tick, 1000); }
  }

  function entryMoreButton(e, inBin) {
    const btn = h('button', { class: 'icon-btn', title: 'More' }, icon('menu'));
    btn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      document.querySelector('.menu')?.remove();
      const item = (label, fn) => h('button', { class: 'menu-item', onclick: () => { menu.remove(); fn(); } }, label);
      const menu = h('div', { class: 'menu' },
        item('Copy username', () => copy(getField(e, 'UserName'), 'Username')),
        item('Copy password', () => copy(getField(e, 'Password'), 'Password')),
        getField(e, 'URL') ? item('Copy URL', () => copy(getField(e, 'URL'), 'URL')) : null,
        ro ? null : h('hr'),
        ro || inBin ? null : item('Save as template', () => saveAsTemplate(e)),
        ro ? null : item(inBin ? 'Delete permanently' : 'Move to recycle bin', () => deleteEntry(e)));
      placeMenu(menu, btn);
    });
    return btn;
  }

  // ---------- entry editor ----------
  function renderEditor(e) {
    const isNew = !!e._mxNew;
    const f = {
      Title: getField(e, 'Title'), UserName: getField(e, 'UserName'), Password: getField(e, 'Password'),
      URL: getField(e, 'URL'), Notes: getField(e, 'Notes'), tags: e.tags.join(', '),
      icon: e.icon ?? 0, customIcon: e.customIcon, fgColor: e.fgColor || '', bgColor: e.bgColor || '',
      expires: !!e.times.expires, expiryTime: e.times.expiryTime || new Date(Date.now() + 90 * 86400000),
    };
    const existingOtp = entryOtp(e);
    f.otp = getField(e, 'otp') || (existingOtp ? toOtpUri(existingOtp, f.Title || 'MXPass') : '');
    const custom = customFieldNames(e).map((k) => ({ k, v: getField(e, k), p: isProtected(e, k) }));
    const addedAtts = [];
    const removedAtts = new Set();
    const meter = strengthMeter();
    const err = h('p', { class: 'error-text' });
    let pwInputEl;
    const groups = [];
    const multiFiles = unlockedFiles().filter((x) => !x.readOnly);
    for (const fl of multiFiles.length ? multiFiles : [S.file]) {
      const fbin = recycleBin(fl.db);
      const walk = (g, d) => { if (g === fbin) return; groups.push([g, d, fl]); g.groups.forEach((c) => walk(c, d + 1)); };
      walk(fl.db.getDefaultGroup(), 0);
    }
    let targetGroup = e.parentGroup;

    const iconBtn = h('button', { type: 'button', class: 'icon-pick', title: 'Change icon', onclick: () => iconPicker(f, (p) => { f.icon = p.icon ?? f.icon; f.customIcon = p.customIcon; refreshIcon(); }) });
    const refreshIcon = () => clear(iconBtn).append(itemIcon(db, { icon: f.icon, customIcon: f.customIcon, fgColor: f.fgColor, bgColor: f.bgColor }, { size: 52, big: true }));
    refreshIcon();

    const otpSummary = h('div', { class: 'otp-summary' });
    const renderOtpSummary = () => {
      clear(otpSummary);
      let c = null;
      try { c = f.otp ? parseOtp(f.otp) : null; } catch { c = null; }
      put(otpSummary,
        h('span', { class: c ? '' : 'muted' }, c ? `${c.type === 'hotp' ? 'HOTP' : c.type === 'steam' ? 'Steam Guard' : 'TOTP'} · ${c.type === 'steam' ? '5 chars' : `${c.digits} digits`}${c.type === 'totp' ? ` · ${c.period}s` : ''}${c.issuer ? ` · ${c.issuer}` : ''}` : 'Not set up'),
        h('button', { type: 'button', class: 'btn small', onclick: () => otpSetupModal(f.otp, f.Title, (uri) => { f.otp = uri; renderOtpSummary(); }) }, icon('qr', 14), c ? 'Edit' : 'Set up'));
    };
    renderOtpSummary();

    const customBox = h('div', { class: 'stack' });
    const renderCustom = () => {
      clear(customBox);
      custom.forEach((c, i) => customBox.append(h('div', { class: 'custom-row' },
        h('input', { value: c.k, placeholder: 'Field name', oninput: (ev) => (c.k = ev.target.value) }),
        h('input', { value: c.v, placeholder: c.hint || 'Value', class: c.p ? 'mono' : '', type: c.p ? 'password' : 'text', autocomplete: 'off', oninput: (ev) => (c.v = ev.target.value) }),
        h('label', { class: 'check small', title: 'Protect (hide and encrypt in memory)' }, h('input', { type: 'checkbox', checked: c.p, onchange: (ev) => { c.p = ev.target.checked; renderCustom(); } }), 'Hidden'),
        h('button', { type: 'button', class: 'icon-btn small', title: 'Remove field', onclick: () => { custom.splice(i, 1); renderCustom(); } }, icon('x', 16)))));
    };
    if (e._mxTemplate) {
      for (const tf of e._mxTemplate.fields) if (!custom.some((c) => c.k === tf.name)) custom.push({ k: tf.name, v: tf.value || '', p: tf.hidden, hint: tf.hint });
    }
    renderCustom();

    const attBox = h('div', { class: 'stack' });
    const renderAtts = () => {
      clear(attBox);
      for (const [name, b] of e.binaries) {
        if (removedAtts.has(name)) continue;
        attBox.append(h('div', { class: 'att-row' }, icon('paperclip', 14), h('span', { class: 'grow' }, name), h('span', { class: 'muted small' }, humanSize(binaryBytes(b).length)),
          h('button', { type: 'button', class: 'icon-btn small', title: 'Remove', onclick: () => { removedAtts.add(name); renderAtts(); } }, icon('x', 15))));
      }
      addedAtts.forEach((a, i) => attBox.append(h('div', { class: 'att-row new' }, icon('paperclip', 14), h('span', { class: 'grow' }, a.name), h('span', { class: 'muted small' }, humanSize(a.data.byteLength)),
        h('button', { type: 'button', class: 'icon-btn small', title: 'Remove', onclick: () => { addedAtts.splice(i, 1); renderAtts(); } }, icon('x', 15)))));
    };
    renderAtts();

    const pad = (n) => String(n).padStart(2, '0');
    const toLocalInput = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
    const expiryInput = h('input', { type: 'datetime-local', value: toLocalInput(f.expiryTime), disabled: !f.expires, onchange: (ev) => { const d = new Date(ev.target.value); if (!isNaN(d)) f.expiryTime = d; } });

    const markChips = (row) => row.querySelectorAll('.color-chip').forEach((b) => b.classList.toggle('on', (b.dataset.c || '') === (f.bgColor || '') || (!b.dataset.c && !f.bgColor)));
    const colorInput = (key, label) => {
      const inp = h('input', { type: 'color', value: f[key] || (key === 'bgColor' ? '#7c5cff' : '#ffffff'), oninput: (ev) => { f[key] = ev.target.value; refreshIcon(); } });
      return h('div', { class: 'field' }, h('span', null, label), h('div', { class: 'row gap' }, inp, h('button', { type: 'button', class: 'btn small', onclick: () => { f[key] = ''; refreshIcon(); } }, 'Default')));
    };

    const submit = async (ev) => {
      ev.preventDefault();
      err.textContent = '';
      if (f.otp.trim()) { try { parseOtp(f.otp); } catch (x) { return (err.textContent = t(`2FA: ${x.message}`)); } }
      const names = custom.map((c) => c.k.trim()).filter(Boolean);
      if (new Set(names).size !== names.length) return (err.textContent = t('Custom field names must be unique.'));
      if (names.some((n) => ['Title', 'UserName', 'Password', 'URL', 'Notes', 'otp'].includes(n))) return (err.textContent = t('That custom field name is reserved.'));
      if (!isNew) e.pushHistory();
      for (const k of ['Title', 'UserName', 'Password', 'URL', 'Notes']) setField(e, k, f[k]);
      const oldOtp = entryOtp(e);
      if (f.otp.trim()) {
        setField(e, 'otp', f.otp.trim(), true);
        if (oldOtp?.source && oldOtp.source !== 'otp') for (const k of [...e.fields.keys()]) if (/^(TimeOtp-|HmacOtp-|TOTP Seed|TOTP Settings)/.test(k)) e.fields.delete(k);
      } else {
        e.fields.delete('otp');
        for (const k of [...e.fields.keys()]) if (/^(TimeOtp-|HmacOtp-|TOTP Seed|TOTP Settings)/.test(k)) e.fields.delete(k);
      }
      for (const k of customFieldNames(e)) e.fields.delete(k);
      for (const c of custom) if (c.k.trim()) setField(e, c.k.trim(), c.v, c.p);
      e.tags = f.tags.split(',').map((t) => t.trim()).filter(Boolean);
      e.icon = f.icon;
      e.customIcon = f.customIcon;
      e.fgColor = f.fgColor || undefined;
      e.bgColor = f.bgColor || undefined;
      e.times.expires = f.expires;
      if (f.expires) e.times.expiryTime = f.expiryTime;
      for (const n of removedAtts) e.binaries.delete(n);
      for (const a of addedAtts) await addAttachment(db, e, a.name, a.data);
      e.times.update();
      delete e._mxNew;
      delete e._mxTemplate;
      let saved = e;
      if (targetGroup && targetGroup !== e.parentGroup) saved = moveItem(e, targetGroup) || e;
      S.entry = saved;
      S.editing = false;
      actions.markDirty(fileOf(saved));
      renderAll();
      toast(actions.canAutoSave() ? 'Entry saved' : 'Entry saved. Press Ctrl+S to write the file', 'ok');
    };
    const cancel = () => {
      if (isNew) { db.move(e, null); S.entry = null; }
      S.editing = false;
      renderAll();
    };
    put(detail, h('form', { class: 'editor stack', onsubmit: submit },
      h('div', { class: 'detail-head' }, backBtn(), iconBtn, h('h2', null, isNew ? (e._mxTemplate && e._mxTemplate.id !== 'login' ? `New ${e._mxTemplate.name}` : 'New entry') : 'Edit entry')),
      h('label', { class: 'field' }, h('span', null, 'Title'), h('input', { value: f.Title, oninput: (ev) => (f.Title = ev.target.value), autocomplete: 'off', required: true })),
      e._mxTemplate?.noUser ? null : h('label', { class: 'field' }, h('span', null, 'Username'), h('input', { value: f.UserName, oninput: (ev) => (f.UserName = ev.target.value), autocomplete: 'off', spellcheck: 'false' })),
      e._mxTemplate?.hidePassword && !f.Password ? null : [h('div', { class: 'field' }, h('span', null, 'Password'),
        h('div', { class: 'row gap' },
          passwordInput({ value: f.Password, masked: S.settings.maskPasswords, ref: (el) => (pwInputEl = el), onInput: (v) => { f.Password = v; meter.update(v); } }),
          h('button', { type: 'button', class: 'btn', title: 'Generate', onclick: () => generatorModal((p) => { f.Password = p; pwInputEl.value = p; pwInputEl.type = 'text'; meter.update(p); }) }, icon('dice', 16)))),
      meter],
      e._mxTemplate?.noUser ? null : h('label', { class: 'field' }, h('span', null, 'Website'), h('input', { value: f.URL, placeholder: 'https://', oninput: (ev) => (f.URL = ev.target.value), autocomplete: 'off', spellcheck: 'false' })),
      h('div', { class: 'field' }, h('span', null, '2FA / one-time password'), otpSummary),
      h('div', { class: 'field' }, h('div', { class: 'row between' }, h('span', null, 'Fields'),
        h('button', { type: 'button', class: 'btn small', onclick: () => { custom.push({ k: '', v: '', p: false }); renderCustom(); } }, icon('plus', 14), 'Add field')), customBox),
      h('label', { class: 'field' }, h('span', null, 'Notes'), h('textarea', { rows: 4, oninput: (ev) => (f.Notes = ev.target.value) }, f.Notes)),
      h('details', { class: 'more', open: f.expires || f.fgColor || f.bgColor || e.binaries.size || custom.length ? true : null },
        h('summary', null, 'More options'),
        h('div', { class: 'stack' },
          h('label', { class: 'field' }, h('span', null, 'Group'),
            h('select', { onchange: (ev) => (targetGroup = groups[+ev.target.value][0]) },
              groups.map(([g, d, fl], i) => h('option', { value: i, selected: g === e.parentGroup }, `${multiFiles.length > 1 && d === 0 ? `${fl.name} › ` : ''}${' '.repeat(d)}${g.name || '(unnamed)'}`)))),
          h('label', { class: 'field' }, h('span', null, 'Tags (comma separated)'), h('input', { value: f.tags, oninput: (ev) => (f.tags = ev.target.value), autocomplete: 'off' })),
          h('div', { class: 'field' },
            h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: f.expires, onchange: (ev) => { f.expires = ev.target.checked; expiryInput.disabled = !f.expires; } }), 'Expires'),
            expiryInput),
          h('div', { class: 'field' }, h('span', null, 'Colour tag'),
            h('div', { class: 'color-row' },
              h('button', { type: 'button', class: `color-chip none ${!f.bgColor ? 'on' : ''}`, title: 'No colour', onclick: (ev) => { f.bgColor = ''; refreshIcon(); markChips(ev.currentTarget.parentNode); } }),
              COLORS.map(([n, c]) => h('button', { type: 'button', class: `color-chip ${colorName(f.bgColor) === n ? 'on' : ''}`, title: n, dataset: { c }, ref: (el) => (el.style.background = c), onclick: (ev) => { f.bgColor = c; refreshIcon(); markChips(ev.currentTarget.parentNode); } })))),
          h('div', { class: 'grid2' }, colorInput('bgColor', 'Custom icon colour'), colorInput('fgColor', 'Title colour')),
          h('div', { class: 'field' }, h('div', { class: 'row between' }, h('span', null, 'Attachments'),
            h('button', { type: 'button', class: 'btn small', onclick: async () => {
              const file = await storage.openKeyFile();
              if (!file) return;
              if (file.data.byteLength > 50 * 1048576) return toast('Attachments over 50 MB make the database slow. Pick a smaller file.', 'warn');
              addedAtts.push({ name: file.name, data: file.data });
              renderAtts();
            } }, icon('paperclip', 14), 'Attach file…')), attBox))),
      err,
      h('div', { class: 'row end sticky-actions' },
        h('button', { type: 'button', class: 'btn', onclick: cancel }, 'Cancel'),
        h('button', { type: 'submit', class: 'btn primary' }, 'Save entry'))));
    meter.update(f.Password);
    detail.querySelector('input')?.focus();
  }

  function renderAll() {
    if (S.entry && !fileOf(S.entry)) S.entry = null;
    if (S.group && !fileOf(S.group)) S.group = null;
    if (S.entry) activate(S.entry); else if (S.group) activate(S.group); else { db = S.db; ro = S.readOnly; }
    if (!S.group && !S.filter && db) S.group = db.getDefaultGroup();
    updateHeader(); renderTree(); renderList(); renderDetail(); actions.sessionTouch?.();
  }

  function selectGroup(g) {
    toggleDrawer(false);
    activate(g);
    S.group = g; S.filter = null; S.entry = null; S.editing = false; S.search = ''; searchInput.value = '';
    renderAll();
  }
  function selectFilter(k) {
    toggleDrawer(false);
    S.filter = k === 'all' ? 'all' : k; S.entry = null; S.editing = false; S.search = ''; searchInput.value = '';
    renderAll();
  }

  function addEntry(template) {
    if (S.group && !S.filter && !S.search) activate(S.group);
    if (ro) {
      const w = unlockedFiles().find((x) => !x.readOnly);
      if (!w) return toast('All open vaults are read-only', 'warn');
      setActiveFile(w); db = S.db; ro = false;
    }
    const target = !S.filter && !S.search && S.group && fileOf(S.group) === S.file && S.group !== recycleBin(db) ? S.group : db.getDefaultGroup();
    const e = db.createEntry(target);
    e._mxNew = true;
    if (template) {
      e._mxTemplate = template;
      e.icon = template.icon;
      if (template.entry) {
        setField(e, 'Notes', getField(template.entry, 'Notes'));
        if (template.entry.customIcon) e.customIcon = template.entry.customIcon;
      }
    }
    if (db.meta.defaultUser && !template?.noUser) setField(e, 'UserName', db.meta.defaultUser);
    S.entry = e;
    S.editing = true;
    S.search = '';
    searchInput.value = '';
    renderAll();
  }

  async function deleteEntry(e) {
    activate(e);
    const inBin = isInRecycleBin(db, e);
    const title = getField(e, 'Title') || 'this entry';
    const binOn = db.meta.recycleBinEnabled;
    if (inBin || !binOn) {
      if (!(await confirmBox('Delete permanently?', `"${title}" will be removed for good.`, 'Delete', true))) return;
      db.move(e, null);
    } else {
      db.remove(e);
    }
    S.entry = null;
    actions.markDirty();
    renderAll();
    toast(inBin || !binOn ? 'Entry deleted' : 'Moved to recycle bin');
  }

  function restoreEntry(e) {
    activate(e);
    const prev = e.previousParentGroup ? db.getGroup(e.previousParentGroup) : null;
    db.move(e, prev && !isInRecycleBin(db, prev) ? prev : db.getDefaultGroup());
    actions.markDirty();
    S.entry = null;
    renderAll();
    toast('Entry restored');
  }

  async function emptyBin() {
    const b = recycleBin(db);
    if (!b || !(await confirmBox('Empty recycle bin?', 'Everything in the recycle bin will be permanently deleted.', 'Empty', true))) return;
    [...b.entries].forEach((e) => db.move(e, null));
    [...b.groups].forEach((g) => db.move(g, null));
    S.entry = null;
    actions.markDirty();
    renderAll();
  }

  async function deleteGroup() {
    const g = S.group;
    if (g) activate(g);
    if (!g || S.filter || g === db.getDefaultGroup() || g === recycleBin(db)) return toast('Select a group to delete first', 'warn');
    const binOn = db.meta.recycleBinEnabled;
    if (!(await confirmBox('Delete group?', binOn ? `"${g.name}" and everything in it will move to the recycle bin.` : `"${g.name}" and everything in it will be permanently deleted.`, 'Delete', true))) return;
    S.group = g.parentGroup || db.getDefaultGroup();
    if (binOn) db.remove(g); else db.move(g, null);
    if (db.meta.entryTemplatesGroup?.equals?.(g.uuid)) db.meta.entryTemplatesGroup = undefined;
    S.entry = null;
    actions.markDirty();
    renderAll();
  }

  actions.rerender = renderAll;
  actions.addEntry = () => addEntry();
  actions.focusSearch = () => searchInput.focus();
  actions.selectGroup = selectGroup;
  actions.selectEntry = (e) => { activate(e); S.entry = e; S.group = e.parentGroup; S.filter = null; S.search = ''; searchInput.value = ''; S.editing = false; renderAll(); };

  // Rename / remove a tag everywhere (right-click a tag in the sidebar).
  actions.tagMenu = (btn, tag) => {
    document.querySelector('.menu')?.remove();
    const each = (fn) => { for (const f of unlockedFiles()) { if (f.readOnly) continue; let n = 0; for (const e of f.db.getDefaultGroup().allEntries()) if (e.tags.includes(tag)) { fn(e); n++; } if (n) actions.markDirty(f); } };
    const menu = h('div', { class: 'menu' },
      h('button', { class: 'menu-item', onclick: async () => {
        menu.remove();
        const name = await promptBox('Rename tag', 'New name', tag);
        if (!name || name === tag) return;
        each((e) => { e.tags = [...new Set(e.tags.map((t) => (t === tag ? name : t)))]; });
        if (S.filter === `tag:${tag}`) S.filter = `tag:${name}`;
        renderAll();
      } }, 'Rename tag…'),
      h('button', { class: 'menu-item', onclick: async () => {
        menu.remove();
        if (!(await confirmBox('Remove tag?', `"${tag}" will be removed from every entry. The entries themselves stay.`, 'Remove', true))) return;
        each((e) => { e.tags = e.tags.filter((t) => t !== tag); });
        if (S.filter === `tag:${tag}`) S.filter = 'all';
        renderAll();
      } }, 'Remove tag from all entries'));
    placeMenu(menu, btn);
  };

  // KeeWeb-style keyboard shortcuts (not while typing or with a dialog open).
  actions.keyCommand = (ev) => {
    if (topModal() || S.screen !== 'vault') return;
    const t = ev.target;
    const typing = t && (t.isContentEditable || /^(input|textarea|select)$/i.test(t.tagName));
    const mod = ev.ctrlKey || ev.metaKey;
    const k = ev.key;
    if (mod && k.toLowerCase() === 'g') { ev.preventDefault(); generatorModal(); return; }
    if (typing) return;
    const e = S.entry;
    if (k === '?' || (mod && k === '/')) { ev.preventDefault(); shortcutsModal(); return; }
    if (k === 'ArrowDown' || k === 'ArrowUp') {
      if (!currentList.length) return;
      ev.preventDefault();
      const i = currentList.indexOf(e);
      const next = currentList[Math.max(0, Math.min(currentList.length - 1, i + (k === 'ArrowDown' ? 1 : -1)))] || currentList[0];
      selectEntry(next);
      return;
    }
    if (!e) return;
    const ef = fileOf(e);
    if (mod && k.toLowerCase() === 'c' && !window.getSelection()?.toString()) { ev.preventDefault(); copy(resolveRefs(ef.db, getField(e, 'Password')), 'Password'); }
    else if (mod && k.toLowerCase() === 'b') { ev.preventDefault(); copy(resolveRefs(ef.db, getField(e, 'UserName')), 'Username'); }
    else if (mod && k.toLowerCase() === 'u') { ev.preventDefault(); const u = resolveRefs(ef.db, getField(e, 'URL')); if (/^https?:\/\//i.test(u)) storage.openExternal(u); else copy(u, 'URL'); }
    else if (mod && k.toLowerCase() === 'd' && !ef.readOnly) { ev.preventDefault(); activate(e); const d = duplicateEntry(db, e); actions.markDirty(); S.entry = d; renderAll(); toast('Entry duplicated'); }
    else if (k === 'Enter' && !ef.readOnly) { ev.preventDefault(); selectEntry(e, { edit: true }); }
    else if ((k === 'Delete' || (mod && k === 'Backspace')) && !ef.readOnly) { ev.preventDefault(); deleteEntry(e); }
  };
  renderAll();
}

function cardIfAny(...rows) {
  const kids = rows.flat().filter(Boolean);
  return kids.length ? h('div', { class: 'card' }, kids) : null;
}

function placeMenu(menu, btn) {
  const r = btn.getBoundingClientRect();
  menu.style.top = `${r.bottom + 6}px`;
  menu.style.right = `${Math.max(8, window.innerWidth - r.right)}px`;
  overlayRoot().appendChild(menu);
  setTimeout(() => document.addEventListener('click', () => menu.remove(), { once: true }));
}

function menuButton() {
  const btn = h('button', { class: 'icon-btn', title: 'Menu' }, icon('menu'));
  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    document.querySelector('.menu')?.remove();
    const f = S.file;
    const item = (label, fn, ic, hint) => h('button', { class: 'menu-item', onclick: () => { menu.remove(); fn(); } }, ic ? icon(ic, 15) : null, label, hint ? h('span', { class: 'kbd' }, hint) : null);
    const menu = h('div', { class: 'menu' },
      item('Open another file…', () => actions.openAnother(), 'open', 'Ctrl+O'),
      actions.cloudOn?.() ? item('Open from cloud…', () => actions.openCloud(), 'cloud') : null,
      item('New database…', () => actions.newDatabase(), 'plus'),
      item('Your vaults', () => actions.showOpenScreen(), 'database'),
      h('hr'),
      f && !f.readOnly ? item(`Save ${f.name}`, () => actions.save(), 'save', 'Ctrl+S') : null,
      S.files.length > 1 ? item('Save all', () => actions.saveAll(), 'save', 'Ctrl+Shift+S') : null,
      item(f?.readOnly ? 'Save a copy as…' : 'Save as…', () => actions.save(true), 'download'),
      f && actions.cloudOn?.() ? item('Save to cloud…', () => actions.saveToCloud(f), 'cloud') : null,
      f && actions.bioOn?.() ? item('Fingerprint / face unlock…', () => actions.biometric(f), 'finger') : null,
      f ? item('Emergency kit…', () => actions.emergencyKit(f), 'key') : null,
      item('Database settings…', dbSettingsModal, 'database'),
      f && !f.readOnly ? item('Import from another app…', () => importIntoFlow(f), 'upload') : null,
      item('Export…', () => exportModal(f), 'upload'),
      h('hr'),
      // On phones these live here instead of the top bar.
      h('div', { class: 'm-only' },
        item('Password generator', () => generatorModal(), 'dice'),
        item('Password health', healthModal, 'shield'),
        item('Switch theme', () => document.querySelector('.theme-toggle')?.click(), 'moon'),
        h('hr')),
      item('Settings…', settingsModal, 'gear'),
      item('Keyboard shortcuts', shortcutsModal, 'info', '?'),
      item('About MXPass', aboutModal, 'info'),
      h('hr'),
      item('Lock all', () => actions.lock(), 'lock', 'Ctrl+L'),
      item(S.files.length > 1 ? 'Close all vaults' : 'Close vault', async () => {
        if (S.files.some((x) => x.dirty && !x.readOnly && !x.demo) && !(await confirmBox('Unsaved changes', 'Close without saving? Unsaved changes will be lost.', 'Close without saving', true))) return;
        closeAllModals();
        actions.closeVault();
      }, 'x'));
    placeMenu(menu, btn);
  });
  return btn;
}
