import { h, clear, icon, logo } from './dom.js';
import {
  S, actions, toast, copy, confirmBox, passwordInput, strengthMeter, put, fmtDate, hostOf, itemIcon,
  storeSettings, themeToggle, download, humanSize, closeAllModals,
} from './common.js';
import {
  getField, setField, isProtected, customFieldNames, recycleBin, isInRecycleBin, entryPasskey,
  binaryBytes, addAttachment, duplicateEntry, isExpired, expiresSoon,
} from '../core/vault.js';
import { parseOtp, entryOtp, toOtpUri, otpCode, secondsLeft, nextHotp, formatCode } from '../core/otp.js';
import { strength } from '../core/health.js';
import { templatesGroup } from '../core/templates.js';
import * as storage from '../platform/storage.js';
import {
  generatorModal, healthModal, settingsModal, aboutModal, changeKeyModal, dbSettingsModal, iconPicker,
  otpSetupModal, showQrModal, historyModal, templatePicker, saveAsTemplate, groupModal, mergeFlow, searchOptionsModal,
} from './dialogs.js';

let totpTimer = null;
export function stopTimers() { clearInterval(totpTimer); }

const SORTS = [['title', 'Title'], ['username', 'Username'], ['url', 'URL'], ['created', 'Date created'], ['modified', 'Date modified'], ['expires', 'Expiry date']];
const FILTERS = [
  ['all', 'All entries', 'list'],
  ['otp', '2FA codes', 'clock'],
  ['passkey', 'Passkeys', 'passkey'],
  ['attachments', 'With attachments', 'paperclip'],
  ['expired', 'Expired / expiring', 'calendar'],
];

export function renderVault(app) {
  S.screen = 'vault';
  stopTimers();
  const db = S.db;
  const ro = S.readOnly;
  const searchInput = h('input', {
    class: 'search', type: 'search', placeholder: 'Search (Ctrl+F)', value: S.search, autocomplete: 'off', spellcheck: 'false',
    oninput: (e) => { S.search = e.target.value; renderList(); },
  });
  const titleEl = h('span', { class: 'db-title' });
  const saveBtnEl = h('button', { class: 'icon-btn save-btn', onclick: () => actions.save() }, icon('save'));
  const colorDot = h('span', { class: 'db-dot' });
  const top = h('header', { class: 'topbar' },
    h('div', { class: 'brand' }, logo(26), colorDot, titleEl, ro ? h('span', { class: 'ro-badge', title: 'Opened read-only. Changes cannot be saved.' }, icon('readonly', 13), 'Read-only') : null),
    h('div', { class: 'search-wrap' }, icon('search', 16), searchInput,
      h('button', { class: 'icon-btn small search-opts', title: 'Search options', onclick: () => searchOptionsModal(renderList) }, icon('filter', 15))),
    h('div', { class: 'top-actions' },
      h('span', { class: 'top-net' }),
      ro ? null : saveBtnEl,
      h('button', { class: 'icon-btn', title: 'Password generator', onclick: () => generatorModal() }, icon('dice')),
      h('button', { class: 'icon-btn', title: 'Password health', onclick: healthModal }, icon('shield')),
      themeToggle(),
      h('button', { class: 'icon-btn', title: 'Lock (Ctrl+L)', onclick: () => actions.lock() }, icon('lock')),
      menuButton()));
  const sidebar = h('aside', { class: 'sidebar' });
  const list = h('section', { class: 'list' });
  const detail = h('section', { class: 'detail' });
  clear(app).appendChild(h('div', { class: 'vault' }, top, h('div', { class: 'panes' }, sidebar, list, detail)));
  actions.renderNetPills?.();

  function updateHeader() {
    saveBtnEl.classList.toggle('dirty', S.dirty);
    saveBtnEl.title = S.dirty ? 'Save changes (Ctrl+S)' : 'All changes saved';
    titleEl.textContent = `${S.dirty ? '● ' : ''}${S.fileName}`;
    document.title = `${S.dirty ? '* ' : ''}${S.fileName} · MXPass`;
    const c = db.meta.color;
    colorDot.style.background = c && /^#[0-9a-f]{6}$/i.test(c) ? c : 'transparent';
    colorDot.hidden = !c;
  }
  actions.updateHeader = updateHeader;

  // ---------- drag & drop (entries/groups onto groups) ----------
  let dragItem = null;
  const dropTarget = (g) => ({
    ondragover: (e) => { if (dragItem && !ro && dragItem !== g) { e.preventDefault(); e.currentTarget.classList.add('drop'); } },
    ondragleave: (e) => e.currentTarget.classList.remove('drop'),
    ondrop: (e) => {
      e.preventDefault();
      e.stopPropagation();
      e.currentTarget.classList.remove('drop');
      if (!dragItem || ro) return;
      for (let p = g; p; p = p.parentGroup) if (p === dragItem) return toast('Can\'t move a group into itself', 'warn');
      if (dragItem.parentGroup === g) return;
      if (g === recycleBin(db)) db.remove(dragItem); else db.move(dragItem, g);
      dragItem = null;
      actions.markDirty();
      renderAll();
      toast(g === recycleBin(db) ? 'Moved to recycle bin' : `Moved to ${g.name}`);
    },
  });

  function renderTree() {
    clear(sidebar);
    const bin = recycleBin(db);
    const tg = templatesGroup(db);
    const node = (g, depth) => {
      if (g === bin) return null;
      const active = S.group === g && !S.search && !S.filter;
      return [
        h('button', {
          class: `group ${active ? 'active' : ''} ${g === tg ? 'tpl-group' : ''}`,
          dataset: { depth: String(Math.min(depth, 6)) },
          draggable: !ro && depth > 0 ? 'true' : null,
          ondragstart: () => (dragItem = g),
          ...dropTarget(g),
          onclick: () => selectGroup(g),
          ondblclick: () => { if (!ro) groupModal(g); },
        }, itemIcon(db, g, { size: 22 }), h('span', { class: 'gname' }, g.name || '(unnamed)'), g.entries.length ? h('span', { class: 'count' }, g.entries.length) : null),
        ...g.groups.map((c) => node(c, depth + 1)),
      ];
    };
    const tags = new Map();
    for (const e of db.getDefaultGroup().allEntries()) if (!isInRecycleBin(db, e)) for (const t of e.tags) tags.set(t, (tags.get(t) || 0) + 1);
    put(sidebar,
      h('div', { class: 'side-head' },
        h('span', null, 'Groups'),
        ro ? null : h('div', null,
          h('button', { class: 'icon-btn small', title: 'New group', onclick: () => groupModal(null, { isNew: true, parent: S.group && S.group !== bin ? S.group : db.getDefaultGroup() }) }, icon('plus', 16)),
          h('button', { class: 'icon-btn small', title: 'Edit group', onclick: () => { if (S.group && S.group !== bin) groupModal(S.group); } }, icon('edit', 16)),
          h('button', { class: 'icon-btn small', title: 'Delete group', onclick: deleteGroup }, icon('trash', 16)))),
      h('nav', { class: 'tree' }, node(db.getDefaultGroup(), 0)),
      h('div', { class: 'side-head' }, h('span', null, 'Filters')),
      h('nav', { class: 'tree' }, FILTERS.map(([k, label, ic]) => {
        const n = countFilter(k);
        if (k !== 'all' && !n) return null;
        return h('button', { class: `group ${S.filter === k ? 'active' : ''}`, onclick: () => selectFilter(k) }, icon(ic, 16), h('span', { class: 'gname' }, label), h('span', { class: 'count' }, n));
      })),
      tags.size ? [h('div', { class: 'side-head' }, h('span', null, 'Tags')),
        h('div', { class: 'tag-cloud' }, [...tags].sort((a, b) => a[0].localeCompare(b[0])).map(([t, n]) =>
          h('button', { class: `tag tag-btn ${S.filter === `tag:${t}` ? 'on' : ''}`, onclick: () => selectFilter(`tag:${t}`) }, `${t} · ${n}`)))] : null,
      bin ? h('button', {
        class: `group bin ${S.group === bin && !S.search && !S.filter ? 'active' : ''}`, ...dropTarget(bin),
        onclick: () => selectGroup(bin),
      }, icon('trash', 16), h('span', { class: 'gname' }, 'Recycle Bin'), bin.entries.length + bin.groups.length ? h('span', { class: 'count' }, bin.entries.length + bin.groups.length) : null) : null);
  }

  function liveEntries({ includeBin = false } = {}) {
    const out = [];
    const tg = templatesGroup(db);
    for (const e of db.getDefaultGroup().allEntries()) {
      if (!includeBin && isInRecycleBin(db, e)) continue;
      if (!includeBin && tg) { let p = e.parentGroup, skip = false; while (p) { if (p === tg) { skip = true; break; } p = p.parentGroup; } if (skip) continue; }
      out.push(e);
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
    return true;
  }
  function countFilter(k) { return liveEntries().filter((e) => matchesFilter(e, k)).length; }

  function searchMatcher() {
    const so = S.settings.search;
    const q = S.search.trim();
    if (!q) return null;
    let test;
    if (so.regex) {
      try { const re = new RegExp(q, so.caseSensitive ? '' : 'i'); test = (s) => re.test(s); } catch { return () => false; }
    } else {
      const needle = so.caseSensitive ? q : q.toLowerCase();
      test = (s) => (so.caseSensitive ? s : s.toLowerCase()).includes(needle);
    }
    return (e) => {
      const parts = [];
      if (so.title) parts.push(getField(e, 'Title'));
      if (so.username) parts.push(getField(e, 'UserName'));
      if (so.url) parts.push(getField(e, 'URL'));
      if (so.notes) parts.push(getField(e, 'Notes'));
      if (so.custom) for (const k of customFieldNames(e)) if (!isProtected(e, k)) parts.push(getField(e, k));
      if (so.tags) parts.push(e.tags.join(' '));
      return parts.some((p) => p && test(p));
    };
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
    const menu = h('div', { class: 'menu' },
      SORTS.map(([k, l]) => h('button', { class: `menu-item ${S.settings.sort === k ? 'checked' : ''}`, onclick: () => { S.settings.sort = k; storeSettings(); menu.remove(); renderList(); } }, l)),
      h('hr'),
      h('button', { class: 'menu-item', onclick: () => { S.settings.sortDesc = !S.settings.sortDesc; storeSettings(); menu.remove(); renderList(); } }, S.settings.sortDesc ? 'Ascending order' : 'Descending order'));
    placeMenu(menu, btn);
  }

  function listTitle(count) {
    if (S.search) return `Results (${count})`;
    if (S.filter) {
      if (S.filter.startsWith('tag:')) return `#${S.filter.slice(4)} (${count})`;
      return `${FILTERS.find(([k]) => k === S.filter)?.[1] || ''} (${count})`;
    }
    return `${S.group.name || ''} (${count})`;
  }

  function renderList() {
    clear(list);
    const entries = sortEntries(visibleEntries());
    const inBin = S.group === recycleBin(db) && !S.search && !S.filter;
    put(list, h('div', { class: 'list-head' },
      h('span', { class: 'list-title' }, listTitle(entries.length)),
      h('div', { class: 'row gap' },
        h('button', { class: 'icon-btn small', title: 'Sort', onclick: (e) => sortMenu(e.currentTarget) }, icon('sort', 16)),
        ro ? null : inBin
          ? (entries.length || S.group.groups.length ? h('button', { class: 'btn small danger', onclick: emptyBin }, 'Empty bin') : null)
          : [h('button', { class: 'icon-btn small', title: 'New entry from template', onclick: () => templatePicker((t) => addEntry(t)) }, icon('template', 16)),
            h('button', { class: 'btn small primary new-entry', onclick: () => addEntry(), title: 'New entry (Ctrl+N)' }, icon('plus', 15), 'New')])));
    if (inBin && S.group.groups.length) {
      put(list, h('div', { class: 'entries' }, S.group.groups.map((g) => h('div', { class: 'entry bin-group' },
        itemIcon(db, g), h('span', { class: 'entry-text' }, h('span', { class: 'entry-title' }, g.name), h('span', { class: 'entry-sub' }, 'Group')),
        ro ? null : h('button', { class: 'btn small', onclick: () => { db.move(g, db.getDefaultGroup()); actions.markDirty(); renderAll(); } }, 'Restore')))));
    }
    if (!entries.length) {
      put(list, h('div', { class: 'empty' }, S.search ? 'No matches.' : inBin ? 'Recycle bin is empty.' : S.filter ? 'Nothing here.' : 'No entries yet. Click New to add one.'));
      return;
    }
    const ul = h('div', { class: 'entries', role: 'listbox' });
    for (const e of entries) {
      const title = getField(e, 'Title') || '(untitled)';
      const sub = S.settings.showUsernames ? getField(e, 'UserName') || hostOf(getField(e, 'URL')) || '' : hostOf(getField(e, 'URL'));
      const expired = isExpired(e), soon = expiresSoon(e);
      const row = h('button', {
        class: `entry ${S.entry === e ? 'active' : ''} ${expired ? 'expired' : ''}`, role: 'option',
        draggable: ro ? null : 'true',
        ondragstart: () => (dragItem = e),
        onclick: () => { S.entry = e; S.editing = false; renderList(); renderDetail(); actions.sessionTouch?.(); },
        ondblclick: () => copy(getField(e, 'Password'), 'Password'),
      },
      itemIcon(db, e),
      h('span', { class: 'entry-text' },
        h('span', { class: 'entry-title' }, title),
        h('span', { class: 'entry-sub' }, (S.search || S.filter) && e.parentGroup ? `${sub}${sub ? ' · ' : ''}${e.parentGroup.name}` : sub)),
      h('span', { class: 'badges' },
        expired ? h('span', { class: 'badge bad', title: 'Expired' }, 'EXP') : soon ? h('span', { class: 'badge warn', title: 'Expires soon' }, 'SOON') : null,
        e.binaries.size ? h('span', { class: 'badge-ic', title: `${e.binaries.size} attachment(s)` }, icon('paperclip', 13)) : null,
        entryPasskey(e) ? h('span', { class: 'badge', title: 'Passkey' }, 'KEY') : null,
        entryOtp(e) ? h('span', { class: 'badge', title: 'Has 2FA code' }, '2FA') : null));
      if (e.fgColor && /^#[0-9a-f]{6}$/i.test(e.fgColor)) row.querySelector('.entry-title').style.color = e.fgColor;
      ul.append(row);
    }
    put(list, ul);
  }

  // ---------- entry detail ----------
  function renderDetail() {
    stopTimers();
    clear(detail);
    const e = S.entry;
    if (!e) {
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
      const valEl = h('span', { class: `val ${opts.mono ? 'mono' : ''} ${hidden ? 'masked' : ''}` }, hidden ? '••••••••••••' : value);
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
    const pw = getField(e, 'Password');
    const s = strength(pw);
    let otp = entryOtp(e);
    const otpCodeEl = h('span', { class: 'val mono otp-code' }, '······');
    const otpRing = h('span', { class: 'otp-time' });
    const url = getField(e, 'URL');
    const pk = entryPasskey(e);
    const expired = isExpired(e);
    const atts = [...e.binaries.entries()];
    put(detail,
      h('div', { class: 'detail-head' },
        itemIcon(db, e, { size: 52, big: true }),
        h('div', { class: 'detail-title' },
          h('h2', null, getField(e, 'Title') || '(untitled)'),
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
        row('Username', getField(e, 'UserName')),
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
        e.tags.length ? h('div', { class: 'kv' }, h('span', { class: 'k' }, 'Tags'), h('span', { class: 'val tags' }, e.tags.map((t) => h('button', { class: 'tag tag-btn', onclick: () => selectFilter(`tag:${t}`) }, t)))) : null),
      pk ? h('div', { class: 'card' },
        h('div', { class: 'kv' }, h('span', { class: 'k' }, 'Passkey'), h('span', { class: 'val' }, icon('passkey', 15), ' ', pk.relyingParty)),
        row('Passkey user', pk.username),
        h('p', { class: 'muted small pad' }, 'Passkeys saved by KeePassXC or KeePassDX are kept intact. Signing in with them happens in those apps or their browser integration.')) : null,
      atts.length ? h('div', { class: 'card' },
        h('div', { class: 'card-title' }, icon('paperclip', 15), `Attachments (${atts.length})`),
        atts.map(([name, b]) => {
          const bytes = binaryBytes(b);
          return h('div', { class: 'kv att' },
            h('span', { class: 'val' }, name), h('span', { class: 'muted small' }, humanSize(bytes.length)),
            h('span', { class: 'kv-actions' },
              h('button', { class: 'icon-btn small', title: 'Save to disk', onclick: async () => { await storage.saveAs(name, binaryBytes(b), 'any'); } }, icon('download', 16))));
        })) : null,
      getField(e, 'Notes') ? h('div', { class: 'card notes' }, h('span', { class: 'k' }, 'Notes'), h('pre', { class: 'notes-text' }, getField(e, 'Notes'))) : null,
      h('p', { class: 'muted small meta' },
        `Created ${fmtDate(e.times.creationTime)} · Modified ${fmtDate(e.times.lastModTime)}${e.history.length ? ` · ${e.history.length} previous version${e.history.length > 1 ? 's' : ''}` : ''}`));
    async function tick() {
      if (!otp) return;
      try {
        otpCodeEl.textContent = formatCode(await otpCode(otp));
        if (otp.type !== 'hotp') {
          const left = secondsLeft(otp);
          otpRing.textContent = `${left}s`;
          otpRing.classList.toggle('low', left <= 5);
        }
      } catch { otpCodeEl.textContent = 'invalid secret'; }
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
    const bin = recycleBin(db);
    const walk = (g, d) => { if (g === bin) return; groups.push([g, d]); g.groups.forEach((c) => walk(c, d + 1)); };
    walk(db.getDefaultGroup(), 0);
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

    const colorInput = (key, label) => {
      const inp = h('input', { type: 'color', value: f[key] || (key === 'bgColor' ? '#7c5cff' : '#ffffff'), oninput: (ev) => { f[key] = ev.target.value; refreshIcon(); } });
      return h('div', { class: 'field' }, h('span', null, label), h('div', { class: 'row gap' }, inp, h('button', { type: 'button', class: 'btn small', onclick: () => { f[key] = ''; refreshIcon(); } }, 'Default')));
    };

    const submit = async (ev) => {
      ev.preventDefault();
      err.textContent = '';
      if (f.otp.trim()) { try { parseOtp(f.otp); } catch (x) { return (err.textContent = `2FA: ${x.message}`); } }
      const names = custom.map((c) => c.k.trim()).filter(Boolean);
      if (new Set(names).size !== names.length) return (err.textContent = 'Custom field names must be unique.');
      if (names.some((n) => ['Title', 'UserName', 'Password', 'URL', 'Notes', 'otp'].includes(n))) return (err.textContent = 'That custom field name is reserved.');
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
      if (targetGroup && targetGroup !== e.parentGroup) db.move(e, targetGroup);
      delete e._mxNew;
      delete e._mxTemplate;
      S.editing = false;
      actions.markDirty();
      renderAll();
      toast(actions.canAutoSave() ? 'Entry saved' : 'Entry saved. Press Ctrl+S to write the file', 'ok');
    };
    const cancel = () => {
      if (isNew) { db.move(e, null); S.entry = null; }
      S.editing = false;
      renderAll();
    };
    put(detail, h('form', { class: 'editor stack', onsubmit: submit },
      h('div', { class: 'detail-head' }, iconBtn, h('h2', null, isNew ? (e._mxTemplate && e._mxTemplate.id !== 'login' ? `New ${e._mxTemplate.name}` : 'New entry') : 'Edit entry')),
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
              groups.map(([g, d], i) => h('option', { value: i, selected: g === e.parentGroup }, `${' '.repeat(d)}${g.name || '(unnamed)'}`)))),
          h('label', { class: 'field' }, h('span', null, 'Tags (comma separated)'), h('input', { value: f.tags, oninput: (ev) => (f.tags = ev.target.value), autocomplete: 'off' })),
          h('div', { class: 'field' },
            h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: f.expires, onchange: (ev) => { f.expires = ev.target.checked; expiryInput.disabled = !f.expires; } }), 'Expires'),
            expiryInput),
          h('div', { class: 'grid2' }, colorInput('bgColor', 'Icon colour'), colorInput('fgColor', 'Title colour')),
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

  function renderAll() { updateHeader(); renderTree(); renderList(); renderDetail(); actions.sessionTouch?.(); }

  function selectGroup(g) {
    S.group = g; S.filter = null; S.entry = null; S.editing = false; S.search = ''; searchInput.value = '';
    renderAll();
  }
  function selectFilter(k) {
    S.filter = k === 'all' ? 'all' : k; S.entry = null; S.editing = false; S.search = ''; searchInput.value = '';
    renderAll();
  }

  function addEntry(template) {
    if (ro) return;
    const target = !S.filter && !S.search && S.group && S.group !== recycleBin(db) ? S.group : db.getDefaultGroup();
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
  actions.selectEntry = (e) => { S.entry = e; S.group = e.parentGroup; S.filter = null; S.search = ''; searchInput.value = ''; S.editing = false; renderAll(); };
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
  document.body.appendChild(menu);
  setTimeout(() => document.addEventListener('click', () => menu.remove(), { once: true }));
}

function menuButton() {
  const btn = h('button', { class: 'icon-btn', title: 'Menu' }, icon('menu'));
  btn.addEventListener('click', (ev) => {
    ev.stopPropagation();
    document.querySelector('.menu')?.remove();
    const ro = S.readOnly;
    const item = (label, fn, ic) => h('button', { class: 'menu-item', onclick: () => { menu.remove(); fn(); } }, ic ? icon(ic, 15) : null, label);
    const menu = h('div', { class: 'menu' },
      item('Database settings…', dbSettingsModal, 'database'),
      ro ? null : item('Save', () => actions.save(), 'save'),
      item(ro ? 'Save a copy as…' : 'Save as…', () => actions.save(true), 'download'),
      ro ? null : item('Merge another database…', mergeFlow, 'merge'),
      ro ? null : item('Change master key…', changeKeyModal, 'key'),
      h('hr'),
      item('Settings…', settingsModal, 'gear'),
      item('About MXPass', aboutModal, 'info'),
      h('hr'),
      item('Close database', async () => {
        if (S.dirty && !ro && !(await confirmBox('Unsaved changes', 'Close without saving? Your changes will be lost.', 'Close without saving', true))) return;
        closeAllModals();
        actions.closeVault();
      }, 'x'));
    placeMenu(menu, btn);
  });
  return btn;
}
