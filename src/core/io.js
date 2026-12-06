// Import / export (loaded only when used). Everything runs locally; files are read from and
// written to the user's device only.
//  - Import: KeePass XML; CSV from Chrome/Edge, Firefox, Safari/Apple Passwords, Bitwarden, LastPass,
//    1Password, KeePassXC, Proton Pass, Dashlane and similar (columns matched by name); Bitwarden JSON
//    (also password-protected) and 1Password .1pux (import-formats.js, loaded only when needed).
//  - Export: KeePass XML, CSV, printable HTML. These are UNENCRYPTED, so the UI warns first.
//  - Demo vault, like KeeWeb's.
import { kdbxweb, createDatabase, makeCredentials, setField, getField, isProtected, customFieldNames, recycleBin, isInRecycleBin, addAttachment } from './vault.js';
import { parseOtp, toOtpUri } from './otp.js';

const decoder = new TextDecoder();
const isZipBytes = (b) => b.length > 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04;
function asText(data) {
  if (typeof data === 'string') return data;
  return decoder.decode(data instanceof ArrayBuffer ? new Uint8Array(data) : data).replace(/^﻿/, '');
}

// ---------- CSV ----------
export function parseCsv(text) {
  const rows = [];
  let row = [], cell = '', q = false;
  const delim = (() => {
    const first = text.split(/\r?\n/, 1)[0] || '';
    const counts = [',', ';', '\t'].map((d) => [d, first.split(d).length]);
    return counts.sort((a, b) => b[1] - a[1])[0][0];
  })();
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"' && text[i + 1] === '"') { cell += '"'; i++; }
      else if (c === '"') q = false;
      else cell += c;
    } else if (c === '"') q = true;
    else if (c === delim) { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(cell); cell = '';
      if (row.some((x) => x !== '')) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((x) => x !== '')) rows.push(row);
  return rows;
}

const COLS = {
  title: ['title', 'name', 'account', 'item name', 'entry', 'site name'],
  url: ['url', 'login_uri', 'website', 'web site', 'uri', 'login url', 'urls', 'hostname'],
  username: ['username', 'login_username', 'user name', 'login', 'login name', 'user', 'email'],
  password: ['password', 'login_password', 'pass'],
  notes: ['notes', 'note', 'extra', 'comments', 'comment', 'notesplain'],
  totp: ['totp', 'login_totp', 'otp', 'otpauth', 'one-time password', 'otpauth url', '2fa'],
  group: ['group', 'folder', 'grouping', 'category', 'path', 'vault'],
  tags: ['tags', 'labels', 'tag'],
  fields: ['fields'],
};
const SKIP = new Set(['favorite', 'fav', 'type', 'reprompt', 'icon', 'last modified', 'created', 'modified', 'timecreated', 'timelastused', 'timepasswordchanged', 'httprealm', 'formactionorigin', 'guid', 'archived', 'createtime', 'modifytime', 'id', 'uuid']);

function mapColumns(header) {
  const idx = {};
  const lower = header.map((x) => x.trim().toLowerCase());
  // Names are in priority order (e.g. Proton Pass has both "username" and "email": prefer username).
  for (const [k, names] of Object.entries(COLS)) {
    for (const n of names) {
      const i = lower.indexOf(n);
      if (i >= 0 && !Object.values(idx).includes(i)) { idx[k] = i; break; }
    }
  }
  const used = new Set(Object.values(idx));
  const extra = lower.map((hdr, i) => [header[i].trim(), i]).filter(([hdr, i]) => !used.has(i) && hdr && !SKIP.has(hdr.toLowerCase()));
  return { idx, extra };
}

function csvRecords(text) {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error('This CSV file has no entries.');
  const { idx, extra } = mapColumns(rows[0]);
  if (idx.password == null && idx.username == null && idx.title == null) throw new Error('This CSV doesn\'t look like a password export (no title, username or password column).');
  return rows.slice(1).map((r) => {
    const get = (k) => (idx[k] != null ? (r[idx[k]] ?? '').trim() : '');
    return {
      title: get('title') || (get('url') ? hostOf(get('url')) : '') || get('username') || 'Imported entry',
      url: get('url'), username: get('username'), password: r[idx.password] ?? '', notes: get('notes'),
      totp: get('totp'), group: get('group'), tags: get('tags'), fields: get('fields'),
      extra: extra.map(([name, i]) => [name, (r[i] ?? '').trim()]).filter(([, v]) => v),
    };
  });
}

function hostOf(u) {
  try { return new URL(u.includes('://') ? u : `https://${u}`).host; } catch { return ''; }
}

function groupByPath(db, root, path) {
  if (!path) return root;
  let g = root;
  for (const part of path.split(/[\\/]/).map((x) => x.trim()).filter(Boolean)) {
    if (part.toLowerCase() === (root.name || '').toLowerCase() && g === root) continue;
    g = g.groups.find((x) => x.name === part) || db.createGroup(g, part);
  }
  return g;
}

function addCsvRecord(db, root, rec) {
  const e = db.createEntry(groupByPath(db, root, rec.group));
  setField(e, 'Title', rec.title);
  setField(e, 'UserName', rec.username);
  setField(e, 'Password', rec.password);
  setField(e, 'URL', rec.url);
  setField(e, 'Notes', rec.notes);
  if (rec.totp) {
    try { const cfg = parseOtp(rec.totp); setField(e, 'otp', toOtpUri(cfg, rec.title), true); } catch { setField(e, 'TOTP (unparsed)', rec.totp, true); }
  }
  if (rec.tags) e.tags = rec.tags.split(/[,;]/).map((t) => t.trim()).filter(Boolean);
  // Bitwarden "fields": "name: value" per line
  for (const line of (rec.fields || '').split(/\r?\n/)) {
    const m = line.match(/^([^:]+):\s*(.*)$/);
    if (m && m[2]) setField(e, uniqueField(e, m[1].trim()), m[2], /pin|secret|key|code/i.test(m[1]));
  }
  for (const [name, v] of rec.extra) setField(e, uniqueField(e, name), v, /pin|secret|key|code|cvv/i.test(name));
  return e;
}
function uniqueField(e, name) {
  const reserved = ['Title', 'UserName', 'Password', 'URL', 'Notes', 'otp'];
  let n = reserved.includes(name) ? `${name} (imported)` : name, i = 2;
  while (e.fields.has(n)) n = `${name} (${i++})`;
  return n;
}

// ---------- KeePass XML ----------
async function xmlDb(text) {
  if (!/<KeePassFile[\s>]/.test(text)) throw new Error('This XML file isn\'t a KeePass export.');
  return kdbxweb.Kdbx.loadXml(text, new kdbxweb.Credentials(kdbxweb.ProtectedValue.fromString('import')));
}

/** Copy a whole group tree (entries with attachments, icons and history) from another database. */
export function copyTree(db, src, srcDb, dst, { skip = new Set() } = {}) {
  let count = 0;
  for (const e of src.entries) { db.importEntry(e, dst, srcDb); count++; }
  for (const g of src.groups) {
    if (skip.has(g)) continue;
    const ng = db.createGroup(dst, g.name);
    ng.icon = g.icon;
    ng.notes = g.notes;
    count += copyTree(db, g, srcDb, ng, { skip });
  }
  return count;
}

const bytesOf = (data) => (data instanceof Uint8Array ? data : new Uint8Array(data));
const looksJson = (text) => /^\s*[[{]/.test(text.slice(0, 64));

/**
 * Look at an export before importing. → { kind, count, needsPassword?, prepared? }
 * For Bitwarden JSON and 1Password .1pux the decoded records come back as `prepared`, to pass to importInto.
 * A password-protected Bitwarden export returns { needsPassword: true } until called with { password }.
 */
export async function previewImport(name, data, { password } = {}) {
  const bytes = bytesOf(data);
  const fmt = await import('./import-formats.js').catch(() => null);
  if (fmt?.isZip(bytes)) {
    const records = await fmt.onePuxRecords(bytes);
    return { kind: '1pux', label: '1Password export', count: records.length, prepared: { records } };
  }
  const text = asText(data);
  if (looksJson(text)) {
    let json;
    try { json = JSON.parse(text); } catch { throw new Error('This JSON file is damaged or isn\'t a password export.'); }
    if (!fmt.isBitwarden(json)) throw new Error('Unsupported JSON file. MXPass imports Bitwarden JSON exports.');
    if (fmt.bitwardenNeedsPassword(json) && password == null) return { kind: 'bitwarden', label: 'Bitwarden export (password protected)', needsPassword: true };
    const records = fmt.bitwardenRecords(await fmt.decryptBitwarden(json, password));
    return { kind: 'bitwarden', label: 'Bitwarden export', count: records.length, prepared: { records } };
  }
  if (/<KeePassFile[\s>]/.test(text)) return { kind: 'xml', label: 'KeePass XML export', count: (text.match(/<Entry>/g) || []).length };
  if (/\.csv$/i.test(name) || text.includes(',') || text.includes(';')) return { kind: 'csv', label: 'CSV export', count: csvRecords(text).length };
  throw new Error('Unsupported file. Import a KeePass XML, CSV, Bitwarden JSON or 1Password .1pux export.');
}

/** Add one normalised record (Bitwarden / 1Password importers). */
async function addRecord(db, root, rec) {
  const e = addCsvRecord(db, root, { title: rec.title, username: rec.username, password: rec.password, url: rec.url, notes: rec.notes, totp: rec.totp, group: rec.group, tags: '', fields: '', extra: [] });
  if (rec.tags?.length) e.tags = [...new Set(rec.tags.map(String).filter(Boolean))];
  (rec.urls || []).slice(1).forEach((u, i) => setField(e, uniqueField(e, `URL ${i + 2}`), u, false));
  for (const [name, value, prot] of rec.fields || []) if (value) setField(e, uniqueField(e, name), value, !!prot);
  for (const [name, buf] of rec.files || []) await addAttachment(db, e, name, buf);
  if (rec.created && !isNaN(rec.created)) e.times.creationTime = rec.created;
  if (rec.modified && !isNaN(rec.modified)) e.times.lastModTime = rec.modified;
  return e;
}

/** Import an export file into `db`. Returns the number of entries added. */
export async function importInto(db, name, data, target, prepared = null) {
  const root = db.getDefaultGroup();
  const intoRoot = !target && root.entries.length === 0 && root.groups.filter((g) => g !== recycleBin(db)).length === 0;
  const dst = target || (intoRoot ? root : db.createGroup(root, `Imported ${new Date().toLocaleDateString()}`));
  if (!prepared && (isZipBytes(bytesOf(data)) || looksJson(asText(data)))) prepared = (await previewImport(name, data)).prepared;
  if (prepared?.records) {
    for (const r of prepared.records) await addRecord(db, dst, r);
    return prepared.records.length;
  }
  const text = asText(data);
  if (/\.csv$/i.test(name) || !/<KeePassFile[\s>]/.test(text)) {
    const recs = csvRecords(text);
    for (const r of recs) addCsvRecord(db, dst, r);
    return recs.length;
  }
  const src = await xmlDb(text);
  const srcBin = recycleBin(src);
  return copyTree(db, src.getDefaultGroup(), src, dst, { skip: new Set(srcBin ? [srcBin] : []) });
}

// ---------- exports (unencrypted) ----------
function liveEntries(db) {
  return [...db.getDefaultGroup().allEntries()].filter((e) => !isInRecycleBin(db, e));
}
function groupPath(db, e) {
  const parts = [];
  for (let g = e.parentGroup; g && g !== db.getDefaultGroup(); g = g.parentGroup) parts.unshift(g.name);
  return parts.join('/');
}

export async function exportXml(db) {
  return db.saveXml(true);
}

export function exportCsv(db) {
  const q = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [['Group', 'Title', 'Username', 'Password', 'URL', 'Notes', 'TOTP', 'Tags'].map(q).join(',')];
  for (const e of liveEntries(db)) {
    lines.push([groupPath(db, e), getField(e, 'Title'), getField(e, 'UserName'), getField(e, 'Password'), getField(e, 'URL'), getField(e, 'Notes'), getField(e, 'otp'), e.tags.join(',')].map(q).join(','));
  }
  return lines.join('\r\n');
}

export function exportHtml(db, name) {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const rows = liveEntries(db).map((e) => {
    const extra = customFieldNames(e).map((k) => `<div><b>${esc(k)}:</b> ${esc(getField(e, k))}${isProtected(e, k) ? '' : ''}</div>`).join('');
    return `<tr><td>${esc(groupPath(db, e))}</td><td><b>${esc(getField(e, 'Title'))}</b></td><td>${esc(getField(e, 'UserName'))}</td><td class="pw">${esc(getField(e, 'Password'))}</td><td>${esc(getField(e, 'URL'))}</td><td>${esc(getField(e, 'Notes')).replace(/\n/g, '<br>')}${extra}</td></tr>`;
  }).join('\n');
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>${esc(name)} (printed vault)</title>
<style>body{font:13px system-ui,sans-serif;margin:24px;color:#111}h1{font-size:20px}p{color:#a00}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:6px;vertical-align:top;text-align:left;word-break:break-word}th{background:#f3f3f3}.pw{font-family:ui-monospace,monospace}@media print{p{display:none}}</style></head>
<body><h1>${esc(name)}</h1><p>This page contains your passwords in plain text. Print it or store it somewhere safe, then delete this file.</p>
<table><thead><tr><th>Group</th><th>Title</th><th>Username</th><th>Password</th><th>URL</th><th>Notes</th></tr></thead><tbody>
${rows}
</tbody></table><p>Exported by MXPass · Made by Markmix Digital · ${esc(new Date().toLocaleString())}</p></body></html>`;
}

// ---------- demo vault (password: demo) ----------
export async function demoDatabase() {
  const db = createDatabase('Demo', makeCredentials('demo'), 'standard');
  const root = db.getDefaultGroup();
  const g = (name) => root.groups.find((x) => x.name === name) || db.createGroup(root, name);
  const add = (group, fields, extra = {}) => {
    const e = db.createEntry(group);
    for (const [k, v] of Object.entries(fields)) setField(e, k, v, ['Password', 'otp', 'Card number', 'CVV', 'PIN'].includes(k));
    Object.assign(e, extra.props || {});
    if (extra.tags) e.tags = extra.tags;
    if (extra.expires) { e.times.expires = true; e.times.expiryTime = extra.expires; }
    return e;
  };
  add(g('General'), { Title: 'GitHub', UserName: 'demo@example.com', Password: 'xT7#qL9!vR2@mK4$', URL: 'https://github.com', otp: 'otpauth://totp/GitHub:demo?secret=JBSWY3DPEHPK3PXP&issuer=GitHub', Notes: '## Recovery\n\n- Codes are in the **Recovery codes** entry\n- 2FA app: *MXPass*' }, { tags: ['dev', 'work'], props: { bgColor: '#3b82f6' } });
  add(g('Email'), { Title: 'Mail', UserName: 'demo@example.com', Password: 'password1', URL: 'https://mail.example.com' }, { tags: ['personal'], props: { bgColor: '#ef4444' } });
  add(g('Social'), { Title: 'Old forum', UserName: 'demo', Password: 'password1', URL: 'https://forum.example.com' }, { expires: new Date(Date.now() - 86400000) });
  const card = add(g('Banking'), { Title: 'Visa card', 'Card holder': 'Demo User', 'Card number': '4111 1111 1111 1111', 'Expiry date': '12/29', CVV: '123' }, { props: { icon: 66, bgColor: '#22c55e' } });
  void card;
  add(g('General'), { Title: 'Home Wi-Fi', UserName: '', Password: 'correct-horse-battery-staple', SSID: 'DemoNet' }, { props: { icon: 12 } });
  const notes = add(g('General'), { Title: 'Recovery codes', Notes: 'Keep these somewhere safe.' }, { props: { icon: 7, bgColor: '#eab308' } });
  await addAttachment(db, notes, 'recovery-codes.txt', new TextEncoder().encode('1111-2222\n3333-4444\n5555-6666\n').buffer);
  return db;
}
