// Cloud providers. This module runs ONLY in the cloud bridge page (cloud.html), never in the vault app.
// It moves encrypted .kdbx bytes to and from the provider the user connected. Sign-in tokens and
// WebDAV credentials are kept in this browser (IndexedDB) and are never sent anywhere except to
// the provider they belong to.
import { clientId, cloudUrl, PROVIDERS } from './config.js';

// ---------- token store ----------
const DB = 'mxpass-cloud';
function idb() {
  return new Promise((resolve, reject) => {
    const q = indexedDB.open(DB, 1);
    q.onupgradeneeded = () => q.result.createObjectStore('accounts', { keyPath: 'key' });
    q.onsuccess = () => resolve(q.result);
    q.onerror = () => reject(q.error);
  });
}
async function tx(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const t = db.transaction('accounts', mode);
    const r = fn(t.objectStore('accounts'));
    t.oncomplete = () => resolve(r?.result);
    t.onerror = () => reject(t.error);
  });
}
export const accounts = {
  all: () => tx('readonly', (s) => s.getAll()),
  get: (provider, acct = 'default') => tx('readonly', (s) => s.get(`${provider}:${acct}`)),
  put: (rec) => tx('readwrite', (s) => s.put({ ...rec, key: `${rec.provider}:${rec.acct}` })),
  remove: (provider, acct = 'default') => tx('readwrite', (s) => s.delete(`${provider}:${acct}`)),
  clear: () => tx('readwrite', (s) => s.clear()),
};

// ---------- helpers ----------
export class CloudError extends Error {
  constructor(message, code = 'error') { super(message); this.code = code; }
}
const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const rand = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
// Dropbox-API-Arg must be ASCII: escape everything else as \uXXXX.
const asciiJson = (o) => JSON.stringify(o).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const basic = (user, pass) => `Basic ${btoa(String.fromCharCode(...new TextEncoder().encode(`${user}:${pass}`)))}`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** fetch with automatic retries for brief network hiccups, rate limits and server errors. */
async function request(url, opts = {}, what = 'Request') {
  let res;
  for (let attempt = 0; ; attempt++) {
    try { res = await fetch(url, { ...opts, credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store' }); } catch {
      if (navigator.onLine !== false && attempt < 2) { await sleep(800 * (attempt + 1)); continue; }
      throw new CloudError(navigator.onLine === false ? 'You are offline.' : `${what} failed: the server could not be reached (network or CORS).`, 'offline');
    }
    if ((res.status === 429 || res.status >= 500) && attempt < 3) {
      const wait = Math.min(10000, (+res.headers.get('Retry-After') || 0) * 1000 || 1000 * 2 ** attempt);
      await sleep(wait);
      continue;
    }
    break;
  }
  if (res.status === 401) throw new CloudError('Sign-in expired. Reconnect this account.', 'auth');
  if (res.status === 412) throw new CloudError('The file was changed somewhere else.', 'conflict');
  if (res.status === 409) {
    const t = await res.clone().text().catch(() => '');
    if (/not_found/.test(t)) throw new CloudError('File not found.', 'notfound');
    if (/conflict/.test(t)) throw new CloudError('The file was changed somewhere else.', 'conflict');
  }
  if (res.status === 404) throw new CloudError('File not found.', 'notfound');
  if (!res.ok) {
    let detail = '';
    try { detail = (await res.text()).slice(0, 200); } catch { /* ignore */ }
    throw new CloudError(`${what} failed (${res.status}) ${detail}`.trim(), res.status === 403 ? 'auth' : 'error');
  }
  return res;
}
const form = (o) => new URLSearchParams(o);
const kdbx = (name) => /\.kdbx$/i.test(name || '');

// ---------- sign-in (runs in the popup window) ----------
const AUTH = {
  dropbox: { url: 'https://www.dropbox.com/oauth2/authorize', token: 'https://api.dropboxapi.com/oauth2/token', pkce: true, extra: { token_access_type: 'offline' } },
  onedrive: { url: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize', token: 'https://login.microsoftonline.com/common/oauth2/v2.0/token', pkce: true, scope: 'Files.ReadWrite User.Read offline_access', extra: { response_mode: 'query', prompt: 'select_account' } },
  // Google web clients can't use PKCE without a secret, so Drive uses the token flow (re-sign-in after about an hour).
  gdrive: { url: 'https://accounts.google.com/o/oauth2/v2/auth', implicit: true, scope: 'https://www.googleapis.com/auth/drive', extra: { include_granted_scopes: 'true', prompt: 'select_account' } },
};

export async function beginSignIn(provider) {
  const a = AUTH[provider];
  const id = clientId(provider);
  if (!a) throw new CloudError('Unknown provider');
  if (!id) throw new CloudError(`${PROVIDERS[provider].name} isn't set up yet. Add an app key in MXPass Settings → Cloud storage.`, 'setup');
  const state = rand(16);
  const p = { client_id: id, redirect_uri: cloudUrl(), state, ...a.extra };
  if (a.scope) p.scope = a.scope;
  const pending = { provider, state };
  if (a.implicit) p.response_type = 'token';
  else {
    p.response_type = 'code';
    const verifier = rand(48);
    pending.verifier = verifier;
    p.code_challenge = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
    p.code_challenge_method = 'S256';
  }
  sessionStorage.setItem('mxpass.cloud.pending', JSON.stringify(pending));
  location.assign(`${a.url}?${form(p)}`);
}

/** Called on the redirect back to cloud.html. Returns the provider that was connected. */
export async function finishSignIn() {
  const pending = JSON.parse(sessionStorage.getItem('mxpass.cloud.pending') || 'null');
  sessionStorage.removeItem('mxpass.cloud.pending');
  const q = new URLSearchParams(location.search);
  const frag = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, '', location.pathname); // drop the code/token from the address bar
  const err = q.get('error_description') || q.get('error') || frag.get('error');
  if (err) throw new CloudError(`Sign-in was cancelled or failed: ${err}`);
  const state = q.get('state') || frag.get('state');
  if (!pending || !state || state !== pending.state) throw new CloudError('Sign-in could not be verified. Please try again.');
  const provider = pending.provider;
  const a = AUTH[provider];
  let tok;
  if (a.implicit) {
    tok = { access_token: frag.get('access_token'), expires_in: +frag.get('expires_in') || 3600 };
    if (!tok.access_token) throw new CloudError('No access token was returned.');
  } else {
    const body = { client_id: clientId(provider), grant_type: 'authorization_code', code: q.get('code'), redirect_uri: cloudUrl(), code_verifier: pending.verifier };
    if (a.scope) body.scope = a.scope;
    tok = await (await request(a.token, { method: 'POST', body: form(body) }, 'Sign-in')).json();
  }
  const rec = { provider, acct: 'default', token: tok.access_token, refresh: tok.refresh_token || null, expires: Date.now() + (tok.expires_in || 3600) * 1000 - 60000 };
  rec.label = await PROV[provider].whoami(rec).catch(() => PROVIDERS[provider].name);
  await accounts.put(rec);
  return { provider, label: rec.label };
}

async function token(rec) {
  if (rec.token && Date.now() < rec.expires) return rec.token;
  const a = AUTH[rec.provider];
  if (!rec.refresh || a.implicit) throw new CloudError(`${PROVIDERS[rec.provider].name} sign-in expired. Reconnect to continue.`, 'auth');
  const body = { client_id: clientId(rec.provider), grant_type: 'refresh_token', refresh_token: rec.refresh };
  if (a.scope) body.scope = a.scope;
  let t;
  try { t = await (await request(a.token, { method: 'POST', body: form(body) }, 'Refreshing sign-in')).json(); } catch (e) {
    if (e.code === 'offline') throw e;
    throw new CloudError(`${PROVIDERS[rec.provider].name} sign-in expired. Reconnect to continue.`, 'auth');
  }
  Object.assign(rec, { token: t.access_token, refresh: t.refresh_token || rec.refresh, expires: Date.now() + (t.expires_in || 3600) * 1000 - 60000 });
  await accounts.put(rec);
  return rec.token;
}
const bearer = async (rec) => ({ Authorization: `Bearer ${await token(rec)}` });

// ---------- providers ----------
// Each returns files as { id, name, path, modified (ms), size } and handles reads/writes by id.
const DBX = 'https://api.dropboxapi.com/2';
const DBXC = 'https://content.dropboxapi.com/2';
const dropbox = {
  async whoami(rec) {
    const r = await request(`${DBX}/users/get_current_account`, { method: 'POST', headers: await bearer(rec) }, 'Dropbox');
    return (await r.json()).email || 'Dropbox';
  },
  meta: (m) => ({ id: m.id, name: m.name, path: m.path_display, modified: Date.parse(m.server_modified), size: m.size, rev: m.rev }),
  async list(rec) {
    const out = [];
    let r = await (await request(`${DBX}/files/list_folder`, { method: 'POST', headers: { ...(await bearer(rec)), 'Content-Type': 'application/json' }, body: JSON.stringify({ path: '', recursive: true, limit: 2000 }) }, 'Dropbox')).json();
    for (let page = 0; ; page++) {
      for (const m of r.entries) if (m['.tag'] === 'file' && kdbx(m.name)) out.push(this.meta(m));
      if (!r.has_more || page > 8) break;
      r = await (await request(`${DBX}/files/list_folder/continue`, { method: 'POST', headers: { ...(await bearer(rec)), 'Content-Type': 'application/json' }, body: JSON.stringify({ cursor: r.cursor }) }, 'Dropbox')).json();
    }
    return out;
  },
  async stat(rec, f) {
    const r = await request(`${DBX}/files/get_metadata`, { method: 'POST', headers: { ...(await bearer(rec)), 'Content-Type': 'application/json' }, body: JSON.stringify({ path: f.id }) }, 'Dropbox');
    return this.meta(await r.json());
  },
  async read(rec, f) {
    const r = await request(`${DBXC}/files/download`, { method: 'POST', headers: { ...(await bearer(rec)), 'Dropbox-API-Arg': asciiJson({ path: f.id }) } }, 'Downloading from Dropbox');
    return r.arrayBuffer();
  },
  async upload(rec, path, data, mode) {
    const r = await request(`${DBXC}/files/upload`, { method: 'POST', headers: { ...(await bearer(rec)), 'Content-Type': 'application/octet-stream', 'Dropbox-API-Arg': asciiJson({ path, mode, autorename: mode === 'add', mute: true, strict_conflict: typeof mode === 'object' }) }, body: data }, 'Uploading to Dropbox');
    return this.meta(await r.json());
  },
  // With a known revision, Dropbox only accepts the upload if nobody changed the file meanwhile.
  write(rec, f, data, rev) { return this.upload(rec, f.id, data, rev ? { '.tag': 'update', update: rev } : 'overwrite'); },
  create(rec, name, data) { return this.upload(rec, `/${name}`, data, 'add'); },
};

const GD = 'https://www.googleapis.com/drive/v3';
const GDU = 'https://www.googleapis.com/upload/drive/v3';
const gdrive = {
  async whoami(rec) {
    const r = await request(`${GD}/about?fields=user(emailAddress)`, { headers: await bearer(rec) }, 'Google Drive');
    return (await r.json()).user?.emailAddress || 'Google Drive';
  },
  meta: (m) => ({ id: m.id, name: m.name, path: m.name, modified: Date.parse(m.modifiedTime), size: +m.size || 0, rev: m.version ? String(m.version) : m.modifiedTime }),
  async list(rec) {
    const out = [];
    let pageToken = '';
    for (let page = 0; page < 10; page++) {
      const q = form({ q: "name contains '.kdbx' and trashed = false", fields: 'nextPageToken,files(id,name,modifiedTime,size,version)', pageSize: '200', spaces: 'drive', ...(pageToken ? { pageToken } : {}) });
      const r = await (await request(`${GD}/files?${q}`, { headers: await bearer(rec) }, 'Google Drive')).json();
      for (const m of r.files || []) if (kdbx(m.name)) out.push(this.meta(m));
      if (!(pageToken = r.nextPageToken)) break;
    }
    return out;
  },
  async stat(rec, f) {
    return this.meta(await (await request(`${GD}/files/${encodeURIComponent(f.id)}?fields=id,name,modifiedTime,size,version`, { headers: await bearer(rec) }, 'Google Drive')).json());
  },
  async read(rec, f) {
    return (await request(`${GD}/files/${encodeURIComponent(f.id)}?alt=media`, { headers: await bearer(rec) }, 'Downloading from Google Drive')).arrayBuffer();
  },
  async write(rec, f, data, rev) {
    // Drive has no conditional upload: check the version right before writing.
    if (rev && (await this.stat(rec, f)).rev !== rev) throw new CloudError('The file was changed somewhere else.', 'conflict');
    const r = await request(`${GDU}/files/${encodeURIComponent(f.id)}?uploadType=media&fields=id,name,modifiedTime,size,version`, { method: 'PATCH', headers: { ...(await bearer(rec)), 'Content-Type': 'application/octet-stream' }, body: data }, 'Uploading to Google Drive');
    return this.meta(await r.json());
  },
  async create(rec, name, data) {
    const boundary = `mxpass${rand(8)}`;
    const head = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify({ name, mimeType: 'application/octet-stream' })}\r\n--${boundary}\r\nContent-Type: application/octet-stream\r\n\r\n`;
    const body = new Blob([head, data, `\r\n--${boundary}--`]);
    const r = await request(`${GDU}/files?uploadType=multipart&fields=id,name,modifiedTime,size,version`, { method: 'POST', headers: { ...(await bearer(rec)), 'Content-Type': `multipart/related; boundary=${boundary}` }, body }, 'Uploading to Google Drive');
    return this.meta(await r.json());
  },
};

const MS = 'https://graph.microsoft.com/v1.0/me/drive';
const onedrive = {
  async whoami(rec) {
    const r = await request('https://graph.microsoft.com/v1.0/me?$select=userPrincipalName,mail', { headers: await bearer(rec) }, 'OneDrive');
    const j = await r.json();
    return j.mail || j.userPrincipalName || 'OneDrive';
  },
  meta: (m) => ({ id: m.id, name: m.name, path: `${(m.parentReference?.path || '').replace(/^\/drive\/root:?/, '')}/${m.name}`, modified: Date.parse(m.lastModifiedDateTime), size: m.size, rev: m.eTag }),
  async list(rec) {
    const out = [];
    let url = `${MS}/root/search(q='.kdbx')?$select=id,name,size,lastModifiedDateTime,parentReference,file,cTag,eTag&$top=200`;
    for (let page = 0; url && page < 10; page++) {
      const r = await (await request(url, { headers: await bearer(rec) }, 'OneDrive')).json();
      for (const m of r.value || []) if (m.file && kdbx(m.name)) out.push(this.meta(m));
      url = r['@odata.nextLink'];
    }
    return out;
  },
  async stat(rec, f) {
    return this.meta(await (await request(`${MS}/items/${encodeURIComponent(f.id)}?$select=id,name,size,lastModifiedDateTime,parentReference,cTag,eTag`, { headers: await bearer(rec) }, 'OneDrive')).json());
  },
  async read(rec, f) {
    return (await request(`${MS}/items/${encodeURIComponent(f.id)}/content`, { headers: await bearer(rec) }, 'Downloading from OneDrive')).arrayBuffer();
  },
  async write(rec, f, data, rev) {
    // If-Match: OneDrive refuses the upload (412) if the file changed since we read it.
    const r = await request(`${MS}/items/${encodeURIComponent(f.id)}/content`, { method: 'PUT', headers: { ...(await bearer(rec)), 'Content-Type': 'application/octet-stream', ...(rev ? { 'If-Match': rev } : {}) }, body: data }, 'Uploading to OneDrive');
    return this.meta(await r.json());
  },
  async create(rec, name, data) {
    const r = await request(`${MS}/root:/${encodeURIComponent(name)}:/content?@microsoft.graph.conflictBehavior=rename`, { method: 'PUT', headers: { ...(await bearer(rec)), 'Content-Type': 'application/octet-stream' }, body: data }, 'Uploading to OneDrive');
    return this.meta(await r.json());
  },
};

// WebDAV (Nextcloud, ownCloud, Synology, Apache…). The server must allow CORS from this site.
const webdav = {
  auth: (rec) => (rec.user ? { Authorization: basic(rec.user, rec.pass || '') } : {}),
  folder: (rec) => (kdbx(rec.url) ? rec.url.replace(/[^/]*$/, '') : rec.url.replace(/\/?$/, '/')),
  async list(rec) {
    if (kdbx(rec.url)) return [await this.stat(rec, { id: rec.url })];
    const r = await request(this.folder(rec), { method: 'PROPFIND', headers: { ...this.auth(rec), Depth: '1', 'Content-Type': 'application/xml' }, body: '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:getlastmodified/><d:getcontentlength/><d:resourcetype/></d:prop></d:propfind>' }, 'WebDAV');
    const doc = new DOMParser().parseFromString(await r.text(), 'application/xml');
    const out = [];
    for (const resp of doc.getElementsByTagNameNS('DAV:', 'response')) {
      const href = resp.getElementsByTagNameNS('DAV:', 'href')[0]?.textContent || '';
      if (resp.getElementsByTagNameNS('DAV:', 'collection').length) continue;
      const url = new URL(href, this.folder(rec)).href;
      const name = decodeURIComponent(url.split('/').pop());
      if (!kdbx(name)) continue;
      const lm = resp.getElementsByTagNameNS('DAV:', 'getlastmodified')[0]?.textContent;
      out.push({ id: url, name, path: decodeURIComponent(new URL(url).pathname), modified: lm ? Date.parse(lm) : 0, size: +(resp.getElementsByTagNameNS('DAV:', 'getcontentlength')[0]?.textContent || 0) });
    }
    return out;
  },
  async stat(rec, f) {
    const r = await request(f.id, { method: 'HEAD', headers: this.auth(rec) }, 'WebDAV');
    const name = decodeURIComponent(f.id.split('/').pop());
    const lm = r.headers.get('Last-Modified') || '';
    return { id: f.id, name, path: decodeURIComponent(new URL(f.id).pathname), modified: Date.parse(lm) || 0, size: +(r.headers.get('Content-Length') || 0), rev: r.headers.get('ETag') || lm || null };
  },
  async read(rec, f) {
    return (await request(f.id, { headers: this.auth(rec) }, 'Downloading from WebDAV')).arrayBuffer();
  },
  async write(rec, f, data, rev) {
    // Use If-Match when the server gives ETags; otherwise compare right before writing.
    const etag = rev && /^(W\/)?"/.test(rev) ? rev : null;
    if (rev && !etag && (await this.stat(rec, f)).rev !== rev) throw new CloudError('The file was changed somewhere else.', 'conflict');
    await request(f.id, { method: 'PUT', headers: { ...this.auth(rec), 'Content-Type': 'application/octet-stream', ...(etag ? { 'If-Match': etag } : {}) }, body: data }, 'Uploading to WebDAV');
    return this.stat(rec, f).catch(() => ({ id: f.id, name: decodeURIComponent(f.id.split('/').pop()), modified: Date.now() }));
  },
  async create(rec, name, data) {
    let url = new URL(encodeURIComponent(name), this.folder(rec)).href;
    // Don't overwrite an existing file: add " (2)", " (3)"…
    for (let i = 2; i < 50; i++) {
      const exists = await fetch(url, { method: 'HEAD', headers: this.auth(rec), credentials: 'omit', cache: 'no-store' }).then((r) => r.ok, () => false);
      if (!exists) break;
      url = new URL(encodeURIComponent(name.replace(/(\.kdbx)?$/i, ` (${i})$1`)), this.folder(rec)).href;
    }
    return this.write(rec, { id: url }, data);
  },
  async whoami(rec) {
    return `${rec.user ? `${rec.user} @ ` : ''}${new URL(rec.url).host}`;
  },
};

export const PROV = { dropbox, gdrive, onedrive, webdav };

export async function accountFor(provider, acct = 'default') {
  const rec = await accounts.get(provider, acct);
  if (!rec) throw new CloudError(`${PROVIDERS[provider]?.name || provider} is not connected. Connect it in Settings → Cloud storage.`, 'auth');
  return rec;
}

/** Add (or update) a WebDAV server after checking it can be reached and listed. */
export async function addWebdav({ url, user, pass, remember = true }) {
  let u;
  try { u = new URL(url); } catch { throw new CloudError('Enter a full https:// address.'); }
  if (u.protocol !== 'https:' && !['localhost', '127.0.0.1'].includes(u.hostname)) throw new CloudError('Use an https:// address so your file and password are encrypted in transit.');
  const rec = { provider: 'webdav', acct: u.href, url: u.href, user: user || '', pass: remember ? pass || '' : '', session: !remember };
  const files = await webdav.list({ ...rec, pass: pass || '' });
  rec.label = await webdav.whoami(rec);
  await accounts.put(remember ? rec : { ...rec, pass: '' });
  if (!remember) sessionPasswords.set(u.href, pass || '');
  return { acct: rec.acct, label: rec.label, files: files.length };
}
// WebDAV passwords the user chose not to remember live only in this page's memory.
export const sessionPasswords = new Map();
