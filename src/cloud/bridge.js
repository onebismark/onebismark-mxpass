// MXPass cloud bridge. Loaded only when the user has turned cloud storage on.
//  - Inside the vault app (hidden iframe): answers requests from the app (list / read / write files).
//  - As a popup (?connect=…): signs in to a provider, then tells the app it's connected.
// The vault app itself has no network access; only this page can reach the cloud, and it only ever
// handles encrypted .kdbx bytes. It talks only to its own origin and the providers' own APIs.
import './cloud.css';
import { PROVIDERS } from './config.js';
import { accounts, accountFor, addWebdav, beginSignIn, CloudError, finishSignIn, PROV, sessionPasswords } from './providers.js';

const channel = new BroadcastChannel('mxpass-cloud');
const status = document.getElementById('status');
const say = (t) => { if (status) status.textContent = t; };

async function rec(provider, acct) {
  const r = await accountFor(provider, acct);
  if (r.provider === 'webdav' && r.session) {
    if (!sessionPasswords.has(r.acct)) throw new CloudError('Enter the WebDAV password again (it was not remembered).', 'auth');
    return { ...r, pass: sessionPasswords.get(r.acct) };
  }
  return r;
}

const api = {
  async status() {
    const all = await accounts.all();
    return all.map((a) => ({ provider: a.provider, acct: a.acct, label: a.label, needsPassword: a.provider === 'webdav' && a.session && !sessionPasswords.has(a.acct) }));
  },
  async list(provider, acct) { return PROV[provider].list(await rec(provider, acct)); },
  async stat(provider, acct, id) { return PROV[provider].stat(await rec(provider, acct), { id }); },
  async read(provider, acct, id) {
    const r = await rec(provider, acct);
    // Revision first: if the file changes while downloading, the next save sees it and merges.
    const meta = await PROV[provider].stat(r, { id }).catch(() => null);
    const data = await PROV[provider].read(r, { id });
    return { data, meta };
  },
  async write(provider, acct, id, data, rev) { return PROV[provider].write(await rec(provider, acct), { id }, data, rev || null); },
  async create(provider, acct, name, data) { return PROV[provider].create(await rec(provider, acct), name, data); },
  async disconnect(provider, acct) { await accounts.remove(provider, acct); sessionPasswords.delete(acct); return true; },
  async disconnectAll() { await accounts.clear(); sessionPasswords.clear(); return true; },
  async addWebdav(cfg) { return addWebdav(cfg); },
  async webdavPassword(acct, pass) { sessionPasswords.set(acct, pass); return true; },
};

if (window.parent !== window) {
  // ---- iframe mode: RPC from the vault app (same origin only) ----
  window.addEventListener('message', async (e) => {
    if (e.origin !== location.origin || e.source !== window.parent) return;
    const { id, method, args } = e.data || {};
    if (!id || !Object.hasOwn(api, method)) return;
    try {
      const result = await api[method](...(args || []));
      const transfer = result?.data instanceof ArrayBuffer ? [result.data] : [];
      window.parent.postMessage({ id, ok: true, result }, location.origin, transfer);
    } catch (err) {
      window.parent.postMessage({ id, ok: false, error: { message: err.message || String(err), code: err.code || 'error' } }, location.origin);
    }
  });
  window.parent.postMessage({ ready: true }, location.origin);
} else {
  // ---- popup mode: sign in ----
  const q = new URLSearchParams(location.search);
  const connect = q.get('connect');
  (async () => {
    try {
      if (connect) {
        if (!PROVIDERS[connect]?.oauth) throw new CloudError('Unknown provider');
        say(`Opening ${PROVIDERS[connect].name} sign-in…`);
        await beginSignIn(connect);
        return;
      }
      if (q.has('code') || q.has('error') || location.hash.includes('access_token') || location.hash.includes('error')) {
        say('Finishing sign-in…');
        const { provider, label } = await finishSignIn();
        channel.postMessage({ type: 'connected', provider, label });
        say(`${PROVIDERS[provider].name} connected (${label}). You can close this window.`);
        setTimeout(() => window.close(), 900);
        return;
      }
      say('This page connects MXPass to your cloud storage. Open MXPass to use it.');
    } catch (err) {
      channel.postMessage({ type: 'failed', provider: connect || null, message: err.message });
      say(err.message || String(err));
    }
  })();
}
