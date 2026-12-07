// Cloud storage UI (optional feature, off by default).
import { h, clear, icon } from './dom.js';
import { t } from '../i18n/i18n.js';
import { S, storeSettings, toast, modal, closeModal, confirmBox, passwordInput, put, fmtDate, humanSize } from './common.js';
import * as cloud from '../platform/cloud.js';
import { builtInKey, clientId, setUserKey } from '../cloud/config.js';

const ORDER = ['dropbox', 'gdrive', 'onedrive', 'webdav'];

/** Settings → Cloud storage. */
export function cloudSettingsSection() {
  if (!cloud.cloudAvailable()) {
    return [h('h3', { class: 'sec-title' }, 'Online features'),
      h('p', { class: 'muted small' }, 'Cloud storage (Dropbox, Google Drive, OneDrive, WebDAV) and the data-breach check are available in the web version of MXPass. The desktop app stays fully offline.')];
  }
  const s = S.settings;
  const box = h('div', { class: 'stack' });
  const wasOn = cloud.enabled();
  const connectorWas = cloud.connectorOn();
  const reloadRow = h('div', { class: 'note', hidden: true },
    h('span', null, 'Reload MXPass to apply this change. '),
    h('button', { class: 'btn small primary', onclick: () => location.reload() }, 'Reload now'));
  const toggle = h('label', { class: 'check' },
    h('input', { type: 'checkbox', checked: !!s.cloud, onchange: async (e) => {
      if (e.target.checked && !(await confirmBox('Turn on cloud storage?',
        'MXPass will be able to open and save vault files in Dropbox, Google Drive, OneDrive or a WebDAV server you connect. Only the encrypted .kdbx file is sent to your own account; passwords, master keys and unlocked data never leave this device. You can turn it off again at any time.',
        'Turn on'))) { e.target.checked = false; return; }
      s.cloud = e.target.checked;
      storeSettings();
      reloadRow.hidden = cloud.connectorOn() === connectorWas && s.cloud === wasOn;
      if (!s.cloud && wasOn) toast('Cloud storage will be off after reloading. Connected accounts stay signed in until you disconnect them', 'warn');
    } }),
    'Use cloud storage (optional)');
  const breach = h('label', { class: 'check' },
    h('input', { type: 'checkbox', checked: !!s.breachCheck, onchange: async (e) => {
      if (e.target.checked && !(await confirmBox('Turn on the data-breach check?',
        'Password health can check your passwords against Have I Been Pwned\'s list of passwords exposed in data breaches. Privately: each password is hashed on this device and only the first 5 characters of the hash are sent; the match is made here. Your passwords never leave this device. The check only runs when you start it.',
        'Turn on'))) { e.target.checked = false; return; }
      s.breachCheck = e.target.checked;
      storeSettings();
      reloadRow.hidden = cloud.connectorOn() === connectorWas && s.cloud === wasOn;
    } }),
    'Check passwords against known data breaches (optional)');
  put(box,
    toggle,
    h('p', { class: 'muted small' }, 'Off by default. While it\'s off, MXPass is completely blocked from the network. When it\'s on, a separate connector page talks only to the services you connect, and only ever handles the encrypted vault file.'),
    breach,
    h('p', { class: 'muted small' }, 'Off by default. Uses Have I Been Pwned\'s k-anonymity range search: only 5 characters of each password\'s SHA-1 hash are sent, never the password. Run it from Password health.'),
    reloadRow);
  if (wasOn) {
    const list = h('div', { class: 'stack' }, h('p', { class: 'muted small' }, 'Checking connected accounts…'));
    put(box, list);
    renderAccounts(list);
  }
  return [h('h3', { class: 'sec-title' }, 'Online features'), box];
}

async function renderAccounts(list) {
  let accts = [];
  let err = '';
  try { accts = await cloud.status(); } catch (e) { err = e.message; }
  clear(list);
  if (err) return put(list, h('p', { class: 'error-text' }, err));
  for (const p of ORDER) {
    const mine = accts.filter((a) => a.provider === p);
    const ready = p === 'webdav' || !!clientId(p);
    put(list, h('div', { class: 'cloud-row' },
      h('div', { class: 'cloud-name' }, icon('cloud', 16), h('strong', null, cloud.providerName(p)),
        mine.length ? mine.map((a) => h('span', { class: 'pill ok tiny', title: a.label }, a.label)) : h('span', { class: 'muted small' }, ready ? 'Not connected' : 'Needs an app key')),
      h('div', { class: 'row gap wrap' },
        p === 'webdav'
          ? h('button', { class: 'btn small', onclick: () => webdavModal(() => renderAccounts(list)) }, icon('plus', 14), 'Add server')
          : mine.length ? null : h('button', { class: 'btn small', disabled: !ready, onclick: () => connectFlow(p).then(() => renderAccounts(list), () => {}) }, 'Connect'),
        mine.map((a) => h('button', { class: 'btn small ghost', title: `Disconnect ${a.label}`, onclick: async () => {
          if (!(await confirmBox(`Disconnect ${a.label}?`, 'MXPass forgets this sign-in on this device. Your files in the cloud are not touched, and offline copies stay on this device.', 'Disconnect', true))) return;
          await cloud.disconnect(p, a.acct);
          toast(`${cloud.providerName(p)} disconnected`);
          renderAccounts(list);
        } }, mine.length > 1 ? `Disconnect ${a.label}` : 'Disconnect')))));
  }
  // Advanced: own app keys (needed when the site owner hasn't built any in).
  const keys = h('details', { class: 'cloud-adv' },
    h('summary', null, 'Advanced: use your own app keys'),
    h('p', { class: 'muted small' }, 'Dropbox, Google and Microsoft only allow sign-in through an app registered with them. Register a free app, add this redirect address, and paste its key here:'),
    h('p', null, h('code', { class: 'mono small' }, cloud.cloudUrl())),
    ['dropbox', 'gdrive', 'onedrive'].map((p) => h('label', { class: 'field' },
      h('span', null, cloud.PROVIDERS[p].keyLabel),
      h('input', { value: clientId(p) === builtInKey(p) ? '' : clientId(p), placeholder: builtInKey(p) ? 'Using the built-in key' : 'Not set', autocomplete: 'off', spellcheck: 'false',
        onchange: (e) => { setUserKey(p, e.target.value); renderAccounts(list); } }),
      h('small', { class: 'muted' }, h('a', { href: cloud.PROVIDERS[p].setup, target: '_blank', rel: 'noopener noreferrer' }, 'Register an app'), ' · ', SETUP_HINT[p]))));
  put(list, keys,
    accts.length ? h('div', { class: 'row end' }, h('button', { class: 'btn small danger', onclick: async () => {
      if (!(await confirmBox('Disconnect all cloud accounts?', 'All cloud sign-ins and saved WebDAV passwords are deleted from this device.', 'Disconnect all', true))) return;
      await cloud.disconnectAll();
      cloud.recentClear();
      renderAccounts(list);
    } }, 'Disconnect all')) : null);
}

const SETUP_HINT = {
  dropbox: 'Scoped access, permissions files.content.read + write and files.metadata.read; add the redirect URI.',
  gdrive: 'OAuth client of type "Web application"; add the redirect URI and this site as a JavaScript origin; enable the Drive API.',
  onedrive: 'Platform "Single-page application" with the redirect URI; permissions Files.ReadWrite, User.Read.',
};

/** Popup sign-in with a small waiting dialog. Call from a click. */
export function connectFlow(provider) {
  const p = cloud.connect(provider);
  const close = modal(`Connect ${cloud.providerName(provider)}`, h('div', { class: 'stack' },
    h('p', { class: 'muted' }, `Sign in to ${cloud.providerName(provider)} in the window that opened. MXPass only asks for access to read and save your vault files.`),
    h('div', { class: 'row end' }, h('button', { class: 'btn', onclick: () => cloud.connect.cancel?.() }, 'Cancel'))),
  { onClose: () => cloud.connect.cancel?.() });
  return p.then((r) => { close(); toast(`${cloud.providerName(provider)} connected: ${r.label}`, 'ok'); return r; },
    (e) => { close(); if (e.code !== 'cancelled') toast(e.message, 'error'); throw e; });
}

export function webdavModal(done) {
  let url = '', user = '', pass = '', remember = true;
  const err = h('p', { class: 'error-text' });
  const btn = h('button', { type: 'submit', class: 'btn primary' }, 'Connect');
  modal('Add a WebDAV server', h('form', { class: 'stack', onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = '';
    btn.disabled = true; btn.textContent = t('Checking…');
    try {
      const r = await cloud.addWebdav({ url: url.trim(), user: user.trim(), pass, remember });
      closeModal();
      toast(`Connected to ${r.label}: ${r.files} vault file${r.files === 1 ? '' : 's'} found`, 'ok');
      done?.(r);
    } catch (ex) {
      err.textContent = t(ex.message);
      btn.disabled = false; btn.textContent = t('Connect');
    }
  } },
  h('p', { class: 'muted small' }, 'Nextcloud, ownCloud, Synology, Apache and other WebDAV servers. Enter a folder (or a single .kdbx file) address. The server must allow this site via CORS.'),
  h('label', { class: 'field' }, h('span', null, 'Folder or file address'),
    h('input', { type: 'url', required: true, placeholder: 'https://cloud.example.com/remote.php/dav/files/me/Vaults/', oninput: (e) => (url = e.target.value), autocomplete: 'off', spellcheck: 'false' })),
  h('div', { class: 'grid2' },
    h('label', { class: 'field' }, h('span', null, 'Username'), h('input', { oninput: (e) => (user = e.target.value), autocomplete: 'off', spellcheck: 'false' })),
    h('label', { class: 'field' }, h('span', null, 'Password or app password'), passwordInput({ onInput: (v) => (pass = v) }))),
  h('label', { class: 'check small' }, h('input', { type: 'checkbox', checked: true, onchange: (e) => (remember = e.target.checked) }), 'Remember the password on this device'),
  err,
  h('div', { class: 'row end' }, h('button', { type: 'button', class: 'btn', onclick: closeModal }, 'Cancel'), btn)));
}

/** Browse connected accounts and pick a .kdbx. Resolves with the opened { name, data, handle, mtime } or null. */
export function openFromCloudModal() {
  return new Promise((resolve) => {
    const tabs = h('div', { class: 'preset-row' });
    const body = h('div', { class: 'stack cloud-files' }, h('p', { class: 'muted small' }, 'Loading…'));
    let close;
    let done = false;
    const finish = (v) => { if (done) return; done = true; close?.(); resolve(v); };
    close = modal('Open from cloud', h('div', { class: 'stack' }, tabs, body), { wide: true, onClose: () => finish(null) });
    const show = async (a, all) => {
      clear(tabs);
      for (const x of all) tabs.append(h('button', { class: `chip ${x === a ? 'on' : ''}`, onclick: () => show(x, all) }, `${cloud.providerName(x.provider)} · ${x.label}`));
      clear(body); put(body, h('p', { class: 'muted small' }, `Looking for .kdbx files in ${cloud.providerName(a.provider)}…`));
      try {
        if (a.needsPassword) {
          const pw = await askPassword(a);
          if (pw == null) return finish(null);
          await cloud.webdavPassword(a.acct, pw);
          a.needsPassword = false;
        }
        const files = (await cloud.list(a.provider, a.acct)).sort((x, y) => (y.modified || 0) - (x.modified || 0));
        clear(body);
        if (!files.length) return put(body, h('p', { class: 'muted' }, 'No .kdbx files found here.'));
        put(body, files.map((f) => h('button', { class: 'recent-open cloud-file', onclick: async (e) => {
          const b = e.currentTarget;
          b.disabled = true;
          try {
            const opened = await cloud.read({ cloud: a.provider, acct: a.acct, id: f.id, name: f.name, path: f.path });
            finish(opened);
          } catch (ex) { toast(ex.message, 'error'); b.disabled = false; }
        } }, icon('database', 16), h('span', { class: 'gname' }, f.name),
        h('span', { class: 'muted small cloud-meta' }, [f.path && f.path !== f.name ? f.path : '', f.modified ? fmtDate(f.modified, true) : '', f.size ? humanSize(f.size) : ''].filter(Boolean).join(' · ')))));
      } catch (ex) {
        clear(body);
        put(body, h('p', { class: 'error-text' }, ex.message),
          ex.code === 'auth' && a.provider !== 'webdav' ? h('button', { class: 'btn small', onclick: () => connectFlow(a.provider).then(() => show(a, all), () => {}) }, 'Reconnect') : null);
      }
    };
    cloud.status().then((all) => {
      if (!all.length) {
        clear(body);
        put(body, h('p', { class: 'muted' }, 'No cloud account is connected yet.'),
          h('div', { class: 'row gap wrap' },
            ORDER.map((p) => h('button', { class: 'btn small', disabled: p !== 'webdav' && !clientId(p), title: p !== 'webdav' && !clientId(p) ? 'Needs an app key (Settings → Cloud storage → Advanced)' : '', onclick: () => {
              const go = p === 'webdav' ? new Promise((r) => webdavModal(r)) : connectFlow(p);
              go.then(() => cloud.status().then((x) => x.length && show(x[0], x)), () => {});
            } }, icon('cloud', 14), cloud.providerName(p)))));
        return;
      }
      show(all[0], all);
    }, (e) => { clear(body); put(body, h('p', { class: 'error-text' }, e.message)); });
  });
}

function askPassword(a) {
  return new Promise((resolve) => {
    let pw = '';
    let close;
    close = modal(`Password for ${a.label}`, h('form', { class: 'stack', onsubmit: (e) => { e.preventDefault(); close(); resolve(pw); } },
      passwordInput({ autofocus: true, onInput: (v) => (pw = v) }),
      h('div', { class: 'row end' }, h('button', { type: 'button', class: 'btn', onclick: () => { close(); resolve(null); } }, 'Cancel'), h('button', { type: 'submit', class: 'btn primary' }, 'OK'))),
    { onClose: () => resolve(null) });
  });
}

/** Pick a connected account to save a new file into. Resolves with { provider, acct, label } or null. */
export async function chooseCloudAccount() {
  let all;
  try { all = await cloud.status(); } catch (e) { toast(e.message, 'error'); return null; }
  if (!all.length) { toast('Connect a cloud account first (Settings → Cloud storage)', 'warn'); return null; }
  if (all.length === 1) return all[0];
  return new Promise((resolve) => {
    let close;
    close = modal('Save to which account?', h('div', { class: 'stack' },
      all.map((a) => h('button', { class: 'btn wide', onclick: () => { close(); resolve(a); } }, icon('cloud', 15), `${cloud.providerName(a.provider)} · ${a.label}`))),
    { onClose: () => resolve(null) });
  });
}
