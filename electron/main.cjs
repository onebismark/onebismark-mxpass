// MXPass desktop (Electron) main process. Hardened:
//  - renderer is sandboxed, context-isolated, no Node integration
//  - a small, validated IPC surface (open/save/saveAs, recent list, openExternal)
//  - no navigation, no new windows, all permission requests denied except clipboard writes
//  - strict CSP header on every response; no network requests are made by the app
//  - atomic file writes (temp file + rename) so a crash can never corrupt a vault
const { app, BrowserWindow, ipcMain, dialog, shell, session, Menu } = require('electron');
const path = require('node:path');
const fs = require('node:fs/promises');
const fsSync = require('node:fs');

const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join('; ');

// Paths the user picked via a native dialog (this session or in the recent list). Saves are only allowed to these.
const allowedPaths = new Set();

// ---------- recent files (paths only; no contents, no passwords) ----------
const recentFile = () => path.join(app.getPath('userData'), 'recent.json');
let recent = { enabled: true, items: [] };
function loadRecent() {
  try { recent = { enabled: true, items: [], ...JSON.parse(fsSync.readFileSync(recentFile(), 'utf8')) }; } catch { /* first run */ }
  recent.items = (recent.items || []).filter((p) => typeof p === 'string');
}
function storeRecent() {
  try { fsSync.writeFileSync(recentFile(), JSON.stringify(recent), { mode: 0o600 }); } catch { /* ignore */ }
}
function pushRecent(file) {
  if (!recent.enabled) return;
  recent.items = [file, ...recent.items.filter((p) => p !== file)].slice(0, 8);
  storeRecent();
}
let win = null;

// Process-wide sandbox. (--no-sandbox is only used for automated tests in a root container.)
if (!process.argv.includes('--no-sandbox')) app.enableSandbox();
if (!app.requestSingleInstanceLock()) app.quit();

function createWindow() {
  win = new BrowserWindow({
    width: 1280,
    height: 820,
    minWidth: 420,
    minHeight: 560,
    title: 'MXPass',
    backgroundColor: '#09090e',
    autoHideMenuBar: true,
    icon: path.join(__dirname, 'icon.png'),
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webSecurity: true,
      spellcheck: false,
      devTools: !app.isPackaged,
      navigateOnDragDrop: false,
    },
  });
  win.once('ready-to-show', () => win.show());
  win.loadFile(path.join(__dirname, '..', 'dist', 'index.html'));

  // Unsaved-changes guard: the renderer sets beforeunload when dirty.
  win.webContents.on('will-prevent-unload', (event) => {
    const choice = dialog.showMessageBoxSync(win, {
      type: 'warning',
      buttons: ['Close without saving', 'Cancel'],
      defaultId: 1,
      cancelId: 1,
      title: 'Unsaved changes',
      message: 'Your vault has unsaved changes.',
      detail: 'If you close now, those changes will be lost.',
    });
    if (choice === 0) event.preventDefault(); // allow unload
  });
}

app.whenReady().then(() => {
  loadRecent();
  Menu.setApplicationMenu(null);
  const ses = session.defaultSession;
  ses.webRequest.onHeadersReceived((details, cb) => {
    cb({ responseHeaders: { ...details.responseHeaders, 'Content-Security-Policy': [CSP], 'X-Content-Type-Options': ['nosniff'] } });
  });
  // Block every outbound network request: the app is file:// only.
  ses.webRequest.onBeforeRequest((details, cb) => {
    const ok = details.url.startsWith('file://') || details.url.startsWith('devtools://') || details.url.startsWith('data:') || details.url.startsWith('blob:');
    cb({ cancel: !ok });
  });
  ses.setPermissionRequestHandler((_wc, permission, cb) => cb(permission === 'clipboard-sanitized-write'));
  ses.setPermissionCheckHandler((_wc, permission) => permission === 'clipboard-sanitized-write');
  createWindow();
});

app.on('second-instance', () => {
  if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
});
app.on('window-all-closed', () => app.quit());

app.on('web-contents-created', (_e, contents) => {
  contents.on('will-navigate', (ev) => ev.preventDefault());
  contents.on('will-attach-webview', (ev) => ev.preventDefault());
  contents.setWindowOpenHandler(({ url }) => {
    if (/^https?:\/\//i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
});

// ---------- IPC ----------
function fromTrustedFrame(event) {
  const url = event.senderFrame?.url || '';
  return url.startsWith('file://') && event.sender === win?.webContents;
}

function toBuffer(data) {
  if (data instanceof ArrayBuffer) return Buffer.from(data);
  if (ArrayBuffer.isView(data)) return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
  throw new Error('Invalid data');
}

async function atomicWrite(file, buf) {
  const tmp = `${file}.mxpass-tmp-${process.pid}`;
  const fh = await fs.open(tmp, 'w', 0o600);
  try {
    await fh.writeFile(buf);
    await fh.sync();
  } finally {
    await fh.close();
  }
  await fs.rename(tmp, file);
}

ipcMain.handle('mx:open', async (event) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  const r = await dialog.showOpenDialog(win, {
    title: 'Open KeePass database',
    properties: ['openFile'],
    filters: [{ name: 'KeePass database', extensions: ['kdbx'] }, { name: 'All files', extensions: ['*'] }],
  });
  if (r.canceled || !r.filePaths[0]) return null;
  const file = r.filePaths[0];
  const data = await fs.readFile(file);
  allowedPaths.add(file);
  pushRecent(file);
  const st = await fs.stat(file);
  return { name: path.basename(file), path: file, handle: file, mtime: st.mtimeMs, data: data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) };
});

// Modification time / contents of a file the user already picked (to detect and merge outside changes).
ipcMain.handle('mx:stat', async (event, file) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  if (typeof file !== 'string' || !allowedPaths.has(file)) throw new Error('Not allowed');
  return (await fs.stat(file)).mtimeMs;
});
ipcMain.handle('mx:read', async (event, file) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  if (typeof file !== 'string' || !allowedPaths.has(file)) throw new Error('Not allowed');
  const data = await fs.readFile(file);
  return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
});

ipcMain.handle('mx:save', async (event, file, data) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  if (typeof file !== 'string' || !allowedPaths.has(file)) throw new Error('Choose where to save first (Save as…).');
  await atomicWrite(file, toBuffer(data));
  return true;
});

ipcMain.handle('mx:saveAs', async (event, suggestedName, data, kind) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  const isKey = kind === 'key';
  const isAny = kind === 'any'; // attachment export
  const safeName = String(suggestedName || (isKey ? 'mxpass.keyx' : 'vault.kdbx')).replace(/[\\/:*?"<>|]/g, '_');
  const r = await dialog.showSaveDialog(win, {
    title: isKey ? 'Save key file' : isAny ? 'Save attachment' : 'Save KeePass database',
    defaultPath: path.join(app.getPath(isAny ? 'downloads' : 'documents'), safeName),
    filters: isKey ? [{ name: 'KeePass key file', extensions: ['keyx'] }] : isAny ? [{ name: 'All files', extensions: ['*'] }] : [{ name: 'KeePass database', extensions: ['kdbx'] }],
  });
  if (r.canceled || !r.filePath) return null;
  await atomicWrite(r.filePath, toBuffer(data));
  if (!isKey && !isAny) { allowedPaths.add(r.filePath); pushRecent(r.filePath); }
  return r.filePath;
});

ipcMain.handle('mx:recentList', (event) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  return recent.enabled ? recent.items.filter((p) => fsSync.existsSync(p)).map((p) => ({ name: path.basename(p), path: p })) : [];
});
ipcMain.handle('mx:openRecent', async (event, file) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  if (typeof file !== 'string' || !recent.items.includes(file)) throw new Error('Not in the recent list.');
  const data = await fs.readFile(file);
  allowedPaths.add(file);
  pushRecent(file);
  const st = await fs.stat(file);
  return { name: path.basename(file), path: file, handle: file, mtime: st.mtimeMs, data: data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) };
});
ipcMain.handle('mx:recentRemove', (event, file) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  recent.items = recent.items.filter((p) => p !== file);
  storeRecent();
});
ipcMain.handle('mx:recentClear', (event) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  recent.items = [];
  storeRecent();
});
ipcMain.handle('mx:recentSetEnabled', (event, on) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  recent.enabled = !!on;
  if (!on) recent.items = [];
  storeRecent();
});

// ---------- YubiKey (HMAC-SHA1 challenge-response) ----------
// Only Yubico devices' OTP interface, and only 8-byte feature reports: the protocol itself runs in the
// renderer (src/core/yubikey.js). Loaded lazily so the app starts without touching USB.
let HID = null;
const ykOpen = new Map(); // id -> HID.HID
const YUBICO = 0x1050;
function hid() {
  if (!HID) HID = require('node-hid');
  return HID;
}
function ykDevices() {
  return hid().devices().filter((d) => d.vendorId === YUBICO && (
    (d.usagePage === 1 && d.usage === 6) // Windows/macOS: keyboard collection = OTP interface
    || (!d.usagePage && d.interface === 0))); // Linux hidraw: no usage info
}
// Tests only: a software YubiKey (never in packaged builds).
let simKey = null;
async function simulated() {
  if (app.isPackaged || !process.env.MXPASS_YK_SIMULATE) return null;
  if (!simKey) {
    const { pathToFileURL } = require('node:url');
    const yk = await import(pathToFileURL(path.join(__dirname, '../src/core/yubikey.js')).href);
    simKey = yk.simulatedKey(Buffer.from(process.env.MXPASS_YK_SIMULATE, 'hex'));
  }
  return simKey;
}
ipcMain.handle('mx:yk:list', async (event) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  if (await simulated()) return [{ id: 'simulated', product: 'YubiKey (simulated)', serial: '0' }];
  try {
    return ykDevices().map((d) => ({ id: d.path, product: d.product || 'YubiKey', serial: d.serialNumber || '' }));
  } catch { return []; }
});
function ykDev(id) {
  if (typeof id !== 'string' || !ykDevices().some((d) => d.path === id)) throw new Error('YubiKey not found');
  if (!ykOpen.has(id)) ykOpen.set(id, new (hid().HID)(id));
  return ykOpen.get(id);
}
ipcMain.handle('mx:yk:send', async (event, id, report) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  const bytes = Buffer.from(report || []);
  if (bytes.length !== 8) throw new Error('bad report');
  const sim = await simulated();
  if (sim) { await sim.send(new Uint8Array(bytes)); return true; }
  try { ykDev(id).sendFeatureReport([0, ...bytes]); return true; } catch (e) { ykOpen.delete(id); throw new Error(`YubiKey: ${e.message}`); }
});
ipcMain.handle('mx:yk:get', async (event, id) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  const sim = await simulated();
  if (sim) return sim.get();
  try {
    const r = Buffer.from(ykDev(id).getFeatureReport(0, 9));
    return new Uint8Array(r.length === 9 ? r.subarray(1) : r.subarray(0, 8));
  } catch (e) { ykOpen.delete(id); throw new Error(`YubiKey: ${e.message}`); }
});
ipcMain.handle('mx:yk:close', (event) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  for (const d of ykOpen.values()) try { d.close(); } catch { /* ignore */ }
  ykOpen.clear();
  return true;
});

ipcMain.handle('mx:openExternal', async (event, url) => {
  if (!fromTrustedFrame(event)) throw new Error('blocked');
  if (typeof url === 'string' && /^https?:\/\//i.test(url)) await shell.openExternal(url);
});
