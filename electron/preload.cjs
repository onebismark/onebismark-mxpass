// Minimal, typed bridge. The renderer gets these functions and nothing else.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('mxpassNative', {
  openDatabase: () => ipcRenderer.invoke('mx:open'),
  saveDatabase: (path, data) => ipcRenderer.invoke('mx:save', String(path), data),
  saveAs: (name, data, kind) => ipcRenderer.invoke('mx:saveAs', String(name), data, ['key', 'any'].includes(kind) ? kind : 'kdbx'),
  openExternal: (url) => ipcRenderer.invoke('mx:openExternal', String(url)),
  stat: (path) => ipcRenderer.invoke('mx:stat', String(path)),
  read: (path) => ipcRenderer.invoke('mx:read', String(path)),
  recentList: () => ipcRenderer.invoke('mx:recentList'),
  openRecent: (path) => ipcRenderer.invoke('mx:openRecent', String(path)),
  recentRemove: (path) => ipcRenderer.invoke('mx:recentRemove', String(path)),
  recentClear: () => ipcRenderer.invoke('mx:recentClear'),
  recentSetEnabled: (on) => ipcRenderer.invoke('mx:recentSetEnabled', !!on),
  // YubiKey: raw 8-byte HID feature reports to Yubico devices only (protocol runs in the app)
  yk: {
    list: () => ipcRenderer.invoke('mx:yk:list'),
    send: (id, report) => ipcRenderer.invoke('mx:yk:send', String(id), Array.from(report)),
    get: (id) => ipcRenderer.invoke('mx:yk:get', String(id)),
    close: () => ipcRenderer.invoke('mx:yk:close'),
  },
});
