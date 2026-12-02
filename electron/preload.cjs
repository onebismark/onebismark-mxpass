// Minimal, typed bridge. The renderer gets these four functions and nothing else.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('mxpassNative', {
  openDatabase: () => ipcRenderer.invoke('mx:open'),
  saveDatabase: (path, data) => ipcRenderer.invoke('mx:save', String(path), data),
  saveAs: (name, data, kind) => ipcRenderer.invoke('mx:saveAs', String(name), data, kind === 'key' ? 'key' : 'kdbx'),
  openExternal: (url) => ipcRenderer.invoke('mx:openExternal', String(url)),
});
