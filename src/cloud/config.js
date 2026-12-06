// Optional cloud storage: shared settings (no network code here).
// Cloud storage is OFF by default. While it's off, MXPass can't load the cloud bridge page,
// so the app stays fully blocked from the network. Only encrypted .kdbx files ever pass through it.

/* global __MX_CLOUD_PATH__ */
export const CLOUD_PATH = typeof __MX_CLOUD_PATH__ !== 'undefined' ? __MX_CLOUD_PATH__ : '/cloud';

/** Absolute URL of the bridge page; also the OAuth redirect URI to register with each provider. */
export function cloudUrl() {
  return new URL(CLOUD_PATH, location.origin).href;
}

export const PROVIDERS = {
  dropbox: { name: 'Dropbox', oauth: true, keyLabel: 'Dropbox app key', setup: 'https://www.dropbox.com/developers/apps' },
  gdrive: { name: 'Google Drive', oauth: true, keyLabel: 'Google OAuth client ID (Web application)', setup: 'https://console.cloud.google.com/apis/credentials' },
  onedrive: { name: 'OneDrive', oauth: true, keyLabel: 'Microsoft application (client) ID (SPA)', setup: 'https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade' },
  webdav: { name: 'WebDAV', oauth: false },
};

// App keys can be built in by the site owner (VITE_* variables at build time) or added by the user.
const BUILT_IN = {
  dropbox: import.meta.env.VITE_DROPBOX_APP_KEY || '',
  gdrive: import.meta.env.VITE_GDRIVE_CLIENT_ID || '',
  onedrive: import.meta.env.VITE_ONEDRIVE_CLIENT_ID || '',
};
const KEYS = 'mxpass.cloud.keys';

export function userKeys() {
  try { return JSON.parse(localStorage.getItem(KEYS) || '{}') || {}; } catch { return {}; }
}
export function setUserKey(provider, value) {
  const k = userKeys();
  if (value) k[provider] = value.trim(); else delete k[provider];
  try { localStorage.setItem(KEYS, JSON.stringify(k)); } catch { /* unavailable */ }
}
export function clientId(provider) {
  return userKeys()[provider] || BUILT_IN[provider] || '';
}
export function builtInKey(provider) {
  return BUILT_IN[provider] || '';
}

/** Cloud storage needs a web origin for sign-in redirects, so it's offered in the web app only. */
export function cloudAvailable() {
  if (typeof window === 'undefined') return false;
  if (window.mxpassNative || window.__TAURI__) return false;
  return location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1';
}

export function handleKeyFor(h) {
  return `cloud:${h.cloud}:${h.acct || ''}:${h.id}`;
}
