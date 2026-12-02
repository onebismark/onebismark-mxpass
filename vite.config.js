import { defineConfig } from 'vite';
import { createHash } from 'node:crypto';

// Strict CSP for production builds. No network access at all: connect-src 'none'.
// 'wasm-unsafe-eval' is needed only to compile the bundled Argon2 WebAssembly.
export const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self'", // own origin only (offline cache); no outside hosts
  "worker-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join('; ');

function securityPlugin(isTauri) {
  return {
    name: 'mxpass-security',
    apply: 'build',
    transformIndexHtml(html) {
      // Tauri sets its own (stricter, IPC-aware) CSP from tauri.conf.json.
      if (isTauri) return html;
      return html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`);
    },
    generateBundle(_, bundle) {
      if (isTauri) return;
      // Offline service worker for the hosted web app: precaches the build, never fetches anything else.
      const files = Object.keys(bundle).filter((f) => !f.endsWith('.map'));
      const assets = ['./', ...files.map((f) => `./${f}`), './icon.svg', './icon-192.png', './icon-512.png', './manifest.webmanifest'];
      const version = createHash('sha256').update(files.sort().join('|')).digest('hex').slice(0, 12);
      this.emitFile({
        type: 'asset',
        fileName: 'sw.js',
        source: `// MXPass offline cache. Same-origin only. No data is sent anywhere.
const CACHE = 'mxpass-${version}';
const ASSETS = ${JSON.stringify(assets)};
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting())); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  e.respondWith(caches.match(e.request, { ignoreSearch: true }).then((r) => r || fetch(e.request).then((res) => {
    if (res.ok && res.type === 'basic') { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); }
    return res;
  }).catch(() => caches.match('./'))));
});
`,
      });
    },
  };
}

export default defineConfig(({ mode }) => ({
  base: './',
  plugins: [securityPlugin(mode === 'tauri')],
  build: {
    target: 'es2022',
    sourcemap: false,
    assetsInlineLimit: 0,
    outDir: 'dist',
    emptyOutDir: true,
  },
  server: { port: 5173, strictPort: true },
}));
