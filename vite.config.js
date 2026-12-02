import { defineConfig } from 'vite';
import { createHash } from 'node:crypto';

// Strict CSP for production builds. No outside hosts: connect-src is limited to the app's own origin.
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

// Build targets:
//   default  → standalone web app at the root of a domain (Vercel project), relative paths
//   tauri    → desktop (Tauri sets its own CSP), no service worker
//   site     → embedded at https://lordbismark.me/tools/mxpass (absolute paths, SW scoped to /tools/mxpass)
const SITE_BASE = '/tools/mxpass/';
const SITE_PAGE = '/tools/mxpass';

function targetFor(mode) {
  if (mode === 'site') return { base: SITE_BASE, page: SITE_PAGE, swFile: 'mxpass-sw.js', swUrl: '/tools/mxpass-sw.js', swScope: SITE_PAGE, outDir: 'dist-site' };
  return { base: './', page: './', swFile: 'sw.js', swUrl: './sw.js', swScope: './', outDir: 'dist' };
}

function securityPlugin(isTauri, t) {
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
      const abs = t.base.startsWith('/');
      const url = (f) => (abs ? t.base + f : `./${f}`);
      // Web app manifest (paths depend on where the app is hosted).
      this.emitFile({
        type: 'asset',
        fileName: 'manifest.webmanifest',
        source: JSON.stringify({
          name: 'MXPass',
          short_name: 'MXPass',
          description: 'Private, offline KeePass-compatible password manager by Markmix Digital.',
          start_url: t.page,
          scope: t.swScope,
          display: 'standalone',
          background_color: '#0b0e17',
          theme_color: '#0b0e17',
          icons: [
            { src: url('icon.svg'), sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
            { src: url('icon-512.png'), sizes: '512x512', type: 'image/png', purpose: 'any' },
            { src: url('icon-192.png'), sizes: '192x192', type: 'image/png', purpose: 'any' },
          ],
        }, null, 2),
      });
      // Offline service worker: precaches the build, only answers requests inside its own scope.
      const files = Object.keys(bundle).filter((f) => !f.endsWith('.map') && f !== 'index.html');
      const assets = [t.page, ...files.map(url), url('icon.svg'), url('icon-192.png'), url('icon-512.png'), url('manifest.webmanifest')];
      const version = createHash('sha256').update(files.sort().join('|')).digest('hex').slice(0, 12);
      this.emitFile({
        type: 'asset',
        fileName: t.swFile,
        source: `// MXPass offline cache. Same-origin, own scope only. No data is sent anywhere.
const CACHE = 'mxpass-${version}';
const PAGE = new URL(${JSON.stringify(t.page)}, self.location).href;
const ASSETS = ${JSON.stringify(assets)};
const SCOPE = self.registration.scope;
self.addEventListener('install', (e) => { e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).then(() => self.skipWaiting())); });
self.addEventListener('activate', (e) => { e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k.startsWith('mxpass-') && k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || !u.href.startsWith(SCOPE)) return;
  const isPage = e.request.mode === 'navigate';
  e.respondWith(caches.match(isPage ? PAGE : e.request, { ignoreSearch: true }).then((r) => r || fetch(e.request).then((res) => {
    if (res.ok && res.type === 'basic' && !isPage) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); }
    return res;
  }).catch(() => caches.match(PAGE))));
});
`,
      });
    },
  };
}

export default defineConfig(({ mode }) => {
  const t = targetFor(mode);
  return {
    base: t.base,
    plugins: [securityPlugin(mode === 'tauri', t)],
    define: {
      __MX_SW__: JSON.stringify({ url: t.swUrl, scope: t.swScope }),
      __MX_SITE__: JSON.stringify(mode === 'site'),
    },
    build: {
      target: 'es2022',
      sourcemap: false,
      assetsInlineLimit: 0,
      outDir: t.outDir,
      emptyOutDir: true,
      chunkSizeWarningLimit: 900,
    },
    server: { port: 5173, strictPort: true },
  };
});
