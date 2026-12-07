import { defineConfig } from 'vite';
import { createHash } from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = (p) => fileURLToPath(new URL(p, import.meta.url));

// Strict CSP for production builds. No outside hosts: connect-src is limited to the app's own origin.
// 'wasm-unsafe-eval' is needed only to compile the bundled Argon2 WebAssembly.
export const CSP = [
  "default-src 'none'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'none'", // the app makes no network requests at all
  // The only frame is the optional cloud connector (same origin). While cloud storage is off the app
  // adds frame-src 'none' at startup, so nothing on the page can reach the network.
  "frame-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join('; ');

// The cloud connector page (only loaded when the user turns cloud storage on). It may reach HTTPS
// services (the user's Dropbox / Google Drive / OneDrive / WebDAV server), and nothing else on the page.
export const CLOUD_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "connect-src https: http://localhost:* http://127.0.0.1:*",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join('; ');

// Build targets:
//   default  → standalone web app at the root of a domain (Vercel project), relative paths
//   tauri    → desktop (Tauri sets its own CSP), no service worker
//   site     → https://markmix-digital.vercel.app/tools/mxpass (MXPass's home on the web) (absolute paths, SW scoped to /tools/mxpass)
const SITE_BASE = '/tools/mxpass/';
const SITE_PAGE = '/tools/mxpass';

function targetFor(mode) {
  if (mode === 'site') return { base: SITE_BASE, page: SITE_PAGE, cloud: `${SITE_PAGE}/cloud`, swFile: 'mxpass-sw.js', swUrl: '/tools/mxpass-sw.js', swScope: SITE_PAGE, outDir: 'dist-site' };
  return { base: './', page: './', cloud: '/cloud', swFile: 'sw.js', swUrl: './sw.js', swScope: './', outDir: 'dist' };
}

function securityPlugin(isTauri, t) {
  return {
    name: 'mxpass-security',
    apply: 'build',
    transformIndexHtml(html, ctx) {
      if (/cloud\.html$/.test(ctx?.filename || ctx?.path || '')) {
        return html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CLOUD_CSP}" />`);
      }
      // Preload the two most-used fonts so text renders in its final font straight away.
      const fonts = Object.keys(ctx?.bundle || {}).filter((f) => /(syne-latin-600|jetbrains-mono-latin-400)-normal.*\.woff2$/.test(f));
      const preload = fonts.map((f) => `<link rel="preload" href="${t.base.startsWith('/') ? t.base : './'}${f}" as="font" type="font/woff2" crossorigin />`).join('\n    ');
      if (preload) html = html.replace('</title>', `</title>\n    ${preload}`);
      // Tauri sets its own (stricter, IPC-aware) CSP from tauri.conf.json.
      if (isTauri) return html;
      return html.replace('<meta charset="UTF-8" />', `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`);
    },
    generateBundle(_, bundle) {
      if (isTauri) return;
      const abs = t.base.startsWith('/');
      const url = (f) => (abs ? t.base + f : `./${f}`);
      // Web app manifest: makes MXPass installable as its own app (scoped to where it's hosted).
      this.emitFile({
        type: 'asset',
        fileName: 'manifest.webmanifest',
        source: JSON.stringify({
          id: t.page,
          name: 'MXPass',
          short_name: 'MXPass',
          description: 'Private, offline KeePass-compatible password manager by Markmix Digital. Your vault never leaves your device.',
          start_url: t.page,
          scope: t.swScope,
          display: 'standalone',
          display_override: ['window-controls-overlay', 'standalone'],
          orientation: 'any',
          background_color: '#09090e',
          theme_color: '#09090e',
          categories: ['security', 'productivity', 'utilities'],
          // Installed app: open .kdbx/.kdb files from the operating system, reuse the open window.
          file_handlers: [{ action: t.page, accept: { 'application/x-keepass2': ['.kdbx'], 'application/octet-stream': ['.kdbx', '.kdb'] } }],
          launch_handler: { client_mode: ['focus-existing', 'auto'] },
          // Android: share a .kdbx (or KeePass XML / CSV) from the Files app to the installed MXPass.
          share_target: { action: `${t.page}${t.page.includes('?') ? '&' : '?'}share-target`, method: 'POST', enctype: 'multipart/form-data', params: { files: [{ name: 'file', accept: ['*/*', '.kdbx', '.kdb', '.xml', '.csv', 'application/octet-stream', 'application/x-keepass2', 'text/xml', 'text/csv'] }] } },
          shortcuts: [
            { name: 'New vault', short_name: 'New', url: `${t.page}?action=new`, icons: [{ src: url('icon-192.png'), sizes: '192x192' }] },
            { name: 'Open file', short_name: 'Open', url: `${t.page}?action=open`, icons: [{ src: url('icon-192.png'), sizes: '192x192' }] },
            { name: 'Password generator', short_name: 'Generator', url: `${t.page}?action=generator`, icons: [{ src: url('icon-192.png'), sizes: '192x192' }] },
          ],
          icons: [
            { src: url('icon.svg'), sizes: 'any', type: 'image/svg+xml', purpose: 'any' },
            { src: url('icon-512.png'), sizes: '512x512', type: 'image/png', purpose: 'any' },
            { src: url('icon-192.png'), sizes: '192x192', type: 'image/png', purpose: 'any' },
            { src: url('icon-maskable-512.png'), sizes: '512x512', type: 'image/png', purpose: 'maskable' },
          ],
        }, null, 2),
      });
      // Offline-first service worker. It precaches the whole app at install, answers every request
      // in its scope from the cache (no network needed after the first visit), and makes no other
      // requests. A new version is fetched in the background and applies when the user chooses.
      const files = Object.keys(bundle).filter((f) => !f.endsWith('.map') && f !== 'index.html' && f !== 'cloud.html');
      const assets = [t.page, t.cloud, ...files.map(url), url('icon.svg'), url('icon-192.png'), url('icon-512.png'), url('icon-maskable-512.png'), url('manifest.webmanifest')];
      const version = createHash('sha256').update(files.sort().join('|')).digest('hex').slice(0, 12);
      this.emitFile({
        type: 'asset',
        fileName: t.swFile,
        source: `// MXPass offline cache (version ${version}).
// Privacy: this worker only stores MXPass's own app files. It never sees, stores or sends your vault,
// passwords or files, and it never contacts any server other than the one MXPass was loaded from.
const VERSION = '${version}';
const CACHE = 'mxpass-' + VERSION;
const PAGE = new URL(${JSON.stringify(t.page)}, self.location).href;
const CLOUD = new URL(${JSON.stringify(t.cloud)}, self.location).href; // optional cloud connector page
const ASSETS = ${JSON.stringify(assets)}.map((u) => new URL(u, self.location).href);
const SCOPE = self.registration.scope;

self.addEventListener('install', (e) => {
  // Bypass the HTTP cache so the offline copy is exactly this version.
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS.map((u) => new Request(u, { cache: 'reload' })))));
});

self.addEventListener('activate', (e) => {
  e.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k.startsWith('mxpass-') && k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

self.addEventListener('message', (e) => {
  if (e.data === 'SKIP_WAITING') self.skipWaiting();
  if (e.data === 'VERSION' && e.source) e.source.postMessage({ type: 'VERSION', version: VERSION });
});

self.addEventListener('fetch', (e) => {
  const req = e.request;
  const u = new URL(req.url);
  if (req.method === 'POST' && u.origin === self.location.origin && u.searchParams.has('share-target')) {
    // A file shared to the installed app. It stays on this device: parked in a local cache that
    // MXPass reads once and deletes, then the app opens it.
    e.respondWith((async () => {
      try {
        const form = await req.formData();
        const files = form.getAll('file').filter((f) => f && typeof f === 'object');
        const c = await caches.open('mxshare');
        await Promise.all((await c.keys()).map((k) => c.delete(k)));
        await Promise.all(files.slice(0, 3).map((f, i) => c.put(new Request(self.location.origin + '/__mxshare/' + i),
          new Response(f, { headers: { 'x-name': encodeURIComponent(f.name || 'vault.kdbx'), 'x-mtime': String(f.lastModified || Date.now()) } }))));
      } catch (err) { /* the app shows "nothing was shared" */ }
      const to = new URL(PAGE);
      to.searchParams.set('shared', '1');
      return Response.redirect(to.href, 303);
    })());
    return;
  }
  if (req.method !== 'GET') return;
  if (u.origin !== self.location.origin || !u.href.startsWith(SCOPE)) return;
  if (req.mode === 'navigate' && u.pathname === new URL(CLOUD).pathname) {
    e.respondWith(caches.match(CLOUD, { ignoreVary: true }).then((r) => r || fetch(req)));
    return;
  }
  if (req.mode === 'navigate') {
    // App shell: always the cached page, instantly, online or offline.
    e.respondWith(caches.match(PAGE, { ignoreVary: true }).then((r) => r || fetch(req)));
    return;
  }
  e.respondWith(caches.match(req, { ignoreSearch: true, ignoreVary: true }).then((r) => r || fetch(req).then((res) => {
    if (res.ok && res.type === 'basic') { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
    return res;
  })));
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
    resolve: {
      alias: { '@xmldom/xmldom': here('./src/shims/xmldom.js') },
    },
    define: {
      __MX_SW__: JSON.stringify({ url: t.swUrl, scope: t.swScope }),
      __MX_SITE__: JSON.stringify(mode === 'site'),
      __MX_CLOUD_PATH__: JSON.stringify(t.cloud),
    },
    build: {
      target: 'es2022',
      sourcemap: false,
      assetsInlineLimit: 0,
      outDir: t.outDir,
      emptyOutDir: true,
      chunkSizeWarningLimit: 900,
      modulePreload: { polyfill: false }, // the polyfill uses fetch(); the app needs no network at all
      // The cloud connector is a separate page; desktop (Tauri) builds don't include it.
      rollupOptions: { input: mode === 'tauri' ? { main: here('./index.html') } : { main: here('./index.html'), cloud: here('./cloud.html') } },
    },
    server: { port: 5173, strictPort: true },
  };
});
