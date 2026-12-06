// Shared helpers for MXPass end-to-end tests (Playwright + the system Chrome; no browser download).
import { chromium } from 'playwright-core';
import { createServer } from 'node:http';
import { readFile, mkdir } from 'node:fs/promises';
import { extname, join, dirname, resolve } from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const DIST = process.env.MX_DIST || join(ROOT, 'dist');
export const OUT = process.env.MX_E2E_OUT || join(ROOT, 'test-results');
await mkdir(OUT, { recursive: true });

const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png', '.woff2': 'font/woff2', '.webmanifest': 'application/manifest+json', '.json': 'application/json' };

/** Serve a build like Vercel does (/cloud → cloud.html). Returns { origin, close }. */
export function serve(dir = DIST, port = 0) {
  return new Promise((ok) => {
    const s = createServer(async (req, res) => {
      let p = decodeURIComponent(req.url.split('?')[0]);
      if (p === '/cloud') p = '/cloud.html';
      p = join(dir, p.replace(/\/$/, '/index.html'));
      try { const b = await readFile(p); res.writeHead(200, { 'content-type': MIME[extname(p)] || 'application/octet-stream' }); res.end(b); } catch { res.writeHead(404); res.end(); }
    }).listen(port, '127.0.0.1', () => ok({ origin: `http://localhost:${s.address().port}`, port: s.address().port, close: () => s.close() }));
  });
}

export function chromePath() {
  if (process.env.CHROME_PATH) return process.env.CHROME_PATH;
  for (const c of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    try { return execSync(`command -v ${c}`).toString().trim(); } catch { /* next */ }
  }
  throw new Error('Chrome not found: set CHROME_PATH');
}
export const launch = (opts = {}) => chromium.launch({ executablePath: chromePath(), args: ['--no-sandbox', '--lang=en-US'], ...opts });

export const hasKeepassxc = (() => { try { execSync('command -v keepassxc-cli'); return true; } catch { return false; } })();

/** Collects page errors; call check() at the end. */
export function errorWatch() {
  const errors = [];
  const ignore = [/Failed to load resource/, /ERR_INTERNET_DISCONNECTED/, /frame-src 'none'/, /Framing '.*cloud'/];
  return {
    errors,
    watch(page) {
      page.on('pageerror', (e) => errors.push(String(e)));
      page.on('console', (m) => { if (m.type() === 'error' && !ignore.some((r) => r.test(m.text()))) errors.push(m.text()); });
    },
  };
}
export const step = (s) => console.log('ok -', s);
export async function poll(fn, { timeout = 15000, every = 200 } = {}) {
  const end = Date.now() + timeout;
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return v; await new Promise((r) => setTimeout(r, every)); }
}
