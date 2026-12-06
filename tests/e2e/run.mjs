// Runs every tests/e2e/*.e2e.mjs against the built app (npm run build first).
//   node tests/e2e/run.mjs [filter...]   e.g. node tests/e2e/run.mjs cloud mobile
//   MX_E2E_ELECTRON=1 includes the Electron test (needs xvfb on Linux).
import { readdir } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const filters = process.argv.slice(2);
const files = (await readdir(here)).filter((f) => f.endsWith('.e2e.mjs'))
  .filter((f) => process.env.MX_E2E_ELECTRON || f !== 'electron.e2e.mjs')
  .filter((f) => !filters.length || filters.some((x) => f.includes(x))).sort();
const results = [];
for (const f of files) {
  const t0 = Date.now();
  const code = await new Promise((ok) => {
    const p = spawn(process.execPath, [join(here, f)], { stdio: ['ignore', 'pipe', 'pipe'], env: process.env });
    let out = '';
    p.stdout.on('data', (d) => { out += d; });
    p.stderr.on('data', (d) => { out += d; });
    const timer = setTimeout(() => { out += '\nTIMEOUT after 6 minutes'; p.kill('SIGKILL'); }, 6 * 60000);
    p.on('close', (c) => { clearTimeout(timer); console.log(`\n=== ${f} (${((Date.now() - t0) / 1000).toFixed(1)}s)\n${out.trim()}`); ok(c ?? 1); });
  });
  results.push([f, code]);
}
console.log('\n' + results.map(([f, c]) => `${c === 0 ? 'PASS' : 'FAIL'}  ${f}`).join('\n'));
process.exit(results.some(([, c]) => c !== 0) ? 1 : 0);
