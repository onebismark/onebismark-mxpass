// List human-readable UI strings in MXPass source (string and template literals).
import { parse } from 'acorn';
import { simple } from 'acorn-walk';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
const SRC = new URL('../../src', import.meta.url).pathname;
const files = [];
const walk = (d) => { for (const f of readdirSync(d, { withFileTypes: true })) { if (f.isDirectory()) walk(join(d, f.name)); else if (f.name.endsWith('.js')) files.push(join(d, f.name)); } };
walk(SRC);
const out = new Map();
const human = (s) => /[A-Za-z]{2,}/.test(s) && /[a-z]/.test(s) && (/\s/.test(s.trim()) || /^[A-Z][a-zA-Z-]+[.…!?]?$/.test(s.trim())) && !/^[a-z-]+(\s[a-z-]+)*$/.test(s.trim()) && !/^(https?:|data:|M\d|<\?xml|application\/|image\/|text\/)/.test(s) && !/[{};]\s*$/.test(s.trim()) && !/^\s*[.#\[]/.test(s);
for (const f of files) {
  if (/\/(shims|i18n|cloud\/bridge|core\/(templates|icons|kdf))/.test(f)) continue;
  const code = readFileSync(f, 'utf8');
  const ast = parse(code, { ecmaVersion: 'latest', sourceType: 'module' });
  simple(ast, {
    Literal(n) { if (typeof n.value === 'string' && human(n.value)) out.set(n.value, f.replace(SRC + '/', '')); },
    TemplateLiteral(n) {
      const s = n.quasis.map((q, i) => q.value.cooked + (i < n.expressions.length ? `{${i}}` : '')).join('');
      if (human(s.replace(/\{\d\}/g, ''))) out.set(s, f.replace(SRC + '/', ''));
    },
  });
}
const arr = [...out.entries()];
console.error('strings:', arr.length, 'words:', arr.reduce((n, [s]) => n + s.split(/\s+/).length, 0));
process.stdout.write(JSON.stringify(Object.fromEntries(arr), null, 1));
