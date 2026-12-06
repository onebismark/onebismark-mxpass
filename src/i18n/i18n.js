// Translations. English is built in (the source text); other languages are small JSON files loaded
// only when chosen (and cached offline like the rest of the app). The DOM builder translates text and
// labels as they're created, so UI code stays plain English. Vault data (titles, notes, names…) is
// inserted as raw text nodes and never translated.

export const LANGS = [['auto', 'Automatic'], ['en', 'English'], ['fr', 'Français'], ['es', 'Español'], ['pt', 'Português'], ['ar', 'العربية']];
const SUPPORTED = ['en', 'fr', 'es', 'pt', 'ar'];
const RTL = ['ar'];
const loaders = import.meta.glob('./*.json');

let dict = null;      // Map(English → translation) for the active language
let patterns = [];    // [{ re, need, out }] for messages with values in them ("{0} entries")
let cache = new Map();
export let lang = 'en';

export function pickLang(setting) {
  if (setting && setting !== 'auto' && SUPPORTED.includes(setting)) return setting;
  for (const l of navigator.languages || [navigator.language || 'en']) {
    const b = String(l).slice(0, 2).toLowerCase();
    if (SUPPORTED.includes(b)) return b;
  }
  return 'en';
}

const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

export async function loadLanguage(setting) {
  lang = pickLang(setting);
  const root = document.documentElement;
  root.lang = lang;
  root.dir = RTL.includes(lang) ? 'rtl' : 'ltr';
  dict = null; patterns = []; cache = new Map();
  if (lang === 'en') return;
  const load = loaders[`./${lang}.json`];
  if (!load) return;
  const data = (await load()).default;
  dict = new Map();
  for (const [k, v] of Object.entries(data)) {
    if (!v || k === v) continue;
    if (/\{\d\}/.test(k)) {
      const parts = k.split(/\{(\d)\}/);
      const lits = parts.filter((_, i) => i % 2 === 0);
      const order = parts.filter((_, i) => i % 2 === 1).map(Number);
      const re = new RegExp(`^${lits.map(esc).join('([\\s\\S]+?)')}$`);
      const need = lits.reduce((a, b) => (b.length > a.length ? b : a), '');
      patterns.push({ re, need, order, out: v });
    } else dict.set(k, v);
  }
  // most specific first
  patterns.sort((a, b) => b.need.length - a.need.length);
}

/** Translate a UI string (English in, current language out). */
export function t(s) {
  if (!dict || typeof s !== 'string' || s.length < 2) return s;
  const hit = dict.get(s);
  if (hit) return hit;
  if (cache.has(s)) return cache.get(s);
  let out = s;
  if (/[A-Za-z]/.test(s)) {
    // keep surrounding spaces/punctuation that were glued on in code ("Key file: " + name)
    const m = /^(\s*)([\s\S]*?)(\s*)$/.exec(s);
    const core = m[2];
    if (core !== s && dict.has(core)) out = m[1] + dict.get(core) + m[3];
    else {
      for (const p of patterns) {
        if (p.need && !s.includes(p.need.trim())) continue;
        const r = p.re.exec(s) || p.re.exec(core);
        if (!r) continue;
        const vals = [];
        p.order.forEach((n, i) => { vals[n] = dict.get(r[i + 1]) || r[i + 1]; });
        const body = p.out.replace(/\{(\d)\}/g, (_, n) => vals[+n] ?? '');
        out = p.re.test(s) ? body : m[1] + body + m[3];
        break;
      }
    }
  }
  if (cache.size > 5000) cache.clear();
  cache.set(s, out);
  return out;
}

export const active = () => !!dict;
