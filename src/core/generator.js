// Cryptographically secure password + passphrase generator
// (crypto.getRandomValues with rejection sampling, so there's no modulo bias).
// Character sets mirror KeePassDX's generator.

export const SETS = {
  upper: { label: 'A–Z', chars: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' },
  lower: { label: 'a–z', chars: 'abcdefghijklmnopqrstuvwxyz' },
  digits: { label: '0–9', chars: '0123456789' },
  minus: { label: 'Minus -', chars: '-' },
  underline: { label: 'Underline _', chars: '_' },
  space: { label: 'Space', chars: ' ' },
  special: { label: 'Special !#$', chars: '!"#$%&\'*+,./:;=?@\\^`|~' },
  brackets: { label: 'Brackets []{}', chars: '[]{}()<>' },
  extended: { label: 'Extended ASCII', chars: Array.from({ length: 94 }, (_, i) => String.fromCharCode(0xa1 + i)).filter((c) => c !== '­').join('') },
};
const AMBIGUOUS = 'Il1O0o|`\'"';

// EFF long wordlist (7,776 words): loaded on first use so it isn't part of the startup bundle.
export let WORDS = [];
export async function ensureWords() {
  if (!WORDS.length) {
    const m = await import('diceware-wordlist-en-eff');
    WORDS = Object.values(m.default || m);
  }
  return WORDS;
}

export function randomInt(max) {
  if (max <= 0 || max > 0x100000000) throw new Error('bad range');
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

export const DEFAULT_PW_OPTS = {
  length: 20, upper: true, lower: true, digits: true, minus: false, underline: false, space: false,
  special: true, brackets: false, extended: false, excludeAmbiguous: true, custom: '', exclude: '', atLeastOne: true,
};

function groupsFor(o) {
  const strip = (s) => [...s].filter((c) => !(o.excludeAmbiguous && AMBIGUOUS.includes(c)) && !(o.exclude || '').includes(c)).join('');
  const groups = [];
  for (const k of Object.keys(SETS)) if (o[k]) { const g = strip(SETS[k].chars); if (g) groups.push(g); }
  if (o.custom) { const g = strip([...new Set(o.custom)].join('')); if (g) groups.push(g); }
  return groups;
}

export function generatePassword(opts = {}) {
  const o = { ...DEFAULT_PW_OPTS, ...opts };
  const groups = groupsFor(o);
  if (!groups.length) throw new Error('Pick at least one character type.');
  const length = Math.max(4, Math.min(256, o.length | 0));
  const all = [...new Set(groups.join(''))].join('');
  const out = o.atLeastOne ? groups.slice(0, length).map((g) => g[randomInt(g.length)]) : [];
  while (out.length < length) out.push(all[randomInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.join('');
}

export function poolEntropyBits(opts) {
  const o = { ...DEFAULT_PW_OPTS, ...opts };
  const n = new Set(groupsFor(o).join('')).size;
  return n ? Math.round(o.length * Math.log2(n)) : 0;
}

export const DEFAULT_PHRASE_OPTS = { words: 6, separator: '-', case: 'lower', addNumber: false };

export function generatePassphrase(opts = {}) {
  if (!WORDS.length) throw new Error('Word list not loaded yet (call ensureWords first).');
  const o = { ...DEFAULT_PHRASE_OPTS, ...opts };
  const n = Math.max(3, Math.min(20, o.words | 0));
  const words = [];
  for (let i = 0; i < n; i++) {
    let w = WORDS[randomInt(WORDS.length)];
    if (o.case === 'upper') w = w.toUpperCase();
    else if (o.case === 'title') w = w[0].toUpperCase() + w.slice(1);
    words.push(w);
  }
  if (o.addNumber) {
    const i = randomInt(words.length);
    words[i] += String(randomInt(10));
  }
  return words.join(o.separator ?? '-');
}

export function passphraseEntropyBits(opts = {}) {
  const o = { ...DEFAULT_PHRASE_OPTS, ...opts };
  return Math.round(o.words * Math.log2(WORDS.length || 7776) + (o.addNumber ? Math.log2(10 * o.words) : 0));
}

// ---------- KeeWeb-style presets ----------
const CONS = 'bcdfghjklmnprstvwxz', VOW = 'aeiouy';
/** Easy-to-say password: alternating consonants and vowels, a few capitals and digits mixed in. */
export function generatePronounceable(length = 16) {
  const out = [];
  for (let i = 0; out.length < length; i++) {
    let c = i % 2 === 0 ? CONS[randomInt(CONS.length)] : VOW[randomInt(VOW.length)];
    if (randomInt(5) === 0) c = c.toUpperCase();
    out.push(c);
  }
  out[randomInt(out.length)] = String(randomInt(10));
  return out.join('');
}
export function generateHex(chars = 32) {
  return Array.from({ length: chars }, () => '0123456789abcdef'[randomInt(16)]).join('');
}
export function generateMac() {
  return Array.from({ length: 6 }, (_, i) => {
    let b = randomInt(256);
    if (i === 0) b = (b & 0xfc) | 0x02; // locally administered, unicast
    return b.toString(16).padStart(2, '0');
  }).join(':');
}
export function generatePin(length = 6) {
  return Array.from({ length }, () => String(randomInt(10))).join('');
}

export const BUILTIN_PRESETS = [
  { id: 'default', name: 'Default', kind: 'password', o: { length: 20 } },
  { id: 'pronounceable', name: 'Pronounceable', kind: 'pronounceable', length: 16 },
  { id: 'medium', name: 'Medium', kind: 'password', o: { length: 16, special: false } },
  { id: 'long', name: 'Long', kind: 'password', o: { length: 32 } },
  { id: 'pin4', name: 'PIN 4', kind: 'pin', length: 4 },
  { id: 'pin6', name: 'PIN 6', kind: 'pin', length: 6 },
  { id: 'mac', name: 'MAC address', kind: 'mac' },
  { id: 'hash128', name: 'Hash 128', kind: 'hex', length: 32 },
  { id: 'hash256', name: 'Hash 256', kind: 'hex', length: 64 },
  { id: 'passphrase', name: 'Passphrase', kind: 'passphrase', p: { words: 6 } },
];
