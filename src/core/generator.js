// Cryptographically secure password generator (crypto.getRandomValues + rejection sampling).

export const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>/?~',
};
const AMBIGUOUS = /[Il1O0o|`'"]/g;

export function randomInt(max) {
  if (max <= 0 || max > 0x100000000) throw new Error('bad range');
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

export function generatePassword(opts = {}) {
  const o = { length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: true, ...opts };
  const groups = [];
  for (const k of ['lower', 'upper', 'digits', 'symbols']) {
    if (!o[k]) continue;
    let chars = SETS[k];
    if (o.excludeAmbiguous) chars = chars.replace(AMBIGUOUS, '');
    groups.push(chars);
  }
  if (!groups.length) throw new Error('Pick at least one character type.');
  const length = Math.max(4, Math.min(128, o.length | 0));
  const all = groups.join('');
  const out = groups.map((g) => g[randomInt(g.length)]); // at least one of each chosen type
  while (out.length < length) out.push(all[randomInt(all.length)]);
  for (let i = out.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.slice(0, length).join('');
}

export function poolEntropyBits(opts) {
  let n = 0;
  for (const k of ['lower', 'upper', 'digits', 'symbols']) {
    if (!opts[k]) continue;
    n += opts.excludeAmbiguous ? SETS[k].replace(AMBIGUOUS, '').length : SETS[k].length;
  }
  return n ? Math.round(opts.length * Math.log2(n)) : 0;
}
