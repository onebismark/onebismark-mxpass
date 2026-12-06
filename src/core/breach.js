// Optional breach check against Have I Been Pwned's Pwned Passwords, privately (k-anonymity):
// each password is hashed with SHA-1 on this device; only the first 5 hex characters of the hash
// are sent (through the connector page); the reply lists every known suffix in that range and the
// match is made here. Passwords and full hashes never leave the device.
import { getField, isInRecycleBin } from './vault.js';
import * as cloud from '../platform/cloud.js';

const cache = new Map(); // SHA-1 → times seen (this session only)

async function sha1(text) {
  const d = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/** → [{ entry, count }] for entries whose password appears in known breaches, worst first. */
export async function checkBreaches(db, onProgress = () => {}) {
  const items = [];
  for (const e of db.getDefaultGroup().allEntries()) {
    if (isInRecycleBin(db, e)) continue;
    const pw = getField(e, 'Password');
    if (pw) items.push({ entry: e, hash: await sha1(pw) });
  }
  const need = [...new Set(items.filter((x) => !cache.has(x.hash)).map((x) => x.hash.slice(0, 5)))];
  for (let i = 0; i < need.length; i += 40) {
    const batch = need.slice(i, i + 40);
    onProgress(Math.min(i + batch.length, need.length), need.length);
    const ranges = await cloud.pwnedRanges(batch);
    for (const [prefix, text] of Object.entries(ranges)) {
      const seen = new Map();
      for (const line of text.split('\n')) {
        const [suffix, n] = line.trim().split(':');
        if (suffix && +n > 0) seen.set(prefix + suffix.toUpperCase(), +n);
      }
      for (const x of items) if (x.hash.startsWith(prefix)) cache.set(x.hash, seen.get(x.hash) || 0);
    }
  }
  onProgress(need.length, need.length);
  return items.map((x) => ({ entry: x.entry, count: cache.get(x.hash) || 0 })).filter((x) => x.count > 0).sort((a, b) => b.count - a.count);
}
