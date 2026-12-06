// Offline password strength + vault health. No password ever leaves the device.
import { getField, isInRecycleBin } from './vault.js';

import { strength } from './strength.js';

export { strength };

/** Scan all entries (outside the recycle bin). */
export function auditVault(db) {
  const entries = [];
  for (const e of db.getDefaultGroup().allEntries()) if (!isInRecycleBin(db, e)) entries.push(e);
  const byPw = new Map();
  for (const e of entries) {
    const pw = getField(e, 'Password');
    if (!pw) continue;
    if (!byPw.has(pw)) byPw.set(pw, []);
    byPw.get(pw).push(e);
  }
  const yearMs = 365 * 24 * 3600 * 1000;
  const now = Date.now();
  const weak = [], reused = [], old = [], empty = [];
  for (const e of entries) {
    const pw = getField(e, 'Password');
    if (!pw) { empty.push(e); continue; }
    const s = strength(pw);
    if (s.score <= 1) weak.push({ entry: e, s });
    if (byPw.get(pw).length > 1) reused.push({ entry: e, count: byPw.get(pw).length });
    const mod = e.times.lastModTime?.getTime?.() ?? e.times.lastModTime;
    if (mod && now - mod > yearMs) old.push(e);
  }
  const bad = new Set([...weak.map((x) => x.entry), ...reused.map((x) => x.entry), ...empty]);
  const total = entries.length;
  const scorePct = total ? Math.round(((total - bad.size) / total) * 100) : 100;
  return { total, weak, reused, old, empty, scorePct };
}
