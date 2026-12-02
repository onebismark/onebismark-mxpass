// Offline password strength + vault health. No password ever leaves the device.
import { getField, isInRecycleBin } from './vault.js';

const COMMON = new Set(`123456 123456789 12345678 password qwerty 123123 111111 abc123 1234567 password1 12345 1234567890
000000 iloveyou 1q2w3e4r qwertyuiop 123321 monkey dragon 654321 666666 123qwe 7777777 1qaz2wsx 121212 qwe123 football
baseball welcome login admin princess solo master sunshine shadow letmein trustno1 superman batman passw0rd starwars
hello freedom whatever qazwsx michael charlie donald jordan hunter ashley bailey access flower mustang 696969 zaq12wsx
password123 admin123 root toor changeme secret default guest test test123 pass1234 asdfgh asdfghjkl zxcvbnm`.split(/\s+/));

const SEQS = ['abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiopasdfghjklzxcvbnm'];

function hasSequence(pw, min = 4) {
  const s = pw.toLowerCase();
  for (const seq of SEQS) {
    const rev = [...seq].reverse().join('');
    for (let i = 0; i + min <= s.length; i++) {
      const chunk = s.slice(i, i + min);
      if (seq.includes(chunk) || rev.includes(chunk)) return true;
    }
  }
  return false;
}

/** Returns { bits, score 0-4, label, issues[] } */
export function strength(pw) {
  if (!pw) return { bits: 0, score: 0, label: 'Empty', issues: ['No password set'] };
  const issues = [];
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  const unique = new Set(pw).size;
  let bits = Math.log2(Math.max(pool, 2)) * pw.length;
  // penalise low character variety and repetition
  bits *= Math.min(1, 0.4 + unique / pw.length);
  const base = pw.toLowerCase().replace(/[^a-z0-9]/g, '').replace(/\d+$/, '');
  const leet = pw.toLowerCase().replace(/[@4]/g, 'a').replace(/3/g, 'e').replace(/[1!]/g, 'i').replace(/0/g, 'o').replace(/[$5]/g, 's');
  if (COMMON.has(pw.toLowerCase()) || COMMON.has(base) || COMMON.has(leet)) {
    bits = Math.min(bits, 10);
    issues.push('Very common password');
  }
  if (/(.)\1{2,}/.test(pw)) { bits -= 10; issues.push('Repeated characters'); }
  if (hasSequence(pw)) { bits -= 12; issues.push('Keyboard or alphabet sequence'); }
  if (/(19|20)\d{2}/.test(pw)) { bits -= 6; issues.push('Contains a year'); }
  if (pw.length < 12) issues.push('Shorter than 12 characters');
  bits = Math.max(0, Math.round(bits));
  const score = bits < 28 ? 0 : bits < 45 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const label = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'][score];
  return { bits, score, label, issues };
}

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
