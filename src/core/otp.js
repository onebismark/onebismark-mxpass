// One-time passwords, computed locally with WebCrypto:
//  - TOTP (RFC 6238), HOTP (RFC 4226), Steam Guard (5-char)
// Reads/writes the formats used by KeePassDX/KeePassXC ("otp" = otpauth:// URI),
// KeePass 2.x native fields (TimeOtp-*, HmacOtp-*), and KeeOtp/KeeTrayTOTP ("TOTP Seed"/"TOTP Settings").
import { getField, setField } from './vault.js';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM_CHARS = '23456789BCDFGHJKMNPQRTVWXY';
const ALGOS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function base32Decode(input) {
  const s = String(input).toUpperCase().replace(/[\s=-]/g, '');
  if (!s || /[^A-Z2-7]/.test(s)) throw new Error('Secret must be Base32 (letters A–Z and digits 2–7).');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return new Uint8Array(out);
}

export function base32Encode(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

function normAlgo(a) {
  const k = String(a || 'SHA1').toUpperCase().replace(/HMAC-?|-/g, '');
  return ALGOS[k] ? k : 'SHA1';
}

function validate(cfg) {
  base32Decode(cfg.secret);
  if (cfg.type === 'steam') return cfg;
  if (!(cfg.digits >= 4 && cfg.digits <= 10)) throw new Error('Digits must be between 4 and 10.');
  if (cfg.type === 'totp' && !(cfg.period >= 1 && cfg.period <= 900)) throw new Error('Period must be 1–900 seconds.');
  if (cfg.type === 'hotp' && !(cfg.counter >= 0)) throw new Error('Counter must be 0 or more.');
  return cfg;
}

/** Parse otpauth://totp, otpauth://hotp, steam://SECRET, or a bare Base32 secret. */
export function parseOtp(text) {
  const t = String(text || '').trim();
  if (!t) return null;
  if (/^steam:\/\//i.test(t)) {
    return validate({ type: 'steam', secret: t.slice(8), digits: 5, period: 30, counter: 0, algorithm: 'SHA1', issuer: 'Steam', label: '' });
  }
  if (/^otpauth:\/\//i.test(t)) {
    const url = new URL(t);
    const kind = url.host.toLowerCase();
    if (kind !== 'totp' && kind !== 'hotp') throw new Error('Unsupported OTP type.');
    const p = url.searchParams;
    const issuer = p.get('issuer') || '';
    const steam = (p.get('encoder') || '').toLowerCase() === 'steam' || (kind === 'totp' && /^steam$/i.test(issuer));
    const cfg = {
      type: steam ? 'steam' : kind,
      secret: (p.get('secret') || '').replace(/\s/g, ''),
      digits: steam ? 5 : parseInt(p.get('digits') || '6', 10),
      period: parseInt(p.get('period') || '30', 10),
      counter: parseInt(p.get('counter') || '0', 10),
      algorithm: normAlgo(p.get('algorithm')),
      issuer,
      label: decodeURIComponent(url.pathname.replace(/^\//, '')),
    };
    return validate(cfg);
  }
  return validate({ type: 'totp', secret: t.replace(/\s/g, ''), digits: 6, period: 30, counter: 0, algorithm: 'SHA1', issuer: '', label: '' });
}

export function toOtpUri(cfg, label = 'MXPass') {
  const kind = cfg.type === 'hotp' ? 'hotp' : 'totp';
  const p = new URLSearchParams({ secret: cfg.secret.toUpperCase().replace(/[\s=]/g, '') });
  if (cfg.type === 'steam') {
    p.set('issuer', cfg.issuer || 'Steam');
    p.set('encoder', 'steam');
  } else {
    if (cfg.issuer) p.set('issuer', cfg.issuer);
    p.set('algorithm', cfg.algorithm || 'SHA1');
    p.set('digits', String(cfg.digits || 6));
    if (kind === 'totp') p.set('period', String(cfg.period || 30));
    else p.set('counter', String(cfg.counter || 0));
  }
  return `otpauth://${kind}/${encodeURIComponent(cfg.label || label)}?${p.toString()}`;
}

/** Read OTP config from an entry, whatever app wrote it. */
export function entryOtp(entry) {
  try {
    const uri = getField(entry, 'otp');
    if (uri) return { ...parseOtp(uri), source: 'otp' };
    const tb32 = getField(entry, 'TimeOtp-Secret-Base32');
    if (tb32) {
      return validate({
        type: 'totp', secret: tb32, source: 'keepass2',
        digits: parseInt(getField(entry, 'TimeOtp-Length') || '6', 10),
        period: parseInt(getField(entry, 'TimeOtp-Period') || '30', 10),
        counter: 0, algorithm: normAlgo(getField(entry, 'TimeOtp-Algorithm')), issuer: '', label: '',
      });
    }
    const hb32 = getField(entry, 'HmacOtp-Secret-Base32');
    if (hb32) {
      return validate({
        type: 'hotp', secret: hb32, source: 'keepass2', digits: 6, period: 30,
        counter: parseInt(getField(entry, 'HmacOtp-Counter') || '0', 10), algorithm: 'SHA1', issuer: '', label: '',
      });
    }
    const seed = getField(entry, 'TOTP Seed');
    if (seed) {
      const [period = '30', digits = '6'] = (getField(entry, 'TOTP Settings') || '30;6').split(';');
      const steam = /^s$/i.test(digits);
      return validate({ type: steam ? 'steam' : 'totp', secret: seed, source: 'keeotp', digits: steam ? 5 : parseInt(digits, 10) || 6, period: parseInt(period, 10) || 30, counter: 0, algorithm: 'SHA1', issuer: '', label: '' });
    }
  } catch {
    return null;
  }
  return null;
}

async function hmacTruncate(cfg, counter) {
  const key = base32Decode(cfg.secret);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: ALGOS[cfg.algorithm || 'SHA1'] }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg));
  const off = mac[mac.length - 1] & 0x0f;
  return ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
}

/** Current code. HOTP uses the stored counter (call nextHotp to advance it). */
export async function otpCode(cfg, timeMs = Date.now()) {
  if (cfg.type === 'hotp') {
    const bin = await hmacTruncate(cfg, cfg.counter);
    return String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
  }
  const counter = Math.floor(timeMs / 1000 / cfg.period);
  let bin = await hmacTruncate(cfg, counter);
  if (cfg.type === 'steam') {
    let s = '';
    for (let i = 0; i < 5; i++) { s += STEAM_CHARS[bin % STEAM_CHARS.length]; bin = Math.floor(bin / STEAM_CHARS.length); }
    return s;
  }
  return String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
}

export function secondsLeft(cfg, timeMs = Date.now()) {
  return cfg.period - (Math.floor(timeMs / 1000) % cfg.period);
}

/** Advance the HOTP counter stored in the entry. Returns the new config. */
export function nextHotp(entry) {
  const cfg = entryOtp(entry);
  if (!cfg || cfg.type !== 'hotp') return cfg;
  cfg.counter += 1;
  if (cfg.source === 'keepass2') setField(entry, 'HmacOtp-Counter', String(cfg.counter), false);
  else setField(entry, 'otp', toOtpUri(cfg, getField(entry, 'Title') || 'MXPass'), true);
  return cfg;
}

export function formatCode(code) {
  if (/^\d{6}$/.test(code)) return code.replace(/(\d{3})(\d{3})/, '$1 $2');
  if (/^\d{8}$/.test(code)) return code.replace(/(\d{4})(\d{4})/, '$1 $2');
  return code;
}

export function randomSecret(bytes = 20) {
  return base32Encode(crypto.getRandomValues(new Uint8Array(bytes)));
}
