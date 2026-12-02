// RFC 6238 TOTP, computed locally with WebCrypto. Compatible with KeePassXC ("otp" field)
// and KeePass 2.x native fields (TimeOtp-*).
import { getField } from './vault.js';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Decode(input) {
  const s = input.toUpperCase().replace(/[\s=-]/g, '');
  if (!s || /[^A-Z2-7]/.test(s)) throw new Error('Secret must be Base32 (letters A–Z and digits 2–7).');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of s) {
    value = (value << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

const ALGOS = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

/** Parse an otpauth:// URI or a bare Base32 secret into a config. */
export function parseOtp(text) {
  const t = (text || '').trim();
  if (!t) return null;
  if (t.toLowerCase().startsWith('otpauth://')) {
    const url = new URL(t);
    if (url.host.toLowerCase() !== 'totp') throw new Error('Only time-based (TOTP) codes are supported.');
    const p = url.searchParams;
    const secret = p.get('secret') || '';
    const algo = (p.get('algorithm') || 'SHA1').toUpperCase().replace('-', '');
    const cfg = {
      secret,
      digits: parseInt(p.get('digits') || '6', 10),
      period: parseInt(p.get('period') || '30', 10),
      algorithm: ALGOS[algo] ? algo : 'SHA1',
      issuer: p.get('issuer') || '',
      label: decodeURIComponent(url.pathname.replace(/^\//, '')),
    };
    validate(cfg);
    return cfg;
  }
  const cfg = { secret: t, digits: 6, period: 30, algorithm: 'SHA1', issuer: '', label: '' };
  validate(cfg);
  return cfg;
}

function validate(cfg) {
  base32Decode(cfg.secret);
  if (![6, 7, 8].includes(cfg.digits)) throw new Error('Digits must be 6, 7 or 8.');
  if (!(cfg.period >= 1 && cfg.period <= 300)) throw new Error('Period must be 1–300 seconds.');
}

export function toOtpUri(cfg, label = 'MXPass') {
  const p = new URLSearchParams({
    secret: cfg.secret.toUpperCase().replace(/[\s=]/g, ''),
    period: String(cfg.period),
    digits: String(cfg.digits),
    algorithm: cfg.algorithm,
  });
  if (cfg.issuer) p.set('issuer', cfg.issuer);
  return `otpauth://totp/${encodeURIComponent(label)}?${p.toString()}`;
}

/** Read OTP config from an entry (KeePassXC or KeePass 2.x fields). */
export function entryOtp(entry) {
  try {
    const uri = getField(entry, 'otp');
    if (uri) return parseOtp(uri);
    const b32 = getField(entry, 'TimeOtp-Secret-Base32');
    if (b32) {
      const algoRaw = (getField(entry, 'TimeOtp-Algorithm') || 'HMAC-SHA-1').toUpperCase().replace(/HMAC-|-/g, '');
      return {
        secret: b32,
        digits: parseInt(getField(entry, 'TimeOtp-Length') || '6', 10),
        period: parseInt(getField(entry, 'TimeOtp-Period') || '30', 10),
        algorithm: ALGOS[algoRaw] ? algoRaw : 'SHA1',
        issuer: '', label: '',
      };
    }
  } catch {
    return null;
  }
  return null;
}

export async function totpAt(cfg, timeMs = Date.now(), secretBytes) {
  const key = secretBytes || base32Decode(cfg.secret);
  const counter = Math.floor(timeMs / 1000 / cfg.period);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: ALGOS[cfg.algorithm] }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
}

export function secondsLeft(cfg, timeMs = Date.now()) {
  return cfg.period - (Math.floor(timeMs / 1000) % cfg.period);
}
