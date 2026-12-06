// YubiKey HMAC-SHA1 challenge-response over HID feature reports (the YubiKey "OTP" interface),
// the same way KeePassXC and KeeWeb use it, so a vault set up with a YubiKey in one opens in the others.
// The KeePass format mixes the 20-byte response into the master key (kdbxweb handles that);
// the challenge is the database's KDF seed, padded to 64 bytes like KeePassXC does.
// This module only speaks the protocol; the desktop apps supply the USB transport:
//   transport = { send(report: Uint8Array(8)): Promise<void>, get(): Promise<Uint8Array(8)> }

export const SLOT_CMD = { 1: 0x30, 2: 0x38 }; // SLOT_CHAL_HMAC1 / SLOT_CHAL_HMAC2
const SLOT_WRITE_FLAG = 0x80;
const RESP_PENDING_FLAG = 0x40;
const RESP_TIMEOUT_WAIT_FLAG = 0x20; // waiting for a touch
const DUMMY_REPORT_WRITE = 0x8f;
const CRC_OK_RESIDUAL = 0xf0b8;

export function crc16(buf) {
  let crc = 0xffff;
  for (const b of buf) {
    crc ^= b & 0xff;
    for (let i = 0; i < 8; i++) crc = crc & 1 ? (crc >>> 1) ^ 0x8408 : crc >>> 1;
  }
  return crc;
}

/** KeePassXC pads the challenge to 64 bytes with the pad length as the pad byte (PKCS#7 style). */
export function padChallenge(challenge) {
  const c = new Uint8Array(challenge);
  if (c.length >= 64) return c.slice(0, 64);
  const out = new Uint8Array(64).fill(64 - c.length);
  out.set(c);
  return out;
}

/** The 70-byte frame cut into 8-byte feature reports (all-zero middle parts are skipped, like ykpers). */
export function frameReports(cmd, payload) {
  const frame = new Uint8Array(70);
  frame.set(payload.subarray(0, 64));
  frame[64] = cmd;
  const crc = crc16(frame.subarray(0, 64));
  frame[65] = crc & 0xff;
  frame[66] = crc >> 8;
  const reports = [];
  for (let seq = 0, p = 0; p < 70; seq++, p += 7) {
    const part = frame.subarray(p, p + 7);
    const last = p + 7 >= 70;
    if (seq > 0 && !last && part.every((b) => b === 0)) continue;
    const r = new Uint8Array(8);
    r.set(part);
    r[7] = seq | SLOT_WRITE_FLAG;
    reports.push(r);
  }
  return reports;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitStatus(t, mask, wantSet, { timeoutMs, onTouch }) {
  const end = Date.now() + timeoutMs;
  let touched = false;
  for (let i = 0; ; i++) {
    const r = await t.get();
    const s = r[7];
    if (wantSet ? (s & mask) === mask : (s & mask) === 0) return r;
    if (s & RESP_TIMEOUT_WAIT_FLAG && !touched) { touched = true; onTouch?.(); }
    if (Date.now() > end) throw Object.assign(new Error(touched ? 'No touch: touch the YubiKey when it blinks.' : 'The YubiKey didn\'t respond.'), { code: 'timeout' });
    await sleep(i < 20 ? 2 : 15);
  }
}

/**
 * HMAC-SHA1 challenge-response. Returns the 20-byte response.
 * @param t        transport
 * @param slot     1 or 2
 * @param challenge raw challenge (padded to 64 bytes here)
 * @param opts     { onTouch() — called once if the key waits for a touch, timeoutMs }
 */
export async function challengeResponse(t, slot, challenge, { onTouch, timeoutMs = 20000 } = {}) {
  const cmd = SLOT_CMD[slot];
  if (!cmd) throw new Error('YubiKey slot must be 1 or 2');
  try {
    for (const r of frameReports(cmd, padChallenge(challenge))) {
      await waitStatus(t, SLOT_WRITE_FLAG, false, { timeoutMs: 2000 });
      await t.send(r);
    }
    const first = await waitStatus(t, RESP_PENDING_FLAG, true, { timeoutMs, onTouch });
    const data = [...first.subarray(0, 7)];
    for (let n = 0; n < 8; n++) {
      const r = await t.get();
      if (!(r[7] & RESP_PENDING_FLAG)) throw new Error('The YubiKey stopped responding.');
      if ((r[7] & 31) === 0) break;
      data.push(...r.subarray(0, 7));
    }
    const resp = new Uint8Array(data.slice(0, 22));
    if (resp.length < 22 || crc16(resp) !== CRC_OK_RESIDUAL) {
      throw new Error(`No response from slot ${slot}. Is it set up for HMAC-SHA1 challenge-response?`);
    }
    return resp.slice(0, 20);
  } finally {
    // reset the key's read mode
    const r = new Uint8Array(8);
    r[7] = DUMMY_REPORT_WRITE;
    await t.send(r).catch(() => {});
  }
}

/**
 * A software YubiKey for tests: speaks the same feature-report protocol, HMAC-SHA1 in "variable
 * length" mode (trailing bytes equal to the last byte are ignored, as the real key does).
 */
export function simulatedKey(secret, { requireTouch = false, slot = 2 } = {}) {
  let status = 0, inbuf = [], out = [], outSeq = 0, waiting = false, touchedAt = 0;
  const hmac = async (msg) => {
    const k = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, msg));
  };
  return {
    touch() { touchedAt = Date.now(); },
    async send(r) {
      if (r[7] === DUMMY_REPORT_WRITE) { status = 0; out = []; outSeq = 0; return; }
      if (!(r[7] & SLOT_WRITE_FLAG)) return;
      const seq = r[7] & 0x1f;
      if (seq === 0) inbuf = new Array(70).fill(0);
      for (let i = 0; i < 7 && seq * 7 + i < 70; i++) inbuf[seq * 7 + i] = r[i];
      if (seq * 7 + 7 >= 70) {
        const frame = new Uint8Array(inbuf);
        const cmd = frame[64];
        if (cmd !== SLOT_CMD[slot]) { status = 0; return; } // slot not configured: no response
        let len = 64;
        const lastByte = frame[63];
        while (len > 0 && frame[len - 1] === lastByte) len--; // variable-length mode
        const resp = await hmac(frame.subarray(0, len));
        const body = new Uint8Array(22);
        body.set(resp);
        const crc = ~crc16(resp) & 0xffff;
        body[20] = crc & 0xff; body[21] = crc >> 8;
        out = [];
        for (let p = 0; p < 28; p += 7) { const chunk = new Uint8Array(8); chunk.set(body.subarray(p, p + 7)); out.push(chunk); }
        outSeq = 0;
        waiting = requireTouch;
        touchedAt = 0;
      }
    },
    async get() {
      const r = new Uint8Array(8);
      if (waiting) {
        if (touchedAt) waiting = false;
        else { r[7] = RESP_TIMEOUT_WAIT_FLAG; return r; }
      }
      if (out.length && outSeq < out.length) {
        r.set(out[outSeq].subarray(0, 7));
        r[7] = RESP_PENDING_FLAG | outSeq;
        outSeq++;
        return r;
      }
      if (out.length) { r[7] = RESP_PENDING_FLAG; return r; } // seq 0 again = done
      r[7] = status;
      return r;
    },
  };
}
