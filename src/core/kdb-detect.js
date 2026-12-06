// Tiny KeePass 1.x (.kdb) signature check, kept separate so the reader loads only when needed.
export function isKdb(buf) {
  if (!buf || buf.byteLength < 124) return false;
  const v = new DataView(buf);
  return v.getUint32(0, true) === 0x9aa2d903 && v.getUint32(4, true) === 0xb54bfb65;
}
export async function convertKdb(...args) {
  const m = await import('./kdb.js');
  return m.convertKdb(...args);
}
