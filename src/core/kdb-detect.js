// Tiny KeePass 1.x (.kdb) signature check, kept separate so the reader loads only when needed.
export function isKdb(buf) {
  if (!buf || buf.byteLength < 124) return false;
  const v = new DataView(buf);
  return v.getUint32(0, true) === 0x9aa2d903 && v.getUint32(4, true) === 0xb54bfb65;
}
/** KeePass 2.x (.kdbx, any version) by its signature, whatever the file is called. */
export function isKdbx(buf) {
  if (!buf || buf.byteLength < 12) return false;
  const v = new DataView(buf);
  return v.getUint32(0, true) === 0x9aa2d903 && (v.getUint32(4, true) === 0xb54bfb67 || v.getUint32(4, true) === 0xb54bfb66);
}
/** What a picked file really is: 'kdbx' | 'kdb' | 'xml' | 'csv' | 'json' | 'zip' | null. Phones often lose or change
 *  file names (no extension, ".bin", "document:123"), so the contents decide. */
export function sniffFile(name, buf) {
  if (isKdbx(buf)) return 'kdbx';
  if (isKdb(buf)) return 'kdb';
  const head = new TextDecoder().decode(new Uint8Array(buf, 0, Math.min(buf.byteLength, 512))).replace(/^\uFEFF/, '').trimStart();
  if (/^<\?xml|^<KeePassFile/i.test(head) && /<KeePassFile/i.test(head + new TextDecoder().decode(new Uint8Array(buf, 0, Math.min(buf.byteLength, 4096))))) return 'xml';
  const b = new Uint8Array(buf, 0, Math.min(buf.byteLength, 4));
  if (b.length === 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) return 'zip'; // 1Password .1pux
  if (/^[[{]/.test(head) && /"(items|encrypted|folders)"\s*:/.test(head + new TextDecoder().decode(new Uint8Array(buf, 0, Math.min(buf.byteLength, 4096))))) return 'json'; // Bitwarden
  if (/\.csv$/i.test(name || '') || /^[^\n]*,[^\n]*\n/.test(head) && /(password|username|login|url|title|name)/i.test(head.split('\n')[0])) return 'csv';
  return null;
}
export async function convertKdb(...args) {
  const m = await import('./kdb.js');
  return m.convertKdb(...args);
}
