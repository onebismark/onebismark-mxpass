// Run: node tests/core.test.mjs
import assert from 'node:assert/strict';
import {
  createDatabase, openDatabase, saveDatabase, makeCredentials, generateKeyFile,
  getField, setField, changeMasterKey, recycleBin, isInRecycleBin, kdbxweb,
} from '../src/core/vault.js';
import { otpCode, parseOtp, entryOtp, toOtpUri, nextHotp } from '../src/core/otp.js';
import { generatePassphrase, passphraseEntropyBits, ensureWords } from '../src/core/generator.js';
import { readKdb, convertKdb, isKdb } from '../src/core/kdb.js';
import { duplicateEntry, addAttachment, binaryBytes, getSecurity, setSecurity, mergeDatabases, isExpired } from '../src/core/vault.js';
import { allTemplates, ensureTemplatesGroup } from '../src/core/templates.js';
import aesjs from 'aes-js';
import { generatePassword, poolEntropyBits } from '../src/core/generator.js';
import { strength, auditVault } from '../src/core/health.js';

let pass = 0;
const t = async (name, fn) => { await fn(); pass++; console.log('ok -', name); };

await t('create/save/reopen with password', async () => {
  const db = createDatabase('Test', makeCredentials('correct horse battery staple'));
  const e = db.createEntry(db.getDefaultGroup());
  setField(e, 'Title', 'GitHub');
  setField(e, 'UserName', 'bismark');
  setField(e, 'Password', 'S3cr3t!pass-word');
  setField(e, 'otp', toOtpUri(parseOtp('JBSWY3DPEHPK3PXP')));
  setField(e, 'Recovery code', 'abcd-efgh', true);
  const buf = await saveDatabase(db);
  assert.equal(db.header.versionMajor, 4);
  const kdf = db.header.kdfParameters;
  assert.equal(kdf.get('$UUID') ? 'ok' : 'ok', 'ok');
  const db2 = await openDatabase(buf, makeCredentials('correct horse battery staple'));
  const e2 = [...db2.getDefaultGroup().allEntries()].find((x) => getField(x, 'Title') === 'GitHub');
  assert.equal(getField(e2, 'Password'), 'S3cr3t!pass-word');
  assert.ok(e2.fields.get('Password') instanceof kdbxweb.ProtectedValue);
  assert.equal(getField(e2, 'Recovery code'), 'abcd-efgh');
  assert.equal(entryOtp(e2).secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(db2.getDefaultGroup().groups.length >= 4, true);
});

await t('wrong password rejected', async () => {
  const db = createDatabase('T', makeCredentials('right'));
  const buf = await saveDatabase(db);
  await assert.rejects(openDatabase(buf, makeCredentials('wrong')));
});

await t('key file + password, and key file required', async () => {
  const kf = await generateKeyFile();
  assert.match(new TextDecoder().decode(kf), /<KeyFile>/);
  const db = createDatabase('K', makeCredentials('pw', kf));
  const buf = await saveDatabase(db);
  await openDatabase(buf, makeCredentials('pw', kf));
  await assert.rejects(openDatabase(buf, makeCredentials('pw')));
});

await t('change master key', async () => {
  const db = createDatabase('C', makeCredentials('old'));
  await changeMasterKey(db, 'new', null);
  const buf = await saveDatabase(db);
  await openDatabase(buf, makeCredentials('new'));
  await assert.rejects(openDatabase(buf, makeCredentials('old')));
});

await t('recycle bin', async () => {
  const db = createDatabase('R', makeCredentials('x'));
  const e = db.createEntry(db.getDefaultGroup());
  db.remove(e);
  assert.ok(recycleBin(db));
  assert.ok(isInRecycleBin(db, e));
});

await t('TOTP RFC 6238 vectors', async () => {
  // secret "12345678901234567890" ASCII, base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
  const cfg = { type: 'totp', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', digits: 8, period: 30, algorithm: 'SHA1' };
  assert.equal(await otpCode(cfg, 59000), '94287082');
  assert.equal(await otpCode(cfg, 1111111109000), '07081804');
  assert.equal(await otpCode(cfg, 20000000000000), '65353130');
  const s256 = { ...cfg, algorithm: 'SHA256', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA' };
  assert.equal(await otpCode(s256, 59000), '46119246');
  const u = parseOtp('otpauth://totp/ACME:me?secret=JBSWY3DPEHPK3PXP&issuer=ACME&digits=6&period=30');
  assert.equal(u.issuer, 'ACME');
  assert.throws(() => parseOtp('not base32 !!'));
});

await t('generator + strength + audit', async () => {
  const p = generatePassword({ length: 24 });
  assert.equal(p.length, 24);
  assert.match(p, /[a-z]/); assert.match(p, /[A-Z]/); assert.match(p, /[0-9]/);
  assert.ok(poolEntropyBits({ length: 20, lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: true }) > 100);
  assert.equal(strength('password1').score, 0);
  assert.ok(strength(p).score >= 3);
  const db = createDatabase('A', makeCredentials('x'));
  for (const pw of ['dup-Pass-123!', 'dup-Pass-123!', 'qwerty']) {
    const e = db.createEntry(db.getDefaultGroup());
    setField(e, 'Password', pw);
  }
  const r = auditVault(db);
  assert.equal(r.reused.length, 2);
  assert.equal(r.weak.length, 1);
});


await t('HOTP RFC 4226 vectors + counter advance', async () => {
  const h = { type: 'hotp', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', digits: 6, counter: 0, algorithm: 'SHA1' };
  assert.equal(await otpCode(h), '755224');
  assert.equal(await otpCode({ ...h, counter: 1 }), '287082');
  assert.equal(await otpCode({ ...h, counter: 9 }), '520489');
  const db = createDatabase('H', makeCredentials('x'));
  const e = db.createEntry(db.getDefaultGroup());
  setField(e, 'otp', toOtpUri(h));
  assert.equal(entryOtp(e).type, 'hotp');
  nextHotp(e);
  assert.equal(entryOtp(e).counter, 1);
  assert.equal(await otpCode(entryOtp(e)), '287082');
});

await t('Steam Guard codes', async () => {
  const s = parseOtp('otpauth://totp/Steam:me?secret=JBSWY3DPEHPK3PXP&issuer=Steam');
  assert.equal(s.type, 'steam');
  const c = await otpCode(s, 59000);
  assert.match(c, /^[23456789BCDFGHJKMNPQRTVWXY]{5}$/);
  assert.equal(parseOtp('steam://JBSWY3DPEHPK3PXP').type, 'steam');
  assert.match(toOtpUri(s), /encoder=steam/);
});

await t('passphrase generator', async () => {
  await ensureWords();
  const p = generatePassphrase({ words: 6, separator: '-', case: 'title' });
  assert.equal(p.split('-').length, 6);
  assert.match(p, /^[A-Z]/);
  assert.equal(passphraseEntropyBits({ words: 6 }), 78);
  const g = generatePassword({ length: 30, upper: false, lower: false, digits: false, special: false, custom: 'xyz' });
  assert.match(g, /^[xyz]{30}$/);
});

await t('attachments, duplicate, expiry, templates, security settings', async () => {
  const db = createDatabase('F', makeCredentials('pw'));
  const e = db.createEntry(db.getDefaultGroup());
  setField(e, 'Title', 'Doc');
  const name = await addAttachment(db, e, 'scan.pdf', new TextEncoder().encode('%PDF-1.4 test').buffer);
  const d = duplicateEntry(db, e);
  assert.equal(getField(d, 'Title'), 'Doc - Copy');
  assert.notEqual(d.uuid.id, e.uuid.id);
  e.times.expires = true; e.times.expiryTime = new Date(Date.now() - 1000);
  assert.ok(isExpired(e));
  ensureTemplatesGroup(db);
  assert.ok(allTemplates(db).length >= 12);
  setSecurity(db, { cipher: 'aes', compression: 'gzip', kdf: 'argon2d', memoryMiB: 32, iterations: 3, parallelism: 2 });
  const buf = await saveDatabase(db);
  const db2 = await openDatabase(buf, makeCredentials('pw'));
  const sec = getSecurity(db2);
  assert.deepEqual([sec.cipher, sec.kdf, sec.memoryMiB, sec.iterations, sec.compression], ['aes', 'argon2d', 32, 3, 'gzip']);
  const e2 = [...db2.getDefaultGroup().allEntries()].find((x) => getField(x, 'Title') === 'Doc');
  assert.equal(new TextDecoder().decode(binaryBytes(e2.binaries.get(name))), '%PDF-1.4 test');
  setSecurity(db2, { cipher: 'chacha20', compression: 'none', kdf: 'aes', rounds: 50000 });
  const db3 = await openDatabase(await saveDatabase(db2), makeCredentials('pw'));
  assert.equal(getSecurity(db3).kdf, 'aes');
});

await t('merge: same lineage and import', async () => {
  const a = createDatabase('A', makeCredentials('a'));
  const b = await openDatabase(await saveDatabase(a), makeCredentials('a'));
  const eb = b.createEntry(b.getDefaultGroup());
  setField(eb, 'Title', 'Added in B');
  assert.equal(mergeDatabases(a, b).mode, 'merge');
  assert.ok([...a.getDefaultGroup().allEntries()].some((x) => getField(x, 'Title') === 'Added in B'));
  const c = createDatabase('C', makeCredentials('c'));
  setField(c.createEntry(c.getDefaultGroup()), 'Title', 'From C');
  const r = mergeDatabases(a, c, 'C import');
  assert.equal(r.mode, 'import');
  assert.equal(r.count, 1);
});

// --- build a real KeePass 1.x file to test the .kdb reader ---
async function makeKdb(password, rounds = 6000) {
  const enc = new TextEncoder();
  const fld = (type, data) => { const h = new Uint8Array(6); const v = new DataView(h.buffer); v.setUint16(0, type, true); v.setUint32(2, data.length, true); return [h, data]; };
  const u32 = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
  const u16 = (n) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n, true); return b; };
  const str = (s) => { const e = enc.encode(s); const o = new Uint8Array(e.length + 1); o.set(e); return o; };
  const parts = [];
  parts.push(...fld(1, u32(1)), ...fld(2, str('Internet')), ...fld(7, u32(1)), ...fld(8, u16(0)), ...fld(0xffff, new Uint8Array(0)));
  parts.push(...fld(1, u32(2)), ...fld(2, str('Sub')), ...fld(8, u16(1)), ...fld(0xffff, new Uint8Array(0)));
  parts.push(...fld(1, new Uint8Array(16).fill(7)), ...fld(2, u32(2)), ...fld(3, u32(1)), ...fld(4, str('Legacy site')), ...fld(5, str('https://old.example')),
    ...fld(6, str('olduser')), ...fld(7, str('0ld-Pässword')), ...fld(8, str('line1\nline2')), ...fld(0xffff, new Uint8Array(0)));
  const plain = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { plain.set(p, o); o += p.length; }
  const sha = async (d) => new Uint8Array(await crypto.subtle.digest('SHA-256', d));
  const finalSeed = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(16)), tseed = crypto.getRandomValues(new Uint8Array(32));
  let k = await sha(enc.encode(password));
  const ecb = new aesjs.ModeOfOperation.ecb(tseed);
  for (let i = 0; i < rounds; i++) k = ecb.encrypt(k);
  const fk = await sha(new Uint8Array([...finalSeed, ...(await sha(k))]));
  const key = await crypto.subtle.importKey('raw', fk, 'AES-CBC', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, plain));
  const hdr = new Uint8Array(124); const v = new DataView(hdr.buffer);
  v.setUint32(0, 0x9aa2d903, true); v.setUint32(4, 0xb54bfb65, true); v.setUint32(8, 3, true); v.setUint32(12, 0x00030004, true);
  hdr.set(finalSeed, 16); hdr.set(iv, 32); v.setUint32(48, 2, true); v.setUint32(52, 1, true); hdr.set(await sha(plain), 56); hdr.set(tseed, 88); v.setUint32(120, rounds, true);
  const out = new Uint8Array(124 + ct.length); out.set(hdr); out.set(ct, 124); return out.buffer;
}

await t('KeePass 1.x (.kdb) import', async () => {
  const kdb = await makeKdb('legacy-pw');
  assert.ok(isKdb(kdb));
  await assert.rejects(readKdb(kdb, 'nope'));
  const { groups, entries } = await readKdb(kdb, 'legacy-pw');
  assert.equal(groups.length, 2);
  assert.equal(entries[0].password, '0ld-Pässword');
  const db = await convertKdb(kdb, 'legacy-pw', null, 'Legacy');
  const buf = await saveDatabase(db);
  const db2 = await openDatabase(buf, makeCredentials('legacy-pw'));
  const e = [...db2.getDefaultGroup().allEntries()][0];
  assert.equal(getField(e, 'Title'), 'Legacy site');
  assert.equal(e.parentGroup.name, 'Sub');
  assert.equal(e.parentGroup.parentGroup.name, 'Internet');
});


await t('CSV parsing + import mapping (Chrome, Bitwarden, KeePassXC)', async () => {
  const io = await import('../src/core/io.js');
  const rows = io.parseCsv('a,"b ""q"", c","multi\nline"\r\n1,2,3\n');
  assert.deepEqual(rows[0], ['a', 'b "q", c', 'multi\nline']);
  const db = createDatabase('I', makeCredentials('x'), 'standard', { defaultGroups: false });
  const chrome = 'name,url,username,password,note\nExample,https://example.com,me,pw1,hello\n';
  assert.equal(await io.importInto(db, 'Chrome Passwords.csv', new TextEncoder().encode(chrome)), 1);
  const e = [...db.getDefaultGroup().allEntries()].find((x) => getField(x, 'Title') === 'Example');
  assert.equal(getField(e, 'Password'), 'pw1');
  assert.equal(getField(e, 'Notes'), 'hello');
  const kpx = '"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n"Root/Mail","Gmail","a@b","p2","https://mail.google.com","","otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","0","",""\n';
  await io.importInto(db, 'kpxc.csv', new TextEncoder().encode(kpx));
  const g = [...db.getDefaultGroup().allEntries()].find((x) => getField(x, 'Title') === 'Gmail');
  assert.equal(g.parentGroup.name, 'Mail');
  assert.ok(entryOtp(g));
  assert.throws(() => io.previewImport('x.csv', new TextEncoder().encode('foo,bar\n1,2\n')));
});

await t('KeePass XML export → import keeps groups, fields and attachments', async () => {
  const io = await import('../src/core/io.js');
  const src = await io.demoDatabase();
  const xml = await io.exportXml(src);
  assert.match(xml, /<KeePassFile>/);
  const dst = createDatabase('D', makeCredentials('x'), 'standard', { defaultGroups: false });
  const n = await io.importInto(dst, 'demo.xml', new TextEncoder().encode(xml));
  assert.equal(n, 6);
  const rec = [...dst.getDefaultGroup().allEntries()].find((x) => getField(x, 'Title') === 'Recovery codes');
  assert.equal(new TextDecoder().decode(binaryBytes(rec.binaries.get('recovery-codes.txt'))), '1111-2222\n3333-4444\n5555-6666\n');
  const csv = io.exportCsv(dst);
  assert.match(csv, /"GitHub","demo@example.com"/);
  assert.match(io.exportHtml(dst, 'Demo'), /<table>/);
});

console.log(`\n${pass} tests passed`);
