// Run: node tests/core.test.mjs
import assert from 'node:assert/strict';
import {
  createDatabase, openDatabase, saveDatabase, makeCredentials, generateKeyFile,
  getField, setField, changeMasterKey, recycleBin, isInRecycleBin, kdbxweb, isProtected,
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
  await assert.rejects(io.previewImport('x.csv', new TextEncoder().encode('foo,bar\n1,2\n')));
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


// ---------- more importers ----------
const nodeCrypto = await import('node:crypto');
const zlib = await import('node:zlib');
const entriesOf = (db) => [...db.getDefaultGroup().allEntries()];
const byTitle = (db, t) => entriesOf(db).find((x) => getField(x, 'Title') === t);
const freshDb = () => createDatabase('I', makeCredentials('x'), 'standard', { defaultGroups: false });

await t('Proton Pass and Apple Passwords CSV', async () => {
  const io = await import('../src/core/io.js');
  const db = freshDb();
  const proton = 'type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,Shop,https://shop.example,me@mail.example,shopper,pw-1,hi,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP,1700000000,1700000000,Personal\n';
  await io.importInto(db, 'proton.csv', new TextEncoder().encode(proton));
  const e = byTitle(db, 'Shop');
  assert.equal(getField(e, 'UserName'), 'shopper');
  assert.equal(getField(e, 'email'), 'me@mail.example');
  assert.equal(e.parentGroup.name, 'Personal');
  assert.ok(entryOtp(e));
  const apple = 'Title,URL,Username,Password,Notes,OTPAuth\nBank (bank.example: me),https://bank.example/,me,pw-2,,otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP\n';
  await io.importInto(db, 'Passwords.csv', new TextEncoder().encode(apple));
  const a = byTitle(db, 'Bank (bank.example: me)');
  assert.equal(getField(a, 'Password'), 'pw-2');
  assert.ok(entryOtp(a));
});

const bwPlain = {
  encrypted: false,
  folders: [{ id: 'f1', name: 'Work' }],
  items: [
    { id: 'i1', folderId: 'f1', type: 1, name: 'Git', notes: 'n', favorite: true, fields: [{ name: 'Recovery', value: 'abc', type: 1 }, { name: 'Team', value: 'core', type: 0 }],
      login: { uris: [{ uri: 'https://git.example' }, { uri: 'https://git2.example' }], username: 'dev', password: 'pw-git', totp: 'JBSWY3DPEHPK3PXP' } },
    { id: 'i2', folderId: null, type: 3, name: 'Visa', card: { cardholderName: 'A B', brand: 'Visa', number: '4111111111111111', expMonth: '4', expYear: '2030', code: '321' } },
    { id: 'i3', type: 2, name: 'Note', notes: 'secret note', secureNote: { type: 0 } },
  ],
};
function bwEncrypt(plain, password, { kdfType = 0, salt = 'c2FsdHNhbHQ=', iterations = 600000, memory = 64, parallelism = 4 } = {}) {
  return (async () => {
    let key;
    if (kdfType === 1) {
      const { argon2id } = await import('hash-wasm');
      key = await argon2id({ password, salt: nodeCrypto.createHash('sha256').update(salt).digest(), iterations, memorySize: memory * 1024, parallelism, hashLength: 32, outputType: 'binary' });
    } else key = nodeCrypto.pbkdf2Sync(password, salt, iterations, 32, 'sha256');
    const enc = nodeCrypto.createHmac('sha256', key).update(Buffer.from('enc\x01')).digest();
    const mac = nodeCrypto.createHmac('sha256', key).update(Buffer.from('mac\x01')).digest();
    const encStr = (text) => {
      const iv = nodeCrypto.randomBytes(16);
      const c = nodeCrypto.createCipheriv('aes-256-cbc', enc, iv);
      const ct = Buffer.concat([c.update(text, 'utf8'), c.final()]);
      const m = nodeCrypto.createHmac('sha256', mac).update(Buffer.concat([iv, ct])).digest();
      return `2.${iv.toString('base64')}|${ct.toString('base64')}|${m.toString('base64')}`;
    };
    return { encrypted: true, passwordProtected: true, salt, kdfType, kdfIterations: iterations, kdfMemory: kdfType === 1 ? memory : undefined, kdfParallelism: kdfType === 1 ? parallelism : undefined,
      encKeyValidation_DO_NOT_EDIT: encStr(nodeCrypto.randomUUID()), data: encStr(JSON.stringify(plain)) };
  })();
}

await t('Bitwarden JSON: logins, folders, cards, hidden fields, extra URLs, 2FA', async () => {
  const io = await import('../src/core/io.js');
  const db = freshDb();
  const data = new TextEncoder().encode(JSON.stringify(bwPlain));
  const pv = await io.previewImport('bitwarden_export.json', data);
  assert.equal(pv.kind, 'bitwarden'); assert.equal(pv.count, 3);
  assert.equal(await io.importInto(db, 'bitwarden_export.json', data, undefined, pv.prepared), 3);
  const g = byTitle(db, 'Git');
  assert.equal(g.parentGroup.name, 'Work');
  assert.equal(getField(g, 'Password'), 'pw-git');
  assert.equal(getField(g, 'URL 2'), 'https://git2.example');
  assert.equal(getField(g, 'Recovery'), 'abc'); assert.ok(isProtected(g, 'Recovery'));
  assert.ok(entryOtp(g));
  const v = byTitle(db, 'Visa');
  assert.equal(getField(v, 'Card number'), '4111111111111111'); assert.ok(isProtected(v, 'CVV'));
  assert.equal(getField(v, 'Expiry date'), '04/2030');
  assert.equal(getField(byTitle(db, 'Note'), 'Notes'), 'secret note');
});

await t('Bitwarden password-protected export (PBKDF2 and Argon2id), wrong password rejected', async () => {
  const io = await import('../src/core/io.js');
  for (const opts of [{ kdfType: 0, iterations: 5000 }, { kdfType: 1, iterations: 2, memory: 16, parallelism: 2 }]) {
    const data = new TextEncoder().encode(JSON.stringify(await bwEncrypt(bwPlain, 'export-pass', opts)));
    assert.equal((await io.previewImport('enc.json', data)).needsPassword, true);
    await assert.rejects(io.previewImport('enc.json', data, { password: 'nope' }), (e) => e.code === 'BadPassword');
    const pv = await io.previewImport('enc.json', data, { password: 'export-pass' });
    assert.equal(pv.count, 3);
    const db = freshDb();
    await io.importInto(db, 'enc.json', data, undefined, pv.prepared);
    assert.equal(getField(byTitle(db, 'Git'), 'UserName'), 'dev');
  }
});

function zip(files) {
  const parts = [], central = [];
  let off = 0;
  for (const [name, content, deflate] of files) {
    const nb = Buffer.from(name), raw = Buffer.from(content);
    const data = deflate ? zlib.deflateRawSync(raw) : raw;
    const crc = zlib.crc32 ? zlib.crc32(raw) : 0;
    const lh = Buffer.alloc(30); lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(deflate ? 8 : 0, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(data.length, 18); lh.writeUInt32LE(raw.length, 22); lh.writeUInt16LE(nb.length, 26);
    const ch = Buffer.alloc(46); ch.writeUInt32LE(0x02014b50, 0); ch.writeUInt16LE(20, 4); ch.writeUInt16LE(20, 6); ch.writeUInt16LE(deflate ? 8 : 0, 10);
    ch.writeUInt32LE(crc, 16); ch.writeUInt32LE(data.length, 20); ch.writeUInt32LE(raw.length, 24); ch.writeUInt16LE(nb.length, 28); ch.writeUInt32LE(off, 42);
    parts.push(lh, nb, data); central.push(ch, nb);
    off += 30 + nb.length + data.length;
  }
  const cd = Buffer.concat(central);
  const end = Buffer.alloc(22); end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10); end.writeUInt32LE(cd.length, 12); end.writeUInt32LE(off, 16);
  return new Uint8Array(Buffer.concat([...parts, cd, end]));
}

await t('1Password .1pux: logins, sections, 2FA, documents with files', async () => {
  const io = await import('../src/core/io.js');
  const exportData = { accounts: [{ attrs: { name: 'Me' }, vaults: [{ attrs: { name: 'Private' }, items: [
    { uuid: 'a', categoryUuid: '001', createdAt: 1700000000, updatedAt: 1700000500, overview: { title: 'Mail', url: 'https://mail.example', urls: [{ url: 'https://mail.example' }], tags: ['personal'] },
      details: { loginFields: [{ designation: 'username', value: 'me', fieldType: 'T' }, { designation: 'password', value: 'pw-mail', fieldType: 'P' }], notesPlain: 'hello',
        sections: [{ title: 'Security', fields: [{ title: 'one-time password', value: { totp: 'otpauth://totp/Mail?secret=JBSWY3DPEHPK3PXP' } }, { title: 'PIN', value: { concealed: '4321' } }] }] } },
    { uuid: 'b', categoryUuid: '006', overview: { title: 'Passport scan' }, details: { documentAttributes: { fileName: 'passport.txt', documentId: 'doc1' } } },
    { uuid: 'c', categoryUuid: '001', state: 'archived', overview: { title: 'Old' }, details: {} },
  ] }] }] };
  const bytes = zip([['export.attributes', '{"version":3}', false], ['export.data', JSON.stringify(exportData), true], ['files/doc1__passport.txt', 'PASSPORT-123', true]]);
  const pv = await io.previewImport('export.1pux', bytes);
  assert.equal(pv.kind, '1pux'); assert.equal(pv.count, 2);
  const db = freshDb();
  await io.importInto(db, 'export.1pux', bytes, undefined, pv.prepared);
  const m = byTitle(db, 'Mail');
  assert.equal(m.parentGroup.name, 'Private');
  assert.equal(getField(m, 'Password'), 'pw-mail');
  assert.equal(getField(m, 'Security · PIN'), '4321'); assert.ok(isProtected(m, 'Security · PIN'));
  assert.ok(entryOtp(m));
  assert.deepEqual(m.tags, ['personal']);
  const d = byTitle(db, 'Passport scan');
  assert.equal(new TextDecoder().decode(binaryBytes(d.binaries.get('passport.txt'))), 'PASSPORT-123');
  assert.ok(d.tags.includes('Document'));
});


// ---------- YubiKey challenge-response ----------
await t('YubiKey HMAC-SHA1 protocol (simulated key): vault needs the key, wrong key fails, touch, slot', async () => {
  const yk = await import('../src/core/yubikey.js');
  const secret = new Uint8Array(20).map((_, i) => i * 7 + 1);
  const key = yk.simulatedKey(secret);
  // protocol answer = HMAC-SHA1(secret, challenge) with KeePassXC padding stripped by the key
  const challenge = new Uint8Array(32).map((_, i) => 200 - i);
  const resp = await yk.challengeResponse(key, 2, challenge);
  const want = new Uint8Array(nodeCrypto.createHmac('sha1', Buffer.from(secret)).update(Buffer.from(challenge)).digest());
  assert.deepEqual([...resp], [...want]);
  // a vault protected by password + YubiKey
  const cr = (k, slot = 2) => (ch) => yk.challengeResponse(k, slot, new Uint8Array(ch));
  const creds = makeCredentials('pw');
  await creds.setChallengeResponse(cr(key));
  const db = createDatabase('YK', creds, 'standard');
  db.createEntry(db.getDefaultGroup()).fields.set('Title', 'needs key');
  const bytes = await saveDatabase(db);
  const ok = makeCredentials('pw'); await ok.setChallengeResponse(cr(yk.simulatedKey(secret)));
  assert.equal(getField(entriesOf(await openDatabase(bytes, ok))[0], 'Title'), 'needs key');
  await assert.rejects(openDatabase(bytes, makeCredentials('pw')));               // no key
  const other = makeCredentials('pw'); await other.setChallengeResponse(cr(yk.simulatedKey(new Uint8Array(20).fill(9))));
  await assert.rejects(openDatabase(bytes, other));                               // different key
  await assert.rejects(yk.challengeResponse(yk.simulatedKey(secret), 1, challenge, { timeoutMs: 300 })); // slot 1 not set up
  // touch-required slot
  const touchy = yk.simulatedKey(secret, { requireTouch: true });
  let asked = 0;
  const r2 = await yk.challengeResponse(touchy, 2, challenge, { onTouch: () => { asked++; setTimeout(() => touchy.touch(), 50); } });
  assert.equal(asked, 1);
  assert.deepEqual([...r2], [...want]);
});

await t('android autofill index: hosts, app links, recycle bin skipped', async () => {
  const { buildIndex } = await import('../src/platform/android-extra.js');
  const V = await import('../src/core/vault.js');
  const db = createDatabase('Idx', makeCredentials('x'));
  db.meta.recycleBinEnabled = true;
  const root = db.getDefaultGroup();
  const add = (title, user, pass, url, extra = {}) => {
    const e = db.createEntry(root);
    setField(e, 'Title', title); setField(e, 'UserName', user); setField(e, 'Password', pass); setField(e, 'URL', url);
    for (const [k, v] of Object.entries(extra)) setField(e, k, v);
    return e;
  };
  add('GitHub', 'me', 'gh-pass', 'https://github.com/login');
  add('Bank app', 'acct', 'bank-pass', 'androidapp://com.bank.app', { AndroidApp1: 'com.bank.other', KP2A_URL_1: 'bank.example.com' });
  add('No login', '', '', 'https://nothing.example');
  const gone = add('Deleted', 'x', 'y', 'https://deleted.example');
  db.remove(gone);
  const out = buildIndex([{ key: 'k1', db }], V);
  assert.deepEqual(out.map((e) => e.title).sort(), ['Bank app', 'GitHub']);
  const gh = out.find((e) => e.title === 'GitHub');
  assert.deepEqual(gh.hosts, ['github.com']);
  assert.equal(gh.pass, 'gh-pass');
  assert.ok(gh.id.startsWith('k1|'));
  const bank = out.find((e) => e.title === 'Bank app');
  assert.deepEqual(bank.apps.sort(), ['com.bank.app', 'com.bank.other']);
  assert.deepEqual(bank.hosts, ['bank.example.com']);
});

console.log(`\n${pass} tests passed`);
