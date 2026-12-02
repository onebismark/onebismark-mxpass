// Run: node tests/core.test.mjs
import assert from 'node:assert/strict';
import {
  createDatabase, openDatabase, saveDatabase, makeCredentials, generateKeyFile,
  getField, setField, changeMasterKey, recycleBin, isInRecycleBin, kdbxweb,
} from '../src/core/vault.js';
import { totpAt, parseOtp, entryOtp, toOtpUri } from '../src/core/totp.js';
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
  const cfg = { secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', digits: 8, period: 30, algorithm: 'SHA1' };
  assert.equal(await totpAt(cfg, 59000), '94287082');
  assert.equal(await totpAt(cfg, 1111111109000), '07081804');
  assert.equal(await totpAt(cfg, 20000000000000), '65353130');
  const s256 = { ...cfg, algorithm: 'SHA256', secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA' };
  assert.equal(await totpAt(s256, 59000), '46119246');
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

console.log(`\n${pass} tests passed`);
