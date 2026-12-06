// Edit a .kdbx in Node with MXPass's own engine, to play "another device" in sync tests.
import { openDatabase, saveDatabase, makeCredentials, getField } from '../../src/core/vault.js';

const ab = (b) => (b instanceof ArrayBuffer ? b : b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));

export async function addEntry(bytes, password, title, username = '') {
  const db = await openDatabase(ab(bytes), makeCredentials(password, null));
  const e = db.createEntry(db.getDefaultGroup());
  e.fields.set('Title', title);
  e.fields.set('UserName', username);
  return Buffer.from(await saveDatabase(db));
}
export async function titles(bytes, password) {
  const db = await openDatabase(ab(bytes), makeCredentials(password, null));
  return [...db.getDefaultGroup().allEntries()].map((e) => getField(e, 'Title'));
}
/** A new .kdbx (password only) with [title, username] entries. */
export async function makeVault(password, entries = []) {
  const { createDatabase } = await import('../../src/core/vault.js');
  const db = createDatabase('Test', makeCredentials(password, null), 'standard');
  for (const [title, user] of entries) { const e = db.createEntry(db.getDefaultGroup()); e.fields.set('Title', title); e.fields.set('UserName', user); }
  return Buffer.from(await saveDatabase(db));
}
