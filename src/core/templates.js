// Entry templates (like KeePassDX's dynamic templates). Built-ins plus user templates:
// any entry inside the database's templates group (meta.entryTemplatesGroup) is offered as a template.
import { getField, isProtected, customFieldNames, isInRecycleBin } from './vault.js';

const f = (name, hidden = false, hint = '') => ({ name, hidden, hint });

export const BUILTIN_TEMPLATES = [
  { id: 'login', name: 'Login', icon: 0, fields: [] },
  { id: 'card', name: 'Debit / credit card', icon: 66, hidePassword: true, fields: [f('Card holder'), f('Card number', true), f('Expiry date', false, 'MM/YY'), f('CVV', true), f('PIN', true)] },
  { id: 'bank', name: 'Bank account', icon: 37, fields: [f('Bank name'), f('Account holder'), f('IBAN', true), f('BIC / SWIFT'), f('Account number', true), f('Sort / routing code')] },
  { id: 'wifi', name: 'Wi-Fi', icon: 12, fields: [f('SSID'), f('Security', false, 'WPA2 / WPA3')] },
  { id: 'email', name: 'Email account', icon: 19, fields: [f('Email address'), f('Incoming server (IMAP)'), f('Outgoing server (SMTP)')] },
  { id: 'id', name: 'ID card', icon: 9, hidePassword: true, fields: [f('Full name'), f('ID number', true), f('Date of birth'), f('Place of issue'), f('Issue date'), f('Expiry date')] },
  { id: 'passport', name: 'Passport', icon: 9, hidePassword: true, fields: [f('Full name'), f('Passport number', true), f('Nationality'), f('Date of birth'), f('Issue date'), f('Expiry date')] },
  { id: 'note', name: 'Secure note', icon: 7, hidePassword: true, noUser: true, fields: [] },
  { id: 'crypto', name: 'Crypto wallet', icon: 66, fields: [f('Wallet address'), f('Seed phrase', true), f('Private key', true)] },
  { id: 'license', name: 'Software license', icon: 32, hidePassword: true, fields: [f('Product'), f('License key', true), f('Licensed to'), f('Purchase date')] },
  { id: 'server', name: 'Server / SSH', icon: 3, fields: [f('Hostname'), f('Port', false, '22'), f('Private key', true)] },
  { id: 'membership', name: 'Membership', icon: 61, hidePassword: true, fields: [f('Organisation'), f('Member number', true), f('Valid until')] },
];

export function templatesGroup(db) {
  const id = db.meta.entryTemplatesGroup;
  if (!id || id.empty) return null;
  const g = db.getGroup(id);
  return g && !isInRecycleBin(db, g) ? g : null;
}

/** User templates stored in the templates group, converted to the template shape. */
export function userTemplates(db) {
  const g = templatesGroup(db);
  if (!g) return [];
  return g.entries.map((e) => ({
    id: `user:${e.uuid.id}`,
    name: getField(e, 'Title') || 'Template',
    icon: e.icon ?? 0,
    entry: e,
    fields: customFieldNames(e).map((n) => ({ name: n, hidden: isProtected(e, n), value: getField(e, n) })),
  }));
}

export function ensureTemplatesGroup(db) {
  let g = templatesGroup(db);
  if (g) return g;
  g = db.createGroup(db.getDefaultGroup(), 'Templates');
  g.icon = 48;
  g.enableSearching = false;
  g.enableAutoType = false;
  db.meta.entryTemplatesGroup = g.uuid;
  db.meta.entryTemplatesGroupChanged = new Date();
  return g;
}

export function isTemplateGroup(db, g) {
  return !!g && templatesGroup(db) === g;
}

export function allTemplates(db) {
  return [...BUILTIN_TEMPLATES, ...userTemplates(db)];
}

