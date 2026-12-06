// Emergency kit: a printable sheet (print, or "Save as PDF") for a vault, made on this device.
// It says what the vault is, where it's kept and how to open it, has a box to write the master
// password by hand, and can include a backup of the key file (as a QR code + text). The master
// password is never printed by MXPass.
import { h, clear, logo } from './dom.js';
import { S, modal, toast, put } from './common.js';
import * as storage from '../platform/storage.js';

const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('').toUpperCase();

/** A KeePass 2.0 XML key file equivalent to the vault's key file (same key, any KeePass app). */
async function keyFileXml(kf) {
  const h4 = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', kf)).subarray(0, 4));
  const d = hex(kf).match(/.{8}/g);
  const lines = [d.slice(0, 4).join(' '), d.slice(4, 8).join(' ')];
  return `<?xml version="1.0" encoding="utf-8"?>\n<KeyFile>\n\t<Meta>\n\t\t<Version>2.0</Version>\n\t</Meta>\n\t<Key>\n\t\t<Data Hash="${h4}">\n\t\t\t${lines[0]}\n\t\t\t${lines[1]}\n\t\t</Data>\n\t</Key>\n</KeyFile>\n`;
}

function locationOf(f) {
  const hd = f.handle;
  if (!hd) return 'Not saved yet';
  if (storage.isCloud(hd)) return `${({ dropbox: 'Dropbox', gdrive: 'Google Drive', onedrive: 'OneDrive', webdav: 'WebDAV server' })[hd.cloud] || 'Cloud'}: ${hd.path || hd.name}`;
  if (storage.isDevice(hd)) return 'Stored in the browser on this device (MXPass → Your vaults). Download a copy to keep a backup elsewhere.';
  if (typeof hd === 'string') return hd; // desktop file path
  return `File: ${f.name}`;
}

async function qrSvg(text) {
  const { default: qrcode } = await import('qrcode-generator');
  const q = qrcode(0, 'M');
  q.addData(text);
  q.make();
  return q.createSvgTag({ cellSize: 3, margin: 2, scalable: true });
}

export async function emergencyKitModal(f, parts) {
  const hasKf = parts.kf && parts.kf.length === 32;
  let includeKey = false;
  let close;
  close = modal('Emergency kit', h('div', { class: 'stack' },
    h('p', { class: 'muted' }, `A printable sheet for ${f.name}: what it is, where it's kept, how to open it, and a box to write your master password by hand. Keep it somewhere safe, such as a safe or with your will, so you, or someone you trust, can get in if you forget.`),
    hasKf ? h('label', { class: 'check' }, h('input', { type: 'checkbox', onchange: (e) => (includeKey = e.target.checked) }), 'Include a backup of the key file (QR code and text)') : null,
    hasKf ? h('p', { class: 'note small' }, 'With the key file printed, the sheet plus the vault file is everything needed to open it once the master password is written in. Store the printout as carefully as the password itself.') : null,
    h('p', { class: 'muted small' }, 'Made on this device. Use your printer, or choose "Save as PDF" in the print dialog.'),
    h('div', { class: 'row end' },
      h('button', { class: 'btn', onclick: () => close() }, 'Cancel'),
      h('button', { class: 'btn primary', onclick: async () => { close(); await printKit(f, includeKey ? parts.kf : null, !!parts.kf); } }, 'Print or save as PDF'))));
}

async function printKit(f, kf, usesKeyFile) {
  const root = document.getElementById('print-root') || document.body.appendChild(h('div', { id: 'print-root' }));
  clear(root);
  const xml = kf ? await keyFileXml(kf) : null;
  const qr = xml ? await qrSvg(xml.replace(/>\s+</g, '><').replace(/\s+(?=[0-9A-F]{8})/g, ' ')) : null; // compact = easier to scan
  const meta = f.db.meta;
  const sheet = h('article', { class: 'kit' },
    h('header', { class: 'kit-head' }, logo(40), h('div', null, h('h1', null, 'Emergency kit'), h('p', null, `${f.name} · printed ${new Date().toLocaleDateString()}`))),
    h('section', null,
      h('h2', null, 'What this is'),
      h('p', null, `A KeePass password vault${meta.name && meta.name !== f.name.replace(/\.kdbx$/i, '') ? ` called “${meta.name}”` : ''}. It holds the passwords and notes of its owner, encrypted (KDBX 4).`),
      h('dl', null,
        h('dt', null, 'Vault file'), h('dd', null, f.name),
        h('dt', null, 'Where it is kept'), h('dd', null, locationOf(f)),
        h('dt', null, 'Unlock needs'), h('dd', null, ['the master password', usesKeyFile ? 'the key file' : null].filter(Boolean).join(' and ')))),
    h('section', { class: 'kit-pw' },
      h('h2', null, 'Master password'),
      h('p', { class: 'kit-hint' }, 'Write it by hand. Check every character.'),
      h('div', { class: 'kit-box' }), h('div', { class: 'kit-box' })),
    kf ? h('section', { class: 'kit-key' },
      h('h2', null, 'Key file backup'),
      h('div', { class: 'kit-key-row' },
        h('div', { class: 'kit-qr', ref: (el) => el.appendChild(document.importNode(new DOMParser().parseFromString(qr, 'image/svg+xml').documentElement, true)) }),
        h('div', null,
          h('p', null, 'To restore the key file: scan the code, or type the text below into a plain text file and save it as ', h('b', null, 'key.keyx'), '. Then choose it as the key file when unlocking.'),
          h('pre', null, xml)))) : null,
    h('section', null,
      h('h2', null, 'How to open the vault'),
      h('ol', null,
        h('li', null, 'Get the vault file from where it is kept (above).'),
        h('li', null, 'Open it with MXPass (lordbismark.me/tools/mxpass, or the MXPass app), or any KeePass app: KeePassXC (Windows, Mac, Linux), KeePassDX (Android), Strongbox or KeePassium (iPhone).'),
        h('li', null, `Enter the master password${kf ? ' and choose the key file' : ''}.`))),
    h('footer', null, 'MXPass · Made by Markmix Digital. MXPass never stores or prints your master password.'));
  put(root, sheet);
  const cleanup = () => { clear(root); window.removeEventListener('afterprint', cleanup); };
  window.addEventListener('afterprint', cleanup);
  // let the layout settle, then open the print dialog
  await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 50)));
  try { window.print(); } catch { toast('Printing isn\'t available here', 'error'); cleanup(); }
}
