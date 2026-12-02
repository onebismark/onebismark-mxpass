# MXPass

**Private, offline, KeePass-compatible password manager. Made by Markmix Digital.**

MXPass creates and opens standard KeePass **KDBX 4** databases. Your vault is a single encrypted file that you control, and it opens in KeePass, KeePassXC and KeePassDX too, so you're never locked in.

It ships as:

| Build | What you get | How it's built |
|---|---|---|
| **Windows (Electron)** | `MXPass-Portable-x.y.z.exe` (no install) + `MXPass-Setup-x.y.z.exe` installer | `npm run dist:win` or the GitHub Actions workflow |
| **Windows (Tauri)** | Small (~8–10 MB) `.exe` installer + `.msi` | GitHub Actions (`tauri-windows` job) |
| **Web app** | Static site, works offline after the first visit | `npm run build` → `dist/`, deploy to Vercel |

All three run the same code.

## Features

MXPass covers the KeePassDX feature set on desktop and web:

**Databases**
- Create, open and save KeePass **KDBX 4** (opens KDBX 3.1 too). Opens **KeePass 1.x `.kdb`** files and converts them to KDBX 4
- Master password, **key file**, or both. Generate a new `.keyx` file or use any existing file
- **Database settings:** name, description, default username, colour, recycle bin on/off, templates group, history limits, **cipher** (ChaCha20 / AES-256), **KDF** (Argon2id / Argon2d / AES-KDF) with memory, iterations and parallelism, and compression
- **Merge** another copy of the same database (newest version of each entry wins), or import a different database as a group
- **Read-only** mode, Save as / save a copy, change master key
- **Recent databases** list (stores file locations only, and can be turned off)

**Entries and groups**
- Groups with icons and notes; move by **drag and drop** or the group picker
- Entries with username, password, URL, notes, **custom fields** (plain or hidden), **tags**, **attachments**, **expiry dates**, **icon and title colours**
- **69 standard KeePass icons** plus **custom icons** (PNG/JPEG/GIF/WebP/ICO)
- **Templates:** card, bank account, Wi-Fi, email, ID card, passport, secure note, crypto wallet, software licence, server/SSH, membership, plus your own via "Save as template"
- **Entry history:** view, copy old passwords, restore or delete versions
- **Duplicate**, recycle bin with restore, empty bin
- **Passkeys** saved by KeePassXC/KeePassDX are recognised and kept intact

**2FA / one-time passwords**
- **TOTP**, **HOTP** (counter, with "next code"), and **Steam Guard**
- Import by **scanning a QR screenshot**, pasting an image or `otpauth://` link, or typing the secret; **show a QR code** to move a token to your phone
- Reads the KeePassXC/KeePassDX `otp` field, KeePass 2.x `TimeOtp-*`/`HmacOtp-*` fields, and KeeOtp fields

**Finding things**
- Search with options: which fields to search, case-sensitive, **regex**, current group only, include recycle bin
- **Sort** by title, username, URL, created, modified or expiry, ascending or descending
- Filters: all entries, 2FA, passkeys, attachments, expired/expiring, and **tags**

**Generator and security**
- **Password generator** with KeePassDX's character sets (upper, lower, digits, minus, underline, space, special, brackets, extended ASCII), custom include/exclude, look-alike filter
- **Passphrase generator** (EFF long wordlist, separator, case, optional digit)
- **Password health:** weak, reused, empty and old passwords, checked on your device
- Auto-lock on inactivity, lock when minimized, clipboard auto-clear, hide passwords by default
- **Stay unlocked across refreshes** (on by default, until auto-lock): reloading the page reopens your vault without the password, in that browser tab only. The open vault, one-way key hashes and its security settings are sealed with a non-extractable AES-256-GCM key on the device. The master password is never stored, nothing leaves the device, and Lock, Close, auto-lock or closing the tab end it

**Look**
- **Off-white and dark themes** with a one-click toggle (or match the system), responsive layout

**Not included, because they're Android-only in KeePassDX:** form autofill / Magikeyboard (Android input services) and fingerprint unlock. Hardware-key (YubiKey challenge-response) unlock and Twofish-encrypted databases aren't supported yet.

## Security design

- **Crypto:** Argon2id key derivation (64 MiB / 4 passes by default, 256 MiB "Strong" preset), ChaCha20 encryption, HMAC-SHA256 block integrity. All of it comes from the KDBX 4 spec via [kdbxweb](https://github.com/keeweb/kdbxweb) and [hash-wasm](https://github.com/Daninet/hash-wasm). MXPass contains no home-made crypto.
- **Works offline (PWA):** after the first visit, an offline-first service worker serves the whole app from your device, so it opens with no internet. It can be installed as an app, and "Keep offline copy permanently" (Settings) asks the browser never to evict it. The worker only caches MXPass's own files. Vault files are never cached, copied or uploaded.
- **No network:** the app never contacts a server. A strict Content-Security-Policy (`connect-src 'none'`) blocks the page from making any network request at all. The Electron build also cancels every non-`file://` request in the main process.
- **No telemetry**, accounts, analytics, crash reporting or update pings.
- **In-memory protection:** passwords and hidden fields stay XOR-protected (`ProtectedValue`) until displayed or copied.
- **Locking** re-encrypts the vault in memory with your master key and discards the decrypted data. Unsaved changes survive a lock, but never as plaintext.
- **XSS-safe UI:** the interface is built with `textContent` and DOM APIs only, with no `innerHTML`, so a malicious database can't inject script.
- **Electron hardening:** sandboxed renderer, `contextIsolation`, no Node integration, a 4-function IPC bridge with sender checks, saves allowed only to paths you picked in a dialog, atomic writes (temp file + fsync + rename), navigation and new windows blocked, permissions denied, and Electron fuses set (no `RUN_AS_NODE`, no `NODE_OPTIONS`, asar integrity, load from asar only).
- **Tauri hardening:** no file-system or shell plugins. The only capability is opening `http(s)` links in your browser. Frozen prototypes and a CSP that allows IPC only.
- **Web hardening (Vercel):** CSP, `frame-ancestors 'none'`, HSTS, COOP/CORP, no-referrer, locked-down Permissions-Policy.

> The Windows builds are not code-signed, so Windows SmartScreen will warn on first run ("More info" → "Run anyway"). To remove the warning, sign the exe with a code-signing certificate (set `CSC_LINK` / `CSC_KEY_PASSWORD` for electron-builder).

## Develop

```bash
npm install
npm run dev          # web app at http://localhost:5173
npm test             # vault, key files, TOTP/HOTP (RFC vectors), Steam, .kdb import, merge, settings…
npm run build        # production web build → dist/
npm run electron:dev # run the desktop app locally
npm run dist:win     # Windows installer + portable exe + zip → release/ (run on Windows)
npx tauri build      # Tauri installer (on Windows, needs Rust)
```

## Deploy the web app to Vercel

1. Import this repo in Vercel. `vercel.json` already sets the build command, output folder and security headers.
2. Optionally add a custom domain, e.g. `pass.lordbismark.me`.

The web app works fully client-side. In Chrome and Edge it saves straight back to your `.kdbx` file. Firefox and Safari don't support that, so they download an encrypted copy on each save.

## Embedded on lordbismark.me

`npm run build:site` builds MXPass for **https://lordbismark.me/tools/mxpass** into `dist-site/`. It runs on its own there (own design, no site scripts), with absolute `/tools/mxpass/` paths, its own installable app manifest and an offline cache scoped to `/tools/mxpass`. The site repo (`onebismark/bismark-is-a-dev`) pulls this build automatically with its **Update MXPass** workflow.

## Releases

Push a tag such as `v1.0.0`. The workflow builds the Electron and Tauri Windows apps and attaches them to a GitHub Release.

---

© 2026 Markmix Digital · MIT License
