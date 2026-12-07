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

MXPass covers the KeePassDX feature set and KeeWeb's way of working with files, on desktop and web:

**Files, KeeWeb-style (new in 1.2)**
- **Several vaults open at once.** Each has its own colour dot, group tree, Save/Unlock buttons and menu. Search and filters cover all open vaults, and entries can be dragged or moved between vaults
- **Open** `.kdbx`, KeePass 1.x `.kdb`, **KeePass XML** and **CSV** exports (Chrome, Edge, Firefox, Bitwarden, LastPass, 1Password, KeePassXC). Drag files onto the window, or open them from the OS once MXPass is installed as an app (`.kdbx` file handling)
- **"Your vaults"** start page: recent files, vaults stored on this device and offline copies in one list
- **Store vaults on this device** (browser storage/IndexedDB, nothing uploaded). Choose "Save to: this device" when creating, or keep using real files
- **Offline copy** of every opened file, so it reopens with no internet or when the original isn't reachable
- **Local backups:** an encrypted copy every 10 minutes while you save, keeping the last N (Database settings → Backups: restore or download)
- **Safe saves:** if the file changed elsewhere since you opened it (another device, sync folder or tab), you choose **Merge**, Overwrite or Cancel. Other MXPass tabs with the same vault are warned
- **Remember key files** on this device (opt-in)
- **Export** to KeePass XML, CSV or a printable HTML page; **demo vault** to try things out
- **Auto-lock picker** on the unlock and create screens: 5 to 60 minutes in 5-minute steps

**New in 1.6**
- **Fingerprint / face unlock** (Windows Hello, Touch ID, Android) per vault, via WebAuthn with the PRF extension: the master key is sealed with a key only the device's secure hardware can produce after a successful check. Turn it on from the vault menu; the master password always still works. Turned off automatically when the master key changes
- **Sync status** for cloud vaults (Synced 2 min ago / Syncing / Waiting to upload / Offline / Sign in again) with **Sync now**; changes made on other devices are pulled and merged when MXPass comes back to the foreground and every few minutes
- **Data-breach check (optional, off by default)** in Password health, using Have I Been Pwned's k-anonymity range API: only the first 5 characters of each password's SHA-1 hash are sent, through the connector page
- **More importers:** Bitwarden JSON (including password-protected exports, PBKDF2 or Argon2id), 1Password `.1pux` (with attachments and 2FA), Apple Passwords and Proton Pass CSV
- **YubiKey challenge-response** (Windows apps): HMAC-SHA1 in slot 1 or 2, the same method as KeePassXC and KeeWeb, so a vault protected with a YubiKey opens in all three. Choose it when creating a vault, unlocking, or changing the master key. Browsers can't reach this YubiKey interface, so the web app doesn't offer it
- **Languages:** English, French, Spanish, Portuguese and Arabic (right to left), picked from your browser or chosen in Settings. Each language loads only when used; your vault data is never translated
- **Emergency kit:** a printable sheet (or PDF) with the vault's details, a box for the master password, and optionally a QR + text backup of the key file that opens the vault in any KeePass app

**Cloud storage (optional, off by default, new in 1.3)**
- Open and save vaults in **Dropbox**, **Google Drive**, **OneDrive** or any **WebDAV** server (Nextcloud, ownCloud, Synology…), KeeWeb-style
- Turn it on in Settings → Cloud storage. Until you do, nothing changes: the app stays blocked from the network
- **Saving to the cloud just works.** Auto-save is on by default; Save (Ctrl+S) uploads straight away. Every upload only replaces the version MXPass last saw. If the file was changed on another device meanwhile, MXPass downloads it, merges it with your changes automatically (KeePass merge: newest version of each entry wins, history kept, nothing lost) and uploads the result, with no dialog. Short network errors and "server busy" replies are retried automatically, and if a sign-in has expired, clicking Save reopens it
- Cloud vaults keep an offline copy and work offline: changes are kept on the device and upload when you're back online. Pending auto-saves are written when you switch apps or close the tab
- "Your vaults" lists cloud files; "Save to cloud…" moves any open vault into a connected account
- Web app only. The Windows apps keep files on the computer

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
- Filters: all entries, 2FA, passkeys, attachments, expired/expiring, **colours** and **tags** (rename/remove a tag everywhere)
- **List or table view**, optionally including entries from subgroups
- Field references (`{REF:U@I:…}`) resolved, **Markdown notes**, attachment **previews** (images, text, PDF)
- **Keyboard shortcuts:** Ctrl+C/B/U copy password/username/URL, ↑/↓ and Enter, Ctrl+D duplicate, Delete, Ctrl+G generator, `?` for the full list

**Generator and security**
- **Generator presets** (Pronounceable, PIN, MAC address, hex hashes, passphrase…) plus your own saved presets
- **Password generator** with KeePassDX's character sets (upper, lower, digits, minus, underline, space, special, brackets, extended ASCII), custom include/exclude, look-alike filter
- **Passphrase generator** (EFF long wordlist, separator, case, optional digit)
- **Password health:** weak, reused, empty and old passwords, checked on your device
- Auto-lock on inactivity (5–60 min), lock when minimized, clipboard auto-clear, hide passwords by default
- **Stay unlocked across refreshes** (on by default, until auto-lock): reloading the page reopens your vault without the password, in that browser tab only. The open vault, one-way key hashes and its security settings are sealed with a non-extractable AES-256-GCM key on the device. The master password is never stored, nothing leaves the device, and Lock, Close, auto-lock or closing the tab end it

**Look and speed**
- Design: Syne, Instrument Serif and JetBrains Mono (bundled, no font CDN), gold/cyan accents
- **Off-white and dark themes** with a one-click toggle (or match the system), three text sizes, responsive layout
- ~98 KB gzipped startup; importers, KeePass 1.x, QR and word-list code load only when used and are cached for offline use
- **App shortcuts** (New vault, Open, Generator) when installed as a PWA

**Not included, because they're Android-only in KeePassDX:** form autofill / Magikeyboard (Android input services) and fingerprint unlock. Hardware-key (YubiKey challenge-response) unlock and Twofish-encrypted databases aren't supported yet.

## Security design

- **Crypto:** Argon2id key derivation (64 MiB / 4 passes by default, 256 MiB "Strong" preset), ChaCha20 encryption, HMAC-SHA256 block integrity. All of it comes from the KDBX 4 spec via [kdbxweb](https://github.com/keeweb/kdbxweb) and [hash-wasm](https://github.com/Daninet/hash-wasm). MXPass contains no home-made crypto.
- **Your files stay on your devices** unless you choose otherwise. Vaults live in files you pick or in this browser's own storage, and offline copies/backups are the encrypted vault file itself. Cloud storage is optional and off by default.
- **How optional cloud storage stays isolated:** the vault app's own CSP is still `connect-src 'none'`. Cloud access lives in a separate connector page (`/cloud`) with its own CSP, loaded in a hidden frame only after you turn cloud storage on. While it's off, the app adds `frame-src 'none'` at startup, so nothing on the page can load the connector. The connector only ever receives the encrypted `.kdbx` bytes; master passwords and unlocked data never leave the vault app. Sign-in uses OAuth (PKCE for Dropbox and OneDrive) in a popup; tokens and saved WebDAV passwords stay in this browser.
- **Works offline (PWA):** after the first visit, an offline-first service worker serves the whole app from your device, so it opens with no internet. It can be installed as an app, and "Keep offline copy permanently" (Settings) asks the browser never to evict it. The worker only caches MXPass's own files. Vault files are never put in the service-worker cache or uploaded.
- **No network:** the app never contacts a server. A strict Content-Security-Policy (`connect-src 'none'`) blocks the page from making any network request at all. The Electron build also cancels every non-`file://` request in the main process.
- **No telemetry**, accounts, analytics, crash reporting or update pings.
- **In-memory protection:** passwords and hidden fields stay XOR-protected (`ProtectedValue`) until displayed or copied.
- **Locking** re-encrypts the vault in memory with your master key and discards the decrypted data. Unsaved changes survive a lock, but never as plaintext.
- **XSS-safe UI:** the interface is built with `textContent` and DOM APIs only, with no `innerHTML`, so a malicious database can't inject script.
- **Electron hardening:** sandboxed renderer, `contextIsolation`, no Node integration, a 4-function IPC bridge with sender checks, saves allowed only to paths you picked in a dialog, atomic writes (temp file + fsync + rename), navigation and new windows blocked, permissions denied, and Electron fuses set (no `RUN_AS_NODE`, no `NODE_OPTIONS`, asar integrity, load from asar only).
- **Tauri hardening:** no file-system or shell plugins. The only capability is opening `http(s)` links in your browser. Frozen prototypes and a CSP that allows IPC only.
- **Web hardening (Vercel):** CSP, `frame-ancestors 'none'`, HSTS, COOP/CORP, no-referrer, locked-down Permissions-Policy.

> The Windows builds are not code-signed, so Windows SmartScreen will warn on first run ("More info" → "Run anyway"). To remove the warning, sign the exe with a code-signing certificate (set `CSC_LINK` / `CSC_KEY_PASSWORD` for electron-builder).

## Cloud storage setup (for whoever hosts MXPass)

Dropbox, Google and Microsoft only allow sign-in through an app registered with them. Without keys, those three show "Needs an app key": users can paste their own under Settings → Cloud storage → Advanced, and WebDAV works with no setup at all.

The redirect URI is the connector page: `https://<your-domain>/cloud` for the standalone app, or `https://markmix-digital.vercel.app/tools/mxpass/cloud` on the website.

| Provider | Register at | Settings |
|---|---|---|
| Dropbox | [dropbox.com/developers/apps](https://www.dropbox.com/developers/apps) | Scoped access, Full Dropbox; permissions `files.metadata.read`, `files.content.read`, `files.content.write`; add the redirect URI. Apply for production once you pass 50 users |
| Google Drive | [Google Cloud console → Credentials](https://console.cloud.google.com/apis/credentials) | Enable the Drive API; OAuth client type "Web application"; add the redirect URI and your site as an authorized JavaScript origin. The `drive` scope needs Google's verification for public use |
| OneDrive | [Microsoft Entra → App registrations](https://entra.microsoft.com/) | Accounts in any org + personal Microsoft accounts; platform "Single-page application" with the redirect URI; delegated `Files.ReadWrite`, `User.Read` |

App keys identify the MXPass app, not a person: once they are built in, **every visitor** can connect their own Dropbox, Google Drive or OneDrive account; each person signs in to their own account and only sees their own files. Build the keys in with environment variables: `VITE_DROPBOX_APP_KEY`, `VITE_GDRIVE_CLIENT_ID`, `VITE_ONEDRIVE_CLIENT_ID` (Vercel project settings for the standalone app; GitHub Actions variables `MXPASS_DROPBOX_APP_KEY`, `MXPASS_GDRIVE_CLIENT_ID`, `MXPASS_ONEDRIVE_CLIENT_ID` in the site repo). These are public client IDs, not secrets.

## Android app (autofill)

The Tauri build also targets Android. GitHub Actions builds a signed APK on every push (artifact **MXPass-Android**).

- **Files:** you pick a `.kdbx` with Android's file picker (on the phone, or in Drive/Dropbox/Nextcloud apps that offer files). MXPass reads and saves that file in place. It needs no storage permission and has no network access.
- **Autofill:** turn it on in Settings → *Autofill in other apps* → *Turn on in Android settings* (pick MXPass as the autofill service). Chrome also needs *Settings → Autofill services → Autofill using another service*.
  - While a vault is unlocked, its logins are kept in memory for the autofill service. Locking or closing the vault clears them, and nothing is written to disk.
  - Websites are matched by domain. Apps are matched by an `androidapp://com.example.app` URL or an `AndroidApp` field (the KeePassDX / Keepass2Android convention).
  - For any other app, tap *Choose from MXPass…* once. Your pick is remembered on the phone (entry IDs only).
  - When the vault is locked, *Unlock MXPass* opens the app. Your login is offered right after you unlock.
- **Fingerprint / face unlock:** uses a key in the Android Keystore that only works after a strong biometric check. Enrolling a new fingerprint turns it off for that vault.
- **Signing:** to sign with your own key, so updates install over each other, add the repo secrets `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD` and `ANDROID_KEY_ALIAS`. Without them, each build is signed with a throwaway test key.
- Code lives in `src-tauri/plugins/mxandroid` (Kotlin) and `src/platform/android*.js`.

## Tests

- `npm test`: unit tests (crypto, KDBX, TOTP, importers…)
- `npm run build && npm run test:e2e`: end-to-end tests in your installed Chrome (cloud with fake Dropbox/WebDAV, fingerprint unlock with a virtual authenticator, breach check, offline mode, phones and 10 screen sizes, imports, emergency kit, older feature suites). `MX_E2E_ELECTRON=1` adds the Electron app (Linux needs `xvfb-run`). Run a subset with `npm run test:e2e -- cloud mobile`.
- GitHub Actions runs both on every push and pull request and uploads screenshots as the `e2e-results` artifact.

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

MXPass's one home on the web is **https://markmix-digital.vercel.app/tools/mxpass** (see below). This repo's own Vercel project (onebismark-mxpass.vercel.app) no longer serves the app: `vercel.json` publishes `moved-site/`, a small page that lets anyone with vaults saved in their browser at the old address download them, clears the old offline copy, and sends people to the new address. You can delete that Vercel project once nobody uses the old address. To run the app yourself, `npm run build` and serve `dist/` from any static host.

The web app works fully client-side. In Chrome and Edge it saves straight back to your `.kdbx` file. Firefox and Safari don't support that, so they download an encrypted copy on each save.

## On the Markmix Digital website

`npm run build:site` builds MXPass for **https://markmix-digital.vercel.app/tools/mxpass** into `dist-site/`. It runs on its own there (own design, no site scripts), with absolute `/tools/mxpass/` paths, its own installable app manifest and an offline cache scoped to `/tools/mxpass`. The website repo (`Markmix-Digital/website`) pulls this build every day with its **Update MXPass** workflow. (It used to live at lordbismark.me/tools/mxpass; that address now helps people take their saved vaults along and sends them on.)

## Releases

Push a tag such as `v1.0.0`. The workflow builds the Electron and Tauri Windows apps and attaches them to a GitHub Release.

---

© 2026 Markmix Digital · MIT License
