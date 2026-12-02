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

- Create, open and save KeePass KDBX 4 databases
- Master password, **key file**, or both (generate a new `.keyx` or use any existing file)
- Groups, entries, custom fields (plain or hidden), tags, notes, entry history, recycle bin
- **TOTP 2FA codes**: paste a Base32 secret or `otpauth://` link. Compatible with KeePassXC's `otp` field and KeePass 2.x `TimeOtp-*` fields
- **Password generator** using `crypto.getRandomValues` with rejection sampling (no modulo bias)
- **Password health**: weak, reused, empty and old passwords, all checked on your device
- Auto-lock on inactivity, optional lock when the window is minimized, clipboard auto-clear
- Auto-save back to the same file (desktop app, Chrome/Edge)
- Search, keyboard shortcuts (Ctrl+N / Ctrl+S / Ctrl+L / Ctrl+F), dark and light themes, mobile layout

## Security design

- **Crypto:** Argon2id key derivation (64 MiB / 4 passes by default, 256 MiB "Strong" preset), ChaCha20 encryption, HMAC-SHA256 block integrity. All of it comes from the KDBX 4 spec via [kdbxweb](https://github.com/keeweb/kdbxweb) and [hash-wasm](https://github.com/Daninet/hash-wasm). MXPass contains no home-made crypto.
- **No network:** the app never contacts a server. A strict Content-Security-Policy blocks connections to any outside address. The Electron build also cancels every non-`file://` request in the main process.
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
npm test             # vault, key file, TOTP (RFC 6238 vectors), generator, health tests
npm run build        # production web build → dist/
npm run electron:dev # run the desktop app locally
npm run dist:win     # Windows installer + portable exe + zip → release/ (run on Windows)
npx tauri build      # Tauri installer (on Windows, needs Rust)
```

## Deploy the web app to Vercel

1. Import this repo in Vercel. `vercel.json` already sets the build command, output folder and security headers.
2. Optionally add a custom domain, e.g. `pass.lordbismark.me`.

The web app works fully client-side. In Chrome and Edge it saves straight back to your `.kdbx` file. Firefox and Safari don't support that, so they download an encrypted copy on each save.

## Releases

Push a tag such as `v1.0.0`. The workflow builds the Electron and Tauri Windows apps and attaches them to a GitHub Release.

---

© 2026 Markmix Digital · MIT License
