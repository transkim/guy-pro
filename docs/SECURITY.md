# GUY PRO security design (version 0.1.0)

> **Status: not yet independently audited.** GUY PRO 0.1.0 has automated security tests, but no
> outside expert has reviewed it. Do not store real, important credentials in it until an
> independent security assessment (code review + penetration test) has been completed and its
> findings fixed. This document is written to help that reviewer.

## 1. Scope of this version

Version 0.1.0 is **local-first**: the encrypted vault lives only on the device (IndexedDB inside
the app's private storage on Windows/Android). There is no GUY PRO server yet, so nothing is
transmitted except the optional breach check described in section 6. Cloud sync, a server-side
account, server-side 2FA and multi-device session management are planned for a later milestone
(section 9).

## 2. Building blocks (no homemade cryptography)

| Purpose | Algorithm | Implementation |
|---|---|---|
| Master password → key | Argon2id v1.3, 64 MiB, 3 passes, parallelism 1, 128-bit random salt | libsodium 1.0.x via libsodium.js 0.8.4 (`crypto_pwhash`, ALG_ARGON2ID13), vendored in `app/js/vendor/` |
| Encryption of keys and records | AES-256-GCM, 96-bit random IV per encryption, 128-bit tag | WebCrypto `SubtleCrypto` (browser/Chromium/Android System WebView) |
| Recovery key → wrapping key | HKDF-SHA-256 (the recovery key already has 160 bits of entropy) | WebCrypto |
| Randomness | `crypto.getRandomValues` (OS CSPRNG) | WebCrypto |
| Password strength | zxcvbn 4.4.2 | vendored |
| Passphrases | EFF Large Wordlist (7,776 words, ≈12.9 bits/word) | vendored |

Argon2id output is cross-checked in the test suite against an independent implementation
(hash-wasm). KDF parameters read from storage are validated against a floor (19 MiB, 2 passes)
so an attacker who can edit the vault file cannot downgrade them.

## 3. Key hierarchy

```
master password ──Argon2id(salt_m)──▶ KEK_m ──AES-GCM──┐
                                                       ├──▶ wraps the same random 256-bit vault key (DEK)
recovery key ─────HKDF(salt_r)──────▶ KEK_r ──AES-GCM──┘
DEK ──AES-GCM(AAD = vault id + record id)──▶ each item / settings / log record
```

* The **DEK** is generated randomly at registration and never stored unwrapped. After unlock it
  is held only as a *non-extractable* WebCrypto key; raw key bytes are wiped (`fill(0)`) as soon
  as they have been imported.
* The **master password is never stored**, in any form. Unlocking = successfully decrypting the
  wrapped DEK (GCM authentication fails for a wrong password). There is no default password, no
  admin key and no backdoor.
* **AAD binding**: every record is encrypted with additional authenticated data
  `guypro:v1:<vaultId>:rec:<recordKey>`, so ciphertexts cannot be swapped between records or
  vaults without detection. Tampering with any record makes unlock fail.
* **Changing the master password** derives a new KEK from a new random salt and re-wraps the same
  DEK. The records themselves don't need to be rewritten, so the change is a single atomic write
  of the vault header.
* **Recovery (zero-knowledge)**: at registration the user receives a 160-bit recovery key
  (32 Crockford base32 characters) in an "Emergency Kit". It is shown once and never stored in
  readable form. It can reset the master password; after use a new recovery key is issued and
  the old one stops working. If both the master password and the recovery key are lost, the
  vault cannot be opened by anyone, including the developers.

## 4. What is stored on disk

`meta/vault` (readable before unlock): format version, vault id, KDF parameters + salts, the two
wrapped DEKs, timestamps, and the failed-unlock counter/timestamps.
`records/*`: one AES-GCM box per item/document. Record keys are random ids (`item:<128-bit hex>`)
so not even item names leak. Titles, URLs, usernames, passwords, notes, categories, settings,
the activity log and the session list are all inside the ciphertext.

Tests (`test/vault.test.mjs`, `test/e2e/app.test.mjs`) dump the raw storage after use and assert
that no plaintext secret, title, username or the master password appears in it.

## 5. Unlock protection

* **Throttling**: 5 free attempts, then a wait of 30 s doubling with each further failure
  (max 15 min). The counter is enforced before Argon2id runs and survives app restarts. Because
  it is stored on the device, an attacker with a copy of the vault file can bypass it; against
  that offline attack the protection is Argon2id plus the master-password strength rule
  (zxcvbn score ≥ 3, at least 10 characters).
* **Failed-login monitoring**: failed attempts are recorded (time only) and shown in the
  Security Centre and as a warning after the next successful unlock.
* **Auto-lock** after configurable inactivity (1 min – 4 h, default 5 min), optional lock when
  the app is hidden, lock on Windows screen-lock and sleep. Locking drops the DEK and every
  decrypted object.
* **Clipboard** is cleared after a configurable delay (default 30 s) and when the desktop app
  exits, but only if it still holds the value GUY PRO copied.
* **Screen capture**: Windows uses `setContentProtection`, Android uses `FLAG_SECURE` (both on by
  default, user can turn off).

## 6. Network

The only network call is the optional, user-started breach check against Have I Been Pwned's
Pwned Passwords **k-anonymity** range API: only the first 5 hex characters of the SHA-1 of a
password are sent (with response padding). The CSP allows `connect-src` only to `'self'` and
`https://api.pwnedpasswords.com`.

## 7. Platform hardening

* **Windows (Electron 38)**: sandboxed renderer, `contextIsolation`, no Node in the page, narrow
  preload bridge (save file, clipboard, content protection, open https link), IPC sender check,
  navigation and `window.open` blocked, all permissions denied, app served from a custom
  `app://` scheme with strict CSP headers, Electron fuses: RunAsNode off, NODE_OPTIONS off,
  `--inspect` off, cookie encryption on.
* **Android (Capacitor 8)**: `allowBackup=false` (vault is excluded from cloud/ADB backups),
  WebView debugging off, https scheme, `FLAG_SECURE`.
* **Web/PWA**: strict CSP (no inline script, no eval except WebAssembly), `no-referrer`.
* All user-supplied text is rendered with `textContent` (never `innerHTML`); only `http(s)`
  URLs can be opened. Tested with XSS payloads.
* CSV export escapes leading `= + - @` (spreadsheet formula injection).

## 8. Import / export

* Import (CSV from Chrome/Edge, Firefox, Bitwarden, LastPass, 1Password, KeePass, Dashlane;
  Bitwarden JSON; GUY PRO backup) is parsed in memory only. The app reminds the user to delete
  the plaintext source file.
* **Encrypted backup** (preferred): `.guypro` file, AES-256-GCM under an Argon2id key from a
  backup password with its own salt. Requires the master password.
* **Plain CSV export**: requires the master password plus an explicit "not encrypted"
  acknowledgement. Desktop writes the file once directly to the chosen path; Android writes to
  the app's private cache, opens the share sheet, and deletes the cache copy afterwards.

## 9. Known limitations / for the auditor

1. JavaScript strings (decrypted passwords while unlocked) cannot be reliably wiped from memory;
   they are dropped on lock and left to garbage collection.
2. Local-only rollback: an attacker with write access to the device could restore an older copy
   of the (still encrypted) vault. Not mitigated in 0.1.0.
3. Throttling is device-local (see section 5).
4. Biometric unlock is not implemented yet. Planned: Android Keystore / Windows Hello protected
   DEK copy, never the master password.
5. Not yet built: sync server (TLS, server-side Argon2/SRP-style auth hash, rate limiting,
   server 2FA, session revocation, audit logging that never sees vault plaintext). The client
   already encrypts everything before storage, so the server will only ever hold ciphertext.
6. Service worker (web build only) caches static app files, never vault data.

## 10. Tests

`npm test` (39 tests): Argon2id vs reference, KDF downgrade refusal, AES-GCM tamper/AAD/wrong-key,
non-extractable keys, no plaintext in storage, unique salts, throttling, record swapping,
master-password change, recovery-key reset and rotation, encrypted backup tamper/wrong password,
re-authentication for destructive actions, log contains no secrets, generator bias (chi-square),
breach check sends only the 5-char prefix, CSV formula escaping, importer parsing.

`npm run test:e2e` (6 tests, Chromium): weak master passwords refused, no plaintext in IndexedDB
or local/session storage, XSS payloads inert, `javascript:` URLs not openable, passwords hidden
by default, lock/unlock, throttling UI, recovery flow, inactivity auto-lock.
