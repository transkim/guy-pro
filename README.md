# GUY PRO

**One Master Password. Complete Digital Protection.**
*Your Passwords. Your Privacy. Your Control.*

GUY PRO is a zero-knowledge password manager for Windows, Android and the web (PWA). Everything
is encrypted on the device with AES-256-GCM under a key derived from your master password with
Argon2id. Nobody else, including the developers, can read your vault.

> ⚠️ Version 0.1.0 has automated security tests but **has not been independently audited yet**.
> Don't store real, important credentials until that audit is done. See
> [docs/SECURITY.md](docs/SECURITY.md).

## Features (0.1.0)

* Registration with master password strength check, Emergency Kit with recovery key
* Unlock with throttling after wrong attempts, auto-lock, lock on Windows screen lock/sleep
* Dashboard: saved passwords, secure accounts, weak, reused, compromised, recently added and
  accessed, security score, search
* Vault: logins with website, URL, username, password, category, notes, created/modified dates,
  password history, favourites, hidden-by-default passwords, copy with clipboard auto-clear
* 10 built-in categories plus custom categories
* Password generator (8–64 characters, character sets, look-alike exclusion) and EFF passphrases
* Security Centre: weak, reused, old and compromised passwords (Have I Been Pwned k-anonymity),
  recommendations, master password strength, failed unlock attempts, sessions, activity log
* Secure notes: Wi-Fi, software licenses, recovery codes, business and security notes
* Import from Chrome/Edge, Firefox, Bitwarden, LastPass, 1Password, KeePass, Dashlane;
  encrypted backup and restore; unencrypted CSV export behind re-authentication and a warning
* Change master password, new recovery key, delete vault, dark/light theme, screenshot blocking

## Layout

```
app/            shared app (HTML/CSS/ES modules); app/js/core = crypto, vault, storage, analysis
src/            Windows desktop shell (Electron)
mobile/         Android shell (Capacitor)
test/           security unit tests (node --test) and browser tests (Playwright)
docs/           security design
```

## Develop

```
npm install
npm test               # crypto / vault / tools tests
npm run test:e2e       # browser tests (needs Playwright + Chromium)
npm run serve          # web version on http://localhost:8080
npm start              # Windows desktop app
npm run dist:win       # Windows installer + portable zip in dist/
cd mobile && npm install && npm run sync && cd android && ./gradlew assembleDebug   # Android APK
```

## License

Proprietary. All rights reserved.
