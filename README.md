<div align="center">
  <img src="icons/128.png" width="112" height="112" alt="PassDav icon">
  <h1>PassDav</h1>
  <p><strong>Your KeePass vault, directly in the browser, synced through your own WebDAV.</strong></p>
  <p>Open-source · self-hosted · no account required</p>

  <p>
    <a href="README.zh-CN.md">简体中文</a>
    ·
    <a href="https://github.com/pengzhendong/passdav/releases">Releases</a>
    ·
    <a href="docs/privacy.md">Privacy</a>
    ·
    <a href="#security-model">Security model</a>
    ·
    <a href="#development">Development</a>
  </p>

  <p>
    <a href="https://github.com/pengzhendong/passdav/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/pengzhendong/passdav/actions/workflows/ci.yml/badge.svg"></a>
    <a href="https://github.com/pengzhendong/passdav/releases"><img alt="Version 0.1.0" src="https://img.shields.io/badge/version-0.1.0-2da44e"></a>
    <img alt="Manifest V3" src="https://img.shields.io/badge/Chrome-Manifest_V3-4285F4?logo=googlechrome&logoColor=white">
    <img alt="KDBX 4" src="https://img.shields.io/badge/KDBX-4-6f42c1">
    <a href="LICENSE"><img alt="GPL-3.0-only" src="https://img.shields.io/badge/license-GPL--3.0--only-24292f"></a>
  </p>
</div>

PassDav is a Chromium browser extension that opens a KeePass-compatible `.kdbx` database from WebDAV, decrypts it locally, and fills credentials into websites. The Vault remains portable: use the same database with KeePassXC, Strongbox, or another compatible client.

> [!IMPORTANT]
> PassDav is an early release and has not received an independent security audit. Keep encrypted backups and test it with non-critical data before relying on it as your only password manager.

## Why PassDav?

| Capability | Details |
| --- | --- |
| **Own your data** | Store one standard KDBX file on WebDAV you control—no PassDav account or proprietary cloud. |
| **Fill on demand** | Detect login and TOTP fields, choose among matching accounts, and fill modern React/Vue forms. |
| **Edit without leaving the browser** | Create, update, move, delete, restore, and inspect entry history. |
| **Sync defensively** | Conditional WebDAV writes, encrypted backups, serialized mutations, and conservative three-way conflict handling. |
| **Work locally** | Reuse an encrypted cache, unlock read-only while offline, and generate passwords without a network request. |
| **Stay KeePass-compatible** | KDBX 4, Argon2d/Argon2id, local or WebDAV key files, KeePassXC TOTP fields, attachments, and multiple URLs. |
| **Portable connection** | Optional Chrome Sync carries an encrypted WebDAV connection profile to a new Chrome profile. |

## Highlights

- Site-aware popup, inline field icons, multi-account selection, segmented TOTP, and custom field detection
- Entry editor with groups, notes, protected attributes, TOTP, attachments, metadata, history, and recycle bin
- Password generator with configurable character sets, strength estimation, and seven-day local history
- Offline password-health report for weak, reused, missing, and expired passwords
- Database creation, master-password changes, KeePass v2 key-file generation, and key-file credential changes
- Five encrypted pre-write backups plus ETag-protected restore and safe WebDAV conflict detection
- Chinese and English interface with instant language switching

## Install

### From a release

1. Download `PassDav-v*.zip` from [Releases](https://github.com/pengzhendong/passdav/releases) and extract it.
2. Open `chrome://extensions` in Chrome or another Chromium browser.
3. Enable **Developer mode**.
4. Choose **Load unpacked** and select the extracted directory containing `manifest.json`.
5. Pin PassDav, open **Settings → Cloud connection**, and configure the WebDAV URL, Vault path, and credentials.

Developer-mode extensions do not update automatically. For each new release, replace the extracted files and click **Reload** on `chrome://extensions`. Automatic updates for ordinary Chrome users require Chrome Web Store distribution.

### From source

```bash
git clone https://github.com/pengzhendong/passdav.git
cd passdav
npm ci
npm run build
```

Then load the generated `dist/` directory as an unpacked extension.

## Getting started

1. Put an existing KDBX database on any standards-compliant HTTPS WebDAV server.
2. Enter its WebDAV URL, Vault path, username, and credential under **Cloud connection**.
3. If the database requires a local `.key` or `.keyx` file, select it once under **Unlock and security**.
4. Open the popup, enter the KDBX master password, and unlock.
5. Visit a login page and click the PassDav icon inside a detected field, or choose an entry from the popup.

You can also create a new password-only KDBX 4 database from the **Create database** tab. Add a local key file afterward under **Unlock and security → Change database protection** if you want two-factor database credentials.

### Move to a new computer with Chrome Sync

1. On the configured computer, unlock the Vault and open **Settings → Cloud connection**.
2. Under **Chrome Sync**, select **Enable Chrome Sync**. The encrypted profile is uploaded immediately when the Vault is unlocked, otherwise at the next full master-password unlock.
3. On the new computer, sign in to Chrome with the same account and keep extension synchronization enabled. Open the PassDav popup and enter the Vault master password. PassDav decrypts the synced connection profile, restores the WebDAV connection, and unlocks the Vault.

Only the WebDAV URL, Vault path, WebDAV user and password, and the remote key-file path are included. The master password, local key file, language, and idle timeout are not. The profile is encrypted locally with Argon2id and AES-GCM before it is written to `chrome.storage.sync`. **Turn off** removes the synced copy. WebDAV credentials restored on a new computer are saved encrypted in that browser profile after unlock. A local key file still has to be selected on the new computer.

Chrome Sync follows the extension ID, so use the Chrome Web Store build (or another build with the same ID) on both computers. Quick Unlock cannot derive the sync key; the first upload and a new-computer restore need the full master password.

## Security model

PassDav is designed to minimize how far secrets travel inside the extension:

- The KDBX master password is never persisted.
- The decrypted Vault and TOTP seeds stay in the extension service worker's memory.
- Web pages never receive the whole Vault; a selected fill uses a short-lived capability bound to the tab, frame, page, and entry.
- Quick Unlock stores only the successful Argon2 result in Chrome's in-memory `storage.session`, and clears it on lock, timeout, extension reload, or browser restart.
- Persistent WebDAV credentials are stored in a master-password-derived encrypted profile instead of plaintext; after a Chrome restart the same master password unlocks the encrypted connection profile and the Vault in one step.
- Local cache and backups contain encrypted KDBX bytes, not decrypted entries.
- WebDAV writes require HTTPS and ETags. Failed writes discard dirty in-memory state instead of reporting a false success.
- Remembered local key files use Chrome's revocable file handle; PassDav does not copy their contents into extension storage.
- Optional Chrome Sync stores only an Argon2id + AES-GCM encrypted connection profile in `chrome.storage.sync`; the master password and key file are never uploaded.
- Diagnostics are redacted and exclude connection addresses, usernames, passwords, entries, UUIDs, and key-file data.

This is still a browser-side Vault client. A compromised browser or extension environment can access secrets while the Vault is unlocked. KeePassXC-Browser's desktop application plus native messaging provides stronger process isolation for high-risk environments.

## WebDAV behavior

- Unchanged Vaults use `If-None-Match` and reuse the encrypted local cache after a `304` response.
- Writes are serialized and use `If-Match` to prevent silent overwrites.
- Disjoint changes can be merged from a verified encrypted common base; same-entry, same-group, or settings conflicts stop and require manual review.
- The five newest encrypted pre-write snapshots are retained locally for download or guarded restore.
- Safe creation requires `If-None-Match: *`; the server must enforce conditional requests correctly.

## Development

Requires Node.js 22 or newer.

```bash
npm ci
npm run dev       # CRXJS HMR; load dist/ in chrome://extensions
npm run check     # unit tests, i18n, build, and real Chromium E2E
npm run package   # release ZIP, corresponding source ZIP, and SHA-256 sums
```

The main components are:

| Path | Responsibility |
| --- | --- |
| `src/background/` | Trusted message routing, unlock lifecycle, session state, and serialized Vault writes |
| `src/content/` | Field detection, inline UI, page-bound filling, and save prompts |
| `src/popup/` | Unlocking, site-aware account list, search, copy, and password generator |
| `src/editor/` | Entry, TOTP, custom attribute, attachment, history, and metadata editing |
| `src/options/` | React + Mantine settings UI for WebDAV, security, backups, recycle bin, database creation, and health report |
| `src/lib/` | KDBX, WebDAV, cache, matching, cryptography adapters, and shared policies |

## Releases

Keep the versions in `package.json` and `manifest.config.js` identical, commit them, and push a matching tag:

```bash
git tag v0.1.0
git push origin v0.1.0
```

GitHub Actions verifies the version, runs the complete test suite, and publishes the extension ZIP, its corresponding GPL source ZIP, and `SHA256SUMS.txt`. Verify local artifacts with:

```bash
cd release
shasum -a 256 -c SHA256SUMS.txt
```

## Credits

Browser field detection and filling behavior includes code adapted from [KeePassXC-Browser](https://github.com/keepassxreboot/keepassxc-browser). Popup action icons use Fork Awesome glyphs. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution.

## License

PassDav is free software licensed under [GNU GPL v3.0 only](LICENSE).
