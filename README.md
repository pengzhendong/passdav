# PassDav

PassDav is licensed under [GNU GPL v3.0 only](LICENSE). Portions of the browser integration are adapted from KeePassXC-Browser; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

A WebDAV-backed KeePass password manager for the browser. Your `.kdbx` vault lives on your own WebDAV server; PassDav fetches it, decrypts it in memory with [kdbxweb](https://github.com/keeweb/kdbxweb), and fills login forms inline.

- **MV3** service worker + content script + popup + options page
- **kdbxweb** decryption (KDBX 4)
- **Inline field icons** + click-to-select dropdown, matched by domain
- **TOTP** generation from `otp://` URIs or custom fields
- **Entry editor** — edit standard fields, Notes, groups, protected custom attributes, and TOTP; a separate Details tab shows selected KDBX metadata without making it editable
- **Full manual entry lifecycle** — create an entry from the popup with the current site URL prefilled, or move an existing entry to the KeePass recycle bin; both operations are encrypted, backed up, conflict-checked, and synced to WebDAV
- **Recycle bin and entry history** — browse and restore recycled entries from the popup, inspect prior revisions in the editor, and restore a revision without discarding the current state
- **Password generator** — creates a 16-character password by default with Web Crypto, unbiased character selection, configurable groups and symbols, exclusions, no-repeat mode, an entropy-based strength meter, and session-only copied-password history
- **Offline password health** — scans only inside the trusted unlocked service worker for missing, weak, reused, and expired passwords; no password or hash is sent to an external service
- **Multiple URLs** — reads and writes KeePassXC-compatible `KP2A_URL*` fields and matches any configured URL without exposing them to web pages
- **Encrypted attachments** — lists, downloads, adds, replaces, and removes KDBX attachments from the trusted editor with conservative size limits and revision history
- **TOTP editor** — set, replace, or remove a protected KeePassXC-compatible `otp` field using a Base32 secret or `otpauth://` URI
- **Field detection & fill mechanics** adapted from [KeePassXC-Browser](https://github.com/keepassxreboot/keepassxc-browser) (`content/fields.js`, `content/fill.js`, `content/form.js`) — visibility/overlay checks, search-field filtering, username/password combination pairing, and the full focus→keydown→beforeinput→input→keyup→change event sequence that React/Vue forms need
- **Segmented TOTP** — detects 6-box (or 4+) 2FA fields and fills them digit-by-digit
- **Save-credentials banner** — watches form submits, offers New/Update/Ignore, supports group selection and multiple-match selection, and writes back to the kdbx via WebDAV (`If-Match` guarded)
- **New database creation** — creates a password-only KDBX 4 database with Argon2id (64 MiB, 3 iterations, parallelism 2) and uploads it with `If-None-Match: *`, so an existing remote file is never intentionally overwritten
- **Safe master-password changes** — verifies the current password, re-encrypts and reopens the candidate KDBX, preserves keyfile requirements, creates an encrypted pre-change backup, writes with `If-Match`, then locks and clears Quick Unlock
- **Custom login fields** — per-site guided picker to override auto-detection (username → password → totp → submit)
- **Site exceptions** — ported `kpxcSites` heuristics (Google/PayPal/Apple/eBay/Microsoft/Steam submit-button & TOTP overrides, etc.)
- **Optional WebDAV keyfile** — fetches a `.key`/`.keyx` file into the service worker and combines it with the master password
- **Local key files** — select a `.key`/`.keyx` file once under Security; PassDav stores only Chrome's revocable file handle in IndexedDB, reads the file only while unlocking, and never copies its bytes into extension storage
- **Database key-file changes** — generate and download a KeePass v2 `.keyx`, add or replace the current database key file with ETag protection and an encrypted pre-change backup, then explicitly select the new file for subsequent unlocks
- **Settings-only WebDAV credentials** + idle lock — choose browser-session-only storage (recommended) or persistent extension-profile storage; the KDBX master password is never persisted
- **Encrypted local cache** — unlock sends `If-None-Match`; an unchanged remote Vault returns `304` and reuses the IndexedDB copy without downloading it again
- **Local-first parallel unlock** — a validated encrypted cache becomes immediately available for viewing/filling while the remote ETag check continues; writes stay blocked until WebDAV confirms the cached version, without caching the master password or weakening the KDF
- **Session quick unlock** — after one successful full Argon2 run, its derived result is kept in Chrome's trusted, in-memory `storage.session` only until idle lock, explicit lock, extension reload, or browser restart; neither the master password nor a fast password verifier is stored
- **Site-aware popup** — shows matching credentials by default, searches the whole Vault, and falls back to all accounts when a site has no match; a cross-site manual fill requires a short-lived capability bound to the selected entry, tab, and page
- **Offline read-only unlock** — when WebDAV is temporarily unreachable, a previously cached encrypted Vault can still be opened (keyfile-based Vaults still require WebDAV)
- **Encrypted local backups** — retains the five most recent pre-write KDBX snapshots per Vault, with download and ETag-protected restore controls
- **Three-way WebDAV merge** — on an ETag conflict, automatically merges only changes proven to be on different KDBX objects from a verified encrypted common base; same-entry/group conflicts are preserved as encrypted backups and rejected for manual review
- **Automatic field detection** — like KeePassXC-Browser, a content script scans HTTP(S) pages as they load; secrets remain behind service-worker checks and page-bound fill tokens
- **Redacted diagnostics** — Settings can copy version, configuration flags, and runtime state without including WebDAV hosts/paths, usernames, passwords, entries, UUIDs, or key-file data

Popup action icons use Fork Awesome glyphs (CC BY 3.0); the “Redetect login fields” button matches KeePassXC-Browser's `list-alt` icon.

## Status

The end-to-end flow is implemented. The service worker keeps the decrypted vault and TOTP seeds in memory, the content script receives only the selected login (and never a complete password list), and sensitive fill requests require a trusted user gesture plus a short-lived page-bound token. Form submission is opt-in. WebDAV writes require HTTPS and an ETag. Mutations and PUTs are serialized as one operation; any failed write discards the dirty in-memory copy and locks instead of presenting an unsaved state as successful.

## Dev

```bash
npm install
npm run dev      # crxjs HMR — load dist/ as unpacked in chrome://extensions
npm run test:e2e # real Chromium: unlock, inject fields, and exercise serialized WebDAV writes
npm run check    # unit tests + production build + Chromium E2E
npm run package  # build release/ ZIPs and SHA-256 checksums for sharing
```

In Chrome: `chrome://extensions` → enable Developer mode → Load unpacked → select the `dist/` directory (crxjs writes there during dev).

First open Settings to configure the WebDAV URL, vault path, and WebDAV credentials. The popup asks for the KDBX master password on a full unlock. While quick unlock is available, the same Unlock action can reuse the trusted session-derived key when the password field is left blank.

## Releases and sharing

`npm run package` creates three files under `release/`: an unpacked-extension ZIP, the corresponding GPL source ZIP, and `SHA256SUMS.txt`. Recipients unzip `PassDav-v*.zip`, open `chrome://extensions`, enable Developer mode, choose **Load unpacked**, and select the directory containing `manifest.json`.

Verify the downloads from inside that directory with `cd release && shasum -a 256 -c SHA256SUMS.txt` (or an equivalent SHA-256 tool).

To publish a durable GitHub Release, keep the versions in `package.json` and `manifest.config.js` identical, commit and push the change, then tag that exact commit:

```bash
git tag v0.1.0
git push origin v0.1.0
```

The Release workflow verifies the tag/version pair, runs the complete test suite, builds both ZIPs and their checksums, and attaches them to the GitHub Release. Because this repository is private, only repository collaborators can download that Release directly; otherwise send them the generated files together.

Developer-mode installations do not automatically update. Recipients must replace the extracted files and click **Reload** after each release. For ordinary Chrome users on macOS and Windows, unattended updates require Chrome Web Store distribution; externally hosted automatic updates are limited to Linux or managed enterprise environments. Do not add an unofficial `update_url` to the shared ZIP build.

PassDav automatically detects login fields on HTTP(S) pages and shows its icon without requiring a toolbar click. Detection code can inspect form structure and the page URL, and can capture a trusted form submission to offer saving changed credentials, but it never receives the Vault, master password, TOTP Seed, WebDAV credentials, or a complete credential list. Extension-local storage is restricted to trusted extension contexts. A user-selected fill is authorized with a short-lived token bound to that page and frame.

To create a database, open the **Create database** tab in Settings. The Vault path must not already exist and Keyfile path must be empty. PassDav requires a master passphrase of at least 12 characters, confirms it twice, saves the connection settings, creates the encrypted KDBX, and uploads it. Safe creation and later conflict protection require a WebDAV server that correctly enforces `If-None-Match` and `If-Match`. Confirm that your WebDAV server supports both. A local key file can be generated and added afterward under **Security**.

## Layout

```
src/
  background/service-worker.js   # message hub, vault fetch/decrypt, idle lock
  background/message-guards.js   # trusted-sender checks and bounded message inputs
  background/entry-message-handler.js # trusted entry/editor/recycle/history routes
  background/unlock-controller.js # cached/remote unlock, Argon2, and read-only transitions
  background/vault-write-controller.js # serialized writes, creation, credentials, and merge recovery
  background/vault-cache-access.js # best-effort encrypted cache and backup access
  background/serialized-task-queue.js # ordered Vault mutations and timeout barriers
  background/vault-session-state.js # lock generation, write access, and idle state
  content/
    fields.js                     # field detection (visibility/overlay/search/combinations/segmented-TOTP) — ported from kpxc
    sites.js                      # site exceptions + URL match + TOTP field recognition — ported from kpxc
    content.js|.css               # icon injection + dropdown + fill (full event sequence) + TOTP fill
    banner.js                     # save-credentials banner (New/Update/Ignore → kdbx write-back)
    custom-fields.js              # per-site custom login fields storage
    custom-fields-banner.js       # guided field picker
  popup/                          # unlock + grouped entry list + copy/fill actions
  editor/                         # entry editing, TOTP/attributes, and read-only metadata
  options/                        # WebDAV config, security, backups, recycle bin, and health
  lib/
    webdav.js                    # conditional GET/PUT, HTTPS, Basic Auth, ETags
    vault-cache.js               # encrypted KDBX cache in IndexedDB
    kdbx-store.js                # kdbxweb decrypt + metadata index + entry query
    kdbx-merge.js                # pure three-way merge signatures and conflict analysis
    fill-session.js              # short-lived page/frame-bound fill tokens
    runtime-messaging.js         # shared callback/error handling for extension messages
    local-keyfile.js             # bounded local key-file encoding/decoding
    local-keyfile-handle.js      # revocable FileSystemHandle persistence
    credentials.js               # WebDAV credential storage + idle timeout
    totp.js                      # HMAC-SHA1 + base32 TOTP
manifest.config.js               # MV3 manifest (crxjs)
```

## Remaining limitations

1. New database creation starts password-only. You can generate and add a local key file immediately afterward under Security, but this remains a separate, deliberately recoverable step.
2. Remembered local key files rely on Chromium's File System Access API. PassDav stores only the browser-managed handle; Chrome may require permission again after a browser/profile policy change.
3. The implementation is still a browser-side vault client. KeePassXC-Browser keeps the database in the desktop app and communicates through native messaging, which remains the stronger isolation model for high-risk environments.

Run all automated tests and the production bundle validation with `npm run check`.

## License

Copyright © 2026 PassDav contributors. PassDav is free software licensed under the GNU General Public License, version 3 only (`GPL-3.0-only`).
