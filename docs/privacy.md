# PassDav Privacy Policy

Last updated: December 29, 2026

PassDav is a browser extension that opens a KeePass-compatible KDBX vault stored on WebDAV, fills logins into websites when you ask it to, and can optionally sync encrypted WebDAV connection settings through Chrome Sync. PassDav is maintained by Zhendong Peng.

## Summary

- PassDav has no user accounts and no developer-operated servers.
- We do not collect, receive, sell, rent, or share your vault, passwords, website data, or connection settings.
- There is no advertising, analytics, telemetry, or tracking.
- Data is processed in your browser. Network requests go only to WebDAV servers you configure and, if you enable the optional Chrome Sync feature, to Google's Chrome Sync service.

## Data handled in your browser

PassDav reads and processes the following data locally to provide the password-manager features:

- **Vault data** from the KDBX file and optional key file you choose on WebDAV, including entries, notes, attachments, history, and TOTP data. The vault is decrypted in browser memory. An encrypted KDBX cache and up to five encrypted pre-write backups may be stored in this browser's extension storage.
- **Authentication information** you enter or store, such as your Vault master password, WebDAV credentials, and logins in your vault. The Vault master password is never persisted. Once the Vault is unlocked, WebDAV credentials are used from this browser session. With persistent credentials enabled (the default), the WebDAV password is stored encrypted at rest in this browser's extension storage using an Argon2id-derived key from the Vault master password and AES-GCM. If you select session-only credentials, they are kept only in session storage and are cleared when Chrome exits or the extension reloads. The optional Chrome Sync feature is described below.
- **Website content and form fields.** Content scripts read login and TOTP fields and page content on HTTP(S) pages so that PassDav can detect fields and offer to fill or save credentials when you ask it to. Page content is not sent to the developer.
- **Website addresses.** PassDav uses the current tab's address and saved entry URLs to match entries and show site icons. This information is not sent to the developer.
- **Settings and local key files.** PassDav stores settings such as language and idle-lock timeout. A local key file, if you select one, remains in a file handle on this device; PassDav does not copy its contents into extension storage.
- **Icons.** Site icons are requested through Chrome's local Favicon API. They are not fetched from a developer server.

Vault entries can contain any information you choose to save, including names, email addresses, financial details, health information, or other sensitive data. All such data remains in your vault and is processed only as described here.

## Optional Chrome Sync

Chrome Sync is off by default. If you explicitly enable it under **Settings → Cloud connection**, PassDav writes an encrypted connection profile to `chrome.storage.sync`. The profile contains:

- WebDAV URL
- Vault path
- WebDAV username
- WebDAV password
- Remote key-file path, if configured

PassDav encrypts the profile locally before writing it. The encryption key is derived from your Vault master password using Argon2id; the profile is encrypted with AES-GCM. The derived key is held only in the extension's service-worker memory while the Vault is unlocked and is cleared on lock. Your Vault master password and local key file are not included in the profile and are never uploaded.

Chrome may synchronize the encrypted item through your Google account so that another Chrome profile with the same extension can restore the connection. Google processes synchronized Chrome data under [Google's Privacy Policy](https://policies.google.com/privacy). The PassDav developer does not receive the profile or the key.

You can turn Chrome Sync off in PassDav at any time. Doing so removes the synced copy. If you remove the extension without first turning Chrome Sync off, Chrome's own handling of extension data in your Google account applies.

## Sharing

PassDav does not share your data with the developer or with advertising, analytics, or data-broker services. The only recipients of data are:

- **Your WebDAV server and its provider.** PassDav sends WebDAV requests, including your WebDAV credentials, and reads or writes the KDBX vault and optional key file you chose. Your WebDAV provider handles that data under its own terms and privacy policy.
- **Google Chrome Sync.** Only if you enable PassDav's Chrome Sync option, the encrypted connection profile described above may be synchronized through your Google account. Google handles Chrome Sync data under its privacy policy.
- **Google Chrome and the Chrome Web Store.** Installing, updating, and using a Chrome extension involves the Chrome browser and the Chrome Web Store under Google's terms and policies.

We do not sell or rent user data, use it for personalized advertising, or use it to determine creditworthiness.

## Permissions

PassDav requests the following permissions to provide its password-manager features:

- **storage:** store settings, encrypted Vault cache and backups, credentials, and the optional encrypted Chrome Sync profile.
- **alarms:** automatically lock the Vault after its idle timeout.
- **scripting:** inject the field-detection and fill interface into tabs that were already open when the extension was installed or reloaded. All injected code is bundled with the extension.
- **favicon:** show site icons from Chrome's local Favicon API for saved entries.
- **Access to HTTP(S) sites:** detect login and TOTP fields and fill or save credentials when you ask PassDav to do so.
- **WebAssembly (`wasm-unsafe-eval` in the extension CSP):** run the bundled Argon2 implementation used for KDBX key derivation. PassDav does not evaluate remote code and does not load scripts from the network.

## Security

PassDav is designed to keep secrets local and to minimize how far they travel. WebDAV connections require HTTPS (HTTP is permitted only for localhost development). The Vault master password is never saved; persistent local WebDAV credentials and optional Chrome Sync profiles are encrypted with a key derived from that master password. PassDav is an early release and has not received an independent security audit; do not use it as your only copy of critical data.

## Retention and deletion

Local extension data, including settings, encrypted caches, and encrypted backups, remains in this browser profile until you remove the extension or clear its data. Data on your WebDAV server is controlled by you and your WebDAV provider. To delete the optional synced copy, turn off Chrome Sync in PassDav before removing the extension.

## Limited Use

The use of information received from Google APIs will adhere to the Chrome Web Store User Data Policy, including the Limited Use requirements.

## Changes

If this policy changes, the updated policy will be posted at this address with a new "Last updated" date. If a change introduces a new use of your data, PassDav will provide notice in the extension and request your consent where required.

## Contact

Questions about this policy can be sent to Zhendong Peng at zhendong.peng@qq.com.
