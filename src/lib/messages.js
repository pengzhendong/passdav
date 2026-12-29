// Shared message protocol between service worker, content script, popup, options.
// Every message is { type, ...payload }. Replies use the same type name where it
// makes sense; otherwise the SW returns { ok, data } | { ok: false, error }.

export const MSG = {
  // status / lifecycle
  GET_STATE: 'get-state', // -> { locked, configured, strategy, idleTimeoutSec }
  GET_LANGUAGE: 'get-language', // -> { language }
  GET_DIAGNOSTICS: 'get-diagnostics', // trusted UI -> redacted runtime/config report
  UNLOCK: 'unlock', // { password, localKeyFile?:base64 } -> { ok }
  QUICK_UNLOCK: 'quick-unlock', // reuse the trusted session-derived key; no password
  CREATE_VAULT: 'create-vault', // { password, passwordConfirmation, name } -> create + upload without overwrite
  CHANGE_MASTER_PASSWORD: 'change-master-password', // update password and/or add generated local key file; verify, backup, re-encrypt, upload, lock
  UNLOCK_PROGRESS: 'unlock-progress', // service worker -> popup, transient status; stage=local-ready reveals read-only cache
  VAULT_WRITE_STATUS: 'vault-write-status', // SW -> editor: mutation accepted for background sync
  LOCK: 'lock', // -> { ok }
  OPEN_UNLOCK_UI: 'open-unlock-ui', // content field panel -> securely open the extension popup

  // vault query
  GET_ENTRIES_FOR_DOMAIN: 'entries-for-domain', // { domain } -> { ok, entries }
  GET_ALL_ENTRIES: 'all-entries', // -> metadata summaries; passwords are fetched one at a time
  GET_ENTRY_PASSWORD: 'entry-password', // { entryId } -> one password, extension UI only
  GET_ENTRY_EDITOR_DATA: 'entry-editor-data', // { entryId } -> editor fields (including masked TOTP config) + groups, extension UI only
  GET_ENTRY_CREATE_DATA: 'entry-create-data', // -> groups for the trusted manual new-entry editor
  CREATE_ENTRY_DETAILS: 'create-entry-details', // complete trusted-UI entry creation + encrypted WebDAV write
  CLONE_ENTRY_DETAILS: 'clone-entry-details', // clone an entry with edits while keeping secrets inside the service worker
  UPDATE_ENTRY_DETAILS: 'update-entry-details', // edit title/user/password/url/group, extension UI only
  DELETE_ENTRY: 'delete-entry', // { entryId } -> move entry to the KDBX recycle bin + encrypted WebDAV write
  GET_RECYCLE_BIN: 'recycle-bin', // -> recycled entry summaries, extension UI only
  RESTORE_RECYCLED_ENTRY: 'restore-recycled-entry', // { entryId } -> original group when available
  GET_ENTRY_HISTORY: 'entry-history', // { entryId } -> non-secret revision summaries, extension UI only
  RESTORE_ENTRY_HISTORY: 'restore-entry-history', // { entryId, revisionIndex, modifiedAt } -> encrypted write
  GET_PASSWORD_HEALTH: 'password-health', // -> offline non-secret health report, extension UI only
  GET_ENTRY_ATTACHMENT: 'entry-attachment', // { entryId, name } -> one base64 attachment, extension UI only
  ADD_ENTRY_ATTACHMENTS: 'add-entry-attachments', // { entryId, attachments } -> encrypted write
  REMOVE_ENTRY_ATTACHMENT: 'remove-entry-attachment', // { entryId, name } -> encrypted write
  GET_GROUPS: 'groups', // -> { ok, groups } (content-safe group summaries)
  BEGIN_FILL: 'begin-fill', // -> short-lived token bound to the requesting page/frame
  AUTHORIZE_MANUAL_FILL: 'authorize-manual-fill', // trusted popup -> one selected entry on the active tab
  GET_TOTP: 'totp', // { entryId } -> { ok, code, period, expiresIn }
  SET_ENTRY_TOTP: 'set-entry-totp', // { entryId, value } -> validate + encrypted WebDAV write
  GET_TOTP_FOR_ENTRY: 'totp-for-entry', // { entryId } -> { ok, code } (for segmented TOTP fill)
  REDETECT_FIELDS: 'redetect-fields', // popup -> active tab: clear and rescan login fields
  FILL_FROM_POPUP: 'fill-from-popup', // popup -> content: fill selected entry into the active login form
  ENSURE_PAGE_INTEGRATION: 'ensure-page-integration', // popup -> compatibility injection for pages open before extension reload

  // fill (content -> SW -> content)
  FILL_ENTRY: 'fill-entry', // { entryId, tabId } -> { ok, entry }

  // banner: save / update captured credentials back to the kdbx
  SAVE_NEW_ENTRY: 'save-new-entry', // { pendingCredentialId, groupId? } -> { id }
  UPDATE_ENTRY: 'update-entry', // { pendingCredentialId, entryId } -> { updated }
  GET_MATCHING_ENTRIES: 'matching-entries', // { url, username, password } -> summaries + alreadySaved
  STAGE_CREDENTIAL_SAVE: 'stage-credential-save', // keep submitted credentials in SW memory across navigation
  GET_PENDING_CREDENTIAL_SAVE: 'get-pending-credential-save', // same tab, non-secret banner data only
  CLEAR_PENDING_CREDENTIAL_SAVE: 'clear-pending-credential-save', // explicit Ignore
  REFRESH_CREDENTIAL_SAVE_BANNER: 'refresh-credential-save-banner', // SW -> content after navigation

  // custom login fields (per-site override of detection)
  GET_CUSTOM_FIELDS: 'get-custom-fields', // -> { ok, fields|null }
  SAVE_CUSTOM_FIELDS: 'save-custom-fields', // { fields } -> { ok }
  CLEAR_CUSTOM_FIELDS: 'clear-custom-fields', // -> { ok }

  // options / config
  SAVE_CONFIG: 'save-config', // { config } -> { ok }
  PATCH_CONFIG: 'patch-config', // { configPatch } -> { ok }
  SAVE_CONNECTION: 'save-connection', // verify and save WebDAV connection, then cache encrypted Vault
  GET_CONFIG: 'get-config', // -> { ok, config }  (secrets redacted where appropriate)
  GET_CONNECTION_SYNC_STATUS: 'get-connection-sync-status', // -> encrypted sync profile status, no secrets
  SET_CONNECTION_SYNC: 'set-connection-sync', // { enabled } -> enable/disable encrypted Chrome Sync profile
  SAVE_CREDENTIAL: 'save-credential', // { webdavUser, webdavPass } -> { ok }
  CLEAR_CREDENTIAL: 'clear-credential', // -> { ok }
  RESTORE_BACKUP: 'restore-backup', // { backupId } -> conditionally replace current remote Vault
};

// Kept in config for backward compatibility with older PassDav builds.
export const STRATEGY = {
  REMEMBER: 'remember',
};

export const CREDENTIAL_STORAGE = {
  SESSION: 'session',
  LOCAL: 'local',
};

export const DEFAULT_IDLE_TIMEOUT_SEC = 15 * 60; // 15 minutes

/** @typedef {{ url:string, webdavUser?:string, kdbxPath:string, keyfilePath?:string, strategy:string, credentialStorage:'session'|'local', idleTimeoutSec:number, language:'zh-CN'|'en', connectionSync?:boolean, connectionSyncSalt?:string }} Config */
