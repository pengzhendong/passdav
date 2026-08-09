// Shared message protocol between service worker, content script, popup, options.
// Every message is { type, ...payload }. Replies use the same type name where it
// makes sense; otherwise the SW returns { ok, data } | { ok: false, error }.

export const MSG = {
  // status / lifecycle
  GET_STATE: 'get-state', // -> { locked, configured, strategy, idleTimeoutSec }
  UNLOCK: 'unlock', // { password } -> { ok }
  QUICK_UNLOCK: 'quick-unlock', // reuse the trusted session-derived key; no password
  CREATE_VAULT: 'create-vault', // { password, passwordConfirmation, name } -> create + upload without overwrite
  UNLOCK_PROGRESS: 'unlock-progress', // service worker -> popup, transient status; stage=local-ready reveals read-only cache
  LOCK: 'lock', // -> { ok }
  OPEN_UNLOCK_UI: 'open-unlock-ui', // content field panel -> securely open the extension popup

  // vault query
  GET_ENTRIES_FOR_DOMAIN: 'entries-for-domain', // { domain } -> { ok, entries }
  GET_ALL_ENTRIES: 'all-entries', // -> metadata summaries; passwords are fetched one at a time
  GET_ENTRY_PASSWORD: 'entry-password', // { entryId } -> one password, extension UI only
  GET_ENTRY_EDITOR_DATA: 'entry-editor-data', // { entryId } -> editor fields (including masked TOTP config) + groups, extension UI only
  UPDATE_ENTRY_DETAILS: 'update-entry-details', // edit title/user/password/url/group, extension UI only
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
  SAVE_NEW_ENTRY: 'save-new-entry', // { username, password, url, groupId? } -> { ok }
  UPDATE_ENTRY: 'update-entry', // { entryId, username, password, url } -> { ok }
  GET_MATCHING_ENTRIES: 'matching-entries', // { url, username, password } -> summaries + alreadySaved

  // custom login fields (per-site override of detection)
  GET_CUSTOM_FIELDS: 'get-custom-fields', // -> { ok, fields|null }
  SAVE_CUSTOM_FIELDS: 'save-custom-fields', // { fields } -> { ok }
  CLEAR_CUSTOM_FIELDS: 'clear-custom-fields', // -> { ok }

  // options / config
  SAVE_CONFIG: 'save-config', // { config } -> { ok }
  GET_CONFIG: 'get-config', // -> { ok, config }  (secrets redacted where appropriate)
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

/** @typedef {{ url:string, webdavUser?:string, kdbxPath:string, keyfilePath?:string, strategy:string, credentialStorage:'session'|'local', idleTimeoutSec:number, autoSubmit:boolean, autoFillSingleTotp:boolean }} Config */
