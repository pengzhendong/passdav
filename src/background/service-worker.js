// PassDav service worker — message hub, vault fetch/decrypt, idle lock.
import { CREDENTIAL_STORAGE, MSG } from '../lib/messages.js';
import * as store from '../lib/kdbx-store.js';
import { assertSafeWebdavUrl, fetchKdbx } from '../lib/webdav.js';
import * as cred from '../lib/credentials.js';
import {
  clearArgon2Session,
  hasArgon2Session,
  pruneArgon2Session,
  touchArgon2Session,
} from '../lib/argon2-inject.js';
import { canonicalPageUrl } from '../lib/url-match.js';
import { createFillSessionStore } from '../lib/fill-session.js';
import { createPendingCredentialStore } from '../lib/pending-credentials.js';
import { parseTotpSeed } from '../lib/totp.js';
import { getLanguage, tr } from '../lib/i18n.js';
import { buildRedactedDiagnostics } from '../lib/diagnostics.js';
import {
  boundedString,
  normalizeCustomFields,
  requireExtensionUi as requireTrustedExtensionUi,
  requirePageOrigin,
  requirePageUrl,
} from './message-guards.js';
import { createSerializedTaskQueue } from './serialized-task-queue.js';
import { createVaultSessionState } from './vault-session-state.js';
import { canHandleEntryMessage, handleEntryMessage } from './entry-message-handler.js';
import { assertKdbxFile, unlockVault } from './unlock-controller.js';
import { createVaultWriteController } from './vault-write-controller.js';
import * as connectionSync from './connection-sync.js';
import {
  safeClearCachedVault,
  safeGetCachedVault,
  safeSaveCachedVault,
} from './vault-cache-access.js';
import contentStyles from '../content/content.css?inline';

const contentScriptFile = 'passdav-content.js';

const persistQueue = createSerializedTaskQueue();
const settingsQueue = createSerializedTaskQueue();
const vaultSession = createVaultSessionState();
const fillSessions = createFillSessionStore();
const manualFillSessions = createFillSessionStore({ ttlMs: 10 * 1000 });
const pendingCredentialSaves = createPendingCredentialStore();
const integratedTabs = new Set();
const CUSTOM_FIELDS_KEY = 'passdav:custom-fields';
const {
  queueBackupRestore,
  queueMasterPasswordChange,
  queueVaultCreation,
  queueVaultWrite,
} = createVaultWriteController({
  clearFillCapabilities,
  joinUrl,
  markActivity,
  persistQueue,
  setVaultWriteIndicator,
  vaultSession,
});

// On idle timeout, wipe the decrypted vault from memory.
cred.onIdleLock(async () => {
  vaultSession.invalidateOperations();
  store.clear();
  clearFillCapabilities();
  vaultSession.setReadOnly();
  connectionSync.clearActiveKey();
  await clearArgon2Session();
});

// Keep quick-unlock material inaccessible to injected content scripts even if
// Chrome changes the default access level in a future release.
chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});
// Content scripts run on every HTTP(S) page. Keep configuration and optional
// persistent WebDAV credentials inaccessible to that less-trusted context.
chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

chrome.runtime.onInstalled.addListener(() => {
  cred.getConfig().then(async (cfg) => {
    vaultSession.setIdleTimeout(cfg.idleTimeoutSec);
    if (cfg.url) await markActivity(); // start the idle alarm via config presence
  }).catch(() => {});
});

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === 'passdav:idle') {
    void Promise.allSettled([cred.checkIdle(), pruneArgon2Session()]);
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'complete' && pendingCredentialSaves.peek({ tabId })) {
    void notifyPendingCredentialBanner(tabId);
  }
  if (changeInfo.status === 'complete' && integratedTabs.has(tabId)) {
    void ensurePageIntegration(tabId).catch(() => integratedTabs.delete(tabId));
  }
});
chrome.tabs.onRemoved.addListener((tabId) => {
  integratedTabs.delete(tabId);
  pendingCredentialSaves.clearTab(tabId);
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // All handlers are async; return true to keep the channel open.
  handle(msg, sender).then(
    (data) => sendResponse({ ok: true, data }),
    (err) => sendResponse({
      ok: false,
      error: tr(err?.message || String(err)),
      ...(err?.code ? { errorCode: err.code } : {}),
      ...(err?.technicalDetails ? { errorDetails: err.technicalDetails } : {}),
    }),
  );
  return true;
});

async function handle(msg, sender) {
  if (canHandleEntryMessage(msg?.type)) {
    return handleEntryMessage(msg, sender, {
      markActivity,
      notifyVaultWriteStatus,
      queueVaultWrite,
      requireExtensionUi,
    });
  }
  switch (msg.type) {
    case MSG.GET_LANGUAGE:
      await cred.getConfig();
      return { language: getLanguage() };

    case MSG.GET_STATE: {
      requireExtensionUi(sender);
      const cfg = await cred.getConfig();
      vaultSession.setIdleTimeout(cfg.idleTimeoutSec);
      const sessionState = vaultSession.snapshot(store.isLoaded());
      const hasWebdavAuth = await cred.hasWebdavAuth();
      const hasSyncedProfile = await connectionSync.hasConnectionProfile();
      const hasLocalProfile = await connectionSync.hasLocalProfile();
      const hasRecoverableConnection = !hasWebdavAuth && (
        (cfg.credentialStorage !== CREDENTIAL_STORAGE.SESSION && hasLocalProfile)
        || ((!cfg.url || !cfg.kdbxPath || cfg.connectionSync) && hasSyncedProfile)
      );
      return {
        locked: !store.isLoaded(),
        configured: Boolean(cfg.url && cfg.kdbxPath),
        hasKeyfile: Boolean(cfg.keyfilePath),
        strategy: cfg.strategy,
        idleTimeoutSec: cfg.idleTimeoutSec,
        language: cfg.language,
        hasWebdavAuth,
        hasWebdavPermission: await hasWebdavPermission(cfg),
        hasSyncedProfile,
        hasRecoverableConnection,
        quickUnlockAvailable: await hasArgon2Session(),
        readOnly: sessionState.readOnly,
        readOnlyReason: tr(sessionState.readOnlyReason),
        writeError: tr(sessionState.writeError),
      };
    }

    case MSG.GET_DIAGNOSTICS: {
      requireExtensionUi(sender);
      const cfg = await cred.getConfig();
      const sessionState = vaultSession.snapshot(store.isLoaded());
      return buildRedactedDiagnostics({
        manifest: chrome.runtime.getManifest(),
        config: cfg,
        session: { locked: !store.isLoaded(), ...sessionState },
        hasWebdavAuth: await cred.hasWebdavAuth(),
        hasWebdavPermission: await hasWebdavPermission(cfg),
        quickUnlockAvailable: await hasArgon2Session(),
      });
    }

    case MSG.UNLOCK_PROGRESS:
      // Progress messages are sent by the service worker to the popup. Ignore
      // one if it is routed back here by the extension runtime.
      return { ignored: true };

    case MSG.VAULT_WRITE_STATUS:
      // Status broadcasts are intended for extension pages. Ignore one if the
      // extension runtime routes it back to the service worker.
      return { ignored: true };

    case MSG.ENSURE_PAGE_INTEGRATION: {
      requireExtensionUi(sender);
      const tabId = Number(msg.tabId);
      if (!Number.isInteger(tabId) || tabId < 0) throw new Error('Invalid tab');
      integratedTabs.add(tabId);
      return ensurePageIntegration(tabId);
    }

    case MSG.OPEN_UNLOCK_UI: {
      requirePageUrl(sender);
      const windowId = sender?.tab?.windowId;
      try {
        await chrome.action.openPopup(
          Number.isInteger(windowId) ? { windowId } : undefined,
        );
        return { opened: true, mode: 'action-popup' };
      } catch {
        // Older Chromium builds cannot open an action popup programmatically.
        // Use a tab rather than changing the toolbar popup into a window.
        await chrome.tabs.create({
          url: chrome.runtime.getURL('src/popup/popup.html?standalone=unlock'),
        });
        return { opened: true, mode: 'tab' };
      }
    }

    case MSG.UNLOCK:
    case MSG.QUICK_UNLOCK: {
      requireExtensionUi(sender);
      if (msg.type === MSG.UNLOCK) {
        connectionSync.clearActiveKey();
        await connectionSync.prepareConnectionBeforeUnlock(msg.password);
      }
      let result;
      try {
        result = await unlockVault(msg, {
          clearFillCapabilities,
          joinUrl,
          markActivity,
          notifyUnlockProgress,
          persistQueue,
          queueVaultWrite,
          safeGetCachedVault,
          safeSaveCachedVault,
          setVaultWriteIndicator,
          vaultSession,
        });
      } catch (error) {
        if (msg.type === MSG.UNLOCK) connectionSync.clearActiveKey();
        throw error;
      }
      if (msg.type === MSG.UNLOCK) {
        await connectionSync.onVaultUnlocked(msg.password).catch(() => {});
      }
      return result;
    }


    case MSG.LOCK: {
      requireExtensionUi(sender);
      await persistQueue.wait();
      await cred.lock();
      store.clear();
      clearFillCapabilities();
      vaultSession.setReadOnly();
      return { locked: true };
    }

    case MSG.CREATE_VAULT: {
      requireExtensionUi(sender);
      const result = await queueVaultCreation(msg);
      if (!result?.locked) await connectionSync.onVaultUnlocked(msg.password).catch(() => {});
      return result;
    }

    case MSG.CHANGE_MASTER_PASSWORD: {
      requireExtensionUi(sender);
      const result = await queueMasterPasswordChange(msg);
      await connectionSync.onMasterPasswordChanged(
        msg.newPassword || msg.currentPassword || '',
        Boolean(result?.passwordChanged),
      );
      return result;
    }

    case MSG.GET_ENTRIES_FOR_DOMAIN: {
      const pageUrl = requirePageUrl(sender, msg.domain);
      return { entries: store.getEntrySummariesForDomain(pageUrl), locked: !store.isLoaded() };
    }

    case MSG.GET_GROUPS:
      requirePageUrl(sender, msg.url);
      return { groups: store.getGroups() };

    case MSG.BEGIN_FILL: {
      if (!store.isLoaded()) throw new Error('Vault is locked');
      const pageUrl = requirePageUrl(sender, msg.url);
      return { fillToken: fillSessions.issue(fillBinding(sender, pageUrl)) };
    }

    case MSG.AUTHORIZE_MANUAL_FILL: {
      requireExtensionUi(sender);
      if (!store.isLoaded()) throw new Error('Vault is locked');
      const tabId = Number(msg.tabId);
      if (!Number.isInteger(tabId) || tabId < 0) throw new Error('Invalid tab');
      const entryId = boundedString(msg.entryId, 'entry id');
      if (!store.getEntryById(entryId)) throw new Error('Entry not found');
      const tab = await chrome.tabs.get(tabId);
      const pageUrl = canonicalPageUrl(tab?.url);
      if (!tab?.active || !pageUrl) throw new Error('The target login page is no longer active');
      return {
        manualFillToken: manualFillSessions.issue(
          manualFillBinding(tabId, pageUrl, entryId),
        ),
      };
    }

    case MSG.FILL_ENTRY: {
      // content script asks for the entry to fill; it owns the DOM.
      await markActivity();
      const entry = store.getEntryById(msg.entryId);
      if (!entry) throw new Error('Entry not found');
      const pageUrl = requirePageUrl(sender, msg.url);
      const binding = fillBinding(sender, pageUrl);
      if (!fillSessions.consume(msg.fillToken, binding)) {
        throw new Error('Fill confirmation expired; click the PassDav icon again');
      }
      if (!store.entryMatchesUrl(entry.id, pageUrl)
          && !manualFillSessions.consume(
            msg.manualFillToken,
            manualFillBinding(binding.tabId, pageUrl, entry.id),
          )) {
        throw new Error('Entry does not match this page');
      }
      return {
        entry: {
          id: entry.id,
          title: entry.title,
          username: entry.username,
          password: entry.password,
        },
      };
    }

    case MSG.GET_TOTP: {
      requireExtensionUi(sender);
      await markActivity();
      const totp = await store.getTotpForEntry(msg.entryId);
      return totp ? totp : { code: null };
    }

    case MSG.SET_ENTRY_TOTP: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      const value = boundedString(msg.value ?? '', 'TOTP secret').trim();
      if (value.length > 8192) throw new Error('TOTP value is too long');
      if (value && !parseTotpSeed(value)) {
        throw new Error('Invalid TOTP secret. Paste a Base32 secret or an otpauth:// URI.');
      }
      await queueVaultWrite(() => store.setEntryTotp(entryId, value));
      return { updated: true, hasTotp: Boolean(value) };
    }

    case MSG.GET_TOTP_FOR_ENTRY: {
      const pageUrl = requirePageUrl(sender, msg.url);
      const entry = store.getEntryById(msg.entryId);
      if (!entry) throw new Error('Entry not found');
      const binding = fillBinding(sender, pageUrl);
      if (!fillSessions.consume(msg.fillToken, binding)) {
        throw new Error('Fill confirmation expired; click the PassDav icon again');
      }
      if (!store.entryMatchesUrl(entry.id, pageUrl)) {
        throw new Error('Entry does not match this page');
      }
      await markActivity();
      const totp = await store.getTotpForEntry(msg.entryId);
      return totp ? totp : { code: null };
    }

    // --- banner: save / update captured credentials back to the kdbx ---
    case MSG.STAGE_CREDENTIAL_SAVE: {
      if (!store.isLoaded()) throw new Error('Vault is locked');
      const pageUrl = requirePageUrl(sender, msg.url);
      const username = boundedString(msg.username, 'username');
      const password = boundedString(msg.password, 'password');
      const binding = pendingCredentialBinding(sender);
      const id = pendingCredentialSaves.issue(binding, { username, password, url: pageUrl });
      const pending = pendingCredentialSaves.get(id, binding);
      // If navigation wins the race against the reply, notify whichever
      // document is present shortly after the submit event. tabs.onUpdated
      // provides a second notification when the destination finishes loading.
      setTimeout(() => {
        if (pendingCredentialSaves.peek(binding)) void notifyPendingCredentialBanner(binding.tabId);
      }, 250);
      return pendingCredentialBannerData(pending, binding);
    }

    case MSG.GET_PENDING_CREDENTIAL_SAVE: {
      requirePageUrl(sender);
      const binding = pendingCredentialBinding(sender);
      const pending = pendingCredentialSaves.peek(binding);
      if (!pending || !store.isLoaded()) return { pending: null };
      return pendingCredentialBannerData(pending, binding);
    }

    case MSG.CLEAR_PENDING_CREDENTIAL_SAVE: {
      requirePageUrl(sender);
      const binding = pendingCredentialBinding(sender);
      const id = boundedString(msg.pendingCredentialId, 'pending credential id');
      return { cleared: pendingCredentialSaves.delete(id, binding) };
    }

    case MSG.GET_MATCHING_ENTRIES: {
      // used by the banner to decide "New" vs "Update"
      if (!store.isLoaded()) throw new Error('Vault is locked');
      const pageUrl = requirePageUrl(sender, msg.url);
      const username = boundedString(msg.username, 'username');
      const password = boundedString(msg.password, 'password');
      const entries = store.getEntriesForDomain(pageUrl);
      const alreadySaved = entries.some((entry) =>
        entry.username === username && entry.password === password);
      return { entries: entries.map(store.toEntrySummary), alreadySaved };
    }

    case MSG.SAVE_NEW_ENTRY: {
      const pending = resolvePendingCredential(sender, msg.pendingCredentialId);
      const pageUrl = pending?.url || requirePageUrl(sender, msg.url);
      const username = pending?.username ?? boundedString(msg.username, 'username');
      const password = pending?.password ?? boundedString(msg.password, 'password');
      const groupId = msg.groupId === undefined ? '' : boundedString(msg.groupId, 'group id');
      const id = await queueVaultWrite(() =>
        store.addEntry({ username, password, url: pageUrl, groupId }));
      if (pending) pendingCredentialSaves.delete(pending.id, pending.binding);
      return { id };
    }

    case MSG.UPDATE_ENTRY: {
      const pending = resolvePendingCredential(sender, msg.pendingCredentialId);
      const pageUrl = pending?.url || requirePageUrl(sender, msg.url);
      const entryId = boundedString(msg.entryId, 'entry id');
      const username = pending?.username ?? boundedString(msg.username, 'username');
      const password = pending?.password ?? boundedString(msg.password, 'password');
      await queueVaultWrite(async () => {
        if (!store.entryMatchesUrl(entryId, pageUrl)) throw new Error('Entry does not match this page');
        await store.updateEntry(entryId, { username, password, url: pageUrl });
      });
      if (pending) pendingCredentialSaves.delete(pending.id, pending.binding);
      return { updated: true };
    }

    case MSG.GET_CUSTOM_FIELDS: {
      const origin = requirePageOrigin(sender);
      const { [CUSTOM_FIELDS_KEY]: all } = await chrome.storage.local.get(CUSTOM_FIELDS_KEY);
      return { fields: all?.[origin] || null };
    }

    case MSG.SAVE_CUSTOM_FIELDS: {
      const origin = requirePageOrigin(sender);
      const fields = normalizeCustomFields(msg.fields);
      const { [CUSTOM_FIELDS_KEY]: all } = await chrome.storage.local.get(CUSTOM_FIELDS_KEY);
      await chrome.storage.local.set({
        [CUSTOM_FIELDS_KEY]: { ...(all || {}), [origin]: fields },
      });
      return { saved: true };
    }

    case MSG.CLEAR_CUSTOM_FIELDS: {
      const origin = requirePageOrigin(sender);
      const { [CUSTOM_FIELDS_KEY]: all } = await chrome.storage.local.get(CUSTOM_FIELDS_KEY);
      if (!all?.[origin]) return { cleared: false };
      const updated = { ...all };
      delete updated[origin];
      await chrome.storage.local.set({ [CUSTOM_FIELDS_KEY]: updated });
      return { cleared: true };
    }

    case MSG.SAVE_CONFIG:
    case MSG.PATCH_CONFIG: {
      requireExtensionUi(sender);
      const submitted = msg.type === MSG.PATCH_CONFIG ? msg.configPatch : (msg.configPatch ?? msg.config);
      if (!submitted || typeof submitted !== 'object' || Array.isArray(submitted)) {
        throw new Error('No settings were received.');
      }
      return settingsQueue.enqueue(async () => {
        const previous = await cred.getConfig();
        const config = msg.configPatch ? { ...previous, ...msg.configPatch } : msg.config;
        if (config?.url) {
          assertSafeWebdavUrl(joinUrl(config.url, config.kdbxPath));
          if (config.keyfilePath) assertSafeWebdavUrl(joinUrl(config.url, config.keyfilePath));
        }
        const vaultChanged = joinUrl(previous.url, previous.kdbxPath)
          !== joinUrl(config?.url, config?.kdbxPath);
        const save = () => saveVaultSettings(config, vaultChanged);
        if (vaultChanged || previous.keyfilePath !== (config?.keyfilePath || '')) {
          return persistQueue.enqueue(save, {
            timeoutMs: 60 * 1000,
            timeoutMessage: 'A Vault write is still in progress. Save settings again after it finishes.',
          });
        }
        return save();
      });
    }

    case MSG.SAVE_CONNECTION: {
      requireExtensionUi(sender);
      return settingsQueue.enqueue(() => persistQueue.enqueue(() => saveWebdavConnection(msg), {
        timeoutMs: 60 * 1000,
        timeoutMessage: 'A Vault write is still in progress. Save settings again after it finishes.',
      }));
    }

    case MSG.GET_CONFIG: {
      requireExtensionUi(sender);
      const cfg = await cred.getConfig();
      const auth = await cred.getWebdavAuth();
      return { config: { ...cfg, webdavUser: auth?.user || cfg.webdavUser || '' } };
    }

    case MSG.GET_CONNECTION_SYNC_STATUS: {
      requireExtensionUi(sender);
      return connectionSync.getConnectionSyncStatus();
    }

    case MSG.SET_CONNECTION_SYNC: {
      requireExtensionUi(sender);
      return settingsQueue.enqueue(() => connectionSync.setConnectionSyncEnabled(msg.enabled === true));
    }

    case MSG.SAVE_CREDENTIAL:
      requireExtensionUi(sender);
      {
        const user = boundedString(msg.webdavUser, 'WebDAV user');
        const pass = boundedString(msg.webdavPass, 'WebDAV password');
        if (!user || !pass) throw new Error('WebDAV user and password are required');
        return settingsQueue.enqueue(async () => {
          await cred.saveCredential({ user, pass });
          await connectionSync.refreshFromCurrentConfig();
          return { saved: true };
        });
      }

    case MSG.CLEAR_CREDENTIAL:
      requireExtensionUi(sender);
      return settingsQueue.enqueue(async () => {
        await cred.clearCredential();
        return { cleared: true };
      });

    case MSG.RESTORE_BACKUP: {
      requireExtensionUi(sender);
      return queueBackupRestore(boundedString(msg.backupId, 'backup id'));
    }

    default:
      throw new Error('Unknown message: ' + msg.type);
  }
}

async function saveVaultSettings(config, vaultChanged, auth) {
  await cred.saveConfig(config, auth);
  vaultSession.setIdleTimeout((await cred.getConfig()).idleTimeoutSec);
  if (vaultChanged) {
    await safeClearCachedVault();
    await cred.lock();
    store.clear();
    clearFillCapabilities();
    vaultSession.setReadOnly();
  } else if (store.isLoaded()) {
    await markActivity();
  }
  await connectionSync.refreshFromCurrentConfig();
  return { saved: true };
}

async function saveWebdavConnection({ connection, webdavPass }) {
  const url = boundedString(connection?.url, 'WebDAV URL').trim();
  const kdbxPath = boundedString(connection?.kdbxPath, 'Vault path').trim();
  const user = boundedString(connection?.webdavUser, 'WebDAV user').trim();
  const pass = boundedString(webdavPass, 'WebDAV password');
  if (!url) throw new Error('Enter the WebDAV Base URL.');
  if (!kdbxPath) throw new Error('Enter the Vault path.');

  const previous = await cred.getConfig();
  const auth = pass ? { user, pass } : await cred.getWebdavAuth();
  if (!user || !auth?.pass || auth.user !== user) {
    throw new Error('Enter the WebDAV username and password to check the connection.');
  }

  const fullUrl = joinUrl(url, kdbxPath);
  const config = {
    ...previous,
    url,
    kdbxPath,
    webdavUser: user,
    credentialStorage: connection.credentialStorage,
  };
  if (config.keyfilePath) assertSafeWebdavUrl(joinUrl(url, config.keyfilePath));
  const vaultChanged = joinUrl(previous.url, previous.kdbxPath) !== fullUrl;
  const cached = pass || vaultChanged ? null : await safeGetCachedVault(fullUrl);

  let result;
  try {
    result = await fetchKdbx(fullUrl, auth, cached?.etag || null);
  } catch (error) {
    if (error.status === 401) throw new Error('WebDAV rejected the username or password.');
    if (error.status === 403) throw new Error('This WebDAV account cannot read the vault.');
    if (error.status === 404) throw new Error('Vault file not found. Check the WebDAV URL and Vault path.');
    if (error.isNetworkError) throw new Error('Could not download the vault. Check the WebDAV URL and network.');
    throw error;
  }

  const buffer = result.notModified ? cached?.buffer : result.buffer;
  try {
    assertKdbxFile(buffer, kdbxPath);
  } catch {
    throw new Error('The server returned a file that is not a KeePass database. Check the Vault path.');
  }

  await saveVaultSettings(config, vaultChanged, auth);
  const cachedVault = result.notModified && result.etag === cached?.etag
    ? true
    : await safeSaveCachedVault(fullUrl, buffer, result.etag);
  return { saved: true, cached: cachedVault };
}

/** Join a base URL and a vault path, tolerating leading slashes. */
function joinUrl(base, path) {
  if (!path) return String(base || '').trim();
  const b = String(base || '').trim().replace(/\/+$/, '');
  const p = String(path || '').trim().replace(/^\/+/, '');
  return `${b}/${p}`;
}

async function hasWebdavPermission(cfg) {
  if (!cfg?.url) return false;
  try {
    return await chrome.permissions.contains({ origins: [permissionPattern(cfg.url)] });
  } catch {
    return false;
  }
}

function permissionPattern(value) {
  const url = new URL(assertSafeWebdavUrl(value));
  return `${url.protocol}//${url.host}/*`;
}

async function ensurePageIntegration(tabId) {
  const tab = await chrome.tabs.get(tabId);
  const pageUrl = canonicalPageUrl(tab?.url);
  if (!pageUrl || tab.status !== 'complete') return { injected: false, pending: tab.status !== 'complete' };
  const contentVersion = chrome.runtime.getManifest().version;
  const frames = await chrome.scripting.executeScript({
    target: { tabId, allFrames: true },
    func: (version) => globalThis.__passdavContentVersion !== version,
    args: [contentVersion],
  });
  const pendingFrames = frames.filter((frame) => frame.result === true);
  const injectedFrames = await Promise.all(pendingFrames.map(async ({ frameId }) => {
    const target = { tabId, frameIds: [frameId] };
    await chrome.scripting.insertCSS({ target, css: contentStyles });
    await chrome.scripting.executeScript({ target, files: [contentScriptFile] });
    const [ready] = await chrome.scripting.executeScript({
      target,
      func: async (version) => {
        const deadline = Date.now() + 2000;
        while (globalThis.__passdavContentVersion !== version && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, 50));
        }
        return globalThis.__passdavContentVersion === version;
      },
      args: [contentVersion],
    });
    if (ready?.result !== true) {
      throw new Error(`PassDav field detection did not start in frame ${frameId}`);
    }
    return frameId;
  }));
  return { injected: injectedFrames.length > 0, frames: injectedFrames.length };
}

function requireExtensionUi(sender) {
  requireTrustedExtensionUi(sender, chrome.runtime.id);
}

function notifyUnlockProgress(text, detail = {}) {
  chrome.runtime.sendMessage({ type: MSG.UNLOCK_PROGRESS, text: tr(text), ...detail }, () => {
    // Reading lastError prevents Chrome from logging an unhandled error when
    // the popup was closed while an unlock request was still running.
    void chrome.runtime.lastError;
  });
}

function notifyVaultWriteStatus(requestId, state, detail = {}) {
  if (!requestId) return;
  chrome.runtime.sendMessage({
    type: MSG.VAULT_WRITE_STATUS,
    requestId,
    state,
    ...detail,
  }, () => { void chrome.runtime.lastError; });
}

async function setVaultWriteIndicator(state, detail = '') {
  const syncing = state === 'syncing';
  const failed = state === 'failed';
  const text = syncing ? '⇧' : failed ? '!' : '';
  const title = syncing
    ? tr('PassDav is encrypting and syncing the Vault')
    : failed
      ? `${tr('PassDav Vault sync failed')}: ${String(detail).slice(0, 160)}`
      : 'PassDav';
  await Promise.allSettled([
    chrome.action.setBadgeText({ text }),
    chrome.action.setBadgeBackgroundColor({ color: failed ? '#dc2626' : '#2563eb' }),
    chrome.action.setTitle({ title }),
  ]);
}

async function markActivity() {
  cred.markActivity();
  try {
    await touchArgon2Session(vaultSession.getIdleTimeout());
  } catch {
    // Quick unlock is optional; its refresh must not block normal vault use.
  }
}

/**
 * Queue the mutation and its WebDAV PUT as one operation. This prevents two
 * tabs from mutating the same in-memory database before the first save has
 * finished. If persistence fails after mutation, discard the dirty in-memory
 * copy and require a fresh unlock.
 */

function fillBinding(sender, pageUrl) {
  return {
    tabId: sender?.tab?.id ?? -1,
    frameId: sender?.frameId ?? 0,
    pageUrl,
  };
}

function manualFillBinding(tabId, pageUrl, entryId) {
  return { tabId, frameId: 0, pageUrl, entryId };
}

function pendingCredentialBinding(sender) {
  return {
    tabId: sender?.tab?.id ?? -1,
  };
}

async function notifyPendingCredentialBanner(tabId) {
  try {
    await chrome.tabs.sendMessage(tabId, { type: MSG.REFRESH_CREDENTIAL_SAVE_BANNER });
  } catch {
    // The destination may not permit content scripts or may still be loading.
  }
}

function pendingCredentialBannerData(pending, binding) {
  if (!pending) return { pending: null };
  const entries = store.getEntriesForDomain(pending.url);
  const alreadySaved = entries.some((entry) =>
    entry.username === pending.username && entry.password === pending.password);
  if (alreadySaved) {
    pendingCredentialSaves.delete(pending.id, binding);
    return { pending: null, alreadySaved: true };
  }
  return {
    pending: {
      id: pending.id,
      expiresAt: pending.expiresAt,
      username: pending.username,
      url: pending.url,
      entries: entries.map(store.toEntrySummary),
      groups: store.getGroups(),
    },
  };
}

function resolvePendingCredential(sender, value) {
  if (value === undefined || value === null || value === '') return null;
  const id = boundedString(value, 'pending credential id');
  requirePageUrl(sender);
  const binding = pendingCredentialBinding(sender);
  const pending = pendingCredentialSaves.get(id, binding);
  if (!pending) throw new Error('Pending credentials expired; submit the login form again');
  return { ...pending, binding };
}

function clearFillCapabilities() {
  fillSessions.clear();
  manualFillSessions.clear();
  pendingCredentialSaves.clear();
}
