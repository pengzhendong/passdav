// PassDav service worker — message hub, vault fetch/decrypt, idle lock.
import { MSG } from '../lib/messages.js';
import * as store from '../lib/kdbx-store.js';
import { assertSafeWebdavUrl, fetchKdbx, putKdbx, putNewKdbx, sameEntityTag } from '../lib/webdav.js';
import * as cred from '../lib/credentials.js';
import {
  clearArgon2Session,
  commitArgon2Session,
  consumeArgon2SessionHit,
  consumeArgon2Timings,
  discardPendingArgon2Session,
  ensureArgon2,
  hasArgon2Session,
  pruneArgon2Session,
  runArgon2Operation,
  touchArgon2Session,
} from '../lib/argon2-inject.js';
import { canonicalPageUrl } from '../lib/url-match.js';
import { createFillSessionStore } from '../lib/fill-session.js';
import { createPendingCredentialStore } from '../lib/pending-credentials.js';
import { decodeLocalKeyFileBase64 } from '../lib/local-keyfile.js';
import {
  clearCachedVault,
  getCachedVault,
  getVaultBackup,
  saveCachedVault,
  saveVaultBackup,
} from '../lib/vault-cache.js';
import { canUseCacheAfterRemoteError, remoteResultUsesCache } from '../lib/unlock-policy.js';
import { parseTotpSeed } from '../lib/totp.js';
import { getLanguage, tr } from '../lib/i18n.js';
import {
  boundedAttachmentData,
  boundedLocalKeyFileBase64,
  boundedString,
  normalizeAdditionalAttributes,
  normalizeAdditionalUrls,
  normalizeCustomFields,
  requireExtensionUi as requireTrustedExtensionUi,
  requirePageOrigin,
  requirePageUrl,
} from './message-guards.js';
import { createSerializedTaskQueue } from './serialized-task-queue.js';
import { createVaultSessionState } from './vault-session-state.js';
import contentStyles from '../content/content.css?inline';

const contentScriptFile = 'passdav-content.js';

const persistQueue = createSerializedTaskQueue();
const vaultSession = createVaultSessionState();
const fillSessions = createFillSessionStore();
const manualFillSessions = createFillSessionStore({ ttlMs: 10 * 1000 });
const pendingCredentialSaves = createPendingCredentialStore();
const integratedTabs = new Set();
const CUSTOM_FIELDS_KEY = 'passdav:custom-fields';

// On idle timeout, wipe the decrypted vault from memory.
cred.onIdleLock(async () => {
  vaultSession.invalidateOperations();
  store.clear();
  clearFillCapabilities();
  vaultSession.setReadOnly();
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
    (err) => sendResponse({ ok: false, error: tr(err?.message || String(err)) }),
  );
  return true;
});

async function handle(msg, sender) {
  switch (msg.type) {
    case MSG.GET_LANGUAGE:
      await cred.getConfig();
      return { language: getLanguage() };

    case MSG.GET_STATE: {
      requireExtensionUi(sender);
      const cfg = await cred.getConfig();
      vaultSession.setIdleTimeout(cfg.idleTimeoutSec);
      const sessionState = vaultSession.snapshot(store.isLoaded());
      return {
        locked: !store.isLoaded(),
        configured: Boolean(cfg.url && cfg.kdbxPath),
        hasKeyfile: Boolean(cfg.keyfilePath),
        strategy: cfg.strategy,
        idleTimeoutSec: cfg.idleTimeoutSec,
        autoSubmit: cfg.autoSubmit,
        autoFillSingleTotp: cfg.autoFillSingleTotp,
        language: cfg.language,
        hasWebdavAuth: await cred.hasWebdavAuth(),
        hasWebdavPermission: await hasWebdavPermission(cfg),
        quickUnlockAvailable: await hasArgon2Session(),
        readOnly: sessionState.readOnly,
        readOnlyReason: tr(sessionState.readOnlyReason),
        writeError: tr(sessionState.writeError),
      };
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
      const quickUnlockRequested = msg.type === MSG.QUICK_UNLOCK;
      const unlockGeneration = vaultSession.beginOperation();
      const unlockStartedAt = performance.now();
      consumeArgon2Timings();
      // Do not fetch a new session while a previous write is still in flight.
      // Otherwise the old PUT could finish after the new vault was loaded and
      // attach its ETag to the wrong in-memory session.
      notifyUnlockProgress('Waiting for the previous Vault write to finish…');
      await persistQueue.wait({
        timeoutMs: 60 * 1000,
        timeoutMessage: 'A previous vault write is still in progress. Try again after it finishes.',
      });
      assertCurrentUnlock(unlockGeneration);
      // Start every unlock from a clean, locked state. A failed password
      // attempt must not leave an older decrypted vault available.
      await cred.stopIdleTimer();
      store.clear();
      clearFillCapabilities();
      vaultSession.setReadOnly();
      discardPendingArgon2Session();
      // { password, webdavUser?, webdavPass? }
      const password = quickUnlockRequested ? '' : boundedString(msg.password, 'KDBX password');
      const localKeyFileBase64 = quickUnlockRequested
        ? ''
        : boundedLocalKeyFileBase64(msg.localKeyFile);
      const hasLocalKeyFile = Boolean(localKeyFileBase64);
      if (msg.webdavUser !== undefined || msg.webdavPass !== undefined) {
        const user = boundedString(msg.webdavUser, 'WebDAV user');
        const pass = boundedString(msg.webdavPass, 'WebDAV password');
        if (!user || !pass) throw new Error('WebDAV user and password are required');
        await cred.saveCredential({ user, pass });
      }
      const cfg = await cred.getConfig();
      vaultSession.setIdleTimeout(cfg.idleTimeoutSec);
      const auth = await cred.getWebdavAuth();
      if (!auth) throw new Error('No WebDAV credentials. Configure in Options.');
      const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
      const cached = await safeGetCachedVault(fullUrl);
      const needsRemoteKeyFile = Boolean(cfg.keyfilePath && !hasLocalKeyFile && !quickUnlockRequested);
      const canPrepareCachedVault = Boolean(cached && !needsRemoteKeyFile);
      notifyUnlockProgress(canPrepareCachedVault
        ? 'Syncing and unlocking the Vault…'
        : 'Downloading and unlocking the Vault…');

      // Start network work first, then use its waiting time for local Argon2.
      // Settled wrappers prevent a fast network rejection from becoming an
      // unhandled promise while the CPU-bound cache decryption is running.
      const vaultRequest = settle(fetchKdbx(fullUrl, auth, cached?.etag || null));
      const keyfileRequest = needsRemoteKeyFile
        ? settle(fetchKdbx(joinUrl(cfg.url, cfg.keyfilePath), auth))
        : null;
      let cachedKdf = null;
      let cachedPreparation = null;
      let cachedOutcome = null;
      let cacheActivated = false;
      let localReadyMs = null;
      if (canPrepareCachedVault) {
        assertKdbxFile(cached.buffer, cfg.kdbxPath);
        cachedKdf = store.inspectVaultKdf(cached.buffer);
        assertBrowserSafeKdf(cachedKdf);
        notifyUnlockProgress('Unlocking the Vault…');
        await ensureArgon2();
        await yieldToEventLoop();
        cachedPreparation = settle(runArgon2Operation(
          () => store.prepareVault(
            cached.buffer,
            password,
            hasLocalKeyFile ? decodeLocalKeyFileBase64(localKeyFileBase64) : null,
          ),
          { sessionUnlock: quickUnlockRequested },
        ));

        // A successfully decrypted local KDBX is immediately useful for reads.
        // Keep writes disabled until the conditional WebDAV request confirms
        // that this exact ETag is still current, preventing stale overwrites.
        cachedOutcome = await cachedPreparation;
        if (!cachedOutcome.error) {
          assertCurrentUnlock(unlockGeneration);
          store.activateVault(cachedOutcome.value);
          store.setEtag(cached.etag);
          clearFillCapabilities();
          vaultSession.setReadOnly('Checking WebDAV for a newer Vault. Viewing and filling are available; saving is temporarily disabled.');
          await markActivity();
          localReadyMs = Math.round(performance.now() - unlockStartedAt);
          cacheActivated = true;
          notifyUnlockProgress('Vault unlocked; finishing sync in read-only mode…', {
            stage: 'local-ready',
            localReadyMs,
          });
        }
      }

      let buffer;
      let etag;
      let downloaded = false;
      let online = false;
      let usePreparedCache = false;
      let decryptMs = 0;
      const vaultOutcome = await vaultRequest;
      assertCurrentUnlock(unlockGeneration);
      if (!vaultOutcome.error) {
        const result = vaultOutcome.value;
        // Some WebDAV servers ignore If-None-Match and return 200 with the
        // same ETag. Treat that as unchanged too, otherwise the common path
        // unnecessarily performs Argon2 twice.
        if (remoteResultUsesCache(cached, result)) {
          buffer = cached.buffer;
          etag = result.etag || cached.etag;
          usePreparedCache = true;
        } else {
          buffer = result.buffer;
          etag = result.etag;
          downloaded = true;
        }
        online = true;
      } else {
        const error = vaultOutcome.error;
        const canUseCache = canUseCacheAfterRemoteError(cached, needsRemoteKeyFile, error);
        if (!canUseCache) {
          discardPendingArgon2Session();
          if (cacheActivated) await cred.lock();
          throw error;
        }
        buffer = cached.buffer;
        etag = cached.etag;
        usePreparedCache = true;
        vaultSession.setReadOnly('WebDAV is unavailable. The encrypted cache is open read-only.');
        notifyUnlockProgress(tr('offlineCacheProgress', { size: formatBytes(buffer.byteLength) }));
      }

      let prepared;
      try {
        if (usePreparedCache && cachedPreparation) {
          const outcome = cachedOutcome || await cachedPreparation;
          if (outcome.error) throw outcome.error;
          prepared = outcome.value;
          decryptMs = outcome.elapsedMs;
        } else {
          // hash-wasm cannot cancel an in-flight Argon2 operation. Let the rare
          // stale-cache attempt finish before decrypting a changed remote file
          // to avoid doubling peak memory use.
          if (cachedPreparation) await cachedPreparation;
          // A changed remote file may reuse the same public KDF parameters but
          // have different credentials. Never carry a pending local result
          // into that second decryption.
          discardPendingArgon2Session();
          assertKdbxFile(buffer, cfg.kdbxPath);
          const kdf = store.inspectVaultKdf(buffer);
          assertBrowserSafeKdf(kdf);
          notifyUnlockProgress('The Vault changed; unlocking the new version…');
          let keyFile = null;
          if (hasLocalKeyFile) {
            keyFile = decodeLocalKeyFileBase64(localKeyFileBase64);
          } else if (keyfileRequest) {
            const keyfileOutcome = await keyfileRequest;
            if (keyfileOutcome.error) throw keyfileOutcome.error;
            keyFile = keyfileOutcome.value.buffer;
          }
          const decryptStartedAt = performance.now();
          await ensureArgon2();
          await yieldToEventLoop();
          prepared = await runArgon2Operation(
            () => store.prepareVault(buffer, password, quickUnlockRequested ? null : keyFile),
            { sessionUnlock: quickUnlockRequested },
          );
          decryptMs = performance.now() - decryptStartedAt;
        }
        assertCurrentUnlock(unlockGeneration);
        // The cache may already be active. Replacing it is necessary only when
        // the remote Vault changed (or when no usable cache existed).
        if (!cacheActivated || !usePreparedCache) {
          store.activateVault(prepared);
          clearFillCapabilities();
        }
      } catch (error) {
        discardPendingArgon2Session();
        if (cacheActivated && vaultSession.isCurrent(unlockGeneration)) await cred.lock();
        const detail = error?.message || String(error);
        if (error?.code === 'InvalidKey') {
          throw new Error(
            `Unable to unlock KDBX: ${detail}. ` +
            `Check the master password${cfg.keyfilePath || hasLocalKeyFile ? ' and key file' : ''}.`,
          );
        }
        // Runtime, file-format and WebAssembly errors are not password errors;
        // keep the original reason visible so troubleshooting is actionable.
        throw new Error(`Unable to unlock KDBX: ${detail}`);
      }
      const quickUnlock = consumeArgon2SessionHit();
      assertCurrentUnlock(unlockGeneration);
      await commitArgon2Session(cfg.idleTimeoutSec);
      if (!vaultSession.isCurrent(unlockGeneration)) {
        // Explicit lock may race the small session-storage write. Remove any
        // derived key this cancelled unlock could have committed.
        await clearArgon2Session();
        assertCurrentUnlock(unlockGeneration);
      }
      store.setEtag(etag);
      // Cache only a vault that has successfully decrypted. A corrupt remote
      // file with a valid KDBX signature must not replace a known-good cache.
      if (downloaded) await safeSaveCachedVault(fullUrl, buffer, etag);
      if (online && etag) {
        vaultSession.setWritable();
      } else if (online && !etag) {
        vaultSession.setReadOnly('The WebDAV server did not provide an ETag, so this session is read-only to prevent unsafe overwrites.');
        notifyUnlockProgress('WebDAV returned no ETag; this session is read-only to prevent unsafe overwrites.');
      }
      clearFillCapabilities();
      await markActivity();
      vaultSession.clearWriteError();
      void setVaultWriteIndicator('idle');
      let urlNormalization = { entries: 0, revisions: 0, urls: 0 };
      const pendingUrlNormalization = store.previewUrlOriginNormalization();
      if (vaultSession.canWrite() && pendingUrlNormalization.entries > 0) {
        notifyUnlockProgress('Normalizing Vault URLs…');
        urlNormalization = await queueVaultWrite(() => store.normalizeAllEntryUrlsToOrigins());
      }
      if (quickUnlock) notifyUnlockProgress('Quick Unlock complete.');
      const argon2 = consumeArgon2Timings();
      return {
        unlocked: true,
        readOnly: !vaultSession.canWrite(),
        quickUnlock,
        urlNormalization,
        timings: {
          totalMs: Math.round(performance.now() - unlockStartedAt),
          webdavMs: Math.round(vaultOutcome.elapsedMs),
          decryptMs: Math.round(decryptMs),
          localReadyMs,
          argon2Ms: argon2.reduce((sum, item) => sum + item.deriveMs, 0),
          argon2Runs: argon2.filter((item) => item.source === 'full').length,
        },
      };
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
      return queueVaultCreation(msg);
    }

    case MSG.CHANGE_MASTER_PASSWORD: {
      requireExtensionUi(sender);
      return queueMasterPasswordChange(msg);
    }

    case MSG.GET_ALL_ENTRIES:
      requireExtensionUi(sender);
      return store.getAllEntrySummariesForUi();

    case MSG.GET_ENTRY_PASSWORD: {
      requireExtensionUi(sender);
      const entry = store.getEntryById(msg.entryId);
      if (!entry) throw new Error('Entry not found');
      await markActivity();
      return { password: entry.password };
    }

    case MSG.GET_ENTRY_EDITOR_DATA: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      const entry = store.getEntryById(entryId);
      if (!entry) throw new Error('Entry not found');
      await markActivity();
      return {
        entry: {
          id: entry.id,
          title: entry.title,
          username: entry.username,
          url: entry.url,
          additionalUrls: entry.additionalUrls || [],
          notes: entry.notes,
          groupId: entry.groupId,
          hasPassword: Boolean(entry.password),
          hasTotp: Boolean(entry.totp),
          totpValue: entry.totp || '',
        },
        attributes: store.getEntryAdditionalAttributes(entryId) || [],
        metadata: store.getEntryMetadata(entryId),
        history: store.getEntryHistory(entryId) || [],
        groups: store.getGroups(),
      };
    }

    case MSG.GET_ENTRY_CREATE_DATA: {
      requireExtensionUi(sender);
      if (!store.isLoaded()) throw new Error('Unlock the Vault before creating an entry');
      await markActivity();
      return { groups: store.getGroups() };
    }

    case MSG.CREATE_ENTRY_DETAILS: {
      requireExtensionUi(sender);
      const title = boundedString(msg.title, 'title');
      const username = boundedString(msg.username, 'username');
      const password = boundedString(msg.password, 'password');
      const url = boundedString(msg.url, 'URL');
      const additionalUrls = normalizeAdditionalUrls(msg.additionalUrls);
      const notes = boundedString(msg.notes, 'notes');
      const groupId = boundedString(msg.groupId, 'group id');
      const attributes = normalizeAdditionalAttributes(msg.attributes);
      const totp = boundedString(msg.totpValue || '', 'TOTP secret').trim();
      if (totp.length > 8192) throw new Error('TOTP value is too long');
      if (totp && !parseTotpSeed(totp)) {
        throw new Error('Invalid TOTP secret. Paste a Base32 secret or an otpauth:// URI.');
      }
      const writeRequestId = msg.writeRequestId === undefined
        ? ''
        : boundedString(msg.writeRequestId, 'write request id');
      const id = await queueVaultWrite(
        () => store.addEntry({
          title,
          username,
          password,
          url,
          additionalUrls,
          notes,
          groupId,
          totp,
          attributes,
        }),
        {
          onMutated: (entryId) => notifyVaultWriteStatus(writeRequestId, 'accepted', { entryId }),
        },
      );
      return { created: true, entryId: id };
    }

    case MSG.UPDATE_ENTRY_DETAILS: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      const title = boundedString(msg.title, 'title');
      const username = boundedString(msg.username, 'username');
      const url = boundedString(msg.url, 'URL');
      const additionalUrls = normalizeAdditionalUrls(msg.additionalUrls);
      const notes = boundedString(msg.notes, 'notes');
      const groupId = boundedString(msg.groupId, 'group id');
      const attributes = normalizeAdditionalAttributes(msg.attributes);
      const fields = { title, username, url, additionalUrls, notes, groupId, attributes };
      if (msg.passwordChanged === true) fields.password = boundedString(msg.password, 'password');
      const totpAction = msg.totpAction || 'keep';
      if (!['keep', 'set', 'remove'].includes(totpAction)) throw new Error('Invalid TOTP action');
      if (totpAction === 'remove') fields.totp = '';
      if (totpAction === 'set') {
        const value = boundedString(msg.totpValue, 'TOTP secret').trim();
        if (value.length > 8192) throw new Error('TOTP value is too long');
        if (!parseTotpSeed(value)) {
          throw new Error('Invalid TOTP secret. Paste a Base32 secret or an otpauth:// URI.');
        }
        fields.totp = value;
      }
      const updated = await queueVaultWrite(() => store.updateEntry(entryId, fields));
      return { updated: updated !== false };
    }

    case MSG.DELETE_ENTRY: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      await queueVaultWrite(() => store.deleteEntryToRecycleBin(entryId));
      return { deleted: true, recycled: true };
    }

    case MSG.GET_RECYCLE_BIN:
      requireExtensionUi(sender);
      if (!store.isLoaded()) throw new Error('Unlock the Vault to view the recycle bin');
      await markActivity();
      return { entries: store.getRecycledEntrySummaries() };

    case MSG.RESTORE_RECYCLED_ENTRY: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      await queueVaultWrite(() => store.restoreRecycledEntry(entryId));
      return { restored: true };
    }

    case MSG.GET_ENTRY_HISTORY: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      const history = store.getEntryHistory(entryId);
      if (!history) throw new Error('Entry not found');
      await markActivity();
      return { history };
    }

    case MSG.GET_PASSWORD_HEALTH:
      requireExtensionUi(sender);
      if (!store.isLoaded()) throw new Error('Unlock the Vault to run the offline health report');
      await markActivity();
      return store.getPasswordHealthReport();

    case MSG.GET_ENTRY_ATTACHMENT: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      const name = boundedString(msg.name, 'attachment name');
      const attachment = store.getEntryAttachment(entryId, name);
      if (!attachment) throw new Error('Attachment not found');
      await markActivity();
      return attachment;
    }

    case MSG.ADD_ENTRY_ATTACHMENTS: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      if (!Array.isArray(msg.attachments) || msg.attachments.length > 10) {
        throw new Error('Invalid attachment list');
      }
      const encodedTotal = msg.attachments.reduce(
        (total, attachment) => total + (typeof attachment?.base64 === 'string' ? attachment.base64.length : 0),
        0,
      );
      if (encodedTotal > 14 * 1024 * 1024) throw new Error('Attachments exceed the 10 MB batch limit');
      const attachments = msg.attachments.map((attachment, index) => ({
        name: boundedString(attachment?.name, `attachment ${index + 1} name`),
        base64: boundedAttachmentData(attachment?.base64, `attachment ${index + 1} data`),
      }));
      await queueVaultWrite(() => store.addEntryAttachments(entryId, attachments));
      return { added: attachments.length };
    }

    case MSG.REMOVE_ENTRY_ATTACHMENT: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      const name = boundedString(msg.name, 'attachment name');
      await queueVaultWrite(() => store.removeEntryAttachment(entryId, name));
      return { removed: true };
    }

    case MSG.RESTORE_ENTRY_HISTORY: {
      requireExtensionUi(sender);
      const entryId = boundedString(msg.entryId, 'entry id');
      const revisionIndex = Number(msg.revisionIndex);
      const modifiedAt = boundedString(msg.modifiedAt || '', 'revision timestamp');
      await queueVaultWrite(() => store.restoreEntryHistory(entryId, revisionIndex, modifiedAt));
      return { restored: true };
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
          2,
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
      const cfg = await cred.getConfig();
      return {
        entry: {
          id: entry.id,
          title: entry.title,
          username: entry.username,
          password: entry.password,
          hasTotp: Boolean(entry.totp),
        },
        autoSubmit: cfg.autoSubmit,
        autoFillSingleTotp: cfg.autoFillSingleTotp,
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
      if (!store.entryMatchesUrl(entry.id, pageUrl)
          && !manualFillSessions.consume(
            msg.manualFillToken,
            manualFillBinding(binding.tabId, pageUrl, entry.id),
          )) {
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

    case MSG.SAVE_CONFIG: {
      requireExtensionUi(sender);
      const previous = await cred.getConfig();
      if (msg.config?.url) {
        assertSafeWebdavUrl(joinUrl(msg.config.url, msg.config.kdbxPath));
        if (msg.config.keyfilePath) assertSafeWebdavUrl(joinUrl(msg.config.url, msg.config.keyfilePath));
      }
      const vaultChanged = joinUrl(previous.url, previous.kdbxPath)
        !== joinUrl(msg.config?.url, msg.config?.kdbxPath);
      if (vaultChanged) {
        await persistQueue.wait({
          timeoutMs: 60 * 1000,
          timeoutMessage: 'A Vault write is still in progress. Save settings again after it finishes.',
        });
      }
      await cred.saveConfig(msg.config);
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
      return { saved: true };
    }

    case MSG.GET_CONFIG: {
      requireExtensionUi(sender);
      const cfg = await cred.getConfig();
      const auth = await cred.getWebdavAuth();
      return { config: { ...cfg, webdavUser: auth?.user || cfg.webdavUser || '' } };
    }

    case MSG.SAVE_CREDENTIAL:
      requireExtensionUi(sender);
      {
        const user = boundedString(msg.webdavUser, 'WebDAV user');
        const pass = boundedString(msg.webdavPass, 'WebDAV password');
        if (!user || !pass) throw new Error('WebDAV user and password are required');
        await cred.saveCredential({ user, pass });
      }
      return { saved: true };

    case MSG.CLEAR_CREDENTIAL:
      requireExtensionUi(sender);
      await cred.clearCredential();
      return { cleared: true };

    case MSG.RESTORE_BACKUP: {
      requireExtensionUi(sender);
      return queueBackupRestore(boundedString(msg.backupId, 'backup id'));
    }

    default:
      throw new Error('Unknown message: ' + msg.type);
  }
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

/** Ensure a successful WebDAV response is really a KeePass database. */
function assertKdbxFile(buffer, path) {
  const signature = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
  const bytes = new Uint8Array(buffer || new ArrayBuffer(0), 0, Math.min(8, buffer?.byteLength || 0));
  const valid = bytes.length === signature.length && signature.every((value, index) => bytes[index] === value);
  if (!valid) {
    throw new Error(
      `Downloaded file is not a KDBX database (${path || 'vault path'}). ` +
      'Check the Vault path; do not use the WebDAV admin page URL.',
    );
  }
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

function assertCurrentUnlock(generation) {
  vaultSession.assertCurrent(generation);
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function describeKdf(kdf) {
  if (kdf?.name === 'Argon2d' || kdf?.name === 'Argon2id') {
    const memoryMiB = Number.isFinite(kdf.memoryKiB) ? kdf.memoryKiB / 1024 : 0;
    return `${kdf.name}: ${memoryMiB.toFixed(0)} MB, ${kdf.iterations || '?'} 轮, 并行度 ${kdf.parallelism || '?'}`;
  }
  if (kdf?.name === 'AES-KDF') return `AES-KDF: ${kdf.rounds || '?'} 轮`;
  return kdf?.name || '未知 KDF';
}

function assertBrowserSafeKdf(kdf) {
  if (kdf?.name !== 'Argon2d' && kdf?.name !== 'Argon2id') return;
  const memoryKiB = Number(kdf.memoryKiB);
  const iterations = Number(kdf.iterations);
  const parallelism = Number(kdf.parallelism);
  const memoryLimitKiB = 256 * 1024;
  // Argon2 work scales roughly with memory × iterations. On the target machine
  // 64 MiB × 41 iterations completes in about 2.8 seconds, so allow up to an
  // 8 GiB-equivalent workload while still rejecting settings likely to freeze
  // an MV3 service worker for an unreasonable time.
  const workLimitKiB = 8 * 1024 * 1024;
  const unsafe = !Number.isFinite(memoryKiB)
    || !Number.isFinite(iterations)
    || !Number.isFinite(parallelism)
    || memoryKiB > memoryLimitKiB
    || iterations > 100
    || parallelism > 4
    || memoryKiB * iterations > workLimitKiB;
  if (unsafe) {
    throw new Error(
      `KDBX ${describeKdf(kdf)} exceeds this browser extension's safe Argon2 limit. ` +
      'Reduce the database KDF memory/iterations in KeePass or KeePassXC, save it, and upload the updated vault.',
    );
  }
}

function yieldToEventLoop() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

function settle(promise) {
  const startedAt = performance.now();
  return Promise.resolve(promise).then(
    (value) => ({ value, error: null, elapsedMs: performance.now() - startedAt }),
    (error) => ({ value: null, error, elapsedMs: performance.now() - startedAt }),
  );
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
function queueVaultWrite(mutate, { onMutated = null } = {}) {
  const run = async () => {
    if (!vaultSession.canWrite()) {
      throw new Error(vaultSession.getReadOnlyReason() || 'This Vault session is read-only. Reconnect to WebDAV or use a server that provides ETag, then unlock again before saving.');
    }
    // The save was initiated by a real user action; refresh the idle deadline
    // before serializing or uploading so the idle alarm cannot race the write.
    await markActivity();
    let mutated = false;
    try {
      // Treat the operation as dirty before entering application mutation
      // code: a thrown exception can still happen after a partial mutation.
      mutated = true;
      const result = await mutate();
      vaultSession.clearWriteError();
      void setVaultWriteIndicator('syncing');
      if (onMutated) {
        try {
          onMutated(result);
        } catch {
          // Persistence must continue even if an editor closed before it
          // received the optimistic acknowledgement.
        }
      }
      await persistVaultNow();
      await markActivity();
      void setVaultWriteIndicator('idle');
      return result;
    } catch (error) {
      if (!mutated) throw error;
      store.clear();
      clearFillCapabilities();
      vaultSession.setReadOnly();
      await cred.lock();
      vaultSession.setWriteError('Background Vault sync failed. Unlock PassDav and verify the entry before trying again.');
      void setVaultWriteIndicator('failed', error?.message || String(error));
      if ([409, 412, 423].includes(error?.status)) {
        if (error?.code === 'MERGE_CONFLICT') throw new Error(error.message);
        throw new Error('Vault changed on the server; locked without overwriting the newer file');
      }
      throw new Error(
        `Saving the Vault failed, so PassDav locked and discarded the unsaved in-memory change. ` +
        `${error?.message || String(error)}`,
      );
    }
  };
  return persistQueue.enqueue(run);
}

function queueVaultCreation(msg) {
  const run = async () => {
    const createGeneration = vaultSession.beginOperation();
    const password = boundedString(msg.password, 'KDBX password');
    const confirmation = boundedString(msg.passwordConfirmation, 'KDBX password confirmation');
    const name = boundedString(msg.name || 'Passwords', 'database name').trim() || 'Passwords';
    if (password !== confirmation) throw new Error('The two KDBX passwords do not match');
    if (Array.from(password).length < 12) {
      throw new Error('Use a KDBX master password or passphrase with at least 12 characters');
    }
    if (Array.from(name).length > 128) throw new Error('Database name is too long');

    const cfg = await cred.getConfig();
    vaultSession.setIdleTimeout(cfg.idleTimeoutSec);
    if (!cfg.url || !cfg.kdbxPath) throw new Error('Save the WebDAV Base URL and Vault path first');
    if (cfg.keyfilePath) {
      throw new Error('Creating a database in PassDav currently requires Keyfile path to be empty');
    }
    const auth = await cred.getWebdavAuth();
    if (!auth) throw new Error('Save the WebDAV username and password first');
    const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
    assertSafeWebdavUrl(fullUrl);

    consumeArgon2Timings();
    discardPendingArgon2Session();
    await ensureArgon2();
    await yieldToEventLoop();
    try {
      const candidate = await runArgon2Operation(() => store.prepareNewVault(password, name));
      assertCurrentUnlock(createGeneration);
      const uploaded = await putNewKdbx(fullUrl, auth, candidate.buffer);
      // A lock or another unlock may finish while the PUT is in flight. The
      // remote creation has succeeded, but an explicit lock must stay locked.
      if (!vaultSession.isCurrent(createGeneration)) {
        discardPendingArgon2Session();
        return { created: true, locked: true, readOnly: true };
      }
      store.activateVault(candidate);
      store.setEtag(uploaded.etag);
      clearFillCapabilities();
      if (uploaded.etag) {
        vaultSession.setWritable();
      } else {
        vaultSession.setReadOnly('The database was created, but the WebDAV server did not provide an ETag. This session is read-only to prevent unsafe overwrites.');
      }
      await safeSaveCachedVault(fullUrl, candidate.buffer, uploaded.etag);
      await commitArgon2Session(cfg.idleTimeoutSec);
      await markActivity();
      const argon2 = consumeArgon2Timings();
      return {
        created: true,
        locked: false,
        readOnly: !vaultSession.canWrite(),
        kdf: { name: 'Argon2id', memoryMiB: 64, iterations: 3, parallelism: 2 },
        argon2Ms: argon2.reduce((sum, item) => sum + item.deriveMs, 0),
      };
    } catch (error) {
      discardPendingArgon2Session();
      throw error;
    }
  };
  return persistQueue.enqueue(run, {
    timeoutMs: 60 * 1000,
    timeoutMessage: 'A previous Vault write is still in progress. Try again after it finishes.',
  });
}

function queueMasterPasswordChange(msg) {
  const run = async () => {
    const vaultWasLoaded = store.isLoaded();
    const currentPassword = boundedString(msg.currentPassword, 'current master password');
    const newPassword = boundedString(msg.newPassword ?? '', 'new master password');
    const confirmation = boundedString(msg.passwordConfirmation ?? '', 'master password confirmation');
    const currentKeyFileBase64 = boundedLocalKeyFileBase64(msg.currentKeyFileBase64);
    const keyFileBase64 = boundedLocalKeyFileBase64(msg.keyFileBase64);
    const changesPassword = Boolean(newPassword || confirmation);
    const addsKeyFile = Boolean(keyFileBase64);
    if (!changesPassword && !addsKeyFile) throw new Error('No database credential change was requested');
    if (!currentPassword) throw new Error('Enter the current master password');
    if (changesPassword) {
      if (newPassword !== confirmation) throw new Error('The two new master passwords do not match');
      if (currentPassword === newPassword) throw new Error('Choose a new master password');
      if (Array.from(newPassword).length < 12) {
        throw new Error('Use a new master password or passphrase with at least 12 characters');
      }
    }

    await markActivity();
    const cfg = await cred.getConfig();
    const auth = await cred.getWebdavAuth();
    if (!auth) throw new Error('No WebDAV credentials for database credential change');
    const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
    const activeEtag = vaultWasLoaded ? store.getEtag() : null;

    // Download the exact encrypted version that will be replaced. Its ETag
    // both detects a stale unlocked session and protects the final PUT.
    const remote = await fetchKdbx(fullUrl, auth);
    if (!remote.buffer || !remote.etag) {
      throw new Error('WebDAV did not return the current encrypted Vault and ETag');
    }
    if (activeEtag && !sameEntityTag(remote.etag, activeEtag)) {
      await lockAfterSensitiveWrite();
      throw new Error('Vault changed on the server; locked without changing its credentials');
    }

    consumeArgon2Timings();
    discardPendingArgon2Session();
    await ensureArgon2();
    let prepared;
    let currentKeyFile = null;
    let newKeyFile = null;
    try {
      if (currentKeyFileBase64) {
        currentKeyFile = decodeLocalKeyFileBase64(currentKeyFileBase64);
      } else if (!vaultWasLoaded && cfg.keyfilePath) {
        const remoteKeyFile = await fetchKdbx(joinUrl(cfg.url, cfg.keyfilePath), auth);
        if (!remoteKeyFile.buffer) throw new Error('WebDAV did not return the configured current key file');
        currentKeyFile = remoteKeyFile.buffer;
      }
      if (addsKeyFile) newKeyFile = decodeLocalKeyFileBase64(keyFileBase64);
      prepared = await runArgon2Operation(() =>
        store.prepareVaultCredentialChange(remote.buffer, currentPassword, {
          currentKeyFile,
          newPassword: changesPassword ? newPassword : null,
          newKeyFile,
        }));
    } finally {
      if (currentKeyFile) new Uint8Array(currentKeyFile).fill(0);
      if (newKeyFile) new Uint8Array(newKeyFile).fill(0);
      // The newly derived result is useful only for the save/reopen proof. It
      // must never become Quick Unlock material before the remote PUT succeeds.
      discardPendingArgon2Session();
    }

    // A credential change must have a recoverable old encrypted KDBX before the
    // remote file is touched. A duplicate ETag means that backup already exists.
    await saveVaultBackup(fullUrl, remote.buffer, remote.etag, 'before-credentials-change');

    let putStarted = false;
    try {
      putStarted = true;
      const uploaded = await putKdbx(fullUrl, auth, prepared.buffer, remote.etag);
      await safeSaveCachedVault(fullUrl, prepared.buffer, uploaded.etag || null);
      await lockAfterSensitiveWrite();
      return {
        changed: true,
        passwordChanged: changesPassword,
        keyFileAdded: addsKeyFile,
        locked: true,
        backupCreated: true,
      };
    } catch (error) {
      if (putStarted) await lockAfterSensitiveWrite();
      if ([409, 412, 423].includes(error?.status)) {
        throw new Error('Vault changed on the server; locked without overwriting the newer file');
      }
      throw new Error(
        `Database credential change could not be confirmed, so PassDav locked the Vault. ` +
        `${error?.message || String(error)}`,
      );
    }
  };
  return persistQueue.enqueue(run, {
    timeoutMs: 60 * 1000,
    timeoutMessage: 'A previous Vault write is still in progress. Try again after it finishes.',
  });
}

async function lockAfterSensitiveWrite() {
  vaultSession.invalidateOperations();
  store.clear();
  clearFillCapabilities();
  vaultSession.setReadOnly();
  await Promise.allSettled([cred.lock(), clearArgon2Session()]);
}

async function persistVaultNow() {
  if (!store.isLoaded()) throw new Error('Vault not loaded');
  const [cfg, auth] = await Promise.all([cred.getConfig(), cred.getWebdavAuth()]);
  if (!auth) throw new Error('No WebDAV credentials for write-back');
  const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
  const previousRequest = safeGetCachedVault(fullUrl);
  const [{ buffer, etag }, previous] = await Promise.all([
    runArgon2Operation(() => store.serializeVault()),
    previousRequest,
  ]);
  let newEtag;
  let finalBuffer = buffer;
  try {
    newEtag = await putKdbx(fullUrl, auth, buffer, etag);
  } catch (error) {
    if (error?.status !== 412) throw error;
    if (!previous || !sameEntityTag(previous.etag, etag)) {
      await safeSaveVaultBackup(fullUrl, buffer, etag, 'merge-conflict-local');
      const mergeError = new Error('WebDAV changed and no verified common merge base is available');
      mergeError.status = 409;
      mergeError.code = 'MERGE_CONFLICT';
      throw mergeError;
    }
    const remote = await fetchKdbx(fullUrl, auth);
    if (!remote.buffer || !remote.etag) {
      const mergeError = new Error('WebDAV changed but the newest Vault or its ETag is unavailable');
      mergeError.status = 409;
      mergeError.code = 'MERGE_CONFLICT';
      throw mergeError;
    }
    await safeSaveVaultBackup(fullUrl, buffer, etag, 'merge-conflict-local');
    await safeSaveVaultBackup(fullUrl, remote.buffer, remote.etag, 'before-merge');
    try {
      await store.mergeRemoteVaultSafely(previous.buffer.slice(0), remote.buffer.slice(0), remote.etag);
    } catch (mergeError) {
      mergeError.status = 409;
      mergeError.code = 'MERGE_CONFLICT';
      throw mergeError;
    }
    const merged = await runArgon2Operation(() => store.serializeVault());
    finalBuffer = merged.buffer;
    newEtag = await putKdbx(fullUrl, auth, finalBuffer, remote.etag);
  }
  const currentEtag = newEtag.etag || store.getEtag() || etag;
  store.setEtag(currentEtag);
  await Promise.all([
    previous && sameEntityTag(previous.etag, etag)
      ? safeSaveVaultBackup(fullUrl, previous.buffer, previous.etag, 'before-write')
      : Promise.resolve(),
    safeSaveCachedVault(fullUrl, finalBuffer, currentEtag),
  ]);
  store.markRemoteWriteCommitted();
}

function queueBackupRestore(backupId) {
  const run = async () => {
    if (!store.isLoaded() || !vaultSession.canWrite()) {
      throw new Error('Unlock the current Vault with WebDAV online before restoring a backup');
    }
    const cfg = await cred.getConfig();
    const auth = await cred.getWebdavAuth();
    if (!auth) throw new Error('No WebDAV credentials for restore');
    const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
    const backup = await getVaultBackup(backupId);
    if (!backup || backup.url !== fullUrl) throw new Error('Backup not found for this Vault');
    const currentEtag = store.getEtag();
    if (!currentEtag) throw new Error('The current WebDAV Vault has no ETag; refusing an unsafe restore');
    const current = await safeGetCachedVault(fullUrl);
    const uploaded = await putKdbx(fullUrl, auth, backup.buffer, currentEtag);
    if (current && sameEntityTag(current.etag, currentEtag)) {
      await safeSaveVaultBackup(fullUrl, current.buffer, current.etag, 'before-restore');
    }
    await safeSaveCachedVault(fullUrl, backup.buffer, uploaded.etag || currentEtag);
    await cred.lock();
    return { restored: true, locked: true };
  };
  return persistQueue.enqueue(run);
}

async function safeGetCachedVault(url) {
  try {
    return await getCachedVault(url);
  } catch {
    return null;
  }
}

async function safeSaveCachedVault(url, buffer, etag) {
  try {
    await saveCachedVault(url, buffer, etag);
  } catch {
    // Caching is an optimization; IndexedDB failure must not block unlock/save.
  }
}

async function safeSaveVaultBackup(url, buffer, etag, reason) {
  try {
    await saveVaultBackup(url, buffer, etag, reason);
  } catch {
    // Backup retention is best-effort and must not make a successful remote
    // write look like a failure.
  }
}

async function safeClearCachedVault() {
  try {
    await clearCachedVault();
  } catch {
    // A stale encrypted cache is ignored when its URL no longer matches.
  }
}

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
