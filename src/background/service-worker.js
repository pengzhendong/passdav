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
import contentStyles from '../content/content.css?inline';

const contentScriptFile = 'passdav-content.js';

let persistQueue = Promise.resolve();
let remoteWriteEnabled = false;
let readOnlyReason = '';
let activeIdleTimeoutSec = 900;
let sessionGeneration = 0;
const fillSessions = createFillSessionStore();
const manualFillSessions = createFillSessionStore({ ttlMs: 10 * 1000 });
const integratedTabs = new Set();
const CUSTOM_FIELDS_KEY = 'passdav:custom-fields';

// On idle timeout, wipe the decrypted vault from memory.
cred.onIdleLock(async () => {
  sessionGeneration += 1;
  store.clear();
  clearFillCapabilities();
  remoteWriteEnabled = false;
  readOnlyReason = '';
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
    activeIdleTimeoutSec = cfg.idleTimeoutSec;
    if (cfg.url) await markActivity(); // start the idle alarm via config presence
  }).catch(() => {});
});

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === 'passdav:idle') {
    void Promise.allSettled([cred.checkIdle(), pruneArgon2Session()]);
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'complete' && integratedTabs.has(tabId)) {
    void ensurePageIntegration(tabId).catch(() => integratedTabs.delete(tabId));
  }
});
chrome.tabs.onRemoved.addListener((tabId) => integratedTabs.delete(tabId));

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
      activeIdleTimeoutSec = cfg.idleTimeoutSec;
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
        readOnly: store.isLoaded() && !remoteWriteEnabled,
        readOnlyReason: store.isLoaded() && !remoteWriteEnabled ? tr(readOnlyReason) : '',
      };
    }

    case MSG.UNLOCK_PROGRESS:
      // Progress messages are sent by the service worker to the popup. Ignore
      // one if it is routed back here by the extension runtime.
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
        await chrome.action.openPopup(Number.isInteger(windowId) ? { windowId } : undefined);
        return { opened: true, mode: 'action-popup' };
      } catch {
        // Chrome made action.openPopup generally available in 127. Keep a
        // secure extension-page fallback for older Chromium installations.
        const currentWindow = Number.isInteger(windowId)
          ? await chrome.windows.get(windowId).catch(() => null)
          : null;
        const width = 320;
        await chrome.windows.create({
          url: chrome.runtime.getURL('src/popup/popup.html?standalone=unlock'),
          type: 'popup',
          focused: true,
          width,
          height: 240,
          left: Number.isFinite(currentWindow?.left) && Number.isFinite(currentWindow?.width)
            ? Math.max(0, currentWindow.left + currentWindow.width - width - 24)
            : undefined,
          top: Number.isFinite(currentWindow?.top) ? Math.max(0, currentWindow.top + 72) : undefined,
        });
        return { opened: true, mode: 'window' };
      }
    }

    case MSG.UNLOCK:
    case MSG.QUICK_UNLOCK: {
      requireExtensionUi(sender);
      const quickUnlockRequested = msg.type === MSG.QUICK_UNLOCK;
      const unlockGeneration = ++sessionGeneration;
      const unlockStartedAt = performance.now();
      consumeArgon2Timings();
      // Do not fetch a new session while a previous write is still in flight.
      // Otherwise the old PUT could finish after the new vault was loaded and
      // attach its ETag to the wrong in-memory session.
      notifyUnlockProgress('Waiting for the previous Vault write to finish…');
      await withTimeout(
        persistQueue,
        60 * 1000,
        'A previous vault write is still in progress. Try again after it finishes.',
      );
      assertCurrentUnlock(unlockGeneration);
      // Start every unlock from a clean, locked state. A failed password
      // attempt must not leave an older decrypted vault available.
      await cred.stopIdleTimer();
      store.clear();
      clearFillCapabilities();
      remoteWriteEnabled = false;
      readOnlyReason = '';
      discardPendingArgon2Session();
      // { password, webdavUser?, webdavPass? }
      const password = quickUnlockRequested ? '' : boundedString(msg.password, 'KDBX password');
      if (msg.webdavUser !== undefined || msg.webdavPass !== undefined) {
        const user = boundedString(msg.webdavUser, 'WebDAV user');
        const pass = boundedString(msg.webdavPass, 'WebDAV password');
        if (!user || !pass) throw new Error('WebDAV user and password are required');
        await cred.saveCredential({ user, pass });
      }
      const cfg = await cred.getConfig();
      activeIdleTimeoutSec = cfg.idleTimeoutSec;
      const auth = await cred.getWebdavAuth();
      if (!auth) throw new Error('No WebDAV credentials. Configure in Options.');
      const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
      const cached = await safeGetCachedVault(fullUrl);
      notifyUnlockProgress(cached && !cfg.keyfilePath
        ? 'Syncing and unlocking the Vault…'
        : 'Downloading and unlocking the Vault…');

      // Start network work first, then use its waiting time for local Argon2.
      // Settled wrappers prevent a fast network rejection from becoming an
      // unhandled promise while the CPU-bound cache decryption is running.
      const vaultRequest = settle(fetchKdbx(fullUrl, auth, cached?.etag || null));
      const keyfileRequest = cfg.keyfilePath && !quickUnlockRequested
        ? settle(fetchKdbx(joinUrl(cfg.url, cfg.keyfilePath), auth))
        : null;
      let cachedKdf = null;
      let cachedPreparation = null;
      let cachedOutcome = null;
      let cacheActivated = false;
      let localReadyMs = null;
      if (cached && !cfg.keyfilePath) {
        assertKdbxFile(cached.buffer, cfg.kdbxPath);
        cachedKdf = store.inspectVaultKdf(cached.buffer);
        assertBrowserSafeKdf(cachedKdf);
        notifyUnlockProgress('Unlocking the Vault…');
        await ensureArgon2();
        await yieldToEventLoop();
        cachedPreparation = settle(runArgon2Operation(
          () => store.prepareVault(cached.buffer, password),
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
          remoteWriteEnabled = false;
          readOnlyReason = 'Checking WebDAV for a newer Vault. Viewing and filling are available; saving is temporarily disabled.';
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
        const canUseCache = canUseCacheAfterRemoteError(cached, Boolean(cfg.keyfilePath), error);
        if (!canUseCache) {
          discardPendingArgon2Session();
          if (cacheActivated) await cred.lock();
          throw error;
        }
        buffer = cached.buffer;
        etag = cached.etag;
        usePreparedCache = true;
        readOnlyReason = 'WebDAV is unavailable. The encrypted cache is open read-only.';
        notifyUnlockProgress(tr('offlineCacheProgress', { size: formatBytes(buffer.byteLength) }));
      }

      let prepared;
      try {
        if (usePreparedCache) {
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
          if (keyfileRequest) {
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
        if (cacheActivated && unlockGeneration === sessionGeneration) await cred.lock();
        const detail = error?.message || String(error);
        if (error?.code === 'InvalidKey') {
          throw new Error(
            `Unable to unlock KDBX: ${detail}. ` +
            `Check the master password${cfg.keyfilePath ? ' and keyfile' : ''}.`,
          );
        }
        // Runtime, file-format and WebAssembly errors are not password errors;
        // keep the original reason visible so troubleshooting is actionable.
        throw new Error(`Unable to unlock KDBX: ${detail}`);
      }
      const quickUnlock = consumeArgon2SessionHit();
      assertCurrentUnlock(unlockGeneration);
      await commitArgon2Session(cfg.idleTimeoutSec);
      if (unlockGeneration !== sessionGeneration) {
        // Explicit lock may race the small session-storage write. Remove any
        // derived key this cancelled unlock could have committed.
        await clearArgon2Session();
        assertCurrentUnlock(unlockGeneration);
      }
      store.setEtag(etag);
      // Cache only a vault that has successfully decrypted. A corrupt remote
      // file with a valid KDBX signature must not replace a known-good cache.
      if (downloaded) await safeSaveCachedVault(fullUrl, buffer, etag);
      remoteWriteEnabled = online && Boolean(etag);
      if (remoteWriteEnabled) {
        readOnlyReason = '';
      } else if (online && !etag) {
        readOnlyReason = 'The WebDAV server did not provide an ETag, so this session is read-only to prevent unsafe overwrites.';
        notifyUnlockProgress('WebDAV returned no ETag; this session is read-only to prevent unsafe overwrites.');
      }
      clearFillCapabilities();
      await markActivity();
      let urlNormalization = { entries: 0, revisions: 0, urls: 0 };
      const pendingUrlNormalization = store.previewUrlOriginNormalization();
      if (remoteWriteEnabled && pendingUrlNormalization.entries > 0) {
        notifyUnlockProgress('Normalizing Vault URLs…');
        urlNormalization = await queueVaultWrite(() => store.normalizeAllEntryUrlsToOrigins());
      }
      if (quickUnlock) notifyUnlockProgress('Quick Unlock complete.');
      const argon2 = consumeArgon2Timings();
      return {
        unlocked: true,
        readOnly: !remoteWriteEnabled,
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
      await persistQueue;
      await cred.lock();
      store.clear();
      clearFillCapabilities();
      remoteWriteEnabled = false;
      readOnlyReason = '';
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
      const id = await queueVaultWrite(() => store.addEntry({
        title,
        username,
        password,
        url,
        additionalUrls,
        notes,
        groupId,
        totp,
        attributes,
      }));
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
      const pageUrl = requirePageUrl(sender, msg.url);
      const username = boundedString(msg.username, 'username');
      const password = boundedString(msg.password, 'password');
      const groupId = msg.groupId === undefined ? '' : boundedString(msg.groupId, 'group id');
      const id = await queueVaultWrite(() =>
        store.addEntry({ username, password, url: pageUrl, groupId }));
      return { id };
    }

    case MSG.UPDATE_ENTRY: {
      const pageUrl = requirePageUrl(sender, msg.url);
      const entryId = boundedString(msg.entryId, 'entry id');
      const username = boundedString(msg.username, 'username');
      const password = boundedString(msg.password, 'password');
      await queueVaultWrite(async () => {
        if (!store.entryMatchesUrl(entryId, pageUrl)) throw new Error('Entry does not match this page');
        await store.updateEntry(entryId, { username, password, url: pageUrl });
      });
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
        await withTimeout(
          persistQueue,
          60 * 1000,
          'A Vault write is still in progress. Save settings again after it finishes.',
        );
      }
      await cred.saveConfig(msg.config);
      activeIdleTimeoutSec = (await cred.getConfig()).idleTimeoutSec;
      if (vaultChanged) {
        await safeClearCachedVault();
        await cred.lock();
        store.clear();
        clearFillCapabilities();
        remoteWriteEnabled = false;
        readOnlyReason = '';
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

function requirePageUrl(sender, fallback) {
  const pageUrl = canonicalPageUrl(sender?.url)
    || canonicalPageUrl(sender?.tab?.url)
    || canonicalPageUrl(fallback);
  if (!pageUrl) throw new Error('Request must originate from an HTTP(S) page');
  return pageUrl;
}

function requirePageOrigin(sender) {
  return new URL(requirePageUrl(sender)).origin;
}

function requireExtensionUi(sender) {
  const expectedPrefix = `chrome-extension://${chrome.runtime.id}/`;
  if (typeof sender?.url !== 'string' || !sender.url.startsWith(expectedPrefix)) {
    throw new Error('This operation is available only from the PassDav UI');
  }
}

function boundedString(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} must be text`);
  if (value.length > 64 * 1024) throw new Error(`${label} is too long`);
  return value;
}

function boundedAttachmentData(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} must be text`);
  if (value.length > 7 * 1024 * 1024) throw new Error(`${label} is too large`);
  return value;
}

function normalizeAdditionalAttributes(value) {
  if (!Array.isArray(value)) throw new Error('Additional attributes must be a list');
  if (value.length > 100) throw new Error('Too many additional attributes');
  return value.map((attribute, index) => {
    const name = boundedString(attribute?.name, `attribute ${index + 1} name`).trim();
    const attributeValue = boundedString(attribute?.value, `${name || `attribute ${index + 1}`} value`);
    return { name, value: attributeValue, protected: attribute?.protected === true };
  });
}

function normalizeAdditionalUrls(value) {
  if (!Array.isArray(value)) throw new Error('Additional URLs must be a list');
  if (value.length > 32) throw new Error('Too many additional URLs');
  return value.map((url, index) => {
    const result = boundedString(url, `additional URL ${index + 1}`).trim();
    if (result.length > 8192) throw new Error(`Additional URL ${index + 1} is too long`);
    return result;
  }).filter(Boolean);
}

function normalizeCustomFields(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Custom fields must be an object');
  }
  const selector = (field) => {
    if (field === null || field === undefined || field === '') return null;
    const result = boundedString(field, 'custom field selector').trim();
    if (result.length > 4096) throw new Error('Custom field selector is too long');
    return result || null;
  };
  const stringFields = Array.isArray(value.stringFieldSelectors) ? value.stringFieldSelectors : [];
  if (stringFields.length > 100) throw new Error('Too many custom string fields');
  return {
    usernameSelector: selector(value.usernameSelector),
    passwordSelector: selector(value.passwordSelector),
    totpSelector: selector(value.totpSelector),
    submitSelector: selector(value.submitSelector),
    stringFieldSelectors: stringFields.map(selector).filter(Boolean),
  };
}

function notifyUnlockProgress(text, detail = {}) {
  chrome.runtime.sendMessage({ type: MSG.UNLOCK_PROGRESS, text: tr(text), ...detail }, () => {
    // Reading lastError prevents Chrome from logging an unhandled error when
    // the popup was closed while an unlock request was still running.
    void chrome.runtime.lastError;
  });
}

function assertCurrentUnlock(generation) {
  if (generation !== sessionGeneration) throw new Error('Unlock was cancelled');
}

function withTimeout(promise, milliseconds, message) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), milliseconds);
  });
  return Promise.race([Promise.resolve(promise), timeout]).finally(() => clearTimeout(timer));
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
    await touchArgon2Session(activeIdleTimeoutSec);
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
function queueVaultWrite(mutate) {
  const run = async () => {
    if (!remoteWriteEnabled) {
      throw new Error(readOnlyReason || 'This Vault session is read-only. Reconnect to WebDAV or use a server that provides ETag, then unlock again before saving.');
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
      await persistVaultNow();
      await markActivity();
      return result;
    } catch (error) {
      if (!mutated) throw error;
      store.clear();
      clearFillCapabilities();
      remoteWriteEnabled = false;
      readOnlyReason = '';
      await cred.lock();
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
  const task = persistQueue.then(run, run);
  persistQueue = task.catch(() => {});
  return task;
}

function queueVaultCreation(msg) {
  const previousWrites = withTimeout(
    persistQueue,
    60 * 1000,
    'A previous Vault write is still in progress. Try again after it finishes.',
  );
  const run = async () => {
    const createGeneration = ++sessionGeneration;
    const password = boundedString(msg.password, 'KDBX password');
    const confirmation = boundedString(msg.passwordConfirmation, 'KDBX password confirmation');
    const name = boundedString(msg.name || 'Passwords', 'database name').trim() || 'Passwords';
    if (password !== confirmation) throw new Error('The two KDBX passwords do not match');
    if (Array.from(password).length < 12) {
      throw new Error('Use a KDBX master password or passphrase with at least 12 characters');
    }
    if (Array.from(name).length > 128) throw new Error('Database name is too long');

    const cfg = await cred.getConfig();
    activeIdleTimeoutSec = cfg.idleTimeoutSec;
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
      if (createGeneration !== sessionGeneration) {
        discardPendingArgon2Session();
        return { created: true, locked: true, readOnly: true };
      }
      store.activateVault(candidate);
      store.setEtag(uploaded.etag);
      clearFillCapabilities();
      remoteWriteEnabled = Boolean(uploaded.etag);
      readOnlyReason = remoteWriteEnabled
        ? ''
        : 'The database was created, but the WebDAV server did not provide an ETag. This session is read-only to prevent unsafe overwrites.';
      await safeSaveCachedVault(fullUrl, candidate.buffer, uploaded.etag);
      await commitArgon2Session(cfg.idleTimeoutSec);
      await markActivity();
      const argon2 = consumeArgon2Timings();
      return {
        created: true,
        locked: false,
        readOnly: !remoteWriteEnabled,
        kdf: { name: 'Argon2id', memoryMiB: 64, iterations: 3, parallelism: 2 },
        argon2Ms: argon2.reduce((sum, item) => sum + item.deriveMs, 0),
      };
    } catch (error) {
      discardPendingArgon2Session();
      throw error;
    }
  };
  const task = previousWrites.then(run);
  persistQueue = task.catch(() => {});
  return task;
}

function queueMasterPasswordChange(msg) {
  const previousWrites = withTimeout(
    persistQueue,
    60 * 1000,
    'A previous Vault write is still in progress. Try again after it finishes.',
  );
  const run = async () => {
    if (!store.isLoaded()) throw new Error('Unlock the Vault before changing its master password');
    if (!remoteWriteEnabled) {
      throw new Error(readOnlyReason || 'The current Vault session is read-only');
    }
    const currentPassword = boundedString(msg.currentPassword, 'current master password');
    const newPassword = boundedString(msg.newPassword, 'new master password');
    const confirmation = boundedString(msg.passwordConfirmation, 'master password confirmation');
    if (!currentPassword) throw new Error('Enter the current master password');
    if (newPassword !== confirmation) throw new Error('The two new master passwords do not match');
    if (currentPassword === newPassword) throw new Error('Choose a new master password');
    if (Array.from(newPassword).length < 12) {
      throw new Error('Use a new master password or passphrase with at least 12 characters');
    }

    await markActivity();
    const cfg = await cred.getConfig();
    const auth = await cred.getWebdavAuth();
    if (!auth) throw new Error('No WebDAV credentials for password change');
    const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
    const activeEtag = store.getEtag();
    if (!activeEtag) throw new Error('The current Vault has no ETag; refusing an unsafe overwrite');

    // Download the exact encrypted version that will be replaced. Its ETag
    // both detects a stale unlocked session and protects the final PUT.
    const remote = await fetchKdbx(fullUrl, auth);
    if (!remote.buffer || !remote.etag) {
      throw new Error('WebDAV did not return the current encrypted Vault and ETag');
    }
    if (!sameEntityTag(remote.etag, activeEtag)) {
      await lockAfterSensitiveWrite();
      throw new Error('Vault changed on the server; locked without changing its password');
    }

    consumeArgon2Timings();
    discardPendingArgon2Session();
    await ensureArgon2();
    let prepared;
    try {
      prepared = await runArgon2Operation(() =>
        store.prepareMasterPasswordChange(remote.buffer, currentPassword, newPassword));
    } finally {
      // The newly derived result is useful only for the save/reopen proof. It
      // must never become Quick Unlock material before the remote PUT succeeds.
      discardPendingArgon2Session();
    }

    // A password change must have a recoverable old encrypted KDBX before the
    // remote file is touched. A duplicate ETag means that backup already exists.
    await saveVaultBackup(fullUrl, remote.buffer, remote.etag, 'before-password-change');

    let putStarted = false;
    try {
      putStarted = true;
      const uploaded = await putKdbx(fullUrl, auth, prepared.buffer, remote.etag);
      await safeSaveCachedVault(fullUrl, prepared.buffer, uploaded.etag || null);
      await lockAfterSensitiveWrite();
      return { changed: true, locked: true, backupCreated: true };
    } catch (error) {
      if (putStarted) await lockAfterSensitiveWrite();
      if ([409, 412, 423].includes(error?.status)) {
        throw new Error('Vault changed on the server; locked without overwriting the newer file');
      }
      throw new Error(
        `Password change could not be confirmed, so PassDav locked the Vault. ` +
        `${error?.message || String(error)}`,
      );
    }
  };
  const task = previousWrites.then(run);
  persistQueue = task.catch(() => {});
  return task;
}

async function lockAfterSensitiveWrite() {
  sessionGeneration += 1;
  store.clear();
  clearFillCapabilities();
  remoteWriteEnabled = false;
  readOnlyReason = '';
  await Promise.allSettled([cred.lock(), clearArgon2Session()]);
}

async function persistVaultNow() {
  if (!store.isLoaded()) throw new Error('Vault not loaded');
  const cfg = await cred.getConfig();
  const auth = await cred.getWebdavAuth();
  if (!auth) throw new Error('No WebDAV credentials for write-back');
  const { buffer, etag } = await runArgon2Operation(() => store.serializeVault());
  const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
  const previous = await safeGetCachedVault(fullUrl);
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
  if (previous && sameEntityTag(previous.etag, etag)) {
    await safeSaveVaultBackup(fullUrl, previous.buffer, previous.etag, 'before-write');
  }
  await safeSaveCachedVault(fullUrl, finalBuffer, currentEtag);
  store.markRemoteWriteCommitted();
}

function queueBackupRestore(backupId) {
  const run = async () => {
    if (!store.isLoaded() || !remoteWriteEnabled) {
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
  const task = persistQueue.then(run, run);
  persistQueue = task.catch(() => {});
  return task;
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

function clearFillCapabilities() {
  fillSessions.clear();
  manualFillSessions.clear();
}
