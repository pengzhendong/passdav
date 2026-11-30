import * as store from '../lib/kdbx-store.js';
import * as cred from '../lib/credentials.js';
import { assertSafeWebdavUrl, fetchKdbx, putKdbx, putNewKdbx, sameEntityTag } from '../lib/webdav.js';
import {
  clearArgon2Session,
  commitArgon2Session,
  consumeArgon2Timings,
  discardPendingArgon2Session,
  ensureArgon2,
  runArgon2Operation,
} from '../lib/argon2-inject.js';
import { decodeLocalKeyFileBase64 } from '../lib/local-keyfile.js';
import { getVaultBackup, saveVaultBackup } from '../lib/vault-cache.js';
import { boundedLocalKeyFileBase64, boundedString } from './message-guards.js';
import {
  safeGetCachedVault,
  safeSaveCachedVault,
  safeSaveVaultBackup,
} from './vault-cache-access.js';

export function createVaultWriteController({
  clearFillCapabilities,
  joinUrl,
  markActivity,
  persistQueue,
  setVaultWriteIndicator,
  vaultSession,
}) {
  function queueVaultWrite(mutate, { onMutated = null } = {}) {
    const run = async () => {
      if (!vaultSession.canWrite()) {
        throw new Error(vaultSession.getReadOnlyReason() || 'This Vault session is read-only. Reconnect to WebDAV or use a server that provides ETag, then unlock again before saving.');
      }
      await markActivity();
      let mutated = false;
      try {
        mutated = true;
        const result = await mutate();
        vaultSession.clearWriteError();
        void setVaultWriteIndicator('syncing');
        if (onMutated) {
          try {
            onMutated(result);
          } catch {
            // Persistence continues if an editor closed before acknowledgement.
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
      if (!password) throw new Error('Enter a KDBX master password');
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
        vaultSession.assertCurrent(createGeneration);
        const uploaded = await putNewKdbx(fullUrl, auth, candidate.buffer);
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
    return persistQueue.enqueue(run, waitOptions());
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
      }

      await markActivity();
      const cfg = await cred.getConfig();
      const expected = msg.expectedConfig;
      if (expected && (
        joinUrl(expected.url, expected.kdbxPath) !== joinUrl(cfg.url, cfg.kdbxPath)
        || expected.keyfilePath !== String(cfg.keyfilePath || '').replace(/^\/+/, '')
      )) {
        throw new Error('The Vault connection changed. Reload settings before applying database protection.');
      }
      const auth = await cred.getWebdavAuth();
      if (!auth) throw new Error('No WebDAV credentials for database credential change');
      const fullUrl = joinUrl(cfg.url, cfg.kdbxPath);
      const activeEtag = vaultWasLoaded ? store.getEtag() : null;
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
        discardPendingArgon2Session();
      }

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
    return persistQueue.enqueue(run, waitOptions());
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
        throw conflictError('WebDAV changed and no verified common merge base is available');
      }
      const remote = await fetchKdbx(fullUrl, auth);
      if (!remote.buffer || !remote.etag) {
        throw conflictError('WebDAV changed but the newest Vault or its ETag is unavailable');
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

  async function lockAfterSensitiveWrite() {
    vaultSession.invalidateOperations();
    store.clear();
    clearFillCapabilities();
    vaultSession.setReadOnly();
    await Promise.allSettled([cred.lock(), clearArgon2Session()]);
  }

  return {
    queueBackupRestore,
    queueMasterPasswordChange,
    queueVaultCreation,
    queueVaultWrite,
  };
}

function waitOptions() {
  return {
    timeoutMs: 60 * 1000,
    timeoutMessage: 'A previous Vault write is still in progress. Try again after it finishes.',
  };
}

function conflictError(message) {
  const error = new Error(message);
  error.status = 409;
  error.code = 'MERGE_CONFLICT';
  return error;
}

function yieldToEventLoop() {
  return new Promise((resolve) => setTimeout(resolve, 0));
}
