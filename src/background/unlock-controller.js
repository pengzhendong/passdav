import { MSG } from '../lib/messages.js';
import * as store from '../lib/kdbx-store.js';
import * as cred from '../lib/credentials.js';
import { fetchKdbx } from '../lib/webdav.js';
import {
  clearArgon2Session,
  commitArgon2Session,
  consumeArgon2SessionHit,
  consumeArgon2Timings,
  discardPendingArgon2Session,
  ensureArgon2,
  runArgon2Operation,
} from '../lib/argon2-inject.js';
import { decodeLocalKeyFileBase64 } from '../lib/local-keyfile.js';
import { canUseCacheAfterRemoteError, remoteResultUsesCache } from '../lib/unlock-policy.js';
import { tr } from '../lib/i18n.js';
import { boundedLocalKeyFileBase64, boundedString } from './message-guards.js';

export async function unlockVault(msg, {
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
}) {
  const quickUnlockRequested = msg.type === MSG.QUICK_UNLOCK;
  const unlockGeneration = vaultSession.beginOperation();
  const unlockStartedAt = performance.now();
  consumeArgon2Timings();
  notifyUnlockProgress('Waiting for the previous Vault write to finish…');
  await persistQueue.wait({
    timeoutMs: 60 * 1000,
    timeoutMessage: 'A previous vault write is still in progress. Try again after it finishes.',
  });
  vaultSession.assertCurrent(unlockGeneration);

  await cred.stopIdleTimer();
  store.clear();
  clearFillCapabilities();
  vaultSession.setReadOnly();
  discardPendingArgon2Session();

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

  let completedVaultRequest;
  const vaultRequest = settle(fetchKdbx(fullUrl, auth, cached?.etag || null)).then((outcome) => {
    completedVaultRequest = outcome;
    return outcome;
  });
  const keyfileRequest = needsRemoteKeyFile
    ? settle(fetchKdbx(joinUrl(cfg.url, cfg.keyfilePath), auth))
    : null;
  let cachedOutcome = null;
  let cacheActivated = false;
  let localReadyMs = null;
  let decryptMs = 0;
  if (canPrepareCachedVault) {
    const decryptStartedAt = performance.now();
    await ensureArgon2();
    await yieldToEventLoop();
    vaultSession.assertCurrent(unlockGeneration);

    // A newer version that has already downloaded can be opened directly.
    const remoteVault = completedVaultRequest?.value;
    if (!remoteVault || remoteResultUsesCache(cached, remoteVault)) {
      assertKdbxFile(cached.buffer, cfg.kdbxPath);
      assertBrowserSafeKdf(store.inspectVaultKdf(cached.buffer));
      notifyUnlockProgress('Unlocking the Vault…');
      cachedOutcome = await settle(runArgon2Operation(
        () => store.prepareVault(
          cached.buffer,
          password,
          hasLocalKeyFile ? decodeLocalKeyFileBase64(localKeyFileBase64) : null,
        ),
        { sessionUnlock: quickUnlockRequested },
      ));
      decryptMs += performance.now() - decryptStartedAt;
      if (!cachedOutcome.error) {
        vaultSession.assertCurrent(unlockGeneration);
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
  }

  let buffer;
  let etag;
  let downloaded = false;
  let online = false;
  let usePreparedCache = false;
  let keyfileMs = null;
  const vaultOutcome = await vaultRequest;
  vaultSession.assertCurrent(unlockGeneration);
  if (!vaultOutcome.error) {
    const result = vaultOutcome.value;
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
    if (!canUseCacheAfterRemoteError(cached, needsRemoteKeyFile, error)) {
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
    if (usePreparedCache && cachedOutcome) {
      if (cachedOutcome.error) throw cachedOutcome.error;
      prepared = cachedOutcome.value;
    } else {
      discardPendingArgon2Session();
      assertKdbxFile(buffer, cfg.kdbxPath);
      assertBrowserSafeKdf(store.inspectVaultKdf(buffer));
      notifyUnlockProgress(cached && downloaded
        ? 'The Vault changed; unlocking the new version…'
        : 'Unlocking the Vault…');
      let keyFile = null;
      if (hasLocalKeyFile) {
        keyFile = decodeLocalKeyFileBase64(localKeyFileBase64);
      } else if (keyfileRequest) {
        const keyfileOutcome = await keyfileRequest;
        if (keyfileOutcome.error) throw keyfileOutcome.error;
        keyfileMs = Math.round(keyfileOutcome.elapsedMs);
        keyFile = keyfileOutcome.value.buffer;
      }
      const decryptStartedAt = performance.now();
      await ensureArgon2();
      await yieldToEventLoop();
      prepared = await runArgon2Operation(
        () => store.prepareVault(buffer, password, quickUnlockRequested ? null : keyFile),
        { sessionUnlock: quickUnlockRequested },
      );
      decryptMs += performance.now() - decryptStartedAt;
    }
    vaultSession.assertCurrent(unlockGeneration);
    if (!cacheActivated || !usePreparedCache) {
      store.activateVault(prepared);
      clearFillCapabilities();
    }
  } catch (error) {
    discardPendingArgon2Session();
    if (cacheActivated && vaultSession.isCurrent(unlockGeneration)) await cred.lock();
    const detail = error?.message || String(error);
    if (error?.code === 'KDF_TOO_EXPENSIVE') throw error;
    if (error?.code === 'InvalidKey') {
      throw new Error(
        `Unable to unlock KDBX: ${detail}. ` +
        `Check the master password${cfg.keyfilePath || hasLocalKeyFile ? ' and key file' : ''}.`,
      );
    }
    throw new Error(`Unable to unlock KDBX: ${detail}`);
  }

  const quickUnlock = consumeArgon2SessionHit();
  vaultSession.assertCurrent(unlockGeneration);
  await commitArgon2Session(cfg.idleTimeoutSec);
  if (!vaultSession.isCurrent(unlockGeneration)) {
    await clearArgon2Session();
    vaultSession.assertCurrent(unlockGeneration);
  }
  store.setEtag(etag);
  if (downloaded) await safeSaveCachedVault(fullUrl, buffer, etag);
  if (online && etag) {
    vaultSession.setWritable();
  } else if (online) {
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
      keyfileMs,
      decryptMs: Math.round(decryptMs),
      localReadyMs,
      argon2Ms: argon2.reduce((sum, item) => sum + item.deriveMs, 0),
      argon2Runs: argon2.filter((item) => item.source === 'full').length,
    },
  };
}

export function assertKdbxFile(buffer, path) {
  const signature = [0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5];
  const bytes = new Uint8Array(buffer || new ArrayBuffer(0), 0, Math.min(8, buffer?.byteLength || 0));
  const valid = bytes.length === signature.length
    && signature.every((value, index) => bytes[index] === value);
  if (!valid) {
    throw new Error(
      `Downloaded file is not a KDBX database (${path || 'vault path'}). ` +
      'Check the Vault path; do not use the WebDAV admin page URL.',
    );
  }
}

export function assertBrowserSafeKdf(kdf) {
  if (kdf?.name !== 'Argon2d' && kdf?.name !== 'Argon2id') return;
  const memoryKiB = Number(kdf.memoryKiB);
  const iterations = Number(kdf.iterations);
  const parallelism = Number(kdf.parallelism);
  const limits = {
    memoryKiB: 256 * 1024,
    iterations: 100,
    parallelism: 64,
    workKiB: 8 * 1024 * 1024,
  };
  const invalid = !Number.isFinite(memoryKiB)
    || !Number.isFinite(iterations)
    || !Number.isFinite(parallelism)
    || memoryKiB <= 0
    || iterations <= 0
    || parallelism <= 0;
  const reasons = [];
  if (!invalid) {
    if (memoryKiB > limits.memoryKiB) reasons.push(`memory ${formatMiB(memoryKiB)} > ${formatMiB(limits.memoryKiB)}`);
    if (iterations > limits.iterations) reasons.push(`iterations ${iterations} > ${limits.iterations}`);
    if (parallelism > limits.parallelism) reasons.push(`parallelism ${parallelism} > ${limits.parallelism}`);
    if (memoryKiB * iterations > limits.workKiB) {
      reasons.push(`estimated work ${formatGiB(memoryKiB * iterations)} > ${formatGiB(limits.workKiB)}`);
    }
  }
  if (invalid || reasons.length) {
    const error = new Error(
      'This Vault uses unlock settings that may freeze or crash this browser. ' +
      'Open it in KeePassXC, lower the key derivation strength under Database Settings → Security, save it, and upload it again.',
    );
    error.code = 'KDF_TOO_EXPENSIVE';
    error.technicalDetails = invalid
      ? `${describeKdf(kdf)} · invalid or unsupported parameters`
      : `${describeKdf(kdf)} · ${reasons.join('; ')}`;
    throw error;
  }
}

function formatMiB(memoryKiB) {
  return `${(memoryKiB / 1024).toFixed(0)} MB`;
}

function formatGiB(workKiB) {
  return `${(workKiB / (1024 * 1024)).toFixed(1)} GB`;
}

function describeKdf(kdf) {
  if (kdf?.name === 'Argon2d' || kdf?.name === 'Argon2id') {
    const memoryMiB = Number.isFinite(kdf.memoryKiB) ? kdf.memoryKiB / 1024 : 0;
    return `${kdf.name}: ${memoryMiB.toFixed(0)} MB, ${kdf.iterations || '?'} 轮, 并行度 ${kdf.parallelism || '?'}`;
  }
  if (kdf?.name === 'AES-KDF') return `AES-KDF: ${kdf.rounds || '?'} 轮`;
  return kdf?.name || '未知 KDF';
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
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
