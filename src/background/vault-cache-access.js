import {
  clearCachedVault,
  getCachedVault,
  saveCachedVault,
  saveVaultBackup,
} from '../lib/vault-cache.js';

export async function safeGetCachedVault(url) {
  try {
    return await getCachedVault(url);
  } catch {
    return null;
  }
}

export async function safeSaveCachedVault(url, buffer, etag) {
  try {
    await saveCachedVault(url, buffer, etag);
    return true;
  } catch {
    // Caching is an optimization; IndexedDB failure must not block unlock/save.
    return false;
  }
}

export async function safeSaveVaultBackup(url, buffer, etag, reason) {
  try {
    await saveVaultBackup(url, buffer, etag, reason);
  } catch {
    // Backup retention is best-effort and must not make a successful remote
    // write look like a failure.
  }
}

export async function safeClearCachedVault() {
  try {
    await clearCachedVault();
  } catch {
    // A stale encrypted cache is ignored when its URL no longer matches.
  }
}
