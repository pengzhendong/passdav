// Chrome Sync controller for the encrypted WebDAV connection profile.
//
// Key derivation happens only when the Vault is unlocked with its full master
// password. The derived key lives in service-worker memory until the Vault is
// locked. chrome.storage.sync only ever receives the encrypted envelope.

import * as store from '../lib/kdbx-store.js';
import * as cred from '../lib/credentials.js';
import { CREDENTIAL_STORAGE } from '../lib/messages.js';
import { assertSafeWebdavUrl } from '../lib/webdav.js';
import {
  CONNECTION_SYNC_STORAGE_KEY,
  createConnectionSyncSalt,
  decryptConnectionProfile,
  deriveConnectionSyncMaterial,
  isConnectionSyncEnvelope,
  parseConnectionSyncEnvelope,
  sealConnectionProfile,
  wipeKey,
} from '../lib/connection-sync.js';

let activeMaterial = null;
let lastError = '';

export function clearActiveKey() {
  if (activeMaterial) wipeKey(activeMaterial);
  activeMaterial = null;
}

export async function hasConnectionProfile() {
  try {
    const { [CONNECTION_SYNC_STORAGE_KEY]: envelope } = await chrome.storage.sync.get(CONNECTION_SYNC_STORAGE_KEY);
    return isConnectionSyncEnvelope(envelope);
  } catch {
    return false;
  }
}

export async function getConnectionSyncStatus() {
  let envelope = null;
  try {
    const result = await chrome.storage.sync.get(CONNECTION_SYNC_STORAGE_KEY);
    const candidate = result[CONNECTION_SYNC_STORAGE_KEY];
    if (candidate) envelope = parseConnectionSyncEnvelope(candidate);
  } catch {
    // Report a damaged or unavailable sync area as an empty profile.
  }
  const cfg = await cred.getConfig();
  return {
    enabled: Boolean(cfg.connectionSync),
    configured: Boolean(cfg.url && cfg.kdbxPath),
    unlocked: store.isLoaded(),
    ready: canUseActiveKey(cfg),
    hasProfile: Boolean(envelope),
    updatedAt: envelope?.updatedAt || '',
    error: lastError,
  };
}

/** Turn Chrome Sync on or off. Turning it off removes the synced copy. */
export async function setConnectionSyncEnabled(enabled) {
  const cfg = await cred.getConfig();
  if (!enabled) {
    await cred.saveConfig({ ...cfg, connectionSync: false });
    await chrome.storage.sync.remove(CONNECTION_SYNC_STORAGE_KEY);
    lastError = '';
    return getConnectionSyncStatus();
  }
  if (!cfg.url || !cfg.kdbxPath) {
    throw new Error('Save a WebDAV connection before turning on Chrome Sync.');
  }
  let salt = cfg.connectionSyncSalt;
  if (!salt) {
    salt = createConnectionSyncSalt();
    await cred.saveConfig({ ...cfg, connectionSyncSalt: salt });
  }
  if (!cfg.connectionSync) await cred.saveConfig({ ...cfg, connectionSync: true, connectionSyncSalt: salt });
  const updated = await cred.getConfig();
  if (canUseActiveKey(updated)) {
    await pushCurrentProfile(updated);
    lastError = '';
  }
  return getConnectionSyncStatus();
}

/**
 * Called after a full-master-password unlock. Deriving the session key here
 * makes turning on Chrome Sync later in the same session immediately effective.
 */
export async function onVaultUnlocked(password) {
  if (typeof password !== 'string' || !password) return;
  let cfg = await cred.getConfig();
  if (!cfg.url || !cfg.kdbxPath) return;
  if (!cfg.connectionSyncSalt) {
    await cred.saveConfig({ ...cfg, connectionSyncSalt: createConnectionSyncSalt() });
    cfg = await cred.getConfig();
  }
  const material = await deriveConnectionSyncMaterial(password, cfg.connectionSyncSalt);
  clearActiveKey();
  activeMaterial = material;
  if (cfg.connectionSync) {
    await pushCurrentProfile(cfg);
    lastError = '';
  }
}

/** Update the synced copy after a local connection or credential change, if possible. */
export async function refreshFromCurrentConfig() {
  try {
    const cfg = await cred.getConfig();
    if (cfg.connectionSync && canUseActiveKey(cfg)) {
      await pushCurrentProfile(cfg);
      lastError = '';
    }
  } catch (error) {
    lastError = syncErrorMessage(error);
  }
  return getConnectionSyncStatus();
}

/**
 * Called before the normal unlock path when no local connection exists but a
 * Chrome Sync profile does. The password is verified by decrypting the profile;
 * the same password is then used by the normal KDBX unlock flow.
 */
export async function restoreBeforeUnlock(password) {
  const cfg = await cred.getConfig();
  if (cfg.url && cfg.kdbxPath) return false;
  const { [CONNECTION_SYNC_STORAGE_KEY]: saved } = await chrome.storage.sync.get(CONNECTION_SYNC_STORAGE_KEY);
  if (!saved) return false;
  const envelope = parseConnectionSyncEnvelope(saved, { requireValidKdf: true });
  const profile = await decryptConnectionProfile(envelope, password);
  assertSafeWebdavUrl(profile.url);
  if (profile.keyfilePath) assertSafeWebdavUrl(new URL(profile.keyfilePath, `${profile.url.replace(/\/+$/, '')}/`).href);
  await cred.saveConfig({
    ...cfg,
    url: profile.url,
    kdbxPath: profile.kdbxPath,
    keyfilePath: profile.keyfilePath,
    connectionSync: true,
    connectionSyncSalt: envelope.kdf.salt,
    credentialStorage: CREDENTIAL_STORAGE.LOCAL,
  }, { user: profile.webdavUser, pass: profile.webdavPass });
  lastError = '';
  return true;
}

/**
 * Keep the synced copy aligned after the Vault master password changes. If
 * rotation cannot be completed, remove the old copy so it never remains usable
 * with the previous master password.
 */
export async function onMasterPasswordChanged(password, changed) {
  clearActiveKey();
  if (!changed) return;
  const cfg = await cred.getConfig();
  if (!cfg.connectionSync) return;
  try {
    await chrome.storage.sync.remove(CONNECTION_SYNC_STORAGE_KEY);
    const salt = cfg.connectionSyncSalt || createConnectionSyncSalt();
    if (salt !== cfg.connectionSyncSalt) {
      cfg.connectionSyncSalt = salt;
      await cred.saveConfig(cfg);
    }
    const material = await deriveConnectionSyncMaterial(password, salt);
    try {
      const auth = await cred.getWebdavAuth();
      if (!auth?.user || !auth?.pass) throw new Error('No WebDAV credentials are available for Chrome Sync.');
      const envelope = await sealConnectionProfile(profileFromConfig(cfg, auth), material);
      await chrome.storage.sync.set({ [CONNECTION_SYNC_STORAGE_KEY]: envelope });
      lastError = '';
    } finally {
      wipeKey(material);
    }
  } catch (error) {
    lastError = syncErrorMessage(error);
  }
}

async function pushCurrentProfile(cfg) {
  if (!canUseActiveKey(cfg)) throw new Error('Unlock the Vault with its master password to update Chrome Sync.');
  const auth = await cred.getWebdavAuth();
  if (!auth?.user || !auth?.pass) throw new Error('WebDAV credentials are unavailable for Chrome Sync.');
  const existing = await chrome.storage.sync.get(CONNECTION_SYNC_STORAGE_KEY);
  let createdAt = '';
  try {
    const previous = parseConnectionSyncEnvelope(existing[CONNECTION_SYNC_STORAGE_KEY]);
    if (previous.kdf.salt === cfg.connectionSyncSalt) createdAt = previous.createdAt;
  } catch {
    // No usable previous envelope; start a fresh creation date.
  }
  const envelope = await sealConnectionProfile(profileFromConfig(cfg, auth), activeMaterial, { createdAt });
  await chrome.storage.sync.set({ [CONNECTION_SYNC_STORAGE_KEY]: envelope });
  return envelope;
}

function profileFromConfig(cfg, auth) {
  return {
    url: cfg.url,
    kdbxPath: cfg.kdbxPath,
    keyfilePath: cfg.keyfilePath || '',
    webdavUser: auth.user,
    webdavPass: auth.pass,
  };
}

function canUseActiveKey(cfg) {
  return Boolean(
    activeMaterial
    && activeMaterial.key instanceof Uint8Array
    && cfg.connectionSyncSalt
    && activeMaterial.salt === cfg.connectionSyncSalt,
  );
}

function syncErrorMessage(error) {
  return String(error?.message || error || 'Chrome Sync failed.').slice(0, 240);
}
