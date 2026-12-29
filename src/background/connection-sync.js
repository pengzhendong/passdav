// Encrypted WebDAV connection profiles.
//
// A profile is stored locally (at rest) when persistent credentials are enabled
// and optionally mirrored to Chrome Sync. Both copies are encrypted with
// Argon2id + AES-GCM using a key derived from the Vault master password. The
// derived key lives only in service-worker memory until the Vault is locked.

import * as store from '../lib/kdbx-store.js';
import * as cred from '../lib/credentials.js';
import { CREDENTIAL_STORAGE } from '../lib/messages.js';
import { assertSafeWebdavUrl } from '../lib/webdav.js';
import {
  CONNECTION_SYNC_STORAGE_KEY,
  LOCAL_CONNECTION_STORAGE_KEY,
} from '../lib/connection-keys.js';
import {
  createConnectionSyncSalt,
  deriveConnectionSyncMaterial,
  isConnectionSyncEnvelope,
  openConnectionProfile,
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
  return Boolean(await readProfile('sync', CONNECTION_SYNC_STORAGE_KEY));
}

export async function hasLocalProfile() {
  return Boolean(await readProfile('local', LOCAL_CONNECTION_STORAGE_KEY));
}

export async function getConnectionSyncStatus() {
  const envelope = await readProfile('sync', CONNECTION_SYNC_STORAGE_KEY);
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
  const auth = await cred.getWebdavAuth();
  if (canUseActiveKey(updated) && auth?.user && auth?.pass) {
    if (updated.credentialStorage === CREDENTIAL_STORAGE.LOCAL) {
      await writeProfile('local', LOCAL_CONNECTION_STORAGE_KEY, updated, auth, activeMaterial);
    }
    await writeProfile('sync', CONNECTION_SYNC_STORAGE_KEY, updated, auth, activeMaterial);
    lastError = '';
  }
  return getConnectionSyncStatus();
}

/**
 * Prepare the WebDAV auth before unlocking. This is the only place where a
 * browser restart can recover persistent credentials: the user enters the
 * Vault master password, the newest encrypted profile is decrypted, and the
 * resulting WebDAV auth is used by the normal unlock flow.
 */
export async function prepareConnectionBeforeUnlock(password) {
  if (typeof password !== 'string' || !password) return false;
  if (await cred.hasWebdavAuth()) return false;
  const cfg = await cred.getConfig();
  const candidates = [];
  if (cfg.credentialStorage !== CREDENTIAL_STORAGE.SESSION) {
    const local = await readProfile('local', LOCAL_CONNECTION_STORAGE_KEY);
    if (local) candidates.push({ envelope: local, source: 'local' });
  }
  if (!cfg.url || !cfg.kdbxPath || cfg.connectionSync) {
    const remote = await readProfile('sync', CONNECTION_SYNC_STORAGE_KEY);
    if (remote) candidates.push({ envelope: remote, source: 'sync' });
  }
  if (!candidates.length) return false;
  const configured = Boolean(cfg.url && cfg.kdbxPath);
  candidates.sort((left, right) => {
    const leftTime = Date.parse(left.envelope.updatedAt) || 0;
    const rightTime = Date.parse(right.envelope.updatedAt) || 0;
    if (leftTime !== rightTime) return rightTime - leftTime;
    return left.source === 'local' ? -1 : 1;
  });

  let sawMismatch = false;
  for (const candidate of candidates) {
    let material = null;
    try {
      material = await deriveConnectionSyncMaterial(
        password,
        candidate.envelope.kdf.salt,
        candidate.envelope.kdf,
      );
      const profile = await openConnectionProfile(candidate.envelope, material);
      validateProfileConnection(profile);
      if (configured && (profile.url !== cfg.url || profile.kdbxPath !== cfg.kdbxPath)) {
        sawMismatch = true;
        wipeKey(material);
        continue;
      }
      await cred.saveConfig(configured
        ? {
          ...cfg,
          connectionSyncSalt: candidate.envelope.kdf.salt,
        }
        : {
          ...cfg,
          url: profile.url,
          kdbxPath: profile.kdbxPath,
          keyfilePath: profile.keyfilePath,
          connectionSyncSalt: candidate.envelope.kdf.salt,
          ...(candidate.source === 'sync' ? { connectionSync: true } : {}),
        }, { user: profile.webdavUser, pass: profile.webdavPass });
      clearActiveKey();
      activeMaterial = material;
      lastError = '';
      return true;
    } catch (error) {
      if (material) wipeKey(material);
    }
  }
  if (sawMismatch) {
    throw new Error('Saved WebDAV credentials do not match the current connection. Save the connection again.');
  }
  throw new Error('Unable to decrypt the saved WebDAV credentials. Enter the Vault master password.');
}

/**
 * Called after a full-master-password unlock. The material may already be
 * cached from prepareConnectionBeforeUnlock; otherwise derive it here.
 */
export async function onVaultUnlocked(password) {
  if (typeof password !== 'string' || !password) return;
  let cfg = await cred.getConfig();
  if (!cfg.url || !cfg.kdbxPath) return;
  const auth = await cred.getWebdavAuth();
  if (!auth?.user || !auth?.pass) throw new Error('WebDAV credentials are unavailable after unlock.');
  if (!cfg.connectionSyncSalt) {
    await cred.saveConfig({ ...cfg, connectionSyncSalt: createConnectionSyncSalt() });
    cfg = await cred.getConfig();
  }
  const material = canUseActiveKey(cfg)
    ? activeMaterial
    : await deriveConnectionSyncMaterial(password, cfg.connectionSyncSalt);
  if (!canUseActiveKey(cfg)) {
    clearActiveKey();
    activeMaterial = material;
  }
  try {
    if (cfg.credentialStorage === CREDENTIAL_STORAGE.LOCAL) {
      await writeProfile('local', LOCAL_CONNECTION_STORAGE_KEY, cfg, auth, material);
    } else {
      await chrome.storage.local.remove(LOCAL_CONNECTION_STORAGE_KEY);
    }
    await cred.clearLegacyLocalCredential();
    if (cfg.connectionSync) {
      await writeProfile('sync', CONNECTION_SYNC_STORAGE_KEY, cfg, auth, material);
    }
    lastError = '';
  } catch (error) {
    lastError = syncErrorMessage(error);
    throw error;
  }
}

/** Update encrypted local and synced copies after a connection or credential change. */
export async function refreshFromCurrentConfig() {
  try {
    const cfg = await cred.getConfig();
    const auth = await cred.getWebdavAuth();
    const ready = Boolean(auth?.user && auth?.pass && canUseActiveKey(cfg));
    if (cfg.credentialStorage !== CREDENTIAL_STORAGE.LOCAL) {
      await chrome.storage.local.remove(LOCAL_CONNECTION_STORAGE_KEY);
    } else if (ready) {
      await writeProfile('local', LOCAL_CONNECTION_STORAGE_KEY, cfg, auth, activeMaterial);
    }
    if (ready) {
      if (cfg.connectionSync) {
        await writeProfile('sync', CONNECTION_SYNC_STORAGE_KEY, cfg, auth, activeMaterial);
      }
      if (cfg.credentialStorage === CREDENTIAL_STORAGE.LOCAL) await cred.clearLegacyLocalCredential();
      lastError = '';
    }
  } catch (error) {
    lastError = syncErrorMessage(error);
  }
  return getConnectionSyncStatus();
}

/**
 * Keep encrypted local/synced copies aligned after the Vault master password
 * changes. Remove old copies before writing new ones so an old-password
 * envelope can never survive a failed rotation.
 */
export async function onMasterPasswordChanged(password, changed) {
  clearActiveKey();
  if (!changed) return;
  const cfg = await cred.getConfig();
  const persistLocal = cfg.credentialStorage === CREDENTIAL_STORAGE.LOCAL;
  if (!persistLocal && !cfg.connectionSync) return;
  try {
    const salt = cfg.connectionSyncSalt || createConnectionSyncSalt();
    if (salt !== cfg.connectionSyncSalt) {
      cfg.connectionSyncSalt = salt;
      await cred.saveConfig(cfg);
    }
    const auth = await cred.getWebdavAuth();
    if (!auth?.user || !auth?.pass) {
      throw new Error('No WebDAV credentials are available to update saved connection profiles.');
    }
    const material = await deriveConnectionSyncMaterial(password, salt);
    try {
      await Promise.all([
        chrome.storage.local.remove(LOCAL_CONNECTION_STORAGE_KEY),
        chrome.storage.sync.remove(CONNECTION_SYNC_STORAGE_KEY),
      ]);
      if (persistLocal) await writeProfile('local', LOCAL_CONNECTION_STORAGE_KEY, cfg, auth, material);
      if (cfg.connectionSync) await writeProfile('sync', CONNECTION_SYNC_STORAGE_KEY, cfg, auth, material);
      await cred.clearLegacyLocalCredential();
      lastError = '';
    } finally {
      wipeKey(material);
    }
  } catch (error) {
    lastError = syncErrorMessage(error);
    await Promise.allSettled([
      chrome.storage.local.remove(LOCAL_CONNECTION_STORAGE_KEY),
      chrome.storage.sync.remove(CONNECTION_SYNC_STORAGE_KEY),
    ]);
  }
}

async function writeProfile(area, key, cfg, auth, material) {
  const previous = await readProfile(area, key);
  const createdAt = previous && previous.kdf.salt === material.salt ? previous.createdAt : '';
  const envelope = await sealConnectionProfile(profileFromConfig(cfg, auth), material, { createdAt });
  await chrome.storage[area].set({ [key]: envelope });
  return envelope;
}

async function readProfile(area, key) {
  try {
    const storage = chrome.storage?.[area];
    if (!storage) return null;
    const result = await storage.get(key);
    const raw = result?.[key];
    if (!isConnectionSyncEnvelope(raw)) return null;
    return parseConnectionSyncEnvelope(raw, { requireValidKdf: true });
  } catch {
    return null;
  }
}

function validateProfileConnection(profile) {
  assertSafeWebdavUrl(profile.url);
  if (profile.keyfilePath) {
    assertSafeWebdavUrl(new URL(profile.keyfilePath, `${profile.url.replace(/\/+$/, '')}/`).href);
  }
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
