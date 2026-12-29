// Credential lifecycle for the WebDAV account.
//
// WebDAV credentials are used from this browser session once the Vault is
// unlocked. When the user opts into persistent credentials, the background
// connection-sync controller encrypts the WebDAV password at rest with a key
// derived from the Vault master password. Plaintext credentials are never
// written for new users. The legacy plaintext key is read only for migration.
//
// The KDBX master password is NEVER persisted. It lives in service-worker
// memory only for the duration of an unlock operation and is wiped on lock.

import { CREDENTIAL_STORAGE, STRATEGY, DEFAULT_IDLE_TIMEOUT_SEC } from './messages.js';
import { DEFAULT_LANGUAGE, normalizeLanguage, setLanguage } from './i18n.js';
import { LOCAL_CONNECTION_STORAGE_KEY } from './connection-keys.js';

const KEY_CONFIG = 'passdav:config';
const KEY_LEGACY_CRED = 'passdav:cred';
const KEY_SESSION_CRED = 'passdav:session-cred';
export const CONNECTION_STORAGE_KEYS = [
  KEY_CONFIG,
  KEY_LEGACY_CRED,
  KEY_SESSION_CRED,
  LOCAL_CONNECTION_STORAGE_KEY,
];
const ALARM_IDLE = 'passdav:idle';

// Immediate fallback while a storage write is completing.
let memCred = null; // { user, pass }

let idleTimeoutSec = DEFAULT_IDLE_TIMEOUT_SEC;
let lastActivity = Date.now();
let onLockCallback = null;

const DEFAULT_CONFIG = {
  url: '',
  kdbxPath: '',
  keyfilePath: '',
  strategy: STRATEGY.REMEMBER,
  credentialStorage: CREDENTIAL_STORAGE.LOCAL,
  idleTimeoutSec: DEFAULT_IDLE_TIMEOUT_SEC,
  language: DEFAULT_LANGUAGE,
  connectionSync: false,
  connectionSyncSalt: '',
};

function normalizeConfig(cfg = {}) {
  if (!cfg || typeof cfg !== 'object') cfg = {};
  const timeout = Number(cfg.idleTimeoutSec);
  return {
    url: typeof cfg.url === 'string' ? cfg.url.trim() : '',
    kdbxPath: typeof cfg.kdbxPath === 'string' ? cfg.kdbxPath.trim() : '',
    keyfilePath: typeof cfg.keyfilePath === 'string' ? cfg.keyfilePath.trim() : '',
    // Older versions exposed in-memory strategies that required duplicate
    // credential fields in the popup. Migrate all configurations to the
    // settings-only model.
    strategy: STRATEGY.REMEMBER,
    // Persistent storage is the usability-focused default. Existing explicit
    // session choices remain unchanged.
    credentialStorage: Object.values(CREDENTIAL_STORAGE).includes(cfg.credentialStorage)
      ? cfg.credentialStorage
      : DEFAULT_CONFIG.credentialStorage,
    idleTimeoutSec: Number.isFinite(timeout) && timeout >= 60
      ? Math.min(Math.floor(timeout), 24 * 60 * 60)
      : DEFAULT_CONFIG.idleTimeoutSec,
    language: normalizeLanguage(cfg.language),
    connectionSync: cfg.connectionSync === true,
    connectionSyncSalt: isValidSyncSalt(cfg.connectionSyncSalt) ? cfg.connectionSyncSalt : '',
    ...(typeof cfg.webdavUser === 'string' ? { webdavUser: cfg.webdavUser.trim() } : {}),
  };
}

function isValidSyncSalt(value) {
  return typeof value === 'string' && /^[A-Za-z0-9+/]{22}==$/.test(value);
}

/** @returns {Promise<Config>} */
export async function getConfig() {
  const { [KEY_CONFIG]: cfg } = await chrome.storage.local.get(KEY_CONFIG);
  const normalized = normalizeConfig(cfg);
  setLanguage(normalized.language);
  idleTimeoutSec = normalized.idleTimeoutSec;
  return normalized;
}

/**
 * Save config. A verified credential is kept in memory and session storage; the
 * background controller decides whether to persist an encrypted copy.
 * @param {Config} cfg
 * @param {{user:string,pass:string}} [verifiedCredential]
 */
export async function saveConfig(cfg, verifiedCredential) {
  const normalized = normalizeConfig(cfg);
  await chrome.storage.local.set({ [KEY_CONFIG]: normalized });
  setLanguage(normalized.language);
  idleTimeoutSec = normalized.idleTimeoutSec;
  if (verifiedCredential) {
    memCred = { ...verifiedCredential };
    await writeSessionCredential(memCred);
  }
  restartIdleTimer();
}

/** @param {{user:string,pass:string}} cred */
export async function saveCredential(cred) {
  memCred = { ...cred };
  await writeSessionCredential(memCred);
}

/** @returns {Promise<{user:string,pass:string}|null>} */
export async function getWebdavAuth() {
  if (validCredential(memCred)) return memCred;
  const sessionCredential = await readSessionCredential();
  if (sessionCredential) {
    memCred = { ...sessionCredential };
    return memCred;
  }
  // Upgrade path: existing installs may still have the old plaintext key.
  const legacyCredential = await readLegacyLocalCredential();
  if (legacyCredential) {
    memCred = { ...legacyCredential };
    // Keep the legacy credential usable for this browser session while the
    // background controller migrates it to an encrypted local profile.
    await writeSessionCredential(memCred);
    return memCred;
  }
  return null;
}

/** Remove all WebDAV credentials, including an encrypted local profile. */
export async function clearCredential() {
  memCred = null;
  await chrome.storage.local.remove([KEY_LEGACY_CRED, LOCAL_CONNECTION_STORAGE_KEY]);
  if (chrome.storage.session) await chrome.storage.session.remove(KEY_SESSION_CRED);
}

/** Called after an encrypted local profile has replaced the legacy plaintext copy. */
export async function clearLegacyLocalCredential() {
  await chrome.storage.local.remove(KEY_LEGACY_CRED);
}

/** Whether the SW can attempt unlock without prompting for WebDAV creds first. */
export async function hasWebdavAuth() {
  return (await getWebdavAuth()) !== null;
}

async function writeSessionCredential(value) {
  if (chrome.storage.session) {
    await chrome.storage.session.set({ [KEY_SESSION_CRED]: value });
  }
}

async function readSessionCredential() {
  if (!chrome.storage.session) return null;
  const { [KEY_SESSION_CRED]: value } = await chrome.storage.session.get(KEY_SESSION_CRED);
  return validCredential(value) ? value : null;
}

async function readLegacyLocalCredential() {
  const { [KEY_LEGACY_CRED]: value } = await chrome.storage.local.get(KEY_LEGACY_CRED);
  return validCredential(value) ? value : null;
}

function validCredential(value) {
  return value && typeof value.user === 'string' && typeof value.pass === 'string';
}

// --- idle lock ---

/** @param {() => void} cb  called when idle timeout fires */
export function onIdleLock(cb) {
  onLockCallback = cb;
}

export function markActivity() {
  lastActivity = Date.now();
  restartIdleTimer();
}

function restartIdleTimer() {
  // chrome.alarms minimum interval is 30s in production; we check often enough.
  chrome.alarms.create(ALARM_IDLE, { periodInMinutes: 0.5 });
}

export async function stopIdleTimer() {
  await chrome.alarms.clear(ALARM_IDLE);
}

/** Alarm handler — fire lock if idle exceeded. */
export async function checkIdle() {
  const elapsed = (Date.now() - lastActivity) / 1000;
  if (elapsed >= idleTimeoutSec) {
    await lock();
  }
}

export async function lock() {
  memCred = null;
  lastActivity = Date.now();
  await onLockCallback?.();
  await stopIdleTimer();
}
