// Credential lifecycle for the WebDAV account.
// WebDAV credentials are connection settings. They persist in
// chrome.storage.local by default, with chrome.storage.session available as a
// more ephemeral option. The popup asks only for the KDBX master password.
//
// The kdbx master password is NEVER persisted; it lives in SW memory only for
// the duration of an unlock session and is wiped on lock.

import { CREDENTIAL_STORAGE, STRATEGY, DEFAULT_IDLE_TIMEOUT_SEC } from './messages.js';
import { DEFAULT_LANGUAGE, normalizeLanguage, setLanguage } from './i18n.js';

const KEY_CONFIG = 'passdav:config';
const KEY_CRED = 'passdav:cred';
const KEY_SESSION_CRED = 'passdav:session-cred';
export const CONNECTION_STORAGE_KEYS = [KEY_CONFIG, KEY_CRED, KEY_SESSION_CRED];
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

/** @param {Config} cfg @param {{user:string,pass:string}} [verifiedCredential] */
export async function saveConfig(cfg, verifiedCredential) {
  const previous = await getConfig();
  const currentCredential = verifiedCredential || (await readCredential(previous.credentialStorage)) || memCred;
  const normalized = normalizeConfig(cfg);
  await chrome.storage.local.set({ [KEY_CONFIG]: normalized });
  setLanguage(normalized.language);
  idleTimeoutSec = normalized.idleTimeoutSec;
  if (currentCredential) {
    await writeCredential(currentCredential, normalized.credentialStorage);
  } else if (previous.credentialStorage !== normalized.credentialStorage) {
    await removeCredentialFrom(previous.credentialStorage);
  }
  if (verifiedCredential) memCred = { ...verifiedCredential };
  restartIdleTimer();
}

/** @param {{user:string,pass:string}} cred */
export async function saveCredential(cred) {
  memCred = { ...cred };
  const cfg = await getConfig();
  await writeCredential(cred, cfg.credentialStorage);
}

/** @returns {Promise<{user:string,pass:string}|null>} */
export async function getWebdavAuth() {
  const cfg = await getConfig();
  return (await readCredential(cfg.credentialStorage)) || memCred || null;
}

export async function clearCredential() {
  memCred = null;
  await chrome.storage.local.remove(KEY_CRED);
  if (chrome.storage.session) await chrome.storage.session.remove(KEY_SESSION_CRED);
}

/** Whether the SW can attempt unlock without prompting for WebDAV creds first. */
export async function hasWebdavAuth() {
  return (await getWebdavAuth()) !== null;
}

async function readCredential(storage) {
  if (storage === CREDENTIAL_STORAGE.SESSION && chrome.storage.session) {
    const { [KEY_SESSION_CRED]: value } = await chrome.storage.session.get(KEY_SESSION_CRED);
    return validCredential(value) ? value : null;
  }
  const { [KEY_CRED]: value } = await chrome.storage.local.get(KEY_CRED);
  return validCredential(value) ? value : null;
}

async function writeCredential(value, storage) {
  if (storage === CREDENTIAL_STORAGE.SESSION && chrome.storage.session) {
    await chrome.storage.session.set({ [KEY_SESSION_CRED]: value });
    await chrome.storage.local.remove(KEY_CRED);
  } else {
    await chrome.storage.local.set({ [KEY_CRED]: value });
    if (chrome.storage.session) await chrome.storage.session.remove(KEY_SESSION_CRED);
  }
}

async function removeCredentialFrom(storage) {
  if (storage === CREDENTIAL_STORAGE.SESSION && chrome.storage.session) {
    await chrome.storage.session.remove(KEY_SESSION_CRED);
  } else {
    await chrome.storage.local.remove(KEY_CRED);
  }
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
