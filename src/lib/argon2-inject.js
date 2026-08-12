// Inject an Argon2 implementation into kdbxweb.
//
// hash-wasm embeds its WebAssembly binary in the JavaScript module. That makes
// it reliable in a Manifest V3 service worker: there is no secondary .wasm
// request or Emscripten runtime whose initialization can get stuck after the
// worker is bundled.

import kdbxweb from './kdbxweb.js';
import { argon2d, argon2id } from 'hash-wasm';

let injected = false;
let pendingSessionResult = null;
let lastUsedSessionResult = false;
let argon2Timings = [];
let sessionUnlockRequested = false;
let argon2OperationQueue = Promise.resolve();

const SESSION_KEY = 'passdav:argon2-session';
const SESSION_VERSION = 2;

/** Wire Argon2d/Argon2id into kdbxweb's crypto engine. Idempotent. */
export async function ensureArgon2() {
  if (injected) return;
  kdbxweb.CryptoEngine.argon2 = argon2Impl;
  injected = true;
}

/** Persist the most recently derived Argon2 result only after KDBX validation succeeds. */
export async function commitArgon2Session(ttlSec) {
  if (!pendingSessionResult) return false;
  if (!hasSessionStorage()) {
    discardPendingArgon2Session();
    return false;
  }
  const pending = pendingSessionResult;
  const ttl = boundedTtl(ttlSec);
  try {
    await chrome.storage.session.set({
      [SESSION_KEY]: {
        version: SESSION_VERSION,
        context: pending.context,
        result: bytesToBase64(pending.result),
        expiresAt: Date.now() + ttl * 1000,
      },
    });
    return true;
  } catch {
    // Never leave an older derived result available after a newer full unlock
    // could not replace it. Quick Unlock is optional; stale material is not.
    try {
      await chrome.storage.session.remove(SESSION_KEY);
    } catch {
      // Storage may be unavailable entirely. The pending in-memory result is
      // still wiped by the finally block below.
    }
    return false;
  } finally {
    pending.result.fill(0);
    if (pendingSessionResult === pending) pendingSessionResult = null;
  }
}

/** Extend quick unlock only while an already-valid session is active. */
export async function touchArgon2Session(ttlSec) {
  if (!hasSessionStorage()) return;
  const record = await readSessionRecord();
  if (!record) return;
  record.expiresAt = Date.now() + boundedTtl(ttlSec) * 1000;
  await chrome.storage.session.set({ [SESSION_KEY]: record });
}

/** Remove an expired record when an alarm wakes a fresh service worker. */
export async function pruneArgon2Session() {
  await readSessionRecord();
}

/** Whether an unexpired derived result can be used without asking for the password. */
export async function hasArgon2Session() {
  return Boolean(await readSessionRecord());
}

/**
 * Allow exactly one KDBX load to use the session-derived Argon2 result.
 * Password unlocks never consult it, so entering a password cannot silently
 * succeed merely because a session happens to exist.
 */
export function runArgon2Operation(operation, { sessionUnlock = false } = {}) {
  const run = async () => {
    sessionUnlockRequested = sessionUnlock;
    try {
      return await operation();
    } finally {
      sessionUnlockRequested = false;
    }
  };
  const task = argon2OperationQueue.then(run, run);
  argon2OperationQueue = task.catch(() => {});
  return task;
}

export async function clearArgon2Session() {
  discardPendingArgon2Session();
  lastUsedSessionResult = false;
  sessionUnlockRequested = false;
  if (hasSessionStorage()) await chrome.storage.session.remove(SESSION_KEY);
}

export function discardPendingArgon2Session() {
  if (pendingSessionResult) pendingSessionResult.result.fill(0);
  pendingSessionResult = null;
}

/** Used for progress reporting and regression tests; resets after reading. */
export function consumeArgon2SessionHit() {
  const hit = lastUsedSessionResult;
  lastUsedSessionResult = false;
  return hit;
}

export function consumeArgon2Timings() {
  const timings = argon2Timings;
  argon2Timings = [];
  return timings;
}

/**
 * kdbxweb calls: argon2(password, salt, memory, iterations, length,
 * parallelism, type, version), where memory is measured in KiB and type is
 * 0=Argon2d or 2=Argon2id.
 *
 * @returns {Promise<ArrayBuffer>}
 */
async function argon2Impl(password, salt, memory, iterations, length, parallelism, type, version) {
  const startedAt = performance.now();
  const quickMode = sessionUnlockRequested;
  if (version !== undefined && version !== 0x13) {
    throw new Error(`Unsupported Argon2 version: ${version}`);
  }

  const derive = type === 0 ? argon2d : type === 2 ? argon2id : null;
  if (!derive) throw new Error(`Unsupported Argon2 type: ${type}`);

  const context = await argon2Context({
    salt,
    memory,
    iterations,
    length,
    parallelism,
    type,
    version: version ?? 0x13,
  });
  // Pending reuse happens only inside the current operation and must also be
  // bound to the composite credential bytes. The persisted quick-unlock
  // record intentionally keeps only the KDF context, never this fingerprint.
  const operationContext = await argon2OperationContext(context, password);
  // A changed KDBX often keeps the same KDF parameters. If this unlock already
  // derived the exact result while checking the cached copy, reuse it instead
  // of running the same expensive Argon2 calculation a second time.
  if (!quickMode && pendingSessionResult?.operationContext === operationContext
      && pendingSessionResult.result.byteLength === length) {
    lastUsedSessionResult = false;
    recordArgon2Timing('current-unlock', startedAt, 0);
    return pendingSessionResult.result.slice().buffer;
  }
  const cached = quickMode ? await readSessionRecord() : null;
  if (cached?.context === context) {
    const result = base64ToBytes(cached.result);
    if (result?.byteLength === length) {
      discardPendingArgon2Session();
      lastUsedSessionResult = true;
      recordArgon2Timing('session', startedAt, 0);
      return result.buffer.slice(result.byteOffset, result.byteOffset + result.byteLength);
    }
    await clearArgon2Session();
  }
  if (quickMode) {
    throw new Error('Quick unlock expired or does not match this database; enter the master password');
  }

  const deriveStartedAt = performance.now();
  const hash = await derive({
    password: new Uint8Array(password),
    salt: new Uint8Array(salt),
    iterations,
    parallelism,
    memorySize: memory,
    hashLength: length,
    outputType: 'binary',
  });

  if (pendingSessionResult) pendingSessionResult.result.fill(0);
  pendingSessionResult = { context, operationContext, result: new Uint8Array(hash) };
  lastUsedSessionResult = false;
  recordArgon2Timing('full', startedAt, performance.now() - deriveStartedAt);

  return hash.buffer.slice(hash.byteOffset, hash.byteOffset + hash.byteLength);
}

function recordArgon2Timing(source, startedAt, deriveMs) {
  argon2Timings.push({
    source,
    totalMs: Math.round(performance.now() - startedAt),
    deriveMs: Math.round(deriveMs),
  });
}

function hasSessionStorage() {
  return typeof chrome !== 'undefined' && Boolean(chrome.storage?.session);
}

function boundedTtl(value) {
  const ttl = Number(value);
  return Number.isFinite(ttl) ? Math.max(60, Math.min(Math.floor(ttl), 24 * 60 * 60)) : 900;
}

async function readSessionRecord() {
  if (!hasSessionStorage()) return null;
  const { [SESSION_KEY]: record } = await chrome.storage.session.get(SESSION_KEY);
  const valid = record
    && record.version === SESSION_VERSION
    && typeof record.context === 'string'
    && typeof record.result === 'string'
    && Number(record.expiresAt) > Date.now();
  if (valid) return record;
  if (record) await chrome.storage.session.remove(SESSION_KEY);
  return null;
}

async function argon2Context({ salt, memory, iterations, length, parallelism, type, version }) {
  const saltBytes = new Uint8Array(salt);
  const header = new ArrayBuffer(32);
  const view = new DataView(header);
  [memory, iterations, length, parallelism, type, version, 0, saltBytes.byteLength]
    .forEach((value, index) => view.setUint32(index * 4, Number(value) >>> 0, true));
  const material = new Uint8Array(32 + saltBytes.byteLength);
  material.set(new Uint8Array(header), 0);
  material.set(saltBytes, 32);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', material));
  material.fill(0);
  return bytesToBase64(digest);
}

async function argon2OperationContext(context, password) {
  const contextBytes = new TextEncoder().encode(context);
  const passwordBytes = new Uint8Array(password);
  const material = new Uint8Array(contextBytes.byteLength + passwordBytes.byteLength);
  material.set(contextBytes, 0);
  material.set(passwordBytes, contextBytes.byteLength);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', material));
  material.fill(0);
  return bytesToBase64(digest);
}

function bytesToBase64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  try {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    return null;
  }
}
