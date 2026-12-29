// Encrypted, portable WebDAV connection profile for Chrome Sync.
//
// The master password is never stored. The profile is encrypted locally with
// an Argon2id-derived key before it is written to chrome.storage.sync, so
// Google only receives ciphertext. The key file is never part of this profile.

import { argon2id } from 'hash-wasm';

export { CONNECTION_SYNC_STORAGE_KEY, LOCAL_CONNECTION_STORAGE_KEY } from './connection-keys.js';
export const CONNECTION_SYNC_FORMAT = 'passdav-connection-sync';
export const CONNECTION_SYNC_VERSION = 1;

const KDF_DEFAULTS = Object.freeze({
  name: 'Argon2id',
  memoryKiB: 64 * 1024,
  iterations: 3,
  parallelism: 2,
});
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const MAX_ENVELOPE_BYTES = 7_800;
const MAX_FIELD_LENGTH = 4_096;
const MAX_PASSWORD_LENGTH = 64 * 1024;
const KDF_LIMITS = Object.freeze({
  memoryKiB: [8 * 1024, 256 * 1024],
  iterations: [1, 100],
  parallelism: [1, 8],
});

export function createConnectionSyncSalt() {
  return bytesToBase64(crypto.getRandomValues(new Uint8Array(SALT_BYTES)));
}

/** @param {string} value */
export function isValidConnectionSyncSalt(value) {
  try {
    return decodeBase64(value, SALT_BYTES) !== null;
  } catch {
    return false;
  }
}

/**
 * Derive key material from the Vault master password. The caller owns the
 * returned bytes and should wipe them when the unlocked session ends.
 * @param {string} password
 * @param {string} saltBase64
 * @param {{name?:string,memoryKiB?:number,iterations?:number,parallelism?:number}} [kdf]
 */
export async function deriveConnectionSyncMaterial(password, saltBase64, kdf = KDF_DEFAULTS) {
  if (typeof password !== 'string' || !password) {
    throw new Error('Enter the Vault master password to use Chrome Sync.');
  }
  if (password.length > MAX_PASSWORD_LENGTH) throw new Error('The master password is too long.');
  const params = normalizeKdf({ ...kdf, salt: saltBase64 });
  const salt = decodeBase64(params.salt, SALT_BYTES);
  const key = await argon2id({
    password,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memoryKiB,
    hashLength: KEY_BYTES,
    outputType: 'binary',
  });
  const keyBytes = key instanceof Uint8Array ? key : new Uint8Array(key);
  if (keyBytes.length !== KEY_BYTES) throw new Error('Unable to derive a Chrome Sync key.');
  return {
    key: keyBytes,
    salt: params.salt,
    kdf: { name: params.name, memoryKiB: params.memoryKiB, iterations: params.iterations, parallelism: params.parallelism },
  };
}

/**
 * Encrypt a connection profile with already-derived session key material.
 * @param {object} profile
 * @param {{key:Uint8Array,salt:string,kdf:{name:string,memoryKiB:number,iterations:number,parallelism:number}}} material
 * @param {{createdAt?:string,now?:string,iv?:Uint8Array}} [options]
 */
export async function sealConnectionProfile(profile, material, options = {}) {
  const normalized = normalizeConnectionProfile(profile);
  const kdf = normalizeKdf({ ...material.kdf, salt: material.salt });
  const key = validateKeyMaterial(material, kdf);
  const iv = options.iv || crypto.getRandomValues(new Uint8Array(IV_BYTES));
  if (!(iv instanceof Uint8Array) || iv.length !== IV_BYTES) throw new Error('Invalid Chrome Sync encryption IV.');
  const now = normalizeTimestamp(options.now) || new Date().toISOString();
  const createdAt = normalizeTimestamp(options.createdAt) || now;
  const plaintext = new TextEncoder().encode(JSON.stringify(normalized));
  let ciphertext;
  let cryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']);
    ciphertext = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: buildAdditionalData(kdf) },
      cryptoKey,
      plaintext,
    ));
  } finally {
    plaintext.fill(0);
  }
  const envelope = {
    format: CONNECTION_SYNC_FORMAT,
    version: CONNECTION_SYNC_VERSION,
    kdf: kdfToEnvelope(kdf),
    cipher: { name: 'AES-GCM', iv: bytesToBase64(iv) },
    ciphertext: bytesToBase64(ciphertext),
    createdAt,
    updatedAt: now,
  };
  const byteLength = new TextEncoder().encode(JSON.stringify(envelope)).byteLength;
  if (byteLength > MAX_ENVELOPE_BYTES) {
    throw new Error('The connection profile is too large to sync through Chrome.');
  }
  return envelope;
}

/** @param {object} profile @param {string} password @param {{createdAt?:string,now?:string,salt?:string,kdf?:object}} [options] */
export async function encryptConnectionProfile(profile, password, options = {}) {
  const material = await deriveConnectionSyncMaterial(
    password,
    options.salt || createConnectionSyncSalt(),
    options.kdf || KDF_DEFAULTS,
  );
  try {
    return await sealConnectionProfile(profile, material, options);
  } finally {
    wipeKey(material);
  }
}

/** @param {object} envelope @param {string} password */
export async function decryptConnectionProfile(envelope, password) {
  const parsed = parseConnectionSyncEnvelope(envelope, { requireValidKdf: true });
  let material;
  try {
    material = await deriveConnectionSyncMaterial(password, parsed.kdf.salt, parsed.kdf);
  } catch (error) {
    if (error?.message?.includes('master password')) throw error;
    throw new Error('Unable to derive the Chrome Sync key. Check the Vault master password.');
  }
  try {
    return await openConnectionProfile(parsed, material);
  } catch {
    throw new Error('Unable to decrypt the Chrome Sync connection profile. Check the Vault master password.');
  } finally {
    wipeKey(material);
  }
}

/** Decrypt with material cached for the current unlocked Vault session. */
export async function openConnectionProfile(envelope, material) {
  const parsed = parseConnectionSyncEnvelope(envelope);
  const key = validateKeyMaterial(material, parsed.kdf);
  let plaintext;
  try {
    const cryptoKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['decrypt']);
    plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: decodeBase64(parsed.cipher.iv, IV_BYTES),
        additionalData: buildAdditionalData(parsed.kdf),
      },
      cryptoKey,
      decodeBase64(parsed.ciphertext),
    );
    const profile = normalizeConnectionProfile(JSON.parse(new TextDecoder().decode(plaintext)));
    return profile;
  } finally {
    if (plaintext) new Uint8Array(plaintext).fill(0);
  }
}

/** @returns {{format:string,version:number,kdf:object,cipher:object,ciphertext:string,createdAt:string,updatedAt:string}} */
export function parseConnectionSyncEnvelope(envelope, { requireValidKdf = false } = {}) {
  if (!isConnectionSyncEnvelope(envelope)) {
    throw new Error('The Chrome Sync connection profile is missing or damaged.');
  }
  const json = JSON.stringify(envelope);
  if (new TextEncoder().encode(json).byteLength > MAX_ENVELOPE_BYTES) {
    throw new Error('The Chrome Sync connection profile is too large.');
  }
  const kdf = requireValidKdf ? normalizeKdf(envelope.kdf) : normalizeStoredKdf(envelope.kdf);
  const iv = decodeBase64(envelope.cipher.iv, IV_BYTES);
  if (!iv) throw new Error('The Chrome Sync connection profile is damaged.');
  const ciphertext = decodeBase64(envelope.ciphertext);
  if (!ciphertext || ciphertext.length < 16) throw new Error('The Chrome Sync connection profile is damaged.');
  return {
    format: CONNECTION_SYNC_FORMAT,
    version: CONNECTION_SYNC_VERSION,
    kdf,
    cipher: { name: 'AES-GCM', iv: envelope.cipher.iv },
    ciphertext: envelope.ciphertext,
    createdAt: normalizeTimestamp(envelope.createdAt) || '',
    updatedAt: normalizeTimestamp(envelope.updatedAt) || '',
  };
}

export function isConnectionSyncEnvelope(value) {
  return Boolean(
    value
    && typeof value === 'object'
    && !Array.isArray(value)
    && value.format === CONNECTION_SYNC_FORMAT
    && value.version === CONNECTION_SYNC_VERSION
    && value.kdf
    && typeof value.kdf === 'object'
    && value.kdf.name === 'Argon2id'
    && typeof value.kdf.salt === 'string'
    && value.cipher?.name === 'AES-GCM'
    && typeof value.cipher?.iv === 'string'
    && typeof value.ciphertext === 'string',
  );
}

/**
 * Only the connection fields are portable. The local key-file handle, language,
 * idle timeout, and UI preferences remain device-local.
 */
export function normalizeConnectionProfile(profile = {}) {
  if (!profile || typeof profile !== 'object' || Array.isArray(profile)) {
    throw new Error('The Chrome Sync connection profile is invalid.');
  }
  const url = requiredField(profile.url, 'WebDAV URL');
  const kdbxPath = requiredField(profile.kdbxPath, 'Vault path');
  const webdavUser = requiredField(profile.webdavUser, 'WebDAV user');
  const webdavPass = requiredField(profile.webdavPass, 'WebDAV password', { trim: false });
  const keyfilePath = optionalField(profile.keyfilePath, 'Keyfile path');
  return { url, kdbxPath, webdavUser, webdavPass, keyfilePath };
}

export function wipeKey(material) {
  if (material?.key instanceof Uint8Array) material.key.fill(0);
}

function normalizeKdf(value = {}) {
  if (!value || typeof value !== 'object') throw new Error('The Chrome Sync key derivation settings are invalid.');
  const name = value.name || KDF_DEFAULTS.name;
  if (name !== 'Argon2id') throw new Error('Unsupported Chrome Sync key derivation.');
  const memoryKiB = boundedInteger(value.memoryKiB ?? KDF_DEFAULTS.memoryKiB, KDF_LIMITS.memoryKiB, 'Argon2 memory');
  const iterations = boundedInteger(value.iterations ?? KDF_DEFAULTS.iterations, KDF_LIMITS.iterations, 'Argon2 iterations');
  const parallelism = boundedInteger(value.parallelism ?? KDF_DEFAULTS.parallelism, KDF_LIMITS.parallelism, 'Argon2 parallelism');
  const salt = typeof value.salt === 'string' && isValidConnectionSyncSalt(value.salt)
    ? value.salt
    : null;
  if (!salt) throw new Error('The Chrome Sync key derivation salt is invalid.');
  return { name, memoryKiB, iterations, parallelism, salt };
}

function normalizeStoredKdf(value = {}) {
  const kdf = normalizeKdf(value);
  return kdf;
}

function validateKeyMaterial(material, kdf) {
  if (!material || !(material.key instanceof Uint8Array) || material.key.length !== KEY_BYTES) {
    throw new Error('The Chrome Sync session key is unavailable.');
  }
  if (material.salt !== kdf.salt) throw new Error('The Chrome Sync session key does not match this profile.');
  return material.key;
}

function kdfToEnvelope(kdf) {
  return {
    name: kdf.name,
    salt: kdf.salt,
    memoryKiB: kdf.memoryKiB,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
  };
}

function buildAdditionalData(kdf) {
  return new TextEncoder().encode([
    CONNECTION_SYNC_FORMAT,
    String(CONNECTION_SYNC_VERSION),
    kdf.name,
    String(kdf.memoryKiB),
    String(kdf.iterations),
    String(kdf.parallelism),
    kdf.salt,
  ].join('\n'));
}

function requiredField(value, label, { trim = true } = {}) {
  if (typeof value !== 'string') throw new Error(`${label} is required.`);
  const result = trim ? value.trim() : value;
  if (!result) throw new Error(`${label} is required.`);
  if (result.length > MAX_FIELD_LENGTH) throw new Error(`${label} is too long.`);
  return result;
}

function optionalField(value, label) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') throw new Error(`${label} is invalid.`);
  const result = value.trim();
  if (result.length > MAX_FIELD_LENGTH) throw new Error(`${label} is too long.`);
  return result;
}

function boundedInteger(value, [min, max], label) {
  const number = Number(value);
  if (!Number.isInteger(number) || number < min || number > max) throw new Error(`${label} is out of range.`);
  return number;
}

function normalizeTimestamp(value) {
  if (typeof value !== 'string' || !value) return '';
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? date.toISOString() : '';
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function decodeBase64(value, expectedLength) {
  if (typeof value !== 'string' || !value) return null;
  let binary;
  try {
    binary = atob(value);
  } catch {
    return null;
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (expectedLength !== undefined && bytes.length !== expectedLength) return null;
  return bytes;
}
