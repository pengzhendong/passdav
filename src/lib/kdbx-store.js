// Vault decrypt + entry query, backed by kdbxweb.
// The decrypted db lives only in memory (service worker global); never persisted to disk.

import * as kdbxweb from 'kdbxweb';
import {
  KEEPASS_TOTP_FIELD_NAMES,
  computeTotp,
  isTotpFieldName,
  parseTotpSeed,
  totpValueFromFields,
} from './totp.js';
import { matchesEntryUrl, normalizeUrlOrigin } from './url-match.js';
import { faviconMimeType } from './favicon.js';
import { assessPassword } from './password-health.js';

/** @typedef {{ id:string, title:string, username:string, password:string, url:string, notes:string, totp:string|null, icon:number, tags:string[], group:string }} Entry */

let db = null;       // kdbxweb.Kdbx instance
let etag = null;     // remote ETag of the currently loaded vault
let credentials = null; // kept in SW memory for re-encryption on write-back
let entryIndex = null; // metadata + raw entry references; never stores passwords

const NEW_VAULT_KDF = Object.freeze({
  memoryBytes: 64 * 1024 * 1024,
  iterations: 3,
  parallelism: 2,
});

// Keep popup messages bounded even when a Vault contains unusually large or
// numerous custom images. Ordinary KeePass custom icons are only a few KiB.
const MAX_CUSTOM_ICON_BYTES = 512 * 1024;
const MAX_CUSTOM_ICONS_TOTAL_BYTES = 4 * 1024 * 1024;
const MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
const MAX_ATTACHMENT_BATCH_BYTES = 10 * 1024 * 1024;

function numericKdfValue(value) {
  if (typeof value === 'number') return value;
  if (value && typeof value.value === 'number') return value.value;
  return null;
}

/** Read the unencrypted KDBX header so expensive KDF settings are visible before decrypting. */
export function inspectVaultKdf(buffer) {
  const context = new kdbxweb.KdbxContext({ kdbx: new kdbxweb.Kdbx() });
  const header = kdbxweb.KdbxHeader.read(new kdbxweb.BinaryStream(buffer), context);
  if (header.versionMajor < 4) {
    return {
      name: 'AES-KDF',
      versionMajor: header.versionMajor,
      rounds: numericKdfValue(header.keyEncryptionRounds),
    };
  }

  const params = header.kdfParameters;
  const uuid = params?.get('$UUID');
  const kdfId = uuid instanceof ArrayBuffer ? kdbxweb.ByteUtils.bytesToBase64(uuid) : '';
  if (kdfId === kdbxweb.Consts.KdfId.Argon2d || kdfId === kdbxweb.Consts.KdfId.Argon2id) {
    const memoryBytes = numericKdfValue(params.get('M'));
    return {
      name: kdfId === kdbxweb.Consts.KdfId.Argon2id ? 'Argon2id' : 'Argon2d',
      versionMajor: header.versionMajor,
      memoryKiB: memoryBytes === null ? null : memoryBytes / 1024,
      iterations: numericKdfValue(params.get('I')),
      parallelism: numericKdfValue(params.get('P')),
    };
  }
  if (kdfId === kdbxweb.Consts.KdfId.Aes) {
    return {
      name: 'AES-KDF',
      versionMajor: header.versionMajor,
      rounds: numericKdfValue(params.get('R')),
    };
  }
  return { name: 'Unknown KDF', versionMajor: header.versionMajor };
}

/**
 * Decrypt a vault into a temporary candidate without changing the active
 * session. This lets the service worker overlap local decryption with a remote
 * ETag check without briefly exposing stale entries.
 *
 * @param {ArrayBuffer} buffer @param {string} password @param {ArrayBuffer|null} keyFile
 */
export async function prepareVault(buffer, password, keyFile = null) {
  // kdbxweb takes ownership of a 32-byte key hash and masks that exact buffer
  // in place. Give it a private copy so wiping the caller's raw bytes cannot
  // erase the credential retained by the loaded database.
  const credentialKeyFile = keyFile ? keyFile.slice(0) : null;
  const nextCredentials = new kdbxweb.Credentials(
    kdbxweb.ProtectedValue.fromString(password),
    credentialKeyFile,
  );
  // Load into locals first. A failed unlock must not replace the currently
  // usable vault with a half-initialized database or mismatched credentials.
  try {
    try {
      await nextCredentials.ready;
    } catch (error) {
      throw new Error(`Keyfile or credential preparation failed: ${error?.message || String(error)}`);
    }
    const nextDb = await kdbxweb.Kdbx.load(buffer, nextCredentials);
    return { db: nextDb, credentials: nextCredentials };
  } finally {
    // kdbxweb keeps the derived key hash, not the source keyfile bytes.
    if (keyFile) new Uint8Array(keyFile).fill(0);
    // Non-32-byte inputs are parsed or hashed into separate protected bytes.
    // For a 32-byte key hash, kdbxweb owns and masks credentialKeyFile itself.
    if (credentialKeyFile && credentialKeyFile.byteLength !== 32) {
      new Uint8Array(credentialKeyFile).fill(0);
    }
  }
}

export function activateVault(candidate) {
  if (!candidate?.db || !candidate?.credentials) throw new Error('Invalid prepared Vault');
  credentials = candidate.credentials;
  db = candidate.db;
  entryIndex = null;
  return db;
}

/** @param {ArrayBuffer} buffer @param {string} password @param {ArrayBuffer|null} keyFile */
export async function loadVault(buffer, password, keyFile = null) {
  return activateVault(await prepareVault(buffer, password, keyFile));
}

/** Build and encrypt a password-only KDBX 4 database without activating it. */
export async function prepareNewVault(password, name = 'Passwords') {
  const nextCredentials = new kdbxweb.Credentials(
    kdbxweb.ProtectedValue.fromString(password),
  );
  await nextCredentials.ready;
  const nextDb = kdbxweb.Kdbx.create(nextCredentials, name || 'Passwords');
  nextDb.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  const params = nextDb.header.kdfParameters;
  const valueType = kdbxweb.VarDictionary.ValueType;
  params.set('P', valueType.UInt32, NEW_VAULT_KDF.parallelism);
  params.set('I', valueType.UInt64, new kdbxweb.Int64(NEW_VAULT_KDF.iterations));
  params.set('M', valueType.UInt64, new kdbxweb.Int64(NEW_VAULT_KDF.memoryBytes));
  const buffer = await nextDb.save();
  return { db: nextDb, credentials: nextCredentials, buffer };
}

export function isLoaded() {
  return db !== null;
}

export function clear() {
  db = null;
  etag = null;
  credentials = null;
  entryIndex = null;
}

export function setEtag(e) {
  etag = e;
}

export function getEtag() {
  return etag;
}

/**
 * Open the exact encrypted remote source with the supplied current password,
 * change credentials only on that isolated candidate, then prove the result
 * can be reopened. The active in-memory Vault is never mutated.
 */
export async function prepareVaultCredentialChange(
  sourceBuffer,
  currentPassword,
  { currentKeyFile = null, newPassword = null, newKeyFile = null } = {},
) {
  if (!(sourceBuffer instanceof ArrayBuffer) || !sourceBuffer.byteLength) {
    throw new Error('Current encrypted Vault is unavailable');
  }

  const activeKeyFileHash = db && credentials ? credentials.keyFileHash?.getBinary() || null : null;
  const currentKeyMaterial = currentKeyFile || (activeKeyFileHash ? activeKeyFileHash.buffer : null);
  let source;
  try {
    source = await prepareVault(
      sourceBuffer,
      currentPassword,
      currentKeyMaterial,
    );
  } catch {
    throw new Error('Current master password or existing key file could not unlock this Vault');
  }

  const finalPassword = newPassword ?? currentPassword;
  if (newPassword !== null) {
    await source.credentials.setPassword(kdbxweb.ProtectedValue.fromString(newPassword));
  }
  if (newKeyFile) await source.credentials.setKeyFile(newKeyFile);
  const buffer = await source.db.save();
  const verificationKeyFileHash = source.credentials.keyFileHash?.getBinary() || null;
  await prepareVault(
    buffer,
    finalPassword,
    verificationKeyFileHash ? verificationKeyFileHash.buffer : null,
  );
  return { buffer, etag };
}

export async function prepareMasterPasswordChange(sourceBuffer, currentPassword, newPassword) {
  return prepareVaultCredentialChange(sourceBuffer, currentPassword, { newPassword });
}

/** Flatten the db into plain entry objects. */
export function getAllEntries() {
  return Array.from(getEntryIndex().values())
    .filter((record) => !record.recycled)
    .map((record) => toEntry(record.raw, record.group, record.summary.id));
}

/** @param {any} e @param {string} group */
function fieldText(entry, key) {
  const fields = entry.fields;
  const value = typeof fields.get === 'function' ? fields.get(key) : fields[key];
  return value && typeof value.getText === 'function' ? value.getText() : (value ?? '');
}

function setField(entry, key, value) {
  const protectedValue = kdbxweb.ProtectedValue.fromString(value ?? '');
  if (typeof entry.fields.set === 'function') entry.fields.set(key, protectedValue);
  else entry.fields[key] = protectedValue;
}

function deleteField(entry, key) {
  if (typeof entry.fields.delete === 'function') entry.fields.delete(key);
  else delete entry.fields[key];
}

const RESERVED_ENTRY_FIELDS = new Set([
  'title',
  'username',
  'password',
  'url',
  'notes',
]);

const ADDITIONAL_URL_FIELD = /^KP2A_URL(?:_(\d+))?$/i;

function isAdditionalUrlField(name) {
  return ADDITIONAL_URL_FIELD.test(String(name || ''));
}

function isReservedEntryField(name) {
  return RESERVED_ENTRY_FIELDS.has(String(name).toLowerCase())
    || isTotpFieldName(name)
    || isAdditionalUrlField(name);
}

function additionalUrlsFromRaw(entry) {
  return Array.from(entry.fields.keys())
    .filter(isAdditionalUrlField)
    .map((name) => {
      const match = String(name).match(ADDITIONAL_URL_FIELD);
      return { name, order: match?.[1] === undefined ? 0 : Number(match[1]) + 1 };
    })
    .sort((left, right) => left.order - right.order || left.name.localeCompare(right.name))
    .map(({ name }) => fieldText(entry, name).trim())
    .filter(Boolean);
}

function replaceAdditionalUrls(entry, urls) {
  for (const name of [...entry.fields.keys()]) {
    if (isAdditionalUrlField(name)) deleteField(entry, name);
  }
  for (const [index, value] of urls.entries()) {
    setField(entry, index === 0 ? 'KP2A_URL' : `KP2A_URL_${index}`, value);
  }
}

function validateAdditionalUrls(urls) {
  if (!Array.isArray(urls)) throw new Error('Additional URLs must be a list');
  if (urls.length > 32) throw new Error('Too many additional URLs');
  const seen = new Set();
  const result = [];
  for (const value of urls) {
    if (typeof value !== 'string') throw new Error('Additional URL must be text');
    const url = value.trim();
    if (!url) continue;
    if (url.length > 8192) throw new Error('Additional URL is too long');
    const normalized = url.toLowerCase();
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    result.push(url);
  }
  return result;
}

function normalizeStoredUrl(value) {
  const url = String(value || '').trim();
  return normalizeUrlOrigin(url) || url;
}

function normalizeAdditionalUrlValues(urls, primaryUrl = '') {
  const primary = normalizeStoredUrl(primaryUrl).toLowerCase();
  const seen = new Set(primary ? [primary] : []);
  const result = [];
  for (const value of urls) {
    const normalized = normalizeStoredUrl(value);
    const key = normalized.toLowerCase();
    if (!normalized || seen.has(key)) continue;
    seen.add(key);
    result.push(normalized);
  }
  return result;
}

function normalizedAdditionalUrls(urls, primaryUrl = '') {
  return normalizeAdditionalUrlValues(validateAdditionalUrls(urls), primaryUrl);
}

function additionalAttributesFromRaw(entry) {
  const attributes = [];
  for (const [name, rawValue] of entry.fields.entries()) {
    if (isReservedEntryField(name)) continue;
    attributes.push({
      name,
      value: fieldText(entry, name),
      protected: rawValue instanceof kdbxweb.ProtectedValue,
    });
  }
  return attributes;
}

function attributesEqual(left, right) {
  if (left.length !== right.length) return false;
  const current = new Map(left.map((attribute) => [attribute.name, attribute]));
  return right.every((attribute) => {
    const existing = current.get(attribute.name);
    return existing
      && existing.value === attribute.value
      && existing.protected === attribute.protected;
  });
}

function replaceAdditionalAttributes(entry, attributes) {
  for (const name of [...entry.fields.keys()]) {
    if (!isReservedEntryField(name)) deleteField(entry, name);
  }
  for (const attribute of attributes) {
    const value = attribute.protected
      ? kdbxweb.ProtectedValue.fromString(attribute.value)
      : attribute.value;
    if (typeof entry.fields.set === 'function') entry.fields.set(attribute.name, value);
    else entry.fields[attribute.name] = value;
  }
}

function validateAdditionalAttributes(attributes) {
  if (!Array.isArray(attributes)) throw new Error('Additional attributes must be a list');
  if (attributes.length > 100) throw new Error('Too many additional attributes');
  const names = new Set();
  return attributes.map((attribute) => {
    const name = typeof attribute?.name === 'string' ? attribute.name.trim() : '';
    if (!name) throw new Error('Additional attribute name is required');
    if (name.length > 256) throw new Error('Additional attribute name is too long');
    if (isReservedEntryField(name)) throw new Error(`${name} is managed by PassDav`);
    const normalizedName = name.toLowerCase();
    if (names.has(normalizedName)) throw new Error(`Duplicate additional attribute: ${name}`);
    names.add(normalizedName);
    if (typeof attribute.value !== 'string') throw new Error(`${name} value must be text`);
    return { name, value: attribute.value, protected: attribute.protected === true };
  });
}

function entryId(entry) {
  return entry.uuid?.id || cryptoRandomId();
}

function totpText(entry) {
  return totpValueFromFields((key) => fieldText(entry, key));
}

function toEntry(e, group, id = entryId(e)) {
  const url = fieldText(e, 'URL');
  const additionalUrls = additionalUrlsFromRaw(e);
  // Support KeePassXC's `otp` and KeePass' structured TimeOtp fields.
  const totpRaw = totpText(e);
  return {
    id,
    title: fieldText(e, 'Title'),
    username: fieldText(e, 'UserName'),
    password: fieldText(e, 'Password'),
    url,
    additionalUrls,
    urls: [url, ...additionalUrls].filter(Boolean),
    notes: fieldText(e, 'Notes'),
    totp: totpRaw || null,
    icon: e.icon ?? 0,
    tags: Array.from(e.tags || []),
    group,
    groupId: e.parentGroup?.uuid?.id || '',
  };
}

function isoDate(value) {
  return value instanceof Date && Number.isFinite(value.getTime())
    ? value.toISOString()
    : null;
}

function uuidMetadata(value) {
  if (value?.empty) return { base64: '', hex: '' };
  const base64 = value?.id || '';
  if (!base64) return { base64: '', hex: '' };
  try {
    const hex = kdbxweb.ByteUtils.bytesToHex(kdbxweb.ByteUtils.base64ToBytes(base64)).toUpperCase();
    return {
      base64,
      hex: hex.length === 32
        ? `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
        : hex,
    };
  } catch {
    return { base64, hex: '' };
  }
}

function attachmentSize(binary) {
  const value = binary?.value ?? binary;
  if (value instanceof ArrayBuffer) return value.byteLength;
  if (Number.isFinite(value?.byteLength)) return value.byteLength;
  return null;
}

function toEntrySummaryFromRaw(e, group, id = entryId(e)) {
  const url = fieldText(e, 'URL');
  const additionalUrls = additionalUrlsFromRaw(e);
  return {
    id,
    title: fieldText(e, 'Title'),
    username: fieldText(e, 'UserName'),
    url,
    additionalUrls,
    urls: [url, ...additionalUrls].filter(Boolean),
    group,
    hasTotp: Boolean(totpText(e)),
  };
}

function getEntryIndex() {
  if (!db) return new Map();
  if (entryIndex) return entryIndex;

  const index = new Map();
  const walk = (group, path) => {
    const groupPath = path ? `${path}/${group.name}` : group.name;
    for (const raw of group.entries) {
      const id = entryId(raw);
      index.set(id, {
        raw,
        group: groupPath,
        recycled: groupIsInRecycleBin(group),
        summary: toEntrySummaryFromRaw(raw, groupPath, id),
      });
    }
    for (const sub of group.groups) walk(sub, groupPath);
  };
  walk(db.getDefaultGroup(), '');
  entryIndex = index;
  return index;
}

function invalidateEntryIndex() {
  entryIndex = null;
}

function cryptoRandomId() {
  const b = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
}

/**
 * Match entries whose normalized URL origin matches the requesting page.
 * @param {string} domain full page URL or host
 */
export function getEntriesForDomain(domain) {
  if (!domain) return [];
  return getEntrySummariesForDomain(domain)
    .map((summary) => getEntryById(summary.id))
    .filter(Boolean);
}

export function toEntrySummary(entry) {
  return {
    id: entry.id,
    title: entry.title,
    username: entry.username,
    url: entry.url,
    additionalUrls: Array.from(entry.additionalUrls || []),
    urls: Array.from(entry.urls || [entry.url]).filter(Boolean),
    group: entry.group,
    hasTotp: entry.hasTotp ?? Boolean(entry.totp),
  };
}

export function getEntrySummariesForDomain(pageUrl) {
  return Array.from(getEntryIndex().values())
    .filter((record) => !record.recycled
      && record.summary.urls.some((url) => matchesEntryUrl(url, pageUrl)))
    .map((record) => toEntrySummary(record.summary));
}

export function getAllEntrySummaries() {
  return Array.from(getEntryIndex().values())
    .filter((record) => !record.recycled)
    .map((record) => toEntrySummary(record.summary));
}

/**
 * Return popup-only metadata, including safe embedded KDBX custom icons.
 * This must never be used for content-script messages: icon bytes are
 * decrypted Vault data and belong only in trusted extension UI.
 */
export function getAllEntrySummariesForUi() {
  const customIcons = {};
  const attemptedIcons = new Set();
  let totalIconBytes = 0;
  const entries = Array.from(getEntryIndex().values())
    .filter((record) => !record.recycled)
    .map((record) => {
      const summary = toEntrySummary(record.summary);
      const customIconId = record.raw.customIcon?.id;
      if (!customIconId) return summary;

      if (!attemptedIcons.has(customIconId)) {
        attemptedIcons.add(customIconId);
        const icon = db?.meta?.customIcons?.get(customIconId);
        const bytes = icon?.data instanceof Uint8Array
          ? icon.data
          : icon?.data instanceof ArrayBuffer
            ? new Uint8Array(icon.data)
            : null;
        const mime = bytes ? faviconMimeType(bytes) : null;
        if (mime
            && bytes.byteLength <= MAX_CUSTOM_ICON_BYTES
            && totalIconBytes + bytes.byteLength <= MAX_CUSTOM_ICONS_TOTAL_BYTES) {
          customIcons[customIconId] = `data:${mime};base64,${kdbxweb.ByteUtils.bytesToBase64(bytes)}`;
          totalIconBytes += bytes.byteLength;
        }
      }

      return customIcons[customIconId] ? { ...summary, customIconId } : summary;
    });
  return { entries, customIcons };
}

export function getGroups() {
  if (!db) return [];
  const groups = [];
  const walk = (group, path) => {
    if (groupIsInRecycleBin(group)) return;
    const groupPath = path ? `${path}/${group.name}` : group.name;
    groups.push({ id: group.uuid?.id || '', name: group.name, path: groupPath });
    for (const sub of group.groups) walk(sub, groupPath);
  };
  walk(db.getDefaultGroup(), '');
  return groups.filter((group) => group.id);
}

export function entryMatchesUrl(entryId, pageUrl) {
  const record = getEntryIndex().get(entryId);
  return Boolean(record && !record.recycled
    && record.summary.urls.some((url) => matchesEntryUrl(url, pageUrl)));
}

/** @param {string} entryId */
export function getEntryById(entryId) {
  const record = getEntryIndex().get(entryId);
  return record && !record.recycled
    ? toEntry(record.raw, record.group, record.summary.id)
    : null;
}

/** Return non-standard KDBX string fields, including their protection flag. */
export function getEntryAdditionalAttributes(entryId) {
  const record = getEntryIndex().get(entryId);
  if (!record || record.recycled) return null;
  return additionalAttributesFromRaw(record.raw);
}

/** Return trusted-UI-only KDBX metadata without attachment contents. */
export function getEntryMetadata(entryId) {
  const record = getEntryIndex().get(entryId);
  if (!record || record.recycled) return null;
  const entry = record.raw;
  const times = entry.times || {};
  const autoType = entry.autoType || {};
  const customData = Array.from(entry.customData || [], ([name, item]) => ({
    name,
    modifiedAt: isoDate(item?.lastModified),
  }));
  return {
    uuid: uuidMetadata(entry.uuid),
    group: record.group,
    groupUuid: uuidMetadata(entry.parentGroup?.uuid),
    previousGroupUuid: uuidMetadata(entry.previousParentGroup),
    createdAt: isoDate(times.creationTime),
    modifiedAt: isoDate(times.lastModTime),
    accessedAt: isoDate(times.lastAccessTime),
    locationChangedAt: isoDate(times.locationChanged),
    expires: times.expires === true,
    expiresAt: times.expires === true ? isoDate(times.expiryTime) : null,
    usageCount: Number.isFinite(times.usageCount) ? times.usageCount : null,
    historyCount: Array.isArray(entry.history) ? entry.history.length : 0,
    tags: Array.from(entry.tags || []),
    iconId: Number.isFinite(entry.icon) ? entry.icon : null,
    customIconUuid: uuidMetadata(entry.customIcon),
    attachments: Array.from(entry.binaries || [], ([name, binary]) => ({
      name,
      size: attachmentSize(binary),
    })),
    autoType: {
      enabled: autoType.enabled !== false,
      obfuscation: Number.isFinite(autoType.obfuscation) ? autoType.obfuscation : 0,
      defaultSequence: autoType.defaultSequence || '',
      associations: Array.from(autoType.items || [], (item) => ({
        window: item?.window || '',
        sequence: item?.keystrokeSequence || '',
      })),
    },
    qualityCheck: entry.qualityCheck ?? null,
    overrideUrl: entry.overrideUrl || '',
    foregroundColor: entry.fgColor || '',
    backgroundColor: entry.bgColor || '',
    customData,
  };
}

function attachmentBinaryValue(value) {
  return value?.value ?? value;
}

export function getEntryAttachment(entryId, name) {
  const record = getEntryIndex().get(entryId);
  if (!record || record.recycled) return null;
  const attachmentName = String(name || '');
  const stored = record.raw.binaries.get(attachmentName);
  if (!stored) return null;
  const value = attachmentBinaryValue(stored);
  const bytes = value instanceof kdbxweb.ProtectedValue
    ? value.getBinary()
    : value instanceof ArrayBuffer
      ? new Uint8Array(value)
      : value instanceof Uint8Array
        ? value
        : null;
  if (!bytes || bytes.byteLength > MAX_ATTACHMENT_BYTES) {
    throw new Error('Attachment is too large to download in PassDav');
  }
  try {
    return {
      name: attachmentName,
      size: bytes.byteLength,
      base64: kdbxweb.ByteUtils.bytesToBase64(bytes),
    };
  } finally {
    if (value instanceof kdbxweb.ProtectedValue) bytes.fill(0);
  }
}

export async function addEntryAttachments(entryId, attachments) {
  const record = getEntryIndex().get(entryId);
  if (!record || record.recycled) throw new Error('Entry not found');
  if (!Array.isArray(attachments) || !attachments.length || attachments.length > 10) {
    throw new Error('Select between 1 and 10 attachments');
  }
  const prepared = [];
  let totalBytes = 0;
  for (const attachment of attachments) {
    const name = typeof attachment?.name === 'string' ? attachment.name.trim() : '';
    if (!name || name.length > 255 || /[\u0000/\\]/.test(name)) {
      throw new Error('Attachment name is invalid');
    }
    if (typeof attachment.base64 !== 'string' || attachment.base64.length > MAX_ATTACHMENT_BYTES * 1.4) {
      throw new Error(`${name} is too large`);
    }
    if (attachment.base64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(attachment.base64)) {
      throw new Error(`${name} is not valid attachment data`);
    }
    let bytes;
    try {
      bytes = kdbxweb.ByteUtils.base64ToBytes(attachment.base64);
    } catch {
      throw new Error(`${name} is not valid attachment data`);
    }
    if (bytes.byteLength > MAX_ATTACHMENT_BYTES) throw new Error(`${name} exceeds 5 MB`);
    totalBytes += bytes.byteLength;
    if (totalBytes > MAX_ATTACHMENT_BATCH_BYTES) throw new Error('Attachments exceed the 10 MB batch limit');
    prepared.push({ name, bytes });
  }

  record.raw.pushHistory();
  for (const { name, bytes } of prepared) {
    const binary = await db.createBinary(bytes);
    record.raw.binaries.set(name, binary);
  }
  record.raw.times.lastModTime = new Date();
  invalidateEntryIndex();
  return true;
}

export async function removeEntryAttachment(entryId, name) {
  const record = getEntryIndex().get(entryId);
  if (!record || record.recycled) throw new Error('Entry not found');
  const attachmentName = String(name || '');
  if (!record.raw.binaries.has(attachmentName)) throw new Error('Attachment not found');
  record.raw.pushHistory();
  record.raw.binaries.delete(attachmentName);
  record.raw.times.lastModTime = new Date();
  db.cleanup({ binaries: true });
  invalidateEntryIndex();
  return true;
}

/** Return non-secret revision summaries, newest first. */
export function getEntryHistory(entryId) {
  const record = getEntryIndex().get(entryId);
  if (!record || record.recycled) return null;
  return record.raw.history
    .map((revision, index) => ({
      index,
      modifiedAt: isoDate(revision.times?.lastModTime),
      title: fieldText(revision, 'Title'),
      username: fieldText(revision, 'UserName'),
      url: fieldText(revision, 'URL'),
      hasPassword: Boolean(fieldText(revision, 'Password')),
      hasTotp: Boolean(totpText(revision)),
    }))
    .reverse();
}

/** Restore one historical revision as the current entry, retaining the current state in history. */
export async function restoreEntryHistory(entryId, revisionIndex, modifiedAt) {
  const record = getEntryIndex().get(entryId);
  if (!record || record.recycled) throw new Error('Entry not found');
  if (!Number.isInteger(revisionIndex) || revisionIndex < 0 || revisionIndex >= record.raw.history.length) {
    throw new Error('History revision not found');
  }
  const revision = record.raw.history[revisionIndex];
  if (modifiedAt && isoDate(revision.times?.lastModTime) !== modifiedAt) {
    throw new Error('History changed; reopen the entry and try again');
  }
  const entry = record.raw;
  entry.pushHistory();
  entry.copyFrom(revision);
  entry.times.lastModTime = new Date();
  invalidateEntryIndex();
  return true;
}

export function getRecycledEntrySummaries() {
  return Array.from(getEntryIndex().values())
    .filter((record) => record.recycled)
    .map((record) => ({
      ...toEntrySummary(record.summary),
      deletedFromGroupId: record.raw.previousParentGroup?.id || '',
      deletedAt: isoDate(record.raw.times?.locationChanged),
    }));
}

function healthEntrySummary(record) {
  return {
    id: record.summary.id,
    title: record.summary.title,
    username: record.summary.username,
    url: record.summary.url,
    group: record.summary.group,
  };
}

/** Build an offline report without returning password values to the UI. */
export function getPasswordHealthReport(now = new Date()) {
  const records = Array.from(getEntryIndex().values()).filter((record) => !record.recycled);
  const included = records.filter((record) => record.raw.qualityCheck !== false);
  const passwordGroups = new Map();
  const assessments = new Map();

  for (const record of included) {
    const password = fieldText(record.raw, 'Password');
    assessments.set(record.summary.id, assessPassword(password));
    if (password) {
      if (!passwordGroups.has(password)) passwordGroups.set(password, []);
      passwordGroups.get(password).push(record);
    }
  }

  const reusedIds = new Set();
  const reusedGroups = [];
  for (const duplicateRecords of passwordGroups.values()) {
    if (duplicateRecords.length < 2) continue;
    duplicateRecords.forEach((record) => reusedIds.add(record.summary.id));
    reusedGroups.push({ entries: duplicateRecords.map(healthEntrySummary) });
  }

  const issues = included.flatMap((record) => {
    const assessment = assessments.get(record.summary.id);
    const kinds = [];
    if (assessment.level === 'missing') kinds.push('missing');
    else if (assessment.level === 'weak' || assessment.level === 'fair') kinds.push('weak');
    if (reusedIds.has(record.summary.id)) kinds.push('reused');
    const expires = record.raw.times?.expires === true;
    const expiryTime = record.raw.times?.expiryTime;
    if (expires && expiryTime instanceof Date && expiryTime <= now) kinds.push('expired');
    if (!kinds.length) return [];
    return [{
      ...healthEntrySummary(record),
      kinds,
      score: assessment.score,
      level: assessment.level,
      reasons: assessment.reasons,
      expiresAt: expires ? isoDate(expiryTime) : null,
    }];
  });

  return {
    generatedAt: now.toISOString(),
    total: records.length,
    scanned: included.length,
    excluded: records.length - included.length,
    healthy: included.length - issues.length,
    weak: issues.filter((item) => item.kinds.includes('weak')).length,
    missing: issues.filter((item) => item.kinds.includes('missing')).length,
    reused: reusedIds.size,
    expired: issues.filter((item) => item.kinds.includes('expired')).length,
    issues,
    reusedGroups,
  };
}

/** Restore a recycled entry to its previous group, falling back to the database root. */
export async function restoreRecycledEntry(entryId) {
  const record = getEntryIndex().get(entryId);
  if (!record?.recycled) throw new Error('Recycled entry not found');
  const previous = record.raw.previousParentGroup?.id
    ? getRawGroupById(record.raw.previousParentGroup.id)
    : null;
  const target = previous && !groupIsInRecycleBin(previous) ? previous : db.getDefaultGroup();
  db.move(record.raw, target);
  invalidateEntryIndex();
  return true;
}

/** @param {string} entryId @returns {Promise<{code:string,period:number,expiresIn:number}|null>} */
export async function getTotpForEntry(entryId) {
  const entry = getEntryById(entryId);
  if (!entry?.totp) return null;
  const seed = parseTotpSeed(entry.totp);
  if (!seed) return null;
  return computeTotp(seed);
}

/** Replace or remove the KeePassXC-compatible protected `otp` field. */
export async function setEntryTotp(entryId, value) {
  return updateEntry(entryId, { totp: value });
}

// --- write-back support (banner save / update) ---

function* walkRawGroups(group) {
  yield group;
  for (const sub of group.groups) yield* walkRawGroups(sub);
}

function getRawGroupById(groupId) {
  if (!db || !groupId) return null;
  for (const group of walkRawGroups(db.getDefaultGroup())) {
    if (group.uuid?.id === groupId) return group;
  }
  return null;
}

function groupIsInRecycleBin(group) {
  const recycleBinId = db?.meta?.recycleBinUuid?.id;
  if (!recycleBinId) return false;
  for (let current = group; current; current = current.parentGroup) {
    if (current.uuid?.id === recycleBinId) return true;
  }
  return false;
}

/** Find the raw kdbxweb entry object by its flattened id. */
function getRawEntryById(entryId) {
  return getEntryIndex().get(entryId)?.raw || null;
}

/**
 * Add a new entry to the selected group, falling back to the root group.
 * @param {{username:string,password:string,url:string,additionalUrls?:string[],title?:string,notes?:string,groupId?:string,totp?:string,attributes?:Array<{name:string,value:string,protected:boolean}>}} fields
 * @returns {Promise<string>} the new entry id
 */
export async function addEntry(fields) {
  if (!db || !credentials) throw new Error('Vault not loaded');
  // kdbxweb's API is db.createEntry(group), not group.createEntry()
  const group = fields.groupId ? getRawGroupById(fields.groupId) : db.getDefaultGroup();
  if (!group || groupIsInRecycleBin(group)) throw new Error('Target group not found');
  const attributes = fields.attributes === undefined
    ? undefined
    : validateAdditionalAttributes(fields.attributes);
  const url = normalizeStoredUrl(fields.url);
  const additionalUrls = fields.additionalUrls === undefined
    ? []
    : normalizedAdditionalUrls(fields.additionalUrls, url);
  const entry = db.createEntry(group);
  // fields is a plain object (not a Map) — assign directly
  setField(entry, 'Title', fields.title || url || 'New entry');
  setField(entry, 'UserName', fields.username || '');
  setField(entry, 'Password', fields.password || '');
  setField(entry, 'URL', url);
  replaceAdditionalUrls(entry, additionalUrls);
  setField(entry, 'Notes', fields.notes || '');
  if (fields.totp) setField(entry, 'otp', fields.totp);
  if (attributes !== undefined) replaceAdditionalAttributes(entry, attributes);
  const id = entry.uuid?.id || cryptoRandomId();
  invalidateEntryIndex();
  return id;
}

/** Move an entry to the KeePass recycle bin, creating it when necessary. */
export async function deleteEntryToRecycleBin(entryId) {
  if (!db || !credentials) throw new Error('Vault not loaded');
  const entry = getRawEntryById(entryId);
  if (!entry || groupIsInRecycleBin(entry.parentGroup)) throw new Error('Entry not found');
  db.createRecycleBin();
  const recycleBin = db.meta.recycleBinUuid ? db.getGroup(db.meta.recycleBinUuid) : null;
  if (!recycleBin) throw new Error('Unable to create the KDBX recycle bin');
  db.move(entry, recycleBin);
  invalidateEntryIndex();
  return true;
}

/**
 * Update an existing entry and optionally move it to another group.
 * @param {string} entryId
 * @param {{title?:string,username?:string,password?:string,url?:string,additionalUrls?:string[],notes?:string,groupId?:string,totp?:string,attributes?:Array<{name:string,value:string,protected:boolean}>}} fields
 */
export async function updateEntry(entryId, fields) {
  const entry = getRawEntryById(entryId);
  if (!entry) throw new Error('Entry not found for update');
  const targetGroup = fields.groupId === undefined ? entry.parentGroup : getRawGroupById(fields.groupId);
  if (fields.groupId !== undefined && !targetGroup) throw new Error('Target group not found');
  const nextAttributes = fields.attributes === undefined
    ? undefined
    : validateAdditionalAttributes(fields.attributes);
  const currentAttributes = nextAttributes === undefined ? null : additionalAttributesFromRaw(entry);
  const nextUrl = fields.url === undefined ? undefined : normalizeStoredUrl(fields.url);
  const primaryForAdditionalUrls = nextUrl === undefined ? fieldText(entry, 'URL') : nextUrl;
  const nextAdditionalUrls = fields.additionalUrls === undefined
    ? undefined
    : normalizedAdditionalUrls(fields.additionalUrls, primaryForAdditionalUrls);
  const currentAdditionalUrls = nextAdditionalUrls === undefined ? null : additionalUrlsFromRaw(entry);

  const changed =
    (fields.title !== undefined && fieldText(entry, 'Title') !== fields.title) ||
    (fields.username !== undefined && fieldText(entry, 'UserName') !== fields.username) ||
    (fields.password !== undefined && fieldText(entry, 'Password') !== fields.password) ||
    (nextUrl !== undefined && fieldText(entry, 'URL') !== nextUrl) ||
    (nextAdditionalUrls !== undefined
      && JSON.stringify(currentAdditionalUrls) !== JSON.stringify(nextAdditionalUrls)) ||
    (fields.notes !== undefined && fieldText(entry, 'Notes') !== fields.notes) ||
    (fields.totp !== undefined && totpText(entry) !== fields.totp) ||
    (nextAttributes !== undefined && !attributesEqual(currentAttributes, nextAttributes)) ||
    targetGroup !== entry.parentGroup;
  if (!changed) return false;

  entry.pushHistory();
  if (fields.title !== undefined) setField(entry, 'Title', fields.title);
  if (fields.username !== undefined) setField(entry, 'UserName', fields.username);
  if (fields.password !== undefined) setField(entry, 'Password', fields.password);
  if (nextUrl !== undefined) setField(entry, 'URL', nextUrl);
  if (nextAdditionalUrls !== undefined) replaceAdditionalUrls(entry, nextAdditionalUrls);
  if (fields.notes !== undefined) setField(entry, 'Notes', fields.notes);
  if (fields.totp !== undefined) {
    // Remove legacy aliases so clearing/replacing cannot leave an older seed
    // active behind the canonical field.
    for (const key of KEEPASS_TOTP_FIELD_NAMES) deleteField(entry, key);
    if (fields.totp) setField(entry, 'otp', fields.totp);
  }
  if (nextAttributes !== undefined) replaceAdditionalAttributes(entry, nextAttributes);
  if (targetGroup !== entry.parentGroup) db.move(entry, targetGroup);
  entry.times.lastModTime = new Date();
  invalidateEntryIndex();
  return true;
}

function normalizedRawUrlState(entry) {
  const currentUrl = fieldText(entry, 'URL');
  const currentAdditionalUrls = additionalUrlsFromRaw(entry);
  const url = normalizeStoredUrl(currentUrl);
  const additionalUrls = normalizeAdditionalUrlValues(currentAdditionalUrls, url);
  return {
    currentUrl,
    currentAdditionalUrls,
    url,
    additionalUrls,
    changed: currentUrl !== url
      || JSON.stringify(currentAdditionalUrls) !== JSON.stringify(additionalUrls),
  };
}

function normalizeRawEntryUrls(entry) {
  const state = normalizedRawUrlState(entry);
  if (!state.changed) return 0;
  let changedUrls = state.currentUrl === state.url ? 0 : 1;
  changedUrls += Math.max(state.currentAdditionalUrls.length, state.additionalUrls.length);
  setField(entry, 'URL', state.url);
  replaceAdditionalUrls(entry, state.additionalUrls);
  return changedUrls;
}

/** Read-only preview used to avoid a no-op WebDAV write after migration. */
export function previewUrlOriginNormalization() {
  if (!db || !credentials) return { entries: 0, revisions: 0 };
  let entries = 0;
  let revisions = 0;
  for (const { raw } of getEntryIndex().values()) {
    let entryChanged = normalizedRawUrlState(raw).changed;
    for (const revision of raw.history || []) {
      if (!normalizedRawUrlState(revision).changed) continue;
      revisions += 1;
      entryChanged = true;
    }
    if (entryChanged) entries += 1;
  }
  return { entries, revisions };
}

/** Remove paths/query/fragment from every current and historical entry URL. */
export function normalizeAllEntryUrlsToOrigins() {
  if (!db || !credentials) throw new Error('Vault not loaded');
  let entries = 0;
  let revisions = 0;
  let urls = 0;
  const now = new Date();
  for (const { raw } of getEntryIndex().values()) {
    let entryChanged = false;
    const currentChanged = normalizeRawEntryUrls(raw);
    if (currentChanged) {
      urls += currentChanged;
      entryChanged = true;
    }
    for (const revision of raw.history || []) {
      const revisionChanged = normalizeRawEntryUrls(revision);
      if (!revisionChanged) continue;
      urls += revisionChanged;
      revisions += 1;
      entryChanged = true;
    }
    if (!entryChanged) continue;
    entries += 1;
    raw.times.lastModTime = now;
  }
  if (entries) invalidateEntryIndex();
  return { entries, revisions, urls };
}

/**
 * Serialize the in-memory db to an encrypted ArrayBuffer (for WebDAV PUT).
 * @returns {Promise<{buffer:ArrayBuffer, etag:string}>}
 */
export async function serializeVault() {
  if (!db || !credentials) throw new Error('Vault not loaded');
  const buffer = await db.save();
  return { buffer, etag };
}

function signatureText(value) {
  return value instanceof kdbxweb.ProtectedValue ? value.getText() : String(value ?? '');
}

function entryMergeSignature(entry) {
  const fields = Array.from(entry.fields, ([name, value]) => [name, signatureText(value)])
    .sort(([left], [right]) => left.localeCompare(right));
  const binaries = Array.from(entry.binaries, ([name, value]) => {
    const binary = attachmentBinaryValue(value);
    let identity = value?.hash;
    if (!identity && binary instanceof kdbxweb.ProtectedValue) {
      const bytes = binary.getBinary();
      try {
        identity = `protected:${bytes.byteLength}:${kdbxweb.ByteUtils.bytesToBase64(bytes)}`;
      } finally {
        bytes.fill(0);
      }
    } else if (!identity && binary instanceof ArrayBuffer) {
      identity = `buffer:${binary.byteLength}:${kdbxweb.ByteUtils.bytesToBase64(binary)}`;
    }
    identity ||= `unknown:${attachmentSize(binary)}`;
    return [name, identity];
  }).sort(([left], [right]) => left.localeCompare(right));
  return JSON.stringify({
    parent: entry.parentGroup?.uuid?.id || '',
    previousParent: entry.previousParentGroup?.id || '',
    fields,
    binaries,
    tags: Array.from(entry.tags || []),
    icon: entry.icon ?? null,
    customIcon: entry.customIcon?.id || '',
    overrideUrl: entry.overrideUrl || '',
    autoType: entry.autoType || null,
    qualityCheck: entry.qualityCheck ?? null,
    lastModified: isoDate(entry.times?.lastModTime),
    locationChanged: isoDate(entry.times?.locationChanged),
    expires: entry.times?.expires === true,
    expiresAt: isoDate(entry.times?.expiryTime),
    history: Array.from(entry.history || [], (revision) => isoDate(revision.times?.lastModTime)),
  });
}

function groupMergeSignature(group) {
  return JSON.stringify({
    parent: group.parentGroup?.uuid?.id || '',
    name: group.name || '',
    notes: group.notes || '',
    icon: group.icon ?? null,
    customIcon: group.customIcon?.id || '',
    expanded: group.expanded ?? null,
    enableAutoType: group.enableAutoType ?? null,
    enableSearching: group.enableSearching ?? null,
    lastModified: isoDate(group.times?.lastModTime),
    locationChanged: isoDate(group.times?.locationChanged),
  });
}

function databaseObjectSignatures(database) {
  const entries = new Map();
  const groups = new Map();
  for (const item of database.getDefaultGroup().allGroupsAndEntries()) {
    if (item instanceof kdbxweb.KdbxEntry) entries.set(item.uuid.id, entryMergeSignature(item));
    else groups.set(item.uuid.id, groupMergeSignature(item));
  }
  return { entries, groups };
}

function changedObjectIds(base, candidate) {
  const changed = new Set();
  for (const id of new Set([...base.keys(), ...candidate.keys()])) {
    if (base.get(id) !== candidate.get(id)) changed.add(id);
  }
  return changed;
}

function intersect(left, right) {
  return [...left].filter((value) => right.has(value));
}

function mergeMetaSignature(database) {
  const meta = database.meta;
  return JSON.stringify({
    name: meta.name || '',
    description: meta.desc || '',
    defaultUser: meta.defaultUser || '',
    recycleBinEnabled: meta.recycleBinEnabled === true,
    recycleBinUuid: meta.recycleBinUuid?.id || '',
    historyMaxItems: meta.historyMaxItems ?? null,
    historyMaxSize: meta.historyMaxSize ?? null,
    maintenanceHistoryDays: meta.maintenanceHistoryDays ?? null,
    color: meta.color || '',
  });
}

/**
 * Three-way merge an updated remote Vault into the active local candidate.
 * The encrypted cached Vault is the common base. Same-object changes are
 * rejected instead of relying on last-write-wins semantics.
 */
export async function mergeRemoteVaultSafely(baseBuffer, remoteBuffer, remoteEtag) {
  if (!db || !credentials) throw new Error('Vault not loaded');
  if (!(baseBuffer instanceof ArrayBuffer) || !(remoteBuffer instanceof ArrayBuffer) || !remoteEtag) {
    throw new Error('A verified common merge base and remote ETag are required');
  }
  const [base, remote] = await Promise.all([
    kdbxweb.Kdbx.load(baseBuffer, credentials),
    kdbxweb.Kdbx.load(remoteBuffer, credentials),
  ]);
  const rootId = db.getDefaultGroup().uuid?.id;
  if (!rootId || base.getDefaultGroup().uuid?.id !== rootId || remote.getDefaultGroup().uuid?.id !== rootId) {
    const error = new Error('The remote Vault is not a replica of the unlocked database');
    error.code = 'MERGE_CONFLICT';
    throw error;
  }

  const baseObjects = databaseObjectSignatures(base);
  const localObjects = databaseObjectSignatures(db);
  const remoteObjects = databaseObjectSignatures(remote);
  const localEntryChanges = changedObjectIds(baseObjects.entries, localObjects.entries);
  const remoteEntryChanges = changedObjectIds(baseObjects.entries, remoteObjects.entries);
  const localGroupChanges = changedObjectIds(baseObjects.groups, localObjects.groups);
  const remoteGroupChanges = changedObjectIds(baseObjects.groups, remoteObjects.groups);
  const entryConflicts = intersect(localEntryChanges, remoteEntryChanges);
  const groupConflicts = intersect(localGroupChanges, remoteGroupChanges);
  const localMetaChanged = mergeMetaSignature(base) !== mergeMetaSignature(db);
  const remoteMetaChanged = mergeMetaSignature(base) !== mergeMetaSignature(remote);
  const metaConflict = localMetaChanged && remoteMetaChanged
    && mergeMetaSignature(db) !== mergeMetaSignature(remote);

  if (entryConflicts.length || groupConflicts.length || metaConflict) {
    const detail = [
      entryConflicts.length ? `${entryConflicts.length} entry` : '',
      groupConflicts.length ? `${groupConflicts.length} group` : '',
      metaConflict ? 'database settings' : '',
    ].filter(Boolean).join(', ');
    const error = new Error(`WebDAV merge needs manual review because both sides changed ${detail}`);
    error.code = 'MERGE_CONFLICT';
    throw error;
  }

  db.merge(remote);
  etag = remoteEtag;
  entryIndex = null;
  return {
    localChanges: localEntryChanges.size + localGroupChanges.size,
    remoteChanges: remoteEntryChanges.size + remoteGroupChanges.size,
  };
}

export function markRemoteWriteCommitted() {
  db?.removeLocalEditState();
}

export { loadVault as load };
