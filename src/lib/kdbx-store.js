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
import { matchesEntryUrl } from './url-match.js';
import { faviconMimeType } from './favicon.js';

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
  const nextCredentials = new kdbxweb.Credentials(
    kdbxweb.ProtectedValue.fromString(password),
    keyFile,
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

/** Flatten the db into plain entry objects. */
export function getAllEntries() {
  return Array.from(getEntryIndex().values(), (record) =>
    toEntry(record.raw, record.group, record.summary.id));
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

function isReservedEntryField(name) {
  return RESERVED_ENTRY_FIELDS.has(String(name).toLowerCase()) || isTotpFieldName(name);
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
  // Support KeePassXC's `otp` and KeePass' structured TimeOtp fields.
  const totpRaw = totpText(e);
  return {
    id,
    title: fieldText(e, 'Title'),
    username: fieldText(e, 'UserName'),
    password: fieldText(e, 'Password'),
    url,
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
  return {
    id,
    title: fieldText(e, 'Title'),
    username: fieldText(e, 'UserName'),
    url: fieldText(e, 'URL'),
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
      index.set(id, { raw, group: groupPath, summary: toEntrySummaryFromRaw(raw, groupPath, id) });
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
 * Match entries whose URL host equals / is a subdomain of the given domain.
 * @param {string} domain  e.g. "example.com" (no scheme)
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
    group: entry.group,
    hasTotp: entry.hasTotp ?? Boolean(entry.totp),
  };
}

export function getEntrySummariesForDomain(pageUrl) {
  return Array.from(getEntryIndex().values(), (record) => record.summary)
    .filter((summary) => matchesEntryUrl(summary.url, pageUrl))
    .map(toEntrySummary);
}

export function getAllEntrySummaries() {
  return Array.from(getEntryIndex().values(), (record) => toEntrySummary(record.summary));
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
  const entries = Array.from(getEntryIndex().values(), (record) => {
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
    const groupPath = path ? `${path}/${group.name}` : group.name;
    groups.push({ id: group.uuid?.id || '', name: group.name, path: groupPath });
    for (const sub of group.groups) walk(sub, groupPath);
  };
  walk(db.getDefaultGroup(), '');
  return groups.filter((group) => group.id);
}

export function entryMatchesUrl(entryId, pageUrl) {
  const record = getEntryIndex().get(entryId);
  return Boolean(record && matchesEntryUrl(record.summary.url, pageUrl));
}

/** @param {string} entryId */
export function getEntryById(entryId) {
  const record = getEntryIndex().get(entryId);
  return record ? toEntry(record.raw, record.group, record.summary.id) : null;
}

/** Return non-standard KDBX string fields, including their protection flag. */
export function getEntryAdditionalAttributes(entryId) {
  const entry = getRawEntryById(entryId);
  if (!entry) return null;
  return additionalAttributesFromRaw(entry);
}

/** Return trusted-UI-only KDBX metadata without attachment contents. */
export function getEntryMetadata(entryId) {
  const record = getEntryIndex().get(entryId);
  if (!record) return null;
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

/** Find the raw kdbxweb entry object by its flattened id. */
function getRawEntryById(entryId) {
  return getEntryIndex().get(entryId)?.raw || null;
}

/**
 * Add a new entry to the selected group, falling back to the root group.
 * @param {{username:string,password:string,url:string,title?:string,groupId?:string}} fields
 * @returns {Promise<string>} the new entry id
 */
export async function addEntry(fields) {
  if (!db || !credentials) throw new Error('Vault not loaded');
  // kdbxweb's API is db.createEntry(group), not group.createEntry()
  const group = getRawGroupById(fields.groupId) || db.getDefaultGroup();
  const entry = db.createEntry(group);
  // fields is a plain object (not a Map) — assign directly
  setField(entry, 'Title', fields.title || fields.url || 'New entry');
  setField(entry, 'UserName', fields.username || '');
  setField(entry, 'Password', fields.password || '');
  setField(entry, 'URL', fields.url || '');
  const id = entry.uuid?.id || cryptoRandomId();
  invalidateEntryIndex();
  return id;
}

/**
 * Update an existing entry and optionally move it to another group.
 * @param {string} entryId
 * @param {{title?:string,username?:string,password?:string,url?:string,notes?:string,groupId?:string,totp?:string,attributes?:Array<{name:string,value:string,protected:boolean}>}} fields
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

  const changed =
    (fields.title !== undefined && fieldText(entry, 'Title') !== fields.title) ||
    (fields.username !== undefined && fieldText(entry, 'UserName') !== fields.username) ||
    (fields.password !== undefined && fieldText(entry, 'Password') !== fields.password) ||
    (fields.url !== undefined && fieldText(entry, 'URL') !== fields.url) ||
    (fields.notes !== undefined && fieldText(entry, 'Notes') !== fields.notes) ||
    (fields.totp !== undefined && totpText(entry) !== fields.totp) ||
    (nextAttributes !== undefined && !attributesEqual(currentAttributes, nextAttributes)) ||
    targetGroup !== entry.parentGroup;
  if (!changed) return false;

  entry.pushHistory();
  if (fields.title !== undefined) setField(entry, 'Title', fields.title);
  if (fields.username !== undefined) setField(entry, 'UserName', fields.username);
  if (fields.password !== undefined) setField(entry, 'Password', fields.password);
  if (fields.url !== undefined) setField(entry, 'URL', fields.url);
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

/**
 * Serialize the in-memory db to an encrypted ArrayBuffer (for WebDAV PUT).
 * @returns {Promise<{buffer:ArrayBuffer, etag:string}>}
 */
export async function serializeVault() {
  if (!db || !credentials) throw new Error('Vault not loaded');
  const buffer = await db.save();
  return { buffer, etag };
}

export { loadVault as load };
