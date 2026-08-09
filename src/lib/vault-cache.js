// Local cache for the original encrypted KDBX bytes.
//
// IndexedDB is used instead of chrome.storage.local because vaults can exceed
// the extension storage quota. The cache never contains the master password or
// decrypted entries; it is equivalent to another copy of the WebDAV file.

const DB_NAME = 'passdav-vault-cache';
const STORE_NAME = 'vaults';
const BACKUP_STORE_NAME = 'backups';
const CURRENT_KEY = 'current';
const DB_VERSION = 2;
const MAX_BACKUPS_PER_VAULT = 5;

let databasePromise = null;

function openDatabase() {
  if (databasePromise) return databasePromise;
  databasePromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      if (!db.objectStoreNames.contains(BACKUP_STORE_NAME)) {
        db.createObjectStore(BACKUP_STORE_NAME, { keyPath: 'id' });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Unable to open the vault cache'));
    request.onblocked = () => reject(new Error('Vault cache database upgrade is blocked'));
  }).catch((error) => {
    databasePromise = null;
    throw error;
  });
  return databasePromise;
}

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Vault cache request failed'));
  });
}

function transactionDone(transaction) {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error || new Error('Vault cache transaction failed'));
    transaction.onabort = () => reject(transaction.error || new Error('Vault cache transaction was aborted'));
  });
}

/** @returns {Promise<{buffer:ArrayBuffer,etag:string|null,savedAt:number}|null>} */
export async function getCachedVault(url) {
  const db = await openDatabase();
  const transaction = db.transaction(STORE_NAME, 'readonly');
  const record = await requestResult(transaction.objectStore(STORE_NAME).get(CURRENT_KEY));
  if (!record || record.url !== url || !(record.buffer instanceof ArrayBuffer)) return null;
  return { buffer: record.buffer, etag: record.etag || null, savedAt: Number(record.savedAt) || 0 };
}

export async function saveCachedVault(url, buffer, etag) {
  if (!(buffer instanceof ArrayBuffer) || !buffer.byteLength) return;
  const db = await openDatabase();
  const transaction = db.transaction(STORE_NAME, 'readwrite');
  transaction.objectStore(STORE_NAME).put({
    id: CURRENT_KEY,
    url,
    buffer,
    etag: etag || null,
    savedAt: Date.now(),
  });
  await transactionDone(transaction);
}

export async function clearCachedVault() {
  const db = await openDatabase();
  const transaction = db.transaction(STORE_NAME, 'readwrite');
  transaction.objectStore(STORE_NAME).delete(CURRENT_KEY);
  await transactionDone(transaction);
}

/** Keep an encrypted copy of the previous remote Vault after a successful write. */
export async function saveVaultBackup(url, buffer, etag, reason = 'before-write') {
  if (!(buffer instanceof ArrayBuffer) || !buffer.byteLength || !url) return null;
  const existing = await listVaultBackups(url);
  if (etag && existing.some((backup) => backup.etag === etag)) return null;
  const record = {
    id: crypto.randomUUID(),
    url,
    buffer: buffer.slice(0),
    etag: etag || null,
    // Multiple saves can complete inside one millisecond in tests or on very
    // small Vaults. Keep timestamps strictly increasing so retention always
    // removes the oldest snapshot deterministically.
    savedAt: Math.max(Date.now(), (Number(existing[0]?.savedAt) || 0) + 1),
    reason,
    size: buffer.byteLength,
  };
  const db = await openDatabase();
  const transaction = db.transaction(BACKUP_STORE_NAME, 'readwrite');
  const store = transaction.objectStore(BACKUP_STORE_NAME);
  store.put(record);
  for (const stale of existing.slice(MAX_BACKUPS_PER_VAULT - 1)) store.delete(stale.id);
  await transactionDone(transaction);
  return { ...record, buffer: undefined };
}

/** Metadata only; encrypted bytes are fetched separately for download/restore. */
export async function listVaultBackups(url) {
  const db = await openDatabase();
  const transaction = db.transaction(BACKUP_STORE_NAME, 'readonly');
  const records = await requestResult(transaction.objectStore(BACKUP_STORE_NAME).getAll());
  return records
    .filter((record) => record.url === url && record.buffer instanceof ArrayBuffer)
    .sort((left, right) => right.savedAt - left.savedAt)
    .map(({ buffer, ...record }) => ({ ...record, size: Number(record.size) || buffer.byteLength }));
}

export async function getVaultBackup(id) {
  const db = await openDatabase();
  const transaction = db.transaction(BACKUP_STORE_NAME, 'readonly');
  const record = await requestResult(transaction.objectStore(BACKUP_STORE_NAME).get(id));
  return record?.buffer instanceof ArrayBuffer ? record : null;
}

export async function deleteVaultBackup(id) {
  const db = await openDatabase();
  const transaction = db.transaction(BACKUP_STORE_NAME, 'readwrite');
  transaction.objectStore(BACKUP_STORE_NAME).delete(id);
  await transactionDone(transaction);
}
