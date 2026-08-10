const DB_NAME = 'passdav-local-keyfile-handle';
const STORE_NAME = 'handles';
const CURRENT_KEY = 'current';
const DB_VERSION = 1;

let databasePromise = null;

// A FileSystemFileHandle is a browser-managed capability, not the file bytes
// or a reusable absolute path. Persist only that handle and re-check read
// permission every time before handing a File to the unlock flow.

export function supportsPersistentFileHandles(scope = globalThis) {
  return typeof scope?.showOpenFilePicker === 'function' && typeof scope?.indexedDB !== 'undefined';
}

export async function getRememberedKeyFileHandle() {
  const db = await openDatabase();
  const transaction = db.transaction(STORE_NAME, 'readonly');
  const record = await requestResult(transaction.objectStore(STORE_NAME).get(CURRENT_KEY));
  return isFileHandle(record?.handle) ? record.handle : null;
}

export async function saveRememberedKeyFileHandle(handle) {
  if (!isFileHandle(handle)) throw new Error('Invalid local key file handle');
  const db = await openDatabase();
  const transaction = db.transaction(STORE_NAME, 'readwrite');
  transaction.objectStore(STORE_NAME).put({ id: CURRENT_KEY, handle });
  await transactionDone(transaction);
}

export async function clearRememberedKeyFileHandle() {
  const db = await openDatabase();
  const transaction = db.transaction(STORE_NAME, 'readwrite');
  transaction.objectStore(STORE_NAME).delete(CURRENT_KEY);
  await transactionDone(transaction);
}

export async function readFileHandle(handle, { requestPermission = false } = {}) {
  if (!isFileHandle(handle)) throw new Error('Invalid local key file handle');
  let permission = typeof handle.queryPermission === 'function'
    ? await handle.queryPermission({ mode: 'read' })
    : 'prompt';
  if (permission === 'prompt' && requestPermission && typeof handle.requestPermission === 'function') {
    permission = await handle.requestPermission({ mode: 'read' });
  }
  if (permission !== 'granted') return { file: null, permission };
  return { file: await handle.getFile(), permission };
}

function isFileHandle(handle) {
  return Boolean(handle && handle.kind === 'file' && typeof handle.getFile === 'function');
}

function openDatabase() {
  if (databasePromise) return databasePromise;
  databasePromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) db.createObjectStore(STORE_NAME, { keyPath: 'id' });
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Unable to open local key file storage'));
    request.onblocked = () => reject(new Error('Local key file storage upgrade is blocked'));
  }).catch((error) => {
    databasePromise = null;
    throw error;
  });
  return databasePromise;
}

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error('Local key file storage request failed'));
  });
}

function transactionDone(transaction) {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error || new Error('Local key file storage transaction failed'));
    transaction.onabort = () => reject(transaction.error || new Error('Local key file storage transaction was aborted'));
  });
}
