export const MAX_LOCAL_KEYFILE_BYTES = 10 * 1024 * 1024;

const MAX_ENCODED_LENGTH = Math.ceil(MAX_LOCAL_KEYFILE_BYTES / 3) * 4 + 4;

export function assertLocalKeyFile(file) {
  if (!file || typeof file.arrayBuffer !== 'function') {
    throw new Error('Local key file could not be read');
  }
  if (!file.size) throw new Error('Local key file is empty');
  if (file.size > MAX_LOCAL_KEYFILE_BYTES) {
    throw new Error('Local key file exceeds the 10 MB limit');
  }
  return file;
}

/** Read one browser File and erase the temporary byte buffer after encoding. */
export async function readLocalKeyFileBase64(file) {
  assertLocalKeyFile(file);
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = '';
  try {
    const chunkSize = 32 * 1024;
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(offset, offset + chunkSize));
    }
    return btoa(binary);
  } finally {
    bytes.fill(0);
    binary = '';
  }
}

/** Decode one user-selected key file without ever placing it in extension storage. */
export function decodeLocalKeyFileBase64(value) {
  if (typeof value !== 'string' || !value) return null;
  if (value.length > MAX_ENCODED_LENGTH) {
    throw new Error('Local key file exceeds the 10 MB limit');
  }
  if (value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) {
    throw new Error('Local key file could not be read');
  }

  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new Error('Local key file could not be read');
  }
  if (!binary.length) throw new Error('Local key file is empty');
  if (binary.length > MAX_LOCAL_KEYFILE_BYTES) {
    throw new Error('Local key file exceeds the 10 MB limit');
  }
  return Uint8Array.from(binary, (character) => character.charCodeAt(0)).buffer;
}
