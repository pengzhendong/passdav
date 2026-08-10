const KEY_BYTES = 32;

/** Generate a KeePass XML key file v2 using only Web Crypto entropy. */
export async function generateKeePassKeyFile() {
  const key = new Uint8Array(KEY_BYTES);
  globalThis.crypto.getRandomValues(key);
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', key));
  const checksum = bytesToHex(digest.subarray(0, 4));
  const hex = bytesToHex(key);
  const rows = [0, 32].map((start) =>
    [0, 8, 16, 24].map((offset) => hex.slice(start + offset, start + offset + 8)).join(' '));
  const xml = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<KeyFile>',
    '    <Meta>',
    '        <Version>2.0</Version>',
    '    </Meta>',
    '    <Key>',
    `        <Data Hash="${checksum}">`,
    `            ${rows[0]}`,
    `            ${rows[1]}`,
    '        </Data>',
    '    </Key>',
    '</KeyFile>',
  ].join('\n');
  key.fill(0);
  digest.fill(0);
  return new TextEncoder().encode(xml);
}

export function keyFileNameFromVaultPath(path) {
  const file = String(path || '').split('/').filter(Boolean).at(-1) || 'vault.kdbx';
  const stem = file.replace(/\.kdbx$/i, '') || 'vault';
  return `${stem.replace(/[^\p{L}\p{N}._-]+/gu, '-')}.keyx`;
}

export function bytesToBase64(bytes) {
  const chunks = [];
  const chunkSize = 32 * 1024;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + chunkSize)));
  }
  return btoa(chunks.join(''));
}

function bytesToHex(bytes) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('').toUpperCase();
}
