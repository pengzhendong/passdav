// Minimal WebDAV client for fetching / storing the .kdbx vault.
// Works with standards-compliant WebDAV servers.
// Concurrency: GET returns the ETag; PUT requires it via If-Match so two
// clients cannot silently clobber each other.

const MAX_VAULT_BYTES = 128 * 1024 * 1024;
const REQUEST_TIMEOUT_MS = 30 * 1000;

export function assertSafeWebdavUrl(value) {
  let url;
  try {
    url = new URL(String(value || '').trim());
  } catch {
    throw new Error('WebDAV URL is invalid');
  }

  if (url.username || url.password) {
    throw new Error('Put WebDAV credentials in Options, not in the URL');
  }

  const isLoopback = url.hostname === 'localhost'
    || url.hostname === '127.0.0.1'
    || url.hostname === '[::1]'
    || url.hostname === '::1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
    throw new Error('WebDAV URL must use HTTPS (HTTP is allowed only for localhost)');
  }
  return url.href;
}

/** @param {string} user @param {string} pass */
function basicAuth(user, pass) {
  const bytes = new TextEncoder().encode(`${user ?? ''}:${pass ?? ''}`);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return `Basic ${btoa(binary)}`;
}

function responseError(action, response) {
  const statusText = `${response.status} ${response.statusText || 'HTTP error'}`;
  const hint = response.status === 401
    ? ' Check the WebDAV username and password.'
    : response.status === 403
      ? ' The WebDAV account is not allowed to access this path.'
      : response.status === 404
        ? ' Check the Base URL and Vault path.'
        : '';
  const error = new Error(`${action} failed (${statusText}).${hint}`);
  error.status = response.status;
  return error;
}

function networkError(message) {
  const error = new Error(message);
  error.isNetworkError = true;
  return error;
}

function weakEntityTag(value) {
  const tag = String(value || '').trim();
  return tag.startsWith('W/') ? tag.slice(2).trim() : tag;
}

/** Compare entity tags using the weak comparison required by If-None-Match. */
export function sameEntityTag(left, right) {
  return Boolean(left && right && weakEntityTag(left) === weakEntityTag(right));
}

function checkSize(response) {
  const contentLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(contentLength) && contentLength > MAX_VAULT_BYTES) {
    throw new Error(`KeePass database is too large (maximum ${MAX_VAULT_BYTES} bytes)`);
  }
}

async function readArrayBuffer(response) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      response.body?.cancel().catch(() => undefined);
      reject(networkError('WebDAV response body timed out'));
    }, REQUEST_TIMEOUT_MS);
  });
  try {
    return await Promise.race([response.arrayBuffer(), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

async function request(url, options) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (error) {
    if (error?.name === 'AbortError') throw networkError('WebDAV request timed out');
    throw networkError(`Cannot reach WebDAV server: ${error?.message || String(error)}`);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * @param {string} url
 * @param {{user:string,pass:string}} auth
 * @param {string|null} [etag] Send If-None-Match when an encrypted local copy exists.
 */
export async function fetchKdbx(url, auth, etag = null) {
  const safeUrl = assertSafeWebdavUrl(url);
  const headers = { Authorization: basicAuth(auth.user, auth.pass), Accept: 'application/octet-stream' };
  if (etag) headers['If-None-Match'] = etag;
  const res = await request(safeUrl, {
    method: 'GET',
    headers,
    // Never cache the vault — always pull fresh on unlock.
    cache: 'no-store',
    redirect: 'error',
  });
  if (res.status === 304) return { buffer: null, etag: res.headers.get('etag') || etag, notModified: true };
  if (!res.ok) throw responseError('WebDAV GET', res);
  checkSize(res);
  const responseEtag = res.headers.get('etag');
  const buffer = await readArrayBuffer(res);
  if (buffer.byteLength > MAX_VAULT_BYTES) {
    throw new Error(`KeePass database is too large (maximum ${MAX_VAULT_BYTES} bytes)`);
  }
  return { buffer, etag: responseEtag, notModified: false };
}

/**
 * @param {string} url
 * @param {{user:string,pass:string}} auth
 * @param {ArrayBuffer} buffer
 * @param {string|null} etag  remote ETag from the last GET; if-match prevents blind overwrite.
 */
export async function putKdbx(url, auth, buffer, etag) {
  const safeUrl = assertSafeWebdavUrl(url);
  if (!etag) throw new Error('WebDAV resource has no ETag; refusing an unsafe overwrite');
  if (!buffer || buffer.byteLength > MAX_VAULT_BYTES) {
    throw new Error(`KeePass database is too large (maximum ${MAX_VAULT_BYTES} bytes)`);
  }
  const headers = {
    Authorization: basicAuth(auth.user, auth.pass),
    'Content-Type': 'application/octet-stream',
    'If-Match': etag,
  };
  const res = await request(safeUrl, {
    method: 'PUT',
    headers,
    body: buffer,
    cache: 'no-store',
    redirect: 'error',
  });
  if (!res.ok) throw responseError('WebDAV PUT', res);
  return { etag: res.headers.get('etag') };
}

async function webdavResourceExists(url, auth) {
  const headers = { Authorization: basicAuth(auth.user, auth.pass) };
  let res = await request(url, {
    method: 'HEAD',
    headers,
    cache: 'no-store',
    redirect: 'error',
  });
  if (res.status === 405 || res.status === 501) {
    res = await request(url, {
      method: 'GET',
      headers: { ...headers, Range: 'bytes=0-0' },
      cache: 'no-store',
      redirect: 'error',
    });
  }
  if (res.status === 404) return false;
  if (res.ok) {
    await res.body?.cancel().catch(() => undefined);
    return true;
  }
  throw responseError('WebDAV existence check', res);
}

/** Create a new remote KDBX without ever overwriting an existing resource. */
export async function putNewKdbx(url, auth, buffer) {
  const safeUrl = assertSafeWebdavUrl(url);
  if (!buffer || buffer.byteLength > MAX_VAULT_BYTES) {
    throw new Error(`KeePass database is too large (maximum ${MAX_VAULT_BYTES} bytes)`);
  }
  // The preflight gives useful errors for servers that mishandle conditional
  // writes; If-None-Match remains the race-safe, authoritative guard.
  if (await webdavResourceExists(safeUrl, auth)) {
    throw new Error('A Vault already exists at this WebDAV path; choose another Vault path');
  }
  const res = await request(safeUrl, {
    method: 'PUT',
    headers: {
      Authorization: basicAuth(auth.user, auth.pass),
      'Content-Type': 'application/octet-stream',
      'If-None-Match': '*',
    },
    body: buffer,
    cache: 'no-store',
    redirect: 'error',
  });
  if (res.status === 412) {
    const error = new Error('A Vault was created at this WebDAV path by another client; nothing was overwritten');
    error.status = 412;
    throw error;
  }
  if (!res.ok) throw responseError('WebDAV create', res);
  return { etag: res.headers.get('etag') };
}
