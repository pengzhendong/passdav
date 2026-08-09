import { sameEntityTag } from './webdav.js';

/** A conditional GET may reuse only the exact encrypted version it checked. */
export function remoteResultUsesCache(cached, result) {
  if (!cached || !result) return false;
  return result.notModified === true || sameEntityTag(result.etag, cached.etag);
}

/**
 * Offline cache fallback is deliberately narrow. Authentication/authorization
 * failures and keyfile-based Vaults must not silently bypass WebDAV.
 */
export function canUseCacheAfterRemoteError(cached, hasKeyfile, error) {
  if (!cached || hasKeyfile) return false;
  return error?.isNetworkError === true || Number(error?.status) >= 500;
}
