const HTTP_PROTOCOLS = new Set(['http:', 'https:']);

function normalizeHost(host) {
  return String(host || '').toLowerCase().replace(/\.$/, '');
}

export function parsePageUrl(value) {
  if (typeof value !== 'string' || !value.trim()) return null;

  try {
    const raw = value.trim();
    const url = new URL(/^[a-z][a-z\d+.-]*:/i.test(raw) ? raw : `https://${raw}`);
    if (!HTTP_PROTOCOLS.has(url.protocol) || !url.hostname) return null;
    return url;
  } catch {
    return null;
  }
}

function hostMatches(entryHost, pageHost) {
  const entry = normalizeHost(entryHost);
  const page = normalizeHost(pageHost);
  if (!entry || !page) return false;

  if (entry.startsWith('*.')) {
    const pattern = entry.slice(2);
    return page === pattern || page.endsWith(`.${pattern}`);
  }

  const withoutWww = (host) => host.startsWith('www.') ? host.slice(4) : host;
  return withoutWww(entry) === withoutWww(page);
}

/** Reduce a stored HTTP(S) URL to protocol + exact host + effective port. */
export function normalizeUrlOrigin(value) {
  const url = parsePageUrl(value);
  return url ? url.origin : null;
}

/** Match by origin identity; paths, queries and fragments are intentionally ignored. */
export function matchesEntryUrl(entryUrl, pageUrl) {
  const entry = parsePageUrl(entryUrl);
  const page = parsePageUrl(pageUrl);
  if (!entry || !page) return false;
  if (entry.protocol !== page.protocol) return false;
  if (entry.port !== page.port) return false;
  if (!hostMatches(entry.hostname, page.hostname)) return false;
  return true;
}

export function canonicalPageUrl(value) {
  const url = parsePageUrl(value);
  if (!url) return null;
  return `${url.origin}${url.pathname}`;
}
