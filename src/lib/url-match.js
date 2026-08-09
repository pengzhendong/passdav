const HTTP_PROTOCOLS = new Set(['http:', 'https:']);

function normalizeHost(host) {
  return String(host || '').toLowerCase().replace(/\.$/, '');
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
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

  const pattern = entry.startsWith('*.') ? entry.slice(2) : entry;
  if (page === pattern) return true;
  return page.endsWith(`.${pattern}`);
}

function pathMatches(entryPath, pagePath) {
  const entry = entryPath || '/';
  const page = pagePath || '/';
  if (entry === '/') return true;

  if (entry.includes('*')) {
    const pattern = `^${escapeRegex(entry).replaceAll('\\*', '.*')}$`;
    return new RegExp(pattern).test(page);
  }

  return page === entry || page.startsWith(entry.endsWith('/') ? entry : `${entry}/`);
}

/** Match a KeePass entry URL against the page requesting a login. */
export function matchesEntryUrl(entryUrl, pageUrl) {
  const entry = parsePageUrl(entryUrl);
  const page = parsePageUrl(pageUrl);
  if (!entry || !page) return false;
  if (entry.protocol !== page.protocol) return false;
  if (entry.port && entry.port !== page.port) return false;
  if (!hostMatches(entry.hostname, page.hostname)) return false;
  return pathMatches(entry.pathname, page.pathname);
}

export function canonicalPageUrl(value) {
  const url = parsePageUrl(value);
  if (!url) return null;
  return `${url.origin}${url.pathname}`;
}
