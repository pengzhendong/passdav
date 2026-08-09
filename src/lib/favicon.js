/** Build a Chrome-local favicon URL without retaining query/userinfo. */
export function chromeFaviconUrl(value, getExtensionUrl) {
  try {
    const site = new URL(String(value || '').trim());
    if (site.protocol !== 'http:' && site.protocol !== 'https:') return null;
    // Chrome's favicon database is keyed by visited page URL, so preserve the
    // path for a reliable match. Credentials, query data and fragments are not
    // needed for lookup and may contain secrets.
    site.username = '';
    site.password = '';
    site.search = '';
    site.hash = '';
    const favicon = new URL(getExtensionUrl('/_favicon/'));
    favicon.searchParams.set('pageUrl', site.href);
    favicon.searchParams.set('size', '32');
    return favicon.href;
  } catch {
    return null;
  }
}

const FALLBACK_COLORS = [
  '#2563EB',
  '#4F46E5',
  '#7C3AED',
  '#DB2777',
  '#DC2626',
  '#D97706',
  '#0891B2',
  '#0F766E',
  '#475569',
];

const GENERIC_HOST_LABELS = new Set([
  'www',
  'login',
  'signin',
  'sign-in',
  'account',
  'accounts',
  'auth',
  'id',
  'sso',
]);

function stableHash(value) {
  let hash = 2166136261;
  for (const character of String(value)) {
    hash ^= character.codePointAt(0);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

/** Create a deterministic, entirely local fallback for a missing favicon. */
export function faviconFallback(value, title = '') {
  let identity = String(title || '').trim();
  let seed = identity.toLowerCase();
  try {
    const site = new URL(String(value || '').trim());
    const labels = site.hostname.toLowerCase().split('.').filter(Boolean);
    identity = labels.find((label) => !GENERIC_HOST_LABELS.has(label)) || labels[0] || identity;
    seed = site.hostname.toLowerCase() || seed;
  } catch {
    // Entries without an HTTP(S) URL still get a useful title-based fallback.
  }
  const label = Array.from(identity)[0]?.toLocaleUpperCase() || '?';
  return {
    label,
    color: FALLBACK_COLORS[stableHash(seed) % FALLBACK_COLORS.length],
  };
}

/** Only permit passive raster formats when rendering decrypted KDBX icons. */
export function faviconMimeType(value) {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
  if (bytes.length >= 8
      && bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47
      && bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a) {
    return 'image/png';
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  if (bytes.length >= 6) {
    const header = String.fromCharCode(...bytes.subarray(0, 6));
    if (header === 'GIF87a' || header === 'GIF89a') return 'image/gif';
  }
  if (bytes.length >= 12
      && String.fromCharCode(...bytes.subarray(0, 4)) === 'RIFF'
      && String.fromCharCode(...bytes.subarray(8, 12)) === 'WEBP') {
    return 'image/webp';
  }
  if (bytes.length >= 4
      && bytes[0] === 0x00 && bytes[1] === 0x00 && bytes[2] === 0x01 && bytes[3] === 0x00) {
    return 'image/x-icon';
  }
  return null;
}
