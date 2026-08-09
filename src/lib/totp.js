// RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s period) using Web Crypto.
// Parses otpauth:// URIs (otp:// alias supported) and bare base32 secrets.

const b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const KEEPASS_TOTP_FIELD_NAMES = Object.freeze([
  'otp',
  'TOTP',
  'TimeOtp-Secret',
  'TimeOtp-Secret-Hex',
  'TimeOtp-Secret-Base32',
  'TimeOtp-Secret-Base64',
  'TimeOtp-Length',
  'TimeOtp-Period',
  'TimeOtp-Algorithm',
  'TOTP Seed',
  'TOTP Settings',
]);

function base32Decode(str) {
  const clean = str.replace(/[\s=]/g, '').toUpperCase().replace(/0/g, 'O');
  if (!clean || !/^[A-Z2-7]+$/.test(clean)) return null;
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = b32.indexOf(ch);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function parseBareSecret(value) {
  const decoded = base32Decode(value);
  if (!decoded?.length) return null;
  return { secret: decoded, period: 30, digits: 6, algo: 'SHA1' };
}

function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += b32[(value >> bits) & 31];
    }
  }
  if (bits > 0) out += b32[(value << (5 - bits)) & 31];
  return out;
}

function hexDecode(value) {
  const clean = String(value).replace(/\s/g, '');
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(clean)) return null;
  return Uint8Array.from(clean.match(/.{2}/g), (pair) => Number.parseInt(pair, 16));
}

function base64Decode(value) {
  const clean = String(value).replace(/\s/g, '');
  if (!clean || !/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) return null;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const unpadded = clean.replace(/=+$/, '');
  let bits = 0;
  let accumulator = 0;
  const out = [];
  for (const ch of unpadded) {
    const index = alphabet.indexOf(ch);
    if (index < 0) return null;
    accumulator = (accumulator << 6) | index;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((accumulator >> bits) & 0xff);
    }
  }
  return out.length ? new Uint8Array(out) : null;
}

function normalizeBase32(value) {
  const clean = String(value).replace(/[\s=]/g, '').toUpperCase().replace(/0/g, 'O');
  return base32Decode(clean)?.length ? clean : '';
}

function normalizeKeePassAlgorithm(value) {
  const normalized = String(value || 'HMAC-SHA-1')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .replace(/^HMAC/, '');
  return ['SHA1', 'SHA256', 'SHA512'].includes(normalized) ? normalized : '';
}

function positiveInteger(value, fallback) {
  if (value === '' || value === null || value === undefined) return fallback;
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
}

/** Return true for fields managed by the KeePass/KeePassXC TOTP formats. */
export function isTotpFieldName(name) {
  const normalized = String(name).toLowerCase();
  return normalized === 'otp'
    || normalized === 'totp'
    || normalized === 'totp seed'
    || normalized === 'totp settings'
    || normalized.startsWith('timeotp-');
}

/**
 * Read KeePassXC's `otp` field or KeePass' structured TimeOtp fields and
 * return a value understood by parseTotpSeed.
 * @param {(name:string) => unknown} readField
 */
export function totpValueFromFields(readField) {
  const keePassXcValue = String(readField('otp') || '').trim();
  if (keePassXcValue) return keePassXcValue;

  let secret = '';
  const utf8Secret = String(readField('TimeOtp-Secret') || '');
  const hexSecret = String(readField('TimeOtp-Secret-Hex') || '');
  const base32Secret = String(readField('TimeOtp-Secret-Base32') || '');
  const base64Secret = String(readField('TimeOtp-Secret-Base64') || '');

  // Some older tools wrote an otpauth URI into TimeOtp-Secret despite the
  // official KeePass meaning of this field being a raw UTF-8 secret.
  if (/^(?:otpauth|otp):\/\//i.test(utf8Secret.trim())) return utf8Secret.trim();
  if (utf8Secret) secret = base32Encode(new TextEncoder().encode(utf8Secret));
  else if (hexSecret) secret = base32Encode(hexDecode(hexSecret) || []);
  else if (base32Secret) secret = normalizeBase32(base32Secret);
  else if (base64Secret) secret = base32Encode(base64Decode(base64Secret) || []);

  if (secret) {
    const period = positiveInteger(readField('TimeOtp-Period'), 30);
    const digits = positiveInteger(readField('TimeOtp-Length'), 6);
    const algorithm = normalizeKeePassAlgorithm(readField('TimeOtp-Algorithm'));
    const params = new URLSearchParams({ secret });
    if (period !== null) params.set('period', String(period));
    if (digits !== null) params.set('digits', String(digits));
    if (algorithm) params.set('algorithm', algorithm);
    return `otpauth://totp/PassDav?${params}`;
  }

  // KeeOTP/KeeTrayTOTP and older mobile clients use a Base32 seed plus a
  // semicolon-separated "period;digits" settings field (usually "30;6").
  const legacySeed = normalizeBase32(readField('TOTP Seed') || '');
  if (legacySeed) {
    const [periodValue = '30', digitsValue = '6'] = String(readField('TOTP Settings') || '')
      .split(';')
      .map((value) => value.trim());
    const period = positiveInteger(periodValue, 30);
    const digits = positiveInteger(digitsValue, 6);
    // A non-numeric digit marker such as "S" denotes Steam's non-RFC code
    // format. Do not silently generate a normal numeric code for it.
    if (period !== null && digits !== null && digits <= 8) {
      const params = new URLSearchParams({
        secret: legacySeed,
        period: String(period),
        digits: String(digits),
        algorithm: 'SHA1',
      });
      return `otpauth://totp/PassDav?${params}`;
    }
  }

  return String(readField('TOTP') || '').trim();
}

/**
 * Parse a TOTP seed from a kdbx entry field value.
 * Accepts: otpauth://totp/...?secret=XXX[&period=N][&digits=D]
 *          otp://XXX  (bare base32 secret)
 *          XXXX XXXX ... (bare base32)
 * @returns {{secret:Uint8Array, period:number, digits:number, algo:string}|null}
 */
export function parseTotpSeed(raw) {
  if (!raw) return null;
  const s = String(raw).trim();

  if (s.startsWith('otp://')) {
    const bare = s.slice('otp://'.length);
    if (!bare.includes('/') && !bare.includes('?')) return parseBareSecret(bare);
  }

  if (s.startsWith('otpauth://') || s.startsWith('otp://')) {
    try {
      // otp:// -> otpauth://
      const u = new URL(s.replace(/^otp:\/\//, 'otpauth://'));
      if (u.hostname.toLowerCase() !== 'totp') return null;
      const secret = u.searchParams.get('secret');
      if (!secret) return null;
      const decoded = base32Decode(secret);
      if (!decoded?.length) return null;
      const period = Number(u.searchParams.get('period') || 30);
      const digits = Number(u.searchParams.get('digits') || 6);
      const algo = (u.searchParams.get('algorithm') || 'SHA1').toUpperCase().replace('-', '');
      if (!Number.isInteger(period) || period < 1 || !Number.isInteger(digits) || digits < 1 || digits > 8 || !['SHA1', 'SHA256', 'SHA512'].includes(algo)) {
        return null;
      }
      return {
        secret: decoded,
        period,
        digits,
        algo,
      };
    } catch {
      return null;
    }
  }

  return parseBareSecret(s);
}

/** Compute one TOTP code. @returns {Promise<{code:string, period:number, expiresIn:number}>} */
export async function computeTotp(seed) {
  const { secret, period, digits, algo } = seed;
  const counter = Math.floor(Date.now() / 1000 / period);
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  // high 32 bits (counter < 2^32 in practice) then low
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);

  const key = await crypto.subtle.importKey(
    'raw',
    secret,
    { name: 'HMAC', hash: algo === 'SHA256' ? 'SHA-256' : algo === 'SHA512' ? 'SHA-512' : 'SHA-1' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));

  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);

  const code = (binary % 10 ** digits).toString().padStart(digits, '0');
  const nowSec = Math.floor(Date.now() / 1000);
  return { code, period, expiresIn: period - (nowSec % period) };
}
