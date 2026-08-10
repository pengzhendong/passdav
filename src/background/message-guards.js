import { canonicalPageUrl } from '../lib/url-match.js';
import { MAX_LOCAL_KEYFILE_BYTES } from '../lib/local-keyfile.js';

const MAX_TEXT_LENGTH = 64 * 1024;
const MAX_ATTACHMENT_BASE64_LENGTH = 7 * 1024 * 1024;

export function requirePageUrl(sender, fallback) {
  const pageUrl = canonicalPageUrl(sender?.url)
    || canonicalPageUrl(sender?.tab?.url)
    || canonicalPageUrl(fallback);
  if (!pageUrl) throw new Error('Request must originate from an HTTP(S) page');
  return pageUrl;
}

export function requirePageOrigin(sender) {
  return new URL(requirePageUrl(sender)).origin;
}

export function requireExtensionUi(sender, extensionId) {
  const expectedPrefix = `chrome-extension://${extensionId}/`;
  if (typeof sender?.url !== 'string' || !sender.url.startsWith(expectedPrefix)) {
    throw new Error('This operation is available only from the PassDav UI');
  }
}

export function boundedString(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} must be text`);
  if (value.length > MAX_TEXT_LENGTH) throw new Error(`${label} is too long`);
  return value;
}

export function boundedLocalKeyFileBase64(value) {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string') throw new Error('Local key file could not be read');
  const maxEncodedLength = Math.ceil(MAX_LOCAL_KEYFILE_BYTES / 3) * 4 + 4;
  if (value.length > maxEncodedLength) throw new Error('Local key file exceeds the 10 MB limit');
  return value;
}

export function boundedAttachmentData(value, label) {
  if (typeof value !== 'string') throw new Error(`${label} must be text`);
  if (value.length > MAX_ATTACHMENT_BASE64_LENGTH) throw new Error(`${label} is too large`);
  return value;
}

export function normalizeAdditionalAttributes(value) {
  if (!Array.isArray(value)) throw new Error('Additional attributes must be a list');
  if (value.length > 100) throw new Error('Too many additional attributes');
  return value.map((attribute, index) => {
    const name = boundedString(attribute?.name, `attribute ${index + 1} name`).trim();
    const attributeValue = boundedString(attribute?.value, `${name || `attribute ${index + 1}`} value`);
    return { name, value: attributeValue, protected: attribute?.protected === true };
  });
}

export function normalizeAdditionalUrls(value) {
  if (!Array.isArray(value)) throw new Error('Additional URLs must be a list');
  if (value.length > 32) throw new Error('Too many additional URLs');
  return value.map((url, index) => {
    const result = boundedString(url, `additional URL ${index + 1}`).trim();
    if (result.length > 8192) throw new Error(`Additional URL ${index + 1} is too long`);
    return result;
  }).filter(Boolean);
}

export function normalizeCustomFields(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Custom fields must be an object');
  }
  const selector = (field) => {
    if (field === null || field === undefined || field === '') return null;
    const result = boundedString(field, 'custom field selector').trim();
    if (result.length > 4096) throw new Error('Custom field selector is too long');
    return result || null;
  };
  const stringFields = Array.isArray(value.stringFieldSelectors) ? value.stringFieldSelectors : [];
  if (stringFields.length > 100) throw new Error('Too many custom string fields');
  return {
    usernameSelector: selector(value.usernameSelector),
    passwordSelector: selector(value.passwordSelector),
    totpSelector: selector(value.totpSelector),
    submitSelector: selector(value.submitSelector),
    stringFieldSelectors: stringFields.map(selector).filter(Boolean),
  };
}
