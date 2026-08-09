// Custom login fields — per-site override of auto-detection.
// Adapted from kpxcFields.useCustomLoginFields + custom-fields-banner.js.
// Instead of kpxc's XPath/property-id scheme, we store a CSS selector for each
// chosen field (simpler and robust enough for v1). Stored per-origin through
// the service worker so content scripts cannot read extension-local secrets.

import { MSG } from '../lib/messages.js';

let cachedFields;
let cacheLoaded = false;
let cachePromise = null;

/**
 * @typedef {Object} CustomFields
 * @property {string|null} usernameSelector
 * @property {string|null} passwordSelector
 * @property {string|null} totpSelector
 * @property {string[]} stringFieldSelectors
 * @property {string|null} submitSelector
 */

/** @returns {CustomFields|null} */
export async function getCustomFields() {
  if (cacheLoaded) return cachedFields;
  if (cachePromise) return cachePromise;
  cachePromise = send(MSG.GET_CUSTOM_FIELDS).then((result) => {
    cachedFields = result?.fields || null;
    cacheLoaded = true;
    cachePromise = null;
    return cachedFields;
  }, (error) => {
    cachePromise = null;
    throw error;
  });
  return cachePromise;
}

/** @param {CustomFields} fields */
export async function saveCustomFields(fields) {
  await send(MSG.SAVE_CUSTOM_FIELDS, { fields });
  cachedFields = fields;
  cacheLoaded = true;
}

export async function clearCustomFields() {
  await send(MSG.CLEAR_CUSTOM_FIELDS);
  cachedFields = null;
  cacheLoaded = true;
}

function send(type, payload = {}) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ type, ...payload }, (response) => {
      const error = chrome.runtime.lastError;
      if (error) reject(new Error(error.message));
      else if (!response?.ok) reject(new Error(response?.error || 'PassDav is unavailable.'));
      else resolve(response.data);
    });
  });
}

/** Build a stable CSS selector for an element (id > name > data attr fallback). */
export function selectorFor(el) {
  if (!el) return null;
  if (el.id) return `#${CSS.escape(el.id)}`;
  if (el.name) {
    const tag = el.tagName.toLowerCase();
    const s = `${tag}[name="${CSS.escape(el.name)}"]`;
    if (document.querySelectorAll(s).length === 1) return s;
  }
  // fallback: nth-of-type path
  const parts = [];
  let node = el;
  while (node && node !== document.body) {
    const parent = node.parentElement;
    if (!parent) break;
    const siblings = Array.from(parent.children).filter((c) => c.tagName === node.tagName);
    const idx = siblings.indexOf(node) + 1;
    parts.unshift(`${node.tagName.toLowerCase()}${siblings.length > 1 ? `:nth-of-type(${idx})` : ''}`);
    node = parent;
  }
  return parts.length ? parts.join(' > ') : null;
}
