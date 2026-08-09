// Field detection — adapted from KeePassXC-Browser's content/fields.js + form.js
// + common/sites.js + content/totp-field.js.
//
// Detects username/password/TOTP field combinations, visibility & overlay checks,
// search-field filtering, segmented TOTP fields, per-site exceptions, and custom
// login field overrides. The combination model mirrors kpxc's so behavior matches.

import {
  combinationExceptionFound,
  segmentedTotpExceptionFound,
  formSubmitButtonExceptionFound,
  isValidTOTPField,
} from './sites.js';

const MIN_FIELD_SIZE_PX = 10;
const DEFAULT_SEGMENTED_TOTP_FIELDS = 6;
const MIN_SEGMENTED_TOTP_FIELDS = 4;
const MAX_SEGMENTED_FIELD_LENGTH = 100;
const BUTTON_QUERY =
  'button[type=button], button[type=submit], input[type=button], input[type=submit], button:not([type]), div[role=button]';

/**
 * @typedef {Object} Combination
 * @property {HTMLInputElement|null} username
 * @property {HTMLInputElement|null} password
 * @property {HTMLInputElement[]} passwordInputs
 * @property {HTMLInputElement|null} totp
 * @property {HTMLInputElement[]|null} totpInputs   segmented TOTP fields (6-ish small inputs)
 * @property {HTMLFormElement|null} form
 * @property {HTMLElement|null} submitButton
 */

function lowerAttr(el, name) {
  const v = el?.getAttribute?.(name);
  return v ? v.toLowerCase() : '';
}

function nodeNameIs(el, name) {
  return el?.nodeName?.toUpperCase() === name;
}

/** Is the element actually visible & not covered by an overlay? (kpxcFields.isVisible + isTopElement) */
export function isVisible(el) {
  if (!el) return false;
  const rect = el.getBoundingClientRect();
  if (
    rect.x < 0 ||
    rect.y < 0 ||
    rect.width < MIN_FIELD_SIZE_PX ||
    rect.height < MIN_FIELD_SIZE_PX ||
    rect.y > Math.max(document.body.scrollHeight, document.documentElement.clientHeight) ||
    rect.x > Math.max(document.body.scrollWidth, document.documentElement.clientWidth)
  ) {
    return false;
  }

  const mid = (r) => r.top + r.height / 2;
  const points = [rect.left + rect.width / 4, rect.left + rect.width / 2, rect.left + rect.width / 1.33];
  for (const x of points) {
    const top = document.elementFromPoint(x, mid(rect));
    if (top && top !== el && !el.contains(top) && !(el.labels && Array.from(el.labels).some((l) => l.contains(top)))) {
      return false;
    }
  }

  const style = getComputedStyle(el);
  if (
    style.visibility === 'hidden' ||
    style.visibility === 'collapse' ||
    parseFloat(style.opacity) <= 0 ||
    parseInt(style.width, 10) <= MIN_FIELD_SIZE_PX ||
    parseInt(style.height, 10) <= MIN_FIELD_SIZE_PX
  ) {
    return false;
  }

  for (let p = el.parentElement; p; p = p.parentElement) {
    if (parseFloat(getComputedStyle(p).opacity) <= 0) return false;
  }
  return true;
}

/** Is this a search box? (kpxcFields.isSearchField) */
export function isSearchField(el) {
  for (const attr of el.attributes) {
    if ((attr.value && attr.value.toLowerCase().includes('search')) || attr.value === 'q') return true;
  }
  const form = getForm(el);
  if (form) {
    const action = lowerAttr(form, 'action');
    const fid = lowerAttr(form, 'id');
    if (
      (action.includes('search') && !action.includes('research')) ||
      (form.className && form.className.toLowerCase().includes('search')) ||
      (fid.includes('search') && !fid.includes('research'))
    ) {
      return true;
    }
  }
  if (el.closest("[role~='search']")) return true;
  return false;
}

export function isAutocompleteAppropriate(el) {
  return lowerAttr(el, 'autocomplete') !== 'new-password';
}

export function getForm(el) {
  if (!el) return null;
  if (el.form) return el.form;
  return el.closest('form');
}

/** All visible, non-search, appropriate <input> elements in DOM order. */
export function getPageInputs() {
  return Array.from(document.querySelectorAll('input')).filter(
    (el) =>
      nodeNameIs(el, 'INPUT') &&
      isVisible(el) &&
      !isSearchField(el) &&
      isAutocompleteAppropriate(el) &&
      !el.disabled &&
      el.type !== 'hidden',
  );
}

/**
 * Build username/password combinations. Mirrors kpxcFields.getAllCombinations:
 * track the last non-password field as username; on each password field, emit a
 * {username, password, form} combo; merge combos sharing a form. Also flags TOTP
 * fields and detects segmented TOTP fields.
 * @returns {Combination[]}
 */
export function getAllCombinations() {
  const inputs = getPageInputs();
  const combinations = [];
  let usernameField = null;

  for (const input of inputs) {
    if (lowerAttr(input, 'type') === 'password') {
      const inputForm = getForm(input);
      const candidateUsername = usernameField && getForm(usernameField) === inputForm ? usernameField : null;
      const combo = {
        username: candidateUsername,
        password: input,
        passwordInputs: [input],
        totp: null,
        totpInputs: null,
        form: inputForm,
        submitButton: null,
      };
      const existing = combinations.find((c) => c.form && c.form === combo.form);
      if (existing) {
        existing.username ??= combo.username;
        existing.password ??= combo.password;
        existing.passwordInputs = [...new Set([...existing.passwordInputs, ...combo.passwordInputs])];
        // kpxc: some sites replace the username field with a password input
        if (combinationExceptionFound(existing)) existing.username = null;
      } else {
        if (combinationExceptionFound(combo)) combo.username = null;
        combinations.push(combo);
      }
      usernameField = null;
    } else if (isValidTOTPField(input)) {
      // Attach a TOTP field to its login form where possible. This avoids
      // leaking a field from one form into a different login combination.
      const inputForm = getForm(input);
      const existing = inputForm && combinations.find((c) => c.form === inputForm && c.password);
      if (existing) {
        existing.totp = input;
      } else {
        combinations.push({
          username: null,
          password: null,
          passwordInputs: [],
          totp: input,
          totpInputs: null,
          form: inputForm,
          submitButton: null,
        });
      }
      usernameField = null;
    } else {
      usernameField = input;
    }
  }

  // username-only form
  const ac = lowerAttr(usernameField, 'autocomplete');
  if (combinations.length === 0 && usernameField && (ac.includes('username') || ac.includes('email'))) {
    combinations.push({
      username: usernameField,
      password: null,
      passwordInputs: [],
      totp: null,
      totpInputs: null,
      form: usernameField.form,
      submitButton: null,
    });
  }

  // segmented TOTP fields (6-ish small numeric inputs, e.g. PayPal/Steam)
  handleSegmentedTOTPFields(inputs, combinations);

  return combinations;
}

/** Detect segmented TOTP fields. Adapted from kpxcFields.getSegmentedTOTPFields. */
function handleSegmentedTOTPFields(inputs, combinations) {
  const areFieldsSegmentedTotp = (totpInputs, ignoreFieldCount = false) => {
    const countOk =
      (ignoreFieldCount && totpInputs.length >= MIN_SEGMENTED_TOTP_FIELDS) ||
      totpInputs.length === DEFAULT_SEGMENTED_TOTP_FIELDS;
    const isNumeric = (i) => (i.inputMode === 'numeric' || i.inputMode === '') && i.pattern.includes('0-9');
    const isText = (i) =>
      i.offsetWidth < MAX_SEGMENTED_FIELD_LENGTH &&
      (i.type === 'text' || i.type === 'number') &&
      (i.maxLength === 1 || i.maxLength === -1);
    return countOk && totpInputs.every((i) => isNumeric(i) || isText(i) || i.type === 'tel');
  };

  const addTotpFields = (inputFields, ignoreFieldCount = false, form = null) => {
    const totpInputs = Array.from(inputFields).filter(
      (f) =>
        nodeNameIs(f, 'INPUT') &&
        !['hidden', 'password', 'submit'].includes(f.type) &&
        f.offsetWidth < MAX_SEGMENTED_FIELD_LENGTH,
    );
    if (areFieldsSegmentedTotp(totpInputs, ignoreFieldCount)) {
      const existing = form && combinations.find((c) => c.form === form && (c.username || c.password));
      if (existing) {
        existing.totpInputs = totpInputs;
      } else {
        combinations.push({
          username: null,
          password: null,
          passwordInputs: [],
          totp: null,
          totpInputs,
          form,
          submitButton: null,
        });
      }
    }
  };

  const form = inputs.length > 0 ? inputs[0].form : undefined;
  if (form && (formLengthMatches(form) || isSegmentedTotpForm(form))) {
    addTotpFields(form.elements, false, form);
  } else if (areFieldsSegmentedTotp(inputs)) {
    addTotpFields(inputs, false, getForm(inputs[0]));
  }
}

function formLengthMatches(form) {
  if (!form) return false;
  if (form.length === DEFAULT_SEGMENTED_TOTP_FIELDS) return true;
  // 7 inputs with a button last (PayPal)
  if (form.length === 7 && (nodeNameIs(form.lastChild, 'BUTTON') ||
      (nodeNameIs(form.lastChild, 'INPUT') && form.lastChild.type === 'button'))) return true;
  if (segmentedTotpExceptionFound(form)) return true;
  return false;
}

function isSegmentedTotpForm(form) {
  return (form.className && form.className.includes('otp')) ||
    (typeof form.id === 'string' && form.id.includes('otp')) ||
    (typeof form.name === 'string' && form.name.includes('otp'));
}

/**
 * Find the submit button for a form. (kpxcForm.getFormSubmitButton + site exceptions)
 * @returns {HTMLElement|undefined}
 */
export function getFormSubmitButton(form) {
  if (!form) {
    const exception = formSubmitButtonExceptionFound(form);
    return exception && isVisible(exception) && !exception.disabled ? exception : undefined;
  }
  if (!isSafeFormAction(form)) return undefined;
  // site-specific override first
  const exception = formSubmitButtonExceptionFound(form);
  if (exception && isVisible(exception) && !exception.disabled) return exception;
  const hasPassHint = (b) =>
    b && (b.classList?.value?.toLowerCase().includes('password') || lowerAttr(b, 'id').includes('password'));

  for (const el of form.elements) {
    if (el.type === 'submit') return el;
  }
  const buttons = Array.from(form.querySelectorAll(BUTTON_QUERY)).filter((b) => !b.getAttribute('formAction'));
  const last = buttons[buttons.length - 1];
  if (last && !hasPassHint(last)) return last;
  return undefined;
}

export function isSafeFormAction(form) {
  if (!form) return false;
  const action = form.getAttribute('action');
  if (!action) return true;
  try {
    const actionUrl = new URL(action, location.href);
    return ['http:', 'https:'].includes(actionUrl.protocol);
  } catch {
    return false;
  }
}

// --- custom login fields (per-site override) ---

/**
 * If the user has defined custom fields for this site, build combinations from them
 * instead of auto-detecting. Mirrors kpxcFields.useCustomLoginFields (simplified:
 * we resolve fields by selector-id, matching kpxc's getIdFromProperties approach).
 * @param {import('./custom-fields.js').CustomFields|null} custom
 * @returns {Combination[]}
 */
export function combinationsFromCustomFields(custom) {
  if (!custom) return [];
  const find = (sel) => {
    if (!sel) return null;
    try {
      return document.querySelector(sel);
    } catch {
      return null;
    }
  };
  const username = find(custom.usernameSelector);
  const password = find(custom.passwordSelector);
  const totp = find(custom.totpSelector);
  const submitButton = find(custom.submitSelector);
  if (!username && !password && !totp) return [];
  return [
    {
      username: username || null,
      password: password || null,
      passwordInputs: password ? [password] : [],
      totp: totp || null,
      totpInputs: null,
      form: (username || password || totp)?.form || null,
      submitButton: submitButton || null,
    },
  ];
}
