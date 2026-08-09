// Site-specific exceptions and URL matching — adapted from KeePassXC-Browser
// common/sites.js + content/global.js (siteMatch) + content/totp-field.js.
//
// These are the "weird-website compatibility heuristics" — per-site overrides for
// field detection, submit buttons, segmented TOTP, icon placement, etc. Kept as a
// flat module; functions read document.location at call time (like kpxc does).

const URL_WILDCARD = 'kpxcwc1'; // unlikely literal, same trick kpxc uses

/** Predefined sitelist where PassDav should be especially careful / enabled. */
export const PREDEFINED_SITELIST = [
  'https://accounts.google.com/*',
  'https://www.paypal.com/*/signin*',
  'https://www.paypal.com/signin*',
  'https://outlook.live.com/*',
  'https://login.live.com/*',
  'https://login.microsoftonline.*/*',
  'https://www.amazon.*/ap/*',
  'https://signin.aws.amazon.com/*',
  'https://idmsa.apple.com/*',
  'https://login.yahoo.com/*',
  'https://id.atlassian.com/*',
  'https://twitter.com/i/flow/login',
  'https://login3.id.hp.com/*',
  'https://*.openai.com/u/login/*',
];

// --- TOTP field recognition (from totp-field.js) ---

const TOTP_IGNORE_REGEX = /(bank|bar|coupon|post(al)?|user|zip|promo).*code|(en|de)code(d|r)*|comment|author|error/i;
const TOTP_IGNORED_TYPES = ['email', 'username'];
const TOTP_ALLOWED_TYPES = ['number', 'password', 'tel', 'text'];

export const ACCEPTED_OTP_FIELDS = [
  '2fa', '2fpin', 'auth', 'challenge', 'code', 'idvpin', 'mfa',
  'one_time_password', 'one-time password', 'otc-confirmation-input',
  'otp', 'otppw', 'token', 'twofa', 'two-factor', 'twofactor',
  'verification_pin', 'mfaCode',
];

const ACCEPTED_OTP_PARENTS = ['.mfa-verify'];

const MIN_TOTP_INPUT_LENGTH = 6;
const MAX_TOTP_INPUT_LENGTH = 10;
const MIN_INPUT_FIELD_OFFSET_WIDTH = 60;

const googleUrl = 'https://accounts.google.com';

// --- URL matching (from global.js siteMatch) ---

function matchWithRegex(first, second, hostnameUsed = false) {
  if (first === second) return true;
  if (hostnameUsed && !first.includes(URL_WILDCARD) && first !== second) return false;
  let re = first.replaceAll(/[!\^$\+\-\(\)@<>]/g, '\\$&');
  if (hostnameUsed) re = re.replaceAll(`${URL_WILDCARD}.`, '(.*?)');
  re = re.replaceAll(URL_WILDCARD, '(.*?)');
  return second.match(new RegExp(re));
}

/** Match a site pattern (with * wildcards) against a full URL. */
export function siteMatch(site, url) {
  try {
    site = site.replaceAll('*', URL_WILDCARD);
    const siteUrl = new URL(site);
    const currentUrl = new URL(url);
    if (siteUrl.protocol !== currentUrl.protocol || (siteUrl.port && siteUrl.port !== currentUrl.port)) {
      return false;
    }
    if (!matchWithRegex(siteUrl.hostname, currentUrl.hostname, true) ||
        !matchWithRegex(siteUrl.pathname, currentUrl.pathname)) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

// --- per-site exception hooks (from sites.js) ---

/** Returns true if a password field should be force-detected despite not being type=password. */
export function exceptionFound(identifier, field) {
  const origin = document.location.origin;
  if (origin === 'https://idmsa.apple.com' &&
      ((typeof identifier === 'string' && identifier === 'password_text_field'))) return true;
  if (origin.startsWith('https://signin.ebay.') &&
      (identifier === 'null' || identifier === 'pass')) return true;
  if (origin === 'https://www.patreon.com' && field?.name === 'current-password') return true;
  if (origin === 'https://accounts.google.com' && field?.id === 'password') return true;
  if (origin === 'https://www.paypal.com' && field?.id === 'splitPassword') return true;
  return false;
}

/** Remove username from a combination for certain sites (Google replaces user→pass in place). */
export function combinationExceptionFound(combination) {
  if (!combination) return false;
  if (document.location.origin === 'https://accounts.google.com' &&
      combination.username?.className && combination.password?.className &&
      combination.username.className === combination.password.className) {
    return true;
  }
  if (document.location.origin === 'https://www.paypal.com' &&
      combination.password?.className?.includes('pin-password')) {
    return true;
  }
  return false;
}

/** Segmented TOTP exceptions (Steam uses 5 fields). */
export function segmentedTotpExceptionFound(form) {
  if (!form || form.nodeName?.toUpperCase() !== 'FORM') return false;
  const href = document.location.href;
  if (href.startsWith('https://store.steampowered.com') || href.startsWith('https://steamcommunity.com/login')) {
    if (form.length === 5) return true;
  }
  return false;
}

/** Per-site submit button override. */
export function formSubmitButtonExceptionFound(form) {
  if (form?.action?.startsWith(googleUrl)) {
    const findDiv = document.querySelector('#identifierNext, #passwordNext');
    if (!findDiv) return undefined;
    const buttons = findDiv.getElementsByTagName('button');
    kpxcState.savedForm = form;
    return buttons.length > 0 ? buttons[0] : undefined;
  }
  if (form?.action?.startsWith('https://www.ebay.')) {
    for (const i of form.elements) if (i.type === 'button') return i;
  }
  if (form?.action?.includes('signin.aws.amazon.com')) {
    return document.querySelector('#signin_button') || undefined;
  }
  if (['outlook.live.com', 'login.live.com', 'login.microsoftonline.com', 'login.microsoftonline.us']
      .some((u) => form?.action?.includes(u))) {
    const buttons = Array.from(form.querySelectorAll(
      'button[type=button], button[type=submit], input[type=button], input[type=submit], button:not([type]), div[role=button]'));
    if (buttons.length > 1) return buttons[1];
  }
  if (!form && document.location.origin === 'https://www.reddit.com') {
    return document.querySelector('button.login') || undefined;
  }
  if (form?.action === 'https://auth.openai.com/log-in/password') {
    return form.querySelector('button[class*=_primary_]') || undefined;
  }
  return undefined;
}

/** Per-site expected TOTP max length (Amazon MFA uses 20, adf.ly uses 30). */
export function expectedTOTPMaxLength() {
  if (document.location.origin.startsWith('https://www.amazon') && document.location.href.includes('/ap/mfa')) return 20;
  if (document.location.origin.startsWith('https://adf.ly') && document.location.href.includes('/index/twoFactorAuthentication')) return 30;
  return MAX_TOTP_INPUT_LENGTH;
}

/** Per-site TOTP field exception (Twitter's 2FA field isn't typed as such). */
export function totpExceptionFound(field) {
  if (!field || field.nodeName?.toUpperCase() !== 'INPUT') return false;
  if (document.location.href === 'https://twitter.com/i/flow/login' &&
      field.autocomplete === 'on' && field.dir === 'auto' && field.name === 'text' && field.type === 'text') {
    return true;
  }
  return false;
}

/** Per-site icon position offset. Returns [left, top] or undefined. */
export function iconOffset(left, top, iconSize, inputType) {
  if (document.location.hostname.includes('idmsa.apple.com')) return [left - (iconSize + 10), top + 3];
  if (document.location.origin === 'https://secure.royalbank.com' && inputType === 'password') return [left - (iconSize + 10), top];
  return undefined;
}

// --- TOTP field detection (from totp-field.js isValid/isAcceptedTOTPField) ---

function lowerAttr(el, name) {
  const v = el.getAttribute(name);
  return v ? v.toLowerCase() : '';
}

/** Quick check: does this field look like a TOTP input? */
export function isAcceptedTOTPField(field) {
  const id = lowerAttr(field, 'id');
  const name = lowerAttr(field, 'name');
  const placeholder = lowerAttr(field, 'placeholder');
  const type = lowerAttr(field, 'type');
  if (!TOTP_ALLOWED_TYPES.some((t) => t === type)) return false;
  const includeCheck = (f) => id.includes(f) || name.includes(f) || placeholder.includes(f);
  if ((ACCEPTED_OTP_FIELDS.some((f) => includeCheck(f)) || ACCEPTED_OTP_PARENTS.some((s) => field.closest(s)))
      && !TOTP_IGNORED_TYPES.some((f) => includeCheck(f))) {
    return true;
  }
  return totpExceptionFound(field);
}

/** Full validity check for a single TOTP field. */
export function isValidTOTPField(field, forced = false) {
  if (lowerAttr(field, 'autocomplete') === 'one-time-code') return true;
  if (!field || !isAcceptedTOTPField(field)) return false;
  if (!forced) {
    if (TOTP_IGNORED_TYPES.some((t) => t === field.type) ||
        field.offsetWidth < MIN_INPUT_FIELD_OFFSET_WIDTH ||
        field.size < 2 ||
        (field.maxLength > 0 && (field.maxLength < MIN_TOTP_INPUT_LENGTH || field.maxLength > expectedTOTPMaxLength())) ||
        TOTP_IGNORED_TYPES.some((t) => t === field.autocomplete) ||
        (field.id && field.id.match(TOTP_IGNORE_REGEX)) ||
        (field.name && field.name.match(TOTP_IGNORE_REGEX)) ||
        (field.placeholder && field.placeholder.match(TOTP_IGNORE_REGEX)) ||
        field.readOnly ||
        field.inputMode === 'email') {
      return false;
    }
  }
  return true;
}

// shared mutable state (kpxc uses a global `kpxc` object; we keep a tiny stub)
export const kpxcState = { savedForm: undefined };
