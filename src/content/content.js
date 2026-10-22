// PassDav content script — inject field icons, show matching entries, fill forms.
// Field detection + fill mechanics adapted from KeePassXC-Browser (fields.js / fill.js).
import { MSG } from '../lib/messages.js';
import { sendRuntimeMessage as send } from '../lib/runtime-messaging.js';
import { setLanguage, tr } from '../lib/i18n.js';
import { getAllCombinations, getFormSubmitButton, isVisible, isSafeFormAction, getForm, combinationsFromCustomFields } from './fields.js';
import { getCustomFields } from './custom-fields.js';
import { LOGIN_ICON_SVG, TOTP_ICON_SVG, calculateFieldIconSize } from './icon-assets.js';
import {
  getPanelCopy,
  shouldFillSingleEntry,
  shouldFillSingleTotpEntry,
  totpCandidates,
} from './panel-copy.js';
import './banner.js'; // side-effect: wires up the save-credentials banner
import './custom-fields-banner.js'; // side-effect: custom-fields picker (triggered by message)

/** @type {Map<HTMLInputElement, {wrap:HTMLDivElement, button:HTMLButtonElement, combo:Combination, isTotp?:boolean, cleanup?:() => void}>} */
const icons = new Map();
let panel = null;
let panelAnchor = null;
let activeCombo = null;
let customFields = null;
let customFieldsState = 'idle';
const languageReady = send(MSG.GET_LANGUAGE)
  .then((result) => setLanguage(result?.data?.language))
  .catch(() => setLanguage());

void languageReady.then(() => scan()).then(markIntegrationReady);
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === MSG.REDETECT_FIELDS) {
    redetectFields().then(
      () => sendResponse({ ok: true }),
      (error) => sendResponse({ ok: false, error: error?.message || String(error) }),
    );
    return true;
  }
  if (msg?.type === MSG.FILL_FROM_POPUP) {
    if (!selectLoginCombinationForPopup()) {
      sendResponse({ ok: false, error: 'No visible login fields were found on this page.' });
      return false;
    }
    // Acknowledge before filling. Auto-submit may navigate the page and destroy
    // this message port before an asynchronous response can be delivered.
    sendResponse({ ok: true, data: { accepted: true } });
    void fillEntry(String(msg.entryId || ''), String(msg.manualFillToken || '')).catch(() => {});
    return false;
  }
});
new MutationObserver((mutations) => {
  if (mutationsAffectFields(mutations)) scheduleScan();
  if (mutationsMayMoveIcons(mutations)) trackPositionFor(1000);
}).observe(document.body, {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ['type', 'autocomplete', 'disabled', 'readonly', 'class', 'style'],
});

let scanTimer = null;
let scanRunning = false;
let scanAgain = false;
function scheduleScan() {
  if (scanTimer) return;
  scanTimer = setTimeout(() => {
    scanTimer = null;
    void scan();
  }, 200);
}

async function scan() {
  if (scanRunning) {
    scanAgain = true;
    return;
  }
  scanRunning = true;
  try {
    do {
      scanAgain = false;
      await scanOnce();
    } while (scanAgain);
  } finally {
    scanRunning = false;
  }
}

function markIntegrationReady() {
  // Only a successfully completed first scan may mark this exact build ready.
  // The popup compares versions and retries injection after updates or failures.
  try {
    Object.defineProperty(globalThis, '__passdavContentVersion', {
      value: chrome.runtime.getManifest().version,
      configurable: true,
    });
  } catch {
    // A same-version module already completed in this frame.
  }
}

function scanOnce() {
  // Automatic detection is synchronous and always runs on first paint. Loading
  // an optional per-site override must never delay the field icon.
  const combinations = customFields ? combinationsFromCustomFields(customFields) : getAllCombinations();
  if (!combinations.length) {
    // fall back to auto-detection even with custom fields if selectors resolved nothing
    if (customFields) combinations.push(...getAllCombinations());
  }
  for (const combo of combinations) {
    const loginTarget = combo.username || combo.password;
    if (loginTarget && !icons.has(loginTarget) && !loginTarget.readOnly) {
      injectIcon(loginTarget, combo, false);
    }

    // Login and TOTP inputs can coexist in one detected combination. Give the
    // TOTP field its own clock icon instead of letting the login icon mask it.
    const totpTarget = combo.totp || (combo.totpInputs && combo.totpInputs[0]);
    if (totpTarget && !icons.has(totpTarget) && !totpTarget.readOnly) {
      injectIcon(totpTarget, combo, true);
    }
  }
  pruneHiddenIcons();
  if (customFieldsState === 'idle') void loadCustomFields();
}

async function loadCustomFields() {
  customFieldsState = 'loading';
  try {
    // Do not leave startup waiting forever on a suspended or stale worker.
    customFields = await Promise.race([
      getCustomFields(),
      new Promise((resolve) => setTimeout(() => resolve(null), 1000)),
    ]);
  } catch {
    customFields = null;
  }
  customFieldsState = 'loaded';
  if (!customFields) return;
  for (const field of [...icons.keys()]) removeIcon(field);
  scheduleScan();
}

function mutationsAffectFields(mutations) {
  const containsField = (node) => node?.nodeType === Node.ELEMENT_NODE
    && (node.matches?.('input, form') || node.querySelector?.('input, form'));
  return mutations.some((mutation) => {
    if (mutation.type === 'attributes') return mutation.target?.matches?.('input, form');
    return [...mutation.addedNodes, ...mutation.removedNodes].some(containsField);
  });
}

function elementMayMoveIcons(element) {
  if (!(element instanceof Element)) return false;
  for (const field of icons.keys()) {
    if (element === field || element.contains(field)) return true;
  }
  return false;
}

function mutationsMayMoveIcons(mutations) {
  if (!icons.size) return false;
  return mutations.some((mutation) =>
    mutation.type === 'childList' || elementMayMoveIcons(mutation.target));
}

function injectIcon(field, combo, isTotp = false) {
  const wrap = document.createElement('div');
  wrap.className = 'passdav-icon-wrap';
  wrap.dataset.passdavIconHost = 'true';
  wrap.style.cssText = [
    'all: initial',
    'display: block',
    'position: absolute',
    'width: 20px',
    'height: 20px',
    'margin: 0',
    'padding: 0',
    'border: 0',
    'overflow: visible',
    'pointer-events: none',
    'z-index: 2147483646',
  ].join(' !important;') + ' !important;';

  // Keep page CSS away from the interactive icon, matching the isolation
  // approach used by KeePassXC-Browser.
  const shadow = wrap.attachShadow({ mode: 'closed' });
  const style = document.createElement('style');
  style.textContent = `
    :host { all: initial; }
    button {
      all: initial;
      box-sizing: border-box;
      display: block;
      position: absolute;
      top: 0;
      left: 0;
      margin: 0;
      padding: 0;
      border: 0;
      border-radius: 50%;
      background: transparent;
      cursor: pointer;
      pointer-events: auto;
      opacity: .82;
      transition: opacity 120ms ease, transform 120ms ease;
    }
    button:hover, button:focus-visible { opacity: 1; transform: scale(1.06); }
    button:focus-visible { outline: 2px solid #1f883d; outline-offset: 1px; }
    img { display: block; width: 100%; height: 100%; pointer-events: none; }
  `;
  const button = document.createElement('button');
  button.type = 'button';
  button.title = tr(isTotp ? 'Fill TOTP with PassDav' : 'Fill with PassDav');
  button.setAttribute('aria-label', button.title);
  const img = document.createElement('img');
  img.src = isTotp ? TOTP_ICON_SVG : LOGIN_ICON_SVG;
  img.alt = '';
  button.appendChild(img);
  shadow.append(style, button);
  button.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.preventDefault();
    e.stopPropagation();
    activeCombo = combo;
    if (isTotp) {
      // A TOTP-only page can match several accounts. Never silently choose
      // the first one: fill directly only when exactly one candidate exists.
      void openTotpPanel(field, combo);
    } else {
      openPanel(field);
    }
  });
  document.body.appendChild(wrap);
  positionIcon(wrap, button, field);

  const resizeObserver = window.ResizeObserver ? new ResizeObserver(scheduleReposition) : null;
  resizeObserver?.observe(field);
  const intersectionObserver = window.IntersectionObserver
    ? new IntersectionObserver((entries) => {
        const visible = entries.some((entry) => entry.isIntersecting && entry.intersectionRatio > 0);
        wrap.style.setProperty('display', visible ? 'block' : 'none', 'important');
        if (visible) scheduleReposition();
      })
    : null;
  intersectionObserver?.observe(field);
  const cleanup = () => {
    resizeObserver?.disconnect();
    intersectionObserver?.disconnect();
  };
  icons.set(field, { wrap, button, combo, isTotp, cleanup });
}

let positionFrame = null;
let positionTrackingUntil = 0;

function scheduleReposition() {
  if (positionFrame !== null) return;
  positionFrame = requestAnimationFrame(updatePositions);
}

function trackPositionFor(durationMs) {
  positionTrackingUntil = Math.max(positionTrackingUntil, performance.now() + durationMs);
  scheduleReposition();
}

function updatePositions() {
  positionFrame = null;
  for (const [field, entry] of icons) {
    if (document.body.contains(field) && isVisible(field)) positionIcon(entry.wrap, entry.button, field);
  }
  if (panel && panelAnchor && document.body.contains(panelAnchor)) positionPanel(panelAnchor);
  if (performance.now() < positionTrackingUntil) scheduleReposition();
}

window.addEventListener('scroll', scheduleReposition, { passive: true, capture: true });
window.addEventListener('resize', scheduleReposition);
window.addEventListener('load', () => trackPositionFor(3000), { once: true });
document.addEventListener('load', () => trackPositionFor(1200), true);
document.addEventListener('transitionrun', (event) => {
  if (elementMayMoveIcons(event.target)) trackPositionFor(3000);
}, true);
document.addEventListener('transitionend', scheduleReposition, true);
document.addEventListener('animationstart', (event) => {
  if (elementMayMoveIcons(event.target)) trackPositionFor(5000);
}, true);
document.addEventListener('animationend', scheduleReposition, true);

// Images, web fonts, framework hydration and late CSS commonly move a login
// form without changing the input's own size. Track the initial settling period
// and use the browser's layout-shift signal for later movement.
trackPositionFor(document.readyState === 'complete' ? 3000 : 10000);
if (document.fonts?.ready) {
  document.fonts.ready.then(() => trackPositionFor(1200)).catch(() => {});
}
try {
  const layoutObserver = new PerformanceObserver(() => trackPositionFor(800));
  layoutObserver.observe({ type: 'layout-shift', buffered: true });
} catch {
  // Layout Instability API is optional; the other observers still cover shifts.
}

function positionIcon(wrap, button, field) {
  const r = field.getBoundingClientRect();
  const size = calculateFieldIconSize(r.height);
  const inset = Math.max(2, Math.floor((r.height - size) / 2));
  const rtl = getComputedStyle(field).direction === 'rtl';
  const left = rtl
    ? window.scrollX + r.left + inset
    : window.scrollX + r.right - size - inset;
  const top = window.scrollY + r.top + Math.max(0, Math.floor((r.height - size) / 2));
  wrap.style.setProperty('top', `${top}px`, 'important');
  wrap.style.setProperty('left', `${left}px`, 'important');
  wrap.style.setProperty('width', `${size}px`, 'important');
  wrap.style.setProperty('height', `${size}px`, 'important');
  button.style.width = `${size}px`;
  button.style.height = `${size}px`;
}

function pruneHiddenIcons() {
  for (const [field] of icons) {
    if (!document.body.contains(field) || !isVisible(field)) {
      removeIcon(field);
    }
  }
}

function removeIcon(field) {
  const entry = icons.get(field);
  if (!entry) return;
  entry.cleanup?.();
  entry.wrap.remove();
  icons.delete(field);
}

async function redetectFields() {
  for (const field of [...icons.keys()]) removeIcon(field);
  closePanel();
  await scan();
}

// --- dropdown ---

async function openPanel(field) {
  await languageReady;
  closePanel();
  panel = document.createElement('div');
  panelAnchor = field;
  panel.className = 'passdav-panel';
  panel.innerHTML = '<div class="passdav-loading">PassDav…</div>';
  positionPanel(field);
  document.body.appendChild(panel);
  const currentPanel = panel;

  let entries = [];
  let locked = false;
  let error = '';
  try {
    const res = await send(MSG.GET_ENTRIES_FOR_DOMAIN, { domain: location.href });
    if (!res?.ok) throw new Error(res?.error || 'PassDav is unavailable.');
    entries = res?.data?.entries || [];
    locked = res?.data?.locked === true;
  } catch (cause) {
    entries = [];
    error = cause?.message || String(cause);
  }

  if (panel !== currentPanel || !field.isConnected) return;
  if (locked && !error) {
    await openUnlockUi(field);
    return;
  }
  if (shouldFillSingleEntry(entries.length, { locked, error })) {
    closePanel();
    await fillEntry(entries[0].id);
    return;
  }

  renderPanel(entries, field, { locked, error });
}

async function openTotpPanel(field, combo) {
  await languageReady;
  closePanel();
  panel = document.createElement('div');
  panelAnchor = field;
  panel.className = 'passdav-panel';
  panel.innerHTML = '<div class="passdav-loading">PassDav…</div>';
  positionPanel(field);
  document.body.appendChild(panel);
  const currentPanel = panel;

  let entries = [];
  let locked = false;
  let error = '';
  try {
    const response = await send(MSG.GET_ENTRIES_FOR_DOMAIN, { domain: location.href });
    if (!response?.ok) throw new Error(response?.error || 'PassDav is unavailable.');
    entries = Array.from(response.data?.entries || []);
    locked = response.data?.locked === true;
  } catch (cause) {
    error = cause?.message || String(cause);
  }

  if (panel !== currentPanel || !field.isConnected) return;
  if (locked && !error) {
    await openUnlockUi(field);
    return;
  }
  if (shouldFillSingleTotpEntry(entries, { locked, error })) {
    closePanel();
    await fillTOTP(combo, entries[0].id);
    return;
  }

  renderPanel(entries, field, { locked, error }, {
    kind: 'totp',
    onSelect: async (entryId) => {
      closePanel();
      await fillTOTP(combo, entryId);
    },
  });
}

async function openUnlockUi(field) {
  const currentPanel = panel;
  const response = await send(MSG.OPEN_UNLOCK_UI);
  if (panel !== currentPanel || !field.isConnected) return;
  if (response?.ok) {
    closePanel();
  } else {
    renderPanel([], field, {
      locked: true,
      error: response?.error || 'Unable to open the PassDav unlock window.',
    });
  }
}

function renderPanel(entries, field, state = {}, options = {}) {
  if (!panel || !document.body.contains(field)) return;
  panel.innerHTML = '';
  const copy = getPanelCopy(entries.length, state);
  const configuredTotpEntries = options.kind === 'totp' ? totpCandidates(entries) : [];
  const header = document.createElement('div');
  header.className = 'passdav-panel-header';
  header.textContent = options.kind === 'totp' && !state.error && !state.locked
    ? entries.length
      ? tr(configuredTotpEntries.length === entries.length ? 'totpCount' : 'totpPartialCount', {
        count: entries.length,
        configured: configuredTotpEntries.length,
        total: entries.length,
      })
      : tr('PassDav TOTP — no match')
    : tr(copy.header);
  panel.appendChild(header);

  const totpHint = options.kind === 'totp' && !state.error && !state.locked
    && entries.length && configuredTotpEntries.length < entries.length
    ? 'Choose an account. “No TOTP” accounts need configuration in PassDav.'
    : '';
  if (copy.hint || totpHint) {
    const hint = document.createElement('div');
    hint.className = 'passdav-empty';
    hint.textContent = tr(totpHint || (options.kind === 'totp' && !state.error && !state.locked && !entries.length
      ? 'No matching accounts have TOTP configured.'
      : copy.hint));
    panel.appendChild(hint);
  }

  if (state.locked) {
    const unlock = document.createElement('button');
    unlock.type = 'button';
    unlock.className = 'passdav-panel-unlock';
    unlock.textContent = tr('Unlock PassDav');
    unlock.addEventListener('mousedown', (event) => event.preventDefault());
    unlock.addEventListener('click', async (event) => {
      if (!event.isTrusted) return;
      unlock.disabled = true;
      await openUnlockUi(field);
    });
    panel.appendChild(unlock);
  }

  for (const e of entries) {
    const row = document.createElement('button');
    row.type = 'button';
    row.className = 'passdav-entry';
    const totpUnavailable = options.kind === 'totp' && e.hasTotp !== true;
    if (totpUnavailable) {
      row.classList.add('passdav-entry-disabled');
      row.setAttribute('aria-disabled', 'true');
      row.disabled = true;
    }
    const title = document.createElement('span');
    title.className = 'passdav-entry-title';
    title.textContent = e.title || tr('untitled');
    const user = document.createElement('span');
    user.className = 'passdav-entry-user';
    user.textContent = totpUnavailable
      ? `${e.username || tr('This account')} · ${tr('No TOTP')}`
      : e.username || '';
    row.append(title, user);
    row.addEventListener('mousedown', (ev) => ev.preventDefault()); // keep focus
    if (!totpUnavailable) {
      row.addEventListener('click', (ev) => {
        if (!ev.isTrusted) return;
        void (options.onSelect ? options.onSelect(e.id) : fillEntry(e.id));
      });
    }
    panel.appendChild(row);
  }
  positionPanel(field);
}

function positionPanel(field) {
  if (!panel) return;
  const r = field.getBoundingClientRect();
  const top = window.scrollY + r.bottom + 4;
  const left = Math.min(window.scrollX + r.left, window.scrollX + window.innerWidth - 280);
  panel.style.top = `${top}px`;
  panel.style.left = `${Math.max(8, left)}px`;
}

// --- fill ---

async function fillEntry(entryId, manualFillToken = '') {
  const combo = activeCombo;
  const fillToken = await beginFillSession();
  if (!fillToken) return false;
  const res = await send(MSG.FILL_ENTRY, {
    entryId,
    url: location.href,
    fillToken,
    manualFillToken,
  });
  const entry = res?.data?.entry;
  if (!entry || !combo) return false;
  closePanel();

  const { username, password } = entry;
  let didFill = false;
  if (combo.username && username) didFill = (await setValue(combo.username, username)) || didFill;
  if (combo.password && password) didFill = (await setValue(combo.password, password)) || didFill;

  // TOTP autofill is opt-in; the seed never leaves the service worker.
  if (res.data.autoFillSingleTotp && entry.hasTotp && (combo.totp || combo.totpInputs)) {
    didFill = (await fillTOTP(combo, entryId, fillToken, manualFillToken)) || didFill;
  }

  if (res.data.autoSubmit && didFill) {
    const btn = combo.submitButton || getFormSubmitButton(getForm(combo.password || combo.username));
    const submitForm = btn ? getForm(btn) : null;
    if (btn && isVisible(btn) && !btn.disabled && (!submitForm || isSafeFormAction(submitForm))) {
      // Let framework input handlers and any extension message response finish
      // before navigation destroys the page context.
      setTimeout(() => {
        if (btn.isConnected && !btn.disabled) btn.click();
      }, 0);
    }
  }
  return didFill;
}

function selectLoginCombinationForPopup() {
  const activeField = activeCombo?.password || activeCombo?.username;
  if (!activeField || !document.body.contains(activeField) || !isVisible(activeField)) {
    let combinations = customFields
      ? combinationsFromCustomFields(customFields)
      : getAllCombinations();
    if (!combinations.length && customFields) combinations = getAllCombinations();
    activeCombo = combinations.find((combo) => combo.password && isVisible(combo.password))
      || combinations.find((combo) => combo.username && isVisible(combo.username))
      || null;
  }
  return Boolean(activeCombo);
}

/**
 * Fill a TOTP code. Handles both a single TOTP field and segmented (6-box) fields.
 * Adapted from kpxcFill.setTOTPValue + fillSegmentedTotp.
 * @param {Combination} combo  the combination with a totp/totpInputs field
 * @param {string} [entryId]   if given, fetch the code for this entry from the SW
 */
async function fillTOTP(combo, entryId, fillToken = null, manualFillToken = '') {
  if (!entryId) return false;
  fillToken ||= await beginFillSession();
  if (!fillToken) return false;
  const res = await send(MSG.GET_TOTP_FOR_ENTRY, {
    entryId,
    url: location.href,
    fillToken,
    manualFillToken,
  });
  const code = res?.data?.code;
  if (!code) return false;

  // segmented: split across the small inputs
  if (combo.totpInputs?.length) {
    if (code.length < combo.totpInputs.length) return false;
    let didFill = false;
    for (let i = 0; i < combo.totpInputs.length; i++) {
      didFill = (await setValue(combo.totpInputs[i], code[i])) || didFill;
    }
    return didFill;
  } else if (combo.totp) {
    return setValue(combo.totp, code);
  }
  return false;
}

/**
 * Set a value into an input and fire the full event sequence React/Vue need.
 * Adapted from kpxcFill.setValueWithChange — the naive input+change alone breaks
 * framework-controlled forms.
 */
async function setValue(field, value) {
  if (!field || field.readOnly || field.disabled || !isVisible(field)) return false;
  value = String(value ?? '');
  if (field.maxLength > 0 && value.length > field.maxLength) value = value.slice(0, field.maxLength);

  field.focus();
  await Promise.resolve(); // let focus handlers settle (React state)

  const legacy = (name) => {
    const ev = field.ownerDocument.createEvent('Event');
    ev.initEvent(name, true, false);
    field.dispatchEvent(ev);
  };

  field.dispatchEvent(new FocusEvent('focus', { bubbles: false }));
  field.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
  field.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: false, key: value }));
  field.dispatchEvent(new InputEvent('beforeinput', { bubbles: true, cancelable: false, inputType: 'insertText', data: value }));
  field.dispatchEvent(new KeyboardEvent('keypress', { bubbles: true, cancelable: false, key: value }));
  const prototype = Object.getPrototypeOf(field);
  const valueSetter = Object.getOwnPropertyDescriptor(prototype, 'value')?.set;
  if (valueSetter) valueSetter.call(field, value);
  else field.value = value;
  field.dispatchEvent(new Event('input', { bubbles: true }));
  field.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, cancelable: false, key: value }));
  field.dispatchEvent(new Event('change', { bubbles: true }));
  legacy('input');
  legacy('change');
  return field.value === value;
}

function closePanel() {
  if (panel) {
    panel.remove();
    panel = null;
  }
  panelAnchor = null;
}

document.addEventListener('click', (e) => {
  if (panel && !panel.contains(e.target) && !e.target.closest('.passdav-icon-wrap')) closePanel();
});

async function beginFillSession() {
  const res = await send(MSG.BEGIN_FILL, { url: location.href });
  return res?.data?.fillToken || null;
}
