// Custom login fields picker — adapted from KeePassXC-Browser
// content/custom-fields-banner.js. A multi-step guided selector that lets the
// user override auto-detection for a site: pick username → password → totp → submit.
// Stored per-origin via content/custom-fields.js.
import { getCustomFields, saveCustomFields, selectorFor } from './custom-fields.js';
import { tr } from '../lib/i18n.js';

const STEP_NONE = 0;
const STEP_USERNAME = 1;
const STEP_PASSWORD = 2;
const STEP_TOTP = 3;
const STEP_SUBMIT = 4;

const INPUT_QUERY = 'input:not([disabled]):not([type=button]):not([type=radio]):not([type=checkbox]):not([type=hidden]):not([type=submit]):not([type=image]), select, textarea';
const SUBMIT_QUERY = 'button, input[type=submit]';

let bannerEl = null;
let hoverEl = null;
let step = STEP_NONE;
const selection = {
  usernameSelector: null,
  passwordSelector: null,
  totpSelector: null,
  submitSelector: null,
  stringFieldSelectors: [],
};

// triggered from the popup/options via a runtime message
chrome.runtime.onMessage.addListener((msg) => {
  if (msg.type === 'passdav:start-custom-fields') startPicker();
});

async function startPicker() {
  if (bannerEl) return;
  const existing = await getCustomFields();
  if (existing) {
    Object.assign(selection, existing);
    selection.stringFieldSelectors = existing.stringFieldSelectors || [];
  }
  document.addEventListener('mousemove', onHover, true);
  document.addEventListener('click', onPick, true);
  document.addEventListener('keydown', onKey, true);
  renderBanner(STEP_USERNAME);
}

function renderBanner(currentStep) {
  step = currentStep;
  bannerEl?.remove();
  const b = document.createElement('div');
  b.className = 'passdav-picker-banner';
  const labels = {
    [STEP_USERNAME]: 'Click the USERNAME field',
    [STEP_PASSWORD]: 'Click the PASSWORD field',
    [STEP_TOTP]: 'Click the TOTP field (or skip)',
    [STEP_SUBMIT]: 'Click the SUBMIT button (or skip)',
  };
  b.innerHTML = `<span class="passdav-picker-title">${tr('PassDav · custom fields')}</span>
    <span class="passdav-picker-step">${tr(labels[currentStep])}</span>
    <div class="passdav-picker-buttons"></div>`;
  const btns = b.querySelector('.passdav-picker-buttons');
  const skip = mkBtn('Skip', () => advance());
  const reset = mkBtn('Reset', () => {
    Object.assign(selection, { usernameSelector: null, passwordSelector: null, totpSelector: null, submitSelector: null });
    renderBanner(STEP_USERNAME);
  });
  const cancel = mkBtn('Cancel', destroy);
  const confirm = mkBtn('Save', 'primary', async () => {
    await saveCustomFields(selection);
    toast('Custom fields saved for this site');
    destroy();
  });
  if (currentStep !== STEP_SUBMIT) {
    btns.append(skip, reset, cancel);
  } else {
    btns.append(confirm, reset, cancel);
  }
  bannerEl = b;
  document.body.append(b);
}

function onHover(e) {
  const el = e.target.closest(INPUT_QUERY + ', ' + SUBMIT_QUERY);
  if (!el || el === hoverEl) return;
  clearHover();
  hoverEl = el;
  el.classList.add('passdav-picker-hover');
}

function clearHover() {
  if (hoverEl) {
    hoverEl.classList.remove('passdav-picker-hover');
    hoverEl = null;
  }
}

function onPick(e) {
  if (step === STEP_NONE) return;
  if (!e.isTrusted) return;
  // ignore clicks on our own banner
  if (e.target.closest('.passdav-picker-banner')) return;
  const el = e.target.closest(step === STEP_SUBMIT ? SUBMIT_QUERY : INPUT_QUERY);
  if (!el) return;
  e.preventDefault();
  e.stopPropagation();
  const sel = selectorFor(el);
  if (!sel) return;
  if (step === STEP_USERNAME) selection.usernameSelector = sel;
  else if (step === STEP_PASSWORD) selection.passwordSelector = sel;
  else if (step === STEP_TOTP) selection.totpSelector = sel;
  else if (step === STEP_SUBMIT) selection.submitSelector = sel;
  advance();
}

function advance() {
  clearHover();
  if (step === STEP_USERNAME) renderBanner(STEP_PASSWORD);
  else if (step === STEP_PASSWORD) renderBanner(STEP_TOTP);
  else if (step === STEP_TOTP) renderBanner(STEP_SUBMIT);
}

function onKey(e) {
  if (e.key === 'Escape') destroy();
}

function destroy() {
  step = STEP_NONE;
  clearHover();
  document.removeEventListener('mousemove', onHover, true);
  document.removeEventListener('click', onPick, true);
  document.removeEventListener('keydown', onKey, true);
  bannerEl?.remove();
  bannerEl = null;
}

function mkBtn(label, cls, onClick) {
  if (typeof cls === 'function') {
    onClick = cls;
    cls = '';
  }
  const b = document.createElement('button');
  b.className = 'passdav-picker-btn' + (cls ? ` passdav-picker-btn-${cls}` : '');
  b.textContent = tr(label);
  b.addEventListener('mousedown', (e) => e.preventDefault()); // don't steal focus from page
  b.addEventListener('click', (e) => {
    if (!e.isTrusted) return;
    e.stopPropagation();
    onClick();
  });
  return b;
}

function toast(text) {
  const t = document.createElement('div');
  t.className = 'passdav-toast';
  t.textContent = tr(text);
  document.body.append(t);
  setTimeout(() => t.remove(), 3000);
}
