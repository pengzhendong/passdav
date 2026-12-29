import { MSG } from '../lib/messages.js';
import { CONNECTION_STORAGE_KEYS } from '../lib/credentials.js';
import { chromeFaviconUrl, faviconFallback } from '../lib/favicon.js';
import { filterEntriesForPopup, groupEntriesForPage } from '../lib/entry-sort.js';
import { lockedViewModel, unlockInputModel } from '../lib/popup-state.js';
import { canonicalPageUrl, matchesEntryUrl } from '../lib/url-match.js';
import { DEFAULT_SYMBOLS, estimatePasswordStrength, generatePassword } from '../lib/password-generator.js';
import { addPasswordHistoryEntry, normalizePasswordHistory } from '../lib/password-history.js';
import { readLocalKeyFileBase64 } from '../lib/local-keyfile.js';
import {
  clearRememberedKeyFileHandle,
  getRememberedKeyFileHandle,
  readFileHandle,
  saveRememberedKeyFileHandle,
  supportsPersistentFileHandles,
} from '../lib/local-keyfile-handle.js';
import { calculateEditorWindowHeight, EDITOR_WINDOW_INITIAL_HEIGHT } from '../lib/editor-window.js';
import { getLanguage, localizeStaticDocument, setLanguage, tr } from '../lib/i18n.js';
import { createRuntimeMessenger, STALE_WORKER_MESSAGE } from '../lib/runtime-messaging.js';

const $ = (s) => document.querySelector(s);
const send = createRuntimeMessenger({ staleWorkerMessage: STALE_WORKER_MESSAGE });
const standaloneMode = new URLSearchParams(location.search).get('standalone');
const standaloneUnlock = standaloneMode === 'unlock';

if (standaloneMode) document.documentElement.classList.add('standalone-window');

let state = { locked: true, hasWebdavAuth: false, configured: false };
let stateReady = false;
let unlockRequestPending = false;
let connectionRefreshTimer = null;
let refreshGeneration = 0;
let unlockAttemptId = 0;
let timingStatusTimer = null;
let activePageUrl = '';
let collapsedGroups = new Set();
let passwordGeneratorOpen = false;
let popupToastTimer = null;
let localKeyFileHandle = null;
let localKeyFileAccess = 'unknown';
let localKeyFileStorageError = false;
let localKeyFileRemembered = false;
const passwordPreviews = new Set();
const PASSWORD_EYE_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.5"/></svg>';
const persistentFileHandlesSupported = supportsPersistentFileHandles(window);
const COLLAPSED_GROUPS_KEY = 'passdav:collapsed-groups';
const PASSWORD_GENERATOR_OPTIONS_KEY = 'passdav:password-generator-options';
const PASSWORD_HISTORY_KEY = 'passdav:generated-password-history';
const UNLOCK_TIMING_DISPLAY_MS = 5000;
const VISIBLE_ENTRY_LIMIT = 5;
const DEFAULT_GENERATOR_OPTIONS = Object.freeze({
  length: 16,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
  symbolsCharacters: DEFAULT_SYMBOLS,
  excludeCharacters: '',
  excludeAmbiguous: false,
  unique: false,
});

chrome.runtime.onMessage.addListener((message) => {
  if (message?.type === MSG.UNLOCK_PROGRESS && typeof message.text === 'string') {
    showLockedNotice(message.text);
    if (message.stage === 'local-ready') void revealLocalVault(message);
  }
});

init();

async function init() {
  const languageResult = await send(MSG.GET_LANGUAGE);
  setLanguage(languageResult?.data?.language);
  localizeStaticDocument();
  $('#open-options').addEventListener('click', openOptions);
  $('#open-new-entry').addEventListener('click', openNewEntryWindow);
  $('#open-password-generator').addEventListener('click', togglePasswordGenerator);
  $('#regenerate-password').addEventListener('click', () => regeneratePassword());
  $('#copy-generated-password').addEventListener('click', copyGeneratedPassword);
  $('#toggle-password-history').addEventListener('click', togglePasswordHistory);
  $('#clear-password-history').addEventListener('click', clearPasswordHistory);
  $('#generator-length').addEventListener('input', () => regeneratePassword());
  $('#generator-length').addEventListener('change', persistGeneratorOptions);
  for (const checkbox of document.querySelectorAll('.generator-options input')) {
    checkbox.addEventListener('change', onGeneratorOptionsChanged);
  }
  for (const control of document.querySelectorAll('.generator-rules input')) {
    control.addEventListener('change', () => regeneratePassword({ persist: true }));
  }
  $('#generated-password').addEventListener('focus', (event) => event.currentTarget.select());
  $('#setup-action').addEventListener('click', openOptions);
  $('#custom-fields').addEventListener('click', async (e) => {
    e.preventDefault();
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab?.id !== undefined) {
      await send(MSG.ENSURE_PAGE_INTEGRATION, { tabId: tab.id });
      await sendToTab(tab.id, { type: 'passdav:start-custom-fields' });
    }
    window.close();
  });
  $('#lock-btn').addEventListener('click', () => {
    clearPasswordPreviews();
    unlockAttemptId += 1;
    unlockRequestPending = false;
    void send(MSG.LOCK).then(refresh);
  });
  $('#unlock-form').addEventListener('submit', onUnlock);
  $('#kdbx-pass').addEventListener('input', updateUnlockMode);
  $('#remember-keyfile-row').hidden = !persistentFileHandlesSupported;
  $('#choose-local-keyfile').addEventListener('click', chooseLocalKeyFile);
  $('#clear-local-keyfile').addEventListener('click', () => void clearLocalKeyFile());
  $('#remember-local-keyfile').addEventListener('change', onRememberLocalKeyFileChange);
  $('#search').addEventListener('input', () => renderList(state.entries || []));
  $('#redetect-fields').addEventListener('click', redetectFields);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) clearPasswordPreviews();
  });
  window.addEventListener('pagehide', clearPasswordPreviews);
  chrome.storage.onChanged.addListener((changes, area) => {
    if ((area !== 'local' && area !== 'session') || !CONNECTION_STORAGE_KEYS.some((key) => Object.hasOwn(changes, key))) return;
    if (connectionRefreshTimer !== null) clearTimeout(connectionRefreshTimer);
    connectionRefreshTimer = setTimeout(() => {
      connectionRefreshTimer = null;
      if (state.locked && !$('#unlock-submit').disabled) void refresh();
    }, 50);
  });
  try {
    await Promise.all([
      loadCollapsedGroups(),
      loadPasswordGeneratorOptions(),
      loadRememberedLocalKeyFile(),
    ]);
    await ensureActivePageIntegration();
    await refresh();
  } catch (error) {
    showError(error?.message || String(error));
  }
}

async function refresh() {
  const generation = ++refreshGeneration;
  clearPasswordPreviews();
  const res = await send(MSG.GET_STATE);
  if (generation !== refreshGeneration) return false;
  if (!res?.ok) {
    stateReady = false;
    renderPopupView();
    $('#lock-btn').hidden = true;
    $('#unlock-form').hidden = true;
    showLockedNotice(res?.error || 'Unable to connect to PassDav service worker.', 'error');
    return false;
  }
  state = { ...state, ...res?.data };
  stateReady = true;
  hideError();
  $('#lock-btn').hidden = state.locked;
  $('#open-new-entry').hidden = state.locked;
  $('#open-new-entry').disabled = state.readOnly;
  $('#open-new-entry').title = tr(state.readOnly ? 'New entries are unavailable in a read-only session' : 'New entry');
  renderPopupView();
  updateUnlockMode();
  const unlockedStatus = $('#unlocked-status');
  unlockedStatus.hidden = !state.readOnly;
  unlockedStatus.textContent = state.readOnly
    ? state.readOnlyReason || 'This Vault session is read-only.'
    : '';

  if (state.locked) {
    renderLockedView();
  } else {
    activePageUrl = await getActivePageUrl();
    const res2 = await send(MSG.GET_ALL_ENTRIES);
    state.entries = res2?.data?.entries || [];
    state.customIcons = res2?.data?.customIcons || {};
    renderList(state.entries);
  }
  focusPrimaryInput();
  return true;
}

function openOptions(event) {
  event?.preventDefault();
  chrome.runtime.openOptionsPage();
}

function renderLockedView() {
  if (state.writeError) {
    $('#unlock-form').hidden = false;
    showLockedNotice(state.writeError, 'error');
    updateUnlockMode();
    return;
  }
  const model = lockedViewModel(state);
  $('#unlock-form').hidden = !model.canUnlock;
  if (model.message) showLockedNotice(model.message, model.tone, model.showSettings);
  else hideLockedNotice();
  updateUnlockMode();
}

function focusPrimaryInput() {
  const target = passwordGeneratorOpen
    ? $('#generated-password')
    : state.locked
      ? $('#unlock-form').hidden ? $('#setup-action') : $('#kdbx-pass')
      : $('#search');
  requestAnimationFrame(() => {
    if (!target.hidden && !target.closest('[hidden]')) {
      target.focus({ preventScroll: true });
    }
  });
}

function renderPopupView() {
  $('#password-generator-view').hidden = !passwordGeneratorOpen;
  $('#locked-view').hidden = passwordGeneratorOpen || !state.locked;
  $('#unlocked-view').hidden = passwordGeneratorOpen || state.locked;
  const button = $('#open-password-generator');
  button.setAttribute('aria-pressed', String(passwordGeneratorOpen));
  button.title = tr(passwordGeneratorOpen ? 'Close password generator' : 'Password generator');
  button.setAttribute('aria-label', button.title);
}

function togglePasswordGenerator() {
  passwordGeneratorOpen = !passwordGeneratorOpen;
  if (passwordGeneratorOpen && !$('#generated-password').value) regeneratePassword();
  if (!passwordGeneratorOpen) {
    $('#generated-password').value = '';
    closePasswordHistory();
    clearGeneratorStatus();
  }
  renderPopupView();
  focusPrimaryInput();
}

async function loadPasswordGeneratorOptions() {
  let stored = null;
  try {
    ({ [PASSWORD_GENERATOR_OPTIONS_KEY]: stored } = await chrome.storage.local.get(PASSWORD_GENERATOR_OPTIONS_KEY));
  } catch {
    stored = null;
  }
  const options = normalizeGeneratorOptions(stored);
  $('#generator-length').value = String(options.length);
  $('#generator-length-value').value = String(options.length);
  $('#generator-lowercase').checked = options.lowercase;
  $('#generator-uppercase').checked = options.uppercase;
  $('#generator-digits').checked = options.digits;
  $('#generator-symbols').checked = options.symbols;
  $('#generator-symbol-characters').value = options.symbolsCharacters;
  $('#generator-exclude-characters').value = options.excludeCharacters;
  $('#generator-exclude-ambiguous').checked = options.excludeAmbiguous;
  $('#generator-unique').checked = options.unique;
}

function normalizeGeneratorOptions(value = {}) {
  const length = Number(value?.length);
  const options = {
    length: Number.isInteger(length) ? Math.min(128, Math.max(8, length)) : DEFAULT_GENERATOR_OPTIONS.length,
    lowercase: value?.lowercase !== false,
    uppercase: value?.uppercase !== false,
    digits: value?.digits !== false,
    symbols: value?.symbols !== false,
    symbolsCharacters: typeof value?.symbolsCharacters === 'string'
      ? value.symbolsCharacters.slice(0, 64)
      : DEFAULT_SYMBOLS,
    excludeCharacters: typeof value?.excludeCharacters === 'string'
      ? value.excludeCharacters.slice(0, 64)
      : '',
    excludeAmbiguous: value?.excludeAmbiguous === true,
    unique: value?.unique === true,
  };
  if (!options.lowercase && !options.uppercase && !options.digits && !options.symbols) {
    return { ...DEFAULT_GENERATOR_OPTIONS, length: options.length };
  }
  return options;
}

function generatorOptionsFromControls() {
  return normalizeGeneratorOptions({
    length: Number($('#generator-length').value),
    lowercase: $('#generator-lowercase').checked,
    uppercase: $('#generator-uppercase').checked,
    digits: $('#generator-digits').checked,
    symbols: $('#generator-symbols').checked,
    symbolsCharacters: $('#generator-symbol-characters').value,
    excludeCharacters: $('#generator-exclude-characters').value,
    excludeAmbiguous: $('#generator-exclude-ambiguous').checked,
    unique: $('#generator-unique').checked,
  });
}

function onGeneratorOptionsChanged(event) {
  const selected = [...document.querySelectorAll('.generator-options input')].some((input) => input.checked);
  if (!selected && event.currentTarget.type === 'checkbox') {
    event.currentTarget.checked = true;
    showGeneratorStatus('Keep at least one type.', 'error');
    return;
  }
  regeneratePassword({ persist: true });
}

function regeneratePassword({ persist = false } = {}) {
  const options = generatorOptionsFromControls();
  $('#generator-length').value = String(options.length);
  $('#generator-length-value').value = String(options.length);
  try {
    $('#generated-password').value = generatePassword(options);
    clearGeneratorStatus();
  } catch (error) {
    $('#generated-password').value = '';
    showGeneratorStatus(error?.message || String(error), 'error');
  }
  if (persist) {
    void chrome.storage.local.set({ [PASSWORD_GENERATOR_OPTIONS_KEY]: options }).catch(() => {});
  }
}

function renderPasswordStrength(options) {
  const strength = estimatePasswordStrength(options);
  const meter = $('#generator-strength-meter');
  const bar = $('#generator-strength-bar');
  bar.style.width = `${strength.score}%`;
  bar.dataset.level = strength.level;
  $('#generator-strength-label').textContent = tr(strength.label);
  meter.setAttribute('aria-valuenow', String(strength.score));
  meter.setAttribute('aria-valuetext', tr('passwordStrengthBits', {
    strength: tr(strength.label),
    bits: Math.round(strength.entropyBits),
  }));
}

function persistGeneratorOptions() {
  const options = generatorOptionsFromControls();
  void chrome.storage.local.set({ [PASSWORD_GENERATOR_OPTIONS_KEY]: options }).catch(() => {});
}

async function copyGeneratedPassword() {
  try {
    if (!$('#generated-password').value) regeneratePassword();
    const password = $('#generated-password').value;
    await navigator.clipboard.writeText(password);
    await rememberCopiedPassword(password);
    showGeneratorStatus('Copied');
  } catch {
    showGeneratorStatus('Copy failed', 'error');
  }
}

async function rememberCopiedPassword(password) {
  if (!chrome.storage.session) return;
  try {
    const stored = await chrome.storage.session.get(PASSWORD_HISTORY_KEY);
    const history = addPasswordHistoryEntry(stored[PASSWORD_HISTORY_KEY], password);
    await chrome.storage.session.set({ [PASSWORD_HISTORY_KEY]: history });
    if (!$('#generator-history').hidden) renderPasswordHistory(history);
  } catch {
    // Clipboard success must not be reported as a failure if optional history is unavailable.
  }
}

async function togglePasswordHistory() {
  const section = $('#generator-history');
  const opening = section.hidden;
  section.hidden = !opening;
  const button = $('#toggle-password-history');
  button.setAttribute('aria-pressed', String(opening));
  button.setAttribute('aria-label', tr(opening ? 'Hide recently copied passwords' : 'Show recently copied passwords'));
  if (!opening) return;

  let history = [];
  try {
    const stored = await chrome.storage.session?.get(PASSWORD_HISTORY_KEY);
    history = normalizePasswordHistory(stored?.[PASSWORD_HISTORY_KEY]);
    if (chrome.storage.session) await chrome.storage.session.set({ [PASSWORD_HISTORY_KEY]: history });
  } catch {
    history = [];
  }
  renderPasswordHistory(history);
}

function closePasswordHistory() {
  $('#generator-history').hidden = true;
  $('#toggle-password-history').setAttribute('aria-pressed', 'false');
  $('#toggle-password-history').setAttribute('aria-label', tr('Show recently copied passwords'));
  $('#generator-history-list').replaceChildren();
}

function renderPasswordHistory(history) {
  const list = $('#generator-history-list');
  list.replaceChildren();
  if (!history.length) {
    const empty = document.createElement('li');
    empty.className = 'generator-history-empty';
    empty.textContent = tr('No recently copied passwords.');
    list.appendChild(empty);
    return;
  }

  for (const item of history) {
    const row = document.createElement('li');
    row.className = 'generator-history-item';
    const meta = document.createElement('time');
    meta.className = 'generator-history-meta';
    meta.textContent = passwordHistoryTimestamp(item.copiedAt);
    meta.dateTime = new Date(item.copiedAt).toISOString();
    meta.title = new Date(item.copiedAt).toLocaleString(getLanguage());
    const value = document.createElement('span');
    value.className = 'generator-history-password';
    const masked = '••••••••';
    value.textContent = masked;

    const reveal = document.createElement('button');
    reveal.type = 'button';
    reveal.className = 'generator-history-action';
    reveal.title = tr('Show password');
    reveal.setAttribute('aria-label', tr('Show password'));
    reveal.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.5"/></svg>';
    reveal.addEventListener('click', () => {
      const showing = reveal.getAttribute('aria-pressed') === 'true';
      value.firstChild.textContent = showing ? masked : item.password;
      reveal.setAttribute('aria-pressed', String(!showing));
      reveal.setAttribute('aria-label', tr(showing ? 'Show password' : 'Hide password'));
      reveal.title = reveal.getAttribute('aria-label');
    });

    const copy = document.createElement('button');
    copy.type = 'button';
    copy.className = 'generator-history-action';
    copy.title = tr('Copy password');
    copy.setAttribute('aria-label', tr('Copy password'));
    copy.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="8" width="11" height="11" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/></svg>';
    copy.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(item.password);
        showGeneratorStatus('Copied');
      } catch {
        showGeneratorStatus('Copy failed', 'error');
      }
    });
    row.append(meta, value, reveal, copy);
    list.appendChild(row);
  }
}

function passwordHistoryTimestamp(copiedAt) {
  const date = new Date(copiedAt);
  const pad = (value) => String(value).padStart(2, '0');
  return `${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

async function clearPasswordHistory() {
  try {
    await chrome.storage.session?.remove(PASSWORD_HISTORY_KEY);
  } catch {
    // The visible list can still be cleared if session storage is unavailable.
  }
  renderPasswordHistory([]);
  showGeneratorStatus('Cleared');
}

function showGeneratorStatus(message, tone = 'success') {
  showPopupToast(message, tone, 1400);
}

function clearGeneratorStatus() {
  renderPasswordStrength(generatorOptionsFromControls());
}

async function ensureActivePageIntegration() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id === undefined || !/^https?:/i.test(tab.url || '')) return;
  const result = await send(MSG.ENSURE_PAGE_INTEGRATION, { tabId: tab.id });
  if (!result?.ok) {
    throw new Error(`Unable to add PassDav to this page: ${result?.error || 'unknown error'}`);
  }
}

async function onUnlock(e) {
  e.preventDefault();
  const attemptId = ++unlockAttemptId;
  hideError();
  const button = $('#unlock-submit');
  button.disabled = true;
  button.textContent = 'Unlocking…';
  try {
    // A very fast click can happen before the initial GET_STATE reply arrives.
    if (!stateReady && !(await refresh())) return;
    const restoreFromSync = !state.configured && (state.hasSyncedProfile || state.hasRecoverableConnection);
    const recoverConnection = !state.hasWebdavAuth && state.hasRecoverableConnection;
    if (!state.configured && !restoreFromSync) {
      showError('Open Settings and save the WebDAV Base URL and Vault path first.');
      return;
    }
    if (!restoreFromSync && state.hasWebdavPermission === false) {
      showError('Grant PassDav access to the WebDAV server in Chrome extension settings.');
      return;
    }
    if (!restoreFromSync && !recoverConnection && !state.hasWebdavAuth) {
      showError('Open Cloud connection, enter the WebDAV user and password, then click Save connection.');
      return;
    }
    const password = $('#kdbx-pass').value;
    if ((restoreFromSync || recoverConnection) && password.length === 0) {
      showError(restoreFromSync
        ? 'Enter the Vault master password to restore the Chrome Sync connection profile.'
        : 'Enter the Vault master password to unlock the saved WebDAV credentials.');
      return;
    }
    const quickUnlockRequested = state.quickUnlockAvailable && password.length === 0 && !restoreFromSync && !recoverConnection;
    const localKeyFileBase64 = quickUnlockRequested ? '' : await readSelectedLocalKeyFile();
    showLockedNotice(quickUnlockRequested ? 'Unlocking saved session…' : 'Unlocking vault…');
    unlockRequestPending = true;
    const res = await send(
      quickUnlockRequested ? MSG.QUICK_UNLOCK : MSG.UNLOCK,
      quickUnlockRequested ? {} : { password, localKeyFile: localKeyFileBase64 },
    );
    if (attemptId !== unlockAttemptId) return;
    unlockRequestPending = false;
    if (!res?.ok) {
      await refresh();
      showError(
        res?.error || (quickUnlockRequested ? 'Quick unlock expired; enter the master password.' : 'Unlock failed'),
        res?.errorDetails,
      );
      return;
    }
    const timings = res?.data?.timings;
    $('#kdbx-pass').value = '';
    if (!localKeyFileRemembered) {
      localKeyFileHandle = null;
      localKeyFileAccess = 'unknown';
    }
    await refresh();
    if (standaloneUnlock) {
      window.close();
      return;
    }
    const timingParts = [tr('unlockTiming', {
      total: formatCompactDuration(timings?.totalMs),
      decrypt: formatCompactDuration(timings?.decryptMs),
      webdav: formatCompactDuration(timings?.webdavMs),
    })];
    if (Number.isFinite(timings?.localReadyMs)) {
      timingParts.unshift(tr('localReadyTiming', { ready: formatCompactDuration(timings.localReadyMs) }));
    }
    if (Number.isFinite(timings?.keyfileMs)) {
      timingParts.push(tr('unlockKeyfileTiming', { keyfile: formatCompactDuration(timings.keyfileMs) }));
    }
    showTimingStatus(timingParts.join(' · '), UNLOCK_TIMING_DISPLAY_MS);
  } catch (error) {
    if (attemptId !== unlockAttemptId) return;
    unlockRequestPending = false;
    await refresh().catch(() => false);
    showError(error?.message || String(error));
  } finally {
    button.disabled = false;
    updateUnlockMode();
  }
}

function updateUnlockMode() {
  const model = unlockInputModel({
    ...state,
    quickUnlockAvailable: state.quickUnlockAvailable,
  });
  const button = $('#unlock-submit');
  if (!button.disabled) {
    button.textContent = tr(model.button);
    button.removeAttribute('title');
  }
  $('#unlock-label').textContent = tr(model.label);
  $('#kdbx-pass').placeholder = tr(model.placeholder);
  updateLocalKeyFileRow();
}

function hasSelectedLocalKeyFile() {
  return Boolean(localKeyFileHandle);
}

function updateLocalKeyFileRow() {
  const name = $('#local-keyfile-name');
  if (localKeyFileHandle) {
    const filename = localKeyFileHandle.name || tr('Local key file');
    if (localKeyFileAccess === 'unavailable') {
      name.textContent = tr('{name} · unavailable', { name: filename });
      name.title = tr('The remembered key file is unavailable. Choose it again.');
    } else if (localKeyFileAccess === 'prompt' || localKeyFileAccess === 'denied') {
      name.textContent = tr('{name} · permission needed', { name: filename });
      name.title = localKeyFileAccess === 'prompt'
        ? tr('Click Unlock to grant access to the remembered key file')
        : tr('Permission to read the remembered key file is required. Choose the file again if permission was denied.');
    } else {
      name.textContent = filename;
      name.title = filename;
    }
  } else if (localKeyFileStorageError) {
    name.textContent = tr('Could not load the remembered key file');
    name.title = name.textContent;
  } else {
    const remoteConfigured = state.hasKeyfile === true;
    const label = remoteConfigured
      ? 'Using WebDAV key file'
      : 'Choose a file under Unlock and security';
    name.textContent = tr(label);
    name.title = tr(remoteConfigured
      ? 'The WebDAV key file configured under Unlock and security will be used'
      : 'Select and save a local key file under Unlock and security');
  }
  $('#remember-local-keyfile').disabled = !localKeyFileHandle;
  $('#remember-local-keyfile').checked = localKeyFileRemembered;
  $('#clear-local-keyfile').hidden = !hasSelectedLocalKeyFile();
}

async function chooseLocalKeyFile() {
  await chrome.tabs.create({
    url: chrome.runtime.getURL('src/options/options.html?unlock-keyfile=1#security'),
  });
  window.close();
}

async function onRememberLocalKeyFileChange(event) {
  const remember = event.currentTarget.checked;
  try {
    if (remember && localKeyFileHandle) {
      await saveRememberedKeyFileHandle(localKeyFileHandle);
    } else if (!remember) {
      await clearRememberedKeyFileHandle();
    }
    localKeyFileRemembered = remember;
    updateLocalKeyFileRow();
  } catch (error) {
    event.currentTarget.checked = !remember;
    showError(error?.message || 'Unable to remember the local key file');
  }
}

async function loadRememberedLocalKeyFile() {
  if (!persistentFileHandlesSupported) return;
  try {
    localKeyFileHandle = await getRememberedKeyFileHandle();
  } catch {
    localKeyFileStorageError = true;
    return;
  }
  if (!localKeyFileHandle) return;

  localKeyFileRemembered = true;
  try {
    const result = await readFileHandle(localKeyFileHandle);
    localKeyFileAccess = result.permission;
  } catch {
    localKeyFileAccess = 'unavailable';
  }
}

async function clearLocalKeyFile() {
  try {
    if (persistentFileHandlesSupported) await clearRememberedKeyFileHandle();
    localKeyFileHandle = null;
    localKeyFileAccess = 'unknown';
    localKeyFileRemembered = false;
    updateUnlockMode();
  } catch (error) {
    showError(error?.message || 'Unable to clear the remembered key file');
  }
}

async function readSelectedLocalKeyFile() {
  if (!localKeyFileHandle) return '';
  let result;
  try {
    result = await readFileHandle(localKeyFileHandle, { requestPermission: true });
  } catch {
    localKeyFileAccess = 'unavailable';
    updateLocalKeyFileRow();
    throw new Error('The remembered key file is unavailable. Choose it again.');
  }
  localKeyFileAccess = result.permission;
  updateLocalKeyFileRow();
  if (!result.file) {
    throw new Error('Permission to read the remembered key file is required. Choose the file again if permission was denied.');
  }
  return readLocalKeyFileBase64(result.file);
}

async function revealLocalVault(message) {
  // The worker has cryptographically validated the cached KDBX, but keeps it
  // read-only until WebDAV confirms its ETag. refresh() reads the authoritative
  // state so a nearly simultaneous remote completion cannot be overwritten by
  // stale popup state.
  if (!(await refresh())) return;
  if (!unlockRequestPending) return;
  if (state.locked) return;
  $('#kdbx-pass').value = '';
  showTimingStatus(tr('localReadySyncing', { ready: formatCompactDuration(message.localReadyMs) }));
}

function showTimingStatus(text, hideAfterMs = 0) {
  if (timingStatusTimer) clearTimeout(timingStatusTimer);
  timingStatusTimer = null;
  const status = $('#quick-unlock-status');
  status.classList.remove('is-hiding');
  status.hidden = false;
  status.textContent = text;
  status.title = text;
  if (!hideAfterMs) return;
  timingStatusTimer = setTimeout(() => {
    status.classList.add('is-hiding');
    timingStatusTimer = setTimeout(() => {
      status.hidden = true;
      status.classList.remove('is-hiding');
      timingStatusTimer = null;
    }, 180);
  }, hideAfterMs);
}

function showError(message, technicalDetails = '') {
  $('#err').textContent = tr(message);
  $('#err').hidden = false;
  const details = $('#unlock-error-details');
  const detailText = $('#unlock-error-details-text');
  detailText.textContent = technicalDetails || '';
  details.hidden = !technicalDetails;
  details.open = false;
}

function hideError() {
  $('#err').textContent = '';
  $('#err').hidden = true;
  $('#unlock-error-details-text').textContent = '';
  $('#unlock-error-details').hidden = true;
  $('#unlock-error-details').open = false;
}

function showLockedNotice(message, tone = 'info', showSettings = false) {
  message = tr(message);
  const notice = $('#locked-notice');
  const unlockForm = $('#unlock-form');
  const unlockButton = $('#unlock-submit');
  const showProgressInButton = !showSettings
    && tone !== 'error'
    && !unlockForm.hidden
    && unlockButton.disabled;
  if (showProgressInButton) {
    notice.hidden = true;
    $('#status-line').textContent = '';
    $('#setup-action').hidden = true;
    unlockButton.textContent = message;
    unlockButton.title = message;
    return;
  }
  $('#status-line').textContent = message;
  $('#setup-action').hidden = !showSettings;
  notice.dataset.tone = tone;
  notice.hidden = false;
}

function hideLockedNotice() {
  const notice = $('#locked-notice');
  notice.hidden = true;
  $('#status-line').textContent = '';
  $('#setup-action').hidden = true;
  delete notice.dataset.tone;
  $('#unlock-submit').removeAttribute('title');
}

async function redetectFields() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id !== undefined) {
    await send(MSG.ENSURE_PAGE_INTEGRATION, { tabId: tab.id });
    await sendToTab(tab.id, { type: MSG.REDETECT_FIELDS });
  }
  window.close();
}

function renderList(entries) {
  clearPasswordPreviews();
  passwordPreviews.clear();
  const q = $('#search').value.trim();
  const filtered = filterEntriesForPopup(entries, activePageUrl, q);
  const groups = groupEntriesForPage(filtered, activePageUrl);
  const searching = Boolean(q);
  const showingAllForUnmatchedSite = !searching
    && Boolean(activePageUrl)
    && entries.length > 0
    && !entries.some((entry) => entryMatchesPage(entry, activePageUrl));
  $('#entry-list-context').hidden = !showingAllForUnmatchedSite;

  const ul = $('#entry-list');
  ul.style.removeProperty('max-height');
  ul.innerHTML = '';
  if (!groups.length) {
    const empty = document.createElement('li');
    empty.className = 'entry-list-empty';
    empty.textContent = tr(searching
      ? 'No entries match your search.'
      : activePageUrl
        ? 'No entries match this site.'
        : 'No entries in this Vault.');
    ul.appendChild(empty);
    return;
  }
  for (const group of groups) {
    const heading = document.createElement('li');
    heading.className = 'entry-group-heading';
    const collapsed = !searching && collapsedGroups.has(group.path);
    const toggle = document.createElement('button');
    toggle.type = 'button';
    toggle.className = 'entry-group-toggle';
    toggle.title = group.path;
    toggle.setAttribute('aria-expanded', String(!collapsed));
    toggle.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4 6 4 4 4-4"/></svg><span class="entry-group-name"></span><span class="entry-group-count"></span>';
    toggle.querySelector('.entry-group-name').textContent = group.path.replaceAll('/', ' › ');
    toggle.querySelector('.entry-group-count').textContent = String(group.entries.length);
    toggle.addEventListener('click', () => toggleGroup(group.path));
    heading.appendChild(toggle);
    ul.appendChild(heading);
    for (const e of group.entries) appendEntryRow(ul, e, collapsed);
  }
  sizeEntryListToVisibleRows(ul);
}

function sizeEntryListToVisibleRows(list) {
  const rows = [...list.querySelectorAll('.entry-row:not([hidden])')];
  if (rows.length <= VISIBLE_ENTRY_LIMIT) {
    list.style.maxHeight = 'none';
    return;
  }

  // Group headings live in the same scroll area. Measure through the fifth
  // credential row so headings never turn a five-row page into four-and-a-half.
  list.style.maxHeight = 'none';
  const listTop = list.getBoundingClientRect().top;
  const fifthRowBottom = rows[VISIBLE_ENTRY_LIMIT - 1].getBoundingClientRect().bottom;
  list.style.maxHeight = `${Math.ceil(fifthRowBottom - listTop)}px`;
}

function entryMatchesPage(entry, pageUrl) {
  const urls = Array.isArray(entry?.urls) && entry.urls.length ? entry.urls : [entry?.url];
  return urls.some((url) => matchesEntryUrl(url, pageUrl));
}

function appendEntryRow(ul, e, collapsed = false) {
    const li = document.createElement('li');
    li.className = 'entry-row';
    li.hidden = collapsed;
    const identity = document.createElement('div');
    identity.className = 'entry-identity';
    const favicon = document.createElement('span');
    favicon.className = 'entry-favicon';
    favicon.setAttribute('aria-hidden', 'true');
    const fallback = faviconFallback(e.url, e.title);
    favicon.textContent = fallback.label;
    favicon.style.setProperty('--favicon-fallback', fallback.color);
    // Keep the Chrome API call bound to chrome.runtime. Passing getURL as a
    // bare callback can throw "Illegal invocation" in extension pages.
    const iconUrls = [
      e.customIconId ? state.customIcons?.[e.customIconId] : null,
      chromeFaviconUrl(e.url, (path) => chrome.runtime.getURL(path)),
    ].filter(Boolean);
    if (iconUrls.length) {
      const image = document.createElement('img');
      image.alt = '';
      let nextIcon = 0;
      image.addEventListener('load', () => favicon.classList.add('has-icon'));
      image.addEventListener('error', () => {
        favicon.classList.remove('has-icon');
        if (nextIcon < iconUrls.length) image.src = iconUrls[nextIcon++];
        else image.remove();
      });
      favicon.appendChild(image);
      image.src = iconUrls[nextIcon++];
    }
    const main = document.createElement('div');
    main.className = 'entry-main';
    main.innerHTML = '<span class="entry-title"></span>';
    main.querySelector('.entry-title').textContent = e.title || tr('untitled');
    const username = document.createElement('button');
    username.type = 'button';
    username.className = 'entry-user';
    username.textContent = e.username || '';
    username.disabled = !e.username;
    let passwordVisible = false;
    if (e.username) {
      username.title = tr('Copy username');
      username.setAttribute('aria-label', tr('copyUsername', { username: e.username }));
    }
    username.addEventListener('click', () => passwordVisible
      ? copyPassword(e.id, username)
      : copyUsername(e.username, username));
    main.appendChild(username);
    identity.tabIndex = 0;
    identity.setAttribute('role', 'button');
    identity.setAttribute('aria-label', tr('fillEntry', { title: e.title || tr('entry') }));
    identity.title = tr('Fill this login');
    identity.addEventListener('click', (event) => {
      if (event.target.closest('button')) return;
      void fillEntryFromPopup(e.id);
    });
    identity.addEventListener('keydown', (event) => {
      if (event.target !== identity) return;
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      void fillEntryFromPopup(e.id);
    });
    const actions = document.createElement('div');
    actions.className = 'entry-actions';
    if (e.hasTotp) {
      const t = document.createElement('button');
      t.className = 'ghost totp-button';
      t.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.5 2"/></svg>';
      t.title = tr('Copy TOTP code');
      t.setAttribute('aria-label', tr('Copy TOTP code'));
      t.addEventListener('click', () => copyTotp(e.id, t));
      actions.appendChild(t);
    }
    const editEntry = document.createElement('button');
    editEntry.className = 'ghost entry-edit-button';
    editEntry.title = tr('Edit entry');
    editEntry.setAttribute('aria-label', tr('editEntry', { title: e.title || tr('entry') }));
    editEntry.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 20h4l11-11a2.8 2.8 0 0 0-4-4L4 16v4Z"/><path d="m13.5 6.5 4 4"/></svg>';
    editEntry.addEventListener('click', () => openEntryEditorWindow(e.id));
    actions.appendChild(editEntry);
    const reveal = document.createElement('button');
    reveal.type = 'button';
    reveal.className = 'ghost entry-reveal-button';
    reveal.title = tr('Show password');
    reveal.setAttribute('aria-label', reveal.title);
    reveal.setAttribute('aria-pressed', 'false');
    reveal.innerHTML = PASSWORD_EYE_SVG;
    let revealGeneration = 0;
    const hidePassword = () => {
      revealGeneration += 1;
      passwordVisible = false;
      username.textContent = e.username || '';
      username.classList.remove('is-password');
      username.disabled = !e.username;
      username.title = e.username ? tr('Copy username') : '';
      username.setAttribute('aria-label', e.username
        ? tr('copyUsername', { username: e.username }) : tr('Username'));
      reveal.title = tr('Show password');
      reveal.setAttribute('aria-label', reveal.title);
      reveal.setAttribute('aria-pressed', 'false');
      reveal.disabled = false;
      reveal.removeAttribute('aria-busy');
    };
    passwordPreviews.add(hidePassword);
    reveal.addEventListener('click', async () => {
      if (passwordVisible) {
        hidePassword();
        return;
      }
      const generation = ++revealGeneration;
      reveal.disabled = true;
      reveal.setAttribute('aria-busy', 'true');
      try {
        const result = await send(MSG.GET_ENTRY_PASSWORD, { entryId: e.id });
        if (generation !== revealGeneration || !li.isConnected || document.hidden || state.locked) return;
        if (!result?.ok || typeof result.data?.password !== 'string') {
          flash(reveal, 'Password unavailable', 1800, 'error');
          return;
        }
        passwordVisible = true;
        username.textContent = result.data.password;
        username.classList.add('is-password');
        username.disabled = false;
        username.title = tr('Copy password');
        username.setAttribute('aria-label', tr('Copy password'));
        reveal.title = tr('Hide password');
        reveal.setAttribute('aria-label', reveal.title);
        reveal.setAttribute('aria-pressed', 'true');
      } catch {
        if (generation === revealGeneration) flash(reveal, 'Password unavailable', 1800, 'error');
      } finally {
        if (generation === revealGeneration) {
          reveal.disabled = false;
          reveal.removeAttribute('aria-busy');
        }
      }
    });
    actions.appendChild(reveal);
    const copy = document.createElement('button');
    copy.className = 'ghost copy-button';
    copy.title = tr('Copy password');
    copy.setAttribute('aria-label', tr('Copy password'));
    copy.innerHTML = '<svg viewBox="0 0 1792 1792" aria-hidden="true"><path d="M1664 1632V544c0-17-15-32-32-32H544c-17 0-32 15-32 32v1088c0 17 15 32 32 32h1088c17 0 32-15 32-32zm128-1088v1088c0 88-72 160-160 160H544c-88 0-160-72-160-160V544c0-88 72-160 160-160h1088c88 0 160 72 160 160zm-384-384v160h-128V160c0-17-15-32-32-32H160c-17 0-32 15-32 32v1088c0 17 15 32 32 32h160v128H160c-88 0-160-72-160-160V160C0 72 72 0 160 0h1088c88 0 160 72 160 160z"/></svg>';
    copy.addEventListener('click', () => copyPassword(e.id, copy));
    actions.appendChild(copy);
    identity.append(favicon, main);
    li.append(identity, actions);
    ul.appendChild(li);
}

function clearPasswordPreviews() {
  for (const hidePassword of passwordPreviews) hidePassword();
}

async function openEntryEditorWindow(entryId) {
  const url = chrome.runtime.getURL(`src/editor/editor.html?entryId=${encodeURIComponent(entryId)}`);
  return openEditorWindow(url);
}

async function openNewEntryWindow() {
  if (state.locked || state.readOnly) return;
  const pageUrl = canonicalPageUrl(activePageUrl) || '';
  const url = chrome.runtime.getURL(
    `src/editor/editor.html?mode=new&url=${encodeURIComponent(pageUrl)}`,
  );
  return openEditorWindow(url);
}

async function openEditorWindow(url) {
  const width = 500;
  const availableHeight = Number.isFinite(screen.availHeight)
    ? screen.availHeight
    : EDITOR_WINDOW_INITIAL_HEIGHT;
  const height = calculateEditorWindowHeight({
    contentHeight: EDITOR_WINDOW_INITIAL_HEIGHT,
    availableHeight,
  });
  try {
    const current = await chrome.windows.getCurrent();
    const position = editorWindowPosition(current, width, height);
    await chrome.windows.create({
      url,
      type: 'popup',
      width,
      height,
      left: position.left,
      top: position.top,
      focused: true,
    });
  } catch {
    await chrome.tabs.create({ url });
  }
  window.close();
}

async function fillEntryFromPopup(entryId) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id === undefined || !/^https?:/i.test(tab.url || '')) {
    showEntryActionError('Open a login page before filling an entry.');
    return;
  }
  const integration = await send(MSG.ENSURE_PAGE_INTEGRATION, { tabId: tab.id });
  if (!integration?.ok) {
    showEntryActionError(integration?.error || 'Unable to add PassDav to this page.');
    return;
  }
  const authorization = await send(MSG.AUTHORIZE_MANUAL_FILL, { tabId: tab.id, entryId });
  if (!authorization?.ok || !authorization.data?.manualFillToken) {
    showEntryActionError(authorization?.error || 'Unable to authorize this fill.');
    return;
  }
  const result = await sendToTab(tab.id, {
    type: MSG.FILL_FROM_POPUP,
    entryId,
    manualFillToken: authorization.data.manualFillToken,
  });
  if (!result?.ok) {
    showEntryActionError(result?.error || 'Unable to fill this entry.');
    return;
  }
  window.close();
}

function showEntryActionError(message) {
  showPopupToast(message, 'error', 2600);
}

function editorWindowPosition(current, width, height) {
  const screenLeft = Number.isFinite(screen.availLeft) ? screen.availLeft : 0;
  const screenTop = Number.isFinite(screen.availTop) ? screen.availTop : 0;
  const screenWidth = Number.isFinite(screen.availWidth) ? screen.availWidth : width;
  const screenHeight = Number.isFinite(screen.availHeight) ? screen.availHeight : height;
  const maxLeft = screenLeft + Math.max(0, screenWidth - width);
  const maxTop = screenTop + Math.max(0, screenHeight - height);
  const browserLeft = Number.isFinite(current?.left) ? current.left : screenLeft;
  const browserTop = Number.isFinite(current?.top) ? current.top : screenTop;
  const browserWidth = Number.isFinite(current?.width) ? current.width : screenWidth;
  const browserHeight = Number.isFinite(current?.height) ? current.height : screenHeight;
  const desiredLeft = browserLeft + browserWidth - width - 20;
  const desiredTop = browserTop + Math.round((browserHeight - height) / 2);
  return {
    left: Math.round(Math.min(maxLeft, Math.max(screenLeft, desiredLeft))),
    top: Math.round(Math.min(maxTop, Math.max(screenTop, desiredTop))),
  };
}

async function loadCollapsedGroups() {
  try {
    const { [COLLAPSED_GROUPS_KEY]: stored } = await chrome.storage.local.get(COLLAPSED_GROUPS_KEY);
    collapsedGroups = new Set(Array.isArray(stored) ? stored.filter((item) => typeof item === 'string') : []);
  } catch {
    collapsedGroups = new Set();
  }
}

function toggleGroup(path) {
  if (collapsedGroups.has(path)) collapsedGroups.delete(path);
  else collapsedGroups.add(path);
  void chrome.storage.local.set({ [COLLAPSED_GROUPS_KEY]: [...collapsedGroups] }).catch(() => {});
  renderList(state.entries || []);
}

async function getActivePageUrl() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    return typeof tab?.url === 'string' ? tab.url : '';
  } catch {
    return '';
  }
}

async function copyPassword(id, btn) {
  try {
    const res = await send(MSG.GET_ENTRY_PASSWORD, { entryId: id });
    const password = res?.data?.password;
    if (typeof password !== 'string') {
      flash(btn, 'Password unavailable', 1800, 'error');
      return;
    }
    await navigator.clipboard.writeText(password);
    flash(btn, 'Password copied');
  } catch {
    flash(btn, 'Copy failed', 1800, 'error');
  }
}

async function copyUsername(value, btn) {
  try {
    await navigator.clipboard.writeText(value);
    flash(btn, 'Username copied', 1200);
  } catch {
    flash(btn, 'Copy failed', 1800, 'error');
  }
}

async function copyTotp(id, btn) {
  try {
    const res = await send(MSG.GET_TOTP, { entryId: id });
    const code = res?.data?.code;
    if (!code) {
      flash(btn, 'TOTP unavailable', 1800, 'error');
      return;
    }
    await navigator.clipboard.writeText(code);
    flash(btn, `TOTP copied · ${code}`, 2000);
  } catch {
    flash(btn, 'Copy failed', 1800, 'error');
  }
}

function flash(btn, message, duration = 1500, tone = 'success') {
  btn.classList.remove('is-flashing', 'is-flashing-error');
  btn.classList.add(tone === 'error' ? 'is-flashing-error' : 'is-flashing');
  showPopupToast(message, tone, duration);
  setTimeout(() => {
    btn.classList.remove('is-flashing', 'is-flashing-error');
  }, duration);
}

function showPopupToast(message, tone = 'success', duration = 1600) {
  if (popupToastTimer) clearTimeout(popupToastTimer);
  const toast = $('#popup-toast');
  toast.textContent = tr(message);
  toast.dataset.tone = tone;
  toast.hidden = false;
  popupToastTimer = setTimeout(() => {
    toast.hidden = true;
    popupToastTimer = null;
  }, duration);
}

function formatDuration(milliseconds) {
  const value = Number(milliseconds);
  if (!Number.isFinite(value)) return '—';
  return value < 1000 ? `${Math.round(value)} ms` : `${(value / 1000).toFixed(2)} s`;
}

function formatCompactDuration(milliseconds) {
  return formatDuration(milliseconds).replace(' ', '');
}

function sendToTab(tabId, message) {
  return new Promise((resolve) => {
    try {
      chrome.tabs.sendMessage(tabId, message, (response) => {
        const error = chrome.runtime.lastError;
        resolve(response || { ok: !error, error: error?.message || '' });
      });
    } catch (error) {
      resolve({ ok: false, error: error?.message || String(error) });
    }
  });
}
