import { MSG } from '../lib/messages.js';
import { deleteVaultBackup, getVaultBackup, listVaultBackups } from '../lib/vault-cache.js';
import { assertSafeWebdavUrl } from '../lib/webdav.js';
import { DEFAULT_LANGUAGE, createStaticDocumentLocalizer, getLanguage, setLanguage, tr } from '../lib/i18n.js';
import { bytesToBase64, generateKeePassKeyFile, keyFileNameFromVaultPath } from '../lib/keyfile-generator.js';
import { assertLocalKeyFile, readLocalKeyFileBase64 } from '../lib/local-keyfile.js';
import {
  clearRememberedKeyFileHandle,
  getRememberedKeyFileHandle,
  readFileHandle,
  saveRememberedKeyFileHandle,
  supportsPersistentFileHandles,
} from '../lib/local-keyfile-handle.js';
import { createRuntimeMessenger, STALE_WORKER_MESSAGE } from '../lib/runtime-messaging.js';

const $ = (s) => document.querySelector(s);
const send = createRuntimeMessenger({ staleWorkerMessage: STALE_WORKER_MESSAGE });
const localizeOptions = createStaticDocumentLocalizer();
const settingsFields = {
  connection: ['url', 'kdbxPath', 'webdavUser', 'credentialStorage'],
  unlock: ['idleTimeoutSec'],
  keyfile: ['keyfilePath'],
};
let savedWebdavUser = '';
let messageTimer = null;
let latestHealthReport = null;
let savedSettings = null;
let savedLanguage = DEFAULT_LANGUAGE;
let generatedKeyFile = null;
let generatedKeyFileName = '';
let generatedKeyFileSource = '';
let generatedKeyFileHandle = null;
let rememberedUnlockKeyFileHandle = null;
let connectionSyncStatus = null;
let connectionSyncBusy = false;

init();

async function init() {
  const focusUnlockKeyFile = new URLSearchParams(location.search).has('unlock-keyfile');
  setupTabs();
  const res = await send(MSG.GET_CONFIG);
  const cfg = res?.data?.config || {};
  savedLanguage = setLanguage(cfg.language);
  localizeOptions();
  if (!res?.ok) show(res?.error || 'Unable to load settings.');
  $('#language').value = savedLanguage;
  $('#url').value = cfg.url || '';
  $('#kdbxPath').value = cfg.kdbxPath || '';
  $('#keyfilePath').value = cfg.keyfilePath || '';
  $('#idleTimeoutSec').value = cfg.idleTimeoutSec || 900;
  $('#credentialStorage').value = cfg.credentialStorage || 'local';
  savedWebdavUser = cfg.webdavUser || '';
  $('#wd-user').value = savedWebdavUser;
  savedSettings = readSettings();
  $('#language').addEventListener('change', changeLanguage);
  window.addEventListener('beforeunload', warnBeforeUnsavedSettingsClose);

  $('#connection-form').addEventListener('submit', (event) => {
    event.preventDefault();
    void saveSettings($('#save-config'));
  });
  for (const button of document.querySelectorAll('[data-save-settings]:not([type="submit"])')) {
    button.addEventListener('click', () => void saveSettings(button));
  }
  $('#apply-protection').addEventListener('click', applyProtection);
  $('#create-vault').addEventListener('click', createVault);
  $('#backup-list').addEventListener('click', onBackupAction);
  $('#recycle-list').addEventListener('click', onRecycleAction);
  $('#run-health-report').addEventListener('click', runHealthReport);
  $('#generate-keyfile').addEventListener('click', generateAndDownloadKeyFile);
  $('#choose-new-keyfile').addEventListener('click', chooseNewKeyFile);
  $('#new-keyfile-input').addEventListener('change', chooseNewKeyFileFallback);
  $('#discard-generated-keyfile').addEventListener('click', discardGeneratedKeyFile);
  $('#choose-unlock-keyfile').addEventListener('click', chooseRememberedUnlockKeyFile);
  $('#clear-unlock-keyfile').addEventListener('click', clearRememberedUnlockKeyFile);
  $('#enable-connection-sync').addEventListener('click', enableConnectionSync);
  $('#disable-connection-sync').addEventListener('click', disableConnectionSync);
  window.addEventListener('focus', () => void refreshConnectionSyncStatus());
  await refreshRememberedUnlockKeyFile();
  if (focusUnlockKeyFile) {
    $('#choose-unlock-keyfile').focus();
  }
  await Promise.all([refreshBackups(), refreshConnectionSyncStatus()]);
}

async function chooseRememberedUnlockKeyFile() {
  if (!supportsPersistentFileHandles(window)) {
    show('This browser cannot remember a local key file handle.', 'error', 7000);
    return;
  }
  try {
    const [handle] = await window.showOpenFilePicker({
      multiple: false,
      types: [{
        description: tr('KeePass key file'),
        accept: { 'application/octet-stream': ['.keyx', '.key'] },
      }],
    });
    if (!handle) return;
    const result = await readFileHandle(handle, { requestPermission: true });
    if (!result.file) throw new Error('Permission to read the local key file was not granted');
    assertLocalKeyFile(result.file);
    await saveRememberedKeyFileHandle(handle);
    rememberedUnlockKeyFileHandle = handle;
    renderRememberedUnlockKeyFile();
    show('Key file saved for this browser.');
  } catch (error) {
    if (error?.name !== 'AbortError') show(error?.message || 'Local key file could not be read', 'error', 7000);
  }
}

async function clearRememberedUnlockKeyFile() {
  try {
    await clearRememberedKeyFileHandle();
    rememberedUnlockKeyFileHandle = null;
    renderRememberedUnlockKeyFile();
    show('Remembered local key file cleared.');
  } catch (error) {
    show(error?.message || 'Unable to remember the local key file', 'error', 7000);
  }
}

async function refreshRememberedUnlockKeyFile() {
  if (!supportsPersistentFileHandles(window)) {
    $('#choose-unlock-keyfile').disabled = true;
    $('#unlock-keyfile-status').textContent = tr('Not supported by this browser');
    return;
  }
  try {
    rememberedUnlockKeyFileHandle = await getRememberedKeyFileHandle();
    renderRememberedUnlockKeyFile();
  } catch {
    $('#unlock-keyfile-status').textContent = tr('Could not load the remembered key file');
  }
}

function renderRememberedUnlockKeyFile() {
  const handle = rememberedUnlockKeyFileHandle;
  const status = $('#unlock-keyfile-status');
  status.textContent = handle ? tr('{name} · remembered', { name: handle.name }) : tr('Not selected');
  status.title = handle?.name || tr('No local key file');
  $('#clear-unlock-keyfile').hidden = !handle;
  $('#choose-unlock-keyfile').textContent = tr(handle ? 'Replace and save…' : 'Choose and save…');
}

async function runHealthReport() {
  const button = $('#run-health-report');
  button.disabled = true;
  show('Scanning the unlocked Vault locally…', 'progress', 0);
  try {
    const result = await send(MSG.GET_PASSWORD_HEALTH);
    if (!result?.ok) throw new Error(result?.error || 'Health report failed');
    latestHealthReport = result.data;
    renderHealthReport(latestHealthReport);
    show('Offline health report updated.');
  } catch (error) {
    show(error?.message || String(error), 'error', 7000);
  } finally {
    button.disabled = false;
  }
}

function renderHealthReport(report) {
  const summary = $('#health-summary');
  summary.replaceChildren();
  const metrics = [
    ['Scanned', report.scanned],
    ['Weak', report.weak],
    ['Reused', report.reused],
    ['Missing', report.missing],
    ['Expired', report.expired],
  ];
  for (const [label, value] of metrics) {
    const metric = document.createElement('div');
    metric.className = 'health-metric';
    const number = document.createElement('strong');
    number.textContent = String(value || 0);
    const text = document.createElement('span');
    text.textContent = tr(label);
    metric.append(number, text);
    summary.appendChild(metric);
  }
  summary.hidden = false;

  const issues = $('#health-issues');
  issues.replaceChildren();
  if (!report.issues?.length) {
    const empty = document.createElement('p');
    empty.className = 'health-empty';
    empty.textContent = tr('No offline health issues found.');
    issues.appendChild(empty);
    return;
  }
  for (const item of report.issues) {
    const row = document.createElement('div');
    row.className = 'health-row';
    const main = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = item.title || tr('untitled');
    const meta = document.createElement('small');
    meta.textContent = [item.username, item.group, ...(item.reasons || [])].filter(Boolean).join(' · ');
    main.append(title, meta);
    const badges = document.createElement('div');
    badges.className = 'health-badges';
    for (const kind of item.kinds || []) {
      const badge = document.createElement('span');
      badge.className = 'health-badge';
      badge.textContent = tr(kind);
      badges.appendChild(badge);
    }
    row.append(main, badges);
    issues.appendChild(row);
  }
}

function setupTabs() {
  const tabs = [...document.querySelectorAll('.settings-tab')];
  const requested = location.hash.replace(/^#/, '');
  const initial = tabs.some((tab) => tab.dataset.tab === requested) ? requested : 'settings';
  selectTab(initial);

  for (const tab of tabs) {
    tab.addEventListener('click', () => selectTab(tab.dataset.tab, true));
    tab.addEventListener('keydown', (event) => {
      const current = tabs.indexOf(tab);
      let next = null;
      if (event.key === 'ArrowRight') next = (current + 1) % tabs.length;
      else if (event.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = tabs.length - 1;
      if (next === null) return;
      event.preventDefault();
      selectTab(tabs[next].dataset.tab, true);
    });
  }
}

function selectTab(name, focus = false) {
  const tabs = [...document.querySelectorAll('.settings-tab')];
  for (const tab of tabs) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle('is-active', active);
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
    const panel = document.querySelector(`#${tab.getAttribute('aria-controls')}`);
    if (panel) panel.hidden = !active;
    if (active && focus) tab.focus();
  }
  history.replaceState(null, '', `#${name}`);
  if (name === 'recycle') void refreshRecycleBin();
}

async function refreshRecycleBin() {
  const container = $('#recycle-list');
  container.replaceChildren();
  const loading = document.createElement('p');
  loading.className = 'hint';
  loading.textContent = tr('Loading…');
  container.appendChild(loading);

  const result = await send(MSG.GET_RECYCLE_BIN);
  container.replaceChildren();
  if (!result?.ok) {
    const unavailable = document.createElement('p');
    unavailable.className = 'recycle-empty recycle-unavailable';
    unavailable.textContent = result?.error || tr('Unlock PassDav to view the recycle bin.');
    container.appendChild(unavailable);
    return;
  }

  const entries = result.data?.entries || [];
  if (!entries.length) {
    const empty = document.createElement('p');
    empty.className = 'recycle-empty';
    empty.textContent = tr('Recycle bin is empty.');
    container.appendChild(empty);
    return;
  }

  for (const entry of entries) {
    const row = document.createElement('div');
    row.className = 'recycle-row';
    const main = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = entry.title || tr('untitled');
    const meta = document.createElement('small');
    meta.textContent = [entry.username, formatDateTime(entry.deletedAt)].filter(Boolean).join(' · ');
    main.append(title, meta);
    const restore = document.createElement('button');
    restore.type = 'button';
    restore.className = 'recycle-restore';
    restore.dataset.entryId = entry.id;
    restore.textContent = tr('Restore');
    row.append(main, restore);
    container.appendChild(row);
  }
}

async function onRecycleAction(event) {
  const button = event.target.closest('button[data-entry-id]');
  if (!button) return;
  button.disabled = true;
  const result = await send(MSG.RESTORE_RECYCLED_ENTRY, { entryId: button.dataset.entryId });
  if (!result?.ok) {
    show(result?.error || 'Unable to restore the entry.', 'error', 7000);
    button.disabled = false;
    return;
  }
  show('Entry restored and synced.');
  await refreshRecycleBin();
}

function formatDateTime(value) {
  const date = new Date(value || '');
  return Number.isFinite(date.getTime()) ? date.toLocaleString(getLanguage()) : '';
}

async function saveSettings(button) {
  if (button.disabled) return;
  const section = button.dataset.saveSettings;
  const config = readSettings();
  const patch = changedSettings(section, config);
  const isConnection = section === 'connection';
  const password = isConnection ? $('#wd-pass').value : '';
  if (!Object.keys(patch).length && !password) return;

  button.disabled = true;
  try {
    if (isConnection) {
      const result = await persistConnection({ config, patch, pass: password, verify: true });
      if (!result) return;
      show(result.cached
        ? 'Connection saved. The encrypted vault is ready to unlock.'
        : 'Connection saved. The vault will be downloaded again at unlock.');
      await refreshConnectionSyncStatus();
      await refreshBackups();
    } else if (await persistSettings(patch)) {
      show('Settings saved.');
    }
  } finally {
    button.disabled = false;
  }
}

async function applyProtection(event) {
  if (!hasPendingVaultCredentialChange()) return;
  const { url, kdbxPath, keyfilePath } = readSettings();
  if (url !== savedSettings.url || kdbxPath !== savedSettings.kdbxPath || keyfilePath !== savedSettings.keyfilePath) {
    show('Save the connection and WebDAV key file changes before applying database protection.', 'error', 7000);
    return;
  }

  const button = event.currentTarget;
  button.disabled = true;
  try {
    let credentialChange;
    try {
      credentialChange = await readVaultCredentialChange();
    } catch (error) {
      show(error?.message || 'Local key file could not be read', 'error', 7000);
      return;
    }
    if (!credentialChange) return;
    if (credentialChange.keyFileBase64 && !confirm(tr('I have a backup of the new key file. Add or replace the Vault key file now? The database will no longer open without it.'))) {
      return;
    }
    await changeVaultCredentials(credentialChange);
  } finally {
    button.disabled = false;
  }
}

async function changeLanguage(event) {
  const select = event.currentTarget;
  const language = select.value;
  select.disabled = true;
  try {
    const result = await send(MSG.PATCH_CONFIG, { configPatch: { language } });
    if (!result?.ok) {
      select.value = savedLanguage;
      show(result?.error || 'Unable to save language.', 'error', 5000);
      return;
    }

    savedLanguage = setLanguage(language);
    localizeOptions();
    renderGeneratedKeyFile();
    renderConnectionSync();
    if (latestHealthReport) renderHealthReport(latestHealthReport);

    await Promise.all([
      refreshRememberedUnlockKeyFile(),
      refreshBackups(),
      location.hash === '#recycle' ? refreshRecycleBin() : undefined,
    ]);
  } finally {
    select.disabled = false;
  }
}

function readSettings() {
  return {
    url: $('#url').value.trim().replace(/\/+$/, ''),
    kdbxPath: $('#kdbxPath').value.trim().replace(/^\/+/, ''),
    keyfilePath: $('#keyfilePath').value.trim().replace(/^\/+/, ''),
    credentialStorage: $('#credentialStorage').value,
    idleTimeoutSec: Number($('#idleTimeoutSec').value) || 900,
    webdavUser: $('#wd-user').value.trim(),
  };
}

function changedSettings(section, config = readSettings()) {
  return Object.fromEntries(settingsFields[section]
    .filter((key) => config[key] !== savedSettings[key])
    .map((key) => [key, config[key]]));
}

function hasUnsavedSettings(section) {
  return (section === 'connection' && Boolean($('#wd-pass').value))
    || Object.keys(changedSettings(section)).length > 0;
}

function hasPendingVaultCredentialChange() {
  return Boolean(generatedKeyFile || $('#changed-kdbx-pass').value || $('#confirm-changed-kdbx-pass').value);
}

async function persistSettings(patch) {
  if (!Object.keys(patch).length) return true;
  const res = await send(MSG.PATCH_CONFIG, { configPatch: patch });
  if (!res?.ok) {
    show(res?.error || 'Save failed.', 'error');
    return false;
  }
  Object.assign(savedSettings, patch);
  return true;
}

async function refreshConnectionSyncStatus() {
  const res = await send(MSG.GET_CONNECTION_SYNC_STATUS);
  if (!res?.ok) {
    connectionSyncStatus = null;
    renderConnectionSync();
    return;
  }
  connectionSyncStatus = res.data;
  renderConnectionSync();
}

function renderConnectionSync() {
  const status = connectionSyncStatus;
  const badge = $('#connection-sync-badge');
  const enable = $('#enable-connection-sync');
  const disable = $('#disable-connection-sync');
  const note = $('#connection-sync-status');
  if (!status) {
    badge.textContent = tr('Off');
    badge.dataset.state = 'off';
    enable.hidden = false;
    enable.disabled = true;
    disable.hidden = true;
    note.textContent = tr('Unable to read Chrome Sync status.');
    return;
  }
  const enabled = Boolean(status.enabled);
  badge.textContent = tr(enabled ? 'On' : 'Off');
  badge.dataset.state = enabled ? 'on' : 'off';
  enable.hidden = enabled;
  enable.disabled = connectionSyncBusy || !status.configured;
  disable.hidden = !enabled;
  disable.disabled = connectionSyncBusy;
  let label;
  let variables = {};
  if (!enabled) {
    if (!status.configured) label = 'Save a WebDAV connection first.';
    else if (status.hasProfile) label = 'Chrome Sync is off. A synced copy is still available.';
    else label = 'Sync is off.';
  } else if (status.error) {
    label = 'Chrome Sync failed: {error}';
    variables = { error: status.error };
  } else if (status.updatedAt) {
    label = 'Last synced {time}.';
    variables = { time: formatDateTime(status.updatedAt) };
  } else {
    label = 'Unlock the Vault with its master password to finish syncing.';
  }
  note.textContent = tr(label, variables);
  note.dataset.state = enabled ? 'on' : 'off';
}

async function enableConnectionSync() {
  if (connectionSyncBusy) return;
  if (hasUnsavedSettings('connection')) {
    show('Save the connection first, then turn on Chrome Sync.', 'error', 7000);
    return;
  }
  if (!confirm(tr('Chrome Sync will store this encrypted profile in your Google account: WebDAV URL, Vault path, username, password, and remote key-file path. Your Vault master password and local key file are not uploaded. Continue?'))) {
    return;
  }
  connectionSyncBusy = true;
  renderConnectionSync();
  try {
    const res = await send(MSG.SET_CONNECTION_SYNC, { enabled: true });
    if (!res?.ok) {
      show(res?.error || 'Chrome Sync could not be turned on.', 'error', 8000);
      return;
    }
    connectionSyncStatus = res.data;
    const finished = connectionSyncStatus?.ready && connectionSyncStatus?.hasProfile;
    show(
      finished
        ? 'Chrome Sync is on. The encrypted connection profile is synced.'
        : 'Chrome Sync is on. Unlock the Vault with its master password to finish syncing.',
      'success',
      8000,
    );
  } finally {
    connectionSyncBusy = false;
    renderConnectionSync();
  }
}

async function disableConnectionSync() {
  if (connectionSyncBusy) return;
  if (!confirm(tr('Turn off Chrome Sync and remove the encrypted connection profile from Chrome Sync?'))) return;
  connectionSyncBusy = true;
  renderConnectionSync();
  try {
    const res = await send(MSG.SET_CONNECTION_SYNC, { enabled: false });
    if (!res?.ok) {
      show(res?.error || 'Chrome Sync could not be turned off.', 'error', 8000);
      return;
    }
    connectionSyncStatus = res.data;
    show('Chrome Sync turned off.');
  } finally {
    connectionSyncBusy = false;
    renderConnectionSync();
  }
}

async function persistConnection({
  config = readSettings(),
  patch = changedSettings('connection', config),
  pass = $('#wd-pass').value,
  verify = false,
} = {}) {
  const { url, kdbxPath, webdavUser: user } = config;
  if (!url) { show('Enter the WebDAV Base URL.', 'error'); return false; }
  if (!kdbxPath) { show('Enter the Vault path.', 'error'); return false; }
  if (pass && !user) { show('Enter the WebDAV user before saving its password.', 'error'); return false; }
  if (user !== savedWebdavUser && !pass) {
    show('Enter the WebDAV password when changing the WebDAV user.', 'error');
    return false;
  }
  if (!(await requestWebdavPermission(url))) {
    show('WebDAV access is unavailable. Check PassDav site access in Chrome extension settings.', 'error');
    return false;
  }
  if (verify) {
    show('Checking the WebDAV connection and downloading the vault…', 'progress', 0);
    const result = await send(MSG.SAVE_CONNECTION, {
      connection: { url, kdbxPath, webdavUser: user, credentialStorage: config.credentialStorage },
      webdavPass: pass,
    });
    if (!result?.ok) {
      show(result?.error || 'Save failed.', 'error', 7000);
      return false;
    }
    Object.assign(savedSettings, patch);
    if (pass && $('#wd-pass').value === pass) $('#wd-pass').value = '';
    savedWebdavUser = user;
    return result.data;
  }

  if (!(await persistSettings(patch))) return false;

  if (pass) {
    const credRes = await send(MSG.SAVE_CREDENTIAL, { webdavUser: user, webdavPass: pass });
    if (!credRes?.ok) {
      show(credRes?.error || 'WebDAV credentials could not be saved.', 'error');
      return false;
    }
    if ($('#wd-pass').value === pass) $('#wd-pass').value = '';
    savedWebdavUser = user;
  }
  return true;
}

function warnBeforeUnsavedSettingsClose(event) {
  if (!Object.keys(settingsFields).some(hasUnsavedSettings) && !hasPendingVaultCredentialChange()) return;
  event.preventDefault();
  event.returnValue = '';
}

async function requestWebdavPermission(value) {
  try {
    const parsed = new URL(assertSafeWebdavUrl(value));
    const permission = { origins: [`${parsed.protocol}//${parsed.host}/*`] };
    if (await chrome.permissions.contains(permission)) return true;
    return await chrome.permissions.request(permission);
  } catch {
    show('The WebDAV Base URL is invalid.', 'error');
    return false;
  }
}

async function createVault() {
  const password = $('#new-kdbx-pass').value;
  const confirmation = $('#confirm-kdbx-pass').value;
  if (!password) {
    show('Enter a master password.', 'error');
    return;
  }
  if (password !== confirmation) {
    show('The two master passwords do not match.', 'error');
    return;
  }
  if (savedSettings.keyfilePath) {
    show('Clear and save the WebDAV key file path before creating a database.', 'error');
    return;
  }
  const button = $('#create-vault');
  button.disabled = true;
  show('Saving settings…', 'progress', 0);
  try {
    if (!(await persistConnection())) return;
    show('Creating and encrypting the new database…', 'progress', 0);
    const name = $('#database-name').value.trim() || databaseNameFromPath($('#kdbxPath').value);
    const res = await send(MSG.CREATE_VAULT, {
      name,
      password,
      passwordConfirmation: confirmation,
    });
    if (!res?.ok) {
      show(res?.error || 'Database creation failed.', 'error', 7000);
      return;
    }
    const detail = res.data?.locked
      ? 'Database created and uploaded. It remained locked because the operation was interrupted; unlock it from the popup.'
      : res.data?.readOnly
      ? 'Database created and opened read-only because WebDAV returned no ETag.'
      : 'Database created, uploaded, and unlocked.';
    show(detail, res.data?.readOnly ? 'error' : 'success', 7000);
    await refreshConnectionSyncStatus();
  } finally {
    $('#new-kdbx-pass').value = '';
    $('#confirm-kdbx-pass').value = '';
    button.disabled = false;
  }
}

async function readVaultCredentialChange() {
  const currentPassword = $('#current-kdbx-pass').value;
  const newPassword = $('#changed-kdbx-pass').value;
  const confirmation = $('#confirm-changed-kdbx-pass').value;
  const changesPassword = Boolean(newPassword || confirmation);
  const addsKeyFile = Boolean(generatedKeyFile);
  if (!currentPassword) {
    show('Enter the current master password.', 'error');
    return null;
  }
  if (changesPassword) {
    if (newPassword !== confirmation) {
      show('The two new master passwords do not match.', 'error');
      return null;
    }
    if (currentPassword === newPassword) {
      show('Choose a different master password.', 'error');
      return null;
    }
  }
  if (addsKeyFile && savedSettings.keyfilePath) {
    show('Clear and save the WebDAV key file path before adding a local key file.', 'error', 7000);
    return null;
  }
  const currentKeyFileBase64 = await readRememberedUnlockKeyFileBase64();
  return {
    currentPassword,
    expectedConfig: {
      url: savedSettings.url,
      kdbxPath: savedSettings.kdbxPath,
      keyfilePath: savedSettings.keyfilePath,
    },
    newPassword: changesPassword ? newPassword : '',
    passwordConfirmation: changesPassword ? confirmation : '',
    currentKeyFileBase64,
    keyFileBase64: addsKeyFile ? bytesToBase64(generatedKeyFile) : '',
  };
}

async function changeVaultCredentials(credentialChange) {
  const selectedKeyFileHandle = generatedKeyFileSource === 'selected' ? generatedKeyFileHandle : null;
  show('Verifying, backing up, and re-encrypting the database…', 'progress', 0);
  const res = await send(MSG.CHANGE_MASTER_PASSWORD, credentialChange);
  if (!res?.ok) {
    show(res?.error || 'Database credential change failed.', 'error', 9000);
    return false;
  }
  $('#current-kdbx-pass').value = '';
  $('#changed-kdbx-pass').value = '';
  $('#confirm-changed-kdbx-pass').value = '';
  let rememberedNewKeyFile = false;
  if (credentialChange.keyFileBase64) {
    clearGeneratedKeyFile();
    await clearRememberedKeyFileHandle().catch(() => {});
    rememberedUnlockKeyFileHandle = null;
    if (selectedKeyFileHandle) {
      try {
        await saveRememberedKeyFileHandle(selectedKeyFileHandle);
        rememberedUnlockKeyFileHandle = selectedKeyFileHandle;
        rememberedNewKeyFile = true;
      } catch {
        // The Vault update succeeded; the user can select the same file again.
      }
    }
    renderRememberedUnlockKeyFile();
  }
  const success = rememberedNewKeyFile
    ? 'Database protection updated. The old encrypted Vault is in Backups. The selected key file is remembered for future unlocks.'
    : credentialChange.keyFileBase64
      ? credentialChange.newPassword
        ? 'Master password and key file updated. The old encrypted Vault is in Backups. Select the new key file above, then unlock with both new credentials.'
        : 'Key file added. The old encrypted Vault is in Backups. Select the new key file above, then unlock with your master password.'
    : 'Master password changed. The old encrypted Vault is in Backups. Unlock PassDav again with the new password.';
  show(success, 'success', 9000);
  await refreshConnectionSyncStatus();
  await refreshBackups();
  return true;
}

async function generateAndDownloadKeyFile() {
  const button = $('#generate-keyfile');
  button.disabled = true;
  try {
    const bytes = await generateKeePassKeyFile();
    clearGeneratedKeyFile();
    generatedKeyFile = bytes;
    generatedKeyFileName = keyFileNameFromVaultPath($('#kdbxPath').value);
    generatedKeyFileSource = 'generated';
    const url = URL.createObjectURL(new Blob([bytes], { type: 'application/xml' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = generatedKeyFileName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    renderGeneratedKeyFile();
    show('Key file generated and downloaded. Keep it safe, then apply protection changes to add it to the Vault.', 'success', 6000);
  } catch (error) {
    show(error?.message || 'Unable to generate the key file.', 'error', 7000);
  } finally {
    button.disabled = false;
  }
}

async function chooseNewKeyFile() {
  if (!supportsPersistentFileHandles(window)) {
    $('#new-keyfile-input').click();
    return;
  }
  try {
    const [handle] = await window.showOpenFilePicker({
      multiple: false,
      types: [{
        description: tr('KeePass key file'),
        accept: { 'application/octet-stream': ['.keyx', '.key'] },
      }],
    });
    if (!handle) return;
    const result = await readFileHandle(handle, { requestPermission: true });
    if (!result.file) throw new Error('Permission to read the local key file was not granted');
    await stageNewKeyFile(result.file, handle);
  } catch (error) {
    if (error?.name !== 'AbortError') show(error?.message || 'Local key file could not be read', 'error', 7000);
  }
}

async function chooseNewKeyFileFallback(event) {
  const input = event.currentTarget;
  const file = input.files?.[0];
  input.value = '';
  if (!file) return;
  try {
    await stageNewKeyFile(file);
  } catch (error) {
    show(error?.message || 'Local key file could not be read', 'error', 7000);
  }
}

async function stageNewKeyFile(file, handle = null) {
  assertLocalKeyFile(file);
  const bytes = new Uint8Array(await file.arrayBuffer());
  clearGeneratedKeyFile();
  generatedKeyFile = bytes;
  generatedKeyFileName = String(file.name || tr('Local key file')).slice(0, 256);
  generatedKeyFileSource = 'selected';
  generatedKeyFileHandle = handle;
  renderGeneratedKeyFile();
  show('Key file selected. Click Apply changes to add or replace it.', 'success', 6000);
}

function discardGeneratedKeyFile() {
  clearGeneratedKeyFile();
  show('Pending key file discarded. Files on your computer were not deleted.', 'success');
}

function clearGeneratedKeyFile() {
  generatedKeyFile?.fill(0);
  generatedKeyFile = null;
  generatedKeyFileName = '';
  generatedKeyFileSource = '';
  generatedKeyFileHandle = null;
  renderGeneratedKeyFile();
}

function renderGeneratedKeyFile() {
  const status = $('#generated-keyfile-status');
  if (!status) return;
  status.textContent = generatedKeyFile
    ? tr('Ready to add: {name}', { name: generatedKeyFileName })
    : tr('Add or replace');
  $('#discard-generated-keyfile').hidden = !generatedKeyFile;
  $('#generate-keyfile').textContent = tr(generatedKeyFileSource === 'generated' ? 'Generate again' : 'Generate .keyx');
}

async function readRememberedUnlockKeyFileBase64() {
  if (!rememberedUnlockKeyFileHandle) return '';
  let result;
  try {
    result = await readFileHandle(rememberedUnlockKeyFileHandle, { requestPermission: true });
  } catch {
    throw new Error(tr('The remembered key file is unavailable. Choose it again.'));
  }
  if (!result.file) {
    throw new Error(tr('Permission to read the remembered key file is required. Choose the file again if permission was denied.'));
  }
  return readLocalKeyFileBase64(result.file);
}

function databaseNameFromPath(path) {
  const file = String(path || '').split('/').filter(Boolean).at(-1) || 'Passwords';
  return file.replace(/\.kdbx$/i, '') || 'Passwords';
}

async function refreshBackups() {
  const container = $('#backup-list');
  const url = configuredVaultUrl();
  const backups = url ? await listVaultBackups(url) : [];
  container.innerHTML = '';
  if (!backups.length) {
    const empty = document.createElement('p');
    empty.className = 'hint';
    empty.textContent = tr('No backups yet. PassDav creates one after each successful Vault write.');
    container.appendChild(empty);
    return;
  }
  for (const backup of backups) {
    const row = document.createElement('div');
    row.className = 'backup-row';
    row.innerHTML = '<div><strong></strong><small></small></div><div class="backup-actions"></div>';
    row.querySelector('strong').textContent = new Date(backup.savedAt).toLocaleString(getLanguage());
    row.querySelector('small').textContent = `${formatBytes(backup.size)} · ${backupReason(backup.reason)}`;
    const actions = row.querySelector('.backup-actions');
    for (const [action, label] of [['download', 'Download'], ['restore', 'Restore'], ['delete', 'Delete']]) {
      const button = document.createElement('button');
      button.type = 'button';
      button.className = action === 'restore' ? 'backup-button restore' : 'backup-button';
      button.dataset.action = action;
      button.dataset.id = backup.id;
      button.textContent = tr(label);
      actions.appendChild(button);
    }
    container.appendChild(row);
  }
}

async function onBackupAction(event) {
  const button = event.target.closest('button[data-action]');
  if (!button) return;
  const { action, id } = button.dataset;
  button.disabled = true;
  try {
    if (action === 'download') {
      const backup = await getVaultBackup(id);
      if (!backup) throw new Error('Backup not found');
      const link = document.createElement('a');
      link.href = URL.createObjectURL(new Blob([backup.buffer], { type: 'application/octet-stream' }));
      link.download = `passdav-backup-${new Date(backup.savedAt).toISOString().replace(/[:.]/g, '-')}.kdbx`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
    } else if (action === 'restore') {
      if (!confirm(tr('Replace the current WebDAV Vault with this encrypted backup? PassDav will preserve the current encrypted version as another backup and then lock.'))) return;
      const res = await send(MSG.RESTORE_BACKUP, { backupId: id });
      if (!res?.ok) throw new Error(res?.error || 'Restore failed');
      show('Backup restored. The Vault was locked; unlock it again to verify.', 'success', 7000);
    } else if (action === 'delete') {
      if (!confirm(tr('Delete this local encrypted backup?'))) return;
      await deleteVaultBackup(id);
      show('Backup deleted.');
    }
    await refreshBackups();
  } catch (error) {
    show(error?.message || String(error), 'error', 7000);
  } finally {
    button.disabled = false;
  }
}

function configuredVaultUrl() {
  const base = $('#url').value.trim().replace(/\/+$/, '');
  const path = $('#kdbxPath').value.trim().replace(/^\/+/, '');
  return base && path ? `${base}/${path}` : '';
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  return value < 1024 * 1024 ? `${(value / 1024).toFixed(1)} KB` : `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function backupReason(reason) {
  if (reason === 'before-restore') return tr('before restore');
  if (reason === 'before-password-change') return tr('before password change');
  if (reason === 'before-credentials-change') return tr('before credential change');
  if (reason === 'before-merge') return tr('remote version before merge');
  if (reason === 'merge-conflict-local') return tr('local version before merge');
  return tr('before write');
}

function show(text, kind = 'success', timeout = 2500) {
  const el = $('#msg');
  if (messageTimer) clearTimeout(messageTimer);
  messageTimer = null;
  el.textContent = tr(text);
  el.dataset.kind = kind;
  el.hidden = false;
  if (timeout > 0) {
    messageTimer = setTimeout(() => {
      el.hidden = true;
      messageTimer = null;
    }, timeout);
  }
}
