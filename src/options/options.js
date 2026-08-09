import { MSG } from '../lib/messages.js';
import { deleteVaultBackup, getVaultBackup, listVaultBackups } from '../lib/vault-cache.js';
import { assertSafeWebdavUrl } from '../lib/webdav.js';
import { DEFAULT_LANGUAGE, getLanguage, localizeStaticDocument, setLanguage, tr } from '../lib/i18n.js';

const $ = (s) => document.querySelector(s);
let savedWebdavUser = '';
let messageTimer = null;
let settingsDirty = false;
let savedLanguage = DEFAULT_LANGUAGE;

init();

async function init() {
  setupTabs();
  const res = await send(MSG.GET_CONFIG);
  const cfg = res?.data?.config || {};
  savedLanguage = setLanguage(cfg.language);
  localizeStaticDocument();
  if (!res?.ok) show(res?.error || 'Unable to load settings.');
  $('#language').value = savedLanguage;
  $('#url').value = cfg.url || '';
  $('#kdbxPath').value = cfg.kdbxPath || '';
  $('#keyfilePath').value = cfg.keyfilePath || '';
  $('#idleTimeoutSec').value = cfg.idleTimeoutSec || 900;
  $('#autoFillSingleTotp').checked = cfg.autoFillSingleTotp === true;
  $('#autoSubmit').checked = cfg.autoSubmit === true;
  $('#credentialStorage').value = cfg.credentialStorage || 'session';
  savedWebdavUser = cfg.webdavUser || '';
  $('#wd-user').value = savedWebdavUser;
  $('#language').addEventListener('change', changeLanguage);

  for (const control of document.querySelectorAll(
    '#url, #kdbxPath, #keyfilePath, #wd-user, #wd-pass, #credentialStorage, #idleTimeoutSec, #autoFillSingleTotp, #autoSubmit',
  )) {
    control.addEventListener('input', markSettingsDirty);
    control.addEventListener('change', markSettingsDirty);
  }
  window.addEventListener('beforeunload', warnBeforeUnsavedSettingsClose);

  $('#save-config').addEventListener('click', saveConfig);
  $('#create-vault').addEventListener('click', createVault);
  $('#change-master-password').addEventListener('click', changeMasterPassword);
  $('#backup-list').addEventListener('click', onBackupAction);
  $('#recycle-list').addEventListener('click', onRecycleAction);
  $('#run-health-report').addEventListener('click', runHealthReport);
  await refreshBackups();
}

async function runHealthReport() {
  const button = $('#run-health-report');
  button.disabled = true;
  show('Scanning the unlocked Vault locally…', 'progress', 0);
  try {
    const result = await send(MSG.GET_PASSWORD_HEALTH);
    if (!result?.ok) throw new Error(result?.error || 'Health report failed');
    renderHealthReport(result.data);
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

async function saveConfig() {
  const button = $('#save-config');
  button.disabled = true;
  try {
    if (await persistSettings()) {
      show('Settings saved.');
      await refreshBackups();
    }
  } finally {
    button.disabled = false;
  }
}

async function changeLanguage(event) {
  const select = event.currentTarget;
  const previousLanguage = savedLanguage;
  select.disabled = true;
  const configResult = await send(MSG.GET_CONFIG);
  const savedConfig = configResult?.data?.config;
  const result = configResult?.ok && savedConfig
    ? await send(MSG.SAVE_CONFIG, {
      config: { ...savedConfig, language: select.value },
    })
    : configResult;
  if (!result?.ok) {
    select.value = previousLanguage;
    select.disabled = false;
    show(result?.error || 'Unable to save language.', 'error', 5000);
    return;
  }
  savedLanguage = select.value;
  setLanguage(savedLanguage);
  location.reload();
}

async function persistSettings() {
  const url = $('#url').value.trim().replace(/\/+$/, '');
  const kdbxPath = $('#kdbxPath').value.trim().replace(/^\/+/, '');
  const user = $('#wd-user').value.trim();
  const pass = $('#wd-pass').value;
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

  const config = {
    url,
    kdbxPath,
    keyfilePath: $('#keyfilePath').value.trim().replace(/^\/+/, ''),
    strategy: 'remember',
    credentialStorage: $('#credentialStorage').value,
    idleTimeoutSec: Number($('#idleTimeoutSec').value) || 900,
    autoFillSingleTotp: $('#autoFillSingleTotp').checked,
    autoSubmit: $('#autoSubmit').checked,
    language: savedLanguage,
    webdavUser: user,
  };
  const res = await send(MSG.SAVE_CONFIG, { config });
  if (!res?.ok) {
    show(res?.error || 'Save failed.', 'error');
    return false;
  }

  // The password is intentionally not part of the saved config. When a new
  // password is provided, save it through the separate credential channel.
  if (pass) {
    const credRes = await send(MSG.SAVE_CREDENTIAL, { webdavUser: user, webdavPass: pass });
    if (!credRes?.ok) {
      show(credRes?.error || 'WebDAV credentials could not be saved.', 'error');
      return false;
    }
    $('#wd-pass').value = '';
    savedWebdavUser = user;
  }
  settingsDirty = false;
  return true;
}

function markSettingsDirty() {
  settingsDirty = true;
}

function warnBeforeUnsavedSettingsClose(event) {
  if (!settingsDirty) return;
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
  if (Array.from(password).length < 12) {
    show('Use a master password or passphrase with at least 12 characters.', 'error');
    return;
  }
  if (password !== confirmation) {
    show('The two master passwords do not match.', 'error');
    return;
  }
  if ($('#keyfilePath').value.trim()) {
    show('Clear Keyfile path before creating a database in PassDav.', 'error');
    return;
  }
  const button = $('#create-vault');
  button.disabled = true;
  show('Saving settings…', 'progress', 0);
  try {
    if (!(await persistSettings())) return;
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
  } finally {
    $('#new-kdbx-pass').value = '';
    $('#confirm-kdbx-pass').value = '';
    button.disabled = false;
  }
}

async function changeMasterPassword() {
  const currentPassword = $('#current-kdbx-pass').value;
  const newPassword = $('#changed-kdbx-pass').value;
  const confirmation = $('#confirm-changed-kdbx-pass').value;
  if (!currentPassword) {
    show('Enter the current master password.', 'error');
    return;
  }
  if (Array.from(newPassword).length < 12) {
    show('Use a new master password or passphrase with at least 12 characters.', 'error');
    return;
  }
  if (newPassword !== confirmation) {
    show('The two new master passwords do not match.', 'error');
    return;
  }
  if (currentPassword === newPassword) {
    show('Choose a different master password.', 'error');
    return;
  }

  const button = $('#change-master-password');
  button.disabled = true;
  show('Verifying, backing up, and re-encrypting the database…', 'progress', 0);
  try {
    const res = await send(MSG.CHANGE_MASTER_PASSWORD, {
      currentPassword,
      newPassword,
      passwordConfirmation: confirmation,
    });
    if (!res?.ok) {
      show(res?.error || 'Master password change failed.', 'error', 9000);
      return;
    }
    show('Master password changed. The old encrypted Vault is in Backups. Unlock PassDav again with the new password.', 'success', 9000);
    await refreshBackups();
  } finally {
    $('#current-kdbx-pass').value = '';
    $('#changed-kdbx-pass').value = '';
    $('#confirm-changed-kdbx-pass').value = '';
    button.disabled = false;
  }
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

function send(type, payload = {}) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage({ type, ...payload }, (response) => {
      const error = chrome.runtime.lastError;
      resolve(response || { ok: false, error: error?.message || 'No response from PassDav.' });
    });
  });
}
