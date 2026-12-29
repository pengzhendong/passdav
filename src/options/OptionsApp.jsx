import React, { useEffect, useRef, useState } from 'react';
import {
  Alert,
  Badge,
  Box,
  Button,
  Container,
  Divider,
  Group,
  Loader,
  Modal,
  NativeSelect,
  NumberInput,
  Paper,
  PasswordInput,
  SimpleGrid,
  Stack,
  Text,
  TextInput,
  ThemeIcon,
  Title,
} from '@mantine/core';
import { MSG } from '../lib/messages.js';
import { deleteVaultBackup, getVaultBackup, listVaultBackups } from '../lib/vault-cache.js';
import { assertSafeWebdavUrl } from '../lib/webdav.js';
import {
  DEFAULT_LANGUAGE,
  getLanguage,
  setLanguage,
  tr,
} from '../lib/i18n.js';
import {
  bytesToBase64,
  generateKeePassKeyFile,
  keyFileNameFromVaultPath,
} from '../lib/keyfile-generator.js';
import { assertLocalKeyFile, readLocalKeyFileBase64 } from '../lib/local-keyfile.js';
import {
  clearRememberedKeyFileHandle,
  getRememberedKeyFileHandle,
  readFileHandle,
  saveRememberedKeyFileHandle,
  supportsPersistentFileHandles,
} from '../lib/local-keyfile-handle.js';
import { createRuntimeMessenger, STALE_WORKER_MESSAGE } from '../lib/runtime-messaging.js';

const send = createRuntimeMessenger({ staleWorkerMessage: STALE_WORKER_MESSAGE });
const TABS = [
  { value: 'settings', label: 'Cloud connection' },
  { value: 'security', label: 'Unlock and security' },
  { value: 'create', label: 'Create database' },
  { value: 'recycle', label: 'Recycle bin' },
  { value: 'backups', label: 'Backups' },
  { value: 'health', label: 'Health' },
];
const ALIGNED_FIELD_STYLES = {
  root: { alignSelf: 'stretch', display: 'flex', flexDirection: 'column' },
  wrapper: { marginTop: 'auto' },
};
const SETTINGS_FIELDS = {
  connection: ['url', 'kdbxPath', 'webdavUser', 'credentialStorage'],
  unlock: ['idleTimeoutSec'],
  keyfile: ['keyfilePath'],
};
const DEFAULT_FORM = {
  url: '',
  kdbxPath: '',
  keyfilePath: '',
  credentialStorage: 'local',
  idleTimeoutSec: 900,
  webdavUser: '',
};
const EMPTY_RECYCLE = { status: 'idle', entries: [], error: '' };

function normalizeSettings(values) {
  const idle = Number(values.idleTimeoutSec);
  return {
    url: String(values.url || '').trim().replace(/\/+$/, ''),
    kdbxPath: String(values.kdbxPath || '').trim().replace(/^\/+/, ''),
    keyfilePath: String(values.keyfilePath || '').trim().replace(/^\/+/, ''),
    credentialStorage: values.credentialStorage || 'local',
    idleTimeoutSec: Number.isFinite(idle) && idle ? idle : 900,
    webdavUser: String(values.webdavUser || '').trim(),
  };
}

function formatDateTime(value) {
  const date = new Date(value || '');
  return Number.isFinite(date.getTime()) ? date.toLocaleString(getLanguage()) : '';
}

function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  return value < 1024 * 1024
    ? `${(value / 1024).toFixed(1)} KB`
    : `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

function backupReason(reason) {
  if (reason === 'before-restore') return tr('before restore');
  if (reason === 'before-password-change') return tr('before password change');
  if (reason === 'before-credentials-change') return tr('before credential change');
  if (reason === 'before-merge') return tr('remote version before merge');
  if (reason === 'merge-conflict-local') return tr('local version before merge');
  return tr('before write');
}

function databaseNameFromPath(path) {
  const file = String(path || '').split('/').filter(Boolean).at(-1) || 'Passwords';
  return file.replace(/\.kdbx$/i, '') || 'Passwords';
}

function configuredVaultUrl(values) {
  const base = String(values.url || '').trim().replace(/\/+$/, '');
  const path = String(values.kdbxPath || '').trim().replace(/^\/+/, '');
  return base && path ? `${base}/${path}` : '';
}

function downloadBlob(data, filename, type = 'application/octet-stream') {
  const blob = data instanceof Blob ? data : new Blob([data], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function readInitialTab() {
  const requested = window.location.hash.replace(/^#/, '');
  return TABS.some((tab) => tab.value === requested) ? requested : 'settings';
}

function TabIcon({ name }) {
  const common = {
    viewBox: '0 0 24 24',
    width: 18,
    height: 18,
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.7,
    strokeLinecap: 'round',
    strokeLinejoin: 'round',
    'aria-hidden': true,
  };
  if (name === 'settings') {
    return (
      <svg {...common}>
        <path d="M20 17.5A4.5 4.5 0 0 0 17.5 9h-.6A7 7 0 0 0 4.3 11.4 5 5 0 0 0 6 21h12a4 4 0 0 0 2-3.5Z" />
        <path d="m9 15 2 2 4-4" />
      </svg>
    );
  }
  if (name === 'security') {
    return (
      <svg {...common}>
        <path d="M12 3 5 6v5c0 4.5 3 8.3 7 10 4-1.7 7-5.5 7-10V6l-7-3Z" />
        <path d="m9.2 12.2 2 2 3.8-4" />
      </svg>
    );
  }
  if (name === 'create') {
    return (
      <svg {...common}>
        <rect x="4" y="4" width="16" height="16" rx="4" />
        <path d="M12 8v8M8 12h8" />
      </svg>
    );
  }
  if (name === 'recycle') {
    return (
      <svg {...common}>
        <path d="M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13M10 11v5m4-5v5" />
      </svg>
    );
  }
  if (name === 'backups') {
    return (
      <svg {...common}>
        <ellipse cx="12" cy="6" rx="7" ry="3" />
        <path d="M5 6v6c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <path d="M20.8 5.8a5.4 5.4 0 0 0-7.6 0L12 7l-1.2-1.2a5.4 5.4 0 0 0-7.6 7.6L12 22l8.8-8.6a5.4 5.4 0 0 0 0-7.6Z" />
      <path d="M4 12h4l2-4 3 8 2-4h5" />
    </svg>
  );
}

function SettingsCard({ title, description, footer, children, className = '' }) {
  return (
    <section className={`settings-card${className ? ` ${className}` : ''}`}>
      <div className="settings-card-header">
        <div className="settings-card-heading">
          <Title order={3} fz={15} fw={650} lh={1.3}>{title}</Title>
          {description && <Text size="xs" c="dimmed" mt={2} lh={1.45}>{description}</Text>}
        </div>
      </div>
      <div className="settings-card-body">{children}</div>
      {footer && <div className="settings-card-footer">{footer}</div>}
    </section>
  );
}

function SettingsEmptyState({ icon, title, description }) {
  return (
    <div className="settings-empty-state">
      <ThemeIcon variant="light" color="gray" size={44} radius="xl">
        <TabIcon name={icon} />
      </ThemeIcon>
      <Text fw={600} size="sm">{title}</Text>
      {description && (
        <Text size="xs" c="dimmed" ta="center" style={{ maxWidth: 380 }}>
          {description}
        </Text>
      )}
    </div>
  );
}

export default function OptionsApp() {
  const [form, setForm] = useState(DEFAULT_FORM);
  const [wdPass, setWdPass] = useState('');
  const [savedSettings, setSavedSettings] = useState(DEFAULT_FORM);
  const [configLoaded, setConfigLoaded] = useState(false);
  const [language, setLanguageState] = useState(DEFAULT_LANGUAGE);
  const [languageBusy, setLanguageBusy] = useState(false);
  const [activeTab, setActiveTab] = useState(readInitialTab);
  const [toast, setToast] = useState(null);
  const [busy, setBusy] = useState({});
  const [connectionSyncStatus, setConnectionSyncStatus] = useState(null);
  const [rememberedKeyFile, setRememberedKeyFile] = useState(null);
  const [rememberedKeyFileError, setRememberedKeyFileError] = useState(false);
  const [generatedKeyFile, setGeneratedKeyFile] = useState(null);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [databaseName, setDatabaseName] = useState('');
  const [newVaultPassword, setNewVaultPassword] = useState('');
  const [confirmVaultPassword, setConfirmVaultPassword] = useState('');
  const [healthReport, setHealthReport] = useState(null);
  const [backups, setBackups] = useState([]);
  const [recycle, setRecycle] = useState(EMPTY_RECYCLE);
  const [confirmRequest, setConfirmRequest] = useState(null);

  const [focusUnlockKeyFile] = useState(
    () => new URLSearchParams(window.location.search).has('unlock-keyfile'),
  );
  const supportsFileHandles = supportsPersistentFileHandles(window);
  const toastTimer = useRef(null);
  const tabRefs = useRef({});
  const chooseUnlockKeyFileRef = useRef(null);
  const newKeyFileInputRef = useRef(null);
  const focusUnlockDone = useRef(false);
  const confirmResolver = useRef(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const res = await send(MSG.GET_CONFIG);
      if (cancelled) return;
      const cfg = res?.data?.config || {};
      const nextLanguage = setLanguage(cfg.language);
      setLanguageState(nextLanguage);
      const nextForm = {
        ...DEFAULT_FORM,
        url: cfg.url || '',
        kdbxPath: cfg.kdbxPath || '',
        keyfilePath: cfg.keyfilePath || '',
        credentialStorage: cfg.credentialStorage || 'local',
        idleTimeoutSec: cfg.idleTimeoutSec || 900,
        webdavUser: cfg.webdavUser || '',
      };
      setForm(nextForm);
      setSavedSettings(normalizeSettings(nextForm));
      if (!res?.ok) show(res?.error || 'Unable to load settings.');
      setConfigLoaded(true);
      await Promise.all([
        refreshRememberedKeyFile(),
        refreshBackups(nextForm),
        refreshConnectionSyncStatus(),
      ]);
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    document.documentElement.lang = language;
    document.title = tr('PassDav — Settings');
  }, [language]);

  useEffect(() => {
    if (!focusUnlockKeyFile || activeTab !== 'security' || focusUnlockDone.current) return undefined;
    const frame = requestAnimationFrame(() => {
      chooseUnlockKeyFileRef.current?.focus();
      focusUnlockDone.current = true;
    });
    return () => cancelAnimationFrame(frame);
  }, [activeTab, focusUnlockKeyFile]);

  useEffect(() => {
    const handleFocus = () => {
      void refreshConnectionSyncStatus();
    };
    window.addEventListener('focus', handleFocus);
    return () => window.removeEventListener('focus', handleFocus);
  }, []);

  useEffect(() => {
    if (activeTab === 'recycle') void refreshRecycleBin();
  }, [activeTab]);

  useEffect(() => () => {
    if (toastTimer.current) clearTimeout(toastTimer.current);
    if (confirmResolver.current) {
      confirmResolver.current(false);
      confirmResolver.current = null;
    }
  }, []);

  const hasPendingVaultChange = Boolean(generatedKeyFile || newPassword || confirmPassword);
  const hasUnsaved = configLoaded && (
    ['connection', 'unlock', 'keyfile'].some((section) => hasUnsavedSettings(section))
    || hasPendingVaultChange
  );
  useEffect(() => {
    if (!hasUnsaved) return undefined;
    const warn = (event) => {
      event.preventDefault();
      event.returnValue = '';
    };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [hasUnsaved]);

  function show(text, kind = 'success', timeout = 2500) {
    if (toastTimer.current) clearTimeout(toastTimer.current);
    toastTimer.current = null;
    setToast({ text, kind });
    if (timeout > 0) {
      toastTimer.current = setTimeout(() => {
        setToast(null);
        toastTimer.current = null;
      }, timeout);
    }
  }

  function askConfirm(message) {
    if (confirmResolver.current) {
      confirmResolver.current(false);
      confirmResolver.current = null;
    }
    return new Promise((resolve) => {
      confirmResolver.current = resolve;
      setConfirmRequest({ message });
    });
  }

  function closeConfirm(accepted) {
    const resolve = confirmResolver.current;
    confirmResolver.current = null;
    setConfirmRequest(null);
    resolve?.(accepted);
  }

  function setBusyKey(key, value) {
    setBusy((current) => ({ ...current, [key]: value }));
  }

  function readSettings() {
    return normalizeSettings(form);
  }

  function updateForm(field, value) {
    setForm((current) => ({ ...current, [field]: value }));
  }

  function changedSettings(section, config = readSettings()) {
    return Object.fromEntries(SETTINGS_FIELDS[section]
      .filter((key) => config[key] !== savedSettings[key])
      .map((key) => [key, config[key]]));
  }

  function hasUnsavedSettings(section) {
    return (section === 'connection' && Boolean(wdPass))
      || Object.keys(changedSettings(section)).length > 0;
  }

  async function refreshConnectionSyncStatus() {
    const res = await send(MSG.GET_CONNECTION_SYNC_STATUS);
    if (!res?.ok) {
      setConnectionSyncStatus(null);
      return;
    }
    setConnectionSyncStatus(res.data);
  }

  async function refreshRememberedKeyFile() {
    if (!supportsFileHandles) return;
    try {
      const handle = await getRememberedKeyFileHandle();
      setRememberedKeyFile(handle);
      setRememberedKeyFileError(false);
    } catch {
      setRememberedKeyFileError(true);
    }
  }

  async function refreshBackups(values = readSettings()) {
    const url = configuredVaultUrl(values);
    try {
      setBackups(url ? await listVaultBackups(url) : []);
    } catch {
      setBackups([]);
    }
  }

  async function refreshRecycleBin() {
    setRecycle({ status: 'loading', entries: [], error: '' });
    const result = await send(MSG.GET_RECYCLE_BIN);
    if (!result?.ok) {
      setRecycle({
        status: 'error',
        entries: [],
        error: result?.error || 'Unlock PassDav to view the recycle bin.',
      });
      return;
    }
    setRecycle({ status: 'ready', entries: result.data?.entries || [], error: '' });
  }

  function selectTab(value, focusTab = false) {
    setActiveTab(value);
    window.history.replaceState(null, '', `#${value}`);
    if (value === 'recycle') void refreshRecycleBin();
    if (focusTab) {
      requestAnimationFrame(() => tabRefs.current[value]?.focus());
    }
  }

  function handleTabKeyDown(event, value) {
    const current = TABS.findIndex((tab) => tab.value === value);
    let next = null;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (current + 1) % TABS.length;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (current - 1 + TABS.length) % TABS.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = TABS.length - 1;
    if (next === null) return;
    event.preventDefault();
    selectTab(TABS[next].value, true);
  }

  async function changeLanguage(event) {
    const nextLanguage = event.currentTarget.value;
    setLanguageBusy(true);
    try {
      const result = await send(MSG.PATCH_CONFIG, { configPatch: { language: nextLanguage } });
      if (!result?.ok) {
        show(result?.error || 'Unable to save language.', 'error', 5000);
        return;
      }
      setLanguage(nextLanguage);
      setLanguageState(nextLanguage);
    } finally {
      setLanguageBusy(false);
    }
  }

  async function saveSettings(section) {
    if (busy[section]) return;
    const config = readSettings();
    const patch = changedSettings(section, config);
    const password = section === 'connection' ? wdPass : '';
    if (!Object.keys(patch).length && !password) return;

    setBusyKey(section, true);
    try {
      if (section === 'connection') {
        const result = await persistConnection({ config, patch, pass: password, verify: true });
        if (!result) return;
        show(result.cached
          ? 'Connection saved. The encrypted vault is ready to unlock.'
          : 'Connection saved. The vault will be downloaded again at unlock.');
        await refreshConnectionSyncStatus();
        await refreshBackups({ ...form, ...patch, url: config.url, kdbxPath: config.kdbxPath });
      } else if (await persistSettings(patch)) {
        show('Settings saved.');
      }
    } finally {
      setBusyKey(section, false);
    }
  }

  async function persistSettings(patch) {
    if (!Object.keys(patch).length) return true;
    const res = await send(MSG.PATCH_CONFIG, { configPatch: patch });
    if (!res?.ok) {
      show(res?.error || 'Save failed.', 'error');
      return false;
    }
    setSavedSettings((current) => ({ ...current, ...patch }));
    setForm((current) => ({ ...current, ...patch }));
    return true;
  }

  async function persistConnection({
    config = readSettings(),
    patch = changedSettings('connection', config),
    pass = wdPass,
    verify = false,
  } = {}) {
    const { url, kdbxPath, webdavUser: user } = config;
    if (!url) {
      show('Enter the WebDAV Base URL.', 'error');
      return false;
    }
    if (!kdbxPath) {
      show('Enter the Vault path.', 'error');
      return false;
    }
    if (pass && !user) {
      show('Enter the WebDAV user before saving its password.', 'error');
      return false;
    }
    if (user !== savedSettings.webdavUser && !pass) {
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
        connection: {
          url,
          kdbxPath,
          webdavUser: user,
          credentialStorage: config.credentialStorage,
        },
        webdavPass: pass,
      });
      if (!result?.ok) {
        show(result?.error || 'Save failed.', 'error', 7000);
        return false;
      }
      setSavedSettings((current) => ({
        ...current,
        url,
        kdbxPath,
        webdavUser: user,
        credentialStorage: config.credentialStorage,
      }));
      setForm((current) => ({
        ...current,
        url,
        kdbxPath,
        webdavUser: user,
        credentialStorage: config.credentialStorage,
      }));
      if (pass) setWdPass('');
      return result.data;
    }

    if (!(await persistSettings(patch))) return false;
    if (pass) {
      const credRes = await send(MSG.SAVE_CREDENTIAL, { webdavUser: user, webdavPass: pass });
      if (!credRes?.ok) {
        show(credRes?.error || 'WebDAV credentials could not be saved.', 'error');
        return false;
      }
      setWdPass('');
    }
    setSavedSettings((current) => ({
      ...current,
      url,
      kdbxPath,
      webdavUser: user,
      credentialStorage: config.credentialStorage,
    }));
    setForm((current) => ({
      ...current,
      url,
      kdbxPath,
      webdavUser: user,
      credentialStorage: config.credentialStorage,
    }));
    return true;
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

  async function enableConnectionSync() {
    if (busy.sync) return;
    if (hasUnsavedSettings('connection')) {
      show('Save the connection first, then turn on Chrome Sync.', 'error', 7000);
      return;
    }
    if (!(await askConfirm(tr('Chrome Sync will store this encrypted profile in your Google account: WebDAV URL, Vault path, username, password, and remote key-file path. Your Vault master password and local key file are not uploaded. Continue?')))) {
      return;
    }
    setBusyKey('sync', true);
    try {
      const res = await send(MSG.SET_CONNECTION_SYNC, { enabled: true });
      if (!res?.ok) {
        show(res?.error || 'Chrome Sync could not be turned on.', 'error', 8000);
        return;
      }
      setConnectionSyncStatus(res.data);
      const finished = res.data?.ready && res.data?.hasProfile;
      show(
        finished
          ? 'Chrome Sync is on. The encrypted connection profile is synced.'
          : 'Chrome Sync is on. Unlock the Vault with its master password to finish syncing.',
        'success',
        8000,
      );
    } finally {
      setBusyKey('sync', false);
    }
  }

  async function disableConnectionSync() {
    if (busy.sync) return;
    if (!(await askConfirm(tr('Turn off Chrome Sync and remove the encrypted connection profile from Chrome Sync?')))) return;
    setBusyKey('sync', true);
    try {
      const res = await send(MSG.SET_CONNECTION_SYNC, { enabled: false });
      if (!res?.ok) {
        show(res?.error || 'Chrome Sync could not be turned off.', 'error', 8000);
        return;
      }
      setConnectionSyncStatus(res.data);
      show('Chrome Sync turned off.');
    } finally {
      setBusyKey('sync', false);
    }
  }

  function connectionSyncNote(status) {
    if (!status) return tr('Unable to read Chrome Sync status.');
    if (!status.enabled) {
      if (!status.configured) return tr('Save a WebDAV connection first.');
      if (status.hasProfile) return tr('Chrome Sync is off. A synced copy is still available.');
      return tr('Sync is off.');
    }
    if (status.error) return tr('Chrome Sync failed: {error}', { error: status.error });
    if (status.updatedAt) {
      return tr('Last synced {time}.', { time: formatDateTime(status.updatedAt) });
    }
    return tr('Unlock the Vault with its master password to finish syncing.');
  }

  async function chooseRememberedUnlockKeyFile() {
    if (!supportsFileHandles) {
      show('This browser cannot remember a local key file handle.', 'error', 7000);
      return;
    }
    setBusyKey('remembered-keyfile', true);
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
      setRememberedKeyFile(handle);
      setRememberedKeyFileError(false);
      show('Key file saved for this browser.');
    } catch (error) {
      if (error?.name !== 'AbortError') {
        show(error?.message || 'Local key file could not be read', 'error', 7000);
      }
    } finally {
      setBusyKey('remembered-keyfile', false);
    }
  }

  async function clearRememberedUnlockKeyFile() {
    try {
      await clearRememberedKeyFileHandle();
      setRememberedKeyFile(null);
      show('Remembered local key file cleared.');
    } catch (error) {
      show(error?.message || 'Unable to remember the local key file', 'error', 7000);
    }
  }

  async function readRememberedUnlockKeyFileBase64() {
    if (!rememberedKeyFile) return '';
    let result;
    try {
      result = await readFileHandle(rememberedKeyFile, { requestPermission: true });
    } catch {
      throw new Error(tr('The remembered key file is unavailable. Choose it again.'));
    }
    if (!result.file) {
      throw new Error(tr('Permission to read the remembered key file is required. Choose the file again if permission was denied.'));
    }
    return readLocalKeyFileBase64(result.file);
  }

  async function generateAndDownloadKeyFile() {
    setBusyKey('generate-keyfile', true);
    try {
      const bytes = await generateKeePassKeyFile();
      clearGeneratedKeyFile();
      const name = keyFileNameFromVaultPath(form.kdbxPath);
      setGeneratedKeyFile({ bytes, name, source: 'generated', handle: null });
      downloadBlob(new Blob([bytes], { type: 'application/xml' }), name);
      show('Key file generated and downloaded. Keep it safe, then apply protection changes to add it to the Vault.', 'success', 6000);
    } catch (error) {
      show(error?.message || 'Unable to generate the key file.', 'error', 7000);
    } finally {
      setBusyKey('generate-keyfile', false);
    }
  }

  function chooseNewKeyFile() {
    if (!supportsFileHandles) {
      newKeyFileInputRef.current?.click();
      return;
    }
    void (async () => {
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
        if (error?.name !== 'AbortError') {
          show(error?.message || 'Local key file could not be read', 'error', 7000);
        }
      }
    })();
  }

  async function onNewKeyFileInputChange(event) {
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
    const name = String(file.name || tr('Local key file')).slice(0, 256);
    setGeneratedKeyFile({ bytes, name, source: 'selected', handle });
    show('Key file selected. Click Apply changes to add or replace it.', 'success', 6000);
  }

  function clearGeneratedKeyFile() {
    setGeneratedKeyFile((current) => {
      current?.bytes?.fill(0);
      return null;
    });
  }

  function discardGeneratedKeyFile() {
    clearGeneratedKeyFile();
    show('Pending key file discarded. Files on your computer were not deleted.', 'success');
  }

  async function applyProtection() {
    if (busy['apply-protection']) return;
    if (!hasPendingVaultChange) return;
    const { url, kdbxPath, keyfilePath } = readSettings();
    if (url !== savedSettings.url
        || kdbxPath !== savedSettings.kdbxPath
        || keyfilePath !== savedSettings.keyfilePath) {
      show('Save the connection and WebDAV key file changes before applying database protection.', 'error', 7000);
      return;
    }
    setBusyKey('apply-protection', true);
    try {
      let credentialChange;
      try {
        credentialChange = await readVaultCredentialChange();
      } catch (error) {
        show(error?.message || 'Local key file could not be read', 'error', 7000);
        return;
      }
      if (!credentialChange) return;
      if (credentialChange.keyFileBase64 && !(await askConfirm(tr('I have a backup of the new key file. Add or replace the Vault key file now? The database will no longer open without it.')))) {
        return;
      }
      await changeVaultCredentials(credentialChange);
    } finally {
      setBusyKey('apply-protection', false);
    }
  }

  async function readVaultCredentialChange() {
    const changesPassword = Boolean(newPassword || confirmPassword);
    const addsKeyFile = Boolean(generatedKeyFile);
    if (!currentPassword) {
      show('Enter the current master password.', 'error');
      return null;
    }
    if (changesPassword) {
      if (newPassword !== confirmPassword) {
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
      passwordConfirmation: changesPassword ? confirmPassword : '',
      currentKeyFileBase64,
      keyFileBase64: addsKeyFile ? bytesToBase64(generatedKeyFile.bytes) : '',
    };
  }

  async function changeVaultCredentials(credentialChange) {
    const selectedKeyFileHandle = generatedKeyFile?.source === 'selected'
      ? generatedKeyFile.handle
      : null;
    show('Verifying, backing up, and re-encrypting the database…', 'progress', 0);
    const res = await send(MSG.CHANGE_MASTER_PASSWORD, credentialChange);
    if (!res?.ok) {
      show(res?.error || 'Database credential change failed.', 'error', 9000);
      return false;
    }
    setCurrentPassword('');
    setNewPassword('');
    setConfirmPassword('');
    let rememberedNewKeyFile = false;
    if (credentialChange.keyFileBase64) {
      clearGeneratedKeyFile();
      await clearRememberedKeyFileHandle().catch(() => {});
      setRememberedKeyFile(null);
      if (selectedKeyFileHandle) {
        try {
          await saveRememberedKeyFileHandle(selectedKeyFileHandle);
          setRememberedKeyFile(selectedKeyFileHandle);
          rememberedNewKeyFile = true;
        } catch {
          // The Vault update succeeded; the user can select the same file again.
        }
      }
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

  async function createVault() {
    if (!newVaultPassword) {
      show('Enter a master password.', 'error');
      return;
    }
    if (newVaultPassword !== confirmVaultPassword) {
      show('The two master passwords do not match.', 'error');
      return;
    }
    if (savedSettings.keyfilePath) {
      show('Clear and save the WebDAV key file path before creating a database.', 'error');
      return;
    }
    setBusyKey('create-vault', true);
    show('Saving settings…', 'progress', 0);
    try {
      if (!(await persistConnection())) return;
      show('Creating and encrypting the new database…', 'progress', 0);
      const name = databaseName.trim() || databaseNameFromPath(readSettings().kdbxPath);
      const res = await send(MSG.CREATE_VAULT, {
        name,
        password: newVaultPassword,
        passwordConfirmation: confirmVaultPassword,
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
      setNewVaultPassword('');
      setConfirmVaultPassword('');
      setBusyKey('create-vault', false);
    }
  }

  async function runHealthReport() {
    setBusyKey('health', true);
    show('Scanning the unlocked Vault locally…', 'progress', 0);
    try {
      const result = await send(MSG.GET_PASSWORD_HEALTH);
      if (!result?.ok) throw new Error(result?.error || 'Health report failed');
      setHealthReport(result.data);
      show('Offline health report updated.');
    } catch (error) {
      show(error?.message || String(error), 'error', 7000);
    } finally {
      setBusyKey('health', false);
    }
  }

  async function restoreRecycledEntry(entryId) {
    if (busy.recycle) return;
    setBusyKey('recycle', true);
    try {
      const result = await send(MSG.RESTORE_RECYCLED_ENTRY, { entryId });
      if (!result?.ok) {
        show(result?.error || 'Unable to restore the entry.', 'error', 7000);
        return;
      }
      show('Entry restored and synced.');
      await refreshRecycleBin();
    } finally {
      setBusyKey('recycle', false);
    }
  }

  async function handleBackupAction(action, backup) {
    if (busy.backup) return;
    setBusyKey('backup', true);
    try {
      if (action === 'download') {
        const saved = await getVaultBackup(backup.id);
        if (!saved) throw new Error('Backup not found');
        downloadBlob(
          new Blob([saved.buffer], { type: 'application/octet-stream' }),
          `passdav-backup-${new Date(saved.savedAt).toISOString().replace(/[:.]/g, '-')}.kdbx`,
        );
      } else if (action === 'restore') {
        if (!(await askConfirm(tr('Replace the current WebDAV Vault with this encrypted backup? PassDav will preserve the current encrypted version as another backup and then lock.')))) return;
        const res = await send(MSG.RESTORE_BACKUP, { backupId: backup.id });
        if (!res?.ok) throw new Error(res?.error || 'Restore failed');
        show('Backup restored. The Vault was locked; unlock it again to verify.', 'success', 7000);
      } else if (action === 'delete') {
        if (!(await askConfirm(tr('Delete this local encrypted backup?')))) return;
        await deleteVaultBackup(backup.id);
        show('Backup deleted.');
      }
      await refreshBackups();
    } catch (error) {
      show(error?.message || String(error), 'error', 7000);
    } finally {
      setBusyKey('backup', false);
    }
  }

  function renderRecycleBin() {
    if (recycle.status === 'loading') {
      return (
        <Group justify="center" gap="sm" py="xl">
          <Loader size="sm" />
          <Text size="xs" c="dimmed">{tr('Loading…')}</Text>
        </Group>
      );
    }
    if (recycle.status === 'error') {
      return (
        <Alert color="orange" variant="light" radius="md">
          {tr(recycle.error || 'Unlock PassDav to view the recycle bin.')}
        </Alert>
      );
    }
    if (!recycle.entries.length) {
      return <SettingsEmptyState icon="recycle" title={tr('Recycle bin is empty.')} />;
    }
    return (
      <Stack gap="xs">
        {recycle.entries.map((entry) => (
          <Paper key={entry.id} withBorder radius="md" p="sm" className="data-row">
            <Group justify="space-between" wrap="nowrap" gap="md">
              <Box style={{ minWidth: 0 }}>
                <Text fw={600} size="sm">{entry.title || tr('untitled')}</Text>
                <Text size="xs" c="dimmed" mt={2}>
                  {[entry.username, formatDateTime(entry.deletedAt)].filter(Boolean).join(' · ')}
                </Text>
              </Box>
              <Button
                size="xs"
                variant="light"
                color="green"
                disabled={busy.recycle}
                onClick={() => void restoreRecycledEntry(entry.id)}
              >
                {tr('Restore')}
              </Button>
            </Group>
          </Paper>
        ))}
      </Stack>
    );
  }

  function renderBackups() {
    if (!backups.length) {
      return (
        <SettingsEmptyState
          icon="backups"
          title={tr('No backups yet.')}
          description={tr('PassDav creates one after each successful Vault write.')}
        />
      );
    }
    return (
      <Stack gap="xs">
        {backups.map((backup) => (
          <Paper key={backup.id} withBorder radius="md" p="sm" className="data-row">
            <Group justify="space-between" wrap="nowrap" gap="md">
              <Box style={{ minWidth: 0 }}>
                <Text fw={600} size="sm">{new Date(backup.savedAt).toLocaleString(getLanguage())}</Text>
                <Text size="xs" c="dimmed" mt={2}>
                  {`${formatBytes(backup.size)} · ${backupReason(backup.reason)}`}
                </Text>
              </Box>
              <Group gap={4} wrap="nowrap">
                {[['download', 'Download'], ['restore', 'Restore'], ['delete', 'Delete']].map(([action, label]) => (
                  <Button
                    key={action}
                    size="xs"
                    variant={action === 'restore' ? 'light' : 'subtle'}
                    color={action === 'restore' ? 'green' : action === 'delete' ? 'red' : 'gray'}
                    disabled={busy.backup}
                    onClick={() => void handleBackupAction(action, backup)}
                  >
                    {tr(label)}
                  </Button>
                ))}
              </Group>
            </Group>
          </Paper>
        ))}
      </Stack>
    );
  }

  function renderHealthReport() {
    if (!healthReport) {
      return (
        <SettingsEmptyState
          icon="health"
          title={tr('No report yet.')}
          description={tr('Run the offline report to scan this Vault for missing, weak, reused, or expired passwords.')}
        />
      );
    }
    const metrics = [
      ['Scanned', healthReport.scanned],
      ['Weak', healthReport.weak],
      ['Reused', healthReport.reused],
      ['Missing', healthReport.missing],
      ['Expired', healthReport.expired],
    ];
    return (
      <Stack gap="md">
        <SimpleGrid id="health-summary" cols={{ base: 2, sm: 5 }} spacing="sm">
          {metrics.map(([label, value]) => (
            <Paper key={label} withBorder radius="md" p="sm" className="health-metric">
              <Text
                fw={700}
                fz={22}
                lh={1.1}
                c={label === 'Scanned' ? undefined : value > 0 ? 'orange' : 'dimmed'}
              >
                {String(value || 0)}
              </Text>
              <Text size="xs" c="dimmed">{tr(label)}</Text>
            </Paper>
          ))}
        </SimpleGrid>
        <Stack id="health-issues" gap="xs">
          {!healthReport.issues?.length ? (
            <Alert color="green" variant="light" radius="md">
              {tr('No offline health issues found.')}
            </Alert>
          ) : healthReport.issues.map((item) => (
            <Paper key={`${item.id || item.title}-${item.group || ''}`} withBorder radius="md" p="sm" className="data-row">
              <Group justify="space-between" wrap="nowrap" gap="md">
                <Box style={{ minWidth: 0 }}>
                  <Text fw={600} size="sm">{item.title || tr('untitled')}</Text>
                  <Text size="xs" c="dimmed" mt={2}>
                    {[item.username, item.group, ...(item.reasons || []).map((reason) => tr(reason))].filter(Boolean).join(' · ')}
                  </Text>
                </Box>
                <Group gap={4} wrap="nowrap">
                  {(item.kinds || []).map((kind) => (
                    <Badge key={kind} size="xs" variant="light" color="orange">
                      {tr(kind)}
                    </Badge>
                  ))}
                </Group>
              </Group>
            </Paper>
          ))}
        </Stack>
      </Stack>
    );
  }

  const syncEnabled = Boolean(connectionSyncStatus?.enabled);
  const syncStatusNote = connectionSyncNote(connectionSyncStatus);
  const showSyncStatus = !connectionSyncStatus
    || connectionSyncStatus.enabled
    || !connectionSyncStatus.configured
    || connectionSyncStatus.hasProfile
    || Boolean(connectionSyncStatus.error);
  const rememberedStatus = !supportsFileHandles
    ? tr('Not supported by this browser')
    : rememberedKeyFileError
      ? tr('Could not load the remembered key file')
      : rememberedKeyFile
        ? tr('{name} · remembered', { name: rememberedKeyFile.name })
        : tr('Not selected');
  const generatedStatus = generatedKeyFile
    ? tr('Ready to add: {name}', { name: generatedKeyFile.name })
    : tr('Add or replace');
  const logoUrl = typeof chrome !== 'undefined' && chrome.runtime?.getURL
    ? chrome.runtime.getURL('icons/128.png')
    : '/icons/128.png';

  return (
    <Box component="main" className="options-page">
      <Container size={1060} px={24} py={32} className="options-container">
        <div className="settings-shell">
          <Paper component="aside" withBorder radius="xl" shadow="sm" className="settings-sidebar">
            <div className="sidebar-brand">
              <img src={logoUrl} alt="" aria-hidden="true" className="sidebar-logo" />
              <Box>
                <Title order={2} fz={22} fw={700}>PassDav</Title>
                <Text size="xs" c="dimmed">{tr('Settings')}</Text>
              </Box>
            </div>
            <nav
              className="settings-nav"
              role="tablist"
              aria-orientation="vertical"
              aria-label={tr('PassDav settings sections')}
            >
              {TABS.map((tab) => (
                <button
                  key={tab.value}
                  ref={(element) => { tabRefs.current[tab.value] = element; }}
                  id={`tab-${tab.value}`}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.value}
                  aria-controls={`panel-${tab.value}`}
                  tabIndex={activeTab === tab.value ? 0 : -1}
                  className={`settings-nav-item${activeTab === tab.value ? ' is-active' : ''}`}
                  onClick={() => selectTab(tab.value)}
                  onKeyDown={(event) => handleTabKeyDown(event, tab.value)}
                >
                  <span className="settings-nav-icon"><TabIcon name={tab.value} /></span>
                  <span>{tr(tab.label)}</span>
                </button>
              ))}
            </nav>
            <div className="sidebar-footer">
              <Text size="xs" c="dimmed" fw={600}>{tr('Language')}</Text>
              <NativeSelect
                id="language"
                aria-label={tr('Language')}
                title={tr('Language')}
                data={[
                  { value: 'zh-CN', label: '中文' },
                  { value: 'en', label: 'English' },
                ]}
                value={language}
                onChange={changeLanguage}
                disabled={languageBusy || !configLoaded}
                size="xs"
                className="language-select"
              />
            </div>
          </Paper>

          <div className="settings-content">
            <Paper withBorder radius="xl" shadow="sm" className="settings-panel">
        <div id="panel-settings" role="tabpanel" aria-labelledby="tab-settings" hidden={activeTab !== 'settings'}>
          <form
            id="connection-form"
            className="settings-stack"
            noValidate
            onSubmit={(event) => {
              event.preventDefault();
              void saveSettings('connection');
            }}
          >
            <SettingsCard
              title={tr('WebDAV connection')}
              footer={(
                <Button
                  id="save-config"
                  type="submit"
                  size="sm"
                  disabled={busy.connection || !configLoaded}
                >
                  {tr('Save connection')}
                </Button>
              )}
            >
              <Stack gap="md">
                <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                  <TextInput
                    id="url"
                    label={tr('WebDAV URL')}
                    description={tr('Example: https://dav.example.com')}
                    placeholder="https://dav.example.com"
                    type="url"
                    value={form.url}
                    onChange={(event) => updateForm('url', event.currentTarget.value)}
                    disabled={!configLoaded}
                    size="sm"
                    autoComplete="off"
                    styles={ALIGNED_FIELD_STYLES}
                  />
                  <TextInput
                    id="kdbxPath"
                    label={tr('Vault path')}
                    description={tr('Example: passwords/vault.kdbx')}
                    placeholder="vault.kdbx"
                    value={form.kdbxPath}
                    onChange={(event) => updateForm('kdbxPath', event.currentTarget.value)}
                    disabled={!configLoaded}
                    size="sm"
                    autoComplete="off"
                    styles={ALIGNED_FIELD_STYLES}
                  />
                  <TextInput
                    id="wd-user"
                    label={tr('WebDAV user')}
                    value={form.webdavUser}
                    onChange={(event) => updateForm('webdavUser', event.currentTarget.value)}
                    disabled={!configLoaded}
                    size="sm"
                    autoComplete="off"
                    styles={ALIGNED_FIELD_STYLES}
                  />
                  <PasswordInput
                    id="wd-pass"
                    label={tr('WebDAV password')}
                    description={tr('Enter it when changing credentials; blank keeps the saved password.')}
                    value={wdPass}
                    onChange={(event) => setWdPass(event.currentTarget.value)}
                    disabled={!configLoaded}
                    size="sm"
                    autoComplete="off"
                    visibilityToggleButtonProps={{ 'aria-label': tr('Show password') }}
                    styles={ALIGNED_FIELD_STYLES}
                  />
                </SimpleGrid>

                <div>
                  <NativeSelect
                    id="credentialStorage"
                    label={tr('Save WebDAV credentials')}
                    data={[
                      { value: 'local', label: tr('Persist (encrypted after unlock)') },
                      { value: 'session', label: tr('This browser session') },
                    ]}
                    value={form.credentialStorage}
                    onChange={(event) => updateForm('credentialStorage', event.currentTarget.value)}
                    disabled={!configLoaded}
                    size="sm"
                    w="100%"
                  />
                  <Text size="xs" c="dimmed" mt={6}>
                    {tr('Persistent credentials are encrypted with the Vault master password after the first successful unlock. Session credentials are cleared when Chrome exits or the extension reloads.')}
                  </Text>
                </div>
              </Stack>
            </SettingsCard>

            <section className={`settings-card sync-card${showSyncStatus ? '' : ' sync-card-compact'}`}>
              <div className="settings-card-header sync-card-header">
                <div className="settings-card-heading">
                  <div className="sync-card-title-row">
                    <Group gap="xs" align="center">
                      <Title order={3} fz={15} fw={650} lh={1.3}>{tr('Chrome Sync')}</Title>
                      <Badge
                        id="connection-sync-badge"
                        size="xs"
                        variant="light"
                        color={syncEnabled ? 'green' : 'gray'}
                      >
                        {tr(syncEnabled ? 'On' : 'Off')}
                      </Badge>
                    </Group>
                    {syncEnabled ? (
                      <Button
                        id="disable-connection-sync"
                        type="button"
                        variant="default"
                        size="xs"
                        ml="auto"
                        disabled={busy.sync}
                        onClick={() => void disableConnectionSync()}
                      >
                        {tr('Turn off')}
                      </Button>
                    ) : (
                      <Button
                        id="enable-connection-sync"
                        type="button"
                        size="xs"
                        ml="auto"
                        disabled={busy.sync || !configLoaded || !connectionSyncStatus?.configured}
                        onClick={() => void enableConnectionSync()}
                      >
                        {tr('Enable Chrome Sync')}
                      </Button>
                    )}
                  </div>
                  <Text size="xs" c="dimmed" mt={4}>
                    {tr('Syncs your WebDAV connection details through Chrome Sync. The profile is encrypted locally with your Vault master password; the master password and local key file never leave this device.')}
                  </Text>
                </div>
              </div>
              {showSyncStatus && (
                <div className="settings-card-body sync-card-body">
                  <Text
                    id="connection-sync-status"
                    size="xs"
                    c={connectionSyncStatus?.error ? 'orange' : 'dimmed'}
                    className="sync-status"
                  >
                    {syncStatusNote}
                  </Text>
                </div>
              )}
            </section>
          </form>
        </div>

        <div id="panel-security" role="tabpanel" aria-labelledby="tab-security" hidden={activeTab !== 'security'}>
          <div className="settings-stack">
            <SettingsCard
              title={tr('Auto lock')}
            >
              <Group align="flex-end" gap="sm" wrap="wrap">
                <NumberInput
                  id="idleTimeoutSec"
                  label={tr('Idle lock timeout')}
                  description={tr('Minimum 60 seconds')}
                  value={form.idleTimeoutSec}
                  onChange={(value) => setForm((current) => ({ ...current, idleTimeoutSec: value }))}
                  min={60}
                  step={60}
                  hideControls
                  disabled={!configLoaded}
                  size="sm"
                  w={240}
                />
                <Button
                  id="save-security"
                  type="button"
                  size="sm"
                  aria-label={tr('Save lock settings')}
                  disabled={busy.unlock || !configLoaded}
                  onClick={() => void saveSettings('unlock')}
                >
                  {tr('Save auto lock')}
                </Button>
              </Group>
            </SettingsCard>

            <SettingsCard
              title={tr('Unlock key file')}
            >
              <Stack gap="lg">
                <Box className="security-option">
                  <Group justify="space-between" align="flex-start" gap="sm" wrap="wrap">
                    <Box style={{ minWidth: 0 }}>
                      <Group gap={8} align="center">
                        <Text fw={600} size="sm">{tr('On this device')}</Text>
                        <Badge size="xs" variant="light" color="green">{tr('Preferred')}</Badge>
                      </Group>
                      <Text
                        id="unlock-keyfile-status"
                        size="xs"
                        c="dimmed"
                        mt={4}
                        title={rememberedKeyFile?.name || tr('No local key file')}
                        style={{ minWidth: 0 }}
                      >
                        {rememberedStatus}
                      </Text>
                    </Box>
                    <Group gap={6} wrap="nowrap">
                      {rememberedKeyFile && (
                        <Button
                          id="clear-unlock-keyfile"
                          type="button"
                          size="xs"
                          variant="subtle"
                          color="gray"
                          onClick={() => void clearRememberedUnlockKeyFile()}
                        >
                          {tr('Clear')}
                        </Button>
                      )}
                      <Button
                        id="choose-unlock-keyfile"
                        ref={chooseUnlockKeyFileRef}
                        type="button"
                        size="xs"
                        variant="default"
                        disabled={!supportsFileHandles || busy['remembered-keyfile']}
                        aria-describedby="unlock-keyfile-hint"
                        onClick={() => void chooseRememberedUnlockKeyFile()}
                      >
                        {tr(rememberedKeyFile ? 'Replace and save…' : 'Choose and save…')}
                      </Button>
                    </Group>
                  </Group>
                  <Text id="unlock-keyfile-hint" size="xs" c="dimmed" mt={8}>
                    {tr('Choosing a file immediately saves access to it in this browser for future unlocks.')}
                  </Text>
                </Box>

                <Box className="security-option">
                  <Group align="flex-end" gap="sm" wrap="wrap">
                    <TextInput
                      id="keyfilePath"
                      label={`${tr('Key file path on WebDAV')} ${tr('(optional)')}`}
                      placeholder="passwords/vault.keyx"
                      value={form.keyfilePath}
                      onChange={(event) => updateForm('keyfilePath', event.currentTarget.value)}
                      disabled={!configLoaded}
                      size="sm"
                      style={{ flex: '1 1 260px' }}
                      aria-describedby="cloud-keyfile-hint"
                    />
                    <Button
                      id="save-keyfile"
                      type="button"
                      size="sm"
                      variant="default"
                      disabled={busy.keyfile || !configLoaded}
                      onClick={() => void saveSettings('keyfile')}
                    >
                      {tr('Save path')}
                    </Button>
                  </Group>
                  <Text id="cloud-keyfile-hint" size="xs" c="dimmed" mt={8}>
                    {tr('Enter the path of a file already on WebDAV.')}
                  </Text>
                </Box>
              </Stack>
            </SettingsCard>

            <details id="security-advanced" className="settings-card settings-advanced">
              <summary className="settings-card-header settings-advanced-summary">
                <span className="settings-card-heading">
                  <span className="settings-card-title">{tr('Master password and local key file')}</span>
                  <span className="settings-card-description">{tr('Change the master password, add or replace the local key file, or both.')}</span>
                </span>
                <span className="settings-advanced-chevron" aria-hidden="true">
                  <svg viewBox="0 0 16 16"><path d="m4 6 4 4 4-4" /></svg>
                </span>
              </summary>
              <div className="settings-card-body">
              <Stack gap="lg">
                <PasswordInput
                  id="current-kdbx-pass"
                  label={tr('Current master password')}
                  value={currentPassword}
                  onChange={(event) => setCurrentPassword(event.currentTarget.value)}
                  autoComplete="current-password"
                  disabled={!configLoaded}
                  size="sm"
                />

                <Box>
                  <Text fw={650} size="sm" mb={10}>{tr('Master password')}</Text>
                  <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                    <PasswordInput
                      id="changed-kdbx-pass"
                      label={tr('New master password')}
                      value={newPassword}
                      onChange={(event) => setNewPassword(event.currentTarget.value)}
                      autoComplete="new-password"
                      disabled={!configLoaded}
                      size="sm"
                    />
                    <PasswordInput
                      id="confirm-changed-kdbx-pass"
                      label={tr('Confirm new master password')}
                      value={confirmPassword}
                      onChange={(event) => setConfirmPassword(event.currentTarget.value)}
                      autoComplete="new-password"
                      disabled={!configLoaded}
                      size="sm"
                    />
                  </SimpleGrid>
                  <Text size="xs" c="dimmed" mt={8}>
                    {tr('Leave both fields blank to keep the current master password.')}
                  </Text>
                </Box>

                <Divider color="#e6eee9" />

                <Box>
                  <Text fw={650} size="sm" mb={10}>{tr('Key file')}</Text>
                  <div className="keyfile-option">
                    <Box style={{ minWidth: 0 }}>
                      <Text fw={600} size="sm">{tr('New local key file')}</Text>
                      <Text
                        id="generated-keyfile-status"
                        size="xs"
                        c="dimmed"
                        title={tr('Choose or generate a key file to add or replace the Vault key file.')}
                      >
                        {generatedStatus}
                      </Text>
                    </Box>
                    <Group gap={6} wrap="wrap" justify="flex-end">
                      {generatedKeyFile && (
                        <Button
                          id="discard-generated-keyfile"
                          type="button"
                          size="xs"
                          variant="subtle"
                          color="gray"
                          onClick={discardGeneratedKeyFile}
                        >
                          {tr('Discard')}
                        </Button>
                      )}
                      <input
                        id="new-keyfile-input"
                        ref={newKeyFileInputRef}
                        type="file"
                        accept=".keyx,.key,application/octet-stream,application/xml,text/xml"
                        style={{ display: 'none' }}
                        onChange={onNewKeyFileInputChange}
                      />
                      <Button
                        id="choose-new-keyfile"
                        type="button"
                        size="xs"
                        variant="default"
                        disabled={busy['generate-keyfile']}
                        onClick={chooseNewKeyFile}
                      >
                        {tr('Choose file…')}
                      </Button>
                      <Button
                        id="generate-keyfile"
                        type="button"
                        size="xs"
                        variant="default"
                        disabled={busy['generate-keyfile']}
                        onClick={() => void generateAndDownloadKeyFile()}
                      >
                        {tr(generatedKeyFile?.source === 'generated' ? 'Generate again' : 'Generate .keyx')}
                      </Button>
                    </Group>
                  </div>
                  <Text size="xs" c="dimmed" mt={8}>
                    {tr('The selected or generated key file stays on this page until you apply changes. Keep a separate backup; the Vault will need it after it is added.')}
                  </Text>
                </Box>

                <details className="settings-details">
                  <summary>{tr('Technical details')}</summary>
                  <Text size="xs" c="dimmed" mt={8}>
                    {tr('PassDav verifies the current password, confirms the newly encrypted KDBX can be reopened, saves the old encrypted file under Backups, and uses the WebDAV ETag to prevent overwriting a newer remote version.')}
                  </Text>
                  <Text size="xs" c="dimmed" mt={6}>
                    {tr('The selected or generated key file is kept only in this page until saving. PassDav never uploads or stores the key file itself. Keep a separate backup: the Vault cannot be opened without it after it is added.')}
                  </Text>
                </details>
              </Stack>
              </div>
              <div className="settings-card-footer">
                <Text size="xs" c="dimmed" className="settings-footer-note">
                  {tr('A successful change locks PassDav and clears Quick Unlock.')}
                </Text>
                <Button
                  id="apply-protection"
                  type="button"
                  size="sm"
                  disabled={busy['apply-protection'] || !configLoaded}
                  onClick={() => void applyProtection()}
                >
                  {tr('Apply changes')}
                </Button>
              </div>
            </details>
          </div>
        </div>

        <div id="panel-create" role="tabpanel" aria-labelledby="tab-create" hidden={activeTab !== 'create'}>
          <SettingsCard
            title={tr('Create a new database')}
            description={tr('Creates only when the remote file does not exist')}
            footer={(
              <Button
                id="create-vault"
                type="button"
                size="sm"
                disabled={busy['create-vault'] || !configLoaded}
                onClick={() => void createVault()}
              >
                {tr('Create database')}
              </Button>
            )}
          >
            <Stack gap="md">
              <TextInput
                id="database-name"
                label={tr('Database name')}
                description={tr('Display name inside KeePass; this is not the password or the Vault filename.')}
                placeholder={tr('My Vault')}
                maxLength={128}
                value={databaseName}
                onChange={(event) => setDatabaseName(event.currentTarget.value)}
                disabled={!configLoaded}
                size="sm"
              />
              <SimpleGrid cols={{ base: 1, sm: 2 }} spacing="md">
                <PasswordInput
                  id="new-kdbx-pass"
                  label={tr('New master password')}
                  value={newVaultPassword}
                  onChange={(event) => setNewVaultPassword(event.currentTarget.value)}
                  autoComplete="new-password"
                  disabled={!configLoaded}
                  size="sm"
                />
                <PasswordInput
                  id="confirm-kdbx-pass"
                  label={tr('Confirm master password')}
                  value={confirmVaultPassword}
                  onChange={(event) => setConfirmVaultPassword(event.currentTarget.value)}
                  autoComplete="new-password"
                  disabled={!configLoaded}
                  size="sm"
                />
              </SimpleGrid>
              <Alert color="yellow" variant="light" radius="md" className="settings-alert">
                {tr('Use a unique password. PassDav does not save it and cannot recover it. Keyfile-based database creation is not supported yet.')}
              </Alert>
              <details className="settings-details">
                <summary>{tr('Technical details')}</summary>
                <Text size="xs" c="dimmed" mt={8}>
                  {tr('PassDav saves the details under Cloud connection before creating the database. It will never overwrite an existing file. New databases use KDBX 4 with Argon2id (64 MB, 3 rounds, parallelism 2).')}
                </Text>
              </details>
            </Stack>
          </SettingsCard>
        </div>

        <div id="panel-recycle" role="tabpanel" aria-labelledby="tab-recycle" hidden={activeTab !== 'recycle'}>
          <SettingsCard
            title={tr('Recycle bin')}
            description={tr('Deleting an entry moves it here. Unlock PassDav before viewing or restoring deleted entries.')}
          >
            <div id="recycle-list">{renderRecycleBin()}</div>
          </SettingsCard>
        </div>

        <div id="panel-backups" role="tabpanel" aria-labelledby="tab-backups" hidden={activeTab !== 'backups'}>
          <SettingsCard
            title={tr('Encrypted backups')}
            description={tr('Five recent local snapshots from before a write')}
          >
            <Stack gap="md">
              <div id="backup-list">{renderBackups()}</div>
              <details className="settings-details">
                <summary>{tr('Technical details')}</summary>
                <Text size="xs" c="dimmed" mt={8}>
                  {tr('Backups are complete encrypted KDBX files stored locally in this browser profile. Download them at any time, or restore one with an ETag-protected WebDAV write.')}
                </Text>
              </details>
            </Stack>
          </SettingsCard>
        </div>

        <div id="panel-health" role="tabpanel" aria-labelledby="tab-health" hidden={activeTab !== 'health'}>
          <SettingsCard
            title={tr('Offline password health')}
            description={tr('Scans only the unlocked local Vault')}
            footer={(
              <Button
                id="run-health-report"
                type="button"
                size="sm"
                loading={busy.health}
                disabled={busy.health || !configLoaded}
                onClick={() => void runHealthReport()}
              >
                {tr('Run offline report')}
              </Button>
            )}
          >
            <Stack gap="md">
              <Text size="xs" c="dimmed">
                {tr('Checks missing, weak, reused, and expired passwords without contacting any external service. Password values never leave the trusted service worker.')}
              </Text>
              {renderHealthReport()}
            </Stack>
          </SettingsCard>
        </div>
            </Paper>
          </div>
        </div>

      {toast && (
        <div
          id="msg"
          className={`msg msg-${toast.kind}`}
          role="status"
          aria-live="polite"
        >
          {tr(toast.text)}
        </div>
      )}
      <Modal
        opened={Boolean(confirmRequest)}
        onClose={() => closeConfirm(false)}
        title={tr('Confirm')}
        centered
        radius="lg"
      >
        <Text size="sm">{confirmRequest?.message || ''}</Text>
        <Group justify="flex-end" gap="sm" mt="lg">
          <Button variant="default" size="sm" onClick={() => closeConfirm(false)}>
            {tr('Cancel')}
          </Button>
          <Button size="sm" onClick={() => closeConfirm(true)}>
            {tr('Continue')}
          </Button>
        </Group>
      </Modal>
    </Container>
    </Box>
  );
}
