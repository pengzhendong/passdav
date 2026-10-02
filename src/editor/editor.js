import { MSG } from '../lib/messages.js';
import { calculateEditorWindowHeight, EDITOR_WINDOW_SCREEN_MARGIN } from '../lib/editor-window.js';
import { getLanguage, localizeStaticDocument, setLanguage, tr } from '../lib/i18n.js';
import { createRuntimeMessenger, STALE_WORKER_MESSAGE } from '../lib/runtime-messaging.js';

const $ = (selector) => document.querySelector(selector);
const send = createRuntimeMessenger({ staleWorkerMessage: STALE_WORKER_MESSAGE });
const searchParams = new URLSearchParams(location.search);
const entryId = searchParams.get('entryId') || '';
let editorMode = searchParams.get('mode') === 'new' ? 'new' : 'edit';
const initialUrl = searchParams.get('url') || '';
let entry = null;
let initialTotpValue = '';
let removeTotpRequested = false;
let activeTab = 'edit';
let formDirty = false;
let allowWindowClose = false;
let activeWriteRequestId = '';
let editorResizeTimer = null;
let editorResizeRunning = false;
let showingStoredPassword = false;
let passwordRevealLoading = false;
let passwordRevealGeneration = 0;
const tabScrollPositions = { edit: 0, history: 0, details: 0 };

init();
setupEditorWindowSizing();

chrome.runtime.onMessage.addListener((message) => {
  if (message?.type !== MSG.VAULT_WRITE_STATUS
      || message.state !== 'accepted'
      || message.requestId !== activeWriteRequestId) return;
  formDirty = false;
  allowWindowClose = true;
  showStatus(editorMode === 'clone'
    ? 'Cloned entry added. Syncing in background…'
    : 'Entry added. Syncing in background…');
  setTimeout(closeWindow, 120);
});

function isCreatingEntry() {
  return editorMode === 'new' || editorMode === 'clone';
}

function setupEditorWindowSizing() {
  scheduleEditorWindowResize();
  window.addEventListener('load', scheduleEditorWindowResize, { once: true });
  if (window.ResizeObserver) {
    const observer = new ResizeObserver(scheduleEditorWindowResize);
    observer.observe(document.querySelector('main'));
  }
}

function scheduleEditorWindowResize() {
  if (editorResizeTimer) clearTimeout(editorResizeTimer);
  editorResizeTimer = setTimeout(() => {
    editorResizeTimer = null;
    void resizeEditorWindowToContent();
  }, 40);
}

async function resizeEditorWindowToContent() {
  if (editorResizeRunning) {
    scheduleEditorWindowResize();
    return;
  }
  editorResizeRunning = true;
  try {
    const current = await chrome.windows.getCurrent();
    if (current?.type !== 'popup' || !Number.isInteger(current.id)) return;
    const headerHeight = document.querySelector('.editor-header')?.offsetHeight || 0;
    const mainHeight = document.querySelector('main')?.scrollHeight || 0;
    const frameHeight = Math.max(0, window.outerHeight - window.innerHeight);
    const availableHeight = Number.isFinite(screen.availHeight) ? screen.availHeight : current.height;
    const height = calculateEditorWindowHeight({
      contentHeight: headerHeight + mainHeight + 2,
      frameHeight,
      availableHeight,
    });
    if (Math.abs(Number(current.height) - height) < 4) return;

    const update = { height };
    const availableTop = Number.isFinite(screen.availTop) ? screen.availTop : 0;
    const availableBottom = availableTop + availableHeight - EDITOR_WINDOW_SCREEN_MARGIN / 2;
    if (Number.isFinite(current.top) && current.top + height > availableBottom) {
      update.top = Math.max(availableTop, Math.round(availableBottom - height));
    }
    await chrome.windows.update(current.id, update);
  } catch {
    // A normal browser tab fallback must never resize its containing window.
  } finally {
    editorResizeRunning = false;
  }
}

async function init() {
  const languageResult = await send(MSG.GET_LANGUAGE);
  setLanguage(languageResult?.data?.language);
  localizeStaticDocument();
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    tab.addEventListener('click', () => activateEditorTab(tab.dataset.tab));
    tab.addEventListener('keydown', onTabKeydown);
  }
  $('#entry-form').addEventListener('submit', saveEntry);
  $('#entry-form').addEventListener('input', markFormDirty);
  $('#entry-form').addEventListener('change', markFormDirty);
  $('#cancel').addEventListener('click', requestClose);
  $('#delete-entry').addEventListener('click', deleteEntry);
  $('#clone-entry').addEventListener('click', beginClone);
  $('#attribute-add').addEventListener('click', addAttribute);
  $('#attachment-add').addEventListener('click', () => $('#attachment-file').click());
  $('#attachment-file').addEventListener('change', addAttachments);
  $('#password-reveal').addEventListener('click', toggleNewPasswordVisibility);
  $('#current-password-toggle').addEventListener('click', toggleStoredPassword);
  $('#entry-password').addEventListener('input', () => updatePasswordPresentation());
  $('#totp-reveal').addEventListener('click', toggleTotpVisibility);
  $('#totp-clear').addEventListener('click', clearTotpInput);
  $('#entry-totp').addEventListener('input', onTotpInput);
  document.addEventListener('visibilitychange', hideStoredPasswordWhenHidden);
  window.addEventListener('beforeunload', warnBeforeUnsavedClose);

  if (editorMode === 'new') {
    const result = await send(MSG.GET_ENTRY_CREATE_DATA);
    if (!result?.ok) {
      showStatus(result?.error || 'Unable to prepare a new entry.', 'error');
      disableEditor();
      return;
    }
    entry = {
      id: '',
      title: suggestedTitle(initialUrl),
      username: '',
      url: initialUrl,
      additionalUrls: [],
      notes: '',
      groupId: result.data?.groups?.[0]?.id || '',
      hasPassword: false,
      hasTotp: false,
      totpValue: '',
    };
    $('#tab-edit').textContent = tr('New entry');
    $('#tab-history').hidden = true;
    $('#tab-details').hidden = true;
    $('#delete-entry').hidden = true;
    $('#clone-entry').hidden = true;
    $('#attachment-editor').hidden = true;
    renderEntry(entry, result.data?.groups || [], [], null, []);
    formDirty = true;
    $('#entry-title').focus();
    return;
  }

  if (!entryId) {
    showStatus('No entry was selected.', 'error');
    disableEditor();
    return;
  }

  const result = await send(MSG.GET_ENTRY_EDITOR_DATA, { entryId });
  if (!result?.ok) {
    showStatus(result?.error || 'Unable to load the entry.', 'error');
    disableEditor();
    return;
  }
  entry = result.data?.entry;
  if (!entry) {
    showStatus('Entry not found. The Vault may have been locked.', 'error');
    disableEditor();
    return;
  }
  renderEntry(
    entry,
    result.data?.groups || [],
    result.data?.attributes || [],
    result.data?.metadata || null,
    result.data?.history || [],
  );
}

function suggestedTitle(url) {
  try {
    return new URL(url).hostname.replace(/^www\./i, '');
  } catch {
    return '';
  }
}

function activateEditorTab(name, { focus = false } = {}) {
  if (!['edit', 'history', 'details'].includes(name)) return;
  if (isCreatingEntry() && name !== 'edit') return;
  if (name !== 'edit') hideStoredPassword();
  tabScrollPositions[activeTab] = window.scrollY;
  activeTab = name;
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    const selected = tab.dataset.tab === name;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    if (selected && focus) tab.focus();
  }
  $('#panel-edit').hidden = name !== 'edit';
  $('#panel-history').hidden = name !== 'history';
  $('#panel-details').hidden = name !== 'details';
  requestAnimationFrame(() => window.scrollTo(0, tabScrollPositions[name]));
}

function onTabKeydown(event) {
  const tabs = [...document.querySelectorAll('[role="tab"]')].filter((tab) => !tab.hidden);
  const current = tabs.indexOf(event.currentTarget);
  let next = null;
  if (event.key === 'ArrowRight') next = (current + 1) % tabs.length;
  if (event.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length;
  if (event.key === 'Home') next = 0;
  if (event.key === 'End') next = tabs.length - 1;
  if (next === null) return;
  event.preventDefault();
  activateEditorTab(tabs[next].dataset.tab, { focus: true });
}

function renderEntry(value, groups, attributes, metadata, history) {
  const title = value.title || tr('untitled');
  document.title = editorMode === 'new' ? tr('PassDav — New entry') : tr('editTitle', { title });
  $('#entry-title').value = value.title || '';
  $('#entry-username').value = value.username || '';
  $('#entry-password').value = '';
  updatePasswordPresentation(value);
  $('#entry-url').value = value.url || '';
  $('#entry-notes').value = value.notes || '';

  const groupSelect = $('#entry-group');
  groupSelect.innerHTML = '';
  for (const group of groups) {
    const option = document.createElement('option');
    option.value = group.id;
    option.textContent = group.path || group.name;
    groupSelect.appendChild(option);
  }
  groupSelect.value = value.groupId || groups[0]?.id || '';
  groupSelect.disabled = groups.length === 0;

  configureTotp(value.hasTotp === true, value.totpValue || '');
  renderAttributes(attributes);
  renderMetadata(metadata);
  renderHistory(history || []);
  renderAttachments(metadata?.attachments || []);
  $('#entry-title').focus();
}

function updatePasswordPresentation(value = entry) {
  const input = $('#entry-password');
  const reveal = $('#password-reveal');
  const currentToggle = $('#current-password-toggle');
  if (editorMode === 'new') {
    input.placeholder = tr('Enter or paste a password');
    $('#entry-password-label').textContent = tr('Password');
    $('#entry-password-help').textContent = tr(
      'The password is sent only to the trusted extension service worker for KDBX encryption.',
    );
    reveal.title = tr(input.type === 'text' ? 'Hide new password' : 'Show new password');
    reveal.setAttribute('aria-label', reveal.title);
    reveal.hidden = false;
    currentToggle.hidden = true;
    return;
  }
  const hasPassword = value?.hasPassword === true;
  input.placeholder = editorMode === 'clone'
    ? tr(hasPassword ? 'Leave blank to copy the original password' : 'Enter a password, or leave blank')
    : tr(hasPassword ? 'Leave blank to keep the current password' : 'Enter a password, or leave blank');
  $('#entry-password-label').textContent = tr(showingStoredPassword ? 'Current password' : 'New password');
  $('#entry-password-help').textContent = tr(showingStoredPassword
    ? 'Read-only preview. Hide it before entering a new password.'
    : !hasPassword
      ? 'This entry has no password. Enter one to add it.'
      : editorMode === 'clone'
        ? 'Leave blank to copy the original password'
        : 'Leave blank to keep the current password');
  reveal.hidden = showingStoredPassword;
  reveal.title = tr(input.type === 'text' ? 'Hide new password' : 'Show new password');
  reveal.setAttribute('aria-label', reveal.title);
  currentToggle.hidden = !hasPassword;
  currentToggle.disabled = passwordRevealLoading || (!showingStoredPassword && Boolean(input.value));
  currentToggle.textContent = tr(showingStoredPassword ? 'Hide current password' : 'View current password');
}

function beginClone() {
  if (editorMode !== 'edit' || !entry?.id) return;
  hideStoredPassword();
  editorMode = 'clone';
  activateEditorTab('edit');
  $('#tab-edit').textContent = tr('Clone entry');
  $('#tab-history').hidden = true;
  $('#tab-details').hidden = true;
  $('#delete-entry').hidden = true;
  $('#clone-entry').hidden = true;
  $('#attachment-editor').hidden = true;
  $('#save').textContent = tr('Create clone');
  document.title = tr('PassDav — Clone entry');
  updatePasswordPresentation();
  formDirty = true;
  $('#entry-title').focus();
  $('#entry-title').select();
  scheduleEditorWindowResize();
}

function renderAttachments(attachments) {
  const list = $('#attachment-list');
  list.replaceChildren();
  for (const attachment of attachments) {
    const row = document.createElement('div');
    row.className = 'attachment-row';
    const main = document.createElement('div');
    const name = document.createElement('span');
    name.className = 'attachment-name';
    name.textContent = attachment.name || tr('(unnamed)');
    const size = document.createElement('span');
    size.className = 'attachment-size';
    size.textContent = Number.isFinite(attachment.size) ? formatBytes(attachment.size) : tr('Unknown size');
    main.append(name, size);
    const download = document.createElement('button');
    download.type = 'button';
    download.className = 'attachment-action';
    download.textContent = tr('Download');
    download.addEventListener('click', () => downloadAttachment(attachment.name, download));
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'attachment-action remove';
    remove.textContent = tr('Remove');
    remove.addEventListener('click', () => removeAttachment(attachment.name, remove));
    row.append(main, download, remove);
    list.appendChild(row);
  }
  $('#attachment-count').textContent = String(attachments.length);
}

async function addAttachments() {
  const input = $('#attachment-file');
  const files = [...input.files];
  input.value = '';
  if (!files.length) return;
  if (files.length > 10) {
    showPanelStatus($('#attachment-status'), 'Select no more than 10 files at once.', 'error');
    return;
  }
  const total = files.reduce((sum, file) => sum + file.size, 0);
  if (files.some((file) => file.size > 5 * 1024 * 1024) || total > 10 * 1024 * 1024) {
    showPanelStatus($('#attachment-status'), 'Maximum 5 MB per file and 10 MB per upload.', 'error');
    return;
  }
  const restoreControls = lockEditorControls();
  showPanelStatus($('#attachment-status'), 'Encrypting and syncing attachments…');
  try {
    const attachments = await Promise.all(files.map(async (file) => ({
      name: file.name,
      base64: arrayBufferToBase64(await file.arrayBuffer()),
    })));
    const result = await send(MSG.ADD_ENTRY_ATTACHMENTS, { entryId: entry.id, attachments });
    if (!result?.ok) throw new Error(result?.error || 'Unable to add attachments.');
    await refreshAttachmentList();
    showPanelStatus($('#attachment-status'), 'Attachments added and synced.');
  } catch (error) {
    showPanelStatus($('#attachment-status'), error?.message || String(error), 'error');
  } finally {
    restoreControls();
  }
}

async function downloadAttachment(name, button) {
  button.disabled = true;
  try {
    const result = await send(MSG.GET_ENTRY_ATTACHMENT, { entryId: entry.id, name });
    if (!result?.ok) throw new Error(result?.error || 'Unable to read attachment.');
    const bytes = base64ToUint8Array(result.data.base64);
    const url = URL.createObjectURL(new Blob([bytes]));
    const link = document.createElement('a');
    link.href = url;
    link.download = result.data.name || name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showPanelStatus($('#attachment-status'), 'Attachment downloaded.');
  } catch (error) {
    showPanelStatus($('#attachment-status'), error?.message || String(error), 'error');
  } finally {
    button.disabled = false;
  }
}

async function removeAttachment(name, button) {
  if (!confirm(tr('removeAttachment', { name }))) return;
  const restoreControls = lockEditorControls();
  showPanelStatus($('#attachment-status'), 'Removing and syncing…');
  try {
    const result = await send(MSG.REMOVE_ENTRY_ATTACHMENT, { entryId: entry.id, name });
    if (!result?.ok) throw new Error(result?.error || 'Unable to remove attachment.');
    await refreshAttachmentList();
    showPanelStatus($('#attachment-status'), 'Attachment removed and synced.');
  } catch (error) {
    showPanelStatus($('#attachment-status'), error?.message || String(error), 'error');
  } finally {
    restoreControls();
  }
}

async function refreshAttachmentList() {
  const result = await send(MSG.GET_ENTRY_EDITOR_DATA, { entryId: entry.id });
  if (!result?.ok) throw new Error(result?.error || 'Unable to refresh attachments.');
  renderAttachments(result.data?.metadata?.attachments || []);
  renderHistory(result.data?.history || []);
}

function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function base64ToUint8Array(value) {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
}

function renderHistory(history) {
  const list = $('#history-list');
  list.replaceChildren();
  if (!history.length) {
    const empty = document.createElement('p');
    empty.className = 'history-empty';
    empty.textContent = tr('No previous revisions.');
    list.appendChild(empty);
    return;
  }
  for (const revision of history) {
    const row = document.createElement('div');
    row.className = 'history-row';
    const summary = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'history-title';
    title.textContent = revision.title || tr('untitled');
    const meta = document.createElement('div');
    meta.className = 'history-meta';
    meta.textContent = [formatDate(revision.modifiedAt), revision.username, revision.url]
      .filter(Boolean).join(' · ');
    summary.append(title, meta);
    const restore = document.createElement('button');
    restore.type = 'button';
    restore.className = 'history-restore';
    restore.textContent = tr('Restore');
    restore.addEventListener('click', () => restoreHistoryRevision(revision, restore));
    row.append(summary, restore);
    list.appendChild(row);
  }
}

async function restoreHistoryRevision(revision, button) {
  const warning = tr(formDirty ? 'discardAndRestoreRevision' : 'restoreRevision', {
    date: formatDate(revision.modifiedAt),
  });
  if (!confirm(warning)) return;
  const restoreControls = lockEditorControls(document.querySelectorAll('.history-restore'));
  showPanelStatus($('#history-status'), 'Restoring and syncing…');
  const result = await send(MSG.RESTORE_ENTRY_HISTORY, {
    entryId: entry.id,
    revisionIndex: revision.index,
    modifiedAt: revision.modifiedAt || '',
  });
  if (!result?.ok) {
    showPanelStatus($('#history-status'), result?.error || 'Unable to restore the revision.', 'error');
    restoreControls();
    return;
  }
  showPanelStatus($('#history-status'), 'Revision restored and synced.');
  formDirty = false;
  allowWindowClose = true;
  setTimeout(() => location.reload(), 650);
}

function showPanelStatus(element, message, kind = 'success') {
  element.textContent = tr(message);
  element.dataset.kind = kind;
  element.hidden = false;
}

function renderMetadata(metadata) {
  const list = $('#metadata-list');
  const advancedList = $('#metadata-advanced-list');
  list.innerHTML = '';
  advancedList.innerHTML = '';
  if (!metadata) {
    renderMetadataRows(list, [['Details', 'Unavailable']]);
    return;
  }

  renderMetadataRows(list, [
    ['UUID', metadata.uuid?.hex || metadata.uuid?.base64, true],
    ['Group', metadata.group],
    ['Created', formatDate(metadata.createdAt)],
    ['Modified', formatDate(metadata.modifiedAt)],
    ['Expires', metadata.expires ? formatDate(metadata.expiresAt) : 'Never'],
    ['History', tr('revisionsCount', { count: metadata.historyCount || 0 })],
  ]);

  const advancedRows = [
    ['KDBX ID', metadata.uuid?.base64, true],
    ['Group UUID', metadata.groupUuid?.hex || metadata.groupUuid?.base64, true],
    ['Last accessed', formatDate(metadata.accessedAt)],
    ['Location changed', formatDate(metadata.locationChangedAt)],
    ['Usage count', metadata.usageCount ?? 'Unknown'],
    ['Tags', metadata.tags?.length ? metadata.tags.join(', ') : 'None'],
    ['Attachments', formatAttachments(metadata.attachments)],
    ['Standard icon', metadata.iconId ?? 'Default'],
  ];
  if (metadata.customIconUuid?.base64) {
    advancedRows.push(['Custom icon UUID', metadata.customIconUuid.hex || metadata.customIconUuid.base64, true]);
  }
  advancedRows.push(['Auto-Type', metadata.autoType?.enabled ? 'Enabled' : 'Disabled']);
  if (metadata.autoType?.defaultSequence) {
    advancedRows.push(['Auto-Type sequence', metadata.autoType.defaultSequence, true]);
  }
  if (metadata.autoType?.associations?.length) {
    advancedRows.push([
      'Auto-Type windows',
      metadata.autoType.associations
        .map((item) => `${item.window || '(any window)'} → ${item.sequence || '(default sequence)'}`)
        .join('\n'),
      true,
    ]);
  }
  advancedRows.push([
    'Password audit',
    metadata.qualityCheck === false ? 'Excluded' : metadata.qualityCheck === true ? 'Included' : 'Default',
  ]);
  if (metadata.overrideUrl) advancedRows.push(['Override URL', metadata.overrideUrl]);
  if (metadata.foregroundColor || metadata.backgroundColor) {
    advancedRows.push([
      'Entry colors',
      `Text: ${metadata.foregroundColor || 'default'} · Background: ${metadata.backgroundColor || 'default'}`,
    ]);
  }
  if (metadata.previousGroupUuid?.base64) {
    advancedRows.push([
      'Previous group UUID',
      metadata.previousGroupUuid.hex || metadata.previousGroupUuid.base64,
      true,
    ]);
  }
  if (metadata.customData?.length) {
    advancedRows.push([
      'Custom data',
      metadata.customData
        .map((item) => item.modifiedAt
          ? `${item.name} (${formatDate(item.modifiedAt)})`
          : item.name)
        .join('\n'),
    ]);
  }
  renderMetadataRows(advancedList, advancedRows);
}

function renderMetadataRows(list, rows) {
  for (const [label, value, code = false] of rows) appendMetadataRow(list, label, value, code);
}

function appendMetadataRow(list, label, rawValue, code = false) {
  const term = document.createElement('dt');
  term.textContent = tr(label);
  const description = document.createElement('dd');
  const value = rawValue === null || rawValue === undefined || rawValue === '' ? 'Unknown' : String(rawValue);
  if (value === 'Unknown' || value === 'None') description.classList.add('metadata-empty');
  if (code === true) {
    const element = document.createElement('code');
    element.textContent = translateMetadataValue(value);
    description.appendChild(element);
  } else {
    description.textContent = translateMetadataValue(value);
  }
  list.append(term, description);
}

function translateMetadataValue(value) {
  return ['Unknown', 'None', 'Never', 'Enabled', 'Disabled', 'Included', 'Excluded', 'Default', 'Unavailable']
    .includes(value) ? tr(value) : value;
}

function formatDate(value) {
  if (!value) return 'Unknown';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return 'Unknown';
  return date.toLocaleString(getLanguage(), { dateStyle: 'medium', timeStyle: 'medium' });
}

function formatAttachments(attachments) {
  if (!attachments?.length) return 'None';
  return attachments.map((attachment) => {
    const size = Number.isFinite(attachment.size) ? ` (${formatBytes(attachment.size)})` : '';
    return `${attachment.name || '(unnamed)'}${size}`;
  }).join('\n');
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}

function configureTotp(hasTotp, totpValue) {
  initialTotpValue = totpValue;
  removeTotpRequested = false;
  $('#entry-totp').value = totpValue;
  $('#entry-totp').disabled = false;
  $('#totp-reveal').disabled = false;
  $('#totp-status').textContent = tr(hasTotp ? 'Configured' : 'Not configured');
  setTotpVisibility(false);
  updateTotpClearState();
}

function onTotpInput() {
  removeTotpRequested = Boolean(initialTotpValue && !$('#entry-totp').value.trim());
  updateTotpClearState();
}

function clearTotpInput() {
  const input = $('#entry-totp');
  if (!input.value) return;
  input.value = '';
  removeTotpRequested = Boolean(initialTotpValue);
  setTotpVisibility(false);
  updateTotpClearState();
  formDirty = true;
  input.focus();
}

function updateTotpClearState() {
  const hasValue = Boolean($('#entry-totp').value.trim());
  $('#totp-clear').disabled = !hasValue;
  $('#totp-status').textContent = tr(hasValue ? 'Configured' : 'Not configured');
}

function toggleNewPasswordVisibility() {
  const input = $('#entry-password');
  if (showingStoredPassword) return;
  setPasswordVisibility(input.type === 'password');
}

async function toggleStoredPassword() {
  const input = $('#entry-password');
  if (showingStoredPassword) {
    hideStoredPassword();
    input.focus();
    return;
  }
  if (input.value || editorMode === 'new' || !entry?.hasPassword) return;
  if (passwordRevealLoading || !entry?.id) return;
  const toggle = $('#current-password-toggle');
  const generation = ++passwordRevealGeneration;
  passwordRevealLoading = true;
  toggle.disabled = true;
  toggle.setAttribute('aria-busy', 'true');
  try {
    const result = await send(MSG.GET_ENTRY_PASSWORD, { entryId: entry.id });
    if (generation !== passwordRevealGeneration || document.hidden || input.value || input.disabled) return;
    if (!result?.ok) throw new Error(result?.error || 'Unable to view the current password.');
    input.value = result.data?.password || '';
    input.readOnly = true;
    showingStoredPassword = true;
    setPasswordVisibility(true);
    updatePasswordPresentation();
    input.focus();
  } catch (error) {
    showStatus(error?.message || String(error), 'error');
  } finally {
    passwordRevealLoading = false;
    toggle.disabled = false;
    toggle.removeAttribute('aria-busy');
    updatePasswordPresentation();
  }
}

function setPasswordVisibility(visible) {
  const input = $('#entry-password');
  const reveal = $('#password-reveal');
  input.type = visible ? 'text' : 'password';
  reveal.title = tr(visible ? 'Hide new password' : 'Show new password');
  reveal.setAttribute('aria-label', reveal.title);
}

function hideStoredPassword() {
  passwordRevealGeneration += 1;
  if (!showingStoredPassword) return;
  const input = $('#entry-password');
  input.value = '';
  input.readOnly = false;
  showingStoredPassword = false;
  input.type = 'password';
  updatePasswordPresentation();
}

function hideStoredPasswordWhenHidden() {
  if (document.hidden) hideStoredPassword();
}

function toggleTotpVisibility() {
  setTotpVisibility($('#entry-totp').type === 'password');
}

function setTotpVisibility(visible) {
  const input = $('#entry-totp');
  const reveal = $('#totp-reveal');
  input.type = visible ? 'text' : 'password';
  reveal.title = tr(visible ? 'Hide TOTP configuration' : 'Show TOTP configuration');
  reveal.setAttribute('aria-label', reveal.title);
}

function renderAttributes(attributes) {
  const list = $('#attribute-list');
  list.innerHTML = '';
  for (const attribute of attributes) list.appendChild(createAttributeRow(attribute));
  $('#attribute-editor').open = false;
  updateAttributeCount();
}

function addAttribute() {
  $('#attribute-editor').open = true;
  const row = createAttributeRow();
  $('#attribute-list').appendChild(row);
  updateAttributeCount();
  formDirty = true;
  row.querySelector('.attribute-name').focus();
}

function createAttributeRow(attribute = { name: '', value: '', protected: false }) {
  const row = document.createElement('div');
  row.className = 'attribute-row';

  const name = document.createElement('input');
  name.type = 'text';
  name.className = 'attribute-name';
  name.maxLength = 256;
  name.placeholder = tr('Name');
  name.autocomplete = 'off';
  name.value = attribute.name || '';

  const value = document.createElement('input');
  value.type = attribute.protected ? 'password' : 'text';
  value.className = 'attribute-value';
  value.maxLength = 65536;
  value.placeholder = tr('Value');
  value.autocomplete = 'off';
  value.spellcheck = false;
  value.value = attribute.value || '';

  const reveal = document.createElement('button');
  reveal.type = 'button';
  reveal.className = 'attribute-icon attribute-reveal';
  reveal.title = tr('Show protected value');
  reveal.setAttribute('aria-label', reveal.title);
  reveal.hidden = !attribute.protected;
  reveal.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.5"/></svg>';
  reveal.addEventListener('click', () => {
    const showing = value.type === 'text';
    value.type = showing ? 'password' : 'text';
    reveal.title = tr(showing ? 'Show protected value' : 'Hide protected value');
    reveal.setAttribute('aria-label', reveal.title);
  });

  const protection = document.createElement('label');
  protection.className = 'attribute-protection';
  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.className = 'attribute-protected';
  checkbox.checked = attribute.protected === true;
  const text = document.createElement('span');
  text.textContent = tr('Protected');
  protection.append(checkbox, text);
  checkbox.addEventListener('change', () => {
    value.type = checkbox.checked ? 'password' : 'text';
    reveal.hidden = !checkbox.checked;
    reveal.title = tr('Show protected value');
    reveal.setAttribute('aria-label', reveal.title);
  });

  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'attribute-icon attribute-delete';
  remove.title = tr('Delete attribute');
  remove.setAttribute('aria-label', remove.title);
  remove.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13M10 11v5m4-5v5"/></svg>';
  remove.addEventListener('click', () => {
    row.remove();
    updateAttributeCount();
    formDirty = true;
  });

  row.append(name, value, reveal, protection, remove);
  return row;
}

function updateAttributeCount() {
  $('#attribute-count').textContent = String($('#attribute-list').children.length);
}

function collectAttributes() {
  const attributes = [];
  const names = new Set();
  for (const [index, row] of [...document.querySelectorAll('.attribute-row')].entries()) {
    const name = row.querySelector('.attribute-name').value.trim();
    if (!name) throw new Error(`Attribute ${index + 1} needs a name.`);
    const normalized = name.toLowerCase();
    if (names.has(normalized)) throw new Error(`Duplicate attribute: ${name}`);
    names.add(normalized);
    attributes.push({
      name,
      value: row.querySelector('.attribute-value').value,
      protected: row.querySelector('.attribute-protected').checked,
    });
  }
  return attributes;
}

async function saveEntry(event) {
  event.preventDefault();
  if (!entry) return;
  hideStoredPassword();
  const restoreControls = lockEditorControls();
  showStatus('Encrypting and syncing…');
  try {
    const password = showingStoredPassword ? '' : $('#entry-password').value;
    const totpValue = $('#entry-totp').value.trim();
    const totpAction = removeTotpRequested
      ? 'remove'
      : totpValue && totpValue !== initialTotpValue ? 'set' : 'keep';
    const fields = {
      title: $('#entry-title').value,
      username: $('#entry-username').value,
      password,
      url: $('#entry-url').value.trim(),
      // Keep legacy KP2A_URL* values intact without exposing a confusing
      // advanced editor. New entries use only their primary URL.
      additionalUrls: editorMode === 'new' ? [] : entry.additionalUrls || [],
      notes: $('#entry-notes').value,
      groupId: $('#entry-group').value,
      attributes: collectAttributes(),
      totpValue,
    };
    activeWriteRequestId = isCreatingEntry() ? crypto.randomUUID() : '';
    let result;
    if (editorMode === 'new') {
      result = await send(MSG.CREATE_ENTRY_DETAILS, { ...fields, writeRequestId: activeWriteRequestId });
    } else if (editorMode === 'clone') {
      result = await send(MSG.CLONE_ENTRY_DETAILS, {
        ...fields,
        sourceEntryId: entry.id,
        passwordChanged: password.length > 0,
        totpAction,
        writeRequestId: activeWriteRequestId,
      });
    } else {
      result = await send(MSG.UPDATE_ENTRY_DETAILS, {
        ...fields,
        entryId: entry.id,
        passwordChanged: password.length > 0,
        totpAction,
      });
    }
    if (!result?.ok) {
      const fallback = editorMode === 'clone'
        ? 'Unable to clone the entry.'
        : editorMode === 'new' ? 'Unable to create the entry.' : 'Unable to update the entry.';
      throw new Error(result?.error || fallback);
    }
    $('#entry-password').value = '';
    $('#entry-totp').value = '';
    setTotpVisibility(false);
    showStatus(editorMode === 'clone'
      ? 'Entry cloned and synced.'
      : editorMode === 'new'
        ? 'Entry created and synced.'
        : result.data?.updated === false ? 'No changes to save.' : 'Entry updated and synced.');
    formDirty = false;
    allowWindowClose = true;
    setTimeout(closeWindow, 180);
  } catch (error) {
    activeWriteRequestId = '';
    showStatus(error?.message || String(error), 'error');
    restoreControls();
  }
}

async function deleteEntry() {
  if (isCreatingEntry() || !entry?.id) return;
  const label = entry.title || entry.username || 'this entry';
  if (!confirm(tr('moveToRecycle', { name: label }))) return;
  const restoreControls = lockEditorControls();
  showStatus('Moving to recycle bin and syncing…');
  try {
    const result = await send(MSG.DELETE_ENTRY, { entryId: entry.id });
    if (!result?.ok) throw new Error(result?.error || 'Unable to delete the entry.');
    showStatus('Entry moved to the recycle bin and synced.');
    formDirty = false;
    allowWindowClose = true;
    setTimeout(closeWindow, 650);
  } catch (error) {
    showStatus(error?.message || String(error), 'error');
    restoreControls();
  }
}

function showStatus(message, kind = 'success') {
  const status = $('#editor-status');
  status.textContent = tr(message);
  status.dataset.kind = kind;
  status.hidden = false;
}

function disableEditor() {
  for (const control of $('#entry-form').elements) control.disabled = true;
}

function lockEditorControls(extraControls = []) {
  const controls = [...new Set([...$('#entry-form').elements, ...extraControls])];
  const states = controls.map((control) => [control, control.disabled]);
  controls.forEach((control) => { control.disabled = true; });
  return () => {
    for (const [control, disabled] of states) control.disabled = disabled;
  };
}

function markFormDirty(event) {
  if (event?.target === $('#attachment-file')) return;
  formDirty = true;
}

function warnBeforeUnsavedClose(event) {
  if (!formDirty || allowWindowClose) return;
  event.preventDefault();
  event.returnValue = '';
}

function requestClose() {
  if (formDirty && !confirm('Discard unsaved changes?')) return;
  allowWindowClose = true;
  closeWindow();
}

function closeWindow() {
  try {
    chrome.tabs.getCurrent((tab) => {
      const error = chrome.runtime.lastError;
      if (!error && tab?.id !== undefined) {
        chrome.tabs.remove(tab.id, () => { void chrome.runtime.lastError; });
      } else {
        window.close();
      }
    });
  } catch {
    window.close();
  }
}
