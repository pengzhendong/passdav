import { MSG } from '../lib/messages.js';

const $ = (selector) => document.querySelector(selector);
const entryId = new URLSearchParams(location.search).get('entryId') || '';
let entry = null;
let initialTotpValue = '';
let activeTab = 'edit';
const tabScrollPositions = { edit: 0, details: 0 };

init();

async function init() {
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    tab.addEventListener('click', () => activateEditorTab(tab.dataset.tab));
    tab.addEventListener('keydown', onTabKeydown);
  }
  $('#entry-form').addEventListener('submit', saveEntry);
  $('#cancel').addEventListener('click', closeWindow);
  $('#attribute-add').addEventListener('click', addAttribute);
  $('#totp-reveal').addEventListener('click', toggleTotpVisibility);
  $('#totp-remove').addEventListener('change', () => {
    const removing = $('#totp-remove').checked;
    $('#entry-totp').disabled = removing;
    $('#totp-reveal').disabled = removing;
    $('#entry-totp').value = removing ? '' : initialTotpValue;
    if (removing) setTotpVisibility(false);
  });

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
  );
}

function activateEditorTab(name, { focus = false } = {}) {
  if (!['edit', 'details'].includes(name)) return;
  tabScrollPositions[activeTab] = window.scrollY;
  activeTab = name;
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    const selected = tab.dataset.tab === name;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    if (selected && focus) tab.focus();
  }
  $('#panel-edit').hidden = name !== 'edit';
  $('#panel-details').hidden = name !== 'details';
  requestAnimationFrame(() => window.scrollTo(0, tabScrollPositions[name]));
}

function onTabKeydown(event) {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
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

function renderEntry(value, groups, attributes, metadata) {
  const title = value.title || '(untitled)';
  document.title = `PassDav — ${title}`;
  $('#entry-title').value = value.title || '';
  $('#entry-username').value = value.username || '';
  $('#entry-password').value = '';
  $('#entry-password').placeholder = value.hasPassword
    ? 'Leave blank to keep the current password'
    : 'Enter a password, or leave blank';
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
  $('#entry-title').focus();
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
    ['History', `${metadata.historyCount || 0} revision${metadata.historyCount === 1 ? '' : 's'}`],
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
  term.textContent = label;
  const description = document.createElement('dd');
  const value = rawValue === null || rawValue === undefined || rawValue === '' ? 'Unknown' : String(rawValue);
  if (value === 'Unknown' || value === 'None') description.classList.add('metadata-empty');
  if (code === true) {
    const element = document.createElement('code');
    element.textContent = value;
    description.appendChild(element);
  } else {
    description.textContent = value;
  }
  list.append(term, description);
}

function formatDate(value) {
  if (!value) return 'Unknown';
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return 'Unknown';
  return date.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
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
  $('#entry-totp').value = totpValue;
  $('#entry-totp').disabled = false;
  $('#totp-reveal').disabled = false;
  $('#totp-remove').checked = false;
  $('#totp-remove-label').hidden = !hasTotp;
  $('#totp-status').textContent = hasTotp ? 'Configured' : 'Not configured';
  setTotpVisibility(false);
}

function toggleTotpVisibility() {
  setTotpVisibility($('#entry-totp').type === 'password');
}

function setTotpVisibility(visible) {
  const input = $('#entry-totp');
  const reveal = $('#totp-reveal');
  input.type = visible ? 'text' : 'password';
  reveal.title = visible ? 'Hide TOTP configuration' : 'Show TOTP configuration';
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
  row.querySelector('.attribute-name').focus();
}

function createAttributeRow(attribute = { name: '', value: '', protected: false }) {
  const row = document.createElement('div');
  row.className = 'attribute-row';

  const name = document.createElement('input');
  name.type = 'text';
  name.className = 'attribute-name';
  name.maxLength = 256;
  name.placeholder = 'Name';
  name.autocomplete = 'off';
  name.value = attribute.name || '';

  const value = document.createElement('input');
  value.type = attribute.protected ? 'password' : 'text';
  value.className = 'attribute-value';
  value.maxLength = 65536;
  value.placeholder = 'Value';
  value.autocomplete = 'off';
  value.spellcheck = false;
  value.value = attribute.value || '';

  const reveal = document.createElement('button');
  reveal.type = 'button';
  reveal.className = 'attribute-icon attribute-reveal';
  reveal.title = 'Show protected value';
  reveal.setAttribute('aria-label', reveal.title);
  reveal.hidden = !attribute.protected;
  reveal.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 12s3.5-6 9.5-6 9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.5"/></svg>';
  reveal.addEventListener('click', () => {
    const showing = value.type === 'text';
    value.type = showing ? 'password' : 'text';
    reveal.title = showing ? 'Show protected value' : 'Hide protected value';
    reveal.setAttribute('aria-label', reveal.title);
  });

  const protection = document.createElement('label');
  protection.className = 'attribute-protection';
  const checkbox = document.createElement('input');
  checkbox.type = 'checkbox';
  checkbox.className = 'attribute-protected';
  checkbox.checked = attribute.protected === true;
  const text = document.createElement('span');
  text.textContent = 'Protected';
  protection.append(checkbox, text);
  checkbox.addEventListener('change', () => {
    value.type = checkbox.checked ? 'password' : 'text';
    reveal.hidden = !checkbox.checked;
    reveal.title = 'Show protected value';
    reveal.setAttribute('aria-label', reveal.title);
  });

  const remove = document.createElement('button');
  remove.type = 'button';
  remove.className = 'attribute-icon attribute-delete';
  remove.title = 'Delete attribute';
  remove.setAttribute('aria-label', remove.title);
  remove.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 7h16M9 7V4h6v3m-8 0 1 13h8l1-13M10 11v5m4-5v5"/></svg>';
  remove.addEventListener('click', () => {
    row.remove();
    updateAttributeCount();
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
  const controls = [$('#save'), $('#cancel')];
  controls.forEach((control) => { control.disabled = true; });
  $('#entry-group').disabled = true;
  showStatus('Encrypting and syncing…');
  try {
    const password = $('#entry-password').value;
    const totpValue = $('#entry-totp').value.trim();
    const totpAction = $('#totp-remove').checked
      ? 'remove'
      : totpValue && totpValue !== initialTotpValue ? 'set' : 'keep';
    const result = await send(MSG.UPDATE_ENTRY_DETAILS, {
      entryId: entry.id,
      title: $('#entry-title').value,
      username: $('#entry-username').value,
      password,
      passwordChanged: password.length > 0,
      url: $('#entry-url').value.trim(),
      notes: $('#entry-notes').value,
      groupId: $('#entry-group').value,
      attributes: collectAttributes(),
      totpAction,
      totpValue,
    });
    if (!result?.ok) throw new Error(result?.error || 'Unable to update the entry.');
    $('#entry-password').value = '';
    $('#entry-totp').value = '';
    setTotpVisibility(false);
    showStatus(result.data?.updated === false ? 'No changes to save.' : 'Entry updated and synced.');
    setTimeout(closeWindow, 650);
  } catch (error) {
    showStatus(error?.message || String(error), 'error');
    controls.forEach((control) => { control.disabled = false; });
    $('#entry-group').disabled = false;
  }
}

function showStatus(message, kind = 'success') {
  const status = $('#editor-status');
  status.textContent = message;
  status.dataset.kind = kind;
  status.hidden = false;
}

function disableEditor() {
  for (const control of $('#entry-form').elements) control.disabled = true;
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

function send(type, payload = {}) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type, ...payload }, (response) => {
        const error = chrome.runtime.lastError;
        const result = response || { ok: false, error: error?.message || 'No response from PassDav.' };
        if (!result.ok && /^Unknown message:/i.test(result.error || '')) {
          resolve({
            ok: false,
            error: 'PassDav was updated while an older background process was still running. Reload it on chrome://extensions, then unlock the Vault again.',
          });
          return;
        }
        resolve(result);
      });
    } catch (error) {
      resolve({ ok: false, error: error?.message || String(error) });
    }
  });
}
