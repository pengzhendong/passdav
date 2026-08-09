// Save-credentials banner — adapted from KeePassXC-Browser content/banner.js +
// content/form.js (onSubmit / activateCredentialBanner).
//
// Watches form submissions + submit-button clicks, captures the entered username
// & password, and shows a banner offering New / Update / Ignore. New/Update write
// back to the kdbx via the SW (If-Match guarded), instead of kpxc's native-messaging.
import { MSG } from '../lib/messages.js';
import { tr } from '../lib/i18n.js';
import { getAllCombinations, getFormSubmitButton } from './fields.js';

let bannerEl = null;
let captured = null; // { username, password, url, list, groups, groupId, selectedId }
let lastSubmitAt = 0;

init();

function init() {
  // attach to existing forms on load
  for (const form of document.forms) attachToForm(form);
  // catch dynamically added forms
  new MutationObserver((muts) => {
    for (const m of muts) {
      for (const node of m.addedNodes) {
        if (node.nodeName === 'FORM') attachToForm(node);
        node.querySelectorAll?.('form').forEach(attachToForm);
        if (node.matches?.('input[type="password"]')) attachToForm(node.form || node.closest('form'));
        node.querySelectorAll?.('input[type="password"]').forEach((input) =>
          attachToForm(input.form || input.closest('form')));
      }
    }
  }).observe(document.body, { childList: true, subtree: true });
  // Some applications replace their submit button without replacing the form.
  // A single delegated listener is both cheaper and more reliable than one
  // listener per button.
  document.addEventListener('click', onDocumentClick, { capture: true });
}

function attachToForm(form) {
  if (!form || form.dataset.passdavWatch) return;
  if (!form.querySelector('input[type="password"]')) return;
  form.dataset.passdavWatch = '1';
  form.addEventListener('submit', (e) => onSubmit(e, form), { capture: true });
}

function onDocumentClick(event) {
  const clicked = event.target?.closest?.(
    'button, input[type="submit"], input[type="button"], [role="button"]',
  );
  const form = clicked?.form || clicked?.closest?.('form');
  if (!form?.dataset.passdavWatch) return;
  const expected = getFormSubmitButton(form);
  if (clicked === expected || clicked?.type === 'submit') void onSubmit(event, form);
}

async function onSubmit(e, form) {
  if (!e.isTrusted) return;
  if (Date.now() - lastSubmitAt < 500) return;
  lastSubmitAt = Date.now();
  const combos = getAllCombinations().filter((c) => c.form === form);
  if (!combos.length) return;
  const combo = combos[combos.length - 1];

  const username = combo.username?.value || '';
  const password = combo.password?.value || '';
  if (!username && !password) return;

  const url = location.origin;

  // fetch matching entries to decide New vs Update
  let list = [];
  let alreadySaved = false;
  let groups = [];
  try {
    const res = await send(MSG.GET_MATCHING_ENTRIES, {
      url,
      username,
      password,
    });
    list = res?.entries || [];
    alreadySaved = res?.alreadySaved === true;
    const groupRes = await send(MSG.GET_GROUPS, { url });
    groups = groupRes?.groups || [];
  } catch {
    list = [];
  }

  // already saved? skip silently
  if (alreadySaved) return;

  captured = {
    username,
    password,
    url,
    list,
    groups,
    groupId: groups[0]?.id || '',
    selectedId: list[0]?.id || '',
  };
  showBanner(captured);
}

function showBanner(c) {
  destroyBanner();
  const wrap = document.createElement('div');
  wrap.className = 'passdav-banner-wrap';
  wrap.style.zIndex = '2147483646';

  const banner = document.createElement('div');
  banner.className = 'passdav-banner';
  banner.innerHTML = `<span class="passdav-banner-icon">🔑</span>
    <span class="passdav-banner-text"></span>
    <span class="passdav-banner-user"></span>
    <div class="passdav-banner-buttons"></div>`;

  banner.querySelector('.passdav-banner-text').textContent = tr('saveCredentialsPrompt', { host: location.hostname });
  banner.querySelector('.passdav-banner-user').textContent = c.username || tr('noUsername');

  const buttons = banner.querySelector('.passdav-banner-buttons');
  if (c.groups.length > 1) {
    const groupLabel = document.createElement('label');
    groupLabel.className = 'passdav-banner-select-label';
    groupLabel.textContent = tr('Save in');
    const groupSelect = document.createElement('select');
    groupSelect.className = 'passdav-banner-select';
    for (const group of c.groups) {
      const option = document.createElement('option');
      option.value = group.id;
      option.textContent = group.path || group.name;
      groupSelect.appendChild(option);
    }
    groupSelect.value = c.groupId;
    groupSelect.addEventListener('change', () => { c.groupId = groupSelect.value; });
    groupLabel.appendChild(groupSelect);
    banner.insertBefore(groupLabel, buttons);
  }
  if (c.list.length > 1) {
    const targetLabel = document.createElement('label');
    targetLabel.className = 'passdav-banner-select-label';
    targetLabel.textContent = tr('Update');
    const targetSelect = document.createElement('select');
    targetSelect.className = 'passdav-banner-select';
    for (const entry of c.list) {
      const option = document.createElement('option');
      option.value = entry.id;
      option.textContent = `${entry.title || tr('untitled')}${entry.username ? ` · ${entry.username}` : ''}`;
      targetSelect.appendChild(option);
    }
    targetSelect.value = c.selectedId;
    targetSelect.addEventListener('change', () => { c.selectedId = targetSelect.value; });
    targetLabel.appendChild(targetSelect);
    banner.insertBefore(targetLabel, buttons);
  }
  const newBtn = mkBtn('New', c.list.length ? 'secondary' : 'primary', () => saveNew(c, newBtn));
  const updateBtn = mkBtn('Update', 'primary', () => updateExisting(c, updateBtn));
  if (c.list.length === 0) {
    updateBtn.disabled = true;
  }
  const ignoreBtn = mkBtn('Ignore', 'secondary', destroyBanner);
  buttons.append(newBtn, updateBtn, ignoreBtn);

  wrap.append(banner);
  document.body.append(wrap);
  bannerEl = wrap;
}

async function saveNew(c, button) {
  const restoreControls = setBannerBusy(button, 'Saving…');
  try {
    await send(MSG.SAVE_NEW_ENTRY, {
      username: c.username,
      password: c.password,
      url: c.url,
      groupId: c.groupId,
    });
    toast('Credentials saved');
    destroyBanner();
  } catch (e) {
    toast(tr('saveFailed', { message: e.message }), true);
    restoreControls();
  }
}

async function updateExisting(c, button) {
  const target = c.list.find((entry) => entry.id === c.selectedId) || c.list[0];
  if (!target) return;
  const restoreControls = setBannerBusy(button, 'Updating…');
  try {
    await send(MSG.UPDATE_ENTRY, {
      entryId: target.id,
      username: c.username,
      password: c.password,
      url: c.url,
    });
    toast('Credentials updated');
    destroyBanner();
  } catch (e) {
    toast(tr('updateFailed', { message: e.message }), true);
    restoreControls();
  }
}

function setBannerBusy(activeButton, label) {
  const controls = [...(bannerEl?.querySelectorAll('button, select') || [])];
  const states = controls.map((control) => [control, control.disabled]);
  controls.forEach((control) => { control.disabled = true; });
  activeButton.classList.add('is-busy');
  activeButton.setAttribute('aria-busy', 'true');
  activeButton.setAttribute('aria-label', tr(label));
  return () => {
    for (const [control, disabled] of states) control.disabled = disabled;
    activeButton.classList.remove('is-busy');
    activeButton.removeAttribute('aria-busy');
    activeButton.removeAttribute('aria-label');
  };
}

function mkBtn(label, color, onClick) {
  const b = document.createElement('button');
  b.className = `passdav-banner-btn passdav-banner-btn-${color}`;
  b.textContent = tr(label);
  b.addEventListener('click', (event) => {
    if (!event.isTrusted) return;
    onClick(event);
  });
  return b;
}

function destroyBanner() {
  if (bannerEl) {
    bannerEl.remove();
    bannerEl = null;
  }
}

function toast(text, isError = false) {
  const t = document.createElement('div');
  t.className = 'passdav-toast' + (isError ? ' passdav-toast-error' : '');
  t.textContent = tr(text);
  document.body.append(t);
  setTimeout(() => t.remove(), 3000);
}

function send(type, payload = {}) {
  return new Promise((resolve, reject) => {
    try {
      chrome.runtime.sendMessage({ type, ...payload }, (res) => {
        const error = chrome.runtime.lastError;
        if (error) reject(new Error(error.message));
        else if (res?.ok) resolve(res.data);
        else reject(new Error(res?.error || 'PassDav is unavailable.'));
      });
    } catch (error) {
      reject(error);
    }
  });
}
