import { chromium, expect, test } from '@playwright/test';
import { createServer } from 'node:http';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { ensureArgon2 } from '../../src/lib/argon2-inject.js';
import { clear, prepareNewVault } from '../../src/lib/kdbx-store.js';

const EXTENSION_PATH = resolve('dist');
const MASTER_PASSWORD = 'passdav e2e master passphrase';
const INITIAL_ETAG = '"passdav-e2e-v1"';

let server;
let baseUrl;
let vaultBytes;
let loginPage;
let currentEtag;
let etagVersion;
let putRequests;
let conditionalGetGate;
let vaultGetEtags;

test.beforeAll(async () => {
  await ensureArgon2();
  const prepared = await prepareNewVault(MASTER_PASSWORD, 'PassDav E2E');
  vaultBytes = Buffer.from(prepared.buffer);
  currentEtag = INITIAL_ETAG;
  etagVersion = 1;
  putRequests = [];
  vaultGetEtags = [];
  clear();
  loginPage = await readFile(resolve('test/login-page.html'));

  server = createServer(async (request, response) => {
    const url = new URL(request.url || '/', baseUrl);
    if (request.method === 'GET' && url.pathname === '/vault.kdbx') {
      if (request.headers.authorization !== 'Basic ' + Buffer.from('e2e:e2e').toString('base64')) {
        response.writeHead(401);
        response.end();
        return;
      }
      vaultGetEtags.push(request.headers['if-none-match'] ?? null);
      if (request.headers['if-none-match'] === currentEtag) {
        if (conditionalGetGate) await conditionalGetGate;
        response.writeHead(304, { ETag: currentEtag });
        response.end();
        return;
      }
      response.writeHead(200, {
        'Content-Type': 'application/octet-stream',
        'Content-Length': vaultBytes.byteLength,
        ETag: currentEtag,
      });
      response.end(vaultBytes);
      return;
    }
    if (request.method === 'PUT' && url.pathname === '/vault.kdbx') {
      const ifMatch = request.headers['if-match'];
      if (ifMatch !== currentEtag) {
        response.writeHead(412);
        response.end('ETag mismatch');
        return;
      }
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      vaultBytes = Buffer.concat(chunks);
      etagVersion += 1;
      const previousEtag = currentEtag;
      currentEtag = `"passdav-e2e-v${etagVersion}"`;
      putRequests.push({ ifMatch, previousEtag, etag: currentEtag, size: vaultBytes.byteLength });
      response.writeHead(204, { ETag: currentEtag });
      response.end();
      return;
    }
    if (request.method === 'GET' && url.pathname === '/login') {
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      response.end(loginPage);
      return;
    }
    if (request.method === 'GET' && url.pathname === '/passdav-injected') {
      response.writeHead(204);
      response.end();
      return;
    }
    response.writeHead(404);
    response.end('Not found');
  });
  await new Promise((resolveListen, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      baseUrl = `http://127.0.0.1:${address.port}`;
      resolveListen();
    });
  });
});

test.afterAll(async () => {
  clear();
  await new Promise((resolveClose) => server?.close(resolveClose));
});

test('runs unlock, page integration, and serialized WebDAV entry writes in real Chromium', async () => {
  const profile = await mkdtemp(resolve(tmpdir(), 'passdav-e2e-'));
  const context = await chromium.launchPersistentContext(profile, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXTENSION_PATH}`,
      `--load-extension=${EXTENSION_PATH}`,
    ],
  });

  try {
    let worker = context.serviceWorkers()[0];
    if (!worker) worker = await context.waitForEvent('serviceworker');
    const extensionId = new URL(worker.url()).host;
    const popupUrl = `chrome-extension://${extensionId}/src/popup/popup.html`;

    const popup = await context.newPage();
    await popup.goto(popupUrl);
    await expect(popup.locator('#locked-view')).toBeVisible();
    await expect.poll(() => popup.evaluate(() => chrome.runtime.getManifest().action.default_popup))
      .toBe('src/popup/popup.html');

    await expect(popup.locator('#setup-action')).toBeVisible();
    const connectionPage = await context.newPage();
    await connectionPage.goto(`chrome-extension://${extensionId}/src/options/options.html#settings`);
    await expect(connectionPage.getByRole('tab', { name: '云端连接' })).toBeVisible();
    await connectionPage.locator('#url').fill(baseUrl);
    await connectionPage.locator('#kdbxPath').fill('vault.kdbx');
    await connectionPage.locator('#wd-user').fill('e2e');
    await connectionPage.locator('#wd-pass').fill('e2e');
    await connectionPage.locator('#credentialStorage').selectOption('session');

    await connectionPage.evaluate(() => {
      const runtime = chrome.runtime;
      const send = runtime.sendMessage.bind(runtime);
      runtime.sendMessage = (message, callback) => {
        runtime.sendMessage = send;
        callback({ ok: false, error: 'Unknown message: ' + message.type });
      };
    });
    await connectionPage.getByRole('button', { name: '保存连接' }).click();
    await expect(connectionPage.locator('#msg')).toContainText('旧版后台仍在运行');
    await expect(connectionPage.locator('#url')).toHaveValue(baseUrl);

    await connectionPage.locator('#wd-pass').fill('wrong');
    await connectionPage.locator('#kdbxPath').press('Enter');
    await expect(connectionPage.locator('#msg')).toHaveText('WebDAV 用户名或密码有误。');
    const rejectedState = await sendExtensionMessage(popup, { type: 'get-state' });
    expect(rejectedState.data).toMatchObject({ configured: false, hasWebdavAuth: false });

    await connectionPage.locator('#wd-pass').fill('e2e');
    await connectionPage.locator('#kdbxPath').press('Enter');
    await expect(connectionPage.locator('#msg')).toHaveText('连接已保存，密码库已准备好，可以解锁。');
    expect(vaultGetEtags).toEqual([null]);
    await expect(popup.locator('#unlock-form')).toBeVisible();
    await connectionPage.close();

    const config = {
      url: baseUrl,
      kdbxPath: 'vault.kdbx',
      keyfilePath: '',
      strategy: 'remember',
      credentialStorage: 'session',
      idleTimeoutSec: 900,
      autoFillSingleTotp: true,
      autoSubmit: true,
      language: 'zh-CN',
      webdavUser: 'e2e',
    };
    const configResult = await sendExtensionMessage(popup, { type: 'save-config', config });
    expect(configResult.ok).toBe(true);
    const emptySave = await sendExtensionMessage(popup, { type: 'save-config' });
    expect(emptySave.ok).toBe(false);
    const stateAfterEmptySave = await sendExtensionMessage(popup, { type: 'get-state' });
    expect(stateAfterEmptySave.data).toMatchObject({ configured: true, hasWebdavAuth: true });

    const optionsPagePromise = context.waitForEvent('page');
    await popup.locator('#choose-local-keyfile').click();
    const optionsPage = await optionsPagePromise;
    await optionsPage.waitForLoadState('domcontentloaded');
    await expect(optionsPage).toHaveURL(/options\.html\?unlock-keyfile=1#security$/);
    await expect(optionsPage.locator('#panel-security')).toBeVisible();
    await expect(optionsPage.locator('#choose-unlock-keyfile')).toBeFocused();
    const diagnostics = await sendExtensionMessage(optionsPage, { type: 'get-diagnostics' });
    expect(diagnostics.ok).toBe(true);
    expect(diagnostics.data.connection).toMatchObject({
      configured: true,
      protocol: 'http:',
      vaultPathConfigured: true,
      webdavCredentialsConfigured: true,
    });
    expect(JSON.stringify(diagnostics.data)).not.toContain(baseUrl);

    await optionsPage.getByRole('tab', { name: '云端连接' }).click();
    const draftPath = optionsPage.locator('#kdbxPath');
    const language = optionsPage.locator('#language');
    await draftPath.fill('language-draft.kdbx');
    await language.selectOption({ label: 'English' });
    await expect(optionsPage.getByRole('tab', { name: 'Cloud connection' })).toBeVisible();
    await expect(draftPath).toHaveValue('language-draft.kdbx');
    await expect(language).toBeEnabled();
    expect((await sendExtensionMessage(optionsPage, { type: 'get-config' })).data.config)
      .toMatchObject({ language: 'en', kdbxPath: 'vault.kdbx' });
    await optionsPage.getByRole('tab', { name: 'Create database' }).click();
    await optionsPage.locator('#panel-create .destination > summary').click();
    await expect(optionsPage.locator('#create-kdbxPath')).toHaveValue('language-draft.kdbx');
    await optionsPage.locator('#create-kdbxPath').fill('new-draft.kdbx');
    await optionsPage.getByRole('tab', { name: 'Cloud connection' }).click();
    await expect(draftPath).toHaveValue('new-draft.kdbx');
    expect((await sendExtensionMessage(optionsPage, { type: 'get-config' })).data.config.kdbxPath)
      .toBe('vault.kdbx');
    await draftPath.fill('language-draft.kdbx');
    await language.selectOption('zh-CN');
    await expect(optionsPage.getByRole('tab', { name: '云端连接' })).toBeVisible();
    await expect(draftPath).toHaveValue('language-draft.kdbx');
    await draftPath.fill('vault.kdbx');
    await optionsPage.getByRole('tab', { name: '解锁与安全' }).click();

    await optionsPage.evaluate(async () => {
      const directory = await navigator.storage.getDirectory();
      const handle = await directory.getFileHandle('test.keyx', { create: true });
      const stream = await handle.createWritable();
      await stream.write('E2E file handle fixture');
      await stream.close();
      window.showOpenFilePicker = async () => [handle];
    });
    await optionsPage.getByRole('button', { name: '选择并保存…' }).click();
    await expect(optionsPage.locator('#unlock-keyfile-status')).toHaveText('test.keyx · 已记住');
    await expect(optionsPage.getByRole('button', { name: '更换并保存…' })).toBeVisible();
    await optionsPage.evaluate(() => {
      const sendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      window.saveRequests = [];
      chrome.runtime.sendMessage = (message, ...args) => {
        if (['patch-config', 'save-config', 'save-credential'].includes(message.type)) window.saveRequests.push(message.type);
        return sendMessage(message, ...args);
      };
    });

    const saveSecurity = optionsPage.getByRole('button', { name: '保存锁定设置' });
    const applyProtection = optionsPage.getByRole('button', { name: '应用变更' });
    const idleTimeout = optionsPage.locator('#idleTimeoutSec');
    await saveSecurity.click();
    await idleTimeout.fill('960');
    await idleTimeout.fill('900');
    await saveSecurity.click();
    await expect(optionsPage.locator('#msg')).toHaveText('已在此浏览器保存密钥文件的访问权限。');

    await optionsPage.getByRole('tab', { name: '修改主密码或密钥文件' }).click();
    await expect(idleTimeout).toBeHidden();
    await optionsPage.locator('#choose-new-keyfile').click();
    await expect(optionsPage.locator('#generated-keyfile-status')).toHaveText('待添加：test.keyx');
    await applyProtection.click();
    await expect(optionsPage.locator('#msg')).toHaveText('请输入当前主密码。');
    await optionsPage.locator('#discard-generated-keyfile').click();
    expect(await optionsPage.evaluate(() => window.saveRequests)).toEqual([]);

    await optionsPage.getByRole('tab', { name: '解锁设置' }).click();
    await expect(applyProtection).toBeHidden();
    await idleTimeout.fill('960');
    await saveSecurity.click();
    await expect(optionsPage.locator('#msg')).toHaveText('设置已保存。');
    expect(await optionsPage.evaluate(() => window.saveRequests)).toEqual(['patch-config']);

    await expect(optionsPage.getByRole('tab', { name: '自动填充' })).toHaveCount(0);
    const savedConfig = (await sendExtensionMessage(optionsPage, { type: 'get-config' })).data.config;
    expect(savedConfig).not.toHaveProperty('autoSubmit');
    expect(savedConfig).not.toHaveProperty('autoFillSingleTotp');
    await optionsPage.getByRole('tab', { name: '云端连接' }).click();
    await optionsPage.locator('#kdbxPath').fill('unsaved.kdbx');
    await optionsPage.getByRole('tab', { name: '解锁与安全' }).click();
    await idleTimeout.fill('1020');
    await saveSecurity.click();
    await expect.poll(async () => (await sendExtensionMessage(optionsPage, { type: 'get-config' })).data.config)
      .toMatchObject({ kdbxPath: 'vault.kdbx', idleTimeoutSec: 1020 });

    await optionsPage.getByRole('tab', { name: '云端连接' }).click();
    await expect(optionsPage.locator('#kdbxPath')).toHaveValue('unsaved.kdbx');
    const saveConnection = optionsPage.getByRole('button', { name: '保存连接' });
    await saveConnection.click();
    await expect(optionsPage.locator('#msg')).toHaveText('找不到密码库文件，请检查 WebDAV 地址和密码库路径。');
    await optionsPage.locator('#kdbxPath').fill('login');
    await saveConnection.click();
    await expect(optionsPage.locator('#msg')).toHaveText('服务器返回的文件不是 KeePass 密码库，请检查密码库路径。');
    expect((await sendExtensionMessage(optionsPage, { type: 'get-config' })).data.config.kdbxPath).toBe('vault.kdbx');
    await optionsPage.locator('#kdbxPath').fill('vault.kdbx');

    await optionsPage.getByRole('tab', { name: '解锁与安全' }).click();
    await optionsPage.locator('#keyfilePath').fill('cloud.keyx');
    await optionsPage.getByRole('button', { name: '保存路径' }).click();
    await expect.poll(async () => (await sendExtensionMessage(optionsPage, { type: 'get-config' })).data.config.keyfilePath)
      .toBe('cloud.keyx');
    await optionsPage.locator('#keyfilePath').clear();
    await optionsPage.getByRole('button', { name: '保存路径' }).click();
    await expect.poll(async () => (await sendExtensionMessage(optionsPage, { type: 'get-config' })).data.config.keyfilePath)
      .toBe('');

    await optionsPage.evaluate(async () => {
      const directory = await navigator.storage.getDirectory();
      await directory.removeEntry('test.keyx');
    });

    const keyFilePopup = await context.newPage();
    await keyFilePopup.goto(popupUrl);
    await expect(keyFilePopup.locator('#local-keyfile-name')).toHaveText('test.keyx · 无法读取');
    await keyFilePopup.reload();
    await expect(keyFilePopup.locator('#local-keyfile-name')).toHaveText('test.keyx · 无法读取');
    await expect(keyFilePopup.locator('#remember-local-keyfile')).toBeChecked();
    await keyFilePopup.locator('#clear-local-keyfile').click();
    await expect(keyFilePopup.locator('#local-keyfile-name')).toHaveText('前往「解锁与安全」选择文件');
    await keyFilePopup.reload();
    await expect(keyFilePopup.locator('#local-keyfile-name')).toHaveText('前往「解锁与安全」选择文件');
    await keyFilePopup.close();
    await optionsPage.close();

    const lockedLogin = await context.newPage();
    await lockedLogin.goto(`${baseUrl}/login`);
    await lockedLogin.bringToFront();
    const lockedIcon = lockedLogin.locator('[data-passdav-icon-host]').first();
    await expect(lockedIcon).toBeVisible();
    const lockedIconBox = await lockedIcon.boundingBox();
    await lockedLogin.mouse.click(
      lockedIconBox.x + lockedIconBox.width / 2,
      lockedIconBox.y + lockedIconBox.height / 2,
    );
    // Toolbar popups are native extension contexts, not Playwright pages.
    await expect.poll(() => worker.evaluate(async () => {
      const contexts = await chrome.runtime.getContexts({ contextTypes: ['POPUP'] });
      return contexts.map((item) => item.documentUrl);
    })).toContain(popupUrl);
    await expect(lockedLogin.locator('.passdav-panel-unlock')).toHaveCount(0);
    await expect(lockedLogin.locator('input[name="password"]')).toHaveValue('');
    const nativePopupSession = await context.newCDPSession(lockedLogin);
    const popupTargets = await nativePopupSession.send('Target.getTargets');
    const nativePopupTarget = popupTargets.targetInfos.find((target) => target.url === popupUrl);
    expect(nativePopupTarget).toBeTruthy();
    await nativePopupSession.send('Target.closeTarget', { targetId: nativePopupTarget.targetId });
    await nativePopupSession.detach();
    await expect.poll(() => worker.evaluate(async () => (
      await chrome.runtime.getContexts({ contextTypes: ['POPUP'] })
    ).length)).toBe(0);
    await lockedLogin.evaluate(() => {
      const totp = document.createElement('input');
      totp.name = 'totp';
      totp.autocomplete = 'one-time-code';
      document.querySelector('form').append(totp);
    });
    await expect(lockedLogin.locator('[data-passdav-icon-host]')).toHaveCount(2);
    const lockedTotpIconBox = await lockedLogin.locator('[data-passdav-icon-host]').last().boundingBox();
    await lockedLogin.mouse.click(
      lockedTotpIconBox.x + lockedTotpIconBox.width / 2,
      lockedTotpIconBox.y + lockedTotpIconBox.height / 2,
    );
    await expect.poll(() => worker.evaluate(async () => {
      const contexts = await chrome.runtime.getContexts({ contextTypes: ['POPUP'] });
      return contexts.map((item) => item.documentUrl);
    })).toContain(popupUrl);
    await expect(lockedLogin.locator('.passdav-panel-unlock')).toHaveCount(0);
    await lockedLogin.close();

    const unlockPopup = await context.newPage();
    await unlockPopup.goto(popupUrl);
    await expect(unlockPopup.locator('#unlock-form')).toBeVisible();
    await unlockPopup.locator('#kdbx-pass').fill(MASTER_PASSWORD);
    await unlockPopup.locator('#unlock-submit').click();
    await expect(unlockPopup.locator('#unlocked-view')).toBeVisible();
    await expect(unlockPopup.locator('#search')).toBeFocused();
    const unlockTiming = unlockPopup.locator('#quick-unlock-status');
    await expect(unlockTiming).toHaveText(/^就绪 .+ · 总计 .+ · 解密 .+ · 云端库 .+$/);
    expect(vaultGetEtags).toEqual([null, INITIAL_ETAG]);

    const createEditor = await context.newPage();
    await createEditor.goto(
      `chrome-extension://${extensionId}/src/editor/editor.html?mode=new&url=${encodeURIComponent(`${baseUrl}/login`)}`,
    );
    await expect(createEditor.locator('#entry-title')).toBeFocused();
    await createEditor.locator('#entry-title').fill('E2E Login');
    await createEditor.locator('#entry-username').fill('alice');
    await createEditor.locator('#entry-password').fill('initial password');
    await createEditor.locator('#entry-notes').fill('created by the extension E2E test');
    await createEditor.locator('#totp-editor summary').click();
    await createEditor.locator('#entry-totp').fill('JBSWY3DPEHPK3PXP');
    await createEditor.locator('#attribute-editor summary').click();
    await createEditor.locator('#attribute-add').click();
    await createEditor.locator('.attribute-name').fill('environment');
    await createEditor.locator('.attribute-value').fill('test');
    await createEditor.locator('#save').click();
    await createEditor.waitForEvent('close');
    await expect.poll(() => putRequests.length).toBe(1);
    expect(putRequests[0]).toMatchObject({ ifMatch: INITIAL_ETAG, previousEtag: INITIAL_ETAG });

    const entriesAfterCreate = await sendExtensionMessage(unlockPopup, { type: 'all-entries' });
    const createdSummary = entriesAfterCreate.data.entries.find((entry) => entry.username === 'alice');
    expect(createdSummary).toBeTruthy();
    const entryId = createdSummary.id;
    const createdEntry = await sendExtensionMessage(unlockPopup, {
      type: 'entry-editor-data',
      entryId,
    });
    expect(createdEntry.ok).toBe(true);
    expect(createdEntry.data.entry).toMatchObject({
      title: 'E2E Login',
      username: 'alice',
      notes: 'created by the extension E2E test',
    });
    expect(createdEntry.data.attributes).toContainEqual({
      name: 'environment',
      value: 'test',
      protected: false,
    });

    await unlockPopup.reload();
    const previewRow = unlockPopup.locator('.entry-row').filter({ hasText: 'E2E Login' });
    const previewIdentity = previewRow.locator('.entry-user');
    const previewEye = previewRow.locator('.entry-reveal-button');
    await expect(previewIdentity).toHaveText('alice');
    await expect(previewEye).toHaveAttribute('aria-pressed', 'false');
    await previewEye.click();
    await expect(previewIdentity).toHaveText('initial password');
    await expect(previewEye).toHaveAttribute('aria-pressed', 'true');
    await expect(previewIdentity).toHaveAttribute('aria-label', /Copy password|复制密码/);
    await previewEye.click();
    await expect(previewIdentity).toHaveText('alice');
    await previewEye.click();
    await expect(previewIdentity).toHaveText('initial password');
    await unlockPopup.locator('#search').fill('E2E');
    await expect(previewIdentity).toHaveText('alice');
    await expect(previewEye).toHaveAttribute('aria-pressed', 'false');

    const updateEditor = await context.newPage();
    await updateEditor.goto(
      `chrome-extension://${extensionId}/src/editor/editor.html?entryId=${encodeURIComponent(entryId)}`,
    );
    await expect(updateEditor.locator('#entry-title')).toHaveValue('E2E Login');
    await expect(updateEditor.locator('#current-password-toggle')).toHaveText(/View current password|查看当前密码/);
    await updateEditor.locator('#current-password-toggle').click();
    await expect(updateEditor.locator('#entry-password')).toHaveValue('initial password');
    await expect(updateEditor.locator('#entry-password')).toHaveAttribute('readonly', '');
    await expect(updateEditor.locator('#entry-password-label')).toHaveText(/Current password|当前密码/);
    await expect(updateEditor.locator('#current-password-toggle')).toHaveText(/Hide current password|隐藏当前密码/);
    await updateEditor.locator('#current-password-toggle').click();
    await expect(updateEditor.locator('#entry-password')).toHaveValue('');
    await expect(updateEditor.locator('#entry-password')).not.toHaveAttribute('readonly', '');
    await updateEditor.locator('#entry-title').fill('E2E Login Updated');
    await updateEditor.locator('#entry-username').fill('alice+updated');
    await updateEditor.locator('#entry-password').fill('updated password');
    await updateEditor.locator('#entry-notes').fill('updated by the extension E2E test');
    await updateEditor.locator('#attribute-editor summary').click();
    await updateEditor.locator('.attribute-value').fill('e2e');
    await updateEditor.locator('#save').click();
    await updateEditor.waitForEvent('close');
    await expect.poll(() => putRequests.length).toBe(2);
    expect(putRequests[1].ifMatch).toBe(putRequests[0].etag);

    const password = await sendExtensionMessage(unlockPopup, {
      type: 'entry-password',
      entryId,
    });
    expect(password).toMatchObject({ ok: true, data: { password: 'updated password' } });

    const cloneEditor = await context.newPage();
    await cloneEditor.goto(
      `chrome-extension://${extensionId}/src/editor/editor.html?entryId=${encodeURIComponent(entryId)}`,
    );
    await expect(cloneEditor.locator('#entry-title')).toHaveValue('E2E Login Updated');
    await cloneEditor.locator('#clone-entry').click();
    await expect(cloneEditor.locator('#tab-history')).toBeHidden();
    await expect(cloneEditor.locator('#tab-details')).toBeHidden();
    await expect(cloneEditor.locator('#attachment-editor')).toBeHidden();
    await expect(cloneEditor.locator('#entry-password')).toHaveValue('');
    await cloneEditor.locator('#entry-title').fill('E2E Login Clone');
    await cloneEditor.locator('#entry-username').fill('alice+clone');
    await cloneEditor.locator('#entry-url').fill('https://clone.example/login');
    await cloneEditor.locator('#save').click();
    await cloneEditor.waitForEvent('close');
    await expect.poll(() => putRequests.length).toBe(3);
    expect(putRequests[2].ifMatch).toBe(putRequests[1].etag);
    const entriesAfterClone = await sendExtensionMessage(unlockPopup, { type: 'all-entries' });
    const clonedSummary = entriesAfterClone.data.entries.find((item) => item.username === 'alice+clone');
    expect(clonedSummary).toBeTruthy();
    const clonedPassword = await sendExtensionMessage(unlockPopup, {
      type: 'entry-password',
      entryId: clonedSummary.id,
    });
    expect(clonedPassword).toMatchObject({ ok: true, data: { password: 'updated password' } });

    const deleteEditor = await context.newPage();
    await deleteEditor.goto(
      `chrome-extension://${extensionId}/src/editor/editor.html?entryId=${encodeURIComponent(entryId)}`,
    );
    await expect(deleteEditor.locator('#entry-title')).toHaveValue('E2E Login Updated');
    deleteEditor.once('dialog', (dialog) => dialog.accept());
    await deleteEditor.locator('#delete-entry').click();
    await deleteEditor.waitForEvent('close');
    await expect.poll(() => putRequests.length).toBe(4);
    expect(putRequests[3].ifMatch).toBe(putRequests[2].etag);
    const recycleBin = await sendExtensionMessage(unlockPopup, { type: 'recycle-bin' });
    expect(recycleBin.ok).toBe(true);
    expect(recycleBin.data.entries.some((entry) => entry.id === entryId)).toBe(true);

    const restored = await sendExtensionMessage(unlockPopup, {
      type: 'restore-recycled-entry',
      entryId,
    });
    expect(restored).toMatchObject({ ok: true, data: { restored: true } });
    expect(putRequests).toHaveLength(5);
    expect(putRequests[4].ifMatch).toBe(putRequests[3].etag);
    expect(putRequests.every((request) => request.size > 0)).toBe(true);

    const login = await context.newPage();
    await login.goto(`${baseUrl}/login`);
    await login.evaluate(() => {
      const totp = document.createElement('input');
      totp.name = 'totp';
      totp.autocomplete = 'one-time-code';
      const form = document.querySelector('form');
      form.append(totp);
      form.addEventListener('submit', () => { form.dataset.submitted = 'true'; });
    });
    await expect.poll(() => login.locator('[data-passdav-icon-host]').count()).toBeGreaterThanOrEqual(1);
    const iconBox = await login.locator('[data-passdav-icon-host]').first().boundingBox();
    expect(iconBox).toBeTruthy();
    await login.mouse.click(iconBox.x + iconBox.width / 2, iconBox.y + iconBox.height / 2);
    await expect(login.locator('input[name="username"]')).toHaveValue('alice+updated');
    await expect(login.locator('input[name="password"]')).toHaveValue('updated password');
    await expect(login.locator('input[name="totp"]')).toHaveValue('');
    await expect(login.locator('form[data-submitted]')).toHaveCount(0);

    await login.locator('input[name="password"]').fill('password saved from banner');
    await login.locator('button[type="submit"]').click();
    await expect(login.locator('.passdav-banner')).toBeVisible();
    await login.locator('.passdav-banner button', { hasText: /Update|更新/ }).click();
    await expect.poll(() => putRequests.length).toBe(6);
    const bannerPassword = await sendExtensionMessage(unlockPopup, {
      type: 'entry-password',
      entryId,
    });
    expect(bannerPassword).toMatchObject({
      ok: true,
      data: { password: 'password saved from banner' },
    });
    const matching = await sendExtensionMessage(unlockPopup, { type: 'all-entries' });
    expect(matching.ok).toBe(true);
    expect(matching.data.entries.some(
      (entry) => entry.id === entryId && entry.username === 'alice+updated',
    )).toBe(true);

    let releaseConditionalGet;
    conditionalGetGate = new Promise((resolveGet) => { releaseConditionalGet = resolveGet; });
    try {
      await unlockPopup.locator('#lock-btn').click();
      await unlockPopup.locator('#kdbx-pass').fill(MASTER_PASSWORD);
      await unlockPopup.locator('#unlock-submit').click();
      await expect(unlockTiming).toHaveText(/^就绪 .+ · 正在同步…$/);
      await expect(unlockPopup.locator('#unlocked-status')).toBeVisible();
    } finally {
      releaseConditionalGet();
      conditionalGetGate = null;
    }
    await expect(unlockTiming).toHaveText(/^就绪 .+ · 总计 .+ · 解密 .+ · 云端库 .+$/);
    await expect(unlockPopup.locator('#unlocked-status')).toBeHidden();
  } finally {
    await context.close();
    await rm(profile, { recursive: true, force: true });
  }
});

test('restores an encrypted connection profile from Chrome Sync on a fresh profile', async () => {
  test.setTimeout(120_000);
  const profileA = await mkdtemp(resolve(tmpdir(), 'passdav-sync-a-'));
  const profileB = await mkdtemp(resolve(tmpdir(), 'passdav-sync-b-'));
  let first;
  let second;
  try {
    first = await launchExtensionContext(profileA);
    const popupUrlA = `chrome-extension://${first.extensionId}/src/popup/popup.html`;
    const optionsUrlA = `chrome-extension://${first.extensionId}/src/options/options.html#settings`;
    const popupA = await first.context.newPage();
    await popupA.goto(popupUrlA);
    await expect(popupA.locator('#setup-action')).toBeVisible();

    const optionsA = await first.context.newPage();
    await optionsA.goto(optionsUrlA);
    await optionsA.locator('#url').fill(baseUrl);
    await optionsA.locator('#kdbxPath').fill('vault.kdbx');
    await optionsA.locator('#wd-user').fill('e2e');
    await optionsA.locator('#wd-pass').fill('e2e');
    await optionsA.getByRole('button', { name: '保存连接' }).click();
    await expect(optionsA.locator('#msg')).toHaveText('连接已保存，密码库已准备好，可以解锁。');

    await popupA.reload();
    await expect(popupA.locator('#unlock-form')).toBeVisible();
    await popupA.locator('#kdbx-pass').fill(MASTER_PASSWORD);
    await popupA.locator('#unlock-submit').click();
    await expect(popupA.locator('#unlocked-view')).toBeVisible();

    await expect(optionsA.locator('#enable-connection-sync')).toBeEnabled();
    await optionsA.locator('#enable-connection-sync').click();
    await expect(optionsA.getByRole('dialog')).toBeVisible();
    await optionsA.getByRole('button', { name: '继续' }).click();
    await expect(optionsA.locator('#connection-sync-badge')).toHaveText('已开启');
    await expect(optionsA.locator('#connection-sync-status')).toContainText('上次同步：');
    const syncState = (await sendExtensionMessage(optionsA, { type: 'get-connection-sync-status' })).data;
    expect(syncState).toMatchObject({ enabled: true, hasProfile: true, ready: true });
    const stored = await optionsA.evaluate(() => chrome.storage.sync.get('passdav:connection-sync'));
    const envelope = stored['passdav:connection-sync'];
    expect(envelope).toBeTruthy();
    expect(JSON.stringify(envelope)).not.toContain(baseUrl);
    expect(JSON.stringify(envelope)).not.toContain(MASTER_PASSWORD);

    await optionsA.locator('#disable-connection-sync').click();
    await optionsA.getByRole('button', { name: '取消' }).click();
    await expect(optionsA.locator('#disable-connection-sync')).toBeChecked();
    await optionsA.locator('#disable-connection-sync').click();
    await optionsA.getByRole('button', { name: '继续' }).click();
    await expect(optionsA.locator('#enable-connection-sync')).not.toBeChecked();
    await expect(optionsA.locator('#connection-sync-badge')).toHaveText('已关闭');

    await first.context.close();
    first = null;

    second = await launchExtensionContext(profileB);
    const popupUrlB = `chrome-extension://${second.extensionId}/src/popup/popup.html`;
    const popupB = await second.context.newPage();
    await popupB.goto(popupUrlB);
    await popupB.evaluate((value) => chrome.storage.sync.set({ 'passdav:connection-sync': value }), envelope);
    await popupB.reload();
    await expect(popupB.locator('#unlock-form')).toBeVisible();
    await expect(popupB.locator('#unlock-submit')).toHaveText('恢复并解锁');
    await expect(popupB.locator('#locked-notice')).toContainText('Chrome 同步中有一份加密的连接配置');
    await popupB.locator('#kdbx-pass').fill(MASTER_PASSWORD);
    await popupB.locator('#unlock-submit').click();
    await expect(popupB.locator('#unlocked-view')).toBeVisible();

    const restoredConfig = (await sendExtensionMessage(popupB, { type: 'get-config' })).data.config;
    expect(restoredConfig).toMatchObject({
      url: baseUrl,
      kdbxPath: 'vault.kdbx',
      webdavUser: 'e2e',
      connectionSync: true,
    });
  } finally {
    await first?.context.close().catch(() => {});
    await second?.context.close().catch(() => {});
    await rm(profileA, { recursive: true, force: true });
    await rm(profileB, { recursive: true, force: true });
  }
});

test('encrypts saved WebDAV credentials locally and survives a full Chrome restart', async () => {
  test.setTimeout(120_000);
  const profile = await mkdtemp(resolve(tmpdir(), 'passdav-local-'));
  let first;
  let second;
  try {
    first = await launchExtensionContext(profile);
    const popupUrl = `chrome-extension://${first.extensionId}/src/popup/popup.html`;
    const optionsUrl = `chrome-extension://${first.extensionId}/src/options/options.html#settings`;
    const optionsPage = await first.context.newPage();
    await optionsPage.goto(optionsUrl);
    await optionsPage.locator('#url').fill(baseUrl);
    await optionsPage.locator('#kdbxPath').fill('vault.kdbx');
    await optionsPage.locator('#wd-user').fill('e2e');
    await optionsPage.locator('#wd-pass').fill('e2e');
    await optionsPage.getByRole('button', { name: '保存连接' }).click();
    await expect(optionsPage.locator('#msg')).toHaveText('连接已保存，密码库已准备好，可以解锁。');

    const popup = await first.context.newPage();
    await popup.goto(popupUrl);
    await expect(popup.locator('#unlock-form')).toBeVisible();
    await popup.locator('#kdbx-pass').fill(MASTER_PASSWORD);
    await popup.locator('#unlock-submit').click();
    await expect(popup.locator('#unlocked-view')).toBeVisible();
    await expect.poll(() => popup.evaluate(async () => Boolean(
      (await chrome.storage.local.get('passdav:local-connection'))['passdav:local-connection'],
    ))).toBe(true);
    const stored = await popup.evaluate(() => chrome.storage.local.get([
      'passdav:local-connection',
      'passdav:cred',
    ]));
    expect(stored['passdav:local-connection']).toBeTruthy();
    expect(stored['passdav:cred']).toBeUndefined();
    expect(JSON.stringify(stored['passdav:local-connection'])).not.toContain(baseUrl);
    expect(JSON.stringify(stored['passdav:local-connection'])).not.toContain(MASTER_PASSWORD);
    await first.context.close();
    first = null;

    second = await launchExtensionContext(profile);
    const popupAfterRestart = await second.context.newPage();
    await popupAfterRestart.goto(`chrome-extension://${second.extensionId}/src/popup/popup.html`);
    await expect(popupAfterRestart.locator('#unlock-form')).toBeVisible();
    await expect(popupAfterRestart.locator('#locked-notice')).toContainText('已保存的 WebDAV 凭据经过加密');
    await expect(popupAfterRestart.locator('#unlock-submit')).toHaveText('解锁');
    expect((await sendExtensionMessage(popupAfterRestart, { type: 'get-state' })).data)
      .toMatchObject({ configured: true, hasWebdavAuth: false, hasRecoverableConnection: true });

    await popupAfterRestart.locator('#kdbx-pass').fill(MASTER_PASSWORD);
    await popupAfterRestart.locator('#unlock-submit').click();
    await expect(popupAfterRestart.locator('#unlocked-view')).toBeVisible();
    expect((await sendExtensionMessage(popupAfterRestart, { type: 'get-config' })).data.config)
      .toMatchObject({ url: baseUrl, kdbxPath: 'vault.kdbx', credentialStorage: 'local' });
  } finally {
    await first?.context.close().catch(() => {});
    await second?.context.close().catch(() => {});
    await rm(profile, { recursive: true, force: true });
  }
});

async function launchExtensionContext(profile) {
  const context = await chromium.launchPersistentContext(profile, {
    headless: false,
    args: [
      `--disable-extensions-except=${EXTENSION_PATH}`,
      `--load-extension=${EXTENSION_PATH}`,
    ],
  });
  let worker = context.serviceWorkers()[0];
  if (!worker) worker = await context.waitForEvent('serviceworker');
  return { context, worker, extensionId: new URL(worker.url()).host };
}

function sendExtensionMessage(page, message) {
  return page.evaluate(
    (payload) => new Promise((resolveMessage) => chrome.runtime.sendMessage(payload, resolveMessage)),
    message,
  );
}
