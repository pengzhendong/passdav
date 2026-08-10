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

test.beforeAll(async () => {
  await ensureArgon2();
  const prepared = await prepareNewVault(MASTER_PASSWORD, 'PassDav E2E');
  vaultBytes = Buffer.from(prepared.buffer);
  currentEtag = INITIAL_ETAG;
  etagVersion = 1;
  putRequests = [];
  clear();
  loginPage = await readFile(resolve('test/login-page.html'));

  server = createServer(async (request, response) => {
    const url = new URL(request.url || '/', baseUrl);
    if (request.method === 'GET' && url.pathname === '/vault.kdbx') {
      if (request.headers['if-none-match'] === currentEtag) {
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

    const config = {
      url: baseUrl,
      kdbxPath: 'vault.kdbx',
      keyfilePath: '',
      strategy: 'remember',
      credentialStorage: 'session',
      idleTimeoutSec: 900,
      autoFillSingleTotp: false,
      autoSubmit: false,
      language: 'zh-CN',
      webdavUser: 'e2e',
    };
    const configResult = await sendExtensionMessage(popup, { type: 'save-config', config });
    expect(configResult.ok).toBe(true);
    const credentialResult = await sendExtensionMessage(popup, {
      type: 'save-credential',
      webdavUser: 'e2e',
      webdavPass: 'e2e',
    });
    expect(credentialResult.ok).toBe(true);
    await popup.reload();
    await expect(popup.locator('#unlock-form')).toBeVisible();

    const optionsPagePromise = context.waitForEvent('page');
    await popup.locator('#choose-local-keyfile').click();
    const optionsPage = await optionsPagePromise;
    await optionsPage.waitForLoadState('domcontentloaded');
    await expect(optionsPage).toHaveURL(/options\.html\?unlock-keyfile=1#security$/);
    await expect(optionsPage.locator('#panel-security')).toBeVisible();
    await expect(optionsPage.locator('#choose-unlock-keyfile')).toBeFocused();
    await optionsPage.close();

    const unlockPopup = await context.newPage();
    await unlockPopup.goto(popupUrl);
    await expect(unlockPopup.locator('#unlock-form')).toBeVisible();
    await unlockPopup.locator('#kdbx-pass').fill(MASTER_PASSWORD);
    await unlockPopup.locator('#unlock-submit').click();
    await expect(unlockPopup.locator('#unlocked-view')).toBeVisible();
    await expect(unlockPopup.locator('#search')).toBeFocused();

    const createData = await sendExtensionMessage(unlockPopup, { type: 'entry-create-data' });
    expect(createData.ok).toBe(true);
    const groupId = createData.data.groups[0].id;
    const created = await sendExtensionMessage(unlockPopup, {
      type: 'create-entry-details',
      title: 'E2E Login',
      username: 'alice',
      password: 'initial password',
      url: `${baseUrl}/login`,
      additionalUrls: [],
      notes: 'created by the extension E2E test',
      groupId,
      attributes: [{ name: 'environment', value: 'test', protected: false }],
      totpValue: '',
    });
    expect(created.ok).toBe(true);
    expect(putRequests).toHaveLength(1);
    expect(putRequests[0]).toMatchObject({ ifMatch: INITIAL_ETAG, previousEtag: INITIAL_ETAG });

    const entryId = created.data.entryId;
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

    const updated = await sendExtensionMessage(unlockPopup, {
      type: 'update-entry-details',
      entryId,
      title: 'E2E Login Updated',
      username: 'alice+updated',
      password: 'updated password',
      passwordChanged: true,
      url: `${baseUrl}/login`,
      additionalUrls: [],
      notes: 'updated by the extension E2E test',
      groupId,
      attributes: [{ name: 'environment', value: 'e2e', protected: false }],
      totpAction: 'keep',
    });
    expect(updated).toMatchObject({ ok: true, data: { updated: true } });
    expect(putRequests).toHaveLength(2);
    expect(putRequests[1].ifMatch).toBe(putRequests[0].etag);

    const password = await sendExtensionMessage(unlockPopup, {
      type: 'entry-password',
      entryId,
    });
    expect(password).toMatchObject({ ok: true, data: { password: 'updated password' } });

    const deleted = await sendExtensionMessage(unlockPopup, { type: 'delete-entry', entryId });
    expect(deleted).toMatchObject({ ok: true, data: { deleted: true, recycled: true } });
    expect(putRequests).toHaveLength(3);
    expect(putRequests[2].ifMatch).toBe(putRequests[1].etag);
    const recycleBin = await sendExtensionMessage(unlockPopup, { type: 'recycle-bin' });
    expect(recycleBin.ok).toBe(true);
    expect(recycleBin.data.entries.some((entry) => entry.id === entryId)).toBe(true);

    const restored = await sendExtensionMessage(unlockPopup, {
      type: 'restore-recycled-entry',
      entryId,
    });
    expect(restored).toMatchObject({ ok: true, data: { restored: true } });
    expect(putRequests).toHaveLength(4);
    expect(putRequests[3].ifMatch).toBe(putRequests[2].etag);
    expect(putRequests.every((request) => request.size > 0)).toBe(true);

    const login = await context.newPage();
    await login.goto(`${baseUrl}/login`);
    await expect.poll(() => login.locator('[data-passdav-icon-host]').count()).toBeGreaterThanOrEqual(1);
    const matching = await sendExtensionMessage(unlockPopup, { type: 'all-entries' });
    expect(matching.ok).toBe(true);
    expect(matching.data.entries.some(
      (entry) => entry.id === entryId && entry.username === 'alice+updated',
    )).toBe(true);
  } finally {
    await context.close();
    await rm(profile, { recursive: true, force: true });
  }
});

function sendExtensionMessage(page, message) {
  return page.evaluate(
    (payload) => new Promise((resolveMessage) => chrome.runtime.sendMessage(payload, resolveMessage)),
    message,
  );
}
