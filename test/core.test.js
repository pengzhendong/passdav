import test from 'node:test';
import assert from 'node:assert/strict';
import { matchesEntryUrl, canonicalPageUrl, normalizeUrlOrigin } from '../src/lib/url-match.js';
import { isTotpFieldName, parseTotpSeed, totpValueFromFields } from '../src/lib/totp.js';
import { assertSafeWebdavUrl, fetchKdbx, putKdbx, putNewKdbx, sameEntityTag } from '../src/lib/webdav.js';
import { canUseCacheAfterRemoteError, remoteResultUsesCache } from '../src/lib/unlock-policy.js';
import { chromeFaviconUrl, faviconFallback, faviconMimeType } from '../src/lib/favicon.js';
import { LOGIN_ICON_SVG, TOTP_ICON_SVG, calculateFieldIconSize } from '../src/content/icon-assets.js';
import {
  getPanelCopy,
  shouldFillSingleEntry,
  shouldFillSingleTotpEntry,
  totpCandidates,
} from '../src/content/panel-copy.js';
import { filterEntriesForPopup, groupEntriesForPage, sortEntriesForPage } from '../src/lib/entry-sort.js';
import { lockedViewModel, unlockInputModel } from '../src/lib/popup-state.js';
import * as store from '../src/lib/kdbx-store.js';
import { createFillSessionStore } from '../src/lib/fill-session.js';
import { createPendingCredentialStore } from '../src/lib/pending-credentials.js';
import {
  assertLocalKeyFile,
  decodeLocalKeyFileBase64,
  MAX_LOCAL_KEYFILE_BYTES,
  readLocalKeyFileBase64,
} from '../src/lib/local-keyfile.js';
import { calculateEditorWindowHeight } from '../src/lib/editor-window.js';
import { estimatePasswordStrength, generatePassword } from '../src/lib/password-generator.js';
import { addPasswordHistoryEntry, normalizePasswordHistory, PASSWORD_HISTORY_TTL_MS } from '../src/lib/password-history.js';
import { assessPassword } from '../src/lib/password-health.js';
import {
  clearArgon2Session,
  commitArgon2Session,
  consumeArgon2SessionHit,
  consumeArgon2Timings,
  ensureArgon2,
  hasArgon2Session,
  runArgon2Operation,
} from '../src/lib/argon2-inject.js';
import manifest from '../manifest.config.js';
import { FIXTURES } from './fixtures.js';
import * as credentials from '../src/lib/credentials.js';
import { CREDENTIAL_STORAGE } from '../src/lib/messages.js';
import { DEFAULT_LANGUAGE, normalizeLanguage, setLanguage, tr } from '../src/lib/i18n.js';
import { generateKeePassKeyFile, keyFileNameFromVaultPath } from '../src/lib/keyfile-generator.js';
import { readFileHandle, supportsPersistentFileHandles } from '../src/lib/local-keyfile-handle.js';
import { assertReleaseTag } from '../scripts/release-version.mjs';
import * as connectionSync from '../src/lib/connection-sync.js';
import {
  boundedLocalKeyFileBase64,
  boundedString,
  normalizeAdditionalUrls,
  requireExtensionUi,
  requirePageUrl,
} from '../src/background/message-guards.js';
import { createSerializedTaskQueue } from '../src/background/serialized-task-queue.js';
import { createVaultSessionState } from '../src/background/vault-session-state.js';
import { buildRedactedDiagnostics } from '../src/lib/diagnostics.js';
import { assertBrowserSafeKdf, assertKdbxFile } from '../src/background/unlock-controller.js';
import * as connectionSyncController from '../src/background/connection-sync.js';
import {
  createRuntimeMessenger,
  sendRuntimeData,
  sendRuntimeMessage,
  STALE_WORKER_MESSAGE,
} from '../src/lib/runtime-messaging.js';
import { indexedDB as fakeIndexedDB } from 'fake-indexeddb';
import kdbxweb from '../src/lib/kdbxweb.js';
import {
  deleteVaultBackup,
  getVaultBackup,
  listVaultBackups,
  saveVaultBackup,
} from '../src/lib/vault-cache.js';

function readFixture(name) {
  const bytes = Buffer.from(FIXTURES[name], 'base64');
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

test('kdbxweb exposes one stable API across CommonJS runtimes and browser bundlers', () => {
  assert.equal(typeof kdbxweb.ProtectedValue.fromString, 'function');
  assert.equal(typeof kdbxweb.Kdbx.load, 'function');
  assert.equal(typeof kdbxweb.CryptoEngine, 'object');
});

test('release tags are validated without mistaking a CI branch for a tag', () => {
  assert.doesNotThrow(() => assertReleaseTag('0.1.1', 'master', 'branch'));
  assert.doesNotThrow(() => assertReleaseTag('0.1.1', 'v0.1.1', 'tag'));
  assert.throws(() => assertReleaseTag('0.1.1', 'v0.1.0', 'tag'), /must match version/);
});

test('background message guards bind privileged calls to trusted extension pages', () => {
  assert.equal(
    requirePageUrl({ url: 'https://example.com/login?secret=1#fragment' }),
    'https://example.com/login',
  );
  assert.throws(() => requirePageUrl({ url: 'chrome-extension://passdav/popup.html' }), /HTTP\(S\)/);
  assert.doesNotThrow(() => requireExtensionUi(
    { url: 'chrome-extension://trusted/src/popup/popup.html' },
    'trusted',
  ));
  assert.throws(() => requireExtensionUi(
    { url: 'chrome-extension://attacker/src/popup/popup.html' },
    'trusted',
  ), /PassDav UI/);
  assert.throws(() => boundedString('x'.repeat(64 * 1024 + 1), 'value'), /too long/);
  assert.equal(boundedLocalKeyFileBase64(''), '');
  assert.deepEqual(normalizeAdditionalUrls([' https://example.com/login ', '']), [
    'https://example.com/login',
  ]);
});

test('serialized task queue preserves order, survives failures, and cancels timed-out work', async () => {
  const queue = createSerializedTaskQueue();
  const events = [];
  let releaseFirst;
  const first = queue.enqueue(async () => {
    events.push('first:start');
    await new Promise((resolveRelease) => { releaseFirst = resolveRelease; });
    events.push('first:end');
  });
  const second = queue.enqueue(async () => {
    events.push('second');
    throw new Error('expected failure');
  });
  const timedOut = queue.enqueue(() => events.push('must-not-run'), {
    timeoutMs: 5,
    timeoutMessage: 'queue busy',
  });
  const afterTimeout = queue.enqueue(() => events.push('after-timeout'));
  await new Promise((resolveDelay) => setTimeout(resolveDelay, 10));
  await assert.rejects(timedOut, /queue busy/);
  assert.deepEqual(events, ['first:start']);
  releaseFirst();
  await first;
  await assert.rejects(second, /expected failure/);
  await afterTimeout;
  await queue.enqueue(() => events.push('third'));
  assert.deepEqual(events, ['first:start', 'first:end', 'second', 'after-timeout', 'third']);
});

test('runtime messaging has consistent errors and cannot be rerouted by payload data', async () => {
  const sent = [];
  const runtime = {
    lastError: null,
    sendMessage(message, callback) {
      sent.push(message);
      callback(message.type === 'unknown'
        ? { ok: false, error: 'Unknown message: unknown' }
        : { ok: true, data: { value: 42 } });
    },
  };
  const result = await sendRuntimeMessage('expected', { type: 'attacker', extra: true }, { runtime });
  assert.deepEqual(sent[0], { type: 'expected', extra: true });
  assert.deepEqual(result, { ok: true, data: { value: 42 } });
  assert.deepEqual(await sendRuntimeData('expected', {}, { runtime }), { value: 42 });

  const trustedUiSend = createRuntimeMessenger({ runtime, staleWorkerMessage: STALE_WORKER_MESSAGE });
  assert.deepEqual(await trustedUiSend('unknown'), { ok: false, error: STALE_WORKER_MESSAGE });
  runtime.lastError = { message: 'The message port closed' };
  assert.deepEqual(await sendRuntimeMessage('expected', {}, { runtime }), {
    ok: false,
    error: 'The message port closed',
  });
  await assert.rejects(
    () => sendRuntimeData('missing', {}, { runtime: null }),
    /No response from PassDav/,
  );
});

test('Vault session state keeps operation cancellation and write access consistent', () => {
  const session = createVaultSessionState({ idleTimeoutSec: 900 });
  const first = session.beginOperation();
  assert.equal(session.isCurrent(first), true);
  assert.deepEqual(session.snapshot(true), {
    readOnly: true,
    readOnlyReason: '',
    writeError: '',
  });

  session.setWritable();
  assert.equal(session.canWrite(), true);
  assert.deepEqual(session.snapshot(true), {
    readOnly: false,
    readOnlyReason: '',
    writeError: '',
  });
  session.setReadOnly('WebDAV unavailable');
  session.setWriteError('Previous sync failed');
  assert.deepEqual(session.snapshot(true), {
    readOnly: true,
    readOnlyReason: 'WebDAV unavailable',
    writeError: 'Previous sync failed',
  });
  assert.deepEqual(session.snapshot(false), {
    readOnly: false,
    readOnlyReason: '',
    writeError: 'Previous sync failed',
  });

  session.setIdleTimeout(1200);
  session.setIdleTimeout(-1);
  assert.equal(session.getIdleTimeout(), 1200);
  session.invalidateOperations();
  assert.equal(session.isCurrent(first), false);
  assert.throws(() => session.assertCurrent(first), /cancelled/);
});

test('diagnostics report useful state without connection or Vault identifiers', () => {
  const report = buildRedactedDiagnostics({
    manifest: { version: '1.2.3', manifest_version: 3 },
    config: {
      url: 'https://secret-user:secret-pass@private.example.com/webdav',
      kdbxPath: 'personal/identity.kdbx',
      keyfilePath: 'private/vault.keyx',
      credentialStorage: 'session',
      idleTimeoutSec: 900,
      language: 'zh-CN',
    },
    session: { locked: false, readOnly: false },
    hasWebdavAuth: true,
    hasWebdavPermission: true,
    quickUnlockAvailable: true,
    generatedAt: '2026-08-10T00:00:00.000Z',
  });
  assert.equal(report.version, '1.2.3');
  assert.equal(report.connection.protocol, 'https:');
  assert.equal(report.connection.configured, true);
  assert.equal(report.security.quickUnlockAvailable, true);
  const serialized = JSON.stringify(report);
  for (const secret of [
    'private.example.com',
    'secret-user',
    'secret-pass',
    'identity.kdbx',
    'vault.keyx',
  ]) {
    assert.equal(serialized.includes(secret), false);
  }
});

test('unlock controller rejects non-KDBX data and unsafe Argon2 settings', () => {
  assert.doesNotThrow(() => assertKdbxFile(readFixture('Argon2.kdbx'), 'vault.kdbx'));
  assert.throws(
    () => assertKdbxFile(new Uint8Array([1, 2, 3]).buffer, 'login.html'),
    /not a KDBX database/,
  );
  assert.doesNotThrow(() => assertBrowserSafeKdf({
    name: 'Argon2id',
    memoryKiB: 64 * 1024,
    iterations: 41,
    parallelism: 2,
  }));
  assert.doesNotThrow(() => assertBrowserSafeKdf({
    name: 'Argon2d',
    memoryKiB: 64 * 1024,
    iterations: 97,
    parallelism: 8,
  }));
  assert.throws(() => assertBrowserSafeKdf({
    name: 'Argon2id',
    memoryKiB: 512 * 1024,
    iterations: 3,
    parallelism: 2,
  }), /freeze or crash/);
  assert.throws(() => assertBrowserSafeKdf({
    name: 'Argon2d',
    memoryKiB: 128 * 1024,
    iterations: 80,
    parallelism: 8,
  }), (error) => {
    assert.equal(error.code, 'KDF_TOO_EXPENSIVE');
    assert.match(error.message, /freeze or crash/);
    assert.match(error.technicalDetails, /estimated work/);
    return true;
  });
});

test('interface language defaults to Chinese and preserves English as an option', () => {
  assert.equal(DEFAULT_LANGUAGE, 'zh-CN');
  assert.equal(normalizeLanguage('unknown'), 'zh-CN');
  setLanguage('zh-CN');
  assert.equal(tr('Settings'), '设置');
  assert.equal(tr('entriesCount', { count: 3 }), '3 个条目');
  setLanguage('en');
  assert.equal(tr('Settings'), 'Settings');
  assert.equal(tr('entriesCount', { count: 3 }), '3 entries');
  setLanguage(DEFAULT_LANGUAGE);
});

test('pending credentials survive navigation in one tab and still require its token', () => {
  let currentTime = 1_000;
  let tokenNumber = 0;
  const pending = createPendingCredentialStore({
    ttlMs: 60_000,
    now: () => currentTime,
    tokenFactory: () => `token-${++tokenNumber}`,
  });
  const binding = { tabId: 7, frameId: 0, origin: 'https://example.com' };
  const id = pending.issue(binding, {
    username: 'alice',
    password: 'correct horse battery staple',
    url: 'https://example.com/login',
  });

  assert.equal(id, 'token-1');
  assert.deepEqual(pending.peek(binding), {
    id,
    expiresAt: 61_000,
    username: 'alice',
    password: 'correct horse battery staple',
    url: 'https://example.com/login',
  });
  assert.equal(pending.get('wrong-token', binding), null);
  assert.equal(pending.get(id, { ...binding, tabId: 8 }), null);
  assert.ok(pending.get(id, { ...binding, frameId: 1 }));
  assert.ok(pending.get(id, { ...binding, origin: 'https://www.example.com' }));
  assert.equal(pending.delete(id, { ...binding, tabId: 8 }), false);
  assert.ok(pending.get(id, binding));

  currentTime += 60_000;
  assert.equal(pending.get(id, binding), null);
});

test('pending credentials can be explicitly discarded or cleared with their tab', () => {
  const pending = createPendingCredentialStore({ tokenFactory: () => 'one-time-token' });
  const binding = { tabId: 12, frameId: 0, origin: 'https://example.com' };

  const firstId = pending.issue(binding, { username: 'alice', password: 'one', url: binding.origin });
  assert.equal(pending.delete(firstId, binding), true);
  assert.equal(pending.peek(binding), null);

  pending.issue(binding, { username: 'alice', password: 'two', url: binding.origin });
  pending.clearTab(99);
  assert.ok(pending.peek(binding));
  pending.clearTab(binding.tabId);
  assert.equal(pending.peek(binding), null);
});

test('extension CSP permits packaged WebAssembly without permitting JavaScript eval', () => {
  const csp = manifest.content_security_policy.extension_pages;
  assert.match(csp, /'wasm-unsafe-eval'/);
  assert.doesNotMatch(csp, /(?<!wasm-)'unsafe-eval'/);
  assert.ok(manifest.permissions.includes('favicon'));
  assert.equal(manifest.permissions.includes('activeTab'), false);
  assert.ok(manifest.host_permissions.includes('https://*/*'));
  assert.ok(manifest.host_permissions.includes('http://*/*'));
  assert.equal(manifest.optional_host_permissions, undefined);
  assert.equal(manifest.content_scripts.length, 1);
  assert.deepEqual(manifest.content_scripts[0].matches, ['https://*/*', 'http://*/*']);
  // The production build adds the classic content bundle after CRXJS finishes.
  assert.equal(manifest.content_scripts[0].js, undefined);
  assert.equal(manifest.content_scripts[0].run_at, 'document_idle');
  assert.equal(manifest.content_scripts[0].all_frames, true);
  assert.equal(manifest.web_accessible_resources[0].use_dynamic_url, true);
  assert.equal(manifest.action.default_popup, 'src/popup/popup.html');
});

test('field icons contain valid SVG colors and use bounded dynamic sizing', () => {
  for (const dataUrl of [LOGIN_ICON_SVG, TOTP_ICON_SVG]) {
    assert.match(dataUrl, /^data:image\/svg\+xml,/);
    const svg = decodeURIComponent(dataUrl.slice(dataUrl.indexOf(',') + 1));
    assert.match(svg, /#[0-9A-F]{6}/i);
    assert.doesNotMatch(svg, /%23[0-9A-F]{6}/i);
  }
  assert.equal(calculateFieldIconSize(12), 14);
  assert.equal(calculateFieldIconSize(24), 20);
  assert.equal(calculateFieldIconSize(40), 24);

  const totpSvg = decodeURIComponent(TOTP_ICON_SVG.slice(TOTP_ICON_SVG.indexOf(',') + 1));
  assert.match(totpSvg, /data-icon="totp"/);
  assert.equal((totpSvg.match(/<circle /g) || []).length, 3);
});

test('field panel distinguishes a locked vault from no matching entries', () => {
  assert.deepEqual(getPanelCopy(0, { locked: true }), {
    header: 'PassDav — locked',
    hint: 'Unlock PassDav from the toolbar to view matching entries.',
  });
  assert.equal(getPanelCopy(0).header, 'PassDav — no match');
  assert.equal(getPanelCopy(0, { error: 'Worker stopped' }).header, 'PassDav — unavailable');
});

test('field icon fills directly only for one available matching entry', () => {
  assert.equal(shouldFillSingleEntry(1), true);
  assert.equal(shouldFillSingleEntry(0), false);
  assert.equal(shouldFillSingleEntry(2), false);
  assert.equal(shouldFillSingleEntry(1, { locked: true }), false);
  assert.equal(shouldFillSingleEntry(1, { error: 'Worker stopped' }), false);
});

test('TOTP selection filters configured accounts and never treats multiple accounts as one', () => {
  const entries = [
    { id: 'first', username: 'one', hasTotp: true },
    { id: 'second', username: 'two', hasTotp: false },
    { id: 'third', username: 'three', hasTotp: true },
  ];
  const candidates = totpCandidates(entries);
  assert.deepEqual(candidates.map((entry) => entry.id), ['first', 'third']);
  assert.equal(shouldFillSingleTotpEntry(entries), false);
  assert.equal(shouldFillSingleTotpEntry([candidates[0]]), true);
  assert.equal(shouldFillSingleTotpEntry([{ id: 'missing', hasTotp: false }]), false);
  assert.equal(shouldFillSingleTotpEntry([candidates[0]], { locked: true }), false);
});

test('URL matching ignores paths but preserves origin and subdomain boundaries', () => {
  assert.equal(matchesEntryUrl('https://example.com', 'https://login.example.com/sign-in'), false);
  assert.equal(matchesEntryUrl('https://login.example.com', 'https://example.com/sign-in'), false);
  assert.equal(matchesEntryUrl('https://example.com/login', 'https://example.com/login/next'), true);
  assert.equal(matchesEntryUrl('https://example.com/login', 'https://example.com/account'), true);
  assert.equal(matchesEntryUrl('https://example.com/login/*', 'https://example.com/login/step-2'), true);
  assert.equal(matchesEntryUrl('https://www.example.com/login', 'https://example.com/account'), true);
  assert.equal(matchesEntryUrl('http://example.com', 'https://example.com'), false);
  assert.equal(matchesEntryUrl('https://example.com:8443', 'https://example.com:9443'), false);
  assert.equal(matchesEntryUrl('https://example.com', 'https://example.com:8443'), false);
  assert.equal(matchesEntryUrl('https://*.example.com', 'https://example.com'), true);
  assert.equal(matchesEntryUrl('https://*.example.com', 'https://login.example.com'), true);
  assert.equal(normalizeUrlOrigin('github.com/login?next=/settings#form'), 'https://github.com');
  assert.equal(normalizeUrlOrigin('https://example.com:8443/account'), 'https://example.com:8443');
  assert.equal(canonicalPageUrl('https://example.com/path?a=secret#fragment'), 'https://example.com/path');
});

test('favicon URLs stay local and omit URL credentials and query secrets', () => {
  const result = chromeFaviconUrl(
    'https://user:secret@example.com/private/login?token=hidden',
    (path) => `chrome-extension://passdav${path}`,
  );
  const favicon = new URL(result);
  assert.equal(favicon.origin, 'null');
  assert.equal(favicon.pathname, '/_favicon/');
  assert.equal(favicon.searchParams.get('pageUrl'), 'https://example.com/private/login');
  assert.equal(favicon.searchParams.get('size'), '32');
  assert.equal(chromeFaviconUrl('javascript:alert(1)', (path) => path), null);
});

test('favicon fallbacks are deterministic and embedded icons allow passive raster formats only', () => {
  assert.deepEqual(
    faviconFallback('https://accounts.github.com/login', 'Personal account'),
    faviconFallback('https://accounts.github.com/other', 'Different title'),
  );
  assert.equal(faviconFallback('https://accounts.github.com/login').label, 'G');
  assert.equal(faviconFallback('', 'My account').label, 'M');
  assert.equal(faviconMimeType(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), 'image/png');
  assert.equal(faviconMimeType(new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"/>')), null);
  assert.equal(faviconMimeType(new Uint8Array([1, 2, 3, 4])), null);
});

test('popup entries put active-site matches first and sort each section naturally', () => {
  const entries = [
    { id: '4', title: '', username: 'nobody', url: 'https://other.example' },
    { id: '3', title: 'Zulu', username: 'z', url: 'https://other.example' },
    { id: '2', title: 'Account 10', username: 'b', url: 'https://example.com' },
    { id: '1', title: 'Account 2', username: 'a', url: 'https://login.example.com/sign-in' },
    { id: '5', title: 'Alpha', username: 'a', url: 'https://other.example' },
  ];

  const sorted = sortEntriesForPage(entries, 'https://login.example.com/sign-in');
  assert.deepEqual(sorted.map((entry) => entry.id), ['1', '2', '5', '3', '4']);
  assert.deepEqual(entries.map((entry) => entry.id), ['4', '3', '2', '1', '5'], 'source list is not mutated');
});

test('popup preserves KeePass groups with root and shallower groups first', () => {
  const grouped = groupEntriesForPage([
    { id: '0', title: 'Root', group: 'Vault', url: 'https://other.example' },
    { id: '1', title: 'Other', group: 'Vault/Personal', url: 'https://other.example' },
    { id: '2', title: 'Work 10', group: 'Vault/Work', url: 'https://example.com' },
    { id: '3', title: 'Work 2', group: 'Vault/Work', url: 'https://login.example.com' },
    { id: '4', title: 'Shop', group: 'Vault/Shopping', url: 'https://shop.example' },
  ], 'https://login.example.com/sign-in');

  assert.deepEqual(grouped.map((group) => group.path), [
    'Vault',
    'Vault/Personal',
    'Vault/Shopping',
    'Vault/Work',
  ]);
  assert.deepEqual(grouped[3].entries.map((entry) => entry.id), ['3', '2']);
});

test('popup defaults to the active site, falls back to all entries, and searches the whole Vault', () => {
  const entries = [
    { id: '1', title: 'Current', username: 'one', group: 'Vault', url: 'https://example.com' },
    { id: '2', title: 'Other', username: 'two', group: 'Vault/Work', url: 'https://other.example' },
    { id: '3', title: 'Same host path', username: 'three', group: 'Vault', url: 'https://login.example.com/account' },
  ];
  assert.deepEqual(
    filterEntriesForPopup(entries, 'https://login.example.com/sign-in').map((entry) => entry.id),
    ['3'],
  );
  assert.deepEqual(
    filterEntriesForPopup(entries, 'https://login.example.com/sign-in', 'Other').map((entry) => entry.id),
    ['2'],
  );
  assert.deepEqual(
    filterEntriesForPopup(entries, 'https://unknown.example/sign-in').map((entry) => entry.id),
    ['1', '2', '3'],
  );
  assert.deepEqual(filterEntriesForPopup(entries, '').map((entry) => entry.id), ['1', '2', '3']);
});

test('locked popup stays quiet when ready and exposes one unlock action', () => {
  assert.deepEqual(lockedViewModel({ configured: true, hasWebdavAuth: true }), {
    canUnlock: true,
    message: '',
    tone: 'info',
    showSettings: false,
  });
  assert.equal(lockedViewModel({ configured: false }).canUnlock, false);
  assert.equal(lockedViewModel({ configured: true, hasWebdavAuth: false }).showSettings, true);
  assert.equal(lockedViewModel({
    configured: true,
    hasWebdavAuth: true,
    hasWebdavPermission: false,
  }).canUnlock, false);
  assert.equal(lockedViewModel({
    configured: false,
    hasSyncedProfile: true,
  }).canUnlock, true);
  assert.deepEqual(lockedViewModel({
    configured: true,
    hasWebdavAuth: false,
    hasWebdavPermission: true,
    hasRecoverableConnection: true,
  }), {
    canUnlock: true,
    message: 'Saved WebDAV credentials are encrypted. Enter the Vault master password to unlock.',
    tone: 'info',
    showSettings: false,
  });
  assert.equal(lockedViewModel({
    configured: false,
    hasRecoverableConnection: true,
  }).canUnlock, true);
  assert.deepEqual(unlockInputModel({ locked: true, quickUnlockAvailable: true }), {
    label: 'KDBX master password (optional)',
    placeholder: 'Leave blank to use quick unlock',
    button: 'Unlock',
  });
  assert.deepEqual(unlockInputModel({
    locked: true,
    configured: false,
    hasSyncedProfile: true,
  }), {
    label: 'KDBX master password',
    placeholder: '',
    button: 'Restore and unlock',
  });
});

test('TOTP parser accepts otpauth, otp bare aliases, and bare base32', () => {
  const uri = parseTotpSeed('otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256');
  assert.equal(uri?.secret.length, 10);
  assert.equal(uri?.digits, 8);
  assert.equal(uri?.period, 60);
  assert.equal(uri?.algo, 'SHA256');

  const bareOtp = parseTotpSeed('otp://JBSWY3DPEHPK3PXP');
  const bareBase32 = parseTotpSeed('JBSW Y3DP EHPK 3PXP');
  assert.equal(bareOtp?.secret.length, 10);
  assert.equal(bareBase32?.secret.length, 10);
  assert.equal(parseTotpSeed('otpauth://hotp/Example?secret=JBSWY3DPEHPK3PXP&counter=1'), null);
  assert.equal(parseTotpSeed('not-a-secret!'), null);
});

test('KeePass structured TimeOtp fields are recognized and preserve their settings', () => {
  const readFields = (fields) => (name) => fields[name] || '';
  const base32 = totpValueFromFields(readFields({
    'TimeOtp-Secret-Base32': 'JBSW Y3DP EHPK 3PXP',
    'TimeOtp-Length': '8',
    'TimeOtp-Period': '60',
    'TimeOtp-Algorithm': 'HMAC-SHA-256',
  }));
  const parsedBase32 = parseTotpSeed(base32);
  assert.equal(parsedBase32?.secret.length, 10);
  assert.equal(parsedBase32?.digits, 8);
  assert.equal(parsedBase32?.period, 60);
  assert.equal(parsedBase32?.algo, 'SHA256');

  const expected = Array.from(new TextEncoder().encode('12345678901234567890'));
  for (const fields of [
    { 'TimeOtp-Secret': '12345678901234567890' },
    { 'TimeOtp-Secret-Hex': '3132333435363738393031323334353637383930' },
    { 'TimeOtp-Secret-Base64': 'MTIzNDU2Nzg5MDEyMzQ1Njc4OTA=' },
  ]) {
    const parsed = parseTotpSeed(totpValueFromFields(readFields(fields)));
    assert.deepEqual(Array.from(parsed?.secret || []), expected);
  }

  assert.equal(isTotpFieldName('TimeOtp-Secret-Base32'), true);
  assert.equal(isTotpFieldName('TimeOtp-Period'), true);
  assert.equal(isTotpFieldName('Account ID'), false);
});

test('KeeOTP TOTP Seed and TOTP Settings fields are recognized', () => {
  const fields = {
    'TOTP Seed': 'JBSW Y3DP EHPK 3PXP',
    'TOTP Settings': '30;6',
  };
  const raw = totpValueFromFields((name) => fields[name] || '');
  const parsed = parseTotpSeed(raw);
  assert.equal(parsed?.secret.length, 10);
  assert.equal(parsed?.period, 30);
  assert.equal(parsed?.digits, 6);
  assert.equal(parsed?.algo, 'SHA1');
  assert.equal(isTotpFieldName('TOTP Seed'), true);
  assert.equal(isTotpFieldName('TOTP Settings'), true);

  const steamFields = { 'TOTP Seed': fields['TOTP Seed'], 'TOTP Settings': '30;S' };
  assert.equal(totpValueFromFields((name) => steamFields[name] || ''), '');
});

test('WebDAV requires HTTPS except for local development endpoints', async () => {
  assert.equal(assertSafeWebdavUrl('https://dav.example.com/vault.kdbx'), 'https://dav.example.com/vault.kdbx');
  assert.equal(assertSafeWebdavUrl('http://localhost:8080/vault.kdbx'), 'http://localhost:8080/vault.kdbx');
  assert.throws(() => assertSafeWebdavUrl('http://dav.example.com/vault.kdbx'), /HTTPS/);
  assert.throws(() => assertSafeWebdavUrl('https://user:pass@dav.example.com/vault.kdbx'), /credentials/);
  await assert.rejects(putKdbx('https://dav.example.com/vault.kdbx', {}, new ArrayBuffer(0), null), /ETag/);
});

test('WebDAV uses ETag conditional GET and recognizes an unchanged encrypted vault', async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  let requestOptions;
  globalThis.fetch = async (_url, options) => {
    requestOptions = options;
    return new Response(null, { status: 304, headers: { etag: '"vault-v1"' } });
  };

  const result = await fetchKdbx(
    'https://dav.example.com/vault.kdbx',
    { user: 'user', pass: 'password' },
    '"vault-v1"',
  );
  assert.equal(requestOptions.headers['If-None-Match'], '"vault-v1"');
  assert.equal(result.notModified, true);
  assert.equal(result.buffer, null);
  assert.equal(result.etag, '"vault-v1"');
  assert.equal(sameEntityTag('W/"vault-v1"', '"vault-v1"'), true);
  assert.equal(sameEntityTag('"vault-v1"', '"vault-v2"'), false);
});

test('new WebDAV vault creation refuses existing files and uses If-None-Match', async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; });
  const calls = [];
  globalThis.fetch = async (_url, options) => {
    calls.push(options);
    if (options.method === 'HEAD') return new Response(null, { status: 404 });
    return new Response(null, { status: 201, headers: { etag: '"new-vault"' } });
  };
  const created = await putNewKdbx(
    'https://dav.example.com/new.kdbx',
    { user: 'user', pass: 'password' },
    new ArrayBuffer(8),
  );
  assert.equal(calls.length, 2);
  assert.equal(calls[1].method, 'PUT');
  assert.equal(calls[1].headers['If-None-Match'], '*');
  assert.equal(created.etag, '"new-vault"');

  globalThis.fetch = async () => new Response(null, { status: 200 });
  await assert.rejects(
    putNewKdbx('https://dav.example.com/existing.kdbx', { user: 'user', pass: 'password' }, new ArrayBuffer(8)),
    /already exists/,
  );
});

test('local-first unlock reuses cache only for confirmed or transient-safe cases', () => {
  const cached = { buffer: new ArrayBuffer(8), etag: '"vault-v1"' };
  assert.equal(remoteResultUsesCache(cached, { notModified: true, etag: '"vault-v1"' }), true);
  assert.equal(remoteResultUsesCache(cached, { notModified: false, etag: 'W/"vault-v1"' }), true);
  assert.equal(remoteResultUsesCache(cached, { notModified: false, etag: '"vault-v2"' }), false);

  assert.equal(canUseCacheAfterRemoteError(cached, false, { isNetworkError: true }), true);
  assert.equal(canUseCacheAfterRemoteError(cached, false, { status: 503 }), true);
  assert.equal(canUseCacheAfterRemoteError(cached, false, { status: 401 }), false);
  assert.equal(canUseCacheAfterRemoteError(cached, true, { isNetworkError: true }), false);
});

test('local key files encode and decode exactly and reject malformed or oversized input', async () => {
  const source = new Uint8Array(readFixture('demo.key'));
  const encoded = Buffer.from(source).toString('base64');
  const file = new Blob([source]);
  assert.equal(assertLocalKeyFile(file), file);
  assert.equal(await readLocalKeyFileBase64(file), encoded);
  assert.deepEqual(new Uint8Array(decodeLocalKeyFileBase64(encoded)), source);
  assert.throws(() => decodeLocalKeyFileBase64('===='), /could not be read/);
  assert.equal(decodeLocalKeyFileBase64(''), null);
  assert.throws(
    () => decodeLocalKeyFileBase64('A'.repeat(Math.ceil(MAX_LOCAL_KEYFILE_BYTES / 3) * 4 + 8)),
    /10 MB/,
  );
  assert.throws(() => assertLocalKeyFile(new Blob([])), /empty/);
  assert.throws(
    () => assertLocalKeyFile({ size: MAX_LOCAL_KEYFILE_BYTES + 1, arrayBuffer() {} }),
    /10 MB/,
  );
});

test('remembered key file handles require permission and expose no stored file bytes', async () => {
  assert.equal(supportsPersistentFileHandles({ showOpenFilePicker() {}, indexedDB: {} }), true);
  assert.equal(supportsPersistentFileHandles({ indexedDB: {} }), false);
  let requested = 0;
  const file = { name: 'vault.keyx', size: 128 };
  const handle = {
    kind: 'file',
    name: file.name,
    async queryPermission() { return 'prompt'; },
    async requestPermission() { requested += 1; return 'granted'; },
    async getFile() { return file; },
  };
  assert.deepEqual(await readFileHandle(handle), { file: null, permission: 'prompt' });
  assert.deepEqual(await readFileHandle(handle, { requestPermission: true }), {
    file,
    permission: 'granted',
  });
  assert.equal(requested, 1);
});

test('entry editor height follows content with screen-aware minimum and maximum bounds', () => {
  assert.equal(calculateEditorWindowHeight({ contentHeight: 300, availableHeight: 900 }), 420);
  assert.equal(calculateEditorWindowHeight({ contentHeight: 540, frameHeight: 30, availableHeight: 900 }), 570);
  assert.equal(calculateEditorWindowHeight({ contentHeight: 900, availableHeight: 900 }), 760);
  assert.equal(calculateEditorWindowHeight({ contentHeight: 900, availableHeight: 650 }), 626);
});

test('KDBX store reads fields, supports keyfiles, and serializes ArrayBuffer', async () => {
  await ensureArgon2();
  const kdf = store.inspectVaultKdf(readFixture('Argon2.kdbx'));
  assert.equal(kdf.name, 'Argon2d');
  assert.ok(kdf.memoryKiB > 0);
  assert.ok(kdf.iterations > 0);
  const prepared = await store.prepareVault(
    readFixture('Argon2.kdbx'),
    'demo',
    readFixture('demo.key'),
  );
  assert.equal(store.isLoaded(), false, 'preparing must not expose the candidate vault');
  store.activateVault(prepared);
  assert.equal(store.isLoaded(), true);
  store.clear();
  await store.loadVault(
    readFixture('Argon2.kdbx'),
    'demo',
    readFixture('demo.key'),
  );
  assert.ok(store.getAllEntries().length > 0);
  const summaries = store.getAllEntrySummaries();
  assert.equal('password' in summaries[0], false);
  const manualId = await store.addEntry({
    title: 'manual entry',
    username: 'manual-user',
    password: 'manual-password',
    url: 'https://manual.example/login',
    additionalUrls: ['https://accounts.manual.example/sign-in'],
    notes: 'created from the trusted editor',
    groupId: store.getGroups()[0]?.id,
    totp: 'JBSWY3DPEHPK3PXP',
    attributes: [{ name: 'Account ID', value: 'abc-123', protected: true }],
  });
  const manualEntry = store.getEntryById(manualId);
  assert.equal(manualEntry?.notes, 'created from the trusted editor');
  assert.equal(manualEntry?.totp, 'JBSWY3DPEHPK3PXP');
  assert.equal(manualEntry?.url, 'https://manual.example');
  assert.deepEqual(manualEntry?.additionalUrls, ['https://accounts.manual.example']);
  assert.equal(store.entryMatchesUrl(manualId, 'https://accounts.manual.example/sign-in'), true);
  assert.deepEqual(store.getEntryAdditionalAttributes(manualId), [
    { name: 'Account ID', value: 'abc-123', protected: true },
  ]);
  await store.deleteEntryToRecycleBin(manualId);
  assert.equal(store.getAllEntrySummaries().some((entry) => entry.id === manualId), false);
  assert.equal(store.getGroups().some((group) => /recycle bin/i.test(group.path)), false);
  assert.equal(store.entryMatchesUrl(manualId, 'https://manual.example/login'), false);
  assert.equal(store.getEntryById(manualId), null);
  assert.equal(store.getEntryAdditionalAttributes(manualId), null);
  assert.equal(store.getEntryMetadata(manualId), null);
  assert.equal(store.getRecycledEntrySummaries().some((entry) => entry.id === manualId), true);
  await store.restoreRecycledEntry(manualId);
  assert.equal(store.getEntryById(manualId)?.title, 'manual entry');
  await store.deleteEntryToRecycleBin(manualId);
  const addedId = await store.addEntry({
    title: 'passdav round trip',
    username: 'before',
    password: 'secret',
    url: 'https://example.com/login',
  });
  const originalGroupId = store.getEntryById(addedId).groupId;
  const targetGroup = store.getGroups().find((group) => group.id !== originalGroupId);
  await store.updateEntry(addedId, {
    title: 'edited entry',
    username: 'after',
    password: 'changed secret',
    url: 'https://example.com/account',
    notes: 'A useful note',
    additionalUrls: ['https://signin.example.net/auth'],
    ...(targetGroup ? { groupId: targetGroup.id } : {}),
  });
  const edited = store.getEntryById(addedId);
  assert.equal(edited.title, 'edited entry');
  assert.equal(edited.username, 'after');
  assert.equal(edited.password, 'changed secret');
  assert.equal(edited.url, 'https://example.com');
  assert.equal(edited.notes, 'A useful note');
  assert.deepEqual(edited.additionalUrls, ['https://signin.example.net']);
  assert.equal(store.entryMatchesUrl(addedId, 'https://signin.example.net/auth'), true);
  if (targetGroup) assert.equal(edited.groupId, targetGroup.id);
  const metadata = store.getEntryMetadata(addedId);
  assert.equal(metadata.uuid.base64, addedId);
  assert.match(metadata.uuid.hex, /^[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}$/);
  assert.equal(metadata.groupUuid.base64, edited.groupId);
  assert.match(metadata.createdAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.match(metadata.modifiedAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(metadata.attachments.length, 0);
  assert.equal(typeof metadata.historyCount, 'number');
  await store.addEntryAttachments(addedId, [{
    name: 'recovery.txt',
    base64: Buffer.from('offline recovery note').toString('base64'),
  }]);
  assert.equal(store.getEntryMetadata(addedId).attachments[0].name, 'recovery.txt');
  assert.equal(
    Buffer.from(store.getEntryAttachment(addedId, 'recovery.txt').base64, 'base64').toString(),
    'offline recovery note',
  );
  await store.updateEntry(addedId, {
    attributes: [
      { name: 'Account ID', value: '12345', protected: false },
      { name: 'Recovery PIN', value: '9876', protected: true },
    ],
  });
  assert.deepEqual(store.getEntryAdditionalAttributes(addedId), [
    { name: 'Account ID', value: '12345', protected: false },
    { name: 'Recovery PIN', value: '9876', protected: true },
  ]);
  await assert.rejects(
    () => store.updateEntry(addedId, {
      attributes: [{ name: 'Password', value: 'must not shadow the standard field', protected: false }],
    }),
    /managed by PassDav/,
  );
  await store.setEntryTotp(addedId, 'JBSWY3DPEHPK3PXP');
  assert.equal(store.getAllEntrySummaries().find((entry) => entry.id === addedId)?.hasTotp, true);
  assert.match((await store.getTotpForEntry(addedId)).code, /^\d{6}$/);
  const clonedId = await store.cloneEntry(addedId, {
    title: 'cloned entry',
    username: 'clone-user',
    url: 'https://clone.example/account',
    additionalUrls: ['https://signin.clone.example/login'],
    notes: 'Changed before creating the clone',
    groupId: edited.groupId,
    attributes: store.getEntryAdditionalAttributes(addedId),
  });
  const cloned = store.getEntryById(clonedId);
  assert.notEqual(clonedId, addedId);
  assert.equal(cloned.title, 'cloned entry');
  assert.equal(cloned.username, 'clone-user');
  assert.equal(cloned.password, 'changed secret', 'the source password is copied inside the store');
  assert.equal(cloned.totp, 'JBSWY3DPEHPK3PXP');
  assert.equal(cloned.url, 'https://clone.example');
  assert.deepEqual(cloned.additionalUrls, ['https://signin.clone.example']);
  assert.equal(cloned.notes, 'Changed before creating the clone');
  assert.deepEqual(store.getEntryAdditionalAttributes(clonedId), [
    { name: 'Account ID', value: '12345', protected: false },
    { name: 'Recovery PIN', value: '9876', protected: true },
  ]);
  assert.equal(store.getEntryMetadata(clonedId).attachments[0].name, 'recovery.txt');
  assert.equal(store.getEntryMetadata(clonedId).historyCount, 0);
  assert.ok(store.getEntryMetadata(addedId).historyCount > 0, 'the source history remains untouched');
  const saved = await store.serializeVault();
  assert.equal(saved.buffer instanceof ArrayBuffer, true);
  assert.ok(saved.buffer.byteLength > 0);
  store.clear();
  await store.loadVault(saved.buffer, 'demo', readFixture('demo.key'));
  const reopened = store.getEntryById(addedId);
  assert.equal(store.getAllEntrySummaries().some((entry) => entry.id === manualId), false);
  assert.equal(reopened?.title, 'edited entry');
  assert.equal(reopened?.username, 'after');
  assert.equal(reopened?.password, 'changed secret');
  assert.equal(reopened?.url, 'https://example.com');
  assert.equal(reopened?.notes, 'A useful note');
  assert.deepEqual(reopened?.additionalUrls, ['https://signin.example.net']);
  assert.equal(store.getEntryMetadata(addedId).attachments[0].name, 'recovery.txt');
  if (targetGroup) assert.equal(reopened?.groupId, targetGroup.id);
  assert.deepEqual(store.getEntryAdditionalAttributes(addedId), [
    { name: 'Account ID', value: '12345', protected: false },
    { name: 'Recovery PIN', value: '9876', protected: true },
  ]);
  await store.updateEntry(addedId, {
    attributes: [{ name: 'Recovery PIN', value: '0000', protected: true }],
  });
  assert.deepEqual(store.getEntryAdditionalAttributes(addedId), [
    { name: 'Recovery PIN', value: '0000', protected: true },
  ]);
  assert.equal(store.getAllEntrySummaries().find((entry) => entry.id === addedId)?.hasTotp, true);
  await store.setEntryTotp(addedId, '');
  assert.equal(store.getAllEntrySummaries().find((entry) => entry.id === addedId)?.hasTotp, false);
  await store.removeEntryAttachment(addedId, 'recovery.txt');
  assert.equal(store.getEntryMetadata(addedId).attachments.length, 0);

  const historyId = await store.addEntry({
    title: 'history original', username: 'history-user', password: 'history-secret', url: 'https://history.example',
  });
  await store.updateEntry(historyId, { title: 'history current', password: 'changed-history-secret' });
  const history = store.getEntryHistory(historyId);
  assert.equal(history[0].title, 'history original');
  await store.restoreEntryHistory(historyId, history[0].index, history[0].modifiedAt);
  assert.equal(store.getEntryById(historyId).title, 'history original');
  assert.ok(store.getEntryHistory(historyId).length >= 2);

  const reusedId = await store.addEntry({
    title: 'reused password', username: 'duplicate', password: 'changed secret', url: 'https://duplicate.example',
  });
  const report = store.getPasswordHealthReport(new Date('2030-01-01T00:00:00Z'));
  assert.ok(report.reused >= 2);
  assert.ok(report.issues.some((item) => item.id === reusedId && item.kinds.includes('reused')));
  await assert.rejects(() =>
    store.loadVault(readFixture('Argon2.kdbx'), 'wrong password', readFixture('demo.key')));
  assert.equal(store.isLoaded(), true);
  store.clear();
});

test('new databases use browser-safe Argon2id settings and can be reopened', async () => {
  await ensureArgon2();
  const created = await store.prepareNewVault('a long test passphrase', 'Test Vault');
  const kdf = store.inspectVaultKdf(created.buffer);
  assert.deepEqual(
    { name: kdf.name, memoryKiB: kdf.memoryKiB, iterations: kdf.iterations, parallelism: kdf.parallelism },
    { name: 'Argon2id', memoryKiB: 64 * 1024, iterations: 3, parallelism: 2 },
  );
  const iconId = kdbxweb.KdbxUuid.random();
  const iconBytes = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
    'base64',
  );
  created.db.meta.customIcons.set(iconId.id, {
    data: iconBytes.buffer.slice(iconBytes.byteOffset, iconBytes.byteOffset + iconBytes.byteLength),
  });
  const iconEntry = created.db.createEntry(created.db.getDefaultGroup());
  iconEntry.fields.set('Title', 'Embedded icon');
  iconEntry.fields.set('URL', 'https://icon.example');
  iconEntry.customIcon = iconId;
  const legacyEntry = created.db.createEntry(created.db.getDefaultGroup());
  legacyEntry.fields.set('Title', 'Legacy paths');
  legacyEntry.fields.set('URL', 'https://github.com/login?next=/settings#form');
  legacyEntry.fields.set('KP2A_URL', 'https://github.com/session');
  legacyEntry.fields.set('KP2A_URL_1', 'https://gist.github.com/auth');
  legacyEntry.pushHistory();
  legacyEntry.fields.set('URL', 'https://github.com/settings/password');
  store.activateVault(created);
  assert.equal(store.isLoaded(), true);
  const popupData = store.getAllEntrySummariesForUi();
  const iconSummary = popupData.entries.find((entry) => entry.title === 'Embedded icon');
  assert.equal(iconSummary.customIconId, iconId.id);
  assert.match(popupData.customIcons[iconId.id], /^data:image\/png;base64,/);
  assert.deepEqual(store.previewUrlOriginNormalization(), { entries: 1, revisions: 1 });
  const normalized = store.normalizeAllEntryUrlsToOrigins();
  assert.equal(normalized.entries, 1);
  assert.equal(normalized.revisions, 1);
  assert.equal(store.getEntryById(legacyEntry.uuid.id).url, 'https://github.com');
  assert.deepEqual(store.getEntryById(legacyEntry.uuid.id).additionalUrls, ['https://gist.github.com']);
  assert.equal(legacyEntry.history[0].fields.get('URL').getText(), 'https://github.com');
  assert.deepEqual(store.previewUrlOriginNormalization(), { entries: 0, revisions: 0 });
  store.clear();
  await store.loadVault(created.buffer, 'a long test passphrase');
  assert.equal(store.isLoaded(), true);
  store.clear();
});

test('WebDAV three-way merge accepts disjoint changes and rejects same-entry changes', async () => {
  await ensureArgon2();
  const password = 'three way merge test passphrase';
  const created = await store.prepareNewVault(password, 'Merge Test');
  store.activateVault(created);
  const localId = await store.addEntry({
    title: 'local base', username: 'local', password: 'local-secret', url: 'https://local.example',
  });
  const remoteId = await store.addEntry({
    title: 'remote base', username: 'remote', password: 'remote-secret', url: 'https://remote.example',
  });
  const base = await store.serializeVault();

  const localCandidate = await store.prepareVault(base.buffer.slice(0), password);
  const remoteCandidate = await store.prepareVault(base.buffer.slice(0), password);
  store.activateVault(localCandidate);
  await store.updateEntry(localId, { title: 'local changed' });
  const remoteEntry = [...remoteCandidate.db.getDefaultGroup().allEntries()]
    .find((entry) => entry.uuid.id === remoteId);
  remoteEntry.pushHistory();
  remoteEntry.fields.set('Title', 'remote changed');
  remoteEntry.times.lastModTime = new Date(Date.now() + 2000);
  const remoteBuffer = await remoteCandidate.db.save();

  const merged = await store.mergeRemoteVaultSafely(base.buffer.slice(0), remoteBuffer.slice(0), '"remote-2"');
  assert.ok(merged.localChanges >= 1);
  assert.ok(merged.remoteChanges >= 1);
  assert.equal(store.getEntryById(localId).title, 'local changed');
  assert.equal(store.getEntryById(remoteId).title, 'remote changed');
  assert.equal(store.getEtag(), '"remote-2"');

  const conflictLocal = await store.prepareVault(base.buffer.slice(0), password);
  const conflictRemote = await store.prepareVault(base.buffer.slice(0), password);
  store.activateVault(conflictLocal);
  await store.updateEntry(localId, { title: 'local conflict' });
  const conflictingRemoteEntry = [...conflictRemote.db.getDefaultGroup().allEntries()]
    .find((entry) => entry.uuid.id === localId);
  conflictingRemoteEntry.pushHistory();
  conflictingRemoteEntry.fields.set('Title', 'remote conflict');
  conflictingRemoteEntry.times.lastModTime = new Date(Date.now() + 3000);
  const conflictingRemoteBuffer = await conflictRemote.db.save();
  await assert.rejects(
    () => store.mergeRemoteVaultSafely(
      base.buffer.slice(0),
      conflictingRemoteBuffer.slice(0),
      '"remote-3"',
    ),
    /manual review.*entry/,
  );
  store.clear();
});

test('short master passwords can create and re-encrypt a reopenable KDBX', async () => {
  await ensureArgon2();
  const originalPassword = 'old';
  const newPassword = 'new';
  const created = await store.prepareNewVault(originalPassword, 'Password Change');
  store.activateVault(created);
  await assert.rejects(
    () => store.prepareMasterPasswordChange(created.buffer.slice(0), 'wrong password', newPassword),
    /could not unlock/,
  );

  const changed = await store.prepareMasterPasswordChange(
    created.buffer.slice(0),
    originalPassword,
    newPassword,
  );
  assert.ok(changed.buffer.byteLength > 0);
  const stillOld = await store.serializeVault();
  store.clear();
  await assert.rejects(() => store.loadVault(stillOld.buffer.slice(0), newPassword));
  await store.loadVault(stillOld.buffer.slice(0), originalPassword);
  store.clear();
  await assert.rejects(() => store.loadVault(changed.buffer.slice(0), originalPassword));
  await store.loadVault(changed.buffer.slice(0), newPassword);
  assert.equal(store.isLoaded(), true);
  store.clear();
});

test('master password change preserves the existing keyfile requirement', async () => {
  await ensureArgon2();
  const source = readFixture('Argon2.kdbx');
  const newPassword = 'replacement keyfile passphrase';
  await store.loadVault(source.slice(0), 'demo', readFixture('demo.key'));
  const changed = await store.prepareMasterPasswordChange(source.slice(0), 'demo', newPassword);
  store.clear();

  await assert.rejects(() => store.loadVault(changed.buffer.slice(0), newPassword));
  await store.loadVault(changed.buffer.slice(0), newPassword, readFixture('demo.key'));
  assert.equal(store.isLoaded(), true);
  store.clear();
  await assert.rejects(() =>
    store.loadVault(changed.buffer.slice(0), 'demo', readFixture('demo.key')));
});

test('generated KeePass v2 key files add a second factor without changing the master password', async () => {
  await ensureArgon2();
  const password = 'keep this master passphrase';
  const created = await store.prepareNewVault(password, 'Key File Addition');
  store.activateVault(created);
  const keyFile = await generateKeePassKeyFile();
  assert.match(new TextDecoder().decode(keyFile), /<Version>2\.0<\/Version>/);
  assert.equal(keyFileNameFromVaultPath('passwords/my vault.kdbx'), 'my-vault.keyx');

  const changed = await store.prepareVaultCredentialChange(
    created.buffer.slice(0),
    password,
    { newKeyFile: keyFile },
  );
  store.clear();
  await assert.rejects(() => store.loadVault(changed.buffer.slice(0), password));
  const keyFileCopy = keyFile.buffer.slice(keyFile.byteOffset, keyFile.byteOffset + keyFile.byteLength);
  await store.loadVault(changed.buffer.slice(0), password, keyFileCopy);
  assert.equal(store.isLoaded(), true);
  store.clear();
});

test('locked Vault credentials can change when the current password and old key file are supplied', async () => {
  await ensureArgon2();
  const oldPassword = 'current locked vault passphrase';
  const newPassword = 'replacement locked vault passphrase';
  const created = await store.prepareNewVault(oldPassword, 'Locked Credential Change');
  const keyFile = await generateKeePassKeyFile();
  store.clear();

  const keyed = await store.prepareVaultCredentialChange(
    created.buffer.slice(0),
    oldPassword,
    { newKeyFile: keyFile },
  );
  store.clear();
  const currentKeyFile = keyFile.buffer.slice(keyFile.byteOffset, keyFile.byteOffset + keyFile.byteLength);
  const changed = await store.prepareVaultCredentialChange(
    keyed.buffer.slice(0),
    oldPassword,
    { currentKeyFile, newPassword },
  );
  store.clear();

  const oldKeyCopy = keyFile.buffer.slice(keyFile.byteOffset, keyFile.byteOffset + keyFile.byteLength);
  await assert.rejects(() => store.loadVault(changed.buffer.slice(0), oldPassword, oldKeyCopy));
  await assert.rejects(() => store.loadVault(changed.buffer.slice(0), newPassword));
  const newKeyCopy = keyFile.buffer.slice(keyFile.byteOffset, keyFile.byteOffset + keyFile.byteLength);
  await store.loadVault(changed.buffer.slice(0), newPassword, newKeyCopy);
  assert.equal(store.isLoaded(), true);
  store.clear();
});

test('embedded Argon2 unlocks both Argon2d and Argon2id KDBX 4 vaults', async () => {
  await ensureArgon2();
  for (const name of ['Argon2.kdbx', 'Argon2id.kdbx']) {
    // loadVault intentionally wipes source keyfile bytes after deriving the key.
    await store.loadVault(readFixture(name), 'demo', readFixture('demo.key'));
    assert.ok(store.getAllEntries().length > 0, `${name} should contain entries`);
    store.clear();
  }
});

test('session quick unlock reuses Argon2 only after a successful unlock', async (t) => {
  const originalChrome = globalThis.chrome;
  const sessionValues = {};
  globalThis.chrome = {
    storage: {
      session: {
        async get(key) { return { [key]: sessionValues[key] }; },
        async set(values) { Object.assign(sessionValues, values); },
        async remove(key) { delete sessionValues[key]; },
      },
    },
  };
  t.after(async () => {
    await clearArgon2Session();
    globalThis.chrome = originalChrome;
  });

  await clearArgon2Session();
  sessionValues['passdav:argon2-session'] = {
    version: 1,
    fingerprint: 'legacy-password-verifier',
    result: 'AAAA',
    expiresAt: Date.now() + 60_000,
  };
  assert.equal(await hasArgon2Session(), false, 'legacy password-verifier records must be purged');
  assert.equal(sessionValues['passdav:argon2-session'], undefined);
  consumeArgon2Timings();
  await store.loadVault(readFixture('Argon2.kdbx'), 'demo', readFixture('demo.key'));
  assert.equal(consumeArgon2SessionHit(), false);
  store.clear();
  await store.loadVault(readFixture('Argon2.kdbx'), 'demo', readFixture('demo.key'));
  const sameUnlockTimings = consumeArgon2Timings();
  assert.equal(sameUnlockTimings.filter((item) => item.source === 'full').length, 1);
  assert.equal(sameUnlockTimings.filter((item) => item.source === 'current-unlock').length, 1);
  await commitArgon2Session(900);
  assert.equal(JSON.stringify(sessionValues).includes('demo'), false, 'master password must not be stored');
  assert.equal(JSON.stringify(sessionValues).includes('fingerprint'), false, 'no password verifier may be stored');
  assert.equal(await hasArgon2Session(), true);

  store.clear();
  await assert.rejects(
    () => store.loadVault(readFixture('Argon2.kdbx'), 'wrong password', readFixture('demo.key')),
    /invalid.?key/i,
    'ordinary password unlock must not silently consume a quick-unlock session',
  );
  assert.equal(consumeArgon2SessionHit(), false);

  store.clear();
  await runArgon2Operation(
    () => store.loadVault(readFixture('Argon2.kdbx'), '', null),
    { sessionUnlock: true },
  );
  assert.equal(consumeArgon2SessionHit(), true);
  assert.equal(consumeArgon2Timings().at(-1)?.source, 'session');
  assert.ok(store.getAllEntries().length > 0);
  store.clear();
});

test('failed Quick Unlock persistence removes an older session result', async (t) => {
  const originalChrome = globalThis.chrome;
  const removed = [];
  globalThis.chrome = {
    storage: {
      session: {
        async set() { throw new Error('session storage unavailable'); },
        async remove(key) { removed.push(key); },
      },
    },
  };
  t.after(() => { globalThis.chrome = originalChrome; });

  await ensureArgon2();
  await store.prepareNewVault('quick unlock persistence test', 'Session Failure');
  assert.equal(await commitArgon2Session(900), false);
  assert.deepEqual(removed, ['passdav:argon2-session']);
  store.clear();
});

test('WebDAV credentials stay in session storage and never write plaintext locally', async (t) => {
  const originalChrome = globalThis.chrome;
  const local = {};
  const session = {};
  const area = (values) => ({
    async get(key) { return { [key]: values[key] }; },
    async set(items) { Object.assign(values, items); },
    async remove(key) { delete values[key]; },
  });
  globalThis.chrome = {
    storage: { local: area(local), session: area(session) },
    alarms: { create() {}, async clear() { return true; } },
  };
  t.after(async () => {
    await credentials.clearCredential();
    globalThis.chrome = originalChrome;
  });

  const base = {
    url: 'https://dav.example.com',
    kdbxPath: 'vault.kdbx',
    idleTimeoutSec: 900,
  };
  assert.equal((await credentials.getConfig()).credentialStorage, CREDENTIAL_STORAGE.LOCAL);
  await credentials.saveConfig({ ...base, credentialStorage: CREDENTIAL_STORAGE.SESSION });
  await credentials.saveCredential({ user: 'alice', pass: 'secret' });
  assert.deepEqual(session['passdav:session-cred'], { user: 'alice', pass: 'secret' });
  assert.equal(local['passdav:cred'], undefined);

  await credentials.saveConfig({
    ...base,
    credentialStorage: CREDENTIAL_STORAGE.LOCAL,
  }, { user: 'alice', pass: 'secret' });
  assert.equal(local['passdav:cred'], undefined);
  assert.deepEqual(session['passdav:session-cred'], { user: 'alice', pass: 'secret' });
  assert.deepEqual(await credentials.getWebdavAuth(), { user: 'alice', pass: 'secret' });

  await credentials.clearCredential();
  session['passdav:session-cred'] = undefined;
  delete session['passdav:session-cred'];
  local['passdav:cred'] = { user: 'legacy', pass: 'legacy secret' };
  assert.deepEqual(await credentials.getWebdavAuth(), { user: 'legacy', pass: 'legacy secret' });
  assert.deepEqual(session['passdav:session-cred'], { user: 'legacy', pass: 'legacy secret' });

});

test('Chrome Sync connection profiles encrypt WebDAV credentials before leaving the device', async () => {
  const salt = connectionSync.createConnectionSyncSalt();
  const kdf = { name: 'Argon2id', memoryKiB: 8 * 1024, iterations: 1, parallelism: 1 };
  const profile = {
    url: 'https://dav.example.com',
    kdbxPath: 'passwords/vault.kdbx',
    keyfilePath: 'passwords/vault.keyx',
    webdavUser: 'alice',
    webdavPass: 'webdav secret value',
  };
  const envelope = await connectionSync.encryptConnectionProfile(profile, 'vault master secret', {
    salt,
    kdf,
    createdAt: '2026-12-29T00:00:00.000Z',
    now: '2026-12-29T00:05:00.000Z',
  });
  const serialized = JSON.stringify(envelope);
  assert.equal(serialized.includes(profile.url), false);
  assert.equal(serialized.includes(profile.kdbxPath), false);
  assert.equal(serialized.includes(profile.webdavUser), false);
  assert.equal(serialized.includes(profile.webdavPass), false);
  assert.equal(envelope.format, connectionSync.CONNECTION_SYNC_FORMAT);
  assert.equal(envelope.version, connectionSync.CONNECTION_SYNC_VERSION);
  assert.equal(envelope.kdf.memoryKiB, kdf.memoryKiB);
  assert.equal(envelope.createdAt, '2026-12-29T00:00:00.000Z');
  assert.equal(envelope.updatedAt, '2026-12-29T00:05:00.000Z');

  assert.deepEqual(await connectionSync.decryptConnectionProfile(envelope, 'vault master secret'), profile);
  await assert.rejects(
    () => connectionSync.decryptConnectionProfile(envelope, 'wrong master secret'),
    /Unable to decrypt the Chrome Sync connection profile/,
  );

  const material = await connectionSync.deriveConnectionSyncMaterial('vault master secret', salt, kdf);
  const sealed = await connectionSync.sealConnectionProfile(profile, material, {
    createdAt: envelope.createdAt,
    now: '2026-12-29T00:10:00.000Z',
  });
  assert.equal(sealed.createdAt, envelope.createdAt);
  assert.equal(sealed.updatedAt, '2026-12-29T00:10:00.000Z');
  assert.deepEqual(await connectionSync.openConnectionProfile(sealed, material), profile);
  connectionSync.wipeKey(material);
  assert.equal(material.key.every((byte) => byte === 0), true);
});

test('Chrome Sync envelopes reject malformed data and unsafe KDF settings', async () => {
  const salt = connectionSync.createConnectionSyncSalt();
  const kdf = { name: 'Argon2id', memoryKiB: 8 * 1024, iterations: 1, parallelism: 1 };
  const profile = {
    url: 'https://dav.example.com',
    kdbxPath: 'vault.kdbx',
    keyfilePath: '',
    webdavUser: 'alice',
    webdavPass: 'secret',
  };
  const envelope = await connectionSync.encryptConnectionProfile(profile, 'master', { salt, kdf });
  const material = await connectionSync.deriveConnectionSyncMaterial('master', salt, kdf);
  const serialized = JSON.stringify(envelope);
  const tampered = JSON.parse(serialized);
  tampered.ciphertext = `${tampered.ciphertext.slice(0, -4)}AAAA`;
  await assert.rejects(
    () => connectionSync.openConnectionProfile(tampered, material),
    /Unsupported|decrypt|operation|tag/i,
  );
  const tooExpensive = { ...structuredClone(envelope), kdf: { ...envelope.kdf, memoryKiB: 1024 * 1024 } };
  await assert.rejects(
    () => connectionSync.decryptConnectionProfile(tooExpensive, 'master'),
    /out of range/i,
  );
  assert.equal(connectionSync.isConnectionSyncEnvelope({ ...envelope, format: 'other' }), false);
  assert.throws(
    () => connectionSync.normalizeConnectionProfile({ url: 'https://dav.example.com', kdbxPath: 'vault.kdbx' }),
    /WebDAV user is required/,
  );
  assert.equal(connectionSync.isValidConnectionSyncSalt(salt), true);
  assert.equal(connectionSync.isValidConnectionSyncSalt('not base64'), false);
  connectionSync.wipeKey(material);
});

test('encrypted WebDAV credentials survive a browser restart and password rotation', async (t) => {
  const originalChrome = globalThis.chrome;
  const makeArea = (values) => ({
    async get(key) {
      if (Array.isArray(key)) return Object.fromEntries(key.map((item) => [item, values[item]]));
      if (typeof key === 'string') return { [key]: values[key] };
      return { ...values };
    },
    async set(items) { Object.assign(values, items); },
    async remove(key) { delete values[key]; },
  });
  const installChrome = ({ local, sync, session }) => ({
    storage: { local: makeArea(local), sync: makeArea(sync), session: makeArea(session) },
    alarms: { create() {}, async clear() { return true; } },
  });

  const localA = {};
  const syncArea = {};
  const sessionA = {};
  globalThis.chrome = installChrome({ local: localA, sync: syncArea, session: sessionA });
  t.after(async () => {
    connectionSyncController.clearActiveKey();
    await credentials.clearCredential().catch(() => {});
    globalThis.chrome = originalChrome;
  });

  const salt = connectionSync.createConnectionSyncSalt();
  await credentials.saveConfig({
    url: 'https://dav.example.com',
    kdbxPath: 'vault.kdbx',
    idleTimeoutSec: 900,
    connectionSync: true,
    connectionSyncSalt: salt,
  }, { user: 'alice', pass: 'webdav secret' });
  await connectionSyncController.onVaultUnlocked('master secret');
  const localEnvelope = localA[connectionSync.LOCAL_CONNECTION_STORAGE_KEY];
  const syncEnvelope = syncArea[connectionSync.CONNECTION_SYNC_STORAGE_KEY];
  assert.ok(localEnvelope);
  assert.ok(syncEnvelope);
  for (const envelope of [localEnvelope, syncEnvelope]) {
    const serialized = JSON.stringify(envelope);
    assert.equal(serialized.includes('webdav secret'), false);
    assert.equal(serialized.includes('https://dav.example.com'), false);
    assert.equal(serialized.includes('alice'), false);
    assert.equal(envelope.kdf.salt, salt);
  }
  assert.equal(localA['passdav:cred'], undefined);
  assert.equal((await connectionSyncController.getConnectionSyncStatus()).hasProfile, true);
  assert.equal(await connectionSyncController.hasLocalProfile(), true);

  // Simulate closing Chrome: session storage and the in-memory credential are
  // gone, while the encrypted local profile remains.
  await credentials.lock();
  delete sessionA['passdav:session-cred'];
  connectionSyncController.clearActiveKey();
  assert.equal(await credentials.hasWebdavAuth(), false);
  await assert.rejects(
    () => connectionSyncController.prepareConnectionBeforeUnlock('wrong master secret'),
    /Unable to decrypt the saved WebDAV credentials/,
  );
  assert.equal(await connectionSyncController.prepareConnectionBeforeUnlock('master secret'), true);
  const restored = await credentials.getConfig();
  assert.equal(restored.url, 'https://dav.example.com');
  assert.equal(restored.connectionSync, true);
  assert.equal(restored.connectionSyncSalt, salt);
  assert.deepEqual(await credentials.getWebdavAuth(), { user: 'alice', pass: 'webdav secret' });
  await connectionSyncController.onVaultUnlocked('master secret');

  await connectionSyncController.onMasterPasswordChanged('new master secret', true);
  // Simulate another browser restart after the master password changed.
  await credentials.lock();
  delete sessionA['passdav:session-cred'];
  connectionSyncController.clearActiveKey();
  await assert.rejects(
    () => connectionSyncController.prepareConnectionBeforeUnlock('master secret'),
    /Unable to decrypt the saved WebDAV credentials/,
  );
  assert.equal(await connectionSyncController.prepareConnectionBeforeUnlock('new master secret'), true);

  const disabled = await connectionSyncController.setConnectionSyncEnabled(false);
  assert.equal(disabled.enabled, false);
  assert.equal(disabled.hasProfile, false);
  assert.equal(syncArea[connectionSync.CONNECTION_SYNC_STORAGE_KEY], undefined);
  assert.ok(localA[connectionSync.LOCAL_CONNECTION_STORAGE_KEY]);
});

test('Chrome Sync restores a blank browser profile and keeps the local copy encrypted', async (t) => {
  const originalChrome = globalThis.chrome;
  const makeArea = (values) => ({
    async get(key) {
      if (Array.isArray(key)) return Object.fromEntries(key.map((item) => [item, values[item]]));
      if (typeof key === 'string') return { [key]: values[key] };
      return { ...values };
    },
    async set(items) { Object.assign(values, items); },
    async remove(key) { delete values[key]; },
  });
  const installChrome = ({ local, sync, session }) => ({
    storage: { local: makeArea(local), sync: makeArea(sync), session: makeArea(session) },
    alarms: { create() {}, async clear() { return true; } },
  });
  const localA = {};
  const syncArea = {};
  const sessionA = {};
  globalThis.chrome = installChrome({ local: localA, sync: syncArea, session: sessionA });
  t.after(async () => {
    connectionSyncController.clearActiveKey();
    await credentials.clearCredential().catch(() => {});
    globalThis.chrome = originalChrome;
  });

  const salt = connectionSync.createConnectionSyncSalt();
  await credentials.saveConfig({
    url: 'https://dav.example.com',
    kdbxPath: 'vault.kdbx',
    idleTimeoutSec: 900,
    connectionSync: true,
    connectionSyncSalt: salt,
  }, { user: 'alice', pass: 'webdav secret' });
  await connectionSyncController.onVaultUnlocked('master secret');
  const syncEnvelope = syncArea[connectionSync.CONNECTION_SYNC_STORAGE_KEY];
  assert.ok(syncEnvelope);
  await credentials.clearCredential();

  const localB = {};
  const syncB = { ...syncArea };
  const sessionB = {};
  globalThis.chrome = installChrome({ local: localB, sync: syncB, session: sessionB });
  await assert.rejects(
    () => connectionSyncController.prepareConnectionBeforeUnlock('wrong master secret'),
    /Unable to decrypt the saved WebDAV credentials/,
  );
  assert.equal(await connectionSyncController.prepareConnectionBeforeUnlock('master secret'), true);
  const restored = await credentials.getConfig();
  assert.equal(restored.url, 'https://dav.example.com');
  assert.equal(restored.connectionSync, true);
  assert.equal(restored.connectionSyncSalt, salt);
  assert.deepEqual(await credentials.getWebdavAuth(), { user: 'alice', pass: 'webdav secret' });
  await connectionSyncController.onVaultUnlocked('master secret');
  assert.ok(localB[connectionSync.LOCAL_CONNECTION_STORAGE_KEY]);
  assert.equal(JSON.stringify(localB[connectionSync.LOCAL_CONNECTION_STORAGE_KEY]).includes('webdav secret'), false);
});

test('legacy plaintext WebDAV credentials are migrated on the first full unlock', async (t) => {
  const originalChrome = globalThis.chrome;
  const local = {};
  const sync = {};
  const session = {};
  const makeArea = (values) => ({
    async get(key) {
      if (Array.isArray(key)) return Object.fromEntries(key.map((item) => [item, values[item]]));
      if (typeof key === 'string') return { [key]: values[key] };
      return { ...values };
    },
    async set(items) { Object.assign(values, items); },
    async remove(key) { delete values[key]; },
  });
  globalThis.chrome = {
    storage: { local: makeArea(local), sync: makeArea(sync), session: makeArea(session) },
    alarms: { create() {}, async clear() { return true; } },
  };
  t.after(async () => {
    connectionSyncController.clearActiveKey();
    await credentials.clearCredential().catch(() => {});
    globalThis.chrome = originalChrome;
  });

  await credentials.clearCredential();
  const salt = connectionSync.createConnectionSyncSalt();
  await credentials.saveConfig({
    url: 'https://dav.example.com',
    kdbxPath: 'vault.kdbx',
    idleTimeoutSec: 900,
    connectionSyncSalt: salt,
  });
  local['passdav:cred'] = { user: 'legacy', pass: 'legacy webdav password' };
  await connectionSyncController.onVaultUnlocked('master secret');
  assert.ok(local[connectionSync.LOCAL_CONNECTION_STORAGE_KEY]);
  assert.equal(JSON.stringify(local[connectionSync.LOCAL_CONNECTION_STORAGE_KEY]).includes('legacy webdav password'), false);
  assert.equal(local['passdav:cred'], undefined);
  assert.deepEqual(session['passdav:session-cred'], { user: 'legacy', pass: 'legacy webdav password' });
});

test('session-only WebDAV credentials do not leave a local encrypted profile', async (t) => {
  const originalChrome = globalThis.chrome;
  const local = {};
  const sync = {};
  const session = {};
  const makeArea = (values) => ({
    async get(key) {
      if (Array.isArray(key)) return Object.fromEntries(key.map((item) => [item, values[item]]));
      if (typeof key === 'string') return { [key]: values[key] };
      return { ...values };
    },
    async set(items) { Object.assign(values, items); },
    async remove(key) { delete values[key]; },
  });
  globalThis.chrome = {
    storage: { local: makeArea(local), sync: makeArea(sync), session: makeArea(session) },
    alarms: { create() {}, async clear() { return true; } },
  };
  t.after(async () => {
    connectionSyncController.clearActiveKey();
    await credentials.clearCredential().catch(() => {});
    globalThis.chrome = originalChrome;
  });

  await credentials.saveConfig({
    url: 'https://dav.example.com',
    kdbxPath: 'vault.kdbx',
    credentialStorage: CREDENTIAL_STORAGE.SESSION,
    idleTimeoutSec: 900,
  }, { user: 'alice', pass: 'webdav secret' });
  await connectionSyncController.onVaultUnlocked('master secret');
  assert.equal(local[connectionSync.LOCAL_CONNECTION_STORAGE_KEY], undefined);
  assert.equal(sync[connectionSync.CONNECTION_SYNC_STORAGE_KEY], undefined);
  assert.deepEqual(await credentials.getWebdavAuth(), { user: 'alice', pass: 'webdav secret' });
});

test('encrypted Vault backups retain the newest five and support read/delete', async (t) => {
  const originalIndexedDb = globalThis.indexedDB;
  globalThis.indexedDB = fakeIndexedDB;
  t.after(() => { globalThis.indexedDB = originalIndexedDb; });
  const url = `https://dav.example.com/test-${Date.now()}.kdbx`;

  for (let index = 0; index < 7; index += 1) {
    await saveVaultBackup(
      url,
      Uint8Array.of(index).buffer,
      `"version-${index}"`,
      'before-write',
    );
  }
  const backups = await listVaultBackups(url);
  assert.equal(backups.length, 5);
  assert.deepEqual(
    backups.map((backup) => backup.etag),
    ['"version-6"', '"version-5"', '"version-4"', '"version-3"', '"version-2"'],
  );
  const newest = await getVaultBackup(backups[0].id);
  assert.deepEqual([...new Uint8Array(newest.buffer)], [6]);
  await deleteVaultBackup(backups[0].id);
  assert.equal((await listVaultBackups(url)).length, 4);
});

test('fill sessions are bound to a page/frame, expire, and have limited uses', () => {
  let time = 1000;
  const sessions = createFillSessionStore({
    ttlMs: 100,
    now: () => time,
    tokenFactory: () => 'token-1',
  });
  const binding = { tabId: 4, frameId: 0, pageUrl: 'https://example.com/login' };
  const token = sessions.issue(binding);
  assert.equal(sessions.consume(token, { ...binding, tabId: 5 }), false);
  assert.equal(sessions.consume(token, { ...binding, entryId: 'unexpected' }), false);
  assert.equal(sessions.consume(token, binding), true);
  assert.equal(sessions.consume(token, binding), false);

  const expired = sessions.issue(binding, 1);
  time += 101;
  assert.equal(sessions.consume(expired, binding), false);
});

test('password generator uses every enabled group and enforces safe bounds', () => {
  const password = generatePassword({ length: 64 });
  assert.equal(password.length, 64);
  assert.match(password, /[a-z]/);
  assert.match(password, /[A-Z]/);
  assert.match(password, /[0-9]/);
  assert.match(password, /[!@#$%^&*_=+\/-]/);
  assert.throws(() => generatePassword({ length: 7 }), /between 8 and 128/);
  assert.throws(
    () => generatePassword({ lowercase: false, uppercase: false, digits: false, symbols: false }),
    /at least one/,
  );
  const ruled = generatePassword({
    length: 20,
    symbolsCharacters: '@#',
    excludeAmbiguous: true,
    excludeCharacters: 'xX7',
    unique: true,
  });
  assert.equal(new Set(ruled).size, ruled.length);
  assert.doesNotMatch(ruled, /[Il1O0oxX7]/);
  assert.match(ruled, /[@#]/);
  assert.throws(
    () => generatePassword({ length: 20, lowercase: false, uppercase: false, symbols: false, unique: true }),
    /at most 10/,
  );
});

test('offline password health detects common patterns without external lookups', () => {
  const common = assessPassword('password1');
  const strong = assessPassword('bY7!sQ2@vN8#kR4$zT6%');
  assert.equal(common.level, 'weak');
  assert.ok(common.reasons.includes('Common password'));
  assert.equal(strong.level, 'strong');
  assert.ok(strong.score > common.score);
});

test('password strength reflects generated length and character pool entropy', () => {
  const weak = estimatePasswordStrength({
    length: 8,
    lowercase: false,
    uppercase: false,
    digits: true,
    symbols: false,
  });
  const fair = estimatePasswordStrength({ length: 8 });
  const strong = estimatePasswordStrength({ length: 24 });
  assert.equal(weak.level, 'weak');
  assert.equal(fair.level, 'fair');
  assert.equal(strong.level, 'strong');
  assert.ok(weak.score < fair.score);
  assert.ok(fair.score < strong.score);
  assert.equal(strong.score, 100);
});

test('generated password history is deduplicated, bounded, and expires', () => {
  const now = 2_000_000_000_000;
  const history = Array.from({ length: 12 }, (_, index) => ({
    password: `password-${index}`,
    copiedAt: now - index,
  }));
  assert.equal(normalizePasswordHistory(history, now).length, 10);

  const refreshed = addPasswordHistoryEntry(history, 'password-5', now);
  assert.equal(refreshed[0].password, 'password-5');
  assert.equal(refreshed.filter((item) => item.password === 'password-5').length, 1);
  assert.deepEqual(normalizePasswordHistory([
    { password: 'expired-password', copiedAt: now - PASSWORD_HISTORY_TTL_MS - 1 },
  ], now), []);
});
