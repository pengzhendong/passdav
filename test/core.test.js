import test from 'node:test';
import assert from 'node:assert/strict';
import { matchesEntryUrl, canonicalPageUrl } from '../src/lib/url-match.js';
import { isTotpFieldName, parseTotpSeed, totpValueFromFields } from '../src/lib/totp.js';
import { assertSafeWebdavUrl, fetchKdbx, putKdbx, putNewKdbx, sameEntityTag } from '../src/lib/webdav.js';
import { canUseCacheAfterRemoteError, remoteResultUsesCache } from '../src/lib/unlock-policy.js';
import { chromeFaviconUrl, faviconFallback, faviconMimeType } from '../src/lib/favicon.js';
import { LOGIN_ICON_SVG, TOTP_ICON_SVG, calculateFieldIconSize } from '../src/content/icon-assets.js';
import { getPanelCopy, shouldFillSingleEntry } from '../src/content/panel-copy.js';
import { filterEntriesForPopup, groupEntriesForPage, sortEntriesForPage } from '../src/lib/entry-sort.js';
import { lockedViewModel, unlockInputModel } from '../src/lib/popup-state.js';
import * as store from '../src/lib/kdbx-store.js';
import { createFillSessionStore } from '../src/lib/fill-session.js';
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
import { indexedDB as fakeIndexedDB } from 'fake-indexeddb';
import * as kdbxweb from 'kdbxweb';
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

test('extension CSP permits packaged WebAssembly without permitting JavaScript eval', () => {
  const csp = manifest.content_security_policy.extension_pages;
  assert.match(csp, /'wasm-unsafe-eval'/);
  assert.doesNotMatch(csp, /(?<!wasm-)'unsafe-eval'/);
  assert.ok(manifest.permissions.includes('favicon'));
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

test('URL matching is directional and respects protocol and path', () => {
  assert.equal(matchesEntryUrl('https://example.com', 'https://login.example.com/sign-in'), true);
  assert.equal(matchesEntryUrl('https://login.example.com', 'https://example.com/sign-in'), false);
  assert.equal(matchesEntryUrl('https://example.com/login', 'https://example.com/login/next'), true);
  assert.equal(matchesEntryUrl('https://example.com/login', 'https://example.com/account'), false);
  assert.equal(matchesEntryUrl('https://example.com/login/*', 'https://example.com/login/step-2'), true);
  assert.equal(matchesEntryUrl('http://example.com', 'https://example.com'), false);
  assert.equal(matchesEntryUrl('https://example.com:8443', 'https://example.com:9443'), false);
  assert.equal(matchesEntryUrl('https://*.example.com', 'https://example.com'), true);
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
  ];
  assert.deepEqual(
    filterEntriesForPopup(entries, 'https://login.example.com/sign-in').map((entry) => entry.id),
    ['1'],
  );
  assert.deepEqual(
    filterEntriesForPopup(entries, 'https://login.example.com/sign-in', 'Other').map((entry) => entry.id),
    ['2'],
  );
  assert.deepEqual(
    filterEntriesForPopup(entries, 'https://unknown.example/sign-in').map((entry) => entry.id),
    ['1', '2'],
  );
  assert.deepEqual(filterEntriesForPopup(entries, '').map((entry) => entry.id), ['1', '2']);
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
  assert.deepEqual(unlockInputModel({ locked: true, quickUnlockAvailable: true }), {
    label: 'KDBX master password (optional)',
    placeholder: 'Leave blank to use quick unlock',
    button: 'Unlock',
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
    ...(targetGroup ? { groupId: targetGroup.id } : {}),
  });
  const edited = store.getEntryById(addedId);
  assert.equal(edited.title, 'edited entry');
  assert.equal(edited.username, 'after');
  assert.equal(edited.password, 'changed secret');
  assert.equal(edited.url, 'https://example.com/account');
  assert.equal(edited.notes, 'A useful note');
  if (targetGroup) assert.equal(edited.groupId, targetGroup.id);
  const metadata = store.getEntryMetadata(addedId);
  assert.equal(metadata.uuid.base64, addedId);
  assert.match(metadata.uuid.hex, /^[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}$/);
  assert.equal(metadata.groupUuid.base64, edited.groupId);
  assert.match(metadata.createdAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.match(metadata.modifiedAt, /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(metadata.attachments.length, 0);
  assert.equal(typeof metadata.historyCount, 'number');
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
  const saved = await store.serializeVault();
  assert.equal(saved.buffer instanceof ArrayBuffer, true);
  assert.ok(saved.buffer.byteLength > 0);
  store.clear();
  await store.loadVault(saved.buffer, 'demo', readFixture('demo.key'));
  const reopened = store.getEntryById(addedId);
  assert.equal(reopened?.title, 'edited entry');
  assert.equal(reopened?.username, 'after');
  assert.equal(reopened?.password, 'changed secret');
  assert.equal(reopened?.url, 'https://example.com/account');
  assert.equal(reopened?.notes, 'A useful note');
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
  store.activateVault(created);
  assert.equal(store.isLoaded(), true);
  const popupData = store.getAllEntrySummariesForUi();
  const iconSummary = popupData.entries.find((entry) => entry.title === 'Embedded icon');
  assert.equal(iconSummary.customIconId, iconId.id);
  assert.match(popupData.customIcons[iconId.id], /^data:image\/png;base64,/);
  store.clear();
  await store.loadVault(created.buffer, 'a long test passphrase');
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

test('WebDAV credentials can stay session-only or migrate to persistent extension storage', async (t) => {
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
  await credentials.saveConfig({ ...base, credentialStorage: CREDENTIAL_STORAGE.SESSION });
  await credentials.saveCredential({ user: 'alice', pass: 'secret' });
  assert.deepEqual(session['passdav:session-cred'], { user: 'alice', pass: 'secret' });
  assert.equal(local['passdav:cred'], undefined);

  await credentials.saveConfig({ ...base, credentialStorage: CREDENTIAL_STORAGE.LOCAL });
  assert.deepEqual(local['passdav:cred'], { user: 'alice', pass: 'secret' });
  assert.equal(session['passdav:session-cred'], undefined);
  assert.deepEqual(await credentials.getWebdavAuth(), { user: 'alice', pass: 'secret' });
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
  assert.equal(sessions.consume(token, binding), true);
  assert.equal(sessions.consume(token, binding), false);

  const expired = sessions.issue(binding, 1);
  time += 101;
  assert.equal(sessions.consume(expired, binding), false);
});
