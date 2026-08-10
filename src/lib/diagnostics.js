export function buildRedactedDiagnostics({
  manifest = {},
  config = {},
  session = {},
  hasWebdavAuth = false,
  hasWebdavPermission = false,
  quickUnlockAvailable = false,
  generatedAt = new Date().toISOString(),
} = {}) {
  return {
    product: 'PassDav',
    version: String(manifest.version || ''),
    manifestVersion: Number(manifest.manifest_version) || null,
    generatedAt,
    connection: {
      configured: Boolean(config.url && config.kdbxPath),
      protocol: safeProtocol(config.url),
      vaultPathConfigured: Boolean(config.kdbxPath),
      remoteKeyFileConfigured: Boolean(config.keyfilePath),
      webdavCredentialsConfigured: Boolean(hasWebdavAuth),
      webdavPermissionGranted: Boolean(hasWebdavPermission),
    },
    security: {
      credentialStorage: config.credentialStorage || 'session',
      idleTimeoutSec: Number(config.idleTimeoutSec) || null,
      quickUnlockAvailable: Boolean(quickUnlockAvailable),
      autoFillSingleTotp: config.autoFillSingleTotp === true,
      autoSubmit: config.autoSubmit === true,
    },
    runtime: {
      locked: session.locked !== false,
      readOnly: session.readOnly === true,
      readOnlyReason: String(session.readOnlyReason || ''),
      writeError: String(session.writeError || ''),
      language: config.language || 'zh-CN',
    },
  };
}

function safeProtocol(value) {
  try {
    return new URL(value).protocol;
  } catch {
    return '';
  }
}
