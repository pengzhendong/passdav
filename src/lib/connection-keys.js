// Storage keys shared by the credential manager and encrypted connection
// profiles. Keep this module dependency-free so popup bundles do not pull in
// the Argon2/AES implementation just to watch storage changes.

export const CONNECTION_SYNC_STORAGE_KEY = 'passdav:connection-sync';
export const LOCAL_CONNECTION_STORAGE_KEY = 'passdav:local-connection';
