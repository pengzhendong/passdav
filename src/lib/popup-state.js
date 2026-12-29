/** Describe only the locked-page UI; keep state branching out of DOM code. */
export function lockedViewModel(state = {}) {
  if (!state.configured) {
    if (state.hasSyncedProfile) {
      return {
        canUnlock: true,
        message: 'Chrome Sync has an encrypted connection profile. Enter the Vault master password to restore it and unlock.',
        tone: 'info',
        showSettings: false,
      };
    }
    return {
      canUnlock: false,
      message: 'Save the WebDAV URL and Vault path under Cloud connection.',
      tone: 'warning',
      showSettings: true,
    };
  }
  if (state.hasWebdavPermission === false) {
    return {
      canUnlock: false,
      message: 'Grant PassDav access to your WebDAV server again.',
      tone: 'warning',
      showSettings: true,
    };
  }
  if (!state.hasWebdavAuth) {
    return {
      canUnlock: false,
      message: 'Save your WebDAV username and password first.',
      tone: 'warning',
      showSettings: true,
    };
  }
  return { canUnlock: true, message: '', tone: 'info', showSettings: false };
}

export function unlockInputModel(state = {}) {
  const quickUnlockAvailable = state.locked && state.quickUnlockAvailable;
  const restoreFromSync = state.locked && !state.configured && state.hasSyncedProfile;
  return {
    label: quickUnlockAvailable ? 'KDBX master password (optional)' : 'KDBX master password',
    placeholder: quickUnlockAvailable ? 'Leave blank to use quick unlock' : '',
    button: restoreFromSync ? 'Restore and unlock' : 'Unlock',
  };
}
