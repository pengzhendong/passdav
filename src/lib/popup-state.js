/** Describe only the locked-page UI; keep state branching out of DOM code. */
export function lockedViewModel(state = {}) {
  if (!state.configured) {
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
  return {
    label: quickUnlockAvailable ? 'KDBX master password (optional)' : 'KDBX master password',
    placeholder: quickUnlockAvailable ? 'Leave blank to use quick unlock' : '',
    button: 'Unlock',
  };
}
