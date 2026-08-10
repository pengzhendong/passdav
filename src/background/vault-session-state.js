export function createVaultSessionState({ idleTimeoutSec = 900 } = {}) {
  let generation = 0;
  let writable = false;
  let readOnlyReason = '';
  let activeIdleTimeoutSec = idleTimeoutSec;
  let writeError = '';

  return {
    beginOperation() {
      generation += 1;
      return generation;
    },

    invalidateOperations() {
      generation += 1;
      return generation;
    },

    isCurrent(operationGeneration) {
      return operationGeneration === generation;
    },

    assertCurrent(operationGeneration) {
      if (operationGeneration !== generation) throw new Error('Unlock was cancelled');
    },

    setIdleTimeout(seconds) {
      const value = Number(seconds);
      if (Number.isFinite(value) && value > 0) activeIdleTimeoutSec = value;
    },

    getIdleTimeout() {
      return activeIdleTimeoutSec;
    },

    setWritable() {
      writable = true;
      readOnlyReason = '';
    },

    setReadOnly(reason = '') {
      writable = false;
      readOnlyReason = String(reason || '');
    },

    canWrite() {
      return writable;
    },

    getReadOnlyReason() {
      return readOnlyReason;
    },

    clearWriteError() {
      writeError = '';
    },

    setWriteError(message) {
      writeError = String(message || '');
    },

    snapshot(vaultLoaded) {
      const loaded = Boolean(vaultLoaded);
      return {
        readOnly: loaded && !writable,
        readOnlyReason: loaded && !writable ? readOnlyReason : '',
        writeError,
      };
    },
  };
}
