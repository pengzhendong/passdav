export const STALE_WORKER_MESSAGE =
  'PassDav was updated while an older background process was still running. ' +
  'Reload PassDav on chrome://extensions, then unlock the Vault again.';

export function sendRuntimeMessage(type, payload = {}, {
  runtime = globalThis.chrome?.runtime,
  unavailableMessage = 'No response from PassDav.',
  staleWorkerMessage = '',
} = {}) {
  return new Promise((resolve) => {
    if (!runtime?.sendMessage) {
      resolve({ ok: false, error: unavailableMessage });
      return;
    }
    try {
      // Put `type` last so an accidental payload property cannot reroute a
      // privileged request to a different background handler.
      runtime.sendMessage({ ...payload, type }, (response) => {
        const runtimeError = runtime.lastError;
        const result = runtimeError
          ? { ok: false, error: runtimeError.message || unavailableMessage }
          : response || { ok: false, error: unavailableMessage };
        if (staleWorkerMessage
            && !result.ok
            && /^Unknown message:/i.test(result.error || '')) {
          resolve({ ok: false, error: staleWorkerMessage });
          return;
        }
        resolve(result);
      });
    } catch (error) {
      resolve({ ok: false, error: error?.message || String(error) });
    }
  });
}

export function createRuntimeMessenger(options) {
  return (type, payload = {}) => sendRuntimeMessage(type, payload, options);
}

export async function sendRuntimeData(type, payload = {}, options) {
  const result = await sendRuntimeMessage(type, payload, options);
  if (!result?.ok) throw new Error(result?.error || 'PassDav is unavailable.');
  return result.data;
}
