const DEFAULT_TTL_MS = 60 * 1000;

function randomToken() {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function bindingKey(binding) {
  return String(binding?.tabId ?? -1);
}

function sameBinding(left, right) {
  return left?.tabId === right?.tabId;
}

/**
 * Keep submitted credentials in service-worker memory just long enough to
 * survive an ordinary login navigation. Nothing is written to browser storage.
 */
export function createPendingCredentialStore({
  ttlMs = DEFAULT_TTL_MS,
  now = () => Date.now(),
  tokenFactory = randomToken,
} = {}) {
  const pending = new Map();

  function prune() {
    const current = now();
    for (const [key, item] of pending) {
      if (item.expiresAt <= current) pending.delete(key);
    }
  }

  return {
    issue(binding, credential) {
      prune();
      const item = {
        id: tokenFactory(),
        binding: { ...binding },
        credential: { ...credential },
        expiresAt: now() + ttlMs,
      };
      pending.set(bindingKey(binding), item);
      return item.id;
    },

    get(id, binding) {
      prune();
      const item = pending.get(bindingKey(binding));
      if (!item || item.id !== id || !sameBinding(item.binding, binding)) return null;
      return { id: item.id, expiresAt: item.expiresAt, ...item.credential };
    },

    peek(binding) {
      prune();
      const item = pending.get(bindingKey(binding));
      if (!item || !sameBinding(item.binding, binding)) return null;
      return { id: item.id, expiresAt: item.expiresAt, ...item.credential };
    },

    delete(id, binding) {
      prune();
      const key = bindingKey(binding);
      const item = pending.get(key);
      if (!item || item.id !== id || !sameBinding(item.binding, binding)) return false;
      pending.delete(key);
      return true;
    },

    clearTab(tabId) {
      for (const [key, item] of pending) {
        if (item.binding.tabId === tabId) pending.delete(key);
      }
    },

    clear() {
      pending.clear();
    },
  };
}
