const DEFAULT_TTL_MS = 15 * 1000;
const DEFAULT_USES = 2;

function randomToken() {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function sameBinding(left, right) {
  if (!left || !right) return false;
  const keys = Object.keys(left);
  return keys.length === Object.keys(right).length
    && keys.every((key) => Object.hasOwn(right, key) && left[key] === right[key]);
}

/**
 * Short-lived capability tokens for sensitive content-script operations.
 * The token is bound to one tab/frame/page and is intentionally single-use
 * by default; the fill flow gets a second use for an optional TOTP request.
 */
export function createFillSessionStore({
  ttlMs = DEFAULT_TTL_MS,
  now = () => Date.now(),
  tokenFactory = randomToken,
} = {}) {
  const sessions = new Map();

  function prune() {
    const current = now();
    for (const [token, session] of sessions) {
      if (session.expiresAt <= current || session.uses <= 0) sessions.delete(token);
    }
  }

  return {
    issue(binding, uses = DEFAULT_USES) {
      prune();
      const token = tokenFactory();
      sessions.set(token, {
        binding: { ...binding },
        expiresAt: now() + ttlMs,
        uses: Math.max(1, Math.floor(uses)),
      });
      return token;
    },

    consume(token, binding) {
      prune();
      const session = sessions.get(token);
      if (!session || !sameBinding(session.binding, binding)) return false;
      session.uses -= 1;
      if (session.uses <= 0) sessions.delete(token);
      return true;
    },

    clear() {
      sessions.clear();
    },
  };
}
