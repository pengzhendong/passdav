export const PASSWORD_HISTORY_LIMIT = 10;
export const PASSWORD_HISTORY_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** Keep only recent, bounded generated passwords from trusted session storage. */
export function normalizePasswordHistory(value, now = Date.now()) {
  if (!Array.isArray(value)) return [];
  const seen = new Set();
  const minimumTime = now - PASSWORD_HISTORY_TTL_MS;
  return value
    .filter((item) => {
      if (typeof item?.password !== 'string' || item.password.length < 8 || item.password.length > 128) return false;
      if (!Number.isFinite(item?.copiedAt) || item.copiedAt < minimumTime || item.copiedAt > now) return false;
      if (seen.has(item.password)) return false;
      seen.add(item.password);
      return true;
    })
    .sort((left, right) => right.copiedAt - left.copiedAt)
    .slice(0, PASSWORD_HISTORY_LIMIT)
    .map(({ password, copiedAt }) => ({ password, copiedAt }));
}

export function addPasswordHistoryEntry(value, password, now = Date.now()) {
  const existing = normalizePasswordHistory(value, now)
    .filter((item) => item.password !== password);
  return normalizePasswordHistory([{ password, copiedAt: now }, ...existing], now);
}
