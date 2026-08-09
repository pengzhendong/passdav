export function getPanelCopy(entryCount, { locked = false, error = '' } = {}) {
  if (error) {
    return {
      header: 'PassDav — unavailable',
      hint: error,
    };
  }
  if (locked) {
    return {
      header: 'PassDav — locked',
      hint: 'Unlock PassDav from the toolbar to view matching entries.',
    };
  }
  if (entryCount > 0) {
    return {
      header: `PassDav · ${entryCount}`,
      hint: '',
    };
  }
  return {
    header: 'PassDav — no match',
    hint: 'No entries match this site.',
  };
}

export function shouldFillSingleEntry(entryCount, { locked = false, error = '' } = {}) {
  return entryCount === 1 && !locked && !error;
}

/** Only skip the TOTP chooser when the site itself has exactly one usable account. */
export function shouldFillSingleTotpEntry(entries, { locked = false, error = '' } = {}) {
  const matches = Array.from(entries || []);
  return matches.length === 1 && matches[0]?.hasTotp === true && !locked && !error;
}

/** Keep TOTP selection deterministic without ever silently choosing among multiple accounts. */
export function totpCandidates(entries) {
  return Array.from(entries || []).filter((entry) => entry?.hasTotp === true);
}
