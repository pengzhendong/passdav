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
