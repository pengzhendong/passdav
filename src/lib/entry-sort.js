import { matchesEntryUrl } from './url-match.js';

const collator = new Intl.Collator(undefined, {
  numeric: true,
  sensitivity: 'base',
});

function compareText(left, right) {
  const a = String(left || '').trim();
  const b = String(right || '').trim();
  if (!a && b) return 1;
  if (a && !b) return -1;
  return collator.compare(a, b);
}

/** Return a new list with entries for the active page first, then natural title order. */
export function sortEntriesForPage(entries, pageUrl) {
  return Array.from(entries || []).sort((a, b) => {
    const aMatches = matchesEntryUrl(a?.url, pageUrl);
    const bMatches = matchesEntryUrl(b?.url, pageUrl);
    if (aMatches !== bMatches) return aMatches ? -1 : 1;

    return compareText(a?.title, b?.title)
      || compareText(a?.username, b?.username)
      || compareText(a?.group, b?.group)
      || compareText(a?.url, b?.url)
      || compareText(a?.id, b?.id);
  });
}

function groupDepth(path) {
  return String(path || '').split('/').filter(Boolean).length;
}

/** Group by KeePass path, keeping the root and shallower groups first. */
export function groupEntriesForPage(entries, pageUrl) {
  const groups = new Map();
  for (const entry of entries || []) {
    const path = String(entry?.group || '').trim() || 'Other';
    if (!groups.has(path)) groups.set(path, []);
    groups.get(path).push(entry);
  }
  return Array.from(groups, ([path, groupEntries]) => ({
    path,
    hasPageMatch: groupEntries.some((entry) => matchesEntryUrl(entry?.url, pageUrl)),
    entries: sortEntriesForPage(groupEntries, pageUrl),
  })).sort((left, right) => {
    return groupDepth(left.path) - groupDepth(right.path)
      || compareText(left.path, right.path);
  });
}

/**
 * Default to active-site credentials. If the site has no match, fall back to
 * the whole Vault so the popup remains useful; a search always spans it.
 */
export function filterEntriesForPopup(entries, pageUrl, query = '') {
  const source = Array.from(entries || []);
  const normalizedQuery = String(query || '').toLowerCase().trim();
  if (normalizedQuery) {
    return source.filter((entry) =>
      [entry?.title, entry?.username, entry?.url, entry?.group]
        .some((value) => String(value || '').toLowerCase().includes(normalizedQuery)));
  }

  // A standalone unlock window has no active HTTP(S) page. Showing all entries
  // there is more useful than an unexplained empty list.
  if (!pageUrl) return source;
  const matches = source.filter((entry) => matchesEntryUrl(entry?.url, pageUrl));
  return matches.length ? matches : source;
}
