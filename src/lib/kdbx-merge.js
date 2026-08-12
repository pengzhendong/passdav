import kdbxweb from './kdbxweb.js';

export function analyzeKdbxThreeWayMerge(base, local, remote) {
  const rootId = local?.getDefaultGroup()?.uuid?.id;
  if (!rootId
      || base?.getDefaultGroup()?.uuid?.id !== rootId
      || remote?.getDefaultGroup()?.uuid?.id !== rootId) {
    throw mergeConflict('The remote Vault is not a replica of the unlocked database');
  }

  const baseObjects = databaseObjectSignatures(base);
  const localObjects = databaseObjectSignatures(local);
  const remoteObjects = databaseObjectSignatures(remote);
  const localEntryChanges = changedObjectIds(baseObjects.entries, localObjects.entries);
  const remoteEntryChanges = changedObjectIds(baseObjects.entries, remoteObjects.entries);
  const localGroupChanges = changedObjectIds(baseObjects.groups, localObjects.groups);
  const remoteGroupChanges = changedObjectIds(baseObjects.groups, remoteObjects.groups);
  const entryConflicts = intersect(localEntryChanges, remoteEntryChanges);
  const groupConflicts = intersect(localGroupChanges, remoteGroupChanges);
  const localMetaChanged = mergeMetaSignature(base) !== mergeMetaSignature(local);
  const remoteMetaChanged = mergeMetaSignature(base) !== mergeMetaSignature(remote);
  const metaConflict = localMetaChanged && remoteMetaChanged
    && mergeMetaSignature(local) !== mergeMetaSignature(remote);

  if (entryConflicts.length || groupConflicts.length || metaConflict) {
    const detail = [
      entryConflicts.length ? `${entryConflicts.length} entry` : '',
      groupConflicts.length ? `${groupConflicts.length} group` : '',
      metaConflict ? 'database settings' : '',
    ].filter(Boolean).join(', ');
    throw mergeConflict(`WebDAV merge needs manual review because both sides changed ${detail}`);
  }

  return {
    localChanges: localEntryChanges.size + localGroupChanges.size,
    remoteChanges: remoteEntryChanges.size + remoteGroupChanges.size,
  };
}

function mergeConflict(message) {
  const error = new Error(message);
  error.code = 'MERGE_CONFLICT';
  return error;
}

function signatureText(value) {
  return value instanceof kdbxweb.ProtectedValue ? value.getText() : String(value ?? '');
}

function entryMergeSignature(entry) {
  const fields = Array.from(entry.fields, ([name, value]) => [name, signatureText(value)])
    .sort(([left], [right]) => left.localeCompare(right));
  const binaries = Array.from(entry.binaries, ([name, value]) => {
    const binary = value?.value ?? value;
    let identity = value?.hash;
    if (!identity && binary instanceof kdbxweb.ProtectedValue) {
      const bytes = binary.getBinary();
      try {
        identity = `protected:${bytes.byteLength}:${kdbxweb.ByteUtils.bytesToBase64(bytes)}`;
      } finally {
        bytes.fill(0);
      }
    } else if (!identity && binary instanceof ArrayBuffer) {
      identity = `buffer:${binary.byteLength}:${kdbxweb.ByteUtils.bytesToBase64(binary)}`;
    }
    identity ||= `unknown:${attachmentSize(binary)}`;
    return [name, identity];
  }).sort(([left], [right]) => left.localeCompare(right));
  return JSON.stringify({
    parent: entry.parentGroup?.uuid?.id || '',
    previousParent: entry.previousParentGroup?.id || '',
    fields,
    binaries,
    tags: Array.from(entry.tags || []),
    icon: entry.icon ?? null,
    customIcon: entry.customIcon?.id || '',
    overrideUrl: entry.overrideUrl || '',
    autoType: entry.autoType || null,
    qualityCheck: entry.qualityCheck ?? null,
    lastModified: isoDate(entry.times?.lastModTime),
    locationChanged: isoDate(entry.times?.locationChanged),
    expires: entry.times?.expires === true,
    expiresAt: isoDate(entry.times?.expiryTime),
    history: Array.from(entry.history || [], (revision) => isoDate(revision.times?.lastModTime)),
  });
}

function groupMergeSignature(group) {
  return JSON.stringify({
    parent: group.parentGroup?.uuid?.id || '',
    name: group.name || '',
    notes: group.notes || '',
    icon: group.icon ?? null,
    customIcon: group.customIcon?.id || '',
    expanded: group.expanded ?? null,
    enableAutoType: group.enableAutoType ?? null,
    enableSearching: group.enableSearching ?? null,
    lastModified: isoDate(group.times?.lastModTime),
    locationChanged: isoDate(group.times?.locationChanged),
  });
}

function databaseObjectSignatures(database) {
  const entries = new Map();
  const groups = new Map();
  for (const item of database.getDefaultGroup().allGroupsAndEntries()) {
    if (item instanceof kdbxweb.KdbxEntry) entries.set(item.uuid.id, entryMergeSignature(item));
    else groups.set(item.uuid.id, groupMergeSignature(item));
  }
  return { entries, groups };
}

function changedObjectIds(base, candidate) {
  const changed = new Set();
  for (const id of new Set([...base.keys(), ...candidate.keys()])) {
    if (base.get(id) !== candidate.get(id)) changed.add(id);
  }
  return changed;
}

function intersect(left, right) {
  return [...left].filter((value) => right.has(value));
}

function mergeMetaSignature(database) {
  const meta = database.meta;
  return JSON.stringify({
    name: meta.name || '',
    description: meta.desc || '',
    defaultUser: meta.defaultUser || '',
    recycleBinEnabled: meta.recycleBinEnabled === true,
    recycleBinUuid: meta.recycleBinUuid?.id || '',
    historyMaxItems: meta.historyMaxItems ?? null,
    historyMaxSize: meta.historyMaxSize ?? null,
    maintenanceHistoryDays: meta.maintenanceHistoryDays ?? null,
    color: meta.color || '',
  });
}

function attachmentSize(binary) {
  const value = binary?.value ?? binary;
  if (value instanceof ArrayBuffer) return value.byteLength;
  if (Number.isFinite(value?.byteLength)) return value.byteLength;
  return null;
}

function isoDate(value) {
  return value instanceof Date && Number.isFinite(value.getTime())
    ? value.toISOString()
    : null;
}
