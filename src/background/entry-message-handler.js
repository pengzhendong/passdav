import { MSG } from '../lib/messages.js';
import * as store from '../lib/kdbx-store.js';
import { parseTotpSeed } from '../lib/totp.js';
import {
  boundedAttachmentData,
  boundedString,
  normalizeAdditionalAttributes,
  normalizeAdditionalUrls,
} from './message-guards.js';

const ENTRY_MESSAGE_TYPES = new Set([
  MSG.GET_ALL_ENTRIES,
  MSG.GET_ENTRY_PASSWORD,
  MSG.GET_ENTRY_EDITOR_DATA,
  MSG.GET_ENTRY_CREATE_DATA,
  MSG.CREATE_ENTRY_DETAILS,
  MSG.CLONE_ENTRY_DETAILS,
  MSG.UPDATE_ENTRY_DETAILS,
  MSG.DELETE_ENTRY,
  MSG.GET_RECYCLE_BIN,
  MSG.RESTORE_RECYCLED_ENTRY,
  MSG.GET_ENTRY_HISTORY,
  MSG.GET_PASSWORD_HEALTH,
  MSG.GET_ENTRY_ATTACHMENT,
  MSG.ADD_ENTRY_ATTACHMENTS,
  MSG.REMOVE_ENTRY_ATTACHMENT,
  MSG.RESTORE_ENTRY_HISTORY,
]);

export function canHandleEntryMessage(type) {
  return ENTRY_MESSAGE_TYPES.has(type);
}

export async function handleEntryMessage(msg, sender, {
  markActivity,
  notifyVaultWriteStatus,
  queueVaultWrite,
  requireExtensionUi,
}) {
  requireExtensionUi(sender);
  switch (msg.type) {
    case MSG.GET_ALL_ENTRIES:
      return store.getAllEntrySummariesForUi();

    case MSG.GET_ENTRY_PASSWORD: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const entry = store.getEntryById(entryId);
      if (!entry) throw new Error('Entry not found');
      await markActivity();
      return { password: entry.password };
    }

    case MSG.GET_ENTRY_EDITOR_DATA: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const entry = store.getEntryById(entryId);
      if (!entry) throw new Error('Entry not found');
      await markActivity();
      return {
        entry: {
          id: entry.id,
          title: entry.title,
          username: entry.username,
          url: entry.url,
          additionalUrls: entry.additionalUrls || [],
          notes: entry.notes,
          groupId: entry.groupId,
          hasPassword: Boolean(entry.password),
          hasTotp: Boolean(entry.totp),
          totpValue: entry.totp || '',
        },
        attributes: store.getEntryAdditionalAttributes(entryId) || [],
        metadata: store.getEntryMetadata(entryId),
        history: store.getEntryHistory(entryId) || [],
        groups: store.getGroups(),
      };
    }

    case MSG.GET_ENTRY_CREATE_DATA:
      if (!store.isLoaded()) throw new Error('Unlock the Vault before creating an entry');
      await markActivity();
      return { groups: store.getGroups() };

    case MSG.CREATE_ENTRY_DETAILS: {
      const fields = normalizedEntryFields(msg, { includePassword: true });
      const totp = normalizedTotp(msg.totpValue || '');
      const writeRequestId = msg.writeRequestId === undefined
        ? ''
        : boundedString(msg.writeRequestId, 'write request id');
      const id = await queueVaultWrite(
        () => store.addEntry({ ...fields, totp }),
        {
          onMutated: (entryId) => notifyVaultWriteStatus(writeRequestId, 'accepted', { entryId }),
        },
      );
      return { created: true, entryId: id };
    }

    case MSG.CLONE_ENTRY_DETAILS: {
      const sourceEntryId = boundedString(msg.sourceEntryId, 'source entry id');
      const fields = normalizedEntryFields(msg);
      if (msg.passwordChanged === true) fields.password = boundedString(msg.password, 'password');
      const totpAction = msg.totpAction || 'keep';
      if (!['keep', 'set', 'remove'].includes(totpAction)) throw new Error('Invalid TOTP action');
      if (totpAction === 'remove') fields.totp = '';
      if (totpAction === 'set') fields.totp = normalizedTotp(msg.totpValue);
      const writeRequestId = msg.writeRequestId === undefined
        ? ''
        : boundedString(msg.writeRequestId, 'write request id');
      const id = await queueVaultWrite(
        () => store.cloneEntry(sourceEntryId, fields),
        {
          onMutated: (entryId) => notifyVaultWriteStatus(writeRequestId, 'accepted', { entryId }),
        },
      );
      return { cloned: true, entryId: id };
    }

    case MSG.UPDATE_ENTRY_DETAILS: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const fields = normalizedEntryFields(msg);
      if (msg.passwordChanged === true) fields.password = boundedString(msg.password, 'password');
      const totpAction = msg.totpAction || 'keep';
      if (!['keep', 'set', 'remove'].includes(totpAction)) throw new Error('Invalid TOTP action');
      if (totpAction === 'remove') fields.totp = '';
      if (totpAction === 'set') fields.totp = normalizedTotp(msg.totpValue);
      const updated = await queueVaultWrite(() => store.updateEntry(entryId, fields));
      return { updated: updated !== false };
    }

    case MSG.DELETE_ENTRY: {
      const entryId = boundedString(msg.entryId, 'entry id');
      await queueVaultWrite(() => store.deleteEntryToRecycleBin(entryId));
      return { deleted: true, recycled: true };
    }

    case MSG.GET_RECYCLE_BIN:
      if (!store.isLoaded()) throw new Error('Unlock the Vault to view the recycle bin');
      await markActivity();
      return { entries: store.getRecycledEntrySummaries() };

    case MSG.RESTORE_RECYCLED_ENTRY: {
      const entryId = boundedString(msg.entryId, 'entry id');
      await queueVaultWrite(() => store.restoreRecycledEntry(entryId));
      return { restored: true };
    }

    case MSG.GET_ENTRY_HISTORY: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const history = store.getEntryHistory(entryId);
      if (!history) throw new Error('Entry not found');
      await markActivity();
      return { history };
    }

    case MSG.GET_PASSWORD_HEALTH:
      if (!store.isLoaded()) throw new Error('Unlock the Vault to run the offline health report');
      await markActivity();
      return store.getPasswordHealthReport();

    case MSG.GET_ENTRY_ATTACHMENT: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const name = boundedString(msg.name, 'attachment name');
      const attachment = store.getEntryAttachment(entryId, name);
      if (!attachment) throw new Error('Attachment not found');
      await markActivity();
      return attachment;
    }

    case MSG.ADD_ENTRY_ATTACHMENTS: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const attachments = normalizedAttachments(msg.attachments);
      await queueVaultWrite(() => store.addEntryAttachments(entryId, attachments));
      return { added: attachments.length };
    }

    case MSG.REMOVE_ENTRY_ATTACHMENT: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const name = boundedString(msg.name, 'attachment name');
      await queueVaultWrite(() => store.removeEntryAttachment(entryId, name));
      return { removed: true };
    }

    case MSG.RESTORE_ENTRY_HISTORY: {
      const entryId = boundedString(msg.entryId, 'entry id');
      const revisionIndex = Number(msg.revisionIndex);
      const modifiedAt = boundedString(msg.modifiedAt || '', 'revision timestamp');
      await queueVaultWrite(() => store.restoreEntryHistory(entryId, revisionIndex, modifiedAt));
      return { restored: true };
    }

    default:
      throw new Error(`Unsupported entry message: ${msg.type}`);
  }
}

function normalizedEntryFields(msg, { includePassword = false } = {}) {
  const fields = {
    title: boundedString(msg.title, 'title'),
    username: boundedString(msg.username, 'username'),
    url: boundedString(msg.url, 'URL'),
    additionalUrls: normalizeAdditionalUrls(msg.additionalUrls),
    notes: boundedString(msg.notes, 'notes'),
    groupId: boundedString(msg.groupId, 'group id'),
    attributes: normalizeAdditionalAttributes(msg.attributes),
  };
  if (includePassword) fields.password = boundedString(msg.password, 'password');
  return fields;
}

function normalizedTotp(value) {
  const totp = boundedString(value, 'TOTP secret').trim();
  if (totp.length > 8192) throw new Error('TOTP value is too long');
  if (totp && !parseTotpSeed(totp)) {
    throw new Error('Invalid TOTP secret. Paste a Base32 secret or an otpauth:// URI.');
  }
  return totp;
}

function normalizedAttachments(value) {
  if (!Array.isArray(value) || value.length > 10) throw new Error('Invalid attachment list');
  const encodedTotal = value.reduce(
    (total, attachment) => total + (typeof attachment?.base64 === 'string' ? attachment.base64.length : 0),
    0,
  );
  if (encodedTotal > 14 * 1024 * 1024) throw new Error('Attachments exceed the 10 MB batch limit');
  return value.map((attachment, index) => ({
    name: boundedString(attachment?.name, `attachment ${index + 1} name`),
    base64: boundedAttachmentData(attachment?.base64, `attachment ${index + 1} data`),
  }));
}
