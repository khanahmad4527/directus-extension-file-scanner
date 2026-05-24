import type {
  BypassReason,
  FileScannerConfig,
  UploadPayload,
} from './types.js';

export interface BypassDecision {
  bypass: boolean;
  reason?: BypassReason;
}

export function shouldBypass(
  payload: UploadPayload,
  uploaderRole: string | null,
  config: FileScannerConfig,
): BypassDecision {
  if (!config.enabled) return { bypass: true, reason: 'disabled' };

  if (payload.storage && payload.storage !== 'local') {
    return { bypass: true, reason: 'non-local-storage' };
  }

  if (
    typeof payload.filesize === 'number' &&
    payload.filesize > config.maxFileSizeBytes
  ) {
    return { bypass: true, reason: 'oversize' };
  }

  const mime = (payload.type ?? '').toLowerCase();

  if (config.mimeBlocklist.length > 0 && config.mimeBlocklist.includes(mime)) {
    return { bypass: true, reason: 'mime-blocklisted' };
  }

  if (config.mimeAllowlist !== null) {
    if (!config.mimeAllowlist.includes(mime)) {
      return { bypass: true, reason: 'mime-not-allowlisted' };
    }
  }

  if (
    payload.folder &&
    config.bypassFolders.length > 0 &&
    config.bypassFolders.includes(payload.folder)
  ) {
    return { bypass: true, reason: 'folder-bypassed' };
  }

  if (
    uploaderRole &&
    config.bypassRoles.length > 0 &&
    config.bypassRoles.includes(uploaderRole)
  ) {
    return { bypass: true, reason: 'role-bypassed' };
  }

  return { bypass: false };
}
