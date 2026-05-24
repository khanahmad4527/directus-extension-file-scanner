import type { ActionTaken, FileScannerConfig, Logger } from './types.js';

export interface FilesServiceCtor {
  new (opts: { schema: unknown; accountability?: unknown }): {
    deleteOne: (key: string) => Promise<unknown>;
    updateOne: (key: string, data: Record<string, unknown>) => Promise<unknown>;
  };
}

export interface ActionServices {
  FilesService: FilesServiceCtor;
}

const NOOP_LOGGER: Logger = {
  info() {},
  warn() {},
  error() {},
  debug() {},
};

export async function applyInfectedAction(
  fileId: string,
  config: FileScannerConfig,
  services: ActionServices,
  schema: unknown,
  logger: Logger = NOOP_LOGGER,
): Promise<ActionTaken> {
  const filesService = new services.FilesService({ schema });

  switch (config.onInfected) {
    case 'delete': {
      try {
        await filesService.deleteOne(fileId);
        return 'deleted';
      } catch (err) {
        logger.error('Failed to delete infected file', {
          file_id: fileId,
          error: err instanceof Error ? err.message : String(err),
        });
        return 'logged';
      }
    }
    case 'quarantine': {
      try {
        await filesService.updateOne(fileId, { quarantine: true });
        return 'quarantined';
      } catch (err) {
        logger.error('Failed to quarantine infected file', {
          file_id: fileId,
          error: err instanceof Error ? err.message : String(err),
        });
        return 'logged';
      }
    }
    case 'log-only':
    default:
      return 'logged';
  }
}

export async function deleteFile(
  fileId: string,
  services: ActionServices,
  schema: unknown,
  logger: Logger = NOOP_LOGGER,
): Promise<boolean> {
  try {
    const filesService = new services.FilesService({ schema });
    await filesService.deleteOne(fileId);
    return true;
  } catch (err) {
    logger.error('Failed to delete file', {
      file_id: fileId,
      error: err instanceof Error ? err.message : String(err),
    });
    return false;
  }
}
