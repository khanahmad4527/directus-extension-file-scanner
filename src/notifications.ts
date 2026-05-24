import type {
  ActionTaken,
  FileScannerConfig,
  Logger,
} from './types.js';

export interface NotificationServices {
  NotificationsService: new (opts: {
    schema: unknown;
    accountability?: unknown;
  }) => {
    createOne(data: Record<string, unknown>): Promise<unknown>;
  };
}

export interface InfectedNotificationInput {
  filename: string;
  fileId: string | null;
  scanLogId: string | null;
  viruses: string[];
  actionTaken: ActionTaken;
  scannerVersion: string;
  uploaderId: string | null;
}

const NOOP_LOGGER: Logger = {
  info() {},
  warn() {},
  error() {},
  debug() {},
};

function buildMessage(input: InfectedNotificationInput): string {
  const lines = [
    `Malware detected on a file uploaded to Directus.`,
    ``,
    `File: ${input.filename}`,
    `Threats: ${input.viruses.length > 0 ? input.viruses.join(', ') : 'unknown'}`,
    `Action taken: ${input.actionTaken}`,
    `Scanner: ${input.scannerVersion}`,
  ];
  if (input.uploaderId) lines.push(`Uploader user id: ${input.uploaderId}`);
  if (input.scanLogId) lines.push(`Audit row: virus_scan_logs/${input.scanLogId}`);
  return lines.join('\n');
}

export async function notifyInfected(
  input: InfectedNotificationInput,
  config: FileScannerConfig,
  services: NotificationServices,
  schema: unknown,
  logger: Logger = NOOP_LOGGER,
): Promise<void> {
  if (config.notifyUsers.length === 0) return;

  const subject = `Malware detected: ${input.filename}`;
  const message = buildMessage(input);

  // Link to the file row when it still exists (quarantine / log-only).
  // After delete, the directus_files row is gone — link to the audit row instead.
  const fileRowAlive =
    input.fileId !== null && input.actionTaken !== 'deleted';
  const collection = fileRowAlive ? 'directus_files' : 'virus_scan_logs';
  const item = fileRowAlive ? input.fileId : input.scanLogId;

  const notifications = new services.NotificationsService({ schema });

  await Promise.all(
    config.notifyUsers.map(async (recipient) => {
      try {
        await notifications.createOne({
          recipient,
          subject,
          message,
          collection,
          item,
          status: 'inbox',
        });
      } catch (err) {
        logger.warn('Failed to deliver in-app notification', {
          recipient,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }),
  );
}
