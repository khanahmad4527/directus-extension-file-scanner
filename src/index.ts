import { defineHook } from '@directus/extensions-sdk';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { applyInfectedAction, deleteFile } from './actions.js';
import { ensureAuditCollection, writeAuditRow } from './audit.js';
import { shouldBypass } from './bypass.js';
import { loadConfig } from './config.js';
import { createLogger } from './logger.js';
import { notifyInfected } from './notifications.js';
import { createScanner } from './scanners/index.js';
import { fireWebhook } from './webhook.js';
import type {
  ActionTaken,
  AuditRow,
  BypassReason,
  FileScannerConfig,
  IScanner,
  Logger,
  ScanResult,
  ScanVerdict,
  UploadPayload,
  WebhookPayload,
} from './types.js';

interface HookEnv {
  STORAGE_LOCAL_ROOT?: string;
  APP_URL?: string;
  PUBLIC_URL?: string;
  [key: string]: string | undefined;
}

function resolveDiskPath(filenameDisk: string, env: HookEnv): string {
  const root = env.STORAGE_LOCAL_ROOT ?? '/directus/uploads';
  return path.resolve(root, filenameDisk);
}

function nowIso(): string {
  return new Date().toISOString();
}

function buildBaseRow(
  payload: UploadPayload,
  fileId: string | null,
  uploaderId: string | null,
): Pick<
  AuditRow,
  | 'file_id'
  | 'filename'
  | 'filename_disk'
  | 'mime_type'
  | 'file_size'
  | 'triggered_by'
  | 'scanned_at'
> {
  return {
    file_id: fileId,
    filename: payload.filename_download ?? payload.filename_disk ?? '',
    filename_disk: payload.filename_disk ?? '',
    mime_type: payload.type ?? '',
    file_size: typeof payload.filesize === 'number' ? payload.filesize : 0,
    triggered_by: uploaderId,
    scanned_at: nowIso(),
  };
}

function buildSkippedRow(
  payload: UploadPayload,
  fileId: string | null,
  uploaderId: string | null,
  reason: BypassReason,
): AuditRow {
  return {
    ...buildBaseRow(payload, fileId, uploaderId),
    scan_result: 'skipped',
    viruses: [],
    action_taken: 'none',
    scanner_backend: 'clamav',
    scanner_version: '',
    scan_duration_ms: 0,
    error_message: `bypass:${reason}`,
  };
}

function buildScanRow(
  payload: UploadPayload,
  fileId: string | null,
  uploaderId: string | null,
  verdict: ScanVerdict,
  actionTaken: ActionTaken,
): AuditRow {
  const base = buildBaseRow(payload, fileId, uploaderId);
  let scanResult: ScanResult;
  let viruses: string[] = [];
  let errorMessage: string | null = null;

  if (verdict.result === 'clean') {
    scanResult = 'clean';
  } else if (verdict.result === 'infected') {
    scanResult = 'infected';
    viruses = verdict.viruses;
  } else {
    scanResult = 'scan_error';
    errorMessage = verdict.error;
  }

  return {
    ...base,
    scan_result: scanResult,
    viruses,
    action_taken: actionTaken,
    scanner_backend: 'clamav',
    scanner_version: verdict.scannerVersion,
    scan_duration_ms: verdict.durationMs,
    error_message: errorMessage,
  };
}

function buildWebhookPayload(
  scanLogId: string,
  row: AuditRow,
  env: HookEnv,
): WebhookPayload {
  const directusUrl = env.PUBLIC_URL ?? env.APP_URL;
  const action: WebhookPayload['action_taken'] =
    row.action_taken === 'none' ? 'logged' : row.action_taken;
  return {
    event: 'file_scanner.infected',
    scan_log_id: scanLogId,
    file_id: row.file_id,
    filename: row.filename,
    mime_type: row.mime_type,
    file_size: row.file_size,
    viruses: row.viruses,
    action_taken: action,
    triggered_by: row.triggered_by,
    scanner_backend: row.scanner_backend,
    scanner_version: row.scanner_version,
    scanned_at: row.scanned_at,
    directus_url: directusUrl,
  };
}

export default defineHook(({ action, init }, ctx) => {
  const services = ctx.services as any;
  const env = ctx.env as HookEnv;
  const directusLogger = ctx.logger as any;
  const getSchema = ctx.getSchema as () => Promise<unknown>;
  const database = (ctx as any).database;

  let config: FileScannerConfig;
  let log: Logger;
  try {
    let configFileContent: string | undefined;
    const configFilePath = (env as Record<string, unknown>).FILE_SCANNER_CONFIG_FILE;
    if (typeof configFilePath === 'string' && configFilePath.trim() !== '') {
      try {
        configFileContent = readFileSync(configFilePath, 'utf8');
      } catch (err) {
        directusLogger?.warn?.(
          `[file-scanner] could not read FILE_SCANNER_CONFIG_FILE="${configFilePath}": ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    }
    config = loadConfig(env, {
      warn: (msg) => directusLogger?.warn?.(`[file-scanner] ${msg}`),
      configFileContent,
    });
    log = createLogger(directusLogger, config.debug);
  } catch (err) {
    directusLogger?.error?.(
      `[file-scanner] failed to load config: ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
    return;
  }

  if (!config.enabled) {
    log.info('File scanner is disabled (FILE_SCANNER_ENABLED=false)');
    return;
  }

  log.debug(
    `Config loaded: backend=${config.backend} mode=${config.mode} ` +
      `onInfected=${config.onInfected} resetMeta=${config.resetMeta} ` +
      `notifyUsers=${config.notifyUsers.length} debug=${config.debug}`,
  );

  let scannerPromise: Promise<IScanner> | null = null;
  const getScanner = (): Promise<IScanner> => {
    if (!scannerPromise) {
      scannerPromise = createScanner(config, { logger: log }).catch((err) => {
        scannerPromise = null;
        throw err;
      });
    }
    return scannerPromise;
  };

  let bootstrapPromise: Promise<void> | null = null;
  const bootstrapAuditCollection = async () => {
    if (bootstrapPromise) return bootstrapPromise;
    bootstrapPromise = (async () => {
      try {
        log.info('Bootstrapping audit collection...');
        const schema = await getSchema();
        await ensureAuditCollection(services, schema, {
          logger: log,
          database,
          resetMeta: config.resetMeta,
        });
      } catch (err) {
        log.error('Failed to ensure audit collection', {
          error: err instanceof Error ? err.message : String(err),
        });
        bootstrapPromise = null; // allow retry on next upload
      }
    })();
    return bootstrapPromise;
  };

  // Run on multiple lifecycle events — Directus 11.17 has been observed to
  // skip `routes.custom.after` in some cluster-mode boots, so we belt-and-brace.
  init('routes.custom.after', () => {
    void bootstrapAuditCollection();
  });
  init('app.after', () => {
    void bootstrapAuditCollection();
  });

  action('files.upload', async (meta, ctxAction) => {
    // Belt-and-brace: if init never fired (e.g. Directus 11.17 cluster-mode
    // skipping `routes.custom.after`), bootstrap the audit collection on the
    // first upload. Idempotent — runs at most once per process.
    await bootstrapAuditCollection();
    const payload = meta.payload as UploadPayload;
    const fileId =
      typeof meta.key === 'string'
        ? meta.key
        : payload.id ?? null;
    const accountability = ctxAction?.accountability as
      | { user?: string | null; role?: string | null }
      | undefined;
    const schema = ctxAction?.schema ?? (await getSchema());
    const uploaderId =
      payload.uploaded_by ?? accountability?.user ?? null;
    const uploaderRole = accountability?.role ?? null;

    const decision = shouldBypass(payload, uploaderRole, config);
    if (decision.bypass) {
      const row = buildSkippedRow(
        payload,
        fileId,
        uploaderId,
        decision.reason ?? 'disabled',
      );
      log.debug('Skipping scan', { reason: decision.reason, fileId });
      await writeAuditRow(row, services, schema, log);
      return;
    }

    let scanner: IScanner;
    try {
      scanner = await getScanner();
    } catch (err) {
      log.error('Could not initialise scanner', {
        error: err instanceof Error ? err.message : String(err),
      });
      const verdict: ScanVerdict = {
        result: 'scan_error',
        error: err instanceof Error ? err.message : String(err),
        durationMs: 0,
        scannerVersion: '',
      };
      // Honor the fail-closed contract even when the scanner never came up.
      // Without this, FILE_SCANNER_ON_SCAN_ERROR=delete would silently leave
      // files in place on cold-start scanner failures.
      let initFailAction: ActionTaken = 'none';
      if (config.onScanError === 'delete' && fileId) {
        const ok = await deleteFile(fileId, services, schema, log);
        if (ok) initFailAction = 'deleted';
      }
      const persistedFileId = initFailAction === 'deleted' ? null : fileId;
      const row = buildScanRow(payload, persistedFileId, uploaderId, verdict, initFailAction);
      await writeAuditRow(row, services, schema, log);
      return;
    }

    const filePath = resolveDiskPath(payload.filename_disk, env);
    log.debug('Scanning file', {
      filename_disk: config.debug ? filePath : payload.filename_disk,
    });

    const verdict = await scanner.scan(filePath);
    let actionTaken: ActionTaken = 'none';

    if (verdict.result === 'infected' && fileId) {
      actionTaken = await applyInfectedAction(fileId, config, services, schema, log);
    } else if (verdict.result === 'scan_error') {
      log.warn('Scan error', { error: verdict.error });
      if (config.onScanError === 'delete' && fileId) {
        const ok = await deleteFile(fileId, services, schema, log);
        if (ok) actionTaken = 'deleted';
      }
    }

    // After a delete, the directus_files row is gone. With our FK constraint
    // (file_id → directus_files.id ON DELETE SET NULL), inserting an audit
    // row that still references the now-deleted UUID is rejected. NULL the
    // file_id so the audit row records the file metadata + verdict but does
    // not attempt to point at a row that no longer exists.
    const persistedFileId = actionTaken === 'deleted' ? null : fileId;
    const row = buildScanRow(payload, persistedFileId, uploaderId, verdict, actionTaken);
    const scanLogId = await writeAuditRow(row, services, schema, log);

    if (verdict.result === 'infected') {
      log.warn('Infected file detected', {
        scan_log_id: scanLogId,
        viruses: verdict.viruses,
        action_taken: actionTaken,
      });
      await notifyInfected(
        {
          filename: row.filename,
          fileId: row.file_id,
          scanLogId,
          viruses: row.viruses,
          actionTaken,
          scannerVersion: row.scanner_version,
          uploaderId: row.triggered_by,
        },
        config,
        services,
        schema,
        log,
      );
      if (config.webhookTargets.length > 0 && scanLogId) {
        const webhookPayload = buildWebhookPayload(scanLogId, row, env);
        await fireWebhook(webhookPayload, config, { logger: log });
      }
    } else if (verdict.result === 'clean') {
      log.debug('File is clean', { scan_log_id: scanLogId });
    }
  });
});
