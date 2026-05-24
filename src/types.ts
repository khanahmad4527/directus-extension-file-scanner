export type ScannerBackend = 'clamav';
export type ScannerMode = 'local' | 'tcp' | 'socket';
export type InfectedAction = 'delete' | 'quarantine' | 'log-only';
export type ScanErrorAction = 'allow' | 'delete';

export type ScanResult = 'clean' | 'infected' | 'scan_error' | 'skipped';
export type ActionTaken = 'none' | 'deleted' | 'quarantined' | 'logged';

export type ScanVerdict =
  | { result: 'clean'; viruses: []; durationMs: number; scannerVersion: string }
  | { result: 'infected'; viruses: string[]; durationMs: number; scannerVersion: string }
  | { result: 'scan_error'; error: string; durationMs: number; scannerVersion: string };

export interface IScanner {
  readonly backend: ScannerBackend;
  getVersion(): Promise<string>;
  scan(filePath: string): Promise<ScanVerdict>;
  dispose?(): Promise<void>;
}

export interface FileScannerConfig {
  enabled: boolean;
  backend: ScannerBackend;
  mode: ScannerMode;
  host?: string;
  port?: number;
  socket?: string;
  clamscanPath?: string;
  clamdscanPath?: string;
  preferDaemon: boolean;
  timeoutMs: number;
  maxFileSizeBytes: number;
  onInfected: InfectedAction;
  onScanError: ScanErrorAction;
  retryCount: number;
  retryDelayMs: number;
  mimeAllowlist: string[] | null;
  mimeBlocklist: string[];
  bypassFolders: string[];
  bypassRoles: string[];
  webhookTargets: WebhookTarget[];
  notifyUsers: string[];
  resetMeta: boolean;
  debug: boolean;
}

export interface WebhookTarget {
  /** Receiver URL — POSTed once per scanned-and-infected file. */
  url: string;
  /**
   * Optional per-URL secret used to HMAC-SHA256-sign the body. When set,
   * adds the `X-File-Scanner-Signature: sha256=<hex>` header for this URL.
   */
  secret?: string;
  /**
   * Optional extra request headers (e.g. `{ "Authorization": "Bearer abc" }`).
   * Cannot override the framework-controlled `Content-Type` /
   * `User-Agent` / `X-File-Scanner-Signature` headers.
   */
  headers?: Record<string, string>;
}

export interface UploadPayload {
  id?: string;
  filename_download: string;
  filename_disk: string;
  type: string;
  filesize: number;
  storage: string;
  folder?: string | null;
  uploaded_by?: string | null;
}

export interface AuditRow {
  file_id: string | null;
  filename: string;
  filename_disk: string;
  mime_type: string;
  file_size: number;
  scan_result: ScanResult;
  viruses: string[];
  action_taken: ActionTaken;
  scanner_backend: ScannerBackend;
  scanner_version: string;
  scan_duration_ms: number;
  scanned_at: string;
  error_message: string | null;
  triggered_by: string | null;
}

export interface WebhookPayload {
  event: 'file_scanner.infected';
  scan_log_id: string;
  file_id: string | null;
  filename: string;
  mime_type: string;
  file_size: number;
  viruses: string[];
  action_taken: 'deleted' | 'quarantined' | 'logged';
  triggered_by: string | null;
  scanner_backend: ScannerBackend;
  scanner_version: string;
  scanned_at: string;
  directus_url?: string;
}

export type BypassReason =
  | 'disabled'
  | 'oversize'
  | 'mime-not-allowlisted'
  | 'mime-blocklisted'
  | 'folder-bypassed'
  | 'role-bypassed'
  | 'non-local-storage';

export interface Logger {
  info(msg: string, meta?: unknown): void;
  warn(msg: string, meta?: unknown): void;
  error(msg: string, meta?: unknown): void;
  debug(msg: string, meta?: unknown): void;
}
