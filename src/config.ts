import type {
  FileScannerConfig,
  InfectedAction,
  ScanErrorAction,
  ScannerBackend,
  ScannerMode,
  WebhookTarget,
} from './types.js';

// Directus 11's env loader auto-coerces values: "true"/"false" become booleans,
// numeric strings become numbers, etc. Our parsers must accept the raw types
// we get back from the loader, not just strings.
type EnvValue = string | number | boolean | null | undefined;
type Env = Record<string, EnvValue>;

const TRUTHY = new Set(['1', 'true', 'TRUE', 'yes', 'YES', 'on', 'ON']);
const FALSY = new Set(['0', 'false', 'FALSE', 'no', 'NO', 'off', 'OFF']);

function parseBool(value: EnvValue, fallback: boolean): boolean {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return value !== 0;
  if (TRUTHY.has(value)) return true;
  if (FALSY.has(value)) return false;
  return fallback;
}

function parseInteger(value: EnvValue, fallback: number): number {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'number') return Number.isFinite(value) ? value : fallback;
  const n = Number.parseInt(String(value), 10);
  return Number.isFinite(n) ? n : fallback;
}

function parseList(value: EnvValue, lowercase = false): string[] {
  if (value === undefined || value === null || value === '') return [];
  return String(value)
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .map((entry) => (lowercase ? entry.toLowerCase() : entry));
}

function asString(value: EnvValue): string | undefined {
  if (value === undefined || value === null) return undefined;
  return String(value);
}

function parseEnum<T extends string>(
  value: EnvValue,
  allowed: readonly T[],
  fallback: T,
): T {
  const s = asString(value);
  if (!s) return fallback;
  return (allowed as readonly string[]).includes(s) ? (s as T) : fallback;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

function coerceHeaders(input: unknown): Record<string, string> | undefined {
  if (!isPlainObject(input)) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(input)) {
    if (typeof k !== 'string' || k.length === 0) continue;
    if (v === undefined || v === null) continue;
    out[k] = String(v);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

interface ConfigFile {
  webhooks?: unknown;
}

/**
 * Parse a JSON config file's `webhooks` array into a typed list of
 * WebhookTarget. Tolerates malformed entries: each invalid record is
 * warned-about and skipped.
 */
function parseWebhooksFromFile(
  raw: unknown,
  warn: (msg: string) => void,
): WebhookTarget[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    warn('Config file: "webhooks" must be a JSON array of {url, secret?, headers?} objects.');
    return [];
  }
  const targets: WebhookTarget[] = [];
  for (let i = 0; i < raw.length; i++) {
    const entry = raw[i];
    if (!isPlainObject(entry)) {
      warn(`Config file: webhooks[${i}] is not an object; skipping.`);
      continue;
    }
    const url = typeof entry.url === 'string' ? entry.url.trim() : '';
    if (!url) {
      warn(`Config file: webhooks[${i}] missing "url"; skipping.`);
      continue;
    }
    const target: WebhookTarget = { url };
    if (typeof entry.secret === 'string' && entry.secret.length > 0) {
      target.secret = entry.secret;
    }
    const headers = coerceHeaders(entry.headers);
    if (headers) target.headers = headers;
    targets.push(target);
  }
  return targets;
}

/**
 * Combine the env form (`FILE_SCANNER_WEBHOOK_URL` + `FILE_SCANNER_WEBHOOK_SECRET`)
 * with the file form (`webhooks` array inside the file pointed to by
 * `FILE_SCANNER_CONFIG_FILE`). Both can coexist; file entries are appended
 * after env entries.
 *
 * Secret matching for env URLs:
 *  - 0 secrets         → URLs go unsigned.
 *  - 1 secret          → shared across all env URLs (backwards-compatible).
 *  - N == URL count    → positional 1:1 by index.
 *  - any other count   → warn and drop secrets entirely (refusing to sign
 *                        with a possibly-wrong key is safer than guessing).
 *
 * File entries are independent: each has its own `secret`/`headers` if any.
 */
function buildWebhookTargets(
  env: Env,
  fileWebhooks: WebhookTarget[],
  warn: (msg: string) => void,
): WebhookTarget[] {
  const urls = parseList(env.FILE_SCANNER_WEBHOOK_URL);
  const secrets = parseList(env.FILE_SCANNER_WEBHOOK_SECRET);

  let pickSecret: (i: number) => string | undefined;
  if (secrets.length === 0) {
    pickSecret = () => undefined;
  } else if (secrets.length === 1) {
    pickSecret = () => secrets[0];
  } else if (secrets.length === urls.length) {
    pickSecret = (i) => secrets[i];
  } else {
    warn(
      `FILE_SCANNER_WEBHOOK_SECRET has ${secrets.length} entries but ` +
        `FILE_SCANNER_WEBHOOK_URL has ${urls.length} URL(s). ` +
        `Provide either one shared secret, or exactly one secret per URL. ` +
        `For now, env URLs will be sent unsigned.`,
    );
    pickSecret = () => undefined;
  }

  const fromEnv = urls.map<WebhookTarget>((url, i) => {
    const secret = pickSecret(i);
    return secret ? { url, secret } : { url };
  });

  return [...fromEnv, ...fileWebhooks];
}

export interface LoadConfigOptions {
  warn?: (msg: string) => void;
  /**
   * Raw contents of the optional JSON config file pointed to by
   * `FILE_SCANNER_CONFIG_FILE`. The hook entry reads the file synchronously
   * and passes the string here. Keeping config.ts pure (no FS access) keeps
   * unit tests simple.
   */
  configFileContent?: string;
}

export function loadConfig(env: Env, opts: LoadConfigOptions = {}): FileScannerConfig {
  const warn = opts.warn ?? (() => {});

  let fileWebhooks: WebhookTarget[] = [];
  if (opts.configFileContent && opts.configFileContent.trim() !== '') {
    let parsed: ConfigFile | null = null;
    try {
      const obj = JSON.parse(opts.configFileContent);
      parsed = isPlainObject(obj) ? (obj as ConfigFile) : null;
      if (!parsed) {
        warn('Config file root must be a JSON object; ignoring.');
      }
    } catch (err) {
      warn(
        `Config file is not valid JSON; ignoring. Error: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
    if (parsed) {
      fileWebhooks = parseWebhooksFromFile(parsed.webhooks, warn);
    }
  }

  const rawBackend = asString(env.FILE_SCANNER_BACKEND);
  let backend: ScannerBackend = 'clamav';
  if (rawBackend && rawBackend !== 'clamav') {
    warn(
      `FILE_SCANNER_BACKEND="${rawBackend}" is not supported in v1; falling back to "clamav".`,
    );
    backend = 'clamav';
  }

  const mode = parseEnum<ScannerMode>(
    env.FILE_SCANNER_MODE,
    ['local', 'tcp', 'socket'],
    'tcp',
  );

  const onInfected = parseEnum<InfectedAction>(
    env.FILE_SCANNER_ON_INFECTED,
    ['delete', 'quarantine', 'log-only'],
    'delete',
  );

  const onScanError = parseEnum<ScanErrorAction>(
    env.FILE_SCANNER_ON_SCAN_ERROR,
    ['allow', 'delete'],
    'allow',
  );

  // 100 MB default (= 100 × 1024 × 1024 bytes). Set FILE_SCANNER_MAX_FILE_SIZE_BYTES
  // to any positive integer of bytes to override.
  const maxFileSizeBytes = parseInteger(
    env.FILE_SCANNER_MAX_FILE_SIZE_BYTES,
    100 * 1024 * 1024,
  );
  const allowlistRaw = asString(env.FILE_SCANNER_MIME_ALLOWLIST);
  const mimeAllowlist =
    allowlistRaw && allowlistRaw.trim() !== ''
      ? parseList(allowlistRaw, true)
      : null;

  const config: FileScannerConfig = {
    enabled: parseBool(env.FILE_SCANNER_ENABLED, true),
    backend,
    mode,
    host: asString(env.FILE_SCANNER_HOST) ?? 'clamav',
    port: parseInteger(env.FILE_SCANNER_PORT, 3310),
    socket: asString(env.FILE_SCANNER_SOCKET),
    clamscanPath: asString(env.FILE_SCANNER_CLAMSCAN_PATH) ?? '/usr/bin/clamscan',
    clamdscanPath: asString(env.FILE_SCANNER_CLAMDSCAN_PATH) ?? '/usr/bin/clamdscan',
    preferDaemon: parseBool(env.FILE_SCANNER_PREFER_DAEMON, true),
    timeoutMs: parseInteger(env.FILE_SCANNER_TIMEOUT_MS, 60_000),
    maxFileSizeBytes,
    onInfected,
    onScanError,
    retryCount: parseInteger(env.FILE_SCANNER_RETRY_COUNT, 2),
    retryDelayMs: parseInteger(env.FILE_SCANNER_RETRY_DELAY_MS, 2_000),
    mimeAllowlist,
    mimeBlocklist: parseList(env.FILE_SCANNER_MIME_BLOCKLIST, true),
    bypassFolders: parseList(env.FILE_SCANNER_BYPASS_FOLDERS),
    bypassRoles: parseList(env.FILE_SCANNER_BYPASS_ROLES),
    webhookTargets: buildWebhookTargets(env, fileWebhooks, warn),
    notifyUsers: parseList(env.FILE_SCANNER_NOTIFY_USERS),
    resetMeta: parseBool(env.FILE_SCANNER_RESET_META, false),
    debug: parseBool(env.FILE_SCANNER_DEBUG, false),
  };

  return Object.freeze(config);
}
