import { performance } from 'node:perf_hooks';
import type {
  FileScannerConfig,
  IScanner,
  Logger,
  ScanVerdict,
  ScannerBackend,
} from '../types.js';

interface ClamScanInstance {
  getVersion?: () => Promise<string>;
  isInfected: (
    filePath: string,
  ) => Promise<{ isInfected: boolean | null; viruses: string[]; file?: string }>;
}

interface ClamScanModule {
  init: (opts: Record<string, unknown>) => Promise<ClamScanInstance>;
}

const NOOP_LOGGER: Logger = {
  info() {},
  warn() {},
  error() {},
  debug() {},
};

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function buildClamscanOptions(config: FileScannerConfig) {
  const clamscan: Record<string, unknown> = {
    path: config.clamscanPath,
    active: config.mode === 'local' && !config.preferDaemon,
  };
  const clamdscan: Record<string, unknown> = {
    path: config.clamdscanPath,
    timeout: config.timeoutMs,
    localFallback: false,
    active: true,
  };

  if (config.mode === 'tcp') {
    clamdscan.host = config.host;
    clamdscan.port = config.port;
  } else if (config.mode === 'socket') {
    clamdscan.socket = config.socket;
  } else {
    // local mode
    clamdscan.active = config.preferDaemon;
    clamscan.active = true;
  }

  return {
    removeInfected: false,
    quarantineInfected: false,
    debugMode: config.debug,
    fileList: null,
    scanLog: null,
    scanRecursively: false,
    clamscan,
    clamdscan,
    preference: config.preferDaemon ? 'clamdscan' : 'clamscan',
  };
}

function classifyError(err: unknown): 'connection' | 'other' {
  const msg = err instanceof Error ? err.message : String(err);
  if (
    /ECONNREFUSED|ECONNRESET|ETIMEDOUT|EHOSTUNREACH|ENOTFOUND|EPIPE|connection|socket/i.test(
      msg,
    )
  ) {
    return 'connection';
  }
  return 'other';
}

async function loadClamscan(): Promise<ClamScanModule> {
  const mod: any = await import('clamscan');
  const Ctor = mod.default ?? mod;
  if (typeof Ctor === 'function') {
    const instance = new Ctor();
    if (typeof instance.init === 'function') {
      return instance as ClamScanModule;
    }
  }
  throw new Error('Could not resolve clamscan constructor');
}

export class ClamAVScanner implements IScanner {
  readonly backend: ScannerBackend = 'clamav';

  private readonly client: ClamScanInstance;
  private readonly config: FileScannerConfig;
  private readonly logger: Logger;
  private cachedVersion: string | null = null;

  private constructor(
    client: ClamScanInstance,
    config: FileScannerConfig,
    logger: Logger,
  ) {
    this.client = client;
    this.config = config;
    this.logger = logger;
  }

  static async init(
    config: FileScannerConfig,
    logger: Logger = NOOP_LOGGER,
  ): Promise<ClamAVScanner> {
    const factory = await loadClamscan();
    const client = await factory.init(buildClamscanOptions(config));
    logger.info('ClamAV scanner initialised', {
      mode: config.mode,
      host: config.mode === 'tcp' ? config.host : undefined,
      port: config.mode === 'tcp' ? config.port : undefined,
      socket: config.mode === 'socket' ? config.socket : undefined,
    });
    return new ClamAVScanner(client, config, logger);
  }

  async getVersion(): Promise<string> {
    if (this.cachedVersion) return this.cachedVersion;
    try {
      if (typeof this.client.getVersion === 'function') {
        const raw = await this.client.getVersion();
        const version = (raw ?? '').toString().trim() || 'ClamAV (unknown version)';
        this.cachedVersion = version;
        return version;
      }
    } catch (err) {
      this.logger.debug('Failed to read ClamAV version', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
    this.cachedVersion = 'ClamAV';
    return this.cachedVersion;
  }

  async scan(filePath: string): Promise<ScanVerdict> {
    const started = performance.now();
    const version = await this.getVersion();
    const maxAttempts = Math.max(1, this.config.retryCount + 1);
    let lastError: unknown = null;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        const result = await this.runScan(filePath);
        const durationMs = Math.round(performance.now() - started);
        if (result.isInfected === true) {
          return {
            result: 'infected',
            viruses: result.viruses ?? [],
            durationMs,
            scannerVersion: version,
          };
        }
        if (result.isInfected === false) {
          return {
            result: 'clean',
            viruses: [],
            durationMs,
            scannerVersion: version,
          };
        }
        // Null means inconclusive — treat as scan_error.
        return {
          result: 'scan_error',
          error: 'Scanner returned an inconclusive verdict',
          durationMs,
          scannerVersion: version,
        };
      } catch (err) {
        lastError = err;
        const kind = classifyError(err);
        if (kind !== 'connection' || attempt === maxAttempts) break;
        this.logger.warn(
          `ClamAV scan attempt ${attempt} failed, retrying in ${this.config.retryDelayMs}ms`,
          { error: err instanceof Error ? err.message : String(err) },
        );
        await sleep(this.config.retryDelayMs);
      }
    }

    const durationMs = Math.round(performance.now() - started);
    return {
      result: 'scan_error',
      error: lastError instanceof Error ? lastError.message : String(lastError),
      durationMs,
      scannerVersion: version,
    };
  }

  private runScan(
    filePath: string,
  ): Promise<{ isInfected: boolean | null; viruses: string[] }> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        reject(new Error(`Scan timed out after ${this.config.timeoutMs}ms`));
      }, this.config.timeoutMs);

      this.client
        .isInfected(filePath)
        .then((res) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({
            isInfected: res.isInfected ?? null,
            viruses: res.viruses ?? [],
          });
        })
        .catch((err) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(err);
        });
    });
  }
}
