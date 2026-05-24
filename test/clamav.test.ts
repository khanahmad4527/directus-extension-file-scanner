import { describe, it, expect, vi, beforeEach } from 'vitest';
import { loadConfig } from '../src/config.js';

interface MockOptions {
  version?: string;
  versionThrows?: boolean;
  scanResults?: Array<
    | { isInfected: boolean | null; viruses?: string[] }
    | { error: string }
    | { delayMs: number; isInfected: boolean | null; viruses?: string[] }
  >;
}

const state: MockOptions = { scanResults: [] };

vi.mock('clamscan', () => {
  function MockClamScan() {
    return {
      async init(_opts: unknown) {
        let scanIndex = 0;
        return {
          getVersion: async () => {
            if (state.versionThrows) throw new Error('version unavailable');
            return state.version ?? 'ClamAV 1.5.2';
          },
          isInfected: async (filePath: string) => {
            const idx = scanIndex++;
            const r = state.scanResults?.[idx];
            if (!r) return { isInfected: false, viruses: [], file: filePath };
            if ('error' in r) throw new Error(r.error);
            if ('delayMs' in r) {
              await new Promise((res) => setTimeout(res, r.delayMs));
            }
            return {
              isInfected: r.isInfected,
              viruses: r.viruses ?? [],
              file: filePath,
            };
          },
        };
      },
    };
  }
  return { default: MockClamScan };
});

const { ClamAVScanner } = await import('../src/scanners/clamav.js');

beforeEach(() => {
  state.version = undefined;
  state.versionThrows = false;
  state.scanResults = [];
});

describe('ClamAVScanner', () => {
  it('returns clean verdict with cached version on a clean file', async () => {
    state.scanResults = [{ isInfected: false }];
    const scanner = await ClamAVScanner.init(loadConfig({}));
    const v1 = await scanner.getVersion();
    const v2 = await scanner.getVersion();
    expect(v1).toBe('ClamAV 1.5.2');
    expect(v2).toBe(v1);
    const verdict = await scanner.scan('/tmp/clean.txt');
    expect(verdict.result).toBe('clean');
    expect(verdict.scannerVersion).toBe('ClamAV 1.5.2');
    expect(verdict.durationMs).toBeGreaterThanOrEqual(0);
  });

  it('returns infected verdict with virus list', async () => {
    state.scanResults = [
      { isInfected: true, viruses: ['Eicar-Test-Signature'] },
    ];
    const scanner = await ClamAVScanner.init(loadConfig({}));
    const verdict = await scanner.scan('/tmp/eicar.com.txt');
    expect(verdict.result).toBe('infected');
    if (verdict.result === 'infected') {
      expect(verdict.viruses).toEqual(['Eicar-Test-Signature']);
    }
  });

  it('returns scan_error on inconclusive verdict (isInfected = null)', async () => {
    state.scanResults = [{ isInfected: null }];
    const scanner = await ClamAVScanner.init(loadConfig({}));
    const verdict = await scanner.scan('/tmp/whatever');
    expect(verdict.result).toBe('scan_error');
  });

  it('retries on a connection error then succeeds', async () => {
    state.scanResults = [
      { error: 'connect ECONNREFUSED 127.0.0.1:3310' },
      { isInfected: false },
    ];
    const cfg = loadConfig({
      FILE_SCANNER_RETRY_COUNT: '2',
      FILE_SCANNER_RETRY_DELAY_MS: '5',
    });
    const scanner = await ClamAVScanner.init(cfg);
    const verdict = await scanner.scan('/tmp/file');
    expect(verdict.result).toBe('clean');
  });

  it('gives up after exhausting retries on persistent connection errors', async () => {
    state.scanResults = [
      { error: 'connect ECONNREFUSED 127.0.0.1:3310' },
      { error: 'connect ECONNREFUSED 127.0.0.1:3310' },
      { error: 'connect ECONNREFUSED 127.0.0.1:3310' },
    ];
    const cfg = loadConfig({
      FILE_SCANNER_RETRY_COUNT: '2',
      FILE_SCANNER_RETRY_DELAY_MS: '1',
    });
    const scanner = await ClamAVScanner.init(cfg);
    const verdict = await scanner.scan('/tmp/file');
    expect(verdict.result).toBe('scan_error');
    if (verdict.result === 'scan_error') {
      expect(verdict.error).toMatch(/ECONNREFUSED/);
    }
  });

  it('does NOT retry on a non-connection error (different surface)', async () => {
    state.scanResults = [
      { error: 'Permission denied' },
      // If we incorrectly retried, this would succeed and the verdict would be clean.
      { isInfected: false },
    ];
    const cfg = loadConfig({
      FILE_SCANNER_RETRY_COUNT: '2',
      FILE_SCANNER_RETRY_DELAY_MS: '1',
    });
    const scanner = await ClamAVScanner.init(cfg);
    const verdict = await scanner.scan('/tmp/file');
    expect(verdict.result).toBe('scan_error');
    if (verdict.result === 'scan_error') {
      expect(verdict.error).toMatch(/Permission denied/);
    }
  });

  it('returns scan_error when scan exceeds the configured timeout', async () => {
    state.scanResults = [{ delayMs: 200, isInfected: false }];
    const cfg = loadConfig({
      FILE_SCANNER_TIMEOUT_MS: '40',
      FILE_SCANNER_RETRY_COUNT: '0',
    });
    const scanner = await ClamAVScanner.init(cfg);
    const verdict = await scanner.scan('/tmp/slow');
    expect(verdict.result).toBe('scan_error');
    if (verdict.result === 'scan_error') {
      expect(verdict.error).toMatch(/timed out/i);
    }
  });

  it('falls back gracefully when getVersion() throws', async () => {
    state.versionThrows = true;
    state.scanResults = [{ isInfected: false }];
    const scanner = await ClamAVScanner.init(loadConfig({}));
    const verdict = await scanner.scan('/tmp/file');
    expect(verdict.result).toBe('clean');
    expect(verdict.scannerVersion).toBe('ClamAV');
  });
});
