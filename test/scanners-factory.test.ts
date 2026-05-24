import { describe, it, expect, vi } from 'vitest';
import { loadConfig } from '../src/config.js';

vi.mock('clamscan', () => {
  function MockClamScan() {
    return {
      async init() {
        return {
          getVersion: async () => 'ClamAV mock',
          isInfected: async () => ({ isInfected: false, viruses: [] }),
        };
      },
    };
  }
  return { default: MockClamScan };
});

const { createScanner } = await import('../src/scanners/index.js');

describe('createScanner factory', () => {
  it('returns a ClamAVScanner instance for backend=clamav', async () => {
    const cfg = loadConfig({ FILE_SCANNER_BACKEND: 'clamav' });
    const scanner = await createScanner(cfg);
    expect(scanner.backend).toBe('clamav');
    expect(typeof scanner.scan).toBe('function');
    expect(typeof scanner.getVersion).toBe('function');
  });

  it('throws on an unsupported backend (defensive — config layer should catch first)', async () => {
    const cfg = { ...loadConfig({}), backend: 'virustotal' as any };
    await expect(createScanner(cfg)).rejects.toThrow(/Unsupported scanner backend/);
  });
});
