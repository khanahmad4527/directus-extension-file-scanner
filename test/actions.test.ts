import { describe, it, expect } from 'vitest';
import { applyInfectedAction, deleteFile } from '../src/actions.js';
import { loadConfig } from '../src/config.js';

interface CapturedCall {
  type: 'delete' | 'update';
  key: string;
  data?: Record<string, unknown>;
}

function makeServices(opts: { failType?: 'delete' | 'update' } = {}) {
  const calls: CapturedCall[] = [];
  const services = {
    FilesService: class {
      constructor(_o: unknown) {}
      async deleteOne(key: string) {
        calls.push({ type: 'delete', key });
        if (opts.failType === 'delete') throw new Error('delete blew up');
      }
      async updateOne(key: string, data: Record<string, unknown>) {
        calls.push({ type: 'update', key, data });
        if (opts.failType === 'update') throw new Error('update blew up');
      }
    },
  };
  return { services, calls };
}

describe('applyInfectedAction', () => {
  it('delete mode → calls FilesService.deleteOne and reports "deleted"', async () => {
    const cfg = loadConfig({ FILE_SCANNER_ON_INFECTED: 'delete' });
    const { services, calls } = makeServices();
    const taken = await applyInfectedAction('file-1', cfg, services as any, {});
    expect(taken).toBe('deleted');
    expect(calls).toEqual([{ type: 'delete', key: 'file-1' }]);
  });

  it('quarantine mode → updates the file row with quarantine=true', async () => {
    const cfg = loadConfig({ FILE_SCANNER_ON_INFECTED: 'quarantine' });
    const { services, calls } = makeServices();
    const taken = await applyInfectedAction('file-2', cfg, services as any, {});
    expect(taken).toBe('quarantined');
    expect(calls).toEqual([
      { type: 'update', key: 'file-2', data: { quarantine: true } },
    ]);
  });

  it('log-only mode → returns "logged" without touching the file', async () => {
    const cfg = loadConfig({ FILE_SCANNER_ON_INFECTED: 'log-only' });
    const { services, calls } = makeServices();
    const taken = await applyInfectedAction('file-3', cfg, services as any, {});
    expect(taken).toBe('logged');
    expect(calls).toEqual([]);
  });

  it('falls back to "logged" when delete throws (does not propagate)', async () => {
    const cfg = loadConfig({ FILE_SCANNER_ON_INFECTED: 'delete' });
    const { services } = makeServices({ failType: 'delete' });
    const taken = await applyInfectedAction('file-x', cfg, services as any, {});
    expect(taken).toBe('logged');
  });

  it('falls back to "logged" when quarantine update throws', async () => {
    const cfg = loadConfig({ FILE_SCANNER_ON_INFECTED: 'quarantine' });
    const { services } = makeServices({ failType: 'update' });
    const taken = await applyInfectedAction('file-x', cfg, services as any, {});
    expect(taken).toBe('logged');
  });
});

describe('deleteFile', () => {
  it('returns true when delete succeeds', async () => {
    const { services, calls } = makeServices();
    const ok = await deleteFile('file-1', services as any, {});
    expect(ok).toBe(true);
    expect(calls).toEqual([{ type: 'delete', key: 'file-1' }]);
  });

  it('returns false (does not propagate) when delete throws', async () => {
    const { services } = makeServices({ failType: 'delete' });
    const ok = await deleteFile('file-1', services as any, {});
    expect(ok).toBe(false);
  });
});
