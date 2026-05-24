import { describe, it, expect } from 'vitest';
import assert from 'node:assert/strict';
import { notifyInfected } from '../src/notifications.js';
import { loadConfig } from '../src/config.js';

interface CapturedNotification {
  recipient: string;
  subject: string;
  message: string;
  collection: string;
  item: string | null;
  status: string;
}

function makeServices(opts: { failFor?: string } = {}) {
  const captured: CapturedNotification[] = [];
  const services = {
    NotificationsService: class {
      constructor(_o: { schema: unknown }) {}
      async createOne(data: Record<string, unknown>) {
        if (opts.failFor && data.recipient === opts.failFor) {
          throw new Error('boom');
        }
        captured.push(data as unknown as CapturedNotification);
        return 'notif-id';
      }
    },
  };
  return { services, captured };
}

const baseInput = {
  filename: 'evil.exe',
  fileId: 'file-1' as string | null,
  scanLogId: 'scan-1',
  viruses: ['Eicar-Test-Signature'],
  actionTaken: 'deleted' as const,
  scannerVersion: 'ClamAV 1.5.2',
  uploaderId: 'user-9',
};

describe('notifyInfected', () => {
  it('sends one notification per recipient and links to audit log when file is deleted', async () => {
    const cfg = loadConfig({
      FILE_SCANNER_NOTIFY_USERS: 'user-a, user-b ,user-c',
    });
    const { services, captured } = makeServices();
    await notifyInfected(baseInput, cfg, services as any, {});
    assert.equal(captured.length, 3);
    assert.deepEqual(
      captured.map((n) => n.recipient).sort(),
      ['user-a', 'user-b', 'user-c'],
    );
    for (const n of captured) {
      // baseInput.actionTaken === 'deleted' → link should point to audit log
      assert.equal(n.collection, 'virus_scan_logs');
      assert.equal(n.item, 'scan-1');
      assert.match(n.subject, /Malware detected: evil\.exe/);
      assert.match(n.message, /Eicar-Test-Signature/);
      assert.match(n.message, /deleted/);
      assert.equal(n.status, 'inbox');
    }
  });

  it('links to the file row when action is quarantine (file still exists)', async () => {
    const cfg = loadConfig({ FILE_SCANNER_NOTIFY_USERS: 'user-a' });
    const { services, captured } = makeServices();
    await notifyInfected(
      { ...baseInput, actionTaken: 'quarantined' },
      cfg,
      services as any,
      {},
    );
    assert.equal(captured.length, 1);
    assert.equal(captured[0].collection, 'directus_files');
    assert.equal(captured[0].item, 'file-1');
  });

  it('falls back to virus_scan_logs when fileId is null', async () => {
    const cfg = loadConfig({ FILE_SCANNER_NOTIFY_USERS: 'user-a' });
    const { services, captured } = makeServices();
    await notifyInfected(
      { ...baseInput, fileId: null, actionTaken: 'logged' },
      cfg,
      services as any,
      {},
    );
    assert.equal(captured.length, 1);
    assert.equal(captured[0].collection, 'virus_scan_logs');
    assert.equal(captured[0].item, 'scan-1');
  });

  it('does nothing when notifyUsers is empty', async () => {
    const cfg = loadConfig({});
    const { services, captured } = makeServices();
    await notifyInfected(baseInput, cfg, services as any, {});
    assert.equal(captured.length, 0);
  });

  it('continues delivering when one recipient fails', async () => {
    const cfg = loadConfig({ FILE_SCANNER_NOTIFY_USERS: 'good-1,bad,good-2' });
    const { services, captured } = makeServices({ failFor: 'bad' });
    await assert.doesNotReject(
      notifyInfected(baseInput, cfg, services as any, {}),
    );
    assert.deepEqual(
      captured.map((n) => n.recipient).sort(),
      ['good-1', 'good-2'],
    );
  });
});
