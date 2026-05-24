import { describe, it, expect } from 'vitest';
import assert from 'node:assert/strict';
import { loadConfig } from '../src/config.js';

describe('loadConfig', () => {
  it('returns sane defaults when no env vars are set', () => {
    const cfg = loadConfig({});
    assert.equal(cfg.enabled, true);
    assert.equal(cfg.backend, 'clamav');
    assert.equal(cfg.mode, 'tcp');
    assert.equal(cfg.host, 'clamav');
    assert.equal(cfg.port, 3310);
    assert.equal(cfg.preferDaemon, true);
    assert.equal(cfg.timeoutMs, 60_000);
    assert.equal(cfg.maxFileSizeBytes, 100 * 1024 * 1024);
    assert.equal(cfg.onInfected, 'delete');
    assert.equal(cfg.onScanError, 'allow');
    assert.equal(cfg.retryCount, 2);
    assert.equal(cfg.retryDelayMs, 2_000);
    assert.equal(cfg.mimeAllowlist, null);
    assert.deepEqual(cfg.mimeBlocklist, []);
    assert.deepEqual(cfg.bypassFolders, []);
    assert.deepEqual(cfg.bypassRoles, []);
    assert.equal(cfg.webhookUrl, undefined);
    assert.equal(cfg.debug, false);
  });

  it('parses comma-separated MIME lists and lowercases them', () => {
    const cfg = loadConfig({
      FILE_SCANNER_MIME_ALLOWLIST: ' Image/PNG , application/PDF ,, ',
      FILE_SCANNER_MIME_BLOCKLIST: 'application/x-MSDOWNLOAD',
    });
    assert.deepEqual(cfg.mimeAllowlist, ['image/png', 'application/pdf']);
    assert.deepEqual(cfg.mimeBlocklist, ['application/x-msdownload']);
  });

  it('keeps mimeAllowlist as null when env var is empty string', () => {
    const cfg = loadConfig({ FILE_SCANNER_MIME_ALLOWLIST: '' });
    assert.equal(cfg.mimeAllowlist, null);
  });

  it('coerces unknown FILE_SCANNER_BACKEND back to clamav and warns', () => {
    const warnings: string[] = [];
    const cfg = loadConfig(
      { FILE_SCANNER_BACKEND: 'virustotal' },
      { warn: (m) => warnings.push(m) },
    );
    assert.equal(cfg.backend, 'clamav');
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /virustotal/);
    assert.match(warnings[0], /clamav/);
  });

  it('parses booleans across truthy/falsy variants', () => {
    assert.equal(loadConfig({ FILE_SCANNER_ENABLED: 'false' }).enabled, false);
    assert.equal(loadConfig({ FILE_SCANNER_ENABLED: '0' }).enabled, false);
    assert.equal(loadConfig({ FILE_SCANNER_ENABLED: 'no' }).enabled, false);
    assert.equal(loadConfig({ FILE_SCANNER_ENABLED: 'true' }).enabled, true);
    assert.equal(loadConfig({ FILE_SCANNER_DEBUG: 'on' }).debug, true);
  });

  it('rejects invalid enum values and falls back to defaults', () => {
    const cfg = loadConfig({
      FILE_SCANNER_MODE: 'http',
      FILE_SCANNER_ON_INFECTED: 'burn',
      FILE_SCANNER_ON_SCAN_ERROR: 'panic',
    });
    assert.equal(cfg.mode, 'tcp');
    assert.equal(cfg.onInfected, 'delete');
    assert.equal(cfg.onScanError, 'allow');
  });

  it('accepts max file size as raw bytes', () => {
    const cfg = loadConfig({
      FILE_SCANNER_MAX_FILE_SIZE_BYTES: String(25 * 1024 * 1024),
    });
    assert.equal(cfg.maxFileSizeBytes, 25 * 1024 * 1024);
  });

  it('defaults max file size to 100 MB worth of bytes', () => {
    const cfg = loadConfig({});
    assert.equal(cfg.maxFileSizeBytes, 100 * 1024 * 1024);
  });

  it('parses FILE_SCANNER_NOTIFY_USERS as a UUID list', () => {
    const cfg = loadConfig({
      FILE_SCANNER_NOTIFY_USERS:
        '11111111-1111-1111-1111-111111111111, 22222222-2222-2222-2222-222222222222',
    });
    assert.deepEqual(cfg.notifyUsers, [
      '11111111-1111-1111-1111-111111111111',
      '22222222-2222-2222-2222-222222222222',
    ]);
  });

  it('defaults notifyUsers to an empty array', () => {
    assert.deepEqual(loadConfig({}).notifyUsers, []);
  });

  it('returns a frozen config object', () => {
    const cfg = loadConfig({});
    assert.throws(() => {
      (cfg as any).enabled = false;
    });
  });

  it('accepts native boolean env values (Directus 11 auto-coerces "true" → true)', () => {
    const cfg = loadConfig({
      FILE_SCANNER_ENABLED: true as any,
      FILE_SCANNER_DEBUG: false as any,
      FILE_SCANNER_RESET_META: true as any,
    });
    assert.equal(cfg.enabled, true);
    assert.equal(cfg.debug, false);
    assert.equal(cfg.resetMeta, true);
  });

  it('accepts native number env values for integer fields', () => {
    const cfg = loadConfig({
      FILE_SCANNER_PORT: 9999 as any,
      FILE_SCANNER_MAX_FILE_SIZE_BYTES: 50 * 1024 * 1024 as any,
    });
    assert.equal(cfg.port, 9999);
    assert.equal(cfg.maxFileSizeBytes, 50 * 1024 * 1024);
  });

  it('falls back to defaults for non-numeric integers', () => {
    const cfg = loadConfig({
      FILE_SCANNER_PORT: 'not-a-port',
      FILE_SCANNER_TIMEOUT_MS: 'abc',
      FILE_SCANNER_RETRY_COUNT: '',
    });
    assert.equal(cfg.port, 3310);
    assert.equal(cfg.timeoutMs, 60_000);
    assert.equal(cfg.retryCount, 2);
  });

  it('drops empty entries from comma-separated lists', () => {
    const cfg = loadConfig({
      FILE_SCANNER_BYPASS_ROLES: ',,,role-a,, ,role-b,',
      FILE_SCANNER_NOTIFY_USERS: ' ,,, ',
    });
    assert.deepEqual(cfg.bypassRoles, ['role-a', 'role-b']);
    assert.deepEqual(cfg.notifyUsers, []);
  });
});
