import { describe, it, expect } from 'vitest';
import assert from 'node:assert/strict';
import { shouldBypass } from '../src/bypass.js';
import { loadConfig } from '../src/config.js';
import type { UploadPayload } from '../src/types.js';

function makePayload(overrides: Partial<UploadPayload> = {}): UploadPayload {
  return {
    filename_download: 'file.pdf',
    filename_disk: 'abc.pdf',
    type: 'application/pdf',
    filesize: 1024,
    storage: 'local',
    folder: null,
    uploaded_by: null,
    ...overrides,
  };
}

describe('shouldBypass', () => {
  it('bypasses with reason "disabled" when scanner is off', () => {
    const cfg = loadConfig({ FILE_SCANNER_ENABLED: 'false' });
    const res = shouldBypass(makePayload(), null, cfg);
    assert.deepEqual(res, { bypass: true, reason: 'disabled' });
  });

  it('bypasses with reason "non-local-storage" for non-local storage', () => {
    const cfg = loadConfig({});
    const res = shouldBypass(makePayload({ storage: 's3' }), null, cfg);
    assert.deepEqual(res, { bypass: true, reason: 'non-local-storage' });
  });

  it('bypasses oversize files', () => {
    const cfg = loadConfig({ FILE_SCANNER_MAX_FILE_SIZE_BYTES: String(1024 * 1024) });
    const big = makePayload({ filesize: 5 * 1024 * 1024 });
    assert.deepEqual(shouldBypass(big, null, cfg), {
      bypass: true,
      reason: 'oversize',
    });
  });

  it('bypasses MIME blocklisted files', () => {
    const cfg = loadConfig({ FILE_SCANNER_MIME_BLOCKLIST: 'application/pdf' });
    assert.deepEqual(shouldBypass(makePayload(), null, cfg), {
      bypass: true,
      reason: 'mime-blocklisted',
    });
  });

  it('bypasses files not in MIME allowlist', () => {
    const cfg = loadConfig({ FILE_SCANNER_MIME_ALLOWLIST: 'image/png' });
    assert.deepEqual(shouldBypass(makePayload(), null, cfg), {
      bypass: true,
      reason: 'mime-not-allowlisted',
    });
  });

  it('does not bypass when MIME is in allowlist', () => {
    const cfg = loadConfig({ FILE_SCANNER_MIME_ALLOWLIST: 'application/pdf' });
    assert.deepEqual(shouldBypass(makePayload(), null, cfg), { bypass: false });
  });

  it('bypasses uploads in bypassed folders', () => {
    const folder = '00000000-0000-0000-0000-000000000001';
    const cfg = loadConfig({ FILE_SCANNER_BYPASS_FOLDERS: folder });
    const res = shouldBypass(makePayload({ folder }), null, cfg);
    assert.deepEqual(res, { bypass: true, reason: 'folder-bypassed' });
  });

  it('bypasses uploads from bypassed roles', () => {
    const role = '11111111-1111-1111-1111-111111111111';
    const cfg = loadConfig({ FILE_SCANNER_BYPASS_ROLES: role });
    const res = shouldBypass(makePayload(), role, cfg);
    assert.deepEqual(res, { bypass: true, reason: 'role-bypassed' });
  });

  it('does not bypass a normal payload with default config', () => {
    const cfg = loadConfig({});
    assert.deepEqual(shouldBypass(makePayload(), 'some-role', cfg), {
      bypass: false,
    });
  });

  it('does not oversize-skip a zero-byte file', () => {
    const cfg = loadConfig({});
    const empty = makePayload({ filesize: 0 });
    assert.deepEqual(shouldBypass(empty, null, cfg), { bypass: false });
  });

  it('matches MIME case-insensitively against allowlist/blocklist', () => {
    const allow = loadConfig({ FILE_SCANNER_MIME_ALLOWLIST: 'image/png' });
    const upper = makePayload({ type: 'IMAGE/PNG' });
    assert.deepEqual(shouldBypass(upper, null, allow), { bypass: false });

    const block = loadConfig({ FILE_SCANNER_MIME_BLOCKLIST: 'application/pdf' });
    const mixed = makePayload({ type: 'Application/PDF' });
    assert.deepEqual(shouldBypass(mixed, null, block), {
      bypass: true,
      reason: 'mime-blocklisted',
    });
  });

  it('handles a payload whose MIME type is missing', () => {
    const cfg = loadConfig({ FILE_SCANNER_MIME_ALLOWLIST: 'image/png' });
    const noType = makePayload({ type: undefined as unknown as string });
    // No type cannot match an allowlist entry, so the file is bypassed.
    const res = shouldBypass(noType, null, cfg);
    assert.equal(res.bypass, true);
    assert.equal(res.reason, 'mime-not-allowlisted');
  });

  it('checks bypass reasons in priority order: disabled > non-local > oversize > mime > folder > role', () => {
    // A single payload that would hit *every* bypass rule. We expect the first
    // rule (disabled) to win.
    const role = '11111111-1111-1111-1111-111111111111';
    const folder = '22222222-2222-2222-2222-222222222222';
    const cfg = loadConfig({
      FILE_SCANNER_ENABLED: 'false',
      FILE_SCANNER_MAX_FILE_SIZE_BYTES: String(1024 * 1024),
      FILE_SCANNER_MIME_BLOCKLIST: 'application/pdf',
      FILE_SCANNER_BYPASS_ROLES: role,
      FILE_SCANNER_BYPASS_FOLDERS: folder,
    });
    const everything = makePayload({
      filesize: 5 * 1024 * 1024,
      folder,
      storage: 's3',
    });
    const res = shouldBypass(everything, role, cfg);
    assert.equal(res.bypass, true);
    assert.equal(res.reason, 'disabled');
  });
});
