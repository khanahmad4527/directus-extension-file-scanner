import { describe, it, expect } from 'vitest';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { fireWebhook } from '../src/webhook.js';
import { loadConfig } from '../src/config.js';
import type { WebhookPayload } from '../src/types.js';

function makePayload(): WebhookPayload {
  return {
    event: 'file_scanner.infected',
    scan_log_id: 'scan-1',
    file_id: 'file-1',
    filename: 'evil.exe',
    mime_type: 'application/x-msdownload',
    file_size: 13525,
    viruses: ['Win.Test.EICAR_HDB-1'],
    action_taken: 'deleted',
    triggered_by: 'user-1',
    scanner_backend: 'clamav',
    scanner_version: 'ClamAV 1.4.2',
    scanned_at: '2026-05-07T12:34:56.789Z',
  };
}

describe('fireWebhook', () => {
  it('config parses comma-separated webhook URLs into a target list', () => {
    const cfg = loadConfig({
      FILE_SCANNER_WEBHOOK_URL:
        'https://hooks.slack.com/x , https://siem.example.com/in',
    });
    assert.deepEqual(
      cfg.webhookTargets.map((t) => t.url),
      ['https://hooks.slack.com/x', 'https://siem.example.com/in'],
    );
  });

  it('single secret in env is shared across every env URL', () => {
    const cfg = loadConfig({
      FILE_SCANNER_WEBHOOK_URL: 'https://a.example.com,https://b.example.com',
      FILE_SCANNER_WEBHOOK_SECRET: 'shared',
    });
    assert.deepEqual(
      cfg.webhookTargets.map((t) => t.secret),
      ['shared', 'shared'],
    );
  });

  it('positional secrets — N secrets matching N URLs assign 1:1 by index', () => {
    const cfg = loadConfig({
      FILE_SCANNER_WEBHOOK_URL: 'https://a.example.com,https://b.example.com,https://c.example.com',
      FILE_SCANNER_WEBHOOK_SECRET: 'sec-a,sec-b,sec-c',
    });
    assert.deepEqual(
      cfg.webhookTargets.map((t) => ({ url: t.url, secret: t.secret })),
      [
        { url: 'https://a.example.com', secret: 'sec-a' },
        { url: 'https://b.example.com', secret: 'sec-b' },
        { url: 'https://c.example.com', secret: 'sec-c' },
      ],
    );
  });

  it('mismatched secret count → warns and drops secrets entirely (refuses to guess)', () => {
    const warnings: string[] = [];
    const cfg = loadConfig(
      {
        FILE_SCANNER_WEBHOOK_URL: 'https://a.example.com,https://b.example.com,https://c.example.com',
        FILE_SCANNER_WEBHOOK_SECRET: 'sec-a,sec-b',
      },
      { warn: (m) => warnings.push(m) },
    );
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /2 entries.*3 URL/);
    for (const t of cfg.webhookTargets) {
      assert.equal(t.secret, undefined);
    }
  });

  it('config file: webhooks array adds advanced targets with per-URL secrets and headers', () => {
    const cfg = loadConfig(
      { FILE_SCANNER_WEBHOOK_URL: 'https://env.example.com' },
      {
        configFileContent: JSON.stringify({
          webhooks: [
            {
              url: 'https://siem.example.com',
              secret: 'siem-key',
              headers: {
                Authorization: 'Bearer abc',
                'X-API-Key': 'xyz',
              },
            },
          ],
        }),
      },
    );
    assert.equal(cfg.webhookTargets.length, 2);
    const file = cfg.webhookTargets[1];
    assert.equal(file.url, 'https://siem.example.com');
    assert.equal(file.secret, 'siem-key');
    assert.deepEqual(file.headers, {
      Authorization: 'Bearer abc',
      'X-API-Key': 'xyz',
    });
  });

  it('custom headers from the config file are sent on the wire', async () => {
    const cfg = loadConfig(
      {},
      {
        configFileContent: JSON.stringify({
          webhooks: [
            {
              url: 'https://api.example.com',
              headers: { Authorization: 'Bearer abc' },
            },
          ],
        }),
      },
    );
    let captured: Record<string, string> = {};
    const fakeFetch = (async (_url: string, init: RequestInit) => {
      captured = init.headers as Record<string, string>;
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, { fetchImpl: fakeFetch });
    assert.equal(captured['Authorization'], 'Bearer abc');
    assert.equal(captured['Content-Type'], 'application/json');
  });

  it('custom headers cannot override Content-Type, User-Agent, or signature header', async () => {
    const cfg = loadConfig(
      {},
      {
        configFileContent: JSON.stringify({
          webhooks: [
            {
              url: 'https://api.example.com',
              secret: 'sec',
              headers: {
                'content-type': 'evil/type',
                'User-Agent': 'evil-ua',
                'x-file-scanner-signature': 'forged',
              },
            },
          ],
        }),
      },
    );
    let captured: Record<string, string> = {};
    const fakeFetch = (async (_url: string, init: RequestInit) => {
      captured = init.headers as Record<string, string>;
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, { fetchImpl: fakeFetch });
    assert.equal(captured['Content-Type'], 'application/json');
    assert.equal(captured['User-Agent'], 'directus-extension-file-scanner/1.0');
    assert.notEqual(captured['X-File-Scanner-Signature'], 'forged');
    assert.match(captured['X-File-Scanner-Signature'], /^sha256=[0-9a-f]+$/);
  });

  it('different per-URL secrets produce different signatures on the same body', async () => {
    const cfg = loadConfig(
      {},
      {
        configFileContent: JSON.stringify({
          webhooks: [
            { url: 'https://a.example.com', secret: 'sec-a' },
            { url: 'https://b.example.com', secret: 'sec-b' },
          ],
        }),
      },
    );
    const sigByUrl: Record<string, string> = {};
    const fakeFetch = (async (url: string, init: RequestInit) => {
      sigByUrl[url] = (init.headers as Record<string, string>)[
        'X-File-Scanner-Signature'
      ];
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, { fetchImpl: fakeFetch });
    assert.notEqual(
      sigByUrl['https://a.example.com'],
      sigByUrl['https://b.example.com'],
    );
  });

  it('malformed JSON config file is ignored with a warning, env still works', () => {
    const warnings: string[] = [];
    const cfg = loadConfig(
      { FILE_SCANNER_WEBHOOK_URL: 'https://env.example.com' },
      {
        warn: (m) => warnings.push(m),
        configFileContent: '{ this is not json',
      },
    );
    assert.equal(cfg.webhookTargets.length, 1);
    assert.equal(cfg.webhookTargets[0].url, 'https://env.example.com');
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /not valid JSON/);
  });

  it('config file with non-array webhooks is rejected with a warning', () => {
    const warnings: string[] = [];
    loadConfig(
      {},
      {
        warn: (m) => warnings.push(m),
        configFileContent: JSON.stringify({ webhooks: 'not-an-array' }),
      },
    );
    assert.match(warnings.join('\n'), /must be a JSON array/);
  });

  it('config file: entries missing url or with empty url are skipped with warnings', () => {
    const warnings: string[] = [];
    const cfg = loadConfig(
      {},
      {
        warn: (m) => warnings.push(m),
        configFileContent: JSON.stringify({
          webhooks: [
            { url: 'https://good.example.com' },
            { secret: 'sec' },
            { url: '' },
            'not-an-object',
          ],
        }),
      },
    );
    assert.equal(cfg.webhookTargets.length, 1);
    assert.equal(cfg.webhookTargets[0].url, 'https://good.example.com');
    assert.equal(warnings.length, 3);
  });

  it('fans out to every configured URL in parallel with the same body + signature', async () => {
    const cfg = loadConfig({
      FILE_SCANNER_WEBHOOK_URL: 'https://a.example.com,https://b.example.com,https://c.example.com',
      FILE_SCANNER_WEBHOOK_SECRET: 'shared',
    });
    const calls: Array<{ url: string; sig: string; body: string }> = [];
    const fakeFetch = (async (url: string, init: RequestInit) => {
      calls.push({
        url,
        sig:
          (init.headers as Record<string, string>)['X-File-Scanner-Signature'],
        body: init.body as string,
      });
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;

    const payload = makePayload();
    await fireWebhook(payload, cfg, { fetchImpl: fakeFetch });

    assert.equal(calls.length, 3);
    const urls = calls.map((c) => c.url).sort();
    assert.deepEqual(urls, [
      'https://a.example.com',
      'https://b.example.com',
      'https://c.example.com',
    ]);
    // Same body + same signature on every call.
    const bodies = new Set(calls.map((c) => c.body));
    const sigs = new Set(calls.map((c) => c.sig));
    assert.equal(bodies.size, 1);
    assert.equal(sigs.size, 1);
  });

  it('one URL failing does not block delivery to the others', async () => {
    const cfg = loadConfig({
      FILE_SCANNER_WEBHOOK_URL: 'https://broken.example.com,https://good.example.com',
    });
    const successes: string[] = [];
    const fakeFetch = (async (url: string) => {
      if (url.includes('broken')) {
        return new Response('boom', { status: 500 });
      }
      successes.push(url);
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, {
      fetchImpl: fakeFetch,
      sleep: async () => {},
    });
    assert.deepEqual(successes, ['https://good.example.com']);
  });

  it('does nothing when webhook URL is not configured', async () => {
    const cfg = loadConfig({});
    let called = false;
    await fireWebhook(makePayload(), cfg, {
      fetchImpl: (async () => {
        called = true;
        return new Response('ok');
      }) as unknown as typeof fetch,
    });
    assert.equal(called, false);
  });

  it('adds HMAC-SHA256 signature header when secret is set', async () => {
    const cfg = loadConfig({
      FILE_SCANNER_WEBHOOK_URL: 'https://example.com/hook',
      FILE_SCANNER_WEBHOOK_SECRET: 'topsecret',
    });
    const payload = makePayload();
    const expected =
      'sha256=' +
      createHmac('sha256', 'topsecret')
        .update(JSON.stringify(payload))
        .digest('hex');

    let receivedSig: string | null = null;
    let receivedBody: string | null = null;
    const fakeFetch = (async (_url: string, init: RequestInit) => {
      receivedSig =
        (init.headers as Record<string, string>)['X-File-Scanner-Signature'] ?? null;
      receivedBody = init.body as string;
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;

    await fireWebhook(payload, cfg, { fetchImpl: fakeFetch });
    assert.equal(receivedSig, expected);
    assert.equal(receivedBody, JSON.stringify(payload));
  });

  it('does not add signature header when no secret is set', async () => {
    const cfg = loadConfig({ FILE_SCANNER_WEBHOOK_URL: 'https://example.com/hook' });
    let receivedSig: string | undefined;
    const fakeFetch = (async (_url: string, init: RequestInit) => {
      receivedSig = (init.headers as Record<string, string>)[
        'X-File-Scanner-Signature'
      ];
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, { fetchImpl: fakeFetch });
    assert.equal(receivedSig, undefined);
  });

  it('retries once on non-2xx response and gives up silently', async () => {
    const cfg = loadConfig({ FILE_SCANNER_WEBHOOK_URL: 'https://example.com/hook' });
    let calls = 0;
    const fakeFetch = (async () => {
      calls++;
      return new Response('boom', { status: 500 });
    }) as unknown as typeof fetch;
    const sleeps: number[] = [];
    await fireWebhook(makePayload(), cfg, {
      fetchImpl: fakeFetch,
      sleep: async (ms) => {
        sleeps.push(ms);
      },
    });
    assert.equal(calls, 2);
    assert.deepEqual(sleeps, [1000]);
  });

  it('retries once on thrown error and gives up silently', async () => {
    const cfg = loadConfig({ FILE_SCANNER_WEBHOOK_URL: 'https://example.com/hook' });
    let calls = 0;
    const fakeFetch = (async () => {
      calls++;
      throw new Error('network down');
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, {
      fetchImpl: fakeFetch,
      sleep: async () => {},
    });
    assert.equal(calls, 2);
  });

  it('does not retry once the first call succeeds', async () => {
    const cfg = loadConfig({ FILE_SCANNER_WEBHOOK_URL: 'https://example.com/hook' });
    let calls = 0;
    const fakeFetch = (async () => {
      calls++;
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, { fetchImpl: fakeFetch });
    assert.equal(calls, 1);
  });

  it('signature is deterministic for an identical body and secret', async () => {
    const cfg = loadConfig({
      FILE_SCANNER_WEBHOOK_URL: 'https://example.com/hook',
      FILE_SCANNER_WEBHOOK_SECRET: 'topsecret',
    });
    const payload = makePayload();
    const captured: string[] = [];
    const fakeFetch = (async (_url: string, init: RequestInit) => {
      captured.push(
        (init.headers as Record<string, string>)['X-File-Scanner-Signature'],
      );
      return new Response('ok', { status: 200 });
    }) as unknown as typeof fetch;
    await fireWebhook(payload, cfg, { fetchImpl: fakeFetch });
    await fireWebhook(payload, cfg, { fetchImpl: fakeFetch });
    expect(captured[0]).toBe(captured[1]);
  });

  it('does not retry after a 4xx (treated as non-retryable client error in current impl: still retries once)', async () => {
    // Documents current behaviour — fireWebhook retries on any non-OK response
    // including 4xx. If we ever want to skip retries on 4xx, this test will
    // tell us we changed the contract.
    const cfg = loadConfig({ FILE_SCANNER_WEBHOOK_URL: 'https://example.com/hook' });
    let calls = 0;
    const fakeFetch = (async () => {
      calls++;
      return new Response('bad request', { status: 400 });
    }) as unknown as typeof fetch;
    await fireWebhook(makePayload(), cfg, {
      fetchImpl: fakeFetch,
      sleep: async () => {},
    });
    assert.equal(calls, 2);
  });
});
