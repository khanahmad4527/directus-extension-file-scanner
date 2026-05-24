import { createHmac } from 'node:crypto';
import type {
  FileScannerConfig,
  Logger,
  WebhookPayload,
  WebhookTarget,
} from './types.js';

const NOOP_LOGGER: Logger = {
  info() {},
  warn() {},
  error() {},
  debug() {},
};

interface FireWebhookOptions {
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  logger?: Logger;
}

const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

// Headers we always set for outgoing webhook requests. User-supplied
// headers cannot override these, since changing them would either break
// the receiver's content negotiation or undermine the signature contract.
const RESERVED_HEADERS = new Set([
  'content-type',
  'user-agent',
  'x-file-scanner-signature',
]);

function buildHeaders(
  body: string,
  target: WebhookTarget,
): Record<string, string> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'User-Agent': 'directus-extension-file-scanner/1.0',
  };

  if (target.secret) {
    const signature = createHmac('sha256', target.secret)
      .update(body)
      .digest('hex');
    headers['X-File-Scanner-Signature'] = `sha256=${signature}`;
  }

  if (target.headers) {
    for (const [k, v] of Object.entries(target.headers)) {
      if (RESERVED_HEADERS.has(k.toLowerCase())) continue;
      headers[k] = v;
    }
  }

  return headers;
}

async function deliverOne(
  target: WebhookTarget,
  body: string,
  fetchImpl: typeof fetch,
  sleep: (ms: number) => Promise<void>,
  logger: Logger,
  scanLogId: string,
): Promise<void> {
  const headers = buildHeaders(body, target);
  const attempts = [0, 1000];
  let lastError: unknown = null;

  for (let i = 0; i < attempts.length; i++) {
    if (attempts[i] > 0) await sleep(attempts[i]);
    try {
      const res = await fetchImpl(target.url, {
        method: 'POST',
        headers,
        body,
      });
      if (res.ok) return;
      lastError = new Error(`HTTP ${res.status}`);
    } catch (err) {
      lastError = err;
    }
  }

  logger.warn('Webhook delivery failed after retries', {
    url: target.url,
    error: lastError instanceof Error ? lastError.message : String(lastError),
    scan_log_id: scanLogId,
  });
}

export async function fireWebhook(
  payload: WebhookPayload,
  config: FileScannerConfig,
  opts: FireWebhookOptions = {},
): Promise<void> {
  if (config.webhookTargets.length === 0) return;

  const fetchImpl = opts.fetchImpl ?? fetch;
  const sleep = opts.sleep ?? defaultSleep;
  const logger = opts.logger ?? NOOP_LOGGER;

  const body = JSON.stringify(payload);

  // Fan out in parallel — one slow receiver should not delay the others.
  // Failures are logged per URL; a 5xx from Slack does not block the SIEM.
  await Promise.all(
    config.webhookTargets.map((target) =>
      deliverOne(target, body, fetchImpl, sleep, logger, payload.scan_log_id),
    ),
  );
}
