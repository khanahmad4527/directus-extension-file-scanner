import type { Logger } from './types.js';

interface DirectusLoggerLike {
  info: (...args: unknown[]) => void;
  warn: (...args: unknown[]) => void;
  error: (...args: unknown[]) => void;
  debug?: (...args: unknown[]) => void;
}

const PREFIX = '[file-scanner]';

/**
 * Directus uses pino under the hood, which expects (objMeta, msg) — passing
 * (msg, objMeta) silently drops the meta. We always pass meta first when
 * present, so structured fields actually appear in the log line.
 */
function call(
  fn: (...args: unknown[]) => void,
  msg: string,
  meta: unknown,
): void {
  if (meta !== undefined && meta !== null && meta !== '') {
    fn(meta, `${PREFIX} ${msg}`);
  } else {
    fn(`${PREFIX} ${msg}`);
  }
}

export function createLogger(directusLogger: DirectusLoggerLike, debug: boolean): Logger {
  return {
    info(msg, meta) {
      call(directusLogger.info.bind(directusLogger), msg, meta);
    },
    warn(msg, meta) {
      call(directusLogger.warn.bind(directusLogger), msg, meta);
    },
    error(msg, meta) {
      call(directusLogger.error.bind(directusLogger), msg, meta);
    },
    debug(msg, meta) {
      if (!debug) return;
      const fn = directusLogger.debug ?? directusLogger.info;
      call(fn.bind(directusLogger), msg, meta);
    },
  };
}
