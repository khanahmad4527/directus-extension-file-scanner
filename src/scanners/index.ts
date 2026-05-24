import type { FileScannerConfig, IScanner, Logger } from '../types.js';
import { ClamAVScanner } from './clamav.js';

export interface CreateScannerOptions {
  logger?: Logger;
}

export async function createScanner(
  config: FileScannerConfig,
  opts: CreateScannerOptions = {},
): Promise<IScanner> {
  switch (config.backend) {
    case 'clamav':
      return ClamAVScanner.init(config, opts.logger);
    default: {
      const exhaustive: never = config.backend;
      throw new Error(`Unsupported scanner backend: ${exhaustive as string}`);
    }
  }
}
