import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text', 'html', 'lcov'],
      include: ['src/**/*.ts'],
      // - index.ts: hook entry, integration-tested only.
      // - logger.ts: thin wrapper over Directus's logger.
      // - types.ts: type-only file, no runtime code.
      exclude: ['src/index.ts', 'src/logger.ts', 'src/types.ts'],
      thresholds: {
        lines: 90,
        statements: 90,
        branches: 75,
        functions: 70,
      },
    },
  },
});
