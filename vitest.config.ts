import { defineConfig } from 'vitest/config';
export default defineConfig({
  test: {
    include: ['packages/*/src/**/*.test.ts', 'apps/api/src/**/*.test.ts', 'apps/connector/src/**/*.test.ts', 'apps/cli/src/**/*.test.ts', 'apps/agent/src/**/*.test.ts', 'tests/**/*.test.ts'],
    globalSetup: ['tests/helpers/globalSetup.ts'],
    testTimeout: 30000,
    hookTimeout: 60000,
    pool: 'forks',
    // `vitest run --coverage` (CI) writes coverage/lcov.info for SonarQube.
    coverage: { provider: 'v8', reporter: ['lcov', 'text-summary'], include: ['apps/*/src/**/*.ts', 'packages/*/src/**/*.ts'], exclude: ['apps/web/**', '**/*.test.ts'] },
  },
});
