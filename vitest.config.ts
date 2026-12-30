import { defineConfig } from 'vitest/config';
export default defineConfig({
  test: {
    include: [
      'packages/*/src/**/*.test.ts',
      'apps/api/src/**/*.test.ts',
      'apps/connector/src/**/*.test.ts',
      'apps/cli/src/**/*.test.ts',
      'apps/agent/src/**/*.test.ts',
      'tests/**/*.test.ts',
    ],
    globalSetup: ['tests/helpers/globalSetup.ts'],
    testTimeout: 30000,
    hookTimeout: 60000,
    // Polling ends as soon as it is as expected; one second was too little on a busy computer.
    expect: { poll: { timeout: 5000 } },
    pool: 'forks',
    // `vitest run --coverage` writes coverage/lcov.info for scripts/new-code-coverage.mjs (80 % of new lines). The floors
    // below are a few points under today's level: they only catch a large drop. Not measured: the demo upstreams, and
    // the agent's install files (PowerShell and service templates, tested on Windows by agent-os.yml).
    coverage: {
      provider: 'v8',
      reporter: ['lcov', 'text-summary'],
      include: ['apps/*/src/**/*.ts', 'packages/*/src/**/*.ts', 'docs/examples/*.mjs'],
      exclude: [
        'apps/web/**',
        '**/*.test.ts',
        'apps/connector/src/demo-upstreams.ts',
        'apps/agent/packaging/**',
        '**/*.config.ts',
      ],
      thresholds: { statements: 85, branches: 78, functions: 84, lines: 90 },
    },
  },
});
