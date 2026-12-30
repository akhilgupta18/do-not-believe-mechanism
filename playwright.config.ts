import { defineConfig, devices } from '@playwright/test';

/**
 * Browser end-to-end tests against the real stack: API (embedded Postgres, fresh demo data in
 * .data-e2e/), connector simulator + demo private apps, and the Vite console.
 * Run with `make e2e` (it sets up the local Chromium libraries if needed).
 */
const env =
  'DNB_ALLOW_PRIVATE_IDP_URLS=true DNB_SMTP_ALLOWED_HOSTS=localhost:2599 DNB_DATA_DIR=.data-e2e/pglite DNB_DEV_KEY_FILE=.data-e2e/dev.key DNB_DEMO_TOKEN_FILE=.data-e2e/enrollment.token';

export default defineConfig({
  testDir: 'tests/e2e',
  testMatch: '**/*.spec.ts',
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list']],
  use: {
    baseURL: 'http://localhost:5173',
    ...devices['Desktop Chrome'],
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: [
    {
      command: `rm -rf .data-e2e && mkdir -p .data-e2e && ${env} DNB_REVERIFY_SECONDS=0 DNB_CLIENT_CERT_HEADER=x-client-cert LOG_LEVEL=warn npx tsx apps/api/src/server.ts`,
      url: 'http://localhost:8080/readyz',
      timeout: 90_000,
      reuseExistingServer: false,
    },
    {
      command: `sleep 4 && ${env} npx tsx apps/connector/src/cli.ts --demo --state-dir .data-e2e/connector`,
      port: 9101,
      timeout: 90_000,
      reuseExistingServer: false,
    },
    {
      command: 'npm run dev -w @dnb/web',
      url: 'http://localhost:5173/login',
      timeout: 90_000,
      reuseExistingServer: false,
    },
  ],
});
