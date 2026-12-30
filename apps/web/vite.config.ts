import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const API = process.env.DNB_API_URL ?? 'http://localhost:8080';
// Same-origin proxy: cookies stay first-party and the API sees the console origin (no rewrite).
// Keys starting with "^" are regular expressions; `/a` must not swallow `/admin` or `/accept-invite`.
const proxied = ['^/api(/|$)', '^/a(/|$|\\?)', '^/connector(/|$)', '^/healthz$', '^/readyz$', '^/metrics$'];

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: Object.fromEntries(proxied.map((p) => [p, { target: API, changeOrigin: false, xfwd: false, ws: true }])),
  },
  preview: { port: 4173, strictPort: true },
  // Source maps are not shipped by default (they would be served publicly with the console); opt in for debugging builds.
  build: { outDir: 'dist', sourcemap: process.env.DNB_WEB_SOURCEMAP === 'true' },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.tsx'],
    setupFiles: ['src/test/setup.ts'],
    css: false,
    restoreMocks: true,
    // `vitest run --coverage` writes apps/web/coverage/lcov.info for scripts/new-code-coverage.mjs (80 % of new lines);
    // the floors only catch a large drop from today's level.
    coverage: {
      provider: 'v8',
      reporter: [['lcov', { projectRoot: '../..' }], 'text-summary'],
      include: ['src/**/*.{ts,tsx}'],
      exclude: ['src/**/*.test.tsx', 'src/test/**'],
      thresholds: { statements: 57, branches: 57, functions: 46, lines: 65 },
    },
  },
});
