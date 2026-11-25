/// <reference types="vitest" />
import { defineConfig } from 'vite';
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
    proxy: Object.fromEntries(proxied.map((p) => [p, { target: API, changeOrigin: false, xfwd: false }])),
  },
  preview: { port: 4173, strictPort: true },
  build: { outDir: 'dist', sourcemap: true },
  test: {
    environment: 'jsdom',
    include: ['src/**/*.test.tsx'],
    setupFiles: ['src/test/setup.ts'],
    css: false,
    restoreMocks: true,
  },
});
