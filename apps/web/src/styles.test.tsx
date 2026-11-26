import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import viteConfig from '../vite.config';

const css = readFileSync(resolve(process.cwd(), 'src/index.css'), 'utf8') // tests run with --root apps/web;

describe('Tailwind v4 migration compatibility', () => {
  it('buttons keep the pointer cursor (v4 preflight defaults to cursor: default)', () => {
    expect(css).toMatch(/button:not\(:disabled\),\s*\[role='button'\]:not\(:disabled\)\s*\{\s*cursor:\s*pointer;/);
  });
  it('the default border colour of v3 is preserved', () => {
    expect(css).toMatch(/border-color:\s*var\(--color-gray-200,\s*currentcolor\)/);
  });
});

describe('production build', () => {
  it('does not ship source maps unless explicitly requested', () => {
    const cfg = viteConfig as { build?: { sourcemap?: unknown } };
    expect(cfg.build?.sourcemap).toBe(false);
  });
});
