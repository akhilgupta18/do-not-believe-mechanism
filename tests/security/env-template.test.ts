import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { dropCommentValues } from '../../apps/api/src/config.ts';

/**
 * Found 2026-12-03 by following the installation guide: after an empty value, Docker Compose takes the comment as the
 * value. Every installation from our template had an operator token (and a metrics token) that could be read on GitHub.
 */
describe('comments in .env files', () => {
  it.each(['infra/single-server/.env.example', '.env.example'])('%s has none on a line with a setting', (f) => {
    expect(
      readFileSync(f, 'utf8')
        .split('\n')
        .filter((l) => /^\s*[A-Za-z_]\w*=.*#/.test(l)),
    ).toEqual([]);
  });

  it('settings whose value is a comment count as not set; others are untouched', () => {
    const env = {
      DNB_PLATFORM_TOKEN: '# operator API (admin recovery, more organizations): openssl rand -hex 32; unset = disabled',
      DNB_UPDATE_URL: ' # x',
      DNB_METRICS_TOKEN: 'a#b',
      EMPTY: '',
    };
    expect(dropCommentValues(env)).toEqual(['DNB_PLATFORM_TOKEN', 'DNB_UPDATE_URL']);
    expect(env).toEqual({ DNB_METRICS_TOKEN: 'a#b', EMPTY: '' });
  });

  it('it happens before anything reads a setting, and is said once in the log', () => {
    const r = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `await import('./apps/api/src/app.ts'); console.log(JSON.stringify(process.env.DNB_PLATFORM_TOKEN ?? null))`,
      ],
      {
        encoding: 'utf8',
        env: {
          PATH: process.env.PATH,
          NODE_ENV: 'test',
          DNB_PLATFORM_TOKEN: '# operator API (admin recovery, more organizations)',
        },
      },
    );
    expect(r.stdout.trim()).toBe('null');
    expect(r.stderr).toContain('"settings":["DNB_PLATFORM_TOKEN"]');
  });
});
