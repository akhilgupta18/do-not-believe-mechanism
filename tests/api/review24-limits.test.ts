/** The limits against guessing with their real values (tests switch them off, see `config.env === 'test'`), and what the published image serves. */
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, expect, it } from 'vitest';
import {
  clearOfMinuteEnd,
  Client,
  createHarness,
  DEMO_DOMAIN,
  DEMO_PASSWORD,
  type Harness,
} from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

let h: Harness;
beforeAll(async () => {
  const dir = tempDir('web-');
  writeFileSync(join(dir, 'index.html'), '<title>console</title>');
  mkdirSync(join(dir, 'assets'));
  writeFileSync(join(dir, 'assets', 'a.js'), 'x=1');
  h = await createHarness({ env: 'development', webDist: dir, signInIpPerMinute: 300, signInAccountPerMinute: 10 });
});
afterAll(async () => {
  await h?.close();
});
/** How many of `n` calls came through before the first 429. */
const before429 = async (n: number, f: () => Promise<number>) => {
  for (let i = 0; i < n; i++)
    if ((await f()) === 429) {
      expect(i, 'not even one try').toBeGreaterThan(0);
      return i;
    }
  return n;
};

it("codes, emergency sign-in, reset links, connectors and devices can't be guessed without end", async () => {
  const admin = new Client(h.app);
  await admin.login('admin');
  const e = (await admin.post('/api/emergency-access', { label: 'x' })).body;
  const c = new Client(h.app);
  await c.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
  const headers = { cookie: c.cookieHeader(), 'x-csrf-token': c.cookies.get('dnb_csrf')! };
  const k = new Client(h.app);
  await k.get('/api/auth/session');
  await clearOfMinuteEnd(20);
  expect(
    await before429(
      15,
      async () =>
        (await h.app.inject({ method: 'POST', url: '/api/auth/mfa', payload: { code: '000000' }, headers })).statusCode,
    ),
  ).toBeLessThanOrEqual(10);
  expect(
    await before429(
      10,
      async () =>
        (
          await k.post('/api/auth/emergency', {
            organization: e.organization,
            account: e.account,
            password: 'wrong',
            code: '000000',
          })
        ).status,
    ),
  ).toBeLessThanOrEqual(5);
  expect(
    await before429(
      15,
      async () =>
        (await k.post('/api/auth/password-reset', { token: 'dnbpw_'.padEnd(40, 'x'), password: 'A-long-Passw0rd-1' }))
          .status,
    ),
  ).toBeLessThanOrEqual(10);
  expect(
    await before429(
      25,
      async () =>
        (
          await h.app.inject({
            method: 'POST',
            url: '/connector/v1/register',
            payload: { token: 'dnbenroll_'.padEnd(40, 'x') },
          })
        ).statusCode,
    ),
  ).toBeLessThanOrEqual(20);
  expect(
    await before429(
      25,
      async () => (await h.app.inject({ method: 'POST', url: '/api/device-agent/enroll', payload: {} })).statusCode,
    ),
  ).toBeLessThanOrEqual(20);
}, 90_000);

it('an unknown address for programs is a 404 they can read; people get the console', async () => {
  for (const url of [
    '/api/nope',
    '/scim/v2/Nope',
    '/connector/v1/nope',
    '/platform/v1/tenants',
    '/oauth2/nope',
    '/hooks/nope',
    '/internal/v1/nope',
    '/scim',
    '/platform?x=1',
  ]) {
    const r = await h.app.inject({ url });
    expect(r.statusCode, url).toBe(404);
    expect(r.headers['content-type'], url).toMatch(/json/);
  }
  for (const url of ['/', '/admin/apps', '/apiary', '/portal']) {
    const r = await h.app.inject({ url });
    expect(r.statusCode, url).toBe(200);
    expect(r.body, url).toContain('console');
  }
});
