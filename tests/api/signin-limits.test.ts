/**
 * Sign-in rate limits must not lock out an office behind one NAT address, while still bounding
 * password guessing per account (review 5).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clearOfMinuteEnd, Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness({ signInIpPerMinute: 40, signInAccountPerMinute: 3, signInDiscoveryMissesPerMinute: 5 });
  // A second organization: discovery now has something to enumerate (single-tenant answers one org for all).
  const { createTenant } = await import('../../apps/api/src/services/tenant.ts');
  await createTenant(h.db, { name: 'Globex', slug: 'globex-limits', adminEmail: 'root@globex.test', actor: 'test' });
});
afterAll(async () => {
  await h?.close();
});

const attempt = (c: Client, user: string) =>
  c.post('/api/auth/login', { email: `${user}@${DEMO_DOMAIN}`, password: 'wrong-password-123' });

describe('sign-in budgets', () => {
  it('guessing one account is throttled per (IP, account)', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    const codes: number[] = [];
    await clearOfMinuteEnd();
    for (let i = 0; i < 5; i++) codes.push((await attempt(c, 'dave')).status);
    expect(codes.slice(0, 3)).toEqual([401, 401, 401]);
    expect(codes.slice(3)).toEqual([429, 429]);
  });

  it('many different people behind the same IP can still sign in', async () => {
    // 12 sign-ins from one source address: far above the old 10/min per-IP limit.
    for (let i = 0; i < 12; i++) {
      const c = new Client(h.app);
      await c.login(['admin', 'alice', 'carol', 'erin'][i % 4]!);
      expect((await c.get('/api/auth/session')).body.user).toBeTruthy();
    }
  });

  it('the sign-in options endpoint has the same office-sized per-IP budget', async () => {
    const c = new Client(h.app);
    const codes: number[] = [];
    for (let i = 0; i < 30; i++) codes.push((await c.get(`/api/auth/providers?email=user${i}@${DEMO_DOMAIN}`)).status);
    expect(codes.every((s) => s === 200)).toBe(true); // 30 colleagues, same (existing) organization
  });

  it('enumerating organizations (lookups that find none) is throttled per IP', async () => {
    const c = new Client(h.app);
    const codes: number[] = [];
    await clearOfMinuteEnd();
    for (let i = 0; i < 8; i++) codes.push((await c.get(`/api/auth/providers?email=x@probe${i}.example`)).status);
    expect(codes.slice(0, 5).every((s) => s === 200)).toBe(true);
    expect(codes.slice(5).every((s) => s === 429)).toBe(true);
  });
});
