/**
 * Rate limiting for enterprise traffic (enterprise plan, step 7):
 * per-session budgets instead of per-IP (offices behind one NAT), cluster-wide shared counters.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clearOfMinuteEnd, Client, createHarness, type Harness } from '../helpers/harness.ts';
import { SharedRateLimiter } from '../../apps/api/src/services/rateLimit.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness({ sessionRatePerMinute: 20 });
});
afterAll(async () => {
  await h?.close();
});

describe('per-session budgets', () => {
  it('one busy session is throttled; another user behind the same IP is not', async () => {
    const busy = new Client(h.app);
    await busy.login('admin');
    const calm = new Client(h.app);
    await calm.login('alice');
    const codes: number[] = [];
    await clearOfMinuteEnd();
    for (let i = 0; i < 25; i++) codes.push((await busy.get('/api/users')).status);
    expect(codes.filter((c) => c === 429).length).toBeGreaterThan(0);
    expect((await calm.get('/api/portal/apps')).status).toBe(200); // same source IP (inject), different session
  });
});

describe('cluster-wide counters', () => {
  it('two replicas share one budget once their counts are flushed', async () => {
    const a = new SharedRateLimiter(h.db);
    const b = new SharedRateLimiter(h.db);
    const key = `test:${Date.now()}`;
    let allowed = 0;
    await clearOfMinuteEnd();
    for (let i = 0; i < 6; i++) if (a.take(key, 10)) allowed++;
    for (let i = 0; i < 6; i++) if (b.take(key, 10)) allowed++;
    expect(allowed).toBe(12); // before any flush each replica only knows its own counts
    await a.flush();
    await b.flush();
    await a.flush(); // a learns b's counts on its next round trip
    expect(a.take(key, 10)).toBe(false);
    expect(b.take(key, 10)).toBe(false);
    const row = await h.db.one<{ count: number }>(`SELECT sum(count)::int AS count FROM rate_counters WHERE key = $1`, [
      key,
    ]);
    expect(row!.count).toBe(12);
  });

  it('limits are per key and per minute window', async () => {
    const l = new SharedRateLimiter(h.db);
    await clearOfMinuteEnd();
    expect(l.take('k1', 1)).toBe(true);
    expect(l.take('k1', 1)).toBe(false);
    expect(l.take('k2', 1)).toBe(true);
    expect(l.take('k3', 0)).toBe(true); // 0 = unlimited
  });
});
