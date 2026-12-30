/**
 * Authorization cache (enterprise plan, step 7): caching must never delay revocation.
 * Every change below must take effect on the very next request (not after the TTL).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { createDb } from '../../apps/api/src/db/index.ts';

let h: Harness;
let fc: FakeConnector;
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
// The replica that makes a change drops its cache before replying (no wait needed). NOTIFY, for the other
// replicas, is asynchronous: only the tests about it wait.
const settle = () => new Promise((r) => setTimeout(r, 30));

async function inApp() {
  const c = new Client(h.app);
  await c.login('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  const r = await c.openApp('app_grafana');
  expect(r.page?.status).toBe(200);
  return c;
}

describe('authorization cache never delays revocation', () => {
  it('caches: repeated requests are served without reloading the session', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const cache = authCache(h.db);
    await c.get('/api/auth/session');
    const before = cache.stats.hits;
    for (let i = 0; i < 5; i++) expect((await c.get('/api/users')).status).toBe(200);
    expect(cache.stats.hits - before).toBeGreaterThanOrEqual(5);
  });

  it("revoking a user's sessions takes effect on the next console request", async () => {
    const bob = new Client(h.app);
    await bob.login('bob', { mfa: false });
    expect((await bob.get('/api/portal/apps')).status).toBe(200);
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.post('/api/users/usr_bob/revoke-sessions')).status).toBe(200);

    expect((await bob.get('/api/portal/apps')).status).toBe(401);
  });

  it('terminating an app session ends the next proxied request', async () => {
    const c = await inApp();
    const sid = (await h.db.one<{ id: string }>(
      `SELECT id FROM access_sessions WHERE user_id = 'usr_alice' AND terminated_at IS NULL ORDER BY created_at DESC LIMIT 1`,
    ))!.id;
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.post(`/api/sessions/${sid}/terminate`, { reason: 'test' })).status).toBe(200);

    expect((await c.appReq('grafana', 'GET', '/')).status).toBe(302); // relaunch: the app session is gone
  });

  it('a policy change re-evaluates open app sessions immediately', async () => {
    const c = await inApp();
    expect((await c.appReq('grafana', 'GET', '/')).status).toBe(200);
    await h.db.query(`UPDATE policies SET enabled = false WHERE id = 'pol_eng_code'`);
    try {
      expect((await c.appReq('grafana', 'GET', '/')).status).toBe(403);
    } finally {
      await h.db.query(`UPDATE policies SET enabled = true WHERE id = 'pol_eng_code'`);
    }
  });

  it('a device posture change takes effect immediately', async () => {
    const c = await inApp();
    await h.db.query(
      `UPDATE devices SET disk_encrypted = false, posture_status = 'blocked' WHERE id = 'dev_alice_mbp'`,
    );
    try {
      expect((await c.appReq('grafana', 'GET', '/')).status).toBe(403);
    } finally {
      await h.db.query(
        `UPDATE devices SET disk_encrypted = true, posture_status = 'healthy' WHERE id = 'dev_alice_mbp'`,
      );
    }
  });

  it('a role change applies to the next request', async () => {
    const dave = new Client(h.app);
    await dave.login('dave'); // auditor
    expect((await dave.get('/api/users')).status).toBe(200);
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_dave' AND role_key = 'auditor'`);
    try {
      expect((await dave.get('/api/users')).status).toBe(403);
    } finally {
      await h.db.query(
        `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ('tnt_demo0000000000000000000000000', 'usr_dave', 'auditor') ON CONFLICT DO NOTHING`,
      );
    }
  });

  it('heartbeats and last-seen updates do NOT invalidate (no notification storm)', async () => {
    const cache = authCache(h.db);
    await settle();
    await settle(); // let notifications from earlier tests' cleanup arrive first
    const before = cache.stats.invalidations;
    for (let i = 0; i < 5; i++) await fc.heartbeat();
    await h.db.query(`UPDATE user_sessions SET last_seen_at = now()`);
    await h.db.query(`UPDATE access_sessions SET last_activity_at = now()`);
    await settle();
    expect(cache.stats.invalidations).toBe(before);
  });

  it.runIf(!!process.env.DNB_TEST_PG_URL)(
    'another replica (separate connection) is invalidated via LISTEN/NOTIFY',
    async () => {
      // Under DNB_TEST_PG_URL the harness database is real PostgreSQL: open a second, independent pool.
      const url = h.db.url;
      if (!url) return;
      const other = await createDb({ url });
      try {
        await other.enableRls();
        const cache2 = authCache(other);
        await cache2.attach(other);
        let loads = 0;
        const get = () =>
          cache2.get(
            'pol:tnt_demo0000000000000000000000000',
            async () => {
              loads++;
              return [1];
            },
            () => 'tnt_demo0000000000000000000000000',
          );
        await get();
        await get();
        expect(loads).toBe(1);
        await h.db.query(`UPDATE policies SET priority = priority WHERE id = 'pol_eng_code'`);
        for (let i = 0; i < 50 && loads === 1; i++) {
          await new Promise((r) => setTimeout(r, 20));
          await get();
        }
        expect(loads).toBe(2);
        await cache2.detach();
      } finally {
        await other.close();
      }
    },
  );
});
