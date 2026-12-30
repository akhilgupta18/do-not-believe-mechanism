/**
 * The authorization cache on the replica that made a change is dropped before the change's request replies,
 * so the very next request sees it (on PostgreSQL the NOTIFY arrives only some milliseconds later; this is
 * what `make test-pg` exercises). Repeated, because the old gap was a race.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { loadPolicies } from '../../apps/api/src/services/context.ts';

let h: Harness;
let admin: Client;
let tenant = '';
beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
  tenant = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_admin'`))!.tenant_id;
});
afterAll(async () => {
  await h?.close();
});

describe('changes take effect on the next request', () => {
  it('a revoked sign-in is refused at once (20 times in a row)', async () => {
    for (let i = 0; i < 20; i++) {
      const bob = new Client(h.app);
      await bob.login('bob');
      expect((await bob.get('/api/portal/me')).status).toBe(200); // cached now
      expect((await admin.post('/api/users/usr_bob/revoke-sessions')).status).toBe(200);
      expect((await bob.get('/api/portal/me')).status, `round ${i}`).toBe(401);
    }
  });

  it('a new policy is seen at once (20 times in a row)', async () => {
    for (let i = 0; i < 20; i++) {
      await loadPolicies(h.db, tenant); // cached now
      const p = await admin.post('/api/policies', {
        name: `Cache test ${i}`,
        effect: 'allow',
        subjects: { everyone: true },
        targets: { sensitivities: ['low'] },
        conditions: { minAuthStrength: 'mfa' },
      });
      expect(p.status, JSON.stringify(p.body)).toBe(201);
      expect(
        (await loadPolicies(h.db, tenant)).map((x) => x.id),
        `round ${i}`,
      ).toContain(p.body.id);
      await admin.del(`/api/policies/${p.body.id}`);
      expect(
        (await loadPolicies(h.db, tenant)).map((x) => x.id),
        `round ${i}`,
      ).not.toContain(p.body.id);
    }
  });

  it('a change inside a transaction counts only once it commits (no waiting); a rolled-back one never', async () => {
    const c = authCache(h.db);
    await loadPolicies(h.db, tenant);
    await new Promise((r) => setTimeout(r, 200)); // earlier tests' NOTIFYs have landed
    const before = c.gen(tenant);
    await h.db.tx(async (t) => {
      await t.query(`UPDATE policies SET name = name || '' WHERE tenant_id = $1`, [tenant]);
      expect(c.gen(tenant)).toBe(before); // not committed yet: nothing dropped
    });
    // Right after the commit, with no wait: on PostgreSQL this is the notice path (the NOTIFY comes later).
    expect(c.gen(tenant)).not.toBe(before);
    if (h.db.driver !== 'pg') return;
    await new Promise((r) => setTimeout(r, 200)); // let that commit's NOTIFY land too
    const mid = c.gen(tenant);
    await h.db
      .tx(async (t) => {
        await t.query(`UPDATE policies SET name = name || '' WHERE tenant_id = $1`, [tenant]);
        throw new Error('roll back');
      })
      .catch(() => undefined);
    expect(c.gen(tenant)).toBe(mid); // a rolled-back change is never reported
  });
});

describe('the notices reach the API even where the database hides them', () => {
  it.runIf(!!process.env.DNB_TEST_PG_URL)(
    'client_min_messages raised to warning for the database: our connections still get notices',
    async () => {
      const { createDb } = await import('../../apps/api/src/db/index.ts');
      const name = (await h.db.one<{ d: string }>(`SELECT current_database() AS d`))!.d;
      const { default: pg } = await import('pg');
      const asOwner = async (sql: string) => {
        const c = new pg.Client({ connectionString: process.env.DNB_TEST_PG_URL });
        await c.connect();
        try {
          await c.query(sql);
        } finally {
          await c.end();
        }
      };
      await asOwner(`ALTER DATABASE "${name}" SET client_min_messages = warning`);
      const fresh = await createDb({ url: h.db.url! });
      try {
        expect((await fresh.one<{ v: string }>(`SELECT current_setting('client_min_messages') AS v`))!.v).toBe(
          'notice',
        );
        const seen: string[] = [];
        fresh.onCommittedChange!((t) => seen.push(t));
        await fresh.query(`UPDATE policies SET name = name || '' WHERE tenant_id = $1`, [tenant]);
        expect(seen).toContain(tenant);
      } finally {
        await fresh.close();
        await asOwner(`ALTER DATABASE "${name}" RESET client_min_messages`);
      }
    },
  );
});
