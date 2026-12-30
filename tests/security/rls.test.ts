/**
 * Row-level security (enterprise plan, step 3b): PostgreSQL itself confines authenticated requests to
 * their tenant, even when application code forgets the tenant filter.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { loadConfig } from '../../apps/api/src/config.ts';
import { migrate, type Db } from '../../apps/api/src/db/index.ts';
import { buildApp } from '../../apps/api/src/app.ts';
import { seedDemo } from '../../apps/api/src/db/seed.ts';
import { dbScope, asSystem } from '../../apps/api/src/db/scope.ts';
import { route } from '../../apps/api/src/lib/http.ts';
import { createTenant } from '../../apps/api/src/services/tenant.ts';
import { Client, testDb, DEMO_DOMAIN } from '../helpers/harness.ts';

let app: FastifyInstance;
let db: Db;
let drop: () => Promise<void>;
let globexId = '';
const DEMO = 'tnt_demo0000000000000000000000000';

beforeAll(async () => {
  process.env.NODE_ENV = 'test';
  const config = loadConfig({
    demoMode: true,
    logLevel: 'silent',
    publicUrl: 'http://localhost:8080',
    webOrigin: 'http://localhost:5173',
  });
  ({ db, drop } = await testDb());
  await migrate(db);
  expect(await db.enableRls()).toBe(true);
  await seedDemo(db, config, { writeFiles: false });
  const t = await createTenant(db, { name: 'Globex', slug: 'globex', adminEmail: 'root@globex.test', actor: 'test' });
  globexId = t.tenantId;
  await db.query(
    `UPDATE users SET status = 'active', password_hash = (SELECT password_hash FROM users WHERE id = 'usr_admin'), invite_token_hash = NULL WHERE id = $1`,
    [t.userId],
  );
  app = await buildApp(config, db, { jobs: false });
  // A DELIBERATELY VULNERABLE route: looks a user up by id with NO tenant filter (classic IDOR).
  route(
    app,
    { method: 'GET', url: '/api/test/idor/:id', summary: 'vulnerable on purpose', tag: 'Test' },
    async (req) => {
      const u = await db.one<{ email: string }>(`SELECT email FROM users WHERE id = $1`, [req.params.id]);
      return { email: u?.email ?? null, visible: (await db.query(`SELECT 1 FROM users`)).length };
    },
  );
  route(
    app,
    { method: 'POST', url: '/api/test/idor-write/:id', summary: 'vulnerable on purpose', tag: 'Test' },
    async (req) => {
      const r = await db.query(`UPDATE users SET display_name = 'pwned' WHERE id = $1 RETURNING id`, [req.params.id]);
      return { updated: r.length };
    },
  );
  await app.ready();
});
afterAll(async () => {
  await app?.close();
  await drop?.();
});

describe('row-level security', () => {
  it('an IDOR bug in application code still cannot read or modify another tenant (PostgreSQL refuses)', async () => {
    const globex = new Client(app);
    await globex.get('/api/auth/session');
    const r = await globex.post('/api/auth/login', {
      email: 'root@globex.test',
      password: 'demo-only-Passw0rd!',
      organization: 'globex',
    });
    expect(r.status).toBe(200);
    const leak = await globex.get('/api/test/idor/usr_alice');
    expect(leak.status).toBe(200);
    expect(leak.body).toEqual({ email: null, visible: 1 }); // only its own single user is visible
    expect((await globex.post('/api/test/idor-write/usr_alice', {})).body).toEqual({ updated: 0 });
    expect(
      (await db.one<{ display_name: string }>(`SELECT display_name FROM users WHERE id = 'usr_alice'`))!.display_name,
    ).not.toBe('pwned');
    // Same vulnerable code, own tenant: works (it is the isolation, not the query, that blocks).
    const demo = new Client(app);
    await demo.login('admin');
    expect((await demo.get('/api/test/idor/usr_alice')).body.email).toBe(`alice@${DEMO_DOMAIN}`);
  });

  it('fails closed: tenant mode without a tenant sees nothing; writes into another tenant are rejected', async () => {
    await dbScope.run({ system: false }, async () => {
      expect((await db.query(`SELECT 1 FROM users`)).length).toBe(0);
      expect((await db.query(`SELECT 1 FROM tenants`)).length).toBe(0);
    });
    await dbScope.run({ system: false, tenantId: globexId }, async () => {
      expect((await db.query(`SELECT tenant_id FROM users`)).every((u) => u.tenant_id === globexId)).toBe(true);
      await expect(
        db.query(`INSERT INTO groups (id, tenant_id, name) VALUES ('grp_x', $1, 'smuggled')`, [DEMO]),
      ).rejects.toThrow(/row-level security/);
      // asSystem is the explicit, reviewable escape hatch for global checks.
      expect((await asSystem(() => db.query(`SELECT 1 FROM tenants`))).length).toBe(2);
    });
  });

  it('every table that carries tenant_id has row-level security enabled (catches future migrations)', async () => {
    const missing = await db.query<{ table_name: string }>(`
      SELECT c.table_name FROM information_schema.columns c
        JOIN pg_class k ON k.relname = c.table_name AND k.relkind IN ('r', 'p') -- the audit log is partitioned: requests ask the parent
       WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id' AND NOT k.relrowsecurity`);
    expect(missing.map((m) => m.table_name)).toEqual([]);
    const noPolicy = await db.query<{ relname: string }>(`
      SELECT k.relname FROM pg_class k JOIN information_schema.columns c ON c.table_name = k.relname AND c.column_name = 'tenant_id' AND c.table_schema = 'public'
       WHERE k.relkind IN ('r', 'p') AND NOT EXISTS (SELECT 1 FROM pg_policies p WHERE p.tablename = k.relname)`);
    expect(noPolicy.map((m) => m.relname)).toEqual([]);
    const seen = await db.query(
      `SELECT 1 AS ok FROM pg_class WHERE relname = 'audit_events' AND relkind = 'p' AND relrowsecurity`,
    );
    expect(seen).toEqual([{ ok: 1 }]);
  });

  it('tables of the installation itself are closed to every organization', async () => {
    const tables = (
      await db.query<{ t: string }>(
        `SELECT tablename AS t FROM pg_policies WHERE policyname = 'system_only' ORDER BY 1`,
      )
    ).map((x) => x.t);
    expect(tables).toEqual(
      expect.arrayContaining([
        'replicas',
        'connector_presence',
        'job_leases',
        'saml_requests',
        'webhook_nonces',
        'rate_counters',
        'instance_state',
      ]),
    );
    await db.query(`INSERT INTO job_leases (name, owner, until) VALUES ('seen', 'x', now()) ON CONFLICT DO NOTHING`);
    await dbScope.run({ system: false, tenantId: globexId }, async () => {
      for (const t of tables) expect((await db.query(`SELECT 1 FROM ${t}`)).length, t).toBe(0);
      await expect(db.query(`INSERT INTO job_leases (name, owner, until) VALUES ('mine', 'x', now())`)).rejects.toThrow(
        /row-level security/,
      );
    });
  });

  it('the application role cannot alter schema or disable the audit trigger', async () => {
    // The refusal must be about rights, not any error (a lost connection would pass a bare toThrow()).
    await expect(db.exec(`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_update`)).rejects.toThrow(
      /must be owner|permission denied/i,
    );
    await expect(db.exec(`ALTER TABLE users DISABLE ROW LEVEL SECURITY`)).rejects.toThrow(
      /must be owner|permission denied/i,
    );
  });

  // What an SQL injection inside a tenant's request could try (review 2026-12-18): none of it gets out of the tenant.
  describe('an injected statement in a tenant request', () => {
    const inTenant = <T>(fn: () => Promise<T>) => dbScope.run({ system: false, tenantId: globexId }, fn);
    it('setting the scope itself (system mode, another tenant) shows nothing more', async () => {
      await inTenant(async () => {
        await db.tx(async (t) => {
          await t.query(`SELECT set_config('dnb.system', 'on', true), set_config('dnb.bypass', 'on', true)`);
          expect((await t.query(`SELECT id FROM tenants`)).map((x) => x.id)).toEqual([globexId]); // an untagged value counts for nothing: still only its own
        });
        await db.tx(async (t) => {
          await t.query(`SELECT set_config('dnb.tenant_id', $1, true)`, [DEMO]);
          expect((await t.query(`SELECT 1 FROM users WHERE tenant_id = $1`, [DEMO])).length).toBe(0);
        });
      });
    });
    it('cannot move a counter that all organizations share: their audit logs would stop, or look tampered with', async () => {
      await inTenant(async () => {
        for (const n of ['1', '9223372036854775807'])
          await expect(db.query(`SELECT setval('audit_events_seq_seq', ${n})`)).rejects.toThrow(/permission denied/i);
      });
    });
    it('cannot read the scope key, make a tag, or leave the app role', async () => {
      await inTenant(async () => {
        await expect(db.query(`SELECT value FROM dnb_internal`)).rejects.toThrow(/permission denied/i);
        await expect(db.query(`SELECT dnb_tag('system')`)).rejects.toThrow(/permission denied/i);
        if (db.driver === 'pg') {
          // It logs in as its own member of dnb_app: RESET ROLE stays there (with SET ROLE on the owner's login it went back to the owner).
          await db.tx(async (t) => {
            await t.exec('RESET ROLE');
            expect((await t.one<{ u: string }>(`SELECT current_user AS u`))!.u).toMatch(/^dnb_login_[0-9a-f]{12}$/);
            await expect(t.exec(`ALTER TABLE tenants DISABLE ROW LEVEL SECURITY`)).rejects.toThrow(
              /must be owner|permission denied/i,
            );
          });
        }
      });
    });
  });
});
