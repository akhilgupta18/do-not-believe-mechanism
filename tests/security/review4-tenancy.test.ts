/**
 * Review 4 regression suite — multi-tenancy, database privileges, keys, audit, operations (TO-1 … TO-10).
 * Each test asserts the SECURE behaviour; it fails if the finding comes back.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { dbScope } from '../../apps/api/src/db/scope.ts';
import { AuditLog, GENESIS, hashOf } from '../../apps/api/src/lib/audit.ts';
import { KeyDestroyedError, Keyring, LocalKeyProvider } from '../../apps/api/src/services/keys.ts';
import { createTenant } from '../../apps/api/src/services/tenant.ts';
import { AuthCache } from '../../apps/api/src/services/authCache.ts';
import { kickRevokedStreams } from '../../apps/api/src/services/jobs.ts';
import { signInternal } from '../../apps/api/src/services/cluster.ts';
import { asOwner, ensureAuditPartitions, retainAudit, verifyArchive } from '../../apps/api/src/db/auditRetention.ts';
import { tempDir } from '../helpers/tmp.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let srv: Server;
let srvUrl = '';
const seen: IncomingHttpHeaders[] = [];

beforeAll(async () => {
  h = await createHarness({ allowPrivateIdpUrls: true });
  srv = createServer((req, res) => {
    seen.push(req.headers);
    req.resume();
    req.on('end', () => {
      res.statusCode = 200;
      res.end('ok');
    });
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
  srvUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
});
afterAll(async () => {
  srv?.close();
  await h?.close();
});

const asTenant = <X>(tenantId: string, fn: () => Promise<X>) => dbScope.run({ system: false, tenantId }, fn);
const thisMonth = () => {
  const d = new Date();
  return `audit_events_${d.getUTCFullYear()}_${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
};

describe('review 4 — tenancy and operations', () => {
  it('TO-1: the app role cannot truncate audit partitions or data keys, nor write retention checkpoints', async () => {
    await new AuditLog(h.db).record({ tenantId: T, actor: { type: 'system' }, action: 'review4.to1', result: 'info' });
    for (const sql of [
      `TRUNCATE ${thisMonth()}`,
      'TRUNCATE audit_events_default',
      'TRUNCATE audit_events',
      'TRUNCATE data_keys',
      'TRUNCATE tenants',
    ]) {
      await expect(
        asTenant(T, () => h.db.exec(sql)),
        sql,
      ).rejects.toThrow(/permission denied|append-only/);
    }
    await expect(
      asTenant(T, () =>
        h.db.query(
          `INSERT INTO audit_checkpoints (tenant_id, seq, hash, occurred_at, archive_file, archive_sha256, events) VALUES ($1, 999999999, $2, now(), 'x', 'x', 0)`,
          [T, 'f'.repeat(64)],
        ),
      ),
    ).rejects.toThrow(/permission denied/);
    const p = await h.db.one<Record<string, boolean>>(
      `SELECT
        has_table_privilege('dnb_app', 'audit_checkpoints', 'INSERT') AS cp_ins, has_table_privilege('dnb_app', 'audit_checkpoints', 'DELETE') AS cp_del,
        has_table_privilege('dnb_app', 'audit_events', 'UPDATE') AS ev_upd, has_table_privilege('dnb_app', 'audit_events', 'DELETE') AS ev_del,
        has_table_privilege('dnb_app', $1, 'SELECT') AS part_sel, has_table_privilege('dnb_app', 'data_keys', 'TRUNCATE') AS dk_trunc,
        has_schema_privilege('dnb_app', 'public', 'CREATE') AS ddl`,
      [thisMonth()],
    );
    expect(Object.values(p!).every((v) => v === false)).toBe(true);
    expect((await new AuditLog(h.db).verify(T)).ok).toBe(true);
  });

  it('TO-2: saving tenant settings keeps the agent kill switch on', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    expect((await c.post('/api/agents/kill-switch', { suspended: true, reason: 'incident' })).status).toBe(200);
    expect((await c.patch('/api/settings', { supportContact: 'helpdesk@acme.test' })).status).toBe(200);
    const k = (await c.get('/api/agents')).body.killSwitch;
    expect(k).toMatchObject({ suspended: true, reason: 'incident' });
    expect((await c.post('/api/agents/kill-switch', { suspended: false })).status).toBe(200);
  });

  it('TO-3: moving a SIEM destination to another host requires its auth header again', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.post('/api/audit/sinks', {
      name: 'splunk',
      url: 'https://splunk.example.com/hec',
      authHeader: 'Authorization: Splunk SUPER-SECRET-HEC',
      fromNow: true,
    });
    expect(r.status).toBe(201);
    const moved = await c.patch(`/api/audit/sinks/${r.body.id}`, { url: `${srvUrl}/collect` });
    expect(moved.status).toBe(400);
    const n = seen.length;
    await c.post(`/api/audit/sinks/${r.body.id}/test`);
    expect(seen.slice(n).some((x) => x.authorization === 'Splunk SUPER-SECRET-HEC')).toBe(false);
    // Same origin (path change) keeps the header; a new origin with a freshly entered header is fine.
    expect(
      (await c.patch(`/api/audit/sinks/${r.body.id}`, { url: 'https://splunk.example.com/services/collector' })).status,
    ).toBe(200);
    expect(
      (
        await c.patch(`/api/audit/sinks/${r.body.id}`, {
          url: `${srvUrl}/collect`,
          authHeader: 'Authorization: Splunk NEW',
        })
      ).status,
    ).toBe(200);
    await c.post(`/api/audit/sinks/${r.body.id}/test`);
    expect(seen.at(-1)?.authorization).toBe('Splunk NEW');
    await c.del(`/api/audit/sinks/${r.body.id}`);
  });

  it('TO-4: a crypto-shred on one replica stops decryption and encryption on the others within seconds', async () => {
    const t = await createTenant(h.db, {
      name: 'Shred',
      slug: 'shred-r4',
      adminEmail: 'x@shred-r4.test',
      actor: 'test',
    });
    const kek = new LocalKeyProvider(h.config.encryptionKey);
    const a = new Keyring(h.db, kek);
    const b = new Keyring(h.db, kek);
    const ct = await b.encrypt(t.tenantId, 'integration.secret', 'webhook-secret');
    expect(await b.decrypt(t.tenantId, 'integration.secret', ct)).toBe('webhook-secret');
    expect(await a.cryptoShred(t.tenantId)).toBe(1);
    const now = Date.now();
    const spy = vi.spyOn(Date, 'now').mockReturnValue(now + 11_000);
    try {
      await expect(b.decrypt(t.tenantId, 'integration.secret', ct)).rejects.toBeInstanceOf(KeyDestroyedError);
      await expect(b.encrypt(t.tenantId, 'integration.secret', 'x')).rejects.toBeInstanceOf(KeyDestroyedError);
    } finally {
      spy.mockRestore();
    }
    // A fresh replica never creates a new key for a shredded tenant.
    await expect(new Keyring(h.db, kek).encrypt(t.tenantId, 'integration.secret', 'x')).rejects.toBeInstanceOf(
      KeyDestroyedError,
    );
    expect(
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM data_keys WHERE scope = $1 AND status <> 'destroyed'`,
        [t.tenantId],
      ))!.n,
    ).toBe(0);
  });

  it('TO-5: one problematic month does not stop partition upkeep for the other months', async () => {
    const m = new Date();
    m.setUTCMonth(m.getUTCMonth() + 7, 15);
    await asOwner(h.db, (t) =>
      t.query(
        `INSERT INTO audit_events (id, tenant_id, occurred_at, actor_type, action, result, prev_hash, hash) VALUES ('evt_r4_default', 'tnt_r4_none', $1, 'system', 'x', 'info', 'p', 'h')`,
        [m.toISOString()],
      ),
    );
    // One in the middle that fails: the later ones are made all the same, and it is said at the end.
    const asked: number[] = [];
    const broken = {
      one: (sql: string, p: unknown[]) => {
        asked.push(Number(p[0]));
        return p[0] === 3 ? Promise.reject(new Error('month three')) : h.db.one(sql, p as never);
      },
    };
    await expect(ensureAuditPartitions(broken as never, 8)).rejects.toThrow('month three');
    expect(asked).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8]);
    const parts = await ensureAuditPartitions(h.db, 8);
    expect(parts.length).toBeGreaterThanOrEqual(8); // all other months exist even if the rescued month failed
    expect(parts).toContain(thisMonth());
  });

  it.skipIf(!process.env.DNB_TEST_PG_URL)(
    'TO-6: production refuses to start when the app user cannot switch to the RLS role',
    async () => {
      const { default: pg } = await import('pg');
      const url = new URL(h.db.url!);
      const role = `r4_norole_${randomBytes(4).toString('hex')}`;
      const pw = randomBytes(12).toString('hex');
      const c = new pg.Client({ connectionString: h.db.url });
      await c.connect();
      try {
        await c.query(`CREATE ROLE ${role} LOGIN PASSWORD '${pw}'`);
        await c.query(`GRANT USAGE, CREATE ON SCHEMA public TO ${role}; GRANT SELECT ON schema_migrations TO ${role}`);
        url.username = role;
        url.password = pw;
        const r = spawnSync(process.execPath, ['--import', 'tsx', 'apps/api/src/server.ts'], {
          env: {
            ...process.env,
            NODE_ENV: 'production',
            DATABASE_URL: url.toString(),
            DNB_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
            PUBLIC_URL: 'https://access.example.test',
            WEB_ORIGIN: 'https://access.example.test',
            DNB_APPS_DOMAIN: 'apps.example.test',
            DNB_DEMO_MODE: 'false',
            PORT: '0',
          },
          encoding: 'utf8',
          timeout: 60_000,
        });
        expect(r.status).toBe(1);
        expect(r.stderr).toMatch(/refusing to start: row-level security/);
      } finally {
        await c.query(`DROP OWNED BY ${role}; DROP ROLE ${role}`).catch(() => undefined);
        await c.end();
      }
    },
    90_000,
  );

  it.skipIf(!process.env.DNB_TEST_PG_URL)(
    'production refuses to start when its login role can act as the owner of the tables (SET ROLE would undo row-level security)',
    async () => {
      // An installation as documented: a database user of its own, no superuser (production refuses that one before it looks at the roles).
      const { default: pg } = await import('pg');
      const { createDb, migrate } = await import('../../apps/api/src/db/index.ts');
      const c = new pg.Client({ connectionString: h.db.url });
      await c.connect();
      const owner = `dnb_owner_${randomBytes(4).toString('hex')}`;
      const password = randomBytes(12).toString('hex');
      let login = '';
      const url = new URL(h.db.url!);
      url.username = owner;
      url.password = password;
      url.pathname = `/${owner}`;
      await c.query(`CREATE ROLE "${owner}" LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD '${password}'`);
      await c.query(`GRANT dnb_app TO "${owner}" WITH ADMIN OPTION`);
      await c.query(`CREATE DATABASE "${owner}" OWNER "${owner}"`);
      try {
        const db = await createDb({ url: url.toString() });
        try {
          await migrate(db);
          expect(await db.enableRls()).toBe(true);
          login = (await db.ownerTx((t) =>
            t.one<{ value: string }>(`SELECT value FROM dnb_internal WHERE name = 'app_login'`),
          ))!.value;
        } finally {
          await db.close();
        }
        // Somebody gives the tables to a shared role, and the login role is in it, too.
        await c.query(`CREATE ROLE "${owner}_team"`);
        await c.query(`GRANT "${owner}_team" TO "${owner}", "${login}"`);
        const there = new pg.Client({
          connectionString: Object.assign(new URL(h.db.url!), { pathname: `/${owner}` }).toString(),
        });
        await there.connect();
        await there.query(`ALTER TABLE tenants OWNER TO "${owner}_team"`);
        await there.end();
        const r = spawnSync(process.execPath, ['--import', 'tsx', 'apps/api/src/server.ts'], {
          env: {
            ...process.env,
            NODE_ENV: 'production',
            DATABASE_URL: url.toString(),
            DNB_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
            PUBLIC_URL: 'https://access.example.test',
            WEB_ORIGIN: 'https://access.example.test',
            DNB_APPS_DOMAIN: 'apps.example.test',
            DNB_DEMO_MODE: 'false',
            PORT: '0',
          },
          encoding: 'utf8',
          timeout: 60_000,
        });
        expect(r.status).toBe(1);
        expect(r.stderr).toMatch(/refusing to start: row-level security/);
      } finally {
        await c.query(`DROP DATABASE IF EXISTS "${owner}" WITH (FORCE)`);
        for (const r of [login, `${owner}_team`, owner])
          if (r) await c.query(`DROP ROLE IF EXISTS "${r}"`).catch(() => undefined);
        await c.end();
      }
    },
    90_000,
  );

  it('TO-7: a load started before an invalidation never answers requests made after it', async () => {
    const cache = new AuthCache();
    let release!: (v: { tenant: string; revoked: boolean }) => void;
    let loads = 0;
    const stale = cache.get(
      'ses:x',
      () => {
        loads++;
        return new Promise<{ tenant: string; revoked: boolean }>((r) => {
          release = r;
        });
      },
      (v) => v.tenant,
    );
    cache.invalidateTenant('t1'); // the session is revoked while the first load is still running
    const fresh = cache.get(
      'ses:x',
      async () => {
        loads++;
        return { tenant: 't1', revoked: true };
      },
      (v) => v.tenant,
    );
    release({ tenant: 't1', revoked: false });
    expect((await stale).revoked).toBe(false);
    expect((await fresh).revoked).toBe(true);
    expect(loads).toBe(2);
  });

  it('TO-8: connector channels of a suspended tenant are closed on every replica', async () => {
    const t = await createTenant(h.db, { name: 'Susp', slug: 'susp-r4', adminEmail: 'x@susp-r4.test', actor: 'test' });
    await h.db.query(`INSERT INTO connector_groups (id, tenant_id, name) VALUES ('cg_r4', $1, 'g')`, [t.tenantId]);
    await h.db.query(
      `INSERT INTO connectors (id, tenant_id, connector_group_id, name, secret_hash, status) VALUES ('con_r4', $1, 'cg_r4', 'c', 'hash_r4', 'healthy')`,
      [t.tenantId],
    );
    const kicked: string[] = [];
    const d = {
      db: h.db,
      hub: {
        waitingConnectors: () => ['con_r4', 'con_gone'],
        detach: (id: string) => {
          kicked.push(`poll:${id}`);
        },
      },
      streams: {
        local: () => [{ connectorId: 'con_r4', groupId: 'cg_r4' }],
        kick: (id: string) => {
          kicked.push(id);
          return true;
        },
      },
    } as never;
    expect(await kickRevokedStreams(d)).toBe(0);
    expect(kicked.splice(0)).toEqual(['poll:con_gone']); // one that only waits for work, and is gone
    await h.db.query(`UPDATE tenants SET status = 'suspended' WHERE id = $1`, [t.tenantId]);
    expect(await kickRevokedStreams(d)).toBe(1);
    expect(kicked).toEqual(['poll:con_r4', 'poll:con_gone', 'con_r4']);
  });

  it('TO-9: retention never takes the current month, and archives must link to the previous checkpoint', async () => {
    const dataDir = tempDir('dnb-r4-cli-');
    const cli = spawnSync(
      process.execPath,
      [
        '--import',
        'tsx',
        'apps/api/src/db/audit-cli.ts',
        'retain',
        '--months',
        '0',
        '--archive-dir',
        join(dataDir, 'a'),
      ],
      {
        env: { ...process.env, NODE_ENV: 'test', DATABASE_URL: '', DNB_DATA_DIR: join(dataDir, 'db') },
        encoding: 'utf8',
        timeout: 60_000,
      },
    );
    expect(cli.status).toBe(2);
    expect(cli.stderr).toMatch(/--months must be a whole number/);

    // A tenant with one event in each of two archived months.
    const tn = 'tnt_r4_archive';
    await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'Archive', 'r4-archive')`, [tn]);
    const ev = (id: string, at: string) => ({
      id,
      tenant_id: tn,
      occurred_at: new Date(at),
      actor_type: 'system',
      actor_id: null,
      actor_label: null,
      action: 'x',
      target_type: null,
      target_id: null,
      target_label: null,
      result: 'info',
      source_ip: null,
      device_id: null,
      request_id: null,
      reason: null,
      details: {},
      risk_context: {},
    });
    const e1 = ev('evt_r4_a', '2019-01-15T00:00:00.000Z');
    const h1 = hashOf(GENESIS, e1 as never);
    const e2 = ev('evt_r4_b', '2019-02-15T00:00:00.000Z');
    const h2 = hashOf(h1, e2 as never);
    await asOwner(h.db, async (t) => {
      for (const m of ['2019-01-01', '2019-02-01']) await t.query(`SELECT dnb_audit_partition($1::date)`, [m]);
      for (const [e, prev, hash] of [
        [e1, GENESIS, h1],
        [e2, h1, h2],
      ] as const) {
        await t.query(
          `INSERT INTO audit_events (id, tenant_id, occurred_at, actor_type, action, result, prev_hash, hash) VALUES ($1,$2,$3,'system','x','info',$4,$5)`,
          [e.id, tn, e.occurred_at, prev, hash],
        );
      }
    });
    const dir = tempDir('dnb-r4-arch-');
    const out = await retainAudit(h.db, { before: new Date(Date.UTC(2019, 2, 1)), archiveDir: dir });
    const feb = out.find((p) => p.partition === 'audit_events_2019_02')!;
    expect(await verifyArchive(h.db, feb.file)).toMatchObject({ ok: true });
    // The January checkpoint no longer matches what February continues from → refused.
    await asOwner(h.db, (t) =>
      t.query(
        `UPDATE audit_checkpoints SET hash = $2 WHERE tenant_id = $1 AND seq = (SELECT min(seq) FROM audit_checkpoints WHERE tenant_id = $1)`,
        [tn, 'e'.repeat(64)],
      ),
    );
    expect(await verifyArchive(h.db, feb.file)).toMatchObject({ ok: false });
  }, 90_000);

  it('TO-10: /internal refuses ingress traffic and replays; the Helm chart ships a NetworkPolicy and PDB', async () => {
    const path = '/internal/v1/dispatch';
    const body = JSON.stringify({
      groupId: 'cg_none',
      job: { kind: 'http', appId: 'app_none', method: 'GET', path: '/' },
      timeoutMs: 1,
    });
    const headers = {
      'content-type': 'application/json',
      ...signInternal(h.app.deps.cluster.key, 'POST', path, body, undefined, undefined, h.app.deps.cluster.internalUrl),
    };
    const viaIngress = await h.app.inject({
      method: 'POST',
      url: path,
      payload: body,
      headers: { ...headers, 'x-forwarded-for': '203.0.113.7' },
    });
    expect(viaIngress.statusCode).toBe(404);
    const first = await h.app.inject({ method: 'POST', url: path, payload: body, headers });
    expect(first.statusCode).not.toBe(401);
    const replay = await h.app.inject({ method: 'POST', url: path, payload: body, headers });
    expect(replay.statusCode).toBe(401);
    const unsigned = await h.app.inject({
      method: 'POST',
      url: path,
      payload: 'x'.repeat(1024 * 1024),
      headers: { 'content-type': 'application/json' },
    });
    expect(unsigned.statusCode).toBe(401);
    const helm = readFileSync('infra/helm/dnb-platform/templates/deployment.yaml', 'utf8');
    expect(helm).toMatch(/kind: NetworkPolicy/);
    expect(helm).toMatch(/kind: PodDisruptionBudget/);
  });
});
