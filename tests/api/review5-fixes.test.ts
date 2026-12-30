/**
 * Regression tests for the review-5 findings (full-codebase review, 2026-11-26).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h?.close();
});

describe('partial PATCH never resets omitted fields to their defaults', () => {
  it('renaming a critical app keeps its sensitivity, environment, description and icon', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const before = (await admin.get('/api/apps/app_payroll')).body;
    expect(before.sensitivity).toBe('critical');
    const r = await admin.patch('/api/apps/app_payroll', { name: 'Payroll (EU)' });
    expect(r.status).toBe(200);
    const after = (await admin.get('/api/apps/app_payroll')).body;
    expect(after.name).toBe('Payroll (EU)');
    expect(after.sensitivity).toBe('critical');
    expect(after.environment).toBe(before.environment);
    expect(after.description).toBe(before.description);
    expect(after.icon).toBe(before.icon);
    // The audit record lists only the field that changed.
    const ev = (await admin.get('/api/audit?action=app.updated&limit=1')).body.items[0];
    expect(Object.keys(ev.details.changes)).toEqual(['name']);
  });

  it('an app owner can rename their own live app (no security-relevant field is touched)', async () => {
    const carol = new Client(h.app);
    await carol.login('carol');
    const r = await carol.patch('/api/apps/app_gitlab', { name: 'GitLab CE' });
    expect(r.status).toBe(200);
    expect((await carol.get('/api/apps/app_gitlab')).body.sensitivity).toBe('high');
  });

  it('pausing a SIEM destination keeps its format', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    h.app.deps.config.allowPrivateIdpUrls = true; // no DNS in tests
    const s = await admin.post('/api/audit/sinks', {
      name: 'Splunk',
      url: 'http://siem.example.test/hec',
      format: 'splunk_hec',
    });
    expect(s.status).toBe(201);
    expect((await admin.patch(`/api/audit/sinks/${s.body.id}`, { enabled: false })).status).toBe(200);
    const sink = (await admin.get('/api/audit/sinks')).body.items.find((x: { id: string }) => x.id === s.body.id);
    expect(sink.format).toBe('splunk_hec');
    expect(sink.enabled).toBe(false);
    h.app.deps.config.allowPrivateIdpUrls = false;
  });

  it('renaming a group keeps its description', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const before = (await admin.get('/api/groups/grp_finance')).body.description;
    expect(before).toBeTruthy();
    expect((await admin.patch('/api/groups/grp_finance', { name: 'Finance & Payroll' })).status).toBe(200);
    expect((await admin.get('/api/groups/grp_finance')).body.description).toBe(before);
  });
});

describe('deployment hardening', () => {
  it('on Kubernetes the gateway passes paths on unchanged, sets the certificate header itself, and cuts no long connection', async () => {
    const { readFileSync } = await import('node:fs');
    const chart = readFileSync('infra/helm/dnb-platform/templates/deployment.yaml', 'utf8');
    for (const text of [chart, readFileSync('infra/kubernetes/control-plane.yaml', 'utf8')]) {
      expect(text).toContain('path: { escapedSlashesAction: KeepUnchanged, disableMergeSlashes: true }');
      expect(text).toContain('withUnderscoresAction: DropHeader');
      expect(text).toContain('timeouts: { request: 0s }');
      expect(text).toMatch(/maxParallelRequests: 100000/);
      expect(text).not.toMatch(/retry:/); // a repeated POST could run twice
    }
    expect(chart).toContain('xForwardedClientCert: { mode: SanitizeSet, certDetailsToAdd: [Cert] }');
    expect(chart).toContain('value: "x-forwarded-client-cert"');
  });

  it('/metrics without a token answers direct private scrapes only, never proxied requests', async () => {
    const direct = await h.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.7' });
    expect(direct.statusCode).toBe(200);
    const proxied = await h.app.inject({
      method: 'GET',
      url: '/metrics',
      remoteAddress: '10.0.0.7',
      headers: { 'x-forwarded-for': '203.0.113.9' },
    });
    expect(proxied.statusCode).toBe(404);
  });

  it('invitation links carry the token in the fragment, never the query string', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const r = await admin.post('/api/users/invite', { email: 'fragment@demo.dnb.local', displayName: 'Frag Ment' });
    expect(r.status).toBe(201);
    const u = new URL(r.body.inviteUrl);
    expect(u.search).toBe('');
    expect(u.hash).toMatch(/^#token=inv_/);
  });
});

describe('several replicas starting at once', () => {
  it('migrations and first-run bootstrap run exactly once (advisory lock)', async () => {
    const { testDb } = await import('../helpers/harness.ts');
    const { migrate } = await import('../../apps/api/src/db/index.ts');
    const { bootstrapTenant } = await import('../../apps/api/src/db/bootstrap.ts');
    const { ensureRoles } = await import('../../apps/api/src/db/seed.ts');
    const { db, drop } = await testDb();
    try {
      const [a, b, c] = await Promise.all([migrate(db), migrate(db), migrate(db)]);
      const files = (await db.query<{ name: string }>('SELECT name FROM schema_migrations ORDER BY name')).map(
        (r) => r.name,
      );
      expect(a.length + b.length + c.length).toBe(files.length); // each migration applied by exactly one caller
      expect(new Set([...a, ...b, ...c]).size).toBe(files.length);
      await ensureRoles(db); // as server.ts does before bootstrapping
      process.env.DNB_BOOTSTRAP_ADMIN_EMAIL = 'first-admin@example.test';
      const log = console.log;
      console.log = () => undefined;
      try {
        const created = await Promise.all([bootstrapTenant(db, h.config), bootstrapTenant(db, h.config)]);
        expect(created.filter(Boolean)).toHaveLength(1);
      } finally {
        console.log = log;
        delete process.env.DNB_BOOTSTRAP_ADMIN_EMAIL;
      }
      expect((await db.one<{ n: number }>('SELECT count(*)::int AS n FROM tenants'))!.n).toBe(1);
    } finally {
      await drop();
    }
  });
});

describe('audit export', () => {
  it('exports the complete history across many batches (no silent truncation)', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    process.env.DNB_AUDIT_EXPORT_BATCH = '7';
    try {
      const r = await admin.get('/api/audit/export');
      expect(r.status).toBe(200);
      expect(String(r.headers['content-type'])).toMatch(/ndjson/);
      const rows = r.text
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l) as { seq: string; tenant_id: string });
      const total = (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM audit_events WHERE tenant_id = 'tnt_demo0000000000000000000000000'`,
      ))!.n;
      expect(total).toBeGreaterThan(7 * 5);
      expect(rows).toHaveLength(total);
      const seqs = rows.map((x) => Number(x.seq));
      expect(seqs).toEqual([...seqs].sort((x, y) => x - y)); // ordered, no duplicates
      expect(new Set(seqs).size).toBe(seqs.length);
      expect(rows.every((x) => x.tenant_id === 'tnt_demo0000000000000000000000000')).toBe(true);
    } finally {
      delete process.env.DNB_AUDIT_EXPORT_BATCH;
    }
  });
});

describe('settings saves', () => {
  it('saving unrelated settings does not re-evaluate every device; a profile change does (in the background)', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const cur = (await admin.get('/api/settings')).body.settings;
    const checks = async () =>
      (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM device_posture_checks`))!.n;
    const n0 = await checks();
    // What the console sends: the full (unchanged) posture profile plus one changed field.
    const r1 = await admin.patch('/api/settings', { supportContact: 'it@acme.test', posture: cur.posture });
    expect(r1.body.devicesRechecked).toBe(0);
    await new Promise((res) => setTimeout(res, 50));
    expect(await checks()).toBe(n0);
    const r2 = await admin.patch('/api/settings', { posture: { ...cur.posture, maxCheckinAgeMinutes: 600 } });
    expect(r2.body.devicesRechecked).toBeGreaterThan(0);
    await expect.poll(checks, { timeout: 5000 }).toBe(n0 + r2.body.devicesRechecked);
    await admin.patch('/api/settings', { posture: cur.posture });
  });
});

describe('policy impact analysis', () => {
  it('is bounded and says when the result is partial', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const draft = {
      name: 'Everyone wiki',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { applications: ['app_wiki'] },
    };
    const full = await admin.post('/api/policies/impact', { draft });
    expect(full.status).toBe(200);
    expect(full.body.truncated).toBe(false);
    process.env.DNB_IMPACT_MAX_EVALUATIONS = '10';
    try {
      const part = await admin.post('/api/policies/impact', { draft });
      expect(part.body.truncated).toBe(true);
      expect(part.body.evaluated).toBeLessThanOrEqual(10);
      expect(part.body.evaluated).toBeLessThan(full.body.evaluated);
      expect(part.body.assumptions).toMatch(/Partial result/);
    } finally {
      delete process.env.DNB_IMPACT_MAX_EVALUATIONS;
    }
  });
});

describe('entitlement review (who has access)', () => {
  it('lists exactly the users entitled through group, user and role subjects, with a constant number of queries', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const r = await admin.get('/api/apps/app_gitlab/access');
    expect(r.status).toBe(200);
    const emails = r.body.items.map((x: { email: string }) => x.email).sort();
    // Engineering (alice, carol) via "Engineering → source code"; the pilot policy is monitor-only.
    expect(emails).toEqual(['alice@demo.dnb.local', 'carol@demo.dnb.local']);
    expect(r.body.items[0].viaPolicies.map((p: { id: string }) => p.id)).toContain('pol_eng_code');
    // Count statements: independent of the number of users.
    const db = h.app.deps.db;
    const orig = db.query.bind(db);
    let n = 0;
    (db as { query: typeof db.query }).query = ((sql: string, p?: unknown[]) => {
      n++;
      return orig(sql, p);
    }) as typeof db.query;
    try {
      await admin.get('/api/apps/app_gitlab/access');
    } finally {
      (db as { query: typeof db.query }).query = orig;
    }
    const users = (await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM users WHERE deleted_at IS NULL AND status = 'active'`,
    ))!.n;
    expect(n).toBeLessThan(users + 3);
    expect(n).toBeLessThanOrEqual(12);
  });
});

describe('authorization-cache invalidation is not triggered by routine traffic', () => {
  it('launching an app or sweeping expired sessions keeps the tenant cache; terminating a live session clears it', async () => {
    const { authCache } = await import('../../apps/api/src/services/authCache.ts');
    const { sessionSweep } = await import('../../apps/api/src/services/jobs.ts');
    const T = 'tnt_demo0000000000000000000000000';
    const settle = () => new Promise((r) => setTimeout(r, 60));
    const admin = new Client(h.app);
    await admin.login('admin');
    const alice = new Client(h.app);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    fc.start();
    await settle();
    const cache = authCache(h.db);
    const g0 = cache.gen(T);
    const launched = await alice.openApp('app_wiki');
    expect(launched.page?.status, JSON.stringify(launched.launch.body)).toBe(200);
    await h.db.query(`UPDATE access_sessions SET expires_at = now() - interval '1 minute' WHERE id = 'nonexistent'`);
    await h.db.query(
      `INSERT INTO access_sessions (id, tenant_id, user_id, application_id, outcome, expires_at) VALUES ('as_old_r5', $1, 'usr_bob', 'app_wiki', 'ALLOW', now() - interval '1 hour')`,
      [T],
    );
    await sessionSweep(h.app.deps); // expires the old session: no live access changed
    await settle();
    expect(cache.gen(T)).toBe(g0);
    await admin.post(`/api/sessions/${launched.launch.body.sessionId}/terminate`, { reason: 'test' });
    await settle();
    expect(cache.gen(T)).not.toBe(g0);
    expect((await alice.appReq('wiki', 'GET', '/')).status).toBe(302); // and the terminated session is refused at once
    fc.stop();
  });
});

describe('users list', () => {
  it('total matches the filters, and offset pages through the result', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const all = (await admin.get('/api/users?limit=500')).body;
    const invited = (await admin.get('/api/users?status=invited')).body;
    expect(invited.total).toBe(invited.items.length);
    expect(invited.total).toBeLessThan(all.total);
    const eng = (await admin.get('/api/users?groupId=grp_engineering')).body;
    expect(eng.total).toBe(eng.items.length);
    const p1 = (await admin.get('/api/users?limit=2&offset=0')).body;
    const p2 = (await admin.get('/api/users?limit=2&offset=2')).body;
    expect(p1.total).toBe(all.total);
    expect([...p1.items, ...p2.items].map((u: { id: string }) => u.id)).toEqual(
      all.items.slice(0, 4).map((u: { id: string }) => u.id),
    );
  });
});
