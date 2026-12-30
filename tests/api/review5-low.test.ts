/**
 * Regression tests for the review-5 low-severity findings.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, inviteToken, type Harness } from '../helpers/harness.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h?.close();
});

describe('configuration', () => {
  it('numeric settings with a typo stop startup instead of becoming NaN', async () => {
    const { loadConfig } = await import('../../apps/api/src/config.ts');
    process.env.DNB_RATE_LIMIT_PER_MINUTE = '6k';
    try {
      expect(() => loadConfig()).toThrow(/DNB_RATE_LIMIT_PER_MINUTE must be a whole number/);
    } finally {
      delete process.env.DNB_RATE_LIMIT_PER_MINUTE;
    }
    process.env.SESSION_IDLE_MINUTES = '-5';
    try {
      expect(() => loadConfig()).toThrow(/SESSION_IDLE_MINUTES/);
    } finally {
      delete process.env.SESSION_IDLE_MINUTES;
    }
    expect(loadConfig().rateLimitPerMinute).toBeGreaterThan(0);
  });

  it('in production WEB_ORIGIN defaults to the PUBLIC_URL origin, never a localhost dev server', async () => {
    const { loadConfig } = await import('../../apps/api/src/config.ts');
    const saved = { ...process.env };
    Object.assign(process.env, {
      NODE_ENV: 'production',
      PUBLIC_URL: 'https://access.example.com/',
      DATABASE_URL: 'postgres://x@db/x',
      DNB_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
      DNB_APPS_DOMAIN: 'apps.example.com',
      DNB_DEMO_MODE: 'false',
    });
    delete process.env.WEB_ORIGIN;
    try {
      expect(loadConfig().webOrigin).toBe('https://access.example.com');
      process.env.WEB_ORIGIN = 'https://console.example.com';
      expect(loadConfig().webOrigin).toBe('https://console.example.com');
    } finally {
      process.env = saved;
    }
  });
});

describe('identity', () => {
  it('an invitation accepted twice at the same moment signs in only once', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const inv = await admin.post('/api/users/invite', { email: 'twice@demo.dnb.local', displayName: 'Twice' });
    const token = inviteToken(inv.body.inviteUrl)!;
    const [a, b] = [new Client(h.app), new Client(h.app)];
    await a.get('/api/auth/session');
    await b.get('/api/auth/session');
    const res = await Promise.all(
      [a, b].map((c) => c.post('/api/auth/accept-invite', { token, password: 'correct horse battery staple' })),
    );
    expect(res.map((r) => r.status).sort()).toEqual([200, 404]);
  });

  it('renaming a group or an agent to an existing name is refused', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.patch('/api/groups/grp_finance', { name: 'engineering' })).status).toBe(409);
    expect((await admin.patch('/api/groups/grp_finance', { name: 'Finance' })).status).toBe(200); // own name, other case is fine
    const a1 = await admin.post('/api/agents', { name: 'Bot A' });
    const a2 = await admin.post('/api/agents', { name: 'Bot B' });
    expect((await admin.patch(`/api/agents/${a2.body.id}`, { name: 'bot a' })).status).toBe(409);
    expect((await admin.patch(`/api/agents/${a1.body.id}`, { name: 'Bot A (renamed)' })).status).toBe(200);
  });
});

describe('key management', () => {
  it('Vault: an error reading the current KEK version is an error, not "v1"', async () => {
    const { VaultTransitProvider } = await import('../../apps/api/src/services/keys.ts');
    const fail = new VaultTransitProvider({
      addr: 'https://vault',
      token: 't',
      key: 'dnb',
      fetchImpl: (async () =>
        new Response(JSON.stringify({ errors: ['permission denied'] }), { status: 403 })) as typeof fetch,
    });
    await expect(fail.currentKekId()).rejects.toThrow(/HTTP 403 permission denied/);
    const ok = new VaultTransitProvider({
      addr: 'https://vault',
      token: 't',
      key: 'dnb',
      fetchImpl: (async () => new Response(JSON.stringify({ data: { latest_version: 4 } }))) as typeof fetch,
    });
    expect(await ok.currentKekId()).toBe('vault:dnb:v4');
  });
});

describe('devices', () => {
  it('device detail never returns credential hashes', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const alice = new Client(h.app);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const r = await admin.get('/api/devices/dev_alice_mbp');
    expect(r.status).toBe(200);
    expect(r.body).not.toHaveProperty('token_hash');
    expect(r.body).not.toHaveProperty('browser_token_hashes');
  });
});

describe('replica-to-replica endpoints and the per-IP limit', () => {
  it('only signed pod-to-pod calls bypass the per-IP limit; outsiders hitting /internal/ are throttled', async () => {
    const hl = await createHarness({ rateLimitPerMinute: 5 });
    try {
      const hit = (ip: string, headers: Record<string, string> = {}) =>
        hl.app.inject({
          method: 'POST',
          url: '/internal/v1/dispatch',
          remoteAddress: ip,
          payload: '{}',
          headers: {
            'content-type': 'application/json',
            'x-dnb-internal-ts': String(Math.floor(Date.now() / 1000)),
            'x-dnb-internal-nonce': 'a'.repeat(24),
            'x-dnb-internal-sig': 'bad',
            ...headers,
          },
        });
      const outsider: number[] = [];
      for (let i = 0; i < 8; i++) outsider.push((await hit('203.0.113.7')).statusCode);
      expect(outsider.slice(0, 5).every((s) => s === 401)).toBe(true);
      expect(outsider.slice(5).every((s) => s === 429)).toBe(true);
      const replica: number[] = [];
      for (let i = 0; i < 8; i++) replica.push((await hit('10.1.2.3')).statusCode);
      expect(replica.every((s) => s === 401)).toBe(true); // never throttled (the HMAC check still applies)
      expect((await hit('10.1.2.3', { 'x-forwarded-for': '203.0.113.7' })).statusCode).toBe(404); // relayed by the ingress: refused outright
    } finally {
      await hl.close();
    }
  });
});

describe('app proxy', () => {
  it('the portal app list looks the device up once, not once per app', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const db = h.app.deps.db;
    const one = db.one.bind(db);
    let n = 0;
    db.one = ((sql: string, p?: unknown[]) => {
      if (/ANY\(browser_token_hashes\)/.test(sql)) n++;
      return one(sql, p);
    }) as typeof db.one;
    try {
      expect((await alice.get('/api/portal/apps')).body.items.length).toBeGreaterThan(3);
    } finally {
      db.one = one;
    }
    expect(n).toBe(1);
  });

  it("redirects to the app's internal address become relative, regardless of case, trailing dot or port", async () => {
    const { rewriteLocation } = await import('../../apps/api/src/services/proxy/rules.ts');
    const ap = { internal_host: 'Wiki.Corp.internal', internal_port: 8080 };
    expect(rewriteLocation('http://wiki.corp.internal:8080/a?b=1#c', ap)).toBe('/a?b=1#c');
    expect(rewriteLocation('https://WIKI.CORP.INTERNAL./login', ap)).toBe('/login');
    expect(rewriteLocation('/relative', ap)).toBe('/relative');
    expect(rewriteLocation('https://login.example.com/sso', ap)).toBe('https://login.example.com/sso'); // a real external redirect stays
    expect(rewriteLocation('http://[fd00::5]:80/x', { internal_host: 'fd00::5', internal_port: 80 })).toBe('/x');
  });

  it('an untrusted upstream certificate is explained (internal CA → NODE_EXTRA_CA_CERTS), not a generic failure', async () => {
    const { upstreamFailure } = await import('../../apps/api/src/services/proxy/rules.ts');
    const tls = upstreamFailure('UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'req-1');
    expect(tls.log).toMatch(/NODE_EXTRA_CA_CERTS/);
    expect(tls.user).toMatch(/certificate is not trusted.*req-1/);
    expect(upstreamFailure('ECONNREFUSED', 'req-2').user).toMatch(/could not reach the application/);
  });
});

describe('demo seed', () => {
  it('is all-or-nothing: a failure half-way leaves no partial tenant, and a retry seeds completely', async () => {
    const { testDb } = await import('../helpers/harness.ts');
    const { migrate } = await import('../../apps/api/src/db/index.ts');
    const { seedDemo } = await import('../../apps/api/src/db/seed.ts');
    const { db, drop } = await testDb();
    try {
      await migrate(db);
      // A row that collides with something the seed creates after the tenant, users and devices.
      await db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_other', 'Other', 'other')`);
      await db.query(
        `INSERT INTO policies (id, tenant_id, name, effect, subjects, conditions, obligations) VALUES ('pol_geo', 'tnt_other', 'x', 'deny', '{}', '{}', '{}')`,
      );
      await expect(seedDemo(db, h.config, { writeFiles: false })).rejects.toThrow();
      expect(await db.one(`SELECT 1 FROM tenants WHERE slug = 'demo'`)).toBeUndefined();
      expect((await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM users`))!.n).toBe(0);
      await db.query(`DELETE FROM policies WHERE id = 'pol_geo'`);
      const r = await seedDemo(db, h.config, { writeFiles: false });
      expect(r.created).toBe(true);
      expect(r.summary).toMatchObject({ users: 6, apps: 8, policies: 7, devices: 5 });
      expect((await seedDemo(db, h.config, { writeFiles: false })).created).toBe(false);
    } finally {
      await drop();
    }
  });
});

describe('posture profile', () => {
  it('a cleared minimum OS version ("0") stays cleared and imposes no minimum', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const cur = (await admin.get('/api/settings')).body.settings.posture;
    expect(cur.minOsVersions.macos).toBe('26.0'); // default
    await admin.patch('/api/settings', { posture: { ...cur, minOsVersions: { ...cur.minOsVersions, macos: '0' } } });
    expect((await admin.get('/api/settings')).body.settings.posture.minOsVersions.macos).toBe('0');
    const { evaluatePosture } = await import('@dnb/policy');
    const r = evaluatePosture(
      {
        id: 'd',
        managed: true,
        osType: 'macos',
        osVersion: '9.0',
        diskEncrypted: true,
        edrRunning: true,
        lastCheckinAt: new Date().toISOString(),
      },
      { ...cur, minOsVersions: { macos: '0' } },
    );
    expect(r.failed).not.toContain('os_version');
    await admin.patch('/api/settings', { posture: cur });
  });
});

describe('audit group commit', () => {
  it('concurrent events of a tenant are written in a few transactions, and the hash chain stays intact', async () => {
    const audit = h.app.deps.audit;
    const T = 'tnt_demo0000000000000000000000000';
    const before = audit.commits;
    const n = 150;
    const ids = await Promise.all(
      Array.from({ length: n }, (_, i) =>
        audit.record({
          tenantId: T,
          actor: { type: 'system', label: 'load' },
          action: 'test.group_commit',
          result: 'info',
          details: { i },
        }),
      ),
    );
    expect(new Set(ids).size).toBe(n);
    expect(audit.commits - before).toBeLessThan(10); // was: one transaction per event
    const rows = await h.db.query<{ id: string; details: { i: number } }>(
      `SELECT id, details FROM audit_events WHERE tenant_id = $1 AND action = 'test.group_commit' ORDER BY seq`,
      [T],
    );
    expect(rows).toHaveLength(n);
    expect(rows.map((r) => r.details.i)).toEqual([...Array(n).keys()]); // seq order = call order
    expect((await audit.verify(T)).ok).toBe(true);
  });

  it('an event recorded inside a caller transaction is atomic with it (rolled back together)', async () => {
    const T = 'tnt_demo0000000000000000000000000';
    await expect(
      h.db.tx(async (t) => {
        await h.app.deps.audit.record(
          { tenantId: T, actor: { type: 'system' }, action: 'test.rolled_back', result: 'info' },
          t,
        );
        throw new Error('change failed');
      }),
    ).rejects.toThrow('change failed');
    expect(await h.db.one(`SELECT 1 FROM audit_events WHERE action = 'test.rolled_back'`)).toBeUndefined();
    expect((await h.app.deps.audit.verify(T)).ok).toBe(true);
  });
});

describe('audit group commit isolation', () => {
  it('one event that cannot be written does not fail the others in its batch', async () => {
    const audit = h.app.deps.audit;
    const T = 'tnt_demo0000000000000000000000000';
    const good = (i: number) =>
      audit.record({ tenantId: T, actor: { type: 'system' }, action: 'test.isolated', result: 'info', details: { i } });
    // The action column is NOT NULL: this event cannot be stored.
    const bad = audit.record({ tenantId: T, actor: { type: 'system' }, action: null as never, result: 'info' });
    const res = await Promise.allSettled([good(1), bad, good(2)]);
    expect(res.map((r) => r.status)).toEqual(['fulfilled', 'rejected', 'fulfilled']);
    expect(
      (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM audit_events WHERE action = 'test.isolated'`))!.n,
    ).toBe(2);
    expect((await audit.verify(T)).ok).toBe(true);
  });
});

describe('on-demand TLS approval (single-server install)', () => {
  it('approves only the console host and existing web app hosts, and only for the private-network proxy', async () => {
    const ask = (domain: string, ip = '172.18.0.5', headers: Record<string, string> = {}) =>
      h.app.inject({ method: 'GET', url: `/tls/ask?domain=${encodeURIComponent(domain)}`, remoteAddress: ip, headers });
    expect((await ask('localhost')).statusCode).toBe(200); // console host (PUBLIC_URL)
    expect((await ask('wiki.apps.localhost')).statusCode).toBe(200); // existing app
    expect((await ask('WIKI.apps.localhost.')).statusCode).toBe(200);
    expect((await ask('pg-prod.apps.localhost')).statusCode).toBe(403); // not a web app
    expect((await ask('nosuchapp.apps.localhost')).statusCode).toBe(403);
    expect((await ask('evil.example.com')).statusCode).toBe(403);
    expect((await ask('wiki.apps.localhost', '203.0.113.9')).statusCode).toBe(404); // public caller
    expect((await ask('wiki.apps.localhost', '172.18.0.5', { 'x-forwarded-for': '203.0.113.9' })).statusCode).toBe(404); // via the proxy
  });
});
