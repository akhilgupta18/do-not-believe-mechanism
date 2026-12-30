import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness, DEMO_DOMAIN, DEMO_PASSWORD } from '../helpers/harness.ts';
import { hashPassword } from '../../apps/api/src/lib/crypto.ts';
import { assertSafeOutboundUrl } from '../../apps/api/src/lib/ssrf.ts';
import { verifyIdToken } from '../../apps/api/src/services/oidc.ts';
import { generateKeyPairSync, sign } from 'node:crypto';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
  // A second tenant with its own admin, to prove tenant isolation.
  await h.db.query(
    `INSERT INTO tenants (id, name, slug, created_at) VALUES ('tnt_other', 'Other Co', 'other', now() + interval '1 day')`,
  );
  await h.db.query(
    `INSERT INTO users (id, tenant_id, email, display_name, password_hash) VALUES ('usr_other_admin', 'tnt_other', 'root@other.test', 'Other Admin', $1)`,
    [await hashPassword(DEMO_PASSWORD)],
  );
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ('tnt_other', 'usr_other_admin', 'super_admin')`,
  );
  await h.db.query(
    `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, expires_at) VALUES ('ses_other', 'tnt_other', 'usr_other_admin', encode(sha256('other-session-token'::bytea), 'hex'), 'phishing_resistant', now() + interval '1 hour')`,
  );
});
afterAll(async () => {
  await h?.close();
});

const otherAdmin = () => {
  const c = new Client(h.app);
  c.cookies.set('dnb_session', 'other-session-token');
  c.cookies.set('dnb_csrf', 'csrf-other');
  return c;
};

describe('CSRF protection', () => {
  it('rejects state-changing requests without the CSRF header', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.req('POST', '/api/groups', { name: 'NoCsrf' }, { 'x-csrf-token': '' });
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('CSRF_FAILED');
  });
  it('rejects a mismatched CSRF token', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    expect((await c.req('POST', '/api/groups', { name: 'Bad' }, { 'x-csrf-token': 'forged' })).status).toBe(403);
  });
  it('rejects cross-origin requests even with a token', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.req(
      'POST',
      '/api/groups',
      { name: 'Evil' },
      { origin: 'https://evil.example', 'x-csrf-token': c.cookies.get('dnb_csrf')! },
    );
    expect(r.status).toBe(403);
  });
});

describe('session security', () => {
  it('session cookie is HttpOnly + SameSite and tokens are stored hashed', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    const r = await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    const set = ([] as string[]).concat(r.headers['set-cookie'] as string[]).find((x) => x.startsWith('dnb_session='))!;
    expect(set).toMatch(/HttpOnly/);
    expect(set).toMatch(/SameSite=Lax/);
    const token = c.cookies.get('dnb_session')!;
    const rows = await h.db.query(`SELECT token_hash FROM user_sessions WHERE token_hash = $1`, [token]);
    expect(rows).toHaveLength(0); // plaintext never stored
  });
  it('expired and revoked sessions are rejected', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await h.db.query(`UPDATE user_sessions SET expires_at = now() - interval '1 minute' WHERE user_id = 'usr_alice'`);
    expect((await c.get('/api/portal/apps')).status).toBe(401);
    await c.login('alice');
    expect((await c.get('/api/portal/apps')).status).toBe(200);
    await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_alice'`);
    expect((await c.get('/api/portal/apps')).status).toBe(401);
    await c.login('alice');
    await h.db.query(
      `UPDATE user_sessions SET last_seen_at = now() - make_interval(mins => $1::int) WHERE user_id = 'usr_alice'`,
      [h.config.sessionIdleMinutes + 1],
    );
    expect((await c.get('/api/portal/apps')).status, 'idle too long').toBe(401);
  });
  it('disabling a user kills their sessions immediately', async () => {
    const u = new Client(h.app);
    await u.login('erin');
    const a = new Client(h.app);
    await a.login('admin');
    await a.patch('/api/users/usr_erin', { status: 'disabled' });
    expect((await u.get('/api/portal/apps')).status).toBe(401);
    await a.patch('/api/users/usr_erin', { status: 'active' });
  });
  it('admins cannot remove their own super admin role or disable themselves', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    expect((await a.put('/api/users/usr_admin/roles', { roles: ['security_admin'] })).status).toBe(400);
    expect((await a.patch('/api/users/usr_admin', { status: 'disabled' })).status).toBe(400);
  });
  it('security admins cannot escalate anyone to super admin', async () => {
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ('tnt_demo0000000000000000000000000', 'usr_carol', 'security_admin') ON CONFLICT DO NOTHING`,
    );
    const c = new Client(h.app);
    await c.login('carol');
    expect((await c.put('/api/users/usr_carol/roles', { roles: ['super_admin'] })).status).toBe(403);
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_carol' AND role_key = 'security_admin'`);
  });
});

describe('tenant isolation & IDOR', () => {
  it("admin of another tenant sees none of this tenant's data", async () => {
    const o = otherAdmin();
    expect((await o.get('/api/users')).body.items.map((u: any) => u.id)).toEqual(['usr_other_admin']);
    expect((await o.get('/api/apps')).body.items).toEqual([]);
    expect((await o.get('/api/policies')).body.items).toEqual([]);
    expect((await o.get('/api/audit')).body.items.every((e: any) => e.tenant_id === 'tnt_other')).toBe(true);
    expect((await o.get('/api/users/usr_alice')).status).toBe(404);
    expect((await o.get('/api/apps/app_payroll')).status).toBe(404);
    expect((await o.patch('/api/apps/app_payroll', { name: 'x' })).status).toBe(404);
    expect((await o.del('/api/devices/dev_alice_mbp')).status).toBe(404);
    expect((await o.post('/api/policies/simulate', { userId: 'usr_alice', appId: 'app_gitlab' })).status).toBe(404);
  });
  it("another tenant cannot reach this tenant's apps through the proxy", async () => {
    const o = otherAdmin();
    // 1. Asking for access: the app does not exist for them.
    expect((await o.post('/api/portal/apps/app_wiki/access')).status).toBe(404);
    // 2. Finishing a launch that Alice started: the confirmation is bound to her account.
    const alice = new Client(h.app);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat(); // the app must be reachable to be launched
    const acc = await alice.post('/api/portal/apps/app_wiki/access');
    expect(acc.status, JSON.stringify(acc.body)).toBe(201);
    const link = new URL(acc.body.launch.url);
    const start = await o.appReq('wiki', 'GET', link.pathname + link.search);
    expect(start.status).toBe(302);
    const confirm = new URL(String(start.headers.location));
    expect(confirm.pathname).toBe('/api/portal/launch/confirm');
    expect((await o.get(confirm.pathname + confirm.search)).status).toBe(403);
    expect(o.cookies.has('dnb_app')).toBe(false);
    // 3. A live app session of their own organization's app, presented to this organization's app.
    await h.db
      .query(`INSERT INTO applications (id, tenant_id, name, description, app_type, environment, protocol, internal_host, internal_port, public_alias, sensitivity, status, icon)
      VALUES ('app_other', 'tnt_other', 'Other wiki', '', 'web', 'production', 'http', 'wiki.other.internal', 80, 'other-wiki', 'low', 'published', '')`);
    await h.db
      .query(`INSERT INTO access_sessions (id, tenant_id, user_id, application_id, user_session_id, outcome, token_hash, expires_at)
      VALUES ('as_other', 'tnt_other', 'usr_other_admin', 'app_other', 'ses_other', 'ALLOW', encode(sha256('other-app-token'::bytea), 'hex'), now() + interval '1 hour')`);
    const launchAgain = (r: { status: number; headers: Record<string, unknown> }) =>
      r.status === 302 && /portal\?launch=/.test(String(r.headers.location));
    o.cookies.set('dnb_app', 'other-app-token');
    expect(launchAgain(await o.appReq('wiki', 'GET', '/'))).toBe(true); // worthless here
    // Afterwards, because being refused by policy ends a session: it was valid all along, where it belongs.
    o.cookies.set('dnb_app', 'other-app-token');
    expect(launchAgain(await o.appReq('other-wiki', 'GET', '/'))).toBe(false);
  });
  it("users cannot act on other users' devices or sessions", async () => {
    const c = new Client(h.app);
    await c.login('alice');
    expect(
      (
        await c.post('/api/portal/devices/dev_bob_win/checkin', {
          osType: 'windows',
          osVersion: '11',
          diskEncrypted: true,
          edrRunning: true,
        })
      ).status,
    ).toBe(404);
    expect((await c.post('/api/portal/devices/dev_bob_win/use-demo')).status).toBe(404);
    const bobSession = await h.db.query(
      `INSERT INTO access_sessions (id, tenant_id, user_id, application_id, outcome, expires_at) VALUES ('as_bob', 'tnt_demo0000000000000000000000000', 'usr_bob', 'app_wiki', 'ALLOW', now() + interval '1 hour') RETURNING id`,
    );
    expect((await c.post(`/api/portal/sessions/${bobSession[0]!.id}/terminate`)).status).toBe(404);
  });
  it('users cannot self-attest a managed device outside demo mode', async () => {
    const prod = await createHarness({ demoMode: false });
    try {
      const c = new Client(prod.app);
      await c.get('/api/auth/session');
      await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
      const r = await c.post('/api/portal/devices', {
        name: 'Fake',
        osType: 'macos',
        osVersion: '26.0',
        diskEncrypted: true,
        edrRunning: true,
        managed: true,
      });
      expect(r.status).toBe(403); // only the device agent registers devices outside the demo (review 4, DV-12)
      expect((await prod.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE name = 'Fake'`))!.n).toBe(
        0,
      );
      // demo helpers are not even routed
      expect((await c.get(`/api/dev/mfa-code?email=alice@${DEMO_DOMAIN}`)).status).toBe(404);
    } finally {
      await prod.close();
    }
  });
});

describe('injection & output encoding', () => {
  it('SQL injection payloads in search/filter params are inert', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    for (const q of ["' OR 1=1 --", "'; DROP TABLE users; --", '%', '\\']) {
      const r = await c.get(`/api/users?q=${encodeURIComponent(q)}`);
      expect(r.status).toBe(200);
      expect(r.body.items.length).toBeLessThanOrEqual(1);
    }
    const a = await c.get(`/api/audit?q=${encodeURIComponent("x') OR ('1'='1")}`);
    expect(a.status).toBe(200);
    expect((await h.db.query('SELECT count(*)::int AS n FROM users'))[0]).toBeTruthy();
  });
  it('the broker denial page HTML-escapes app names', async () => {
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    fc.start();
    const admin = new Client(h.app);
    await admin.login('admin');
    const u = new Client(h.app);
    await u.login('alice');
    await u.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const { page } = await u.openApp('app_grafana');
    expect(page!.status).toBe(200);
    await admin.patch('/api/apps/app_grafana', { name: '<script>alert(1)</script>' });
    const sig = await admin.post('/api/risk-signals', {
      userId: 'usr_alice',
      kind: 'manual',
      severity: 'critical',
      description: 'test',
    });
    const r = await u.appReq('grafana', 'GET', '/');
    expect(r.status).toBe(403);
    expect(r.text).not.toContain('<script>alert(1)</script>');
    expect(r.text).toContain('&lt;script&gt;');
    await admin.patch('/api/apps/app_grafana', { name: 'Grafana' });
    await admin.post(`/api/risk-signals/${sig.body.id}/resolve`, {});
    fc.stop();
  });
  it('rejects oversized and malformed bodies with the standard envelope', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.req('POST', '/api/groups', 'not json', { 'content-type': 'application/json' });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('VALIDATION_FAILED');
    const big = await c.post('/api/groups', { name: 'x'.repeat(2_000_000) });
    expect(big.status).toBe(413);
  });
  it('internal errors never leak stack traces', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const query = h.db.query.bind(h.db);
    let r;
    (h.db as { query: unknown }).query = async (sql: string, p?: unknown[]) => {
      if (/FROM groups g/.test(sql)) throw new Error('secret detail in /srv/app/x.ts:12');
      return query(sql, p);
    };
    try {
      r = await c.get('/api/groups');
    } finally {
      (h.db as { query: unknown }).query = query;
    }
    expect(r.status).toBe(500);
    expect(r.body.error.code).toBe('INTERNAL');
    expect(r.text).not.toMatch(/secret detail|\.ts:\d+/);
  });
});

describe('SSRF guard for admin-supplied IdP URLs', () => {
  it('blocks private, loopback, link-local and non-https targets', async () => {
    for (const u of [
      'http://example.com',
      'https://127.0.0.1',
      'https://10.1.2.3',
      'https://169.254.169.254/latest',
      'https://[::1]',
      'https://user:pw@example.com',
      'file:///etc/passwd',
    ]) {
      await expect(assertSafeOutboundUrl(u, false), u).rejects.toThrow();
    }
  });
  it('discovery endpoint reports SSRF refusals as friendly errors', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.post('/api/identity-providers/discover', { issuerUrl: 'https://169.254.169.254' });
    expect(r.body.ok).toBe(false);
    expect(r.body.message).toMatch(/public addresses/);
  });
});

describe('OIDC id_token verification', () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256' };
  const disco = { issuer: 'https://idp.test', authorization_endpoint: '', token_endpoint: '', jwks_uri: '' };
  const mk = (claims: object, alg = 'RS256', key = privateKey) => {
    const h64 = Buffer.from(JSON.stringify({ alg, kid: 'k1' })).toString('base64url');
    const p64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const sig = alg === 'none' ? '' : sign('sha256', Buffer.from(`${h64}.${p64}`), key).toString('base64url');
    return `${h64}.${p64}.${sig}`;
  };
  const good = {
    iss: 'https://idp.test',
    aud: 'client',
    exp: Math.floor(Date.now() / 1000) + 300,
    iat: Math.floor(Date.now() / 1000),
    nonce: 'n1',
    sub: 's',
    email: 'x@y.z',
  };
  const v = (t: string) => verifyIdToken(t, disco, 'client', 'n1', false, { keys: [jwk] });

  it('accepts a valid token', async () => {
    expect((await v(mk(good))).email).toBe('x@y.z');
  });
  it('rejects alg=none, wrong key, wrong aud/iss/nonce and expiry', async () => {
    await expect(v(mk(good, 'none'))).rejects.toThrow(/Unsupported/);
    await expect(v(mk(good, 'RS256', generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey))).rejects.toThrow(
      /signature/,
    );
    await expect(v(mk({ ...good, aud: 'other' }))).rejects.toThrow(/audience/);
    await expect(v(mk({ ...good, iss: 'https://evil' }))).rejects.toThrow(/issuer/);
    await expect(v(mk({ ...good, nonce: 'replayed' }))).rejects.toThrow(/nonce/);
    await expect(v(mk({ ...good, exp: 1 }))).rejects.toThrow(/expired/);
    await expect(v(mk({ ...good, nbf: Math.floor(Date.now() / 1000) + 3600 }))).rejects.toThrow(/not valid yet/);
  });
  it("uses only a signing key of the token's kind: not an encryption key, nor one for another algorithm", async () => {
    const only = (k: object) => verifyIdToken(mk(good), disco, 'client', 'n1', false, { keys: [k as never] });
    await expect(only({ ...jwk, use: 'enc' })).rejects.toThrow(/No matching signing key/);
    await expect(only({ ...jwk, alg: 'RS512' })).rejects.toThrow(/No matching signing key/);
    await expect(
      only({ ...generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' }), kid: 'k1' }),
    ).rejects.toThrow(/No matching signing key/);
    expect((await only({ ...jwk, use: 'sig' })).sub).toBe('s');
  });
  it('must say when it was made: just now, and not valid for days', async () => {
    const now = Math.floor(Date.now() / 1000);
    await expect(v(mk({ ...good, iat: undefined }))).rejects.toThrow(/no time of issue/);
    await expect(v(mk({ ...good, iat: String(now) }))).rejects.toThrow(/no time of issue/);
    await expect(v(mk({ ...good, iat: now + 120 }))).rejects.toThrow(/in the future/);
    await expect(v(mk({ ...good, iat: now - 11 * 60 }))).rejects.toThrow(/too long ago/);
    await expect(v(mk({ ...good, exp: now + 25 * 3600 }))).rejects.toThrow(/more than a day/);
    for (const ok of [{ iat: now + 30 }, { iat: now - 60 }, { exp: now + 10 * 3600 }])
      expect((await v(mk({ ...good, ...ok }))).sub, JSON.stringify(ok)).toBe('s');
  });
  it('an impossible time of sign-in is refused: it would count as recent for hours', async () => {
    const now = Math.floor(Date.now() / 1000);
    await expect(v(mk({ ...good, auth_time: now + 3600 }))).rejects.toThrow(/auth_time/);
    await expect(v(mk({ ...good, auth_time: String(now) }))).rejects.toThrow(/auth_time/);
    expect((await v(mk({ ...good, auth_time: now - 7200 }))).auth_time).toBe(now - 7200);
  });
});

describe('connector protocol abuse', () => {
  it('a connector cannot answer jobs it was not given', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    const connector = async (group: string) => {
      const token = (await a.post(`/api/connector-groups/${group}/enrollment-token`, { replicas: 1 })).body.token;
      const r = await h.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token } });
      expect(r.statusCode, r.body).toBe(201);
      const headers = { authorization: `Bearer ${r.json().secret}` };
      return {
        poll: () => h.app.inject({ method: 'GET', url: '/connector/v1/poll?wait=2', headers }),
        answer: (id: string, body: string) =>
          h.app.inject({
            method: 'POST',
            url: `/connector/v1/respond/${id}`,
            headers,
            payload: { ok: true, status: 200, bodyB64: Buffer.from(body).toString('base64') },
          }),
      };
    };
    // A group of its own: connectors of other tests here would take the job.
    const group = (await a.post('/api/connector-groups', { name: 'Forgery test' })).body.id as string;
    const mine = await connector(group);
    const neighbour = await connector(group);
    const stranger = await connector('cg_aws');
    const polled = mine.poll();
    await new Promise((r) => setTimeout(r, 100));
    let answered = false;
    const result = h.app.deps.hub
      .dispatch(
        group,
        {
          kind: 'http',
          appId: 'app_wiki',
          target: { host: 'wiki.corp.internal', port: 80, protocol: 'http' },
          method: 'GET',
          path: '/',
          headers: {},
        },
        10_000,
        { localOnly: true },
      )
      .finally(() => {
        answered = true;
      });
    const job = (await polled).json().jobs[0] as { id: string };
    expect(job.id).toBeTruthy();
    for (const c of [neighbour, stranger]) expect((await c.answer(job.id, 'forged')).statusCode).toBe(404); // a real, open job: just not theirs
    await new Promise((r) => setTimeout(r, 50));
    expect(answered).toBe(false);
    expect((await mine.answer(job.id, 'genuine')).statusCode).toBe(200);
    expect(Buffer.from((await result).bodyB64!, 'base64').toString()).toBe('genuine');
    expect((await mine.answer(job.id, 'twice')).statusCode).toBe(404);
  });
  it('expired enrollment tokens are rejected', async () => {
    const a = new Client(h.app);
    await a.login('admin');
    const t = await a.post('/api/connector-groups/cg_aws/enrollment-token');
    await h.db.query(
      `UPDATE connector_groups SET enroll_token_expires_at = now() - interval '1 second' WHERE id = 'cg_aws'`,
    );
    expect(
      (await h.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token: t.body.token } }))
        .statusCode,
    ).toBe(401);
  });
});
