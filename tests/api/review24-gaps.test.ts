/** Protections that worked but that no test guarded (second review of 2026-12-24): taking one out must fail here. */
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { createServer, type Server } from 'node:http';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { Client, createHarness, FakeConnector, inviteToken, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';
const OP = 'op_'.padEnd(48, 'x');
const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let admin: Client;
let idp: Server;
let issuer = '';
let claims: Record<string, unknown> = {};
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
const as = async (w: string) => {
  const c = new Client(h.app);
  await c.login(w);
  return c;
};
const op = (method: string, url: string, payload?: object, token = OP) =>
  h.app.inject({ method: method as 'GET', url, payload, headers: { authorization: `Bearer ${token}` } });
beforeAll(async () => {
  idp = createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration')
      return res.end(
        JSON.stringify({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
        }),
      );
    if (req.url === '/jwks')
      return res.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1' }] }));
    const body = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64({ iss: issuer, aud: 'c', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300, ...claims })}`;
    res.end(
      JSON.stringify({ id_token: `${body}.${sign('sha256', Buffer.from(body), privateKey).toString('base64url')}` }),
    );
  });
  await new Promise<void>((r) => {
    idp.listen(0, '127.0.0.1', () => r());
  });
  issuer = `http://127.0.0.1:${(idp.address() as { port: number }).port}`;
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness({ allowPrivateIdpUrls: true });
  admin = await as('admin');
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  idp.close();
  await h.close();
});
const add = async (c: Client, au: SoftAuthenticator, name: string) => {
  const o = await c.post('/api/auth/passkeys/register/options');
  const r = au.create(o.body);
  const v = await c.post('/api/auth/passkeys/register/verify', { response: r, name });
  expect(v.status).toBe(201);
  return { id: v.body.id as string, cred: r.id };
};
const signIn = async (au: SoftAuthenticator, cred: string) => {
  const c = new Client(h.app);
  await c.get('/api/auth/session');
  const o = await c.post('/api/auth/passkeys/login/options');
  return { c, r: await c.post('/api/auth/passkeys/login/verify', { response: au.get(o.body, cred) }) };
};

it('passkey sign-in without user verification is refused', async () => {
  const au = new SoftAuthenticator('http://localhost:5173');
  const c = await as('carol');
  const k = await add(c, au, 'UV');
  const noUv = Object.assign(Object.create(Object.getPrototypeOf(au)), au, {
    opts: { userVerified: false },
  }) as SoftAuthenticator;
  expect((await signIn(noUv, k.cred)).r.status).toBe(401);
  expect((await signIn(au, k.cred)).r.status).toBe(200);
});
it('a passkey revoked by an admin stops working and its sessions end', async () => {
  const au = new SoftAuthenticator('http://localhost:5173');
  const c = await as('alice');
  const k = await add(c, au, 'Lost');
  const s = await signIn(au, k.cred);
  expect(s.r.status).toBe(200);
  expect((await admin.del(`/api/users/usr_alice/passkeys/${k.id}`)).status).toBe(200);
  expect((await s.c.get('/api/auth/session')).body.user).toBeNull();
  expect((await signIn(au, k.cred)).r.status).toBe(401);
});
it('emergency accounts do not use up the user quota; SSO sign-in of a new person respects it', async () => {
  expect((await admin.post('/api/emergency-access', { label: 'q' })).status).toBe(200);
  const n = (await h.db.one<{ n: number }>(
    `SELECT count(*)::int AS n FROM users WHERE tenant_id = $1 AND kind = 'person' AND deleted_at IS NULL`,
    [T],
  ))!.n;
  await op('PATCH', `/platform/v1/tenants/${T}`, { quotas: { maxUsers: n + 1 } });
  expect((await admin.post('/api/users/invite', { email: 'last@corp.test', displayName: 'Last' })).status).toBe(201);
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_j', $1, 'J', 'oidc', true, $2, 'c')`,
    [T, issuer],
  );
  const jit = async (who: string) => {
    const c = new Client(h.app);
    const u = new URL(String((await c.get('/api/auth/oidc/idp_j/start')).headers.location));
    claims = { sub: who, email: `${who}@corp.test`, email_verified: true, nonce: u.searchParams.get('nonce') };
    const r = await c.get(
      `${new URL(u.searchParams.get('redirect_uri')!).pathname}?code=x&state=${u.searchParams.get('state')}`,
    );
    return { loc: String(r.headers.location), user: (await c.get('/api/auth/session')).body.user };
  };
  const over = await jit('newbie');
  expect(over.user).toBeNull();
  expect(await h.db.one(`SELECT 1 FROM users WHERE email = 'newbie@corp.test'`)).toBeUndefined();
  await op('PATCH', `/platform/v1/tenants/${T}`, { quotas: { maxUsers: null } });
  expect((await jit('newbie')).user?.email).toBe('newbie@corp.test');
});
it('auditors cannot approve, deny or end access requests', async () => {
  await admin.patch('/api/apps/app_grafana', { requestsEnabled: true });
  const bob = await as('bob');
  const r = await bob.post('/api/portal/apps/app_grafana/requests', { reason: 'Incident 1234', minutes: 60 });
  expect(r.status).toBe(201);
  const dave = await as('dave');
  for (const x of ['approve', 'deny'])
    expect((await dave.post(`/api/access-requests/${r.body.id}/${x}`, {})).status).toBe(403);
  expect((await admin.post(`/api/access-requests/${r.body.id}/approve`, {})).status).toBe(200);
  expect((await dave.post(`/api/access-requests/${r.body.id}/end`)).status).toBe(403);
  expect((await admin.post(`/api/access-requests/${r.body.id}/end`)).status).toBe(200);
});
it('a requested policy grants nothing until it is approved', async () => {
  const carol = await as('carol');
  const p = await carol.post('/api/policies/requests', {
    name: 'Bob Grafana',
    effect: 'allow',
    subjects: { users: ['usr_bob'] },
    targets: { applications: ['app_grafana'] },
  });
  expect(p.status).toBe(201);
  const may = async () =>
    ((await admin.get('/api/apps/app_grafana/access')).body.items as { userId: string }[]).some(
      (x) => x.userId === 'usr_bob',
    );
  expect(await may()).toBe(false);
  expect((await admin.post(`/api/policies/${p.body.id}/approve`)).status).toBe(200);
  expect(await may()).toBe(true);
});
it('who has access marks people a conditional deny sometimes refuses', async () => {
  const p = await admin.post('/api/policies', {
    name: 'Not from Iceland',
    effect: 'deny',
    subjects: { users: ['usr_alice'] },
    targets: { applications: ['app_wiki'] },
    conditions: { blockedCountries: ['IS'] },
  });
  expect(p.status, p.text).toBe(201);
  const a = ((await admin.get('/api/apps/app_wiki/access')).body.items as any[]).find((x) => x.userId === 'usr_alice');
  expect(a?.sometimesDeniedBy.map((x: any) => x.name)).toContain('Not from Iceland');
  await admin.del(`/api/policies/${p.body.id}`);
});
it('an administrator ends a delegation: its token dies, only on its own agent, only with the right role', async () => {
  const mk = async (name: string) => {
    const ag = (await admin.post('/api/agents', { name, requireDpop: false })).body;
    await admin.post('/api/policies', {
      name,
      effect: 'allow',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_gitlab'] },
    });
    return ag;
  };
  const ag = await mk('D1');
  const other = await mk('D2');
  const alice = await as('alice');
  const d = await alice.post('/api/portal/delegations', {
    agentId: ag.id,
    applications: ['app_gitlab'],
    actions: ['read'],
  });
  expect(d.status, d.text).toBe(201);
  const tok = (
    await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: ag.credential.clientId,
        client_secret: ag.credential.clientSecret,
        delegation_id: d.body.id,
      },
    })
  ).json().access_token;
  const use = async () =>
    (
      await h.app.inject({
        method: 'GET',
        url: '/',
        headers: { host: 'gitlab.apps.localhost:8080', 'proxy-authorization': `Bearer ${tok}` },
      })
    ).statusCode;
  const live = await use();
  expect(live).not.toBe(401);
  const mine = (await alice.get('/api/portal/agents')).body;
  expect(mine.delegations.map((x: any) => x.id)).toContain(d.body.id);
  expect((await (await as('bob')).get('/api/portal/agents')).body.delegations).toEqual([]);
  expect((await admin.del(`/api/agents/${other.id}/delegations/${d.body.id}`)).status).toBe(404);
  expect((await (await as('dave')).del(`/api/agents/${ag.id}/delegations/${d.body.id}`)).status).toBe(403);
  expect((await admin.del(`/api/agents/${ag.id}/delegations/${d.body.id}`)).status).toBe(200);
  expect(await use()).toBe(401);
  expect((await admin.del(`/api/agents/${ag.id}/delegations/${d.body.id}`)).status).toBe(404);
});
it('lists: own sessions only, no secrets, roles respected', async () => {
  const alice = await as('alice');
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  const l = await alice.post('/api/portal/apps/app_wiki/access');
  expect(l.status, l.text).toBe(201);
  expect((await alice.get('/api/portal/sessions')).body.items.map((x: any) => x.id)).toContain(l.body.sessionId);
  expect((await (await as('bob')).get('/api/portal/sessions')).body.items.map((x: any) => x.id)).not.toContain(
    l.body.sessionId,
  );
  const i = (await admin.post('/api/integrations', { name: 'I', kind: 'mdm' })).body;
  const li = await admin.get('/api/integrations');
  expect(li.body.items).toHaveLength(1);
  expect(li.text).not.toContain(i.secret);
  expect(li.text).not.toContain('secret_enc');
  const cs = await admin.get('/api/connectors');
  expect(cs.body.items).toHaveLength(1);
  expect(cs.text).not.toMatch(/hash|fingerprint/);
  const g = (await admin.get('/api/connector-groups')).body.items.find((x: any) => x.id === 'cg_hq');
  expect(g.health).toBe('healthy');
  expect(JSON.stringify(g)).not.toMatch(/token_hash/);
  await admin.post('/api/risk-signals', { userId: 'usr_bob', kind: 'manual', severity: 'low', description: 'x' });
  expect((await admin.get('/api/risk-signals?status=open')).body.items[0]).toMatchObject({
    user_email: `bob@${DEMO_DOMAIN}`,
  });
  expect((await admin.get('/api/roles')).body.items.length).toBeGreaterThan(3);
  for (const u of ['/api/integrations', '/api/connectors', '/api/connector-groups', '/api/risk-signals', '/api/roles'])
    expect((await alice.get(u)).status, u).toBe(403);
  expect((await alice.get('/api/portal/devices/enroll-command')).body.linux).toContain(
    'enroll --url http://localhost:8080',
  );
  const ch = randomBytes(32).toString('base64url');
  expect((await new Client(h.app).get(`/api/tunnel/start?alias=echo&challenge=${ch}`)).body.url).toBe(
    `http://localhost:5173/portal?launch=echo&connect=${ch}`,
  );
});
it('onboarding: complete, skip and reset', async () => {
  const st = async () => (await admin.get('/api/onboarding')).body.steps.find((s: any) => s.key === 'audit').status;
  expect(await st()).toBe('todo');
  expect((await admin.post('/api/onboarding/audit/skip')).status).toBe(200);
  expect(await st()).toBe('skipped');
  await admin.post('/api/onboarding/audit/complete');
  expect(await st()).toBe('complete');
  await admin.post('/api/onboarding/audit/reset');
  expect(await st()).toBe('todo');
  expect((await admin.post('/api/onboarding/nope/skip')).status).toBe(404);
  expect((await (await as('dave')).post('/api/onboarding/audit/skip')).status).toBe(403);
});
it('operator routes', async () => {
  const mk = (slug: string) =>
    op('POST', '/platform/v1/tenants', { name: slug, slug, adminEmail: `root@${slug}.test` }).then((r) => r.json());
  const a = await mk('acme-a');
  const b = await mk('acme-b');
  for (const [m, u] of [
    ['GET', '/keys'],
    ['GET', '/device-cas.pem'],
    ['POST', `/tenants/${a.id}/rotate-key`],
    ['POST', `/tenants/${a.id}/domains`],
    ['POST', `/tenants/${a.id}/crypto-shred`],
    ['POST', '/keys/rotate-kek'],
    ['PATCH', `/tenants/${a.id}`],
  ])
    expect(
      (
        await op(
          m!,
          `/platform/v1${u}`,
          m === 'GET' ? undefined : { domain: 'x.test', confirmSlug: 'acme-a' },
          'wrong'.padEnd(48, 'x'),
        )
      ).statusCode,
      u,
    ).toBe(401);
  expect(
    (await op('POST', `/platform/v1/tenants/${a.id}/domains`, { domain: 'dom.test', verified: true })).statusCode,
  ).toBe(201);
  expect(
    (await op('POST', `/platform/v1/tenants/${b.id}/domains`, { domain: 'dom.test', verified: true })).statusCode,
  ).toBe(409);
  expect((await op('POST', `/platform/v1/tenants/${b.id}/domains`, { domain: 'dom.test' })).statusCode).toBe(201);
  expect((await h.app.inject({ url: '/api/auth/providers?email=x@dom.test' })).json().organization.slug).toBe('acme-a');
  const keys = await op('GET', '/platform/v1/keys');
  expect(keys.statusCode).toBe(200);
  const i = (await admin.post('/api/integrations', { name: 'Before rotation', kind: 'mdm' })).body;
  const rot = await op('POST', `/platform/v1/tenants/${T}/rotate-key`);
  expect(rot.json().unreadable).toBe(0);
  expect(i.id).toBeTruthy();
  // invited admin, agent, then suspended
  const c = new Client(h.app);
  await c.get('/api/auth/session');
  expect(
    (
      await c.post('/api/auth/accept-invite', {
        token: inviteToken(a.adminInviteUrl),
        password: 'Correct-Horse-Battery-9',
      })
    ).status,
  ).toBe(200);
  await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa' WHERE tenant_id = $1`, [a.id]);
  const again = new Client(h.app);
  await again.get('/api/auth/session');
  await again.post('/api/auth/login', {
    email: 'root@acme-a.test',
    password: 'Correct-Horse-Battery-9',
    organization: 'acme-a',
  });
  await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa' WHERE tenant_id = $1`, [a.id]);
  const ag = await again.post('/api/agents', { name: 'A', requireDpop: false });
  expect(ag.status, ag.text).toBe(201);
  const token = () =>
    h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: ag.body.credential.clientId,
        client_secret: ag.body.credential.clientSecret,
      },
    });
  const { resolveAgentToken } = await import('../../apps/api/src/services/agents.ts');
  const tok = (await token()).json().access_token;
  expect(await resolveAgentToken(h.db, tok)).toBeTruthy();
  await op('PATCH', `/platform/v1/tenants/${a.id}`, { status: 'suspended' });
  expect(await resolveAgentToken(h.db, tok)).toBeUndefined();
  expect((await token()).statusCode).toBe(401);
  expect((await op('POST', `/platform/v1/tenants/${a.id}/crypto-shred`, { confirmSlug: 'acme-a' })).statusCode).toBe(
    200,
  );
  await op('POST', `/platform/v1/tenants/${a.id}/rotate-key`);
  expect((await op('GET', '/platform/v1/device-cas.pem')).statusCode).toBe(200);
  expect((await op('GET', '/platform/v1/keys')).statusCode).toBe(200);
});
it('where my recovery stands', async () => {
  expect((await admin.get('/api/auth/recovery')).status).toBe(409);
  expect((await new Client(h.app).get('/api/auth/recovery')).status).toBe(401);
  const c = new Client(h.app);
  await c.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: 'demo-only-Passw0rd!' });
  expect((await c.get('/api/auth/recovery')).body).toEqual({ active: false });
  await c.post('/api/auth/recovery/start');
  expect((await c.get('/api/auth/recovery')).body).toMatchObject({ active: true, emailOk: false, ready: false });
});

it('single sign-on: an answer with another state, or one that comes after 10 minutes, signs nobody in', async () => {
  const start = async () => {
    const c = new Client(h.app);
    const u = new URL(String((await c.get('/api/auth/oidc/idp_j/start')).headers.location));
    claims = { sub: 'st', email: 'st@corp.test', email_verified: true, nonce: u.searchParams.get('nonce') };
    return { c, back: new URL(u.searchParams.get('redirect_uri')!).pathname, state: u.searchParams.get('state')! };
  };
  const user = async (c: Client) => (await c.get('/api/auth/session')).body.user;
  const wrong = await start();
  expect(
    String((await wrong.c.get(`${wrong.back}?code=x&state=${'0'.repeat(wrong.state.length)}`)).headers.location),
  ).toMatch(/error=/);
  expect(await user(wrong.c)).toBeNull();
  const late = await start();
  const now = Date.now();
  const clock = vi.spyOn(Date, 'now').mockImplementation(() => now + 11 * 60_000);
  try {
    expect(String((await late.c.get(`${late.back}?code=x&state=${late.state}`)).headers.location)).toMatch(/error=/);
  } finally {
    clock.mockRestore();
  }
  expect(await user(late.c)).toBeNull();
  const good = await start();
  await good.c.get(`${good.back}?code=x&state=${good.state}`);
  expect((await user(good.c))?.email).toBe('st@corp.test');
});
it('with passwords switched off, the right password signs nobody in', async () => {
  const stored = (await h.db.one<{ s: string }>(`SELECT settings::text AS s FROM tenants WHERE id = $1`, [T]))!.s;
  await h.db.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled": false}'::jsonb WHERE id = $1`, [
    T,
  ]);
  const { authCache } = await import('../../apps/api/src/services/authCache.ts');
  authCache(h.db).clear();
  const c = new Client(h.app);
  const r = await c.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: 'demo-only-Passw0rd!' });
  expect(r.status).toBeGreaterThanOrEqual(400);
  expect((await c.get('/api/auth/session')).body.user).toBeNull();
  await h.db.query(`UPDATE tenants SET settings = $2::jsonb WHERE id = $1`, [T, stored]);
  authCache(h.db).clear();
});

it('single sign-on takes the place of the sign-in the browser had', async () => {
  const c = await as('alice');
  const before = c.cookies.get('dnb_session')!;
  const u = new URL(String((await c.get('/api/auth/oidc/idp_j/start')).headers.location));
  claims = { sub: 'st', email: 'st@corp.test', email_verified: true, nonce: u.searchParams.get('nonce') };
  await c.get(`${new URL(u.searchParams.get('redirect_uri')!).pathname}?code=x&state=${u.searchParams.get('state')}`);
  expect((await c.get('/api/auth/session')).body.user?.email).toBe('st@corp.test');
  expect((await h.app.inject({ url: '/api/auth/session', cookies: { dnb_session: before } })).json().user).toBeNull();
});
it("a client secret can be taken away again (a public client), and stays when it isn't mentioned", async () => {
  const id = (
    await admin.post('/api/identity-providers', {
      name: 'Public',
      kind: 'oidc',
      issuerUrl: issuer,
      clientId: 'pub',
      clientSecret: 'hush',
    })
  ).body.id;
  const has = async () =>
    (await h.db.one<{ x: boolean }>(`SELECT client_secret_enc IS NOT NULL AS x FROM identity_providers WHERE id = $1`, [
      id,
    ]))!.x;
  expect((await admin.patch(`/api/identity-providers/${id}`, { name: 'Public 2' })).status).toBe(200);
  expect(await has()).toBe(true);
  expect((await admin.patch(`/api/identity-providers/${id}`, { clientSecret: null })).status).toBe(200);
  expect(await has()).toBe(false);
});
