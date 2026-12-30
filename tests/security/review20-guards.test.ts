/**
 * Protections that no test noticed when they were taken out (review of 2026-12-23): each of these fails without its guard.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { DEFAULT_GUARDRAILS, mergeConditions, parseRpc } from '../../packages/policy/src/index.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let fc: FakeConnector;
let admin: Client;
const as = async (n: string) => {
  const c = new Client(h.app);
  await c.login(n);
  return c;
};
const code = (r: { status: number; body: { error?: { code?: string } } }) => r.body.error?.code ?? r.status;
const role = (id: string, key: string) =>
  h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'test') ON CONFLICT DO NOTHING`,
    [T, id, key],
  );
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = await as('admin');
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

it('the simulated security key exists only in the demo, and never for a password alone', async () => {
  const bob = new Client(h.app);
  await bob.login('bob', { mfa: false });
  expect(code(await bob.post('/api/auth/step-up', { method: 'security_key' }))).toBe('MFA_REQUIRED');
  const alice = await as('alice');
  h.config.demoMode = false;
  try {
    expect((await alice.post('/api/auth/step-up', { method: 'security_key' })).status).toBe(403);
    expect((await alice.get('/api/auth/session')).body.user.authStrength).toBe('mfa');
  } finally {
    h.config.demoMode = true;
  }
});

describe('taking access away', () => {
  it('a person removed from a group loses its apps with the next request', async () => {
    const g = (await admin.post('/api/groups', { name: 'Temps' })).body.id as string;
    expect((await admin.put(`/api/groups/${g}/members`, { userIds: ['usr_erin'] })).status).toBe(200);
    expect(
      (
        await admin.post('/api/policies', {
          name: 'Temps',
          effect: 'allow',
          subjects: { groups: [g] },
          targets: { applications: ['app_grafana'] },
          conditions: {},
        })
      ).status,
    ).toBe(201);
    const erin = await as('erin');
    const sees = async () => JSON.stringify((await erin.get('/api/portal/apps')).body).includes('app_grafana');
    expect(await sees()).toBe(true);
    expect((await admin.del(`/api/groups/${g}/members/usr_erin`)).status).toBe(200);
    expect(await sees()).toBe(false);
    expect(
      await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'group.member_removed' AND target_id = $1`, [g]),
    ).toHaveLength(1);
  });
  it("a deleted connector group ends its connectors, and one in use can't be deleted", async () => {
    expect((await admin.del('/api/connector-groups/cg_hq')).status).toBe(409);
    const g = (await admin.post('/api/connector-groups', { name: 'Spare' })).body.id as string;
    const token = (await admin.post(`/api/connector-groups/${g}/enrollment-token`, { replicas: 1 })).body
      .token as string;
    const k = new FakeConnector(h.app);
    await k.register(token);
    const secret = (k as unknown as { secret: string }).secret;
    const beat = async () =>
      (
        await h.app.inject({
          method: 'POST',
          url: '/connector/v1/heartbeat',
          payload: { version: '0.1.0' },
          headers: { authorization: `Bearer ${secret}` },
        })
      ).statusCode;
    expect(await beat()).toBe(200);
    expect((await admin.del(`/api/connector-groups/${g}`)).status).toBe(200);
    expect(await beat()).toBe(401);
  });
  it('a removed email domain no longer leads to the organization', async () => {
    await h.db.query(
      `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at, verified_by) VALUES ($1, 'left.example', 't', now(), 'usr_admin')`,
      [T],
    );
    expect((await admin.del('/api/settings/domains/left.example')).status).toBe(200);
    expect(await h.db.query(`SELECT 1 FROM tenant_domains WHERE domain = 'left.example'`)).toEqual([]);
  });
  it('a deleted AI agent gets nothing with its secret or its token, and the deletion is recorded', async () => {
    const a = (await admin.post('/api/agents', { name: 'Gone', requireDpop: false })).body as {
      id: string;
      credential: { clientId: string; clientSecret: string };
    };
    const token = () =>
      h.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        payload: {
          grant_type: 'client_credentials',
          client_id: a.credential.clientId,
          client_secret: a.credential.clientSecret,
        },
      });
    const t = (await token()).json().access_token as string;
    expect(t).toBeTruthy();
    expect((await admin.del(`/api/agents/${a.id}`)).status).toBe(200);
    expect((await token()).statusCode).toBe(401);
    expect(
      (
        await h.app.inject({
          method: 'GET',
          url: '/',
          headers: { host: 'grafana.apps.localhost:8080', 'proxy-authorization': `Bearer ${t}` },
        })
      ).statusCode,
    ).toBe(401);
    expect(
      await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'agent.deleted' AND target_id = $1`, [a.id]),
    ).toHaveLength(1);
  });
});

it('a user administrator can do nothing to a super admin, nor make one', async () => {
  await role('usr_dave', 'security_admin');
  const dave = await as('dave');
  const u = '/api/users/usr_admin';
  const tries: [string, string, object?][] = [
    [
      'POST',
      '/api/users/invite',
      { email: 'new@demo.dnb.local', displayName: 'X', roles: ['super_admin'], sendEmail: false },
    ],
    ['POST', `${u}/resend-invite`, { sendEmail: false }],
    ['PATCH', u, { status: 'disabled' }],
    ['DELETE', u],
    ['PUT', `${u}/roles`, { roles: [] }],
    ['DELETE', `${u}/sso-link`],
    ['POST', `${u}/mfa-setup-link`, { identityCheckId: 'x' }],
    ['POST', `${u}/reset-mfa`, { identityCheckId: 'x' }],
    ['POST', `${u}/password-reset-link`, { identityCheckId: 'x' }],
    ['POST', `${u}/revoke-sessions`],
    ['POST', `${u}/identity-checks`, { purpose: 'mfa_reset', method: 'email' }],
    ['DELETE', `${u}/passkeys/pk_x`],
  ];
  for (const [m, path, body] of tries) {
    const r = await dave.req(m, path, body);
    expect([r.status, r.body.error?.message], `${m} ${path}`).toEqual([
      403,
      expect.stringMatching(/[Oo]nly super admins/),
    ]);
  }
  await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_dave' AND role_key = 'security_admin'`);
});

it("an app owner can do nothing to another owner's app or its requests", async () => {
  await role('usr_bob', 'app_owner');
  const bob = await as('bob');
  const app = (await h.db.one<{ id: string }>(
    `SELECT id FROM applications WHERE owner_user_id = 'usr_carol' AND status = 'published' ORDER BY id LIMIT 1`,
  ))!.id;
  const a = `/api/apps/${app}`;
  const refused = async (m: string, path: string, body?: object) =>
    expect([403, 404], `${m} ${path}`).toContain((await bob.req(m, path, body)).status);
  await refused('POST', '/api/apps', {
    name: 'X',
    appType: 'web',
    internalHost: 'x.corp',
    internalPort: 443,
    publicAlias: 'for-carol',
    ownerUserId: 'usr_carol',
  });
  await refused('PATCH', a, { description: 'mine' });
  await refused('PATCH', a, { ownerUserId: 'usr_bob' });
  for (const x of ['test-connectivity', 'publish', 'rotate-secret', 'decommission'])
    await refused('POST', `${a}/${x}`, x === 'decommission' ? { confirmName: 'x' } : {});
  await refused('GET', a);
  await refused('GET', `${a}/access`);
  await refused('POST', '/api/policies/requests', {
    name: 'all',
    effect: 'allow',
    subjects: { everyone: true },
    targets: { all: true },
    conditions: {},
  });
  await refused('POST', '/api/policies/requests', {
    name: 'hers',
    effect: 'allow',
    subjects: { everyone: true },
    targets: { applications: [app] },
    conditions: {},
  });
  for (const [id, status] of [
    ['arq_p', 'pending'],
    ['arq_a', 'approved'],
  ])
    await h.db.query(
      `INSERT INTO access_requests (id, tenant_id, user_id, application_id, reason, minutes, status, expires_at) VALUES ($1,$2,'usr_erin',$3,'please',240,$4, now() + interval '4 hours')`,
      [id, T, app, status],
    );
  await refused('POST', '/api/access-requests/arq_p/approve', {});
  await refused('POST', '/api/access-requests/arq_p/deny', {});
  await refused('POST', '/api/access-requests/arq_a/end');
  expect(
    (
      await h.db.query<{ status: string }>(
        `SELECT status FROM access_requests WHERE id IN ('arq_p', 'arq_a') ORDER BY id`,
      )
    ).map((x) => x.status),
  ).toEqual(['approved', 'pending']);
  await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_bob' AND role_key = 'app_owner'`);
});

describe('hours-old and emergency sessions', () => {
  const idp = { name: 'New', kind: 'oidc', issuerUrl: 'https://idp.example', clientId: 'x', clientSecret: 'y' };
  const sink = { name: 's', url: 'https://siem.example/x', format: 'json' };
  const channel = { kind: 'slack', name: 'x', url: 'https://hooks.slack.com/services/x' };
  /** [method, address, body, refused for a stale session, refused in an emergency] */
  const LIST: [string, string, object | undefined, boolean, boolean][] = [
    ['POST', '/api/identity-providers', idp, true, true],
    ['PATCH', '/api/identity-providers/idp_g', { trustEmailForLinking: true }, true, true],
    ['DELETE', '/api/identity-providers/idp_g', undefined, true, true],
    ['POST', '/api/audit/sinks', sink, true, true],
    ['PATCH', '/api/audit/sinks/sink_g', { enabled: false }, true, true],
    ['DELETE', '/api/audit/sinks/sink_g', undefined, true, true],
    ['POST', '/api/settings/alert-channels', channel, true, true],
    ['PATCH', '/api/settings/alert-channels/alc_g', { enabled: false }, true, true],
    ['DELETE', '/api/settings/alert-channels/alc_g', undefined, true, true],
    ['PUT', '/api/apps/app_grafana/emergency/eligible', { eligible: true }, true, true],
    ['POST', '/api/scim-tokens', { name: 'x' }, true, true],
    ['POST', '/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 }, true, true],
    ['POST', '/api/auth/passkeys/register/options', undefined, true, true],
    ['DELETE', '/api/auth/passkeys/pk_x', undefined, true, true],
    ['DELETE', '/api/auth/mfa', undefined, true, true],
    ['DELETE', '/api/users/usr_bob/passkeys/pk_x', undefined, true, true],
    ['POST', '/api/auth/password', { currentPassword: 'x', newPassword: 'Four-quiet-Lamps-27' }, true, true],
    ['POST', '/api/auth/step-up', { method: 'security_key' }, false, true],
    ['POST', '/api/portal/apps/app_grafana/requests', { reason: 'for the migration', minutes: 60 }, false, true],
    ['PATCH', '/api/agents/agt_g', { status: 'active' }, false, true],
  ];
  beforeAll(async () => {
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled) VALUES ('idp_g', $1, 'G', 'oidc', true)`,
      [T],
    );
    await h.db.query(
      `INSERT INTO audit_sinks (id, tenant_id, name, url, format, signing_secret_enc) VALUES ('sink_g', $1, 'G', 'https://siem.example', 'json', 'x')`,
      [T],
    );
    await h.db.query(
      `INSERT INTO alert_channels (id, tenant_id, kind, name, categories, webhook_url_enc) VALUES ('alc_g', $1, 'slack', 'G', '{monitoring}', 'x')`,
      [T],
    );
    await h.db.query(`INSERT INTO agents (id, tenant_id, name, status) VALUES ('agt_g', $1, 'G', 'disabled')`, [T]);
  });
  it('a stolen, hours-old session changes none of this', async () => {
    const old = await as('admin');
    await h.db.query(`UPDATE user_sessions SET created_at = now() - interval '5 hours' WHERE user_id = 'usr_admin'`);
    const got = [];
    for (const [m, path, body, stale] of LIST)
      if (stale) got.push(`${m} ${path}: ${code(await old.req(m, path, body))}`);
    expect(got).toEqual(LIST.filter((x) => x[3]).map(([m, path]) => `${m} ${path}: REAUTH_REQUIRED`));
    admin = await as('admin');
  });
  it('an emergency session changes none of this', async () => {
    const c = (await admin.post('/api/emergency-access', {})).body;
    const e = new Client(h.app);
    await e.get('/api/auth/session');
    expect(
      (
        await e.post('/api/auth/emergency', {
          organization: c.organization,
          account: c.account,
          password: c.password,
          code: totp(c.totpSecret),
        })
      ).status,
    ).toBe(200);
    for (const [m, path, body, , emergency] of LIST)
      if (emergency) {
        const r = await e.req(m, path, body);
        expect([r.status, r.body.error?.message], `${m} ${path}`).toEqual([
          403,
          expect.stringMatching(/mergency|normal sign-in/),
        ]);
      }
    await admin.post(`/api/emergency-access/${c.id}/reseal`);
  });
});

describe('the database', () => {
  it('every policy lets a request see and write its own organization only', async () => {
    const own = (c: string) => `( SELECT dnb_system() AS dnb_system) OR (${c} = ( SELECT dnb_tenant() AS dnb_tenant))`;
    const flat = (s: string) => s?.replace(/\s+/g, ' ').replace(/^\((.*)\)$/, '$1');
    const rows = await h.db.query<{
      tablename: string;
      cmd: string;
      qual: string;
      with_check: string;
      permissive: string;
    }>(`SELECT tablename, cmd, qual, with_check, permissive FROM pg_policies WHERE schemaname = 'public'`);
    const special: Record<string, string> = {
      tenants: own('id'),
      webauthn_challenges:
        '( SELECT dnb_system() AS dnb_system) OR (user_id IS NULL) OR (EXISTS ( SELECT 1 FROM users u WHERE (u.id = webauthn_challenges.user_id)))',
    };
    const system = new Set(['( SELECT dnb_system() AS dnb_system)', ' SELECT dnb_system() AS dnb_system']);
    expect(rows.length).toBeGreaterThan(45);
    const withTenant = new Set(
      (
        await h.db.ownerTx((t) =>
          t.query<{ t: string }>(
            `SELECT table_name AS t FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'tenant_id'`,
          ),
        )
      ).map((x) => x.t),
    );
    for (const r of rows) {
      const [q, w] = [flat(r.qual), flat(r.with_check)];
      expect(w, r.tablename).toBe(q);
      if (withTenant.has(r.tablename) && !system.has(q)) expect(q, r.tablename).toBe(own('tenant_id'));
      else if (!system.has(q)) expect(q, r.tablename).toBe(special[r.tablename]);
    }
    expect(new Set(rows.map((r) => r.tablename)).size).toBe(rows.length); // two policies on one table would add up
  });
  it('whatever decides access empties the cache of its organization at once', async () => {
    const cache = authCache(h.db);
    let loads = 0;
    const get = () =>
      cache.get(
        'guards',
        async () => {
          loads++;
          return 1;
        },
        () => T,
      );
    const changes = [
      `DELETE FROM group_memberships WHERE user_id = 'usr_erin'`,
      `INSERT INTO group_memberships (tenant_id, group_id, user_id) SELECT tenant_id, id, 'usr_erin' FROM groups WHERE tenant_id = '${T}' AND deleted_at IS NULL LIMIT 1`,
      `UPDATE policy_bindings SET target_value = target_value WHERE tenant_id = '${T}'`,
      `UPDATE devices SET health = '{"restart":{"needed":true}}' WHERE id = 'dev_alice_mbp'`,
      `UPDATE applications SET status = 'draft' WHERE id = 'app_wiki'`,
      `UPDATE applications SET status = 'published' WHERE id = 'app_wiki'`,
      `UPDATE applications SET sensitivity = 'high' WHERE id = 'app_wiki'`,
      `UPDATE policies SET enabled = enabled WHERE tenant_id = '${T}'`,
      `UPDATE users SET status = 'active' WHERE id = 'usr_erin'`,
      `UPDATE devices SET managed = NOT managed WHERE id = 'dev_alice_mbp'`,
    ];
    for (const sql of changes) {
      await get();
      await get();
      const n = loads;
      await h.db.query(sql);
      await expect
        .poll(
          async () => {
            await get();
            return loads;
          },
          { message: sql, timeout: 1000 },
        )
        .toBeGreaterThan(n);
    }
  });
});

it('a provider that is switched off starts no sign-in, and only administrators run a test login', async () => {
  for (const [id, kind] of [
    ['idp_o', 'oidc'],
    ['idp_s', 'saml'],
  ])
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, saml_sso_url, saml_idp_cert) VALUES ($1,$2,$1,$3,false,'https://idp.example','x','https://idp.example/sso','x')`,
      [id, T, kind],
    );
  const alice = await as('alice');
  const nobody = new Client(h.app);
  for (const p of ['/api/auth/oidc/idp_o', '/api/auth/saml/idp_s']) {
    expect((await nobody.get(`${p}/start`)).status, p).toBe(404);
    for (const c of [nobody, alice]) expect((await c.get(`${p}/start?test=1`)).status, p).toBe(403);
  }
});

describe('smaller ones', () => {
  it('the guardrail for critical apps asks for a managed device, whatever the rule says', () => {
    const guard = DEFAULT_GUARDRAILS.critical!;
    expect(guard.requireManagedDevice).toBe(true);
    expect(mergeConditions({}, guard).requireManagedDevice).toBe(true);
    expect(mergeConditions({ requireManagedDevice: false }, guard).requireManagedDevice).toBe(true);
  });
  it('JSON-RPC names in another spelling are refused: a lenient server would read them as the real ones', () => {
    for (const m of [
      '{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call"}',
      '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","Name":"b"}}',
    ])
      expect(parseRpc(m), m).toMatchObject({ error: expect.stringContaining('is not a JSON-RPC name') });
  });
});
