/** Protections that no other test noticed when they were taken out one by one (review of 2026-12-24). */
import { afterAll, beforeAll, expect, it } from 'vitest';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { Client, codeForAgent, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { DeviceAgent } from '../../apps/agent/src/agent.ts';
import { tempDir } from '../helpers/tmp.ts';
let h: Harness;
let fc: FakeConnector;
let admin: Client;
let url = '';
const as = async (w: string) => {
  const c = new Client(h.app);
  await c.login(w);
  return c;
};
const alice = async () => {
  const c = await as('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  return c;
};
beforeAll(async () => {
  h = await createHarness({ reverifySeconds: 30, rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6 });
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = await as('admin');
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  url = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
const toFinish = async (c: Client) => {
  const a = await c.post('/api/portal/apps/app_grafana/access');
  const u = new URL(a.body.launch.url);
  const s = new URL(String((await c.appReq('grafana', 'GET', u.pathname + u.search)).headers.location));
  const f = new URL(String((await c.get(s.pathname + s.search)).headers.location));
  return f.pathname + f.search;
};
it('a finish code with the launch cookie of ANOTHER launch gives no app session', async () => {
  const fin = await toFinish(await alice());
  const other = await as('bob');
  const o = new Client(h.app);
  o.cookies.set('dnb_launch', 'dnbn_of-another-launch');
  void other;
  await o.appReq('grafana', 'GET', fin);
  expect(o.cookies.has('dnb_app')).toBe(false);
});
it('a policy switched off counts at once although the decision is cached for 30 s', async () => {
  const c = await alice();
  expect((await c.openApp('app_grafana')).page?.status).toBe(200);
  expect((await c.appReq('grafana', 'GET', '/')).status).toBe(200);
  await h.db.query(`UPDATE policies SET enabled = false WHERE id = 'pol_eng_code'`);
  try {
    expect((await c.appReq('grafana', 'GET', '/')).status).toBe(403);
  } finally {
    await h.db.query(`UPDATE policies SET enabled = true WHERE id = 'pol_eng_code'`);
  }
});
it('an app session ends with the sign-in it belongs to, whatever ended that', async () => {
  const c = await alice();
  expect((await c.openApp('app_grafana')).page?.status).toBe(200);
  await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_alice'`); // only the sign-in: the app session itself is not touched
  expect((await c.appReq('grafana', 'GET', '/')).status).toBe(302);
});
it('a claim link ends after 30 minutes', async () => {
  const c = await as('alice');
  const a = new DeviceAgent({
    stateDir: tempDir('p-'),
    log: () => undefined,
    collect: async () => ({
      osType: 'macos',
      osVersion: '26.1',
      diskEncrypted: true,
      edrRunning: true,
      firewallEnabled: true,
      hostname: 'm',
      evidence: {},
    }),
  });
  const r = await a.enroll(url, await codeForAgent(a, url, c), 'L');
  await h.db.query(`UPDATE device_enrollments SET used_at = now() - interval '31 minutes' WHERE device_id = $1`, [
    r.deviceId,
  ]);
  expect((await c.post('/api/portal/devices/claim', { token: r.claimUrl!.split('#')[1] })).status).toBe(404);
});
it('the address of an unpublished app that a policy covers is locked for its owner', async () => {
  const carol = await as('carol');
  const id = (
    await carol.post('/api/apps', {
      name: 'Cov',
      appType: 'web',
      internalHost: 'a.corp.internal',
      publicAlias: 'cov',
      connectorGroupId: 'cg_hq',
    })
  ).body.id;
  expect(
    (
      await admin.post('/api/policies', {
        name: 'Cov',
        effect: 'allow',
        subjects: { users: ['usr_bob'] },
        targets: { applications: [id] },
      })
    ).status,
  ).toBe(201);
  expect((await carol.patch(`/api/apps/${id}`, { internalHost: 'payroll.corp.internal' })).status).toBe(403);
});
it("an owner cannot withdraw another owner's request", async () => {
  const carol = await as('carol');
  const p = await carol.post('/api/policies/requests', {
    name: 'C',
    effect: 'allow',
    subjects: { users: ['usr_erin'] },
    targets: { applications: ['app_grafana'] },
  });
  expect(p.status).toBe(201);
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key) SELECT tenant_id, id, 'app_owner' FROM users WHERE id = 'usr_erin' ON CONFLICT DO NOTHING`,
  );
  expect((await (await as('erin')).del(`/api/policies/${p.body.id}`)).status).toBe(403);
});
it('the code of an emergency account works once', async () => {
  const c = (await admin.post('/api/emergency-access', { label: 'P' })).body;
  const code = totp(c.totpSecret);
  const go = async () => {
    const k = new Client(h.app);
    await k.get('/api/auth/session');
    return (
      await k.post('/api/auth/emergency', {
        organization: c.organization,
        account: c.account,
        password: c.password,
        code,
      })
    ).status;
  };
  expect([await go(), await go()]).toEqual([200, 401]);
});
it('only the administrator who started a check cancels it', async () => {
  const c = await admin.post('/api/users/usr_bob/identity-checks', {
    purpose: 'mfa_reset',
    method: 'second_admin',
    justification: 'ID card checked in person',
  });
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key) SELECT tenant_id, id, 'security_admin' FROM users WHERE id = 'usr_dave' ON CONFLICT DO NOTHING`,
  );
  expect((await (await as('dave')).post(`/api/identity-checks/${c.body.id}/cancel`)).status).toBe(403);
});
it('an ended delegation gives no token', async () => {
  const ag = (await admin.post('/api/agents', { name: 'P', requireDpop: false })).body;
  const d = await (
    await as('alice')
  ).post('/api/portal/delegations', { agentId: ag.id, applications: ['app_grafana'], actions: ['read'] });
  expect(d.status).toBe(201);
  await h.db.query(`UPDATE agent_delegations SET expires_at = now() - interval '1 minute' WHERE id = $1`, [d.body.id]);
  const r = await h.app.inject({
    method: 'POST',
    url: '/oauth2/token',
    payload: {
      grant_type: 'client_credentials',
      client_id: ag.credential.clientId,
      client_secret: ag.credential.clientSecret,
      delegation_id: d.body.id,
    },
  });
  expect(r.json().error).toBe('invalid_grant');
});
it('a session made for a suspended organization is not accepted', async () => {
  await h.db.query(`INSERT INTO tenants (id, name, slug, status) VALUES ('tnt_p', 'P', 'p-org', 'suspended')`);
  await h.db.query(
    `INSERT INTO users (id, tenant_id, email, display_name, status) VALUES ('usr_p', 'tnt_p', 'p@p.test', 'P', 'active')`,
  );
  await h.db.query(
    `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, expires_at) VALUES ('ses_p', 'tnt_p', 'usr_p', encode(sha256('tok-p'::bytea), 'hex'), 'mfa', now() + interval '1 hour')`,
  );
  expect(
    (await h.app.inject({ method: 'GET', url: '/api/auth/session', cookies: { dnb_session: 'tok-p' } })).json().user,
  ).toBeNull();
});
it('a running agent request ends when its token does', async () => {
  const s = await createHarness({ reverifySeconds: 1 });
  try {
    const k = new FakeConnector(s.app);
    await k.register(s.enrollmentToken);
    await k.heartbeat();
    await s.app.listen({ port: 0, host: '127.0.0.1' });
    const port = (s.app.server.address() as { port: number }).port;
    const a = new Client(s.app);
    await a.login('admin');
    const ag = (await a.post('/api/agents', { name: 'R', requireDpop: false })).body;
    await a.post('/api/policies', {
      name: 'R',
      effect: 'allow',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_grafana'] },
    });
    const tok = (
      await s.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        payload: {
          grant_type: 'client_credentials',
          client_id: ag.credential.clientId,
          client_secret: ag.credential.clientSecret,
        },
      })
    ).json().access_token;
    const { request } = await import('node:http');
    let ended = '';
    const q = request(
      {
        host: '127.0.0.1',
        port,
        path: '/x',
        headers: { host: `grafana.apps.localhost:${port}`, authorization: `Bearer ${tok}` },
      },
      (r) => {
        ended = `answer ${r.statusCode}`;
        r.resume();
      },
    );
    q.on('error', () => {
      ended ||= 'cut';
    });
    q.end();
    await new Promise((r) => setTimeout(r, 500));
    await s.db.query(`UPDATE agent_tokens SET expires_at = now() - interval '1 second'`);
    await expect.poll(() => ended, { timeout: 6000 }).toBe('cut');
  } finally {
    await s.close();
  }
}, 40_000);
it('a security admin cannot say that a provider requires a second factor', async () => {
  const t = (await h.db.one<{ t: string }>(`SELECT tenant_id AS t FROM users WHERE id = 'usr_dave'`))!.t;
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_l11', $1, 'X', 'oidc', true, 'https://idp.example', 'c')`,
    [t],
  );
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1, 'usr_dave', 'security_admin') ON CONFLICT DO NOTHING`,
    [t],
  );
  expect((await (await as('dave')).patch('/api/identity-providers/idp_l11', { trustMfa: true })).status).toBe(403);
});
it('an internal call signed two minutes ago is refused', async () => {
  const { signInternal } = await import('../../apps/api/src/services/cluster.ts');
  const p = '/internal/v1/dispatch';
  const body = JSON.stringify({ groupId: 'none', job: {}, timeoutMs: 1 });
  const c = h.app.deps.cluster;
  const go = async (age: number) =>
    (
      await h.app.inject({
        method: 'POST',
        url: p,
        payload: body,
        headers: {
          'content-type': 'application/json',
          ...signInternal(c.key, 'POST', p, body, Math.floor(Date.now() / 1000) - age, undefined, c.internalUrl),
        },
      })
    ).statusCode;
  expect(await go(0)).not.toBe(401);
  expect(await go(150)).toBe(401);
});
