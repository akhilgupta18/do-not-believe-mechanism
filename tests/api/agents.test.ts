/**
 * Machine / AI-agent identity (enterprise plan, step 4), end to end over the HTTP API:
 * OAuth client credentials → per-API agent policy at the app proxy → identity headers → delegation
 * bounded by the user's entitlement → rate limits → kill switches → automatic suspension.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clearOfMinuteEnd, Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

let h: Harness;
let fc: FakeConnector;
let admin: Client;
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

const basic = (id: string, secret: string) => `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
async function token(cred: { clientId: string; clientSecret: string }, extra = '') {
  const r = await h.app.inject({
    method: 'POST',
    url: '/oauth2/token',
    payload: `grant_type=client_credentials${extra}`,
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basic(cred.clientId, cred.clientSecret),
    },
  });
  return r;
}
/** An agent request to an app origin (Proxy-Authorization keeps the app's own Authorization intact). */
const call = (alias: string, method: string, url: string, tok: string, headers: Record<string, string> = {}) =>
  h.app.inject({
    method: method as 'GET',
    url,
    headers: { host: `${alias}.apps.localhost:8080`, 'proxy-authorization': `Bearer ${tok}`, ...headers },
    payload: method === 'GET' ? undefined : '{}',
  });
async function newAgent(name: string) {
  const r = await admin.post('/api/agents', { name, description: 'test', requireDpop: false });
  expect(r.status).toBe(201);
  return r.body as { id: string; credential: { clientId: string; clientSecret: string } };
}
const policy = (body: object) => admin.post('/api/policies', { effect: 'allow', ...body });

describe('OAuth 2.0 token endpoint', () => {
  it('issues short-lived opaque tokens for valid client credentials only', async () => {
    const ag = await newAgent('Token bot');
    const ok = await token(ag.credential);
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toMatchObject({ token_type: 'Bearer', expires_in: 900 });
    expect(ok.json().access_token).toMatch(/^dnba_/);
    expect(ok.headers['cache-control']).toBe('no-store');
    // Body-based client auth works too; a wrong secret or unknown client does not.
    const body = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: ag.credential.clientId,
        client_secret: ag.credential.clientSecret,
      },
    });
    expect(body.statusCode).toBe(200);
    expect((await token({ ...ag.credential, clientSecret: 'zas_wrong' })).json()).toMatchObject({
      error: 'invalid_client',
    });
    expect((await token({ clientId: 'zag_nope', clientSecret: 'x' })).statusCode).toBe(401);
    expect(
      (
        await h.app.inject({
          method: 'POST',
          url: '/oauth2/token',
          payload: 'grant_type=password',
          headers: {
            'content-type': 'application/x-www-form-urlencoded',
            authorization: basic(ag.credential.clientId, ag.credential.clientSecret),
          },
        })
      ).json().error,
    ).toBe('unsupported_grant_type');
  });
});

describe('agent access through the app proxy', () => {
  let ag: { id: string; credential: { clientId: string; clientSecret: string } };
  let tok = '';
  beforeAll(async () => {
    ag = await newAgent('Dashboard reader');
    tok = (await token(ag.credential)).json().access_token;
  });

  it('nothing is allowed until an agent policy names the agent (people policies never match agents)', async () => {
    const r = await call('grafana', 'GET', '/api/dashboards/1', tok);
    expect(r.statusCode).toBe(403);
    expect(r.json().error.details.reason).toBe('NOT_ENTITLED');
  });

  it('per-API policy: allowed method + path prefix pass with agent identity headers; everything else is refused', async () => {
    const p = await policy({
      name: 'Reader → Grafana dashboards',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_grafana'] },
      conditions: { apiRules: { methods: ['GET'], pathPrefixes: ['/api/dashboards'] } },
      obligations: { requestsPerMinute: 1000 },
    });
    expect(p.status).toBe(201);
    const r = await call('grafana', 'GET', '/api/dashboards/1?x=1', tok, { authorization: 'Bearer app-own-api-key' });
    expect(r.statusCode).toBe(200);
    const hdr = fc.served.at(-1)!.headers!;
    expect(hdr).toMatchObject({
      'x-dnb-principal-type': 'agent',
      'x-dnb-agent-id': ag.id,
      'x-dnb-agent-name': 'Dashboard%20reader',
      'x-dnb-auth-strength': 'agent',
      'x-dnb-user-email': '',
    });
    expect(hdr['x-dnb-signature']).toMatch(/^v1=/);
    expect(hdr.authorization).toBe('Bearer app-own-api-key'); // the app's own credential passes through…
    expect(hdr['proxy-authorization']).toBeUndefined(); // …our token never reaches the app
    expect((await call('grafana', 'POST', '/api/dashboards/1', tok)).json().error.details.reason).toBe(
      'API_NOT_ALLOWED',
    );
    expect((await call('grafana', 'GET', '/api/admin/users', tok)).json().error.details.reason).toBe('API_NOT_ALLOWED');
    expect((await call('grafana', 'GET', '/api/dashboardsX', tok)).json().error.details.reason).toBe('API_NOT_ALLOWED');
    expect((await call('wiki', 'GET', '/', tok)).json().error.details.reason).toBe('NOT_ENTITLED');
    // Every request is in the audit log, attributed to the agent.
    const audit = await admin.get(`/api/agents/${ag.id}`);
    expect(
      audit.body.activity.some(
        (e: { action: string; result: string }) => e.action === 'agent.request' && e.result === 'success',
      ),
    ).toBe(true);
    expect(audit.body.policies[0].description).toMatch(
      /Allow agent Dashboard reader to access Grafana using GET on \/api\/dashboards/,
    );
  });

  it('a token is bound to its tenant and is checked on every request (invalid → 401)', async () => {
    expect((await call('grafana', 'GET', '/api/dashboards/1', 'dnba_forged')).statusCode).toBe(401);
    // A real token, of another organization's agent.
    const other = await newAgent('Of another organization');
    const t = (await token(other.credential)).json().access_token;
    await policy({ name: 'Other', subjects: { agents: [other.id] }, targets: { applications: ['app_grafana'] } });
    expect((await call('grafana', 'GET', '/api/dashboards/1', t)).statusCode).toBe(200);
    await h.db.query(
      `INSERT INTO tenants (id, name, slug) VALUES ('tnt_r19', 'Other', 'r19-other') ON CONFLICT DO NOTHING`,
    );
    for (const x of ['agents', 'agent_credentials', 'agent_tokens'])
      await h.db.query(`UPDATE ${x} SET tenant_id = 'tnt_r19' WHERE ${x === 'agents' ? 'id' : 'agent_id'} = $1`, [
        other.id,
      ]);
    expect((await call('grafana', 'GET', '/api/dashboards/1', t)).statusCode).toBe(401);
  });

  it('per-agent rate limit (policy obligation)', async () => {
    const slow = await newAgent('Slow bot');
    await policy({
      name: 'Slow bot',
      subjects: { agents: [slow.id] },
      targets: { applications: ['app_grafana'] },
      obligations: { requestsPerMinute: 3 },
    });
    const t = (await token(slow.credential)).json().access_token;
    const codes = [];
    await clearOfMinuteEnd();
    for (let i = 0; i < 5; i++) codes.push((await call('grafana', 'GET', '/x', t)).statusCode);
    expect(codes.slice(0, 3)).toEqual([200, 200, 200]);
    expect(codes.at(-1)).toBe(429);
  });

  it('critical apps are never reached through broad agent policies', async () => {
    const broad = await newAgent('Broad bot');
    await policy({ name: 'Broad bot → everything', subjects: { agents: [broad.id] }, targets: { all: true } });
    const t = (await token(broad.credential)).json().access_token;
    expect((await call('grafana', 'GET', '/', t)).statusCode).toBe(200);
    expect((await call('payroll', 'GET', '/', t)).json().error.details.reason).toBe('SENSITIVITY_GUARDRAIL');
  });

  it('policies cannot mix people and agents', async () => {
    const r = await policy({ name: 'mixed', subjects: { agents: [ag.id], everyone: true }, targets: { all: true } });
    expect(r.status).toBe(400);
  });
});

describe('delegation: an agent acting on behalf of a user', () => {
  let ag: { id: string; credential: { clientId: string; clientSecret: string } };
  beforeAll(async () => {
    ag = await newAgent('Code assistant');
    await policy({
      name: 'Assistant → GitLab (delegated only)',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_gitlab'] },
      conditions: { delegatedOnly: true },
    });
  });

  it('requires MFA, and users can only delegate what they are entitled to themselves', async () => {
    const bob = new Client(h.app);
    await bob.login('bob', { mfa: false }); // password-only demo user
    expect(
      (await bob.post('/api/portal/delegations', { agentId: ag.id, applications: ['app_wiki'], actions: ['read'] }))
        .body.error.code,
    ).toBe('REAUTH_REQUIRED');
    const alice = new Client(h.app);
    await alice.login('alice');
    const r = await alice.post('/api/portal/delegations', {
      agentId: ag.id,
      applications: ['app_payroll'],
      actions: ['read'],
    });
    expect(r.status).toBe(403); // Alice (engineering) has no payroll access, so she can't hand it to an agent
    expect(r.body.error.details.notEntitled).toEqual(['Payroll (read)']);
  });

  it('delegated token = agent policy ∩ delegation ∩ user entitlement; the app sees both identities', async () => {
    const own = (await token(ag.credential)).json().access_token;
    expect((await call('gitlab', 'GET', '/repo', own)).json().error.details.reason).toBe('DELEGATION_REQUIRED');

    const alice = new Client(h.app);
    await alice.login('alice');
    const d = await alice.post('/api/portal/delegations', {
      agentId: ag.id,
      applications: ['app_gitlab'],
      actions: ['read'],
      expiresInHours: 2,
      note: 'triage my MRs',
    });
    expect(d.status).toBe(201);
    const del = await token(ag.credential, `&delegation_id=${d.body.id}`);
    expect(del.json()).toMatchObject({ acting_for: 'alice@demo.dnb.local' });
    const t = del.json().access_token;
    expect((await call('gitlab', 'GET', '/repo', t)).statusCode).toBe(200);
    expect(fc.served.at(-1)!.headers).toMatchObject({
      'x-dnb-principal-type': 'agent',
      'x-dnb-agent-id': ag.id,
      'x-dnb-user-email': 'alice@demo.dnb.local',
    });
    expect((await call('gitlab', 'POST', '/repo', t)).json().error.details.reason).toBe('DELEGATION_SCOPE'); // read only
    // RFC 8693 token exchange form works too.
    const tx = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: `grant_type=${encodeURIComponent('urn:ietf:params:oauth:grant-type:token-exchange')}&subject_token=${d.body.id}&subject_token_type=${encodeURIComponent('urn:dnb:params:oauth:token-type:delegation')}`,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: basic(ag.credential.clientId, ag.credential.clientSecret),
      },
    });
    expect(tx.statusCode).toBe(200);

    // Another agent cannot use Alice's delegation.
    const other = await newAgent('Other bot');
    expect((await token(other.credential, `&delegation_id=${d.body.id}`)).json().error).toBe('invalid_grant');

    // Alice revokes: the token dies immediately.
    expect((await alice.del(`/api/portal/delegations/${d.body.id}`)).status).toBe(200);
    expect((await call('gitlab', 'GET', '/repo', t)).statusCode).toBe(401);
    expect((await token(ag.credential, `&delegation_id=${d.body.id}`)).json().error).toBe('invalid_grant');
  });

  it('disabling the delegating user voids the delegation', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    const d = await alice.post('/api/portal/delegations', {
      agentId: ag.id,
      applications: ['app_gitlab'],
      actions: ['read'],
    });
    const t = (await token(ag.credential, `&delegation_id=${d.body.id}`)).json().access_token;
    await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_alice'`);
    try {
      const r = await call('gitlab', 'GET', '/repo', t);
      expect(r.statusCode).toBe(403);
      expect(r.json().error.details.reason).toBe('DELEGATOR_INACTIVE');
    } finally {
      await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_alice'`);
    }
  });
});

describe('kill switches and safeguards', () => {
  it('disabling an agent revokes its tokens and blocks new ones immediately; re-enabling restores it', async () => {
    const ag = await newAgent('Disable me');
    await policy({ name: 'Disable me', subjects: { agents: [ag.id] }, targets: { applications: ['app_grafana'] } });
    const t = (await token(ag.credential)).json().access_token;
    expect((await call('grafana', 'GET', '/', t)).statusCode).toBe(200);
    expect((await admin.patch(`/api/agents/${ag.id}`, { status: 'disabled', reason: 'investigation' })).status).toBe(
      200,
    );
    expect((await call('grafana', 'GET', '/', t)).statusCode).toBe(401);
    expect((await token(ag.credential)).json().error).toBe('unauthorized_client');
    await admin.patch(`/api/agents/${ag.id}`, { status: 'active' });
    expect((await call('grafana', 'GET', '/', (await token(ag.credential)).json().access_token)).statusCode).toBe(200);
  });

  it('credential rotation: max two live credentials; revoking one kills its tokens', async () => {
    const ag = await newAgent('Rotate me');
    await policy({ name: 'Rotate me', subjects: { agents: [ag.id] }, targets: { applications: ['app_grafana'] } });
    const second = await admin.post(`/api/agents/${ag.id}/credentials`);
    expect(second.status).toBe(201);
    expect((await admin.post(`/api/agents/${ag.id}/credentials`)).status).toBe(409);
    const oldTok = (await token(ag.credential)).json().access_token;
    const detail = await admin.get(`/api/agents/${ag.id}`);
    const oldCred = detail.body.credentials.find((c: { client_id: string }) => c.client_id === ag.credential.clientId);
    expect((await admin.del(`/api/agents/${ag.id}/credentials/${oldCred.id}`)).status).toBe(200);
    expect((await call('grafana', 'GET', '/', oldTok)).statusCode).toBe(401);
    expect((await call('grafana', 'GET', '/', (await token(second.body)).json().access_token)).statusCode).toBe(200);
  });

  it('organization-wide kill switch stops every agent at once', async () => {
    const ag = await newAgent('Kill switch victim');
    await policy({ name: 'KS', subjects: { agents: [ag.id] }, targets: { applications: ['app_grafana'] } });
    const t = (await token(ag.credential)).json().access_token;
    const on = await admin.post('/api/agents/kill-switch', { suspended: true, reason: 'incident 42' });
    expect(on.body.tokensRevoked).toBeGreaterThan(0);
    expect((await call('grafana', 'GET', '/', t)).statusCode).toBe(401);
    expect((await token(ag.credential)).json().error).toBe('unauthorized_client');
    expect((await admin.get('/api/agents')).body.killSwitch).toEqual({ suspended: true, reason: 'incident 42' });
    await admin.post('/api/agents/kill-switch', { suspended: false });
    expect((await call('grafana', 'GET', '/', (await token(ag.credential)).json().access_token)).statusCode).toBe(200);
  });

  it('an agent probing for access is suspended automatically, with a high-severity risk signal', async () => {
    const ag = await newAgent('Prompt-injected bot');
    await policy({
      name: 'PI bot',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_grafana'] },
      conditions: { apiRules: { pathPrefixes: ['/api/public'] } },
    });
    const t = (await token(ag.credential)).json().access_token;
    let last;
    for (let i = 0; i < 20; i++) last = await call('grafana', 'GET', `/api/secrets/${i}`, t);
    expect(last!.json().error.details).toMatchObject({ reason: 'API_NOT_ALLOWED', agentSuspended: true });
    expect((await admin.get(`/api/agents/${ag.id}`)).body).toMatchObject({ status: 'disabled' });
    expect((await call('grafana', 'GET', '/api/public/x', t)).statusCode).toBe(401);
    const risk = await h.db.one<{ severity: string }>(
      `SELECT severity FROM risk_signals WHERE kind = 'agent_anomaly' AND description LIKE '%Prompt-injected bot%'`,
    );
    expect(risk?.severity).toBe('high');
  });
});
