/**
 * Fourth security review: AI agents / machine identity and the policy engine (findings AG-1 … AG-13).
 * Each test asserts the SECURE behaviour; a failure means a regression.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clearOfMinuteEnd, Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import {
  canonicalAgentPath,
  describePolicy,
  entitled,
  evaluate,
  evaluateAgent,
  parseNaturalPolicy,
  POLICY_TEMPLATES,
  type AccessContext,
  type Policy,
} from '../../packages/policy/src/index.ts';

const P = (p: Partial<Policy> & Pick<Policy, 'id' | 'effect' | 'subjects' | 'targets'>): Policy =>
  ({ name: p.id, enabled: true, mode: 'enforce', priority: 100, conditions: {}, obligations: {}, ...p }) as Policy;
type Sens = 'low' | 'medium' | 'high' | 'critical';
const app = (sensitivity: Sens, id = 'app_x', type = 'web') => ({
  id,
  name: id,
  sensitivity,
  published: true,
  connectorHealthy: true,
  type,
});
const agentCtx = (over: Partial<Parameters<typeof evaluateAgent>[1]> = {}) => ({
  agent: { id: 'agt_1', name: 'bot' },
  application: app('medium'),
  action: 'read' as const,
  request: { method: 'GET', path: '/' },
  network: { ip: '203.0.113.9' },
  ...over,
});
const personCtx = (over: Partial<AccessContext> = {}): AccessContext => ({
  user: { id: 'usr_a', email: 'a@x', groups: ['grp_a'], roles: [] },
  authStrength: 'phishing_resistant',
  sessionStartedAt: new Date().toISOString(),
  device: { id: 'd', registered: true, managed: true, posture: 'healthy' },
  network: { ip: '203.0.113.9', country: 'US' },
  riskScore: 0,
  application: app('low'),
  action: 'read',
  ...over,
});
const allowAgent = (over: Partial<Policy> = {}) =>
  P({ id: 'allow', effect: 'allow', subjects: { agents: ['agt_1'] }, targets: { applications: ['app_x'] }, ...over });

let h: Harness;
let fc: FakeConnector;
let admin: Client;
let port = 0;
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = new Client(h.app);
  await admin.login('admin');
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as { port: number }).port;
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

const basic = (id: string, s: string) => `Basic ${Buffer.from(`${id}:${s}`).toString('base64')}`;
const tokenFor = async (cred: { clientId: string; clientSecret: string }, extra = '') =>
  (
    await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: `grant_type=client_credentials${extra}`,
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: basic(cred.clientId, cred.clientSecret),
      },
    })
  ).json();
const call = (alias: string, method: string, url: string, tok: string) =>
  h.app.inject({
    method: method as 'GET',
    url,
    headers: { host: `${alias}.apps.localhost:8080`, 'proxy-authorization': `Bearer ${tok}` },
    payload: ['GET', 'HEAD'].includes(method) ? undefined : '{}',
  });
async function agentWith(name: string, policy: object) {
  const ag = (await admin.post('/api/agents', { name, requireDpop: false })).body;
  const p = await admin.post('/api/policies', {
    name: `${name} policy`,
    effect: 'allow',
    subjects: { agents: [ag.id] },
    ...policy,
  });
  expect(p.status, JSON.stringify(p.body)).toBe(201);
  return {
    id: ag.id as string,
    cred: ag.credential as { clientId: string; clientSecret: string },
    token: (await tokenFor(ag.credential)).access_token as string,
  };
}
async function tunnel(alias: string, tok: string) {
  const { WebSocket } = await import('ws');
  const ws = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=${alias}`, {
    headers: { authorization: `Bearer ${tok}` },
  });
  return new Promise<{ code: number; reason: string }>((r) => {
    ws.once('close', (code, reason) => r({ code, reason: reason.toString() }));
    ws.once('open', () => setTimeout(() => ws.close(1000), 200));
  });
}

describe('review 4: agents and policy engine', () => {
  it('AG-1: agent deny policies with broad targets also reach critical apps', () => {
    const allow = allowAgent({ targets: { applications: ['app_payroll'] } });
    const ctx = agentCtx({ application: app('critical', 'app_payroll') });
    expect(evaluateAgent([allow], ctx).outcome).toBe('ALLOW');
    expect(
      evaluateAgent(
        [allow, P({ id: 'deny-all', effect: 'deny', subjects: { allAgents: true }, targets: { all: true } })],
        ctx,
      ).code,
    ).toBe('EXPLICIT_DENY');
    expect(
      evaluateAgent(
        [
          allow,
          P({
            id: 'deny-crit',
            effect: 'deny',
            subjects: { allAgents: true },
            targets: { sensitivities: ['critical'] },
          }),
        ],
        ctx,
      ).code,
    ).toBe('EXPLICIT_DENY');
    // the allow-side guardrail still holds: broad allows never reach critical apps
    expect(evaluateAgent([allowAgent({ targets: { all: true } })], ctx).code).toBe('SENSITIVITY_GUARDRAIL');
  });

  it('AG-2: read-only grants never open raw TCP (agents and people)', async () => {
    const ro = allowAgent({ targets: { applications: ['app_db'] }, obligations: { readOnly: true } });
    expect(
      evaluateAgent(
        [ro],
        agentCtx({ application: app('high', 'app_db', 'database'), action: 'connect', request: undefined }),
      ).outcome,
    ).toBe('DENY');
    const pro = P({
      id: 'p',
      effect: 'allow',
      subjects: { users: ['usr_a'] },
      targets: { applications: ['app_db'] },
      obligations: { readOnly: true },
    });
    expect(evaluate([pro], personCtx({ application: app('low', 'app_db', 'ssh'), action: 'connect' })).outcome).toBe(
      'DENY',
    );
    // end to end: a read-only agent policy on the TCP echo app is refused at the tunnel
    const a = await agentWith('RO tunnel bot', {
      targets: { applications: ['app_echo'] },
      obligations: { readOnly: true },
    });
    const t = await tunnel('echo', a.token);
    expect(t.code).toBe(4403);
    // Refused for the read-only reason (not some other failure), and recorded as a refusal: no tunnel was opened.
    expect(t.reason).toMatch(/read-only access, which cannot be enforced on a raw TCP connection/);
    expect(
      await h.db.query(`SELECT result FROM audit_events WHERE actor_id = $1 AND action = 'agent.request'`, [a.id]),
    ).toEqual([{ result: 'denied' }]);
  });

  it('AG-3: a read-only user cannot delegate write (and the agent cannot write for them)', async () => {
    const roP = P({
      id: 'ro',
      effect: 'allow',
      subjects: { users: ['usr_a'] },
      targets: { applications: ['app_x'] },
      obligations: { readOnly: true },
    });
    expect(entitled([roP], personCtx().user, app('low'), 'write')).toBe(false);
    expect(entitled([roP], personCtx().user, app('low'), 'read')).toBe(true);
    expect(entitled([roP], personCtx().user, app('low', 'app_x', 'tcp'), 'connect')).toBe(false);
    expect(
      (
        await admin.post('/api/policies', {
          name: 'Dave read-only Grafana',
          effect: 'allow',
          subjects: { users: ['usr_dave'] },
          targets: { applications: ['app_grafana'] },
          obligations: { readOnly: true },
        })
      ).status,
    ).toBe(201);
    const ag = (await admin.post('/api/agents', { name: 'Writer bot', requireDpop: false })).body;
    const dave = new Client(h.app);
    await dave.login('dave');
    const d = await dave.post('/api/portal/delegations', {
      agentId: ag.id,
      applications: ['app_grafana'],
      actions: ['read', 'write'],
    });
    expect(d.status).toBe(403);
    expect(d.body.error.details.notEntitled).toEqual(['Grafana (write)']);
    expect(
      (await dave.post('/api/portal/delegations', { agentId: ag.id, applications: ['app_grafana'], actions: ['read'] }))
        .status,
    ).toBe(201);
  });

  it('AG-4: ";" path parameters ("..;/", matrix params) are refused before they reach the app', async () => {
    for (const p of [
      '/api/public/..;/admin/users',
      '/api/admin;x=1/users',
      '/api;/admin',
      '/api/admin%3B',
      '/api/%252e%252e/admin',
      '/api/%C0%AE%C0%AE/admin',
    ])
      expect(canonicalAgentPath(p), p).toBeNull();
    const a = await agentWith('Semi bot', {
      targets: { applications: ['app_grafana'] },
      conditions: { apiRules: { methods: ['GET'], pathPrefixes: ['/api/public/'] } },
    });
    const served = fc.served.length;
    expect((await call('grafana', 'GET', '/api/public/..;/admin/users', a.token)).statusCode).toBe(400);
    expect(fc.served.length).toBe(served);
    expect((await call('grafana', 'GET', '/api/public/ok', a.token)).statusCode).toBe(200);
  });

  it('AG-5: "#" in an agent path is refused (deny rules cannot be dodged with a fragment)', () => {
    for (const p of ['/api/admin#', '/api/admin#/users', '/api/admin%23']) expect(canonicalAgentPath(p), p).toBeNull();
    const deny = P({
      id: 'd',
      effect: 'deny',
      subjects: { agents: ['agt_1'] },
      targets: { applications: ['app_x'] },
      conditions: { apiRules: { pathPrefixes: ['/api/admin'] } },
    });
    expect(
      evaluateAgent([allowAgent(), deny], agentCtx({ request: { method: 'GET', path: '/api/admin#' } })).outcome,
    ).toBe('DENY');
  });

  it('AG-6: agent deny = "deny unless all requirements are met", and the summary says so', () => {
    const deny = P({
      id: 'corp-only',
      effect: 'deny',
      subjects: { agents: ['agt_1'] },
      targets: { applications: ['app_x'] },
      conditions: { sourceIpRanges: ['10.0.0.0/8'] },
    });
    expect(evaluateAgent([allowAgent(), deny], agentCtx({ network: { ip: '203.0.113.9' } })).outcome).toBe('DENY');
    expect(evaluateAgent([allowAgent(), deny], agentCtx({ network: { ip: '10.1.2.3' } })).outcome).toBe('ALLOW');
    expect(
      describePolicy(deny, { groups: [], apps: [{ id: 'app_x', name: 'X' }], agents: [{ id: 'agt_1', name: 'bot' }] }),
    ).toBe('Deny agent bot → X, unless all requirements are met: from 10.0.0.0/8.');
    // apiRules are the deny's scope: calls outside it are unaffected
    const scoped = P({
      id: 'no-delete',
      effect: 'deny',
      subjects: { agents: ['agt_1'] },
      targets: { applications: ['app_x'] },
      conditions: { apiRules: { methods: ['DELETE'] } },
    });
    expect(
      evaluateAgent([allowAgent(), scoped], agentCtx({ request: { method: 'DELETE', path: '/x' }, action: 'write' }))
        .outcome,
    ).toBe('DENY');
    expect(evaluateAgent([allowAgent(), scoped], agentCtx({ request: { method: 'GET', path: '/x' } })).outcome).toBe(
      'ALLOW',
    );
  });

  it('AG-7: conditions must fit the principal type; empty method lists are refused; templates still save', async () => {
    const people = await admin.post('/api/policies', {
      name: 'Corp net only',
      effect: 'allow',
      subjects: { groups: ['grp_engineering'] },
      targets: { applications: ['app_wiki'] },
      conditions: { sourceIpRanges: ['10.0.0.0/8'] },
    });
    expect(people.status).toBe(400);
    const ag = (await admin.post('/api/agents', { name: 'Misfit bot', requireDpop: false })).body;
    for (const conditions of [
      { allowedCountries: ['DE'] },
      { minAuthStrength: 'phishing_resistant' },
      { device: 'healthy' },
      { maxRiskScore: 10 },
      { apiRules: { methods: [] } },
    ]) {
      expect(
        (
          await admin.post('/api/policies', {
            name: 'misfit',
            effect: 'allow',
            subjects: { agents: [ag.id] },
            targets: { applications: ['app_wiki'] },
            conditions,
          })
        ).status,
        JSON.stringify(conditions),
      ).toBe(400);
    }
    const groups = (await admin.get('/api/groups')).body.items as { id: string }[];
    for (const t of POLICY_TEMPLATES) {
      const r = await admin.post('/api/policies', {
        ...t.draft,
        name: `tpl ${t.id}`,
        enabled: false,
        subjects: { groups: [groups[0]!.id] },
        targets: { applications: ['app_wiki'] },
      });
      expect(r.status, `${t.id} ${JSON.stringify(r.body)}`).toBe(201);
    }
    expect(
      (
        await admin.post('/api/policies', {
          name: 'agent ok',
          enabled: false,
          effect: 'allow',
          subjects: { agents: [ag.id] },
          targets: { applications: ['app_wiki'] },
          conditions: {
            apiRules: { methods: ['GET'] },
            sourceIpRanges: ['10.0.0.0/8'],
            timeWindow: { days: [1, 2, 3, 4, 5], startHour: 8, endHour: 18, timezone: 'UTC' },
            delegatedOnly: true,
          },
          obligations: { requestsPerMinute: 60, logRequests: 'writes' },
        })
      ).status,
    ).toBe(201);
  });

  it('AG-8: entitled() treats neutral-valued denies as unconditional, exactly like evaluate()', () => {
    const allow = P({ id: 'a', effect: 'allow', subjects: { users: ['usr_a'] }, targets: { applications: ['app_x'] } });
    for (const conditions of [
      { device: 'any' },
      { requireManagedDevice: false },
      { blockedCountries: [] },
      { minAuthStrength: 'none' },
    ] as Policy['conditions'][]) {
      const deny = P({
        id: 'block',
        effect: 'deny',
        subjects: { users: ['usr_a'] },
        targets: { applications: ['app_x'] },
        conditions,
      });
      expect(evaluate([allow, deny], personCtx()).code, JSON.stringify(conditions)).toBe('EXPLICIT_DENY');
      expect(entitled([allow, deny], personCtx().user, app('low'), 'read'), JSON.stringify(conditions)).toBe(false);
    }
  });

  it('AG-9: the plain-English parser never inverts or widens what the text says', () => {
    const refs = {
      groups: [
        { id: 'grp_eng', name: 'Engineering' },
        { id: 'grp_all', name: 'All Staff' },
      ],
      apps: [
        { id: 'app_payroll', name: 'Payroll' },
        { id: 'app_gitlab', name: 'GitLab' },
      ],
    };
    const block = parseNaturalPolicy('Block All Staff to access Payroll from KP', refs);
    expect(block.draft!.conditions).toEqual({ blockedCountries: ['KP'] });
    expect(parseNaturalPolicy('Allow Engineering to access GitLab except from KP', refs).draft!.conditions).toEqual({
      blockedCountries: ['KP'],
    });
    expect(parseNaturalPolicy('Allow Engineering to access GitLab from DE', refs).draft!.conditions).toEqual({
      allowedCountries: ['DE'],
    });
    expect(parseNaturalPolicy('Allow Engineering Contractors to access GitLab', refs).ok).toBe(false);
    const weekdays = parseNaturalPolicy('Allow Engineering to access GitLab on weekdays only', refs);
    expect(weekdays.ok).toBe(false);
    expect(weekdays.warnings.join(' ')).toMatch(/weekdays/);
    // documented example still parses cleanly
    const doc = parseNaturalPolicy(
      'Allow Engineering to access GitLab from managed healthy devices with MFA during business hours',
      refs,
    );
    expect(doc.ok).toBe(true);
    expect(doc.warnings).toEqual([]);
  });

  it('AG-10: app owners simulate and preview impact only for their own apps, without risk scores or traces', async () => {
    const carol = new Client(h.app);
    await carol.login('carol');
    expect((await carol.post('/api/policies/simulate', { userId: 'usr_bob', appId: 'app_payroll' })).status).toBe(403);
    const own = await carol.post('/api/policies/simulate', {
      userId: 'usr_erin',
      appId: 'app_wiki',
      deviceId: 'dev_erin_pc',
    });
    expect(own.status).toBe(200);
    expect(own.body.riskScore).toBeUndefined();
    expect(own.body.decision.trace).toBeUndefined();
    const imp = await carol.post('/api/policies/impact', {
      draft: { name: 'x', effect: 'deny', subjects: { everyone: true }, targets: { all: true } },
    });
    expect(imp.status).toBe(200);
    const owned = new Set(
      (await h.db.query<{ id: string }>(`SELECT id FROM applications WHERE owner_user_id = 'usr_carol'`)).map(
        (x) => x.id,
      ),
    );
    expect(imp.body.changes.length).toBeGreaterThan(0);
    for (const c of imp.body.changes as { appId: string }[]) expect(owned.has(c.appId), c.appId).toBe(true);
  });

  it('AG-12: opening an agent tunnel spends the agent request budget', async () => {
    await clearOfMinuteEnd();
    const a = await agentWith('Tunnel budget bot', {
      targets: { applications: ['app_echo'] },
      obligations: { requestsPerMinute: 1 },
    });
    await tunnel('echo', a.token); // spends the one request
    const second = await tunnel('echo', a.token);
    expect(second.code).toBe(4403);
    expect(second.reason).toMatch(/budget/);
  });

  it('AG-13: concurrent credential creation never exceeds two live credentials', async () => {
    const ag = (await admin.post('/api/agents', { name: 'Rotation race bot', requireDpop: false })).body;
    const rs = await Promise.all([1, 2, 3, 4].map(() => admin.post(`/api/agents/${ag.id}/credentials`)));
    expect(rs.filter((r) => r.status === 201).length).toBe(1);
    const n = await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM agent_credentials WHERE agent_id = $1 AND revoked_at IS NULL`,
      [ag.id],
    );
    expect(n!.n).toBe(2);
  });

  it('AG-approve: a request is not approved once the requester no longer owns its apps', async () => {
    const carol = new Client(h.app);
    await carol.login('carol');
    const groups = (await admin.get('/api/groups')).body.items as { id: string }[];
    const r = await carol.post('/api/policies/requests', {
      name: 'Carol wiki request',
      effect: 'allow',
      subjects: { groups: [groups[0]!.id] },
      targets: { applications: ['app_bastion'] },
      conditions: { minAuthStrength: 'mfa' },
    });
    expect(r.status).toBe(201);
    await h.db.query(`UPDATE applications SET owner_user_id = 'usr_admin' WHERE id = 'app_bastion'`);
    try {
      expect((await admin.post(`/api/policies/${r.body.id}/approve`)).status).toBe(409);
      expect((await admin.post(`/api/policies/${r.body.id}/reject`)).status).toBe(200);
    } finally {
      await h.db.query(`UPDATE applications SET owner_user_id = 'usr_carol' WHERE id = 'app_bastion'`);
    }
  });
});
