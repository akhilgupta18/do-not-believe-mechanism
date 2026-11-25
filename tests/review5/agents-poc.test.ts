/**
 * Fifth review — agents / policy engine. NEW findings after the review-4 fixes.
 * Each test DEMONSTRATES a weakness (it passes while the bug exists).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { entitled, evaluate, evaluateAgent, parseNaturalPolicy, type AccessContext, type Policy } from '../../packages/policy/src/index.ts';

const P = (p: Partial<Policy> & Pick<Policy, 'id' | 'effect' | 'subjects' | 'targets'>): Policy =>
  ({ name: p.id, enabled: true, mode: 'enforce', priority: 100, conditions: {}, obligations: {}, ...p }) as Policy;
type Sens = 'low' | 'medium' | 'high' | 'critical';
const app = (sensitivity: Sens, id = 'app_x', type = 'web') => ({ id, name: id, sensitivity, published: true, connectorHealthy: true, type });
const personCtx = (over: Partial<AccessContext> = {}): AccessContext => ({
  user: { id: 'usr_a', email: 'a@x', groups: ['grp_a'], roles: [] }, authStrength: 'phishing_resistant', sessionStartedAt: new Date().toISOString(),
  device: { id: 'd', registered: true, managed: true, posture: 'healthy' }, network: { ip: '203.0.113.9', country: 'US' }, riskScore: 0,
  application: app('low'), action: 'read', ...over,
});
const agentCtx = (over: Partial<Parameters<typeof evaluateAgent>[1]> = {}) =>
  ({ agent: { id: 'agt_1', name: 'bot' }, application: app('medium'), action: 'read' as const, request: { method: 'GET', path: '/' }, network: { ip: '203.0.113.9' }, ...over });

describe('AG5-1: the FIRST satisfied allow (by priority) decides obligations, so a narrower grant cancels a full one', () => {
  it('person with a full SRE grant AND a read-only "auditors" grant at a lower priority number loses TCP and write access', () => {
    const full = P({ id: 'sre-full', effect: 'allow', priority: 100, subjects: { groups: ['grp_a'] }, targets: { applications: ['app_db'] } });
    const ro = P({ id: 'everyone-ro', effect: 'allow', priority: 50, subjects: { everyone: true }, targets: { all: true }, obligations: { readOnly: true } });
    expect(evaluate([full], personCtx({ application: app('low', 'app_db', 'database'), action: 'connect' })).outcome).toBe('ALLOW');
    expect(evaluate([full, ro], personCtx({ application: app('low', 'app_db', 'database'), action: 'connect' })).outcome).toBe('DENY');
    expect(evaluate([full, ro], personCtx({ application: app('low', 'app_db'), action: 'write' })).outcome).toBe('DENY');
  });
  it('same for agents', () => {
    const full = P({ id: 'full', effect: 'allow', priority: 100, subjects: { agents: ['agt_1'] }, targets: { applications: ['app_x'] } });
    const ro = P({ id: 'ro', effect: 'allow', priority: 10, subjects: { allAgents: true }, targets: { all: true }, obligations: { readOnly: true } });
    expect(evaluateAgent([full, ro], agentCtx({ action: 'write', request: { method: 'POST', path: '/x' } })).outcome).toBe('DENY');
  });
});

describe('AG5-2: entitled() for writes excludes any policy carrying allowUnmanagedViaIsolation', () => {
  it('a user with FULL write access from her managed healthy device cannot delegate write', () => {
    const wiki = P({ id: 'wiki', effect: 'allow', subjects: { groups: ['grp_a'] }, targets: { applications: ['app_x'] }, conditions: { minAuthStrength: 'mfa', device: 'healthy', allowUnmanagedViaIsolation: true } });
    expect(evaluate([wiki], personCtx({ action: 'write' })).outcome).toBe('ALLOW');
    expect(entitled([wiki], personCtx().user, app('low'), 'write')).toBe(false);
  });
});

describe('AG5-3: an isolation-only user can still delegate READ, and the agent reads without isolation (downloads)', () => {
  it('isolated-browser grant → entitled(read) and the delegated agent gets plain ALLOW', () => {
    const iso = P({ id: 'iso', effect: 'allow', subjects: { users: ['usr_a'] }, targets: { applications: ['app_x'] }, obligations: { browserIsolation: true } });
    expect(evaluate([iso], personCtx()).outcome).toBe('BROWSER_ISOLATION');
    expect(entitled([iso], personCtx().user, app('low'), 'read')).toBe(true);
    const agentAllow = P({ id: 'a', effect: 'allow', subjects: { agents: ['agt_1'] }, targets: { applications: ['app_x'] } });
    const d = evaluateAgent([agentAllow], agentCtx({ application: app('low'), delegation: { userId: 'usr_a', userEmail: 'a@x', userActive: true, userEntitled: true, applications: ['app_x'], actions: ['read'] } }));
    expect(d.outcome).toBe('ALLOW');
  });
});

describe('AG5-4: plain-English parser drops lower-case country codes silently, and reads department words as countries', () => {
  const refs = { groups: [{ id: 'grp_eng', name: 'Engineering' }], apps: [{ id: 'app_gitlab', name: 'GitLab' }] };
  it('"from de" → no location condition, no warning, ok', () => {
    const r = parseNaturalPolicy('Allow Engineering to access GitLab from de', refs);
    expect(r.ok).toBe(true); expect(r.warnings).toEqual([]);
    expect(r.draft!.conditions).toEqual({});
  });
  it('"from IT laptops" → allowedCountries [IT] (Italy)', () => {
    const r = parseNaturalPolicy('Allow Engineering to access GitLab from IT', refs);
    expect(r.draft!.conditions.allowedCountries).toEqual(['IT']);
  });
});

describe('AG5-5: agent monitor-mode policies are ignored entirely (no "would decide" record)', () => {
  it('a monitor-mode agent deny produces no monitor entry', () => {
    const allow = P({ id: 'a', effect: 'allow', subjects: { agents: ['agt_1'] }, targets: { applications: ['app_x'] } });
    const mon = P({ id: 'm', effect: 'deny', mode: 'monitor', subjects: { agents: ['agt_1'] }, targets: { applications: ['app_x'] } });
    const d = evaluateAgent([allow, mon], agentCtx({ application: app('medium') }));
    expect(d.outcome).toBe('ALLOW');
    expect(d.monitor).toEqual([]);
  });
});

describe('integration', () => {
  let h: Harness; let fc: FakeConnector; let admin: Client;
  beforeAll(async () => {
    h = await createHarness();
    fc = new FakeConnector(h.app); await fc.register(h.enrollmentToken); await fc.heartbeat(); fc.start();
    admin = new Client(h.app); await admin.login('admin');
  });
  afterAll(async () => { fc?.stop(); await h?.close(); });

  it('AG5-6: an app owner still reads any user\'s risk score through simulate reasons/explanation', async () => {
    const carol = new Client(h.app); await carol.login('carol');
    const s = await carol.post('/api/policies/simulate', { userId: 'usr_erin', appId: 'app_wiki', deviceId: 'dev_erin_pc' });
    expect(s.status).toBe(200);
    expect(s.body.riskScore).toBeUndefined();
    expect(`${s.body.explanation} ${s.body.decision.reasons.join(' ')}`).toMatch(/Risk score \d+/);
  });

  it('AG5-2 (e2e): Alice (managed healthy device, MFA) cannot delegate wiki write', async () => {
    const ag = (await admin.post('/api/agents', { name: 'Wiki writer' })).body;
    const alice = new Client(h.app); await alice.login('alice');
    const d = await alice.post('/api/portal/delegations', { agentId: ag.id, applications: ['app_wiki'], actions: ['write'] });
    expect(d.status).toBe(403);
  });

  it('AG5-7: pausing a shared allAgents rule from one agent\'s page pauses it for every agent', async () => {
    const a1 = (await admin.post('/api/agents', { name: 'Shared 1' })).body; const a2 = (await admin.post('/api/agents', { name: 'Shared 2' })).body;
    const p = await admin.post('/api/policies', { name: 'all agents → grafana', effect: 'allow', subjects: { allAgents: true }, targets: { applications: ['app_grafana'] } });
    const d1 = (await admin.get(`/api/agents/${a1.id}`)).body; const d2 = (await admin.get(`/api/agents/${a2.id}`)).body;
    expect(d1.policies.some((x: { id: string }) => x.id === p.body.id)).toBe(true);
    expect(d2.policies.some((x: { id: string }) => x.id === p.body.id)).toBe(true); // same row on both pages, with Pause/Remove buttons
  });
});
