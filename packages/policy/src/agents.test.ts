import { describe, expect, it } from 'vitest';
import {
  agentAction,
  entitled,
  evaluate,
  evaluateAgent,
  ipInCidr,
  isValidCidr,
  type AgentContext,
  type Policy,
} from './index.ts';

const app = { id: 'app_crm', name: 'CRM', sensitivity: 'medium' as const, published: true, connectorHealthy: true };
const payroll = {
  id: 'app_pay',
  name: 'Payroll',
  sensitivity: 'critical' as const,
  published: true,
  connectorHealthy: true,
};
const P = (o: Partial<Policy>): Policy => ({
  id: 'p',
  name: 'p',
  enabled: true,
  mode: 'enforce',
  effect: 'allow',
  priority: 100,
  subjects: {},
  targets: { applications: ['app_crm'] },
  conditions: {},
  ...o,
});
const ctx = (o: Partial<AgentContext> = {}): AgentContext => ({
  agent: { id: 'agt_1', name: 'Support bot' },
  application: app,
  action: 'read',
  request: { method: 'GET', path: '/api/tickets/1' },
  network: { ip: '10.1.2.3' },
  ...o,
});

describe('agent policy evaluation', () => {
  it('agents match only agent policies; people policies never apply to them and vice versa', () => {
    const everyone = P({ id: 'all', subjects: { everyone: true }, targets: { all: true } });
    expect(evaluateAgent([everyone], ctx()).code).toBe('NOT_ENTITLED');
    const agentPol = P({ subjects: { agents: ['agt_1'] } });
    expect(evaluateAgent([agentPol], ctx()).outcome).toBe('ALLOW');
    const person = {
      user: { id: 'usr_a', email: 'a@x', groups: [], roles: [] },
      authStrength: 'mfa' as const,
      sessionStartedAt: new Date().toISOString(),
      device: null,
      network: { ip: '1.1.1.1' },
      riskScore: 0,
      application: app,
      action: 'read' as const,
    };
    expect(evaluate([agentPol], person).code).toBe('NOT_ENTITLED');
  });

  it('per-API rules: methods and path prefixes (prefix boundaries respected)', () => {
    const pol = P({
      subjects: { agents: ['agt_1'] },
      conditions: { apiRules: { methods: ['GET'], pathPrefixes: ['/api/tickets'] } },
    });
    expect(evaluateAgent([pol], ctx()).outcome).toBe('ALLOW');
    expect(evaluateAgent([pol], ctx({ request: { method: 'GET', path: '/api/tickets' } })).outcome).toBe('ALLOW');
    expect(evaluateAgent([pol], ctx({ request: { method: 'GET', path: '/api/ticketsX/1' } })).code).toBe(
      'API_NOT_ALLOWED',
    );
    expect(evaluateAgent([pol], ctx({ request: { method: 'GET', path: '/api/admin' } })).code).toBe('API_NOT_ALLOWED');
    expect(
      evaluateAgent([pol], ctx({ action: 'write', request: { method: 'DELETE', path: '/api/tickets/1' } })).code,
    ).toBe('API_NOT_ALLOWED');
  });

  it('source IP ranges, read-only obligation, explicit deny wins', () => {
    const pol = P({
      subjects: { agents: ['agt_1'] },
      conditions: { sourceIpRanges: ['10.0.0.0/8'] },
      obligations: { readOnly: true },
    });
    expect(evaluateAgent([pol], ctx()).outcome).toBe('ALLOW_READ_ONLY');
    expect(evaluateAgent([pol], ctx({ network: { ip: '8.8.8.8' } })).code).toBe('IP_NOT_ALLOWED');
    expect(evaluateAgent([pol], ctx({ action: 'write', request: { method: 'POST', path: '/x' } })).outcome).toBe(
      'DENY',
    );
    const deny = P({ id: 'd', effect: 'deny', subjects: { allAgents: true }, targets: { all: true } });
    expect(evaluateAgent([pol, deny], ctx()).code).toBe('EXPLICIT_DENY');
  });

  it('critical apps need a policy naming them explicitly', () => {
    const broad = P({ subjects: { agents: ['agt_1'] }, targets: { all: true } });
    expect(evaluateAgent([broad], ctx({ application: payroll })).code).toBe('SENSITIVITY_GUARDRAIL');
    expect(
      evaluateAgent(
        [P({ subjects: { agents: ['agt_1'] }, targets: { applications: ['app_pay'] } })],
        ctx({ application: payroll }),
      ).outcome,
    ).toBe('ALLOW');
  });

  it("delegation = agent policy ∩ delegation scope ∩ the user's own entitlement", () => {
    const pol = P({ subjects: { agents: ['agt_1'] }, conditions: { delegatedOnly: true } });
    const del = {
      userId: 'usr_a',
      userEmail: 'alice@x',
      userActive: true,
      userEntitled: true,
      applications: ['app_crm'],
      actions: ['read' as const],
    };
    expect(evaluateAgent([pol], ctx()).code).toBe('DELEGATION_REQUIRED');
    expect(evaluateAgent([pol], ctx({ delegation: del })).outcome).toBe('ALLOW');
    expect(
      evaluateAgent(
        [pol],
        ctx({ delegation: { ...del, actions: ['read'] }, action: 'write', request: { method: 'POST', path: '/' } }),
      ).code,
    ).toBe('DELEGATION_SCOPE');
    expect(evaluateAgent([pol], ctx({ delegation: { ...del, applications: ['other'] } })).code).toBe(
      'DELEGATION_SCOPE',
    );
    expect(evaluateAgent([pol], ctx({ delegation: { ...del, userEntitled: false } })).code).toBe(
      'DELEGATOR_NOT_ENTITLED',
    );
    expect(evaluateAgent([pol], ctx({ delegation: { ...del, userActive: false } })).code).toBe('DELEGATOR_INACTIVE');
    // The agent still needs its own policy: delegation alone grants nothing.
    expect(evaluateAgent([], ctx({ delegation: del })).code).toBe('NOT_ENTITLED');
  });

  it('kill switches: disabled agent, tenant-wide suspension', () => {
    const pol = P({ subjects: { agents: ['agt_1'] } });
    expect(evaluateAgent([pol], ctx({ agent: { id: 'agt_1', name: 'x', disabled: true } })).code).toBe(
      'AGENT_DISABLED',
    );
    expect(evaluateAgent([pol], ctx({ tenantAgentsSuspended: true })).code).toBe('AGENTS_SUSPENDED');
  });

  it('entitled(): allow by subject+target; unconditional denies win, context-only denies do not apply', () => {
    const user = { id: 'usr_a', email: 'a', groups: ['g1'], roles: [] };
    const allow = P({
      subjects: { groups: ['g1'] },
      conditions: { minAuthStrength: 'phishing_resistant', device: 'healthy' },
    });
    expect(entitled([allow], user, app, 'read')).toBe(true);
    expect(entitled([allow, P({ id: 'd', effect: 'deny', subjects: { users: ['usr_a'] } })], user, app, 'read')).toBe(
      false,
    );
    expect(
      entitled(
        [
          allow,
          P({
            id: 'g',
            effect: 'deny',
            subjects: { everyone: true },
            targets: { all: true },
            conditions: { blockedCountries: ['XX'] },
          }),
        ],
        user,
        app,
        'read',
      ),
    ).toBe(true);
    expect(entitled([allow], { ...user, disabled: true }, app, 'read')).toBe(false);
    expect(entitled([allow], { ...user, groups: [] }, app, 'read')).toBe(false);
  });

  it('entitled(): a read-only grant that ranks first limits the agent exactly as it limits the person', () => {
    const user = { id: 'usr_a', email: 'a', groups: ['g1'], roles: [] };
    const ro = P({ id: 'ro', priority: 50, subjects: { groups: ['g1'] }, obligations: { readOnly: true } });
    const full = P({ id: 'full', priority: 100, subjects: { groups: ['g1'] } });
    expect(entitled([full, ro], user, app, 'write')).toBe(false);
    expect(entitled([full, ro], user, app, 'read')).toBe(true);
    expect(entitled([full, { ...ro, priority: 200 }], user, app, 'write')).toBe(true);
  });

  it('HTTP methods map to actions', () => {
    expect(agentAction('GET')).toBe('read');
    expect(agentAction('HEAD')).toBe('read');
    expect(agentAction('OPTIONS')).toBe('read');
    expect(agentAction('post')).toBe('write');
    expect(agentAction('DELETE')).toBe('write');
  });
});

describe('CIDR', () => {
  it('matches IPv4, IPv6 and IPv4-mapped IPv6; validates', () => {
    expect(ipInCidr('10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(ipInCidr('11.1.2.3', '10.0.0.0/8')).toBe(false);
    expect(ipInCidr('::ffff:10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(ipInCidr('[2001:db8::1]', '2001:db8::/32')).toBe(true);
    // Oversized input (e.g. a forged X-Forwarded-For) is rejected up front, not run through the regexes.
    const t0 = performance.now();
    expect(ipInCidr('1'.repeat(16_000) + 'x', '10.0.0.0/8')).toBe(false);
    expect(ipInCidr(':' + '1'.repeat(16_000) + '.1.1.1', '::/0')).toBe(false);
    expect(performance.now() - t0).toBeLessThan(250);
    expect(ipInCidr('::ffff:10.1.2.3', '10.0.0.0/8')).toBe(true);
    expect(ipInCidr('2001:db8::1', '2001:db8::/32')).toBe(true);
    expect(ipInCidr('2001:db9::1', '2001:db8::/32')).toBe(false);
    expect(ipInCidr('192.168.1.1', '192.168.1.1')).toBe(true);
    expect(isValidCidr('10.0.0.0/8')).toBe(true);
    expect(isValidCidr('10.0.0.0/33')).toBe(false);
    expect(isValidCidr('nope')).toBe(false);
    expect(isValidCidr('::/0')).toBe(true);
  });
});

describe('waiting period after a reset', () => {
  it('agents acting for a person in a waiting period cannot open high or critical apps', async () => {
    const { evaluateAgent: ev } = await import('./agents.ts');
    const until = new Date(Date.now() + 3_600_000).toISOString();
    const base = {
      agent: { id: 'agt_1', name: 'bot' },
      action: 'read' as const,
      network: { ip: '1.1.1.1' },
      delegation: {
        userId: 'u1',
        userEmail: 'a@b',
        userActive: true,
        userEntitled: true,
        applications: ['app_1'],
        actions: ['read' as const],
        recoveryUntil: until,
      },
    };
    const app = (sensitivity: 'medium' | 'critical') => ({
      id: 'app_1',
      name: 'Payroll',
      sensitivity,
      published: true,
      connectorHealthy: true,
      type: 'web' as const,
    });
    // The agent has its own policy for the app (without one it hears "not entitled" first).
    const own = [
      {
        id: 'p',
        name: 'bot → payroll',
        enabled: true,
        mode: 'enforce',
        effect: 'allow',
        priority: 100,
        subjects: { agents: ['agt_1'] },
        targets: { applications: ['app_1'] },
        conditions: {},
      },
    ] as never;
    expect(ev(own, { ...base, application: app('critical') } as never).code).toBe('RECENT_RECOVERY');
    expect(ev(own, { ...base, application: app('medium') } as never).code).not.toBe('RECENT_RECOVERY');
  });
});

describe('review of 2026-12-15, step 2', () => {
  const deny = (pathPrefixes: string[]) =>
    P({
      id: 'deny',
      effect: 'deny',
      priority: 1,
      subjects: { agents: ['agt_1'] },
      conditions: { apiRules: { pathPrefixes } },
    });
  const allow = P({ id: 'allow', subjects: { agents: ['agt_1'] }, conditions: { apiRules: { methods: ['GET'] } } });
  const at = (path: string) =>
    evaluateAgent([deny(['/admin']), allow], ctx({ request: { method: 'GET', path } })).outcome;

  it('a deny on /admin also covers /admin.json, /Admin, an encoded /%61dmin and /administrator; other paths stay allowed', () => {
    for (const p of ['/admin', '/admin/', '/admin/users', '/admin.json', '/ADMIN', '/%61dmin', '/administrator'])
      expect(at(p), p).toBe('DENY');
    expect(at('/api/admin')).toBe('ALLOW');
    expect(at('/adm')).toBe('ALLOW');
    // A rule written with an encoding, or with a trailing slash, means the same path.
    expect(
      evaluateAgent([deny(['/%61dmin/']), allow], ctx({ request: { method: 'GET', path: '/admin.json' } })).outcome,
    ).toBe('DENY');
  });

  it('a person who only gets isolated access cannot delegate any of it to an agent, not even reading', () => {
    const user = { id: 'usr_a', email: 'a', groups: ['g1'], roles: [] };
    const isolated = P({ subjects: { groups: ['g1'] }, obligations: { browserIsolation: true } });
    expect(entitled([isolated], user, app, 'read')).toBe(false);
    expect(entitled([P({ subjects: { groups: ['g1'] } })], user, app, 'read')).toBe(true);
    // The first grant decides, as in evaluate(): a later, full grant doesn't lift the isolation.
    expect(
      entitled([isolated, P({ id: 'later', priority: 200, subjects: { groups: ['g1'] } })], user, app, 'read'),
    ).toBe(false);
  });
  it('isolation instead of a managed device cannot be delegated either; another rule for the person can', () => {
    const user = { id: 'usr_a', email: 'a', groups: ['g1'], roles: [] };
    const contractor = P({ subjects: { groups: ['g1'] }, conditions: { allowUnmanagedViaIsolation: true } });
    const low = { ...app, sensitivity: 'low' as const };
    for (const action of ['read', 'write'] as const) {
      expect(entitled([contractor], user, low, action), action).toBe(false);
      const full = P({ id: 'full', priority: 200, subjects: { groups: ['g1'] } });
      expect(entitled([contractor, full], user, low, action), action).toBe(true);
      // Isolation is no way into a more sensitive app: there the rule asks for the managed device itself.
      expect(entitled([contractor], user, { ...app, sensitivity: 'high' }, action), action).toBe(true);
    }
  });
});
