/** Fixes of the review of 2026-12-22: agent paths, MCP messages, read-only SQL, actions on raw connections, monitor mode. */
import { describe, expect, it } from 'vitest';
import { evaluateAgent, type AgentContext } from './agents.ts';
import { evaluate } from './evaluator.ts';
import { checkToolCall, decideMcp, filterToolsAnswer, isReadOnlySql, parseRpc, type McpRules } from './mcp.ts';
import { describePolicy, parseNaturalPolicy } from './language.ts';
import type { AccessContext, Policy } from './types.ts';

const policy = (o: Partial<Policy>): Policy =>
  ({
    id: 'p',
    name: 'p',
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 100,
    subjects: { allAgents: true },
    targets: { all: true },
    conditions: {},
    obligations: {},
    ...o,
  }) as Policy;
const agent = (path: string, o: Partial<AgentContext> = {}): AgentContext => ({
  agent: { id: 'a', name: 'bot' },
  application: { id: 'app', name: 'App', sensitivity: 'low', published: true, connectorHealthy: true, type: 'web' },
  action: 'read',
  request: { method: 'GET', path },
  network: { ip: '10.0.0.1' },
  ...o,
});
const deny = (...pathPrefixes: string[]) =>
  policy({ id: 'd', name: 'd', effect: 'deny', priority: 1, conditions: { apiRules: { pathPrefixes } } });

describe('agent path rules', () => {
  it.each([
    ['/v1/keys:rotate', '/v1/keys%3Arotate'],
    ['/v1/keys:rotate', '/v1/keys:rotate'],
    ['/v1/keys%3arotate', '/v1/keys:rotate'],
    ['/u/@me', '/u/%40me'],
    ['/a+b', '/a%2Bb'],
    ['/büro', '/b%C3%BCro'],
    ['/BÜRO', '/b%C3%BCro/x'],
    ['/b%C3%BCro', '/b%C3%BCro'],
    ['/bu\u0308ro', '/b%C3%BCro'],
  ])('a deny on %s stops %s', (rule, path) => {
    expect(evaluateAgent([policy({}), deny(rule)], agent(path)).outcome).toBe('DENY');
  });
  it('allow rules mean the same path however it is written, and nothing more', () => {
    const allow = [policy({ conditions: { apiRules: { pathPrefixes: ['/büro', '/v1/keys:list'] } } })];
    for (const p of ['/b%C3%BCro/1', '/v1/keys%3Alist'])
      expect([p, evaluateAgent(allow, agent(p)).outcome]).toEqual([p, 'ALLOW']);
    for (const p of ['/b%C3%BCrokrat', '/v1/keys%3Arotate', '/b%FCro'])
      expect([p, evaluateAgent(allow, agent(p)).outcome]).toEqual([p, 'DENY']);
  });
});

describe('MCP messages', () => {
  const rules: McpRules = {
    tools: [
      {
        name: 'query',
        readOnly: true,
        args: { sql: { readOnlySql: true }, path: { prefix: ['/srv/files/'] }, repo: { glob: ['acme/*'] } },
      },
    ],
  };
  const parse = (m: object) => parseRpc(JSON.stringify({ jsonrpc: '2.0', id: 1, ...m }));
  it.each([
    [{ method: 'tools/call', params: { name: 'query', Name: 'delete_repo' } }],
    [{ method: 'ping', Method: 'tools/call', params: { name: 'delete_repo' } }],
    [{ Method: 'tools/call', Params: { name: 'delete_repo' } }],
    [{ params: { name: 'delete_repo' } }],
    [{}],
    [{ result: {}, error: {} }],
  ] as [object][])('refuses %j', (m) => {
    expect(parse(m)).toHaveProperty('error');
  });
  it('letters that fold to s and k count as the same letter', () => {
    expect(
      parse({ method: 'tools/call', params: { name: 'query' }, ['param\u017f']: { name: 'delete_repo' } }),
    ).toHaveProperty('error');
    expect(parse({ method: 'tools/call', params: { name: 'query', ['argument\u017f']: { sql: 'x' } } })).toHaveProperty(
      'error',
    );
  });
  it('passes ordinary messages, extensions and answers', () => {
    for (const m of [
      { method: 'tools/call', params: { name: 'query', arguments: { sql: 'SELECT 1' }, _meta: { progressToken: 1 } } },
      { method: 'initialize', params: { protocolVersion: 'x', clientInfo: {}, capabilities: {} } },
      { result: { ok: true } },
      { error: { code: 1 } },
    ])
      expect(parse(m)).toHaveProperty('msg');
  });
  it('a ruled argument has one spelling, and stays below its folder', () => {
    expect(checkToolCall(rules, 'query', { SQL: 'DROP TABLE t' }).ok).toBe(false);
    for (const path of ['/srv/files/../../etc/passwd', '/srv/files/%2e%2e/x', '/srv/files/..\\x', '/srv/files/a/..'])
      expect([path, checkToolCall(rules, 'query', { path }).ok]).toEqual([path, false]);
    expect(checkToolCall(rules, 'query', { repo: 'acme/../evil/x' }).ok).toBe(false);
    expect(checkToolCall(rules, 'query', { path: '/srv/files/a..b/notes...txt', repo: 'acme/web' }).ok).toBe(true);
  });
  it('completions need what they list', () => {
    const c = (type: string) => ({
      jsonrpc: '2.0' as const,
      id: 1,
      method: 'completion/complete',
      params: { ref: { type } },
    });
    expect(decideMcp(rules, c('ref/resource')).kind).toBe('refuse');
    expect(decideMcp({ ...rules, prompts: true }, c('ref/resource')).kind).toBe('refuse');
    expect(decideMcp({ ...rules, resources: true }, c('ref/resource')).kind).toBe('pass');
  });
  it('tool lists inside a batch of answers are filtered too', () => {
    const list = { jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'query' }, { name: 'delete_repo' }] } };
    expect(filterToolsAnswer(rules, JSON.stringify([list]))).not.toContain('delete_repo');
  });
});

it('read-only SQL: text one database reads as a comment or a name is refused', () => {
  for (const q of [
    "SELECT 1 # '\n; DROP TABLE t; # '",
    "SELECT 1 AS [a']; DROP TABLE t; SELECT 1 AS [b']",
    "SELECT 1 AS [a'",
    'SELECT [a"] , 1; DROP TABLE t -- "',
  ])
    expect([q, isReadOnlySql(q)]).toEqual([q, false]);
  for (const q of ["SELECT ARRAY['a','b']", 'SELECT tags[1] FROM t', 'SELECT [Order Id] FROM t'])
    expect([q, isReadOnlySql(q)]).toEqual([q, true]);
});

describe('people: actions on a raw connection, and temporary grants', () => {
  const ctx = (type: string, action: AccessContext['action'] = 'connect'): AccessContext =>
    ({
      user: { id: 'u', email: 'u@x', groups: [], roles: [], disabled: false },
      application: { id: 'app', name: 'DB', sensitivity: 'low', published: true, connectorHealthy: true, type },
      action,
      authStrength: 'mfa',
      sessionStartedAt: new Date().toISOString(),
      network: { ip: '10.0.0.1' },
      riskScore: 0,
      device: null,
    }) as unknown as AccessContext;
  const all = (o: Partial<Policy>) => policy({ subjects: { everyone: true }, ...o });
  it('"may look, not change" opens no database, and a block on writes blocks it', () => {
    expect(evaluate([all({ actions: ['connect', 'read'] })], ctx('database')).outcome).toBe('DENY');
    expect(evaluate([all({ actions: ['connect', 'read'] })], ctx('web')).outcome).toBe('ALLOW');
    for (const actions of [['connect'], ['connect', 'read', 'write'], undefined] as Policy['actions'][])
      expect(evaluate([all({ actions })], ctx('ssh')).outcome).toBe('ALLOW');
    const block = all({ id: 'd', effect: 'deny', priority: 1, actions: ['write'] });
    expect(evaluate([all({}), block], ctx('database')).outcome).toBe('DENY');
    expect(evaluate([all({}), block], ctx('web')).outcome).toBe('ALLOW');
  });
  it('a decision says how long it holds', () => {
    const until = new Date(Date.now() + 60_000).toISOString();
    expect(evaluate([all({ validUntil: until })], ctx('web')).until).toBe(until);
    expect(evaluate([all({})], ctx('web')).until).toBeUndefined();
  });
});

it('monitor mode says what an agent policy would have decided, without deciding', () => {
  const d = evaluateAgent(
    [
      policy({}),
      policy({
        id: 'm',
        name: 'Trial',
        mode: 'monitor',
        effect: 'deny',
        conditions: { apiRules: { pathPrefixes: ['/admin'] } },
      }),
    ],
    agent('/admin/x'),
  );
  expect(d.outcome).toBe('ALLOW');
  expect(d.monitor).toEqual([{ policyId: 'm', policyName: 'Trial', wouldDecide: 'DENY' }]);
  expect(
    evaluateAgent(
      [
        policy({}),
        policy({ id: 'm', mode: 'monitor', effect: 'deny', conditions: { apiRules: { pathPrefixes: ['/admin'] } } }),
      ],
      agent('/ok'),
    ).monitor,
  ).toEqual([]);
});

describe('policies in plain English', () => {
  const refs = { groups: [{ id: 'g', name: 'Contractors' }], apps: [{ id: 'w', name: 'Wiki' }] };
  it('every country counts, and a block that would come out reversed is not accepted', () => {
    expect(parseNaturalPolicy('Block everyone to access Wiki from KP and from IR', refs)).toMatchObject({
      ok: true,
      draft: { conditions: { blockedCountries: ['KP', 'IR'] } },
    });
    expect(parseNaturalPolicy('Allow everyone to access Wiki from DE and from US', refs)).toMatchObject({
      ok: true,
      draft: { conditions: { allowedCountries: ['DE', 'US'] } },
    });
    expect(parseNaturalPolicy('Allow everyone to access Wiki from DE except from US', refs).ok).toBe(false);
    for (const q of ['during business hours', 'from managed devices', 'with MFA'])
      expect([q, parseNaturalPolicy(`Block Contractors to access Wiki ${q}`, refs).ok]).toEqual([q, false]);
    expect(parseNaturalPolicy('Allow Contractors to access critical apps with MFA', refs)).toMatchObject({
      ok: true,
      draft: { targets: { sensitivities: ['critical'] } },
    });
  });
  it('the summary says what a rule is about', () => {
    const d = (o: Partial<Policy>) => describePolicy(policy({ subjects: { everyone: true }, ...o }), refs);
    expect(d({ actions: ['read'] })).toMatch(/only for reading/);
    expect(d({ effect: 'deny', actions: ['write'] })).toBe(
      'Deny everyone → all applications (only for changing things).',
    );
    expect(
      d({ effect: 'deny', obligations: { readOnly: true }, conditions: { allowUnmanagedViaIsolation: true } }),
    ).toBe('Deny everyone → all applications.');
    expect(d({ conditions: { minAuthStrength: 'password' } })).toMatch(/password or stronger/);
    expect(d({ obligations: { mcp: { tools: [{ name: 'query' }] } } })).toMatch(/MCP tools: query/);
  });
});
