/** What is written is what is granted: names, countries, tools, and the reasons people read. */
import { describe, expect, it } from 'vitest';
import {
  checkToolCall,
  evaluate,
  evaluateAgent,
  describePolicy,
  entitled,
  filterToolsAnswer,
  isCountry,
  isReadOnlySql,
  parseNaturalPolicy,
  parseRpc,
  UNREADABLE_TOOLS,
  type AccessContext,
  type AgentContext,
  type Policy,
} from './index.ts';

const ref = (...names: string[]) => names.map((name) => ({ id: name, name }));
const refs = {
  groups: ref('Sampling Partners', 'R&D', 'DevOps', 'Sales', 'Marketing', 'Sales and Marketing', 'Finance', 'Ops'),
  apps: ref('Payroll', 'CRM', 'Billing', 'Billing and Payroll'),
  users: ref('Sam', 'Alex Smith', 'Alex Smith').map((u, i) => ({ ...u, id: `${u.name}${i}` })),
};
const read = (t: string) => parseNaturalPolicy(t, refs);

describe('names in a sentence', () => {
  it('an exact name wins over the start of a longer one', () => {
    expect(read('Allow Sam to access CRM').draft).toMatchObject({ subjects: { users: ['Sam0'] } });
    expect(read('Allow Sam to access CRM').draft!.subjects.groups).toBeUndefined();
  });
  it('a name that holds "&" or "and" stays one name, and nothing else slips in', () => {
    expect(read('Allow R&D to access CRM')).toMatchObject({ ok: true, draft: { subjects: { groups: ['R&D'] } } });
    expect(read('Allow R&D, Finance and Ops to access CRM').draft!.subjects.groups).toEqual(['R&D', 'Finance', 'Ops']);
  });
  it('asks when both readings fit', () => {
    const p = read('Allow Sales and Marketing to access CRM');
    expect(p.ok).toBe(false);
    expect(p.warnings.join()).toMatch(/one group or user with this name or 2/);
    expect(read('Allow Ops to access Billing and Payroll').ok).toBe(false);
  });
  it('two letters are no abbreviation; three are, and it is said', () => {
    expect(read('Allow Fi to access CRM').ok).toBe(false);
    expect(read('Allow Fin to access CRM')).toMatchObject({
      ok: true,
      understood: expect.arrayContaining([expect.stringContaining('check this is the one you meant')]),
    });
  });
  it('two people with the same name are not called unknown', () => {
    expect(read('Allow Alex Smith to access CRM').warnings.join()).toContain('is the name of several');
  });
});

it('only real countries, in a sentence and in the list the API uses', () => {
  expect(read('Block everyone to access CRM from EU')).toMatchObject({
    ok: false,
    warnings: [expect.stringContaining('is not a country')],
  });
  for (const c of ['UN', 'ZZ', 'XA', 'SU']) {
    expect(read(`Block everyone to access CRM from ${c}`).ok, c).toBe(false);
    expect(isCountry(c)).toBe(false);
  }
  expect(read('Block everyone to access CRM from KP').ok).toBe(true);
  expect(['DE', 'gb', 'XK', 'TW'].every(isCountry)).toBe(true);
});
it('"from their devices" is not taken for a requirement', () => {
  expect(read('Allow Ops to access CRM from their devices').warnings.join()).toContain('Which devices?');
  expect(read('Allow Ops to access CRM from registered devices').ok).toBe(true);
});

const now = new Date('2026-01-07T10:00:00Z');
const pol = (p: Partial<Policy>): Policy =>
  ({
    id: 'p',
    name: 'P',
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 100,
    subjects: {},
    targets: { all: true },
    conditions: {},
    obligations: {},
    ...p,
  }) as Policy;
const ctx = (p: Partial<AccessContext> = {}): AccessContext =>
  ({
    user: {
      id: 'u',
      email: 'u@x',
      displayName: 'U',
      groups: ['Finance', 'Ops'],
      groupNames: { Finance: 'Finance', Ops: 'Ops' },
      roles: [],
      disabled: false,
    },
    authStrength: 'mfa',
    sessionStartedAt: now.toISOString(),
    device: null,
    network: { ip: '1.2.3.4' },
    riskScore: 0,
    application: { id: 'CRM', name: 'CRM', sensitivity: 'low', published: true, connectorHealthy: true, type: 'web' },
    action: 'read',
    ...p,
  }) as AccessContext;

describe('the reasons people and logs get', () => {
  it('name the group whose policy let the person in', () => {
    const d = evaluate(
      [
        pol({
          id: 'fin',
          subjects: { groups: ['Finance'] },
          conditions: { minAuthStrength: 'phishing_resistant' },
          priority: 1,
        }),
        pol({ id: 'ops', subjects: { groups: ['Ops'] } }),
      ],
      ctx(),
      { now },
    );
    expect(d).toMatchObject({ outcome: 'ALLOW', matchedPolicyId: 'ops' });
    expect(d.reasons.join()).toContain('member of Ops');
    expect(d.reasons.join()).not.toContain('Finance');
  });
  it('name the block that stood in the way', () => {
    const d = evaluate(
      [
        pol({ id: 'ok', subjects: { everyone: true } }),
        pol({
          id: 'stop',
          effect: 'deny',
          subjects: { everyone: true },
          conditions: { minAuthStrength: 'phishing_resistant' },
        }),
      ],
      ctx(),
      { now },
    );
    expect(d.outcome).not.toBe('ALLOW');
    expect(d.matchedPolicyId).toBe('stop');
  });
  it('a monitored block whose requirement is met says nothing; a monitored read-only policy says read-only', () => {
    expect(
      evaluate(
        [
          pol({
            mode: 'monitor',
            effect: 'deny',
            subjects: { everyone: true },
            conditions: { minAuthStrength: 'mfa' },
          }),
        ],
        ctx(),
        { now },
      ).monitor,
    ).toEqual([]);
    expect(
      evaluate([pol({ mode: 'monitor', subjects: { everyone: true }, obligations: { readOnly: true } })], ctx(), {
        now,
      }).monitor[0]!.wouldDecide,
    ).toBe('ALLOW_READ_ONLY');
  });
  it('after a reset, only people who could open a sensitive app hear about the waiting time', () => {
    const c = ctx({
      user: { ...ctx().user, recoveryUntil: '2026-01-08T10:00:00Z' } as never,
      application: { ...ctx().application, sensitivity: 'high' },
    });
    expect(evaluate([], c, { now }).code).toBe('NOT_ENTITLED');
    expect(evaluate([pol({ subjects: { everyone: true } })], c, { now }).code).toBe('RECENT_RECOVERY');
  });
});
it('who may write on an app with managed devices may lend writing, too', () => {
  const p = [pol({ subjects: { everyone: true }, conditions: { allowUnmanagedViaIsolation: true } })];
  const app = { ...ctx().application, sensitivity: 'medium' as const };
  expect(entitled(p, ctx().user as never, app as never, 'write')).toBe(true);
  expect(entitled(p, ctx().user as never, { ...app, sensitivity: 'low' } as never, 'write')).toBe(false);
});

describe('MCP', () => {
  const tools = { tools: [{ name: 'query', readOnly: true }] };
  it('tool rules allow nothing on an app that is no MCP server', () => {
    const c = (mcp: boolean) =>
      ({
        agent: { id: 'a', name: 'A', disabled: false },
        application: { ...ctx().application, mcp },
        action: 'write',
        method: 'DELETE',
        path: '/users/1',
        ip: '1.2.3.4',
        now,
      }) as unknown as AgentContext;
    const p = [pol({ subjects: { agents: ['a'] }, obligations: { mcp: tools } })];
    expect(evaluateAgent(p, c(false)).code).toBe('NOT_ENTITLED');
    expect(evaluateAgent(p, c(true)).outcome).toBe('ALLOW');
  });
  it('a deeply nested answer costs next to nothing, and is held back', () => {
    const nested = `${'['.repeat(100_000)}"tools"${']'.repeat(100_000)}`;
    const t = performance.now();
    expect(filterToolsAnswer(tools, nested)).toBe(UNREADABLE_TOOLS);
    filterToolsAnswer(tools, `{"result":{"tools":[{"name":"query","x":${nested}}]}}`);
    expect(performance.now() - t).toBeLessThan(1000);
  });
  it('a batch of answers is still filtered', () => {
    expect(
      JSON.parse(filterToolsAnswer(tools, '[{"result":{"tools":[{"name":"query"},{"name":"drop"}]}}]'))[0].result.tools,
    ).toEqual([{ name: 'query' }]);
  });
  it('a number that would be rounded is refused; the same as text, and ordinary numbers, are not', () => {
    const call = (id: string) =>
      parseRpc(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"q","arguments":{"id":${id}}}}`);
    expect(call('1234567890123456789')).toMatchObject({ error: expect.stringContaining('as text') });
    for (const ok of ['"1234567890123456789"', '9007199254740991', '1.5', '-3']) expect(call(ok)).toHaveProperty('msg');
  });
  it('the summary says that all resources and prompts are readable, and that arguments have rules', () => {
    const say = describePolicy(
      pol({
        subjects: { agents: ['a'] },
        obligations: { mcp: { tools: [{ name: 'query', onlyListedArgs: true }], resources: true, prompts: true } },
      }),
      { groups: [], apps: [], agents: ref('a') },
    );
    for (const x of ['all resources', 'all prompts', 'rules for their arguments']) expect(say).toContain(x);
  });
});
it('read-only SQL: Oracle quoting and common extensions that write or call out', () => {
  for (const q of [
    `SELECT q'(')', dbms_pipe.receive_message('a',5), q'(')' FROM dual`,
    `SELECT nq'[x]' FROM dual`,
    `SELECT cron.schedule('x','* * * * *','DELETE FROM t')`,
    `SELECT net.http_post('http://x')`,
    `SELECT aws_s3.query_export_to_s3('a')`,
    `SELECT http_get('x')`,
    `SELECT read_text('/etc/passwd')`,
    'SELECT release_all_locks()',
  ])
    expect(isReadOnlySql(q), q).toBe(false);
  for (const q of [
    `SELECT 'see q' AS a, 'b'`,
    `SELECT net FROM invoices WHERE faq = 'q'`,
    'SELECT count(*) FROM cron_jobs',
  ])
    expect(isReadOnlySql(q), q).toBe(true);
  expect(checkToolCall({ tools: [{ name: 'q' }] }, 'other', {}).ok).toBe(false);
});

it('extra spaces change nothing, and a very long run of them is no work', () => {
  const refs = { groups: [{ id: 'g', name: 'Eng' }], apps: [{ id: 'a', name: 'Git Lab' }] };
  const draft = (text: string) => parseNaturalPolicy(text, refs);
  expect(draft('  Allow   Eng  to\taccess  Git   Lab  from   US .')).toEqual(
    draft('Allow Eng to access Git Lab from US.'),
  );
  expect(draft('Allow Eng to access Git Lab').ok).toBe(true);
  const began = performance.now();
  for (const text of [
    `deny ${' '.repeat(100_000)}`,
    `deny a${' '.repeat(100_000)}`,
    `deny a access ${' '.repeat(100_000)}x`,
    `allow a${' '.repeat(100_000)}b to access Git Lab`,
  ])
    draft(text);
  expect(performance.now() - began).toBeLessThan(2000); // 22 seconds before
});

it('India is never lost, although its code is also a small word', () => {
  const at = (s: string) => {
    const r = read(s);
    return { ok: r.ok, c: r.draft?.conditions.blockedCountries ?? r.draft?.conditions.allowedCountries };
  };
  for (const [s, c] of [
    ['from KP or IN', ['KP', 'IN']],
    ['from KP & IN', ['KP', 'IN']],
    ['from KP/IN', ['KP', 'IN']],
    ['from KP, IN, or IR', ['KP', 'IN', 'IR']],
    ['from IN', ['IN']],
    ['from KP and from IN', ['KP', 'IN']],
  ] as const)
    expect(at(`Block everyone to access CRM ${s}`), s).toEqual({ ok: true, c });
  expect(at('Allow everyone to access CRM from US or IN')).toEqual({ ok: true, c: ['US', 'IN'] });
  for (const s of [
    'Allow everyone to access CRM with MFA in IN',
    'Block everyone to access CRM from KP; IN',
    'Allow everyone to access CRM on IN with MFA',
  ]) {
    const r = read(s);
    expect(r.ok, s).toBe(false);
    expect(r.warnings.join(' '), s).toMatch(/India/);
  }
  expect(read('Block everyone to access CRM from KP or ir').ok).toBe(false);
  expect(read('Allow everyone to access CRM with MFA in monitor mode').ok).toBe(true);
});

it('read-only SQL: brackets inside text are text, and a name in brackets is checked like any other', () => {
  for (const q of [
    "SELECT '[', 1 AS [a'b]; DROP TABLE t; SELECT '[', 1 AS [c'd]",
    "SELECT [load_extension]('/tmp/x')",
    'SELECT [xp_dirtree] (1)',
    'SELECT [utl_http].[request](1)',
    'SELECT [no such name](1)',
    'SELECT (t.a)[pg_sleep(5)].x FROM t',
    "SELECT ARRAY[set_config('a','b',false)]",
    "SELECT '[' , 1; DROP TABLE t",
  ])
    expect(isReadOnlySql(q), q).toBe(false);
  for (const q of [
    "SELECT '[' AS open, ']' AS close",
    "SELECT ARRAY['a','b']",
    'SELECT [Order Id] FROM [dbo].[Orders]',
    'SELECT tags[1] FROM t',
    "SELECT * FROM t WHERE name LIKE '[a-c]%'",
  ])
    expect(isReadOnlySql(q), q).toBe(true);
});

it('monitor mode says what the same policy would really do', () => {
  const p = (o: object, conditions: object = {}) => ({
    id: 'm',
    name: 'M',
    enabled: true,
    effect: 'allow',
    priority: 1,
    subjects: { everyone: true },
    targets: { all: true },
    conditions,
    obligations: o,
  });
  const ctx = (type: string, action = 'connect') => ({
    user: { id: 'u', email: 'u@x', displayName: 'U', groups: [], roles: [], disabled: false },
    application: { id: 'a', name: 'A', sensitivity: 'low', published: true, connectorHealthy: true, type },
    device: null,
    authStrength: 'mfa',
    network: { ip: '1.1.1.1' },
    riskScore: 0,
    action,
    sessionStartedAt: new Date().toISOString(),
  });
  for (const [o, type, action] of [
    [{ browserIsolation: true }, 'web'],
    [{ readOnly: true }, 'web'],
    [{ readOnly: true }, 'web', 'write'],
    [{ readOnly: true }, 'ssh'],
    [{ browserIsolation: true }, 'database'],
    [{}, 'ssh'],
  ] as const) {
    const c = ctx(type, action) as unknown as Parameters<typeof evaluate>[1];
    const really = evaluate([{ ...p(o), mode: 'enforce' }] as never, c).outcome;
    const tried = evaluate([{ ...p(o), mode: 'monitor' }] as never, c).monitor[0]!.wouldDecide;
    expect(tried, JSON.stringify([o, type, action])).toBe(really);
  }
});

it('a sentence is split at its first verb, and a long one costs no time', () => {
  const who = (t: string) =>
    parseNaturalPolicy(t, {
      groups: [
        { id: 'g', name: 'Use Cases' },
        { id: 'e', name: 'Eng' },
      ],
      apps: [
        { id: 'a', name: 'Access Log' },
        { id: 'w', name: 'Wiki' },
      ],
    }).draft;
  expect(who('Allow Eng to access Access Log')).toMatchObject({
    effect: 'allow',
    subjects: { groups: ['e'] },
    targets: { applications: ['a'] },
  });
  expect(who('block Use Cases use Wiki')).toMatchObject({
    effect: 'deny',
    subjects: { groups: ['g'] },
    targets: { applications: ['w'] },
  });
  for (const t of ['Allow', 'Allow Eng', 'Allow Eng to access', 'Let Eng access Wiki'])
    expect(parseNaturalPolicy(t, { groups: [], apps: [] }).draft, t).toBeUndefined();
  const at = performance.now();
  parseNaturalPolicy(`deny a use ${'a use a '.repeat(20_000)}`, { groups: [], apps: [] });
  expect(performance.now() - at).toBeLessThan(500);
});
