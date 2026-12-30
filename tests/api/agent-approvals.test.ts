/** "Ask me first": a change an AI agent makes for someone goes on only when that person approves exactly this request, once. */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { evaluateAgent, type AgentContext, type Policy } from '@dnb/policy';
import { httpRequest, toolCall, wait } from '../../apps/api/src/services/agentApprovals.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

let h: Harness;
let fc: FakeConnector;
let ada: Client;
let alice: Client;
const got: { path: string; method: string; body: string }[] = [];
let sent: Record<string, string>[] = [];
beforeAll(async () => {
  wait.ms = 150;
  wait.everyMs = 20;
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  fc = new FakeConnector(h.app, (job) => {
    const body = job.bodyB64 ? Buffer.from(job.bodyB64, 'base64').toString() : '';
    got.push({ path: job.path, method: job.method, body });
    sent.push(job.headers as Record<string, string>);
    return {
      ok: true,
      status: 200,
      headers: { 'content-type': 'application/json' },
      body:
        job.path === '/mcp'
          ? JSON.stringify({ jsonrpc: '2.0', id: JSON.parse(body).id, result: { content: [] } })
          : '{}',
    };
  });
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  ada = new Client(h.app);
  await ada.login('admin');
  expect(
    (
      await ada.post('/api/policies', {
        name: 'Alice may change both',
        effect: 'allow',
        priority: 1,
        subjects: { users: ['usr_alice'] },
        targets: { applications: ['app_wiki', 'app_grafana'] },
      })
    ).status,
  ).toBe(201);
  alice = new Client(h.app);
  await alice.login('alice');
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
beforeEach(async () => {
  got.length = 0;
  sent = [];
  await h.db.query(`DELETE FROM agent_approvals`);
});

const HOST: Record<string, string> = { app_wiki: 'wiki', app_grafana: 'grafana' };
const issued: string[] = [];
async function agent(o: { rule?: object; ask?: boolean; delegated?: boolean; actions?: string[] } = {}) {
  const ag = (await ada.post('/api/agents', { name: `Helper ${Math.random()}`, requireDpop: false })).body;
  const p = await ada.post('/api/policies', {
    name: `Rule ${ag.id}`,
    effect: 'allow',
    subjects: { agents: [ag.id] },
    targets: { applications: ['app_wiki', 'app_grafana'] },
    obligations: o.rule ?? {},
  });
  expect(p.status, JSON.stringify(p.body)).toBe(201);
  let form = 'grant_type=client_credentials';
  let dlg = '';
  if (o.delegated !== false) {
    const d = await alice.post('/api/portal/delegations', {
      agentId: ag.id,
      applications: ['app_wiki', 'app_grafana'],
      actions: o.actions ?? ['read', 'write'],
      ask: o.ask ?? false,
    });
    expect(d.status, JSON.stringify(d.body)).toBe(201);
    dlg = d.body.id;
    form += `&delegation_id=${dlg}`;
  }
  const t = await h.app.inject({
    method: 'POST',
    url: '/oauth2/token',
    payload: form,
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Basic ${Buffer.from(`${ag.credential.clientId}:${ag.credential.clientSecret}`).toString('base64')}`,
    },
  });
  const token = t.json().access_token as string;
  expect(token, t.body).toBeTruthy();
  issued.push(token);
  const send = (
    method: string,
    path: string,
    body?: string | Buffer,
    over: { app?: string; headers?: Record<string, string> } = {},
  ) =>
    h.app.inject({
      method: method as 'POST',
      url: path,
      payload: body,
      headers: {
        host: `${HOST[over.app ?? 'app_wiki']}.apps.localhost:8080`,
        'proxy-authorization': `Bearer ${token}`,
        ...(body ? { 'content-type': 'application/json' } : {}),
        ...over.headers,
      },
    });
  return { id: ag.id as string, dlg, send };
}
const open = async (c = alice) =>
  (await c.get('/api/portal/agent-approvals')).body.items as {
    id: string;
    what: string;
    request: { body: string; headers: Record<string, string> };
  }[];
const reason = (r: { json: () => { error: { details: { reason: string } } } }) => r.json().error.details.reason;

describe('a change', () => {
  it('waits for the person, who sees all of it; approved, it goes through once', async () => {
    const a = await agent({ rule: { approval: 'writes' } });
    const body = '{"title":"Hello","text":"Plan for Monday"}';
    expect((await a.send('GET', '/page')).statusCode).toBe(200);
    expect(got.map((g) => g.method)).toEqual(['GET']); // reading isn't asked about
    const first = await a.send('POST', '/page?draft=1', body, {
      headers: { 'x-mode': 'overwrite', 'x-api-key': 'hide-me' },
    });
    expect(first.statusCode).toBe(428);
    expect(first.headers['retry-after']).toBe('10');
    expect(reason(first)).toBe('APPROVAL_PENDING');
    const w = await open();
    expect(w).toHaveLength(1);
    expect(w[0]).toMatchObject({ what: 'POST /page?draft=1', request: { body, headers: { 'x-mode': 'overwrite' } } });
    expect(JSON.stringify(w)).not.toContain('hide-me');
    expect(JSON.stringify(await h.db.query(`SELECT * FROM agent_approvals`))).not.toContain('Plan for Monday'); // stored encrypted
    const again = () =>
      a.send('POST', '/page?draft=1', body, { headers: { 'x-mode': 'overwrite', 'x-api-key': 'hide-me' } });
    expect(reason(await again())).toBe('APPROVAL_PENDING');
    expect(await open()).toHaveLength(1);
    expect(got).toHaveLength(1); // the same question, not another one
    expect((await alice.post(`/api/portal/agent-approvals/${w[0]!.id}/approve`)).status).toBe(200);
    const both = await Promise.all([again(), again()]);
    expect(both.map((r) => r.statusCode).sort()).toEqual([200, 428]);
    expect(got.filter((g) => g.method === 'POST')).toEqual([{ method: 'POST', path: '/page?draft=1', body }]);
    const ev = await h.db.query<{ action: string }>(
      `SELECT action FROM audit_events WHERE details->>'approvalId' = $1 ORDER BY seq`,
      [w[0]!.id],
    );
    expect(ev.map((e) => e.action)).toEqual(['agent.approval_requested', 'agent.approval_given', 'agent.request']);
  });

  it('an answer that comes while the request waits lets it go on by itself', async () => {
    const a = await agent({ ask: true });
    wait.ms = 5000;
    try {
      const r = a.send('DELETE', '/page/7');
      let w = await open();
      for (let i = 0; i < 100 && !w.length; i++) {
        await new Promise((x) => setTimeout(x, 20));
        w = await open();
      }
      await alice.post(`/api/portal/agent-approvals/${w[0]!.id}/approve`);
      expect((await r).statusCode).toBe(200);
    } finally {
      wait.ms = 150;
    }
    expect(got).toMatchObject([{ method: 'DELETE', path: '/page/7' }]);
  });

  it('an answer in the very moment the gateway looks is not missed', async () => {
    const a = await agent({ ask: true });
    const { db } = h.app.deps;
    const one = db.one.bind(db);
    let answered = false;
    const spy = vi.spyOn(db, 'one').mockImplementation(async (sql: string, params?: unknown[]) => {
      if (!answered && sql.startsWith('SELECT id, status FROM agent_approvals')) {
        answered = true;
        await h.db.query(`UPDATE agent_approvals SET status = 'approved'`);
      }
      return one(sql, params) as never;
    });
    try {
      expect((await a.send('DELETE', '/page/8')).statusCode).toBe(200);
    } finally {
      spy.mockRestore();
    }
    expect(answered).toBe(true);
    expect(got).toMatchObject([{ method: 'DELETE', path: '/page/8' }]);
  });

  it('an approval is for exactly this request: not other content, address, method, headers or app', async () => {
    const a = await agent({ ask: true });
    await a.send('POST', '/pay', '{"amount":1}');
    await alice.post(`/api/portal/agent-approvals/${(await open())[0]!.id}/approve`);
    for (const [m, p, b, o] of [
      ['POST', '/pay', '{"amount":1000}', {}],
      ['POST', '/pay?x=1', '{"amount":1}', {}],
      ['PUT', '/pay', '{"amount":1}', {}],
      ['POST', '/pay', '{"amount":1}', { headers: { 'x-currency': 'BTC' } }],
      ['POST', '/pay', '{"amount":1}', { app: 'app_grafana' }],
    ] as [string, string, string, object][])
      expect((await a.send(m, p, b, o)).statusCode, `${m} ${p} ${b} ${JSON.stringify(o)}`).toBe(428);
    expect(got).toEqual([]);
    expect((await a.send('POST', '/pay', '{"amount":1}')).statusCode).toBe(200);
  });

  it('"no" stays no for a while; asking on and on is misbehaviour', async () => {
    const a = await agent({ ask: true });
    await a.send('POST', '/x', '{}');
    await alice.post(`/api/portal/agent-approvals/${(await open())[0]!.id}/deny`);
    const r = await a.send('POST', '/x', '{}');
    expect(r.statusCode).toBe(403);
    expect(reason(r)).toBe('APPROVAL_DENIED');
    expect(await open()).toEqual([]);
    for (let i = 0; i < 25; i++) await a.send('POST', '/x', '{}');
    expect(await h.db.one(`SELECT status FROM agents WHERE id = $1`, [a.id])).toEqual({ status: 'disabled' });
    expect(got).toEqual([]);
  });

  it('at most five wait; the sixth is refused without bothering the person', async () => {
    const a = await agent({ ask: true });
    await Promise.all([1, 2, 3, 4, 5].map((i) => a.send('POST', `/n/${i}`, '{}')));
    expect(reason(await a.send('POST', '/n/6', '{}'))).toBe('APPROVAL_TOO_MANY');
    expect(await open()).toHaveLength(5);
  });

  it("approved, but forbidden meanwhile: it doesn't go on", async () => {
    const a = await agent({ ask: true });
    await a.send('POST', '/late', '{}');
    await alice.post(`/api/portal/agent-approvals/${(await open())[0]!.id}/approve`);
    await h.db.query(`UPDATE policies SET enabled = false WHERE name = $1`, [`Rule ${a.id}`]);
    expect((await a.send('POST', '/late', '{}')).statusCode).toBe(403);
    expect(got).toEqual([]);
  });

  it("only that person answers, with more than a password; revoked delegations can't be answered", async () => {
    const a = await agent({ ask: true });
    await a.send('POST', '/mine', '{}');
    const { id } = (await open())[0]!;
    expect(await open(ada)).toEqual([]);
    expect((await ada.post(`/api/portal/agent-approvals/${id}/approve`)).status).toBe(404);
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'password' WHERE user_id = 'usr_alice'`);
    expect((await alice.post(`/api/portal/agent-approvals/${id}/approve`)).body.error.code).toBe('REAUTH_REQUIRED');
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa' WHERE user_id = 'usr_alice'`);
    expect((await alice.del(`/api/portal/delegations/${a.dlg}`)).status).toBe(200);
    expect((await alice.post(`/api/portal/agent-approvals/${id}/approve`)).status).toBe(404);
  });

  it('without a person to ask, the agent only reads', async () => {
    const a = await agent({ rule: { approval: 'writes' }, delegated: false });
    expect((await a.send('GET', '/page')).statusCode).toBe(200);
    const r = await a.send('POST', '/page', '{}');
    expect(r.statusCode).toBe(403);
    expect(reason(r)).toBe('DELEGATION_REQUIRED');
  });
});

describe("what a person can't check is refused", () => {
  const ask = (body: Buffer, headers: Record<string, string> = {}, tooLarge = false) =>
    httpRequest({ method: 'POST', path: '/', headers, body, tooLarge });
  it('too long, compressed, not text, or with characters nobody sees', () => {
    expect(ask(Buffer.from('ok')).ok).toBe(true);
    expect(ask(Buffer.from('Grüße 日本語\n\t')).ok).toBe(true);
    for (const [b, x] of [
      [Buffer.alloc(17_000, 'a')],
      [Buffer.from([0xff, 0xfe])],
      [Buffer.from('pay\u202e001')],
      [Buffer.from('a\u200bb')],
      [Buffer.from('a\u0000')],
      [Buffer.from('x'), { 'content-encoding': 'gzip' }],
      [Buffer.from('x'), { 'x-a': 'y'.repeat(5000) }],
    ] as [Buffer, Record<string, string>?][])
      expect(ask(b, x).ok, JSON.stringify(b.subarray(0, 8).toString('hex'))).toBe(false);
    expect(ask(Buffer.from('x'), {}, true).ok).toBe(false);
    expect(toolCall('t', { arguments: { a: 'x'.repeat(20_000) } }).ok).toBe(false);
    expect(toolCall('t', { arguments: { a: 'x\u202ey' } }).ok).toBe(false);
  });
  it('through the gateway', async () => {
    const a = await agent({ ask: true });
    const r = await a.send('POST', '/big', 'x'.repeat(20_000));
    expect(r.statusCode).toBe(403);
    expect(reason(r)).toBe('APPROVAL_IMPOSSIBLE');
    expect(got).toEqual([]);
  });
});

describe('the header with the credential', () => {
  const token = (a: { send: unknown }) => a as { send: (...x: unknown[]) => Promise<{ statusCode: number }> };
  it("an app gets the agent's own credential, and never DNB's token, whatever else is sent beside it", async () => {
    const ag = token(await agent());
    // Our token in Proxy-Authorization: the other header is the app's.
    expect((await ag.send('GET', '/a', undefined, { headers: { authorization: 'Bearer app-key' } })).statusCode).toBe(
      200,
    );
    expect(sent.at(-1)!.authorization).toBe('Bearer app-key');
    // Our token in Authorization, beside a header of a company proxy, or in both.
    const ours = issued.at(-1)!;
    for (const proxy of ['Basic dTpw', `Bearer ${ours}`, '']) {
      const r = await ag.send('GET', '/b', undefined, {
        headers: { authorization: `Bearer ${ours}`, 'proxy-authorization': proxy },
      });
      expect(r.statusCode, proxy).toBe(200);
      expect(JSON.stringify(sent.at(-1)), proxy).not.toContain(ours);
    }
  });
  it('a header of the agent is shown with its value, unless it is one for signing in', async () => {
    const a = await agent({ rule: { approval: 'writes' } });
    await a.send('POST', '/pay', '{}', {
      headers: { 'x-private-recipient': 'mallory', 'x-otp-mode': 'off', 'x-api-key': 'k1', cookie: 'sid=1' },
    });
    expect((await open())[0]!.request.headers).toMatchObject({
      'x-private-recipient': 'mallory',
      'x-otp-mode': 'off',
      'x-api-key': '[REDACTED]',
    });
  });
});

describe('MCP tools', () => {
  const callOf = (message: object) => ['POST', '/mcp', JSON.stringify({ jsonrpc: '2.0', ...message })] as const;
  const over = { app: 'app_grafana', headers: { accept: 'application/json, text/event-stream' } };
  const issue = { method: 'tools/call', params: { name: 'create_issue', arguments: { title: 'Bug' } } };
  it.each([
    ['its tool was taken out of the rule', { mcp: { tools: [{ name: 'query', readOnly: true }] } }],
    ['the rule only lets it read', { readOnly: true, mcp: { tools: [{ name: 'create_issue' }] } }],
    [
      'its access became isolated, without downloads',
      { browserIsolation: true, mcp: { tools: [{ name: 'create_issue' }] } },
    ],
    ['nothing changed', undefined],
  ])('approved after a wait in which %s', async (_name, changed) => {
    expect((await ada.patch('/api/apps/app_grafana', { mcpServer: true })).status).toBe(200);
    wait.ms = 5000;
    try {
      const rule = { approval: 'writes', mcp: { tools: [{ name: 'create_issue' }] } };
      const a = await agent({ rule });
      const r = a.send(...callOf({ id: 1, ...issue }), over);
      await expect.poll(async () => (await open()).length).toBe(1);
      if (changed)
        await h.db.query(`UPDATE policies SET obligations = $2 WHERE name = $1`, [
          `Rule ${a.id}`,
          { approval: 'writes', ...changed },
        ]);
      await alice.post(`/api/portal/agent-approvals/${(await open())[0]!.id}/approve`);
      const answer = (await r).json();
      if (changed) expect(answer.error.data.reason, JSON.stringify(answer)).toBe('APPROVAL_TOO_LATE');
      else expect(answer.result).toBeTruthy();
      expect(got).toHaveLength(changed ? 0 : 1);
    } finally {
      wait.ms = 150;
      await ada.patch('/api/apps/app_grafana', { mcpServer: false });
    }
  });
  it('of an approved call the server gets only what the person was shown', async () => {
    expect((await ada.patch('/api/apps/app_grafana', { mcpServer: true })).status).toBe(200);
    try {
      const a = await agent({ rule: { approval: 'writes', mcp: { tools: [{ name: 'create_issue' }] } } });
      for (const odd of [
        { id: 'HIDDEN words for the server', ...issue },
        { id: 1, ...issue, params: { ...issue.params, _meta: { progressToken: { x: 'HIDDEN' } } } },
      ])
        expect((await a.send(...callOf(odd), over)).json().error.data.reason).toBe('APPROVAL_IMPOSSIBLE');
      expect(await open()).toEqual([]);
      const go = (id: number) => a.send(...callOf({ id, ...issue, extra: 'HIDDEN' }), over);
      expect((await go(1)).json().error.data.reason).toBe('APPROVAL_PENDING');
      await alice.post(`/api/portal/agent-approvals/${(await open())[0]!.id}/approve`);
      expect((await go(2)).json().result).toBeTruthy();
      expect(got).toHaveLength(1);
      expect(JSON.parse(got[0]!.body)).toEqual({ jsonrpc: '2.0', id: 2, ...issue });
    } finally {
      await ada.patch('/api/apps/app_grafana', { mcpServer: false });
    }
  });
  it('asks for tools that change things, and recognizes the same call sent again', async () => {
    expect((await ada.patch('/api/apps/app_grafana', { mcpServer: true })).status).toBe(200);
    try {
      const a = await agent({
        rule: { approval: 'writes', mcp: { tools: [{ name: 'query', readOnly: true }, { name: 'create_issue' }] } },
      });
      let id = 0;
      const call = (name: string, args: object) =>
        a.send(
          'POST',
          '/mcp',
          JSON.stringify({ jsonrpc: '2.0', id: ++id, method: 'tools/call', params: { name, arguments: args } }),
          { app: 'app_grafana', headers: { accept: 'application/json, text/event-stream' } },
        );
      expect((await call('query', {})).json().result).toBeTruthy();
      const r = (await call('create_issue', { title: 'Bug' })).json();
      expect(r.error.data.reason).toBe('APPROVAL_PENDING');
      expect(r.id).toBe(id);
      const w = await open();
      expect(w).toMatchObject([{ what: 'create_issue' }]);
      expect(JSON.parse(w[0]!.request.body)).toEqual({ title: 'Bug' });
      await alice.post(`/api/portal/agent-approvals/${w[0]!.id}/approve`);
      expect((await call('create_issue', { title: 'Another' })).json().error.data.reason).toBe('APPROVAL_PENDING');
      expect((await call('create_issue', { title: 'Bug' })).json().result).toBeTruthy();
      expect(got.filter((g) => g.body.includes('create_issue'))).toHaveLength(1);
    } finally {
      await ada.patch('/api/apps/app_grafana', { mcpServer: false });
    }
  });
});

describe('the rule', () => {
  const p = (approval?: 'writes'): Policy =>
    ({
      id: 'p',
      name: 'P',
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 1,
      subjects: { agents: ['a'] },
      targets: { applications: ['x'] },
      conditions: {},
      obligations: approval ? { approval } : {},
    }) as Policy;
  const ctx = (o: Partial<AgentContext>): AgentContext => ({
    agent: { id: 'a', name: 'A' },
    application: { id: 'x', name: 'X', sensitivity: 'low', published: true, connectorHealthy: true, type: 'web' },
    action: 'write',
    network: { ip: '1.1.1.1' },
    ...o,
  });
  const d = (ask: boolean) =>
    ({
      userId: 'u',
      userEmail: 'u',
      userActive: true,
      userEntitled: true,
      applications: ['x'],
      actions: ['read', 'write', 'connect'] as const,
      ask,
    }) as unknown as AgentContext['delegation'];
  it("raw connections can't be approved step by step", () => {
    const ssh = {
      id: 'x',
      name: 'X',
      sensitivity: 'low',
      published: true,
      connectorHealthy: true,
      type: 'ssh',
    } as AgentContext['application'];
    expect(evaluateAgent([p()], ctx({ application: ssh, action: 'connect', delegation: d(true) })).code).toBe(
      'API_NOT_ALLOWED',
    );
    expect(evaluateAgent([p('writes')], ctx({ application: ssh, action: 'connect', delegation: d(false) })).code).toBe(
      'API_NOT_ALLOWED',
    );
    expect(evaluateAgent([p()], ctx({ application: ssh, action: 'connect', delegation: d(false) })).outcome).toBe(
      'ALLOW',
    );
  });
  it("is for agents only, and people's policies refuse it", async () => {
    expect(
      (
        await ada.post('/api/policies', {
          name: 'x',
          effect: 'allow',
          subjects: { everyone: true },
          targets: { all: true },
          obligations: { approval: 'writes' },
        })
      ).status,
    ).toBe(400);
  });
});
