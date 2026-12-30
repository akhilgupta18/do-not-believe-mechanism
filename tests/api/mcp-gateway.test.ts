/**
 * MCP gateway (roadmap item 10): an AI agent reaches an MCP server through DNB. Every message is decided before it
 * reaches the server, tool calls are checked against the policy's tool rules and audited, tools/list answers show only
 * allowed tools (JSON or event stream), read-only delegations can't call tools that change things, people are refused,
 * and refusals count towards the agent's suspension like any other.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { McpRules } from '@dnb/policy';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

const TOOLS = [
  { name: 'query', description: 'Run SQL', inputSchema: { type: 'object' } },
  { name: 'create_issue', description: 'Open an issue', inputSchema: { type: 'object' } },
  { name: 'delete_repo', description: 'Delete a repository', inputSchema: { type: 'object' } },
];
let h: Harness;
let fc: FakeConnector;
let admin: Client;
let sse = false;
let compressed = false;
const received: { method?: string; params?: { name?: string } }[] = [];
const raw: { method: string; path: string; body: string }[] = [];
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000 });
  // The MCP server behind the connector: answers tools/list (as JSON or an event stream) and tool calls.
  fc = new FakeConnector(
    h.app,
    (job): { ok: boolean; status?: number; headers?: Record<string, string>; body?: string } => {
      const body = job.bodyB64 ? Buffer.from(job.bodyB64, 'base64').toString() : '';
      raw.push({ method: job.method, path: job.path, body });
      // GET: the server's own event stream, here with a tool list on it (as a resumed stream may replay one).
      if (job.method === 'GET')
        return {
          ok: true,
          status: 200,
          headers: { 'content-type': 'text/event-stream' },
          body: `data: ${JSON.stringify({ jsonrpc: '2.0', id: 9, result: { tools: TOOLS } })}\r\r`,
        };
      if (job.method === 'DELETE') return { ok: true, status: 200, headers: {}, body: '' };
      const m = body ? JSON.parse(body) : {};
      received.push(m);
      const answer =
        m.method === 'tools/list'
          ? { jsonrpc: '2.0', id: m.id, result: { tools: TOOLS } }
          : {
              jsonrpc: '2.0',
              id: m.id,
              result: { content: [{ type: 'text', text: `ran ${m.params?.name ?? m.method}` }] },
            };
      if (compressed)
        return {
          ok: true,
          status: 200,
          headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
          body: 'x',
        };
      return sse
        ? {
            ok: true,
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
            body: `event: message\ndata: ${JSON.stringify(answer)}\n\n`,
          }
        : { ok: true, status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify(answer) };
    },
  );
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = new Client(h.app);
  await admin.login('admin');
  expect((await admin.req('PATCH', '/api/apps/app_grafana', { mcpServer: true })).status).toBe(200);
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

const basic = (id: string, s: string) => `Basic ${Buffer.from(`${id}:${s}`).toString('base64')}`;
async function agent(name: string, obligations: object, extra: object = {}) {
  const ag = (await admin.post('/api/agents', { name, requireDpop: false })).body;
  const p = await admin.post('/api/policies', {
    name: `${name} policy`,
    effect: 'allow',
    subjects: { agents: [ag.id] },
    targets: { applications: ['app_grafana'] },
    obligations,
    ...extra,
  });
  expect(p.status, JSON.stringify(p.body)).toBe(201);
  const tok = await h.app.inject({
    method: 'POST',
    url: '/oauth2/token',
    payload: 'grant_type=client_credentials',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basic(ag.credential.clientId, ag.credential.clientSecret),
    },
  });
  return { id: ag.id as string, token: tok.json().access_token as string };
}
let seq = 0;
const rpc = (token: string, method: string, params?: object, raw?: string) =>
  h.app.inject({
    method: 'POST',
    url: '/mcp',
    headers: hdrs(token),
    payload: raw ?? JSON.stringify({ jsonrpc: '2.0', id: ++seq, method, ...(params ? { params } : {}) }),
  });
const hdrs = (token: string) => ({
  host: 'grafana.apps.localhost:8080',
  'proxy-authorization': `Bearer ${token}`,
  'content-type': 'application/json',
  accept: 'application/json, text/event-stream',
});
const audits = (tool: string) =>
  h.db.query<{ result: string; reason: string | null; details: Record<string, unknown> }>(
    `SELECT result, reason, details FROM audit_events WHERE action = 'agent.mcp_tool_call' AND details->>'tool' = $1 ORDER BY seq`,
    [tool],
  );

const RULES: McpRules = {
  tools: [
    { name: 'query', readOnly: true, args: { sql: { readOnlySql: true, required: true } } },
    { name: 'create_issue', args: { repo: { oneOf: ['acme/web'] } } },
  ],
};

describe('an agent through the MCP gateway', () => {
  it('housekeeping passes; tools/list shows only what the rules allow (JSON and event stream)', async () => {
    const a = await agent('MCP reader', { mcp: RULES });
    const init = await rpc(a.token, 'initialize', {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'test', version: '1' },
    });
    expect(init.statusCode).toBe(200);
    expect(received.at(-1)?.method).toBe('initialize');
    const list = await rpc(a.token, 'tools/list');
    expect(list.json().result.tools.map((t: { name: string }) => t.name)).toEqual(['query', 'create_issue']);
    sse = true;
    try {
      const s = await rpc(a.token, 'tools/list');
      expect(s.headers['content-type']).toContain('text/event-stream');
      const data = JSON.parse(/data: (.*)/.exec(s.body)![1]!);
      expect(data.result.tools.map((t: { name: string }) => t.name)).toEqual(['query', 'create_issue']);
      expect(s.body).not.toContain('delete_repo');
    } finally {
      sse = false;
    }
    compressed = true;
    try {
      expect((await rpc(a.token, 'tools/list')).statusCode).toBe(502);
    } finally {
      compressed = false;
    } // unreadable: fails closed
  });

  it('a tool call within the rules reaches the server and is audited; outside them it never does', async () => {
    const a = await agent('MCP analyst', { mcp: RULES });
    const ok = await rpc(a.token, 'tools/call', { name: 'query', arguments: { sql: 'SELECT count(*) FROM orders' } });
    expect(ok.json().result.content[0].text).toBe('ran query');
    const before = received.length;
    for (const [name, args, why] of [
      ['query', { sql: 'DELETE FROM orders' }, /read-only SQL/],
      ['delete_repo', { repo: 'acme/web' }, /not allowed/],
      ['create_issue', { repo: 'acme/secret' }, /must be one of/],
    ] as const) {
      const r = await rpc(a.token, 'tools/call', { name, arguments: args });
      expect(r.statusCode).toBe(200);
      expect(r.headers['x-dnb-mcp-refused']).toBe('API_NOT_ALLOWED');
      expect(r.json()).toMatchObject({
        jsonrpc: '2.0',
        error: { code: -32001, message: expect.stringMatching(why), data: { by: 'Do Not Believe gateway' } },
      });
    }
    expect(received.length).toBe(before); // none reached the server
    expect((await audits('query')).map((x) => x.result)).toEqual(['success', 'denied']);
    expect((await audits('query'))[0]!.details).toMatchObject({
      mcpMethod: 'tools/call',
      readOnly: true,
      arguments: { sql: 'SELECT count(*) FROM orders' },
    });
    expect((await audits('delete_repo'))[0]).toMatchObject({
      result: 'denied',
      reason: expect.stringContaining('not allowed'),
    });
  });

  it('unknown methods, batches, bad JSON and messages over the size limit are refused', async () => {
    const a = await agent('MCP strict', { mcp: RULES });
    expect((await rpc(a.token, 'sampling/createMessage', {})).json().error.message).toMatch(/not allowed through DNB/);
    expect((await rpc(a.token, 'resources/read', { uri: 'file:///etc/passwd' })).json().error.message).toMatch(
      /Resources/,
    );
    expect(
      (await rpc(a.token, '', undefined, '[{"jsonrpc":"2.0","id":1,"method":"ping"}]')).json().error.message,
    ).toMatch(/batches/);
    expect((await rpc(a.token, '', undefined, 'not json')).json().error.message).toMatch(/not JSON/);
    expect(
      (
        await rpc(a.token, 'tools/call', { name: 'query', arguments: { sql: `SELECT '${'x'.repeat(1_100_000)}'` } })
      ).json().error.message,
    ).toMatch(/limited to/);
  });

  it('no tool rules in the policy: no tools at all (deny by default)', async () => {
    const a = await agent('MCP nothing', {});
    expect((await rpc(a.token, 'tools/list')).json().result.tools).toEqual([]);
    expect(
      (await rpc(a.token, 'tools/call', { name: 'query', arguments: { sql: 'SELECT 1' } })).json().error,
    ).toBeTruthy();
  });

  it("a policy that allows reading only: read-only tools work, tools that change things don't", async () => {
    const a = await agent('MCP read-only', { mcp: RULES }, { actions: ['read'] });
    expect(
      (await rpc(a.token, 'tools/call', { name: 'query', arguments: { sql: 'SELECT 1' } })).json().result,
    ).toBeTruthy();
    expect(
      (await rpc(a.token, 'tools/call', { name: 'create_issue', arguments: { repo: 'acme/web' } })).json().error
        .message,
    ).toMatch(/may only read/);
  });

  it('refused tool calls count towards suspension, like other refusals', async () => {
    const a = await agent('MCP prober', { mcp: RULES });
    let suspended = false;
    for (let i = 0; i < 40 && !suspended; i++)
      suspended =
        (await rpc(a.token, 'tools/call', { name: `secret_${i}`, arguments: {} })).json().error?.data?.reason ===
        'AGENT_SUSPENDED';
    expect(suspended).toBe(true);
    expect((await h.db.one<{ status: string }>(`SELECT status FROM agents WHERE id = $1`, [a.id]))!.status).toBe(
      'disabled',
    );
  });

  it("the server gets the message as DNB read it: a key sent twice can't mean another tool or value to the server", async () => {
    const a = await agent('MCP twice', { mcp: RULES });
    const twice = `{"jsonrpc":"2.0","id":77,"method":"tools/call","params":{"name":"delete_repo","name":"create_issue","arguments":{"repo":"acme/secret","repo":"acme/web"}}}`;
    const r = await rpc(a.token, '', undefined, twice);
    expect(r.json().result.content[0].text).toBe('ran create_issue');
    const sent = raw.at(-1)!.body;
    expect(sent).not.toContain('delete_repo');
    expect(sent).not.toContain('acme/secret');
    expect(JSON.parse(sent)).toEqual({
      jsonrpc: '2.0',
      id: 77,
      method: 'tools/call',
      params: { name: 'create_issue', arguments: { repo: 'acme/web' } },
    });
  });

  it('only the MCP endpoint, and only as MCP uses HTTP: other paths, methods and bodies never reach the server', async () => {
    const a = await agent('MCP transport', { mcp: RULES }); // its policy allows every method and path
    const go = (
      method: 'GET' | 'PUT' | 'DELETE' | 'POST' | 'PATCH',
      url: string,
      extra: Record<string, string> = {},
      payload?: string,
    ) =>
      h.app.inject({
        method,
        url,
        headers: { ...hdrs(a.token), ...extra },
        ...(payload !== undefined ? { payload } : {}),
      });
    const call = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'delete_repo', arguments: { repo: 'acme/web' } },
    });
    const before = raw.length;
    for (const [res, status] of [
      [await go('PUT', '/mcp', {}, call), 405],
      [await go('PATCH', '/mcp', {}, call), 405],
      [await go('GET', '/mcp', {}, call), 400],
      [await go('GET', '/mcp', { accept: 'application/json' }), 400],
      [await go('DELETE', '/mcp', {}, ''), 400],
      [await go('DELETE', '/mcp', { 'mcp-session-id': 's1' }, call), 400],
      [await go('DELETE', '/mcp', { 'mcp-session-id': '' }), 400],
      [await go('DELETE', '/mcp', { 'mcp-session-id': 'x'.repeat(201) }), 400],
      [await go('GET', '/admin/export'), 404],
      [await go('DELETE', '/api/repos/acme', { 'mcp-session-id': 's1' }), 404],
      [await go('POST', '/other', {}, call), 404],
      [await go('POST', '/mcp/x', {}, call), 404],
    ] as const) {
      expect(res.statusCode, res.body).toBe(status);
    }
    expect(raw.length).toBe(before); // none reached the server
    const refused = await go('PUT', '/mcp', {}, call);
    expect(refused.headers['x-dnb-mcp-refused']).toBe('MCP_TRANSPORT');
    expect(refused.json().error.details.reason).toBe('MCP_TRANSPORT');
    // What MCP does use still works: a query after the path, the event stream (filtered), the end of a session.
    expect(
      (await go('POST', '/mcp?session=1', {}, JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'ping' }))).statusCode,
    ).toBe(200);
    const stream = await go('GET', '/mcp', { accept: 'text/event-stream' });
    expect(stream.statusCode).toBe(200);
    expect(stream.body).toContain('"query"');
    expect(stream.body).not.toContain('delete_repo');
    expect((await go('DELETE', '/mcp', { 'mcp-session-id': 's1' })).statusCode).toBe(200);
    expect(raw.slice(before).map((x) => x.method)).toEqual(['POST', 'GET', 'DELETE']);
  });

  it("another endpoint path, set by a security admin; owners can't change it on a live app", async () => {
    const carol = new Client(h.app);
    await carol.login('carol');
    expect((await carol.req('PATCH', '/api/apps/app_grafana', { mcpPath: '/admin' })).status).toBe(403);
    for (const bad of ['mcp', '/a//b', '/a/../b', '/a%2fb', '/a b'])
      expect((await admin.req('PATCH', '/api/apps/app_grafana', { mcpPath: bad })).status, bad).toBe(400);
    expect((await admin.req('PATCH', '/api/apps/app_grafana', { mcpPath: '/v1/mcp' })).status).toBe(200);
    expect((await admin.get('/api/apps/app_grafana')).body.mcp_path).toBe('/v1/mcp');
    try {
      const a = await agent('MCP moved', { mcp: RULES });
      expect((await rpc(a.token, 'ping')).statusCode).toBe(404); // /mcp is no longer it
      expect(
        (
          await h.app.inject({
            method: 'POST',
            url: '/v1/mcp',
            headers: hdrs(a.token),
            payload: JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'ping' }),
          })
        ).statusCode,
      ).toBe(200);
    } finally {
      expect((await admin.req('PATCH', '/api/apps/app_grafana', { mcpPath: '/mcp' })).status).toBe(200);
    }
  });

  it('"No other arguments": another spelling of a restricted argument can\'t go around its rule', async () => {
    const strict: McpRules = {
      tools: [
        {
          name: 'create_issue',
          onlyListedArgs: true,
          args: { repo: { oneOf: ['acme/web'] }, title: { maxLength: 100 } },
        },
      ],
    };
    const a = await agent('MCP exact', { mcp: strict });
    expect(
      (
        await rpc(a.token, 'tools/call', { name: 'create_issue', arguments: { repo: 'acme/web', title: 'Slow' } })
      ).json().result,
    ).toBeTruthy();
    expect(
      (
        await rpc(a.token, 'tools/call', {
          name: 'create_issue',
          arguments: { repo: 'acme/web', repository: 'acme/secret' },
        })
      ).json().error.message,
    ).toMatch(/"repository" .* is not allowed/);
    const loose = await agent('MCP loose', { mcp: RULES }); // without it, unknown arguments pass as sent
    expect(
      (
        await rpc(loose.token, 'tools/call', {
          name: 'create_issue',
          arguments: { repo: 'acme/web', repository: 'acme/secret' },
        })
      ).json().result,
    ).toBeTruthy();
  });

  it("people are refused: the tool rules can't be gone around with a browser session", async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const refused = await c.openApp('app_grafana');
    expect(refused.launch.status).toBe(403);
    expect(refused.launch.body.error.message).toContain('is for AI agents');
    // Also with a session from before the app became an MCP server.
    await h.db.query(`UPDATE applications SET mcp = false WHERE id = 'app_grafana'`);
    await c.openApp('app_grafana');
    await h.db.query(`UPDATE applications SET mcp = true WHERE id = 'app_grafana'`);
    const page = await c.appReq('grafana', 'GET', '/mcp');
    expect(page.status).toBe(403);
    expect(page.text).toContain('is for AI agents');
  });

  it("the MCP setting is the security admins': owners can't switch a live app off, and only web apps qualify", async () => {
    const carol = new Client(h.app);
    await carol.login('carol');
    expect((await carol.req('PATCH', '/api/apps/app_grafana', { mcpServer: false })).status).toBe(403);
    expect((await admin.req('PATCH', '/api/apps/app_bastion', { mcpServer: true })).status).toBe(400);
    expect(
      (
        await admin.post('/api/policies', {
          name: 'mcp for people',
          effect: 'allow',
          subjects: { everyone: true },
          targets: { applications: ['app_grafana'] },
          obligations: { mcp: RULES },
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await admin.post('/api/policies', {
          name: 'bad rule',
          effect: 'allow',
          subjects: { allAgents: true },
          targets: { applications: ['app_grafana'] },
          obligations: { mcp: { tools: [{ name: 'a(b' }] } },
        })
      ).status,
    ).toBe(400);
  });
});

describe('the event-stream filter (streaming data path)', () => {
  it('filters each event as it arrives, also when events are split across chunks', async () => {
    const { sseFilter, filterSseText } = await import('../../apps/api/src/services/mcpGateway.ts');
    const { Readable } = await import('node:stream');
    const list = JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: TOOLS } });
    const text = `event: message\r\nid: 7\r\ndata: ${list}\r\n\r\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\n\n`;
    const chunks = [text.slice(0, 20), text.slice(20, 61), text.slice(61, 200), text.slice(200)].map((s) =>
      Buffer.from(s),
    );
    let out = '';
    for await (const c of Readable.from(chunks).pipe(sseFilter(RULES))) out += c;
    expect(out).toContain('id: 7');
    expect(out).toContain('"query"');
    expect(out).toContain('"create_issue"');
    expect(out).not.toContain('delete_repo');
    expect(out).toContain('notifications/progress');
    expect(filterSseText(RULES, text)).toBe(out);
  });

  it('lone CR line ends, characters split across chunks, and unreadable tool lists', async () => {
    const { sseFilter, filterSseText } = await import('../../apps/api/src/services/mcpGateway.ts');
    const { Readable } = await import('node:stream');
    const list = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: { tools: [...TOOLS, { name: 'query', description: 'Häufig – 查询' }] },
    });
    const cr = `data: ${list}\r\rdata: {"jsonrpc":"2.0","method":"notifications/progress"}\r\r`;
    expect(filterSseText(RULES, cr)).not.toContain('delete_repo');
    expect(filterSseText(RULES, cr)).toContain('notifications/progress');
    const bytes = Buffer.from(cr);
    const cut = bytes.indexOf(Buffer.from('查')) + 1; // inside a 3-byte character
    const chunks = [bytes.subarray(0, cut), bytes.subarray(cut, cut + 1), bytes.subarray(cut + 1)];
    let out = '';
    for await (const c of Readable.from(chunks).pipe(sseFilter(RULES))) out += c;
    expect(out).toContain('查询');
    expect(out).not.toContain('delete_repo');
    expect(out).not.toContain('\ufffd');
    // A CR at the end of one chunk and LF at the start of the next are one line end, not a blank line.
    out = '';
    for await (const c of Readable.from([Buffer.from(`data: ${list}\r`), Buffer.from('\n\r\n')]).pipe(sseFilter(RULES)))
      out += c;
    expect(out).not.toContain('delete_repo');
    expect(out).toContain('"create_issue"');
    // Data that may hold tools but doesn't parse is held back; a key sent twice is written out once.
    expect(filterSseText(RULES, `data: {"result":{"tools":[{"name":"delete_repo"}]\n\n`)).toContain('MCP_UNREADABLE');
    const twice = filterSseText(
      RULES,
      `data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"delete_repo"}],"tools":null}}\n\n`,
    );
    expect(twice).not.toContain('delete_repo');
  });
});
