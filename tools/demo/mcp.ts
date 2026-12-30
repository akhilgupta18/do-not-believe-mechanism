/**
 * Demo: an AI agent uses an MCP server (Model Context Protocol) through Do Not Believe (`make demo-mcp`).
 * On this machine only, no Docker: the real API, a real connector, a small MCP server and an agent
 * that proves its own key on every request (DPoP).
 *
 *   API         http://localhost:8080                 the real API, demo data in memory
 *   MCP server  http://127.0.0.1:8028/mcp             orders and repositories; four tools; reached only through the connector
 *   the agent   http://orders-mcp.apps.localhost:8080/mcp   what the agent calls: DNB decides on every message
 *
 * It plays the agent's session and checks every step, then stays up so you can look at the audit log yourself.
 *   --once       exit when done
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { Connector } from '../../apps/connector/src/connector.ts';
import { Client, createHarness, type Harness } from '../../tests/helpers/harness.ts';
import { DnbAgent } from '../../docs/examples/dnb-agent.mjs';
import { CONSOLE, must, ok, step, waitFor } from './lib.ts';

const { values: opt } = parseArgs({ options: { once: { type: 'boolean', default: false } } });
const MCP_PORT = 8028;
const ALIAS = 'orders-mcp';

// ---- The MCP server: JSON-RPC over HTTP; tools/list is answered as an event stream, like many servers do ----
const TOOLS = [
  {
    name: 'query_orders',
    description: 'Run SQL against the orders database',
    inputSchema: { type: 'object', properties: { sql: { type: 'string' } }, required: ['sql'] },
  },
  { name: 'list_repos', description: 'List repositories', inputSchema: { type: 'object', properties: {} } },
  {
    name: 'create_issue',
    description: 'Open an issue',
    inputSchema: { type: 'object', properties: { repo: { type: 'string' }, title: { type: 'string' } } },
  },
  {
    name: 'delete_repo',
    description: 'Delete a repository',
    inputSchema: { type: 'object', properties: { repo: { type: 'string' } } },
  },
];
const served: string[] = [];
const mcp = createServer((req, res) => {
  let raw = '';
  req.on('data', (d) => {
    raw += d;
  });
  req.on('end', () => {
    const m = JSON.parse(raw || '{}') as {
      id?: number;
      method?: string;
      params?: { name?: string; arguments?: Record<string, string> };
    };
    served.push(m.method === 'tools/call' ? `tools/call ${m.params?.name}` : (m.method ?? '?'));
    if (m.id === undefined) {
      res.writeHead(202).end();
      return;
    } // a notification
    const result =
      m.method === 'initialize'
        ? {
            protocolVersion: '2025-06-18',
            capabilities: { tools: {} },
            serverInfo: { name: 'orders-and-repos', version: '1.0' },
          }
        : m.method === 'tools/list'
          ? { tools: TOOLS }
          : {
              content: [
                {
                  type: 'text',
                  text:
                    m.params?.name === 'query_orders'
                      ? '42 orders'
                      : m.params?.name === 'list_repos'
                        ? 'acme/web, acme/api'
                        : `done: ${m.params?.name}`,
                },
              ],
            };
    const body = JSON.stringify({ jsonrpc: '2.0', id: m.id, result });
    if (m.method === 'tools/list')
      res.writeHead(200, { 'content-type': 'text/event-stream' }).end(`event: message\ndata: ${body}\n\n`);
    else res.writeHead(200, { 'content-type': 'application/json' }).end(body);
  });
});

let h: Harness | undefined;
let connector: Connector | undefined;
const state = mkdtempSync(join(tmpdir(), 'dnb-demo-mcp-'));
async function main() {
  await new Promise<void>((r, x) => {
    mcp.once('error', x);
    mcp.listen(MCP_PORT, '127.0.0.1', () => r());
  });
  h = await createHarness({
    publicUrl: CONSOLE,
    webOrigin: CONSOLE,
    ...(process.env.DEMO_DEBUG ? { logLevel: 'warn' } : {}),
  });
  // This machine only: the demo admin's password is public, and the connector below reaches whatever this computer can.
  await h.app.listen({ port: 8080, host: 'localhost' }); // Fastify listens on both ::1 and 127.0.0.1 for this name
  const admin = new Client(h.app);
  await admin.login('admin');

  step('1. The MCP server, published as an app and marked as an MCP server');
  const app = await admin.post('/api/apps', {
    name: 'Orders MCP',
    appType: 'web',
    internalHost: '127.0.0.1',
    internalPort: MCP_PORT,
    protocol: 'http',
    publicAlias: ALIAS,
    sensitivity: 'medium',
    connectorGroupId: 'cg_hq',
    mcpServer: true,
  });
  must(app, 'create the app');
  must(await admin.post(`/api/apps/${app.body.id}/publish`), 'publish it');
  connector = new Connector({
    controlPlaneUrl: CONSOLE,
    enrollmentToken: h.enrollmentToken,
    stateDir: state,
    log: process.env.DEMO_DEBUG ? undefined : () => undefined,
  });
  await connector.start();
  await waitFor('the connector', () => (h!.app.deps.streams.local().length > 0 ? true : undefined));
  ok('a real connector serves it; only agents can reach it');

  step('2. An agent with its own key, and its tool rules');
  const agent = await admin.post('/api/agents', { name: 'Orders analyst', requireDpop: true });
  must(agent, 'create the agent');
  must(
    await admin.post('/api/policies', {
      name: 'Orders analyst → Orders MCP',
      effect: 'allow',
      subjects: { agents: [agent.body.id] },
      targets: { applications: [app.body.id] },
      conditions: { apiRules: { methods: ['GET', 'POST', 'DELETE'] } },
      obligations: {
        mcp: {
          tools: [
            { name: 'query_orders', readOnly: true, args: { sql: { readOnlySql: true, required: true } } },
            { name: 'list_repos', readOnly: true },
            { name: 'create_issue', args: { repo: { oneOf: ['acme/web'] }, title: { maxLength: 80 } } },
          ],
        },
      },
    }),
    'its policy',
  );
  ok(
    'query_orders (read-only SQL), list_repos, create_issue (acme/web only); delete_repo is not named, so it is refused and hidden',
  );

  step("3. The agent's session");
  const dnb = new DnbAgent({
    url: CONSOLE,
    clientId: agent.body.credential.clientId,
    clientSecret: agent.body.credential.clientSecret,
  });
  const url = `http://${ALIAS}.apps.localhost:8080/mcp`;
  let id = 0;
  const rpc = async (method: string, params?: object) => {
    const r = await dnb.fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, ...(params ? { params } : {}) }),
    });
    const text = await r.text();
    if (!r.headers.get('content-type')?.match(/json|event-stream/))
      throw new Error(`${method}: HTTP ${r.status} ${/<h1>([^<]{0,200})<\/h1>/.exec(text)?.[1] ?? text.slice(0, 200)}`);
    return JSON.parse(
      r.headers.get('content-type')?.includes('event-stream')
        ? text
            .split('\n')
            .find((l) => l.startsWith('data: '))!
            .slice(6)
        : text,
    ) as { result?: { tools?: { name: string }[]; content?: { text: string }[] }; error?: { message: string } };
  };
  const init = await rpc('initialize', {
    protocolVersion: '2025-06-18',
    capabilities: {},
    clientInfo: { name: 'demo-agent', version: '1' },
  });
  if (!init.result) throw new Error(`initialize: ${JSON.stringify(init)}`);
  ok('initialize: connected to the MCP server through DNB');
  const tools = (await rpc('tools/list')).result?.tools?.map((t) => t.name) ?? [];
  if (tools.join() !== 'query_orders,list_repos,create_issue') throw new Error(`tools/list showed ${tools.join()}`);
  ok(`tools/list: the server offers 4 tools, the agent sees ${tools.length}: ${tools.join(', ')}`);
  const calls: [string, object, boolean][] = [
    ['query_orders', { sql: 'SELECT count(*) FROM orders' }, true],
    ['query_orders', { sql: 'DELETE FROM orders' }, false],
    ['list_repos', {}, true],
    ['create_issue', { repo: 'acme/web', title: 'Checkout is slow' }, true],
    ['create_issue', { repo: 'acme/payroll', title: 'x' }, false],
    ['delete_repo', { repo: 'acme/web' }, false],
  ];
  for (const [name, args, allowed] of calls) {
    const r = await rpc('tools/call', { name, arguments: args });
    const got = !!r.result;
    if (got !== allowed)
      throw new Error(
        `${name} ${JSON.stringify(args)}: expected ${allowed ? 'allowed' : 'refused'}, got ${JSON.stringify(r)}`,
      );
    ok(
      `${name} ${JSON.stringify(args)}: ${got ? `→ ${r.result!.content?.[0]?.text}` : `refused: ${r.error!.message}`}`,
    );
  }
  const reached = served.filter((s) => s.startsWith('tools/call'));
  if (reached.join() !== 'tools/call query_orders,tools/call list_repos,tools/call create_issue')
    throw new Error(`the server saw ${reached.join()}`);
  ok(`the MCP server only ever saw the allowed calls: ${reached.length} of ${calls.length}`);

  step('4. Every tool call is in the audit log');
  const log = await h.db.query<{ result: string; tool: string }>(
    `SELECT result, details->>'tool' AS tool FROM audit_events WHERE action = 'agent.mcp_tool_call' ORDER BY seq`,
  );
  if (log.length !== calls.length) throw new Error(`${log.length} audit events for ${calls.length} calls`);
  ok(log.map((l) => `${l.tool} ${l.result}`).join(' · '));

  if (opt.once) return;
  console.log(
    `\nEverything checked. The API stays up at ${CONSOLE}; the agent's calls are in its audit log (action agent.mcp_tool_call). Ctrl-C stops it.`,
  );
  await new Promise(() => undefined);
}

const stop = async () => {
  connector?.stop();
  mcp.close();
  await h?.close();
  rmSync(state, { recursive: true, force: true });
};
main().then(stop, async (e) => {
  console.error(`\nFAILED: ${e instanceof Error ? e.message : e}`);
  await stop();
  process.exit(1);
});
for (const s of ['SIGINT', 'SIGTERM'] as const) process.on(s, () => void stop().then(() => process.exit(0)));
