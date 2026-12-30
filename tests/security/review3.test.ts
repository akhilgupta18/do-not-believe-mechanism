/**
 * Third security review (after enterprise steps 2-7). Each test is an attack against the new code;
 * all must fail (be refused) for the suite to pass.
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

const basic = (id: string, s: string) => `Basic ${Buffer.from(`${id}:${s}`).toString('base64')}`;
async function agentWith(name: string, policy: object) {
  const ag = (await admin.post('/api/agents', { name, requireDpop: false })).body;
  const p = await admin.post('/api/policies', {
    name: `${name} policy`,
    effect: 'allow',
    subjects: { agents: [ag.id] },
    ...policy,
  });
  expect(p.status, JSON.stringify(p.body)).toBe(201);
  const t = await h.app.inject({
    method: 'POST',
    url: '/oauth2/token',
    payload: 'grant_type=client_credentials',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basic(ag.credential.clientId, ag.credential.clientSecret),
    },
  });
  return { id: ag.id as string, token: t.json().access_token as string };
}
const call = (alias: string, method: string, url: string, tok: string) =>
  h.app.inject({
    method: method as 'GET',
    url,
    headers: { host: `${alias}.apps.localhost:8080`, 'proxy-authorization': `Bearer ${tok}` },
    payload: ['GET', 'HEAD'].includes(method) ? undefined : '{}',
  });

describe('agent per-API rules cannot be bypassed', () => {
  it('dot-segments, encoded traversal, encoded slashes and double slashes are refused (never reach the app)', async () => {
    const a = await agentWith('Path bot', {
      targets: { applications: ['app_grafana'] },
      conditions: { apiRules: { methods: ['GET'], pathPrefixes: ['/api/public'] } },
    });
    const served = fc.served.length;
    for (const p of [
      '/api/public/../admin',
      '/api/public/%2e%2e/admin',
      '/api/public/%2E%2E/admin',
      '/api/public/..%2fadmin',
      '/api/public%2f..%2fadmin',
      '/api/public/.%2e/admin',
      '/api/public\\..\\admin',
    ]) {
      const r = await call('grafana', 'GET', p, a.token);
      expect(r.statusCode, p).toBeGreaterThanOrEqual(400);
    }
    expect(fc.served.length).toBe(served); // nothing reached the upstream app
    expect((await call('grafana', 'GET', '/api/public/ok', a.token)).statusCode).toBe(200);
    // Literal forms that HTTP clients normalise before sending, but raw-socket attackers can send:
    const { canonicalAgentPath } = await import('../../packages/policy/src/index.ts');
    for (const p of [
      '/api/public//../admin',
      '/api/public/./../admin',
      '/api/public/../admin',
      '/a//b',
      '/a/./b',
      '/a/b/..',
      '/a%00b',
      'relative',
    ])
      expect(canonicalAgentPath(p), p).toBeNull();
    expect(canonicalAgentPath('/api/%61dmin?x=1')).toBe('/api/admin');
  });

  it('deny rules cannot be dodged with case or encoding tricks', async () => {
    const a = await agentWith('Deny bot', { targets: { applications: ['app_grafana'] } });
    await admin.post('/api/policies', {
      name: 'no admin',
      effect: 'deny',
      subjects: { agents: [a.id] },
      targets: { applications: ['app_grafana'] },
      conditions: { apiRules: { pathPrefixes: ['/api/admin'] } },
    });
    for (const p of ['/api/admin/users', '/API/admin/users', '/api/Admin', '/api/%61dmin/users', '/api//admin/users']) {
      expect((await call('grafana', 'GET', p, a.token)).statusCode, p).toBeGreaterThanOrEqual(400);
    }
    expect((await call('grafana', 'GET', '/api/other', a.token)).statusCode).toBe(200);
  });

  it('non-standard methods (WebDAV etc.) count as writes for read-only agents', async () => {
    const a = await agentWith('RO bot', {
      targets: { applications: ['app_grafana'] },
      obligations: { readOnly: true },
    });
    expect((await call('grafana', 'GET', '/x', a.token)).statusCode).toBe(200);
    const served = fc.served.length;
    for (const m of ['MOVE', 'COPY', 'MKCOL', 'PROPPATCH', 'LOCK', 'PURGE']) {
      expect((await call('grafana', m, '/x', a.token)).statusCode, m).toBeGreaterThanOrEqual(400);
    }
    expect(fc.served.length).toBe(served);
    const { agentAction } = await import('../../packages/policy/src/index.ts');
    for (const m of ['MOVE', 'COPY', 'MKCOL', 'PROPPATCH', 'LOCK', 'PURGE', 'TRACE'])
      expect(agentAction(m), m).toBe('write');
  });

  it('an HTTP-scoped agent policy does not open raw TCP tunnels', async () => {
    const a = await agentWith('HTTP-only bot', {
      targets: { all: true },
      conditions: { apiRules: { methods: ['GET'], pathPrefixes: ['/api/tickets'] } },
    });
    const { WebSocket } = await import('ws');
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    const port = (h.app.server.address() as { port: number }).port;
    const ws = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=echo`, {
      headers: { authorization: `Bearer ${a.token}` },
    });
    const code = await new Promise<number>((r) => ws.once('close', (c) => r(c)));
    expect(code).toBe(4403);
  });
});

describe('budgets cover every kind of traffic', () => {
  it("a tenant's request budget also counts proxied app traffic and agent calls", async () => {
    const a = await agentWith('Budget bot', { targets: { applications: ['app_grafana'] } });
    await h.db.query(
      `UPDATE tenants SET quotas = '{"requestsPerMinute": 60}'::jsonb WHERE id = 'tnt_demo0000000000000000000000000'`,
    );
    h.app.deps.tenantLimiter.forget('tnt_demo0000000000000000000000000');
    try {
      let limited = 0;
      await clearOfMinuteEnd();
      for (let i = 0; i < 70; i++) if ((await call('grafana', 'GET', '/x', a.token)).statusCode === 429) limited++;
      expect(limited).toBeGreaterThan(0);
    } finally {
      await h.db.query(`UPDATE tenants SET quotas = '{}'::jsonb WHERE id = 'tnt_demo0000000000000000000000000'`);
      h.app.deps.tenantLimiter.forget('tnt_demo0000000000000000000000000');
    }
  });
});

describe('privacy and enumeration', () => {
  it('agent audit records keep the path but not query-string values (tokens, PII)', async () => {
    const a = await agentWith('Query bot', { targets: { applications: ['app_grafana'] } });
    expect((await call('grafana', 'GET', '/search?q=salary+of+ceo&api_key=SECRET123', a.token)).statusCode).toBe(200);
    const ev = await h.db.one<{ details: { path: string } }>(
      `SELECT details FROM audit_events WHERE actor_id = $1 AND action = 'agent.request' ORDER BY seq DESC LIMIT 1`,
      [a.id],
    );
    expect(ev!.details.path).toBe('/search?q=…&api_key=…');
    expect(JSON.stringify(ev)).not.toContain('SECRET123');
  });

  it('sign-in discovery (organization by email domain) is rate-limited', async () => {
    const p = await createHarness({ env: 'development', signInDiscoveryMissesPerMinute: 30 } as never);
    try {
      // Multi-tenant deployment (with a single tenant, discovery answers the same org for everything:
      // nothing to enumerate). Lookups that find no organization are throttled per source IP.
      const { createTenant } = await import('../../apps/api/src/services/tenant.ts');
      await createTenant(p.db, { name: 'Globex', slug: 'globex-r3', adminEmail: 'root@globex.test', actor: 'test' });
      let limited = false;
      await clearOfMinuteEnd();
      for (let i = 0; i < 40 && !limited; i++)
        limited =
          (await p.app.inject({ method: 'GET', url: `/api/auth/providers?email=x${i}@probe${i}.test` })).statusCode ===
          429;
      expect(limited).toBe(true);
    } finally {
      await p.close();
    }
  });
});
