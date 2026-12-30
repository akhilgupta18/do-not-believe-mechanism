/** Fixes of the review of 2026-12-22 on the way to an app: places given back, refused writes, policies, audit size. */
import { MAX_PERSON_REQUESTS } from '../../apps/api/src/routes/appProxy.ts';
import net from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import { Client, createHarness, FakeConnector, launchTcp, type Harness } from '../helpers/harness.ts';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { AuditLog, MAX_DETAILS } from '../../apps/api/src/lib/audit.ts';
import { clipArgs } from '../../apps/api/src/services/mcpGateway.ts';
import { upstreamFailure } from '../../apps/api/src/services/proxy/rules.ts';

let h: Harness;
let fc: FakeConnector;
let port = 0;
let headers: Record<string, string> = {};
const HOST = 'grafana.apps.localhost:8080';
beforeAll(async () => {
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    appSessionRatePerMinute: 1_000_000,
    reverifySeconds: 30,
  });
  fc = new FakeConnector(h.app, () => ({
    ok: true,
    status: 200,
    headers: { 'content-type': 'text/html', ...headers },
    body: 'ok',
  }));
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as { port: number }).port;
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
const as = async (w: string) => {
  const c = new Client(h.app);
  await c.login(w);
  return c;
};
const alice = async () => {
  const c = await as('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  return c;
};
const app = (c: Client, method = 'GET', path = '/', extra: Record<string, string> = {}, body?: unknown) =>
  c.req(method, path, body, { host: HOST, 'x-csrf-token': '', ...extra });
const tcpApp = async () =>
  (await h.db.one<{ id: string }>(
    `SELECT id FROM applications WHERE app_type = 'database' AND deleted_at IS NULL LIMIT 1`,
  ))!.id;

describe('requests to an app', () => {
  it('a visitor who leaves while access is checked gives the place back', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    expect((await app(c)).status).toBe(200);
    const one = h.db.one.bind(h.db);
    let slow = 0;
    (h.db as { one: unknown }).one = async (sql: string, p?: unknown[]) => {
      if (/FROM access_sessions s JOIN users/.test(sql)) {
        slow++;
        await new Promise((r) => setTimeout(r, 15));
      }
      return one(sql, p);
    };
    try {
      // Until enough of them left at the moment this is about, however fast this computer is: more than one person may have open.
      const until = Date.now() + 50_000;
      while (slow < MAX_PERSON_REQUESTS + 10 && Date.now() < until) {
        authCache(h.db).clear();
        await new Promise<void>((res) => {
          const s = net.connect(port, '127.0.0.1', () => {
            s.write(`GET / HTTP/1.1\r\nHost: ${HOST}\r\nCookie: ${c.cookieHeader()}\r\n\r\n`, () =>
              setTimeout(() => {
                s.destroy();
                res();
              }, 6),
            );
          });
          s.on('error', () => undefined);
        });
        await new Promise((r) => setTimeout(r, 16));
      }
    } finally {
      (h.db as { one: unknown }).one = one;
    }
    expect(slow).toBeGreaterThan(MAX_PERSON_REQUESTS);
    await new Promise((r) => setTimeout(r, 300));
    expect((await app(c)).status).toBe(200);
  }, 60_000);
  it('a write from another site is refused, also one dressed up as a GET', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    expect((await app(c, 'GET', '/x?_method=DELETE', { 'sec-fetch-site': 'cross-site' })).status).toBe(403);
    expect((await app(c, 'GET', '/x', { 'sec-fetch-site': 'cross-site' })).status).toBe(200);
  });
  it('an app cannot clear the cookies of the console and other apps', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    headers = { 'clear-site-data': '"cache", "cookies"' };
    expect((await app(c)).headers['clear-site-data']).toBe('"cache"');
    headers = { 'clear-site-data': '"*"' };
    expect((await app(c)).headers['clear-site-data']).toBeUndefined();
    headers = {};
  });
  it('OPTIONS reaches the app; a WebSocket needs a streaming connector, and says so in its handshake', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    const pre = await app(c, 'OPTIONS', '/api', { origin: `http://${HOST}`, 'access-control-request-method': 'PUT' });
    expect(pre.status).toBe(200);
    expect(fc.served.at(-1)).toMatchObject({ method: 'OPTIONS', path: '/api' });
    const status = await new Promise((res) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/live`, { headers: { host: HOST, cookie: c.cookieHeader() } });
      ws.on('unexpected-response', (_q, r) => res(r.statusCode));
      ws.on('open', () => res('opened'));
      ws.on('error', () => undefined);
    });
    expect(status).toBe(503);
  });
  it('working in an app keeps the console session from going idle', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    await h.db.query(
      `UPDATE user_sessions SET last_seen_at = now() - interval '40 minutes' WHERE user_id = 'usr_alice'`,
    );
    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now + 31_000); // at most one note every 30 s
    c.cookies = new Map([...c.cookies].filter(([k]) => k === 'dnb_app')); // as a browser: the console's cookies stay with the console
    try {
      expect((await app(c)).status).toBe(200);
    } finally {
      clock.mockRestore();
    }
    await new Promise((r) => setTimeout(r, 100));
    expect(
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int n FROM user_sessions WHERE user_id = 'usr_alice' AND last_seen_at > now() - interval '1 minute'`,
      ))!.n,
    ).toBe(1);
  });
});

describe('policies at the gateway', () => {
  const named = async (admin: Client, o: object) =>
    admin.post('/api/policies', {
      name: `r19 ${Math.random()}`,
      effect: 'allow',
      subjects: { users: ['usr_alice'] },
      targets: { applications: ['app_grafana'] },
      ...o,
    });
  it('someone who may only read keeps the session when an app posts something', async () => {
    const admin = await as('admin');
    const p = await named(admin, { effect: 'deny', actions: ['write'], priority: 1 });
    expect(p.status).toBe(201);
    try {
      const c = await alice();
      await c.openApp('app_grafana');
      expect([(await app(c)).status, (await app(c, 'POST', '/save', {}, {})).status, (await app(c)).status]).toEqual([
        200, 403, 200,
      ]);
    } finally {
      await admin.del(`/api/policies/${p.body.id}`);
    }
  });
  it('temporary access ends at its end, also between two checks', async () => {
    const p = await named(await as('admin'), { priority: 0 });
    await h.db.query(`UPDATE policies SET enabled = false WHERE effect = 'allow' AND id <> $1`, [p.body.id]);
    try {
      const c = await alice();
      await h.db.query(`UPDATE policies SET expires_at = now() + interval '1 hour' WHERE id = $1`, [p.body.id]);
      await c.openApp('app_grafana');
      expect((await app(c)).status).toBe(200);
      // The end is set once the app is open: how long that takes says nothing.
      await h.db.query(`UPDATE policies SET expires_at = now() + interval '1 second' WHERE id = $1`, [p.body.id]);
      await new Promise((r) => setTimeout(r, 1300));
      expect((await app(c)).status).not.toBe(200);
    } finally {
      await h.db.query(`DELETE FROM policy_bindings WHERE policy_id = $1`, [p.body.id]);
      await h.db.query(`DELETE FROM policies WHERE id = $1`, [p.body.id]);
      await h.db.query(`UPDATE policies SET enabled = true`);
    }
  });
  it('a policy can still be switched off after a group it names is gone; its group can go once the policy has', async () => {
    const admin = await as('admin');
    const g = await admin.post('/api/groups', { name: 'r19 gone' });
    const p = await named(admin, { subjects: { groups: [g.body.id] } });
    expect((await admin.del(`/api/groups/${g.body.id}`)).status).toBe(200);
    const body = {
      name: 'r19 off',
      effect: 'allow',
      subjects: { groups: [g.body.id] },
      targets: { applications: ['app_grafana'] },
      enabled: false,
    };
    expect((await admin.patch(`/api/policies/${p.body.id}`, body)).status).toBe(200);
    expect(
      (await admin.patch(`/api/policies/${p.body.id}`, { ...body, subjects: { groups: ['grp_nope'] } })).status,
    ).toBe(400);
    const g2 = await admin.post('/api/groups', { name: 'r19 denied' });
    const d = await named(admin, { effect: 'deny', subjects: { groups: [g2.body.id] } });
    expect((await admin.del(`/api/groups/${g2.body.id}`)).status).toBe(409);
    await admin.del(`/api/policies/${d.body.id}`);
    expect((await admin.del(`/api/groups/${g2.body.id}`)).status).toBe(200);
  });
  it('an app changed while its policy request waits: the request is withdrawn, not approved for another address', async () => {
    const carol = await as('carol');
    const admin = await as('admin');
    const d = await carol.post('/api/apps', {
      name: 'R19 Menu',
      appType: 'web',
      internalHost: 'menu.corp.test',
      publicAlias: 'r19-menu',
      connectorGroupId: 'cg_hq',
      sensitivity: 'low',
      protocol: 'http',
      requestsEnabled: true,
      requestMaxMinutes: 60,
    });
    expect(
      await h.db.one(`SELECT protocol, requests_enabled, request_max_minutes FROM applications WHERE id = $1`, [
        d.body.id,
      ]),
    ).toEqual({ protocol: 'http', requests_enabled: true, request_max_minutes: 60 });
    const p = await carol.post('/api/policies/requests', {
      name: 'Everyone sees the menu',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { applications: [d.body.id] },
    });
    const sw = await carol.patch(`/api/apps/${d.body.id}`, { internalHost: 'payroll.corp.test' });
    expect(sw.body.requestsWithdrawn).toBe(1);
    expect((await admin.post(`/api/policies/${p.body.id}/approve`)).status).toBe(404);
    expect((await carol.patch(`/api/apps/${d.body.id}`, { protocol: 'gopher' })).status).toBe(400);
    await h.db.query(
      `UPDATE applications SET connector_group_id = (SELECT id FROM connector_groups LIMIT 1) WHERE id = $1`,
      [d.body.id],
    );
  });
  it('requests: read-only only where it can be kept, and nothing is approved for an app nobody can open', async () => {
    const id = await tcpApp();
    await h.db.query(`UPDATE applications SET requests_enabled = true, status = 'published' WHERE id = $1`, [id]);
    const c = await as('erin');
    expect(
      (await c.post(`/api/portal/apps/${id}/requests`, { reason: 'incident 123', minutes: 60, readOnly: true })).status,
    ).toBe(400);
    const r = await c.post(`/api/portal/apps/${id}/requests`, { reason: 'incident 123', minutes: 60 });
    expect(r.status).toBe(201);
    await h.db.query(`UPDATE applications SET status = 'decommissioned' WHERE id = $1`, [id]);
    expect((await (await as('admin')).post(`/api/access-requests/${r.body.id}/approve`)).status).toBe(409);
    await h.db.query(`UPDATE applications SET status = 'published' WHERE id = $1`, [id]);
  });
  it("an owner learns nobody's risk score from the simulator", async () => {
    const own = (await h.db.one<{ id: string }>(
      `SELECT id FROM applications WHERE owner_user_id = 'usr_carol' AND status = 'published' AND app_type = 'web' LIMIT 1`,
    ))!.id;
    await h.db.query(
      `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) SELECT 'risk_r19', tenant_id, id, 'test', 'high', 'x', 'test' FROM users WHERE id = 'usr_alice'`,
    );
    const draft = {
      name: 'probe',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { applications: [own] },
      conditions: { maxRiskScore: 10 },
      priority: 0,
    };
    const r = await (await as('carol')).post('/api/policies/simulate', { userId: 'usr_alice', appId: own, draft });
    expect(r.status).toBe(200);
    expect(JSON.stringify(r.body)).not.toMatch(/unusual activity|risk score (?!0)\d/i);
    await h.db.query(`DELETE FROM risk_signals WHERE id = 'risk_r19'`);
  });
  it('the preview shows what a rule about writing changes', async () => {
    const r = await (
      await as('admin')
    ).post('/api/policies/impact', {
      draft: {
        name: 'no writes',
        effect: 'deny',
        actions: ['write'],
        subjects: { everyone: true },
        targets: { all: true },
        priority: 1,
      },
    });
    expect(r.status).toBe(200);
    expect(r.body.changes.filter((x: { reason: string }) => x.reason.startsWith('To write: ')).length).toBeGreaterThan(
      0,
    );
  });
});

it('a certificate is also asked for before a database code is given out', async () => {
  const c = await alice();
  const id = (await h.db.one<{ id: string }>(
    `SELECT id FROM applications WHERE app_type = 'ssh' AND deleted_at IS NULL LIMIT 1`,
  ))!.id;
  await (
    await as('admin')
  ).post('/api/policies', {
    name: 'r19 ssh',
    effect: 'allow',
    subjects: { users: ['usr_alice'] },
    targets: { applications: [id] },
  });
  await h.db.query(
    `UPDATE applications SET sensitivity = 'low', status = 'published', connector_group_id = 'cg_hq' WHERE id = $1`,
    [id],
  );
  const before = await launchTcp(c, id);
  await h.db.query(
    `UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{posture}', COALESCE(settings->'posture', '{}'::jsonb) || '{"requireBrowserCertificate":true}')`,
  );
  try {
    const r = await launchTcp(c, id);
    expect(r.status, `before: ${before.status} ${JSON.stringify(before.body)}`).toBe(403);
    expect(r.code).toBeUndefined();
    if (before.status === 201) expect(r.body.error.message).toMatch(/certificate/);
  } finally {
    await h.db.query(
      `UPDATE tenants SET settings = jsonb_set(settings, '{posture,requireBrowserCertificate}', 'false')`,
    );
  }
  expect(before.status).toBe(201);
});

describe('audit events have a size', () => {
  it('tool arguments and any other details are cut, the chain stays whole, and what matters is kept', async () => {
    const wide = (n: number): unknown =>
      n ? Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`k${i}`, wide(n - 1)])) : 'x'.repeat(300);
    expect(JSON.stringify(clipArgs(wide(3))).length).toBeLessThan(8000);
    expect(clipArgs({ a: 1, b: 'two' })).toEqual({ a: 1, b: 'two' });
    const log = new AuditLog(h.db);
    const tenantId = (await h.db.one<{ id: string }>(`SELECT id FROM tenants WHERE slug = 'demo'`))!.id;
    const id = await log.record({
      tenantId,
      actor: { type: 'agent', id: 'a', label: 'L'.repeat(9000) },
      action: 'test.big',
      result: 'success',
      reason: 'r'.repeat(9000),
      details: {
        tool: 'query',
        big: 'x'.repeat(900_000),
        ...Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`f${i}`, 'y'.repeat(300)])),
      },
    });
    const e = (await h.db.one<{ details: Record<string, unknown>; reason: string; actor_label: string }>(
      `SELECT details, reason, actor_label FROM audit_events WHERE id = $1`,
      [id],
    ))!;
    expect(JSON.stringify(e.details).length).toBeLessThanOrEqual(MAX_DETAILS);
    expect(e.details).toMatchObject({ truncated: true, tool: 'query' });
    expect(e.details.big).toBeUndefined();
    expect(e.reason.length + e.actor_label.length).toBeLessThan(4100);
    expect((await log.verify(tenantId)).ok).toBe(true);
  });
  it('a wrong protocol is named in the log', () => {
    expect(upstreamFailure('EPROTO', 'r').log).toMatch(/HTTPS or plain HTTP/);
  });
});
