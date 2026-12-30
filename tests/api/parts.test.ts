/** The two jobs of DNB run apart: signing in and the console here, the bytes of the apps there. One goes away, the other goes on. */
import { randomBytes } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { FastifyInstance, InjectOptions } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { buildApp } from '../../apps/api/src/app.ts';
import { loadConfig } from '../../apps/api/src/config.ts';
import { migrate, type Db } from '../../apps/api/src/db/index.ts';
import { seedDemo } from '../../apps/api/src/db/seed.ts';
import { ROUTE_DOCS } from '../../apps/api/src/lib/http.ts';
import { partOf, serves, TRAFFIC_PATHS } from '../../apps/api/src/services/parts.ts';
import { Connector } from '../../apps/connector/src/connector.ts';
import { Client, testDb } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

let db: Db;
let drop: () => Promise<void>;
let api: FastifyInstance;
let traffic: FastifyInstance;
let app: Server;
let connector: Connector;
let base = '';
/** What stands in front (apps/gateway, or the HTTPRoutes of the chart). */
const front = {
  inject: (o: InjectOptions) => {
    const host = String((o.headers as Record<string, string> | undefined)?.host ?? '');
    const to =
      host.includes('.apps.localhost') || TRAFFIC_PATHS.some((p) => String(o.url).startsWith(p)) ? traffic : api;
    return to.inject(o);
  },
  get deps() {
    return api.deps;
  },
} as unknown as FastifyInstance;
beforeAll(async () => {
  const key = randomBytes(32);
  const cfg = (o: object) =>
    loadConfig({
      demoMode: true,
      logLevel: 'silent',
      publicUrl: 'http://localhost:8080',
      webOrigin: 'http://localhost:5173',
      reverifySeconds: 0,
      encryptionKey: key,
      internalUrl: 'pending',
      ...o,
    });
  const t = await testDb();
  db = t.db;
  drop = t.drop;
  await migrate(db);
  const seed = (await seedDemo(db, cfg({}), { writeFiles: false })) as { enrollmentToken: string };
  api = await buildApp(cfg({ part: 'api' }), db, { jobs: false });
  traffic = await buildApp(cfg({ part: 'traffic' }), db, { jobs: false });
  for (const x of [api, traffic]) {
    await x.listen({ port: 0, host: '127.0.0.1' });
    x.deps.cluster.internalUrl = `http://127.0.0.1:${(x.server.address() as AddressInfo).port}`;
    await x.deps.cluster.beat();
  }
  base = traffic.deps.cluster.internalUrl!;
  app = createServer((q, r) => {
    r.end(`app saw ${q.headers['x-dnb-user-email']}`);
  });
  await new Promise<void>((r) => app.listen(0, '127.0.0.1', r));
  await db.query(`UPDATE applications SET internal_port = $1 WHERE id = 'app_wiki'`, [
    (app.address() as AddressInfo).port,
  ]);
  connector = new Connector({
    controlPlaneUrl: base,
    enrollmentToken: seed.enrollmentToken,
    stateDir: tempDir('dnb-parts-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await connector.start();
  for (
    let i = 0;
    i < 100 && (await db.query(`SELECT 1 FROM connector_presence WHERE connector_id = $1`, [connector.id])).length < 2;
    i++
  )
    await new Promise((r) => {
      setTimeout(r, 50);
    });
});
afterAll(async () => {
  connector?.stop();
  app?.close();
  await api?.close();
  await traffic?.close();
  await drop?.();
});

describe('who does what', () => {
  it('the traffic part has the apps, connectors and tunnels, and none of the accounts, rules and settings', () => {
    const mine = ROUTE_DOCS.filter((r) => partOf(r.url) === 'traffic').map((r) => r.url);
    expect([...new Set(mine)].sort((a, b) => a.localeCompare(b))).toEqual([
      '/api/tunnel/exchange',
      '/api/tunnel/start',
      '/connector/v1/certificate',
      '/connector/v1/heartbeat',
      '/connector/v1/poll',
      '/connector/v1/register',
      '/connector/v1/respond/:jobId',
    ]);
    expect(partOf('/__dnb_app/:alias/*')).toBe('traffic');
    expect(partOf('/connector/v1/stream')).toBe('traffic');
    expect(partOf('/api/portal/console')).toBe('traffic');
    expect(partOf('/internal/v1/stream')).toBe('both');
    expect([
      serves('all', '/api/users'),
      serves('traffic', '/api/users'),
      serves('api', '/api/users'),
      serves('traffic', undefined),
      serves('api', undefined),
    ]).toEqual([true, false, true, false, true]);
  });
  it('a request at the wrong one is refused before anything is read, however it is written', async () => {
    const admin = new Client(front);
    await admin.login('admin');
    const wrong = new Client(traffic);
    Object.assign(wrong, { cookies: (admin as unknown as { cookies: unknown }).cookies });
    for (const [m, u] of [
      ['GET', '/api/users'],
      ['POST', '/api/auth/login'],
      ['GET', '/%61pi/users'],
      ['GET', '/scim/v2/Users'],
      ['POST', '/oauth2/token'],
      ['GET', '/platform/v1/tenants'],
      ['GET', '/'],
      ['GET', '/tls/ask?domain=x'],
      ['GET', '/nothing'],
    ] as const)
      expect((await wrong.req(m, u)).status, `${m} ${u}`).toBe(421);
    for (const { method, url } of ROUTE_DOCS.filter((r) => partOf(r.url) === 'traffic'))
      expect((await api.inject({ method: method as 'GET', url: url.replace(':jobId', 'x') })).statusCode, url).toBe(
        421,
      );
    expect((await api.inject({ url: '/', headers: { host: 'wiki.apps.localhost' } })).statusCode).toBe(421);
    for (const x of [api, traffic])
      for (const u of ['/healthz', '/readyz']) expect((await x.inject(u)).statusCode).toBe(200);
    await expect(
      new Promise((_ok, no) => {
        const ws = new WebSocket(`${api.deps.cluster.internalUrl!.replace('http', 'ws')}/connector/v1/stream`);
        ws.on('error', no);
      }),
    ).rejects.toThrow(/421/);
  });
  it('the setting: a known part, and a way to the other one', () => {
    expect(() => loadConfig({ part: 'x' as never })).toThrow(/DNB_PART must be one of/);
    expect(() => loadConfig({ part: 'traffic' })).toThrow(/DNB_INTERNAL_URL/);
    expect(loadConfig({ part: 'traffic', internalUrl: 'http://traffic:8080' }).part).toBe('traffic');
    expect(loadConfig().part).toBe('all');
  });
});

describe('together', () => {
  it('a person signs in and opens an app; the console asks the connector that is attached to the other part', async () => {
    const alice = new Client(front);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await alice.openApp('app_wiki');
    expect((await alice.appReq('wiki', 'GET', '/x')).text).toMatch(/app saw alice@/);
    const admin = new Client(front);
    await admin.login('admin');
    expect((await admin.post('/api/apps/app_wiki/test-connectivity')).body.ok).toBe(true);
    expect(api.deps.streams.local()).toEqual([]);
    await admin.post('/api/policies', {
      name: 'Stop',
      effect: 'deny',
      subjects: { users: ['usr_alice'] },
      targets: { applications: ['app_wiki'] },
    });
    await expect.poll(async () => (await alice.appReq('wiki', 'GET', '/x')).status, { timeout: 5000 }).not.toBe(200); // a rule made here counts there
    const id = (await db.one<{ id: string }>(`SELECT id FROM policies WHERE name = 'Stop'`))!.id;
    await admin.del(`/api/policies/${id}`);
  });
  it("the console is gone: people go on working in the apps they have open. The traffic part is gone: people can still sign in, and see that it isn't them", async () => {
    const alice = new Client(front);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await alice.openApp('app_wiki');
    const was = api;
    const key = was.deps.config;
    await was.close();
    expect((await alice.appReq('wiki', 'GET', '/y')).status).toBe(200);
    api = await buildApp({ ...key }, db, { jobs: false });
    connector.stop();
    await traffic.close();
    await db.query(`UPDATE connectors SET status = 'offline'`);
    await db.query(`DELETE FROM connector_presence`);
    const { authCache } = await import('../../apps/api/src/services/authCache.ts');
    authCache(db).clear();
    const bob = new Client(api);
    await bob.login('alice');
    const list = (await bob.get('/api/portal/apps')).body.items as { id: string; status: string }[];
    expect(list.find((x) => x.id === 'app_wiki')!.status).toBe('unavailable');
  });
});
