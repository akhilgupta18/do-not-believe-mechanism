import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, connect, type AddressInfo, type Server } from 'node:net';
import { randomBytes } from 'node:crypto';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Connector } from '../../connector/src/connector.ts';
import { Client, createHarness, type Harness } from '../../../tests/helpers/harness.ts';
import { exchange, serve } from './client.ts';

let h: Harness; let base = ''; let echo: Server; let echoPort = 0; let conn: Connector;
const quiet = () => undefined;
const servers: Server[] = [];

/** Send bytes through a local port and collect exactly `expect` bytes back. */
function roundTrip(port: number, payload: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const s = connect(port, '127.0.0.1');
    const chunks: Buffer[] = []; let n = 0;
    s.on('data', (d) => { chunks.push(d); n += d.length; if (n >= payload.length) { s.end(); resolve(Buffer.concat(chunks)); } });
    s.on('error', reject);
    s.on('close', () => { if (n < payload.length) reject(new Error(`closed after ${n}/${payload.length} bytes`)); });
    s.write(payload);
  });
}

async function launchTcp(c: Client, appId: string) {
  const acc = await c.post(`/api/portal/apps/${appId}/access`);
  expect(acc.status, JSON.stringify(acc.body)).toBe(201);
  expect(acc.body.launch).toMatchObject({ kind: 'tcp', expiresInSeconds: 300 });
  expect(acc.body.launch.command).toContain(`dnb connect echo-test --code ${acc.body.launch.code}`);
  return acc.body.launch.code as string;
}

async function openLocal(code: string, onClosed?: (i: { code: number; reason: string }) => void) {
  const info = await exchange(base, code);
  const srv = await serve({ url: base, token: info.token, localPort: 0, onClosed });
  servers.push(srv);
  return { info, port: (srv.address() as AddressInfo).port };
}

beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  base = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
  echo = createServer((s) => s.pipe(s));
  await new Promise<void>((r) => echo.listen(0, '127.0.0.1', () => r()));
  echoPort = (echo.address() as AddressInfo).port;

  const admin = new Client(h.app); await admin.login('admin');
  const app = await admin.post('/api/apps', { name: 'Echo service', appType: 'tcp', internalHost: '127.0.0.1', internalPort: echoPort, publicAlias: 'echo-test', sensitivity: 'low', connectorGroupId: 'cg_hq' });
  await admin.post(`/api/apps/${app.body.id}/publish`);
  await admin.post('/api/policies', { name: 'Engineering → echo', effect: 'allow', subjects: { groups: ['grp_engineering'] }, targets: { applications: [app.body.id] }, conditions: { minAuthStrength: 'mfa', device: 'registered' } });

  conn = new Connector({ controlPlaneUrl: base, enrollmentToken: h.enrollmentToken, stateDir: mkdtempSync(join(tmpdir(), 'dnbc-')), log: quiet, pollWaitSeconds: 1 });
  await conn.start();
  for (let i = 0; i < 50 && !h.app.deps.streams.connected('cg_hq').length; i++) await new Promise((r) => setTimeout(r, 50));
});
afterAll(async () => { conn?.stop(); for (const s of servers) s.close(); echo?.close(); await h?.close(); });

const echoAppId = async () => (await h.db.one<{ id: string }>(`SELECT id FROM applications WHERE public_alias = 'echo-test'`))!.id;
async function alice() { const c = new Client(h.app); await c.login('alice'); await c.post('/api/portal/devices/dev_alice_mbp/use-demo'); return c; }

describe('native TCP tunnelling (dnb connect)', () => {
  it('relays bytes exactly, including large payloads and parallel connections', async () => {
    expect(h.app.deps.streams.connected('cg_hq')).toEqual([conn.id]);
    const { info, port } = await openLocal(await launchTcp(await alice(), await echoAppId()));
    expect(info.app).toMatchObject({ alias: 'echo-test', type: 'tcp' });
    expect((await roundTrip(port, Buffer.from('hello through do-not-believe'))).toString()).toBe('hello through do-not-believe');
    const big = randomBytes(2 * 1024 * 1024);
    expect((await roundTrip(port, big)).equals(big)).toBe(true);
    const many = await Promise.all([1, 2, 3, 4, 5].map((i) => roundTrip(port, Buffer.from(`conn-${i}-`.repeat(1000)))));
    many.forEach((b, i) => expect(b.toString()).toBe(`conn-${i + 1}-`.repeat(1000)));
  });

  it('connect codes are single-use', async () => {
    const code = await launchTcp(await alice(), await echoAppId());
    await exchange(base, code);
    await expect(exchange(base, code)).rejects.toThrow(/invalid, already used or expired/);
  });

  it('closes a live connection when an admin revokes access (continuous verification)', async () => {
    const { port } = await openLocal(await launchTcp(await alice(), await echoAppId()));
    const s = connect(port, '127.0.0.1');
    await new Promise((r) => s.once('connect', r));
    s.write('ping');
    await new Promise((r) => s.once('data', r));
    // The admin removes the policy that granted access while the connection is open.
    const admin = new Client(h.app); await admin.login('admin');
    const pol = (await admin.get('/api/policies')).body.items.find((p: any) => p.name === 'Engineering → echo');
    await admin.del(`/api/policies/${pol.id}`);
    const closed = await new Promise<boolean>((r) => { s.once('close', () => r(true)); setTimeout(() => r(false), 5000); });
    expect(closed).toBe(true);
    await new Promise((r) => setTimeout(r, 200)); // let the audit write land
    const ev = await h.db.query<{ reason: string }>(`SELECT reason FROM audit_events WHERE action = 'tunnel.closed' ORDER BY seq DESC LIMIT 1`);
    expect(ev[0]!.reason).toMatch(/access revoked.*not a member/i);
    await admin.post('/api/policies', { name: 'Engineering → echo', effect: 'allow', subjects: { groups: ['grp_engineering'] }, targets: { applications: [await echoAppId()] }, conditions: { minAuthStrength: 'mfa', device: 'registered' } });
  });

  it('a short database outage does not drop open tunnels; an admin termination still closes them at once (review 5)', async () => {
    const { authCache } = await import('../../api/src/services/authCache.ts');
    const c = await alice();
    const acc = await c.post(`/api/portal/apps/${await echoAppId()}/access`);
    const { port } = await openLocal(acc.body.launch.code);
    const s = connect(port, '127.0.0.1');
    await new Promise((r) => s.once('connect', r));
    s.write('a'); await new Promise((r) => s.once('data', r));
    let closed = false; s.once('close', () => { closed = true; });
    // ~1.5 s of database errors (about one re-check at the test's 1 s interval), with nothing cached.
    const db = h.app.deps.db; const q = db.query.bind(db); const one = db.one.bind(db);
    authCache(db).clear();
    db.query = (async () => { throw new Error('connection terminated'); }) as typeof db.query;
    db.one = (async () => { throw new Error('connection terminated'); }) as typeof db.one;
    await new Promise((r) => setTimeout(r, 1500));
    db.query = q; db.one = one;
    expect(closed).toBe(false);
    s.write('b'); await new Promise((r) => s.once('data', r)); // still relaying
    // Termination by an admin reaches the cached re-check through trigger invalidation.
    const admin = new Client(h.app); await admin.login('admin');
    await admin.post(`/api/sessions/${acc.body.sessionId}/terminate`, { reason: 'test' });
    await expect.poll(() => closed, { timeout: 5000 }).toBe(true);
  });

  it('re-checks of an idle tunnel are served from the cache, not one session query per interval', async () => {
    const { port } = await openLocal(await launchTcp(await alice(), await echoAppId()));
    const s = connect(port, '127.0.0.1');
    await new Promise((r) => s.once('connect', r));
    s.write('x'); await new Promise((r) => s.once('data', r));
    await new Promise((r) => setTimeout(r, 1200)); // first re-check warms the cache
    const db = h.app.deps.db; const q = db.one.bind(db); let n = 0;
    db.one = ((sql: string, p?: unknown[]) => { if (/FROM access_sessions s JOIN users u/.test(sql)) n++; return q(sql, p); }) as typeof db.one;
    await new Promise((r) => setTimeout(r, 3200)); // ~3 more re-checks
    db.one = q;
    expect(n).toBe(0);
    s.destroy();
  });

  it('a tunnel credential dies with the portal session', async () => {
    const c = await alice();
    const { port } = await openLocal(await launchTcp(c, await echoAppId()));
    expect((await roundTrip(port, Buffer.from('ok'))).toString()).toBe('ok');
    await c.post('/api/auth/logout');
    await expect(roundTrip(port, Buffer.from('after logout'))).rejects.toThrow(/closed after 0/);
  });

  it('the connector refuses targets outside its allowlist even if the broker asks', async () => {
    await expect(h.app.deps.streams.open('cg_hq', await echoAppId(), '169.254.169.254', 80)).rejects.toThrow(/connector refused/);
    await expect(h.app.deps.streams.open('cg_hq', 'app_unknown', '127.0.0.1', echoPort)).rejects.toThrow(/not assigned/);
  });

  it('every tunnel is audited with byte counts', async () => {
    await new Promise((r) => setTimeout(r, 300));
    const rows = await h.db.query<{ details: { bytesUp: number; bytesDown: number } }>(`SELECT details FROM audit_events WHERE action = 'tunnel.closed'`);
    expect(rows.length).toBeGreaterThan(3);
    expect(Math.max(...rows.map((r) => r.details.bytesUp))).toBeGreaterThanOrEqual(2 * 1024 * 1024);
    const opened = await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'tunnel.opened'`);
    expect(opened.length).toBe(rows.length);
  });
});
