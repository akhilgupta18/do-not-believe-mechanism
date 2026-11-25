/**
 * Review 5 (access path & data plane): proofs of concept for NEW findings. Each test PASSES while the bug exists.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import WebSocket from 'ws';
import { Connector } from '../../apps/connector/src/connector.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { signInternal } from '../../apps/api/src/services/cluster.ts';
import { exchange } from '../../apps/cli/src/client.ts';

let h: Harness; let base = ''; let echo: Server; let echoPort = 0; let conn: Connector;
const live = new Set<Socket>();
beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  base = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
  echo = createServer((s) => { live.add(s); s.on('close', () => live.delete(s)); s.on('error', () => undefined); s.pipe(s); });
  await new Promise<void>((r) => echo.listen(0, '127.0.0.1', () => r()));
  echoPort = (echo.address() as AddressInfo).port;
  const admin = new Client(h.app); await admin.login('admin');
  const app = await admin.post('/api/apps', { name: 'Echo', appType: 'tcp', internalHost: '127.0.0.1', internalPort: echoPort, publicAlias: 'echo-r5', sensitivity: 'low', connectorGroupId: 'cg_hq' });
  await admin.post(`/api/apps/${app.body.id}/publish`);
  await admin.post('/api/policies', { name: 'Eng → echo r5', effect: 'allow', subjects: { groups: ['grp_engineering'] }, targets: { applications: [app.body.id] }, conditions: { minAuthStrength: 'mfa', device: 'registered' } });
  conn = new Connector({ controlPlaneUrl: base, enrollmentToken: h.enrollmentToken, stateDir: mkdtempSync(join(tmpdir(), 'dnbc-')), log: () => undefined, pollWaitSeconds: 1 });
  await conn.start();
  for (let i = 0; i < 50 && !h.app.deps.streams.connected('cg_hq').length; i++) await new Promise((r) => setTimeout(r, 50));
});
afterAll(async () => { conn?.stop(); echo?.close(); await h?.close(); });

const wsClose = (ws: WebSocket) => new Promise<number>((r) => ws.on('close', (code) => r(code)));

describe('DP5-1 internal stream replay cache refuses legitimate parallel forwards', () => {
  it('two forwards of the same app in the same second carry the same signature: the second is refused', async () => {
    const path = `/internal/v1/stream?${new URLSearchParams({ group: 'cg_none', app: 'app_x', host: 'h', port: '1' })}`;
    const headers = signInternal(h.app.deps.cluster.key, 'GET', path); // what Cluster.forwardStream sends
    const url = base.replace(/^http/, 'ws') + path;
    const a = new WebSocket(url, { headers }); const b = new WebSocket(url, { headers });
    const [ca, cb] = await Promise.all([wsClose(a), wsClose(b)]);
    expect([ca, cb].sort()).toEqual([4401, 4503]); // one got through to the hub (4503: no connector), one was "a replay"
  });
});

describe('DP5-2 a tunnel WebSocket closed before the stream opens leaks the upstream stream forever', () => {
  it('connector socket to the app stays open, no tunnel.closed audit, re-check timer keeps running', async () => {
    const c = new Client(h.app); await c.login('alice'); await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const appId = (await h.db.one<{ id: string }>(`SELECT id FROM applications WHERE public_alias = 'echo-r5'`))!.id;
    const acc = await c.post(`/api/portal/apps/${appId}/access`);
    const info = await exchange(base, acc.body.launch.code);
    const before = live.size;
    const closedBefore = (await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'tunnel.closed'`)).length;
    for (let i = 0; i < 5; i++) {
      const ws = new WebSocket(base.replace(/^http/, 'ws') + '/api/tunnel/connect', { headers: { authorization: `Bearer ${info.token}` } });
      await new Promise((r) => ws.once('open', r));
      ws.terminate(); // client gives up (Ctrl-C, local app closed the socket) while the broker is still authorising
    }
    await new Promise((r) => setTimeout(r, 1500));
    expect(live.size - before).toBe(5); // five upstream connections that nobody will ever close
    expect((await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'tunnel.closed'`)).length).toBe(closedBefore);
  });
});
