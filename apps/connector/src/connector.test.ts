import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer, request, type Server } from 'node:http';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { Connector, probe } from './connector.ts';
import { Client, createHarness, type Harness } from '../../../tests/helpers/harness.ts';
import { connectorHealthSweep } from '../../api/src/services/jobs.ts';
import { tempDir } from '../../../tests/helpers/tmp.ts';

// DNS rebinding: this one name resolves to the cloud metadata address, but only when the connection is made.
vi.mock('node:dns', async (original) => {
  const dns = await original<typeof import('node:dns')>();
  const lookup = (host: string, o: object, cb: (e: Error | null, a: unknown) => void) => (host === 'rebind.corp.internal' ? cb(null, [{ address: '169.254.169.254', family: 4 }]) : (dns.lookup as unknown as (h: string, o: object, cb: unknown) => void)(host, o, cb));
  return { ...dns, lookup, default: { ...dns, lookup } };
});

let h: Harness; let base = ''; let upstream: Server; let upPort = 0; let c: Connector;
const quiet = () => undefined;
const endless = { sent: 0, closed: false };

beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  base = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  upstream = createServer((req, res) => {
    if (req.url === '/endless') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' }); const piece = Buffer.alloc(256 * 1024);
      const more = () => { do endless.sent += piece.length; while (!res.destroyed && res.write(piece)); }; res.on('drain', more); res.on('close', () => { endless.closed = true; }); more(); return;
    }
    res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': 'up=1; Path=/' }); res.end(`upstream saw ${req.headers['x-dnb-user-email']} ${req.url}`);
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  upPort = (upstream.address() as { port: number }).port;
  // Point the demo wiki at our test upstream.
  await h.db.query(`UPDATE applications SET internal_port = $1 WHERE id = 'app_wiki'`, [upPort]);
});
afterAll(async () => { c?.stop(); upstream?.close(); await h?.close(); });

describe('connector agent', () => {
  it('refuses plain http to non-local control planes', () => {
    expect(() => new Connector({ controlPlaneUrl: 'http://cp.example.com', stateDir: '/tmp/x' })).toThrow(/https/);
  });

  it('registers with a one-time token and stores the credential with 0600', async () => {
    const dir = tempDir('dnbc-');
    c = new Connector({ controlPlaneUrl: base, enrollmentToken: h.enrollmentToken, stateDir: dir, log: quiet, pollWaitSeconds: 1 });
    await c.start();
    expect(c.id).toMatch(/^con_/);
    expect(statSync(join(dir, 'connector.json')).mode & 0o777).toBe(0o600);
    const row = await h.db.one<{ status: string }>(`SELECT status FROM connectors WHERE id = $1`, [c.id]);
    expect(row?.status).toBe('healthy');
    expect(c.assignedApps.map((a) => a.id)).toContain('app_wiki');
    // Restart from saved state without a token.
    const again = new Connector({ controlPlaneUrl: base, stateDir: dir, log: quiet });
    await again.ensureRegistered();
    expect(again.id).toBe(c.id);
  });

  it('carries a real end-to-end web request: user → broker → connector → private app', async () => {
    const u = new Client(h.app);
    await u.login('alice');
    await u.post('/api/portal/devices/dev_alice_mbp/use-demo');
    // Launch through the portal, then talk to the app's own origin over a real socket.
    const acc = await u.post('/api/portal/apps/app_wiki/access', { next: '/hello?q=1' });
    const launch = new URL(acc.body.launch.url);
    const port = (h.app.server.address() as { port: number }).port;
    const get = (path: string, cookie = '') => new Promise<{ status: number; headers: Record<string, unknown>; body: string }>((resolve, reject) => {
      const r = request({ host: '127.0.0.1', port, path, headers: { host: `wiki.apps.localhost:${port}`, cookie } }, (res) => {
        let b = ''; res.on('data', (d) => (b += d)); res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: b }));
      });
      r.on('error', reject); r.end();
    });
    // Bound launch: app origin (nonce cookie) → console confirm (same user) → app origin finish.
    const start = await get(launch.pathname + launch.search);
    expect(start.status).toBe(302);
    const nonceCookie = String((start.headers['set-cookie'] as string[])[0]).split(';')[0]!;
    const confirmUrl = new URL(String(start.headers.location));
    const confirm = await u.get(confirmUrl.pathname + confirmUrl.search);
    expect(confirm.status).toBe(302);
    const fin = new URL(String(confirm.headers.location));
    const finish = await get(fin.pathname + fin.search, nonceCookie);
    expect(finish.status).toBe(302);
    const appCookie = ([] as string[]).concat(finish.headers['set-cookie'] as string[]).find((c) => c.startsWith('dnb_app='))!.split(';')[0]!;
    const res = await get(String(finish.headers.location), appCookie);
    expect(res.status).toBe(200);
    expect(res.body).toBe('upstream saw alice@demo.dnb.local /hello?q=1');
    expect(String(res.headers['set-cookie'])).toMatch(/^up=1; Path=\//); // host-only on the app origin
  });

  it('enforces the app allowlist (no lateral movement)', async () => {
    expect(c.authorize({ id: 'j', kind: 'probe', appId: 'app_unknown', target: { host: '10.0.0.5', port: 22, protocol: 'tcp' } })).toMatch(/not assigned/);
    expect(c.authorize({ id: 'j', kind: 'probe', appId: 'app_wiki', target: { host: '169.254.169.254', port: 80, protocol: 'http' } })).toMatch(/does not match/);
    expect(c.authorize({ id: 'j', kind: 'probe', appId: 'app_wiki', target: { host: '127.0.0.1', port: upPort, protocol: 'http' } })).toBeNull();
  });

  it('DP-12 a response that never ends is cut while it streams (long-poll path), not after reading all of it', async () => {
    const r = await h.app.deps.hub.dispatch('cg_hq', { kind: 'http', appId: 'app_wiki', target: { host: '127.0.0.1', port: upPort, protocol: 'http' }, method: 'GET', path: '/endless', headers: {} }, 15_000);
    expect(r.ok).toBe(false); expect(r.error).toMatch(/too large/);
    await expect.poll(() => endless.closed, { timeout: 5000 }).toBe(true);
    expect(endless.sent).toBeLessThan(40 * 1024 * 1024);   // the 10 MiB limit plus what was on its way
  });

  it('DP-11 a name that leads to the metadata service when it is dialled is refused (long-poll path)', async () => {
    const admin = new Client(h.app); await admin.login('admin');
    const app = await admin.post('/api/apps', { name: 'Rebinding', appType: 'web', protocol: 'http', internalHost: 'rebind.corp.internal', internalPort: 80, publicAlias: 'rebind', connectorGroupId: 'cg_hq' });
    expect(app.status).toBe(201);
    const r = await h.app.deps.hub.dispatch('cg_hq', { kind: 'http', appId: app.body.id, target: { host: 'rebind.corp.internal', port: 80, protocol: 'http' }, method: 'GET', path: '/', headers: {} }, 15_000);
    expect(r.ok).toBe(false); expect(r.error).toMatch(/refusing to connect to 169\.254\.169\.254|link-local/);
  });

  it('probes reachability for the connectivity test', async () => {
    expect((await probe('127.0.0.1', upPort)).ok).toBe(true);
    const closed = await probe('127.0.0.1', 1);
    expect(closed.ok).toBe(false);
    const admin = new Client(h.app); await admin.login('admin');
    const t = await admin.post('/api/apps/app_wiki/test-connectivity');
    expect(t.body.ok).toBe(true);
  });

  it('a connectivity test right after creating an app succeeds (no wait for the next heartbeat)', async () => {
    const admin = new Client(h.app); await admin.login('admin');
    const created = await admin.post('/api/apps', { name: 'Fresh app', appType: 'web', protocol: 'http', internalHost: '127.0.0.1', internalPort: upPort, publicAlias: 'fresh-app', connectorGroupId: 'cg_hq' });
    expect(created.status).toBe(201);
    expect(c.assignedApps.map((a) => a.id)).not.toContain(created.body.id); // heartbeat hasn't run since
    const t = await admin.post(`/api/apps/${created.body.id}/test-connectivity`);
    expect(t.body).toMatchObject({ ok: true });
    expect(c.assignedApps.map((a) => a.id)).toContain(created.body.id);
  });

  it('allows plain http to a non-local control plane only with the explicit opt-in', () => {
    expect(() => new Connector({ controlPlaneUrl: 'http://api:8080', stateDir: '/tmp/x' })).toThrow(/https/);
    expect(() => new Connector({ controlPlaneUrl: 'http://api:8080', stateDir: '/tmp/x', allowInsecure: true })).not.toThrow();
  });

  it('heartbeat loss marks the connector offline and audits it', async () => {
    await h.db.query(`UPDATE connectors SET last_heartbeat_at = now() - interval '10 minutes' WHERE id = $1`, [c.id]);
    const n = await connectorHealthSweep(h.app.deps);
    expect(n).toBe(1);
    const ev = await h.db.query(`SELECT * FROM audit_events WHERE action = 'connector.heartbeat_failed' AND target_id = $1`, [c.id]);
    expect(ev).toHaveLength(1);
    expect(await c.heartbeat()).toBe(true);
    expect((await h.db.one<{ status: string }>(`SELECT status FROM connectors WHERE id = $1`, [c.id]))?.status).toBe('healthy');
  });

  it('stops when its credential is revoked, and tells its host process exactly once', async () => {
    let revoked = 0;
    const dir = tempDir('dnbc-');
    const admin = new Client(h.app); await admin.login('admin');
    const tok = await admin.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 });
    const c2 = new Connector({ controlPlaneUrl: base, enrollmentToken: tok.body.token, stateDir: dir, log: quiet, pollWaitSeconds: 1, onRevoked: () => { revoked++; } });
    await c2.start();
    await admin.del(`/api/connectors/${c2.id}`);
    expect(await c2.heartbeat()).toBe(false);
    await new Promise((r) => setTimeout(r, 1500)); // poll loop and stream channel also see the rejection
    expect(revoked).toBe(1);
    await admin.del(`/api/connectors/${c.id}`);
    expect(await c.heartbeat()).toBe(false);
  });
});

describe('connector target guard (defence in depth)', () => {
  it('refuses link-local / cloud-metadata targets even for an assigned app', async () => {
    const { targetDenied, forbiddenAddress } = await import('./target-guard.ts');
    expect(await targetDenied('169.254.169.254')).toMatch(/link-local/);
    expect(await targetDenied('metadata.google.internal')).toMatch(/metadata/);
    expect(await targetDenied('[fe80::1]')).toMatch(/link-local/);
    expect(forbiddenAddress('::ffff:169.254.169.254')).toBe(true);
    expect(await targetDenied('127.0.0.1')).toBeNull();
    expect(await targetDenied('10.1.2.3')).toBeNull();
    process.env.DNB_ALLOW_LINK_LOCAL = 'true';
    try { expect(await targetDenied('169.254.169.254')).toBeNull(); } finally { delete process.env.DNB_ALLOW_LINK_LOCAL; }
    const r = await probe('169.254.169.254', 80, 2000); // TCP dial path: blocked before any packet is sent
    expect(r.ok).toBe(false);
  });
});
