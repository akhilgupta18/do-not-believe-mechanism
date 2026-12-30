import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer, request, type Server } from 'node:http';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { Connector, MAX_CONTROL_ANSWER, probe } from './connector.ts';
import { Client, createHarness, type Harness } from '../../../tests/helpers/harness.ts';
import { connectorHealthSweep } from '../../api/src/services/jobs.ts';
import { tempDir } from '../../../tests/helpers/tmp.ts';

// DNS rebinding: this one name resolves to the cloud metadata address, but only when the connection is made.
vi.mock('node:dns', async (original) => {
  const dns = await original<typeof import('node:dns')>();
  const lookup = (host: string, o: object, cb: (e: Error | null, a: unknown) => void) =>
    host === 'rebind.corp.internal'
      ? cb(null, [{ address: '169.254.169.254', family: 4 }])
      : (dns.lookup as unknown as (h: string, o: object, cb: unknown) => void)(host, o, cb);
  return { ...dns, lookup, default: { ...dns, lookup } };
});

let h: Harness;
let base = '';
let upstream: Server;
let upPort = 0;
let c: Connector;
const quiet = () => undefined;
const endless = { sent: 0, closed: false };

beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  base = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  upstream = createServer((req, res) => {
    if (req.url === '/endless') {
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      const piece = Buffer.alloc(256 * 1024);
      const more = () => {
        do endless.sent += piece.length;
        while (!res.destroyed && res.write(piece));
      };
      res.on('drain', more);
      res.on('close', () => {
        endless.closed = true;
      });
      more();
      return;
    }
    res.writeHead(200, { 'content-type': 'text/plain', 'set-cookie': 'up=1; Path=/' });
    res.end(`upstream saw ${req.headers['x-dnb-user-email']} ${req.url}`);
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  upPort = (upstream.address() as { port: number }).port;
  // Point the demo wiki at our test upstream.
  await h.db.query(`UPDATE applications SET internal_port = $1 WHERE id = 'app_wiki'`, [upPort]);
});
afterAll(async () => {
  c?.stop();
  upstream?.close();
  await h?.close();
});

describe('connector agent', () => {
  it('refuses plain http to non-local control planes', () => {
    expect(() => new Connector({ controlPlaneUrl: 'http://cp.example.com', stateDir: '/tmp/x' })).toThrow(/https/);
  });

  it('registers with a one-time token and stores the credential with 0600', async () => {
    const dir = tempDir('dnbc-');
    c = new Connector({
      controlPlaneUrl: base,
      enrollmentToken: h.enrollmentToken,
      stateDir: dir,
      log: quiet,
      pollWaitSeconds: 1,
    });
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
    const get = (path: string, cookie = '') =>
      new Promise<{ status: number; headers: Record<string, unknown>; body: string }>((resolve, reject) => {
        const r = request(
          { host: '127.0.0.1', port, path, headers: { host: `wiki.apps.localhost:${port}`, cookie } },
          (res) => {
            let b = '';
            res.on('data', (d) => (b += d));
            res.on('end', () => resolve({ status: res.statusCode!, headers: res.headers, body: b }));
          },
        );
        r.on('error', reject);
        r.end();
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
    const appCookie = ([] as string[])
      .concat(finish.headers['set-cookie'] as string[])
      .find((c) => c.startsWith('dnb_app='))!
      .split(';')[0]!;
    const res = await get(String(finish.headers.location), appCookie);
    expect(res.status).toBe(200);
    expect(res.body).toBe('upstream saw alice@demo.dnb.local /hello?q=1');
    expect(String(res.headers['set-cookie'])).toMatch(/^up=1; Path=\//); // host-only on the app origin
  });

  it('enforces the app allowlist (no lateral movement)', async () => {
    expect(
      c.authorize({
        id: 'j',
        kind: 'probe',
        appId: 'app_unknown',
        target: { host: '10.0.0.5', port: 22, protocol: 'tcp' },
      }),
    ).toMatch(/not assigned/);
    expect(
      c.authorize({
        id: 'j',
        kind: 'probe',
        appId: 'app_wiki',
        target: { host: '169.254.169.254', port: 80, protocol: 'http' },
      }),
    ).toMatch(/does not match/);
    expect(
      c.authorize({
        id: 'j',
        kind: 'probe',
        appId: 'app_wiki',
        target: { host: '127.0.0.1', port: upPort, protocol: 'http' },
      }),
    ).toBeNull();
  });

  it("its own list holds for web requests, streams and tests, although DNB asks for the app's right address", async () => {
    const d = h.app.deps;
    const target = { host: '127.0.0.1', port: upPort, protocol: 'http' };
    const web = () =>
      d.hub.dispatch(
        'cg_hq',
        { kind: 'http', appId: 'app_wiki', target, method: 'GET', path: '/x', headers: {} },
        15_000,
      );
    const tenantId = (await h.db.one<{ t: string }>(`SELECT tenant_id AS t FROM applications WHERE id = 'app_wiki'`))!
      .t;
    const stream = () =>
      d.openFor(
        { tenantId, principal: 'usr_alice' },
        { group: 'cg_hq', appId: 'app_wiki', host: '127.0.0.1', port: upPort },
      );
    const admin = new Client(h.app);
    await admin.login('admin');
    const test = async () => (await admin.post('/api/apps/app_wiki/test-connectivity')).body;
    const shown = async () => {
      await c.heartbeat();
      return (await h.db.one<{ m: { ownList: number } }>(`SELECT metrics AS m FROM connectors WHERE id = $1`, [c.id]))!
        .m.ownList;
    };
    try {
      vi.stubEnv('DNB_ALLOWED_TARGETS', `10.0.0.0/8:*,127.0.0.1:${upPort + 1}`);
      expect((await web()).error).toMatch(/own list/);
      await expect(stream()).rejects.toThrow(/own list/);
      expect(await test()).toMatchObject({
        ok: false,
        message: expect.stringContaining('add it to DNB_ALLOWED_TARGETS'),
      });
      expect((await probe('127.0.0.1', upPort)).error).toMatch(/own list/);
      expect(await shown()).toBe(2);
      vi.stubEnv('DNB_ALLOWED_TARGETS', `127.0.0.1:${upPort}`);
      expect((await web()).ok).toBe(true);
      (await stream()).end();
      expect((await test()).ok).toBe(true);
    } finally {
      vi.unstubAllEnvs();
    }
    expect(await shown()).toBe(0);
  });

  it('works on so many requests at the same time and no more; the others wait where they are', async () => {
    const dir = tempDir('dnbc-');
    let given = 0;
    const answered: string[] = [];
    const asked: number[] = [];
    let most = 0;
    let now = 0;
    const open: (() => void)[] = [];
    const app = createServer((_req, res) => {
      most = Math.max(most, ++now);
      open.push(() => {
        now--;
        res.end('ok');
      });
    });
    await new Promise<void>((ok) => app.listen(0, '127.0.0.1', ok));
    const port = (app.address() as { port: number }).port;
    const json = (body: unknown) =>
      new Response(JSON.stringify(body), { headers: { 'content-type': 'application/json' } });
    const x = new Connector({
      controlPlaneUrl: 'http://127.0.0.1:1',
      stateDir: dir,
      log: quiet,
      maxJobs: 4,
      fetchImpl: ((url: string | URL) => {
        const u = String(url);
        const id = /respond\/(.+)$/.exec(u)?.[1];
        if (id) answered.push(id);
        if (!u.includes('/poll')) return Promise.resolve(json({}));
        // Always more to do; never more than was asked for, as the control plane does it.
        const max = Number(new URL(u).searchParams.get('max'));
        asked.push(max);
        return Promise.resolve(
          json({
            jobs: Array.from({ length: Math.min(max, 3) }, () => ({
              id: `job${given++}`,
              kind: 'http',
              appId: 'a',
              method: 'GET',
              path: '/',
              target: { host: '127.0.0.1', port, protocol: 'http' },
            })),
          }),
        );
      }) as typeof fetch,
    });
    const inside = x as unknown as {
      apps: Map<string, unknown>;
      running: boolean;
      pollLoop(): Promise<void>;
      headers(): object;
    };
    inside.apps = new Map([['a', { id: 'a', host: '127.0.0.1', port, protocol: 'http' }]]);
    inside.headers = () => ({});
    inside.running = true;
    const loop = inside.pollLoop();
    try {
      await expect.poll(() => now).toBe(4);
      await new Promise((ok) => setTimeout(ok, 300));
      expect([given, most]).toEqual([4, 4]); // it stopped asking
      expect(asked).toEqual([4, 1]); // three came, then there was room for one
      open.splice(0, 1)[0]!();
      await expect.poll(() => given).toBe(5);
      await new Promise((ok) => setTimeout(ok, 200));
      expect([given, most, asked.at(-1)]).toEqual([5, 4, 1]); // the limit is one, not nearly one
      expect(answered).toHaveLength(1);
    } finally {
      x.stop();
      for (const go of open.splice(0)) go();
      await loop; // a loop that waits for room ends, too
      for (const go of open.splice(0)) go();
      app.closeAllConnections();
      app.close();
    }
  });
  it('a request that goes wrong inside the connector is answered, and costs nothing else', async () => {
    const said: string[] = [];
    const answers: unknown[] = [];
    const x = new Connector({
      controlPlaneUrl: 'http://127.0.0.1:1',
      stateDir: tempDir('dnbc-'),
      log: (_level, msg) => said.push(msg),
      fetchImpl: ((_url: string, init: RequestInit) => {
        answers.push(JSON.parse(String(init.body)));
        return Promise.resolve(new Response('{}'));
      }) as unknown as typeof fetch,
    });
    const inside = x as unknown as { heartbeat(): Promise<void>; headers(): object };
    inside.headers = () => ({});
    inside.heartbeat = () => Promise.reject(new Error('no route')); // asked because the app is not on its list
    await x.handle({
      id: 'j1',
      kind: 'http',
      appId: 'nope',
      target: { host: 'h', port: 1, protocol: 'http' },
    } as never);
    expect(answers).toEqual([{ ok: false, error: 'the connector could not carry out this request' }]);
    expect(said).toContain('connector job failed');
  });

  it('DP-12 a response that never ends is cut while it streams (long-poll path), not after reading all of it', async () => {
    const r = await h.app.deps.hub.dispatch(
      'cg_hq',
      {
        kind: 'http',
        appId: 'app_wiki',
        target: { host: '127.0.0.1', port: upPort, protocol: 'http' },
        method: 'GET',
        path: '/endless',
        headers: {},
      },
      15_000,
    );
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/too large/);
    await expect.poll(() => endless.closed, { timeout: 5000 }).toBe(true);
    expect(endless.sent).toBeLessThan(40 * 1024 * 1024); // the 10 MiB limit plus what was on its way
  });

  it('DP-11 a name that leads to the metadata service when it is dialled is refused (long-poll path)', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const app = await admin.post('/api/apps', {
      name: 'Rebinding',
      appType: 'web',
      protocol: 'http',
      internalHost: 'rebind.corp.internal',
      internalPort: 80,
      publicAlias: 'rebind',
      connectorGroupId: 'cg_hq',
    });
    expect(app.status).toBe(201);
    const r = await h.app.deps.hub.dispatch(
      'cg_hq',
      {
        kind: 'http',
        appId: app.body.id,
        target: { host: 'rebind.corp.internal', port: 80, protocol: 'http' },
        method: 'GET',
        path: '/',
        headers: {},
      },
      15_000,
    );
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/refusing to connect to 169\.254\.169\.254|link-local/);
  });

  it('probes reachability for the connectivity test', async () => {
    expect((await probe('127.0.0.1', upPort)).ok).toBe(true);
    const closed = await probe('127.0.0.1', 1);
    expect(closed.ok).toBe(false);
    const admin = new Client(h.app);
    await admin.login('admin');
    const t = await admin.post('/api/apps/app_wiki/test-connectivity');
    expect(t.body.ok).toBe(true);
  });

  it('a connectivity test right after creating an app succeeds (no wait for the next heartbeat)', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const created = await admin.post('/api/apps', {
      name: 'Fresh app',
      appType: 'web',
      protocol: 'http',
      internalHost: '127.0.0.1',
      internalPort: upPort,
      publicAlias: 'fresh-app',
      connectorGroupId: 'cg_hq',
    });
    expect(created.status).toBe(201);
    expect(c.assignedApps.map((a) => a.id)).not.toContain(created.body.id); // heartbeat hasn't run since
    const t = await admin.post(`/api/apps/${created.body.id}/test-connectivity`);
    expect(t.body).toMatchObject({ ok: true });
    expect(c.assignedApps.map((a) => a.id)).toContain(created.body.id);
  });

  it('allows plain http to a non-local control plane only with the explicit opt-in', () => {
    expect(() => new Connector({ controlPlaneUrl: 'http://api:8080', stateDir: '/tmp/x' })).toThrow(/https/);
    expect(
      () => new Connector({ controlPlaneUrl: 'http://api:8080', stateDir: '/tmp/x', allowInsecure: true }),
    ).not.toThrow();
  });

  it('heartbeat loss marks the connector offline and audits it', async () => {
    await h.db.query(`UPDATE connectors SET last_heartbeat_at = now() - interval '10 minutes' WHERE id = $1`, [c.id]);
    const n = await connectorHealthSweep(h.app.deps);
    expect(n).toBe(1);
    const ev = await h.db.query(
      `SELECT * FROM audit_events WHERE action = 'connector.heartbeat_failed' AND target_id = $1`,
      [c.id],
    );
    expect(ev).toHaveLength(1);
    expect(await c.heartbeat()).toBe(true);
    expect((await h.db.one<{ status: string }>(`SELECT status FROM connectors WHERE id = $1`, [c.id]))?.status).toBe(
      'healthy',
    );
  });

  it('stops when its credential is revoked, and tells its host process exactly once', async () => {
    let revoked = 0;
    const dir = tempDir('dnbc-');
    const admin = new Client(h.app);
    await admin.login('admin');
    const tok = await admin.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 });
    const c2 = new Connector({
      controlPlaneUrl: base,
      enrollmentToken: tok.body.token,
      stateDir: dir,
      log: quiet,
      pollWaitSeconds: 1,
      onRevoked: () => {
        revoked++;
      },
    });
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
    expect(await targetDenied('169.254.169.254', 443)).toMatch(/link-local/);
    expect(await targetDenied('metadata.google.internal', 443)).toMatch(/metadata/);
    expect(await targetDenied('[fe80::1]', 443)).toMatch(/link-local/);
    expect(forbiddenAddress('::ffff:169.254.169.254')).toBe(true);
    expect(await targetDenied('127.0.0.1', 443)).toBeNull();
    expect(await targetDenied('10.1.2.3', 443)).toBeNull();
    const r = await probe('169.254.169.254', 80, 2000); // TCP dial path: blocked before any packet is sent
    expect(r.ok).toBe(false);
  });
});

describe('a control plane that sends too much, or never ends', () => {
  const serve = async (answer: (res: import('node:http').ServerResponse) => void) => {
    const s = createServer((req, res) => {
      req.resume();
      answer(res);
    });
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
    return { s, url: `http://127.0.0.1:${(s.address() as { port: number }).port}` };
  };
  const ask = (url: string) =>
    (
      new Connector({ controlPlaneUrl: url, stateDir: tempDir('dnb-big-'), log: quiet }) as unknown as {
        cpFetch: typeof fetch;
      }
    ).cpFetch(url);

  it('an answer that is too large, or has no end, is given up', async () => {
    let sent = 0;
    const { s, url } = await serve((res) => {
      const piece = Buffer.alloc(256 * 1024);
      const more = () => {
        do sent += piece.length;
        while (!res.destroyed && res.write(piece));
      };
      res.on('drain', more);
      more();
    });
    await expect(ask(url)).rejects.toThrow(/too large/);
    expect(sent).toBeLessThan(MAX_CONTROL_ANSWER * 4);
    s.close();
  });
  it('one of the largest size arrives whole', async () => {
    const { s, url } = await serve((res) => res.end(Buffer.alloc(MAX_CONTROL_ANSWER)));
    expect((await (await ask(url)).arrayBuffer()).byteLength).toBe(MAX_CONTROL_ANSWER);
    s.close();
  });
  it('one that never comes ends by itself, also where the caller set no limit', async () => {
    const { s, url } = await serve(() => undefined);
    const limit = vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => AbortSignal.abort(new Error('time is up')));
    await expect(ask(url)).rejects.toThrow();
    expect(limit).toHaveBeenCalledWith(60_000);
    limit.mockRestore();
    s.closeAllConnections();
    s.close();
  });
});
