import { resolve } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer, type Server } from 'node:http';
import { createServer as createTcp, connect, type AddressInfo } from 'node:net';
import { randomBytes } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import WebSocket from 'ws';
import { loadConfig } from '../../apps/api/src/config.ts';
import { migrate, type Db } from '../../apps/api/src/db/index.ts';
import { seedDemo } from '../../apps/api/src/db/seed.ts';
import { buildApp } from '../../apps/api/src/app.ts';
import { signInternal } from '../../apps/api/src/services/cluster.ts';
import { anchorChains, auditStreamSweep } from '../../apps/api/src/services/auditStream.ts';
import { Connector } from '../../apps/connector/src/connector.ts';
import { exchange, serve } from '../../apps/cli/src/client.ts';
import { Client, launchTcp, testDb } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

/** Two control-plane replicas sharing one database; the connector is attached ONLY to replica B. */
let dropDb: () => Promise<void> = async () => undefined;
let db: Db;
let A: FastifyInstance;
let B: FastifyInstance;
let baseA = '';
let baseB = '';
let upstream: Server;
let echo: ReturnType<typeof createTcp>;
let echoPort = 0;
let connector: Connector;
const servers: { close(): unknown }[] = [];
let siem: Server;
let siemUrl = '';
const siemSeqs: number[] = [];

beforeAll(async () => {
  process.env.NODE_ENV = 'test';
  const key = randomBytes(32); // replicas share DNB_ENCRYPTION_KEY (as they would in production)
  const cfg = (o = {}) =>
    loadConfig({
      demoMode: true,
      logLevel: 'silent',
      publicUrl: 'http://localhost:8080',
      webOrigin: 'http://localhost:5173',
      reverifySeconds: 0,
      encryptionKey: key,
      allowPrivateIdpUrls: true,
      internalUrl: 'pending',
      ...o,
    });
  const t = await testDb();
  db = t.db;
  dropDb = t.drop;
  await migrate(db);
  const seed = (await seedDemo(db, cfg(), { writeFiles: false })) as { enrollmentToken: string };
  A = await buildApp(cfg(), db, { jobs: false });
  B = await buildApp(cfg(), db, { jobs: false });
  await A.listen({ port: 0, host: '127.0.0.1' });
  await B.listen({ port: 0, host: '127.0.0.1' });
  baseA = `http://127.0.0.1:${(A.server.address() as AddressInfo).port}`;
  baseB = `http://127.0.0.1:${(B.server.address() as AddressInfo).port}`;
  A.deps.cluster.internalUrl = baseA;
  B.deps.cluster.internalUrl = baseB;
  await A.deps.cluster.beat();
  await B.deps.cluster.beat();

  upstream = createServer((req, res) => {
    res.setHeader('content-type', 'text/plain');
    res.end(`private app saw ${req.headers['x-dnb-user-email']} ${req.url}`);
  });
  await new Promise<void>((r) => upstream.listen(0, '127.0.0.1', () => r()));
  await db.query(`UPDATE applications SET internal_port = $1 WHERE id = 'app_wiki'`, [
    (upstream.address() as AddressInfo).port,
  ]);
  echo = createTcp((s) => {
    s.on('error', () => undefined);
    s.pipe(s);
  });
  await new Promise<void>((r) => echo.listen(0, '127.0.0.1', () => r()));
  echoPort = (echo.address() as AddressInfo).port;
  await db.query(`UPDATE applications SET internal_port = $1 WHERE id = 'app_echo'`, [echoPort]);

  siem = createServer((req, res) => {
    let b = '';
    req.on('data', (d) => (b += d));
    req.on('end', () => {
      for (const e of JSON.parse(b).events) siemSeqs.push(e.seq);
      res.end('ok');
    });
  });
  await new Promise<void>((r) => siem.listen(0, '127.0.0.1', () => r()));
  siemUrl = `http://127.0.0.1:${(siem.address() as AddressInfo).port}/`;

  connector = new Connector({
    controlPlaneUrl: baseB,
    enrollmentToken: seed.enrollmentToken,
    stateDir: tempDir('dnbc-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await connector.start();
  for (let i = 0; i < 100; i++) {
    const n = await db.query(`SELECT channel FROM connector_presence WHERE connector_id = $1`, [connector.id]);
    if (n.length === 2) break;
    await new Promise((r) => setTimeout(r, 50));
  }
});
afterAll(async () => {
  connector?.stop();
  servers.forEach((s) => s.close());
  upstream?.close();
  echo?.close();
  siem?.close();
  await A?.close();
  await B?.close();
  await dropDb();
});

describe('multi-replica control plane', () => {
  it('records connector presence on the replica it is attached to', async () => {
    const rows = await db.query<{ channel: string; replica_id: string }>(
      `SELECT channel, replica_id FROM connector_presence WHERE connector_id = $1 ORDER BY channel`,
      [connector.id],
    );
    expect(rows).toEqual([
      { channel: 'poll', replica_id: B.deps.cluster.replicaId },
      { channel: 'stream', replica_id: B.deps.cluster.replicaId },
    ]);
    expect(A.deps.streams.local()).toEqual([]);
  });

  it('web app request on replica A is served through the connector attached to replica B', async () => {
    const c = new Client(A);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const { page } = await c.openApp('app_wiki', '/runbooks');
    expect(page!.status).toBe(200);
    expect(page!.text).toBe('private app saw alice@demo.dnb.local /runbooks');
    const admin = new Client(A);
    await admin.login('admin');
    expect((await admin.post('/api/apps/app_wiki/test-connectivity')).body.ok).toBe(true);
  });

  it('a connector whose every request reaches another replica (a load balancer) still answers each job', async () => {
    let n = 0;
    const seen = new Set<string>();
    const admin = new Client(A);
    await admin.login('admin');
    const g = (await admin.post('/api/connector-groups', { name: 'Balanced' })).body.id as string;
    const t = (await admin.post(`/api/connector-groups/${g}/enrollment-token`, { replicas: 1 })).body.token as string;
    const lb = new Connector({
      controlPlaneUrl: baseB,
      enrollmentToken: t,
      stateDir: tempDir('dnbc-lb-'),
      log: () => undefined,
      pollWaitSeconds: 1,
      fetchImpl: ((u: string, i: RequestInit) => {
        // The answer always goes to the replica that did not hand out the job; polls take turns.
        const x = new URL(u);
        const job = /respond\/(rep_[0-9a-f]+)\./.exec(x.pathname)?.[1];
        let to: string;
        if (job) {
          to = job === A.deps.cluster.replicaId ? baseB : baseA;
          seen.add(job);
        } else to = n++ % 2 ? baseA : baseB;
        return fetch(to + x.pathname + x.search, i);
      }) as unknown as typeof fetch,
    });
    await lb.start();
    const { connector_group_id: before } = (await db.one<{ connector_group_id: string }>(
      `SELECT connector_group_id FROM applications WHERE id = 'app_wiki'`,
    ))!;
    try {
      await db.query(`UPDATE applications SET connector_group_id = $1 WHERE id = 'app_wiki'`, [g]);
      await lb.heartbeat();
      const adminB = new Client(B);
      await adminB.login('admin');
      for (let i = 0; i < 8; i++) {
        const r = await (i % 2 ? admin : adminB).post('/api/apps/app_wiki/test-connectivity');
        expect([i, r.body]).toMatchObject([i, { ok: true }]);
        await new Promise((ok) => setTimeout(ok, 150));
      }
      expect(seen.size).toBe(2);
    } finally {
      lb.stop();
      await db.query(`UPDATE applications SET connector_group_id = $1 WHERE id = 'app_wiki'`, [before]);
    }
  });

  it('native TCP tunnel opened on replica A relays bytes through replica B', async () => {
    const c = new Client(A);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const acc = await launchTcp(c, 'app_echo');
    expect(acc.status, JSON.stringify(acc.body)).toBe(201);
    const info = await exchange(baseA, acc.code, acc.verifier);
    const srv = await serve({ url: baseA, token: info.token, localPort: 0, halfOpenMs: 1000 });
    servers.push(srv);
    const payload = randomBytes(256 * 1024);
    const got = await new Promise<Buffer>((resolve, reject) => {
      const s = connect((srv.address() as AddressInfo).port, '127.0.0.1');
      const chunks: Buffer[] = [];
      let n = 0;
      s.on('data', (d) => {
        chunks.push(d);
        n += d.length;
        if (n >= payload.length) {
          s.end();
          resolve(Buffer.concat(chunks));
        }
      });
      s.on('error', reject);
      setTimeout(() => reject(new Error(`only ${n} bytes`)), 10_000);
      s.write(payload);
    });
    expect(got.equals(payload)).toBe(true);
  });

  it('a slow reader gets the whole download through the relay, and an ended relay leaves no timer behind', async () => {
    const size = 24 * 1024 * 1024;
    const app = createTcp((s) => {
      s.on('error', () => undefined);
      s.end(Buffer.alloc(size, 1));
    });
    await new Promise<void>((r) => app.listen(0, '127.0.0.1', () => r()));
    const port = (app.address() as AddressInfo).port;
    const was = (await db.one<{ g: string; h: string; p: number }>(
      `SELECT connector_group_id AS g, internal_host AS h, internal_port AS p FROM applications WHERE id = 'app_echo'`,
    ))!;
    await db.query(`UPDATE applications SET internal_port = $1 WHERE id = 'app_echo'`, [port]);
    await connector.heartbeat();
    const pings = new Set<unknown>();
    const set = globalThis.setInterval;
    const clear = globalThis.clearInterval;
    const spies = [
      vi.spyOn(globalThis, 'setInterval').mockImplementation(((f: () => void, ms: number) => {
        const t = set(f, ms);
        if (ms === 20_000) pings.add(t);
        return t;
      }) as typeof setInterval),
      vi.spyOn(globalThis, 'clearInterval').mockImplementation(((t: NodeJS.Timeout) => {
        pings.delete(t);
        clear(t);
      }) as typeof clearInterval),
    ];
    const waiting: number[] = [];
    const close = WebSocket.prototype.close;
    spies.push(
      vi.spyOn(WebSocket.prototype, 'close').mockImplementation(function (this: WebSocket, ...a) {
        waiting.push(this.bufferedAmount);
        return close.apply(this, a);
      }) as never,
    );
    try {
      const s = await A.deps.streams.open(was.g, 'app_echo', was.h, port);
      let got = 0;
      let paused = false;
      const lost = await new Promise<boolean>((done) => {
        s.on('close', (_why: string, l: boolean) => done(l));
        s.on('data', (d: Buffer) => {
          got += d.length;
          if (!paused && got > size - 7 * 1024 * 1024) {
            paused = true;
            s.pause();
            setTimeout(() => s.resume(), 2000);
          }
        });
      });
      expect([got, lost]).toEqual([size, false]);
      expect(waiting.length).toBeGreaterThan(0);
      expect(waiting.every((n) => n === 0)).toBe(true);
      await expect.poll(() => pings.size).toBe(0); // both ends of the relay
    } finally {
      for (const x of spies) x.mockRestore();
      app.close();
      await db.query(`UPDATE applications SET internal_port = $1 WHERE id = 'app_echo'`, [was.p]);
      await connector.heartbeat();
    }
  }, 30_000);

  it('internal endpoints require a valid replica signature', async () => {
    const body = JSON.stringify({
      groupId: 'cg_hq',
      job: { kind: 'probe', appId: 'app_wiki', target: { host: '127.0.0.1', port: 1, protocol: 'tcp' } },
      timeoutMs: 1000,
    });
    const unsigned = await fetch(`${baseB}/internal/v1/dispatch`, {
      method: 'POST',
      body,
      headers: { 'content-type': 'application/json' },
    });
    expect(unsigned.status).toBe(401);
    const sig = signInternal(randomBytes(32), 'POST', '/internal/v1/dispatch', body);
    expect(
      (
        await fetch(`${baseB}/internal/v1/dispatch`, {
          method: 'POST',
          body,
          headers: { 'content-type': 'application/json', ...sig },
        })
      ).status,
    ).toBe(401);
    const good = signInternal(
      B.deps.cluster.key,
      'POST',
      '/internal/v1/dispatch',
      body,
      undefined,
      undefined,
      B.deps.cluster.internalUrl,
    );
    const tampered = body.replace('"port":1', '"port":22');
    expect(
      (
        await fetch(`${baseB}/internal/v1/dispatch`, {
          method: 'POST',
          body: tampered,
          headers: { 'content-type': 'application/json', ...good },
        })
      ).status,
    ).toBe(401);
    const answer = JSON.stringify({ connectorId: connector.id, jobId: 'x', result: { ok: true } });
    expect(
      (
        await fetch(`${baseB}/internal/v1/respond`, {
          method: 'POST',
          body: answer,
          headers: {
            'content-type': 'application/json',
            ...signInternal(randomBytes(32), 'POST', '/internal/v1/respond', answer),
          },
        })
      ).status,
    ).toBe(401);
    const code = await new Promise<number>((resolve) => {
      const ws = new WebSocket(
        `${baseB.replace('http', 'ws')}/internal/v1/stream?group=cg_hq&app=app_echo&host=127.0.0.1&port=${echoPort}`,
      );
      ws.on('close', (c) => resolve(c));
      ws.on('error', () => resolve(-1));
    });
    expect([4401, -1]).toContain(code); // refused before (HTTP 401) or right after the upgrade
  });

  it('a relay request abandoned while the connector opens the stream leaves no stream behind (review 5)', async () => {
    const conns = () => new Promise<number>((r) => echo.getConnections((_e, n) => r(n)));
    await expect.poll(conns, { timeout: 5000 }).toBe(0); // earlier tests' tunnels have closed
    const before = 0;
    const path = `/internal/v1/stream?group=cg_hq&app=app_echo&host=127.0.0.1&port=${echoPort}`;
    // A slow connector: the stream opens only after the requesting replica has given up.
    const hub = B.deps.streams;
    const open = hub.open.bind(hub);
    let opened = false;
    hub.open = (async (...a: Parameters<typeof open>) => {
      await new Promise((r) => setTimeout(r, 300));
      const s = await open(...a);
      opened = true;
      return s;
    }) as typeof hub.open;
    try {
      await new Promise<void>((resolve) => {
        const ws = new WebSocket(baseB.replace('http', 'ws') + path, {
          headers: signInternal(B.deps.cluster.key, 'GET', path, '', undefined, undefined, B.deps.cluster.internalUrl),
        });
        ws.on('open', () => ws.terminate()); // the requesting replica gives up before "opened"
        ws.on('close', () => resolve());
        ws.on('error', () => resolve());
      });
      await expect.poll(() => opened, { timeout: 5000 }).toBe(true);
    } finally {
      hub.open = open;
    }
    await expect.poll(conns, { timeout: 5000 }).toBe(before); // the private app connection was closed again
    expect(B.deps.streams.local().length).toBe(1); // the connector's channel itself is untouched
  });

  it('disabling an agent on one replica closes its live tunnels on every replica at once (review 5)', async () => {
    const admin = new Client(A);
    await admin.login('admin');
    const ag = await admin.post('/api/agents', { name: 'Cluster bot', requireDpop: false });
    let closedOnB = 0;
    const untrack = B.deps.agentGuard.track(ag.body.id, () => {
      closedOnB++;
    }); // a tunnel held by replica B
    const other = B.deps.agentGuard.track('agt_unrelated', () => {
      throw new Error('wrong agent closed');
    });
    expect((await admin.patch(`/api/agents/${ag.body.id}`, { status: 'disabled' })).status).toBe(200); // handled by replica A
    await expect.poll(() => closedOnB, { timeout: 3000 }).toBe(1);
    untrack();
    other();
    expect(B.deps.agentGuard.trackedAgents).toBe(0); // no empty bookkeeping left behind
  });

  it('a DPoP proof that one replica accepted is refused by the others', async () => {
    const { forgetUsedProofs, keyToBind } = await import('../../apps/api/src/services/agents.ts');
    const { DnbAgent } = (await import(resolve('docs/examples/dnb-agent.mjs'))) as {
      DnbAgent: new (o: object) => { proof(m: string, u: string): string };
    };
    const url = 'https://access.example.com/oauth2/token';
    const proof = new DnbAgent({ url: 'https://access.example.com', clientId: 'x', clientSecret: 'y' }).proof(
      'POST',
      url,
    );
    const o = { method: 'POST', urls: [url] };
    const tenant = (await db.one<{ id: string }>(`SELECT id FROM tenants LIMIT 1`))!.id;
    expect(await keyToBind(A.deps.db, tenant, proof, o)).toEqual({ jkt: expect.any(String) });
    forgetUsedProofs(); // both replicas are one process here: what A remembers, B must learn from the database
    expect(await keyToBind(B.deps.db, tenant, proof, o)).toEqual({ problem: expect.stringMatching(/used before/) });
  });

  it('ignores presence on replicas that stopped heartbeating', async () => {
    await db.query(`UPDATE replicas SET last_seen_at = now() - interval '1 minute' WHERE id = $1`, [
      B.deps.cluster.replicaId,
    ]);
    expect(await A.deps.cluster.owners('cg_hq', 'poll')).toEqual([]);
    await B.deps.cluster.beat();
    expect((await A.deps.cluster.owners('cg_hq', 'poll')).map((o) => o.replicaId)).toEqual([B.deps.cluster.replicaId]);
  });

  it('periodic jobs run exactly once across replicas (anchor lease, SIEM delivery lease)', async () => {
    const anchored = await Promise.all([anchorChains(A.deps), anchorChains(B.deps)]);
    expect(anchored.reduce((x, y) => x + y, 0)).toBe(1);
    const admin = new Client(A);
    await admin.login('admin');
    expect((await admin.post('/api/audit/sinks', { name: 'SIEM', url: siemUrl, format: 'json' })).status).toBe(201);
    await Promise.all([auditStreamSweep(A.deps), auditStreamSweep(B.deps), auditStreamSweep(A.deps)]);
    await auditStreamSweep(B.deps);
    expect(siemSeqs.length).toBeGreaterThan(20);
    expect(new Set(siemSeqs).size).toBe(siemSeqs.length); // no duplicates despite concurrent replicas
    expect([...siemSeqs].sort((a, b) => a - b)).toEqual(siemSeqs);
  });
});
