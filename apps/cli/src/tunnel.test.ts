import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer, connect, type AddressInfo, type Server } from 'node:net';
import { randomBytes } from 'node:crypto';
import { Connector } from '../../connector/src/connector.ts';
import { Client, createHarness, type Harness } from '../../../tests/helpers/harness.ts';
import { connect as dnbConnect, exchange, newConnectSecret, serve, startLink } from './client.ts';
import WebSocket from 'ws';
import { tempDir } from '../../../tests/helpers/tmp.ts';

let h: Harness;
let base = '';
let echo: Server;
let echoPort = 0;
let conn: Connector;
const quiet = () => undefined;
const servers: Server[] = [];

/** Send bytes through a local port and collect exactly `expect` bytes back. */
function roundTrip(port: number, payload: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const s = connect(port, '127.0.0.1');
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
    s.on('close', () => {
      if (n < payload.length) reject(new Error(`closed after ${n}/${payload.length} bytes`));
    });
    s.write(payload);
  });
}

/** As a person does it: the portal says to run dnb, dnb's link brings them back, the portal shows a code for that dnb. */
async function launchTcp(c: Client, appId: string) {
  const first = await c.post(`/api/portal/apps/${appId}/access`);
  expect(first.status, JSON.stringify(first.body)).toBe(200);
  expect(first.body.launch).toMatchObject({ kind: 'tcp', step: 'start' });
  expect(first.body.launch.code).toBeUndefined();
  expect(first.body.launch.command).toContain('dnb connect echo-test --local-port');
  const secret = newConnectSecret();
  expect(await startLink(base, 'echo-test', secret.challenge)).toMatch(/\/portal\?launch=echo-test&connect=[\w-]{43}$/);
  const acc = await c.post(`/api/portal/apps/${appId}/access`, { connect: secret.challenge });
  expect(acc.status, JSON.stringify(acc.body)).toBe(201);
  expect(acc.body.launch).toMatchObject({ kind: 'tcp', step: 'code', expiresInSeconds: 300 });
  expect(acc.body.launch.code).toMatch(/^[A-Z2-7]{5}-[A-Z2-7]{5}$/);
  return { code: acc.body.launch.code as string, verifier: secret.verifier, sessionId: acc.body.sessionId as string };
}

async function openLocal(
  l: { code: string; verifier: string },
  onClosed?: (i: { code: number; reason: string }) => void,
) {
  const info = await exchange(base, l.code, l.verifier);
  const srv = await serve({ url: base, token: info.token, localPort: 0, onClosed, halfOpenMs: 1000 });
  servers.push(srv);
  return { info, port: (srv.address() as AddressInfo).port };
}

beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  base = `http://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
  echo = createServer((s) => {
    s.on('error', () => undefined);
    s.pipe(s);
  });
  await new Promise<void>((r) => echo.listen(0, '127.0.0.1', () => r()));
  echoPort = (echo.address() as AddressInfo).port;

  const admin = new Client(h.app);
  await admin.login('admin');
  const app = await admin.post('/api/apps', {
    name: 'Echo service',
    appType: 'tcp',
    internalHost: '127.0.0.1',
    internalPort: echoPort,
    publicAlias: 'echo-test',
    sensitivity: 'low',
    connectorGroupId: 'cg_hq',
  });
  await admin.post(`/api/apps/${app.body.id}/publish`);
  await admin.post('/api/policies', {
    name: 'Engineering → echo',
    effect: 'allow',
    subjects: { groups: ['grp_engineering'] },
    targets: { applications: [app.body.id] },
    conditions: { minAuthStrength: 'mfa', device: 'registered' },
  });

  conn = new Connector({
    controlPlaneUrl: base,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnbc-'),
    log: quiet,
    pollWaitSeconds: 1,
  });
  await conn.start();
  for (let i = 0; i < 50 && !h.app.deps.streams.connected('cg_hq').length; i++)
    await new Promise((r) => setTimeout(r, 50));
});
afterAll(async () => {
  conn?.stop();
  for (const s of servers) s.close();
  echo?.close();
  await h?.close();
});

const echoAppId = async () =>
  (await h.db.one<{ id: string }>(`SELECT id FROM applications WHERE public_alias = 'echo-test'`))!.id;
async function alice() {
  const c = new Client(h.app);
  await c.login('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  return c;
}

describe('native TCP tunnelling (dnb connect)', () => {
  it('relays bytes exactly, including large payloads and parallel connections', async () => {
    expect(h.app.deps.streams.connected('cg_hq')).toEqual([conn.id]);
    const { info, port } = await openLocal(await launchTcp(await alice(), await echoAppId()));
    expect(info.app).toMatchObject({ alias: 'echo-test', type: 'tcp' });
    expect((await roundTrip(port, Buffer.from('hello through do-not-believe'))).toString()).toBe(
      'hello through do-not-believe',
    );
    const big = randomBytes(2 * 1024 * 1024);
    expect((await roundTrip(port, big)).equals(big)).toBe(true);
    const many = await Promise.all([1, 2, 3, 4, 5].map((i) => roundTrip(port, Buffer.from(`conn-${i}-`.repeat(1000)))));
    many.forEach((b, i) => expect(b.toString()).toBe(`conn-${i + 1}-`.repeat(1000)));
  });

  it('dnb connect, as a person uses it: the link it shows, the code they type, and the app on a local port', async () => {
    const c = await alice();
    const shown: string[] = [];
    const { info, server } = await dnbConnect({
      url: base,
      alias: 'echo-test',
      localPort: 0,
      show: (l) => shown.push(l),
      ask: async () => {
        // the person opens the link, signed in, and types the code
        const link = new URL(shown[0]!);
        expect(link.pathname + link.search).toMatch(/^\/portal\?launch=echo-test&connect=[\w-]{43}$/);
        return (
          await c.post(`/api/portal/apps/${await echoAppId()}/access`, { connect: link.searchParams.get('connect') })
        ).body.launch.code as string;
      },
    });
    servers.push(server);
    expect(info.app.alias).toBe('echo-test');
    const payload = randomBytes(1024);
    expect((await roundTrip((server.address() as AddressInfo).port, payload)).equals(payload)).toBe(true);
  });

  it('a program that reads slowly gets everything, also when the app has long finished', async () => {
    const size = 8 * 1024 * 1024;
    const sender = createServer((s) => {
      s.on('error', () => undefined);
      s.end(Buffer.alloc(size, 7));
    });
    await new Promise<void>((r) => sender.listen(0, '127.0.0.1', () => r()));
    const id = await echoAppId();
    const row = (await h.db.one<{ internal_port: number }>(`SELECT internal_port FROM applications WHERE id = $1`, [
      id,
    ]))!;
    await h.db.query(`UPDATE applications SET internal_port = $2 WHERE id = $1`, [
      id,
      (sender.address() as AddressInfo).port,
    ]);
    await conn.heartbeat();
    try {
      const { port } = await openLocal(await launchTcp(await alice(), id));
      let n = 0;
      const ended = await new Promise<string>((res) => {
        const s = connect(port, '127.0.0.1');
        s.on('data', (d) => {
          n += d.length;
        });
        s.on('error', (e) => res(e.message));
        s.on('end', () => res('end'));
        s.once('data', () => {
          s.pause();
          setTimeout(() => s.resume(), 33_000);
        });
      });
      expect([ended, n]).toEqual(['end', size]);
    } finally {
      sender.close();
      await h.db.query(`UPDATE applications SET internal_port = $2 WHERE id = $1`, [id, row.internal_port]);
      await conn.heartbeat();
    }
  }, 60_000);

  it('an upload to a busy app arrives whole, and only a whole one ends normally', async () => {
    const size = 12 * 1024 * 1024;
    const seen: { got: number; how: string }[] = [];
    let busyMs = 2500;
    const app = createServer({ pauseOnConnect: true }, (s) => {
      const me = { got: 0, how: '' };
      seen.push(me);
      s.on('data', (d) => {
        me.got += d.length;
      });
      s.on('end', () => {
        me.how ||= 'end';
      });
      s.on('error', () => {
        me.how ||= 'error';
      });
      setTimeout(() => s.resume(), busyMs);
    });
    await new Promise<void>((r) => app.listen(0, '127.0.0.1', () => r()));
    const id = await echoAppId();
    const row = (await h.db.one<{ internal_port: number }>(`SELECT internal_port FROM applications WHERE id = $1`, [
      id,
    ]))!;
    await h.db.query(`UPDATE applications SET internal_port = $2 WHERE id = $1`, [
      id,
      (app.address() as AddressInfo).port,
    ]);
    await conn.heartbeat();
    // What was still waiting in this process each time a connection was closed: the library gives it 30 seconds, then drops it.
    const waiting: number[] = [];
    const close = WebSocket.prototype.close;
    const spy = vi.spyOn(WebSocket.prototype, 'close').mockImplementation(function (this: WebSocket, ...a) {
      if (a[0] === 1000) waiting.push(this.bufferedAmount);
      return close.apply(this, a);
    });
    try {
      const { port } = await openLocal(await launchTcp(await alice(), id));
      const half = connect(port, '127.0.0.1');
      half.resume();
      half.end(Buffer.alloc(size, 1)); // says that it is done, and waits
      const full = connect(port, '127.0.0.1');
      full.end(Buffer.alloc(size, 2), () => full.destroySoon()); // leaves at once
      await expect
        .poll(() => seen.map((x) => [x.got, x.how]), { timeout: 20_000 })
        .toEqual([
          [size, 'end'],
          [size, 'end'],
        ]);
      await expect.poll(() => waiting.length, { timeout: 5000 }).toBeGreaterThanOrEqual(2);
      expect(waiting.every((n) => n === 0)).toBe(true);
      busyMs = 0;
      seen.length = 0;
      const crashed = connect(port, '127.0.0.1');
      crashed.on('error', () => undefined);
      crashed.write(Buffer.alloc(1000, 3));
      await expect.poll(() => seen[0]?.got).toBe(1000);
      crashed.resetAndDestroy();
      await expect.poll(() => seen[0]!.how).toBe('error');
    } finally {
      spy.mockRestore();
      app.close();
      await h.db.query(`UPDATE applications SET internal_port = $2 WHERE id = $1`, [id, row.internal_port]);
      await conn.heartbeat();
    }
  }, 40_000);

  it('a local port that is taken costs no code, and a mistyped code can be typed again', async () => {
    const asked: string[] = [];
    const busy = createServer();
    await new Promise<void>((r) => busy.listen(0, '127.0.0.1', () => r()));
    await expect(
      dnbConnect({
        url: base,
        alias: 'echo-test',
        localPort: (busy.address() as AddressInfo).port,
        show: () => undefined,
        ask: async () => {
          asked.push('x');
          return 'x';
        },
      }),
    ).rejects.toMatchObject({ code: 'EADDRINUSE' });
    expect(asked).toEqual([]);
    busy.close();
    const c = await alice();
    let link = '';
    let n = 0;
    const said: string[] = [];
    const { server } = await dnbConnect({
      url: base,
      alias: 'echo-test',
      localPort: 0,
      show: (l) => {
        link = l;
      },
      log: (m) => said.push(m),
      ask: async () =>
        ++n === 1
          ? 'AAAAA-BBBBB'
          : ((
              await c.post(`/api/portal/apps/${await echoAppId()}/access`, {
                connect: new URL(link).searchParams.get('connect'),
              })
            ).body.launch.code as string),
    });
    servers.push(server);
    expect(n).toBe(2);
    expect(said.join()).toMatch(/invalid/);
    expect((await roundTrip((server.address() as AddressInfo).port, Buffer.from('hi'))).toString()).toBe('hi');
  });

  it('connect codes are single-use, and only the dnb that printed the link can use one', async () => {
    const l = await launchTcp(await alice(), await echoAppId());
    // Someone who saw the code (a chat, a screen share) runs their own dnb: it has another secret.
    await expect(exchange(base, l.code, newConnectSecret().verifier)).rejects.toThrow(
      /invalid, already used or expired/,
    );
    await exchange(base, l.code.toLowerCase().replace('-', ' '), l.verifier); // as typed: case and separators don't matter
    await expect(exchange(base, l.code, l.verifier)).rejects.toThrow(/invalid, already used or expired/);
  });

  it('closes a live connection when an admin revokes access (continuous verification)', async () => {
    const { port } = await openLocal(await launchTcp(await alice(), await echoAppId()));
    const s = connect(port, '127.0.0.1');
    await new Promise((r) => s.once('connect', r));
    s.write('ping');
    await new Promise((r) => s.once('data', r));
    // The admin removes the policy that granted access while the connection is open.
    const admin = new Client(h.app);
    await admin.login('admin');
    const pol = (await admin.get('/api/policies')).body.items.find((p: any) => p.name === 'Engineering → echo');
    await admin.del(`/api/policies/${pol.id}`);
    const closed = await new Promise<boolean>((r) => {
      s.once('close', () => r(true));
      setTimeout(() => r(false), 5000);
    });
    expect(closed).toBe(true);
    await new Promise((r) => setTimeout(r, 200)); // let the audit write land
    const ev = await h.db.query<{ reason: string }>(
      `SELECT reason FROM audit_events WHERE action = 'tunnel.closed' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev[0]!.reason).toMatch(/access revoked.*not a member/i);
    await admin.post('/api/policies', {
      name: 'Engineering → echo',
      effect: 'allow',
      subjects: { groups: ['grp_engineering'] },
      targets: { applications: [await echoAppId()] },
      conditions: { minAuthStrength: 'mfa', device: 'registered' },
    });
  });

  it('DP-9 closes a live connection when the app is unpublished, retargeted, moved or decommissioned', async () => {
    const id = await echoAppId();
    const admin = new Client(h.app);
    await admin.login('admin');
    const row = (await h.db.one<{ internal_port: number; connector_group_id: string }>(
      `SELECT internal_port, connector_group_id FROM applications WHERE id = $1`,
      [id],
    ))!;
    // Straight in the database, so that only the tunnel's own re-check can notice (the API also ends the sessions).
    const changes: [string, () => Promise<unknown>, RegExp][] = [
      [
        'unpublished',
        () => h.db.query(`UPDATE applications SET status = 'draft' WHERE id = $1`, [id]),
        /removed or unpublished/,
      ],
      [
        'retargeted',
        () => h.db.query(`UPDATE applications SET internal_port = internal_port + 1 WHERE id = $1`, [id]),
        /target changed/,
      ],
      [
        'moved to another network',
        () => h.db.query(`UPDATE applications SET connector_group_id = 'cg_aws' WHERE id = $1`, [id]),
        /target changed/,
      ],
      ['decommissioned', () => admin.post(`/api/apps/${id}/decommission`, { confirmName: 'Echo service' }), /./],
    ];
    for (const [what, change, why] of changes) {
      const { port } = await openLocal(await launchTcp(await alice(), id));
      const s = connect(port, '127.0.0.1');
      s.on('error', () => undefined);
      await new Promise((r) => s.once('connect', r));
      s.write('ping');
      await new Promise((r) => s.once('data', r));
      let closed = false;
      s.once('close', () => {
        closed = true;
      });
      const seq = (await h.db.one<{ n: string }>(`SELECT COALESCE(max(seq), 0) AS n FROM audit_events`))!.n;
      const r = (await change()) as { status?: number; body?: unknown };
      if (r?.status) expect(r.status, JSON.stringify(r.body)).toBe(200);
      await expect.poll(() => closed, { timeout: 5000, message: what }).toBe(true);
      await expect
        .poll(
          async () =>
            (
              await h.db.one<{ reason: string }>(
                `SELECT reason FROM audit_events WHERE action = 'tunnel.closed' AND seq > $1 ORDER BY seq DESC LIMIT 1`,
                [seq],
              )
            )?.reason ?? '',
          { timeout: 3000, message: what },
        )
        .toMatch(why);
      await h.db.query(
        `UPDATE applications SET status = 'published', internal_port = $2, connector_group_id = $3 WHERE id = $1`,
        [id, row.internal_port, row.connector_group_id],
      );
    }
  }, 60_000);

  it('a short database outage does not drop open tunnels; an admin termination still closes them at once (review 5)', async () => {
    const { authCache } = await import('../../api/src/services/authCache.ts');
    const c = await alice();
    const acc = await launchTcp(c, await echoAppId());
    const { port } = await openLocal(acc);
    const s = connect(port, '127.0.0.1');
    await new Promise((r) => s.once('connect', r));
    s.write('a');
    await new Promise((r) => s.once('data', r));
    let closed = false;
    s.once('close', () => {
      closed = true;
    });
    // ~1.5 s of database errors (about one re-check at the test's 1 s interval), with nothing cached.
    const db = h.app.deps.db;
    const q = db.query.bind(db);
    const one = db.one.bind(db);
    authCache(db).clear();
    db.query = (async () => {
      throw new Error('connection terminated');
    }) as typeof db.query;
    db.one = (async () => {
      throw new Error('connection terminated');
    }) as typeof db.one;
    await new Promise((r) => setTimeout(r, 1500));
    db.query = q;
    db.one = one;
    expect(closed).toBe(false);
    s.write('b');
    await new Promise((r) => s.once('data', r)); // still relaying
    // Termination by an admin reaches the cached re-check through trigger invalidation.
    const admin = new Client(h.app);
    await admin.login('admin');
    await admin.post(`/api/sessions/${acc.sessionId}/terminate`, { reason: 'test' });
    await expect.poll(() => closed, { timeout: 5000 }).toBe(true);
  });

  it('re-checks of an idle tunnel are served from the cache, not one session query per interval', async () => {
    const { port } = await openLocal(await launchTcp(await alice(), await echoAppId()));
    const s = connect(port, '127.0.0.1');
    await new Promise((r) => s.once('connect', r));
    s.write('x');
    await new Promise((r) => s.once('data', r));
    await new Promise((r) => setTimeout(r, 1200)); // first re-check warms the cache
    const db = h.app.deps.db;
    const q = db.one.bind(db);
    let n = 0;
    db.one = ((sql: string, p?: unknown[]) => {
      if (/FROM access_sessions s JOIN users u/.test(sql)) n++;
      return q(sql, p);
    }) as typeof db.one;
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
    await expect(h.app.deps.streams.open('cg_hq', await echoAppId(), '169.254.169.254', 80)).rejects.toThrow(
      /connector refused/,
    );
    await expect(h.app.deps.streams.open('cg_hq', 'app_unknown', '127.0.0.1', echoPort)).rejects.toThrow(
      /not assigned/,
    );
  });

  it('every tunnel is audited with byte counts', async () => {
    // A tunnel stays open for a moment after its program closed, for the rest of an answer.
    const count = async (a: string) => (await h.db.query(`SELECT 1 FROM audit_events WHERE action = $1`, [a])).length;
    await expect
      .poll(async () => (await count('tunnel.opened')) - (await count('tunnel.closed')), { timeout: 5000 })
      .toBe(0);
    const rows = await h.db.query<{ details: { bytesUp: number; bytesDown: number } }>(
      `SELECT details FROM audit_events WHERE action = 'tunnel.closed'`,
    );
    expect(rows.length).toBeGreaterThan(3);
    expect(Math.max(...rows.map((r) => r.details.bytesUp))).toBeGreaterThanOrEqual(2 * 1024 * 1024);
    const opened = await h.db.query(`SELECT 1 FROM audit_events WHERE action = 'tunnel.opened'`);
    expect(opened.length).toBe(rows.length);
  });
});
