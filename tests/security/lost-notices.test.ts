/**
 * A change (a person disabled, a rule changed) is told to the other copies of DNB by a notice of the database. What if notices get
 * lost? Access must still end by itself, soon, and DNB must find out. And what hands connections around must be recognized.
 */
import { connect, createServer, type AddressInfo, type Server } from 'node:net';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { buildApp } from '../../apps/api/src/app.ts';
import { createDb, handedAround, type Db } from '../../apps/api/src/db/index.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

describe('connections that are handed around', () => {
  /** Four connections to `backends` server processes; who asks gets the process that `pick` says. */
  const world = (backends: number, pick: (client: number, question: number) => number) => {
    const marks = new Map<number, string>();
    let question = 0;
    return Array.from({ length: 4 }, (_x, client) => async (_sql: string, params: unknown[]) => {
      const pid = pick(client, question++) % backends;
      if (params.length) marks.set(pid, String(params[0]));
      return { mark: marks.get(pid) ?? null, pid };
    });
  };
  it.each([
    ['direct: each has its own', 4, (c: number) => c, false],
    ['a pooler with one server connection', 1, () => 0, true],
    ['a pooler that goes round', 4, (_c: number, q: number) => q, true],
    ['a pooler with many: right at first, wrong later', 9, (c: number, q: number) => (q < 14 ? c : q), true],
  ])('%s', async (_name, backends, pick, shared) => {
    expect(await handedAround(world(backends, pick))).toBe(shared);
  });
});

/** A wire to PostgreSQL that passes everything on but, when told so, notices (message 'A' of the server). */
function deafWire(to: URL): Promise<{ server: Server; url: string; deaf: { on: boolean; lost: number } }> {
  const deaf = { on: false, lost: 0 };
  const server = createServer((c) => {
    const s = connect(Number(to.port || 5432), to.hostname);
    let rest = Buffer.alloc(0);
    c.pipe(s);
    s.on('data', (d: Buffer) => {
      rest = Buffer.concat([rest, d]);
      const out: Buffer[] = [];
      while (rest.length >= 5 && rest.length >= 1 + rest.readUInt32BE(1)) {
        const n = 1 + rest.readUInt32BE(1);
        if (deaf.on && rest[0] === 0x41) deaf.lost++;
        else out.push(rest.subarray(0, n));
        rest = rest.subarray(n);
      }
      if (out.length) c.write(Buffer.concat(out));
    });
    for (const [x, y] of [
      [c, s],
      [s, c],
    ] as const) {
      x.on('error', () => undefined);
      x.on('close', () => y.destroy());
    }
  });
  return new Promise((done) => {
    server.listen(0, '127.0.0.1', () => {
      const url = new URL(to.href);
      url.hostname = '127.0.0.1';
      url.port = String((server.address() as AddressInfo).port);
      done({ server, url: url.href, deaf });
    });
  });
}

describe.skipIf(!process.env.DNB_TEST_PG_URL)('notices that get lost', () => {
  const FACTS = 2;
  const DECISION = 3;
  let h: Harness;
  let wire: Awaited<ReturnType<typeof deafWire>>;
  let db2: Db;
  let second: FastifyInstance;
  let conn: FakeConnector;
  let admin: Client;
  beforeAll(async () => {
    vi.stubEnv('DNB_AUTH_CACHE_SECONDS', String(FACTS));
    h = await createHarness({ reverifySeconds: DECISION });
    wire = await deafWire(new URL(h.db.url!));
    db2 = await createDb({ url: wire.url });
    expect(await db2.enableRls()).toBe(true);
    second = await buildApp(h.config, db2, { jobs: false });
    await second.ready();
    conn = new FakeConnector(second);
    await conn.register(h.enrollmentToken);
    await conn.heartbeat();
    conn.start();
    admin = new Client(h.app);
    await admin.login('admin');
  });
  afterAll(async () => {
    vi.unstubAllEnvs();
    conn.stop();
    await second.close();
    await db2.close();
    wire.server.close();
    await h.close();
  });
  /** Signed in and working at the second copy; then something changes at the first. Seconds until the second one refuses. */
  const secondsUntilRefused = async (change: () => Promise<unknown>) => {
    const alice = new Client(second);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await alice.openApp('app_wiki');
    const works = async () => (await alice.appReq('wiki', 'GET', '/x')).status === 200;
    for (let i = 0; i < 5; i++) expect(await works()).toBe(true); // everything is remembered now
    await change();
    const t0 = Date.now();
    while (Date.now() - t0 < 20_000) {
      if (!(await works())) return (Date.now() - t0) / 1000;
      await new Promise((r) => setTimeout(r, 100));
    }
    return Infinity;
  };
  const block = () =>
    admin.post('/api/policies', {
      name: `Stop ${Date.now()}`,
      effect: 'deny',
      subjects: { users: ['usr_alice'] },
      targets: { applications: ['app_wiki'] },
    });
  const unblock = async () => {
    for (const p of await h.db.query<{ id: string }>(`SELECT id FROM policies WHERE name LIKE 'Stop %'`))
      await admin.del(`/api/policies/${p.id}`);
  };
  const signOut = () => admin.post('/api/users/usr_alice/revoke-sessions');

  it('as usual: the other copy knows within a moment', async () => {
    expect(await secondsUntilRefused(signOut)).toBeLessThan(1);
    expect(await secondsUntilRefused(block)).toBeLessThan(1);
    await unblock();
  });
  it('lost: a session that was ended is refused once its facts are too old, never later', async () => {
    wire.deaf.on = true;
    const s = await secondsUntilRefused(signOut);
    expect(wire.deaf.lost).toBeGreaterThan(0);
    expect(s).toBeLessThan(FACTS + 1);
  });
  it('lost: a changed rule holds once the decision and the facts behind it are too old, never later', async () => {
    expect(await secondsUntilRefused(block)).toBeLessThan(FACTS + DECISION + 1);
    wire.deaf.on = false;
    await unblock();
  });

  it('a listener that no longer hears finds out, says so, and forgets; one that hears does neither', async () => {
    const said = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    let gaps = 0;
    const heard: string[] = [];
    const stop = await db2.listen(
      'dnb_try',
      (p) => heard.push(p),
      () => gaps++,
      400,
    );
    try {
      await new Promise((r) => setTimeout(r, 1500));
      expect(gaps).toBe(1); // the start
      expect(said).not.toHaveBeenCalled();
      wire.deaf.on = true;
      await expect.poll(() => gaps, { timeout: 5000 }).toBeGreaterThan(1);
      expect(said.mock.calls.flat().join()).toMatch(/connection pooler/);
      wire.deaf.on = false;
      await expect
        .poll(
          async () => {
            await h.db.query(`SELECT pg_notify('dnb_try', 'again')`);
            return heard.length;
          },
          { timeout: 5000 },
        )
        .toBeGreaterThan(0);
    } finally {
      wire.deaf.on = false;
      await stop();
      said.mockRestore();
    }
  });
  it('and a plain connection to PostgreSQL is not taken for a pooler', async () => {
    expect(await h.db.sharesConnections!()).toBe(false);
    expect(await db2.sharesConnections!()).toBe(false);
  });
});
