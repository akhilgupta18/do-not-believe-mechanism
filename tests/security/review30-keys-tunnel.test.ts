/** Keys that must not be lost, and connections that must end (review of 2026-12-30). */
import { randomBytes } from 'node:crypto';
import { createServer, connect, type AddressInfo, type Server } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import { loadConfig } from '../../apps/api/src/config.ts';
import { migrate, type Db } from '../../apps/api/src/db/index.ts';
import { AwsKmsProvider } from '../../apps/api/src/services/awsKms.ts';
import { Keyring, LocalKeyProvider, unreachable, VaultTransitProvider } from '../../apps/api/src/services/keys.ts';
import { TunnelHub } from '../../apps/api/src/services/tunnel.ts';
import { testDb } from '../helpers/harness.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';

const ARN = 'arn:aws:kms:eu-central-1:123456789012:key/1111-aaaa';
describe('changing the key that protects the others', () => {
  let db: Db;
  let drop: () => Promise<void>;
  const k1 = randomBytes(32);
  beforeAll(async () => {
    ({ db, drop } = await testDb());
    await migrate(db);
    for (const t of ['tnt_a', 'tnt_b'])
      await db.query(`INSERT INTO tenants (id, name, slug) VALUES ($1, $1, $2)`, [t, t.slice(4) + 'xx']);
  });
  afterAll(() => drop());
  const rows = () =>
    db.query<{ scope: string; wrapped_key: string; kek_id: string }>(
      `SELECT scope, wrapped_key, kek_id FROM data_keys ORDER BY scope`,
    );

  it('an answer of Vault that broke off replaces nothing', async () => {
    const local = new LocalKeyProvider(k1);
    const secret = await new Keyring(db, local).encrypt('tnt_a', 'idp.client_secret', 'x');
    const before = await rows();
    for (const answer of ['', '{"data":{}}', '{"data":{"ciphertext":7}}', '{"data":{"ciphertext":"undefined"}}']) {
      const fetchImpl = (async (_u: string, i?: RequestInit) =>
        new Response(i?.method === 'POST' ? answer : '{"data":{"latest_version":1}}')) as unknown as typeof fetch;
      const vault = new VaultTransitProvider({
        addr: 'https://vault.test',
        token: 't',
        key: 'dnb',
        before: local,
        fetchImpl,
      });
      await expect(new Keyring(db, vault).rotateKek(), answer).rejects.toThrow(/no ciphertext/);
      await expect(vault.unwrap('vault:v1:x', 'vault:dnb:v1', 'c'), answer).rejects.toThrow(/no key in the answer/);
    }
    expect(await rows()).toEqual(before);
    expect(await new Keyring(db, local).decrypt('tnt_a', 'idp.client_secret', secret)).toBe('x');
  });
  it('one key that cannot be opened is named, and the others go on', async () => {
    const old = new LocalKeyProvider(k1);
    await new Keyring(db, old).encrypt('tnt_b', 'idp.client_secret', 'y');
    await db.query(`UPDATE data_keys SET kek_id = 'local:gone' WHERE scope = 'tnt_a'`);
    const next = new LocalKeyProvider(randomBytes(32), [k1]);
    const r = await new Keyring(db, next).rotateKek();
    expect(r).toMatchObject({
      rewrapped: 1,
      unreadable: [{ scope: 'tnt_a', reason: expect.stringMatching(/local:gone is not configured/) }],
    });
    expect((await rows()).map((x) => x.kek_id === r.kekId)).toEqual([false, true]);
  });
});

describe('AWS KMS', () => {
  const env = { AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/x' };
  it('while the source of credentials is away, the ones that still live are used; then it counts as "no answer", not as "no"', async () => {
    let away = false;
    let until = Date.now() + 240_000; // within the five minutes in which new ones are asked for
    const f = (async (u: string | URL) => {
      if (String(u).startsWith('http://169.254.170.2')) {
        if (away)
          throw Object.assign(new TypeError('fetch failed'), {
            cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }),
          });
        return new Response(
          JSON.stringify({
            AccessKeyId: 'a',
            SecretAccessKey: 'b',
            Token: 't',
            Expiration: new Date(until).toISOString(),
          }),
        );
      }
      return new Response(JSON.stringify({ KeyMetadata: { Arn: ARN } }));
    }) as typeof fetch;
    const p = new AwsKmsProvider(ARN, { env, fetchImpl: f });
    await p.currentKekId();
    away = true;
    expect(await p.currentKekId()).toBe(`aws-kms:${ARN}`);
    vi.spyOn(Date, 'now').mockReturnValue(until + 1000);
    try {
      const e = await p.currentKekId().catch((x: unknown) => x);
      expect((e as Error).message).toMatch(/no credentials .*ECONNREFUSED/);
      expect(unreachable(e)).toBe(true);
    } finally {
      vi.restoreAllMocks();
    }
    const none = new AwsKmsProvider(ARN, {
      env,
      fetchImpl: (async () => new Response('no', { status: 403 })) as typeof fetch,
    });
    expect(unreachable(await none.currentKekId().catch((x: unknown) => x))).toBe(false); // that is an answer
    until = 0;
  });
  it('the plain data key goes over TLS, and nowhere else', async () => {
    const at = (url: string) => new AwsKmsProvider(ARN, { env: { ...env, AWS_ENDPOINT_URL_KMS: url } });
    expect(() => at('http://kms.example.com')).toThrow(/AWS_ENDPOINT_URL_KMS must start with https/);
    expect(() => at('https://vpce-1.kms.test')).not.toThrow();
    const how: (string | undefined)[] = [];
    const f = (async (_u: string, i: RequestInit) => {
      how.push(i.redirect);
      return new Response('{}', { status: 500 });
    }) as unknown as typeof fetch;
    await new AwsKmsProvider(ARN, { env: { AWS_ACCESS_KEY_ID: 'a', AWS_SECRET_ACCESS_KEY: 'b' }, fetchImpl: f })
      .wrap(randomBytes(32), 'c')
      .catch(() => 0);
    expect(how).toEqual(['error']);
  });
});

it('demo accounts are never the default for a database somewhere else', () => {
  const demo = (url?: string, flag?: string) => {
    vi.stubEnv('DATABASE_URL', url as string);
    vi.stubEnv('DNB_DEMO_MODE', flag as string);
    vi.stubEnv('PUBLIC_URL', undefined as unknown as string);
    try {
      return loadConfig().demoMode;
    } finally {
      vi.unstubAllEnvs();
    }
  };
  expect(demo()).toBe(true);
  expect(demo('postgres://me@localhost/dnb')).toBe(true);
  expect(demo('postgres://me@db.example.com/dnb')).toBe(false);
  expect(demo('postgres://me@localhost/dnb?host=db.example.com')).toBe(false);
  expect(demo('postgres://me@db.example.com/dnb', 'true')).toBe(true);
});

it('after an outage, an answer through another replica ends the short patience', async () => {
  const hub = new TunnelHub();
  let there = false;
  const asked: number[] = [];
  hub.forwarder = async () => {
    asked.push(Date.now());
    return there ? ({ ok: true, status: 200, headers: {}, bodyB64: '' } as never) : null;
  };
  const go = () => hub.dispatch('g', { kind: 'http' } as never, 8000);
  await expect(go()).rejects.toThrow(/no connector/);
  there = true;
  await go();
  there = false;
  const t0 = Date.now();
  setTimeout(() => (there = true), 1000); // between two polls of the connector
  await expect(go()).resolves.toMatchObject({ ok: true });
  expect(Date.now() - t0).toBeGreaterThan(500);
}, 15_000);

describe('a tunnel', () => {
  let b: TcpBench;
  let echo: Server;
  let app = '';
  beforeAll(async () => {
    b = await tcpBench({ reverifySeconds: 1 });
    echo = createServer((s) => {
      s.on('error', () => undefined);
      s.pipe(s);
    });
    await new Promise<void>((r) => echo.listen(0, '127.0.0.1', () => r()));
    app = await b.addApp({ alias: 'echo30', appType: 'tcp', port: (echo.address() as AddressInfo).port });
  });
  afterAll(async () => {
    echo?.close();
    await b?.close();
  });
  const talk = async () => {
    const o = await b.open(app);
    const s = connect(o.port, '127.0.0.1');
    s.on('error', () => undefined);
    const heard = new Promise<string>((r) => s.once('data', (d) => r(String(d))));
    s.write('one');
    expect(await heard).toBe('one');
    return { ...o, s };
  };
  it('that is no longer allowed ends, also while the database takes no changes', async () => {
    const t = await talk();
    const db = b.h.db as unknown as { query: (sql: string, p?: unknown[]) => Promise<unknown> };
    const real = db.query;
    db.query = (sql, p) =>
      /UPDATE access_sessions SET terminated_at = now\(\), terminated_by = 'policy'/.test(sql)
        ? Promise.reject(new Error('cannot execute UPDATE in a read-only transaction'))
        : real.call(b.h.db, sql, p);
    try {
      await real.call(b.h.db, `UPDATE applications SET status = 'draft' WHERE id = $1`, [app]);
      await expect.poll(() => t.closed.length, { timeout: 8000 }).toBe(1);
      expect(t.closed[0]!.code).toBe(4403);
    } finally {
      db.query = real;
      await real.call(b.h.db, `UPDATE applications SET status = 'published' WHERE id = $1`, [app]);
    }
  }, 20_000);
  it.each([
    ['ended by an administrator', /ended by an administrator/],
    ['device revoked', /^access session ended$/],
  ])(
    'whose access session was %s says no more than it should',
    async (reason, said) => {
      const t = await talk();
      await b.h.db.query(`UPDATE access_sessions SET terminated_at = now(), termination_reason = $2 WHERE id = $1`, [
        t.sessionId,
        reason,
      ]);
      await expect.poll(() => t.closed.length, { timeout: 8000 }).toBe(1);
      expect(t.closed[0]).toMatchObject({ code: 4410, reason: expect.stringMatching(said) });
    },
    20_000,
  );
  it('a flood of tiny messages before the app answers is held back, not kept', async () => {
    const o = await b.open(app);
    const streams = b.h.app.deps.streams as unknown as { open: (...a: unknown[]) => Promise<unknown> };
    const real = streams.open;
    let on = () => undefined as void;
    const until = new Promise<void>((r) => (on = r));
    streams.open = async (...a) => {
      await until;
      return real.apply(b.h.app.deps.streams, a);
    };
    const paused = vi.spyOn(WebSocket.prototype, 'pause');
    try {
      const ws = new WebSocket(`${b.base.replace('http', 'ws')}/api/tunnel/connect`, {
        headers: { authorization: `Bearer ${o.info.token}` },
      });
      await new Promise((r) => ws.once('open', r));
      for (let i = 0; i < 1000; i++) ws.send('x');
      await new Promise((r) => setTimeout(r, 300));
      expect(paused).not.toHaveBeenCalled(); // a program that says a little is fine
      for (let i = 0; i < 4000; i++) ws.send('x');
      await expect.poll(() => paused.mock.calls.length).toBeGreaterThan(0);
      ws.terminate();
    } finally {
      on();
      streams.open = real;
      paused.mockRestore();
    }
  }, 20_000);
});
