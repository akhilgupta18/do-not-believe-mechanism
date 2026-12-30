/** The way of a request through DNB, with a real connector and real sockets: streams, pauses, and bodies that never arrive. */
import { createServer, request, type IncomingMessage, type Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { tempDir } from '../helpers/tmp.ts';
import type { Harness, Client as ClientType } from '../helpers/harness.ts';

vi.hoisted(() => {
  process.env.DNB_UPSTREAM_IDLE_SECONDS = '1';
});
const { Client, createHarness } = await import('../helpers/harness.ts');
const { Connector } = await import('../../apps/connector/src/connector.ts');
const { BODY_TIME } = await import('../../apps/api/src/app.ts');

let h: Harness;
let con: InstanceType<typeof Connector>;
let web: Server;
let port = 0;
let alice: ClientType;
const usual = { ...BODY_TIME };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const SIZE = 48 * 1024 * 1024;
let received = 0;
let firstEvent: (() => void) | undefined;
beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as AddressInfo).port;
  web = createServer((q, r) => {
    if (q.url === '/events') {
      r.writeHead(200, { 'content-type': 'text/event-stream', 'x-own': 'yes' });
      r.flushHeaders();
      firstEvent = () => void r.end('data: first\n\n');
      return;
    }
    if (q.url === '/silent') {
      r.writeHead(200, { 'content-length': '10' });
      r.write('x');
      return;
    }
    if (q.url === '/late-upload') {
      received = 0;
      setTimeout(() => {
        q.on('data', (d: Buffer) => {
          received += d.length;
        });
        q.on('end', () => r.end(String(received)));
      }, 800);
      return;
    }
    r.writeHead(200, { 'content-length': String(SIZE) });
    r.end(Buffer.alloc(SIZE, 1));
  });
  await new Promise<void>((r) => web.listen(0, '127.0.0.1', () => r()));
  await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_wiki'`, [
    (web.address() as AddressInfo).port,
  ]);
  con = new Connector({
    controlPlaneUrl: `http://127.0.0.1:${port}`,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnbs-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await con.start();
  for (let i = 0; i < 100 && !h.app.deps.streams.connected('cg_hq').length; i++) await sleep(50);
  alice = new Client(h.app);
  await alice.login('alice');
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  await alice.openApp('app_wiki');
});
afterAll(async () => {
  Object.assign(BODY_TIME, usual);
  con?.stop();
  web?.closeAllConnections();
  web?.close();
  await h?.close();
});
const host = () => `wiki.apps.localhost:${port}`;
const open = (
  path: string,
  o: { method?: string; headers?: Record<string, string>; send?: (r: ReturnType<typeof request>) => void } = {},
) =>
  new Promise<IncomingMessage>((resolve, reject) => {
    const r = request(
      {
        host: '127.0.0.1',
        port,
        path,
        method: o.method ?? 'GET',
        agent: false,
        headers: { host: host(), cookie: alice.cookieHeader(), ...o.headers },
      },
      resolve,
    );
    r.on('error', reject);
    if (o.send) o.send(r);
    else r.end();
  });
const rest = (r: IncomingMessage) =>
  new Promise<{ bytes: number; ok: boolean }>((done) => {
    let bytes = 0;
    r.on('data', (d: Buffer) => {
      bytes += d.length;
    });
    r.on('close', () => done({ bytes, ok: r.complete }));
    r.on('error', () => undefined);
  });

it('an event stream is open for the page before its first event', async () => {
  const r = await open('/events'); // answered, although the app says nothing before we let it
  expect(r.statusCode).toBe(200);
  firstEvent!();
  expect(r.headers['x-own']).toBe('yes');
  expect(await rest(r)).toEqual({ bytes: 'data: first\n\n'.length, ok: true });
});

describe('the time an app may be silent (1 s here)', () => {
  it('does not run while the visitor has paused the download', async () => {
    const r = await open('/');
    let bytes = 0;
    r.on('data', (d: Buffer) => {
      bytes += d.length;
    });
    await expect.poll(() => bytes).toBeGreaterThan(0);
    r.pause();
    await sleep(2500);
    r.resume();
    await new Promise<void>((done) => {
      r.on('close', () => done());
    });
    expect([bytes, r.complete]).toEqual([SIZE, true]);
  }, 20_000);
  it('still ends an answer that stops half-way', async () => {
    expect(await rest(await open('/silent'))).toEqual({ bytes: 1, ok: false });
  });
});

describe('half a request', () => {
  /** How long the connection stays open after this was sent. */
  const held = (text: string, more?: (s: ReturnType<typeof connect>) => void) =>
    new Promise<number>((done) => {
      const s = connect(port, '127.0.0.1');
      const at = Date.now();
      s.on('error', () => undefined);
      s.on('close', () => done(Date.now() - at));
      s.on('data', () => undefined);
      s.write(text);
      more?.(s);
      setTimeout(() => {
        s.destroy();
      }, 4000).unref();
    });
  it('does not hold a connection for ever: at the console, at an app, signed in or not', async () => {
    Object.assign(BODY_TIME, { api: 400, step: 200 });
    const head = (path: string, name: string, cookie = '') =>
      `POST ${path} HTTP/1.1\r\nHost: ${name}\r\nContent-Type: application/json\r\nContent-Length: 50\r\n${cookie}\r\n{`;
    const drip = (s: ReturnType<typeof connect>) => {
      const t = setInterval(() => {
        if (s.destroyed) clearInterval(t);
        else s.write('x');
      }, 100);
    };
    const times = await Promise.all([
      held(head('/api/auth/login', `localhost:${port}`)),
      held(head('/api/auth/login', `localhost:${port}`), drip),
      held(head('/x', host())),
      held(head('/x', host(), `Cookie: ${alice.cookieHeader()}\r\nSec-Fetch-Site: same-origin\r\n`)),
    ]);
    for (const t of times) expect(t).toBeLessThan(2500);
  });
  it('an upload that goes on, or waits for a slow app, is left alone', async () => {
    Object.assign(BODY_TIME, { api: 300, step: 150 });
    const headers = { 'sec-fetch-site': 'same-origin', 'content-type': 'application/octet-stream' };
    const big = Buffer.alloc(12 * 1024 * 1024, 1);
    const slowApp = await open('/late-upload', {
      method: 'POST',
      headers: { ...headers, 'content-length': String(big.length) },
      send: (r) => r.end(big),
    });
    slowApp.resume();
    expect(slowApp.statusCode).toBe(200);
    expect(received).toBe(big.length);
    const n = 1_500_000;
    const slowLine = await open('/late-upload', {
      method: 'POST',
      headers: { ...headers, 'content-length': String(n) },
      send: (r) => {
        let sent = 0;
        const t = setInterval(() => {
          sent += 100_000;
          if (sent === n) {
            clearInterval(t);
            r.end(Buffer.alloc(100_000));
          } else r.write(Buffer.alloc(100_000));
        }, 70);
      },
    });
    slowLine.resume();
    expect(slowLine.statusCode).toBe(200);
    expect(received).toBe(n);
  }, 20_000);
});

it('a failing SIEM destination is a state (a gauge), also between two attempts and next to one that works', async () => {
  const t = (await h.db.one<{ t: string }>(`SELECT tenant_id AS t FROM users WHERE id = 'usr_admin'`))!.t;
  const { auditStreamSweep } = await import('../../apps/api/src/services/auditStream.ts');
  const gauge = async () => (await h.app.deps.metrics.auditSinksFailing.get()).values[0]?.value;
  await auditStreamSweep(h.app.deps);
  expect(await gauge()).toBe(0);
  const cols = (
    await h.db.query<{ column_name: string }>(
      `SELECT column_name FROM information_schema.columns WHERE table_name = 'audit_sinks' AND is_nullable = 'NO' AND column_default IS NULL`,
    )
  ).map((c) => c.column_name);
  const values: Record<string, unknown> = {
    id: '',
    tenant_id: t,
    name: 'S',
    kind: 'webhook',
    format: 'json',
    url: 'https://siem.example.test/',
  };
  for (const [id, failures] of [
    ['snk_a', 4],
    ['snk_b', 0],
  ] as const) {
    const row = {
      ...Object.fromEntries(cols.map((c) => [c, values[c] ?? 'x'])),
      id,
      failures,
      next_attempt_at: new Date(Date.now() + 900_000),
    };
    await h.db.query(
      `INSERT INTO audit_sinks (${Object.keys(row).join(', ')}) VALUES (${Object.keys(row)
        .map((_k, i) => `$${i + 1}`)
        .join(', ')})`,
      Object.values(row),
    );
  }
  await auditStreamSweep(h.app.deps);
  expect(await gauge()).toBe(1);
  await h.db.query(`UPDATE audit_sinks SET enabled = false WHERE id = 'snk_a'`);
  await auditStreamSweep(h.app.deps);
  expect(await gauge()).toBe(0);
});
