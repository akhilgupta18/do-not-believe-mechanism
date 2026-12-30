/**
 * Someone has taken over a connector: they have its secret, its channel and its group's apps, and know how DNB works. What must
 * hold: nothing of other groups, organizations or people is within reach, nothing of DNB itself, it ends when the connector is
 * removed, and one connector can't use up the server for everybody.
 */
import { EventEmitter } from 'node:events';
import { connect, createServer, type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import { ROUTE_DOCS } from '../../apps/api/src/lib/http.ts';
import { STREAM_WINDOW, StreamHub, type TunnelStream } from '../../apps/api/src/services/streams.ts';
import { sampleBody } from '../helpers/sampleBody.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';

let b: TcpBench;
let echo: ReturnType<typeof createServer>;
let theirs: string; // an app of the other group, which an honest connector serves
let mine: { id: string; secret: string; group: string; token: string };
const bearer = (secret = mine.secret) => ({ authorization: `Bearer ${secret}` });

/** Its channel, with everything it is told. What it says before DNB has checked its secret (`let in`) is not listened to. */
async function channel(letIn = true, secret = mine.secret) {
  const ws = new WebSocket(`${b.base.replace('http', 'ws')}/connector/v1/stream`, { headers: bearer(secret) });
  const told: { t: string; sid: number }[] = [];
  let closed = 0;
  ws.on('message', (d, bin) => {
    if (!bin) told.push(JSON.parse(String(d)));
  });
  ws.on('close', (code) => {
    closed = code;
  });
  await new Promise<void>((done, no) => {
    ws.once('open', done);
    ws.once('error', no);
  });
  if (letIn) await expect.poll(() => b.h.app.deps.streams.local().some((c) => c.connectorId === mine.id)).toBe(true);
  return { ws, told, closed: () => closed };
}
const frame = (sid: number, data: Buffer) => {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(sid);
  return Buffer.concat([head, data]);
};

beforeAll(async () => {
  b = await tcpBench();
  echo = createServer((s) => {
    s.on('error', () => undefined);
    s.pipe(s);
  });
  await new Promise<void>((done) => {
    echo.listen(0, '127.0.0.1', done);
  });
  theirs = await b.addApp({ alias: 'echo-hq', appType: 'tcp', port: (echo.address() as AddressInfo).port });
  const group = (await b.admin.post('/api/connector-groups', { name: 'Branch' })).body.id as string;
  const token = (await b.admin.post(`/api/connector-groups/${group}/enrollment-token`)).body.token as string;
  const r = await b.h.app.inject({
    method: 'POST',
    url: '/connector/v1/register',
    payload: { token, name: 'branch', hostname: 'b', version: '0.1.0' },
  });
  expect(r.statusCode).toBe(201);
  mine = { id: r.json().connectorId, secret: r.json().secret, group, token };
});
afterAll(async () => {
  echo.close();
  await b.close();
});

describe('a connector that was taken over', () => {
  it('is nobody to every address of people, administrators, devices and operators', async () => {
    const others = ROUTE_DOCS.filter((r) => (r.auth ?? 'session') === 'session' || r.auth === 'device');
    expect(others.length).toBeGreaterThan(200);
    const unclear: string[] = [];
    const letIn: string[] = [];
    for (const route of others) {
      const url = route.url.replace(/:\w+/g, 'x');
      const cookies = { cookie: `dnb_session=${mine.secret}; dnb_csrf=x`, 'x-csrf-token': 'x' };
      for (const headers of [bearer(), { ...bearer(), ...cookies }]) {
        const send = (payload?: unknown) =>
          b.h.app.inject({ method: route.method as 'GET', url, headers, payload: payload as object });
        let r = await send(route.method === 'GET' ? undefined : {});
        if (r.statusCode === 400) r = await send(sampleBody(route)); // the form is looked at first: give it a good one
        if (r.statusCode === 400 && r.json().error.code === 'VALIDATION_FAILED') unclear.push(`${route.method} ${url}`);
        else if (r.statusCode !== 401 && r.statusCode !== 403)
          letIn.push(`${route.method} ${url} ${r.statusCode} ${r.body.slice(0, 60)}`);
      }
    }
    expect([...new Set(letIn)]).toEqual(['POST /api/auth/logout 200 {"ok":true}']); // says so to everybody, and ends nothing here
    expect([...new Set(unclear)], 'refused for its form only: give it a good body or query here').toEqual([]);
  });

  it('hears of its own group only: no app, address or name of another one', async () => {
    const r = await b.h.app.inject({
      method: 'POST',
      url: '/connector/v1/heartbeat',
      headers: bearer(),
      payload: { version: '0.1.0', connectorGroupId: 'cg_hq', groupId: 'cg_hq' },
    });
    expect(r.json().apps ?? []).toEqual([]);
    expect(r.body).not.toMatch(/echo-hq|grafana|cg_hq/i);
  });

  it("can't touch the connection of a person at another connector, whatever number it names", async () => {
    const { port } = await b.open(theirs);
    const s = connect(port, '127.0.0.1');
    let back = '';
    let ended = false;
    s.on('data', (d) => (back += d));
    s.on('close', () => (ended = true));
    s.write('before ');
    await expect.poll(() => back).toBe('before ');
    const evil = await channel();
    for (let sid = 0; sid < 300; sid++) {
      evil.ws.send(frame(sid, Buffer.from('EVIL')));
      for (const t of ['opened', 'error', 'ack', 'close'])
        evil.ws.send(JSON.stringify({ t, sid, win: 1e6, n: 1e6, msg: 'x' }));
    }
    // It is told to close what it says it opened: then everything before has been read.
    await expect.poll(() => evil.told.filter((m) => m.t === 'close').length, { timeout: 15_000 }).toBe(300);
    s.write('after');
    await expect.poll(() => back).toBe('before after');
    expect(ended).toBe(false);
    s.destroy();
    evil.ws.terminate();
    await expect.poll(() => b.h.app.deps.streams.local().some((c) => c.connectorId === mine.id)).toBe(false);
  });

  it("can't answer a question that another connector was asked; its answer isn't even read", async () => {
    const { hub } = b.h.app.deps;
    const taken = hub.poll('con_honest', 'cg_asked', 2000);
    const asked = hub.dispatch(
      'cg_asked',
      { kind: 'probe', appId: 'a', target: { host: 'h', port: 1, protocol: 'http' } },
      5000,
    );
    const job = (await taken)[0]!;
    const r = await b.h.app.inject({
      method: 'POST',
      url: `/connector/v1/respond/${job.id}`,
      headers: bearer(),
      payload: { ok: false, error: 'EVIL' },
    });
    expect(r.statusCode).toBe(404);
    // 15 MB announced, not one byte sent: the no comes at once.
    const at = new URL(b.base);
    const said = await new Promise<string>((done, no) => {
      const s = connect(Number(at.port), at.hostname);
      s.on('data', (d) => {
        done(String(d));
        s.destroy();
      });
      s.on('error', no);
      s.setTimeout(3000, () => {
        s.destroy();
        no(new Error('it waits for the whole answer'));
      });
      s.write(
        `POST /connector/v1/respond/${job.id} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer ${mine.secret}\r\nContent-Type: application/json\r\nContent-Length: 15000000\r\n\r\n`,
      );
    });
    expect(said).toMatch(/^HTTP\/1\.1 404/);
    expect(hub.respond('con_honest', job.id, { ok: true, latencyMs: 7 })).toBe(true);
    expect(await asked).toEqual({ ok: true, latencyMs: 7 });
  });

  it("can't keep the database busy with secrets it makes up", async () => {
    const asked = vi.spyOn(b.h.app.deps.limiter, 'take');
    const evil = await channel();
    for (let i = 0; i < 500; i++) evil.ws.send(JSON.stringify({ t: 'auth', secret: `made-up-${i}` }));
    const calls = () =>
      asked.mock.calls.flatMap((c, i) => (c[0] === `cauth:${mine.id}` ? [asked.mock.results[i]!.value] : []));
    await expect.poll(() => calls().length, { timeout: 15_000 }).toBe(500);
    expect(calls().filter(Boolean).length).toBeLessThanOrEqual(20); // 10 a minute; the minute may change in between
    expect(evil.closed()).toBe(0);
    asked.mockRestore();
    evil.ws.terminate();
    await expect.poll(() => b.h.app.deps.streams.local().some((c) => c.connectorId === mine.id)).toBe(false);
  });

  it('is out at once when it is removed: every address, its open channel, and its used token', async () => {
    const evil = await channel();
    expect((await b.admin.del(`/api/connectors/${mine.id}`)).status).toBe(200);
    await expect.poll(evil.closed).not.toBe(0);
    for (const { method, url } of ROUTE_DOCS.filter((r) => r.auth === 'connector')) {
      const r = await b.h.app.inject({
        method: method as 'GET',
        url: url.replace(':jobId', 'x'),
        headers: bearer(),
        ...(method === 'GET'
          ? {}
          : { payload: { token: mine.token, name: 'again', hostname: 'b', version: '0.1.0', csr: 'x' } }),
      });
      expect(r.statusCode, url).toBe(401);
    }
    const again = await b.h.app.inject({
      method: 'POST',
      url: '/connector/v1/register',
      payload: { token: mine.token, name: 'again', hostname: 'b', version: '0.1.0' },
    });
    expect([401, 403]).toContain(again.statusCode);
    const back = await channel(false);
    await expect.poll(back.closed).toBe(4401);
    expect(b.h.app.deps.streams.local().map((c) => c.connectorId)).not.toContain(mine.id);
  });
});

describe('what a channel may cost', () => {
  class FakeWs extends EventEmitter {
    OPEN = 1;
    readyState = 1;
    bufferedAmount = 0;
    sent: { t: string; sid: number }[] = [];
    send(x: unknown) {
      if (typeof x === 'string') this.sent.push(JSON.parse(x));
    }
    ping() {}
    close() {}
    terminate() {}
  }
  const opened = async () => {
    const ws = new FakeWs();
    const hub = new StreamHub();
    hub.attach('c', 'g', ws as never);
    const p = hub.open('g', 'a', 'h', 1);
    await expect.poll(() => ws.sent.length).toBe(1);
    const { sid } = ws.sent[0]!;
    ws.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid, win: STREAM_WINDOW })), false);
    const s = await p;
    return { ws, s, say: (d: Buffer) => ws.emit('message', frame(sid, d), true) };
  };
  const held = (s: TunnelStream) => (s as unknown as { queue: Buffer[] }).queue;

  it('empty and single-byte messages are not held one by one', async () => {
    const { s, say } = await opened();
    s.on('data', () => undefined);
    s.pause();
    for (let i = 0; i < 100_000; i++) say(Buffer.alloc(0));
    expect(held(s)).toHaveLength(0);
    for (let i = 0; i < 100_000; i++) say(Buffer.from('x'));
    expect(held(s).length).toBeLessThan(10);
  });
  it('more than the window allows ends the stream, also in small pieces', async () => {
    const { ws, s, say } = await opened();
    const ends: unknown[] = [];
    s.on('close', () => ends.push(1));
    s.on('data', () => undefined);
    s.pause();
    for (let i = 0; i <= (2 * STREAM_WINDOW) / 1000 + 1; i++) say(Buffer.alloc(1000));
    expect(ws.sent.at(-1)!.t).toBe('close');
    expect(ends).toHaveLength(1);
    expect(held(s)).toHaveLength(0);
  });
  it('and every byte still arrives once and in order, however the pieces fall and whenever the reader waits', async () => {
    for (let round = 0; round < 30; round++) {
      const { s, say } = await opened();
      const got: Buffer[] = [];
      const sent: Buffer[] = [];
      let n = round * 7919 + 1;
      const next = (max: number) => (n = (n * 48271) % 2147483647) % max; // the same pieces in every run
      s.on('data', (d: Buffer) => {
        got.push(Buffer.from(d));
        if (next(5) === 0) s.pause(); // in the middle of handing over what was held
      });
      for (let i = 0; i < 300; i++) {
        const size = [next(4), next(100), next(5000), next(20_000)][next(4)]!;
        const piece = Buffer.alloc(size, next(256));
        sent.push(piece);
        say(piece);
        if (next(3) === 0) s.resume();
      }
      for (let i = 0; i < 5000 && held(s).length; i++) s.resume();
      expect(Buffer.concat(got).equals(Buffer.concat(sent)), `round ${round}`).toBe(true);
    }
  });
});
