/** Nobody can use up what all share: tries at signing in, the line, the memory of the server. */
import { EventEmitter } from 'node:events';
import type { ServerResponse } from 'node:http';
import { createServer, type RequestListener, type Server } from 'node:http';
import { connect, createServer as createTcp, type AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../../apps/api/src/app.ts';
import {
  Bandwidth,
  LONGEST_UNREAD_MS,
  MAX_UNREAD,
  PacedStream,
  Unread,
} from '../../apps/api/src/services/bandwidth.ts';
import type { TunnelStream } from '../../apps/api/src/services/streams.ts';
import { clearOfMinuteEnd, Client, createHarness } from '../helpers/harness.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';

describe('tries at signing in', () => {
  it('count together, at whichever copy of DNB they are made; other people are not affected', async () => {
    const h = await createHarness({ signInIpPerMinute: 10 });
    const second = await buildApp(h.config, h.db, { jobs: false });
    try {
      await second.ready();
      const guess = (app: typeof second, ip: string) =>
        app.inject({
          method: 'POST',
          url: '/api/auth/login',
          remoteAddress: ip,
          payload: { email: 'nobody@x.test', password: 'wrong' },
        });
      const flush = async () => {
        for (const a of [h.app, second, h.app]) await a.deps.limiter.flush(); // happens every second by itself
      };
      await clearOfMinuteEnd(20);
      for (let i = 0; i < 6; i++) expect((await guess(h.app, '203.0.113.7')).statusCode).not.toBe(429);
      await flush();
      // The other copy hears of this address when it next writes down its own: a second after the first try there.
      expect((await guess(second, '203.0.113.7')).statusCode).not.toBe(429);
      await flush();
      const there = [];
      for (let i = 0; i < 6; i++) there.push((await guess(second, '203.0.113.7')).statusCode);
      expect(there.filter((s) => s === 429)).toHaveLength(3); // 6 there and 4 here, then no more
      await flush();
      expect((await guess(h.app, '203.0.113.7')).statusCode).toBe(429);
      expect((await guess(h.app, '203.0.113.8')).statusCode).not.toBe(429);
    } finally {
      await second.close();
      await h.close();
    }
  });
});

describe('the share of the line', () => {
  it('a second at once, then as fast as allowed; unused time is not saved up', () => {
    const b = new Bandwidth();
    expect(b.spend('a', 1000, 1000, 0)).toBe(0);
    expect(b.spend('a', 1000, 500, 0)).toBe(500);
    expect(b.spend('a', 1000, 500, 1000)).toBe(0);
    expect(b.spend('a', 1000, 2000, 60_000)).toBe(1000); // a minute of rest is worth one second
    expect(b.spend('b', 1000, 1000, 60_000)).toBe(0); // another one has their own
    expect(b.spend('a', 0, 1e12, 60_000)).toBe(0); // 0: no limit
  });

  class Raw extends EventEmitter {
    sid = 1;
    connectorId = 'c';
    bytesIn = 0;
    bytesOut = 0;
    paused = false;
    ended = 0;
    room = true;
    write() {
      return this.room;
    }
    end() {
      this.ended++;
    }
    pause() {
      this.paused = true;
    }
    resume() {
      this.paused = false;
    }
  }
  const paced = (waits: number[]) => {
    const raw = new Raw();
    return { raw, s: new PacedStream(raw as unknown as TunnelStream, () => waits.shift() ?? 0) };
  };
  const tick = (ms = 0) => new Promise((r) => setTimeout(r, ms));

  it('rests after a piece, and goes on by itself; a reader who paused stays paused', async () => {
    const { raw, s } = paced([30, 30]);
    const got: string[] = [];
    s.on('data', (d: Buffer) => got.push(String(d)));
    await tick();
    raw.emit('data', Buffer.from('1'));
    expect(raw.paused).toBe(true);
    await expect.poll(() => raw.paused).toBe(false);
    raw.emit('data', Buffer.from('2'));
    s.pause();
    await tick(60);
    expect(raw.paused).toBe(true);
    s.resume();
    expect(raw.paused).toBe(false);
    expect(got).toEqual(['1', '2']);
  });
  it('a reader who goes on while it rests does not cut the rest short', async () => {
    const { raw, s } = paced([40]);
    s.on('data', () => undefined);
    await tick();
    raw.emit('data', Buffer.from('1'));
    s.pause();
    s.resume();
    expect(raw.paused).toBe(true);
    await expect.poll(() => raw.paused).toBe(false);
  });
  it('writing: "full" until the wait is over and there is room, then one "drain"', async () => {
    const { raw, s } = paced([30]);
    let drains = 0;
    s.on('drain', () => drains++);
    raw.room = false;
    expect(s.write(Buffer.from('1'))).toBe(false);
    raw.emit('drain');
    expect(drains).toBe(0); // room, but not yet its turn
    await expect.poll(() => drains).toBe(1);
    raw.room = true;
    expect(s.write(Buffer.from('2'))).toBe(true);
  });
  it('passes on how it ended, and keeps nobody waiting afterwards', async () => {
    const { raw, s } = paced([10_000]);
    const ends: unknown[] = [];
    s.on('close', (...a) => ends.push(a));
    s.on('data', () => undefined);
    await tick();
    raw.emit('data', Buffer.from('1'));
    raw.emit('close', 'gone', true);
    expect(ends).toEqual([['gone', true]]);
  });
});

describe('answers that nobody reads', () => {
  const answer = () => ({ writableNeedDrain: true, socket: { bytesWritten: 0 } });
  const watch = (n: number, who = 'eve') => {
    const u = new Unread();
    const ended: number[] = [];
    const raws = Array.from({ length: n }, answer);
    raws.forEach((r, i) => u.watch(who, r as unknown as ServerResponse, () => ended.push(i), i));
    return { u, ended, raws };
  };
  it('a few may wait, for ten minutes; of many the oldest end', () => {
    const { u, ended } = watch(MAX_UNREAD + 3);
    u.look(20_000);
    expect(ended).toEqual([]);
    u.look(40_000);
    expect(ended).toEqual([0, 1, 2]);
    u.close();
    const few = watch(2);
    few.u.look(20_000);
    few.u.look(LONGEST_UNREAD_MS - 1);
    expect(few.ended).toEqual([]);
    few.u.look(LONGEST_UNREAD_MS + 20);
    expect(few.ended).toEqual([0, 1]);
    few.u.close();
  });
  it('one that is read, however slowly a real line may be, or that waits for the app, never ends', () => {
    const { u, ended, raws } = watch(2);
    raws[1]!.writableNeedDrain = false; // nothing to read: the app is silent
    for (let t = 10_000; t < 2 * LONGEST_UNREAD_MS; t += 10_000) {
      raws[0]!.socket.bytesWritten += 20_000; // 2 KB a second
      u.look(t);
    }
    expect(ended).toEqual([]);
    u.close();
  });
  it('a trickle to look alive is not reading', () => {
    const { u, ended, raws } = watch(1);
    for (let t = 10_000; t < 2 * LONGEST_UNREAD_MS; t += 10_000) {
      raws[0]!.socket.bytesWritten += 100;
      u.look(t);
    }
    expect(ended.length).toBeGreaterThan(0);
    u.close();
  });
});

describe('through all of it', () => {
  let b: TcpBench;
  let web: Server;
  let serve: RequestListener = (_q, r) => r.end('ok');
  const echo = createTcp((s) => {
    s.on('error', () => undefined);
    s.pipe(s);
  });
  let app: string;
  let raw: string;
  const MBIT = 40; // 5 MB a second
  beforeAll(async () => {
    b = await tcpBench({ personMbit: MBIT, reverifySeconds: 30 });
    web = createServer((q, r) => serve(q, r));
    for (const s of [web, echo])
      await new Promise<void>((done) => {
        s.listen(0, '127.0.0.1', done);
      });
    app = await b.addApp({
      alias: 'files',
      appType: 'web',
      protocol: 'http',
      port: (web.address() as AddressInfo).port,
    });
    raw = await b.addApp({ alias: 'raw', appType: 'tcp', port: (echo.address() as AddressInfo).port });
  });
  afterAll(async () => {
    web.closeAllConnections();
    web.close();
    echo.close();
    await b.close();
  });
  afterEach(() => {
    serve = (_q, r) => r.end('ok');
  });
  it('a big download arrives whole, and takes the time it should', async () => {
    const c = new Client(b.h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await c.openApp(app);
    const file = Buffer.alloc(12 * 1024 * 1024, 'x');
    serve = (_q, r) => r.end(file);
    const t0 = Date.now();
    const got = await new Promise<number>((done, no) => {
      const s = connect(Number(new URL(b.base).port), '127.0.0.1');
      let n = 0;
      s.on('data', (d) => (n += d.length));
      s.on('error', no);
      s.on('close', () => done(n));
      s.write(
        `GET /f HTTP/1.1\r\nHost: files.apps.localhost:8080\r\nCookie: ${c.cookieHeader()}\r\nConnection: close\r\n\r\n`,
      );
    });
    const seconds = (Date.now() - t0) / 1000;
    expect(got).toBeGreaterThan(file.length);
    expect(seconds).toBeGreaterThan(1.2); // 12.6 MB, of which 5 at once
    expect(seconds).toBeLessThan(6);
  });
  it('a tunnel, too: what goes in comes out, in order, and not faster', async () => {
    const { port } = await b.open(raw);
    const sent = Buffer.alloc(6 * 1024 * 1024);
    for (let i = 0; i < sent.length; i += 4) sent.writeUInt32LE(i, i);
    const t0 = Date.now();
    const got = await new Promise<Buffer>((done, no) => {
      const s = connect(port, '127.0.0.1');
      const parts: Buffer[] = [];
      let n = 0;
      s.on('data', (d) => {
        parts.push(d);
        if ((n += d.length) >= sent.length) {
          done(Buffer.concat(parts));
          s.destroy();
        }
      });
      s.on('error', no);
      s.write(sent);
    });
    expect(got.equals(sent)).toBe(true);
    expect((Date.now() - t0) / 1000).toBeGreaterThan(1); // 12.6 MB both ways
  });
});
