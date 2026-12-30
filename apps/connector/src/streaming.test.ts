/**
 * Streaming web data path + flow control, end to end with a REAL connector:
 * browser → broker (HTTP/1.1 over a tunnel stream) → connector (TCP relay) → private app.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createServer, request, type Server } from 'node:http';
import { createServer as createHttps } from 'node:https';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer as createTcp, type Server as TcpServer } from 'node:net';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { Connector } from './connector.ts';
import WebSocket from 'ws';
import { Client, createHarness, type Harness } from '../../../tests/helpers/harness.ts';
import { tempDir } from '../../../tests/helpers/tmp.ts';

let h: Harness;
let c: Connector;
let port = 0;
let web: Server;
let echo: TcpServer;
let blackhole: TcpServer;
const big = Buffer.alloc(40 * 1024 * 1024);
for (let i = 0; i < big.length; i += 4) big.writeUInt32BE(i, i); // non-repeating content
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
let lastSeen: { method?: string; bytes: number; contentSha?: string; sha?: string } = { bytes: 0 };

beforeAll(async () => {
  h = await createHarness();
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as { port: number }).port;
  web = createServer((req, res) => {
    const u = new URL(req.url ?? '/', 'http://x');
    if (u.pathname === '/bytes') {
      const n = Number(u.searchParams.get('n'));
      res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': n });
      return res.end(big.subarray(0, n));
    }
    if (u.pathname === '/upload') {
      const hash = createHash('sha256');
      let n = 0;
      req.on('data', (d: Buffer) => {
        n += d.length;
        hash.update(d);
      });
      return req.on('end', () => {
        lastSeen = {
          method: req.method,
          bytes: n,
          contentSha: String(req.headers['x-dnb-content-sha256']),
          sha: hash.digest('hex'),
        };
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ n }));
      });
    }
    if (u.pathname === '/bye') {
      res.writeHead(200, { connection: 'close', 'content-length': '3' });
      return res.end('bye');
    }
    if (u.pathname === '/close') {
      res.writeHead(200, { 'content-type': 'application/octet-stream', connection: 'close' });
      return res.end(big.subarray(0, 8 << 20));
    } // the end of the body is the end of the connection
    if (u.pathname === '/who') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end(`${req.headers['x-dnb-user-email']}|${req.socket.remotePort}`);
    }
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  });
  echo = createTcp((s) => {
    s.on('error', () => undefined);
    s.pipe(s);
  });
  blackhole = createTcp((s) => {
    s.on('error', () => undefined);
    s.pause();
  }); // accepts, never reads: a stalled upstream
  for (const s of [web, echo, blackhole]) await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
  const p = (s: Server | TcpServer) => (s.address() as { port: number }).port;
  await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_wiki'`, [
    p(web),
  ]);
  await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_echo'`, [
    p(echo),
  ]);
  await h.db.query(
    `UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1, app_type = 'tcp' WHERE id = 'app_bastion'`,
    [p(blackhole)],
  );
  c = new Connector({
    controlPlaneUrl: `http://127.0.0.1:${port}`,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnbs-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await c.start();
  for (let i = 0; i < 50 && !h.app.deps.streams.connected('cg_hq').length; i++)
    await new Promise((r) => setTimeout(r, 50));
});
afterAll(async () => {
  c?.stop();
  for (const s of [web, echo, blackhole]) s?.close();
  await h?.close();
});

/** Real-socket request on the app origin; returns status, body hash and size. */
function appReq(method: string, path: string, cookie: string, body?: Buffer, chunked = false) {
  return new Promise<{ status: number; bytes: number; sha: string; headers: Record<string, unknown>; text: string }>(
    (resolve, reject) => {
      const r = request(
        {
          host: '127.0.0.1',
          port,
          method,
          path,
          headers: {
            host: `wiki.apps.localhost:${port}`,
            cookie,
            'sec-fetch-site': 'same-origin', // as a browser on the app's page
            ...(body && !chunked ? { 'content-length': String(body.length) } : {}),
          },
        },
        (res) => {
          const hash = createHash('sha256');
          let n = 0;
          const head: Buffer[] = [];
          res.on('data', (d: Buffer) => {
            n += d.length;
            hash.update(d);
            if (n <= 4096) head.push(d);
          });
          res.on('end', () =>
            resolve({
              status: res.statusCode!,
              bytes: n,
              sha: hash.digest('hex'),
              headers: res.headers,
              text: Buffer.concat(head).toString(),
            }),
          );
        },
      );
      r.on('error', reject);
      if (body && chunked) {
        for (let i = 0; i < body.length; i += 1 << 20) r.write(body.subarray(i, i + (1 << 20)));
        r.end();
      } else r.end(body);
    },
  );
}

async function appCookie(user = 'alice', device = 'dev_alice_mbp'): Promise<string> {
  const u = new Client(h.app);
  await u.login(user);
  await u.post(`/api/portal/devices/${device}/use-demo`);
  const acc = await u.post('/api/portal/apps/app_wiki/access');
  const l = new URL(acc.body.launch.url);
  const start = await appReq('GET', l.pathname + l.search, '');
  const nonce = String((start.headers['set-cookie'] as string[])[0]).split(';')[0]!;
  const conf = new URL(String(start.headers.location));
  const fin = new URL(String((await u.get(conf.pathname + conf.search)).headers.location));
  const finish = await appReq('GET', fin.pathname + fin.search, nonce);
  return ([] as string[])
    .concat(finish.headers['set-cookie'] as string[])
    .find((x) => x.startsWith('dnb_app='))!
    .split(';')[0]!;
}

describe('streaming web data path', () => {
  let cookie = '';
  beforeAll(async () => {
    cookie = await appCookie();
  });

  it('downloads far beyond the old 10 MiB tunnel cap, byte-exact', async () => {
    const r = await appReq('GET', `/bytes?n=${32 * 1024 * 1024}`, cookie);
    expect(r.status).toBe(200);
    expect(r.bytes).toBe(32 * 1024 * 1024);
    expect(r.sha).toBe(sha(big.subarray(0, 32 * 1024 * 1024)));
  });

  it('streams uploads: small bodies are signed by hash, large ones marked UNSIGNED-PAYLOAD', async () => {
    const small = big.subarray(0, 300 * 1024);
    const sr = await appReq('POST', '/upload', cookie, small);
    expect(sr.status).toBe(200);
    expect(lastSeen).toMatchObject({ bytes: small.length, sha: sha(small), contentSha: sha(small) });
    const large = big.subarray(0, 24 * 1024 * 1024);
    const lr = await appReq('POST', '/upload', cookie, large, true);
    expect(lr.status).toBe(200);
    expect(lastSeen).toMatchObject({ bytes: large.length, sha: sha(large), contentSha: 'UNSIGNED-PAYLOAD' });
  });

  it('when as many connections as allowed are open, a new one is refused as "busy", and those that are open go on', async () => {
    const budget = h.app.deps.budget as unknown as { max: { all: number; tenant: number; one: number }; open: number };
    const max = budget.max;
    const other = await appCookie();
    await expect.poll(async () => (await appReq('GET', '/hello', other)).status).toBe(200);
    try {
      budget.max = { all: 0, tenant: 0, one: 0 };
      expect((await appReq('GET', '/hello', other)).status).toBe(200); // over the connection they still have
      h.app.deps.budget.makeRoom();
      await expect.poll(() => budget.open).toBe(0);
      const no = await appReq('GET', '/hello', other);
      expect(no.status).toBe(503); // a new one isn't given
      expect(no.headers['retry-after']).toBe('10');
      expect(no.text).toMatch(/connections open/);
      expect(no.text).not.toMatch(/DNB_BUSY|undefined/);
    } finally {
      budget.max = max;
    }
    expect((await appReq('GET', '/hello', other)).status).toBe(200);
    h.app.deps.budget.makeRoom();
    await expect.poll(() => budget.open).toBe(0); // everything was given back
  });
  it('the connector has a limit of its own, for whatever the control plane asks', async () => {
    const own = c as unknown as {
      o: { maxStreams?: number };
      sockets: Set<unknown>;
      stats: { streamsRefused: number };
    };
    h.app.deps.budget.makeRoom();
    await expect.poll(() => own.sockets.size).toBe(0);
    own.o.maxStreams = 2;
    const { hub, ...deps } = h.app.deps;
    void hub;
    const row = (await h.db.one<{ g: string; h: string; p: number }>(
      `SELECT connector_group_id AS g, internal_host AS h, internal_port AS p FROM applications WHERE id = 'app_wiki'`,
    ))!;
    const open = () => deps.streams.open(row.g, 'app_wiki', row.h, row.p);
    try {
      const all = await Promise.allSettled(Array.from({ length: 30 }, open));
      const got = all.flatMap((x) => (x.status === 'fulfilled' ? [x.value] : []));
      expect(got.length).toBe(2);
      expect(own.sockets.size).toBe(2);
      expect(own.stats.streamsRefused).toBeGreaterThanOrEqual(28);
      expect(String((all.find((x) => x.status === 'rejected') as PromiseRejectedResult).reason)).toMatch(
        /as many connections open as it may/,
      );
      for (const s of got) s.end();
      await expect.poll(() => own.sockets.size).toBe(0);
      (await open()).end(); // room again
    } finally {
      delete own.o.maxStreams;
    }
  });

  it('connections that are still dialling end with the channel, and with the connector', async (t) => {
    // An address that never answers (kept free for documentation). Where the network says "no" at once, there is nothing to test.
    const { connect } = await import('node:net');
    const silent = await new Promise<boolean>((ok) => {
      const s = connect(81, '203.0.113.7');
      s.once('error', () => ok(false));
      setTimeout(() => (s.destroy(), ok(true)), 400);
    });
    if (!silent) return t.skip();
    type Inside = {
      sockets: Set<unknown>;
      dialling: Set<unknown>;
      ws: { terminate(): void };
      o: { maxStreams?: number };
    };
    const own = c as unknown as Inside;
    h.app.deps.budget.makeRoom();
    await expect.poll(() => own.sockets.size).toBe(0);
    const row = (await h.db.one<{ g: string; h: string; p: number }>(
      `SELECT connector_group_id AS g, internal_host AS h, internal_port AS p FROM applications WHERE id = 'app_wiki'`,
    ))!;
    const move = (host: string, port: number) =>
      h.db.query(`UPDATE applications SET internal_host = $1, internal_port = $2 WHERE id = 'app_wiki'`, [host, port]);
    const { streams } = h.app.deps;
    own.o.maxStreams = 3;
    try {
      await move('203.0.113.7', 81);
      for (let round = 0; round < 3; round++) {
        await expect.poll(() => streams.connected(row.g).length, { timeout: 15_000 }).toBe(1);
        const waiting = Array.from({ length: 3 }, () =>
          streams.open(row.g, 'app_wiki', '203.0.113.7', 81).catch((e: Error) => e),
        );
        await expect.poll(() => own.dialling.size, { timeout: 5000 }).toBe(3); // all there is room for
        const began = Date.now();
        own.ws.terminate();
        await expect.poll(() => own.sockets.size, { timeout: 3000 }).toBe(0);
        expect(own.dialling.size).toBe(0);
        expect(Date.now() - began).toBeLessThan(3000); // not after the 10 seconds that dialling may take
        for (const x of await Promise.all(waiting)) expect(x).toBeInstanceOf(Error);
      }
      await move(row.h, row.p);
      await expect.poll(() => streams.connected(row.g).length, { timeout: 15_000 }).toBe(1);
      const s = await streams.open(row.g, 'app_wiki', row.h, row.p); // there is room at once
      s.end();
    } finally {
      delete own.o.maxStreams;
      await move(row.h, row.p);
    }
  }, 60_000);

  it('an app that answers "Connection: close" does not crash the broker (review 6)', async () => {
    // Node's HTTP client asserts that destroySoon() ends the socket at once; a deferred end was an uncaught exception.
    const { TunnelSocket } = await import('../../api/src/services/webStream.ts');
    const { EventEmitter } = await import('node:events');
    const s = new TunnelSocket(
      async () =>
        Object.assign(new EventEmitter(), {
          write: () => true,
          end: () => undefined,
          pause: () => undefined,
          resume: () => undefined,
        }) as never,
    );
    await new Promise((r) => s.once('connect', r));
    s.destroySoon();
    expect(s.writable).toBe(false);
    for (let i = 0; i < 20; i++)
      expect(await appReq('GET', '/bye', cookie)).toMatchObject({ status: 200, text: 'bye' });
  });

  it('a slow client still gets the end of a response after the app closed the connection (review 6)', async () => {
    const got = await new Promise<{ bytes: number; sha: string; complete: boolean }>((resolve, reject) => {
      request(
        { host: '127.0.0.1', port, path: '/close', headers: { host: `wiki.apps.localhost:${port}`, cookie } },
        (res) => {
          const hash = createHash('sha256');
          let n = 0;
          res.pause();
          setTimeout(() => res.resume(), 1500); // the app has sent everything and hung up by then
          res.on('data', (d: Buffer) => {
            n += d.length;
            hash.update(d);
          });
          res.on('close', () => resolve({ bytes: n, sha: hash.digest('hex'), complete: res.complete }));
          res.on('error', () => undefined);
        },
      )
        .on('error', reject)
        .end();
    });
    expect(got).toEqual({ bytes: 8 << 20, sha: sha(big.subarray(0, 8 << 20)), complete: true });
  });

  it('refuses uploads above DNB_MAX_UPLOAD_MB from Content-Length before contacting the app', async () => {
    const r = await new Promise<number>((resolve) => {
      const q = request(
        {
          host: '127.0.0.1',
          port,
          method: 'POST',
          path: '/upload',
          headers: {
            host: `wiki.apps.localhost:${port}`,
            cookie,
            'sec-fetch-site': 'same-origin',
            'content-length': String(5 * 1024 ** 3),
          },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode!);
        },
      );
      q.on('error', () => resolve(0));
      q.write('x');
    });
    expect(r).toBe(413);
  });

  it('never shares an upstream connection between different users (connection-level auth such as NTLM)', async () => {
    const carol = await appCookie('carol', 'dev_carol_mbp');
    const a1 = (await appReq('GET', '/who', cookie)).text;
    const a2 = (await appReq('GET', '/who', cookie)).text;
    const c1 = (await appReq('GET', '/who', carol)).text;
    expect(a1.split('|')[0]).toBe('alice@demo.dnb.local');
    expect(a2.split('|')[1]).toBe(a1.split('|')[1]); // the same user reuses its pooled connection…
    expect(c1.split('|')[0]).toBe('carol@demo.dnb.local');
    expect(c1.split('|')[1]).not.toBe(a1.split('|')[1]); // …another user never gets it
  });

  it('serves many concurrent requests over pooled keep-alive streams', async () => {
    const rs = await Promise.all(Array.from({ length: 40 }, () => appReq('GET', '/hello', cookie)));
    expect(rs.every((r) => r.status === 200 && r.text === 'ok')).toBe(true);
  });
});

describe('https apps: TLS from the broker, end to end through the tunnel', () => {
  it('performs the TLS handshake itself (connector relays ciphertext) and verifies the certificate', async () => {
    const dir = tempDir('dnbt-');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:P-256',
        '-nodes',
        '-keyout',
        join(dir, 'k.pem'),
        '-out',
        join(dir, 'c.pem'),
        '-days',
        '1',
        '-subj',
        '/CN=127.0.0.1',
      ],
      { stdio: 'ignore' },
    );
    let handshakes = 0;
    const tlsApp = createHttps(
      { key: readFileSync(join(dir, 'k.pem')), cert: readFileSync(join(dir, 'c.pem')) },
      (_q, r) => {
        r.end('secret');
      },
    );
    tlsApp.on('secureConnection', () => handshakes++);
    tlsApp.on('tlsClientError', () => handshakes++); // the client aborted during the handshake
    await new Promise<void>((r) => tlsApp.listen(0, '127.0.0.1', () => r()));
    await h.db.query(`UPDATE applications SET internal_port = $1, protocol = 'https' WHERE id = 'app_wiki'`, [
      (tlsApp.address() as { port: number }).port,
    ]);
    try {
      const cookie = await appCookie();
      const r = await appReq('GET', '/', cookie);
      expect(r.status).toBe(502);
      expect(r.text).toMatch(/security certificate is not trusted/); // a clear cause; the TLS details themselves are only logged
      expect(r.text).not.toContain('secret');
      for (let i = 0; i < 20 && !handshakes; i++) await new Promise((res) => setTimeout(res, 50)); // server logs the aborted handshake async
      expect(handshakes).toBeGreaterThan(0); // a TLS ClientHello from the broker reached the app
    } finally {
      tlsApp.close();
      await h.db.query(`UPDATE applications SET internal_port = $1, protocol = 'http' WHERE id = 'app_wiki'`, [
        (web.address() as { port: number }).port,
      ]);
    }
  });
});

describe('flow control (per-stream windows)', () => {
  it('a stalled app stalls only its own stream: no head-of-line blocking of the shared channel', async () => {
    const hub = h.app.deps.streams;
    const stalled = await hub.open('cg_hq', 'app_bastion', '127.0.0.1', (blackhole.address() as { port: number }).port);
    const chunk = Buffer.alloc(64 * 1024, 1);
    let sent = 0;
    while (stalled.write(chunk)) sent += chunk.length; // stops at the connector's window, not after 100s of MB
    expect(sent).toBeLessThan(2 * 1024 * 1024);
    // Another stream on the same channel still flows.
    const ok = await hub.open('cg_hq', 'app_echo', '127.0.0.1', (echo.address() as { port: number }).port);
    const got = await new Promise<string>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('head-of-line blocked')), 3000);
      ok.on('data', (d: Buffer) => {
        clearTimeout(t);
        resolve(d.toString());
      });
      ok.write(Buffer.from('ping'));
    });
    expect(got).toBe('ping');
    stalled.end();
    ok.end();
  });

  it('a paused consumer bounds broker memory: the connector stops at the window', async () => {
    const hub = h.app.deps.streams;
    const s = await hub.open('cg_hq', 'app_echo', '127.0.0.1', (echo.address() as { port: number }).port);
    s.pause();
    const chunk = Buffer.alloc(64 * 1024, 2);
    for (let i = 0; i < 64; i++) if (!s.write(chunk)) await new Promise((r) => s.once('drain', r)); // 4 MiB echoed back at us
    await new Promise((r) => setTimeout(r, 300));
    expect(s.bytesIn).toBeLessThanOrEqual(1024 * 1024); // window (512 KiB) + one in-flight read
    let received = 0;
    const all = new Promise<void>((resolve) =>
      s.on('data', (d: Buffer) => {
        received += d.length;
        if (received >= 64 * chunk.length) resolve();
      }),
    );
    s.resume();
    await all; // everything arrives once resumed
    expect(received).toBe(64 * chunk.length);
    s.end();
  });
});

describe('AI agents over native TCP tunnels', () => {
  it('an agent reaches a TCP app with its OAuth token; disabling it closes the live tunnel immediately', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const ag = await admin.post('/api/agents', { name: 'DB agent', requireDpop: false });
    expect(
      (
        await admin.post('/api/policies', {
          name: 'DB agent → echo',
          effect: 'allow',
          subjects: { agents: [ag.body.id] },
          targets: { applications: ['app_echo'] },
          actions: ['connect'],
        })
      ).status,
    ).toBe(201);
    const tk = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: ag.body.credential.clientId,
        client_secret: ag.body.credential.clientSecret,
      },
    });
    const token = tk.json().access_token;
    const ws = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=echo`, {
      headers: { authorization: `Bearer ${token}` },
    });
    const closed = new Promise<number>((r) => ws.once('close', (code) => r(code)));
    await new Promise((r, j) => {
      ws.once('open', r);
      ws.once('error', j);
    });
    const echoed = await new Promise<string>((r) => {
      ws.once('message', (d: Buffer) => r(d.toString()));
      ws.send(Buffer.from('SELECT 1'));
    });
    expect(echoed).toBe('SELECT 1');
    // DP-9: an app that now points somewhere else closes the agent's live tunnel too.
    const second = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=echo`, {
      headers: { authorization: `Bearer ${token}` },
    });
    const secondClosed = new Promise<string>((r) => second.once('close', (_c, why) => r(why.toString())));
    await new Promise((r, j) => {
      second.once('message', r);
      second.once('error', j);
      second.once('open', () => second.send(Buffer.from('x')));
    });
    await h.db.query(`UPDATE applications SET status = 'draft' WHERE id = 'app_echo'`);
    expect(
      await Promise.race([secondClosed, new Promise<string>((r) => setTimeout(() => r('still open'), 5000))]),
    ).toMatch(/unpublished/);
    await h.db.query(`UPDATE applications SET status = 'published' WHERE id = 'app_echo'`);
    // A web app cannot be tunnelled, and an unknown alias is refused: with a token that works.
    for (const alias of ['wiki', 'nobody-knows-it']) {
      const no = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=${alias}`, {
        headers: { authorization: `Bearer ${token}` },
      });
      expect(await new Promise<number>((r) => no.once('close', (c) => r(c))), alias).toBe(4403);
    }
    await admin.patch(`/api/agents/${ag.body.id}`, { status: 'disabled', reason: 'test' });
    expect(await Promise.race([closed, new Promise<number>((r) => setTimeout(() => r(-1), 2000))])).toBe(4403);
    const ws2 = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=wiki`, {
      headers: { authorization: `Bearer ${token}` },
    });
    expect(await new Promise<number>((r) => ws2.once('close', (c) => r(c)))).toBe(4401); // token was revoked by the disable
  });
});

describe('a broker that comes and goes', () => {
  const broker = async (on: (ws: WebSocket) => void) => {
    const { WebSocketServer } = await import('ws');
    const s = createServer((_q, r) => {
      r.setHeader('content-type', 'application/json');
      r.end('{}');
    });
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', () => r()));
    const wss = new WebSocketServer({ server: s });
    wss.on('connection', on);
    const k = new Connector({
      controlPlaneUrl: `http://127.0.0.1:${(s.address() as { port: number }).port}`,
      stateDir: tempDir('dnbs-'),
      log: () => undefined,
    });
    Object.assign(k as object, { state: { secret: 'x', connectorId: 'c' }, running: true });
    (k as unknown as { connectStream(): void }).connectStream();
    return {
      k,
      stop: () => {
        k.stop();
        wss.close();
        s.closeAllConnections();
        s.close();
      },
    };
  };
  it('is asked less and less often when it closes every channel at once', async () => {
    const at: number[] = [];
    const b = await broker((ws) => {
      at.push(Date.now());
      ws.close(4503);
    });
    await new Promise((r) => setTimeout(r, 4500));
    b.stop();
    expect(at.length).toBeGreaterThanOrEqual(3);
    expect(at.length).toBeLessThanOrEqual(4); // after 0.5, 1 and 2 seconds; not every half second
  }, 10_000);
});

it('an old app connection that ends late does not end the new stream with its number', async () => {
  const k = new Connector({
    controlPlaneUrl: 'http://127.0.0.1:1',
    stateDir: tempDir('dnbs-'),
    log: () => undefined,
  }) as unknown as {
    tcp: Map<number, unknown>;
    flow: Map<number, unknown>;
    authorize(): null;
    onStreamMessage(ws: object, d: Buffer, b: boolean): Promise<void>;
    apps: Map<string, unknown>;
  };
  k.authorize = () => null;
  const sockets: import('node:net').Socket[] = [];
  const app = createTcp((s) => {
    sockets.push(s);
    s.on('error', () => undefined);
  });
  await new Promise<void>((r) => app.listen(0, '127.0.0.1', () => r()));
  const port = (app.address() as { port: number }).port;
  const channel = () => {
    const sent: { t?: string }[] = [];
    return {
      sent,
      OPEN: 1,
      readyState: 1,
      bufferedAmount: 0,
      send: (x: unknown) => {
        if (typeof x === 'string') sent.push(JSON.parse(x));
      },
    };
  };
  const open = (ws: object) =>
    k.onStreamMessage(
      ws,
      Buffer.from(JSON.stringify({ t: 'open', sid: 1, appId: 'a', host: '127.0.0.1', port, win: 65536 })),
      false,
    );
  const first = channel();
  await open(first);
  await expect.poll(() => first.sent.map((x) => x.t)).toEqual(['opened']);
  k.tcp.clear();
  k.flow.clear();
  first.readyState = 3; // the channel broke; the app still holds its connection
  const second = channel();
  await open(second);
  await expect.poll(() => second.sent.map((x) => x.t)).toEqual(['opened']);
  const mine = k.tcp.get(1);
  sockets[0]!.destroy();
  await new Promise((r) => setTimeout(r, 100));
  expect(k.tcp.get(1)).toBe(mine);
  expect(k.flow.has(1)).toBe(true);
  expect(second.sent.map((x) => x.t)).toEqual(['opened']);
  sockets[1]!.destroy();
  await expect.poll(() => second.sent.map((x) => x.t)).toEqual(['opened', 'close']);
  app.close();
});
