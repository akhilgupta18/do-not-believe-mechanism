/** The way from a person to a private app, with a REAL connector: every request arrives as one request, whole, or as an error. */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createServer, request, type IncomingHttpHeaders, type Server } from 'node:http';
import { createServer as createTcp, connect, type Server as Tcp } from 'node:net';
import { EventEmitter, once } from 'node:events';
import { WebSocketServer } from 'ws';
import { Connector } from '../../apps/connector/src/connector.ts';
import { serve } from '../../apps/cli/src/client.ts';
import { StreamHub } from '../../apps/api/src/services/streams.ts';
import { connectorHealthSweep } from '../../apps/api/src/services/jobs.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

let h: Harness;
let c: Connector;
let port = 0;
let web: Server;
let alice: Client;
let stale = 0;
interface Seen {
  method: string;
  url: string;
  user: string;
  bytes: number;
  from: number;
  length?: string;
}
const seen: Seen[] = [];
const portOf = (s: Server | Tcp) => (s.address() as { port: number }).port;
const listen = (s: Server | Tcp) =>
  new Promise<void>((r) => {
    s.listen(0, '127.0.0.1', () => r());
  });
const wait = (ms: number) =>
  new Promise((r) => {
    setTimeout(r, ms);
  });
const target = async (to: number, app = 'app_wiki') => {
  await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $2 WHERE id = $1`, [app, to]);
  await c?.heartbeat();
};
const streaming = () =>
  expect.poll(() => h.app.deps.streams.connected('cg_hq').length, { timeout: 8000 }).toBeGreaterThan(0);
interface Answer {
  status: number;
  headers: IncomingHttpHeaders;
  text: string;
  whole: boolean;
}
const ask = (method: string, path: string, body?: Buffer, who = alice, headers: Record<string, string> = {}) =>
  new Promise<Answer>((resolve, reject) => {
    const q = request(
      {
        host: '127.0.0.1',
        port,
        method,
        path,
        agent: false,
        headers: {
          host: `wiki.apps.localhost:${port}`,
          cookie: who.cookieHeader(),
          'sec-fetch-site': 'same-origin',
          ...(body ? { 'content-length': body.length } : {}),
          ...headers,
        },
      },
      (res) => {
        let text = '';
        res.on('data', (d) => {
          text += d;
        });
        res.on('error', () => undefined);
        res.on('close', () => resolve({ status: res.statusCode!, headers: res.headers, text, whole: res.complete }));
      },
    );
    q.on('error', reject);
    q.end(body);
  });
/** A second request hidden at the start of a large body, with identity headers of its own. */
const HIDDEN = Buffer.concat([
  Buffer.from('DELETE /hidden HTTP/1.1\r\nHost: x\r\nX-DNB-User-Email: other@example.com\r\nContent-Length: 0\r\n\r\n'),
  Buffer.alloc(1100 * 1024, 0x20),
]);
async function person(name: string, device: string) {
  const u = new Client(h.app);
  await u.login(name);
  await u.post(`/api/portal/devices/${device}/use-demo`);
  await u.openApp('app_wiki');
  return u;
}

beforeAll(async () => {
  h = await createHarness({ reverifySeconds: 1 } as never);
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = portOf(h.app.server as Server);
  web = createServer((req, res) => {
    const e: Seen = {
      method: req.method!,
      url: req.url!,
      user: String(req.headers['x-dnb-user-email']),
      bytes: 0,
      from: req.socket.remotePort!,
      length: req.headers['content-length'],
    };
    seen.push(e);
    req.on('data', (d: Buffer) => {
      e.bytes += d.length;
    });
    if (req.url === '/file') {
      res.writeHead(200, { 'content-type': 'text/plain', 'content-length': '5' });
      return res.end(req.method === 'HEAD' ? undefined : 'hello');
    }
    if (req.url === '/slow') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      const t = setInterval(() => res.write('a'), 100);
      res.on('close', () => clearInterval(t));
      return;
    }
    if (req.url === '/stale' && ++stale === 2) {
      req.socket.destroy();
      return;
    }
    req.on('end', () => res.end(`${e.user}|${e.from}`));
  });
  await listen(web);
  await target(portOf(web));
  c = new Connector({
    controlPlaneUrl: `http://127.0.0.1:${port}`,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnb-path-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await c.start();
});
afterAll(async () => {
  c?.stop();
  web?.closeAllConnections();
  web?.close();
  await h?.close();
});
beforeEach(async () => {
  await streaming();
  await target(portOf(web));
  alice ??= await person('alice', 'dev_alice_mbp');
  seen.length = 0;
});

describe('a request arrives as exactly one request', () => {
  it.each(['GET', 'DELETE', 'OPTIONS', 'POST'])('%s with a large body: the app gets its length', async (method) => {
    expect((await ask(method, '/first', HIDDEN)).status).toBe(200);
    await wait(200);
    expect(seen.map((s) => s.url)).toEqual(['/first']);
    expect(seen[0]).toMatchObject({
      bytes: HIDDEN.length,
      length: String(HIDDEN.length),
      user: 'alice@demo.dnb.local',
    });
  });
  it('also in chunks, when the visitor sends no length', async () => {
    await new Promise<void>((resolve, reject) => {
      const q = request(
        {
          host: '127.0.0.1',
          port,
          method: 'DELETE',
          path: '/first',
          agent: false,
          headers: {
            host: `wiki.apps.localhost:${port}`,
            cookie: alice.cookieHeader(),
            'sec-fetch-site': 'same-origin',
            'transfer-encoding': 'chunked',
          },
        },
        (r) => {
          r.resume();
          r.on('end', () => resolve());
        },
      );
      q.on('error', reject);
      q.end(HIDDEN);
    });
    await wait(200);
    expect(seen.map((s) => [s.url, s.bytes])).toEqual([['/first', HIDDEN.length]]);
  });
  it("read-only access can't send a change that way", async () => {
    await h.db.query(`UPDATE policies SET obligations = obligations || '{"readOnly":true}'::jsonb`);
    try {
      await ask('GET', '/page', HIDDEN);
      await wait(200);
      expect(seen.map((s) => `${s.method} ${s.url}`)).toEqual(['GET /page']);
    } finally {
      await h.db.query(`UPDATE policies SET obligations = obligations - 'readOnly'`);
    }
  });
  it("without a streaming channel too, and never on someone else's connection", async () => {
    const carol = await person('carol', 'dev_carol_mbp');
    const hub = h.app.deps.streams;
    const connected = hub.connected.bind(hub);
    hub.connected = () => [];
    try {
      const a = await ask('GET', '/who');
      const b = await ask('GET', '/who', undefined, carol);
      expect(a.text.split('|')[1]).not.toBe(b.text.split('|')[1]);
      seen.length = 0;
      await ask('GET', '/first', HIDDEN.subarray(0, 4096));
      await wait(200);
      expect(seen.map((s) => [s.url, s.length])).toEqual([['/first', '4096']]);
    } finally {
      hub.connected = connected;
    }
  });
});

describe('an answer arrives whole, or as an error', () => {
  it('its length is passed on, for HEAD too', async () => {
    expect((await ask('HEAD', '/file')).headers['content-length']).toBe('5');
    expect(await ask('GET', '/file')).toMatchObject({ text: 'hello', headers: { 'content-length': '5' } });
  });
  it('a kept connection the app has just closed: reading is tried again, once', async () => {
    stale = 0;
    expect((await ask('GET', '/stale')).status).toBe(200);
    expect((await ask('GET', '/stale')).status).toBe(200);
    expect(stale).toBe(3);
  });
  it("an invalid status is an error page of ours, without the app's headers", async () => {
    const odd = createTcp((s) => {
      s.on('error', () => undefined);
      s.once('data', () =>
        s.end('HTTP/1.1 999 Odd\r\nContent-Encoding: gzip\r\nCache-Control: max-age=9999\r\nContent-Length: 0\r\n\r\n'),
      );
    });
    await listen(odd);
    await target(portOf(odd));
    const r = await ask('GET', '/');
    odd.close();
    expect(r.status).toBe(502);
    expect(r.headers['content-encoding']).toBeUndefined();
    expect(r.text).toContain('did not respond');
  });
  it("a connector counted as offline doesn't cut a running download", async () => {
    let ended = false;
    const q = request(
      {
        host: '127.0.0.1',
        port,
        path: '/slow',
        agent: false,
        headers: { host: `wiki.apps.localhost:${port}`, cookie: alice.cookieHeader() },
      },
      (res) => {
        res.resume();
        res.on('error', () => undefined);
        res.on('close', () => {
          ended = true;
        });
      },
    );
    q.on('error', () => undefined);
    q.end();
    await expect.poll(() => seen.length).toBe(1);
    await h.db.query(`UPDATE connectors SET last_heartbeat_at = now() - interval '10 minutes'`);
    await connectorHealthSweep(h.app.deps);
    await wait(2500);
    expect(ended).toBe(false);
    q.destroy();
    await c.heartbeat();
  });
  it('an answer without a length that breaks off with the connector does not look complete', async () => {
    const raw = createTcp((s) => {
      s.on('error', () => undefined);
      s.once('data', () => s.write('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nhalf'));
    });
    await listen(raw);
    await target(portOf(raw));
    setTimeout(() => (c as unknown as { ws: { terminate(): void } }).ws.terminate(), 500);
    const r = await ask('GET', '/x');
    raw.close();
    expect(r).toMatchObject({ text: 'half', whole: false });
  });
});

it("of two connectors, one that can't reach the app is not asked first again and again", async () => {
  const hub = new StreamHub();
  const asked = { bad: 0, good: 0 };
  const attach = (id: 'bad' | 'good') => {
    const on: Record<string, (d: Buffer, bin: boolean) => void> = {};
    const ws = {
      OPEN: 1,
      readyState: 1,
      bufferedAmount: 0,
      on: (e: string, f: never) => {
        on[e] = f;
      },
      once: () => undefined,
      off: () => undefined,
      ping: () => undefined,
      close: () => undefined,
      terminate: () => undefined,
      send: (d: string) => {
        const m = JSON.parse(d) as { t: string; sid: number };
        if (m.t !== 'open') return;
        asked[id]++;
        setImmediate(() =>
          on.message!(
            Buffer.from(
              JSON.stringify(
                id === 'bad'
                  ? { t: 'error', sid: m.sid, msg: 'connection refused' }
                  : { t: 'opened', sid: m.sid, win: 65536 },
              ),
            ),
            false,
          ),
        );
      },
    };
    hub.attach(id, 'g', ws as never);
  };
  attach('bad');
  attach('good');
  for (let i = 0; i < 20; i++) await hub.open('g', 'a', 'x', 1);
  expect(asked).toEqual({ bad: 1, good: 20 });
  hub.close();
});

describe('dnb connect', () => {
  async function through(server: (ws: import('ws').WebSocket) => void) {
    const wss = new WebSocketServer({ port: 0, host: '127.0.0.1' });
    await once(wss, 'listening');
    wss.on('connection', server);
    const s = await serve({
      url: `http://127.0.0.1:${(wss.address() as { port: number }).port}`,
      token: 't',
      localPort: 0,
    });
    return {
      to: portOf(s as Tcp),
      end: () => {
        s.close();
        wss.close();
        for (const w of wss.clients) w.terminate();
      },
    };
  }
  it('a program that has stopped sending gets the whole answer, also with a pause in it', async () => {
    const t = await through((ws) => {
      ws.once('message', () => {
        ws.send('part one ');
        setTimeout(() => {
          ws.send('part two');
          ws.close(1000);
        }, 1600);
      });
    });
    const got = await new Promise<string>((r) => {
      let x = '';
      const s = connect({ port: t.to, host: '127.0.0.1', allowHalfOpen: true }, () => s.end('ask'));
      s.on('data', (d) => {
        x += d;
      });
      s.on('close', () => r(x));
      s.on('error', () => undefined);
    });
    expect(got).toBe('part one part two');
    t.end();
  });
  it('a broken way to the app is an error for the program, not a normal end', async () => {
    const t = await through((ws) => {
      ws.send('part');
      setTimeout(() => ws.close(4504, 'connector disconnected'), 100);
    });
    const how = await new Promise<string>((r) => {
      const s = connect(t.to, '127.0.0.1');
      s.on('data', () => undefined);
      s.on('error', (e: NodeJS.ErrnoException) => r(e.code ?? 'error'));
      s.on('end', () => r('end'));
    });
    expect(how).toBe('ECONNRESET');
    t.end();
  });
});

it("an AI agent's open tunnel closes when its token ends", async () => {
  const echo = createTcp((k) => {
    k.on('error', () => undefined);
    k.pipe(k);
  });
  await listen(echo);
  await target(portOf(echo), 'app_echo');
  await streaming();
  const admin = new Client(h.app);
  await admin.login('admin');
  const ag = (await admin.post('/api/agents', { name: 'Tunnel end', requireDpop: false })).body;
  expect(
    (
      await admin.post('/api/policies', {
        name: 'Tunnel end',
        effect: 'allow',
        subjects: { agents: [ag.id] },
        targets: { applications: ['app_echo'] },
      })
    ).status,
  ).toBe(201);
  const tok = (
    await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: ag.credential.clientId,
        client_secret: ag.credential.clientSecret,
      },
    })
  ).json().access_token as string;
  const { WebSocket } = await import('ws');
  const ws = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=echo`, {
    headers: { authorization: `Bearer ${tok}` },
  });
  let closed = 0;
  let got = '';
  ws.on('close', (code) => {
    closed = code;
  });
  ws.on('message', (d) => {
    got += String(d);
  });
  await once(ws, 'open');
  ws.send(Buffer.from('ping'));
  await expect.poll(() => got, { timeout: 5000 }).toContain('ping');
  await wait(1500);
  expect(closed).toBe(0); // a check has passed meanwhile, with a good token
  await h.db.query(`UPDATE agent_tokens SET expires_at = now() - interval '1 second' WHERE agent_id = $1`, [ag.id]);
  await expect.poll(() => closed, { timeout: 8000 }).toBeGreaterThan(4000);
  echo.close();
}, 40_000);

it('an address that never answers is said after 10 seconds, however many connectors there are; one that says no is tried through the next', async () => {
  const hub = new StreamHub();
  const asked: string[] = [];
  const silent = (id: string, answer?: (sid: number) => object) => {
    const ws = Object.assign(new EventEmitter(), {
      readyState: 1,
      OPEN: 1,
      bufferedAmount: 0,
      close: () => undefined,
      terminate: () => undefined,
      ping: () => undefined,
      send: (m: string) => {
        const o = JSON.parse(m) as { t: string; sid: number };
        if (o.t === 'open') {
          asked.push(id);
          if (answer) queueMicrotask(() => ws.emit('message', JSON.stringify(answer(o.sid)), false));
        }
      },
    });
    hub.attach(id, 'g', ws as never);
  };
  for (const id of ['a', 'b', 'c']) silent(id);
  vi.useFakeTimers();
  try {
    const at = Date.now();
    let took = 0;
    const open = hub.open('g', 'app', 'hole.corp', 443).catch(() => {
      took = Date.now() - at;
    });
    await vi.advanceTimersByTimeAsync(40_000);
    await open;
    expect(took).toBeGreaterThan(0);
    expect(took).toBeLessThan(12_000);
    expect(asked).toHaveLength(1);
  } finally {
    vi.useRealTimers();
  }
  asked.length = 0;
  for (const id of ['a', 'b', 'c']) silent(id, (sid) => ({ t: 'error', sid, msg: 'refused' }));
  await expect(hub.open('g', 'other', 'x.corp', 443)).rejects.toThrow('refused');
  expect(asked).toHaveLength(3);
});
